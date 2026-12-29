//! Runtime-agnostic structured interactive transport seam (`DIR-258`).
//!
//! Decouples `Host`'s unified single-queue multiplexer, durable settlement,
//! lifecycle supervision, and host-owned split-input `attach` TUI from any
//! specific agent binary or wire protocol (zero runtime-specific or raw JSON-RPC types
//! cross this boundary).
//!
//! Drivers implement [`StructuredBackend`] (e.g. `acp` over ACP v1 JSON-RPC
//! stdio, in-process deterministic `mock`, and future ~150-LOC `stream_json`
//! or `codex_app_server` adapters) and emit normalized [`StructuredEvent`]s.

use crate::TransportError;
use sanctuary_wire::{ModelOption, SlashCommand, TurnUsage, truncate_utf8_bytes};
use std::{
    future::Future,
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Notify, watch};

/// Origin of a prompt submitted to a structured interactive backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TurnOrigin {
    /// Submitted interactively by a human from the host-owned split-input TUI.
    Human,
    /// Arrived externally (`enqueue`, ingress bridge, reminder, GoalChain, WakeHook).
    External,
}

impl TurnOrigin {
    pub fn from_source(source: &str) -> Self {
        if source == "human" {
            Self::Human
        } else {
            Self::External
        }
    }
}

/// Verified binary image block attached to a [`SubmitTurn`] (`HS-ACP-013`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmitTurnImage {
    pub mime_type: String,
    pub data: Vec<u8>,
}

/// Normalized turn submission request crossing the `StructuredBackend` seam.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmitTurn {
    pub turn_id: String,
    pub rpc_id: u64,
    pub origin: TurnOrigin,
    pub source: String,
    pub text: String,
    pub images: Vec<SubmitTurnImage>,
}

/// Sparse turn usage patch preserving per-counter presence across streaming
/// `usage_update` notifications and final `Completed.usage` settlement (`DIR-259`),
/// so a quota-only final response preserves streamed token counts while an
/// explicit `0` overrides them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TurnUsagePatch {
    pub input_tokens: Option<u64>,
    pub cached_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub quota_remaining_pct: Option<u8>,
    pub quota_reset_at: Option<String>,
}

impl TurnUsagePatch {
    #[must_use]
    pub fn bounded(mut self) -> Self {
        self.quota_remaining_pct = self.quota_remaining_pct.map(|p| p.min(100));
        self.quota_reset_at = self
            .quota_reset_at
            .map(|s| truncate_utf8_bytes(&s, 64).to_owned())
            .filter(|s| !s.is_empty());
        self
    }

    pub fn merge_from(&mut self, newer: Self) {
        let newer = newer.bounded();
        if let Some(v) = newer.input_tokens {
            self.input_tokens = Some(v);
        }
        if let Some(v) = newer.cached_tokens {
            self.cached_tokens = Some(v);
        }
        if let Some(v) = newer.output_tokens {
            self.output_tokens = Some(v);
        }
        if let Some(v) = newer.quota_remaining_pct {
            self.quota_remaining_pct = Some(v);
        }
        if let Some(v) = newer.quota_reset_at {
            self.quota_reset_at = Some(v);
        }
    }

    #[must_use]
    pub fn into_turn_usage(self, turns: u64) -> TurnUsage {
        let bounded = self.bounded();
        TurnUsage {
            input_tokens: bounded.input_tokens.unwrap_or(0),
            cached_tokens: bounded.cached_tokens.unwrap_or(0),
            output_tokens: bounded.output_tokens.unwrap_or(0),
            turns,
            quota_remaining_pct: bounded.quota_remaining_pct,
            quota_reset_at: bounded.quota_reset_at.unwrap_or_default(),
        }
    }
}

/// Normalized terminal outcome for one submitted structured turn (`SPEC-013` §3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TurnOutcome {
    /// Correlated normal terminal completion (`end_turn`, `max_tokens`, etc.),
    /// optionally carrying authoritative per-field turn usage metadata (`DIR-259`).
    Completed {
        stop_reason: String,
        usage: Option<TurnUsagePatch>,
    },
    /// Correlated explicit cancellation (`stopReason: "cancelled"` or `-32800`).
    Cancelled,
    /// Ambiguous outcome requiring durable `fence = Unknown` + operator release.
    Indeterminate { code: &'static str, detail: String },
}

/// Normalized streaming event emitted by any [`StructuredBackend`] driver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StructuredEvent {
    ThoughtDelta {
        turn_id: String,
        text: String,
    },
    TextDelta {
        turn_id: String,
        text: String,
    },
    ToolStatus {
        turn_id: String,
        tool_call_id: String,
        kind: String,
        title: String,
        status: String,
        detail: String,
    },
    AvailableCommands {
        commands: Vec<SlashCommand>,
    },
    ModelChanged {
        current_model: String,
        available_models: Vec<ModelOption>,
    },
    /// Clears the active model identifier for this generation when a model
    /// mutation returns an invalid or contradictory authoritative value (`DIR-259`).
    ModelInvalidated {
        available_models: Vec<ModelOption>,
    },
    UsageUpdate {
        turn_id: String,
        usage: TurnUsagePatch,
    },
    TurnCompleted {
        turn_id: String,
        outcome: TurnOutcome,
    },
    PermissionDeclined {
        title: String,
    },
    SystemNotice {
        level: &'static str,
        text: String,
    },
    SessionClosed {
        code: &'static str,
        detail: String,
    },
}

/// Confirmed teardown outcome returned by [`StructuredBackend::stop_graceful`]
/// and [`StructuredBackend::force_kill_and_reap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanupStatus {
    /// Direct child reaped (`Ok(_)`) and process group confirmed extinct (`ESRCH`).
    Confirmed,
    /// Direct child reaping or process-group extinction remained unresolved;
    /// callers MUST keep custody armed, poison supervision, and refuse restarts.
    Unresolved,
}

/// Driver kind backing a structured interactive seat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) enum StructuredDriverKind {
    Acp,
    Mock,
}

/// Sink receiving normalized [`StructuredEvent`]s emitted by any driver.
pub(crate) trait StructuredEventSink: Send + Sync {
    fn emit(&self, event: StructuredEvent);
    /// Emits a generation-tagged runtime event so a retiring generation's late
    /// capability/model/usage emissions can NEVER clobber a freshly promoted
    /// replacement generation (`DIR-259`).
    fn emit_for_gen(&self, _generation: u64, event: StructuredEvent) {
        self.emit(event);
    }
    /// Emits a handshake-scoped event tagged with its optional protocol session
    /// ID so late notifications from a failed prior handshake attempt are
    /// filtered cleanly before promotion (`DIR-259`).
    fn emit_for_session(&self, _session_id: Option<&str>, event: StructuredEvent) {
        self.emit(event);
    }
    /// Retains only staged pre-promotion events matching `session_id` (or
    /// sessionless events), discarding any stale notifications from prior
    /// handshake attempts (`DIR-259`).
    fn retain_session_staged(&self, _session_id: &str) {}
    /// Discards staged pre-promotion events (e.g. before `session/load` ->
    /// `session/new` handshake fallback, `DIR-259`). Default is a no-op for
    /// already-published sinks.
    fn clear_staged(&self) {}
}

/// Runtime-agnostic custody handle for an unpublished handshake / restart
/// candidate child (`HS-ACP-002`, `HS-ACP-006`, `HS-ACP-010`).
pub(crate) trait StructuredCandidateCustody: Send + Sync {
    fn abort_and_kill_group(&self);
    fn pgid(&self) -> i32;
}

/// Callback used by a driver to register/deregister its candidate custody handle.
pub(crate) type CandidateRegisterFn =
    Arc<dyn Fn(Option<Arc<dyn StructuredCandidateCustody>>) + Send + Sync>;

/// Runtime-agnostic spawn specification crossing the structured driver boundary.
pub(crate) struct StructuredSpawnSpec {
    pub generation: u64,
    pub raw_cmd: String,
    pub workdir: PathBuf,
    pub execution: String,
    pub home_dir: Option<String>,
    pub self_token: Option<String>,
    pub resume_session_id: Option<String>,
    pub fresh_session: bool,
    pub sink: Arc<dyn StructuredEventSink>,
    pub on_log: Arc<dyn Fn(&str) + Send + Sync>,
    pub on_permission_declined: Arc<dyn Fn(String) + Send + Sync>,
    pub register_candidate: CandidateRegisterFn,
    pub host_shutdown: watch::Receiver<bool>,
    pub handshake_timeout: Duration,
    pub cancel_grace: Duration,
}

/// Validates a driver command string without exposing concrete protocol types
/// to `Host` (`DIR-258` portability seam).
pub(crate) fn validate_structured_command(
    driver: StructuredDriverKind,
    raw_cmd: &str,
) -> Result<(), TransportError> {
    match driver {
        StructuredDriverKind::Acp => {
            crate::acp::parse_acp_argv(raw_cmd)?;
            Ok(())
        }
        StructuredDriverKind::Mock => Ok(()),
    }
}

/// Spawns one structured interactive driver behind [`StructuredBackend`].
pub(crate) async fn spawn_structured_backend(
    driver: StructuredDriverKind,
    spec: StructuredSpawnSpec,
) -> Result<Arc<dyn StructuredBackend>, TransportError> {
    match driver {
        StructuredDriverKind::Acp => crate::acp::start_acp_driver(spec).await,
        StructuredDriverKind::Mock => {
            let sid = spec
                .resume_session_id
                .filter(|s| !spec.fresh_session && !s.is_empty())
                .unwrap_or_else(|| format!("mock-sess-{}", spec.generation));
            Ok(MockStructuredBackend::new(
                spec.generation,
                sid,
                3,
                Duration::ZERO,
                Some(spec.sink),
            ) as Arc<dyn StructuredBackend>)
        }
    }
}

/// Narrow, runtime-agnostic structured interactive session trait.
///
/// `Host`, `server.rs`, and `acp_tui.rs` interact strictly with this trait and
/// normalized [`SubmitTurn`] / [`TurnOutcome`] / [`StructuredEvent`] types.
pub(crate) trait StructuredBackend: Send + Sync {
    fn generation(&self) -> u64;
    fn pid(&self) -> i64;
    fn session_id(&self) -> &str;
    /// Whether the connected structured runtime advertised image prompt support
    /// during authoritative handshake initialization (`HS-ACP-013`).
    fn supports_images(&self) -> bool {
        false
    }
    fn is_alive(&self) -> bool;
    fn exited(&self) -> watch::Receiver<bool>;
    fn allocate_turn_seq(&self) -> u64;
    fn register_turn(&self, rpc_id: u64);
    fn unregister_turn(&self, rpc_id: u64);
    fn submit_turn(&self, req: SubmitTurn) -> Pin<Box<dyn Future<Output = TurnOutcome> + Send + '_>>;
    fn cancel_turn(&self, expected_gen: u64, target_rpc_id: u64) -> bool;
    /// Optional runtime-agnostic model switch capability (`DIR-259`).
    /// Drivers that do not support live model switching inherit the default
    /// `unsupported_operation` refusal cleanly.
    fn set_model(
        &self,
        _model_id: String,
    ) -> Pin<Box<dyn Future<Output = Result<String, TransportError>> + Send + '_>> {
        Box::pin(async { Err(crate::util::coded("unsupported_operation")) })
    }
    /// Signals `SIGSTOP` strictly if the process group is live under custody
    /// serialization; returns `Ok(true)` if paused, or `Ok(false)` if the
    /// session entered `Terminating`/`Extinct` and callers must await confirmed
    /// cleanup before acknowledging freeze (`HS-ACP-010`).
    fn pause_group(&self) -> Result<bool, TransportError>;
    /// Signals `SIGCONT` strictly if the process group is live under custody
    /// serialization; returns `Ok(true)` if resumed, or `Ok(false)` if the
    /// session entered `Terminating`/`Extinct` so callers must await confirmed
    /// cleanup / crash replacement instead of committing `frozen = false` (`HS-ACP-010`).
    fn resume_group(&self) -> Result<bool, TransportError>;
    fn stop_graceful(
        &self,
        grace: Duration,
    ) -> Pin<Box<dyn Future<Output = CleanupStatus> + Send + '_>>;
    fn force_kill_and_reap(
        &self,
    ) -> Pin<Box<dyn Future<Output = CleanupStatus> + Send + '_>>;
}

/// Shared O(1) turn registration gate ensuring cancellation ONLY ever applies
/// to the currently registered active/pending turn ID on THIS exact backend
/// generation (`HS-ACP-007`).
#[derive(Default)]
pub(crate) struct StructuredTurnGate {
    registered: Option<u64>,
    cancelled: Option<u64>,
}

impl StructuredTurnGate {
    pub(crate) fn register(&mut self, rpc_id: u64) {
        self.registered = Some(rpc_id);
        self.cancelled = None;
    }

    pub(crate) fn unregister(&mut self, rpc_id: u64) {
        if self.registered == Some(rpc_id) {
            self.registered = None;
        }
        if self.cancelled == Some(rpc_id) {
            self.cancelled = None;
        }
    }

    /// Marks `target_rpc_id` cancelled ONLY if it is currently registered.
    pub(crate) fn request_cancel(&mut self, target_rpc_id: u64) -> bool {
        if target_rpc_id != 0 && self.registered == Some(target_rpc_id) {
            self.cancelled = Some(target_rpc_id);
            true
        } else {
            false
        }
    }

    /// Consumes a pending cancellation for `rpc_id` if present.
    pub(crate) fn take_cancel(&mut self, rpc_id: u64) -> bool {
        if self.cancelled == Some(rpc_id) {
            self.cancelled = None;
            true
        } else {
            false
        }
    }
}

fn lock_gate<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Deterministic in-process mock implementation of [`StructuredBackend`] for
/// protocol-independent unit & integration testing (ZERO subprocesses, ZERO
/// JSON-RPC types).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct MockStructuredBackend {
    generation: u64,
    session_id: String,
    supports_images: AtomicBool,
    next_rpc_id: AtomicU64,
    alive: AtomicBool,
    paused: AtomicBool,
    #[cfg(test)]
    resume_returns_false: AtomicBool,
    cancel_count: AtomicU64,
    turn_delay: Duration,
    cleanup_status: CleanupStatus,
    gate: Arc<Mutex<StructuredTurnGate>>,
    cancel_notify: Arc<Notify>,
    exited_tx: watch::Sender<bool>,
    exited_rx: watch::Receiver<bool>,
    sink: Option<Arc<dyn StructuredEventSink>>,
    submitted: Mutex<Vec<SubmitTurn>>,
    current_model: Mutex<String>,
    #[cfg(test)]
    set_model_gate: Mutex<Option<Arc<Notify>>>,
    #[cfg(test)]
    set_model_error: Mutex<Option<&'static str>>,
}

#[cfg_attr(not(test), allow(dead_code))]
impl MockStructuredBackend {
    pub(crate) fn new(
        generation: u64,
        session_id: impl Into<String>,
        start_rpc_id: u64,
        turn_delay: Duration,
        sink: Option<Arc<dyn StructuredEventSink>>,
    ) -> Arc<Self> {
        let (exited_tx, exited_rx) = watch::channel(false);
        Arc::new(Self {
            generation,
            session_id: session_id.into(),
            supports_images: AtomicBool::new(false),
            next_rpc_id: AtomicU64::new(start_rpc_id),
            alive: AtomicBool::new(true),
            paused: AtomicBool::new(false),
            #[cfg(test)]
            resume_returns_false: AtomicBool::new(false),
            cancel_count: AtomicU64::new(0),
            turn_delay,
            cleanup_status: CleanupStatus::Confirmed,
            gate: Arc::new(Mutex::new(StructuredTurnGate::default())),
            cancel_notify: Arc::new(Notify::new()),
            exited_tx,
            exited_rx,
            sink,
            submitted: Mutex::new(Vec::new()),
            current_model: Mutex::new("mock-default".to_owned()),
            #[cfg(test)]
            set_model_gate: Mutex::new(None),
            #[cfg(test)]
            set_model_error: Mutex::new(None),
        })
    }

    #[cfg(test)]
    pub(crate) fn set_model_gate(&self, gate: Option<Arc<Notify>>) {
        *lock_gate(&self.set_model_gate) = gate;
    }

    #[cfg(test)]
    pub(crate) fn set_model_error(&self, code: Option<&'static str>) {
        *lock_gate(&self.set_model_error) = code;
    }

    #[cfg(test)]
    pub(crate) fn set_supports_images(&self, supported: bool) {
        self.supports_images.store(supported, Ordering::Release);
    }

    pub(crate) fn current_model(&self) -> String {
        lock_gate(&self.current_model).clone()
    }

    pub(crate) fn with_cleanup_status(mut self, status: CleanupStatus) -> Self {
        self.cleanup_status = status;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_resume_returns_false(self) -> Self {
        self.resume_returns_false.store(true, Ordering::Release);
        self
    }

    pub(crate) fn submitted_turns(&self) -> Vec<SubmitTurn> {
        lock_gate(&self.submitted).clone()
    }

    pub(crate) fn simulate_crash(&self) {
        self.alive.store(false, Ordering::Release);
        if let Some(sink) = &self.sink {
            sink.emit(StructuredEvent::SessionClosed {
                code: "acp_unavailable",
                detail: "mock session crashed".to_owned(),
            });
        }
        let _ = self.exited_tx.send_replace(true);
    }

    pub(crate) fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn cancel_count(&self) -> u64 {
        self.cancel_count.load(Ordering::Acquire)
    }
}

impl StructuredBackend for MockStructuredBackend {
    fn generation(&self) -> u64 {
        self.generation
    }

    fn pid(&self) -> i64 {
        0
    }

    fn session_id(&self) -> &str {
        &self.session_id
    }

    fn supports_images(&self) -> bool {
        self.supports_images.load(Ordering::Acquire)
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire) && !*self.exited_rx.borrow()
    }

    fn exited(&self) -> watch::Receiver<bool> {
        self.exited_rx.clone()
    }

    fn allocate_turn_seq(&self) -> u64 {
        self.next_rpc_id.fetch_add(1, Ordering::AcqRel)
    }

    fn register_turn(&self, rpc_id: u64) {
        lock_gate(&self.gate).register(rpc_id);
    }

    fn unregister_turn(&self, rpc_id: u64) {
        lock_gate(&self.gate).unregister(rpc_id);
    }

    fn submit_turn(
        &self,
        req: SubmitTurn,
    ) -> Pin<Box<dyn Future<Output = TurnOutcome> + Send + '_>> {
        Box::pin(async move {
            if !self.is_alive() {
                return TurnOutcome::Indeterminate {
                    code: "acp_unavailable",
                    detail: "mock session closed before submit".to_owned(),
                };
            }
            lock_gate(&self.submitted).push(req.clone());
            if lock_gate(&self.gate).take_cancel(req.rpc_id) {
                lock_gate(&self.gate).unregister(req.rpc_id);
                let outcome = TurnOutcome::Cancelled;
                if let Some(sink) = &self.sink {
                    sink.emit(StructuredEvent::TurnCompleted {
                        turn_id: req.turn_id,
                        outcome: outcome.clone(),
                    });
                }
                return outcome;
            }
            if let Some(sink) = &self.sink {
                sink.emit(StructuredEvent::ToolStatus {
                    turn_id: req.turn_id.clone(),
                    tool_call_id: format!("mock-tc-{}", req.rpc_id),
                    kind: "execute".to_owned(),
                    title: "MockTool".to_owned(),
                    status: "completed".to_owned(),
                    detail: String::new(),
                });
                sink.emit(StructuredEvent::TextDelta {
                    turn_id: req.turn_id.clone(),
                    text: format!("MOCK:{:?}:{}", req.origin, req.text),
                });
            }
            if !self.turn_delay.is_zero() {
                let mut exited = self.exited_rx.clone();
                let outcome = tokio::select! {
                    () = tokio::time::sleep(self.turn_delay) => TurnOutcome::Completed {
                        stop_reason: "end_turn".to_owned(),
                        usage: None,
                    },
                    () = self.cancel_notify.notified() => {
                        if lock_gate(&self.gate).take_cancel(req.rpc_id) {
                            TurnOutcome::Cancelled
                        } else {
                            TurnOutcome::Completed {
                                stop_reason: "end_turn".to_owned(),
                                usage: None,
                            }
                        }
                    }
                    _ = exited.wait_for(|e| *e) => TurnOutcome::Indeterminate {
                        code: "acp_unavailable",
                        detail: "mock session closed mid-turn".to_owned(),
                    },
                };
                lock_gate(&self.gate).unregister(req.rpc_id);
                if let Some(sink) = &self.sink {
                    sink.emit(StructuredEvent::TurnCompleted {
                        turn_id: req.turn_id,
                        outcome: outcome.clone(),
                    });
                }
                return outcome;
            }
            lock_gate(&self.gate).unregister(req.rpc_id);
            let outcome = TurnOutcome::Completed {
                stop_reason: "end_turn".to_owned(),
                usage: None,
            };
            if let Some(sink) = &self.sink {
                sink.emit(StructuredEvent::TurnCompleted {
                    turn_id: req.turn_id,
                    outcome: outcome.clone(),
                });
            }
            outcome
        })
    }

    fn cancel_turn(&self, expected_gen: u64, target_rpc_id: u64) -> bool {
        if self.generation != expected_gen {
            return false;
        }
        let accepted = lock_gate(&self.gate).request_cancel(target_rpc_id);
        if accepted {
            self.cancel_count.fetch_add(1, Ordering::AcqRel);
            self.cancel_notify.notify_one();
        }
        accepted
    }

    fn set_model(
        &self,
        model_id: String,
    ) -> Pin<Box<dyn Future<Output = Result<String, TransportError>> + Send + '_>> {
        Box::pin(async move {
            #[cfg(test)]
            {
                let gate = lock_gate(&self.set_model_gate).clone();
                if let Some(notify) = gate {
                    notify.notified().await;
                }
                if let Some(err_code) = *lock_gate(&self.set_model_error) {
                    return Err(crate::util::coded(err_code));
                }
            }
            if !self.is_alive() {
                return Err(crate::util::coded("acp_unavailable"));
            }
            sanctuary_wire::validate_acp_model_id(&model_id)
                .map_err(crate::util::coded)?;
            *lock_gate(&self.current_model) = model_id.clone();
            if let Some(sink) = &self.sink {
                sink.emit_for_gen(
                    self.generation,
                    StructuredEvent::ModelChanged {
                        current_model: model_id.clone(),
                        available_models: Vec::new(),
                    },
                );
            }
            Ok(model_id)
        })
    }

    fn pause_group(&self) -> Result<bool, TransportError> {
        if !self.is_alive() {
            return Ok(false);
        }
        self.paused.store(true, Ordering::Release);
        Ok(true)
    }

    fn resume_group(&self) -> Result<bool, TransportError> {
        #[cfg(test)]
        if self.resume_returns_false.load(Ordering::Acquire) {
            return Ok(false);
        }
        if !self.is_alive() {
            return Ok(false);
        }
        self.paused.store(false, Ordering::Release);
        Ok(true)
    }

    fn stop_graceful(
        &self,
        _grace: Duration,
    ) -> Pin<Box<dyn Future<Output = CleanupStatus> + Send + '_>> {
        Box::pin(async move {
            self.alive.store(false, Ordering::Release);
            let _ = self.exited_tx.send_replace(true);
            self.cleanup_status
        })
    }

    fn force_kill_and_reap(
        &self,
    ) -> Pin<Box<dyn Future<Output = CleanupStatus> + Send + '_>> {
        Box::pin(async move {
            self.alive.store(false, Ordering::Release);
            let _ = self.exited_tx.send_replace(true);
            self.cleanup_status
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct RecordingSink(Mutex<Vec<StructuredEvent>>);

    impl StructuredEventSink for RecordingSink {
        fn emit(&self, event: StructuredEvent) {
            lock_gate(&self.0).push(event);
        }
    }

    #[tokio::test]
    async fn mock_driver_enforces_generation_bound_reused_rpc_id_cancellation() {
        let sink = Arc::new(RecordingSink(Mutex::new(Vec::new())));
        let gen1 = MockStructuredBackend::new(1, "mock-s1", 3, Duration::ZERO, Some(sink.clone()));
        let rpc1 = gen1.allocate_turn_seq();
        assert_eq!(rpc1, 3);
        gen1.register_turn(rpc1);
        let out1 = gen1
            .submit_turn(SubmitTurn {
                turn_id: "t-1-3".to_owned(),
                rpc_id: rpc1,
                origin: TurnOrigin::External,
                source: "enqueue".to_owned(),
                text: "first".to_owned(),
                images: Vec::new(),
            })
            .await;
        assert_eq!(
            out1,
            TurnOutcome::Completed {
                stop_reason: "end_turn".to_owned(),
                usage: None,
            }
        );

        // Gen 2 reuses the EXACT same `rpc_id == 3`!
        let gen2 = MockStructuredBackend::new(
            2,
            "mock-s2",
            3,
            Duration::from_millis(60),
            Some(sink.clone()),
        );
        let rpc2 = gen2.allocate_turn_seq();
        assert_eq!(rpc2, 3, "gen2 must reuse exact rpc_id=3");

        // Unregistered future RPC ID cancel MUST be rejected and NOT pre-cancel future turn!
        assert!(!gen2.cancel_turn(2, 3));
        assert!(!gen2.cancel_turn(2, 99));

        // Register gen2 rpc_id=3, then fire delayed gen1 cancel `(gen=1, rpc=3)` -> MUST be rejected!
        gen2.register_turn(rpc2);
        assert!(
            !gen2.cancel_turn(1, 3),
            "delayed generation-1 cancel must NOT cancel generation-2 reused rpc_id=3"
        );
        let out2 = gen2
            .submit_turn(SubmitTurn {
                turn_id: "t-2-3".to_owned(),
                rpc_id: rpc2,
                origin: TurnOrigin::Human,
                source: "human".to_owned(),
                text: "second".to_owned(),
                images: Vec::new(),
            })
            .await;
        assert_eq!(
            out2,
            TurnOutcome::Completed {
                stop_reason: "end_turn".to_owned(),
                usage: None,
            }
        );

        // Registered gen2 early cancel BEFORE `submit_turn` MUST cancel immediately without executing!
        let rpc3 = gen2.allocate_turn_seq();
        gen2.register_turn(rpc3);
        assert!(gen2.cancel_turn(2, rpc3));
        let out3 = gen2
            .submit_turn(SubmitTurn {
                turn_id: "t-2-4".to_owned(),
                rpc_id: rpc3,
                origin: TurnOrigin::External,
                source: "enqueue".to_owned(),
                text: "cancelled-early".to_owned(),
                images: Vec::new(),
            })
            .await;
        assert_eq!(out3, TurnOutcome::Cancelled);
        assert_eq!(gen2.submitted_turns().len(), 2);

        // Verify pause/resume tracking and mid-turn crash -> `Indeterminate` + `SessionClosed`.
        assert!(!gen2.is_paused());
        assert_eq!(gen2.pause_group().ok(), Some(true));
        assert!(gen2.is_paused());
        assert!(gen2.resume_group().is_ok());
        assert!(!gen2.is_paused());

        let gen3 = MockStructuredBackend::new(
            3,
            "mock-s3",
            3,
            Duration::from_secs(5),
            Some(sink.clone()),
        );
        let rpc_crash = gen3.allocate_turn_seq();
        gen3.register_turn(rpc_crash);
        let crash_clone = Arc::clone(&gen3);
        let crash_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            crash_clone.simulate_crash();
        });
        let out_crash = gen3
            .submit_turn(SubmitTurn {
                turn_id: "t-3-3".to_owned(),
                rpc_id: rpc_crash,
                origin: TurnOrigin::External,
                source: "enqueue".to_owned(),
                text: "crash-mid-turn".to_owned(),
                images: Vec::new(),
            })
            .await;
        let _ = crash_task.await;
        assert!(matches!(out_crash, TurnOutcome::Indeterminate { .. }));
        assert!(!gen3.is_alive());

        // Verify normalized events emitted through the trait seam (TextDelta, ToolStatus,
        // TurnCompleted, SessionClosed).
        let events = lock_gate(&sink.0).clone();
        assert!(events
            .iter()
            .any(|e| matches!(e, StructuredEvent::TextDelta { text, .. } if text == "MOCK:Human:second")));
        assert!(events
            .iter()
            .any(|e| matches!(e, StructuredEvent::ToolStatus { title, .. } if title == "MockTool")));
        assert!(events
            .iter()
            .any(|e| matches!(e, StructuredEvent::TurnCompleted { outcome: TurnOutcome::Cancelled, .. })));
        assert!(events
            .iter()
            .any(|e| matches!(e, StructuredEvent::SessionClosed { code: "acp_unavailable", .. })));

        // Exercise `StructuredDriverKind::Mock` through the generic factory seam.
        assert!(validate_structured_command(StructuredDriverKind::Mock, "").is_ok());
        let (_shut_tx, shut_rx) = watch::channel(false);
        let spawned_mock = spawn_structured_backend(
            StructuredDriverKind::Mock,
            StructuredSpawnSpec {
                generation: 9,
                raw_cmd: String::new(),
                workdir: PathBuf::from("."),
                execution: "mock-factory".to_owned(),
                home_dir: None,
                self_token: None,
                resume_session_id: None,
                fresh_session: true,
                sink,
                on_log: Arc::new(|_| {}),
                on_permission_declined: Arc::new(|_| {}),
                register_candidate: Arc::new(|_| {}),
                host_shutdown: shut_rx,
                handshake_timeout: Duration::from_secs(1),
                cancel_grace: Duration::from_secs(1),
            },
        )
        .await;
        assert!(spawned_mock.is_ok_and(|b| b.generation() == 9 && b.session_id() == "mock-sess-9"));
    }
}
