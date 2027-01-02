//! `host.sock` / TLS 1.3 control server (`HS-RSHELL-004`): peer ACL, 32-slot
//! RPC semaphore (released before streaming `wait`/`attach`), closed 26-op
//! dispatch, Tier-1 two-phase `wait`, native PTY `attach`, and `run_host`.

use crate::{
    HostConfig, TransportError,
    host::{DeliveryClaimToken, Host, Interactive, WaitClaim},
    ipc::{self, AuthenticatedIo, BoxIo, ListenAcl},
    media_custody::{
        ActiveUploadIo, CleanupOutcome, SPOOL_TEARDOWN_BUDGET, recv_or_close_drain, spawn_spool_io,
    },
    pty::{
        BracketedPasteTracker, contains_full_screen_clear, ensure_replay_bracketed_paste,
        normalize_attach_replay,
    },
    util::coded,
};
use sanctuary_store::StoreError;
use sanctuary_wire::{
    AcpAttachEvent, AcpMediaAbort, AcpMediaBegin, AcpMediaChunk, AcpMediaEnd,
    AcpPromoteQueuedSubmit, AcpPromptSubmit, AcpSetModelSubmit, AskRefusalCode, AskResponse,
    AttachFrame, ControlOp, GoBytes, GoSlice, MAX_ACP_TURN_IMAGES, MAX_CONCURRENT_RPC,
    MAX_FRAME_BYTES, Request, Response, State, WaitAck, WireAccessMode, WireInteractiveBackend,
    WireMode, encode_acp_attach_frame, validate_acp_media_id, validate_acp_model_id,
    validate_acp_req_id, validate_acp_upload_id,
};
use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt, BufReader, ReadHalf},
    net::{TcpListener, UnixListener},
    sync::{
        Notify, OwnedSemaphorePermit, Semaphore, broadcast, broadcast::error::RecvError, mpsc,
        watch,
    },
    time::{Instant, sleep_until},
};

/// Tracks active streaming `wait` and `drain` connections independently of the
/// bounded RPC semaphore so orderly daemon shutdown waits for every stream to
/// settle its in-flight ACK or flush its terminal `"shutdown"` frame before the
/// process closes storage and exits.
#[derive(Default)]
pub(super) struct StreamTracker {
    active: AtomicUsize,
    idle: Notify,
}

struct StreamGuard {
    tracker: Arc<StreamTracker>,
}

impl StreamTracker {
    fn enter(self: &Arc<Self>) -> StreamGuard {
        self.active.fetch_add(1, Ordering::AcqRel);
        StreamGuard {
            tracker: Arc::clone(self),
        }
    }

    #[cfg(test)]
    fn active_count(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    async fn wait_idle(&self) {
        loop {
            let notified = self.idle.notified();
            if self.active.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        if self.tracker.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.tracker.idle.notify_waiters();
        }
    }
}

const ATTACH_CHUNK: usize = 32 * 1024;
const ATTACH_QUEUE_FRAMES: usize = 64;
const ATTACH_CLOSE_TIMEOUT: Duration = Duration::from_millis(250);
const ATTACH_WRITE_TIMEOUT_DEFAULT: Duration = Duration::from_secs(30);
const RESIZE_SETTLE_MAX: Duration = Duration::from_millis(80);
const RESIZE_SETTLE_QUIET: Duration = Duration::from_millis(15);
const RESIZE_SETTLE_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_WAIT: Duration = Duration::from_secs(24 * 60 * 60);

fn io_timeout(host: &Host) -> Duration {
    if host.cfg.io_timeout.is_zero() {
        Duration::from_secs(5)
    } else {
        host.cfg.io_timeout
    }
}

fn attach_write_timeout(host: &Host) -> Duration {
    if host.cfg.attach_write_timeout.is_zero() {
        io_timeout(host).max(ATTACH_WRITE_TIMEOUT_DEFAULT)
    } else {
        host.cfg.attach_write_timeout
    }
}

pub(crate) fn error_code(e: &TransportError) -> String {
    match e {
        TransportError::Coded { code, message } if message.starts_with(&format!("{code}:")) => {
            message.clone()
        }
        other => other.code().to_owned(),
    }
}

fn response(code: impl Into<String>, state: State) -> Response {
    Response {
        code: code.into(),
        state,
        ..Response::default()
    }
}

/// Trims `resp.runner.data` so an `observe` `Response` is guaranteed to encode
/// within `MAX_FRAME_BYTES` (avoiding `frame_too_large` -> socket EOF ->
/// `host_response_unknown`).
///
/// - Native interactive replay (`keep_tail == true`): retains the newest UTF-8-
///   aligned tail of `session.replay()`.
/// - Headless `output_log` (`keep_tail == false`): retains the longest prefix
///   from `start_offset`, setting `offset = start_offset + taken` and
///   `at_tail = false` so callers can stream incrementally.
pub(crate) fn bound_observe_response(
    mut resp: Response,
    keep_tail: bool,
    start_offset: i64,
) -> Response {
    resp = bound_response(resp);
    if ipc::encode(&resp).is_ok() {
        return resp;
    }
    let Some(runner) = resp.runner.as_mut() else {
        return resp;
    };
    let raw = std::mem::take(&mut runner.data).0.unwrap_or_default();
    if raw.is_empty() {
        return resp;
    }
    if !keep_tail {
        runner.at_tail = false;
    }
    let base_len = match ipc::encode(&resp) {
        Ok(frame) => frame.len(),
        Err(_) => {
            resp.state = crate::host::compact_wait_offer_state(
                &resp.state,
                usize::try_from(resp.state.wait_subscribers).unwrap_or(0),
                resp.state.background_work,
            );
            match ipc::encode(&resp) {
                Ok(frame) => frame.len(),
                Err(_) => return resp,
            }
        }
    };
    // Leave small margin for `offset` digit changes and base64 padding.
    let avail_b64 = MAX_FRAME_BYTES.saturating_sub(base_len.saturating_add(32));
    let mut cap = (avail_b64 / 4).saturating_mul(3).min(raw.len());
    loop {
        let slice = if keep_tail {
            let mut from = raw.len().saturating_sub(cap);
            while from < raw.len() && (raw[from] & 0xc0) == 0x80 {
                from += 1;
            }
            &raw[from..]
        } else {
            &raw[..cap]
        };
        if let Some(r) = resp.runner.as_mut() {
            r.data = GoBytes::from(slice.to_vec());
            if !keep_tail {
                r.offset = start_offset.saturating_add(i64::try_from(slice.len()).unwrap_or(0));
                r.at_tail = slice.len() == raw.len();
            }
        }
        if ipc::encode(&resp).is_ok() || cap == 0 {
            return resp;
        }
        cap = cap.saturating_sub(256);
    }
}

fn bound_response(mut resp: Response) -> Response {
    if ipc::encode(&resp).is_ok() {
        return resp;
    }
    if resp.state.program_status.is_some() {
        resp.state.program_status = None;
        if ipc::encode(&resp).is_ok() {
            return resp;
        }
    }
    if !resp.state.ingress.is_empty() {
        resp.state.ingress = GoSlice::default();
    }
    resp
}

async fn send<W: AsyncWrite + Unpin, T: serde::Serialize>(
    w: &mut W,
    value: &T,
    timeout: Duration,
) -> bool {
    matches!(
        tokio::time::timeout(timeout, ipc::write_frame(w, value)).await,
        Ok(Ok(()))
    )
}

async fn send_raw<W: AsyncWrite + Unpin>(w: &mut W, frame: &[u8], timeout: Duration) -> bool {
    matches!(
        tokio::time::timeout(timeout, async {
            w.write_all(frame).await?;
            w.flush().await
        })
        .await,
        Ok(Ok(()))
    )
}

async fn send_bounded_response<W: AsyncWrite + Unpin>(
    w: &mut W,
    resp: Response,
    timeout: Duration,
) -> bool {
    let resp = bound_response(resp);
    send(w, &resp, timeout).await
}

async fn send_attach<W: AsyncWrite + Unpin, T: serde::Serialize>(
    w: &mut W,
    value: &T,
    timeout: Duration,
) -> Result<(), &'static str> {
    match tokio::time::timeout(timeout, ipc::write_frame(w, value)).await {
        Ok(Ok(())) => Ok(()),
        Err(_) => Err("send_timeout"),
        Ok(Err(_)) => Err("eof"),
    }
}

fn resolve_consumer_auth(
    req: &Request,
    peer: ipc::VerifiedPeer,
) -> Result<Option<crate::host::ConsumerAuth>, &'static str> {
    if req.consumer_id.is_empty() {
        return Ok(None);
    }
    if !sanctuary_wire::is_scalar(&req.consumer_id) {
        return Err("invalid_request");
    }
    let Some(peer_pid) = peer.same_uid_pid() else {
        return Err("peer_refused");
    };
    Ok(Some(crate::host::ConsumerAuth {
        consumer_id: req.consumer_id.clone(),
        peer_pid,
        expected_session_id: req.expected_session_id.clone(),
    }))
}

/// Closed 34-op dispatch for non-streaming requests.
pub(crate) async fn execute(
    host: &Arc<Host>,
    req: &Request,
    peer: ipc::VerifiedPeer,
) -> Response {
    let state = host.snapshot();
    let Some(op) = req.parsed_op() else {
        return response("unsupported_operation", state);
    };
    let read_only = matches!(
        op,
        ControlOp::Status
            | ControlOp::Observe
            | ControlOp::GoalStatus
            | ControlOp::HookList
            | ControlOp::ReminderList
            | ControlOp::ModelStatus
    );
    let consumer_op = matches!(
        op,
        ControlOp::ConsumerAcquire
            | ControlOp::ConsumerReconcile
            | ControlOp::ConsumerComplete
            | ControlOp::ConsumerRelease
    );
    if consumer_op {
        if host.is_shutting_down() {
            return response("host_unavailable", state);
        }
        let Some(peer_pid) = peer.same_uid_pid() else {
            return response("peer_refused", state);
        };
        let code = match op {
            ControlOp::ConsumerAcquire => match host.op_consumer_acquire(req, peer_pid).await {
                Ok(()) => "ok".to_owned(),
                Err(e) => error_code(&e),
            },
            ControlOp::ConsumerReconcile => match host.op_consumer_reconcile(req, peer_pid) {
                Ok(true) => "acked".to_owned(),
                Ok(false) => "unacked".to_owned(),
                Err(e) => error_code(&e),
            },
            ControlOp::ConsumerComplete => match host.op_consumer_complete(req, peer_pid) {
                Ok(()) => "ok".to_owned(),
                Err(e) => error_code(&e),
            },
            ControlOp::ConsumerRelease => match host.op_consumer_release(req, peer_pid) {
                Ok(()) => "ok".to_owned(),
                Err(e) => error_code(&e),
            },
            _ => "unsupported_operation".to_owned(),
        };
        return response(code, host.snapshot());
    }
    if !read_only && (req.execution != state.execution || req.epoch != state.epoch) {
        return response("stale_session", state);
    }
    if !read_only && host.is_shutting_down() {
        return response("host_unavailable", state);
    }
    let mut runner = None;
    let mut observe_bounds = None;
    let mut interrupted = Vec::new();
    let result: Result<(), TransportError> = match op {
        ControlOp::Status => {
            host.refresh_startup_attachments();
            Ok(())
        }
        ControlOp::GoalStatus
        | ControlOp::HookList
        | ControlOp::ReminderList
        | ControlOp::ModelStatus => Ok(()),
        ControlOp::Observe => {
            let (obs, is_native, start) = host.op_observe(req.offset);
            runner = Some(obs);
            observe_bounds = Some((is_native, start));
            Ok(())
        }
        ControlOp::Enqueue => host.op_enqueue(req).await.map(|p| interrupted = p),
        ControlOp::Hold => host.op_fence(false).await,
        ControlOp::Release => host.op_fence(true).await,
        ControlOp::Stop => match host
            .op_stop_for_target(
                &req.mode,
                &req.interactive_backend,
                req.require_stop_target_check,
            )
            .await
        {
            Ok(r) => {
                let stopped = r.code == "stopped";
                runner = Some(r);
                if stopped {
                    Ok(())
                } else {
                    Err(coded("stop_unknown"))
                }
            }
            Err(err)
                if matches!(
                    err.code(),
                    "acp_cleanup_failed" | "reconciliation_required" | "invalid_request"
                ) =>
            {
                Err(err)
            }
            Err(_) => Err(coded("stop_unknown")),
        },
        ControlOp::GoalSet => host.op_goal_set_at(req, Some((req.execution.as_str(), req.epoch))),
        ControlOp::GoalClear => {
            host.op_goal_clear_at(req, Some((req.execution.as_str(), req.epoch)))
        }
        ControlOp::GoalAdvance => {
            host.op_goal_advance_at(req, Some((req.execution.as_str(), req.epoch)))
                .await
        }
        ControlOp::GoalPause => {
            host.op_goal_pause_at(req, Some((req.execution.as_str(), req.epoch)))
        }
        ControlOp::GoalResume => {
            host.op_goal_resume_at(req, Some((req.execution.as_str(), req.epoch)))
        }
        ControlOp::SwitchMode => host.op_switch_mode_at(req, Some(req.epoch)).await,
        ControlOp::HookAdd => host.op_hook_add(req),
        ControlOp::HookRemove => host.op_hook_remove(&req.hook_id),
        ControlOp::HookClear => host.op_hook_clear(),
        ControlOp::ReminderAdd => host.op_reminder_add(req),
        ControlOp::ReminderRemove => host.op_reminder_remove(&req.reminder_id),
        ControlOp::ReminderClear => host.op_reminder_clear(),
        ControlOp::ModelSet => host.op_model_set(req.model_ctrl.as_ref()),
        ControlOp::ModelRevert => host.op_model_revert(),
        ControlOp::Freeze => host.op_freeze_at(&req.reason, Some(req.epoch)).await,
        ControlOp::Unfreeze => host.op_unfreeze_at(Some(req.epoch)).await,
        ControlOp::EnqueueAsk
        | ControlOp::Wait
        | ControlOp::Drain
        | ControlOp::Attach
        | ControlOp::ConsumerAcquire
        | ControlOp::ConsumerReconcile
        | ControlOp::ConsumerComplete
        | ControlOp::ConsumerRelease => Err(coded("unsupported_operation")),
    };
    let code = match result {
        Ok(()) => "ok".to_owned(),
        Err(e) => error_code(&e),
    };
    let resp = Response {
        code,
        state: host.snapshot(),
        runner,
        wait_delivery: None,
        interrupted_pids: if interrupted.is_empty() {
            GoSlice::default()
        } else {
            GoSlice::from(interrupted)
        },
        tls_host_public_key: if matches!(op, ControlOp::Status) {
            host.tls_host_public_key()
        } else {
            None
        },
    };
    if let Some((is_native, start)) = observe_bounds {
        bound_observe_response(resp, is_native, start)
    } else {
        resp
    }
}

pub(crate) fn ask_refusal_code(err: &TransportError) -> AskRefusalCode {
    match err.code() {
        "ask_unauthorized" => AskRefusalCode::AskUnauthorized,
        "peer_refused" => AskRefusalCode::PeerRefused,
        "access_locked" => AskRefusalCode::AccessLocked,
        "execution_mismatch" => AskRefusalCode::ExecutionMismatch,
        "invalid_request" => AskRefusalCode::InvalidRequest,
        "invalid_execution" => AskRefusalCode::InvalidExecution,
        "empty_prompt" => AskRefusalCode::EmptyPrompt,
        "payload_too_large" => AskRefusalCode::PayloadTooLarge,
        "invalid_notice" => AskRefusalCode::InvalidNotice,
        "invalid_frame" => AskRefusalCode::InvalidFrame,
        "frame_too_large" => AskRefusalCode::FrameTooLarge,
        "input_guard_blocked" => AskRefusalCode::InputGuardBlocked,
        "security_stopped" => AskRefusalCode::SecurityStopped,
        "session_stopped" => AskRefusalCode::SessionStopped,
        "queue_capacity_exceeded" => AskRefusalCode::QueueCapacityExceeded,
        "state_capacity_exceeded" => AskRefusalCode::StateCapacityExceeded,
        "adapter_input_refused" => AskRefusalCode::AdapterInputRefused,
        "request_conflict" => AskRefusalCode::RequestConflict,
        "sequence_exhausted" => AskRefusalCode::SequenceExhausted,
        "state_update_unknown" => AskRefusalCode::StateUpdateUnknown,
        _ => AskRefusalCode::HostUnavailable,
    }
}

/// Evaluates `ControlOp::EnqueueAsk` strictly on the restricted ack-only wire
/// contract (`HS-RSHELL-021`): checks peer auth FIRST (cross-UID fails closed
/// with `ask_unauthorized` before touching execution or state), never invokes
/// `host.snapshot()`, and returns strictly `AskResponse`.
pub(crate) fn serve_enqueue_ask_raw(
    host: &Host,
    raw_frame: &[u8],
    req: &Request,
    peer: ipc::VerifiedPeer,
    host_euid: u32,
) -> AskResponse {
    if !peer.is_same_uid_or_tls(host_euid) {
        return AskResponse::refused(AskRefusalCode::AskUnauthorized);
    }
    if host.is_shutting_down() {
        return AskResponse::refused(AskRefusalCode::HostUnavailable);
    }
    if let Err(code) = sanctuary_wire::validate_raw_ask_json(raw_frame) {
        return AskResponse::refused(match code {
            "invalid_frame" => AskRefusalCode::InvalidFrame,
            _ => AskRefusalCode::InvalidRequest,
        });
    }
    serve_enqueue_ask(host, req, peer, host_euid)
}

pub(crate) fn serve_enqueue_ask(
    host: &Host,
    req: &Request,
    peer: ipc::VerifiedPeer,
    host_euid: u32,
) -> AskResponse {
    if !peer.is_same_uid_or_tls(host_euid) {
        return AskResponse::refused(AskRefusalCode::AskUnauthorized);
    }
    if host.is_shutting_down() {
        return AskResponse::refused(AskRefusalCode::HostUnavailable);
    }
    match host.op_enqueue_ask(req, "ask") {
        Ok(correlation_id) => AskResponse::ok(correlation_id)
            .unwrap_or_else(|_| AskResponse::refused(AskRefusalCode::HostUnavailable)),
        Err(err) => AskResponse::refused(ask_refusal_code(&err)),
    }
}

/// One control connection (UDS after peer ACL, or authenticated TLS).
pub(super) async fn handle(
    host: Arc<Host>,
    io: AuthenticatedIo,
    permit: OwnedSemaphorePermit,
    wait_streams: Arc<StreamTracker>,
) {
    Box::pin(handle_with_euid(
        host,
        io,
        permit,
        wait_streams,
        nix::unistd::geteuid().as_raw(),
    ))
    .await;
}

pub(super) async fn handle_with_euid(
    host: Arc<Host>,
    io: AuthenticatedIo,
    permit: OwnedSemaphorePermit,
    wait_streams: Arc<StreamTracker>,
    host_euid: u32,
) {
    let timeout = io_timeout(&host);
    let (stream, peer) = io.into_parts();
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::with_capacity(MAX_FRAME_BYTES, r);
    let frame = match tokio::time::timeout(timeout, ipc::read_frame(&mut reader)).await {
        Ok(Ok(Some(frame))) => frame,
        Ok(Err(e)) => {
            send(&mut w, &AskResponse::refused(ask_refusal_code(&e)), timeout).await;
            return;
        }
        _ => return,
    };
    let req: Request = match ipc::decode_request(&frame) {
        Ok(req) => req,
        Err(_) => {
            send(
                &mut w,
                &AskResponse::refused(AskRefusalCode::InvalidFrame),
                timeout,
            )
            .await;
            return;
        }
    };
    match req.parsed_op() {
        Some(ControlOp::EnqueueAsk) => {
            let resp = serve_enqueue_ask_raw(&host, &frame, &req, peer, host_euid);
            send(&mut w, &resp, timeout).await;
            drop(permit);
        }
        Some(ControlOp::Wait) => {
            let _stream_guard = wait_streams.enter();
            drop(permit);
            serve_wait(host, reader, w, req, peer).await;
        }
        Some(ControlOp::Drain) => {
            let _stream_guard = wait_streams.enter();
            drop(permit);
            serve_drain(host, reader, w, req, peer).await;
        }
        Some(ControlOp::Attach) => {
            let _stream_guard = wait_streams.enter();
            drop(permit);
            serve_attach(host, reader, w, req).await;
        }
        _ => {
            let resp = execute(&host, &req, peer).await;
            send_bounded_response(&mut w, resp, timeout).await;
            drop(permit);
        }
    }
}

struct WaiterGuard {
    host: Arc<Host>,
    id: u64,
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        self.host.unregister_waiter(self.id);
    }
}

struct ClaimTokenGuard {
    host: Arc<Host>,
    token: Option<DeliveryClaimToken>,
}

impl ClaimTokenGuard {
    fn new(host: Arc<Host>, token: DeliveryClaimToken) -> Self {
        Self {
            host,
            token: Some(token),
        }
    }

    fn validate_handoff(&self, items: &[sanctuary_wire::InteractiveQueueItem]) -> bool {
        self.token
            .as_ref()
            .is_some_and(|tok| self.host.validate_wait_offer_handoff(tok, items))
    }

    fn ack_ex(
        mut self,
        delivery_id: &str,
        items: &[sanctuary_wire::InteractiveQueueItem],
        expected_epoch: u64,
        ack_item: Option<(&str, u64)>,
        consumer: Option<&crate::host::ConsumerAuth>,
    ) -> Result<(), TransportError> {
        let token = self.token.take().ok_or_else(|| coded("claim_not_owned"))?;
        self.host
            .ack_wait_ex(token, delivery_id, items, expected_epoch, ack_item, consumer)
    }
}

impl Drop for ClaimTokenGuard {
    fn drop(&mut self) {
        if let Some(token) = self.token.take() {
            self.host.release_claim(token);
        }
    }
}

fn spawn_frame_reader(
    mut reader: BufReader<ReadHalf<BoxIo>>,
) -> (mpsc::Receiver<Vec<u8>>, tokio::task::JoinHandle<()>) {
    let (tx, rx) = mpsc::channel(16);
    let task = tokio::spawn(async move {
        while let Ok(Some(frame)) = ipc::read_frame(&mut reader).await {
            if tx.send(frame).await.is_err() {
                break;
            }
        }
    });
    (rx, task)
}

fn spawn_attach_frame_reader(
    mut reader: BufReader<ReadHalf<BoxIo>>,
) -> (
    mpsc::Receiver<Result<Vec<u8>, &'static str>>,
    tokio::task::JoinHandle<()>,
) {
    let (tx, rx) = mpsc::channel(16);
    let task = tokio::spawn(async move {
        loop {
            match ipc::read_frame(&mut reader).await {
                Ok(Some(frame)) => {
                    if tx.send(Ok(frame)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    let _ = tx.send(Err("decode_err")).await;
                    break;
                }
            }
        }
    });
    (rx, task)
}

/// Nonblocking two-phase `drain`: immediately claims one bounded batch if
/// queued, requires `WaitAck` before removing claimed items, and returns
/// `"empty"` immediately when nothing is claimable.
async fn serve_drain<W: AsyncWrite + Unpin>(
    host: Arc<Host>,
    reader: BufReader<ReadHalf<BoxIo>>,
    mut w: W,
    req: Request,
    peer: ipc::VerifiedPeer,
) {
    let timeout = io_timeout(&host);
    let compact = host.compact_control_snapshot();
    if !req.execution.is_empty() && req.execution != compact.execution {
        send_bounded_response(&mut w, response("stale_session", compact), timeout).await;
        return;
    }
    if req.epoch > 0 && req.epoch != compact.epoch {
        send_bounded_response(&mut w, response("stale_session", compact), timeout).await;
        return;
    }
    if host.is_shutting_down() || host.is_poisoned() {
        send_bounded_response(&mut w, response("host_unavailable", compact), timeout).await;
        return;
    }
    let consumer = match resolve_consumer_auth(&req, peer) {
        Ok(c) => c,
        Err(code) => {
            send_bounded_response(&mut w, response(code, compact), timeout).await;
            return;
        }
    };
    let (delivery, offer_frame, claim_guard) = {
        let mut selected = None;
        for attempt in 0..2 {
            match host.claim_for_drain_with_options(req.wait_max_items, req.epoch, consumer.as_ref())
            {
                Ok(Some(offer)) => {
                    let guard = ClaimTokenGuard::new(host.clone(), offer.token);
                    if guard.validate_handoff(&offer.delivery.items) {
                        selected = Some((offer.delivery, offer.frame, guard));
                        break;
                    }
                    drop(guard);
                    host.drop_stale_unbound_unstuck_now();
                    if attempt == 1 {
                        send_bounded_response(
                            &mut w,
                            response("empty", host.compact_control_snapshot()),
                            timeout,
                        )
                        .await;
                        return;
                    }
                }
                Ok(None) => {
                    send_bounded_response(
                        &mut w,
                        response("empty", host.compact_control_snapshot()),
                        timeout,
                    )
                    .await;
                    return;
                }
                Err(code) => {
                    send_bounded_response(
                        &mut w,
                        response(code, host.compact_control_snapshot()),
                        timeout,
                    )
                    .await;
                    return;
                }
            }
        }
        let Some(triple) = selected else {
            send_bounded_response(
                &mut w,
                response("empty", host.compact_control_snapshot()),
                timeout,
            )
            .await;
            return;
        };
        triple
    };
    let (mut frames, reader_task) = spawn_frame_reader(reader);
    // Bound offer write + ACK receipt under ONE shared `io_timeout` deadline so
    // an active drain always settles strictly within shutdown's wait budget.
    let drain_deadline = tokio::time::Instant::now() + timeout;
    let remaining = drain_deadline.saturating_duration_since(tokio::time::Instant::now());
    if !send_raw(&mut w, &offer_frame, remaining).await {
        reader_task.abort();
        return;
    }
    if let Ok(Some(frame)) = tokio::time::timeout_at(drain_deadline, frames.recv()).await
        && let Ok(ack) = ipc::decode::<WaitAck>(&frame)
        && ack.delivery_id == delivery.delivery_id
    {
        let ack_item = (!ack.item_id.is_empty() || ack.item_rev > 0)
            .then_some((ack.item_id.as_str(), ack.item_rev));
        let code = match claim_guard.ack_ex(
            &delivery.delivery_id,
            &delivery.items,
            req.epoch,
            ack_item,
            consumer.as_ref(),
        ) {
            Ok(()) => "acked".to_owned(),
            Err(e) => error_code(&e),
        };
        send_bounded_response(&mut w, response(code, host.snapshot_without_media()), timeout).await;
    }
    reader_task.abort();
}

/// Tier-1 `wait`: deliver the queued interactive items, then require a
/// matching `WaitAck` before removing them. Unacked items are retained.
///
/// When `req.wait_stream` is `true`, emits an immediate `"armed"` frame after
/// waiter registration (before inspecting backlog) and stays registered across
/// ACKs to stream subsequent bounded batches until timeout, EOF, or shutdown.
async fn serve_wait<W: AsyncWrite + Unpin>(
    host: Arc<Host>,
    reader: BufReader<ReadHalf<BoxIo>>,
    mut w: W,
    req: Request,
    peer: ipc::VerifiedPeer,
) {
    let timeout = io_timeout(&host);
    let compact = host.compact_control_snapshot();
    if !req.execution.is_empty() && req.execution != compact.execution {
        send_bounded_response(&mut w, response("stale_session", compact), timeout).await;
        return;
    }
    if req.epoch > 0 && req.epoch != compact.epoch {
        send_bounded_response(&mut w, response("stale_session", compact), timeout).await;
        return;
    }
    let consumer = match resolve_consumer_auth(&req, peer) {
        Ok(c) => c,
        Err(code) => {
            send_bounded_response(&mut w, response(code, compact), timeout).await;
            return;
        }
    };
    if req.wait_max_items == Some(0) || (consumer.is_some() && req.wait_max_items != Some(1)) {
        send_bounded_response(&mut w, response("invalid_request", compact), timeout).await;
        return;
    }
    let (id, notify) = match host.register_waiter_ex(req.epoch, consumer.as_ref()) {
        Ok(v) => v,
        Err(e) => {
            send_bounded_response(
                &mut w,
                response(error_code(&e), host.compact_control_snapshot()),
                timeout,
            )
            .await;
            return;
        }
    };
    let _guard = WaiterGuard {
        host: host.clone(),
        id,
    };
    if req.wait_stream
        && !send_bounded_response(
            &mut w,
            response("armed", host.compact_control_snapshot()),
            timeout,
        )
        .await
    {
        return;
    }
    let (mut frames, reader_task) = spawn_frame_reader(reader);
    let deadline = (req.wait_timeout_ms > 0).then(|| {
        let ms = u64::try_from(req.wait_timeout_ms).unwrap_or(0);
        tokio::time::Instant::now() + Duration::from_millis(ms).min(MAX_WAIT)
    });
    let mut shutdown = host.shutdown_rx();
    let mut bypass_burst = false;
    let mut final_flush_used = false;
    let timeout_state = |h: &Host| {
        if req.wait_stream {
            h.compact_control_snapshot()
        } else {
            h.snapshot_without_media()
        }
    };
    loop {
        if *shutdown.borrow() {
            if req.wait_stream {
                send_bounded_response(
                    &mut w,
                    response("shutdown", host.compact_control_snapshot()),
                    timeout,
                )
                .await;
            }
            break;
        }
        let expired = deadline.is_some_and(|d| tokio::time::Instant::now() >= d);
        if expired {
            if final_flush_used {
                send_bounded_response(&mut w, response("timeout", timeout_state(&host)), timeout)
                    .await;
                break;
            }
            // Unified expiry path: regardless of which `select!` branch woke
            // first, attempt the final eligible coalesced claim exactly once
            // before sending the terminal `"timeout"` frame.
            final_flush_used = true;
            bypass_burst = true;
        }
        let claim = host.claim_for_wait_with_options(
            bypass_burst,
            req.wait_max_items,
            req.epoch,
            consumer.as_ref(),
        );
        let was_final_flush = bypass_burst;
        bypass_burst = false;
        let burst_until = match claim {
            WaitClaim::Offer(offer) => {
                let claim_guard = ClaimTokenGuard::new(host.clone(), offer.token);
                if !claim_guard.validate_handoff(&offer.delivery.items) {
                    drop(claim_guard);
                    host.drop_stale_unbound_unstuck_now();
                    continue;
                }
                let ack_timeout = deadline.map_or(timeout, |d| {
                    d.saturating_duration_since(tokio::time::Instant::now())
                        .max(Duration::from_millis(250))
                        .min(timeout)
                });
                if !send_raw(&mut w, &offer.frame, ack_timeout).await {
                    break;
                }
                let acked = match tokio::time::timeout(ack_timeout, frames.recv()).await {
                    Ok(Some(frame)) => match ipc::decode::<WaitAck>(&frame) {
                        Ok(ack) if ack.delivery_id == offer.delivery.delivery_id => {
                            let ack_item = (!ack.item_id.is_empty() || ack.item_rev > 0)
                                .then_some((ack.item_id.as_str(), ack.item_rev));
                            let code = match claim_guard.ack_ex(
                                &offer.delivery.delivery_id,
                                &offer.delivery.items,
                                req.epoch,
                                ack_item,
                                consumer.as_ref(),
                            ) {
                                Ok(()) => "acked".to_owned(),
                                Err(e) => error_code(&e),
                            };
                            let ok = code == "acked";
                            send_bounded_response(
                                &mut w,
                                response(code, host.snapshot_without_media()),
                                timeout,
                            )
                            .await
                                && ok
                        }
                        _ => false,
                    },
                    _ => false,
                };
                if !req.wait_stream || !acked {
                    break;
                }
                if was_final_flush {
                    send_bounded_response(
                        &mut w,
                        response("timeout", timeout_state(&host)),
                        timeout,
                    )
                    .await;
                    break;
                }
                continue;
            }
            WaitClaim::CoalescingUntil(until) => Some(tokio::time::Instant::from_std(until)),
            WaitClaim::Exhausted => {
                send_bounded_response(
                    &mut w,
                    response("sequence_exhausted", host.compact_control_snapshot()),
                    timeout,
                )
                .await;
                break;
            }
            WaitClaim::Refused(code) => {
                send_bounded_response(
                    &mut w,
                    response(code, host.compact_control_snapshot()),
                    timeout,
                )
                .await;
                break;
            }
            WaitClaim::None => {
                if was_final_flush {
                    send_bounded_response(
                        &mut w,
                        response("timeout", timeout_state(&host)),
                        timeout,
                    )
                    .await;
                    break;
                }
                None
            }
        };
        let caller_sleep = async {
            match deadline {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending().await,
            }
        };
        let burst_sleep = async {
            match burst_until {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = notify.notified() => {}
            () = burst_sleep => {}
            frame = frames.recv() => {
                if frame.is_none() {
                    break;
                }
            }
            () = caller_sleep => {}
            () = crate::util::until_true(&mut shutdown) => {
                if req.wait_stream {
                    send_bounded_response(
                        &mut w,
                        response("shutdown", host.compact_control_snapshot()),
                        timeout,
                    )
                    .await;
                }
                break;
            }
        }
    }
    reader_task.abort();
}

struct AttachGuard {
    host: Arc<Host>,
}

impl Drop for AttachGuard {
    fn drop(&mut self) {
        self.host.lock().attach_active = false;
    }
}

fn frame(kind: &str, data: Vec<u8>) -> AttachFrame {
    AttachFrame {
        kind: kind.to_owned(),
        data: if data.is_empty() {
            GoBytes::default()
        } else {
            GoBytes::from(data)
        },
        ..AttachFrame::default()
    }
}

async fn settle_resize_output(
    output: &mut broadcast::Receiver<Vec<u8>>,
    exited: &mut watch::Receiver<bool>,
    shutdown: &mut watch::Receiver<bool>,
) -> (Vec<u8>, Vec<u8>) {
    let mut post_resize = Vec::new();
    let deadline = Instant::now() + RESIZE_SETTLE_MAX;
    let mut next_deadline = deadline;
    loop {
        tokio::select! {
            biased;
            () = sleep_until(next_deadline) => break,
            out = output.recv() => match out {
                Ok(mut data) => {
                    let remaining = RESIZE_SETTLE_BYTES - post_resize.len();
                    if data.len() >= remaining {
                        let tail = data.split_off(remaining);
                        post_resize.extend(data);
                        return (post_resize, tail);
                    }
                    post_resize.extend(data);
                    next_deadline = deadline.min(Instant::now() + RESIZE_SETTLE_QUIET);
                }
                Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => break,
            },
            () = crate::util::until_true(exited) => break,
            () = crate::util::until_true(shutdown) => break,
        }
    }
    (post_resize, Vec::new())
}

/// Native PTY `attach`: replay, live output, input/resize/detach, exit.
async fn serve_attach<W: AsyncWrite + Unpin + Send + 'static>(
    host: Arc<Host>,
    reader: BufReader<ReadHalf<BoxIo>>,
    mut w: W,
    req: Request,
) {
    let timeout = io_timeout(&host);
    let write_timeout = attach_write_timeout(&host);
    let acp_v2 = req.attach_acp_v2;
    let state = host.snapshot_for_attach(acp_v2);
    let execution = state.execution.clone();
    if !req.execution.is_empty() && req.execution != state.execution {
        send(&mut w, &response("stale_session", state), timeout).await;
        return;
    }
    if let Err(err) = host.check_attach_admitted() {
        send(
            &mut w,
            &response(error_code(&err), host.snapshot_for_attach(acp_v2)),
            timeout,
        )
        .await;
        return;
    }
    if host.is_acp_backend() {
        serve_attach_acp(host, reader, w, req).await;
        return;
    }
    let Some(Interactive::Native(session)) = host.interactive() else {
        send(&mut w, &response("attach_unsupported", state), timeout).await;
        return;
    };
    let busy = {
        let mut inner = host.lock();
        let busy = inner.attach_active;
        inner.attach_active = true;
        busy
    };
    if busy {
        send(
            &mut w,
            &response("attach_in_use", host.snapshot_for_attach(acp_v2)),
            timeout,
        )
        .await;
        return;
    }
    let guard = AttachGuard { host: host.clone() };
    // Atomically snapshot replay, DECSET 2004 state, and subscribe BEFORE
    // resizing so the child's SIGWINCH redraw is captured in `output` without
    // any drop or duplication.
    let (replay, bracketed_paste_at_snapshot, mut output) = session.attach_snapshot();
    let resized = if req.attach_rows > 0 && req.attach_cols > 0 {
        let s = session.clone();
        let (rows, cols) = (req.attach_rows, req.attach_cols);
        match tokio::task::spawn_blocking(move || s.resize(rows, cols)).await {
            Ok(Ok(resized)) => resized,
            Ok(Err(e)) => {
                send(&mut w, &response(error_code(&e), host.snapshot()), timeout).await;
                return;
            }
            Err(_) => {
                send(&mut w, &response("resize_failed", host.snapshot()), timeout).await;
                return;
            }
        }
    } else {
        false
    };
    if let Err(reason) = send_attach(&mut w, &response("ok", host.snapshot()), write_timeout).await {
        drop(guard);
        host.append_host_log(&format!(
            "attach event=disconnected execution={execution} reason={reason}"
        ));
        return;
    }
    host.append_host_log(&format!(
        "attach event=attached execution={execution} rows={} cols={} resized={resized}",
        req.attach_rows, req.attach_cols
    ));
    let mut exited = session.exited();
    let mut shutdown = host.shutdown_rx();
    let (mut replay, post_resize, tail, live_bracketed_paste) = if resized {
        let (post_resize, tail) =
            settle_resize_output(&mut output, &mut exited, &mut shutdown).await;
        let mut live = BracketedPasteTracker::with_initial(bracketed_paste_at_snapshot);
        live.feed(&post_resize);
        live.feed(&tail);
        let live_bp = live.is_active();
        if contains_full_screen_clear(&post_resize) {
            (normalize_attach_replay(&post_resize), Vec::new(), tail, live_bp)
        } else {
            (normalize_attach_replay(&replay), post_resize, tail, live_bp)
        }
    } else {
        (
            normalize_attach_replay(&replay),
            Vec::new(),
            Vec::new(),
            bracketed_paste_at_snapshot,
        )
    };
    ensure_replay_bracketed_paste(&mut replay, &post_resize, &tail, live_bracketed_paste);
    let (out_tx, mut out_rx) = mpsc::channel::<AttachFrame>(ATTACH_QUEUE_FRAMES);
    let mut writer_task = tokio::spawn(async move {
        for data in [replay, post_resize, tail] {
            for chunk in data.chunks(ATTACH_CHUNK) {
                send_attach(&mut w, &frame("output", chunk.to_vec()), write_timeout).await?;
            }
        }
        while let Some(frame) = out_rx.recv().await {
            send_attach(&mut w, &frame, write_timeout).await?;
        }
        Ok::<(), &'static str>(())
    });
    let mut pending_out = VecDeque::with_capacity(ATTACH_QUEUE_FRAMES);
    let (mut frames, reader_task) = spawn_attach_frame_reader(reader);
    // Coalesce live resize bursts so at most ONE blocking resize/scan runs at
    // a time while `output.recv()` keeps pumping concurrently with zero stalls.
    let mut resize_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut pending_resize: Option<(u16, u16)> = None;
    let disconnect_reason = loop {
        let resize_done = async {
            match resize_task.as_mut() {
                Some(handle) => {
                    let _ = handle.await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            done = &mut writer_task => {
                break done.ok().and_then(Result::err).unwrap_or("eof");
            }
            permit = out_tx.reserve(), if !pending_out.is_empty() && !out_tx.is_closed() => {
                if let Ok(permit) = permit
                    && let Some(next) = pending_out.pop_front()
                {
                    permit.send(next);
                }
            }
            out = output.recv(), if pending_out.len() < ATTACH_QUEUE_FRAMES => match out {
                Ok(data) => pending_out.push_back(frame("output", data)),
                Err(RecvError::Lagged(skipped)) => {
                    host.append_host_log(&format!(
                        "attach event=lagged execution={execution} skipped={skipped}"
                    ));
                }
                Err(RecvError::Closed) => {
                    break "pty_closed";
                }
            },
            incoming = frames.recv() => {
                let raw = match incoming {
                    None => {
                        break "eof";
                    }
                    Some(Err(reason)) => {
                        break reason;
                    }
                    Some(Ok(raw)) => raw,
                };
                let Ok(f) = ipc::decode::<AttachFrame>(&raw) else {
                    break "decode_err";
                };
                match f.kind.as_str() {
                    "input" => {
                        if let Err(err) = host.check_attach_admitted() {
                            break match err.code() {
                                "security_stopped" => "security_stopped",
                                "session_stopped" => "shutdown",
                                "session_frozen" => "session_frozen",
                                "access_locked" => "access_locked",
                                _ => "attach_refused",
                            };
                        }
                        host.on_attach_input();
                        if let Err(err) = session.write_input(&f.data) {
                            if err.code() == "pty_write_stalled" {
                                // The session's rate-limited callback logs queue saturation.
                                continue;
                            }
                            break "write_input_err";
                        }
                    }
                    "resize" => {
                        if resize_task.is_none() {
                            let s = session.clone();
                            let (rows, cols) = (f.rows, f.cols);
                            resize_task = Some(tokio::task::spawn_blocking(move || {
                                let _ = s.resize(rows, cols);
                            }));
                        } else {
                            pending_resize = Some((f.rows, f.cols));
                        }
                    }
                    "detach" => {
                        break "detach";
                    }
                    _ => {
                        break "decode_err";
                    }
                }
            }
            () = resize_done => {
                resize_task = None;
                if let Some((rows, cols)) = pending_resize.take() {
                    let s = session.clone();
                    resize_task = Some(tokio::task::spawn_blocking(move || {
                        let _ = s.resize(rows, cols);
                    }));
                }
            }
            () = crate::util::until_true(&mut exited) => {
                break if host.snapshot().stop_requested || host.is_shutting_down() {
                    "shutdown"
                } else {
                    "child_exit"
                };
            }
            () = crate::util::until_true(&mut shutdown) => break "shutdown",
        }
    };
    reader_task.abort();
    drop(guard);
    host.append_host_log(&format!(
        "attach event=disconnected execution={execution} reason={disconnect_reason}"
    ));

    // For child_exit, preserve normal write_timeout so the live client receives
    // the child's final output burst and `exit` frame without truncation; keep
    // the short ATTACH_CLOSE_TIMEOUT grace strictly for detach/shutdown/stuck peers.
    let close_budget = if disconnect_reason == "child_exit" {
        write_timeout
    } else {
        ATTACH_CLOSE_TIMEOUT
    };
    let deadline = Instant::now() + close_budget;
    let finish = async {
        let kind = match disconnect_reason {
            "detach" => "detach",
            "shutdown" => "exit",
            "child_exit" => {
                for next in pending_out {
                    out_tx.send(next).await.ok()?;
                }
                loop {
                    match output.try_recv() {
                        Ok(data) => out_tx.send(frame("output", data)).await.ok()?,
                        Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
                        Err(_) => break,
                    }
                }
                "exit"
            }
            _ => return None,
        };
        out_tx.send(frame(kind, Vec::new())).await.ok()
    };
    let _ = tokio::time::timeout_at(deadline, finish).await;
    drop(out_tx);
    if !writer_task.is_finished()
        && tokio::time::timeout_at(deadline, &mut writer_task).await.is_err()
    {
        writer_task.abort();
        let _ = writer_task.await;
    }
}

/// Projects an `AcpAttachEvent` for the negotiated attach protocol (`DIR-259`).
/// Unnegotiated `SPEC-013` §3 v1 clients (`acp_v2 == false`) receive strictly
/// the v1 event enumeration (`replay_end`, `status`, `turn_start`,
/// `assistant_chunk`, `tool_call`, `turn_end`, `system_notice`, `prompt_ack`)
/// with additive v2 fields stripped.
fn project_acp_event_for_client(ev: AcpAttachEvent, acp_v2: bool) -> Option<AcpAttachEvent> {
    if acp_v2 {
        return Some(ev);
    }
    match ev {
        AcpAttachEvent::ReplayEnd { .. }
        | AcpAttachEvent::AssistantChunk { .. }
        | AcpAttachEvent::TurnEnd { .. }
        | AcpAttachEvent::SystemNotice { .. }
        | AcpAttachEvent::PromptAck { .. } => Some(ev),
        AcpAttachEvent::TurnStart {
            seq,
            turn_id,
            source,
            text,
            continuation,
            ..
        } => Some(AcpAttachEvent::TurnStart {
            seq,
            turn_id,
            source,
            text,
            continuation,
            attachments: Vec::new(),
        }),
        AcpAttachEvent::Status {
            seq,
            input_state,
            queued,
            acp_session_id,
            detail,
            ..
        } => Some(AcpAttachEvent::Status {
            seq,
            input_state,
            queued,
            acp_session_id,
            detail,
            model: String::new(),
        }),
        AcpAttachEvent::ToolCall {
            seq,
            turn_id,
            tool_call_id,
            title,
            status,
            ..
        } => Some(AcpAttachEvent::ToolCall {
            seq,
            turn_id,
            tool_call_id,
            title,
            status,
            kind: String::new(),
            detail: String::new(),
        }),
        AcpAttachEvent::ThoughtChunk { .. }
        | AcpAttachEvent::AvailableCommands { .. }
        | AcpAttachEvent::ModelInfo { .. }
        | AcpAttachEvent::UsageUpdate { .. }
        | AcpAttachEvent::SetModelAck { .. }
        | AcpAttachEvent::Capabilities { .. }
        | AcpAttachEvent::MediaAck { .. }
        | AcpAttachEvent::QueueSnapshot { .. }
        | AcpAttachEvent::PromoteAck { .. } => None,
    }
}

/// Structured ACP `attach` (`HS-ACP-008`): single-seat `attach_in_use`,
/// lock-symmetric transcript snapshot + subscribe + private `ReplayEnd`,
/// validated `prompt` (`req_id` + `PromptAck`) and `cancel` frames.
async fn serve_attach_acp<W: AsyncWrite + Unpin + Send + 'static>(
    host: Arc<Host>,
    reader: BufReader<ReadHalf<BoxIo>>,
    w: W,
    req: Request,
) {
    serve_attach_acp_inner(
        host,
        reader,
        w,
        req,
        #[cfg(test)]
        None,
    )
    .await;
}

const ATTACH_DEFERRED_REQS: usize = 8;
/// Partitioned strictly within `ATTACH_QUEUE_FRAMES` (64):
/// `47` broadcasts + `15` regular ACKs + `1` `SetModel` ACK + `1` `Media` ACK = `64` (`HS-ACP-013`).
const ATTACH_BROADCAST_CAP: usize = 47;
/// Reserved headroom inside `pending_broadcasts` for atomic lag recovery burst
/// `[LagNotice, QueueRefresh, CapabilitiesRefresh, Frame]` (`HS-ACP-013`).
const ATTACH_BROADCAST_LAG_HEADROOM: usize = 4;
#[cfg(test)]
const ATTACH_BROADCAST_SAT_DEPTH: usize =
    ATTACH_BROADCAST_CAP - ATTACH_BROADCAST_LAG_HEADROOM + 1;
const ATTACH_ACK_CAP: usize = 15;
/// Maximum unacknowledged in-flight media frames tracked through completed socket writes (`HS-ACP-013`).
const MAX_MEDIA_INFLIGHT_CREDITS: usize = 2;

/// Exhaustive closed refusal-code mapping for `AcpAttachEvent::PromoteAck`
/// (`DIR-264` Pillar 3B / Gate-2 P2): guarantees ONLY the closed 9-code
/// vocabulary is emitted while preserving storage-poisoning disconnects.
fn map_promote_error(err: &TransportError) -> (&'static str, Option<&'static str>) {
    match err.code() {
        "no_queued_human_prompt" => ("no_queued_human_prompt", None),
        "item_protected" => ("item_protected", None),
        "session_frozen" => ("session_frozen", Some("session_frozen")),
        "access_locked" => ("access_locked", Some("access_locked")),
        "security_stopped" => ("security_stopped", Some("security_stopped")),
        "session_stopped" => ("session_stopped", Some("shutdown")),
        "attach_unsupported" => ("attach_unsupported", Some("attach_refused")),
        "state_capacity_exceeded" | "queue_capacity_exceeded" => ("state_capacity_exceeded", None),
        _ => ("host_storage_unavailable", Some("shutdown")),
    }
}

/// Bounded ACK flush window aligned strictly inside `accept_loop`'s outer drain
/// budget so daemon shutdown never cuts off an in-flight ACK flush (`DIR-264`).
fn acp_ack_close_budget(host: &Host) -> Duration {
    let write_t = attach_write_timeout(host);
    let io_t = io_timeout(host);
    write_t.min(io_t.saturating_mul(2).max(Duration::from_secs(5)))
}

struct AckInflightGuard {
    counter: Arc<AtomicUsize>,
}

impl AckInflightGuard {
    fn enter(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self {
            counter: Arc::clone(counter),
        }
    }
}

impl Drop for AckInflightGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

struct MediaCreditGuard {
    counter: Arc<AtomicUsize>,
}

impl MediaCreditGuard {
    fn try_acquire(counter: &Arc<AtomicUsize>) -> Option<Self> {
        loop {
            let cur = counter.load(Ordering::Acquire);
            if cur >= MAX_MEDIA_INFLIGHT_CREDITS {
                return None;
            }
            if counter
                .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(Self {
                    counter: Arc::clone(counter),
                });
            }
        }
    }
}

impl Drop for MediaCreditGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

enum AcpControlFrame {
    Detach,
    Cancel,
    DecodeErr,
}

enum DeferredAcpReq {
    Prompt(AcpPromptSubmit),
    SetModel(AcpSetModelSubmit),
    PromoteQueued(AcpPromoteQueuedSubmit),
}

enum DeferredMediaReq {
    Begin(AcpMediaBegin),
    Chunk(AcpMediaChunk),
    End(AcpMediaEnd),
    Abort(AcpMediaAbort),
}

/// Splits inbound ACP attach frames into an always-responsive control channel
/// (`detach`, `cancel`, `decode_err`; `resize` coalesced/ignored at zero cost),
/// a bounded 8-slot request channel (`prompt`, `set_model`, `promote_queued`),
/// and a credit-gated 2-slot media channel (`media_begin`/`chunk`/`end`/`abort`).
/// ALL deferred sends use non-blocking `try_send` so queue overflow fails closed
/// cleanly and NEVER blocks reading `detach`/`cancel` (`HS-ACP-008`, `HS-ACP-013`).
#[allow(clippy::type_complexity)]
fn spawn_acp_attach_frame_reader(
    mut reader: BufReader<ReadHalf<BoxIo>>,
    acp_v2: bool,
    media_credits: Arc<AtomicUsize>,
) -> (
    mpsc::Receiver<AcpControlFrame>,
    mpsc::Receiver<DeferredAcpReq>,
    mpsc::Receiver<(DeferredMediaReq, MediaCreditGuard)>,
    tokio::task::JoinHandle<()>,
) {
    let (ctrl_tx, ctrl_rx) = mpsc::channel(16);
    let (req_tx, req_rx) = mpsc::channel(ATTACH_DEFERRED_REQS);
    let (media_tx, media_rx) = mpsc::channel(MAX_MEDIA_INFLIGHT_CREDITS);
    let task = tokio::spawn(async move {
        loop {
            let raw = match ipc::read_frame(&mut reader).await {
                Ok(Some(frame)) => frame,
                Ok(None) => break,
                Err(_) => {
                    let _ = ctrl_tx.try_send(AcpControlFrame::DecodeErr);
                    break;
                }
            };
            let Ok(f) = ipc::decode::<AttachFrame>(&raw) else {
                let _ = ctrl_tx.try_send(AcpControlFrame::DecodeErr);
                break;
            };
            match f.kind.as_str() {
                "detach" => {
                    let _ = ctrl_tx.send(AcpControlFrame::Detach).await;
                    break;
                }
                "cancel" => {
                    if ctrl_tx.send(AcpControlFrame::Cancel).await.is_err() {
                        break;
                    }
                }
                "resize" => {}
                "prompt" => {
                    let Ok(submit) = serde_json::from_slice::<AcpPromptSubmit>(&f.data) else {
                        let _ = ctrl_tx.try_send(AcpControlFrame::DecodeErr);
                        break;
                    };
                    if validate_acp_req_id(&submit.req_id).is_err()
                        || (!acp_v2 && !submit.media_ids.is_empty())
                        || submit.media_ids.len() > MAX_ACP_TURN_IMAGES
                        || submit
                            .media_ids
                            .iter()
                            .any(|id| validate_acp_media_id(id).is_err())
                    {
                        let _ = ctrl_tx.try_send(AcpControlFrame::DecodeErr);
                        break;
                    }
                    match req_tx.try_send(DeferredAcpReq::Prompt(submit)) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            let _ = ctrl_tx.try_send(AcpControlFrame::DecodeErr);
                            break;
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => break,
                    }
                }
                "set_model" => {
                    if !acp_v2 {
                        let _ = ctrl_tx.try_send(AcpControlFrame::DecodeErr);
                        break;
                    }
                    let Ok(submit) = serde_json::from_slice::<AcpSetModelSubmit>(&f.data) else {
                        let _ = ctrl_tx.try_send(AcpControlFrame::DecodeErr);
                        break;
                    };
                    if validate_acp_req_id(&submit.req_id).is_err()
                        || validate_acp_model_id(&submit.model_id).is_err()
                    {
                        let _ = ctrl_tx.try_send(AcpControlFrame::DecodeErr);
                        break;
                    }
                    match req_tx.try_send(DeferredAcpReq::SetModel(submit)) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            let _ = ctrl_tx.try_send(AcpControlFrame::DecodeErr);
                            break;
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => break,
                    }
                }
                "promote_queued" => {
                    if !acp_v2 {
                        let _ = ctrl_tx.try_send(AcpControlFrame::DecodeErr);
                        break;
                    }
                    let Ok(submit) = serde_json::from_slice::<AcpPromoteQueuedSubmit>(&f.data)
                    else {
                        let _ = ctrl_tx.try_send(AcpControlFrame::DecodeErr);
                        break;
                    };
                    if validate_acp_req_id(&submit.req_id).is_err() || submit.item_id.len() > 128 {
                        let _ = ctrl_tx.try_send(AcpControlFrame::DecodeErr);
                        break;
                    }
                    match req_tx.try_send(DeferredAcpReq::PromoteQueued(submit)) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            let _ = ctrl_tx.try_send(AcpControlFrame::DecodeErr);
                            break;
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => break,
                    }
                }
                "media_begin" | "media_chunk" | "media_end" | "media_abort" => {
                    if !acp_v2 {
                        let _ = ctrl_tx.try_send(AcpControlFrame::DecodeErr);
                        break;
                    }
                    let Some(credit) = MediaCreditGuard::try_acquire(&media_credits) else {
                        let _ = ctrl_tx.try_send(AcpControlFrame::DecodeErr);
                        break;
                    };
                    let parsed = match f.kind.as_str() {
                        "media_begin" => serde_json::from_slice::<AcpMediaBegin>(&f.data)
                            .ok()
                            .filter(|m| {
                                validate_acp_req_id(&m.req_id).is_ok()
                                    && validate_acp_upload_id(&m.upload_id).is_ok()
                            })
                            .map(DeferredMediaReq::Begin),
                        "media_chunk" => serde_json::from_slice::<AcpMediaChunk>(&f.data)
                            .ok()
                            .filter(|m| {
                                validate_acp_req_id(&m.req_id).is_ok()
                                    && validate_acp_upload_id(&m.upload_id).is_ok()
                            })
                            .map(DeferredMediaReq::Chunk),
                        "media_end" => serde_json::from_slice::<AcpMediaEnd>(&f.data)
                            .ok()
                            .filter(|m| {
                                validate_acp_req_id(&m.req_id).is_ok()
                                    && validate_acp_upload_id(&m.upload_id).is_ok()
                                    && validate_acp_media_id(&m.media_id).is_ok()
                            })
                            .map(DeferredMediaReq::End),
                        _ => serde_json::from_slice::<AcpMediaAbort>(&f.data)
                            .ok()
                            .filter(|m| {
                                validate_acp_req_id(&m.req_id).is_ok()
                                    && validate_acp_upload_id(&m.upload_id).is_ok()
                            })
                            .map(DeferredMediaReq::Abort),
                    };
                    let Some(media_req) = parsed else {
                        drop(credit);
                        let _ = ctrl_tx.try_send(AcpControlFrame::DecodeErr);
                        break;
                    };
                    match media_tx.try_send((media_req, credit)) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            let _ = ctrl_tx.try_send(AcpControlFrame::DecodeErr);
                            break;
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => break,
                    }
                }
                _ => {
                    let _ = ctrl_tx.try_send(AcpControlFrame::DecodeErr);
                    break;
                }
            }
        }
    });
    (ctrl_rx, req_rx, media_rx, task)
}

async fn serve_attach_acp_inner<W: AsyncWrite + Unpin + Send + 'static>(
    host: Arc<Host>,
    reader: BufReader<ReadHalf<BoxIo>>,
    mut w: W,
    req: Request,
    #[cfg(test)] pending_depth_tx: Option<tokio::sync::watch::Sender<usize>>,
) {
    let timeout = io_timeout(&host);
    let write_timeout = attach_write_timeout(&host);
    let ack_close_budget = acp_ack_close_budget(&host);
    let execution = host.snapshot().execution;
    let acp_v2 = req.attach_acp_v2;
    let busy = {
        let mut inner = host.lock();
        let busy = inner.attach_active;
        inner.attach_active = true;
        busy
    };
    if busy {
        send(
            &mut w,
            &response("attach_in_use", host.snapshot_for_attach(acp_v2)),
            timeout,
        )
        .await;
        return;
    }
    let guard = AttachGuard { host: host.clone() };
    let conn_id = host.alloc_attach_conn_id();
    let transcript = host.acp_transcript();
    let (raw_replay, cap_snapshot, replay_end_seq, mut rx) =
        transcript.snapshot_and_subscribe_with_caps();
    let mut last_broadcast_ordinal: u64 = cap_snapshot.broadcast_ordinal;
    let replay: Vec<AcpAttachEvent> = raw_replay
        .into_iter()
        .filter_map(|ev| project_acp_event_for_client(ev, acp_v2))
        .collect();
    let replay_end_event = host.current_acp_replay_end_event(replay_end_seq);
    let initial_status =
        project_acp_event_for_client(host.current_acp_status_event(None), acp_v2)
            .unwrap_or_else(|| host.current_acp_status_event(None));
    let initial_caps_ev = cap_snapshot.capabilities_event(replay_end_seq);
    let mut cap_events = if acp_v2 {
        cap_snapshot.into_private_events(replay_end_seq)
    } else {
        Vec::new()
    };
    if acp_v2 {
        cap_events.push(initial_caps_ev);
        cap_events.push(host.current_acp_queue_snapshot(replay_end_seq));
    }
    if let Err(reason) = send_attach(
        &mut w,
        &response("ok", host.snapshot_for_attach(acp_v2)),
        write_timeout,
    )
    .await
    {
        drop(guard);
        host.append_host_log(&format!(
            "attach event=disconnected backend=acp execution={execution} reason={reason}"
        ));
        return;
    }
    host.append_host_log(&format!(
        "attach event=attached backend=acp execution={execution} rows={} cols={} replay_events={}",
        req.attach_rows,
        req.attach_cols,
        replay.len()
    ));
    let inflight_acks = Arc::new(AtomicUsize::new(0));
    let media_credits = Arc::new(AtomicUsize::new(0));
    let (out_tx, mut out_rx) = mpsc::channel::<(
        AttachFrame,
        Option<AckInflightGuard>,
        Option<MediaCreditGuard>,
    )>(ATTACH_QUEUE_FRAMES);
    let mut writer_task = tokio::spawn(async move {
        for ev in replay {
            let Ok(af) = encode_acp_attach_frame(&ev) else {
                return Err("encode_err");
            };
            send_attach(&mut w, &af, write_timeout).await?;
        }
        let Ok(end_frame) = encode_acp_attach_frame(&replay_end_event) else {
            return Err("encode_err");
        };
        send_attach(&mut w, &end_frame, write_timeout).await?;
        let Ok(status_frame) = encode_acp_attach_frame(&initial_status) else {
            return Err("encode_err");
        };
        send_attach(&mut w, &status_frame, write_timeout).await?;
        for ev in cap_events {
            let Ok(af) = encode_acp_attach_frame(&ev) else {
                return Err("encode_err");
            };
            send_attach(&mut w, &af, write_timeout).await?;
        }
        while let Some((af, ack_guard, media_credit)) = out_rx.recv().await {
            let res = send_attach(&mut w, &af, write_timeout).await;
            drop(ack_guard);
            drop(media_credit);
            res?;
        }
        Ok::<(), &'static str>(())
    });
    // Partitioned bounded queues strictly within `ATTACH_QUEUE_FRAMES` (64):
    // 47 broadcasts + 17 FIFO ACKs (15 regular + 1 reserved `set_model` + 1 reserved `media`) = 64
    // (`DIR-264` Gate-2 P1, `HS-ACP-013`).
    enum PendingBroadcast {
        Frame(AttachFrame),
        LagNotice { skipped: u64 },
        QueueRefresh,
        CapabilitiesRefresh,
    }
    enum PendingAck {
        Regular(AttachFrame),
        SetModel(AttachFrame),
        Media(AttachFrame, MediaCreditGuard),
    }
    impl PendingAck {
        fn into_outbound(self) -> (AttachFrame, Option<MediaCreditGuard>) {
            match self {
                Self::Regular(af) | Self::SetModel(af) => (af, None),
                Self::Media(af, credit) => (af, Some(credit)),
            }
        }
    }
    fn coalesce_lag(q: &mut VecDeque<PendingBroadcast>, skipped: u64, acp_v2: bool) {
        if let Some(PendingBroadcast::LagNotice { skipped: prev }) = q.back_mut() {
            *prev = prev.saturating_add(skipped);
            if acp_v2 {
                q.push_back(PendingBroadcast::QueueRefresh);
                q.push_back(PendingBroadcast::CapabilitiesRefresh);
            }
            return;
        }
        if matches!(q.back(), Some(PendingBroadcast::CapabilitiesRefresh))
            && q.len() >= 3
            && matches!(q.get(q.len() - 2), Some(PendingBroadcast::QueueRefresh))
            && let Some(PendingBroadcast::LagNotice { skipped: prev }) = q.get_mut(q.len() - 3)
        {
            *prev = prev.saturating_add(skipped);
            return;
        }
        q.push_back(PendingBroadcast::LagNotice { skipped });
        if acp_v2 {
            q.push_back(PendingBroadcast::QueueRefresh);
            q.push_back(PendingBroadcast::CapabilitiesRefresh);
        }
    }
    let materialize_broadcast = |item: PendingBroadcast| -> Option<AttachFrame> {
        match item {
            PendingBroadcast::Frame(af) => Some(af),
            PendingBroadcast::LagNotice { skipped } => {
                let notice = AcpAttachEvent::SystemNotice {
                    seq: transcript.next_private_seq(),
                    level: "warn".to_owned(),
                    text: format!("attach transcript lagged; skipped {skipped} events"),
                };
                encode_acp_attach_frame(&notice).ok()
            }
            PendingBroadcast::QueueRefresh => {
                let q_ev = host.current_acp_queue_snapshot(transcript.next_private_seq());
                encode_acp_attach_frame(&q_ev).ok()
            }
            PendingBroadcast::CapabilitiesRefresh => {
                let c_ev = transcript.current_capabilities_event(transcript.next_private_seq());
                encode_acp_attach_frame(&c_ev).ok()
            }
        }
    };
    let mut pending_broadcasts: VecDeque<PendingBroadcast> =
        VecDeque::with_capacity(ATTACH_BROADCAST_CAP);
    let mut pending_acks: VecDeque<PendingAck> = VecDeque::with_capacity(ATTACH_ACK_CAP + 2);
    let mut regular_ack_count: usize = 0;
    let mut has_set_model_ack = false;
    let mut has_media_ack = false;
    let mut last_broadcast_seq: u64 = replay_end_seq;
    struct InflightSetModel {
        req_id: String,
        model_id: String,
        rx: tokio::sync::oneshot::Receiver<Result<String, TransportError>>,
    }
    struct MediaOpOutcome {
        ack: AcpAttachEvent,
        active_io: Option<ActiveUploadIo>,
        hard_disconnect: Option<&'static str>,
    }
    struct InflightMediaOp {
        credit: MediaCreditGuard,
        rx: tokio::sync::oneshot::Receiver<MediaOpOutcome>,
    }
    let mut inflight_set_model: Option<InflightSetModel> = None;
    let mut active_upload_io: Option<ActiveUploadIo> = None;
    let mut inflight_media_op: Option<InflightMediaOp> = None;
    let mut ack_burst: u8 = 0;
    let mut ctrl_closed = false;
    let mut req_closed = false;
    let mut media_closed = false;
    let mut close_flush_ack = false;
    let (mut ctrl_rx, mut req_rx, mut media_rx, reader_task) =
        spawn_acp_attach_frame_reader(reader, acp_v2, Arc::clone(&media_credits));
    let mut shutdown = host.shutdown_rx();

    let disconnect_reason = loop {
        if ctrl_closed
            && req_closed
            && inflight_set_model.is_none()
            && (media_closed || inflight_media_op.is_some())
        {
            break "eof";
        }

        let has_ack_outbound = !pending_acks.is_empty();
        let has_outbound = has_ack_outbound || !pending_broadcasts.is_empty();
        #[cfg(test)]
        if let Some(tx) = pending_depth_tx.as_ref() {
            let reserved_inflight = usize::from(inflight_set_model.is_some() && !has_set_model_ack)
                .saturating_add(usize::from(inflight_media_op.is_some() && !has_media_ack));
            let total_pending = pending_broadcasts
                .len()
                .saturating_add(pending_acks.len())
                .saturating_add(reserved_inflight);
            tx.send_replace(total_pending);
        }
        // Leave `ATTACH_BROADCAST_LAG_HEADROOM` (4) slots headroom in
        // `pending_broadcasts` (47 - 4 = 43) so a lag recovery burst atomically
        // enqueues `[LagNotice, QueueRefresh, CapabilitiesRefresh, Frame]` (`HS-ACP-013`).
        let can_recv_broadcast =
            pending_broadcasts.len() <= ATTACH_BROADCAST_CAP.saturating_sub(ATTACH_BROADCAST_LAG_HEADROOM);
        let can_complete_set_model = inflight_set_model.is_some() && !has_set_model_ack;
        let can_complete_media = inflight_media_op.is_some() && !has_media_ack;
        let can_recv_req = !req_closed && regular_ack_count < ATTACH_ACK_CAP;
        let can_recv_media = !media_closed && inflight_media_op.is_none() && !has_media_ack;
        tokio::select! {
            done = &mut writer_task => {
                break done.ok().and_then(Result::err).unwrap_or("eof");
            }
            permit = out_tx.reserve(), if has_outbound && !out_tx.is_closed() => {
                if let Ok(permit) = permit {
                    let pick_broadcast = !pending_broadcasts.is_empty()
                        && (!has_ack_outbound || ack_burst >= 2);
                    if pick_broadcast {
                        if let Some(next_item) = pending_broadcasts.pop_front() {
                            ack_burst = 0;
                            if let Some(next) = materialize_broadcast(next_item) {
                                permit.send((next, None, None));
                            }
                        }
                    } else if let Some(ack_item) = pending_acks.pop_front() {
                        let (next, media_credit) = match ack_item {
                            PendingAck::Regular(af) => {
                                regular_ack_count = regular_ack_count.saturating_sub(1);
                                (af, None)
                            }
                            PendingAck::SetModel(af) => {
                                has_set_model_ack = false;
                                (af, None)
                            }
                            PendingAck::Media(af, credit) => {
                                has_media_ack = false;
                                (af, Some(credit))
                            }
                        };
                        ack_burst = ack_burst.saturating_add(1);
                        let ack_guard = AckInflightGuard::enter(&inflight_acks);
                        permit.send((next, Some(ack_guard), media_credit));
                    }
                }
            }
            ctrl = ctrl_rx.recv(), if !ctrl_closed => match ctrl {
                None => {
                    ctrl_closed = true;
                }
                Some(AcpControlFrame::Detach) => break "detach",
                Some(AcpControlFrame::DecodeErr) => break "decode_err",
                Some(AcpControlFrame::Cancel) => {
                    if let Err(err) = host.cancel_active_acp_turn_from_attach() {
                        break match err.code() {
                            "security_stopped" => "security_stopped",
                            "session_stopped" => "shutdown",
                            "session_frozen" => "session_frozen",
                            "access_locked" => "access_locked",
                            _ => "attach_refused",
                        };
                    }
                }
            },
            res = async {
                match inflight_set_model.as_mut() {
                    Some(pending) => (&mut pending.rx).await,
                    None => std::future::pending().await,
                }
            }, if can_complete_set_model => {
                if let Some(InflightSetModel { req_id, model_id: requested_model, .. }) =
                    inflight_set_model.take()
                {
                    let ack_seq = transcript.next_private_seq();
                    let ack = match res {
                        Ok(Ok(active_model)) => AcpAttachEvent::set_model_ack(
                            ack_seq,
                            req_id,
                            true,
                            active_model,
                            "ok",
                            "model updated",
                        ),
                        Ok(Err(err)) => {
                            let code = error_code(&err);
                            let detail = err.to_string();
                            AcpAttachEvent::set_model_ack(
                                ack_seq,
                                req_id,
                                false,
                                requested_model,
                                &code,
                                &detail,
                            )
                        }
                        Err(_) => AcpAttachEvent::set_model_ack(
                            ack_seq,
                            req_id,
                            false,
                            requested_model,
                            "acp_unavailable",
                            "model switch task closed",
                        ),
                    };
                    if let Ok(af) = encode_acp_attach_frame(&ack) {
                        pending_acks.push_back(PendingAck::SetModel(af));
                        has_set_model_ack = true;
                    }
                }
            }
            ev = rx.recv(), if can_recv_broadcast => match ev {
                Ok(event) => {
                    last_broadcast_ordinal = last_broadcast_ordinal.saturating_add(1);
                    let ev_seq = event.seq();
                    if ev_seq <= last_broadcast_seq {
                        continue;
                    }
                    last_broadcast_seq = ev_seq;
                    let Some(projected) = project_acp_event_for_client(event, acp_v2) else {
                        continue;
                    };
                    let Ok(af) = encode_acp_attach_frame(&projected) else {
                        host.append_host_log(&format!(
                            "attach event=encode_err backend=acp execution={execution}"
                        ));
                        break "encode_err";
                    };
                    pending_broadcasts.push_back(PendingBroadcast::Frame(af));
                }
                Err(RecvError::Lagged(raw_skipped)) => {
                    // Atomically recover the newest visible retained event strictly
                    // after `last_broadcast_seq`, compute exact broadcast-only omitted
                    // count (excluding private ACK / warning sequence allocations), and
                    // re-subscribe at the exact tail under ONE transcript leaf lock
                    // so sustained producers can NEVER starve retained events or
                    // duplicate already-delivered events (`DIR-264` Gate-2 P1/P2).
                    let (retained, tail_watermark, tail_ordinal, omitted, fresh_rx) = transcript
                        .recover_from_lag_and_resubscribe(
                            last_broadcast_seq,
                            last_broadcast_ordinal,
                            |ev| project_acp_event_for_client(ev.clone(), acp_v2).is_some(),
                        );
                    let skipped = raw_skipped.max(omitted);
                    last_broadcast_seq = last_broadcast_seq.max(tail_watermark);
                    last_broadcast_ordinal = last_broadcast_ordinal.max(tail_ordinal);
                    rx = fresh_rx;
                    host.append_host_log(&format!(
                        "attach event=lagged backend=acp execution={execution} skipped={skipped}"
                    ));
                    coalesce_lag(&mut pending_broadcasts, skipped, acp_v2);
                    if let Some(event) = retained
                        && let Some(projected) = project_acp_event_for_client(event, acp_v2)
                    {
                        let Ok(af) = encode_acp_attach_frame(&projected) else {
                            host.append_host_log(&format!(
                                "attach event=encode_err backend=acp execution={execution}"
                            ));
                            break "encode_err";
                        };
                        pending_broadcasts.push_back(PendingBroadcast::Frame(af));
                    }
                }
                Err(RecvError::Closed) => break "transcript_closed",
            },
            res = async {
                match inflight_media_op.as_mut() {
                    Some(op) => (&mut op.rx).await,
                    None => std::future::pending().await,
                }
            }, if can_complete_media => {
                if let Some(InflightMediaOp { credit, .. }) = inflight_media_op.take() {
                    match res {
                        Ok(outcome) => {
                            active_upload_io = outcome.active_io;
                            if let Ok(af) = encode_acp_attach_frame(&outcome.ack) {
                                pending_acks.push_back(PendingAck::Media(af, credit));
                                has_media_ack = true;
                            }
                            if let Some(reason) = outcome.hard_disconnect {
                                close_flush_ack = true;
                                break reason;
                            }
                        }
                        Err(_) => {
                            drop(credit);
                            break "shutdown";
                        }
                    }
                }
            }
            incoming_media = media_rx.recv(), if can_recv_media => match incoming_media {
                None => {
                    media_closed = true;
                }
                Some((media_req, credit)) => {
                    let ack_seq = transcript.next_private_seq();
                    let host_c = Arc::clone(&host);
                    let conn_op_guard = host_c.media_begin_conn_op(conn_id);
                    let prev_io = active_upload_io.take();
                    let (tx, rx_done) = tokio::sync::oneshot::channel();
                    tokio::spawn(async move {
                        let _conn_op_guard = conn_op_guard;
                        let outcome = match media_req {
                            DeferredMediaReq::Begin(begin) => {
                                if prev_io.is_some() {
                                    MediaOpOutcome {
                                        ack: AcpAttachEvent::media_ack(
                                            ack_seq,
                                            begin.req_id,
                                            begin.upload_id,
                                            "begin",
                                            false,
                                            "",
                                            "request_in_progress",
                                            "another media upload is already active on this connection",
                                        ),
                                        active_io: prev_io,
                                        hard_disconnect: None,
                                    }
                                } else {
                                    match host_c
                                        .media_begin_open(
                                            conn_id,
                                            &begin.upload_id,
                                            &begin.mime_type,
                                            begin.byte_len,
                                            &begin.sha256,
                                            &begin.name,
                                        )
                                        .await
                                    {
                                        Ok((media_id, io)) => MediaOpOutcome {
                                            ack: AcpAttachEvent::media_ack(
                                                ack_seq,
                                                begin.req_id,
                                                begin.upload_id,
                                                "begin",
                                                true,
                                                media_id,
                                                "ok",
                                                "",
                                            ),
                                            active_io: Some(io),
                                            hard_disconnect: None,
                                        },
                                        Err((code, detail)) => {
                                            let hard = match code {
                                                "security_stopped" => Some("security_stopped"),
                                                "session_stopped" => Some("shutdown"),
                                                "session_frozen" => Some("session_frozen"),
                                                "access_locked" => Some("access_locked"),
                                                _ => None,
                                            };
                                            MediaOpOutcome {
                                                ack: AcpAttachEvent::media_ack(
                                                    ack_seq,
                                                    begin.req_id,
                                                    begin.upload_id,
                                                    "begin",
                                                    false,
                                                    "",
                                                    code,
                                                    &detail,
                                                ),
                                                active_io: None,
                                                hard_disconnect: hard,
                                            }
                                        }
                                    }
                                }
                            }
                            DeferredMediaReq::Chunk(chunk) => {
                                let matches_active = prev_io
                                    .as_ref()
                                    .is_some_and(|io| io.upload_id == chunk.upload_id);
                                if !matches_active {
                                    MediaOpOutcome {
                                        ack: AcpAttachEvent::media_ack(
                                            ack_seq,
                                            chunk.req_id,
                                            chunk.upload_id,
                                            "chunk",
                                            false,
                                            "",
                                            "attachment_not_found",
                                            "no active upload matching upload_id",
                                        ),
                                        active_io: prev_io,
                                        hard_disconnect: None,
                                    }
                                } else if let Some(io) = prev_io {
                                    let up_id = chunk.upload_id.clone();
                                    let seq = chunk.seq;
                                    let b64 = chunk.data_b64;
                                    let worker_rx = spawn_spool_io("acp-media-chunk", move || {
                                        io.append_chunk(&up_id, seq, &b64)
                                    });
                                    match worker_rx.await {
                                        Ok(Ok(next_io)) => {
                                            let mid = next_io.media_id.clone();
                                            MediaOpOutcome {
                                                ack: AcpAttachEvent::media_ack(
                                                    ack_seq,
                                                    chunk.req_id,
                                                    chunk.upload_id,
                                                    "chunk",
                                                    true,
                                                    mid,
                                                    "ok",
                                                    "",
                                                ),
                                                active_io: Some(next_io),
                                                hard_disconnect: None,
                                            }
                                        }
                                        Ok(Err((code, failed_names))) => {
                                            host_c.media_finish_active_failed(
                                                conn_id,
                                                &chunk.upload_id,
                                                CleanupOutcome::from_failed_names(failed_names),
                                            );
                                            MediaOpOutcome {
                                                ack: AcpAttachEvent::media_ack(
                                                    ack_seq,
                                                    chunk.req_id,
                                                    chunk.upload_id,
                                                    "chunk",
                                                    false,
                                                    "",
                                                    code,
                                                    "media chunk rejected; upload aborted",
                                                ),
                                                active_io: None,
                                                hard_disconnect: None,
                                            }
                                        }
                                        Err(_) => {
                                            host_c.media_finish_active_failed(
                                                conn_id,
                                                &chunk.upload_id,
                                                CleanupOutcome::Unconfirmed {
                                                    include_final: false,
                                                },
                                            );
                                            MediaOpOutcome {
                                                ack: AcpAttachEvent::media_ack(
                                                    ack_seq,
                                                    chunk.req_id,
                                                    chunk.upload_id,
                                                    "chunk",
                                                    false,
                                                    "",
                                                    "host_unavailable",
                                                    "spool worker exited",
                                                ),
                                                active_io: None,
                                                hard_disconnect: Some("shutdown"),
                                            }
                                        }
                                    }
                                } else {
                                    MediaOpOutcome {
                                        ack: AcpAttachEvent::media_ack(
                                            ack_seq,
                                            chunk.req_id,
                                            chunk.upload_id,
                                            "chunk",
                                            false,
                                            "",
                                            "attachment_not_found",
                                            "no active upload",
                                        ),
                                        active_io: None,
                                        hard_disconnect: None,
                                    }
                                }
                            }
                            DeferredMediaReq::End(end) => {
                                let matches_active = prev_io.as_ref().is_some_and(|io| {
                                    io.upload_id == end.upload_id && io.media_id == end.media_id
                                });
                                if !matches_active {
                                    MediaOpOutcome {
                                        ack: AcpAttachEvent::media_ack(
                                            ack_seq,
                                            end.req_id,
                                            end.upload_id,
                                            "end",
                                            false,
                                            "",
                                            "attachment_not_found",
                                            "no active upload matching (upload_id, media_id)",
                                        ),
                                        active_io: prev_io,
                                        hard_disconnect: None,
                                    }
                                } else if let Some(io) = prev_io {
                                    let up_id = end.upload_id.clone();
                                    let mid = end.media_id.clone();
                                    let exp = end.expected_chunks;
                                    let worker_rx = spawn_spool_io("acp-media-end", move || {
                                        io.finalize(&up_id, &mid, exp)
                                    });
                                    match worker_rx.await {
                                        Ok(Ok(())) => {
                                            let promoted = host_c.media_finish_active_to_staged(
                                                conn_id,
                                                &end.upload_id,
                                                &end.media_id,
                                            );
                                            if promoted {
                                                MediaOpOutcome {
                                                    ack: AcpAttachEvent::media_ack(
                                                        ack_seq,
                                                        end.req_id,
                                                        end.upload_id,
                                                        "end",
                                                        true,
                                                        end.media_id,
                                                        "ok",
                                                        "",
                                                    ),
                                                    active_io: None,
                                                    hard_disconnect: None,
                                                }
                                            } else {
                                                host_c
                                                    .media_reconcile_unpromoted_final(
                                                        conn_id,
                                                        &end.upload_id,
                                                        &end.media_id,
                                                    )
                                                    .await;
                                                MediaOpOutcome {
                                                    ack: AcpAttachEvent::media_ack(
                                                        ack_seq,
                                                        end.req_id,
                                                        end.upload_id,
                                                        "end",
                                                        false,
                                                        "",
                                                        "attachment_not_found",
                                                        "upload registration lost",
                                                    ),
                                                    active_io: None,
                                                    hard_disconnect: None,
                                                }
                                            }
                                        }
                                        Ok(Err((code, failed_names))) => {
                                            host_c.media_finish_active_failed(
                                                conn_id,
                                                &end.upload_id,
                                                CleanupOutcome::from_failed_names(failed_names),
                                            );
                                            MediaOpOutcome {
                                                ack: AcpAttachEvent::media_ack(
                                                    ack_seq,
                                                    end.req_id,
                                                    end.upload_id,
                                                    "end",
                                                    false,
                                                    "",
                                                    code,
                                                    "media verification/publish failed",
                                                ),
                                                active_io: None,
                                                hard_disconnect: None,
                                            }
                                        }
                                        Err(_) => {
                                            host_c.media_finish_active_failed(
                                                conn_id,
                                                &end.upload_id,
                                                CleanupOutcome::Unconfirmed {
                                                    include_final: true,
                                                },
                                            );
                                            MediaOpOutcome {
                                                ack: AcpAttachEvent::media_ack(
                                                    ack_seq,
                                                    end.req_id,
                                                    end.upload_id,
                                                    "end",
                                                    false,
                                                    "",
                                                    "host_unavailable",
                                                    "spool worker exited",
                                                ),
                                                active_io: None,
                                                hard_disconnect: Some("shutdown"),
                                            }
                                        }
                                    }
                                } else {
                                    MediaOpOutcome {
                                        ack: AcpAttachEvent::media_ack(
                                            ack_seq,
                                            end.req_id,
                                            end.upload_id,
                                            "end",
                                            false,
                                            "",
                                            "attachment_not_found",
                                            "no active upload",
                                        ),
                                        active_io: None,
                                        hard_disconnect: None,
                                    }
                                }
                            }
                            DeferredMediaReq::Abort(abort) => {
                                // HS-ACP-013: strictly scoped to matching `(conn_id, upload_id)`.
                                // Stale `upload_id` NEVER disturbs another active/staged upload!
                                let matches_active = prev_io
                                    .as_ref()
                                    .is_some_and(|io| io.upload_id == abort.upload_id);
                                if matches_active && let Some(mut io) = prev_io {
                                    let up_id = abort.upload_id.clone();
                                    let worker_rx = spawn_spool_io("acp-media-abort", move || {
                                        let failed = io.cleanup_temp_now();
                                        drop(io);
                                        failed
                                    });
                                    let cleanup_outcome = match worker_rx.await {
                                        Ok(failed) => CleanupOutcome::from_failed_names(failed),
                                        Err(_) => CleanupOutcome::Unconfirmed {
                                            include_final: false,
                                        },
                                    };
                                    host_c.media_finish_active_failed(
                                        conn_id,
                                        &up_id,
                                        cleanup_outcome,
                                    );
                                    MediaOpOutcome {
                                        ack: AcpAttachEvent::media_ack(
                                            ack_seq,
                                            abort.req_id,
                                            abort.upload_id,
                                            "abort",
                                            true,
                                            "",
                                            "ok",
                                            "active upload aborted",
                                        ),
                                        active_io: None,
                                        hard_disconnect: None,
                                    }
                                } else {
                                    let removed = host_c
                                        .media_abort_staged_upload(conn_id, &abort.upload_id)
                                        .await;
                                    let code = if removed { "ok" } else { "already_closed" };
                                    let detail = if removed {
                                        "staged upload aborted"
                                    } else {
                                        "upload already closed"
                                    };
                                    MediaOpOutcome {
                                        ack: AcpAttachEvent::media_ack(
                                            ack_seq,
                                            abort.req_id,
                                            abort.upload_id,
                                            "abort",
                                            true,
                                            "",
                                            code,
                                            detail,
                                        ),
                                        active_io: prev_io,
                                        hard_disconnect: None,
                                    }
                                }
                            }
                        };
                        if let Err(mut abandoned) = tx.send(outcome)
                            && let Some(io) = abandoned.active_io.take()
                        {
                            host_c.media_reconcile_abandoned_active_io(conn_id, io).await;
                        }
                    });
                    inflight_media_op = Some(InflightMediaOp {
                        credit,
                        rx: rx_done,
                    });
                }
            },
            incoming_req = req_rx.recv(), if can_recv_req => match incoming_req {
                None => {
                    req_closed = true;
                }
                Some(DeferredAcpReq::Prompt(submit)) => {
                    let ack_seq = transcript.next_private_seq();
                    match host.enqueue_acp_human_prompt_with_media(
                        conn_id,
                        &submit.text,
                        &submit.media_ids,
                    ) {
                        Ok((item_id, item_rev)) => {
                            let ack = AcpAttachEvent::prompt_ack(
                                ack_seq,
                                submit.req_id,
                                true,
                                "ok",
                                &format!("queued {item_id} rev={item_rev}"),
                            );
                            if let Ok(af) = encode_acp_attach_frame(&ack) {
                                pending_acks.push_back(PendingAck::Regular(af));
                                regular_ack_count = regular_ack_count.saturating_add(1);
                            }
                        }
                        Err(err) => {
                            if !submit.media_ids.is_empty() {
                                host.spawn_drain_pending_media_deletes();
                            }
                            let is_uncertain = matches!(
                                &err,
                                TransportError::Store(
                                    StoreError::StateUpdateUnknown
                                        | StoreError::StateSyncUnknown(_)
                                        | StoreError::StateUnreadable(_)
                                )
                            );
                            let is_poisoned_storage = is_uncertain
                                || host.is_poisoned()
                                || matches!(
                                    &err,
                                    TransportError::Store(StoreError::StateWriteFailed(_))
                                );
                            let (code, detail, hard_disconnect) = if is_poisoned_storage {
                                let detail = if is_uncertain {
                                    "host storage outcome uncertain; recovery required".to_owned()
                                } else {
                                    "host storage failure; recovery required".to_owned()
                                };
                                (
                                    "host_storage_unavailable".to_owned(),
                                    detail,
                                    Some("shutdown"),
                                )
                            } else {
                                let code = error_code(&err);
                                let raw_code = err.code().to_owned();
                                let detail = err.to_string();
                                let hard = match raw_code.as_str() {
                                    "security_stopped" => Some("security_stopped"),
                                    "session_stopped" => Some("shutdown"),
                                    "session_frozen" => Some("session_frozen"),
                                    "access_locked" => Some("access_locked"),
                                    "host_unavailable" | "host_storage_unavailable" => {
                                        Some("shutdown")
                                    }
                                    _ => None,
                                };
                                (code, detail, hard)
                            };
                            let ack = AcpAttachEvent::prompt_ack(
                                ack_seq,
                                submit.req_id,
                                false,
                                &code,
                                &detail,
                            );
                            if let Ok(af) = encode_acp_attach_frame(&ack) {
                                pending_acks.push_back(PendingAck::Regular(af));
                                regular_ack_count = regular_ack_count.saturating_add(1);
                            }
                            if let Some(reason) = hard_disconnect {
                                close_flush_ack = true;
                                break reason;
                            }
                        }
                    }
                }
                Some(DeferredAcpReq::SetModel(submit)) => {
                    if inflight_set_model.is_some() || has_set_model_ack {
                        let ack = AcpAttachEvent::set_model_ack(
                            transcript.next_private_seq(),
                            submit.req_id,
                            false,
                            submit.model_id,
                            "request_in_progress",
                            "another model switch is already in progress",
                        );
                        if let Ok(af) = encode_acp_attach_frame(&ack) {
                            pending_acks.push_back(PendingAck::Regular(af));
                            regular_ack_count = regular_ack_count.saturating_add(1);
                        }
                        continue;
                    }
                    match host.start_acp_set_model(submit.model_id.clone()) {
                        Ok(rx_done) => {
                            inflight_set_model = Some(InflightSetModel {
                                req_id: submit.req_id,
                                model_id: submit.model_id,
                                rx: rx_done,
                            });
                        }
                        Err(err) => {
                            let code = error_code(&err);
                            let raw_code = err.code().to_owned();
                            let detail = err.to_string();
                            let ack = AcpAttachEvent::set_model_ack(
                                transcript.next_private_seq(),
                                submit.req_id,
                                false,
                                submit.model_id,
                                &code,
                                &detail,
                            );
                            if let Ok(af) = encode_acp_attach_frame(&ack) {
                                pending_acks.push_back(PendingAck::Regular(af));
                                regular_ack_count = regular_ack_count.saturating_add(1);
                            }
                            let hard_disconnect = match raw_code.as_str() {
                                "security_stopped" => Some("security_stopped"),
                                "session_stopped" => Some("shutdown"),
                                "session_frozen" => Some("session_frozen"),
                                "access_locked" => Some("access_locked"),
                                "host_unavailable" | "host_storage_unavailable" => Some("shutdown"),
                                _ => None,
                            };
                            if let Some(reason) = hard_disconnect {
                                close_flush_ack = true;
                                break reason;
                            }
                        }
                    }
                }
                Some(DeferredAcpReq::PromoteQueued(submit)) => {
                    let ack_seq = transcript.next_private_seq();
                    let req_item_id =
                        (!submit.item_id.is_empty()).then_some(submit.item_id.as_str());
                    let req_item_rev = (submit.item_rev != 0).then_some(submit.item_rev);
                    match host.promote_queued_acp_human_prompt(req_item_id, req_item_rev) {
                        Ok((item_id, item_rev)) => {
                            let ack = AcpAttachEvent::promote_ack(
                                ack_seq,
                                submit.req_id,
                                true,
                                item_id,
                                item_rev,
                                "ok",
                                "promoted to send immediately",
                            );
                            if let Ok(af) = encode_acp_attach_frame(&ack) {
                                pending_acks.push_back(PendingAck::Regular(af));
                                regular_ack_count = regular_ack_count.saturating_add(1);
                            }
                        }
                        Err(err) => {
                            let (code, hard_disconnect) = map_promote_error(&err);
                            let detail = err.to_string();
                            let ack = AcpAttachEvent::promote_ack(
                                ack_seq,
                                submit.req_id,
                                false,
                                submit.item_id,
                                submit.item_rev,
                                code,
                                &detail,
                            );
                            if let Ok(af) = encode_acp_attach_frame(&ack) {
                                pending_acks.push_back(PendingAck::Regular(af));
                                regular_ack_count = regular_ack_count.saturating_add(1);
                            }
                            if let Some(reason) = hard_disconnect {
                                close_flush_ack = true;
                                break reason;
                            }
                        }
                    }
                }
            },
            () = crate::util::until_true(&mut shutdown) => break "shutdown",
        }
    };
    reader_task.abort();
    // Atomically mark `conn_id` closing FIRST so any late in-flight Begin/End
    // worker cannot reserve or promote after our disconnect sweep (`HS-ACP-013` P1-2).
    host.media_mark_conn_closing(conn_id);
    // Disconnect cleanup strictly BEFORE dropping `AttachGuard`: await any
    // in-flight media op via `recv_or_close_drain` (atomically closing & draining
    // any accepted outcome across the timeout boundary so ownership can NEVER be
    // lost!), unlink active temp + ONLY remaining `Staged` entries owned by
    // `conn_id` (NEVER `Uncertain` or `Committed`!, `HS-ACP-013` Gate-2 R2 P1-2).
    if let Some(op) = inflight_media_op.take() {
        let mut credit = Some(op.credit);
        if let Some(outcome) = recv_or_close_drain(op.rx, SPOOL_TEARDOWN_BUDGET).await {
            if outcome.active_io.is_some() {
                active_upload_io = outcome.active_io;
            }
            // Gate-2 R3 P2-1: on half-close EOF, enqueue a completed MediaAck
            // (retaining its credit through the existing writer flush) so a
            // readable peer never receives bare EOF without its correlated result!
            if disconnect_reason == "eof"
                && let Ok(af) = encode_acp_attach_frame(&outcome.ack)
                && let Some(c) = credit.take()
            {
                pending_acks.push_back(PendingAck::Media(af, c));
                close_flush_ack = true;
            }
        }
        drop(credit);
    }
    if let Some(mut io) = active_upload_io.take() {
        let up_id = io.upload_id.clone();
        let rx_clean = spawn_spool_io("acp-media-disc-clean", move || {
            let failed = io.cleanup_temp_now();
            drop(io);
            failed
        });
        let outcome = match recv_or_close_drain(rx_clean, SPOOL_TEARDOWN_BUDGET).await {
            Some(failed) => CleanupOutcome::from_failed_names(failed),
            None => CleanupOutcome::Unconfirmed {
                include_final: false,
            },
        };
        host.media_finish_active_failed(conn_id, &up_id, outcome);
    }
    host.media_cleanup_conn_staged(conn_id).await;
    host.media_finish_conn_disconnect(conn_id);
    drop(guard);
    host.append_host_log(&format!(
        "attach event=disconnected backend=acp execution={execution} reason={disconnect_reason}"
    ));

    let has_pending_ack = close_flush_ack
        || !pending_acks.is_empty()
        || inflight_acks.load(Ordering::Acquire) > 0;
    let close_budget = match disconnect_reason {
        "eof"
        | "security_stopped"
        | "session_frozen"
        | "access_locked"
        | "attach_refused" => ack_close_budget,
        "shutdown" if has_pending_ack => ack_close_budget,
        _ => ATTACH_CLOSE_TIMEOUT,
    };
    let deadline = Instant::now() + close_budget;
    let finish = async {
        for next_ack in pending_acks {
            let ack_guard = AckInflightGuard::enter(&inflight_acks);
            let (af, credit) = next_ack.into_outbound();
            out_tx.send((af, Some(ack_guard), credit)).await.ok()?;
        }
        for next_item in pending_broadcasts {
            if let Some(next) = materialize_broadcast(next_item) {
                out_tx.send((next, None, None)).await.ok()?;
            }
        }
        let kind = match disconnect_reason {
            "detach" => "detach",
            "shutdown"
            | "security_stopped"
            | "session_frozen"
            | "access_locked"
            | "attach_refused" => "exit",
            _ => return None,
        };
        out_tx.send((frame(kind, Vec::new()), None, None)).await.ok()
    };
    let _ = tokio::time::timeout_at(deadline, finish).await;
    drop(out_tx);
    if !writer_task.is_finished()
        && tokio::time::timeout_at(deadline, &mut writer_task)
            .await
            .is_err()
    {
        writer_task.abort();
        let _ = writer_task.await;
    }
}

#[cfg(test)]
#[derive(Clone)]
struct AcceptLoopProbes {
    tls_waiting_permit: Arc<AtomicUsize>,
    unix_waiting_permit: Arc<AtomicUsize>,
}

#[cfg(test)]
struct WaitCounterGuard(Arc<AtomicUsize>);

#[cfg(test)]
impl WaitCounterGuard {
    fn enter(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(counter))
    }
}

#[cfg(test)]
impl Drop for WaitCounterGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn accept_loop(
    host: Arc<Host>,
    listener: UnixListener,
    acl: ListenAcl,
    tls: Option<(TcpListener, crate::tls::ServerTls)>,
) {
    Box::pin(accept_loop_inner(
        host,
        listener,
        acl,
        tls,
        Arc::new(Semaphore::new(MAX_CONCURRENT_RPC)),
        Arc::new(StreamTracker::default()),
        #[cfg(test)]
        None,
    ))
    .await;
}

async fn accept_loop_inner(
    host: Arc<Host>,
    listener: UnixListener,
    acl: ListenAcl,
    tls: Option<(TcpListener, crate::tls::ServerTls)>,
    slots: Arc<Semaphore>,
    tls_admission: Arc<StreamTracker>,
    #[cfg(test)] probes: Option<AcceptLoopProbes>,
) {
    let wait_streams = Arc::new(StreamTracker::default());
    let mut shutdown = host.shutdown_rx();
    let (tcp, acceptor) = match tls {
        Some((l, a)) => (Some(l), Some(a)),
        None => (None, None),
    };
    loop {
        let tls_accept = async {
            match &tcp {
                Some(l) => l.accept().await.ok(),
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = crate::util::until_true(&mut shutdown) => break,
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { continue };
                let Ok(io) = ipc::peer_allowed(stream, acl) else { continue };
                #[cfg(test)]
                let _unix_wait_guard = probes
                    .as_ref()
                    .map(|p| WaitCounterGuard::enter(&p.unix_waiting_permit));
                let permit = tokio::select! {
                    () = crate::util::until_true(&mut shutdown) => break,
                    res = slots.clone().acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => break,
                    },
                };
                #[cfg(test)]
                drop(_unix_wait_guard);
                tokio::spawn(handle(host.clone(), io, permit, Arc::clone(&wait_streams)));
            }
            accepted = tls_accept => {
                let (Some((stream, _)), Some(acceptor)) = (accepted, acceptor.clone()) else { continue };
                let host = host.clone();
                let slots = slots.clone();
                let wait_streams = Arc::clone(&wait_streams);
                let admission_guard = tls_admission.enter();
                let mut task_shutdown = host.shutdown_rx();
                #[cfg(test)]
                let tls_wait_counter = probes.as_ref().map(|p| Arc::clone(&p.tls_waiting_permit));
                tokio::spawn(async move {
                    let timeout = io_timeout(&host);
                    let tls = tokio::select! {
                        () = crate::util::until_true(&mut task_shutdown) => return,
                        res = tokio::time::timeout(timeout, AuthenticatedIo::accept_tls(&acceptor, stream)) => {
                            match res {
                                Ok(Ok(tls)) => tls,
                                _ => return,
                            }
                        }
                    };
                    #[cfg(test)]
                    let _tls_wait_guard = tls_wait_counter.as_ref().map(WaitCounterGuard::enter);
                    let permit = tokio::select! {
                        () = crate::util::until_true(&mut task_shutdown) => return,
                        res = slots.acquire_owned() => match res {
                            Ok(p) => p,
                            Err(_) => return,
                        },
                    };
                    #[cfg(test)]
                    drop(_tls_wait_guard);
                    drop(admission_guard);
                    handle(host, tls, permit, wait_streams).await;
                });
            }
        }
    }
    // Wait for in-flight RPCs (notably `stop`), TLS handshakes, AND active
    // `wait`/`drain` streams (each bounded by `io_timeout` for ACK settlement +
    // `io_timeout` for final ACK response flush) before `run()` tears down storage.
    let io_t = io_timeout(&host);
    let ack_budget = acp_ack_close_budget(&host);
    let drain = io_t
        .saturating_mul(2)
        .max(ack_budget)
        .saturating_add(Duration::from_secs(2))
        .max(Duration::from_secs(7));
    if tokio::time::timeout(drain, async {
        tls_admission.wait_idle().await;
        let _ = slots
            .acquire_many(u32::try_from(MAX_CONCURRENT_RPC).unwrap_or(32))
            .await;
        wait_streams.wait_idle().await;
    })
    .await
    .is_err()
    {
        eprintln!(
            "curator-host: shutdown wait elapsed ({}ms) before all RPC/stream handlers settled for {}",
            drain.as_millis(),
            host.cfg.execution
        );
    }
}

async fn dispatcher(host: Arc<Host>) {
    let mut shutdown = host.shutdown_rx();
    loop {
        let sleep_dur = host
            .next_burst_wait()
            .map_or(Duration::from_millis(250), |d| {
                d.min(Duration::from_millis(250))
            });
        tokio::select! {
            () = host.wake.notified() => {}
            () = tokio::time::sleep(sleep_dur) => {}
            () = crate::util::until_true(&mut shutdown) => break,
        }
        if host.is_interactive_mode() {
            let _ = host.flush_interactive().await;
        } else {
            for _ in 0..64 {
                if !matches!(host.deliver_one().await, Ok(true)) {
                    break;
                }
                // Give external script runners (e.g. `run_lead.sh` echoing
                // `applied` just before spawning its agent child) a brief
                // settle window so `deliver_one`'s descendant gate observes the
                // spawned child before piping the next queued notice.
                if host.external_runner_pid().is_some() && host.has_queued_records() {
                    tokio::select! {
                        () = tokio::time::sleep(Duration::from_millis(50)) => {}
                        () = crate::util::until_true(&mut shutdown) => break,
                    }
                }
            }
        }
    }
}

pub(super) async fn ticker(host: Arc<Host>) {
    let period = if host.cfg.poll_interval.is_zero() {
        Duration::from_secs(1)
    } else {
        host.cfg.poll_interval.max(Duration::from_millis(50))
    };
    let mut shutdown = host.shutdown_rx();
    loop {
        tokio::select! {
            () = host.ticker_wake.notified() => {}
            () = tokio::time::sleep(period) => {}
            () = crate::util::until_true(&mut shutdown) => break,
        }
        host.tick().await;
    }
}

/// Independent queue-starvation watchdog (`HS-RSHELL-014`). Decoupled from
/// `ticker` so slow backend queries (e.g., 5s tmux capture timeout) cannot
/// delay starvation persistence or escalation past `arrival + 180_000 + Δ + W`.
pub(super) async fn starvation_watchdog(host: Arc<Host>) {
    let period = if host.cfg.poll_interval.is_zero() {
        Duration::from_millis(250)
    } else {
        host.cfg
            .poll_interval
            .clamp(Duration::from_millis(50), Duration::from_millis(250))
    };
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut shutdown = host.shutdown_rx();
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            () = crate::util::until_true(&mut shutdown) => break,
        }
        if host.is_shutting_down() {
            break;
        }
        host.evaluate_queue_starvation().await;
    }
}

fn drain_osc_reports(host: &Host, session: &crate::pty::NativeSession, expected_gen: u64) {
    let reports: Vec<_> = session
        .drain_osc_events()
        .into_iter()
        .filter_map(|ev| match ev {
            sanctuary_wire::Osc7501Event::Report(r) => Some(r),
            sanctuary_wire::Osc7501Event::Query => None,
        })
        .collect();
    if !reports.is_empty() {
        host.apply_osc7501_batch(reports, session.is_alive(), expected_gen);
    }
}

async fn watch_osc7501(host: Arc<Host>) {
    let mut shutdown = host.shutdown_rx();
    let mut gen_rx = host.interactive_gen();
    loop {
        if *shutdown.borrow() {
            break;
        }
        let current_gen = *gen_rx.borrow_and_update();
        let native = match host.interactive() {
            Some(Interactive::Native(s)) => Some(s),
            _ => None,
        };
        let Some(session) = native else {
            tokio::select! {
                res = gen_rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                }
                () = tokio::time::sleep(Duration::from_millis(250)) => {}
                () = crate::util::until_true(&mut shutdown) => break,
            }
            continue;
        };
        let notify = session.osc_notify();
        let mut reader_done = session.reader_done();
        let mut exited = session.exited();
        loop {
            drain_osc_reports(&host, &session, current_gen);
            if *reader_done.borrow() || *gen_rx.borrow() != current_gen {
                break;
            }
            tokio::select! {
                () = notify.notified() => {}
                () = crate::util::until_true(&mut reader_done) => break,
                res = gen_rx.changed() => {
                    if res.is_err() {
                        return;
                    }
                    break;
                }
                () = crate::util::until_true(&mut exited) => {
                    let _ = tokio::time::timeout(
                        Duration::from_millis(250),
                        crate::util::until_true(&mut reader_done),
                    )
                    .await;
                    break;
                }
                () = crate::util::until_true(&mut shutdown) => return,
            }
        }
        // Drain any final OSC 7501 reports parsed before reader EOF, then wait
        // on the dedicated session-generation watch (never competing for
        // `host.wake`).
        drain_osc_reports(&host, &session, current_gen);
        if *gen_rx.borrow() != current_gen {
            continue;
        }
        tokio::select! {
            res = gen_rx.changed() => {
                if res.is_err() {
                    break;
                }
            }
            () = tokio::time::sleep(Duration::from_millis(250)) => {}
            () = crate::util::until_true(&mut shutdown) => break,
        }
    }
}

async fn watch_workload(host: Arc<Host>) {
    let mut shutdown = host.shutdown_rx();
    let mut gen_rx = host.interactive_gen();
    loop {
        if *shutdown.borrow() {
            break;
        }
        let expected_gen = *gen_rx.borrow_and_update();
        let expected_runner_gen = host.runner_gen();
        let interactive = host.interactive();
        let interactive_mode = host.is_interactive_mode();
        let native = match &interactive {
            Some(Interactive::Native(s)) => Some(s.clone()),
            _ => None,
        };
        let native_exited = native.as_ref().map(|s| s.exited());
        let acp_exit_info = match &interactive {
            Some(Interactive::Acp(s)) => Some((s.exited(), s.generation())),
            _ => None,
        };
        let (acp_exited, acp_gen_opt) = match acp_exit_info {
            Some((rx, g)) => (Some(rx), Some(g)),
            None => (None, None),
        };
        // Subscribe ONLY to the active workload's exit notification so an exited
        // headless runner receiver retained during interactive mode never causes
        // repeated wakeups (`HS-ACP-006`).
        let runner = if !interactive_mode && interactive.is_none() {
            host.runner_exited()
        } else {
            None
        };
        let wait_runner = async {
            match runner {
                Some(mut rx) => {
                    let _ = rx.wait_for(|e| *e).await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        let wait_native = async {
            match native_exited {
                Some(mut exited) => {
                    let _ = exited.wait_for(|e| *e).await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        let wait_acp = async {
            match acp_exited {
                Some(mut exited) => {
                    let _ = exited.wait_for(|e| *e).await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            () = wait_runner => {
                if !host.confirm_headless_runner_exit(expected_gen, expected_runner_gen).await {
                    continue;
                }
                let _ = host.poll_runner_output(true).await;
                if host
                    .retire_headless_runner_exit_if_current(expected_gen, expected_runner_gen)
                    .await
                {
                    break;
                }
            }
            () = wait_native => {
                if !host.confirm_native_workload_exit(expected_gen).await {
                    continue;
                }
                if let Some(session) = native {
                    let mut reader_done = session.reader_done();
                    let _ = tokio::time::timeout(
                        Duration::from_millis(250),
                        crate::util::until_true(&mut reader_done),
                    )
                    .await;
                    drain_osc_reports(&host, &session, expected_gen);
                }
                if host
                    .retire_native_workload_exit_if_current(expected_gen)
                    .await
                {
                    break;
                }
            }
            () = wait_acp => {
                if let Some(expected_acp_gen) = acp_gen_opt
                    && !host.handle_acp_child_exit(expected_acp_gen).await
                {
                    break;
                }
            }
            res = gen_rx.changed() => {
                if res.is_err() {
                    break;
                }
            }
            () = crate::util::until_true(&mut shutdown) => break,
        }
    }
}

fn register_shutdown_signals()
-> Result<(tokio::signal::unix::Signal, tokio::signal::unix::Signal), TransportError> {
    use tokio::signal::unix::{SignalKind, signal};
    let term = signal(SignalKind::terminate())?;
    let int = signal(SignalKind::interrupt())?;
    Ok((term, int))
}

async fn watch_signals(
    host: Arc<Host>,
    mut term: tokio::signal::unix::Signal,
    mut int: tokio::signal::unix::Signal,
) {
    let mut shutdown = host.shutdown_rx();
    tokio::select! {
        _ = term.recv() => host.trigger_shutdown(),
        _ = int.recv() => host.trigger_shutdown(),
        () = crate::util::until_true(&mut shutdown) => {}
    }
}

fn remove_quiet(path: &std::path::Path) {
    let _ = std::fs::remove_file(path);
}

async fn setup_tls(
    host: &Host,
) -> Result<Option<(TcpListener, crate::tls::ServerTls)>, TransportError> {
    let remote = host.snapshot().access_mode == Some(WireAccessMode::Remote);
    let Some(addr) = host.cfg.tls_listen.as_deref().filter(|a| !a.trim().is_empty()) else {
        return Ok(None);
    };
    if !remote {
        return Ok(None);
    }
    let tls = crate::tls::server_config(&host.cfg.home_dir)?;
    let listener = TcpListener::bind(addr).await?;
    host.set_tls_host_public_key(crate::tls::format_authorized_key(&tls.public, ""));
    Ok(Some((listener, tls)))
}

/// Address the TLS listener actually bound (for `127.0.0.1:0` configs).
pub(crate) fn tls_local_addr_file(cfg: &HostConfig) -> std::path::PathBuf {
    cfg.state_dir.join("tls.addr")
}

/// Full host lifecycle (`start` / `serve`).
pub(crate) async fn run(cfg: HostConfig) -> Result<(), TransportError> {
    run_inner(cfg, None).await
}

type ReadyHostHook = Box<dyn FnOnce(&Arc<Host>) + Send>;

async fn run_inner(cfg: HostConfig, on_ready: Option<ReadyHostHook>) -> Result<(), TransportError> {
    sanctuary_wire::ExecutionId::parse(&cfg.execution).map_err(coded)?;
    let socket_path = sanctuary_store::SocketPath::parse(&cfg.host_socket)?;
    if cfg.mode == sanctuary_wire::WireMode::Headless {
        sanctuary_store::SocketPath::parse(&cfg.runner_socket)?;
    }
    if let Some(raw) = cfg.supervisor.as_deref().filter(|s| !s.is_empty()) {
        sanctuary_wire::validate_supervisor(&cfg.execution, raw).map_err(coded)?;
    }
    let acl = ipc::resolve_acl(&cfg.socket_acl)?;
    ipc::check_socket_dir_separation(&socket_path, acl, &cfg.state_dir)?;
    // Serialize startup admission across default `$HOME` migration roots
    // (`~/.curator/host` vs legacy homes) and hold the cross-root lock through
    // `SessionStore::open` (`host.lock`) + `bind_socket` so concurrent starts
    // can never race into separate per-root locks.
    let cross_root_lock =
        sanctuary_store::acquire_cross_root_admission_lock(&cfg.home_dir, &cfg.execution)?;
    crate::detach::check_alternate_home_conflict(&cfg.home_dir, &cfg.execution, &cfg.host_socket)
        .await?;
    // Option B (`HS-ACP-010`): ACP seats MUST store state at `<home>/sessions/<exec>`
    // (no relocated `--state` override) so ONE exclusive `host.lock` owns
    // execution-scoped custody across same-root and cross-root admission (even
    // on frozen startup), without touching non-ACP relocated `--state` seats.
    if cfg.mode == sanctuary_wire::WireMode::Interactive
        && cfg.interactive_backend == sanctuary_wire::WireInteractiveBackend::Acp
    {
        if cfg.home_dir.as_os_str().is_empty() {
            return Err(sanctuary_store::StoreError::InvalidStateDirectory.into());
        }
        let trim_slashes = |p: &std::path::Path| -> std::path::PathBuf {
            use std::os::unix::ffi::OsStrExt;
            let bytes = p.as_os_str().as_bytes();
            let mut end = bytes.len();
            while end > 1 && bytes[end - 1] == b'/' {
                end -= 1;
            }
            std::path::PathBuf::from(std::ffi::OsStr::from_bytes(&bytes[..end]))
        };
        let default_state = sanctuary_store::resolve_session_paths(
            Some(&cfg.home_dir),
            &cfg.execution,
            None,
            None,
            None,
        )?
        .state_dir;
        let resolved_state = if cfg.home_dir.is_absolute() {
            sanctuary_store::resolve_home_dir(&cfg.home_dir, false)?
                .map(|h| {
                    sanctuary_store::resolve_session_paths(
                        Some(&h),
                        &cfg.execution,
                        None,
                        None,
                        None,
                    )
                    .map(|p| trim_slashes(&p.state_dir))
                })
                .transpose()?
        } else {
            None
        };
        let actual_state = trim_slashes(&cfg.state_dir);
        if actual_state != trim_slashes(&default_state)
            && resolved_state.as_deref() != Some(actual_state.as_path())
        {
            return Err(sanctuary_store::StoreError::InvalidStateDirectory.into());
        }
    }
    if let Some(parent) = cfg.state_dir.parent() {
        crate::detach::create_private_dir_tree(parent)?;
    }
    let store = sanctuary_store::SessionStore::open(&cfg.state_dir)?;
    let target_mode_str = match cfg.mode {
        WireMode::Headless => "headless",
        WireMode::Interactive => "interactive",
    };
    let target_backend_str = if cfg.mode == WireMode::Interactive {
        match cfg.interactive_backend {
            WireInteractiveBackend::Native => "native",
            WireInteractiveBackend::Tmux => "tmux",
            WireInteractiveBackend::Acp => "acp",
        }
    } else {
        ""
    };
    let read_prior_checked = || -> Result<Option<State>, TransportError> {
        store.read().map_err(|err| {
            TransportError::coded(
                "reconciliation_required",
                format!("prior state unreadable ({err})"),
            )
        })
    };
    let prior = if cfg.fresh {
        // HS-ACP-013 / Gate-2 P2-5: inspect locked prior state via the shared
        // action-aware compatibility preflight BEFORE destructive reset,
        // normalizing unreadable prior state to `reconciliation_required` on
        // BOTH `--fresh` and ordinary direct startup paths.
        if let Some(existing) = read_prior_checked()?
            && let Err((code, why)) = crate::ops::check_state_backend_compat(
                target_mode_str,
                target_backend_str,
                &existing,
                crate::ops::BackendCompatIntent::DirectFreshStart,
            )
        {
            return Err(TransportError::coded(code, why));
        }
        store.reset()?;
        None
    } else {
        read_prior_checked()?
    };
    // Bind reclaims only positively stale sockets, under the same host lock.
    let listener = ipc::bind_socket(&socket_path, acl, Some(&cfg.state_dir)).await?;
    drop(cross_root_lock);
    let socket = cfg.host_socket.clone();
    let host = match Host::new(cfg, store, prior) {
        Ok(host) => host,
        Err(e) => {
            remove_quiet(&socket);
            return Err(e);
        }
    };
    // Register SIGTERM/SIGINT signal streams SYNCHRONOUSLY BEFORE `host.start()`
    // so signal handling is active before any candidate ACP child can spawn, and
    // propagate registration failures fail-closed (`HS-ACP-002`, `HS-ACP-010`).
    let (term_sig, int_sig) = match register_shutdown_signals() {
        Ok(pair) => pair,
        Err(e) => {
            host.trigger_shutdown();
            host.close().await;
            drop(host);
            return Err(e);
        }
    };
    let signal_task = tokio::spawn(watch_signals(host.clone(), term_sig, int_sig));
    let mut start_shutdown = host.shutdown_rx();
    let started = async {
        let resolved = tokio::select! {
            () = crate::util::until_true(&mut start_shutdown) => {
                return Err(coded("host_unavailable"));
            }
            res = crate::ingress::resolve_seat_attachments(&host.cfg, &host) => res?,
        };
        let ingress_entries = if let Some(resolved) = resolved {
            if let Some(summary) = resolved.startup_attachments {
                host.stage_resolved_startup_attachments(summary);
            }
            resolved.ingress
        } else {
            Vec::new()
        };
        Box::pin(host.start()).await?;
        if *start_shutdown.borrow() {
            return Err(coded("host_unavailable"));
        }
        if !ingress_entries.is_empty() {
            host.set_ingress_manager(crate::ingress::IngressManager::spawn(
                host.clone(),
                ingress_entries,
            ))
            .await;
        }
        tokio::select! {
            () = crate::util::until_true(&mut start_shutdown) => Err(coded("host_unavailable")),
            res = setup_tls(&host) => res,
        }
    }
    .await;
    let tls = match started {
        Ok(tls) => tls,
        Err(e) => {
            host.trigger_shutdown();
            host.begin_spool_shutdown();
            signal_task.abort();
            let _ = signal_task.await;
            host.close().await;
            let unresolved = host.has_unresolved_custody();
            drop(host);
            if unresolved {
                return Err(coded("acp_cleanup_failed"));
            }
            return Err(e);
        }
    };
    if let Some(hook) = on_ready {
        hook(&host);
    }
    if let Some((l, _)) = &tls
        && let Ok(addr) = l.local_addr() {
            let _ = std::fs::write(tls_local_addr_file(&host.cfg), addr.to_string());
        }
    let mut dispatcher_task = tokio::spawn(dispatcher(host.clone()));
    let mut workload_task = tokio::spawn(watch_workload(host.clone()));
    let tasks = [
        tokio::spawn(ticker(host.clone())),
        tokio::spawn(starvation_watchdog(host.clone())),
        tokio::spawn(watch_osc7501(host.clone())),
        signal_task,
    ];
    accept_loop(host.clone(), listener, acl, tls).await;
    host.trigger_shutdown();
    // HS-ACP-013: close spool admission BEFORE joining `dispatcher_task` so no
    // new unlocked spool reads start and any wedged read returns promptly while
    // retaining its `SpoolOpGuard` (`Arc<SessionStore>`) for `Host::close()`.
    host.begin_spool_shutdown();
    for task in &tasks {
        task.abort();
    }
    // Stop any published ACP actor BEFORE awaiting `dispatcher` and `watch_workload`
    // so an active `flush_acp` receives `Indeterminate` and commits durable
    // `fence = Unknown` + `input_state = Unknown` AND any in-flight restart or
    // detached `op_unfreeze_at` candidate owner finishes its cleanup epilogue
    // BEFORE releasing `SessionStore` (`HS-ACP-005`, `HS-ACP-010`). Never abort
    // ACP cleanup/settlement owners.
    let _ = host.stop_published_acp().await;
    if host.is_acp_backend() {
        let _ = dispatcher_task.await;
        let _ = workload_task.await;
        host.drain_acp_lifecycle().await;
    } else {
        if tokio::time::timeout(Duration::from_secs(5), &mut dispatcher_task)
            .await
            .is_err()
        {
            dispatcher_task.abort();
            let _ = dispatcher_task.await;
        }
        if tokio::time::timeout(Duration::from_secs(5), &mut workload_task)
            .await
            .is_err()
        {
            workload_task.abort();
            let _ = workload_task.await;
        }
    }
    host.close().await;
    if host.has_unresolved_custody() {
        return Err(coded("acp_cleanup_failed"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::bound_observe_response;
    use crate::ipc;
    use sanctuary_wire::{GoBytes, MAX_FRAME_BYTES, Response, RunnerResponse, State};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn bound_observe_response_caps_native_tail_and_headless_prefix() -> TestResult {
        // 1. Huge native replay (200 KiB of multi-byte UTF-8 + tail marker):
        //    must fit within MAX_FRAME_BYTES, preserve UTF-8 boundary, and keep tail.
        let mut native_raw = "─".repeat(68_000).into_bytes();
        native_raw.extend_from_slice(b"TAIL_MARKER_END\n");
        let native_resp = Response {
            code: "ok".into(),
            state: State {
                execution: "cto".into(),
                ..State::default()
            },
            runner: Some(RunnerResponse {
                code: "ok".into(),
                data: GoBytes::from(native_raw),
                at_tail: true,
                ..RunnerResponse::default()
            }),
            ..Response::default()
        };
        let bounded = bound_observe_response(native_resp, true, 0);
        let frame = ipc::encode(&bounded)?;
        assert!(frame.len() <= MAX_FRAME_BYTES);
        let data: &[u8] = &bounded.runner.as_ref().ok_or("missing runner")?.data;
        assert!(!data.is_empty());
        assert_eq!(data[0] & 0xc0, 0xc0, "leading byte should be valid UTF-8 start");
        assert!(std::str::from_utf8(data)?.ends_with("TAIL_MARKER_END\n"));

        // 2. Huge headless output_log (64 KiB from offset 100):
        //    must keep prefix, set at_tail=false, and advance offset accurately.
        let headless_raw = vec![b'x'; 64 * 1024];
        let headless_resp = Response {
            code: "ok".into(),
            state: State {
                execution: "lead".into(),
                ..State::default()
            },
            runner: Some(RunnerResponse {
                code: "ok".into(),
                data: GoBytes::from(headless_raw.clone()),
                offset: 100 + headless_raw.len() as i64,
                base_offset: 100,
                at_tail: true,
                ..RunnerResponse::default()
            }),
            ..Response::default()
        };
        let bounded = bound_observe_response(headless_resp, false, 100);
        let frame = ipc::encode(&bounded)?;
        assert!(frame.len() <= MAX_FRAME_BYTES);
        let runner = bounded.runner.as_ref().ok_or("missing runner")?;
        assert!(!runner.at_tail);
        assert!(runner.data.len() > 30_000 && runner.data.len() < headless_raw.len());
        assert_eq!(runner.offset, 100 + runner.data.len() as i64);

        // 3. Positive control: small observe payload stays untouched.
        let small = Response {
            code: "ok".into(),
            state: State {
                execution: "small".into(),
                ..State::default()
            },
            runner: Some(RunnerResponse {
                code: "ok".into(),
                data: GoBytes::from(b"hello".to_vec()),
                offset: 5,
                at_tail: true,
                ..RunnerResponse::default()
            }),
            ..Response::default()
        };
        let bounded = bound_observe_response(small.clone(), true, 0);
        assert_eq!(bounded, small);
        Ok(())
    }

    // Claim (CONF-009 P1-8 / HS-ACP-008): independent live-attach `prompt` and
    // `cancel` streams over real UDS frames with a genuinely executing turn
    // refuse ALL 4 mid-attach guards (`session_frozen` incl. whitespace-only,
    // `access_locked`, `security_stopped`, `session_stopped`), disconnect cleanly,
    // leave the queue unchanged, and never cancel the active turn.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_acp_attach_refuses_prompt_and_cancel_across_all_guards_with_active_turn()
    -> TestResult {
        use crate::{
            HostConfig,
            host::{Host, Interactive},
            structured::{MockStructuredBackend, StructuredEventSink},
        };
        use sanctuary_store::SessionStore;
        use sanctuary_wire::{
            AcpAttachEvent, AcpPromptSubmit, AttachFrame, Request, Selection, WireAccessMode,
            WireFence, WireInputState, WireInteractiveBackend, WireMode, encode_acp_prompt_frame,
        };
        use std::sync::Arc;
        use std::time::{Duration, Instant};
        use tokio::io::BufReader;
        use tokio::sync::Semaphore;

        let dir = tempfile::Builder::new().prefix("srv-acp-guard-").tempdir_in("/tmp")?;
        let mut cfg = HostConfig::for_session(dir.path(), "srv-acp-guard")?;
        cfg.mode = WireMode::Interactive;
        cfg.interactive_backend = WireInteractiveBackend::Acp;
        cfg.cmd = Some("true".to_owned());
        cfg.selection = Selection {
            vendor: "fixture".to_owned(),
            model: "fixture-model".to_owned(),
            reasoning: "medium".to_owned(),
        };
        crate::detach::create_private_dir_tree(&cfg.state_dir)?;
        let store = SessionStore::open(&cfg.state_dir)?;
        let host = Host::new(cfg, store, None)?;
        host.commit(|_, s| {
            s.fence = Some(WireFence::Open);
            s.input_state = Some(WireInputState::Idle);
            Ok(())
        })?;
        let sink: Arc<dyn StructuredEventSink> = host.acp_transcript();
        let mock = MockStructuredBackend::new(1, "live-guard-sid", 3, Duration::from_secs(10), Some(sink));
        host.lock().interactive = Some(Interactive::Acp(mock.clone()));
        let (turn_id, _) = host.enqueue_acp_human_prompt("active-long-turn")?;

        // Drive the REAL production `flush_acp` so claim + `acp_inflight` + turn gate are live!
        let flush_host = Arc::clone(&host);
        let flush_mock = mock.clone();
        let flush_task = tokio::spawn(async move { flush_host.flush_acp(flush_mock).await });
        let dl = Instant::now() + Duration::from_secs(3);
        while host.snapshot().acp_inflight.is_none() && Instant::now() < dl {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            host.snapshot().acp_inflight.as_ref().map(|t| t.item_id.as_str()),
            Some(turn_id.as_str())
        );

        let open_attach = async |h: Arc<Host>| -> Result<
            (BufReader<tokio::net::UnixStream>, tokio::task::JoinHandle<()>),
            Box<dyn std::error::Error>,
        > {
            let (client_io, server_io) = tokio::net::UnixStream::pair()?;
            let permit = Arc::new(Semaphore::new(1)).acquire_owned().await?;
            let task = tokio::spawn(super::handle(
                h,
                ipc::peer_allowed(server_io, ipc::ListenAcl::Private)?,
                permit,
                Arc::new(super::StreamTracker::default()),
            ));
            let mut wire = BufReader::new(client_io);
            ipc::write_frame(
                wire.get_mut(),
                &Request {
                    op: "attach".into(),
                    execution: "srv-acp-guard".into(),
                    attach_rows: 24,
                    attach_cols: 80,
                    ..Request::default()
                },
            )
            .await?;
            let resp_bytes = ipc::read_frame(&mut wire)
                .await?
                .ok_or("missing attach handshake response")?;
            let resp: Response = serde_json::from_slice(&resp_bytes)?;
            assert_eq!(resp.code, "ok");
            Ok((wire, task))
        };

        type GuardMutator = fn(&mut State);
        let guards: [(&str, &str, GuardMutator); 5] = [
            ("session_frozen", "   \t  ", |s| {
                s.frozen = true;
                s.pre_freeze_fence = Some(WireFence::Open);
            }),
            ("session_frozen", "blocked-text", |s| {
                s.frozen = true;
                s.pre_freeze_fence = Some(WireFence::Open);
            }),
            ("access_locked", "locked-text", |s| {
                s.access_mode = Some(WireAccessMode::Locked);
            }),
            ("security_stopped", "sec-text", |s| {
                s.security_stopped = true;
                s.input_state = Some(WireInputState::SecurityStop);
            }),
            ("session_stopped", "stopped-text", |s| {
                s.stop_requested = true;
            }),
        ];

        let orig_queue = host.snapshot().pending_interactive.as_slice().to_vec();
        assert_eq!(orig_queue.len(), 1);
        assert_eq!(mock.cancel_count(), 0);

        for (idx, (expected_code, text, mutate)) in guards.iter().enumerate() {
            // Stream A: attach while open with active turn running, activate guard,
            // send real `prompt` frame -> MUST get refusal `PromptAck`, disconnect,
            // leave queue identity unchanged, and keep active turn running!
            let (mut stream_a, task_a) = open_attach(Arc::clone(&host)).await?;
            let saved = host.lock().state.clone();
            mutate(&mut host.lock().state);

            let req_id = format!("live-req-{idx}");
            let prompt_frame = encode_acp_prompt_frame(&AcpPromptSubmit {
                req_id: req_id.clone(),
                text: (*text).to_owned(),
                media_ids: Vec::new(),
            })?;
            ipc::write_frame(stream_a.get_mut(), &prompt_frame).await?;
            let mut saw_refusal = false;
            let mut a_closed = false;
            let d = Instant::now() + Duration::from_secs(4);
            while Instant::now() < d && (!saw_refusal || !a_closed) {
                match tokio::time::timeout(Duration::from_millis(300), ipc::read_frame(&mut stream_a))
                    .await
                {
                    Ok(Ok(Some(raw))) => {
                        let f: AttachFrame = serde_json::from_slice(&raw)?;
                        if f.kind == "acp_event"
                            && let Ok(AcpAttachEvent::PromptAck {
                                req_id: rid,
                                accepted,
                                code,
                                ..
                            }) = serde_json::from_slice::<AcpAttachEvent>(&f.data)
                            && rid == req_id
                        {
                            assert!(!accepted);
                            assert_eq!(code, *expected_code);
                            saw_refusal = true;
                        } else if f.kind == "detach" || f.kind == "exit" {
                            a_closed = true;
                        }
                    }
                    Ok(Ok(None)) | Ok(Err(_)) => a_closed = true,
                    Err(_) => {}
                }
            }
            assert!(saw_refusal, "Stream A must receive {expected_code} PromptAck");
            assert!(a_closed, "Stream A must disconnect on {expected_code}");
            let _ = tokio::time::timeout(Duration::from_secs(2), task_a).await;
            assert_eq!(
                host.snapshot().pending_interactive.as_slice(),
                orig_queue.as_slice(),
                "Stream A {expected_code} must leave queue identity unchanged"
            );
            assert_eq!(mock.cancel_count(), 0, "{expected_code} prompt must not invoke backend cancel");
            assert!(!flush_task.is_finished(), "{expected_code} prompt must not cancel active turn");

            // Restore open so independent Stream B can attach (exclusive single-client attach),
            // then activate guard and send real `cancel` frame -> MUST disconnect WITHOUT cancelling!
            host.lock().state = saved.clone();
            let (mut stream_b, task_b) = open_attach(Arc::clone(&host)).await?;
            mutate(&mut host.lock().state);
            ipc::write_frame(
                stream_b.get_mut(),
                &AttachFrame {
                    kind: "cancel".to_owned(),
                    ..AttachFrame::default()
                },
            )
            .await?;
            let mut b_closed = false;
            let d = Instant::now() + Duration::from_secs(4);
            while Instant::now() < d && !b_closed {
                match tokio::time::timeout(Duration::from_millis(300), ipc::read_frame(&mut stream_b))
                    .await
                {
                    Ok(Ok(Some(raw))) => {
                        let f: AttachFrame = serde_json::from_slice(&raw)?;
                        if f.kind == "detach" || f.kind == "exit" {
                            b_closed = true;
                        }
                    }
                    Ok(Ok(None)) | Ok(Err(_)) => b_closed = true,
                    Err(_) => {}
                }
            }
            assert!(b_closed, "Stream B must disconnect on {expected_code} cancel");
            let _ = tokio::time::timeout(Duration::from_secs(2), task_b).await;
            assert_eq!(
                host.snapshot().pending_interactive.as_slice(),
                orig_queue.as_slice(),
                "Stream B {expected_code} must leave queue identity unchanged before state restore"
            );
            assert_eq!(mock.cancel_count(), 0, "{expected_code} cancel must NOT invoke backend cancel");
            assert!(!flush_task.is_finished(), "{expected_code} cancel must NOT cancel active turn");

            host.lock().state = saved;
        }

        // Control: once open again, a live `cancel` frame cancels the active turn cleanly!
        let (mut stream_c, task_c) = open_attach(Arc::clone(&host)).await?;
        ipc::write_frame(
            stream_c.get_mut(),
            &AttachFrame {
                kind: "cancel".to_owned(),
                ..AttachFrame::default()
            },
        )
        .await?;
        assert!(tokio::time::timeout(Duration::from_secs(4), flush_task).await???);
        assert_eq!(mock.cancel_count(), 1, "control cancel must invoke backend cancel exactly once");
        assert!(host.snapshot().pending_interactive.is_empty());
        assert!(host.snapshot().acp_inflight.is_none());
        ipc::write_frame(
            stream_c.get_mut(),
            &AttachFrame {
                kind: "detach".to_owned(),
                ..AttachFrame::default()
            },
        )
        .await?;
        let _ = tokio::time::timeout(Duration::from_secs(2), task_c).await;
        host.close().await;
        Ok(())
    }

    // Claim (Option B / HS-ACP-010): `server::run` rejects relocated `--state`
    // on `interactive_backend = acp` fail-closed before creating directories,
    // while a native seat with relocated `--state` + `0770` group-shared socket
    // dir shuts down cleanly with ZERO false `custody.unresolved`!
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn acp_rejects_relocated_state_and_native_shared_socket_shutdown_is_clean() -> TestResult {
        use crate::{HostConfig, host::Host};
        use sanctuary_store::SessionStore;
        use sanctuary_wire::{Selection, WireInteractiveBackend, WireMode};
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::Builder::new().prefix("srv-optb-").tempdir_in("/tmp")?;

        // 1. Direct `server::run` refuses relocated `--state` on `acp` fail-closed!
        let mut acp_cfg = HostConfig::for_session(dir.path(), "acp-reloc")?;
        acp_cfg.mode = WireMode::Interactive;
        acp_cfg.interactive_backend = WireInteractiveBackend::Acp;
        acp_cfg.cmd = Some("true".to_owned());
        acp_cfg.state_dir = dir.path().join("relocated-acp-state");
        acp_cfg.selection = Selection {
            vendor: "fixture".to_owned(),
            model: "fixture-model".to_owned(),
            reasoning: "medium".to_owned(),
        };
        let err = super::run(acp_cfg.clone())
            .await
            .err()
            .ok_or("server::run must refuse relocated --state for ACP")?;
        assert_eq!(err.code(), "invalid_state_directory");
        assert!(
            !acp_cfg.state_dir.exists(),
            "refused ACP relocated --state must not create state_dir"
        );

        // 2. Native seat with relocated `--state` + `0770` default session dir
        //    (shared-socket layout) shuts down cleanly without arming/failing custody!
        let mut nat_cfg = HostConfig::for_session(dir.path(), "nat-shared")?;
        nat_cfg.mode = WireMode::Interactive;
        nat_cfg.interactive_backend = WireInteractiveBackend::Native;
        nat_cfg.state_dir = dir.path().join("private-native-state");
        nat_cfg.selection = Selection {
            vendor: "fixture".to_owned(),
            model: "fixture-model".to_owned(),
            reasoning: "medium".to_owned(),
        };
        let shared_sock_dir = dir.path().join("sessions/nat-shared");
        std::fs::create_dir_all(&shared_sock_dir)?;
        std::fs::set_permissions(&shared_sock_dir, std::fs::Permissions::from_mode(0o770))?;
        let store = SessionStore::open(&nat_cfg.state_dir)?;
        let nat_host = Host::new(nat_cfg.clone(), store, None)?;
        nat_host.close().await;
        assert!(
            !nat_host.has_unresolved_custody(),
            "native shutdown must never record false unresolved ACP custody"
        );
        assert!(!sanctuary_store::has_unresolved_custody(&nat_cfg.state_dir)?);
        let _reopened = SessionStore::open(&nat_cfg.state_dir)?;
        Ok(())
    }

    // Claim (DIR-259 P1-3, P1-7 & Test Tightening #2):
    // 1. Deterministic blocked-writer saturation (using retained `watch` state
    //    and an explicit pending-depth barrier, zero sleeps) proves `"detach"`
    //    stays responsive under permanent stall.
    // 2. Temporary output stall at exact `ATTACH_QUEUE_FRAMES` (64) applies
    //    bounded backpressure without disconnecting: after resuming reads, BOTH
    //    v2 (`set_model` + 3 prompts) AND unnegotiated v1 (2 prompts) clients
    //    receive every `PromptAck`/`SetModelAck` cleanly with zero dropped ACKs.
    // 3. Unnegotiated strict `SPEC-013` §3 v1 attach (`attach_acp_v2 = false`)
    //    omits ALL v2 events & additive fields across replay and live stream and
    //    refuses `"set_model"` with `decode_err`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn acp_attach_output_saturation_enforces_cap_and_keeps_detach_responsive() -> TestResult {
        use crate::{
            HostConfig,
            host::{Host, Interactive},
            structured::{MockStructuredBackend, StructuredEventSink},
        };
        use sanctuary_store::SessionStore;
        use sanctuary_wire::{
            AcpAttachEvent, AcpPromptSubmit, AcpSetModelSubmit, AttachFrame, Request, Selection,
            SlashCommand, WireFence, WireInputState, WireInteractiveBackend, WireMode,
            encode_acp_prompt_frame, encode_acp_set_model_frame,
        };
        use std::pin::Pin;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        use std::task::{Context, Poll, Waker};
        use std::time::{Duration, Instant};
        use tokio::io::{AsyncWrite, BufReader};
        use tokio::sync::watch;

        struct GatedWriter {
            inner: tokio::io::DuplexStream,
            block: Arc<AtomicBool>,
            stalled_tx: watch::Sender<bool>,
            waker: Arc<std::sync::Mutex<Option<Waker>>>,
        }
        impl AsyncWrite for GatedWriter {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                if self.block.load(Ordering::Acquire) {
                    if let Ok(mut slot) = self.waker.lock() {
                        *slot = Some(cx.waker().clone());
                    }
                    self.stalled_tx.send_replace(true);
                    return Poll::Pending;
                }
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }
            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                if self.block.load(Ordering::Acquire) {
                    if let Ok(mut slot) = self.waker.lock() {
                        *slot = Some(cx.waker().clone());
                    }
                    return Poll::Pending;
                }
                Pin::new(&mut self.inner).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let dir = tempfile::Builder::new().prefix("srv-acp-sat-").tempdir_in("/tmp")?;
        let mut cfg = HostConfig::for_session(dir.path(), "srv-acp-sat")?;
        cfg.mode = WireMode::Interactive;
        cfg.interactive_backend = WireInteractiveBackend::Acp;
        cfg.cmd = Some("true".to_owned());
        cfg.attach_write_timeout = Duration::from_secs(15);
        cfg.selection = Selection {
            vendor: "fixture".to_owned(),
            model: "fixture-model".to_owned(),
            reasoning: "medium".to_owned(),
        };
        crate::detach::create_private_dir_tree(&cfg.state_dir)?;
        let store = SessionStore::open(&cfg.state_dir)?;
        let host = Host::new(cfg, store, None)?;
        host.commit(|_, s| {
            s.fence = Some(WireFence::Open);
            s.input_state = Some(WireInputState::Idle);
            Ok(())
        })?;
        let sink: Arc<dyn StructuredEventSink> = host.acp_transcript();
        let mock = MockStructuredBackend::new(1, "sat-sid", 3, Duration::from_secs(5), Some(sink));
        let mock_dyn: Arc<dyn crate::structured::StructuredBackend> = mock.clone();
        host.lock().interactive = Some(Interactive::Acp(mock_dyn));

        struct GatedAttachHandle {
            client_in: tokio::net::UnixStream,
            client_out: tokio::io::DuplexStream,
            block: Arc<AtomicBool>,
            waker: Arc<std::sync::Mutex<Option<Waker>>>,
            stalled_rx: watch::Receiver<bool>,
            depth_rx: watch::Receiver<usize>,
            task: tokio::task::JoinHandle<()>,
        }
        impl GatedAttachHandle {
            fn unblock(&self) {
                self.block.store(false, Ordering::Release);
                if let Ok(mut slot) = self.waker.lock()
                    && let Some(w) = slot.take()
                {
                    w.wake();
                }
            }
        }
        let open_gated_attach = async |h: Arc<Host>,
                                       acp_v2: bool|
               -> Result<GatedAttachHandle, Box<dyn std::error::Error>> {
            let (client_in, server_in) = tokio::net::UnixStream::pair()?;
            let (stream, _) =
                ipc::peer_allowed(server_in, ipc::ListenAcl::Private)?.into_parts();
            let (server_io, _) = tokio::io::split(stream);
            let (mut client_out, server_out) = tokio::io::duplex(256 * 1024);
            let block = Arc::new(AtomicBool::new(false));
            let waker = Arc::new(std::sync::Mutex::new(None));
            let (stalled_tx, stalled_rx) = watch::channel(false);
            let (depth_tx, depth_rx) = watch::channel(0usize);
            let gated = GatedWriter {
                inner: server_out,
                block: Arc::clone(&block),
                stalled_tx,
                waker: Arc::clone(&waker),
            };
            let req = Request {
                op: "attach".into(),
                execution: "srv-acp-sat".into(),
                attach_rows: 24,
                attach_cols: 80,
                attach_acp_v2: acp_v2,
                ..Request::default()
            };
            let task = tokio::spawn(super::serve_attach_acp_inner(
                h,
                BufReader::new(server_io),
                gated,
                req,
                Some(depth_tx),
            ));
            let mut out_reader = BufReader::new(&mut client_out);
            let resp_raw = ipc::read_frame(&mut out_reader)
                .await?
                .ok_or("missing attach ok response")?;
            let resp: Response = serde_json::from_slice(&resp_raw)?;
            assert_eq!(resp.code, "ok");
            let mut saw_replay_end = false;
            let mut saw_initial_ready = false;
            let mut saw_caps = false;
            let dl = Instant::now() + Duration::from_secs(2);
            while !saw_initial_ready && Instant::now() < dl {
                let raw = tokio::time::timeout_at(dl.into(), ipc::read_frame(&mut out_reader))
                    .await
                    .map_err(|_| "timed out waiting for initial attach handshake events")??
                    .ok_or("unexpected EOF before initial handshake events")?;
                let f: AttachFrame = serde_json::from_slice(&raw)?;
                if f.kind == "acp_event" {
                    let ev = serde_json::from_slice::<AcpAttachEvent>(&f.data)?;
                    if matches!(ev, AcpAttachEvent::ReplayEnd { .. }) {
                        saw_replay_end = true;
                        continue;
                    }
                    if !saw_replay_end {
                        continue;
                    }
                    if acp_v2
                        && matches!(
                            ev,
                            AcpAttachEvent::Capabilities {
                                supports_promote_queued: true,
                                ..
                            }
                        )
                    {
                        saw_caps = true;
                    }
                    if (acp_v2 && saw_caps && matches!(ev, AcpAttachEvent::QueueSnapshot { .. }))
                        || (!acp_v2 && matches!(ev, AcpAttachEvent::Status { .. }))
                    {
                        saw_initial_ready = true;
                    }
                }
            }
            assert!(saw_initial_ready, "must observe initial attach handshake events");
            if acp_v2 {
                assert!(saw_caps, "v2 handshake must advertise Capabilities before QueueSnapshot");
            }
            Ok(GatedAttachHandle {
                client_in,
                client_out,
                block,
                waker,
                stalled_rx,
                depth_rx,
                task,
            })
        };

        // 1. Sub-case A: deterministically stall writer + wait on retained `stalled_rx`
        //    and broadcast partition saturation (`ATTACH_BROADCAST_SAT_DEPTH == 44`),
        //    then verify `"detach"` on dedicated `ctrl_rx` completes promptly (< 2s).
        let mut h_a = open_gated_attach(Arc::clone(&host), true).await?;
        h_a.block.store(true, Ordering::Release);
        let chunk = "x".repeat(64);
        host.acp_transcript().push_assistant_chunk("t-sat-a", &chunk);
        tokio::time::timeout(Duration::from_secs(2), h_a.stalled_rx.wait_for(|&v| v)).await??;
        for _ in 0..140 {
            host.acp_transcript().push_assistant_chunk("t-sat-a", &chunk);
        }
        tokio::time::timeout(
            Duration::from_secs(2),
            h_a.depth_rx
                .wait_for(|&d| d >= super::ATTACH_BROADCAST_SAT_DEPTH),
        )
        .await??;
        assert!(*h_a.depth_rx.borrow() <= super::ATTACH_BROADCAST_CAP);
        ipc::write_frame(
            &mut h_a.client_in,
            &AttachFrame {
                kind: "detach".to_owned(),
                ..AttachFrame::default()
            },
        )
        .await?;
        tokio::time::timeout(Duration::from_secs(2), h_a.task).await??;
        let log_a = std::fs::read_to_string(host.cfg.state_dir.join("host.log"))?;
        assert!(
            log_a.contains("reason=detach"),
            "detach under saturated output must finish cleanly: {log_a}"
        );

        // 2. Sub-case B (partitioned fair queues + valid-submission ACK guarantee):
        //    Saturate broadcast partition (`44`), then submit `set_model` + 3 prompts
        //    (`sat-p-0..2`); dedicated ACK partition admits all 4 without broadcast
        //    starvation (`total_pending <= ATTACH_QUEUE_FRAMES`), and unblocking
        //    delivers ALL 4 ACKs cleanly!
        let mut h_b = open_gated_attach(Arc::clone(&host), true).await?;
        h_b.block.store(true, Ordering::Release);
        host.acp_transcript().push_assistant_chunk("t-sat-b", &chunk);
        tokio::time::timeout(Duration::from_secs(2), h_b.stalled_rx.wait_for(|&v| v)).await??;
        for _ in 0..140 {
            host.acp_transcript().push_assistant_chunk("t-sat-b", &chunk);
        }
        tokio::time::timeout(
            Duration::from_secs(2),
            h_b.depth_rx
                .wait_for(|&d| d >= super::ATTACH_BROADCAST_SAT_DEPTH),
        )
        .await??;
        let sm_frame = encode_acp_set_model_frame(&AcpSetModelSubmit {
            req_id: "sat-sm-1".to_owned(),
            model_id: "model-next".to_owned(),
        })?;
        ipc::write_frame(&mut h_b.client_in, &sm_frame).await?;
        for idx in 0..3 {
            let pf = encode_acp_prompt_frame(&AcpPromptSubmit {
                req_id: format!("sat-p-{idx}"),
                text: format!("prompt-{idx}"),
                media_ids: Vec::new(),
            })?;
            ipc::write_frame(&mut h_b.client_in, &pf).await?;
        }
        tokio::time::timeout(
            Duration::from_secs(2),
            h_b.depth_rx
                .wait_for(|&d| d >= super::ATTACH_BROADCAST_SAT_DEPTH + 4),
        )
        .await??;
        assert!(*h_b.depth_rx.borrow() <= super::ATTACH_QUEUE_FRAMES);
        assert!(
            !h_b.task.is_finished(),
            "temporary output stall MUST backpressure rather than disconnect valid submissions"
        );
        assert_eq!(host.snapshot().pending_interactive.len(), 3);
        h_b.unblock();
        let mut b_reader = BufReader::new(&mut h_b.client_out);
        let mut got_p_acks = std::collections::HashSet::new();
        let mut got_sm_ack = false;
        let dl_b = Instant::now() + Duration::from_secs(5);
        while (got_p_acks.len() < 3 || !got_sm_ack) && Instant::now() < dl_b {
            let raw = ipc::read_frame(&mut b_reader)
                .await?
                .ok_or("unexpected EOF while draining backpressured ACKs")?;
            let f: AttachFrame = serde_json::from_slice(&raw)?;
            if f.kind == "acp_event" {
                match serde_json::from_slice::<AcpAttachEvent>(&f.data)? {
                    AcpAttachEvent::PromptAck {
                        req_id, accepted, ..
                    } => {
                        assert!(accepted, "backpressured prompt {req_id} must be accepted");
                        got_p_acks.insert(req_id);
                    }
                    AcpAttachEvent::SetModelAck {
                        req_id, accepted, ..
                    } => {
                        assert!(accepted, "backpressured set_model {req_id} must be accepted");
                        assert_eq!(req_id, "sat-sm-1");
                        got_sm_ack = true;
                    }
                    _ => {}
                }
            }
        }
        assert_eq!(got_p_acks.len(), 3, "every valid prompt must receive PromptAck: {got_p_acks:?}");
        assert!(got_sm_ack, "set_model must receive SetModelAck");
        assert_eq!(host.snapshot().pending_interactive.len(), 3);
        ipc::write_frame(
            &mut h_b.client_in,
            &AttachFrame {
                kind: "detach".to_owned(),
                ..AttachFrame::default()
            },
        )
        .await?;
        tokio::time::timeout(Duration::from_secs(2), h_b.task).await??;

        // 3. Sub-case C (`SPEC-013` §3 strict v1 compatibility + temporary stall ACK guarantee):
        //    Unnegotiated client (`attach_acp_v2: false`) MUST receive ONLY strict v1 events/fields,
        //    survive temporary output saturation with every valid `PromptAck` delivered, AND
        //    reject `"set_model"` with `decode_err`!
        host.acp_transcript().push_available_commands(vec![SlashCommand {
            name: "compact".to_owned(),
            description: "Compact".to_owned(),
            input_hint: String::new(),
        }]);
        host.acp_transcript().push_model_info("v2-model".to_owned(), vec![], true);
        host.acp_transcript().push_thought_chunk("t-v1", "hidden-v2-thought");
        host.acp_transcript()
            .push_tool_call("t-v1", "tc-v1", "execute", "Run", "completed", "secret-detail");
        host.acp_transcript().push_assistant_chunk("t-v1", "visible-v1-text");
        let mut h_v1 = open_gated_attach(Arc::clone(&host), false).await?;
        h_v1.block.store(true, Ordering::Release);
        host.acp_transcript().push_thought_chunk("t-v1-live", "live-hidden-thought");
        host.acp_transcript().push_assistant_chunk("t-v1-live", "live-v1-text");
        tokio::time::timeout(Duration::from_secs(2), h_v1.stalled_rx.wait_for(|&v| v)).await??;
        for _ in 0..140 {
            host.acp_transcript().push_assistant_chunk("t-v1-live", &chunk);
        }
        tokio::time::timeout(
            Duration::from_secs(2),
            h_v1.depth_rx
                .wait_for(|&d| d >= super::ATTACH_BROADCAST_SAT_DEPTH),
        )
        .await??;
        for idx in 0..3 {
            let pf = encode_acp_prompt_frame(&AcpPromptSubmit {
                req_id: format!("v1-p-{idx}"),
                text: format!("v1-prompt-{idx}"),
                media_ids: Vec::new(),
            })?;
            ipc::write_frame(&mut h_v1.client_in, &pf).await?;
        }
        tokio::time::timeout(
            Duration::from_secs(2),
            h_v1.depth_rx
                .wait_for(|&d| d >= super::ATTACH_BROADCAST_SAT_DEPTH + 3),
        )
        .await??;
        assert!(*h_v1.depth_rx.borrow() <= super::ATTACH_QUEUE_FRAMES);
        assert!(!h_v1.task.is_finished(), "v1 client must not disconnect on temporary stall");
        h_v1.unblock();
        let mut v1_reader = BufReader::new(&mut h_v1.client_out);
        let mut saw_live_v1 = false;
        let mut got_v1_acks = std::collections::HashSet::new();
        let dl_v1 = Instant::now() + Duration::from_secs(5);
        while (!saw_live_v1 || got_v1_acks.len() < 3) && Instant::now() < dl_v1 {
            let raw = ipc::read_frame(&mut v1_reader)
                .await?
                .ok_or("unexpected v1 EOF")?;
            let f: AttachFrame = serde_json::from_slice(&raw)?;
            assert_eq!(f.kind, "acp_event");
            let v: serde_json::Value = serde_json::from_slice(&f.data)?;
            let ev_name = v.get("event").and_then(serde_json::Value::as_str).unwrap_or("");
            assert!(
                matches!(
                    ev_name,
                    "replay_end"
                        | "status"
                        | "turn_start"
                        | "assistant_chunk"
                        | "tool_call"
                        | "turn_end"
                        | "system_notice"
                        | "prompt_ack"
                ),
                "unnegotiated v1 client received non-SPEC-013 event: {v}"
            );
            assert!(v.get("model").is_none(), "v1 status must omit v2 model field: {v}");
            if ev_name == "tool_call" {
                assert!(v.get("detail").is_none(), "v1 tool_call must omit v2 detail: {v}");
                assert!(v.get("kind").is_none(), "v1 tool_call must omit v2 kind: {v}");
            }
            if ev_name == "assistant_chunk"
                && v.get("text").and_then(serde_json::Value::as_str) == Some("live-v1-text")
            {
                saw_live_v1 = true;
            }
            if ev_name == "prompt_ack"
                && let Some(rid) = v.get("req_id").and_then(serde_json::Value::as_str)
            {
                assert_eq!(v.get("accepted").and_then(serde_json::Value::as_bool), Some(true));
                got_v1_acks.insert(rid.to_owned());
            }
        }
        assert!(saw_live_v1, "v1 client must receive live v1 assistant_chunk");
        assert_eq!(got_v1_acks.len(), 3, "v1 client must receive all 3 PromptAcks: {got_v1_acks:?}");
        // Unnegotiated v1 client sending `set_model` MUST disconnect with `decode_err`!
        let sm_v1 = encode_acp_set_model_frame(&AcpSetModelSubmit {
            req_id: "v1-sm".to_owned(),
            model_id: "m".to_owned(),
        })?;
        ipc::write_frame(&mut h_v1.client_in, &sm_v1).await?;
        tokio::time::timeout(Duration::from_secs(2), h_v1.task).await??;
        let log_v1 = std::fs::read_to_string(host.cfg.state_dir.join("host.log"))?;
        assert!(
            log_v1.contains("reason=decode_err"),
            "v1 client sending set_model must disconnect with decode_err: {log_v1}"
        );

        // 4. Sub-case D (`DIR-264` Pillar 0 + 3B):
        //    (a) Separated `ctrl_rx`: saturate `out_tx` (64) + broadcast partition (46)
        //        + ALL 15 ACK slots + 8 `req_rx` slots under stalled writer and verify
        //        `"detach"` still arrives on `ctrl_rx` and disconnects promptly (< 2s)!
        let mut h_ctrl = open_gated_attach(Arc::clone(&host), true).await?;
        h_ctrl.block.store(true, Ordering::Release);
        host.acp_transcript().push_assistant_chunk("t-ctrl", "stall");
        tokio::time::timeout(Duration::from_secs(2), h_ctrl.stalled_rx.wait_for(|&v| v)).await??;
        for _ in 0..140 {
            host.acp_transcript().push_assistant_chunk("t-ctrl", &chunk);
        }
        tokio::time::timeout(
            Duration::from_secs(2),
            h_ctrl
                .depth_rx
                .wait_for(|&d| d >= super::ATTACH_BROADCAST_SAT_DEPTH),
        )
        .await??;
        // Synchronize filling the 15 ACK slots FIRST before filling the 8 non-blocking
        // `req_tx` slots so `try_send` does not overflow prematurely (`HS-ACP-013`).
        for idx in 0..super::ATTACH_ACK_CAP {
            let pf = encode_acp_prompt_frame(&AcpPromptSubmit {
                req_id: format!("ctrl-p-{idx}"),
                text: format!("p-{idx}"),
                media_ids: Vec::new(),
            })?;
            ipc::write_frame(&mut h_ctrl.client_in, &pf).await?;
            tokio::time::timeout(
                Duration::from_secs(2),
                h_ctrl
                    .depth_rx
                    .wait_for(|&d| d > super::ATTACH_BROADCAST_SAT_DEPTH + idx),
            )
            .await??;
        }
        for idx in super::ATTACH_ACK_CAP..(super::ATTACH_ACK_CAP + super::ATTACH_DEFERRED_REQS) {
            let pf = encode_acp_prompt_frame(&AcpPromptSubmit {
                req_id: format!("ctrl-p-{idx}"),
                text: format!("p-{idx}"),
                media_ids: Vec::new(),
            })?;
            ipc::write_frame(&mut h_ctrl.client_in, &pf).await?;
        }
        // Saturated `"cancel"` on dedicated `ctrl_rx` MUST reach active turn promptly
        // while `out_tx`, broadcast partition, 15 ACK slots, and 8 `req_rx` slots are ALL full!
        let cancels_before = mock.cancel_count();
        crate::structured::StructuredBackend::register_turn(mock.as_ref(), 77);
        host.arm_mock_active_acp_turn_for_test(1, 77);
        ipc::write_frame(
            &mut h_ctrl.client_in,
            &AttachFrame {
                kind: "cancel".to_owned(),
                ..AttachFrame::default()
            },
        )
        .await?;
        let dl_cancel = Instant::now() + Duration::from_secs(2);
        while mock.cancel_count() == cancels_before && Instant::now() < dl_cancel {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        host.clear_mock_active_acp_turn_for_test();
        crate::structured::StructuredBackend::unregister_turn(mock.as_ref(), 77);
        assert_eq!(
            mock.cancel_count(),
            cancels_before + 1,
            "saturated cancel control frame on ctrl_rx MUST trigger active turn cancel"
        );
        ipc::write_frame(
            &mut h_ctrl.client_in,
            &AttachFrame {
                kind: "detach".to_owned(),
                ..AttachFrame::default()
            },
        )
        .await?;
        tokio::time::timeout(Duration::from_secs(2), h_ctrl.task).await??;

        //    (a2) Starvation-free FIFO mixed ACK ordering (`DIR-264` Gate-2 P1 #2):
        //         With a PromptAck already pending in `pending_acks` ahead of a
        //         completing `set_model`, `PromptAck` MUST drain strictly BEFORE
        //         the later `SetModelAck`, and repeated mixed switches MUST NOT
        //         starve regular `PromptAck`s!
        let mut h_fair = open_gated_attach(Arc::clone(&host), true).await?;
        h_fair.block.store(true, Ordering::Release);
        host.acp_transcript().push_assistant_chunk("t-fair", "stall-fair");
        tokio::time::timeout(Duration::from_secs(2), h_fair.stalled_rx.wait_for(|&v| v)).await??;
        for _ in 0..140 {
            host.acp_transcript().push_assistant_chunk("t-fair", &chunk);
        }
        tokio::time::timeout(
            Duration::from_secs(2),
            h_fair
                .depth_rx
                .wait_for(|&d| d >= super::ATTACH_BROADCAST_SAT_DEPTH),
        )
        .await??;
        let fair_p1 = encode_acp_prompt_frame(&AcpPromptSubmit {
            req_id: "fair-p-1".to_owned(),
            text: "fair-prompt-1".to_owned(),
            media_ids: Vec::new(),
        })?;
        let fair_sm1 = encode_acp_set_model_frame(&AcpSetModelSubmit {
            req_id: "fair-sm-1".to_owned(),
            model_id: "model-fair-1".to_owned(),
        })?;
        let fair_p2 = encode_acp_prompt_frame(&AcpPromptSubmit {
            req_id: "fair-p-2".to_owned(),
            text: "fair-prompt-2".to_owned(),
            media_ids: Vec::new(),
        })?;
        ipc::write_frame(&mut h_fair.client_in, &fair_p1).await?;
        tokio::time::timeout(
            Duration::from_secs(2),
            h_fair
                .depth_rx
                .wait_for(|&d| d > super::ATTACH_BROADCAST_SAT_DEPTH),
        )
        .await??;
        ipc::write_frame(&mut h_fair.client_in, &fair_sm1).await?;
        // Synchronize on actual `mock.current_model()` completion (NOT inflight reservation!)
        // before queuing `fair-p-2` and unblocking (`DIR-264` Gate-2 P2)!
        let dl_sm1 = Instant::now() + Duration::from_secs(2);
        while mock.current_model() != "model-fair-1" && Instant::now() < dl_sm1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(mock.current_model(), "model-fair-1");
        ipc::write_frame(&mut h_fair.client_in, &fair_p2).await?;
        tokio::time::timeout(
            Duration::from_secs(2),
            h_fair
                .depth_rx
                .wait_for(|&d| d >= super::ATTACH_BROADCAST_SAT_DEPTH + 3),
        )
        .await??;
        h_fair.unblock();
        // Drive 2 more interleaved `(SetModel, Prompt)` rounds after unblock and verify
        // ALL 7 unique mixed ACKs arrive with `fair-p-1` strictly ahead of `fair-sm-1`!
        let mut fair_reader = BufReader::new(&mut h_fair.client_out);
        let mut fair_order = Vec::new();
        let mut fair_seen = std::collections::HashSet::new();
        let mut extra_sent = 0usize;
        let dl_fair = Instant::now() + Duration::from_secs(5);
        while fair_seen.len() < 7 && Instant::now() < dl_fair {
            let raw = tokio::time::timeout_at(dl_fair.into(), ipc::read_frame(&mut fair_reader))
                .await
                .map_err(|_| "timed out reading mixed ACK fairness frames")??
                .ok_or("unexpected EOF in mixed ACK fairness check")?;
            let f: AttachFrame = serde_json::from_slice(&raw)?;
            if f.kind == "acp_event" {
                match serde_json::from_slice::<AcpAttachEvent>(&f.data)? {
                    AcpAttachEvent::PromptAck { req_id, accepted, .. }
                        if req_id.starts_with("fair-p-") =>
                    {
                        assert!(accepted, "expected accepted PromptAck for {req_id}");
                        assert!(fair_seen.insert(req_id.clone()), "duplicate ACK {req_id}");
                        fair_order.push(req_id);
                    }
                    AcpAttachEvent::SetModelAck { req_id, accepted, .. }
                        if req_id.starts_with("fair-sm-") =>
                    {
                        assert!(accepted, "expected accepted SetModelAck for {req_id}");
                        assert!(fair_seen.insert(req_id.clone()), "duplicate ACK {req_id}");
                        fair_order.push(req_id);
                        if extra_sent < 2 {
                            extra_sent += 1;
                            let next_sm = encode_acp_set_model_frame(&AcpSetModelSubmit {
                                req_id: format!("fair-sm-{}", extra_sent + 1),
                                model_id: format!("model-fair-{}", extra_sent + 1),
                            })?;
                            let next_p = encode_acp_prompt_frame(&AcpPromptSubmit {
                                req_id: format!("fair-p-{}", extra_sent + 2),
                                text: format!("fair-prompt-{}", extra_sent + 2),
                                media_ids: Vec::new(),
                            })?;
                            ipc::write_frame(&mut h_fair.client_in, &next_sm).await?;
                            ipc::write_frame(&mut h_fair.client_in, &next_p).await?;
                        }
                    }
                    _ => {}
                }
            }
        }
        assert_eq!(
            fair_order.first().map(String::as_str),
            Some("fair-p-1"),
            "earlier PromptAck MUST be served strictly before later SetModelAck: {fair_order:?}"
        );
        assert_eq!(
            fair_seen.len(),
            7,
            "all 7 unique mixed PromptAck + SetModelAck frames across 3 switches must arrive: {fair_order:?}"
        );
        ipc::write_frame(
            &mut h_fair.client_in,
            &AttachFrame {
                kind: "detach".to_owned(),
                ..AttachFrame::default()
            },
        )
        .await?;
        tokio::time::timeout(Duration::from_secs(2), h_fair.task).await??;

        //    (b) Synchronized CONCURRENT broadcast lag recovery: flood >512 chunks
        //        before unblock, then synchronize live post-unblock producer chunks
        //        while draining, asserting accurate `skipped >= 512`, authoritative
        //        `QueueSnapshot`, strictly increasing post-lag sequences `> pre_lag_seq`,
        //        AND delivery of genuinely post-unblock live chunks!
        let mut h_lag = open_gated_attach(Arc::clone(&host), true).await?;
        h_lag.block.store(true, Ordering::Release);
        host.acp_transcript()
            .push_assistant_chunk("t-lag", "trigger-stall");
        let (_, _, pre_lag_seq, _) = host.acp_transcript().snapshot_and_subscribe_with_caps();
        tokio::time::timeout(Duration::from_secs(2), h_lag.stalled_rx.wait_for(|&v| v)).await??;
        let prod_stop = Arc::new(AtomicBool::new(false));
        let prod_stop_c = Arc::clone(&prod_stop);
        let prod_go = Arc::new(tokio::sync::Notify::new());
        let prod_go_c = Arc::clone(&prod_go);
        let prod_tr = host.acp_transcript();
        for i in 0..800usize {
            host.acp_transcript()
                .push_assistant_chunk("t-lag", &format!("lag-ev-{i}"));
        }
        let producer = tokio::spawn(async move {
            prod_go_c.notified().await;
            let mut i = 0usize;
            while !prod_stop_c.load(Ordering::Acquire) {
                prod_tr.push_assistant_chunk("t-lag", &format!("live-post-unblock-{i}"));
                i = i.wrapping_add(1);
                if i.is_multiple_of(8) {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
        });
        // Gate-2 R3 P2-8: update authoritative image capability before unblocking
        // so lag recovery MUST emit refreshed `Capabilities { agent_supports_images: true }`!
        host.acp_transcript()
            .reset_capabilities_for_promoted_generation(2, true);
        h_lag.unblock();
        prod_go.notify_one();
        let mut lag_reader = BufReader::new(&mut h_lag.client_out);
        let mut saw_lag_warn = false;
        let mut max_reported_skipped = 0u64;
        let mut saw_lag_qsnap = false;
        let mut saw_lag_caps_img = false;
        let mut post_lag_seqs: Vec<u64> = Vec::new();
        let mut saw_live_post_unblock = false;
        let dl_lag = Instant::now() + Duration::from_secs(5);
        while (!saw_lag_warn
            || !saw_lag_qsnap
            || !saw_lag_caps_img
            || post_lag_seqs.len() < 3
            || !saw_live_post_unblock)
            && Instant::now() < dl_lag
        {
            let raw = tokio::time::timeout_at(dl_lag.into(), ipc::read_frame(&mut lag_reader))
                .await
                .map_err(|_| "timed out reading lag recovery frames")??
                .ok_or("unexpected EOF during lag recovery")?;
            let f: AttachFrame = serde_json::from_slice(&raw)?;
            if f.kind == "acp_event" {
                match serde_json::from_slice::<AcpAttachEvent>(&f.data)? {
                    AcpAttachEvent::SystemNotice { text, .. }
                        if text.contains("attach transcript lagged") =>
                    {
                        saw_lag_warn = true;
                        if let Some(n) = text
                            .split("skipped ")
                            .nth(1)
                            .and_then(|s| s.split_whitespace().next())
                            .and_then(|n| n.parse::<u64>().ok())
                        {
                            max_reported_skipped = max_reported_skipped.max(n);
                        }
                    }
                    AcpAttachEvent::QueueSnapshot { .. } if saw_lag_warn => {
                        saw_lag_qsnap = true;
                    }
                    AcpAttachEvent::Capabilities {
                        supports_image_attachments,
                        agent_supports_images,
                        ..
                    } if saw_lag_warn => {
                        if supports_image_attachments && agent_supports_images {
                            saw_lag_caps_img = true;
                        }
                    }
                    AcpAttachEvent::AssistantChunk { seq, text, .. } if saw_lag_warn => {
                        assert!(
                            seq > pre_lag_seq,
                            "post-lag chunk seq {seq} must be strictly > pre_lag_seq {pre_lag_seq}"
                        );
                        if let Some(&prev) = post_lag_seqs.last() {
                            assert!(
                                seq > prev,
                                "post-lag sequences must be strictly increasing ({seq} <= {prev})"
                            );
                        }
                        if text.starts_with("live-post-unblock-") {
                            saw_live_post_unblock = true;
                        }
                        post_lag_seqs.push(seq);
                    }
                    _ => {}
                }
            }
        }
        prod_stop.store(true, Ordering::Release);
        let _ = producer.await;
        assert!(saw_lag_warn, "expected coalesced lag warning");
        assert!(
            max_reported_skipped >= 512,
            "expected accurate lag omission count >= 512 (got {max_reported_skipped})"
        );
        assert!(saw_lag_qsnap, "expected authoritative QueueSnapshot right after lag");
        assert!(
            saw_lag_caps_img,
            "expected authoritative Capabilities refresh with agent_supports_images=true after lag (R3 P2-8)"
        );
        assert!(
            post_lag_seqs.len() >= 3 && saw_live_post_unblock,
            "concurrent producer must deliver >=3 strictly increasing post-lag events incl. live post-unblock chunks (got {post_lag_seqs:?}, live={saw_live_post_unblock})"
        );
        ipc::write_frame(
            &mut h_lag.client_in,
            &AttachFrame {
                kind: "detach".to_owned(),
                ..AttachFrame::default()
            },
        )
        .await?;
        tokio::time::timeout(Duration::from_secs(2), h_lag.task).await??;

        //    (c) Half-close stdin EOF with in-flight `set_model` + `promote_queued` v2/v1!
        let mock_gate = Arc::new(tokio::sync::Notify::new());
        let gated_mock = MockStructuredBackend::new(
            2,
            "eof-sid",
            3,
            Duration::from_secs(5),
            Some(host.acp_transcript()),
        );
        gated_mock.set_model_gate(Some(Arc::clone(&mock_gate)));
        host.lock().interactive = Some(Interactive::Acp(gated_mock.clone()));

        let mut h_eof = open_gated_attach(Arc::clone(&host), true).await?;
        // Verify `promote_queued` on v2 returns `PromoteAck` (`accepted: true`) for queued human!
        let prm_frame = sanctuary_wire::encode_acp_promote_frame(
            &sanctuary_wire::AcpPromoteQueuedSubmit {
                req_id: "prm-v2-1".to_owned(),
                item_id: String::new(),
                item_rev: 0,
            },
        )?;
        ipc::write_frame(&mut h_eof.client_in, &prm_frame).await?;
        // Send gated `set_model`, then IMMEDIATELY half-close stdin (`drop(client_in)`)!
        let sm_eof = encode_acp_set_model_frame(&AcpSetModelSubmit {
            req_id: "eof-sm-1".to_owned(),
            model_id: "model-eof".to_owned(),
        })?;
        ipc::write_frame(&mut h_eof.client_in, &sm_eof).await?;
        drop(h_eof.client_in);
        tokio::time::sleep(Duration::from_millis(50)).await;
        mock_gate.notify_one();

        let mut eof_reader = BufReader::new(&mut h_eof.client_out);
        let mut saw_prm_ack = false;
        let mut saw_eof_sm_ack = false;
        let dl_eof = Instant::now() + Duration::from_secs(5);
        while Instant::now() < dl_eof {
            match tokio::time::timeout_at(dl_eof.into(), ipc::read_frame(&mut eof_reader))
                .await
                .map_err(|_| "timed out reading half-close EOF frames")??
            {
                None => break,
                Some(raw) => {
                    let f: AttachFrame = serde_json::from_slice(&raw)?;
                    if f.kind == "acp_event" {
                        match serde_json::from_slice::<AcpAttachEvent>(&f.data)? {
                            AcpAttachEvent::PromoteAck {
                                req_id, accepted, ..
                            } if req_id == "prm-v2-1" => {
                                assert!(accepted, "expected PromoteAck accepted=true");
                                saw_prm_ack = true;
                            }
                            AcpAttachEvent::SetModelAck {
                                req_id, accepted, ..
                            } if req_id == "eof-sm-1" => {
                                assert!(accepted, "expected half-close EOF SetModelAck accepted=true");
                                saw_eof_sm_ack = true;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        assert!(saw_prm_ack, "v2 promote_queued must deliver PromoteAck");
        assert!(
            saw_eof_sm_ack,
            "half-close stdin EOF must drain in-flight set_model and flush SetModelAck"
        );
        tokio::time::timeout(Duration::from_secs(2), h_eof.task).await??;

        // Strict v1 client sending `promote_queued` MUST disconnect with exact `reason=decode_err`!
        let log_before_v1_prm = std::fs::read_to_string(host.cfg.state_dir.join("host.log"))?;
        let mut h_v1_prm = open_gated_attach(Arc::clone(&host), false).await?;
        ipc::write_frame(&mut h_v1_prm.client_in, &prm_frame).await?;
        tokio::time::timeout(Duration::from_secs(2), h_v1_prm.task).await??;
        let log_after_v1_prm = std::fs::read_to_string(host.cfg.state_dir.join("host.log"))?;
        let log_delta = &log_after_v1_prm[log_before_v1_prm.len()..];
        assert!(
            log_delta.contains("reason=decode_err"),
            "v1 client sending promote_queued must log reason=decode_err: {log_delta}"
        );

        // Verify closed `PromoteAck` refusal vocabulary mapping across storage/capacity errors!
        assert_eq!(
            super::map_promote_error(&sanctuary_store::StoreError::StateUpdateUnknown.into()),
            ("host_storage_unavailable", Some("shutdown"))
        );
        assert_eq!(
            super::map_promote_error(&sanctuary_store::StoreError::StateCapacityExceeded.into()),
            ("state_capacity_exceeded", None)
        );
        assert_eq!(
            super::map_promote_error(&crate::TransportError::coded(
                "item_protected",
                "protected"
            )),
            ("item_protected", None)
        );

        // Actual shutdown during an in-flight ACK write: stall writer with an accepted
        // PromptAck in `out_tx`, trigger `host.trigger_shutdown()` (actual host shutdown
        // signal observed by `serve_attach_acp_inner`), unblock writer AFTER 400ms
        // (> 250ms ATTACH_CLOSE_TIMEOUT, < 5s ack_close_budget), and prove the client
        // STILL receives the accepted `PromptAck` and disconnects cleanly with `reason=shutdown`!
        let log_before_shut = std::fs::read_to_string(host.cfg.state_dir.join("host.log"))?;
        let mut h_shut = open_gated_attach(Arc::clone(&host), true).await?;
        h_shut.block.store(true, Ordering::Release);
        let shut_pf = encode_acp_prompt_frame(&AcpPromptSubmit {
            req_id: "shut-ack-1".to_owned(),
            text: "survive shutdown flush".to_owned(),
            media_ids: Vec::new(),
        })?;
        ipc::write_frame(&mut h_shut.client_in, &shut_pf).await?;
        tokio::time::timeout(Duration::from_secs(2), h_shut.stalled_rx.wait_for(|&v| v)).await??;
        host.trigger_shutdown();
        tokio::time::sleep(Duration::from_millis(400)).await;
        h_shut.unblock();
        let mut shut_reader = BufReader::new(&mut h_shut.client_out);
        let mut saw_shut_ack = false;
        let dl_shut = Instant::now() + Duration::from_secs(5);
        while Instant::now() < dl_shut {
            match tokio::time::timeout_at(dl_shut.into(), ipc::read_frame(&mut shut_reader))
                .await
                .map_err(|_| "timed out reading shutdown ACK flush frames")??
            {
                None => break,
                Some(raw) => {
                    let f: AttachFrame = serde_json::from_slice(&raw)?;
                    if f.kind == "acp_event"
                        && let AcpAttachEvent::PromptAck {
                            req_id, accepted, ..
                        } = serde_json::from_slice::<AcpAttachEvent>(&f.data)?
                        && req_id == "shut-ack-1"
                    {
                        assert!(accepted);
                        saw_shut_ack = true;
                    }
                }
            }
        }
        assert!(
            saw_shut_ack,
            "shutdown during in-flight ACK write MUST flush accepted PromptAck within ack_close_budget"
        );
        tokio::time::timeout(Duration::from_secs(5), h_shut.task).await??;
        let log_after_shut = std::fs::read_to_string(host.cfg.state_dir.join("host.log"))?;
        assert!(
            log_after_shut[log_before_shut.len()..].contains("reason=shutdown"),
            "host shutdown during ACK flush must finish with reason=shutdown"
        );
        host.close().await;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dir294_real_shutdown_stalled_first_open_and_wire_poisoned_media_ack() -> TestResult {
        use crate::host::Host;
        use crate::{ControlClient, HostConfig};
        use sanctuary_store::{SessionStore, StoreError};
        use sanctuary_wire::{
            AcpAttachEvent, AcpMediaBegin, AcpMediaChunk, AcpMediaEnd, AcpPromptSubmit,
            AttachFrame, Request, WireInteractiveBackend, WireMode, base64_encode,
            encode_acp_media_begin_frame, encode_acp_media_chunk_frame,
            encode_acp_media_end_frame, encode_acp_prompt_frame, sha256_hex,
        };
        use std::sync::{Arc, Weak};
        use std::time::{Duration, Instant};
        use tokio::io::BufReader;

        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        png.extend_from_slice(b"\x00\x00\x00\x0dIHDR");
        png.extend_from_slice(&[0u8; 48]);
        let png_sha = sha256_hex(&png);

        // 1. P1-1 / P2-7: Exercise ACTUAL `server::run` daemon teardown while an
        //    unopened first-open `SpoolOpGuard` is stalled on a detached OS thread!
        //    Proves `server::run` returns `Err(acp_cleanup_failed)` without hanging
        //    Tokio teardown, drops ALL `Arc<Host>` references, yet keeps `host.lock`
        //    physically pinned (`HostAlreadyActive`) until the detached worker drops
        //    its `SpoolOpGuard`, after which `CustodyUnresolved` blocks reopen!
        {
            let tmp = tempfile::Builder::new().prefix("srv-p11-").tempdir_in("/tmp")?;
            let script = tmp.path().join("mock-acp-p11.py");
            std::fs::write(
                &script,
                concat!(
                    "import json, sys\n",
                    "for raw in sys.stdin:\n",
                    "    msg = json.loads(raw)\n",
                    "    m = msg.get('method')\n",
                    "    rid = msg.get('id')\n",
                    "    if m == 'initialize':\n",
                    "        out = {'jsonrpc':'2.0','id':rid,'result':{'protocolVersion':1,'agentCapabilities':{'promptCapabilities':{'image':True}}}}\n",
                    "        sys.stdout.write(json.dumps(out)+'\\n'); sys.stdout.flush()\n",
                    "    elif m == 'session/new':\n",
                    "        out = {'jsonrpc':'2.0','id':rid,'result':{'sessionId':'sid-p11'}}\n",
                    "        sys.stdout.write(json.dumps(out)+'\\n'); sys.stdout.flush()\n",
                ),
            )?;
            let mut cfg = HostConfig::for_session(tmp.path(), "srv-stalled-first-open")?;
            cfg.mode = WireMode::Interactive;
            cfg.interactive_backend = WireInteractiveBackend::Acp;
            cfg.cmd = Some(format!("python3 -u {}", script.display()));
            cfg.selection = sanctuary_wire::Selection {
                vendor: "fixture".to_owned(),
                model: "fixture-model".to_owned(),
                reasoning: "medium".to_owned(),
            };
            crate::detach::create_private_dir_tree(&cfg.state_dir)?;
            let state_dir = cfg.state_dir.clone();
            let sock = cfg.host_socket.clone();

            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<Weak<Host>>();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let (guard_held_tx, guard_held_rx) = std::sync::mpsc::channel::<()>();
            let run_task = tokio::spawn(super::run_inner(
                cfg,
                Some(Box::new(move |host: &Arc<Host>| {
                    let weak = Arc::downgrade(host);
                    let guard = host.test_acquire_unopened_spool_op();
                    if let Ok(guard) = guard {
                        let _ = std::thread::Builder::new()
                            .name("test-stalled-first-open".to_owned())
                            .spawn(move || {
                                let _ = guard_held_tx.send(());
                                let _ = release_rx.recv();
                                drop(guard);
                            });
                    }
                    let _ = ready_tx.send(weak);
                })),
            ));

            let weak_host = tokio::time::timeout(Duration::from_secs(10), ready_rx).await??;
            guard_held_rx
                .recv_timeout(Duration::from_secs(3))
                .map_err(|_| "stalled first-open worker never acquired guard")?;
            // Confirm `acp-media/` has NOT been created yet (pure first-open window!)
            assert!(!state_dir.join("acp-media").exists());

            // Request real daemon shutdown over `host.sock` with the live epoch!
            let cli = ControlClient::unix(&sock, Duration::from_secs(3));
            let st_resp = cli
                .request(&Request {
                    op: "status".to_owned(),
                    ..Request::default()
                })
                .await?;
            assert_eq!(st_resp.code, "ok");
            let stop_resp = cli
                .request(&Request {
                    op: "stop".to_owned(),
                    execution: st_resp.state.execution,
                    epoch: st_resp.state.epoch,
                    ..Request::default()
                })
                .await?;
            assert_eq!(stop_resp.code, "ok");

            // `server::run` MUST finish with `acp_cleanup_failed` within teardown budget!
            let run_res = tokio::time::timeout(Duration::from_secs(12), run_task).await??;
            let err = run_res
                .err()
                .ok_or("expected Err(acp_cleanup_failed) when first-open guard is stalled")?;
            assert_eq!(err.code(), "acp_cleanup_failed");
            assert!(
                weak_host.upgrade().is_none(),
                "all Arc<Host> references must drop once server::run returns"
            );
            assert!(
                state_dir.join("custody.unresolved").exists(),
                "custody.unresolved MUST remain latched on disk"
            );
            assert!(
                matches!(SessionStore::open(&state_dir), Err(StoreError::HostAlreadyActive)),
                "unopened SpoolOpGuard MUST keep host.lock pinned after server::run returns"
            );

            // Release the stalled worker -> drops SpoolOpGuard -> releases flock -> CustodyUnresolved!
            let _ = release_tx.send(());
            let unlock_dl = Instant::now() + Duration::from_secs(3);
            loop {
                match SessionStore::open(&state_dir) {
                    Err(StoreError::CustodyUnresolved) => break,
                    Err(StoreError::HostAlreadyActive) if Instant::now() < unlock_dl => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    other => {
                        return Err(format!("expected CustodyUnresolved after guard drop, got {other:?}").into());
                    }
                }
            }
        }

        // 2. P2-7 / P2-10: Parameterized wire-level poisoned media prompt admission over
        //    `serve_attach_acp_inner` covering ALL THREE storage outcomes:
        //    - `StateUpdateUnknown` -> PromptAck(host_storage_unavailable) + disconnect + blob RETAINED
        //    - `StateSyncUnknown`   -> PromptAck(host_storage_unavailable) + disconnect + blob RETAINED
        //    - `StateWriteFailed`   -> PromptAck(host_storage_unavailable) + disconnect + blob UNLINKED!
        for (label, injected, expect_retained) in [
            ("update_unknown", StoreError::StateUpdateUnknown, true),
            (
                "sync_unknown",
                StoreError::StateSyncUnknown(std::io::Error::other("fsync EIO")),
                true,
            ),
            (
                "definite_write_fail",
                StoreError::StateWriteFailed(std::io::Error::other("ENOSPC")),
                false,
            ),
        ] {
            let tmp = tempfile::Builder::new().prefix("srv-pois-").tempdir_in("/tmp")?;
            let exec_name = format!("srv-wire-poison-{label}");
            let mut cfg = HostConfig::for_session(tmp.path(), &exec_name)?;
            cfg.mode = WireMode::Interactive;
            cfg.interactive_backend = WireInteractiveBackend::Acp;
            cfg.cmd = Some("true".to_owned());
            cfg.selection = sanctuary_wire::Selection {
                vendor: "fixture".to_owned(),
                model: "fixture-model".to_owned(),
                reasoning: "medium".to_owned(),
            };
            crate::detach::create_private_dir_tree(&cfg.state_dir)?;
            let state_dir = cfg.state_dir.clone();
            let store = SessionStore::open(&state_dir)?;
            let host = Host::new(cfg, store, None)?;
            host.commit(|_, s| {
                s.fence = Some(sanctuary_wire::WireFence::Open);
                s.input_state = Some(sanctuary_wire::WireInputState::Idle);
                Ok(())
            })?;
            let sink: Arc<dyn crate::structured::StructuredEventSink> = host.acp_transcript();
            let mock = crate::structured::MockStructuredBackend::new(
                1,
                "mock-pois",
                1,
                Duration::ZERO,
                Some(sink),
            );
            mock.set_supports_images(true);
            let mock_dyn: Arc<dyn crate::structured::StructuredBackend> = mock;
            host.lock().interactive = Some(crate::host::Interactive::Acp(mock_dyn));

            let (mut client_in, server_in) = tokio::net::UnixStream::pair()?;
            let (stream, _) =
                ipc::peer_allowed(server_in, ipc::ListenAcl::Private)?.into_parts();
            let (server_io, _) = tokio::io::split(stream);
            let (client_out, server_out) = tokio::io::duplex(256 * 1024);
            let req = Request {
                op: "attach".into(),
                execution: exec_name.clone(),
                attach_rows: 24,
                attach_cols: 80,
                attach_acp_v2: true,
                ..Request::default()
            };
            let srv_task = tokio::spawn(super::serve_attach_acp_inner(
                Arc::clone(&host),
                BufReader::new(server_io),
                server_out,
                req,
                None,
            ));

            let mut reader = BufReader::new(client_out);
            let ok_raw = ipc::read_frame(&mut reader)
                .await?
                .ok_or("missing attach ok response")?;
            let ok_resp: Response = serde_json::from_slice(&ok_raw)?;
            assert_eq!(ok_resp.code, "ok");

            let recv_ev = async |reader: &mut BufReader<tokio::io::DuplexStream>| -> Result<Option<AcpAttachEvent>, Box<dyn std::error::Error>> {
                loop {
                    let Some(raw) = tokio::time::timeout(
                        Duration::from_secs(5),
                        ipc::read_frame(reader),
                    )
                    .await
                    .map_err(|_| "timed out reading attach frame")??
                    else {
                        return Ok(None);
                    };
                    let f: AttachFrame = serde_json::from_slice(&raw)?;
                    if f.kind == "detach" {
                        return Ok(None);
                    }
                    if f.kind == "acp_event" {
                        return Ok(Some(serde_json::from_slice::<AcpAttachEvent>(&f.data)?));
                    }
                }
            };
            while let Some(ev) = recv_ev(&mut reader).await? {
                if matches!(ev, AcpAttachEvent::ReplayEnd { .. }) {
                    break;
                }
            }
            let begin = encode_acp_media_begin_frame(&AcpMediaBegin {
                req_id: "wp-b1".into(),
                upload_id: "wp-u1".into(),
                mime_type: "image/png".into(),
                byte_len: png.len() as u32,
                sha256: png_sha.clone(),
                name: "poison.png".into(),
            })?;
            ipc::write_frame(&mut client_in, &begin).await?;
            let media_id = loop {
                let Some(ev) = recv_ev(&mut reader).await? else {
                    return Err("unexpected EOF waiting for begin MediaAck".into());
                };
                if let AcpAttachEvent::MediaAck { req_id, accepted, media_id, .. } = ev
                    && req_id == "wp-b1"
                {
                    assert!(accepted);
                    break media_id;
                }
            };
            let chunk = encode_acp_media_chunk_frame(&AcpMediaChunk {
                req_id: "wp-c1".into(),
                upload_id: "wp-u1".into(),
                seq: 0,
                data_b64: base64_encode(&png),
            })?;
            ipc::write_frame(&mut client_in, &chunk).await?;
            loop {
                let Some(ev) = recv_ev(&mut reader).await? else {
                    return Err("unexpected EOF waiting for chunk MediaAck".into());
                };
                if let AcpAttachEvent::MediaAck { req_id, accepted, .. } = ev
                    && req_id == "wp-c1"
                {
                    assert!(accepted);
                    break;
                }
            }
            let end = encode_acp_media_end_frame(&AcpMediaEnd {
                req_id: "wp-e1".into(),
                upload_id: "wp-u1".into(),
                media_id: media_id.clone(),
                expected_chunks: 1,
            })?;
            ipc::write_frame(&mut client_in, &end).await?;
            loop {
                let Some(ev) = recv_ev(&mut reader).await? else {
                    return Err("unexpected EOF waiting for end MediaAck".into());
                };
                if let AcpAttachEvent::MediaAck { req_id, accepted, .. } = ev
                    && req_id == "wp-e1"
                {
                    assert!(accepted);
                    break;
                }
            }
            let blob_path = state_dir.join("acp-media").join(format!("{media_id}.img"));
            assert!(blob_path.exists());

            host.test_set_inject_next_write_error(Some(injected));
            let prompt = encode_acp_prompt_frame(&AcpPromptSubmit {
                req_id: "wp-p1".into(),
                text: format!("trigger {label}"),
                media_ids: vec![media_id.clone()],
            })?;
            ipc::write_frame(&mut client_in, &prompt).await?;

            let mut saw_poison_ack = false;
            while let Some(ev) = recv_ev(&mut reader).await? {
                if let AcpAttachEvent::PromptAck {
                    req_id,
                    accepted,
                    code,
                    ..
                } = ev
                    && req_id == "wp-p1"
                {
                    assert!(!accepted, "{label}");
                    assert_eq!(code, "host_storage_unavailable", "{label}");
                    saw_poison_ack = true;
                }
            }
            assert!(
                saw_poison_ack,
                "{label}: wire attach client MUST receive PromptAck(host_storage_unavailable) before disconnect"
            );
            tokio::time::timeout(Duration::from_secs(3), srv_task).await??;
            assert!(host.is_poisoned(), "{label}: host MUST be poisoned");
            if expect_retained {
                assert!(
                    blob_path.exists(),
                    "{label}: Uncertain blob MUST remain on disk after disconnect"
                );
                assert_eq!(host.test_spool_usage(), (1, png.len()), "{label}");
            } else {
                // Definite `StateWriteFailed`: wait for background delete drain -> unlinked & quota released!
                let dl = Instant::now() + Duration::from_secs(3);
                while (blob_path.exists() || host.test_spool_usage() != (0, 0))
                    && Instant::now() < dl
                {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                assert!(!blob_path.exists(), "{label}: definite write failure MUST unlink blob");
                assert_eq!(host.test_spool_usage(), (0, 0), "{label}");
            }
            assert_eq!(host.test_closing_conns_len(), 0, "{label}: closing_conns must retire");
            host.close().await;
        }

        // 3. Gate-2 R2 P1-1 + P1-2 + P2-1 + P2-9:
        //    (a) Stalled media worker + raw socket EOF (NO `detach` frame) MUST enter
        //        bounded `SPOOL_TEARDOWN_BUDGET` teardown, release `AttachGuard` so a
        //        2nd attach succeeds (`code == "ok"`, NOT `attach_in_use`), and when the
        //        late worker eventually finishes, reconcile its `.tmp.<id>`, release quota,
        //        and retire `closing_conns` cleanly (`len == 0`)!
        //    (b) Synchronized `recv_or_close_drain` timeout-boundary proof: BOTH pre-close
        //        send and post-close send preserve 100% ownership with zero lost cleanup!
        //    (c) Deterministic `GatedWriter` credit-exhaustion proof (`P2-9`): hold
        //        2 outstanding credits behind a blocked socket write, send 3rd media
        //        frame -> immediate `reason=decode_err` disconnect!
        {
            use crate::media_custody::{recv_or_close_drain, recv_or_close_drain_with_hook};
            // (b) Synchronized timeout-boundary proof (`R3 P2-5`):
            //     Inject `tx.send(77)` STRICTLY AFTER `timeout` fires `Err(Elapsed)`
            //     and BEFORE `rx.close()`, proving the drain branch itself recovers `Some(77)`!
            let (tx_mid, rx_mid) = tokio::sync::oneshot::channel::<u32>();
            let recovered = recv_or_close_drain_with_hook(rx_mid, Duration::from_millis(5), || {
                assert!(tx_mid.send(77).is_ok());
            })
            .await;
            assert_eq!(
                recovered,
                Some(77),
                "send accepted strictly between timeout expiry and rx.close() MUST be recovered by try_recv()"
            );
            let (tx_post, rx_post) = tokio::sync::oneshot::channel::<u32>();
            assert_eq!(
                recv_or_close_drain(rx_post, Duration::ZERO).await,
                None,
                "unanswered channel must close at timeout"
            );
            assert_eq!(
                tx_post.send(99),
                Err(99),
                "late send after close() MUST return Err(val) so worker retains reconciliation ownership"
            );

            // (a) Stalled `media_begin_open` + raw socket EOF -> bounded teardown + reattach + late cleanup!
            let tmp = tempfile::Builder::new().prefix("srv-eof-").tempdir_in("/tmp")?;
            let mut cfg = HostConfig::for_session(tmp.path(), "srv-eof-stall")?;
            cfg.mode = WireMode::Interactive;
            cfg.interactive_backend = WireInteractiveBackend::Acp;
            cfg.cmd = Some("true".to_owned());
            cfg.selection = sanctuary_wire::Selection {
                vendor: "fixture".to_owned(),
                model: "fixture-model".to_owned(),
                reasoning: "medium".to_owned(),
            };
            crate::detach::create_private_dir_tree(&cfg.state_dir)?;
            let state_dir = cfg.state_dir.clone();
            let store = SessionStore::open(&state_dir)?;
            let host = Host::new(cfg, store, None)?;
            host.commit(|_, s| {
                s.fence = Some(sanctuary_wire::WireFence::Open);
                s.input_state = Some(sanctuary_wire::WireInputState::Idle);
                Ok(())
            })?;
            let sink: Arc<dyn crate::structured::StructuredEventSink> = host.acp_transcript();
            let mock = crate::structured::MockStructuredBackend::new(
                1,
                "mock-eof",
                1,
                Duration::ZERO,
                Some(sink),
            );
            mock.set_supports_images(true);
            let mock_dyn: Arc<dyn crate::structured::StructuredBackend> = mock;
            host.lock().interactive = Some(crate::host::Interactive::Acp(mock_dyn));

            let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel::<()>(1);
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            host.test_set_media_begin_barrier(entered_tx, release_rx);

            let (mut client_in, server_in) = tokio::net::UnixStream::pair()?;
            let (stream, _) =
                ipc::peer_allowed(server_in, ipc::ListenAcl::Private)?.into_parts();
            let (server_io, _) = tokio::io::split(stream);
            let (client_out, server_out) = tokio::io::duplex(256 * 1024);
            let req = Request {
                op: "attach".into(),
                execution: "srv-eof-stall".into(),
                attach_rows: 24,
                attach_cols: 80,
                attach_acp_v2: true,
                ..Request::default()
            };
            let srv_task = tokio::spawn(super::serve_attach_acp_inner(
                Arc::clone(&host),
                BufReader::new(server_io),
                server_out,
                req,
                None,
            ));
            let mut r1 = BufReader::new(client_out);
            let ok1: Response = serde_json::from_slice(
                &ipc::read_frame(&mut r1).await?.ok_or("missing ok1")?,
            )?;
            assert_eq!(ok1.code, "ok");

            let begin = encode_acp_media_begin_frame(&AcpMediaBegin {
                req_id: "eof-b1".into(),
                upload_id: "eof-u1".into(),
                mime_type: "image/png".into(),
                byte_len: png.len() as u32,
                sha256: png_sha.clone(),
                name: "stalled.png".into(),
            })?;
            ipc::write_frame(&mut client_in, &begin).await?;
            // Wait until detached OS worker has created `.tmp.<id>` and is stalled!
            entered_rx
                .recv_timeout(Duration::from_secs(3))
                .map_err(|_| "media_begin worker never reached barrier")?;
            // Drop socket WITHOUT sending `detach` (raw EOF while media worker is stalled!)
            drop(client_in);
            drop(r1);
            // Server MUST exit within bounded `SPOOL_TEARDOWN_BUDGET` (~5s) and drop AttachGuard!
            tokio::time::timeout(Duration::from_secs(8), srv_task).await??;

            // 2nd attach MUST succeed IMMEDIATELY (`code == "ok"`, NOT `attach_in_use`)
            // even while the 1st connection's late worker is STILL blocked!
            let (mut c2_in, s2_in) = tokio::net::UnixStream::pair()?;
            let (st2, _) = ipc::peer_allowed(s2_in, ipc::ListenAcl::Private)?.into_parts();
            let (s2_io, _) = tokio::io::split(st2);
            let (c2_out, s2_out) = tokio::io::duplex(256 * 1024);
            // Also verify deterministic 3rd-credit disconnect (`P2-9`) using a blocked writer!
            let block2 = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let waker2 = Arc::new(std::sync::Mutex::new(None));
            let (stalled2_tx, mut stalled2_rx) = tokio::sync::watch::channel(false);
            struct BlockableDuplex {
                inner: tokio::io::DuplexStream,
                block: Arc<std::sync::atomic::AtomicBool>,
                stalled_tx: tokio::sync::watch::Sender<bool>,
                waker: Arc<std::sync::Mutex<Option<std::task::Waker>>>,
            }
            impl tokio::io::AsyncWrite for BlockableDuplex {
                fn poll_write(
                    mut self: std::pin::Pin<&mut Self>,
                    cx: &mut std::task::Context<'_>,
                    buf: &[u8],
                ) -> std::task::Poll<std::io::Result<usize>> {
                    if self.block.load(std::sync::atomic::Ordering::Acquire) {
                        if let Ok(mut w) = self.waker.lock() {
                            *w = Some(cx.waker().clone());
                        }
                        let _ = self.stalled_tx.send(true);
                        return std::task::Poll::Pending;
                    }
                    std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
                }
                fn poll_flush(
                    mut self: std::pin::Pin<&mut Self>,
                    cx: &mut std::task::Context<'_>,
                ) -> std::task::Poll<std::io::Result<()>> {
                    std::pin::Pin::new(&mut self.inner).poll_flush(cx)
                }
                fn poll_shutdown(
                    mut self: std::pin::Pin<&mut Self>,
                    cx: &mut std::task::Context<'_>,
                ) -> std::task::Poll<std::io::Result<()>> {
                    std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
                }
            }
            let gated2 = BlockableDuplex {
                inner: s2_out,
                block: Arc::clone(&block2),
                stalled_tx: stalled2_tx,
                waker: Arc::clone(&waker2),
            };
            let req2 = Request {
                op: "attach".into(),
                execution: "srv-eof-stall".into(),
                attach_rows: 24,
                attach_cols: 80,
                attach_acp_v2: true,
                ..Request::default()
            };
            let srv_task2 = tokio::spawn(super::serve_attach_acp_inner(
                Arc::clone(&host),
                BufReader::new(s2_io),
                gated2,
                req2,
                None,
            ));
            let mut r2 = BufReader::new(c2_out);
            let ok2: Response = serde_json::from_slice(
                &ipc::read_frame(&mut r2).await?.ok_or("missing ok2")?,
            )?;
            assert_eq!(ok2.code, "ok", "reattach after stalled-worker EOF MUST succeed");
            // Drain ALL initial handshake frames (`ReplayEnd`, `Capabilities`, `QueueSnapshot`)
            // while unblocked so `block2` stalls strictly on `ab1`'s `MediaAck` (`R3 P2-7`)!
            let mut saw_r2 = false;
            let mut saw_c2 = false;
            loop {
                let raw = ipc::read_frame(&mut r2).await?.ok_or("eof2")?;
                let f: AttachFrame = serde_json::from_slice(&raw)?;
                if f.kind == "acp_event" {
                    match serde_json::from_slice::<AcpAttachEvent>(&f.data)? {
                        AcpAttachEvent::ReplayEnd { .. } => saw_r2 = true,
                        AcpAttachEvent::Capabilities { .. } if saw_r2 => saw_c2 = true,
                        AcpAttachEvent::QueueSnapshot { .. } if saw_r2 && saw_c2 => break,
                        _ => {}
                    }
                }
            }
            // Now unblock conn 1's late stalled worker -> MUST reconcile its `.tmp.<id>`,
            // release quota to (0, 0), AND retire `closing_conns` cleanly!
            let _ = release_tx.send(());
            let clean_dl = Instant::now() + Duration::from_secs(3);
            while (host.test_spool_usage() != (0, 0) || host.test_closing_conns_len() != 0)
                && Instant::now() < clean_dl
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(
                host.test_spool_usage(),
                (0, 0),
                "late stalled Begin worker MUST clean up its temp file & release quota"
            );
            assert_eq!(
                host.test_closing_conns_len(),
                0,
                "closing_conns MUST drop to 0 once late worker finishes"
            );
            let leftovers: Vec<_> = std::fs::read_dir(state_dir.join("acp-media"))?
                .filter_map(|e| e.ok())
                .collect();
            assert!(leftovers.is_empty(), "zero leftover temp files expected: {leftovers:?}");

            // (c) Zero-sleep deterministic `BlockableDuplex` credit-exhaustion proof (`R3 P2-7`):
            //     Initial handshake frames are drained; block outbound writes -> send `ab1` ->
            //     synchronize via `stalled2_rx` on `ab1`'s `MediaAck` holding credit #1 ->
            //     send `ab2` (holds credit #2) + `ab3` (trips credit cap!) -> keep writer
            //     blocked until `host.log` confirms `reason=decode_err` -> ONLY THEN unblock!
            let log_before_c2 = std::fs::read_to_string(state_dir.join("host.log"))?;
            block2.store(true, std::sync::atomic::Ordering::Release);
            let ab1 = sanctuary_wire::encode_acp_media_abort_frame(&sanctuary_wire::AcpMediaAbort {
                req_id: "g-ab-1".into(),
                upload_id: "g-u-1".into(),
            })?;
            ipc::write_frame(&mut c2_in, &ab1).await?;
            tokio::time::timeout(Duration::from_secs(2), stalled2_rx.wait_for(|&v| v)).await??;
            // Credit #1 is now GUARANTEED held inside blocked `writer_task` on `ab1`'s MediaAck!
            let ab2 = sanctuary_wire::encode_acp_media_abort_frame(&sanctuary_wire::AcpMediaAbort {
                req_id: "g-ab-2".into(),
                upload_id: "g-u-2".into(),
            })?;
            let ab3 = sanctuary_wire::encode_acp_media_abort_frame(&sanctuary_wire::AcpMediaAbort {
                req_id: "g-ab-3".into(),
                upload_id: "g-u-3".into(),
            })?;
            ipc::write_frame(&mut c2_in, &ab2).await?;
            ipc::write_frame(&mut c2_in, &ab3).await?;
            // Keep writer BLOCKED until server records `reason=decode_err` (zero timing sleeps!)
            let cred_dl = Instant::now() + Duration::from_secs(3);
            let mut saw_decode_err = false;
            while Instant::now() < cred_dl {
                let log_now = std::fs::read_to_string(state_dir.join("host.log"))?;
                if log_now[log_before_c2.len()..].contains("reason=decode_err") {
                    saw_decode_err = true;
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert!(
                saw_decode_err,
                "3rd unacked media credit MUST log reason=decode_err while writer remains blocked"
            );
            block2.store(false, std::sync::atomic::Ordering::Release);
            if let Ok(mut w) = waker2.lock()
                && let Some(wk) = w.take()
            {
                wk.wake();
            }
            tokio::time::timeout(Duration::from_secs(3), srv_task2).await??;
            assert_eq!(host.test_closing_conns_len(), 0);

            // (d) Gate-2 R3 P2-1: Half-close EOF while `media_abort` is completing MUST flush
            //     the correlated `MediaAck` to the readable peer before closing!
            let (mut c3_in, s3_in) = tokio::net::UnixStream::pair()?;
            let (st3, _) = ipc::peer_allowed(s3_in, ipc::ListenAcl::Private)?.into_parts();
            let (s3_io, _) = tokio::io::split(st3);
            let (c3_out, s3_out) = tokio::io::duplex(256 * 1024);
            let req3 = Request {
                op: "attach".into(),
                execution: "srv-eof-stall".into(),
                attach_rows: 24,
                attach_cols: 80,
                attach_acp_v2: true,
                ..Request::default()
            };
            let srv_task3 = tokio::spawn(super::serve_attach_acp_inner(
                Arc::clone(&host),
                BufReader::new(s3_io),
                s3_out,
                req3,
                None,
            ));
            let mut r3 = BufReader::new(c3_out);
            let ok3: Response = serde_json::from_slice(
                &ipc::read_frame(&mut r3).await?.ok_or("missing ok3")?,
            )?;
            assert_eq!(ok3.code, "ok");
            let ab_hc = sanctuary_wire::encode_acp_media_abort_frame(&sanctuary_wire::AcpMediaAbort {
                req_id: "hc-ab-1".into(),
                upload_id: "hc-u-1".into(),
            })?;
            ipc::write_frame(&mut c3_in, &ab_hc).await?;
            // Immediately half-close client write half while keeping read half open!
            drop(c3_in);
            let mut saw_hc_ack = false;
            let hc_dl = Instant::now() + Duration::from_secs(3);
            while Instant::now() < hc_dl {
                match tokio::time::timeout_at(hc_dl.into(), ipc::read_frame(&mut r3)).await?? {
                    None => break,
                    Some(raw) => {
                        let f: AttachFrame = serde_json::from_slice(&raw)?;
                        if f.kind == "acp_event"
                            && let AcpAttachEvent::MediaAck { req_id, phase, accepted, .. } =
                                serde_json::from_slice::<AcpAttachEvent>(&f.data)?
                            && req_id == "hc-ab-1"
                        {
                            assert_eq!(phase, "abort");
                            assert!(accepted);
                            saw_hc_ack = true;
                        }
                    }
                }
            }
            assert!(
                saw_hc_ack,
                "half-close EOF during in-flight media_abort MUST flush correlated MediaAck before closing (R3 P2-1)"
            );
            tokio::time::timeout(Duration::from_secs(3), srv_task3).await??;
            assert_eq!(host.test_closing_conns_len(), 0);
            host.close().await;
        }
        Ok(())
    }

    #[tokio::test]
    async fn dir312_cross_uid_ask_refusal_input_guard_redaction_and_early_fresh_validation()
    -> TestResult {
        use super::StreamTracker;
        use crate::{
            HostConfig,
            host::Host,
            ipc::{AuthenticatedIo, VerifiedPeer},
        };
        use sanctuary_wire::{
            AskResponse, MAX_CONCURRENT_RPC, Notice, Request, State, WireAccessMode,
            WireInteractiveBackend, WireMode,
        };
        use std::sync::Arc;
        use tokio::{io::BufReader, sync::Semaphore};

        let home = tempfile::Builder::new().prefix("srv-ask-").tempdir_in("/tmp")?;
        let unstuck_path = home.path().join("unstuck.toml");
        std::fs::write(
            &unstuck_path,
            concat!(
                "[input_guard]\n",
                "enabled = true\n",
                "[[input_guard.rules]]\n",
                "id = \"secret-rule-99\"\n",
                "harness = \"*\"\n",
                "match = \"(?i)forbidden-secret\"\n",
                "action = \"block\"\n",
                "message = \"internal target hint\"\n",
            ),
        )?;
        let mut cfg = HostConfig::for_session(home.path(), "ask-srv")?;
        cfg.mode = WireMode::Interactive;
        cfg.cmd = Some("/bin/cat".to_owned());
        cfg.unstuck_config = Some(unstuck_path);
        cfg.supervisor = Some("cto".to_owned());
        cfg.auto_supervisor_hook = false;

        crate::detach::create_private_dir_tree(&cfg.state_dir)?;
        let store = sanctuary_store::SessionStore::open(&cfg.state_dir)?;
        let host = Host::new(cfg.clone(), store, None)?;
        Box::pin(host.start()).await?;
        let euid = nix::unistd::geteuid().as_raw();
        let wait_streams = Arc::new(StreamTracker::default());
        let slots = Arc::new(Semaphore::new(MAX_CONCURRENT_RPC));

        let send_wire = |req: Request, peer: VerifiedPeer| {
            let host = Arc::clone(&host);
            let wait_streams = Arc::clone(&wait_streams);
            let slots = Arc::clone(&slots);
            async move {
                let (client_io, server_io) = tokio::net::UnixStream::pair()?;
                let auth_io = AuthenticatedIo::from_test_parts(Box::new(server_io), peer);
                let permit = slots.acquire_owned().await?;
                let task = tokio::spawn(super::handle_with_euid(
                    host,
                    auth_io,
                    permit,
                    wait_streams,
                    euid,
                ));
                let (r, mut w) = tokio::io::split(client_io);
                ipc::write_frame(&mut w, &req).await?;
                let mut br = BufReader::new(r);
                let frame = ipc::read_frame(&mut br)
                    .await?
                    .ok_or("missing response frame")?;
                task.await?;
                Ok::<Vec<u8>, Box<dyn std::error::Error>>(frame)
            }
        };

        // 1. Cross-UID peer MUST fail closed `ask_unauthorized` BEFORE checking execution
        //    or state, emitting strictly `{"code":"ask_unauthorized"}` (zero `state`!).
        let cross_req = Request {
            op: "enqueue.ask".into(),
            execution: "wrong-target".into(),
            notice: Notice {
                prompt: "cross-uid probe".into(),
                preserve_prompt: true,
                ..Notice::default()
            },
            ..Request::default()
        };
        let cross_raw = send_wire(
            cross_req,
            VerifiedPeer::Unix {
                uid: euid.saturating_add(1),
                pid: Some(99_999),
            },
        )
        .await?;
        assert_eq!(
            std::str::from_utf8(&cross_raw)?.trim_end_matches('\n'),
            r#"{"code":"ask_unauthorized"}"#
        );

        // 2. Same-UID peer + input_guard block emits strictly `{"code":"input_guard_blocked"}`
        //    (ZERO rule ID `secret-rule-99`, ZERO internal message, ZERO `state`!).
        let blocked_req = Request {
            op: "enqueue.ask".into(),
            execution: "ask-srv".into(),
            notice: Notice {
                prompt: "please run forbidden-secret now".into(),
                preserve_prompt: true,
                ..Notice::default()
            },
            ..Request::default()
        };
        let blocked_raw = send_wire(
            blocked_req,
            VerifiedPeer::Unix {
                uid: euid,
                pid: Some(i64::from(std::process::id())),
            },
        )
        .await?;
        assert_eq!(
            std::str::from_utf8(&blocked_raw)?.trim_end_matches('\n'),
            r#"{"code":"input_guard_blocked"}"#
        );

        // 3. Same-UID peer and TLS peer BOTH succeed with strictly `{"code":"ok","correlation_id":"ask-..."}`.
        for peer in [
            VerifiedPeer::Unix {
                uid: euid,
                pid: Some(i64::from(std::process::id())),
            },
            VerifiedPeer::Tls {
                _client_key: [7u8; 32],
            },
        ] {
            let ok_req = Request {
                op: "enqueue.ask".into(),
                execution: "ask-srv".into(),
                notice: Notice {
                    prompt: "same question".into(),
                    preserve_prompt: true,
                    ..Notice::default()
                },
                ..Request::default()
            };
            let ok_raw = send_wire(ok_req, peer).await?;
            let text = std::str::from_utf8(&ok_raw)?;
            assert!(!text.contains("\"state\""), "leaked state: {text}");
            let decoded: AskResponse = sanctuary_wire::decode_ask_response(&ok_raw)
                .map_err(|e| format!("decode_ask_response failed: {e}: {text}"))?;
            assert_eq!(decoded.code, "ok");
            assert!(sanctuary_wire::validate_ask_correlation_id(&decoded.correlation_id));
        }

        // 4. Unstuck deduplication isolation (ask-then-unstuck AND unstuck-then-ask):
        //    identical prompt in `ask` MUST NOT suppress unstuck admission, and unstuck MUST NOT
        //    absorb an ask item.
        let snap_before = host.snapshot();
        assert_eq!(snap_before.pending_interactive.len(), 2);
        let ask_ids: Vec<String> = snap_before
            .pending_interactive
            .iter()
            .map(|i| i.id.clone())
            .collect();
        assert_ne!(ask_ids[0], ask_ids[1], "duplicate ask prompts must stay distinct");
        assert!(snap_before.pending_interactive.iter().all(|i| i.rev > 0));
        let counters = host.test_unstuck_counters();
        host.test_enqueue_unstuck("u-rule", "same question", counters)?;
        let snap_after_unstuck = host.snapshot();
        assert_eq!(
            snap_after_unstuck.pending_interactive.len(),
            3,
            "ask item with identical prompt must not block unstuck admission"
        );
        // Reverse order: unstuck already queued -> new ask with same prompt MUST still enqueue distinctly!
        let rev_cid = host.op_enqueue_ask(
            &Request {
                op: "enqueue.ask".into(),
                execution: "ask-srv".into(),
                notice: Notice {
                    prompt: "same question".into(),
                    preserve_prompt: true,
                    ..Notice::default()
                },
                ..Request::default()
            },
            "ask",
        )?;
        let snap_after_rev = host.snapshot();
        assert_eq!(snap_after_rev.pending_interactive.len(), 4);
        assert!(
            snap_after_rev
                .pending_interactive
                .iter()
                .any(|i| i.id == rev_cid && i.source == "ask" && i.rev > 0)
        );

        host.close().await;

        // 5. Early supervisor validation in `run_host`: `fresh: true` + invalid supervisor
        //    MUST fail closed `invalid_supervisor` BEFORE `store.reset()`, leaving prior
        //    durable `state.json` intact!
        let saved_before = std::fs::read(cfg.state_dir.join("state.json"))?;
        assert!(!saved_before.is_empty());
        let mut bad_fresh = cfg.clone();
        bad_fresh.fresh = true;
        bad_fresh.supervisor = Some("bad\nInject".to_owned());
        let err = match crate::run_host(bad_fresh).await {
            Ok(_) => return Err("invalid supervisor must fail closed".into()),
            Err(e) => e,
        };
        assert_eq!(err.code(), "invalid_supervisor");
        let saved_after = std::fs::read(cfg.state_dir.join("state.json"))?;
        assert_eq!(
            saved_before, saved_after,
            "invalid supervisor with fresh=true must NOT wipe prior state.json"
        );

        // 6. Locked host refuses `enqueue.ask` with `{"code":"access_locked"}` and zero state!
        let mut locked_cfg = HostConfig::for_session(home.path(), "locked-ask")?;
        locked_cfg.access_mode = WireAccessMode::Locked;
        crate::detach::create_private_dir_tree(&locked_cfg.state_dir)?;
        let locked_store = sanctuary_store::SessionStore::open(&locked_cfg.state_dir)?;
        let locked_host = Host::new(locked_cfg, locked_store, None)?;
        let locked_resp = super::serve_enqueue_ask(
            &locked_host,
            &Request {
                op: "enqueue.ask".into(),
                execution: "locked-ask".into(),
                notice: Notice {
                    prompt: "hello".into(),
                    preserve_prompt: true,
                    ..Notice::default()
                },
                ..Request::default()
            },
            VerifiedPeer::Unix {
                uid: euid,
                pid: Some(i64::from(std::process::id())),
            },
            euid,
        );
        assert_eq!(
            sanctuary_wire::to_go_json(&locked_resp)?,
            r#"{"code":"access_locked"}"#
        );
        let _: State = locked_host.snapshot();
        locked_host.close().await;

        // 7. Framing refusals (`invalid_frame`, `frame_too_large`) emit strictly code-only
        //    JSON with ZERO `"state"` key, and raw ask validation rejects nonzero epoch BEFORE
        //    execution validation as well as explicit zero/default unrelated fields!
        let mut raw_cfg = HostConfig::for_session(home.path(), "raw-framing")?;
        raw_cfg.mode = WireMode::Interactive;
        raw_cfg.cmd = Some("/bin/cat".to_owned());
        raw_cfg.auto_supervisor_hook = false;
        crate::detach::create_private_dir_tree(&raw_cfg.state_dir)?;
        let raw_store = sanctuary_store::SessionStore::open(&raw_cfg.state_dir)?;
        let raw_host = Host::new(raw_cfg, raw_store, None)?;
        raw_host.start().await?;
        let send_raw_bytes = |bytes: Vec<u8>| {
            let host = Arc::clone(&raw_host);
            let wait_streams = Arc::clone(&wait_streams);
            let slots = Arc::clone(&slots);
            async move {
                use tokio::io::AsyncWriteExt;
                let (client_io, server_io) = tokio::net::UnixStream::pair()?;
                let auth_io = AuthenticatedIo::from_test_parts(
                    Box::new(server_io),
                    VerifiedPeer::Unix {
                        uid: euid,
                        pid: Some(i64::from(std::process::id())),
                    },
                );
                let permit = slots.acquire_owned().await?;
                let task = tokio::spawn(super::handle_with_euid(
                    host,
                    auth_io,
                    permit,
                    wait_streams,
                    euid,
                ));
                let (r, mut w) = tokio::io::split(client_io);
                w.write_all(&bytes).await?;
                w.flush().await?;
                let mut br = BufReader::new(r);
                let frame = ipc::read_frame(&mut br)
                    .await?
                    .ok_or("missing response frame")?;
                task.await?;
                Ok::<String, Box<dyn std::error::Error>>(
                    String::from_utf8(frame)?.trim_end_matches('\n').to_owned(),
                )
            }
        };
        assert_eq!(
            send_raw_bytes(b"{\"op\":\"enqueue.ask\",\"bogus\":1}\n".to_vec()).await?,
            r#"{"code":"invalid_frame"}"#
        );
        let mut oversized = vec![b'a'; sanctuary_wire::MAX_FRAME_BYTES + 8];
        oversized.push(b'\n');
        assert_eq!(send_raw_bytes(oversized).await?, r#"{"code":"frame_too_large"}"#);
        // Epoch != 0 combined with invalid execution -> `invalid_request` (epoch precedence!).
        assert_eq!(
            send_raw_bytes(
                br#"{"op":"enqueue.ask","execution":"bad seat!","epoch":7,"notice":{"id":"","reference":"","prompt":"hi","preserve_prompt":true}}"#
                    .iter()
                    .copied()
                    .chain(std::iter::once(b'\n'))
                    .collect()
            )
            .await?,
            r#"{"code":"invalid_request"}"#
        );
        // Explicit zero/default unrelated fields (`"urgent":false`, `"wait_stream":false`) rejected!
        for bad_explicit in [
            br#"{"op":"enqueue.ask","execution":"raw-framing","notice":{"id":"","reference":"","prompt":"hi","urgent":false}}"#.as_slice(),
            br#"{"op":"enqueue.ask","execution":"raw-framing","notice":{"id":"","reference":"","prompt":"hi","coalesce_key":""}}"#.as_slice(),
            br#"{"op":"enqueue.ask","execution":"raw-framing","wait_stream":false,"notice":{"id":"","reference":"","prompt":"hi"}}"#.as_slice(),
        ] {
            let mut payload = bad_explicit.to_vec();
            payload.push(b'\n');
            assert_eq!(
                send_raw_bytes(payload).await?,
                r#"{"code":"invalid_request"}"#,
                "explicit unrelated default field must fail closed: {}",
                String::from_utf8_lossy(bad_explicit)
            );
        }

        // 8. Cross-origin ID collision (`P1-5`): ordinary enqueue with `--id <existing ask cid>`
        //    and `urgent=true, interrupt=true` MUST fail closed `request_conflict`, leaving the
        //    queued ask item untouched in id, prompt, rev, source, urgent, and interrupt!
        let cid = raw_host.op_enqueue_ask(
            &Request {
                op: "enqueue.ask".into(),
                execution: "raw-framing".into(),
                notice: Notice {
                    prompt: "original ask".into(),
                    preserve_prompt: true,
                    ..Notice::default()
                },
                ..Request::default()
            },
            "ask",
        )?;
        let before_item = raw_host
            .snapshot()
            .pending_interactive
            .iter()
            .find(|i| i.id == cid)
            .cloned()
            .ok_or("missing admitted ask item")?;
        let clash_err = match raw_host
            .op_enqueue(&Request {
                op: "enqueue".into(),
                execution: "raw-framing".into(),
                epoch: raw_host.snapshot().epoch,
                notice: Notice {
                    id: cid.clone(),
                    prompt: "hijack".into(),
                    urgent: true,
                    interrupt: true,
                    ..Notice::default()
                },
                ..Request::default()
            })
            .await
        {
            Ok(_) => return Err("cross-origin ID collision must fail closed".into()),
            Err(e) => e,
        };
        assert_eq!(clash_err.code(), "request_conflict");
        let after_item = raw_host
            .snapshot()
            .pending_interactive
            .iter()
            .find(|i| i.id == cid)
            .cloned()
            .ok_or("ask item vanished after collision")?;
        assert_eq!(before_item, after_item);
        raw_host.close().await;

        // 9. Restart with changed resolved `startup_attachments` + overflowing prospective
        //    `supervisor_hook` (`P1-2`): construct from normalized startup state, explicitly
        //    assert that the changed summary IS admissible (`fits_admission_budget` AND
        //    `acp_startup_fits_dispatch_budget`), commit1 and intermediate identity commit fit,
        //    and ONLY adding `supervisor_hook` crosses budget -> prior `state.json` (and epoch)
        //    stays 100% untouched!
        {
            let mut att_cfg = HostConfig::for_session(home.path(), "att-overflow")?;
            att_cfg.mode = WireMode::Interactive;
            att_cfg.interactive_backend = WireInteractiveBackend::Acp;
            att_cfg.interactive_delivery = sanctuary_wire::WireInteractiveDelivery::Auto;
            att_cfg.cmd = Some("/bin/true".to_owned());
            att_cfg.supervisor = Some("cto".into());
            att_cfg.auto_supervisor_hook = true;
            crate::detach::create_private_dir_tree(&att_cfg.state_dir)?;
            let changed_summary = sanctuary_wire::StartupAttachments {
                ts: "2026-12-30T00:00:00Z".into(),
                seat: "att-overflow".into(),
                overall_status: "ok".into(),
                attachments: vec![sanctuary_wire::StartupAttachmentResult {
                    slot: "comms".into(),
                    provider: "mock".into(),
                    status: "ok".into(),
                    ..Default::default()
                }]
                .into(),
            };
            let seed = State {
                version: 1,
                execution: "att-overflow".into(),
                adapter: "json-fixture".into(),
                selection: att_cfg.selection.clone(),
                supervisor: "cto".into(),
                epoch: 3,
                fence: Some(sanctuary_wire::WireFence::Open),
                input_state: Some(sanctuary_wire::WireInputState::Idle),
                access_mode: Some(WireAccessMode::Local),
                mode: Some(WireMode::Interactive),
                interactive_backend: Some(WireInteractiveBackend::Acp),
                interactive_delivery: Some(sanctuary_wire::WireInteractiveDelivery::Auto),
                item_rev_seq: 1,
                pending_interactive: vec![sanctuary_wire::InteractiveQueueItem {
                    id: "q-att-1".into(),
                    source: "enqueue".into(),
                    prompt: "pending work".into(),
                    rev: 1,
                    ..Default::default()
                }]
                .into(),
                ..State::default()
            };
            let (mut norm, supervisor_hook) = {
                let probe_store = sanctuary_store::SessionStore::open(&att_cfg.state_dir)?;
                let probe_host = Host::new(att_cfg.clone(), probe_store, Some(seed))?;
                let snap = probe_host.snapshot();
                let hook = probe_host
                    .supervisor_hook()
                    .ok_or("expected prospective supervisor hook")?;
                probe_host.close().await;
                (snap, hook)
            };
            let apply_full_identity = |s: &mut State| {
                s.acp_session_id = "&".repeat(sanctuary_wire::MAX_ACP_SESSION_ID_BYTES);
                s.runner_pid = 9_999_999;
                s.runner_started_at = "t".repeat(64);
            };
            // Binary-search reminder padding against BOTH single-addition full-identity
            // projections (`with_att_no_hook` AND `without_att_with_hook`): this strictly
            // isolates all three cases regardless of relative attachment vs hook byte size:
            //   1. `with_att + full_identity` (no hook) -> FITS dispatch budget;
            //   2. `without_att + full_identity + supervisor_hook` -> FITS dispatch budget;
            //   3. `with_att + full_identity + supervisor_hook` -> OVERFLOWS dispatch budget!
            let mut lo = 1_000usize;
            let mut hi = 29_000usize;
            while lo + 1 < hi {
                let mid = (lo + hi) / 2;
                let mut base = norm.clone();
                base.reminders = vec![
                    sanctuary_wire::Reminder {
                        id: "att-pad-1".into(),
                        prompt: "a".repeat(mid),
                        every_seconds: 3600,
                        enabled: false,
                        generation: 1,
                        ..Default::default()
                    },
                    sanctuary_wire::Reminder {
                        id: "att-pad-2".into(),
                        prompt: "b".repeat(mid),
                        every_seconds: 3600,
                        enabled: false,
                        generation: 1,
                        ..Default::default()
                    },
                ]
                .into();
                apply_full_identity(&mut base);
                let mut t_att = base.clone();
                t_att.startup_attachments = Some(changed_summary.clone());
                let mut t_hook = base;
                t_hook.wake_hooks.make_mut().push(supervisor_hook.clone());
                if Host::acp_startup_fits_dispatch_budget(&t_att)
                    && Host::acp_startup_fits_dispatch_budget(&t_hook)
                {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            norm.reminders = vec![
                sanctuary_wire::Reminder {
                    id: "att-pad-1".into(),
                    prompt: "a".repeat(lo),
                    every_seconds: 3600,
                    enabled: false,
                    generation: 1,
                    ..Default::default()
                },
                sanctuary_wire::Reminder {
                    id: "att-pad-2".into(),
                    prompt: "b".repeat(lo),
                    every_seconds: 3600,
                    enabled: false,
                    generation: 1,
                    ..Default::default()
                },
            ]
            .into();
            // 3-way isolation proof (`P1-2`):
            // (a) changed summary + full identity WITHOUT hook MUST fit admission + dispatch;
            let mut with_att_no_hook = norm.clone();
            with_att_no_hook.startup_attachments = Some(changed_summary.clone());
            assert!(
                crate::host::fits_admission_budget(&with_att_no_hook)
                    && Host::acp_startup_fits_dispatch_budget(&with_att_no_hook),
                "changed resolved summary MUST be admissible before identity and supervisor hook"
            );
            apply_full_identity(&mut with_att_no_hook);
            assert!(
                sanctuary_store::serialized_state_len(&with_att_no_hook)
                    .is_some_and(|n| n <= sanctuary_wire::MAX_FRAME_BYTES)
                    && Host::acp_startup_fits_dispatch_budget(&with_att_no_hook),
                "dispatch budget MUST succeed with changed summary + full identity when supervisor hook is absent"
            );
            // (b) full identity + supervisor hook WITHOUT changed summary MUST fit dispatch;
            let mut without_att_with_hook = norm.clone();
            apply_full_identity(&mut without_att_with_hook);
            without_att_with_hook
                .wake_hooks
                .make_mut()
                .push(supervisor_hook.clone());
            assert!(
                sanctuary_store::serialized_state_len(&without_att_with_hook)
                    .is_some_and(|n| n <= sanctuary_wire::MAX_FRAME_BYTES)
                    && Host::acp_startup_fits_dispatch_budget(&without_att_with_hook),
                "dispatch budget MUST succeed with full identity + supervisor hook when changed summary is absent"
            );
            // (c) changed summary + full identity + supervisor hook together MUST overflow!
            let mut with_both = with_att_no_hook;
            with_both.wake_hooks.make_mut().push(supervisor_hook);
            assert!(
                !Host::acp_startup_fits_dispatch_budget(&with_both),
                "dispatch budget MUST fail when BOTH changed summary and supervisor hook are present"
            );
            let mut prior = norm;
            prior.epoch = 3;
            {
                let st = sanctuary_store::SessionStore::open(&att_cfg.state_dir)?;
                st.write(&prior)?;
            }
            std::fs::write(
                att_cfg.seat_dir.join("launch.json"),
                r#"{"version":"launch-spec/v1","seat":"att-overflow","harness":"codex","attachments":[{"slot":"comms","required":false}]}"#,
            )?;
            let fake_resolver = home.path().join("fake-att-resolver.sh");
            std::fs::write(
                &fake_resolver,
                r#"#!/bin/sh
cat <<'JSON'
{"protocol":"curator-attachments-resolved/v1","seat":"att-overflow","startup_attachments":{"ts":"2026-12-30T00:00:00Z","seat":"att-overflow","overall_status":"ok","attachments":[{"slot":"comms","provider":"mock","status":"ok"}]},"ingress":[]}
JSON
"#,
            )?;
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&fake_resolver, std::fs::Permissions::from_mode(0o755))?;
            let before_bytes = std::fs::read(att_cfg.state_dir.join("state.json"))?;
            let mut att_restart = att_cfg.clone();
            att_restart.haligward_bin = Some(fake_resolver.display().to_string());
            let att_err = match crate::run_host(att_restart).await {
                Ok(()) => return Err("overflowing restart with changed attachments must fail".into()),
                Err(e) => e,
            };
            assert_eq!(att_err.code(), "state_capacity_exceeded");
            let after_bytes = std::fs::read(att_cfg.state_dir.join("state.json"))?;
            assert_eq!(
                before_bytes, after_bytes,
                "changed resolved startup_attachments MUST NOT mutate state.json or bump epoch before capacity preflight"
            );
        }

        // 10. Shutdown-aware permit acquisition under saturated Unix + authenticated TLS 1.3
        //     admission (`P2-1`): synchronize deterministically on occupied permits and BOTH
        //     waiting branches, trigger shutdown WHILE all 32 holders remain occupied, verify
        //     both waiters abort with exact EOF / `UnexpectedEof` BEFORE releasing holders,
        //     then release holders and assert bounded settlement (< 2s << 10s io_timeout).
        {
            use std::sync::atomic::{AtomicUsize, Ordering};
            use std::time::{Duration, Instant};
            use tokio::io::AsyncReadExt;
            use tokio::net::{TcpListener, UnixListener, UnixStream};

            async fn wait_until<F: Fn() -> bool>(
                limit: Duration,
                desc: &str,
                pred: F,
            ) -> Result<(), Box<dyn std::error::Error>> {
                let dl = Instant::now() + limit;
                while Instant::now() < dl {
                    if pred() {
                        return Ok(());
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(format!("timed out waiting for {desc}").into())
            }

            let mut sat_cfg = HostConfig::for_session(home.path(), "sat-shutdown")?;
            sat_cfg.mode = WireMode::Interactive;
            sat_cfg.cmd = Some("/bin/cat".to_owned());
            sat_cfg.io_timeout = Duration::from_secs(10);
            sat_cfg.auto_supervisor_hook = false;
            crate::detach::create_private_dir_tree(&sat_cfg.state_dir)?;
            let sat_store = sanctuary_store::SessionStore::open(&sat_cfg.state_dir)?;
            let sat_host = Host::new(sat_cfg.clone(), sat_store, None)?;
            sat_host.start().await?;
            let unix_listener = UnixListener::bind(&sat_cfg.host_socket)?;
            let tcp_listener = TcpListener::bind("127.0.0.1:0").await?;
            let tcp_addr = tcp_listener.local_addr()?;
            let tls_home = home.path().join("tls-sat");
            crate::detach::create_private_dir_tree(&tls_home)?;
            let client_id = tls_home.join("client.key");
            let client_pub = crate::tls::generate_identity_file(&client_id)?;
            std::fs::write(tls_home.join("authorized_keys"), format!("{client_pub}\n"))?;
            let server_tls = crate::tls::server_config(&tls_home)?;
            let server_pin = crate::tls::parse_server_key(&crate::tls::format_authorized_key(
                &server_tls.public,
                "",
            ))?;
            let slots = Arc::new(Semaphore::new(MAX_CONCURRENT_RPC));
            let tls_admission = Arc::new(super::StreamTracker::default());
            let probes = super::AcceptLoopProbes {
                tls_waiting_permit: Arc::new(AtomicUsize::new(0)),
                unix_waiting_permit: Arc::new(AtomicUsize::new(0)),
            };
            let loop_task = tokio::spawn(super::accept_loop_inner(
                Arc::clone(&sat_host),
                unix_listener,
                ipc::ListenAcl::Private,
                Some((tcp_listener, server_tls)),
                Arc::clone(&slots),
                Arc::clone(&tls_admission),
                Some(probes.clone()),
            ));
            // 1. Saturate all 32 RPC permits and synchronize until 0 permits remain.
            let mut held_unix = Vec::new();
            for _ in 0..MAX_CONCURRENT_RPC {
                held_unix.push(UnixStream::connect(&sat_cfg.host_socket).await?);
            }
            wait_until(Duration::from_secs(2), "all 32 RPC permits occupied", || {
                slots.available_permits() == 0
            })
            .await?;

            // 2. Connect a REAL authenticated TLS 1.3 client and wait deterministically until
            //    mutual TLS authentication completes AND the server task enters `slots.acquire_owned()`.
            let mut waiting_tls = crate::tls::connect(
                &tcp_addr.to_string(),
                &client_id,
                &server_pin,
                Duration::from_secs(3),
            )
            .await?;
            wait_until(
                Duration::from_secs(2),
                "authenticated TLS task blocked on slots.acquire_owned()",
                || probes.tls_waiting_permit.load(Ordering::Acquire) == 1,
            )
            .await?;

            // 3. Connect 1 extra Unix client and wait deterministically until `accept_loop`
            //    accepts it and enters Unix `slots.acquire_owned()`.
            let mut waiting_unix = UnixStream::connect(&sat_cfg.host_socket).await?;
            wait_until(
                Duration::from_secs(2),
                "Unix accept branch blocked on slots.acquire_owned()",
                || probes.unix_waiting_permit.load(Ordering::Acquire) == 1,
            )
            .await?;

            // 4. Trigger shutdown WHILE ALL 32 HOLDERS REMAIN OCCUPIED! Both waiting branches
            //    MUST abort immediately on shutdown (zero race with permit release) and deliver
            //    exact clean EOF / TLS `UnexpectedEof` before `held_unix` is dropped.
            assert_eq!(slots.available_permits(), 0);
            sat_host.trigger_shutdown();
            wait_until(
                Duration::from_secs(1),
                "TLS admission waiter aborted on shutdown while permits held",
                || {
                    probes.tls_waiting_permit.load(Ordering::Acquire) == 0
                        && tls_admission.active_count() == 0
                },
            )
            .await?;
            wait_until(
                Duration::from_secs(1),
                "Unix admission waiter aborted on shutdown while permits held",
                || probes.unix_waiting_permit.load(Ordering::Acquire) == 0,
            )
            .await?;
            let mut buf = [0u8; 16];
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), waiting_unix.read(&mut buf)).await??,
                0,
                "waiting Unix client must observe clean EOF while holders remain occupied"
            );
            let tls_read =
                tokio::time::timeout(Duration::from_secs(1), waiting_tls.read(&mut buf)).await?;
            match tls_read {
                Ok(0) => {}
                Err(ref e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
                other => {
                    return Err(format!(
                        "waiting authenticated TLS client must observe EOF or UnexpectedEof (never auth/protocol error), got: {other:?}"
                    )
                    .into());
                }
            }
            assert_eq!(
                slots.available_permits(),
                0,
                "all 32 holders must still occupy permits when both waiting branches aborted"
            );

            // 5. Release the 32 active holders -> `accept_loop` MUST settle in << 10s io_timeout!
            let t_sd = Instant::now();
            drop(held_unix);
            tokio::time::timeout(Duration::from_secs(2), loop_task)
                .await
                .map_err(|_| "accept_loop hung under saturated Unix + authenticated TLS admission")??;
            assert!(
                t_sd.elapsed() < Duration::from_secs(2),
                "shutdown settlement exceeded bound: {:?}",
                t_sd.elapsed()
            );
            sat_host.close().await;
        }
        Ok(())
    }
}
