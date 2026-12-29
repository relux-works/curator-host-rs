//! Zero-cognition Agent Client Protocol (ACP v1) stdio backend and bounded
//! transcript ring (`SPEC-013` `HS-ACP-001`..`HS-ACP-010`).
//!
//! Spawns any conformant ACP stdio agent directly via POSIX shell-word argv
//! splitting (`shlex`, zero `/bin/sh -c`) inside its own process group, enforces
//! hard `1 MiB` pre-allocation line caps, non-blocking `stdin` saturation fail-
//! closed handling, bounded `stderr` draining, full-duplex client-request
//! replies (non-deadlocking `session/request_permission`), session+generation-
//! bound cancellation with freeze-paused grace timers, and single-owner
//! process-group cleanup across every exit path.

use crate::{
    TransportError,
    structured::{
        CandidateRegisterFn, CleanupStatus, StructuredBackend, StructuredCandidateCustody,
        StructuredEvent, StructuredEventSink, StructuredSpawnSpec, StructuredTurnGate, SubmitTurn,
        SubmitTurnImage, TurnOutcome, TurnUsagePatch,
    },
    util::coded,
};
use base64::Engine as _;
use nix::{
    errno::Errno,
    sys::signal::{Signal, killpg},
    unistd::Pid,
};
use sanctuary_wire::{
    AcpAttachEvent, AcpAttachmentSummary, MAX_ACP_IMAGE_BYTES, MAX_ACP_MODEL_ID_BYTES,
    MAX_ACP_TEXT_CHUNK_BYTES, MAX_ACP_TURN_IMAGE_BYTES, MAX_ACP_TURN_IMAGES, ModelOption,
    QueuedPromptPreview, SlashCommand, TurnUsage, WireInputState, encode_acp_attach_frame,
    sanitize_terminal_text, truncate_utf8_bytes, validate_acp_model_id, validate_acp_session_id,
};
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value, json};
use std::{
    collections::{HashMap, VecDeque},
    fmt,
    future::Future,
    path::PathBuf,
    pin::Pin,
    process::Stdio,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::{Child, ChildStderr, ChildStdin, ChildStdout, Command},
    sync::{Notify, broadcast, mpsc, oneshot, watch},
    task::JoinHandle,
};

/// Hard pre-allocation cap on inbound ACP stdout JSON-RPC lines (excluding
/// trailing `\n` or `\r\n`, `HS-ACP-003`).
pub(crate) const ACP_MAX_LINE_BYTES: usize = 1_048_576;
/// Hard ceiling on total bytes stream-discarded for one oversized `session/update`
/// notification strictly during `session/load` handshake replay (`16 MiB`, `HS-ACP-013`).
pub(crate) const ACP_MAX_REPLAY_UPDATE_DISCARD_BYTES: usize = 16 * 1024 * 1024;
/// Maximum retained bytes per diagnostic stderr line before discarding to `\n`.
pub(crate) const ACP_STDERR_LINE_MAX: usize = 4096;
/// Total deadline for `initialize` + `session/load` / `session/new` (`HS-ACP-002`).
pub const ACP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
/// Grace window after sending `session/cancel` while unfrozen (`HS-ACP-007`).
pub(crate) const ACP_TURN_CANCEL_GRACE: Duration = Duration::from_secs(5);
/// Freeze-aware timeout for `session/set_model` / `session/set_config_option` (`DIR-259`).
pub(crate) const ACP_SET_MODEL_TIMEOUT: Duration = Duration::from_secs(5);
const ACP_MAX_AVAILABLE_COMMANDS: usize = 64;
const ACP_MAX_AVAILABLE_MODELS: usize = 32;
const ACP_MAX_STAGED_EVENTS: usize = 128;
/// Per-write timeout on the independent `stdin_writer_task` (`HS-ACP-003`).
pub(crate) const ACP_STDIN_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Bounded capacity of the non-blocking outbound JSON-RPC stdin channel.
pub(crate) const ACP_STDIN_CHANNEL_CAP: usize = 64;
/// Total graceful shutdown deadline (`stdin` EOF -> `SIGTERM` -> `SIGKILL`).
pub(crate) const ACP_SHUTDOWN_GRACE: Duration = Duration::from_secs(3);
/// Maximum retained events in the host-owned `AcpTranscript` ring (`HS-ACP-008`).
pub(crate) const ACP_MAX_TRANSCRIPT_EVENTS: usize = 2048;
/// Maximum retained payload bytes in the host-owned `AcpTranscript` ring.
pub(crate) const ACP_MAX_TRANSCRIPT_BYTES: usize = 1_048_576;
/// Bounded crash-restart backoff delays (max 3 attempts per 60s window, `HS-ACP-006`).
pub(crate) const ACP_RESTART_BACKOFF_MS: [u64; 3] = [200, 1000, 3000];
/// Sliding window duration for the 3-attempt restart budget.
pub(crate) const ACP_RESTART_WINDOW: Duration = Duration::from_secs(60);

const TRANSCRIPT_BROADCAST_CAP: usize = 512;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Parses `--cmd` for `interactive_backend = "acp"` via POSIX shell-word
/// splitting (`shlex`), refusing empty, syntactically invalid, or empty/NUL
/// executable tokens fail-closed (`HS-ACP-001`).
pub fn parse_acp_argv(raw: &str) -> Result<Vec<String>, TransportError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(coded("invalid_interactive_command"));
    }
    let argv = shlex::split(trimmed).ok_or_else(|| coded("invalid_interactive_command"))?;
    let Some(exe) = argv.first() else {
        return Err(coded("invalid_interactive_command"));
    };
    if exe.trim().is_empty() || argv.iter().any(|a| a.contains('\0')) {
        return Err(coded("invalid_interactive_command"));
    }
    Ok(argv)
}

/// Returns `true` for whitelisted missing/unsupported-session `session/load`
/// JSON-RPC errors that may safely fall back to `session/new` (`HS-ACP-002`).
/// JSON-RPC `-32000` (Authentication required), arbitrary trailing prose, and
/// negated/hedged messages (e.g. "Session expired: no", "Session expired: maybe",
/// "Session expired: false", "Session expired check inconclusive") are NEVER
/// whitelisted; identifier-bearing messages MUST match `requested_session_id`.
pub(crate) fn is_whitelisted_load_fallback(
    code: i64,
    message: &str,
    requested_session_id: &str,
) -> bool {
    if code == -32000 {
        return false;
    }
    if matches!(code, -32601 | -32602 | -32002 | -32004) {
        return true;
    }
    const EXACT_PHRASES: [&str; 5] = [
        "session not found",
        "no such session",
        "session does not exist",
        "session expired",
        "session has expired",
    ];
    // 1. Standalone affirmative phrase (ASCII framing whitespace + optional `.`/`!` only).
    let standalone = message
        .trim_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n'))
        .trim_end_matches(['.', '!', ' '])
        .to_ascii_lowercase();
    if EXACT_PHRASES.contains(&standalone.as_str()) {
        return true;
    }
    if requested_session_id.is_empty() {
        return false;
    }
    // 2. Identifier-bearing messages: split on the first `:` WITHOUT Unicode
    //    `.trim()` on `message` or `rhs` so opaque SIDs carrying legal trailing
    //    `U+00A0`, ASCII spaces, `.`, or `!` remain 100% lossless (`HS-ACP-002`):
    //    - Exact unquoted opaque form: `<phrase>:<id>` or `<phrase>: <id>`
    //    - Quoted form with optional ASCII sentence punctuation strictly outside
    //      the closing quote: `<phrase>: "<id>"[.!]` / `<phrase>: '<id>'[.!]`
    let Some((lhs, rhs)) = message.split_once(':') else {
        return false;
    };
    let lhs_lower = lhs
        .trim_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n'))
        .to_ascii_lowercase();
    if !EXACT_PHRASES.contains(&lhs_lower.as_str()) {
        return false;
    }
    let payload = rhs.strip_prefix(' ').unwrap_or(rhs);
    if payload == requested_session_id {
        return true;
    }
    let quoted = payload.trim_end_matches(['.', '!', ' ', '\t', '\r', '\n']);
    if let Some(inner) = quoted
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
    {
        return inner == requested_session_id;
    }
    if let Some(inner) = quoted
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return inner == requested_session_id;
    }
    false
}

fn is_forbidden_dynamic_loader_var(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.starts_with("LD_") || upper.starts_with("DYLD_")
}

/// Atomic capability + metering snapshot captured alongside transcript replay
/// under ONE `AcpTranscript::inner` lock acquisition (`DIR-259`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AcpCapabilitySnapshot {
    pub available_commands: Vec<SlashCommand>,
    pub current_model: String,
    pub available_models: Vec<ModelOption>,
    pub last_turn_usage: TurnUsage,
    pub session_usage: TurnUsage,
    pub supports_image_attachments: bool,
    pub agent_supports_images: bool,
    /// Broadcast-only event ordinal captured atomically at snapshot time
    /// (excluding private ACK / notice sequence allocations) for exact lag
    /// omission accounting (`DIR-264` Gate-2 P2).
    pub broadcast_ordinal: u64,
}

impl AcpCapabilitySnapshot {
    pub(crate) fn capabilities_event(&self, seq: u64) -> AcpAttachEvent {
        build_acp_capabilities_event(
            seq,
            self.supports_image_attachments,
            self.agent_supports_images,
        )
    }

    /// Emits bounded private snapshot events at the exact `replay_end_seq`
    /// boundary so freshly attached / re-attached clients receive consistent
    /// authoritative capabilities and metering (including empty capabilities
    /// after a generation replacement, preventing stale ring resurrection, `DIR-259`).
    pub(crate) fn into_private_events(self, seq: u64) -> Vec<AcpAttachEvent> {
        let mut out = Vec::with_capacity(3);
        out.push(bound_available_commands_event(seq, self.available_commands));
        out.push(bound_model_info_event(
            seq,
            self.current_model.clone(),
            self.available_models,
        ));
        if self.session_usage.turns > 0
            || self.session_usage.input_tokens > 0
            || self.session_usage.output_tokens > 0
            || self.session_usage.quota_remaining_pct.is_some()
            || !self.current_model.is_empty()
        {
            out.push(AcpAttachEvent::UsageUpdate {
                seq,
                model: truncate_utf8_bytes(&self.current_model, MAX_ACP_MODEL_ID_BYTES).to_owned(),
                turn: bound_turn_usage(self.last_turn_usage),
                session: bound_turn_usage(self.session_usage),
            });
        }
        out
    }
}

/// Host-owned bounded transcript ring (`HS-ACP-008`, `DIR-259`).
///
/// Lock discipline: `inner` is a short synchronous leaf lock NEVER nested with
/// `Host::inner` and NEVER held across `.await`. Both `push` (append +
/// synchronous `broadcast::Sender::send`) and `snapshot_and_subscribe` acquire
/// `inner`, guaranteeing zero duplicate and zero missed events on replay.
pub(crate) struct AcpTranscript {
    inner: Mutex<TranscriptInner>,
    tx: broadcast::Sender<AcpAttachEvent>,
}

/// Centralized classification of fatal `set_model` mutation failures that leave
/// the originating generation's active model state uncertain (`DIR-259`).
pub(crate) fn is_fatal_set_model_error(code: &str) -> bool {
    matches!(
        code,
        "acp_rpc_timeout"
            | "acp_stdin_saturated"
            | "acp_stdin_write_failed"
            | "acp_stdin_write_timeout"
            | "acp_unavailable"
            | "acp_line_too_large"
            | "acp_protocol_error"
            | "acp_shutdown"
    )
}

fn validate_raw_model_id(raw: &str) -> Option<String> {
    validate_acp_model_id(raw).ok().map(|()| raw.to_owned())
}

fn build_acp_capabilities_event(
    seq: u64,
    supports_image_attachments: bool,
    agent_supports_images: bool,
) -> AcpAttachEvent {
    AcpAttachEvent::Capabilities {
        seq,
        supports_promote_queued: true,
        supports_image_attachments,
        agent_supports_images: supports_image_attachments && agent_supports_images,
        max_image_bytes: if supports_image_attachments {
            u32::try_from(MAX_ACP_IMAGE_BYTES).unwrap_or(u32::MAX)
        } else {
            0
        },
        max_turn_images: if supports_image_attachments {
            u8::try_from(MAX_ACP_TURN_IMAGES).unwrap_or(u8::MAX)
        } else {
            0
        },
        max_turn_image_bytes: if supports_image_attachments {
            u32::try_from(MAX_ACP_TURN_IMAGE_BYTES).unwrap_or(u32::MAX)
        } else {
            0
        },
    }
}

struct TranscriptInner {
    next_seq: u64,
    /// Monotonic counter incremented ONLY on broadcast events (`push_locked`),
    /// excluding private ACK / warning sequence allocations (`DIR-264` Gate-2 P2).
    broadcast_ordinal: u64,
    published_gen: u64,
    events: VecDeque<(AcpAttachEvent, usize)>,
    bytes: usize,
    available_commands: Vec<SlashCommand>,
    current_model: String,
    available_models: Vec<ModelOption>,
    supports_image_attachments: bool,
    agent_supports_images: bool,
    /// Latest streaming usage keyed by exact correlated `turn_id` (`t-{gen}-{rpc_id}`),
    /// preserving per-counter presence so quota-only final updates keep streamed tokens.
    current_turn_usage: Option<(String, TurnUsagePatch)>,
    last_turn_usage: TurnUsage,
    session_usage: TurnUsage,
    last_queue_snapshot_version: u64,
}

impl AcpTranscript {
    pub(crate) fn new() -> Self {
        let (tx, _) = broadcast::channel(TRANSCRIPT_BROADCAST_CAP);
        Self {
            inner: Mutex::new(TranscriptInner {
                next_seq: 0,
                broadcast_ordinal: 0,
                published_gen: 0,
                events: VecDeque::new(),
                bytes: 0,
                available_commands: Vec::new(),
                current_model: String::new(),
                available_models: Vec::new(),
                supports_image_attachments: true,
                agent_supports_images: false,
                current_turn_usage: None,
                last_turn_usage: TurnUsage::default(),
                session_usage: TurnUsage::default(),
                last_queue_snapshot_version: 0,
            }),
            tx,
        }
    }

    pub(crate) fn set_host_image_attachments_enabled(&self, enabled: bool) {
        let mut inner = lock(&self.inner);
        inner.supports_image_attachments = enabled;
    }

    pub(crate) fn current_capabilities_event(&self, seq: u64) -> AcpAttachEvent {
        let inner = lock(&self.inner);
        build_acp_capabilities_event(
            seq,
            inner.supports_image_attachments,
            inner.agent_supports_images,
        )
    }

    fn push_locked(
        inner: &mut TranscriptInner,
        tx: &broadcast::Sender<AcpAttachEvent>,
        mut event: AcpAttachEvent,
    ) -> u64 {
        let next_seq = inner.next_seq.saturating_add(1);
        event.set_seq(next_seq);
        if encode_acp_attach_frame(&event).is_err() {
            return inner.next_seq;
        }
        inner.next_seq = next_seq;
        inner.broadcast_ordinal = inner.broadcast_ordinal.saturating_add(1);
        let sz = serde_json::to_vec(&event).map_or(256, |v| v.len());
        while inner.events.len() >= ACP_MAX_TRANSCRIPT_EVENTS
            || (inner.bytes.saturating_add(sz) > ACP_MAX_TRANSCRIPT_BYTES
                && !inner.events.is_empty())
        {
            if let Some((_, old_sz)) = inner.events.pop_front() {
                inner.bytes = inner.bytes.saturating_sub(old_sz);
            }
        }
        inner.bytes = inner.bytes.saturating_add(sz);
        inner.events.push_back((event.clone(), sz));
        let _ = tx.send(event);
        next_seq
    }

    /// Assigns the next monotonic sequence number, validates wire encodability,
    /// appends to the bounded ring, and synchronously broadcasts under ONE lock.
    pub(crate) fn push(&self, event: AcpAttachEvent) -> u64 {
        let mut inner = lock(&self.inner);
        Self::push_locked(&mut inner, &self.tx, event)
    }

    pub(crate) fn next_private_seq(&self) -> u64 {
        let mut inner = lock(&self.inner);
        inner.next_seq = inner.next_seq.saturating_add(1);
        inner.next_seq
    }

    pub(crate) fn current_model(&self) -> String {
        lock(&self.inner).current_model.clone()
    }

    /// Atomically recovers the newest retained transcript event strictly newer
    /// than `last_seen_seq` visible to the subscriber, calculates the exact
    /// broadcast-only omission count (excluding private ACK / notice sequence
    /// allocations), and installs a fresh `broadcast::Receiver` at the exact
    /// tail under ONE `TranscriptInner` lock (`DIR-264` Gate-2 P1/P2).
    pub(crate) fn recover_from_lag_and_resubscribe(
        &self,
        last_seen_seq: u64,
        last_broadcast_ordinal: u64,
        visible: impl Fn(&AcpAttachEvent) -> bool,
    ) -> (
        Option<AcpAttachEvent>,
        u64,
        u64,
        u64,
        broadcast::Receiver<AcpAttachEvent>,
    ) {
        let inner = lock(&self.inner);
        let tail_seq = inner.next_seq;
        let tail_ordinal = inner.broadcast_ordinal;
        let retained = inner
            .events
            .iter()
            .rev()
            .find(|(ev, _)| ev.seq() > last_seen_seq && visible(ev))
            .map(|(ev, _)| ev.clone());
        let gap = tail_ordinal.saturating_sub(last_broadcast_ordinal);
        let omitted = gap.saturating_sub(u64::from(retained.is_some()));
        let fresh_rx = self.tx.subscribe();
        (retained, tail_seq, tail_ordinal, omitted, fresh_rx)
    }

    /// Atomically snapshots retained history, capability/metering state, and
    /// subscribes to live updates strictly after `last_seq` under ONE lock.
    pub(crate) fn snapshot_and_subscribe_with_caps(
        &self,
    ) -> (
        Vec<AcpAttachEvent>,
        AcpCapabilitySnapshot,
        u64,
        broadcast::Receiver<AcpAttachEvent>,
    ) {
        let inner = lock(&self.inner);
        let events = inner.events.iter().map(|(ev, _)| ev.clone()).collect();
        let caps = AcpCapabilitySnapshot {
            available_commands: inner.available_commands.clone(),
            current_model: inner.current_model.clone(),
            available_models: inner.available_models.clone(),
            last_turn_usage: inner.last_turn_usage.clone(),
            session_usage: inner.session_usage.clone(),
            supports_image_attachments: inner.supports_image_attachments,
            agent_supports_images: inner.agent_supports_images,
            broadcast_ordinal: inner.broadcast_ordinal,
        };
        let last_seq = inner.next_seq;
        let rx = self.tx.subscribe();
        (events, caps, last_seq, rx)
    }

    #[cfg(test)]
    pub(crate) fn snapshot_and_subscribe(
        &self,
    ) -> (Vec<AcpAttachEvent>, u64, broadcast::Receiver<AcpAttachEvent>) {
        let (events, _caps, last_seq, rx) = self.snapshot_and_subscribe_with_caps();
        (events, last_seq, rx)
    }

    pub(crate) fn push_turn_start(
        &self,
        turn_id: &str,
        source: &str,
        text: &str,
        attachments: Vec<AcpAttachmentSummary>,
    ) {
        let turn_id = truncate_utf8_bytes(turn_id, 128).to_owned();
        let source = truncate_utf8_bytes(source, 128).to_owned();
        let bounded_atts: Vec<AcpAttachmentSummary> = attachments
            .into_iter()
            .take(MAX_ACP_TURN_IMAGES)
            .map(|a| AcpAttachmentSummary {
                name: truncate_utf8_bytes(&a.name, 64).to_owned(),
                mime_type: truncate_utf8_bytes(&a.mime_type, 32).to_owned(),
                byte_len: a.byte_len,
            })
            .collect();
        for ev in split_for_acp_event_budget(text, |chunk, continuation| {
            AcpAttachEvent::TurnStart {
                seq: u64::MAX,
                turn_id: turn_id.clone(),
                source: source.clone(),
                text: chunk.to_owned(),
                continuation,
                attachments: if continuation {
                    Vec::new()
                } else {
                    bounded_atts.clone()
                },
            }
        }) {
            self.push(ev);
        }
    }

    pub(crate) fn push_thought_chunk(&self, turn_id: &str, text: &str) {
        if text.is_empty() {
            return;
        }
        let turn_id = truncate_utf8_bytes(turn_id, 128).to_owned();
        for ev in split_for_acp_event_budget(text, |chunk, _| AcpAttachEvent::ThoughtChunk {
            seq: u64::MAX,
            turn_id: turn_id.clone(),
            text: chunk.to_owned(),
        }) {
            self.push(ev);
        }
    }

    pub(crate) fn push_assistant_chunk(&self, turn_id: &str, text: &str) {
        if text.is_empty() {
            return;
        }
        let turn_id = truncate_utf8_bytes(turn_id, 128).to_owned();
        for ev in split_for_acp_event_budget(text, |chunk, _| AcpAttachEvent::AssistantChunk {
            seq: u64::MAX,
            turn_id: turn_id.clone(),
            text: chunk.to_owned(),
        }) {
            self.push(ev);
        }
    }

    pub(crate) fn push_tool_call(
        &self,
        turn_id: &str,
        tool_call_id: &str,
        kind: &str,
        title: &str,
        status: &str,
        detail: &str,
    ) {
        let ev = bound_tool_call_event(turn_id, tool_call_id, kind, title, status, detail);
        self.push(ev);
    }

    #[cfg(test)]
    pub(crate) fn push_available_commands(&self, commands: Vec<SlashCommand>) {
        self.push_available_commands_for_gen(None, commands);
    }

    fn push_available_commands_for_gen(
        &self,
        origin_gen: Option<u64>,
        commands: Vec<SlashCommand>,
    ) {
        let bounded = bound_available_commands_event(u64::MAX, commands);
        let stored_cmds = match &bounded {
            AcpAttachEvent::AvailableCommands { commands, .. } => commands.clone(),
            _ => Vec::new(),
        };
        let mut inner = lock(&self.inner);
        if let Some(g) = origin_gen
            && inner.published_gen != 0
            && inner.published_gen != g
        {
            return;
        }
        inner.available_commands = stored_cmds;
        Self::push_locked(&mut inner, &self.tx, bounded);
    }

    #[cfg(test)]
    pub(crate) fn push_model_info(
        &self,
        current_model: String,
        available_models: Vec<ModelOption>,
        replace_models: bool,
    ) {
        self.push_model_info_for_gen(None, current_model, available_models, replace_models);
    }

    fn push_model_info_for_gen(
        &self,
        origin_gen: Option<u64>,
        current_model: String,
        available_models: Vec<ModelOption>,
        replace_models: bool,
    ) {
        let mut inner = lock(&self.inner);
        if let Some(g) = origin_gen
            && inner.published_gen != 0
            && inner.published_gen != g
        {
            return;
        }
        let cur = if current_model.is_empty() && !replace_models {
            inner.current_model.clone()
        } else if current_model.is_empty() {
            String::new()
        } else {
            validate_raw_model_id(&current_model).unwrap_or_default()
        };
        let models = if replace_models || !available_models.is_empty() {
            available_models
        } else {
            inner.available_models.clone()
        };
        let bounded = bound_model_info_event(u64::MAX, cur, models);
        if let AcpAttachEvent::ModelInfo {
            current_model: cm,
            available_models: am,
            ..
        } = &bounded
        {
            inner.current_model.clone_from(cm);
            inner.available_models.clone_from(am);
        }
        Self::push_locked(&mut inner, &self.tx, bounded);
    }

    /// Replaces stale prior-generation capabilities on confirmed generation
    /// promotion and records `published_gen = generation` atomically under ONE
    /// `AcpTranscript::inner` lock before draining the new generation's staged
    /// events, retaining reset events in the ring so re-attaching clients never
    /// resurrect prior generation commands/models (`DIR-259`).
    pub(crate) fn reset_capabilities_for_promoted_generation(
        &self,
        generation: u64,
        agent_supports_images: bool,
    ) {
        let mut inner = lock(&self.inner);
        inner.published_gen = generation;
        let had_cmds = !inner.available_commands.is_empty();
        let had_models = !inner.current_model.is_empty() || !inner.available_models.is_empty();
        let img_changed = inner.agent_supports_images != agent_supports_images;
        inner.available_commands.clear();
        inner.current_model.clear();
        inner.available_models.clear();
        inner.agent_supports_images = agent_supports_images;
        inner.current_turn_usage = None;
        if had_cmds {
            Self::push_locked(
                &mut inner,
                &self.tx,
                AcpAttachEvent::AvailableCommands {
                    seq: 0,
                    commands: Vec::new(),
                },
            );
        }
        if had_models {
            Self::push_locked(
                &mut inner,
                &self.tx,
                AcpAttachEvent::ModelInfo {
                    seq: 0,
                    current_model: String::new(),
                    available_models: Vec::new(),
                },
            );
        }
        if img_changed || generation == 1 {
            let ev = build_acp_capabilities_event(
                0,
                inner.supports_image_attachments,
                inner.agent_supports_images,
            );
            Self::push_locked(&mut inner, &self.tx, ev);
        }
    }

    /// Atomically clears `current_model` ONLY if `published_gen == origin_gen`
    /// under the single `AcpTranscript::inner` lock, preventing an old
    /// generation's fatal model-switch completion from ever clearing a freshly
    /// promoted replacement generation's model (`DIR-259`).
    pub(crate) fn invalidate_current_model_for_gen(&self, origin_gen: u64) -> bool {
        let mut inner = lock(&self.inner);
        if inner.published_gen != 0 && inner.published_gen != origin_gen {
            return false;
        }
        let models = inner.available_models.clone();
        let bounded = bound_model_info_event(u64::MAX, String::new(), models);
        inner.current_model.clear();
        Self::push_locked(&mut inner, &self.tx, bounded);
        true
    }

    /// Atomically clears `current_model` for `origin_gen` when a model mutation
    /// returns an invalid or contradictory authoritative identifier (`DIR-259`).
    fn invalidate_model_info_for_gen(
        &self,
        origin_gen: Option<u64>,
        available_models: Vec<ModelOption>,
    ) {
        let mut inner = lock(&self.inner);
        if let Some(g) = origin_gen
            && inner.published_gen != 0
            && inner.published_gen != g
        {
            return;
        }
        let models = if !available_models.is_empty() {
            available_models
        } else {
            inner.available_models.clone()
        };
        let bounded = bound_model_info_event(u64::MAX, String::new(), models);
        if let AcpAttachEvent::ModelInfo {
            available_models: am,
            ..
        } = &bounded
        {
            inner.current_model.clear();
            inner.available_models.clone_from(am);
        }
        Self::push_locked(&mut inner, &self.tx, bounded);
    }

    /// Records latest streaming usage reported during an active correlated turn
    /// keyed by exact `turn_id` (`t-{gen}-{rpc_id}`) without mutating cumulative
    /// `session_usage` yet, merging per-field presence across updates (`DIR-259`).
    #[cfg(test)]
    pub(crate) fn record_turn_usage_stream(&self, turn_id: &str, usage: TurnUsagePatch) {
        self.record_turn_usage_stream_for_gen(None, turn_id, usage);
    }

    fn record_turn_usage_stream_for_gen(
        &self,
        origin_gen: Option<u64>,
        turn_id: &str,
        usage: TurnUsagePatch,
    ) {
        if turn_id.is_empty() || turn_id == "bg" {
            return;
        }
        let mut inner = lock(&self.inner);
        if let Some(g) = origin_gen
            && inner.published_gen != 0
            && inner.published_gen != g
        {
            return;
        }
        match inner.current_turn_usage.as_mut() {
            Some((tid, existing)) if tid == turn_id => {
                existing.merge_from(usage);
            }
            _ => {
                inner.current_turn_usage = Some((turn_id.to_owned(), usage.bounded()));
            }
        }
    }

    /// Clears in-flight turn usage on cancelled, indeterminate, or retired turns.
    pub(crate) fn clear_current_turn_usage(&self) {
        lock(&self.inner).current_turn_usage = None;
    }

    /// Reconciles correlated streaming usage for `turn_id` with authoritative
    /// `Completed.usage` per-field presence and commits session totals ONCE
    /// strictly after durable settlement (`DIR-259`).
    pub(crate) fn commit_completed_turn_usage(
        &self,
        turn_id: &str,
        final_usage: Option<TurnUsagePatch>,
    ) {
        let mut inner = lock(&self.inner);
        let mut merged = inner
            .current_turn_usage
            .take()
            .filter(|(tid, _)| tid == turn_id)
            .map(|(_, u)| u)
            .unwrap_or_default();
        // Overlay ONLY explicitly supplied final counters (including explicit `0`
        // on refusal turns), preserving streamed token counts when final metadata
        // supplies only quota fields (`DIR-259`).
        if let Some(final_patch) = final_usage {
            merged.merge_from(final_patch);
        }
        let resolved = merged.into_turn_usage(1);

        inner.session_usage.turns = inner.session_usage.turns.saturating_add(1);
        inner.session_usage.input_tokens = inner
            .session_usage
            .input_tokens
            .saturating_add(resolved.input_tokens);
        inner.session_usage.cached_tokens = inner
            .session_usage
            .cached_tokens
            .saturating_add(resolved.cached_tokens);
        inner.session_usage.output_tokens = inner
            .session_usage
            .output_tokens
            .saturating_add(resolved.output_tokens);
        if resolved.quota_remaining_pct.is_some() {
            inner.session_usage.quota_remaining_pct = resolved.quota_remaining_pct;
        }
        if !resolved.quota_reset_at.is_empty() {
            inner
                .session_usage
                .quota_reset_at
                .clone_from(&resolved.quota_reset_at);
        }
        inner.last_turn_usage = resolved.clone();

        let next_seq = inner.next_seq.saturating_add(1);
        let ev = AcpAttachEvent::UsageUpdate {
            seq: next_seq,
            model: truncate_utf8_bytes(&inner.current_model, MAX_ACP_MODEL_ID_BYTES).to_owned(),
            turn: resolved,
            session: inner.session_usage.clone(),
        };
        if encode_acp_attach_frame(&ev).is_ok() {
            inner.next_seq = next_seq;
            let sz = serde_json::to_vec(&ev).map_or(256, |v| v.len());
            while inner.events.len() >= ACP_MAX_TRANSCRIPT_EVENTS
                || (inner.bytes.saturating_add(sz) > ACP_MAX_TRANSCRIPT_BYTES
                    && !inner.events.is_empty())
            {
                if let Some((_, old_sz)) = inner.events.pop_front() {
                    inner.bytes = inner.bytes.saturating_sub(old_sz);
                }
            }
            inner.bytes = inner.bytes.saturating_add(sz);
            inner.events.push_back((ev.clone(), sz));
            let _ = self.tx.send(ev);
        }
    }

    pub(crate) fn push_turn_end(&self, turn_id: &str, stop_reason: &str, error: &str) {
        self.push(AcpAttachEvent::TurnEnd {
            seq: 0,
            turn_id: truncate_utf8_bytes(turn_id, 128).to_owned(),
            stop_reason: truncate_utf8_bytes(stop_reason, 64).to_owned(),
            error: truncate_utf8_bytes(error, 512).to_owned(),
        });
    }

    pub(crate) fn push_system_notice(&self, level: &str, text: &str) {
        let level = truncate_utf8_bytes(level, 32).to_owned();
        for ev in split_for_acp_event_budget(text, |chunk, _| AcpAttachEvent::SystemNotice {
            seq: u64::MAX,
            level: level.clone(),
            text: chunk.to_owned(),
        }) {
            self.push(ev);
        }
    }

    pub(crate) fn push_status(
        &self,
        input_state: WireInputState,
        queued: usize,
        acp_session_id: &str,
        detail: &str,
    ) {
        // Capture `current_model` and append `Status` under ONE transcript lock
        // so a concurrent `ModelInfo` publication can never interleave out of order (`DIR-259`).
        let mut inner = lock(&self.inner);
        let model = truncate_utf8_bytes(&inner.current_model, MAX_ACP_MODEL_ID_BYTES).to_owned();
        Self::push_locked(
            &mut inner,
            &self.tx,
            AcpAttachEvent::Status {
                seq: 0,
                input_state,
                queued,
                acp_session_id: truncate_utf8_bytes(acp_session_id, 256).to_owned(),
                detail: truncate_utf8_bytes(detail, 512).to_owned(),
                model,
            },
        );
    }

    /// Publishes an optional paired `Status` + monotonically versioned
    /// `QueueSnapshot` atomically under ONE transcript lock, dropping BOTH if
    /// `version <= last_queue_snapshot_version` so a delayed Busy `Status`
    /// captured before a newer Idle settlement can NEVER supersede it (`DIR-264` Gate-2 P2).
    pub(crate) fn push_versioned_status_and_queue_snapshot(
        &self,
        status: Option<(WireInputState, usize, &str, &str)>,
        version: u64,
        total_queued: usize,
        items: Vec<QueuedPromptPreview>,
        promotable_human_id: String,
        promotable_human_rev: u64,
    ) {
        let mut inner = lock(&self.inner);
        if version <= inner.last_queue_snapshot_version {
            return;
        }
        inner.last_queue_snapshot_version = version;
        if let Some((input_state, queued, acp_session_id, detail)) = status {
            let model =
                truncate_utf8_bytes(&inner.current_model, MAX_ACP_MODEL_ID_BYTES).to_owned();
            Self::push_locked(
                &mut inner,
                &self.tx,
                AcpAttachEvent::Status {
                    seq: 0,
                    input_state,
                    queued,
                    acp_session_id: truncate_utf8_bytes(acp_session_id, 256).to_owned(),
                    detail: truncate_utf8_bytes(detail, 512).to_owned(),
                    model,
                },
            );
        }
        Self::push_locked(
            &mut inner,
            &self.tx,
            AcpAttachEvent::QueueSnapshot {
                seq: 0,
                version,
                total_queued,
                items,
                promotable_human_id,
                promotable_human_rev,
            },
        );
    }

    /// Publishes a monotonically versioned `QueueSnapshot` under ONE transcript
    /// lock, silently dropping any out-of-order stale snapshot whose `version`
    /// is not strictly greater than `last_queue_snapshot_version` (`DIR-264`).
    pub(crate) fn push_queue_snapshot(
        &self,
        version: u64,
        total_queued: usize,
        items: Vec<QueuedPromptPreview>,
        promotable_human_id: String,
        promotable_human_rev: u64,
    ) {
        self.push_versioned_status_and_queue_snapshot(
            None,
            version,
            total_queued,
            items,
            promotable_human_id,
            promotable_human_rev,
        );
    }

    /// Consumes normalized [`StructuredEvent`]s from ANY [`StructuredBackend`]
    /// driver (`acp`, `mock`, future `stream_json` / `codex_app_server`).
    pub(crate) fn ingest_structured_event(&self, event: StructuredEvent) {
        self.ingest_structured_event_for_gen(None, event);
    }

    pub(crate) fn ingest_structured_event_for_gen(
        &self,
        origin_gen: Option<u64>,
        event: StructuredEvent,
    ) {
        match event {
            StructuredEvent::ThoughtDelta { turn_id, text } => {
                self.push_thought_chunk(&turn_id, &text);
            }
            StructuredEvent::TextDelta { turn_id, text } => {
                self.push_assistant_chunk(&turn_id, &text);
            }
            StructuredEvent::ToolStatus {
                turn_id,
                tool_call_id,
                kind,
                title,
                status,
                detail,
            } => {
                self.push_tool_call(&turn_id, &tool_call_id, &kind, &title, &status, &detail);
            }
            StructuredEvent::AvailableCommands { commands } => {
                self.push_available_commands_for_gen(origin_gen, commands);
            }
            StructuredEvent::ModelChanged {
                current_model,
                available_models,
            } => {
                self.push_model_info_for_gen(origin_gen, current_model, available_models, false);
            }
            StructuredEvent::ModelInvalidated { available_models } => {
                self.invalidate_model_info_for_gen(origin_gen, available_models);
            }
            StructuredEvent::UsageUpdate { turn_id, usage } => {
                self.record_turn_usage_stream_for_gen(origin_gen, &turn_id, usage);
            }
            StructuredEvent::SystemNotice { level, text } => {
                self.push_system_notice(level, &text);
            }
            StructuredEvent::PermissionDeclined { title } => {
                let clean_title = sanitize_terminal_text(&title, true);
                self.push_system_notice(
                    "warn",
                    &format!("permission request declined (non-interactive policy): {clean_title}"),
                );
            }
            StructuredEvent::SessionClosed { code, detail } => {
                self.push_system_notice("warn", &format!("session closed ({code}): {detail}"));
            }
            // `TurnCompleted` is published by `Host` strictly AFTER durable settlement commit (`HS-ACP-005`).
            StructuredEvent::TurnCompleted { .. } => {}
        }
    }

    /// Renders sanitized plain-text transcript tail for `observe` (`HS-ACP-008`, `HS-ACP-009`).
    /// Maintains stateful `TerminalSanitizer` continuity per logical `turn_id`
    /// across chunked `TurnStart`, `AssistantChunk`, and interleaved `ToolCall` /
    /// `SystemNotice` events so split escape sequences never leak.
    pub(crate) fn render_plain_tail(&self) -> Vec<u8> {
        let events: Vec<AcpAttachEvent> = {
            let inner = lock(&self.inner);
            inner.events.iter().map(|(ev, _)| ev.clone()).collect()
        };
        let mut out = String::new();
        let mut active_assistant_line: Option<String> = None;
        let mut active_turn_start_line: Option<String> = None;
        let mut assistant_sanitizers: HashMap<String, sanctuary_wire::TerminalSanitizer> =
            HashMap::new();
        let mut turn_start_sanitizers: HashMap<String, sanctuary_wire::TerminalSanitizer> =
            HashMap::new();

        let close_open_line =
            |out: &mut String, active_a: &mut Option<String>, active_t: &mut Option<String>| {
                let had_a = active_a.take().is_some();
                let had_t = active_t.take().is_some();
                if (had_a || had_t) && !out.ends_with('\n') {
                    out.push('\n');
                }
            };

        for ev in events {
            match ev {
                AcpAttachEvent::TurnStart {
                    turn_id,
                    source,
                    text,
                    continuation,
                    ..
                } => {
                    let same_line =
                        continuation && active_turn_start_line.as_deref() == Some(turn_id.as_str());
                    if !same_line {
                        close_open_line(
                            &mut out,
                            &mut active_assistant_line,
                            &mut active_turn_start_line,
                        );
                        if !continuation {
                            turn_start_sanitizers.insert(
                                turn_id.clone(),
                                sanctuary_wire::TerminalSanitizer::new(false),
                            );
                        }
                        let badge = format_source_badge(&source);
                        out.push_str(&badge);
                        out.push(' ');
                        active_turn_start_line = Some(turn_id.clone());
                    }
                    let san = turn_start_sanitizers
                        .entry(turn_id)
                        .or_insert_with(|| sanctuary_wire::TerminalSanitizer::new(false));
                    out.push_str(&san.push(&text));
                }
                AcpAttachEvent::AssistantChunk { turn_id, text, .. } => {
                    let same_line = active_assistant_line.as_deref() == Some(turn_id.as_str());
                    if !same_line {
                        close_open_line(
                            &mut out,
                            &mut active_assistant_line,
                            &mut active_turn_start_line,
                        );
                        out.push_str("[agent] ");
                        active_assistant_line = Some(turn_id.clone());
                    }
                    let san = assistant_sanitizers
                        .entry(turn_id)
                        .or_insert_with(|| sanctuary_wire::TerminalSanitizer::new(false));
                    out.push_str(&san.push(&text));
                }
                AcpAttachEvent::ToolCall { title, status, .. } => {
                    // Close display line only; preserve per-turn sanitizer state
                    // across interleaved tool calls (`HS-ACP-009`).
                    close_open_line(
                        &mut out,
                        &mut active_assistant_line,
                        &mut active_turn_start_line,
                    );
                    let t = sanitize_terminal_text(&title, true);
                    let st = sanitize_terminal_text(&status, true);
                    out.push_str(&format!("[tool] {t} ({st})\n"));
                }
                AcpAttachEvent::TurnEnd {
                    turn_id,
                    stop_reason,
                    error,
                    ..
                } => {
                    if let Some(mut san) = turn_start_sanitizers.remove(&turn_id) {
                        let tail = san.finish();
                        if !tail.is_empty() {
                            out.push_str(&tail);
                        }
                    }
                    if let Some(mut san) = assistant_sanitizers.remove(&turn_id) {
                        let tail = san.finish();
                        if !tail.is_empty() {
                            if active_assistant_line.as_deref() != Some(turn_id.as_str()) {
                                close_open_line(
                                    &mut out,
                                    &mut active_assistant_line,
                                    &mut active_turn_start_line,
                                );
                                out.push_str("[agent] ");
                                active_assistant_line = Some(turn_id.clone());
                            }
                            out.push_str(&tail);
                        }
                    }
                    close_open_line(
                        &mut out,
                        &mut active_assistant_line,
                        &mut active_turn_start_line,
                    );
                    if stop_reason == "cancelled" {
                        out.push_str("[sys] turn cancelled\n");
                    } else if !error.is_empty() {
                        let e = sanitize_terminal_text(&error, true);
                        out.push_str(&format!("[err] {e}\n"));
                    }
                }
                AcpAttachEvent::SystemNotice { level, text, .. } => {
                    // Close display line only; preserve per-turn sanitizer state
                    // across interleaved system notices (`HS-ACP-009`).
                    close_open_line(
                        &mut out,
                        &mut active_assistant_line,
                        &mut active_turn_start_line,
                    );
                    let tag = if level == "error" { "[err]" } else { "[sys]" };
                    let clean = sanitize_terminal_text(&text, true);
                    out.push_str(&format!("{tag} {clean}\n"));
                }
                AcpAttachEvent::ReplayEnd { .. }
                | AcpAttachEvent::Status { .. }
                | AcpAttachEvent::PromptAck { .. }
                | AcpAttachEvent::ThoughtChunk { .. }
                | AcpAttachEvent::AvailableCommands { .. }
                | AcpAttachEvent::ModelInfo { .. }
                | AcpAttachEvent::UsageUpdate { .. }
                | AcpAttachEvent::SetModelAck { .. }
                | AcpAttachEvent::Capabilities { .. }
                | AcpAttachEvent::QueueSnapshot { .. }
                | AcpAttachEvent::PromoteAck { .. }
                | AcpAttachEvent::MediaAck { .. } => {}
            }
        }
        if let Some(tid) = active_turn_start_line.as_deref()
            && let Some(mut san) = turn_start_sanitizers.remove(tid)
        {
            out.push_str(&san.finish());
        }
        if let Some(tid) = active_assistant_line.as_deref()
            && let Some(mut san) = assistant_sanitizers.remove(tid)
        {
            out.push_str(&san.finish());
        }
        close_open_line(
            &mut out,
            &mut active_assistant_line,
            &mut active_turn_start_line,
        );
        out.into_bytes()
    }
}

/// Splits `text` into chunks guaranteed to pass `encode_acp_attach_frame`
/// (`<= 32_768 B` JSON payload and `<= 65_536 B` newline-inclusive wire frame),
/// accounting for worst-case JSON escaping (`\"`, `\uXXXX`) and max `seq` width
/// (`HS-ACP-008`).
fn split_for_acp_event_budget<F>(text: &str, build: F) -> Vec<AcpAttachEvent>
where
    F: Fn(&str, bool) -> AcpAttachEvent,
{
    if text.is_empty() {
        let mut ev = build("", false);
        ev.set_seq(0);
        return vec![ev];
    }
    let mut out = Vec::new();
    let mut rest = text;
    let mut idx = 0usize;
    while !rest.is_empty() {
        let continuation = idx > 0;
        let mut max_bytes = rest.len().min(MAX_ACP_TEXT_CHUNK_BYTES);
        let chosen = loop {
            let candidate_slice = truncate_utf8_bytes(rest, max_bytes);
            if candidate_slice.is_empty() {
                // Always make forward progress by at least one char.
                let first_len = rest.chars().next().map_or(rest.len(), char::len_utf8);
                break &rest[..first_len];
            }
            let ev = build(candidate_slice, continuation);
            if encode_acp_attach_frame(&ev).is_ok() {
                break candidate_slice;
            }
            if max_bytes <= 4 {
                let first_len = rest.chars().next().map_or(rest.len(), char::len_utf8);
                break &rest[..first_len];
            }
            max_bytes /= 2;
        };
        let mut ev = build(chosen, continuation);
        ev.set_seq(0);
        out.push(ev);
        rest = &rest[chosen.len()..];
        idx += 1;
    }
    out
}

fn format_source_badge(source: &str) -> String {
    if source == "human" {
        "[you]".to_owned()
    } else if source == "enqueue" {
        "[enqueue]".to_owned()
    } else if let Some(rest) = source.strip_prefix("ingress:") {
        let slot = rest.split(':').next().unwrap_or("ingress");
        let clean = sanitize_terminal_text(slot, true);
        let label = if clean.is_empty() { "ingress" } else { &clean };
        format!("[{}]", truncate_utf8_bytes(label, 24))
    } else if source.starts_with("reminder:") {
        "[reminder]".to_owned()
    } else if source == "goal" || source == "nudge" {
        "[goal]".to_owned()
    } else if source.starts_with("wake:") {
        "[wake]".to_owned()
    } else {
        format!("[{}]", truncate_utf8_bytes(&sanitize_terminal_text(source, true), 24))
    }
}

fn bound_turn_usage(mut usage: TurnUsage) -> TurnUsage {
    usage.quota_remaining_pct = usage.quota_remaining_pct.map(|p| p.min(100));
    usage.quota_reset_at = truncate_utf8_bytes(&usage.quota_reset_at, 64).to_owned();
    usage
}

fn bound_tool_call_event(
    turn_id: &str,
    tool_call_id: &str,
    kind: &str,
    title: &str,
    status: &str,
    detail: &str,
) -> AcpAttachEvent {
    let turn_id = truncate_utf8_bytes(turn_id, 128).to_owned();
    let tool_call_id = truncate_utf8_bytes(tool_call_id, 128).to_owned();
    let kind = truncate_utf8_bytes(kind, 32).to_owned();
    let status = truncate_utf8_bytes(status, 64).to_owned();
    let mut max_detail = detail.len().min(512);
    let mut max_title = title.len().min(512);
    loop {
        let candidate = AcpAttachEvent::ToolCall {
            seq: u64::MAX,
            turn_id: turn_id.clone(),
            tool_call_id: tool_call_id.clone(),
            title: truncate_utf8_bytes(title, max_title).to_owned(),
            status: status.clone(),
            kind: kind.clone(),
            detail: truncate_utf8_bytes(detail, max_detail).to_owned(),
        };
        if encode_acp_attach_frame(&candidate).is_ok() || (max_detail == 0 && max_title == 0) {
            let mut out = candidate;
            out.set_seq(0);
            return out;
        }
        if max_detail > 0 {
            max_detail /= 2;
        } else {
            max_title /= 2;
        }
    }
}

fn bound_available_commands_event(seq: u64, commands: Vec<SlashCommand>) -> AcpAttachEvent {
    let mut list: Vec<SlashCommand> = commands
        .into_iter()
        .filter(|c| !c.name.trim().is_empty())
        .take(ACP_MAX_AVAILABLE_COMMANDS)
        .map(|c| SlashCommand {
            name: truncate_utf8_bytes(c.name.trim(), 64).to_owned(),
            description: truncate_utf8_bytes(&c.description, 256).to_owned(),
            input_hint: truncate_utf8_bytes(&c.input_hint, 128).to_owned(),
        })
        .collect();
    loop {
        let probe = AcpAttachEvent::AvailableCommands {
            seq: u64::MAX,
            commands: list.clone(),
        };
        if encode_acp_attach_frame(&probe).is_ok() || list.is_empty() {
            return AcpAttachEvent::AvailableCommands {
                seq,
                commands: list,
            };
        }
        list.pop();
    }
}

fn bound_model_info_event(
    seq: u64,
    current_model: String,
    available_models: Vec<ModelOption>,
) -> AcpAttachEvent {
    let cur = if current_model.is_empty() {
        String::new()
    } else {
        validate_raw_model_id(&current_model).unwrap_or_default()
    };
    let mut list: Vec<ModelOption> = available_models
        .into_iter()
        .filter_map(|m| {
            let valid_id = validate_raw_model_id(&m.id)?;
            Some(ModelOption {
                id: valid_id,
                name: truncate_utf8_bytes(&m.name, 128).to_owned(),
                description: truncate_utf8_bytes(&m.description, 256).to_owned(),
            })
        })
        .take(ACP_MAX_AVAILABLE_MODELS)
        .collect();
    loop {
        let probe = AcpAttachEvent::ModelInfo {
            seq: u64::MAX,
            current_model: cur.clone(),
            available_models: list.clone(),
        };
        if encode_acp_attach_frame(&probe).is_ok() || list.is_empty() {
            return AcpAttachEvent::ModelInfo {
                seq,
                current_model: cur,
                available_models: list,
            };
        }
        list.pop();
    }
}

/// Candidate-scoped event sink preventing unpromoted handshake or late
/// failed-load capability updates from leaking into the live `AcpTranscript` (`DIR-259`).
pub(crate) struct StagedCandidateSink {
    state: Mutex<CandidateSinkState>,
}

struct StagedBuffer {
    events: Vec<(Option<String>, StructuredEvent)>,
    /// Authoritative latest model state stored independently of the 128-event
    /// generic staging cap so handshake `ModelInvalidated` / `ModelChanged`
    /// Bounded per-session authoritative model slots (`<= 16` distinct sessions)
    /// reserved independently of `ACP_MAX_STAGED_EVENTS` so neither capability
    /// floods nor late cross-session notifications can discard a fresh session's
    /// model metadata or invalidation (`DIR-264` Gate-2 P1).
    latest_models: Vec<(Option<String>, StructuredEvent)>,
    /// Tracks whether bounded per-session staging overflowed so `retain_session_staged`
    /// can emit a deterministic fail-closed `ModelInvalidated` if the selected
    /// session's staged model was evicted (`DIR-264` Gate-2 P2).
    evicted_model_sessions: bool,
}

const ACP_MAX_STAGED_MODEL_SESSIONS: usize = 16;

fn merge_staged_model_event(prev_ev: StructuredEvent, next_ev: StructuredEvent) -> StructuredEvent {
    match next_ev {
        StructuredEvent::ModelInvalidated {
            mut available_models,
        } => {
            if available_models.is_empty() {
                available_models = match prev_ev {
                    StructuredEvent::ModelChanged {
                        available_models, ..
                    }
                    | StructuredEvent::ModelInvalidated { available_models } => available_models,
                    _ => Vec::new(),
                };
            }
            StructuredEvent::ModelInvalidated { available_models }
        }
        StructuredEvent::ModelChanged {
            mut current_model,
            mut available_models,
        } => {
            let prev_invalidated = matches!(prev_ev, StructuredEvent::ModelInvalidated { .. });
            let (prev_cur, prev_avail) = match prev_ev {
                StructuredEvent::ModelChanged {
                    current_model,
                    available_models,
                } => (current_model, available_models),
                StructuredEvent::ModelInvalidated { available_models } => {
                    (String::new(), available_models)
                }
                _ => (String::new(), Vec::new()),
            };
            if available_models.is_empty() {
                available_models = prev_avail;
            }
            if current_model.is_empty() {
                if prev_invalidated {
                    StructuredEvent::ModelInvalidated { available_models }
                } else {
                    current_model = prev_cur;
                    StructuredEvent::ModelChanged {
                        current_model,
                        available_models,
                    }
                }
            } else {
                StructuredEvent::ModelChanged {
                    current_model,
                    available_models,
                }
            }
        }
        other => other,
    }
}

impl StagedBuffer {
    fn new() -> Self {
        Self {
            events: Vec::new(),
            latest_models: Vec::new(),
            evicted_model_sessions: false,
        }
    }

    fn record_model(&mut self, sid: Option<String>, ev: StructuredEvent) {
        if let Some(pos) = self.latest_models.iter().position(|(s, _)| *s == sid) {
            let (_, prev_ev) = self.latest_models.remove(pos);
            let merged = merge_staged_model_event(prev_ev, ev);
            self.latest_models.push((sid, merged));
        } else {
            if self.latest_models.len() >= ACP_MAX_STAGED_MODEL_SESSIONS {
                self.latest_models.remove(0);
                self.evicted_model_sessions = true;
            }
            self.latest_models.push((sid, ev));
        }
    }
}

enum CandidateSinkState {
    Staging(StagedBuffer),
    Published {
        transcript: Arc<AcpTranscript>,
        generation: u64,
    },
}

impl StagedCandidateSink {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(CandidateSinkState::Staging(StagedBuffer::new())),
        })
    }

    /// Publishes all staged events into `transcript` atomically after confirmed
    /// generation promotion, recording `generation` and replacing stale
    /// prior-generation capabilities first.
    pub(crate) fn publish(
        &self,
        transcript: Arc<AcpTranscript>,
        generation: u64,
        agent_supports_images: bool,
    ) {
        let mut guard = lock(&self.state);
        if let CandidateSinkState::Staging(staged) = std::mem::replace(
            &mut *guard,
            CandidateSinkState::Published {
                transcript: Arc::clone(&transcript),
                generation,
            },
        ) {
            transcript.reset_capabilities_for_promoted_generation(generation, agent_supports_images);
            for (_, ev) in staged.events {
                transcript.ingest_structured_event_for_gen(Some(generation), ev);
            }
            for (_, model_ev) in staged.latest_models {
                transcript.ingest_structured_event_for_gen(Some(generation), model_ev);
            }
        }
    }
}

impl StructuredEventSink for StagedCandidateSink {
    fn emit(&self, event: StructuredEvent) {
        self.emit_for_session(None, event);
    }

    fn emit_for_gen(&self, _generation: u64, event: StructuredEvent) {
        self.emit_for_session(None, event);
    }

    fn emit_for_session(&self, session_id: Option<&str>, event: StructuredEvent) {
        let mut guard = lock(&self.state);
        match &mut *guard {
            CandidateSinkState::Staging(buf) => {
                if matches!(
                    event,
                    StructuredEvent::ModelChanged { .. }
                        | StructuredEvent::ModelInvalidated { .. }
                ) {
                    buf.record_model(session_id.map(str::to_owned), event);
                } else if buf.events.len() < ACP_MAX_STAGED_EVENTS {
                    buf.events.push((session_id.map(str::to_owned), event));
                }
            }
            CandidateSinkState::Published {
                transcript,
                generation,
            } => transcript.ingest_structured_event_for_gen(Some(*generation), event),
        }
    }

    fn retain_session_staged(&self, session_id: &str) {
        let mut guard = lock(&self.state);
        if let CandidateSinkState::Staging(buf) = &mut *guard {
            // Session-scoped capability/model/turn updates MUST carry an explicit
            // matching `session_id`; only genuinely session-independent notices
            // (`SystemNotice` / `PermissionDeclined`) may be untagged (`DIR-259`).
            buf.events.retain(|(sid, ev)| match sid.as_deref() {
                Some(s) => s == session_id,
                None => matches!(
                    ev,
                    StructuredEvent::SystemNotice { .. } | StructuredEvent::PermissionDeclined { .. }
                ),
            });
            buf.latest_models
                .retain(|(sid, _)| sid.as_deref() == Some(session_id));
            if buf.evicted_model_sessions && buf.latest_models.is_empty() {
                // Deterministic fail-closed recovery on foreign-session overflow:
                // invalidate staged model until authoritative handshake result supplies one.
                buf.latest_models.push((
                    Some(session_id.to_owned()),
                    StructuredEvent::ModelInvalidated {
                        available_models: Vec::new(),
                    },
                ));
            }
        }
    }

    fn clear_staged(&self) {
        let mut guard = lock(&self.state);
        if let CandidateSinkState::Staging(buf) = &mut *guard {
            buf.events.clear();
            buf.latest_models.clear();
            buf.evicted_model_sessions = false;
        }
    }
}

impl StructuredEventSink for AcpTranscript {
    fn emit(&self, event: StructuredEvent) {
        self.ingest_structured_event(event);
    }

    fn emit_for_gen(&self, generation: u64, event: StructuredEvent) {
        self.ingest_structured_event_for_gen(Some(generation), event);
    }
}

/// Custody handle for any spawned ACP child (including unpublished handshake /
/// crash-restart candidates) so `Host::close()` and `op_freeze_at()` can always
/// terminate the group (`HS-ACP-002`, `HS-ACP-010`).
///
/// `terminated` is set ONLY by [`AcpCandidateCustody::mark_terminated`] AFTER
/// direct-child reaping (`Ok(_)`) and confirmed group extinction (`ESRCH`);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CustodyPhase {
    /// Process group is live; `SIGSTOP`/`SIGCONT` may be issued under lock.
    Live,
    /// Actor entered teardown/reaping; `SIGSTOP`/`SIGCONT` refused so freeze
    /// must await confirmed extinction before acknowledging (`HS-ACP-010`).
    Terminating,
    /// Direct child reaped (`Ok(_)`) AND `ESRCH` observed; PGID permanently
    /// retired (`pgid = 0`), preventing ANY future signal or group probe
    /// against a potentially recycled PGID (`HS-ACP-002`, `HS-ACP-010`).
    Extinct,
}

struct CustodyState {
    phase: CustodyPhase,
    pgid: i32,
    child_reaped: bool,
}

/// Custody handle for any spawned ACP child (including unpublished handshake /
/// crash-restart candidates) serializing EVERY `killpg` signal, child-reap
/// state, and extinction probe through ONE synchronous leaf mutex (`HS-ACP-002`, `HS-ACP-010`).
pub(crate) struct AcpCandidateCustody {
    state: Mutex<CustodyState>,
    abort_tx: watch::Sender<bool>,
}

impl AcpCandidateCustody {
    fn new(pgid: i32) -> (Arc<Self>, watch::Receiver<bool>) {
        let (abort_tx, abort_rx) = watch::channel(false);
        (
            Arc::new(Self {
                state: Mutex::new(CustodyState {
                    phase: CustodyPhase::Live,
                    pgid,
                    child_reaped: false,
                }),
                abort_tx,
            }),
            abort_rx,
        )
    }

    fn enter_terminating(&self) {
        let mut st = lock(&self.state);
        if st.phase == CustodyPhase::Live {
            st.phase = CustodyPhase::Terminating;
        }
    }

    /// Records that the direct child process has been reaped (`waitpid` succeeded).
    #[cfg(test)]
    fn mark_child_reaped(&self) {
        let mut st = lock(&self.state);
        st.child_reaped = true;
        if st.pgid <= 1 {
            st.phase = CustodyPhase::Extinct;
            st.pgid = 0;
        }
    }

    fn is_child_reaped(&self) -> bool {
        lock(&self.state).child_reaped
    }

    /// Issues `sig` (`SIGSTOP`/`SIGCONT`) strictly while `phase == Live` under
    /// the custody lock. Returns `Ok(true)` if delivered, `Ok(false)` if the
    /// group is already `Terminating`/`Extinct` (or `ESRCH`, retiring to
    /// `Extinct` immediately if `child_reaped`, else `Terminating`), or `Err`
    /// on OS permission/signaling failure (`HS-ACP-010`).
    fn signal_group_if_live(&self, sig: Signal, err_code: &'static str) -> Result<bool, TransportError> {
        let mut st = lock(&self.state);
        if st.phase != CustodyPhase::Live {
            return Ok(false);
        }
        if st.pgid <= 1 {
            return Ok(true);
        }
        match killpg(Pid::from_raw(st.pgid), sig) {
            Ok(()) => Ok(true),
            Err(Errno::ESRCH) => {
                if st.child_reaped {
                    st.phase = CustodyPhase::Extinct;
                    st.pgid = 0;
                } else {
                    st.phase = CustodyPhase::Terminating;
                }
                Ok(false)
            }
            Err(e) => Err(TransportError::coded(
                err_code,
                format!("{sig} pgid {} failed: {e}", st.pgid),
            )),
        }
    }

    /// Issues a teardown signal (`SIGCONT`/`SIGTERM`/`SIGKILL`) strictly while
    /// `phase != Extinct` under the custody lock. Immediately retires the PGID
    /// (`phase = Extinct`, `pgid = 0`) and returns `true` on the VERY FIRST
    /// qualifying `ESRCH` once `child_reaped` is recorded (`HS-ACP-002`, `HS-ACP-010`).
    fn signal_teardown(&self, sig: Signal) -> bool {
        let mut st = lock(&self.state);
        if st.phase == CustodyPhase::Extinct {
            return true;
        }
        if st.pgid <= 1 {
            if st.child_reaped {
                st.phase = CustodyPhase::Extinct;
                st.pgid = 0;
                return true;
            }
            return false;
        }
        match killpg(Pid::from_raw(st.pgid), sig) {
            Err(Errno::ESRCH) if st.child_reaped => {
                st.phase = CustodyPhase::Extinct;
                st.pgid = 0;
                true
            }
            _ => false,
        }
    }

    /// Probes group liveness under the custody lock and PERMANENTLY retires the
    /// PGID (`phase = Extinct`, `pgid = 0`) on the very first observation of
    /// `child_reaped && ESRCH`, eliminating duplicate probes and PGID reuse races.
    fn probe_and_retire_if_extinct(&self) -> bool {
        let mut st = lock(&self.state);
        if st.phase == CustodyPhase::Extinct {
            return true;
        }
        if st.pgid <= 1 {
            if st.child_reaped {
                st.phase = CustodyPhase::Extinct;
                st.pgid = 0;
                return true;
            }
            return false;
        }
        match killpg(Pid::from_raw(st.pgid), None) {
            Err(Errno::ESRCH) if st.child_reaped => {
                st.phase = CustodyPhase::Extinct;
                st.pgid = 0;
                true
            }
            _ => false,
        }
    }

    pub(crate) fn abort_and_kill_group(&self) {
        let _ = self.abort_tx.send_replace(true);
        self.enter_terminating();
        let _ = self.signal_teardown(Signal::SIGKILL);
    }

    #[cfg(test)]
    pub(crate) fn is_confirmed_terminated(&self) -> bool {
        lock(&self.state).phase == CustodyPhase::Extinct
    }

    pub(crate) fn pgid(&self) -> i32 {
        lock(&self.state).pgid
    }
}

impl StructuredCandidateCustody for AcpCandidateCustody {
    fn abort_and_kill_group(&self) {
        Self::abort_and_kill_group(self);
    }

    fn pgid(&self) -> i32 {
        Self::pgid(self)
    }
}

/// Configuration for spawning one ACP stdio child.
pub(crate) struct AcpSpawnSpec {
    pub acp_gen: u64,
    pub argv: Vec<String>,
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

/// Entrypoint used by `structured::spawn_structured_backend` so `Host` never
/// touches concrete `AcpSession` or `AcpCandidateCustody` types directly.
pub(crate) async fn start_acp_driver(
    spec: StructuredSpawnSpec,
) -> Result<Arc<dyn StructuredBackend>, TransportError> {
    let argv = parse_acp_argv(&spec.raw_cmd)?;
    let session = AcpSession::start(AcpSpawnSpec {
        acp_gen: spec.generation,
        argv,
        workdir: spec.workdir,
        execution: spec.execution,
        home_dir: spec.home_dir,
        self_token: spec.self_token,
        resume_session_id: spec.resume_session_id,
        fresh_session: spec.fresh_session,
        sink: spec.sink,
        on_log: spec.on_log,
        on_permission_declined: spec.on_permission_declined,
        register_candidate: spec.register_candidate,
        host_shutdown: spec.host_shutdown,
        handshake_timeout: spec.handshake_timeout,
        cancel_grace: spec.cancel_grace,
    })
    .await?;
    Ok(session as Arc<dyn StructuredBackend>)
}

/// Exhaustive outcome of an ACP turn (alias of runtime-agnostic [`TurnOutcome`]).
pub(crate) type PromptOutcome = TurnOutcome;

enum AcpCmd {
    Prompt {
        rpc_id: u64,
        turn_id: String,
        prompt: String,
        images: Vec<SubmitTurnImage>,
        reply_tx: oneshot::Sender<PromptOutcome>,
    },
    SetModel {
        model_id: String,
        reply_tx: oneshot::Sender<Result<String, TransportError>>,
    },
    Shutdown,
    ForceKill,
}

const MAX_REPLAY_JSON_DEPTH: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ContainerState {
    ObjKeyOrEnd,
    ObjKey,
    ObjColon,
    ObjVal,
    ObjCommaOrEnd,
    ArrValOrEnd,
    ArrVal,
    ArrCommaOrEnd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScalarState {
    None,
    Str { escape: bool, unicode_rem: u8 },
    Lit { expected: &'static [u8], pos: usize },
    NumSign,
    NumZero,
    NumInt,
    NumFracStart,
    NumFrac,
    NumExpSign,
    NumExpStart,
    NumExp,
}

/// Bounded O(1)-memory streaming RFC 8259 JSON validator used strictly while
/// discarding oversized `> 1 MiB` lines during `session/load` (`HS-ACP-013` Gate-2 P1-5).
///
/// Validates full structural JSON grammar up to `MAX_REPLAY_JSON_DEPTH` (`64`),
/// rejects ANY `"id"` object key (or backslash-escaped object key) at **every
/// depth**, rejects duplicate top-level `"method"` keys, and requires an
/// unambiguous top-level `"method":"session/update"` with zero trailing garbage.
struct JsonTopLevelScanner {
    started_root: bool,
    closed_root: bool,
    stack: Vec<ContainerState>,
    scalar: ScalarState,
    capturing_key: bool,
    key_buf: [u8; 16],
    key_len: usize,
    key_overflow: bool,
    current_key_is_top_method: bool,
    capturing_method_val: bool,
    val_buf: [u8; 24],
    val_len: usize,
    val_overflow: bool,
    seen_top_method_key: bool,
    seen_method_session_update: bool,
    seen_any_id_key: bool,
    utf8_expected: u8,
    utf8_first: u8,
    utf8_need_range: bool,
    syntax_ok: bool,
}

impl JsonTopLevelScanner {
    fn new() -> Self {
        Self {
            started_root: false,
            closed_root: false,
            stack: Vec::with_capacity(16),
            scalar: ScalarState::None,
            capturing_key: false,
            key_buf: [0; 16],
            key_len: 0,
            key_overflow: false,
            current_key_is_top_method: false,
            capturing_method_val: false,
            val_buf: [0; 24],
            val_len: 0,
            val_overflow: false,
            seen_top_method_key: false,
            seen_method_session_update: false,
            seen_any_id_key: false,
            utf8_expected: 0,
            utf8_first: 0,
            utf8_need_range: false,
            syntax_ok: true,
        }
    }

    fn finish_value(&mut self) {
        self.current_key_is_top_method = false;
        match self.stack.last_mut() {
            Some(st @ ContainerState::ObjVal) => *st = ContainerState::ObjCommaOrEnd,
            Some(st @ (ContainerState::ArrValOrEnd | ContainerState::ArrVal)) => {
                *st = ContainerState::ArrCommaOrEnd;
            }
            None => self.closed_root = true,
            _ => self.syntax_ok = false,
        }
    }

    fn feed_byte(&mut self, b: u8) {
        if !self.syntax_ok {
            return;
        }
        // 1. Continue in-progress string / literal / number scalar
        match self.scalar {
            ScalarState::Str { escape, unicode_rem } => {
                // RFC 8259 §8.1 / RFC 3629 incremental UTF-8 validation (`Gate-2 R2 P1-3`):
                // enforce exact continuation byte ranges across prefix & chunk boundaries.
                if self.utf8_expected > 0 {
                    let valid_cont = if self.utf8_need_range {
                        self.utf8_need_range = false;
                        match self.utf8_first {
                            0xE0 => (0xA0..=0xBF).contains(&b),
                            0xED => (0x80..=0x9F).contains(&b),
                            0xF0 => (0x90..=0xBF).contains(&b),
                            0xF4 => (0x80..=0x8F).contains(&b),
                            _ => (0x80..=0xBF).contains(&b),
                        }
                    } else {
                        (0x80..=0xBF).contains(&b)
                    };
                    if !valid_cont {
                        self.syntax_ok = false;
                        return;
                    }
                    self.utf8_expected -= 1;
                    if self.capturing_key {
                        self.key_overflow = true;
                    } else if self.capturing_method_val {
                        self.val_overflow = true;
                    }
                    return;
                }
                if unicode_rem > 0 {
                    if !b.is_ascii_hexdigit() {
                        self.syntax_ok = false;
                        return;
                    }
                    self.scalar = ScalarState::Str {
                        escape: false,
                        unicode_rem: unicode_rem - 1,
                    };
                    return;
                }
                if escape {
                    if b == b'u' {
                        self.scalar = ScalarState::Str {
                            escape: false,
                            unicode_rem: 4,
                        };
                    } else if matches!(b, b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') {
                        self.scalar = ScalarState::Str {
                            escape: false,
                            unicode_rem: 0,
                        };
                    } else {
                        self.syntax_ok = false;
                    }
                    return;
                }
                if b >= 0x80 {
                    match b {
                        0xC2..=0xDF => {
                            self.utf8_expected = 1;
                            self.utf8_first = b;
                            self.utf8_need_range = true;
                        }
                        0xE0..=0xEF => {
                            self.utf8_expected = 2;
                            self.utf8_first = b;
                            self.utf8_need_range = true;
                        }
                        0xF0..=0xF4 => {
                            self.utf8_expected = 3;
                            self.utf8_first = b;
                            self.utf8_need_range = true;
                        }
                        _ => {
                            self.syntax_ok = false;
                            return;
                        }
                    }
                    if self.capturing_key {
                        self.key_overflow = true;
                    } else if self.capturing_method_val {
                        self.val_overflow = true;
                    }
                    return;
                }
                if b == b'\\' {
                    if self.capturing_key || self.capturing_method_val {
                        // Reject backslash-escaped object keys at EVERY depth and
                        // escaped top-level `"method"` values fail-closed (`P1-5`).
                        self.syntax_ok = false;
                        return;
                    }
                    self.scalar = ScalarState::Str {
                        escape: true,
                        unicode_rem: 0,
                    };
                    return;
                }
                if b == b'"' {
                    self.scalar = ScalarState::None;
                    if self.capturing_key {
                        self.capturing_key = false;
                        let key = &self.key_buf[..self.key_len];
                        if !self.key_overflow && key == b"id" {
                            self.seen_any_id_key = true;
                            self.syntax_ok = false;
                            return;
                        }
                        if self.stack.len() == 1 && !self.key_overflow && key == b"method" {
                            if self.seen_top_method_key {
                                self.syntax_ok = false;
                                return;
                            }
                            self.seen_top_method_key = true;
                            self.current_key_is_top_method = true;
                        } else {
                            self.current_key_is_top_method = false;
                        }
                        if let Some(top) = self.stack.last_mut() {
                            *top = ContainerState::ObjColon;
                        } else {
                            self.syntax_ok = false;
                        }
                    } else {
                        if self.capturing_method_val {
                            self.capturing_method_val = false;
                            if !self.val_overflow && &self.val_buf[..self.val_len] == b"session/update" {
                                self.seen_method_session_update = true;
                            } else {
                                self.syntax_ok = false;
                                return;
                            }
                        }
                        self.finish_value();
                    }
                    return;
                }
                if b < 0x20 {
                    self.syntax_ok = false;
                    return;
                }
                if self.capturing_key {
                    if self.key_len < self.key_buf.len() {
                        self.key_buf[self.key_len] = b;
                        self.key_len += 1;
                    } else {
                        self.key_overflow = true;
                    }
                } else if self.capturing_method_val {
                    if self.val_len < self.val_buf.len() {
                        self.val_buf[self.val_len] = b;
                        self.val_len += 1;
                    } else {
                        self.val_overflow = true;
                    }
                }
                return;
            }
            ScalarState::Lit { expected, pos } => {
                if expected.get(pos) == Some(&b) {
                    if pos + 1 == expected.len() {
                        self.scalar = ScalarState::None;
                        self.finish_value();
                    } else {
                        self.scalar = ScalarState::Lit {
                            expected,
                            pos: pos + 1,
                        };
                    }
                } else {
                    self.syntax_ok = false;
                }
                return;
            }
            ScalarState::NumSign => {
                if b == b'0' {
                    self.scalar = ScalarState::NumZero;
                } else if (b'1'..=b'9').contains(&b) {
                    self.scalar = ScalarState::NumInt;
                } else {
                    self.syntax_ok = false;
                }
                return;
            }
            ScalarState::NumZero => {
                if b == b'.' {
                    self.scalar = ScalarState::NumFracStart;
                    return;
                } else if b == b'e' || b == b'E' {
                    self.scalar = ScalarState::NumExpSign;
                    return;
                } else if b.is_ascii_digit() {
                    self.syntax_ok = false;
                    return;
                }
                self.scalar = ScalarState::None;
                self.finish_value();
                // Fall through to process delimiter `b`!
            }
            ScalarState::NumInt => {
                if b.is_ascii_digit() {
                    return;
                } else if b == b'.' {
                    self.scalar = ScalarState::NumFracStart;
                    return;
                } else if b == b'e' || b == b'E' {
                    self.scalar = ScalarState::NumExpSign;
                    return;
                }
                self.scalar = ScalarState::None;
                self.finish_value();
            }
            ScalarState::NumFracStart => {
                if b.is_ascii_digit() {
                    self.scalar = ScalarState::NumFrac;
                } else {
                    self.syntax_ok = false;
                }
                return;
            }
            ScalarState::NumFrac => {
                if b.is_ascii_digit() {
                    return;
                } else if b == b'e' || b == b'E' {
                    self.scalar = ScalarState::NumExpSign;
                    return;
                }
                self.scalar = ScalarState::None;
                self.finish_value();
            }
            ScalarState::NumExpSign => {
                if b == b'+' || b == b'-' {
                    self.scalar = ScalarState::NumExpStart;
                } else if b.is_ascii_digit() {
                    self.scalar = ScalarState::NumExp;
                } else {
                    self.syntax_ok = false;
                }
                return;
            }
            ScalarState::NumExpStart => {
                if b.is_ascii_digit() {
                    self.scalar = ScalarState::NumExp;
                } else {
                    self.syntax_ok = false;
                }
                return;
            }
            ScalarState::NumExp => {
                if b.is_ascii_digit() {
                    return;
                }
                self.scalar = ScalarState::None;
                self.finish_value();
            }
            ScalarState::None => {}
        }

        if !self.syntax_ok {
            return;
        }
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            return;
        }
        if self.closed_root {
            self.syntax_ok = false;
            return;
        }
        if !self.started_root {
            if b == b'{' {
                self.started_root = true;
                self.stack.push(ContainerState::ObjKeyOrEnd);
            } else {
                self.syntax_ok = false;
            }
            return;
        }

        let Some(&top) = self.stack.last() else {
            self.syntax_ok = false;
            return;
        };
        match top {
            ContainerState::ObjKeyOrEnd => match b {
                b'}' => {
                    self.stack.pop();
                    self.finish_value();
                }
                b'"' => {
                    self.capturing_key = true;
                    self.key_len = 0;
                    self.key_overflow = false;
                    self.scalar = ScalarState::Str {
                        escape: false,
                        unicode_rem: 0,
                    };
                }
                _ => self.syntax_ok = false,
            },
            ContainerState::ObjKey => match b {
                b'"' => {
                    self.capturing_key = true;
                    self.key_len = 0;
                    self.key_overflow = false;
                    self.scalar = ScalarState::Str {
                        escape: false,
                        unicode_rem: 0,
                    };
                }
                _ => self.syntax_ok = false,
            },
            ContainerState::ObjColon => {
                if b == b':' {
                    if let Some(st) = self.stack.last_mut() {
                        *st = ContainerState::ObjVal;
                    }
                } else {
                    self.syntax_ok = false;
                }
            }
            ContainerState::ObjCommaOrEnd => match b {
                b',' => {
                    if let Some(st) = self.stack.last_mut() {
                        *st = ContainerState::ObjKey;
                    }
                }
                b'}' => {
                    self.stack.pop();
                    self.finish_value();
                }
                _ => self.syntax_ok = false,
            },
            ContainerState::ArrCommaOrEnd => match b {
                b',' => {
                    if let Some(st) = self.stack.last_mut() {
                        *st = ContainerState::ArrVal;
                    }
                }
                b']' => {
                    self.stack.pop();
                    self.finish_value();
                }
                _ => self.syntax_ok = false,
            },
            ContainerState::ArrValOrEnd if b == b']' => {
                self.stack.pop();
                self.finish_value();
            }
            ContainerState::ObjVal | ContainerState::ArrValOrEnd | ContainerState::ArrVal => {
                if self.current_key_is_top_method && b != b'"' {
                    self.syntax_ok = false;
                    return;
                }
                match b {
                    b'{' => {
                        if self.stack.len() >= MAX_REPLAY_JSON_DEPTH {
                            self.syntax_ok = false;
                            return;
                        }
                        self.stack.push(ContainerState::ObjKeyOrEnd);
                    }
                    b'[' => {
                        if self.stack.len() >= MAX_REPLAY_JSON_DEPTH {
                            self.syntax_ok = false;
                            return;
                        }
                        self.stack.push(ContainerState::ArrValOrEnd);
                    }
                    b'"' => {
                        if self.current_key_is_top_method {
                            self.capturing_method_val = true;
                            self.val_len = 0;
                            self.val_overflow = false;
                        }
                        self.scalar = ScalarState::Str {
                            escape: false,
                            unicode_rem: 0,
                        };
                    }
                    b't' => {
                        self.scalar = ScalarState::Lit {
                            expected: b"true",
                            pos: 1,
                        };
                    }
                    b'f' => {
                        self.scalar = ScalarState::Lit {
                            expected: b"false",
                            pos: 1,
                        };
                    }
                    b'n' => {
                        self.scalar = ScalarState::Lit {
                            expected: b"null",
                            pos: 1,
                        };
                    }
                    b'-' => self.scalar = ScalarState::NumSign,
                    b'0' => self.scalar = ScalarState::NumZero,
                    b'1'..=b'9' => self.scalar = ScalarState::NumInt,
                    _ => self.syntax_ok = false,
                }
            }
        }
    }

    fn feed_slice(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.feed_byte(b);
            if !self.syntax_ok {
                return;
            }
        }
    }

    fn is_valid_oversized_session_update(&self) -> bool {
        self.syntax_ok
            && self.started_root
            && self.closed_root
            && self.stack.is_empty()
            && self.scalar == ScalarState::None
            && self.utf8_expected == 0
            && !self.seen_any_id_key
            && self.seen_method_session_update
    }
}

struct OversizedDiscardState {
    scanner: JsonTopLevelScanner,
    total_bytes: usize,
}

#[derive(Debug)]
enum StdoutLine {
    Complete(Vec<u8>),
    DiscardedOversizedUpdate,
}

/// Cancellation-safe incremental NDJSON stdout reader enforcing
/// `ACP_MAX_LINE_BYTES` (excluding trailing `\n` or `\r\n`) strictly BEFORE
/// allocating beyond the cap (`HS-ACP-003`), with a `session/load`-only
/// O(1)-RAM streaming discard mode for replayed oversized `session/update`
/// notifications bounded at `ACP_MAX_REPLAY_UPDATE_DISCARD_BYTES` (`HS-ACP-013`).
struct StdoutLineReader<R = ChildStdout> {
    stdout: R,
    pending: Vec<u8>,
    pos: usize,
    line: Vec<u8>,
    pending_cr: bool,
    discarding: Option<OversizedDiscardState>,
    eof: bool,
}

impl<R: tokio::io::AsyncRead + Unpin> StdoutLineReader<R> {
    fn new(stdout: R) -> Self {
        Self {
            stdout,
            pending: Vec::new(),
            pos: 0,
            line: Vec::new(),
            pending_cr: false,
            discarding: None,
            eof: false,
        }
    }

    fn enter_discard_mode(
        &mut self,
        allow_oversized_update: bool,
        extra_byte: u8,
    ) -> Result<(), &'static str> {
        if !allow_oversized_update {
            self.line.clear();
            return Err("acp_line_too_large");
        }
        let mut scanner = JsonTopLevelScanner::new();
        scanner.feed_slice(&self.line);
        let mut total_bytes = self.line.len();
        self.line.clear();
        total_bytes = total_bytes.saturating_add(1);
        scanner.feed_byte(extra_byte);
        if total_bytes > ACP_MAX_REPLAY_UPDATE_DISCARD_BYTES
            || !scanner.syntax_ok
            || scanner.seen_any_id_key
        {
            return Err("acp_line_too_large");
        }
        self.discarding = Some(OversizedDiscardState {
            scanner,
            total_bytes,
        });
        Ok(())
    }

    /// Reads the next complete line with steady-state strict `1 MiB` enforcement.
    async fn next_line(&mut self) -> Result<Option<Vec<u8>>, &'static str> {
        match self.next_line_with_replay_discard(false).await? {
            Some(StdoutLine::Complete(line)) => Ok(Some(line)),
            Some(StdoutLine::DiscardedOversizedUpdate) => Err("acp_line_too_large"),
            None => Ok(None),
        }
    }

    /// Reads the next complete line without losing framing state if cancelled
    /// inside `tokio::select!`. When `allow_oversized_update == true` (strictly
    /// during `session/load`), oversized `session/update` notifications without
    /// any top-level `"id"` are stream-discarded in O(1) memory up to `16 MiB`.
    async fn next_line_with_replay_discard(
        &mut self,
        allow_oversized_update: bool,
    ) -> Result<Option<StdoutLine>, &'static str> {
        if self.discarding.is_some() && !allow_oversized_update {
            self.discarding = None;
            return Err("acp_line_too_large");
        }
        loop {
            while self.pos < self.pending.len() {
                let b = self.pending[self.pos];
                self.pos += 1;
                if let Some(disc) = self.discarding.as_mut() {
                    if b == b'\n' {
                        self.pending_cr = false;
                        let finished = self.discarding.take();
                        if finished
                            .is_some_and(|d| d.scanner.is_valid_oversized_session_update())
                        {
                            return Ok(Some(StdoutLine::DiscardedOversizedUpdate));
                        }
                        return Err("acp_line_too_large");
                    }
                    if self.pending_cr {
                        self.pending_cr = false;
                        disc.total_bytes = disc.total_bytes.saturating_add(1);
                        disc.scanner.feed_byte(b'\r');
                        if disc.total_bytes > ACP_MAX_REPLAY_UPDATE_DISCARD_BYTES
                            || !disc.scanner.syntax_ok
                            || disc.scanner.seen_any_id_key
                        {
                            self.discarding = None;
                            return Err("acp_line_too_large");
                        }
                    }
                    if b == b'\r' {
                        self.pending_cr = true;
                        continue;
                    }
                    disc.total_bytes = disc.total_bytes.saturating_add(1);
                    disc.scanner.feed_byte(b);
                    if disc.total_bytes > ACP_MAX_REPLAY_UPDATE_DISCARD_BYTES
                        || !disc.scanner.syntax_ok
                        || disc.scanner.seen_any_id_key
                    {
                        self.discarding = None;
                        return Err("acp_line_too_large");
                    }
                    continue;
                }
                if b == b'\n' {
                    self.pending_cr = false;
                    return Ok(Some(StdoutLine::Complete(std::mem::take(&mut self.line))));
                }
                if self.pending_cr {
                    self.pending_cr = false;
                    if self.line.len() >= ACP_MAX_LINE_BYTES {
                        self.enter_discard_mode(allow_oversized_update, b'\r')?;
                    } else {
                        self.line.push(b'\r');
                    }
                }
                if b == b'\r' {
                    self.pending_cr = true;
                    continue;
                }
                if let Some(disc) = self.discarding.as_mut() {
                    disc.total_bytes = disc.total_bytes.saturating_add(1);
                    disc.scanner.feed_byte(b);
                    if disc.total_bytes > ACP_MAX_REPLAY_UPDATE_DISCARD_BYTES
                        || !disc.scanner.syntax_ok
                        || disc.scanner.seen_any_id_key
                    {
                        self.discarding = None;
                        return Err("acp_line_too_large");
                    }
                    continue;
                }
                if self.line.len() >= ACP_MAX_LINE_BYTES {
                    self.enter_discard_mode(allow_oversized_update, b)?;
                    continue;
                }
                self.line.push(b);
            }
            if self.eof {
                if let Some(mut disc) = self.discarding.take() {
                    if self.pending_cr {
                        self.pending_cr = false;
                        disc.total_bytes = disc.total_bytes.saturating_add(1);
                        disc.scanner.feed_byte(b'\r');
                    }
                    if disc.total_bytes <= ACP_MAX_REPLAY_UPDATE_DISCARD_BYTES
                        && disc.scanner.is_valid_oversized_session_update()
                    {
                        return Ok(Some(StdoutLine::DiscardedOversizedUpdate));
                    }
                    return Err("acp_line_too_large");
                }
                if self.pending_cr {
                    self.pending_cr = false;
                    if self.line.len() >= ACP_MAX_LINE_BYTES {
                        self.enter_discard_mode(allow_oversized_update, b'\r')?;
                        if let Some(disc) = self.discarding.take()
                            && disc.scanner.is_valid_oversized_session_update()
                        {
                            return Ok(Some(StdoutLine::DiscardedOversizedUpdate));
                        }
                        return Err("acp_line_too_large");
                    }
                    self.line.push(b'\r');
                }
                if self.line.is_empty() {
                    return Ok(None);
                }
                return Ok(Some(StdoutLine::Complete(std::mem::take(&mut self.line))));
            }
            self.pending.clear();
            self.pos = 0;
            let mut chunk = [0u8; 8192];
            match self.stdout.read(&mut chunk).await {
                Ok(0) => {
                    self.eof = true;
                }
                Ok(n) => {
                    self.pending.extend_from_slice(&chunk[..n]);
                }
                Err(_) => return Err("acp_unavailable"),
            }
        }
    }
}

fn spawn_stdin_writer(
    mut stdin: ChildStdin,
) -> (
    mpsc::Sender<String>,
    watch::Receiver<Option<&'static str>>,
    JoinHandle<()>,
) {
    let (tx, mut rx) = mpsc::channel::<String>(ACP_STDIN_CHANNEL_CAP);
    let (fault_tx, fault_rx) = watch::channel(None);
    let handle = tokio::spawn(async move {
        while let Some(mut line) = rx.recv().await {
            if !line.ends_with('\n') {
                line.push('\n');
            }
            let write_res = tokio::time::timeout(ACP_STDIN_WRITE_TIMEOUT, async {
                stdin.write_all(line.as_bytes()).await?;
                stdin.flush().await
            })
            .await;
            match write_res {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                    let _ = fault_tx.send_replace(Some("acp_stdin_write_failed"));
                    break;
                }
                Err(_) => {
                    let _ = fault_tx.send_replace(Some("acp_stdin_write_timeout"));
                    break;
                }
            }
        }
        drop(stdin);
    });
    (tx, fault_rx, handle)
}

fn spawn_stderr_drainer(
    mut stderr: ChildStderr,
    execution: String,
    on_log: Arc<dyn Fn(&str) + Send + Sync>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let mut line = Vec::new();
        let mut truncated = false;
        loop {
            match stderr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    for &b in &buf[..n] {
                        if b == b'\n' {
                            if !line.is_empty() {
                                let text = sanitize_terminal_text(
                                    &String::from_utf8_lossy(&line),
                                    true,
                                );
                                let suffix = if truncated { " [truncated]" } else { "" };
                                on_log(&format!(
                                    "acp event=stderr execution={execution} line={text}{suffix}"
                                ));
                            }
                            line.clear();
                            truncated = false;
                        } else if line.len() < ACP_STDERR_LINE_MAX {
                            line.push(b);
                        } else {
                            truncated = true;
                        }
                    }
                }
            }
        }
        if !line.is_empty() {
            let text = sanitize_terminal_text(&String::from_utf8_lossy(&line), true);
            on_log(&format!(
                "acp event=stderr execution={execution} line={text}"
            ));
        }
    })
}

async fn join_or_abort_drainer(mut handle: JoinHandle<()>, timeout: Duration) {
    if tokio::time::timeout(timeout, &mut handle).await.is_err() {
        handle.abort();
        let _ = handle.await;
    }
}

/// Polls `child.wait()` strictly while holding `custody.state` so the exact
/// poll that reaps the direct child atomically records `st.child_reaped = true`
/// BEFORE releasing the custody mutex (`runner.rs:355-377` pattern, `HS-ACP-010`).
/// Eliminates any window where concurrent teardown observes `ESRCH` after
/// kernel reaping with stale `child_reaped == false`.
async fn wait_child_synchronized(
    child: &mut Child,
    custody: &AcpCandidateCustody,
) -> std::io::Result<std::process::ExitStatus> {
    use std::{future::Future, task::Poll};
    let wait = child.wait();
    tokio::pin!(wait);
    std::future::poll_fn(|cx| {
        let mut st = lock(&custody.state);
        match wait.as_mut().poll(cx) {
            Poll::Ready(res) => {
                if res.is_ok() {
                    st.child_reaped = true;
                    if st.pgid <= 1 {
                        st.phase = CustodyPhase::Extinct;
                        st.pgid = 0;
                    }
                }
                Poll::Ready(res)
            }
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

/// Terminates the entire owned process group (leader AND any descendants holding
/// pipes open), reaps the direct child via synchronized [`wait_child_synchronized`],
/// and confirms group extinction through `custody.probe_and_retire_if_extinct`
/// (permanently retiring the PGID on the very first `child_reaped && ESRCH`
/// observation, with ZERO subsequent signals or probes, `HS-ACP-002`, `HS-ACP-010`).
async fn kill_and_reap_process_group(
    child: &mut Child,
    custody: &AcpCandidateCustody,
    graceful: bool,
) -> bool {
    custody.enter_terminating();
    if custody.probe_and_retire_if_extinct() {
        return true;
    }
    if graceful
        && !custody.is_child_reaped()
        && tokio::time::timeout(
            Duration::from_secs(1),
            wait_child_synchronized(child, custody),
        )
        .await
        .is_ok_and(|r| r.is_ok())
        && custody.probe_and_retire_if_extinct()
    {
        return true;
    }
    if graceful {
        if custody.signal_teardown(Signal::SIGTERM) {
            return true;
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        if !custody.is_child_reaped() {
            let _ = tokio::time::timeout_at(deadline, wait_child_synchronized(child, custody))
                .await;
        }
        while custody.is_child_reaped() && tokio::time::Instant::now() < deadline {
            if custody.probe_and_retire_if_extinct() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    if !custody.is_child_reaped() || !custody.probe_and_retire_if_extinct() {
        if custody.signal_teardown(Signal::SIGKILL) {
            return true;
        }
        if !custody.is_child_reaped() {
            let _ = child.start_kill();
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                wait_child_synchronized(child, custody),
            )
            .await;
            if !custody.is_child_reaped() {
                if custody.signal_teardown(Signal::SIGKILL) {
                    return true;
                }
                let _ = child.start_kill();
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    wait_child_synchronized(child, custody),
                )
                .await;
            }
        }
        if custody.probe_and_retire_if_extinct() {
            return true;
        }
        if custody.signal_teardown(Signal::SIGKILL) {
            return true;
        }
        let kill_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < kill_deadline {
            if custody.probe_and_retire_if_extinct() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
    custody.probe_and_retire_if_extinct()
}

/// Non-blocking enqueue onto the bounded stdin writer channel (`HS-ACP-003`).
fn try_send_json(tx: &mpsc::Sender<String>, value: &Value) -> Result<(), &'static str> {
    let encoded = serde_json::to_string(value).map_err(|_| "acp_protocol_error")?;
    match tx.try_send(encoded) {
        Ok(()) => Ok(()),
        Err(mpsc::error::TrySendError::Full(_)) => Err("acp_stdin_saturated"),
        Err(mpsc::error::TrySendError::Closed(_)) => Err("acp_unavailable"),
    }
}

fn handle_client_bound_request(
    msg: &Value,
    stdin_tx: &mpsc::Sender<String>,
    sink: &dyn StructuredEventSink,
    on_permission_declined: &Arc<dyn Fn(String) + Send + Sync>,
) -> Result<(), &'static str> {
    let Some(id) = msg.get("id") else {
        return Ok(());
    };
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    if method == "session/request_permission" {
        let title = msg
            .pointer("/params/toolCall/title")
            .or_else(|| msg.pointer("/params/title"))
            .and_then(Value::as_str)
            .unwrap_or("permission request");
        // Reply FIRST via non-blocking try_send BEFORE firing async host callback (`HS-ACP-003`).
        let reply = json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "outcome": { "outcome": "cancelled" }
            }
        });
        try_send_json(stdin_tx, &reply)?;
        let clean_title = sanitize_terminal_text(title, true);
        sink.emit(StructuredEvent::PermissionDeclined {
            title: clean_title.clone(),
        });
        let cb = on_permission_declined.clone();
        tokio::spawn(async move {
            cb(clean_title);
        });
    } else {
        let reply = json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32601,
                "message": format!("client method unsupported: {method}")
            }
        });
        try_send_json(stdin_tx, &reply)?;
    }
    Ok(())
}

/// Strictly parses `agentCapabilities.promptCapabilities.image` (and optional
/// `prompt_capabilities.image`) accepting ONLY `Bool(true)` or strictly empty
/// `Object({})` as `true` (`HS-ACP-013`). Rejects non-empty objects, wrong types,
/// or contradictory camelCase vs snake_case values fail-closed to `false`.
fn parse_prompt_image_capability(
    init_result: &Value,
    execution: &str,
    on_log: &Arc<dyn Fn(&str) + Send + Sync>,
) -> bool {
    let Some(caps) = init_result.get("agentCapabilities") else {
        return false;
    };
    let Some(caps_obj) = caps.as_object() else {
        on_log(&format!(
            "acp event=malformed_image_capability execution={execution} reason=agentCapabilities_not_object"
        ));
        return false;
    };
    let mut parsed_camel: Option<bool> = None;
    if let Some(pc) = caps_obj.get("promptCapabilities") {
        let Some(pc_obj) = pc.as_object() else {
            on_log(&format!(
                "acp event=malformed_image_capability execution={execution} reason=promptCapabilities_not_object"
            ));
            return false;
        };
        if let Some(img) = pc_obj.get("image") {
            match img {
                Value::Bool(b) => parsed_camel = Some(*b),
                Value::Object(map) if map.is_empty() => parsed_camel = Some(true),
                _ => {
                    on_log(&format!(
                        "acp event=malformed_image_capability execution={execution} reason=invalid_camel_image"
                    ));
                    return false;
                }
            }
        }
    }
    let mut parsed_snake: Option<bool> = None;
    if let Some(pc) = caps_obj.get("prompt_capabilities") {
        let Some(pc_obj) = pc.as_object() else {
            on_log(&format!(
                "acp event=malformed_image_capability execution={execution} reason=prompt_capabilities_not_object"
            ));
            return false;
        };
        if let Some(img) = pc_obj.get("image") {
            match img {
                Value::Bool(b) => parsed_snake = Some(*b),
                Value::Object(map) if map.is_empty() => parsed_snake = Some(true),
                _ => {
                    on_log(&format!(
                        "acp event=malformed_image_capability execution={execution} reason=invalid_snake_image"
                    ));
                    return false;
                }
            }
        }
    }
    match (parsed_camel, parsed_snake) {
        (Some(a), Some(b)) if a != b => {
            on_log(&format!(
                "acp event=malformed_image_capability execution={execution} reason=contradictory_camel_snake"
            ));
            false
        }
        (Some(a), _) => a,
        (None, Some(b)) => b,
        (None, None) => false,
    }
}

/// Live ACP stdio session handle implementing [`StructuredBackend`].
pub(crate) struct AcpSession {
    acp_gen: u64,
    pid: i64,
    session_id: String,
    supports_images: bool,
    next_rpc_id: Arc<AtomicU64>,
    cmd_tx: mpsc::Sender<AcpCmd>,
    turn_gate: Arc<Mutex<StructuredTurnGate>>,
    cancel_notify: Arc<Notify>,
    frozen_tx: watch::Sender<bool>,
    exited_rx: watch::Receiver<bool>,
    cleanup_done_rx: watch::Receiver<Option<CleanupStatus>>,
    alive: Arc<AtomicBool>,
    custody: Arc<AcpCandidateCustody>,
    io_task: tokio::sync::Mutex<Option<JoinHandle<()>>>,
}

fn allocate_checked_rpc_id(counter: &AtomicU64) -> u64 {
    loop {
        let cur = counter.load(Ordering::Acquire);
        if cur == 0 || cur == u64::MAX {
            return 0;
        }
        if counter
            .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return cur;
        }
    }
}

impl AcpSession {
    pub(crate) fn acp_gen(&self) -> u64 {
        self.acp_gen
    }

    pub(crate) fn pid(&self) -> i64 {
        self.pid
    }

    pub(crate) fn session_id(&self) -> &str {
        &self.session_id
    }

    pub(crate) fn supports_images(&self) -> bool {
        self.supports_images
    }

    pub(crate) fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire) && !*self.exited_rx.borrow()
    }

    pub(crate) fn exited(&self) -> watch::Receiver<bool> {
        self.exited_rx.clone()
    }

    pub(crate) fn allocate_rpc_id(&self) -> u64 {
        allocate_checked_rpc_id(&self.next_rpc_id)
    }

    /// Registers `rpc_id` as the sole cancellable turn on this `AcpSession`
    /// atomically when `flush_acp` publishes its durable claim (`HS-ACP-007`).
    pub(crate) fn register_turn(&self, rpc_id: u64) {
        lock(&self.turn_gate).register(rpc_id);
    }

    /// Clears registration for `rpc_id` once `flush_acp` finishes or aborts.
    pub(crate) fn unregister_turn(&self, rpc_id: u64) {
        lock(&self.turn_gate).unregister(rpc_id);
    }

    /// Spawns the ACP child, completes `initialize` + `session/load` /
    /// `session/new` within `handshake_timeout`, and launches the full-duplex
    /// actor loop. Cleans up child + drainer tasks completely on every failure.
    pub(crate) async fn start(spec: AcpSpawnSpec) -> Result<Arc<Self>, TransportError> {
        let Some(exe) = spec.argv.first() else {
            return Err(coded("invalid_interactive_command"));
        };
        let mut command = Command::new(exe);
        command
            .args(&spec.argv[1..])
            .current_dir(&spec.workdir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        // Scrub detach markers, dynamic loader overrides, and seat env vars before injecting authoritative values.
        for (k, _) in std::env::vars() {
            let key = k.as_str();
            if sanctuary_store::DETACHED_ENV_VARS.contains(&key)
                || is_forbidden_dynamic_loader_var(key)
                || sanctuary_store::EXECUTION_ENV_VARS.contains(&key)
                || (spec.home_dir.is_some() && sanctuary_store::HOME_ENV_VARS.contains(&key))
                || (spec.self_token.is_some()
                    && sanctuary_store::SELF_TOKEN_ENV_VARS.contains(&key))
            {
                command.env_remove(key);
            }
        }
        for key in sanctuary_store::EXECUTION_ENV_VARS {
            command.env(key, &spec.execution);
        }
        if let Some(home) = &spec.home_dir {
            for key in sanctuary_store::HOME_ENV_VARS {
                command.env(key, home);
            }
        }
        if let Some(token) = &spec.self_token {
            for key in sanctuary_store::SELF_TOKEN_ENV_VARS {
                command.env(key, token);
            }
        }

        let mut child = command.spawn().map_err(|e| {
            TransportError::coded("acp_unavailable", format!("failed to spawn acp child: {e}"))
        })?;
        let pid_u32 = child.id().unwrap_or(0);
        let pid = i64::from(pid_u32);
        let pgid = i32::try_from(pid_u32).unwrap_or(0);
        let (custody, mut candidate_abort_rx) = AcpCandidateCustody::new(pgid);
        (spec.register_candidate)(Some(custody.clone() as Arc<dyn StructuredCandidateCustody>));

        let Some(stdin) = child.stdin.take() else {
            let cleaned = kill_and_reap_process_group(&mut child, &custody, false).await;
            if cleaned {
                (spec.register_candidate)(None);
            }
            return Err(coded(if cleaned { "acp_unavailable" } else { "acp_cleanup_failed" }));
        };
        let Some(stdout) = child.stdout.take() else {
            let cleaned = kill_and_reap_process_group(&mut child, &custody, false).await;
            if cleaned {
                (spec.register_candidate)(None);
            }
            return Err(coded(if cleaned { "acp_unavailable" } else { "acp_cleanup_failed" }));
        };
        let Some(stderr) = child.stderr.take() else {
            let cleaned = kill_and_reap_process_group(&mut child, &custody, false).await;
            if cleaned {
                (spec.register_candidate)(None);
            }
            return Err(coded(if cleaned { "acp_unavailable" } else { "acp_cleanup_failed" }));
        };

        let (stdin_tx, mut stdin_fault_rx, stdin_handle) = spawn_stdin_writer(stdin);
        let stderr_handle = spawn_stderr_drainer(stderr, spec.execution.clone(), spec.on_log.clone());
        let mut reader = StdoutLineReader::new(stdout);
        let deadline = tokio::time::Instant::now() + spec.handshake_timeout;

        let mut host_shutdown = spec.host_shutdown.clone();
        let handshake_res = Self::run_handshake(
            &spec,
            &stdin_tx,
            &mut stdin_fault_rx,
            &mut reader,
            deadline,
            &mut host_shutdown,
            &mut candidate_abort_rx,
        )
        .await;

        let (session_id, next_rpc_id_start, model_config_id, supports_images) = match handshake_res {
            Ok(ok) => ok,
            Err(err) => {
                drop(stdin_tx);
                let cleaned =
                    kill_and_reap_process_group(&mut child, &custody, false).await;
                join_or_abort_drainer(stdin_handle, Duration::from_secs(2)).await;
                join_or_abort_drainer(stderr_handle, Duration::from_secs(2)).await;
                if cleaned {
                    (spec.register_candidate)(None);
                    return Err(err);
                }
                (spec.on_log)(&format!(
                    "acp event=candidate_cleanup_incomplete execution={} pgid={pgid} err={}",
                    spec.execution,
                    err.code()
                ));
                return Err(TransportError::coded(
                    "acp_cleanup_failed",
                    format!("ACP candidate process group {pgid} did not terminate cleanly after {}", err.code()),
                ));
            }
        };

        let (cmd_tx, cmd_rx) = mpsc::channel::<AcpCmd>(32);
        let turn_gate = Arc::new(Mutex::new(StructuredTurnGate::default()));
        let cancel_notify = Arc::new(Notify::new());
        let (frozen_tx, frozen_rx) = watch::channel(false);
        let (exited_tx, exited_rx) = watch::channel(false);
        let (cleanup_done_tx, cleanup_done_rx) = watch::channel::<Option<CleanupStatus>>(None);
        let alive = Arc::new(AtomicBool::new(true));
        let next_rpc_id = Arc::new(AtomicU64::new(next_rpc_id_start));
        let alive_bg = alive.clone();
        let custody_bg = custody.clone();
        let session_id_bg = session_id.clone();
        let turn_gate_bg = turn_gate.clone();
        let cancel_notify_bg = cancel_notify.clone();
        let next_rpc_id_bg = next_rpc_id.clone();
        let acp_gen = spec.acp_gen;
        let cancel_grace = spec.cancel_grace;
        let sink = spec.sink.clone();
        let on_log = spec.on_log.clone();
        let on_permission = spec.on_permission_declined.clone();
        let execution = spec.execution.clone();

        let io_task = tokio::spawn(async move {
            run_acp_io_actor(
                acp_gen,
                execution,
                session_id_bg,
                model_config_id,
                next_rpc_id_bg,
                child,
                pgid,
                custody_bg,
                reader,
                stdin_tx,
                stdin_fault_rx,
                stdin_handle,
                stderr_handle,
                cmd_rx,
                turn_gate_bg,
                cancel_notify_bg,
                frozen_rx,
                cancel_grace,
                sink,
                on_log,
                on_permission,
                alive_bg,
                exited_tx,
                cleanup_done_tx,
            )
            .await;
        });

        Ok(Arc::new(Self {
            acp_gen,
            pid,
            session_id,
            supports_images,
            next_rpc_id,
            cmd_tx,
            turn_gate,
            cancel_notify,
            frozen_tx,
            exited_rx,
            cleanup_done_rx,
            alive,
            custody,
            io_task: tokio::sync::Mutex::new(Some(io_task)),
        }))
    }

    async fn run_handshake(
        spec: &AcpSpawnSpec,
        stdin_tx: &mpsc::Sender<String>,
        stdin_fault_rx: &mut watch::Receiver<Option<&'static str>>,
        reader: &mut StdoutLineReader,
        deadline: tokio::time::Instant,
        host_shutdown: &mut watch::Receiver<bool>,
        candidate_abort_rx: &mut watch::Receiver<bool>,
    ) -> Result<(String, u64, Option<String>, bool), TransportError> {
        let mut rpc_id: u64 = 1;
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": "initialize",
            "params": {
                "protocolVersion": 1,
                "clientCapabilities": {},
                "clientInfo": {
                    "name": "curator-host",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        });
        try_send_json(stdin_tx, &init_req).map_err(coded)?;
        let mut staged_config_ids: Vec<(String, String)> = Vec::new();
        let init_resp = Self::await_handshake_response(
            rpc_id,
            &spec.execution,
            None,
            false,
            &mut staged_config_ids,
            stdin_tx,
            stdin_fault_rx,
            reader,
            deadline,
            host_shutdown,
            candidate_abort_rx,
            spec.sink.as_ref(),
            &spec.on_log,
            &spec.on_permission_declined,
        )
        .await?;
        let init_result = match init_resp {
            RpcReply::Result(r) => r,
            RpcReply::Error { code, message } => {
                if code == -32000 {
                    return Err(TransportError::coded("acp_auth_required", message));
                }
                return Err(TransportError::coded("acp_protocol_error", message));
            }
        };
        let proto_ver = init_result.get("protocolVersion").and_then(Value::as_i64);
        if proto_ver != Some(1) {
            return Err(TransportError::coded(
                "acp_protocol_error",
                "initialize returned missing or unsupported protocolVersion (expected 1)",
            ));
        }
        let supports_images =
            parse_prompt_image_capability(&init_result, &spec.execution, &spec.on_log);
        let caps = init_result.get("agentCapabilities");
        let load_supported = caps
            .and_then(|c| c.get("loadSession").or_else(|| c.get("load_session")))
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || caps
                .and_then(|c| {
                    c.get("sessionCapabilities")
                        .or_else(|| c.get("session_capabilities"))
                })
                .and_then(|sc| sc.get("load"))
                .is_some_and(|v| v.is_object() || v.as_bool() == Some(true));

        let cwd = spec.workdir.to_string_lossy().into_owned();
        if !spec.fresh_session
            && load_supported
            && let Some(prev_sid) = spec
                .resume_session_id
                .as_deref()
                .filter(|s| validate_acp_session_id(s).is_ok())
        {
            spec.sink.clear_staged();
            staged_config_ids.clear();
            rpc_id += 1;
            let load_req = json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "method": "session/load",
                "params": {
                    "sessionId": prev_sid,
                    "cwd": cwd,
                    "mcpServers": []
                }
            });
            try_send_json(stdin_tx, &load_req).map_err(coded)?;
            match Self::await_handshake_response(
                rpc_id,
                &spec.execution,
                Some(prev_sid),
                true,
                &mut staged_config_ids,
                stdin_tx,
                stdin_fault_rx,
                reader,
                deadline,
                host_shutdown,
                candidate_abort_rx,
                spec.sink.as_ref(),
                &spec.on_log,
                &spec.on_permission_declined,
            )
            .await?
            {
                RpcReply::Result(res) => {
                    let Some(res_obj) = res.as_object() else {
                        return Err(TransportError::coded(
                            "acp_protocol_error",
                            "session/load returned non-object result",
                        ));
                    };
                    let loaded = match res_obj.get("sessionId") {
                        None => prev_sid,
                        Some(Value::String(s)) => s.as_str(),
                        Some(_) => {
                            return Err(TransportError::coded(
                                "acp_protocol_error",
                                "session/load returned malformed null or non-string sessionId",
                            ));
                        }
                    };
                    validate_acp_session_id(loaded).map_err(coded)?;
                    spec.sink.retain_session_staged(loaded);
                    let mut model_config_id = staged_config_ids
                        .iter()
                        .rev()
                        .find(|(s, _)| s == loaded)
                        .map(|(_, cid)| cid.clone());
                    if let Some((cur_field, avail, cfg_id)) =
                        extract_session_model_metadata(&res, model_config_id.as_deref())
                    {
                        if let Some(cid) = cfg_id {
                            model_config_id = Some(cid);
                        }
                        if let Some(ev) = model_event_from_field(cur_field, avail) {
                            spec.sink.emit_for_session(Some(loaded), ev);
                        }
                    }
                    return Ok((loaded.to_owned(), rpc_id + 1, model_config_id, supports_images));
                }
                RpcReply::Error { code, message } => {
                    // Discard any capability updates staged during failed `session/load`
                    // before falling back to `session/new` (`DIR-259`).
                    spec.sink.clear_staged();
                    staged_config_ids.clear();
                    if code == -32000 {
                        return Err(TransportError::coded("acp_auth_required", message));
                    }
                    if !is_whitelisted_load_fallback(code, &message, prev_sid) {
                        return Err(TransportError::coded(
                            "acp_rpc_error",
                            format!("session/load failed ({code}): {message}"),
                        ));
                    }
                    (spec.on_log)(&format!(
                        "acp event=session_load_fallback execution={} code={code}",
                        spec.execution
                    ));
                }
            }
        }

        // Fresh session or whitelisted fallback -> `session/new`.
        spec.sink.clear_staged();
        staged_config_ids.clear();
        rpc_id += 1;
        let new_req = json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": "session/new",
            "params": {
                "cwd": cwd,
                "mcpServers": []
            }
        });
        try_send_json(stdin_tx, &new_req).map_err(coded)?;
        let new_resp = Self::await_handshake_response(
            rpc_id,
            &spec.execution,
            None,
            false,
            &mut staged_config_ids,
            stdin_tx,
            stdin_fault_rx,
            reader,
            deadline,
            host_shutdown,
            candidate_abort_rx,
            spec.sink.as_ref(),
            &spec.on_log,
            &spec.on_permission_declined,
        )
        .await?;
        let new_result = match new_resp {
            RpcReply::Result(r) => r,
            RpcReply::Error { code, message } => {
                if code == -32000 {
                    return Err(TransportError::coded("acp_auth_required", message));
                }
                return Err(TransportError::coded(
                    "acp_rpc_error",
                    format!("session/new failed ({code}): {message}"),
                ));
            }
        };
        let sid = new_result
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                TransportError::coded("acp_protocol_error", "session/new missing sessionId")
            })?;
        validate_acp_session_id(sid).map_err(coded)?;
        // Drop any late notifications from a failed prior `session/load` whose
        // `sessionId` does not match the newly created `sid` (`DIR-259`).
        spec.sink.retain_session_staged(sid);
        let mut model_config_id = staged_config_ids
            .iter()
            .rev()
            .find(|(s, _)| s == sid)
            .map(|(_, cid)| cid.clone());
        if let Some((cur_field, avail, cfg_id)) =
            extract_session_model_metadata(&new_result, model_config_id.as_deref())
        {
            if let Some(cid) = cfg_id {
                model_config_id = Some(cid);
            }
            if let Some(ev) = model_event_from_field(cur_field, avail) {
                spec.sink.emit_for_session(Some(sid), ev);
            }
        }
        Ok((sid.to_owned(), rpc_id + 1, model_config_id, supports_images))
    }

    #[allow(clippy::too_many_arguments)]
    async fn await_handshake_response(
        expected_id: u64,
        execution: &str,
        expected_session_id: Option<&str>,
        allow_oversized_replay_update: bool,
        staged_config_ids: &mut Vec<(String, String)>,
        stdin_tx: &mpsc::Sender<String>,
        stdin_fault_rx: &mut watch::Receiver<Option<&'static str>>,
        reader: &mut StdoutLineReader,
        deadline: tokio::time::Instant,
        host_shutdown: &mut watch::Receiver<bool>,
        candidate_abort_rx: &mut watch::Receiver<bool>,
        sink: &dyn StructuredEventSink,
        on_log: &Arc<dyn Fn(&str) + Send + Sync>,
        on_permission_declined: &Arc<dyn Fn(String) + Send + Sync>,
    ) -> Result<RpcReply, TransportError> {
        loop {
            if *host_shutdown.borrow() || *candidate_abort_rx.borrow() {
                return Err(coded("host_unavailable"));
            }
            if let Some(code) = *stdin_fault_rx.borrow() {
                return Err(coded(code));
            }
            tokio::select! {
                () = tokio::time::sleep_until(deadline) => {
                    return Err(coded("acp_handshake_timeout"));
                }
                () = crate::util::until_true(host_shutdown) => {
                    return Err(coded("host_unavailable"));
                }
                () = crate::util::until_true(candidate_abort_rx) => {
                    return Err(coded("host_unavailable"));
                }
                _ = stdin_fault_rx.changed() => {
                    if let Some(code) = *stdin_fault_rx.borrow() {
                        return Err(coded(code));
                    }
                }
                line_res = reader.next_line_with_replay_discard(allow_oversized_replay_update) => {
                    let raw = match line_res.map_err(coded)? {
                        None => return Err(coded("acp_unavailable")),
                        Some(StdoutLine::DiscardedOversizedUpdate) => {
                            on_log(&format!(
                                "acp event=session_load_oversized_update_skipped execution={execution}"
                            ));
                            continue;
                        }
                        Some(StdoutLine::Complete(raw)) => raw,
                    };
                    if raw.iter().all(u8::is_ascii_whitespace) {
                        continue;
                    }
                    let msg = parse_json_no_duplicate_keys(&raw).map_err(coded)?;
                    match classify_inbound_jsonrpc(&msg).map_err(coded)? {
                        InboundEnvelope::Request => {
                            handle_client_bound_request(
                                &msg,
                                stdin_tx,
                                sink,
                                on_permission_declined,
                            )
                            .map_err(coded)?;
                            continue;
                        }
                        InboundEnvelope::Notification => {
                            if msg.get("method").and_then(Value::as_str) == Some("session/update") {
                                ingest_handshake_capability_update(
                                    &msg,
                                    expected_session_id,
                                    staged_config_ids,
                                    sink,
                                );
                            }
                            continue;
                        }
                        InboundEnvelope::Response(reply) => {
                            let resp_id = msg.get("id").and_then(Value::as_u64);
                            if resp_id != Some(expected_id) {
                                on_log(&format!(
                                    "acp event=uncorrelated_handshake_response execution={execution} expected={expected_id} got={resp_id:?}"
                                ));
                                continue;
                            }
                            return Ok(reply);
                        }
                    }
                }
            }
        }
    }

    /// Executes one correlated `session/set_model` (with `-32601` fallback to
    /// `session/set_config_option`) strictly inside the actor loop (`DIR-259`).
    pub(crate) async fn set_model(&self, model_id: String) -> Result<String, TransportError> {
        validate_acp_model_id(&model_id).map_err(coded)?;
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(AcpCmd::SetModel { model_id, reply_tx })
            .await
            .is_err()
        {
            return Err(coded("acp_unavailable"));
        }
        match reply_rx.await {
            Ok(res) => res,
            Err(_) => Err(coded("acp_unavailable")),
        }
    }

    /// Executes one correlated `session/prompt` turn with the pre-committed
    /// `rpc_id`. Never returns `Completed`/`Cancelled` unless the ACP child
    /// delivered a correlated terminal JSON-RPC response.
    pub(crate) async fn run_prompt(
        &self,
        rpc_id: u64,
        turn_id: String,
        prompt: String,
        images: Vec<SubmitTurnImage>,
    ) -> PromptOutcome {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(AcpCmd::Prompt {
                rpc_id,
                turn_id,
                prompt,
                images,
                reply_tx,
            })
            .await
            .is_err()
        {
            return PromptOutcome::Indeterminate {
                code: "acp_unavailable",
                detail: "acp actor closed before prompt dispatch".to_owned(),
            };
        }
        match reply_rx.await {
            Ok(outcome) => outcome,
            Err(_) => PromptOutcome::Indeterminate {
                code: "acp_unavailable",
                detail: "acp actor exited during prompt".to_owned(),
            },
        }
    }

    /// Requests cancellation strictly for `(expected_acp_gen, target_rpc_id)`
    /// (`HS-ACP-007`). Accepts cancellation ONLY when `self.acp_gen` matches AND
    /// `target_rpc_id` is the currently registered turn on this session, so
    /// stale or unregistered future RPC IDs can never pre-cancel another turn.
    pub(crate) fn cancel_turn(&self, expected_acp_gen: u64, target_rpc_id: u64) -> bool {
        if self.acp_gen != expected_acp_gen || target_rpc_id == 0 {
            return false;
        }
        let accepted = lock(&self.turn_gate).request_cancel(target_rpc_id);
        if accepted {
            self.cancel_notify.notify_one();
        }
        accepted
    }

    /// Signals `SIGSTOP` strictly while `custody` is `Live` under custody
    /// serialization (`HS-ACP-010`). Returns `Ok(true)` if paused, or
    /// `Ok(false)` if the session entered `Terminating`/`Extinct` so the caller
    /// must await confirmed cleanup before acknowledging freeze.
    pub(crate) fn signal_group_stop(&self) -> Result<bool, TransportError> {
        let paused = self
            .custody
            .signal_group_if_live(Signal::SIGSTOP, "freeze_signal_failed")?;
        if paused {
            let _ = self.frozen_tx.send_replace(true);
        }
        Ok(paused)
    }

    /// Signals `SIGCONT` strictly while `custody` is `Live` under custody
    /// serialization (`HS-ACP-010`). Returns `Ok(true)` if resumed, or
    /// `Ok(false)` if the session entered `Terminating`/`Extinct` so the caller
    /// must await confirmed cleanup / replacement instead of committing `frozen=false`.
    pub(crate) fn signal_group_cont(&self) -> Result<bool, TransportError> {
        let resumed = self
            .custody
            .signal_group_if_live(Signal::SIGCONT, "unfreeze_signal_failed")?;
        if resumed {
            let _ = self.frozen_tx.send_replace(false);
        }
        Ok(resumed)
    }

    /// Immediately terminates the owned ACP process group with `SIGKILL`
    /// WITHOUT sending `SIGCONT` first (so a frozen workload on uncertain
    /// storage failure NEVER resumes execution), then awaits full cancellation-
    /// independent actor cleanup (`child.wait()` + group extinction + drainer
    /// joins) without aborting the cleanup owner (`HS-ACP-010`). Idempotent
    /// after completed cleanup (never signals a potentially reused PGID).
    pub(crate) async fn force_terminate_and_reap(&self) -> CleanupStatus {
        self.alive.store(false, Ordering::Release);
        let cached = *self.cleanup_done_rx.borrow();
        if let Some(status) = cached {
            if let Some(handle) = self.io_task.lock().await.take() {
                let _ = handle.await;
            }
            return status;
        }
        self.custody.abort_and_kill_group();
        let _ = self.cmd_tx.try_send(AcpCmd::ForceKill);
        let mut done = self.cleanup_done_rx.clone();
        let status = done
            .wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|v| *v)
            .unwrap_or(CleanupStatus::Unresolved);
        if let Some(handle) = self.io_task.lock().await.take() {
            let _ = handle.await;
        }
        status
    }

    /// Explicitly stops and reaps the ACP process group and joins the
    /// cancellation-independent actor cleanup epilogue (`HS-ACP-002`, `HS-ACP-010`).
    /// Never aborts the actor while it owns `child` and drainer handles, and is
    /// strictly idempotent after confirmed extinction (never sends `SIGCONT` to
    /// a potentially recycled PGID).
    pub(crate) async fn stop(&self, grace: Duration) -> CleanupStatus {
        self.alive.store(false, Ordering::Release);
        let _ = self.frozen_tx.send_replace(false);
        let cached = *self.cleanup_done_rx.borrow();
        if let Some(status) = cached {
            if let Some(handle) = self.io_task.lock().await.take() {
                let _ = handle.await;
            }
            return status;
        }
        self.custody.enter_terminating();
        // Wake a frozen child strictly while not Extinct (serialized under custody lock).
        let _ = self.custody.signal_teardown(Signal::SIGCONT);
        if self.cmd_tx.try_send(AcpCmd::Shutdown).is_err() {
            let _ = tokio::time::timeout(
                Duration::from_millis(250),
                self.cmd_tx.send(AcpCmd::Shutdown),
            )
            .await;
        }
        let mut done = self.cleanup_done_rx.clone();
        let wait_limit = grace.max(ACP_SHUTDOWN_GRACE) + Duration::from_secs(2);
        let timed = tokio::time::timeout(wait_limit, done.wait_for(Option::is_some))
            .await
            .map(|res| res.ok().and_then(|v| *v));
        let status = match timed {
            Ok(opt) => opt.unwrap_or(CleanupStatus::Unresolved),
            Err(_) => {
                // Escalate SIGKILL to the process group to unblock child exit +
                // pipe EOF, then await the actor's cleanup epilogue to completion.
                self.custody.abort_and_kill_group();
                done.wait_for(Option::is_some)
                    .await
                    .ok()
                    .and_then(|v| *v)
                    .unwrap_or(CleanupStatus::Unresolved)
            }
        };
        if let Some(handle) = self.io_task.lock().await.take() {
            let _ = handle.await;
        }
        status
    }
}

impl StructuredBackend for AcpSession {
    fn generation(&self) -> u64 {
        self.acp_gen()
    }

    fn pid(&self) -> i64 {
        self.pid()
    }

    fn session_id(&self) -> &str {
        self.session_id()
    }

    fn supports_images(&self) -> bool {
        self.supports_images()
    }

    fn is_alive(&self) -> bool {
        self.is_alive()
    }

    fn exited(&self) -> watch::Receiver<bool> {
        self.exited()
    }

    fn allocate_turn_seq(&self) -> u64 {
        self.allocate_rpc_id()
    }

    fn register_turn(&self, rpc_id: u64) {
        self.register_turn(rpc_id);
    }

    fn unregister_turn(&self, rpc_id: u64) {
        self.unregister_turn(rpc_id);
    }

    fn submit_turn(
        &self,
        req: SubmitTurn,
    ) -> Pin<Box<dyn Future<Output = TurnOutcome> + Send + '_>> {
        Box::pin(async move {
            self.run_prompt(req.rpc_id, req.turn_id, req.text, req.images)
                .await
        })
    }

    fn cancel_turn(&self, expected_gen: u64, target_rpc_id: u64) -> bool {
        self.cancel_turn(expected_gen, target_rpc_id)
    }

    fn set_model(
        &self,
        model_id: String,
    ) -> Pin<Box<dyn Future<Output = Result<String, TransportError>> + Send + '_>> {
        Box::pin(async move { AcpSession::set_model(self, model_id).await })
    }

    fn pause_group(&self) -> Result<bool, TransportError> {
        self.signal_group_stop()
    }

    fn resume_group(&self) -> Result<bool, TransportError> {
        self.signal_group_cont()
    }

    fn stop_graceful(
        &self,
        grace: Duration,
    ) -> Pin<Box<dyn Future<Output = CleanupStatus> + Send + '_>> {
        Box::pin(async move { self.stop(grace).await })
    }

    fn force_kill_and_reap(
        &self,
    ) -> Pin<Box<dyn Future<Output = CleanupStatus> + Send + '_>> {
        Box::pin(async move { self.force_terminate_and_reap().await })
    }
}

enum RpcReply {
    Result(Value),
    Error { code: i64, message: String },
}

struct ActiveTurn {
    rpc_id: u64,
    turn_id: String,
    reply_tx: oneshot::Sender<PromptOutcome>,
    cancel_remaining: Option<Duration>,
    cancel_resumed_at: Option<Instant>,
}

impl ActiveTurn {
    fn arm_cancel(&mut self, grace: Duration, frozen: bool) {
        if self.cancel_remaining.is_some() {
            return;
        }
        self.cancel_remaining = Some(grace);
        self.cancel_resumed_at = (!frozen).then(Instant::now);
    }

    fn on_freeze_change(&mut self, frozen: bool) {
        let Some(rem) = self.cancel_remaining.as_mut() else {
            return;
        };
        if frozen {
            if let Some(started) = self.cancel_resumed_at.take() {
                *rem = rem.saturating_sub(started.elapsed());
            }
        } else if self.cancel_resumed_at.is_none() {
            self.cancel_resumed_at = Some(Instant::now());
        }
    }

    fn cancel_deadline(&self) -> Option<tokio::time::Instant> {
        let rem = self.cancel_remaining?;
        let started = self.cancel_resumed_at?;
        let left = rem.saturating_sub(started.elapsed());
        Some(tokio::time::Instant::now() + left)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SetModelPhase {
    Primary,
    FallbackConfigOption,
}

struct PendingSetModel {
    active_rpc_id: u64,
    phase: SetModelPhase,
    fallback_config_id: Option<String>,
    model_id: String,
    reply_tx: oneshot::Sender<Result<String, TransportError>>,
    deadline_remaining: Duration,
    deadline_resumed_at: Option<Instant>,
}

impl PendingSetModel {
    fn new(
        rpc_id: u64,
        model_id: String,
        reply_tx: oneshot::Sender<Result<String, TransportError>>,
        timeout: Duration,
        frozen: bool,
    ) -> Self {
        Self {
            active_rpc_id: rpc_id,
            phase: SetModelPhase::Primary,
            fallback_config_id: None,
            model_id,
            reply_tx,
            deadline_remaining: timeout,
            deadline_resumed_at: (!frozen).then(Instant::now),
        }
    }

    fn on_freeze_change(&mut self, frozen: bool) {
        if frozen {
            if let Some(started) = self.deadline_resumed_at.take() {
                self.deadline_remaining = self.deadline_remaining.saturating_sub(started.elapsed());
            }
        } else if self.deadline_resumed_at.is_none() {
            self.deadline_resumed_at = Some(Instant::now());
        }
    }

    fn deadline(&self) -> Option<tokio::time::Instant> {
        let started = self.deadline_resumed_at?;
        let left = self.deadline_remaining.saturating_sub(started.elapsed());
        Some(tokio::time::Instant::now() + left)
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_acp_io_actor(
    _acp_gen: u64,
    execution: String,
    session_id: String,
    mut model_config_id: Option<String>,
    next_rpc_id: Arc<AtomicU64>,
    mut child: Child,
    pgid: i32,
    custody: Arc<AcpCandidateCustody>,
    mut reader: StdoutLineReader,
    stdin_tx: mpsc::Sender<String>,
    mut stdin_fault_rx: watch::Receiver<Option<&'static str>>,
    stdin_handle: JoinHandle<()>,
    stderr_handle: JoinHandle<()>,
    mut cmd_rx: mpsc::Receiver<AcpCmd>,
    turn_gate: Arc<Mutex<StructuredTurnGate>>,
    cancel_notify: Arc<Notify>,
    mut frozen_rx: watch::Receiver<bool>,
    cancel_grace: Duration,
    sink: Arc<dyn StructuredEventSink>,
    on_log: Arc<dyn Fn(&str) + Send + Sync>,
    on_permission_declined: Arc<dyn Fn(String) + Send + Sync>,
    alive: Arc<AtomicBool>,
    exited_tx: watch::Sender<bool>,
    cleanup_done_tx: watch::Sender<Option<CleanupStatus>>,
) {
    let mut active: Option<ActiveTurn> = None;
    let mut pending_set_model: Option<PendingSetModel> = None;
    let mut graceful_shutdown = false;
    let fatal_reason: Option<(&'static str, String)>;

    loop {
        let cancel_sleep = async {
            match active.as_ref().and_then(ActiveTurn::cancel_deadline) {
                Some(dl) => tokio::time::sleep_until(dl).await,
                None => std::future::pending::<()>().await,
            }
        };
        let set_model_sleep = async {
            match pending_set_model.as_ref().and_then(PendingSetModel::deadline) {
                Some(dl) => tokio::time::sleep_until(dl).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            // Monitor direct-child exit independently of stdout EOF so a
            // descendant holding stdout open cannot mask leader exit (`HS-ACP-002`).
            // Polls `child.wait()` strictly under `custody.state` so reaping and
            // `child_reaped = true` are atomic with teardown signaling (`P1-4`).
            wait_res = wait_child_synchronized(&mut child, &custody) => {
                let detail = match wait_res {
                    Ok(status) => format!("ACP child exited ({status})"),
                    Err(err) => format!("ACP child wait failed: {err}"),
                };
                fatal_reason = Some(("acp_unavailable", detail));
                break;
            }
            () = cancel_notify.notified() => {
                if let Some(turn) = active.as_mut() {
                    let cancelled = lock(&turn_gate).take_cancel(turn.rpc_id);
                    if cancelled && turn.cancel_remaining.is_none() {
                        let notif = json!({
                            "jsonrpc": "2.0",
                            "method": "session/cancel",
                            "params": { "sessionId": session_id }
                        });
                        if let Err(code) = try_send_json(&stdin_tx, &notif) {
                            fatal_reason = Some((code, format!("cancel enqueue failed: {code}")));
                            break;
                        }
                        turn.arm_cancel(cancel_grace, *frozen_rx.borrow());
                    }
                }
            }
            cmd = cmd_rx.recv() => {
                match cmd {
                    None | Some(AcpCmd::Shutdown) => {
                        graceful_shutdown = true;
                        fatal_reason = Some(("acp_shutdown", "host requested shutdown".to_owned()));
                        break;
                    }
                    Some(AcpCmd::ForceKill) => {
                        graceful_shutdown = false;
                        fatal_reason = Some(("acp_shutdown", "forced fail-closed termination".to_owned()));
                        break;
                    }
                    Some(AcpCmd::SetModel { model_id, reply_tx }) => {
                        if active.is_some() || pending_set_model.is_some() {
                            let _ = reply_tx.send(Err(coded("turn_in_progress")));
                            continue;
                        }
                        let rpc_id = allocate_checked_rpc_id(&next_rpc_id);
                        if rpc_id == 0 {
                            let _ = reply_tx.send(Err(coded("sequence_exhausted")));
                            continue;
                        }
                        let req = json!({
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "method": "session/set_model",
                            "params": {
                                "sessionId": session_id,
                                "modelId": model_id
                            }
                        });
                        if let Err(code) = try_send_json(&stdin_tx, &req) {
                            // Transition custody & clear `alive` BEFORE resolving fatal reply (`DIR-259`).
                            custody.enter_terminating();
                            alive.store(false, Ordering::Release);
                            let _ = reply_tx.send(Err(coded(code)));
                            fatal_reason = Some((code, format!("set_model stdin enqueue failed: {code}")));
                            break;
                        }
                        pending_set_model = Some(PendingSetModel::new(
                            rpc_id,
                            model_id,
                            reply_tx,
                            ACP_SET_MODEL_TIMEOUT,
                            *frozen_rx.borrow(),
                        ));
                    }
                    Some(AcpCmd::Prompt { rpc_id, turn_id, prompt, images, reply_tx }) => {
                        if active.is_some() || pending_set_model.is_some() {
                            let _ = reply_tx.send(PromptOutcome::Indeterminate {
                                code: "acp_protocol_error",
                                detail: "overlapping prompt rejected by actor".to_owned(),
                            });
                            continue;
                        }
                        // Preserve early cancellation intent through ordered
                        // `session/prompt` + `session/cancel` transmission so
                        // EVERY terminal outcome comes strictly from a correlated
                        // child response (never synthesized `Cancelled`, `HS-ACP-005`, `HS-ACP-007`).
                        let cancelled_early = lock(&turn_gate).take_cancel(rpc_id);
                        let mut blocks = Vec::with_capacity(
                            images.len() + usize::from(!prompt.is_empty() || images.is_empty()),
                        );
                        if !prompt.is_empty() || images.is_empty() {
                            blocks.push(json!({"type": "text", "text": prompt}));
                        }
                        for img in images {
                            let b64 = base64::engine::general_purpose::STANDARD.encode(&img.data);
                            blocks.push(json!({
                                "type": "image",
                                "mimeType": img.mime_type,
                                "data": b64
                            }));
                        }
                        let req = json!({
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "method": "session/prompt",
                            "params": {
                                "sessionId": session_id,
                                "prompt": blocks
                            }
                        });
                        if let Err(code) = try_send_json(&stdin_tx, &req) {
                            custody.enter_terminating();
                            alive.store(false, Ordering::Release);
                            let _ = reply_tx.send(PromptOutcome::Indeterminate {
                                code,
                                detail: format!("stdin enqueue failed: {code}"),
                            });
                            fatal_reason = Some((code, format!("stdin enqueue failed: {code}")));
                            break;
                        }
                        let mut turn = ActiveTurn {
                            rpc_id,
                            turn_id,
                            reply_tx,
                            cancel_remaining: None,
                            cancel_resumed_at: None,
                        };
                        if cancelled_early {
                            let notif = json!({
                                "jsonrpc": "2.0",
                                "method": "session/cancel",
                                "params": { "sessionId": session_id }
                            });
                            if let Err(code) = try_send_json(&stdin_tx, &notif) {
                                custody.enter_terminating();
                                alive.store(false, Ordering::Release);
                                lock(&turn_gate).unregister(turn.rpc_id);
                                let _ = turn.reply_tx.send(PromptOutcome::Indeterminate {
                                    code,
                                    detail: format!("early cancel enqueue failed: {code}"),
                                });
                                fatal_reason = Some((code, format!("early cancel enqueue failed: {code}")));
                                break;
                            }
                            turn.arm_cancel(cancel_grace, *frozen_rx.borrow());
                        }
                        active = Some(turn);
                    }
                }
            }
            () = cancel_sleep => {
                if active.is_some() && !*frozen_rx.borrow() {
                    fatal_reason = Some((
                        "acp_cancel_timeout",
                        format!("ACP child ignored session/cancel past {}ms", cancel_grace.as_millis()),
                    ));
                    break;
                }
            }
            () = set_model_sleep => {
                if pending_set_model.is_some() && !*frozen_rx.borrow() {
                    // Unresponsive model mutation leaves child model state uncertain:
                    // enter `Terminating` and clear `alive` BEFORE resolving the reply
                    // so `flush_acp` cannot claim a prompt against the retiring generation (`DIR-259`).
                    custody.enter_terminating();
                    alive.store(false, Ordering::Release);
                    if let Some(pending) = pending_set_model.take() {
                        let _ = pending.reply_tx.send(Err(coded("acp_rpc_timeout")));
                    }
                    fatal_reason = Some((
                        "acp_rpc_timeout",
                        format!("ACP child ignored set_model past {}ms", ACP_SET_MODEL_TIMEOUT.as_millis()),
                    ));
                    break;
                }
            }
            changed = frozen_rx.changed() => {
                if changed.is_ok() {
                    let frozen = *frozen_rx.borrow();
                    if let Some(turn) = active.as_mut() {
                        turn.on_freeze_change(frozen);
                    }
                    if let Some(pending) = pending_set_model.as_mut() {
                        pending.on_freeze_change(frozen);
                    }
                }
            }
            _ = stdin_fault_rx.changed() => {
                if let Some(code) = *stdin_fault_rx.borrow() {
                    fatal_reason = Some((code, format!("ACP stdin writer fault: {code}")));
                    break;
                }
            }
            line_res = reader.next_line() => {
                match line_res {
                    Err(code) => {
                        on_log(&format!("acp event=framing_error execution={execution} code={code}"));
                        sink.emit(StructuredEvent::SystemNotice {
                            level: "error",
                            text: format!("ACP framing violation: {code}"),
                        });
                        fatal_reason = Some((code, format!("ACP stdout framing violation: {code}")));
                        break;
                    }
                    Ok(None) => {
                        fatal_reason = Some(("acp_unavailable", "ACP child closed stdout".to_owned()));
                        break;
                    }
                    Ok(Some(raw)) => {
                        if raw.iter().all(u8::is_ascii_whitespace) {
                            continue;
                        }
                        let Ok(msg) = parse_json_no_duplicate_keys(&raw) else {
                            fatal_reason = Some(("acp_protocol_error", "malformed or duplicate-key JSON from ACP child".to_owned()));
                            break;
                        };
                        let Ok(envelope) = classify_inbound_jsonrpc(&msg) else {
                            fatal_reason = Some(("acp_protocol_error", "invalid JSON-RPC 2.0 envelope from ACP child".to_owned()));
                            break;
                        };
                        match envelope {
                            InboundEnvelope::Request => {
                                if let Err(code) = handle_client_bound_request(
                                    &msg,
                                    &stdin_tx,
                                    sink.as_ref(),
                                    &on_permission_declined,
                                ) {
                                    fatal_reason = Some((code, format!("client reply enqueue failed: {code}")));
                                    break;
                                }
                            }
                            InboundEnvelope::Notification => {
                                if msg.get("method").and_then(Value::as_str) == Some("session/update") {
                                    ingest_session_update(
                                        &msg,
                                        &session_id,
                                        active.as_ref(),
                                        &mut model_config_id,
                                        sink.as_ref(),
                                    );
                                }
                            }
                            InboundEnvelope::Response(reply) => {
                                let resp_id = msg.get("id").and_then(Value::as_u64);
                                if active.as_ref().is_some_and(|t| resp_id == Some(t.rpc_id)) {
                                    if let Some(turn) = active.take() {
                                        lock(&turn_gate).unregister(turn.rpc_id);
                                        let outcome = classify_prompt_reply(reply);
                                        let _ = turn.reply_tx.send(outcome);
                                    }
                                    continue;
                                }
                                if pending_set_model
                                    .as_ref()
                                    .is_some_and(|p| resp_id == Some(p.active_rpc_id))
                                    && let Some(mut pending) = pending_set_model.take()
                                {
                                    match reply {
                                        RpcReply::Result(res) => {
                                            let target_cfg_id = pending
                                                .fallback_config_id
                                                .as_deref()
                                                .or(model_config_id.as_deref());
                                            let meta =
                                                extract_raw_models_metadata(&res, target_cfg_id);
                                            if let Some(cid) = meta.config_id {
                                                model_config_id = Some(cid);
                                            }
                                            let mut fields = vec![
                                                meta.models_current,
                                                meta.config_current,
                                            ];
                                            if let Some(obj) = res.as_object() {
                                                // Inspect every top-level alias independently so
                                                // contradictory or non-string fields never hide behind
                                                // a first-match `.or_else()` (`DIR-264`).
                                                fields.push(extract_raw_model_field(obj, "modelId"));
                                                fields.push(extract_raw_model_field(
                                                    obj,
                                                    "currentModelId",
                                                ));
                                                if pending.phase
                                                    == SetModelPhase::FallbackConfigOption
                                                {
                                                    fields.push(extract_raw_model_field(
                                                        obj,
                                                        "currentValue",
                                                    ));
                                                    fields.push(extract_raw_model_field(
                                                        obj,
                                                        "current_value",
                                                    ));
                                                }
                                            }
                                            match resolve_raw_model_fields(&fields) {
                                                RawModelField::Absent => {
                                                    sink.emit(StructuredEvent::ModelChanged {
                                                        current_model: pending.model_id.clone(),
                                                        available_models: meta.available_models,
                                                    });
                                                    let _ =
                                                        pending.reply_tx.send(Ok(pending.model_id));
                                                }
                                                RawModelField::Valid(actual)
                                                    if actual == pending.model_id =>
                                                {
                                                    sink.emit(StructuredEvent::ModelChanged {
                                                        current_model: actual,
                                                        available_models: meta.available_models,
                                                    });
                                                    let _ =
                                                        pending.reply_tx.send(Ok(pending.model_id));
                                                }
                                                RawModelField::Valid(actual) => {
                                                    sink.emit(StructuredEvent::ModelChanged {
                                                        current_model: actual.clone(),
                                                        available_models: meta.available_models,
                                                    });
                                                    let _ = pending.reply_tx.send(Err(
                                                        TransportError::coded(
                                                            "acp_rpc_error",
                                                            format!(
                                                                "backend kept model {actual:?} instead of requested {:?}",
                                                                pending.model_id
                                                            ),
                                                        ),
                                                    ));
                                                }
                                                RawModelField::Invalid => {
                                                    // Non-string, invalid raw identifier, or
                                                    // contradictory authoritative values leave the
                                                    // active model unresolved (`DIR-259`, `DIR-264`).
                                                    sink.emit(StructuredEvent::ModelInvalidated {
                                                        available_models: meta.available_models,
                                                    });
                                                    let _ = pending.reply_tx.send(Err(
                                                        TransportError::coded(
                                                            "acp_rpc_error",
                                                            format!(
                                                                "unresolved model switch result for {:?}: {fields:?}",
                                                                pending.model_id
                                                            ),
                                                        ),
                                                    ));
                                                }
                                            }
                                        }
                                        RpcReply::Error { code: -32601, .. }
                                            if pending.phase == SetModelPhase::Primary =>
                                        {
                                            let fallback_id = allocate_checked_rpc_id(&next_rpc_id);
                                            if fallback_id == 0 {
                                                let _ = pending
                                                    .reply_tx
                                                    .send(Err(coded("sequence_exhausted")));
                                                continue;
                                            }
                                            let cfg_key = model_config_id
                                                .as_deref()
                                                .unwrap_or("model")
                                                .to_owned();
                                            let fb_req = json!({
                                                "jsonrpc": "2.0",
                                                "id": fallback_id,
                                                "method": "session/set_config_option",
                                                "params": {
                                                    "sessionId": session_id,
                                                    "configId": cfg_key,
                                                    "value": pending.model_id
                                                }
                                            });
                                            if let Err(code) = try_send_json(&stdin_tx, &fb_req) {
                                                custody.enter_terminating();
                                                alive.store(false, Ordering::Release);
                                                let _ = pending.reply_tx.send(Err(coded(code)));
                                                fatal_reason = Some((
                                                    code,
                                                    format!("set_config_option stdin enqueue failed: {code}"),
                                                ));
                                                break;
                                            }
                                            pending.active_rpc_id = fallback_id;
                                            pending.phase = SetModelPhase::FallbackConfigOption;
                                            pending.fallback_config_id = Some(cfg_key);
                                            pending.deadline_remaining = ACP_SET_MODEL_TIMEOUT;
                                            pending.deadline_resumed_at =
                                                (!*frozen_rx.borrow()).then(Instant::now);
                                            pending_set_model = Some(pending);
                                        }
                                        RpcReply::Error { code, message } => {
                                            let mapped = if code == -32000 {
                                                "acp_auth_required"
                                            } else {
                                                "acp_rpc_error"
                                            };
                                            let _ = pending.reply_tx.send(Err(
                                                TransportError::coded(
                                                    mapped,
                                                    format!("model switch failed ({code}): {message}"),
                                                ),
                                            ));
                                        }
                                    }
                                    continue;
                                }
                                on_log(&format!(
                                    "acp event=uncorrelated_response execution={execution} id={resp_id:?}"
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    // Transition custody to `Terminating` atomically BEFORE releasing active
    // turn or clearing `alive` so `op_freeze_at` can NEVER skip signaling a
    // terminating generation without awaiting confirmed cleanup (`HS-ACP-010`).
    custody.enter_terminating();
    alive.store(false, Ordering::Release);
    if let Some(turn) = active.take() {
        lock(&turn_gate).unregister(turn.rpc_id);
        let (code, detail) = fatal_reason
            .clone()
            .unwrap_or(("acp_unavailable", "ACP actor terminated".to_owned()));
        let _ = turn.reply_tx.send(PromptOutcome::Indeterminate { code, detail });
    }
    if let Some(pending) = pending_set_model.take() {
        let code = fatal_reason.as_ref().map_or("acp_unavailable", |(c, _)| *c);
        let _ = pending.reply_tx.send(Err(coded(code)));
    }

    drop(stdin_tx);
    let cleaned = kill_and_reap_process_group(&mut child, &custody, graceful_shutdown).await;
    let cleanup_status = if cleaned {
        CleanupStatus::Confirmed
    } else {
        on_log(&format!(
            "acp event=actor_cleanup_incomplete execution={execution} pgid={pgid}"
        ));
        CleanupStatus::Unresolved
    };
    join_or_abort_drainer(stdin_handle, Duration::from_secs(2)).await;
    join_or_abort_drainer(stderr_handle, Duration::from_secs(2)).await;
    let _ = exited_tx.send_replace(true);
    let _ = cleanup_done_tx.send_replace(Some(cleanup_status));
}

fn parse_acp_usage_value(val: &Value) -> Option<TurnUsagePatch> {
    let obj = val.as_object()?;
    let input_tokens = obj
        .get("inputTokens")
        .or_else(|| obj.get("input_tokens"))
        .and_then(Value::as_u64);
    let cached_tokens = obj
        .get("cachedReadTokens")
        .or_else(|| obj.get("cachedTokens"))
        .or_else(|| obj.get("cached_read_tokens"))
        .or_else(|| obj.get("cached_tokens"))
        .and_then(Value::as_u64);
    let output_tokens = obj
        .get("outputTokens")
        .or_else(|| obj.get("output_tokens"))
        .and_then(Value::as_u64);
    let quota_remaining_pct = obj
        .get("quotaRemainingPct")
        .or_else(|| obj.get("quota_remaining_pct"))
        .and_then(Value::as_u64)
        .map(|n| u8::try_from(n.min(100)).unwrap_or(100));
    let quota_reset_at = obj
        .get("quotaResetAt")
        .or_else(|| obj.get("quota_reset_at"))
        .and_then(Value::as_str)
        .map(|s| truncate_utf8_bytes(s, 64).to_owned())
        .filter(|s| !s.is_empty());
    if input_tokens.is_none()
        && cached_tokens.is_none()
        && output_tokens.is_none()
        && quota_remaining_pct.is_none()
        && quota_reset_at.is_none()
    {
        return None;
    }
    Some(TurnUsagePatch {
        input_tokens,
        cached_tokens,
        output_tokens,
        quota_remaining_pct,
        quota_reset_at,
    })
}

/// Tri-state authoritative model identifier extracted without trimming,
/// distinguishing absent/null from valid raw IDs and invalid or non-string values (`DIR-264`).
#[derive(Clone, Debug, PartialEq, Eq)]
enum RawModelField {
    Absent,
    Valid(String),
    Invalid,
}

fn extract_raw_model_field(obj: &Map<String, Value>, key: &str) -> RawModelField {
    match obj.get(key) {
        None | Some(Value::Null) => RawModelField::Absent,
        Some(Value::String(s)) => match validate_raw_model_id(s) {
            Some(valid) => RawModelField::Valid(valid),
            None => RawModelField::Invalid,
        },
        Some(_) => RawModelField::Invalid,
    }
}

fn resolve_raw_model_fields(fields: &[RawModelField]) -> RawModelField {
    let mut agreed: Option<&str> = None;
    for field in fields {
        match field {
            RawModelField::Absent => {}
            RawModelField::Invalid => return RawModelField::Invalid,
            RawModelField::Valid(id) => match agreed {
                None => agreed = Some(id.as_str()),
                Some(prev) if prev == id => {}
                Some(_) => return RawModelField::Invalid,
            },
        }
    }
    match agreed {
        Some(id) => RawModelField::Valid(id.to_owned()),
        None => RawModelField::Absent,
    }
}

fn model_event_from_field(
    field: RawModelField,
    available_models: Vec<ModelOption>,
) -> Option<StructuredEvent> {
    match field {
        RawModelField::Invalid => Some(StructuredEvent::ModelInvalidated { available_models }),
        RawModelField::Valid(valid) => Some(StructuredEvent::ModelChanged {
            current_model: valid,
            available_models,
        }),
        RawModelField::Absent => (!available_models.is_empty()).then_some(
            StructuredEvent::ModelChanged {
                current_model: String::new(),
                available_models,
            },
        ),
    }
}

fn extract_config_option_models(
    options: &[Value],
    known_ids: &[String],
    target_cfg_id: Option<&str>,
) -> Option<(RawModelField, Vec<ModelOption>, String)> {
    // Fold EVERY matching model config option (any cross-array discovered model
    // config ID, `target_cfg_id`, `category == "model"`, `id == "model"`, and
    // `id == "current_model"`) through `resolve_raw_model_fields` so a second
    // contradictory or invalid entry across or within `configOptions` /
    // `config_options` is NEVER silently ignored (`DIR-264` Gate-2 P1).
    let matching: Vec<&Value> = options
        .iter()
        .filter(|opt| {
            let id = opt.get("id").and_then(Value::as_str).unwrap_or("");
            let cat = opt.get("category").and_then(Value::as_str).unwrap_or("");
            target_cfg_id.is_some_and(|t| id == t)
                || known_ids.iter().any(|k| k == id)
                || cat == "model"
                || id == "model"
                || id == "current_model"
        })
        .collect();
    if matching.is_empty() {
        return None;
    }
    let mut fields = Vec::with_capacity(matching.len());
    let mut models = Vec::new();
    let mut picked_id: Option<String> = None;
    for opt in matching {
        let id = opt.get("id").and_then(Value::as_str).unwrap_or("");
        if target_cfg_id.is_some_and(|t| id == t) || (picked_id.is_none() && !id.is_empty()) {
            picked_id = Some(id.to_owned());
        }
        let cur = match opt.as_object() {
            Some(obj) => resolve_raw_model_fields(&[
                extract_raw_model_field(obj, "currentValue"),
                extract_raw_model_field(obj, "current_value"),
            ]),
            None => RawModelField::Invalid,
        };
        fields.push(cur);
        if models.is_empty()
            && let Some(arr) = opt.get("options").and_then(Value::as_array)
        {
            for item in arr.iter().take(ACP_MAX_AVAILABLE_MODELS) {
                if let Some(mid) = item
                    .get("value")
                    .or_else(|| item.get("id"))
                    .and_then(Value::as_str)
                    .and_then(validate_raw_model_id)
                {
                    models.push(ModelOption {
                        id: mid,
                        name: item
                            .get("name")
                            .and_then(Value::as_str)
                            .map(|s| truncate_utf8_bytes(s, 128).to_owned())
                            .unwrap_or_default(),
                        description: item
                            .get("description")
                            .and_then(Value::as_str)
                            .map(|s| truncate_utf8_bytes(s, 256).to_owned())
                            .unwrap_or_default(),
                    });
                }
            }
        }
    }
    let current = resolve_raw_model_fields(&fields);
    let cfg_id = picked_id.unwrap_or_else(|| target_cfg_id.unwrap_or("model").to_owned());
    Some((current, models, cfg_id))
}

/// Inspects BOTH `configOptions` and `config_options` in two passes:
/// Pass 1 discovers ALL model config IDs across both arrays, and Pass 2 folds
/// all matching values across both arrays so custom-ID conflicts spanning
/// `configOptions` and `config_options` are caught fail-closed (`DIR-264` Gate-2 P1).
fn extract_config_options_merged(
    obj: &Map<String, Value>,
    target_cfg_id: Option<&str>,
) -> (RawModelField, Vec<ModelOption>, Option<String>) {
    let mut discovered_ids: Vec<String> = Vec::new();
    if let Some(t) = target_cfg_id
        && !t.is_empty()
    {
        discovered_ids.push(t.to_owned());
    }
    for key in ["configOptions", "config_options"] {
        if let Some(Value::Array(arr)) = obj.get(key) {
            for opt in arr {
                let id = opt.get("id").and_then(Value::as_str).unwrap_or("");
                let cat = opt.get("category").and_then(Value::as_str).unwrap_or("");
                if !id.is_empty()
                    && (cat == "model" || id == "model" || id == "current_model")
                    && !discovered_ids.iter().any(|k| k == id)
                {
                    discovered_ids.push(id.to_owned());
                }
            }
        }
    }
    let mut fields = Vec::new();
    let mut avail = Vec::new();
    let mut cfg_id: Option<String> = None;
    for key in ["configOptions", "config_options"] {
        match obj.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::Array(arr)) => {
                if let Some((cur, models, cid)) =
                    extract_config_option_models(arr, &discovered_ids, target_cfg_id)
                {
                    fields.push(cur);
                    if avail.is_empty() && !models.is_empty() {
                        avail = models;
                    }
                    if target_cfg_id.is_some_and(|t| cid == t) || cfg_id.is_none() {
                        cfg_id = Some(cid);
                    }
                }
            }
            Some(_) => fields.push(RawModelField::Invalid),
        }
    }
    (resolve_raw_model_fields(&fields), avail, cfg_id)
}

struct ExtractedModelMetadata {
    models_current: RawModelField,
    config_current: RawModelField,
    available_models: Vec<ModelOption>,
    config_id: Option<String>,
}

/// Extracts `models` and `configOptions`/`config_options` metadata independently
/// without trimming raw model identifiers so mixed or conflicting payloads never
/// discard a fallback config's authoritative `currentValue` (`DIR-259`, `DIR-264`).
fn extract_raw_models_metadata(
    result: &Value,
    target_cfg_id: Option<&str>,
) -> ExtractedModelMetadata {
    let Some(res_obj) = result.as_object() else {
        return ExtractedModelMetadata {
            models_current: RawModelField::Absent,
            config_current: RawModelField::Absent,
            available_models: Vec::new(),
            config_id: None,
        };
    };
    let mut models_current = RawModelField::Absent;
    let mut models_avail = Vec::new();
    match res_obj.get("models") {
        None | Some(Value::Null) => {}
        Some(Value::Object(models_obj)) => {
            models_current = resolve_raw_model_fields(&[
                extract_raw_model_field(models_obj, "currentModelId"),
                extract_raw_model_field(models_obj, "current_model_id"),
            ]);
            if let Some(arr) = models_obj
                .get("availableModels")
                .or_else(|| models_obj.get("available_models"))
                .and_then(Value::as_array)
            {
                for item in arr.iter().take(ACP_MAX_AVAILABLE_MODELS) {
                    if let Some(mid) = item
                        .get("modelId")
                        .or_else(|| item.get("id"))
                        .and_then(Value::as_str)
                        .and_then(validate_raw_model_id)
                    {
                        models_avail.push(ModelOption {
                            id: mid,
                            name: item
                                .get("name")
                                .and_then(Value::as_str)
                                .map(|s| truncate_utf8_bytes(s, 128).to_owned())
                                .unwrap_or_default(),
                            description: item
                                .get("description")
                                .and_then(Value::as_str)
                                .map(|s| truncate_utf8_bytes(s, 256).to_owned())
                                .unwrap_or_default(),
                        });
                    }
                }
            }
        }
        Some(_) => {
            models_current = RawModelField::Invalid;
        }
    }
    let (config_current, cfg_avail, config_id) =
        extract_config_options_merged(res_obj, target_cfg_id);
    let available_models = if !models_avail.is_empty() {
        models_avail
    } else {
        cfg_avail
    };
    ExtractedModelMetadata {
        models_current,
        config_current,
        available_models,
        config_id,
    }
}

fn extract_session_model_metadata(
    result: &Value,
    target_cfg_id: Option<&str>,
) -> Option<(RawModelField, Vec<ModelOption>, Option<String>)> {
    let meta = extract_raw_models_metadata(result, target_cfg_id);
    let current = resolve_raw_model_fields(&[meta.models_current, meta.config_current]);
    if current == RawModelField::Absent
        && meta.available_models.is_empty()
        && meta.config_id.is_none()
    {
        return None;
    }
    Some((current, meta.available_models, meta.config_id))
}

fn parse_available_commands(update: &Value) -> Vec<SlashCommand> {
    let Some(arr) = update
        .get("availableCommands")
        .or_else(|| update.get("available_commands"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len().min(ACP_MAX_AVAILABLE_COMMANDS));
    for item in arr.iter().take(ACP_MAX_AVAILABLE_COMMANDS) {
        let Some(name) = item
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let description = item
            .get("description")
            .and_then(Value::as_str)
            .map(|s| truncate_utf8_bytes(s, 256).to_owned())
            .unwrap_or_default();
        let input_hint = item
            .pointer("/input/hint")
            .or_else(|| item.get("inputHint"))
            .and_then(Value::as_str)
            .map(|s| truncate_utf8_bytes(s, 128).to_owned())
            .unwrap_or_default();
        out.push(SlashCommand {
            name: truncate_utf8_bytes(name, 64).to_owned(),
            description,
            input_hint,
        });
    }
    out
}

fn extract_tool_detail(update: &Value) -> String {
    if let Some(raw) = update.get("rawInput").or_else(|| update.get("raw_input")) {
        for key in ["command", "cmd", "path", "file_path", "filePath", "pattern", "query", "url"] {
            if let Some(s) = raw.get(key).and_then(Value::as_str)
                && !s.trim().is_empty()
            {
                return truncate_utf8_bytes(s.trim(), 512).to_owned();
            }
        }
    }
    if let Some(loc_path) = update
        .get("locations")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|l| l.get("path"))
        .and_then(Value::as_str)
        && !loc_path.trim().is_empty()
    {
        return truncate_utf8_bytes(loc_path.trim(), 512).to_owned();
    }
    String::new()
}

fn ingest_handshake_capability_update(
    msg: &Value,
    expected_session_id: Option<&str>,
    staged_config_ids: &mut Vec<(String, String)>,
    sink: &dyn StructuredEventSink,
) {
    let Some(params) = msg.get("params") else {
        return;
    };
    // Session-scoped capability updates MUST carry an explicit valid `sessionId`
    // so untagged late notifications from a failed `session/load` can never leak (`DIR-259`).
    let Some(notif_sid) = params
        .get("sessionId")
        .and_then(Value::as_str)
        .filter(|s| validate_acp_session_id(s).is_ok())
    else {
        return;
    };
    if let Some(exp) = expected_session_id
        && notif_sid != exp
    {
        return;
    }
    let Some(update) = params.get("update") else {
        return;
    };
    let kind = update
        .get("sessionUpdate")
        .and_then(Value::as_str)
        .unwrap_or("");
    match kind {
        "available_commands_update" => {
            sink.emit_for_session(
                Some(notif_sid),
                StructuredEvent::AvailableCommands {
                    commands: parse_available_commands(update),
                },
            );
        }
        "config_option_update" => {
            if let Some(obj) = update.as_object() {
                let prev_cfg_id = staged_config_ids
                    .iter()
                    .rev()
                    .find(|(s, _)| s == notif_sid)
                    .map(|(_, cid)| cid.as_str());
                let (cur_field, avail, cid) = extract_config_options_merged(obj, prev_cfg_id);
                if let Some(cid) = cid {
                    if let Some(existing) =
                        staged_config_ids.iter_mut().find(|(s, _)| s == notif_sid)
                    {
                        existing.1 = cid;
                    } else if staged_config_ids.len() < ACP_MAX_STAGED_EVENTS {
                        staged_config_ids.push((notif_sid.to_owned(), cid));
                    }
                }
                if let Some(ev) = model_event_from_field(cur_field, avail) {
                    sink.emit_for_session(Some(notif_sid), ev);
                }
            }
        }
        "current_model_update" => {
            if let Some(obj) = update.as_object() {
                let cur_field = resolve_raw_model_fields(&[
                    extract_raw_model_field(obj, "modelId"),
                    extract_raw_model_field(obj, "currentModelId"),
                ]);
                if let Some(ev) = model_event_from_field(cur_field, Vec::new()) {
                    sink.emit_for_session(Some(notif_sid), ev);
                }
            }
        }
        _ => {}
    }
}

fn ingest_session_update(
    msg: &Value,
    expected_session_id: &str,
    active: Option<&ActiveTurn>,
    model_config_id: &mut Option<String>,
    sink: &dyn StructuredEventSink,
) {
    let params = match msg.get("params") {
        Some(p) => p,
        None => return,
    };
    if params.get("sessionId").and_then(Value::as_str) != Some(expected_session_id) {
        return;
    }
    let Some(update) = params.get("update") else {
        return;
    };
    let turn_id = active.map_or("bg", |t| t.turn_id.as_str()).to_owned();
    let kind = update
        .get("sessionUpdate")
        .and_then(Value::as_str)
        .unwrap_or("");
    match kind {
        "agent_thought_chunk" => {
            if let Some(content) = update.get("content")
                && content.get("type").and_then(Value::as_str).unwrap_or("text") == "text"
                && let Some(text) = content.get("text").and_then(Value::as_str)
            {
                sink.emit(StructuredEvent::ThoughtDelta {
                    turn_id,
                    text: text.to_owned(),
                });
            }
        }
        "agent_message_chunk" => {
            if let Some(content) = update.get("content")
                && content.get("type").and_then(Value::as_str).unwrap_or("text") == "text"
                && let Some(text) = content.get("text").and_then(Value::as_str)
            {
                sink.emit(StructuredEvent::TextDelta {
                    turn_id,
                    text: text.to_owned(),
                });
            }
        }
        "tool_call" | "tool_call_update" => {
            let call_id = update
                .get("toolCallId")
                .and_then(Value::as_str)
                .unwrap_or("tool")
                .to_owned();
            let tool_kind = update
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let title = update
                .get("title")
                .or_else(|| update.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("tool")
                .to_owned();
            let status = update
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("running")
                .to_owned();
            let detail = extract_tool_detail(update);
            sink.emit(StructuredEvent::ToolStatus {
                turn_id,
                tool_call_id: call_id,
                kind: tool_kind,
                title,
                status,
                detail,
            });
        }
        "available_commands_update" => {
            sink.emit(StructuredEvent::AvailableCommands {
                commands: parse_available_commands(update),
            });
        }
        "config_option_update" => {
            if let Some(obj) = update.as_object() {
                let (cur_field, avail, cid) =
                    extract_config_options_merged(obj, model_config_id.as_deref());
                if let Some(cid) = cid {
                    *model_config_id = Some(cid);
                }
                if let Some(ev) = model_event_from_field(cur_field, avail) {
                    sink.emit(ev);
                }
            }
        }
        "current_model_update" => {
            if let Some(obj) = update.as_object() {
                let cur_field = resolve_raw_model_fields(&[
                    extract_raw_model_field(obj, "modelId"),
                    extract_raw_model_field(obj, "currentModelId"),
                ]);
                if let Some(ev) = model_event_from_field(cur_field, Vec::new()) {
                    sink.emit(ev);
                }
            }
        }
        "usage_update" => {
            // Require an active correlated turn so idle/post-settlement usage
            // notifications can never bleed into a subsequent turn (`DIR-259`).
            if let Some(cur) = active
                && let Some(usage) = update
                    .get("usage")
                    .and_then(parse_acp_usage_value)
                    .or_else(|| parse_acp_usage_value(update))
            {
                sink.emit(StructuredEvent::UsageUpdate {
                    turn_id: cur.turn_id.clone(),
                    usage,
                });
            }
        }
        _ => {}
    }
}

const MAX_JSON_DEPTH: usize = 64;

struct StrictValueSeed {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for StrictValueSeed {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        if self.depth > MAX_JSON_DEPTH {
            return Err(de::Error::custom("json nesting depth exceeded"));
        }
        deserializer.deserialize_any(StrictValueVisitor { depth: self.depth })
    }
}

struct StrictValueVisitor {
    depth: usize,
}

impl<'de> Visitor<'de> for StrictValueVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("valid JSON without duplicate object keys")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| de::Error::custom("non-finite json number"))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = seq.next_element_seed(StrictValueSeed {
            depth: self.depth + 1,
        })? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Value, A::Error> {
        let mut map = Map::new();
        while let Some(key) = access.next_key::<String>()? {
            if map.contains_key(&key) {
                return Err(de::Error::custom("duplicate json object key"));
            }
            let val = access.next_value_seed(StrictValueSeed {
                depth: self.depth + 1,
            })?;
            map.insert(key, val);
        }
        Ok(Value::Object(map))
    }
}

/// Parses a single JSON-RPC 2.0 frame while rejecting duplicate object keys at
/// EVERY nesting depth and trailing non-whitespace tokens (`HS-ACP-005`).
fn parse_json_no_duplicate_keys(raw: &[u8]) -> Result<Value, &'static str> {
    let mut de = serde_json::Deserializer::from_slice(raw);
    let val = StrictValueSeed { depth: 0 }
        .deserialize(&mut de)
        .map_err(|_| "acp_protocol_error")?;
    de.end().map_err(|_| "acp_protocol_error")?;
    Ok(val)
}

enum InboundEnvelope {
    Request,
    Notification,
    Response(RpcReply),
}

/// Validates JSON-RPC 2.0 request/notification vs response envelope exclusivity
/// BEFORE routing (`HS-ACP-003`, `HS-ACP-005`): rejects mixed `method`+`result`/
/// `error` envelopes and malformed response envelopes fail-closed.
fn classify_inbound_jsonrpc(msg: &Value) -> Result<InboundEnvelope, &'static str> {
    let Some(obj) = msg.as_object() else {
        return Err("acp_protocol_error");
    };
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err("acp_protocol_error");
    }
    if obj.contains_key("method") {
        if obj.contains_key("result") || obj.contains_key("error") {
            return Err("acp_protocol_error");
        }
        if !obj
            .get("method")
            .and_then(Value::as_str)
            .is_some_and(|m| !m.is_empty())
        {
            return Err("acp_protocol_error");
        }
        return if obj.contains_key("id") {
            Ok(InboundEnvelope::Request)
        } else {
            Ok(InboundEnvelope::Notification)
        };
    }
    Ok(InboundEnvelope::Response(validate_jsonrpc_response(msg)?))
}

/// Strictly validates a JSON-RPC 2.0 response envelope (`HS-ACP-003`, `HS-ACP-005`):
/// requires `"jsonrpc": "2.0"`, no `"method"`, an explicit valid `"id"` field
/// (rejecting missing `"id"` and rejecting `"id": null` on `result` responses),
/// and mutually exclusive `result ^ error` with a well-typed error object
/// (`{code: integer, message: string}`).
fn validate_jsonrpc_response(msg: &Value) -> Result<RpcReply, &'static str> {
    let Some(obj) = msg.as_object() else {
        return Err("acp_protocol_error");
    };
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") || obj.contains_key("method") {
        return Err("acp_protocol_error");
    }
    let Some(id_val) = obj.get("id") else {
        return Err("acp_protocol_error");
    };
    let valid_id = id_val.is_i64() || id_val.is_u64() || id_val.is_string() || id_val.is_null();
    if !valid_id {
        return Err("acp_protocol_error");
    }
    let has_result = obj.contains_key("result");
    let has_error = obj.contains_key("error");
    if has_result == has_error {
        return Err("acp_protocol_error");
    }
    if has_result && id_val.is_null() {
        return Err("acp_protocol_error");
    }
    if let Some(err) = obj.get("error") {
        let Some(err_obj) = err.as_object() else {
            return Err("acp_protocol_error");
        };
        let Some(code) = err_obj.get("code").and_then(Value::as_i64) else {
            return Err("acp_protocol_error");
        };
        let Some(message) = err_obj.get("message").and_then(Value::as_str) else {
            return Err("acp_protocol_error");
        };
        return Ok(RpcReply::Error {
            code,
            message: message.to_owned(),
        });
    }
    match obj.get("result") {
        Some(result) => Ok(RpcReply::Result(result.clone())),
        None => Err("acp_protocol_error"),
    }
}

fn classify_prompt_reply(reply: RpcReply) -> PromptOutcome {
    match reply {
        RpcReply::Error { code, message } => {
            if code == -32800 {
                return PromptOutcome::Cancelled;
            }
            let mapped = if code == -32000 {
                "acp_auth_required"
            } else {
                "acp_rpc_error"
            };
            PromptOutcome::Indeterminate {
                code: mapped,
                detail: format!("session/prompt error ({code}): {message}"),
            }
        }
        RpcReply::Result(result) => {
            let stop_reason = result
                .get("stopReason")
                .and_then(Value::as_str)
                .unwrap_or("");
            let usage = result
                .get("usage")
                .and_then(parse_acp_usage_value)
                .or_else(|| {
                    result
                        .get("_meta")
                        .and_then(|m| m.get("usage"))
                        .and_then(parse_acp_usage_value)
                });
            match stop_reason {
                "end_turn" | "max_tokens" | "max_turn_requests" | "refusal" => {
                    PromptOutcome::Completed {
                        stop_reason: stop_reason.to_owned(),
                        usage,
                    }
                }
                "cancelled" => PromptOutcome::Cancelled,
                other => PromptOutcome::Indeterminate {
                    code: "acp_protocol_error",
                    detail: format!("unexpected or missing stopReason: {other:?}"),
                },
            }
        }
    }
}

/// Total, exhaustive classification of a correlated `session/prompt` response (`SPEC-013` §3).
#[cfg(test)]
fn classify_prompt_response(msg: &Value) -> PromptOutcome {
    match validate_jsonrpc_response(msg) {
        Err(code) => PromptOutcome::Indeterminate {
            code,
            detail: "malformed JSON-RPC 2.0 session/prompt response envelope".to_owned(),
        },
        Ok(reply) => classify_prompt_reply(reply),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_acp_argv_splits_cleanly_and_fails_closed() {
        assert_eq!(
            parse_acp_argv("agy acp --stdio --app-data-dir '/tmp/a b'").ok(),
            Some(vec![
                "agy".to_owned(),
                "acp".to_owned(),
                "--stdio".to_owned(),
                "--app-data-dir".to_owned(),
                "/tmp/a b".to_owned()
            ])
        );
        for bad in ["", "   ", "''", "'unterminated", "agy 'bad\0arg'"] {
            assert_eq!(
                parse_acp_argv(bad).err().map(|e| e.code().to_owned()),
                Some("invalid_interactive_command".to_owned()),
                "accepted invalid acp cmd: {bad:?}"
            );
        }
    }

    #[test]
    fn load_fallback_whitelist_keeps_auth_terminal_and_rejects_ordinary_errors() {
        let req = "acp-sess-123";
        assert!(!is_whitelisted_load_fallback(-32000, "Authentication required", req));
        assert!(!is_whitelisted_load_fallback(-32000, "session not found", req));
        assert!(is_whitelisted_load_fallback(-32601, "Method not found", req));
        assert!(is_whitelisted_load_fallback(-32602, "Invalid params", req));
        assert!(is_whitelisted_load_fallback(-32002, "Not found", req));
        assert!(is_whitelisted_load_fallback(-32004, "Session missing", req));
        assert!(is_whitelisted_load_fallback(-32099, "Session expired", req));
        assert!(!is_whitelisted_load_fallback(-32603, "Internal server error", req));
        assert!(!is_whitelisted_load_fallback(-32603, "unknown session format", req));
        assert!(!is_whitelisted_load_fallback(-32603, "expired session token", req));
        assert!(!is_whitelisted_load_fallback(-32603, "unauthorized session expired", req));
        assert!(!is_whitelisted_load_fallback(
            -32603,
            "Could not determine whether session expired",
            req
        ));
        assert!(!is_whitelisted_load_fallback(
            -32603,
            "unable to verify if session not found",
            req
        ));
        assert!(!is_whitelisted_load_fallback(-32603, "Session expired: false", req));
        assert!(!is_whitelisted_load_fallback(-32603, "Session expired: no", req));
        assert!(!is_whitelisted_load_fallback(-32603, "Session expired: maybe", req));
        assert!(!is_whitelisted_load_fallback(
            -32603,
            "Session expired check inconclusive",
            req
        ));
        assert!(!is_whitelisted_load_fallback(
            -32603,
            "Session not found or timed out",
            req
        ));
        assert!(!is_whitelisted_load_fallback(
            -32099,
            "Session not found: other-session",
            req
        ));
        assert!(is_whitelisted_load_fallback(
            -32099,
            "Session not found: acp-sess-123",
            req
        ));
        assert!(is_whitelisted_load_fallback(
            -32099,
            "Session not found: 'acp-sess-123'",
            req
        ));
        assert!(is_whitelisted_load_fallback(
            -32099,
            "Session not found: \"acp-sess-123\".",
            req
        ));
        assert!(is_whitelisted_load_fallback(-32099, "Session has expired.", req));
        // Opaque SIDs legally ending with `.` or `!` (`P1-5`): exact unquoted match
        // preserves trailing punctuation verbatim and NEVER collides with shorter IDs!
        assert!(is_whitelisted_load_fallback(
            -32099,
            "Session expired: seat!",
            "seat!"
        ));
        assert!(!is_whitelisted_load_fallback(
            -32099,
            "Session expired: seat!",
            "seat"
        ));
        assert!(is_whitelisted_load_fallback(
            -32099,
            "Session expired: seat.",
            "seat."
        ));
        assert!(!is_whitelisted_load_fallback(
            -32099,
            "Session expired: seat.",
            "seat"
        ));
        assert!(is_whitelisted_load_fallback(
            -32099,
            "Session expired: \"seat!\".",
            "seat!"
        ));
        assert!(!is_whitelisted_load_fallback(
            -32099,
            "Session expired: \"seat!\".",
            "seat"
        ));
        // Legal trailing whitespace (`U+00A0`, ASCII space) inside opaque SIDs
        // MUST be preserved losslessly without Unicode `.trim()` distortion (`P1-5`)!
        assert!(is_whitelisted_load_fallback(
            -32099,
            "Session expired: seat\u{00a0}",
            "seat\u{00a0}"
        ));
        assert!(!is_whitelisted_load_fallback(
            -32099,
            "Session expired: seat\u{00a0}",
            "seat"
        ));
        assert!(is_whitelisted_load_fallback(
            -32099,
            "Session expired: \"seat\u{00a0}\".",
            "seat\u{00a0}"
        ));
        assert!(!is_whitelisted_load_fallback(
            -32099,
            "Session expired: \"seat\u{00a0}\".",
            "seat"
        ));
        assert!(is_whitelisted_load_fallback(
            -32099,
            "Session expired: seat ",
            "seat "
        ));
        assert!(!is_whitelisted_load_fallback(
            -32099,
            "Session expired: seat ",
            "seat"
        ));
    }

    #[test]
    fn strict_json_rejects_duplicate_keys_mixed_envelopes_and_missing_response_id() {
        let dup_code =
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"code":-32800,"message":"x"}}"#;
        assert_eq!(
            parse_json_no_duplicate_keys(dup_code),
            Err("acp_protocol_error")
        );

        let dup_top = br#"{"jsonrpc":"2.0","id":1,"result":{"stopReason":"end_turn"},"result":{"stopReason":"cancelled"}}"#;
        assert_eq!(
            parse_json_no_duplicate_keys(dup_top),
            Err("acp_protocol_error")
        );

        let mixed = json!({"jsonrpc":"2.0","id":1,"method":"session/update","result":{}});
        assert!(classify_inbound_jsonrpc(&mixed).is_err());

        let mixed_err =
            json!({"jsonrpc":"2.0","id":1,"method":"x","error":{"code":-32800,"message":"c"}});
        assert!(classify_inbound_jsonrpc(&mixed_err).is_err());

        // Response missing `id` or carrying `id: null` with `result` MUST fail closed!
        let missing_id = json!({"jsonrpc":"2.0","result":{"stopReason":"end_turn"}});
        assert_eq!(
            validate_jsonrpc_response(&missing_id).err(),
            Some("acp_protocol_error")
        );
        let null_result_id = json!({"jsonrpc":"2.0","id":null,"result":{"stopReason":"end_turn"}});
        assert_eq!(
            validate_jsonrpc_response(&null_result_id).err(),
            Some("acp_protocol_error")
        );
    }

    #[test]
    fn candidate_custody_does_not_mark_terminated_until_confirmed()
    -> Result<(), Box<dyn std::error::Error>> {
        let (custody, _rx) = AcpCandidateCustody::new(0);
        assert!(!custody.is_confirmed_terminated());
        custody.abort_and_kill_group();
        assert!(
            !custody.is_confirmed_terminated(),
            "abort_and_kill_group must NOT mark custody terminated before confirmed reaping"
        );
        custody.mark_child_reaped();
        assert!(custody.probe_and_retire_if_extinct());
        assert!(custody.is_confirmed_terminated());
        assert_eq!(custody.pgid(), 0);

        // Verify `signal_teardown` permanently retires a reaped dead PGID on
        // the VERY FIRST `ESRCH` (`P1-4`).
        use std::os::unix::process::CommandExt;
        let mut child = std::process::Command::new("true")
            .process_group(0)
            .spawn()?;
        let pgid = i32::try_from(child.id())?;
        let _ = child.wait()?;
        let (c2, _rx2) = AcpCandidateCustody::new(pgid);
        c2.enter_terminating();
        c2.mark_child_reaped();
        assert!(
            c2.signal_teardown(Signal::SIGTERM),
            "signal_teardown must retire reaped PGID immediately on first ESRCH"
        );
        assert!(c2.is_confirmed_terminated());
        assert_eq!(c2.pgid(), 0);
        Ok(())
    }

    #[test]
    fn observe_sanitizer_persists_across_interleaved_tool_and_system_events() {
        let tr = AcpTranscript::new();
        tr.push_assistant_chunk("t-1", "before \x1b]52;c;");
        tr.push_tool_call("t-1", "tc-1", "execute", "Check", "running", "");
        tr.push_system_notice("info", "note");
        tr.push_assistant_chunk("t-1", "ZXZpbA==\x07 after");
        tr.push_turn_end("t-1", "end_turn", "");
        let plain = String::from_utf8_lossy(&tr.render_plain_tail()).into_owned();
        assert!(plain.contains("before"));
        assert!(plain.contains("after"));
        assert!(
            !plain.contains("ZXZpbA=="),
            "split OSC leaked across tool call: {plain:?}"
        );
        assert!(!plain.contains('\x1b'));
    }

    #[test]
    fn classify_prompt_response_rejects_dual_result_and_error() {
        let malformed = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"stopReason": "end_turn"},
            "error": {"code": -32800, "message": "cancelled"}
        });
        assert!(matches!(
            classify_prompt_response(&malformed),
            PromptOutcome::Indeterminate {
                code: "acp_protocol_error",
                ..
            }
        ));
    }

    #[test]
    fn escaped_quote_flood_splits_within_wire_budget_and_turn_start_sanitizer_spans_chunks() {
        let tr = AcpTranscript::new();
        let quotes = "\"".repeat(16_384);
        tr.push_assistant_chunk("t-q", &quotes);
        let (snap, _, _) = tr.snapshot_and_subscribe();
        assert!(snap.len() >= 2, "must split worst-case escaped quotes into multiple frames");
        let mut reassembled = String::new();
        for ev in &snap {
            assert!(
                encode_acp_attach_frame(ev).is_ok(),
                "every emitted event must pass encode_acp_attach_frame"
            );
            if let AcpAttachEvent::AssistantChunk { text, .. } = ev {
                reassembled.push_str(text);
            }
        }
        assert_eq!(reassembled, quotes);

        // Split OSC across TurnStart continuation chunks -> completely stripped in observe.
        let tr2 = AcpTranscript::new();
        tr2.push(AcpAttachEvent::TurnStart {
            seq: 0,
            turn_id: "t-split".into(),
            source: "enqueue".into(),
            text: "prefix \x1b]52;c;".into(),
            continuation: false,
            attachments: Vec::new(),
        });
        tr2.push(AcpAttachEvent::TurnStart {
            seq: 0,
            turn_id: "t-split".into(),
            source: "enqueue".into(),
            text: "ZXZpbA==\x07 suffix".into(),
            continuation: true,
            attachments: Vec::new(),
        });
        let plain = String::from_utf8_lossy(&tr2.render_plain_tail()).into_owned();
        assert!(plain.contains("prefix"));
        assert!(plain.contains("suffix"));
        assert!(!plain.contains("ZXZpbA=="));
        assert!(!plain.contains('\x1b'));
    }

    #[test]
    fn transcript_ring_snapshot_and_subscribe_are_ordered_and_sanitized_in_observe() {
        let tr = AcpTranscript::new();
        tr.push_turn_start("t1", "enqueue", "hello \x1b[31mworld\x1b[0m", Vec::new());
        tr.push_assistant_chunk("t1", "reply \x1b]52;c;abc\x07ok");
        tr.push_tool_call("t1", "c1", "read", "read\x1b[2Jfile", "completed", "");
        tr.push_turn_end("t1", "end_turn", "");
        let (snap, last_seq, mut rx) = tr.snapshot_and_subscribe();
        assert_eq!(snap.len(), 4);
        assert_eq!(last_seq, 4);
        tr.push_system_notice("info", "after-sub");
        let next = rx.try_recv().ok();
        assert_eq!(next.as_ref().map(AcpAttachEvent::seq), Some(5));

        let plain = String::from_utf8_lossy(&tr.render_plain_tail()).into_owned();
        assert!(!plain.contains('\x1b'), "raw ESC leaked in observe: {plain:?}");
        assert!(plain.contains("[enqueue] hello world"));
        assert!(plain.contains("[agent] reply ok"));
        assert!(plain.contains("[tool] readfile (completed)"));
    }

    #[test]
    fn turn_gate_rejects_unregistered_and_mismatched_rpc_cancellations() {
        let mut gate = StructuredTurnGate::default();
        assert!(!gate.request_cancel(3));
        gate.register(3);
        assert!(!gate.request_cancel(4));
        assert!(gate.request_cancel(3));
        assert!(gate.take_cancel(3));
        assert!(!gate.take_cancel(3));
        gate.unregister(3);
        assert!(!gate.request_cancel(3));
    }

    // Claim (CONF-009 P1-14 + P1-4): real `AcpSession` across generations reusing
    // exact `rpc_id == 3` rejects delayed generation-1 cancellation `(1, 3)` while
    // accepting generation-2 `(2, 4)` cancellation, routes events strictly via
    // `StructuredEventSink`, and makes repeated `stop()` idempotent after extinction.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn real_acp_session_rejects_delayed_gen1_cancel_on_reused_rpc_id_and_stop_is_idempotent()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::Builder::new().prefix("acp-real-gen-").tempdir_in("/tmp")?;
        let script = tmp.path().join("mock_gen.py");
        let child_log = tmp.path().join("child_events.log");
        std::fs::write(
            &script,
            format!(
                r#"import json, os, select, sys, time
LOG_PATH = {log_path:?}
def log_ev(entry):
    with open(LOG_PATH, "a", encoding="utf-8") as fh:
        fh.write(entry + "\n")
def send(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()

buf = b""
def read_line(timeout_s=None):
    global buf
    while True:
        nl = buf.find(b"\n")
        if nl != -1:
            line = buf[:nl].decode("utf-8").strip()
            buf = buf[nl + 1:]
            return line
        r, _, _ = select.select([0], [], [], timeout_s)
        if not r:
            return None
        chunk = os.read(0, 4096)
        if not chunk:
            if buf:
                line = buf.decode("utf-8").strip()
                buf = b""
                return line
            return ""
        buf += chunk

while True:
    line = read_line(None)
    if line == "":
        break
    if not line:
        continue
    msg = json.loads(line)
    m = msg.get("method", "")
    rid = msg.get("id")
    if m == "initialize":
        send({{"jsonrpc":"2.0","id":rid,"result":{{"protocolVersion":1,"agentCapabilities":{{"loadSession":True}}}}}})
    elif m == "session/new":
        send({{"jsonrpc":"2.0","id":rid,"result":{{"sessionId":"real-sid"}}}})
    elif m == "session/load":
        send({{"jsonrpc":"2.0","id":rid,"result":{{"sessionId":msg["params"]["sessionId"]}}}})
    elif m == "session/prompt":
        text = "".join(p.get("text","") for p in msg["params"]["prompt"])
        log_ev(f"prompt:{{rid}}:{{text}}")
        send({{"jsonrpc":"2.0","method":"session/update","params":{{"sessionId":"real-sid","update":{{"sessionUpdate":"agent_message_chunk","content":{{"type":"text","text":"chunk:"+text}}}}}}}})
        if text == "FAST":
            send({{"jsonrpc":"2.0","id":rid,"result":{{"stopReason":"end_turn"}}}})
        elif text == "SLOW_WAIT":
            deadline = time.time() + 0.35
            cancelled = False
            while time.time() < deadline:
                rem = max(0.01, deadline - time.time())
                next_line = read_line(min(0.03, rem))
                if next_line:
                    m2 = json.loads(next_line)
                    if m2.get("method") == "session/cancel":
                        log_ev(f"cancel:{{rid}}")
                        cancelled = True
                        break
            send({{"jsonrpc":"2.0","id":rid,"result":{{"stopReason":"cancelled" if cancelled else "end_turn"}}}})
"#,
                log_path = child_log.to_string_lossy()
            ),
        )?;

        struct VecSink(Mutex<Vec<StructuredEvent>>);
        impl StructuredEventSink for VecSink {
            fn emit(&self, ev: StructuredEvent) {
                lock(&self.0).push(ev);
            }
        }
        let sink = Arc::new(VecSink(Mutex::new(Vec::new())));
        let (_shut_tx, shut_rx) = watch::channel(false);
        let mk_spec = |gen_id: u64, resume: Option<String>| StructuredSpawnSpec {
            generation: gen_id,
            raw_cmd: format!("python3 -u {}", script.display()),
            workdir: tmp.path().to_path_buf(),
            execution: "real-gen-test".to_owned(),
            home_dir: None,
            self_token: None,
            resume_session_id: resume,
            fresh_session: false,
            sink: sink.clone(),
            on_log: Arc::new(|_| {}),
            on_permission_declined: Arc::new(|_| {}),
            register_candidate: Arc::new(|_| {}),
            host_shutdown: shut_rx.clone(),
            handshake_timeout: Duration::from_secs(5),
            cancel_grace: Duration::from_secs(3),
        };

        // Gen 1 allocates `rpc_id == 3` and finishes cleanly.
        let gen1 = start_acp_driver(mk_spec(1, None)).await?;
        let rpc1 = gen1.allocate_turn_seq();
        assert_eq!(rpc1, 3);
        gen1.register_turn(rpc1);
        let out1 = gen1
            .submit_turn(SubmitTurn {
                turn_id: "t-1-3".to_owned(),
                rpc_id: rpc1,
                origin: crate::structured::TurnOrigin::External,
                source: "enqueue".to_owned(),
                text: "FAST".to_owned(),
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
        assert_eq!(gen1.stop_graceful(Duration::from_secs(2)).await, CleanupStatus::Confirmed);
        // Repeated stop after confirmed extinction MUST be idempotent and never signal a reused PGID!
        assert_eq!(gen1.stop_graceful(Duration::from_secs(2)).await, CleanupStatus::Confirmed);
        assert_eq!(gen1.pause_group().ok(), Some(false));
        assert_eq!(gen1.resume_group().ok(), Some(false));

        // Gen 2 resumes and reuses EXACT `rpc_id == 3`!
        let gen2 = start_acp_driver(mk_spec(2, Some("real-sid".to_owned()))).await?;
        let rpc2 = gen2.allocate_turn_seq();
        assert_eq!(rpc2, 3, "gen2 production AcpSession must reuse rpc_id == 3");
        gen2.register_turn(rpc2);
        let gen2_bg = Arc::clone(&gen2);
        let delayed_cancel = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            // Delayed generation-1 cancel targeting reused `rpc_id == 3` MUST be rejected!
            gen2_bg.cancel_turn(1, 3)
        });
        let out2 = gen2
            .submit_turn(SubmitTurn {
                turn_id: "t-2-3".to_owned(),
                rpc_id: rpc2,
                origin: crate::structured::TurnOrigin::Human,
                source: "human".to_owned(),
                text: "SLOW_WAIT".to_owned(),
                images: Vec::new(),
            })
            .await;
        assert!(!delayed_cancel.await?, "delayed gen-1 cancel must return false");
        assert_eq!(
            out2,
            TurnOutcome::Completed {
                stop_reason: "end_turn".to_owned(),
                usage: None,
            },
            "gen2 turn on reused rpc_id == 3 must NOT be cancelled by delayed gen-1 cancel"
        );

        // Matching generation-2 cancel `(2, 4)` MUST cancel cleanly!
        let rpc3 = gen2.allocate_turn_seq();
        assert_eq!(rpc3, 4);
        gen2.register_turn(rpc3);
        let gen2_bg2 = Arc::clone(&gen2);
        let good_cancel = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            gen2_bg2.cancel_turn(2, 4)
        });
        let out3 = gen2
            .submit_turn(SubmitTurn {
                turn_id: "t-2-4".to_owned(),
                rpc_id: rpc3,
                origin: crate::structured::TurnOrigin::External,
                source: "enqueue".to_owned(),
                text: "SLOW_WAIT".to_owned(),
                images: Vec::new(),
            })
            .await;
        assert!(good_cancel.await?, "matching gen-2 cancel must be accepted");
        assert_eq!(out3, TurnOutcome::Cancelled);

        // Verify early cancellation (registered + cancelled BEFORE `submit_turn`)
        // transmits ordered `session/prompt` + `session/cancel` and receives
        // correlated child `Cancelled` (`HS-ACP-005`, `HS-ACP-007`)!
        let rpc4 = gen2.allocate_turn_seq();
        assert_eq!(rpc4, 5);
        gen2.register_turn(rpc4);
        assert!(gen2.cancel_turn(2, rpc4));
        let out4 = gen2
            .submit_turn(SubmitTurn {
                turn_id: "t-2-5".to_owned(),
                rpc_id: rpc4,
                origin: crate::structured::TurnOrigin::External,
                source: "enqueue".to_owned(),
                text: "SLOW_WAIT".to_owned(),
                images: Vec::new(),
            })
            .await;
        assert_eq!(out4, TurnOutcome::Cancelled);

        // Verify production actor emitted normalized `StructuredEvent::TextDelta`
        // specifically for `t-2-5` AND that the real child observed ordered
        // `prompt:5:SLOW_WAIT` followed by `cancel:5` (impossible under synthetic cancel)!
        assert!(lock(&sink.0).iter().any(|e| matches!(
            e,
            StructuredEvent::TextDelta { turn_id, text }
                if turn_id == "t-2-5" && text == "chunk:SLOW_WAIT"
        )));
        let observed = std::fs::read_to_string(&child_log)?;
        let lines: Vec<&str> = observed.lines().collect();
        let p5 = lines
            .iter()
            .position(|l| *l == "prompt:5:SLOW_WAIT")
            .ok_or("child must observe early-cancelled session/prompt id=5")?;
        let c5 = lines
            .iter()
            .position(|l| *l == "cancel:5")
            .ok_or("child must observe ordered session/cancel for id=5")?;
        assert!(p5 < c5, "prompt:5 must precede cancel:5: {lines:?}");
        assert_eq!(gen2.stop_graceful(Duration::from_secs(2)).await, CleanupStatus::Confirmed);
        Ok(())
    }

    #[tokio::test]
    async fn capabilities_staged_candidate_metering_and_set_model_fallback_end_to_end()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. Exact serialized wire bounds: 16,384 control chars (`\x01` -> `\u0001`, 6x!)
        //    in `ThoughtChunk`, oversized `AvailableCommands`, `ModelInfo`, and `ToolCall`.
        let tr = AcpTranscript::new();
        let ctrl_flood = "\x01".repeat(16_384);
        tr.push_thought_chunk("t-ctrl", &ctrl_flood);
        let huge_cmds: Vec<SlashCommand> = (0..100)
            .map(|i| SlashCommand {
                name: format!("cmd_{i}"),
                description: "\"".repeat(400),
                input_hint: "\"".repeat(200),
            })
            .collect();
        tr.push_available_commands(huge_cmds);
        let huge_models: Vec<ModelOption> = (0..64)
            .map(|i| ModelOption {
                id: format!("m-{i}"),
                name: "\"".repeat(200),
                description: "\"".repeat(300),
            })
            .collect();
        tr.push_model_info("m-0".to_owned(), huge_models, true);
        tr.push_tool_call(
            "t-ctrl",
            "tc-big",
            "execute",
            &"\"".repeat(800),
            "running",
            &"\"".repeat(800),
        );
        let (ev_snap, cap_snap, last_seq, _rx) = tr.snapshot_and_subscribe_with_caps();
        assert!(!ev_snap.is_empty());
        for ev in &ev_snap {
            assert!(
                encode_acp_attach_frame(ev).is_ok(),
                "every retained event must pass encode_acp_attach_frame"
            );
        }
        for pev in cap_snap.into_private_events(last_seq) {
            assert!(
                encode_acp_attach_frame(&pev).is_ok(),
                "every private capability snapshot must fit encode_acp_attach_frame"
            );
        }

        // 2. Authoritative turn metering reconciliation: streaming reports 10 tokens,
        //    final `Completed.usage` reports 12 -> session accumulates 12 (not 22!) and turns == 1;
        //    quota-only final usage preserves streamed token counts while explicit `0` overrides;
        //    and stale/uncorrelated turn_id usage NEVER bleeds into turn B!
        tr.record_turn_usage_stream(
            "t-1-1",
            TurnUsagePatch {
                input_tokens: Some(10),
                cached_tokens: Some(2),
                output_tokens: Some(4),
                quota_remaining_pct: Some(80),
                quota_reset_at: Some("2026-12-27T18:00:00Z".to_owned()),
            },
        );
        tr.commit_completed_turn_usage(
            "t-1-1",
            Some(TurnUsagePatch {
                input_tokens: Some(12),
                cached_tokens: Some(3),
                output_tokens: Some(6),
                quota_remaining_pct: None,
                quota_reset_at: None,
            }),
        );
        // Idle / mismatched turn usage MUST NOT bleed into `t-1-2`!
        tr.record_turn_usage_stream(
            "bg",
            TurnUsagePatch {
                input_tokens: Some(999),
                ..TurnUsagePatch::default()
            },
        );
        tr.record_turn_usage_stream(
            "t-1-stale",
            TurnUsagePatch {
                input_tokens: Some(888),
                ..TurnUsagePatch::default()
            },
        );
        tr.commit_completed_turn_usage("t-1-2", None);
        // Quota-only final usage MUST preserve streamed token counts (`DIR-259` P2-3)!
        tr.record_turn_usage_stream(
            "t-1-3",
            TurnUsagePatch {
                input_tokens: Some(10),
                output_tokens: Some(4),
                ..TurnUsagePatch::default()
            },
        );
        tr.commit_completed_turn_usage(
            "t-1-3",
            Some(TurnUsagePatch {
                quota_remaining_pct: Some(75),
                ..TurnUsagePatch::default()
            }),
        );
        let (_, cap_after, _, _) = tr.snapshot_and_subscribe_with_caps();
        assert_eq!(cap_after.session_usage.turns, 3);
        assert_eq!(cap_after.session_usage.input_tokens, 22);
        assert_eq!(cap_after.session_usage.cached_tokens, 3);
        assert_eq!(cap_after.session_usage.output_tokens, 10);
        assert_eq!(cap_after.session_usage.quota_remaining_pct, Some(75));
        assert_eq!(cap_after.session_usage.quota_reset_at, "2026-12-27T18:00:00Z");

        // 3. StagedCandidateSink isolation: late failed-load notifications tagged with
        //    stale session ID dropped by `retain_session_staged`; empty-capability
        //    replacement retains reset events & emits authoritative empty snapshots!
        let live_tr = Arc::new(AcpTranscript::new());
        live_tr.push_model_info("stale-old-model".to_owned(), vec![], true);
        live_tr.push_available_commands(vec![SlashCommand {
            name: "old_cmd".to_owned(),
            description: String::new(),
            input_hint: String::new(),
        }]);
        let staged = StagedCandidateSink::new();
        staged.emit_for_session(
            Some("failed-load-sid"),
            StructuredEvent::ModelChanged {
                current_model: "failed-load-model".to_owned(),
                available_models: vec![],
            },
        );
        staged.emit_for_session(
            Some("fresh-sid"),
            StructuredEvent::ModelChanged {
                current_model: "fresh-new-model".to_owned(),
                available_models: vec![ModelOption {
                    id: "fresh-new-model".to_owned(),
                    name: "Fresh".to_owned(),
                    description: String::new(),
                }],
            },
        );
        staged.retain_session_staged("fresh-sid");
        assert_eq!(live_tr.current_model(), "stale-old-model");
        staged.publish(Arc::clone(&live_tr), 1, false);
        assert_eq!(live_tr.current_model(), "fresh-new-model");
        // Empty-capability replacement resets both ring & private snapshots cleanly!
        let empty_staged = StagedCandidateSink::new();
        empty_staged.publish(Arc::clone(&live_tr), 2, false);
        // Generation-1 late invalidation MUST NOT wipe generation-2 published model!
        live_tr.push_model_info("gen2-model".to_owned(), vec![], true);
        assert!(
            !live_tr.invalidate_current_model_for_gen(1),
            "gen-1 invalidation must be rejected after gen-2 promotion"
        );
        assert_eq!(live_tr.current_model(), "gen2-model");
        let empty_staged2 = StagedCandidateSink::new();
        empty_staged2.publish(Arc::clone(&live_tr), 3, false);
        let (rep_evs, rep_caps, rep_seq, _) = live_tr.snapshot_and_subscribe_with_caps();
        assert!(rep_caps.current_model.is_empty());
        assert!(rep_caps.available_commands.is_empty());
        assert!(rep_evs.iter().rev().take(2).any(|e| matches!(
            e,
            AcpAttachEvent::ModelInfo { current_model, available_models, .. }
                if current_model.is_empty() && available_models.is_empty()
        )));
        let priv_evs = rep_caps.into_private_events(rep_seq);
        assert!(priv_evs.iter().any(|e| matches!(
            e,
            AcpAttachEvent::AvailableCommands { commands, .. } if commands.is_empty()
        )));
        assert!(priv_evs.iter().any(|e| matches!(
            e,
            AcpAttachEvent::ModelInfo { current_model, available_models, .. }
                if current_model.is_empty() && available_models.is_empty()
        )));

        // 3b. Untagged & foreign-session capability updates during `session/new` WITHOUT
        //     any valid overwrite MUST be discarded (zero leakage)!
        let dir = tempfile::Builder::new().prefix("acp-caps-").tempdir_in("/tmp")?;
        let leak_script = dir.path().join("mock_leak_filter.py");
        std::fs::write(
            &leak_script,
            r#"import json, sys
sid = "clean-sid-2"
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    m = msg.get("method", "")
    rid = msg.get("id")
    if m == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":True}}}) + "\n")
        sys.stdout.flush()
    elif m == "session/load":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"error":{"code":-32004,"message":"session not found"}}) + "\n")
        sys.stdout.flush()
    elif m == "session/new":
        # Send BOTH a foreign-SID command update AND an untagged config_option_update
        # with NO valid replacement update: BOTH must be dropped!
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"old-missing-sid","update":{"sessionUpdate":"available_commands_update","availableCommands":[{"name":"late_foreign_cmd"}]}}}) + "\n")
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"config_option_update","configOptions":[{"id":"rogue_cfg","category":"model","currentValue":"rogue-model","options":[{"value":"rogue-model"}]}]}}}) + "\n")
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"sessionId":sid}}) + "\n")
        sys.stdout.flush()
"#,
        )?;
        let leak_staged = StagedCandidateSink::new();
        let (_s1_tx, s1_rx) = watch::channel(false);
        let leak_drv = start_acp_driver(StructuredSpawnSpec {
            generation: 1,
            raw_cmd: format!("python3 -u {}", leak_script.display()),
            workdir: dir.path().to_path_buf(),
            execution: "leak-filter".to_owned(),
            home_dir: None,
            self_token: None,
            resume_session_id: Some("old-missing-sid".to_owned()),
            fresh_session: false,
            sink: leak_staged.clone(),
            on_log: Arc::new(|_| {}),
            on_permission_declined: Arc::new(|_| {}),
            register_candidate: Arc::new(|_| {}),
            host_shutdown: s1_rx,
            handshake_timeout: Duration::from_secs(5),
            cancel_grace: Duration::from_secs(2),
        })
        .await?;
        let leak_live = Arc::new(AcpTranscript::new());
        leak_staged.publish(Arc::clone(&leak_live), 1, leak_drv.supports_images());
        let (_, leak_caps, _, _) = leak_live.snapshot_and_subscribe_with_caps();
        assert!(
            leak_caps.available_commands.is_empty(),
            "foreign-SID command update must be dropped with no valid overwrite: {:?}",
            leak_caps.available_commands
        );
        assert!(
            leak_caps.current_model.is_empty(),
            "untagged config_option_update must be dropped with no valid overwrite: {:?}",
            leak_caps.current_model
        );
        assert_eq!(leak_drv.stop_graceful(Duration::from_secs(2)).await, CleanupStatus::Confirmed);

        // 4. Real subprocess ACP driver test: handshake `configOptions` (custom id `"llm_model"`
        //    plus an overlong 129-byte model ID that MUST be dropped, NOT prefix-truncated!),
        //    `available_commands_update`, `agent_thought_chunk`, `usage` extraction on prompt reply
        //    (including explicit all-zero final usage overriding streamed usage!),
        //    `session/set_model` -> `-32601` fallback to `session/set_config_option` (`configId: "llm_model"`),
        //    category-less configOptions mismatch, top-level `currentValue` mismatch, and non-fatal `-32602`!
        let script = dir.path().join("mock_caps.py");
        std::fs::write(
            &script,
            r#"import json, sys
sid = "caps-sid-1"
overlong = "m" * 129
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    m = msg.get("method", "")
    rid = msg.get("id")
    p = msg.get("params") or {}
    if m == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":True}}}) + "\n")
        sys.stdout.flush()
    elif m == "session/load":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","method":"session/update","params":{"sessionId":p.get("sessionId"),"update":{"sessionUpdate":"available_commands_update","availableCommands":[{"name":"stale_cmd","description":"must be discarded"}]}}}) + "\n")
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"error":{"code":-32004,"message":"session not found"}}) + "\n")
        sys.stdout.flush()
    elif m == "session/new":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","method":"session/update","params":{"sessionId":sid,"update":{"sessionUpdate":"available_commands_update","availableCommands":[{"name":"compact","description":"Compact context"}]}}}) + "\n")
        sys.stdout.write(json.dumps({
            "jsonrpc":"2.0","id":rid,"result":{
                "sessionId": sid,
                "configOptions":[{
                    "id":"llm_model","category":"model","currentValue":"model-a",
                    "options":[
                        {"value":"model-a","name":"Model A"},
                        {"value":"model-b","name":"Model B"},
                        {"value":overlong,"name":"Too Long"}
                    ]
                }]
            }
        }) + "\n")
        sys.stdout.flush()
    elif m == "session/set_model":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"error":{"code":-32601,"message":"Method not found"}}) + "\n")
        sys.stdout.flush()
    elif m == "session/set_config_option":
        if p.get("configId") == "llm_model" and p.get("value") == "model-b":
            # Omit `category: "model"` to prove target_cfg_id matching works!
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"configOptions":[{"id":"llm_model","currentValue":"model-b","options":[{"value":"model-a","name":"Model A"},{"value":"model-b","name":"Model B"}]}]}}) + "\n")
        elif p.get("configId") == "llm_model" and p.get("value") == "model-mismatch-nocat":
            # Category-less mismatch MUST be caught via `pending.fallback_config_id`!
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"configOptions":[{"id":"llm_model","currentValue":"model-b"}]}}) + "\n")
        elif p.get("configId") == "llm_model" and p.get("value") == "model-mismatch-top":
            # Top-level `currentValue` mismatch MUST also be caught!
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"currentValue":"model-b"}}) + "\n")
        elif p.get("configId") == "llm_model" and p.get("value") == "model-mixed-avail":
            # P1-1: populated `models.availableModels` MUST NOT discard `configOptions.currentValue`!
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"models":{"availableModels":[{"modelId":"model-mixed-avail"}]},"configOptions":[{"id":"llm_model","currentValue":"model-a"}]}}) + "\n")
        elif p.get("configId") == "llm_model" and p.get("value") == "model-contradict":
            # P1-1: contradictory authoritative values MUST be rejected and clear active model!
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"models":{"currentModelId":"model-contradict"},"configOptions":[{"id":"llm_model","currentValue":"model-a"}]}}) + "\n")
        elif p.get("configId") == "llm_model" and p.get("value") == "model-pad":
            # P2-4: trailing whitespace MUST NOT be trimmed into a matching ID!
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"configOptions":[{"id":"llm_model","currentValue":"model-pad "}]}}) + "\n")
        else:
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"error":{"code":-32602,"message":"unknown model"}}) + "\n")
        sys.stdout.flush()
    elif m == "session/prompt":
        txt = "".join(b.get("text","") for b in (p.get("prompt") or []) if isinstance(b, dict))
        if txt == "zero-refusal":
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","method":"session/update","params":{"sessionId":sid,"update":{"sessionUpdate":"usage_update","usage":{"inputTokens":10,"outputTokens":2}}}}) + "\n")
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"stopReason":"refusal","usage":{"inputTokens":0,"outputTokens":0}}}) + "\n")
        elif txt == "quota-only":
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","method":"session/update","params":{"sessionId":sid,"update":{"sessionUpdate":"usage_update","usage":{"inputTokens":10,"outputTokens":4}}}}) + "\n")
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"stopReason":"end_turn","usage":{"quotaRemainingPct":80}}}) + "\n")
        else:
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","method":"session/update","params":{"sessionId":sid,"update":{"sessionUpdate":"agent_thought_chunk","content":{"type":"text","text":"thinking step"}}}}) + "\n")
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","method":"session/update","params":{"sessionId":sid,"update":{"sessionUpdate":"usage_update","usage":{"inputTokens":10,"outputTokens":2}}}}) + "\n")
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","method":"session/update","params":{"sessionId":sid,"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"done"}}}}) + "\n")
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"stopReason":"end_turn","usage":{"inputTokens":15,"cachedReadTokens":5,"outputTokens":7}}}) + "\n")
        sys.stdout.flush()
"#,
        )?;
        let staged_sub = StagedCandidateSink::new();
        let (_shut_tx, shut_rx) = watch::channel(false);
        let drv = start_acp_driver(StructuredSpawnSpec {
            generation: 1,
            raw_cmd: format!("python3 -u {}", script.display()),
            workdir: dir.path().to_path_buf(),
            execution: "caps-test".to_owned(),
            home_dir: None,
            self_token: None,
            resume_session_id: Some("old-missing-sid".to_owned()),
            fresh_session: false,
            sink: staged_sub.clone(),
            on_log: Arc::new(|_| {}),
            on_permission_declined: Arc::new(|_| {}),
            register_candidate: Arc::new(|_| {}),
            host_shutdown: shut_rx,
            handshake_timeout: Duration::from_secs(5),
            cancel_grace: Duration::from_secs(2),
        })
        .await?;
        let live_sub = Arc::new(AcpTranscript::new());
        staged_sub.publish(Arc::clone(&live_sub), 1, drv.supports_images());
        let (_, caps1, _, _) = live_sub.snapshot_and_subscribe_with_caps();
        assert_eq!(caps1.current_model, "model-a");
        assert_eq!(
            caps1.available_models.len(),
            2,
            "129-byte overlong model ID MUST be dropped, never prefix-truncated: {:?}",
            caps1.available_models
        );
        assert_eq!(caps1.available_commands.len(), 1);
        assert_eq!(
            caps1.available_commands[0].name, "compact",
            "stale failed-load command MUST be discarded before fallback"
        );

        let switched = drv.set_model("model-b".to_owned()).await?;
        assert_eq!(switched, "model-b");
        assert_eq!(live_sub.current_model(), "model-b");

        let bad_err = drv
            .set_model("does-not-exist".to_owned())
            .await
            .err()
            .ok_or("unknown model must fail")?;
        assert_eq!(bad_err.code(), "acp_rpc_error");
        assert!(drv.is_alive(), "non-fatal RPC error must keep ACP session alive");

        // Category-less configOptions mismatch AND top-level `currentValue` mismatch MUST BOTH fail!
        let mm_nocat = drv
            .set_model("model-mismatch-nocat".to_owned())
            .await
            .err()
            .ok_or("category-less mismatched currentValue must fail reconciliation")?;
        assert_eq!(mm_nocat.code(), "acp_rpc_error");
        assert_eq!(live_sub.current_model(), "model-b");
        let mm_top = drv
            .set_model("model-mismatch-top".to_owned())
            .await
            .err()
            .ok_or("top-level mismatched currentValue must fail reconciliation")?;
        assert_eq!(mm_top.code(), "acp_rpc_error");
        assert_eq!(live_sub.current_model(), "model-b");

        // P1-1: populated `models.availableModels` alongside mismatched `configOptions.currentValue`
        // MUST reject the requested model and reconcile to `model-a`!
        let mm_mixed = drv
            .set_model("model-mixed-avail".to_owned())
            .await
            .err()
            .ok_or("mixed availableModels + mismatched configOptions.currentValue must fail")?;
        assert_eq!(mm_mixed.code(), "acp_rpc_error");
        assert_eq!(live_sub.current_model(), "model-a");

        // P1-1: contradictory authoritative values MUST fail and clear active model to unresolved!
        let mm_contra = drv
            .set_model("model-contradict".to_owned())
            .await
            .err()
            .ok_or("contradictory models.currentModelId vs configOptions.currentValue must fail")?;
        assert_eq!(mm_contra.code(), "acp_rpc_error");
        assert_eq!(live_sub.current_model(), "");

        // Re-select `model-b` cleanly, then prove P2-4: whitespace-padded `"model-pad "`
        // MUST NOT trim to `"model-pad"` and MUST fail as unresolved!
        assert_eq!(drv.set_model("model-b".to_owned()).await?, "model-b");
        let mm_pad = drv
            .set_model("model-pad".to_owned())
            .await
            .err()
            .ok_or("whitespace-padded currentValue must fail without trimming")?;
        assert_eq!(mm_pad.code(), "acp_rpc_error");
        assert_eq!(live_sub.current_model(), "");
        assert_eq!(drv.set_model("model-b".to_owned()).await?, "model-b");

        let rpc = drv.allocate_turn_seq();
        drv.register_turn(rpc);
        let out = drv
            .submit_turn(SubmitTurn {
                turn_id: "t-1-caps".to_owned(),
                rpc_id: rpc,
                origin: crate::structured::TurnOrigin::Human,
                source: "human".to_owned(),
                text: "hi".to_owned(),
                images: Vec::new(),
            })
            .await;
        match out {
            TurnOutcome::Completed { stop_reason, usage } => {
                assert_eq!(stop_reason, "end_turn");
                let u = usage.ok_or("expected authoritative usage in Completed")?;
                assert_eq!(
                    (u.input_tokens, u.cached_tokens, u.output_tokens),
                    (Some(15), Some(5), Some(7))
                );
                live_sub.commit_completed_turn_usage("t-1-caps", Some(u));
            }
            other => return Err(format!("unexpected turn outcome: {other:?}").into()),
        }
        // Explicit all-zero final usage on `refusal` MUST override earlier streamed 10 tokens!
        let rpc_zero = drv.allocate_turn_seq();
        drv.register_turn(rpc_zero);
        let out_zero = drv
            .submit_turn(SubmitTurn {
                turn_id: "t-1-zero".to_owned(),
                rpc_id: rpc_zero,
                origin: crate::structured::TurnOrigin::Human,
                source: "human".to_owned(),
                text: "zero-refusal".to_owned(),
                images: Vec::new(),
            })
            .await;
        match out_zero {
            TurnOutcome::Completed { stop_reason, usage } => {
                assert_eq!(stop_reason, "refusal");
                let u = usage.ok_or("explicit zero usage must be preserved as Some(0,0)")?;
                assert_eq!(
                    (u.input_tokens, u.cached_tokens, u.output_tokens),
                    (Some(0), None, Some(0))
                );
                live_sub.commit_completed_turn_usage("t-1-zero", Some(u));
            }
            other => return Err(format!("unexpected zero-refusal outcome: {other:?}").into()),
        }
        // P2-3: quota-only final usage MUST preserve earlier streamed (10, 4) tokens!
        let rpc_quota = drv.allocate_turn_seq();
        drv.register_turn(rpc_quota);
        let out_quota = drv
            .submit_turn(SubmitTurn {
                turn_id: "t-1-quota".to_owned(),
                rpc_id: rpc_quota,
                origin: crate::structured::TurnOrigin::Human,
                source: "human".to_owned(),
                text: "quota-only".to_owned(),
                images: Vec::new(),
            })
            .await;
        match out_quota {
            TurnOutcome::Completed { stop_reason, usage } => {
                assert_eq!(stop_reason, "end_turn");
                let u = usage.ok_or("quota-only usage must be preserved")?;
                assert_eq!(
                    (u.input_tokens, u.output_tokens, u.quota_remaining_pct),
                    (None, None, Some(80))
                );
                live_sub.commit_completed_turn_usage("t-1-quota", Some(u));
            }
            other => return Err(format!("unexpected quota-only outcome: {other:?}").into()),
        }
        let (evs, caps2, _, _) = live_sub.snapshot_and_subscribe_with_caps();
        assert!(
            evs.iter()
                .any(|e| matches!(e, AcpAttachEvent::ThoughtChunk { text, .. } if text == "thinking step"))
        );
        assert_eq!(caps2.session_usage.turns, 3);
        assert_eq!(
            caps2.session_usage.input_tokens, 25,
            "15 + 0 (refusal) + 10 (preserved streamed on quota-only) = 25"
        );
        assert_eq!(caps2.session_usage.cached_tokens, 5);
        assert_eq!(
            caps2.session_usage.output_tokens, 11,
            "7 + 0 (refusal) + 4 (preserved streamed on quota-only) = 11"
        );
        assert_eq!(caps2.session_usage.quota_remaining_pct, Some(80));

        assert_eq!(drv.stop_graceful(Duration::from_secs(2)).await, CleanupStatus::Confirmed);
        Ok(())
    }

    #[tokio::test]
    async fn set_model_timeout_pauses_while_frozen_and_marks_dead_before_reply()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::Builder::new().prefix("acp-sm-freeze-").tempdir_in("/tmp")?;
        let script = dir.path().join("mock_hang_set_model.py");
        std::fs::write(
            &script,
            r#"import json, sys, time
sid = "sm-freeze-sid"
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    m = msg.get("method", "")
    rid = msg.get("id")
    if m == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":False}}}) + "\n")
        sys.stdout.flush()
    elif m == "session/new":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"sessionId":sid}}) + "\n")
        sys.stdout.flush()
    elif m == "session/set_model":
        # Deliberately never reply so freeze-aware timeout governs resolution.
        time.sleep(60)
"#,
        )?;
        let staged = StagedCandidateSink::new();
        let (_shut_tx, shut_rx) = watch::channel(false);
        let drv = start_acp_driver(StructuredSpawnSpec {
            generation: 1,
            raw_cmd: format!("python3 -u {}", script.display()),
            workdir: dir.path().to_path_buf(),
            execution: "sm-freeze-test".to_owned(),
            home_dir: None,
            self_token: None,
            resume_session_id: None,
            fresh_session: true,
            sink: staged,
            on_log: Arc::new(|_| {}),
            on_permission_declined: Arc::new(|_| {}),
            register_candidate: Arc::new(|_| {}),
            host_shutdown: shut_rx,
            handshake_timeout: Duration::from_secs(5),
            cancel_grace: Duration::from_secs(2),
        })
        .await?;

        let drv_call = Arc::clone(&drv);
        let mut handle = tokio::spawn(async move { drv_call.set_model("hang-model".to_owned()).await });
        // Give the actor a short moment to dispatch `session/set_model` and arm the deadline.
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(drv.pause_group()?, "pause_group must succeed while live");

        // Remain frozen past the full `ACP_SET_MODEL_TIMEOUT` (5s): timeout MUST NOT fire!
        tokio::time::sleep(ACP_SET_MODEL_TIMEOUT + Duration::from_millis(400)).await;
        assert!(
            !handle.is_finished(),
            "set_model timeout must stay paused while session group is frozen"
        );
        assert!(drv.is_alive(), "frozen session must remain alive while deadline is paused");

        // Unfreeze and verify timeout fires cleanly with `is_alive() == false` BEFORE resolution.
        assert!(drv.resume_group()?, "resume_group must succeed while live");
        let res = tokio::time::timeout(
            ACP_SET_MODEL_TIMEOUT + Duration::from_secs(3),
            &mut handle,
        )
        .await??;
        let err = res.err().ok_or("hanging set_model must fail with acp_rpc_timeout")?;
        assert_eq!(err.code(), "acp_rpc_timeout");
        assert!(
            !drv.is_alive(),
            "is_alive() must already be false before set_model timeout resolves"
        );
        assert_eq!(drv.stop_graceful(Duration::from_secs(2)).await, CleanupStatus::Confirmed);
        Ok(())
    }

    #[test]
    fn dir264_conflict_aware_model_extraction_and_monotonic_queue_snapshot()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. Conflicting `modelId` vs `currentModelId` and present non-string fields -> Invalid!
        let conflict_top: Value =
            serde_json::from_str(r#"{"modelId":"m-a","currentModelId":"m-b"}"#)?;
        let conflict_top_obj = conflict_top.as_object().ok_or("expected JSON object")?;
        assert_eq!(
            resolve_raw_model_fields(&[
                extract_raw_model_field(conflict_top_obj, "modelId"),
                extract_raw_model_field(conflict_top_obj, "currentModelId"),
            ]),
            RawModelField::Invalid
        );
        let non_string: Value = serde_json::from_str(r#"{"modelId":123}"#)?;
        let non_string_obj = non_string.as_object().ok_or("expected JSON object")?;
        assert_eq!(
            extract_raw_model_field(non_string_obj, "modelId"),
            RawModelField::Invalid
        );

        // 2. Conflicting `configOptions` vs `config_options` and `currentValue` vs `current_value` -> Invalid!
        let conflict_cfg: Value = serde_json::from_str(
            r#"{
                "configOptions": [{"category":"model","currentValue":"m-1"}],
                "config_options": [{"category":"model","current_value":"m-2"}]
            }"#,
        )?;
        assert_eq!(
            extract_session_model_metadata(&conflict_cfg, None).map(|(f, _, _)| f),
            Some(RawModelField::Invalid)
        );
        let conflict_val: Value = serde_json::from_str(
            r#"{
                "configOptions": [{"category":"model","currentValue":"m-1","current_value":"m-2"}]
            }"#,
        )?;
        assert_eq!(
            extract_session_model_metadata(&conflict_val, None).map(|(f, _, _)| f),
            Some(RawModelField::Invalid)
        );
        let non_str_val: Value = serde_json::from_str(
            r#"{
                "configOptions": [{"category":"model","currentValue":42}]
            }"#,
        )?;
        assert_eq!(
            extract_session_model_metadata(&non_str_val, None).map(|(f, _, _)| f),
            Some(RawModelField::Invalid)
        );
        // Same value on both aliases -> Valid!
        let agreed: Value = serde_json::from_str(
            r#"{
                "models": {"currentModelId":"m-ok","current_model_id":"m-ok"},
                "configOptions": [{"category":"model","currentValue":"m-ok","current_value":"m-ok"}]
            }"#,
        )?;
        assert_eq!(
            extract_session_model_metadata(&agreed, None).map(|(f, _, _)| f),
            Some(RawModelField::Valid("m-ok".to_owned()))
        );

        // 2b. TWO conflicting model entries inside ONE `configOptions` array -> Invalid (`DIR-264` Gate-2 P1)!
        let dup_model_entries: Value = serde_json::from_str(
            r#"{
                "configOptions": [
                    {"id":"model","category":"model","currentValue":"m-1"},
                    {"id":"model_alt","category":"model","currentValue":"m-2"}
                ]
            }"#,
        )?;
        assert_eq!(
            extract_session_model_metadata(&dup_model_entries, None).map(|(f, _, _)| f),
            Some(RawModelField::Invalid)
        );
        // 2c. Uncategorized `id:"model"` vs `id:"current_model"` AND learned custom config ID -> Invalid!
        let alias_conflict: Value = serde_json::from_str(
            r#"{
                "configOptions": [
                    {"id":"model","currentValue":"A"},
                    {"id":"current_model","currentValue":"B"}
                ]
            }"#,
        )?;
        assert_eq!(
            extract_session_model_metadata(&alias_conflict, None).map(|(f, _, _)| f),
            Some(RawModelField::Invalid)
        );
        let learned_conflict: Value = serde_json::from_str(
            r#"{
                "configOptions": [
                    {"id":"llm_slot","currentValue":"A"},
                    {"id":"model","currentValue":"B"}
                ]
            }"#,
        )?;
        assert_eq!(
            extract_session_model_metadata(&learned_conflict, Some("llm_slot")).map(|(f, _, _)| f),
            Some(RawModelField::Invalid)
        );

        // 2d. Cross-array custom-ID conflict (`configOptions` discovers `llm_slot` via
        //     `category:"model"`, `config_options` carries contradictory `llm_slot` without category) -> Invalid!
        let cross_array_conflict: Value = serde_json::from_str(
            r#"{
                "configOptions": [{"id":"llm_slot","category":"model","currentValue":"A"}],
                "config_options": [{"id":"llm_slot","currentValue":"B"}]
            }"#,
        )?;
        assert_eq!(
            extract_session_model_metadata(&cross_array_conflict, None).map(|(f, _, _)| f),
            Some(RawModelField::Invalid)
        );

        // 3. Staged handshake publication preserves explicit `ModelInvalidated` even
        //    after saturating the 128-event generic staging buffer AND preserves
        //    per-session staged models even when a late stale-session model arrives AFTER
        //    the fresh session's model (`DIR-264` Gate-2 P1)!
        let tr = Arc::new(AcpTranscript::new());
        tr.push_model_info("m-prev".to_owned(), Vec::new(), true);
        let staged = StagedCandidateSink::new();
        staged.emit_for_session(
            Some("sid-inv"),
            StructuredEvent::ModelChanged {
                current_model: "m-good".to_owned(),
                available_models: Vec::new(),
            },
        );
        for i in 0..(ACP_MAX_STAGED_EVENTS + 16) {
            staged.emit_for_session(
                Some("sid-inv"),
                StructuredEvent::AvailableCommands {
                    commands: vec![SlashCommand {
                        name: format!("c{i}"),
                        description: String::new(),
                        input_hint: String::new(),
                    }],
                },
            );
        }
        staged.emit_for_session(
            Some("sid-inv"),
            StructuredEvent::ModelInvalidated {
                available_models: Vec::new(),
            },
        );
        staged.publish(Arc::clone(&tr), 2, false);
        assert_eq!(
            tr.current_model(),
            "",
            "staged ModelInvalidated must survive 128-event staging saturation and clear current_model"
        );
        // Reversed cross-session notification order: fresh session arrives FIRST,
        // late failed-load session arrives SECOND -> `retain_session_staged` MUST keep fresh!
        let staged_x = StagedCandidateSink::new();
        staged_x.emit_for_session(
            Some("fresh-sid"),
            StructuredEvent::ModelChanged {
                current_model: "fresh-model-keep".to_owned(),
                available_models: Vec::new(),
            },
        );
        staged_x.emit_for_session(
            Some("failed-load-sid"),
            StructuredEvent::ModelChanged {
                current_model: "stale-failed-model".to_owned(),
                available_models: Vec::new(),
            },
        );
        staged_x.retain_session_staged("fresh-sid");
        staged_x.publish(Arc::clone(&tr), 3, false);
        assert_eq!(
            tr.current_model(),
            "fresh-model-keep",
            "late cross-session model must not clobber fresh session staged model"
        );

        // 3a. Foreign-session staging overflow (>16 distinct foreign sessions):
        //     deterministic fail-closed invalidation instead of retaining stale prior-gen model!
        let staged_ovf = StagedCandidateSink::new();
        staged_ovf.emit_for_session(
            Some("selected-sid"),
            StructuredEvent::ModelChanged {
                current_model: "evicted-model".to_owned(),
                available_models: Vec::new(),
            },
        );
        for idx in 0..ACP_MAX_STAGED_MODEL_SESSIONS {
            staged_ovf.emit_for_session(
                Some(&format!("foreign-sid-{idx}")),
                StructuredEvent::ModelChanged {
                    current_model: format!("foreign-m-{idx}"),
                    available_models: Vec::new(),
                },
            );
        }
        staged_ovf.retain_session_staged("selected-sid");
        staged_ovf.publish(Arc::clone(&tr), 4, false);
        assert_eq!(
            tr.current_model(),
            "",
            "staging overflow evicting selected session must fail closed (clear stale model)"
        );

        // 3b. `recover_from_lag_and_resubscribe` strictly honors `last_seen_seq` AND
        //     broadcast-only ordinal (private ACK seq allocations MUST NOT inflate omitted count!):
        let lag_tr = AcpTranscript::new();
        lag_tr.push_assistant_chunk("t-1", "already-delivered");
        let (_, cap_v1, v1_seq, _) = lag_tr.snapshot_and_subscribe_with_caps();
        let _priv_ack_seq = lag_tr.next_private_seq();
        for i in 0..513usize {
            lag_tr.push_thought_chunk("t-1", &format!("v2-only-thought-{i}"));
        }
        let (rec_v1, wm_v1, ord_v1, omitted_v1, _rx_v1) = lag_tr.recover_from_lag_and_resubscribe(
            v1_seq,
            cap_v1.broadcast_ordinal,
            |ev| !matches!(ev, AcpAttachEvent::ThoughtChunk { .. }),
        );
        assert!(
            rec_v1.is_none(),
            "must NOT re-deliver already-delivered v1 chunk at seq {v1_seq}"
        );
        assert_eq!(omitted_v1, 513, "private seq allocation must not inflate omitted count");
        let _priv_ack_seq2 = lag_tr.next_private_seq();
        for i in 0..513usize {
            lag_tr.push_assistant_chunk("t-1", &format!("vis-{i}"));
        }
        let (rec_vis, wm_vis, _ord_vis, omitted_vis, _rx_vis) =
            lag_tr.recover_from_lag_and_resubscribe(wm_v1, ord_v1, |_| true);
        assert_eq!(
            rec_vis.as_ref().map(AcpAttachEvent::seq),
            Some(wm_vis),
            "must recover strictly newer tail event"
        );
        assert_eq!(
            omitted_vis, 512,
            "513 visible chunks after private seq allocation with 1 recovered must account for exact 512 omitted"
        );

        // 3c. Paired versioned `Status` + `QueueSnapshot` freshness ordering (`DIR-264` Gate-2 P2):
        //     delayed Busy status at stale version 5 arriving after Idle version 6 drops BOTH!
        let ord_tr = AcpTranscript::new();
        let (_, _, _, mut ord_rx) = ord_tr.snapshot_and_subscribe_with_caps();
        ord_tr.push_versioned_status_and_queue_snapshot(
            Some((WireInputState::Idle, 0, "sid-ord", "ready fence=open")),
            6,
            0,
            Vec::new(),
            String::new(),
            0,
        );
        ord_tr.push_versioned_status_and_queue_snapshot(
            Some((WireInputState::Busy, 1, "sid-ord", "busy fence=open")),
            5,
            1,
            Vec::new(),
            "h-stale".to_owned(),
            1,
        );
        let mut ord_events = Vec::new();
        while let Ok(ev) = ord_rx.try_recv() {
            ord_events.push(ev);
        }
        assert_eq!(
            ord_events.len(),
            2,
            "stale version 5 pair must drop BOTH Status and QueueSnapshot: {ord_events:?}"
        );
        assert!(matches!(
            &ord_events[0],
            AcpAttachEvent::Status {
                input_state: WireInputState::Idle,
                queued: 0,
                ..
            }
        ));
        assert!(matches!(
            &ord_events[1],
            AcpAttachEvent::QueueSnapshot {
                version: 6,
                total_queued: 0,
                ..
            }
        ));

        // 4. `AcpTranscript::push_queue_snapshot` enforces monotonic versioning (drops stale snapshots!).
        let (_, _, _, mut rx) = tr.snapshot_and_subscribe_with_caps();
        tr.push_queue_snapshot(3, 1, Vec::new(), "h-1".to_owned(), 1);
        tr.push_queue_snapshot(2, 9, Vec::new(), "stale".to_owned(), 9);
        tr.push_queue_snapshot(3, 9, Vec::new(), "dup".to_owned(), 9);
        tr.push_queue_snapshot(4, 0, Vec::new(), String::new(), 0);
        let mut versions = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            if let AcpAttachEvent::QueueSnapshot { version, .. } = ev {
                versions.push(version);
            }
        }
        assert_eq!(versions, vec![3, 4]);
        Ok(())
    }

    #[test]
    fn hs_acp_013_image_capability_parser_and_replay_scanner() {
        let log: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(|_| {});
        assert!(parse_prompt_image_capability(
            &json!({"agentCapabilities": {"promptCapabilities": {"image": true}}}),
            "s",
            &log
        ));
        assert!(parse_prompt_image_capability(
            &json!({"agentCapabilities": {"promptCapabilities": {"image": {}}}}),
            "s",
            &log
        ));
        assert!(parse_prompt_image_capability(
            &json!({"agentCapabilities": {"prompt_capabilities": {"image": true}}}),
            "s",
            &log
        ));
        // Non-empty object, wrong types, and contradictory camel/snake MUST fail closed to false
        for bad in [
            json!({"agentCapabilities": {"promptCapabilities": {"image": false}}}),
            json!({"agentCapabilities": {"promptCapabilities": {"image": {"maxSize": 100}}}}),
            json!({"agentCapabilities": {"promptCapabilities": {"image": "true"}}}),
            json!({"agentCapabilities": {"promptCapabilities": {"image": 1}}}),
            json!({"agentCapabilities": {"promptCapabilities": {"image": true}, "prompt_capabilities": {"image": false}}}),
            json!({"agentCapabilities": {}}),
        ] {
            assert!(
                !parse_prompt_image_capability(&bad, "s", &log),
                "expected false for {bad}"
            );
        }

        // JsonTopLevelScanner (P1-5): strict RFC 8259 streaming validator accepting
        // both field orders for valid `session/update` notifications (including string
        // values containing literal `\"id\":1`), while rejecting ANY `"id"` object key
        // at EVERY depth, escaped keys, duplicate `"method"`, malformed nested JSON,
        // non-session/update, and trailing bytes!
        for valid in [
            r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s1","data":"\"id\":1","arr":[1,-2.5e+3,true,false,null]}}"#,
            r#"{"jsonrpc":"2.0","params":{"nested":{"toolCallId":"tc-1"}},"method":"session/update"}"#,
        ] {
            let mut sc = JsonTopLevelScanner::new();
            sc.feed_slice(valid.as_bytes());
            assert!(sc.is_valid_oversized_session_update(), "expected valid: {valid}");
        }
        for invalid in [
            r#"{"jsonrpc":"2.0","id":2,"method":"session/update","params":{}}"#,
            r#"{"jsonrpc":"2.0","method":"session/update","params":{},"id":2}"#,
            r#"{"jsonrpc":"2.0","method":"session/update","params":{"id":99}}"#,
            r#"{"jsonrpc":"2.0","params":{"nested":{"id":1}},"method":"session/update"}"#,
            r#"{"jsonrpc":"2.0","method":"session/update","params":{"\u0069d":2}}"#,
            r#"{"jsonrpc":"2.0","method":"session/update","\u0069d":2}"#,
            r#"{"jsonrpc":"2.0","method":"session/update","method":"session/update"}"#,
            r#"{"jsonrpc":"2.0","method":"other/update","params":{}}"#,
            r#"{"jsonrpc":"2.0","method":"session/update","params":[1,]}"#,
            r#"{"jsonrpc":"2.0","method":"session/update","params":{123:1}}"#,
            r#"{"jsonrpc":"2.0","method":"session/update","params":{}trailing}"#,
            r#"{"jsonrpc":"2.0","method":"session/update","params":{"unclosed":1}"#,
        ] {
            let mut sc = JsonTopLevelScanner::new();
            sc.feed_slice(invalid.as_bytes());
            assert!(
                !sc.is_valid_oversized_session_update(),
                "expected invalid: {invalid}"
            );
        }

        // Downgrade boundary proof (`P1-8`): a raw image 1 byte below 768 KiB (`786_431 B`)
        // encodes to `1_048_576 B` base64 BEFORE JSON envelope bytes, so its total replay
        // line strictly exceeds `ACP_MAX_LINE_BYTES` (`1_048_576 B`). A pre-CHG-014 reader
        // (`allow_oversized_replay = false`) rejects it with `acp_line_too_large`, while
        // CHG-014 `session/load` (`allow_oversized_replay = true`) discards it cleanly!
        let raw_768k_minus_1 = vec![0x41u8; 768 * 1024 - 1];
        let b64_exact_1m = sanctuary_wire::base64_encode(&raw_768k_minus_1);
        assert_eq!(b64_exact_1m.len(), ACP_MAX_LINE_BYTES);
        let replay_line = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"session/update\",\"params\":{{\"sessionId\":\"s1\",\"update\":{{\"sessionUpdate\":\"user_message_chunk\",\"content\":{{\"type\":\"image\",\"mimeType\":\"image/png\",\"data\":\"{b64_exact_1m}\"}}}}}}}}\n"
        );
        assert!(replay_line.len() - 1 > ACP_MAX_LINE_BYTES);
        let rt = tokio::runtime::Builder::new_current_thread().build();
        assert!(rt.is_ok());
        if let Ok(rt) = rt {
            rt.block_on(async {
                let mut pre_reader = StdoutLineReader::new(std::io::Cursor::new(replay_line.as_bytes()));
                let pre_res = pre_reader.next_line_with_replay_discard(false).await;
                assert_eq!(
                    pre_res.err(),
                    Some("acp_line_too_large"),
                    "pre-CHG-014 reader (allow_oversized_update=false) MUST fail acp_line_too_large on 768KiB-1 raw image"
                );
                let mut cur_reader = StdoutLineReader::new(std::io::Cursor::new(replay_line.as_bytes()));
                let cur_res = cur_reader.next_line_with_replay_discard(true).await;
                assert!(
                    matches!(cur_res, Ok(Some(StdoutLine::DiscardedOversizedUpdate))),
                    "CHG-014 session/load reader MUST discard valid oversized session/update: {cur_res:?}"
                );

                // Gate-2 R2 P1-3: incremental RFC 8259 / RFC 3629 UTF-8 validation across
                // buffered prefix AND split chunk reads!
                // 1) Invalid UTF-8 sequences inside oversized string MUST fail `acp_line_too_large`.
                let invalid_utf8_seqs: [&[u8]; 7] = [
                    b"\xff",               // invalid lead
                    b"\x80",               // lone continuation
                    b"\xc0\xaf",           // overlong 2-byte
                    b"\xe0\x80\xaf",       // overlong 3-byte
                    b"\xed\xa0\x80",       // UTF-16 surrogate U+D800
                    b"\xf4\x90\x80\x80",   // > U+10FFFF
                    b"\xe2\x82",           // truncated 3-byte before closing quote
                ];
                for bad_seq in invalid_utf8_seqs {
                    let mut raw_bad = Vec::with_capacity(ACP_MAX_LINE_BYTES + 128);
                    raw_bad.extend_from_slice(
                        br#"{"jsonrpc":"2.0","method":"session/update","params":{"pad":""#,
                    );
                    raw_bad.resize(ACP_MAX_LINE_BYTES + 16, b'A');
                    raw_bad.extend_from_slice(bad_seq);
                    raw_bad.extend_from_slice(b"\"}}\n");
                    let mut bad_reader = StdoutLineReader::new(std::io::Cursor::new(raw_bad));
                    assert_eq!(
                        bad_reader.next_line_with_replay_discard(true).await.err(),
                        Some("acp_line_too_large"),
                        "invalid UTF-8 {bad_seq:02x?} inside oversized replay MUST fail acp_line_too_large"
                    );
                }

                // 2) Valid multibyte UTF-8 (2-byte `é`, 3-byte `€`, 4-byte `🚀`) split
                //    RIGHT ACROSS the `ACP_MAX_LINE_BYTES` prefix boundary AND across small
                //    7-byte `AsyncRead` chunks MUST pass cleanly!
                struct TinyChunkReader {
                    data: Vec<u8>,
                    pos: usize,
                }
                impl tokio::io::AsyncRead for TinyChunkReader {
                    fn poll_read(
                        mut self: std::pin::Pin<&mut Self>,
                        _cx: &mut std::task::Context<'_>,
                        buf: &mut tokio::io::ReadBuf<'_>,
                    ) -> std::task::Poll<std::io::Result<()>> {
                        let rem = self.data.len().saturating_sub(self.pos);
                        let take = rem.min(buf.remaining()).min(7);
                        if take > 0 {
                            let end = self.pos + take;
                            buf.put_slice(&self.data[self.pos..end]);
                            self.pos = end;
                        }
                        std::task::Poll::Ready(Ok(()))
                    }
                }
                for multibyte in ["é", "€", "🚀"] {
                    let prefix = br#"{"jsonrpc":"2.0","method":"session/update","params":{"pad":""#;
                    let mut raw_ok = Vec::with_capacity(ACP_MAX_LINE_BYTES + 64);
                    raw_ok.extend_from_slice(prefix);
                    // Place lead byte at `ACP_MAX_LINE_BYTES - 1` so continuation bytes cross the 1 MiB seam!
                    raw_ok.resize(ACP_MAX_LINE_BYTES - 1, b'A');
                    raw_ok.extend_from_slice(multibyte.as_bytes());
                    raw_ok.extend_from_slice("é€🚀\"}}\n".as_bytes());
                    let mut ok_reader = StdoutLineReader::new(TinyChunkReader {
                        data: raw_ok,
                        pos: 0,
                    });
                    let ok_res = ok_reader.next_line_with_replay_discard(true).await;
                    assert!(
                        matches!(ok_res, Ok(Some(StdoutLine::DiscardedOversizedUpdate))),
                        "valid split UTF-8 ({multibyte}) across 1 MiB seam MUST succeed: {ok_res:?}"
                    );
                }
            });
        }
    }
}
