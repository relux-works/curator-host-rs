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
        TurnOutcome,
    },
    util::coded,
};
use nix::{
    errno::Errno,
    sys::signal::{Signal, killpg},
    unistd::Pid,
};
use sanctuary_wire::{
    AcpAttachEvent, MAX_ACP_TEXT_CHUNK_BYTES, WireInputState, encode_acp_attach_frame,
    sanitize_terminal_text, truncate_utf8_bytes, validate_acp_session_id,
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
/// Maximum retained bytes per diagnostic stderr line before discarding to `\n`.
pub(crate) const ACP_STDERR_LINE_MAX: usize = 4096;
/// Total deadline for `initialize` + `session/load` / `session/new` (`HS-ACP-002`).
pub const ACP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
/// Grace window after sending `session/cancel` while unfrozen (`HS-ACP-007`).
pub(crate) const ACP_TURN_CANCEL_GRACE: Duration = Duration::from_secs(5);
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

/// Host-owned bounded transcript ring (`HS-ACP-008`).
///
/// Lock discipline: `inner` is a short synchronous leaf lock NEVER nested with
/// `Host::inner` and NEVER held across `.await`. Both `push` (append +
/// synchronous `broadcast::Sender::send`) and `snapshot_and_subscribe` acquire
/// `inner`, guaranteeing zero duplicate and zero missed events on replay.
pub(crate) struct AcpTranscript {
    inner: Mutex<TranscriptInner>,
    tx: broadcast::Sender<AcpAttachEvent>,
}

struct TranscriptInner {
    next_seq: u64,
    events: VecDeque<(AcpAttachEvent, usize)>,
    bytes: usize,
}

impl AcpTranscript {
    pub(crate) fn new() -> Self {
        let (tx, _) = broadcast::channel(TRANSCRIPT_BROADCAST_CAP);
        Self {
            inner: Mutex::new(TranscriptInner {
                next_seq: 0,
                events: VecDeque::new(),
                bytes: 0,
            }),
            tx,
        }
    }

    /// Assigns the next monotonic sequence number, appends to the bounded ring,
    /// and synchronously broadcasts to all attached subscribers under ONE lock.
    pub(crate) fn push(&self, mut event: AcpAttachEvent) -> u64 {
        let mut inner = lock(&self.inner);
        inner.next_seq = inner.next_seq.saturating_add(1);
        let seq = inner.next_seq;
        event.set_seq(seq);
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
        let _ = self.tx.send(event);
        seq
    }

    pub(crate) fn next_private_seq(&self) -> u64 {
        let mut inner = lock(&self.inner);
        inner.next_seq = inner.next_seq.saturating_add(1);
        inner.next_seq
    }

    /// Atomically snapshots retained history and subscribes to live updates
    /// strictly after `last_seq`.
    pub(crate) fn snapshot_and_subscribe(
        &self,
    ) -> (Vec<AcpAttachEvent>, u64, broadcast::Receiver<AcpAttachEvent>) {
        let inner = lock(&self.inner);
        let events = inner.events.iter().map(|(ev, _)| ev.clone()).collect();
        let last_seq = inner.next_seq;
        let rx = self.tx.subscribe();
        (events, last_seq, rx)
    }

    pub(crate) fn push_turn_start(&self, turn_id: &str, source: &str, text: &str) {
        let turn_id = truncate_utf8_bytes(turn_id, 128).to_owned();
        let source = truncate_utf8_bytes(source, 128).to_owned();
        for ev in split_for_acp_event_budget(text, |chunk, continuation| {
            AcpAttachEvent::TurnStart {
                seq: u64::MAX,
                turn_id: turn_id.clone(),
                source: source.clone(),
                text: chunk.to_owned(),
                continuation,
            }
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

    pub(crate) fn push_tool_call(&self, turn_id: &str, tool_call_id: &str, title: &str, status: &str) {
        self.push(AcpAttachEvent::ToolCall {
            seq: 0,
            turn_id: truncate_utf8_bytes(turn_id, 128).to_owned(),
            tool_call_id: truncate_utf8_bytes(tool_call_id, 128).to_owned(),
            title: truncate_utf8_bytes(title, 512).to_owned(),
            status: truncate_utf8_bytes(status, 64).to_owned(),
        });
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
        self.push(AcpAttachEvent::Status {
            seq: 0,
            input_state,
            queued,
            acp_session_id: truncate_utf8_bytes(acp_session_id, 256).to_owned(),
            detail: truncate_utf8_bytes(detail, 512).to_owned(),
        });
    }

    /// Consumes normalized [`StructuredEvent`]s from ANY [`StructuredBackend`]
    /// driver (`acp`, `mock`, future `stream_json` / `codex_app_server`).
    pub(crate) fn ingest_structured_event(&self, event: StructuredEvent) {
        match event {
            StructuredEvent::TextDelta { turn_id, text } => {
                self.push_assistant_chunk(&turn_id, &text);
            }
            StructuredEvent::ToolStatus {
                turn_id,
                tool_call_id,
                title,
                status,
            } => {
                self.push_tool_call(&turn_id, &tool_call_id, &title, &status);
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
                | AcpAttachEvent::PromptAck { .. } => {}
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

impl StructuredEventSink for AcpTranscript {
    fn emit(&self, event: StructuredEvent) {
        self.ingest_structured_event(event);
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
        reply_tx: oneshot::Sender<PromptOutcome>,
    },
    Shutdown,
    ForceKill,
}

/// Cancellation-safe incremental NDJSON stdout reader enforcing
/// `ACP_MAX_LINE_BYTES` (excluding trailing `\n` or `\r\n`) strictly BEFORE
/// allocating beyond the cap (`HS-ACP-003`). Tracks a pending `\r` separately
/// so `self.line.len()` NEVER exceeds `ACP_MAX_LINE_BYTES`.
struct StdoutLineReader {
    stdout: ChildStdout,
    pending: Vec<u8>,
    pos: usize,
    line: Vec<u8>,
    pending_cr: bool,
    eof: bool,
}

impl StdoutLineReader {
    fn new(stdout: ChildStdout) -> Self {
        Self {
            stdout,
            pending: Vec::new(),
            pos: 0,
            line: Vec::new(),
            pending_cr: false,
            eof: false,
        }
    }

    /// Reads the next complete line without losing framing state if cancelled
    /// inside `tokio::select!`.
    async fn next_line(&mut self) -> Result<Option<Vec<u8>>, &'static str> {
        loop {
            while self.pos < self.pending.len() {
                let b = self.pending[self.pos];
                self.pos += 1;
                if b == b'\n' {
                    self.pending_cr = false;
                    return Ok(Some(std::mem::take(&mut self.line)));
                }
                if self.pending_cr {
                    self.pending_cr = false;
                    if self.line.len() >= ACP_MAX_LINE_BYTES {
                        self.line.clear();
                        return Err("acp_line_too_large");
                    }
                    self.line.push(b'\r');
                }
                if b == b'\r' {
                    self.pending_cr = true;
                    continue;
                }
                if self.line.len() >= ACP_MAX_LINE_BYTES {
                    self.line.clear();
                    return Err("acp_line_too_large");
                }
                self.line.push(b);
            }
            if self.eof {
                if self.pending_cr {
                    self.pending_cr = false;
                    if self.line.len() >= ACP_MAX_LINE_BYTES {
                        self.line.clear();
                        return Err("acp_line_too_large");
                    }
                    self.line.push(b'\r');
                }
                if self.line.is_empty() {
                    return Ok(None);
                }
                return Ok(Some(std::mem::take(&mut self.line)));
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

/// Live ACP stdio session handle implementing [`StructuredBackend`].
pub(crate) struct AcpSession {
    acp_gen: u64,
    pid: i64,
    session_id: String,
    next_rpc_id: AtomicU64,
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

    pub(crate) fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire) && !*self.exited_rx.borrow()
    }

    pub(crate) fn exited(&self) -> watch::Receiver<bool> {
        self.exited_rx.clone()
    }

    pub(crate) fn allocate_rpc_id(&self) -> u64 {
        self.next_rpc_id.fetch_add(1, Ordering::AcqRel)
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

        let (session_id, next_rpc_id) = match handshake_res {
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
        let alive_bg = alive.clone();
        let custody_bg = custody.clone();
        let session_id_bg = session_id.clone();
        let turn_gate_bg = turn_gate.clone();
        let cancel_notify_bg = cancel_notify.clone();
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
            next_rpc_id: AtomicU64::new(next_rpc_id),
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
    ) -> Result<(String, u64), TransportError> {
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
        let init_resp = Self::await_handshake_response(
            rpc_id,
            &spec.execution,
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
                    return Ok((loaded.to_owned(), rpc_id + 1));
                }
                RpcReply::Error { code, message } => {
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
        Ok((sid.to_owned(), rpc_id + 1))
    }

    #[allow(clippy::too_many_arguments)]
    async fn await_handshake_response(
        expected_id: u64,
        execution: &str,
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
                line_res = reader.next_line() => {
                    let Some(raw) = line_res.map_err(coded)? else {
                        return Err(coded("acp_unavailable"));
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

    /// Executes one correlated `session/prompt` turn with the pre-committed
    /// `rpc_id`. Never returns `Completed`/`Cancelled` unless the ACP child
    /// delivered a correlated terminal JSON-RPC response.
    pub(crate) async fn run_prompt(
        &self,
        rpc_id: u64,
        turn_id: String,
        prompt: String,
    ) -> PromptOutcome {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(AcpCmd::Prompt {
                rpc_id,
                turn_id,
                prompt,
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
        Box::pin(async move { self.run_prompt(req.rpc_id, req.turn_id, req.text).await })
    }

    fn cancel_turn(&self, expected_gen: u64, target_rpc_id: u64) -> bool {
        self.cancel_turn(expected_gen, target_rpc_id)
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

#[allow(clippy::too_many_arguments)]
async fn run_acp_io_actor(
    _acp_gen: u64,
    execution: String,
    session_id: String,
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
    let mut graceful_shutdown = false;
    let fatal_reason: Option<(&'static str, String)>;

    loop {
        let cancel_sleep = async {
            match active.as_ref().and_then(ActiveTurn::cancel_deadline) {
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
                    Some(AcpCmd::Prompt { rpc_id, turn_id, prompt, reply_tx }) => {
                        if active.is_some() {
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
                        let req = json!({
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "method": "session/prompt",
                            "params": {
                                "sessionId": session_id,
                                "prompt": [{"type": "text", "text": prompt}]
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
            changed = frozen_rx.changed() => {
                if changed.is_ok() {
                    let frozen = *frozen_rx.borrow();
                    if let Some(turn) = active.as_mut() {
                        turn.on_freeze_change(frozen);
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
                                    ingest_session_update(&msg, &session_id, active.as_ref(), sink.as_ref());
                                }
                            }
                            InboundEnvelope::Response(reply) => {
                                // Correlated response check (`HS-ACP-005`).
                                let resp_id = msg.get("id").and_then(Value::as_u64);
                                let matches_active = active
                                    .as_ref()
                                    .is_some_and(|t| resp_id == Some(t.rpc_id));
                                if !matches_active {
                                    on_log(&format!(
                                        "acp event=uncorrelated_response execution={execution} id={resp_id:?}"
                                    ));
                                    continue;
                                }
                                if let Some(turn) = active.take() {
                                    lock(&turn_gate).unregister(turn.rpc_id);
                                    let outcome = classify_prompt_reply(reply);
                                    let _ = turn.reply_tx.send(outcome);
                                }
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

fn ingest_session_update(
    msg: &Value,
    expected_session_id: &str,
    active: Option<&ActiveTurn>,
    sink: &dyn StructuredEventSink,
) {
    let params = match msg.get("params") {
        Some(p) => p,
        None => return,
    };
    if let Some(sid) = params.get("sessionId").and_then(Value::as_str)
        && sid != expected_session_id
    {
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
            sink.emit(StructuredEvent::ToolStatus {
                turn_id,
                tool_call_id: call_id,
                title,
                status,
            });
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
            match stop_reason {
                "end_turn" | "max_tokens" | "max_turn_requests" | "refusal" => {
                    PromptOutcome::Completed {
                        stop_reason: stop_reason.to_owned(),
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
        tr.push_tool_call("t-1", "tc-1", "Check", "running");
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
        });
        tr2.push(AcpAttachEvent::TurnStart {
            seq: 0,
            turn_id: "t-split".into(),
            source: "enqueue".into(),
            text: "ZXZpbA==\x07 suffix".into(),
            continuation: true,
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
        tr.push_turn_start("t1", "enqueue", "hello \x1b[31mworld\x1b[0m");
        tr.push_assistant_chunk("t1", "reply \x1b]52;c;abc\x07ok");
        tr.push_tool_call("t1", "c1", "read\x1b[2Jfile", "completed");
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
            })
            .await;
        assert_eq!(
            out1,
            TurnOutcome::Completed {
                stop_reason: "end_turn".to_owned()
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
            })
            .await;
        assert!(!delayed_cancel.await?, "delayed gen-1 cancel must return false");
        assert_eq!(
            out2,
            TurnOutcome::Completed {
                stop_reason: "end_turn".to_owned()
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
}
