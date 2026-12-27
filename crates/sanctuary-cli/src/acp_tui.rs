//! Host-owned split-input terminal UI for `interactive_backend = "acp"`
//! (`SPEC-013` `HS-ACP-008`, `HS-ACP-009`).
//!
//! Renders a scrollable streaming transcript (with source badges and compact
//! tool-call lines) above a dedicated locally buffered human input editor so
//! concurrent external notices (`enqueue`, ingress, reminders, GoalChain,
//! WakeHooks) stream into the transcript without touching a single character
//! of an in-progress human draft.

use crate::{
    CliError, Result,
    terminal::{
        AttachExitReason, DetachFilter, InputReader, Osc7501Emitter, Osc7501Mode, RawTerminal,
        format_attach_disconnect, is_apple_terminal_or_dumb, output, size,
    },
};
use sanctuary_transport::ControlClient;
use sanctuary_wire::{
    AcpAttachEvent, AcpPromptSubmit, AttachFrame, TerminalSanitizer, WireInputState,
    encode_acp_prompt_frame, sanitize_terminal_text,
};
use std::{
    collections::VecDeque,
    time::Duration,
};
use tokio::signal::unix::{SignalKind, signal};

const MAX_DISPLAY_ENTRIES: usize = 2048;
const MAX_DISPLAY_BYTES: usize = 512 * 1024;
const MAX_INTERACTIVE_QUEUE_BYTES: usize = 32 * 1024;
const HUMAN_SOURCE_LEN: usize = "human".len();
const MAX_KEY_CSI_BYTES: usize = 64;
const MAX_PASTE_BUFFER_BYTES: usize = 64 * 1024;
const PASTE_START_SEQ: &[u8] = b"\x1b[200~";
const PASTE_END_SEQ: &[u8] = b"\x1b[201~";

#[derive(Clone, Debug, PartialEq)]
pub enum TuiAction {
    SendFrame(AttachFrame),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TranscriptEntry {
    TurnStart {
        turn_id: String,
        badge: String,
        text: String,
    },
    Assistant {
        turn_id: String,
        text: String,
    },
    ToolCall {
        turn_id: String,
        tool_call_id: String,
        title: String,
        status: String,
    },
    TurnEnd {
        turn_id: String,
        stop_reason: String,
        error: String,
    },
    SystemNotice {
        level: String,
        text: String,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum InputMode {
    #[default]
    Ground,
    Esc,
    Csi,
    InPaste,
    InPasteOverflow,
}

/// Pure, deterministically testable state machine for the host-owned ACP
/// split-input TUI (`HS-ACP-008`, `HS-ACP-009`).
pub struct AcpTuiState {
    execution: String,
    detach_hint: String,
    acp_session_id: String,
    fence: String,
    frozen: bool,
    pending_count: usize,
    status: String,
    replay_done: bool,
    entries: VecDeque<TranscriptEntry>,
    display_bytes: usize,
    /// Persistent stateful sanitizer across chunked `TurnStart` frames for the
    /// current turn (`HS-ACP-009`).
    turn_start_sanitizer: TerminalSanitizer,
    turn_start_sanitizer_turn: String,
    /// Persistent stateful sanitizer across streaming `AssistantChunk` frames
    /// for the current assistant turn (`HS-ACP-009`: strips ANSI/OSC/CSI/DCS/
    /// paste/C0/C1/bidi sequences even when split across arbitrary chunk edges).
    assistant_sanitizer: TerminalSanitizer,
    assistant_sanitizer_turn: String,
    scroll_offset: usize,
    draft: String,
    cursor: usize,
    draft_rev: u64,
    req_seq: u64,
    pending_submit: Option<(String, u64)>,
    local_warning: Option<String>,
    input_mode: InputMode,
    /// Pre-`DetachFilter` streaming matcher for `PASTE_START_SEQ` (`\x1b[200~`).
    /// Always holds a strict prefix of `PASTE_START_SEQ` with ZERO timeout
    /// expiry so opening paste delimiters split across arbitrary delays or
    /// overlapping configurable detach chords (e.g. `ctrl-[ [`) are always
    /// recognized cleanly (`HS-ACP-009`).
    paste_start_buf: Vec<u8>,
    csi_buf: Vec<u8>,
    paste_buf: Vec<u8>,
    paste_tail: Vec<u8>,
    utf8_buf: Vec<u8>,
}

impl AcpTuiState {
    pub fn new(execution: impl Into<String>, detach_hint: impl Into<String>) -> Self {
        Self {
            execution: sanitize_terminal_text(&execution.into(), true),
            detach_hint: sanitize_terminal_text(&detach_hint.into(), true),
            acp_session_id: String::new(),
            fence: "open".to_owned(),
            frozen: false,
            pending_count: 0,
            status: "connecting".to_owned(),
            replay_done: false,
            entries: VecDeque::new(),
            display_bytes: 0,
            turn_start_sanitizer: TerminalSanitizer::new(false),
            turn_start_sanitizer_turn: String::new(),
            assistant_sanitizer: TerminalSanitizer::new(false),
            assistant_sanitizer_turn: String::new(),
            scroll_offset: 0,
            draft: String::new(),
            cursor: 0,
            draft_rev: 0,
            req_seq: 0,
            pending_submit: None,
            local_warning: None,
            input_mode: InputMode::Ground,
            paste_start_buf: Vec::with_capacity(PASTE_START_SEQ.len()),
            csi_buf: Vec::new(),
            paste_buf: Vec::new(),
            paste_tail: Vec::new(),
            utf8_buf: Vec::new(),
        }
    }

    pub fn draft(&self) -> &str {
        &self.draft
    }

    pub fn cursor(&self) -> usize {
        self.cursor
    }

    pub fn draft_rev(&self) -> u64 {
        self.draft_rev
    }

    pub fn scroll_offset(&self) -> usize {
        self.scroll_offset
    }

    pub fn local_warning(&self) -> Option<&str> {
        self.local_warning.as_deref()
    }

    pub fn pending_submit_req_id(&self) -> Option<&str> {
        self.pending_submit.as_ref().map(|(id, _)| id.as_str())
    }

    fn entry_bytes(entry: &TranscriptEntry) -> usize {
        match entry {
            TranscriptEntry::TurnStart {
                turn_id,
                badge,
                text,
            } => turn_id.len() + badge.len() + text.len(),
            TranscriptEntry::Assistant { turn_id, text } => turn_id.len() + text.len(),
            TranscriptEntry::ToolCall {
                turn_id,
                tool_call_id,
                title,
                status,
            } => turn_id.len() + tool_call_id.len() + title.len() + status.len(),
            TranscriptEntry::TurnEnd {
                turn_id,
                stop_reason,
                error,
            } => turn_id.len() + stop_reason.len() + error.len(),
            TranscriptEntry::SystemNotice { level, text } => level.len() + text.len(),
        }
    }

    fn enforce_display_budget(&mut self) {
        if let Some(back) = self.entries.back_mut() {
            let before = Self::entry_bytes(back);
            match back {
                TranscriptEntry::Assistant { turn_id, text } => {
                    let cap = MAX_DISPLAY_BYTES.saturating_sub(turn_id.len());
                    trim_front_utf8(text, cap);
                }
                TranscriptEntry::TurnStart {
                    turn_id,
                    badge,
                    text,
                } => {
                    let cap = MAX_DISPLAY_BYTES.saturating_sub(turn_id.len() + badge.len());
                    trim_front_utf8(text, cap);
                }
                TranscriptEntry::SystemNotice { level, text } => {
                    let cap = MAX_DISPLAY_BYTES.saturating_sub(level.len());
                    trim_front_utf8(text, cap);
                }
                TranscriptEntry::ToolCall { .. } | TranscriptEntry::TurnEnd { .. } => {}
            }
            let after = Self::entry_bytes(back);
            self.display_bytes = self.display_bytes.saturating_sub(before.saturating_sub(after));
        }
        while self.entries.len() > MAX_DISPLAY_ENTRIES
            || (self.display_bytes > MAX_DISPLAY_BYTES && self.entries.len() > 1)
        {
            if let Some(old) = self.entries.pop_front() {
                self.display_bytes = self.display_bytes.saturating_sub(Self::entry_bytes(&old));
            }
        }
    }

    fn push_entry(&mut self, entry: TranscriptEntry) {
        self.display_bytes = self.display_bytes.saturating_add(Self::entry_bytes(&entry));
        self.entries.push_back(entry);
        self.enforce_display_budget();
    }

    fn flush_turn_start_sanitizer(&mut self, turn_id: Option<&str>) {
        if self.turn_start_sanitizer_turn.is_empty() {
            return;
        }
        if turn_id.is_some_and(|tid| self.turn_start_sanitizer_turn != tid) {
            return;
        }
        let active_tid = std::mem::take(&mut self.turn_start_sanitizer_turn);
        let tail = self.turn_start_sanitizer.finish();
        if tail.is_empty() {
            return;
        }
        if let Some(TranscriptEntry::TurnStart {
            turn_id: prev_id,
            text: prev_text,
            ..
        }) = self.entries.back_mut()
            && *prev_id == active_tid
        {
            prev_text.push_str(&tail);
            self.display_bytes = self.display_bytes.saturating_add(tail.len());
            self.enforce_display_budget();
        }
    }

    /// Applies one server-sent `AcpAttachEvent`. NEVER touches `self.draft`
    /// unless a matching `PromptAck { accepted: true, req_id }` arrives whose
    /// `(req_id, draft_rev)` matches the currently pending submission (`HS-ACP-008`,
    /// `HS-ACP-009`).
    pub fn apply_event(&mut self, event: AcpAttachEvent) {
        match event {
            AcpAttachEvent::ReplayEnd {
                input_state,
                queued,
                acp_session_id,
                ..
            } => {
                self.replay_done = true;
                self.status = sanitize_terminal_text(input_state.as_str(), true);
                self.pending_count = queued;
                if !acp_session_id.is_empty() {
                    self.acp_session_id = sanitize_terminal_text(&acp_session_id, true);
                }
            }
            AcpAttachEvent::Status {
                input_state,
                queued,
                acp_session_id,
                detail,
                ..
            } => {
                self.acp_session_id = sanitize_terminal_text(&acp_session_id, true);
                self.pending_count = queued;
                let clean_detail = sanitize_terminal_text(&detail, true);
                self.frozen = clean_detail.contains("frozen=true");
                if let Some(rest) = clean_detail.split("fence=").nth(1) {
                    self.fence = rest
                        .split_whitespace()
                        .next()
                        .unwrap_or("open")
                        .to_owned();
                }
                self.status = if let Some(first) = clean_detail.split_whitespace().next()
                    && !first.is_empty()
                {
                    first.to_owned()
                } else {
                    input_state.as_str().to_owned()
                };
            }
            AcpAttachEvent::TurnStart {
                turn_id,
                source,
                text,
                continuation,
                ..
            } => {
                let badge = format_source_badge(&source);
                if !continuation || self.turn_start_sanitizer_turn != turn_id {
                    self.flush_turn_start_sanitizer(None);
                    self.turn_start_sanitizer = TerminalSanitizer::new(false);
                    self.turn_start_sanitizer_turn.clone_from(&turn_id);
                }
                let clean = self.turn_start_sanitizer.push(&text);
                if continuation
                    && let Some(TranscriptEntry::TurnStart {
                        turn_id: prev_id,
                        text: prev_text,
                        ..
                    }) = self.entries.back_mut()
                    && *prev_id == turn_id
                {
                    prev_text.push_str(&clean);
                    self.display_bytes = self.display_bytes.saturating_add(clean.len());
                    self.enforce_display_budget();
                } else {
                    self.push_entry(TranscriptEntry::TurnStart {
                        turn_id,
                        badge,
                        text: clean,
                    });
                }
            }
            AcpAttachEvent::AssistantChunk { turn_id, text, .. } => {
                self.flush_turn_start_sanitizer(Some(&turn_id));
                if self.assistant_sanitizer_turn != turn_id {
                    self.assistant_sanitizer = TerminalSanitizer::new(false);
                    self.assistant_sanitizer_turn.clone_from(&turn_id);
                }
                let clean = self.assistant_sanitizer.push(&text);
                if clean.is_empty() {
                    return;
                }
                if let Some(TranscriptEntry::Assistant {
                    turn_id: prev_id,
                    text: prev_text,
                }) = self.entries.back_mut()
                    && *prev_id == turn_id
                {
                    prev_text.push_str(&clean);
                    self.display_bytes = self.display_bytes.saturating_add(clean.len());
                    self.enforce_display_budget();
                } else {
                    self.push_entry(TranscriptEntry::Assistant {
                        turn_id,
                        text: clean,
                    });
                }
            }
            AcpAttachEvent::ToolCall {
                turn_id,
                tool_call_id,
                title,
                status,
                ..
            } => {
                self.flush_turn_start_sanitizer(Some(&turn_id));
                let clean_id = sanitize_terminal_text(&tool_call_id, true);
                let clean_title = sanitize_terminal_text(&title, true);
                let clean_status = sanitize_terminal_text(&status, true);
                if let Some(entry) = self.entries.iter_mut().rev().take(32).find(|e| {
                    matches!(
                        e,
                        TranscriptEntry::ToolCall {
                            turn_id: tid,
                            tool_call_id: cid,
                            ..
                        } if *tid == turn_id && !clean_id.is_empty() && *cid == clean_id
                    )
                }) {
                    let before = Self::entry_bytes(entry);
                    if let TranscriptEntry::ToolCall {
                        title: prev_title,
                        status: prev_status,
                        ..
                    } = entry
                    {
                        if !clean_title.is_empty() {
                            *prev_title = clean_title;
                        }
                        if !clean_status.is_empty() {
                            *prev_status = clean_status;
                        }
                    }
                    let after = Self::entry_bytes(entry);
                    self.display_bytes = self
                        .display_bytes
                        .saturating_sub(before)
                        .saturating_add(after);
                    self.enforce_display_budget();
                } else {
                    self.push_entry(TranscriptEntry::ToolCall {
                        turn_id,
                        tool_call_id: clean_id,
                        title: clean_title,
                        status: clean_status,
                    });
                }
            }
            AcpAttachEvent::TurnEnd {
                turn_id,
                stop_reason,
                error,
                ..
            } => {
                self.flush_turn_start_sanitizer(Some(&turn_id));
                if self.assistant_sanitizer_turn == turn_id {
                    let tail = self.assistant_sanitizer.finish();
                    if !tail.is_empty() {
                        if let Some(TranscriptEntry::Assistant {
                            turn_id: prev_id,
                            text: prev_text,
                        }) = self.entries.back_mut()
                            && *prev_id == turn_id
                        {
                            prev_text.push_str(&tail);
                            self.display_bytes = self.display_bytes.saturating_add(tail.len());
                            self.enforce_display_budget();
                        } else {
                            self.push_entry(TranscriptEntry::Assistant {
                                turn_id: turn_id.clone(),
                                text: tail,
                            });
                        }
                    }
                    self.assistant_sanitizer_turn.clear();
                }
                let clean_reason = sanitize_terminal_text(&stop_reason, true);
                let clean_err = sanitize_terminal_text(&error, true);
                if clean_reason != "end_turn" || !clean_err.is_empty() {
                    self.push_entry(TranscriptEntry::TurnEnd {
                        turn_id,
                        stop_reason: clean_reason,
                        error: clean_err,
                    });
                }
            }
            AcpAttachEvent::SystemNotice { level, text, .. } => {
                let clean_level = sanitize_terminal_text(&level, true);
                let clean_text = sanitize_terminal_text(&text, false);
                self.push_entry(TranscriptEntry::SystemNotice {
                    level: clean_level,
                    text: clean_text,
                });
            }
            AcpAttachEvent::PromptAck {
                req_id,
                accepted,
                code,
                detail,
                ..
            } => {
                if let Some((pending_id, submitted_rev)) = self.pending_submit.as_ref()
                    && *pending_id == req_id
                {
                    let submitted_rev = *submitted_rev;
                    self.pending_submit = None;
                    if accepted {
                        if self.draft_rev == submitted_rev {
                            self.draft.clear();
                            self.cursor = 0;
                        }
                        self.local_warning = None;
                    } else {
                        let clean_code = sanitize_terminal_text(&code, true);
                        let clean_detail = sanitize_terminal_text(&detail, true);
                        let msg = if clean_detail.is_empty() {
                            format!("prompt refused: {clean_code}")
                        } else {
                            format!("prompt refused ({clean_code}): {clean_detail}")
                        };
                        self.local_warning = Some(msg);
                    }
                }
            }
        }
    }

    /// Feeds raw terminal input bytes through pre-`DetachFilter` streaming
    /// bracketed-paste framing (`HS-ACP-009`):
    /// - Opening `\x1b[200~` is matched BEFORE `DetachFilter` with ZERO timeout
    ///   expiry, so fragmented paste openings (even >200 ms between `\x1b` and
    ///   `[200~`) and overlapping detach chords (e.g. `ctrl-[ [`) enter paste
    ///   mode cleanly without detaching or losing editor isolation.
    /// - Inside `InPaste` / `InPasteOverflow`, ALL bytes bypass `DetachFilter`
    ///   until the literal `\x1b[201~` closing delimiter arrives.
    pub fn feed_input_with_detach(
        &mut self,
        bytes: &[u8],
        detach: &mut DetachFilter,
    ) -> (Vec<TuiAction>, bool) {
        self.feed_bytes_internal(bytes, Some(detach))
    }

    /// Feeds raw terminal input bytes into the local editor without detach
    /// filtering (shares the exact streaming paste framer).
    pub fn feed_input(&mut self, bytes: &[u8]) -> Vec<TuiAction> {
        self.feed_bytes_internal(bytes, None).0
    }

    /// Flushes any partial opening paste-prefix and detach-filter bytes on input EOF.
    pub fn flush_eof_with_detach(&mut self, detach: &mut DetachFilter) -> (Vec<TuiAction>, bool) {
        let mut actions = Vec::new();
        let pending = std::mem::take(&mut self.paste_start_buf);
        for pb in pending {
            if self.feed_post_paste_framer_byte(pb, Some(detach), &mut actions) {
                return (actions, true);
            }
        }
        let flushed = detach.flush();
        for fb in flushed {
            self.feed_byte(fb, &mut actions);
        }
        (actions, false)
    }

    fn feed_bytes_internal(
        &mut self,
        bytes: &[u8],
        mut detach: Option<&mut DetachFilter>,
    ) -> (Vec<TuiAction>, bool) {
        let mut actions = Vec::new();
        for &b in bytes {
            if matches!(
                self.input_mode,
                InputMode::InPaste | InputMode::InPasteOverflow
            ) {
                self.feed_byte(b, &mut actions);
                continue;
            }
            if !self.paste_start_buf.is_empty() || b == PASTE_START_SEQ[0] {
                let next_idx = self.paste_start_buf.len();
                if b == PASTE_START_SEQ[next_idx] {
                    self.paste_start_buf.push(b);
                    if self.paste_start_buf.len() == PASTE_START_SEQ.len() {
                        self.paste_start_buf.clear();
                        // Flush any pre-paste partial detach prefix so a post-paste
                        // keystroke cannot complete a stale pre-paste detach chord.
                        if let Some(d) = detach.as_deref_mut() {
                            for fb in d.flush() {
                                self.feed_byte(fb, &mut actions);
                            }
                        }
                        self.csi_buf.clear();
                        self.utf8_buf.clear();
                        self.paste_buf.clear();
                        self.input_mode = InputMode::InPaste;
                    }
                    continue;
                }
                // Mismatch: flush buffered strict prefix bytes through DetachFilter -> editor.
                let pending = std::mem::take(&mut self.paste_start_buf);
                for pb in pending {
                    if self.feed_post_paste_framer_byte(pb, detach.as_deref_mut(), &mut actions) {
                        return (actions, true);
                    }
                }
                // Re-evaluate `b` in case it starts a fresh `\x1b[200~` sequence.
                if b == PASTE_START_SEQ[0] {
                    self.paste_start_buf.push(b);
                    continue;
                }
            }
            if self.feed_post_paste_framer_byte(b, detach.as_deref_mut(), &mut actions) {
                return (actions, true);
            }
        }
        (actions, false)
    }

    fn feed_post_paste_framer_byte(
        &mut self,
        b: u8,
        detach: Option<&mut DetachFilter>,
        actions: &mut Vec<TuiAction>,
    ) -> bool {
        if matches!(
            self.input_mode,
            InputMode::InPaste | InputMode::InPasteOverflow | InputMode::Esc | InputMode::Csi
        ) {
            self.feed_byte(b, actions);
            return false;
        }
        if let Some(d) = detach {
            let (filtered, detached) = d.filter(&[b]);
            for fb in filtered {
                self.feed_byte(fb, actions);
            }
            return detached;
        }
        self.feed_byte(b, actions);
        false
    }

    fn feed_byte(&mut self, b: u8, actions: &mut Vec<TuiAction>) {
        match self.input_mode {
            InputMode::InPaste => {
                self.paste_buf.push(b);
                if self.paste_buf.ends_with(PASTE_END_SEQ) {
                    let body_len = self.paste_buf.len().saturating_sub(PASTE_END_SEQ.len());
                    let body = self.paste_buf[..body_len].to_vec();
                    self.paste_buf.clear();
                    self.input_mode = InputMode::Ground;
                    self.insert_pasted_bytes(&body);
                } else if self.paste_buf.len() >= MAX_PASTE_BUFFER_BYTES {
                    // HS-ACP-009: stay in paste discard mode until actual `\x1b[201~`
                    // terminator and preserve existing `self.draft` untouched!
                    let keep = self.paste_buf.len().min(PASTE_END_SEQ.len());
                    self.paste_tail.clear();
                    self.paste_tail
                        .extend_from_slice(&self.paste_buf[self.paste_buf.len() - keep..]);
                    self.paste_buf.clear();
                    self.input_mode = InputMode::InPasteOverflow;
                    self.local_warning = Some(
                        "paste exceeded 64 KiB limit and was discarded (draft preserved)"
                            .to_owned(),
                    );
                }
            }
            InputMode::InPasteOverflow => {
                if self.paste_tail.len() >= PASTE_END_SEQ.len() {
                    self.paste_tail.remove(0);
                }
                self.paste_tail.push(b);
                if self.paste_tail.as_slice() == PASTE_END_SEQ {
                    self.paste_tail.clear();
                    self.input_mode = InputMode::Ground;
                }
            }
            InputMode::Esc => {
                if b == b'[' {
                    self.csi_buf.clear();
                    self.input_mode = InputMode::Csi;
                } else if b == b'O' {
                    // SS3 arrow/home/end prefix (`\x1bOH`, `\x1bOF`, etc.).
                    self.csi_buf.clear();
                    self.csi_buf.push(b'O');
                    self.input_mode = InputMode::Csi;
                } else {
                    self.input_mode = InputMode::Ground;
                }
            }
            InputMode::Csi => {
                if self.csi_buf.len() < MAX_KEY_CSI_BYTES {
                    self.csi_buf.push(b);
                }
                let done = (0x40..=0x7e).contains(&b)
                    && !(self.csi_buf.len() == 1 && self.csi_buf[0] == b'O');
                if done {
                    let seq = std::mem::take(&mut self.csi_buf);
                    self.input_mode = InputMode::Ground;
                    self.handle_csi(&seq);
                } else if self.csi_buf.len() >= MAX_KEY_CSI_BYTES || b == 0x1b {
                    self.csi_buf.clear();
                    self.input_mode = if b == 0x1b {
                        InputMode::Esc
                    } else {
                        InputMode::Ground
                    };
                }
            }
            InputMode::Ground => {
                if b == 0x1b {
                    self.utf8_buf.clear();
                    self.input_mode = InputMode::Esc;
                    return;
                }
                if b < 0x80 && !self.utf8_buf.is_empty() {
                    self.utf8_buf.clear();
                }
                match b {
                    // Enter (`CR` or `LF`)
                    b'\r' | b'\n' => {
                        if let Some(action) = self.submit_draft() {
                            actions.push(action);
                        }
                    }
                    // Ctrl-C: clear draft if non-empty, else cancel active turn
                    0x03 => {
                        if !self.draft.is_empty() {
                            self.draft.clear();
                            self.cursor = 0;
                            self.draft_rev = self.draft_rev.wrapping_add(1);
                            self.local_warning = None;
                        } else {
                            actions.push(TuiAction::SendFrame(AttachFrame {
                                kind: "cancel".to_owned(),
                                ..AttachFrame::default()
                            }));
                        }
                    }
                    // Backspace (`DEL` or `BS`)
                    0x7f | 0x08 => self.backspace(),
                    // Ctrl-A: move cursor to start of draft
                    0x01 => self.cursor = 0,
                    // Ctrl-E: move cursor to end of draft
                    0x05 => self.cursor = self.draft.len(),
                    // Ctrl-K: kill to end of draft
                    0x0b => {
                        if self.cursor < self.draft.len() {
                            self.draft.truncate(self.cursor);
                            self.draft_rev = self.draft_rev.wrapping_add(1);
                            self.local_warning = None;
                        }
                    }
                    // Ctrl-U: clear draft if non-empty, else scroll transcript up
                    0x15 => {
                        if !self.draft.is_empty() {
                            self.draft.clear();
                            self.cursor = 0;
                            self.draft_rev = self.draft_rev.wrapping_add(1);
                            self.local_warning = None;
                        } else {
                            self.scroll_up(10);
                        }
                    }
                    // Ctrl-D: scroll transcript down
                    0x04 => self.scroll_down(10),
                    // Ctrl-W: delete word backward
                    0x17 => self.delete_word_backward(),
                    // Tab
                    b'\t' => self.insert_char(' '),
                    // Printable ASCII
                    0x20..=0x7e => self.insert_char(char::from(b)),
                    // Multi-byte UTF-8
                    0x80..=0xff => {
                        self.utf8_buf.push(b);
                        if let Ok(s) = std::str::from_utf8(&self.utf8_buf) {
                            let owned = s.to_owned();
                            self.utf8_buf.clear();
                            for ch in owned.chars() {
                                if !ch.is_control() {
                                    self.insert_char(ch);
                                }
                            }
                        } else if self.utf8_buf.len() >= 4 {
                            self.utf8_buf.clear();
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    pub fn flush_pending_esc(&mut self) {
        if self.input_mode == InputMode::Esc {
            self.input_mode = InputMode::Ground;
        }
    }

    fn handle_csi(&mut self, seq: &[u8]) {
        match seq {
            b"200~" => {
                self.paste_buf.clear();
                self.input_mode = InputMode::InPaste;
            }
            b"D" | b"OD" => self.move_left(),
            b"C" | b"OC" => self.move_right(),
            b"H" | b"OH" | b"1~" => self.cursor = 0,
            b"F" | b"OF" | b"4~" => self.cursor = self.draft.len(),
            b"3~" => self.delete_forward(),
            b"5~" => self.scroll_up(10),
            b"6~" => self.scroll_down(10),
            b"A" | b"OA" => self.scroll_up(1),
            b"B" | b"OB" => self.scroll_down(1),
            _ => {}
        }
    }

    fn insert_char(&mut self, ch: char) {
        if self.cursor > self.draft.len() || !self.draft.is_char_boundary(self.cursor) {
            self.cursor = self.draft.len();
        }
        self.draft.insert(self.cursor, ch);
        self.cursor += ch.len_utf8();
        self.draft_rev = self.draft_rev.wrapping_add(1);
        self.local_warning = None;
    }

    fn insert_pasted_bytes(&mut self, body: &[u8]) {
        let text = String::from_utf8_lossy(body);
        // Preserve raw pasted UTF-8 content verbatim (normalizing only CR/CRLF
        // line endings) so stored drafts remain 100% faithful; all display
        // sanitization runs strictly at render time (`HS-ACP-009`).
        let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
        if normalized.is_empty() {
            return;
        }
        if self.cursor > self.draft.len() || !self.draft.is_char_boundary(self.cursor) {
            self.cursor = self.draft.len();
        }
        self.draft.insert_str(self.cursor, &normalized);
        self.cursor += normalized.len();
        self.draft_rev = self.draft_rev.wrapping_add(1);
        self.local_warning = None;
    }

    fn move_left(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let mut next = self.cursor - 1;
        while next > 0 && !self.draft.is_char_boundary(next) {
            next -= 1;
        }
        self.cursor = next;
    }

    fn move_right(&mut self) {
        if self.cursor >= self.draft.len() {
            return;
        }
        let mut next = self.cursor + 1;
        while next < self.draft.len() && !self.draft.is_char_boundary(next) {
            next += 1;
        }
        self.cursor = next;
    }

    fn backspace(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let prev = self.cursor;
        self.move_left();
        self.draft.drain(self.cursor..prev);
        self.draft_rev = self.draft_rev.wrapping_add(1);
        self.local_warning = None;
    }

    fn delete_forward(&mut self) {
        if self.cursor >= self.draft.len() {
            return;
        }
        let start = self.cursor;
        let mut end = start + 1;
        while end < self.draft.len() && !self.draft.is_char_boundary(end) {
            end += 1;
        }
        self.draft.drain(start..end);
        self.draft_rev = self.draft_rev.wrapping_add(1);
        self.local_warning = None;
    }

    fn delete_word_backward(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let end = self.cursor;
        let mut pos = end;
        while pos > 0 {
            let mut prev = pos - 1;
            while prev > 0 && !self.draft.is_char_boundary(prev) {
                prev -= 1;
            }
            let ch = self.draft[prev..pos].chars().next();
            if ch.is_some_and(char::is_whitespace) {
                pos = prev;
            } else {
                break;
            }
        }
        while pos > 0 {
            let mut prev = pos - 1;
            while prev > 0 && !self.draft.is_char_boundary(prev) {
                prev -= 1;
            }
            let ch = self.draft[prev..pos].chars().next();
            if ch.is_some_and(|c| !c.is_whitespace()) {
                pos = prev;
            } else {
                break;
            }
        }
        self.draft.drain(pos..end);
        self.cursor = pos;
        self.draft_rev = self.draft_rev.wrapping_add(1);
        self.local_warning = None;
    }

    fn scroll_up(&mut self, lines: usize) {
        self.scroll_offset = self.scroll_offset.saturating_add(lines).min(100_000);
    }

    fn scroll_down(&mut self, lines: usize) {
        self.scroll_offset = self.scroll_offset.saturating_sub(lines);
    }

    /// Preflights both queue byte cap (`32 KiB`) and exact serialized wire
    /// `AttachFrame` JSON+Base64+newline byte ceiling (`<= 65,536 B`) before
    /// sending (`HS-ACP-008`, Gate-1 R2 P1-5), keeping `draft` untouched on
    /// refusal or overflow until a matching `PromptAck { accepted: true }` arrives.
    fn submit_draft(&mut self) -> Option<TuiAction> {
        if self.pending_submit.is_some() {
            self.local_warning = Some("waiting for previous prompt ack...".to_owned());
            return None;
        }
        if self.draft.trim().is_empty() {
            self.local_warning = Some("empty prompt".to_owned());
            return None;
        }
        if HUMAN_SOURCE_LEN.saturating_add(self.draft.len()) > MAX_INTERACTIVE_QUEUE_BYTES {
            self.local_warning =
                Some("prompt exceeds 32 KiB interactive queue cap (draft preserved)".to_owned());
            return None;
        }
        let next_seq = self.req_seq.wrapping_add(1);
        let req_id = format!("tui-{next_seq}");
        let submit = AcpPromptSubmit {
            req_id: req_id.clone(),
            text: self.draft.clone(),
        };
        let frame = match encode_acp_prompt_frame(&submit) {
            Ok(frame) => frame,
            Err(_) => {
                self.local_warning = Some(
                    "prompt exceeds 64 KiB wire frame ceiling after escaping (draft preserved)"
                        .to_owned(),
                );
                return None;
            }
        };
        self.req_seq = next_seq;
        self.pending_submit = Some((req_id, self.draft_rev));
        self.local_warning = None;
        self.scroll_offset = 0;
        Some(TuiAction::SendFrame(frame))
    }

    /// Renders ONLY the bounded viewport window (`transcript_rows` + `scroll_offset`)
    /// by scanning entries from newest to oldest so huge streaming turns remain
    /// `O((rows + scroll_offset) * cols)` per redraw (`HS-ACP-008`, `HS-ACP-009`).
    fn rendered_viewport_lines(
        &self,
        width: usize,
        transcript_rows: usize,
    ) -> (Vec<String>, usize) {
        let width = width.max(10);
        let need_lines = transcript_rows.saturating_add(self.scroll_offset);
        let max_tail_bytes = need_lines
            .saturating_mul(width)
            .saturating_mul(4)
            .saturating_add(4096);
        let mut chunks: Vec<Vec<String>> = Vec::new();
        let mut collected = 0usize;
        let mut exhausted = true;
        for entry in self.entries.iter().rev() {
            let mut lines = Vec::new();
            match entry {
                TranscriptEntry::TurnStart { badge, text, .. } => {
                    let slice = utf8_tail_slice(text, max_tail_bytes);
                    let prefix = format!("{badge} ");
                    push_wrapped_prefixed(&mut lines, &prefix, slice, width);
                }
                TranscriptEntry::Assistant { text, .. } => {
                    let slice = utf8_tail_slice(text, max_tail_bytes);
                    push_wrapped_prefixed(&mut lines, "[agent] ", slice, width);
                }
                TranscriptEntry::ToolCall { title, status, .. } => {
                    let label = if title.is_empty() { "tool" } else { title };
                    let summary = if status.is_empty() {
                        format!("[tool] {label}")
                    } else {
                        format!("[tool] {label} ({status})")
                    };
                    push_wrapped_plain(&mut lines, &summary, width);
                }
                TranscriptEntry::TurnEnd {
                    stop_reason, error, ..
                } => {
                    let msg = if error.is_empty() {
                        format!("[turn] {stop_reason}")
                    } else {
                        format!("[turn] {stop_reason}: {error}")
                    };
                    push_wrapped_plain(&mut lines, &msg, width);
                }
                TranscriptEntry::SystemNotice { level, text } => {
                    let slice = utf8_tail_slice(text, max_tail_bytes);
                    let prefix = if level == "error" { "[err] " } else { "[sys] " };
                    push_wrapped_prefixed(&mut lines, prefix, slice, width);
                }
            }
            collected = collected.saturating_add(lines.len());
            chunks.push(lines);
            if collected >= need_lines {
                exhausted = false;
                break;
            }
        }
        let mut all_lines = Vec::with_capacity(collected);
        for chunk in chunks.into_iter().rev() {
            all_lines.extend(chunk);
        }
        let eff_scroll = if exhausted {
            self.scroll_offset
                .min(all_lines.len().saturating_sub(transcript_rows))
        } else {
            self.scroll_offset
        };
        let end_idx = all_lines.len().saturating_sub(eff_scroll);
        let start_idx = end_idx.saturating_sub(transcript_rows);
        (all_lines[start_idx..end_idx].to_vec(), eff_scroll)
    }

    /// Renders the complete split-screen ANSI frame into an in-memory buffer.
    /// Every user/transcript byte has already passed through `TerminalSanitizer`;
    /// only trusted TUI layout CSI codes are emitted.
    pub fn render(&self, rows: u16, cols: u16, sync_wrap: bool) -> Vec<u8> {
        let rows = usize::from(rows.max(4));
        let cols = usize::from(cols.max(20));
        let transcript_rows = rows.saturating_sub(3);
        let (visible_lines, eff_scroll) = self.rendered_viewport_lines(cols, transcript_rows);

        let mut out = String::with_capacity(rows * cols.min(256) + 256);
        if sync_wrap {
            out.push_str("\x1b[?2026h");
        }
        out.push_str("\x1b[?25l\x1b[H");

        for row_idx in 0..transcript_rows {
            if let Some(line) = visible_lines.get(row_idx) {
                out.push_str(line);
            }
            out.push_str("\x1b[K\r\n");
        }

        // Status bar (row `rows - 2`)
        let scroll_tag = if eff_scroll > 0 {
            format!(" | scroll:+{eff_scroll}")
        } else {
            String::new()
        };
        let send_tag = if self.pending_submit.is_some() {
            " | sending..."
        } else {
            ""
        };
        let frozen_tag = if self.frozen { " | FROZEN" } else { "" };
        let status_line = format!(
            " [acp] {} | {} | fence:{} | q:{}{frozen_tag}{send_tag}{scroll_tag} | detach:{} ",
            self.execution, self.status, self.fence, self.pending_count, self.detach_hint
        );
        let clipped_status = clip_chars(&status_line, cols);
        out.push_str("\x1b[7m");
        out.push_str(&clipped_status);
        let pad = cols.saturating_sub(clipped_status.chars().count());
        for _ in 0..pad {
            out.push(' ');
        }
        out.push_str("\x1b[0m\x1b[K\r\n");

        // Hint / warning row (row `rows - 1`)
        let hint = if let Some(warn) = &self.local_warning {
            format!("! {warn}")
        } else {
            "Enter: send | Ctrl-C: clear/cancel | PgUp/PgDn: scroll | detach: ctrl-] d".to_owned()
        };
        out.push_str(&clip_chars(&hint, cols));
        out.push_str("\x1b[K\r\n");

        // Dedicated human input editor row (row `rows`)
        let prompt_prefix = "you> ";
        let prefix_chars = prompt_prefix.chars().count();
        let avail = cols.saturating_sub(prefix_chars).max(1);
        let display_draft = sanitize_draft_single_line(&self.draft, self.cursor);
        let cursor_char_idx = display_draft.1;
        let draft_chars: Vec<char> = display_draft.0.chars().collect();
        let window_start = if cursor_char_idx >= avail {
            cursor_char_idx + 1 - avail
        } else {
            0
        };
        let window_end = (window_start + avail).min(draft_chars.len());
        out.push_str(prompt_prefix);
        for &ch in &draft_chars[window_start..window_end] {
            out.push(ch);
        }
        out.push_str("\x1b[K");

        // Place hardware cursor on row `rows` at exact input column (1-indexed).
        let cursor_col = prefix_chars + cursor_char_idx.saturating_sub(window_start) + 1;
        out.push_str(&format!("\x1b[{rows};{cursor_col}H\x1b[?25h"));
        if sync_wrap {
            out.push_str("\x1b[?2026l");
        }
        out.into_bytes()
    }
}

fn trim_front_utf8(s: &mut String, max_bytes: usize) {
    if s.len() <= max_bytes {
        return;
    }
    let mut cut = s.len().saturating_sub(max_bytes);
    while cut < s.len() && !s.is_char_boundary(cut) {
        cut += 1;
    }
    s.drain(..cut);
}

fn utf8_tail_slice(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut start = s.len().saturating_sub(max_bytes);
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    &s[start..]
}

fn format_source_badge(source: &str) -> String {
    let clean = sanitize_terminal_text(source, true);
    if clean == "human" {
        "[you]".to_owned()
    } else if let Some(rest) = clean.strip_prefix("ingress:") {
        let slot = rest.split(':').next().unwrap_or("");
        if slot.is_empty() {
            "[ingress]".to_owned()
        } else {
            format!("[{slot}]")
        }
    } else if clean.starts_with("reminder:") {
        "[reminder]".to_owned()
    } else if clean == "goal" || clean == "nudge" {
        "[goal]".to_owned()
    } else if clean.starts_with("wake") {
        "[wake]".to_owned()
    } else if clean == "enqueue" || clean.is_empty() {
        "[enqueue]".to_owned()
    } else {
        format!("[{clean}]")
    }
}

fn sanitize_draft_single_line(draft: &str, byte_cursor: usize) -> (String, usize) {
    let mut clamped = byte_cursor.min(draft.len());
    while clamped > 0 && !draft.is_char_boundary(clamped) {
        clamped -= 1;
    }
    let left = draft[..clamped].replace(['\n', '\r'], " / ");
    let right = draft[clamped..].replace(['\n', '\r'], " / ");
    let mut san = TerminalSanitizer::new(true);
    let mut out = san.push(&left);
    let cursor_chars = out.chars().count();
    out.push_str(&san.push(&right));
    out.push_str(&san.finish());
    (out, cursor_chars)
}

fn clip_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn push_wrapped_prefixed(lines: &mut Vec<String>, prefix: &str, text: &str, width: usize) {
    let mut first = true;
    for raw_line in text.split('\n') {
        let full = if first {
            first = false;
            format!("{prefix}{raw_line}")
        } else {
            format!("  {raw_line}")
        };
        push_wrapped_plain(lines, &full, width);
    }
}

fn push_wrapped_plain(lines: &mut Vec<String>, text: &str, width: usize) {
    if text.is_empty() {
        lines.push(String::new());
        return;
    }
    let mut cur = String::new();
    let mut count = 0usize;
    for ch in text.chars() {
        if count >= width {
            lines.push(std::mem::take(&mut cur));
            count = 0;
        }
        cur.push(ch);
        count += 1;
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
}

/// Interactive `curator-host attach` driver for `interactive_backend = "acp"`
/// (`HS-ACP-008`, `HS-ACP-009`).
pub async fn attach_acp(
    client: &ControlClient,
    execution: &str,
    chord: &str,
    osc_mode: Osc7501Mode,
) -> Result<()> {
    let mut detach = DetachFilter::new(chord)?;
    let (mut rows, mut cols) = size();
    let (response, stream) = client.attach_stream(execution, rows, cols).await?;
    if response.code != "ok" {
        return Err(CliError::runtime(response.code));
    }
    // Install all signal handlers BEFORE mutating terminal raw mode or alternate
    // screen so an intervening termination signal always runs `RawTerminal::drop`
    // cleanly (`HS-ACP-009`).
    let mut sigwinch = signal(SignalKind::window_change())?;
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sighup = signal(SignalKind::hangup())?;
    let mut sigint = signal(SignalKind::interrupt())?;

    let sync_wrap = !is_apple_terminal_or_dumb(
        std::env::var("TERM_PROGRAM").ok().as_deref(),
        std::env::var("TERM").ok().as_deref(),
    );
    let mut osc = Osc7501Emitter::for_stdout(osc_mode);
    let _ = osc.emit_state(&response.state);
    let _raw = RawTerminal::enter_for_acp()?;
    let (mut input_rx, input_reader) = InputReader::start()?;
    let mut state = AcpTuiState::new(execution, chord);
    let initial_detail = format!(
        "{} fence={}{}",
        if response.state.frozen { "frozen" } else { "ready" },
        response
            .state
            .fence
            .map_or("open", sanctuary_wire::WireFence::as_str),
        if response.state.frozen {
            " frozen=true"
        } else {
            ""
        }
    );
    state.apply_event(AcpAttachEvent::Status {
        seq: 0,
        input_state: response.state.input_state.unwrap_or(WireInputState::Idle),
        queued: response.state.pending_interactive.len(),
        acp_session_id: response.state.acp_session_id.clone(),
        detail: initial_detail,
    });
    let _ = output(&state.render(rows, cols, sync_wrap));

    let (mut writer, mut reader) = stream.into_split();

    let outcome: Result<AttachExitReason> = 'attach: loop {
        tokio::select! {
            frame = reader.recv_frame() => match frame {
                Ok(Some(f)) => match f.kind.as_str() {
                    "acp_event" => {
                        if let Ok(ev) = serde_json::from_slice::<AcpAttachEvent>(&f.data) {
                            state.apply_event(ev);
                            let _ = output(&state.render(rows, cols, sync_wrap));
                        }
                    }
                    "exit" => break Ok(AttachExitReason::RemoteExit),
                    "detach" => break Ok(AttachExitReason::RemoteDetach),
                    _ => break Err(CliError::runtime("invalid_attach_frame")),
                },
                Ok(None) => break Ok(AttachExitReason::RemoteEof),
                Err(err) => break Err(err.into()),
            },
            chunk = input_rx.recv() => match chunk {
                None => {
                    let (actions, _) = state.flush_eof_with_detach(&mut detach);
                    for action in actions {
                        let TuiAction::SendFrame(af) = action;
                        let _ = writer.send_frame(&af).await;
                    }
                    let _ = writer
                        .send_frame(&AttachFrame {
                            kind: "detach".to_owned(),
                            ..AttachFrame::default()
                        })
                        .await;
                    let _ = tokio::time::timeout(
                        Duration::from_millis(200),
                        reader.recv_frame(),
                    )
                    .await;
                    break Ok(AttachExitReason::Detached);
                }
                Some(Err(err)) => break Err(err.into()),
                Some(Ok(bytes)) => {
                    let (actions, detached) = state.feed_input_with_detach(&bytes, &mut detach);
                    for action in actions {
                        let TuiAction::SendFrame(af) = action;
                        if let Err(err) = writer.send_frame(&af).await {
                            break 'attach Err(err.into());
                        }
                    }
                    let _ = output(&state.render(rows, cols, sync_wrap));
                    if detached {
                        let _ = writer
                            .send_frame(&AttachFrame {
                                kind: "detach".to_owned(),
                                ..AttachFrame::default()
                            })
                            .await;
                        let _ = tokio::time::timeout(
                            Duration::from_millis(250),
                            reader.recv_frame(),
                        )
                        .await;
                        break Ok(AttachExitReason::Detached);
                    }
                }
            },
            _ = sigwinch.recv() => {
                let (new_rows, new_cols) = size();
                if (new_rows, new_cols) != (rows, cols) {
                    rows = new_rows;
                    cols = new_cols;
                    let _ = writer
                        .send_frame(&AttachFrame {
                            kind: "resize".to_owned(),
                            rows,
                            cols,
                            ..AttachFrame::default()
                        })
                        .await;
                    let _ = output(&state.render(rows, cols, sync_wrap));
                }
            }
            _ = sigterm.recv() => break Ok(AttachExitReason::Signal("SIGTERM")),
            _ = sighup.recv() => break Ok(AttachExitReason::Signal("SIGHUP")),
            _ = sigint.recv() => break Ok(AttachExitReason::Signal("SIGINT")),
        }
    };

    drop(input_reader);
    drop(_raw);
    osc.clear_now();
    eprintln!("{}", format_attach_disconnect(execution, &outcome));
    outcome.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sanctuary_wire::{AcpPromptSubmit, MAX_FRAME_BYTES};

    #[test]
    fn external_streaming_never_corrupts_local_human_draft() -> Result<()> {
        let mut tui = AcpTuiState::new("seat-a", "ctrl-] d");
        // Human types half a sentence.
        let actions = tui.feed_input(b"please review ");
        assert!(actions.is_empty());
        assert_eq!(tui.draft(), "please review ");

        // Concurrent external turn arrives and streams chunks + tool call + turn end.
        tui.apply_event(AcpAttachEvent::TurnStart {
            seq: 1,
            turn_id: "t-1-1".into(),
            source: "ingress:chat:bridge".into(),
            text: "external ping".into(),
            continuation: false,
        });
        tui.apply_event(AcpAttachEvent::AssistantChunk {
            seq: 2,
            turn_id: "t-1-1".into(),
            text: "handling external ping".into(),
        });
        tui.apply_event(AcpAttachEvent::ToolCall {
            seq: 3,
            turn_id: "t-1-1".into(),
            tool_call_id: "tc-1".into(),
            title: "Read file".into(),
            status: "completed".into(),
        });
        tui.apply_event(AcpAttachEvent::TurnEnd {
            seq: 4,
            turn_id: "t-1-1".into(),
            stop_reason: "end_turn".into(),
            error: String::new(),
        });

        // Human draft is 100% untouched byte-for-byte!
        assert_eq!(tui.draft(), "please review ");

        // Human finishes typing and presses Enter.
        let actions = tui.feed_input(b"the diff\r");
        assert_eq!(actions.len(), 1);
        let TuiAction::SendFrame(frame) = &actions[0];
        assert_eq!(frame.kind, "prompt");
        let parsed: AcpPromptSubmit = serde_json::from_slice(&frame.data)?;
        assert_eq!(parsed.text, "please review the diff");
        // Draft stays intact until PromptAck { accepted: true } arrives!
        assert_eq!(tui.draft(), "please review the diff");

        // Matching PromptAck clears draft cleanly.
        tui.apply_event(AcpAttachEvent::prompt_ack(
            5,
            parsed.req_id,
            true,
            "ok",
            "queued",
        ));
        assert_eq!(tui.draft(), "");
        Ok(())
    }

    #[test]
    fn prompt_ack_soft_refusal_and_frame_overflow_preserve_draft() -> Result<()> {
        let mut tui = AcpTuiState::new("seat-a", "ctrl-] d");
        let _ = tui.feed_input(b"secret command");
        let actions = tui.feed_input(b"\r");
        assert_eq!(actions.len(), 1);
        let TuiAction::SendFrame(frame) = &actions[0];
        let parsed: AcpPromptSubmit = serde_json::from_slice(&frame.data)?;

        // Soft refusal keeps draft intact and shows warning.
        tui.apply_event(AcpAttachEvent::prompt_ack(
            1,
            parsed.req_id,
            false,
            "input_guard_blocked",
            "blocked by policy",
        ));
        assert_eq!(tui.draft(), "secret command");
        assert!(
            tui.local_warning()
                .is_some_and(|w| w.contains("input_guard_blocked"))
        );

        // Worst-case JSON-escaped 24,576 quotes exceeds 64 KiB AttachFrame ceiling:
        // preflight MUST reject locally and preserve draft intact!
        let mut big = AcpTuiState::new("seat-a", "ctrl-] d");
        let quotes = "\"".repeat(24_576);
        let _ = big.feed_input(quotes.as_bytes());
        assert_eq!(big.draft().len(), 24_576);
        let actions = big.feed_input(b"\r");
        assert!(actions.is_empty());
        assert_eq!(big.draft().len(), 24_576);
        assert!(big.local_warning().is_some());

        // Sanity: raw payload below 64 KiB wire frame encodes cleanly.
        let ok_frame = encode_acp_prompt_frame(&AcpPromptSubmit {
            req_id: "tui-1".to_owned(),
            text: "hello".to_owned(),
        })
        .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(serde_json::to_vec(&ok_frame)?.len() < MAX_FRAME_BYTES);
        Ok(())
    }

    #[test]
    fn split_escape_and_bidi_sequences_are_stripped_from_rendered_output() -> Result<()> {
        let mut tui = AcpTuiState::new("seat-a", "ctrl-] d");
        // Split OSC + CSI + bracketed paste + bidi across chunk boundaries.
        tui.apply_event(AcpAttachEvent::AssistantChunk {
            seq: 1,
            turn_id: "t-1-1".into(),
            text: "safe \x1b]52;c;".into(),
        });
        tui.apply_event(AcpAttachEvent::AssistantChunk {
            seq: 2,
            turn_id: "t-1-1".into(),
            text: "YWJj\x07 \x1b[200~inject\x1b[201~ \u{202E}rtl\u{009B}31mred".into(),
        });
        tui.apply_event(AcpAttachEvent::TurnEnd {
            seq: 3,
            turn_id: "t-1-1".into(),
            stop_reason: "end_turn".into(),
            error: String::new(),
        });
        let rendered = String::from_utf8(tui.render(24, 80, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(rendered.contains("safe"));
        assert!(rendered.contains("inject"));
        assert!(rendered.contains("rtl"));
        assert!(rendered.contains("red"));
        assert!(!rendered.contains("52;c;"));
        assert!(!rendered.contains("YWJj"));
        assert!(!rendered.contains("\x1b[200~"));
        assert!(!rendered.contains('\u{202E}'));
        assert!(!rendered.contains('\u{009B}'));
        Ok(())
    }

    #[test]
    fn turn_start_chunk_sanitizer_multiline_paste_bidi_draft_overflow_and_display_budget() -> Result<()> {
        // 1. Split OSC across chunked `TurnStart` frames must be stripped completely.
        let mut tui = AcpTuiState::new("seat-a", "ctrl-] d");
        tui.apply_event(AcpAttachEvent::TurnStart {
            seq: 1,
            turn_id: "t-2-1".into(),
            source: "ingress:chat:bridge".into(),
            text: "hello \x1b]52;c;".into(),
            continuation: false,
        });
        tui.apply_event(AcpAttachEvent::TurnStart {
            seq: 2,
            turn_id: "t-2-1".into(),
            source: "ingress:chat:bridge".into(),
            text: "c2VjcmV0\x07 world\nline2".into(),
            continuation: true,
        });
        tui.apply_event(AcpAttachEvent::TurnEnd {
            seq: 3,
            turn_id: "t-2-1".into(),
            stop_reason: "end_turn".into(),
            error: String::new(),
        });
        let rendered = String::from_utf8(tui.render(24, 80, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(rendered.contains("[chat] hello  world"));
        assert!(rendered.contains("  line2"));
        assert!(!rendered.contains("52;c;"));
        assert!(!rendered.contains("c2VjcmV0"));

        // 2. Multi-line bracketed paste preserves `\n` in submitted prompt, while
        //    directly typed bidi control chars are stripped at render time!
        let mut editor = AcpTuiState::new("seat-a", "ctrl-] d");
        let _ = editor.feed_input(b"\x1b[200~line1\r\nline2\nline3\x1b[201~");
        assert_eq!(editor.draft(), "line1\nline2\nline3");
        let _ = editor.feed_input("\u{202E}ok".as_bytes());
        let rendered_draft = String::from_utf8(editor.render(12, 80, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(!rendered_draft.contains('\u{202E}'));
        assert!(rendered_draft.contains("line1 / line2 / line3ok"));

        // 3. Oversized (>64 KiB) bracketed paste stays in overflow discard mode until
        //    `\x1b[201~`, never executes embedded `\r` or Ctrl-C, and preserves prior draft!
        let mut over = AcpTuiState::new("seat-a", "ctrl-] d");
        let _ = over.feed_input(b"keep-this-draft");
        let mut huge_paste = Vec::with_capacity(MAX_PASTE_BUFFER_BYTES + 128);
        huge_paste.extend_from_slice(b"\x1b[200~");
        huge_paste.extend(std::iter::repeat_n(b'X', MAX_PASTE_BUFFER_BYTES + 16));
        huge_paste.extend_from_slice(b"\r\n\x03\x15ignored_after_cap\x1b[201~");
        let actions = over.feed_input(&huge_paste);
        assert!(actions.is_empty());
        assert_eq!(over.draft(), "keep-this-draft");
        assert!(over.local_warning().is_some());
        // After terminator, editor returns cleanly to Ground mode.
        let _ = over.feed_input(b"!");
        assert_eq!(over.draft(), "keep-this-draft!");

        // 4. Detach chord embedded inside normal OR overflowing bracketed paste
        //    MUST NOT detach and MUST preserve draft; fragmented `\x1b` + `[200~`
        //    MUST enter paste mode even after an explicit `flush_pending_esc`
        //    (simulating >200 ms delay between `\x1b` and `[200~`) AND even when
        //    `--detach-key "ctrl-[ ["` overlaps the opening paste delimiter (`HS-ACP-009`)!
        let mut detach = DetachFilter::new("ctrl-] d")?;
        let mut pdet = AcpTuiState::new("seat-a", "ctrl-] d");
        let (a1, d1) = pdet.feed_input_with_detach(b"\x1b", &mut detach);
        assert!(a1.is_empty() && !d1);
        // Even if `flush_pending_esc` is invoked after a long delay, `paste_start_buf`
        // MUST NOT expire the opening paste delimiter!
        pdet.flush_pending_esc();
        let (a2, d2) =
            pdet.feed_input_with_detach(b"[200~hello \x1dd\r\nworld\x1b[201~", &mut detach);
        assert!(a2.is_empty() && !d2);
        assert_eq!(pdet.draft(), "hello \x1dd\nworld");

        // Configured `--detach-key "ctrl-[ ["` MUST NOT eat `\x1b[` of a paste
        // delimiter (fragmented or contiguous), while a real `ctrl-[ [` followed
        // by a non-paste byte still detaches cleanly!
        let mut esc_detach = DetachFilter::new("ctrl-[ [")?;
        let mut esc_tui = AcpTuiState::new("seat-a", "ctrl-[ [");
        let (ea1, ed1) = esc_tui.feed_input_with_detach(b"\x1b[", &mut esc_detach);
        assert!(ea1.is_empty() && !ed1);
        let (ea2, ed2) =
            esc_tui.feed_input_with_detach(b"200~pasted \x1b[\r\nline2\x1b[201~", &mut esc_detach);
        assert!(ea2.is_empty() && !ed2);
        assert_eq!(esc_tui.draft(), "pasted \x1b[\nline2");
        // Verify arrow keys (`\x1b[A`) still work after mismatching `\x1b[200~`!
        let mut arrow_tui = AcpTuiState::new("seat-a", "ctrl-] d");
        let mut arrow_det = DetachFilter::new("ctrl-] d")?;
        let (aa, ad) = arrow_tui.feed_input_with_detach(b"\x1b[A", &mut arrow_det);
        assert!(aa.is_empty() && !ad);
        assert_eq!(arrow_tui.scroll_offset(), 1);
        // Verify stray ESC right before `\x1b[200~` still frames the paste cleanly!
        let (ea3, ed3) = esc_tui.feed_input_with_detach(b"\x1b\x1b[200~+ok\x1b[201~", &mut esc_detach);
        assert!(ea3.is_empty() && !ed3);
        assert_eq!(esc_tui.draft(), "pasted \x1b[\nline2+ok");
        // Real `ctrl-[ [` followed by non-`2` triggers detach via `DetachFilter`!
        let (_, ed4) = esc_tui.feed_input_with_detach(b"\x1b[ ", &mut esc_detach);
        assert!(ed4);

        // Oversized paste containing `ctrl-] d` after the 64 KiB boundary must NOT detach!
        let mut big_det = Vec::with_capacity(MAX_PASTE_BUFFER_BYTES + 64);
        big_det.extend_from_slice(b"\x1b[200~");
        big_det.extend(std::iter::repeat_n(b'Z', MAX_PASTE_BUFFER_BYTES + 8));
        big_det.extend_from_slice(b"\x1dd\r\n\x1b[201~");
        let (a3, d3) = pdet.feed_input_with_detach(&big_det, &mut detach);
        assert!(a3.is_empty() && !d3);
        assert_eq!(pdet.draft(), "hello \x1dd\nworld");

        // After paste ends, normal `ctrl-] d` detaches cleanly!
        let (_, d4) = pdet.feed_input_with_detach(&[0x1d, b'd'], &mut detach);
        assert!(d4);

        // 5. Streaming assistant turn enforces `MAX_DISPLAY_BYTES` on UTF-8 boundaries.
        let mut stream = AcpTuiState::new("seat-a", "ctrl-] d");
        let chunk = "é".repeat(16_384); // 32 KiB valid multi-byte UTF-8
        for i in 1..=24u64 {
            stream.apply_event(AcpAttachEvent::AssistantChunk {
                seq: i,
                turn_id: "t-big".into(),
                text: chunk.clone(),
            });
        }
        assert!(stream.display_bytes <= MAX_DISPLAY_BYTES);
        let frame = stream.render(24, 80, false);
        assert!(!frame.is_empty());
        Ok(())
    }
}
