//! Host-owned split-input terminal UI for `interactive_backend = "acp"`
//! (`SPEC-013` `HS-ACP-008`, `HS-ACP-009`, `DIR-259`).
//!
//! Renders a copy-safe DECSTBM scrollable transcript (native terminal auto-wrap
//! `\x1b[?7h`, zero synthetic `\r\n` inside logical lines, zero off-by-1 margin
//! drops) above a pinned bottom input dock with multi-line & bracketed-paste
//! editing, thought streaming + `Ctrl+O` expand/collapse, colored tool-call
//! status dots, safe Markdown + strictly validated OSC 8 hyperlinks, and
//! runtime-agnostic `/` slash-command autocomplete, `/model`, and `/usage`.

use crate::{
    CliError, Result,
    terminal::{
        AttachExitReason, DetachFilter, InputReader, Osc7501Emitter, Osc7501Mode, RawTerminal,
        format_attach_disconnect, is_apple_terminal_or_dumb, output, size,
    },
};
use sanctuary_transport::ControlClient;
use sanctuary_wire::{
    AcpAttachEvent, AcpPromptSubmit, AcpSetModelSubmit, AttachFrame, ModelOption, SlashCommand,
    TerminalSanitizer, TurnUsage, WireInputState, encode_acp_prompt_frame,
    encode_acp_set_model_frame, sanitize_terminal_text, validate_acp_model_id,
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    time::{Duration, Instant},
};
use tokio::signal::unix::{SignalKind, signal};

const MAX_DISPLAY_ENTRIES: usize = 2048;
const MAX_DISPLAY_BYTES: usize = 512 * 1024;
const MAX_ASSISTANT_LINES: usize = 8192;
const MAX_VIEWPORT_EMIT_BYTES: usize = 64 * 1024;
const MAX_INTERACTIVE_QUEUE_BYTES: usize = 32 * 1024;
const HUMAN_SOURCE_LEN: usize = "human".len();
const MAX_KEY_CSI_BYTES: usize = 64;
const MAX_PASTE_BUFFER_BYTES: usize = 64 * 1024;
const MAX_TURN_CONTEXT_TRACKED: usize = 512;
const MAX_OSC8_URL_BYTES: usize = 2048;
const PASTE_START_SEQ: &[u8] = b"\x1b[200~";
const PASTE_END_SEQ: &[u8] = b"\x1b[201~";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ColorProfile {
    /// `TERM=dumb` or `NO_COLOR`: ZERO SGR codes (incl. `\x1b[0m`) and ZERO OSC 8.
    None,
    /// Curated 256-color palette (universally safe across Apple Terminal, iTerm2,
    /// Ghostty, WezTerm, Alacritty, Kitty, tmux).
    #[default]
    Ansi256,
}

impl ColorProfile {
    pub fn detect() -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        let dumb = std::env::var("TERM")
            .ok()
            .is_some_and(|t| t.eq_ignore_ascii_case("dumb"));
        if no_color || dumb {
            Self::None
        } else {
            Self::Ansi256
        }
    }

    pub fn emits_styling(self) -> bool {
        self != Self::None
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum TuiAction {
    SendFrame(AttachFrame),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AssistantLine {
    text: String,
    in_code_fence: bool,
    osc8_disabled: bool,
    markdown_disabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TranscriptEntry {
    TurnStart {
        turn_id: String,
        is_human: bool,
        badge: String,
        text: String,
    },
    Thought {
        turn_id: String,
        text: String,
        started_at: Instant,
        finished_at: Option<Instant>,
        replayed_no_timer: bool,
    },
    Assistant {
        turn_id: String,
        lines: VecDeque<AssistantLine>,
    },
    ToolCall {
        turn_id: String,
        tool_call_id: String,
        kind: String,
        title: String,
        status: String,
        detail: String,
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

#[derive(Clone, Debug, PartialEq, Eq)]
struct ModelSelectorPopup {
    selected: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LayoutGeometry {
    rows: usize,
    cols: usize,
    use_decstbm: bool,
    transcript_rows: usize,
    popup_rows: usize,
    has_warning_row: bool,
    has_rules: bool,
    input_rows: usize,
    has_status_row: bool,
    dock_rows: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RenderedPopupItem {
    label: String,
    description: String,
    active_marker: bool,
    selected: bool,
}

/// Pure, deterministically testable state machine for the host-owned ACP
/// O(1) incremental Markdown code-fence line recognizer independent of display
/// truncation and arbitrary leading indentation (`DIR-259`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum FenceLineState {
    #[default]
    LeadingWhitespace,
    Backticks(u8),
    IsFence,
    NotFence,
}

impl FenceLineState {
    fn feed(&mut self, ch: char) {
        *self = match *self {
            Self::LeadingWhitespace => {
                if ch.is_whitespace() {
                    Self::LeadingWhitespace
                } else if ch == '`' {
                    Self::Backticks(1)
                } else {
                    Self::NotFence
                }
            }
            Self::Backticks(1) => {
                if ch == '`' {
                    Self::Backticks(2)
                } else {
                    Self::NotFence
                }
            }
            Self::Backticks(2) => {
                if ch == '`' {
                    Self::IsFence
                } else {
                    Self::NotFence
                }
            }
            Self::Backticks(_) | Self::IsFence => Self::IsFence,
            Self::NotFence => Self::NotFence,
        };
    }
}

/// split-input TUI (`HS-ACP-008`, `HS-ACP-009`, `DIR-259`).
pub struct AcpTuiState {
    execution: String,
    detach_hint: String,
    color_profile: ColorProfile,
    acp_v2: bool,
    acp_session_id: String,
    current_model: String,
    available_models: Vec<ModelOption>,
    available_commands: Vec<SlashCommand>,
    last_turn_usage: TurnUsage,
    session_usage: TurnUsage,
    fence: String,
    frozen: bool,
    pending_count: usize,
    status: String,
    replay_done: bool,
    active_turn_id: Option<String>,
    details_expanded: bool,
    entries: VecDeque<TranscriptEntry>,
    display_bytes: usize,
    transcript_rev: u64,
    last_rendered: Option<(u16, u16, usize, u64)>,
    decstbm_active: bool,
    /// Persistent stateful sanitizers across chunked frames (`HS-ACP-009`).
    turn_start_sanitizer: TerminalSanitizer,
    turn_start_sanitizer_turn: String,
    thought_sanitizer: TerminalSanitizer,
    thought_sanitizer_turn: String,
    assistant_sanitizer: TerminalSanitizer,
    assistant_sanitizer_turn: String,
    /// Turn-scoped Markdown continuity checkpoints (`DIR-259`).
    seen_turn_starts: HashSet<String>,
    seen_turn_order: VecDeque<String>,
    turn_code_fence: HashMap<String, bool>,
    turn_fence_line: HashMap<String, FenceLineState>,
    turn_unknown_context: HashSet<String>,
    scroll_offset: usize,
    draft: String,
    cursor: usize,
    draft_rev: u64,
    req_seq: u64,
    model_info_rev: u64,
    pending_submit: Option<(String, u64)>,
    pending_model_req: Option<(String, u64)>,
    local_warning: Option<String>,
    slash_selected: usize,
    slash_popup_dismissed: bool,
    model_popup: Option<ModelSelectorPopup>,
    input_mode: InputMode,
    /// Pre-`DetachFilter` zero-timeout matcher for `PASTE_START_SEQ` (`\x1b[200~`).
    paste_start_buf: Vec<u8>,
    /// True when `[0x1b]` in `paste_start_buf` is a tentative paste opener
    /// retained solely from double-Esc popup dismissal (`DIR-259`).
    popup_dismiss_tentative_esc: bool,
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
            color_profile: ColorProfile::Ansi256,
            acp_v2: true,
            acp_session_id: String::new(),
            current_model: String::new(),
            available_models: Vec::new(),
            available_commands: Vec::new(),
            last_turn_usage: TurnUsage::default(),
            session_usage: TurnUsage::default(),
            fence: "open".to_owned(),
            frozen: false,
            pending_count: 0,
            status: "connecting".to_owned(),
            replay_done: false,
            active_turn_id: None,
            details_expanded: false,
            entries: VecDeque::new(),
            display_bytes: 0,
            transcript_rev: 1,
            last_rendered: None,
            decstbm_active: false,
            turn_start_sanitizer: TerminalSanitizer::new(false),
            turn_start_sanitizer_turn: String::new(),
            thought_sanitizer: TerminalSanitizer::new(false),
            thought_sanitizer_turn: String::new(),
            assistant_sanitizer: TerminalSanitizer::new(false),
            assistant_sanitizer_turn: String::new(),
            seen_turn_starts: HashSet::new(),
            seen_turn_order: VecDeque::new(),
            turn_code_fence: HashMap::new(),
            turn_fence_line: HashMap::new(),
            turn_unknown_context: HashSet::new(),
            scroll_offset: 0,
            draft: String::new(),
            cursor: 0,
            draft_rev: 0,
            req_seq: 0,
            model_info_rev: 0,
            pending_submit: None,
            pending_model_req: None,
            local_warning: None,
            slash_selected: 0,
            slash_popup_dismissed: false,
            model_popup: None,
            input_mode: InputMode::Ground,
            paste_start_buf: Vec::with_capacity(PASTE_START_SEQ.len()),
            popup_dismiss_tentative_esc: false,
            csi_buf: Vec::new(),
            paste_buf: Vec::new(),
            paste_tail: Vec::new(),
            utf8_buf: Vec::new(),
        }
    }

    pub fn with_color_profile(mut self, profile: ColorProfile) -> Self {
        self.color_profile = profile;
        self
    }

    pub fn with_acp_v2(mut self, acp_v2: bool) -> Self {
        self.acp_v2 = acp_v2;
        self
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

    pub fn details_expanded(&self) -> bool {
        self.details_expanded
    }

    pub fn local_warning(&self) -> Option<&str> {
        self.local_warning.as_deref()
    }

    pub fn current_model(&self) -> &str {
        &self.current_model
    }

    pub fn pending_submit_req_id(&self) -> Option<&str> {
        self.pending_submit.as_ref().map(|(id, _)| id.as_str())
    }

    pub fn has_active_thought(&self) -> bool {
        self.entries
            .iter()
            .rev()
            .take(16)
            .any(|e| matches!(e, TranscriptEntry::Thought { finished_at: None, .. }))
    }

    pub fn bump_thought_tick(&mut self) {
        if self.has_active_thought() {
            self.transcript_rev = self.transcript_rev.wrapping_add(1);
        }
    }

    pub fn invalidate_render_cache(&mut self) {
        self.last_rendered = None;
    }

    fn has_open_popup(&self) -> bool {
        self.model_popup.is_some() || !self.filtered_slash_commands().is_empty()
    }

    fn dismiss_popup(&mut self) -> bool {
        if self.model_popup.take().is_some() {
            self.transcript_rev = self.transcript_rev.wrapping_add(1);
            return true;
        }
        if !self.filtered_slash_commands().is_empty() {
            self.slash_popup_dismissed = true;
            self.transcript_rev = self.transcript_rev.wrapping_add(1);
            return true;
        }
        false
    }

    fn entry_bytes(entry: &TranscriptEntry) -> usize {
        match entry {
            TranscriptEntry::TurnStart {
                turn_id,
                badge,
                text,
                ..
            } => turn_id.len() + badge.len() + text.len(),
            TranscriptEntry::Thought { turn_id, text, .. } => turn_id.len() + text.len(),
            TranscriptEntry::Assistant { turn_id, lines } => {
                turn_id.len()
                    + lines
                        .iter()
                        .map(|l| l.text.len().saturating_add(16))
                        .sum::<usize>()
            }
            TranscriptEntry::ToolCall {
                turn_id,
                tool_call_id,
                kind,
                title,
                status,
                detail,
            } => turn_id.len() + tool_call_id.len() + kind.len() + title.len() + status.len() + detail.len(),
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
                TranscriptEntry::Assistant { turn_id, lines } => {
                    let cap = MAX_DISPLAY_BYTES.saturating_sub(turn_id.len());
                    let mut total: usize = lines
                        .iter()
                        .map(|l| l.text.len().saturating_add(16))
                        .sum();
                    // Drop whole lines from front first so surviving lines keep
                    // their exact computed `in_code_fence` state and newline-only
                    // floods cannot grow `VecDeque<AssistantLine>` unboundedly (`DIR-259`).
                    while (total > cap || lines.len() > MAX_ASSISTANT_LINES) && lines.len() > 1 {
                        if let Some(old) = lines.pop_front() {
                            total = total.saturating_sub(old.text.len().saturating_add(16));
                        }
                    }
                    // Only if a single line itself exceeds cap, trim front and
                    // disable inline Markdown & OSC 8 on that truncated line.
                    if total > cap
                        && let Some(only) = lines.front_mut()
                    {
                        let text_cap = cap.saturating_sub(16);
                        trim_front_utf8(&mut only.text, text_cap);
                        only.osc8_disabled = true;
                        only.markdown_disabled = true;
                    }
                }
                TranscriptEntry::Thought { turn_id, text, .. } => {
                    let cap = MAX_DISPLAY_BYTES.saturating_sub(turn_id.len());
                    trim_front_utf8(text, cap);
                }
                TranscriptEntry::TurnStart {
                    turn_id,
                    badge,
                    text,
                    ..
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
        self.transcript_rev = self.transcript_rev.wrapping_add(1);
    }

    /// Admits `turn_id` into the single bounded eviction ring (`MAX_TURN_CONTEXT_TRACKED`)
    /// governing ALL turn-context maps/sets (`DIR-259`).
    fn track_turn_context_key(&mut self, turn_id: &str) {
        if !self.seen_turn_order.iter().any(|k| k == turn_id) {
            self.seen_turn_order.push_back(turn_id.to_owned());
            while self.seen_turn_order.len() > MAX_TURN_CONTEXT_TRACKED {
                if let Some(old) = self.seen_turn_order.pop_front() {
                    self.seen_turn_starts.remove(&old);
                    self.turn_code_fence.remove(&old);
                    self.turn_fence_line.remove(&old);
                    self.turn_unknown_context.remove(&old);
                }
            }
        }
    }

    fn record_turn_start_context(&mut self, turn_id: &str) {
        self.track_turn_context_key(turn_id);
        self.seen_turn_starts.insert(turn_id.to_owned());
        self.active_turn_id = Some(turn_id.to_owned());
        self.turn_code_fence.insert(turn_id.to_owned(), false);
        self.turn_fence_line.remove(turn_id);
        self.turn_unknown_context.remove(turn_id);
    }

    fn mark_stream_discontinuity(&mut self, now: Instant) {
        self.finish_all_active_thoughts(now);
        if let Some(active) = self.active_turn_id.clone() {
            self.track_turn_context_key(&active);
            self.turn_unknown_context.insert(active.clone());
            self.turn_code_fence.remove(&active);
            self.turn_fence_line.remove(&active);
        }
        if !self.assistant_sanitizer_turn.is_empty() {
            let cur = self.assistant_sanitizer_turn.clone();
            self.track_turn_context_key(&cur);
            self.turn_unknown_context.insert(cur.clone());
            self.turn_code_fence.remove(&cur);
            self.turn_fence_line.remove(&cur);
        }
    }

    fn finish_thoughts_for_turn(&mut self, turn_id: &str, now: Instant) {
        let mut changed = false;
        for entry in self.entries.iter_mut().rev().take(32) {
            if let TranscriptEntry::Thought {
                turn_id: tid,
                finished_at,
                ..
            } = entry
                && tid == turn_id
                && finished_at.is_none()
            {
                *finished_at = Some(now);
                changed = true;
            }
        }
        if changed {
            self.transcript_rev = self.transcript_rev.wrapping_add(1);
        }
    }

    fn finish_all_active_thoughts(&mut self, now: Instant) {
        let mut changed = false;
        for entry in self.entries.iter_mut().rev().take(32) {
            if let TranscriptEntry::Thought { finished_at, .. } = entry
                && finished_at.is_none()
            {
                *finished_at = Some(now);
                changed = true;
            }
        }
        if changed {
            self.transcript_rev = self.transcript_rev.wrapping_add(1);
        }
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
            self.transcript_rev = self.transcript_rev.wrapping_add(1);
        }
    }

    fn append_assistant_text(&mut self, turn_id: &str, raw_chunk: &str) {
        if self.assistant_sanitizer_turn != turn_id {
            self.assistant_sanitizer = TerminalSanitizer::new(false);
            self.assistant_sanitizer_turn = turn_id.to_owned();
        }
        let unknown_ctx =
            !self.seen_turn_starts.contains(turn_id) || self.turn_unknown_context.contains(turn_id);

        // Ensure the tail entry is an `Assistant` for `turn_id` with at least one line.
        let need_new_entry = !matches!(
            self.entries.back(),
            Some(TranscriptEntry::Assistant { turn_id: tid, .. }) if tid == turn_id
        );
        if need_new_entry {
            let entering_fence = self.turn_code_fence.get(turn_id).copied().unwrap_or(false);
            let mut lines = VecDeque::new();
            lines.push_back(AssistantLine {
                text: String::new(),
                in_code_fence: entering_fence,
                osc8_disabled: unknown_ctx || self.assistant_sanitizer.in_escape_state(),
                markdown_disabled: unknown_ctx,
            });
            self.push_entry(TranscriptEntry::Assistant {
                turn_id: turn_id.to_owned(),
                lines,
            });
        }

        // Feed raw_chunk per character through `assistant_sanitizer.push_with_taint`
        // so taint stays tightly scoped to the exact logical line where a control,
        // escape, bidi, or bare `\r` was stripped (`DIR-259`), AND track fence-line
        // transitions via O(1) `FenceLineState` independently of display-cap trimming
        // and arbitrary leading whitespace (storing state ONLY for known turns!).
        let mut added_bytes = 0usize;
        let mut fence_state = if unknown_ctx {
            false
        } else {
            self.turn_code_fence.get(turn_id).copied().unwrap_or(false)
        };
        let mut fence_line = if unknown_ctx {
            FenceLineState::NotFence
        } else {
            self.turn_fence_line.remove(turn_id).unwrap_or_default()
        };
        let mut buf = [0u8; 4];
        if let Some(TranscriptEntry::Assistant { lines, .. }) = self.entries.back_mut() {
            for ch in raw_chunk.chars() {
                let s = ch.encode_utf8(&mut buf);
                let (clean, tainted) = self.assistant_sanitizer.push_with_taint(s);
                if tainted
                    && let Some(cur) = lines.back_mut()
                {
                    cur.osc8_disabled = true;
                }
                for out_ch in clean.chars() {
                    if out_ch == '\n' {
                        if !unknown_ctx && fence_line == FenceLineState::IsFence {
                            fence_state = !fence_state;
                        }
                        fence_line = FenceLineState::LeadingWhitespace;
                        lines.push_back(AssistantLine {
                            text: String::new(),
                            in_code_fence: fence_state,
                            osc8_disabled: unknown_ctx || self.assistant_sanitizer.in_escape_state(),
                            markdown_disabled: unknown_ctx,
                        });
                        added_bytes = added_bytes.saturating_add(16);
                    } else if let Some(cur) = lines.back_mut() {
                        cur.text.push(out_ch);
                        if !unknown_ctx {
                            fence_line.feed(out_ch);
                        }
                        added_bytes = added_bytes.saturating_add(out_ch.len_utf8());
                    }
                }
            }
        }
        if !unknown_ctx {
            self.turn_code_fence.insert(turn_id.to_owned(), fence_state);
            if fence_line != FenceLineState::LeadingWhitespace {
                self.turn_fence_line.insert(turn_id.to_owned(), fence_line);
            }
        }
        self.display_bytes = self.display_bytes.saturating_add(added_bytes);
        self.enforce_display_budget();
        self.transcript_rev = self.transcript_rev.wrapping_add(1);
    }

    pub fn apply_event(&mut self, event: AcpAttachEvent) {
        self.apply_event_at(event, Instant::now());
    }

    /// Applies one server-sent `AcpAttachEvent` at deterministic monotonic
    /// timestamp `now`. NEVER touches `self.draft` unless a matching
    /// `PromptAck { accepted: true, req_id }` matches `(req_id, draft_rev)`.
    pub fn apply_event_at(&mut self, event: AcpAttachEvent, now: Instant) {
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
                if input_state != WireInputState::Busy {
                    self.finish_all_active_thoughts(now);
                }
                self.transcript_rev = self.transcript_rev.wrapping_add(1);
            }
            AcpAttachEvent::Status {
                input_state,
                queued,
                acp_session_id,
                detail,
                model,
                ..
            } => {
                self.acp_session_id = sanitize_terminal_text(&acp_session_id, true);
                self.pending_count = queued;
                // Never allow secondary `Status` metadata to supersede an
                // authoritative `ModelInfo` update (`DIR-259`).
                if self.model_info_rev == 0
                    && !model.is_empty()
                    && validate_acp_model_id(&model).is_ok()
                    && sanitize_terminal_text(&model, true) == model
                {
                    self.current_model = model;
                }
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
                if input_state == WireInputState::Idle
                    || input_state == WireInputState::Unknown
                    || self.frozen
                    || self.fence != "open"
                    || matches!(self.status.as_str(), "unavailable" | "restarting" | "frozen")
                {
                    self.finish_all_active_thoughts(now);
                }
                self.transcript_rev = self.transcript_rev.wrapping_add(1);
            }
            AcpAttachEvent::TurnStart {
                turn_id,
                source,
                text,
                continuation,
                ..
            } => {
                let is_human = source == "human";
                let badge = format_source_badge(&source);
                if !continuation || self.turn_start_sanitizer_turn != turn_id {
                    self.finish_all_active_thoughts(now);
                    self.flush_turn_start_sanitizer(None);
                    self.turn_start_sanitizer = TerminalSanitizer::new(false);
                    self.turn_start_sanitizer_turn.clone_from(&turn_id);
                    if !continuation {
                        self.record_turn_start_context(&turn_id);
                    }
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
                    self.transcript_rev = self.transcript_rev.wrapping_add(1);
                } else {
                    self.push_entry(TranscriptEntry::TurnStart {
                        turn_id,
                        is_human,
                        badge,
                        text: clean,
                    });
                }
            }
            AcpAttachEvent::ThoughtChunk { turn_id, text, .. } => {
                self.flush_turn_start_sanitizer(Some(&turn_id));
                if self.thought_sanitizer_turn != turn_id {
                    self.thought_sanitizer = TerminalSanitizer::new(false);
                    self.thought_sanitizer_turn.clone_from(&turn_id);
                }
                let clean = self.thought_sanitizer.push(&text);
                if clean.is_empty() {
                    return;
                }
                if let Some(TranscriptEntry::Thought {
                    turn_id: prev_id,
                    text: prev_text,
                    finished_at,
                    ..
                }) = self.entries.back_mut()
                    && *prev_id == turn_id
                    && finished_at.is_none()
                {
                    prev_text.push_str(&clean);
                    self.display_bytes = self.display_bytes.saturating_add(clean.len());
                    self.enforce_display_budget();
                    self.transcript_rev = self.transcript_rev.wrapping_add(1);
                } else {
                    self.push_entry(TranscriptEntry::Thought {
                        turn_id,
                        text: clean,
                        started_at: now,
                        finished_at: None,
                        replayed_no_timer: !self.replay_done,
                    });
                }
            }
            AcpAttachEvent::AssistantChunk { turn_id, text, .. } => {
                self.flush_turn_start_sanitizer(Some(&turn_id));
                self.finish_thoughts_for_turn(&turn_id, now);
                if text.is_empty() {
                    return;
                }
                self.append_assistant_text(&turn_id, &text);
            }
            AcpAttachEvent::ToolCall {
                turn_id,
                tool_call_id,
                title,
                status,
                kind,
                detail,
                ..
            } => {
                self.flush_turn_start_sanitizer(Some(&turn_id));
                self.finish_thoughts_for_turn(&turn_id, now);
                let clean_id = sanitize_terminal_text(&tool_call_id, true);
                let clean_kind = sanitize_terminal_text(&kind, true);
                let clean_title = sanitize_terminal_text(&title, true);
                let clean_status = sanitize_terminal_text(&status, true);
                let clean_detail = sanitize_terminal_text(&detail, true);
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
                        kind: prev_kind,
                        title: prev_title,
                        status: prev_status,
                        detail: prev_detail,
                        ..
                    } = entry
                    {
                        if !clean_kind.is_empty() {
                            *prev_kind = clean_kind;
                        }
                        if !clean_title.is_empty() {
                            *prev_title = clean_title;
                        }
                        if !clean_status.is_empty() {
                            *prev_status = clean_status;
                        }
                        if !clean_detail.is_empty() {
                            *prev_detail = clean_detail;
                        }
                    }
                    let after = Self::entry_bytes(entry);
                    self.display_bytes = self
                        .display_bytes
                        .saturating_sub(before)
                        .saturating_add(after);
                    self.enforce_display_budget();
                    self.transcript_rev = self.transcript_rev.wrapping_add(1);
                } else {
                    self.push_entry(TranscriptEntry::ToolCall {
                        turn_id,
                        tool_call_id: clean_id,
                        kind: clean_kind,
                        title: clean_title,
                        status: clean_status,
                        detail: clean_detail,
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
                self.finish_thoughts_for_turn(&turn_id, now);
                if self.thought_sanitizer_turn == turn_id {
                    let _ = self.thought_sanitizer.finish();
                    self.thought_sanitizer_turn.clear();
                }
                if self.assistant_sanitizer_turn == turn_id {
                    let (_, tainted) = self.assistant_sanitizer.finish_with_taint();
                    if tainted
                        && let Some(TranscriptEntry::Assistant {
                            turn_id: prev_id,
                            lines,
                        }) = self.entries.back_mut()
                        && *prev_id == turn_id
                        && let Some(last) = lines.back_mut()
                    {
                        last.osc8_disabled = true;
                    }
                    self.assistant_sanitizer_turn.clear();
                }
                self.turn_code_fence.remove(&turn_id);
                self.turn_fence_line.remove(&turn_id);
                self.turn_unknown_context.remove(&turn_id);
                if self.active_turn_id.as_deref() == Some(turn_id.as_str()) {
                    self.active_turn_id = None;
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
                if clean_text.contains("attach transcript lagged") {
                    self.mark_stream_discontinuity(now);
                } else if clean_level == "error"
                    || clean_text.contains("session closed")
                    || clean_text.contains("ACP child restarted")
                    || clean_text.contains("exited unexpectedly")
                {
                    self.finish_all_active_thoughts(now);
                }
                self.push_entry(TranscriptEntry::SystemNotice {
                    level: clean_level,
                    text: clean_text,
                });
            }
            AcpAttachEvent::AvailableCommands { commands, .. } => {
                self.available_commands = commands
                    .into_iter()
                    .map(|c| SlashCommand {
                        name: sanitize_terminal_text(&c.name, true),
                        description: sanitize_terminal_text(&c.description, true),
                        input_hint: sanitize_terminal_text(&c.input_hint, true),
                    })
                    .filter(|c| !c.name.is_empty())
                    .collect();
                self.transcript_rev = self.transcript_rev.wrapping_add(1);
            }
            AcpAttachEvent::ModelInfo {
                current_model,
                available_models,
                ..
            } => {
                self.model_info_rev = self.model_info_rev.wrapping_add(1);
                // Validate raw model identifiers strictly — never truncate or
                // rewrite an invalid ID into a different model identifier (`DIR-259`).
                self.current_model = if validate_acp_model_id(&current_model).is_ok()
                    && sanitize_terminal_text(&current_model, true) == current_model
                {
                    current_model
                } else {
                    String::new()
                };
                self.available_models = available_models
                    .into_iter()
                    .filter(|m| {
                        validate_acp_model_id(&m.id).is_ok()
                            && sanitize_terminal_text(&m.id, true) == m.id
                    })
                    .map(|m| ModelOption {
                        id: m.id,
                        name: sanitize_terminal_text(&m.name, true),
                        description: sanitize_terminal_text(&m.description, true),
                    })
                    .collect();
                self.transcript_rev = self.transcript_rev.wrapping_add(1);
            }
            AcpAttachEvent::UsageUpdate {
                model,
                turn,
                session,
                ..
            } => {
                if self.model_info_rev == 0
                    && !model.is_empty()
                    && validate_acp_model_id(&model).is_ok()
                    && sanitize_terminal_text(&model, true) == model
                {
                    self.current_model = model;
                }
                self.last_turn_usage = turn;
                self.session_usage = session;
                self.transcript_rev = self.transcript_rev.wrapping_add(1);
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
                            self.slash_popup_dismissed = false;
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
            AcpAttachEvent::SetModelAck {
                req_id,
                accepted,
                model_id,
                code,
                detail,
                ..
            } => {
                // Correlate strictly with the in-flight `pending_model_req`, and
                // keep newer authoritative `ModelInfo` updates authoritative (`DIR-259`).
                let Some((pending_id, sent_model_rev)) = self.pending_model_req.as_ref() else {
                    return;
                };
                if *pending_id != req_id {
                    return;
                }
                let sent_model_rev = *sent_model_rev;
                self.pending_model_req = None;
                let clean_model = sanitize_terminal_text(&model_id, true);
                if accepted {
                    if self.model_info_rev == sent_model_rev
                        && validate_acp_model_id(&model_id).is_ok()
                        && clean_model == model_id
                    {
                        self.current_model = clean_model.clone();
                    }
                    self.local_warning = None;
                    self.push_entry(TranscriptEntry::SystemNotice {
                        level: "info".to_owned(),
                        text: format!("model switched to {clean_model}"),
                    });
                } else {
                    let clean_code = sanitize_terminal_text(&code, true);
                    let clean_detail = sanitize_terminal_text(&detail, true);
                    let msg = if clean_detail.is_empty() {
                        format!("model switch failed: {clean_code}")
                    } else {
                        format!("model switch failed ({clean_code}): {clean_detail}")
                    };
                    self.local_warning = Some(msg);
                }
            }
        }
    }

    /// Feeds raw terminal input bytes through pre-`DetachFilter` streaming
    /// bracketed-paste framing (`HS-ACP-009`, `DIR-259`).
    pub fn feed_input_with_detach(
        &mut self,
        bytes: &[u8],
        detach: &mut DetachFilter,
    ) -> (Vec<TuiAction>, bool) {
        self.feed_bytes_internal(bytes, Some(detach))
    }

    pub fn feed_input(&mut self, bytes: &[u8]) -> Vec<TuiAction> {
        self.feed_bytes_internal(bytes, None).0
    }

    pub fn flush_eof_with_detach(&mut self, detach: &mut DetachFilter) -> (Vec<TuiAction>, bool) {
        let mut actions = Vec::new();
        if self.popup_dismiss_tentative_esc
            && self.paste_start_buf.as_slice() == [PASTE_START_SEQ[0]]
        {
            self.paste_start_buf.clear();
            self.popup_dismiss_tentative_esc = false;
        }
        let pending = std::mem::take(&mut self.paste_start_buf);
        self.popup_dismiss_tentative_esc = false;
        for pb in pending {
            if self.feed_post_paste_framer_byte(pb, Some(detach), &mut actions) {
                return (actions, true);
            }
        }
        let flushed = detach.flush();
        for fb in flushed {
            self.feed_byte(fb, None, &mut actions);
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
                self.feed_byte(b, None, &mut actions);
                continue;
            }
            if !self.paste_start_buf.is_empty() || b == PASTE_START_SEQ[0] {
                // Double-Esc (`\x1b\x1b`) while a popup is open dismisses the popup
                // immediately while retaining `[0x1b]` as a TENTATIVE paste opener so
                // `\x1b` + `\x1b[200~...` frames bracketed paste cleanly, while
                // `\x1b\x1b\r` discards the tentative opener and runs Enter in Ground (`DIR-259`).
                if self.paste_start_buf.as_slice() == [PASTE_START_SEQ[0]]
                    && b == PASTE_START_SEQ[0]
                    && self.has_open_popup()
                {
                    self.dismiss_popup();
                    self.input_mode = InputMode::Ground;
                    self.popup_dismiss_tentative_esc = true;
                    continue;
                }
                let next_idx = self.paste_start_buf.len();
                if b == PASTE_START_SEQ[next_idx] {
                    self.paste_start_buf.push(b);
                    if self.paste_start_buf.len() == PASTE_START_SEQ.len() {
                        self.paste_start_buf.clear();
                        self.popup_dismiss_tentative_esc = false;
                        if let Some(d) = detach.as_deref_mut() {
                            for fb in d.flush() {
                                self.feed_byte(fb, None, &mut actions);
                            }
                        }
                        self.csi_buf.clear();
                        self.utf8_buf.clear();
                        self.paste_buf.clear();
                        self.input_mode = InputMode::InPaste;
                    }
                    continue;
                }
                // Mismatch: if `[0x1b]` was solely the tentative opener from
                // double-Esc popup dismissal, discard it and process `b` directly
                // in Ground (preventing double-Esc + Enter from acting as Alt+Enter!).
                let was_tentative = self.popup_dismiss_tentative_esc;
                self.popup_dismiss_tentative_esc = false;
                if was_tentative && self.paste_start_buf.as_slice() == [PASTE_START_SEQ[0]] {
                    self.paste_start_buf.clear();
                    if b == PASTE_START_SEQ[0] {
                        self.paste_start_buf.push(b);
                        continue;
                    }
                    if self.feed_post_paste_framer_byte(b, detach.as_deref_mut(), &mut actions) {
                        return (actions, true);
                    }
                    continue;
                }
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
        mut detach: Option<&mut DetachFilter>,
        actions: &mut Vec<TuiAction>,
    ) -> bool {
        if matches!(
            self.input_mode,
            InputMode::InPaste | InputMode::InPasteOverflow | InputMode::Csi
        ) {
            self.feed_byte(b, None, actions);
            return false;
        }
        if self.input_mode == InputMode::Esc {
            if b == b'[' || b == b'O' {
                self.feed_byte(b, None, actions);
                return false;
            }
            if matches!(b, b'\r' | b'\n') {
                self.input_mode = InputMode::Ground;
                if !self.dismiss_popup() {
                    self.insert_char('\n');
                }
                return false;
            }
            // Non-CSI / non-SS3 byte after Esc: dismiss any open popup, return
            // to Ground, and route `b` through DetachFilter -> editor so Esc
            // followed by a detach prefix never bypasses DetachFilter (`DIR-259`).
            self.input_mode = InputMode::Ground;
            self.dismiss_popup();
            if let Some(d) = detach.as_deref_mut() {
                let (filtered, detached) = d.filter(&[b]);
                for fb in filtered {
                    self.feed_byte(fb, None, actions);
                }
                return detached;
            }
            self.feed_byte(b, None, actions);
            return false;
        }
        if let Some(d) = detach {
            let (filtered, detached) = d.filter(&[b]);
            for fb in filtered {
                self.feed_byte(fb, None, actions);
            }
            return detached;
        }
        self.feed_byte(b, None, actions);
        false
    }

    fn feed_byte(
        &mut self,
        b: u8,
        _detach: Option<&mut DetachFilter>,
        actions: &mut Vec<TuiAction>,
    ) {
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
                        if let Some(action) = self.handle_enter() {
                            actions.push(action);
                        }
                    }
                    // Ctrl-C: close open popup -> clear draft -> cancel active turn
                    0x03 => {
                        if self.dismiss_popup() {
                            return;
                        }
                        if !self.draft.is_empty() {
                            self.draft.clear();
                            self.cursor = 0;
                            self.draft_rev = self.draft_rev.wrapping_add(1);
                            self.local_warning = None;
                            self.slash_popup_dismissed = false;
                        } else {
                            actions.push(TuiAction::SendFrame(AttachFrame {
                                kind: "cancel".to_owned(),
                                ..AttachFrame::default()
                            }));
                        }
                    }
                    // Ctrl-G: dismiss popup cleanly
                    0x07 => {
                        let _ = self.dismiss_popup();
                    }
                    // Ctrl-O: toggle expand/collapse of thoughts & tool details (`DIR-259`)
                    0x0f => {
                        self.details_expanded = !self.details_expanded;
                        self.transcript_rev = self.transcript_rev.wrapping_add(1);
                    }
                    // Backspace (`DEL` or `BS`)
                    0x7f | 0x08 => self.backspace(),
                    // Ctrl-A: start of draft
                    0x01 => self.cursor = 0,
                    // Ctrl-E: end of draft
                    0x05 => self.cursor = self.draft.len(),
                    // Ctrl-K: kill to end of draft
                    0x0b => {
                        if self.cursor < self.draft.len() {
                            self.draft.truncate(self.cursor);
                            self.draft_rev = self.draft_rev.wrapping_add(1);
                            self.local_warning = None;
                            self.slash_popup_dismissed = false;
                        }
                    }
                    // Ctrl-U: clear draft if non-empty, else scroll transcript up
                    0x15 => {
                        if !self.draft.is_empty() {
                            self.draft.clear();
                            self.cursor = 0;
                            self.draft_rev = self.draft_rev.wrapping_add(1);
                            self.local_warning = None;
                            self.slash_popup_dismissed = false;
                        } else {
                            self.scroll_up(10);
                        }
                    }
                    // Ctrl-D: scroll transcript down
                    0x04 => self.scroll_down(10),
                    // Ctrl-W: delete word backward
                    0x17 => self.delete_word_backward(),
                    // Tab: complete highlighted slash command if popup active, else insert space
                    b'\t' => {
                        if !self.autocomplete_selected_slash() {
                            self.insert_char(' ');
                        }
                    }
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
            // Shift+Enter (CSI-u / xterm modifyOtherKeys) -> multi-line draft newline
            b"13;2u" | b"27;2;13~" => self.insert_char('\n'),
            b"D" | b"OD" => self.move_left(),
            b"C" | b"OC" => self.move_right(),
            b"H" | b"OH" | b"1~" => self.cursor = 0,
            b"F" | b"OF" | b"4~" => self.cursor = self.draft.len(),
            b"3~" => self.delete_forward(),
            b"5~" => self.scroll_up(10),
            b"6~" => self.scroll_down(10),
            b"A" | b"OA" => {
                if let Some(mp) = self.model_popup.as_mut() {
                    mp.selected = mp.selected.saturating_sub(1);
                } else {
                    let cmds = self.filtered_slash_commands();
                    if !cmds.is_empty() {
                        self.slash_selected = self.slash_selected.saturating_sub(1);
                    } else {
                        self.scroll_up(1);
                    }
                }
            }
            b"B" | b"OB" => {
                if let Some(mp) = self.model_popup.as_mut() {
                    if !self.available_models.is_empty() {
                        mp.selected = (mp.selected + 1).min(self.available_models.len() - 1);
                    }
                } else {
                    let cmds = self.filtered_slash_commands();
                    if !cmds.is_empty() {
                        self.slash_selected = (self.slash_selected + 1).min(cmds.len() - 1);
                    } else {
                        self.scroll_down(1);
                    }
                }
            }
            _ => {}
        }
    }

    fn insert_char(&mut self, ch: char) {
        self.model_popup = None;
        if self.cursor > self.draft.len() || !self.draft.is_char_boundary(self.cursor) {
            self.cursor = self.draft.len();
        }
        self.draft.insert(self.cursor, ch);
        self.cursor += ch.len_utf8();
        self.draft_rev = self.draft_rev.wrapping_add(1);
        self.local_warning = None;
        self.slash_popup_dismissed = false;
        self.slash_selected = 0;
    }

    fn insert_pasted_bytes(&mut self, body: &[u8]) {
        self.model_popup = None;
        let text = String::from_utf8_lossy(body);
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
        self.slash_popup_dismissed = false;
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
        self.slash_popup_dismissed = false;
        self.slash_selected = 0;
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
        self.slash_popup_dismissed = false;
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
        self.slash_popup_dismissed = false;
    }

    fn scroll_up(&mut self, lines: usize) {
        let next = self.scroll_offset.saturating_add(lines).min(100_000);
        if next != self.scroll_offset {
            self.scroll_offset = next;
            self.transcript_rev = self.transcript_rev.wrapping_add(1);
        }
    }

    fn scroll_down(&mut self, lines: usize) {
        let next = self.scroll_offset.saturating_sub(lines);
        if next != self.scroll_offset {
            self.scroll_offset = next;
            self.transcript_rev = self.transcript_rev.wrapping_add(1);
        }
    }

    fn merged_slash_commands(&self) -> Vec<SlashCommand> {
        let mut out = vec![
            SlashCommand {
                name: "usage".to_owned(),
                description: "Show session & turn metering".to_owned(),
                input_hint: String::new(),
            },
            SlashCommand {
                name: "model".to_owned(),
                description: "Select or switch active model".to_owned(),
                input_hint: "[model_id]".to_owned(),
            },
            SlashCommand {
                name: "clear".to_owned(),
                description: "Clear local transcript view".to_owned(),
                input_hint: String::new(),
            },
            SlashCommand {
                name: "help".to_owned(),
                description: "Show keybindings & commands".to_owned(),
                input_hint: String::new(),
            },
        ];
        for cmd in &self.available_commands {
            let clean_name = cmd.name.trim_start_matches('/');
            if !clean_name.is_empty() && !out.iter().any(|c| c.name == clean_name) {
                out.push(SlashCommand {
                    name: clean_name.to_owned(),
                    description: cmd.description.clone(),
                    input_hint: cmd.input_hint.clone(),
                });
            }
        }
        out
    }

    fn filtered_slash_commands(&self) -> Vec<SlashCommand> {
        if self.model_popup.is_some() || self.slash_popup_dismissed {
            return Vec::new();
        }
        if !self.draft.starts_with('/') || self.draft.contains('\n') || self.draft.contains(' ') {
            return Vec::new();
        }
        let prefix = self.draft[1..].to_ascii_lowercase();
        self.merged_slash_commands()
            .into_iter()
            .filter(|c| c.name.to_ascii_lowercase().starts_with(&prefix))
            .collect()
    }

    fn autocomplete_selected_slash(&mut self) -> bool {
        let cmds = self.filtered_slash_commands();
        if cmds.is_empty() {
            return false;
        }
        let idx = self.slash_selected.min(cmds.len() - 1);
        let chosen = &cmds[idx];
        self.draft = format!("/{}", chosen.name);
        if !chosen.input_hint.is_empty() {
            self.draft.push(' ');
        }
        self.cursor = self.draft.len();
        self.draft_rev = self.draft_rev.wrapping_add(1);
        self.slash_selected = 0;
        true
    }

    fn handle_enter(&mut self) -> Option<TuiAction> {
        if let Some(mp) = self.model_popup.take() {
            let idx = mp.selected;
            if let Some(opt) = self.available_models.get(idx).cloned() {
                self.draft.clear();
                self.cursor = 0;
                self.draft_rev = self.draft_rev.wrapping_add(1);
                return self.submit_set_model(&opt.id);
            }
            return None;
        }

        // If slash popup is open and the user typed a partial prefix (e.g. `/us`),
        // execute or complete the highlighted command cleanly.
        let slash_matches = self.filtered_slash_commands();
        if !slash_matches.is_empty() {
            let typed = self.draft.trim();
            let exact = slash_matches
                .iter()
                .any(|c| format!("/{}", c.name) == typed);
            if !exact {
                let idx = self.slash_selected.min(slash_matches.len() - 1);
                self.draft = format!("/{}", slash_matches[idx].name);
                self.cursor = self.draft.len();
                self.draft_rev = self.draft_rev.wrapping_add(1);
            }
        }

        let trimmed = self.draft.trim().to_owned();
        if let Some(local_res) = self.try_handle_local_command(&trimmed) {
            return local_res;
        }
        self.submit_draft()
    }

    fn try_handle_local_command(&mut self, trimmed: &str) -> Option<Option<TuiAction>> {
        if trimmed == "/usage" {
            self.draft.clear();
            self.cursor = 0;
            self.draft_rev = self.draft_rev.wrapping_add(1);
            self.local_warning = None;
            let model_label = if self.current_model.is_empty() {
                "default".to_owned()
            } else {
                self.current_model.clone()
            };
            let tokens_str = if self.session_usage.input_tokens > 0
                || self.session_usage.cached_tokens > 0
                || self.session_usage.output_tokens > 0
            {
                format!(
                    "in:{} cached:{} out:{} (last turn in:{} out:{})",
                    self.session_usage.input_tokens,
                    self.session_usage.cached_tokens,
                    self.session_usage.output_tokens,
                    self.last_turn_usage.input_tokens,
                    self.last_turn_usage.output_tokens
                )
            } else {
                "session metering only (provider omitted token counts)".to_owned()
            };
            let quota_str = match self.session_usage.quota_remaining_pct {
                Some(pct) if !self.session_usage.quota_reset_at.is_empty() => {
                    format!(
                        "{pct}% remaining (resets {})",
                        sanitize_terminal_text(&self.session_usage.quota_reset_at, true)
                    )
                }
                Some(pct) => format!("{pct}% remaining"),
                None => "unavailable (session metering only)".to_owned(),
            };
            let panel = format!(
                "Usage · seat={} · model={model_label}\n  turns: {} · queued: {}\n  tokens: {tokens_str}\n  quota: {quota_str}",
                self.execution, self.session_usage.turns, self.pending_count
            );
            self.push_entry(TranscriptEntry::SystemNotice {
                level: "info".to_owned(),
                text: panel,
            });
            return Some(None);
        }
        if trimmed == "/clear" {
            self.draft.clear();
            self.cursor = 0;
            self.draft_rev = self.draft_rev.wrapping_add(1);
            self.local_warning = None;
            self.entries.clear();
            self.display_bytes = 0;
            self.scroll_offset = 0;
            self.push_entry(TranscriptEntry::SystemNotice {
                level: "info".to_owned(),
                text: "cleared local view".to_owned(),
            });
            return Some(None);
        }
        if trimmed == "/help" {
            self.draft.clear();
            self.cursor = 0;
            self.draft_rev = self.draft_rev.wrapping_add(1);
            self.local_warning = None;
            let extra_cmds = if self.available_commands.is_empty() {
                String::new()
            } else {
                let names: Vec<String> = self
                    .available_commands
                    .iter()
                    .take(12)
                    .map(|c| format!("/{}", c.name.trim_start_matches('/')))
                    .collect();
                format!("\n  backend: {}", names.join(" "))
            };
            let panel = format!(
                "Commands: /usage · /model [id] · /clear · /help{extra_cmds}\n  Keys: Enter send · Shift/Alt+Enter newline · Ctrl+O expand/collapse · PgUp/PgDn scroll · Ctrl+C clear/cancel · {} detach",
                self.detach_hint
            );
            self.push_entry(TranscriptEntry::SystemNotice {
                level: "info".to_owned(),
                text: panel,
            });
            return Some(None);
        }
        if trimmed == "/model" {
            self.draft.clear();
            self.cursor = 0;
            self.draft_rev = self.draft_rev.wrapping_add(1);
            if !self.acp_v2 {
                self.local_warning = Some(
                    "model switching requires an ACP v2 daemon (connected to legacy v1 daemon)"
                        .to_owned(),
                );
                return Some(None);
            }
            self.local_warning = None;
            if self.available_models.is_empty() {
                let cur = if self.current_model.is_empty() {
                    "unknown"
                } else {
                    self.current_model.as_str()
                };
                self.push_entry(TranscriptEntry::SystemNotice {
                    level: "info".to_owned(),
                    text: format!(
                        "Active model: {cur} (backend advertised no model list; use `/model <id>` to switch)"
                    ),
                });
            } else {
                let selected = self
                    .available_models
                    .iter()
                    .position(|m| m.id == self.current_model)
                    .unwrap_or(0);
                self.model_popup = Some(ModelSelectorPopup { selected });
                self.transcript_rev = self.transcript_rev.wrapping_add(1);
            }
            return Some(None);
        }
        if let Some(arg) = trimmed.strip_prefix("/model ") {
            let model_id = arg.trim().to_owned();
            if model_id.is_empty() {
                self.local_warning = Some("usage: /model <model_id>".to_owned());
                return Some(None);
            }
            if !self.acp_v2 {
                self.draft.clear();
                self.cursor = 0;
                self.draft_rev = self.draft_rev.wrapping_add(1);
                self.local_warning = Some(
                    "model switching requires an ACP v2 daemon (connected to legacy v1 daemon)"
                        .to_owned(),
                );
                return Some(None);
            }
            self.draft.clear();
            self.cursor = 0;
            self.draft_rev = self.draft_rev.wrapping_add(1);
            return Some(self.submit_set_model(&model_id));
        }
        None
    }

    fn submit_set_model(&mut self, model_id: &str) -> Option<TuiAction> {
        if !self.acp_v2 {
            self.local_warning = Some(
                "model switching requires an ACP v2 daemon (connected to legacy v1 daemon)"
                    .to_owned(),
            );
            return None;
        }
        if self.pending_model_req.is_some() {
            self.local_warning = Some("waiting for previous model switch ack...".to_owned());
            return None;
        }
        let next_seq = self.req_seq.wrapping_add(1);
        let req_id = format!("mdl-{next_seq}");
        let submit = AcpSetModelSubmit {
            req_id: req_id.clone(),
            model_id: model_id.to_owned(),
        };
        let frame = match encode_acp_set_model_frame(&submit) {
            Ok(frame) => frame,
            Err(code) => {
                self.local_warning = Some(format!("invalid model id ({code})"));
                return None;
            }
        };
        self.req_seq = next_seq;
        self.pending_model_req = Some((req_id, self.model_info_rev));
        self.local_warning = None;
        Some(TuiAction::SendFrame(frame))
    }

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
        self.transcript_rev = self.transcript_rev.wrapping_add(1);
        Some(TuiAction::SendFrame(frame))
    }

    fn current_popup_items(&self) -> Vec<RenderedPopupItem> {
        if let Some(mp) = &self.model_popup {
            return self
                .available_models
                .iter()
                .enumerate()
                .map(|(i, m)| {
                    let label = if m.name.is_empty() || m.name == m.id {
                        m.id.clone()
                    } else {
                        format!("{} ({})", m.name, m.id)
                    };
                    RenderedPopupItem {
                        label,
                        description: m.description.clone(),
                        active_marker: m.id == self.current_model,
                        selected: i == mp.selected,
                    }
                })
                .collect();
        }
        let cmds = self.filtered_slash_commands();
        let sel = self.slash_selected.min(cmds.len().saturating_sub(1));
        cmds.into_iter()
            .enumerate()
            .map(|(i, c)| {
                let label = if c.input_hint.is_empty() {
                    format!("/{}", c.name)
                } else {
                    format!("/{} {}", c.name, c.input_hint)
                };
                RenderedPopupItem {
                    label,
                    description: c.description,
                    active_marker: false,
                    selected: i == sel,
                }
            })
            .collect()
    }

    fn compute_layout(&self, rows: u16, cols: u16) -> LayoutGeometry {
        let rows = usize::from(rows);
        let cols = usize::from(cols);
        if rows == 0 || cols == 0 {
            return LayoutGeometry {
                rows,
                cols,
                use_decstbm: false,
                transcript_rows: 0,
                popup_rows: 0,
                has_warning_row: false,
                has_rules: false,
                input_rows: 0,
                has_status_row: false,
                dock_rows: 0,
            };
        }
        if rows == 1 {
            return LayoutGeometry {
                rows,
                cols,
                use_decstbm: false,
                transcript_rows: 0,
                popup_rows: 0,
                has_warning_row: false,
                has_rules: false,
                input_rows: 1,
                has_status_row: false,
                dock_rows: 1,
            };
        }
        if rows < 4 || cols < 10 {
            return LayoutGeometry {
                rows,
                cols,
                use_decstbm: false,
                transcript_rows: 0,
                popup_rows: 0,
                has_warning_row: false,
                has_rules: false,
                input_rows: 1,
                has_status_row: true,
                dock_rows: 2,
            };
        }

        let mut transcript_rows = rows - 2; // reserve mandatory input(1) + status(1)
        let has_rules = transcript_rows >= 4;
        if has_rules {
            transcript_rows -= 2;
        }
        let has_warning_row = self.local_warning.is_some() && transcript_rows >= 3;
        if has_warning_row {
            transcript_rows -= 1;
        }
        let draft_lines = self.draft.split('\n').count().max(1);
        let extra_input = draft_lines
            .saturating_sub(1)
            .min(4)
            .min(rows / 3)
            .min(transcript_rows.saturating_sub(2));
        let input_rows = 1 + extra_input;
        transcript_rows -= extra_input;

        let popup_total = self.current_popup_items().len();
        let popup_rows = popup_total.min(6).min(transcript_rows.saturating_sub(2));
        transcript_rows -= popup_rows;

        let dock_rows = rows.saturating_sub(transcript_rows);
        LayoutGeometry {
            rows,
            cols,
            use_decstbm: transcript_rows >= 2 && transcript_rows < rows,
            transcript_rows,
            popup_rows,
            has_warning_row,
            has_rules,
            input_rows,
            has_status_row: true,
            dock_rows,
        }
    }

    /// Formats one `TranscriptEntry` into styled **logical lines** (ZERO
    /// manual wrapping inside any logical line — native terminal auto-wrap
    /// preserves soft-wrap flags and copy-paste integrity!).
    fn format_entry_logical_lines(
        &self,
        entry: &TranscriptEntry,
        cols: usize,
        now: Instant,
    ) -> Vec<String> {
        let p = self.color_profile;
        let mut lines = Vec::new();
        match entry {
            TranscriptEntry::TurnStart {
                is_human,
                badge,
                text,
                ..
            } => {
                let mut first = true;
                for raw_line in text.split('\n') {
                    if first {
                        first = false;
                        if *is_human {
                            lines.push(format!(
                                "{}> {}{}{}",
                                sgr(p, "\x1b[1;38;5;252m"),
                                sgr(p, "\x1b[0;38;5;255m"),
                                raw_line,
                                sgr(p, "\x1b[0m"),
                            ));
                        } else {
                            lines.push(format!(
                                "{}{}{} {}> {}{}{}",
                                sgr(p, "\x1b[1;38;5;75m"),
                                badge,
                                sgr(p, "\x1b[0m"),
                                sgr(p, "\x1b[38;5;244m"),
                                sgr(p, "\x1b[38;5;252m"),
                                raw_line,
                                sgr(p, "\x1b[0m"),
                            ));
                        }
                    } else {
                        lines.push(format!(
                            "{}  {}{}",
                            sgr(p, "\x1b[38;5;252m"),
                            raw_line,
                            sgr(p, "\x1b[0m"),
                        ));
                    }
                }
            }
            TranscriptEntry::Thought {
                text,
                started_at,
                finished_at,
                replayed_no_timer,
                ..
            } => {
                let header = match finished_at {
                    None => {
                        let secs = now.saturating_duration_since(*started_at).as_secs_f64();
                        if *replayed_no_timer {
                            "○ Thinking…".to_owned()
                        } else {
                            format!("○ Thought for {secs:.1}s (…)")
                        }
                    }
                    Some(end) => {
                        let glyph = if self.details_expanded { "▾" } else { "▸" };
                        if *replayed_no_timer {
                            format!("{glyph} Thought")
                        } else {
                            let dur = end.saturating_duration_since(*started_at);
                            if dur.as_secs() >= 1 {
                                format!("{glyph} Thought for {}s", dur.as_secs())
                            } else {
                                format!("{glyph} Thought for {:.1}s", dur.as_secs_f64())
                            }
                        }
                    }
                };
                lines.push(format!(
                    "{}{}{}",
                    sgr(p, "\x1b[38;5;244m"),
                    header,
                    sgr(p, "\x1b[0m"),
                ));
                if self.details_expanded {
                    for raw_line in text.split('\n') {
                        lines.push(format!(
                            "{}  {}{}",
                            sgr(p, "\x1b[38;5;242m"),
                            raw_line,
                            sgr(p, "\x1b[0m"),
                        ));
                    }
                }
            }
            TranscriptEntry::Assistant { lines: src_lines, .. } => {
                for al in src_lines {
                    lines.push(render_markdown_logical_line(al, p));
                }
            }
            TranscriptEntry::ToolCall {
                kind,
                title,
                status,
                detail,
                ..
            } => {
                let (dot_color, verb) = classify_tool_presentation(kind, status);
                let raw_summary = if title.is_empty() || title.eq_ignore_ascii_case("tool") {
                    if detail.is_empty() { "tool" } else { detail.as_str() }
                } else {
                    title.as_str()
                };
                let summary_text = compact_tool_summary(raw_summary);
                let display_summary = if self.details_expanded {
                    summary_text
                } else {
                    let cap = cols.saturating_sub(14).clamp(12, 100);
                    truncate_display_width(&summary_text, cap)
                };
                lines.push(format!(
                    "{}●{} {}{} {}{}{}",
                    sgr(p, dot_color),
                    sgr(p, "\x1b[0m"),
                    sgr(p, "\x1b[38;5;250m"),
                    verb,
                    sgr(p, "\x1b[38;5;245m"),
                    display_summary,
                    sgr(p, "\x1b[0m"),
                ));
                if self.details_expanded && !detail.is_empty() && detail != title {
                    lines.push(format!(
                        "{}  {}{}",
                        sgr(p, "\x1b[38;5;242m"),
                        detail,
                        sgr(p, "\x1b[0m"),
                    ));
                }
            }
            TranscriptEntry::TurnEnd {
                stop_reason, error, ..
            } => {
                let msg = if error.is_empty() {
                    format!("· turn {stop_reason}")
                } else {
                    format!("· turn {stop_reason}: {error}")
                };
                let color = if error.is_empty() {
                    "\x1b[38;5;244m"
                } else {
                    "\x1b[38;5;203m"
                };
                lines.push(format!("{}{}{}", sgr(p, color), msg, sgr(p, "\x1b[0m")));
            }
            TranscriptEntry::SystemNotice { level, text } => {
                let color = match level.as_str() {
                    "error" => "\x1b[38;5;203m",
                    "warn" => "\x1b[38;5;214m",
                    _ => "\x1b[38;5;245m",
                };
                let prefix = match level.as_str() {
                    "error" => "✗ ",
                    "warn" => "⚠ ",
                    _ => "· ",
                };
                let mut first = true;
                for raw_line in text.split('\n') {
                    let lead = if first {
                        first = false;
                        prefix
                    } else {
                        "  "
                    };
                    lines.push(format!(
                        "{}{}{}{}",
                        sgr(p, color),
                        lead,
                        raw_line,
                        sgr(p, "\x1b[0m"),
                    ));
                }
            }
        }
        lines
    }

    /// Optimal redraw: emits ONLY the pinned bottom dock when neither geometry,
    /// dock height, nor transcript revision changed (preserving mouse selection
    /// inside rows `1..=transcript_rows` while typing!), or full DECSTBM render
    /// otherwise (`DIR-259`).
    pub fn render_optimal(&mut self, rows: u16, cols: u16, sync_wrap: bool) -> Vec<u8> {
        self.render_optimal_at(rows, cols, sync_wrap, Instant::now())
    }

    pub fn render_optimal_at(
        &mut self,
        rows: u16,
        cols: u16,
        sync_wrap: bool,
        now: Instant,
    ) -> Vec<u8> {
        let layout = self.compute_layout(rows, cols);
        let key = (rows, cols, layout.dock_rows, self.transcript_rev);
        if layout.use_decstbm && self.last_rendered == Some(key) {
            return self.render_dock_only(&layout, sync_wrap);
        }
        let bytes = self.render_full_at(&layout, sync_wrap, now);
        self.decstbm_active = layout.use_decstbm;
        self.last_rendered = if layout.use_decstbm { Some(key) } else { None };
        bytes
    }

    /// Full frame render (deterministic snapshot used by tests and initial/dirty redraws).
    pub fn render(&self, rows: u16, cols: u16, sync_wrap: bool) -> Vec<u8> {
        self.render_at(rows, cols, sync_wrap, Instant::now())
    }

    pub fn render_at(&self, rows: u16, cols: u16, sync_wrap: bool, now: Instant) -> Vec<u8> {
        let layout = self.compute_layout(rows, cols);
        self.render_full_at(&layout, sync_wrap, now)
    }

    fn render_full_at(&self, layout: &LayoutGeometry, sync_wrap: bool, now: Instant) -> Vec<u8> {
        if layout.rows == 0 || layout.cols == 0 {
            return Vec::new();
        }
        let mut out = String::with_capacity(
            layout
                .rows
                .saturating_mul(layout.cols.min(256))
                .min(MAX_VIEWPORT_EMIT_BYTES + 4096)
                .saturating_add(512),
        );
        if sync_wrap {
            out.push_str("\x1b[?2026h");
        }
        out.push_str("\x1b[?25l\x1b[?6l\x1b[?7h");

        if !layout.use_decstbm {
            if self.decstbm_active {
                out.push_str("\x1b[r");
            }
            out.push_str("\x1b[2J");
            let (cur_row, cur_col) = self.append_dock(&mut out, layout, 0);
            out.push_str(&format!("\x1b[{cur_row};{cur_col}H\x1b[?25h"));
            if sync_wrap {
                out.push_str("\x1b[?2026l");
            }
            return out.into_bytes();
        }

        // 1. Clear full screen in O(1) bytes (`ED2`), establish DECSTBM scroll
        //    region strictly for rows `1..=transcript_rows`, and home cursor
        //    to `(1,1)` BEFORE writing unbroken logical lines.
        let t_rows = layout.transcript_rows;
        out.push_str(&format!("\x1b[2J\x1b[1;{t_rows}r\x1b[1;1H"));

        // 2. Collect bounded logical lines from newest to oldest, indexed by exact
        //    VT100 visual-row placement (`DIR-259` copy-safe native soft-wrap +
        //    exact visual-row scrolling + hard 64 KiB cumulative emit ceiling).
        let eff_scroll = self.append_transcript_region(&mut out, layout.cols, t_rows, now);

        // 3. Render pinned bottom dock strictly below row `t_rows` via absolute CUP.
        let (cur_row, cur_col) = self.append_dock(&mut out, layout, eff_scroll);
        out.push_str(&format!("\x1b[{cur_row};{cur_col}H\x1b[?25h"));
        if sync_wrap {
            out.push_str("\x1b[?2026l");
        }
        out.into_bytes()
    }

    fn render_dock_only(&self, layout: &LayoutGeometry, sync_wrap: bool) -> Vec<u8> {
        let mut out = String::with_capacity(layout.dock_rows.saturating_mul(layout.cols.min(256)) + 256);
        if sync_wrap {
            out.push_str("\x1b[?2026h");
        }
        out.push_str("\x1b[?25l\x1b[?6l");
        let (cur_row, cur_col) = self.append_dock(&mut out, layout, self.scroll_offset);
        out.push_str(&format!("\x1b[{cur_row};{cur_col}H\x1b[?25h"));
        if sync_wrap {
            out.push_str("\x1b[?2026l");
        }
        out.into_bytes()
    }

    fn append_transcript_region(
        &self,
        out: &mut String,
        cols: usize,
        t_rows: usize,
        now: Instant,
    ) -> usize {
        let need_vis = t_rows.saturating_add(self.scroll_offset);
        let mut entry_blocks: Vec<Vec<(String, Vec<VisualRowBoundary>)>> = Vec::new();
        let mut total_vis = 0usize;
        let mut exhausted = true;

        for entry in self.entries.iter().rev() {
            let formatted = self.format_entry_logical_lines(entry, cols, now);
            let mut block = Vec::with_capacity(formatted.len());
            for line in formatted {
                let rows_idx = index_visual_rows(&line, cols);
                total_vis = total_vis.saturating_add(rows_idx.len());
                block.push((line, rows_idx));
            }
            entry_blocks.push(block);
            if total_vis >= need_vis {
                exhausted = false;
                break;
            }
        }

        let mut logical_lines: Vec<(String, Vec<VisualRowBoundary>)> = Vec::new();
        for block in entry_blocks.into_iter().rev() {
            logical_lines.extend(block);
        }

        let eff_scroll = if exhausted {
            self.scroll_offset.min(total_vis.saturating_sub(t_rows))
        } else {
            self.scroll_offset
        };
        let vis_end = total_vis.saturating_sub(eff_scroll);
        let vis_start = vis_end.saturating_sub(t_rows);

        let mut cur_vis = 0usize;
        let styling = self.color_profile.emits_styling();
        struct PlannedLine<'a> {
            full: &'a str,
            slice: String,
            can_promote_full: bool,
        }
        let mut planned: Vec<PlannedLine<'_>> = Vec::new();
        for (line, boundaries) in &logical_lines {
            let line_rows = boundaries.len();
            let line_start = cur_vis;
            let line_end = cur_vis.saturating_add(line_rows);
            cur_vis = line_end;
            if line_end <= vis_start || line_start >= vis_end {
                continue;
            }
            let sub_start = vis_start.saturating_sub(line_start);
            let sub_end = vis_end.saturating_sub(line_start).min(line_rows);
            let slice = if sub_start == 0 && sub_end == line_rows {
                line.clone()
            } else {
                extract_visual_row_slice(line, boundaries, sub_start, sub_end, styling)
            };
            let can_promote_full = eff_scroll == 0 && sub_end == line_rows && sub_start > 0;
            planned.push(PlannedLine {
                full: line.as_str(),
                slice,
                can_promote_full,
            });
        }

        // Budget the COMPLETE visible window (prioritizing the newest lines at
        // the bottom so an earlier 64 KiB line can NEVER starve a trailing `\nDONE`
        // line!), and only promote a top-clipped line to full-line unbroken emit
        // when the extra prefix fits strictly within `MAX_VIEWPORT_EMIT_BYTES` (`DIR-259`).
        let sep_bytes = planned.len().saturating_sub(1).saturating_mul(2);
        let mut base_bytes: usize = sep_bytes;
        for p in &planned {
            base_bytes = base_bytes.saturating_add(p.slice.len());
        }
        let mut chosen: Vec<String> = Vec::with_capacity(planned.len());
        let mut extra_avail = MAX_VIEWPORT_EMIT_BYTES.saturating_sub(base_bytes);
        for p in planned {
            if p.can_promote_full {
                let extra = p.full.len().saturating_sub(p.slice.len());
                if extra <= extra_avail {
                    extra_avail -= extra;
                    chosen.push(p.full.to_owned());
                    continue;
                }
            }
            chosen.push(p.slice);
        }

        // Allocate final line selection AND `\r\n` separator cost together from
        // newest visible line to oldest so emitted bytes NEVER exceed
        // `MAX_VIEWPORT_EMIT_BYTES` even on very tall terminals (`> 32,769` lines, `DIR-259`).
        let mut selected_rev: Vec<String> = Vec::new();
        let mut budget = MAX_VIEWPORT_EMIT_BYTES;
        for line in chosen.iter().rev() {
            let sep_cost = if selected_rev.is_empty() { 0 } else { 2 };
            if budget <= sep_cost {
                break;
            }
            let avail = budget - sep_cost;
            let bounded = bound_styled_emit(line, avail, styling);
            budget = avail.saturating_sub(bounded.len());
            selected_rev.push(bounded);
        }
        for (idx, line) in selected_rev.iter().rev().enumerate() {
            if idx > 0 {
                out.push_str("\r\n");
            }
            out.push_str(line);
        }
        eff_scroll
    }

    fn append_dock(
        &self,
        out: &mut String,
        layout: &LayoutGeometry,
        eff_scroll: usize,
    ) -> (usize, usize) {
        let p = self.color_profile;
        let cols = layout.cols;
        let mut row = layout.rows.saturating_sub(layout.dock_rows) + 1;

        // 1. Optional slash-command or model-selector popup rows
        if layout.popup_rows > 0 {
            let items = self.current_popup_items();
            let selected_idx = items.iter().position(|i| i.selected).unwrap_or(0);
            let win_start = if selected_idx >= layout.popup_rows {
                selected_idx + 1 - layout.popup_rows
            } else {
                0
            };
            let win_end = (win_start + layout.popup_rows).min(items.len());
            for item in &items[win_start..win_end] {
                out.push_str(&format!("\x1b[{row};1H\x1b[2K"));
                let marker = if item.active_marker { "●" } else { " " };
                let desc_part = if item.description.is_empty() {
                    String::new()
                } else {
                    format!(" — {}", item.description)
                };
                let text = format!(" {marker} {}{desc_part}", item.label);
                let clipped = clip_display_width(&text, cols);
                if item.selected {
                    out.push_str(sgr(p, "\x1b[48;5;237;38;5;255m"));
                    out.push_str(&clipped);
                    out.push_str(sgr(p, "\x1b[0m"));
                } else {
                    out.push_str(sgr(p, "\x1b[38;5;248m"));
                    out.push_str(&clipped);
                    out.push_str(sgr(p, "\x1b[0m"));
                }
                row += 1;
            }
        }

        // 2. Optional dedicated warning row
        if layout.has_warning_row
            && let Some(warn) = &self.local_warning
        {
            out.push_str(&format!("\x1b[{row};1H\x1b[2K"));
            let line = clip_display_width(&format!("! {warn}"), cols);
            out.push_str(sgr(p, "\x1b[38;5;214m"));
            out.push_str(&line);
            out.push_str(sgr(p, "\x1b[0m"));
            row += 1;
        }

        // 3. Top hairline rule
        if layout.has_rules {
            out.push_str(&format!("\x1b[{row};1H\x1b[2K"));
            out.push_str(sgr(p, "\x1b[38;5;239m"));
            for _ in 0..cols {
                out.push('─');
            }
            out.push_str(sgr(p, "\x1b[0m"));
            row += 1;
        }

        // 4. Dedicated local human input editor box (1..=input_rows, multi-line safe)
        let input_start_row = row;
        let (cursor_row, cursor_col) =
            self.append_input_box(out, input_start_row, layout.input_rows, cols);
        row += layout.input_rows;

        // 5. Bottom hairline rule
        if layout.has_rules {
            out.push_str(&format!("\x1b[{row};1H\x1b[2K"));
            out.push_str(sgr(p, "\x1b[38;5;239m"));
            for _ in 0..cols {
                out.push('─');
            }
            out.push_str(sgr(p, "\x1b[0m"));
            row += 1;
        }

        // 6. 1-line muted status footer
        if layout.has_status_row && row <= layout.rows {
            out.push_str(&format!("\x1b[{row};1H\x1b[2K"));
            let model_part = if self.current_model.is_empty() {
                String::new()
            } else {
                format!(" · {}", self.current_model)
            };
            let frozen_tag = if self.frozen { " · FROZEN" } else { "" };
            let fence_tag = if self.fence != "open" {
                format!(" · fence:{}", self.fence)
            } else {
                String::new()
            };
            let scroll_tag = if eff_scroll > 0 {
                format!(" · scroll:+{eff_scroll}")
            } else {
                String::new()
            };
            let send_tag = if self.pending_submit.is_some() || self.pending_model_req.is_some() {
                " · sending…"
            } else {
                ""
            };
            let exp_tag = if self.details_expanded {
                " · expanded"
            } else {
                ""
            };
            let warn_inline = if !layout.has_warning_row
                && let Some(w) = &self.local_warning
            {
                format!(" · ! {w}")
            } else {
                String::new()
            };
            let footer = format!(
                "{}{model_part} · {} · q:{}{frozen_tag}{fence_tag}{send_tag}{scroll_tag}{exp_tag}{warn_inline} · {} detach",
                self.execution, self.status, self.pending_count, self.detach_hint
            );
            let clipped = clip_display_width(&footer, cols);
            out.push_str(sgr(p, "\x1b[38;5;244m"));
            out.push_str(&clipped);
            out.push_str(sgr(p, "\x1b[0m"));
        }

        (
            cursor_row.clamp(1, layout.rows),
            cursor_col.clamp(1, layout.cols),
        )
    }

    fn append_input_box(
        &self,
        out: &mut String,
        start_row: usize,
        input_rows: usize,
        cols: usize,
    ) -> (usize, usize) {
        let p = self.color_profile;
        let (clean_lines, cur_line_idx, cur_char_col) =
            sanitize_draft_multiline(&self.draft, self.cursor);

        let visible_start_line = if cur_line_idx >= input_rows {
            cur_line_idx + 1 - input_rows
        } else {
            0
        };
        let mut hw_row = start_row;
        let mut hw_col = 1usize;

        for slot in 0..input_rows {
            let row = start_row + slot;
            out.push_str(&format!("\x1b[{row};1H\x1b[2K"));
            let line_idx = visible_start_line + slot;
            let Some(line_text) = clean_lines.get(line_idx) else {
                continue;
            };
            let prefix = if cols <= 2 {
                ""
            } else if cols <= 4 {
                if line_idx == 0 { ">" } else { " " }
            } else if line_idx == 0 {
                "> "
            } else {
                "  "
            };
            let prefix_w = display_width_str(prefix);
            let avail = cols.saturating_sub(prefix_w);
            let is_cursor_line = line_idx == cur_line_idx;

            out.push_str(sgr(p, "\x1b[1;38;5;75m"));
            out.push_str(prefix);
            out.push_str(sgr(p, "\x1b[0m"));

            if avail == 0 {
                if is_cursor_line {
                    hw_row = row;
                    hw_col = cols.max(1);
                }
                continue;
            }

            // Compute glyph-aligned horizontal window reserving 1 visible cell for
            // the insertion cursor so `hw_col` NEVER exceeds `cols` (`DIR-259`).
            let (slice_str, cursor_offset_cols) = horizontal_input_window(
                line_text,
                if is_cursor_line { cur_char_col } else { 0 },
                avail,
                is_cursor_line,
            );
            out.push_str(&slice_str);

            if is_cursor_line {
                hw_row = row;
                hw_col = (prefix_w + cursor_offset_cols + 1).clamp(1, cols);
            }
        }
        (hw_row, hw_col)
    }
}

// ---------------------------------------------------------------------------
// Visual-row indexing, display width, Markdown & strict OSC 8 validation
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct VisualRowBoundary {
    byte_start: usize,
    active_sgr: String,
    active_osc8: Option<String>,
}

fn sgr(profile: ColorProfile, code: &'static str) -> &'static str {
    if profile.emits_styling() { code } else { "" }
}

fn display_width_char(ch: char) -> usize {
    let cp = ch as u32;
    if cp == 0
        || (0x0300..=0x036F).contains(&cp)
        || (0x1AB0..=0x1AFF).contains(&cp)
        || (0x1DC0..=0x1DFF).contains(&cp)
        || (0x20D0..=0x20FF).contains(&cp)
        || (0xFE00..=0xFE0F).contains(&cp)
        || (0xFE20..=0xFE2F).contains(&cp)
        || (0x200B..=0x200D).contains(&cp)
        || cp == 0xFEFF
        || (0xE0100..=0xE01EF).contains(&cp)
    {
        return 0;
    }
    if (0x1100..=0x115F).contains(&cp)
        || cp == 0x2329
        || cp == 0x232A
        || (0x2E80..=0x303E).contains(&cp)
        || (0x3040..=0xA4CF).contains(&cp)
        || (0xAC00..=0xD7A3).contains(&cp)
        || (0xF900..=0xFAFF).contains(&cp)
        || (0xFE10..=0xFE19).contains(&cp)
        || (0xFE30..=0xFE6F).contains(&cp)
        || (0xFF00..=0xFF60).contains(&cp)
        || (0xFFE0..=0xFFE6).contains(&cp)
        || (0x1F300..=0x1FAFF).contains(&cp)
        || (0x20000..=0x3FFFD).contains(&cp)
    {
        return 2;
    }
    1
}

fn display_width_str(s: &str) -> usize {
    s.chars().map(display_width_char).sum()
}

fn clip_display_width(s: &str, max_cols: usize) -> String {
    let mut out = String::new();
    let mut used = 0usize;
    for ch in s.chars() {
        let w = display_width_char(ch);
        if used + w > max_cols {
            break;
        }
        out.push(ch);
        used += w;
    }
    out
}

fn truncate_display_width(s: &str, max_cols: usize) -> String {
    if display_width_str(s) <= max_cols {
        return s.to_owned();
    }
    if max_cols <= 1 {
        return "…".to_owned();
    }
    let mut out = clip_display_width(s, max_cols - 1);
    out.push('…');
    out
}

/// Simulates VT100 auto-wrap cell placement (`\x1b[?7h`) over a trusted styled
/// logical line (skipping SGR and OSC 8 escapes), accurately handling pending
/// wrap and wide glyphs at column `cols - 1` (`DIR-259`).
fn index_visual_rows(styled: &str, cols: usize) -> Vec<VisualRowBoundary> {
    let cols = cols.max(1);
    let mut rows = vec![VisualRowBoundary {
        byte_start: 0,
        active_sgr: String::new(),
        active_osc8: None,
    }];
    let bytes = styled.as_bytes();
    let mut i = 0usize;
    let mut col = 0usize;
    let mut pending_wrap = false;
    let mut cur_sgr = String::new();
    let mut cur_osc8: Option<String> = None;

    while i < bytes.len() {
        if bytes[i] == 0x1b
            && let Some((next_i, esc_kind)) = scan_trusted_escape(bytes, i)
        {
            match esc_kind {
                TrustedEsc::Sgr(seq) => {
                    if seq == "\x1b[0m" || seq == "\x1b[m" {
                        cur_sgr.clear();
                    } else {
                        cur_sgr = seq.to_owned();
                    }
                }
                TrustedEsc::Osc8(url) => {
                    cur_osc8 = if url.is_empty() {
                        None
                    } else {
                        Some(url.to_owned())
                    };
                }
                TrustedEsc::Other => {}
            }
            i = next_i;
            continue;
        }
        let Some(ch) = styled[i..].chars().next() else {
            break;
        };
        let w = display_width_char(ch);
        if w > 0 {
            if pending_wrap || (w == 2 && col + 2 > cols && cols >= 2) {
                rows.push(VisualRowBoundary {
                    byte_start: i,
                    active_sgr: cur_sgr.clone(),
                    active_osc8: cur_osc8.clone(),
                });
                col = 0;
                pending_wrap = false;
            }
            let step = w.min(cols);
            if col + step >= cols {
                col = cols;
                pending_wrap = true;
            } else {
                col += step;
            }
        }
        i += ch.len_utf8();
    }
    rows
}

enum TrustedEsc<'a> {
    Sgr(&'a str),
    Osc8(&'a str),
    Other,
}

fn scan_trusted_escape(bytes: &[u8], start: usize) -> Option<(usize, TrustedEsc<'_>)> {
    if bytes.get(start) != Some(&0x1b) {
        return None;
    }
    let next = *bytes.get(start + 1)?;
    if next == b'[' {
        let mut j = start + 2;
        while j < bytes.len() {
            let b = bytes[j];
            if (0x40..=0x7e).contains(&b) {
                let end = j + 1;
                if b == b'm'
                    && let Ok(seq) = std::str::from_utf8(&bytes[start..end])
                {
                    return Some((end, TrustedEsc::Sgr(seq)));
                }
                return Some((end, TrustedEsc::Other));
            }
            j += 1;
        }
        return None;
    }
    if next == b']' {
        // OSC terminated by ST (`\x1b\\`)
        let mut j = start + 2;
        while j + 1 < bytes.len() {
            if bytes[j] == 0x1b && bytes[j + 1] == b'\\' {
                let end = j + 2;
                if bytes[start..j].starts_with(b"\x1b]8;;")
                    && let Ok(url) = std::str::from_utf8(&bytes[start + 5..j])
                {
                    return Some((end, TrustedEsc::Osc8(url)));
                }
                return Some((end, TrustedEsc::Other));
            }
            j += 1;
        }
        return None;
    }
    None
}

fn extract_visual_row_slice(
    line: &str,
    boundaries: &[VisualRowBoundary],
    sub_start: usize,
    sub_end: usize,
    styling: bool,
) -> String {
    if boundaries.is_empty() || sub_start >= sub_end || sub_start >= boundaries.len() {
        return String::new();
    }
    let start_b = &boundaries[sub_start];
    let byte_start = start_b.byte_start.min(line.len());
    let byte_end = boundaries
        .get(sub_end)
        .map_or(line.len(), |b| b.byte_start.min(line.len()));
    let mut out = String::with_capacity(byte_end.saturating_sub(byte_start) + 32);
    if styling {
        if let Some(url) = &start_b.active_osc8 {
            out.push_str("\x1b]8;;");
            out.push_str(url);
            out.push_str("\x1b\\");
        }
        if !start_b.active_sgr.is_empty() {
            out.push_str(&start_b.active_sgr);
        }
    }
    if byte_start < byte_end {
        out.push_str(&line[byte_start..byte_end]);
    }
    if styling {
        if out.contains("\x1b]8;;") {
            out.push_str("\x1b]8;;\x1b\\");
        }
        out.push_str("\x1b[0m");
    }
    out
}

/// Hard-caps emitted bytes of one styled line to `max_bytes` while never
/// splitting an escape sequence or UTF-8 char and always appending required
/// OSC 8 / SGR closures when truncated (`DIR-259`).
fn bound_styled_emit(styled: &str, max_bytes: usize, styling: bool) -> String {
    if styled.len() <= max_bytes {
        return styled.to_owned();
    }
    let closure = if styling { "\x1b]8;;\x1b\\\x1b[0m" } else { "" };
    let ellipsis = "…";
    let reserve = closure.len() + ellipsis.len();
    if max_bytes <= reserve {
        return String::new();
    }
    let limit = max_bytes - reserve;
    let bytes = styled.as_bytes();
    let mut i = 0usize;
    let mut out = String::with_capacity(max_bytes);
    let mut saw_osc8 = false;
    while i < bytes.len() {
        if bytes[i] == 0x1b
            && let Some((next_i, kind)) = scan_trusted_escape(bytes, i)
        {
            let seg = &styled[i..next_i];
            if out.len() + seg.len() > limit {
                break;
            }
            if matches!(kind, TrustedEsc::Osc8(u) if !u.is_empty()) {
                saw_osc8 = true;
            } else if matches!(kind, TrustedEsc::Osc8("")) {
                saw_osc8 = false;
            }
            out.push_str(seg);
            i = next_i;
            continue;
        }
        let Some(ch) = styled[i..].chars().next() else {
            break;
        };
        if out.len() + ch.len_utf8() > limit {
            break;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out.push_str(ellipsis);
    if styling {
        if saw_osc8 {
            out.push_str("\x1b]8;;\x1b\\");
        }
        out.push_str("\x1b[0m");
    }
    out
}

fn is_markdown_fence_line(line: &str) -> bool {
    line.trim_start().starts_with("```")
}

/// Strictly validates an OSC 8 hyperlink URL (`DIR-259`, `HS-ACP-009`):
/// ONLY lowercase `https://<host>` or `file:///<path>`, `<= 2048 B`, strictly
/// printable safe ASCII URL bytes (zero controls, ESC, BEL, whitespace, `;`,
/// quotes, angle brackets, or backslashes).
pub(crate) fn validate_osc8_url(url: &str) -> bool {
    if url.is_empty() || url.len() > MAX_OSC8_URL_BYTES {
        return false;
    }
    let valid_scheme = if let Some(rest) = url.strip_prefix("https://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host = authority.split(':').next().unwrap_or("");
        !authority.is_empty()
            && !host.is_empty()
            && !authority.starts_with('@')
            && !authority.contains('@')
    } else if let Some(rest) = url.strip_prefix("file:///") {
        let path = rest.split(['?', '#']).next().unwrap_or("");
        !path.is_empty()
    } else {
        false
    };
    if !valid_scheme {
        return false;
    }
    url.bytes().all(|b| {
        (0x21..=0x7E).contains(&b) && !matches!(b, b'<' | b'>' | b'"' | b'\\' | b';')
    })
}

fn render_markdown_logical_line(line: &AssistantLine, p: ColorProfile) -> String {
    if line.markdown_disabled {
        return line.text.clone();
    }
    let trimmed = line.text.trim_start();
    if is_markdown_fence_line(&line.text) {
        let lang = trimmed.trim_start_matches('`').trim();
        let label = if lang.is_empty() {
            "───".to_owned()
        } else {
            format!("─── {lang} ───")
        };
        return format!("{}{}{}", sgr(p, "\x1b[38;5;242m"), label, sgr(p, "\x1b[0m"));
    }
    if line.in_code_fence {
        // Inside fenced code block: ZERO Markdown inline parsing, ZERO OSC 8,
        // ZERO synthetic line breaks so every script copies byte-identically!
        return format!(
            "{}{}{}",
            sgr(p, "\x1b[38;5;152m"),
            line.text,
            sgr(p, "\x1b[0m"),
        );
    }

    let allow_osc8 = p.emits_styling() && !line.osc8_disabled;

    // Horizontal rule
    if matches!(trimmed, "---" | "***" | "___") {
        return format!(
            "{}────────────────────{}",
            sgr(p, "\x1b[38;5;240m"),
            sgr(p, "\x1b[0m"),
        );
    }

    // Headings (`# `, `## `, `### `)
    for hashes in ["### ", "## ", "# "] {
        if let Some(rest) = trimmed.strip_prefix(hashes) {
            let body = render_markdown_inline(rest, p, allow_osc8, "\x1b[1;38;5;111m");
            return format!(
                "{}{}{}",
                sgr(p, "\x1b[1;38;5;111m"),
                body,
                sgr(p, "\x1b[0m"),
            );
        }
    }

    // Blockquotes (`> `)
    if let Some(rest) = trimmed.strip_prefix("> ") {
        let indent = &line.text[..line.text.len().saturating_sub(trimmed.len())];
        let body = render_markdown_inline(rest, p, allow_osc8, "\x1b[38;5;246m");
        return format!(
            "{indent}{}│ {}{}{}",
            sgr(p, "\x1b[38;5;242m"),
            sgr(p, "\x1b[38;5;246m"),
            body,
            sgr(p, "\x1b[0m"),
        );
    }

    // Bullet lists (`- ` or `* `)
    if let Some(rest) = trimmed.strip_prefix("- ").or_else(|| trimmed.strip_prefix("* ")) {
        let indent = &line.text[..line.text.len().saturating_sub(trimmed.len())];
        let body = render_markdown_inline(rest, p, allow_osc8, "");
        return format!(
            "{indent}{}•{} {}",
            sgr(p, "\x1b[38;5;75m"),
            sgr(p, "\x1b[0m"),
            body,
        );
    }

    render_markdown_inline(&line.text, p, allow_osc8, "")
}

fn render_markdown_inline(
    text: &str,
    p: ColorProfile,
    allow_osc8: bool,
    base_sgr: &'static str,
) -> String {
    let mut out = String::with_capacity(text.len() + 32);
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        // 1. Inline code: `` `...` ``
        if bytes[i] == b'`'
            && let Some(rel_end) = text[i + 1..].find('`')
            && rel_end > 0
        {
            let code_body = &text[i + 1..i + 1 + rel_end];
            out.push_str(sgr(p, "\x1b[48;5;237;38;5;252m"));
            out.push(' ');
            out.push_str(code_body);
            out.push(' ');
            out.push_str(sgr(p, "\x1b[0m"));
            if !base_sgr.is_empty() {
                out.push_str(sgr(p, base_sgr));
            }
            i += rel_end + 2;
            continue;
        }
        // 2. Bold: `**...**`
        if text[i..].starts_with("**")
            && let Some(rel_end) = text[i + 2..].find("**")
            && rel_end > 0
        {
            let bold_body = &text[i + 2..i + 2 + rel_end];
            out.push_str(sgr(p, "\x1b[1m"));
            out.push_str(bold_body);
            out.push_str(sgr(p, "\x1b[22m"));
            i += rel_end + 4;
            continue;
        }
        // 3. Markdown link: `[label](url)` -> strict OSC 8 ONLY when allowed & validated!
        if bytes[i] == b'['
            && let Some(close_br) = text[i + 1..].find("](")
            && close_br > 0
        {
            let label = &text[i + 1..i + 1 + close_br];
            let url_start = i + 1 + close_br + 2;
            if let Some(rel_paren) = text[url_start..].find(')')
                && !label.contains('\n')
                && !label.contains('[')
            {
                let url = &text[url_start..url_start + rel_paren];
                if allow_osc8 && validate_osc8_url(url) {
                    out.push_str("\x1b]8;;");
                    out.push_str(url);
                    out.push_str("\x1b\\");
                    out.push_str(sgr(p, "\x1b[4;38;5;111m"));
                    out.push_str(label);
                    out.push_str(sgr(p, "\x1b[24m\x1b[0m"));
                    out.push_str("\x1b]8;;\x1b\\");
                    if !base_sgr.is_empty() {
                        out.push_str(sgr(p, base_sgr));
                    }
                    i = url_start + rel_paren + 1;
                    continue;
                }
            }
        }
        if let Some(ch) = text[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn classify_tool_presentation(kind: &str, status: &str) -> (&'static str, &'static str) {
    let st = status.to_ascii_lowercase();
    let k = kind.to_ascii_lowercase();
    let failed = matches!(st.as_str(), "failed" | "error" | "denied" | "cancelled");
    if failed {
        return (
            "\x1b[38;5;203m",
            if st == "cancelled" { "Cancelled" } else { "Failed" },
        );
    }
    let done = matches!(st.as_str(), "completed" | "ok" | "done" | "succeeded");
    if done {
        let verb = match k.as_str() {
            "read" | "search" => "Explored",
            "edit" | "delete" | "move" => "Edited",
            "fetch" => "Fetched",
            _ => "Ran",
        };
        ("\x1b[38;5;77m", verb)
    } else {
        let verb = match k.as_str() {
            "read" => "Reading",
            "search" => "Searching",
            "edit" | "delete" | "move" => "Editing",
            "fetch" => "Fetching",
            _ => "Running",
        };
        ("\x1b[38;5;214m", verb)
    }
}

fn compact_tool_summary(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        for key in ["command", "cmd", "path", "file_path", "filePath", "query", "url"] {
            if let Some(s) = val.get(key).and_then(serde_json::Value::as_str)
                && !s.trim().is_empty()
            {
                return sanitize_terminal_text(s.trim(), true);
            }
        }
    }
    trimmed.to_owned()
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

fn sanitize_draft_multiline(draft: &str, byte_cursor: usize) -> (Vec<String>, usize, usize) {
    let mut clamped = byte_cursor.min(draft.len());
    while clamped > 0 && !draft.is_char_boundary(clamped) {
        clamped -= 1;
    }
    let mut san = TerminalSanitizer::new(false);
    let left = san.push(&draft[..clamped]);
    let right = san.push(&draft[clamped..]);
    let tail = san.finish();
    let full = format!("{left}{right}{tail}");
    let cur_line_idx = left.matches('\n').count();
    let cur_char_col = left.rsplit('\n').next().map_or(0, |s| s.chars().count());
    let lines: Vec<String> = full.split('\n').map(str::to_owned).collect();
    (lines, cur_line_idx, cur_char_col)
}

/// Computes a display-width-aligned horizontal window for one input line,
/// strictly reserving 1 visible column for the insertion cursor so cursor column
/// NEVER overflows `cols` (`DIR-259`).
fn horizontal_input_window(
    line: &str,
    cursor_char_idx: usize,
    avail_cols: usize,
    reserve_cursor_cell: bool,
) -> (String, usize) {
    let chars: Vec<(char, usize)> = line.chars().map(|c| (c, display_width_char(c))).collect();
    let cur = cursor_char_idx.min(chars.len());
    let max_cursor_offset = if reserve_cursor_cell {
        avail_cols.saturating_sub(1)
    } else {
        avail_cols
    };

    // Walk backward from `cur` to find the earliest start index whose distance to `cur`
    // fits within `max_cursor_offset` display columns.
    let mut start = cur;
    let mut left_cols = 0usize;
    while start > 0 {
        let w = chars[start - 1].1;
        if left_cols + w > max_cursor_offset {
            break;
        }
        left_cols += w;
        start -= 1;
    }

    let mut out = String::new();
    let mut used = 0usize;
    let mut cursor_col_offset = 0usize;
    for (idx, &(ch, w)) in chars.iter().enumerate().skip(start) {
        if idx == cur {
            cursor_col_offset = used;
        }
        if used + w > avail_cols {
            break;
        }
        out.push(ch);
        used += w;
    }
    if cur >= chars.len() {
        cursor_col_offset = used.min(avail_cols.saturating_sub(1));
    }
    (out, cursor_col_offset)
}

/// Interactive `curator-host attach` driver for `interactive_backend = "acp"`
/// (`HS-ACP-008`, `HS-ACP-009`, `DIR-259`).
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
    let acp_v2 = stream.acp_v2();
    let mut sigwinch = signal(SignalKind::window_change())?;
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sighup = signal(SignalKind::hangup())?;
    let mut sigint = signal(SignalKind::interrupt())?;

    let color_profile = ColorProfile::detect();
    let sync_wrap = !is_apple_terminal_or_dumb(
        std::env::var("TERM_PROGRAM").ok().as_deref(),
        std::env::var("TERM").ok().as_deref(),
    );
    let mut osc = Osc7501Emitter::for_stdout(osc_mode);
    let _ = osc.emit_state(&response.state);
    let _raw = RawTerminal::enter_for_acp(color_profile.emits_styling())?;
    let (mut input_rx, input_reader) = InputReader::start()?;
    let mut state = AcpTuiState::new(execution, chord)
        .with_color_profile(color_profile)
        .with_acp_v2(acp_v2);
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
        model: String::new(),
    });
    if output(&state.render_optimal(rows, cols, sync_wrap)).is_err() {
        state.invalidate_render_cache();
    }

    let (mut writer, mut reader) = stream.into_split();

    let outcome: Result<AttachExitReason> = 'attach: loop {
        let thought_tick = async {
            if state.has_active_thought() {
                tokio::time::sleep(Duration::from_millis(250)).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            () = thought_tick => {
                state.bump_thought_tick();
                if output(&state.render_optimal(rows, cols, sync_wrap)).is_err() {
                    state.invalidate_render_cache();
                }
            }
            frame = reader.recv_frame() => match frame {
                Ok(Some(f)) => match f.kind.as_str() {
                    "acp_event" => {
                        if let Ok(ev) = serde_json::from_slice::<AcpAttachEvent>(&f.data) {
                            state.apply_event(ev);
                            if output(&state.render_optimal(rows, cols, sync_wrap)).is_err() {
                                state.invalidate_render_cache();
                            }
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
                    if output(&state.render_optimal(rows, cols, sync_wrap)).is_err() {
                        state.invalidate_render_cache();
                    }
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
                    state.invalidate_render_cache();
                    let _ = writer
                        .send_frame(&AttachFrame {
                            kind: "resize".to_owned(),
                            rows,
                            cols,
                            ..AttachFrame::default()
                        })
                        .await;
                    if output(&state.render_optimal(rows, cols, sync_wrap)).is_err() {
                        state.invalidate_render_cache();
                    }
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

    /// Pure-Rust VT100/DECSTBM virtual screen emulator proving rendered cell
    /// fidelity, pending-wrap correctness, native soft-wrap clipboard
    /// reconstruction, and strict dock isolation (`DIR-259`).
    struct VirtualTerm {
        rows: usize,
        cols: usize,
        cells: Vec<Vec<char>>,
        soft_wrapped: Vec<bool>,
        top_margin: usize,
        bottom_margin: usize,
        row: usize,
        col: usize,
        pending_wrap: bool,
        auto_wrap: bool,
        transcript_writing: bool,
        saw_cup_inside_transcript: bool,
    }

    impl VirtualTerm {
        fn new(rows: usize, cols: usize) -> Self {
            Self {
                rows,
                cols,
                cells: vec![vec![' '; cols]; rows],
                soft_wrapped: vec![false; rows],
                top_margin: 0,
                bottom_margin: rows.saturating_sub(1),
                row: 0,
                col: 0,
                pending_wrap: false,
                auto_wrap: true,
                transcript_writing: false,
                saw_cup_inside_transcript: false,
            }
        }

        fn feed(&mut self, data: &str) {
            let bytes = data.as_bytes();
            let mut i = 0usize;
            while i < bytes.len() {
                if bytes[i] == 0x1b {
                    if bytes.get(i + 1) == Some(&b'[') {
                        let mut j = i + 2;
                        while j < bytes.len() && !(0x40..=0x7e).contains(&bytes[j]) {
                            j += 1;
                        }
                        if j < bytes.len() {
                            let param_str = String::from_utf8_lossy(&bytes[i + 2..j]);
                            let cmd = bytes[j];
                            self.handle_csi(&param_str, cmd);
                            i = j + 1;
                            continue;
                        }
                    } else if bytes.get(i + 1) == Some(&b']') {
                        let mut j = i + 2;
                        while j < bytes.len() {
                            if bytes[j] == 0x07 {
                                j += 1;
                                break;
                            }
                            if bytes[j] == 0x1b && bytes.get(j + 1) == Some(&b'\\') {
                                j += 2;
                                break;
                            }
                            j += 1;
                        }
                        i = j;
                        continue;
                    }
                    i += 1;
                    continue;
                }
                let Some(ch) = data[i..].chars().next() else {
                    break;
                };
                match ch {
                    '\r' => {
                        self.col = 0;
                        self.pending_wrap = false;
                    }
                    '\n' => {
                        self.pending_wrap = false;
                        if self.row < self.rows {
                            self.soft_wrapped[self.row] = false;
                        }
                        self.line_feed();
                    }
                    _ => self.put_char(ch),
                }
                i += ch.len_utf8();
            }
        }

        fn handle_csi(&mut self, params: &str, cmd: u8) {
            match cmd {
                b'J' if params == "2" => {
                    for r in 0..self.rows {
                        self.cells[r].fill(' ');
                        self.soft_wrapped[r] = false;
                    }
                    self.transcript_writing = false;
                }
                b'r' => {
                    let parts: Vec<usize> = params
                        .split(';')
                        .filter_map(|p| p.parse::<usize>().ok())
                        .collect();
                    if parts.len() == 2 && parts[0] >= 1 && parts[1] <= self.rows && parts[0] < parts[1] {
                        self.top_margin = parts[0] - 1;
                        self.bottom_margin = parts[1] - 1;
                    } else {
                        self.top_margin = 0;
                        self.bottom_margin = self.rows.saturating_sub(1);
                    }
                    self.row = 0;
                    self.col = 0;
                    self.pending_wrap = false;
                }
                b'H' | b'f' => {
                    let parts: Vec<usize> = params
                        .split(';')
                        .filter_map(|p| p.parse::<usize>().ok())
                        .collect();
                    let r = parts.first().copied().unwrap_or(1).saturating_sub(1).min(self.rows.saturating_sub(1));
                    let c = parts.get(1).copied().unwrap_or(1).saturating_sub(1).min(self.cols.saturating_sub(1));
                    if self.transcript_writing && r >= self.top_margin && r <= self.bottom_margin {
                        self.saw_cup_inside_transcript = true;
                    }
                    if r > self.bottom_margin {
                        self.transcript_writing = false;
                    }
                    self.row = r;
                    self.col = c;
                    self.pending_wrap = false;
                }
                b'K' => {
                    let mode = params.parse::<usize>().unwrap_or(0);
                    if self.row < self.rows {
                        match mode {
                            0 => {
                                // VT100: when pending_wrap is true, col == cols - 1 is erased!
                                let start = self.col.min(self.cols.saturating_sub(1));
                                self.cells[self.row][start..].fill(' ');
                            }
                            2 => {
                                self.cells[self.row].fill(' ');
                                self.soft_wrapped[self.row] = false;
                            }
                            _ => {}
                        }
                    }
                }
                b'h' if params == "?7" => self.auto_wrap = true,
                b'l' if params == "?7" => self.auto_wrap = false,
                _ => {}
            }
        }

        fn line_feed(&mut self) {
            if self.row == self.bottom_margin {
                for r in self.top_margin..self.bottom_margin {
                    self.cells[r] = self.cells[r + 1].clone();
                    self.soft_wrapped[r] = self.soft_wrapped[r + 1];
                }
                self.cells[self.bottom_margin] = vec![' '; self.cols];
                self.soft_wrapped[self.bottom_margin] = false;
            } else if self.row + 1 < self.rows {
                self.row += 1;
            }
        }

        fn put_char(&mut self, ch: char) {
            let w = display_width_char(ch);
            if w == 0 {
                return;
            }
            if self.pending_wrap && self.auto_wrap {
                if self.row < self.rows {
                    self.soft_wrapped[self.row] = true;
                }
                self.line_feed();
                self.col = 0;
                self.pending_wrap = false;
            }
            if w == 2 && self.col + 2 > self.cols && self.cols >= 2 && self.auto_wrap {
                if self.row < self.rows {
                    self.soft_wrapped[self.row] = true;
                }
                self.line_feed();
                self.col = 0;
            }
            if self.row < self.rows && self.col < self.cols {
                if self.row >= self.top_margin && self.row <= self.bottom_margin {
                    self.transcript_writing = true;
                }
                self.cells[self.row][self.col] = ch;
                if w == 2 && self.col + 1 < self.cols {
                    self.cells[self.row][self.col + 1] = '\0';
                }
            }
            if self.col + w >= self.cols {
                self.col = self.cols.saturating_sub(1);
                self.pending_wrap = true;
            } else {
                self.col += w;
            }
        }

        fn row_text(&self, r: usize) -> String {
            self.cells[r]
                .iter()
                .filter(|&&c| c != '\0')
                .collect::<String>()
                .trim_end()
                .to_owned()
        }

        /// Reconstructs clipboard text across rows `0..=last_row`, joining
        /// `soft_wrapped == true` rows WITHOUT `\n` (matching Terminal.app /
        /// iTerm2 / Ghostty native copy-paste behavior!).
        fn copy_region(&self, last_row: usize) -> Vec<String> {
            let mut out = Vec::new();
            let mut cur = String::new();
            for r in 0..=last_row.min(self.rows.saturating_sub(1)) {
                let row_str: String = self.cells[r].iter().filter(|&&c| c != '\0').collect();
                if self.soft_wrapped[r] {
                    cur.push_str(&row_str);
                } else {
                    cur.push_str(row_str.trim_end());
                    out.push(std::mem::take(&mut cur));
                }
            }
            if !cur.is_empty() {
                out.push(cur.trim_end().to_owned());
            }
            out
        }
    }

    #[test]
    fn copy_safe_600_char_bash_command_zero_drops_across_widths_and_native_soft_wrap() -> Result<()>
    {
        // Construct a deterministic 600-character single-line bash script with
        // edge tokens right across columns 80, 120, 160, 240, 320, etc.
        let mut cmd = String::from("bash -c 'TOTAL_LEN=0; for f in file_write percentile_99 ");
        let mut idx = 0usize;
        while cmd.len() < 590 {
            cmd.push_str(&format!("arg{idx:03}_\"$TOTAL_LEN\" "));
            idx += 1;
        }
        cmd.push_str("END_MARKER'");
        assert!(cmd.len() >= 600);

        for cols in [80u16, 120u16, 160u16] {
            let mut tui = AcpTuiState::new("seat-copy", "ctrl-] d");
            tui.apply_event(AcpAttachEvent::TurnStart {
                seq: 1,
                turn_id: "t-copy".into(),
                source: "human".into(),
                text: "give me the one-liner".into(),
                continuation: false,
            });
            tui.apply_event(AcpAttachEvent::AssistantChunk {
                seq: 2,
                turn_id: "t-copy".into(),
                text: format!("```bash\n{cmd}\n```\n"),
            });
            tui.apply_event(AcpAttachEvent::TurnEnd {
                seq: 3,
                turn_id: "t-copy".into(),
                stop_reason: "end_turn".into(),
                error: String::new(),
            });

            let rendered = String::from_utf8(tui.render(24, cols, false))
                .map_err(|e| CliError::runtime(e.to_string()))?;

            // 1. Raw stream assertion: the exact 600-char command appears UNBROKEN
            //    with ZERO embedded `\n`, `\r`, `\x1b[row;colH`, or `\x1b[K`!
            assert!(
                rendered.contains(&cmd),
                "cols={cols}: 600-char bash script must appear verbatim unbroken in DECSTBM output"
            );
            assert!(
                rendered.contains("\x1b[1;20r"),
                "cols={cols}: expected DECSTBM scroll region 1..20"
            );

            // 2. Virtual VT100 terminal-cell verification: ZERO dropped characters,
            //    `soft_wrapped == true` on every wrapped row, clipboard copy equals
            //    EXACT 600-char single line, and dock rows 20..24 untouched!
            let mut vt = VirtualTerm::new(24, usize::from(cols));
            vt.feed(&rendered);
            let copied = vt.copy_region(19);
            assert!(
                copied.iter().any(|line| line == &cmd),
                "cols={cols}: virtual terminal soft-wrap clipboard copy did not reconstruct exact 600-char line! copied={copied:?}"
            );
            // Verify at least 3 continuation rows had native soft_wrapped == true.
            let wrapped_rows = vt.soft_wrapped[0..20].iter().filter(|&&w| w).count();
            assert!(
                wrapped_rows >= 3,
                "cols={cols}: expected native soft-wrap flags on continuation rows, got {wrapped_rows}"
            );
            // Verify pinned bottom dock footer intact on row 23 (0-indexed).
            let footer = vt.row_text(23);
            assert!(
                footer.contains("seat-copy"),
                "cols={cols}: dock footer corrupted: {footer:?}"
            );
            assert!(!vt.saw_cup_inside_transcript);
        }
        Ok(())
    }

    #[test]
    fn visual_row_scrolling_wide_glyph_boundary_tiny_terminal_and_no_color_contract() -> Result<()>
    {
        // 1. Wide-glyph cell placement: 19 ASCII + 1 wide glyph + 19 ASCII at cols=20 -> 3 visual rows!
        let wide_line = format!("{}界{}", "a".repeat(19), "b".repeat(19));
        let idx = index_visual_rows(&wide_line, 20);
        assert_eq!(idx.len(), 3, "19 ASCII + wide + 19 ASCII at width 20 must take 3 visual rows");

        // 2. Visual-row scrolling inside an 8-row single logical line:
        //    8 rows at 80 cols with 4-row transcript viewport and scroll_offset=1 shows rows 4..7!
        let mut sc = AcpTuiState::new("seat-scroll", "ctrl-] d")
            .with_color_profile(ColorProfile::None);
        let segs: String = (1..=8)
            .map(|n| format!("R{n}{}", char::from(b'a' + (n as u8) - 1).to_string().repeat(78)))
            .collect();
        sc.apply_event(AcpAttachEvent::TurnStart {
            seq: 1,
            turn_id: "t-sc".into(),
            source: "human".into(),
            text: "hi".into(),
            continuation: false,
        });
        sc.apply_event(AcpAttachEvent::AssistantChunk {
            seq: 2,
            turn_id: "t-sc".into(),
            text: segs,
        });
        sc.apply_event(AcpAttachEvent::TurnEnd {
            seq: 3,
            turn_id: "t-sc".into(),
            stop_reason: "end_turn".into(),
            error: String::new(),
        });
        // rows=8 -> 4 dock rows (rules + input + footer) -> 4 transcript rows!
        let at_bottom = String::from_utf8(sc.render(8, 80, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        let mut vt0 = VirtualTerm::new(8, 80);
        vt0.feed(&at_bottom);
        assert!(vt0.row_text(3).starts_with("R8"));

        // Scroll up by 1 visual row -> bottom visible row MUST now be R7 (rows 4..7)!
        sc.scroll_up(1);
        let scrolled = String::from_utf8(sc.render(8, 80, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        let mut vt1 = VirtualTerm::new(8, 80);
        vt1.feed(&scrolled);
        assert!(
            vt1.row_text(3).starts_with("R7"),
            "scroll_offset=1 must show row R7 at bottom, got {:?}",
            vt1.row_text(3)
        );
        // NO_COLOR profile MUST emit ZERO SGR (`\x1b[...m`) and ZERO OSC 8 (`\x1b]8;`)!
        assert!(!scrolled.contains("\x1b[0m"));
        assert!(!scrolled.contains("\x1b]8;"));
        assert!(!scrolled.contains("38;5;"));

        // 3. Combining-mark flood (1 ASCII + 32,768 combining marks) stays strictly
        //    within MAX_VIEWPORT_EMIT_BYTES!
        let mut flood = AcpTuiState::new("seat-flood", "ctrl-] d");
        let mut huge_comb = String::from("A");
        for _ in 0..32_768 {
            huge_comb.push('\u{0301}');
        }
        flood.apply_event(AcpAttachEvent::AssistantChunk {
            seq: 1,
            turn_id: "t-f".into(),
            text: huge_comb,
        });
        let flood_frame = flood.render(10, 80, false);
        assert!(
            flood_frame.len() <= MAX_VIEWPORT_EMIT_BYTES + 4096,
            "viewport emission exceeded bounded ceiling: {}",
            flood_frame.len()
        );

        // 4. Tiny terminal fallbacks (1-row, 3-row, 5-row with warning) never emit invalid DECSTBM
        //    and keep cursor strictly inside physical `(1..=rows, 1..=cols)`!
        let mut tiny = AcpTuiState::new("seat-tiny", "ctrl-] d");
        let _ = tiny.feed_input(b"12345678901234567890");
        tiny.local_warning = Some("warn".to_owned());
        for (r, c) in [(1u16, 4u16), (2, 8), (3, 12), (5, 20)] {
            let frame = String::from_utf8(tiny.render(r, c, false))
                .map_err(|e| CliError::runtime(e.to_string()))?;
            if r < 4 || c < 10 {
                let has_decstbm = (1..=r).any(|n| frame.contains(&format!("\x1b[1;{n}r")));
                assert!(
                    !has_decstbm,
                    "tiny terminal ({r}x{c}) must NOT emit DECSTBM: {frame:?}"
                );
            }
            let mut vt = VirtualTerm::new(usize::from(r), usize::from(c));
            vt.feed(&frame);
            assert!(vt.row < usize::from(r) && vt.col < usize::from(c));
        }

        // 5. Dock-only fast path preserves transcript region untouched when typing!
        let mut fast = AcpTuiState::new("seat-fast", "ctrl-] d");
        let first_frame = fast.render_optimal(20, 80, false);
        assert!(String::from_utf8_lossy(&first_frame).contains("\x1b[1;16r"));
        let _ = fast.feed_input(b"a");
        let dock_only = fast.render_optimal(20, 80, false);
        let dock_str = String::from_utf8_lossy(&dock_only);
        assert!(
            !dock_str.contains("\x1b[1;16r") && !dock_str.contains("\x1b[1;1H"),
            "typing in draft must use dock-only redraw without repainting transcript!"
        );
        Ok(())
    }

    #[test]
    fn strict_osc8_validation_anti_manufacturing_and_markdown_continuity() -> Result<()> {
        // Positive OSC 8: clean `https://` and `file:///` links emit properly terminated OSC 8.
        assert!(validate_osc8_url("https://example.org/docs/spec.md#L10"));
        assert!(validate_osc8_url("file:///tmp/demo/main.rs"));
        // Negative OSC 8: forbidden schemes, embedded controls/semicolon/spaces/quotes.
        for bad in [
            "javascript:alert(1)",
            "data:text/html,hi",
            "http://example.org",
            "ssh://host/repo",
            "file://relative/path",
            "https://?q",
            "https://#fragment",
            "https://:443/path",
            "https://user@host/path",
            "https://example.org/a b",
            "https://example.org/a;b",
            "https://example.org/a\x07b",
            "https://example.org/a\x1bb",
        ] {
            assert!(!validate_osc8_url(bad), "must reject hostile OSC 8 URL: {bad:?}");
        }

        let mut tui = AcpTuiState::new("seat-md", "ctrl-] d");
        tui.apply_event(AcpAttachEvent::TurnStart {
            seq: 1,
            turn_id: "t-md".into(),
            source: "human".into(),
            text: "links".into(),
            continuation: false,
        });
        // Clean link -> OSC 8 emitted!
        tui.apply_event(AcpAttachEvent::AssistantChunk {
            seq: 2,
            turn_id: "t-md".into(),
            text: "See [Spec](https://example.org/spec) and [File](file:///tmp/a.rs)\n".into(),
        });
        // Sanitizer-manufactured URL attack (`\x07` / split CSI / bidi inside URL) -> ZERO OSC 8!
        tui.apply_event(AcpAttachEvent::AssistantChunk {
            seq: 3,
            turn_id: "t-md".into(),
            text: "Bad1 [Click](https://exa\x07mple.org/bel)\n".into(),
        });
        tui.apply_event(AcpAttachEvent::AssistantChunk {
            seq: 4,
            turn_id: "t-md".into(),
            text: "Bad2 [Click](https://exa\x1b[31m".into(),
        });
        tui.apply_event(AcpAttachEvent::AssistantChunk {
            seq: 5,
            turn_id: "t-md".into(),
            text: "mple.org/csi)\nBad3 [Click](https://exa\u{202E}mple.org/bidi)\n".into(),
        });
        // Link inside a fenced code block (even across an interleaved tool call!) -> ZERO OSC 8!
        tui.apply_event(AcpAttachEvent::AssistantChunk {
            seq: 6,
            turn_id: "t-md".into(),
            text: "```md\n".into(),
        });
        tui.apply_event(AcpAttachEvent::ToolCall {
            seq: 7,
            turn_id: "t-md".into(),
            tool_call_id: "tc-mid".into(),
            kind: "read".into(),
            title: "Read spec.md".into(),
            status: "completed".into(),
            detail: String::new(),
        });
        tui.apply_event(AcpAttachEvent::AssistantChunk {
            seq: 8,
            turn_id: "t-md".into(),
            text: "[InsideCode](https://inside-fence.example.org)\n```\n".into(),
        });
        tui.apply_event(AcpAttachEvent::TurnEnd {
            seq: 9,
            turn_id: "t-md".into(),
            stop_reason: "end_turn".into(),
            error: String::new(),
        });

        let rendered = String::from_utf8(tui.render(30, 100, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(rendered.contains("\x1b]8;;https://example.org/spec\x1b\\"));
        assert!(rendered.contains("\x1b]8;;file:///tmp/a.rs\x1b\\"));
        assert!(!rendered.contains("\x1b]8;;https://example.org/bel"));
        assert!(!rendered.contains("\x1b]8;;https://example.org/csi"));
        assert!(!rendered.contains("\x1b]8;;https://example.org/bidi"));
        assert!(!rendered.contains("\x1b]8;;https://inside-fence.example.org"));

        // Evicted-head replay (`AssistantChunk` with NO preceding `TurnStart`) -> ZERO OSC 8!
        let mut evicted = AcpTuiState::new("seat-ev", "ctrl-] d");
        evicted.apply_event(AcpAttachEvent::AssistantChunk {
            seq: 50,
            turn_id: "t-evicted".into(),
            text: "[Evicted](https://evicted.example.org)\n".into(),
        });
        let ev_rendered = String::from_utf8(evicted.render(20, 80, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(!ev_rendered.contains("\x1b]8;;https://evicted.example.org"));
        Ok(())
    }

    #[test]
    fn thought_stream_ctrl_o_slash_popup_model_and_usage_commands() -> Result<()> {
        let t0 = Instant::now();
        let mut tui = AcpTuiState::new("seat-ui", "ctrl-] d");
        tui.apply_event_at(
            AcpAttachEvent::ModelInfo {
                seq: 1,
                current_model: "model-alpha".into(),
                available_models: vec![
                    ModelOption {
                        id: "model-alpha".into(),
                        name: "Alpha".into(),
                        description: "Default".into(),
                    },
                    ModelOption {
                        id: "model-beta".into(),
                        name: "Beta".into(),
                        description: "Fast".into(),
                    },
                ],
            },
            t0,
        );
        tui.apply_event_at(
            AcpAttachEvent::AvailableCommands {
                seq: 2,
                commands: vec![SlashCommand {
                    name: "compact".into(),
                    description: "Compact context".into(),
                    input_hint: String::new(),
                }],
            },
            t0,
        );
        tui.apply_event_at(
            AcpAttachEvent::UsageUpdate {
                seq: 3,
                model: "model-alpha".into(),
                turn: TurnUsage {
                    input_tokens: 100,
                    cached_tokens: 40,
                    output_tokens: 25,
                    turns: 1,
                    quota_remaining_pct: Some(72),
                    quota_reset_at: String::new(),
                },
                session: TurnUsage {
                    input_tokens: 100,
                    cached_tokens: 40,
                    output_tokens: 25,
                    turns: 1,
                    quota_remaining_pct: Some(72),
                    quota_reset_at: String::new(),
                },
            },
            t0,
        );
        tui.apply_event_at(
            AcpAttachEvent::ReplayEnd {
                seq: 3,
                input_state: WireInputState::Idle,
                queued: 0,
                acp_session_id: "s-1".into(),
            },
            t0,
        );

        // Live thought chunk -> active timer -> closes on AssistantChunk -> Ctrl+O expands!
        tui.apply_event_at(
            AcpAttachEvent::TurnStart {
                seq: 4,
                turn_id: "t-th".into(),
                source: "human".into(),
                text: "analyze".into(),
                continuation: false,
            },
            t0,
        );
        tui.apply_event_at(
            AcpAttachEvent::ThoughtChunk {
                seq: 5,
                turn_id: "t-th".into(),
                text: "secret reasoning detail".into(),
            },
            t0,
        );
        assert!(tui.has_active_thought());
        let live_th = String::from_utf8(tui.render_at(20, 80, false, t0 + Duration::from_secs(3)))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(live_th.contains("○ Thought for 3.0s"));
        assert!(!live_th.contains("secret reasoning detail"));

        tui.apply_event_at(
            AcpAttachEvent::AssistantChunk {
                seq: 6,
                turn_id: "t-th".into(),
                text: "Final answer.".into(),
            },
            t0 + Duration::from_secs(4),
        );
        assert!(!tui.has_active_thought());
        let collapsed = String::from_utf8(tui.render(20, 80, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(collapsed.contains("▸ Thought for 4s"));
        assert!(!collapsed.contains("secret reasoning detail"));

        // Press Ctrl+O -> expands thought detail!
        let _ = tui.feed_input(&[0x0f]);
        assert!(tui.details_expanded());
        let expanded = String::from_utf8(tui.render(20, 80, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(expanded.contains("▾ Thought for 4s"));
        assert!(expanded.contains("secret reasoning detail"));

        // `/usage` runs locally without sending a prompt frame!
        let usage_actions = tui.feed_input(b"/usage\r");
        assert!(usage_actions.is_empty());
        let after_usage = String::from_utf8(tui.render(24, 100, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(after_usage.contains("model=model-alpha"));
        assert!(after_usage.contains("in:100 cached:40 out:25"));
        assert!(after_usage.contains("72% remaining"));

        // `/model` opens interactive selector; Down + Enter emits `set_model` frame for `model-beta`!
        let open_actions = tui.feed_input(b"/model\r");
        assert!(open_actions.is_empty());
        let sel_actions = tui.feed_input(b"\x1b[B\r");
        assert_eq!(sel_actions.len(), 1);
        let TuiAction::SendFrame(mf) = &sel_actions[0];
        assert_eq!(mf.kind, "set_model");
        let parsed: AcpSetModelSubmit = serde_json::from_slice(&mf.data)?;
        assert_eq!(parsed.model_id, "model-beta");

        // `/` autocomplete popup shows backend `/compact` command and Tab completes it!
        let _ = tui.feed_input(b"/com\t");
        assert_eq!(tui.draft(), "/compact");
        let compact_actions = tui.feed_input(b"\r");
        assert_eq!(compact_actions.len(), 1);
        let TuiAction::SendFrame(cf) = &compact_actions[0];
        assert_eq!(cf.kind, "prompt");

        // Thought ticker MUST terminate immediately on `Unknown` fence / live `Idle` status!
        tui.apply_event_at(
            AcpAttachEvent::ThoughtChunk {
                seq: 7,
                turn_id: "t-orphan".into(),
                text: "orphan".into(),
            },
            t0,
        );
        assert!(tui.has_active_thought());
        tui.apply_event_at(
            AcpAttachEvent::Status {
                seq: 8,
                input_state: WireInputState::Unknown,
                queued: 1,
                acp_session_id: "s-1".into(),
                detail: "unknown fence=unknown".into(),
                model: String::new(),
            },
            t0 + Duration::from_secs(1),
        );
        assert!(!tui.has_active_thought());
        Ok(())
    }

    #[test]
    fn external_streaming_never_corrupts_local_human_draft() -> Result<()> {
        let mut tui = AcpTuiState::new("seat-a", "ctrl-] d");
        let actions = tui.feed_input(b"please review ");
        assert!(actions.is_empty());
        assert_eq!(tui.draft(), "please review ");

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
            kind: "read".into(),
            title: "Read file".into(),
            status: "completed".into(),
            detail: String::new(),
        });
        tui.apply_event(AcpAttachEvent::TurnEnd {
            seq: 4,
            turn_id: "t-1-1".into(),
            stop_reason: "end_turn".into(),
            error: String::new(),
        });

        assert_eq!(tui.draft(), "please review ");

        let actions = tui.feed_input(b"the diff\r");
        assert_eq!(actions.len(), 1);
        let TuiAction::SendFrame(frame) = &actions[0];
        assert_eq!(frame.kind, "prompt");
        let parsed: AcpPromptSubmit = serde_json::from_slice(&frame.data)?;
        assert_eq!(parsed.text, "please review the diff");
        assert_eq!(tui.draft(), "please review the diff");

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

        let mut big = AcpTuiState::new("seat-a", "ctrl-] d");
        let quotes = "\"".repeat(24_576);
        let _ = big.feed_input(quotes.as_bytes());
        assert_eq!(big.draft().len(), 24_576);
        let actions = big.feed_input(b"\r");
        assert!(actions.is_empty());
        assert_eq!(big.draft().len(), 24_576);
        assert!(big.local_warning().is_some());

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
        let mut tui = AcpTuiState::new("seat-a", "ctrl-] d")
            .with_color_profile(ColorProfile::None);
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
        assert!(rendered.contains("[chat] > hello  world"));
        assert!(rendered.contains("  line2"));
        assert!(!rendered.contains("52;c;"));
        assert!(!rendered.contains("c2VjcmV0"));

        // Multi-line bracketed paste renders genuinely across multiple input rows while stripping bidi!
        let mut editor = AcpTuiState::new("seat-a", "ctrl-] d");
        let _ = editor.feed_input(b"\x1b[200~line1\r\nline2\nline3\x1b[201~");
        assert_eq!(editor.draft(), "line1\nline2\nline3");
        let _ = editor.feed_input("\u{202E}ok".as_bytes());
        let rendered_draft = String::from_utf8(editor.render(16, 80, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(!rendered_draft.contains('\u{202E}'));
        assert!(rendered_draft.contains("line1"));
        assert!(rendered_draft.contains("line2"));
        assert!(rendered_draft.contains("line3ok"));

        // Oversized (>64 KiB) bracketed paste stays in overflow discard mode until `\x1b[201~`.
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
        let _ = over.feed_input(b"!");
        assert_eq!(over.draft(), "keep-this-draft!");

        // Fragmented paste opener & overlapping detach chords (`ctrl-[ [`) preserved!
        let mut detach = DetachFilter::new("ctrl-] d")?;
        let mut pdet = AcpTuiState::new("seat-a", "ctrl-] d");
        let (a1, d1) = pdet.feed_input_with_detach(b"\x1b", &mut detach);
        assert!(a1.is_empty() && !d1);
        pdet.flush_pending_esc();
        let (a2, d2) =
            pdet.feed_input_with_detach(b"[200~hello \x1dd\r\nworld\x1b[201~", &mut detach);
        assert!(a2.is_empty() && !d2);
        assert_eq!(pdet.draft(), "hello \x1dd\nworld");

        let mut esc_detach = DetachFilter::new("ctrl-[ [")?;
        let mut esc_tui = AcpTuiState::new("seat-a", "ctrl-[ [");
        let (ea1, ed1) = esc_tui.feed_input_with_detach(b"\x1b[", &mut esc_detach);
        assert!(ea1.is_empty() && !ed1);
        let (ea2, ed2) =
            esc_tui.feed_input_with_detach(b"200~pasted \x1b[\r\nline2\x1b[201~", &mut esc_detach);
        assert!(ea2.is_empty() && !ed2);
        assert_eq!(esc_tui.draft(), "pasted \x1b[\nline2");

        let mut arrow_tui = AcpTuiState::new("seat-a", "ctrl-] d");
        let mut arrow_det = DetachFilter::new("ctrl-] d")?;
        let (aa, ad) = arrow_tui.feed_input_with_detach(b"\x1b[A", &mut arrow_det);
        assert!(aa.is_empty() && !ad);
        assert_eq!(arrow_tui.scroll_offset(), 1);

        let (ea3, ed3) =
            esc_tui.feed_input_with_detach(b"\x1b\x1b[200~+ok\x1b[201~", &mut esc_detach);
        assert!(ea3.is_empty() && !ed3);
        assert_eq!(esc_tui.draft(), "pasted \x1b[\nline2+ok");
        let (_, ed4) = esc_tui.feed_input_with_detach(b"\x1b[ ", &mut esc_detach);
        assert!(ed4);

        // Esc followed by detach chord (`ctrl-] d`) while popup open MUST route through DetachFilter!
        let mut pop_tui = AcpTuiState::new("seat-a", "ctrl-] d");
        let mut pop_det = DetachFilter::new("ctrl-] d")?;
        let _ = pop_tui.feed_input_with_detach(b"/u", &mut pop_det);
        assert!(pop_tui.has_open_popup());
        let (_, pop_detached) = pop_tui.feed_input_with_detach(b"\x1b\x1dd", &mut pop_det);
        assert!(pop_detached, "Esc followed by detach chord must still detach cleanly");

        // Display budget enforcement caps single oversized assistant entry at MAX_DISPLAY_BYTES!
        let mut bud = AcpTuiState::new("seat-a", "ctrl-] d");
        let chunk = "A".repeat(16_384);
        for seq in 1..=50u64 {
            bud.apply_event(AcpAttachEvent::AssistantChunk {
                seq,
                turn_id: "t-huge".into(),
                text: format!("{chunk}\n"),
            });
        }
        assert!(
            bud.display_bytes <= MAX_DISPLAY_BYTES,
            "display_bytes exceeded MAX_DISPLAY_BYTES: {}",
            bud.display_bytes
        );

        // DIR-259 Gate-2 R2 regression checks:
        // (a) Repeated newline-only chunks are bounded by MAX_ASSISTANT_LINES & MAX_DISPLAY_BYTES!
        let mut nl = AcpTuiState::new("seat-nl", "ctrl-] d");
        let nl_chunk = "\n".repeat(4096);
        for seq in 1..=10u64 {
            nl.apply_event(AcpAttachEvent::AssistantChunk {
                seq,
                turn_id: "t-nl".into(),
                text: nl_chunk.clone(),
            });
        }
        assert!(nl.display_bytes <= MAX_DISPLAY_BYTES);
        if let Some(TranscriptEntry::Assistant { lines, .. }) = nl.entries.back() {
            assert!(lines.len() <= MAX_ASSISTANT_LINES);
        }

        // (b) 65,536-byte line followed by `\nDONE`: newest line `DONE` MUST NOT be starved!
        let mut starve = AcpTuiState::new("seat-starve", "ctrl-] d")
            .with_color_profile(ColorProfile::None);
        starve.apply_event(AcpAttachEvent::TurnStart {
            seq: 1,
            turn_id: "t-st".into(),
            source: "human".into(),
            text: "go".into(),
            continuation: false,
        });
        starve.apply_event(AcpAttachEvent::AssistantChunk {
            seq: 2,
            turn_id: "t-st".into(),
            text: format!("{}\nDONE_VISIBLE_MARKER", "Z".repeat(65_536)),
        });
        let st_frame = String::from_utf8(starve.render(10, 80, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(
            st_frame.contains("DONE_VISIBLE_MARKER"),
            "newest visible line must not be starved by earlier 64 KiB line"
        );

        // (c) Mid-fence opener split across an interleaved ToolCall retains fence transition!
        let mut midf = AcpTuiState::new("seat-midf", "ctrl-] d");
        midf.apply_event(AcpAttachEvent::TurnStart {
            seq: 1,
            turn_id: "t-mf".into(),
            source: "human".into(),
            text: "code".into(),
            continuation: false,
        });
        midf.apply_event(AcpAttachEvent::AssistantChunk {
            seq: 2,
            turn_id: "t-mf".into(),
            text: "```".into(),
        });
        midf.apply_event(AcpAttachEvent::ToolCall {
            seq: 3,
            turn_id: "t-mf".into(),
            tool_call_id: "tc-1".into(),
            kind: "read".into(),
            title: "Read".into(),
            status: "completed".into(),
            detail: String::new(),
        });
        midf.apply_event(AcpAttachEvent::AssistantChunk {
            seq: 4,
            turn_id: "t-mf".into(),
            text: "rust\n[NoClick](https://split-fence.example.org)\n```\n".into(),
        });
        let midf_frame = String::from_utf8(midf.render(20, 80, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(
            !midf_frame.contains("\x1b]8;;https://split-fence.example.org"),
            "link inside fence split across ToolCall must NOT emit OSC 8"
        );

        // (d) 10 ToolCalls + lag notice invalidates active_turn_id context!
        let mut lag = AcpTuiState::new("seat-lag", "ctrl-] d");
        lag.apply_event(AcpAttachEvent::TurnStart {
            seq: 1,
            turn_id: "t-lag".into(),
            source: "human".into(),
            text: "work".into(),
            continuation: false,
        });
        for i in 0..10u64 {
            lag.apply_event(AcpAttachEvent::ToolCall {
                seq: 2 + i,
                turn_id: "t-lag".into(),
                tool_call_id: format!("tc-{i}"),
                kind: "read".into(),
                title: "Step".into(),
                status: "completed".into(),
                detail: String::new(),
            });
        }
        lag.apply_event(AcpAttachEvent::SystemNotice {
            seq: 20,
            level: "warn".into(),
            text: "attach transcript lagged; skipped 5 events".into(),
        });
        lag.apply_event(AcpAttachEvent::AssistantChunk {
            seq: 21,
            turn_id: "t-lag".into(),
            text: "[LagLink](https://post-lag.example.org)\n".into(),
        });
        let lag_frame = String::from_utf8(lag.render(24, 80, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(
            !lag_frame.contains("\x1b]8;;https://post-lag.example.org"),
            "active turn after >8 tools + lag must disable OSC 8 until fresh TurnStart"
        );

        // (e) Popup open + Esc immediately followed by bracketed multiline paste preserves paste!
        let mut ep = AcpTuiState::new("seat-ep", "ctrl-] d");
        let mut ep_det = DetachFilter::new("ctrl-] d")?;
        let _ = ep.feed_input_with_detach(b"/u", &mut ep_det);
        assert!(ep.has_open_popup());
        let (ep_acts, ep_d) = ep.feed_input_with_detach(b"\x1b\x1b[200~p1\r\np2\x1b[201~", &mut ep_det);
        assert!(ep_acts.is_empty() && !ep_d, "pasted newline must NOT submit as Enter");
        assert_eq!(ep.draft(), "/up1\np2");

        // (f) Private PromptAck advancing sequence does NOT falsely trigger lag or kill
        //     the ORIGINAL live thought (checked directly without inserting a replacement thought)!
        let mut pa = AcpTuiState::new("seat-pa", "ctrl-] d");
        pa.apply_event(AcpAttachEvent::ReplayEnd {
            seq: 1,
            input_state: WireInputState::Busy,
            queued: 0,
            acp_session_id: "s1".into(),
        });
        pa.apply_event(AcpAttachEvent::TurnStart {
            seq: 2,
            turn_id: "t-pa".into(),
            source: "human".into(),
            text: "think".into(),
            continuation: false,
        });
        pa.apply_event(AcpAttachEvent::ThoughtChunk {
            seq: 3,
            turn_id: "t-pa".into(),
            text: "still thinking".into(),
        });
        // Private PromptAck consumes seq=4, next broadcast `Status` arrives at seq=5 -> NOT lag!
        pa.apply_event(AcpAttachEvent::prompt_ack(4, "tui-1", true, "ok", "queued"));
        pa.apply_event(AcpAttachEvent::Status {
            seq: 5,
            input_state: WireInputState::Busy,
            queued: 1,
            acp_session_id: "s1".into(),
            detail: String::new(),
            model: String::new(),
        });
        assert!(
            pa.has_active_thought(),
            "private PromptAck seq gap must NOT falsely terminate the original active thought"
        );

        // (g) DIR-259 R3 regression checks:
        // 1. 40-space-indented fence opener AND display-trimmed oversized fence opener
        //    BOTH transition `in_code_fence` cleanly so following code lines never emit OSC 8!
        let mut ind_f = AcpTuiState::new("seat-indf", "ctrl-] d");
        ind_f.apply_event(AcpAttachEvent::TurnStart {
            seq: 1,
            turn_id: "t-ind".into(),
            source: "human".into(),
            text: "code".into(),
            continuation: false,
        });
        ind_f.apply_event(AcpAttachEvent::AssistantChunk {
            seq: 2,
            turn_id: "t-ind".into(),
            text: format!(
                "{}```rust\n[Indented](https://indented.example.org)\n```\n",
                " ".repeat(40)
            ),
        });
        let ind_frame = String::from_utf8(ind_f.render(20, 80, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(
            !ind_frame.contains("\x1b]8;;https://indented.example.org"),
            "40-space indented fence opener must disable OSC 8 inside fence"
        );

        let mut trim_f = AcpTuiState::new("seat-trimf", "ctrl-] d");
        trim_f.apply_event(AcpAttachEvent::TurnStart {
            seq: 1,
            turn_id: "t-trim".into(),
            source: "human".into(),
            text: "code".into(),
            continuation: false,
        });
        // Split the oversized fence opener across multiple chunks so
        // `enforce_display_budget()` trims the leading backticks BEFORE the
        // terminating `\n` arrives (`DIR-259`).
        let half = MAX_DISPLAY_BYTES / 2 + 128;
        trim_f.apply_event(AcpAttachEvent::AssistantChunk {
            seq: 2,
            turn_id: "t-trim".into(),
            text: format!("```{}", "x".repeat(half)),
        });
        trim_f.apply_event(AcpAttachEvent::AssistantChunk {
            seq: 3,
            turn_id: "t-trim".into(),
            text: "x".repeat(half),
        });
        let trimmed_before_nl = trim_f.entries.iter().all(|e| match e {
            TranscriptEntry::Assistant { lines, .. } => {
                lines.iter().all(|l| !l.text.starts_with("```"))
            }
            _ => true,
        });
        assert!(
            trimmed_before_nl,
            "display budget must actually trim the oversized opener before newline arrives"
        );
        trim_f.apply_event(AcpAttachEvent::AssistantChunk {
            seq: 4,
            turn_id: "t-trim".into(),
            text: "\n[Trimmed](https://trimmed.example.org)\n```\n".into(),
        });
        let trim_frame = String::from_utf8(trim_f.render(20, 80, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(
            !trim_frame.contains("\x1b]8;;https://trimmed.example.org"),
            "trimmed oversized fence opener must still enter code fence on newline"
        );

        // Secondary `Status` / `UsageUpdate` metadata MUST NOT overwrite an
        // authoritative `ModelInfo` update (`DIR-259` P2-2), and legacy v1
        // negotiation (`acp_v2 = false`) MUST disable `/model` locally (`DIR-259` P2-5).
        let mut mdl_guard = AcpTuiState::new("seat-mdl", "ctrl-] d").with_acp_v2(false);
        mdl_guard.apply_event(AcpAttachEvent::ModelInfo {
            seq: 1,
            current_model: "model-b".to_owned(),
            available_models: vec![],
        });
        mdl_guard.apply_event(AcpAttachEvent::Status {
            seq: 2,
            input_state: WireInputState::Idle,
            queued: 0,
            acp_session_id: "sid".to_owned(),
            detail: "ready".to_owned(),
            model: "model-a".to_owned(),
        });
        mdl_guard.apply_event(AcpAttachEvent::UsageUpdate {
            seq: 3,
            model: "model-a".to_owned(),
            turn: TurnUsage::default(),
            session: TurnUsage::default(),
        });
        assert_eq!(
            mdl_guard.current_model, "model-b",
            "secondary Status/UsageUpdate must never supersede authoritative ModelInfo"
        );
        let mut v1_det = DetachFilter::new("ctrl-] d")?;
        let (v1_acts_1, v1_d1) = mdl_guard.feed_input_with_detach(b"/model model-c\r", &mut v1_det);
        assert!(!v1_d1);
        assert!(
            v1_acts_1.is_empty(),
            "legacy v1 attach must NOT send set_model frame: {v1_acts_1:?}"
        );
        assert!(
            mdl_guard
                .local_warning
                .as_deref()
                .is_some_and(|w| w.contains("v1")),
            "legacy v1 /model must emit a local warning: {:?}",
            mdl_guard.local_warning
        );
        let (v1_acts_2, v1_d2) = mdl_guard.feed_input_with_detach(b"/model\r", &mut v1_det);
        assert!(!v1_d2);
        assert!(v1_acts_2.is_empty());
        assert!(mdl_guard.model_popup.is_none());

        // 2. Repeated lag without TurnStart/TurnEnd MUST keep ALL turn-context maps bounded!
        let mut map_b = AcpTuiState::new("seat-mapb", "ctrl-] d");
        for i in 0..700u64 {
            map_b.apply_event(AcpAttachEvent::AssistantChunk {
                seq: i + 1,
                turn_id: format!("unknown-turn-{i}"),
                text: "```rust\ncode\n".into(),
            });
        }
        assert!(map_b.turn_code_fence.len() <= MAX_TURN_CONTEXT_TRACKED);
        assert!(map_b.turn_fence_line.len() <= MAX_TURN_CONTEXT_TRACKED);
        assert!(map_b.turn_unknown_context.len() <= MAX_TURN_CONTEXT_TRACKED);

        // 3. Double-Esc + Enter with popup open dismisses popup & executes Enter in Ground
        //    (submitting / running command instead of Alt+Enter inserting a newline)!
        let mut de = AcpTuiState::new("seat-de", "ctrl-] d");
        let mut de_det = DetachFilter::new("ctrl-] d")?;
        let _ = de.feed_input_with_detach(b"/u", &mut de_det);
        assert!(de.has_open_popup());
        let (de_acts, de_d) = de.feed_input_with_detach(b"\x1b\x1b\r", &mut de_det);
        assert!(!de_d);
        assert!(
            !de.draft().contains('\n'),
            "double-Esc + Enter must NOT act as Alt+Enter newline: draft={:?}",
            de.draft()
        );
        assert!(
            de_acts.len() == 1,
            "double-Esc + Enter must submit `/u` in Ground rather than inserting newline"
        );

        // 4. Expanded thought with >33,000 visible lines on tall terminal stays strictly <= MAX_VIEWPORT_EMIT_BYTES
        //    and preserves the newest bottom line!
        let mut tall = AcpTuiState::new("seat-tall", "ctrl-] d")
            .with_color_profile(ColorProfile::None);
        tall.details_expanded = true;
        tall.apply_event(AcpAttachEvent::TurnStart {
            seq: 1,
            turn_id: "t-tall".into(),
            source: "human".into(),
            text: "hi".into(),
            continuation: false,
        });
        let many_lines = format!("{}TALL_NEWEST_LINE", "\n".repeat(34_000));
        tall.apply_event(AcpAttachEvent::ThoughtChunk {
            seq: 2,
            turn_id: "t-tall".into(),
            text: many_lines,
        });
        let tall_frame = tall.render(40_000, 80, false);
        assert!(
            tall_frame.len() <= MAX_VIEWPORT_EMIT_BYTES + 4096,
            "tall viewport emission exceeded ceiling: {} bytes",
            tall_frame.len()
        );
        let tall_str =
            String::from_utf8(tall_frame).map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(
            tall_str.contains("TALL_NEWEST_LINE"),
            "newest visible line must survive on >33k-line viewport"
        );

        // 5. Strict OSC 8 `file:///` path validation rejects `file:///?q` & `file:///#frag`!
        assert!(!validate_osc8_url("file:///?q"));
        assert!(!validate_osc8_url("file:///#frag"));
        assert!(validate_osc8_url("file:///tmp/notes.md"));

        // 6. Unmatched `SetModelAck` and stale-rev `SetModelAck` NEVER overwrite authoritative `ModelInfo`!
        let mut mdl = AcpTuiState::new("seat-mdl", "ctrl-] d");
        mdl.apply_event(AcpAttachEvent::ModelInfo {
            seq: 1,
            current_model: "gen2-authoritative".into(),
            available_models: vec![
                ModelOption {
                    id: "gen2-authoritative".into(),
                    name: "Gen2".into(),
                    description: String::new(),
                },
                ModelOption {
                    id: "x".repeat(129),
                    name: "Overlong".into(),
                    description: String::new(),
                },
            ],
        });
        assert_eq!(mdl.available_models.len(), 1, "129-byte model ID must be dropped");
        // Unmatched SetModelAck ignored completely:
        mdl.apply_event(AcpAttachEvent::set_model_ack(
            2,
            "rogue-req",
            true,
            "stale-gen1-model",
            "ok",
            "switched",
        ));
        assert_eq!(mdl.current_model(), "gen2-authoritative");
        // Submit model switch, then newer ModelInfo arrives BEFORE delayed ACK -> ModelInfo stays authoritative!
        let _ = mdl.feed_input(b"/model target-m\r");
        let pending_id = mdl
            .pending_model_req
            .as_ref()
            .map(|(id, _)| id.clone())
            .ok_or_else(|| CliError::runtime("expected pending_model_req"))?;
        mdl.apply_event(AcpAttachEvent::ModelInfo {
            seq: 3,
            current_model: "newer-gen3-model".into(),
            available_models: vec![],
        });
        mdl.apply_event(AcpAttachEvent::set_model_ack(
            4,
            pending_id,
            true,
            "target-m",
            "ok",
            "switched",
        ));
        assert_eq!(
            mdl.current_model(),
            "newer-gen3-model",
            "newer authoritative ModelInfo must not be overwritten by delayed SetModelAck"
        );
        Ok(())
    }
}
