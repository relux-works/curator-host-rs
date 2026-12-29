//! Host-owned split-input terminal UI for `interactive_backend = "acp"`
//! (`SPEC-013` `HS-ACP-008`, `HS-ACP-009`, `DIR-259`, `DIR-264`).
//!
//! Renders a copy-safe DECSTBM scrollable transcript (native terminal auto-wrap
//! `\x1b[?7h`, zero synthetic `\r\n` inside logical lines, zero off-by-1 margin
//! drops) above a pinned dynamic bottom dock with soft-wrapping multi-line
//! composer, collapsible active-tasks tray, live 8-dot Braille turn spinner,
//! queued-messages strip with `Alt+M` promote/interrupt, 2-level `"ui"` theme
//! resolution, thought streaming + `Ctrl+O` expand/collapse, colored tool-call
//! status dots, safe Markdown + strictly validated OSC 8 hyperlinks, and
//! runtime-agnostic `/` slash-command autocomplete, `/tasks`, `/model`, `/usage`.

pub use crate::ui_theme::ColorProfile;
use crate::{
    CliError, Result,
    local_media::{
        LOCAL_IMAGE_LOAD_TIMEOUT, LocalImageError, LocalImageLoader, StagedLocalImage,
        detect_pasted_image_path, parse_attach_path_arg,
    },
    runtime_usage::{RuntimeUsageOutcome, fetch_runtime_usage, format_runtime_usage_lines},
    terminal::{
        AttachExitReason, DetachFilter, InputReader, Osc7501Emitter, Osc7501Mode, RawTerminal,
        format_attach_disconnect, is_apple_terminal_or_dumb, output, size,
    },
    ui_theme::{
        GlyphSet, ShowThoughts, ShowToolDetails, StyleSpec, UiPreset, UiTheme, UiThemeResolution,
        sgr_reset,
    },
};
use sanctuary_transport::ControlClient;
use sanctuary_wire::{
    AcpAttachEvent, AcpAttachmentSummary, AcpImageAttachment, AcpMediaAbort, AcpMediaBegin,
    AcpMediaChunk, AcpMediaEnd, AcpPromoteQueuedSubmit, AcpPromptSubmit, AcpSetModelSubmit,
    AttachFrame, MAX_ACP_IMAGE_BYTES, MAX_ACP_MEDIA_CHUNK_BYTES, MAX_ACP_TURN_IMAGE_BYTES,
    MAX_ACP_TURN_IMAGES, ModelOption, QueuedPromptPreview, SlashCommand, TerminalSanitizer,
    TurnUsage, WireInputState, encode_acp_media_abort_frame, encode_acp_media_begin_frame,
    encode_acp_media_chunk_frame, encode_acp_media_end_frame, encode_acp_promote_frame,
    encode_acp_prompt_frame, encode_acp_set_model_frame, interactive_attachment_accounting_bytes,
    sanitize_terminal_text, validate_acp_media_id, validate_acp_model_id,
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::watch,
};

const MAX_DISPLAY_ENTRIES: usize = 2048;
const MAX_DISPLAY_BYTES: usize = 512 * 1024;
const MAX_ASSISTANT_LINES: usize = 8192;
const MAX_VIEWPORT_EMIT_BYTES: usize = 64 * 1024;
const MAX_DOCK_EMIT_BYTES: usize = 16 * 1024;
const MAX_DOCK_LINE_BYTES: usize = 1024;
const MAX_INTERACTIVE_QUEUE_BYTES: usize = 32 * 1024;
const HUMAN_SOURCE_LEN: usize = "human".len();
const MAX_KEY_CSI_BYTES: usize = 64;
const MAX_PASTE_BUFFER_BYTES: usize = 64 * 1024;
const MAX_TURN_CONTEXT_TRACKED: usize = 512;
const MAX_OSC8_URL_BYTES: usize = 2048;
const MAX_ACTIVE_TASKS: usize = 64;
const MAX_TASK_SUMMARY_BYTES: usize = 160;
const PASTE_START_SEQ: &[u8] = b"\x1b[200~";
const PASTE_END_SEQ: &[u8] = b"\x1b[201~";
const SPINNER_UNICODE: [&str; 8] = ["⣾", "⣽", "⣻", "⢿", "⡿", "⣟", "⣯", "⣷"];
const SPINNER_ASCII: [&str; 4] = ["|", "/", "-", "\\"];

#[derive(Clone, Debug, PartialEq)]
pub enum TuiAction {
    SendFrame(AttachFrame),
    FetchRuntimeUsage { req_id: u64 },
    LoadLocalImage {
        load_gen: u64,
        path: String,
        max_remaining_bytes: usize,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum UploadPhase {
    WaitingBegin {
        req_id: String,
        upload_id: String,
    },
    WaitingChunk {
        req_id: String,
        upload_id: String,
        media_id: String,
        next_seq: u32,
        total_chunks: u32,
    },
    WaitingEnd {
        req_id: String,
        upload_id: String,
        media_id: String,
    },
    Aborting {
        req_id: String,
        upload_id: String,
        remaining_abort_upload_ids: Vec<String>,
        reason: String,
    },
}

#[derive(Clone, Debug)]
struct PendingMediaUpload {
    composer_rev: u64,
    text: String,
    attachments: Vec<StagedLocalImage>,
    current_idx: usize,
    staged_media_ids: Vec<String>,
    staged_upload_ids: Vec<String>,
    phase: UploadPhase,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FormattedLine {
    styled: String,
    fill_bg_sgr: Option<String>,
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
        attachments: Vec<AcpAttachmentSummary>,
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
    UsageReport {
        req_id: u64,
        base_text: String,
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

#[derive(Clone, Debug, PartialEq, Eq)]
struct ActiveTask {
    turn_id: String,
    tool_call_id: String,
    summary: String,
    started_hms: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TurnPhase {
    Loading,
    Thinking,
    RunningTool(String),
    Responding,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TurnActivity {
    turn_id: Option<String>,
    phase: TurnPhase,
    started_at: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LayoutGeometry {
    rows: usize,
    cols: usize,
    use_decstbm: bool,
    transcript_rows: usize,
    popup_rows: usize,
    has_spinner_row: bool,
    has_warning_row: bool,
    queued_rows: usize,
    has_attachment_row: bool,
    has_rules: bool,
    input_rows: usize,
    has_middle_rule: bool,
    tasks_shown: usize,
    has_tasks_overflow: bool,
    has_status_row: bool,
    dock_rows: usize,
}

impl LayoutGeometry {
    fn tasks_rows(self) -> usize {
        self.tasks_shown + usize::from(self.has_tasks_overflow)
    }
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

/// split-input TUI (`HS-ACP-008`, `HS-ACP-009`, `DIR-259`, `DIR-264`).
pub struct AcpTuiState {
    execution: String,
    detach_hint: String,
    color_profile: ColorProfile,
    width_model: crate::term_width::TermWidthModel,
    ui_theme: UiTheme,
    acp_v2: bool,
    daemon_supports_promote_queued: bool,
    daemon_supports_image_attachments: bool,
    agent_supports_images: bool,
    max_image_bytes: usize,
    max_turn_images: usize,
    max_turn_image_bytes: usize,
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
    turn_activity: Option<TurnActivity>,
    spinner_frame: usize,
    dock_anim_rev: u64,
    active_tasks: Vec<ActiveTask>,
    tasks_tray_collapsed: bool,
    queue_snapshot_version: u64,
    queued_total: usize,
    queued_previews: Vec<QueuedPromptPreview>,
    promotable_human_id: String,
    promotable_human_rev: u64,
    thoughts_expanded: bool,
    tool_details_expanded: bool,
    entries: VecDeque<TranscriptEntry>,
    display_bytes: usize,
    transcript_rev: u64,
    last_rendered: Option<(u16, u16, usize, u64)>,
    last_render_cols: u16,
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
    preferred_cursor_col: Option<usize>,
    input_scroll_row: usize,
    composer_rev: u64,
    composer_attachments: Vec<StagedLocalImage>,
    image_load_seq: u64,
    image_loader_busy: bool,
    image_load_expected_gen: Option<u64>,
    image_loader_poisoned: bool,
    pending_paste_fallback: Option<(u64, String, usize)>,
    pending_upload: Option<PendingMediaUpload>,
    req_seq: u64,
    model_info_rev: u64,
    pending_submit: Option<(String, u64)>,
    pending_submit_upload_ids: Vec<String>,
    pending_model_req: Option<(String, u64)>,
    pending_promote_req: Option<String>,
    usage_req_seq: u64,
    usage_view_gen: u64,
    usage_inflight: Option<(u64, u64)>,
    usage_refresh_queued: Option<(u64, u64)>,
    /// Latched `true` whenever a prior usage subprocess fails to reach
    /// confirmed process-group extinction (`HS-ACP-012`), preventing single-
    /// fetch ownership from launching a second concurrent subprocess.
    usage_cleanup_poisoned: bool,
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
        let ui_theme = UiTheme::default();
        Self {
            execution: sanitize_terminal_text(&execution.into(), true),
            detach_hint: sanitize_terminal_text(&detach_hint.into(), true),
            color_profile: ColorProfile::Ansi256,
            width_model: crate::term_width::TermWidthModel::ConservativeDual,
            ui_theme,
            acp_v2: true,
            daemon_supports_promote_queued: false,
            daemon_supports_image_attachments: false,
            agent_supports_images: false,
            max_image_bytes: MAX_ACP_IMAGE_BYTES,
            max_turn_images: MAX_ACP_TURN_IMAGES,
            max_turn_image_bytes: MAX_ACP_TURN_IMAGE_BYTES,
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
            turn_activity: None,
            spinner_frame: 0,
            dock_anim_rev: 0,
            active_tasks: Vec::new(),
            tasks_tray_collapsed: false,
            queue_snapshot_version: 0,
            queued_total: 0,
            queued_previews: Vec::new(),
            promotable_human_id: String::new(),
            promotable_human_rev: 0,
            thoughts_expanded: matches!(ui_theme.show_thoughts, ShowThoughts::Expanded),
            tool_details_expanded: matches!(ui_theme.show_tool_details, ShowToolDetails::Expanded),
            entries: VecDeque::new(),
            display_bytes: 0,
            transcript_rev: 1,
            last_rendered: None,
            last_render_cols: 80,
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
            preferred_cursor_col: None,
            input_scroll_row: 0,
            composer_rev: 0,
            composer_attachments: Vec::new(),
            image_load_seq: 0,
            image_loader_busy: false,
            image_load_expected_gen: None,
            image_loader_poisoned: false,
            pending_paste_fallback: None,
            pending_upload: None,
            req_seq: 0,
            model_info_rev: 0,
            pending_submit: None,
            pending_submit_upload_ids: Vec::new(),
            pending_model_req: None,
            pending_promote_req: None,
            usage_req_seq: 0,
            usage_view_gen: 0,
            usage_inflight: None,
            usage_refresh_queued: None,
            usage_cleanup_poisoned: false,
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

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn with_width_model(mut self, model: crate::term_width::TermWidthModel) -> Self {
        self.width_model = model;
        self
    }

    pub fn with_ui_theme(mut self, theme: UiTheme) -> Self {
        self.ui_theme = theme;
        self.thoughts_expanded = matches!(theme.show_thoughts, ShowThoughts::Expanded);
        self.tool_details_expanded = matches!(theme.show_tool_details, ShowToolDetails::Expanded);
        self
    }

    pub fn with_initial_warning(mut self, warning: Option<String>) -> Self {
        self.local_warning = warning.map(|w| sanitize_terminal_text(&w, true));
        self
    }

    pub fn with_acp_v2(mut self, acp_v2: bool) -> Self {
        self.acp_v2 = acp_v2;
        self
    }

    pub fn set_terminal_size(&mut self, rows: u16, cols: u16) {
        self.last_render_cols = cols.max(1);
        let layout = self.compute_layout(rows, cols);
        self.clamp_input_scroll_for_layout(&layout);
    }

    pub fn draft(&self) -> &str {
        &self.draft
    }

    pub fn cursor(&self) -> usize {
        self.cursor
    }

    pub fn draft_rev(&self) -> u64 {
        self.composer_rev
    }

    pub fn composer_rev(&self) -> u64 {
        self.composer_rev
    }

    pub fn composer_attachments(&self) -> &[StagedLocalImage] {
        &self.composer_attachments
    }

    pub fn is_uploading_media(&self) -> bool {
        self.pending_upload.is_some()
    }

    pub fn is_image_load_inflight(&self) -> bool {
        self.image_load_expected_gen.is_some()
    }

    pub fn daemon_supports_image_attachments(&self) -> bool {
        self.daemon_supports_image_attachments
    }

    pub fn agent_supports_images(&self) -> bool {
        self.agent_supports_images
    }

    fn effective_max_image_bytes(&self) -> usize {
        if self.max_image_bytes == 0 {
            MAX_ACP_IMAGE_BYTES
        } else {
            self.max_image_bytes.min(MAX_ACP_IMAGE_BYTES)
        }
    }

    fn effective_max_turn_images(&self) -> usize {
        if self.max_turn_images == 0 {
            MAX_ACP_TURN_IMAGES
        } else {
            self.max_turn_images.min(MAX_ACP_TURN_IMAGES)
        }
    }

    fn effective_max_turn_image_bytes(&self) -> usize {
        if self.max_turn_image_bytes == 0 {
            MAX_ACP_TURN_IMAGE_BYTES
        } else {
            self.max_turn_image_bytes.min(MAX_ACP_TURN_IMAGE_BYTES)
        }
    }

    fn composer_attachments_bytes(&self) -> usize {
        self.composer_attachments
            .iter()
            .fold(0usize, |acc, img| acc.saturating_add(img.byte_len as usize))
    }

    pub fn scroll_offset(&self) -> usize {
        self.scroll_offset
    }

    pub fn details_expanded(&self) -> bool {
        self.thoughts_expanded || self.tool_details_expanded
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

    pub fn has_active_turn(&self) -> bool {
        self.turn_activity.is_some()
    }

    pub fn tick_spinner(&mut self) {
        if self.has_active_turn() {
            self.spinner_frame = self.spinner_frame.wrapping_add(1);
            self.dock_anim_rev = self.dock_anim_rev.wrapping_add(1);
        }
    }

    pub fn has_pending_esc(&self) -> bool {
        self.input_mode == InputMode::Esc || self.paste_start_buf.as_slice() == [PASTE_START_SEQ[0]]
    }

    pub fn active_task_count(&self) -> usize {
        self.active_tasks.len()
    }

    pub fn queued_total(&self) -> usize {
        self.queued_total
    }

    pub fn daemon_supports_promote_queued(&self) -> bool {
        self.daemon_supports_promote_queued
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

    fn style(&self, spec: StyleSpec) -> String {
        spec.sgr(self.color_profile)
    }

    fn reset(&self) -> &'static str {
        sgr_reset(self.color_profile)
    }

    fn glyph_ascii(&self) -> bool {
        matches!(self.ui_theme.glyph_set, GlyphSet::Ascii)
    }

    fn current_input_avail_cols(&self) -> usize {
        input_avail_cols(usize::from(self.last_render_cols.max(1)))
    }

    fn clamp_input_scroll_for_layout(&mut self, layout: &LayoutGeometry) {
        let avail = input_avail_cols(layout.cols.max(1));
        let dlayout = build_draft_visual_layout(&self.draft, self.cursor, avail);
        self.input_scroll_row =
            clamp_input_scroll(self.input_scroll_row, dlayout.rows.len(), dlayout.cursor_row, layout.input_rows.max(1));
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
                attachments,
                ..
            } => {
                turn_id.len()
                    + badge.len()
                    + text.len()
                    + attachments
                        .iter()
                        .map(|a| a.name.len() + a.mime_type.len() + 16)
                        .sum::<usize>()
            }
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
            TranscriptEntry::UsageReport {
                base_text, text, ..
            } => base_text.len() + text.len(),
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
                TranscriptEntry::UsageReport {
                    base_text, text, ..
                } => {
                    let cap = MAX_DISPLAY_BYTES.saturating_sub(base_text.len());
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
        self.turn_activity = None;
        self.active_tasks.clear();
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

    fn should_track_turn_phase(&self, turn_id: &str) -> bool {
        !turn_id.is_empty()
            && turn_id != "bg"
            && self.turn_activity.is_some()
            && (self.active_turn_id.is_none() || self.active_turn_id.as_deref() == Some(turn_id))
    }

    fn set_turn_phase(&mut self, turn_id: &str, phase: TurnPhase, now: Instant) {
        match self.turn_activity.as_mut() {
            Some(act) if act.turn_id.as_deref() == Some(turn_id) => {
                act.phase = phase;
            }
            _ => {
                self.turn_activity = Some(TurnActivity {
                    turn_id: Some(turn_id.to_owned()),
                    phase,
                    started_at: now,
                });
            }
        }
    }

    pub fn apply_event(&mut self, event: AcpAttachEvent) {
        let _ = self.apply_event_with_actions(event, Instant::now(), current_unix_secs());
    }

    /// Applies one server-sent `AcpAttachEvent` at deterministic monotonic
    /// timestamp `now`. NEVER touches `self.draft` or `self.composer_attachments`
    /// unless a matching `PromptAck { accepted: true, req_id }` matches
    /// `(req_id, composer_rev)`.
    pub fn apply_event_at(&mut self, event: AcpAttachEvent, now: Instant) {
        let _ = self.apply_event_with_actions(event, now, current_unix_secs());
    }

    pub fn apply_event_with_clock(&mut self, event: AcpAttachEvent, now: Instant, unix_secs: u64) {
        let _ = self.apply_event_with_actions(event, now, unix_secs);
    }

    /// Applies one server-sent `AcpAttachEvent` and returns any protocol follow-up
    /// actions (e.g. next Stop-and-Wait media upload chunk/end/abort/prompt frame).
    pub fn apply_event_with_actions(
        &mut self,
        event: AcpAttachEvent,
        now: Instant,
        unix_secs: u64,
    ) -> Vec<TuiAction> {
        let mut actions = Vec::new();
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
                if input_state == WireInputState::Busy {
                    if self.turn_activity.is_none()
                        && !self.frozen
                        && self.fence != "unknown"
                        && !matches!(
                            self.status.as_str(),
                            "unavailable" | "restarting" | "frozen" | "stopped"
                        )
                    {
                        self.turn_activity = Some(TurnActivity {
                            turn_id: self.active_turn_id.clone(),
                            phase: TurnPhase::Loading,
                            started_at: now,
                        });
                    }
                } else {
                    self.finish_all_active_thoughts(now);
                    self.turn_activity = None;
                    self.active_tasks.clear();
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
                // Distinguish a `Held` delivery fence (which pauses new dispatches
                // while an active Busy turn continues running!) from true turn
                // termination or indeterminate `Unknown` state (`DIR-264` Gate-2 P2).
                let inactive = input_state == WireInputState::Idle
                    || input_state == WireInputState::Unknown
                    || self.frozen
                    || self.fence == "unknown"
                    || matches!(
                        self.status.as_str(),
                        "unavailable" | "restarting" | "frozen" | "stopped"
                    );
                if inactive {
                    self.finish_all_active_thoughts(now);
                    self.turn_activity = None;
                    self.active_tasks.clear();
                } else if input_state == WireInputState::Busy && self.turn_activity.is_none() {
                    self.turn_activity = Some(TurnActivity {
                        turn_id: self.active_turn_id.clone(),
                        phase: TurnPhase::Loading,
                        started_at: now,
                    });
                }
                self.transcript_rev = self.transcript_rev.wrapping_add(1);
            }
            AcpAttachEvent::TurnStart {
                turn_id,
                source,
                text,
                continuation,
                attachments,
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
                        self.active_tasks.retain(|t| t.turn_id == turn_id);
                        self.set_turn_phase(&turn_id, TurnPhase::Loading, now);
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
                    let clean_attachments = if continuation {
                        Vec::new()
                    } else {
                        attachments
                            .into_iter()
                            .take(MAX_ACP_TURN_IMAGES)
                            .map(|a| AcpAttachmentSummary {
                                name: sanitize_terminal_text(&a.name, true),
                                mime_type: sanitize_terminal_text(&a.mime_type, true),
                                byte_len: a.byte_len,
                            })
                            .collect()
                    };
                    self.push_entry(TranscriptEntry::TurnStart {
                        turn_id,
                        is_human,
                        badge,
                        text: clean,
                        attachments: clean_attachments,
                    });
                }
            }
            AcpAttachEvent::ThoughtChunk { turn_id, text, .. } => {
                self.flush_turn_start_sanitizer(Some(&turn_id));
                if self.should_track_turn_phase(&turn_id) {
                    self.set_turn_phase(&turn_id, TurnPhase::Thinking, now);
                }
                if self.thought_sanitizer_turn != turn_id {
                    self.thought_sanitizer = TerminalSanitizer::new(false);
                    self.thought_sanitizer_turn.clone_from(&turn_id);
                }
                let clean = self.thought_sanitizer.push(&text);
                if clean.is_empty() {
                    return actions;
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
                if self.should_track_turn_phase(&turn_id) {
                    self.set_turn_phase(&turn_id, TurnPhase::Responding, now);
                }
                if text.is_empty() {
                    return actions;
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
                let raw_summary = if clean_title.is_empty() || clean_title.eq_ignore_ascii_case("tool") {
                    if clean_detail.is_empty() {
                        "tool"
                    } else {
                        clean_detail.as_str()
                    }
                } else {
                    clean_title.as_str()
                };
                let task_summary =
                    truncate_utf8_bytes(&compact_tool_summary(raw_summary), MAX_TASK_SUMMARY_BYTES);
                if is_tool_terminal_status(&clean_status) {
                    if !clean_id.is_empty() {
                        self.active_tasks
                            .retain(|t| !(t.turn_id == turn_id && t.tool_call_id == clean_id));
                    } else {
                        self.active_tasks.retain(|t| t.turn_id != turn_id);
                    }
                    if self.should_track_turn_phase(&turn_id)
                        && self
                            .turn_activity
                            .as_ref()
                            .is_some_and(|a| a.turn_id.as_deref() == Some(turn_id.as_str()))
                    {
                        if let Some(remaining) =
                            self.active_tasks.iter().rev().find(|t| t.turn_id == turn_id)
                        {
                            let next_title = remaining.summary.clone();
                            self.set_turn_phase(&turn_id, TurnPhase::RunningTool(next_title), now);
                        } else {
                            self.set_turn_phase(&turn_id, TurnPhase::Loading, now);
                        }
                    }
                } else if self.should_track_turn_phase(&turn_id) {
                    let task_key = if clean_id.is_empty() {
                        format!("anon-{}", self.active_tasks.len())
                    } else {
                        clean_id.clone()
                    };
                    if let Some(existing) = self
                        .active_tasks
                        .iter_mut()
                        .find(|t| t.turn_id == turn_id && t.tool_call_id == task_key)
                    {
                        if !task_summary.is_empty() {
                            existing.summary.clone_from(&task_summary);
                        }
                    } else {
                        if self.active_tasks.len() >= MAX_ACTIVE_TASKS {
                            self.active_tasks.remove(0);
                        }
                        self.active_tasks.push(ActiveTask {
                            turn_id: turn_id.clone(),
                            tool_call_id: task_key,
                            summary: task_summary.clone(),
                            started_hms: format_hms_from_unix_secs(unix_secs),
                        });
                    }
                    self.set_turn_phase(&turn_id, TurnPhase::RunningTool(task_summary), now);
                }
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
                self.active_tasks.retain(|t| t.turn_id != turn_id);
                if self.turn_activity.as_ref().is_some_and(|a| {
                    a.turn_id.is_none() || a.turn_id.as_deref() == Some(turn_id.as_str())
                }) {
                    self.turn_activity = None;
                }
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
                } else {
                    self.dock_anim_rev = self.dock_anim_rev.wrapping_add(1);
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
                    self.turn_activity = None;
                    self.active_tasks.clear();
                }
                self.push_entry(TranscriptEntry::SystemNotice {
                    level: clean_level,
                    text: clean_text,
                });
            }
            AcpAttachEvent::Capabilities {
                supports_promote_queued,
                supports_image_attachments,
                agent_supports_images,
                max_image_bytes,
                max_turn_images,
                max_turn_image_bytes,
                ..
            } => {
                self.daemon_supports_promote_queued = supports_promote_queued;
                self.daemon_supports_image_attachments = supports_image_attachments;
                self.agent_supports_images = agent_supports_images;
                self.max_image_bytes = if max_image_bytes == 0 {
                    MAX_ACP_IMAGE_BYTES
                } else {
                    (max_image_bytes as usize).min(MAX_ACP_IMAGE_BYTES)
                };
                self.max_turn_images = if max_turn_images == 0 {
                    MAX_ACP_TURN_IMAGES
                } else {
                    usize::from(max_turn_images).min(MAX_ACP_TURN_IMAGES)
                };
                self.max_turn_image_bytes = if max_turn_image_bytes == 0 {
                    MAX_ACP_TURN_IMAGE_BYTES
                } else {
                    (max_turn_image_bytes as usize).min(MAX_ACP_TURN_IMAGE_BYTES)
                };
                self.dock_anim_rev = self.dock_anim_rev.wrapping_add(1);
            }
            AcpAttachEvent::MediaAck {
                req_id,
                upload_id,
                phase,
                accepted,
                media_id,
                code,
                detail,
                ..
            } => {
                self.handle_media_ack(
                    &req_id,
                    &upload_id,
                    &phase,
                    accepted,
                    &media_id,
                    &code,
                    &detail,
                    &mut actions,
                );
            }
            AcpAttachEvent::QueueSnapshot {
                version,
                total_queued,
                items,
                promotable_human_id,
                promotable_human_rev,
                ..
            } => {
                if self.queue_snapshot_version > 0 && version <= self.queue_snapshot_version {
                    return actions;
                }
                self.queue_snapshot_version = version;
                self.queued_total = total_queued;
                if !self.has_active_turn() {
                    self.pending_count = total_queued;
                }
                self.queued_previews = items
                    .into_iter()
                    .take(3)
                    .map(|mut item| {
                        item.id = sanitize_terminal_text(&item.id, true);
                        item.source = sanitize_terminal_text(&item.source, true);
                        item.preview = sanitize_terminal_text(&item.preview, true);
                        item
                    })
                    .collect();
                self.promotable_human_id = sanitize_terminal_text(&promotable_human_id, true);
                self.promotable_human_rev = promotable_human_rev;
                self.dock_anim_rev = self.dock_anim_rev.wrapping_add(1);
            }
            AcpAttachEvent::PromoteAck {
                req_id,
                accepted,
                code,
                detail,
                ..
            } => {
                if self.pending_promote_req.as_deref() != Some(req_id.as_str()) {
                    return actions;
                }
                self.pending_promote_req = None;
                if accepted {
                    self.local_warning = None;
                } else {
                    let clean_code = sanitize_terminal_text(&code, true);
                    let clean_detail = sanitize_terminal_text(&detail, true);
                    let msg = if clean_detail.is_empty() {
                        format!("promote failed: {clean_code}")
                    } else {
                        format!("promote failed ({clean_code}): {clean_detail}")
                    };
                    self.local_warning = Some(msg);
                }
                self.dock_anim_rev = self.dock_anim_rev.wrapping_add(1);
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
                    self.pending_submit_upload_ids.clear();
                    if accepted {
                        if self.composer_rev == submitted_rev {
                            self.draft.clear();
                            self.cursor = 0;
                            self.composer_attachments.clear();
                            self.preferred_cursor_col = None;
                            self.input_scroll_row = 0;
                            self.slash_popup_dismissed = false;
                        }
                        self.local_warning = None;
                    } else {
                        let clean_code = sanitize_terminal_text(&code, true);
                        let clean_detail = sanitize_terminal_text(&detail, true);
                        let msg = if clean_code == "host_storage_unavailable" {
                            if clean_detail.is_empty() {
                                "host storage unavailable; recovery required".to_owned()
                            } else {
                                format!("host storage unavailable ({clean_detail}); recovery required")
                            }
                        } else if clean_detail.is_empty() {
                            format!("prompt refused: {clean_code}")
                        } else {
                            format!("prompt refused ({clean_code}): {clean_detail}")
                        };
                        self.local_warning = Some(msg);
                    }
                    self.dock_anim_rev = self.dock_anim_rev.wrapping_add(1);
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
                    return actions;
                };
                if *pending_id != req_id {
                    return actions;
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
        actions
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
            // Alt+M (`ESC m` / `ESC M`): promote first queued human prompt immediately (`DIR-264`).
            if matches!(b, b'm' | b'M') {
                self.input_mode = InputMode::Ground;
                self.handle_promote_queued_shortcut(actions);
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
                    self.feed_post_paste_framer_byte(fb, None, actions);
                }
                return detached;
            }
            self.feed_byte(b, None, actions);
            return false;
        }
        if let Some(d) = detach {
            let (filtered, detached) = d.filter(&[b]);
            for fb in filtered {
                self.feed_post_paste_framer_byte(fb, None, actions);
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
                    self.insert_pasted_bytes(&body, actions);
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
                    // Enter (`CR`): submit or accept popup selection
                    b'\r' => {
                        if let Some(action) = self.handle_enter() {
                            actions.push(action);
                        }
                    }
                    // Ctrl+J (`LF`, 0x0a): insert literal newline into multi-line composer (`DIR-264`)
                    b'\n' => self.insert_char('\n'),
                    // Ctrl-C: close open popup -> abort active media upload -> clear draft/attachments -> cancel active turn
                    0x03 => {
                        if self.dismiss_popup() {
                            return;
                        }
                        if self.pending_upload.is_some() {
                            self.abort_active_upload(
                                "image upload cancelled (draft & attachments preserved)",
                                actions,
                            );
                            return;
                        }
                        if !self.draft.is_empty()
                            || !self.composer_attachments.is_empty()
                            || self.image_load_expected_gen.is_some()
                        {
                            self.clear_draft_state();
                            self.composer_attachments.clear();
                            self.image_load_expected_gen = None;
                            self.pending_paste_fallback = None;
                            self.composer_rev = self.composer_rev.wrapping_add(1);
                            self.dock_anim_rev = self.dock_anim_rev.wrapping_add(1);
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
                    // Ctrl-O: toggle expand/collapse of thoughts & tool details (`DIR-259`, `DIR-264`)
                    0x0f => {
                        let next = !(self.thoughts_expanded || self.tool_details_expanded);
                        self.thoughts_expanded = next;
                        self.tool_details_expanded = next;
                        self.transcript_rev = self.transcript_rev.wrapping_add(1);
                    }
                    // Backspace (`DEL` or `BS`)
                    0x7f | 0x08 => self.backspace(),
                    // Ctrl-A: start of draft
                    0x01 => {
                        self.cursor = 0;
                        self.preferred_cursor_col = None;
                    }
                    // Ctrl-E: end of draft
                    0x05 => {
                        self.cursor = self.draft.len();
                        self.preferred_cursor_col = None;
                    }
                    // Ctrl-K: kill to end of draft
                    0x0b => {
                        if self.cursor < self.draft.len() {
                            let old_len = self.draft.len();
                            self.draft.truncate(self.cursor);
                            self.adjust_pending_paste_on_delete(self.cursor, old_len);
                            self.composer_rev = self.composer_rev.wrapping_add(1);
                            self.preferred_cursor_col = None;
                            self.local_warning = None;
                            self.slash_popup_dismissed = false;
                        }
                    }
                    // Ctrl-U: clear draft if non-empty, else scroll transcript up
                    0x15 => {
                        if !self.draft.is_empty() {
                            self.clear_draft_state();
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

    /// Invoked after the standalone-Esc disambiguation timeout (~40 ms with no
    /// following CSI/Alt/paste byte). Dismisses any open popup, otherwise cancels
    /// an active turn (`DIR-264`). Never interferes with `DetachFilter` chords
    /// beginning with `0x1b` (`ctrl-[`).
    pub fn flush_standalone_esc_timeout(
        &mut self,
        detach: Option<&mut DetachFilter>,
    ) -> (Vec<TuiAction>, bool) {
        let mut actions = Vec::new();
        if self.popup_dismiss_tentative_esc
            && self.paste_start_buf.as_slice() == [PASTE_START_SEQ[0]]
        {
            self.paste_start_buf.clear();
            self.popup_dismiss_tentative_esc = false;
            return (actions, false);
        }
        let had_buf_esc = self.paste_start_buf.as_slice() == [PASTE_START_SEQ[0]];
        let had_mode_esc = self.input_mode == InputMode::Esc;
        if !had_buf_esc && !had_mode_esc {
            return (actions, false);
        }
        if had_buf_esc {
            self.paste_start_buf.clear();
            if let Some(d) = detach {
                let (filtered, detached) = d.filter(&[PASTE_START_SEQ[0]]);
                if detached {
                    return (actions, true);
                }
                if filtered.is_empty() {
                    // `0x1b` is actively held as a detach chord prefix (e.g. `ctrl-[ [`).
                    return (actions, false);
                }
            }
        }
        self.input_mode = InputMode::Ground;
        if !self.dismiss_popup() {
            if self.pending_upload.is_some() {
                self.abort_active_upload(
                    "image upload cancelled (draft & attachments preserved)",
                    &mut actions,
                );
            } else if self.has_active_turn() {
                actions.push(TuiAction::SendFrame(AttachFrame {
                    kind: "cancel".to_owned(),
                    ..AttachFrame::default()
                }));
            } else if !self.composer_attachments.is_empty()
                || self.image_load_expected_gen.is_some()
            {
                self.composer_attachments.clear();
                self.image_load_expected_gen = None;
                self.pending_paste_fallback = None;
                self.composer_rev = self.composer_rev.wrapping_add(1);
                self.local_warning = None;
                self.dock_anim_rev = self.dock_anim_rev.wrapping_add(1);
            }
        }
        (actions, false)
    }

    fn handle_promote_queued_shortcut(&mut self, actions: &mut Vec<TuiAction>) {
        if !self.acp_v2 || !self.daemon_supports_promote_queued {
            self.local_warning = Some(
                "alt+m promote requires a daemon advertising supports_promote_queued".to_owned(),
            );
            return;
        }
        if self.pending_promote_req.is_some() {
            self.local_warning = Some("waiting for previous promote ack...".to_owned());
            return;
        }
        if self.promotable_human_id.is_empty() {
            self.local_warning = Some("no queued human prompt to promote".to_owned());
            return;
        }
        let next_seq = self.req_seq.wrapping_add(1);
        let req_id = format!("prm-{next_seq}");
        let submit = AcpPromoteQueuedSubmit {
            req_id: req_id.clone(),
            item_id: self.promotable_human_id.clone(),
            item_rev: self.promotable_human_rev,
        };
        let frame = match encode_acp_promote_frame(&submit) {
            Ok(frame) => frame,
            Err(code) => {
                self.local_warning = Some(format!("cannot encode promote request ({code})"));
                return;
            }
        };
        self.req_seq = next_seq;
        self.pending_promote_req = Some(req_id);
        self.local_warning = None;
        actions.push(TuiAction::SendFrame(frame));
    }

    fn adjust_pending_paste_on_insert(&mut self, at: usize, len: usize) {
        if let Some((_, _, pos)) = self.pending_paste_fallback.as_mut()
            && at < *pos
        {
            *pos = pos.saturating_add(len);
        }
    }

    fn adjust_pending_paste_on_delete(&mut self, start: usize, end: usize) {
        if let Some((_, _, pos)) = self.pending_paste_fallback.as_mut() {
            if *pos >= end {
                *pos = pos.saturating_sub(end.saturating_sub(start));
            } else if *pos > start {
                *pos = start;
            }
        }
    }

    fn clear_draft_state(&mut self) {
        let old_len = self.draft.len();
        self.draft.clear();
        self.adjust_pending_paste_on_delete(0, old_len);
        self.cursor = 0;
        self.preferred_cursor_col = None;
        self.input_scroll_row = 0;
        self.composer_rev = self.composer_rev.wrapping_add(1);
        self.local_warning = None;
        self.slash_popup_dismissed = false;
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
            b"H" | b"OH" | b"1~" => {
                self.cursor = 0;
                self.preferred_cursor_col = None;
            }
            b"F" | b"OF" | b"4~" => {
                self.cursor = self.draft.len();
                self.preferred_cursor_col = None;
            }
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
                    } else if !self.move_cursor_vertical(-1) {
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
                    } else if !self.move_cursor_vertical(1) {
                        self.scroll_down(1);
                    }
                }
            }
            _ => {}
        }
    }

    /// Moves cursor up (`delta = -1`) or down (`delta = 1`) one visual row inside
    /// the soft-wrapped multi-line composer (`DIR-264`). Returns `false` when the
    /// draft has only 1 visual row or cursor is already at the boundary so arrow
    /// keys fall through cleanly to transcript scrolling.
    fn move_cursor_vertical(&mut self, delta: isize) -> bool {
        let avail = self.current_input_avail_cols();
        let dlayout = build_draft_visual_layout(&self.draft, self.cursor, avail);
        if dlayout.rows.len() <= 1 {
            return false;
        }
        let target_row = if delta < 0 {
            if dlayout.cursor_row == 0 {
                return false;
            }
            dlayout.cursor_row - 1
        } else {
            if dlayout.cursor_row + 1 >= dlayout.rows.len() {
                return false;
            }
            dlayout.cursor_row + 1
        };
        let target_col = self.preferred_cursor_col.unwrap_or(dlayout.cursor_col);
        self.preferred_cursor_col = Some(target_col);
        self.cursor = dlayout.cursor_byte_for_visual_pos(target_row, target_col);
        true
    }

    /// Snaps `self.cursor` onto the canonical sanitized cluster boundary
    /// (`>= self.cursor`) after any mutation that can fuse adjacent characters
    /// into a single display cluster (e.g. deleting `\n` in `e\n\u{0301}x` -> `e\u{0301}x`,
    /// `DIR-264` Gate-2 P1).
    fn canonicalize_cursor_after_edit(&mut self) {
        let bounds = draft_canonical_boundaries(&self.draft);
        if !bounds.contains(&self.cursor) {
            self.cursor = bounds
                .iter()
                .copied()
                .find(|&b| b >= self.cursor)
                .unwrap_or(self.draft.len());
        }
    }

    fn insert_char(&mut self, ch: char) {
        self.model_popup = None;
        if self.draft.len().saturating_add(ch.len_utf8()) > MAX_INTERACTIVE_QUEUE_BYTES {
            self.local_warning = Some("draft reached 32 KiB interactive cap".to_owned());
            return;
        }
        if self.cursor > self.draft.len() || !self.draft.is_char_boundary(self.cursor) {
            self.cursor = self.draft.len();
        }
        let insert_at = self.cursor;
        self.draft.insert(insert_at, ch);
        self.adjust_pending_paste_on_insert(insert_at, ch.len_utf8());
        self.cursor += ch.len_utf8();
        self.canonicalize_cursor_after_edit();
        self.preferred_cursor_col = None;
        self.composer_rev = self.composer_rev.wrapping_add(1);
        self.local_warning = None;
        self.slash_popup_dismissed = false;
        self.slash_selected = 0;
    }

    fn insert_pasted_bytes(&mut self, body: &[u8], actions: &mut Vec<TuiAction>) {
        self.model_popup = None;
        if let Ok(raw_str) = std::str::from_utf8(body)
            && let Some(img_path) = detect_pasted_image_path(raw_str)
        {
            let explicit_attach_prefix = self.draft.trim() == "/attach";
            let images_ready =
                self.acp_v2 && self.daemon_supports_image_attachments && self.agent_supports_images;
            if explicit_attach_prefix || images_ready {
                if explicit_attach_prefix {
                    self.clear_draft_state();
                }
                let paste_cursor = self.cursor.min(self.draft.len());
                if let Some(action) = self.begin_local_image_load(img_path) {
                    if !explicit_attach_prefix
                        && let TuiAction::LoadLocalImage { load_gen, .. } = &action
                    {
                        self.pending_paste_fallback =
                            Some((*load_gen, raw_str.to_owned(), paste_cursor));
                    } else {
                        self.pending_paste_fallback = None;
                    }
                    actions.push(action);
                }
                return;
            }
        }
        self.insert_plain_pasted_text(body);
    }

    fn insert_plain_pasted_text(&mut self, body: &[u8]) {
        let pos = self.cursor.min(self.draft.len());
        self.insert_plain_pasted_text_at(body, pos, true);
    }

    fn insert_plain_pasted_text_at(&mut self, body: &[u8], raw_pos: usize, move_cursor_to_end: bool) {
        let text = String::from_utf8_lossy(body);
        let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
        if normalized.is_empty() {
            return;
        }
        let remaining = MAX_INTERACTIVE_QUEUE_BYTES.saturating_sub(self.draft.len());
        let (to_insert, truncated) = if normalized.len() > remaining {
            (truncate_utf8_bytes(&normalized, remaining), true)
        } else {
            (normalized, false)
        };
        let mut insert_at = raw_pos.min(self.draft.len());
        while insert_at > 0 && !self.draft.is_char_boundary(insert_at) {
            insert_at -= 1;
        }
        if !to_insert.is_empty() {
            self.draft.insert_str(insert_at, &to_insert);
            if move_cursor_to_end {
                self.adjust_pending_paste_on_insert(insert_at, to_insert.len());
                self.cursor = insert_at + to_insert.len();
            } else if self.cursor >= insert_at {
                self.cursor = self.cursor.saturating_add(to_insert.len()).min(self.draft.len());
            }
            self.canonicalize_cursor_after_edit();
            self.preferred_cursor_col = None;
            self.composer_rev = self.composer_rev.wrapping_add(1);
            self.slash_popup_dismissed = false;
        }
        if truncated {
            self.local_warning =
                Some("paste truncated at 32 KiB interactive draft cap".to_owned());
        } else {
            self.local_warning = None;
        }
    }

    fn effective_queued_count(&self) -> usize {
        if self.queue_snapshot_version > 0 {
            self.queued_total
        } else {
            self.pending_count
        }
    }

    fn move_left(&mut self) {
        self.preferred_cursor_col = None;
        if self.cursor == 0 {
            return;
        }
        let bounds = draft_canonical_boundaries(&self.draft);
        self.cursor = bounds
            .iter()
            .copied()
            .rev()
            .find(|&b| b < self.cursor)
            .unwrap_or(0);
    }

    fn move_right(&mut self) {
        self.preferred_cursor_col = None;
        if self.cursor >= self.draft.len() {
            return;
        }
        let bounds = draft_canonical_boundaries(&self.draft);
        self.cursor = bounds
            .iter()
            .copied()
            .find(|&b| b > self.cursor)
            .unwrap_or(self.draft.len());
    }

    fn backspace(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let bounds = draft_canonical_boundaries(&self.draft);
        let end = bounds
            .iter()
            .copied()
            .find(|&b| b >= self.cursor)
            .unwrap_or(self.draft.len());
        let start = bounds
            .iter()
            .copied()
            .rev()
            .find(|&b| b < self.cursor)
            .unwrap_or(0);
        self.draft.drain(start..end);
        self.adjust_pending_paste_on_delete(start, end);
        self.cursor = start;
        self.canonicalize_cursor_after_edit();
        self.preferred_cursor_col = None;
        self.composer_rev = self.composer_rev.wrapping_add(1);
        self.local_warning = None;
        self.slash_popup_dismissed = false;
        self.slash_selected = 0;
    }

    fn delete_forward(&mut self) {
        if self.cursor >= self.draft.len() {
            return;
        }
        let bounds = draft_canonical_boundaries(&self.draft);
        let start = bounds
            .iter()
            .copied()
            .rev()
            .find(|&b| b <= self.cursor)
            .unwrap_or(0);
        let end = bounds
            .iter()
            .copied()
            .find(|&b| b > start)
            .unwrap_or(self.draft.len());
        self.draft.drain(start..end);
        self.adjust_pending_paste_on_delete(start, end);
        self.cursor = start;
        self.canonicalize_cursor_after_edit();
        self.preferred_cursor_col = None;
        self.composer_rev = self.composer_rev.wrapping_add(1);
        self.local_warning = None;
        self.slash_popup_dismissed = false;
    }

    fn delete_word_backward(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let bounds = draft_canonical_boundaries(&self.draft);
        let end = bounds
            .iter()
            .copied()
            .find(|&b| b >= self.cursor)
            .unwrap_or(self.draft.len());
        let mut idx = bounds.iter().position(|&b| b == end).unwrap_or(bounds.len().saturating_sub(1));
        while idx > 0 {
            let seg = &self.draft[bounds[idx - 1]..bounds[idx]];
            if seg.chars().all(char::is_whitespace) {
                idx -= 1;
            } else {
                break;
            }
        }
        while idx > 0 {
            let seg = &self.draft[bounds[idx - 1]..bounds[idx]];
            if !seg.chars().all(char::is_whitespace) {
                idx -= 1;
            } else {
                break;
            }
        }
        let pos = bounds[idx];
        self.draft.drain(pos..end);
        self.adjust_pending_paste_on_delete(pos, end);
        self.cursor = pos;
        self.canonicalize_cursor_after_edit();
        self.preferred_cursor_col = None;
        self.composer_rev = self.composer_rev.wrapping_add(1);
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
                name: "attach".to_owned(),
                description: "Attach a local PNG/JPEG/WebP/GIF image".to_owned(),
                input_hint: "<path>".to_owned(),
            },
            SlashCommand {
                name: "detach".to_owned(),
                description: "Remove staged image attachment(s)".to_owned(),
                input_hint: "[1..N|all]".to_owned(),
            },
            SlashCommand {
                name: "tasks".to_owned(),
                description: "Inspect or toggle active tasks tray".to_owned(),
                input_hint: "[toggle|show|hide]".to_owned(),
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
        self.composer_rev = self.composer_rev.wrapping_add(1);
        self.slash_selected = 0;
        true
    }

    fn handle_enter(&mut self) -> Option<TuiAction> {
        if let Some(mp) = self.model_popup.take() {
            let idx = mp.selected;
            if let Some(opt) = self.available_models.get(idx).cloned() {
                self.draft.clear();
                self.cursor = 0;
                self.composer_rev = self.composer_rev.wrapping_add(1);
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
                self.composer_rev = self.composer_rev.wrapping_add(1);
            }
        }

        let trimmed = self.draft.trim().to_owned();
        if let Some(local_res) = self.try_handle_local_command(&trimmed) {
            return local_res;
        }
        self.submit_draft()
    }

    fn try_handle_local_command(&mut self, trimmed: &str) -> Option<Option<TuiAction>> {
        if trimmed == "/attach" || trimmed.starts_with("/attach ") {
            let arg = trimmed.strip_prefix("/attach").unwrap_or("").trim();
            self.clear_draft_state();
            let parsed = parse_attach_path_arg(arg);
            if parsed.is_empty() {
                self.local_warning = Some("usage: /attach <path>".to_owned());
                return Some(None);
            }
            return Some(self.begin_local_image_load(parsed));
        }
        if trimmed == "/detach" || trimmed.starts_with("/detach ") {
            let arg = trimmed.strip_prefix("/detach").unwrap_or("").trim();
            self.clear_draft_state();
            if self.pending_upload.is_some() {
                self.local_warning =
                    Some("cannot modify attachments while upload is in progress (press Esc to cancel)".to_owned());
                return Some(None);
            }
            if arg.is_empty() || arg.eq_ignore_ascii_case("all") {
                if self.composer_attachments.is_empty() && self.image_load_expected_gen.is_none() {
                    self.local_warning = Some("no images attached".to_owned());
                } else {
                    self.composer_attachments.clear();
                    self.image_load_expected_gen = None;
                    self.pending_paste_fallback = None;
                    self.composer_rev = self.composer_rev.wrapping_add(1);
                    self.local_warning = None;
                    self.dock_anim_rev = self.dock_anim_rev.wrapping_add(1);
                }
                return Some(None);
            }
            if let Ok(one_based) = arg.parse::<usize>()
                && one_based >= 1
                && one_based <= self.composer_attachments.len()
            {
                self.composer_attachments.remove(one_based - 1);
                self.composer_rev = self.composer_rev.wrapping_add(1);
                self.local_warning = None;
                self.dock_anim_rev = self.dock_anim_rev.wrapping_add(1);
                return Some(None);
            }
            self.local_warning = Some(format!(
                "usage: /detach [1..={}|all]",
                self.composer_attachments.len().max(1)
            ));
            return Some(None);
        }
        if trimmed == "/usage" {
            self.draft.clear();
            self.cursor = 0;
            self.composer_rev = self.composer_rev.wrapping_add(1);
            self.local_warning = None;
            let base_text = self.format_local_usage_header();
            if self.usage_cleanup_poisoned {
                // Prior process-group cleanup remained unresolved; refuse to
                // spawn another subprocess while ownership is uncertain (`HS-ACP-012`).
                let text = format!(
                    "{base_text}\n  quota: unavailable (usage_cleanup_unresolved; session metering only)"
                );
                self.push_entry(TranscriptEntry::UsageReport {
                    req_id: 0,
                    base_text,
                    text,
                });
                return Some(None);
            }
            let ell = if self.glyph_ascii() { "..." } else { "…" };
            let pending_text = format!(
                "{base_text}\n  quota: fetching live provider quotas via curator-runtime{ell}"
            );
            let cur_gen = self.usage_view_gen;
            match self.usage_inflight {
                None => {
                    self.usage_req_seq = self.usage_req_seq.wrapping_add(1).max(1);
                    let req_id = self.usage_req_seq;
                    self.usage_inflight = Some((req_id, cur_gen));
                    self.upsert_pending_usage_placeholder(req_id, base_text, pending_text);
                    return Some(Some(TuiAction::FetchRuntimeUsage { req_id }));
                }
                Some((existing_id, g)) if g == cur_gen => {
                    // Coalesce duplicate `/usage` in the same view generation onto
                    // the active fetch AND its existing placeholder (never pushing
                    // duplicate pending entries that could spike memory on completion!).
                    self.upsert_pending_usage_placeholder(existing_id, base_text, pending_text);
                    return Some(None);
                }
                Some(_) => {
                    // An older view-generation fetch is still finishing (e.g.
                    // `/usage -> /clear -> /usage`); queue ONE fresh refresh for
                    // this view generation to fire immediately on stale completion!
                    let req_id = match self.usage_refresh_queued {
                        Some((queued_id, g)) if g == cur_gen => queued_id,
                        _ => {
                            self.usage_req_seq = self.usage_req_seq.wrapping_add(1).max(1);
                            let next_id = self.usage_req_seq;
                            self.usage_refresh_queued = Some((next_id, cur_gen));
                            next_id
                        }
                    };
                    self.upsert_pending_usage_placeholder(req_id, base_text, pending_text);
                    return Some(None);
                }
            }
        }
        if trimmed == "/clear" {
            self.draft.clear();
            self.cursor = 0;
            self.composer_rev = self.composer_rev.wrapping_add(1);
            self.local_warning = None;
            self.usage_view_gen = self.usage_view_gen.wrapping_add(1);
            self.usage_refresh_queued = None;
            self.entries.clear();
            self.display_bytes = 0;
            self.scroll_offset = 0;
            self.push_entry(TranscriptEntry::SystemNotice {
                level: "info".to_owned(),
                text: "cleared local view".to_owned(),
            });
            return Some(None);
        }
        if trimmed == "/tasks" || trimmed.starts_with("/tasks ") {
            let arg = trimmed.strip_prefix("/tasks").unwrap_or("").trim();
            self.clear_draft_state();
            match arg {
                "toggle" => {
                    self.tasks_tray_collapsed = !self.tasks_tray_collapsed;
                    let state_str = if self.tasks_tray_collapsed {
                        "hidden"
                    } else {
                        "visible"
                    };
                    self.push_entry(TranscriptEntry::SystemNotice {
                        level: "info".to_owned(),
                        text: format!(
                            "active tasks tray {state_str} ({} active)",
                            self.active_tasks.len()
                        ),
                    });
                }
                "hide" => {
                    self.tasks_tray_collapsed = true;
                    self.push_entry(TranscriptEntry::SystemNotice {
                        level: "info".to_owned(),
                        text: format!(
                            "active tasks tray hidden ({} active)",
                            self.active_tasks.len()
                        ),
                    });
                }
                "show" => {
                    self.tasks_tray_collapsed = false;
                    self.push_entry(TranscriptEntry::SystemNotice {
                        level: "info".to_owned(),
                        text: format!(
                            "active tasks tray visible ({} active)",
                            self.active_tasks.len()
                        ),
                    });
                }
                "" => {
                    if self.active_tasks.is_empty() {
                        self.push_entry(TranscriptEntry::SystemNotice {
                            level: "info".to_owned(),
                            text: "Active tasks: none".to_owned(),
                        });
                    } else {
                        let mut lines = vec![format!(
                            "Active tasks ({}, tray={}):",
                            self.active_tasks.len(),
                            if self.tasks_tray_collapsed {
                                "hidden"
                            } else {
                                "visible"
                            }
                        )];
                        for task in &self.active_tasks {
                            lines.push(format!("  [{}] {}", task.started_hms, task.summary));
                        }
                        self.push_entry(TranscriptEntry::SystemNotice {
                            level: "info".to_owned(),
                            text: lines.join("\n"),
                        });
                    }
                }
                _ => {
                    self.local_warning = Some("usage: /tasks [toggle|show|hide]".to_owned());
                }
            }
            return Some(None);
        }
        if trimmed == "/help" {
            self.clear_draft_state();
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
                "Commands: /usage · /model [id] · /attach <path> · /detach [1..N|all] · /tasks [toggle|show|hide] · /clear · /help{extra_cmds}\n  Keys: Enter send · Ctrl+J/Shift+Enter/Alt+Enter newline · Alt+M promote queued · Esc cancel/clear images · Ctrl+O expand/collapse · PgUp/PgDn scroll · Ctrl+C clear/cancel · {} detach",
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
            self.composer_rev = self.composer_rev.wrapping_add(1);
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
                self.composer_rev = self.composer_rev.wrapping_add(1);
                self.local_warning = Some(
                    "model switching requires an ACP v2 daemon (connected to legacy v1 daemon)"
                        .to_owned(),
                );
                return Some(None);
            }
            self.draft.clear();
            self.cursor = 0;
            self.composer_rev = self.composer_rev.wrapping_add(1);
            return Some(self.submit_set_model(&model_id));
        }
        None
    }

    fn format_local_usage_header(&self) -> String {
        let sep = if self.glyph_ascii() { "|" } else { "·" };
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
        let mut panel = format!(
            "Usage {sep} seat={} {sep} model={model_label}\n  turns: {} {sep} queued: {}\n  tokens: {tokens_str}",
            self.execution,
            self.session_usage.turns,
            self.effective_queued_count()
        );
        if let Some(pct) = self.session_usage.quota_remaining_pct {
            if !self.session_usage.quota_reset_at.is_empty() {
                panel.push_str(&format!(
                    "\n  session quota: {pct}% remaining (resets {})",
                    sanitize_terminal_text(&self.session_usage.quota_reset_at, true)
                ));
            } else {
                panel.push_str(&format!("\n  session quota: {pct}% remaining"));
            }
        }
        panel
    }

    /// Applies an asynchronous `curator-runtime usage --json` completion for
    /// `req_id` (`HS-ACP-012`), discarding stale view-generation results,
    /// scheduling ONE current-generation refresh if `/clear -> /usage` occurred
    /// while the prior fetch was in flight, and updating `display_bytes` +
    /// `transcript_rev` atomically.
    /// Upserts ONE pending `UsageReport` placeholder for `req_id` in place so
    /// repeated `/usage` invocations while a fetch is in flight cannot multiply
    /// placeholder entries or create a transient allocation spike on completion.
    fn upsert_pending_usage_placeholder(
        &mut self,
        req_id: u64,
        base_text: String,
        mut pending_text: String,
    ) {
        for entry in self.entries.iter_mut().rev() {
            if let TranscriptEntry::UsageReport {
                req_id: entry_id,
                base_text: existing_base,
                text: existing_text,
            } = entry
                && *entry_id == req_id
            {
                let before = existing_base.len() + existing_text.len();
                let cap = MAX_DISPLAY_BYTES.saturating_sub(base_text.len());
                trim_front_utf8(&mut pending_text, cap);
                *existing_base = base_text;
                *existing_text = pending_text;
                let after = existing_base.len() + existing_text.len();
                self.display_bytes = self
                    .display_bytes
                    .saturating_sub(before)
                    .saturating_add(after);
                self.enforce_display_budget();
                self.transcript_rev = self.transcript_rev.wrapping_add(1);
                return;
            }
        }
        self.push_entry(TranscriptEntry::UsageReport {
            req_id,
            base_text,
            text: pending_text,
        });
    }

    fn resolve_usage_placeholder_text(&mut self, target_req_id: u64, quota_block: &str) -> bool {
        let mut updated_any = false;
        for entry in self.entries.iter_mut().rev() {
            if let TranscriptEntry::UsageReport {
                req_id: entry_id,
                base_text,
                text,
            } = entry
                && *entry_id == target_req_id
            {
                let before = base_text.len() + text.len();
                let mut next = format!("{base_text}\n{quota_block}");
                let cap = MAX_DISPLAY_BYTES.saturating_sub(base_text.len());
                trim_front_utf8(&mut next, cap);
                *text = next;
                let after = base_text.len() + text.len();
                self.display_bytes = self
                    .display_bytes
                    .saturating_sub(before)
                    .saturating_add(after);
                updated_any = true;
            }
        }
        if updated_any {
            self.enforce_display_budget();
            self.transcript_rev = self.transcript_rev.wrapping_add(1);
        }
        updated_any
    }

    pub fn apply_runtime_usage_result(
        &mut self,
        req_id: u64,
        outcome: RuntimeUsageOutcome,
    ) -> Option<TuiAction> {
        let (active_id, fetch_gen) = self.usage_inflight?;
        if active_id != req_id {
            return None;
        }
        self.usage_inflight = None;

        // If process-group cleanup did not reach confirmed extinction, NEVER
        // release single-fetch ownership to a queued refresh or later `/usage`
        // (`HS-ACP-012`).
        let cleanup_resolved = outcome.cleanup_resolved();
        if !cleanup_resolved {
            self.usage_cleanup_poisoned = true;
        }

        if fetch_gen != self.usage_view_gen {
            if let Some((queued_req, queued_gen)) = self.usage_refresh_queued.take()
                && queued_gen == self.usage_view_gen
            {
                if !self.usage_cleanup_poisoned {
                    self.usage_inflight = Some((queued_req, queued_gen));
                    return Some(TuiAction::FetchRuntimeUsage { req_id: queued_req });
                }
                // Stale-generation cleanup failed: convert the visible queued
                // placeholder in place instead of leaving a permanent "fetching..."
                // entry (`HS-ACP-012` R3 P2-3).
                self.resolve_usage_placeholder_text(
                    queued_req,
                    "  quota: unavailable (usage_cleanup_unresolved; session metering only)",
                );
            }
            return None;
        }

        let quota_lines = match outcome {
            RuntimeUsageOutcome::Live(report) => {
                format_runtime_usage_lines(&report, self.glyph_ascii())
            }
            RuntimeUsageOutcome::Cancelled { .. } => {
                // Internal detach/exit cancellation is never rendered as a
                // user-visible failure code (`HS-ACP-012`).
                return None;
            }
            RuntimeUsageOutcome::Unavailable { code, .. } => {
                vec![format!("  quota: unavailable ({code}; session metering only)")]
            }
        };
        let quota_block = quota_lines.join("\n");

        if !self.resolve_usage_placeholder_text(req_id, &quota_block) {
            // Original placeholder was evicted from the ring; append fresh summary.
            let base_text = self.format_local_usage_header();
            let text = format!("{base_text}\n{quota_block}");
            self.push_entry(TranscriptEntry::UsageReport {
                req_id,
                base_text,
                text,
            });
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

    fn begin_local_image_load(&mut self, path: String) -> Option<TuiAction> {
        if !self.acp_v2
            || !self.daemon_supports_image_attachments
            || !self.agent_supports_images
        {
            self.local_warning = Some(
                "acp_image_unsupported: daemon or active agent does not advertise image attachment support"
                    .to_owned(),
            );
            return None;
        }
        if self.image_loader_poisoned {
            self.local_warning = Some(
                "local image loader unavailable after prior filesystem timeout; reattach to retry"
                    .to_owned(),
            );
            return None;
        }
        if self.image_loader_busy {
            self.local_warning = Some("waiting for previous local image load...".to_owned());
            return None;
        }
        if self.pending_upload.is_some() || self.pending_submit.is_some() {
            self.local_warning =
                Some("waiting for previous prompt/upload to complete...".to_owned());
            return None;
        }
        let max_count = self.effective_max_turn_images();
        if self.composer_attachments.len() >= max_count {
            self.local_warning = Some(format!(
                "attachment_too_large: at most {max_count} images per turn"
            ));
            return None;
        }
        let max_turn_bytes = self.effective_max_turn_image_bytes();
        let remaining = max_turn_bytes
            .saturating_sub(self.composer_attachments_bytes())
            .min(self.effective_max_image_bytes());
        if remaining == 0 {
            self.local_warning =
                Some("attachment_too_large: turn image byte budget is full".to_owned());
            return None;
        }
        self.image_load_seq = self.image_load_seq.wrapping_add(1).max(1);
        let load_gen = self.image_load_seq;
        self.image_loader_busy = true;
        self.image_load_expected_gen = Some(load_gen);
        self.local_warning = None;
        self.dock_anim_rev = self.dock_anim_rev.wrapping_add(1);
        Some(TuiAction::LoadLocalImage {
            load_gen,
            path,
            max_remaining_bytes: remaining,
        })
    }

    pub fn apply_local_image_loaded(
        &mut self,
        load_gen: u64,
        result: std::result::Result<StagedLocalImage, LocalImageError>,
    ) {
        self.image_loader_busy = false;
        if self.image_load_expected_gen != Some(load_gen) {
            return;
        }
        self.image_load_expected_gen = None;
        let paste_fallback = self.pending_paste_fallback.take();
        match result {
            Ok(img) => {
                if !self.acp_v2
                    || !self.daemon_supports_image_attachments
                    || !self.agent_supports_images
                {
                    self.local_warning = Some(
                        "acp_image_unsupported: active agent does not support images".to_owned(),
                    );
                } else if self.composer_attachments.len() >= self.effective_max_turn_images() {
                    self.local_warning = Some(format!(
                        "attachment_too_large: at most {} images per turn",
                        self.effective_max_turn_images()
                    ));
                } else if (img.byte_len as usize) > self.effective_max_image_bytes()
                    || self
                        .composer_attachments_bytes()
                        .saturating_add(img.byte_len as usize)
                        > self.effective_max_turn_image_bytes()
                {
                    self.local_warning =
                        Some("attachment_too_large: exceeds image size budget".to_owned());
                } else {
                    self.composer_attachments.push(img);
                    self.composer_rev = self.composer_rev.wrapping_add(1);
                    self.local_warning = None;
                }
            }
            Err(err) => {
                if err.code == "attachment_not_found"
                    && let Some((fb_gen, raw_text, paste_cursor)) = paste_fallback
                    && fb_gen == load_gen
                {
                    // Preserve original paste position across intervening typing OR
                    // cursor movement (`Gate-2 R2 P2-5`); explicit Esc/Ctrl-C cancels
                    // `image_load_expected_gen` & `pending_paste_fallback` beforehand.
                    self.insert_plain_pasted_text_at(raw_text.as_bytes(), paste_cursor, false);
                } else {
                    let detail = sanitize_terminal_text(&err.detail, true);
                    self.local_warning = Some(format!("attach failed ({}): {detail}", err.code));
                }
            }
        }
        self.dock_anim_rev = self.dock_anim_rev.wrapping_add(1);
    }

    pub fn apply_local_image_timeout(&mut self, load_gen: u64) {
        self.image_loader_busy = false;
        self.image_loader_poisoned = true;
        if self.image_load_expected_gen == Some(load_gen) {
            self.image_load_expected_gen = None;
            self.pending_paste_fallback = None;
            self.local_warning = Some(
                "attach timed out after 5s (filesystem stalled); loader disabled until reattach"
                    .to_owned(),
            );
        }
        self.dock_anim_rev = self.dock_anim_rev.wrapping_add(1);
    }

    /// Handles client writer queue saturation (`Gate-2 P2-4`).
    /// Returns `true` when the saturated frame belongs to an active or staged
    /// media upload correlation (so caller MUST terminate the connection to let
    /// daemon disconnect cleanup reclaim server reservations, rather than
    /// clearing upload IDs and leaking quota on retry).
    pub fn on_send_saturated(&mut self, frame_kind: &str) -> bool {
        let must_disconnect = match frame_kind {
            "prompt" if !self.pending_submit_upload_ids.is_empty() => {
                self.local_warning = Some(
                    "daemon write queue saturated during media submit; disconnecting to clean staged uploads"
                        .to_owned(),
                );
                true
            }
            "prompt" => {
                self.pending_submit = None;
                self.local_warning = Some(
                    "daemon write queue saturated; prompt not sent (draft preserved)".to_owned(),
                );
                false
            }
            "media_begin" | "media_chunk" | "media_end" | "media_abort" => {
                self.local_warning = Some(
                    "daemon write queue saturated during media upload; disconnecting to clean staged uploads"
                        .to_owned(),
                );
                true
            }
            "set_model" => {
                self.pending_model_req = None;
                self.local_warning =
                    Some("daemon write queue saturated; model switch not sent".to_owned());
                false
            }
            "promote_queued" => {
                self.pending_promote_req = None;
                self.local_warning =
                    Some("daemon write queue saturated; promote not sent".to_owned());
                false
            }
            _ => false,
        };
        self.dock_anim_rev = self.dock_anim_rev.wrapping_add(1);
        must_disconnect
    }

    /// Collects best-effort `media_abort` frames for any active/staged uploads when
    /// initiating local detach (`HS-ACP-013`).
    pub fn take_abort_frames_for_detach(&mut self) -> Vec<AttachFrame> {
        let mut ids = Vec::new();
        if let Some(upload) = self.pending_upload.take() {
            match &upload.phase {
                UploadPhase::WaitingBegin { upload_id, .. }
                | UploadPhase::WaitingChunk { upload_id, .. }
                | UploadPhase::WaitingEnd { upload_id, .. } => {
                    ids.push(upload_id.clone());
                }
                UploadPhase::Aborting {
                    upload_id,
                    remaining_abort_upload_ids,
                    ..
                } => {
                    if !upload_id.is_empty() {
                        ids.push(upload_id.clone());
                    }
                    ids.extend(remaining_abort_upload_ids.iter().cloned());
                }
            }
            for id in upload.staged_upload_ids {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
        }
        for id in self.pending_submit_upload_ids.drain(..) {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        if ids.is_empty() {
            return Vec::new();
        }
        let mut frames = Vec::with_capacity(ids.len());
        for upload_id in ids {
            let next_seq = self.req_seq.wrapping_add(1);
            self.req_seq = next_seq;
            let abort = AcpMediaAbort {
                req_id: format!("ma-{next_seq}"),
                upload_id,
            };
            if let Ok(frame) = encode_acp_media_abort_frame(&abort) {
                frames.push(frame);
            }
        }
        frames
    }

    fn abort_active_upload(&mut self, reason: &str, actions: &mut Vec<TuiAction>) {
        let Some(upload) = self.pending_upload.as_mut() else {
            return;
        };
        if matches!(upload.phase, UploadPhase::Aborting { .. }) {
            return;
        }
        let mut ids = Vec::new();
        match &upload.phase {
            UploadPhase::WaitingBegin { upload_id, .. }
            | UploadPhase::WaitingChunk { upload_id, .. }
            | UploadPhase::WaitingEnd { upload_id, .. } => {
                ids.push(upload_id.clone());
            }
            UploadPhase::Aborting { .. } => return,
        }
        for id in &upload.staged_upload_ids {
            if !ids.contains(id) {
                ids.push(id.clone());
            }
        }
        self.begin_abort_remaining(ids, reason.to_owned(), actions);
    }

    fn begin_abort_remaining(
        &mut self,
        mut ids: Vec<String>,
        reason: String,
        actions: &mut Vec<TuiAction>,
    ) {
        if ids.is_empty() {
            self.pending_upload = None;
            self.local_warning = Some(reason);
            self.dock_anim_rev = self.dock_anim_rev.wrapping_add(1);
            return;
        }
        let first = ids.remove(0);
        let next_seq = self.req_seq.wrapping_add(1);
        let req_id = format!("ma-{next_seq}");
        let abort = AcpMediaAbort {
            req_id: req_id.clone(),
            upload_id: first.clone(),
        };
        match encode_acp_media_abort_frame(&abort) {
            Ok(frame) => {
                self.req_seq = next_seq;
                if let Some(upload) = self.pending_upload.as_mut() {
                    upload.phase = UploadPhase::Aborting {
                        req_id,
                        upload_id: first,
                        remaining_abort_upload_ids: ids,
                        reason,
                    };
                }
                self.dock_anim_rev = self.dock_anim_rev.wrapping_add(1);
                actions.push(TuiAction::SendFrame(frame));
            }
            Err(_) => {
                self.pending_upload = None;
                self.local_warning = Some(reason);
                self.dock_anim_rev = self.dock_anim_rev.wrapping_add(1);
            }
        }
    }

    fn build_media_begin_frame(
        req_seq: &mut u64,
        img: &StagedLocalImage,
        idx: usize,
    ) -> std::result::Result<(String, String, AttachFrame), &'static str> {
        let next_seq = req_seq.wrapping_add(1);
        let req_id = format!("mb-{next_seq}");
        let upload_id = format!("up-{next_seq}-{idx}");
        let begin = AcpMediaBegin {
            req_id: req_id.clone(),
            upload_id: upload_id.clone(),
            mime_type: img.mime_type.clone(),
            byte_len: img.byte_len,
            sha256: img.sha256.clone(),
            name: img.name.clone(),
        };
        let frame = encode_acp_media_begin_frame(&begin)?;
        *req_seq = next_seq;
        Ok((req_id, upload_id, frame))
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_media_ack(
        &mut self,
        req_id: &str,
        upload_id: &str,
        phase: &str,
        accepted: bool,
        media_id: &str,
        code: &str,
        detail: &str,
        actions: &mut Vec<TuiAction>,
    ) {
        let Some(upload) = self.pending_upload.as_mut() else {
            return;
        };
        let clean_code = sanitize_terminal_text(code, true);
        let clean_detail = sanitize_terminal_text(detail, true);
        let fail_msg = if clean_detail.is_empty() {
            format!("image upload refused ({clean_code})")
        } else {
            format!("image upload refused ({clean_code}): {clean_detail}")
        };

        enum NextStep {
            Ignore,
            AbortPrior(String),
            SendChunk {
                upload_id: String,
                media_id: String,
                seq: u32,
                total_chunks: u32,
            },
            SendEnd {
                upload_id: String,
                media_id: String,
                expected_chunks: u32,
            },
            FinishImage {
                upload_id: String,
                media_id: String,
            },
            ContinueAbort {
                remaining: Vec<String>,
                reason: String,
            },
        }

        let step = match &upload.phase {
            UploadPhase::WaitingBegin {
                req_id: exp_req,
                upload_id: exp_up,
            } => {
                if req_id != exp_req || upload_id != exp_up || phase != "begin" {
                    NextStep::Ignore
                } else if !accepted {
                    NextStep::AbortPrior(fail_msg)
                } else if validate_acp_media_id(media_id).is_err() {
                    NextStep::AbortPrior("image upload protocol error (invalid media_id)".to_owned())
                } else if let Some(img) = upload.attachments.get(upload.current_idx) {
                    let total_chunks = img.bytes.len().div_ceil(MAX_ACP_MEDIA_CHUNK_BYTES) as u32;
                    if total_chunks == 0 {
                        NextStep::AbortPrior("empty image attachment".to_owned())
                    } else {
                        NextStep::SendChunk {
                            upload_id: exp_up.clone(),
                            media_id: media_id.to_owned(),
                            seq: 0,
                            total_chunks,
                        }
                    }
                } else {
                    NextStep::AbortPrior("missing staged image during upload".to_owned())
                }
            }
            UploadPhase::WaitingChunk {
                req_id: exp_req,
                upload_id: exp_up,
                media_id: exp_mid,
                next_seq,
                total_chunks,
            } => {
                if req_id != exp_req || upload_id != exp_up || phase != "chunk" {
                    NextStep::Ignore
                } else if !accepted {
                    // Daemon already aborted & unlinked active `upload_id`; abort only prior staged IDs.
                    NextStep::AbortPrior(fail_msg)
                } else if *next_seq < *total_chunks {
                    NextStep::SendChunk {
                        upload_id: exp_up.clone(),
                        media_id: exp_mid.clone(),
                        seq: *next_seq,
                        total_chunks: *total_chunks,
                    }
                } else {
                    NextStep::SendEnd {
                        upload_id: exp_up.clone(),
                        media_id: exp_mid.clone(),
                        expected_chunks: *total_chunks,
                    }
                }
            }
            UploadPhase::WaitingEnd {
                req_id: exp_req,
                upload_id: exp_up,
                media_id: exp_mid,
            } => {
                if req_id != exp_req || upload_id != exp_up || phase != "end" {
                    NextStep::Ignore
                } else if !accepted {
                    NextStep::AbortPrior(fail_msg)
                } else {
                    NextStep::FinishImage {
                        upload_id: exp_up.clone(),
                        media_id: exp_mid.clone(),
                    }
                }
            }
            UploadPhase::Aborting {
                req_id: exp_req,
                upload_id: exp_up,
                remaining_abort_upload_ids,
                reason,
            } => {
                if req_id != exp_req || upload_id != exp_up || phase != "abort" {
                    NextStep::Ignore
                } else {
                    NextStep::ContinueAbort {
                        remaining: remaining_abort_upload_ids.clone(),
                        reason: reason.clone(),
                    }
                }
            }
        };

        match step {
            NextStep::Ignore => {}
            NextStep::AbortPrior(reason) => {
                let staged = self
                    .pending_upload
                    .as_ref()
                    .map(|u| u.staged_upload_ids.clone())
                    .unwrap_or_default();
                self.begin_abort_remaining(staged, reason, actions);
            }
            NextStep::ContinueAbort { remaining, reason } => {
                self.begin_abort_remaining(remaining, reason, actions);
            }
            NextStep::SendChunk {
                upload_id,
                media_id,
                seq,
                total_chunks,
            } => {
                let Some(upload) = self.pending_upload.as_mut() else {
                    return;
                };
                let Some(img) = upload.attachments.get(upload.current_idx) else {
                    let staged = upload.staged_upload_ids.clone();
                    self.begin_abort_remaining(staged, "missing staged image".to_owned(), actions);
                    return;
                };
                let offset = (seq as usize).saturating_mul(MAX_ACP_MEDIA_CHUNK_BYTES);
                let data_b64 = img.chunk_base64(offset, MAX_ACP_MEDIA_CHUNK_BYTES);
                let next_req_seq = self.req_seq.wrapping_add(1);
                let next_req_id = format!("mc-{next_req_seq}");
                let chunk = AcpMediaChunk {
                    req_id: next_req_id.clone(),
                    upload_id: upload_id.clone(),
                    seq,
                    data_b64,
                };
                match encode_acp_media_chunk_frame(&chunk) {
                    Ok(frame) => {
                        self.req_seq = next_req_seq;
                        upload.phase = UploadPhase::WaitingChunk {
                            req_id: next_req_id,
                            upload_id,
                            media_id,
                            next_seq: seq + 1,
                            total_chunks,
                        };
                        self.dock_anim_rev = self.dock_anim_rev.wrapping_add(1);
                        actions.push(TuiAction::SendFrame(frame));
                    }
                    Err(err_code) => {
                        let mut to_abort = vec![upload_id];
                        to_abort.extend(upload.staged_upload_ids.iter().cloned());
                        self.begin_abort_remaining(
                            to_abort,
                            format!("failed encoding media chunk ({err_code})"),
                            actions,
                        );
                    }
                }
            }
            NextStep::SendEnd {
                upload_id,
                media_id,
                expected_chunks,
            } => {
                let Some(upload) = self.pending_upload.as_mut() else {
                    return;
                };
                let next_req_seq = self.req_seq.wrapping_add(1);
                let next_req_id = format!("me-{next_req_seq}");
                let end = AcpMediaEnd {
                    req_id: next_req_id.clone(),
                    upload_id: upload_id.clone(),
                    media_id: media_id.clone(),
                    expected_chunks,
                };
                match encode_acp_media_end_frame(&end) {
                    Ok(frame) => {
                        self.req_seq = next_req_seq;
                        upload.phase = UploadPhase::WaitingEnd {
                            req_id: next_req_id,
                            upload_id,
                            media_id,
                        };
                        self.dock_anim_rev = self.dock_anim_rev.wrapping_add(1);
                        actions.push(TuiAction::SendFrame(frame));
                    }
                    Err(err_code) => {
                        let mut to_abort = vec![upload_id];
                        to_abort.extend(upload.staged_upload_ids.iter().cloned());
                        self.begin_abort_remaining(
                            to_abort,
                            format!("failed encoding media_end ({err_code})"),
                            actions,
                        );
                    }
                }
            }
            NextStep::FinishImage {
                upload_id,
                media_id,
            } => {
                let Some(upload) = self.pending_upload.as_mut() else {
                    return;
                };
                upload.staged_media_ids.push(media_id);
                upload.staged_upload_ids.push(upload_id);
                upload.current_idx += 1;
                if upload.current_idx < upload.attachments.len() {
                    let next_idx = upload.current_idx;
                    let next_img = upload.attachments[next_idx].clone();
                    match Self::build_media_begin_frame(&mut self.req_seq, &next_img, next_idx) {
                        Ok((next_req_id, next_upload_id, frame)) => {
                            upload.phase = UploadPhase::WaitingBegin {
                                req_id: next_req_id,
                                upload_id: next_upload_id,
                            };
                            self.dock_anim_rev = self.dock_anim_rev.wrapping_add(1);
                            actions.push(TuiAction::SendFrame(frame));
                        }
                        Err(err_code) => {
                            let staged = upload.staged_upload_ids.clone();
                            self.begin_abort_remaining(
                                staged,
                                format!("failed encoding media_begin ({err_code})"),
                                actions,
                            );
                        }
                    }
                } else {
                    // All attachments finalized — emit final `AcpPromptSubmit`!
                    let Some(done) = self.pending_upload.take() else {
                        return;
                    };
                    let next_seq = self.req_seq.wrapping_add(1);
                    let prompt_req_id = format!("tui-{next_seq}");
                    let submit = AcpPromptSubmit {
                        req_id: prompt_req_id.clone(),
                        text: done.text,
                        media_ids: done.staged_media_ids,
                    };
                    match encode_acp_prompt_frame(&submit) {
                        Ok(frame) => {
                            self.req_seq = next_seq;
                            self.pending_submit = Some((prompt_req_id, done.composer_rev));
                            self.pending_submit_upload_ids = done.staged_upload_ids;
                            self.local_warning = None;
                            self.scroll_offset = 0;
                            self.transcript_rev = self.transcript_rev.wrapping_add(1);
                            self.dock_anim_rev = self.dock_anim_rev.wrapping_add(1);
                            actions.push(TuiAction::SendFrame(frame));
                        }
                        Err(err_code) => {
                            self.pending_upload = Some(PendingMediaUpload {
                                composer_rev: done.composer_rev,
                                text: String::new(),
                                attachments: Vec::new(),
                                current_idx: 0,
                                staged_media_ids: Vec::new(),
                                staged_upload_ids: done.staged_upload_ids.clone(),
                                phase: UploadPhase::Aborting {
                                    req_id: String::new(),
                                    upload_id: String::new(),
                                    remaining_abort_upload_ids: Vec::new(),
                                    reason: String::new(),
                                },
                            });
                            self.begin_abort_remaining(
                                done.staged_upload_ids,
                                format!("prompt exceeds 64 KiB wire ceiling ({err_code})"),
                                actions,
                            );
                        }
                    }
                }
            }
        }
    }

    fn submit_draft(&mut self) -> Option<TuiAction> {
        if self.pending_submit.is_some() || self.pending_upload.is_some() {
            self.local_warning = Some("waiting for previous prompt ack...".to_owned());
            return None;
        }
        if self.image_load_expected_gen.is_some() {
            self.local_warning = Some("waiting for image load to finish...".to_owned());
            return None;
        }
        if self.draft.trim().is_empty() && self.composer_attachments.is_empty() {
            self.local_warning = Some("empty prompt".to_owned());
            return None;
        }
        if self.composer_attachments.is_empty() {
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
                media_ids: Vec::new(),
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
            self.pending_submit = Some((req_id, self.composer_rev));
            self.local_warning = None;
            self.scroll_offset = 0;
            self.transcript_rev = self.transcript_rev.wrapping_add(1);
            return Some(TuiAction::SendFrame(frame));
        }

        // Image-bearing submission: validate capability, queue accounting, and
        // prompt frame size BEFORE uploading any bytes!
        if !self.acp_v2
            || !self.daemon_supports_image_attachments
            || !self.agent_supports_images
        {
            self.local_warning = Some(
                "acp_image_unsupported: active agent does not support image attachments (draft & images preserved)"
                    .to_owned(),
            );
            return None;
        }
        if self.composer_attachments.len() > self.effective_max_turn_images()
            || self.composer_attachments_bytes() > self.effective_max_turn_image_bytes()
        {
            self.local_warning =
                Some("attachment_too_large: staged images exceed turn attachment limits".to_owned());
            return None;
        }
        let dummy_media_id = "0".repeat(32);
        let preview_atts: Vec<AcpImageAttachment> = self
            .composer_attachments
            .iter()
            .map(|img| AcpImageAttachment {
                media_id: dummy_media_id.clone(),
                mime_type: img.mime_type.clone(),
                byte_len: img.byte_len,
                sha256: img.sha256.clone(),
                name: img.name.clone(),
            })
            .collect();
        let queue_bytes = HUMAN_SOURCE_LEN
            .saturating_add(self.draft.len())
            .saturating_add(interactive_attachment_accounting_bytes(&preview_atts));
        if queue_bytes > MAX_INTERACTIVE_QUEUE_BYTES {
            self.local_warning = Some(
                "prompt + image metadata exceeds 32 KiB interactive queue cap (draft preserved)"
                    .to_owned(),
            );
            return None;
        }
        let preview_submit = AcpPromptSubmit {
            req_id: format!("tui-{}", self.req_seq.wrapping_add(100)),
            text: self.draft.clone(),
            media_ids: vec![dummy_media_id; self.composer_attachments.len()],
        };
        if encode_acp_prompt_frame(&preview_submit).is_err() {
            self.local_warning = Some(
                "prompt exceeds 64 KiB wire frame ceiling after escaping (draft preserved)"
                    .to_owned(),
            );
            return None;
        }

        let snapshot_atts = self.composer_attachments.clone();
        let first_img = &snapshot_atts[0];
        let (req_id, upload_id, frame) =
            match Self::build_media_begin_frame(&mut self.req_seq, first_img, 0) {
                Ok(v) => v,
                Err(code) => {
                    self.local_warning = Some(format!("cannot start image upload ({code})"));
                    return None;
                }
            };
        self.pending_upload = Some(PendingMediaUpload {
            composer_rev: self.composer_rev,
            text: self.draft.clone(),
            attachments: snapshot_atts,
            current_idx: 0,
            staged_media_ids: Vec::new(),
            staged_upload_ids: Vec::new(),
            phase: UploadPhase::WaitingBegin { req_id, upload_id },
        });
        self.local_warning = None;
        self.scroll_offset = 0;
        self.transcript_rev = self.transcript_rev.wrapping_add(1);
        self.dock_anim_rev = self.dock_anim_rev.wrapping_add(1);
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
                has_spinner_row: false,
                has_warning_row: false,
                queued_rows: 0,
                has_attachment_row: false,
                has_rules: false,
                input_rows: 0,
                has_middle_rule: false,
                tasks_shown: 0,
                has_tasks_overflow: false,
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
                has_spinner_row: false,
                has_warning_row: false,
                queued_rows: 0,
                has_attachment_row: false,
                has_rules: false,
                input_rows: 1,
                has_middle_rule: false,
                tasks_shown: 0,
                has_tasks_overflow: false,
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
                has_spinner_row: false,
                has_warning_row: false,
                queued_rows: 0,
                has_attachment_row: false,
                has_rules: false,
                input_rows: 1,
                has_middle_rule: false,
                tasks_shown: 0,
                has_tasks_overflow: false,
                has_status_row: true,
                dock_rows: 2,
            };
        }

        // Single-pass unified dock geometry with explicit collapse priority (`DIR-264`):
        // 1. Mandatory input(1) + status(1)
        let mut transcript_rows = rows - 2;
        // 2. Top + bottom hairlines (2)
        let has_rules = transcript_rows >= 4;
        if has_rules {
            transcript_rows -= 2;
        }
        // 3. Auto-growing soft-wrap multi-line composer (`1 ..= min(ui.max_input_rows, (rows/3).max(1))`)
        let avail_input = input_avail_cols(cols);
        let dlayout = build_draft_visual_layout(&self.draft, self.cursor, avail_input);
        let max_input = self
            .ui_theme
            .max_input_rows
            .min((rows / 3).max(1))
            .max(1);
        let extra_input = dlayout
            .rows
            .len()
            .max(1)
            .min(max_input)
            .saturating_sub(1)
            .min(transcript_rows.saturating_sub(2));
        let input_rows = 1 + extra_input;
        transcript_rows -= extra_input;
        // 4. Live turn spinner row (1)
        let has_spinner_row = self.has_active_turn() && transcript_rows >= 3;
        if has_spinner_row {
            transcript_rows -= 1;
        }
        // 5. Dedicated local warning row (1)
        let has_warning_row = self.local_warning.is_some() && transcript_rows >= 3;
        if has_warning_row {
            transcript_rows -= 1;
        }
        // 5b. Staged image attachment pill row (`HS-ACP-013`)
        let wants_attachment_row = !self.composer_attachments.is_empty()
            || self.image_load_expected_gen.is_some()
            || self.pending_upload.is_some();
        let has_attachment_row = wants_attachment_row && transcript_rows >= 3;
        if has_attachment_row {
            transcript_rows -= 1;
        }
        // 6. Live queued-messages strip (`1..=4`, 3 previews + optional `+K more`)
        let want_queued = if self.queued_total == 0 {
            0
        } else {
            let shown = self.queued_previews.len().min(3);
            let overflow = usize::from(self.queued_total > shown || shown == 0);
            (shown + overflow).min(4)
        };
        let queued_rows = want_queued.min(transcript_rows.saturating_sub(2));
        transcript_rows -= queued_rows;
        // 7. Collapsible active-tasks tray (middle hairline + `1..=min(N, max_task_rows)` + optional `+K more`)
        let mut has_middle_rule = false;
        let mut tasks_shown = 0usize;
        let mut has_tasks_overflow = false;
        if !self.active_tasks.is_empty()
            && !self.tasks_tray_collapsed
            && self.ui_theme.max_task_rows > 0
        {
            let middle_cost = usize::from(has_rules);
            if transcript_rows.saturating_sub(2) > middle_cost {
                has_middle_rule = has_rules;
                let avail_task_rows = transcript_rows.saturating_sub(2 + middle_cost);
                let cap = self.ui_theme.max_task_rows.min(avail_task_rows);
                if self.active_tasks.len() <= cap {
                    tasks_shown = self.active_tasks.len();
                    has_tasks_overflow = false;
                } else if cap < avail_task_rows {
                    tasks_shown = cap;
                    has_tasks_overflow = true;
                } else {
                    tasks_shown = avail_task_rows.saturating_sub(1);
                    has_tasks_overflow = true;
                }
                transcript_rows -= middle_cost + tasks_shown + usize::from(has_tasks_overflow);
            }
        }
        // 8. Slash-command / model-selector popup (`1..=6`)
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
            has_spinner_row,
            has_warning_row,
            queued_rows,
            has_attachment_row,
            has_rules,
            input_rows,
            has_middle_rule,
            tasks_shown,
            has_tasks_overflow,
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
    ) -> Vec<FormattedLine> {
        let p = self.color_profile;
        let t = &self.ui_theme.tokens;
        let rst = self.reset();
        let ascii = self.glyph_ascii();
        let is_ag_dark = self.ui_theme.preset == UiPreset::AntigravityDark;
        let mut lines = Vec::new();
        let push_plain = |lines: &mut Vec<FormattedLine>, styled: String| {
            lines.push(FormattedLine {
                styled,
                fill_bg_sgr: None,
            });
        };
        match entry {
            TranscriptEntry::TurnStart {
                is_human,
                badge,
                text,
                attachments,
                ..
            } => {
                let user_fill_bg = if *is_human && is_ag_dark {
                    bg_only_sgr(t.user_prompt, p)
                } else {
                    None
                };
                let att_summary = if attachments.is_empty() {
                    None
                } else {
                    Some(format_transcript_attachments_summary(attachments, ascii))
                };
                if text.is_empty()
                    && let Some(ref summary) = att_summary
                {
                    if *is_human {
                        let styled = format!(
                            "{}> {rst}{}{summary}{rst}",
                            self.style(t.user_bar),
                            self.style(t.user_prompt),
                        );
                        lines.push(FormattedLine {
                            styled,
                            fill_bg_sgr: user_fill_bg,
                        });
                    } else {
                        push_plain(
                            &mut lines,
                            format!(
                                "{}{badge}{rst} {}> {rst}{}{summary}{rst}",
                                self.style(t.external_badge),
                                self.style(t.thought),
                                self.style(t.user_prompt),
                            ),
                        );
                    }
                } else {
                    let mut first = true;
                    for raw_line in text.split('\n') {
                        if first {
                            first = false;
                            if *is_human {
                                let styled = format!(
                                    "{}> {rst}{}{raw_line}{rst}",
                                    self.style(t.user_bar),
                                    self.style(t.user_prompt),
                                );
                                lines.push(FormattedLine {
                                    styled,
                                    fill_bg_sgr: user_fill_bg.clone(),
                                });
                            } else {
                                push_plain(
                                    &mut lines,
                                    format!(
                                        "{}{badge}{rst} {}> {rst}{}{raw_line}{rst}",
                                        self.style(t.external_badge),
                                        self.style(t.thought),
                                        self.style(t.user_prompt),
                                    ),
                                );
                            }
                        } else if *is_human && is_ag_dark {
                            let styled = format!(
                                "{}  {rst}{}{raw_line}{rst}",
                                self.style(t.user_bar),
                                self.style(t.user_prompt),
                            );
                            lines.push(FormattedLine {
                                styled,
                                fill_bg_sgr: user_fill_bg.clone(),
                            });
                        } else {
                            push_plain(
                                &mut lines,
                                format!("{}  {raw_line}{rst}", self.style(t.user_prompt)),
                            );
                        }
                    }
                    if let Some(summary) = att_summary {
                        push_plain(
                            &mut lines,
                            format!("{}  {summary}{rst}", self.style(t.thought)),
                        );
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
                if !self.thoughts_expanded
                    && matches!(self.ui_theme.show_thoughts, ShowThoughts::Hidden)
                {
                    return lines;
                }
                let open_dot = if ascii { "o" } else { "○" };
                let ell = if ascii { "..." } else { "…" };
                let header = match finished_at {
                    None => {
                        let secs = now.saturating_duration_since(*started_at).as_secs_f64();
                        if *replayed_no_timer {
                            format!("{open_dot} Thinking{ell}")
                        } else {
                            format!("{open_dot} Thought for {secs:.1}s ({ell})")
                        }
                    }
                    Some(end) => {
                        let glyph = if self.thoughts_expanded {
                            if ascii { "v" } else { "▾" }
                        } else if ascii {
                            ">"
                        } else {
                            "▸"
                        };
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
                let th_sgr = self.style(t.thought);
                push_plain(&mut lines, format!("{th_sgr}{header}{rst}"));
                if self.thoughts_expanded {
                    for raw_line in text.split('\n') {
                        push_plain(&mut lines, format!("{th_sgr}  {raw_line}{rst}"));
                    }
                }
            }
            TranscriptEntry::Assistant {
                lines: src_lines, ..
            } => {
                for al in src_lines {
                    push_plain(
                        &mut lines,
                        render_markdown_logical_line(al, &self.ui_theme, p),
                    );
                }
            }
            TranscriptEntry::ToolCall {
                kind,
                title,
                status,
                detail,
                ..
            } => {
                let (dot_spec, verb) = classify_tool_presentation(kind, status, t);
                let dot = if ascii { "*" } else { "●" };
                let raw_summary = if title.is_empty() || title.eq_ignore_ascii_case("tool") {
                    if detail.is_empty() {
                        "tool"
                    } else {
                        detail.as_str()
                    }
                } else {
                    title.as_str()
                };
                let summary_text = compact_tool_summary(raw_summary);
                let display_summary = if self.tool_details_expanded {
                    summary_text
                } else {
                    let cap = cols.saturating_sub(14).clamp(12, 100);
                    truncate_display_width(&summary_text, cap, ascii)
                };
                if is_ag_dark {
                    push_plain(
                        &mut lines,
                        format!(
                            "{}{dot} {verb}{rst} {}{display_summary}{rst}",
                            self.style(dot_spec),
                            self.style(t.thought),
                        ),
                    );
                } else {
                    push_plain(
                        &mut lines,
                        format!(
                            "{}{dot}{rst} {}{verb} {}{display_summary}{rst}",
                            self.style(dot_spec),
                            self.style(t.assistant_text),
                            self.style(t.thought),
                        ),
                    );
                }
                if self.tool_details_expanded && !detail.is_empty() && detail != title {
                    push_plain(&mut lines, format!("{}  {detail}{rst}", self.style(t.thought)));
                }
            }
            TranscriptEntry::TurnEnd {
                stop_reason, error, ..
            } => {
                let sep = if ascii { "-" } else { "·" };
                let msg = if error.is_empty() {
                    format!("{sep} turn {stop_reason}")
                } else {
                    format!("{sep} turn {stop_reason}: {error}")
                };
                let spec = if error.is_empty() {
                    t.thought
                } else {
                    t.tool_err
                };
                push_plain(&mut lines, format!("{}{msg}{rst}", self.style(spec)));
            }
            TranscriptEntry::SystemNotice { level, text } => {
                let spec = match level.as_str() {
                    "error" => t.tool_err,
                    "warn" => t.tool_running,
                    _ => t.thought,
                };
                let prefix = match level.as_str() {
                    "error" => {
                        if ascii { "x " } else { "✗ " }
                    }
                    "warn" => {
                        if ascii { "! " } else { "⚠ " }
                    }
                    _ => {
                        if ascii { "- " } else { "· " }
                    }
                };
                let col_sgr = self.style(spec);
                let mut first = true;
                for raw_line in text.split('\n') {
                    let lead = if first {
                        first = false;
                        prefix
                    } else {
                        "  "
                    };
                    push_plain(&mut lines, format!("{col_sgr}{lead}{raw_line}{rst}"));
                }
            }
            TranscriptEntry::UsageReport { text, .. } => {
                let prefix = if ascii { "- " } else { "· " };
                let col_sgr = self.style(t.thought);
                let mut first = true;
                for raw_line in text.split('\n') {
                    let lead = if first {
                        first = false;
                        prefix
                    } else {
                        "  "
                    };
                    push_plain(&mut lines, format!("{col_sgr}{lead}{raw_line}{rst}"));
                }
            }
        }
        lines
    }

    /// Optimal redraw: emits ONLY the pinned bottom dock when neither geometry,
    /// dock height, nor transcript revision changed (preserving mouse selection
    /// inside rows `1..=transcript_rows` while typing or animating the spinner!),
    /// or full DECSTBM render otherwise (`DIR-259`, `DIR-264`).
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
        self.last_render_cols = cols.max(1);
        let layout = self.compute_layout(rows, cols);
        self.clamp_input_scroll_for_layout(&layout);
        let key = (rows, cols, layout.dock_rows, self.transcript_rev);
        if layout.use_decstbm && self.last_rendered == Some(key) {
            return self.render_dock_only_at(&layout, sync_wrap, now);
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
                .min(MAX_VIEWPORT_EMIT_BYTES + MAX_DOCK_EMIT_BYTES)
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
            let (cur_row, cur_col) = self.append_dock_bounded(&mut out, layout, 0, now);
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
        let (cur_row, cur_col) = self.append_dock_bounded(&mut out, layout, eff_scroll, now);
        out.push_str(&format!("\x1b[{cur_row};{cur_col}H\x1b[?25h"));
        if sync_wrap {
            out.push_str("\x1b[?2026l");
        }
        out.into_bytes()
    }

    fn render_dock_only_at(
        &self,
        layout: &LayoutGeometry,
        sync_wrap: bool,
        now: Instant,
    ) -> Vec<u8> {
        let mut out = String::with_capacity(
            layout
                .dock_rows
                .saturating_mul(layout.cols.min(256))
                .min(MAX_DOCK_EMIT_BYTES)
                .saturating_add(256),
        );
        if sync_wrap {
            out.push_str("\x1b[?2026h");
        }
        out.push_str("\x1b[?25l\x1b[?6l");
        let (cur_row, cur_col) =
            self.append_dock_bounded(&mut out, layout, self.scroll_offset, now);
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
        let mut entry_blocks: Vec<Vec<(FormattedLine, Vec<VisualRowBoundary>)>> = Vec::new();
        let mut total_vis = 0usize;
        let mut exhausted = true;

        for entry in self.entries.iter().rev() {
            let formatted = self.format_entry_logical_lines(entry, cols, now);
            let mut block = Vec::with_capacity(formatted.len());
            for line in formatted {
                let rows_idx = index_visual_rows(&line.styled, cols, self.width_model);
                total_vis = total_vis.saturating_add(rows_idx.len());
                block.push((line, rows_idx));
            }
            entry_blocks.push(block);
            if total_vis >= need_vis {
                exhausted = false;
                break;
            }
        }

        let mut logical_lines: Vec<(FormattedLine, Vec<VisualRowBoundary>)> = Vec::new();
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
            fill_bg_sgr: Option<&'a str>,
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
                line.styled.clone()
            } else {
                extract_visual_row_slice(&line.styled, boundaries, sub_start, sub_end, styling)
            };
            let can_promote_full = eff_scroll == 0 && sub_end == line_rows && sub_start > 0;
            planned.push(PlannedLine {
                full: line.styled.as_str(),
                slice,
                fill_bg_sgr: line.fill_bg_sgr.as_deref(),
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
            let extra_bce = p.fill_bg_sgr.map_or(0, |b| b.len() + 7);
            base_bytes = base_bytes.saturating_add(p.slice.len()).saturating_add(extra_bce);
        }
        let mut chosen: Vec<(String, Option<&str>)> = Vec::with_capacity(planned.len());
        let mut extra_avail = MAX_VIEWPORT_EMIT_BYTES.saturating_sub(base_bytes);
        for p in planned {
            if p.can_promote_full {
                let extra = p.full.len().saturating_sub(p.slice.len());
                if extra <= extra_avail {
                    extra_avail -= extra;
                    chosen.push((p.full.to_owned(), p.fill_bg_sgr));
                    continue;
                }
            }
            chosen.push((p.slice, p.fill_bg_sgr));
        }

        // Allocate final line selection AND `\r\n` separator cost together from
        // newest visible line to oldest so emitted bytes NEVER exceed
        // `MAX_VIEWPORT_EMIT_BYTES` even on very tall terminals (`> 32,769` lines, `DIR-259`),
        // skipping omitted tiny-budget rows without emitting bare `\r\n` separators (`P2-6`).
        let selected = select_viewport_lines_bounded(
            &chosen,
            cols,
            MAX_VIEWPORT_EMIT_BYTES,
            styling,
            self.width_model,
        );
        for (idx, line) in selected.iter().enumerate() {
            if idx > 0 {
                out.push_str("\r\n");
            }
            out.push_str(line);
        }
        eff_scroll
    }

    fn append_dock_bounded(
        &self,
        out: &mut String,
        layout: &LayoutGeometry,
        eff_scroll: usize,
        now: Instant,
    ) -> (usize, usize) {
        let mut dock_buf = String::with_capacity(
            layout
                .dock_rows
                .saturating_mul(layout.cols.min(256))
                .min(MAX_DOCK_EMIT_BYTES),
        );
        let pos = self.append_dock(&mut dock_buf, layout, eff_scroll, now);
        if dock_buf.len() <= MAX_DOCK_EMIT_BYTES {
            out.push_str(&dock_buf);
            return pos;
        }
        // Hard `MAX_DOCK_EMIT_BYTES` ceiling fallback on extreme terminal widths or
        // combining-mark floods (`DIR-264` Gate-2 P1): render minimal UTF-8-byte-bounded
        // plain composer + footer guaranteed strictly `<= MAX_DOCK_EMIT_BYTES`.
        let safe_cols = layout.cols.min(256);
        let mut fallback = String::with_capacity(1024);
        let input_row = layout
            .rows
            .saturating_sub(usize::from(layout.has_status_row))
            .max(1);
        fallback.push_str(&format!("\x1b[{input_row};1H\x1b[2K"));
        let avail = input_avail_cols(safe_cols);
        let dlayout = build_draft_visual_layout(&self.draft, self.cursor, avail);
        let prefix = if safe_cols <= 2 {
            ""
        } else if safe_cols <= 4 {
            ">"
        } else {
            "> "
        };
        let prefix_w = display_width_str(prefix);
        fallback.push_str(prefix);
        if let Some(vrow) = dlayout.rows.get(dlayout.cursor_row) {
            let line = clip_display_width_and_bytes(
                &vrow.rendered,
                safe_cols.saturating_sub(prefix_w),
                MAX_DOCK_LINE_BYTES,
            );
            fallback.push_str(&line);
        }
        let cur_r = input_row;
        let cur_c = (prefix_w + dlayout.cursor_col + 1).clamp(1, safe_cols.max(1));
        if layout.has_status_row && layout.rows >= 2 {
            let row = layout.rows;
            fallback.push_str(&format!("\x1b[{row};1H\x1b[2K"));
            let summary = clip_display_width_and_bytes(
                &format!("{} q:{}", self.execution, self.effective_queued_count()),
                safe_cols,
                256,
            );
            fallback.push_str(&summary);
        }
        if fallback.len() > MAX_DOCK_EMIT_BYTES {
            fallback = truncate_utf8_bytes(&fallback, MAX_DOCK_EMIT_BYTES);
        }
        out.push_str(&fallback);
        (cur_r.clamp(1, layout.rows), cur_c.clamp(1, layout.cols))
    }

    fn append_dock(
        &self,
        out: &mut String,
        layout: &LayoutGeometry,
        eff_scroll: usize,
        now: Instant,
    ) -> (usize, usize) {
        let t = &self.ui_theme.tokens;
        let rst = self.reset();
        let ascii = self.glyph_ascii();
        let cols = layout.cols;
        let rule_ch = if ascii { '-' } else { '─' };
        let rule_width = cols.min(1024);
        let sep = if ascii { "|" } else { "·" };
        let dot = if ascii { "*" } else { "●" };
        let arrow = if ascii { ">" } else { "▸" };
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
            let sel_sgr = self.style(t.slash_selected);
            let pop_sgr = self.style(t.slash_popup);
            let dash = if ascii { "-" } else { "—" };
            for item in &items[win_start..win_end] {
                out.push_str(&format!("\x1b[{row};1H\x1b[2K"));
                let marker = if item.active_marker { dot } else { " " };
                let desc_part = if item.description.is_empty() {
                    String::new()
                } else {
                    format!(" {dash} {}", item.description)
                };
                let text = format!(" {marker} {}{desc_part}", item.label);
                let clipped = clip_display_width(&text, cols);
                if item.selected {
                    out.push_str(&sel_sgr);
                    out.push_str(&clipped);
                    out.push_str(rst);
                } else {
                    out.push_str(&pop_sgr);
                    out.push_str(&clipped);
                    out.push_str(rst);
                }
                row += 1;
            }
        }

        // 2. Optional live 8-dot Braille / ASCII turn spinner row (`DIR-264` Pillar 3A)
        if layout.has_spinner_row
            && let Some(act) = &self.turn_activity
        {
            out.push_str(&format!("\x1b[{row};1H\x1b[2K"));
            let glyph = if ascii {
                SPINNER_ASCII[self.spinner_frame % SPINNER_ASCII.len()]
            } else {
                SPINNER_UNICODE[self.spinner_frame % SPINNER_UNICODE.len()]
            };
            let ell = if ascii { "..." } else { "…" };
            let secs = now.saturating_duration_since(act.started_at).as_secs_f64();
            let label = match &act.phase {
                TurnPhase::Loading => format!("Loading{ell} {secs:.1}s"),
                TurnPhase::Thinking => format!("Thinking{ell} {secs:.1}s"),
                TurnPhase::RunningTool(title) => {
                    let cap = cols.saturating_sub(20).clamp(8, 80);
                    let short = truncate_display_width(title, cap, ascii);
                    format!("Running {short}{ell} {secs:.1}s")
                }
                TurnPhase::Responding => format!("Responding{ell} {secs:.1}s"),
            };
            let clipped = clip_display_width(&format!("{glyph} {label}"), cols);
            out.push_str(&self.style(t.tool_running));
            out.push_str(&clipped);
            out.push_str(rst);
            row += 1;
        }

        // 3. Optional dedicated warning row
        if layout.has_warning_row
            && let Some(warn) = &self.local_warning
        {
            out.push_str(&format!("\x1b[{row};1H\x1b[2K"));
            let line = clip_display_width(&format!("! {warn}"), cols);
            out.push_str(&self.style(t.tool_running));
            out.push_str(&line);
            out.push_str(rst);
            row += 1;
        }

        // 4. Live queued-messages strip (`DIR-264` Pillar 3B)
        if layout.queued_rows > 0 {
            let q_sgr = self.style(t.thought);
            let badge_sgr = self.style(t.external_badge);
            let can_promote =
                self.daemon_supports_promote_queued && !self.promotable_human_id.is_empty();
            let has_overflow =
                self.queued_total > self.queued_previews.len().min(3) || self.queued_previews.is_empty();
            let preview_slots = if has_overflow {
                layout.queued_rows.saturating_sub(1).min(self.queued_previews.len())
            } else {
                layout.queued_rows.min(self.queued_previews.len())
            };
            let mut showed_promotable = false;
            for item in self.queued_previews.iter().take(preview_slots) {
                out.push_str(&format!("\x1b[{row};1H\x1b[2K"));
                if item.source == "human" {
                    let promote_hint = if can_promote && item.id == self.promotable_human_id {
                        showed_promotable = true;
                        "  (alt+m to send immediately)"
                    } else {
                        ""
                    };
                    let hint_w = display_width_str(promote_hint);
                    let snippet_cap = cols.saturating_sub(hint_w + 3).max(4);
                    let snippet = truncate_display_width(&item.preview, snippet_cap, ascii);
                    let line = clip_display_width(&format!("{arrow} {snippet}{promote_hint}"), cols);
                    out.push_str(&q_sgr);
                    out.push_str(&line);
                    out.push_str(rst);
                } else {
                    let badge = format_source_badge(&item.source);
                    let prefix_plain = format!("{arrow} {badge} ");
                    let prefix_w = display_width_str(&prefix_plain);
                    let snippet = truncate_display_width(
                        &item.preview,
                        cols.saturating_sub(prefix_w).max(1),
                        ascii,
                    );
                    if prefix_w < cols {
                        out.push_str(&q_sgr);
                        out.push_str(arrow);
                        out.push(' ');
                        out.push_str(rst);
                        out.push_str(&badge_sgr);
                        out.push_str(&badge);
                        out.push_str(rst);
                        out.push(' ');
                        out.push_str(&q_sgr);
                        out.push_str(&snippet);
                        out.push_str(rst);
                    } else {
                        let clipped = clip_display_width(&prefix_plain, cols);
                        out.push_str(&q_sgr);
                        out.push_str(&clipped);
                        out.push_str(rst);
                    }
                }
                row += 1;
            }
            if layout.queued_rows > preview_slots {
                out.push_str(&format!("\x1b[{row};1H\x1b[2K"));
                let remaining = self.queued_total.saturating_sub(preview_slots);
                let msg = if can_promote && !showed_promotable {
                    format!(
                        "{arrow} +{remaining} more queued  (alt+m to send queued human prompt immediately)"
                    )
                } else {
                    format!("{arrow} +{remaining} more queued")
                };
                let clipped = clip_display_width(&msg, cols);
                out.push_str(&q_sgr);
                out.push_str(&clipped);
                out.push_str(rst);
                row += 1;
            }
        }

        // 4b. Staged image attachments pill row (`HS-ACP-013`)
        if layout.has_attachment_row {
            out.push_str(&format!("\x1b[{row};1H\x1b[2K"));
            let ell = if ascii { "..." } else { "…" };
            let pill = if let Some(upload) = &self.pending_upload {
                let total = upload.attachments.len().max(1);
                let idx = (upload.current_idx + 1).min(total);
                let name = upload
                    .attachments
                    .get(upload.current_idx)
                    .map_or("image", |img| img.name.as_str());
                let icon = if ascii { "[img]" } else { "📎" };
                format!(
                    "{arrow} {icon} Uploading image {idx}/{total} ({name}){ell}  [Esc cancel]"
                )
            } else if self.image_load_expected_gen.is_some() && self.composer_attachments.is_empty()
            {
                let icon = if ascii { "[img]" } else { "📎" };
                format!("{arrow} {icon} Loading local image{ell}")
            } else {
                format_composer_attachments_pill(
                    &self.composer_attachments,
                    self.image_load_expected_gen.is_some(),
                    ascii,
                )
            };
            let clipped = clip_display_width(&pill, cols);
            out.push_str(&self.style(t.external_badge));
            out.push_str(&clipped);
            out.push_str(rst);
            row += 1;
        }

        // 5. Top hairline rule
        if layout.has_rules {
            out.push_str(&format!("\x1b[{row};1H\x1b[2K"));
            out.push_str(&self.style(t.hairline));
            for _ in 0..rule_width {
                out.push(rule_ch);
            }
            out.push_str(rst);
            row += 1;
        }

        // 6. Dedicated soft-wrapping local human input composer (`1..=input_rows`)
        let input_start_row = row;
        let (cursor_row, cursor_col) =
            self.append_input_box(out, input_start_row, layout.input_rows, cols);
        row += layout.input_rows;

        // 7. Middle hairline + collapsible active tasks tray (`0..=max_task_rows` + `+K more`)
        if layout.has_middle_rule {
            out.push_str(&format!("\x1b[{row};1H\x1b[2K"));
            out.push_str(&self.style(t.hairline));
            for _ in 0..rule_width {
                out.push(rule_ch);
            }
            out.push_str(rst);
            row += 1;
        }
        if layout.tasks_rows() > 0 {
            let dot_sgr = self.style(t.task_dot);
            let txt_sgr = self.style(t.task_text);
            let run_sgr = self.style(t.tool_running);
            let show_n = layout.tasks_shown.min(self.active_tasks.len());
            for task in self.active_tasks.iter().take(show_n) {
                out.push_str(&format!("\x1b[{row};1H\x1b[2K"));
                let status_suffix = "  running";
                let lead = format!("{dot} [{}] ", task.started_hms);
                let fixed_w = display_width_str(&lead) + display_width_str(status_suffix);
                if fixed_w + 2 <= cols {
                    let sum = truncate_display_width(&task.summary, cols - fixed_w, ascii);
                    out.push_str(&dot_sgr);
                    out.push_str(dot);
                    out.push_str(rst);
                    out.push_str(&txt_sgr);
                    out.push_str(&format!(" [{}] {sum}", task.started_hms));
                    out.push_str(rst);
                    out.push_str(&run_sgr);
                    out.push_str(status_suffix);
                    out.push_str(rst);
                } else {
                    let plain = format!("{lead}{}{status_suffix}", task.summary);
                    let clipped = clip_display_width(&plain, cols);
                    out.push_str(&txt_sgr);
                    out.push_str(&clipped);
                    out.push_str(rst);
                }
                row += 1;
            }
            if layout.has_tasks_overflow {
                out.push_str(&format!("\x1b[{row};1H\x1b[2K"));
                let more = self.active_tasks.len().saturating_sub(show_n);
                let line = clip_display_width(&format!("  +{more} more active tasks (/tasks)"), cols);
                out.push_str(&txt_sgr);
                out.push_str(&line);
                out.push_str(rst);
                row += 1;
            }
        }

        // 8. Bottom hairline rule
        if layout.has_rules {
            out.push_str(&format!("\x1b[{row};1H\x1b[2K"));
            out.push_str(&self.style(t.hairline));
            for _ in 0..rule_width {
                out.push(rule_ch);
            }
            out.push_str(rst);
            row += 1;
        }

        // 9. Antigravity 1-line split status footer
        if layout.has_status_row && row <= layout.rows {
            out.push_str(&format!("\x1b[{row};1H\x1b[2K"));
            let (left_dot_spec, left_text) = if self.has_active_turn() {
                (t.tool_running, format!(" working {sep} esc to cancel"))
            } else {
                (
                    t.tool_ok,
                    format!(
                        " ready {sep} enter send {sep} / commands {sep} {} detach",
                        self.detach_hint
                    ),
                )
            };
            let left_plain = format!("{dot}{left_text}");

            let model_part = if self.current_model.is_empty() {
                String::new()
            } else {
                format!(" {sep} {}", self.current_model)
            };
            let tasks_part = if self.active_tasks.is_empty() {
                String::new()
            } else if self.active_tasks.len() == 1 {
                format!(" {sep} 1 task")
            } else {
                format!(" {sep} {} tasks", self.active_tasks.len())
            };
            let frozen_tag = if self.frozen {
                format!(" {sep} FROZEN")
            } else {
                String::new()
            };
            let fence_tag = if self.fence != "open" {
                format!(" {sep} fence:{}", self.fence)
            } else {
                String::new()
            };
            let scroll_tag = if eff_scroll > 0 {
                format!(" {sep} scroll:+{eff_scroll}")
            } else {
                String::new()
            };
            let send_tag = if self.pending_upload.is_some() {
                if ascii {
                    format!(" {sep} uploading...")
                } else {
                    format!(" {sep} uploading…")
                }
            } else if self.pending_submit.is_some()
                || self.pending_model_req.is_some()
                || self.pending_promote_req.is_some()
            {
                if ascii {
                    format!(" {sep} sending...")
                } else {
                    format!(" {sep} sending…")
                }
            } else {
                String::new()
            };
            let exp_tag = if self.details_expanded() {
                format!(" {sep} expanded")
            } else {
                String::new()
            };
            let warn_inline = if !layout.has_warning_row
                && let Some(w) = &self.local_warning
            {
                format!(" {sep} ! {w}")
            } else {
                String::new()
            };
            let q_disp = self.effective_queued_count();
            let right_plain = format!(
                "{}{model_part}{tasks_part} {sep} q:{q_disp}{frozen_tag}{fence_tag}{send_tag}{scroll_tag}{exp_tag}{warn_inline}",
                self.execution
            );

            let left_w = display_width_str(&left_plain);
            let right_w = display_width_str(&right_plain);
            let left_sgr = self.style(t.status_left);
            let right_sgr = self.style(t.status_right);
            let dot_sgr = self.style(left_dot_spec);

            if left_w + 2 + right_w <= cols {
                let gap = cols - left_w - right_w;
                out.push_str(&dot_sgr);
                out.push_str(dot);
                out.push_str(rst);
                out.push_str(&left_sgr);
                out.push_str(&left_text);
                out.push_str(rst);
                for _ in 0..gap {
                    out.push(' ');
                }
                out.push_str(&right_sgr);
                out.push_str(&right_plain);
                out.push_str(rst);
            } else if right_w + 8 <= cols {
                let left_avail = cols - right_w - 2;
                let clipped_left = clip_display_width(&left_text, left_avail.saturating_sub(display_width_str(dot)));
                let used_left = display_width_str(dot) + display_width_str(&clipped_left);
                let gap = cols.saturating_sub(used_left + right_w);
                out.push_str(&dot_sgr);
                out.push_str(dot);
                out.push_str(rst);
                out.push_str(&left_sgr);
                out.push_str(&clipped_left);
                out.push_str(rst);
                for _ in 0..gap {
                    out.push(' ');
                }
                out.push_str(&right_sgr);
                out.push_str(&right_plain);
                out.push_str(rst);
            } else {
                let clipped = clip_display_width(&right_plain, cols);
                out.push_str(&right_sgr);
                out.push_str(&clipped);
                out.push_str(rst);
            }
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
        let t = &self.ui_theme.tokens;
        let rst = self.reset();
        let prompt_sgr = self.style(t.input_prompt);
        let text_sgr = self.style(t.input_text);
        let avail = input_avail_cols(cols);
        let dlayout = build_draft_visual_layout(&self.draft, self.cursor, avail);
        let visible_start = clamp_input_scroll(
            self.input_scroll_row,
            dlayout.rows.len(),
            dlayout.cursor_row,
            input_rows.max(1),
        );
        let mut hw_row = start_row;
        let mut hw_col = 1usize;

        for slot in 0..input_rows {
            let row = start_row + slot;
            out.push_str(&format!("\x1b[{row};1H\x1b[2K"));
            let v_idx = visible_start + slot;
            let Some(vrow) = dlayout.rows.get(v_idx) else {
                continue;
            };
            let prefix = if cols <= 2 {
                ""
            } else if cols <= 4 {
                if v_idx == 0 { ">" } else { " " }
            } else if v_idx == 0 {
                "> "
            } else {
                "  "
            };
            let prefix_w = display_width_str(prefix);
            let is_cursor_row = v_idx == dlayout.cursor_row;

            out.push_str(&prompt_sgr);
            out.push_str(prefix);
            out.push_str(rst);

            let clipped = clip_display_width_and_bytes(
                &vrow.rendered,
                cols.saturating_sub(prefix_w),
                MAX_DOCK_LINE_BYTES,
            );
            if !clipped.is_empty() {
                out.push_str(&text_sgr);
                out.push_str(&clipped);
                out.push_str(rst);
            }

            if is_cursor_row {
                hw_row = row;
                hw_col = (prefix_w + dlayout.cursor_col + 1).clamp(1, cols.max(1));
            }
        }
        (hw_row, hw_col)
    }
}

// ---------------------------------------------------------------------------
// Soft-wrapping multi-line composer layout & deterministic inverse cursor map
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct DraftVisualRow {
    is_continuation: bool,
    raw_start: usize,
    rendered: String,
    /// Monotonic `(col, raw_byte)` cursor stops along this visual row.
    stops: Vec<(usize, usize)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DraftVisualLayout {
    rows: Vec<DraftVisualRow>,
    cursor_row: usize,
    cursor_col: usize,
}

impl DraftVisualLayout {
    /// Canonical deterministic inverse cursor mapping (`DIR-264` Gate-1 R3 P1):
    /// picks the stop in `target_row` with maximal `col <= target_col`, breaking
    /// equal-column ties (e.g. combining marks, leading zero-width/bidi chars,
    /// stripped escape sequences like `a\u{202E}b`) by picking the **rightmost
    /// (maximal) valid UTF-8 raw byte offset**. Excludes the soft-wrap seam
    /// belonging to `target_row + 1` so `Up` never bounces back to the row below.
    fn cursor_byte_for_visual_pos(&self, target_row: usize, target_col: usize) -> usize {
        let Some(row) = self.rows.get(target_row) else {
            return 0;
        };
        let next_cont_start = self
            .rows
            .get(target_row + 1)
            .filter(|next| next.is_continuation)
            .map(|next| next.raw_start);
        let mut best_col: Option<usize> = None;
        let mut best_byte = row.raw_start;
        for &(c, b) in &row.stops {
            if let Some(limit) = next_cont_start
                && b >= limit
                && row.raw_start < limit
            {
                continue;
            }
            if c <= target_col
                && best_col.is_none_or(|prev_c| c > prev_c || (c == prev_c && b >= best_byte))
            {
                best_col = Some(c);
                best_byte = b;
            }
        }
        best_byte
    }
}

fn input_avail_cols(cols: usize) -> usize {
    let prefix_w = if cols <= 2 {
        0
    } else if cols <= 4 {
        1
    } else {
        2
    };
    cols.saturating_sub(prefix_w).max(1)
}

fn clamp_input_scroll(
    current: usize,
    total_rows: usize,
    cursor_row: usize,
    visible_rows: usize,
) -> usize {
    let visible_rows = visible_rows.max(1);
    let max_scroll = total_rows.saturating_sub(visible_rows);
    let mut scroll = current.min(max_scroll);
    if cursor_row < scroll {
        scroll = cursor_row;
    } else if cursor_row >= scroll + visible_rows {
        scroll = cursor_row + 1 - visible_rows;
    }
    scroll
}

/// Hard per-cluster zero-width combining-mark display cap (bytes) so excessive
/// combining marks never starve subsequent visible text on the composer line
/// while keeping raw `self.draft` submission and cluster offsets lossless (`DIR-264` Gate-2 P2).
const MAX_CLUSTER_RENDER_BYTES: usize = 32;

#[derive(Debug)]
enum DraftToken {
    Newline { raw_start: usize, raw_end: usize },
    Cluster {
        raw_start: usize,
        raw_end: usize,
        rendered: String,
        width: usize,
    },
    LeadingInvisible {
        raw_end: usize,
        rendered: String,
    },
}

/// Shared Pass-1 atomic sanitized display-cluster tokenizer used by BOTH
/// `build_draft_visual_layout` AND horizontal/delete editing (`DIR-264` Gate-2 P1).
fn tokenize_draft_clusters(draft: &str) -> Vec<DraftToken> {
    let mut san = TerminalSanitizer::new(false);
    let mut tokens: Vec<DraftToken> = Vec::new();
    let mut ch_buf = [0u8; 4];

    for (byte_start, ch) in draft.char_indices() {
        let byte_end = byte_start + ch.len_utf8();
        let s = ch.encode_utf8(&mut ch_buf);
        let out = san.push(s);
        if out == "\n" {
            tokens.push(DraftToken::Newline {
                raw_start: byte_start,
                raw_end: byte_end,
            });
            continue;
        }
        let w = display_width_str(&out);
        if w == 0 {
            match tokens.last_mut() {
                Some(DraftToken::Cluster {
                    raw_end, rendered, ..
                }) => {
                    *raw_end = byte_end;
                    if rendered.len().saturating_add(out.len()) <= MAX_CLUSTER_RENDER_BYTES {
                        rendered.push_str(&out);
                    }
                }
                Some(DraftToken::LeadingInvisible { raw_end, rendered }) => {
                    *raw_end = byte_end;
                    if rendered.len().saturating_add(out.len()) <= MAX_CLUSTER_RENDER_BYTES {
                        rendered.push_str(&out);
                    }
                }
                _ => {
                    let bounded = if out.len() <= MAX_CLUSTER_RENDER_BYTES {
                        out
                    } else {
                        String::new()
                    };
                    tokens.push(DraftToken::LeadingInvisible {
                        raw_end: byte_end,
                        rendered: bounded,
                    });
                }
            }
            continue;
        }
        tokens.push(DraftToken::Cluster {
            raw_start: byte_start,
            raw_end: byte_end,
            rendered: out,
            width: w,
        });
    }
    let _ = san.finish();
    tokens
}

fn draft_canonical_boundaries(draft: &str) -> Vec<usize> {
    let tokens = tokenize_draft_clusters(draft);
    let mut bounds = Vec::with_capacity(tokens.len().saturating_add(1));
    bounds.push(0);
    for tok in tokens {
        let end = match tok {
            DraftToken::Newline { raw_end, .. }
            | DraftToken::Cluster { raw_end, .. }
            | DraftToken::LeadingInvisible { raw_end, .. } => raw_end,
        };
        if bounds.last().copied() != Some(end) {
            bounds.push(end);
        }
    }
    bounds
}

fn build_draft_visual_layout(draft: &str, byte_cursor: usize, avail_cols: usize) -> DraftVisualLayout {
    let avail_cols = avail_cols.max(1);
    let mut clamped_cursor = byte_cursor.min(draft.len());
    while clamped_cursor > 0 && !draft.is_char_boundary(clamped_cursor) {
        clamped_cursor -= 1;
    }

    let tokens = tokenize_draft_clusters(draft);

    // Pass 2: Soft-wrap atomic clusters into visual rows whose stops contain
    // ONLY canonical atomic cluster boundaries.
    let mut rows = vec![DraftVisualRow {
        is_continuation: false,
        raw_start: 0,
        rendered: String::new(),
        stops: vec![(0, 0)],
    }];
    let mut col = 0usize;
    let mut pending_wrap = false;

    for tok in tokens {
        match tok {
            DraftToken::Newline { raw_start, raw_end } => {
                if let Some(cur) = rows.last_mut()
                    && cur.stops.last().is_none_or(|&(_, b)| b < raw_start)
                {
                    cur.stops.push((col, raw_start));
                }
                if pending_wrap {
                    // Explicitly represent the exact-width pre-newline cursor
                    // seam (`abcd\nx` at col 4 -> byte 4 at `(row 1, col 0)`,
                    // distinct from byte 3 at `(row 0, col 3)`, `DIR-264` Gate-2 P2).
                    rows.push(DraftVisualRow {
                        is_continuation: true,
                        raw_start,
                        rendered: String::new(),
                        stops: vec![(0, raw_start)],
                    });
                }
                col = 0;
                pending_wrap = false;
                rows.push(DraftVisualRow {
                    is_continuation: false,
                    raw_start: raw_end,
                    rendered: String::new(),
                    stops: vec![(0, raw_end)],
                });
            }
            DraftToken::LeadingInvisible { raw_end, rendered } => {
                if let Some(cur) = rows.last_mut() {
                    cur.rendered.push_str(&rendered);
                    // Replace col-0 stop with the canonical post-invisible boundary so
                    // navigating to col 0 lands strictly past leading invisible bytes!
                    cur.stops.clear();
                    cur.stops.push((0, raw_end));
                }
            }
            DraftToken::Cluster {
                raw_start,
                raw_end,
                rendered,
                width,
            } => {
                let eff_w = width.min(avail_cols);
                if pending_wrap || (col > 0 && col + eff_w > avail_cols) {
                    col = 0;
                    pending_wrap = false;
                    rows.push(DraftVisualRow {
                        is_continuation: true,
                        raw_start,
                        rendered: String::new(),
                        stops: vec![(0, raw_start)],
                    });
                }
                if let Some(cur) = rows.last_mut() {
                    cur.rendered.push_str(&rendered);
                    col += eff_w;
                    cur.stops.push((col, raw_end));
                }
                if col >= avail_cols {
                    pending_wrap = true;
                }
            }
        }
    }
    if pending_wrap {
        rows.push(DraftVisualRow {
            is_continuation: true,
            raw_start: draft.len(),
            rendered: String::new(),
            stops: vec![(0, draft.len())],
        });
    }

    // Forward cursor lookup: pick the last visual row whose `raw_start <= clamped_cursor`
    // (placing an exact soft-wrap seam cleanly at `(next_row, col 0)`).
    let mut cursor_row = 0usize;
    for (idx, r) in rows.iter().enumerate() {
        if clamped_cursor >= r.raw_start {
            cursor_row = idx;
        } else {
            break;
        }
    }
    let mut cursor_col = 0usize;
    if let Some(r) = rows.get(cursor_row) {
        for &(c, b) in &r.stops {
            if b <= clamped_cursor {
                cursor_col = c;
            } else {
                break;
            }
        }
    }
    cursor_col = cursor_col.min(avail_cols.saturating_sub(1));

    DraftVisualLayout {
        rows,
        cursor_row,
        cursor_col,
    }
}

/// Clips a visual row to `(max_cols, max_bytes)` while reserving UTF-8 byte
/// capacity for ALL visible base characters first so repeated bounded combining
/// mark clusters across a row can NEVER crowd out subsequent visible text
/// (`DIR-264` Gate-2 P2).
fn clip_display_width_and_bytes(s: &str, max_cols: usize, max_bytes: usize) -> String {
    let mut base_bytes = 0usize;
    let mut scan_cols = 0usize;
    for ch in s.chars() {
        let w = display_width_char(ch);
        if w > 0 {
            if scan_cols + w > max_cols {
                break;
            }
            if base_bytes.saturating_add(ch.len_utf8()) > max_bytes {
                break;
            }
            base_bytes = base_bytes.saturating_add(ch.len_utf8());
            scan_cols += w;
        }
    }
    let combining_budget = max_bytes.saturating_sub(base_bytes);
    let mut used_combining = 0usize;
    let mut out = String::new();
    let mut used_cols = 0usize;
    for ch in s.chars() {
        let w = display_width_char(ch);
        if w == 0 {
            if used_combining.saturating_add(ch.len_utf8()) <= combining_budget
                && out.len().saturating_add(ch.len_utf8()) <= max_bytes
            {
                out.push(ch);
                used_combining = used_combining.saturating_add(ch.len_utf8());
            }
            continue;
        }
        if used_cols + w > max_cols || out.len().saturating_add(ch.len_utf8()) > max_bytes {
            break;
        }
        out.push(ch);
        used_cols += w;
    }
    out
}

fn is_tool_terminal_status(status: &str) -> bool {
    let st = status.to_ascii_lowercase();
    matches!(
        st.as_str(),
        "completed" | "ok" | "done" | "succeeded" | "failed" | "error" | "denied" | "cancelled"
    )
}

fn format_hms_from_unix_secs(secs: u64) -> String {
    let day_secs = secs % 86_400;
    let h = day_secs / 3600;
    let m = (day_secs % 3600) / 60;
    let s = day_secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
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

fn display_width_char(ch: char) -> usize {
    crate::term_width::display_width_char(ch)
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

fn truncate_display_width(s: &str, max_cols: usize, ascii: bool) -> String {
    if display_width_str(s) <= max_cols {
        return s.to_owned();
    }
    let ell = if ascii { "..." } else { "…" };
    let ell_w = display_width_str(ell);
    if max_cols <= ell_w {
        return clip_display_width(ell, max_cols);
    }
    let mut out = clip_display_width(s, max_cols - ell_w);
    out.push_str(ell);
    out
}

/// Simulates VT100 auto-wrap cell placement (`\x1b[?7h`) over a trusted styled
/// logical line (skipping SGR and OSC 8 escapes), accurately handling pending
/// wrap and wide glyphs at column `cols - 1` under the active `TermWidthModel`
/// (`DIR-259`, `HS-ACP-011` R3 P2-5).
fn index_visual_rows(
    styled: &str,
    cols: usize,
    width_model: crate::term_width::TermWidthModel,
) -> Vec<VisualRowBoundary> {
    let cols = cols.max(1);
    let width_fn = width_model.layout_width_fn();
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
        let w = width_fn(ch);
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

fn bg_only_sgr(spec: StyleSpec, p: ColorProfile) -> Option<String> {
    if !p.emits_styling() || spec.bg.is_none() {
        return None;
    }
    let s = StyleSpec {
        fg: None,
        bg: spec.bg,
        bold: false,
        italic: false,
        dim: false,
        underline: false,
    }
    .sgr(p);
    if s.is_empty() { None } else { Some(s) }
}

#[inline]
fn advance_vt_cursor(col: &mut usize, pending_wrap: &mut bool, w: usize, cols: usize) {
    if w > 0 {
        if *pending_wrap || (w == 2 && *col + 2 > cols && cols >= 2) {
            *col = 0;
            *pending_wrap = false;
        }
        let step = w.min(cols);
        if *col + step >= cols {
            *col = cols;
            *pending_wrap = true;
        } else {
            *col += step;
        }
    }
}

/// Inserts safe BCE `EL0` (`{bg_sgr}\x1b[K{restore_sgr}`) right before any
/// interior wide glyph (`w == 2`) that wraps from `col == cols - 1` (`!pending_wrap`),
/// painting the skipped 1-cell wrap gap with `#2A2B2E` without emitting trailing
/// padding spaces or breaking native soft-wrap (`HS-ACP-011`). Under
/// `TermWidthModel::ConservativeDual`, tracks BOTH Unicode-16 AND macOS BSD
/// `wcwidth` cursors throughout interior placement and suppresses `EL0`
/// whenever EITHER model is in `pending_wrap` (`R3 P1-6`).
fn inject_interior_wide_bce_fills(
    styled: &str,
    bg_sgr: &str,
    cols: usize,
    width_model: crate::term_width::TermWidthModel,
) -> String {
    use crate::term_width::{TermWidthModel, wcwidth_compat_char};
    let cols = cols.max(1);
    if cols < 2 {
        return styled.to_owned();
    }
    let bytes = styled.as_bytes();
    let mut out = String::with_capacity(styled.len() + 32);
    let mut i = 0usize;
    let mut col_u16 = 0usize;
    let mut pwrap_u16 = false;
    let mut col_wc = 0usize;
    let mut pwrap_wc = false;
    let mut cur_sgr = String::new();

    while i < bytes.len() {
        if bytes[i] == 0x1b
            && let Some((next_i, esc_kind)) = scan_trusted_escape(bytes, i)
        {
            if let TrustedEsc::Sgr(seq) = esc_kind {
                if seq == "\x1b[0m" || seq == "\x1b[m" {
                    cur_sgr.clear();
                } else {
                    cur_sgr = seq.to_owned();
                }
            }
            out.push_str(&styled[i..next_i]);
            i = next_i;
            continue;
        }
        let Some(ch) = styled[i..].chars().next() else {
            break;
        };
        match width_model {
            TermWidthModel::Unicode16 => {
                let w = display_width_char(ch);
                if !pwrap_u16 && w == 2 && col_u16 + 2 > cols {
                    out.push_str(bg_sgr);
                    out.push_str("\x1b[K");
                    if !cur_sgr.is_empty() {
                        out.push_str(&cur_sgr);
                    } else {
                        out.push_str("\x1b[0m");
                    }
                }
                advance_vt_cursor(&mut col_u16, &mut pwrap_u16, w, cols);
            }
            TermWidthModel::WcwidthCompat => {
                let w = wcwidth_compat_char(ch);
                if !pwrap_wc && w == 2 && col_wc + 2 > cols {
                    out.push_str(bg_sgr);
                    out.push_str("\x1b[K");
                    if !cur_sgr.is_empty() {
                        out.push_str(&cur_sgr);
                    } else {
                        out.push_str("\x1b[0m");
                    }
                }
                advance_vt_cursor(&mut col_wc, &mut pwrap_wc, w, cols);
            }
            TermWidthModel::ConservativeDual => {
                let w_u16 = display_width_char(ch);
                let w_wc = wcwidth_compat_char(ch);
                let needs_gap = (!pwrap_u16 && w_u16 == 2 && col_u16 + 2 > cols)
                    || (!pwrap_wc && w_wc == 2 && col_wc + 2 > cols);
                // Safe iff NEITHER terminal model sits at `pending_wrap` (where
                // `EL0` would overwrite the cell at column `cols - 1`).
                if needs_gap && !pwrap_u16 && !pwrap_wc {
                    out.push_str(bg_sgr);
                    out.push_str("\x1b[K");
                    if !cur_sgr.is_empty() {
                        out.push_str(&cur_sgr);
                    } else {
                        out.push_str("\x1b[0m");
                    }
                }
                advance_vt_cursor(&mut col_u16, &mut pwrap_u16, w_u16, cols);
                advance_vt_cursor(&mut col_wc, &mut pwrap_wc, w_wc, cols);
            }
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn simulate_end_pending_wrap_with(
    styled: &str,
    cols: usize,
    width_fn: fn(char) -> usize,
) -> bool {
    let cols = cols.max(1);
    let bytes = styled.as_bytes();
    let mut i = 0usize;
    let mut col = 0usize;
    let mut pending_wrap = false;
    while i < bytes.len() {
        if bytes[i] == 0x1b
            && let Some((next_i, _)) = scan_trusted_escape(bytes, i)
        {
            i = next_i;
            continue;
        }
        let Some(ch) = styled[i..].chars().next() else {
            break;
        };
        advance_vt_cursor(&mut col, &mut pending_wrap, width_fn(ch), cols);
        i += ch.len_utf8();
    }
    pending_wrap
}

/// Simulates exact VT100 auto-wrap cursor placement over `styled` at width `cols`
/// under `width_model` (`ConservativeDual` checks BOTH Unicode 16.0 and macOS
/// BSD `wcwidth`, returning `true` if EITHER ends in `pending_wrap`, `HS-ACP-011`).
fn simulate_end_pending_wrap(
    styled: &str,
    cols: usize,
    width_model: crate::term_width::TermWidthModel,
) -> bool {
    use crate::term_width::{TermWidthModel, wcwidth_compat_char};
    match width_model {
        TermWidthModel::Unicode16 => simulate_end_pending_wrap_with(styled, cols, display_width_char),
        TermWidthModel::WcwidthCompat => {
            simulate_end_pending_wrap_with(styled, cols, wcwidth_compat_char)
        }
        TermWidthModel::ConservativeDual => {
            simulate_end_pending_wrap_with(styled, cols, display_width_char)
                || simulate_end_pending_wrap_with(styled, cols, wcwidth_compat_char)
        }
    }
}

/// Selects and bounds viewport lines newest-first under `max_bytes`, skipping
/// any non-empty row omitted for lack of remaining budget without emitting a
/// bare `\r\n` separator (`ACP-V13` R3 P2-6).
fn select_viewport_lines_bounded(
    chosen: &[(String, Option<&str>)],
    cols: usize,
    max_bytes: usize,
    styling: bool,
    width_model: crate::term_width::TermWidthModel,
) -> Vec<String> {
    let mut selected_rev: Vec<String> = Vec::new();
    let mut budget = max_bytes;
    for (line, fill_bg) in chosen.iter().rev() {
        let sep_cost = if selected_rev.is_empty() { 0 } else { 2 };
        if budget <= sep_cost {
            break;
        }
        let avail = budget - sep_cost;
        let bounded = finalize_line_with_bce(line, *fill_bg, cols, avail, styling, width_model);
        if !line.is_empty() && bounded.is_empty() {
            break;
        }
        budget = avail.saturating_sub(bounded.len());
        selected_rev.push(bounded);
    }
    selected_rev.reverse();
    selected_rev
}

/// Applies interior wide-glyph BCE fills, hard `max_bytes` emit bounding, and
/// safe trailing BCE `EL0` (`\x1b[K`) using exact post-clipping / post-truncation
/// simulated VT100 `pending_wrap` geometry (`HS-ACP-011`, R3 `P1-6`/`P2-5`/`P2-6`):
/// emits `{bg_sgr}\x1b[K` before `\x1b[0m` ONLY when `pending_wrap == false`,
/// emits the explicit painted ellipsis row (`{bg_sgr}…\x1b[K\x1b[0m`) whenever
/// it fits under tiny budgets (`26..`), and omits the row cleanly (`""`) below
/// `bce_empty_len` (`< 23` B).
fn finalize_line_with_bce(
    line: &str,
    fill_bg: Option<&str>,
    cols: usize,
    max_bytes: usize,
    styling: bool,
    width_model: crate::term_width::TermWidthModel,
) -> String {
    let Some(bg_sgr) = fill_bg.filter(|_| styling) else {
        return bound_styled_emit(line, max_bytes, styling);
    };
    let prepped = inject_interior_wide_bce_fills(line, bg_sgr, cols, width_model);
    let line = prepped.as_str();
    // Exact-fit pending-wrap line needs ZERO trailing EL0 bytes — preserve it
    // intact instead of truncating for an unnecessary BCE reservation (`HS-ACP-011`).
    if line.len() <= max_bytes && simulate_end_pending_wrap(line, cols, width_model) {
        return line.to_owned();
    }
    if line.len() > max_bytes {
        let full = bound_styled_emit(line, max_bytes, styling);
        if !full.is_empty() && simulate_end_pending_wrap(&full, cols, width_model) {
            return full;
        }
    }
    let bce_extra = bg_sgr.len() + "\x1b[K".len();
    let bce_empty_len = bce_extra + "\x1b[0m".len();
    let ell_row = if cols <= 1 {
        format!("{bg_sgr}…\x1b[0m")
    } else {
        format!("{bg_sgr}…\x1b[K\x1b[0m")
    };
    if max_bytes < bce_empty_len {
        // Cannot paint a valid `#2A2B2E` row inside `max_bytes`; omit cleanly
        // rather than emitting unpainted text (`HS-ACP-011` / `ACP-V13`).
        return String::new();
    }
    if max_bytes < ell_row.len() {
        let mut out = String::with_capacity(bce_empty_len);
        out.push_str(bg_sgr);
        out.push_str("\x1b[K\x1b[0m");
        return out;
    }
    let body_budget = max_bytes.saturating_sub(bce_extra);
    let body = bound_styled_emit(line, body_budget, styling);
    if body.is_empty() && !line.is_empty() {
        // `bound_styled_emit`'s 14-byte closure+ellipsis reserve rejected a tight
        // budget (e.g. `max_bytes == 26`), but the explicit painted ellipsis row
        // fits strictly within `max_bytes` (`ACP-V13` R3 P2-6).
        return ell_row;
    }
    let truncated = body != line;
    let ends_pending = simulate_end_pending_wrap(&body, cols, width_model);
    if truncated {
        if let Some(prefix) = body.strip_suffix("…\x1b]8;;\x1b\\\x1b[0m") {
            let mut out = String::with_capacity(body.len() + bce_extra);
            out.push_str(prefix);
            out.push_str(bg_sgr);
            out.push_str("…\x1b]8;;\x1b\\");
            if !ends_pending {
                out.push_str("\x1b[K");
            }
            out.push_str("\x1b[0m");
            return out;
        }
        if let Some(prefix) = body.strip_suffix("…\x1b[0m") {
            let mut out = String::with_capacity(body.len() + bce_extra);
            out.push_str(prefix);
            out.push_str(bg_sgr);
            out.push('…');
            if !ends_pending {
                out.push_str("\x1b[K");
            }
            out.push_str("\x1b[0m");
            return out;
        }
    }
    if ends_pending {
        return body;
    }
    if let Some(prefix) = body.strip_suffix("\x1b[0m") {
        let mut out = String::with_capacity(body.len() + bce_extra);
        out.push_str(prefix);
        out.push_str(bg_sgr);
        out.push_str("\x1b[K\x1b[0m");
        out
    } else if body.len() + bce_empty_len <= max_bytes {
        let mut out = String::with_capacity(body.len() + bce_empty_len);
        out.push_str(&body);
        out.push_str(bg_sgr);
        out.push_str("\x1b[K\x1b[0m");
        out
    } else {
        ell_row
    }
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

fn render_markdown_logical_line(line: &AssistantLine, theme: &UiTheme, p: ColorProfile) -> String {
    // Unknown-context / markdown-disabled lines (e.g. post-lag when fence state
    // is uncertain) MUST emit verbatim without synthetic indentation (`ACP-V13`).
    if line.markdown_disabled {
        return line.text.clone();
    }
    let is_ag_dark = theme.preset == UiPreset::AntigravityDark;
    // Preserve baseline no-color geometry under `ColorProfile::None` (`ACP-V13`).
    let body_indent = if is_ag_dark && p.emits_styling() {
        "  "
    } else {
        ""
    };
    let t = &theme.tokens;
    let rst = sgr_reset(p);
    let ascii = matches!(theme.glyph_set, GlyphSet::Ascii);
    let trimmed = line.text.trim_start();
    if is_markdown_fence_line(&line.text) {
        let lang = trimmed.trim_start_matches('`').trim();
        let bar = if ascii { "---" } else { "───" };
        let label = if lang.is_empty() {
            bar.to_owned()
        } else {
            format!("{bar} {lang} {bar}")
        };
        return format!("{body_indent}{}{label}{rst}", t.thought.sgr(p));
    }
    if line.in_code_fence {
        // Inside fenced code block: ZERO Markdown inline parsing, ZERO OSC 8,
        // ZERO left indent, ZERO synthetic line breaks so every script copies
        // byte-identically!
        return format!("{}{}{rst}", t.code_block.sgr(p), line.text);
    }
    if line.text.is_empty() {
        return String::new();
    }

    let allow_osc8 = p.emits_styling() && !line.osc8_disabled;

    // Horizontal rule
    if matches!(trimmed, "---" | "***" | "___") {
        let hr = if ascii {
            "--------------------"
        } else {
            "────────────────────"
        };
        return format!("{body_indent}{}{hr}{rst}", t.hairline.sgr(p));
    }

    // Headings (`# `, `## `, `### `)
    for hashes in ["### ", "## ", "# "] {
        if let Some(rest) = trimmed.strip_prefix(hashes) {
            let head_sgr = t.heading.sgr(p);
            let body = render_markdown_inline(rest, theme, p, allow_osc8, &head_sgr);
            return format!("{body_indent}{head_sgr}{body}{rst}");
        }
    }

    // Blockquotes (`> `)
    if let Some(rest) = trimmed.strip_prefix("> ") {
        let indent = &line.text[..line.text.len().saturating_sub(trimmed.len())];
        let th_sgr = t.thought.sgr(p);
        let body = render_markdown_inline(rest, theme, p, allow_osc8, &th_sgr);
        let qbar = if ascii { "| " } else { "│ " };
        return format!("{body_indent}{indent}{}{qbar}{th_sgr}{body}{rst}", t.hairline.sgr(p));
    }

    // Bullet lists (`- ` or `* `)
    if let Some(rest) = trimmed.strip_prefix("- ").or_else(|| trimmed.strip_prefix("* ")) {
        let indent = &line.text[..line.text.len().saturating_sub(trimmed.len())];
        let base_sgr = t.assistant_text.sgr(p);
        let body = render_markdown_inline(rest, theme, p, allow_osc8, &base_sgr);
        let bullet = if ascii { "-" } else { "•" };
        if is_ag_dark {
            return format!("{body_indent}{indent}{base_sgr}{bullet} {body}{rst}");
        }
        return format!(
            "{indent}{}{bullet}{rst} {base_sgr}{body}{rst}",
            t.external_badge.sgr(p)
        );
    }

    let base_sgr = t.assistant_text.sgr(p);
    let body = render_markdown_inline(&line.text, theme, p, allow_osc8, &base_sgr);
    if base_sgr.is_empty() {
        format!("{body_indent}{body}")
    } else {
        format!("{body_indent}{base_sgr}{body}{rst}")
    }
}

fn render_markdown_inline(
    text: &str,
    theme: &UiTheme,
    p: ColorProfile,
    allow_osc8: bool,
    base_sgr: &str,
) -> String {
    let t = &theme.tokens;
    let rst = sgr_reset(p);
    let ag_dark_bold = if p.emits_styling() && theme.preset == UiPreset::AntigravityDark {
        Some(StyleSpec::fg(0xFF, 0xFF, 0xFF).bold().sgr(p))
    } else {
        None
    };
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
            out.push_str(&t.code_inline.sgr(p));
            out.push(' ');
            out.push_str(code_body);
            out.push(' ');
            out.push_str(rst);
            if !base_sgr.is_empty() {
                out.push_str(base_sgr);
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
            if let Some(ref bright) = ag_dark_bold {
                out.push_str(bright);
                out.push_str(bold_body);
                out.push_str(rst);
                if !base_sgr.is_empty() {
                    out.push_str(base_sgr);
                }
            } else if p.emits_styling() {
                out.push_str("\x1b[1m");
                out.push_str(bold_body);
                out.push_str("\x1b[22m");
            } else {
                out.push_str(bold_body);
            }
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
                    out.push_str(&t.link.sgr(p));
                    out.push_str(label);
                    out.push_str(rst);
                    out.push_str("\x1b]8;;\x1b\\");
                    if !base_sgr.is_empty() {
                        out.push_str(base_sgr);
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

fn classify_tool_presentation(
    kind: &str,
    status: &str,
    tokens: &crate::ui_theme::UiTokens,
) -> (StyleSpec, &'static str) {
    let st = status.to_ascii_lowercase();
    let k = kind.to_ascii_lowercase();
    let failed = matches!(st.as_str(), "failed" | "error" | "denied" | "cancelled");
    if failed {
        return (
            tokens.tool_err,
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
        (tokens.tool_ok, verb)
    } else {
        let verb = match k.as_str() {
            "read" => "Reading",
            "search" => "Searching",
            "edit" | "delete" | "move" => "Editing",
            "fetch" => "Fetching",
            _ => "Running",
        };
        (tokens.tool_running, verb)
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

/// Interactive `curator-host attach` driver for `interactive_backend = "acp"`
/// (`HS-ACP-008`, `HS-ACP-009`, `DIR-259`, `DIR-264`).
pub async fn attach_acp(
    client: &ControlClient,
    execution: &str,
    chord: &str,
    osc_mode: Osc7501Mode,
    ui: UiThemeResolution,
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
        .with_width_model(crate::term_width::TermWidthModel::detect())
        .with_ui_theme(ui.theme)
        .with_initial_warning(ui.warning)
        .with_acp_v2(acp_v2);
    state.set_terminal_size(rows, cols);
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

    let (writer, reader) = stream.into_split();
    let spawn_usage_fetch = |req_id: u64| {
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let handle = tokio::spawn(async move { (req_id, fetch_runtime_usage(cancel_rx).await) });
        (cancel_tx, handle)
    };
    let (outcome, pending_usage_cleanup) = run_attach_session_loop(
        &mut state,
        &mut detach,
        writer,
        reader,
        &mut input_rx,
        &mut rows,
        &mut cols,
        sync_wrap,
        &mut sigwinch,
        &mut sigterm,
        &mut sighup,
        &mut sigint,
        output,
        spawn_usage_fetch,
    )
    .await;

    drop(input_reader);
    drop(_raw);
    osc.clear_now();
    await_usage_task_cleanup(pending_usage_cleanup).await;
    eprintln!("{}", format_attach_disconnect(execution, &outcome));
    outcome.map(|_| ())
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn format_attachment_size_compact(byte_len: u32) -> String {
    if byte_len >= 1024 * 1024 {
        format!("{:.1} MB", f64::from(byte_len) / (1024.0 * 1024.0))
    } else if byte_len >= 1024 {
        format!("{} KB", (byte_len + 512) / 1024)
    } else {
        format!("{byte_len} B")
    }
}

fn format_composer_attachments_pill(
    attachments: &[StagedLocalImage],
    loading_more: bool,
    ascii: bool,
) -> String {
    let arrow = if ascii { ">" } else { "▸" };
    let icon = if ascii { "[img]" } else { "📎" };
    let n = attachments.len();
    let noun = if n == 1 { "image" } else { "images" };
    let parts: Vec<String> = attachments
        .iter()
        .map(|img| {
            format!(
                "{} ({})",
                img.name,
                format_attachment_size_compact(img.byte_len)
            )
        })
        .collect();
    let tail = if loading_more {
        if ascii {
            " + loading..."
        } else {
            " + loading…"
        }
    } else {
        "  [Esc / /detach]"
    };
    format!("{arrow} {icon} {n} {noun}: {}{tail}", parts.join(", "))
}

fn format_transcript_attachments_summary(
    attachments: &[AcpAttachmentSummary],
    ascii: bool,
) -> String {
    let arrow = if ascii { ">" } else { "▸" };
    let icon = if ascii { "[img]" } else { "📎" };
    let n = attachments.len();
    let noun = if n == 1 { "image" } else { "images" };
    let parts: Vec<String> = attachments
        .iter()
        .map(|a| format!("{} {}", a.name, format_attachment_size_compact(a.byte_len)))
        .collect();
    format!("{arrow} {icon} {n} {noun} attached ({})", parts.join(", "))
}

const CLIENT_FRAME_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const CLIENT_DATA_QUEUE_CAP: usize = 16;
const CLIENT_CTRL_QUEUE_CAP: usize = 8;

/// Cancellation-safe two-lane client frame writer task (`HS-ACP-013`).
///
/// Control frames (`detach`, `cancel`, `resize`) preempt queued data frames
/// (`prompt`, `media_*`, `set_model`, `promote_queued`). Every socket write is
/// bounded by `2s`, non-control enqueue uses non-blocking `try_send` so the
/// TUI `select!` loop never stalls on a backpressured daemon, and local detach
/// waits at most `wait_ms` (`250ms`) before aborting a wedged writer task.
struct ClientFrameWriter {
    ctrl_tx: tokio::sync::mpsc::Sender<AttachFrame>,
    data_tx: tokio::sync::mpsc::Sender<AttachFrame>,
    err_rx: tokio::sync::oneshot::Receiver<CliError>,
    detach_done_rx: Option<tokio::sync::oneshot::Receiver<()>>,
    task: tokio::task::JoinHandle<()>,
}

enum EnqueueOutcome {
    Queued,
    Saturated,
    Closed,
}

impl ClientFrameWriter {
    fn spawn(mut writer: sanctuary_transport::AttachClientWriter) -> Self {
        let (ctrl_tx, mut ctrl_rx) = tokio::sync::mpsc::channel::<AttachFrame>(CLIENT_CTRL_QUEUE_CAP);
        let (data_tx, mut data_rx) = tokio::sync::mpsc::channel::<AttachFrame>(CLIENT_DATA_QUEUE_CAP);
        let (err_tx, err_rx) = tokio::sync::oneshot::channel::<CliError>();
        let (detach_done_tx, detach_done_rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let mut detach_done = Some(detach_done_tx);
            loop {
                let next_frame = tokio::select! {
                    biased;
                    ctrl = ctrl_rx.recv() => match ctrl {
                        Some(frame) => Some((frame, true)),
                        None => data_rx.recv().await.map(|frame| (frame, false)),
                    },
                    data = data_rx.recv() => match data {
                        Some(frame) => Some((frame, false)),
                        None => ctrl_rx.recv().await.map(|frame| (frame, true)),
                    },
                };
                let Some((frame, _is_ctrl)) = next_frame else {
                    break;
                };
                let is_detach = frame.kind == "detach";
                match tokio::time::timeout(CLIENT_FRAME_WRITE_TIMEOUT, writer.send_frame(&frame))
                    .await
                {
                    Ok(Ok(())) => {
                        if is_detach {
                            if let Some(tx) = detach_done.take() {
                                let _ = tx.send(());
                            }
                            break;
                        }
                    }
                    Ok(Err(err)) => {
                        if is_detach {
                            if let Some(tx) = detach_done.take() {
                                let _ = tx.send(());
                            }
                        } else {
                            let _ = err_tx.send(err.into());
                        }
                        break;
                    }
                    Err(_) => {
                        if is_detach {
                            if let Some(tx) = detach_done.take() {
                                let _ = tx.send(());
                            }
                        } else {
                            let _ = err_tx.send(CliError::runtime("attach_write_timeout"));
                        }
                        break;
                    }
                }
            }
        });
        Self {
            ctrl_tx,
            data_tx,
            err_rx,
            detach_done_rx: Some(detach_done_rx),
            task,
        }
    }

    fn try_send_frame(&self, frame: AttachFrame) -> EnqueueOutcome {
        let is_ctrl = matches!(frame.kind.as_str(), "detach" | "cancel" | "resize");
        let res = if is_ctrl {
            self.ctrl_tx.try_send(frame)
        } else {
            self.data_tx.try_send(frame)
        };
        match res {
            Ok(()) => EnqueueOutcome::Queued,
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => EnqueueOutcome::Saturated,
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => EnqueueOutcome::Closed,
        }
    }

    async fn detach_and_abort(
        mut self,
        abort_frames: Vec<AttachFrame>,
        reader: &mut sanctuary_transport::AttachClientReader,
        wait_ms: u64,
    ) {
        for af in abort_frames {
            let _ = self.data_tx.try_send(af);
        }
        let detach_frame = AttachFrame {
            kind: "detach".to_owned(),
            ..AttachFrame::default()
        };
        let sent_detach = self.ctrl_tx.try_send(detach_frame).is_ok();
        if sent_detach && let Some(done_rx) = self.detach_done_rx.take() {
            let total_deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
            if tokio::time::timeout_at(total_deadline, done_rx).await.is_ok() {
                let _ = tokio::time::timeout_at(total_deadline, reader.recv_frame()).await;
            }
        }
        self.task.abort();
    }

    fn abort(self) {
        self.task.abort();
    }
}

fn dispatch_tui_actions(
    state: &mut AcpTuiState,
    actions: Vec<TuiAction>,
    detached: bool,
    frame_writer: &ClientFrameWriter,
    usage_task: &mut Option<UsageFetchTask>,
    image_loader: &mut LocalImageLoader,
    spawn_usage_fetch: &mut impl FnMut(u64) -> UsageFetchTask,
) -> std::result::Result<(), CliError> {
    for action in actions {
        match action {
            TuiAction::SendFrame(af) => {
                let kind = af.kind.clone();
                match frame_writer.try_send_frame(af) {
                    EnqueueOutcome::Queued => {}
                    EnqueueOutcome::Saturated => {
                        if state.on_send_saturated(&kind) {
                            return Err(CliError::runtime("attach_write_queue_saturated"));
                        }
                    }
                    EnqueueOutcome::Closed => {
                        return Err(CliError::runtime("attach_writer_closed"));
                    }
                }
            }
            TuiAction::FetchRuntimeUsage { req_id } => {
                if !detached && usage_task.is_none() {
                    *usage_task = Some(spawn_usage_fetch(req_id));
                }
            }
            TuiAction::LoadLocalImage {
                load_gen,
                path,
                max_remaining_bytes,
            } => {
                if !detached
                    && let Err(err) = image_loader.start(
                        load_gen,
                        path,
                        max_remaining_bytes,
                        LOCAL_IMAGE_LOAD_TIMEOUT,
                    )
                {
                    state.apply_local_image_loaded(load_gen, Err(err));
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_attach_session_loop<F, S>(
    state: &mut AcpTuiState,
    detach: &mut DetachFilter,
    writer: sanctuary_transport::AttachClientWriter,
    mut reader: sanctuary_transport::AttachClientReader,
    input_rx: &mut tokio::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
    rows: &mut u16,
    cols: &mut u16,
    sync_wrap: bool,
    sigwinch: &mut tokio::signal::unix::Signal,
    sigterm: &mut tokio::signal::unix::Signal,
    sighup: &mut tokio::signal::unix::Signal,
    sigint: &mut tokio::signal::unix::Signal,
    mut emit_output: F,
    mut spawn_usage_fetch: S,
) -> (Result<AttachExitReason>, Option<UsageCleanupHandle>)
where
    F: FnMut(&[u8]) -> Result<()>,
    S: FnMut(u64) -> UsageFetchTask,
{
    let mut anim_interval = tokio::time::interval(Duration::from_millis(120));
    anim_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut thought_tick_mod: u8 = 0;
    let mut esc_deadline: Option<tokio::time::Instant> = None;
    let mut usage_task: Option<UsageFetchTask> = None;
    let mut pending_usage_cleanup: Option<UsageCleanupHandle> = None;
    let mut image_loader = LocalImageLoader::new();
    let mut frame_writer = Some(ClientFrameWriter::spawn(writer));

    let outcome: Result<AttachExitReason> = 'attach: loop {
        let anim_active = state.has_active_turn() || state.has_active_thought();
        let loader_active = image_loader.is_active();
        let loader_deadline = image_loader.deadline();
        tokio::select! {
            _ = anim_interval.tick(), if anim_active => {
                if state.has_active_turn() {
                    state.tick_spinner();
                }
                thought_tick_mod = thought_tick_mod.wrapping_add(1);
                if state.has_active_thought() && thought_tick_mod.is_multiple_of(2) {
                    state.bump_thought_tick();
                }
                if emit_output(&state.render_optimal(*rows, *cols, sync_wrap)).is_err() {
                    state.invalidate_render_cache();
                }
            }
            writer_err = async {
                match frame_writer.as_mut() {
                    Some(fw) => (&mut fw.err_rx).await,
                    None => std::future::pending().await,
                }
            }, if frame_writer.is_some() => {
                if let Ok(err) = writer_err {
                    break 'attach Err(err);
                }
                break 'attach Err(CliError::runtime("attach_writer_closed"));
            }
            (load_gen, load_res) = image_loader.recv(), if loader_active => {
                state.apply_local_image_loaded(load_gen, load_res);
                if emit_output(&state.render_optimal(*rows, *cols, sync_wrap)).is_err() {
                    state.invalidate_render_cache();
                }
            }
            () = async {
                match loader_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            }, if loader_deadline.is_some() => {
                if let Some(load_gen) = image_loader.expire_timeout() {
                    state.apply_local_image_timeout(load_gen);
                    if emit_output(&state.render_optimal(*rows, *cols, sync_wrap)).is_err() {
                        state.invalidate_render_cache();
                    }
                }
            }
            usage_res = async {
                match usage_task.as_mut() {
                    Some((_, handle)) => handle.await,
                    None => std::future::pending().await,
                }
            }, if usage_task.is_some() => {
                usage_task = None;
                if let Ok((req_id, outcome)) = usage_res
                    && let Some(TuiAction::FetchRuntimeUsage { req_id: next_req }) =
                        state.apply_runtime_usage_result(req_id, outcome)
                {
                    usage_task = Some(spawn_usage_fetch(next_req));
                }
                if emit_output(&state.render_optimal(*rows, *cols, sync_wrap)).is_err() {
                    state.invalidate_render_cache();
                }
            }
            () = async {
                match esc_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            }, if esc_deadline.is_some() => {
                esc_deadline = None;
                let (actions, detached) = state.flush_standalone_esc_timeout(Some(detach));
                if detached && pending_usage_cleanup.is_none() {
                    pending_usage_cleanup = begin_usage_task_cancel(usage_task.take());
                }
                if let Some(fw) = frame_writer.as_ref()
                    && let Err(err) = dispatch_tui_actions(
                        state,
                        actions,
                        detached,
                        fw,
                        &mut usage_task,
                        &mut image_loader,
                        &mut spawn_usage_fetch,
                    )
                {
                    break 'attach Err(err);
                }
                if emit_output(&state.render_optimal(*rows, *cols, sync_wrap)).is_err() {
                    state.invalidate_render_cache();
                }
                if detached {
                    if let Some(fw) = frame_writer.take() {
                        let aborts = state.take_abort_frames_for_detach();
                        fw.detach_and_abort(aborts, &mut reader, 250).await;
                    }
                    break Ok(AttachExitReason::Detached);
                }
            }
            frame = reader.recv_frame() => match frame {
                Ok(Some(f)) => match f.kind.as_str() {
                    "acp_event" => {
                        if let Ok(ev) = serde_json::from_slice::<AcpAttachEvent>(&f.data) {
                            let ev_actions = state.apply_event_with_actions(
                                ev,
                                Instant::now(),
                                current_unix_secs(),
                            );
                            if !ev_actions.is_empty()
                                && let Some(fw) = frame_writer.as_ref()
                                && let Err(err) = dispatch_tui_actions(
                                    state,
                                    ev_actions,
                                    false,
                                    fw,
                                    &mut usage_task,
                                    &mut image_loader,
                                    &mut spawn_usage_fetch,
                                )
                            {
                                break 'attach Err(err);
                            }
                            if emit_output(&state.render_optimal(*rows, *cols, sync_wrap)).is_err() {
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
                    // Signal usage cancellation IMMEDIATELY on local stdin EOF
                    // before flushing frames or awaiting the peer handshake!
                    if pending_usage_cleanup.is_none() {
                        pending_usage_cleanup = begin_usage_task_cancel(usage_task.take());
                    }
                    let (actions, _) = state.flush_eof_with_detach(detach);
                    if let Some(fw) = frame_writer.as_ref() {
                        for action in actions {
                            if let TuiAction::SendFrame(af) = action {
                                let _ = fw.try_send_frame(af);
                            }
                        }
                    }
                    if let Some(fw) = frame_writer.take() {
                        let aborts = state.take_abort_frames_for_detach();
                        fw.detach_and_abort(aborts, &mut reader, 200).await;
                    }
                    break Ok(AttachExitReason::Detached);
                }
                Some(Err(err)) => break Err(err.into()),
                Some(Ok(bytes)) => {
                    let (actions, detached) = state.feed_input_with_detach(&bytes, detach);
                    // Signal usage cancellation IMMEDIATELY upon detecting local
                    // detach BEFORE awaiting peer writes or rendering, and
                    // suppress new usage/image fetch spawns in the detaching chunk!
                    if detached && pending_usage_cleanup.is_none() {
                        pending_usage_cleanup = begin_usage_task_cancel(usage_task.take());
                    }
                    esc_deadline = if state.has_pending_esc() {
                        Some(tokio::time::Instant::now() + Duration::from_millis(40))
                    } else {
                        None
                    };
                    if let Some(fw) = frame_writer.as_ref()
                        && let Err(err) = dispatch_tui_actions(
                            state,
                            actions,
                            detached,
                            fw,
                            &mut usage_task,
                            &mut image_loader,
                            &mut spawn_usage_fetch,
                        )
                    {
                        break 'attach Err(err);
                    }
                    if emit_output(&state.render_optimal(*rows, *cols, sync_wrap)).is_err() {
                        state.invalidate_render_cache();
                    }
                    if detached {
                        if let Some(fw) = frame_writer.take() {
                            let aborts = state.take_abort_frames_for_detach();
                            fw.detach_and_abort(aborts, &mut reader, 250).await;
                        }
                        break Ok(AttachExitReason::Detached);
                    }
                }
            },
            _ = sigwinch.recv() => {
                let (new_rows, new_cols) = size();
                if (new_rows, new_cols) != (*rows, *cols) {
                    *rows = new_rows;
                    *cols = new_cols;
                    state.set_terminal_size(*rows, *cols);
                    state.invalidate_render_cache();
                    if let Some(fw) = frame_writer.as_ref() {
                        let _ = fw.try_send_frame(AttachFrame {
                            kind: "resize".to_owned(),
                            rows: *rows,
                            cols: *cols,
                            ..AttachFrame::default()
                        });
                    }
                    if emit_output(&state.render_optimal(*rows, *cols, sync_wrap)).is_err() {
                        state.invalidate_render_cache();
                    }
                }
            }
            _ = sigterm.recv() => break Ok(AttachExitReason::Signal("SIGTERM")),
            _ = sighup.recv() => break Ok(AttachExitReason::Signal("SIGHUP")),
            _ = sigint.recv() => break Ok(AttachExitReason::Signal("SIGINT")),
        }
    };

    if let Some(fw) = frame_writer.take() {
        fw.abort();
    }
    // Ensure any active usage fetch is cancelled immediately on any remaining
    // exit path (signals, remote exit, stream errors), returning full cleanup
    // ownership so caller awaits teardown after restoring TTY state (`HS-ACP-012`).
    if pending_usage_cleanup.is_none() {
        pending_usage_cleanup = begin_usage_task_cancel(usage_task.take());
    }
    (outcome, pending_usage_cleanup)
}

type UsageCleanupHandle = tokio::task::JoinHandle<(u64, RuntimeUsageOutcome)>;
type UsageFetchTask = (watch::Sender<bool>, UsageCleanupHandle);

fn begin_usage_task_cancel(task: Option<UsageFetchTask>) -> Option<UsageCleanupHandle> {
    task.map(|(cancel_tx, handle)| {
        let _ = cancel_tx.send_replace(true);
        handle
    })
}

#[cfg(test)]
async fn initiate_local_detach_with_cancel(
    writer: &mut sanctuary_transport::AttachClientWriter,
    reader: &mut sanctuary_transport::AttachClientReader,
    usage_task: &mut Option<UsageFetchTask>,
    pending_cleanup: &mut Option<UsageCleanupHandle>,
    wait_ms: u64,
) {
    if pending_cleanup.is_none() {
        *pending_cleanup = begin_usage_task_cancel(usage_task.take());
    }
    let _ = writer
        .send_frame(&AttachFrame {
            kind: "detach".to_owned(),
            ..AttachFrame::default()
        })
        .await;
    let _ = tokio::time::timeout(Duration::from_millis(wait_ms), reader.recv_frame()).await;
}

async fn await_usage_task_cleanup(handle: Option<UsageCleanupHandle>) {
    if let Some(handle) = handle {
        let _ = handle.await;
    }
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
        width_fn: fn(char) -> usize,
        cells: Vec<Vec<char>>,
        cell_bgs: Vec<Vec<Option<String>>>,
        cur_bg: Option<String>,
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
            Self::with_width_fn(rows, cols, display_width_char)
        }

        fn with_width_fn(rows: usize, cols: usize, width_fn: fn(char) -> usize) -> Self {
            Self {
                rows,
                cols,
                width_fn,
                cells: vec![vec![' '; cols]; rows],
                cell_bgs: vec![vec![None; cols]; rows],
                cur_bg: None,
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
                        self.cell_bgs[r].fill(self.cur_bg.clone());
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
                                self.cell_bgs[self.row][start..].fill(self.cur_bg.clone());
                            }
                            2 => {
                                self.cells[self.row].fill(' ');
                                self.cell_bgs[self.row].fill(self.cur_bg.clone());
                                self.soft_wrapped[self.row] = false;
                            }
                            _ => {}
                        }
                    }
                }
                b'm' => {
                    if params.is_empty() || params == "0" {
                        self.cur_bg = None;
                    } else {
                        let nums: Vec<usize> = params
                            .split(';')
                            .filter_map(|p| p.parse::<usize>().ok())
                            .collect();
                        let mut idx = 0usize;
                        while idx < nums.len() {
                            match nums[idx] {
                                0 | 49 => {
                                    self.cur_bg = None;
                                    idx += 1;
                                }
                                48 => {
                                    if nums.get(idx + 1) == Some(&2) && idx + 4 < nums.len() {
                                        self.cur_bg = Some(format!(
                                            "rgb({},{},{})",
                                            nums[idx + 2],
                                            nums[idx + 3],
                                            nums[idx + 4]
                                        ));
                                        idx += 5;
                                    } else if nums.get(idx + 1) == Some(&5) && idx + 2 < nums.len()
                                    {
                                        self.cur_bg = Some(format!("256({})", nums[idx + 2]));
                                        idx += 3;
                                    } else {
                                        idx += 1;
                                    }
                                }
                                40..=47 | 100..=107 => {
                                    self.cur_bg = Some(format!("16({})", nums[idx]));
                                    idx += 1;
                                }
                                38 => {
                                    if nums.get(idx + 1) == Some(&2) {
                                        idx += 5;
                                    } else if nums.get(idx + 1) == Some(&5) {
                                        idx += 3;
                                    } else {
                                        idx += 1;
                                    }
                                }
                                _ => idx += 1,
                            }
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
                    self.cell_bgs[r] = self.cell_bgs[r + 1].clone();
                    self.soft_wrapped[r] = self.soft_wrapped[r + 1];
                }
                self.cells[self.bottom_margin] = vec![' '; self.cols];
                self.cell_bgs[self.bottom_margin] = vec![None; self.cols];
                self.soft_wrapped[self.bottom_margin] = false;
            } else if self.row + 1 < self.rows {
                self.row += 1;
            }
        }

        fn put_char(&mut self, ch: char) {
            let w = (self.width_fn)(ch);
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
                self.cell_bgs[self.row][self.col] = self.cur_bg.clone();
                if w == 2 && self.col + 1 < self.cols {
                    self.cells[self.row][self.col + 1] = '\0';
                    self.cell_bgs[self.row][self.col + 1] = self.cur_bg.clone();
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
                attachments: Vec::new(),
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
        let idx = index_visual_rows(&wide_line, 20, crate::term_width::TermWidthModel::Unicode16);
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
            attachments: Vec::new(),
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
            attachments: Vec::new(),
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
                attachments: Vec::new(),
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

        // `/usage` runs locally without sending a prompt frame and triggers async runtime quota fetch!
        let usage_actions = tui.feed_input(b"/usage\r");
        assert_eq!(usage_actions.len(), 1);
        assert!(matches!(usage_actions[0], TuiAction::FetchRuntimeUsage { req_id: 1 }));
        let after_usage = String::from_utf8(tui.render(24, 100, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(after_usage.contains("model=model-alpha"));
        assert!(after_usage.contains("in:100 cached:40 out:25"));
        assert!(after_usage.contains("72% remaining"));
        assert!(after_usage.contains("fetching live provider quotas"));

        // `/model` opens interactive selector; Down + Enter emits `set_model` frame for `model-beta`!
        let open_actions = tui.feed_input(b"/model\r");
        assert!(open_actions.is_empty());
        let sel_actions = tui.feed_input(b"\x1b[B\r");
        assert_eq!(sel_actions.len(), 1);
        let TuiAction::SendFrame(mf) = &sel_actions[0] else {
            return Err(CliError::runtime("expected SendFrame"));
        };
        assert_eq!(mf.kind, "set_model");
        let parsed: AcpSetModelSubmit = serde_json::from_slice(&mf.data)?;
        assert_eq!(parsed.model_id, "model-beta");

        // `/` autocomplete popup shows backend `/compact` command and Tab completes it!
        let _ = tui.feed_input(b"/com\t");
        assert_eq!(tui.draft(), "/compact");
        let compact_actions = tui.feed_input(b"\r");
        assert_eq!(compact_actions.len(), 1);
        let TuiAction::SendFrame(cf) = &compact_actions[0] else {
            return Err(CliError::runtime("expected SendFrame"));
        };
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
            attachments: Vec::new(),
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
        let TuiAction::SendFrame(frame) = &actions[0] else {
            return Err(CliError::runtime("expected SendFrame"));
        };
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
        let TuiAction::SendFrame(frame) = &actions[0] else {
            return Err(CliError::runtime("expected SendFrame"));
        };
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
            media_ids: Vec::new(),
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
            attachments: Vec::new(),
        });
        tui.apply_event(AcpAttachEvent::TurnStart {
            seq: 2,
            turn_id: "t-2-1".into(),
            source: "ingress:chat:bridge".into(),
            text: "c2VjcmV0\x07 world\nline2".into(),
            continuation: true,
            attachments: Vec::new(),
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
            attachments: Vec::new(),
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
            attachments: Vec::new(),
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
            attachments: Vec::new(),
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
            attachments: Vec::new(),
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
            attachments: Vec::new(),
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
            attachments: Vec::new(),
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
        tall.thoughts_expanded = true;
        tall.apply_event(AcpAttachEvent::TurnStart {
            seq: 1,
            turn_id: "t-tall".into(),
            source: "human".into(),
            text: "hi".into(),
            continuation: false,
            attachments: Vec::new(),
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

    #[test]
    fn dir264_composer_visual_layout_inverse_map_and_multiline_navigation() -> Result<()> {
        // 1. Canonical rightmost tie-break inverse cursor map (Gate-1 R3 P1!):
        //    (a) `a\u{202E}b`: raw bytes 1 and 4 both map to col 1 -> tie-break MUST select 4!
        let bidi = "a\u{202E}b";
        let lay_bidi = build_draft_visual_layout(bidi, 0, 20);
        assert_eq!(lay_bidi.cursor_byte_for_visual_pos(0, 0), 0);
        assert_eq!(lay_bidi.cursor_byte_for_visual_pos(0, 1), 4);
        assert_eq!(lay_bidi.cursor_byte_for_visual_pos(0, 2), 5);

        //    (b) Leading zero-width/bidi `\u{202E}ab`: col 0 tie-break MUST select byte 3!
        let lead = "\u{202E}ab";
        let lay_lead = build_draft_visual_layout(lead, 0, 20);
        assert_eq!(lay_lead.cursor_byte_for_visual_pos(0, 0), 3);

        //    (c) Combining mark `e\u{0301}x`: col 1 MUST select byte 3 (never splitting base+mark)!
        let comb = "e\u{0301}x";
        let lay_comb = build_draft_visual_layout(comb, 0, 20);
        assert_eq!(lay_comb.cursor_byte_for_visual_pos(0, 1), 3);

        //    (d) Stripped CSI escape `a\x1b[31mb`: col 1 MUST select byte 6 (after escape)!
        let esc = "a\x1b[31mb";
        let lay_esc = build_draft_visual_layout(esc, 0, 20);
        assert_eq!(lay_esc.cursor_byte_for_visual_pos(0, 1), 6);

        //    (e) Expanded 4-space tab `\tx` and wide CJK `aaa界` at exact last col!
        let tab_lay = build_draft_visual_layout("\tx", 0, 20);
        assert_eq!(tab_lay.cursor_byte_for_visual_pos(0, 0), 0);
        assert_eq!(tab_lay.cursor_byte_for_visual_pos(0, 3), 0);
        assert_eq!(tab_lay.cursor_byte_for_visual_pos(0, 4), 1);

        let cjk_lay = build_draft_visual_layout("aaa界", 3, 4);
        assert_eq!(cjk_lay.rows.len(), 2, "wide CJK at col 3 of 4 must wrap to row 1");
        assert_eq!(cjk_lay.cursor_row, 1);
        assert_eq!(cjk_lay.cursor_col, 0);

        //    (f) Exact-width pending wrap (`"abcd"` at width 4) creates trailing row for cursor at end!
        let exact = build_draft_visual_layout("abcd", 4, 4);
        assert_eq!(exact.rows.len(), 2);
        assert_eq!((exact.cursor_row, exact.cursor_col), (1, 0));
        // Moving up from row 1 with huge target_col never bounces back to byte 4!
        assert_eq!(exact.cursor_byte_for_visual_pos(0, 99), 3);

        //    (g) Gate-2 P1 #3 regression: combining mark & stripped CSI immediately
        //        before a soft-wrap seam MUST NEVER land inside the cluster or escape!
        let lay_comb_wrap = build_draft_visual_layout("ab\u{0301}界", 7, 3);
        assert_eq!(lay_comb_wrap.rows.len(), 2);
        assert_eq!(
            lay_comb_wrap.cursor_byte_for_visual_pos(0, 2),
            1,
            "must land before atomic `b\\u{{0301}}`, NEVER at byte 2 between base and combining mark"
        );
        let lay_csi_wrap = build_draft_visual_layout("ab\x1b[31m界", 10, 3);
        assert_eq!(lay_csi_wrap.rows.len(), 2);
        assert_eq!(
            lay_csi_wrap.cursor_byte_for_visual_pos(0, 2),
            1,
            "must land before atomic `b\\x1b[31m`, NEVER at byte 6 inside CSI sequence"
        );

        // 2. Multi-line Up/Down cursor navigation with `preferred_cursor_col` + Ctrl+J newline
        //    + 32 KiB draft cap + resize scroll clamping!
        let mut tui = AcpTuiState::new("seat-comp", "ctrl-] d");
        tui.set_terminal_size(24, 20);
        // Ctrl+J (`\n`) inserts literal newline instead of submitting!
        let acts = tui.feed_input(b"abcdef\nxy\n123456");
        assert!(acts.is_empty());
        assert_eq!(tui.draft(), "abcdef\nxy\n123456");
        // Cursor at end of line 2 (col 6); Up -> line 1 (short, col 2), Up -> line 0 (restores col 6!)
        let _ = tui.feed_input(b"\x1b[A");
        assert_eq!(tui.cursor(), 9, "Up to short line `xy` lands at end of `xy`");
        let _ = tui.feed_input(b"\x1b[A");
        assert_eq!(tui.cursor(), 6, "Second Up preserves preferred_cursor_col=6 onto `abcdef`");
        // Down -> back to end of `xy` -> Down -> back to col 6 of `123456`!
        let _ = tui.feed_input(b"\x1b[B\x1b[B");
        assert_eq!(tui.cursor(), tui.draft().len());

        // Resize scroll clamping: 15 lines in draft, render at rows=12 -> input_rows=4 -> scroll=11;
        // resize taller to rows=60 -> input_rows=10 (default max_input_rows) -> scroll clamps to 5;
        // Home (`Ctrl+A`) clamps back to 0!
        let mut tall_draft = AcpTuiState::new("seat-scroll-in", "ctrl-] d");
        let many = (0..15).map(|i| format!("L{i:02}")).collect::<Vec<_>>().join("\n");
        let _ = tall_draft.feed_input(format!("\x1b[200~{many}\x1b[201~").as_bytes());
        let _ = tall_draft.render_optimal(12, 40, false);
        assert_eq!(tall_draft.input_scroll_row, 11);
        tall_draft.set_terminal_size(60, 40);
        assert_eq!(tall_draft.input_scroll_row, 5);
        let _ = tall_draft.feed_input(&[0x01]);
        let _ = tall_draft.render_optimal(60, 40, false);
        assert_eq!(tall_draft.input_scroll_row, 0);

        // 32 KiB draft cap enforcement on typing and paste!
        let mut capped = AcpTuiState::new("seat-cap", "ctrl-] d");
        let big = "a".repeat(MAX_INTERACTIVE_QUEUE_BYTES + 100);
        let _ = capped.feed_input(format!("\x1b[200~{big}\x1b[201~").as_bytes());
        assert_eq!(capped.draft().len(), MAX_INTERACTIVE_QUEUE_BYTES);
        assert!(capped.local_warning().is_some());
        let _ = capped.feed_input(b"z");
        assert_eq!(capped.draft().len(), MAX_INTERACTIVE_QUEUE_BYTES);
        Ok(())
    }

    #[test]
    fn dir264_dynamic_dock_tasks_tray_spinner_queued_strip_alt_m_and_theme() -> Result<()> {
        use crate::ui_theme::{GlyphSet, ShowThoughts, UiPreset, UiTheme};

        let t0 = Instant::now();
        let mut tui = AcpTuiState::new("seat-dyn", "ctrl-] d");

        // 1. Dynamic composer (`1 -> 4 -> 1`) + Active Tasks Tray (`0 -> 1 -> 3 -> 7 (+K more) -> 0`)
        //    dynamically resize DECSTBM scroll region cleanly!
        let base_layout = tui.compute_layout(24, 80);
        assert_eq!(base_layout.input_rows, 1);
        assert_eq!(base_layout.tasks_rows(), 0);
        assert!(!base_layout.has_middle_rule);
        assert_eq!(base_layout.transcript_rows, 20);

        let _ = tui.feed_input(b"r1\nr2\nr3\nr4");
        let grown_layout = tui.compute_layout(24, 80);
        assert_eq!(grown_layout.input_rows, 4);
        assert_eq!(grown_layout.transcript_rows, 17);
        let f_grown = String::from_utf8(tui.render_optimal_at(24, 80, false, t0))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(f_grown.contains("\x1b[1;17r"));

        // Clear draft -> shrinks back to 1 input row (20 transcript rows)!
        let _ = tui.feed_input(&[0x15]);
        assert_eq!(tui.compute_layout(24, 80).input_rows, 1);

        // Start a turn + 7 running tools -> spinner + tasks tray (`max_task_rows=5` -> 5 visible + `+K more` -> 6 rows, or capped cleanly)!
        tui.apply_event_with_clock(
            AcpAttachEvent::TurnStart {
                seq: 1,
                turn_id: "t-dyn".into(),
                source: "human".into(),
                text: "build all".into(),
                continuation: false,
                attachments: Vec::new(),
            },
            t0,
            3_661, // 01:01:01 UTC
        );
        assert!(tui.has_active_turn());
        // Verify spinner progression: Loading -> Thinking -> RunningTool -> Responding!
        let s_load = String::from_utf8(tui.render_at(24, 80, false, t0 + Duration::from_secs(1)))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(s_load.contains("Loading") && s_load.contains("working") && s_load.contains("esc to cancel"));

        tui.apply_event_with_clock(
            AcpAttachEvent::ThoughtChunk {
                seq: 2,
                turn_id: "t-dyn".into(),
                text: "planning".into(),
            },
            t0 + Duration::from_secs(1),
            3_662,
        );
        let s_think = String::from_utf8(tui.render_at(24, 80, false, t0 + Duration::from_secs(2)))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(s_think.contains("Thinking"));

        for i in 1..=7u64 {
            tui.apply_event_with_clock(
                AcpAttachEvent::ToolCall {
                    seq: 2 + i,
                    turn_id: "t-dyn".into(),
                    tool_call_id: format!("tc-{i}"),
                    kind: "execute".into(),
                    title: format!("cargo check crate-{i}"),
                    status: "running".into(),
                    detail: String::new(),
                },
                t0 + Duration::from_secs(2),
                3_661 + i,
            );
        }
        assert_eq!(tui.active_task_count(), 7);
        let lay_tasks = tui.compute_layout(24, 80);
        assert!(lay_tasks.has_middle_rule);
        assert_eq!(lay_tasks.tasks_shown, 5);
        assert!(lay_tasks.has_tasks_overflow);
        assert_eq!(lay_tasks.tasks_rows(), 6, "5 displayed + 1 overflow row = 6");
        let f_tasks = String::from_utf8(tui.render_optimal_at(24, 80, false, t0 + Duration::from_secs(3)))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(f_tasks.contains("[01:01:02] cargo check crate-1"));
        assert!(f_tasks.contains("running"));
        assert!(f_tasks.contains("+2 more active tasks"));
        assert!(f_tasks.contains("7 tasks"));

        // Gate-2 P2 #5 regression: with exactly 6 tasks and `max_task_rows = 5`,
        // MUST show strictly 5 tasks + `+1 more active tasks (/tasks)`!
        tui.apply_event_with_clock(
            AcpAttachEvent::ToolCall {
                seq: 19,
                turn_id: "t-dyn".into(),
                tool_call_id: "tc-7".into(),
                kind: "execute".into(),
                title: "cargo check crate-7".into(),
                status: "completed".into(),
                detail: String::new(),
            },
            t0 + Duration::from_secs(3),
            3_669,
        );
        assert_eq!(tui.active_task_count(), 6);
        let f_six = String::from_utf8(tui.render_at(24, 80, false, t0 + Duration::from_secs(3)))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(f_six.contains("+1 more active tasks"), "6 tasks with max_task_rows=5 must emit +1 more: {f_six}");

        // Gate-2 P2 #4 regression: holding delivery fence during Busy turn MUST keep spinner & tasks!
        tui.apply_event_at(
            AcpAttachEvent::Status {
                seq: 19,
                input_state: WireInputState::Busy,
                queued: 0,
                acp_session_id: "s-1".into(),
                detail: "busy fence=held".into(),
                model: String::new(),
            },
            t0 + Duration::from_secs(3),
        );
        assert!(tui.has_active_turn(), "Held fence during active Busy turn must NOT clear spinner");
        assert_eq!(tui.active_task_count(), 6, "Held fence during active Busy turn must NOT clear tasks");

        // Dock-only spinner tick MUST NOT repaint the transcript region!
        let _ = tui.render_optimal_at(24, 80, false, t0 + Duration::from_secs(3));
        tui.tick_spinner();
        let tick_frame = String::from_utf8(tui.render_optimal_at(24, 80, false, t0 + Duration::from_secs(3)))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(
            !tick_frame.contains("\x1b[1;1H") && !tick_frame.contains("\x1b[2J"),
            "tick_spinner must take dock-only fast path without repainting transcript"
        );

        // `/tasks hide` collapses tray to 0 rows; `/tasks show` restores it!
        let _ = tui.feed_input(b"/tasks hide\r");
        assert_eq!(tui.compute_layout(24, 80).tasks_rows(), 0);
        let _ = tui.feed_input(b"/tasks show\r");
        assert_eq!(tui.compute_layout(24, 80).tasks_rows(), 6);

        // AssistantChunk -> Responding; TurnEnd -> clears spinner & tasks cleanly!
        tui.apply_event_with_clock(
            AcpAttachEvent::AssistantChunk {
                seq: 20,
                turn_id: "t-dyn".into(),
                text: "All done.".into(),
            },
            t0 + Duration::from_secs(4),
            3_670,
        );
        let s_resp = String::from_utf8(tui.render_at(24, 80, false, t0 + Duration::from_secs(4)))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(s_resp.contains("Responding"));
        tui.apply_event_with_clock(
            AcpAttachEvent::TurnEnd {
                seq: 21,
                turn_id: "t-dyn".into(),
                stop_reason: "end_turn".into(),
                error: String::new(),
            },
            t0 + Duration::from_secs(5),
            3_671,
        );
        assert!(!tui.has_active_turn());
        assert_eq!(tui.active_task_count(), 0);
        let s_idle = String::from_utf8(tui.render_at(24, 80, false, t0 + Duration::from_secs(5)))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(s_idle.contains("ready") && !s_idle.contains("esc to cancel"));

        // Reattach Busy recovery + Status(Unknown) clear!
        tui.apply_event_at(
            AcpAttachEvent::Status {
                seq: 22,
                input_state: WireInputState::Busy,
                queued: 0,
                acp_session_id: "s-1".into(),
                detail: "busy".into(),
                model: String::new(),
            },
            t0 + Duration::from_secs(6),
        );
        assert!(tui.has_active_turn(), "reattach Busy status must activate spinner");
        tui.apply_event_at(
            AcpAttachEvent::Status {
                seq: 23,
                input_state: WireInputState::Unknown,
                queued: 0,
                acp_session_id: "s-1".into(),
                detail: "unknown fence=unknown".into(),
                model: String::new(),
            },
            t0 + Duration::from_secs(7),
        );
        assert!(!tui.has_active_turn(), "Status(Unknown) must clear spinner");

        // 2. Queued-messages strip + stale-version rejection + `Capabilities`-gated `Alt+M`!
        let mut q_tui = AcpTuiState::new("seat-q", "ctrl-] d");
        q_tui.apply_event(AcpAttachEvent::QueueSnapshot {
            seq: 1,
            version: 5,
            total_queued: 4,
            items: vec![
                QueuedPromptPreview {
                    id: "e1".into(),
                    rev: 1,
                    source: "enqueue".into(),
                    preview: "ext one".into(),
                    urgent: false,
                },
                QueuedPromptPreview {
                    id: "e2".into(),
                    rev: 1,
                    source: "reminder:r1".into(),
                    preview: "ext two".into(),
                    urgent: false,
                },
                QueuedPromptPreview {
                    id: "e3".into(),
                    rev: 1,
                    source: "ingress:chat:1".into(),
                    preview: "ext three".into(),
                    urgent: false,
                },
            ],
            promotable_human_id: "h-4".into(),
            promotable_human_rev: 2,
        });
        // Stale snapshot (version 4 < 5) MUST be ignored!
        q_tui.apply_event(AcpAttachEvent::QueueSnapshot {
            seq: 2,
            version: 4,
            total_queued: 0,
            items: vec![],
            promotable_human_id: String::new(),
            promotable_human_rev: 0,
        });
        assert_eq!(q_tui.queued_total(), 4);

        // Before `Capabilities { supports_promote_queued: true }`, Alt+M MUST emit 0 frames + warning!
        let pre_cap_acts = q_tui.feed_input(b"\x1bm");
        assert!(pre_cap_acts.is_empty());
        assert!(q_tui.local_warning().is_some());

        // Advertise capability -> overflow row hints alt+m, and Alt+M sends `promote_queued` for `h-4`!
        q_tui.apply_event(AcpAttachEvent::Capabilities {
            seq: 3,
            supports_promote_queued: true,
            supports_image_attachments: false,
            agent_supports_images: false,
            max_image_bytes: 0,
            max_turn_images: 0,
            max_turn_image_bytes: 0,
        });
        let q_frame = String::from_utf8(q_tui.render(24, 100, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        let mut q_vt = VirtualTerm::new(24, 100);
        q_vt.feed(&q_frame);
        let q_screen = (0..24)
            .map(|r| q_vt.row_text(r))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(q_screen.contains("[enqueue] ext one"), "screen={q_screen}");
        assert!(q_screen.contains("+1 more queued"), "screen={q_screen}");
        assert!(q_screen.contains("alt+m"), "screen={q_screen}");

        let prm_acts = q_tui.feed_input(b"\x1bm");
        assert_eq!(prm_acts.len(), 1);
        let TuiAction::SendFrame(pf) = &prm_acts[0] else {
            return Err(CliError::runtime("expected SendFrame"));
        };
        assert_eq!(pf.kind, "promote_queued");
        let parsed_prm: AcpPromoteQueuedSubmit = serde_json::from_slice(&pf.data)?;
        assert_eq!(parsed_prm.item_id, "h-4");
        assert_eq!(parsed_prm.item_rev, 2);
        q_tui.apply_event(AcpAttachEvent::promote_ack(
            4,
            parsed_prm.req_id,
            true,
            "h-4",
            2,
            "ok",
            "promoted",
        ));
        assert!(q_tui.local_warning().is_none());

        // 3. Standalone `Esc` cancel arbitration vs `DetachFilter` (`ctrl-[ [`)!
        let mut esc_busy = AcpTuiState::new("seat-esc", "ctrl-] d");
        let mut det_norm = DetachFilter::new("ctrl-] d")?;
        esc_busy.apply_event_at(
            AcpAttachEvent::TurnStart {
                seq: 1,
                turn_id: "t-e".into(),
                source: "human".into(),
                text: "go".into(),
                continuation: false,
                attachments: Vec::new(),
            },
            t0,
        );
        let (a_in, d_in) = esc_busy.feed_input_with_detach(b"\x1b", &mut det_norm);
        assert!(a_in.is_empty() && !d_in && esc_busy.has_pending_esc());
        let (a_esc, d_esc) = esc_busy.flush_standalone_esc_timeout(Some(&mut det_norm));
        assert!(!d_esc && a_esc.len() == 1);
        assert!(matches!(&a_esc[0], TuiAction::SendFrame(f) if f.kind == "cancel"));

        // When detach chord starts with `ctrl-[` (`0x1b`), timeout MUST NOT send cancel!
        let mut det_esc = DetachFilter::new("ctrl-[ [")?;
        let _ = esc_busy.feed_input_with_detach(b"\x1b", &mut det_esc);
        let (a_hold, d_hold) = esc_busy.flush_standalone_esc_timeout(Some(&mut det_esc));
        assert!(a_hold.is_empty() && !d_hold);

        // 4. Short-terminal collapse priority (`rows = 1..24`), DECSTBM `\x1b[r` reset on shrink,
        //    hard `MAX_DOCK_EMIT_BYTES` ceiling on `cols = 4000`, `show_thoughts: Hidden`,
        //    ASCII glyphs, and `ColorProfile::None` strictly 0 SGR & 0 OSC 8!
        let mut theme = UiTheme::preset(UiPreset::AntigravityDark);
        theme.show_thoughts = ShowThoughts::Hidden;
        theme.glyph_set = GlyphSet::Ascii;
        let mut themed = AcpTuiState::new("seat-th", "ctrl-] d")
            .with_ui_theme(theme)
            .with_color_profile(ColorProfile::None);
        themed.apply_event(AcpAttachEvent::TurnStart {
            seq: 1,
            turn_id: "t-th".into(),
            source: "human".into(),
            text: "hi".into(),
            continuation: false,
            attachments: Vec::new(),
        });
        themed.apply_event(AcpAttachEvent::ThoughtChunk {
            seq: 2,
            turn_id: "t-th".into(),
            text: "hidden-thought-secret".into(),
        });
        themed.apply_event(AcpAttachEvent::AssistantChunk {
            seq: 3,
            turn_id: "t-th".into(),
            text: "See [Link](https://example.org/doc)\n".into(),
        });
        themed.apply_event(AcpAttachEvent::TurnEnd {
            seq: 4,
            turn_id: "t-th".into(),
            stop_reason: "end_turn".into(),
            error: String::new(),
        });
        let f_none = String::from_utf8(themed.render_optimal(24, 80, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(!f_none.contains("hidden-thought-secret") && !f_none.contains("Thought"));
        assert!(!f_none.contains("\x1b[0m") && !f_none.contains("\x1b]8;"));
        assert!(f_none.contains("----"), "ASCII glyph_set must render ASCII hairline");

        // Shrinking from DECSTBM (24x80) to tiny (3x80) MUST emit `\x1b[r` reset!
        let f_shrink = String::from_utf8(themed.render_optimal(3, 80, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(f_shrink.contains("\x1b[r"), "shrinking out of DECSTBM must emit \\x1b[r]");

        // Gate-2 P2 #4 regression: idle background `"bg"` chunk MUST NOT start an indefinite spinner!
        tui.apply_event_at(
            AcpAttachEvent::AssistantChunk {
                seq: 24,
                turn_id: "bg".into(),
                text: "background notice".into(),
            },
            t0 + Duration::from_secs(8),
        );
        assert!(!tui.has_active_turn(), "idle bg chunk must NOT activate spinner");

        // Gate-2 R2 P2 #3 regression: two idle `bg` running tools + completing both
        // MUST NEVER insert active tasks or activate Loading/RunningTool spinner!
        tui.apply_event_at(
            AcpAttachEvent::ToolCall {
                seq: 25,
                turn_id: "bg".into(),
                tool_call_id: "bg-1".into(),
                kind: "execute".into(),
                title: "bg task 1".into(),
                status: "running".into(),
                detail: String::new(),
            },
            t0 + Duration::from_secs(8),
        );
        tui.apply_event_at(
            AcpAttachEvent::ToolCall {
                seq: 26,
                turn_id: "bg".into(),
                tool_call_id: "bg-2".into(),
                kind: "execute".into(),
                title: "bg task 2".into(),
                status: "running".into(),
                detail: String::new(),
            },
            t0 + Duration::from_secs(8),
        );
        assert_eq!(tui.active_task_count(), 0);
        assert!(!tui.has_active_turn());
        tui.apply_event_at(
            AcpAttachEvent::ToolCall {
                seq: 27,
                turn_id: "bg".into(),
                tool_call_id: "bg-1".into(),
                kind: "execute".into(),
                title: "bg task 1".into(),
                status: "completed".into(),
                detail: String::new(),
            },
            t0 + Duration::from_secs(9),
        );
        tui.apply_event_at(
            AcpAttachEvent::ToolCall {
                seq: 28,
                turn_id: "bg".into(),
                tool_call_id: "bg-2".into(),
                kind: "execute".into(),
                title: "bg task 2".into(),
                status: "completed".into(),
                detail: String::new(),
            },
            t0 + Duration::from_secs(9),
        );
        assert!(
            !tui.has_active_turn(),
            "completing idle bg tools must NEVER start a persistent Loading/Running spinner"
        );

        // Gate-2 R2 P2 #2 regression: held delivery with 2 queued items -> removing 1
        // publishes QueueSnapshot(total_queued=1) -> footer MUST show `q:1` (not stale `q:2`)!
        let mut q_rem = AcpTuiState::new("seat-q-rem", "ctrl-] d");
        q_rem.apply_event(AcpAttachEvent::Status {
            seq: 1,
            input_state: WireInputState::Idle,
            queued: 2,
            acp_session_id: "s-rem".into(),
            detail: "ready fence=held".into(),
            model: String::new(),
        });
        q_rem.apply_event(AcpAttachEvent::QueueSnapshot {
            seq: 2,
            version: 1,
            total_queued: 2,
            items: Vec::new(),
            promotable_human_id: "h-1".into(),
            promotable_human_rev: 1,
        });
        q_rem.apply_event(AcpAttachEvent::QueueSnapshot {
            seq: 3,
            version: 2,
            total_queued: 1,
            items: Vec::new(),
            promotable_human_id: "h-1".into(),
            promotable_human_rev: 1,
        });
        let q_rem_frame = String::from_utf8(q_rem.render_at(24, 80, false, t0))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(
            q_rem_frame.contains("q:1") && !q_rem_frame.contains("q:2"),
            "v2 footer must show authoritative QueueSnapshot q:1 instead of stale q:2: {q_rem_frame}"
        );

        // Gate-2 R2 P1 #5 regression: horizontal navigation, Backspace, and Delete MUST
        // respect canonical sanitized cluster boundaries (`e\u{0301}x` and `ab\x1b[31m界`)!
        let mut clust = AcpTuiState::new("seat-cluster-edit", "ctrl-] d");
        let _ = clust.feed_input("\x1b[200~e\u{0301}x\x1b[201~".as_bytes());
        assert_eq!(clust.cursor(), 4);
        let _ = clust.feed_input(b"\x1b[D"); // Left -> before `x` (byte 3)
        assert_eq!(clust.cursor(), 3);
        let _ = clust.feed_input(b"\x1b[D"); // Left -> before `e\u{0301}` (byte 0, NOT byte 1!)
        assert_eq!(clust.cursor(), 0, "Left must never stop inside combining cluster e+U+0301");
        let _ = clust.feed_input(b"\x1b[C"); // Right -> after `e\u{0301}` (byte 3)
        assert_eq!(clust.cursor(), 3);
        let _ = clust.feed_input(b"\x7f"); // Backspace -> deletes entire `e\u{0301}` atomically!
        assert_eq!(clust.draft(), "x");
        assert_eq!(clust.cursor(), 0);
        // Forward Delete from 0 on `e\u{0301}x` deletes entire `e\u{0301}` atomically!
        let mut clust_del = AcpTuiState::new("seat-cluster-del", "ctrl-] d");
        let _ = clust_del.feed_input("\x1b[200~e\u{0301}x\x1b[201~".as_bytes());
        let _ = clust_del.feed_input(b"\x01\x1b[3~"); // Ctrl+A (Home) + Delete
        assert_eq!(clust_del.draft(), "x");
        assert_eq!(clust_del.cursor(), 0);

        // Gate-2 R3 P1 #2 regressions:
        // (a) Deleting `\n` in `e\n\u{0301}x` fuses `e\u{0301}` -> cursor recanonicalizes
        //     out of interior byte 1 to byte 3 so subsequent typing never splits the cluster!
        let mut fuse = AcpTuiState::new("seat-cluster-fuse", "ctrl-] d");
        let _ = fuse.feed_input("\x1b[200~e\n\u{0301}x\x1b[201~".as_bytes());
        let _ = fuse.feed_input(b"\x01\x1b[C\x1b[3~"); // Home, Right (byte 1), Delete (\n)
        assert_eq!(fuse.draft(), "e\u{0301}x");
        assert_eq!(fuse.cursor(), 3, "cursor must recanonicalize past newly fused e+U+0301 cluster");
        let _ = fuse.feed_input(b"Z");
        assert_eq!(fuse.draft(), "e\u{0301}Zx");
        // (b) Japanese combining voiced sound mark `か\u{3099}x`: `\u{3099}` is width 0 (fuses
        //     with `か` width 2 -> total width 3, canonical boundaries `[0, 6, 7]`)!
        assert_eq!(display_width_str("か\u{3099}x"), 3);
        let mut jp = AcpTuiState::new("seat-jp-comb", "ctrl-] d");
        let _ = jp.feed_input("\x1b[200~か\u{3099}x\x1b[201~".as_bytes());
        let _ = jp.feed_input(b"\x1b[D\x1b[D"); // Left twice -> byte 0 (never byte 3 inside か+U+3099!)
        assert_eq!(jp.cursor(), 0);
        let _ = jp.feed_input(b"\x1b[3~"); // Delete removes `か\u{3099}` atomically!
        assert_eq!(jp.draft(), "x");

        // Gate-2 R3 P2 #5 regression: TurnStart(t) -> frozen Status -> buffered ToolCall(t)
        // MUST NOT recreate active task or spinner while frozen; Busy Status reactivates!
        let mut frz = AcpTuiState::new("seat-frz-tool", "ctrl-] d");
        frz.apply_event_at(
            AcpAttachEvent::TurnStart {
                seq: 1,
                turn_id: "t-frz".into(),
                source: "human".into(),
                text: "go".into(),
                continuation: false,
                attachments: Vec::new(),
            },
            t0,
        );
        frz.apply_event_at(
            AcpAttachEvent::Status {
                seq: 2,
                input_state: WireInputState::Busy,
                queued: 0,
                acp_session_id: "s-frz".into(),
                detail: "frozen fence=held frozen=true".into(),
                model: String::new(),
            },
            t0 + Duration::from_secs(1),
        );
        frz.apply_event_at(
            AcpAttachEvent::ToolCall {
                seq: 3,
                turn_id: "t-frz".into(),
                tool_call_id: "tc-frz".into(),
                kind: "execute".into(),
                title: "buffered tool".into(),
                status: "running".into(),
                detail: String::new(),
            },
            t0 + Duration::from_secs(2),
        );
        assert!(!frz.has_active_turn(), "buffered ToolCall while frozen must not restart spinner");
        assert_eq!(frz.active_task_count(), 0, "buffered ToolCall while frozen must not recreate task");
        frz.apply_event_at(
            AcpAttachEvent::Status {
                seq: 4,
                input_state: WireInputState::Busy,
                queued: 0,
                acp_session_id: "s-frz".into(),
                detail: "busy fence=open".into(),
                model: String::new(),
            },
            t0 + Duration::from_secs(3),
        );
        assert!(frz.has_active_turn(), "explicit Busy status must reactivate spinner");

        // Gate-2 R3 P2 #6 regression: 34 clusters of (e + 15 * `\u{0301}`) + ` next` (1,059 B > 1,024 B)
        // MUST preserve visible ` next` suffix within MAX_DOCK_LINE_BYTES!
        let mut multi_comb_str = String::new();
        for _ in 0..34 {
            multi_comb_str.push('e');
            for _ in 0..15 {
                multi_comb_str.push('\u{0301}');
            }
        }
        multi_comb_str.push_str(" next");
        let clipped_multi = clip_display_width_and_bytes(&multi_comb_str, 78, MAX_DOCK_LINE_BYTES);
        assert!(clipped_multi.len() <= MAX_DOCK_LINE_BYTES);
        assert!(
            clipped_multi.ends_with(" next"),
            "row-wide combining budget must preserve visible suffix: {clipped_multi:?}"
        );

        // Gate-2 R3 P2 #7 regression: exact-width pre-newline seam `abcd\nx` at avail=4
        // places byte 3 at (0, 3), byte 4 at (1, 0), and byte 5 at (2, 0)!
        let lay_pre_nl_3 = build_draft_visual_layout("abcd\nx", 3, 4);
        let lay_pre_nl_4 = build_draft_visual_layout("abcd\nx", 4, 4);
        let lay_pre_nl_5 = build_draft_visual_layout("abcd\nx", 5, 4);
        assert_eq!((lay_pre_nl_3.cursor_row, lay_pre_nl_3.cursor_col), (0, 3));
        assert_eq!((lay_pre_nl_4.cursor_row, lay_pre_nl_4.cursor_col), (1, 0));
        assert_eq!((lay_pre_nl_5.cursor_row, lay_pre_nl_5.cursor_col), (2, 0));
        assert_eq!(lay_pre_nl_4.cursor_byte_for_visual_pos(0, 3), 3);
        assert_eq!(lay_pre_nl_4.cursor_byte_for_visual_pos(1, 0), 4);
        assert_eq!(lay_pre_nl_4.cursor_byte_for_visual_pos(2, 0), 5);

        // Gate-2 R2 P2 #4 regression: `e` + 512 `\u{0301}` + ` next` in 80-col composer
        // MUST preserve visible ` next` suffix with exact cursor alignment AND lossless draft!
        let mut vis_comb = AcpTuiState::new("seat-vis-comb", "ctrl-] d");
        let mut combining_with_suffix = String::from("e");
        for _ in 0..512 {
            combining_with_suffix.push('\u{0301}');
        }
        combining_with_suffix.push_str(" next");
        let _ = vis_comb.feed_input(format!("\x1b[200~{combining_with_suffix}\x1b[201~").as_bytes());
        assert_eq!(vis_comb.draft(), combining_with_suffix);
        let vis_frame = String::from_utf8(vis_comb.render_at(24, 80, false, t0))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(
            vis_frame.contains(" next"),
            "composer must retain visible suffix after combining-mark run: {vis_frame}"
        );
        let vis_layout = build_draft_visual_layout(&combining_with_suffix, combining_with_suffix.len(), 78);
        assert_eq!(vis_layout.cursor_col, 6, "cursor col must align with `e` (1) + ` next` (5)");

        // Gate-2 P2 #6 regression: detach chord `ctrl-[ d` + Alt+M (`\x1bm`) still invokes promote!
        let mut q_ctrl_esc = AcpTuiState::new("seat-q-esc", "ctrl-[ d");
        let mut det_ctrl_esc = DetachFilter::new("ctrl-[ d")?;
        q_ctrl_esc.apply_event(AcpAttachEvent::Capabilities {
            seq: 1,
            supports_promote_queued: true,
            supports_image_attachments: false,
            agent_supports_images: false,
            max_image_bytes: 0,
            max_turn_images: 0,
            max_turn_image_bytes: 0,
        });
        q_ctrl_esc.apply_event(AcpAttachEvent::QueueSnapshot {
            seq: 2,
            version: 1,
            total_queued: 1,
            items: vec![QueuedPromptPreview {
                id: "h-esc".into(),
                rev: 1,
                source: "human".into(),
                preview: "go".into(),
                urgent: false,
            }],
            promotable_human_id: "h-esc".into(),
            promotable_human_rev: 1,
        });
        let (esc_prm_acts, esc_prm_det) =
            q_ctrl_esc.feed_input_with_detach(b"\x1bm", &mut det_ctrl_esc);
        assert!(!esc_prm_det);
        assert_eq!(esc_prm_acts.len(), 1);
        assert!(matches!(&esc_prm_acts[0], TuiAction::SendFrame(f) if f.kind == "promote_queued"));

        // Pathological wide terminal (24x4000) AND 9,000 combining acute marks (`e` + 9000 * `\u{0301}`)
        // MUST keep isolated dock emission strictly `<= MAX_DOCK_EMIT_BYTES` (`DIR-264` Gate-2 P1 #7)!
        let mut comb_flood = AcpTuiState::new("seat-comb-dock", "ctrl-] d");
        let mut monster = String::from("e");
        for _ in 0..9_000 {
            monster.push('\u{0301}');
        }
        let _ = comb_flood.feed_input(format!("\x1b[200~{monster}\x1b[201~").as_bytes());
        let comb_layout = comb_flood.compute_layout(24, 80);
        let mut isolated_dock = String::new();
        let _ = comb_flood.append_dock_bounded(&mut isolated_dock, &comb_layout, 0, t0);
        assert!(
            isolated_dock.len() <= MAX_DOCK_EMIT_BYTES,
            "combining-mark flood dock exceeded 16 KiB ceiling: {} bytes",
            isolated_dock.len()
        );
        let wide_layout = themed.compute_layout(24, 4000);
        let mut wide_isolated_dock = String::new();
        let _ = themed.append_dock_bounded(&mut wide_isolated_dock, &wide_layout, 0, t0);
        assert!(
            wide_isolated_dock.len() <= MAX_DOCK_EMIT_BYTES,
            "wide terminal isolated dock exceeded 16 KiB ceiling: {} bytes",
            wide_isolated_dock.len()
        );
        for r in 1..=24u16 {
            let l = themed.compute_layout(r, 80);
            assert!(l.transcript_rows + l.dock_rows <= usize::from(r));
            if r >= 4 {
                assert_eq!(l.transcript_rows + l.dock_rows, usize::from(r));
            }
        }
        Ok(())
    }

    #[test]
    fn dir287_antigravity_dark_pixel_parity_wide_bce_and_preset_isolation() -> Result<()> {
        let bar_bg = Some("rgb(42,43,46)".to_owned());

        // 1. Wide-glyph pending-wrap & interior gap exact repros at cols=20 (`HS-ACP-011`):
        //    Case A: `> ` (2) + 17 ASCII + `界` (2) + 18 ASCII = total width 39,
        //    row 0 occupies 19 cells (interior gap at col 19 painted `#2A2B2E`!) and
        //    row 1 occupies ALL 20 cells (`pending_wrap == true` -> final EL0 omitted,
        //    last char 'Z' preserved intact!).
        let text_39 = format!("{}界{}Z", "a".repeat(17), "b".repeat(17));
        let mut tui_39 = AcpTuiState::new("seat-bce", "ctrl-] d")
            .with_color_profile(ColorProfile::TrueColor);
        tui_39.apply_event(AcpAttachEvent::TurnStart {
            seq: 1,
            turn_id: "t-39".into(),
            source: "human".into(),
            text: text_39,
            continuation: false,
            attachments: Vec::new(),
        });
        let raw_39 = String::from_utf8(tui_39.render(12, 20, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        let mut vt_39 = VirtualTerm::new(12, 20);
        vt_39.feed(&raw_39);
        assert_eq!(vt_39.cells[1][19], 'Z', "pending-wrap EL0 must NOT erase last char Z");
        for (r, row) in vt_39.cell_bgs.iter().enumerate().take(2) {
            for (c, bg) in row.iter().enumerate().take(20) {
                assert_eq!(
                    bg, &bar_bg,
                    "Case A row={r} col={c} must have full-width #2A2B2E bg"
                );
            }
        }
        assert!(vt_39.soft_wrapped[0], "wide wrap must preserve native soft-wrap");

        //    Case B: `> ` (2) + 17 ASCII + `界` (2) + 19 ASCII = total width 40,
        //    row 2 holds 1 cell 'Q' (`pending_wrap == false` -> final EL0 emitted,
        //    painting cols 1..20 with #2A2B2E!).
        let text_40 = format!("{}界{}ZQ", "a".repeat(17), "b".repeat(17));
        let mut tui_40 = AcpTuiState::new("seat-bce40", "ctrl-] d")
            .with_color_profile(ColorProfile::TrueColor);
        tui_40.apply_event(AcpAttachEvent::TurnStart {
            seq: 1,
            turn_id: "t-40".into(),
            source: "human".into(),
            text: text_40,
            continuation: false,
            attachments: Vec::new(),
        });
        let raw_40 = String::from_utf8(tui_40.render(12, 20, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        let mut vt_40 = VirtualTerm::new(12, 20);
        vt_40.feed(&raw_40);
        assert_eq!(vt_40.cells[1][19], 'Z');
        assert_eq!(vt_40.cells[2][0], 'Q');
        for (r, row) in vt_40.cell_bgs.iter().enumerate().take(3) {
            for (c, bg) in row.iter().enumerate().take(20) {
                assert_eq!(
                    bg, &bar_bg,
                    "Case B row={r} col={c} must have full-width #2A2B2E bg"
                );
            }
        }

        //    Case C: Exact multiple with combining marks (`> ` + 17 ASCII + `e\u{0301}` = 20 cols exact!)
        let text_comb = format!("{}e\u{0301}", "x".repeat(17));
        let mut tui_comb = AcpTuiState::new("seat-comb", "ctrl-] d")
            .with_color_profile(ColorProfile::TrueColor);
        tui_comb.apply_event(AcpAttachEvent::TurnStart {
            seq: 1,
            turn_id: "t-c".into(),
            source: "human".into(),
            text: text_comb,
            continuation: false,
            attachments: Vec::new(),
        });
        let raw_comb = String::from_utf8(tui_comb.render(10, 20, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        let mut vt_comb = VirtualTerm::new(10, 20);
        vt_comb.feed(&raw_comb);
        assert_eq!(vt_comb.cells[0][19], 'e', "exact-width combining mark line must preserve final cell");
        for bg in vt_comb.cell_bgs[0].iter().take(20) {
            assert_eq!(bg, &bar_bg);
        }

        //    Case D: Top/bottom clipping of multi-row wide-glyph user prompt (`scroll_offset = 1`)
        tui_40.scroll_up(1);
        let raw_clip = String::from_utf8(tui_40.render(6, 20, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        let mut vt_clip = VirtualTerm::new(6, 20);
        vt_clip.feed(&raw_clip);
        for (c, (b0, b1)) in vt_clip.cell_bgs[0]
            .iter()
            .zip(vt_clip.cell_bgs[1].iter())
            .enumerate()
            .take(20)
        {
            assert_eq!(b0, &bar_bg, "clipped row 0 col {c} bg");
            assert_eq!(b1, &bar_bg, "clipped row 1 col {c} bg");
        }

        // 2. AntigravityDark assistant body, neutral bullets, bright bold, warm gold tools & dim thoughts:
        let mut ag = AcpTuiState::new("seat-ag", "ctrl-] d")
            .with_color_profile(ColorProfile::TrueColor);
        ag.apply_event(AcpAttachEvent::TurnStart {
            seq: 1,
            turn_id: "t-1".into(),
            source: "human".into(),
            text: "how do messages look?".into(),
            continuation: false,
            attachments: Vec::new(),
        });
        ag.apply_event(AcpAttachEvent::ToolCall {
            seq: 2,
            turn_id: "t-1".into(),
            tool_call_id: "tc-1".into(),
            kind: "execute".into(),
            title: "cargo test".into(),
            status: "completed".into(),
            detail: String::new(),
        });
        ag.apply_event(AcpAttachEvent::AssistantChunk {
            seq: 3,
            turn_id: "t-1".into(),
            text: "Normal body.\n- **Bold** item\n```sh\necho unbroken\n```\n".into(),
        });
        let ag_out = String::from_utf8(ag.render(20, 80, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        // User bar uses `#2A2B2E` (48;2;42;43;46), non-bold `#E5E7EB` (38;2;229;231;235)
        assert!(ag_out.contains("48;2;42;43;46"));
        assert!(ag_out.contains("38;2;229;231;235"));
        assert!(!ag_out.contains("\x1b[1;38;2;229;231;235"), "user text must be non-bold");
        // Assistant body: 2-space indent + softer `#CFD3DA` (38;2;207;211;218) + bright `#FFFFFF` bold ONLY on **Bold**
        assert!(ag_out.contains("  \x1b[38;2;207;211;218mNormal body."));
        assert!(ag_out.contains("  \x1b[38;2;207;211;218m• \x1b[1;38;2;255;255;255mBold\x1b[0m"));
        assert!(!ag_out.contains("38;2;88;166;255m•"), "blue bullet #58A6FF must NEVER appear");
        // Fenced code stays column-0 (zero leading 2-space indent!)
        assert!(ag_out.contains("\r\n\x1b[38;2;165;214;255mecho unbroken\x1b[0m"));
        // Tool call dot + verb in warm gold `#D7A657` (38;2;215;166;87)
        assert!(ag_out.contains("\x1b[38;2;215;166;87m● Ran\x1b[0m"));

        // 3. Preset isolation: Light, HighContrast, Mono, and explicit `bg: null` override remain preserved!
        for preset in [UiPreset::Light, UiPreset::HighContrast, UiPreset::Mono] {
            let mut other = AcpTuiState::new("seat-iso", "ctrl-] d")
                .with_color_profile(ColorProfile::TrueColor)
                .with_ui_theme(UiTheme::preset(preset));
            other.apply_event(AcpAttachEvent::TurnStart {
                seq: 1,
                turn_id: "t-iso".into(),
                source: "human".into(),
                text: "hello".into(),
                continuation: false,
                attachments: Vec::new(),
            });
            other.apply_event(AcpAttachEvent::ToolCall {
                seq: 2,
                turn_id: "t-iso".into(),
                tool_call_id: "tc-iso".into(),
                kind: "execute".into(),
                title: "ls".into(),
                status: "completed".into(),
                detail: String::new(),
            });
            other.apply_event(AcpAttachEvent::AssistantChunk {
                seq: 3,
                turn_id: "t-iso".into(),
                text: "Body line\n- **Bold** bullet\n".into(),
            });
            let out = String::from_utf8(other.render(20, 80, false))
                .map_err(|e| CliError::runtime(e.to_string()))?;
            let mut vt = VirtualTerm::new(20, 80);
            vt.feed(&out);
            assert!(
                !out.contains("48;2;42;43;46"),
                "{preset:?} must never inherit AntigravityDark #2A2B2E bar"
            );
            assert!(
                vt.row_text(2).starts_with("Body line"),
                "{preset:?} assistant body must stay unindented col-0: {:?}",
                vt.row_text(2)
            );
            assert!(
                !out.contains("1;38;2;255;255;255mBold") && out.contains("\x1b[1mBold\x1b[22m"),
                "{preset:?} must keep existing \\x1b[1m bold without white-on-light: {out:?}"
            );
        }

        // Explicit `bg: null` override on AntigravityDark suppresses BCE EL0 fill cleanly!
        let mut no_bg_theme = UiTheme::preset(UiPreset::AntigravityDark);
        no_bg_theme.tokens.user_prompt.bg = None;
        let mut no_bg = AcpTuiState::new("seat-nobg", "ctrl-] d")
            .with_color_profile(ColorProfile::TrueColor)
            .with_ui_theme(no_bg_theme);
        no_bg.apply_event(AcpAttachEvent::TurnStart {
            seq: 1,
            turn_id: "t-nb".into(),
            source: "human".into(),
            text: "hi".into(),
            continuation: false,
            attachments: Vec::new(),
        });
        let nb_out = String::from_utf8(no_bg.render(12, 40, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        let mut vt_nb = VirtualTerm::new(12, 40);
        vt_nb.feed(&nb_out);
        assert_eq!(vt_nb.cell_bgs[0][35], None, "bg: null must suppress BCE fill");

        // 4. Independent terminal-width BCE regressions (`HS-ACP-011` Gate-2 P1 #4 / R2 P1 #5):
        //    Test with TWO independent ground-truth width classifiers (NOT sharing
        //    production `display_width_char`!):
        //      - `indep_u16_width`: Unicode 16.0 (Mc `U+093E`=1, `U+D7B0`=0, `U+0E32`=1, `✅`=2)
        //      - `indep_wc_width`:  macOS BSD `wcwidth` (Mc `U+093E`=0, `U+D7B0`=1, `U+0E32`=1, `✅`=2)
        //    Trailing `EL0` MUST NEVER erase final cell `Z` under EITHER terminal model!
        fn indep_u16_width(ch: char) -> usize {
            match ch {
                '\u{093E}' | '\u{0E01}' | '\u{0E32}' | '\u{0915}' => 1,
                '\u{D7B0}' | '\u{0301}' | '\u{3099}' => 0,
                '✅' | '界' => 2,
                c if (c as u32) < 0x20 => 0,
                _ => 1,
            }
        }
        fn indep_wc_width(ch: char) -> usize {
            match ch {
                '\u{093E}' | '\u{0301}' | '\u{3099}' => 0,
                '\u{D7B0}' | '\u{0E01}' | '\u{0E32}' | '\u{0915}' => 1,
                '✅' | '界' => 2,
                c if (c as u32) < 0x20 => 0,
                _ => 1,
            }
        }
        for (label, text_20, check_u16_z, check_wc_z) in [
            ("thai-sara-aa", format!("{}กาZ", "a".repeat(15)), Some((0usize, 19usize)), Some((0usize, 19usize))),
            ("emoji-check", format!("{}✅Z", "a".repeat(15)), Some((0, 19)), Some((0, 19))),
            // Devanagari `काZ`: 21 cells under Unicode 16 (`Z` wraps to (1,0)), 20 cells under macOS wcwidth (`Z` at (0,19)!)
            ("devanagari-mc", format!("{}काZ", "a".repeat(16)), Some((1, 0)), Some((0, 19))),
            // Extended Hangul Jamo `U+D7B0` + `Z`: 19 cells under Unicode 16 (`Z` at (0,18)), 20 cells under macOS wcwidth (`Z` at (0,19)!)
            ("hangul-ext-jamo", format!("{}\u{D7B0}Z", "a".repeat(16)), Some((0, 18)), Some((0, 19))),
        ] {
            let mut tui_w = AcpTuiState::new("seat-w", "ctrl-] d")
                .with_color_profile(ColorProfile::TrueColor);
            tui_w.apply_event(AcpAttachEvent::TurnStart {
                seq: 1,
                turn_id: "t-w".into(),
                source: "human".into(),
                text: text_20,
                continuation: false,
                attachments: Vec::new(),
            });
            let raw_w = String::from_utf8(tui_w.render(10, 20, false))
                .map_err(|e| CliError::runtime(e.to_string()))?;
            let first_line = raw_w
                .split("\r\n")
                .next()
                .ok_or_else(|| CliError::runtime("missing first line"))?;
            assert!(
                !first_line.contains("\x1b[K"),
                "{label}: pending-wrap under either model must omit trailing EL0: {first_line:?}"
            );
            if let Some((r, c)) = check_u16_z {
                let mut vt_u16 = VirtualTerm::with_width_fn(10, 20, indep_u16_width);
                vt_u16.feed(&raw_w);
                assert_eq!(
                    vt_u16.cells[r][c], 'Z',
                    "{label}: Unicode-16 terminal must preserve 'Z' at ({r},{c})"
                );
            }
            if let Some((r, c)) = check_wc_z {
                let mut vt_wc = VirtualTerm::with_width_fn(10, 20, indep_wc_width);
                vt_wc.feed(&raw_w);
                assert_eq!(
                    vt_wc.cells[r][c], 'Z',
                    "{label}: macOS wcwidth terminal must preserve 'Z' at ({r},{c})"
                );
                for bg in vt_wc.cell_bgs[0].iter().take(20) {
                    assert_eq!(bg, &bar_bg, "{label}: wcwidth row 0 bg must be #2A2B2E");
                }
            }
        }

        // 4b. Interior wide-glyph BCE safety + consistent terminal geometry across
        //     ALL THREE width models (`Unicode16`, `WcwidthCompat`, `ConservativeDual`),
        //     including clipped slices (`HS-ACP-011` / `ACP-V13` R3 P1-6 & P2-5)!
        use crate::term_width::TermWidthModel;
        for (label, text, u16_rows, u16_z, u16_wide, wc_rows, wc_z, wc_wide) in [
            // Devanagari `काZ`: 21 cells (2 rows) on Unicode-16, 20 cells (1 row) on macOS wcwidth.
            (
                "devanagari-mc",
                format!("{}काZ", "a".repeat(16)),
                2usize,
                (1usize, 0usize),
                None::<(usize, usize)>,
                1usize,
                (0usize, 19usize),
                None::<(usize, usize)>,
            ),
            // Extended Hangul Jamo `U+D7B0` + `Z`: 19 cells (1 row) on Unicode-16, 20 cells (1 row) on macOS wcwidth.
            (
                "hangul-ext-jamo",
                format!("{}\u{D7B0}Z", "a".repeat(16)),
                1,
                (0, 18),
                None,
                1,
                (0, 19),
                None,
            ),
            // P1-6 exact counterexample: `> ` + 16 ASCII + `U+D7B0` + `Z界` at 20 cols!
            // Before `界`: Unicode-16 is at col 19 (`!pending_wrap`), macOS wcwidth is at col 20 (`pending_wrap`).
            (
                "hangul-ext-jamo-wide",
                format!("{}\u{D7B0}Z界", "a".repeat(16)),
                2,
                (0, 18),
                Some((1, 0)),
                2,
                (0, 19),
                Some((1, 0)),
            ),
            // Divergent Devanagari followed by wide glyph: `> ` + 16 ASCII + `काZ界` at 20 cols!
            (
                "devanagari-mc-wide",
                format!("{}काZ界", "a".repeat(16)),
                2,
                (1, 0),
                Some((1, 1)),
                2,
                (0, 19),
                Some((1, 0)),
            ),
        ] {
            // (a) ConservativeDual (unknown/tmux terminal): MUST erase ZERO chars under BOTH classifiers!
            let mut dual = AcpTuiState::new("seat-dual", "ctrl-] d")
                .with_color_profile(ColorProfile::TrueColor)
                .with_width_model(TermWidthModel::ConservativeDual);
            dual.apply_event(AcpAttachEvent::TurnStart {
                seq: 1,
                turn_id: "t-d".into(),
                source: "human".into(),
                text: text.clone(),
                continuation: false,
                attachments: Vec::new(),
            });
            let raw_dual = String::from_utf8(dual.render(10, 20, false))
                .map_err(|e| CliError::runtime(e.to_string()))?;
            let mut vt_d_u16 = VirtualTerm::with_width_fn(10, 20, indep_u16_width);
            vt_d_u16.feed(&raw_dual);
            assert_eq!(
                vt_d_u16.cells[u16_z.0][u16_z.1], 'Z',
                "{label} [ConservativeDual->u16]: must preserve 'Z' at {u16_z:?}"
            );
            if let Some((wr, wc)) = u16_wide {
                assert_eq!(vt_d_u16.cells[wr][wc], '界', "{label} [ConservativeDual->u16]: wide");
            }
            let mut vt_d_wc = VirtualTerm::with_width_fn(10, 20, indep_wc_width);
            vt_d_wc.feed(&raw_dual);
            assert_eq!(
                vt_d_wc.cells[wc_z.0][wc_z.1], 'Z',
                "{label} [ConservativeDual->wc]: must preserve 'Z' at {wc_z:?} (no interior/trailing EL0 erasure!)"
            );
            if let Some((wr, wc)) = wc_wide {
                assert_eq!(vt_d_wc.cells[wr][wc], '界', "{label} [ConservativeDual->wc]: wide");
            }

            // (b) Resolved Unicode16 terminal: MUST preserve EVERY char AND paint EVERY occupied physical row!
            let mut u16_tui = AcpTuiState::new("seat-u16", "ctrl-] d")
                .with_color_profile(ColorProfile::TrueColor)
                .with_width_model(TermWidthModel::Unicode16);
            u16_tui.apply_event(AcpAttachEvent::TurnStart {
                seq: 1,
                turn_id: "t-u16".into(),
                source: "human".into(),
                text: text.clone(),
                continuation: false,
                attachments: Vec::new(),
            });
            let raw_u16 = String::from_utf8(u16_tui.render(10, 20, false))
                .map_err(|e| CliError::runtime(e.to_string()))?;
            let mut vt_u16 = VirtualTerm::with_width_fn(10, 20, indep_u16_width);
            vt_u16.feed(&raw_u16);
            assert_eq!(vt_u16.cells[u16_z.0][u16_z.1], 'Z', "{label} [Unicode16]: Z");
            if let Some((wr, wc)) = u16_wide {
                assert_eq!(vt_u16.cells[wr][wc], '界', "{label} [Unicode16]: wide");
            }
            for (row_i, row_bgs) in vt_u16.cell_bgs.iter().enumerate().take(u16_rows) {
                for (col_i, bg) in row_bgs.iter().take(20).enumerate() {
                    assert_eq!(
                        bg, &bar_bg,
                        "{label} [Unicode16]: occupied row {row_i} col {col_i} must have #2A2B2E bg"
                    );
                }
            }

            // (c) Resolved WcwidthCompat terminal: MUST preserve EVERY char AND paint EVERY occupied physical row!
            let mut wc_tui = AcpTuiState::new("seat-wc", "ctrl-] d")
                .with_color_profile(ColorProfile::TrueColor)
                .with_width_model(TermWidthModel::WcwidthCompat);
            wc_tui.apply_event(AcpAttachEvent::TurnStart {
                seq: 1,
                turn_id: "t-wc".into(),
                source: "human".into(),
                text,
                continuation: false,
                attachments: Vec::new(),
            });
            let raw_wc = String::from_utf8(wc_tui.render(10, 20, false))
                .map_err(|e| CliError::runtime(e.to_string()))?;
            let mut vt_wc = VirtualTerm::with_width_fn(10, 20, indep_wc_width);
            vt_wc.feed(&raw_wc);
            assert_eq!(vt_wc.cells[wc_z.0][wc_z.1], 'Z', "{label} [WcwidthCompat]: Z");
            if let Some((wr, wc)) = wc_wide {
                assert_eq!(vt_wc.cells[wr][wc], '界', "{label} [WcwidthCompat]: wide");
            }
            for (row_i, row_bgs) in vt_wc.cell_bgs.iter().enumerate().take(wc_rows) {
                for (col_i, bg) in row_bgs.iter().take(20).enumerate() {
                    assert_eq!(
                        bg, &bar_bg,
                        "{label} [WcwidthCompat]: occupied row {row_i} col {col_i} must have #2A2B2E bg"
                    );
                }
            }
        }

        // Clipped slice containing divergent width + wide glyph on continuation row!
        let ag_theme_clip = UiTheme::preset(UiPreset::AntigravityDark);
        let prompt_sgr_c = ag_theme_clip.tokens.user_prompt.sgr(ColorProfile::TrueColor);
        let bar_sgr_c = ag_theme_clip.tokens.user_bar.sgr(ColorProfile::TrueColor);
        let bg_sgr_c = bg_only_sgr(ag_theme_clip.tokens.user_prompt, ColorProfile::TrueColor)
            .ok_or_else(|| CliError::runtime("missing bg"))?;
        let clipped_source = format!(
            "{bar_sgr_c}> \x1b[0m{prompt_sgr_c}{}{}\u{D7B0}Z界\x1b[0m",
            "x".repeat(18),
            "a".repeat(18)
        );
        for (model, width_fn, expected_z, expected_wide, occ_rows) in [
            (
                TermWidthModel::Unicode16,
                indep_u16_width as fn(char) -> usize,
                (0usize, 18usize),
                (1usize, 0usize),
                2usize,
            ),
            (
                TermWidthModel::WcwidthCompat,
                indep_wc_width as fn(char) -> usize,
                (0usize, 19usize),
                (1usize, 0usize),
                2usize,
            ),
        ] {
            let bounds = index_visual_rows(&clipped_source, 20, model);
            assert!(bounds.len() >= 3, "{model:?} should wrap across >=3 rows");
            let slice = extract_visual_row_slice(&clipped_source, &bounds, 1, bounds.len(), true);
            let emitted = finalize_line_with_bce(&slice, Some(&bg_sgr_c), 20, 4096, true, model);
            let mut vt_sl = VirtualTerm::with_width_fn(6, 20, width_fn);
            vt_sl.feed(&emitted);
            assert_eq!(vt_sl.cells[expected_z.0][expected_z.1], 'Z', "clipped {model:?}: Z");
            assert_eq!(vt_sl.cells[expected_wide.0][expected_wide.1], '界', "clipped {model:?}: 界");
            for (r, row_bgs) in vt_sl.cell_bgs.iter().enumerate().take(occ_rows) {
                for (c, bg) in row_bgs.iter().take(20).enumerate() {
                    assert_eq!(bg, &bar_bg, "clipped {model:?}: row {r} col {c} bg");
                }
            }
        }
        // ConservativeDual on clipped continuation slice preserves Z & 界 under BOTH classifiers!
        let dual_bounds = index_visual_rows(&clipped_source, 20, TermWidthModel::ConservativeDual);
        let dual_slice =
            extract_visual_row_slice(&clipped_source, &dual_bounds, 1, dual_bounds.len(), true);
        let dual_emitted = finalize_line_with_bce(
            &dual_slice,
            Some(&bg_sgr_c),
            20,
            4096,
            true,
            TermWidthModel::ConservativeDual,
        );
        let mut vt_dsl_u16 = VirtualTerm::with_width_fn(6, 20, indep_u16_width);
        vt_dsl_u16.feed(&dual_emitted);
        assert_eq!(vt_dsl_u16.cells[0][18], 'Z');
        assert_eq!(vt_dsl_u16.cells[1][0], '界');
        let mut vt_dsl_wc = VirtualTerm::with_width_fn(6, 20, indep_wc_width);
        vt_dsl_wc.feed(&dual_emitted);
        assert_eq!(vt_dsl_wc.cells[0][19], 'Z');
        assert_eq!(vt_dsl_wc.cells[1][0], '界');

        // 5. Exact-fit, 1-byte-under, and EVERY reservation-boundary budget in
        //    `finalize_line_with_bce` + `select_viewport_lines_bounded` (`ACP-V13` R3 P2-6):
        let ag_theme = UiTheme::preset(UiPreset::AntigravityDark);
        let prompt_sgr = ag_theme.tokens.user_prompt.sgr(ColorProfile::TrueColor);
        let bar_sgr = ag_theme.tokens.user_bar.sgr(ColorProfile::TrueColor);
        let bg_sgr = bg_only_sgr(ag_theme.tokens.user_prompt, ColorProfile::TrueColor)
            .ok_or_else(|| CliError::runtime("missing user_prompt bg"))?;
        let exact_20 = format!("{bar_sgr}> \x1b[0m{prompt_sgr}{}Z\x1b[0m", "a".repeat(17));
        let exact_len = exact_20.len();
        // Exact-fit pending-wrap line MUST be preserved 100% intact (0 truncation)!
        let fit = finalize_line_with_bce(
            &exact_20,
            Some(&bg_sgr),
            20,
            exact_len,
            true,
            TermWidthModel::ConservativeDual,
        );
        assert_eq!(fit, exact_20, "exact-fit pending-wrap line must not be truncated");
        let mut vt_fit = VirtualTerm::new(4, 20);
        vt_fit.feed(&fit);
        assert_eq!(vt_fit.cells[0][19], 'Z');
        for bg in vt_fit.cell_bgs[0].iter().take(20) {
            assert_eq!(bg, &bar_bg);
        }
        // 1-byte-under truncates cleanly < exact_len and paints EVERY cell #2A2B2E!
        let under = finalize_line_with_bce(
            &exact_20,
            Some(&bg_sgr),
            20,
            exact_len - 1,
            true,
            TermWidthModel::ConservativeDual,
        );
        assert!(under.len() < exact_len);
        let mut vt_under = VirtualTerm::new(4, 20);
        vt_under.feed(&under);
        for bg in vt_under.cell_bgs[0].iter().take(20) {
            assert_eq!(bg, &bar_bg, "truncated BCE line must paint full row #2A2B2E");
        }
        // Tiny budgets `< 23` (cannot fit bg+EL0+reset) MUST omit row cleanly (0 unpainted text)!
        for tiny_b in [0usize, 15, 22] {
            let omitted = finalize_line_with_bce(
                &exact_20,
                Some(&bg_sgr),
                20,
                tiny_b,
                true,
                TermWidthModel::ConservativeDual,
            );
            assert!(
                omitted.is_empty(),
                "budget {tiny_b} (< 23) must omit row instead of emitting unpainted text: {omitted:?}"
            );
        }
        // Budgets `23..=25` emit painted blank bar; budget `26` MUST emit explicit
        // painted ellipsis `…` (`{bg_sgr}…\x1b[K\x1b[0m`) AND paint all 20 cells!
        for bce_b in [23usize, 25, 26] {
            let painted = finalize_line_with_bce(
                &exact_20,
                Some(&bg_sgr),
                20,
                bce_b,
                true,
                TermWidthModel::ConservativeDual,
            );
            assert!(
                !painted.is_empty() && painted.len() <= bce_b,
                "budget {bce_b} must emit painted row <= {bce_b} B: {painted:?}"
            );
            let mut vt_b = VirtualTerm::new(4, 20);
            vt_b.feed(&painted);
            if bce_b == 26 {
                assert_eq!(
                    vt_b.cells[0][0], '…',
                    "budget 26 must render explicit painted ellipsis glyph, got {painted:?}"
                );
            }
            for bg in vt_b.cell_bgs[0].iter().take(20) {
                assert_eq!(bg, &bar_bg, "budget {bce_b} must paint every physical cell #2A2B2E");
            }
        }
        // Complete viewport selection MUST skip omitted rows (`< 23 B`) without
        // emitting bare `\r\n` separators (`ACP-V13` R3 P2-6)!
        let vp_lines = vec![
            (exact_20.clone(), Some(bg_sgr.as_str())),
            ("tail-line".to_owned(), None),
        ];
        // Budget = 9 ("tail-line") + 2 ("\r\n") + 22 (< 23 B for older user bar) = 33 B!
        let selected_omitted = select_viewport_lines_bounded(
            &vp_lines,
            20,
            33,
            true,
            TermWidthModel::ConservativeDual,
        );
        assert_eq!(
            selected_omitted,
            vec!["tail-line".to_owned()],
            "omitted older row (< 23 B) must not push empty line or emit bare CRLF"
        );
        // Budget = 9 + 2 + 26 = 37 B -> emits BOTH painted ellipsis row AND "tail-line"!
        let selected_ell = select_viewport_lines_bounded(
            &vp_lines,
            20,
            37,
            true,
            TermWidthModel::ConservativeDual,
        );
        assert_eq!(selected_ell.len(), 2);
        assert_eq!(selected_ell[0], format!("{bg_sgr}…\x1b[K\x1b[0m"));
        assert_eq!(selected_ell[1], "tail-line");

        // 6. Preserved `ColorProfile::None` baseline geometry AND post-lag (`markdown_disabled`)
        //    verbatim code-copy fidelity (`ACP-V13` P2 #3):
        let mut nocolor = AcpTuiState::new("seat-nc", "ctrl-] d")
            .with_color_profile(ColorProfile::None);
        nocolor.apply_event(AcpAttachEvent::TurnStart {
            seq: 1,
            turn_id: "t-nc".into(),
            source: "human".into(),
            text: "hi".into(),
            continuation: false,
            attachments: Vec::new(),
        });
        nocolor.apply_event(AcpAttachEvent::AssistantChunk {
            seq: 2,
            turn_id: "t-nc".into(),
            text: "plain baseline\n".into(),
        });
        let nc_out = String::from_utf8(nocolor.render(12, 60, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        let mut vt_nc = VirtualTerm::new(12, 60);
        vt_nc.feed(&nc_out);
        assert!(
            vt_nc.row_text(1).starts_with("plain baseline"),
            "ColorProfile::None must preserve col-0 baseline geometry: {:?}",
            vt_nc.row_text(1)
        );

        let mut lagged = AcpTuiState::new("seat-lag", "ctrl-] d")
            .with_color_profile(ColorProfile::TrueColor);
        lagged.apply_event(AcpAttachEvent::TurnStart {
            seq: 1,
            turn_id: "t-lag".into(),
            source: "human".into(),
            text: "go".into(),
            continuation: false,
            attachments: Vec::new(),
        });
        // Transcript lag notice triggers `mark_stream_discontinuity` -> unknown fence context!
        lagged.apply_event(AcpAttachEvent::SystemNotice {
            seq: 2,
            level: "warn".into(),
            text: "attach transcript lagged (5 events)".into(),
        });
        lagged.apply_event(AcpAttachEvent::AssistantChunk {
            seq: 3,
            turn_id: "t-lag".into(),
            text: "echo verbatim-post-lag\n".into(),
        });
        let lag_out = String::from_utf8(lagged.render(12, 60, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        let mut vt_lag = VirtualTerm::new(12, 60);
        vt_lag.feed(&lag_out);
        assert!(
            (0..8).any(|r| vt_lag.row_text(r).starts_with("echo verbatim-post-lag"))
                && !lag_out.contains("  echo verbatim-post-lag"),
            "post-lag unknown-context lines must emit verbatim at col 0: {lag_out:?}"
        );
        Ok(())
    }

    #[test]
    fn dir287_live_usage_view_gen_coalescing_clear_and_accounting() -> Result<()> {
        let mut tui = AcpTuiState::new("seat-usage", "ctrl-] d");

        // 1. First `/usage` starts fetch req_id=1; duplicate `/usage` in same view coalesces
        //    BOTH the fetch AND the placeholder (zero entry multiplication on 2,000 repeats)!
        let a1 = tui.feed_input(b"/usage\r");
        assert_eq!(a1, vec![TuiAction::FetchRuntimeUsage { req_id: 1 }]);
        for _ in 0..2_000 {
            let a_dup = tui.feed_input(b"/usage\r");
            assert!(a_dup.is_empty(), "duplicate /usage in same view gen must coalesce");
        }
        let placeholder_count = tui
            .entries
            .iter()
            .filter(|e| matches!(e, TranscriptEntry::UsageReport { req_id: 1, .. }))
            .count();
        assert_eq!(
            placeholder_count, 1,
            "repeated /usage while in flight must keep strictly 1 coalesced placeholder"
        );

        // 2. Typing while `/usage` is in flight stays 100% responsive and unaffected!
        let _ = tui.feed_input(b"still typing");
        assert_eq!(tui.draft(), "still typing");

        // 3. `/clear` + `/usage` while req 1 (gen 0) is still in flight queues gen-1 refresh!
        let _ = tui.feed_input(&[0x15]); // Ctrl+U clear draft
        let _ = tui.feed_input(b"/clear\r");
        let a2 = tui.feed_input(b"/usage\r");
        assert!(a2.is_empty(), "second /usage waits for stale req 1 before spawning");

        // 4. Stale req 1 completion is discarded AND triggers fresh req 2 for gen 1!
        let stale_report = crate::runtime_usage::parse_runtime_usage_json(
            br#"{"schema":"curator-runtime-usage/v1","providers":[{"id":"stale-prov","status":"ok","windows":[]}]}"#,
        )
        .map_err(CliError::runtime)?;
        let followup = tui.apply_runtime_usage_result(1, RuntimeUsageOutcome::Live(stale_report));
        assert_eq!(followup, Some(TuiAction::FetchRuntimeUsage { req_id: 2 }));
        let mid_screen = String::from_utf8(tui.render(20, 80, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(!mid_screen.contains("stale-prov"), "stale gen-0 result must be discarded");

        // 5. Gen-1 completion updates UsageReport in place, bumps transcript_rev, and keeps display_bytes accurate!
        let rev_before = tui.transcript_rev;
        let live_report = crate::runtime_usage::parse_runtime_usage_json(
            br#"{"schema":"curator-runtime-usage/v1","providers":[{"id":"agy","status":"ok","windows":[{"pool":"Gemini Models","window_label":"5h","remaining_pct":93.2}]}]}"#,
        )
        .map_err(CliError::runtime)?;
        assert_eq!(
            tui.apply_runtime_usage_result(2, RuntimeUsageOutcome::Live(live_report)),
            None
        );
        assert!(tui.transcript_rev > rev_before, "in-place update must bump transcript_rev");
        let expected_bytes: usize = tui.entries.iter().map(AcpTuiState::entry_bytes).sum();
        assert_eq!(tui.display_bytes, expected_bytes, "display_bytes must match exact entry sum");
        let final_screen = String::from_utf8(tui.render(20, 100, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(final_screen.contains("agy:"));
        assert!(final_screen.contains("93.2% left"));
        assert!(!final_screen.contains("fetching live provider quotas"));

        // 6. Maximum valid report (32 providers x 32 windows) stays strictly <= MAX_DISPLAY_BYTES!
        let a_big = tui.feed_input(b"/usage\r");
        assert_eq!(a_big, vec![TuiAction::FetchRuntimeUsage { req_id: 3 }]);
        let mut big_providers = Vec::with_capacity(32);
        for p_idx in 0..32usize {
            let mut wins = Vec::with_capacity(32);
            for w_idx in 0..32usize {
                wins.push(crate::runtime_usage::RuntimeUsageWindow {
                    id: format!("w-{w_idx}"),
                    label: String::new(),
                    pool: format!("pool-{w_idx}"),
                    window_label: format!("win-{w_idx}"),
                    kind: String::new(),
                    window_minutes: Some(300),
                    used_pct: Some(12.5),
                    remaining_pct: Some(87.5),
                    reset_at: "2027-01-01T00:00:00Z".to_owned(),
                });
            }
            big_providers.push(crate::runtime_usage::RuntimeUsageProvider {
                id: format!("prov-{p_idx}"),
                vendor: String::new(),
                harness: String::new(),
                plan: "pro".to_owned(),
                status: "ok".to_owned(),
                stale: false,
                error_code: String::new(),
                windows: wins,
                credits: None,
            });
        }
        let max_report = crate::runtime_usage::RuntimeUsageReport {
            partial: false,
            truncated: false,
            providers: big_providers,
        };
        assert_eq!(
            tui.apply_runtime_usage_result(3, RuntimeUsageOutcome::Live(max_report)),
            None
        );
        assert!(
            tui.display_bytes <= MAX_DISPLAY_BYTES,
            "max valid report exceeded display budget: {}",
            tui.display_bytes
        );
        let sum_after_big: usize = tui.entries.iter().map(AcpTuiState::entry_bytes).sum();
        assert_eq!(tui.display_bytes, sum_after_big);

        // 7. Fail-soft unavailable outcome renders closed error code cleanly!
        let a4 = tui.feed_input(b"/usage\r");
        assert_eq!(a4, vec![TuiAction::FetchRuntimeUsage { req_id: 4 }]);
        assert_eq!(
            tui.apply_runtime_usage_result(
                4,
                RuntimeUsageOutcome::Unavailable {
                    code: "usage_timeout",
                    cleanup_resolved: true,
                },
            ),
            None
        );
        let err_screen = String::from_utf8(tui.render(20, 100, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(err_screen.contains("unavailable (usage_timeout; session metering only)"));

        // 8. Unresolved cleanup (`cleanup_resolved: false`) on a stale-gen fetch
        //    MUST NEVER release single-fetch ownership AND MUST convert the queued
        //    visible placeholder in place IMMEDIATELY (`HS-ACP-012` R3 P2-3)!
        let a5 = tui.feed_input(b"/usage\r");
        assert_eq!(a5, vec![TuiAction::FetchRuntimeUsage { req_id: 5 }]);
        let _ = tui.feed_input(b"/clear\r");
        let a_q = tui.feed_input(b"/usage\r");
        assert!(a_q.is_empty());
        let rev_before_unres = tui.transcript_rev;
        let follow_unres = tui.apply_runtime_usage_result(
            5,
            RuntimeUsageOutcome::Unavailable {
                code: "usage_timeout",
                cleanup_resolved: false,
            },
        );
        assert_eq!(
            follow_unres, None,
            "unresolved cleanup must NOT launch queued refresh subprocess"
        );
        // IMMEDIATELY after stale completion (BEFORE any extra `/usage`!),
        // the queued placeholder must ALREADY display `usage_cleanup_unresolved`!
        assert!(
            tui.transcript_rev > rev_before_unres,
            "in-place queued placeholder update must bump transcript_rev"
        );
        let sum_after_unres: usize = tui.entries.iter().map(AcpTuiState::entry_bytes).sum();
        assert_eq!(tui.display_bytes, sum_after_unres);
        let immediate_screen = String::from_utf8(tui.render(20, 100, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(
            immediate_screen.contains("usage_cleanup_unresolved"),
            "queued placeholder must immediately convert to usage_cleanup_unresolved: {immediate_screen:?}"
        );
        assert!(
            !immediate_screen.contains("fetching live provider quotas"),
            "stale cleanup failure must not leave permanent fetching placeholder: {immediate_screen:?}"
        );
        let a_after = tui.feed_input(b"/usage\r");
        assert!(
            a_after.is_empty(),
            "subsequent /usage after unresolved cleanup must NOT spawn another subprocess"
        );
        let pois_screen = String::from_utf8(tui.render(20, 100, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(pois_screen.contains("usage_cleanup_unresolved"));
        Ok(())
    }

    #[tokio::test]
    async fn dir287_detach_cancels_usage_immediately_before_delayed_peer_and_retains_cleanup()
    -> Result<()> {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        // Real delayed attach peer socket: responds ok to `attach`, then stalls
        // indefinitely without replying to `detach` (`HS-ACP-012` Gate-2 R2 P2 #3).
        let tmp = tempfile::tempdir()?;
        let sock_path = tmp.path().join("attach-delay.sock");
        let listener = UnixListener::bind(&sock_path)?;
        let peer_task = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let (r, mut w) = stream.into_split();
                let mut line = String::new();
                let _ = BufReader::new(r).read_line(&mut line).await;
                let resp = serde_json::json!({
                    "code": "ok",
                    "state": {
                        "version": 1,
                        "execution": "seat-delay",
                        "epoch": 1,
                        "fence": "open",
                        "input_state": "idle",
                        "interactive_backend": "acp"
                    }
                });
                let _ = w.write_all(format!("{resp}\n").as_bytes()).await;
                // Hold connection open silently so detach handshake hits its 250ms timeout!
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });

        let client = ControlClient::unix(&sock_path, Duration::from_secs(2));
        let (_resp, stream) = client.attach_stream("seat-delay", 24, 80).await?;
        let (mut writer, mut reader) = stream.into_split();

        let cancelled_at = Arc::new(std::sync::Mutex::new(None::<Instant>));
        let cancelled_bg = Arc::clone(&cancelled_at);
        let finished = Arc::new(AtomicBool::new(false));
        let finished_bg = Arc::clone(&finished);
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let handle = tokio::spawn(async move {
            let _ = cancel_rx.wait_for(|&v| v).await;
            if let Ok(mut guard) = cancelled_bg.lock() {
                *guard = Some(Instant::now());
            }
            tokio::time::sleep(Duration::from_millis(350)).await;
            finished_bg.store(true, Ordering::Release);
            (
                1u64,
                RuntimeUsageOutcome::Cancelled {
                    cleanup_resolved: true,
                },
            )
        });

        let mut usage_task = Some((cancel_tx, handle));
        let mut pending_cleanup = None;
        let t_detach = Instant::now();
        initiate_local_detach_with_cancel(
            &mut writer,
            &mut reader,
            &mut usage_task,
            &mut pending_cleanup,
            250,
        )
        .await;
        assert!(usage_task.is_none());
        let cancel_elapsed = cancelled_at
            .lock()
            .ok()
            .and_then(|g| *g)
            .ok_or_else(|| CliError::runtime("usage cancel did not fire"))?
            .saturating_duration_since(t_detach);
        assert!(
            cancel_elapsed < Duration::from_millis(120),
            "local detach must cancel usage IMMEDIATELY before 250ms peer timeout: {cancel_elapsed:?}"
        );
        assert!(
            !finished.load(Ordering::Acquire),
            "teardown must still be running during 250ms peer wait"
        );
        await_usage_task_cleanup(pending_cleanup).await;
        assert!(
            finished.load(Ordering::Acquire),
            "detach cleanup MUST await full bounded teardown completion before returning"
        );
        peer_task.abort();

        // 2. End-to-end attach-loop test with combined input chunk (`prompt\r\x1dd`
        //    AND `/usage\r\x1dd`, `HS-ACP-012` R3 P2-4):
        //    (a) With an active usage task, `hello\r\x1dd` in ONE read signals
        //        usage cancellation IMMEDIATELY before the 250ms peer detach wait!
        //    (b) With NO active usage task, `/usage\r\x1dd` in ONE read suppresses
        //        spawning a new usage fetch (0 spawns)!
        for (label, prime_usage, combined_chunk, expected_spawns) in [
            ("prompt_and_detach", true, b"hello\r\x1dd".as_slice(), 1usize),
            ("usage_and_detach_suppressed", false, b"/usage\r\x1dd".as_slice(), 0usize),
        ] {
            let sock2 = tmp.path().join(format!("attach-loop-{label}.sock"));
            let listener2 = UnixListener::bind(&sock2)?;
            let peer2 = tokio::spawn(async move {
                if let Ok((stream, _)) = listener2.accept().await {
                    let (r, mut w) = stream.into_split();
                    let mut line = String::new();
                    let _ = BufReader::new(r).read_line(&mut line).await;
                    let resp = serde_json::json!({
                        "code": "ok",
                        "state": {
                            "version": 1,
                            "execution": "seat-loop",
                            "epoch": 1,
                            "fence": "open",
                            "input_state": "idle",
                            "interactive_backend": "acp"
                        }
                    });
                    let _ = w.write_all(format!("{resp}\n").as_bytes()).await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            });

            let client2 = ControlClient::unix(&sock2, Duration::from_secs(2));
            let (_resp2, stream2) = client2.attach_stream("seat-loop", 24, 80).await?;
            let (writer2, reader2) = stream2.into_split();
            let mut tui2 = AcpTuiState::new("seat-loop", "ctrl-] d");
            let mut detach2 = DetachFilter::new("ctrl-] d")?;
            let (input_tx, mut input_rx) =
                tokio::sync::mpsc::channel::<std::io::Result<Vec<u8>>>(8);
            let mut sigwinch = signal(SignalKind::window_change())?;
            let mut sigterm = signal(SignalKind::terminate())?;
            let mut sighup = signal(SignalKind::hangup())?;
            let mut sigint = signal(SignalKind::interrupt())?;
            let mut rows = 24u16;
            let mut cols = 80u16;

            let spawns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let spawns_bg = Arc::clone(&spawns);
            let cancel_ts = Arc::new(std::sync::Mutex::new(None::<Instant>));
            let cancel_ts_bg = Arc::clone(&cancel_ts);
            let teardown_done = Arc::new(AtomicBool::new(false));
            let teardown_done_bg = Arc::clone(&teardown_done);

            let send_time = Arc::new(std::sync::Mutex::new(None::<Instant>));
            let send_time_bg = Arc::clone(&send_time);
            let chunk_vec = combined_chunk.to_vec();
            let feeder = tokio::spawn(async move {
                if prime_usage {
                    let _ = input_tx.send(Ok(b"/usage\r".to_vec())).await;
                    tokio::time::sleep(Duration::from_millis(40)).await;
                }
                if let Ok(mut g) = send_time_bg.lock() {
                    *g = Some(Instant::now());
                }
                let _ = input_tx.send(Ok(chunk_vec)).await;
            });

            let (loop_res, cleanup2) = run_attach_session_loop(
                &mut tui2,
                &mut detach2,
                writer2,
                reader2,
                &mut input_rx,
                &mut rows,
                &mut cols,
                false,
                &mut sigwinch,
                &mut sigterm,
                &mut sighup,
                &mut sigint,
                |_| Ok(()),
                move |req_id| {
                    spawns_bg.fetch_add(1, Ordering::SeqCst);
                    let (tx, mut rx) = watch::channel(false);
                    let cts = Arc::clone(&cancel_ts_bg);
                    let td = Arc::clone(&teardown_done_bg);
                    let h = tokio::spawn(async move {
                        let _ = rx.wait_for(|&v| v).await;
                        if let Ok(mut g) = cts.lock() {
                            *g = Some(Instant::now());
                        }
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        td.store(true, Ordering::Release);
                        (
                            req_id,
                            RuntimeUsageOutcome::Cancelled {
                                cleanup_resolved: true,
                            },
                        )
                    });
                    (tx, h)
                },
            )
            .await;
            let _ = feeder.await;
            assert!(
                matches!(loop_res, Ok(AttachExitReason::Detached)),
                "{label}: expected Detached, got {loop_res:?}"
            );
            assert_eq!(
                spawns.load(Ordering::SeqCst),
                expected_spawns,
                "{label}: unexpected usage spawn count"
            );
            if prime_usage {
                let t0 = send_time
                    .lock()
                    .ok()
                    .and_then(|g| *g)
                    .ok_or_else(|| CliError::runtime("missing send time"))?;
                let t_cancel = cancel_ts
                    .lock()
                    .ok()
                    .and_then(|g| *g)
                    .ok_or_else(|| CliError::runtime("cancel did not fire"))?;
                let lag = t_cancel.saturating_duration_since(t0);
                assert!(
                    lag < Duration::from_millis(120),
                    "{label}: detach must signal usage cancel immediately before peer timeout: {lag:?}"
                );
                await_usage_task_cleanup(cleanup2).await;
                assert!(teardown_done.load(Ordering::Acquire));
            }
            peer2.abort();
        }
        Ok(())
    }

    fn make_staged_png(name: &str, payload_len: usize) -> StagedLocalImage {
        let mut bytes = Vec::with_capacity(payload_len.max(32));
        bytes.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        bytes.extend_from_slice(b"\x00\x00\x00\x0dIHDR");
        while bytes.len() < payload_len.max(32) {
            bytes.push((bytes.len() & 0xff) as u8);
        }
        let sha256 = sanctuary_wire::sha256_hex(&bytes);
        StagedLocalImage {
            name: name.to_owned(),
            mime_type: "image/png".to_owned(),
            byte_len: bytes.len() as u32,
            sha256,
            bytes,
        }
    }

    fn enable_image_caps(tui: &mut AcpTuiState, agent_supports_images: bool) {
        tui.apply_event(AcpAttachEvent::Capabilities {
            seq: 1,
            supports_promote_queued: true,
            supports_image_attachments: true,
            agent_supports_images,
            max_image_bytes: MAX_ACP_IMAGE_BYTES as u32,
            max_turn_images: MAX_ACP_TURN_IMAGES as u8,
            max_turn_image_bytes: MAX_ACP_TURN_IMAGE_BYTES as u32,
        });
    }

    #[test]
    fn dir294_attach_upload_stop_and_wait_composer_rev_and_decstbm_pill() -> Result<()> {
        let mut tui = AcpTuiState::new("seat-img", "ctrl-] d");
        let base_layout = tui.compute_layout(24, 100);
        assert!(!base_layout.has_attachment_row);
        assert!(!base_layout.has_warning_row);

        // 1. Before image Capabilities: /attach refuses cleanly with `acp_image_unsupported`.
        let acts0 = tui.feed_input(b"/attach /tmp/x.png\r");
        assert!(acts0.is_empty());
        assert!(
            tui.local_warning()
                .is_some_and(|w| w.contains("acp_image_unsupported"))
        );

        // 2. Enable daemon + agent image capabilities.
        enable_image_caps(&mut tui, true);
        assert!(tui.daemon_supports_image_attachments());
        assert!(tui.agent_supports_images());

        // 3. `/attach` emits `LoadLocalImage`; Enter while load is inflight refuses cleanly!
        let acts1 = tui.feed_input(b"/attach /tmp/shot.png\r");
        assert_eq!(acts1.len(), 1);
        let load_gen = match &acts1[0] {
            TuiAction::LoadLocalImage { load_gen, path, .. } => {
                assert_eq!(path, "/tmp/shot.png");
                *load_gen
            }
            other => return Err(CliError::runtime(format!("unexpected action: {other:?}"))),
        };
        assert!(tui.is_image_load_inflight());
        let enter_blocked = tui.feed_input(b"\r");
        assert!(enter_blocked.is_empty());
        assert!(
            tui.local_warning()
                .is_some_and(|w| w.contains("waiting for image load"))
        );

        // 4. Complete load -> attachment pill grows dock by 1 row & resizes DECSTBM!
        let img1 = make_staged_png("shot.png", MAX_ACP_MEDIA_CHUNK_BYTES + 100);
        let rev_before = tui.composer_rev();
        tui.apply_local_image_loaded(load_gen, Ok(img1.clone()));
        assert!(!tui.is_image_load_inflight());
        assert_eq!(tui.composer_attachments().len(), 1);
        assert!(tui.composer_rev() > rev_before);

        let att_layout = tui.compute_layout(24, 100);
        assert!(att_layout.has_attachment_row);
        assert_eq!(att_layout.dock_rows, base_layout.dock_rows + 1);
        assert_eq!(att_layout.transcript_rows, base_layout.transcript_rows - 1);
        let screen = String::from_utf8(tui.render_optimal(24, 100, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(screen.contains("shot.png"));
        assert!(screen.contains(&format!("\x1b[1;{}r", att_layout.transcript_rows)));

        // 5. Image-only Enter (empty text!) kicks off Stop-and-Wait upload:
        //    media_begin -> media_chunk(0) -> media_chunk(1) -> media_end -> prompt!
        let begin_acts = tui.feed_input(b"\r");
        assert_eq!(begin_acts.len(), 1);
        let TuiAction::SendFrame(begin_f) = &begin_acts[0] else {
            return Err(CliError::runtime("expected media_begin frame"));
        };
        assert_eq!(begin_f.kind, "media_begin");
        let begin_req: AcpMediaBegin = serde_json::from_slice(&begin_f.data)?;
        assert_eq!(begin_req.name, "shot.png");
        assert_eq!(begin_req.byte_len, img1.byte_len);

        let mid = "0123456789abcdef0123456789abcdef";
        let c0_acts = tui.apply_event_with_actions(
            AcpAttachEvent::media_ack(
                2,
                &begin_req.req_id,
                &begin_req.upload_id,
                "begin",
                true,
                mid,
                "ok",
                "",
            ),
            Instant::now(),
            0,
        );
        assert_eq!(c0_acts.len(), 1);
        let TuiAction::SendFrame(c0_f) = &c0_acts[0] else {
            return Err(CliError::runtime("expected media_chunk 0"));
        };
        assert_eq!(c0_f.kind, "media_chunk");
        let c0_req: AcpMediaChunk = serde_json::from_slice(&c0_f.data)?;
        assert_eq!(c0_req.seq, 0);

        let c1_acts = tui.apply_event_with_actions(
            AcpAttachEvent::media_ack(
                3,
                &c0_req.req_id,
                &c0_req.upload_id,
                "chunk",
                true,
                mid,
                "ok",
                "",
            ),
            Instant::now(),
            0,
        );
        assert_eq!(c1_acts.len(), 1);
        let TuiAction::SendFrame(c1_f) = &c1_acts[0] else {
            return Err(CliError::runtime("expected media_chunk 1"));
        };
        let c1_req: AcpMediaChunk = serde_json::from_slice(&c1_f.data)?;
        assert_eq!(c1_req.seq, 1);

        let end_acts = tui.apply_event_with_actions(
            AcpAttachEvent::media_ack(
                4,
                &c1_req.req_id,
                &c1_req.upload_id,
                "chunk",
                true,
                mid,
                "ok",
                "",
            ),
            Instant::now(),
            0,
        );
        assert_eq!(end_acts.len(), 1);
        let TuiAction::SendFrame(end_f) = &end_acts[0] else {
            return Err(CliError::runtime("expected media_end"));
        };
        assert_eq!(end_f.kind, "media_end");
        let end_req: AcpMediaEnd = serde_json::from_slice(&end_f.data)?;
        assert_eq!(end_req.expected_chunks, 2);
        assert_eq!(end_req.media_id, mid);

        let prompt_acts = tui.apply_event_with_actions(
            AcpAttachEvent::media_ack(
                5,
                &end_req.req_id,
                &end_req.upload_id,
                "end",
                true,
                mid,
                "ok",
                "",
            ),
            Instant::now(),
            0,
        );
        assert_eq!(prompt_acts.len(), 1);
        let TuiAction::SendFrame(prompt_f) = &prompt_acts[0] else {
            return Err(CliError::runtime("expected prompt frame"));
        };
        assert_eq!(prompt_f.kind, "prompt");
        let prompt_req: AcpPromptSubmit = serde_json::from_slice(&prompt_f.data)?;
        assert_eq!(prompt_req.text, "");
        assert_eq!(prompt_req.media_ids, vec![mid.to_owned()]);

        // 6. PromptAck(accepted=true) with matching `composer_rev` clears draft + attachments!
        tui.apply_event(AcpAttachEvent::prompt_ack(
            6,
            &prompt_req.req_id,
            true,
            "ok",
            "queued",
        ));
        assert!(tui.composer_attachments().is_empty());
        assert!(!tui.compute_layout(24, 100).has_attachment_row);

        // 7. Unified `composer_rev` race: editing draft while PromptAck is inflight
        //    MUST NOT wipe either the edited draft or staged attachment!
        let load_acts2 = tui.feed_input(b"/attach /tmp/second.png\r");
        let TuiAction::LoadLocalImage { load_gen: g2, .. } = load_acts2[0] else {
            return Err(CliError::runtime("expected LoadLocalImage"));
        };
        tui.apply_local_image_loaded(g2, Ok(make_staged_png("second.png", 64)));
        let _ = tui.feed_input(b"first msg");
        let mb2 = tui.feed_input(b"\r");
        let TuiAction::SendFrame(mb2_f) = &mb2[0] else {
            return Err(CliError::runtime("expected media_begin 2"));
        };
        let mb2_req: AcpMediaBegin = serde_json::from_slice(&mb2_f.data)?;
        // User starts editing draft mid-upload -> bumps `composer_rev`!
        let _ = tui.feed_input(b" edited");
        let c2 = tui.apply_event_with_actions(
            AcpAttachEvent::media_ack(
                7,
                &mb2_req.req_id,
                &mb2_req.upload_id,
                "begin",
                true,
                mid,
                "ok",
                "",
            ),
            Instant::now(),
            0,
        );
        let TuiAction::SendFrame(c2_f) = &c2[0] else {
            return Err(CliError::runtime("expected chunk"));
        };
        let c2_req: AcpMediaChunk = serde_json::from_slice(&c2_f.data)?;
        let e2 = tui.apply_event_with_actions(
            AcpAttachEvent::media_ack(
                8,
                &c2_req.req_id,
                &c2_req.upload_id,
                "chunk",
                true,
                mid,
                "ok",
                "",
            ),
            Instant::now(),
            0,
        );
        let TuiAction::SendFrame(e2_f) = &e2[0] else {
            return Err(CliError::runtime("expected end"));
        };
        let e2_req: AcpMediaEnd = serde_json::from_slice(&e2_f.data)?;
        let p2 = tui.apply_event_with_actions(
            AcpAttachEvent::media_ack(
                9,
                &e2_req.req_id,
                &e2_req.upload_id,
                "end",
                true,
                mid,
                "ok",
                "",
            ),
            Instant::now(),
            0,
        );
        let TuiAction::SendFrame(p2_f) = &p2[0] else {
            return Err(CliError::runtime("expected prompt 2"));
        };
        let p2_req: AcpPromptSubmit = serde_json::from_slice(&p2_f.data)?;
        assert_eq!(p2_req.text, "first msg");
        tui.apply_event(AcpAttachEvent::prompt_ack(
            10,
            &p2_req.req_id,
            true,
            "ok",
            "queued",
        ));
        assert_eq!(tui.draft(), "first msg edited");
        assert_eq!(tui.composer_attachments().len(), 1);
        Ok(())
    }

    #[test]
    fn dir294_paste_heuristic_detach_esc_abort_and_transcript_summary() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let real_png = dir.path().join("screen.png");
        let staged_png = make_staged_png("screen.png", 128);
        std::fs::write(&real_png, &staged_png.bytes)?;
        let missing_png = dir.path().join("missing.png");

        let mut tui = AcpTuiState::new("seat-paste", "ctrl-] d");
        enable_image_caps(&mut tui, true);

        // 1. Pasting a non-existent `.png` path performs ZERO sync FS probes (`P1-7`),
        //    emits `LoadLocalImage`, and falls back cleanly to plain draft text on
        //    correlated `attachment_not_found` from the detached loader!
        let paste_missing = format!("\x1b[200~{}\x1b[201~", missing_png.to_string_lossy());
        let acts_m = tui.feed_input(paste_missing.as_bytes());
        assert_eq!(acts_m.len(), 1);
        let TuiAction::LoadLocalImage {
            load_gen: gm,
            path: pm,
            max_remaining_bytes: rem_m,
        } = &acts_m[0]
        else {
            return Err(CliError::runtime("expected lexical LoadLocalImage for missing paste"));
        };
        let load_err = crate::local_media::load_local_image_sync(pm, *rem_m);
        assert!(matches!(&load_err, Err(e) if e.code == "attachment_not_found"));
        tui.apply_local_image_loaded(*gm, load_err);
        assert_eq!(tui.draft(), missing_png.to_string_lossy());
        assert!(tui.local_warning().is_none(), "NotFound paste fallback must not warn");

        // 1a. Gate-2 R2 P2-5: intervening typing, cursor movement, and explicit
        //     cancellation during async `NotFound` paste lookup!
        //     (i) Typing during lookup preserves pasted text at original paste offset!
        let _ = tui.feed_input(b"\x15");
        let acts_t = tui.feed_input(paste_missing.as_bytes());
        let TuiAction::LoadLocalImage { load_gen: gt, path: pt, max_remaining_bytes: rem_t } = &acts_t[0] else {
            return Err(CliError::runtime("expected LoadLocalImage for typing case"));
        };
        let _ = tui.feed_input(b" after");
        let err_t = crate::local_media::load_local_image_sync(pt, *rem_t);
        tui.apply_local_image_loaded(*gt, err_t);
        assert_eq!(
            tui.draft(),
            format!("{} after", missing_png.to_string_lossy()),
            "typing during lookup must preserve pasted text at original paste offset"
        );
        //     (ii) Cursor movement during lookup inserts at ORIGINAL paste offset, NOT moved cursor!
        let _ = tui.feed_input(b"\x15ab");
        let acts_c = tui.feed_input(paste_missing.as_bytes());
        let TuiAction::LoadLocalImage { load_gen: gc, path: pc, max_remaining_bytes: rem_c } = &acts_c[0] else {
            return Err(CliError::runtime("expected LoadLocalImage for cursor case"));
        };
        let _ = tui.feed_input(b"\x1b[D"); // Left arrow moves cursor between 'a' and 'b'
        let err_c = crate::local_media::load_local_image_sync(pc, *rem_c);
        tui.apply_local_image_loaded(*gc, err_c);
        assert_eq!(
            tui.draft(),
            format!("ab{}", missing_png.to_string_lossy()),
            "cursor movement during lookup must still insert at original paste offset"
        );
        //     (ii-b) Combined cursor movement + preceding insert/delete (`R3 P2-2`):
        //            Start with "ab", paste `/missing.png` at end, Ctrl-A + type 'X' + 'Y' + Backspace ->
        //            pending offset tracks preceding edits (`2 -> 3 -> 4 -> 3`) and inserts after "Xab"!
        let _ = tui.feed_input(b"\x15ab");
        let acts_cb = tui.feed_input(paste_missing.as_bytes());
        let TuiAction::LoadLocalImage { load_gen: gcb, path: pcb, max_remaining_bytes: rem_cb } = &acts_cb[0] else {
            return Err(CliError::runtime("expected LoadLocalImage for combined edit case"));
        };
        let _ = tui.feed_input(b"\x01XY\x7f"); // Ctrl-A, insert 'X', 'Y', Backspace 'Y' -> "Xab"
        let err_cb = crate::local_media::load_local_image_sync(pcb, *rem_cb);
        tui.apply_local_image_loaded(*gcb, err_cb);
        assert_eq!(
            tui.draft(),
            format!("Xab{}", missing_png.to_string_lossy()),
            "preceding insert/delete before paste point must shift pending paste offset cleanly (R3 P2-2)"
        );
        //     (iii) Explicit Ctrl-C cancellation during lookup discards fallback cleanly!
        let _ = tui.feed_input(b"\x15");
        let acts_x = tui.feed_input(paste_missing.as_bytes());
        let TuiAction::LoadLocalImage { load_gen: gx, path: px, max_remaining_bytes: rem_x } = &acts_x[0] else {
            return Err(CliError::runtime("expected LoadLocalImage for cancel case"));
        };
        let _ = tui.feed_input(b"\x03");
        let err_x = crate::local_media::load_local_image_sync(px, *rem_x);
        tui.apply_local_image_loaded(*gx, err_x);
        assert!(tui.draft().is_empty(), "explicit Ctrl-C cancel must suppress late paste fallback");

        // 1b. Pasting a symlink `.png` path MUST surface the exact refusal (NEVER fallback)!
        let link_png = dir.path().join("link.png");
        std::os::unix::fs::symlink(&real_png, &link_png)?;
        let _ = tui.feed_input(b"\x15");
        let paste_link = format!("\x1b[200~{}\x1b[201~", link_png.to_string_lossy());
        let acts_l = tui.feed_input(paste_link.as_bytes());
        assert_eq!(acts_l.len(), 1);
        let TuiAction::LoadLocalImage {
            load_gen: gl,
            path: pl,
            max_remaining_bytes: rem_l,
        } = &acts_l[0]
        else {
            return Err(CliError::runtime("expected lexical LoadLocalImage for symlink paste"));
        };
        let link_err = crate::local_media::load_local_image_sync(pl, *rem_l);
        assert!(matches!(&link_err, Err(e) if e.code == "invalid_attachment"));
        tui.apply_local_image_loaded(*gl, link_err);
        assert!(tui.draft().is_empty(), "symlink refusal must NOT paste path into draft");
        assert!(tui.local_warning().is_some_and(|w| w.contains("invalid_attachment")));

        // 2. Pasting an existing `.png` preserves draft text and triggers `LoadLocalImage`!
        let _ = tui.feed_input(b"\x15check this: ");
        let paste_real = format!("\x1b[200~{}\x1b[201~", real_png.to_string_lossy());
        let acts_r = tui.feed_input(paste_real.as_bytes());
        assert_eq!(acts_r.len(), 1);
        assert_eq!(tui.draft(), "check this: ");
        let TuiAction::LoadLocalImage { load_gen: g1, .. } = acts_r[0] else {
            return Err(CliError::runtime("expected pasted LoadLocalImage"));
        };
        tui.apply_local_image_loaded(g1, Ok(staged_png.clone()));
        assert_eq!(tui.composer_attachments().len(), 1);

        // 3. Stage a second image, start upload, let image 0 finish and fail image 1 ->
        //    must emit `media_abort` strictly for image 0's `upload_id` and preserve composer!
        let a2 = tui.feed_input(b"\x15/attach /tmp/two.png\r");
        let TuiAction::LoadLocalImage { load_gen: g2, .. } = a2[0] else {
            return Err(CliError::runtime("expected LoadLocalImage 2"));
        };
        tui.apply_local_image_loaded(g2, Ok(make_staged_png("two.png", 64)));
        assert_eq!(tui.composer_attachments().len(), 2);

        let mb0 = tui.feed_input(b"\r");
        let TuiAction::SendFrame(mb0_f) = &mb0[0] else {
            return Err(CliError::runtime("expected begin 0"));
        };
        let mb0_req: AcpMediaBegin = serde_json::from_slice(&mb0_f.data)?;
        let mid0 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let mc0 = tui.apply_event_with_actions(
            AcpAttachEvent::media_ack(1, &mb0_req.req_id, &mb0_req.upload_id, "begin", true, mid0, "ok", ""),
            Instant::now(),
            0,
        );
        let TuiAction::SendFrame(mc0_f) = &mc0[0] else {
            return Err(CliError::runtime("expected chunk 0"));
        };
        let mc0_req: AcpMediaChunk = serde_json::from_slice(&mc0_f.data)?;
        let me0 = tui.apply_event_with_actions(
            AcpAttachEvent::media_ack(2, &mc0_req.req_id, &mc0_req.upload_id, "chunk", true, mid0, "ok", ""),
            Instant::now(),
            0,
        );
        let TuiAction::SendFrame(me0_f) = &me0[0] else {
            return Err(CliError::runtime("expected end 0"));
        };
        let me0_req: AcpMediaEnd = serde_json::from_slice(&me0_f.data)?;
        let mb1 = tui.apply_event_with_actions(
            AcpAttachEvent::media_ack(3, &me0_req.req_id, &me0_req.upload_id, "end", true, mid0, "ok", ""),
            Instant::now(),
            0,
        );
        let TuiAction::SendFrame(mb1_f) = &mb1[0] else {
            return Err(CliError::runtime("expected begin 1"));
        };
        let mb1_req: AcpMediaBegin = serde_json::from_slice(&mb1_f.data)?;
        // Fail image 1 begin -> client must abort ONLY `mb0_req.upload_id`!
        let ab = tui.apply_event_with_actions(
            AcpAttachEvent::media_ack(
                4,
                &mb1_req.req_id,
                &mb1_req.upload_id,
                "begin",
                false,
                "",
                "media_spool_full",
                "spool full",
            ),
            Instant::now(),
            0,
        );
        assert_eq!(ab.len(), 1);
        let TuiAction::SendFrame(ab_f) = &ab[0] else {
            return Err(CliError::runtime("expected media_abort for staged image 0"));
        };
        assert_eq!(ab_f.kind, "media_abort");
        let ab_req: AcpMediaAbort = serde_json::from_slice(&ab_f.data)?;
        assert_eq!(ab_req.upload_id, mb0_req.upload_id);
        let done_ab = tui.apply_event_with_actions(
            AcpAttachEvent::media_ack(5, &ab_req.req_id, &ab_req.upload_id, "abort", true, "", "ok", ""),
            Instant::now(),
            0,
        );
        assert!(done_ab.is_empty());
        assert!(!tui.is_uploading_media());
        assert_eq!(tui.composer_attachments().len(), 2);
        assert!(
            tui.local_warning()
                .is_some_and(|w| w.contains("media_spool_full"))
        );

        // 4. `/detach 1` removes only the first image; idle standalone Esc clears remaining!
        let _ = tui.feed_input(b"/detach 1\r");
        assert_eq!(tui.composer_attachments().len(), 1);
        assert_eq!(tui.composer_attachments()[0].name, "two.png");
        let _ = tui.feed_input(b"\x1b");
        let (esc_acts, _) = tui.flush_standalone_esc_timeout(None);
        assert!(esc_acts.is_empty());
        assert!(tui.composer_attachments().is_empty());

        // 5. Transcript TurnStart attachment summary rendering (both Unicode & ASCII, text+img & img-only).
        tui.apply_event(AcpAttachEvent::TurnStart {
            seq: 10,
            turn_id: "t-img-1".into(),
            source: "human".into(),
            text: "inspect".into(),
            continuation: false,
            attachments: vec![AcpAttachmentSummary {
                name: "shot.png".into(),
                mime_type: "image/png".into(),
                byte_len: 2048,
            }],
        });
        tui.apply_event(AcpAttachEvent::TurnStart {
            seq: 11,
            turn_id: "t-img-2".into(),
            source: "human".into(),
            text: String::new(),
            continuation: false,
            attachments: vec![AcpAttachmentSummary {
                name: "only.jpg".into(),
                mime_type: "image/jpeg".into(),
                byte_len: 512,
            }],
        });
        let rendered = String::from_utf8(tui.render(24, 100, false))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        assert!(rendered.contains("1 image attached (shot.png 2 KB)"));
        assert!(rendered.contains("1 image attached (only.jpg 512 B)"));
        Ok(())
    }

    #[tokio::test]
    async fn dir294_client_writer_saturation_and_immediate_detach_on_stalled_peer() -> Result<()> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let tmp = tempfile::tempdir()?;
        let sock = tmp.path().join("stalled-peer.sock");
        let listener = UnixListener::bind(&sock)?;
        let peer = tokio::spawn(async move {
            // Serve 2 sequential stalled-peer connections (Part A: writer saturation
            // & media correlation disconnect; Part B: loop detach under real saturation).
            for _ in 0..2 {
                if let Ok((stream, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let (r, mut w) = stream.into_split();
                        let mut line = String::new();
                        let _ = BufReader::new(r).read_line(&mut line).await;
                        let resp = serde_json::json!({
                            "code": "ok",
                            "state": {
                                "version": 1,
                                "execution": "seat-stall",
                                "epoch": 1,
                                "fence": "open",
                                "input_state": "idle",
                                "interactive_backend": "acp"
                            }
                        });
                        let _ = w.write_all(format!("{resp}\n").as_bytes()).await;
                        // Stop reading entirely so the kernel socket send buffer & `data_tx` saturate!
                        tokio::time::sleep(Duration::from_secs(10)).await;
                    });
                }
            }
        });

        // Part A (`P2-4` + `P2-6`): establish REAL `ClientFrameWriter` saturation on a
        // stalled peer, assert media-bearing `prompt` & `media_begin` fail closed with
        // `attach_write_queue_saturated` (preserving upload correlation!) while plain
        // non-media `prompt` returns `Ok(())`, and verify `detach_and_abort` completes
        // promptly (`< 700ms`) even while `data_tx` is 100% saturated!
        {
            let client = ControlClient::unix(&sock, Duration::from_secs(2));
            let (_resp, stream) = client.attach_stream("seat-stall", 24, 80).await?;
            let (writer, mut reader) = stream.into_split();
            let fw = ClientFrameWriter::spawn(writer);
            let big_payload = encode_acp_prompt_frame(&AcpPromptSubmit {
                req_id: "fill".into(),
                text: "X".repeat(24 * 1024),
                media_ids: Vec::new(),
            })
            .map_err(CliError::runtime)?;
            let mut saturated = false;
            for _ in 0..256 {
                match fw.try_send_frame(big_payload.clone()) {
                    EnqueueOutcome::Queued => {
                        tokio::task::yield_now().await;
                    }
                    EnqueueOutcome::Saturated => {
                        saturated = true;
                        break;
                    }
                    EnqueueOutcome::Closed => {
                        return Err(CliError::runtime("writer closed before saturation"));
                    }
                }
            }
            assert!(saturated, "stalled peer MUST drive ClientFrameWriter to real EnqueueOutcome::Saturated");

            let mut tui_sat = AcpTuiState::new("seat-stall", "ctrl-] d");
            enable_image_caps(&mut tui_sat, true);
            let mut usage_task: Option<UsageFetchTask> = None;
            let mut img_loader = LocalImageLoader::new();
            let mut noop_usage = |req_id: u64| {
                let (tx, _rx) = watch::channel(false);
                let h = tokio::spawn(async move {
                    (
                        req_id,
                        RuntimeUsageOutcome::Cancelled {
                            cleanup_resolved: true,
                        },
                    )
                });
                (tx, h)
            };
            // Plain text prompt on saturated writer stays connected & preserves draft:
            let plain_acts = tui_sat.feed_input(b"keep draft\r");
            dispatch_tui_actions(
                &mut tui_sat,
                plain_acts,
                false,
                &fw,
                &mut usage_task,
                &mut img_loader,
                &mut noop_usage,
            )?;
            assert_eq!(tui_sat.draft(), "keep draft");
            assert!(tui_sat.pending_submit_req_id().is_none());

            // Media-bearing upload (`media_begin`) on saturated writer MUST fail closed
            // (`attach_write_queue_saturated`) AND retain upload correlation!
            let load_acts = tui_sat.feed_input(b"\x15/attach /tmp/sat.png\r");
            let TuiAction::LoadLocalImage { load_gen: gs, .. } = load_acts[0] else {
                return Err(CliError::runtime("expected LoadLocalImage"));
            };
            tui_sat.apply_local_image_loaded(gs, Ok(make_staged_png("sat.png", 64)));
            let mb_acts = tui_sat.feed_input(b"\r");
            let sat_err = dispatch_tui_actions(
                &mut tui_sat,
                mb_acts,
                false,
                &fw,
                &mut usage_task,
                &mut img_loader,
                &mut noop_usage,
            )
            .err()
            .ok_or_else(|| CliError::runtime("expected attach_write_queue_saturated on media frame"))?;
            assert!(
                sat_err.to_string().contains("attach_write_queue_saturated"),
                "unexpected err: {sat_err}"
            );
            assert!(
                tui_sat.is_uploading_media(),
                "media upload correlation must remain intact after saturation disconnect trigger"
            );
            let aborts = tui_sat.take_abort_frames_for_detach();
            assert_eq!(aborts.len(), 1, "take_abort_frames_for_detach must retain failed upload_id");

            // Control `detach` path MUST still complete boundedly (< 700ms) while `data_tx` is full!
            let td = Instant::now();
            fw.detach_and_abort(aborts, &mut reader, 250).await;
            assert!(
                td.elapsed() < Duration::from_millis(700),
                "detach_and_abort on saturated writer must stay bounded: {:?}",
                td.elapsed()
            );
        }

        // Part B: Verify media-bearing final `prompt` saturation retains `pending_submit_upload_ids`
        //         and returns `must_disconnect = true`, plus live `run_attach_session_loop`
        //         `Ctrl-] d` detach returns promptly on stalled peer!
        {
            let mut tui_p = AcpTuiState::new("seat-stall", "ctrl-] d");
            enable_image_caps(&mut tui_p, true);
            let la = tui_p.feed_input(b"/attach /tmp/p.png\r");
            let TuiAction::LoadLocalImage { load_gen: gp, .. } = la[0] else {
                return Err(CliError::runtime("expected LoadLocalImage"));
            };
            tui_p.apply_local_image_loaded(gp, Ok(make_staged_png("p.png", 64)));
            let mb = tui_p.feed_input(b"\r");
            let TuiAction::SendFrame(mbf) = &mb[0] else {
                return Err(CliError::runtime("expected begin"));
            };
            let mbr: AcpMediaBegin = serde_json::from_slice(&mbf.data)?;
            let mid = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
            let mc = tui_p.apply_event_with_actions(
                AcpAttachEvent::media_ack(1, &mbr.req_id, &mbr.upload_id, "begin", true, mid, "ok", ""),
                Instant::now(),
                0,
            );
            let TuiAction::SendFrame(mcf) = &mc[0] else {
                return Err(CliError::runtime("expected chunk"));
            };
            let mcr: AcpMediaChunk = serde_json::from_slice(&mcf.data)?;
            let me = tui_p.apply_event_with_actions(
                AcpAttachEvent::media_ack(2, &mcr.req_id, &mcr.upload_id, "chunk", true, mid, "ok", ""),
                Instant::now(),
                0,
            );
            let TuiAction::SendFrame(mef) = &me[0] else {
                return Err(CliError::runtime("expected end"));
            };
            let mer: AcpMediaEnd = serde_json::from_slice(&mef.data)?;
            let pf = tui_p.apply_event_with_actions(
                AcpAttachEvent::media_ack(3, &mer.req_id, &mer.upload_id, "end", true, mid, "ok", ""),
                Instant::now(),
                0,
            );
            assert!(matches!(&pf[0], TuiAction::SendFrame(f) if f.kind == "prompt"));
            assert!(
                tui_p.on_send_saturated("prompt"),
                "saturated media-bearing prompt MUST signal disconnect"
            );
            let aborts_p = tui_p.take_abort_frames_for_detach();
            assert_eq!(aborts_p.len(), 1, "staged upload_id must remain correlated across prompt saturation");
        }

        let client = ControlClient::unix(&sock, Duration::from_secs(2));
        let (_resp, stream) = client.attach_stream("seat-stall", 24, 80).await?;
        let (writer, reader) = stream.into_split();
        let mut tui = AcpTuiState::new("seat-stall", "ctrl-] d");
        let mut detach = DetachFilter::new("ctrl-] d")?;
        let (input_tx, mut input_rx) = tokio::sync::mpsc::channel::<std::io::Result<Vec<u8>>>(8);
        let mut sigwinch = signal(SignalKind::window_change())?;
        let mut sigterm = signal(SignalKind::terminate())?;
        let mut sighup = signal(SignalKind::hangup())?;
        let mut sigint = signal(SignalKind::interrupt())?;
        let mut rows = 24u16;
        let mut cols = 80u16;

        let t0 = Instant::now();
        let feeder = tokio::spawn(async move {
            let _ = input_tx.send(Ok(b"\x1dd".to_vec())).await;
        });
        let (res, _) = run_attach_session_loop(
            &mut tui,
            &mut detach,
            writer,
            reader,
            &mut input_rx,
            &mut rows,
            &mut cols,
            false,
            &mut sigwinch,
            &mut sigterm,
            &mut sighup,
            &mut sigint,
            |_| Ok(()),
            |req_id| {
                let (tx, _rx) = watch::channel(false);
                let h = tokio::spawn(async move {
                    (
                        req_id,
                        RuntimeUsageOutcome::Cancelled {
                            cleanup_resolved: true,
                        },
                    )
                });
                (tx, h)
            },
        )
        .await;
        let _ = feeder.await;
        assert!(matches!(res, Ok(AttachExitReason::Detached)));
        assert!(
            t0.elapsed() < Duration::from_millis(700),
            "Ctrl-] d detach must return promptly on stalled peer: {:?}",
            t0.elapsed()
        );
        peer.abort();
        Ok(())
    }
}
