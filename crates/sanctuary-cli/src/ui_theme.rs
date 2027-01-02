//! 2-level `"ui"` mini-brandbook & terminal color-profile resolver (`DIR-264`).
//!
//! Resolves styling and layout density deterministically with ZERO new config
//! files:
//! 1. Built-in preset (`antigravity-dark`, `high-contrast`, `light`, `mono`)
//! 2. Global host default: `"ui"` inside `$CURATOR_CONFIG` or
//!    `<curator_root>/config.json` (when `<home>` ends with `host`) /
//!    `<home>/config.json`
//! 3. Per-seat override (local attach ONLY — skipped on `--remote`):
//!    `"ui"` inside `<session_dir>/launch.json`
//! 4. Explicit CLI overrides: `--ui-config <path>`, then `--ui-theme <preset>`
//!
//! All file reads use `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, assert regular
//! files, cap reads at 256 KiB, reject duplicate JSON keys, ignore unknown
//! sibling keys outside `"ui"`, and strictly validate `"ui"` with
//! `deny_unknown_fields` and `#RRGGBB`-only color parsing (zero raw ANSI).

use sanctuary_wire::{
    LAUNCH_SPEC_VERSION, LaunchCompaction, MAX_LAUNCH_SPEC_JSON_DEPTH, parse_launch_spec_json,
    reject_duplicate_json_keys_with_max_depth, sanitize_terminal_text,
};
use serde::{Deserialize, Deserializer};
use std::{
    fs::OpenOptions,
    io::{ErrorKind, Read},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

pub const MAX_UI_CONFIG_BYTES: usize = 256 * 1024;
pub const MIN_INPUT_ROWS: usize = 1;
pub const MAX_INPUT_ROWS: usize = 20;
pub const DEFAULT_INPUT_ROWS: usize = 10;
pub const MAX_TASK_ROWS: usize = 10;
pub const DEFAULT_TASK_ROWS: usize = 5;

/// Validated 24-bit RGB color parsed strictly from 7-byte ASCII `#RRGGBB`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HexColor {
    r: u8,
    g: u8,
    b: u8,
}

impl HexColor {
    pub const fn from_rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    pub fn parse(raw: &str) -> std::result::Result<Self, String> {
        let b = raw.as_bytes();
        if b.len() != 7 || b[0] != b'#' || !b[1..].iter().all(u8::is_ascii_hexdigit) {
            return Err("invalid hex color (expected #RRGGBB)".to_owned());
        }
        let r = u8::from_str_radix(&raw[1..3], 16)
            .map_err(|_| "invalid hex red channel".to_owned())?;
        let g = u8::from_str_radix(&raw[3..5], 16)
            .map_err(|_| "invalid hex green channel".to_owned())?;
        let bl = u8::from_str_radix(&raw[5..7], 16)
            .map_err(|_| "invalid hex blue channel".to_owned())?;
        Ok(Self { r, g, b: bl })
    }

    pub const fn rgb(self) -> (u8, u8, u8) {
        (self.r, self.g, self.b)
    }

    /// Nearest xterm-256 color index (6x6x6 cube `16..=231` or grayscale `232..=255`).
    pub fn to_ansi256(self) -> u8 {
        const CUBE_LEVELS: [u8; 6] = [0, 95, 135, 175, 215, 255];
        let mut best_idx = 16u8;
        let mut best_dist = u32::MAX;

        let sq_dist = |r1: u8, g1: u8, b1: u8, r2: u8, g2: u8, b2: u8| -> u32 {
            let dr = i32::from(r1) - i32::from(r2);
            let dg = i32::from(g1) - i32::from(g2);
            let db = i32::from(b1) - i32::from(b2);
            (dr * dr + dg * dg + db * db) as u32
        };

        for (ri, &rv) in CUBE_LEVELS.iter().enumerate() {
            for (gi, &gv) in CUBE_LEVELS.iter().enumerate() {
                for (bi, &bv) in CUBE_LEVELS.iter().enumerate() {
                    let d = sq_dist(self.r, self.g, self.b, rv, gv, bv);
                    if d < best_dist {
                        best_dist = d;
                        best_idx = 16 + (ri as u8) * 36 + (gi as u8) * 6 + (bi as u8);
                    }
                }
            }
        }
        for step in 0u8..24 {
            let gray = 8 + step * 10;
            let d = sq_dist(self.r, self.g, self.b, gray, gray, gray);
            if d < best_dist {
                best_dist = d;
                best_idx = 232 + step;
            }
        }
        best_idx
    }

    /// Nearest ANSI-16 SGR parameter (`30..=37`/`90..=97` fg, `40..=47`/`100..=107` bg).
    pub fn to_ansi16(self, bg: bool) -> u8 {
        const PALETTE: [(u8, u8, u8, u8); 16] = [
            (0, 0, 0, 30),
            (128, 0, 0, 31),
            (0, 128, 0, 32),
            (128, 128, 0, 33),
            (0, 0, 128, 34),
            (128, 0, 128, 35),
            (0, 128, 128, 36),
            (192, 192, 192, 37),
            (128, 128, 128, 90),
            (255, 85, 85, 91),
            (85, 255, 85, 92),
            (255, 255, 85, 93),
            (85, 135, 255, 94),
            (255, 85, 255, 95),
            (85, 255, 255, 96),
            (255, 255, 255, 97),
        ];
        let mut best_code = 37u8;
        let mut best_dist = u32::MAX;
        for &(r, g, b, fg_code) in &PALETTE {
            let dr = i32::from(self.r) - i32::from(r);
            let dg = i32::from(self.g) - i32::from(g);
            let db = i32::from(self.b) - i32::from(b);
            let d = (dr * dr + dg * dg + db * db) as u32;
            if d < best_dist {
                best_dist = d;
                best_code = fg_code;
            }
        }
        if bg { best_code + 10 } else { best_code }
    }
}

impl<'de> Deserialize<'de> for HexColor {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ColorProfile {
    /// `TERM=dumb` or `NO_COLOR`: ZERO SGR codes (incl. `\x1b[0m`) and ZERO OSC 8.
    None,
    /// Standard 16-color SGR fallback.
    Ansi16,
    /// Curated 256-color palette (Apple Terminal, xterm-256color, tmux).
    #[default]
    Ansi256,
    /// 24-bit RGB truecolor (`COLORTERM=truecolor|24bit`, iTerm2, Ghostty, WezTerm).
    TrueColor,
}

impl ColorProfile {
    pub fn detect() -> Self {
        Self::detect_with(
            std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()),
            std::env::var("TERM").ok().as_deref(),
            std::env::var("COLORTERM").ok().as_deref(),
            std::env::var("TERM_PROGRAM").ok().as_deref(),
        )
    }

    pub fn detect_with(
        no_color: bool,
        term: Option<&str>,
        colorterm: Option<&str>,
        term_program: Option<&str>,
    ) -> Self {
        let dumb = term.is_some_and(|t| t.eq_ignore_ascii_case("dumb"));
        if no_color || dumb {
            return Self::None;
        }
        if let Some(ct) = colorterm {
            let lower = ct.to_ascii_lowercase();
            if lower.contains("truecolor") || lower.contains("24bit") {
                return Self::TrueColor;
            }
        }
        if let Some(tp) = term_program {
            if tp.eq_ignore_ascii_case("Apple_Terminal") {
                return Self::Ansi256;
            }
            if matches!(
                tp,
                "iTerm.app" | "ghostty" | "Ghostty" | "WezTerm" | "vscode" | "Hyper"
            ) {
                return Self::TrueColor;
            }
        }
        if let Some(t) = term {
            let lower = t.to_ascii_lowercase();
            if lower.contains("truecolor") || lower.contains("direct") {
                return Self::TrueColor;
            }
            if lower.contains("256color") {
                return Self::Ansi256;
            }
            if matches!(lower.as_str(), "xterm" | "vt100" | "vt220" | "ansi" | "linux") {
                return Self::Ansi16;
            }
        }
        Self::Ansi256
    }

    pub const fn emits_styling(self) -> bool {
        !matches!(self, Self::None)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StyleSpec {
    pub fg: Option<HexColor>,
    pub bg: Option<HexColor>,
    pub bold: bool,
    pub italic: bool,
    pub dim: bool,
    pub underline: bool,
}

impl StyleSpec {
    pub const fn fg(r: u8, g: u8, b: u8) -> Self {
        Self {
            fg: Some(HexColor::from_rgb(r, g, b)),
            bg: None,
            bold: false,
            italic: false,
            dim: false,
            underline: false,
        }
    }

    pub const fn with_bg(mut self, r: u8, g: u8, b: u8) -> Self {
        self.bg = Some(HexColor::from_rgb(r, g, b));
        self
    }

    pub const fn bold(mut self) -> Self {
        self.bold = true;
        self
    }

    pub const fn italic(mut self) -> Self {
        self.italic = true;
        self
    }

    pub const fn dim(mut self) -> Self {
        self.dim = true;
        self
    }

    pub const fn underline(mut self) -> Self {
        self.underline = true;
        self
    }

    /// Formats the SGR escape sequence for `profile` (`""` on `ColorProfile::None`
    /// or when all attributes are empty).
    pub fn sgr(self, profile: ColorProfile) -> String {
        if !profile.emits_styling() {
            return String::new();
        }
        let mut parts: Vec<String> = Vec::with_capacity(6);
        if self.bold {
            parts.push("1".to_owned());
        }
        if self.dim {
            parts.push("2".to_owned());
        }
        if self.italic {
            parts.push("3".to_owned());
        }
        if self.underline {
            parts.push("4".to_owned());
        }
        if let Some(fg) = self.fg {
            match profile {
                ColorProfile::None => {}
                ColorProfile::TrueColor => {
                    let (r, g, b) = fg.rgb();
                    parts.push(format!("38;2;{r};{g};{b}"));
                }
                ColorProfile::Ansi256 => parts.push(format!("38;5;{}", fg.to_ansi256())),
                ColorProfile::Ansi16 => parts.push(format!("{}", fg.to_ansi16(false))),
            }
        }
        if let Some(bg) = self.bg {
            match profile {
                ColorProfile::None => {}
                ColorProfile::TrueColor => {
                    let (r, g, b) = bg.rgb();
                    parts.push(format!("48;2;{r};{g};{b}"));
                }
                ColorProfile::Ansi256 => parts.push(format!("48;5;{}", bg.to_ansi256())),
                ColorProfile::Ansi16 => parts.push(format!("{}", bg.to_ansi16(true))),
            }
        }
        if parts.is_empty() {
            String::new()
        } else {
            format!("\x1b[{}m", parts.join(";"))
        }
    }
}

pub const fn sgr_reset(profile: ColorProfile) -> &'static str {
    if profile.emits_styling() {
        "\x1b[0m"
    } else {
        ""
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UiPreset {
    #[default]
    AntigravityDark,
    HighContrast,
    Light,
    Mono,
}

impl UiPreset {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "antigravity-dark" => Some(Self::AntigravityDark),
            "high-contrast" => Some(Self::HighContrast),
            "light" => Some(Self::Light),
            "mono" => Some(Self::Mono),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AntigravityDark => "antigravity-dark",
            Self::HighContrast => "high-contrast",
            Self::Light => "light",
            Self::Mono => "mono",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShowThoughts {
    #[default]
    Collapsed,
    Expanded,
    Hidden,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShowToolDetails {
    #[default]
    Collapsed,
    Expanded,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GlyphSet {
    #[default]
    Unicode,
    Ascii,
}

/// Exact 21 per-element style tokens (`DIR-264` Pillar 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UiTokens {
    pub user_prompt: StyleSpec,
    pub user_bar: StyleSpec,
    pub external_badge: StyleSpec,
    pub assistant_text: StyleSpec,
    pub heading: StyleSpec,
    pub thought: StyleSpec,
    pub tool_running: StyleSpec,
    pub tool_ok: StyleSpec,
    pub tool_err: StyleSpec,
    pub code_inline: StyleSpec,
    pub code_block: StyleSpec,
    pub link: StyleSpec,
    pub hairline: StyleSpec,
    pub input_prompt: StyleSpec,
    pub input_text: StyleSpec,
    pub task_dot: StyleSpec,
    pub task_text: StyleSpec,
    pub status_left: StyleSpec,
    pub status_right: StyleSpec,
    pub slash_popup: StyleSpec,
    pub slash_selected: StyleSpec,
}

impl UiTokens {
    pub const fn for_preset(preset: UiPreset) -> Self {
        match preset {
            UiPreset::AntigravityDark => Self {
                user_prompt: StyleSpec::fg(0xE5, 0xE7, 0xEB).with_bg(0x2A, 0x2B, 0x2E),
                user_bar: StyleSpec::fg(0x8B, 0x94, 0x9E).with_bg(0x2A, 0x2B, 0x2E),
                external_badge: StyleSpec::fg(0x58, 0xA6, 0xFF).bold(),
                assistant_text: StyleSpec::fg(0xCF, 0xD3, 0xDA),
                heading: StyleSpec::fg(0x79, 0xC0, 0xFF).bold(),
                thought: StyleSpec::fg(0x8B, 0x94, 0x9E).dim(),
                tool_running: StyleSpec::fg(0xD7, 0xA6, 0x57),
                tool_ok: StyleSpec::fg(0xD7, 0xA6, 0x57),
                tool_err: StyleSpec::fg(0xF8, 0x51, 0x49),
                code_inline: StyleSpec::fg(0xE5, 0xE7, 0xEB).with_bg(0x26, 0x2C, 0x36),
                code_block: StyleSpec::fg(0xA5, 0xD6, 0xFF),
                link: StyleSpec::fg(0x79, 0xC0, 0xFF).underline(),
                hairline: StyleSpec::fg(0x38, 0x3B, 0x42),
                input_prompt: StyleSpec::fg(0x8B, 0x94, 0x9E),
                input_text: StyleSpec::fg(0xE5, 0xE7, 0xEB),
                task_dot: StyleSpec::fg(0xD7, 0xA6, 0x57),
                task_text: StyleSpec::fg(0x9E, 0xA7, 0xB3),
                status_left: StyleSpec::fg(0x8B, 0x94, 0x9E),
                status_right: StyleSpec::fg(0x8B, 0x94, 0x9E),
                slash_popup: StyleSpec::fg(0xB1, 0xBA, 0xC4),
                slash_selected: StyleSpec::fg(0xFF, 0xFF, 0xFF)
                    .with_bg(0x26, 0x2C, 0x36)
                    .bold(),
            },
            UiPreset::HighContrast => Self {
                user_prompt: StyleSpec::fg(0xFF, 0xFF, 0xFF).bold(),
                user_bar: StyleSpec::fg(0xFF, 0xFF, 0xFF).with_bg(0x00, 0x00, 0x00),
                external_badge: StyleSpec::fg(0x00, 0xE5, 0xFF).bold(),
                assistant_text: StyleSpec::fg(0xFF, 0xFF, 0xFF),
                heading: StyleSpec::fg(0x00, 0xE5, 0xFF).bold(),
                thought: StyleSpec::fg(0xC9, 0xD1, 0xD9),
                tool_running: StyleSpec::fg(0xFF, 0xD7, 0x00).bold(),
                tool_ok: StyleSpec::fg(0x00, 0xFF, 0x7F).bold(),
                tool_err: StyleSpec::fg(0xFF, 0x55, 0x55).bold(),
                code_inline: StyleSpec::fg(0xFF, 0xFF, 0xFF).with_bg(0x30, 0x36, 0x3D),
                code_block: StyleSpec::fg(0x79, 0xE6, 0xFF),
                link: StyleSpec::fg(0x00, 0xE5, 0xFF).underline(),
                hairline: StyleSpec::fg(0x8B, 0x94, 0x9E),
                input_prompt: StyleSpec::fg(0x00, 0xE5, 0xFF).bold(),
                input_text: StyleSpec::fg(0xFF, 0xFF, 0xFF),
                task_dot: StyleSpec::fg(0xFF, 0xD7, 0x00).bold(),
                task_text: StyleSpec::fg(0xFF, 0xFF, 0xFF),
                status_left: StyleSpec::fg(0xE6, 0xED, 0xF3),
                status_right: StyleSpec::fg(0xE6, 0xED, 0xF3),
                slash_popup: StyleSpec::fg(0xFF, 0xFF, 0xFF),
                slash_selected: StyleSpec::fg(0xFF, 0xFF, 0xFF)
                    .with_bg(0x1F, 0x6F, 0xEB)
                    .bold(),
            },
            UiPreset::Light => Self {
                user_prompt: StyleSpec::fg(0x1F, 0x23, 0x28).bold(),
                user_bar: StyleSpec::fg(0x57, 0x60, 0x6A).with_bg(0xF6, 0xF8, 0xFA),
                external_badge: StyleSpec::fg(0x09, 0x69, 0xDA).bold(),
                assistant_text: StyleSpec::fg(0x1F, 0x23, 0x28),
                heading: StyleSpec::fg(0x09, 0x69, 0xDA).bold(),
                thought: StyleSpec::fg(0x57, 0x60, 0x6A),
                tool_running: StyleSpec::fg(0x9A, 0x67, 0x00),
                tool_ok: StyleSpec::fg(0x1A, 0x7F, 0x37),
                tool_err: StyleSpec::fg(0xCF, 0x22, 0x2E),
                code_inline: StyleSpec::fg(0x1F, 0x23, 0x28).with_bg(0xEA, 0xEC, 0xEF),
                code_block: StyleSpec::fg(0x05, 0x50, 0xAE),
                link: StyleSpec::fg(0x09, 0x69, 0xDA).underline(),
                hairline: StyleSpec::fg(0xD0, 0xD7, 0xDE),
                input_prompt: StyleSpec::fg(0x09, 0x69, 0xDA).bold(),
                input_text: StyleSpec::fg(0x1F, 0x23, 0x28),
                task_dot: StyleSpec::fg(0x9A, 0x67, 0x00),
                task_text: StyleSpec::fg(0x57, 0x60, 0x6A),
                status_left: StyleSpec::fg(0x57, 0x60, 0x6A),
                status_right: StyleSpec::fg(0x57, 0x60, 0x6A),
                slash_popup: StyleSpec::fg(0x1F, 0x23, 0x28),
                slash_selected: StyleSpec::fg(0x1F, 0x23, 0x28)
                    .with_bg(0xEA, 0xEC, 0xEF)
                    .bold(),
            },
            UiPreset::Mono => {
                let plain = StyleSpec {
                    fg: None,
                    bg: None,
                    bold: false,
                    italic: false,
                    dim: false,
                    underline: false,
                };
                Self {
                    user_prompt: plain.bold(),
                    user_bar: plain,
                    external_badge: plain.bold(),
                    assistant_text: plain,
                    heading: plain.bold(),
                    thought: plain.dim(),
                    tool_running: plain,
                    tool_ok: plain,
                    tool_err: plain.bold(),
                    code_inline: plain,
                    code_block: plain,
                    link: plain.underline(),
                    hairline: plain.dim(),
                    input_prompt: plain.bold(),
                    input_text: plain,
                    task_dot: plain,
                    task_text: plain.dim(),
                    status_left: plain.dim(),
                    status_right: plain.dim(),
                    slash_popup: plain,
                    slash_selected: plain.bold().underline(),
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UiTheme {
    pub preset: UiPreset,
    pub tokens: UiTokens,
    pub max_input_rows: usize,
    pub max_task_rows: usize,
    pub show_thoughts: ShowThoughts,
    pub show_tool_details: ShowToolDetails,
    pub glyph_set: GlyphSet,
}

impl Default for UiTheme {
    fn default() -> Self {
        Self::preset(UiPreset::AntigravityDark)
    }
}

impl UiTheme {
    pub const fn preset(preset: UiPreset) -> Self {
        Self {
            preset,
            tokens: UiTokens::for_preset(preset),
            max_input_rows: DEFAULT_INPUT_ROWS,
            max_task_rows: DEFAULT_TASK_ROWS,
            show_thoughts: ShowThoughts::Collapsed,
            show_tool_details: ShowToolDetails::Collapsed,
            glyph_set: GlyphSet::Unicode,
        }
    }

    pub fn apply_preset_rebase(&mut self, preset: UiPreset) {
        self.preset = preset;
        self.tokens = UiTokens::for_preset(preset);
    }

    fn apply_patch(&mut self, patch: &UiConfigPatch) -> std::result::Result<(), String> {
        // Validate ALL fields before mutating `self` so a partially malformed
        // tier leaves `self` 100% untouched.
        let parsed_preset = match &patch.preset {
            Some(name) => Some(
                UiPreset::parse(name)
                    .ok_or_else(|| format!("unknown preset {:?}", name))?,
            ),
            None => None,
        };
        if let Some(rows) = patch.max_input_rows
            && !(MIN_INPUT_ROWS..=MAX_INPUT_ROWS).contains(&rows)
        {
            return Err(format!(
                "max_input_rows must be in {MIN_INPUT_ROWS}..={MAX_INPUT_ROWS}"
            ));
        }
        if let Some(rows) = patch.max_task_rows
            && rows > MAX_TASK_ROWS
        {
            return Err(format!("max_task_rows must be in 0..={MAX_TASK_ROWS}"));
        }

        if let Some(p) = parsed_preset {
            self.apply_preset_rebase(p);
        }
        if let Some(ref tp) = patch.tokens {
            tp.apply_to(&mut self.tokens);
        }
        if let Some(rows) = patch.max_input_rows {
            self.max_input_rows = rows;
        }
        if let Some(rows) = patch.max_task_rows {
            self.max_task_rows = rows;
        }
        if let Some(st) = patch.show_thoughts {
            self.show_thoughts = st;
        }
        if let Some(stdet) = patch.show_tool_details {
            self.show_tool_details = stdet;
        }
        if let Some(gs) = patch.glyph_set {
            self.glyph_set = gs;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiThemeResolution {
    pub theme: UiTheme,
    pub warning: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct UiConfigPatch {
    #[serde(default)]
    preset: Option<String>,
    #[serde(default)]
    tokens: Option<UiTokensPatch>,
    #[serde(default)]
    max_input_rows: Option<usize>,
    #[serde(default)]
    max_task_rows: Option<usize>,
    #[serde(default)]
    show_thoughts: Option<ShowThoughts>,
    #[serde(default)]
    show_tool_details: Option<ShowToolDetails>,
    #[serde(default)]
    glyph_set: Option<GlyphSet>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct UiTokensPatch {
    #[serde(default)]
    user_prompt: Option<StyleTokenPatch>,
    #[serde(default)]
    user_bar: Option<StyleTokenPatch>,
    #[serde(default)]
    external_badge: Option<StyleTokenPatch>,
    #[serde(default)]
    assistant_text: Option<StyleTokenPatch>,
    #[serde(default)]
    heading: Option<StyleTokenPatch>,
    #[serde(default)]
    thought: Option<StyleTokenPatch>,
    #[serde(default)]
    tool_running: Option<StyleTokenPatch>,
    #[serde(default)]
    tool_ok: Option<StyleTokenPatch>,
    #[serde(default)]
    tool_err: Option<StyleTokenPatch>,
    #[serde(default)]
    code_inline: Option<StyleTokenPatch>,
    #[serde(default)]
    code_block: Option<StyleTokenPatch>,
    #[serde(default)]
    link: Option<StyleTokenPatch>,
    #[serde(default)]
    hairline: Option<StyleTokenPatch>,
    #[serde(default)]
    input_prompt: Option<StyleTokenPatch>,
    #[serde(default)]
    input_text: Option<StyleTokenPatch>,
    #[serde(default)]
    task_dot: Option<StyleTokenPatch>,
    #[serde(default)]
    task_text: Option<StyleTokenPatch>,
    #[serde(default)]
    status_left: Option<StyleTokenPatch>,
    #[serde(default)]
    status_right: Option<StyleTokenPatch>,
    #[serde(default)]
    slash_popup: Option<StyleTokenPatch>,
    #[serde(default)]
    slash_selected: Option<StyleTokenPatch>,
}

impl UiTokensPatch {
    fn apply_to(&self, dst: &mut UiTokens) {
        macro_rules! merge_tok {
            ($field:ident) => {
                if let Some(ref p) = self.$field {
                    p.apply_to(&mut dst.$field);
                }
            };
        }
        merge_tok!(user_prompt);
        merge_tok!(user_bar);
        merge_tok!(external_badge);
        merge_tok!(assistant_text);
        merge_tok!(heading);
        merge_tok!(thought);
        merge_tok!(tool_running);
        merge_tok!(tool_ok);
        merge_tok!(tool_err);
        merge_tok!(code_inline);
        merge_tok!(code_block);
        merge_tok!(link);
        merge_tok!(hairline);
        merge_tok!(input_prompt);
        merge_tok!(input_text);
        merge_tok!(task_dot);
        merge_tok!(task_text);
        merge_tok!(status_left);
        merge_tok!(status_right);
        merge_tok!(slash_popup);
        merge_tok!(slash_selected);
    }
}

fn deserialize_opt_nullable_hex<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Option<HexColor>>, D::Error> {
    Option::<HexColor>::deserialize(deserializer).map(Some)
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct StyleTokenPatch {
    #[serde(default, deserialize_with = "deserialize_opt_nullable_hex")]
    fg: Option<Option<HexColor>>,
    #[serde(default, deserialize_with = "deserialize_opt_nullable_hex")]
    bg: Option<Option<HexColor>>,
    #[serde(default)]
    bold: Option<bool>,
    #[serde(default)]
    italic: Option<bool>,
    #[serde(default)]
    dim: Option<bool>,
    #[serde(default)]
    underline: Option<bool>,
}

impl StyleTokenPatch {
    fn apply_to(&self, dst: &mut StyleSpec) {
        if let Some(fg) = self.fg {
            dst.fg = fg;
        }
        if let Some(bg) = self.bg {
            dst.bg = bg;
        }
        if let Some(v) = self.bold {
            dst.bold = v;
        }
        if let Some(v) = self.italic {
            dst.italic = v;
        }
        if let Some(v) = self.dim {
            dst.dim = v;
        }
        if let Some(v) = self.underline {
            dst.underline = v;
        }
    }
}

enum TierLoad {
    Absent,
    Patch(Box<UiConfigPatch>),
    Malformed(String),
}

fn read_regular_file_bounded(path: &Path) -> std::result::Result<Option<Vec<u8>>, String> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("open failed: {err}")),
    };
    let meta = file
        .metadata()
        .map_err(|err| format!("stat failed: {err}"))?;
    if !meta.is_file() {
        return Err("not a regular file".to_owned());
    }
    let mut buf = Vec::new();
    file.take((MAX_UI_CONFIG_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|err| format!("read failed: {err}"))?;
    if buf.len() > MAX_UI_CONFIG_BYTES {
        return Err(format!("exceeds {MAX_UI_CONFIG_BYTES} byte limit"));
    }
    Ok(Some(buf))
}

/// Strictly rejects positional JSON arrays (which Serde's derived struct
/// `Deserialize` sequence visitor would otherwise accept!) for non-null `"ui"`,
/// `"tokens"`, and per-element style patches (`DIR-264` Gate-2 P2).
fn validate_ui_patch_object_shapes(val: &serde_json::Value) -> std::result::Result<(), &'static str> {
    let Some(map) = val.as_object() else {
        return Err("expected JSON object for ui config");
    };
    if let Some(tokens_val) = map.get("tokens")
        && !tokens_val.is_null()
    {
        let Some(tok_map) = tokens_val.as_object() else {
            return Err("expected JSON object for ui.tokens");
        };
        for style_val in tok_map.values() {
            if !style_val.is_null() && !style_val.is_object() {
                return Err("expected JSON object for ui style token");
            }
        }
    }
    Ok(())
}

fn load_ui_patch_from_file(
    path: &Path,
    allow_standalone: bool,
    seat_execution: Option<&str>,
) -> TierLoad {
    let raw = match read_regular_file_bounded(path) {
        Ok(Some(bytes)) => bytes,
        // Consistent silent `NotFound` rule across all tiers (`DIR-264` Gate-2 P2).
        Ok(None) => return TierLoad::Absent,
        Err(err) => return TierLoad::Malformed(err),
    };
    if raw.iter().all(|b| b.is_ascii_whitespace()) {
        // An existing whitespace-only file is malformed JSON across every tier!
        return TierLoad::Malformed("empty config file".to_owned());
    }
    if let Err(err) = reject_duplicate_json_keys_with_max_depth(&raw, MAX_LAUNCH_SPEC_JSON_DEPTH) {
        return TierLoad::Malformed(format!("invalid JSON ({err})"));
    }
    let value: serde_json::Value = match serde_json::from_slice(&raw) {
        Ok(v) => v,
        Err(err) => return TierLoad::Malformed(format!("invalid JSON ({err})")),
    };
    let Some(obj) = value.as_object() else {
        return TierLoad::Malformed("expected JSON object".to_owned());
    };
    if let Some(expected_seat) = seat_execution {
        if obj.get("version").and_then(|v| v.as_str()) == Some(LAUNCH_SPEC_VERSION) {
            match parse_launch_spec_json(&raw) {
                Ok(spec) if spec.seat == expected_seat => {}
                Ok(spec) => {
                    return TierLoad::Malformed(format!(
                        "invalid launch.json (seat {:?} does not match {expected_seat:?})",
                        spec.seat
                    ));
                }
                Err(err) => return TierLoad::Malformed(format!("invalid launch.json ({err})")),
            }
        } else if let Some(comp_val) = obj.get("compaction") {
            let compaction: LaunchCompaction = match serde_json::from_value(comp_val.clone()) {
                Ok(c) => c,
                Err(err) => return TierLoad::Malformed(format!("invalid compaction ({err})")),
            };
            let checked_str = |k: &str| -> Result<Option<&str>, String> {
                match obj.get(k) {
                    None => Ok(None),
                    Some(serde_json::Value::String(s)) => Ok(Some(s.as_str())),
                    Some(_) => Err(format!("invalid compaction ({k} must be a string)")),
                }
            };
            let (mode, backend, delivery) = match (
                checked_str("mode"),
                checked_str("backend"),
                checked_str("interactive_delivery"),
            ) {
                (Ok(m), Ok(b), Ok(d)) => (m, b, d),
                (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                    return TierLoad::Malformed(e);
                }
            };
            if delivery.is_some_and(|d| d.trim().is_empty()) {
                return TierLoad::Malformed(
                    "invalid compaction (interactive_delivery must not be empty)".to_owned(),
                );
            }
            if let Err(err) = compaction.validate_for(mode, backend, delivery) {
                return TierLoad::Malformed(format!("invalid compaction ({err})"));
            }
        }
    }
    if let Some(ui_val) = obj.get("ui") {
        if ui_val.is_null() {
            return TierLoad::Absent;
        }
        if let Err(msg) = validate_ui_patch_object_shapes(ui_val) {
            return TierLoad::Malformed(format!("invalid ui config ({msg})"));
        }
        return match serde_json::from_value::<UiConfigPatch>(ui_val.clone()) {
            Ok(patch) => TierLoad::Patch(Box::new(patch)),
            Err(err) => TierLoad::Malformed(format!("invalid ui config ({err})")),
        };
    }
    if allow_standalone {
        if let Err(msg) = validate_ui_patch_object_shapes(&value) {
            return TierLoad::Malformed(format!("invalid ui config ({msg})"));
        }
        return match serde_json::from_value::<UiConfigPatch>(value) {
            Ok(patch) => TierLoad::Patch(Box::new(patch)),
            Err(err) => TierLoad::Malformed(format!("invalid ui config ({err})")),
        };
    }
    TierLoad::Absent
}

fn global_config_candidates(home: &Path, curator_config_env: Option<&str>) -> Vec<PathBuf> {
    if let Some(env_path) = curator_config_env {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            return vec![PathBuf::from(trimmed)];
        }
    }
    let mut out = Vec::with_capacity(2);
    if home.file_name().and_then(|n| n.to_str()) == Some("host")
        && let Some(parent) = home.parent()
    {
        out.push(parent.join("config.json"));
    }
    out.push(home.join("config.json"));
    out
}

/// Resolves the effective `UiTheme` across all 4 tiers deterministically.
/// Malformed tiers are skipped individually with a sanitized warning while
/// preserving prior valid tiers and continuing to evaluate higher tiers.
pub fn resolve_ui_theme(
    home: &Path,
    execution: &str,
    is_remote: bool,
    cli_ui_config: Option<&Path>,
    cli_ui_theme: Option<UiPreset>,
) -> UiThemeResolution {
    let env_cfg = std::env::var("CURATOR_CONFIG").ok();
    resolve_ui_theme_with_env(
        home,
        execution,
        is_remote,
        env_cfg.as_deref(),
        cli_ui_config,
        cli_ui_theme,
    )
}

pub fn resolve_ui_theme_with_env(
    home: &Path,
    execution: &str,
    is_remote: bool,
    curator_config_env: Option<&str>,
    cli_ui_config: Option<&Path>,
    cli_ui_theme: Option<UiPreset>,
) -> UiThemeResolution {
    let mut effective = UiTheme::default();
    let mut warnings: Vec<String> = Vec::new();

    let mut apply_tier = |tier_label: &str, load: TierLoad| match load {
        TierLoad::Absent => {}
        TierLoad::Patch(patch) => {
            if let Err(err) = effective.apply_patch(&patch) {
                warnings.push(sanitize_terminal_text(
                    &format!("ui config skipped ({tier_label}): {err}"),
                    true,
                ));
            }
        }
        TierLoad::Malformed(err) => {
            warnings.push(sanitize_terminal_text(
                &format!("ui config skipped ({tier_label}): {err}"),
                true,
            ));
        }
    };

    // Tier 2: Global host default (`$CURATOR_CONFIG` or `<curator_root>/config.json` -> `<home>/config.json`).
    let global_candidates = global_config_candidates(home, curator_config_env);
    for candidate in &global_candidates {
        let load = load_ui_patch_from_file(candidate, false, None);
        if matches!(load, TierLoad::Absent) {
            continue;
        }
        apply_tier("global config.json", load);
        break;
    }

    // Tier 3: Per-seat override (`<session_dir>/launch.json`) — local attach ONLY!
    if !is_remote
        && let Ok(paths) =
            sanctuary_store::resolve_session_paths(Some(home), execution, None, None, None)
    {
        let launch_path = paths.session_dir.join("launch.json");
        apply_tier(
            "seat launch.json",
            load_ui_patch_from_file(&launch_path, false, Some(execution)),
        );
    }

    // Tier 4a: Explicit `--ui-config <path>`.
    if let Some(cfg_path) = cli_ui_config {
        apply_tier("--ui-config", load_ui_patch_from_file(cfg_path, true, None));
    }

    // Tier 4b: Explicit `--ui-theme <preset>` re-bases all 21 tokens onto preset
    // while preserving layout & density knobs resolved from lower tiers.
    if let Some(preset) = cli_ui_theme {
        effective.apply_preset_rebase(preset);
    }

    let warning = if warnings.is_empty() {
        None
    } else {
        Some(warnings.join("; "))
    };
    UiThemeResolution {
        theme: effective,
        warning,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn hex_color_strict_parsing_and_color_profile_downgrades() {
        assert_eq!(HexColor::parse("#58A6FF"), Ok(HexColor::from_rgb(0x58, 0xA6, 0xFF)));
        assert_eq!(HexColor::parse("#00ff7f"), Ok(HexColor::from_rgb(0x00, 0xFF, 0x7F)));
        for bad in [
            "",
            "#fff",
            "58A6FF",
            "#58A6FFFF",
            "#GGGGGG",
            "\x1b[31m",
            "#123456\x1b",
            " #123456",
        ] {
            assert!(HexColor::parse(bad).is_err(), "must reject bad hex: {bad:?}");
        }

        let tok = StyleSpec::fg(0x58, 0xA6, 0xFF).with_bg(0x1C, 0x21, 0x28).bold();
        assert_eq!(tok.sgr(ColorProfile::None), "");
        assert_eq!(sgr_reset(ColorProfile::None), "");
        assert!(tok.sgr(ColorProfile::TrueColor).contains("38;2;88;166;255"));
        assert!(tok.sgr(ColorProfile::TrueColor).contains("48;2;28;33;40"));
        assert!(tok.sgr(ColorProfile::Ansi256).contains("38;5;"));
        assert!(tok.sgr(ColorProfile::Ansi256).contains("48;5;"));
        let a16 = tok.sgr(ColorProfile::Ansi16);
        assert!(a16.starts_with("\x1b[1;") && !a16.contains("38;5;") && !a16.contains("38;2;"));

        // Mono preset emits zero color escapes even on TrueColor!
        let mono = UiTheme::preset(UiPreset::Mono);
        let mono_sgr = mono.tokens.input_prompt.sgr(ColorProfile::TrueColor);
        assert!(!mono_sgr.contains("38;") && !mono_sgr.contains("48;"));
        assert_eq!(mono.tokens.input_prompt.sgr(ColorProfile::None), "");

        // Detection matrix
        assert_eq!(
            ColorProfile::detect_with(true, Some("xterm-256color"), Some("truecolor"), Some("iTerm.app")),
            ColorProfile::None
        );
        assert_eq!(
            ColorProfile::detect_with(false, Some("dumb"), Some("truecolor"), Some("iTerm.app")),
            ColorProfile::None
        );
        assert_eq!(
            ColorProfile::detect_with(false, Some("xterm-256color"), Some("truecolor"), None),
            ColorProfile::TrueColor
        );
        assert_eq!(
            ColorProfile::detect_with(false, Some("xterm-256color"), None, Some("Apple_Terminal")),
            ColorProfile::Ansi256
        );
        assert_eq!(
            ColorProfile::detect_with(false, Some("xterm"), None, None),
            ColorProfile::Ansi16
        );
    }

    #[test]
    fn four_tier_resolution_merge_remote_skip_and_malformed_tier_continuation() -> std::io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let curator_root = tmp.path().join("curator");
        let host_home = curator_root.join("host");
        std::fs::create_dir_all(&host_home)?;

        // Tier 2: `~/.curator/config.json` (parent of `host`!) sets `light` + `max_input_rows: 8` + custom link fg.
        std::fs::write(
            curator_root.join("config.json"),
            r##"{
                "unrelated_global_key": true,
                "ui": {
                    "preset": "light",
                    "max_input_rows": 8,
                    "max_task_rows": 3,
                    "tokens": { "link": { "fg": "#112233", "underline": true } }
                }
            }"##,
        )?;

        // Tier 3: `<session_dir>/launch.json` overrides only `show_thoughts` and `input_prompt` fg.
        let paths = sanctuary_store::resolve_session_paths(Some(&host_home), "seat-ui", None, None, None)
            .map_err(std::io::Error::other)?;
        std::fs::create_dir_all(&paths.session_dir)?;
        std::fs::write(
            paths.session_dir.join("launch.json"),
            r##"{
                "schema_version": "launch-spec/v1",
                "seat": "seat-ui",
                "ui": {
                    "show_thoughts": "expanded",
                    "tokens": { "input_prompt": { "fg": "#445566" } }
                }
            }"##,
        )?;

        // Local attach merges Tier 2 + Tier 3 cleanly!
        let local = resolve_ui_theme_with_env(&host_home, "seat-ui", false, None, None, None);
        assert_eq!(local.warning, None);
        assert_eq!(local.theme.preset, UiPreset::Light);
        assert_eq!(local.theme.max_input_rows, 8);
        assert_eq!(local.theme.max_task_rows, 3);
        assert_eq!(local.theme.show_thoughts, ShowThoughts::Expanded);
        assert_eq!(
            local.theme.tokens.link.fg,
            Some(HexColor::from_rgb(0x11, 0x22, 0x33))
        );
        assert_eq!(
            local.theme.tokens.input_prompt.fg,
            Some(HexColor::from_rgb(0x44, 0x55, 0x66))
        );

        // Remote attach MUST skip local `launch.json`!
        let remote = resolve_ui_theme_with_env(&host_home, "seat-ui", true, None, None, None);
        assert_eq!(remote.warning, None);
        assert_eq!(remote.theme.show_thoughts, ShowThoughts::Collapsed);
        assert_eq!(
            remote.theme.tokens.input_prompt.fg,
            UiTokens::for_preset(UiPreset::Light).input_prompt.fg
        );

        // Tier 4b `--ui-theme high-contrast` re-bases tokens while preserving knobs!
        let themed = resolve_ui_theme_with_env(
            &host_home,
            "seat-ui",
            false,
            None,
            None,
            Some(UiPreset::HighContrast),
        );
        assert_eq!(themed.theme.preset, UiPreset::HighContrast);
        assert_eq!(themed.theme.tokens, UiTokens::for_preset(UiPreset::HighContrast));
        assert_eq!(themed.theme.max_input_rows, 8);
        assert_eq!(themed.theme.show_thoughts, ShowThoughts::Expanded);

        // Deterministic continuation across malformed lower tier + valid higher `--ui-config` preset!
        std::fs::write(
            curator_root.join("config.json"),
            r##"{"ui": {"tokens": {"link": {"fg": "\u001b[31m"}}}}"##,
        )?;
        let cli_cfg = tmp.path().join("override.json");
        std::fs::write(
            &cli_cfg,
            r##"{"preset": "mono", "glyph_set": "ascii", "max_task_rows": 2}"##,
        )?;
        let recovered = resolve_ui_theme_with_env(
            &host_home,
            "seat-ui",
            false,
            None,
            Some(&cli_cfg),
            None,
        );
        assert!(
            recovered
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("global config.json")),
            "expected warning naming malformed global tier: {:?}",
            recovered.warning
        );
        assert_eq!(recovered.theme.preset, UiPreset::Mono);
        assert_eq!(recovered.theme.glyph_set, GlyphSet::Ascii);
        assert_eq!(recovered.theme.max_task_rows, 2);
        // Valid Tier 3 knob survived too!
        assert_eq!(recovered.theme.show_thoughts, ShowThoughts::Expanded);
        Ok(())
    }

    #[test]
    fn rejects_symlink_oversize_duplicate_keys_and_unknown_ui_fields_safely() -> std::io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let home = tmp.path().join("h");
        std::fs::create_dir_all(&home)?;

        // 1. Symlink rejected (`O_NOFOLLOW`)
        let target = tmp.path().join("real.json");
        std::fs::write(&target, r##"{"preset": "light"}"##)?;
        let link = tmp.path().join("link.json");
        symlink(&target, &link)?;
        let sym_res = resolve_ui_theme_with_env(&home, "s", true, None, Some(&link), None);
        assert!(sym_res.warning.is_some());
        assert_eq!(sym_res.theme, UiTheme::default());

        // 2. Oversized (> 256 KiB) rejected
        let big = tmp.path().join("big.json");
        let pad = " ".repeat(MAX_UI_CONFIG_BYTES + 16);
        std::fs::write(&big, format!("{{\"preset\":\"light\"{pad}}}"))?;
        let big_res = resolve_ui_theme_with_env(&home, "s", true, None, Some(&big), None);
        assert!(big_res.warning.as_deref().is_some_and(|w| w.contains("limit")));
        assert_eq!(big_res.theme, UiTheme::default());

        // 3. Duplicate JSON keys rejected
        let dup = tmp.path().join("dup.json");
        std::fs::write(&dup, r##"{"preset":"light","preset":"mono"}"##)?;
        let dup_res = resolve_ui_theme_with_env(&home, "s", true, None, Some(&dup), None);
        assert!(dup_res.warning.is_some());
        assert_eq!(dup_res.theme, UiTheme::default());

        // 4. Unknown field inside `"ui"` rejected (`deny_unknown_fields`)
        let unk = tmp.path().join("unk.json");
        std::fs::write(&unk, r##"{"ui": {"preset": "light", "bogus_knob": 42}}"##)?;
        let unk_res = resolve_ui_theme_with_env(&home, "s", true, None, Some(&unk), None);
        assert!(unk_res.warning.is_some());
        assert_eq!(unk_res.theme, UiTheme::default());

        // 5. Out-of-range knobs rejected atomically (preset change does not leak!)
        let range = tmp.path().join("range.json");
        std::fs::write(&range, r##"{"preset": "light", "max_input_rows": 99}"##)?;
        let rng_res = resolve_ui_theme_with_env(&home, "s", true, None, Some(&range), None);
        assert!(rng_res.warning.is_some());
        assert_eq!(rng_res.theme, UiTheme::default());

        // 6. Positional JSON arrays rejected for `"ui"`, `"tokens"`, and style tokens (`DIR-264` Gate-2 P2)!
        let arr_ui = tmp.path().join("arr-ui.json");
        std::fs::write(
            &arr_ui,
            r##"{"ui":["light",null,7,2,"hidden","expanded","ascii"]}"##,
        )?;
        let arr_res = resolve_ui_theme_with_env(&home, "s", true, None, Some(&arr_ui), None);
        assert!(arr_res.warning.is_some(), "positional array ui must emit warning");
        assert_eq!(arr_res.theme, UiTheme::default());

        let arr_tok = tmp.path().join("arr-tok.json");
        std::fs::write(
            &arr_tok,
            r##"{"ui":{"tokens":{"user_prompt":["#112233",null,true,false,false,false]}}}"##,
        )?;
        let arr_tok_res = resolve_ui_theme_with_env(&home, "s", true, None, Some(&arr_tok), None);
        assert!(arr_tok_res.warning.is_some(), "positional array style token must emit warning");
        assert_eq!(arr_tok_res.theme, UiTheme::default());

        // 7. Consistent silent `NotFound` for missing `--ui-config` AND malformed warning
        //    for existing whitespace-only global `config.json` (`DIR-264` Gate-2 P2)!
        let missing_path = tmp.path().join("does-not-exist.json");
        let missing_res =
            resolve_ui_theme_with_env(&home, "s", true, None, Some(&missing_path), None);
        assert!(
            missing_res.warning.is_none(),
            "missing --ui-config must follow silent NotFound rule: {:?}",
            missing_res.warning
        );
        assert_eq!(missing_res.theme, UiTheme::default());

        let ws_home = tmp.path().join("ws-home");
        std::fs::create_dir_all(&ws_home)?;
        std::fs::write(ws_home.join("config.json"), "   \n\t  ")?;
        let ws_res = resolve_ui_theme_with_env(&ws_home, "s", true, None, None, None);
        assert!(
            ws_res.warning.as_deref().is_some_and(|w| w.contains("empty config file")),
            "existing whitespace-only global config.json must warn as malformed: {:?}",
            ws_res.warning
        );

        // 8. `launch.json` carrying ADR-010 `compaction` alongside `"ui"` resolves `"ui"`
        //    cleanly with zero warnings, while duplicate keys inside `compaction` warn safely.
        let comp_home = tmp.path().join("comp-home");
        let comp_paths = sanctuary_store::resolve_session_paths(
            Some(&comp_home),
            "seat-comp",
            None,
            None,
            None,
        )
        .map_err(std::io::Error::other)?;
        std::fs::create_dir_all(&comp_paths.session_dir)?;
        std::fs::write(
            comp_paths.session_dir.join("launch.json"),
            r##"{
                "version": "launch-spec/v1",
                "seat": "seat-comp",
                "harness": "antigravity",
                "backend": "native",
                "ui": { "preset": "light", "max_input_rows": 7 },
                "compaction": {
                    "policy": "manual",
                    "action": "native_slash",
                    "adapter_id": "antigravity.native-slash.v1",
                    "verified_release": "1.5.21"
                }
            }"##,
        )?;
        let comp_ok = resolve_ui_theme_with_env(&comp_home, "seat-comp", false, None, None, None);
        assert_eq!(comp_ok.warning, None);
        assert_eq!(comp_ok.theme.preset, UiPreset::Light);
        assert_eq!(comp_ok.theme.max_input_rows, 7);

        std::fs::write(
            comp_paths.session_dir.join("launch.json"),
            r##"{
                "version": "launch-spec/v1",
                "seat": "seat-comp",
                "harness": "antigravity",
                "ui": { "preset": "light" },
                "compaction": { "policy": "manual", "policy": "after_goal" }
            }"##,
        )?;
        let comp_dup = resolve_ui_theme_with_env(&comp_home, "seat-comp", false, None, None, None);
        assert!(comp_dup.warning.is_some());
        assert_eq!(comp_dup.theme, UiTheme::default());

        // Malformed compaction sibling (`null`, invalid policy, `tmux` + `native_slash`)
        // and deep nesting (> 64 containers) on Tier 3 `launch.json` MUST warn & fall back safely!
        for bad_launch in [
            r##"{"version":"launch-spec/v1","seat":"seat-comp","harness":"antigravity","ui":{"preset":"light"},"compaction":null}"##,
            r##"{"version":"launch-spec/v1","seat":"seat-comp","harness":"antigravity","ui":{"preset":"light"},"compaction":{"policy":"after_turns"}}"##,
            r##"{"version":"launch-spec/v1","seat":"seat-comp","harness":"antigravity","backend":"tmux","ui":{"preset":"light"},"compaction":{"action":"native_slash","adapter_id":"a.v1","verified_release":"1.0.0"}}"##,
            r##"{"schema_version":"launch-spec/v1","seat":"seat-comp","ui":{"preset":"light"},"compaction":{"policy":"after_turns"}}"##,
        ] {
            std::fs::write(comp_paths.session_dir.join("launch.json"), bad_launch)?;
            let res = resolve_ui_theme_with_env(&comp_home, "seat-comp", false, None, None, None);
            assert!(
                res.warning.is_some(),
                "expected malformed warning for {bad_launch}"
            );
            assert_eq!(res.theme, UiTheme::default());
        }
        let mut deep = String::from(r#"{"version":"launch-spec/v1","seat":"seat-comp","harness":"antigravity","ui":"#);
        for _ in 0..64 {
            deep.push_str(r#"{"a":"#);
        }
        deep.push_str("{}");
        for _ in 0..64 {
            deep.push('}');
        }
        deep.push('}');
        std::fs::write(comp_paths.session_dir.join("launch.json"), &deep)?;
        let deep_res = resolve_ui_theme_with_env(&comp_home, "seat-comp", false, None, None, None);
        assert!(
            deep_res
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("depth")),
            "depth > 64 must warn with depth error on Tier 3: {:?}",
            deep_res.warning
        );
        assert_eq!(deep_res.theme, UiTheme::default());
        Ok(())
    }
}
