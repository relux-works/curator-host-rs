//! Pure, bounded, stateful terminal escape/control sanitizer shared by the
//! host-owned ACP split-input TUI and plain-text `observe` rendering
//! (`SPEC-013` `HS-ACP-009`).
//!
//! Strips all 7-bit and 8-bit ANSI/VT control sequences (CSI incl. bracketed
//! paste delimiters, OSC, DCS, SOS, PM, APC, intermediate/2-byte ESC, bare
//! ESC), C0 controls (except `\n` in multi-line transcript bodies and `\t` ->
//! spaces), `DEL`, C1 controls (`U+0080..=U+009F`), and Unicode bidirectional
//! override controls (`U+061C`, `U+200E..=U+200F`, `U+202A..=U+202E`,
//! `U+2066..=U+2069`), with a strict 1024-byte cap on active escape states so
//! unterminated strings can never buffer unbounded input.

const MAX_ESCAPE_SEQ_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum ScanState {
    #[default]
    Ground,
    /// Saw 7-bit `ESC` (`\x1b`).
    Esc,
    /// Saw `ESC` followed by intermediate bytes (`0x20..=0x2F`).
    EscInter,
    /// Inside 7-bit `ESC [` or 8-bit `U+009B` CSI sequence.
    Csi,
    /// Inside `OSC` (`ESC ]` or `U+009D`), terminated by `BEL`, `ST`, or `U+009C`.
    Osc,
    /// Inside `DCS`/`SOS`/`PM`/`APC` (`ESC P/X/^/_` or `U+0090/98/9E/9F`), terminated by `ST` or `U+009C`.
    Str,
    /// Inside `OSC` or `Str`, saw `ESC` waiting for `\` (`ST`).
    StrEsc { osc: bool },
}

/// Bounded streaming terminal sanitizer safe across arbitrary UTF-8 chunk splits.
#[derive(Clone, Debug, Default)]
pub struct TerminalSanitizer {
    single_line: bool,
    state: ScanState,
    seq_bytes: usize,
}

impl TerminalSanitizer {
    pub fn new(single_line: bool) -> Self {
        Self {
            single_line,
            state: ScanState::Ground,
            seq_bytes: 0,
        }
    }

    pub fn push(&mut self, chunk: &str) -> String {
        let mut out = String::with_capacity(chunk.len());
        for ch in chunk.chars() {
            self.feed_char(ch, &mut out);
        }
        out
    }

    /// Discards any incomplete trailing escape sequence cleanly and resets to `Ground`.
    pub fn finish(&mut self) -> String {
        self.state = ScanState::Ground;
        self.seq_bytes = 0;
        String::new()
    }

    fn enter(&mut self, next: ScanState) {
        self.state = next;
        self.seq_bytes = 1;
    }

    fn advance_escape(&mut self, ch: char) -> bool {
        self.seq_bytes = self.seq_bytes.saturating_add(ch.len_utf8());
        if self.seq_bytes > MAX_ESCAPE_SEQ_BYTES {
            self.state = ScanState::Ground;
            self.seq_bytes = 0;
            true
        } else {
            false
        }
    }

    fn feed_char(&mut self, ch: char, out: &mut String) {
        let code = ch as u32;
        match self.state {
            ScanState::Ground => match ch {
                '\x1b' => self.enter(ScanState::Esc),
                '\u{009B}' => self.enter(ScanState::Csi),
                '\u{009D}' => self.enter(ScanState::Osc),
                '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => self.enter(ScanState::Str),
                '\n' => {
                    if self.single_line {
                        out.push(' ');
                    } else {
                        out.push('\n');
                    }
                }
                '\t' => {
                    if self.single_line {
                        out.push(' ');
                    } else {
                        out.push_str("    ");
                    }
                }
                '\r' => {}
                _ if is_stripped_control_or_bidi(code) => {}
                _ => out.push(ch),
            },
            ScanState::Esc => match ch {
                '[' => self.enter(ScanState::Csi),
                ']' => self.enter(ScanState::Osc),
                'P' | 'X' | '^' | '_' => self.enter(ScanState::Str),
                '\x1b' => self.enter(ScanState::Esc),
                '\x20'..='\x2f' => {
                    self.state = ScanState::EscInter;
                    let _ = self.advance_escape(ch);
                }
                '\x30'..='\x7e' => {
                    // Complete 2-byte ESC sequence (e.g. `ESC c`, `ESC 7`, `ESC M`).
                    self.state = ScanState::Ground;
                    self.seq_bytes = 0;
                }
                _ => {
                    // Bare ESC followed by control/non-ASCII: drop ESC and re-process `ch`.
                    self.state = ScanState::Ground;
                    self.seq_bytes = 0;
                    self.feed_char(ch, out);
                }
            },
            ScanState::EscInter => {
                if ('\x20'..='\x2f').contains(&ch) {
                    let _ = self.advance_escape(ch);
                } else if ('\x30'..='\x7e').contains(&ch) {
                    self.state = ScanState::Ground;
                    self.seq_bytes = 0;
                } else {
                    self.state = ScanState::Ground;
                    self.seq_bytes = 0;
                    self.feed_char(ch, out);
                }
            }
            ScanState::Csi => {
                if ch == '\x1b' {
                    self.enter(ScanState::Esc);
                } else if matches!(ch, '\x18' | '\x1a') || ('\x40'..='\x7e').contains(&ch) {
                    self.state = ScanState::Ground;
                    self.seq_bytes = 0;
                } else if self.advance_escape(ch) {
                    // Exceeded MAX_ESCAPE_SEQ_BYTES: aborted to Ground; drop triggering byte.
                }
            }
            ScanState::Osc => {
                if ch == '\x07' || ch == '\u{009C}' || matches!(ch, '\x18' | '\x1a') {
                    self.state = ScanState::Ground;
                    self.seq_bytes = 0;
                } else if ch == '\x1b' {
                    self.state = ScanState::StrEsc { osc: true };
                    let _ = self.advance_escape(ch);
                } else {
                    let _ = self.advance_escape(ch);
                }
            }
            ScanState::Str => {
                if ch == '\u{009C}' || matches!(ch, '\x18' | '\x1a') {
                    self.state = ScanState::Ground;
                    self.seq_bytes = 0;
                } else if ch == '\x1b' {
                    self.state = ScanState::StrEsc { osc: false };
                    let _ = self.advance_escape(ch);
                } else {
                    let _ = self.advance_escape(ch);
                }
            }
            ScanState::StrEsc { osc } => {
                if ch == '\\' {
                    self.state = ScanState::Ground;
                    self.seq_bytes = 0;
                } else if ch == '\x1b' {
                    let _ = self.advance_escape(ch);
                } else {
                    self.state = if osc { ScanState::Osc } else { ScanState::Str };
                    if (osc && ch == '\x07') || ch == '\u{009C}' || matches!(ch, '\x18' | '\x1a') {
                        self.state = ScanState::Ground;
                        self.seq_bytes = 0;
                    } else {
                        let _ = self.advance_escape(ch);
                    }
                }
            }
        }
    }
}

fn is_stripped_control_or_bidi(code: u32) -> bool {
    // C0 controls (0x00..=0x1F), DEL (0x7F), C1 controls (0x80..=0x9F)
    code <= 0x1F
        || code == 0x7F
        || (0x80..=0x9F).contains(&code)
        // Unicode bidirectional control characters:
        // ALM (U+061C), LRM/RLM (U+200E..=U+200F),
        // LRE/RLE/PDF/LRO/RLO (U+202A..=U+202E),
        // LRI/RLI/FSI/PDI (U+2066..=U+2069).
        || code == 0x061C
        || (0x200E..=0x200F).contains(&code)
        || (0x202A..=0x202E).contains(&code)
        || (0x2066..=0x2069).contains(&code)
}

/// Sanitizes an untrusted string for safe terminal rendering (`single_line = false`
/// preserves `\n` for transcript bodies; `single_line = true` flattens `\n`/`\t`
/// to single spaces for status bars, badges, and tool titles).
pub fn sanitize_terminal_text(input: &str, single_line: bool) -> String {
    let mut san = TerminalSanitizer::new(single_line);
    let mut out = san.push(input);
    out.push_str(&san.finish());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_csi_osc_dcs_sos_pm_apc_paste_and_bare_esc() {
        let hostile = concat!(
            "hello ",
            "\x1b[31mred\x1b[0m ",
            "\x1b[2J\x1b[H",
            "\x1b[200~injected\x1b[201~ ",
            "\x1b]52;c;SGVsbG8=\x07",
            "\x1b]0;spoof-title\x1b\\",
            "\x1bP1$r0m\x1b\\",
            "\x1bXsos-payload\x1b\\",
            "\x1b^pm-payload\x1b\\",
            "\x1b_apc-payload\x1b\\",
            "\x1bc",
            "\x1b(B",
            "world\x1b"
        );
        let clean = sanitize_terminal_text(hostile, false);
        assert_eq!(clean, "hello red injected world");
        assert!(!clean.contains('\x1b'));
    }

    #[test]
    fn strips_c0_del_c1_eight_bit_escapes_and_all_bidi_ranges() {
        let hostile = concat!(
            "A\x00\x01\x07\x08\x0b\x0c\x7fB",
            "\u{0085}\u{009B}31mC\u{009B}0m",
            "\u{009D}0;evil\u{009C}",
            "\u{0090}dcs\u{009C}",
            "\u{061C}\u{200E}\u{200F}\u{202A}\u{202B}\u{202C}\u{202D}\u{202E}",
            "\u{2066}\u{2067}\u{2068}\u{2069}",
            "D\tE\r\nF"
        );
        assert_eq!(sanitize_terminal_text(hostile, false), "ABCD    E\nF");
        assert_eq!(sanitize_terminal_text(hostile, true), "ABCD E F");
    }

    #[test]
    fn streaming_char_by_char_matches_whole_string_and_bounds_unterminated() {
        let hostile = "ok\x1b]52;c;abc\x1b\\mid\x1b[200~paste\x1b[201~\x1bPfoo\x1b\\end";
        let mut san = TerminalSanitizer::new(false);
        let mut streamed = String::new();
        for ch in hostile.chars() {
            let mut buf = [0u8; 4];
            streamed.push_str(&san.push(ch.encode_utf8(&mut buf)));
        }
        streamed.push_str(&san.finish());
        assert_eq!(streamed, "okmidpasteend");
        assert_eq!(streamed, sanitize_terminal_text(hostile, false));

        // Unterminated 10 KiB OSC resets cleanly after MAX_ESCAPE_SEQ_BYTES without unbounded memory.
        let mut huge = String::from("\x1b]0;");
        huge.push_str(&"x".repeat(4096));
        let out = sanitize_terminal_text(&huge, false);
        assert!(!out.contains('\x1b'));
        assert!(out.len() < huge.len());
        // Normal UTF-8 preserved intact.
        assert_eq!(
            sanitize_terminal_text("Привет 🌍 — line1\nline2", false),
            "Привет 🌍 — line1\nline2"
        );
    }
}
