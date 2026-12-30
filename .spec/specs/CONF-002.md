<!-- axiloom-spec-sync: key=CONF-002 type=conformance state=accepted rev_no=8 rev_id=rev_rk4wig3bdczunf5fs3wab6w3wy -->

> **Key:** `CONF-002` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r8` (`rev_rk4wig3bdczunf5fs3wab6w3wy`)
> **Grounded On:** [SPEC-006](./SPEC-006.md)

# CONF-002: SPEC-006 InteractiveBackend, Native PTY Multiplexer, Streaming Attach & Feature Toggle Conformance Suite

Executable Conformance Vector Suite for SPEC-006 (InteractiveBackend Abstraction, Native PTY Multiplexer, Streaming Attach/Resize/Detach, and `interactive_backend` Feature Toggle).

Vector Matrix (`crates/sanctuary-transport/src/tmux.rs`, `crates/sanctuary-transport/tests/pty.rs`, `crates/sanctuary-transport/tests/attach_split.rs`, `crates/sanctuary-transport/tests/interactive_delivery.rs`, `crates/sanctuary-cli/tests/blackbox_pty_osc7501.rs`):
- V1 (`AS-IBACK-001` Positive/Negative): Feature toggle `interactive_backend` persistence in `config.json`, operation-specific precedence (startup: `--interactive-backend` > `--tmux-session` > global config > default `"native"`; attach: explicit flag or live session state; live `switch_mode`: empty -> `"native"`, live switch to/from `"acp"` refused with `unsupported_mode_switch`), acceptance of `"native" | "tmux" | "acp"`, and fail-closed `unsupported_interactive_backend` on invalid values.
- V2 (`AS-IBACK-002`/`003` Positive/Negative): `TmuxBackend` preserves session lifecycle ownership (`@sanctuary_home`), screen capture, and Tier 1 `wait`/`drain` delivery while holding automatic unmediated Tier 2 paste fail-closed (`tmux_unmediated_ownership` verified in `crates/sanctuary-transport/src/tmux.rs::tests::tmux_paste_fails_closed_with_unmediated_ownership_and_empty_sanitized`; queue retention + Tier 1 `wait` delivery verified in `crates/sanctuary-transport/tests/interactive_delivery.rs::tmux_backend_holds_automatic_tier2_retains_queue_and_delivers_via_tier1_wait`).
- V3 (`AS-IBACK-004` Positive): `NativeBackend` spawns child on real OS PTY master fd (`setsid`, zero `tmux`), updates bounded raw replay buffer + ANSI/VT virtual screen stripping SGR/CSI/OSC escapes for clean screen capture, survives client disconnect, and stops cleanly.
- V4 (`AS-IBACK-006` Positive/Negative): On `native` backend, Tier 1 `curator-host wait` takes strict priority (0 PTY master writes while waiter connected); on Tier 2 fallback, Empty-Input Draft Guard defers when prompt holds unsent draft text, and writes atomic bracketed paste (`\x1b[200~...\x1b[201~` + `\r`) when empty.
- V5 (`AS-IBACK-005` Positive/Negative): Streaming `attach` over both `host.sock` (kernel peer credentials) and remote TLS 1.3 (mutual Ed25519): bidirectional input/output, `SIGWINCH` resize updating PTY `TIOCGWINSZ`, detach filter (`Ctrl-] d` + doubled prefix literal), re-attach replay restoration without terminal corruption, and `access_locked` / `external_attach=false` refusal (`access_locked`).
- V6 (`AS-IBACK-005` Positive): Raw-mode `termios` round-trip restoration verified against a real PTY fd.
