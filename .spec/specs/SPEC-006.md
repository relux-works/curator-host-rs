<!-- axiloom-spec-sync: key=SPEC-006 type=spec state=accepted rev_no=8 rev_id=rev_exehie6zef6yqcwitkbobbwlry -->

> **Key:** `SPEC-006` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r8` (`rev_exehie6zef6yqcwitkbobbwlry`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [CONF-002](./CONF-002.md)

# SPEC-006: Interactive Terminal Backend Abstraction (Native PTY Multiplexer vs Tmux vs ACP), Streaming Attach/Resize/Detach, and Feature Toggle

1. Abstract, Scope & Non-Goals
This specification defines the vendor-neutral `InteractiveBackend` abstraction, swappable interactive backend implementations (`native` PTY multiplexer [default], `tmux`, and `acp` structured multiplexer per `SPEC-013`), bidirectional streaming `attach` (with raw-mode termios restoration, `SIGWINCH` resize, and clean detach over `host.sock` and TLS 1.3), and the declarative `interactive_backend` feature toggle (`native` | `tmux` | `acp`, default `native` per `SPEC-011` / `crates/sanctuary-store/src/config.rs`) for Curator Host (`curator-host`). Non-goals: weakening Tier 1 `curator-host wait` priority, enabling unmediated `tmux` Tier 2 automatic paste (forbidden by `SPEC-011` `HS-RSHELL-011`), live runtime mode-switching to or from `acp` (forbidden by `SPEC-013`), or weakening `access_locked` invariants.

2. Terminology & Numbered Rule Inventory
- `AS-IBACK-001` (`decided`): **Declarative Feature Toggle & Operation-Specific Precedence.** `features.interactive_backend` MUST accept `"native"`, `"tmux"`, or `"acp"` (empty resolves to `"native"` per `crates/sanctuary-store/src/config.rs`, `SPEC-003` `HS-SUP-006`, `SPEC-011`, and `SPEC-013`); any other value MUST fail closed with `unsupported_interactive_backend` (or `invalid_interactive_backend` on `switch_mode` RPC). Resolution precedence is defined per operation:
  1. **Host startup (`crates/sanctuary-cli/src/host.rs`, `crates/sanctuary-transport/src/host.rs`):** (a) explicit CLI flag `--interactive-backend`, (b) explicit `--tmux-session` (selects `"tmux"`), (c) global config `<home>/config.json` `features.interactive_backend` (set via `curator-host features set interactive_backend native|tmux|acp`), (d) default `"native"`. On interactive start, the resolved backend is persisted into `state.interactive_backend` (overwriting any prior persisted backend).
  2. **Client `attach`:** explicit `--interactive-backend` override if provided, otherwise the live session's active `state.interactive_backend`.
  3. **Live mode switch (`switch_mode` / `op_switch_mode_at`):** explicit `request.interactive_backend` (empty defaults to `"native"`); live runtime switches to or from `"acp"` MUST fail closed with `unsupported_mode_switch` (`SPEC-013`).
- `AS-IBACK-002` (`decided`): **Vendor-Neutral `InteractiveBackend` Seam.** `crates/sanctuary-transport` MUST define the interactive backend seam covering lifecycle, screen observation, mediated Tier 2 delivery, resizing, and streaming attach (`crates/sanctuary-transport/src/{pty,tmux,acp,host,server}.rs`) rather than hard-wiring `tmux`. Active `interactive_backend` MUST be exposed in `status`, `inspect`, `list`, `guide`, and `SKILL.md`.
- `AS-IBACK-003` (`decided`): **`tmux` Backend Lifecycle & Fail-Closed Unmediated Tier-2 Policy.** `TmuxBackend` (`crates/sanctuary-transport/src/tmux.rs`) MUST preserve `tmux` session lifecycle ownership (`@sanctuary_home`), screen capture, and Tier 1 `wait`/`drain` delivery, while holding automatic unmediated Tier 2 paste fail-closed with `tmux_unmediated_ownership` (`SPEC-011` `HS-RSHELL-011`, `tmux.rs` + `host.rs`) so host notices never collide with unmediated operator input.
- `AS-IBACK-004` (`decided`): **`native` PTY Multiplexer & Virtual Screen Tracker.** `NativeBackend` MUST spawn and own interactive sessions directly on a real OS PTY master fd (`setsid` + controlling tty) with zero `tmux` dependency, surviving client disconnects cleanly. It MUST maintain a bounded raw replay buffer and an ANSI/VT virtual screen grid so screen capture returns clean plain text (stripping escape sequences) that powers Empty-Input Draft Guard and Auto-Unstuck supervision, and re-attach restores visible state and triggers `SIGWINCH`.
- `AS-IBACK-005` (`decided`): **Bidirectional Streaming Attach, Resize, Detach & Access Control.** `host.sock` (kernel peer credentials) and TLS 1.3 (mutual Ed25519 `authorized_keys`) MUST support `attach` without starving short RPC `slots`. `attach` MUST enforce `access_locked` and `features.external_attach == false` (refusing with `access_locked`). The CLI `curator-host attach` MUST enter raw mode on TTY stdin, stream bidirectional PTY bytes and `SIGWINCH` window-size updates, support clean detach (`Ctrl-] d` by default, configurable via `--detach-key`, plus doubled prefix for literal byte), support single-client exclusivity (`attach_in_use` on second attach) and clean re-attach after detach without terminal corruption, and strictly restore original `termios` on detach, remote EOF, child exit, or signal.
- `AS-IBACK-006` (`decided`): **Tier 1 Priority & Tier 2 Native Bracketed Paste.** Tier 1 `curator-host wait` MUST remain the strict primary delivery path on all interactive backends: while >=1 live `wait` subscriber is connected, interactive flushing MUST perform ZERO screen capture or PTY master writes. On Tier 2 fallback (0 live `wait` subscribers) under mediated `native`, delivery MUST check Empty-Input Draft Guard via screen capture and write atomic bracketed paste (`\x1b[200~...\x1b[201~`) + settle + `\r` directly to the PTY master fd with submission probe verification (zero `tmux` subprocesses).

3. State Machine, Three-Valued Verdict Semantics & Data Model
- Verdicts: Admit (valid backend name, peer/Ed25519 authorized, `external_attach == true` -> attach/start/deliver), Refuse (closed deterministic codes: `unsupported_interactive_backend`, `invalid_interactive_backend`, `unsupported_mode_switch`, `access_locked`, `stale_session`, `invalid_request`, `native_session_not_found`, `attach_unsupported`, `tmux_unmediated_ownership`, `host_unavailable`), Close (PTY child exit or host close -> send `AttachFrame{kind:"exit"}`, restore termios, close stream cleanly).
- Attach Stream FSM: `handshake` -> `streaming` (replay snapshot -> live output + input + resize) -> `detached` (client sends `detach`, PTY stays alive) | `exited` (PTY child exited, server sends `exit`) | `disconnected` (EOF/error, PTY stays alive, client unregisters).

4. Wire / CLI / Config / Registry Contract
- `Request` adds `attach_rows`, `attach_cols` and `interactive_backend`.
- `State`, `SessionSummary`, and `Features` expose `interactive_backend` (`native` | `tmux` | `acp`, default `native`).
- `AttachFrame` (JSON line over `host.sock` or TLS 1.3, bounded by `MAX_FRAME_BYTES = 65_536`, `deny_unknown_fields`): `{kind: "output"|"input"|"resize"|"detach"|"exit", data?, rows?, cols?}`.
- CLI:
  - `curator-host features list|get|set [--home <dir>] [key [value]]`
  - `curator-host inspect [--execution <id>] [--socket <path>] [--remote <addr> --identity <key>]`
  - `curator-host start|serve ... [--interactive-backend native|tmux|acp] [--cmd "<command>"]`
  - `curator-host switch-mode ... [--interactive-backend native|tmux]` (live switches to/from `acp` fail closed with `unsupported_mode_switch`)
  - `curator-host attach [--execution <id>] [--interactive-backend native|tmux|acp] [--detach-key ctrl-]] [--remote <addr> --identity <key>]`

5. Honest Threat Model, Security & Access Control Invariants
- Every `host.sock` `attach` verifies kernel peer credentials; every TLS 1.3 `attach` verifies mutual Ed25519 key in `authorized_keys`.
- `access_locked` and `features.external_attach == false` MUST refuse `attach` with `access_locked` before opening any PTY stream.
- PTY master fd MUST be opened with `O_CLOEXEC` so child processes never inherit the master fd; slave fd MUST be closed in parent immediately after spawn.
- Raw mode restoration MUST run via RAII `Drop` and signal handling so local terminals are never stranded in raw mode.
- Zero unsafe code (`#![forbid(unsafe_code)]`) across the Rust workspace; safe `nix`/`rustix`/`pty-process` PTY/termios ioctls.

6. Conformance Matrix, Vector Suites & Mutation/Race Gates
- Linked executable suite `CONF-002` (`crates/sanctuary-transport/src/tmux.rs`, `crates/sanctuary-transport/tests/pty.rs`, `crates/sanctuary-transport/tests/attach_split.rs`, `crates/sanctuary-transport/tests/interactive_delivery.rs`, `crates/sanctuary-cli/tests/blackbox_pty_osc7501.rs`):
  - V1: Feature toggle persistence (`load_global_config`/`save_global_config`), startup/attach/switch-mode backend precedence (default `"native"`, `--tmux-session` -> `"tmux"` on start, live ACP switch refusal `unsupported_mode_switch`), and fail-closed refusal (`unsupported_interactive_backend`) on invalid backend names.
  - V2: `TmuxBackend` lifecycle, screen capture, fail-closed `tmux_unmediated_ownership` refusal (`src/tmux.rs::tests::tmux_paste_fails_closed_with_unmediated_ownership_and_empty_sanitized`), and isolated interactive tmux host holding automatic Tier 2 paste while retaining queued notices for Tier 1 `wait` (`tests/interactive_delivery.rs::tmux_backend_holds_automatic_tier2_retains_queue_and_delivers_via_tier1_wait`).
  - V3: `NativeBackend` PTY lifecycle (`setsid`, zero `tmux`), bounded raw replay buffer + ANSI/VT virtual screen stripping, client disconnect survival, and clean stop.
  - V4: `NativeBackend` Tier 1 `wait` strict priority (0 PTY master writes while waiter connected) + Tier 2 Empty-Input Draft Guard deferral on draft text + atomic bracketed paste (`\x1b[200~...\x1b[201~` + `\r`) when empty.
  - V5: Streaming `attach` over `host.sock` AND remote TLS 1.3: bidirectional I/O, `SIGWINCH` resize (`TIOCSWINSZ`/`TIOCGWINSZ`), clean detach (`Ctrl-] d`, doubled prefix literal), re-attach replay restoration, and `access_locked`/`external_attach=false` refusal (`access_locked`).
  - V6: Raw-mode `termios` round-trip restoration verified against a real PTY fd.
- Gates: `rust-test --remote <build-host> lint|test|prop|security|proof` + `proof-tree --strict-fspec --strict-shell-seam` (`TOOL-004`, `TOOL-005`), live disposable `native` E2E smoke test without `tmux`, `axiloom validate --strict` (0/0).
