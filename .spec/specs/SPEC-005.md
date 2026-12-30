<!-- axiloom-spec-sync: key=SPEC-005 type=spec state=accepted rev_no=6 rev_id=rev_oby2ne34obmt6twczmpflgcpii -->

> **Key:** `SPEC-005` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r6` (`rev_oby2ne34obmt6twczmpflgcpii`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [CONF-001](./CONF-001.md)

# SPEC-005: Two-Tier Interactive Notice Delivery (Out-of-Band Wait + Mediated Native Paste), Urgent Preemption, and Large-Payload Framing

1. Abstract, Scope & Non-Goals
This specification defines the Two-Tier Interactive Notice Delivery architecture, Priority/Urgent Preemption (`--urgent`, `--interrupt`), Large-Payload Runner Framing (16 KiB–32 KiB), and Quiescence/Repeatable WakeHook invariants for Curator Host (`curator-host`; compat `haligward-sanctuary`). Non-goals: replacing runner process isolation (`AXIOM-001`), expanding `MAX_FRAME_BYTES` past 64 KiB, or mutating unmanaged sibling sessions without explicit operator targeting.

2. Terminology & Numbered Rule Inventory
- `AS-DELIV-001` (`decided`): **Tier 1 Out-of-Band Socket Channel.** The host MUST expose a blocking Unix-socket control operation (`wait`) via `curator-host wait --execution <id> [--timeout <dur>] [--format json|text]`. While >=1 live `wait` subscriber is connected to `host.sock`, interactive queue flushing MUST deliver queued notices exclusively over `host.sock` and MUST NOT inject terminal bytes into native PTY or `tmux`.
- `AS-DELIV-002` (`decided`): **Two-Phase Atomic ACK & Unacked Fallback.** Upon delivering a batch of `pending_interactive` items with a unique `delivery_id` to a live `wait` subscriber, the host MUST retain those items in durable state until the subscriber transmits a matching `WaitAck{delivery_id}` on the same connection. Upon receiving a valid ACK, the host MUST atomically remove only the acknowledged item IDs and persist `state.json`; the CLI MUST print the delivered batch to stdout and exit 0. If the subscriber disconnects or times out before ACKing, the host MUST NOT dequeue the items, MUST unregister the dead subscriber, and MUST allow Tier 2 fallback (on mediated backends) once 0 live subscribers remain.
- `AS-DELIV-003` (`decided`): **Tier 2 Mediated Bracketed Paste & Fail-Closed Unmediated `tmux` Policy (`SPEC-011` `HS-RSHELL-011`).** When 0 live `wait` subscribers are connected, mediated `native` PTY backends MUST deliver prompts atomically via bracketed paste (`\x1b[200~...\x1b[201~`) + settle + `\r` rather than character-by-character typing. Per governing `SPEC-011` (`HS-RSHELL-011`), unmediated `tmux` sessions MUST fail closed on automatic Tier 2 delivery (`tmux_unmediated_ownership`, enforced in `crates/sanctuary-transport/src/tmux.rs`) so unmediated pane injection cannot collide with human keystrokes, while keeping Tier 1 `wait`/`drain` active.
- `AS-DELIV-004` (`decided`): **Empty-Input Draft Guard.** Before any mediated Tier 2 interactive message delivery (`native` PTY), the host MUST inspect the bottom prompt region (`>`, `❯`, `›`, stripping right-sidebars) via screen capture. If the agent is generating, a modal dialog is open, or human draft text is present in the prompt box (single-line or multi-line), delivery MUST be deferred with items retained in `pending_interactive`. On `tmux`, Tier 2 automatic delivery remains held fail-closed (`tmux_unmediated_ownership`) regardless of screen capture.
- `AS-DELIV-005` (`decided`): **Priority & Urgent Preemption (`--urgent` / `--interrupt`).** `Notice` and `InteractiveQueueItem` MUST support `urgent` priority and `Notice` MUST support `interrupt` preemption (`interrupt: true` implies `urgent: true`). Urgent items MUST be inserted ahead of all queued normal items (FIFO among urgent items) while keeping persisted `records` sequences strictly monotonic (`1..N`) and immutable for already-issued (`unknown`/`applied`) records. Urgent enqueue MUST wake live `wait` subscribers immediately. Explicit `--interrupt` MUST preempt runaway headless turn descendants via bounded `SIGINT` -> `SIGTERM` -> `SIGKILL` escalation WITHOUT terminating the runner loop PID itself; in mediated interactive `native` PTY mode (0 live `wait` subscribers) `--interrupt` MUST emit `Escape` to cancel active generation before front-of-queue delivery. Both flags MUST enforce `access_locked`/`external_prompt` and `frozen` holds.
- `AS-DELIV-006` (`decided`): **Large-Payload Framing (16 KiB–32 KiB).** `crates/sanctuary-transport/src/runner.rs` MUST admit valid writes up to `sanctuary_wire::RUNNER_MAX_WRITE = 32_768` bytes (matching `sanctuary_wire::MAX_NOTICE_PAYLOAD = 32_768` and fitting base64-encoded inside `sanctuary_wire::MAX_FRAME_BYTES = 65_536`). Fixture delivery and applied-record reconciliation MUST read runner output across chunk boundaries (`4096` B chunks) starting from `base_offset` until `at_tail` or `applied`, and the fixture harness (`sanctuary-transport-fixture` / `json-fixture`) MUST support lines >=32 KiB so 16 KiB–24 KiB+ notices apply cleanly with `fence: open` (never `fence: unknown`).
- `AS-DELIV-007` (`decided`): **Quiescence & Repeatable WakeHooks.** Transitioning registered background tasks from >0 to 0 on an active goal MUST seed `idle_since` to start the grace clock. Goal stepping MUST suppress `quiescent` during `waiting_grace_period` and `nudge_cooldown`, MUST fire `quiescent` once per `(goal_id, step_index)` upon reaching true quiescence after `grace_ms` elapses, and MUST fire `goal_completed` on transition into `satisfied` or `completed`. Repeatable (`once: false`) WakeHooks MUST fire on every distinct trigger key; one-shot (`once: true`) hooks MUST auto-remove after firing once.
- `AS-DELIV-008` (`decided`): **Guide Documentation.** `guide` output MUST document `wait` (Tier 1 reactive wake), Tier 2 delivery behavior, and `--urgent`/`--interrupt` preemption.

3. State Machine, Three-Valued Verdict Semantics & Data Model
- Verdicts: Admit (valid peer credentials, non-frozen, open access/feature policy, valid schema -> deliver/enqueue), Refuse (deterministic closed codes: `stale_session`, `host_unavailable`, `access_locked`, `invalid_notice`, `invalid_request`, `write_refused`, `timeout`, `tmux_unmediated_ownership`), Close (corrupt state, dead runner, or lost write receipt -> `fence: unknown`, fail closed).
- Wait FSM: `connecting` -> `waiting` -> (`delivering` -> `acked` [dequeue + exit 0] | `unacked_disconnect` [retain + unregister]) | `timeout` [exit 124] | `closed` [host shutdown].
- Frozen invariant: While `state.frozen == true`, neither Tier 1 `wait` nor Tier 2 paste nor `--interrupt` signals may fire; urgent items remain ordered at the front of the queue until `unfreeze`.

4. Wire / CLI / Config / Registry Contract
- Control socket ops on `host.sock` (JSON line frames bounded by `MAX_FRAME_BYTES = 65_536`, `deny_unknown_fields`):
  - `Request`: `wait_timeout_ms`, `notice.urgent`, `notice.interrupt`.
  - `Response`: `wait_delivery`, `interrupted_pids`.
  - `WaitAck`: `{"delivery_id":"<id>"}` sent by `wait` client on the same Unix socket after receiving `WaitDelivery`.
  - Wait connections MUST use an independent subscriber cap so blocking waiters NEVER starve short RPC `slots`.
- CLI:
  - `curator-host wait [--execution <id>] [--timeout <dur>] [--format json|text]` (exit 0 on delivery+ACK, exit 124 on timeout, exit 1 on host error, exit 2 on invalid args).
  - `curator-host enqueue|send ... [--urgent] [--interrupt]`.

5. Honest Threat Model, Security & Access Control Invariants
- Kernel peer credential verification enforced on every `host.sock` `wait` and `enqueue` connection.
- Unmediated `tmux` Tier 2 delivery fails closed (`tmux_unmediated_ownership`) rather than risking interleaved keystroke/draft injection into an unowned pane.
- `--interrupt` MUST NEVER signal PID <= 1, the host daemon PID, or `runner_pid` itself — ONLY verified descendants of `runner_pid`.
- `access_locked` and `features.external_prompt == false` MUST refuse external `--urgent`/`--interrupt` enqueues with `access_locked`.

6. Conformance Matrix, Vector Suites & Mutation/Race Gates
- Linked executable suite `CONF-001` (`crates/sanctuary-transport/tests/wait.rs`, `crates/sanctuary-transport/tests/delivery_liveness.rs`, `crates/sanctuary-transport/tests/hooks.rs`, `crates/sanctuary-transport/tests/interactive_delivery.rs`, `crates/sanctuary-transport/tests/compaction.rs`):
  - V1: Tier 1 `wait` blocks, wakes immediately on enqueue/WakeHook, prints JSON/text, ACKs, atomically dequeues, 0 PTY/tmux writes.
  - V2: Tier 1 `wait` disconnect without ACK retains items and allows mediated Tier 2 fallback.
  - V3: Tier 1 `wait` timeout exits cleanly (`timeout`) without mutating queue; wait does not starve concurrent `status`/`enqueue` RPCs.
  - V4: Mediated `native` PTY Tier 2 Empty-Input Draft Guard defers on `>`, `❯`, `›` user drafts, multiline drafts, right-sidebar panes, generating spinners, and modals, and flushes atomically via bracketed paste when empty; unmediated `tmux` Tier 2 automatic delivery fails closed (`tmux_unmediated_ownership`, `SPEC-011` `HS-RSHELL-011`) while keeping Tier 1 `wait`/`drain` active.
  - V5: `--urgent` preempts normal backlog in both `pending_interactive` and headless `records` while maintaining monotonic `sequence` and runner write sequence invariants.
  - V6: `--interrupt` terminates runaway headless descendant process without killing runner loop, delivers urgent notice immediately, and respects `access_locked` & `frozen`.
  - V7: Large single-line JSON notices (`24 KiB` in `crates/sanctuary-transport/tests/compaction.rs`) write cleanly through runner (`RUNNER_MAX_WRITE = 32_768`) and fixture, apply with `fence: open`, and reconcile across `4096` B chunks.
  - V8: Quiescence grace-period suppression + post-grace `quiescent` firing + repeatable vs one-shot `intervention_needed` WakeHooks.
- Gates: `rust-test --remote <build-host> lint|test|prop|security|proof` + `proof-tree --strict-fspec --strict-shell-seam` (`TOOL-004`, `TOOL-005`), `axiloom validate --strict` (0/0).
