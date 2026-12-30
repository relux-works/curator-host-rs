<!-- axiloom-spec-sync: key=CONF-001 type=conformance state=accepted rev_no=8 rev_id=rev_kxjnkazm5cejlv7ymkdzw3td7i -->

> **Key:** `CONF-001` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r8` (`rev_kxjnkazm5cejlv7ymkdzw3td7i`)
> **Grounded On:** [SPEC-005](./SPEC-005.md)

# CONF-001: SPEC-005 Two-Tier Delivery, Preemption, Large-Payload Framing & WakeHook Conformance Suite

Executable Conformance Vector Suite for SPEC-005 (Two-Tier Interactive Notice Delivery, Urgent Preemption, Large-Payload Framing, and Quiescence/WakeHooks).

Vector Matrix (`crates/sanctuary-transport/src/tmux.rs`, `crates/sanctuary-transport/tests/wait.rs`, `crates/sanctuary-transport/tests/delivery_liveness.rs`, `crates/sanctuary-transport/tests/hooks.rs`, `crates/sanctuary-transport/tests/interactive_delivery.rs`, `crates/sanctuary-transport/tests/compaction.rs`):
- V1 (`AS-DELIV-001`/`002` Positive): Live `wait` subscriber receives queued & newly enqueued notices over `host.sock`, ACKs with `delivery_id`, atomically dequeues items, performs 0 PTY/tmux writes.
- V2 (`AS-DELIV-002` Negative): `wait` subscriber disconnects before sending `WaitAck` -> items remain in `pending_interactive`, subscriber count drops to 0, mediated Tier 2 fallback flushes cleanly.
- V3 (`AS-DELIV-001`/`002` Boundary): `wait` timeout returns deterministic `timeout` code without mutating queue; >=1 concurrent `wait` connections do not starve `status`/`enqueue` RPCs.
- V4 (`AS-DELIV-003`/`004` Positive/Negative): Mediated `native` PTY Tier 2 Empty-Input Draft Guard defers on `>`, `❯`, `›` user text, multiline text, generating spinners, and modal dialogs, and flushes atomically via bracketed paste (`\x1b[200~...\x1b[201~` + `\r`) when empty; unmediated `tmux` Tier 2 automatic delivery fails closed with `tmux_unmediated_ownership` (`crates/sanctuary-transport/src/tmux.rs::tests::tmux_paste_fails_closed_with_unmediated_ownership_and_empty_sanitized`), retaining queued notices with 0 bytes written to the tmux pane and delivering + ACKing them via Tier 1 `wait` (`crates/sanctuary-transport/tests/interactive_delivery.rs::tmux_backend_holds_automatic_tier2_retains_queue_and_delivers_via_tier1_wait`).
- V5 (`AS-DELIV-005` Positive): `--urgent` places item ahead of queued normal backlog in both `pending_interactive` and headless `records` while preserving monotonic `sequence` (`1..N`) and runner sequential write invariant; wakes live `wait` subscriber immediately.
- V6 (`AS-DELIV-005` Positive/Negative): `--interrupt` preempts runaway headless descendant processes via bounded signal escalation without killing runner loop PID, delivers urgent notice cleanly, emits `Escape` on mediated interactive PTY, and refuses under `access_locked` / defers under `frozen`.
- V7 (`AS-DELIV-006` Positive/Boundary): Large single-line JSON notices (`24 KiB` in `crates/sanctuary-transport/tests/compaction.rs`) write cleanly through runner (`RUNNER_MAX_WRITE = 32_768`), apply with `fence: open`, and reconcile across `4096` B chunks.
- V8 (`AS-DELIV-007` Positive/Negative): Goal stepping suppresses `quiescent` during `waiting_grace_period`, fires once per step after grace elapses (including when background tasks drop to 0), and distinguishes repeatable vs one-shot `intervention_needed` WakeHooks.
