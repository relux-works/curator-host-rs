<!-- axiloom-spec-sync: key=SPEC-001 type=spec state=accepted rev_no=15 rev_id=rev_vgrkhyldu7aseuzb7xf5h7rj3m -->

> **Key:** `SPEC-001` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r15` (`rev_vgrkhyldu7aseuzb7xf5h7rj3m`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [SPEC-008](./SPEC-008.md)

# SPEC-001: Independent Host-Runner Core, Crash-Durable State Journal & Debug-Attach Contract

## 1. Abstract, Scope & Non-Goals
This specification defines the foundational two-process architecture of Curator Host (`crates/sanctuary-store`, `crates/sanctuary-transport`, `crates/sanctuary-wire`; formerly Go `internal/runner` and `internal/sessionhost`, retired per `PRINC-002`): survivor continuity across host restarts, bounded unread output custody, and crash-durable atomic state persistence. Legacy Go-only `debug_attach` (`HS-DBG-001..003`) is retired per `PRINC-002` and superseded by `SPEC-006` native PTY streaming attach and `SPEC-013` ACP structured attach.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Out-of-Scope Boundaries:** Agent CLI flag compilation, harness capability probing, and native session-driver implementations belong to an out-of-scope `RuntimeProvider` (`SPEC-009`). OS user isolation and credential proxying belong to out-of-scope seat and proxy providers.

## 2. Terminology & Numbered Rule Inventory
- `HS-CORE-001` (`decided`): **Two-Process Boundary (NI-1):** The child process MUST be owned by a dedicated runner process exposing a private Unix socket (`runner.sock`); the runner MUST maintain a bounded `69,633`-byte unread output ring (`RUNNER_MAX_OUTPUT`). Separately from controller `claim`/reclaim, the runner's `runner-identify-request-v1` / `runner-identify-response-v1` endpoint MUST validate JSON framing, schema, `execution`, and `expected_instance`, and MUST fail closed with `result = "unavailable"` (`reason = "birth_unavailable"` for a live external child or `"child_reaped"` for an internal/exited runner) in safe Rust `#![forbid(unsafe_code)]` rather than fabricating an unverified kernel child-birth proof.
- `HS-CORE-002` (`decided`): **Survivor Continuity & Runner Claim/Reclaim (NI-2):** Reopening or restarting the session host against a live runner MUST increment `state.epoch` (`epoch + 1`), claim the runner over private `0600` `runner.sock` with `(execution, epoch)` and store the returned `runner_instance` and `pid` (`crates/sanctuary-transport/src/host.rs`) without terminating the child process, and reject stale-epoch requests with `stale_session` (except `enqueue.ask`, which MUST NOT fetch target `status`, MUST carry `epoch == 0`, and MUST fail closed with ack-only `invalid_request` on any nonzero epoch; see `SPEC-009` `HS-WIRE-003` and `SPEC-011` `HS-RSHELL-004`/`HS-RSHELL-021`).
- `HS-CORE-003` (`decided`): **Bounded Arbitrary UTF-8 Payloads (NI-3):** Notice `prompt` and `reference` fields MUST accept arbitrary valid UTF-8 up to `32,768` bytes without shell escaping or control-character corruption. CLI `--prompt-stdin` ingress MUST read at most `32,769` bytes before decode, reject oversize (`payload_too_large`), NUL (`invalid_notice`), and invalid UTF-8 (`invalid_utf8_prompt`), strip at most one trailing `\r\n` or `\n`, reject empty/whitespace-only payloads (`empty_prompt`), and set omitted-by-default `preserve_prompt = true` so interactive and headless queues preserve identical normalized bytes while keeping legacy unkeyed trimming backward-compatible (see `SPEC-008` `HS-IPC-009` and `SPEC-011` `HS-RSHELL-016`..`HS-RSHELL-019`).
- `HS-CORE-004` (`decided`): **Crash-Durable Persistence (`sanctuary-store`):** Every state mutation MUST write `state.pending` (`O_CREATE|O_EXCL|O_NOFOLLOW`, `0600`) + `fsync`, write `state.json` (<= `65,536` B `MAX_FRAME_BYTES`) + `fsync`, rename atomically, `fsync` directory, and unlink `state.pending`. A surviving `state.pending` on reopen MUST fail closed with `state_update_unknown`.
- `HS-CORE-005` (`decided`): **Private State Directory & Flock:** The session state directory MUST have mode `0700` (`state_directory_not_private`), and an exclusive `flock` on regular `0600` `O_NOFOLLOW` lockfile MUST prevent concurrent host instances (`host_already_active`).
- `HS-CORE-006` (`decided`): **In-Flight Delivery Marker & Fence:** Before writing a notice to the runner, the host MUST persist `record.State = "unknown"` while releasing the state mutex across I/O. Unacknowledged writes MUST transition `state.Fence` to `"unknown"` (`reconciliation_required`) and MUST NEVER silently replay.
- `HS-CORE-007` (`decided`): **Environment Home Precedence:** Default Sanctuary home MUST resolve strictly in order: `--home` > `CURATOR_HOST_HOME` > `HALIGWARD_SANCTUARY_HOME` > `ARCHON_SANCTUARY_HOME` > `CURATOR_SESSION_HOST_HOME` > active persisted legacy homes (`~/.haligward/sanctuary`, `~/.archon/sanctuary`, `~/.curator/session-host`) > `~/.curator/host`.
- `HS-DBG-001` (`retired`): **[Retired per `PRINC-002`; superseded by `SPEC-006` / `SPEC-013`]** **Debug-Attach Bounded Custody:** Volatile output tail MUST be capped at `8 MiB / 15m`; private debug journal MUST be `0600`, capped at `4 MiB`, and purged at session retirement. Terminal/busy deadlines MUST enforce `15m` / `30m`.
- `HS-DBG-002` (`retired`): **[Retired per `PRINC-002`; superseded by `SPEC-006` / `SPEC-013`]** **Debug-Attach Capability Grants & Writer Lease:** Attach grants MUST use 256-bit capabilities scoped to closed rights (`view`, `writer_control`, `text`, `native_response`, `stop`), a `60s` writer lease (`<= 20s` renew), and writer FSM states `{automatic, claimed, held, stopped}`.
- `HS-DBG-003` (`retired`): **[Retired per `PRINC-002`; superseded by `SPEC-006` / `SPEC-013`]** **Closed Debug Refusal Envelopes:** Public launch-status refusals (`V00`–`V08`, `urn:relux:task-board:session-launch-status` v1.0.0) and host-private refusals (`V09`–`V23`, `host-debug-attach/1`) MUST return exact deterministic codes without leaking transcript contents.

## 3. State Machine, Verdict Semantics & Data Model
### Core FSMs
- **`State.Fence`:** `open <-> held`; unacknowledged runner I/O -> `unknown` (blocks delivery until reconciliation).
- **`Record.State`:** `queued -> unknown -> applied` (or `unknown -> queued` + `Fence=held` on freeze).
- **`InputState`:** `{idle, busy, draft, approval, unknown}` (security stops latch `security_stopped = true`).
- **`Debug.WriterState` (retired):** `{automatic, claimed, held, stopped}`.

### Three-Valued Verdict Semantics
- **`Admit`:** Valid lock, private `0700` dir, intact `state.json` (`Sequence` contiguous, digest verified), and valid runner claim -> host enters serving state.
- **`Refuse`:** Missing/corrupt state, leftover `state.pending`, stale epoch, unknown fence, or `<= 0` / `> 60s` server timeout fails closed with exact code.
- **`Close`:** `stop` / `SecurityStopped` closes notice admission (`session_stopped` / `security_stopped`) and terminates cleanly after draining I/O.

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **Store Refusals:** `invalid_state_directory`, `state_directory_not_private`, `state_lock_unavailable`, `invalid_state_lock`, `host_already_active`, `state_update_unknown`, `state_missing`, `state_unreadable`, `state_not_private`, `state_corrupt`, `state_capacity_exceeded`, `state_write_failed`, `state_sync_unknown`.
- **Host / Runner Refusals:** `stale_session`, `reconciliation_required`, `session_stopped`, `security_stopped`, `epoch_exhausted`, `runner_claim_refused`, `runner_unavailable`, `runner_closed`, `child_pipe_failed`, `child_start_failed`, `invalid_identify_frame`, `unsupported_schema`, `birth_unavailable`, `child_reaped`, `execution_mismatch`, `instance_mismatch`.
- **Debug-Attach Public (`V00`–`V08`, retired per `PRINC-002`):** `session_generation_stale`, `attach_not_enabled`, `attach_capability_unsupported`, `attach_admission_conflict`, `attach_unauthorized`, `attach_grant_revoked`, `attach_binding_unavailable`, `attach_binding_conflict`, `attach_in_use`.

## 5. Honest Threat Model & Security Invariants
- **Symlink & Permission Substitution:** All state and lock file opens MUST pass `O_NOFOLLOW` and enforce `0700` dir / `0600` file permissions so untrusted local users cannot redirect host writes.
- **No Lock Across Blocking I/O:** The host state mutex MUST NOT be held across runner RPCs or subprocess waits, preventing control-plane deadlocks while preserving crash safety via persisted `unknown` state.
- **Runner Claim vs Identify Boundary:** Host reclaim (`host.rs`) claims the runner over private `0600` `runner.sock` using `(execution, epoch)` and records the returned `runner_instance` and `pid` (without comparing against a previously persisted `runner_instance`, so dead-runner replacement succeeds cleanly). Independently, the `runner-identify-request-v1` endpoint (`runner.rs`) validates JSON framing, schema, `execution`, and `expected_instance`, and because safe Rust (`#![forbid(unsafe_code)]`) does not issue platform-unsafe kernel child-birth syscalls, fails closed with `result = "unavailable"` (`birth_unavailable` / `child_reaped` / `runner_closed`) rather than fabricating an unverified identity proof.

## 6. Conformance Matrix & Verification Gates
| Rule IDs | Verification Target | Conformance Suite |
|---|---|---|
| `HS-CORE-001..007` | `crates/sanctuary-store/tests/persistence.rs`, `crates/sanctuary-transport/tests/{control,fence_recovery,reclaim,soak,compaction}.rs`, `crates/sanctuary-transport/src/runner.rs`, `crates/sanctuary-cli/tests/cli.rs` | `CONF-003` |
| `HS-DBG-001..003` | Retired per `PRINC-002` (superseded by `SPEC-006` `CONF-002` and `SPEC-013` `CONF-009`) | `CONF-003` |
- Gate: `rust-test --remote <build-host> lint|test|prop|security|proof` + `proof-tree --strict-fspec --strict-shell-seam` (`TOOL-004`, `TOOL-005`).
