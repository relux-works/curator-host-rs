<!-- axiloom-spec-sync: key=SPEC-008 type=spec state=accepted rev_no=8 rev_id=rev_zzmd2kbikzea2kht5ofqdlroci -->

> **Key:** `SPEC-008` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r8` (`rev_zzmd2kbikzea2kht5ofqdlroci`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md), [SPEC-001](./SPEC-001.md)
> **Supports:** [CONF-004](./CONF-004.md)

# SPEC-008: Cross-UID 0660 Group Socket ACL, Kernel LOCAL_PEERCRED Verification & MaxRecords Applied-Record Compaction

## 1. Abstract, Scope & Non-Goals
This specification defines two production hardening contracts for multi-UID OS-isolated agent fleets: (1) opt-in cross-UID Unix domain socket ACLs (`0660`, shared group e.g. `haligward-ipc`, `/opt/curator/run/<execution>/host.sock` [compat `/opt/haligward/run/<execution>/host.sock`]) backed by kernel `LOCAL_PEERCRED` (Darwin) / `SO_PEERCRED` (Linux) mutual authentication (`crates/sanctuary-transport/src/ipc.rs`); and (2) monotonic `MaxRecords` applied-record compaction (`crates/sanctuary-core`, `crates/sanctuary-transport/src/host.rs`, `crates/sanctuary-store`) preventing long-lived supervised sessions from exhausting their 32-record ring after 32 lifetime delivered notices.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Out-of-Scope Boundaries:** Creating OS users, managing shared IPC group membership, and provisioning OS seat directories belong to an out-of-scope seat provider. Sanctuary enforces strictly socket permissions, kernel peer credentials, and state-journal invariants.

## 2. Terminology & Numbered Rule Inventory
- `HS-IPC-001` (`decided`): **Default Private Mode (`0600`):** Without explicit opt-in group ACL, `bind_socket` MUST bind mode `0600` inside a `0700` directory and accept ONLY connections where kernel `peer_uid == host_euid`.
- `HS-IPC-002` (`decided`): **Opt-In Cross-UID Group Mode (`0660`):** Setting socket mode `0660` MUST require a non-empty valid `socket_group` (`socket_group_required` / `unknown_socket_group:<name>`), MUST forbid world permission bits (`perm & 0o007 != 0`) on BOTH socket and parent directory (`socket_directory_not_private`), MUST refuse sharing the private `0700` session `state_dir` (`socket_directory_not_private`), and MUST set `0770` + `chgrp` on the separate socket run directory. Any mode other than `0600` or `0660` MUST be refused (`invalid_socket_mode`).
- `HS-IPC-003` (`decided`): **Server-Side Kernel Peer Auth (`peer_allowed` / `authorize_unix_peer`):** Using kernel peer credentials (`peer_cred()` via `LOCAL_PEERCRED` on Darwin / `SO_PEERCRED` on Linux), a cross-UID peer MUST be admitted iff `ListenAcl::Shared(gid)` is active AND (`peer_gid == gid` OR NSS `uid_in_group(peer_uid, gid)` succeeds); otherwise close immediately with `peer_refused`.
- `HS-IPC-004` (`decided`): **Client-Side Anti-Confused-Deputy Verification (`verify_client_peer` / `authorize_client_peer_meta`):** Before transmitting any RPC on a cross-UID socket, the client MUST verify: target is a socket, `perm & 0o007 == 0 && perm & 0o060 == 0o060`, parent dir is a directory with `perm & 0o007 == 0`, kernel `peer_uid == stat(socket).uid` (prevents socket squatting), AND both client and peer belong to `stat(socket).gid` (primary or NSS); else refuse `host_peer_refused`.
- `HS-IPC-005` (`decided`): **Socket Path Bounds:** Socket paths MUST be absolute and `<= 100` bytes (`invalid_socket_path`) to prevent silent `sun_path` truncation on macOS/Linux.
- `HS-IPC-006` (`decided`): **`MaxRecords` Applied-Record Compaction:** `MAX_RECORDS = 32` bounds `state.records.len()` and keeps `state.json <= 64 KiB`. On `enqueue`, when `records.len() >= MAX_RECORDS` and `notification.is_none()`, Sanctuary MUST compact ONLY leading records whose `state == applied`. If `records.len() >= MAX_RECORDS` remains (all slots occupied by `queued`/`unknown` records, or `notification.is_some()`), `enqueue` MUST fail closed with `queue_capacity_exceeded`.
- `HS-IPC-007` (`decided`): **Monotonic Contiguous Sequence Invariant:** Compaction MUST NOT reset or decrement `record.sequence` or `state.sequence` (the runner rejects repeated sequence numbers). Remaining records MUST retain contiguous monotonically increasing sequences (`records[0].sequence >= 1` and `records[i].sequence == records[i-1].sequence + 1` with `state.sequence == records[len-1].sequence`), verified strictly by `SessionStore::read()`.
- `HS-IPC-008` (`decided`): **ID-Keyed In-Flight Settlement:** After releasing the host mutex across runner I/O during `deliver()`, the host MUST re-locate the in-flight record by `record.notice.id` rather than a cached slice index so concurrent compaction or urgent insertion can never corrupt an adjacent record.
- `HS-IPC-009` (`decided`): **Sequence-Preserving In-Place Queued Replacement:** Replacing a strictly `Queued` headless record (for reminder replacement or keyed `coalesce_key` coalescing) MUST invoke `sanctuary_core::replace_queued_record` with explicit `CandidateState::Queued` and `notification_active == false`, MUST preserve `state.sequence` and exact `record.sequence` for unchanged-priority replacements, while priority escalation (`normal -> urgent` / `interrupt`) MAY stably re-partition unissued `Queued` slots strictly after the last issued (`Unknown` or non-suppressed `Applied`) record per `SPEC-005` `AS-DELIV-005` (preserving `HS-IPC-007` contiguous sequence integrity and all issued/suppressed record sequences verbatim, and failing closed `reconciliation_required` on inconsistent recovery boundaries), MUST NEVER replace `Unknown` or `Applied` records, MUST keep `record.notice` and `record.digest` equal to the canonical digest of the replacing original request while maintaining OR-merged `record.effective_urgent`/`record.effective_interrupt` separately for delivery and SIGINT preemption, and MUST preflight the final encoded adapter envelope on append, replacement, selection switches, and BEFORE committing `record.state = Unknown`.

## 3. State Machine, Verdict Semantics & Data Model
- **Peer Verification Verdict:** `Admit` (same-UID OR verified group member + `st.uid == peer_uid`); `Refuse` (`peer_refused`, `host_peer_refused`, `socket_directory_not_private`, `socket_group_required`, `invalid_socket_mode`, `invalid_socket_path`).
- **Queue Compaction State:** `len < 32` -> append `sequence + 1`; `len == 32 && records[0].state == applied && notification == None` -> evict leading `applied`, append `sequence + 1`; `len == 32 && records[0].state != applied` -> refuse `queue_capacity_exceeded`.

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **CLI Flags:** `--socket <path>`, `--socket-group <group>`, `--socket-mode 0600|0660`, `--supervisor-socket <path>` (cross-UID WakeHook delivery).
- **Refusal Codes:** `invalid_socket_path`, `invalid_socket_mode`, `socket_group_required`, `invalid_socket_group`, `unknown_socket_group:<name>`, `socket_directory_not_private`, `peer_refused`, `host_peer_refused`, `queue_capacity_exceeded`, `state_capacity_exceeded`, `state_corrupt`.

## 5. Honest Threat Model & Security Invariants
- **Socket Squatting / Confused Deputy:** In a group-writable `0770`/`2770` run directory (`/opt/curator/run` or `/opt/haligward/run`), a rogue group member might attempt to impersonate another seat's socket. Mitigation: `verify_client_peer` enforces `st.uid == peer_uid`, and per-seat subdirectories isolate ownership.
- **macOS 16-Group `xucred` Truncation:** macOS `LOCAL_PEERCRED` returns a bounded group list; `peer_allowed` and `verify_client_peer` fall back to OS NSS group lookup (`uid_in_group`) so legitimate users in >16 groups are not spuriously rejected while non-members remain hard-refused.
- **Unprivileged CI Test Boundary:** Live multi-UID Unix socket process tests require distinct OS UIDs (root/multi-user provisioning unavailable in unprivileged test runners). Accordingly, cross-UID peer authorization (`authorize_unix_peer`) and client anti-squatting (`authorize_client_peer_meta`) decision paths are exhaustively unit-tested in `crates/sanctuary-transport/src/ipc.rs`, while live OS socket binding, `0600`/`0660` permissions, `0700`/`0770` directory separation, and framing execute in `crates/sanctuary-transport/tests/ipc.rs`.
- **Runner Sequence Replay Protection:** Keeping compacted sequences strictly monotonic preserves runner deduplication and crash-recovery guarantees without loosening `sanctuary-store` integrity checks.

## 6. Conformance Matrix & Verification Gates
| Rule IDs | Verification Target | Conformance Suite |
|---|---|---|
| `HS-IPC-001..005` | `crates/sanctuary-transport/src/ipc.rs` (cross-UID peer auth & client anti-squatting unit tests), `crates/sanctuary-transport/tests/ipc.rs` (live OS socket bind, ACL, dir separation & framing) | `CONF-004` |
| `HS-IPC-006..008` | `crates/sanctuary-transport/tests/compaction.rs`, `crates/sanctuary-store/tests/persistence.rs` | `CONF-004` |
| `HS-IPC-009` | `crates/sanctuary-transport/tests/compaction.rs`, `crates/sanctuary-transport/tests/coalesce_exec_loop.rs` | `CONF-004` |
- Gate: `rust-test --remote <build-host> lint|test|prop|security|proof` + `proof-tree --strict-fspec --strict-shell-seam` (`TOOL-004`, `TOOL-005`).
