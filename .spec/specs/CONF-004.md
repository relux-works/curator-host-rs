<!-- axiloom-spec-sync: key=CONF-004 type=conformance state=accepted rev_no=10 rev_id=rev_olfu6kcnlu4dmevq4z23m446km -->

> **Key:** `CONF-004` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r10` (`rev_olfu6kcnlu4dmevq4z23m446km`)
> **Grounded On:** [SPEC-008](./SPEC-008.md)

# CONF-004: Cross-UID 0660 Socket ACL, LOCAL_PEERCRED & MaxRecords Compaction Conformance Suite (SPEC-008)

- **Governing SPEC:** `SPEC-008` (`HS-IPC-001..009`), `REG-001`
- **Vector Paths (`props.vector_path`):** `crates/sanctuary-transport/src/ipc.rs,crates/sanctuary-transport/tests/ipc.rs,crates/sanctuary-transport/tests/compaction.rs,crates/sanctuary-transport/tests/coalesce_exec_loop.rs,crates/sanctuary-store/tests/persistence.rs`
- **Runner Tool (`props.runner_tool`):** `TOOL-005` (`rust-test --remote <build-host> lint|test|prop|security|proof`)

## Positive & Negative Test Vectors
1. **0660 ACL & Kernel Peer Auth (`HS-IPC-001..005`):**
   - Live OS socket tests (`crates/sanctuary-transport/tests/ipc.rs`): verify `0600`/`0700` default private socket bind, `socket_group_required` when `0660` lacks group, `invalid_socket_mode` on world bits (`0666`), `socket_directory_not_private` refusing `0660` inside the `0700` `state_dir`, separate `0770` run directory binding `0660`, strict framing, and stale-epoch refusal.
   - Cross-UID authorization & client anti-squatting unit tests (`crates/sanctuary-transport/src/ipc.rs`: `cross_uid_peer_allowed_enforces_private_shared_and_nss_membership`, `cross_uid_client_peer_enforces_anti_squatting_and_group_membership`): verify same-UID + primary-GID + supplementary NSS member admission, private & non-member cross-UID refusal (`peer_refused`), and client anti-squatting refusal (`host_peer_refused`) on non-socket, world-accessible socket/parent, missing group rw bits, `sock_uid != peer_uid`, or non-member client/peer (live multi-UID OS process tests require distinct OS UIDs outside unprivileged CI).
2. **`MaxRecords` Compaction (`HS-IPC-006..008`):** Verify 32 queued notices refuse #33 with `queue_capacity_exceeded`, 42 small applied notices compact cleanly at `MAX_RECORDS = 32` retaining exact contiguous monotonic sequences `11..=42` across restart (`compact_42_small_applied_notices_retains_11_through_42_across_restart`), and 100 large 4 KiB notices compact within the 64 KiB frame budget across restart (`compact_one_hundred_applied_notices_and_reload`) in `crates/sanctuary-transport/tests/compaction.rs`.
3. **Sequence-Preserving In-Place Queued Replacement (`HS-IPC-009`):** Verify keyed and reminder replacement calls `sanctuary_core::replace_queued_record`, preserves `state.sequence` and exact `record.sequence` on unchanged-priority replacement, allows unissued-slot urgent/interrupt promotion per `SPEC-005` `AS-DELIV-005` while preserving issued/suppressed sequences and contiguous ordering, fails closed `reconciliation_required` on inconsistent recovery boundaries, refuses `Unknown`/`Applied` and active `notification`, separates original digest from OR-merged effective flags, and preflights encoded adapter size across append, replacement, selection switch, and pre-`Unknown` delivery (`crates/sanctuary-transport/tests/compaction.rs`, `crates/sanctuary-transport/tests/coalesce_exec_loop.rs`, `crates/sanctuary-transport/tests/delivery_liveness.rs`).
