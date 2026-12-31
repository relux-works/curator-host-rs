# Executable conformance and benchmarks

`sanctuary-conformance` executes all 27 CONF-006 FSM vectors directly against
`sanctuary-core`, and CONF-007 wire/store checks against their real libraries.
Live process vectors run only when an executable `--rust-bin` is supplied (plus
an optional distinct legacy `--go-bin` for cross-engine qualification). Missing
required binaries fail closed; omitted binaries without `SANCTUARY_REQUIRE_LIVE=1`
print `SKIP [backend=mock]` and fail unless `--allow-skip` is passed. Explicitly
supplied empty, missing, or non-executable binary paths always fail closed even
with `--allow-skip`. Every `VECTOR` and `SUMMARY` line carries an explicit
backend tag.

```sh
cargo run --locked -p sanctuary-conformance -- --suite all --allow-skip
SANCTUARY_REQUIRE_LIVE=1 cargo run --locked -p sanctuary-conformance -- \
  --suite all --rust-bin /tmp/stage/curator-host --bench
```

`--suite` accepts `core`, `shell`, or `all` (default). Vector paths resolve in
this order: `--vectors-dir`, `SANCTUARY_VECTORS_DIR`, runtime
`CARGO_MANIFEST_DIR`, compiled manifest directory. Manifest directories resolve
to the workspace's `docs/conformance`; explicit vector directories are used as
supplied. The harness refuses missing/duplicate/unknown vector IDs and compares
every expected core result field, including refusal codes.

| Vector | Executed assertions |
|---|---|
| SHELL-V01 | Go-oracle SHA-256 values, HTML/Unicode escaping, state schema, nil slices and zero time |
| SHELL-V02 | Durable reopen, failed-write preservation, pending marker, exclusive flock, 0700/0600 modes |
| SHELL-V03 | Unknown top-level/nested fields, oversized frames, unknown op, stale epoch, zero mutation |
| SHELL-V04 | Blocking wait, concurrent status, normal/urgent delivery, retention until ACK, unacked disconnect, timeout exit |
| SHELL-V05 | Negotiated TLS 1.3, Ed25519 signature, authorized/unauthorized/anonymous client certificates, TLS 1.2 refusal, CLI TLS status |
| SHELL-V06 | Inheritable pipe fd >=3 EOF while host lives, real nested detach from a host hook with piped plan, early-child-exit refusal |
| SHELL-V07 | Live-lock `--fresh` refusal, stale host/runner socket recovery, retained records/goals/hooks/reminders, increasing epoch |
| SHELL-V08 | 205 contiguous applied notices, runner writes beyond 128, bounded compaction, reminder coalescing without renumbering |
| SHELL-V09 | Controlled stale_session retry, failure retention/error observability, responsive status/goal.status, repeatable event reminders, native PTY child/host stop |
| SHELL-V10 | Cross-process Rust daemon/CLI matrix, peer WakeHooks, wait/ACK, authentic Go-1.25.5 legacy `state.json` reopen (`mode=rust_only_plus_go_fixture`), and optional bidirectional Go<->Rust cross-engine interop when `--go-bin` is supplied (`mode=cross_engine_go_rust`) |
| SHELL-V11 | Keyed coalesce-to-latest, negative keyed ingress refusals, `wait_max_items=1`, and same-UID `ExclusiveConsumer` |
| SHELL-V12 | Explicit `goal.pause`/`goal.resume` supervision suspension, restart persistence, non-resuming `send`, `exhausted` refusal, and F-05 boundary |
| SHELL-V13 | Launch-config-only supervisor display in `guide` (`## Fleet Surroundings`), restricted ack-only `enqueue --ask` (`--prompt` & `--prompt-stdin`, zero `status` preflight via spy proxy, zero `state` leak, identical-prompt multiplicity, nonzero-epoch/locked/down-rev/invalid-supervisor/forbidden-flag refusals; cross-UID kernel-peer `ask_unauthorized` covered by transport server unit test) |

Each process fixture gets an empty environment, explicit home/socket/state and
workspace paths inside a fresh `/tmp` tempdir, private files, bounded I/O, and
owned-child cleanup. A controlled UDS target in V09 injects the transient refusal
against the real source daemon. No test consults or signals operator sessions.
The optional full live integration test is ignored by default and requires
`SANCTUARY_RUST_BIN` (with optional `SANCTUARY_GO_BIN`) when explicitly enabled.

`--bench` requires an executable `--rust-bin` (and supports optional `--go-bin`
for side-by-side comparison), emitting `[backend=live]` tagged Markdown tables
with file sizes, median cold-process `guide` and `features list` latency over 10
invocations, nearest-rank p50/p99 UDS `status` latency over 100 connections, and
host-only RSS via `ps`. Timings include process launch and output capture;
subprocess completion polling has a 200 µs interval. The suite does not install
or replace any live binary.
