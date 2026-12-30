# Curator Host (`curator-host-rs`)

Curator Host (`github.com/relux-works/curator-host-rs`) is the authoritative
Rust 2024 + Lean 4 verified supervised agent session host (`PRINC-002`; legacy
Go sources retired). The canonical installed CLI binary is **`curator-host`**
(no `-rs` suffix). Default home is `~/.curator/host`, overridable via `--home`
or `CURATOR_HOST_HOME` (with zero-downtime compatibility fallbacks for
`HALIGWARD_SANCTUARY_HOME`, `ARCHON_SANCTUARY_HOME`, `CURATOR_SESSION_HOST_HOME`,
and existing legacy home directories). Sibling Curator CLIs (`curator`,
`curator-runtime`, `curator-configurator`, `curator-lease`) integrate strictly
across abstract CLI/UDS boundaries.

See the [operating skill](agents/skills/curator-host/SKILL.md) and the
[portability & `up` contract](docs/SESSION_HOST_PORTABILITY.md).

## Architecture

### Verified protocol core (Rust + Lean 4)

`crates/sanctuary-core` is the `#![no_std]`, `#![forbid(unsafe_code)]`,
zero-dependency session-host state machine defined by
[FSPEC-001](.spec/specs/FSPEC-001.md). It covers mailbox sequence and
applied-record compaction, sequence-preserving queued replacement, fence and
delivery admission, input-state and security/locked latches, interactive
delivery & starvation classification, goal chains and True Quiescence, wake
hooks, reminders, and freeze/unfreeze. `crates/sanctuary-core-tests` holds its
unit tests, proptest FSM invariants and the executable
[CONF-006](docs/conformance/CONF-006-core-fsm.json) vector runner. The crate is
extracted with Charon + Aeneas (`--no-default-features`) into
`lean/SanctuaryCore/SanctuaryCore.lean`; `lean/SanctuaryCore/Proofs.lean` proves
all 21 exported theorems over `HS-FCORE-001`..`HS-FCORE-040`, and
`lean/SanctuaryCore/CheckAxioms.lean` fails the build unless proofs depend only
on `propext`, `Classical.choice`, and `Quot.sound`.

### Thin Rust shell (`sanctuary-{wire,store,transport,cli,conformance}`)

Defined by [SPEC-011](.spec/specs/SPEC-011.md) and [SPEC-013](.spec/specs/SPEC-013.md):

- **`crates/sanctuary-wire`:** Closed/compat wire & `state.json` DTOs (v1..v5),
  recursive duplicate-JSON-key pre-validation, refined trust-boundary types,
  exhaustive `RefusalCode::from(CoreError)`, Go-exact notice digest parity,
  `launch-spec/v1` / `seat-runtime/v1`, and `OSC 7501` status framing.
- **`crates/sanctuary-store`:** Descriptor-anchored `0700`/`0600` `O_NOFOLLOW`
  private directories, exclusive `host.lock` `flock`, crash-durable
  `state.pending` -> `sync_all` -> atomic `renameat` persistence, and
  descriptor-anchored `0700` `acp-media` spool custody.
- **`crates/sanctuary-transport`:** Async `host.sock` control server (64 KiB
  NDJSON frames, closed 33-op dispatch including `drain`, `wait --stream`,
  `goal.pause`/`goal.resume`, and `consumer.{acquire,reconcile,complete,release}`),
  32-slot RPC semaphore, `0600`/`0660` `LOCAL_PEERCRED`/`SO_PEERCRED` ACLs,
  optional TLS 1.3 mutual Ed25519 transport in `remote` access mode, native PTY
  and `tmux` backends, structured ACP multiplexer (`acp` backend with capability-
  gated image attachments and `acp-media` spool custody), revocable delivery
  claims, burst coalescing, `QUEUE_STARVATION` watchdog, durable `exec-loop`,
  WakeHooks, reminders, GoalChains, freeze/unfreeze, and Auto-Unstuck
  (notify-only workspace-trust precedence, anti-terminal-spoofing guard
  `HS-WAKE-009`, and deterministic content-safety session quarantine
  `HS-WAKE-010`).
- **`crates/sanctuary-cli` (`curator-host`):** Complete CLI surface (`start`,
  `serve`, `up`, `list`, `doctor`, `guide`, `status`, `inspect`, `features`,
  `wait`, `drain`, `exec-loop`, `enqueue`/`send`, `observe`, `hold`, `release`,
  `stop`, `request`, `rules`, `goal`, `hooks`, `reminders`, `model`, `freeze`,
  `unfreeze`, `switch-mode`, `attach`, `tls-fingerprint`, `version`, and
  internal `__nop-runner`), copy-safe DECSTBM ACP split-input TUI with
  `antigravity-dark` theme parity, async `/usage` quota readout, `/attach`
  bounded image upload, and declarative `up` (interactive seats via
  `curator run ... --no-save` [compat `haligward`]; headless seats via
  `sessions/<seat>/plan.json`).
- **`crates/sanctuary-conformance`:** Executable [CONF-006](docs/conformance/CONF-006-core-fsm.json)
  (27 core vectors) and [CONF-007](docs/conformance/CONF-007-rust-shell-interop.json)
  (12 shell vectors) conformance harness running strictly inside isolated `/tmp`
  homes with mandatory `[backend=live]` / `[backend=mock]` tags and fail-closed
  live enforcement (`SANCTUARY_REQUIRE_LIVE=1`).

### Remote TLS host pinning

`remote` access mode serves TLS 1.3 only (TLS 1.2 is refused), with mutual
Ed25519 authentication:

- Persistent host identity in `<home>` (`0700`): `host_ed25519.key` (`0600`) and
  `host_ed25519.pub` (`ssh-ed25519 <base64> haligward-sanctuary-host`, preserved
  for existing host-pin compatibility). Short-lived (24 h) self-signed leaf
  certificates rotate before 12 h remaining; TLS session tickets are disabled so
  every connection performs full mutual authentication.
- `host_ed25519.key`, `host_ed25519.pub`, `authorized_keys`, and `known_hosts`
  are opened with `O_NOFOLLOW`; symlinks or unsafe permissions fail closed.
- `--identity KEY` accepts strict RFC 8410 Ed25519 PKCS#8 `PRIVATE KEY` PEM or
  64/128-hex seed/key (<= 4 KiB), verified against
  `testdata/tls/ed25519_identity_vectors.json`.
- Remote clients (`--remote ADDR --identity KEY`) require an explicit pin via
  `--server-key` or `--known-hosts` (default `<home>/known_hosts`, no TOFU, no
  CA). Pin/argument errors exit `2`; handshake refusals exit `1`.

## Build and verify

Run offloaded verification lanes and release staging against the bound build
host via `rust-test` 0.2.4 and `rust-testing.toml` (set `RUST_TEST_REMOTE` to
your bound build host alias):

```sh
make RUST_TEST_REMOTE=<host> rust-lint rust-test rust-prop rust-security
make RUST_TEST_REMOTE=<host> rust-proof
make RUST_TEST_REMOTE=<host> verify-proof-tree
make RUST_TEST_REMOTE=<host> STAGED_OUT=/tmp/curator-host-staged/curator-host stage-release
```

`verify-proof-tree` validates `lean/proof-attestation.json` (Schema v3),
verifies the Commit A -> Commit B attestation-only delta, and runs live
`proof-tree --strict-fspec --strict-shell-seam --compare-attestation` at
immutable `source_rev` with pinned `APPROVED_RUST_TEST_SHA256`. `stage-release`
builds strictly from that attested `source_rev`, ad-hoc codesigns with canonical
identifier `curator-host`, writes an atomic `.sha256` receipt, and refuses to
overwrite live operator paths (`~/.local/bin/{curator-host,haligward-sanctuary}`,
`/opt/{curator,haligward}/bin/...`).

> **Legacy `runtime.json` permissions migration:** private seat runtime files
> (`runtime.json`, `runtime.lock`, `up.lock`) are enforced `0600` (owner-only,
> `O_NOFOLLOW`, `nlink == 1`). If upgrading a legacy seat whose `runtime.json`
> was created under umask `022` (`0644`), tighten permissions once with
> `chmod 0600 <home>/sessions/<seat>/runtime.json`.

## Project tracking (Axiloom)

Specifications (`AXIOM`, `FSPEC`, `PROOF`, `SPEC`, `CONF`), approved tooling
(`CAT`, `TECH`, `TOOL`, `SVC`), proof attestations (`PATT`), and delivery work
(`STORY`, `CHG`, `BUG`) are tracked in Axiloom via `.axiloom.json` (gitignored;
project `session-host`) and mirrored read-only in [`.spec/`](.spec/README.md).
Run `axiloom guide --with-status` and `axiloom validate --strict` before
landing changes.

## License

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
