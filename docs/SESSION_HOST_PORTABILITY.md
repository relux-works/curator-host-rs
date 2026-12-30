# Session Host Portability

This document states how the Sanctuary session host runs as a standalone,
orchestrator-neutral `providers.session_host` executable. It covers what the
code couples to, how every brand-specific default is overridden, and how to run
the host next to any orchestrator (for example `herdr-core`) with no
`haligward` binary or configuration installed.

Every claim below was checked against the authoritative Rust CLI/crates (`crates/*`;
legacy Go sources were retired per `PRINC-002`). Where a behaviour is a known
limitation, it is listed under [Known limitations](#known-limitations) rather than hidden.

## 1. Zero-Coupling Audit Summary

### 1.1 Cargo dependency graph

Workspace members: `sanctuary-core`, `sanctuary-core-tests`, `sanctuary-wire`,
`sanctuary-store`, `sanctuary-transport`, `sanctuary-cli`,
`sanctuary-conformance`.

- No crate depends on any `haligward*` crate. Every path dependency is another
  `sanctuary-*` workspace member; all other dependencies are third-party
  crates (`tokio`, `serde`, `nix`, `rustix`, `rustls`, ...).
- `crates/sanctuary-cli/Cargo.toml` declares the clean canonical CLI binary
  `[[bin]] name = "curator-host"` (no `-rs` suffix).
- The workspace forbids `unsafe` (`unsafe_code = "forbid"`) and denies
  `unwrap`, `expect` and `panic` through clippy lints.

### 1.2 Runtime dependency on `haligward` or `haligward-pantheon`

The following lifecycle commands never execute or require `haligward`,
`haligward-pantheon`, or any `haligward` configuration file:

`start`, `serve`, `status`, `list`, `doctor` (without `--check-clis`), `stop`,
`wait`, `attach`, `enqueue`, `send`, `observe`, `hold`, `release`, `goal`,
`hooks`, `reminders`, `model`, `freeze`, `unfreeze`, `switch-mode`.

The runtime provider (`runtime-provider/v1`) is an optional seam. It is touched
only by:

| Trigger | What happens | Without a provider installed |
|---|---|---|
| `doctor --check-clis` | Looks up the resolved provider binary on `PATH` and reports `found: true/false`. | Reports `found: false`; does not fail by itself. |
| `start`/`serve` with `--native-release` or `--codex-policy` | Installs a private provider bridge (`bootstrap.rs`: `0600` `context.json` + symlink) reading `providers.runtime_provider` from JSON config so adapters can call `driver`. | Fails with `runtime_provider_unavailable` only when one of those two flags is given. |

A plain `start --execution X --mode headless|interactive` never resolves a
provider.

`up` never calls the runtime provider: it launches interactive declarative seats
with the canonical `curator run` (compat fallback `haligward run`; see section
3.6) and headless declarative seats from a persisted `sessions/<seat>/plan.json`,
so interactive seats need a `curator` (or legacy `haligward`) executable instead.
`--runtime-provider` is still accepted by `up` as a compatibility no-op.

### 1.3 Brand-default seams and their overrides

Every remaining brand-specific value is a default behind an override. Env keys
are listed highest precedence first, as implemented.

| Seam | Default | Override |
|---|---|---|
| Session home (`store::default_home_dir`) | `~/.curator/host` (active legacy homes stay authoritative until migrated) | `--home`, then `CURATOR_HOST_HOME` > `HALIGWARD_SANCTUARY_HOME` > `ARCHON_SANCTUARY_HOME` > `CURATOR_SESSION_HOST_HOME`, then active persisted home probing; see section 2. |
| Runtime provider executable (`DEFAULT_RUNTIME_PROVIDER` in `sanctuary-transport/src/ops.rs`) | `curator-runtime` | `--runtime-provider <path>` > `CURATOR_RUNTIME_PROVIDER` > `HALIGWARD_RUNTIME_PROVIDER` > `ARCHON_RUNTIME_PROVIDER` (`doctor --check-clis` and driver bridge). The `--native-release`/`--codex-policy` driver bridge in `bootstrap.rs` additionally reads `providers.runtime_provider.executable` from JSON config. |
| Provider config file (`bootstrap.rs`, driver bridge only) | first existing of `~/.curator/config.json`, `~/.haligward/config.json`, `~/.archon/config.json` | env `CURATOR_CONFIG` / `HALIGWARD_CONFIG` / `ARCHON_CONFIG` (file), or `CURATOR_HOME` / `HALIGWARD_HOME` / `ARCHON_HOME` (directory holding `config.json`). A missing file selects `curator-runtime`; `"enabled": false` disables the provider. |
| Shared run directory (`DEFAULT_SHARED_RUN_DIR`) | `/opt/curator/run` (ordered fallback `/opt/haligward/run`) | Read-only ordered authenticated fallback when resolving a live `host.sock` absent from the local home. Passing `--socket` or `--home` bypasses it for CLI client RPCs. Execution-only WakeHooks and `doctor` share the same ordered resolver; isolated neutral deployments should pass explicit `--notify-socket`. The host never creates `/opt/curator/run`. |
| Self-token and execution env (`EXECUTION_ENV_VARS`, `SELF_TOKEN_ENV_VARS`) | `CURATOR_HOST_*` | `HALIGWARD_SESSION_*`, `ARCHON_SESSION_*`, and `CURATOR_SESSION_*` are accepted in pinned `HS-RSHELL-008` precedence beneath `CURATOR_HOST_*`. `--execution` always beats the environment. |
| Detach marker (`DETACHED_ENV_VARS`) | `CURATOR_HOST_DETACHED` | `HALIGWARD_SANCTUARY_DETACHED`, `ARCHON_SANCTUARY_DETACHED`, and `CURATOR_SANCTUARY_DETACHED` are scrubbed across every spawn boundary alongside it. |
| Unstuck config | `<effective_home>/unstuck.toml` | `--unstuck-config`; env `CURATOR_HOST_UNSTUCK_CONFIG` / `CURATOR_UNSTUCK_CONFIG` / `HALIGWARD_UNSTUCK_CONFIG` / `ARCHON_UNSTUCK_CONFIG`; otherwise existing `unstuck.{json,toml}` under the effective session home or brand fallbacks. |
| Host re-exec binary for `up` | the current executable | env `HALIGWARD_SANCTUARY_BIN` (optional). |
| Launcher executable for `up` (interactive seats) | `curator` on `PATH` > `$HOME/.local/bin/curator` > `haligward` on `PATH` > `$HOME/.local/bin/haligward` > bare `curator` | `--curator-bin` / `--haligward-bin` > `CURATOR_BIN` > `HALIGWARD_BIN`. Invalid or non-executable overrides fail closed before stopping or resetting a live seat (`invalid_haligward_bin`). |

Outbound environment given to native interactive children injects all three
`HALIGWARD_SESSION_EXECUTION`, `ARCHON_SESSION_EXECUTION`, and
`CURATOR_SESSION_EXECUTION` variables (and scrubs all three `*_DETACHED`
markers). Wake hook commands and `selection.env` emit `HALIGWARD_` and `ARCHON_`
prefixes. This is additive and requires nothing external to be installed.

### 1.4 Runtime OS dependencies

- **Linux:** Process identity verification (`doctor`, `list`, `runner_started_at`)
  reads `/proc/<pid>/stat`, `/proc/<pid>/status`, `/proc/stat`, and
  `/proc/sys/kernel/random/boot_id` directly with zero `ps` dependency and
  clock-step immunity (`linux:<boot_id>:<start_ticks>`). Descendant scans
  (headless descendant gate, `stop` session-member sweep) still invoke `/bin/ps`
  or `ps` (`procps` recommended in slim container images).
- **macOS:** Process identity verification and descendant scans invoke `/bin/ps`
  with a scrubbed environment (`LC_ALL=C`, `TZ=UTC0`), a 2 s deadline, and a
  1 MiB stdout cap. If identity verification cannot run on a live dead-host PID,
  `doctor` fails closed with `runner_identity_unverifiable` (`error`, `healthy: false`).

## 2. Neutral Home and Environment Contract

### 2.1 Session home precedence

Highest precedence first:

| # | Source | Kind |
|---|---|---|
| 1 | `--home <dir>` | flag (every command that takes `--home`) |
| 2 | `CURATOR_HOST_HOME` | env (canonical) |
| 3 | `HALIGWARD_SANCTUARY_HOME` | env (compat) |
| 4 | `ARCHON_SANCTUARY_HOME` | env (compat) |
| 5 | `CURATOR_SESSION_HOST_HOME` | env (compat) |
| 6 | `~/.curator/host` | directory, wins when holding meaningful persisted state (`sessions/<seat>/{state.json,launch.json,host.lock,host.sock}` or `config.json`/`policy.json`) |
| 7 | `~/.haligward/sanctuary`, `~/.archon/sanctuary`, `~/.curator/session-host` | legacy directories; an active legacy home stays authoritative over an empty `~/.curator/host` until migrated |
| 8 | `~/.curator/host` | canonical default on fresh installs |

Blank or whitespace-only env values are ignored. When `HOME` is unset or empty
the home falls back to `<tmp>/curator-host`.

Notes:

- Rows 6-7 check for meaningful persisted state before letting `~/.curator/host`
  supersede an active legacy home, and cross-root startup admission refuses
  duplicate live executions across default roots.
- **Cutover bridge for frozen legacy Go clients (`PRINC-002`):** during mixed-fleet
  migration, operators may leave existing `~/.haligward/sanctuary` authoritative
  OR move state to `~/.curator/host` and install a compatibility symlink
  `~/.haligward/sanctuary -> ~/.curator/host` (verified conflict-free by
  `alternate_default_home_roots`).
- Per-session layout under the home: `sessions/<execution>/` containing
  `state.json`, `host.lock`, `host.sock`, `runner.sock`, `output.log`. The
  `<execution>` component must be a scalar without `/`, and not `.` or `..`;
  an empty execution maps to `default`. Socket paths must be absolute and at
  most 100 bytes, which is a reason to keep a custom `--home` short.

### 2.2 Other environment prefixes

| Purpose | Keys (first non-blank wins) |
|---|---|
| Current execution | `CURATOR_HOST_EXECUTION`, `HALIGWARD_SESSION_EXECUTION`, `ARCHON_SESSION_EXECUTION`, `CURATOR_SESSION_EXECUTION` |
| Self token (never written to disk, tmux argv, or logs) | `CURATOR_HOST_SELF_TOKEN`, `HALIGWARD_SESSION_SELF_TOKEN`, `ARCHON_SESSION_SELF_TOKEN`, `CURATOR_SESSION_SELF_TOKEN` |
| Runtime provider | `CURATOR_RUNTIME_PROVIDER`, `HALIGWARD_RUNTIME_PROVIDER`, `ARCHON_RUNTIME_PROVIDER` |

### 2.3 Permission invariants

- State and session directories must be mode `0700`; the host refuses with
  `state_directory_not_private` otherwise.
- `state.json`, `host.lock` and other durable files are created `0600`; a file
  with different permissions, a symlink, or a non-regular file is refused.
- `host.sock` defaults to `0600` (same UID). `--socket-mode` and
  `--socket-group` opt into a group ACL; peers are checked with kernel peer
  credentials.

## 3. Standalone `providers.session_host` CLI and Wire Contract

An orchestrator binds `providers.session_host` to an executable and invokes
`up`, `status`, `doctor`, `list`, `start`, `stop` on it. The host owns session
state; the orchestrator owns nothing inside the home directory.

### 3.1 CLI surface

| Command | Purpose | Exit codes |
|---|---|---|
| `start` / `serve` | Start a host (`--detach` for a daemon). | `0` ok; `1` runtime failure; `2` bad arguments |
| `up` | Start declarative seats from `sessions/*/launch.json` (interactive via `curator run` [compat `haligward`]; headless via `sessions/<seat>/plan.json`; section 3.6). | `0` all ok; `1` any seat failed; `2` bad arguments |
| `status`, `observe` | Read session state. | `0`/`1`/`2` |
| `list [--active] [--timeout]` | List sessions in a home. | `0`/`1`/`2` |
| `doctor [--strict] [--check-clis] [--json]` | Diagnose a home. | `0` clean; `1` errors (or warnings with `--strict`); `2` bad arguments |
| `stop` | Stop a session. | `0`/`1`/`2` |
| `wait [--format json\|text]` | Block for a queued prompt (Tier 1). | `0` delivered; `124` timeout; `1` runtime failure; `2` bad arguments |
| `enqueue`/`send`, `hold`, `release`, `goal`, `hooks`, `reminders`, `model`, `freeze`, `unfreeze`, `switch-mode`, `attach` | Session control. | `0`/`1`/`2` |

Argument validation has no side effects; unknown flags exit `2`.

### 3.2 Closed 33-op UDS contract (`SPEC-009` / `SPEC-011`)

`host.sock` speaks single-line NDJSON. The request `op` is one of exactly 33
values:

`status`, `observe`, `enqueue`, `hold`, `release`, `stop`, `goal.set`,
`goal.clear`, `goal.status`, `goal.advance`, `goal.pause`, `goal.resume`,
`switch_mode`, `wait`, `drain`, `attach`, `hook.add`, `hook.list`,
`hook.remove`, `hook.clear`, `reminder.add`, `reminder.list`,
`reminder.remove`, `reminder.clear`, `model.set`, `model.revert`,
`model.status`, `freeze`, `unfreeze`, `consumer.acquire`,
`consumer.reconcile`, `consumer.complete`, `consumer.release`.

- Frame limit: 65 536 bytes per frame including the trailing newline
  (`MAX_FRAME_BYTES`). Notice payloads are capped at 32 768 bytes.
- Inbound (server-side) decoding rejects unknown fields
  (`deny_unknown_fields`). Clients decode responses tolerantly, so the server
  may add response fields without breaking old clients. Unknown ops are
  refused, not ignored.
- Concurrency: 32 non-streaming RPC slots, released immediately for streaming
  `wait`/`attach`; 16 `wait` subscribers.

### 3.3 Durability

- `host.lock` is held with an exclusive `flock` for the host's lifetime and is
  never unlinked, so a second host cannot lock a different inode.
- `state.json` is written by temp file plus atomic rename, with an epoch and
  monotonic sequence. A pending-write marker makes an interrupted write
  fail closed instead of silently reverting.
- Stale `host.sock`/`runner.sock` are reclaimed only after the lock is held.

### 3.4 Delivery tiers

- **Tier 1 (`wait`)**: out-of-band, two-phase. The host sends a delivery with a
  `delivery_id`; the waiter replies with an ack; only then is the record marked
  `applied`. No ack means the item stays queued.
- **Tier 2 (backend-specific):** for interactive sessions without a waiting
  client:
  - `native` PTY delivers prompts via the Empty-Input Draft Guard and atomic
    bracketed paste (best effort, gated on observed input state);
  - `tmux` holds automatic Tier 2 paste fail-closed (`tmux_unmediated_ownership`,
    `SPEC-011` `HS-RSHELL-011`), retaining queued notices for Tier 1 `wait`/`drain`;
  - `acp` delivers structured turns directly through the ACP multiplexer without
    PTY paste (`SPEC-013`).

### 3.5 `OSC 7501` Program Status Protocol (`SPEC-012`)

`curator-host` implements bidirectional `OSC 7501` support:

- **Inbound (native PTY child -> host):** Child `OSC 7501` reports are parsed by
  a bounded streaming parser (hard `4096`-byte sequence cap; DCS/APC/PM/SOS
  isolated; oversized, malformed, or control/bidi-injected frames discarded
  fail-closed). Parsed status is exposed on `status` JSON as additive
  `program_status` (omitted from `state.json` on disk), drives `input_state`
  authoritatively with a 300 s expiry, and fires edge-triggered rate-limited
  `intervention_needed` WakeHooks on `state=blocked`. The host answers child
  capability queries (`ESC ] 7501 ; ? (ST|BEL)`) directly as sole responder.
- **Outbound (`attach` -> outer terminal):** `attach --osc7501=auto|on|off`
  (default `auto` = enabled iff stdout is a TTY) strips all child `OSC 7501`
  frames across all modes, emits deduplicated `app=sanctuary:id=<execution>`
  status badges at safe terminal Ground boundaries, and always emits
  `ESC ] 7501 ; state=clear ESC \` on detach, exit, signal, or error. Field
  limits include `app` 32, `id` 128, `title` 192, and `msg` 2048 bytes.

### 3.6 Declarative seats: `launch.json` and `up`

`up <seat> | --all | --tag <tag>` reads `sessions/<seat>/launch.json`
(`launch-spec/v1`) and an optional `sessions/<seat>/runtime.json`
(`seat-runtime/v1`).

Both files are read only from a real (non-symlink) `sessions/<seat>`
directory. Each is opened with `O_NOFOLLOW | O_NONBLOCK` and must be a
regular file of at most 262 144 bytes before any byte is read, so a symlink
cannot redirect the read and a FIFO cannot block `up`. Decoding is strict:
unknown fields, duplicate keys, keys that differ only in case, `null` for a
string field and non-string list items are refused.

An absent `runtime.json` is treated as no snapshot. A present one must decode
and pass all of these checks, otherwise the seat fails with
`invalid_seat_launch_spec` before anything is stopped or launched:

- `version` is exactly `seat-runtime/v1`;
- `seat` equals the seat;
- no string field has a control character;
- `last_conversation_id` and `quarantined_conversation_id` do not start with
  `-`, even after leading whitespace.

`launch.json` fields: `version` (exactly `launch-spec/v1`, compared before any
trimming), `seat` (must equal the directory name), `environment`, `harness`,
`model`, `effort`, `permissions`, `cwd`, `workspaces`, `resume`, `supervisor`,
`backend`, `tags`, and optional additive fields omitted when empty (`mode`:
`interactive` [default] or `headless`, `interactive_delivery`: `auto` or
`wait_only`, `extra_args`, `attachments`, `ui`). Validation fails closed with
`invalid_seat_launch_spec`:

| Field | Rule |
|---|---|
| `seat`, `environment`, `supervisor` | `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`, no `..` |
| `harness` | required; aliases `claude`, `codex`, `agy`, `kimi` become `claude_code`, `codex_cli`, `antigravity`, `kimi_code`; result must match `^[a-z0-9][a-z0-9_-]{0,63}$` |
| `model`, `effort`, `resume` | no leading `-` |
| `permissions` | `native` or `yolo` (case-insensitive) |
| `mode` | `interactive` or `headless` (case-insensitive) |
| `backend` | `native`, `tmux`, or `acp` (case-insensitive); must be empty for headless seats |
| `cwd`, `workspaces` | absolute paths |
| every string and list entry | no ASCII control character (`< 0x20`, `0x7f`) |

`extra_args` may start with `-`; they are forwarded verbatim after `--`.

Interactive seats launch via the resolved profile runner (never a provider
`up --once`):

```text
curator run <harness> [--profile <environment>] [--model <model>]
  [--reasoning <effort>] [--workspace <cwd>] --seat <seat>
  [--permissions <permissions>] [--continue | --resume <id|new>] --no-save
  [-- <extra_args>...]
```

(with `haligward` accepted as a compatibility fallback when `curator` is not
configured or installed).

`resume` resolution (`sanctuary_wire::resume_args`):
- `""` omits resume flags unless `runtime.json` is quarantined, in which case
  it emits `--resume new`;
- `"new"` (case-insensitive) always emits `--resume new` (preventing saved
  `launch.json` resume defaults from re-attaching an old conversation);
- `"last"` or `"continue"` emits `--resume <last_conversation_id>` when a valid
  `runtime.json` supplies a non-quarantined `last_conversation_id` (including a
  distinct replacement conversation such as `conv-2` when `conv-1` is
  quarantined), `--resume new` when `runtime.json` is quarantined and
  `last_conversation_id` is empty or matches `quarantined_conversation_id`, and
  `--continue` otherwise;
- any other explicit `<id>` emits `--resume new` when `runtime.json` has
  `last_conversation_id == quarantined_conversation_id` (non-empty) OR
  `quarantined_conversation_id == <id>`, and emits `--resume <id>` otherwise
  (so an explicit distinct replacement conversation such as `conv-2` remains
  resumable when `conv-1` is quarantined and `last_conversation_id` is not
  `conv-1`).

Launch per mode. Every mode runs `start --detach --home <home> --execution
<seat>` and ends its seat flags with `[--workspace <cwd>] --supervisor <sup>
--auto-supervisor-hook=<bool> --resume-stopped=true`:

- interactive + `native` (default backend): `start ... --mode interactive
  --interactive-backend native ... --cmd '<launcher> run ...'`. The command
  line is POSIX single-quoted (a word stays bare only if every byte is in
  `[A-Za-z0-9._/@:+=,-]`), so no `launch.json` value is ever evaluated by a
  shell.
- interactive + `acp`: `start ... --mode interactive --interactive-backend acp
  ... --cmd '<launcher> run ...'` (forwarding ACP structured multiplexer launch
  and fresh-session handling when `--resume new` or `--fresh` applies).
- interactive + `tmux`: `tmux new-session -d -s <seat> '[cd <quoted-cwd> &&
  ]<launcher> run ...'`. Both any working directory (`cd <quoted-cwd> &&`) and
  the harness argv are passed inside ONE POSIX-quoted shell command string
  (never via tmux `-c`, which tmux format-expands), so an argument such as a
  trailing `;` is never read by tmux as a command separator. Then `start ...
  --mode interactive --interactive-backend tmux --adapter json-fixture
  --input-state idle --tmux-session <seat>`, which supervises a nop runner (no
  plan on stdin).
  - Ownership: a new session is tagged with the tmux user option
    `@sanctuary_home` set to the canonical (symlink-resolved) home; a session
    that cannot be tagged is removed.
  - An existing session is reused only when that tag matches. Otherwise `up`
    fails with `tmux_session_not_owned` and leaves the session alone.
  - With `--restart`, only an owned session is killed and recreated.
  - If the host start fails, a session created by this `up` call is killed.
  - Every tmux call is bounded to 5 s.
- `headless`: headless seats do **not** launch via `curator run` / `haligward
  run`; instead, `up` requires a persisted `sessions/<seat>/plan.json`
  (`RunnerPlan` JSON, failing closed with `headless_plan_not_found` if absent
  and `invalid_seat_launch_spec` if malformed) and runs `start ... --mode
  headless --adapter json-fixture --input-state idle ...` passing that plan on
  stdin (filling an empty `plan.cwd` from `spec.cwd` or the caller's directory
  and populating execution env markers). On `stop`, the runner signals the
  harness's whole process group, so a wrapper's children stop too.

`up` never passes `--fresh`. With `--resume-stopped`, which `up` always
passes, a host starting over persisted state clears an ordinary stop latch
before it claims the new runner:

- it sets `stop_requested` to false, reopens the fence, makes the synthetic
  input state idle and rebinds to the new runner instance;
- goals, reminders, WakeHooks, records and the sequence are kept, and the
  epoch advances;
- it never overrides a security stop or an unknown fence (also one saved
  before a freeze).

Without the flag (the default) a stopped execution stays stopped.

`--restart` sends an epoch-matched `stop`. It then waits up to 10 s until
`host.sock` is positively absent or refuses connections AND `host.lock` is
positively free (a non-blocking shared `flock` succeeds). Otherwise it fails
with `restart_stop_failed`.

The selected profile runner comes from `--curator-bin` / `--haligward-bin`
(checked before the environment is read), then `CURATOR_BIN`, then
`HALIGWARD_BIN`, then ordered discovery checking `curator` on `PATH`,
`$HOME/.local/bin/curator`, `haligward` on `PATH`, `$HOME/.local/bin/haligward`,
and finally bare `"curator"` (note that local `$HOME/.local/bin/curator` takes
precedence over `haligward` on `PATH`; see `crates/sanctuary-transport/src/ops.rs`).
A value from any source fails with `invalid_haligward_bin` when it:

- contains a control character (checked on the raw value, before trimming);
- is empty;
- starts with `-`;
- is not valid UTF-8.

Each `start` child is bounded to 30 s. Once it has exited, `up` drains its
pipes for at most 500 ms even if a descendant still holds them.

A detached `start` reports ready only when its own child answers `status`.
The child must still be running, and the socket peer PID (`LOCAL_PEERPID` on
macOS, `SO_PEERCRED` on Linux) must equal the child's PID, so an old host
still answering on the socket is never mistaken for the new one. On failure
the child is killed and reaped, and `daemon_start_failed` reports only the
log lines that child wrote.

Output: text by default, a JSON report with `--json`. Without `--json`, `up`
also prints the JSON report when stdin is a pipe or FIFO that delivers a JSON
object with a `launch_specs` key:

- the first bytes must arrive within 50 ms;
- a request split across writes may then take up to 500 ms in total;
- the pipe is polled, so no reader is left blocked.

A TTY, `/dev/null`, a file or a silent open pipe keeps text output and never
blocks. Each JSON seat entry carries `sanctuary_args`, `haligward_args` and,
per mode, `tmux_command` or `runner_plan`.

Request-level errors fail the command with exit 2: an invalid request,
`invalid_seat_name` or `invalid_haligward_bin`. Failures of a selected seat
are seat entries instead (`seat_launch_spec_not_found`,
`invalid_seat_launch_spec`, `tmux_session_not_owned`, `restart_stop_failed`,
`daemon_start_failed`), so a JSON caller always gets the report, with exit
1.

## 4. Running Alongside `herdr-core` (or Any Neutral Orchestrator)

Nothing is shared with the orchestrator except the socket path and exit codes.
Give the host its own home; do not point it at the orchestrator's data.

```sh
# Canonical home, no legacy directories or environment needed.
export CURATOR_HOST_HOME="$HOME/.curator/host"
mkdir -p -m 0700 "$CURATOR_HOST_HOME"

# Start a headless json-fixture session as a daemon (with an explicit runner plan).
curator-host start --detach \
  --home "$CURATOR_HOST_HOME" \
  --execution worker-1 \
  --mode headless \
  --adapter json-fixture \
  --plan /path/to/runner-plan.json

# Start an interactive (native PTY) session on an explicit short socket path.
curator-host start --detach \
  --home "$CURATOR_HOST_HOME" \
  --execution worker-2 \
  --socket /tmp/ss-worker-2.sock \
  --mode interactive \
  --interactive-backend native \
  --cmd "/bin/sh -c 'exec my-agent'"

# Observe and control.
curator-host list   --home "$CURATOR_HOST_HOME" --active
curator-host status --home "$CURATOR_HOST_HOME" --execution worker-1
curator-host doctor --home "$CURATOR_HOST_HOME" --strict
curator-host stop   --home "$CURATOR_HOST_HOME" --execution worker-1
```

Orchestrator binding (illustrative; use the orchestrator's own syntax):

```json
{ "providers": { "session_host": { "executable": "/usr/local/bin/curator-host" } } }
```

Here `/usr/local/bin/curator-host` is the installed canonical binary (see below).
Pass `--home` (or export `CURATOR_HOST_HOME`) in the orchestrator's
environment so every invocation resolves the same home.

`up` is only needed when seats are declared in `sessions/*/launch.json`.
Interactive seats launch `curator run` (compat `haligward`; pass the executable
explicitly when it is not on `PATH`, e.g. `up --curator-bin /path/to/curator
--all`), while headless seats launch directly from a persisted
`sessions/<seat>/plan.json` without invoking `curator run`. Omit `up` entirely
for plain `start`/`stop` management.

Isolation checklist for a neutral deployment:

1. Build: `cargo build --locked --release -p sanctuary-cli`. The binary is
   `target/release/curator-host`.
2. Expose compatibility aliases if needed with a symlink; the binary does not
   depend on its own file name except for the internal provider bridge, which
   it creates itself.
3. No `haligward`, `curator-runtime`, or `~/.haligward` is required.
4. Run `doctor` against the home to confirm permissions and absence of stale
   sockets.

## Known limitations

1. **Legacy compatibility labels.** Compatibility aliases (`HALIGWARD_*`,
   `ARCHON_*`, `CURATOR_SESSION_*`) remain for zero-downtime mixed-fleet
   cutover (legacy Go sources have been retired per `PRINC-002`).
2. **Mixed prefixes in test fixtures and TLS certificates.** The generated
   self-signed certificate common name is `haligward-sanctuary-ed25519`. This
   is a label only and has no runtime effect.
3. **JSON provider config scope.** `providers.runtime_provider.executable` in
   `config.json` is consulted by the `--native-release`/`--codex-policy` driver
   bridge (`bootstrap.rs`), not by `up` or `doctor --check-clis` (which use
   `--runtime-provider` or `*_RUNTIME_PROVIDER` env).
4. **Tier-2 delivery** is best effort by design; use Tier 1 `wait` when
   acknowledged delivery matters.
