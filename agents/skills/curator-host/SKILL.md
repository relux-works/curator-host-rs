---
name: curator-host
description: Operate and self-manage supervised agent sessions under Curator Host (`curator-host`) using the dynamic context-aware `curator-host guide` command.
---

# `curator-host` — Supervised Agent Session Host Skill

Repository: `github.com/relux-works/curator-host-rs` | Installed binary: `curator-host` | Default home: `~/.curator/host` (`--home` / `CURATOR_HOST_HOME` override).

When running inside a managed session (`CURATOR_HOST_EXECUTION` / `CURATOR_SESSION_EXECUTION`, with `HALIGWARD_SESSION_EXECUTION` and `ARCHON_SESSION_EXECUTION` compat fallbacks) or operating agent sessions on a machine:

## 1. Always Orient First (`guide`)

Every session dynamically describes its active access policy (`locked`, `local`, `remote`), execution mode (`headless` vs. `interactive`), enabled feature flags, and current active `GoalChain` step objective:

```bash
curator-host guide
```

- Always run `curator-host guide` at session start (and after context compaction) and follow its output strictly:
  - When a seat has an authorized supervisor configured in launch config, `guide` prints a `## Fleet Surroundings` block naming `Me`, `Supervisor`, and direct escalation guidance (`curator-host enqueue --ask --execution <supervisor> --prompt-stdin`). Ask your supervisor directly when blocked on architecture, blockers, or cross-team seams.
  - If **Agent Self-Goals** are `ENABLED`, use `curator-host goal set --step "<step1>" --step "<step2>"`, `curator-host goal pause [--reason "<text>"]` / `goal resume`, and `curator-host goal advance` (or `complete`) to drive multi-step work to completion.
  - `curator-host goal status`, `goal advance`, `goal complete`, `goal pause`, and `goal resume` return compact goal JSON (`code`, `execution`, `goal`) omitting session `records`; use `status` or `inspect` for the full state envelope.
  - `goal pause` explicitly suspends automatic goal nudges while preserving the active step, predicate, generation, and remaining nudge budget across restarts and `freeze`/`unfreeze`. Arbitrary `send` never auto-resumes a paused goal, and `goal resume` starts a fresh idle grace period. `exhausted` chains remain terminal (`goal_not_active`).
  - All commands and nested subcommands accept `-h`/`--help` (exit 0) and top-level `--version` prints `curator-host <version>`.

## 2. Interactive Multiplexing, Delivery Tiers & `exec-loop`

```bash
curator-host wait --execution <id> --timeout 30m --format json [--stream]
curator-host drain --execution <id> --format json
curator-host exec-loop --execution <id> --state-dir <dir> [--turn-timeout 90s] -- <cmd> [args...]
curator-host send --execution <id> (--prompt "<text>" | --prompt-stdin) [--coalesce-key <key>] [--urgent] [--interrupt]
curator-host enqueue --ask --execution <target> (--prompt "<text>" | --prompt-stdin)
curator-host switch-mode --execution <id> --mode interactive [--interactive-backend native|tmux]
curator-host attach --execution <id> [--detach-key "ctrl-] d"]
curator-host rules list | add | test
```

- **Tier 1 Reactive Wait & Drain (`wait` / `drain` / `exec-loop`)**: Receives notices out-of-band over `host.sock` with two-phase atomic ACK (`0` delivered, `124` timeout, `1` host error, `2` invalid arguments). Use `exec-loop` on `interactive_delivery=wait_only` sessions for stateless single-item durable execution (`inflight-notice.json`, `exclusive_consumer` lease, bounded retries, dead-letter escalation).
- **Tier 2 Atomic Paste**: When `interactive_delivery=auto` and no `wait` subscriber is connected, interactive delivery uses the empty-input draft guard (deferred during attached human input cooldown) before bracketed paste.
- **Restricted Ack-Only Ask (`enqueue --ask`)**: Enqueues a non-preempting question to an explicit `--execution <target>` without querying `status`, returning strictly `{"code":"ok","correlation_id":"ask-..."}` (zero target state; forbids `--urgent`/`--interrupt`/`--id`/`--coalesce-key`/`--ref`, fails closed on cross-UID/down-rev peers with no fallback).
- **Coalesce-to-Latest & Preemption**: Pass `--coalesce-key <key>` (without `--id`) to replace queued items under the same key in place while preserving queue ordering and counters; `--prompt-stdin` reads bounded payloads safely; `--urgent` prioritizes a notice and `--interrupt` preempts active turns.

## 3. Supervised Workers, WakeHooks & Reminders

```bash
curator-host start --execution <id> --mode interactive --interactive-backend native --cmd "zsh" --workspace "$PWD" --detach
curator-host up <seat> | --all | --tag <tag> [--dry-run] [--fresh] [--restart]
curator-host goal set|status|advance|complete|pause|resume|clear
curator-host hooks add|subscribe-supervisor|list|remove|clear
curator-host reminders add --execution <id> --id <id> [--every 4h|--after 15m|--on quiescent] --prompt "<message>"
curator-host reminders list|remove|clear --execution <id>
curator-host model set|status|revert
curator-host freeze|unfreeze --all [--except <id>] | --execution <id>
```

- Launch supervised workers through `curator-host start` (`--supervisor <lead-id>`, `--auto-supervisor-hook=true`) so repeatable `WakeHooks` notify the supervisor on `intervention_needed,goal_stalled,goal_completed`.
- Schedule recurring or delayed reminders via `curator-host reminders add` so they persist across restarts and respect `freeze --all`.
- Sibling Curator CLIs integrated across abstract CLI/UDS boundaries: `curator` (launcher/up), `curator-runtime` (runtime provider), `curator-configurator`, and `curator-lease`.

## 4. Native PTY UX & Compatibility

- Attach prints `[curator-host] Attached to <id> (backend=native, detach=...)` and `[curator-host] Detached from <id> (session still running).` on detach; resize follows `SIGWINCH`.
- Default home resolves in order: explicit `--home`, `CURATOR_HOST_HOME`, `HALIGWARD_SANCTUARY_HOME`, `ARCHON_SANCTUARY_HOME`, `CURATOR_SESSION_HOST_HOME`, then active persisted state under `~/.curator/host` or legacy homes (`~/.haligward/sanctuary`, `~/.archon/sanctuary`, `~/.curator/session-host`), defaulting to `~/.curator/host` on fresh installs.
- Unstuck rules resolve: `--unstuck-config`, `CURATOR_HOST_UNSTUCK_CONFIG`, `CURATOR_UNSTUCK_CONFIG`, `HALIGWARD_UNSTUCK_CONFIG`, `ARCHON_UNSTUCK_CONFIG`, then existing `unstuck.{json,toml}` under the effective session home (default write target `<effective_home>/unstuck.toml`).
- Execution/self-token env precedence: `CURATOR_HOST_*` > `HALIGWARD_SESSION_*` > `ARCHON_SESSION_*` > `CURATOR_SESSION_*`.
