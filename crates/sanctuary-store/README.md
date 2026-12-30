# sanctuary-store

`SessionStore::open` requires an absolute private directory and owns an exclusive,
nonblocking `host.lock` flock until drop. `read` returns `None` only for a fresh
lock without state; an existing lock without state is `state_missing`.

Writes check integrity and capacity before creating a durable `state.pending`,
then sync a private temporary file, atomically rename it, sync the directory,
remove the marker and sync the directory again. Failed transactions retain the
marker. Oversized interactive queues are refused without eviction; the host/core
must authorize removal of undelivered items.

`is_lock_held` probes without creating or unlinking lockfiles. A `false` result is
only an observation: callers must acquire and retain the lock before reclaiming
sockets. No API here removes `host.lock` or signals stored PIDs.

The crate also persists `config.json`, dual-prefix `selection.env` and
`frozen-tmux.json`, and resolves home/session/shared-socket paths. Tests inject
environment and shared roots and use `tempfile::tempdir()` exclusively.

Legacy Go 1.25.5 wire/state oracle regression:

```sh
cargo test -p sanctuary-store --test legacy_go_oracle
```

The always-executed `legacy_go_oracle` test verifies byte-exact parity against
authentic inert Go-1.25.5-emitted fixtures captured from immutable commit
`eecf221ebb7eca7847887c1a4e0c92197eb895d1` (`testdata/legacy-go-oracle/`),
covering all eight digests, 18 compact schemas, pretty protocol checkpoint,
empty record window, dual-prefix `selection.env`, and `SessionStore` round-trips.
