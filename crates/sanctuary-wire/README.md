# sanctuary-wire

Edition 2024 wire contracts for SPEC-011, SPEC-001 and SPEC-003 through SPEC-009,
and REG-001. The repository contains no SPEC-002.

Use `to_go_json` / `to_go_json_pretty` when emitting Go-compatible bytes. These
include Go HTML escaping, Unicode separator escaping and RawMessage indentation.
`digest_notice_mode` is infallible and hashes the exact Go envelope and field order.

`State` and client responses ignore additive fields; `Request` rejects unknown
fields recursively. Launch/runtime files, wait ACKs and attach frames are strict.
Validation of notice admission is explicit through `validate_notice`.

`GoSlice<T>` preserves `null` versus `[]`; `GoBytes` encodes padded base64.
`GoRawJson` preserves opaque metadata, including checkpoint key order and number
lexemes. Empty Go string enums in zero-valued response state are represented by
`None`; the store refuses these as persisted fence/input observations.
Goal timestamps accept omission and the Go year-0001 zero value.

Core conversions cover the enums present in `sanctuary_core::types`; wake events
map to the core bit masks. Mode, backend, scroll mode, control operations and goal
step state currently have no corresponding core enum.

`tests/digests.rs` contains eight fixed SHA-256 values computed by the legacy Go
1.25.5 function (commit `eecf221ebb7eca7847887c1a4e0c92197eb895d1`). The always-
executed `legacy_go_oracle` suite in `sanctuary-store` additionally verifies all
18 serialized Go schemas, pretty protocol checkpoints, empty record windows, and
`SessionStore` round-trips against `testdata/legacy-go-oracle/wire_oracle.json`.
