#![forbid(unsafe_code)]
//! Always-executed byte-level regression gate against the authentic legacy
//! Go 1.25.5 wire/state oracle fixtures captured from immutable commit
//! `eecf221ebb7eca7847887c1a4e0c92197eb895d1` (`internal/sessionhost`) prior
//! to the `PRINC-002` Go-source retirement (`DIR-305`).

use sanctuary_store::{SessionStore, validate_state};
use sanctuary_wire::*;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const WIRE_ORACLE_JSON: &str = include_str!("../../../testdata/legacy-go-oracle/wire_oracle.json");
const HANDOFF_STATE_JSON: &str =
    include_str!("../../../testdata/legacy-go-oracle/handoff_state.json");

fn write_private_0600(dir: &Path, name: &str, bytes: &[u8]) -> TestResult {
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    let mut f = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(dir.join(name))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

fn exact<T: Serialize + DeserializeOwned>(
    fixtures: &BTreeMap<String, String>,
    key: &str,
) -> TestResult {
    let json = fixtures
        .get(key)
        .ok_or_else(|| format!("missing fixture {key}"))?;
    let decoded: T = serde_json::from_str(json)?;
    assert_eq!(
        to_go_json(&decoded)?,
        *json,
        "Go/Rust byte mismatch for {key}"
    );
    Ok(())
}

#[test]
fn legacy_go_125_oracle_digests_schemas_and_store_round_trip() -> TestResult {
    let oracle: Value = serde_json::from_str(WIRE_ORACLE_JSON)?;
    assert_eq!(
        oracle["provenance"]["base_commit"].as_str(),
        Some("eecf221ebb7eca7847887c1a4e0c92197eb895d1")
    );
    assert_eq!(
        oracle["provenance"]["go_version"].as_str(),
        Some("go1.25.5")
    );

    // 1. All 8 Go-computed SHA-256 notice digest vectors.
    let vectors = oracle["digests"]
        .as_array()
        .ok_or("oracle missing digests array")?;
    assert_eq!(vectors.len(), 8);
    for vector in vectors {
        let mode = vector["mode"].as_str().ok_or("mode missing")?;
        let notice: Notice = serde_json::from_value(vector["notice"].clone())?;
        let selection: Selection = serde_json::from_value(vector["selection"].clone())?;
        let expected = vector["digest"].as_str().ok_or("digest missing")?;
        assert_eq!(digest_notice_mode(mode, &notice, &selection), expected);
    }

    // 2. Byte-exact round-trip of Go-emitted full state & empty-window state through SessionStore.
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let go_state_dir = root.join("go-state");
    let go_empty_dir = root.join("go-empty");
    let handoff_dir = root.join("handoff");

    let go_state_bytes = oracle["go_state_json"]
        .as_str()
        .ok_or("oracle missing go_state_json")?;
    let go_empty_bytes = oracle["go_empty_state_json"]
        .as_str()
        .ok_or("oracle missing go_empty_state_json")?;

    write_private_0600(&go_state_dir, "state.json", go_state_bytes.as_bytes())?;
    write_private_0600(&go_empty_dir, "state.json", go_empty_bytes.as_bytes())?;
    write_private_0600(&handoff_dir, "state.json", HANDOFF_STATE_JSON.as_bytes())?;

    let go_store = SessionStore::open(&go_state_dir)?;
    let state = go_store.read()?.ok_or("Go state missing")?;
    validate_state(&state)?;
    assert_eq!(
        state.goal.as_ref().ok_or("goal missing")?.idle_since,
        GO_ZERO_TIME
    );
    go_store.write(&state)?;
    assert_eq!(
        fs::read(go_state_dir.join("state.json"))?,
        go_state_bytes.as_bytes()
    );

    let empty_store = SessionStore::open(&go_empty_dir)?;
    let empty_window = empty_store.read()?.ok_or("Go empty window missing")?;
    validate_state(&empty_window)?;
    assert_eq!(empty_window.sequence, 42);
    assert_eq!(empty_window.records.0, Some(Vec::new()));
    empty_store.write(&empty_window)?;
    assert_eq!(
        fs::read(go_empty_dir.join("state.json"))?,
        go_empty_bytes.as_bytes()
    );

    let handoff_store = SessionStore::open(&handoff_dir)?;
    let handoff = handoff_store.read()?.ok_or("Go handoff state missing")?;
    validate_state(&handoff)?;
    assert_eq!(handoff.execution, "handoff");
    assert_eq!(handoff.adapter, "json-fixture");
    assert_eq!(handoff.epoch, 1);
    assert_eq!(handoff.sequence, 1);
    // Complete inertness contract: pinned SHA-256, zero live PIDs/instances/
    // frozen_pids, exact hook/reminder cardinality, inert `:` hook, empty
    // check_cmds, active unpaused GoalChain, and zero external paths/URLs.
    const EXPECTED_HANDOFF_SHA256: &str =
        "1649f37d32bc6286f09c2891b07c8f7fdc7e264e82b6a37b603d7fb0c90e8f79";
    let actual_handoff_sha: String = <Sha256 as Digest>::digest(HANDOFF_STATE_JSON.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(actual_handoff_sha, EXPECTED_HANDOFF_SHA256);
    assert_eq!(handoff.runner_pid, 0);
    assert!(handoff.runner_instance.is_empty());
    assert!(handoff.frozen_pids.is_empty());
    assert_eq!(handoff.wake_hooks.len(), 1);
    assert_eq!(handoff.reminders.len(), 1);
    assert!(handoff.wake_hooks.iter().all(|h| {
        h.target_execution.is_empty()
            && h.target_socket.is_empty()
            && h.tmux_session.is_empty()
            && !h.command.contains('/')
            && h.command == ":"
    }));
    for forbidden in ["/usr/", "/bin/", "/opt/", "/tmp/", ".sock", "http://", "https://"] {
        assert!(
            !HANDOFF_STATE_JSON.contains(forbidden),
            "handoff fixture must remain inert and free of external reference '{forbidden}'"
        );
    }
    let rec = handoff.records.first().ok_or("handoff record missing")?;
    assert_eq!(
        rec.digest,
        digest_notice_mode(&handoff.notice_mode, &rec.notice, &handoff.selection)
    );
    let goal = handoff.goal.as_ref().ok_or("handoff goal missing")?;
    assert_eq!(goal.idle_since, GO_ZERO_TIME);
    assert_eq!(goal.state, sanctuary_wire::WireGoalState::Active);
    assert!(!goal.paused);
    assert!(goal.paused_at.is_empty());
    assert!(goal.spec.check_cmd.is_empty());
    assert!(goal.spec.steps.iter().all(|s| s.check_cmd.is_empty()));
    assert!(goal.steps.iter().all(|s| s.check_cmd.is_empty()));
    let step_idx = usize::try_from(goal.current_index)?;
    assert_eq!(
        goal.steps.get(step_idx).and_then(|s| s.state),
        Some(sanctuary_wire::WireGoalStepState::Active)
    );

    // 3. All 18 compact Go schemas + pretty protocol checkpoint.
    let fixtures: BTreeMap<String, String> = serde_json::from_value(oracle["schemas"].clone())?;
    assert_eq!(fixtures.len(), 19);
    exact::<State>(&fixtures, "state")?;
    exact::<State>(&fixtures, "protocol_state")?;
    let pretty_protocol = fixtures
        .get("pretty_protocol_state")
        .ok_or("pretty protocol missing")?;
    assert_eq!(
        to_go_json_pretty(&serde_json::from_str::<State>(pretty_protocol)?)?,
        *pretty_protocol
    );
    exact::<Request>(&fixtures, "request")?;
    exact::<Request>(&fixtures, "empty_request")?;
    exact::<Response>(&fixtures, "response")?;
    exact::<Response>(&fixtures, "empty_response")?;
    exact::<WaitDelivery>(&fixtures, "wait_delivery")?;
    exact::<WaitAck>(&fixtures, "wait_ack")?;
    exact::<AttachFrame>(&fixtures, "attach")?;
    exact::<RunnerRequest>(&fixtures, "runner_request")?;
    exact::<RunnerResponse>(&fixtures, "runner_response")?;
    exact::<RunnerPlan>(&fixtures, "runner_plan")?;
    exact::<LaunchSpec>(&fixtures, "launch")?;
    exact::<RuntimeSnapshot>(&fixtures, "runtime")?;
    exact::<GlobalConfig>(&fixtures, "config")?;
    exact::<SessionSummary>(&fixtures, "summary")?;
    exact::<DoctorReport>(&fixtures, "doctor")?;
    exact::<StandaloneTmuxFreezeRecord>(&fixtures, "frozen_tmux")?;

    // 4. Dual-prefix selection.env bytes.
    let expected_env = oracle["selection_env"]
        .as_str()
        .ok_or("oracle missing selection_env")?;
    assert_eq!(sanctuary_store::selection_env(&state.selection)?, expected_env);
    Ok(())
}
