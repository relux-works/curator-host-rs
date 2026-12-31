use sanctuary_store::*;
use sanctuary_wire::*;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink},
    path::Path,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn fixture() -> State {
    let selection = Selection {
        vendor: "fixture".into(),
        model: "tiny".into(),
        reasoning: "low".into(),
    };
    let notice = Notice {
        id: "n-1".into(),
        prompt: "UTF-8 🦀 <>&\n".into(),
        ..Notice::default()
    };
    let digest = digest_notice_mode("", &notice, &selection);
    State {
        version: 1,
        execution: "test".into(),
        runner_instance: "runner-1".into(),
        adapter: "json-fixture".into(),
        epoch: 1,
        sequence: 34,
        selection,
        fence: Some(WireFence::Open),
        input_state: Some(WireInputState::Idle),
        records: vec![Record {
            notice,
            digest,
            sequence: 34,
            state: WireRecordState::Applied,
            ..Record::default()
        }]
        .into(),
        ..State::default()
    }
}

fn put(path: &Path, bytes: &[u8], mode: u32) -> TestResult {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(mode)
        .open(path)?;
    file.write_all(bytes)?;
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    Ok(())
}

fn code<T>(result: Result<T, StoreError>, expected: &str) {
    assert_eq!(result.err().map(|error| error.as_code()), Some(expected));
}

#[test]
fn flock_is_exclusive_and_drop_does_not_unlink() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let dir = temporary.path().join("state");
    let store = SessionStore::open(&dir)?;
    assert_eq!(fs::metadata(&dir)?.permissions().mode() & 0o777, 0o700);
    assert_eq!(
        fs::metadata(dir.join("host.lock"))?.permissions().mode() & 0o777,
        0o600
    );
    assert!(is_lock_held(&dir)?);
    code(SessionStore::open(&dir), "host_already_active");
    assert_eq!(store.read()?, None);
    store.write(&fixture())?;
    assert_eq!(store.read()?, Some(fixture()));
    assert!(!dir.join("state.pending").exists());
    assert_eq!(
        fs::metadata(dir.join("state.json"))?.permissions().mode() & 0o777,
        0o600
    );
    drop(store);
    assert!(dir.join("host.lock").exists());
    assert!(!is_lock_held(&dir)?);
    let reopened = SessionStore::open(&dir)?;
    assert_eq!(reopened.read()?, Some(fixture()));
    fs::remove_file(dir.join("state.json"))?;
    code(reopened.read(), "state_missing");
    Ok(())
}

#[test]
fn private_directory_and_lock_refusals() -> TestResult {
    let temporary = tempfile::tempdir()?;
    assert!(!is_lock_held(temporary.path().join("absent"))?);
    code(SessionStore::open("relative"), "invalid_state_directory");
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o755))?;
    code(
        SessionStore::open(temporary.path()),
        "state_directory_not_private",
    );
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700))?;
    let lock = temporary.path().join("host.lock");
    put(&lock, b"", 0o644)?;
    code(SessionStore::open(temporary.path()), "invalid_state_lock");
    code(is_lock_held(temporary.path()), "invalid_state_lock");
    fs::remove_file(&lock)?;
    assert!(!is_lock_held(temporary.path())?);
    assert!(!lock.exists());
    let target = temporary.path().join("target");
    put(&target, b"unchanged", 0o600)?;
    symlink(&target, &lock)?;
    code(
        SessionStore::open(temporary.path()),
        "state_lock_unavailable",
    );
    code(is_lock_held(temporary.path()), "state_lock_unavailable");
    assert_eq!(fs::read(&target)?, b"unchanged");
    let directory_link = temporary.path().join("directory-link");
    symlink(temporary.path(), &directory_link)?;
    code(
        SessionStore::open(&directory_link),
        "state_directory_not_private",
    );
    Ok(())
}

#[test]
fn pending_marker_is_fail_closed_even_if_dangling() -> TestResult {
    let temporary = tempfile::tempdir()?;
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700))?;
    let store = SessionStore::open(temporary.path())?;
    store.write(&fixture())?;
    let prior = fs::read(temporary.path().join("state.json"))?;
    let pending = temporary.path().join("state.pending");
    put(&pending, b"update-in-progress\n", 0o600)?;
    code(store.read(), "state_update_unknown");
    code(store.write(&fixture()), "state_write_failed");
    assert_eq!(fs::read(temporary.path().join("state.json"))?, prior);
    fs::remove_file(&pending)?;
    symlink(temporary.path().join("absent"), &pending)?;
    code(store.read(), "state_update_unknown");
    code(store.write(&fixture()), "state_write_failed");
    assert!(!temporary.path().join("absent").exists());
    Ok(())
}

#[test]
fn state_permissions_symlink_and_nonregular_refusals() -> TestResult {
    let temporary = tempfile::tempdir()?;
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700))?;
    let store = SessionStore::open(temporary.path())?;
    let state = temporary.path().join("state.json");
    put(&state, b"{}", 0o644)?;
    code(store.read(), "state_not_private");
    fs::remove_file(&state)?;
    fs::create_dir(&state)?;
    code(store.read(), "state_not_private");
    fs::remove_dir(&state)?;
    nix::unistd::mkfifo(
        &state,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )?;
    code(store.read(), "state_not_private");
    fs::remove_file(&state)?;
    let target = temporary.path().join("target");
    put(&target, b"{}", 0o600)?;
    symlink(&target, &state)?;
    code(store.read(), "state_unreadable");
    code(store.write(&fixture()), "state_not_private");
    assert_eq!(fs::read(&target)?, b"{}");
    // The refusal precedes marker creation.
    assert!(!temporary.path().join("state.pending").exists());
    code(store.read(), "state_unreadable");
    Ok(())
}

#[test]
fn exact_frame_capacity_includes_the_final_newline() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let store = SessionStore::open(temporary.path().join("state"))?;
    let mut state = fixture();
    state.pending_interactive = vec![InteractiveQueueItem {
        id: "i".into(),
        prompt: "x".into(),
        ..InteractiveQueueItem::default()
    }]
    .into();
    let initial = to_go_json_pretty(&state)?.len() + 1;
    state.pending_interactive[0].prompt = "x".repeat(MAX_FRAME_BYTES - initial + 1);
    store.write(&state)?;
    assert_eq!(serialized_state_len(&state), Some(MAX_FRAME_BYTES));
    assert_eq!(
        fs::metadata(store.state_dir().join("state.json"))?.len(),
        MAX_FRAME_BYTES as u64
    );
    assert_eq!(store.read()?, Some(state.clone()));
    state.pending_interactive[0].prompt.push('x');
    assert_eq!(serialized_state_len(&state), Some(MAX_FRAME_BYTES + 1));
    code(store.write(&state), "state_capacity_exceeded");
    assert!(!store.state_dir().join("state.pending").exists());
    assert_eq!(
        fs::metadata(store.state_dir().join("state.json"))?.len(),
        MAX_FRAME_BYTES as u64
    );
    Ok(())
}

#[test]
fn empty_compacted_window_preserves_sequence_without_notification() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let dir = temporary.path().join("state");
    let store = SessionStore::open(&dir)?;
    let mut state = fixture();
    state.records.make_mut().clear();
    store.write(&state)?;
    drop(store);
    let store = SessionStore::open(&dir)?;
    assert_eq!(store.read()?, Some(state.clone()));

    state.version = 4;
    state.notice_mode = "work-reference".into();
    state.protocol = Some(ProtocolState::default());
    state.notification = Some(GoRawJson::new("{}".into())?);
    assert_eq!(validate_state(&State { sequence: 0, ..state.clone() }).ok(), Some(()));
    code(store.write(&state), "state_corrupt");

    let mut mismatched = fixture();
    mismatched.sequence += 1;
    code(store.write(&mismatched), "state_corrupt");
    for invalid in [state, mismatched] {
        put(&dir.join("state.json"), to_go_json_pretty(&invalid)?.as_bytes(), 0o600)?;
        code(store.read(), "state_corrupt");
    }
    Ok(())
}

#[test]
fn nonzero_empty_window_requires_an_explicit_array() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let store = SessionStore::open(temporary.path().join("state"))?;
    let path = temporary.path().join("state/state.json");
    for sequence in [0, 5] {
        for records in [",\"records\":[]", "", ",\"records\":null"] {
            let raw = format!(
                r#"{{"version":1,"execution":"fixture","epoch":1,"fence":"held","input_state":"idle","sequence":{sequence}{records}}}"#
            );
            put(&path, raw.as_bytes(), 0o600)?;
            if sequence == 0 || records.ends_with("[]") {
                let state = store.read()?.ok_or("missing state")?;
                assert_eq!(state.sequence, sequence);
                assert!(state.records.is_empty());
            } else {
                code(store.read(), "state_corrupt");
            }
        }
    }
    Ok(())
}

#[test]
fn pending_protocol_input_requires_a_retained_unknown_or_applied_record() -> TestResult {
    use sha2::{Digest, Sha256};

    let mut state = fixture();
    let data = b"fixture".to_vec();
    state.protocol = Some(ProtocolState {
        wire_sequence: 1,
        pending: vec![WireAction {
            sequence: 1,
            key: "fixture".into(),
            input_id: state.records[0].notice.id.clone(),
            digest: hex::encode(Sha256::digest(&data)),
            data: data.into(),
            ..WireAction::default()
        }]
        .into(),
        ..ProtocolState::default()
    });
    validate_state(&state)?;
    state.records[0].state = WireRecordState::Unknown;
    validate_state(&state)?;
    state.records[0].state = WireRecordState::Queued;
    code(validate_state(&state), "state_corrupt");
    state.records = Vec::new().into();
    code(validate_state(&state), "state_corrupt");
    state.protocol.as_mut().ok_or("missing protocol")?.pending[0]
        .input_id
        .clear();
    validate_state(&state)?;
    Ok(())
}

#[test]
fn capacity_checks_precede_marker_and_bound_reads() -> TestResult {
    let temporary = tempfile::tempdir()?;
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700))?;
    let store = SessionStore::open(temporary.path())?;
    store.write(&fixture())?;
    let prior = fs::read(temporary.path().join("state.json"))?;
    let mut oversized = fixture();
    oversized.pending_interactive = vec![InteractiveQueueItem {
        id: "queued".into(),
        prompt: "&".repeat(16_384),
        ..InteractiveQueueItem::default()
    }]
    .into();
    code(store.write(&oversized), "state_capacity_exceeded");
    assert!(!temporary.path().join("state.pending").exists());
    assert_eq!(fs::read(temporary.path().join("state.json"))?, prior);
    put(
        &temporary.path().join("state.json"),
        &vec![b' '; MAX_FRAME_BYTES + 1],
        0o600,
    )?;
    code(store.read(), "state_capacity_exceeded");
    Ok(())
}

#[test]
fn corruption_sequence_digests_and_security_latch() -> TestResult {
    let temporary = tempfile::tempdir()?;
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700))?;
    let store = SessionStore::open(temporary.path())?;
    for invalid in [b"{".as_slice(), b"{}", b"null", b"{}\n{}"] {
        put(&temporary.path().join("state.json"), invalid, 0o600)?;
        code(store.read(), "state_corrupt");
    }
    let base = fixture();
    let mut cases = Vec::new();
    let mut changed = base.clone();
    changed.version = 5;
    cases.push(changed);
    let mut changed = base.clone();
    changed.epoch = 0;
    cases.push(changed);
    let mut changed = base.clone();
    changed.fence = None;
    cases.push(changed);
    let mut changed = base.clone();
    changed.sequence += 1;
    cases.push(changed);
    let mut changed = base.clone();
    changed.records[0].sequence = 0;
    cases.push(changed);
    let mut changed = base.clone();
    changed.records[0].digest = "00".repeat(32);
    cases.push(changed);
    let mut changed = base.clone();
    changed.records[0].notice.prompt.push('!');
    cases.push(changed);
    let mut changed = base.clone();
    changed.input_state = Some(WireInputState::SecurityStop);
    cases.push(changed);
    let mut changed = base.clone();
    changed.records = vec![base.records[0].clone(); MAX_RECORDS + 1].into();
    cases.push(changed);
    let mut changed = base.clone();
    let mut next = base.records[0].clone();
    next.sequence += 1;
    changed.sequence = next.sequence;
    changed.records.make_mut().push(next);
    cases.push(changed);
    for state in cases {
        code(validate_state(&state), "state_corrupt");
        put(
            &temporary.path().join("state.json"),
            to_go_json_pretty(&state)?.as_bytes(),
            0o600,
        )?;
        code(store.read(), "state_corrupt");
    }
    let mut latched = base.clone();
    latched.input_state = Some(WireInputState::SecurityStop);
    latched.security_stopped = true;
    validate_state(&latched)?;
    // The latch may remain set after input moves back to unknown (Go semantics).
    latched.input_state = Some(WireInputState::Unknown);
    validate_state(&latched)?;
    let mut compacted = base;
    let mut next = compacted.records[0].clone();
    next.sequence += 1;
    next.notice.id = "n-2".into();
    next.digest = digest_notice_mode("", &next.notice, &compacted.selection);
    compacted.sequence = next.sequence;
    compacted.records.make_mut().push(next);
    validate_state(&compacted)?;
    compacted.records[1].sequence += 1;
    compacted.sequence += 1;
    code(validate_state(&compacted), "state_corrupt");
    compacted.records[0].sequence = u64::MAX;
    compacted.records[1].sequence = 0;
    compacted.sequence = 0;
    code(validate_state(&compacted), "state_corrupt");
    Ok(())
}

#[test]
fn config_selection_and_freeze_ledger_are_private_atomic() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let home = temporary.path().join("home");
    assert_eq!(load_global_config(&home)?, default_global_config());
    save_global_config(&home, &default_global_config())?;
    assert_eq!(load_global_config(&home)?, default_global_config());
    put(
        &home.join("config.json"),
        br#"{"features":{"external_prompt":false}}"#,
        0o600,
    )?;
    let config = load_global_config(&home)?;
    assert!(!config.features.external_prompt);
    assert!(config.features.reminders);
    assert_eq!(config.features.interactive_detach_key, "ctrl-] d");
    let mut invalid = default_global_config();
    invalid.features.interactive_scrollback_lines = 99;
    code(save_global_config(&home, &invalid), "invalid_feature_value");
    let selection = fixture().selection;
    write_selection_env(&home, &selection)?;
    assert_eq!(
        fs::read_to_string(home.join("selection.env"))?,
        "HALIGWARD_VENDOR=\"fixture\"\nHALIGWARD_MODEL=\"tiny\"\nHALIGWARD_REASONING=\"low\"\nARCHON_VENDOR=\"fixture\"\nARCHON_MODEL=\"tiny\"\nARCHON_REASONING=\"low\"\n"
    );
    code(
        write_selection_env(
            &home,
            &Selection {
                model: "$(touch BAD)".into(),
                ..selection
            },
        ),
        "invalid_model_selection",
    );
    let ledger = vec![StandaloneTmuxFreezeRecord {
        session: "s".into(),
        pane_pid: 123,
        pids: vec![124, 125].into(),
        frozen_at: "2026-12-04T12:34:56Z".into(),
        reason: "test <>&".into(),
    }]
    .into();
    save_frozen_tmux(&home, &ledger)?;
    assert_eq!(load_frozen_tmux(&home)?, ledger);
    for name in ["config.json", "selection.env", "frozen-tmux.json"] {
        assert_eq!(
            fs::metadata(home.join(name))?.permissions().mode() & 0o777,
            0o600
        );
    }
    remove_frozen_tmux(&home)?;
    assert!(load_frozen_tmux(&home)?.is_empty());
    Ok(())
}

#[test]
fn paths_home_precedence_and_shared_socket_fallback() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let home = temporary.path();
    let environment = |key: &str| match key {
        "HOME" => Some(home.as_os_str().to_owned()),
        _ => None,
    };
    assert_eq!(
        default_home_dir_with(environment, home),
        home.join(".curator/host")
    );
    fs::create_dir_all(home.join(".archon/sanctuary"))?;
    assert_eq!(
        default_home_dir_with(environment, home),
        home.join(".archon/sanctuary")
    );
    fs::create_dir_all(home.join(".haligward/sanctuary/sessions/live-seat"))?;
    put(
        &home.join(".haligward/sanctuary/sessions/live-seat/state.json"),
        b"{}",
        0o600,
    )?;
    assert_eq!(
        default_home_dir_with(environment, home),
        home.join(".haligward/sanctuary")
    );
    // An empty canonical `~/.curator/host` (or one holding only an unstuck file
    // or failed-startup `sessions/live-seat/host.log`) MUST NOT shadow an active
    // legacy home with meaningful session state!
    fs::create_dir_all(home.join(".curator/host/sessions/live-seat"))?;
    put(&home.join(".curator/host/unstuck.toml"), b"", 0o600)?;
    put(
        &home.join(".curator/host/sessions/live-seat/host.log"),
        b"failed\n",
        0o600,
    )?;
    assert_eq!(
        default_home_dir_with(environment, home),
        home.join(".haligward/sanctuary")
    );
    // Once canonical `~/.curator/host` holds meaningful migrated state, it wins.
    fs::create_dir_all(home.join(".curator/host/sessions/migrated-seat"))?;
    put(
        &home.join(".curator/host/sessions/migrated-seat/state.json"),
        b"{}",
        0o600,
    )?;
    assert_eq!(
        default_home_dir_with(environment, home),
        home.join(".curator/host")
    );
    let alternates = alternate_default_home_roots_with(&home.join(".curator/host"), Some(home.as_os_str()));
    assert!(alternates.contains(&home.join(".haligward/sanctuary")));
    assert!(alternates.contains(&home.join(".archon/sanctuary")));
    for (first, rest) in [
        ("CURATOR_HOST_HOME", "HALIGWARD_SANCTUARY_HOME"),
        ("HALIGWARD_SANCTUARY_HOME", "ARCHON_SANCTUARY_HOME"),
        ("ARCHON_SANCTUARY_HOME", "CURATOR_SESSION_HOST_HOME"),
        ("CURATOR_SESSION_HOST_HOME", "HOME"),
    ] {
        assert_eq!(
            default_home_dir_with(
                |key| {
                    if key == first {
                        Some(home.join("winner").into_os_string())
                    } else if key == rest {
                        Some(home.join("loser").into_os_string())
                    } else {
                        None
                    }
                },
                home
            ),
            home.join("winner")
        );
    }
    let state_override = home.join("override");
    let paths = resolve_session_paths(Some(home), "s", Some(&state_override), None, None)?;
    assert_eq!(paths.state_dir, state_override);
    assert_eq!(paths.host_socket, home.join("sessions/s/host.sock"));
    assert_eq!(paths.runner_socket, home.join("sessions/s/runner.sock"));
    let shared = home.join("shared");
    fs::create_dir_all(shared.join("s"))?;
    put(&shared.join("s/host.sock"), b"", 0o600)?;
    assert_eq!(
        resolve_existing_host_socket_in(Some(home), "s", &shared)?,
        shared.join("s/host.sock")
    );
    fs::create_dir_all(paths.host_socket.parent().ok_or("parent missing")?)?;
    put(&paths.host_socket, b"", 0o600)?;
    assert_eq!(
        resolve_existing_host_socket_in(Some(home), "s", &shared)?,
        paths.host_socket
    );
    code(
        resolve_session_paths(Some(home), "../escape", None, None, None),
        "invalid_execution",
    );
    code(
        validate_socket_path(Path::new("relative.sock")),
        "invalid_socket_path",
    );
    code(
        validate_socket_path(&home.join("x".repeat(101))),
        "invalid_socket_path",
    );
    assert_eq!(
        shared_run_socket_path("s")?,
        Some(Path::new("/opt/curator/run/s/host.sock").to_owned())
    );
    Ok(())
}

// Claim: a neutral deployment with zero HALIGWARD_*/ARCHON_* variables resolves
// its home from CURATOR_SESSION_HOST_HOME, ignores blank values, and never
// touches the filesystem when the override is set. Limit: pure resolution only.
#[test]
fn curator_session_host_home_override_needs_no_legacy_env() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let home = temporary.path();
    let neutral = home.join("neutral-home");
    let environment = |key: &str| match key {
        "HOME" => Some(home.as_os_str().to_owned()),
        "CURATOR_SESSION_HOST_HOME" => Some(neutral.as_os_str().to_owned()),
        _ => None,
    };
    assert_eq!(default_home_dir_with(environment, home), neutral);
    // Positive control for the rejection below: only the blank value differs.
    let blank = |key: &str| match key {
        "HOME" => Some(home.as_os_str().to_owned()),
        "CURATOR_SESSION_HOST_HOME" => Some("   ".into()),
        _ => None,
    };
    assert_eq!(
        default_home_dir_with(blank, home),
        home.join(".curator/host")
    );
    assert!(!neutral.exists(), "resolution must not create directories");
    // Session paths derive from the neutral home through the same resolver.
    let paths = resolve_session_paths(Some(&neutral), "s", None, None, None)?;
    assert_eq!(paths.host_socket, neutral.join("sessions/s/host.sock"));
    Ok(())
}

// Claim: an existing ~/.curator/session-host is picked up with zero env vars
// when no legacy directory exists, and yields to ~/.archon/sanctuary and then
// ~/.haligward/sanctuary when those exist. Limit: directory existence only.
#[test]
fn curator_session_host_fallback_yields_to_legacy_homes() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let home = temporary.path();
    let environment = |key: &str| match key {
        "HOME" => Some(home.as_os_str().to_owned()),
        _ => None,
    };
    // Nothing exists: canonical default is ~/.curator/host.
    assert_eq!(
        default_home_dir_with(environment, home),
        home.join(".curator/host")
    );
    fs::create_dir_all(home.join(".curator/session-host"))?;
    assert_eq!(
        default_home_dir_with(environment, home),
        home.join(".curator/session-host")
    );
    // A bare ~/.curator (no host or session-host subdirectory) must not trigger legacy fallback.
    let bare = tempfile::tempdir()?;
    fs::create_dir_all(bare.path().join(".curator"))?;
    let bare_env = |key: &str| match key {
        "HOME" => Some(bare.path().as_os_str().to_owned()),
        _ => None,
    };
    assert_eq!(
        default_home_dir_with(bare_env, bare.path()),
        bare.path().join(".curator/host")
    );
    fs::create_dir_all(home.join(".archon/sanctuary"))?;
    assert_eq!(
        default_home_dir_with(environment, home),
        home.join(".archon/sanctuary")
    );
    fs::create_dir_all(home.join(".haligward/sanctuary/sessions/live-seat"))?;
    put(
        &home.join(".haligward/sanctuary/sessions/live-seat/state.json"),
        b"{}",
        0o600,
    )?;
    assert_eq!(
        default_home_dir_with(environment, home),
        home.join(".haligward/sanctuary")
    );
    // An empty canonical `~/.curator/host` (or one holding only an unstuck file
    // or failed-startup `sessions/live-seat/host.log`) MUST NOT shadow an active
    // legacy home with meaningful session state!
    fs::create_dir_all(home.join(".curator/host/sessions/live-seat"))?;
    put(&home.join(".curator/host/unstuck.toml"), b"", 0o600)?;
    put(
        &home.join(".curator/host/sessions/live-seat/host.log"),
        b"failed\n",
        0o600,
    )?;
    assert_eq!(
        default_home_dir_with(environment, home),
        home.join(".haligward/sanctuary")
    );
    // Once canonical `~/.curator/host` holds meaningful migrated state, it wins.
    fs::create_dir_all(home.join(".curator/host/sessions/migrated-seat"))?;
    put(
        &home.join(".curator/host/sessions/migrated-seat/state.json"),
        b"{}",
        0o600,
    )?;
    assert_eq!(
        default_home_dir_with(environment, home),
        home.join(".curator/host")
    );
    let alternates = alternate_default_home_roots_with(&home.join(".curator/host"), Some(home.as_os_str()));
    assert!(alternates.contains(&home.join(".haligward/sanctuary")));
    assert!(alternates.contains(&home.join(".archon/sanctuary")));
    // An explicit CURATOR_HOST_HOME override still beats every existing directory.
    let explicit = |key: &str| match key {
        "HOME" => Some(home.as_os_str().to_owned()),
        "CURATOR_HOST_HOME" => Some(home.join("explicit").into_os_string()),
        _ => None,
    };
    assert_eq!(default_home_dir_with(explicit, home), home.join("explicit"));
    // Ordered shared socket candidates list local, canonical shared, then legacy shared.
    let shared_a = home.join("shared-a");
    let shared_b = home.join("shared-b");
    let cands = candidate_host_sockets_in(Some(home), "lead", &[&shared_a, &shared_b])?;
    assert_eq!(
        cands,
        vec![
            home.join("sessions/lead/host.sock"),
            shared_a.join("lead/host.sock"),
            shared_b.join("lead/host.sock"),
        ]
    );
    // Symlinked cutover bridge (`~/.haligward/sanctuary -> ~/.curator/host`)
    // resolves cleanly with zero conflicting alternate roots.
    let bridge = tempfile::tempdir()?;
    let b_canon = bridge.path().join(".curator/host");
    fs::create_dir_all(b_canon.join("sessions/bridged"))?;
    put(&b_canon.join("sessions/bridged/state.json"), b"{}", 0o600)?;
    fs::create_dir_all(bridge.path().join(".haligward"))?;
    std::os::unix::fs::symlink(&b_canon, bridge.path().join(".haligward/sanctuary"))?;
    assert!(
        alternate_default_home_roots_with(&b_canon, Some(bridge.path().as_os_str())).is_empty(),
        "symlinked legacy->canonical cutover must not be flagged as a conflicting root"
    );
    Ok(())
}

#[test]
fn reject_inconsistent_protocol_and_metadata() -> TestResult {
    let base = fixture();
    let raw = GoRawJson::new("{}".into())?;
    for version in 1..=3 {
        let mut state = base.clone();
        if version == 3 {
            state.notice_mode = "work-reference".into();
            state.protocol = Some(ProtocolState::default());
        }
        if version == 2 {
            state.admission = Some(raw.clone());
        }
        state.version = version;
        state.notification = Some(raw.clone());
        code(validate_state(&state), "state_corrupt");
    }
    let mut state = base.clone();
    state.version = 4;
    state.notice_mode = "work-reference".into();
    state.protocol = Some(ProtocolState::default());
    code(validate_state(&state), "state_corrupt");
    let mut state = base.clone();
    state.debug = Some(raw.clone());
    code(validate_state(&state), "state_corrupt");
    let mut state = base.clone();
    state.version = 2;
    state.admission = Some(raw);
    code(validate_state(&state), "state_corrupt");
    for field in 0..5 {
        let mut state = base.clone();
        match field {
            0 => state.records[0].native_accepted = true,
            1 => state.records[0].native_session = "s".into(),
            2 => state.records[0].native_turn = "t".into(),
            3 => state.records[0].native_receipt = "r".into(),
            _ => state.records[0].outcome = "completed".into(),
        }
        code(validate_state(&state), "state_corrupt");
    }
    let action = WireAction {
        sequence: 130,
        key: "key".into(),
        data: b"abc".to_vec().into(),
        digest: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into(),
        ..WireAction::default()
    };
    let mut valid = base;
    valid.protocol = Some(ProtocolState {
        wire_sequence: 130,
        pending: vec![action.clone()].into(),
        ..ProtocolState::default()
    });
    validate_state(&valid)?;
    for field in 0..4 {
        let mut state = valid.clone();
        let p = state.protocol.as_mut().ok_or("missing protocol")?;
        match field {
            0 => p.pending[0].digest = "bad".into(),
            1 => p.pending[0].data = Vec::new().into(),
            2 => p.pending[0].sequence -= 1,
            _ => {
                p.wire_sequence += 1;
                let mut other = action.clone();
                other.sequence += 1;
                p.pending.make_mut().push(other);
            }
        }
        code(validate_state(&state), "state_corrupt");
    }
    // `Record.suppressed` and `internal_origin` validation on both queues.
    let mut sup_ok = fixture();
    sup_ok.records[0].state = WireRecordState::Applied;
    sup_ok.records[0].internal_origin = Some(sanctuary_wire::InternalNoticeOrigin::goal_nudge(
        "goal-1", 1, 0,
    ));
    sup_ok.records[0].suppressed = true;
    validate_state(&sup_ok)?;
    for bad_origin in [
        sanctuary_wire::InternalNoticeOrigin::default(),
        sanctuary_wire::InternalNoticeOrigin {
            kind: "bogus".into(),
            origin_id: "x".into(),
            generation: 1,
            step_index: None,
            invalidated: false,
        },
        sanctuary_wire::InternalNoticeOrigin {
            kind: "goal_nudge".into(),
            origin_id: "goal-1".into(),
            generation: 1,
            step_index: None,
            invalidated: false,
        },
        sanctuary_wire::InternalNoticeOrigin {
            kind: "goal_step".into(),
            origin_id: "goal-1".into(),
            generation: 1,
            step_index: Some(-1),
            invalidated: false,
        },
        sanctuary_wire::InternalNoticeOrigin {
            kind: "goal_step".into(),
            origin_id: "goal-1".into(),
            generation: 1,
            step_index: Some(0),
            invalidated: true,
        },
        sanctuary_wire::InternalNoticeOrigin {
            kind: "reminder".into(),
            origin_id: "rem-1".into(),
            generation: 1,
            step_index: Some(0),
            invalidated: false,
        },
    ] {
        let mut bad_rec = sup_ok.clone();
        bad_rec.records[0].internal_origin = Some(bad_origin.clone());
        code(validate_state(&bad_rec), "state_corrupt");
        let mut bad_iq = fixture();
        bad_iq.pending_interactive = vec![sanctuary_wire::InteractiveQueueItem {
            id: "iq-bad".into(),
            prompt: "p".into(),
            internal_origin: Some(bad_origin),
            ..Default::default()
        }]
        .into();
        code(validate_state(&bad_iq), "state_corrupt");
    }
    // `invalidated = true` is accepted on interactive `goal_nudge` & `reminder`
    // (protected in-flight durability latch) and REJECTED on ALL headless records.
    let mut inv_nudge_origin = sanctuary_wire::InternalNoticeOrigin::goal_nudge("goal-1", 1, 0);
    inv_nudge_origin.invalidated = true;
    let mut iq_invalidated_nudge = fixture();
    iq_invalidated_nudge.pending_interactive = vec![sanctuary_wire::InteractiveQueueItem {
        id: "iq-nudge-inv".into(),
        prompt: "p".into(),
        internal_origin: Some(inv_nudge_origin.clone()),
        ..Default::default()
    }]
    .into();
    validate_state(&iq_invalidated_nudge)?;
    for st in [WireRecordState::Queued, WireRecordState::Applied] {
        let mut bad_headless_nudge = fixture();
        bad_headless_nudge.records[0].state = st;
        bad_headless_nudge.records[0].internal_origin = Some(inv_nudge_origin.clone());
        code(validate_state(&bad_headless_nudge), "state_corrupt");
    }

    // `GoalStatus` pause invariants (`HS-RSHELL-020`): valid active paused chain passes,
    // malformed active/terminal/unpaused pause snapshots fail closed with `state_corrupt`.
    let valid_paused_goal = || sanctuary_wire::GoalStatus {
        spec: sanctuary_wire::GoalSpec {
            id: "goal-p".into(),
            objective: "wait cleanly".into(),
            grace_ms: 500,
            max_nudges: 5,
            ..Default::default()
        },
        steps: vec![sanctuary_wire::GoalStep {
            id: "step-1".into(),
            objective: "wait cleanly".into(),
            state: Some(sanctuary_wire::WireGoalStepState::Active),
            ..Default::default()
        }]
        .into(),
        current_index: 0,
        state: sanctuary_wire::WireGoalState::Active,
        completed: false,
        nudges_sent: 1,
        paused: true,
        paused_at: "2026-12-28T05:00:00Z".into(),
        pause_reason: "waiting on review".into(),
        ..Default::default()
    };
    let mut paused_ok = fixture();
    paused_ok.goal = Some(valid_paused_goal());
    validate_state(&paused_ok)?;

    let bad_goal_cases: [fn(&mut sanctuary_wire::GoalStatus); 18] = [
        |g| g.state = sanctuary_wire::WireGoalState::Exhausted,
        |g| g.state = sanctuary_wire::WireGoalState::Completed,
        |g| g.state = sanctuary_wire::WireGoalState::Satisfied,
        |g| g.state = sanctuary_wire::WireGoalState::Inactive,
        |g| g.completed = true,
        |g| g.steps = Default::default(),
        |g| g.current_index = -1,
        |g| g.current_index = 1,
        |g| g.spec.grace_ms = 0,
        |g| g.spec.max_nudges = 0,
        |g| g.nudges_sent = -1,
        |g| g.nudges_sent = g.spec.max_nudges,
        |g| g.paused_at = String::new(),
        |g| g.paused_at = "not-a-timestamp".into(),
        |g| g.pause_reason = "bad\u{202E}bidi".into(),
        |g| g.pause_reason = " untrimmed ".into(),
        |g| g.pause_reason = "bad\x1bseq".into(),
        |g| g.pause_reason = "r".repeat(sanctuary_wire::MAX_GOAL_PAUSE_REASON_BYTES + 1),
    ];
    for mutate in bad_goal_cases {
        let mut bad_g = valid_paused_goal();
        mutate(&mut bad_g);
        let mut st = fixture();
        st.goal = Some(bad_g);
        code(validate_state(&st), "state_corrupt");
    }
    for bad_unpaused in [
        {
            let mut g = valid_paused_goal();
            g.paused = false;
            g.pause_reason.clear();
            g
        },
        {
            let mut g = valid_paused_goal();
            g.paused = false;
            g.paused_at.clear();
            g
        },
    ] {
        let mut st = fixture();
        st.goal = Some(bad_unpaused);
        code(validate_state(&st), "state_corrupt");
    }
    let mut iq_invalidated_rem = fixture();
    let mut rem_origin = sanctuary_wire::InternalNoticeOrigin::reminder("rem-1", 2);
    rem_origin.invalidated = true;
    iq_invalidated_rem.pending_interactive = vec![sanctuary_wire::InteractiveQueueItem {
        id: "iq-rem-inv".into(),
        prompt: "p".into(),
        internal_origin: Some(rem_origin.clone()),
        ..Default::default()
    }]
    .into();
    validate_state(&iq_invalidated_rem)?;
    // `invalidated = true` is exclusive to protected interactive reminders;
    // headless `records` (Queued or Applied) MUST reject it fail-closed.
    for st in [WireRecordState::Queued, WireRecordState::Applied] {
        let mut bad_headless_inv = fixture();
        bad_headless_inv.records[0].state = st;
        bad_headless_inv.records[0].internal_origin = Some(rem_origin.clone());
        code(validate_state(&bad_headless_inv), "state_corrupt");
    }
    for bad_case in 0..3 {
        let mut bad = sup_ok.clone();
        match bad_case {
            0 => bad.records[0].internal_origin = None,
            1 => bad.records[0].state = WireRecordState::Queued,
            _ => bad.records[0].state = WireRecordState::Unknown,
        }
        code(validate_state(&bad), "state_corrupt");
    }
    Ok(())
}

#[test]
fn scroll_mode_defaults_to_passthrough_and_preserves_explicit_native() -> TestResult {
    let home = tempfile::tempdir()?;
    let mut config = load_global_config(home.path())?;
    assert_eq!(
        config.features.interactive_scroll_mode,
        Some(WireScrollMode::Passthrough)
    );

    config.features.interactive_scroll_mode = None;
    save_global_config(home.path(), &config)?;
    let path = home.path().join("config.json");
    let saved: serde_json::Value = serde_json::from_slice(&fs::read(&path)?)?;
    assert_eq!(saved["features"]["interactive_scroll_mode"], "passthrough");

    for (configured, expected) in [
        (" ", WireScrollMode::Passthrough),
        ("native", WireScrollMode::Native),
    ] {
        let config = serde_json::json!({"features": {"interactive_scroll_mode": configured}});
        put(&path, &serde_json::to_vec(&config)?, 0o644)?;
        assert_eq!(
            load_global_config(home.path())?.features.interactive_scroll_mode,
            Some(expected)
        );
    }
    Ok(())
}

#[test]
fn home_permissions_and_config_normalization() -> TestResult {
    let home = tempfile::tempdir()?;
    fs::set_permissions(home.path(), fs::Permissions::from_mode(0o755))?;
    put(&home.path().join("config.json"), br#"{"default_access":" LoCaL ","max_access":" REMOTE ","features":{"interactive_backend":" TMUX ","interactive_scroll_mode":" Passthrough ","interactive_detach_key":" CTRL-B  CTRL-Q ","interactive_delivery":" WAIT_ONLY "}}"#, 0o644)?;
    let config = load_global_config(home.path())?;
    assert_eq!(
        config.features.interactive_backend,
        Some(WireInteractiveBackend::Tmux)
    );
    assert_eq!(
        config.features.interactive_scroll_mode,
        Some(WireScrollMode::Passthrough)
    );
    assert_eq!(config.features.interactive_detach_key, "ctrl-b ctrl-q");
    assert_eq!(
        config.features.interactive_delivery,
        Some(sanctuary_wire::WireInteractiveDelivery::WaitOnly)
    );
    save_global_config(home.path(), &config)?;
    let mut invalid = config;
    invalid.features.interactive_detach_key = "ctrl-?".into();
    code(
        save_global_config(home.path(), &invalid),
        "invalid_detach_key",
    );
    put(
        &home.path().join("config.json"),
        br#"{"default_access":"bad"}"#,
        0o644,
    )?;
    code(load_global_config(home.path()), "unsupported_access_mode");
    put(&home.path().join("frozen-tmux.json"), b"[]", 0o644)?;
    let ledger = load_frozen_tmux(home.path())?;
    save_frozen_tmux(home.path(), &ledger)?;
    remove_frozen_tmux(home.path())?;
    Ok(())
}

#[test]
fn refused_state_destination_leaves_no_marker() -> TestResult {
    let home = tempfile::tempdir()?;
    fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700))?;
    let store = SessionStore::open(home.path())?;
    put(&home.path().join("state.json"), b"{}", 0o644)?;
    code(store.write(&fixture()), "state_not_private");
    assert!(!home.path().join("state.pending").exists());
    Ok(())
}

// Claim: a legacy compat symlinked Sanctuary home (~/.archon/sanctuary ->
// ~/.curator/session-host, 0700, owned by current euid) succeeds for config
// and frozen-tmux persistence/removal (including chained hops) without
// state_sync_unknown, while non-private targets, dangling/cyclic links, and
// leaf file symlinks inside the target fail closed.
#[test]
fn symlinked_home_resolves_fail_closed_and_protects_leaf_files() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let target = root.join(".curator/session-host");
    fs::create_dir_all(&target)?;
    fs::set_permissions(&target, fs::Permissions::from_mode(0o700))?;
    let archon_parent = root.join(".archon");
    fs::create_dir_all(&archon_parent)?;
    let link = archon_parent.join("sanctuary");
    std::os::unix::fs::symlink(&target, &link)?;

    // Chained 2-hop symlink also resolves safely when all hops/target are private.
    let chain = root.join("chain-link");
    std::os::unix::fs::symlink(&link, &chain)?;

    // Positive: config + frozen-tmux round-trip and removal through symlinked home.
    save_global_config(&link, &default_global_config())?;
    assert_eq!(load_global_config(&chain)?, default_global_config());
    let ledger: GoSlice<StandaloneTmuxFreezeRecord> = vec![StandaloneTmuxFreezeRecord {
        session: "standalone".into(),
        pane_pid: 4242,
        pids: vec![4242, 4243].into(),
        frozen_at: "2026-12-05T13:00:00Z".into(),
        reason: "vpn".into(),
    }]
    .into();
    save_frozen_tmux(&link, &ledger)?;
    assert_eq!(load_frozen_tmux(&chain)?, ledger);
    assert_eq!(
        fs::symlink_metadata(target.join("frozen-tmux.json"))?
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    remove_frozen_tmux(&link)?;
    assert!(load_frozen_tmux(&link)?.is_empty());
    assert!(!target.join("frozen-tmux.json").exists());

    // Negative: leaf symlink inside valid 0700 symlinked home is refused on load/save/remove.
    let decoy = root.join("decoy.json");
    fs::write(&decoy, b"[]")?;
    std::os::unix::fs::symlink(&decoy, target.join("frozen-tmux.json"))?;
    code(load_frozen_tmux(&link), "state_not_private");
    code(save_frozen_tmux(&link, &ledger), "state_not_private");
    code(remove_frozen_tmux(&link), "state_not_private");
    assert!(decoy.exists(), "leaf symlink target must never be unlinked");
    fs::remove_file(target.join("frozen-tmux.json"))?;

    // Negative: symlinked home whose target is not 0700 fails closed, including
    // when invoked with a trailing slash (`link/`).
    fs::set_permissions(&target, fs::Permissions::from_mode(0o755))?;
    let link_with_slash = std::path::PathBuf::from(format!("{}/", link.display()));
    code(save_frozen_tmux(&link, &ledger), "state_directory_not_private");
    code(save_frozen_tmux(&link_with_slash, &ledger), "state_directory_not_private");
    code(load_frozen_tmux(&link), "state_directory_not_private");
    code(load_frozen_tmux(&link_with_slash), "state_directory_not_private");
    code(remove_frozen_tmux(&link), "state_directory_not_private");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o700))?;

    // Positive: relative symlink target (`../.curator/session-host`) and 8-hop chain succeed.
    let rel_link = archon_parent.join("rel-sanctuary");
    std::os::unix::fs::symlink(Path::new("../.curator/session-host"), &rel_link)?;
    save_frozen_tmux(&rel_link, &ledger)?;
    assert_eq!(load_frozen_tmux(&rel_link)?, ledger);
    remove_frozen_tmux(&rel_link)?;

    let mut hop = target.clone();
    for i in 1..=8 {
        let next = root.join(format!("hop-{i}"));
        std::os::unix::fs::symlink(&hop, &next)?;
        hop = next;
    }
    save_frozen_tmux(&hop, &ledger)?;
    remove_frozen_tmux(&hop)?;
    // Negative: 9-hop symlink chain exceeds MAX_SYMLINK_HOPS and fails closed.
    let hop9 = root.join("hop-9");
    std::os::unix::fs::symlink(&hop, &hop9)?;
    code(save_frozen_tmux(&hop9, &ledger), "state_directory_not_private");

    // Negative: dangling symlink and cyclic symlink loop fail closed.
    let dangling = root.join("dangling");
    std::os::unix::fs::symlink(root.join("does-not-exist"), &dangling)?;
    code(save_frozen_tmux(&dangling, &ledger), "state_directory_not_private");
    let loop_a = root.join("loop-a");
    let loop_b = root.join("loop-b");
    std::os::unix::fs::symlink(&loop_b, &loop_a)?;
    std::os::unix::fs::symlink(&loop_a, &loop_b)?;
    code(save_frozen_tmux(&loop_a, &ledger), "state_directory_not_private");
    Ok(())
}

#[test]
fn config_rejects_duplicates_before_overlay_and_retains_null_defaults() -> TestResult {
    let home = tempfile::tempdir()?;
    let path = home.path().join("config.json");
    for raw in [
        r#"{"default_access":"local","default_access":null}"#,
        r#"{"features":{"reminders":false,"rem\u0069nders":true}}"#,
        r#"{"features":null,"features":{}}"#,
    ] {
        put(&path, raw.as_bytes(), 0o600)?;
        code(load_global_config(home.path()), "state_corrupt");
    }
    put(&path, br#"{"default_access":null,"features":{"reminders":null,"external_prompt":false,"interactive_backend":" TMUX "}}"#, 0o600)?;
    let mut expected = default_global_config();
    expected.features.external_prompt = false;
    expected.features.interactive_backend = Some(WireInteractiveBackend::Tmux);
    assert_eq!(load_global_config(home.path())?, expected);
    Ok(())
}

#[test]
fn session_leaves_and_directory_are_private_even_after_open() -> TestResult {
    let root = tempfile::tempdir()?;
    let dir = root.path().join("session");
    let store = SessionStore::open(&dir)?;
    let link = root.path().join("link");
    symlink(&dir, &link)?;
    let slashed = format!("{}///", link.display());
    code(SessionStore::open(&slashed), "state_directory_not_private");
    code(is_lock_held(&slashed), "state_directory_not_private");
    store.write(&fixture())?;
    let state = dir.join("state.json");
    let alias = root.path().join("alias");
    fs::hard_link(&state, &alias)?;
    code(store.read(), "state_not_private");
    code(store.write(&fixture()), "state_not_private");
    code(store.reset(), "state_not_private");
    assert!(!dir.join("state.pending").exists());
    fs::remove_file(&alias)?;
    fs::set_permissions(&state, fs::Permissions::from_mode(0o644))?;
    code(store.write(&fixture()), "state_not_private");
    fs::set_permissions(&state, fs::Permissions::from_mode(0o600))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
    code(store.read(), "state_directory_not_private");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    fs::hard_link(dir.join("host.lock"), alias)?;
    code(is_lock_held(&dir), "invalid_state_lock");
    Ok(())
}

#[test]
fn abandoned_start_and_reset_reuse_locked_inode_and_pinned_directory() -> TestResult {
    use std::os::unix::fs::MetadataExt;
    let root = tempfile::tempdir()?;
    let dir = root.path().join("session");
    drop(SessionStore::open(&dir)?);
    let inode = fs::metadata(dir.join("host.lock"))?.ino();
    let store = SessionStore::open(&dir)?;
    assert_eq!(store.read()?, None);
    store.write(&fixture())?;
    store.reset()?;
    assert!(is_lock_held(&dir)?);
    assert_eq!(fs::metadata(dir.join("host.lock"))?.ino(), inode);
    assert_eq!(store.read()?, None);
    let moved = root.path().join("original");
    fs::rename(&dir, &moved)?;
    fs::create_dir(&dir)?;
    store.write(&fixture())?;
    assert!(!dir.join("state.json").exists());
    assert_eq!(store.read()?, Some(fixture()));
    drop(store);
    fs::remove_file(moved.join("state.json"))?;
    code(SessionStore::open(&moved)?.read(), "state_missing");
    Ok(())
}

#[test]
fn execution_and_socket_boundaries_leave_unused_paths_alone() -> TestResult {
    for execution in ["", ".", "..", "a/b", "/tmp", "a b"] {
        assert!(ExecutionId::parse(execution).is_err());
        assert!(ExecutionId::try_from(execution.to_owned()).is_err());
        code(validate_state(&State { execution: execution.into(), ..fixture() }), "state_corrupt");
    }
    let home = format!("/{}", "a".repeat(101));
    let paths = resolve_session_paths(Some(Path::new(&home)), "", None, None, None)?;
    assert!(paths.session_dir.ends_with("sessions/default"));
    code(SocketPath::parse(&paths.host_socket), "invalid_socket_path");
    code(SocketPath::parse(Path::new("/a\0b")), "invalid_socket_path");
    assert!(SocketPath::parse(Path::new(&format!("/{}", "a".repeat(99)))).is_ok());
    Ok(())
}

#[test]
fn legacy_omitted_phase_at_64k_capacity_round_trips_without_expansion() -> TestResult {
    use sanctuary_wire::{PendingPtySubmit, PendingPtySubmitItem, PendingSubmitPhase};

    let temporary = tempfile::tempdir()?;
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700))?;
    let store = SessionStore::open(temporary.path())?;
    let mut base = fixture();
    base.pending_pty_submits = vec![PendingPtySubmit {
        token: 7,
        items: vec![PendingPtySubmitItem {
            id: "legacy-1".into(),
            rev: 1,
            created_at: "2026-12-12T00:00:00Z".into(),
            prompt_digest: "aa".repeat(32),
        }],
        created_at: "2026-12-12T00:00:00Z".into(),
        phase: PendingSubmitPhase::LegacyOmitted,
    }];
    // Pad an interactive item so the pretty-printed snapshot sits right at
    // MAX_FRAME_BYTES (65,536 bytes). Adding `"phase": "submit"` would blow
    // the budget by > 16 bytes; preserving `LegacyOmitted` must stay exact.
    base.pending_interactive = vec![InteractiveQueueItem {
        id: "legacy-1".into(),
        prompt: String::new(),
        ..InteractiveQueueItem::default()
    }]
    .into();
    let baseline = to_go_json_pretty(&base)?.len() + 1;
    assert!(baseline < MAX_FRAME_BYTES);
    let pad = MAX_FRAME_BYTES - baseline;
    base.pending_interactive.make_mut()[0].prompt = "x".repeat(pad);
    let raw_len = to_go_json_pretty(&base)?.len() + 1;
    assert_eq!(raw_len, MAX_FRAME_BYTES);
    assert!(!to_go_json_pretty(&base)?.contains("\"phase\""));

    store.write(&base)?;
    let loaded = store.read()?.ok_or("missing state")?;
    assert_eq!(loaded.pending_pty_submits[0].phase, PendingSubmitPhase::LegacyOmitted);
    assert!(loaded.pending_pty_submits[0].phase.is_submit_uncertain());
    store.write(&loaded)?;
    assert_eq!(fs::read(temporary.path().join("state.json"))?.len(), MAX_FRAME_BYTES);
    Ok(())
}

#[test]
fn first_start_atomic_lock_publishes_uninitialized_without_empty_window() -> TestResult {
    use std::os::unix::fs::MetadataExt;

    let root = tempfile::tempdir()?;
    let dir = root.path().join("atomic-first");
    let store = SessionStore::open(&dir)?;
    let lock_path = dir.join("host.lock");
    let meta = fs::metadata(&lock_path)?;
    assert_eq!(meta.nlink(), 1);
    assert_eq!(meta.mode() & 0o7777, 0o600);
    assert_eq!(fs::read(&lock_path)?, b"uninitialized\n");
    // No lingering temp init files remain in the state directory.
    for entry in fs::read_dir(&dir)? {
        let name = entry?.file_name();
        assert!(
            !name.to_string_lossy().starts_with(".host.lock.init"),
            "stale lock init file remained: {name:?}"
        );
    }
    assert_eq!(store.read()?, None);
    store.write(&fixture())?;
    drop(store);
    fs::remove_file(dir.join("state.json"))?;
    code(SessionStore::open(&dir)?.read(), "state_missing");
    Ok(())
}

#[test]
fn interrupted_lock_publication_recovers_while_foreign_hardlink_fails_closed() -> TestResult {
    use std::os::unix::fs::MetadataExt;

    // 1. Crash after `linkat` and before `unlink(".host.lock.init")`: both
    //    `host.lock` and `.host.lock.init` reference the same inode (`nlink == 2`).
    let root = tempfile::tempdir()?;
    let dir = root.path().join("crash-after-link");
    fs::create_dir(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    let lock_path = dir.join("host.lock");
    let init_path = dir.join(".host.lock.init");
    put(&init_path, b"uninitialized\n", 0o600)?;
    fs::hard_link(&init_path, &lock_path)?;
    assert_eq!(fs::metadata(&lock_path)?.nlink(), 2);
    assert!(!sanctuary_store::is_lock_held(&dir)?);

    let store = SessionStore::open(&dir)?;
    assert!(!init_path.exists(), "recovery must unlink .host.lock.init");
    assert_eq!(fs::metadata(&lock_path)?.nlink(), 1);
    assert_eq!(store.read()?, None);
    drop(store);

    // 2. Crash before `linkat`: only `.host.lock.init` exists (empty).
    let dir_pre = root.path().join("crash-before-link");
    fs::create_dir(&dir_pre)?;
    fs::set_permissions(&dir_pre, fs::Permissions::from_mode(0o700))?;
    put(&dir_pre.join(".host.lock.init"), b"", 0o600)?;
    let store_pre = SessionStore::open(&dir_pre)?;
    assert!(!dir_pre.join(".host.lock.init").exists());
    assert_eq!(fs::metadata(dir_pre.join("host.lock"))?.nlink(), 1);
    assert_eq!(fs::read(dir_pre.join("host.lock"))?, b"uninitialized\n");
    assert_eq!(store_pre.read()?, None);
    drop(store_pre);

    // 3. Foreign hardlink (`evil.link` -> `host.lock`, `nlink == 2`) must still fail closed.
    let dir_foreign = root.path().join("foreign-hardlink");
    let store_f = SessionStore::open(&dir_foreign)?;
    drop(store_f);
    fs::hard_link(dir_foreign.join("host.lock"), dir_foreign.join("evil.link"))?;
    assert_eq!(fs::metadata(dir_foreign.join("host.lock"))?.nlink(), 2);
    code(SessionStore::open(&dir_foreign), "invalid_state_lock");
    code(sanctuary_store::is_lock_held(&dir_foreign), "invalid_state_lock");

    // 4. Foreign hardlink on `.host.lock.init` with no `host.lock` (`nlink == 2`)
    //    must fail closed WITHOUT truncating or mutating the shared inode.
    let dir_init_foreign = root.path().join("init-foreign-hardlink");
    fs::create_dir(&dir_init_foreign)?;
    fs::set_permissions(&dir_init_foreign, fs::Permissions::from_mode(0o700))?;
    let victim = dir_init_foreign.join("foreign.dat");
    put(&victim, b"do-not-truncate\n", 0o600)?;
    fs::hard_link(&victim, dir_init_foreign.join(".host.lock.init"))?;
    code(SessionStore::open(&dir_init_foreign), "invalid_state_lock");
    assert_eq!(fs::read(&victim)?, b"do-not-truncate\n");
    assert!(!dir_init_foreign.join("host.lock").exists());
    Ok(())
}

// Claim (DIR-253 F-08, F-07): validate_state enforces the Lean ValidGuard
// invariant (`frozen => pre_freeze_fence.is_some()` and
// `frozen && fence == Unknown => pre_freeze_fence == Unknown`) and refuses
// tampered `tmux_session` names in both `State` and `WakeHook`.
#[test]
fn validate_state_enforces_valid_guard_and_tmux_session_names() -> TestResult {
    let base = fixture();

    // F-08 negative controls: tampered frozen guard states MUST fail closed.
    let mut missing_saved = base.clone();
    missing_saved.frozen = true;
    missing_saved.fence = Some(WireFence::Open);
    missing_saved.pre_freeze_fence = None;
    code(validate_state(&missing_saved), "state_corrupt");

    let mut unknown_reopen_open = base.clone();
    unknown_reopen_open.frozen = true;
    unknown_reopen_open.fence = Some(WireFence::Unknown);
    unknown_reopen_open.pre_freeze_fence = Some(WireFence::Open);
    code(validate_state(&unknown_reopen_open), "state_corrupt");

    let mut unknown_reopen_held = base.clone();
    unknown_reopen_held.frozen = true;
    unknown_reopen_held.fence = Some(WireFence::Unknown);
    unknown_reopen_held.pre_freeze_fence = Some(WireFence::Held);
    code(validate_state(&unknown_reopen_held), "state_corrupt");

    // F-08 positive controls: valid frozen states pass.
    for (fence, saved) in [
        (WireFence::Open, WireFence::Open),
        (WireFence::Held, WireFence::Held),
        (WireFence::Held, WireFence::Open),
        (WireFence::Unknown, WireFence::Unknown),
    ] {
        let mut valid = base.clone();
        valid.frozen = true;
        valid.fence = Some(fence);
        valid.pre_freeze_fence = Some(saved);
        validate_state(&valid)?;
    }

    // F-07 negative controls: injected tmux_session strings fail closed.
    let mut bad_state_tmux = base.clone();
    bad_state_tmux.tmux_session = "seat; run-shell id".into();
    code(validate_state(&bad_state_tmux), "state_corrupt");

    let mut bad_hook_tmux = base.clone();
    bad_hook_tmux.wake_hooks = vec![sanctuary_wire::WakeHook {
        id: "h1".into(),
        events: vec!["goal_step".into()].into(),
        tmux_session: "bad session\nrun-shell id".into(),
        ..Default::default()
    }]
    .into();
    code(validate_state(&bad_hook_tmux), "state_corrupt");

    // F-07 positive control: valid tmux_session names pass.
    let mut ok_tmux = base.clone();
    ok_tmux.tmux_session = "sanctuary-seat_1".into();
    ok_tmux.wake_hooks = vec![sanctuary_wire::WakeHook {
        id: "h1".into(),
        events: vec!["goal_step".into()].into(),
        tmux_session: "supervisor_pane-1".into(),
        ..Default::default()
    }]
    .into();
    validate_state(&ok_tmux)?;

    // P1-6 upgrade compatibility: legacy pre-hardening `sanctuary-<execution>`
    // for valid execution IDs (`team.one`, `team+one`, `team@one`, `team:one`)
    // passes `validate_state` so restart can reconcile and migrate them, while
    // mismatched or injected names still fail closed with `state_corrupt`.
    for legacy_exec in ["team.one", "team+one", "team@one", "team:one"] {
        let mut legacy = base.clone();
        legacy.execution = legacy_exec.into();
        legacy.tmux_session = format!("sanctuary-{legacy_exec}");
        validate_state(&legacy)?;
    }

    // Maximum-length (128-byte) dotted execution ID -> 138-byte legacy name passes.
    let long_exec = format!("{}.z", "a".repeat(126));
    assert_eq!(long_exec.len(), 128);
    let mut legacy_max = base.clone();
    legacy_max.execution = long_exec.clone();
    legacy_max.tmux_session = format!("sanctuary-{long_exec}");
    assert_eq!(legacy_max.tmux_session.len(), 138);
    validate_state(&legacy_max)?;

    let mut mismatched_dotted = base.clone();
    mismatched_dotted.execution = "team.one".into();
    mismatched_dotted.tmux_session = "sanctuary-other.one".into();
    code(validate_state(&mismatched_dotted), "state_corrupt");

    let mut injected_dotted = base;
    injected_dotted.execution = "team.one".into();
    injected_dotted.tmux_session = "sanctuary-team.one; run-shell id".into();
    code(validate_state(&injected_dotted), "state_corrupt");
    Ok(())
}

// Claim (SPEC-013 ACP-V01): validate_state enforces `acp_session_id` bounds
// and `acp_inflight` referential integrity against `pending_interactive`,
// permitting post-recovery `acp_inflight.acp_session_id != state.acp_session_id`.
#[test]
fn validate_state_enforces_acp_session_id_and_inflight_referential_integrity() -> TestResult {
    let base = fixture();

    // Invalid acp_session_id -> state_corrupt
    let mut bad_sid = base.clone();
    bad_sid.acp_session_id = "sess\x1b[31m".into();
    code(validate_state(&bad_sid), "state_corrupt");
    let mut long_sid = base.clone();
    long_sid.acp_session_id = "s".repeat(sanctuary_wire::MAX_ACP_SESSION_ID_BYTES + 1);
    code(validate_state(&long_sid), "state_corrupt");

    // Valid acp_session_id + valid referential acp_inflight (including post-fallback
    // session ID mismatch) -> Ok
    let mut ok = base.clone();
    ok.acp_session_id = "sess_new_2".into();
    ok.pending_interactive = vec![sanctuary_wire::InteractiveQueueItem {
        id: "iq-1".into(),
        source: "enqueue".into(),
        prompt: "hello".into(),
        created_at: "2026-12-26T00:00:00Z".into(),
        rev: 3,
        ..Default::default()
    }]
    .into();
    ok.acp_inflight = Some(sanctuary_wire::AcpInflightTurn {
        item_id: "iq-1".into(),
        item_rev: 3,
        source: "enqueue".into(),
        acp_session_id: "sess_old_1".into(),
        rpc_id: 9,
        started_at: "2026-12-26T00:00:00Z".into(),
    });
    validate_state(&ok)?;

    // Negative: missing queue item -> state_corrupt
    let mut missing = ok.clone();
    missing.pending_interactive = Default::default();
    code(validate_state(&missing), "state_corrupt");

    // Negative: mismatched revision -> state_corrupt
    let mut wrong_rev = ok.clone();
    if let Some(t) = wrong_rev.acp_inflight.as_mut() {
        t.item_rev = 4;
    }
    code(validate_state(&wrong_rev), "state_corrupt");

    // Negative: rev == 0 -> state_corrupt
    let mut zero_rev = ok.clone();
    if let Some(t) = zero_rev.acp_inflight.as_mut() {
        t.item_rev = 0;
    }
    code(validate_state(&zero_rev), "state_corrupt");

    // Negative: rpc_id == 0 -> state_corrupt
    let mut zero_rpc = ok.clone();
    if let Some(t) = zero_rpc.acp_inflight.as_mut() {
        t.rpc_id = 0;
    }
    code(validate_state(&zero_rpc), "state_corrupt");

    // Negative: source mismatch -> state_corrupt
    let mut wrong_src = ok.clone();
    if let Some(t) = wrong_src.acp_inflight.as_mut() {
        t.source = "human".into();
    }
    code(validate_state(&wrong_src), "state_corrupt");

    // Negative: duplicate matching item in pending_interactive -> state_corrupt
    let mut dup = ok;
    let extra = dup.pending_interactive[0].clone();
    dup.pending_interactive.make_mut().push(extra);
    code(validate_state(&dup), "state_corrupt");
    Ok(())
}

// Claim (P0-1 / P1-2):
// 1. Pre-rename privacy/write failures (`StateNotPrivate` / `StateDirectoryNotPrivate`)
//    clean `state.pending` cleanly instead of stranding a marker.
// 2. Durable `mark_custody_unresolved` persists `custody.unresolved` and refuses
//    `SessionStore::open` even after the original `SessionStore` handle is dropped!
#[test]
fn pre_rename_failure_cleans_pending_and_custody_interlock_survives_drop() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let state_dir = tmp.path().join("seat-custody");
    let store = SessionStore::open(&state_dir)?;
    let state = fixture();
    store.write(&state)?;

    // Widen `state.json` permissions to 0644 -> pre-rename check fails with
    // `StateNotPrivate` and MUST NOT leave a stranded `state.pending`!
    fs::set_permissions(state_dir.join("state.json"), fs::Permissions::from_mode(0o644))?;
    code(store.write(&state), "state_not_private");
    assert!(
        !state_dir.join("state.pending").exists(),
        "pre-rename StateNotPrivate must not strand state.pending"
    );
    // Restore 0600 -> subsequent write succeeds cleanly!
    fs::set_permissions(state_dir.join("state.json"), fs::Permissions::from_mode(0o600))?;
    store.write(&state)?;

    // Persist unresolved custody interlock, DROP original store (releasing flock),
    // and verify a fresh `SessionStore::open` STILL fails closed (`acp_cleanup_failed`)!
    store.mark_custody_unresolved(4242)?;
    assert_eq!(
        fs::metadata(state_dir.join("custody.unresolved"))?
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    drop(store);
    code(SessionStore::open(&state_dir), "acp_cleanup_failed");
    Ok(())
}

#[test]
fn validate_state_enforces_supervisor_and_record_ask_source() -> TestResult {
    let mut valid = fixture();
    assert!(valid.supervisor.is_empty());
    validate_state(&valid)?;

    valid.supervisor = "cto".into();
    validate_state(&valid)?;

    for bad_sup in ["test", " cto", "cto\nInject", "cto\x1b[31m", "a..b", "-cto"] {
        let mut bad = fixture();
        bad.supervisor = bad_sup.into();
        code(validate_state(&bad), "state_corrupt");
    }

    let mut ask_rec_state = fixture();
    let notice = Notice {
        id: "ask-0123456789abcdef0123456789abcdef".into(),
        reference: String::new(),
        prompt: "need review".into(),
        preserve_prompt: true,
        ..Notice::default()
    };
    let digest = sanctuary_wire::digest_notice_mode("", &notice, &ask_rec_state.selection);
    ask_rec_state.sequence = 1;
    ask_rec_state.records = vec![Record {
        notice,
        digest,
        sequence: 1,
        state: WireRecordState::Queued,
        ask_source: "ask".into(),
        ..Record::default()
    }]
    .into();
    validate_state(&ask_rec_state)?;

    ask_rec_state.records.make_mut()[0].ask_source = "ask:guest-a".into();
    validate_state(&ask_rec_state)?;

    for bad_src in ["enqueue", "ask:", "ask:bad\nname", "ask:.."] {
        ask_rec_state.records.make_mut()[0].ask_source = bad_src.into();
        code(validate_state(&ask_rec_state), "state_corrupt");
    }

    // Headless ask record MUST bind canonical correlation ID, preserve_prompt=true,
    // empty reference/coalesce_key, non-urgent/non-interrupt, no internal_origin, !suppressed.
    let valid_ask_rec = {
        let mut s = fixture();
        let n = Notice {
            id: "ask-0123456789abcdef0123456789abcdef".into(),
            reference: String::new(),
            prompt: "canonical headless ask".into(),
            preserve_prompt: true,
            ..Notice::default()
        };
        let d = sanctuary_wire::digest_notice_mode("", &n, &s.selection);
        s.sequence = 1;
        s.records = vec![Record {
            notice: n,
            digest: d,
            sequence: 1,
            state: WireRecordState::Queued,
            ask_source: "ask".into(),
            ..Record::default()
        }]
        .into();
        s
    };
    validate_state(&valid_ask_rec)?;
    // Bad correlation ID with ask_source -> StateCorrupt.
    {
        let mut bad = valid_ask_rec.clone();
        bad.records.make_mut()[0].notice.id = "not-ask-id".into();
        let r = &mut bad.records.make_mut()[0];
        r.digest = sanctuary_wire::digest_notice_mode("", &r.notice, &bad.selection);
        code(validate_state(&bad), "state_corrupt");
    }
    // Urgent flag or missing preserve_prompt or non-empty reference on ask record -> StateCorrupt.
    {
        let mut bad = valid_ask_rec.clone();
        bad.records.make_mut()[0].notice.urgent = true;
        let r = &mut bad.records.make_mut()[0];
        r.digest = sanctuary_wire::digest_notice_mode("", &r.notice, &bad.selection);
        code(validate_state(&bad), "state_corrupt");
    }
    {
        let mut bad = valid_ask_rec.clone();
        bad.records.make_mut()[0].notice.preserve_prompt = false;
        let r = &mut bad.records.make_mut()[0];
        r.digest = sanctuary_wire::digest_notice_mode("", &r.notice, &bad.selection);
        code(validate_state(&bad), "state_corrupt");
    }
    {
        let mut bad = valid_ask_rec.clone();
        bad.records.make_mut()[0].notice.reference = "ref".into();
        let r = &mut bad.records.make_mut()[0];
        r.digest = sanctuary_wire::digest_notice_mode("", &r.notice, &bad.selection);
        code(validate_state(&bad), "state_corrupt");
    }
    // Whitespace-only prompt on attributed headless ask record -> StateCorrupt.
    {
        let mut bad = valid_ask_rec.clone();
        bad.records.make_mut()[0].notice.prompt = "   \t\n ".into();
        let r = &mut bad.records.make_mut()[0];
        r.digest = sanctuary_wire::digest_notice_mode("", &r.notice, &bad.selection);
        code(validate_state(&bad), "state_corrupt");
    }

    // Interactive ask items MUST enforce validate_ask_source, canonical correlation ID,
    // non-urgent/non-interrupt, zero coalesce/origin/attachments, and 0 < rev <= item_rev_seq.
    let valid_interactive_ask = {
        let mut s = fixture();
        s.item_rev_seq = 5;
        s.pending_interactive = vec![InteractiveQueueItem {
            id: "ask-0123456789abcdef0123456789abcdef".into(),
            source: "ask".into(),
            prompt: "interactive ask".into(),
            rev: 5,
            ..InteractiveQueueItem::default()
        }]
        .into();
        s
    };
    validate_state(&valid_interactive_ask)?;
    for mutator in [
        Box::new(|s: &mut State| s.pending_interactive.make_mut()[0].source = "ask:".into())
            as Box<dyn Fn(&mut State)>,
        Box::new(|s: &mut State| s.pending_interactive.make_mut()[0].source = "ask:bad\n!".into()),
        Box::new(|s: &mut State| s.pending_interactive.make_mut()[0].id = "iq-1".into()),
        Box::new(|s: &mut State| s.pending_interactive.make_mut()[0].urgent = true),
        Box::new(|s: &mut State| s.pending_interactive.make_mut()[0].interrupt = true),
        Box::new(|s: &mut State| s.pending_interactive.make_mut()[0].coalesce_key = "k".into()),
        Box::new(|s: &mut State| s.pending_interactive.make_mut()[0].rev = 0),
        Box::new(|s: &mut State| s.pending_interactive.make_mut()[0].rev = 6),
        Box::new(|s: &mut State| s.pending_interactive.make_mut()[0].prompt = "   ".into()),
    ] {
        let mut bad = valid_interactive_ask.clone();
        mutator(&mut bad);
        code(validate_state(&bad), "state_corrupt");
    }
    Ok(())
}
