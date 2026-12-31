//! Executable conformance gate for `HS-RSHELL-009`: isolated `/tmp` live
//! cross-process Rust + legacy Go state.json compatibility (`SHELL-V10`, plus
//! optional cross-engine Go<->Rust interop when `SANCTUARY_GO_BIN` is set),
//! full live suite execution under `SANCTUARY_REQUIRE_LIVE=1`, per-vector
//! `[backend=live]`/`[backend=mock]` output validation, and fail-closed refusal
//! when live binaries are missing, empty, non-executable, identical, or skips
//! occur without `--allow-skip`.

use sanctuary_conformance::{
    harness::{distinct_binaries, executable, require_live},
    live::Fixture,
};
use std::path::{Path, PathBuf};
use std::process::Command;

fn is_workspace_root(dir: &Path) -> bool {
    dir.join("Cargo.toml").is_file() && dir.join("crates/sanctuary-cli/Cargo.toml").is_file()
}

fn workspace_root() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let manifest = std::env::var_os("CARGO_MANIFEST_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    if is_workspace_root(&manifest) {
        return Ok(manifest);
    }
    let root = manifest
        .parent()
        .and_then(|p| p.parent())
        .ok_or("cannot derive workspace root from CARGO_MANIFEST_DIR")?
        .to_path_buf();
    if is_workspace_root(&root) {
        return Ok(root);
    }
    Err(format!(
        "workspace root markers (Cargo.toml + crates/sanctuary-cli/Cargo.toml) not found under {}",
        root.display()
    )
    .into())
}

fn resolve_rust_binary(tmp_dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Some(p) = std::env::var_os("SANCTUARY_RUST_BIN") {
        if p.is_empty() {
            return Err("explicit SANCTUARY_RUST_BIN must not be empty".into());
        }
        let path = PathBuf::from(p);
        if executable(Some(&path)) {
            return Ok(path);
        }
        return Err(format!(
            "explicit SANCTUARY_RUST_BIN is not an existing executable file: {}",
            path.display()
        )
        .into());
    }
    let conf_bin = PathBuf::from(env!("CARGO_BIN_EXE_sanctuary-conformance"));
    let dir = conf_bin
        .parent()
        .ok_or("conformance binary has no parent directory")?;
    let root = workspace_root()?;
    let cargo = std::env::var_os("CARGO")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cargo"));
    // Prefer the sibling `curator-host` freshly prebuilt in the same profile
    // directory (guaranteed by `proof-tree` `prebuild_bins_crates` and
    // workspace `nextest`), snapshotting it to an invocation-private copy under
    // `tmp_dir` so no concurrent writer can swap it and without invoking a
    // nested `cargo build` (avoiding `.cargo-lock` contention and cold >60s
    // libtest rebuilds). Fall back to an isolated `tmp_dir/rust-target` build
    // only when invoked standalone without a prebuilt sibling.
    let sibling = dir.join("curator-host");
    if sibling.is_file() {
        let isolated_bin = tmp_dir.join("curator-host-live");
        std::fs::copy(&sibling, &isolated_bin)?;
        return Ok(isolated_bin);
    }
    let isolated_target = tmp_dir.join("rust-target");
    let mut cmd = Command::new(cargo);
    cmd.args([
        "build",
        "--locked",
        "--package",
        "sanctuary-cli",
        "--bin",
        "curator-host",
        "--message-format=json-render-diagnostics",
    ])
    .arg("--target-dir")
    .arg(&isolated_target)
    .env("CARGO_INCREMENTAL", "0")
    .env("CARGO_PROFILE_DEV_DEBUG", "0")
    .current_dir(&root);
    if std::env::var_os("NEXTEST").is_some() {
        cmd.args(["-j", "4"]);
    }
    if dir.file_name().and_then(|s| s.to_str()) == Some("release") {
        cmd.arg("--release");
    }
    let build = cmd.output()?;
    if !build.status.success() {
        return Err(format!(
            "failed to build curator-host binary: stdout={} stderr={}",
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr)
        )
        .into());
    }
    let stdout = String::from_utf8(build.stdout)?;
    let mut built: Option<PathBuf> = None;
    for line in stdout.lines() {
        if !line.starts_with('{') {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let is_target_bin = msg.get("reason").and_then(|v| v.as_str()) == Some("compiler-artifact")
            && msg.pointer("/target/name").and_then(|v| v.as_str()) == Some("curator-host")
            && msg
                .pointer("/target/kind")
                .and_then(|v| v.as_array())
                .is_some_and(|kinds| kinds.iter().any(|k| k.as_str() == Some("bin")));
        if is_target_bin
            && let Some(exe) = msg.get("executable").and_then(|v| v.as_str())
        {
            built = Some(PathBuf::from(exe));
        }
    }
    let path = built.ok_or("cargo did not report a built curator-host executable artifact")?;
    if path.is_file() {
        let isolated_bin = tmp_dir.join("curator-host-live");
        std::fs::copy(&path, &isolated_bin)?;
        return Ok(isolated_bin);
    }
    Err(format!(
        "cargo reported curator-host executable missing on disk: {}",
        path.display()
    )
    .into())
}

fn resolve_optional_go_binary() -> Result<Option<PathBuf>, Box<dyn std::error::Error>> {
    match std::env::var_os("SANCTUARY_GO_BIN") {
        None => Ok(None),
        Some(p) if p.is_empty() => Err("explicit SANCTUARY_GO_BIN must not be empty".into()),
        Some(p) => {
            let path = PathBuf::from(p);
            if executable(Some(&path)) {
                Ok(Some(path))
            } else {
                Err(format!(
                    "explicit SANCTUARY_GO_BIN is not an existing executable file: {}",
                    path.display()
                )
                .into())
            }
        }
    }
}

#[test]
fn hs_rshell_009_isolated_tmp_live_interop_and_missing_binary_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::Builder::new()
        .prefix("hs-rshell-009-")
        .tempdir_in("/tmp")?;
    let rust_bin = resolve_rust_binary(tmp.path())?;
    let go_bin = resolve_optional_go_binary()?;
    let rust_copy = tmp.path().join("curator-host-copy");
    std::fs::copy(&rust_bin, &rust_copy)?;
    let nonexec = tmp.path().join("non-executable-file");
    std::fs::write(&nonexec, b"not executable")?;

    // 1. Fail-closed refusal when required or explicitly supplied binaries are
    // missing, non-executable, or identical.
    let missing = PathBuf::from("/tmp/nonexistent-sanctuary-binary-hs-rshell-009");
    assert!(
        require_live(true, None, Some(&missing)).is_err(),
        "require_live must fail closed when Rust binary is missing"
    );
    assert!(
        require_live(true, Some(&missing), Some(&rust_bin)).is_err(),
        "require_live must fail closed when explicit Go binary is missing"
    );
    assert!(
        require_live(true, None, Some(&nonexec)).is_err(),
        "require_live must fail closed when Rust binary is non-executable"
    );
    assert!(
        require_live(true, Some(&nonexec), Some(&rust_bin)).is_err(),
        "require_live must fail closed when explicit Go binary is non-executable"
    );
    assert!(
        require_live(true, None, None).is_err(),
        "require_live must fail closed when no live binaries are supplied"
    );
    assert!(
        distinct_binaries(Some(&rust_bin), Some(&rust_bin)).is_err(),
        "distinct_binaries must refuse identical path"
    );
    assert!(
        distinct_binaries(Some(&rust_bin), Some(&rust_copy)).is_err(),
        "distinct_binaries must refuse identical SHA-256 content"
    );

    // 2. Fixture session homes are strictly isolated under /tmp.
    let fixture = Fixture::new()?;
    let (state, sock) = fixture.paths("hs-rshell-009-iso");
    assert!(
        sock.starts_with("/tmp") || sock.starts_with("/private/tmp"),
        "fixture socket escaped /tmp: {}",
        sock.display()
    );
    assert!(
        state.starts_with("/tmp") || state.starts_with("/private/tmp"),
        "fixture state escaped /tmp: {}",
        state.display()
    );

    // 3. Conformance CLI fails closed under SANCTUARY_REQUIRE_LIVE=1 when
    // --rust-bin is omitted/empty/missing or explicit --go-bin is empty/missing,
    // fails closed on invalid explicit paths even with --allow-skip and live
    // mode unset, and fails closed on unpermitted skips without --allow-skip.
    let conf_bin = env!("CARGO_BIN_EXE_sanctuary-conformance");
    for (label, args, live_env) in [
        (
            "require_live without --rust-bin",
            vec!["--suite", "shell"],
            true,
        ),
        (
            "require_live with empty --rust-bin",
            vec!["--suite", "shell", "--rust-bin="],
            true,
        ),
        (
            "require_live with missing --rust-bin",
            vec!["--suite", "shell", "--rust-bin", "/tmp/nonexistent-hs-rshell-009"],
            true,
        ),
        (
            "require_live with empty --go-bin",
            vec!["--suite", "shell", "--go-bin="],
            true,
        ),
        (
            "allow-skip with missing --rust-bin",
            vec![
                "--suite",
                "shell",
                "--allow-skip",
                "--rust-bin",
                "/tmp/nonexistent-hs-rshell-009",
            ],
            false,
        ),
        (
            "allow-skip with missing --go-bin",
            vec![
                "--suite",
                "shell",
                "--allow-skip",
                "--go-bin",
                "/tmp/nonexistent-hs-rshell-009",
            ],
            false,
        ),
        (
            "skips denied without --allow-skip",
            vec!["--suite", "shell"],
            false,
        ),
    ] {
        let mut cmd = Command::new(conf_bin);
        cmd.args(&args);
        if live_env {
            cmd.env("SANCTUARY_REQUIRE_LIVE", "1");
        } else {
            cmd.env_remove("SANCTUARY_REQUIRE_LIVE");
        }
        let out = cmd.output()?;
        assert!(
            !out.status.success(),
            "conformance CLI must fail closed for case '{label}': stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    for (flag, path) in [
        ("--rust-bin", &nonexec),
        ("--go-bin", &nonexec),
    ] {
        let out = Command::new(conf_bin)
            .args(["--suite", "shell", "--allow-skip", flag])
            .arg(path)
            .env_remove("SANCTUARY_REQUIRE_LIVE")
            .output()?;
        assert!(
            !out.status.success(),
            "conformance CLI must fail closed on non-executable {flag} even with --allow-skip"
        );
    }
    for flag in ["--rust-bin", "--go-bin"] {
        let dup = Command::new(conf_bin)
            .args([
                "--suite",
                "shell",
                "--allow-skip",
                flag,
                "/tmp/nonexistent-hs-rshell-009",
                flag,
            ])
            .arg(&rust_bin)
            .env_remove("SANCTUARY_REQUIRE_LIVE")
            .output()?;
        assert!(
            !dup.status.success(),
            "conformance CLI must fail closed on duplicate {flag} even when second occurrence is valid"
        );
    }
    let fail_missing_go_with_rust = Command::new(conf_bin)
        .args(["--suite", "shell", "--rust-bin"])
        .arg(&rust_bin)
        .args(["--go-bin", "/tmp/nonexistent-hs-rshell-009"])
        .env("SANCTUARY_REQUIRE_LIVE", "1")
        .output()?;
    assert!(
        !fail_missing_go_with_rust.status.success(),
        "conformance CLI must fail closed when explicit --go-bin is missing"
    );
    let fail_identical = Command::new(conf_bin)
        .args(["--suite", "shell", "--rust-bin"])
        .arg(&rust_bin)
        .arg("--go-bin")
        .arg(&rust_copy)
        .env("SANCTUARY_REQUIRE_LIVE", "1")
        .output()?;
    assert!(
        !fail_identical.status.success(),
        "conformance CLI must fail closed when --go-bin has identical SHA-256 to --rust-bin"
    );

    // 4. Full live conformance CLI run under `SANCTUARY_REQUIRE_LIVE=1` (zero skips):
    // executes all 39 distinct core+shell vectors including `SHELL-V10` with
    // explicit mode reporting, and verifies EVERY line carries `[backend=live] PASS`.
    let mut live_cmd = Command::new(conf_bin);
    live_cmd
        .args(["--suite", "all", "--rust-bin"])
        .arg(&rust_bin)
        .env("SANCTUARY_REQUIRE_LIVE", "1");
    if let Some(go) = &go_bin {
        live_cmd.arg("--go-bin").arg(go);
    }
    let live_run = live_cmd.output()?;
    assert!(
        live_run.status.success(),
        "full live conformance CLI failed: stdout={} stderr={}",
        String::from_utf8_lossy(&live_run.stdout),
        String::from_utf8_lossy(&live_run.stderr)
    );
    let expected_v10_mode = if go_bin.is_some() {
        "mode=cross_engine_go_rust"
    } else {
        "mode=rust_only_plus_go_fixture"
    };
    let stdout = String::from_utf8(live_run.stdout)?;
    let mut seen_vectors = std::collections::BTreeSet::new();
    let mut saw_live_summary = false;
    let mut saw_v10_mode = false;
    let expected_total = sanctuary_conformance::core_vectors::VECTOR_COUNT + 13;
    let expected_summary =
        format!("SUMMARY [backend=live] passed={expected_total} failed=0 skipped=0");
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("VECTOR ") {
            let id = rest.split_whitespace().next().unwrap_or("");
            assert!(
                line.contains("[backend=live] PASS"),
                "non-live or non-PASS vector line under SANCTUARY_REQUIRE_LIVE=1: {line}"
            );
            assert!(
                !line.contains("[backend=mock]"),
                "unexpected mock backend tag on vector line: {line}"
            );
            if id == "SHELL-V10" {
                assert!(
                    line.contains(expected_v10_mode),
                    "SHELL-V10 missing expected mode '{expected_v10_mode}': {line}"
                );
                saw_v10_mode = true;
            }
            assert!(
                seen_vectors.insert(id.to_owned()),
                "duplicate conformance vector ID reported: {id}"
            );
        } else if line.starts_with("SUMMARY ") {
            assert_eq!(
                line, expected_summary,
                "unexpected summary line under SANCTUARY_REQUIRE_LIVE=1: {line}"
            );
            saw_live_summary = true;
        } else {
            return Err(format!("untagged conformance output line: {line}").into());
        }
    }
    assert_eq!(
        seen_vectors.len(),
        expected_total,
        "expected exact {expected_total} distinct core+shell vectors, saw {}: {stdout}",
        seen_vectors.len()
    );
    for idx in 1..=sanctuary_conformance::core_vectors::VECTOR_COUNT {
        let id = format!("CORE-V{idx:02}");
        assert!(seen_vectors.contains(&id), "missing {id}: {stdout}");
    }
    for idx in 1..=13 {
        let id = format!("SHELL-V{idx:02}");
        assert!(seen_vectors.contains(&id), "missing {id}: {stdout}");
    }
    assert!(saw_v10_mode, "missing SHELL-V10 mode line: {stdout}");
    assert!(saw_live_summary, "missing live SUMMARY line: {stdout}");
    Ok(())
}
