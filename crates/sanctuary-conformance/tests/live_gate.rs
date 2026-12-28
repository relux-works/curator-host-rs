//! Executable conformance gate for `HS-RSHELL-009`: isolated `/tmp` live
//! bidirectional Go<->Rust interop (`SHELL-V10`), full live suite execution
//! under `SANCTUARY_REQUIRE_LIVE=1`, per-vector `[backend=live]`/`[backend=mock]`
//! output validation, and fail-closed refusal when either binary is missing or
//! skips occur without `--allow-skip`.

use sanctuary_conformance::{
    harness::require_live,
    live::Fixture,
};
use std::path::PathBuf;
use std::process::Command;

fn workspace_root() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let manifest = std::env::var_os("CARGO_MANIFEST_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    if manifest.join("go.mod").is_file() {
        return Ok(manifest);
    }
    let root = manifest
        .parent()
        .and_then(|p| p.parent())
        .ok_or("cannot derive workspace root from CARGO_MANIFEST_DIR")?
        .to_path_buf();
    if root.join("go.mod").is_file() {
        return Ok(root);
    }
    Err(format!("go.mod not found under {}", root.display()).into())
}

fn resolve_rust_binary(tmp_dir: &std::path::Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Some(p) = std::env::var_os("SANCTUARY_RUST_BIN").filter(|s| !s.is_empty()) {
        let path = PathBuf::from(p);
        if path.is_file() {
            return Ok(path);
        }
        return Err(format!(
            "explicit SANCTUARY_RUST_BIN does not exist or is not a file: {}",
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

fn resolve_go_bin() -> PathBuf {
    if let Some(path_env) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let cand = dir.join("go");
            if cand.is_file() {
                return cand;
            }
        }
    }
    for fallback in ["/opt/homebrew/bin/go", "/usr/local/go/bin/go", "/usr/local/bin/go"] {
        let p = PathBuf::from(fallback);
        if p.is_file() {
            return p;
        }
    }
    PathBuf::from("go")
}

fn resolve_or_build_go_binary(
    tmp_dir: &std::path::Path,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Some(p) = std::env::var_os("SANCTUARY_GO_BIN").filter(|s| !s.is_empty()) {
        let path = PathBuf::from(p);
        if path.is_file() {
            return Ok(path);
        }
        return Err(format!(
            "explicit SANCTUARY_GO_BIN does not exist or is not a file: {}",
            path.display()
        )
        .into());
    }
    let root = workspace_root()?;
    let out = tmp_dir.join("haligward-sanctuary-go");
    let build = Command::new(resolve_go_bin())
        .args(["build", "-trimpath", "-o"])
        .arg(&out)
        .arg("./cmd/haligward-sanctuary")
        .current_dir(&root)
        .output()?;
    if !build.status.success() {
        return Err(format!(
            "failed to build legacy Go interop binary: stdout={} stderr={}",
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr)
        )
        .into());
    }
    Ok(out)
}

#[test]
fn hs_rshell_009_isolated_tmp_live_interop_and_missing_binary_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::Builder::new()
        .prefix("hs-rshell-009-")
        .tempdir_in("/tmp")?;
    let (rust_bin, go_bin) = std::thread::scope(|scope| {
        let tmp_path = tmp.path();
        let go_handle =
            scope.spawn(move || resolve_or_build_go_binary(tmp_path).map_err(|e| e.to_string()));
        let rust_res = resolve_rust_binary(tmp_path);
        let go_res: Result<PathBuf, Box<dyn std::error::Error>> = match go_handle.join() {
            Ok(Ok(path)) => Ok(path),
            Ok(Err(msg)) => Err(msg.into()),
            Err(_) => Err("go build helper thread panicked".into()),
        };
        (rust_res, go_res)
    });
    let rust_bin = rust_bin?;
    let go_bin = go_bin?;

    // 1. Fail-closed refusal when either required live binary is missing.
    let missing = PathBuf::from("/tmp/nonexistent-sanctuary-binary-hs-rshell-009");
    assert!(
        require_live(true, Some(&go_bin), Some(&missing)).is_err(),
        "require_live must fail closed when Rust binary is missing"
    );
    assert!(
        require_live(true, Some(&missing), Some(&rust_bin)).is_err(),
        "require_live must fail closed when Go binary is missing"
    );
    assert!(
        require_live(true, None, Some(&rust_bin)).is_err(),
        "require_live must fail closed when Go binary is omitted"
    );
    assert!(
        require_live(true, None, None).is_err(),
        "require_live must fail closed when no live binaries are supplied"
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

    // 3. Conformance CLI fails closed under SANCTUARY_REQUIRE_LIVE=1 when either
    // binary is missing AND fails closed on unpermitted skips without --allow-skip.
    let conf_bin = env!("CARGO_BIN_EXE_sanctuary-conformance");
    let fail_missing_go = Command::new(conf_bin)
        .args(["--suite", "shell", "--rust-bin"])
        .arg(&rust_bin)
        .env("SANCTUARY_REQUIRE_LIVE", "1")
        .output()?;
    assert!(
        !fail_missing_go.status.success(),
        "conformance CLI must fail closed when SANCTUARY_REQUIRE_LIVE=1 and Go binary omitted"
    );
    let fail_missing_rust = Command::new(conf_bin)
        .args(["--suite", "shell", "--go-bin"])
        .arg(&go_bin)
        .args(["--rust-bin", "/tmp/nonexistent-hs-rshell-009"])
        .env("SANCTUARY_REQUIRE_LIVE", "1")
        .output()?;
    assert!(
        !fail_missing_rust.status.success(),
        "conformance CLI must fail closed when SANCTUARY_REQUIRE_LIVE=1 and Rust binary missing"
    );
    let skip_denied = Command::new(conf_bin)
        .args(["--suite", "shell"])
        .env_remove("SANCTUARY_REQUIRE_LIVE")
        .output()?;
    assert!(
        !skip_denied.status.success(),
        "conformance CLI must fail closed when skips occur without --allow-skip"
    );

    // 4. Full live conformance CLI run under `SANCTUARY_REQUIRE_LIVE=1` (zero skips):
    // executes all 38 distinct core+shell vectors including bidirectional
    // Go<->Rust `SHELL-V10`, and verifies EVERY line carries `[backend=live] PASS`.
    let live_run = Command::new(conf_bin)
        .args(["--suite", "all", "--rust-bin"])
        .arg(&rust_bin)
        .arg("--go-bin")
        .arg(&go_bin)
        .env("SANCTUARY_REQUIRE_LIVE", "1")
        .output()?;
    assert!(
        live_run.status.success(),
        "full live conformance CLI failed: stdout={} stderr={}",
        String::from_utf8_lossy(&live_run.stdout),
        String::from_utf8_lossy(&live_run.stderr)
    );
    let stdout = String::from_utf8(live_run.stdout)?;
    let mut seen_vectors = std::collections::BTreeSet::new();
    let mut saw_live_summary = false;
    let expected_total = sanctuary_conformance::core_vectors::VECTOR_COUNT + 12;
    let expected_summary = format!("SUMMARY [backend=live] passed={expected_total} failed=0 skipped=0");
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
    for idx in 1..=12 {
        let id = format!("SHELL-V{idx:02}");
        assert!(seen_vectors.contains(&id), "missing {id}: {stdout}");
    }
    assert!(saw_live_summary, "missing live SUMMARY line: {stdout}");
    Ok(())
}
