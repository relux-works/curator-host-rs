#![forbid(unsafe_code)]
use std::{path::PathBuf, process::Command};

#[test]
fn live_required_fails_closed_without_binaries() -> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::Builder::new().prefix("scf-").tempdir_in("/tmp")?;
    let output = Command::new(env!("CARGO_BIN_EXE_sanctuary-conformance"))
        .env_clear()
        .env("HOME", root.path())
        .env("TMPDIR", "/tmp")
        .env("SANCTUARY_REQUIRE_LIVE", "1")
        .args(["--suite", "shell"])
        .output()?;
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("PASS"));
    assert!(String::from_utf8_lossy(&output.stderr).contains("mock fallback forbidden"));
    Ok(())
}

#[test]
#[ignore = "requires explicit isolated Rust binary (and optional legacy Go binary)"]
fn full_live_shell_interop() -> anyhow::Result<()> {
    let rust = std::env::var_os("SANCTUARY_RUST_BIN")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("SANCTUARY_RUST_BIN required"))?;
    let go = match std::env::var_os("SANCTUARY_GO_BIN") {
        None => None,
        Some(s) if s.is_empty() => anyhow::bail!("SANCTUARY_GO_BIN must not be empty"),
        Some(s) => Some(PathBuf::from(s)),
    };
    for n in 3..=13 {
        let _ = sanctuary_conformance::live::run_vector(
            &format!("SHELL-V{n:02}"),
            Some(std::path::Path::new(&rust)),
            go.as_deref(),
        )?;
    }
    Ok(())
}

#[test]
fn skips_fail_unless_allowed_and_identical_binaries_fail() -> Result<(), Box<dyn std::error::Error>>
{
    let root = tempfile::Builder::new().prefix("scf-").tempdir_in("/tmp")?;
    let invoke = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sanctuary-conformance"))
            .env_remove("SANCTUARY_REQUIRE_LIVE")
            .args(args)
            .output()
    };
    let skipped = invoke(&["--suite=shell"])?;
    assert!(!skipped.status.success());
    assert!(String::from_utf8_lossy(&skipped.stdout).contains("skipped=11"));
    assert!(invoke(&["--suite=shell", "--allow-skip"])?.status.success());
    let a = root.path().join("a");
    let b = root.path().join("b");
    std::fs::write(&a, b"same")?;
    std::fs::write(&b, b"same")?;
    assert!(sanctuary_conformance::harness::distinct_binaries(Some(&a), Some(&a)).is_err());
    assert!(sanctuary_conformance::harness::distinct_binaries(Some(&a), Some(&b)).is_err());
    std::fs::write(&b, b"different")?;
    assert!(sanctuary_conformance::harness::distinct_binaries(Some(&a), Some(&b)).is_ok());

    // Invalid or empty explicit binary paths MUST fail closed even with --allow-skip.
    let nonexec = root.path().join("plain-file");
    std::fs::write(&nonexec, b"not executable")?;
    let nx = nonexec.to_string_lossy().into_owned();
    let missing = root.path().join("missing-bin").to_string_lossy().into_owned();
    for args in [
        vec!["--suite=shell", "--allow-skip", "--rust-bin="],
        vec!["--suite=shell", "--allow-skip", "--go-bin="],
        vec!["--suite=shell", "--allow-skip", "--rust-bin", &missing],
        vec!["--suite=shell", "--allow-skip", "--rust-bin", &nx],
        vec!["--suite=shell", "--allow-skip", "--go-bin", &missing],
        vec!["--suite=shell", "--allow-skip", "--go-bin", &nx],
        vec![
            "--suite=shell",
            "--allow-skip",
            "--go-bin",
            &missing,
            "--go-bin",
            "/usr/bin/true",
        ],
        vec![
            "--suite=shell",
            "--allow-skip",
            "--rust-bin",
            &missing,
            "--rust-bin",
            "/usr/bin/true",
        ],
    ] {
        let out = invoke(&args)?;
        assert!(
            !out.status.success(),
            "allow-skip must never mask invalid binary path ({args:?})"
        );
    }
    Ok(())
}
