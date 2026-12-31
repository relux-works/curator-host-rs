#![forbid(unsafe_code)]
use serde_json::Value;
use std::process::Command;

#[test]
fn binary_args_config_and_env_are_isolated() -> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::Builder::new()
        .prefix("scli-")
        .tempdir_in("/tmp")?;
    let invoke = |args: &[&str]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_curator-host"));
        c.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", home.path())
            .env("TMPDIR", "/tmp")
            .args(args)
            .arg("--home")
            .arg(home.path());
        c.output()
    };
    let list = invoke(&["features", "list"])?;
    assert!(list.status.success());
    assert_eq!(serde_json::from_slice::<Value>(&list.stdout)?["code"], "ok");
    assert!(
        invoke(&["features", "set", "interactive_backend", "tmux"])?
            .status
            .success()
    );
    assert_eq!(
        serde_json::from_slice::<Value>(
            &invoke(&["features", "get", "interactive_backend"])?.stdout
        )?["value"],
        "tmux"
    );
    assert_eq!(
        invoke(&["wait", "--format=invalid"])?.status.code(),
        Some(2)
    );
    assert_eq!(invoke(&["doctor", "--bogus"])?.status.code(), Some(2));
    let guide = invoke(&["guide"])?;
    assert!(guide.status.success());
    assert!(String::from_utf8(guide.stdout)?.contains("Tier 1"));
    let list = invoke(&["list"])?;
    assert!(list.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&list.stdout)?,
        serde_json::json!([])
    );
    Ok(())
}

#[test]
fn provider_bridge_executes_literal_argv() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::Builder::new()
        .prefix("scli-")
        .tempdir_in("/tmp")?;
    let provider = root.path().join("provider with spaces");
    std::fs::write(&provider, b"#!/bin/sh\nprintf '%s\\n' \"$@\"\n")?;
    std::fs::set_permissions(&provider, std::fs::Permissions::from_mode(0o700))?;
    let context = serde_json::json!({"executable":provider,"prefix":[],"env":{},"native_release":"literal-$(false)","permission_policy":"yolo"});
    let bridge = root.path().join("sanctuary-provider-bridge");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_curator-host"), &bridge)?;
    std::fs::write(root.path().join("context.json"), context.to_string())?;
    let output = Command::new(&bridge)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", root.path())
        .env("TMPDIR", "/tmp")
        .args([
            "driver",
            "--driver",
            "codex",
            "--config",
            r#"{"Workspace":"/tmp"}"#,
        ])
        .output()?;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout)?;
    let args = stdout.lines().collect::<Vec<_>>();
    assert_eq!(args[0], "driver");
    assert_eq!(
        serde_json::from_str::<Value>(args[4])?["NativeRelease"],
        "literal-$(false)"
    );
    assert_eq!(&args[5..], &["--permission-policy", "yolo"]);
    Ok(())
}

// Regression test for BUG-005 (P0-C): `haligward-sanctuary wait` invoked with
// default `--timeout 0` (unlimited wait, no --timeout flag supplied) must
// connect with a healthy I/O timeout, block waiting, receive an enqueued
// notice, ACK cleanly (emptying pending_interactive), print text, and exit 0.
#[test]
fn cli_wait_default_zero_timeout_delivers_acks_and_exits_zero()
-> Result<(), Box<dyn std::error::Error>> {
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let home = tempfile::Builder::new()
        .prefix("scli-wait-")
        .tempdir_in("/tmp")?;
    let bin = env!("CARGO_BIN_EXE_curator-host");
    let base_cmd = || {
        let mut c = Command::new(bin);
        c.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", home.path())
            .env("TMPDIR", "/tmp")
            .env("HALIGWARD_SANCTUARY_HOME", home.path())
            .env("ARCHON_SANCTUARY_HOME", home.path());
        c
    };

    // Ensure the detached host is stopped even if start or any assertion fails.
    struct StopGuard<'a> {
        bin: &'a str,
        home: &'a std::path::Path,
    }
    impl Drop for StopGuard<'_> {
        fn drop(&mut self) {
            if let Some(h) = self.home.to_str() {
                let _ = Command::new(self.bin)
                    .env_clear()
                    .env("PATH", "/usr/bin:/bin")
                    .env("HOME", self.home)
                    .env("TMPDIR", "/tmp")
                    .args(["stop", "--execution", "wait-cli", "--home", h])
                    .output();
            }
        }
    }
    struct ChildGuard(Option<std::process::Child>);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
    let _host_guard = StopGuard {
        bin,
        home: home.path(),
    };

    let home_str = home.path().to_str().ok_or("utf8 home")?;
    let started = base_cmd()
        .args([
            "start",
            "--execution",
            "wait-cli",
            "--home",
            home_str,
            "--mode",
            "interactive",
            "--interactive-backend",
            "native",
            "--cmd",
            "/bin/sh -c 'sleep 30'",
            "--fresh",
            "--detach",
        ])
        .output()?;
    assert!(
        started.status.success(),
        "start failed: stdout={} stderr={}",
        String::from_utf8_lossy(&started.stdout),
        String::from_utf8_lossy(&started.stderr)
    );

    let mut waiter_guard = ChildGuard(Some(
        base_cmd()
            .args([
                "wait",
                "--execution",
                "wait-cli",
                "--home",
                home_str,
                "--format",
                "text",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    ));

    // Confirm `wait` connected and registered as a live waiter instead of
    // exiting immediately with `host_response_unknown`.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut subscribed = false;
    while Instant::now() < deadline {
        if let Some(waiter) = waiter_guard.0.as_mut()
            && let Some(status) = waiter.try_wait()?
        {
            let child = waiter_guard.0.take().ok_or("missing waiter")?;
            let out = child.wait_with_output()?;
            return Err(format!(
                "wait exited early ({status:?}): stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        let st = base_cmd()
            .args(["status", "--execution", "wait-cli", "--home", home_str])
            .output()?;
        if st.status.success() {
            let v: Value = serde_json::from_slice(&st.stdout)?;
            if v["state"]["wait_subscribers"].as_i64().unwrap_or(0) >= 1 {
                subscribed = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(subscribed, "wait CLI never registered as wait_subscriber");

    let enq = base_cmd()
        .args([
            "enqueue",
            "--execution",
            "wait-cli",
            "--home",
            home_str,
            "--id",
            "p0c-1",
            "--prompt",
            "hello-from-p0c",
        ])
        .output()?;
    assert!(
        enq.status.success(),
        "enqueue failed: {}",
        String::from_utf8_lossy(&enq.stderr)
    );

    let wait_deadline = Instant::now() + Duration::from_secs(10);
    while waiter_guard
        .0
        .as_mut()
        .ok_or("missing waiter")?
        .try_wait()?
        .is_none()
    {
        if Instant::now() >= wait_deadline {
            return Err("wait CLI did not exit after enqueue".into());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let out = waiter_guard
        .0
        .take()
        .ok_or("missing waiter")?
        .wait_with_output()?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "wait failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout)?;
    assert!(
        stdout.contains("hello-from-p0c"),
        "missing delivered prompt in stdout: {stdout:?}"
    );
    assert!(
        out.stderr.is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Verify two-phase ACK cleared pending_interactive on a valid status payload.
    let st = base_cmd()
        .args(["status", "--execution", "wait-cli", "--home", home_str])
        .output()?;
    assert!(st.status.success());
    let v: Value = serde_json::from_slice(&st.stdout)?;
    assert_eq!(v["code"], "ok", "unexpected status response: {v}");
    let state = v["state"].as_object().ok_or("missing state object")?;
    match state.get("pending_interactive") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            assert!(items.is_empty(), "pending_interactive not cleared: {v}");
        }
        Some(other) => {
            return Err(format!("unexpected pending_interactive shape: {other}").into());
        }
    }
    Ok(())
}

// Regression & conformance test for SPEC-012 / CONF-008 (`OSC-V09`, `OSC-V10`):
// 1. `--osc7501=bogus` fails closed with exit 2 (`invalid_osc7501_mode`).
// 2. `--osc7501=auto` on piped (non-TTY) stdout emits ZERO OSC 7501 escapes.
// 3. `--osc7501=off` emits ZERO OSC 7501 escapes.
// 4. `--osc7501=on` emits valid `app=sanctuary:id=<exec>` OSC 7501 state
//    updates reflecting live state changes AND always emits `state=clear` on
//    detach and on child exit.
#[test]
fn cli_attach_osc7501_modes_emission_and_clear() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let home = tempfile::Builder::new()
        .prefix("scli-osc-")
        .tempdir_in("/tmp")?;
    let home_str = home.path().to_str().ok_or("utf8 home")?;
    let bin = env!("CARGO_BIN_EXE_curator-host");
    let base_cmd = || {
        let mut c = Command::new(bin);
        c.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", home.path())
            .env("TMPDIR", "/tmp")
            .env("HALIGWARD_SANCTUARY_HOME", home.path())
            .env("ARCHON_SANCTUARY_HOME", home.path());
        c
    };

    // 1. Invalid --osc7501 value fails closed with exit code 2.
    let bad = base_cmd()
        .args([
            "attach",
            "--execution",
            "osc-cli",
            "--home",
            home_str,
            "--osc7501",
            "bogus",
        ])
        .output()?;
    assert_eq!(bad.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("invalid_osc7501_mode"),
        "expected invalid_osc7501_mode, got {}",
        String::from_utf8_lossy(&bad.stderr)
    );

    // 1b. Invalid --ui-theme value fails closed with exit code 2 (`DIR-264`).
    let bad_theme = base_cmd()
        .args([
            "attach",
            "--execution",
            "osc-cli",
            "--home",
            home_str,
            "--ui-theme",
            "not-a-preset",
        ])
        .output()?;
    assert_eq!(bad_theme.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bad_theme.stderr).contains("invalid_ui_theme"),
        "expected invalid_ui_theme, got {}",
        String::from_utf8_lossy(&bad_theme.stderr)
    );

    // 1c. Gate-2 P1 #8 CLI integration check: with an ACP daemon already running,
    //     duplicate keys inside `<home>/config.json`'s `"ui"` object MUST NOT
    //     abort `attach --ui-theme light` before `resolve_ui_theme` runs!
    {
        let acp_home = tempfile::Builder::new()
            .prefix("scli-ui-")
            .tempdir_in("/tmp")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(acp_home.path(), std::fs::Permissions::from_mode(0o700))?;
        }
        let acp_home_str = acp_home.path().to_str().ok_or("utf8 acp home")?;
        let mock_py = acp_home.path().join("mock.py");
        std::fs::write(
            &mock_py,
            r#"import json, sys
for line in sys.stdin:
    if not line.strip(): continue
    m = json.loads(line)
    if m.get("method") == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":m["id"],"result":{"protocolVersion":1}}) + "\n")
        sys.stdout.flush()
    elif m.get("method") == "session/new":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":m["id"],"result":{"sessionId":"sid-ui-cli"}}) + "\n")
        sys.stdout.flush()
"#,
        )?;
        let start_out = Command::new(bin)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/local/bin")
            .env("HOME", acp_home.path())
            .env("TMPDIR", "/tmp")
            .args([
                "start",
                "--detach",
                "--execution",
                "uicheck",
                "--home",
                acp_home_str,
                "--mode",
                "interactive",
                "--interactive-backend",
                "acp",
                "--cmd",
                &format!("python3 -u {}", mock_py.display()),
            ])
            .output()?;
        assert!(
            start_out.status.success(),
            "acp start failed: {} {}",
            String::from_utf8_lossy(&start_out.stdout),
            String::from_utf8_lossy(&start_out.stderr)
        );
        // Now write malformed duplicate keys inside `<home>/config.json`'s `"ui"` object!
        std::fs::write(
            acp_home.path().join("config.json"),
            r#"{"default_access":"local","ui":{"preset":"mono","preset":"dark"}}"#,
        )?;
        // Run `attach --ui-theme light` with piped stdin & truecolor env: MUST
        // connect cleanly (exit 0 on stdin EOF), warn on malformed global config,
        // and render the `--ui-theme light` palette (`DIR-264` Gate-2 P1 #8 / P2 #7)!
        let att_out = Command::new(bin)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", acp_home.path())
            .env("TMPDIR", "/tmp")
            .env("TERM", "xterm-256color")
            .env("COLORTERM", "truecolor")
            .stdin(Stdio::null())
            .args([
                "attach",
                "--execution",
                "uicheck",
                "--home",
                acp_home_str,
                "--ui-theme",
                "light",
            ])
            .output()?;
        let att_stdout = String::from_utf8_lossy(&att_out.stdout);
        let att_err = String::from_utf8_lossy(&att_out.stderr);
        assert!(
            att_out.status.success(),
            "attach on running ACP daemon with malformed config.json ui + --ui-theme light must succeed: stderr={att_err}"
        );
        // Light-preset hairline `#D0D7DE` (`38;2;208;215;222`) NEVER appears in antigravity-dark!
        assert!(
            att_stdout.contains("uicheck")
                && att_stdout.contains("config.json")
                && att_stdout.contains("\x1b[38;2;208;215;222"),
            "attach must render seat with Light-specific truecolor RGB (208;215;222) and malformed-tier warning: stdout={att_stdout:?}"
        );
        let _ = Command::new(bin)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", acp_home.path())
            .env("TMPDIR", "/tmp")
            .args(["stop", "--execution", "uicheck", "--home", acp_home_str])
            .output();

        // Preserve strict 65,536 B global config rejection on non-ACP (`native`) seats (`DIR-264` Gate-2 P2 #5)!
        let nat_home = tempfile::Builder::new().prefix("natcfg-").tempdir_in("/tmp")?;
        let nat_home_str = nat_home.path().to_str().ok_or("utf8 path")?;
        let nat_start = Command::new(bin)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", nat_home.path())
            .env("TMPDIR", "/tmp")
            .args([
                "start",
                "--detach",
                "--fresh",
                "--execution",
                "natcheck",
                "--home",
                nat_home_str,
                "--mode",
                "interactive",
                "--interactive-backend",
                "native",
                "--auto-supervisor-hook=false",
                "--cmd",
                "/bin/sleep 30",
            ])
            .output()?;
        assert!(
            nat_start.status.success(),
            "native start failed: {}",
            String::from_utf8_lossy(&nat_start.stderr)
        );
        let oversize = format!("{{\"default_access\":\"local\"{}}}", " ".repeat(65_540));
        std::fs::write(nat_home.path().join("config.json"), oversize)?;
        let nat_att = Command::new(bin)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", nat_home.path())
            .env("TMPDIR", "/tmp")
            .stdin(Stdio::null())
            .args(["attach", "--execution", "natcheck", "--home", nat_home_str])
            .output()?;
        let nat_err = String::from_utf8_lossy(&nat_att.stderr);
        assert!(
            !nat_att.status.success() && nat_err.contains("state_capacity_exceeded"),
            "native attach MUST still reject 65,537 B global config with state_capacity_exceeded: {nat_err}"
        );
        let _ = Command::new(bin)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", nat_home.path())
            .env("TMPDIR", "/tmp")
            .args(["stop", "--execution", "natcheck", "--home", nat_home_str])
            .output();
    }

    struct StopGuard<'a> {
        bin: &'a str,
        home: &'a std::path::Path,
        exec: &'a str,
    }
    impl Drop for StopGuard<'_> {
        fn drop(&mut self) {
            if let Some(h) = self.home.to_str() {
                let _ = Command::new(self.bin)
                    .env_clear()
                    .env("PATH", "/usr/bin:/bin")
                    .env("HOME", self.home)
                    .env("TMPDIR", "/tmp")
                    .args(["stop", "--execution", self.exec, "--home", h])
                    .output();
            }
        }
    }
    let _host_guard = StopGuard {
        bin,
        home: home.path(),
        exec: "osc-cli",
    };

    // Start interactive native workload that actively emits OSC 7501 (both `?`
    // capability query and status reports) and responds to stdin commands.
    let child_script = r#"printf 'HELLO-OSC\n\033]7501;?\033\\\033]7501;state=working:app=childapp\033\\'
while IFS= read -r line; do
  case "$line" in
    *block*) printf '\033]7501;state=blocked:kind=permission:app=childapp:msg=T0s=\033\\BLOCKED-ACK\n' ;;
    *quit*) printf '\033]7501;state=done:app=childapp\033\\DONE-ACK\n'; exit 0 ;;
  esac
done"#;
    let started = base_cmd()
        .args([
            "start",
            "--execution",
            "osc-cli",
            "--home",
            home_str,
            "--mode",
            "interactive",
            "--interactive-backend",
            "native",
            "--cmd",
            child_script,
            "--fresh",
            "--detach",
        ])
        .output()?;
    assert!(
        started.status.success(),
        "start failed: {}",
        String::from_utf8_lossy(&started.stderr)
    );

    // Wait until HELLO-OSC has landed in scrollback AND host ingested child `working`.
    let ready_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < ready_deadline {
        let st = base_cmd()
            .args(["status", "--execution", "osc-cli", "--home", home_str])
            .output()?;
        if st.status.success() {
            let v: Value = serde_json::from_slice(&st.stdout)?;
            if v.pointer("/state/program_status/app").and_then(Value::as_str) == Some("childapp") {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    // Helper: wait bounded 5s for child exit (kill + fail on timeout so tests never hang).
    let wait_bounded = |child: &mut std::process::Child, label: &str| -> Result<std::process::ExitStatus, Box<dyn std::error::Error>> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{label} timed out").into());
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    };

    // 2. `--osc7501=auto` on piped (non-TTY) stdout MUST emit ZERO OSC 7501
    //    bytes — including stripping the child's own `?` and `working` frames!
    let mut auto_child = base_cmd()
        .args([
            "attach",
            "--execution",
            "osc-cli",
            "--home",
            home_str,
            "--osc7501=auto",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut auto_stdin = auto_child.stdin.take().ok_or("missing auto attach stdin")?;
    let mut auto_stdout = auto_child.stdout.take().ok_or("missing auto attach stdout")?;
    let (auto_tx, auto_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let auto_reader = std::thread::spawn(move || {
        use std::io::Read;
        let mut chunk = [0u8; 4096];
        loop {
            match auto_stdout.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if auto_tx.send(chunk[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let mut auto_bytes = Vec::new();
    let auto_deadline = Instant::now() + Duration::from_secs(5);
    while !String::from_utf8_lossy(&auto_bytes).contains("HELLO-OSC")
        && Instant::now() < auto_deadline
    {
        if let Ok(chunk) = auto_rx.recv_timeout(Duration::from_millis(50)) {
            auto_bytes.extend_from_slice(&chunk);
        }
    }
    auto_stdin.write_all(b"\x1dd")?;
    auto_stdin.flush()?;
    let auto_status = wait_bounded(&mut auto_child, "attach --osc7501=auto")?;
    drop(auto_stdin);
    let _ = auto_reader.join();
    while let Ok(chunk) = auto_rx.try_recv() {
        auto_bytes.extend_from_slice(&chunk);
    }
    assert!(auto_status.success(), "attach --osc7501=auto failed: {auto_status}");
    let auto_str = String::from_utf8_lossy(&auto_bytes);
    assert!(auto_str.contains("HELLO-OSC"), "missing output: {auto_str:?}");
    assert!(
        !auto_str.contains("\x1b]7501;"),
        "non-TTY --osc7501=auto leaked OSC 7501 escapes: {auto_str:?}"
    );

    // 2b. `/dev/null` stdin EOF path (macOS POLLNVAL + Ok(0)) still exits 0 cleanly.
    let null_out = base_cmd()
        .args([
            "attach",
            "--execution",
            "osc-cli",
            "--home",
            home_str,
            "--osc7501=auto",
        ])
        .stdin(Stdio::null())
        .output()?;
    assert!(
        null_out.status.success(),
        "attach </dev/null failed: stderr={}",
        String::from_utf8_lossy(&null_out.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&null_out.stdout).contains("\x1b]7501;"),
        "attach </dev/null leaked OSC 7501 escapes"
    );

    // 3. `--osc7501=off` EVEN ON A REAL PTY STDOUT MUST emit ZERO OSC 7501
    //    bytes (both Sanctuary badges suppressed AND child OSC 7501 stripped!).
    let pty = nix::pty::openpty(None, None)?;
    let mut off_child = base_cmd()
        .args([
            "attach",
            "--execution",
            "osc-cli",
            "--home",
            home_str,
            "--osc7501=off",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::from(pty.slave))
        .stderr(Stdio::piped())
        .spawn()?;
    let mut off_stdin = off_child.stdin.take().ok_or("missing off attach stdin")?;
    let mut pty_master = std::fs::File::from(pty.master);
    let (pty_tx, pty_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let pty_reader = std::thread::spawn(move || {
        use std::io::Read;
        let mut chunk = [0u8; 4096];
        loop {
            match pty_master.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if pty_tx.send(chunk[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let mut off_bytes = Vec::new();
    let off_ready = Instant::now() + Duration::from_secs(5);
    while !String::from_utf8_lossy(&off_bytes).contains("HELLO-OSC")
        && Instant::now() < off_ready
    {
        if let Ok(chunk) = pty_rx.recv_timeout(Duration::from_millis(50)) {
            off_bytes.extend_from_slice(&chunk);
        }
    }
    off_stdin.write_all(b"\x1dd")?;
    off_stdin.flush()?;
    let off_status = wait_bounded(&mut off_child, "attach --osc7501=off on PTY")?;
    drop(off_stdin);
    let _ = pty_reader.join();
    while let Ok(chunk) = pty_rx.try_recv() {
        off_bytes.extend_from_slice(&chunk);
    }
    assert!(off_status.success(), "attach --osc7501=off failed: {off_status}");
    let off_str = String::from_utf8_lossy(&off_bytes);
    assert!(off_str.contains("HELLO-OSC"), "missing PTY output: {off_str:?}");
    assert!(
        !off_str.contains("\x1b]7501;"),
        "TTY --osc7501=off leaked OSC 7501 escapes: {off_str:?}"
    );

    // 4. `--osc7501=on` emits initial `app=sanctuary:id=osc-cli` badge, live
    //    child `blocked` transition mapped to `app=sanctuary` (stripping child's
    //    raw `app=childapp`), and `state=clear` on genuine `ctrl-] d` detach
    //    while stdin stays OPEN!
    let mut on_child = base_cmd()
        .args([
            "attach",
            "--execution",
            "osc-cli",
            "--home",
            home_str,
            "--osc7501=on",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut on_stdin = on_child.stdin.take().ok_or("missing attach stdin")?;
    let mut on_stdout = on_child.stdout.take().ok_or("missing attach stdout")?;
    let stdout_reader = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        let _ = on_stdout.read_to_end(&mut buf);
        buf
    });
    // Trigger child transition `working -> blocked:kind=permission`.
    std::thread::sleep(Duration::from_millis(150));
    on_stdin.write_all(b"\nblock\n")?;
    on_stdin.flush()?;
    // Wait until host reflects `blocked`, then allow attach's stripped-frame
    // status refresh to emit the updated badge before detaching with `ctrl-] d`.
    let blk_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < blk_deadline {
        let st = base_cmd()
            .args(["status", "--execution", "osc-cli", "--home", home_str])
            .output()?;
        if st.status.success() {
            let v: Value = serde_json::from_slice(&st.stdout)?;
            if v.pointer("/state/program_status/state").and_then(Value::as_str) == Some("blocked") {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(250));
    // Send genuine detach chord `ctrl-] d` while keeping `on_stdin` OPEN!
    on_stdin.write_all(b"\x1dd")?;
    on_stdin.flush()?;
    let on_status = wait_bounded(&mut on_child, "attach --osc7501=on detach")?;
    drop(on_stdin);
    assert!(on_status.success(), "attach --osc7501=on detach failed: {on_status}");
    let on_bytes = stdout_reader.join().map_err(|_| "stdout_reader_panicked")?;
    let mut parser = sanctuary_wire::Osc7501StreamParser::new();
    let events = parser.feed_vec(&on_bytes);
    assert!(
        events.len() >= 3,
        "expected initial + blocked transition + clear OSC 7501 events, got {events:?} (raw={:?})",
        String::from_utf8_lossy(&on_bytes)
    );
    // Zero raw child OSC 7501 frames (`app=childapp` or `Query`) may leak!
    for ev in &events {
        match ev {
            sanctuary_wire::Osc7501Event::Query => {
                return Err(format!("child capability query leaked to attach stdout: {events:?}").into());
            }
            sanctuary_wire::Osc7501Event::Report(r) => {
                assert_ne!(
                    r.app, "childapp",
                    "raw child OSC 7501 leaked to attach stdout: {events:?}"
                );
            }
        }
    }
    let saw_blocked = events.iter().any(|ev| {
        matches!(
            ev,
            sanctuary_wire::Osc7501Event::Report(r)
                if r.state == sanctuary_wire::Osc7501State::Blocked
                    && r.kind == Some(sanctuary_wire::Osc7501Kind::Permission)
                    && r.app == "sanctuary"
                    && r.id == "osc-cli"
        )
    });
    assert!(
        saw_blocked,
        "live child blocked transition must emit Sanctuary badge: {events:?}"
    );
    assert_eq!(
        events.last(),
        Some(&sanctuary_wire::Osc7501Event::Report(
            sanctuary_wire::ProgramStatus {
                state: sanctuary_wire::Osc7501State::Clear,
                ..Default::default()
            }
        )),
        "attach must always emit state=clear on detach: {events:?}"
    );

    // 5. Child self-exit path (stdin stays OPEN, no detach chord): attach exits
    //    cleanly and STILL emits final `state=clear`.
    let mut exit_child = base_cmd()
        .args([
            "attach",
            "--execution",
            "osc-cli",
            "--home",
            home_str,
            "--osc7501=on",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut exit_stdin = exit_child.stdin.take().ok_or("missing exit attach stdin")?;
    let mut exit_stdout = exit_child.stdout.take().ok_or("missing exit attach stdout")?;
    let exit_reader = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        let _ = exit_stdout.read_to_end(&mut buf);
        buf
    });
    std::thread::sleep(Duration::from_millis(150));
    exit_stdin.write_all(b"\nquit\n")?;
    exit_stdin.flush()?;
    let exit_status = wait_bounded(&mut exit_child, "attach --osc7501=on child exit")?;
    drop(exit_stdin);
    assert!(
        exit_status.success(),
        "attach --osc7501=on child exit failed: {exit_status}"
    );
    let exit_bytes = exit_reader.join().map_err(|_| "exit_reader_panicked")?;
    let mut exit_parser = sanctuary_wire::Osc7501StreamParser::new();
    let exit_events = exit_parser.feed_vec(&exit_bytes);
    assert!(
        exit_events.len() >= 2,
        "expected initial + clear on child exit, got {exit_events:?}"
    );
    assert_eq!(
        exit_events.last(),
        Some(&sanctuary_wire::Osc7501Event::Report(
            sanctuary_wire::ProgramStatus {
                state: sanctuary_wire::Osc7501State::Clear,
                ..Default::default()
            }
        )),
        "attach must always emit state=clear on child self-exit: {exit_events:?}"
    );
    Ok(())
}

// Regression test for BUG-006: operator CLI exposes `hold` and `release`
// commands cleanly against a live headless session.
#[test]
fn cli_hold_and_release_fence_commands() -> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::Builder::new()
        .prefix("sfence-")
        .tempdir_in("/tmp")?;
    let bin = env!("CARGO_BIN_EXE_curator-host");
    let home_str = home.path().to_str().ok_or("non-utf8 tempdir")?;
    let invoke = |args: &[&str]| {
        Command::new(bin)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", home.path())
            .env("TMPDIR", "/tmp")
            .args(args)
            .output()
    };
    struct StopGuard<'a> {
        bin: &'a str,
        home: &'a std::path::Path,
        exec: &'a str,
    }
    impl Drop for StopGuard<'_> {
        fn drop(&mut self) {
            if let Some(h) = self.home.to_str() {
                let _ = Command::new(self.bin)
                    .env_clear()
                    .env("PATH", "/usr/bin:/bin")
                    .env("HOME", self.home)
                    .env("TMPDIR", "/tmp")
                    .args(["stop", "--execution", self.exec, "--home", h])
                    .output();
            }
        }
    }
    let _guard = StopGuard {
        bin,
        home: home.path(),
        exec: "fence-cli",
    };

    let plan_path = home.path().join("plan.json");
    std::fs::write(
        &plan_path,
        serde_json::json!({
            "binary": bin,
            "args": ["__nop-runner"],
            "cwd": home_str,
        })
        .to_string(),
    )?;
    let plan_str = plan_path.to_str().ok_or("non-utf8 plan path")?;
    let started = invoke(&[
        "start",
        "--execution",
        "fence-cli",
        "--home",
        home_str,
        "--adapter",
        "json-fixture",
        "--plan",
        plan_str,
        "--fresh",
        "--detach",
    ])?;
    assert!(
        started.status.success(),
        "start failed: {}",
        String::from_utf8_lossy(&started.stderr)
    );

    let held = invoke(&["hold", "--execution", "fence-cli", "--home", home_str])?;
    assert!(
        held.status.success(),
        "hold failed: {}",
        String::from_utf8_lossy(&held.stderr)
    );
    let held_json: Value = serde_json::from_slice(&held.stdout)?;
    assert_eq!(held_json["code"], "ok");
    assert_eq!(held_json["state"]["fence"], "held");

    // Enqueue while held: stays queued until `release`.
    let enq = invoke(&[
        "enqueue",
        "--execution",
        "fence-cli",
        "--home",
        home_str,
        "--id",
        "held-1",
        "--prompt",
        "wait for release",
    ])?;
    assert!(enq.status.success());
    std::thread::sleep(std::time::Duration::from_millis(200));
    let mid: Value = serde_json::from_slice(
        &invoke(&["status", "--execution", "fence-cli", "--home", home_str])?.stdout,
    )?;
    assert_eq!(mid["state"]["records"][0]["state"], "queued");

    let released = invoke(&["release", "--execution", "fence-cli", "--home", home_str])?;
    assert!(
        released.status.success(),
        "release failed: {}",
        String::from_utf8_lossy(&released.stderr)
    );
    let rel_json: Value = serde_json::from_slice(&released.stdout)?;
    assert_eq!(rel_json["code"], "ok");
    assert_eq!(rel_json["state"]["fence"], "open");

    // Wait for `held-1` to flush to `applied` after release.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut applied = false;
    while std::time::Instant::now() < deadline {
        let st: Value = serde_json::from_slice(
            &invoke(&["status", "--execution", "fence-cli", "--home", home_str])?.stdout,
        )?;
        if st["state"]["records"][0]["state"] == "applied" {
            applied = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(applied, "queued notice did not flush after CLI release");
    Ok(())
}

// Regression test for BUG-022: black-box `haligward-sanctuary wait` must drain
// both an 11-item ~31 KiB backlog across bounded batches and a single near-max
// (32,700 B) notice with exit 0 and zero `host_response_unknown` errors.
#[test]
fn cli_wait_drains_large_queue_and_near_max_notice_without_frame_overflow()
-> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::Builder::new()
        .prefix("scli-wait-batch-")
        .tempdir_in("/tmp")?;
    let bin = env!("CARGO_BIN_EXE_curator-host");
    let base_cmd = || {
        let mut c = Command::new(bin);
        c.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", home.path())
            .env("TMPDIR", "/tmp")
            .env("HALIGWARD_SANCTUARY_HOME", home.path())
            .env("ARCHON_SANCTUARY_HOME", home.path());
        c
    };

    struct StopGuard<'a> {
        bin: &'a str,
        home: &'a std::path::Path,
    }
    impl Drop for StopGuard<'_> {
        fn drop(&mut self) {
            if let Some(h) = self.home.to_str() {
                let _ = Command::new(self.bin)
                    .env_clear()
                    .env("PATH", "/usr/bin:/bin")
                    .env("HOME", self.home)
                    .env("TMPDIR", "/tmp")
                    .args(["stop", "--execution", "wait-batch-cli", "--home", h])
                    .output();
            }
        }
    }
    let _host_guard = StopGuard {
        bin,
        home: home.path(),
    };

    let home_str = home.path().to_str().ok_or("utf8 home")?;
    let started = base_cmd()
        .args([
            "start",
            "--execution",
            "wait-batch-cli",
            "--home",
            home_str,
            "--mode",
            "interactive",
            "--interactive-backend",
            "native",
            "--interactive-delivery",
            "wait_only",
            "--cmd",
            "/bin/sh -c 'sleep 30'",
            "--fresh",
            "--detach",
        ])
        .output()?;
    assert!(
        started.status.success(),
        "start failed: stdout={} stderr={}",
        String::from_utf8_lossy(&started.stdout),
        String::from_utf8_lossy(&started.stderr)
    );

    // Enqueue 11 large notices (~32 KiB raw, ~41 KiB JSON-escaped so
    // `items + combined` alone exceeds 64 KiB and requires multi-batching).
    let mut expected = Vec::new();
    for i in 0..11usize {
        let id = format!("cli-b-{i:02}");
        let fill = char::from(b'a' + u8::try_from(i).unwrap_or(0));
        let prompt = format!(
            "[cli-batch-{i:02}] {}{}",
            "<\"&>\n".repeat(40),
            fill.to_string().repeat(2700)
        );
        let enq = base_cmd()
            .args([
                "enqueue",
                "--execution",
                "wait-batch-cli",
                "--home",
                home_str,
                "--id",
                &id,
                "--prompt",
                &prompt,
            ])
            .output()?;
        assert!(
            enq.status.success(),
            "enqueue {id} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&enq.stdout),
            String::from_utf8_lossy(&enq.stderr)
        );
        expected.push(prompt);
    }

    // Drain sequentially via `wait --format json` until exit 124 (timeout).
    let mut delivered = Vec::new();
    let mut batches = 0usize;
    for _ in 0..16 {
        let out = base_cmd()
            .args([
                "wait",
                "--execution",
                "wait-batch-cli",
                "--home",
                home_str,
                "--format",
                "json",
                "--timeout",
                "400ms",
            ])
            .output()?;
        if out.status.code() == Some(124) {
            break;
        }
        assert_eq!(
            out.status.code(),
            Some(0),
            "wait batch {batches} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let v: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(v["code"], "ok");
        assert!(
            v["combined"].as_str().is_some_and(|s| !s.is_empty()),
            "missing combined in batch {batches}"
        );
        let items = v["items"].as_array().ok_or("missing items array")?;
        assert!(!items.is_empty());
        for item in items {
            let prompt = item["prompt"].as_str().ok_or("missing prompt")?;
            delivered.push(prompt.to_owned());
        }
        batches += 1;
    }
    assert!(batches >= 2, "expected >=2 CLI wait batches, got {batches}");
    assert_eq!(delivered, expected);

    // Enqueue and drain a single near-MAX_NOTICE_PAYLOAD (32,700 B) notice via `--format text`.
    let max_prompt = "z".repeat(32_700);
    let enq_max = base_cmd()
        .args([
            "enqueue",
            "--execution",
            "wait-batch-cli",
            "--home",
            home_str,
            "--id",
            "cli-max",
            "--prompt",
            &max_prompt,
        ])
        .output()?;
    assert!(
        enq_max.status.success(),
        "enqueue near-max failed: {}",
        String::from_utf8_lossy(&enq_max.stderr)
    );
    let max_out = base_cmd()
        .args([
            "wait",
            "--execution",
            "wait-batch-cli",
            "--home",
            home_str,
            "--format",
            "text",
            "--timeout",
            "5s",
        ])
        .output()?;
    assert_eq!(
        max_out.status.code(),
        Some(0),
        "near-max wait failed: stdout={} stderr={}",
        String::from_utf8_lossy(&max_out.stdout),
        String::from_utf8_lossy(&max_out.stderr)
    );
    let text = String::from_utf8(max_out.stdout)?;
    assert!(text.contains(&max_prompt), "near-max text payload mismatch");
    assert!(max_out.stderr.is_empty());

    // Confirm queue is completely empty.
    let st = base_cmd()
        .args(["status", "--execution", "wait-batch-cli", "--home", home_str])
        .output()?;
    assert!(st.status.success());
    let v: Value = serde_json::from_slice(&st.stdout)?;
    assert!(
        v["state"]
            .get("pending_interactive")
            .is_none_or(|p| p.is_null() || p.as_array().is_some_and(Vec::is_empty)),
        "pending_interactive not empty: {v}"
    );
    Ok(())
}

// Executable conformance gate for `HS-RSHELL-010`: inspects an actual staged
// release artifact (NEVER self-signing inside the test!) — either supplied via
// `SANCTUARY_STAGED_BIN` or produced by the repository's `scripts/stage-release.sh`
// staging entrypoint from a real `--release` build — verifying its existing
// `codesign` signature, `aarch64` Mach-O architecture, recorded `.sha256`
// digest match, live execution, tamper detection, and live-path isolation.
#[test]
fn hs_rshell_010_staged_release_artifact_signing_digest_and_isolation()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::MetadataExt;
    use std::path::PathBuf;

    let manifest = std::env::var_os("CARGO_MANIFEST_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    let repo_root = if manifest.join("scripts/stage-release.sh").is_file() {
        manifest
    } else {
        manifest
            .parent()
            .and_then(|p| p.parent())
            .ok_or("cannot resolve repo root from CARGO_MANIFEST_DIR")?
            .to_path_buf()
    };
    let stage_script = repo_root.join("scripts/stage-release.sh");
    assert!(
        stage_script.is_file(),
        "release staging script missing: {}",
        stage_script.display()
    );

    let stage_dir = tempfile::Builder::new()
        .prefix("sanctuary-stage-010-")
        .tempdir_in("/tmp")?;
    let live_sentinel = stage_dir.path().join("curator-host");
    std::fs::write(&live_sentinel, b"live-binary-sentinel-untouched")?;
    let fake_home = stage_dir.path().join("fake-home");
    let fake_local_bin = fake_home.join(".local/bin");
    std::fs::create_dir_all(&fake_local_bin)?;
    let fake_canonical_live = fake_local_bin.join("curator-host");
    let fake_legacy_live = fake_local_bin.join("haligward-sanctuary");
    std::fs::write(&fake_canonical_live, b"fake-canonical-live-untouched")?;
    std::fs::write(&fake_legacy_live, b"fake-legacy-live-untouched")?;

    let (staged, receipt_path, expected_override) = if let Some(env_bin) =
        std::env::var_os("SANCTUARY_STAGED_BIN").filter(|s| !s.is_empty())
    {
        let p = PathBuf::from(env_bin);
        let receipt = PathBuf::from(format!("{}.sha256", p.display()));
        let exp = std::env::var("SANCTUARY_STAGED_SHA256")
            .ok()
            .filter(|s| !s.is_empty());
        (p, receipt, exp)
    } else {
        // Always run locked `cargo build --release` inside an exclusively locked
        // private `0700` target cache (`$HOME/.cache/curator-host-hs-rshell-010-release`
        // when `$HOME` is private and writable, else an invocation-private tempdir)
        // so locked third-party crates stay warm well below libtest's 60s slow-test
        // banner while Cargo always compiles the current workspace revision cleanly
        // and the exclusive `Flock` prevents any concurrent writer from racing
        // between `cargo build` and `stage-release.sh`.
        use nix::fcntl::{Flock, FlockArg};
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

        let cargo = std::env::var_os("CARGO")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("cargo"));
        let persistent_cache = std::env::var_os("HOME")
            .filter(|s| !s.is_empty())
            .map(|h| PathBuf::from(h).join(".cache/curator-host-hs-rshell-010-release"))
            .and_then(|dir| {
                if let Some(parent) = dir.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if !dir.exists() {
                    let _ = std::fs::DirBuilder::new().mode(0o700).create(&dir);
                }
                let meta = std::fs::symlink_metadata(&dir).ok()?;
                if meta.is_dir()
                    && !meta.file_type().is_symlink()
                    && meta.uid() == nix::unistd::geteuid().as_raw()
                    && meta.permissions().mode() & 0o077 == 0
                {
                    let lock_file = std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .create(true)
                        .mode(0o600)
                        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
                        .open(dir.join("build.lock"))
                        .ok()?;
                    let guard = Flock::lock(lock_file, FlockArg::LockExclusive).ok()?;
                    Some((dir.join("target"), guard))
                } else {
                    None
                }
            });
        let (isolated_target, _build_lock) = match persistent_cache {
            Some((dir, guard)) => (dir, Some(guard)),
            None => (stage_dir.path().join("cargo-target"), None),
        };
        let mut build_cmd = Command::new(cargo);
        build_cmd
            .args([
                "build",
                "--locked",
                "--release",
                "--package",
                "sanctuary-cli",
                "--bin",
                "curator-host",
                "--message-format=json-render-diagnostics",
            ])
            .arg("--target-dir")
            .arg(&isolated_target)
            // Keep isolated test compilation well below libtest's 60s slow-test
            // banner while still building a fresh locked release Mach-O arm64 binary.
            .env("CARGO_INCREMENTAL", "0")
            .env("CARGO_PROFILE_RELEASE_LTO", "off")
            .env("CARGO_PROFILE_RELEASE_OPT_LEVEL", "0")
            .env("CARGO_PROFILE_RELEASE_CODEGEN_UNITS", "256")
            .env("CARGO_PROFILE_RELEASE_DEBUG", "0")
            .env("CARGO_PROFILE_RELEASE_STRIP", "none")
            .current_dir(&repo_root);
        if std::env::var_os("NEXTEST").is_some() {
            build_cmd.args(["-j", "4"]);
        }
        let build = build_cmd.output()?;
        assert!(
            build.status.success(),
            "release build failed: {}",
            String::from_utf8_lossy(&build.stderr)
        );
        let build_stdout = String::from_utf8(build.stdout)?;
        let mut release_bin: Option<PathBuf> = None;
        for line in build_stdout.lines() {
            if !line.starts_with('{') {
                continue;
            }
            let Ok(msg) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let is_target_bin = msg.get("reason").and_then(|v| v.as_str())
                == Some("compiler-artifact")
                && msg.pointer("/target/name").and_then(|v| v.as_str()) == Some("curator-host")
                && msg
                    .pointer("/target/kind")
                    .and_then(|v| v.as_array())
                    .is_some_and(|kinds| kinds.iter().any(|k| k.as_str() == Some("bin")));
            if is_target_bin
                && let Some(exe) = msg.get("executable").and_then(|v| v.as_str())
            {
                release_bin = Some(PathBuf::from(exe));
            }
        }
        let release_bin = release_bin.ok_or("cargo did not report a built curator-host executable")?;
        assert!(
            release_bin.is_file(),
            "release binary missing at {}",
            release_bin.display()
        );

        let staged_out = stage_dir.path().join("curator-host.staged");
        // Stage WITHOUT `--live-bin` to exercise Bash 3.2 `set -u` empty-array safety too.
        let stage = Command::new(&stage_script)
            .env("HOME", &fake_home)
            .arg("--release-bin")
            .arg(&release_bin)
            .arg("--out")
            .arg(&staged_out)
            .output()?;
        assert!(
            stage.status.success(),
            "stage-release.sh failed: stdout={} stderr={}",
            String::from_utf8_lossy(&stage.stdout),
            String::from_utf8_lossy(&stage.stderr)
        );
        let receipt = PathBuf::from(format!("{}.sha256", staged_out.display()));
        (staged_out, receipt, None)
    };

    // Negative controls (run unconditionally, even when SANCTUARY_STAGED_BIN is supplied):
    // `--live-bin` MUST only ADD a protected path and NEVER replace protection of
    // canonical `$HOME/.local/bin/curator-host` or legacy `$HOME/.local/bin/haligward-sanctuary`.
    for (target, expected_bytes, label) in [
        (&live_sentinel, b"live-binary-sentinel-untouched".as_slice(), "sentinel"),
        (&fake_canonical_live, b"fake-canonical-live-untouched".as_slice(), "canonical live"),
        (&fake_legacy_live, b"fake-legacy-live-untouched".as_slice(), "legacy live"),
    ] {
        let collide = Command::new(&stage_script)
            .env("HOME", &fake_home)
            .arg("--release-bin")
            .arg(&staged)
            .arg("--out")
            .arg(target)
            .arg("--live-bin")
            .arg(&live_sentinel)
            .output()?;
        assert!(
            !collide.status.success(),
            "stage-release.sh must fail closed when targeting {label} path ({})",
            target.display()
        );
        assert_eq!(
            std::fs::read(target)?,
            expected_bytes,
            "failed staging mutated {label} file"
        );
    }
    // Receipt-collision negative control: staging MUST refuse when `<out>.sha256`
    // would overwrite any protected live path!
    let receipt_out = stage_dir.path().join("receipt-collide");
    let protected_receipt = stage_dir.path().join("receipt-collide.sha256");
    std::fs::write(&protected_receipt, b"protected-receipt-sentinel")?;
    let receipt_collide = Command::new(&stage_script)
        .env("HOME", &fake_home)
        .arg("--release-bin")
        .arg(&staged)
        .arg("--out")
        .arg(&receipt_out)
        .arg("--live-bin")
        .arg(&protected_receipt)
        .output()?;
    assert!(
        !receipt_collide.status.success(),
        "stage-release.sh must fail closed when .sha256 receipt collides with a protected path"
    );
    assert_eq!(
        std::fs::read(&protected_receipt)?,
        b"protected-receipt-sentinel",
        "failed staging mutated protected receipt sentinel"
    );

    assert!(staged.is_file(), "staged release artifact missing: {}", staged.display());
    assert!(
        receipt_path.is_file(),
        "staged release .sha256 receipt missing: {}",
        receipt_path.display()
    );

    // Verify destination is strictly distinct from live sentinel & `~/.local/bin/{curator-host,haligward-sanctuary}`.
    let staged_meta = std::fs::metadata(&staged)?;
    let live_meta = std::fs::metadata(&live_sentinel)?;
    assert_ne!(
        (staged_meta.dev(), staged_meta.ino()),
        (live_meta.dev(), live_meta.ino()),
        "staged artifact shares inode with live sentinel"
    );
    if let Some(home) = std::env::var_os("HOME") {
        for live_name in [".local/bin/curator-host", ".local/bin/haligward-sanctuary"] {
            let live_op = PathBuf::from(&home).join(live_name);
            assert_ne!(
                std::fs::canonicalize(&staged)?,
                live_op,
                "staged artifact must not point at live ~/{live_name}"
            );
            if let Ok(op_meta) = std::fs::metadata(&live_op) {
                assert_ne!(
                    (staged_meta.dev(), staged_meta.ino()),
                    (op_meta.dev(), op_meta.ino()),
                    "staged artifact shares inode with live operator binary ~/{live_name}"
                );
            }
        }
    }

    // Unconditionally require `aarch64-apple-darwin` Mach-O arm64 architecture
    // AND valid existing macOS `codesign` signature (`HS-RSHELL-010`).
    let file_out = Command::new("file").arg(&staged).output()?;
    assert!(file_out.status.success(), "file inspection failed");
    let file_desc = String::from_utf8(file_out.stdout)?;
    assert!(
        file_desc.contains("Mach-O 64-bit executable arm64"),
        "HS-RSHELL-010 requires Mach-O 64-bit executable arm64, got: {file_desc}"
    );

    // Verify EXISTING codesign signature on the staged artifact (never sign here!)
    // AND assert canonical identifier `Identifier=curator-host` (`DIR-259`).
    let verify = Command::new("codesign")
        .args(["--verify", "--strict", "--verbose=2"])
        .arg(&staged)
        .output()?;
    assert!(
        verify.status.success(),
        "existing codesign signature invalid on {}: {}",
        staged.display(),
        String::from_utf8_lossy(&verify.stderr)
    );
    let dvv = Command::new("codesign")
        .args(["-dvv"])
        .arg(&staged)
        .output()?;
    assert!(
        dvv.status.success(),
        "codesign -dvv failed on {}: {}",
        staged.display(),
        String::from_utf8_lossy(&dvv.stderr)
    );
    let dvv_stderr = String::from_utf8_lossy(&dvv.stderr);
    assert!(
        dvv_stderr.lines().any(|line| line == "Identifier=curator-host"),
        "staged binary must carry canonical Identifier=curator-host, got:\n{dvv_stderr}"
    );

    // Verify computed SHA-256 equals recorded digest in `<staged>.sha256`
    // (and `SANCTUARY_STAGED_SHA256` when supplied).
    let receipt_text = std::fs::read_to_string(&receipt_path)?;
    let recorded_digest = receipt_text
        .split_whitespace()
        .next()
        .ok_or("empty .sha256 receipt")?;
    assert_eq!(recorded_digest.len(), 64, "malformed receipt digest: {receipt_text}");
    let digest_out = Command::new("shasum").args(["-a", "256"]).arg(&staged).output()?;
    assert!(digest_out.status.success(), "shasum failed");
    let digest_line = String::from_utf8(digest_out.stdout)?;
    let computed_digest = digest_line.split_whitespace().next().unwrap_or("");
    assert_eq!(
        computed_digest, recorded_digest,
        "staged binary SHA-256 drifted from recorded receipt"
    );
    if let Some(exp) = expected_override {
        assert_eq!(
            computed_digest, exp,
            "staged binary SHA-256 does not match SANCTUARY_STAGED_SHA256"
        );
    }

    // Negative control 2: tampering a byte inside the code segment of a copy
    // breaks BOTH digest match and macOS `codesign --verify`.
    let tampered = stage_dir.path().join("curator-host.tampered");
    let mut bytes = std::fs::read(&staged)?;
    let mid = bytes.len() / 3;
    if let Some(slot) = bytes.get_mut(mid) {
        *slot ^= 0xff;
    }
    std::fs::write(&tampered, &bytes)?;
    let tampered_sha = Command::new("shasum").args(["-a", "256"]).arg(&tampered).output()?;
    assert!(
        tampered_sha.status.success(),
        "shasum failed on tampered copy: {}",
        String::from_utf8_lossy(&tampered_sha.stderr)
    );
    let tampered_hex = String::from_utf8(tampered_sha.stdout)?;
    assert_ne!(
        tampered_hex.split_whitespace().next().unwrap_or(""),
        recorded_digest,
        "tampered binary unexpectedly matched recorded digest"
    );
    let bad_sig = Command::new("codesign")
        .args(["--verify", "--verbose=2"])
        .arg(&tampered)
        .output()?;
    assert!(
        !bad_sig.status.success(),
        "tampered binary unexpectedly passed codesign --verify"
    );

    // Live execution smoke on the staged artifact itself (strictly cleared env).
    let iso_home = stage_dir.path().join("smoke-home");
    std::fs::create_dir_all(&iso_home)?;
    let help = Command::new(&staged)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &iso_home)
        .env("CURATOR_HOST_HOME", &iso_home)
        .arg("--help")
        .output()?;
    assert!(
        help.status.success(),
        "staged release binary --help failed: {}",
        String::from_utf8_lossy(&help.stderr)
    );
    let version = Command::new(&staged)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &iso_home)
        .env("CURATOR_HOST_HOME", &iso_home)
        .arg("--version")
        .output()?;
    assert!(
        version.status.success()
            && String::from_utf8_lossy(&version.stdout).starts_with("curator-host "),
        "staged release binary --version failed: stdout={} stderr={}",
        String::from_utf8_lossy(&version.stdout),
        String::from_utf8_lossy(&version.stderr)
    );
    assert_eq!(
        std::fs::read(&live_sentinel)?,
        b"live-binary-sentinel-untouched",
        "staging verification mutated live sentinel"
    );
    Ok(())
}

// Separate-daemon-process regression test (`server.rs` StreamTracker):
// orderly `stop` of a real detached daemon process MUST flush the terminal
// `"shutdown"` frame to an idle `wait --stream` child BEFORE daemon process
// exit so the client exits cleanly (`exit 0`, zero `stream_disconnected`).
#[test]
fn separate_daemon_process_orderly_stop_flushes_wait_stream_shutdown()
-> Result<(), Box<dyn std::error::Error>> {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let tmp = tempfile::Builder::new()
        .prefix("sanctuary-stream-stop-")
        .tempdir_in("/tmp")?;
    let home = tmp.path().join("h");
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&home)?;
    std::fs::create_dir_all(&ws)?;
    let bin = env!("CARGO_BIN_EXE_curator-host");
    let seat = "stream-stop-proc";

    let start_out = Command::new(bin)
        .env("HALIGWARD_SANCTUARY_HOME", &home)
        .args([
            "start",
            "--home",
            &home.to_string_lossy(),
            "--execution",
            seat,
            "--workspace",
            &ws.to_string_lossy(),
            "--mode",
            "interactive",
            "--interactive-backend",
            "native",
            "--interactive-delivery",
            "wait_only",
            "--auto-supervisor-hook=false",
            "--detach",
            "--cmd",
            "/bin/cat",
        ])
        .output()?;
    assert!(
        start_out.status.success(),
        "detached daemon start failed: {}",
        String::from_utf8_lossy(&start_out.stderr)
    );

    let mut stream_child = Command::new(bin)
        .env("HALIGWARD_SANCTUARY_HOME", &home)
        .args([
            "wait",
            "--home",
            &home.to_string_lossy(),
            "--execution",
            seat,
            "--stream",
            "--timeout",
            "15s",
            "--format",
            "json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut reader = BufReader::new(
        stream_child
            .stdout
            .take()
            .ok_or("missing wait --stream stdout")?,
    );
    let mut armed = String::new();
    reader.read_line(&mut armed)?;
    let armed_v: Value = serde_json::from_str(&armed)?;
    assert_eq!(armed_v["code"], "armed", "expected armed frame: {armed}");

    // Stop the separate daemon process while the stream is completely idle.
    let stop_out = Command::new(bin)
        .env("HALIGWARD_SANCTUARY_HOME", &home)
        .args([
            "stop",
            "--home",
            &home.to_string_lossy(),
            "--execution",
            seat,
        ])
        .output()?;
    assert!(
        stop_out.status.success(),
        "daemon stop failed: {}",
        String::from_utf8_lossy(&stop_out.stderr)
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(st) = stream_child.try_wait()? {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = stream_child.kill();
            return Err("wait --stream did not exit after orderly daemon stop".into());
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let mut stderr = String::new();
    if let Some(mut err) = stream_child.stderr.take() {
        use std::io::Read;
        let _ = err.read_to_string(&mut stderr);
    }
    assert!(
        status.success(),
        "wait --stream exited non-zero after orderly daemon stop: status={status} stderr={stderr}"
    );
    assert!(
        !stderr.contains("stream_disconnected"),
        "orderly daemon stop misclassified as disconnect: {stderr}"
    );
    Ok(())
}

// Gate-2 Regression 1 (Rows 5, 6, 15): with an active legacy home
// (`~/.haligward/sanctuary/sessions/lead`) and no `~/.curator/host`,
// `rules add` writes into the active legacy home without creating `~/.curator/host`
// AND preserves existing `unstuck.toml` format when `--home` is passed.
#[test]
fn gate2_rules_add_against_active_legacy_home_avoids_split_brain()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::Builder::new()
        .prefix("gate2-rules-")
        .tempdir_in("/tmp")?;
    let fake_home = tmp.path();
    let legacy = fake_home.join(".haligward/sanctuary");
    std::fs::create_dir_all(legacy.join("sessions/lead"))?;
    let canonical = fake_home.join(".curator/host");

    let bin = env!("CARGO_BIN_EXE_curator-host");
    let add = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", fake_home)
        .args([
            "rules",
            "add",
            "--id",
            "legacy-rule-1",
            "--match",
            "need-help",
            "--action",
            "notify_supervisor",
        ])
        .output()?;
    assert!(
        add.status.success(),
        "rules add failed: stderr={}",
        String::from_utf8_lossy(&add.stderr)
    );
    assert!(
        !canonical.exists(),
        "rules add must NOT create empty ~/.curator/host while legacy home is active"
    );
    let legacy_toml = legacy.join("unstuck.toml");
    assert!(
        legacy_toml.is_file(),
        "expected rules add to write {}",
        legacy_toml.display()
    );

    // Second write with explicit `--home` must update existing `unstuck.toml`,
    // NOT create a competing `unstuck.json`.
    let add2 = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", fake_home)
        .args([
            "rules",
            "add",
            "--home",
            &legacy.to_string_lossy(),
            "--id",
            "legacy-rule-2",
            "--match",
            "need-help-2",
            "--action",
            "notify_supervisor",
        ])
        .output()?;
    assert!(
        add2.status.success(),
        "second rules add failed: stderr={}",
        String::from_utf8_lossy(&add2.stderr)
    );
    assert!(
        !legacy.join("unstuck.json").exists(),
        "rules add --home created unstuck.json despite existing unstuck.toml"
    );
    let body = std::fs::read_to_string(&legacy_toml)?;
    assert!(
        body.contains("legacy-rule-1") && body.contains("legacy-rule-2"),
        "expected both rules in unstuck.toml: {body}"
    );

    // Row 7 regression: when a custom home has no local unstuck config yet and
    // an active fallback config holds `[input_guard]`, the first `rules add` in
    // the custom home preserves the fallback `input_guard` rules!
    let fallback_with_guard = format!(
        "{body}\n[input_guard]\nenabled = true\n\n[[input_guard.rules]]\nid = \"guard-keep\"\nharness = \"*\"\nmatch = \"danger\"\naction = \"block\"\n"
    );
    std::fs::write(&legacy_toml, fallback_with_guard)?;
    let custom_home = tmp.path().join("custom-home");
    let add_custom = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", fake_home)
        .args([
            "rules",
            "add",
            "--home",
            &custom_home.to_string_lossy(),
            "--id",
            "custom-rule-1",
            "--match",
            "custom-pat",
            "--action",
            "notify_supervisor",
        ])
        .output()?;
    assert!(
        add_custom.status.success(),
        "custom rules add failed: stderr={}",
        String::from_utf8_lossy(&add_custom.stderr)
    );
    let custom_body = std::fs::read_to_string(custom_home.join("unstuck.toml"))?;
    assert!(
        custom_body.contains("custom-rule-1") && custom_body.contains("guard-keep"),
        "first local rules add dropped inherited fallback input_guard: {custom_body}"
    );
    Ok(())
}

// Gate-2 Regression 2 (Row 7): CLI and daemon agree on `CURATOR_HOST_SELF_TOKEN`
// for locked sessions with `agent_self_goals`, and reject mismatched tokens.
#[test]
fn gate2_curator_host_self_token_matches_on_locked_session()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::Builder::new()
        .prefix("gate2-selftok-")
        .tempdir_in("/tmp")?;
    let home = tmp.path().join("home");
    let bin = env!("CARGO_BIN_EXE_curator-host");
    let seat = "locked-self";

    let start = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .env("CURATOR_HOST_SELF_TOKEN", "secret-token-42")
        .args([
            "start",
            "--home",
            &home.to_string_lossy(),
            "--execution",
            seat,
            "--mode",
            "interactive",
            "--interactive-backend",
            "native",
            "--access",
            "locked",
            "--workspace",
            &tmp.path().to_string_lossy(),
            "--cmd",
            "/bin/sleep 30",
            "--auto-supervisor-hook=false",
            "--detach",
        ])
        .output()?;
    assert!(
        start.status.success(),
        "locked start failed: stderr={}",
        String::from_utf8_lossy(&start.stderr)
    );

    // Verify Row 16 too: fresh detached startup created `home` at 0700 (not 0755).
    use std::os::unix::fs::PermissionsExt;
    let home_mode = std::fs::metadata(&home)?.permissions().mode() & 0o7777;
    assert_eq!(
        home_mode, 0o700,
        "fresh detached home mode must be 0700, got {:o}",
        home_mode
    );

    // Matching CURATOR_HOST_SELF_TOKEN succeeds on locked session.
    let ok_goal = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .env("CURATOR_HOST_SELF_TOKEN", "secret-token-42")
        .args([
            "goal",
            "set",
            "--home",
            &home.to_string_lossy(),
            "--execution",
            seat,
            "--objective",
            "self-authorized",
        ])
        .output()?;
    assert!(
        ok_goal.status.success(),
        "goal set with matching CURATOR_HOST_SELF_TOKEN failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ok_goal.stdout),
        String::from_utf8_lossy(&ok_goal.stderr)
    );

    // Negative control: wrong CURATOR_HOST_SELF_TOKEN fails closed with access_locked.
    let bad_goal = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .env("CURATOR_HOST_SELF_TOKEN", "wrong-token")
        .args([
            "goal",
            "set",
            "--home",
            &home.to_string_lossy(),
            "--execution",
            seat,
            "--objective",
            "should-fail",
        ])
        .output()?;
    assert!(
        !bad_goal.status.success(),
        "goal set with wrong token unexpectedly succeeded"
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&bad_goal.stdout),
        String::from_utf8_lossy(&bad_goal.stderr)
    );
    assert!(
        combined.contains("access_locked"),
        "expected access_locked refusal, got: {combined}"
    );

    let _ = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .args([
            "stop",
            "--home",
            &home.to_string_lossy(),
            "--execution",
            seat,
        ])
        .output();
    Ok(())
}

// Gate-2 Regression 3 (Rows 9, 10, 17): native PTY child receives updated
// `CURATOR_HOST_EXECUTION` & `CURATOR_HOST_HOME` (overriding stale parent env)
// and has `CURATOR_HOST_DETACHED` scrubbed.
#[test]
fn gate2_native_pty_propagates_canonical_execution_home_and_scrubs_detached()
-> Result<(), Box<dyn std::error::Error>> {
    use std::time::{Duration, Instant};
    let tmp = tempfile::Builder::new()
        .prefix("gate2-ptyenv-")
        .tempdir_in("/tmp")?;
    let home = tmp.path().join("real-home");
    let out_file = tmp.path().join("child-env.txt");
    let bin = env!("CARGO_BIN_EXE_curator-host");
    let seat = "child-worker";

    let cmd = format!(
        "/bin/sh -c 'printf \"EXEC=%s\\nHOME=%s\\nDET=%s\\n\" \"$CURATOR_HOST_EXECUTION\" \"$CURATOR_HOST_HOME\" \"${{CURATOR_HOST_DETACHED:-}}\" > {}; sleep 10'",
        out_file.display()
    );
    let start = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .env("CURATOR_HOST_EXECUTION", "stale-parent-lead")
        .env("CURATOR_HOST_HOME", "/tmp/stale-wrong-home")
        .env("CURATOR_HOST_DETACHED", "1")
        .args([
            "start",
            "--home",
            &home.to_string_lossy(),
            "--execution",
            seat,
            "--mode",
            "interactive",
            "--interactive-backend",
            "native",
            "--workspace",
            &tmp.path().to_string_lossy(),
            "--cmd",
            &cmd,
            "--auto-supervisor-hook=false",
            "--detach",
        ])
        .output()?;
    assert!(
        start.status.success(),
        "start failed: stderr={}",
        String::from_utf8_lossy(&start.stderr)
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    let body = loop {
        if let Ok(text) = std::fs::read_to_string(&out_file)
            && text.contains("DET=")
        {
            break text;
        }
        assert!(
            Instant::now() < deadline,
            "child did not write env file within 5s"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let _ = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .args([
            "stop",
            "--home",
            &home.to_string_lossy(),
            "--execution",
            seat,
        ])
        .output();

    assert!(
        body.contains(&format!("EXEC={seat}\n")),
        "child inherited stale CURATOR_HOST_EXECUTION: {body}"
    );
    assert!(
        body.contains(&format!("HOME={}\n", home.display())),
        "child inherited stale CURATOR_HOST_HOME: {body}"
    );
    assert!(
        body.contains("DET=\n"),
        "child inherited CURATOR_HOST_DETACHED: {body}"
    );
    Ok(())
}

// Gate-2 Regression 4 (Rows 12, 13): explicit `--execution` mismatch against a
// socket serving a different execution fails closed with `execution_mismatch`,
// and `probe_host_socket_candidates` skips stale sockets to reach a live peer.
#[test]
fn gate2_execution_mismatch_fails_closed_and_stale_socket_falls_through()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::net::UnixListener;
    use std::time::Duration;

    let tmp = tempfile::Builder::new()
        .prefix("gate2-sock-")
        .tempdir_in("/tmp")?;
    let home = tmp.path().join("home");
    let bin = env!("CARGO_BIN_EXE_curator-host");
    let real_seat = "real-seat";

    let start = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .args([
            "start",
            "--home",
            &home.to_string_lossy(),
            "--execution",
            real_seat,
            "--mode",
            "interactive",
            "--interactive-backend",
            "native",
            "--workspace",
            &tmp.path().to_string_lossy(),
            "--cmd",
            "/bin/sleep 30",
            "--auto-supervisor-hook=false",
            "--detach",
        ])
        .output()?;
    assert!(
        start.status.success(),
        "start failed: stderr={}",
        String::from_utf8_lossy(&start.stderr)
    );
    let real_sock = home.join("sessions").join(real_seat).join("host.sock");

    // Negative control (Row 13): targeting `real_sock` while requesting `wrong-seat`
    // MUST fail closed with `execution_mismatch` rather than mutating `real-seat`.
    let mismatch = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .args([
            "send",
            "--socket",
            &real_sock.to_string_lossy(),
            "--execution",
            "wrong-seat",
            "--prompt",
            "must-not-deliver",
        ])
        .output()?;
    assert!(
        !mismatch.status.success(),
        "send with mismatched execution unexpectedly succeeded"
    );
    let err_text = format!(
        "{}{}",
        String::from_utf8_lossy(&mismatch.stdout),
        String::from_utf8_lossy(&mismatch.stderr)
    );
    assert!(
        err_text.contains("execution_mismatch"),
        "expected execution_mismatch, got: {err_text}"
    );

    // Row 17: explicit read-only `status --socket <real_sock> --execution wrong-seat`
    // MUST also fail closed with `execution_mismatch`.
    let status_mismatch = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .args([
            "status",
            "--socket",
            &real_sock.to_string_lossy(),
            "--execution",
            "wrong-seat",
        ])
        .output()?;
    assert!(
        !status_mismatch.status.success(),
        "status with mismatched explicit --execution unexpectedly succeeded"
    );
    let st_err = format!(
        "{}{}",
        String::from_utf8_lossy(&status_mismatch.stdout),
        String::from_utf8_lossy(&status_mismatch.stderr)
    );
    assert!(
        st_err.contains("execution_mismatch"),
        "expected execution_mismatch on status, got: {st_err}"
    );

    // Row 12: create a confirmed-stale socket file (bound then dropped) ahead of
    // `real_sock` and verify `probe_host_socket_candidates` skips the stale socket
    // and connects cleanly to `real_sock`, while refusing mismatched execution.
    let stale_sock = tmp.path().join("stale.sock");
    {
        let _listener = UnixListener::bind(&stale_sock)?;
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let (picked, resp) = rt.block_on(sanctuary_transport::probe_host_socket_candidates(
        &[stale_sock.clone(), real_sock.clone()],
        real_seat,
        Duration::from_secs(2),
    ))?;
    assert_eq!(picked, real_sock);
    assert_eq!(resp.state.execution, real_seat);
    let wrong = rt.block_on(sanctuary_transport::probe_host_socket_candidates(
        &[stale_sock, real_sock],
        "wrong-seat",
        Duration::from_secs(2),
    ));
    assert!(
        wrong.as_ref().is_err_and(|e| e.code() == "execution_mismatch"),
        "expected execution_mismatch from probe_host_socket_candidates, got: {wrong:?}"
    );

    let _ = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .args([
            "stop",
            "--home",
            &home.to_string_lossy(),
            "--execution",
            real_seat,
        ])
        .output();
    Ok(())
}

// Gate-2 Regression 5 (Row 11): `up --restart --fresh` with an unusable explicit
// `CURATOR_BIN` fails closed BEFORE stopping the healthy live seat or wiping `runtime.json`.
#[test]
fn gate2_up_restart_bad_curator_bin_preserves_live_seat_and_runtime()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::Builder::new()
        .prefix("gate2-up-preflight-")
        .tempdir_in("/tmp")?;
    let home = tmp.path().join("home");
    let seat = "healthy-seat";
    let seat_dir = home.join("sessions").join(seat);
    std::fs::create_dir_all(&seat_dir)?;
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700))?;
    std::fs::set_permissions(home.join("sessions"), std::fs::Permissions::from_mode(0o700))?;
    std::fs::set_permissions(&seat_dir, std::fs::Permissions::from_mode(0o700))?;

    let launch_json = serde_json::json!({
        "version": "launch-spec/v1",
        "seat": seat,
        "harness": "antigravity",
        "mode": "interactive",
        "backend": "native",
        "cwd": tmp.path().to_string_lossy(),
        "resume": "continue",
        "model": "default",
        "effort": "high"
    });
    let launch_path = seat_dir.join("launch.json");
    std::fs::write(&launch_path, serde_json::to_vec_pretty(&launch_json)?)?;
    std::fs::set_permissions(&launch_path, std::fs::Permissions::from_mode(0o600))?;

    let runtime_path = seat_dir.join("runtime.json");
    std::fs::write(
        &runtime_path,
        br#"{"version":"seat-runtime/v1","seat":"healthy-seat","last_conversation_id":"conv-keep-me"}"#,
    )?;
    std::fs::set_permissions(&runtime_path, std::fs::Permissions::from_mode(0o600))?;

    let bin = env!("CARGO_BIN_EXE_curator-host");
    let start = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .args([
            "start",
            "--home",
            &home.to_string_lossy(),
            "--execution",
            seat,
            "--mode",
            "interactive",
            "--interactive-backend",
            "native",
            "--workspace",
            &tmp.path().to_string_lossy(),
            "--cmd",
            "/bin/sleep 30",
            "--auto-supervisor-hook=false",
            "--detach",
        ])
        .output()?;
    assert!(
        start.status.success(),
        "initial start failed: stderr={}",
        String::from_utf8_lossy(&start.stderr)
    );

    // Attempt `up --restart --fresh` with a nonexistent CURATOR_BIN: MUST fail
    // closed with `invalid_haligward_bin`, leaving the live seat running and
    // `runtime.json` untouched!
    let up = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .env("CURATOR_BIN", "/tmp/nonexistent-curator-bin-gate2")
        .args([
            "up",
            "--home",
            &home.to_string_lossy(),
            "--restart",
            "--fresh",
            "--json",
            seat,
        ])
        .output()?;
    assert!(
        !up.status.success(),
        "up --restart with nonexistent CURATOR_BIN unexpectedly succeeded"
    );
    let up_text = format!(
        "{}{}",
        String::from_utf8_lossy(&up.stdout),
        String::from_utf8_lossy(&up.stderr)
    );
    assert!(
        up_text.contains("invalid_haligward_bin"),
        "expected invalid_haligward_bin refusal, got: {up_text}"
    );

    // Live seat MUST still be alive and responding to `status`!
    let st = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .args([
            "status",
            "--home",
            &home.to_string_lossy(),
            "--execution",
            seat,
        ])
        .output()?;
    assert!(
        st.status.success(),
        "healthy live seat was stopped despite invalid CURATOR_BIN: stderr={}",
        String::from_utf8_lossy(&st.stderr)
    );
    let runtime_after = std::fs::read_to_string(&runtime_path)?;
    assert!(
        runtime_after.contains("conv-keep-me"),
        "runtime.json was cleared despite invalid CURATOR_BIN: {runtime_after}"
    );

    // Row 10 regression: relative `CURATOR_BIN=./curator` exists in caller's cwd
    // (`caller_dir`) but NOT inside `launch.json.cwd` (`tmp.path()`). Preflight
    // MUST check under `launch.json.cwd` and fail closed WITHOUT stopping the live seat!
    let caller_dir = tmp.path().join("caller-cwd");
    std::fs::create_dir_all(&caller_dir)?;
    let caller_bin = caller_dir.join("curator");
    std::fs::write(&caller_bin, "#!/bin/sh\nexit 0\n")?;
    std::fs::set_permissions(&caller_bin, std::fs::Permissions::from_mode(0o700))?;
    let rel_up = Command::new(bin)
        .current_dir(&caller_dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .env("CURATOR_BIN", "./curator")
        .args([
            "up",
            "--home",
            &home.to_string_lossy(),
            "--restart",
            "--fresh",
            "--json",
            seat,
        ])
        .output()?;
    assert!(
        !rel_up.status.success(),
        "relative CURATOR_BIN missing from launch.json.cwd unexpectedly passed preflight"
    );
    let rel_st = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .args([
            "status",
            "--home",
            &home.to_string_lossy(),
            "--execution",
            seat,
        ])
        .output()?;
    assert!(
        rel_st.status.success(),
        "live seat was stopped despite relative CURATOR_BIN missing in launch cwd"
    );

    let _ = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .args([
            "stop",
            "--home",
            &home.to_string_lossy(),
            "--execution",
            seat,
        ])
        .output();
    Ok(())
}

// Gate-2 Round-2 Regression (Rows 5 & 6): refusing a duplicate detached start
// in `~/.curator/host` while `~/.haligward/sanctuary` holds a live host for the
// same execution MUST fail closed BEFORE creating `sessions/<exec>/host.log`,
// keeping the active legacy root authoritative.
#[test]
fn gate2_refused_detached_cross_root_start_does_not_pollute_canonical_home()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::Builder::new()
        .prefix("gate2-xroot-")
        .tempdir_in("/tmp")?;
    let fake_home = tmp.path();
    let legacy = fake_home.join(".haligward/sanctuary");
    let canonical = fake_home.join(".curator/host");
    let bin = env!("CARGO_BIN_EXE_curator-host");
    let seat = "dup-seat";

    let start_legacy = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", fake_home)
        .args([
            "start",
            "--home",
            &legacy.to_string_lossy(),
            "--execution",
            seat,
            "--mode",
            "interactive",
            "--interactive-backend",
            "native",
            "--workspace",
            &fake_home.to_string_lossy(),
            "--cmd",
            "/bin/sleep 30",
            "--auto-supervisor-hook=false",
            "--detach",
        ])
        .output()?;
    assert!(
        start_legacy.status.success(),
        "legacy start failed: stderr={}",
        String::from_utf8_lossy(&start_legacy.stderr)
    );

    let start_dup = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", fake_home)
        .args([
            "start",
            "--home",
            &canonical.to_string_lossy(),
            "--execution",
            seat,
            "--mode",
            "interactive",
            "--interactive-backend",
            "native",
            "--workspace",
            &fake_home.to_string_lossy(),
            "--cmd",
            "/bin/sleep 30",
            "--auto-supervisor-hook=false",
            "--detach",
        ])
        .output()?;
    assert!(
        !start_dup.status.success(),
        "duplicate cross-root start unexpectedly succeeded"
    );
    let dup_err = format!(
        "{}{}",
        String::from_utf8_lossy(&start_dup.stdout),
        String::from_utf8_lossy(&start_dup.stderr)
    );
    assert!(
        dup_err.contains("host_already_active"),
        "expected host_already_active refusal, got: {dup_err}"
    );
    assert!(
        !canonical.join("sessions").join(seat).join("host.log").exists(),
        "refused cross-root detached start created host.log under canonical home"
    );
    assert_eq!(
        sanctuary_store::default_home_dir_with(
            |k| (k == "HOME").then(|| fake_home.as_os_str().to_owned()),
            fake_home,
        ),
        legacy,
        "legacy home must stay authoritative after refused canonical duplicate start"
    );

    let _ = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", fake_home)
        .args([
            "stop",
            "--home",
            &legacy.to_string_lossy(),
            "--execution",
            seat,
        ])
        .output();
    Ok(())
}

// Claim (DIR-239): (1) `inspect --execution <missing>` without `--home` probes
// local, canonical shared (`/opt/curator/run`), and legacy shared (`/opt/haligward/run`)
// in discovery order and reports ALL probed paths + states on failure; `--home`
// limits probing strictly to the local path. (2) `start --plan <legacy plan.json>`
// for a headless seat injects canonical `CURATOR_HOST_EXECUTION=<seat>` into the
// spawned child even when `plan.json` only carries `HALIGWARD_SESSION_EXECUTION`,
// while preserving compatibility aliases and other `plan.env` variables.
#[test]
fn dir239_inspect_unavailable_lists_all_probed_paths_and_headless_start_exports_execution()
-> Result<(), Box<dyn std::error::Error>> {
    use std::time::{Duration, Instant};

    let tmp = tempfile::Builder::new()
        .prefix("dir239-cli-")
        .tempdir_in("/tmp")?;
    let home = tmp.path().join("home");
    let bin = env!("CARGO_BIN_EXE_curator-host");
    let missing = "dir239-absent-seat";

    // 1a. Multi-candidate inspect failure lists all 3 probed paths in discovery order.
    let inspect_multi = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .env("CURATOR_HOST_HOME", &home)
        .args(["inspect", "--execution", missing])
        .output()?;
    assert!(
        !inspect_multi.status.success(),
        "inspect on absent seat unexpectedly succeeded"
    );
    let multi_err = String::from_utf8_lossy(&inspect_multi.stderr);
    let local_sock = home.join("sessions").join(missing).join("host.sock");
    let canonical_sock = format!("/opt/curator/run/{missing}/host.sock");
    let legacy_sock = format!("/opt/haligward/run/{missing}/host.sock");
    assert!(
        multi_err.contains("host_unavailable: no live host socket found (probed:"),
        "expected multi-path host_unavailable summary, got: {multi_err}"
    );
    let pos_local = multi_err
        .find(&format!("{} (absent)", local_sock.display()))
        .ok_or_else(|| format!("missing local probed path in stderr: {multi_err}"))?;
    let pos_canon = multi_err
        .find(&format!("{canonical_sock} (absent)"))
        .ok_or_else(|| format!("missing canonical shared probed path in stderr: {multi_err}"))?;
    let pos_legacy = multi_err
        .find(&format!("{legacy_sock} (absent)"))
        .ok_or_else(|| format!("missing legacy shared probed path in stderr: {multi_err}"))?;
    assert!(
        pos_local < pos_canon && pos_canon < pos_legacy,
        "probed paths out of discovery order: {multi_err}"
    );

    // 1b. Explicit `--home` probes ONLY the local socket path.
    let inspect_local = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .args([
            "inspect",
            "--home",
            &home.to_string_lossy(),
            "--execution",
            missing,
        ])
        .output()?;
    assert!(!inspect_local.status.success());
    let local_err = String::from_utf8_lossy(&inspect_local.stderr);
    assert!(
        local_err.contains(&format!("host_unavailable: {} is absent", local_sock.display())),
        "expected single-path local absent diagnostic, got: {local_err}"
    );
    assert!(
        !local_err.contains("/opt/curator/run") && !local_err.contains("/opt/haligward/run"),
        "explicit --home leaked shared paths: {local_err}"
    );

    // 2. Headless `start --plan <legacy plan.json>` exports canonical CURATOR_HOST_EXECUTION.
    let seat = "dir239-headless";
    let env_file = tmp.path().join("headless-env.txt");
    let plan_file = tmp.path().join("legacy-plan.json");
    let script = format!(
        "printf 'CUR=%s\\nHAL=%s\\nKEEP=%s\\n' \"$CURATOR_HOST_EXECUTION\" \"$HALIGWARD_SESSION_EXECUTION\" \"$CUSTOM_KEEP\" > '{}'; printf '{{\"kind\":\"ready\"}}\\n'; exec /bin/cat >/dev/null",
        env_file.display()
    );
    let plan = serde_json::json!({
        "binary": "/bin/sh",
        "args": ["-c", script],
        "cwd": tmp.path().to_string_lossy(),
        "env": [
            "PATH=/usr/bin:/bin",
            format!("HALIGWARD_SESSION_EXECUTION={seat}"),
            "CUSTOM_KEEP=legacy-ok"
        ]
    });
    std::fs::write(&plan_file, serde_json::to_vec(&plan)?)?;

    let start = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .args([
            "start",
            "--home",
            &home.to_string_lossy(),
            "--execution",
            seat,
            "--mode",
            "headless",
            "--adapter",
            "json-fixture",
            "--workspace",
            &tmp.path().to_string_lossy(),
            "--plan",
            &plan_file.to_string_lossy(),
            "--auto-supervisor-hook=false",
            "--detach",
        ])
        .output()?;
    assert!(
        start.status.success(),
        "headless start failed: stderr={}",
        String::from_utf8_lossy(&start.stderr)
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    let body = loop {
        if let Ok(text) = std::fs::read_to_string(&env_file)
            && text.contains("KEEP=")
        {
            break text;
        }
        assert!(
            Instant::now() < deadline,
            "headless child did not write env file within 5s"
        );
        std::thread::sleep(Duration::from_millis(50));
    };

    let _ = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .args([
            "stop",
            "--home",
            &home.to_string_lossy(),
            "--execution",
            seat,
        ])
        .output();

    assert!(
        body.contains(&format!("CUR={seat}\n")),
        "headless child missing canonical CURATOR_HOST_EXECUTION={seat}: {body}"
    );
    assert!(
        body.contains(&format!("HAL={seat}\n")),
        "headless child lost legacy HALIGWARD_SESSION_EXECUTION: {body}"
    );
    assert!(
        body.contains("KEEP=legacy-ok\n"),
        "headless child lost restored plan.env entry: {body}"
    );
    Ok(())
}

// Claim (DIR-312 / HS-RSHELL-021):
// 1. Live `curator-host start --supervisor cto` persists `supervisor` strictly
//    from launch config (never ambient `CURATOR_HOST_EXECUTION` or WakeHooks)
//    and `curator-host guide` renders `## Fleet Surroundings` with `Me`,
//    `Supervisor`, and `curator-host enqueue --ask --execution cto --prompt-stdin`.
// 2. `curator-host enqueue --ask --execution <target> --prompt-stdin` delivers
//    without calling target `status`, prints strictly `{"code":"ok","correlation_id":"ask-..."}`
//    with ZERO target state/records/hooks/goals on stdout, rejects missing `--execution`
//    even when `CURATOR_HOST_EXECUTION` is set, refuses locked targets with
//    `{"code":"access_locked"}` (zero state), and `curator-host request` preserves
//    the strict `AskResponse` envelope for `enqueue.ask`.
#[test]
fn dir312_supervisor_guide_and_restricted_ask_cli_blackbox() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    use std::process::Stdio;

    let tmp = tempfile::Builder::new().prefix("scli-ask-").tempdir_in("/tmp")?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let bin = env!("CARGO_BIN_EXE_curator-host");
    let home_str = home.to_string_lossy().into_owned();

    // Start target supervisor `cto` (interactive native wait_only) WITHOUT `--supervisor`
    // while `CURATOR_HOST_EXECUTION=ambient-leak` is set: `cto` MUST NOT inherit ambient env!
    let start_cto = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .env("CURATOR_HOST_EXECUTION", "ambient-leak")
        .args([
            "start",
            "--detach",
            "--home",
            &home_str,
            "--execution",
            "cto",
            "--mode",
            "interactive",
            "--interactive-backend",
            "native",
            "--interactive-delivery",
            "wait_only",
            "--cmd",
            "/bin/cat",
            "--workspace",
            &tmp.path().to_string_lossy(),
        ])
        .output()?;
    assert!(
        start_cto.status.success(),
        "start cto failed: {}",
        String::from_utf8_lossy(&start_cto.stderr)
    );

    // Start child lead `worker-lead` WITH explicit `--supervisor cto`.
    let start_lead = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .args([
            "start",
            "--detach",
            "--home",
            &home_str,
            "--execution",
            "worker-lead",
            "--supervisor",
            "cto",
            "--auto-supervisor-hook=true",
            "--mode",
            "interactive",
            "--interactive-backend",
            "native",
            "--interactive-delivery",
            "wait_only",
            "--cmd",
            "/bin/cat",
            "--workspace",
            &tmp.path().to_string_lossy(),
        ])
        .output()?;
    assert!(
        start_lead.status.success(),
        "start worker-lead failed: {}",
        String::from_utf8_lossy(&start_lead.stderr)
    );

    // Start a locked seat `locked-seat`.
    let start_locked = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .args([
            "start",
            "--detach",
            "--home",
            &home_str,
            "--execution",
            "locked-seat",
            "--access",
            "locked",
            "--mode",
            "interactive",
            "--interactive-backend",
            "native",
            "--interactive-delivery",
            "wait_only",
            "--cmd",
            "/bin/cat",
            "--workspace",
            &tmp.path().to_string_lossy(),
        ])
        .output()?;
    assert!(
        start_locked.status.success(),
        "start locked-seat failed: {}",
        String::from_utf8_lossy(&start_locked.stderr)
    );

    // Unsupervised `cto` guide MUST omit `## Fleet Surroundings` (ambient env ignored!).
    let cto_guide = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .args(["guide", "--home", &home_str, "--execution", "cto"])
        .output()?;
    assert!(cto_guide.status.success());
    let cto_guide_text = String::from_utf8(cto_guide.stdout)?;
    assert!(!cto_guide_text.contains("## Fleet Surroundings"), "{cto_guide_text}");
    assert!(!cto_guide_text.contains("ambient-leak"), "{cto_guide_text}");

    // Supervised `worker-lead` guide renders `## Fleet Surroundings` even after `hooks clear`.
    let clear_hooks = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .args(["hooks", "clear", "--home", &home_str, "--execution", "worker-lead"])
        .output()?;
    assert!(clear_hooks.status.success());
    let lead_guide = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .args(["guide", "--home", &home_str, "--execution", "worker-lead"])
        .output()?;
    assert!(lead_guide.status.success());
    let lead_guide_text = String::from_utf8(lead_guide.stdout)?;
    assert!(lead_guide_text.contains("## Fleet Surroundings"), "{lead_guide_text}");
    assert!(lead_guide_text.contains("- **Me**: `worker-lead`"), "{lead_guide_text}");
    assert!(lead_guide_text.contains("- **Supervisor**: `cto`"), "{lead_guide_text}");
    assert!(
        lead_guide_text.contains("curator-host enqueue --ask --execution cto --prompt-stdin"),
        "{lead_guide_text}"
    );

    // `enqueue --ask` via `--prompt-stdin`: strictly `{"code":"ok","correlation_id":"ask-..."}`.
    let mut ask_child = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .env("CURATOR_HOST_EXECUTION", "worker-lead")
        .args([
            "enqueue",
            "--ask",
            "--home",
            &home_str,
            "--execution",
            "cto",
            "--prompt-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    ask_child
        .stdin
        .take()
        .ok_or("stdin")?
        .write_all(b"Need architecture adjudication on DIR-312\n")?;
    let ask_out = ask_child.wait_with_output()?;
    assert!(
        ask_out.status.success(),
        "enqueue --ask failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ask_out.stdout),
        String::from_utf8_lossy(&ask_out.stderr)
    );
    assert!(ask_out.stderr.is_empty());
    let ask_stdout = String::from_utf8(ask_out.stdout)?;
    let ask_val: Value = serde_json::from_str(ask_stdout.trim())?;
    let ask_obj = ask_val.as_object().ok_or("expected JSON object")?;
    assert_eq!(ask_obj.len(), 2, "must emit ONLY code + correlation_id: {ask_stdout}");
    assert_eq!(ask_obj.get("code").and_then(Value::as_str), Some("ok"));
    let cid = ask_obj
        .get("correlation_id")
        .and_then(Value::as_str)
        .ok_or("missing correlation_id")?;
    assert!(sanctuary_wire::validate_ask_correlation_id(cid), "{cid}");
    for forbidden in ["state", "records", "wake_hooks", "goal", "pending_interactive", "epoch"] {
        assert!(!ask_stdout.contains(forbidden), "leaked {forbidden}: {ask_stdout}");
    }

    // Missing `--execution` on `--ask` MUST fail exit 2 even when `CURATOR_HOST_EXECUTION` is set!
    let missing_exec = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .env("CURATOR_HOST_EXECUTION", "worker-lead")
        .args(["enqueue", "--ask", "--home", &home_str, "--prompt", "hi"])
        .output()?;
    assert_eq!(missing_exec.status.code(), Some(2));
    assert!(missing_exec.stdout.is_empty());

    // Locked target MUST emit strictly `{"code":"access_locked"}` (zero state) and exit 1!
    let locked_ask = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .args([
            "enqueue",
            "--ask",
            "--home",
            &home_str,
            "--execution",
            "locked-seat",
            "--prompt",
            "blocked",
        ])
        .output()?;
    assert_eq!(locked_ask.status.code(), Some(1));
    assert_eq!(
        String::from_utf8(locked_ask.stdout)?.trim(),
        r#"{"code":"access_locked"}"#
    );
    assert!(locked_ask.stderr.is_empty());

    // `curator-host request` preserves strict `AskResponse` for raw `enqueue.ask` frames!
    let cto_sock = home.join("sessions/cto/host.sock");
    let mut raw_child = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .args(["request", "--socket", &cto_sock.to_string_lossy(), "--timeout", "5s"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    raw_child
        .stdin
        .take()
        .ok_or("stdin")?
        .write_all(br#"{"op":"enqueue.ask","execution":"cto","notice":{"id":"","reference":"","prompt":"raw ask","preserve_prompt":true}}"#)?;
    let raw_out = raw_child.wait_with_output()?;
    assert!(raw_out.status.success());
    let raw_stdout = String::from_utf8(raw_out.stdout)?;
    assert!(!raw_stdout.contains("\"state\""), "{raw_stdout}");
    let raw_decoded = sanctuary_wire::decode_ask_response(raw_stdout.trim().as_bytes())
        .map_err(|e| format!("raw request decode failed: {e}: {raw_stdout}"))?;
    assert_eq!(raw_decoded.code, "ok");

    // `curator-host request` WITHOUT `--socket` and WITH `CURATOR_HOST_EXECUTION=locked-seat`
    // MUST ignore ambient `EXECUTION_ENV` and route strictly to `req.execution` (`cto`)!
    let mut raw_nosock = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .env("CURATOR_HOST_EXECUTION", "locked-seat")
        .args(["request", "--home", &home_str, "--timeout", "5s"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    raw_nosock
        .stdin
        .take()
        .ok_or("stdin")?
        .write_all(br#"{"op":"enqueue.ask","execution":"cto","notice":{"id":"","reference":"","prompt":"raw ask no socket","preserve_prompt":true}}"#)?;
    let raw_nosock_out = raw_nosock.wait_with_output()?;
    assert!(
        raw_nosock_out.status.success(),
        "raw request without --socket failed: stderr={}",
        String::from_utf8_lossy(&raw_nosock_out.stderr)
    );
    let raw_nosock_stdout = String::from_utf8(raw_nosock_out.stdout)?;
    assert!(!raw_nosock_stdout.contains("\"state\""), "{raw_nosock_stdout}");
    let raw_nosock_dec = sanctuary_wire::decode_ask_response(raw_nosock_stdout.trim().as_bytes())
        .map_err(|e| format!("raw nosock decode failed: {e}: {raw_nosock_stdout}"))?;
    assert_eq!(raw_nosock_dec.code, "ok");

    // Local TLS setup refusal on `enqueue --ask` MUST emit strictly code-only SPEC-003 stderr
    // (zero host address or free-form diagnostic text!).
    let tls_err = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .args([
            "enqueue",
            "--ask",
            "--home",
            &home_str,
            "--remote",
            "127.0.0.1:41999",
            "--identity",
            &home.join("no-such-id.pem").to_string_lossy(),
            "--execution",
            "cto",
            "--prompt",
            "tls pin check",
        ])
        .output()?;
    assert_eq!(tls_err.status.code(), Some(2));
    assert!(tls_err.stdout.is_empty());
    let tls_stderr = String::from_utf8(tls_err.stderr)?;
    assert_eq!(tls_stderr.trim(), "server_key_required");
    assert!(!tls_stderr.contains("127.0.0.1"));

    // Process-level CLI deadline bound (`P1-3` / `P1-8`): exercise `enqueue --prompt -- --ask`
    // (where `--` is consumed as the prompt value and `--ask` follows it!) against BOTH a live
    // host (delivering literal `"--"`), a silent accepted Unix listener, AND a silent accepted
    // TCP TLS listener (real Ed25519 identity + server pin preparation under one 150ms deadline).
    let dash_ask = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .args([
            "enqueue",
            "--prompt",
            "--",
            "--ask",
            "--home",
            &home_str,
            "--execution",
            "cto",
        ])
        .output()?;
    assert!(
        dash_ask.status.success(),
        "enqueue --prompt -- --ask failed: stderr={}",
        String::from_utf8_lossy(&dash_ask.stderr)
    );
    assert!(dash_ask.stderr.is_empty());
    let dash_stdout = String::from_utf8(dash_ask.stdout)?;
    assert!(!dash_stdout.contains("\"state\""), "{dash_stdout}");
    let dash_dec = sanctuary_wire::decode_ask_response(dash_stdout.trim().as_bytes())
        .map_err(|e| format!("dash ask decode failed: {e}: {dash_stdout}"))?;
    assert_eq!(dash_dec.code, "ok");

    {
        use std::net::TcpListener;
        use std::os::unix::net::UnixListener;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let slow_sock = tmp.path().join("cli-slow-ask.sock");
        let slow_listener = UnixListener::bind(&slow_sock)?;
        slow_listener.set_nonblocking(true)?;
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_ref = Arc::clone(&stop_flag);
        let slow_thread = std::thread::spawn(move || {
            let mut held = Vec::new();
            let dl = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !stop_ref.load(Ordering::Acquire) && std::time::Instant::now() < dl {
                match slow_listener.accept() {
                    Ok((s, _)) => held.push(s),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            drop(held);
        });
        let t0 = std::time::Instant::now();
        let slow_out = Command::new(bin)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", tmp.path())
            .args([
                "enqueue",
                "--prompt",
                "--",
                "--ask",
                "--socket",
                &slow_sock.to_string_lossy(),
                "--execution",
                "cto",
                "--timeout",
                "150ms",
            ])
            .output()?;
        let elapsed = t0.elapsed();
        stop_flag.store(true, Ordering::Release);
        let _ = slow_thread.join();
        assert_eq!(slow_out.status.code(), Some(1));
        assert!(slow_out.stdout.is_empty());
        assert_eq!(String::from_utf8(slow_out.stderr)?, "host_response_unknown\n");
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "process-level ask CLI timeout exceeded bound: {elapsed:?}"
        );

        // Remote TLS path with `--prompt -- --ask` against a silent accepted TCP peer:
        // exercises `client_for_ask` pin parsing + `tls::connect_with_deadline` identity load
        // under one bounded 150ms deadline.
        use std::os::unix::fs::DirBuilderExt as _;
        let tls_dir = tmp.path().join("cli-tls-pin");
        std::fs::DirBuilder::new().mode(0o700).create(&tls_dir)?;
        let fp_out = Command::new(bin)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", tmp.path())
            .args(["tls-fingerprint", "--home", &tls_dir.to_string_lossy(), "--init"])
            .output()?;
        assert!(
            fp_out.status.success(),
            "tls-fingerprint --init failed: stdout={} stderr={}",
            String::from_utf8_lossy(&fp_out.stdout),
            String::from_utf8_lossy(&fp_out.stderr)
        );
        let fp_val: Value = serde_json::from_slice(&fp_out.stdout)?;
        let id_path = fp_val["key_path"]
            .as_str()
            .ok_or("missing key_path")?
            .to_owned();
        let pub_key = fp_val["public_key"]
            .as_str()
            .ok_or("missing public_key")?
            .to_owned();
        let silent_tcp = TcpListener::bind("127.0.0.1:0")?;
        let silent_addr = silent_tcp.local_addr()?.to_string();
        silent_tcp.set_nonblocking(true)?;
        let tcp_stop = Arc::new(AtomicBool::new(false));
        let tcp_stop_ref = Arc::clone(&tcp_stop);
        let tcp_thread = std::thread::spawn(move || {
            let mut held = Vec::new();
            let dl = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !tcp_stop_ref.load(Ordering::Acquire) && std::time::Instant::now() < dl {
                match silent_tcp.accept() {
                    Ok((s, _)) => held.push(s),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            drop(held);
        });
        let t_tls = std::time::Instant::now();
        let tls_slow_out = Command::new(bin)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", tmp.path())
            .args([
                "enqueue",
                "--prompt",
                "--",
                "--ask",
                "--remote",
                &silent_addr,
                "--identity",
                &id_path,
                "--server-key",
                &pub_key,
                "--execution",
                "cto",
                "--timeout",
                "150ms",
            ])
            .output()?;
        let tls_elapsed = t_tls.elapsed();
        tcp_stop.store(true, Ordering::Release);
        let _ = tcp_thread.join();
        assert_eq!(tls_slow_out.status.code(), Some(1));
        assert!(tls_slow_out.stdout.is_empty());
        assert_eq!(
            String::from_utf8(tls_slow_out.stderr)?,
            "remote_host_unavailable\n"
        );
        assert!(
            tls_elapsed < std::time::Duration::from_secs(2),
            "process-level remote TLS ask timeout exceeded bound: {tls_elapsed:?}"
        );
    }

    // Verify `cto` received all 4 asks via `drain` (including literal `--` prompt!).
    let drain = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp.path())
        .args(["drain", "--home", &home_str, "--execution", "cto", "--format", "json"])
        .output()?;
    assert!(drain.status.success());
    let drain_val: Value = serde_json::from_slice(&drain.stdout)?;
    assert_eq!(drain_val["count"], 4, "{drain_val}");
    assert_eq!(drain_val["items"][0]["id"], cid);
    assert_eq!(drain_val["items"][0]["source"], "ask");
    assert_eq!(drain_val["items"][1]["id"], raw_decoded.correlation_id);
    assert_eq!(drain_val["items"][2]["id"], raw_nosock_dec.correlation_id);
    assert_eq!(drain_val["items"][3]["id"], dash_dec.correlation_id);
    assert_eq!(drain_val["items"][3]["prompt"], "--");

    for seat in ["cto", "worker-lead", "locked-seat"] {
        let _ = Command::new(bin)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", tmp.path())
            .args(["stop", "--home", &home_str, "--execution", seat])
            .output();
    }
    Ok(())
}
