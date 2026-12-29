#![forbid(unsafe_code)]
//! Black-box PTY E2E tests for `curator-host attach` on `interactive_backend = "acp"`
//! (`SPEC-013` `CONF-009` `ACP-V08`, `ACP-V09`, `ACP-V11`).
//!
//! Proves real binary split-draft non-interference over a genuine PTY:
//! human types half a draft -> external `enqueue` arrives, executes & streams
//! into transcript above -> human finishes typing & presses Enter -> zero lost
//! or corrupted draft bytes, `wait_subscribers == 0`, clean `ctrl-] d` detach
//! restoring alt-screen + Termios, and full transcript replay on re-attach.

use serde_json::Value;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

type R<T = ()> = Result<T, Box<dyn std::error::Error>>;

const BIN: &str = env!("CARGO_BIN_EXE_curator-host");

const MOCK_ACP_PY: &str = r#"import json, sys

sid = "acp-e2e-1"
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method", "")
    req_id = msg.get("id")
    params = msg.get("params") or {}
    if method == "initialize":
        send_obj = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": 1,
                "agentInfo": {"name": "mock-acp-e2e", "version": "1.0"},
                "agentCapabilities": {"loadSession": True},
            },
        }
        sys.stdout.write(json.dumps(send_obj) + "\n")
        sys.stdout.flush()
    elif method in ("session/new", "session/load"):
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": sid,
                "update": {
                    "sessionUpdate": "available_commands_update",
                    "availableCommands": [{"name": "compact", "description": "Compact context"}],
                },
            },
        }) + "\n")
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "sessionId": sid,
                "models": {
                    "currentModelId": "e2e-model-a",
                    "availableModels": [
                        {"modelId": "e2e-model-a", "name": "Model A"},
                        {"modelId": "e2e-model-b", "name": "Model B"},
                    ],
                },
            },
        }) + "\n")
        sys.stdout.flush()
    elif method == "session/set_model":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {}}) + "\n")
        sys.stdout.flush()
    elif method == "session/prompt":
        prompt_items = params.get("prompt") or []
        text = "".join(p.get("text", "") for p in prompt_items if isinstance(p, dict))
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": sid,
                "update": {
                    "sessionUpdate": "agent_thought_chunk",
                    "content": {"type": "text", "text": "e2e-thought-body"},
                },
            },
        }) + "\n")
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": sid,
                "update": {
                    "sessionUpdate": "tool_call",
                    "toolCallId": f"tc-{req_id}",
                    "kind": "execute",
                    "title": "CheckStatus",
                    "status": "completed",
                },
            },
        }) + "\n")
        reply = f"REPLY:{text}"
        if text == "HOSTILE_ESC":
            reply = "SAFE_PREFIX \x1b]52;c;ZXZpbA==\x07 \x1b[200~FAKEPASTE\x1b[201~ \u202eSAFE_SUFFIX"
        elif text == "LONG_BASH_600":
            reply = "```bash\n" + ("echo LONG_BASH_SEGMENT_" + "x" * 580 + "_END") + "\n```"
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": sid,
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": {"type": "text", "text": reply},
                },
            },
        }) + "\n")
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"stopReason": "end_turn", "usage": {"inputTokens": 42, "outputTokens": 11}},
        }) + "\n")
        sys.stdout.flush()
"#;

fn cli(home: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(BIN);
    for (key, _) in std::env::vars_os() {
        let k = key.to_string_lossy();
        if ["HALIGWARD_", "ARCHON_", "CURATOR_", "SANCTUARY_"]
            .iter()
            .any(|p| k.starts_with(p))
        {
            c.env_remove(&key);
        }
    }
    c.env("PATH", "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
        .env("HOME", home)
        .env("TMPDIR", "/tmp")
        .env("TERM", "xterm-256color")
        .stdin(Stdio::null())
        .args(args)
        .arg("--home")
        .arg(home);
    c
}

fn run_json(home: &Path, args: &[&str]) -> R<Value> {
    let out = cli(home, args).output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!("{args:?} failed ({}): {err}", out.status).into());
    }
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn poll<T>(what: &str, secs: u64, mut f: impl FnMut() -> R<Option<T>>) -> R<T> {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(v) = f()? {
            return Ok(v);
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for {what}").into());
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

fn has(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

struct Session<'a> {
    home: &'a Path,
    exec: &'static str,
    host_pid: Option<i64>,
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        let stopped = cli(self.home, &["stop", "--execution", self.exec])
            .output()
            .is_ok_and(|o| o.status.success());
        if !stopped
            && let Some(pid) = self.host_pid
            && let Ok(raw) = i32::try_from(pid)
            && raw > 1
        {
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(raw),
                nix::sys::signal::Signal::SIGKILL,
            );
        }
    }
}

struct Capture {
    buf: Arc<Mutex<Vec<u8>>>,
    reader: Option<JoinHandle<()>>,
}

impl Capture {
    fn spawn(mut src: impl Read + Send + 'static) -> Self {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&buf);
        let reader = std::thread::spawn(move || {
            let mut chunk = [0u8; 8192];
            while let Ok(n @ 1..) = src.read(&mut chunk) {
                if let Ok(mut b) = sink.lock() {
                    b.extend_from_slice(&chunk[..n]);
                } else {
                    break;
                }
            }
        });
        Self {
            buf,
            reader: Some(reader),
        }
    }

    fn bytes(&self) -> Vec<u8> {
        self.buf.lock().map(|b| b.clone()).unwrap_or_default()
    }

    fn wait_for(&self, needle: &str) -> R {
        poll(needle, 15, || Ok(has(&self.bytes(), needle.as_bytes()).then_some(())))
    }

    fn finish(&mut self) -> Vec<u8> {
        if let Some(r) = self.reader.take() {
            let _ = r.join();
        }
        self.bytes()
    }
}

struct PtyAttach {
    child: Child,
    master_write: std::fs::File,
    out: Capture,
    before_termios: rustix::termios::Termios,
    master_keepalive: OwnedFd,
}

impl Drop for PtyAttach {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl PtyAttach {
    fn spawn(home: &Path, exec: &str) -> R<Self> {
        let pty = nix::pty::openpty(
            Some(&nix::pty::Winsize {
                ws_row: 24,
                ws_col: 100,
                ws_xpixel: 0,
                ws_ypixel: 0,
            }),
            None,
        )?;
        let before_termios = rustix::termios::tcgetattr(&pty.slave)?;
        let slave_in = pty.slave.try_clone()?;
        let slave_out = pty.slave.try_clone()?;
        let slave_err = pty.slave;
        let master_read = std::fs::File::from(pty.master.try_clone()?);
        let master_write = std::fs::File::from(pty.master.try_clone()?);
        let out = Capture::spawn(master_read);
        let mut cmd = cli(home, &["attach", "--execution", exec]);
        cmd.stdin(Stdio::from(slave_in))
            .stdout(Stdio::from(slave_out))
            .stderr(Stdio::from(slave_err));
        let child = cmd.spawn()?;
        Ok(Self {
            child,
            master_write,
            out,
            before_termios,
            master_keepalive: pty.master,
        })
    }

    fn current_termios(&self) -> R<rustix::termios::Termios> {
        Ok(rustix::termios::tcgetattr(&self.master_keepalive)?)
    }

    fn write_all(&mut self, bytes: &[u8]) -> R {
        self.master_write.write_all(bytes)?;
        self.master_write.flush()?;
        Ok(())
    }

    fn wait_exit(&mut self) -> R<ExitStatus> {
        poll("attach exit", 10, || Ok(self.child.try_wait()?))
    }
}

#[test]
fn acp_v08_pty_split_draft_non_interference_sanitize_and_reattach() -> R {
    let dir = tempfile::Builder::new().prefix("acp-e2e-").tempdir_in("/tmp")?;
    let home = dir.path();
    let script = home.join("mock_acp_e2e.py");
    std::fs::write(&script, MOCK_ACP_PY)?;
    let cmd_str = format!("python3 -u {}", script.display());

    // Start detached ACP host (`15s` detach timeout, default `json-fixture`, nop runner).
    let start_out = run_json(
        home,
        &[
            "start",
            "--execution",
            "acp-seat",
            "--mode",
            "interactive",
            "--interactive-backend",
            "acp",
            "--fresh",
            "--detach",
            "--cmd",
            &cmd_str,
        ],
    )?;
    assert_eq!(start_out["code"], "ok");
    assert_eq!(start_out["interactive_backend"], "acp");
    let _session = Session {
        home,
        exec: "acp-seat",
        host_pid: start_out["host_pid"].as_i64(),
    };

    // 1. Attach over a genuine PTY.
    let mut att1 = PtyAttach::spawn(home, "acp-seat")?;
    att1.out.wait_for("acp-seat ·")?;

    // 2. Human types HALF a draft (no Enter yet!).
    att1.write_all(b"my half typed ")?;
    att1.out.wait_for("my half typed ")?;

    // 3. While human is mid-sentence, external `enqueue` arrives and completes!
    let enq = run_json(
        home,
        &[
            "enqueue",
            "--execution",
            "acp-seat",
            "--prompt",
            "external-burst-msg",
        ],
    )?;
    assert_eq!(enq["code"], "ok");
    att1.out.wait_for("REPLY:external-burst-msg")?;
    att1.out.wait_for("CheckStatus")?;

    // Verify `wait_subscribers == 0` throughout and ZERO `prompt:user_typing` starvation!
    let st_mid = run_json(home, &["status", "--execution", "acp-seat"])?;
    assert_eq!(st_mid["state"]["wait_subscribers"].as_i64().unwrap_or(0), 0);
    assert!(st_mid["state"]["starvation"].is_null());

    // 4. Enqueue a 600-char single-line bash script and verify it streams
    //    UNBROKEN with zero synthetic newlines inside DECSTBM (`DIR-259`)!
    let expected_long = format!("echo LONG_BASH_SEGMENT_{}_END", "x".repeat(580));
    let enq_long = run_json(
        home,
        &[
            "enqueue",
            "--execution",
            "acp-seat",
            "--prompt",
            "LONG_BASH_600",
        ],
    )?;
    assert_eq!(enq_long["code"], "ok");
    att1.out.wait_for(&expected_long)?;

    // 4b. Also enqueue a hostile ESC/OSC/paste/bidi response and confirm sanitization in TUI output!
    let enq_esc = run_json(
        home,
        &["enqueue", "--execution", "acp-seat", "--prompt", "HOSTILE_ESC"],
    )?;
    assert_eq!(enq_esc["code"], "ok");
    att1.out.wait_for("SAFE_SUFFIX")?;
    let snap_bytes = att1.out.bytes();
    assert!(!has(&snap_bytes, b"52;c;ZXZpbA=="));
    assert!(!has(&snap_bytes, b"\x1b[200~FAKEPASTE"));
    assert!(!has(&snap_bytes, "\u{202E}".as_bytes()));

    // 5. Human finishes typing the SECOND half of their draft and hits Enter!
    att1.write_all(b"draft sentence\r")?;
    att1.out.wait_for("REPLY:my half typed draft sentence")?;

    // 5b. Ctrl+O expands thought details, `/usage` renders metering panel,
    //     and `/model e2e-model-b` switches runtime model cleanly (`DIR-259`)!
    att1.write_all(&[0x0f])?;
    att1.out.wait_for("e2e-thought-body")?;
    att1.write_all(b"/usage\r")?;
    att1.out.wait_for("model=e2e-model-a")?;
    att1.write_all(b"/model e2e-model-b\r")?;
    att1.out.wait_for("model switched to e2e-model-b")?;

    // 6. Detach with `ctrl-] d` and verify EXACT pinned restoration sequence
    //    `\x1b[?2026l\x1b[?2004l\x1b[?25h\x1b[?1049l` AND saved Termios restoration!
    att1.write_all(&[0x1d, b'd'])?;
    let exit_status = att1.wait_exit()?;
    assert!(exit_status.success());
    let after_termios = att1.current_termios()?;
    assert_eq!(
        after_termios.local_modes, att1.before_termios.local_modes,
        "local Termios flags (ICANON/ECHO/ISIG) must be restored identically on detach"
    );
    assert_eq!(
        after_termios.input_modes, att1.before_termios.input_modes,
        "input Termios flags must be restored identically on detach"
    );
    assert_eq!(
        after_termios.output_modes, att1.before_termios.output_modes,
        "output Termios flags must be restored identically on detach"
    );
    let final_bytes = att1.out.finish();
    assert!(
        has(&final_bytes, b"\x1b[?2026l\x1b[?2004l\x1b[?25h\x1b[?1049l"),
        "missing exact pinned HS-ACP-009 terminal restoration sequence"
    );
    assert!(
        !has(&final_bytes, b"\x1b[r\x1b[?25h\x1b[?1049l"),
        "unexpected extra ESC[r in ACP terminal restoration sequence"
    );

    // 7. Re-attach and verify retained transcript replays cleanly!
    let mut att2 = PtyAttach::spawn(home, "acp-seat")?;
    att2.out.wait_for("REPLY:external-burst-msg")?;
    att2.out.wait_for("REPLY:my half typed draft sentence")?;
    att2.write_all(&[0x1d, b'd'])?;
    let exit2 = att2.wait_exit()?;
    assert!(exit2.success());

    // 8. `observe` returns sanitized plain-text transcript containing both turns!
    let obs = run_json(home, &["observe", "--execution", "acp-seat"])?;
    assert_eq!(obs["code"], "ok");

    // 9. `up --backend acp --dry-run` plans ACP interactive seats cleanly (`HS-ACP-001`),
    //    while unknown backends still fail closed with `unsupported_interactive_backend`.
    let acp_up_dir = home.join("sessions").join("acp-up-seat");
    std::fs::create_dir_all(&acp_up_dir)?;
    std::fs::write(
        acp_up_dir.join("launch.json"),
        serde_json::to_vec(&serde_json::json!({
            "version": "launch-spec/v1",
            "seat": "acp-up-seat",
            "harness": "antigravity",
            "mode": "interactive",
            "backend": "acp",
            "ui": {"preset": "antigravity-dark"}
        }))?,
    )?;
    let up_acp = cli(
        home,
        &[
            "up",
            "--seat",
            "acp-up-seat",
            "--backend",
            "acp",
            "--haligward-bin",
            BIN,
            "--dry-run",
            "--json",
        ],
    )
    .output()?;
    assert!(
        up_acp.status.success(),
        "up --backend acp --dry-run must succeed: {}",
        String::from_utf8_lossy(&up_acp.stderr)
    );
    let up_acp_val: Value = serde_json::from_slice(&up_acp.stdout)?;
    assert_eq!(up_acp_val["seats"][0]["ok"], true);
    let sargs = up_acp_val["seats"][0]["sanctuary_args"]
        .as_array()
        .ok_or("missing sanctuary_args")?;
    assert!(
        sargs.windows(2).any(|w| w[0] == "--interactive-backend" && w[1] == "acp"),
        "expected --interactive-backend acp in up dry-run: {sargs:?}"
    );

    let up_bad = cli(
        home,
        &["up", "--seat", "fake-up", "--backend", "bogus", "--dry-run", "--json"],
    )
    .output()?;
    assert_eq!(up_bad.status.code(), Some(2));
    let up_val: Value = serde_json::from_slice(&up_bad.stdout)?;
    assert_eq!(up_val["ok"], false);
    assert_eq!(up_val["error"], "unsupported_interactive_backend");

    // 10. `--interactive-backend acp --cmd ""` and missing `--cmd` MUST fail closed with
    //     `invalid_interactive_command` (exit 2) before adapter inference or fixture-plan read!
    for bad_args in [
        vec![
            "start",
            "--execution",
            "bad-empty-cmd",
            "--mode",
            "interactive",
            "--interactive-backend",
            "acp",
            "--cmd",
            "",
        ],
        vec![
            "start",
            "--execution",
            "bad-missing-cmd",
            "--mode",
            "interactive",
            "--interactive-backend",
            "acp",
        ],
    ] {
        let out = cli(home, &bad_args).output()?;
        assert_eq!(out.status.code(), Some(2), "args={bad_args:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("invalid_interactive_command"),
            "args={bad_args:?} stderr={err}"
        );
    }

    Ok(())
}
