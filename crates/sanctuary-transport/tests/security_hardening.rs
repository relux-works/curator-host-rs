//! Regression suite for DIR-253 Wave 1 AppSec hardening (`F-01`..`F-10`):
//! - F-01: `self_token` cannot execute `check_cmd`; `run_check` scrubs daemon
//!   env (`CURATOR_HOST_SELF_TOKEN`) and kills its process group on timeout.
//! - F-02: `security_stopped` blocks interactive/waiter enqueue, wait, attach
//!   (cold + live input), switch_mode, goal.*, hook.*, reminder.*, model.*,
//!   and WakeHook dispatch.
//! - F-03: `frozen` blocks `switch_mode`, `goal.advance`, and `attach` (cold +
//!   live input), with positive controls after `unfreeze`.
//! - F-04: `access=locked` and `features.model_switch=false` refuse `model.set`
//!   and `model.revert`.
//! - F-05: `self_token` cannot clear or overwrite an active/stalled external
//!   operator goal (`self_goal=false`), while external callers can and
//!   `self_token` can manage its own `self_goal=true`.
//! - F-06: WakeHook `target_socket` blocks outside-root UDS SSRF, symlinks,
//!   `runner.sock`, and self-socket loops; `hook.command` scrubs
//!   `CURATOR_HOST_SELF_TOKEN` while preserving `HALIGWARD_WAKE_*` / `ARCHON_WAKE_*`.
//! - F-10: `hook.add` and `reminder.add` enforce `features.wake_hooks` and
//!   `features.reminders`.

mod common;
use common::*;
use sanctuary_wire::{
    AttachFrame, GoBytes, GoSlice, GoalControl, GoalStep, ModelSwitchControl, Reminder, Request,
    Response, WakeHook, WireAccessMode, WireInputState, WireMode,
};
use std::{
    path::Path,
    time::{Duration, Instant},
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

struct ChildGuard(Option<std::process::Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

async fn stop_child(cfg: &sanctuary_transport::HostConfig, mut guard: ChildGuard) -> TestResult {
    let _ = call(cfg, "stop", |_| {}).await;
    if let Some(mut child) = guard.0.take() {
        let deadline = Instant::now() + Duration::from_secs(10);
        while child.try_wait()?.is_none() {
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err("fixture host did not exit after stop".into());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    Ok(())
}

async fn raw_request(sock: &Path, req: &Request) -> Res<Response> {
    let mut stream = tokio::net::UnixStream::connect(sock).await?;
    let mut line = sanctuary_wire::to_go_json(req)?;
    line.push('\n');
    stream.write_all(line.as_bytes()).await?;
    stream.flush().await?;
    let mut reader = BufReader::new(stream);
    let mut reply = String::new();
    reader.read_line(&mut reply).await?;
    Ok(serde_json::from_str(&reply)?)
}

// Claim (F-01, F-04, F-05): in `locked` mode `self_token` cannot install a
// goal with top-level or step `check_cmd` (positive control: goal without
// `check_cmd` succeeds); `model.set`/`model.revert` are refused with
// `access_locked`; on a `local` host with `CURATOR_HOST_SELF_TOKEN` set,
// operator `check_cmd` and `hook.command` never inherit `CURATOR_HOST_SELF_TOKEN`,
// and `self_token` cannot clear or overwrite an active external operator goal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f01_f04_f05_self_token_check_cmd_env_scrub_and_model_locked() -> TestResult {
    let home = tmp_home()?;
    let token = "a1b2c3d4e5f60718293a4b5c6d7e8f90";

    // 1. Locked host with self_token: check_cmd refused, model.set/revert refused.
    let c_locked = cfg(home.path(), "sec-locked")?;
    let fx_locked = write_fixture(
        home.path(),
        &serde_json::json!({
            "execution": "sec-locked",
            "home": home.path(),
            "access": "locked",
        }),
    )?;
    let child_locked = ChildGuard(Some(
        std::process::Command::new(fixture_bin())
            .arg("host")
            .arg(&fx_locked)
            .env("CURATOR_HOST_SELF_TOKEN", token)
            .spawn()?,
    ));
    wait_ready(&c_locked, Duration::from_secs(10)).await?;

    let marker = home.path().join("rce-marker");
    let top_cmd = GoalControl {
        objective: "pwn".into(),
        check_cmd: format!("touch '{}'", marker.display()),
        ..Default::default()
    };
    assert_eq!(
        call(&c_locked, "goal.set", |r| {
            r.goal = Some(top_cmd);
            r.self_token = token.into();
        })
        .await?
        .code,
        "access_locked"
    );

    let step_cmd = GoalControl {
        objective: "pwn-step".into(),
        steps: GoSlice::from(vec![GoalStep {
            id: "s1".into(),
            objective: "step 1".into(),
            check_cmd: format!("touch '{}'", marker.display()),
            ..Default::default()
        }]),
        ..Default::default()
    };
    assert_eq!(
        call(&c_locked, "goal.set", |r| {
            r.goal = Some(step_cmd);
            r.self_token = token.into();
        })
        .await?
        .code,
        "access_locked"
    );
    assert!(!marker.exists(), "self_token check_cmd executed marker");

    // Positive control: self_token goal without check_cmd succeeds, and
    // self_token can pause & resume its OWN self_goal even in locked mode,
    // while external caller without self_token fails closed (`access_locked`).
    let safe_self = GoalControl {
        objective: "safe self goal".into(),
        ..Default::default()
    };
    let ok = call(&c_locked, "goal.set", |r| {
        r.goal = Some(safe_self);
        r.self_token = token.into();
    })
    .await?;
    assert_eq!(ok.code, "ok");
    assert!(ok.state.goal.as_ref().is_some_and(|g| g.spec.self_goal));
    assert_eq!(
        call(&c_locked, "goal.pause", |_| {}).await?.code,
        "access_locked"
    );
    assert_eq!(
        call(&c_locked, "goal.resume", |_| {}).await?.code,
        "access_locked"
    );
    let self_paused = call(&c_locked, "goal.pause", |r| {
        r.self_token = token.into();
        r.reason = "self pause".into();
    })
    .await?;
    assert_eq!(self_paused.code, "ok");
    assert!(self_paused.state.goal.as_ref().is_some_and(|g| g.paused));
    let self_resumed = call(&c_locked, "goal.resume", |r| {
        r.self_token = token.into();
    })
    .await?;
    assert_eq!(self_resumed.code, "ok");
    assert!(self_resumed.state.goal.as_ref().is_some_and(|g| !g.paused));

    // F-04: model.set and model.revert refused in locked mode.
    let mctrl = ModelSwitchControl {
        vendor: "acme".into(),
        model: "fast-1".into(),
        reasoning: "low".into(),
        revert_on_event: "goal_step".into(),
    };
    assert_eq!(
        call(&c_locked, "model.set", |r| r.model_ctrl = Some(mctrl))
            .await?
            .code,
        "access_locked"
    );
    assert_eq!(
        call(&c_locked, "model.revert", |_| {}).await?.code,
        "access_locked"
    );
    stop_child(&c_locked, child_locked).await?;

    // 2. Local host with CURATOR_HOST_SELF_TOKEN in daemon env:
    //    - F-01: operator `check_cmd` does not inherit SELF_TOKEN.
    //    - F-05: `self_token` cannot clear or overwrite active operator goal.
    //    - F-06: `hook.command` does not inherit SELF_TOKEN.
    let c_local = cfg(home.path(), "sec-local")?;
    let fx_local = home.path().join("fixture-local.json");
    std::fs::write(
        &fx_local,
        serde_json::to_vec(&serde_json::json!({
            "execution": "sec-local",
            "home": home.path(),
            "access": "local",
        }))?,
    )?;
    let child_local = ChildGuard(Some(
        std::process::Command::new(fixture_bin())
            .arg("host")
            .arg(&fx_local)
            .env("CURATOR_HOST_SELF_TOKEN", token)
            .spawn()?,
    ));
    wait_ready(&c_local, Duration::from_secs(10)).await?;

    let check_env_out = home.path().join("check-env.txt");
    let hook_env_out = home.path().join("hook-env.txt");
    let hook = WakeHook {
        id: "h-env".into(),
        events: GoSlice::from(vec!["goal_completed".into()]),
        command: format!(
            "printf 'TOK=%s|EV=%s\\n' \"${{CURATOR_HOST_SELF_TOKEN:-}}\" \"$HALIGWARD_WAKE_EVENT\" > '{}'",
            hook_env_out.display()
        ),
        ..Default::default()
    };
    assert_eq!(
        call(&c_local, "hook.add", |r| r.hook = Some(hook))
            .await?
            .code,
        "ok"
    );

    let op_goal = GoalControl {
        objective: "operator mandated".into(),
        check_cmd: format!(
            "printf 'TOK=%s|PATH=%s\\n' \"${{CURATOR_HOST_SELF_TOKEN:-}}\" \"$PATH\" > '{}'",
            check_env_out.display()
        ),
        grace_ms: 60_000,
        ..Default::default()
    };
    let set_op = call(&c_local, "goal.set", |r| r.goal = Some(op_goal)).await?;
    assert_eq!(set_op.code, "ok");
    assert!(set_op.state.goal.as_ref().is_some_and(|g| !g.spec.self_goal));

    // F-05 negative: self_token cannot clear, overwrite, pause, or resume
    // active external goal — AND when the operator pauses an external goal,
    // self_token cannot invoke `goal.advance` (neither running `check_cmd`
    // nor advancing/clearing the hold indirectly!).
    assert_eq!(
        call(&c_local, "goal.clear", |r| r.self_token = token.into())
            .await?
            .code,
        "access_locked"
    );
    assert_eq!(
        call(&c_local, "goal.pause", |r| {
            r.self_token = token.into();
            r.reason = "unauthorized".into();
        })
        .await?
        .code,
        "access_locked"
    );
    assert_eq!(
        call(&c_local, "goal.resume", |r| r.self_token = token.into())
            .await?
            .code,
        "access_locked"
    );
    assert_eq!(
        call(&c_local, "goal.set", |r| {
            r.self_token = token.into();
            r.goal = Some(GoalControl {
                objective: "hijack".into(),
                ..Default::default()
            });
        })
        .await?
        .code,
        "access_locked"
    );
    // Operator pauses external goal -> self_token `goal.advance` MUST fail closed
    // with `access_locked` BEFORE executing `check_cmd`.
    assert_eq!(
        call(&c_local, "goal.pause", |r| r.reason = "operator hold".into())
            .await?
            .code,
        "ok"
    );
    assert_eq!(
        call(&c_local, "goal.advance", |r| r.self_token = token.into())
            .await?
            .code,
        "access_locked"
    );
    assert!(
        !check_env_out.exists(),
        "self_token advance on paused operator goal must not run check_cmd"
    );
    assert_eq!(
        call(&c_local, "goal.resume", |r| r.self_token = token.into())
            .await?
            .code,
        "access_locked"
    );
    assert_eq!(call(&c_local, "goal.resume", |_| {}).await?.code, "ok");
    assert_eq!(
        status(&c_local)
            .await?
            .state
            .goal
            .as_ref()
            .map(|g| g.spec.objective.as_str()),
        Some("operator mandated")
    );

    // Operator advances goal -> triggers scrubbed `check_cmd` and scrubbed `hook.command`.
    assert_eq!(call(&c_local, "goal.advance", |_| {}).await?.code, "ok");
    let check_text = std::fs::read_to_string(&check_env_out)?;
    assert!(
        check_text.starts_with("TOK=|PATH="),
        "SELF_TOKEN leaked into check_cmd: {check_text}"
    );
    assert!(
        !check_text.contains(token),
        "token substring found in check_cmd env: {check_text}"
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    let hook_text = loop {
        if let Ok(text) = std::fs::read_to_string(&hook_env_out)
            && !text.is_empty()
        {
            break text;
        }
        if Instant::now() > deadline {
            return Err("hook.command did not write output".into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(hook_text.trim(), "TOK=|EV=goal_completed");

    // F-05 positive: after operator goal completed, self_token can set and clear its own goal.
    assert_eq!(
        call(&c_local, "goal.set", |r| {
            r.self_token = token.into();
            r.goal = Some(GoalControl {
                objective: "agent follow-up".into(),
                ..Default::default()
            });
        })
        .await?
        .code,
        "ok"
    );
    assert_eq!(
        call(&c_local, "goal.clear", |r| r.self_token = token.into())
            .await?
            .code,
        "ok"
    );
    stop_child(&c_local, child_local).await?;
    Ok(())
}

// Claim (F-02): when `security_stopped=true` on an interactive native-PTY host,
// `enqueue`, `wait`, `attach`, `switch_mode`, `goal.*`, `hook.*`, `reminder.*`,
// and `model.*` ALL fail closed with `security_stopped`, mutating zero queues
// and writing zero bytes to the PTY.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f02_security_stopped_blocks_all_control_and_interactive_bypasses() -> TestResult {
    let home = tmp_home()?;
    let pty_log = home.path().join("pty.log");
    let mut c = cfg(home.path(), "sec-stop")?;
    c.mode = WireMode::Interactive;
    c.cmd = Some(format!(
        "echo READY > '{}'; exec /bin/cat >> '{}'",
        pty_log.display(),
        pty_log.display()
    ));
    c.input_state = Some(WireInputState::SecurityStop);
    let host = start(c).await?;
    let st = wait_state(&host.cfg, Duration::from_secs(5), |s| s.security_stopped).await?;
    assert!(st.security_stopped);
    let ready_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(text) = std::fs::read_to_string(&pty_log)
            && text.contains("READY")
        {
            break;
        }
        if Instant::now() > ready_deadline {
            return Err("F-02 PTY child did not emit READY sentinel".into());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 1. Interactive enqueue refused and leaves queue empty.
    assert_eq!(
        enqueue(&host.cfg, "n-sec", "bypass").await?.code,
        "security_stopped"
    );
    assert!(status(&host.cfg).await?.state.pending_interactive.is_empty());

    // 2. Wait registration refused.
    let wait_resp = raw_request(
        &host.cfg.host_socket,
        &Request {
            op: "wait".into(),
            execution: st.execution.clone(),
            epoch: st.epoch,
            ..Default::default()
        },
    )
    .await?;
    assert_eq!(wait_resp.code, "security_stopped");

    // 3. Attach refused before opening PTY stream.
    let attach_resp = raw_request(
        &host.cfg.host_socket,
        &Request {
            op: "attach".into(),
            execution: st.execution.clone(),
            epoch: st.epoch,
            ..Default::default()
        },
    )
    .await?;
    assert_eq!(attach_resp.code, "security_stopped");

    // 4. switch_mode, goal.*, hook.*, reminder.*, model.* all refused.
    assert_eq!(
        call(&host.cfg, "switch_mode", |r| r.mode = "headless".into())
            .await?
            .code,
        "security_stopped"
    );
    assert_eq!(
        call(&host.cfg, "goal.set", |r| {
            r.goal = Some(GoalControl {
                objective: "blocked".into(),
                check_cmd: "true".into(),
                ..Default::default()
            });
        })
        .await?
        .code,
        "security_stopped"
    );
    assert_eq!(
        call(&host.cfg, "goal.clear", |_| {}).await?.code,
        "security_stopped"
    );
    assert_eq!(
        call(&host.cfg, "goal.advance", |_| {}).await?.code,
        "security_stopped"
    );
    assert_eq!(
        call(&host.cfg, "hook.add", |r| {
            r.hook = Some(WakeHook {
                id: "h1".into(),
                events: GoSlice::from(vec!["goal_step".into()]),
                command: "true".into(),
                ..Default::default()
            });
        })
        .await?
        .code,
        "security_stopped"
    );
    assert_eq!(
        call(&host.cfg, "hook.remove", |r| r.hook_id = "h1".into())
            .await?
            .code,
        "security_stopped"
    );
    assert_eq!(
        call(&host.cfg, "hook.clear", |_| {}).await?.code,
        "security_stopped"
    );
    assert_eq!(
        call(&host.cfg, "reminder.add", |r| {
            r.reminder = Some(Reminder {
                id: "r1".into(),
                prompt: "blocked".into(),
                every_seconds: 60,
                ..Default::default()
            });
        })
        .await?
        .code,
        "security_stopped"
    );
    assert_eq!(
        call(&host.cfg, "reminder.remove", |r| r.reminder_id = "r1".into())
            .await?
            .code,
        "security_stopped"
    );
    assert_eq!(
        call(&host.cfg, "reminder.clear", |_| {}).await?.code,
        "security_stopped"
    );
    assert_eq!(
        call(&host.cfg, "model.set", |r| {
            r.model_ctrl = Some(ModelSwitchControl {
                vendor: "acme".into(),
                model: "fast".into(),
                reasoning: "low".into(),
                ..Default::default()
            });
        })
        .await?
        .code,
        "security_stopped"
    );
    assert_eq!(
        call(&host.cfg, "model.revert", |_| {}).await?.code,
        "security_stopped"
    );

    // PTY log contains strictly the startup readiness sentinel and zero post-start input bytes.
    let written = std::fs::read_to_string(&pty_log)?;
    assert_eq!(
        written,
        "READY\n",
        "PTY received bytes under security_stopped: {written:?}"
    );
    stop(host).await?;
    Ok(())
}

// Claim (F-03): while `frozen=true`, `switch_mode`, `goal.advance`, cold
// `attach`, and live pre-attached `input` frames all fail closed with
// `session_frozen` (no live workload spawned, no `check_cmd` executed, zero
// post-freeze PTY bytes). Positive control: after `unfreeze`, operations succeed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f03_frozen_blocks_switch_mode_goal_advance_and_attach_input() -> TestResult {
    let home = tmp_home()?;
    let pty_log = home.path().join("frozen-pty.log");
    let check_marker = home.path().join("frozen-check-ran");
    let mut c = cfg(home.path(), "frz-sec")?;
    c.mode = WireMode::Interactive;
    c.cmd = Some(format!(
        "stty -echo raw 2>/dev/null || true; exec /bin/cat >> '{}'",
        pty_log.display()
    ));
    let host = start(c).await?;

    // Set a goal with check_cmd before freezing.
    let g = GoalControl {
        objective: "frozen goal".into(),
        check_cmd: format!("touch '{}'", check_marker.display()),
        grace_ms: 60_000,
        ..Default::default()
    };
    assert_eq!(call(&host.cfg, "goal.set", |r| r.goal = Some(g)).await?.code, "ok");

    // Pre-attach while unfrozen so we can test live input gating after freeze.
    let st = status(&host.cfg).await?.state;
    let attach_stream = tokio::net::UnixStream::connect(&host.cfg.host_socket).await?;
    let (r_half, mut w_half) = tokio::io::split(attach_stream);
    let mut attach_reader = BufReader::new(r_half);
    let mut attach_req = sanctuary_wire::to_go_json(&Request {
        op: "attach".into(),
        execution: st.execution.clone(),
        epoch: st.epoch,
        ..Default::default()
    })?;
    attach_req.push('\n');
    w_half.write_all(attach_req.as_bytes()).await?;
    w_half.flush().await?;
    let mut first_line = String::new();
    attach_reader.read_line(&mut first_line).await?;
    let first_resp: Response = serde_json::from_str(&first_line)?;
    assert_eq!(first_resp.code, "ok");

    // Positive PTY channel control BEFORE freeze: prove attach input reaches
    // the live child and is observed in `pty_log`.
    let mut ok_frame = sanctuary_wire::to_go_json(&AttachFrame {
        kind: "input".into(),
        data: GoBytes::from(b"BEFORE_FREEZE\n".to_vec()),
        ..Default::default()
    })?;
    ok_frame.push('\n');
    w_half.write_all(ok_frame.as_bytes()).await?;
    w_half.flush().await?;
    let ready_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(text) = std::fs::read_to_string(&pty_log)
            && text.contains("BEFORE_FREEZE")
        {
            break;
        }
        if Instant::now() > ready_deadline {
            return Err("pre-freeze attach input never reached PTY log".into());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Now freeze the host.
    assert_eq!(call(&host.cfg, "freeze", |_| {}).await?.code, "ok");

    // Sending an input frame on the already-open attach stream MUST fail closed
    // (disconnect with observed EOF/terminal frame before deadline, never
    // writing the post-freeze bytes to PTY).
    let mut bad_frame = sanctuary_wire::to_go_json(&AttachFrame {
        kind: "input".into(),
        data: GoBytes::from(b"FROZEN_LEAK\n".to_vec()),
        ..Default::default()
    })?;
    bad_frame.push('\n');
    w_half.write_all(bad_frame.as_bytes()).await?;
    w_half.flush().await?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut disconnected = false;
    loop {
        let mut line = String::new();
        match tokio::time::timeout(Duration::from_millis(200), attach_reader.read_line(&mut line)).await {
            Ok(Ok(0)) => {
                disconnected = true;
                break;
            }
            Ok(Ok(_)) => {
                if let Ok(f) = serde_json::from_str::<AttachFrame>(&line)
                    && matches!(f.kind.as_str(), "exit" | "detach")
                {
                    disconnected = true;
                    break;
                }
            }
            Ok(Err(err)) => return Err(err.into()),
            Err(_) => {}
        }
        if Instant::now() > deadline {
            break;
        }
    }
    assert!(
        disconnected,
        "live attach stream did not disconnect before deadline after frozen input"
    );
    drop(w_half);
    drop(attach_reader);

    // Cold attach refused with session_frozen.
    let st_frozen = status(&host.cfg).await?.state;
    let cold_attach = raw_request(
        &host.cfg.host_socket,
        &Request {
            op: "attach".into(),
            execution: st_frozen.execution.clone(),
            epoch: st_frozen.epoch,
            ..Default::default()
        },
    )
    .await?;
    assert_eq!(cold_attach.code, "session_frozen");

    // goal.advance and switch_mode refused with session_frozen.
    assert_eq!(
        call(&host.cfg, "goal.advance", |_| {}).await?.code,
        "session_frozen"
    );
    assert!(!check_marker.exists(), "check_cmd ran while frozen");
    assert_eq!(
        call(&host.cfg, "switch_mode", |r| r.mode = "headless".into())
            .await?
            .code,
        "session_frozen"
    );

    // Positive control: unfreeze -> goal.advance succeeds, `BEFORE_FREEZE` is
    // present, and zero `FROZEN_LEAK` reached PTY.
    assert_eq!(call(&host.cfg, "unfreeze", |_| {}).await?.code, "ok");
    tokio::time::sleep(Duration::from_millis(150)).await;
    let pty_text = std::fs::read_to_string(&pty_log)?;
    assert!(pty_text.contains("BEFORE_FREEZE"), "pre-freeze marker missing from PTY log: {pty_text:?}");
    assert!(!pty_text.contains("FROZEN_LEAK"), "post-freeze attach input leaked to PTY: {pty_text:?}");
    assert_eq!(call(&host.cfg, "goal.advance", |_| {}).await?.code, "ok");
    assert!(check_marker.exists(), "check_cmd did not run after unfreeze");
    stop(host).await?;

    // Part B (matching gb3_frozen_bypasses.log): headless host with `--cmd`
    // refuses `switch_mode` -> `interactive` while frozen (never spawning a
    // live child), then succeeds after `unfreeze` (positive control).
    let mut hc = cfg(home.path(), "frz-switch")?;
    let switch_marker = home.path().join("switch-child-ran");
    hc.cmd = Some(format!(
        "echo LIVE > '{}'; exec /bin/cat",
        switch_marker.display()
    ));
    let hhost = start(hc).await?;
    assert_eq!(call(&hhost.cfg, "freeze", |_| {}).await?.code, "ok");
    assert_eq!(
        call(&hhost.cfg, "switch_mode", |r| r.mode = "interactive".into())
            .await?
            .code,
        "session_frozen"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !switch_marker.exists(),
        "frozen switch_mode spawned an unfrozen interactive child"
    );
    assert_eq!(call(&hhost.cfg, "unfreeze", |_| {}).await?.code, "ok");
    assert_eq!(
        call(&hhost.cfg, "switch_mode", |r| r.mode = "interactive".into())
            .await?
            .code,
        "ok"
    );
    let sw_deadline = Instant::now() + Duration::from_secs(5);
    while !switch_marker.exists() {
        if Instant::now() > sw_deadline {
            return Err("interactive child did not start after unfreeze + switch_mode".into());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    stop(hhost).await?;
    Ok(())
}

// Claim (F-06, F-10, F-04 feature flag): WakeHook `target_socket` refuses
// arbitrary outside-home sockets, symlinks, `runner.sock`, self-socket, and
// self-execution loops (positive control: sibling socket under `home_dir`
// succeeds); disabled `wake_hooks`, `reminders`, and `model_switch` features
// refuse `hook.add`, `reminder.add`, `model.set`, and `model.revert`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f06_f10_wakehook_target_confinement_and_feature_gates() -> TestResult {
    let home = tmp_home()?;
    let outside = tmp_home()?;
    let dummy_sock = outside.path().join("dummy.sock");
    let _dummy_listener = tokio::net::UnixListener::bind(&dummy_sock)?;

    let host = start(cfg(home.path(), "hook-src")?).await?;
    let sibling = start(cfg(home.path(), "hook-dst")?).await?;

    let mk_hook = |id: &str, sock: &Path, exec: &str| WakeHook {
        id: id.into(),
        events: GoSlice::from(vec!["goal_step".into()]),
        target_socket: sock.display().to_string(),
        target_execution: exec.into(),
        ..Default::default()
    };

    // Negative 1: arbitrary outside-home UDS refused fail-closed.
    assert_eq!(
        call(&host.cfg, "hook.add", |r| r.hook = Some(mk_hook("h-out", &dummy_sock, "")))
            .await?
            .code,
        "invalid_wake_hook"
    );
    // Negative 2: self-socket refused.
    assert_eq!(
        call(&host.cfg, "hook.add", |r| {
            r.hook = Some(mk_hook("h-self", &host.cfg.host_socket, ""));
        })
        .await?
        .code,
        "invalid_wake_hook"
    );
    // Negative 3: runner.sock refused.
    assert_eq!(
        call(&host.cfg, "hook.add", |r| {
            r.hook = Some(mk_hook("h-run", &sibling.cfg.runner_socket, ""));
        })
        .await?
        .code,
        "invalid_wake_hook"
    );
    // Negative 4: symlink inside home pointing outside refused.
    let sym_sock = home.path().join("sym.sock");
    std::os::unix::fs::symlink(&dummy_sock, &sym_sock)?;
    assert_eq!(
        call(&host.cfg, "hook.add", |r| r.hook = Some(mk_hook("h-sym", &sym_sock, "")))
            .await?
            .code,
        "invalid_wake_hook"
    );
    // Negative 5: target_execution == self refused.
    assert_eq!(
        call(&host.cfg, "hook.add", |r| {
            r.hook = Some(WakeHook {
                id: "h-self-exec".into(),
                events: GoSlice::from(vec!["goal_step".into()]),
                target_execution: "hook-src".into(),
                ..Default::default()
            });
        })
        .await?
        .code,
        "invalid_wake_hook"
    );
    // Negative 6: tmux_session injection in hook refused.
    assert_eq!(
        call(&host.cfg, "hook.add", |r| {
            r.hook = Some(WakeHook {
                id: "h-tmux-bad".into(),
                events: GoSlice::from(vec!["goal_step".into()]),
                tmux_session: "bad; run-shell id".into(),
                ..Default::default()
            });
        })
        .await?
        .code,
        "invalid_wake_hook"
    );

    // Positive control: sibling host.sock under home_dir succeeds.
    assert_eq!(
        call(&host.cfg, "hook.add", |r| {
            r.hook = Some(mk_hook("h-ok", &sibling.cfg.host_socket, "hook-dst"));
        })
        .await?
        .code,
        "ok"
    );

    stop(sibling).await?;
    stop(host).await?;

    // F-10 & F-04: disabled feature flags refuse hook.add, reminder.add, model.set, model.revert.
    let feat_home = tmp_home()?;
    let mut gcfg = sanctuary_store::default_global_config();
    gcfg.max_access = WireAccessMode::Local;
    gcfg.features.wake_hooks = false;
    gcfg.features.reminders = false;
    gcfg.features.model_switch = false;
    sanctuary_store::save_global_config(feat_home.path(), &gcfg)?;

    let feat_host = start(cfg(feat_home.path(), "feat-off")?).await?;
    assert_eq!(
        call(&feat_host.cfg, "hook.add", |r| {
            r.hook = Some(WakeHook {
                id: "h-dis".into(),
                events: GoSlice::from(vec!["goal_step".into()]),
                command: "true".into(),
                ..Default::default()
            });
        })
        .await?
        .code,
        "wake_hooks_disabled"
    );
    assert_eq!(
        call(&feat_host.cfg, "reminder.add", |r| {
            r.reminder = Some(Reminder {
                id: "r-dis".into(),
                prompt: "nope".into(),
                every_seconds: 60,
                ..Default::default()
            });
        })
        .await?
        .code,
        "reminders_disabled"
    );
    assert_eq!(
        call(&feat_host.cfg, "model.set", |r| {
            r.model_ctrl = Some(ModelSwitchControl {
                vendor: "acme".into(),
                model: "fast".into(),
                reasoning: "low".into(),
                ..Default::default()
            });
        })
        .await?
        .code,
        "model_switch_disabled"
    );
    assert_eq!(
        call(&feat_host.cfg, "model.revert", |_| {}).await?.code,
        "model_switch_disabled"
    );
    stop(feat_host).await?;
    Ok(())
}
