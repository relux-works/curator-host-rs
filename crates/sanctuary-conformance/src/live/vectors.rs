use super::*;
use std::{
    os::fd::{AsFd, AsRawFd},
    os::unix::net::UnixListener,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

pub(super) fn strict_uds(binary: &Path) -> Result<()> {
    let fixture = Fixture::new()?;
    let mut daemon = Daemon::start(&fixture, binary, "strict", &[])?;
    let before = daemon.status()?;
    for raw in [
        b"{\"op\":\"status\",\"unknown\":true}\n".as_slice(),
        b"{\"op\":\"enqueue\",\"notice\":{\"id\":\"x\",\"prompt\":\"x\",\"unknown\":true}}\n",
        b"{\"op\":\"goal.set\",\"goal\":{\"steps\":[{\"objective\":\"x\",\"unknown\":true}]}}\n",
    ] {
        ensure!(
            raw_rpc(&daemon.socket, raw)?["code"] == "invalid_frame",
            "unknown fields accepted"
        );
    }
    let mut oversized = b"{\"op\":\"status\",\"execution\":\"".to_vec();
    oversized.resize(MAX_FRAME_BYTES + 1, b'x');
    oversized.extend_from_slice(b"\"}\n");
    ensure!(
        raw_rpc(&daemon.socket, &oversized)?["code"] == "frame_too_large",
        "oversized frame accepted"
    );
    ensure!(
        rpc(&daemon.socket, &json!({"op":"not_an_operation"}))?["code"] == "unsupported_operation",
        "unknown op admitted"
    );
    let response = rpc(
        &daemon.socket,
        &json!({"op":"enqueue","execution":"strict","epoch":0,"notice":{"id":"stale","prompt":"x"}}),
    )?;
    ensure!(
        response["code"] == "stale_session",
        "stale epoch admitted: {response}"
    );
    let after = daemon.status()?;
    ensure!(
        after["state"]["sequence"] == before["state"]["sequence"]
            && after["state"]["records"] == before["state"]["records"],
        "negative frames mutated state"
    );
    daemon.stop()
}
fn interactive<'a>(fixture: &'a Fixture, binary: &Path, name: &str) -> Result<Daemon<'a>> {
    let script = fixture.script(
        &format!("{name}-tty"),
        "printf '> human draft'; exec /bin/cat",
    )?;
    Daemon::start(
        fixture,
        binary,
        name,
        &[
            "--mode=interactive",
            "--interactive-backend=native",
            "--cmd",
            &path(&script),
        ],
    )
}
pub(super) fn wait_ack(binary: &Path) -> Result<()> {
    let fixture = Fixture::new()?;
    let mut daemon = interactive(&fixture, binary, "wait")?;
    let mut waiter = open_wait(&daemon)?;
    eventually(SHORT, || {
        Ok(daemon.status()?["state"]["wait_subscribers"]
            .as_i64()
            .unwrap_or(0)
            > 0)
    })?;
    for _ in 0..12 {
        let started = Instant::now();
        ensure!(daemon.status()?["code"] == "ok", "status while waiting");
        ensure!(
            started.elapsed() < Duration::from_millis(500),
            "wait starved status"
        );
    }
    daemon.enqueue("unacked", false)?;
    let response = read_frame(&mut waiter)?;
    ensure!(
        response["code"] == "ok"
            && response["wait_delivery"]["items"]
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v["id"] == "unacked")),
        "wait omitted notice"
    );
    ensure!(pending(&daemon.status()?, "unacked"), "dequeued before ACK");
    drop(waiter);
    eventually(SHORT, || {
        Ok(daemon.status()?["state"]["wait_subscribers"]
            .as_i64()
            .unwrap_or(0)
            == 0)
    })?;
    ensure!(
        pending(&daemon.status()?, "unacked"),
        "disconnect lost unacked notice"
    );
    let mut waiter = open_wait(&daemon)?;
    let response = read_frame(&mut waiter)?;
    ack(&mut waiter, &response)?;
    eventually(SHORT, || Ok(!pending(&daemon.status()?, "unacked")))?;
    drop(waiter);
    let mut urgent = open_wait(&daemon)?;
    eventually(SHORT, || {
        Ok(daemon.status()?["state"]["wait_subscribers"]
            .as_i64()
            .unwrap_or(0)
            > 0)
    })?;
    daemon.enqueue("urgent", true)?;
    let response = read_frame(&mut urgent)?;
    ensure!(
        response["wait_delivery"]["items"]
            .as_array()
            .is_some_and(|items| items
                .iter()
                .any(|i| i["id"] == "urgent" && i["urgent"] == true)),
        "urgent wait delivery missing"
    );
    ack(&mut urgent, &response)?;
    eventually(SHORT, || Ok(!pending(&daemon.status()?, "urgent")))?;
    drop(urgent);
    let (_, socket) = fixture.paths("wait");
    let out = fixture.execute(
        binary,
        &[
            "wait".into(),
            "--home".into(),
            path(&fixture.home),
            "--socket".into(),
            path(&socket),
            "--execution=wait".into(),
            "--timeout=100ms".into(),
        ],
        SHORT,
    )?;
    ensure!(
        out.status.code() == Some(124),
        "wait timeout exit was {:?}: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    ensure!(
        serde_json::from_slice::<Value>(&out.stdout)?["code"] == "timeout",
        "wait timeout JSON"
    );
    daemon.stop()
}

pub(super) fn detach(binary: &Path) -> Result<()> {
    use nix::{
        fcntl::{FcntlArg, FdFlag, OFlag, fcntl},
        poll::{PollFd, PollFlags, poll},
        unistd::pipe,
    };
    let fixture = Fixture::new()?;
    // Intentionally inheritable >=3 write FD; stdio is redirected to separate
    // files so this detects arbitrary descriptor leakage, not just stdout.
    let (read, write) = pipe()?;
    ensure!(write.as_raw_fd() >= 3, "fixture pipe fd is not >=3");
    fcntl(write.as_raw_fd(), FcntlArg::F_SETFD(FdFlag::empty()))?;
    fcntl(read.as_raw_fd(), FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
    let args = fixture.host_args(binary, "detach", &["--detach"])?;
    let mut command = fixture.command(binary);
    command
        .args(args)
        .env("CURATOR_HOST_DETACHED", "1")
        .env("HALIGWARD_SANCTUARY_DETACHED", "1")
        .env("ARCHON_SANCTUARY_DETACHED", "1")
        .env("CURATOR_SANCTUARY_DETACHED", "1");
    let receipt = fixture.execute_command(command, START)?.json()?;
    let mut daemon = Daemon::from_receipt(&fixture, "detach", &receipt)?;
    drop(write);
    fcntl(read.as_raw_fd(), FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
    let mut polls = [PollFd::new(
        read.as_fd(),
        PollFlags::POLLIN | PollFlags::POLLHUP,
    )];
    ensure!(
        poll(&mut polls, 1000u16)? > 0,
        "inherited pipe never reached EOF while daemon alive"
    );
    let mut byte = [0u8; 1];
    ensure!(
        nix::unistd::read(read.as_raw_fd(), &mut byte)? == 0,
        "inherited FD is not closed"
    );
    ensure!(
        daemon.status()?["code"] == "ok",
        "daemon died during EOF check"
    );
    // A hook subprocess is a true descendant of the detached host. It starts a
    // second detached host with captured stdin plan, exercising nested detach.
    let inner_plan = fixture.plan(binary, "nested")?;
    let nested_receipt = fixture.root.path().join("nested-receipt.json");
    let (state, socket) = fixture.paths("nested");
    let script=fixture.script("nested-launch",&format!("test -z \"${{CURATOR_HOST_DETACHED:-}}\"\ntest -z \"${{HALIGWARD_SANCTUARY_DETACHED:-}}\"\ntest -z \"${{ARCHON_SANCTUARY_DETACHED:-}}\"\ntest -z \"${{CURATOR_SANCTUARY_DETACHED:-}}\"\n{} start --home {} --execution nested --state {} --socket {} --runner {} --workspace {} --adapter json-fixture --input-state idle --auto-supervisor-hook=false --detach < {} > {}",quote(binary),quote(&fixture.home),quote(&state),quote(&socket),quote(&state.join("runner.sock")),quote(fixture.root.path()),quote(&inner_plan),quote(&nested_receipt)))?;
    daemon.request(json!({"op":"hook.add","hook":{"id":"nested","events":["goal_completed"],"command":path(&script),"once":true}}))?;
    goal(&daemon, 2)?;
    daemon.request(json!({"op":"goal.advance"}))?;
    daemon.request(json!({"op":"goal.advance"}))?;
    eventually(Duration::from_secs(12), || {
        Ok(fs::read(&nested_receipt)
            .ok()
            .and_then(|raw| serde_json::from_slice::<Value>(&raw).ok())
            .is_some_and(|v| v["code"] == "ok"))
    })?;
    let receipt: Value = serde_json::from_slice(&fs::read(&nested_receipt)?)?;
    let mut nested = Daemon::from_receipt(&fixture, "nested", &receipt)?;
    nested.stop()?;
    // Valid arguments but a child that cannot initialize must never emit ok.
    let bad_plan = fixture.root.path().join("missing-executable-plan.json");
    write_private(
        &bad_plan,
        &serde_json::to_vec(
            &json!({"binary":fixture.root.path().join("absent-executable"),"cwd":fixture.root.path(),"args":[],"env":[]}),
        )?,
    )?;
    let mut args = fixture.host_args(binary, "early", &["--detach"])?;
    args.extend(["--plan".into(), path(&bad_plan)]);
    let bad = fixture.execute(binary, &args, START)?;
    ensure!(!bad.status.success(), "early child exit produced success");
    ensure!(
        !serde_json::from_slice::<Value>(&bad.stdout).is_ok_and(|v| v["code"] == "ok"),
        "false detached receipt"
    );
    ensure!(
        String::from_utf8_lossy(&bad.stdout).contains("daemon_start_failed")
            || String::from_utf8_lossy(&bad.stderr).contains("daemon_start_failed"),
        "missing daemon_start_failed"
    );
    ensure!(
        !fixture.paths("early").1.exists(),
        "socket survived failed startup"
    );
    daemon.stop()
}
fn quote(path: &Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
}
fn goal(daemon: &Daemon<'_>, steps: usize) -> Result<()> {
    let steps = (0..steps)
        .map(|n| json!({"objective":format!("step {n}")}))
        .collect::<Vec<_>>();
    daemon.request(json!({"op":"goal.set","goal":{"objective":"fixture goal","steps":steps,"grace_ms":600000,"max_nudges":10}}))?;
    Ok(())
}
fn applied(daemon: &Daemon<'_>, sequence: u64) -> Result<()> {
    eventually(SHORT, || {
        let s = daemon.status()?;
        Ok(s["state"]["sequence"].as_u64() == Some(sequence)
            && s["state"]["records"]
                .as_array()
                .and_then(|a| a.last())
                .is_some_and(|r| r["state"] == "applied"))
    })
}
fn add_retained(daemon: &Daemon<'_>) -> Result<()> {
    goal(daemon, 3)?;
    daemon.request(json!({"op":"hook.add","hook":{"id":"keep-hook","events":["goal_completed"],"command":"/usr/bin/true","once":false}}))?;
    daemon.request(json!({"op":"reminder.add","reminder":{"id":"keep-reminder","prompt":"remember","trigger_event":"goal_completed","enabled":true,"once":false}}))?;
    Ok(())
}
pub(super) fn reclaim(binary: &Path) -> Result<()> {
    let fixture = Fixture::new()?;
    let mut old = Daemon::start(&fixture, binary, "reclaim", &[])?;
    add_retained(&old)?;
    old.enqueue("retained", false)?;
    applied(&old, 1)?;
    let before = old.status()?;
    let collision = fixture.execute(
        binary,
        &fixture.host_args(binary, "reclaim", &["--fresh"])?,
        START,
    )?;
    ensure!(
        !collision.status.success(),
        "--fresh stole a live host lock"
    );
    ensure!(
        String::from_utf8_lossy(&collision.stderr).contains("host_already_active"),
        "wrong fresh refusal: {}",
        String::from_utf8_lossy(&collision.stderr)
    );
    ensure!(
        old.status()?["state"]["epoch"] == before["state"]["epoch"],
        "fresh modified active epoch"
    );
    old.crash();
    for name in ["host.sock", "runner.sock"] {
        let socket = old.state.join(name);
        if !socket.exists() {
            drop(UnixListener::bind(&socket)?);
        }
        ensure!(
            UnixStream::connect(&socket).is_err(),
            "crashed socket still active"
        );
    }
    let mut new = Daemon::start(&fixture, binary, "reclaim", &[])?;
    continuity(&before, &new.status()?)?;
    new.enqueue("after-restart", false)?;
    applied(&new, 2)?;
    new.stop()
}
fn continuity(before: &Value, after: &Value) -> Result<()> {
    let a = &before["state"];
    let b = &after["state"];
    ensure!(
        b["epoch"].as_u64() > a["epoch"].as_u64(),
        "restart did not increase epoch"
    );
    for key in ["sequence", "records", "wake_hooks", "reminders"] {
        ensure!(
            a[key] == b[key],
            "handoff changed {key}: before={} after={}",
            a[key],
            b[key]
        );
    }
    let a_paused = a["goal"]
        .get("paused")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let b_paused = b["goal"]
        .get("paused")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    ensure!(
        a["goal"]["spec"] == b["goal"]["spec"]
            && a["goal"]["current_index"] == b["goal"]["current_index"]
            && a["goal"]["state"] == b["goal"]["state"]
            && a_paused == b_paused,
        "GoalChain continuity lost: before={} after={}",
        a["goal"],
        b["goal"]
    );
    if a["goal"]["state"] == "active" {
        ensure!(
            b["goal"]["state"] == "active",
            "GoalChain lost active state across reopen: {}",
            b["goal"]
        );
        if !a_paused {
            let b_paused_at = b["goal"]
                .get("paused_at")
                .and_then(Value::as_str)
                .unwrap_or("");
            ensure!(
                !b_paused && b_paused_at.is_empty(),
                "GoalChain unexpectedly transitioned active -> paused across reopen: {}",
                b["goal"]
            );
        }
        let idx = a["goal"]["current_index"]
            .as_u64()
            .context("goal current_index missing")? as usize;
        let a_steps = a["goal"]["steps"]
            .as_array()
            .context("before goal steps missing")?;
        let b_steps = b["goal"]["steps"]
            .as_array()
            .context("after goal steps missing")?;
        ensure!(
            a_steps.len() == b_steps.len()
                && a_steps.get(idx).and_then(|s| s.get("state"))
                    == b_steps.get(idx).and_then(|s| s.get("state")),
            "GoalChain step continuity lost: before={} after={}",
            a["goal"]["steps"],
            b["goal"]["steps"]
        );
    }
    Ok(())
}
pub(super) fn soak(binary: &Path) -> Result<()> {
    let fixture = Fixture::new()?;
    let mut daemon = Daemon::start(&fixture, binary, "soak", &[])?;
    for sequence in 1..=205 {
        let response = daemon.enqueue(&format!("soak-{sequence}"), false)?;
        ensure!(
            response["state"]["sequence"].as_u64() == Some(sequence),
            "nonmonotonic assigned sequence"
        );
        applied(&daemon, sequence)?;
        check_sequences(&daemon.status()?)?;
    }
    let runner = daemon.request(json!({"op":"observe"}))?;
    ensure!(
        runner["runner"]["writes"]
            .as_u64()
            .is_some_and(|n| n >= 205),
        "runner did not apply >200 writes: {runner}"
    );
    // Exercise event-reminder coalescing after the legacy lifetime ceilings.
    daemon.request(json!({"op":"reminder.add","reminder":{"id":"coalesce","prompt":"remind","trigger_event":"goal_step","enabled":true,"once":false}}))?;
    goal(&daemon, 5)?;
    let before = daemon.status()?;
    for _ in 0..3 {
        daemon.request(json!({"op":"goal.advance"}))?;
        check_sequences(&daemon.status()?)?;
    }
    let after = daemon.status()?;
    ensure!(
        after["state"]["sequence"].as_u64() >= before["state"]["sequence"].as_u64(),
        "coalescing reset sequence"
    );
    if let (Some(old), Some(new)) = (
        before["state"]["records"].as_array(),
        after["state"]["records"].as_array(),
    ) {
        for a in old {
            if let Some(b) = new.iter().find(|b| b["notice"]["id"] == a["notice"]["id"]) {
                ensure!(
                    a["sequence"] == b["sequence"],
                    "coalescing renumbered retained record"
                );
            }
        }
    }
    daemon.stop()
}
fn check_sequences(response: &Value) -> Result<()> {
    let records = response["state"]["records"]
        .as_array()
        .context("records missing")?;
    ensure!(records.len() <= 32, "uncompacted mailbox");
    let mut prev = None;
    for r in records {
        let seq = r["sequence"].as_u64().context("sequence missing")?;
        if let Some(n) = prev {
            ensure!(seq == n + 1, "noncontiguous record sequences");
        }
        prev = Some(seq);
    }
    if let Some(n) = prev {
        ensure!(
            response["state"]["sequence"].as_u64() == Some(n),
            "state sequence diverged from tail"
        );
    }
    Ok(())
}

struct Target {
    stop: Arc<AtomicBool>,
    attempts: Arc<AtomicUsize>,
    last_error: Arc<std::sync::Mutex<Option<String>>>,
    thread: Option<thread::JoinHandle<Result<()>>>,
}
impl Target {
    fn start(socket: &Path) -> Result<Self> {
        let listener = UnixListener::bind(socket)?;
        fs::set_permissions(socket, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let attempts = Arc::new(AtomicUsize::new(0));
        let last_error: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
        let flag = stop.clone();
        let count = attempts.clone();
        let err_slot = last_error.clone();
        let thread = thread::spawn(move || {
            let run = (|| -> Result<()> {
                while !flag.load(Ordering::Relaxed) {
                    let (mut stream, _) = match listener.accept() {
                        Ok(c) => c,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                            continue;
                        }
                        Err(e) => return Err(e.into()),
                    };
                    // Darwin/BSD `accept()` inherits `O_NONBLOCK` from the listening socket;
                    // switch back to blocking mode so `set_read_timeout(SHORT)` waits reliably
                    // under load instead of spuriously failing with `WouldBlock`.
                    stream.set_nonblocking(false)?;
                    stream.set_read_timeout(Some(SHORT))?;
                    stream.set_write_timeout(Some(SHORT))?;
                    let mut reader = BufReader::new(stream.try_clone()?);
                    let mut raw = String::new();
                    reader
                        .by_ref()
                        .take(MAX_FRAME_BYTES as u64)
                        .read_line(&mut raw)?;
                    let request: Value = serde_json::from_str(&raw)?;
                    let code =
                        if request["op"] == "enqueue" && count.fetch_add(1, Ordering::Relaxed) == 0 {
                            "stale_session"
                        } else {
                            "ok"
                        };
                    send(
                        &mut stream,
                        &json!({"code":code,"state":{"execution":"target","epoch":2}}),
                    )?;
                }
                Ok(())
            })();
            if let Err(ref e) = run
                && let Ok(mut slot) = err_slot.lock()
            {
                *slot = Some(e.to_string());
            }
            run
        });
        Ok(Self {
            stop,
            attempts,
            last_error,
            thread: Some(thread),
        })
    }

    fn last_error_snapshot(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|g| g.clone())
    }
}
impl Drop for Target {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
struct OwnedNativePid(i32);
pub(super) fn scars(binary: &Path) -> Result<()> {
    let fixture = Fixture::new()?;
    let target_path = fixture.home.join("target.sock");
    let target = Target::start(&target_path)?;
    let mut daemon = Daemon::start(&fixture, binary, "scars", &[])?;
    daemon.request(json!({"op":"hook.add","hook":{"id":"retry","events":["goal_step"],"target_socket":target_path,"target_execution":"target","once":true}}))?;
    daemon.request(json!({"op":"hook.add","hook":{"id":"failed","events":["goal_step"],"target_socket":fixture.home.join("missing.sock"),"target_execution":"missing","once":true}}))?;
    daemon.request(json!({"op":"reminder.add","reminder":{"id":"repeat","prompt":"event reminder","trigger_event":"goal_step","enabled":true,"once":false}}))?;
    goal(&daemon, 4)?;
    daemon.request(json!({"op":"goal.advance"}))?;
    let mut last_retry_hooks = Value::Null;
    eventually(Duration::from_secs(12), || {
        let started = Instant::now();
        let s = daemon.status()?;
        ensure!(
            started.elapsed() < Duration::from_millis(500),
            "WakeHook backoff stalled status"
        );
        ensure!(
            contains_id(&s, "wake_hooks", "failed"),
            "failed once hook removed before confirmed delivery"
        );
        last_retry_hooks = s["state"]["wake_hooks"].clone();
        Ok(target.attempts.load(Ordering::Relaxed) >= 2 && !contains_id(&s, "wake_hooks", "retry"))
    })
    .map_err(|e| {
        anyhow::anyhow!(
            "SHELL-V09 successful-retry predicate failed ({e}); target_attempts={}, target_error={:?}, wake_hooks={last_retry_hooks}",
            target.attempts.load(Ordering::Relaxed),
            target.last_error_snapshot()
        )
    })?;
    // Missing-socket retry exhaustion spans 5 backoff delays (250+500+1000+2000+4000 = 7.75s)
    // across 6 attempts; allow a bounded 20s ceiling strictly for this exhaustion predicate.
    let mut last_failed_hooks = Value::Null;
    eventually(Duration::from_secs(20), || {
        let s = daemon.status()?;
        ensure!(
            contains_id(&s, "wake_hooks", "failed"),
            "failed once hook removed before retry exhaustion"
        );
        last_failed_hooks = s["state"]["wake_hooks"].clone();
        Ok(s["state"]["wake_hooks"].as_array().is_some_and(|hooks| {
            hooks.iter().any(|h| {
                h["id"] == "failed"
                    && h["last_delivery_error"].as_str().is_some_and(|err| {
                        err == "host_unavailable after 6 attempts"
                            || err == "ENOENT after 6 attempts"
                    })
            })
        }))
    })
    .map_err(|e| {
        anyhow::anyhow!(
            "SHELL-V09 missing-socket retry-exhaustion predicate failed ({e}); target_attempts={}, target_error={:?}, wake_hooks={last_failed_hooks}",
            target.attempts.load(Ordering::Relaxed),
            target.last_error_snapshot()
        )
    })?;
    daemon.request(json!({"op":"goal.advance"}))?;
    eventually(SHORT, || {
        let s = daemon.status()?;
        Ok(s["state"]["reminders"].as_array().is_some_and(|a| {
            a.iter()
                .any(|r| r["id"] == "repeat" && r["fired_count"].as_i64().is_some_and(|n| n >= 2))
        }))
    })?;
    daemon.request(json!({"op":"goal.set","goal":{"objective":"slow check","check_cmd":"/bin/sleep 2; /usr/bin/false","grace_ms":1,"max_nudges":10}}))?;
    for _ in 0..10 {
        let start = Instant::now();
        daemon.request(json!({"op":"goal.status"}))?;
        ensure!(
            start.elapsed() < Duration::from_millis(500),
            "read-only goal.status executed CheckCmd synchronously"
        );
    }
    daemon.stop()?;
    let pid_file = fixture.root.path().join("pty.pid");
    let script = fixture.script(
        "native-child",
        &format!("echo $$ > {}; exec /bin/cat", quote(&pid_file)),
    )?;
    let mut native = Daemon::start(
        &fixture,
        binary,
        "native",
        &[
            "--mode=interactive",
            "--interactive-backend=native",
            "--cmd",
            &path(&script),
        ],
    )?;
    eventually(SHORT, || Ok(pid_file.exists()))?;
    let pid = OwnedNativePid(fs::read_to_string(&pid_file)?.trim().parse()?);
    ensure!(
        pid.0 > 1 && kill(Pid::from_raw(pid.0), None).is_ok(),
        "native PTY child not alive"
    );
    native.stop()?;
    eventually(SHORT, || Ok(kill(Pid::from_raw(pid.0), None).is_err()))?;
    Ok(())
}

const LEGACY_GO_HANDOFF_STATE: &str =
    include_str!("../../../../testdata/legacy-go-oracle/handoff_state.json");

fn verify_handoff_list_and_doctor(
    fixture: &Fixture,
    inspector: &Path,
    before: &Value,
    label: &str,
) -> Result<()> {
    let listed = fixture
        .execute(
            inspector,
            &["list".into(), "--home".into(), path(&fixture.home)],
            SHORT,
        )?
        .json()?;
    let summary = listed
        .as_array()
        .and_then(|a| a.iter().find(|s| s["execution"] == "handoff"))
        .with_context(|| format!("{label} list omitted handoff session: {listed}"))?;
    ensure!(
        summary["epoch"] == before["state"]["epoch"]
            && summary["fence"] == "open"
            && summary["input_state"] == "idle"
            && summary["goal_status"] == "active",
        "{label} list disagreed with state.json: {summary}"
    );
    let doc = fixture.execute(
        inspector,
        &[
            "doctor".into(),
            "--home".into(),
            path(&fixture.home),
            "--execution=handoff".into(),
            "--check-clis=false".into(),
            "--json".into(),
        ],
        SHORT,
    )?;
    ensure!(
        doc.status.success(),
        "{label} doctor exited non-zero ({}): stdout={} stderr={}",
        doc.status,
        String::from_utf8_lossy(&doc.stdout),
        String::from_utf8_lossy(&doc.stderr)
    );
    let report: Value = serde_json::from_slice(&doc.stdout)
        .with_context(|| format!("{label} doctor stdout is not JSON"))?;
    let typed: sanctuary_wire::DoctorReport = serde_json::from_value(report.clone())
        .with_context(|| format!("{label} doctor JSON failed DoctorReport schema decode"))?;
    let sessions = report["sessions"]
        .as_array()
        .with_context(|| format!("{label} doctor report missing sessions array: {report}"))?;
    ensure!(
        sessions.iter().any(|s| s["execution"] == "handoff"),
        "{label} doctor report missing handoff session entry: {report}"
    );
    let findings = report["findings"]
        .as_array()
        .with_context(|| format!("{label} doctor report missing findings array: {report}"))?;
    let corrupt = findings.iter().any(|f| {
        matches!(
            f["code"].as_str(),
            Some("corrupt_state_json" | "unreadable_state_json")
        )
    });
    ensure!(
        !corrupt && typed.error_count == 0 && typed.healthy,
        "{label} doctor reported corruption or unhealthy state on state.json: {report}"
    );
    Ok(())
}

fn run_interop_matrix(
    server: &Path,
    client: &Path,
    label: &str,
    server_is_rust: bool,
    client_is_rust: bool,
) -> Result<()> {
    let fixture = Fixture::new()?;
    let mut daemon = Daemon::start(&fixture, server, label, &[])?;
    let status = fixture.cli(client, label, &["status"])?;
    ensure!(status["state"]["execution"] == label, "cross-process status");
    fixture.cli(
        client,
        label,
        &["enqueue", "--id=interop", "--prompt=<>& interop"],
    )?;
    applied(&daemon, 1)?;
    let state: Response = serde_json::from_value(daemon.status()?)?;
    let record = state
        .state
        .records
        .first()
        .context("enqueue missing record")?;
    ensure!(
        record.digest
            == sanctuary_wire::digest_notice_mode(
                &state.state.notice_mode,
                &record.notice,
                &state.state.selection
            ),
        "live digest mismatch"
    );
    let set_resp = fixture.cli(
        client,
        label,
        &[
            "goal",
            "set",
            "--objective=interop goal",
            "--step=one",
            "--step=two",
            "--grace-ms=600000",
        ],
    )?;
    ensure!(
        set_resp["code"] == "ok" && set_resp["state"]["goal"]["state"] == "active",
        "goal set must return full response with active state.goal: {set_resp}"
    );
    fn goal_obj(resp: &Value, client_is_rust: bool) -> &Value {
        if client_is_rust {
            &resp["goal"]
        } else {
            &resp["state"]["goal"]
        }
    }
    let goal = fixture.cli(client, label, &["goal", "status"])?;
    ensure!(
        goal_obj(&goal, client_is_rust)["state"] == "active",
        "cross-process goal status"
    );
    if client_is_rust {
        ensure!(
            goal.get("state").is_none(),
            "rust goal status must omit full state dump"
        );
    }
    let goal = fixture.cli(client, label, &["goal", "advance"])?;
    ensure!(
        goal_obj(&goal, client_is_rust)["current_index"] == 1,
        "cross-process goal advance"
    );
    if client_is_rust {
        ensure!(
            goal.get("state").is_none(),
            "rust goal advance must omit full state dump"
        );
    }
    // Cross-daemon WakeHook delivery: register a WakeHook targeting a live
    // peer daemon, advance the goal to completion, and prove the notice arrives.
    let peer_label = format!("{label}-peer");
    let mut peer_daemon = Daemon::start(&fixture, client, &peer_label, &[])?;
    let (_, peer_sock) = fixture.paths(&peer_label);
    fixture.cli(
        client,
        label,
        &[
            "hooks",
            "add",
            "--id=interop-hook",
            &format!("--notify-execution={peer_label}"),
            &format!("--notify-socket={}", path(&peer_sock)),
            "--on=goal_completed,quiescent",
        ],
    )?;
    let hooks = fixture.cli(client, label, &["hooks", "list"])?;
    ensure!(
        hooks
            .as_array()
            .is_some_and(|a| a.iter().any(|h| h["id"] == "interop-hook")),
        "cross-process hook list"
    );
    fixture.cli(client, label, &["goal", "advance"])?;
    applied(&peer_daemon, 1)?;
    let peer_state = peer_daemon.status()?;
    ensure!(
        peer_state["state"]["records"]
            .as_array()
            .is_some_and(|recs| recs.iter().any(|r| {
                r["notice"]["prompt"].as_str().is_some_and(|p| {
                    p.contains(label)
                        && (p.contains("goal_completed") || p.contains("quiescent"))
                })
            })),
        "WakeHook did not deliver wake notice to peer daemon: {peer_state}"
    );
    peer_daemon.stop()?;
    fixture.cli(
        client,
        label,
        &[
            "reminders",
            "add",
            "--id=interop-reminder",
            "--prompt=remember",
            "--on=goal_completed",
        ],
    )?;
    let reminders = fixture.cli(client, label, &["reminders", "list"])?;
    ensure!(
        reminders["reminders"]
            .as_array()
            .is_some_and(|a| a.iter().any(|r| r["id"] == "interop-reminder")),
        "cross-process reminders"
    );
    fixture.cli(client, label, &["freeze", "--reason=interop"])?;
    ensure!(
        daemon.status()?["state"]["frozen"] == true,
        "cross-process freeze"
    );
    fixture.cli(client, label, &["unfreeze"])?;
    ensure!(
        daemon.status()?["state"]["frozen"] != true,
        "cross-process unfreeze"
    );
    fixture.cli(client, label, &["stop"])?;
    if let Some(child) = &mut daemon.child {
        wait_child(&mut child.0, SHORT)?;
    }
    let mut interactive = interactive(&fixture, server, "cross-wait")?;
    thread::scope(|scope| -> Result<()> {
        let waiter =
            scope.spawn(|| fixture.cli(client, "cross-wait", &["wait", "--timeout=3s"]));
        eventually(SHORT, || {
            Ok(interactive.status()?["state"]["wait_subscribers"]
                .as_i64()
                .unwrap_or(0)
                > 0)
        })?;
        interactive.enqueue("cross-notice", true)?;
        let delivery = waiter
            .join()
            .map_err(|_| anyhow::anyhow!("wait CLI worker failed"))??;
        ensure!(
            delivery["code"] == "ok" && delivery["count"].as_u64().is_some_and(|n| n > 0),
            "cross-process wait ACK"
        );
        eventually(SHORT, || {
            Ok(!pending(&interactive.status()?, "cross-notice"))
        })?;
        Ok(())
    })?;
    if server_is_rust {
        interactive.stop()?;
    } else {
        // Legacy Go native PTY stop RPC returns ok without reaping the PTY child
        // (the scar fixed by HS-RSHELL-007); verify ok and reap.
        let stopped = interactive.request(json!({"op":"stop"}))?;
        ensure!(stopped["code"] == "ok", "go native stop returned {stopped}");
        interactive.crash();
    }
    Ok(())
}

pub(super) fn interop(rust: &Path, go: Option<&Path>) -> Result<&'static str> {
    ensure!(
        crate::harness::executable(Some(rust)),
        "--rust-bin is not an existing executable file: {}",
        rust.display()
    );
    if let Some(go) = go {
        ensure!(
            crate::harness::executable(Some(go)),
            "--go-bin is not an existing executable file: {}",
            go.display()
        );
        crate::harness::distinct_binaries(Some(go), Some(rust))?;
        run_interop_matrix(go, rust, "go-rust", false, true)?;
        run_interop_matrix(rust, go, "rust-go", true, false)?;
        // 1) Go writes state.json -> crash -> Rust reclaims stale sockets & dead
        // runner, verifies Go digests, bumps epoch, preserves state, and applies #2.
        {
            let fixture = Fixture::new()?;
            let mut first = Daemon::start(&fixture, go, "handoff", &[])?;
            first.enqueue("handoff-notice", false)?;
            applied(&first, 1)?;
            add_retained(&first)?;
            let before = first.status()?;
            first.crash();
            let persisted = sanctuary_store::SessionStore::open(&first.state)?;
            let state = persisted.read()?.context("handoff state missing")?;
            sanctuary_store::validate_state(&state)?;
            ensure!(
                state.epoch == before["state"]["epoch"].as_u64().context("epoch missing")?,
                "disk epoch mismatch"
            );
            drop(persisted);
            let mut second = Daemon::start(&fixture, rust, "handoff", &[])?;
            continuity(&before, &second.status()?)?;
            second.enqueue("post-handoff", false)?;
            applied(&second, 2)?;
            second.stop()?;
        }
        // 2) Rust writes state.json -> Go `list` & `doctor --json` decode Rust's
        // state.json with zero corruption findings and matching fields.
        {
            let fixture = Fixture::new()?;
            let mut first = Daemon::start(&fixture, rust, "handoff", &[])?;
            first.enqueue("handoff-notice", false)?;
            applied(&first, 1)?;
            add_retained(&first)?;
            let before = first.status()?;
            first.crash();
            for name in ["host.sock", "runner.sock"] {
                let _ = fs::remove_file(first.state.join(name));
            }
            verify_handoff_list_and_doctor(&fixture, go, &before, "Go")?;
        }
        return Ok("mode=cross_engine_go_rust");
    }

    // Default post-PRINC-002 Rust-authoritative mode:
    // 1) Full cross-process Rust daemon <-> Rust CLI command & WakeHook matrix.
    run_interop_matrix(rust, rust, "rust-rust", true, true)?;
    // 2) Authentic Go-1.25.5-emitted inert state.json handoff -> strict open/read/
    //    validate/drop -> Rust daemon reopen -> continuity + sequence 2.
    {
        let fixture = Fixture::new()?;
        let sessions = fixture.home.join("sessions");
        fs::create_dir(&sessions)?;
        fs::set_permissions(&sessions, fs::Permissions::from_mode(0o700))?;
        let (state_dir, _) = fixture.paths("handoff");
        fs::create_dir(&state_dir)?;
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700))?;
        // Validate the complete approved inert fixture contract BEFORE starting
        // the Rust daemon (pinned digest, zero live PIDs/instances/frozen_pids,
        // exact hook/reminder cardinality, inert `:` hook, empty check_cmds,
        // active unpaused GoalChain, and zero external paths/URLs).
        const EXPECTED_HANDOFF_SHA256: &str =
            "1649f37d32bc6286f09c2891b07c8f7fdc7e264e82b6a37b603d7fb0c90e8f79";
        let actual_sha: String = <sha2::Sha256 as sha2::Digest>::digest(
            LEGACY_GO_HANDOFF_STATE.as_bytes(),
        )
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
        ensure!(
            actual_sha == EXPECTED_HANDOFF_SHA256,
            "legacy Go handoff fixture SHA-256 drifted: got {actual_sha}, want {EXPECTED_HANDOFF_SHA256}"
        );
        for forbidden in [
            "/usr/", "/bin/", "/opt/", "/tmp/", ".sock", "http://", "https://",
        ] {
            ensure!(
                !LEGACY_GO_HANDOFF_STATE.contains(forbidden),
                "legacy Go handoff fixture contains forbidden external reference '{forbidden}'"
            );
        }
        write_private(
            &state_dir.join("state.json"),
            LEGACY_GO_HANDOFF_STATE.as_bytes(),
        )?;
        let persisted = sanctuary_store::SessionStore::open(&state_dir)?;
        let loaded = persisted.read()?.context("legacy Go handoff state missing")?;
        sanctuary_store::validate_state(&loaded)?;
        let goal = loaded.goal.as_ref().context("legacy Go handoff goal missing")?;
        let step_idx = usize::try_from(goal.current_index)
            .context("negative legacy Go handoff goal current_index")?;
        ensure!(
            loaded.execution == "handoff"
                && loaded.adapter == "json-fixture"
                && loaded.epoch == 1
                && loaded.sequence == 1
                && loaded.runner_pid == 0
                && loaded.runner_instance.is_empty()
                && loaded.frozen_pids.is_empty()
                && loaded.wake_hooks.len() == 1
                && loaded.reminders.len() == 1
                && loaded.wake_hooks.iter().all(|h| {
                    h.target_execution.is_empty()
                        && h.target_socket.is_empty()
                        && h.tmux_session.is_empty()
                        && !h.command.contains('/')
                        && h.command == ":"
                })
                && goal.spec.check_cmd.is_empty()
                && goal.spec.steps.iter().all(|s| s.check_cmd.is_empty())
                && goal.steps.iter().all(|s| s.check_cmd.is_empty())
                && goal.state == sanctuary_wire::WireGoalState::Active
                && !goal.paused
                && goal.paused_at.is_empty()
                && goal.steps.get(step_idx).and_then(|s| s.state)
                    == Some(sanctuary_wire::WireGoalStepState::Active),
            "legacy Go handoff fixture violated inertness or metadata contract"
        );
        drop(persisted);
        let before = json!({"state": serde_json::to_value(&loaded)?});
        let mut second = Daemon::start(&fixture, rust, "handoff", &[])?;
        continuity(&before, &second.status()?)?;
        second.enqueue("post-handoff", false)?;
        applied(&second, 2)?;
        second.stop()?;
    }
    // 3) Rust writes state.json -> crash -> Rust `list` & `doctor --json` decode
    //    strictly with exit 0, explicit findings array, and zero corruption.
    {
        let fixture = Fixture::new()?;
        let mut first = Daemon::start(&fixture, rust, "handoff", &[])?;
        first.enqueue("handoff-notice", false)?;
        applied(&first, 1)?;
        add_retained(&first)?;
        let before = first.status()?;
        first.crash();
        for name in ["host.sock", "runner.sock"] {
            let _ = fs::remove_file(first.state.join(name));
        }
        verify_handoff_list_and_doctor(&fixture, rust, &before, "Rust")?;
    }
    Ok("mode=rust_only_plus_go_fixture")
}

pub(super) fn keyed_coalesce(binary: &Path) -> Result<()> {
    let fixture = Fixture::new()?;
    // 1. Headless keyed coalesce-to-latest preserving sequence + negative ingress refusals.
    let mut daemon = Daemon::start(&fixture, binary, "v11-h", &[])?;
    let ep = daemon.status()?["state"]["epoch"]
        .as_u64()
        .context("epoch missing")?;
    ensure!(
        rpc(
            &daemon.socket,
            &json!({"op":"hold","execution":"v11-h","epoch":ep})
        )?["code"]
            == "ok",
        "hold failed"
    );
    ensure!(
        rpc(
            &daemon.socket,
            &json!({"op":"enqueue","execution":"v11-h","epoch":ep,"notice":{"coalesce_key":"bad/key","prompt":"x"}})
        )?["code"]
            == "invalid_coalesce_key",
        "bad coalesce_key admitted"
    );
    ensure!(
        rpc(
            &daemon.socket,
            &json!({"op":"enqueue","execution":"v11-h","epoch":ep,"notice":{"id":"x","coalesce_key":"cam:v11","prompt":"x"}})
        )?["code"]
            == "conflicting_id_and_coalesce_key",
        "conflicting id + coalesce_key admitted"
    );
    let n1 = rpc(
        &daemon.socket,
        &json!({"op":"enqueue","execution":"v11-h","epoch":ep,"notice":{"id":"v11-n1","reference":"v11-n1","prompt":"normal baseline"}}),
    )?;
    ensure!(
        n1["code"] == "ok"
            && n1["state"]["sequence"] == 1
            && n1["state"]["records"][0]["sequence"] == 1,
        "n1={n1}"
    );
    let r1 = rpc(
        &daemon.socket,
        &json!({"op":"enqueue","execution":"v11-h","epoch":ep,"notice":{"coalesce_key":"cam:v11","prompt":"f1"}}),
    )?;
    ensure!(
        r1["code"] == "ok"
            && r1["state"]["sequence"] == 2
            && r1["state"]["records"][1]["sequence"] == 2
            && r1["state"]["records"][1]["notice"]["coalesce_key"] == "cam:v11",
        "r1={r1}"
    );
    // Unchanged-priority keyed replacement MUST preserve BOTH `state.sequence` and exact `record.sequence` (2).
    let r2 = rpc(
        &daemon.socket,
        &json!({"op":"enqueue","execution":"v11-h","epoch":ep,"notice":{"coalesce_key":"cam:v11","prompt":"f2"}}),
    )?;
    ensure!(
        r2["code"] == "ok"
            && r2["state"]["sequence"] == 2
            && r2["state"]["coalesced_total"] == 1
            && r2["state"]["records"][0]["notice"]["id"] == "v11-n1"
            && r2["state"]["records"][0]["sequence"] == 1
            && r2["state"]["records"][1]["notice"]["coalesce_key"] == "cam:v11"
            && r2["state"]["records"][1]["sequence"] == 2
            && r2["state"]["records"][1]["notice"]["coalesced_count"] == 1,
        "unchanged-priority headless keyed replacement failed: {r2}"
    );
    // Priority escalation (`normal -> urgent`) promotes `cam:v11` into slot 0 (`seq=1`) ahead of `v11-n1` (`seq=2`)
    // while keeping `state.sequence == 2` and contiguous record sequences (`SPEC-005` `AS-DELIV-005`).
    let r3 = rpc(
        &daemon.socket,
        &json!({"op":"enqueue","execution":"v11-h","epoch":ep,"notice":{"coalesce_key":"cam:v11","prompt":"f3","urgent":true}}),
    )?;
    ensure!(
        r3["code"] == "ok"
            && r3["state"]["sequence"] == 2
            && r3["state"]["coalesced_total"] == 2
            && r3["state"]["records"][0]["notice"]["coalesce_key"] == "cam:v11"
            && r3["state"]["records"][0]["sequence"] == 1
            && r3["state"]["records"][0]["effective_urgent"] == true
            && r3["state"]["records"][0]["notice"]["coalesced_count"] == 2
            && r3["state"]["records"][1]["notice"]["id"] == "v11-n1"
            && r3["state"]["records"][1]["sequence"] == 2,
        "urgent-escalation headless keyed replacement failed: {r3}"
    );
    ensure!(
        rpc(
            &daemon.socket,
            &json!({"op":"release","execution":"v11-h","epoch":ep})
        )?["code"]
            == "ok",
        "release failed"
    );
    applied(&daemon, 2)?;
    daemon.stop()?;

    // 2. Interactive wait_only 31-op contract: consumer.{acquire,reconcile,complete,release} + wait_max_items=1.
    let script = fixture.script("v11-tty", "exec /bin/sleep 30")?;
    let mut idae = Daemon::start(
        &fixture,
        binary,
        "v11-i",
        &[
            "--mode=interactive",
            "--interactive-backend=native",
            "--interactive-delivery=wait_only",
            "--cmd",
            &path(&script),
        ],
    )?;
    let iep = idae.status()?["state"]["epoch"]
        .as_u64()
        .context("interactive epoch missing")?;
    let acq = rpc(
        &idae.socket,
        &json!({"op":"consumer.acquire","execution":"v11-i","epoch":iep,"consumer_id":"v11-el"}),
    )?;
    ensure!(acq["code"] == "ok", "consumer.acquire failed: {acq}");
    let sid = acq["state"]["session_id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .context("missing session_id")?;
    // Enqueue 2 items so `wait_max_items=1` proves single-item pre-claim slicing!
    ensure!(
        rpc(
            &idae.socket,
            &json!({"op":"enqueue","execution":"v11-i","epoch":iep,"notice":{"id":"v11-a","prompt":"first"}})
        )?["code"]
            == "ok",
        "enqueue v11-a failed"
    );
    ensure!(
        rpc(
            &idae.socket,
            &json!({"op":"enqueue","execution":"v11-i","epoch":iep,"notice":{"id":"v11-b","prompt":"second"}})
        )?["code"]
            == "ok",
        "enqueue v11-b failed"
    );
    // Real two-phase `drain` with `wait_max_items=1` -> exact `WaitAck.{delivery_id,item_id,item_rev}`
    // -> `consumer.reconcile` (`"acked"`) -> `consumer.complete` (`"ok"`) -> `consumer.release` (`"ok"`).
    let (delivery_id, item_id, item_rev) = {
        let mut stream = UnixStream::connect(&idae.socket)?;
        stream.set_read_timeout(Some(SHORT))?;
        stream.set_write_timeout(Some(SHORT))?;
        send(
            &mut stream,
            &json!({"op":"drain","execution":"v11-i","epoch":iep,"consumer_id":"v11-el","expected_session_id":sid,"wait_max_items":1}),
        )?;
        let mut reader = BufReader::new(stream.try_clone()?);
        let offer = read_frame(&mut reader)?;
        ensure!(offer["code"] == "ok", "v11 drain offer failed: {offer}");
        let items = offer["wait_delivery"]["items"]
            .as_array()
            .context("missing offer items")?;
        ensure!(
            items.len() == 1,
            "wait_max_items=1 returned {} items: {offer}",
            items.len()
        );
        let del_id = offer["wait_delivery"]["delivery_id"]
            .as_str()
            .context("missing delivery_id")?
            .to_owned();
        let it_id = items[0]["id"].as_str().context("missing item id")?.to_owned();
        let it_rev = items[0]["rev"].as_u64().context("missing item rev")?;
        send(
            &mut stream,
            &json!({"delivery_id":del_id,"item_id":it_id,"item_rev":it_rev}),
        )?;
        let acked = read_frame(&mut reader)?;
        ensure!(acked["code"] == "acked", "exact WaitAck failed: {acked}");
        (del_id, it_id, it_rev)
    };
    let rec = rpc(
        &idae.socket,
        &json!({"op":"consumer.reconcile","execution":"v11-i","epoch":iep,"consumer_id":"v11-el","expected_session_id":sid,"delivery_id":delivery_id,"item_id":item_id,"item_rev":item_rev}),
    )?;
    ensure!(rec["code"] == "acked", "consumer.reconcile failed: {rec}");
    let cmp = rpc(
        &idae.socket,
        &json!({"op":"consumer.complete","execution":"v11-i","epoch":iep,"consumer_id":"v11-el","expected_session_id":sid,"delivery_id":delivery_id,"item_id":item_id,"item_rev":item_rev}),
    )?;
    ensure!(cmp["code"] == "ok", "consumer.complete failed: {cmp}");
    let rel = rpc(
        &idae.socket,
        &json!({"op":"consumer.release","execution":"v11-i","epoch":iep,"consumer_id":"v11-el","expected_session_id":sid}),
    )?;
    ensure!(rel["code"] == "ok", "consumer.release failed: {rel}");
    idae.stop()
}

pub fn goal_pause_resume(binary: &Path) -> Result<()> {
    let fixture = Fixture::new()?;
    let token = "0123456789abcdef0123456789abcdef";
    let mut daemon = Daemon::start_with_env(
        &fixture,
        binary,
        "v12-g",
        &["--poll-interval=50ms"],
        &[("CURATOR_HOST_SELF_TOKEN", token)],
    )?;
    let ep = daemon.status()?["state"]["epoch"]
        .as_u64()
        .context("v12 epoch missing")?;

    // 1. Set an operator-owned goal (`grace_ms=600`, `max_nudges=2`) and immediately pause it.
    let set_resp = rpc(
        &daemon.socket,
        &json!({
            "op": "goal.set",
            "execution": "v12-g",
            "epoch": ep,
            "goal": {
                "steps": [
                    {"id": "step-1", "objective": "hold-step-1"},
                    {"id": "step-2", "objective": "hold-step-2"}
                ],
                "grace_ms": 600,
                "max_nudges": 2
            }
        }),
    )?;
    ensure!(set_resp["code"] == "ok", "v12 goal.set failed: {set_resp}");
    let g_id = set_resp["state"]["goal"]["spec"]["id"]
        .as_str()
        .context("missing goal id")?
        .to_owned();
    let g_gen = set_resp["state"]["goal"]["generation"]
        .as_u64()
        .context("missing goal generation")?;

    // Negative: control/bidi reason fails closed with invalid_request.
    let bad_reason = rpc(
        &daemon.socket,
        &json!({"op": "goal.pause", "execution": "v12-g", "epoch": ep, "reason": "bad\u{202e}rtl"}),
    )?;
    ensure!(
        bad_reason["code"] == "invalid_request",
        "bad pause reason must fail closed: {bad_reason}"
    );

    // Pause cleanly with reason.
    let pause_resp = rpc(
        &daemon.socket,
        &json!({"op": "goal.pause", "execution": "v12-g", "epoch": ep, "reason": "adjudication hold"}),
    )?;
    ensure!(pause_resp["code"] == "ok", "v12 goal.pause failed: {pause_resp}");
    ensure!(pause_resp["state"]["goal"]["paused"] == true, "goal not paused: {pause_resp}");
    ensure!(
        pause_resp["state"]["goal"]["pause_reason"] == "adjudication hold",
        "pause_reason mismatch: {pause_resp}"
    );

    // Verify effective `curator-host guide` includes `pause [--reason TEXT]` and `resume`
    // while strictly omitting the free-form `pause_reason` (`"adjudication hold"`).
    let guide_out = fixture.execute(
        binary,
        &[
            "guide".into(),
            "--home".into(),
            path(&fixture.home),
            "--execution=v12-g".into(),
            "--socket".into(),
            path(&daemon.socket),
        ],
        SHORT,
    )?;
    let guide_txt = String::from_utf8_lossy(&guide_out.stdout);
    ensure!(
        guide_out.status.success()
            && guide_txt.contains("pause [--reason TEXT]")
            && guide_txt.contains("resume")
            && !guide_txt.contains("adjudication hold"),
        "effective live `guide` missing goal pause/resume controls or leaked pause_reason: {guide_txt}"
    );

    // F-05 negative: SelfToken MUST be refused on paused operator-owned goal
    // for pause, resume, AND advance (`access_locked`), including BOTH live CLI
    // aliases (`goal advance --self-token` & `goal complete --self-token`)!
    for op in ["goal.pause", "goal.resume", "goal.advance"] {
        let denied = rpc(
            &daemon.socket,
            &json!({"op": op, "execution": "v12-g", "epoch": ep, "self_token": token}),
        )?;
        ensure!(
            denied["code"] == "access_locked",
            "SelfToken {op} on paused operator goal must return access_locked: {denied}"
        );
    }
    for alias in ["advance", "complete"] {
        let out = fixture.execute(
            binary,
            &[
                "goal".into(),
                alias.into(),
                "--home".into(),
                path(&fixture.home),
                "--execution=v12-g".into(),
                "--socket".into(),
                path(&daemon.socket),
                format!("--self-token={token}"),
            ],
            SHORT,
        )?;
        ensure!(
            !out.status.success()
                && (String::from_utf8_lossy(&out.stderr).contains("access_locked")
                    || String::from_utf8_lossy(&out.stdout).contains("access_locked")),
            "CLI `goal {alias} --self-token` on paused operator goal did not fail with access_locked: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Wait well past grace_ms (700ms > 300ms): zero nudges while paused.
    thread::sleep(Duration::from_millis(700));
    let st_paused = daemon.status()?;
    ensure!(
        st_paused["state"]["goal"]["nudges_sent"] == 0,
        "nudged while paused: {st_paused}"
    );

    // Arbitrary `enqueue`/`send` MUST NOT auto-resume the paused goal.
    let enq = rpc(
        &daemon.socket,
        &json!({"op": "enqueue", "execution": "v12-g", "epoch": ep, "notice": {"id": "v12-msg-1", "prompt": "unrelated ping"}}),
    )?;
    ensure!(enq["code"] == "ok", "v12 enqueue failed: {enq}");
    applied(&daemon, 1)?;
    thread::sleep(Duration::from_millis(600));
    let st_after_send = daemon.status()?;
    ensure!(
        st_after_send["state"]["goal"]["paused"] == true
            && st_after_send["state"]["goal"]["nudges_sent"] == 0,
        "enqueue auto-resumed or nudged paused goal: {st_after_send}"
    );

    // Restart daemon: pause state, step, generation, and budget MUST persist across restart.
    daemon.crash();
    let mut daemon = Daemon::start_with_env(
        &fixture,
        binary,
        "v12-g",
        &["--poll-interval=50ms"],
        &[("CURATOR_HOST_SELF_TOKEN", token)],
    )?;
    let ep2 = daemon.status()?["state"]["epoch"]
        .as_u64()
        .context("v12 restart epoch missing")?;
    ensure!(ep2 > ep, "epoch did not advance on restart");
    thread::sleep(Duration::from_millis(700));
    let st_restarted = daemon.status()?;
    let rg = &st_restarted["state"]["goal"];
    ensure!(
        rg["paused"] == true
            && rg["pause_reason"] == "adjudication hold"
            && rg["spec"]["id"] == g_id
            && rg["generation"] == g_gen
            && rg["current_index"] == 0
            && rg["nudges_sent"] == 0,
        "pause state did not persist cleanly across restart: {st_restarted}"
    );

    // Explicit `goal.resume` starts a fresh grace period (`grace_ms=600`):
    // assert a pre-grace negative observation (zero nudges at ~150ms < 600ms)
    // before awaiting nudge #1 after grace expires!
    let res_resp = rpc(
        &daemon.socket,
        &json!({"op": "goal.resume", "execution": "v12-g", "epoch": ep2}),
    )?;
    ensure!(res_resp["code"] == "ok", "v12 goal.resume failed: {res_resp}");
    ensure!(
        res_resp["state"]["goal"].get("paused").is_none(),
        "unpaused goal should omit paused field in state.json: {res_resp}"
    );
    thread::sleep(Duration::from_millis(180));
    let st_pre_grace = daemon.status()?;
    ensure!(
        st_pre_grace["state"]["goal"]["nudges_sent"] == 0,
        "resumed goal nudged prematurely before fresh 600ms grace elapsed: {st_pre_grace}"
    );
    eventually(Duration::from_secs(4), || {
        let st = daemon.status()?;
        Ok(st["state"]["goal"]["nudges_sent"].as_i64().unwrap_or(0) >= 1)
    })
    .context("resumed goal did not nudge after fresh grace")?;

    // Unchanged live `exhausted` semantics: set a dedicated `max_nudges=1, grace_ms=100`
    // operator goal, await real nudge #1 and real live transition to `state == "exhausted"`
    // (after the 30s nudge cooldown), then prove `goal.pause`, `goal.resume`, `goal.advance`,
    // BOTH CLI aliases (`goal advance` & `goal complete`), and `SelfToken` F-05 all fail closed!
    let ex_set = rpc(
        &daemon.socket,
        &json!({
            "op": "goal.set",
            "execution": "v12-g",
            "epoch": ep2,
            "goal": {
                "objective": "v12-exhaust-live",
                "grace_ms": 100,
                "max_nudges": 1
            }
        }),
    )?;
    ensure!(ex_set["code"] == "ok", "v12 exhaust goal.set failed: {ex_set}");
    eventually(Duration::from_secs(4), || {
        let st = daemon.status()?;
        Ok(st["state"]["goal"]["nudges_sent"].as_i64().unwrap_or(0) >= 1)
    })
    .context("v12 exhaust goal did not send nudge #1")?;
    eventually(Duration::from_secs(40), || {
        let st = daemon.status()?;
        Ok(st["state"]["goal"]["state"] == "exhausted")
    })
    .context("v12 exhaust goal did not reach live exhausted state")?;
    for op in ["goal.pause", "goal.resume", "goal.advance"] {
        let ex_ref = rpc(
            &daemon.socket,
            &json!({"op": op, "execution": "v12-g", "epoch": ep2}),
        )?;
        ensure!(
            ex_ref["code"] == "goal_not_active",
            "exhausted goal {op} must return goal_not_active: {ex_ref}"
        );
    }
    for (op, expected_code) in [
        ("goal.pause", "access_locked"),
        ("goal.resume", "access_locked"),
        ("goal.clear", "access_locked"),
        ("goal.advance", "goal_not_active"),
    ] {
        let self_ex = rpc(
            &daemon.socket,
            &json!({"op": op, "execution": "v12-g", "epoch": ep2, "self_token": token}),
        )?;
        ensure!(
            self_ex["code"] == expected_code,
            "SelfToken {op} on exhausted operator goal must return {expected_code}: {self_ex}"
        );
    }
    // Live CLI aliases `goal advance` and `goal complete` (both operator and `--self-token`)
    // refuse `exhausted` with `goal_not_active`.
    for alias in ["advance", "complete"] {
        for extra in [Vec::new(), vec![format!("--self-token={token}")]] {
            let mut argv = vec![
                "goal".into(),
                alias.into(),
                "--home".into(),
                path(&fixture.home),
                "--execution=v12-g".into(),
                "--socket".into(),
                path(&daemon.socket),
            ];
            argv.extend(extra);
            let out = fixture.execute(binary, &argv, SHORT)?;
            ensure!(
                !out.status.success()
                    && (String::from_utf8_lossy(&out.stderr).contains("goal_not_active")
                        || String::from_utf8_lossy(&out.stdout).contains("goal_not_active")),
                "CLI `goal {alias}` on exhausted goal did not fail with goal_not_active: stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    daemon.stop()
}

pub(super) fn supervisor_guide_and_ask(binary: &Path) -> Result<()> {
    let fixture = Fixture::new()?;
    let wait_script = fixture.script("v13-cat", "exec /bin/cat\n")?;

    let sup_sock = fixture.home.join("sessions/v13-sup/host.sock");
    let lock_sock = fixture.home.join("sessions/v13-lock/host.sock");

    let start_seat = |exec: &str, extra: &[&str]| -> Result<()> {
        let mut argv = vec![
            "start".to_owned(),
            "--detach".to_owned(),
            "--home".to_owned(),
            path(&fixture.home),
            "--execution".to_owned(),
            exec.to_owned(),
            "--mode".to_owned(),
            "interactive".to_owned(),
            "--interactive-backend".to_owned(),
            "native".to_owned(),
            "--interactive-delivery".to_owned(),
            "wait_only".to_owned(),
            "--cmd".to_owned(),
            path(&wait_script),
            "--workspace".to_owned(),
            path(fixture.root.path()),
        ];
        argv.extend(extra.iter().map(|s| (*s).to_owned()));
        let out = fixture.execute(binary, &argv, SHORT)?;
        ensure!(
            out.status.success(),
            "v13 start {exec} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(())
    };

    start_seat("v13-sup", &["--supervisor=", "--auto-supervisor-hook=false"])?;
    start_seat("v13-child", &["--supervisor=v13-sup", "--auto-supervisor-hook=true"])?;
    start_seat("v13-lock", &["--access=locked", "--supervisor=", "--auto-supervisor-hook=false"])?;

    let stop_all = || {
        for exec in ["v13-child", "v13-sup", "v13-lock"] {
            let _ = fixture.execute(
                binary,
                &[
                    "stop".into(),
                    "--home".into(),
                    path(&fixture.home),
                    "--execution".into(),
                    exec.into(),
                ],
                SHORT,
            );
        }
    };

    let run = (|| -> Result<()> {
        // Unsupervised `v13-sup` omits `## Fleet Surroundings`.
        let sup_guide = fixture.execute(
            binary,
            &[
                "guide".into(),
                "--home".into(),
                path(&fixture.home),
                "--execution".into(),
                "v13-sup".into(),
            ],
            SHORT,
        )?;
        ensure!(sup_guide.status.success());
        let sup_guide_text = String::from_utf8(sup_guide.stdout)?;
        ensure!(
            !sup_guide_text.contains("## Fleet Surroundings"),
            "unsupervised guide must omit Fleet Surroundings: {sup_guide_text}"
        );

        // Supervised `v13-child` renders `## Fleet Surroundings` even after `hooks clear`.
        let clear = fixture.execute(
            binary,
            &[
                "hooks".into(),
                "clear".into(),
                "--home".into(),
                path(&fixture.home),
                "--execution".into(),
                "v13-child".into(),
            ],
            SHORT,
        )?;
        ensure!(clear.status.success(), "v13 hooks clear failed");
        let child_guide = fixture.execute(
            binary,
            &[
                "guide".into(),
                "--home".into(),
                path(&fixture.home),
                "--execution".into(),
                "v13-child".into(),
            ],
            SHORT,
        )?;
        ensure!(child_guide.status.success());
        let child_guide_text = String::from_utf8(child_guide.stdout)?;
        ensure!(
            child_guide_text.contains("## Fleet Surroundings")
                && child_guide_text.contains("- **Me**: `v13-child`")
                && child_guide_text.contains("- **Supervisor**: `v13-sup`")
                && child_guide_text
                    .contains("curator-host enqueue --ask --execution v13-sup --prompt-stdin"),
            "supervised guide missing expected Fleet Surroundings: {child_guide_text}"
        );

        // Raw-byte UDS exchange on `v13-sup` WITHOUT calling `status`:
        // assert exact `{"code":"ok","correlation_id":"ask-<32hex>"}` (zero `"state"` key!).
        let raw_ok_bytes = raw_wire_exchange(
            &sup_sock,
            br#"{"op":"enqueue.ask","execution":"v13-sup","notice":{"id":"","reference":"","prompt":"v13 raw ask","preserve_prompt":true}}"#,
        )?;
        let raw_ok_str = std::str::from_utf8(&raw_ok_bytes)?;
        ensure!(
            !raw_ok_str.contains("\"state\""),
            "raw enqueue.ask leaked state: {raw_ok_str}"
        );
        let decoded_ok = sanctuary_wire::decode_ask_response(&raw_ok_bytes)
            .map_err(|e| anyhow::anyhow!("invalid AskResponse ({e}): {raw_ok_str}"))?;
        ensure!(decoded_ok.code == "ok");

        // Nonzero epoch on `enqueue.ask` MUST return exact `{"code":"invalid_request"}` (zero `"state"`!).
        let raw_epoch = raw_wire_exchange(
            &sup_sock,
            br#"{"op":"enqueue.ask","execution":"v13-sup","epoch":1,"notice":{"id":"","reference":"","prompt":"v13 bad epoch","preserve_prompt":true}}"#,
        )?;
        ensure!(
            std::str::from_utf8(&raw_epoch)? == r#"{"code":"invalid_request"}"#,
            "nonzero epoch must return exact invalid_request without state: {}",
            String::from_utf8_lossy(&raw_epoch)
        );

        // Locked target raw exchange MUST return exact `{"code":"access_locked"}` (zero `"state"`!).
        let raw_lock = raw_wire_exchange(
            &lock_sock,
            br#"{"op":"enqueue.ask","execution":"v13-lock","notice":{"id":"","reference":"","prompt":"v13 locked","preserve_prompt":true}}"#,
        )?;
        ensure!(
            std::str::from_utf8(&raw_lock)? == r#"{"code":"access_locked"}"#,
            "locked ask must return exact access_locked without state: {}",
            String::from_utf8_lossy(&raw_lock)
        );

        // CLI `enqueue --ask --prompt` emits strictly `{"code":"ok","correlation_id":"ask-..."}`.
        let cli_ask = fixture.execute(
            binary,
            &[
                "enqueue".into(),
                "--ask".into(),
                "--home".into(),
                path(&fixture.home),
                "--execution".into(),
                "v13-sup".into(),
                "--prompt".into(),
                "v13 cli ask".into(),
            ],
            SHORT,
        )?;
        ensure!(
            cli_ask.status.success(),
            "v13 CLI enqueue --ask failed: stdout={} stderr={}",
            String::from_utf8_lossy(&cli_ask.stdout),
            String::from_utf8_lossy(&cli_ask.stderr)
        );
        let cli_stdout = String::from_utf8(cli_ask.stdout)?;
        ensure!(!cli_stdout.contains("\"state\""), "CLI leaked state: {cli_stdout}");
        let cli_decoded = sanctuary_wire::decode_ask_response(cli_stdout.trim().as_bytes())
            .map_err(|e| anyhow::anyhow!("invalid CLI AskResponse ({e}): {cli_stdout}"))?;
        ensure!(cli_decoded.code == "ok");

        // Spy Unix socket proxy: verify live CLI `enqueue --ask --prompt-stdin` sends ZERO
        // `status` RPCs, receives ZERO `"state"` bytes, and preserves identical-prompt multiplicity!
        let spy_sock = fixture.root.path().join("v13-spy.sock");
        let spy_listener = UnixListener::bind(&spy_sock)?;
        let spy_target = sup_sock.clone();
        let spy_status_count = Arc::new(AtomicUsize::new(0));
        let spy_state_count = Arc::new(AtomicUsize::new(0));
        let spy_ops_count = Arc::new(AtomicUsize::new(0));
        let spy_s_ref = Arc::clone(&spy_status_count);
        let spy_st_ref = Arc::clone(&spy_state_count);
        let spy_o_ref = Arc::clone(&spy_ops_count);
        let spy_thread = std::thread::spawn(move || {
            use std::io::{BufRead, Write};
            for _ in 0..2 {
                let Ok((mut client_s, _)) = spy_listener.accept() else {
                    break;
                };
                let Ok(mut backend_s) = UnixStream::connect(&spy_target) else {
                    break;
                };
                let Ok(client_r) = client_s.try_clone() else {
                    break;
                };
                let mut cbr = BufReader::new(client_r);
                let mut req_line = String::new();
                if cbr.read_line(&mut req_line).unwrap_or(0) == 0 {
                    break;
                }
                spy_o_ref.fetch_add(1, Ordering::Relaxed);
                if req_line.contains("\"op\":\"status\"") {
                    spy_s_ref.fetch_add(1, Ordering::Relaxed);
                }
                let _ = backend_s.write_all(req_line.as_bytes());
                let _ = backend_s.flush();
                let mut bbr = BufReader::new(backend_s);
                let mut resp_line = String::new();
                if bbr.read_line(&mut resp_line).unwrap_or(0) == 0 {
                    break;
                }
                if resp_line.contains("\"state\"") {
                    spy_st_ref.fetch_add(1, Ordering::Relaxed);
                }
                let _ = client_s.write_all(resp_line.as_bytes());
                let _ = client_s.flush();
            }
        });
        let mut stdin_cids = Vec::new();
        for _ in 0..2 {
            let mut stdin_file = tempfile::NamedTempFile::new_in(fixture.root.path())?;
            std::io::Write::write_all(&mut stdin_file, b"v13 identical ask\n")?;
            let mut cmd = fixture.command(binary);
            cmd.args([
                "enqueue",
                "--ask",
                "--socket",
                &path(&spy_sock),
                "--execution",
                "v13-sup",
                "--prompt-stdin",
            ]);
            cmd.stdin(stdin_file.reopen()?);
            let out = fixture.execute_command(cmd, SHORT)?;
            ensure!(
                out.status.success(),
                "v13 CLI --prompt-stdin ask failed: stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            ensure!(out.stderr.is_empty());
            let body = String::from_utf8(out.stdout)?;
            ensure!(!body.contains("\"state\""), "CLI stdin ask leaked state: {body}");
            let dec = sanctuary_wire::decode_ask_response(body.trim().as_bytes())
                .map_err(|e| anyhow::anyhow!("invalid stdin AskResponse ({e}): {body}"))?;
            ensure!(dec.code == "ok");
            stdin_cids.push(dec.correlation_id);
        }
        let _ = spy_thread.join();
        ensure!(
            spy_ops_count.load(Ordering::Relaxed) == 2,
            "expected exactly 2 ask RPCs via spy, got {}",
            spy_ops_count.load(Ordering::Relaxed)
        );
        ensure!(
            spy_status_count.load(Ordering::Relaxed) == 0,
            "CLI enqueue --ask MUST NOT call target status preflight"
        );
        ensure!(
            spy_state_count.load(Ordering::Relaxed) == 0,
            "enqueue.ask wire replies MUST NOT contain state key"
        );
        ensure!(
            stdin_cids[0] != stdin_cids[1],
            "identical --prompt-stdin asks must mint distinct correlation IDs"
        );

        // Down-rev mock socket returning `{"code":"unsupported_operation","state":{...}}`:
        // record every complete frame on every accepted connection, drain pending queued
        // accepts after CLI completion, enforce bounded worker settlement, and verify CLI
        // exits 1 with exact `ask_unsupported\n`, empty stdout, zero state leak, and
        // strictly 1 connection + 1 `enqueue.ask` frame (ZERO fallback to privileged `enqueue`!).
        let downrev_sock = fixture.root.path().join("v13-downrev.sock");
        let downrev_mock = DownrevMockServer::start(&downrev_sock)?;
        let dr_out = fixture.execute(
            binary,
            &[
                "enqueue".into(),
                "--ask".into(),
                "--socket".into(),
                path(&downrev_sock),
                "--execution".into(),
                "secret-target".into(),
                "--prompt".into(),
                "downrev check".into(),
            ],
            SHORT,
        )?;
        let (recorded_conns, recorded_frames) = downrev_mock.finish(Duration::from_secs(2))?;
        ensure!(dr_out.status.code() == Some(1), "down-rev ask must exit 1");
        ensure!(
            dr_out.stdout.is_empty(),
            "down-rev ask stdout must be empty: {}",
            String::from_utf8_lossy(&dr_out.stdout)
        );
        let dr_err = String::from_utf8(dr_out.stderr)?;
        ensure!(
            dr_err == "ask_unsupported\n",
            "down-rev ask stderr must be exact code-only ask_unsupported\\n: {dr_err:?}"
        );
        ensure!(!dr_err.contains("secret-target") && !dr_err.contains("state"));
        ensure!(
            recorded_conns == 1 && recorded_frames.len() == 1,
            "down-rev mock observed {recorded_conns} connections and {} frames (expected 1/1, zero fallback): {:?}",
            recorded_frames.len(),
            recorded_frames
        );
        let first_req: Value = serde_json::from_str(recorded_frames[0].trim())?;
        ensure!(
            first_req["op"] == "enqueue.ask",
            "expected first op enqueue.ask, got {first_req}"
        );

        // Invalid `--supervisor` on an otherwise 100% valid interactive launch config MUST exit 2
        // with exact `invalid_supervisor\n` stderr, empty stdout, and ZERO startup side effects!
        let bad_sup = fixture.execute(
            binary,
            &[
                "start".into(),
                "--home".into(),
                path(&fixture.home),
                "--execution".into(),
                "v13-bad".into(),
                "--mode".into(),
                "interactive".into(),
                "--interactive-backend".into(),
                "native".into(),
                "--interactive-delivery".into(),
                "wait_only".into(),
                "--cmd".into(),
                path(&wait_script),
                "--workspace".into(),
                path(fixture.root.path()),
                "--supervisor".into(),
                "bad\nInject".into(),
            ],
            SHORT,
        )?;
        ensure!(bad_sup.status.code() == Some(2), "invalid supervisor must exit 2");
        ensure!(
            bad_sup.stdout.is_empty(),
            "invalid supervisor stdout must be empty"
        );
        let bad_sup_err = String::from_utf8(bad_sup.stderr)?;
        ensure!(
            bad_sup_err == "invalid_supervisor\n",
            "expected exact invalid_supervisor\\n stderr, got: {bad_sup_err:?}"
        );
        ensure!(
            !fixture.home.join("sessions/v13-bad/state.json").exists(),
            "invalid supervisor must not create state.json"
        );

        let bad_flag = fixture.execute(
            binary,
            &[
                "enqueue".into(),
                "--ask".into(),
                "--home".into(),
                path(&fixture.home),
                "--execution".into(),
                "v13-sup".into(),
                "--prompt".into(),
                "no".into(),
                "--urgent".into(),
            ],
            SHORT,
        )?;
        ensure!(bad_flag.status.code() == Some(2));

        // Verify `v13-sup` drained all 4 asks cleanly (preserving identical-prompt multiplicity!).
        let drained = fixture.execute(
            binary,
            &[
                "drain".into(),
                "--home".into(),
                path(&fixture.home),
                "--execution".into(),
                "v13-sup".into(),
                "--format".into(),
                "json".into(),
            ],
            SHORT,
        )?;
        ensure!(drained.status.success());
        let drained_val: Value = serde_json::from_slice(&drained.stdout)?;
        let combined = drained_val["combined"].as_str().unwrap_or("");
        ensure!(
            drained_val["count"] == 4
                && drained_val["items"][0]["id"] == decoded_ok.correlation_id
                && drained_val["items"][1]["id"] == cli_decoded.correlation_id
                && drained_val["items"][2]["id"] == stdin_cids[0]
                && drained_val["items"][3]["id"] == stdin_cids[1]
                && combined.matches("v13 identical ask").count() == 2,
            "drained asks mismatch: {drained_val}"
        );
        Ok(())
    })();

    stop_all();
    run
}

struct DownrevMockServer {
    stop: Arc<AtomicBool>,
    connections: Arc<AtomicUsize>,
    frames: Arc<std::sync::Mutex<Vec<String>>>,
    done: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl DownrevMockServer {
    fn start(socket: &Path) -> Result<Self> {
        let listener = UnixListener::bind(socket)?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let connections = Arc::new(AtomicUsize::new(0));
        let frames = Arc::new(std::sync::Mutex::new(Vec::new()));
        let done = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));

        let stop_ref = Arc::clone(&stop);
        let conns_ref = Arc::clone(&connections);
        let frames_ref = Arc::clone(&frames);
        let done_ref = Arc::clone(&done);

        let thread = std::thread::spawn(move || {
            struct NotifyDone(Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>);
            impl Drop for NotifyDone {
                fn drop(&mut self) {
                    if let Ok(mut flag) = self.0.0.lock() {
                        *flag = true;
                        self.0.1.notify_all();
                    }
                }
            }
            let _notify = NotifyDone(done_ref);
            let deadline = Instant::now() + Duration::from_secs(10);

            let serve_conn = |mut stream: std::os::unix::net::UnixStream, conn_dl: Instant| {
                use std::io::{BufRead, Write};
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                let Ok(reader_stream) = stream.try_clone() else {
                    return;
                };
                let mut br = BufReader::new(reader_stream);
                loop {
                    let rem = conn_dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    let slice = rem.min(Duration::from_millis(200));
                    let _ = br.get_ref().set_read_timeout(Some(slice));
                    let mut line = String::new();
                    match br.read_line(&mut line) {
                        Ok(0) => break,
                        Ok(_) => {
                            if !line.is_empty()
                                && let Ok(mut guard) = frames_ref.lock()
                            {
                                guard.push(line);
                            }
                            let _ = stream.write_all(
                                br#"{"code":"unsupported_operation","state":{"version":1,"execution":"secret-target","epoch":9}}"#,
                            );
                            let _ = stream.write_all(b"\n");
                            let _ = stream.flush();
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) =>
                        {
                            if stop_ref.load(Ordering::Acquire) {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            };

            while !stop_ref.load(Ordering::Acquire) && Instant::now() < deadline {
                match listener.accept() {
                    Ok((stream, _)) => {
                        conns_ref.fetch_add(1, Ordering::AcqRel);
                        let conn_dl = (Instant::now() + Duration::from_secs(2)).min(deadline);
                        serve_conn(stream, conn_dl);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            // Final nonblocking accept-drain loop AFTER `stop` so any connection
            // already queued in the kernel listen backlog through CLI completion
            // is accepted, read to EOF, and recorded cleanly.
            while Instant::now() < deadline {
                match listener.accept() {
                    Ok((stream, _)) => {
                        conns_ref.fetch_add(1, Ordering::AcqRel);
                        let conn_dl = (Instant::now() + Duration::from_millis(500)).min(deadline);
                        serve_conn(stream, conn_dl);
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            stop,
            connections,
            frames,
            done,
            thread: Some(thread),
        })
    }

    fn finish(mut self, settle_timeout: Duration) -> Result<(usize, Vec<String>)> {
        self.stop.store(true, Ordering::Release);
        let settled = {
            let guard = self
                .done
                .0
                .lock()
                .map_err(|_| anyhow::anyhow!("down-rev mock done lock poisoned"))?;
            let (guard, _) = self
                .done
                .1
                .wait_timeout_while(guard, settle_timeout, |done| !*done)
                .map_err(|_| anyhow::anyhow!("down-rev mock condvar wait poisoned"))?;
            *guard
        };
        ensure!(
            settled,
            "down-rev mock worker failed to settle within {settle_timeout:?}"
        );
        if let Some(handle) = self.thread.take() {
            handle
                .join()
                .map_err(|_| anyhow::anyhow!("down-rev mock worker panicked"))?;
        }
        let frames = self
            .frames
            .lock()
            .map_err(|_| anyhow::anyhow!("down-rev mock frames lock poisoned"))?
            .clone();
        Ok((self.connections.load(Ordering::Acquire), frames))
    }
}

fn raw_wire_exchange(socket: &Path, json_line: &[u8]) -> Result<Vec<u8>> {
    use std::io::{BufRead, Write};
    let mut stream = connect(socket)?;
    stream.write_all(json_line)?;
    stream.write_all(b"\n")?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut line = Vec::new();
    let n = reader.read_until(b'\n', &mut line)?;
    ensure!(n > 0, "empty wire response from {}", socket.display());
    if line.last() == Some(&b'\n') {
        line.pop();
    }
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_state(epoch: u64, goal: Value) -> Value {
        json!({
            "state": {
                "epoch": epoch,
                "sequence": 1,
                "records": [],
                "wake_hooks": [],
                "reminders": [],
                "goal": goal
            }
        })
    }

    #[test]
    fn continuity_rejects_active_to_paused_exhausted_and_step_regression() {
        let active_goal = json!({
            "spec": {"id": "g1", "objective": "obj"},
            "steps": [{"id": "s1", "objective": "step 1", "state": "active"}],
            "current_index": 0,
            "state": "active"
        });
        let before = sample_state(1, active_goal.clone());

        // Positive control: active unpaused -> active unpaused with bumped epoch passes.
        let after_ok = sample_state(2, active_goal);
        assert!(continuity(&before, &after_ok).is_ok());

        // Negative control 1 (P2-4): active unpaused -> paused (`paused: true` + `paused_at`)
        // with unchanged `state: "active"`, `steps`, and `current_index` MUST fail.
        let after_paused = sample_state(
            2,
            json!({
                "spec": {"id": "g1", "objective": "obj"},
                "steps": [{"id": "s1", "objective": "step 1", "state": "active"}],
                "current_index": 0,
                "state": "active",
                "paused": true,
                "paused_at": "2026-12-30T00:00:00Z"
            }),
        );
        assert!(
            continuity(&before, &after_paused).is_err(),
            "continuity must reject active -> paused transition"
        );

        // Negative control 2: active -> exhausted MUST fail.
        let after_exhausted = sample_state(
            2,
            json!({
                "spec": {"id": "g1", "objective": "obj"},
                "steps": [{"id": "s1", "objective": "step 1", "state": "active"}],
                "current_index": 0,
                "state": "exhausted"
            }),
        );
        assert!(
            continuity(&before, &after_exhausted).is_err(),
            "continuity must reject active -> exhausted transition"
        );

        // Negative control 3: active step -> pending step MUST fail.
        let after_step_drift = sample_state(
            2,
            json!({
                "spec": {"id": "g1", "objective": "obj"},
                "steps": [{"id": "s1", "objective": "step 1", "state": "pending"}],
                "current_index": 0,
                "state": "active"
            }),
        );
        assert!(
            continuity(&before, &after_step_drift).is_err(),
            "continuity must reject current step state drift"
        );
    }

    #[test]
    fn downrev_mock_records_multiple_frames_and_queued_extra_connections() -> Result<()> {
        use std::io::{BufRead, Write};
        use std::os::unix::net::UnixStream;

        let dir = tempfile::Builder::new()
            .prefix("downrev-mock-")
            .tempdir_in("/tmp")?;

        // Negative control 1: multiple frames sent on a SINGLE connection MUST all be recorded.
        let multi_sock = dir.path().join("multi-frame.sock");
        let multi_mock = DownrevMockServer::start(&multi_sock)?;
        {
            let mut s = UnixStream::connect(&multi_sock)?;
            s.set_read_timeout(Some(Duration::from_secs(2)))?;
            s.write_all(b"{\"op\":\"enqueue.ask\"}\n{\"op\":\"enqueue\"}\n")?;
            s.flush()?;
            let mut br = BufReader::new(s);
            let mut r1 = String::new();
            let mut r2 = String::new();
            assert!(br.read_line(&mut r1)? > 0);
            assert!(br.read_line(&mut r2)? > 0);
        }
        let (conns, frames) = multi_mock.finish(Duration::from_secs(2))?;
        assert_eq!(conns, 1);
        assert_eq!(
            frames.len(),
            2,
            "down-rev mock must record every complete frame on a connection: {frames:?}"
        );
        assert!(frames[0].contains("enqueue.ask"));
        assert!(frames[1].contains("\"enqueue\""));

        // Negative control 2: an additional connection queued in the backlog while connection 1
        // is still active and right before `finish()` MUST still be drained and counted.
        let extra_sock = dir.path().join("extra-conn.sock");
        let extra_mock = DownrevMockServer::start(&extra_sock)?;
        {
            let mut c1 = UnixStream::connect(&extra_sock)?;
            let mut c2 = UnixStream::connect(&extra_sock)?;
            // Write frame 2 first while c1 still holds the worker loop, then finish c1 and close both.
            c2.write_all(b"{\"op\":\"enqueue\"}\n")?;
            c2.flush()?;
            drop(c2);
            c1.write_all(b"{\"op\":\"enqueue.ask\"}\n")?;
            c1.flush()?;
            let mut r1 = String::new();
            let mut br1 = BufReader::new(c1);
            assert!(br1.read_line(&mut r1)? > 0);
        }
        let (conns2, frames2) = extra_mock.finish(Duration::from_secs(2))?;
        assert_eq!(
            conns2, 2,
            "down-rev mock must drain queued additional connections through shutdown"
        );
        assert_eq!(
            frames2.len(),
            2,
            "down-rev mock must record frames from every queued connection: {frames2:?}"
        );
        Ok(())
    }

    #[test]
    fn scars_target_handles_delayed_write_after_nonblocking_accept() -> Result<()> {
        use std::io::{BufRead, Write};
        use std::os::unix::net::UnixStream;

        let dir = tempfile::Builder::new()
            .prefix("scars-target-")
            .tempdir_in("/tmp")?;
        let sock = dir.path().join("target.sock");
        let target = Target::start(&sock)?;

        // Attempt 1: connect, sleep 50ms BEFORE writing (reproduces BSD inherited O_NONBLOCK
        // WouldBlock race when Target accepts before client write lands!) -> must get stale_session.
        {
            let mut s1 = UnixStream::connect(&sock)?;
            s1.set_read_timeout(Some(Duration::from_secs(2)))?;
            thread::sleep(Duration::from_millis(50));
            s1.write_all(b"{\"op\":\"enqueue\"}\n")?;
            s1.flush()?;
            let mut line = String::new();
            BufReader::new(s1).read_line(&mut line)?;
            let v: Value = serde_json::from_str(&line)?;
            assert_eq!(v["code"], "stale_session");
        }
        // Attempt 2: delayed write -> must get ok and attempts == 2 with zero target errors!
        {
            let mut s2 = UnixStream::connect(&sock)?;
            s2.set_read_timeout(Some(Duration::from_secs(2)))?;
            thread::sleep(Duration::from_millis(50));
            s2.write_all(b"{\"op\":\"enqueue\"}\n")?;
            s2.flush()?;
            let mut line = String::new();
            BufReader::new(s2).read_line(&mut line)?;
            let v: Value = serde_json::from_str(&line)?;
            assert_eq!(v["code"], "ok");
        }
        assert_eq!(target.attempts.load(Ordering::Relaxed), 2);
        assert_eq!(target.last_error_snapshot(), None);
        Ok(())
    }
}
