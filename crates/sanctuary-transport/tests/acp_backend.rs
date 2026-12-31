#![forbid(unsafe_code)]
//! Integration conformance tests for `SPEC-013` (`CONF-009`: `ACP-V02`..`ACP-V07`, `ACP-V09`).
//!
//! Runs deterministic mock ACP v1 JSON-RPC 2.0 stdio servers inside isolated
//! `/tmp` homes without touching live operator homes or external credentials.

mod common;

use common::{Res, TestResult, call, cfg, client, enqueue, start, status, tmp_home, wait_state};
use sanctuary_store::SessionStore;
use sanctuary_transport::{HostConfig, run_host};
use sanctuary_wire::{
    AcpAttachEvent, AcpImageAttachment, AcpInflightTurn, AcpMediaAbort, AcpMediaBegin,
    AcpMediaChunk, AcpMediaEnd, AcpPromptSubmit, AttachFrame, GoSlice, GoalControl, GoalStep,
    InteractiveQueueItem, MAX_ACP_IMAGE_BYTES, MAX_ACP_MEDIA_CHUNK_BYTES, Notice,
    PendingPtySubmit, PendingPtySubmitItem, PendingSubmitPhase, Record, Reminder, Selection, State,
    WireAccessMode, WireFence, WireInputState, WireInteractiveBackend, WireInteractiveDelivery,
    WireMode, WireRecordState, base64_encode, digest_notice_mode, encode_acp_media_abort_frame,
    encode_acp_media_begin_frame, encode_acp_media_chunk_frame, encode_acp_media_end_frame,
    encode_acp_prompt_frame, sha256_hex,
};
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// Deterministic configurable mock ACP v1 JSON-RPC 2.0 server written per test.
const MOCK_ACP_PY: &str = r#"import base64, hashlib, json, os, sys, time

MODE = os.environ.get("MOCK_ACP_MODE", "normal")
LOAD_ERR = os.environ.get("MOCK_ACP_LOAD_ERR", "")
SESSION_ID = os.environ.get("MOCK_ACP_SESSION_ID", "acp-sess-1")
LOG_FILE = os.environ.get("MOCK_ACP_LOG", "")
STATE_FILE = os.environ.get("MOCK_ACP_COUNTER_FILE", "")
IMAGE_CAP = os.environ.get("MOCK_ACP_IMAGE_CAP", "")
REPLAY_IMG_BYTES = int(os.environ.get("MOCK_ACP_REPLAY_IMAGE_BYTES", "0") or "0")
REPLAY_BAD_ID = os.environ.get("MOCK_ACP_REPLAY_BAD_ID", "") == "1"
REPLAY_OVER_16M = os.environ.get("MOCK_ACP_REPLAY_OVER_16M", "") == "1"
PARTIAL_STDIN_EOF = os.environ.get("MOCK_ACP_PARTIAL_STDIN_EOF", "") == "1"
SLOW_STDIN_READER = os.environ.get("MOCK_ACP_SLOW_STDIN_READER", "") == "1"
STALL_STDIN_FOREVER = os.environ.get("MOCK_ACP_STALL_STDIN_FOREVER", "") == "1"

def log(entry):
    if LOG_FILE:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")

def send(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()

def bump_starts():
    if not STATE_FILE:
        return 1
    n = 0
    if os.path.exists(STATE_FILE):
        try:
            n = int(open(STATE_FILE, "r").read().strip() or "0")
        except Exception:
            n = 0
    n += 1
    with open(STATE_FILE, "w") as f:
        f.write(str(n))
    return n

starts = bump_starts()
log({"event": "start", "pid": os.getpid(), "starts": starts, "mode": MODE})

CAND_PID_FILE = os.environ.get("MOCK_ACP_CANDIDATE_PID_FILE", "")
if MODE == "hang_handshake" or (MODE == "hang_on_restart" and starts >= 2):
    if CAND_PID_FILE:
        with open(CAND_PID_FILE, "w") as pf:
            pf.write(str(os.getpid()))
    time.sleep(30)
    sys.exit(0)

if MODE == "crash_every_handshake":
    sys.exit(1)

if MODE == "crash_after_first" and starts >= 2:
    sys.exit(1)

if MODE == "auth_on_restart" and starts >= 2:
    LOAD_ERR = "-32000"

active_sid = SESSION_ID
cancel_requested = False

def read_next_line_nonblocking_wait(timeout_s):
    import select
    r, _, _ = select.select([sys.stdin], [], [], timeout_s)
    if not r:
        return None
    line = sys.stdin.readline()
    return line

def iter_stdin_lines():
    if SLOW_STDIN_READER:
        buf = bytearray()
        total_read = 0
        next_pause_at = 1024 * 1024
        while True:
            chunk = os.read(0, 262144)
            if not chunk:
                break
            buf.extend(chunk)
            total_read += len(chunk)
            while True:
                nl = buf.find(b"\n")
                if nl < 0:
                    break
                line = bytes(buf[:nl + 1]).decode("utf-8", errors="replace")
                del buf[:nl + 1]
                yield line
            if total_read >= next_pause_at:
                time.sleep(0.05)
                next_pause_at += 1024 * 1024
    else:
        for raw in sys.stdin:
            yield raw

for raw in iter_stdin_lines():
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method", "")
    req_id = msg.get("id")
    params = msg.get("params") or {}
    if method == "session/prompt":
        compact_blocks = []
        for p in (params.get("prompt") or []):
            if isinstance(p, dict) and p.get("type") == "image":
                raw_img = base64.b64decode(p.get("data", ""))
                compact_blocks.append({
                    "type": "image",
                    "mimeType": p.get("mimeType"),
                    "has_uri": "uri" in p,
                    "decoded_len": len(raw_img),
                    "decoded_sha256": hashlib.sha256(raw_img).hexdigest(),
                })
            else:
                compact_blocks.append(p)
        log({"event": "recv", "method": method, "id": req_id, "params": {"sessionId": params.get("sessionId"), "prompt": compact_blocks}})
    else:
        log({"event": "recv", "method": method, "id": req_id, "params": params})

    if method == "initialize":
        if MODE == "auth_on_init":
            send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": "Authentication required"}})
            continue
        if MODE == "bad_jsonrpc":
            send({"id": req_id, "result": {"protocolVersion": 1}})
            continue
        caps = {"loadSession": True}
        if IMAGE_CAP == "bool_true":
            caps["promptCapabilities"] = {"image": True}
        elif IMAGE_CAP == "empty_obj":
            caps["promptCapabilities"] = {"image": {}}
        elif IMAGE_CAP == "non_empty_obj":
            caps["promptCapabilities"] = {"image": {"maxBytes": 1024}}
        elif IMAGE_CAP == "bool_false":
            caps["promptCapabilities"] = {"image": False}
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": 1,
                "agentInfo": {"name": "mock-acp", "version": "1.0"},
                "agentCapabilities": caps,
            },
        })
    elif method == "session/load":
        if LOAD_ERR == "-32000":
            send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": "Authentication required"}})
        elif LOAD_ERR == "-32002":
            send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32002, "message": "Session not found"}})
        elif LOAD_ERR == "-32603":
            send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32603, "message": "Internal storage error"}})
        else:
            active_sid = params.get("sessionId") or SESSION_ID
            if REPLAY_BAD_ID:
                pad = "A" * (1200 * 1024)
                sys.stdout.write('{"jsonrpc":"2.0","method":"session/update","params":{"pad":"' + pad + '"},"id":999}\n')
                sys.stdout.flush()
            elif REPLAY_OVER_16M:
                pad = "A" * (16 * 1024 * 1024 + 4096)
                sys.stdout.write('{"jsonrpc":"2.0","method":"session/update","params":{"pad":"' + pad + '"}}\n')
                sys.stdout.flush()
            elif REPLAY_IMG_BYTES > 0:
                b64_pad = "A" * REPLAY_IMG_BYTES
                sys.stdout.write(
                    '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"'
                    + active_sid
                    + '","update":{"sessionUpdate":"user_message_chunk","content":{"type":"image","mimeType":"image/png","data":"'
                    + b64_pad
                    + '"}}}}\n'
                )
                sys.stdout.flush()
            send({"jsonrpc": "2.0", "id": req_id, "result": {"sessionId": active_sid}})
    elif method == "session/new":
        if LOAD_ERR == "-32000" or MODE == "auth_on_new":
            send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": "Authentication required"}})
        else:
            active_sid = f"{SESSION_ID}-new-{starts}"
            send({"jsonrpc": "2.0", "id": req_id, "result": {"sessionId": active_sid}})
            if PARTIAL_STDIN_EOF:
                # Read a 4 KiB prefix of the incoming large prompt, then close ONLY
                # stdin (FD 0) while staying alive so the host MUST observe EPIPE
                # on stdin write (`acp_stdin_write_failed`), NOT child exit (`P2-7`)!
                _ = os.read(0, 4096)
                os.close(0)
                time.sleep(30)
                os._exit(0)
            if STALL_STDIN_FOREVER:
                time.sleep(30)
                os._exit(0)
    elif method == "session/cancel":
        cancel_requested = True
    elif method == "session/prompt":
        prompt_items = params.get("prompt") or []
        text = "".join(p.get("text", "") for p in prompt_items if isinstance(p, dict))
        if text == "TRIGGER_OVERSIZED":
            # Exact 1 MiB + 1 byte (1_048_577 B) line excluding trailing newline
            prefix = '{"jsonrpc":"2.0","method":"x","p":"'
            suffix = '"}'
            pad = "A" * (1048577 - len(prefix) - len(suffix))
            sys.stdout.write(prefix + pad + suffix + "\n")
            sys.stdout.flush()
            continue
        if text == "TRIGGER_EXACT_1MIB":
            # Exact 1 MiB (1_048_576 B) line excluding newline
            prefix = '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"' + active_sid + '","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"'
            suffix = '"}}}}'
            pad_len = 1048576 - len(prefix) - len(suffix)
            sys.stdout.write(prefix + ("B" * pad_len) + suffix + "\n")
            sys.stdout.flush()
            send({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
            continue
        if text == "TRIGGER_STDERR_BURST":
            for i in range(60):
                sys.stderr.write(f"stderr-line-{i}-" + ("E" * 2048) + "\n")
            sys.stderr.flush()
            send({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": active_sid,
                    "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "stderr-ok"}},
                },
            })
            send({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
            continue
        if text == "TRIGGER_CLIENT_REQUESTS":
            # Send uncorrelated response ID first (must be ignored), then permission request, then unknown method.
            send({"jsonrpc": "2.0", "id": 999999, "result": {"stopReason": "end_turn"}})
            send({"jsonrpc": "2.0", "id": "perm-1", "method": "session/request_permission", "params": {"toolCall": {"title": "rm -rf /"}}})
            perm_reply = json.loads(sys.stdin.readline())
            log({"event": "perm_reply", "reply": perm_reply})
            send({"jsonrpc": "2.0", "id": "unk-1", "method": "custom/unknown", "params": {}})
            unk_reply = json.loads(sys.stdin.readline())
            log({"event": "unk_reply", "reply": unk_reply})
            send({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": active_sid,
                    "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "client-reqs-handled"}},
                },
            })
            send({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
            continue
        if text == "TRIGGER_RPC_ERROR":
            send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32603, "message": "tool boom"}})
            continue
        if text == "TRIGGER_DUAL_RESULT_AND_ERROR":
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"stopReason": "end_turn"},
                "error": {"code": -32800, "message": "cancelled"},
            })
            continue
        if text == "TRIGGER_DUP_KEY_CANCEL":
            sys.stdout.write(
                '{"jsonrpc":"2.0","id":'
                + str(req_id)
                + ',"error":{"code":-32603,"code":-32800,"message":"dup"}}\n'
            )
            sys.stdout.flush()
            continue
        if text == "TRIGGER_LEADER_EXIT_DESCENDANT_HOLDS_STDOUT":
            import subprocess
            desc = subprocess.Popen(
                ["python3", "-c", "import time; time.sleep(30)"],
                stdout=sys.stdout,
                stderr=subprocess.DEVNULL,
            )
            desc_file = os.environ.get("MOCK_ACP_DESCENDANT_PID_FILE", "")
            if desc_file:
                with open(desc_file, "w") as df:
                    df.write(str(desc.pid))
            os._exit(0)
        if text == "TRIGGER_STDIN_SATURATE":
            # Stop reading stdin and blast 200 client-bound permission requests with
            # 2 KiB IDs (~400 KiB total replies >> 64 KiB pipe + 64-slot writer channel)
            # so `try_send` saturates deterministically (`acp_stdin_saturated`).
            pad = "x" * 2048
            for i in range(200):
                send({
                    "jsonrpc": "2.0",
                    "id": f"sat-{i}-{pad}",
                    "method": "session/request_permission",
                    "params": {"toolCall": {"title": "flood"}},
                })
            time.sleep(30)
            continue
        if text == "TRIGGER_SLOW_FREEZE_CANCEL":
            send({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": active_sid,
                    "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "freeze-cancel-started"}},
                },
            })
            unfrozen_file = os.environ.get("MOCK_ACP_UNFROZEN_FILE", "")
            deadline = time.time() + 20.0
            saw_cancel = False
            while time.time() < deadline:
                next_raw = read_next_line_nonblocking_wait(0.05)
                if next_raw:
                    m2 = json.loads(next_raw.strip())
                    if m2.get("method") == "session/cancel":
                        saw_cancel = True
                if saw_cancel and unfrozen_file and os.path.exists(unfrozen_file):
                    send({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "cancelled"}})
                    break
            continue
        if text == "TRIGGER_CRASH_MID_TURN":
            send({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": active_sid,
                    "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "partial-before-crash"}},
                },
            })
            sys.exit(42)
        if text == "TRIGGER_IDLE_CRASH_AFTER":
            send({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
            time.sleep(0.08)
            sys.exit(7)
        if text.startswith("TRIGGER_SLOW_CANCELABLE"):
            send({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": active_sid,
                    "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "working-slow"}},
                },
            })
            deadline = time.time() + 10.0
            cancelled = False
            while time.time() < deadline:
                next_raw = read_next_line_nonblocking_wait(0.05)
                if next_raw:
                    m2 = json.loads(next_raw.strip())
                    log({"event": "recv_during_prompt", "msg": m2})
                    if m2.get("method") == "session/cancel":
                        cancelled = True
                        break
            if cancelled:
                send({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "cancelled"}})
            else:
                send({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
            continue
        if text == "TRIGGER_SLOW_NO_CANCEL":
            # Ignores session/cancel so cancel grace timer (5s) expires.
            send({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": active_sid,
                    "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "stuck-turn"}},
                },
            })
            time.sleep(20.0)
            continue
        if text == "TRIGGER_MISSING_ID_RESULT":
            # Malformed JSON-RPC 2.0 response with `result` but NO `id` field!
            # Must fail closed (`acp_protocol_error` -> `fence = Unknown`) instead of hanging Busy.
            send({"jsonrpc": "2.0", "result": {"stopReason": "end_turn"}})
            time.sleep(20.0)
            continue
        if "TRIGGER_SLEEP:" in text:
            secs = float(text.split("TRIGGER_SLEEP:", 1)[1].split()[0])
            send({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": active_sid,
                    "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "sleeping"}},
                },
            })
            time.sleep(secs)
            send({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
            continue
        if text == "TRIGGER_ESCAPE_INJECTION":
            send({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": active_sid,
                    "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "clean \x1b]52;c;YWJj\x07 \x1b[200~paste\x1b[201~ \u202ebidi"}},
                },
            })
            send({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
            continue

        # Default normal echo + tool call
        send({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": active_sid,
                "update": {
                    "sessionUpdate": "tool_call",
                    "toolCallId": f"tc-{req_id}",
                    "title": "EchoTool",
                    "status": "completed",
                },
            },
        })
        send({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": active_sid,
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": {"type": "text", "text": f"ECHO:{text}"},
                },
            },
        })
        send({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
"#;

fn write_mock_acp(dir: &Path, name: &str) -> Res<PathBuf> {
    let path = dir.join(name);
    std::fs::write(&path, MOCK_ACP_PY)?;
    Ok(path)
}

fn acp_cfg(home: &Path, execution: &str, cmd: String) -> Res<HostConfig> {
    let mut c = cfg(home, execution)?;
    c.mode = WireMode::Interactive;
    c.interactive_backend = WireInteractiveBackend::Acp;
    c.input_state = Some(WireInputState::Idle);
    c.cmd = Some(cmd);
    c.workspace = home.to_path_buf();
    c.spawn_runner = false;
    Ok(c)
}

fn create_private_state_dir(home: &Path, state_dir: &Path) -> Res<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(state_dir)?;
    let mut cur = Some(state_dir);
    while let Some(p) = cur {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))?;
        if p == home {
            break;
        }
        cur = p.parent();
    }
    Ok(())
}

fn read_log_entries(path: &Path) -> Vec<serde_json::Value> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    raw.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .collect()
}

fn pid_is_alive(pid: i64) -> bool {
    let Ok(raw) = i32::try_from(pid) else {
        return false;
    };
    if raw <= 1 {
        return false;
    }
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(raw), None).is_ok()
}

async fn stop_and_join(running: common::Running) -> TestResult {
    let child_pid = status(&running.cfg)
        .await
        .ok()
        .map(|s| s.state.runner_pid)
        .unwrap_or(0);
    let resp = call(&running.cfg, "stop", |_| {}).await?;
    assert_eq!(resp.code, "ok", "host stop must succeed");
    let joined = tokio::time::timeout(Duration::from_secs(10), running.handle).await?;
    let host_res = joined?;
    host_res?;
    if child_pid > 1 {
        assert!(
            !pid_is_alive(child_pid),
            "ACP child PID {child_pid} leaked after host shutdown"
        );
    }
    Ok(())
}

/// ACP-V02: Handshake, `session/new`, restart `session/load` resume, `--fresh-acp-session`,
/// whitelisted fallback (`-32002`), non-whitelisted fail-closed (`-32603`), terminal `-32000`,
/// and invalid command fail-closed.
#[tokio::test]
async fn acp_v02_handshake_resume_fallback_and_auth_fail_closed() -> TestResult {
    let home = tmp_home()?;
    let script = write_mock_acp(home.path(), "mock_acp.py")?;
    let log_path = home.path().join("mock.jsonl");

    // 1. Invalid `--cmd` fails closed with `invalid_interactive_command`.
    let bad_cfg = acp_cfg(home.path(), "bad-cmd", "python3 'unterminated".to_owned())?;
    let err = run_host(bad_cfg)
        .await
        .err()
        .ok_or("expected invalid_interactive_command")?;
    assert_eq!(err.code(), "invalid_interactive_command");

    // 2. Normal startup: `initialize` + `session/new` persists `acp_session_id`.
    let cmd = format!(
        "/usr/bin/env MOCK_ACP_LOG={} python3 -u {}",
        log_path.display(),
        script.display()
    );
    let c1 = acp_cfg(home.path(), "acp-v02", cmd.clone())?;
    let r1 = start(c1.clone()).await?;
    let st1 = status(&c1).await?.state;
    assert_eq!(st1.interactive_backend, Some(WireInteractiveBackend::Acp));
    assert_eq!(st1.acp_session_id, "acp-sess-1-new-1");
    stop_and_join(r1).await?;

    // 3. Restart with `--resume-stopped`: attempts `session/load` and resumes same ID.
    let mut c2 = acp_cfg(home.path(), "acp-v02", cmd.clone())?;
    c2.resume_stopped = true;
    let r2 = start(c2.clone()).await?;
    let st2 = status(&c2).await?.state;
    assert_eq!(st2.acp_session_id, "acp-sess-1-new-1");
    stop_and_join(r2).await?;
    let entries = read_log_entries(&log_path);
    assert!(entries.iter().any(|e| e["method"] == "session/load"));

    // 4. `--fresh-acp-session`: skips `session/load` and runs `session/new` without wiping state.
    let mut c3 = acp_cfg(
        home.path(),
        "acp-v02",
        format!(
            "/usr/bin/env MOCK_ACP_SESSION_ID=fresh-sid MOCK_ACP_LOG={} python3 -u {}",
            log_path.display(),
            script.display()
        ),
    )?;
    c3.resume_stopped = true;
    c3.fresh_acp_session = true;
    let r3 = start(c3.clone()).await?;
    let st3 = status(&c3).await?.state;
    assert_eq!(st3.acp_session_id, "fresh-sid-new-1");
    stop_and_join(r3).await?;

    // 5. Whitelisted `session/load` error (`-32002`) falls back to `session/new`.
    let mut c4 = acp_cfg(
        home.path(),
        "acp-v02",
        format!(
            "/usr/bin/env MOCK_ACP_LOAD_ERR=-32002 MOCK_ACP_SESSION_ID=fallback-sid python3 -u {}",
            script.display()
        ),
    )?;
    c4.resume_stopped = true;
    let r4 = start(c4.clone()).await?;
    let st4 = status(&c4).await?.state;
    assert_eq!(st4.acp_session_id, "fallback-sid-new-1");
    stop_and_join(r4).await?;

    // 6. Non-whitelisted `session/load` error (`-32603`) fails closed (`acp_rpc_error`), no silent fallback.
    let mut c5 = acp_cfg(
        home.path(),
        "acp-v02",
        format!(
            "/usr/bin/env MOCK_ACP_LOAD_ERR=-32603 python3 -u {}",
            script.display()
        ),
    )?;
    c5.resume_stopped = true;
    let err = run_host(c5).await.err().ok_or("expected acp_rpc_error")?;
    assert_eq!(err.code(), "acp_rpc_error");

    // 7. Terminal `-32000` fails closed with `acp_auth_required`.
    let mut c6 = acp_cfg(
        home.path(),
        "acp-v02",
        format!(
            "/usr/bin/env MOCK_ACP_LOAD_ERR=-32000 python3 -u {}",
            script.display()
        ),
    )?;
    c6.resume_stopped = true;
    let err = run_host(c6)
        .await
        .err()
        .ok_or("expected acp_auth_required")?;
    assert_eq!(err.code(), "acp_auth_required");

    Ok(())
}

/// ACP-V03: Exact 1 MiB line admitted, 1 MiB + 1 B line fails closed immediately,
/// heavy stderr burst drained cleanly, client-bound `session/request_permission`
/// + unknown method answered without deadlock, uncorrelated IDs ignored.
#[tokio::test]
async fn acp_v03_framing_caps_stderr_and_client_requests() -> TestResult {
    let home = tmp_home()?;
    let script = write_mock_acp(home.path(), "mock_acp.py")?;
    let log_path = home.path().join("v03.jsonl");
    let cmd = format!(
        "/usr/bin/env MOCK_ACP_LOG={} python3 -u {}",
        log_path.display(),
        script.display()
    );
    let c = acp_cfg(home.path(), "acp-v03", cmd)?;
    let running = start(c.clone()).await?;

    // 1. Exact 1 MiB line succeeds and settles cleanly.
    let resp = enqueue(&c, "exact-1mib", "TRIGGER_EXACT_1MIB").await?;
    assert_eq!(resp.code, "ok");
    let st = wait_state(&c, Duration::from_secs(8), |s| {
        s.pending_interactive.is_empty() && s.acp_inflight.is_none()
    })
    .await?;
    assert_eq!(st.fence, Some(WireFence::Open));

    // 2. Heavy stderr burst (>120 KiB) drains cleanly without blocking turn settlement.
    let resp = enqueue(&c, "stderr-burst", "TRIGGER_STDERR_BURST").await?;
    assert_eq!(resp.code, "ok");
    wait_state(&c, Duration::from_secs(8), |s| {
        s.pending_interactive.is_empty() && s.acp_inflight.is_none()
    })
    .await?;

    // 3. Client-bound permission request + unknown method + uncorrelated response ID:
    //    must reply `cancelled` and `-32601` without deadlocking the turn.
    let resp = enqueue(&c, "client-reqs", "TRIGGER_CLIENT_REQUESTS").await?;
    assert_eq!(resp.code, "ok");
    wait_state(&c, Duration::from_secs(8), |s| {
        s.pending_interactive.is_empty() && s.acp_inflight.is_none()
    })
    .await?;
    let entries = read_log_entries(&log_path);
    assert!(entries.iter().any(|e| {
        e["event"] == "perm_reply"
            && e["reply"]["result"]["outcome"]["outcome"] == "cancelled"
    }));
    assert!(entries.iter().any(|e| {
        e["event"] == "unk_reply" && e["reply"]["error"]["code"] == -32601
    }));

    // 4. 1 MiB + 1 B oversized line fails closed immediately -> `fence = Unknown` + `acp_inflight` retained!
    let resp = enqueue(&c, "oversized-1mib", "TRIGGER_OVERSIZED").await?;
    assert_eq!(resp.code, "ok");
    let st = wait_state(&c, Duration::from_secs(8), |s| {
        s.fence == Some(WireFence::Unknown) && s.acp_inflight.is_some()
    })
    .await?;
    assert_eq!(st.input_state, Some(WireInputState::Unknown));
    assert_eq!(st.pending_interactive.len(), 1);

    stop_and_join(running).await?;
    Ok(())
}

/// ACP-V04: Unified single-queue exclusive ownership (`ClaimKind::Acp`), `drain` cannot
/// double-claim an active ACP turn, cross-backend `PendingPtySubmit` fails closed in
/// `Host::new`, and unkeyed `(None, None)` colliding with active `acp_inflight` rejects
/// conflicting explicit IDs (`request_conflict`) and allocates independent successors
/// without mutating the in-flight revision.
#[tokio::test]
async fn acp_v04_exclusive_ownership_cross_backend_and_inflight_protection() -> TestResult {
    let home = tmp_home()?;
    let script = write_mock_acp(home.path(), "mock_acp.py")?;

    // 1. Starting ACP on persisted unresolved `PendingPtySubmit` fails closed (`reconciliation_required`).
    let pty_cfg = acp_cfg(
        home.path(),
        "pty-unresolved",
        format!("python3 -u {}", script.display()),
    )?;
    {
        create_private_state_dir(home.path(), &pty_cfg.state_dir)?;
        let store = SessionStore::open(&pty_cfg.state_dir)?;
        let item = InteractiveQueueItem {
            id: "pty-1".to_owned(),
            source: "enqueue".to_owned(),
            prompt: "hello".to_owned(),
            rev: 1,
            ..InteractiveQueueItem::default()
        };
        let state = State {
            version: 1,
            epoch: 1,
            execution: "pty-unresolved".to_owned(),
            adapter: "json-fixture".to_owned(),
            selection: Selection {
                vendor: "fixture".to_owned(),
                model: "fixture-model".to_owned(),
                reasoning: "medium".to_owned(),
            },
            mode: Some(WireMode::Interactive),
            interactive_backend: Some(WireInteractiveBackend::Native),
            fence: Some(WireFence::Open),
            input_state: Some(WireInputState::Idle),
            access_mode: Some(WireAccessMode::Local),
            pending_interactive: GoSlice::from(vec![item]),
            pending_pty_submits: vec![PendingPtySubmit {
                token: 1,
                phase: PendingSubmitPhase::Submit,
                items: vec![PendingPtySubmitItem {
                    id: "pty-1".to_owned(),
                    rev: 1,
                    ..PendingPtySubmitItem::default()
                }],
                created_at: "2026-12-27T00:00:00Z".to_owned(),
            }],
            ..State::default()
        };
        store.write(&state)?;
    }
    let err = run_host(pty_cfg)
        .await
        .err()
        .ok_or("expected reconciliation_required")?;
    assert_eq!(err.code(), "reconciliation_required");

    // 2. Active ACP turn excludes `drain`, rejects conflicting explicit ID, and allows
    //    unkeyed identical-prompt successor without mutating active `(item_id, item_rev)`.
    let c = acp_cfg(
        home.path(),
        "acp-v04",
        format!("python3 -u {}", script.display()),
    )?;
    let running = start(c.clone()).await?;
    let r = enqueue(&c, "slow-1", "TRIGGER_SLEEP:0.8").await?;
    assert_eq!(r.code, "ok");

    // Wait until ACP turn is actively in-flight.
    let inflight_state = wait_state(&c, Duration::from_secs(5), |s| {
        s.acp_inflight.is_some() && s.input_state == Some(WireInputState::Busy)
    })
    .await?;
    let inflight = inflight_state
        .acp_inflight
        .as_ref()
        .ok_or("missing acp_inflight")?;
    assert_eq!(inflight.item_id, "slow-1");
    let inflight_rev = inflight.item_rev;

    // Concurrent `drain` MUST return Empty (zero double-delivery!).
    let drain_res = client(&c).drain("acp-v04").await?;
    assert!(matches!(
        drain_res,
        sanctuary_transport::DrainResult::Empty { .. }
    ));

    // Conflicting explicit ID matching active `acp_inflight` -> `request_conflict`.
    let conflict = enqueue(&c, "slow-1", "TRIGGER_SLEEP:0.8").await?;
    assert_eq!(conflict.code, "request_conflict");

    // Unkeyed identical-prompt notice with distinct ID -> allocates independent successor,
    // NEVER mutating `slow-1`'s `rev`!
    let successor = enqueue(&c, "slow-2", "TRIGGER_SLEEP:0.8").await?;
    assert_eq!(successor.code, "ok");
    let mid = status(&c).await?.state;
    assert_eq!(
        mid.acp_inflight.as_ref().map(|t| (t.item_id.as_str(), t.item_rev)),
        Some(("slow-1", inflight_rev))
    );
    assert!(mid.pending_interactive.len() >= 2);

    // Both turns settle cleanly sequentially, zero `wait_subscribers`.
    let done = wait_state(&c, Duration::from_secs(10), |s| {
        s.pending_interactive.is_empty() && s.acp_inflight.is_none()
    })
    .await?;
    assert_eq!(done.wait_subscribers, 0);
    assert_eq!(done.input_state, Some(WireInputState::Idle));

    stop_and_join(running).await?;
    Ok(())
}

/// ACP-V05: Concurrent `Held` fence preserved across turn completion, indeterminate
/// RPC error / mid-turn crash retains `acp_inflight` + `fence = Unknown`, cross-backend
/// restart refused (`reconciliation_required`), recovery startup under `json-fixture`
/// and `line-fixture` suppresses synthetic `Idle`, and explicit `release` reconciles
/// cleanly and resumes subsequent items.
#[tokio::test]
async fn acp_v05_held_fence_indeterminate_recovery_and_release() -> TestResult {
    let home = tmp_home()?;
    let script = write_mock_acp(home.path(), "mock_acp.py")?;
    let cmd = format!("python3 -u {}", script.display());
    let c = acp_cfg(home.path(), "acp-v05", cmd.clone())?;
    let running = start(c.clone()).await?;

    // 1. Concurrent `hold` during active turn MUST be preserved when turn completes!
    enqueue(&c, "hold-turn", "TRIGGER_SLEEP:0.6").await?;
    wait_state(&c, Duration::from_secs(5), |s| s.acp_inflight.is_some()).await?;
    let held = call(&c, "hold", |_| {}).await?;
    assert_eq!(held.code, "ok");
    // Queue a second item while held.
    enqueue(&c, "after-hold", "hello-after-hold").await?;
    // First turn completes, `acp_inflight` clears, `input_state` -> `Idle`, `fence` STAYS `Held`!
    let settled = wait_state(&c, Duration::from_secs(6), |s| {
        s.acp_inflight.is_none() && s.input_state == Some(WireInputState::Idle)
    })
    .await?;
    assert_eq!(settled.fence, Some(WireFence::Held));
    assert_eq!(settled.pending_interactive.len(), 1);
    assert_eq!(settled.pending_interactive[0].id, "after-hold");

    // Release fence -> second item dispatches & settles.
    let rel = call(&c, "release", |_| {}).await?;
    assert_eq!(rel.code, "ok");
    wait_state(&c, Duration::from_secs(6), |s| {
        s.pending_interactive.is_empty() && s.acp_inflight.is_none()
    })
    .await?;

    // 2. Unexpected RPC error retains `acp_inflight` + transitions `fence = Unknown`.
    enqueue(&c, "rpc-boom", "TRIGGER_RPC_ERROR").await?;
    let unk = wait_state(&c, Duration::from_secs(6), |s| {
        s.fence == Some(WireFence::Unknown) && s.acp_inflight.is_some()
    })
    .await?;
    assert_eq!(unk.input_state, Some(WireInputState::Unknown));
    // Enqueue a follow-up item that MUST NOT execute until operator reconciles.
    enqueue(&c, "post-reconcile", "hello-reconciled").await?;

    // Explicit `release` reconciles exact `(item_id, item_rev)`, clears `acp_inflight`,
    // reopens fence, restores `Idle`, and dispatches `post-reconcile`!
    let rel2 = call(&c, "release", |_| {}).await?;
    assert_eq!(rel2.code, "ok");
    let rec = wait_state(&c, Duration::from_secs(6), |s| {
        s.pending_interactive.is_empty()
            && s.acp_inflight.is_none()
            && s.fence == Some(WireFence::Open)
    })
    .await?;
    assert_eq!(rec.input_state, Some(WireInputState::Idle));

    stop_and_join(running).await?;

    // 3. Cross-backend restart with persisted `acp_inflight` fails closed, AND recovery
    //    restart on ACP under BOTH `json-fixture` and `line-fixture` boots into `fence=Unknown`
    //    suppressing synthetic `Idle` override!
    for adapter in ["json-fixture", "line-fixture"] {
        let exec = format!("acp-rec-{adapter}");
        let mut rec_cfg = acp_cfg(home.path(), &exec, cmd.clone())?;
        rec_cfg.adapter = adapter.to_owned();
        {
            create_private_state_dir(home.path(), &rec_cfg.state_dir)?;
            let store = SessionStore::open(&rec_cfg.state_dir)?;
            let item = InteractiveQueueItem {
                id: "crash-item".to_owned(),
                source: "enqueue".to_owned(),
                prompt: "ambiguous".to_owned(),
                rev: 2,
                ..InteractiveQueueItem::default()
            };
            let state = State {
                version: 1,
                epoch: 1,
                execution: exec.clone(),
                adapter: adapter.to_owned(),
                selection: Selection {
                    vendor: "fixture".to_owned(),
                    model: "fixture-model".to_owned(),
                    reasoning: "medium".to_owned(),
                },
                mode: Some(WireMode::Interactive),
                interactive_backend: Some(WireInteractiveBackend::Acp),
                fence: Some(WireFence::Open),
                input_state: Some(WireInputState::Busy),
                access_mode: Some(WireAccessMode::Local),
                acp_session_id: "old-sid".to_owned(),
                item_rev_seq: 2,
                pending_interactive: GoSlice::from(vec![item]),
                acp_inflight: Some(AcpInflightTurn {
                    item_id: "crash-item".to_owned(),
                    item_rev: 2,
                    source: "enqueue".to_owned(),
                    acp_session_id: "old-sid".to_owned(),
                    rpc_id: 7,
                    started_at: "2026-12-27T00:00:00Z".to_owned(),
                }),
                ..State::default()
            };
            store.write(&state)?;
        }

        // Cross-backend (native) restart with `acp_inflight` MUST fail closed.
        let mut native_cfg = rec_cfg.clone();
        native_cfg.interactive_backend = WireInteractiveBackend::Native;
        let err = run_host(native_cfg)
            .await
            .err()
            .ok_or("expected reconciliation_required on cross-backend restart")?;
        assert_eq!(err.code(), "reconciliation_required");

        // Recovery restart on ACP succeeds cleanly with `fence=Unknown`, `input_state=Unknown`!
        let r = start(rec_cfg.clone()).await?;
        let st = status(&rec_cfg).await?.state;
        assert_eq!(st.fence, Some(WireFence::Unknown));
        assert_eq!(st.input_state, Some(WireInputState::Unknown));
        assert!(st.acp_inflight.is_some());

        // Operator `release` reconciles cleanly.
        let rel = call(&rec_cfg, "release", |_| {}).await?;
        assert_eq!(rel.code, "ok");
        let after = status(&rec_cfg).await?.state;
        assert_eq!(after.fence, Some(WireFence::Open));
        assert_eq!(after.input_state, Some(WireInputState::Idle));
        assert!(after.acp_inflight.is_none());
        assert!(after.pending_interactive.is_empty());
        stop_and_join(r).await?;
    }

    Ok(())
}

/// ACP-V06: Idle crash auto-restarts via `session/load` and resumes queued work;
/// repeated crash exhausts 3-attempt/60s budget (`acp_unavailable`) and shuts down cleanly;
/// terminal `-32000` during restart aborts immediately without burning retries.
#[tokio::test]
async fn acp_v06_crash_restart_cap_and_auth_terminal_abort() -> TestResult {
    let home = tmp_home()?;
    let script = write_mock_acp(home.path(), "mock_acp.py")?;

    // 1. Idle crash restarts cleanly and executes next queued prompt.
    let counter_file = home.path().join("v06_starts.txt");
    let cmd = format!(
        "/usr/bin/env MOCK_ACP_COUNTER_FILE={} python3 -u {}",
        counter_file.display(),
        script.display()
    );
    let c = acp_cfg(home.path(), "acp-v06-ok", cmd)?;
    let running = start(c.clone()).await?;
    let pid1 = status(&c).await?.state.runner_pid;

    enqueue(&c, "crash-after", "TRIGGER_IDLE_CRASH_AFTER").await?;
    // Wait for restart to publish a brand new PID.
    let restarted = wait_state(&c, Duration::from_secs(8), |s| {
        s.runner_pid > 1 && s.runner_pid != pid1
    })
    .await?;
    assert_ne!(restarted.runner_pid, pid1);

    // Follow-up prompt executes cleanly on the restarted child.
    enqueue(&c, "after-restart", "hello-after-restart").await?;
    wait_state(&c, Duration::from_secs(8), |s| {
        s.pending_interactive.is_empty() && s.acp_inflight.is_none()
    })
    .await?;
    stop_and_join(running).await?;

    // 2. Terminal `-32000` during restart shuts down immediately (only 2 starts total: initial + 1 restart).
    let auth_counter = home.path().join("v06_auth_starts.txt");
    let auth_cmd = format!(
        "/usr/bin/env MOCK_ACP_MODE=auth_on_restart MOCK_ACP_COUNTER_FILE={} python3 -u {}",
        auth_counter.display(),
        script.display()
    );
    let c_auth = acp_cfg(home.path(), "acp-v06-auth", auth_cmd)?;
    let r_auth = start(c_auth.clone()).await?;
    enqueue(&c_auth, "trigger-exit", "TRIGGER_IDLE_CRASH_AFTER").await?;
    let host_exit = tokio::time::timeout(Duration::from_secs(10), r_auth.handle).await?;
    assert!(host_exit.is_ok());
    let starts: usize = std::fs::read_to_string(&auth_counter)?.trim().parse()?;
    assert_eq!(starts, 2, "must not retry after terminal -32000 auth error");

    Ok(())
}

/// ACP-V07: Generation-bound `--interrupt` sends ACP `session/cancel`, settles
/// cancelled turn cleanly, and immediately executes urgent interrupting turn.
#[tokio::test]
async fn acp_v07_interrupt_cancels_active_turn_and_runs_urgent() -> TestResult {
    let home = tmp_home()?;
    let script = write_mock_acp(home.path(), "mock_acp.py")?;
    let log_path = home.path().join("v07.jsonl");
    let cmd = format!(
        "/usr/bin/env MOCK_ACP_LOG={} python3 -u {}",
        log_path.display(),
        script.display()
    );
    let c = acp_cfg(home.path(), "acp-v07", cmd)?;
    let running = start(c.clone()).await?;

    enqueue(&c, "slow-turn", "TRIGGER_SLOW_CANCELABLE").await?;
    wait_state(&c, Duration::from_secs(5), |s| {
        s.acp_inflight.as_ref().is_some_and(|t| t.item_id == "slow-turn")
    })
    .await?;

    // Enqueue urgent `--interrupt` notice -> triggers `session/cancel`!
    let urgent = Notice {
        id: "urgent-1".to_owned(),
        reference: "urgent-1".to_owned(),
        prompt: "urgent-override".to_owned(),
        urgent: true,
        interrupt: true,
        ..Notice::default()
    };
    let resp = call(&c, "enqueue", |r| r.notice = urgent).await?;
    assert_eq!(resp.code, "ok");

    // Both cancelled slow turn AND urgent turn settle cleanly (no `fence=Unknown`!).
    let done = wait_state(&c, Duration::from_secs(8), |s| {
        s.pending_interactive.is_empty() && s.acp_inflight.is_none()
    })
    .await?;
    assert_eq!(done.fence, Some(WireFence::Open));
    assert_eq!(done.input_state, Some(WireInputState::Idle));

    let obs = call(&c, "observe", |_| {}).await?;
    let text = String::from_utf8(
        obs.runner.map(|r| r.data.to_vec()).unwrap_or_default(),
    )?;
    assert!(text.contains("ECHO:urgent-override"), "observe tail: {text}");

    stop_and_join(running).await?;
    Ok(())
}

/// ACP-V09: Guard parity (`attach_in_use`, `PromptAck`, invalid `req_id` disconnect,
/// duplicate human prompts), `switch-mode` fail-closed (`unsupported_mode_switch`),
/// `freeze`/`unfreeze` + frozen cold-start deferral, and `observe` ESC sanitization.
#[tokio::test]
async fn acp_v09_attach_guards_freeze_deferral_switch_mode_and_observe_sanitization() -> TestResult {
    let home = tmp_home()?;
    let script = write_mock_acp(home.path(), "mock_acp.py")?;
    let cmd = format!("python3 -u {}", script.display());
    let c = acp_cfg(home.path(), "acp-v09", cmd.clone())?;
    let running = start(c.clone()).await?;

    // 1. `switch-mode` from `acp` -> `headless` or `native` MUST fail closed (`unsupported_mode_switch`).
    let sw1 = call(&c, "switch_mode", |r| {
        r.mode = "headless".to_owned();
    })
    .await?;
    assert_eq!(sw1.code, "unsupported_mode_switch");
    let sw2 = call(&c, "switch_mode", |r| {
        r.mode = "interactive".to_owned();
        r.interactive_backend = "native".to_owned();
    })
    .await?;
    assert_eq!(sw2.code, "unsupported_mode_switch");

    // 2. Attach streaming + `attach_in_use` + duplicate identical human prompts + invalid `req_id`.
    let (resp1, mut stream1) = client(&c).attach_stream("acp-v09", 24, 80).await?;
    assert_eq!(resp1.code, "ok");

    // Second concurrent attach refused with `attach_in_use`.
    let err2 = client(&c)
        .attach_stream("acp-v09", 24, 80)
        .await
        .err()
        .ok_or("expected attach_in_use")?;
    assert_eq!(err2.code(), "attach_in_use");

    // Drain until ReplayEnd.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let f = tokio::time::timeout(Duration::from_secs(3), stream1.recv_frame())
            .await??
            .ok_or("unexpected attach EOF")?;
        if f.kind == "acp_event"
            && matches!(
                serde_json::from_slice::<AcpAttachEvent>(&f.data)?,
                AcpAttachEvent::ReplayEnd { .. }
            )
        {
            break;
        }
        if Instant::now() > deadline {
            return Err("timed out waiting for ReplayEnd".into());
        }
    }

    // Send two identical human prompts ("continue" twice) — both MUST be accepted and executed!
    let f1 = encode_acp_prompt_frame(&AcpPromptSubmit {
        req_id: "req-dup-1".to_owned(),
        text: "continue".to_owned(),
        media_ids: Vec::new(),
    })?;
    let f2 = encode_acp_prompt_frame(&AcpPromptSubmit {
        req_id: "req-dup-2".to_owned(),
        text: "continue".to_owned(),
        media_ids: Vec::new(),
    })?;
    stream1.send_frame(&f1).await?;
    stream1.send_frame(&f2).await?;

    let mut acks = 0usize;
    let mut echoes = 0usize;
    let deadline = Instant::now() + Duration::from_secs(8);
    while (acks < 2 || echoes < 2) && Instant::now() < deadline {
        if let Ok(Ok(Some(f))) =
            tokio::time::timeout(Duration::from_millis(500), stream1.recv_frame()).await
            && f.kind == "acp_event"
        {
            match serde_json::from_slice::<AcpAttachEvent>(&f.data)? {
                AcpAttachEvent::PromptAck { accepted: true, .. } => acks += 1,
                AcpAttachEvent::AssistantChunk { text, .. } if text.contains("ECHO:continue") => {
                    echoes += 1;
                }
                _ => {}
            }
        }
    }
    assert_eq!(acks, 2);
    assert_eq!(echoes, 2);

    // Invalid `req_id` disconnects fail-closed (`decode_err`). Drain any
    // previously buffered TurnEnd/Status frames until server closes stream.
    let bad_prompt = AttachFrame {
        kind: "prompt".to_owned(),
        data: serde_json::to_vec(&AcpPromptSubmit {
            req_id: "bad/id with spaces".to_owned(),
            text: "hi".to_owned(),
            media_ids: Vec::new(),
        })?
        .into(),
        ..AttachFrame::default()
    };
    stream1.send_frame(&bad_prompt).await?;
    let close_deadline = Instant::now() + Duration::from_secs(3);
    let mut saw_closed = false;
    while Instant::now() < close_deadline {
        match tokio::time::timeout(Duration::from_millis(500), stream1.recv_frame()).await {
            Ok(Ok(None) | Err(_)) => {
                saw_closed = true;
                break;
            }
            Ok(Ok(Some(_))) => continue,
            Err(_) => continue,
        }
    }
    assert!(saw_closed, "server must close attach stream on invalid req_id");

    // 3. `observe` strips ESC/OSC/paste/bidi sequences cleanly.
    enqueue(&c, "esc-inj", "TRIGGER_ESCAPE_INJECTION").await?;
    wait_state(&c, Duration::from_secs(6), |s| {
        s.pending_interactive.is_empty() && s.acp_inflight.is_none()
    })
    .await?;
    let obs = call(&c, "observe", |_| {}).await?;
    let obs_text = String::from_utf8(obs.runner.map(|r| r.data.to_vec()).unwrap_or_default())?;
    assert!(obs_text.contains("clean"));
    assert!(!obs_text.contains('\x1b'));
    assert!(!obs_text.contains("YWJj"));
    assert!(!obs_text.contains('\u{202E}'));

    // 4. Freeze -> cold attach refused (`session_frozen`) -> unfreeze works!
    let frz = call(&c, "freeze", |r| r.reason = "maintenance".to_owned()).await?;
    assert_eq!(frz.code, "ok");
    let frz_err = client(&c)
        .attach_stream("acp-v09", 24, 80)
        .await
        .err()
        .ok_or("expected session_frozen")?;
    assert_eq!(frz_err.code(), "session_frozen");
    let unfrz = call(&c, "unfreeze", |_| {}).await?;
    assert_eq!(unfrz.code, "ok");
    stop_and_join(running).await?;

    // 5. Cold startup of persisted `frozen == true` ACP seat defers child spawn until `unfreeze`!
    let deferred_counter = home.path().join("v09_deferred_starts.txt");
    let deferred_cfg = acp_cfg(
        home.path(),
        "acp-v09-frozen",
        format!(
            "/usr/bin/env MOCK_ACP_COUNTER_FILE={} python3 -u {}",
            deferred_counter.display(),
            script.display()
        ),
    )?;
    {
        create_private_state_dir(home.path(), &deferred_cfg.state_dir)?;
        let store = SessionStore::open(&deferred_cfg.state_dir)?;
        let state = State {
            version: 1,
            epoch: 1,
            execution: "acp-v09-frozen".to_owned(),
            adapter: "json-fixture".to_owned(),
            selection: Selection {
                vendor: "fixture".to_owned(),
                model: "fixture-model".to_owned(),
                reasoning: "medium".to_owned(),
            },
            mode: Some(WireMode::Interactive),
            interactive_backend: Some(WireInteractiveBackend::Acp),
            fence: Some(WireFence::Open),
            pre_freeze_fence: Some(WireFence::Open),
            input_state: Some(WireInputState::Idle),
            access_mode: Some(WireAccessMode::Local),
            frozen: true,
            freeze_reason: "pre-frozen".to_owned(),
            ..State::default()
        };
        store.write(&state)?;
    }
    let r_def = start(deferred_cfg.clone()).await?;
    assert!(
        !deferred_counter.exists(),
        "frozen cold-start MUST NOT spawn ACP child before unfreeze"
    );
    let st_def = status(&deferred_cfg).await?.state;
    assert!(st_def.frozen);
    assert_eq!(st_def.runner_pid, 0);

    // Enqueue BEFORE unfreeze MUST route to `pending_interactive` (NOT headless `records`)!
    let pre_enq = enqueue(&deferred_cfg, "frozen-queued", "hello-while-frozen").await?;
    assert_eq!(pre_enq.code, "ok");
    let st_queued = status(&deferred_cfg).await?.state;
    assert!(
        st_queued.records.is_empty(),
        "frozen ACP enqueue must NOT route to headless records"
    );
    assert_eq!(st_queued.pending_interactive.len(), 1);
    assert_eq!(st_queued.pending_interactive[0].id, "frozen-queued");
    assert!(
        !deferred_counter.exists(),
        "enqueue while frozen MUST NOT spawn ACP child"
    );

    // Unfreeze spawns candidate ACP child cleanly and drains the pre-queued prompt!
    let unf = call(&deferred_cfg, "unfreeze", |_| {}).await?;
    assert_eq!(unf.code, "ok");
    assert!(deferred_counter.exists());
    wait_state(&deferred_cfg, Duration::from_secs(6), |s| {
        s.pending_interactive.is_empty() && s.acp_inflight.is_none()
    })
    .await?;
    let obs_def = call(&deferred_cfg, "observe", |_| {}).await?;
    let obs_def_text = String::from_utf8(
        obs_def.runner.map(|r| r.data.to_vec()).unwrap_or_default(),
    )?;
    assert!(
        obs_def_text.contains("ECHO:hello-while-frozen"),
        "pre-unfreeze queued prompt must execute on ACP after unfreeze: {obs_def_text}"
    );
    stop_and_join(r_def).await?;

    Ok(())
}

/// CONF-009 Gate-2 hardening: handshake timeout (`8s`) reaping, dual `result`+`error(-32800)`
/// malformed response rejection, direct leader exit while descendant holds stdout open, and
/// bounded 64-entry stdin saturation fail-closed (`acp_stdin_saturated`).
#[tokio::test]
async fn acp_v02_v03_handshake_timeout_dual_envelope_descendant_reap_and_stdin_saturation()
-> TestResult {
    let home = tmp_home()?;
    let script = write_mock_acp(home.path(), "mock_acp.py")?;

    // 1. Handshake timeout (`8s`) fails closed with `acp_handshake_timeout` and reaps child.
    let hang_log = home.path().join("hang.jsonl");
    let hang_cfg = acp_cfg(
        home.path(),
        "acp-hang",
        format!(
            "/usr/bin/env MOCK_ACP_MODE=hang_handshake MOCK_ACP_LOG={} python3 -u {}",
            hang_log.display(),
            script.display()
        ),
    )?;
    let t0 = Instant::now();
    let err = run_host(hang_cfg)
        .await
        .err()
        .ok_or("expected acp_handshake_timeout")?;
    assert_eq!(err.code(), "acp_handshake_timeout");
    assert!(
        t0.elapsed() >= Duration::from_secs(7) && t0.elapsed() <= Duration::from_secs(13),
        "handshake timeout elapsed unexpectedly: {:?}",
        t0.elapsed()
    );
    let hang_entries = read_log_entries(&hang_log);
    let hang_pid = hang_entries
        .iter()
        .find_map(|e| e["pid"].as_i64())
        .ok_or("missing hang child pid in log")?;
    assert!(!pid_is_alive(hang_pid), "hung handshake child leaked");

    // 2. Correlated malformed response carrying BOTH `result` AND `error(-32800)` MUST fail
    //    closed (`fence = Unknown`, item retained — NEVER falsely settled as cancelled!).
    let c_dual = acp_cfg(
        home.path(),
        "acp-dual",
        format!("python3 -u {}", script.display()),
    )?;
    let r_dual = start(c_dual.clone()).await?;
    enqueue(&c_dual, "dual-1", "TRIGGER_DUAL_RESULT_AND_ERROR").await?;
    let st_dual = wait_state(&c_dual, Duration::from_secs(6), |s| {
        s.fence == Some(WireFence::Unknown) && s.acp_inflight.is_some()
    })
    .await?;
    assert_eq!(st_dual.pending_interactive.len(), 1);
    assert_eq!(st_dual.pending_interactive[0].id, "dual-1");
    stop_and_join(r_dual).await?;

    // 3. Direct leader exits while descendant holds stdout open: actor detects leader exit
    //    promptly and kills/reaps the entire process group (including descendant!).
    let desc_pid_file = home.path().join("desc_pid.txt");
    let c_desc = acp_cfg(
        home.path(),
        "acp-desc",
        format!(
            "/usr/bin/env MOCK_ACP_DESCENDANT_PID_FILE={} python3 -u {}",
            desc_pid_file.display(),
            script.display()
        ),
    )?;
    let r_desc = start(c_desc.clone()).await?;
    enqueue(
        &c_desc,
        "desc-1",
        "TRIGGER_LEADER_EXIT_DESCENDANT_HOLDS_STDOUT",
    )
    .await?;
    let st_desc = wait_state(&c_desc, Duration::from_secs(6), |s| {
        s.fence == Some(WireFence::Unknown) && s.acp_inflight.is_some()
    })
    .await?;
    assert_eq!(st_desc.input_state, Some(WireInputState::Unknown));
    let desc_pid: i64 = std::fs::read_to_string(&desc_pid_file)?.trim().parse()?;
    // Wait briefly for group termination to settle.
    let deadline = Instant::now() + Duration::from_secs(4);
    while pid_is_alive(desc_pid) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        !pid_is_alive(desc_pid),
        "descendant holding stdout PID {desc_pid} must be killed/reaped"
    );
    stop_and_join(r_desc).await?;

    // 4. Bounded 64-entry stdin saturation fails closed IMMEDIATELY (`< 3s`, strictly
    //    below the 5s stdin write timeout) with exact `code=acp_stdin_saturated`!
    let c_sat = acp_cfg(
        home.path(),
        "acp-sat",
        format!("python3 -u {}", script.display()),
    )?;
    let r_sat = start(c_sat.clone()).await?;
    let sat_pid = status(&c_sat).await?.state.runner_pid;
    let sat_t0 = Instant::now();
    enqueue(&c_sat, "sat-1", "TRIGGER_STDIN_SATURATE").await?;
    let st_sat = wait_state(&c_sat, Duration::from_secs(3), |s| {
        s.fence == Some(WireFence::Unknown) && s.acp_inflight.is_some()
    })
    .await?;
    assert!(
        sat_t0.elapsed() < Duration::from_secs(3),
        "stdin saturation must fail closed immediately (<3s), not via 5s write timeout: {:?}",
        sat_t0.elapsed()
    );
    assert_eq!(st_sat.input_state, Some(WireInputState::Unknown));
    let sat_log = std::fs::read_to_string(c_sat.state_dir.join("host.log"))?;
    assert!(
        sat_log.contains("acp_stdin_saturated"),
        "expected exact acp_stdin_saturated in host.log: {sat_log}"
    );
    let deadline = Instant::now() + Duration::from_secs(4);
    while pid_is_alive(sat_pid) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        !pid_is_alive(sat_pid),
        "stalled child after stdin saturation must be terminated"
    );
    stop_and_join(r_sat).await?;

    // 5. Duplicate JSON object key (`error.code` ending in `-32800`) MUST be
    //    rejected BEFORE deserialization (`fence = Unknown`, item retained)!
    let c_dup = acp_cfg(
        home.path(),
        "acp-dup-key",
        format!("python3 -u {}", script.display()),
    )?;
    let r_dup = start(c_dup.clone()).await?;
    enqueue(&c_dup, "dup-1", "TRIGGER_DUP_KEY_CANCEL").await?;
    let st_dup = wait_state(&c_dup, Duration::from_secs(6), |s| {
        s.fence == Some(WireFence::Unknown) && s.acp_inflight.is_some()
    })
    .await?;
    assert_eq!(st_dup.pending_interactive.len(), 1);
    assert_eq!(st_dup.pending_interactive[0].id, "dup-1");
    stop_and_join(r_dup).await?;

    Ok(())
}

/// CONF-009 Gate-2 hardening: protected explicit-ID conflict WITH queued identical-prompt
/// successor (`P1-3`), keyed coalescing protection, legacy unbound `unstuck:*` isolation (`P1-4`),
/// mixed `unknown_headless > 0` refusal on `release`, and definite freeze `StateWriteFailed`
/// compensating `SIGCONT` (`P1-9`).
#[tokio::test]
async fn acp_v04_v05_protected_collisions_unstuck_isolation_mixed_unknown_and_freeze_compensation()
-> TestResult {
    let home = tmp_home()?;
    let script = write_mock_acp(home.path(), "mock_acp.py")?;
    let cmd = format!("python3 -u {}", script.display());

    // 1. P1-3 exact repro + keyed coalescing protection while `acp_inflight` is active.
    let c = acp_cfg(home.path(), "acp-prot", cmd.clone())?;
    let r = start(c.clone()).await?;
    enqueue(&c, "A", "TRIGGER_SLEEP:0.8").await?;
    wait_state(&c, Duration::from_secs(5), |s| {
        s.acp_inflight.as_ref().is_some_and(|t| t.item_id == "A")
    })
    .await?;
    // Queue successor B with identical prompt.
    let b_res = enqueue(&c, "B", "TRIGGER_SLEEP:0.8").await?;
    assert_eq!(b_res.code, "ok");
    // Retry explicit ID A with identical prompt P -> MUST fail with `request_conflict`,
    // NEVER silently match queued B!
    let a_retry = enqueue(&c, "A", "TRIGGER_SLEEP:0.8").await?;
    assert_eq!(a_retry.code, "request_conflict");

    // Wait for A and B to settle cleanly, then verify keyed coalescing protection!
    wait_state(&c, Duration::from_secs(8), |s| {
        s.pending_interactive.is_empty() && s.acp_inflight.is_none()
    })
    .await?;
    let k1 = call(&c, "enqueue", |r| {
        r.notice = Notice {
            prompt: "TRIGGER_SLEEP:0.6".to_owned(),
            coalesce_key: "slot-1".to_owned(),
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(k1.code, "ok");
    let k_inflight = wait_state(&c, Duration::from_secs(5), |s| {
        s.acp_inflight.is_some()
    })
    .await?;
    let k_rev = k_inflight.acp_inflight.as_ref().map(|t| t.item_rev);
    let k2 = call(&c, "enqueue", |r| {
        r.notice = Notice {
            prompt: "after-keyed".to_owned(),
            coalesce_key: "slot-1".to_owned(),
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(k2.code, "ok");
    let k_mid = status(&c).await?.state;
    assert_eq!(
        k_mid.acp_inflight.as_ref().map(|t| t.item_rev),
        k_rev,
        "keyed coalescing MUST NOT mutate active acp_inflight revision"
    );
    assert!(k_mid.pending_interactive.len() >= 2);
    wait_state(&c, Duration::from_secs(8), |s| {
        s.pending_interactive.is_empty() && s.acp_inflight.is_none()
    })
    .await?;

    // Definite pre-publication freeze write failure (`StateWriteFailed` injected
    // via a pre-existing `0600` `state.pending` marker inside the `0700` state dir)
    // MUST return `state_write_failed`, send compensating `SIGCONT` (leaving child
    // alive and NOT stopped!), AND leave storage unpoisoned once cleared!
    {
        use std::os::unix::fs::PermissionsExt;
        let child_pid = status(&c).await?.state.runner_pid;
        let pending_marker = c.state_dir.join("state.pending");
        std::fs::write(&pending_marker, b"injected-preexisting\n")?;
        std::fs::set_permissions(&pending_marker, std::fs::Permissions::from_mode(0o600))?;
        let frz_fail = call(&c, "freeze", |r| r.reason = "write-fail".to_owned()).await?;
        let _ = std::fs::remove_file(&pending_marker);
        assert_eq!(
            frz_fail.code, "state_write_failed",
            "expected exact definite StateWriteFailed refusal"
        );
        assert!(
            pid_is_alive(child_pid),
            "definite freeze StateWriteFailed must compensate with SIGCONT, not kill child"
        );
        let ps = std::process::Command::new("ps")
            .args(["-o", "state=", "-p", &child_pid.to_string()])
            .output()?;
        let pstate = String::from_utf8_lossy(&ps.stdout);
        assert!(
            !pstate.trim().starts_with('T'),
            "ACP child remained stopped (state={pstate:?}) after compensating SIGCONT"
        );
        // Host remained cleanly unpoisoned: subsequent turn executes & settles!
        let ok_after = enqueue(&c, "post-fail", "still-healthy").await?;
        assert_eq!(ok_after.code, "ok");
        wait_state(&c, Duration::from_secs(6), |s| {
            s.pending_interactive.is_empty() && s.acp_inflight.is_none()
        })
        .await?;
    }
    stop_and_join(r).await?;

    // 2. P1-4 legacy unbound `unstuck:*` isolation on ACP startup AND frozen->unfreeze
    //    Tier-1 drain/wait isolation!
    let unstuck_log = home.path().join("unstuck.jsonl");
    let c_unstuck = acp_cfg(
        home.path(),
        "acp-unstuck",
        format!(
            "/usr/bin/env MOCK_ACP_LOG={} python3 -u {}",
            unstuck_log.display(),
            script.display()
        ),
    )?;
    {
        create_private_state_dir(home.path(), &c_unstuck.state_dir)?;
        let store = SessionStore::open(&c_unstuck.state_dir)?;
        let stale_unstuck = InteractiveQueueItem {
            id: "unstuck-old".to_owned(),
            source: "unstuck:legacy-rule".to_owned(),
            prompt: "OBSOLETE_PTY_HEURISTIC".to_owned(),
            rev: 1,
            ..InteractiveQueueItem::default()
        };
        let state = State {
            version: 1,
            epoch: 1,
            execution: "acp-unstuck".to_owned(),
            adapter: "json-fixture".to_owned(),
            selection: Selection {
                vendor: "fixture".to_owned(),
                model: "fixture-model".to_owned(),
                reasoning: "medium".to_owned(),
            },
            mode: Some(WireMode::Interactive),
            interactive_backend: Some(WireInteractiveBackend::Acp),
            fence: Some(WireFence::Open),
            pre_freeze_fence: Some(WireFence::Open),
            input_state: Some(WireInputState::Idle),
            access_mode: Some(WireAccessMode::Local),
            frozen: true,
            freeze_reason: "frozen-unstuck".to_owned(),
            item_rev_seq: 1,
            pending_interactive: GoSlice::from(vec![stale_unstuck]),
            ..State::default()
        };
        store.write(&state)?;
    }
    let r_u = start(c_unstuck.clone()).await?;
    // Unfreeze and immediately check Tier-1 `drain` — must NOT receive obsolete `unstuck:*`!
    let unf_u = call(&c_unstuck, "unfreeze", |_| {}).await?;
    assert_eq!(unf_u.code, "ok");
    let drain_u = client(&c_unstuck).drain("acp-unstuck").await?;
    assert!(
        matches!(drain_u, sanctuary_transport::DrainResult::Empty { .. }),
        "Tier-1 drain on ACP seat must NEVER deliver legacy unbound unstuck:* items"
    );
    enqueue(&c_unstuck, "real-msg", "hello-real").await?;
    wait_state(&c_unstuck, Duration::from_secs(6), |s| {
        s.pending_interactive.is_empty() && s.acp_inflight.is_none()
    })
    .await?;
    let u_entries = read_log_entries(&unstuck_log);
    assert!(
        !u_entries
            .iter()
            .any(|e| e.to_string().contains("OBSOLETE_PTY_HEURISTIC")),
        "unbound legacy unstuck:* item must NEVER execute on ACP"
    );
    stop_and_join(r_u).await?;

    // 3. Mixed `unknown_headless > 0` + `acp_inflight.is_some()` refuses `release` (`reconciliation_required`).
    let c_mix = acp_cfg(home.path(), "acp-mixed", cmd)?;
    {
        create_private_state_dir(home.path(), &c_mix.state_dir)?;
        let store = SessionStore::open(&c_mix.state_dir)?;
        let item = InteractiveQueueItem {
            id: "mix-item".to_owned(),
            source: "enqueue".to_owned(),
            prompt: "ambiguous".to_owned(),
            rev: 1,
            ..InteractiveQueueItem::default()
        };
        let sel = Selection {
            vendor: "fixture".to_owned(),
            model: "fixture-model".to_owned(),
            reasoning: "medium".to_owned(),
        };
        let hl_notice = Notice {
            id: "hl-1".to_owned(),
            reference: "hl-1".to_owned(),
            prompt: "headless-ambiguous".to_owned(),
            ..Notice::default()
        };
        let headless_unk = Record {
            sequence: 1,
            state: WireRecordState::Unknown,
            digest: digest_notice_mode("", &hl_notice, &sel),
            notice: hl_notice,
            ..Record::default()
        };
        let state = State {
            version: 1,
            epoch: 1,
            sequence: 1,
            execution: "acp-mixed".to_owned(),
            adapter: "json-fixture".to_owned(),
            selection: sel,
            mode: Some(WireMode::Interactive),
            interactive_backend: Some(WireInteractiveBackend::Acp),
            fence: Some(WireFence::Unknown),
            input_state: Some(WireInputState::Unknown),
            access_mode: Some(WireAccessMode::Local),
            acp_session_id: "mix-sid".to_owned(),
            item_rev_seq: 1,
            records: GoSlice::from(vec![headless_unk]),
            pending_interactive: GoSlice::from(vec![item]),
            acp_inflight: Some(AcpInflightTurn {
                item_id: "mix-item".to_owned(),
                item_rev: 1,
                source: "enqueue".to_owned(),
                acp_session_id: "mix-sid".to_owned(),
                rpc_id: 1,
                started_at: "2026-12-27T00:00:00Z".to_owned(),
            }),
            ..State::default()
        };
        store.write(&state)?;
    }
    let r_mix = start(c_mix.clone()).await?;
    let rel_mix = call(&c_mix, "release", |_| {}).await?;
    assert_eq!(
        rel_mix.code, "reconciliation_required",
        "mixed unknown_headless > 0 + acp_inflight must refuse release"
    );
    stop_and_join(r_mix).await?;

    Ok(())
}

/// CONF-009 Gate-2 hardening: 3-attempt/60s restart budget exhaustion (`starts == 4`),
/// cancel grace timer expiry (`5s`), freeze-paused cancel grace timer (`SIGSTOP` > `5s` ->
/// `SIGCONT` -> clean cancellation!), and post-restart generation-bound cancel isolation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acp_v06_v07_restart_budget_exhaustion_cancel_timeout_and_freeze_pause() -> TestResult {
    let home = tmp_home()?;
    let script = write_mock_acp(home.path(), "mock_acp.py")?;
    Box::pin(acp_v06_v07_part_1_to_4(&home, &script)).await?;
    Box::pin(acp_v06_v07_part_5(&home, &script)).await?;
    Box::pin(acp_v06_v07_part_6_to_8(&home, &script)).await?;
    Ok(())
}

async fn acp_v06_v07_part_1_to_4(home: &tempfile::TempDir, script: &Path) -> TestResult {
    // 1. Restart budget exhaustion: 1 initial start + 3 failed restart attempts (`200ms+1s+3s`)
    //    -> host triggers clean shutdown before a 4th restart attempt (`starts == 4`).
    let cap_counter = home.path().join("cap_starts.txt");
    let c_cap = acp_cfg(
        home.path(),
        "acp-cap",
        format!(
            "/usr/bin/env MOCK_ACP_MODE=crash_after_first MOCK_ACP_COUNTER_FILE={} python3 -u {}",
            cap_counter.display(),
            script.display()
        ),
    )?;
    let r_cap = start(c_cap.clone()).await?;
    enqueue(&c_cap, "kick-crash", "TRIGGER_IDLE_CRASH_AFTER").await?;
    tokio::time::timeout(Duration::from_secs(12), r_cap.handle).await???;
    let cap_starts: usize = std::fs::read_to_string(&cap_counter)?.trim().parse()?;
    assert_eq!(
        cap_starts, 4,
        "must stop after 1 initial start + 3 restart attempts in 60s window"
    );

    // 2. Cancel grace timer expiry (`5s` unresponsive cancel -> child killed + `fence=Unknown`).
    let c_to = acp_cfg(
        home.path(),
        "acp-cancel-to",
        format!("python3 -u {}", script.display()),
    )?;
    let r_to = start(c_to.clone()).await?;
    let to_pid = status(&c_to).await?.state.runner_pid;
    enqueue(&c_to, "stuck-1", "TRIGGER_SLOW_NO_CANCEL").await?;
    wait_state(&c_to, Duration::from_secs(5), |s| {
        s.acp_inflight.as_ref().is_some_and(|t| t.item_id == "stuck-1")
    })
    .await?;
    let intr = call(&c_to, "enqueue", |r| {
        r.notice = Notice {
            id: "intr-to".to_owned(),
            reference: "intr-to".to_owned(),
            prompt: "after-timeout".to_owned(),
            urgent: true,
            interrupt: true,
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(intr.code, "ok");
    let st_to = wait_state(&c_to, Duration::from_secs(9), |s| {
        s.fence == Some(WireFence::Unknown) && s.acp_inflight.is_some()
    })
    .await?;
    assert_eq!(st_to.input_state, Some(WireInputState::Unknown));
    let deadline = Instant::now() + Duration::from_secs(4);
    while pid_is_alive(to_pid) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!pid_is_alive(to_pid), "unresponsive cancel child must be killed");
    stop_and_join(r_to).await?;

    // 3. Freeze-paused cancel grace timer: freeze for `5.5s` (> `5s` cancel grace) right after
    //    `--interrupt`, verify timer does NOT expire while frozen, then unfreeze and confirm
    //    clean `cancelled` settlement with `fence = Open`!
    let unfrozen_flag = home.path().join("unfrozen.flag");
    let c_fp = acp_cfg(
        home.path(),
        "acp-cancel-fp",
        format!(
            "/usr/bin/env MOCK_ACP_UNFROZEN_FILE={} python3 -u {}",
            unfrozen_flag.display(),
            script.display()
        ),
    )?;
    let r_fp = start(c_fp.clone()).await?;
    enqueue(&c_fp, "fp-1", "TRIGGER_SLOW_FREEZE_CANCEL").await?;
    wait_state(&c_fp, Duration::from_secs(5), |s| {
        s.acp_inflight.as_ref().is_some_and(|t| t.item_id == "fp-1")
    })
    .await?;
    call(&c_fp, "enqueue", |r| {
        r.notice = Notice {
            id: "fp-urgent".to_owned(),
            reference: "fp-urgent".to_owned(),
            prompt: "after-freeze-cancel".to_owned(),
            urgent: true,
            interrupt: true,
            ..Notice::default()
        };
    })
    .await?;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let frz = call(&c_fp, "freeze", |r| r.reason = "pause-grace".to_owned()).await?;
    assert_eq!(frz.code, "ok");
    // Sleep longer than the 5s cancel grace timer while frozen!
    tokio::time::sleep(Duration::from_millis(5400)).await;
    let mid_fp = status(&c_fp).await?.state;
    assert!(mid_fp.frozen);
    assert_eq!(
        mid_fp.fence,
        Some(WireFence::Open),
        "cancel grace timer must stay paused during freeze (not expire into fence=Unknown!)"
    );
    assert!(
        mid_fp.acp_inflight.is_some(),
        "turn must still be in-flight while frozen"
    );
    let unf = call(&c_fp, "unfreeze", |_| {}).await?;
    assert_eq!(unf.code, "ok");
    std::fs::write(&unfrozen_flag, b"1")?;
    let done_fp = wait_state(&c_fp, Duration::from_secs(8), |s| {
        s.pending_interactive.is_empty() && s.acp_inflight.is_none()
    })
    .await?;
    assert_eq!(done_fp.fence, Some(WireFence::Open));
    assert_eq!(done_fp.input_state, Some(WireInputState::Idle));
    stop_and_join(r_fp).await?;

    // 4. Mid-turn host shutdown (`stop` while turn active) MUST complete durable
    //    indeterminate settlement (`fence=Unknown`, `input_state=Unknown`, `acp_inflight`
    //    retained) BEFORE releasing `SessionStore` (`P1-1`, `HS-ACP-005`)!
    let c_shut = acp_cfg(
        home.path(),
        "acp-shut-mid",
        format!("python3 -u {}", script.display()),
    )?;
    let r_shut = start(c_shut.clone()).await?;
    enqueue(&c_shut, "mid-shut-1", "TRIGGER_SLEEP:5.0").await?;
    wait_state(&c_shut, Duration::from_secs(5), |s| {
        s.acp_inflight
            .as_ref()
            .is_some_and(|t| t.item_id == "mid-shut-1")
    })
    .await?;
    stop_and_join(r_shut).await?;
    let reopened = SessionStore::open(&c_shut.state_dir)?
        .read()?
        .ok_or("missing state after mid-turn shutdown")?;
    assert_eq!(
        reopened.fence,
        Some(WireFence::Unknown),
        "mid-turn shutdown must persist fence=Unknown before closing SessionStore"
    );
    assert_eq!(reopened.input_state, Some(WireInputState::Unknown));
    assert_eq!(
        reopened.acp_inflight.as_ref().map(|t| t.item_id.as_str()),
        Some("mid-shut-1")
    );
    Ok(())
}

async fn acp_v06_v07_part_5(home: &tempfile::TempDir, script: &Path) -> TestResult {
    // 5. Post-restart PROVEN reused `rpc_id` equality + live guard parity (`empty_prompt`,
    //    live `session_frozen` prompt+cancel refusal mid-attach, `access_locked`) +
    //    ACTUAL protected `reminder:` AND `goal` revisions while `acp_inflight` (`P1-14`)!
    let reuse_log = home.path().join("reuse-mock.log");
    let c_reuse = acp_cfg(
        home.path(),
        "acp-reuse-guard",
        format!(
            "/usr/bin/env MOCK_ACP_LOG={} python3 -u {}",
            reuse_log.display(),
            script.display()
        ),
    )?;
    let r_reuse = start(c_reuse.clone()).await?;
    let pid_gen1 = status(&c_reuse).await?.state.runner_pid;
    // Gen 1 executes turn 1 (recording exact `rpc_gen1` in mock log) and exits -> Gen 2 restarts!
    enqueue(&c_reuse, "gen1-turn", "TRIGGER_IDLE_CRASH_AFTER").await?;
    let st_gen2 = wait_state(&c_reuse, Duration::from_secs(8), |s| {
        s.runner_pid > 1 && s.runner_pid != pid_gen1
    })
    .await?;
    assert_ne!(st_gen2.runner_pid, pid_gen1);

    // Gen 2 runs a cancelable turn; verify EXACT `rpc_id` equality (`rpc_gen1 == rpc_gen2`)!
    enqueue(&c_reuse, "gen2-turn", "TRIGGER_SLOW_CANCELABLE").await?;
    let inf_gen2 = wait_state(&c_reuse, Duration::from_secs(5), |s| {
        s.acp_inflight
            .as_ref()
            .is_some_and(|t| t.item_id == "gen2-turn")
    })
    .await?;
    let rpc_gen2 = inf_gen2
        .acp_inflight
        .as_ref()
        .map(|t| t.rpc_id)
        .ok_or("missing gen2 rpc_id")?;
    // `acp_inflight` is persisted durably BEFORE stdin write (`HS-ACP-005`), so
    // wait briefly for the Gen 2 child to receive and log `session/prompt`.
    let log_deadline = Instant::now() + Duration::from_secs(4);
    let prompt_rpc_ids: Vec<u64> = loop {
        let ids: Vec<u64> = std::fs::read_to_string(&reuse_log)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter(|v| v.get("event").and_then(|e| e.as_str()) == Some("recv"))
            .filter(|v| v.get("method").and_then(|m| m.as_str()) == Some("session/prompt"))
            .filter_map(|v| v.get("id").and_then(|i| i.as_u64()))
            .collect();
        if ids.len() >= 2 || Instant::now() >= log_deadline {
            break ids;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert!(
        prompt_rpc_ids.len() >= 2,
        "expected >= 2 session/prompt calls across restart: {prompt_rpc_ids:?}"
    );
    assert_eq!(
        prompt_rpc_ids[0], rpc_gen2,
        "gen2 must prove exact reused rpc_id == gen1 rpc_id ({prompt_rpc_ids:?})"
    );
    assert_eq!(
        prompt_rpc_ids[1], rpc_gen2,
        "gen2 mock child must have received exact reused rpc_id ({prompt_rpc_ids:?})"
    );
    call(&c_reuse, "enqueue", |r| {
        r.notice = Notice {
            id: "gen2-intr".to_owned(),
            reference: "gen2-intr".to_owned(),
            prompt: "gen2-after-cancel".to_owned(),
            urgent: true,
            interrupt: true,
            ..Notice::default()
        };
    })
    .await?;
    wait_state(&c_reuse, Duration::from_secs(8), |s| {
        s.pending_interactive.is_empty() && s.acp_inflight.is_none()
    })
    .await?;

    // Guard parity: empty/whitespace attach prompt returns soft `PromptAck { accepted: false,
    // code: "empty_prompt" }` while open without disconnecting; then WITH AN ACTIVE TURN,
    // freezing mid-attach gives `session_frozen` precedence EVEN on whitespace-only text,
    // disconnects Stream A cleanly, leaves queue unchanged, and keeps active turn uncancelled!
    {
        let (resp, mut stream) = client(&c_reuse)
            .attach_stream("acp-reuse-guard", 24, 80)
            .await?;
        assert_eq!(resp.code, "ok");
        let empty_frame = encode_acp_prompt_frame(&AcpPromptSubmit {
            req_id: "req-empty-1".to_owned(),
            text: "   \t  ".to_owned(),
            media_ids: Vec::new(),
        })?;
        stream.send_frame(&empty_frame).await?;
        let mut saw_soft_refusal = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(Ok(Some(f))) =
                tokio::time::timeout(Duration::from_millis(400), stream.recv_frame()).await
                && f.kind == "acp_event"
                && let Ok(AcpAttachEvent::PromptAck {
                    req_id,
                    accepted,
                    code,
                    ..
                }) = serde_json::from_slice::<AcpAttachEvent>(&f.data)
                && req_id == "req-empty-1"
            {
                assert!(!accepted);
                assert_eq!(code, "empty_prompt");
                saw_soft_refusal = true;
                break;
            }
        }
        assert!(saw_soft_refusal, "expected soft empty_prompt PromptAck");

        // Start an active turn BEFORE freezing Stream A so live refusal is
        // verified with an active in-flight turn (`P1-8`, `HS-ACP-008`)!
        enqueue(&c_reuse, "frozen-prompt-active", "TRIGGER_SLOW_CANCELABLE").await?;
        wait_state(&c_reuse, Duration::from_secs(5), |s| {
            s.acp_inflight
                .as_ref()
                .is_some_and(|t| t.item_id == "frozen-prompt-active")
        })
        .await?;
        assert_eq!(
            call(&c_reuse, "freeze", |r| r.reason = "mid-attach-guard".to_owned())
                .await?
                .code,
            "ok"
        );
        // Submit whitespace-only prompt while frozen: live guard precedence MUST
        // return `session_frozen` (NEVER soft `empty_prompt`), disconnect cleanly,
        // and leave queue + active turn untouched!
        let frozen_ws_frame = encode_acp_prompt_frame(&AcpPromptSubmit {
            req_id: "req-frozen-ws".to_owned(),
            text: "   \t  ".to_owned(),
            media_ids: Vec::new(),
        })?;
        stream.send_frame(&frozen_ws_frame).await?;
        let mut saw_frozen_refusal = false;
        let mut saw_disconnect = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && (!saw_frozen_refusal || !saw_disconnect) {
            match tokio::time::timeout(Duration::from_millis(400), stream.recv_frame()).await {
                Ok(Ok(Some(f))) if f.kind == "acp_event" => {
                    if let Ok(AcpAttachEvent::PromptAck {
                        req_id,
                        accepted,
                        code,
                        ..
                    }) = serde_json::from_slice::<AcpAttachEvent>(&f.data)
                        && req_id == "req-frozen-ws"
                    {
                        assert!(!accepted);
                        assert_eq!(code, "session_frozen");
                        saw_frozen_refusal = true;
                    }
                }
                Ok(Ok(Some(f))) if f.kind == "detach" || f.kind == "exit" => {
                    saw_disconnect = true;
                }
                Ok(Ok(None)) | Ok(Err(_)) => {
                    saw_disconnect = true;
                }
                _ => {}
            }
        }
        assert!(
            saw_frozen_refusal,
            "live whitespace prompt while frozen must return session_frozen (not empty_prompt)"
        );
        assert!(
            saw_disconnect,
            "live attach stream must disconnect after frozen prompt refusal"
        );
        let st_after_frz = status(&c_reuse).await?.state;
        assert_eq!(st_after_frz.pending_interactive.len(), 1);
        assert_eq!(
            st_after_frz.acp_inflight.as_ref().map(|t| t.item_id.as_str()),
            Some("frozen-prompt-active")
        );
        assert_eq!(call(&c_reuse, "unfreeze", |_| {}).await?.code, "ok");
        call(&c_reuse, "enqueue", |r| {
            r.notice = Notice {
                id: "unfrozen-prompt-cleanup".to_owned(),
                reference: "unfrozen-prompt-cleanup".to_owned(),
                prompt: "done-after-frozen-prompt".to_owned(),
                urgent: true,
                interrupt: true,
                ..Notice::default()
            };
        })
        .await?;
        wait_state(&c_reuse, Duration::from_secs(8), |s| {
            s.pending_interactive.is_empty() && s.acp_inflight.is_none()
        })
        .await?;
    }

    // Independent live-attach Stream B with an ACTIVE cancelable turn: freeze
    // mid-attach, send ONLY `cancel`, verify stream disconnects cleanly AND the
    // active turn is NOT cancelled when unfrozen (`P1-14`)!
    {
        let (resp_b, mut stream_b) = client(&c_reuse)
            .attach_stream("acp-reuse-guard", 24, 80)
            .await?;
        assert_eq!(resp_b.code, "ok");
        enqueue(&c_reuse, "frozen-cancel-guard", "TRIGGER_SLOW_CANCELABLE").await?;
        wait_state(&c_reuse, Duration::from_secs(5), |s| {
            s.acp_inflight
                .as_ref()
                .is_some_and(|t| t.item_id == "frozen-cancel-guard")
        })
        .await?;
        assert_eq!(
            call(&c_reuse, "freeze", |r| r.reason = "mid-cancel-guard".to_owned())
                .await?
                .code,
            "ok"
        );
        stream_b
            .send_frame(&AttachFrame {
                kind: "cancel".to_owned(),
                ..AttachFrame::default()
            })
            .await?;
        let mut cancel_stream_closed = false;
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline && !cancel_stream_closed {
            match tokio::time::timeout(Duration::from_millis(400), stream_b.recv_frame()).await {
                Ok(Ok(Some(f))) if f.kind == "detach" || f.kind == "exit" => {
                    cancel_stream_closed = true;
                }
                Ok(Ok(None)) | Ok(Err(_)) => {
                    cancel_stream_closed = true;
                }
                _ => {}
            }
        }
        assert!(
            cancel_stream_closed,
            "live cancel frame while frozen must close attach stream"
        );
        // Unfreeze: active turn MUST still be in-flight (frozen cancel was refused!),
        // then cancel cleanly via `--interrupt`!
        assert_eq!(call(&c_reuse, "unfreeze", |_| {}).await?.code, "ok");
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(
            status(&c_reuse)
                .await?
                .state
                .acp_inflight
                .as_ref()
                .map(|t| t.item_id.as_str()),
            Some("frozen-cancel-guard"),
            "refused frozen attach cancel must NOT have cancelled the active turn"
        );
        call(&c_reuse, "enqueue", |r| {
            r.notice = Notice {
                id: "unfrozen-cleanup-intr".to_owned(),
                reference: "unfrozen-cleanup-intr".to_owned(),
                prompt: "done-after-frozen-cancel".to_owned(),
                urgent: true,
                interrupt: true,
                ..Notice::default()
            };
        })
        .await?;
        wait_state(&c_reuse, Duration::from_secs(8), |s| {
            s.pending_interactive.is_empty() && s.acp_inflight.is_none()
        })
        .await?;
    }

    // ACTUAL protected `reminder:` revision while THAT EXACT reminder is `acp_inflight` (`P1-14`)!
    {
        let rem = Reminder {
            id: "r-prot".to_owned(),
            prompt: "TRIGGER_SLEEP:0.9".to_owned(),
            every_seconds: 1,
            once: false,
            enabled: true,
            ..Reminder::default()
        };
        assert_eq!(
            call(&c_reuse, "reminder.add", |r| r.reminder = Some(rem))
                .await?
                .code,
            "ok"
        );
        let rem_inf = wait_state(&c_reuse, Duration::from_secs(5), |s| {
            s.acp_inflight
                .as_ref()
                .is_some_and(|t| t.source == "reminder:r-prot")
        })
        .await?;
        let rem_item = rem_inf
            .acp_inflight
            .as_ref()
            .ok_or("missing reminder acp_inflight")?;
        let rem_id = rem_item.item_id.clone();
        let rem_rev = rem_item.item_rev;
        // Remove the firing reminder WHILE its own emitted item is `acp_inflight`!
        assert_eq!(
            call(&c_reuse, "reminder.remove", |r| {
                r.reminder_id = "r-prot".to_owned();
            })
            .await?
            .code,
            "ok"
        );
        let after_rm = status(&c_reuse).await?.state;
        assert!(
            after_rm
                .pending_interactive
                .iter()
                .any(|i| i.id == rem_id && i.rev == rem_rev),
            "active acp_inflight reminder revision ({rem_id}, rev={rem_rev}) must stay protected on reminder.remove"
        );
        assert_eq!(
            after_rm
                .acp_inflight
                .as_ref()
                .map(|t| (t.item_id.as_str(), t.item_rev)),
            Some((rem_id.as_str(), rem_rev))
        );
        wait_state(&c_reuse, Duration::from_secs(8), |s| {
            s.pending_interactive.is_empty() && s.acp_inflight.is_none()
        })
        .await?;
    }

    // ACTUAL protected `goal_step` revision while THAT EXACT goal step is `acp_inflight` (`P1-14`)!
    {
        let goal_set = call(&c_reuse, "goal.set", |r| {
            r.goal = Some(GoalControl {
                steps: GoSlice::from(vec![
                    GoalStep {
                        id: "s0".to_owned(),
                        objective: "first step".to_owned(),
                        check_cmd: "true".to_owned(),
                        ..GoalStep::default()
                    },
                    GoalStep {
                        id: "s1".to_owned(),
                        objective: "TRIGGER_SLEEP:0.9".to_owned(),
                        check_cmd: "false".to_owned(),
                        ..GoalStep::default()
                    },
                ]),
                ..GoalControl::default()
            });
        })
        .await?;
        assert_eq!(goal_set.code, "ok");
        assert_eq!(call(&c_reuse, "goal.advance", |_| {}).await?.code, "ok");
        let goal_inf = wait_state(&c_reuse, Duration::from_secs(5), |s| {
            s.acp_inflight
                .as_ref()
                .is_some_and(|t| t.source == "goal")
        })
        .await?;
        let goal_item = goal_inf
            .acp_inflight
            .as_ref()
            .ok_or("missing goal acp_inflight")?;
        let goal_id = goal_item.item_id.clone();
        let goal_rev = goal_item.item_rev;
        // Clear the goal WHILE its own `goal_step` item is `acp_inflight`!
        assert_eq!(call(&c_reuse, "goal.clear", |_| {}).await?.code, "ok");
        let after_clr = status(&c_reuse).await?.state;
        assert!(
            after_clr
                .pending_interactive
                .iter()
                .any(|i| i.id == goal_id && i.rev == goal_rev),
            "active acp_inflight goal_step revision ({goal_id}, rev={goal_rev}) must stay protected on goal.clear"
        );
        wait_state(&c_reuse, Duration::from_secs(8), |s| {
            s.pending_interactive.is_empty() && s.acp_inflight.is_none()
        })
        .await?;
    }

    // Malformed response missing `"id"` field MUST fail closed (`fence=Unknown`)
    // instead of hanging `Busy` (`P1-NEW`)!
    enqueue(&c_reuse, "missing-id-1", "TRIGGER_MISSING_ID_RESULT").await?;
    let st_mid = wait_state(&c_reuse, Duration::from_secs(6), |s| {
        s.fence == Some(WireFence::Unknown) && s.acp_inflight.is_some()
    })
    .await?;
    assert_eq!(st_mid.input_state, Some(WireInputState::Unknown));
    stop_and_join(r_reuse).await?;
    Ok(())
}

async fn acp_v06_v07_part_6_to_8(home: &tempfile::TempDir, script: &Path) -> TestResult {
    // 6. Freeze during restart handshake (`P0-2`): unpublished restart candidate MUST be
    //    terminated and reaped BEFORE `freeze` returns `ok` (`!pid_is_alive(cand_pid)`)!
    let frz_cand_pid_file = home.path().join("freeze-cand.pid");
    let frz_counter = home.path().join("freeze-starts.count");
    let c_frz_cand = acp_cfg(
        home.path(),
        "acp-freeze-cand",
        format!(
            "/usr/bin/env MOCK_ACP_MODE=hang_on_restart MOCK_ACP_CANDIDATE_PID_FILE={} MOCK_ACP_COUNTER_FILE={} python3 -u {}",
            frz_cand_pid_file.display(),
            frz_counter.display(),
            script.display()
        ),
    )?;
    let r_frz_cand = start(c_frz_cand.clone()).await?;
    enqueue(&c_frz_cand, "trigger-restart-hang", "TRIGGER_IDLE_CRASH_AFTER").await?;
    let deadline = Instant::now() + Duration::from_secs(8);
    let cand_pid: i64 = loop {
        if let Ok(raw) = std::fs::read_to_string(&frz_cand_pid_file)
            && let Ok(pid) = raw.trim().parse::<i64>()
            && pid > 1
        {
            break pid;
        }
        assert!(
            Instant::now() < deadline,
            "restart candidate did not start handshaking"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    };
    assert!(pid_is_alive(cand_pid), "candidate must be alive during handshake");
    let frz_resp = call(&c_frz_cand, "freeze", |r| {
        r.reason = "freeze-during-restart".to_owned();
    })
    .await?;
    assert_eq!(frz_resp.code, "ok");
    assert!(frz_resp.state.frozen);
    assert!(
        !pid_is_alive(cand_pid),
        "unpublished restart candidate PID {cand_pid} MUST be terminated & reaped before freeze returns ok"
    );
    stop_and_join(r_frz_cand).await?;

    // 7. Detached `op_unfreeze_at` RPC candidate shutdown race (`P1-7`): `stop` while
    //    a detached unfreeze RPC is handshaking MUST terminate & reap candidate BEFORE
    //    `SessionStore` closes, AND `running.handle` exits cleanly!
    let unf_cand_pid_file = home.path().join("unfreeze-cand.pid");
    let c_unf_race = acp_cfg(
        home.path(),
        "acp-unfreeze-race",
        format!(
            "/usr/bin/env MOCK_ACP_MODE=hang_handshake MOCK_ACP_CANDIDATE_PID_FILE={} python3 -u {}",
            unf_cand_pid_file.display(),
            script.display()
        ),
    )?;
    {
        create_private_state_dir(home.path(), &c_unf_race.state_dir)?;
        let store = SessionStore::open(&c_unf_race.state_dir)?;
        let mut seeded = State {
            version: 1,
            epoch: 3,
            execution: "acp-unfreeze-race".to_owned(),
            adapter: "json-fixture".to_owned(),
            selection: Selection {
                vendor: "fixture".to_owned(),
                model: "fixture-model".to_owned(),
                reasoning: "medium".to_owned(),
            },
            mode: Some(WireMode::Interactive),
            interactive_backend: Some(WireInteractiveBackend::Acp),
            fence: Some(WireFence::Open),
            pre_freeze_fence: Some(WireFence::Open),
            input_state: Some(WireInputState::Idle),
            access_mode: Some(WireAccessMode::Local),
            frozen: true,
            ..State::default()
        };
        seeded.acp_session_id = "prev-sid".to_owned();
        store.write(&seeded)?;
    }
    let r_unf_race = start(c_unf_race.clone()).await?;
    let c_unf_bg = c_unf_race.clone();
    let unf_rpc_task = tokio::spawn(async move {
        call(&c_unf_bg, "unfreeze", |_| {})
            .await
            .map_err(|e| e.to_string())
    });
    let deadline = Instant::now() + Duration::from_secs(6);
    let unf_cand_pid: i64 = loop {
        if let Ok(raw) = std::fs::read_to_string(&unf_cand_pid_file)
            && let Ok(pid) = raw.trim().parse::<i64>()
            && pid > 1
        {
            break pid;
        }
        assert!(
            Instant::now() < deadline,
            "detached unfreeze candidate did not start"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    };
    assert!(pid_is_alive(unf_cand_pid));
    stop_and_join(r_unf_race).await?;
    let _ = tokio::time::timeout(Duration::from_secs(4), unf_rpc_task).await;
    assert!(
        !pid_is_alive(unf_cand_pid),
        "detached unfreeze candidate PID {unf_cand_pid} MUST be dead before SessionStore closes"
    );
    let _reopened_race = SessionStore::open(&c_unf_race.state_dir)?;

    // 8. Cold-start persisted frozen seat with STALE nonzero `runner_pid` + `--fresh-acp-session`
    //    MUST treat first unfreeze as deferred cold-start (`session/new`, ZERO `session/load`, `P1-5a`)!
    let stale_pid_log = home.path().join("stale-pid-fresh.log");
    let mut c_stale_pid = acp_cfg(
        home.path(),
        "acp-stale-pid-fresh",
        format!(
            "/usr/bin/env MOCK_ACP_LOG={} python3 -u {}",
            stale_pid_log.display(),
            script.display()
        ),
    )?;
    c_stale_pid.fresh_acp_session = true;
    {
        create_private_state_dir(home.path(), &c_stale_pid.state_dir)?;
        let store = SessionStore::open(&c_stale_pid.state_dir)?;
        let seeded = State {
            version: 1,
            epoch: 2,
            execution: "acp-stale-pid-fresh".to_owned(),
            adapter: "json-fixture".to_owned(),
            selection: Selection {
                vendor: "fixture".to_owned(),
                model: "fixture-model".to_owned(),
                reasoning: "medium".to_owned(),
            },
            mode: Some(WireMode::Interactive),
            interactive_backend: Some(WireInteractiveBackend::Acp),
            fence: Some(WireFence::Open),
            pre_freeze_fence: Some(WireFence::Open),
            input_state: Some(WireInputState::Idle),
            access_mode: Some(WireAccessMode::Local),
            frozen: true,
            runner_pid: 99_999,
            acp_session_id: "stale-old-sid".to_owned(),
            ..State::default()
        };
        store.write(&seeded)?;
    }
    let r_stale_pid = start(c_stale_pid.clone()).await?;
    assert_eq!(call(&c_stale_pid, "unfreeze", |_| {}).await?.code, "ok");
    let methods: Vec<String> = std::fs::read_to_string(&stale_pid_log)?
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v.get("event").and_then(|e| e.as_str()) == Some("recv"))
        .filter_map(|v| v.get("method").and_then(|m| m.as_str()).map(ToOwned::to_owned))
        .collect();
    assert!(
        methods.iter().any(|m| m == "session/new"),
        "deferred cold unfreeze with --fresh-acp-session must call session/new even with stale persisted runner_pid: {methods:?}"
    );
    assert!(
        !methods.iter().any(|m| m == "session/load"),
        "deferred cold unfreeze with --fresh-acp-session must NOT call session/load: {methods:?}"
    );
    stop_and_join(r_stale_pid).await?;

    // `access_locked` AND `security_stopped` refuse attach fail-closed (`HS-ACP-008`, `ACP-V09`).
    let mut c_locked = acp_cfg(
        home.path(),
        "acp-locked",
        format!("python3 -u {}", script.display()),
    )?;
    c_locked.access_mode = WireAccessMode::Locked;
    let r_locked = start(c_locked.clone()).await?;
    let lock_err = client(&c_locked)
        .attach_stream("acp-locked", 24, 80)
        .await
        .err()
        .ok_or("expected access_locked on attach")?;
    assert_eq!(lock_err.code(), "access_locked");
    stop_and_join(r_locked).await?;

    let mut c_sec = acp_cfg(
        home.path(),
        "acp-sec-stop",
        format!("python3 -u {}", script.display()),
    )?;
    c_sec.input_state = Some(WireInputState::SecurityStop);
    let r_sec = start(c_sec.clone()).await?;
    let sec_err = client(&c_sec)
        .attach_stream("acp-sec-stop", 24, 80)
        .await
        .err()
        .ok_or("expected security_stopped on attach")?;
    assert_eq!(sec_err.code(), "security_stopped");
    stop_and_join(r_sec).await?;

    Ok(())
}

fn make_test_png(size: usize) -> Vec<u8> {
    let mut b = Vec::with_capacity(size.max(32));
    b.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    b.extend_from_slice(b"\x00\x00\x00\x0dIHDR");
    while b.len() < size.max(32) {
        b.push(((b.len() * 31 + 7) & 0xff) as u8);
    }
    b
}

fn make_test_jpeg(size: usize) -> Vec<u8> {
    let mut b = Vec::with_capacity(size.max(16));
    b.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F']);
    while b.len() < size.max(16) {
        b.push(((b.len() * 17 + 3) & 0xff) as u8);
    }
    b
}

fn make_test_webp(size: usize) -> Vec<u8> {
    let mut b = Vec::with_capacity(size.max(24));
    b.extend_from_slice(b"RIFF");
    b.extend_from_slice(&(size.max(24).saturating_sub(8) as u32).to_le_bytes());
    b.extend_from_slice(b"WEBPVP8 ");
    while b.len() < size.max(24) {
        b.push(((b.len() * 13 + 5) & 0xff) as u8);
    }
    b
}

async fn recv_acp_event(
    stream: &mut sanctuary_transport::AttachClientStream,
    timeout: Duration,
) -> Res<AcpAttachEvent> {
    let deadline = Instant::now() + timeout;
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err("timed out waiting for acp_event".into());
        }
        let frame = tokio::time::timeout(rem, stream.recv_frame())
            .await?
            .map_err(|e| format!("recv_frame error: {e}"))?
            .ok_or("attach stream closed unexpectedly")?;
        if frame.kind == "acp_event" {
            let ev: AcpAttachEvent = serde_json::from_slice(&frame.data)?;
            return Ok(ev);
        }
    }
}

async fn upload_image_stop_and_wait(
    stream: &mut sanctuary_transport::AttachClientStream,
    upload_id: &str,
    mime_type: &str,
    name: &str,
    bytes: &[u8],
) -> Res<String> {
    let sha = sha256_hex(bytes);
    let begin_req = format!("mb-{upload_id}");
    let begin_frame = encode_acp_media_begin_frame(&AcpMediaBegin {
        req_id: begin_req.clone(),
        upload_id: upload_id.to_owned(),
        mime_type: mime_type.to_owned(),
        byte_len: bytes.len() as u32,
        sha256: sha,
        name: name.to_owned(),
    })
    .map_err(|e| format!("encode begin: {e}"))?;
    stream.send_frame(&begin_frame).await?;
    let media_id = loop {
        if let AcpAttachEvent::MediaAck {
            req_id,
            upload_id: uid,
            phase,
            accepted,
            media_id,
            code,
            detail,
            ..
        } = recv_acp_event(stream, Duration::from_secs(5)).await?
            && req_id == begin_req
            && uid == upload_id
            && phase == "begin"
        {
            if !accepted {
                return Err(format!("begin refused: {code} ({detail})").into());
            }
            break media_id;
        }
    };

    let mut seq = 0u32;
    let mut offset = 0usize;
    while offset < bytes.len() {
        let end = (offset + MAX_ACP_MEDIA_CHUNK_BYTES).min(bytes.len());
        let creq = format!("mc-{upload_id}-{seq}");
        let cf = encode_acp_media_chunk_frame(&AcpMediaChunk {
            req_id: creq.clone(),
            upload_id: upload_id.to_owned(),
            seq,
            data_b64: base64_encode(&bytes[offset..end]),
        })
        .map_err(|e| format!("encode chunk: {e}"))?;
        stream.send_frame(&cf).await?;
        loop {
            if let AcpAttachEvent::MediaAck {
                req_id,
                upload_id: uid,
                phase,
                accepted,
                code,
                detail,
                ..
            } = recv_acp_event(stream, Duration::from_secs(5)).await?
                && req_id == creq
                && uid == upload_id
                && phase == "chunk"
            {
                if !accepted {
                    return Err(format!("chunk {seq} refused: {code} ({detail})").into());
                }
                break;
            }
        }
        offset = end;
        seq += 1;
    }

    let ereq = format!("me-{upload_id}");
    let ef = encode_acp_media_end_frame(&AcpMediaEnd {
        req_id: ereq.clone(),
        upload_id: upload_id.to_owned(),
        media_id: media_id.clone(),
        expected_chunks: seq,
    })
    .map_err(|e| format!("encode end: {e}"))?;
    stream.send_frame(&ef).await?;
    loop {
        if let AcpAttachEvent::MediaAck {
            req_id,
            upload_id: uid,
            phase,
            accepted,
            code,
            detail,
            ..
        } = recv_acp_event(stream, Duration::from_secs(5)).await?
            && req_id == ereq
            && uid == upload_id
            && phase == "end"
        {
            if !accepted {
                return Err(format!("end refused: {code} ({detail})").into());
            }
            break;
        }
    }
    Ok(media_id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acp_v16_image_attachments_end_to_end_and_security_matrix() -> TestResult {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    let home = tmp_home()?;
    let script = write_mock_acp(home.path(), "mock-acp-v16.py")?;

    // 1. Full Stop-and-Wait E2E (`promptCapabilities.image == {}` empty object!):
    //    text + 2 images (multi-chunk PNG + JPEG) AND image-only WebP -> exact ACP
    //    ContentBlock::Image (zero `uri`, verified SHA-256) + empty `acp-media/` +
    //    `state.version` returns to `1` + `upload_id`-scoped abort + out-of-order
    //    chunk cleanup + foreign media_id non-unlink + credit overflow disconnect!
    let log1 = home.path().join("v16-e2e.log");
    let c1 = acp_cfg(
        home.path(),
        "acp-v16-e2e",
        format!(
            "/usr/bin/env MOCK_ACP_IMAGE_CAP=empty_obj MOCK_ACP_LOG={} python3 -u {}",
            log1.display(),
            script.display()
        ),
    )?;
    let r1 = start(c1.clone()).await?;
    let (_resp, mut stream) = client(&c1).attach_stream("acp-v16-e2e", 24, 80).await?;

    // Verify v2 Capabilities advertises image support on empty-object capability!
    let mut saw_caps = false;
    loop {
        match recv_acp_event(&mut stream, Duration::from_secs(5)).await? {
            AcpAttachEvent::Capabilities {
                supports_image_attachments,
                agent_supports_images,
                max_image_bytes,
                max_turn_images,
                ..
            } => {
                assert!(supports_image_attachments);
                assert!(agent_supports_images);
                assert_eq!(max_image_bytes as usize, MAX_ACP_IMAGE_BYTES);
                assert_eq!(max_turn_images, 4);
                saw_caps = true;
            }
            AcpAttachEvent::ReplayEnd { .. } => break,
            _ => {}
        }
    }
    assert!(saw_caps, "expected v2 Capabilities advertising image support");

    let png = make_test_png(MAX_ACP_MEDIA_CHUNK_BYTES * 2 + 321); // 3 chunks
    let jpg = make_test_jpeg(4096);
    let webp = make_test_webp(2048);

    let mid_png = upload_image_stop_and_wait(&mut stream, "u-png", "image/png", "shot.png", &png).await?;
    let mid_jpg = upload_image_stop_and_wait(&mut stream, "u-jpg", "image/jpeg", "pic.jpg", &jpg).await?;

    // 1b. Repeated `media_begin` while another upload is active -> `request_in_progress`,
    //     and `upload_id`-scoped `media_abort` on staged `u-extra` + stale `already_closed`
    //     NEVER disturbs active upload `u-active`!
    let mid_extra = upload_image_stop_and_wait(&mut stream, "u-extra", "image/webp", "ex.webp", &webp).await?;
    assert!(!mid_extra.is_empty());
    let b_act = encode_acp_media_begin_frame(&AcpMediaBegin {
        req_id: "mb-act".into(),
        upload_id: "u-active".into(),
        mime_type: "image/webp".into(),
        byte_len: webp.len() as u32,
        sha256: sha256_hex(&webp),
        name: "act.webp".into(),
    })
    .map_err(str::to_owned)?;
    stream.send_frame(&b_act).await?;
    let mid_act = loop {
        if let AcpAttachEvent::MediaAck { req_id, accepted, media_id, .. } =
            recv_acp_event(&mut stream, Duration::from_secs(5)).await?
            && req_id == "mb-act"
        {
            assert!(accepted);
            break media_id;
        }
    };
    // Duplicate begin while `u-active` is open -> `request_in_progress`!
    let b_dup = encode_acp_media_begin_frame(&AcpMediaBegin {
        req_id: "mb-dup".into(),
        upload_id: "u-dup".into(),
        mime_type: "image/webp".into(),
        byte_len: webp.len() as u32,
        sha256: sha256_hex(&webp),
        name: "dup.webp".into(),
    })
    .map_err(str::to_owned)?;
    stream.send_frame(&b_dup).await?;
    loop {
        if let AcpAttachEvent::MediaAck { req_id, accepted, code, .. } =
            recv_acp_event(&mut stream, Duration::from_secs(5)).await?
            && req_id == "mb-dup"
        {
            assert!(!accepted);
            assert_eq!(code, "request_in_progress");
            break;
        }
    }
    // Abort staged `u-extra` while `u-active` stays open!
    let ab_ex = encode_acp_media_abort_frame(&AcpMediaAbort {
        req_id: "ma-ex".into(),
        upload_id: "u-extra".into(),
    })
    .map_err(str::to_owned)?;
    stream.send_frame(&ab_ex).await?;
    loop {
        if let AcpAttachEvent::MediaAck { req_id, accepted, code, .. } =
            recv_acp_event(&mut stream, Duration::from_secs(5)).await?
            && req_id == "ma-ex"
        {
            assert!(accepted);
            assert_eq!(code, "ok");
            break;
        }
    }
    // Stale repeat abort on `u-extra` -> `already_closed`, still NOT disturbing `u-active`!
    let ab_stale = encode_acp_media_abort_frame(&AcpMediaAbort {
        req_id: "ma-stale".into(),
        upload_id: "u-extra".into(),
    })
    .map_err(str::to_owned)?;
    stream.send_frame(&ab_stale).await?;
    loop {
        if let AcpAttachEvent::MediaAck { req_id, accepted, code, .. } =
            recv_acp_event(&mut stream, Duration::from_secs(5)).await?
            && req_id == "ma-stale"
        {
            assert!(accepted);
            assert_eq!(code, "already_closed");
            break;
        }
    }
    // Out-of-order chunk on `u-active` (`seq=1` instead of `0`) -> terminal abort of ONLY `u-active`!
    let bad_chunk = encode_acp_media_chunk_frame(&AcpMediaChunk {
        req_id: "mc-badseq".into(),
        upload_id: "u-active".into(),
        seq: 1,
        data_b64: base64_encode(&webp),
    })
    .map_err(str::to_owned)?;
    stream.send_frame(&bad_chunk).await?;
    loop {
        if let AcpAttachEvent::MediaAck { req_id, accepted, code, .. } =
            recv_acp_event(&mut stream, Duration::from_secs(5)).await?
            && req_id == "mc-badseq"
        {
            assert!(!accepted);
            assert_eq!(code, "invalid_attachment");
            break;
        }
    }
    assert!(
        !c1.state_dir.join("acp-media").join(format!(".tmp.{mid_act}")).exists(),
        "terminal chunk error must clean active temp file"
    );

    // 1c. Prompt referencing a foreign/missing media_id MUST refuse `attachment_not_found`
    //     WITHOUT unlinking our valid staged `mid_png` / `mid_jpg`!
    let bad_prompt = encode_acp_prompt_frame(&AcpPromptSubmit {
        req_id: "p-bad-id".into(),
        text: "bad".into(),
        media_ids: vec![mid_png.clone(), "ffffffffffffffffffffffffffffffff".into()],
    })
    .map_err(str::to_owned)?;
    stream.send_frame(&bad_prompt).await?;
    loop {
        if let AcpAttachEvent::PromptAck { req_id, accepted, code, .. } =
            recv_acp_event(&mut stream, Duration::from_secs(5)).await?
            && req_id == "p-bad-id"
        {
            assert!(!accepted);
            assert_eq!(code, "attachment_not_found");
            break;
        }
    }
    assert!(c1.state_dir.join("acp-media").join(format!("{mid_png}.img")).exists());

    // 1d. Submit text + 2 valid staged images (`mid_png`, `mid_jpg`)!
    let p_ok = encode_acp_prompt_frame(&AcpPromptSubmit {
        req_id: "p-two-imgs".into(),
        text: "inspect two".into(),
        media_ids: vec![mid_png.clone(), mid_jpg.clone()],
    })
    .map_err(str::to_owned)?;
    stream.send_frame(&p_ok).await?;
    let mut saw_turn_start_atts = false;
    loop {
        match recv_acp_event(&mut stream, Duration::from_secs(8)).await? {
            AcpAttachEvent::TurnStart { attachments, .. } if !attachments.is_empty() => {
                assert_eq!(attachments.len(), 2);
                assert_eq!(attachments[0].name, "shot.png");
                assert_eq!(attachments[1].name, "pic.jpg");
                saw_turn_start_atts = true;
            }
            AcpAttachEvent::TurnEnd { .. } => break,
            _ => {}
        }
    }
    assert!(saw_turn_start_atts, "v2 TurnStart must include attachment summaries");

    // 1e. Submit image-only turn (`text == ""`, 1 WebP)!
    let mid_webp = upload_image_stop_and_wait(&mut stream, "u-webp", "image/webp", "only.webp", &webp).await?;
    let p_img_only = encode_acp_prompt_frame(&AcpPromptSubmit {
        req_id: "p-img-only".into(),
        text: String::new(),
        media_ids: vec![mid_webp],
    })
    .map_err(str::to_owned)?;
    stream.send_frame(&p_img_only).await?;
    loop {
        if let AcpAttachEvent::TurnEnd { .. } =
            recv_acp_event(&mut stream, Duration::from_secs(8)).await?
        {
            break;
        }
    }

    // Verify mock ACP logged exact `ContentBlock::Image` payloads (zero `uri`, exact SHA-256)!
    wait_state(&c1, Duration::from_secs(5), |s| {
        s.pending_interactive.is_empty() && s.acp_inflight.is_none()
    })
    .await?;
    let settled = status(&c1).await?.state;
    assert_eq!(settled.version, 1, "settled ACP state with 0 media must revert to version=1");
    let media_dir = c1.state_dir.join("acp-media");
    let remaining_blobs: Vec<_> = std::fs::read_dir(&media_dir)?
        .filter_map(|e| e.ok())
        .collect();
    assert!(
        remaining_blobs.is_empty(),
        "acp-media/ MUST be empty after turns settle: {remaining_blobs:?}"
    );
    let logs = read_log_entries(&log1);
    let prompts: Vec<_> = logs
        .iter()
        .filter(|e| e.get("method").and_then(|m| m.as_str()) == Some("session/prompt"))
        .collect();
    assert_eq!(prompts.len(), 2);
    let blocks0 = prompts[0]["params"]["prompt"]
        .as_array()
        .ok_or("missing prompt blocks 0")?;
    assert_eq!(blocks0.len(), 3);
    assert_eq!(blocks0[0]["type"], "text");
    assert_eq!(blocks0[1]["type"], "image");
    assert_eq!(blocks0[1]["mimeType"], "image/png");
    assert_eq!(blocks0[1]["has_uri"], false);
    assert_eq!(blocks0[1]["decoded_sha256"], sha256_hex(&png));
    assert_eq!(blocks0[2]["mimeType"], "image/jpeg");
    assert_eq!(blocks0[2]["has_uri"], false);
    assert_eq!(blocks0[2]["decoded_sha256"], sha256_hex(&jpg));
    let blocks1 = prompts[1]["params"]["prompt"]
        .as_array()
        .ok_or("missing prompt blocks 1")?;
    assert_eq!(blocks1.len(), 1, "image-only turn must omit empty text block");
    assert_eq!(blocks1[0]["type"], "image");
    assert_eq!(blocks1[0]["mimeType"], "image/webp");
    assert_eq!(blocks1[0]["decoded_sha256"], sha256_hex(&webp));

    // Detach cleanly (wait for server detach/EOF before reconnect so `attach_in_use`
    // can never race!), then confirm clean reattach works (`server.rs` proves 3rd-credit
    // `DecodeErr` deterministically behind a blocked writer with zero sleeps, `R3 P2-7`)!
    stream
        .send_frame(&AttachFrame {
            kind: "detach".into(),
            ..AttachFrame::default()
        })
        .await?;
    let det_dl = Instant::now() + Duration::from_secs(5);
    while Instant::now() < det_dl {
        match tokio::time::timeout(Duration::from_secs(2), stream.recv_frame()).await? {
            Ok(Some(f)) if f.kind == "detach" => break,
            Ok(None) => break,
            Ok(Some(_)) => {}
            Err(_) => break,
        }
    }
    drop(stream);
    let (_r_reatt, st_reatt) = client(&c1).attach_stream("acp-v16-e2e", 24, 80).await?;
    drop(st_reatt);
    stop_and_join(r1).await?;

    // 2. Non-empty object `promptCapabilities.image` (`{"maxBytes":1024}`) MUST fail closed
    //    to `agent_supports_images == false` and refuse `media_begin` (`acp_image_unsupported`)!
    let c2 = acp_cfg(
        home.path(),
        "acp-v16-badcap",
        format!(
            "/usr/bin/env MOCK_ACP_IMAGE_CAP=non_empty_obj python3 -u {}",
            script.display()
        ),
    )?;
    let r2 = start(c2.clone()).await?;
    let (_resp2, mut st2) = client(&c2).attach_stream("acp-v16-badcap", 24, 80).await?;
    loop {
        match recv_acp_event(&mut st2, Duration::from_secs(5)).await? {
            AcpAttachEvent::Capabilities {
                supports_image_attachments,
                agent_supports_images,
                ..
            } => {
                assert!(supports_image_attachments);
                assert!(!agent_supports_images, "non-empty object image cap must fail closed");
            }
            AcpAttachEvent::ReplayEnd { .. } => break,
            _ => {}
        }
    }
    let err_begin = upload_image_stop_and_wait(&mut st2, "u-nope", "image/png", "no.png", &png)
        .await
        .err()
        .ok_or("expected acp_image_unsupported")?;
    assert!(err_begin.to_string().contains("acp_image_unsupported"), "{err_begin}");
    drop(st2);
    stop_and_join(r2).await?;

    // 3. `wait_only` refuses image admission AND startup with queued media;
    //    production `auto` with persistent `wait` subscriber strips media metadata,
    //    delivers text to waiter, NEVER claims image item, then ACP dispatches image item;
    //    external `enqueue` does NOT dedup into human image item;
    //    legacy v1 (`attach_acp_v2 = false`) strips attachments from attach response!
    let log3 = home.path().join("v16-auto-v1.log");
    let mut c3 = acp_cfg(
        home.path(),
        "acp-v16-auto-v1",
        format!(
            "/usr/bin/env MOCK_ACP_IMAGE_CAP=bool_true MOCK_ACP_LOG={} python3 -u {}",
            log3.display(),
            script.display()
        ),
    )?;
    c3.interactive_delivery = WireInteractiveDelivery::Auto;
    let r3 = start(c3.clone()).await?;
    // Hold fence so queued items stay visible for v1 + external-dedup + Tier-1 checks!
    assert_eq!(call(&c3, "hold", |_| {}).await?.code, "ok");

    let (_r3a, mut st3) = client(&c3).attach_stream("acp-v16-auto-v1", 24, 80).await?;
    loop {
        if matches!(
            recv_acp_event(&mut st3, Duration::from_secs(5)).await?,
            AcpAttachEvent::ReplayEnd { .. }
        ) {
            break;
        }
    }
    let mid_held = upload_image_stop_and_wait(&mut st3, "u-held", "image/png", "held.png", &png).await?;
    let p_held = encode_acp_prompt_frame(&AcpPromptSubmit {
        req_id: "p-held".into(),
        text: "same text".into(),
        media_ids: vec![mid_held],
    })
    .map_err(str::to_owned)?;
    st3.send_frame(&p_held).await?;
    let held_item_id = loop {
        if let AcpAttachEvent::PromptAck { req_id, accepted, detail, .. } =
            recv_acp_event(&mut st3, Duration::from_secs(5)).await?
            && req_id == "p-held"
        {
            assert!(accepted);
            break detail.split_whitespace().nth(1).unwrap_or("").to_owned();
        }
    };
    // External enqueue with IDENTICAL text MUST NOT dedup/merge into human image item!
    enqueue(&c3, "ext-same-text", "same text").await?;
    let st_q = status(&c3).await?.state;
    assert_eq!(st_q.pending_interactive.len(), 2);
    // Explicit ID colliding with human image item MUST return `request_conflict`!
    let conflict_resp = call(&c3, "enqueue", |r| {
        r.notice = Notice {
            id: held_item_id.clone(),
            prompt: "collide".into(),
            ..Notice::default()
        };
    })
    .await?;
    assert_eq!(conflict_resp.code, "request_conflict");

    // Raw legacy v1 attach while v2 is active (`attach_in_use`) MUST strip attachments!
    {
        let mut raw_v1 = UnixStream::connect(&c3.host_socket).await?;
        let req = serde_json::json!({
            "op": "attach",
            "execution": "acp-v16-auto-v1",
            "attach_acp_v2": false,
            "attach_rows": 24,
            "attach_cols": 80
        });
        raw_v1.write_all(format!("{req}\n").as_bytes()).await?;
        let mut line = String::new();
        BufReader::new(&mut raw_v1).read_line(&mut line).await?;
        let v1_resp: sanctuary_wire::Response = serde_json::from_str(&line)?;
        assert_eq!(v1_resp.code, "attach_in_use");
        assert!(
            v1_resp
                .state
                .pending_interactive
                .iter()
                .all(|i| i.attachments.is_empty()),
            "legacy v1 attach refusal MUST strip attachments"
        );
    }
    drop(st3);

    // Production `auto` + PERSISTENT Tier-1 `wait_stream` (`P2-6`):
    // 1. Register persistent waiter (verified via `wait_subscribers == 1`),
    // 2. Release fence -> waiter receives ONLY `ext-same-text` with stripped attachments,
    // 3. ACK delivery while KEEPING `wait_stream` CONNECTED (`wait_subscribers == 1`!),
    // 4. Verify ACP STILL dispatches and completes the queued image item while the
    //    persistent waiter remains connected (proving `has_tier1_wait_eligible_items`),
    //    and the waiter receives ZERO image items!
    let mut ws = client(&c3)
        .wait_stream("acp-v16-auto-v1", Duration::from_secs(5))
        .await?;
    assert!(
        ws.armed_state()
            .pending_interactive
            .iter()
            .all(|i| i.attachments.is_empty()),
        "persistent wait_stream armed_state MUST strip pending attachments"
    );
    wait_state(&c3, Duration::from_secs(3), |s| s.wait_subscribers == 1).await?;
    assert_eq!(call(&c3, "release", |_| {}).await?.code, "ok");
    match ws.next_event().await? {
        Some(sanctuary_transport::WaitStreamEvent::Batch { delivery, state }) => {
            assert_eq!(delivery.items.len(), 1);
            assert_eq!(delivery.items[0].id, "ext-same-text");
            assert!(
                state
                    .pending_interactive
                    .iter()
                    .all(|i| i.attachments.is_empty()),
                "Tier-1 wait_stream delivery state MUST strip pending attachments"
            );
            let acked = ws.ack(&delivery.delivery_id).await?;
            assert!(
                acked
                    .pending_interactive
                    .iter()
                    .all(|i| i.attachments.is_empty()),
                "Tier-1 wait_stream ACK state MUST strip pending attachments"
            );
        }
        other => return Err(format!("expected WaitStreamEvent::Batch, got {other:?}").into()),
    }
    // Keep `ws` alive & connected while ACP dispatches the image-bearing item!
    assert_eq!(status(&c3).await?.state.wait_subscribers, 1);
    let st_after_img = wait_state(&c3, Duration::from_secs(8), |s| {
        s.pending_interactive.is_empty() && s.acp_inflight.is_none()
    })
    .await?;
    // Gate-2 R2 P2-9: prove ACTUAL image delivery & settlement (NOT quarantine!),
    // with open fence, empty quarantine, continued waiter registration, and exact PNG SHA-256!
    assert_eq!(st_after_img.fence, Some(WireFence::Open));
    assert!(st_after_img.acp_media_quarantined_reason.is_empty());
    assert_eq!(st_after_img.version, 1);
    assert_eq!(st_after_img.wait_subscribers, 1);
    let logs3 = read_log_entries(&log3);
    let prompts3: Vec<_> = logs3
        .iter()
        .filter(|e| e.get("method").and_then(|m| m.as_str()) == Some("session/prompt"))
        .collect();
    assert_eq!(prompts3.len(), 1, "mock ACP must have received the queued image prompt");
    let blocks3 = prompts3[0]["params"]["prompt"]
        .as_array()
        .ok_or("missing prompt blocks in log3")?;
    assert_eq!(blocks3.len(), 2);
    assert_eq!(blocks3[1]["type"], "image");
    assert_eq!(blocks3[1]["mimeType"], "image/png");
    assert_eq!(blocks3[1]["decoded_sha256"], sha256_hex(&png));
    // Confirm the persistent waiter received NO image delivery while ACP ran it!
    let no_img = tokio::time::timeout(Duration::from_millis(200), ws.next_event()).await;
    assert!(
        no_img.is_err(),
        "persistent wait_stream must NOT receive image items: {no_img:?}"
    );
    drop(ws);
    stop_and_join(r3).await?;

    // 4. `wait_only` delivery mode refuses media admission (`acp_image_unsupported`)!
    let mut c4 = acp_cfg(
        home.path(),
        "acp-v16-waitonly",
        format!(
            "/usr/bin/env MOCK_ACP_IMAGE_CAP=bool_true python3 -u {}",
            script.display()
        ),
    )?;
    c4.interactive_delivery = WireInteractiveDelivery::WaitOnly;
    let r4 = start(c4.clone()).await?;
    let (_r4a, mut st4) = client(&c4).attach_stream("acp-v16-waitonly", 24, 80).await?;
    loop {
        if matches!(
            recv_acp_event(&mut st4, Duration::from_secs(5)).await?,
            AcpAttachEvent::ReplayEnd { .. }
        ) {
            break;
        }
    }
    let wo_err = upload_image_stop_and_wait(&mut st4, "u-wo", "image/png", "wo.png", &png)
        .await
        .err()
        .ok_or("expected acp_image_unsupported in wait_only")?;
    assert!(wo_err.to_string().contains("acp_image_unsupported"), "{wo_err}");
    drop(st4);
    stop_and_join(r4).await?;

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acp_v16_large_stdin_replay_and_cross_backend_matrix() -> TestResult {
    let home = tmp_home()?;
    let script = write_mock_acp(home.path(), "mock-acp-v16-heavy.py")?;

    // 1. Cross-backend direct `start` & `start --fresh` refusals (both directions)
    //    AND same-backend ACP direct recovery with `acp_inflight` (`R3 P1-2`)!
    let png = make_test_png(128);
    let png_sha = sha256_hex(&png);
    let seeded_mid = "0123456789abcdef0123456789abcdef".to_owned();
    let c_x = acp_cfg(
        home.path(),
        "acp-v16-cross",
        format!(
            "/usr/bin/env MOCK_ACP_IMAGE_CAP=bool_true python3 -u {}",
            script.display()
        ),
    )?;
    {
        create_private_state_dir(home.path(), &c_x.state_dir)?;
        let store = SessionStore::open(&c_x.state_dir)?;
        let mut s = State {
            version: 5,
            epoch: 2,
            execution: "acp-v16-cross".into(),
            adapter: "json-fixture".into(),
            selection: Selection {
                vendor: "fixture".into(),
                model: "fixture-model".into(),
                reasoning: "medium".into(),
            },
            mode: Some(WireMode::Interactive),
            interactive_backend: Some(WireInteractiveBackend::Acp),
            fence: Some(WireFence::Open),
            input_state: Some(WireInputState::Idle),
            access_mode: Some(WireAccessMode::Local),
            acp_session_id: "sid-cross".into(),
            acp_inflight: Some(AcpInflightTurn {
                item_id: "h-1".into(),
                item_rev: 1,
                source: "human".into(),
                acp_session_id: "sid-cross".into(),
                rpc_id: 1,
                started_at: String::new(),
            }),
            ..State::default()
        };
        s.pending_interactive.make_mut().push(InteractiveQueueItem {
            id: "h-1".into(),
            rev: 1,
            source: "human".into(),
            prompt: "keep me".into(),
            attachments: vec![AcpImageAttachment {
                media_id: seeded_mid.clone(),
                mime_type: "image/png".into(),
                byte_len: png.len() as u32,
                sha256: png_sha.clone(),
                name: "keep.png".into(),
            }],
            ..InteractiveQueueItem::default()
        });
        store.write(&s)?;
    }
    // Cross-backend `native` (both normal & `--fresh`) MUST refuse `reconciliation_required`
    // BEFORE `store.reset()`, leaving `state.json` completely intact!
    for fresh in [false, true] {
        let mut c_nat = c_x.clone();
        c_nat.interactive_backend = WireInteractiveBackend::Native;
        c_nat.fresh = fresh;
        let err = run_host(c_nat)
            .await
            .err()
            .ok_or("expected cross-backend refusal")?;
        assert_eq!(err.code(), "reconciliation_required", "fresh={fresh}");
        assert!(c_x.state_dir.join("state.json").exists(), "fresh={fresh} must NOT reset state.json");
    }
    // Same-backend ACP direct recovery with `acp_inflight` MUST SUCCEED (`R3 P1-2`),
    // entering `fence = Unknown` for explicit operator reconciliation!
    let r_rec = start(c_x.clone()).await?;
    let st_rec = status(&c_x).await?.state;
    assert_eq!(st_rec.fence, Some(WireFence::Unknown));
    assert!(st_rec.acp_inflight.is_some());
    stop_and_join(r_rec).await?;

    // Opposite direction: native `pending_pty_submit` refuses direct `start --fresh` to ACP!
    let mut c_nat_seed = cfg(home.path(), "nat-to-acp-fresh")?;
    c_nat_seed.mode = WireMode::Interactive;
    c_nat_seed.interactive_backend = WireInteractiveBackend::Acp;
    c_nat_seed.fresh = true;
    c_nat_seed.cmd = Some(format!("python3 -u {}", script.display()));
    {
        create_private_state_dir(home.path(), &c_nat_seed.state_dir)?;
        let store = SessionStore::open(&c_nat_seed.state_dir)?;
        let s = State {
            version: 1,
            epoch: 1,
            execution: "nat-to-acp-fresh".into(),
            adapter: "json-fixture".into(),
            selection: Selection {
                vendor: "fixture".into(),
                model: "fixture-model".into(),
                reasoning: "medium".into(),
            },
            mode: Some(WireMode::Interactive),
            interactive_backend: Some(WireInteractiveBackend::Native),
            fence: Some(WireFence::Open),
            input_state: Some(WireInputState::Idle),
            access_mode: Some(WireAccessMode::Local),
            pending_pty_submit: Some(PendingPtySubmit {
                items: vec![PendingPtySubmitItem {
                    id: "p1".into(),
                    rev: 1,
                    ..PendingPtySubmitItem::default()
                }],
                phase: PendingSubmitPhase::Submit,
                created_at: "2026-12-29T00:00:00Z".into(),
                ..PendingPtySubmit::default()
            }),
            ..State::default()
        };
        store.write(&s)?;
    }
    let err_opp = run_host(c_nat_seed.clone())
        .await
        .err()
        .ok_or("expected native->acp --fresh refusal")?;
    assert_eq!(err_opp.code(), "reconciliation_required");
    assert!(c_nat_seed.state_dir.join("state.json").exists());

    // 2. `session/load` replaying a `5.6 MiB` image `session/update` SUCCEEDS cleanly;
    //    trailing `"id"` inside `> 1 MiB` replay AND `> 16 MiB` replay FAIL CLOSED!
    for (label, env_flag, expect_ok) in [
        ("replay_5_6mib_ok", "MOCK_ACP_REPLAY_IMAGE_BYTES=5600000", true),
        ("replay_bad_id_fail", "MOCK_ACP_REPLAY_BAD_ID=1", false),
        ("replay_over_16m_fail", "MOCK_ACP_REPLAY_OVER_16M=1", false),
    ] {
        let exec = format!("acp-v16-{label}");
        let c_rep = acp_cfg(
            home.path(),
            &exec,
            format!("/usr/bin/env {env_flag} python3 -u {}", script.display()),
        )?;
        {
            create_private_state_dir(home.path(), &c_rep.state_dir)?;
            let store = SessionStore::open(&c_rep.state_dir)?;
            let s = State {
                version: 1,
                epoch: 1,
                execution: exec.clone(),
                adapter: "json-fixture".into(),
                selection: Selection {
                    vendor: "fixture".into(),
                    model: "fixture-model".into(),
                    reasoning: "medium".into(),
                },
                mode: Some(WireMode::Interactive),
                interactive_backend: Some(WireInteractiveBackend::Acp),
                fence: Some(WireFence::Open),
                input_state: Some(WireInputState::Idle),
                access_mode: Some(WireAccessMode::Local),
                acp_session_id: "sid-replay-test".into(),
                ..State::default()
            };
            store.write(&s)?;
        }
        if expect_ok {
            let r_rep = start(c_rep.clone()).await?;
            let st = wait_state(&c_rep, Duration::from_secs(6), |s| {
                s.acp_session_id == "sid-replay-test" && s.fence == Some(WireFence::Open)
            })
            .await?;
            assert_eq!(st.input_state, Some(WireInputState::Idle), "{label}");
            stop_and_join(r_rep).await?;
        } else {
            let err = run_host(c_rep.clone())
                .await
                .err()
                .ok_or_else(|| format!("{label}: expected fail-closed session/load rejection"))?;
            assert!(
                matches!(
                    err.code(),
                    "acp_line_too_large" | "acp_oversized_frame" | "acp_protocol_error"
                ),
                "{label}: unexpected fail-closed code: {}",
                err.code()
            );
            // Explicit `--fresh-acp-session` recovery bypasses oversized `session/load` cleanly!
            let mut c_fresh_sid = c_rep.clone();
            c_fresh_sid.fresh_acp_session = true;
            let r_fresh = start(c_fresh_sid.clone()).await?;
            let st_f = status(&c_fresh_sid).await?.state;
            assert_ne!(st_f.acp_session_id, "sid-replay-test");
            stop_and_join(r_fresh).await?;
        }
    }

    // 3. Large 2x 4 MiB max-size turn (`8 MiB` total, ~10.7 MiB JSON-RPC line) with
    //    slow reader SUCCEEDS cleanly; deterministic partial-write EOF AND `5s` stall
    //    timeout fail closed (`fence = Unknown`, blobs retained, child dead)!
    let big_png = make_test_png(MAX_ACP_IMAGE_BYTES);
    let log_big = home.path().join("v16-big.log");
    let c_big = acp_cfg(
        home.path(),
        "acp-v16-big",
        format!(
            "/usr/bin/env MOCK_ACP_IMAGE_CAP=bool_true MOCK_ACP_SLOW_STDIN_READER=1 MOCK_ACP_LOG={} python3 -u {}",
            log_big.display(),
            script.display()
        ),
    )?;
    let r_big = start(c_big.clone()).await?;
    let (_rb, mut stb) = client(&c_big).attach_stream("acp-v16-big", 24, 80).await?;
    loop {
        if matches!(
            recv_acp_event(&mut stb, Duration::from_secs(5)).await?,
            AcpAttachEvent::ReplayEnd { .. }
        ) {
            break;
        }
    }
    let m1 = upload_image_stop_and_wait(&mut stb, "u-4m-1", "image/png", "b1.png", &big_png).await?;
    let m2 = upload_image_stop_and_wait(&mut stb, "u-4m-2", "image/png", "b2.png", &big_png).await?;
    let p_big = encode_acp_prompt_frame(&AcpPromptSubmit {
        req_id: "p-8m".into(),
        text: "max turn".into(),
        media_ids: vec![m1, m2],
    })
    .map_err(str::to_owned)?;
    stb.send_frame(&p_big).await?;
    loop {
        if let AcpAttachEvent::TurnEnd { stop_reason, .. } =
            recv_acp_event(&mut stb, Duration::from_secs(20)).await?
        {
            assert_eq!(stop_reason, "end_turn");
            break;
        }
    }
    wait_state(&c_big, Duration::from_secs(5), |s| {
        s.pending_interactive.is_empty() && s.acp_inflight.is_none()
    })
    .await?;
    drop(stb);
    stop_and_join(r_big).await?;

    // 4. Deterministic partial-write EOF (`MOCK_ACP_PARTIAL_STDIN_EOF=1`, isolated
    //    `os.close(0)` with child sleeping 30s!) AND `5s` stall timeout
    //    (`MOCK_ACP_STALL_STDIN_FOREVER=1`): asserts exact write failure log,
    //    ZERO `TurnEnd` events, retained blobs + `acp_inflight`, `fence = Unknown`,
    //    and confirmed child termination (`P2-7`)!
    for (label, env_flag, expected_log_token) in [
        ("partial_eof", "MOCK_ACP_PARTIAL_STDIN_EOF=1", "acp_stdin_write_failed"),
        ("stall_timeout", "MOCK_ACP_STALL_STDIN_FOREVER=1", "acp_stdin_write_timeout"),
    ] {
        let exec = format!("acp-v16-{label}");
        let c_wf = acp_cfg(
            home.path(),
            &exec,
            format!(
                "/usr/bin/env MOCK_ACP_IMAGE_CAP=bool_true {env_flag} python3 -u {}",
                script.display()
            ),
        )?;
        let r_wf = start(c_wf.clone()).await?;
        let (_rwf, mut stwf) = client(&c_wf).attach_stream(&exec, 24, 80).await?;
        loop {
            if matches!(
                recv_acp_event(&mut stwf, Duration::from_secs(5)).await?,
                AcpAttachEvent::ReplayEnd { .. }
            ) {
                break;
            }
        }
        let m_wf = upload_image_stop_and_wait(&mut stwf, "u-wf", "image/png", "wf.png", &big_png).await?;
        let child_pid = status(&c_wf).await?.state.runner_pid;
        let p_wf = encode_acp_prompt_frame(&AcpPromptSubmit {
            req_id: "p-wf".into(),
            text: "write fail".into(),
            media_ids: vec![m_wf.clone()],
        })
        .map_err(str::to_owned)?;
        stwf.send_frame(&p_wf).await?;

        // Drain attach events while waiting for `fence == Unknown`, asserting 0 `TurnEnd`!
        let mut saw_turn_end = false;
        let wf_dl = Instant::now() + Duration::from_secs(15);
        let st_unk = loop {
            if let Ok(Ok(Some(f))) =
                tokio::time::timeout(Duration::from_millis(80), stwf.recv_frame()).await
                && f.kind == "acp_event"
                && let Ok(ev) = serde_json::from_slice::<AcpAttachEvent>(&f.data)
                && matches!(ev, AcpAttachEvent::TurnEnd { .. })
            {
                saw_turn_end = true;
            }
            let cur = status(&c_wf).await?.state;
            if cur.fence == Some(WireFence::Unknown) && cur.acp_inflight.is_some() {
                break cur;
            }
            if Instant::now() >= wf_dl {
                return Err(format!("{label}: timed out waiting for fence=Unknown").into());
            }
        };
        // Drain any remaining buffered events for 150ms to confirm ZERO late `TurnEnd`!
        let drain_dl = Instant::now() + Duration::from_millis(150);
        while Instant::now() < drain_dl {
            match tokio::time::timeout(Duration::from_millis(30), stwf.recv_frame()).await {
                Ok(Ok(Some(f))) if f.kind == "acp_event" => {
                    if let Ok(AcpAttachEvent::TurnEnd { .. }) =
                        serde_json::from_slice::<AcpAttachEvent>(&f.data)
                    {
                        saw_turn_end = true;
                    }
                }
                _ => break,
            }
        }
        assert!(!saw_turn_end, "{label}: indeterminate write failure MUST emit 0 TurnEnd");
        assert_eq!(st_unk.version, 5, "{label}: retained media state must keep version=5");
        assert!(
            c_wf.state_dir.join("acp-media").join(format!("{m_wf}.img")).exists(),
            "{label}: indeterminate stdin write failure MUST retain blob"
        );
        let host_log = std::fs::read_to_string(c_wf.state_dir.join("host.log"))?;
        assert!(
            host_log.contains(expected_log_token),
            "{label}: host.log must record exact failure token {expected_log_token}: {host_log}"
        );
        assert!(
            child_pid > 1,
            "{label}: expected valid ACP child PID before checking termination, got {child_pid}"
        );
        let dead_deadline = Instant::now() + Duration::from_secs(5);
        while pid_is_alive(child_pid) && Instant::now() < dead_deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(!pid_is_alive(child_pid), "{label}: child PID {child_pid} must be reaped");
        drop(stwf);
        stop_and_join(r_wf).await?;
    }

    // 4b. Gate-2 R2 P2-7: BOTH ordinary direct startup (`fresh=false`) AND `--fresh`
    //     (`fresh=true`) MUST normalize unreadable/corrupt prior `state.json` to
    //     `reconciliation_required` while preserving `state.json` bytes untouched!
    {
        use std::os::unix::fs::PermissionsExt;
        let c_corr = acp_cfg(
            home.path(),
            "acp-v16-corrupt-prior",
            format!("python3 -u {}", script.display()),
        )?;
        create_private_state_dir(home.path(), &c_corr.state_dir)?;
        let corrupt_bytes = b"{not-valid-json";
        let state_path = c_corr.state_dir.join("state.json");
        std::fs::write(&state_path, corrupt_bytes)?;
        std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o600))?;
        for fresh in [false, true] {
            let mut c_try = c_corr.clone();
            c_try.fresh = fresh;
            let err = run_host(c_try)
                .await
                .err()
                .ok_or_else(|| format!("expected reconciliation_required on corrupt state fresh={fresh}"))?;
            assert_eq!(err.code(), "reconciliation_required", "fresh={fresh}");
            assert_eq!(
                std::fs::read(&state_path)?,
                corrupt_bytes,
                "fresh={fresh} must preserve unreadable state.json untouched"
            );
        }
    }

    // 5. Real persistent media quarantine lifecycle across ordinary `stop` -> restart
    //    `--resume-stopped` -> `release` -> normal dispatch (`P1-6` + `P2-4`),
    //    verifying BOTH `input_state == Idle` AND `input_state == Unknown` are
    //    strictly preserved through same-backend resume before `release`!
    {
        let exec_q = "acp-v16-quar-life";
        let c_q_img = acp_cfg(
            home.path(),
            exec_q,
            format!(
                "/usr/bin/env MOCK_ACP_IMAGE_CAP=bool_true python3 -u {}",
                script.display()
            ),
        )?;
        let r_q1 = start(c_q_img.clone()).await?;
        assert_eq!(call(&c_q_img, "hold", |_| {}).await?.code, "ok");
        let (_rq1, mut stq1) = client(&c_q_img).attach_stream(exec_q, 24, 80).await?;
        loop {
            if matches!(
                recv_acp_event(&mut stq1, Duration::from_secs(5)).await?,
                AcpAttachEvent::ReplayEnd { .. }
            ) {
                break;
            }
        }
        let mq = upload_image_stop_and_wait(&mut stq1, "u-ql", "image/png", "ql.png", &png).await?;
        let pq = encode_acp_prompt_frame(&AcpPromptSubmit {
            req_id: "p-ql".into(),
            text: "will quarantine".into(),
            media_ids: vec![mq.clone()],
        })
        .map_err(str::to_owned)?;
        stq1.send_frame(&pq).await?;
        loop {
            if let AcpAttachEvent::PromptAck { req_id, accepted, .. } =
                recv_acp_event(&mut stq1, Duration::from_secs(5)).await?
                && req_id == "p-ql"
            {
                assert!(accepted);
                break;
            }
        }
        drop(stq1);
        stop_and_join(r_q1).await?;

        // Restart with an agent that does NOT support images -> release -> hits
        // pre-dispatch `acp_image_unsupported` persistent quarantine (`fence = Unknown`,
        // `input_state = Idle`)!
        let mut c_q_noimg = acp_cfg(
            home.path(),
            exec_q,
            format!(
                "/usr/bin/env MOCK_ACP_IMAGE_CAP=none python3 -u {}",
                script.display()
            ),
        )?;
        c_q_noimg.resume_stopped = true;
        let r_q2 = start(c_q_noimg.clone()).await?;
        assert_eq!(call(&c_q_noimg, "release", |_| {}).await?.code, "ok");
        let st_quar = wait_state(&c_q_noimg, Duration::from_secs(6), |s| {
            s.acp_media_quarantined_reason == "acp_image_unsupported"
                && s.fence == Some(WireFence::Unknown)
        })
        .await?;
        assert_eq!(st_quar.version, 5);
        assert_eq!(st_quar.input_state, Some(WireInputState::Idle));
        assert!(st_quar.pending_interactive.is_empty());

        // Perform an ORDINARY UNTARGETED `stop` while persistently quarantined!
        stop_and_join(r_q2).await?;

        // Cross-backend `native` restart MUST still refuse `reconciliation_required`!
        let mut c_q_nat = c_q_noimg.clone();
        c_q_nat.interactive_backend = WireInteractiveBackend::Native;
        let err_nat = run_host(c_q_nat)
            .await
            .err()
            .ok_or("expected cross-backend refusal on stopped quarantined ACP seat")?;
        assert_eq!(err_nat.code(), "reconciliation_required");

        // Same-backend ACP restart with `--resume-stopped` MUST succeed, clearing
        // ONLY `stop_requested` while STRICTLY preserving `fence = Unknown`,
        // `input_state = Idle` (NOT overwritten to `Unknown`!), `acp_media_quarantined_reason`,
        // and `version = 5` with a healthy ACP child!
        let r_q3 = start(c_q_noimg.clone()).await?;
        let st_resumed = status(&c_q_noimg).await?.state;
        assert!(!st_resumed.stop_requested, "ordinary stop latch must clear on same-backend ACP resume");
        assert_eq!(st_resumed.fence, Some(WireFence::Unknown), "quarantine Unknown fence MUST survive resume");
        assert_eq!(
            st_resumed.input_state,
            Some(WireInputState::Idle),
            "persisted Idle input_state MUST NOT be overwritten during quarantine resume (P2-4)"
        );
        assert_eq!(st_resumed.acp_media_quarantined_reason, "acp_image_unsupported");
        assert_eq!(st_resumed.version, 5);
        assert!(st_resumed.runner_pid > 1, "healthy ACP child must publish after quarantine resume");

        // Explicit operator `release` clears quarantine, reopens fence & reverts `version == 1`!
        assert_eq!(call(&c_q_noimg, "release", |_| {}).await?.code, "ok");
        let st_clear = status(&c_q_noimg).await?.state;
        assert!(st_clear.acp_media_quarantined_reason.is_empty());
        assert_eq!(st_clear.fence, Some(WireFence::Open));
        assert_eq!(st_clear.input_state, Some(WireInputState::Idle));
        assert_eq!(st_clear.version, 1);

        enqueue(&c_q_noimg, "post-quar-ok", "hello after release").await?;
        wait_state(&c_q_noimg, Duration::from_secs(6), |s| {
            s.pending_interactive.is_empty() && s.acp_inflight.is_none()
        })
        .await?;
        stop_and_join(r_q3).await?;

        // Second fixture (`P2-4`): quarantined seat with persisted `input_state == Unknown`
        // preserves `Unknown` across `stop -> --resume-stopped` and reconciles `Unknown -> Idle` on `release`!
        let exec_qu = "acp-v16-quar-unk";
        let mut c_qu = acp_cfg(
            home.path(),
            exec_qu,
            format!("python3 -u {}", script.display()),
        )?;
        c_qu.resume_stopped = true;
        {
            create_private_state_dir(home.path(), &c_qu.state_dir)?;
            let store = SessionStore::open(&c_qu.state_dir)?;
            let s = State {
                version: 5,
                epoch: 2,
                execution: exec_qu.into(),
                adapter: "json-fixture".into(),
                selection: Selection {
                    vendor: "fixture".into(),
                    model: "fixture-model".into(),
                    reasoning: "medium".into(),
                },
                mode: Some(WireMode::Interactive),
                interactive_backend: Some(WireInteractiveBackend::Acp),
                fence: Some(WireFence::Unknown),
                input_state: Some(WireInputState::Unknown),
                stop_requested: true,
                access_mode: Some(WireAccessMode::Local),
                acp_media_quarantined_reason: "acp_media_corrupt".into(),
                ..State::default()
            };
            store.write(&s)?;
        }
        let r_qu = start(c_qu.clone()).await?;
        let st_qu = status(&c_qu).await?.state;
        assert!(!st_qu.stop_requested);
        assert_eq!(st_qu.fence, Some(WireFence::Unknown));
        assert_eq!(
            st_qu.input_state,
            Some(WireInputState::Unknown),
            "persisted Unknown input_state MUST remain Unknown before explicit release"
        );
        assert_eq!(st_qu.acp_media_quarantined_reason, "acp_media_corrupt");
        assert_eq!(call(&c_qu, "release", |_| {}).await?.code, "ok");
        let st_qu_rel = status(&c_qu).await?.state;
        assert_eq!(st_qu_rel.fence, Some(WireFence::Open));
        assert_eq!(st_qu_rel.input_state, Some(WireInputState::Idle));
        assert_eq!(st_qu_rel.version, 1);
        stop_and_join(r_qu).await?;
    }

    Ok(())
}
