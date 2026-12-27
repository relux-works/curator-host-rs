//! Zero FD-leak, nested-safe `--detach` daemonization (`HS-RSHELL-005`).

use crate::{
    ControlClient, DetachConfig, DetachReceipt, TransportError,
    ipc::{self, SocketProbe},
    util,
};
use nix::{
    fcntl::{FcntlArg, FdFlag, fcntl},
    sys::signal::{Signal, kill},
    unistd::Pid,
};
use sanctuary_wire::Request;
use std::{
    fs::{DirBuilder, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use tokio::net::UnixStream;

const LOG_TAIL: usize = 2048;
const POLL: Duration = Duration::from_millis(50);

/// Creates any missing directory components down to `dir` with mode `0700` so
/// fresh homes and session trees satisfy private-directory checks even under
/// permissive process umasks (`022`). Pre-existing ancestor directories are
/// left untouched.
pub(crate) fn create_private_dir_tree(dir: &Path) -> Result<(), TransportError> {
    if dir.exists() {
        return Ok(());
    }
    let mut missing = Vec::new();
    let mut cur = dir;
    while !cur.exists() {
        missing.push(cur.to_path_buf());
        match cur.parent().filter(|p| !p.as_os_str().is_empty()) {
            Some(parent) => cur = parent,
            None => break,
        }
    }
    for component in missing.into_iter().rev() {
        match DirBuilder::new().mode(0o700).create(&component) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Checks every alternate default `$HOME` migration root for an already-live
/// instance of `execution` OR an unresolved process-group custody interlock
/// (`custody.unresolved`, `HS-ACP-010`). Must run under the cross-root
/// admission lock BEFORE creating detached logs or opening `SessionStore`.
pub(crate) async fn check_alternate_home_conflict(
    active_home: &Path,
    execution: &str,
    own_socket: &Path,
) -> Result<(), TransportError> {
    let user_home = std::env::var_os("HOME");
    check_alternate_home_conflict_with_home(active_home, user_home.as_deref(), execution, own_socket)
        .await
}

pub(crate) async fn check_alternate_home_conflict_with_home(
    active_home: &Path,
    user_home: Option<&std::ffi::OsStr>,
    execution: &str,
    own_socket: &Path,
) -> Result<(), TransportError> {
    let alt_roots = sanctuary_store::try_alternate_default_home_roots_with(active_home, user_home)
        .map_err(|_| {
            TransportError::coded(
                "acp_cleanup_failed",
                format!(
                    "failed to inspect alternate default home roots for execution {:?}",
                    execution
                ),
            )
        })?;
    for alt_home in alt_roots {
        let alt_paths =
            sanctuary_store::resolve_session_paths(Some(&alt_home), execution, None, None, None)
                .map_err(|_| {
                    TransportError::coded(
                        "acp_cleanup_failed",
                        format!(
                            "failed to resolve alternate session paths under {}",
                            alt_home.display()
                        ),
                    )
                })?;
        if alt_paths.host_socket != own_socket {
            match ipc::probe_socket(&alt_paths.host_socket).await {
                Ok(SocketProbe::Live) => {
                    return Err(TransportError::coded(
                        "host_already_active",
                        format!(
                            "execution {:?} is already live under alternate home {} ({})",
                            execution,
                            alt_home.display(),
                            alt_paths.host_socket.display()
                        ),
                    ));
                }
                Ok(SocketProbe::Absent | SocketProbe::Stale) => {}
                Err(err) => {
                    return Err(TransportError::coded(
                        "host_already_active",
                        format!(
                            "failed to probe alternate socket {} for execution {:?}: {err}",
                            alt_paths.host_socket.display(),
                            execution
                        ),
                    ));
                }
            }
        }
        match sanctuary_store::probe_alternate_session_dir(&alt_paths.state_dir) {
            Ok(sanctuary_store::AlternateDirStatus::Clear) => {}
            Ok(sanctuary_store::AlternateDirStatus::LockHeld) => {
                return Err(TransportError::coded(
                    "host_already_active",
                    format!(
                        "execution {:?} holds host.lock under alternate home {}",
                        execution,
                        alt_home.display()
                    ),
                ));
            }
            Ok(sanctuary_store::AlternateDirStatus::CustodyUnresolved) | Err(_) => {
                return Err(TransportError::coded(
                    "acp_cleanup_failed",
                    format!(
                        "execution {:?} has unresolved process-group custody under alternate home {}",
                        execution,
                        alt_home.display()
                    ),
                ));
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChildPoll {
    /// Positive kernel confirmation (`waitpid(WNOHANG) == 0`) that our direct
    /// child is still unreaped and owns its numeric PID.
    Alive,
    /// Direct child was reaped (`Ok(Some(_))`) OR wait ownership was lost
    /// (`ECHILD`/non-`EINTR` error): treat as terminal and NEVER issue any
    /// numeric signal to the cached PID.
    GoneOrUnowned,
}

fn poll_child_alive(child: &mut std::process::Child) -> ChildPoll {
    loop {
        match child.try_wait() {
            Ok(None) => return ChildPoll::Alive,
            Ok(Some(_)) => return ChildPoll::GoneOrUnowned,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return ChildPoll::GoneOrUnowned,
        }
    }
}

/// Cooperatively cancels a detached daemon child with `SIGTERM` so its
/// synchronous shutdown handler can abort and reap any owned ACP child process
/// group before escalating to `SIGKILL` (`HS-ACP-002`, `HS-ACP-010`).
/// Requires positive unreaped-child confirmation (`ChildPoll::Alive`) before
/// BOTH `SIGTERM` and `SIGKILL`; lost ownership (`ECHILD`) is terminal.
async fn terminate_detached_child(child: &mut std::process::Child) {
    if poll_child_alive(child) != ChildPoll::Alive {
        return;
    }
    if let Ok(raw_pid) = i32::try_from(child.id())
        && raw_pid > 1
    {
        let _ = kill(Pid::from_raw(raw_pid), Signal::SIGTERM);
    }
    let grace_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < grace_deadline {
        if poll_child_alive(child) != ChildPoll::Alive {
            return;
        }
        tokio::time::sleep(POLL).await;
    }
    if poll_child_alive(child) == ChildPoll::Alive {
        let _ = child.kill();
        let _ = child.wait();
    }
}

/// Marks every open descriptor `>= 3` close-on-exec so no caller pipe or
/// socket survives into the daemon. Enumerates `/dev/fd` (Darwin) or
/// `/proc/self/fd` (Linux); returns how many descriptors were marked.
pub fn mark_inherited_fds_cloexec() -> Result<usize, TransportError> {
    let dir = ["/dev/fd", "/proc/self/fd"]
        .iter()
        .find(|d| Path::new(d).is_dir())
        .ok_or_else(|| TransportError::coded("daemon_start_failed", "no fd directory"))?;
    let fds: Vec<i32> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<i32>().ok())
        .filter(|fd| *fd >= 3)
        .collect();
    let mut marked = 0;
    for fd in fds {
        // The directory handle used for enumeration is already closed (EBADF).
        let Ok(bits) = fcntl(fd, FcntlArg::F_GETFD) else {
            continue;
        };
        let flags = FdFlag::from_bits_truncate(bits) | FdFlag::FD_CLOEXEC;
        if fcntl(fd, FcntlArg::F_SETFD(flags)).is_ok() {
            marked += 1;
        }
    }
    Ok(marked)
}

fn private_plan_file(dir: &Path, plan: &[u8]) -> Result<PathBuf, TransportError> {
    let path = dir.join(format!(".detach-plan-{}", util::random_hex(8)));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(&path)?;
    file.write_all(plan)?;
    file.sync_all()?;
    Ok(path)
}

fn fail(log: &Path, why: &str) -> TransportError {
    fail_with("daemon_start_failed", log, why)
}

fn fail_with(code: &str, log: &Path, why: &str) -> TransportError {
    let tail = util::file_tail(log, LOG_TAIL);
    TransportError::coded(
        code,
        if tail.trim().is_empty() {
            why.to_owned()
        } else {
            format!("{why}; log tail:\n{tail}")
        },
    )
}

pub(crate) async fn spawn_detached(cfg: DetachConfig) -> Result<DetachReceipt, TransportError> {
    sanctuary_store::SocketPath::parse(&cfg.socket_path)?;
    let log_dir = cfg
        .log_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .ok_or_else(|| TransportError::coded("daemon_start_failed", "invalid log path"))?;
    // Before creating ANY directory or `host.log` inside a fresh canonical root,
    // check both our own socket and any alternate migration root for a live host
    // so a refused startup never pollutes `~/.curator/host`.
    if let Some(sessions_dir) = log_dir.parent().filter(|p| p.file_name().is_some_and(|n| n == "sessions"))
        && let Some(home_dir) = sessions_dir.parent()
        && let Some(exec) = log_dir.file_name().and_then(|n| n.to_str())
    {
        check_alternate_home_conflict(home_dir, exec, &cfg.socket_path).await?;
    }
    // An already-live listener would answer the readiness probe on behalf of
    // an unrelated daemon; refuse before creating directories or spawning (HS-RSHELL-006).
    if ipc::probe_socket(&cfg.socket_path).await.ok() == Some(SocketProbe::Live) {
        return Err(TransportError::coded(
            "host_already_active",
            format!("{} is already accepting connections", cfg.socket_path.display()),
        ));
    }
    create_private_dir_tree(&log_dir)?;
    mark_inherited_fds_cloexec()?;
    let mut args = cfg.args.clone();
    let plan_file = match cfg.stdin_plan.as_deref() {
        Some(plan) => {
            let path = private_plan_file(&log_dir, plan)?;
            args.push("--plan".to_owned());
            args.push(path.to_string_lossy().into_owned());
            Some(path)
        }
        None => None,
    };
    let cleanup = |p: &Option<PathBuf>| {
        if let Some(p) = p {
            let _ = std::fs::remove_file(p);
        }
    };
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(&cfg.log_path)?;
    let log_err = log.try_clone()?;
    let mut command = Command::new(&cfg.exe);
    command
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err));
    command.envs(cfg.extra_env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    for key in sanctuary_store::DETACHED_ENV_VARS {
        command.env_remove(key);
    }
    // No process_group(): the child must stay a non-leader so its own
    // `setsid()` (prepare_detached_child_process) succeeds.
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => {
            cleanup(&plan_file);
            return Err(fail(&cfg.log_path, &format!("spawn failed: {e}")));
        }
    };
    let ready_timeout = if cfg.ready_timeout.is_zero() {
        Duration::from_secs(5)
    } else {
        cfg.ready_timeout
    };
    let deadline = Instant::now() + ready_timeout;
    let client = ControlClient::unix(&cfg.socket_path, Duration::from_millis(500));
    let status_req = Request {
        op: "status".to_owned(),
        ..Request::default()
    };
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            cleanup(&plan_file);
            return Err(fail(
                &cfg.log_path,
                &format!("daemon exited early ({status})"),
            ));
        }
        if let Ok(resp) = client.request(&status_req).await
            && resp.code == "ok"
        {
            // Only our own child may vouch for readiness: the kernel peer PID
            // of the listener must be the spawned child, and it must still be
            // positively unreaped (`ChildPoll::Alive`) so an already-reaped or
            // unowned PID is NEVER signaled again!
            let peer = listener_peer_pid(&cfg.socket_path).await;
            match poll_child_alive(&mut child) {
                ChildPoll::Alive if peer_matches(peer, child.id()) => {
                    cleanup(&plan_file);
                    return Ok(DetachReceipt {
                        host_pid: child.id(),
                        socket: cfg.socket_path.clone(),
                        status: resp,
                    });
                }
                ChildPoll::GoneOrUnowned => {
                    cleanup(&plan_file);
                    return Err(fail_with(
                        "host_already_active",
                        &cfg.log_path,
                        &format!(
                            "host.sock answered from pid {} instead of the spawned daemon {} (exited early)",
                            peer.map_or_else(|| "unknown".to_owned(), |p| p.to_string()),
                            child.id()
                        ),
                    ));
                }
                ChildPoll::Alive => {
                    terminate_detached_child(&mut child).await;
                    cleanup(&plan_file);
                    return Err(fail_with(
                        "host_already_active",
                        &cfg.log_path,
                        &format!(
                            "host.sock answered from pid {} instead of the spawned daemon {}",
                            peer.map_or_else(|| "unknown".to_owned(), |p| p.to_string()),
                            child.id()
                        ),
                    ));
                }
            }
        }
        if Instant::now() >= deadline {
            terminate_detached_child(&mut child).await;
            cleanup(&plan_file);
            return Err(fail(&cfg.log_path, "host.sock never became healthy"));
        }
        tokio::time::sleep(POLL).await;
    }
}

/// Kernel peer PID (`LOCAL_PEEREPID` / `SO_PEERCRED`) of the process that
/// listens on `socket`; `None` when it cannot be determined.
async fn listener_peer_pid(socket: &Path) -> Option<i32> {
    let path = sanctuary_store::SocketPath::parse(socket).ok()?;
    let stream = tokio::time::timeout(Duration::from_millis(500), UnixStream::connect(path.as_path()))
        .await
        .ok()?
        .ok()?;
    stream.peer_cred().ok()?.pid()
}

/// Fails closed: an unknown peer PID never vouches for the child.
fn peer_matches(peer: Option<i32>, child: u32) -> bool {
    peer.and_then(|p| u32::try_from(p).ok()) == Some(child)
}

/// Runs inside the detached child before anything else: new session, no
/// controlling terminal. Already being a session leader is not an error.
pub(crate) fn prepare_detached_child_process() -> Result<(), TransportError> {
    match nix::unistd::setsid() {
        Ok(_) => Ok(()),
        Err(nix::errno::Errno::EPERM)
            if nix::unistd::getsid(None).ok() == Some(nix::unistd::getpid()) =>
        {
            Ok(())
        }
        Err(e) => Err(TransportError::coded("daemon_start_failed", format!("setsid: {e}"))),
    }
}
