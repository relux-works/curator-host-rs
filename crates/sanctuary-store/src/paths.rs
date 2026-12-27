use crate::StoreError;
use sanctuary_wire::{ExecutionId, MAX_SOCKET_PATH_BYTES};
use std::{
    ffi::OsString,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

pub const DEFAULT_SHARED_RUN_DIR: &str = "/opt/curator/run";
pub const LEGACY_SHARED_RUN_DIR: &str = "/opt/haligward/run";

/// Canonical home override followed by legacy compatibility aliases in pinned
/// `HS-RSHELL-008` precedence order.
pub const HOME_ENV_VARS: [&str; 4] = [
    "CURATOR_HOST_HOME",
    "HALIGWARD_SANCTUARY_HOME",
    "ARCHON_SANCTUARY_HOME",
    "CURATOR_SESSION_HOST_HOME",
];

/// Canonical execution override followed by legacy compatibility aliases in
/// pinned `HS-RSHELL-008` precedence order (`HALIGWARD > ARCHON > CURATOR`).
pub const EXECUTION_ENV_VARS: [&str; 4] = [
    "CURATOR_HOST_EXECUTION",
    "HALIGWARD_SESSION_EXECUTION",
    "ARCHON_SESSION_EXECUTION",
    "CURATOR_SESSION_EXECUTION",
];

/// Canonical self-token override followed by legacy compatibility aliases in
/// pinned `HS-RSHELL-008` precedence order (`HALIGWARD > ARCHON > CURATOR`).
pub const SELF_TOKEN_ENV_VARS: [&str; 4] = [
    "CURATOR_HOST_SELF_TOKEN",
    "HALIGWARD_SESSION_SELF_TOKEN",
    "ARCHON_SESSION_SELF_TOKEN",
    "CURATOR_SESSION_SELF_TOKEN",
];

/// Detach re-exec markers scrubbed across every child spawn boundary.
pub const DETACHED_ENV_VARS: [&str; 4] = [
    "CURATOR_HOST_DETACHED",
    "HALIGWARD_SANCTUARY_DETACHED",
    "ARCHON_SANCTUARY_DETACHED",
    "CURATOR_SANCTUARY_DETACHED",
];

const DEFAULT_HOME_REL_DIRS: [&str; 4] = [
    ".curator/host",
    ".haligward/sanctuary",
    ".archon/sanctuary",
    ".curator/session-host",
];

/// Returns true when a seat subdirectory holds meaningful persisted host state
/// (a durable state snapshot, launch spec, host lockfile, or control socket) —
/// NEVER a lone `host.log` from an aborted startup or an empty directory.
fn has_meaningful_seat_state(seat_dir: &Path) -> bool {
    for leaf in ["state.json", "launch.json", "host.lock", "host.sock"] {
        if std::fs::symlink_metadata(seat_dir.join(leaf)).is_ok() {
            return true;
        }
    }
    false
}

/// Returns true when a home root holds meaningful persisted host state (at least
/// one seat with durable state/lock/spec/socket, or host `config.json`/`policy.json`),
/// preventing an empty canonical directory or failed detached `host.log` from
/// silently shadowing an active legacy home.
pub fn has_active_home_state(dir: &Path) -> bool {
    let sessions = dir.join("sessions");
    if let Ok(entries) = std::fs::read_dir(&sessions)
        && entries
            .flatten()
            .any(|entry| entry.path().is_dir() && has_meaningful_seat_state(&entry.path()))
    {
        return true;
    }
    dir.join("config.json").is_file() || dir.join("policy.json").is_file()
}

pub fn default_home_dir() -> PathBuf {
    default_home_dir_with(|key| std::env::var_os(key), &std::env::temp_dir())
}

/// Injectable environment avoids process-global environment mutation (and keeps
/// tests completely inside tempfile::tempdir()). Empty overrides are ignored.
pub fn default_home_dir_with(
    env: impl Fn(&str) -> Option<OsString>,
    temporary_root: &Path,
) -> PathBuf {
    for key in HOME_ENV_VARS {
        if let Some(path) = env(key) {
            if let Some(text) = path.to_str() {
                if !text.trim().is_empty() {
                    return PathBuf::from(text.trim());
                }
            } else if !path.is_empty() {
                return PathBuf::from(path);
            }
        }
    }
    let Some(home) = env("HOME").filter(|value| !value.is_empty()) else {
        return temporary_root.join("curator-host");
    };
    let home = PathBuf::from(home);
    let curator_host = home.join(DEFAULT_HOME_REL_DIRS[0]);
    let legacy = [
        home.join(DEFAULT_HOME_REL_DIRS[1]),
        home.join(DEFAULT_HOME_REL_DIRS[2]),
        home.join(DEFAULT_HOME_REL_DIRS[3]),
    ];
    // Active state beats empty directories so creating an empty `~/.curator/host`
    // (or writing an unstuck config file) never silently orphans a live legacy home.
    if has_active_home_state(&curator_host) {
        return curator_host;
    }
    if let Some(active_legacy) = legacy.iter().find(|dir| has_active_home_state(dir)) {
        return active_legacy.clone();
    }
    if curator_host.exists() {
        return curator_host;
    }
    if let Some(existing_legacy) = legacy.iter().find(|dir| dir.exists()) {
        return existing_legacy.clone();
    }
    curator_host
}

/// When `active_home` is one of the default `$HOME`-relative roots, returns the
/// other default roots that currently exist so daemon startup can detect and
/// refuse conflicting duplicate executions across roots during migration.
pub fn alternate_default_home_roots(active_home: &Path) -> Vec<PathBuf> {
    alternate_default_home_roots_with(active_home, std::env::var_os("HOME").as_deref())
}

pub fn alternate_default_home_roots_with(
    active_home: &Path,
    user_home: Option<&std::ffi::OsStr>,
) -> Vec<PathBuf> {
    try_alternate_default_home_roots_with(active_home, user_home).unwrap_or_default()
}

/// Fallible counterpart to [`alternate_default_home_roots_with`] that propagates
/// inaccessible alternate-root metadata errors fail-closed instead of letting
/// `Path::exists()` silently hide permission-denied roots (`DIR-259`).
pub fn try_alternate_default_home_roots_with(
    active_home: &Path,
    user_home: Option<&std::ffi::OsStr>,
) -> Result<Vec<PathBuf>, StoreError> {
    let Some(home) = user_home.filter(|v| !v.is_empty()).map(PathBuf::from) else {
        return Ok(Vec::new());
    };
    let candidates: Vec<PathBuf> = DEFAULT_HOME_REL_DIRS
        .iter()
        .map(|rel| home.join(rel))
        .collect();
    let active_canon = std::fs::canonicalize(active_home).unwrap_or_else(|_| active_home.to_owned());
    let is_default_root = candidates.iter().any(|cand| {
        cand == active_home || std::fs::canonicalize(cand).is_ok_and(|c| c == active_canon)
    });
    if !is_default_root {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for cand in candidates {
        if cand == active_home {
            continue;
        }
        match std::fs::symlink_metadata(&cand) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(StoreError::StateDirectoryNotPrivate),
            Ok(_) => {}
        }
        if std::fs::canonicalize(&cand).is_ok_and(|c| c == active_canon) {
            continue;
        }
        out.push(cand);
    }
    Ok(out)
}

/// Acquires an exclusive process-wide admission lock for `(user_home, execution)`
/// when `active_home` is one of the default `$HOME`-relative migration roots.
/// Serializes concurrent startup attempts across `~/.curator/host` and legacy
/// homes so two daemons for the same execution can never race into separate
/// `host.lock` files.
pub fn acquire_cross_root_admission_lock(
    active_home: &Path,
    execution: &str,
) -> Result<Option<nix::fcntl::Flock<std::fs::File>>, StoreError> {
    use nix::{
        fcntl::{Flock, FlockArg},
        unistd::geteuid,
    };
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

    let Some(user_home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let home_path = PathBuf::from(&user_home);
    let active_canon = std::fs::canonicalize(active_home).unwrap_or_else(|_| active_home.to_owned());
    let is_default_root = DEFAULT_HOME_REL_DIRS.iter().any(|rel| {
        let cand = home_path.join(rel);
        cand == active_home || std::fs::canonicalize(&cand).is_ok_and(|c| c == active_canon)
    });
    if !is_default_root {
        return Ok(None);
    }
    let exec = execution_component(execution)?;
    let uid = geteuid().as_raw();
    let lock_dir = std::env::temp_dir().join(format!("curator-host-adm-{uid}"));
    if !lock_dir.exists() {
        match std::fs::DirBuilder::new().mode(0o700).create(&lock_dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(StoreError::StateLockUnavailable(e)),
        }
    }
    let dir_meta =
        std::fs::symlink_metadata(&lock_dir).map_err(StoreError::StateLockUnavailable)?;
    if !dir_meta.is_dir() || dir_meta.uid() != uid || dir_meta.mode() & 0o077 != 0 {
        return Err(StoreError::StateDirectoryNotPrivate);
    }
    let mut hasher = Sha256::new();
    hasher.update(home_path.as_os_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(exec.as_str().as_bytes());
    let digest = hex::encode(&hasher.finalize()[..16]);
    let lock_path = lock_dir.join(format!("{digest}.lock"));
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(&lock_path)
        .map_err(StoreError::StateLockUnavailable)?;
    let meta = file.metadata().map_err(StoreError::StateLockUnavailable)?;
    if !meta.is_file() || meta.uid() != uid || meta.nlink() != 1 || meta.mode() & 0o077 != 0 {
        return Err(StoreError::InvalidStateLock);
    }
    let guard = Flock::lock(file, FlockArg::LockExclusive)
        .map_err(|(_, e)| StoreError::StateLockUnavailable(std::io::Error::from(e)))?;
    Ok(Some(guard))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionPaths {
    pub home_dir: PathBuf,
    pub session_dir: PathBuf,
    pub state_dir: PathBuf,
    pub runner_socket: PathBuf,
    pub host_socket: PathBuf,
    pub output_log: PathBuf,
}

fn execution_component(execution: &str) -> Result<ExecutionId, StoreError> {
    ExecutionId::parse(if execution.is_empty() { "default" } else { execution })
        .map_err(|_| StoreError::InvalidExecution)
}

/// Only refine a socket when it will actually be used.
#[derive(Debug, PartialEq, Eq)]
pub struct SocketPath(PathBuf);

impl SocketPath {
    pub fn parse(path: &Path) -> Result<Self, StoreError> {
        let bytes = path.as_os_str().as_bytes();
        if !path.is_absolute() || bytes.len() > MAX_SOCKET_PATH_BYTES || bytes.contains(&0) {
            return Err(StoreError::InvalidSocketPath);
        }
        Ok(Self(path.to_owned()))
    }

    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

pub fn validate_socket_path(path: &Path) -> Result<(), StoreError> {
    SocketPath::parse(path).map(|_| ())
}

/// Empty/None overrides use <home>/sessions/<execution>. A state directory
/// override does not relocate the sockets or output.log (matching Go).
pub fn resolve_session_paths(
    home_dir: Option<&Path>,
    execution: &str,
    state_dir: Option<&Path>,
    runner_socket: Option<&Path>,
    host_socket: Option<&Path>,
) -> Result<SessionPaths, StoreError> {
    let home_dir = home_dir
        .filter(|path| !path.as_os_str().is_empty())
        .map_or_else(default_home_dir, Path::to_owned);
    let session_dir = home_dir
        .join("sessions")
        .join(execution_component(execution)?.as_str());
    let state_dir = state_dir
        .filter(|path| !path.as_os_str().is_empty())
        .map_or_else(|| session_dir.clone(), Path::to_owned);
    let runner_socket = runner_socket
        .filter(|path| !path.as_os_str().is_empty())
        .map_or_else(|| session_dir.join("runner.sock"), Path::to_owned);
    let host_socket = host_socket
        .filter(|path| !path.as_os_str().is_empty())
        .map_or_else(|| session_dir.join("host.sock"), Path::to_owned);
    Ok(SessionPaths {
        home_dir,
        state_dir,
        runner_socket,
        host_socket,
        output_log: session_dir.join("output.log"),
        session_dir,
    })
}

pub fn shared_run_socket_path(execution: &str) -> Result<Option<PathBuf>, StoreError> {
    if execution.is_empty() {
        return Ok(None);
    }
    Ok(Some(
        Path::new(DEFAULT_SHARED_RUN_DIR)
            .join(execution_component(execution)?.as_str())
            .join("host.sock"),
    ))
}

/// Ordered shared-run socket candidates (`/opt/curator/run`, then
/// `/opt/haligward/run`) for mixed-version fleet discovery and doctor probes.
pub fn shared_run_socket_paths(execution: &str) -> Result<Vec<PathBuf>, StoreError> {
    if execution.is_empty() {
        return Ok(Vec::new());
    }
    let exec = execution_component(execution)?;
    Ok(vec![
        Path::new(DEFAULT_SHARED_RUN_DIR)
            .join(exec.as_str())
            .join("host.sock"),
        Path::new(LEGACY_SHARED_RUN_DIR)
            .join(exec.as_str())
            .join("host.sock"),
    ])
}

/// Ordered, deduplicated host socket candidates: local seat socket first, then
/// canonical `/opt/curator/run`, then legacy `/opt/haligward/run`.
pub fn candidate_host_sockets(
    home_dir: Option<&Path>,
    execution: &str,
) -> Result<Vec<PathBuf>, StoreError> {
    candidate_host_sockets_in(
        home_dir,
        execution,
        &[
            Path::new(DEFAULT_SHARED_RUN_DIR),
            Path::new(LEGACY_SHARED_RUN_DIR),
        ],
    )
}

/// Testable variant of [`candidate_host_sockets`] with explicit shared roots.
pub fn candidate_host_sockets_in(
    home_dir: Option<&Path>,
    execution: &str,
    shared_roots: &[&Path],
) -> Result<Vec<PathBuf>, StoreError> {
    let local = resolve_session_paths(home_dir, execution, None, None, None)?.host_socket;
    let mut out = vec![local];
    if execution.is_empty() {
        return Ok(out);
    }
    let exec = execution_component(execution)?;
    for root in shared_roots {
        let shared = root.join(exec.as_str()).join("host.sock");
        if !out.contains(&shared) {
            out.push(shared);
        }
    }
    Ok(out)
}

pub fn resolve_existing_host_socket(
    home_dir: Option<&Path>,
    execution: &str,
) -> Result<PathBuf, StoreError> {
    let candidates = candidate_host_sockets(home_dir, execution)?;
    if let Some(found) = candidates.iter().find(|p| p.exists()) {
        return Ok(found.clone());
    }
    Ok(candidates.into_iter().next().unwrap_or_default())
}

/// Explicit shared root for isolated deployments and tests. This resolves only;
/// peer authentication remains the transport's responsibility.
pub fn resolve_existing_host_socket_in(
    home_dir: Option<&Path>,
    execution: &str,
    shared_root: &Path,
) -> Result<PathBuf, StoreError> {
    let candidates = candidate_host_sockets_in(home_dir, execution, &[shared_root])?;
    if let Some(found) = candidates.iter().find(|p| p.exists()) {
        return Ok(found.clone());
    }
    Ok(candidates.into_iter().next().unwrap_or_default())
}
