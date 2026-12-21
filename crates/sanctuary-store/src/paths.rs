use crate::StoreError;
use sanctuary_wire::{ExecutionId, MAX_SOCKET_PATH_BYTES};
use std::{
    ffi::OsString,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

pub const DEFAULT_SHARED_RUN_DIR: &str = "/opt/curator/run";
pub const LEGACY_SHARED_RUN_DIR: &str = "/opt/haligward/run";

pub fn default_home_dir() -> PathBuf {
    default_home_dir_with(|key| std::env::var_os(key), &std::env::temp_dir())
}

/// Injectable environment avoids process-global environment mutation (and keeps
/// tests completely inside tempfile::tempdir()). Empty overrides are ignored.
pub fn default_home_dir_with(
    env: impl Fn(&str) -> Option<OsString>,
    temporary_root: &Path,
) -> PathBuf {
    for key in [
        "CURATOR_HOST_HOME",
        "HALIGWARD_SANCTUARY_HOME",
        "ARCHON_SANCTUARY_HOME",
        "CURATOR_SESSION_HOST_HOME",
    ] {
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
    let curator_host = home.join(".curator/host");
    let haligward = home.join(".haligward/sanctuary");
    let archon = home.join(".archon/sanctuary");
    let legacy_curator = home.join(".curator/session-host");
    // Canonical `~/.curator/host` wins when present or on fresh installs;
    // existing legacy homes stay active automatically until migrated.
    if curator_host.exists() {
        curator_host
    } else if haligward.exists() {
        haligward
    } else if archon.exists() {
        archon
    } else if legacy_curator.exists() {
        legacy_curator
    } else {
        curator_host
    }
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

pub fn resolve_existing_host_socket(
    home_dir: Option<&Path>,
    execution: &str,
) -> Result<PathBuf, StoreError> {
    let primary =
        resolve_existing_host_socket_in(home_dir, execution, Path::new(DEFAULT_SHARED_RUN_DIR))?;
    if primary.exists() || execution.is_empty() {
        return Ok(primary);
    }
    resolve_existing_host_socket_in(home_dir, execution, Path::new(LEGACY_SHARED_RUN_DIR))
}

/// Explicit shared root for isolated deployments and tests. This resolves only;
/// peer authentication remains the transport's responsibility.
pub fn resolve_existing_host_socket_in(
    home_dir: Option<&Path>,
    execution: &str,
    shared_root: &Path,
) -> Result<PathBuf, StoreError> {
    let local = resolve_session_paths(home_dir, execution, None, None, None)?.host_socket;
    if local.exists() || execution.is_empty() {
        return Ok(local);
    }
    let shared = shared_root
        .join(execution_component(execution)?.as_str())
        .join("host.sock");
    Ok(if shared.exists() { shared } else { local })
}
