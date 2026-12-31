//! UDS NDJSON framing, socket ACLs, kernel peer-credential checks and safe
//! stale-socket reclaim (`SPEC-008`, `HS-RSHELL-004`, `HS-RSHELL-006`).

use crate::{SocketAcl, TransportError, util::coded};
use nix::unistd::{Gid, Group, Uid, User, getegid, getgid, getuid};
use sanctuary_store::SocketPath;
use sanctuary_wire::{MAX_FRAME_BYTES, to_go_json};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    fs,
    io::ErrorKind,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::Path,
    time::Duration,
};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};

/// Object-safe duplex byte stream (UDS or TLS 1.3).
pub(crate) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub(crate) type BoxIo = Box<dyn Io>;

/// Reads one `\n`-terminated frame of at most `MAX_FRAME_BYTES` (newline included).
/// `Ok(None)` is a clean EOF before the first byte.
pub(crate) async fn read_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Vec<u8>>, TransportError> {
    let mut frame = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if frame.is_empty() {
                return Ok(None);
            }
            return Err(coded("invalid_frame"));
        }
        if let Some(pos) = available.iter().position(|b| *b == b'\n') {
            let take = pos + 1;
            if frame.len() + take > MAX_FRAME_BYTES {
                reader.consume(take);
                return Err(coded("frame_too_large"));
            }
            frame.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(Some(frame));
        }
        let n = available.len();
        if frame.len() + n > MAX_FRAME_BYTES {
            reader.consume(n);
            return Err(coded("frame_too_large"));
        }
        frame.extend_from_slice(available);
        reader.consume(n);
    }
}

/// Strict decode: exactly one JSON value; unknown-field policy is the type's own
/// (`Request`/`WaitAck`/`AttachFrame` deny unknown fields).
pub(crate) fn decode<T: DeserializeOwned>(frame: &[u8]) -> Result<T, TransportError> {
    serde_json::from_slice(frame).map_err(|_| coded("invalid_frame"))
}

pub(crate) fn decode_request(frame: &[u8]) -> Result<sanctuary_wire::Request, TransportError> {
    sanctuary_wire::reject_duplicate_json_keys(frame).map_err(|_| coded("invalid_frame"))?;
    decode(frame)
}

pub(crate) fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, TransportError> {
    let mut data = to_go_json(value)?.into_bytes();
    if data.len() + 1 > MAX_FRAME_BYTES {
        return Err(coded("frame_too_large"));
    }
    data.push(b'\n');
    Ok(data)
}

pub(crate) async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), TransportError> {
    let data = encode(value)?;
    writer.write_all(&data).await?;
    writer.flush().await?;
    Ok(())
}

/// Effective listener policy after validation.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ListenAcl {
    Private,
    Shared(u32),
}

pub(crate) fn resolve_group_gid(name: &str) -> Result<u32, TransportError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(coded("invalid_socket_group"));
    }
    if let Ok(Some(group)) = Group::from_name(trimmed) {
        return Ok(group.gid.as_raw());
    }
    trimmed
        .parse::<u32>()
        .map_err(|_| TransportError::coded("unknown_socket_group", trimmed))
}

/// NSS membership: primary group or supplementary member list.
pub(crate) fn uid_in_group(uid: u32, gid: u32) -> bool {
    let Ok(Some(user)) = User::from_uid(Uid::from_raw(uid)) else {
        return false;
    };
    if user.gid.as_raw() == gid {
        return true;
    }
    match Group::from_gid(Gid::from_raw(gid)) {
        Ok(Some(group)) => group.mem.iter().any(|member| member == &user.name),
        _ => false,
    }
}

fn self_in_group(gid: u32) -> bool {
    if getgid().as_raw() == gid || getegid().as_raw() == gid {
        return true;
    }
    uid_in_group(getuid().as_raw(), gid)
}

/// Resolve the effective mode and group once, before any mutation.
pub(crate) fn resolve_acl(acl: &SocketAcl) -> Result<ListenAcl, TransportError> {
    let group = acl.socket_group.as_deref().map(str::trim).filter(|g| !g.is_empty());
    match (acl.socket_mode, group) {
        (0o600, _) | (0, None) => Ok(ListenAcl::Private),
        (0 | 0o660, Some(name)) => resolve_group_gid(name).map(ListenAcl::Shared),
        (0o660, None) => Err(coded("socket_group_required")),
        _ => Err(coded("invalid_socket_mode")),
    }
}

fn same_dir(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// A group-shared (`0660`) socket needs a `0770` directory; that directory
/// must never be the private (`0700`) session `state_dir`, whose privacy the
/// `SessionStore` depends on. Cross-UID sockets belong in a separate run
/// directory such as `/opt/haligward/run/<exec>/host.sock`.
pub(crate) fn check_socket_dir_separation(
    socket: &SocketPath,
    acl: ListenAcl,
    state_dir: &Path,
) -> Result<(), TransportError> {
    if matches!(acl, ListenAcl::Private) {
        return Ok(());
    }
    let socket = socket.as_path();
    let parent = socket.parent().ok_or_else(|| coded("invalid_socket_path"))?;
    if same_dir(parent, state_dir) {
        return Err(TransportError::coded(
            "socket_directory_not_private",
            "a 0660 socket must not live in the 0700 state directory; use a separate 0770 run directory",
        ));
    }
    Ok(())
}

fn prepare_socket_dir(
    path: &SocketPath,
    acl: ListenAcl,
    state_dir: Option<&Path>,
) -> Result<(), TransportError> {
    use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
    let parent = path.as_path().parent().ok_or_else(|| coded("invalid_socket_path"))?;
    let refused = || coded("socket_directory_not_private");
    let dir = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW)
        .open(parent)
        .map_err(|_| refused())?;
    let info = dir.metadata()?;
    if !info.is_dir() || info.uid() != nix::unistd::geteuid().as_raw() {
        return Err(refused());
    }
    match acl {
        ListenAcl::Private => {
            if info.mode() & 0o7777 != 0o700 {
                return Err(refused());
            }
        }
        ListenAcl::Shared(gid) => {
            // Recheck the opened parent after state directory creation, when
            // aliases that could not be canonicalized during preflight exist.
            let state = fs::metadata(state_dir.ok_or_else(refused)?).map_err(|_| refused())?;
            if state.dev() == info.dev() && state.ino() == info.ino() {
                return Err(refused());
            }
            if info.gid() != gid {
                nix::unistd::fchown(dir.as_raw_fd(), None, Some(Gid::from_raw(gid)))
                    .map_err(|_| refused())?;
            }
            dir.set_permissions(fs::Permissions::from_mode(0o770))?;
            let after = dir.metadata()?;
            if after.gid() != gid || after.mode() & 0o7777 != 0o770 {
                return Err(refused());
            }
        }
    }
    Ok(())
}

/// Outcome of probing an existing socket path.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum SocketProbe {
    Absent,
    Stale,
    Live,
}

/// Non-destructive liveness probe: a refused/missing endpoint is stale, an
/// accepting (or unresponsive) listener is live.
pub(crate) async fn probe_socket(path: &Path) -> Result<SocketProbe, TransportError> {
    // Check filesystem existence BEFORE dial-specific `MAX_SOCKET_PATH_BYTES`
    // validation so an absent, overlong local path falls through cleanly to
    // valid short shared sockets while any existing overlong path still fails closed.
    let info = match fs::symlink_metadata(path) {
        Ok(info) => info,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(SocketProbe::Absent),
        Err(e) => return Err(e.into()),
    };
    let socket = SocketPath::parse(path)?;
    let path = socket.as_path();
    if !info.file_type().is_socket() {
        return Err(TransportError::coded(
            "invalid_socket_path",
            "socket path is occupied by a non-socket file",
        ));
    }
    match tokio::time::timeout(Duration::from_millis(500), UnixStream::connect(path)).await {
        Ok(Ok(_)) => Ok(SocketProbe::Live),
        Ok(Err(e))
            if e.kind() == ErrorKind::ConnectionRefused || e.kind() == ErrorKind::NotFound =>
        {
            Ok(SocketProbe::Stale)
        }
        Ok(Err(e)) => Err(e.into()),
        Err(_) => Ok(SocketProbe::Live),
    }
}

/// Binds a control/runner socket. MUST be called only while the caller holds
/// the exclusive `host.lock` (`HS-RSHELL-006`): only then is a stale socket
/// file safely unlinked; a live listener is refused with `host_already_active`.
pub(crate) async fn bind_socket(
    socket: &SocketPath,
    acl: ListenAcl,
    state_dir: Option<&Path>,
) -> Result<UnixListener, TransportError> {
    prepare_socket_dir(socket, acl, state_dir)?;
    let path = socket.as_path();
    match probe_socket(path).await? {
        SocketProbe::Absent => {}
        SocketProbe::Stale => match fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        },
        SocketProbe::Live => return Err(coded("host_already_active")),
    }
    let listener = UnixListener::bind(path)?;
    let finish = || -> Result<(), TransportError> {
        if let ListenAcl::Shared(gid) = acl {
            nix::unistd::chown(path, None, Some(Gid::from_raw(gid)))
                .map_err(|e| TransportError::coded("socket_group_chown_failed", e.to_string()))?;
        }
        let mode = match acl {
            ListenAcl::Private => 0o600,
            ListenAcl::Shared(_) => 0o660,
        };
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        Ok(())
    };
    if let Err(e) = finish() {
        drop(listener);
        let _ = fs::remove_file(path);
        return Err(e);
    }
    Ok(listener)
}

/// Only the two authentication paths below can pair an identity with its stream.
pub(crate) struct AuthenticatedIo {
    io: BoxIo,
    peer: VerifiedPeer,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum VerifiedPeer {
    Unix { uid: u32, pid: Option<i64> },
    Tls { _client_key: [u8; 32] },
}

impl VerifiedPeer {
    /// Returns the kernel-verified peer PID iff the peer is a same-UID local
    /// Unix socket client with a valid PID (`> 1`).
    pub(crate) fn same_uid_pid(self) -> Option<i64> {
        match self {
            Self::Unix { uid, pid: Some(pid) }
                if uid == nix::unistd::geteuid().as_raw() && pid > 1 =>
            {
                Some(pid)
            }
            _ => None,
        }
    }

    /// True when the peer is either a same-UID local Unix client (`uid == host_euid`)
    /// or an authenticated mutual-TLS 1.3 client (`authorized_keys`). Cross-UID
    /// Unix peers return `false` (`HS-RSHELL-021` Stage-0 fail-closed boundary).
    pub(crate) fn is_same_uid_or_tls(self, host_euid: u32) -> bool {
        match self {
            Self::Unix { uid, .. } => uid == host_euid,
            Self::Tls { .. } => true,
        }
    }
}

impl AuthenticatedIo {
    pub(crate) fn into_parts(self) -> (BoxIo, VerifiedPeer) {
        (self.io, self.peer)
    }

    #[cfg(test)]
    pub(crate) fn from_test_parts(io: BoxIo, peer: VerifiedPeer) -> Self {
        Self { io, peer }
    }

    pub(crate) async fn accept_tls(
        server: &crate::tls::ServerTls,
        stream: tokio::net::TcpStream,
    ) -> Result<Self, TransportError> {
        let (io, client_key) = server.accept(stream).await?;
        Ok(Self { io, peer: VerifiedPeer::Tls { _client_key: client_key } })
    }
}

fn authorize_unix_peer(
    self_euid: u32,
    peer_uid: u32,
    peer_gid: u32,
    acl: ListenAcl,
    in_group: impl FnOnce(u32, u32) -> bool,
) -> Result<(), TransportError> {
    if peer_uid != self_euid {
        let ListenAcl::Shared(gid) = acl else {
            return Err(coded("peer_refused"));
        };
        if peer_gid != gid && !in_group(peer_uid, gid) {
            return Err(coded("peer_refused"));
        }
    }
    Ok(())
}

pub(crate) fn peer_allowed(stream: UnixStream, acl: ListenAcl) -> Result<AuthenticatedIo, TransportError> {
    let cred = stream.peer_cred().map_err(|_| coded("peer_refused"))?;
    let uid = cred.uid();
    let pid = cred.pid().map(i64::from);
    authorize_unix_peer(
        nix::unistd::geteuid().as_raw(),
        uid,
        cred.gid(),
        acl,
        uid_in_group,
    )?;
    Ok(AuthenticatedIo {
        io: Box::new(stream),
        peer: VerifiedPeer::Unix { uid, pid },
    })
}

#[allow(clippy::too_many_arguments)]
fn authorize_client_peer_meta(
    self_uid: u32,
    peer_uid: u32,
    peer_gid: u32,
    sock_is_socket: bool,
    sock_mode: u32,
    sock_uid: u32,
    sock_gid: u32,
    parent_is_dir: bool,
    parent_mode: u32,
    client_in_group: impl FnOnce(u32) -> bool,
    peer_in_group: impl FnOnce(u32, u32) -> bool,
) -> Result<(), TransportError> {
    let refused = || coded("host_peer_refused");
    if peer_uid == self_uid {
        return Ok(());
    }
    if !sock_is_socket {
        return Err(refused());
    }
    let perm = sock_mode & 0o777;
    if perm & 0o007 != 0 || perm & 0o060 != 0o060 {
        return Err(refused());
    }
    if !parent_is_dir || parent_mode & 0o007 != 0 {
        return Err(refused());
    }
    if sock_uid != peer_uid {
        return Err(refused());
    }
    if !client_in_group(sock_gid) {
        return Err(refused());
    }
    if peer_gid != sock_gid && !peer_in_group(peer_uid, sock_gid) {
        return Err(refused());
    }
    Ok(())
}

/// Client anti-squatting check: a cross-UID endpoint must be a group-shared
/// `0660` socket owned by the peer UID in a non-world-accessible directory.
pub(crate) fn verify_client_peer(path: &Path, stream: &UnixStream) -> Result<(), TransportError> {
    let refused = || coded("host_peer_refused");
    let cred = stream.peer_cred().map_err(|_| refused())?;
    let peer_uid = cred.uid();
    let self_uid = getuid().as_raw();
    if peer_uid == self_uid {
        return Ok(());
    }
    let info = fs::symlink_metadata(path).map_err(|_| refused())?;
    let parent = path.parent().ok_or_else(refused)?;
    let parent_info = fs::symlink_metadata(parent).map_err(|_| refused())?;
    authorize_client_peer_meta(
        self_uid,
        peer_uid,
        cred.gid(),
        info.file_type().is_socket(),
        info.permissions().mode(),
        info.uid(),
        info.gid(),
        parent_info.is_dir(),
        parent_info.permissions().mode(),
        self_in_group,
        uid_in_group,
    )
}

/// Strict same-UID client peer check for v1 `exec-loop` consumers (`HS-RSHELL-019`).
pub(crate) fn verify_client_peer_same_uid(stream: &UnixStream) -> Result<(), TransportError> {
    let refused = || coded("host_peer_refused");
    let cred = stream.peer_cred().map_err(|_| refused())?;
    if cred.uid() != nix::unistd::geteuid().as_raw() {
        return Err(refused());
    }
    Ok(())
}

/// Deadline-bounded client anti-squatting check (`HS-RSHELL-021`): same-UID
/// fast-paths in nanoseconds via `peer_cred()`; cross-UID metadata and group
/// lookups execute inside `spawn_blocking` bounded by `deadline`.
pub(crate) async fn verify_client_peer_with_deadline(
    path: &Path,
    stream: &UnixStream,
    deadline: tokio::time::Instant,
) -> Result<(), TransportError> {
    if deadline <= tokio::time::Instant::now() {
        return Err(TransportError::coded("host_unavailable", "connect timeout"));
    }
    let refused = || coded("host_peer_refused");
    let cred = stream.peer_cred().map_err(|_| refused())?;
    let peer_uid = cred.uid();
    let peer_gid = cred.gid();
    let self_uid = getuid().as_raw();
    if peer_uid == self_uid {
        return Ok(());
    }
    let path_owned = path.to_path_buf();
    match tokio::time::timeout_at(
        deadline,
        tokio::task::spawn_blocking(move || {
            let info = fs::symlink_metadata(&path_owned).map_err(|_| refused())?;
            let parent = path_owned.parent().ok_or_else(refused)?;
            let parent_info = fs::symlink_metadata(parent).map_err(|_| refused())?;
            authorize_client_peer_meta(
                self_uid,
                peer_uid,
                peer_gid,
                info.file_type().is_socket(),
                info.permissions().mode(),
                info.uid(),
                info.gid(),
                parent_info.is_dir(),
                parent_info.permissions().mode(),
                self_in_group,
                uid_in_group,
            )
        }),
    )
    .await
    {
        Ok(Ok(res)) => res,
        Ok(Err(_)) | Err(_) => Err(TransportError::coded("host_unavailable", "connect timeout")),
    }
}

/// Dials a host socket and applies the anti-squatting check.
pub(crate) async fn connect_unix(path: &Path, timeout: Duration) -> Result<UnixStream, TransportError> {
    let socket = SocketPath::parse(path)?;
    let path = socket.as_path();
    let stream = match tokio::time::timeout(timeout, UnixStream::connect(path)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => return Err(TransportError::coded("host_unavailable", e.to_string())),
        Err(_) => return Err(TransportError::coded("host_unavailable", "connect timeout")),
    };
    verify_client_peer(path, &stream)?;
    Ok(stream)
}

/// Dials a host socket against an absolute deadline (never defaulting an
/// exhausted remainder to a fresh 5s window) and applies anti-squatting checks.
pub(crate) async fn connect_unix_with_deadline(
    path: &Path,
    deadline: tokio::time::Instant,
) -> Result<UnixStream, TransportError> {
    if deadline <= tokio::time::Instant::now() {
        return Err(TransportError::coded("host_unavailable", "connect timeout"));
    }
    let socket = SocketPath::parse(path)?;
    let sock_path = socket.as_path().to_path_buf();
    let meta_path = sock_path.clone();
    let info = match tokio::time::timeout_at(
        deadline,
        tokio::task::spawn_blocking(move || fs::symlink_metadata(&meta_path)),
    )
    .await
    {
        Ok(Ok(Ok(info))) => info,
        Ok(Ok(Err(e))) if e.kind() == ErrorKind::NotFound => {
            return Err(TransportError::coded(
                "host_unavailable",
                "host socket does not exist",
            ));
        }
        Ok(Ok(Err(e))) => return Err(e.into()),
        Ok(Err(_)) | Err(_) => {
            return Err(TransportError::coded("host_unavailable", "connect timeout"));
        }
    };
    if !info.file_type().is_socket() {
        return Err(TransportError::coded(
            "invalid_socket_path",
            "socket path is occupied by a non-socket file",
        ));
    }
    if deadline <= tokio::time::Instant::now() {
        return Err(TransportError::coded("host_unavailable", "connect timeout"));
    }
    let stream = match tokio::time::timeout_at(deadline, UnixStream::connect(&sock_path)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => return Err(TransportError::coded("host_unavailable", e.to_string())),
        Err(_) => return Err(TransportError::coded("host_unavailable", "connect timeout")),
    };
    verify_client_peer_with_deadline(&sock_path, &stream, deadline).await?;
    Ok(stream)
}

/// Connects to the first live, anti-squatting-verified Unix socket candidate
/// WITHOUT sending any `status` RPC (`HS-RSHELL-021`). Skips only confirmed
/// absent (`ENOENT`) or stale (`ECONNREFUSED`) candidates; fails closed
/// immediately on non-socket paths, permission errors, deadline exhaustion, or
/// peer-verification refusal (`host_peer_refused`).
pub(crate) async fn connect_unix_candidates_no_status(
    candidates: &[std::path::PathBuf],
    deadline: tokio::time::Instant,
) -> Result<(std::path::PathBuf, UnixStream), TransportError> {
    let mut unavailable: Vec<(std::path::PathBuf, SocketProbe)> = Vec::new();
    for candidate in candidates {
        if deadline <= tokio::time::Instant::now() {
            return Err(TransportError::coded("host_unavailable", "connect timeout"));
        }
        let meta_path = candidate.clone();
        let info = match tokio::time::timeout_at(
            deadline,
            tokio::task::spawn_blocking(move || fs::symlink_metadata(&meta_path)),
        )
        .await
        {
            Ok(Ok(Ok(info))) => info,
            Ok(Ok(Err(e))) if e.kind() == ErrorKind::NotFound => {
                unavailable.push((candidate.clone(), SocketProbe::Absent));
                continue;
            }
            Ok(Ok(Err(e))) => return Err(e.into()),
            Ok(Err(_)) | Err(_) => {
                return Err(TransportError::coded("host_unavailable", "connect timeout"));
            }
        };
        let socket = SocketPath::parse(candidate)?;
        let path = socket.as_path();
        if !info.file_type().is_socket() {
            return Err(TransportError::coded(
                "invalid_socket_path",
                "socket path is occupied by a non-socket file",
            ));
        }
        if deadline <= tokio::time::Instant::now() {
            return Err(TransportError::coded("host_unavailable", "connect timeout"));
        }
        let stream = match tokio::time::timeout_at(deadline, UnixStream::connect(path)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(e))
                if e.kind() == ErrorKind::ConnectionRefused || e.kind() == ErrorKind::NotFound =>
            {
                unavailable.push((candidate.clone(), SocketProbe::Stale));
                continue;
            }
            Ok(Err(e)) => return Err(TransportError::coded("host_unavailable", e.to_string())),
            Err(_) => return Err(TransportError::coded("host_unavailable", "connect timeout")),
        };
        verify_client_peer_with_deadline(path, &stream, deadline).await?;
        return Ok((candidate.clone(), stream));
    }
    Err(format_unavailable_candidates(&unavailable))
}

/// Dials a local host socket requiring strict same-UID peer identity.
pub(crate) async fn connect_unix_same_uid(
    path: &Path,
    timeout: Duration,
) -> Result<UnixStream, TransportError> {
    let socket = SocketPath::parse(path)?;
    let path = socket.as_path();
    let stream = match tokio::time::timeout(timeout, UnixStream::connect(path)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => return Err(TransportError::coded("host_unavailable", e.to_string())),
        Err(_) => return Err(TransportError::coded("host_unavailable", "connect timeout")),
    };
    verify_client_peer_same_uid(&stream)?;
    Ok(stream)
}

fn probe_state_label(probe: SocketProbe) -> &'static str {
    match probe {
        SocketProbe::Absent => "absent",
        SocketProbe::Stale => "stale",
        SocketProbe::Live => "unavailable",
    }
}

fn format_unavailable_candidates(probed: &[(std::path::PathBuf, SocketProbe)]) -> TransportError {
    match probed {
        [] => coded("host_unavailable"),
        [(path, state)] => TransportError::coded(
            "host_unavailable",
            format!("{} is {}", path.display(), probe_state_label(*state)),
        ),
        many => {
            let summary = many
                .iter()
                .map(|(path, state)| format!("{} ({})", path.display(), probe_state_label(*state)))
                .collect::<Vec<_>>()
                .join(", ");
            TransportError::coded(
                "host_unavailable",
                format!("no live host socket found (probed: {summary})"),
            )
        }
    }
}

/// Probes ordered Unix socket candidates until a live, authenticated host
/// answers `status` with a matching `execution`:
/// - Confirmed absent or stale endpoints (`ENOENT`, `ECONNREFUSED`) fall through
///   to the next candidate.
/// - Unauthorized, non-socket, non-ok, or execution-mismatched endpoints fail
///   closed immediately without falling through.
pub async fn probe_host_socket_candidates(
    candidates: &[std::path::PathBuf],
    expected_execution: &str,
    timeout: Duration,
) -> Result<(std::path::PathBuf, sanctuary_wire::Response), TransportError> {
    let mut unavailable: Vec<(std::path::PathBuf, SocketProbe)> = Vec::new();
    let status_req = sanctuary_wire::Request {
        op: "status".to_owned(),
        ..sanctuary_wire::Request::default()
    };
    for candidate in candidates {
        match probe_socket(candidate).await {
            Ok(probe @ (SocketProbe::Absent | SocketProbe::Stale)) => {
                unavailable.push((candidate.clone(), probe));
                continue;
            }
            Ok(SocketProbe::Live) => {}
            Err(err) => return Err(err),
        }
        let client = crate::ControlClient::unix(candidate.clone(), timeout);
        let resp = client.request(&status_req).await?;
        if resp.code != "ok" {
            return Err(TransportError::coded(
                resp.code.clone(),
                format!("status on {} failed: {}", candidate.display(), resp.code),
            ));
        }
        if !expected_execution.is_empty() && resp.state.execution != expected_execution {
            return Err(TransportError::coded(
                "execution_mismatch",
                format!(
                    "socket {} serves execution {:?}, expected {:?}",
                    candidate.display(),
                    resp.state.execution,
                    expected_execution
                ),
            ));
        }
        return Ok((candidate.clone(), resp));
    }
    Err(format_unavailable_candidates(&unavailable))
}

/// Same-UID variant of [`probe_host_socket_candidates`] for `exec-loop`
/// (`HS-RSHELL-019`): skips confirmed absent/stale sockets, enforces strict
/// same-UID kernel peer authentication (`verify_client_peer_same_uid`), and
/// verifies `status.state.execution == expected_execution`.
pub async fn probe_host_socket_candidates_same_uid(
    candidates: &[std::path::PathBuf],
    expected_execution: &str,
    timeout: Duration,
) -> Result<(std::path::PathBuf, sanctuary_wire::Response), TransportError> {
    use tokio::io::BufReader;

    let mut unavailable: Vec<(std::path::PathBuf, SocketProbe)> = Vec::new();
    let status_req = sanctuary_wire::Request {
        op: "status".to_owned(),
        ..sanctuary_wire::Request::default()
    };
    for candidate in candidates {
        match probe_socket(candidate).await {
            Ok(probe @ (SocketProbe::Absent | SocketProbe::Stale)) => {
                unavailable.push((candidate.clone(), probe));
                continue;
            }
            Ok(SocketProbe::Live) => {}
            Err(err) => return Err(err),
        }
        let mut stream = connect_unix_same_uid(candidate, timeout).await?;
        tokio::time::timeout(timeout, write_frame(&mut stream, &status_req))
            .await
            .map_err(|_| TransportError::coded("host_unavailable", "status write timeout"))??;
        let mut reader = BufReader::new(stream);
        let frame = tokio::time::timeout(timeout, read_frame(&mut reader))
            .await
            .map_err(|_| TransportError::coded("host_unavailable", "status read timeout"))??
            .ok_or_else(|| coded("host_unavailable"))?;
        let resp: sanctuary_wire::Response = decode(&frame)?;
        if resp.code != "ok" {
            return Err(TransportError::coded(
                resp.code.clone(),
                format!("status on {} failed: {}", candidate.display(), resp.code),
            ));
        }
        if !expected_execution.is_empty() && resp.state.execution != expected_execution {
            return Err(TransportError::coded(
                "execution_mismatch",
                format!(
                    "socket {} serves execution {:?}, expected {:?}",
                    candidate.display(),
                    resp.state.execution,
                    expected_execution
                ),
            ));
        }
        return Ok((candidate.clone(), resp));
    }
    Err(format_unavailable_candidates(&unavailable))
}

/// Resolves and probes ordered local + shared Unix sockets for `exec-loop`
/// with strict same-UID peer authentication.
pub async fn probe_exec_loop_socket(
    home_dir: Option<&Path>,
    execution: &str,
    explicit_home: bool,
    timeout: Duration,
) -> Result<(std::path::PathBuf, sanctuary_wire::Response), TransportError> {
    let candidates = if explicit_home {
        vec![
            sanctuary_store::resolve_session_paths(home_dir, execution, None, None, None)?
                .host_socket,
        ]
    } else {
        sanctuary_store::candidate_host_sockets(home_dir, execution)?
    };
    probe_host_socket_candidates_same_uid(&candidates, execution, timeout).await
}

/// Resolves and probes ordered local + shared Unix sockets for `execution`.
/// When `explicit_home` is true, shared `/opt/*` roots are never probed.
pub async fn probe_host_socket(
    home_dir: Option<&Path>,
    execution: &str,
    explicit_home: bool,
    timeout: Duration,
) -> Result<(std::path::PathBuf, sanctuary_wire::Response), TransportError> {
    let candidates = if explicit_home {
        vec![
            sanctuary_store::resolve_session_paths(home_dir, execution, None, None, None)?
                .host_socket,
        ]
    } else {
        sanctuary_store::candidate_host_sockets(home_dir, execution)?
    };
    probe_host_socket_candidates(&candidates, execution, timeout).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_private_mode_ignores_group() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        let acl = resolve_acl(&SocketAcl {
            socket_mode: 0o600,
            socket_group: Some(getegid().as_raw().to_string()),
        })?;
        assert!(matches!(acl, ListenAcl::Private));
        prepare_socket_dir(&SocketPath::parse(&dir.path().join("test.sock"))?, acl, None)?;
        assert_eq!(fs::metadata(dir.path())?.mode() & 0o7777, 0o700);
        Ok(())
    }

    #[test]
    fn request_rejects_duplicates_before_nested_value_decoding() -> Result<(), TransportError> {
        decode_request(br#"{"op":"status","notice":null,"hook":null,"reminder":null}"#)?;
        decode_request(br#"{"op":"status","notice":{"id":"a"},"hook":{"id":"b"},"reminder":{"id":"c"},"goal":{"steps":[{"id":"d"},{"id":"e"}]}}"#)?;
        for frame in [
            r#"{"op":"status","notice":{"id":"a","\u0069d":"b"}}"#,
            r#"{"op":"status","hook":{"id":"a","id":"b"}}"#,
            r#"{"op":"status","reminder":{"id":"a","id":"b"}}"#,
            r#"{"op":"status","goal":{"steps":[{},{"id":"a","id":"b"}]}}"#,
        ] {
            assert!(matches!(decode_request(frame.as_bytes()), Err(e) if e.code() == "invalid_frame"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn probe_host_socket_candidates_reports_all_probed_paths_and_states()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::Builder::new().prefix("ipc-probe-").tempdir_in("/tmp")?;
        let absent_first = dir.path().join("local.sock");
        let stale_mid = dir.path().join("canonical.sock");
        let absent_last = dir.path().join("legacy.sock");
        // Bind and immediately drop a UnixListener so `stale_mid` exists on disk as a stale socket.
        {
            let _listener = std::os::unix::net::UnixListener::bind(&stale_mid)?;
        }

        let candidates = vec![absent_first.clone(), stale_mid.clone(), absent_last.clone()];
        let expected_msg = format!(
            "no live host socket found (probed: {} (absent), {} (stale), {} (absent))",
            absent_first.display(),
            stale_mid.display(),
            absent_last.display()
        );

        let err = probe_host_socket_candidates(&candidates, "missing-seat", Duration::from_secs(1))
            .await
            .err()
            .ok_or("expected host_unavailable for multi-candidate probe")?;
        assert_eq!(err.code(), "host_unavailable");
        assert_eq!(err.to_string(), format!("host_unavailable: {expected_msg}"));

        let err_same_uid = probe_host_socket_candidates_same_uid(
            &candidates,
            "missing-seat",
            Duration::from_secs(1),
        )
        .await
        .err()
        .ok_or("expected host_unavailable for same-uid multi-candidate probe")?;
        assert_eq!(err_same_uid.code(), "host_unavailable");
        assert_eq!(
            err_same_uid.to_string(),
            format!("host_unavailable: {expected_msg}")
        );

        // Single candidate keeps concise `<path> is absent|stale` wording.
        let single_absent =
            probe_host_socket_candidates(std::slice::from_ref(&absent_first), "s", Duration::from_secs(1))
                .await
                .err()
                .ok_or("expected single absent error")?;
        assert_eq!(single_absent.code(), "host_unavailable");
        assert_eq!(
            single_absent.to_string(),
            format!("host_unavailable: {} is absent", absent_first.display())
        );

        let single_stale =
            probe_host_socket_candidates(std::slice::from_ref(&stale_mid), "s", Duration::from_secs(1))
                .await
                .err()
                .ok_or("expected single stale error")?;
        assert_eq!(single_stale.code(), "host_unavailable");
        assert_eq!(
            single_stale.to_string(),
            format!("host_unavailable: {} is stale", stale_mid.display())
        );

        // Empty candidate list still returns coded `host_unavailable`.
        let empty = probe_host_socket_candidates(&[], "s", Duration::from_secs(1))
            .await
            .err()
            .ok_or("expected empty candidates error")?;
        assert_eq!(empty.code(), "host_unavailable");
        Ok(())
    }

    #[test]
    fn cross_uid_peer_allowed_enforces_private_shared_and_nss_membership()
    -> Result<(), Box<dyn std::error::Error>> {
        // Same-UID peer is admitted in both private and shared ACL modes.
        assert!(authorize_unix_peer(501, 501, 20, ListenAcl::Private, |_, _| false).is_ok());
        assert!(authorize_unix_peer(501, 501, 20, ListenAcl::Shared(900), |_, _| false).is_ok());

        // Cross-UID peer under Private ACL is refused with `peer_refused`.
        let priv_err = authorize_unix_peer(501, 502, 900, ListenAcl::Private, |_, _| true)
            .err()
            .ok_or("private ACL must refuse cross-UID peer")?;
        assert_eq!(priv_err.code(), "peer_refused");

        // Cross-UID peer under Shared ACL with matching primary GID is admitted.
        assert!(authorize_unix_peer(501, 502, 900, ListenAcl::Shared(900), |_, _| false).is_ok());

        // Cross-UID peer under Shared ACL with supplementary NSS group membership is admitted.
        assert!(
            authorize_unix_peer(501, 502, 20, ListenAcl::Shared(900), |u, g| u == 502 && g == 900)
                .is_ok()
        );

        // Cross-UID non-member under Shared ACL is refused with `peer_refused`.
        let non_member = authorize_unix_peer(501, 503, 20, ListenAcl::Shared(900), |_, _| false)
            .err()
            .ok_or("non-member cross-UID peer must be refused")?;
        assert_eq!(non_member.code(), "peer_refused");
        Ok(())
    }

    #[test]
    fn cross_uid_client_peer_enforces_anti_squatting_and_group_membership()
    -> Result<(), Box<dyn std::error::Error>> {
        // Same-UID skips cross-UID socket checks.
        assert!(
            authorize_client_peer_meta(
                501, 501, 20, false, 0o777, 999, 999, false, 0o777, |_| false, |_, _| false,
            )
            .is_ok()
        );

        // Valid cross-UID 0660 socket in 0770 dir owned by peer UID; both in group (primary or NSS).
        assert!(
            authorize_client_peer_meta(
                501, 502, 900, true, 0o660, 502, 900, true, 0o770, |g| g == 900, |_, _| false,
            )
            .is_ok()
        );
        assert!(
            authorize_client_peer_meta(
                501,
                502,
                20,
                true,
                0o660,
                502,
                900,
                true,
                0o770,
                |g| g == 900,
                |u, g| u == 502 && g == 900,
            )
            .is_ok()
        );

        // Negative controls: every anti-squatting or ACL violation fails with `host_peer_refused`.
        let cases = [
            // non-socket file
            authorize_client_peer_meta(
                501, 502, 900, false, 0o660, 502, 900, true, 0o770, |_| true, |_, _| true,
            ),
            // world-readable socket (0664)
            authorize_client_peer_meta(
                501, 502, 900, true, 0o664, 502, 900, true, 0o770, |_| true, |_, _| true,
            ),
            // missing group rw bits (0640)
            authorize_client_peer_meta(
                501, 502, 900, true, 0o640, 502, 900, true, 0o770, |_| true, |_, _| true,
            ),
            // parent is not a directory
            authorize_client_peer_meta(
                501, 502, 900, true, 0o660, 502, 900, false, 0o770, |_| true, |_, _| true,
            ),
            // world-accessible parent directory (0775)
            authorize_client_peer_meta(
                501, 502, 900, true, 0o660, 502, 900, true, 0o775, |_| true, |_, _| true,
            ),
            // socket squatting: socket owner UID (503) != kernel peer UID (502)
            authorize_client_peer_meta(
                501, 502, 900, true, 0o660, 503, 900, true, 0o770, |_| true, |_, _| true,
            ),
            // client not in socket group
            authorize_client_peer_meta(
                501, 502, 900, true, 0o660, 502, 900, true, 0o770, |_| false, |_, _| true,
            ),
            // peer not in socket group (primary mismatch + NSS false)
            authorize_client_peer_meta(
                501, 502, 20, true, 0o660, 502, 900, true, 0o770, |_| true, |_, _| false,
            ),
        ];
        for (idx, res) in cases.into_iter().enumerate() {
            let err = res
                .err()
                .ok_or_else(|| format!("case #{idx}: expected host_peer_refused"))?;
            assert_eq!(err.code(), "host_peer_refused", "case #{idx} wrong refusal code");
        }
        Ok(())
    }
}
