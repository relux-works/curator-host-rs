use crate::StoreError;
use nix::{
    errno::Errno,
    fcntl::{Flock, FlockArg, OFlag, openat, renameat},
    libc,
    sys::stat::{Mode, fstat},
    unistd::{UnlinkatFlags, close, geteuid, unlinkat},
};
use rustix::fs::{Mode as FileMode, OFlags};
use sanctuary_wire::{
    MAX_FRAME_BYTES, MAX_RECORDS, State, WireInputState, digest_notice_mode, to_go_json_pretty,
};
use std::{
    collections::HashSet,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

/// The lock, journal and all replacements stay relative to one verified inode.
#[derive(Debug)]
struct PrivateDirHandle(OwnedFd);

fn check_directory(dir: &Path) -> Result<PrivateDirHandle, StoreError> {
    if !dir.is_absolute() {
        return Err(StoreError::InvalidStateDirectory);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(trim_trailing_slashes(dir))
        .map_err(|_| StoreError::StateDirectoryNotPrivate)?;
    let handle = PrivateDirHandle(file.into());
    handle.verify()?;
    Ok(handle)
}

fn private_leaf_meta(file: &File) -> io::Result<Option<u64>> {
    let meta = file.metadata()?;
    if meta.is_file() && meta.uid() == geteuid().as_raw() && meta.mode() & 0o7777 == 0o600 {
        Ok(Some(meta.nlink()))
    } else {
        Ok(None)
    }
}

fn private_leaf(file: &File) -> io::Result<bool> {
    Ok(private_leaf_meta(file)? == Some(1))
}

fn same_private_inode(a: &File, b: &File) -> io::Result<bool> {
    let ma = a.metadata()?;
    let mb = b.metadata()?;
    let uid = geteuid().as_raw();
    Ok(ma.is_file()
        && mb.is_file()
        && ma.uid() == uid
        && mb.uid() == uid
        && ma.mode() & 0o7777 == 0o600
        && mb.mode() & 0o7777 == 0o600
        && ma.dev() == mb.dev()
        && ma.ino() == mb.ino())
}

impl PrivateDirHandle {
    fn verify(&self) -> Result<(), StoreError> {
        let meta = fstat(self.0.as_raw_fd()).map_err(|_| StoreError::StateDirectoryNotPrivate)?;
        if meta.st_mode & libc::S_IFMT != libc::S_IFDIR
            || meta.st_mode & 0o7777 != 0o700
            || meta.st_uid != geteuid().as_raw()
        {
            return Err(StoreError::StateDirectoryNotPrivate);
        }
        Ok(())
    }

    fn sync(&self) -> Result<(), StoreError> {
        nix::unistd::fsync(self.0.as_raw_fd())
            .map_err(|e| StoreError::StateSyncUnknown(e.into()))
    }

    // nix 0.29 returns RawFd. Use the owned openat API for descriptors
    // passed to std::fs::File, including the one retained by Flock.
    fn open(&self, name: &str, flags: OFlags) -> io::Result<File> {
        let fd = rustix::fs::openat(
            &self.0,
            name,
            flags | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            FileMode::RUSR | FileMode::WUSR,
        )?;
        Ok(fd.into())
    }

    fn create(&self, name: &str) -> io::Result<File> {
        let file = self.open(name, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        if !private_leaf(&file)? {
            return Err(io::Error::other("invalid private file"));
        }
        Ok(file)
    }

    /// Exclusively creates `name` (`O_CREAT | O_EXCL | O_NOFOLLOW`), enforces
    /// `0600` private-leaf ownership, and if ANY setup step fails AFTER the
    /// directory entry was created, unlinks `name` + syncs parent dir (returning
    /// definite `StateWriteFailed` if cleanup succeeds, or escalating to
    /// `StateUpdateUnknown` if cleanup itself fails so storage poisons fail-closed).
    fn create_checked_pending(&self, name: &str) -> Result<File, StoreError> {
        let file = self
            .open(name, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL)
            .map_err(StoreError::StateWriteFailed)?;
        let setup = (|| -> io::Result<()> {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            if !private_leaf(&file)? {
                return Err(io::Error::other("invalid private file"));
            }
            Ok(())
        })();
        if let Err(io_err) = setup {
            let cleaned = self.unlink(name).and_then(|()| self.sync());
            if cleaned.is_err() {
                return Err(StoreError::StateUpdateUnknown);
            }
            return Err(StoreError::StateWriteFailed(io_err));
        }
        Ok(file)
    }

    /// When a descriptor is supplied, require its original directory entry.
    fn check_destination(&self, name: &str, expected: Option<&File>) -> Result<bool, StoreError> {
        let fd = match openat(
            Some(self.0.as_raw_fd()),
            name,
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::ENOENT) if expected.is_none() => return Ok(false),
            Err(_) => return Err(StoreError::StateNotPrivate),
        };
        let stat = fstat(fd);
        close(fd).map_err(|e| StoreError::StateWriteFailed(e.into()))?;
        let stat = stat.map_err(|_| StoreError::StateNotPrivate)?;
        if stat.st_mode & libc::S_IFMT != libc::S_IFREG
            || stat.st_mode & 0o7777 != 0o600
            || stat.st_uid != geteuid().as_raw()
            || stat.st_nlink != 1
        {
            return Err(StoreError::StateNotPrivate);
        }
        if let Some(file) = expected {
            let held = fstat(file.as_raw_fd()).map_err(|_| StoreError::StateNotPrivate)?;
            if held.st_dev != stat.st_dev || held.st_ino != stat.st_ino {
                return Err(StoreError::StateNotPrivate);
            }
        }
        Ok(true)
    }

    fn unlink(&self, name: &str) -> Result<(), StoreError> {
        unlinkat(Some(self.0.as_raw_fd()), name, UnlinkatFlags::NoRemoveDir)
            .map_err(|e| StoreError::StateSyncUnknown(e.into()))
    }

    fn replace(&self, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
        self.replace_phased(name, bytes).map_err(|(_, err)| err)
    }

    fn replace_phased(&self, name: &str, bytes: &[u8]) -> Result<(), (bool, StoreError)> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let (temp, mut file) = loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let temp = format!(".state-{}-{id}", std::process::id());
            match self.create(&temp) {
                Ok(file) => break (temp, file),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err((false, StoreError::StateWriteFailed(e))),
            }
        };
        let result = (|| {
            file.write_all(bytes)
                .and_then(|()| file.sync_all())
                .map_err(StoreError::StateWriteFailed)?;
            self.verify()?;
            self.check_destination(&temp, Some(&file))?;
            self.check_destination(name, None)?;
            let dir = Some(self.0.as_raw_fd());
            renameat(dir, temp.as_str(), dir, name)
                .map_err(|e| StoreError::StateWriteFailed(e.into()))
        })();
        if let Err(err) = result {
            if self.check_destination(&temp, Some(&file)).is_ok() {
                let _ = self.unlink(&temp);
            }
            return Err((false, err));
        }
        self.sync().map_err(|err| (true, err))
    }
}

/// A durable first-start marker distinguishes a failed launch from losing
/// an established session's state. The lock pathname is never removed.
const UNINITIALIZED: &[u8] = b"uninitialized\n";
/// Deterministic private staging name for first-start atomic lock publication.
/// Allows verified crash recovery if a process died between `linkat` and
/// `unlink` without ever accepting foreign hardlinks.
const LOCK_INIT_NAME: &str = ".host.lock.init";

#[derive(Debug)]
pub struct HostLockGuard {
    file: Flock<File>,
    dir: PrivateDirHandle,
}

impl HostLockGuard {
    pub fn acquire(state_dir: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::lock(check_directory(state_dir.as_ref())?)
    }

    fn lock_existing(dir: PrivateDirHandle, file: File) -> Result<Self, StoreError> {
        let nlink = private_leaf_meta(&file)
            .map_err(|_| StoreError::InvalidStateLock)?
            .ok_or(StoreError::InvalidStateLock)?;
        if nlink != 1 && nlink != 2 {
            return Err(StoreError::InvalidStateLock);
        }
        let locked = match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
            Ok(lock) => lock,
            Err((_, Errno::EWOULDBLOCK)) => return Err(StoreError::HostAlreadyActive),
            Err((_, error)) => return Err(StoreError::StateLockUnavailable(error.into())),
        };
        if nlink == 2 {
            // Verified recovery only when the second link is our own private
            // `.host.lock.init` pointing to the exact same locked inode.
            let init = dir
                .open(LOCK_INIT_NAME, OFlags::RDONLY)
                .map_err(|_| StoreError::InvalidStateLock)?;
            let matched = same_private_inode(&locked, &init)
                .map_err(|_| StoreError::InvalidStateLock)?;
            drop(init);
            if !matched {
                return Err(StoreError::InvalidStateLock);
            }
            dir.unlink(LOCK_INIT_NAME)?;
            dir.sync()?;
        }
        check_lock(&locked)?;
        let guard = Self { file: locked, dir };
        guard.verify()?;
        Ok(guard)
    }

    fn lock(dir: PrivateDirHandle) -> Result<Self, StoreError> {
        // Fast path: existing `host.lock` (including verified recovery if a
        // prior first-start crashed between `linkat` and `unlink`).
        match dir.open("host.lock", OFlags::RDWR) {
            Ok(file) => return Self::lock_existing(dir, file),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(StoreError::StateLockUnavailable(error)),
        }
        // First-start atomic publication: stage `UNINITIALIZED` in deterministic
        // `.host.lock.init`, hold exclusive `flock`, publish via `linkat`
        // (`EEXIST` on race), unlink `.host.lock.init` so `nlink == 1`, and sync
        // the directory. Thus `host.lock` never exists as an empty file on crash,
        // and any crash before or after `linkat` recovers cleanly.
        let (locked, recovered_existing_init) =
            match dir.open(LOCK_INIT_NAME, OFlags::RDWR | OFlags::CREATE | OFlags::EXCL) {
                Ok(file) => {
                    let locked = match (|| -> Result<Flock<File>, StoreError> {
                        file.set_permissions(fs::Permissions::from_mode(0o600))
                            .map_err(StoreError::StateLockUnavailable)?;
                        check_lock(&file)?;
                        match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
                            Ok(lock) => Ok(lock),
                            Err((_, Errno::EWOULDBLOCK)) => Err(StoreError::HostAlreadyActive),
                            Err((_, e)) => Err(StoreError::StateLockUnavailable(e.into())),
                        }
                    })() {
                        Ok(locked) => locked,
                        Err(err) => {
                            let _ = dir.unlink(LOCK_INIT_NAME);
                            return Err(err);
                        }
                    };
                    (locked, false)
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    let file = match dir.open(LOCK_INIT_NAME, OFlags::RDWR) {
                        Ok(file) => file,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            let lock_file = dir
                                .open("host.lock", OFlags::RDWR)
                                .map_err(StoreError::StateLockUnavailable)?;
                            return Self::lock_existing(dir, lock_file);
                        }
                        Err(e) => return Err(StoreError::StateLockUnavailable(e)),
                    };
                    let nlink = private_leaf_meta(&file)
                        .map_err(|_| StoreError::InvalidStateLock)?
                        .ok_or(StoreError::InvalidStateLock)?;
                    if nlink != 1 && nlink != 2 {
                        return Err(StoreError::InvalidStateLock);
                    }
                    let locked = match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
                        Ok(lock) => lock,
                        Err((_, Errno::EWOULDBLOCK)) => return Err(StoreError::HostAlreadyActive),
                        Err((_, e)) => return Err(StoreError::StateLockUnavailable(e.into())),
                    };
                    (locked, true)
                }
                Err(error) => return Err(StoreError::StateLockUnavailable(error)),
            };

        if recovered_existing_init {
            match dir.open("host.lock", OFlags::RDWR) {
                Ok(existing) => {
                    let same = same_private_inode(&locked, &existing)
                        .map_err(|_| StoreError::InvalidStateLock)?;
                    if same {
                        drop(existing);
                        dir.unlink(LOCK_INIT_NAME)?;
                        dir.sync()?;
                        check_lock(&locked)?;
                        let guard = Self { file: locked, dir };
                        guard.verify()?;
                        return Ok(guard);
                    }
                    drop(locked);
                    return Self::lock_existing(dir, existing);
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(StoreError::StateLockUnavailable(e)),
            }
        }

        // Before mutating or publishing `.host.lock.init` when `host.lock` does
        // not yet exist, require `nlink == 1` under exclusive `flock` so a
        // foreign hardlink attached to `.host.lock.init` is rejected untouched.
        check_lock(&locked)?;

        if matches!(dir.check_destination("state.json", None), Ok(false))
            && let Err(err) = locked
                .set_len(0)
                .and_then(|()| locked.write_all_at(UNINITIALIZED, 0))
                .and_then(|()| locked.sync_all())
                .map_err(StoreError::StateSyncUnknown)
        {
            let _ = dir.unlink(LOCK_INIT_NAME);
            return Err(err);
        }

        let link_res = rustix::fs::linkat(
            &dir.0,
            LOCK_INIT_NAME,
            &dir.0,
            "host.lock",
            rustix::fs::AtFlags::empty(),
        );
        match link_res {
            Ok(()) => {
                dir.unlink(LOCK_INIT_NAME)?;
                dir.sync()?;
                check_lock(&locked)?;
                let guard = Self { file: locked, dir };
                guard.verify()?;
                Ok(guard)
            }
            Err(rustix::io::Errno::EXIST) => {
                let _ = dir.unlink(LOCK_INIT_NAME);
                drop(locked);
                let file = dir
                    .open("host.lock", OFlags::RDWR)
                    .map_err(StoreError::StateLockUnavailable)?;
                Self::lock_existing(dir, file)
            }
            Err(error) => {
                let _ = dir.unlink(LOCK_INIT_NAME);
                Err(StoreError::StateLockUnavailable(error.into()))
            }
        }
    }

    fn verify(&self) -> Result<(), StoreError> {
        self.dir.verify()?;
        self.dir.check_destination("host.lock", Some(&self.file))
            .map_err(|_| StoreError::InvalidStateLock)?;
        Ok(())
    }

    fn mark_uninitialized(&self) -> Result<(), StoreError> {
        self.file.set_len(0)
            .and_then(|()| self.file.write_all_at(UNINITIALIZED, 0))
            .and_then(|()| self.file.sync_all())
            .map_err(StoreError::StateSyncUnknown)
    }

    fn is_uninitialized(&self) -> Result<bool, StoreError> {
        let mut marker = [0; UNINITIALIZED.len() + 1];
        let n = self.file.read_at(&mut marker, 0).map_err(StoreError::StateUnreadable)?;
        Ok(&marker[..n] == UNINITIALIZED)
    }
}

/// Read-only probe: a missing directory or lock is inactive.
pub fn is_lock_held(state_dir: impl AsRef<Path>) -> Result<bool, StoreError> {
    let path = trim_trailing_slashes(state_dir.as_ref());
    if !path.is_absolute() {
        return Err(StoreError::InvalidStateDirectory);
    }
    if matches!(fs::symlink_metadata(&path), Err(e) if e.kind() == io::ErrorKind::NotFound) {
        return Ok(false);
    }
    let dir = check_directory(&path)?;
    let file = match dir.open("host.lock", OFlags::RDONLY) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(StoreError::StateLockUnavailable(error)),
    };
    let nlink = private_leaf_meta(&file)
        .map_err(|_| StoreError::InvalidStateLock)?
        .ok_or(StoreError::InvalidStateLock)?;
    if nlink == 2 {
        let init = dir
            .open(LOCK_INIT_NAME, OFlags::RDONLY)
            .map_err(|_| StoreError::InvalidStateLock)?;
        if !same_private_inode(&file, &init).map_err(|_| StoreError::InvalidStateLock)? {
            return Err(StoreError::InvalidStateLock);
        }
    } else if nlink != 1 {
        return Err(StoreError::InvalidStateLock);
    }
    match Flock::lock(file, FlockArg::LockSharedNonblock) {
        Ok(_probe) => Ok(false),
        Err((_, Errno::EWOULDBLOCK)) => Ok(true),
        Err((_, error)) => Err(StoreError::StateLockUnavailable(error.into())),
    }
}

fn check_lock(file: &File) -> Result<(), StoreError> {
    if !private_leaf(file).map_err(|_| StoreError::InvalidStateLock)? {
        return Err(StoreError::InvalidStateLock);
    }
    Ok(())
}

fn create_directory(dir: &Path) -> Result<PrivateDirHandle, StoreError> {
    if !dir.is_absolute() {
        return Err(StoreError::InvalidStateDirectory);
    }
    match DirBuilder::new()
        .mode(0o700)
        .create(trim_trailing_slashes(dir))
    {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(StoreError::StateWriteFailed(error)),
    }
    check_directory(dir)
}

pub(crate) fn sync_directory(dir: &Path) -> Result<(), StoreError> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(trim_trailing_slashes(dir))
        .and_then(|file| file.sync_all())
        .map_err(StoreError::StateSyncUnknown)
}

/// Strips trailing `/` bytes (except for root `"/"`) so `symlink_metadata`
/// inspects a symlink itself instead of following `link/` to its target.
fn trim_trailing_slashes(path: &Path) -> PathBuf {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    let mut end = bytes.len();
    while end > 1 && bytes[end - 1] == b'/' {
        end -= 1;
    }
    PathBuf::from(OsStr::from_bytes(&bytes[..end]))
}

/// Resolves a Sanctuary home directory for home-level ledger/config operations.
///
/// Legacy compat symlinks (e.g. `~/.archon/sanctuary -> ~/.curator/session-host`)
/// are followed fail-closed: trailing slashes are stripped before `lstat` so
/// `link/` cannot bypass symlink checks, every symlink hop is owned by the
/// current effective UID (capped at 8 hops), and the canonical target must be a
/// real directory owned by the current effective UID with strict `0700` mode.
/// Non-symlink directories must be owned by the current effective UID.
/// Leaf files inside the resolved directory keep `O_NOFOLLOW` enforcement.
pub fn resolve_home_dir(dir: &Path, create: bool) -> Result<Option<PathBuf>, StoreError> {
    const MAX_SYMLINK_HOPS: usize = 8;

    if !dir.is_absolute() {
        return Err(StoreError::InvalidStateDirectory);
    }
    let trimmed = trim_trailing_slashes(dir);
    let euid = nix::unistd::geteuid().as_raw();
    let meta = match fs::symlink_metadata(&trimmed) {
        Ok(m) => m,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if !create {
                return Ok(None);
            }
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&trimmed)
                .map_err(StoreError::StateWriteFailed)?;
            fs::symlink_metadata(&trimmed).map_err(|_| StoreError::StateDirectoryNotPrivate)?
        }
        Err(_) => return Err(StoreError::StateDirectoryNotPrivate),
    };

    if meta.file_type().is_symlink() {
        let mut cur = trimmed;
        let mut hops = 0usize;
        loop {
            let hop_meta =
                fs::symlink_metadata(&cur).map_err(|_| StoreError::StateDirectoryNotPrivate)?;
            if !hop_meta.file_type().is_symlink() {
                break;
            }
            if hop_meta.uid() != euid {
                return Err(StoreError::StateDirectoryNotPrivate);
            }
            hops += 1;
            if hops > MAX_SYMLINK_HOPS {
                return Err(StoreError::StateDirectoryNotPrivate);
            }
            let target = fs::read_link(&cur).map_err(|_| StoreError::StateDirectoryNotPrivate)?;
            let next = if target.is_absolute() {
                target
            } else {
                cur.parent()
                    .ok_or(StoreError::StateDirectoryNotPrivate)?
                    .join(target)
            };
            cur = trim_trailing_slashes(&next);
        }
        let resolved =
            fs::canonicalize(&cur).map_err(|_| StoreError::StateDirectoryNotPrivate)?;
        let opened = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&resolved)
            .map_err(|_| StoreError::StateDirectoryNotPrivate)?;
        let target_meta = opened
            .metadata()
            .map_err(|_| StoreError::StateDirectoryNotPrivate)?;
        if !target_meta.is_dir()
            || target_meta.uid() != euid
            || target_meta.permissions().mode() & 0o7777 != 0o700
        {
            return Err(StoreError::StateDirectoryNotPrivate);
        }
        return Ok(Some(resolved));
    }

    if !meta.is_dir() || meta.uid() != euid {
        return Err(StoreError::StateDirectoryNotPrivate);
    }
    Ok(Some(trimmed))
}

/// Durable on-disk interlock written BEFORE spawning an owned ACP process
/// group and cleared ONLY after confirmed extinction (`HS-ACP-010`).
/// Survives `ENOSPC` during teardown, forced daemon termination, and host
/// drops, blocking reacquisition across BOTH same-root and cross-root homes
/// until operator clearance.
const CUSTODY_UNRESOLVED_FILE: &str = "custody.unresolved";

/// Read-only cross-root ownership and custody status for an alternate
/// default-home session directory (`HS-ACP-010`, `DIR-259`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlternateDirStatus {
    /// Directory is absent, cleanly inactive `0700` (no held lock, no custody),
    /// or a verified legacy `0770` socket-only directory (only `host.sock` /
    /// `runner.sock` Unix sockets owned by euid, ZERO lock/state/custody files).
    Clear,
    /// An exclusive `host.lock` or `.host.lock.init` flock is actively held.
    LockHeld,
    /// `custody.unresolved` is present or unreadable/tampered.
    CustodyUnresolved,
}

fn probe_lock_file_in_dir(dir: &PrivateDirHandle, name: &str) -> Result<bool, StoreError> {
    let file = match dir.open(name, OFlags::RDONLY) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(StoreError::StateLockUnavailable(error)),
    };
    let nlink = private_leaf_meta(&file)
        .map_err(|_| StoreError::InvalidStateLock)?
        .ok_or(StoreError::InvalidStateLock)?;
    if nlink == 2 {
        let peer_name = if name == "host.lock" {
            LOCK_INIT_NAME
        } else {
            "host.lock"
        };
        let peer = dir
            .open(peer_name, OFlags::RDONLY)
            .map_err(|_| StoreError::InvalidStateLock)?;
        if !same_private_inode(&file, &peer).map_err(|_| StoreError::InvalidStateLock)? {
            return Err(StoreError::InvalidStateLock);
        }
    } else if nlink != 1 {
        return Err(StoreError::InvalidStateLock);
    }
    match Flock::lock(file, FlockArg::LockSharedNonblock) {
        Ok(_probe) => Ok(false),
        Err((_, Errno::EWOULDBLOCK)) => Ok(true),
        Err((_, error)) => Err(StoreError::StateLockUnavailable(error.into())),
    }
}

/// Probes an alternate default-home session directory through one verified
/// `O_DIRECTORY | O_NOFOLLOW` descriptor (`HS-ACP-010`, `DIR-259`).
///
/// - Keeps `SessionStore::open` strictly `0700`.
/// - On `0700` directories: checks both `host.lock`/`.host.lock.init` flock
///   ownership and `custody.unresolved` fail-closed.
/// - On legacy `0770` shared-socket directories: verifies through the directory
///   descriptor that `custody.unresolved`, `host.lock`, `.host.lock.init`, and
///   ALL state/journal files are absent (only `host.sock`/`runner.sock` Unix
///   sockets owned by current euid are permitted); any held lock returns
///   `LockHeld`, any custody file returns `CustodyUnresolved`, and any other
///   file/mode/symlink fails closed with `StateDirectoryNotPrivate`.
pub fn probe_alternate_session_dir(state_dir: &Path) -> Result<AlternateDirStatus, StoreError> {
    use rustix::fs::{AtFlags, Mode as RMode, OFlags as ROFlags};

    if !state_dir.is_absolute() {
        return Err(StoreError::InvalidStateDirectory);
    }
    let trimmed = trim_trailing_slashes(state_dir);
    match fs::symlink_metadata(&trimmed) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(AlternateDirStatus::Clear),
        Err(_) => return Err(StoreError::StateDirectoryNotPrivate),
        Ok(m) if m.file_type().is_symlink() => return Err(StoreError::StateDirectoryNotPrivate),
        Ok(_) => {}
    }
    let opened = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&trimmed)
        .map_err(|_| StoreError::StateDirectoryNotPrivate)?;
    let dir_fd: OwnedFd = opened.into();
    let euid = geteuid().as_raw();
    let meta = fstat(dir_fd.as_raw_fd()).map_err(|_| StoreError::StateDirectoryNotPrivate)?;
    if meta.st_mode & libc::S_IFMT != libc::S_IFDIR || meta.st_uid != euid {
        return Err(StoreError::StateDirectoryNotPrivate);
    }
    let mode = meta.st_mode & 0o7777;
    if mode == 0o700 {
        let dir = PrivateDirHandle(dir_fd);
        if probe_lock_file_in_dir(&dir, "host.lock")?
            || probe_lock_file_in_dir(&dir, LOCK_INIT_NAME)?
        {
            return Ok(AlternateDirStatus::LockHeld);
        }
        return match dir.check_destination(CUSTODY_UNRESOLVED_FILE, None) {
            Ok(false) => Ok(AlternateDirStatus::Clear),
            Ok(true) | Err(_) => Ok(AlternateDirStatus::CustodyUnresolved),
        };
    }
    if mode != 0o770 {
        return Err(StoreError::StateDirectoryNotPrivate);
    }

    // Legacy `0770` shared-socket-only directory verification via verified `dir_fd`.
    match rustix::fs::openat(
        &dir_fd,
        CUSTODY_UNRESOLVED_FILE,
        ROFlags::RDONLY | ROFlags::NOFOLLOW | ROFlags::NONBLOCK | ROFlags::CLOEXEC,
        RMode::empty(),
    ) {
        Err(rustix::io::Errno::NOENT) => {}
        Ok(_) | Err(_) => return Ok(AlternateDirStatus::CustodyUnresolved),
    }

    for lock_name in ["host.lock", LOCK_INIT_NAME] {
        match rustix::fs::openat(
            &dir_fd,
            lock_name,
            ROFlags::RDONLY | ROFlags::NOFOLLOW | ROFlags::NONBLOCK | ROFlags::CLOEXEC,
            RMode::empty(),
        ) {
            Err(rustix::io::Errno::NOENT) => {}
            Ok(fd) => {
                let file = File::from(fd);
                return match Flock::lock(file, FlockArg::LockSharedNonblock) {
                    Err((_, Errno::EWOULDBLOCK)) => Ok(AlternateDirStatus::LockHeld),
                    _ => Err(StoreError::StateDirectoryNotPrivate),
                };
            }
            Err(_) => return Err(StoreError::StateDirectoryNotPrivate),
        }
    }

    // Enumerate directly through the verified `O_DIRECTORY | O_NOFOLLOW`
    // descriptor (zero pathname reopen, zero TOCTOU, `HS-ACP-010`).
    let iter_fd = dir_fd
        .try_clone()
        .map_err(|_| StoreError::StateDirectoryNotPrivate)?;
    let mut dir_iter =
        nix::dir::Dir::from(iter_fd).map_err(|_| StoreError::StateDirectoryNotPrivate)?;
    for entry in dir_iter.iter() {
        let entry = entry.map_err(|_| StoreError::StateDirectoryNotPrivate)?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        if name != b"host.sock" && name != b"runner.sock" {
            return Err(StoreError::StateDirectoryNotPrivate);
        }
        let st = rustix::fs::statat(&dir_fd, entry.file_name(), AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|_| StoreError::StateDirectoryNotPrivate)?;
        if (st.st_mode as libc::mode_t) & libc::S_IFMT != libc::S_IFSOCK || st.st_uid != euid {
            return Err(StoreError::StateDirectoryNotPrivate);
        }
    }
    Ok(AlternateDirStatus::Clear)
}

/// Checks whether `state_dir` carries an unresolved custody interlock without
/// acquiring `host.lock` (used by cross-root admission checks under the
/// cross-root admission lock, `HS-ACP-010`). Fails closed if `state_dir`
/// exists with an unreadable or non-private `custody.unresolved` entry.
pub fn has_unresolved_custody(state_dir: &Path) -> Result<bool, StoreError> {
    match fs::symlink_metadata(state_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Ok(true),
        Ok(_) => {}
    }
    let dir = check_directory(state_dir)?;
    match dir.check_destination(CUSTODY_UNRESOLVED_FILE, None) {
        Ok(false) => Ok(false),
        Ok(true) | Err(_) => Ok(true),
    }
}

/// Authoritative read-only persisted-state preflight for an inactive seat
/// (`HS-ACP-001`, `HS-ACP-004`). Enforces the exact same directory privacy
/// (`0700`), `custody.unresolved` & `state.pending` absence, `state.json`
/// `O_NOFOLLOW` + `0600` private leaf + `65,536`-byte ceiling, JSON decode,
/// `validate_state`, and initialized-lock missing-state checks as
/// [`SessionStore::read`] without mutating or creating any files.
pub fn preflight_read_state(state_dir: &Path) -> Result<Option<State>, StoreError> {
    let trimmed = trim_trailing_slashes(state_dir);
    if !trimmed.is_absolute() {
        return Err(StoreError::InvalidStateDirectory);
    }
    match fs::symlink_metadata(&trimmed) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(StoreError::StateDirectoryNotPrivate),
        Ok(_) => {}
    }
    let dir = check_directory(&trimmed)?;
    match dir.check_destination(CUSTODY_UNRESOLVED_FILE, None) {
        Ok(false) => {}
        _ => return Err(StoreError::CustodyUnresolved),
    }
    match dir.check_destination("state.pending", None) {
        Ok(false) => {}
        _ => return Err(StoreError::StateUpdateUnknown),
    }
    let file = match dir.open("state.json", OFlags::RDONLY) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let lock = match dir.open("host.lock", OFlags::RDONLY) {
                Ok(lock) => lock,
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(StoreError::StateLockUnavailable(err)),
            };
            if private_leaf(&lock)
                .map_err(|_| StoreError::InvalidStateLock)?
            {
                let mut marker = [0; UNINITIALIZED.len() + 1];
                let n = lock
                    .read_at(&mut marker, 0)
                    .map_err(StoreError::StateUnreadable)?;
                if &marker[..n] == UNINITIALIZED {
                    return Ok(None);
                }
                return Err(StoreError::StateMissing);
            }
            return Err(StoreError::InvalidStateLock);
        }
        Err(error) => return Err(StoreError::StateUnreadable(error)),
    };
    if !private_leaf(&file).map_err(StoreError::StateUnreadable)? {
        return Err(StoreError::StateNotPrivate);
    }
    let mut data = Vec::new();
    file.take(MAX_FRAME_BYTES as u64 + 1)
        .read_to_end(&mut data)
        .map_err(StoreError::StateUnreadable)?;
    if data.len() > MAX_FRAME_BYTES {
        return Err(StoreError::StateCapacityExceeded);
    }
    let state: State = serde_json::from_slice(&data).map_err(|_| StoreError::StateCorrupt)?;
    validate_state(&state)?;
    Ok(Some(state))
}

#[derive(Debug)]
pub struct SessionStore {
    dir: PathBuf,
    lock: HostLockGuard,
    /// `true` once this store instance has armed `custody.unresolved` via
    /// [`Self::arm_custody`]; ensures non-ACP seats and never-spawned frozen
    /// seats never touch or fail on custody cleanup (`HS-ACP-010`).
    custody_armed: std::sync::atomic::AtomicBool,
    /// Latched `true` when this store instance has marked custody unresolved;
    /// prevents `clear_custody` and blocks further state writes/reads/resets.
    custody_poisoned: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    inject_pre_rename_error: std::sync::Mutex<Option<StoreError>>,
}

impl SessionStore {
    /// Create a private directory if needed, then exclusively lock it.
    /// Fails closed with [`StoreError::CustodyUnresolved`] if a prior host
    /// left an unresolved process-group custody interlock on disk.
    pub fn open(state_dir: impl AsRef<Path>) -> Result<Self, StoreError> {
        let dir = state_dir.as_ref();
        let handle = create_directory(dir)?;
        let lock = HostLockGuard::lock(handle)?;
        let store = Self {
            dir: dir.to_owned(),
            lock,
            custody_armed: std::sync::atomic::AtomicBool::new(false),
            custody_poisoned: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            inject_pre_rename_error: std::sync::Mutex::new(None),
        };
        store.check_custody_clear_on_disk()?;
        Ok(store)
    }

    pub fn state_dir(&self) -> &Path {
        &self.dir
    }

    /// Arms durable pre-spawn process-group custody (`0600` `custody.unresolved`
    /// with fsync) BEFORE spawning an ACP child (`HS-ACP-010`). Normal reads and
    /// writes on THIS live `SessionStore` continue while armed; if this host
    /// crashes, is forcibly killed, or fails cleanup under `ENOSPC`, the
    /// interlock is ALREADY durably on disk and blocks reacquisition.
    pub fn arm_custody(&self, detail: &str) -> Result<(), StoreError> {
        if self.custody_poisoned.load(std::sync::atomic::Ordering::Acquire) {
            return Err(StoreError::CustodyUnresolved);
        }
        self.lock.verify()?;
        self.custody_armed
            .store(true, std::sync::atomic::Ordering::Release);
        let body = format!("{detail}\n");
        self.lock
            .dir
            .replace(CUSTODY_UNRESOLVED_FILE, body.as_bytes())
    }

    /// Latches unresolved custody on this store and ensures `custody.unresolved`
    /// is durably recorded on disk (`HS-ACP-010`).
    pub fn mark_custody_unresolved(&self, pgid: i32) -> Result<(), StoreError> {
        self.custody_poisoned
            .store(true, std::sync::atomic::Ordering::Release);
        self.lock.verify()?;
        let body = format!("pgid={pgid}\n");
        self.lock
            .dir
            .replace(CUSTODY_UNRESOLVED_FILE, body.as_bytes())
    }

    /// Clears a pre-armed `custody.unresolved` interlock strictly AFTER
    /// confirmed process-group extinction (`HS-ACP-010`). No-op if this store
    /// never armed custody (protecting non-ACP and frozen seats); refuses to
    /// clear once `mark_custody_unresolved` has latched.
    pub fn clear_custody(&self) -> Result<(), StoreError> {
        if self.custody_poisoned.load(std::sync::atomic::Ordering::Acquire) {
            return Err(StoreError::CustodyUnresolved);
        }
        if !self.custody_armed.load(std::sync::atomic::Ordering::Acquire) {
            return Ok(());
        }
        self.lock.verify()?;
        let dir = &self.lock.dir;
        if dir.check_destination(CUSTODY_UNRESOLVED_FILE, None)? {
            dir.unlink(CUSTODY_UNRESOLVED_FILE)?;
            dir.sync()?;
        }
        self.custody_armed
            .store(false, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    fn check_custody_clear_on_disk(&self) -> Result<(), StoreError> {
        match self
            .lock
            .dir
            .check_destination(CUSTODY_UNRESOLVED_FILE, None)
        {
            Ok(false) => Ok(()),
            _ => Err(StoreError::CustodyUnresolved),
        }
    }

    fn check_not_custody_poisoned(&self) -> Result<(), StoreError> {
        if self.custody_poisoned.load(std::sync::atomic::Ordering::Acquire) {
            return Err(StoreError::CustodyUnresolved);
        }
        Ok(())
    }

    /// Verifies that the owning live host's on-disk `state.json` is intact,
    /// private (`0600`), within `MAX_FRAME_BYTES`, valid per `validate_state`,
    /// and free of stray `state.pending` or unauthorized `custody.unresolved`
    /// markers (preserving a live ACP host's own armed custody interlock;
    /// `HS-ACP-001`), returning the validated persisted `State` snapshot so the
    /// caller can check compatibility against both memory and disk.
    pub fn verify_persisted_state_readable(&self) -> Result<State, StoreError> {
        if !self.custody_armed.load(std::sync::atomic::Ordering::Acquire) {
            self.check_custody_clear_on_disk()?;
        }
        self.read()?.ok_or(StoreError::StateMissing)
    }

    /// Explicit fresh start under the original exclusive lock. Never discard
    /// an interrupted update, unresolved custody interlock, substituted leaf,
    /// or tampered `acp-media` spool. Removes `state.json` durably BEFORE
    /// cleaning validated `acp-media` blobs (`HS-ACP-013`).
    pub fn reset(&self) -> Result<(), StoreError> {
        self.lock.verify()?;
        self.check_not_custody_poisoned()?;
        let dir = &self.lock.dir;
        self.check_pending()?;
        let spool = crate::media::MediaSpool::open_existing_from_parent(&dir.0)?;
        if let Some(ref sp) = spool {
            sp.preflight_validate_entries()?;
        }
        if dir.check_destination("state.json", None)? {
            dir.unlink("state.json")?;
        }
        self.lock.mark_uninitialized()?;
        dir.sync()?;
        if let Some(ref sp) = spool {
            sp.unlink_all_for_reset()?;
        }
        Ok(())
    }

    /// Opens or creates the descriptor-anchored `0700` `<state_dir>/acp-media/`
    /// spool strictly under this exclusively locked [`SessionStore`] (`HS-ACP-013`).
    pub fn open_or_create_media_spool(&self) -> Result<crate::MediaSpool, StoreError> {
        self.lock.verify()?;
        self.check_not_custody_poisoned()?;
        crate::media::MediaSpool::open_or_create_from_parent(&self.lock.dir.0)
    }

    /// Opens `<state_dir>/acp-media/` if it already exists (`Ok(None)` on `ENOENT`)
    /// strictly under this exclusively locked [`SessionStore`] (`HS-ACP-013`).
    pub fn open_existing_media_spool(&self) -> Result<Option<crate::MediaSpool>, StoreError> {
        self.lock.verify()?;
        self.check_not_custody_poisoned()?;
        crate::media::MediaSpool::open_existing_from_parent(&self.lock.dir.0)
    }

    fn check_pending(&self) -> Result<(), StoreError> {
        match self.lock.dir.check_destination("state.pending", None) {
            Ok(false) => Ok(()),
            _ => Err(StoreError::StateUpdateUnknown),
        }
    }

    pub fn read(&self) -> Result<Option<State>, StoreError> {
        self.lock.verify()?;
        self.check_not_custody_poisoned()?;
        let dir = &self.lock.dir;
        self.check_pending()?;
        let file = match dir.open("state.json", OFlags::RDONLY) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return if self.lock.is_uninitialized()? {
                    Ok(None)
                } else {
                    Err(StoreError::StateMissing)
                };
            }
            Err(error) => return Err(StoreError::StateUnreadable(error)),
        };
        if !private_leaf(&file).map_err(StoreError::StateUnreadable)? {
            return Err(StoreError::StateNotPrivate);
        }
        let mut data = Vec::new();
        file.take(MAX_FRAME_BYTES as u64 + 1)
            .read_to_end(&mut data)
            .map_err(StoreError::StateUnreadable)?;
        if data.len() > MAX_FRAME_BYTES {
            return Err(StoreError::StateCapacityExceeded);
        }
        let state: State = serde_json::from_slice(&data).map_err(|_| StoreError::StateCorrupt)?;
        validate_state(&state)?;
        Ok(Some(state))
    }

    pub fn write(&self, state: &State) -> Result<(), StoreError> {
        // A lower bound rejects oversized interactive queues before allocating
        // JSON. Do not evict here: only the host/core can authorize removal of
        // undelivered items. The exact escaped/indented size is checked below.
        let mut queued_bytes = 0usize;
        for item in state.pending_interactive.iter() {
            queued_bytes = queued_bytes
                .saturating_add(r#"{"id":"","source":"","prompt":"","created_at":""}"#.len());
            for text in [&item.id, &item.source, &item.prompt, &item.created_at] {
                queued_bytes = queued_bytes.saturating_add(text.len());
            }
            if !item.attachments.is_empty() {
                queued_bytes = queued_bytes.saturating_add(r#","attachments":[]"#.len());
                for att in &item.attachments {
                    queued_bytes = queued_bytes
                        .saturating_add(
                            r#"{"media_id":"","mime_type":"","byte_len":0,"sha256":"","name":""}"#
                                .len(),
                        )
                        .saturating_add(att.media_id.len())
                        .saturating_add(att.mime_type.len())
                        .saturating_add(att.sha256.len())
                        .saturating_add(att.name.len());
                }
            }
            if queued_bytes > MAX_FRAME_BYTES {
                return Err(StoreError::StateCapacityExceeded);
            }
        }
        // Capacity, including the final newline and Go HTML expansion, is
        // checked BEFORE the marker. Failure here cannot poison an old state.
        let mut data = to_go_json_pretty(state).map_err(|_| StoreError::StateCapacityExceeded)?;
        data.push('\n');
        if data.len() > MAX_FRAME_BYTES {
            return Err(StoreError::StateCapacityExceeded);
        }
        validate_state(state)?;
        self.lock.verify()?;
        self.check_not_custody_poisoned()?;
        let dir = &self.lock.dir;
        dir.check_destination("state.json", None)?;
        let mut pending = dir.create_checked_pending("state.pending")?;
        pending
            .write_all(b"update-in-progress\n")
            .and_then(|()| pending.sync_all())
            .map_err(StoreError::StateSyncUnknown)?;
        dir.sync()?;
        // Keep the pending marker until both the state and the removal of
        // first-start status are durable. If `replace_phased` fails definitely
        // BEFORE `renameat` (regardless of error variant: `StateWriteFailed`,
        // `StateDirectoryNotPrivate`, `StateNotPrivate`, etc.), remove
        // `state.pending` so storage never strands a marker while unpoisoned
        // (escalating to `StateUpdateUnknown` if pending cleanup itself fails).
        // Once `renameat` succeeds (`renamed == true`), ANY subsequent I/O
        // failure leaves on-disk vs in-memory state ambiguous and keeps
        // `state.pending` so the host poisons fail-closed (`HS-ACP-005`).
        #[cfg(test)]
        let replace_res = match self
            .inject_pre_rename_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            Some(err) => {
                debug_assert!(self.dir.join("state.pending").exists());
                Err((false, err))
            }
            None => dir.replace_phased("state.json", data.as_bytes()),
        };
        #[cfg(not(test))]
        let replace_res = dir.replace_phased("state.json", data.as_bytes());
        if let Err((renamed, err)) = replace_res {
            if !renamed {
                let cleaned = dir
                    .check_destination("state.pending", Some(&pending))
                    .and_then(|matched| {
                        if matched {
                            dir.unlink("state.pending")
                        } else {
                            Err(StoreError::StateUpdateUnknown)
                        }
                    })
                    .and_then(|()| dir.sync());
                if cleaned.is_err() {
                    return Err(StoreError::StateUpdateUnknown);
                }
            }
            return Err(err);
        }
        if self
            .lock
            .is_uninitialized()
            .map_err(|_| StoreError::StateUpdateUnknown)?
        {
            self.lock
                .file
                .set_len(0)
                .and_then(|()| self.lock.file.sync_all())
                .map_err(|_| StoreError::StateUpdateUnknown)?;
        }
        dir.check_destination("state.pending", Some(&pending))
            .map_err(|_| StoreError::StateUpdateUnknown)?;
        dir.unlink("state.pending")
            .map_err(|_| StoreError::StateUpdateUnknown)?;
        dir.sync().map_err(|_| StoreError::StateUpdateUnknown)
    }
}

pub(crate) fn atomic_write(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
    check_directory(dir)?.replace(name, bytes)
}

pub(crate) fn atomic_write_unchecked(
    dir: &Path,
    name: &str,
    bytes: &[u8],
) -> Result<(), StoreError> {
    let mut temporary = tempfile::Builder::new()
        .prefix(".state-")
        .tempfile_in(dir)
        .map_err(StoreError::StateWriteFailed)?;
    temporary
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(StoreError::StateWriteFailed)?;
    temporary
        .write_all(bytes)
        .and_then(|()| temporary.as_file().sync_all())
        .map_err(StoreError::StateWriteFailed)?;
    temporary
        .persist(dir.join(name))
        .map_err(|error| StoreError::StateWriteFailed(error.error))?;
    sync_directory(dir)
}

/// Journal integrity only: never mutate or renumber records during validation.
pub fn validate_state(state: &State) -> Result<(), StoreError> {
    let has_acp_media = sanctuary_wire::state_has_acp_media(state);
    let version_valid = match state.version {
        1 => !has_acp_media && state.notice_mode.is_empty() && state.admission.is_none(),
        2 => !has_acp_media && state.notice_mode.is_empty() && state.admission.is_some(),
        3 | 4 => {
            !has_acp_media
                && state.notice_mode == "work-reference"
                && state.admission.is_none()
                && state.protocol.is_some()
        }
        5 => {
            has_acp_media
                && state.mode == Some(sanctuary_wire::WireMode::Interactive)
                && state.interactive_backend == Some(sanctuary_wire::WireInteractiveBackend::Acp)
                && state.notice_mode.is_empty()
                && state.admission.is_none()
                && state.protocol.is_none()
                && state.notification.is_none()
        }
        _ => false,
    };
    if !state.acp_media_quarantined_reason.is_empty()
        && (sanctuary_wire::validate_acp_media_quarantine_reason(
            &state.acp_media_quarantined_reason,
        )
        .is_err()
            || state.fence != Some(sanctuary_wire::WireFence::Unknown))
    {
        return Err(StoreError::StateCorrupt);
    }
    if !version_valid
        || sanctuary_wire::ExecutionId::parse(&state.execution).is_err()
        || state.epoch == 0
        || state.fence.is_none()
        || state.input_state.is_none()
        || (state.input_state == Some(WireInputState::SecurityStop) && !state.security_stopped)
        || (state.frozen
            && (state.pre_freeze_fence.is_none()
                || (state.fence == Some(sanctuary_wire::WireFence::Unknown)
                    && state.pre_freeze_fence != Some(sanctuary_wire::WireFence::Unknown))))
        || (!state.tmux_session.is_empty()
            && sanctuary_wire::validate_tmux_session_name(&state.tmux_session).is_err()
            && !sanctuary_wire::is_legacy_generated_tmux_session_name(
                &state.execution,
                &state.tmux_session,
            ))
        || state.wake_hooks.iter().any(|hook| {
            !hook.tmux_session.is_empty()
                && sanctuary_wire::validate_tmux_session_name(&hook.tmux_session).is_err()
        })
        || (!state.acp_session_id.is_empty()
            && sanctuary_wire::validate_acp_session_id(&state.acp_session_id).is_err())
        || state.acp_inflight.as_ref().is_some_and(|turn| {
            turn.item_id.is_empty()
                || turn.item_rev == 0
                || turn.source.is_empty()
                || turn.rpc_id == 0
                || sanctuary_wire::validate_acp_session_id(&turn.acp_session_id).is_err()
                || state
                    .pending_interactive
                    .iter()
                    .filter(|item| {
                        item.id == turn.item_id
                            && item.rev == turn.item_rev
                            && item.source == turn.source
                    })
                    .count()
                    != 1
        })
        || (!state.supervisor.is_empty()
            && sanctuary_wire::validate_supervisor(&state.execution, &state.supervisor).is_err())
        || state.records.len() > MAX_RECORDS
    {
        return Err(StoreError::StateCorrupt);
    }
    if (state.version == 4) != state.notification.is_some()
        || (!state.debug_attach && state.debug.is_some())
        || (state.version == 2 && !valid_admission(state.admission.as_ref()))
    {
        return Err(StoreError::StateCorrupt);
    }
    if let Some(protocol) = &state.protocol {
        use sha2::{Digest, Sha256};
        let count = protocol.pending.len() as u64;
        if count > protocol.wire_sequence {
            return Err(StoreError::StateCorrupt);
        }
        let mut keys = HashSet::new();
        for (index, action) in protocol.pending.iter().enumerate() {
            if action.sequence != protocol.wire_sequence - count + index as u64 + 1
                || action.key.is_empty()
                || !keys.insert(&action.key)
                || action.data.is_empty()
                || action.digest != hex::encode(Sha256::digest(&*action.data))
                || (!action.input_id.is_empty()
                    && !state.records.iter().any(|record| {
                        record.notice.id == action.input_id
                            && matches!(
                                record.state,
                                sanctuary_wire::WireRecordState::Unknown
                                    | sanctuary_wire::WireRecordState::Applied
                            )
                    }))
            {
                return Err(StoreError::StateCorrupt);
            }
        }
    } else if state.records.iter().any(|r| {
        r.native_accepted
            || !r.native_session.is_empty()
            || !r.native_turn.is_empty()
            || !r.native_receipt.is_empty()
            || !r.outcome.is_empty()
    }) {
        return Err(StoreError::StateCorrupt);
    }
    let mut seen = HashSet::new();
    let mut previous: u64 = 0;
    for record in state.records.iter() {
        let keyed = !record.notice.coalesce_key.is_empty();
        let effective_flags_valid = if keyed {
            (!record.notice.urgent || record.effective_urgent)
                && (!record.notice.interrupt
                    || (record.effective_interrupt && record.effective_urgent))
                && (!record.effective_interrupt || record.effective_urgent)
                && (record.notice.coalesced_count > 0
                    || (record.effective_interrupt == record.notice.interrupt
                        && record.effective_urgent
                            == (record.notice.urgent || record.notice.interrupt)))
        } else {
            !record.effective_urgent && !record.effective_interrupt
        };
        let origin_valid = record
            .internal_origin
            .as_ref()
            .is_none_or(|origin| origin.is_valid() && !origin.invalidated);
        let suppressed_valid = !record.suppressed
            || (record.state == sanctuary_wire::WireRecordState::Applied
                && record
                    .internal_origin
                    .as_ref()
                    .is_some_and(|origin| origin.is_valid() && !origin.invalidated));
        let ask_source_valid = if record.ask_source.is_empty() {
            true
        } else {
            sanctuary_wire::validate_ask_source(&record.ask_source)
                && sanctuary_wire::validate_ask_correlation_id(&record.notice.id)
                && !record.notice.prompt.trim().is_empty()
                && record.notice.reference.is_empty()
                && !record.notice.urgent
                && !record.notice.interrupt
                && record.notice.coalesce_key.is_empty()
                && record.notice.coalesced_count == 0
                && record.notice.preserve_prompt
                && !record.effective_urgent
                && !record.effective_interrupt
                && record.internal_origin.is_none()
                && !record.suppressed
        };
        if sanctuary_wire::validate_stored_notice(&record.notice).is_err()
            || !effective_flags_valid
            || !origin_valid
            || !suppressed_valid
            || !ask_source_valid
            || !seen.insert(&record.notice.id)
            || record.sequence == 0
            || (previous != 0 && previous.checked_add(1) != Some(record.sequence))
            || record.digest
                != digest_notice_mode(&state.notice_mode, &record.notice, &state.selection)
        {
            return Err(StoreError::StateCorrupt);
        }
        previous = record.sequence;
    }
    let mut pending_ids = HashSet::new();
    let mut media_ids = HashSet::new();
    let mut seat_media_files: usize = 0;
    let mut seat_media_bytes: usize = 0;
    for item in state.pending_interactive.iter() {
        if item.id.is_empty()
            || !pending_ids.insert(&item.id)
            || item
                .internal_origin
                .as_ref()
                .is_some_and(|origin| !origin.is_valid())
        {
            return Err(StoreError::StateCorrupt);
        }
        if item.coalesce_key.is_empty() {
            if item.coalesced_count != 0 {
                return Err(StoreError::StateCorrupt);
            }
        } else if sanctuary_wire::CoalesceKey::parse(&item.coalesce_key).is_err() {
            return Err(StoreError::StateCorrupt);
        }
        if sanctuary_wire::is_ask_source(&item.source)
            && (!sanctuary_wire::validate_ask_source(&item.source)
                || !sanctuary_wire::validate_ask_correlation_id(&item.id)
                || item.prompt.len() > sanctuary_wire::MAX_NOTICE_PAYLOAD
                || item.prompt.contains('\0')
                || item.prompt.trim().is_empty()
                || item.urgent
                || item.interrupt
                || !item.coalesce_key.is_empty()
                || item.coalesced_count != 0
                || item.internal_origin.is_some()
                || !item.attachments.is_empty()
                || item.rev == 0
                || item.rev > state.item_rev_seq)
        {
            return Err(StoreError::StateCorrupt);
        }
        if !item.attachments.is_empty() {
            if state.mode != Some(sanctuary_wire::WireMode::Interactive)
                || state.interactive_backend != Some(sanctuary_wire::WireInteractiveBackend::Acp)
                || item.source != "human"
                || item.rev == 0
                || !item.coalesce_key.is_empty()
                || item.coalesced_count != 0
                || item.internal_origin.is_some()
                || item.attachments.len() > sanctuary_wire::MAX_ACP_TURN_IMAGES
            {
                return Err(StoreError::StateCorrupt);
            }
            let mut turn_bytes: usize = 0;
            for att in &item.attachments {
                let len = usize::try_from(att.byte_len).map_err(|_| StoreError::StateCorrupt)?;
                if sanctuary_wire::validate_acp_media_id(&att.media_id).is_err()
                    || !media_ids.insert(att.media_id.as_str())
                    || sanctuary_wire::validate_acp_image_mime(&att.mime_type).is_err()
                    || len == 0
                    || len > sanctuary_wire::MAX_ACP_IMAGE_BYTES
                    || sanctuary_wire::validate_sha256_hex(&att.sha256).is_err()
                    || sanctuary_wire::validate_acp_attachment_name(&att.name).is_err()
                {
                    return Err(StoreError::StateCorrupt);
                }
                turn_bytes = turn_bytes.saturating_add(len);
                seat_media_files = seat_media_files.saturating_add(1);
                seat_media_bytes = seat_media_bytes.saturating_add(len);
            }
            if turn_bytes > sanctuary_wire::MAX_ACP_TURN_IMAGE_BYTES
                || seat_media_files > sanctuary_wire::MAX_ACP_SEAT_SPOOL_FILES
                || seat_media_bytes > sanctuary_wire::MAX_ACP_SEAT_SPOOL_BYTES
            {
                return Err(StoreError::StateCorrupt);
            }
        }
    }
    if let Some(goal) = state.goal.as_ref() {
        if goal.paused {
            let steps_ok = !goal.steps.is_empty() && u32::try_from(goal.steps.len()).is_ok();
            let index_ok = u32::try_from(goal.current_index)
                .ok()
                .and_then(|idx| usize::try_from(idx).ok())
                .is_some_and(|idx| idx < goal.steps.len());
            let max_nudges_ok =
                goal.spec.max_nudges > 0 && u32::try_from(goal.spec.max_nudges).is_ok();
            let nudges_ok = goal.nudges_sent >= 0
                && goal.nudges_sent < goal.spec.max_nudges
                && u32::try_from(goal.nudges_sent).is_ok();
            if goal.state != sanctuary_wire::WireGoalState::Active
                || goal.completed
                || !steps_ok
                || !index_ok
                || goal.spec.grace_ms <= 0
                || !max_nudges_ok
                || !nudges_ok
                || !sanctuary_wire::is_valid_goal_pause_timestamp(&goal.paused_at)
                || !sanctuary_wire::validate_stored_goal_pause_reason(&goal.pause_reason)
            {
                return Err(StoreError::StateCorrupt);
            }
        } else if !goal.paused_at.is_empty() || !goal.pause_reason.is_empty() {
            return Err(StoreError::StateCorrupt);
        }
    }
    if let Some(consumer) = state.exclusive_consumer.as_ref()
        && (state.session_id.is_empty()
            || !sanctuary_wire::is_scalar(&state.session_id)
            || !sanctuary_wire::is_scalar(&consumer.consumer_id)
            || ((consumer.active_turn_rev == 0) != consumer.active_turn_id.is_empty()))
    {
        return Err(StoreError::StateCorrupt);
    }
    if (!state.records.is_empty() && state.sequence != previous)
        || (state.records.is_empty()
            && state.sequence != 0
            && (state.records.0.is_none() || state.notification.is_some()))
    {
        return Err(StoreError::StateCorrupt);
    }
    Ok(())
}

/// Size of the Go-compatible snapshot on disk, including its final newline.
pub fn serialized_state_len(state: &State) -> Option<usize> {
    to_go_json_pretty(state).ok().map(|s| s.len() + 1)
}

/// Descriptor-anchored private `0700` state directory protected by an exclusive
/// non-inherited `0600` `O_NOFOLLOW | O_CLOEXEC` flock (reused by `exec-loop`,
/// `HS-RSHELL-019`).
#[derive(Debug)]
pub struct PrivateStateDir {
    path: PathBuf,
    dir: PrivateDirHandle,
    _lock: Flock<File>,
}

impl PrivateStateDir {
    /// Opens or creates `state_dir` at exact mode `0700` and acquires a stable
    /// non-inherited exclusive `flock` on `lock_name` (`HostAlreadyActive` when
    /// contested). Never unlinks `lock_name`.
    pub fn open_locked(
        state_dir: impl AsRef<Path>,
        lock_name: &str,
    ) -> Result<Self, StoreError> {
        let dir_path = trim_trailing_slashes(state_dir.as_ref());
        if !dir_path.is_absolute()
            || lock_name.is_empty()
            || lock_name.contains('/')
            || matches!(lock_name, "." | "..")
        {
            return Err(StoreError::InvalidStateDirectory);
        }
        match DirBuilder::new().mode(0o700).create(&dir_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if let Some(parent) = dir_path.parent() {
                    DirBuilder::new()
                        .recursive(true)
                        .mode(0o700)
                        .create(parent)
                        .map_err(|_| StoreError::StateDirectoryNotPrivate)?;
                }
                match DirBuilder::new().mode(0o700).create(&dir_path) {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(_) => return Err(StoreError::StateDirectoryNotPrivate),
                }
            }
            Err(_) => return Err(StoreError::StateDirectoryNotPrivate),
        }
        let dir = check_directory(&dir_path)?;
        let file = match dir.open(lock_name, OFlags::RDWR) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                match dir.open(lock_name, OFlags::RDWR | OFlags::CREATE | OFlags::EXCL) {
                    Ok(created) => {
                        created
                            .set_permissions(fs::Permissions::from_mode(0o600))
                            .map_err(StoreError::StateLockUnavailable)?;
                        created
                    }
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => dir
                        .open(lock_name, OFlags::RDWR)
                        .map_err(StoreError::StateLockUnavailable)?,
                    Err(err) => return Err(StoreError::StateLockUnavailable(err)),
                }
            }
            Err(e) => return Err(StoreError::StateLockUnavailable(e)),
        };
        if !private_leaf(&file).map_err(|_| StoreError::InvalidStateLock)? {
            return Err(StoreError::InvalidStateLock);
        }
        let locked = match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
            Ok(lock) => lock,
            Err((_, Errno::EWOULDBLOCK)) => return Err(StoreError::HostAlreadyActive),
            Err((_, err)) => return Err(StoreError::StateLockUnavailable(err.into())),
        };
        dir.verify()?;
        if !private_leaf(&locked).map_err(|_| StoreError::InvalidStateLock)? {
            return Err(StoreError::InvalidStateLock);
        }
        Ok(Self {
            path: dir_path,
            dir,
            _lock: locked,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn read_file(&self, name: &str, max_bytes: usize) -> Result<Option<Vec<u8>>, StoreError> {
        read_private_leaf(&self.dir, name, max_bytes)
    }

    pub fn write_atomic(&self, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
        self.dir.replace(name, bytes)
    }

    pub fn unlink_if_exists(&self, name: &str) -> Result<(), StoreError> {
        match unlinkat(Some(self.dir.0.as_raw_fd()), name, UnlinkatFlags::NoRemoveDir) {
            Ok(()) => self.dir.sync(),
            Err(Errno::ENOENT) => Ok(()),
            Err(e) => Err(StoreError::StateSyncUnknown(e.into())),
        }
    }

    /// Opens or creates a private `0700` child directory anchored inside this
    /// directory and returns a handle for `0600` atomic writes inside it.
    pub fn open_subdir(&self, name: &str) -> Result<PrivateSubDir, StoreError> {
        if name.is_empty() || name.contains('/') || matches!(name, "." | "..") {
            return Err(StoreError::InvalidStateDirectory);
        }
        self.dir.verify()?;
        match nix::sys::stat::mkdirat(
            Some(self.dir.0.as_raw_fd()),
            name,
            Mode::S_IRWXU,
        ) {
            Ok(()) => self.dir.sync()?,
            Err(Errno::EEXIST) => {}
            Err(_) => return Err(StoreError::StateDirectoryNotPrivate),
        }
        let fd = rustix::fs::openat(
            &self.dir.0,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            FileMode::empty(),
        )
        .map_err(|_| StoreError::StateDirectoryNotPrivate)?;
        let handle = PrivateDirHandle(fd);
        handle.verify()?;
        Ok(PrivateSubDir {
            path: self.path.join(name),
            dir: handle,
        })
    }
}

#[derive(Debug)]
pub struct PrivateSubDir {
    path: PathBuf,
    dir: PrivateDirHandle,
}

impl PrivateSubDir {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn read_file(&self, name: &str, max_bytes: usize) -> Result<Option<Vec<u8>>, StoreError> {
        read_private_leaf(&self.dir, name, max_bytes)
    }

    pub fn write_atomic(&self, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
        self.dir.replace(name, bytes)
    }

    pub fn list_names(&self) -> Result<Vec<String>, StoreError> {
        self.dir.verify()?;
        let mut names = Vec::new();
        let entries = fs::read_dir(&self.path).map_err(StoreError::StateUnreadable)?;
        for entry in entries {
            let entry = entry.map_err(StoreError::StateUnreadable)?;
            if let Ok(name) = entry.file_name().into_string()
                && !name.starts_with('.')
            {
                names.push(name);
            }
        }
        names.sort();
        Ok(names)
    }
}

fn read_private_leaf(
    dir: &PrivateDirHandle,
    name: &str,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, StoreError> {
    dir.verify()?;
    let file = match dir.open(name, OFlags::RDONLY) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Err(StoreError::StateNotPrivate),
        Err(e) => return Err(StoreError::StateUnreadable(e)),
    };
    if !private_leaf(&file).map_err(|_| StoreError::StateNotPrivate)? {
        return Err(StoreError::StateNotPrivate);
    }
    let mut data = Vec::new();
    let cap = u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX);
    file.take(cap)
        .read_to_end(&mut data)
        .map_err(StoreError::StateUnreadable)?;
    if data.len() > max_bytes {
        return Err(StoreError::StateCapacityExceeded);
    }
    Ok(Some(data))
}

// Opaque admission evidence is retained verbatim; reject incomplete structural envelopes.
fn valid_admission(raw: Option<&sanctuary_wire::GoRawJson>) -> bool {
    let Some(value) = raw.and_then(|r| serde_json::from_str::<serde_json::Value>(r.get()).ok())
    else {
        return false;
    };
    let record = &value["record"];
    let lease = &value["lease"];
    let binding = &record["binding"];
    let required = [
        "execution",
        "registration",
        "operation",
        "session",
        "profile",
        "environment",
        "permissions",
        "runtime",
        "vendor",
        "model",
        "effort",
        "native_release",
        "native_session",
        "runner_instance",
        "plan_digest",
        "profile_lock",
        "profile_fragment",
        "transport",
        "workspace",
        "home",
        "runner_socket",
    ];
    let consistent = [
        "registration",
        "session",
        "generation",
        "home",
        "profile",
        "profile_lock",
        "environment",
    ];
    record["version"].as_u64() == Some(1)
        && lease["version"].as_u64() == Some(1)
        && record["revision"].as_u64().is_some_and(|n| n > 0)
        && lease["revision"].as_u64().is_some_and(|n| n > 0)
        && record["lifecycle"].as_str() == Some("started")
        && lease["disposition"].as_str() == Some("bound")
        && required
            .iter()
            .all(|key| binding[*key].as_str().is_some_and(|s| !s.is_empty()))
        && binding["generation"].as_u64().is_some_and(|n| n > 0)
        && binding["runner"].is_object()
        && binding["harness"].is_object()
        && consistent.iter().all(|key| binding[*key] == lease[*key])
        && ["id", "acquire_id", "started_at"]
            .iter()
            .all(|key| lease[*key].as_str().is_some_and(|s| !s.is_empty()))
        && lease["pid"].as_u64().is_some_and(|n| n > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sanctuary_wire::{Selection, WireAccessMode, WireFence, WireInputState};

    fn minimal_state() -> State {
        State {
            version: 1,
            epoch: 1,
            execution: "store-unit".into(),
            adapter: "json-fixture".into(),
            selection: Selection {
                vendor: "fixture".into(),
                model: "tiny".into(),
                reasoning: "low".into(),
            },
            fence: Some(WireFence::Open),
            input_state: Some(WireInputState::Idle),
            access_mode: Some(WireAccessMode::Local),
            ..State::default()
        }
    }

    // Exercises the EXACT post-`state.pending`-creation pre-rename cleanup
    // branch (`P1-1`) for `StateNotPrivate`, `StateDirectoryNotPrivate`, and
    // `StateWriteFailed`, plus pre-spawn `arm_custody` / `clear_custody` lifecycle.
    #[test]
    fn post_marker_pre_rename_failures_clean_pending_and_pre_spawn_custody_blocks_reopen()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let state_dir = tmp.path().join("seat-post-marker");
        let store = SessionStore::open(&state_dir)?;
        let state = minimal_state();
        store.write(&state)?;

        for (injected, expected) in [
            (StoreError::StateNotPrivate, "state_not_private"),
            (
                StoreError::StateDirectoryNotPrivate,
                "state_directory_not_private",
            ),
            (
                StoreError::StateWriteFailed(io::Error::other("rename failed")),
                "state_write_failed",
            ),
        ] {
            *store
                .inject_pre_rename_error
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(injected);
            let err = store
                .write(&state)
                .err()
                .ok_or("expected pre-rename error")?;
            assert_eq!(err.as_code(), expected);
            assert!(
                !state_dir.join("state.pending").exists(),
                "post-marker pre-rename {expected} must remove state.pending cleanly"
            );
            // Subsequent normal write succeeds with zero stranded marker!
            store.write(&state)?;
        }

        // Unarmed store `clear_custody()` is a strict no-op (protecting non-ACP
        // and never-spawned frozen seats).
        assert!(!has_unresolved_custody(&state_dir)?);
        store.clear_custody()?;

        // Pre-spawn `arm_custody`: live store still reads/writes cleanly while
        // `has_unresolved_custody` reports true; `clear_custody` clears cleanly;
        // dropping WITHOUT `clear_custody` blocks subsequent `SessionStore::open` (`P0-C`)!
        store.arm_custody("gen=1")?;
        assert!(has_unresolved_custody(&state_dir)?);
        store.write(&state)?;
        let _ = store.read()?;
        store.clear_custody()?;
        assert!(!has_unresolved_custody(&state_dir)?);
        store.arm_custody("gen=2")?;
        drop(store);
        assert!(has_unresolved_custody(&state_dir)?);
        let err = SessionStore::open(&state_dir)
            .err()
            .ok_or("uncleaned pre-spawn custody must block SessionStore::open")?;
        assert_eq!(err.as_code(), "acp_cleanup_failed");
        Ok(())
    }

    #[test]
    fn probe_alternate_session_dir_handles_legacy_0770_socket_only_and_fails_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::net::UnixListener;

        let tmp = tempfile::Builder::new().prefix("alt-probe-").tempdir_in("/tmp")?;

        // 1. Missing dir -> Clear.
        assert_eq!(
            probe_alternate_session_dir(&tmp.path().join("absent"))?,
            AlternateDirStatus::Clear
        );

        // 2. Clean legacy `0770` socket-only dir (empty or with stale `host.sock`) -> Clear!
        let sock_dir = tmp.path().join("legacy-0770");
        fs::create_dir(&sock_dir)?;
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o770))?;
        assert_eq!(probe_alternate_session_dir(&sock_dir)?, AlternateDirStatus::Clear);
        let sock_path = sock_dir.join("host.sock");
        let listener = UnixListener::bind(&sock_path)?;
        drop(listener);
        assert_eq!(probe_alternate_session_dir(&sock_dir)?, AlternateDirStatus::Clear);

        // 3. `0770` dir with `custody.unresolved` -> CustodyUnresolved!
        fs::write(sock_dir.join(CUSTODY_UNRESOLVED_FILE), b"gen=1\n")?;
        assert_eq!(
            probe_alternate_session_dir(&sock_dir)?,
            AlternateDirStatus::CustodyUnresolved
        );
        fs::remove_file(sock_dir.join(CUSTODY_UNRESOLVED_FILE))?;

        // 4. `0770` dir with locked `.host.lock.init` -> LockHeld!
        let init_file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(sock_dir.join(LOCK_INIT_NAME))?;
        let held = Flock::lock(init_file, FlockArg::LockExclusiveNonblock)
            .map_err(|(_, e)| io::Error::from(e))?;
        assert_eq!(
            probe_alternate_session_dir(&sock_dir)?,
            AlternateDirStatus::LockHeld
        );
        drop(held);
        // Unlocked `.host.lock.init` in `0770` -> fail-closed StateDirectoryNotPrivate!
        assert!(matches!(
            probe_alternate_session_dir(&sock_dir),
            Err(StoreError::StateDirectoryNotPrivate)
        ));
        fs::remove_file(sock_dir.join(LOCK_INIT_NAME))?;

        // 5. `0770` dir with `state.pending` or `state.json` -> fail-closed!
        fs::write(sock_dir.join("state.pending"), b"{}\n")?;
        assert!(matches!(
            probe_alternate_session_dir(&sock_dir),
            Err(StoreError::StateDirectoryNotPrivate)
        ));
        fs::remove_file(sock_dir.join("state.pending"))?;

        // 6. Regular file masquerading as `host.sock` in `0770` -> fail-closed!
        fs::remove_file(&sock_path)?;
        fs::write(&sock_path, b"not-a-socket")?;
        assert!(matches!(
            probe_alternate_session_dir(&sock_dir),
            Err(StoreError::StateDirectoryNotPrivate)
        ));
        fs::remove_file(&sock_path)?;

        // 7. World-accessible `0755` dir -> fail-closed!
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o755))?;
        assert!(matches!(
            probe_alternate_session_dir(&sock_dir),
            Err(StoreError::StateDirectoryNotPrivate)
        ));
        Ok(())
    }
}
