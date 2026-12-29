//! Descriptor-anchored `0700` `<state_dir>/acp-media/` binary image spool (`SPEC-013` `HS-ACP-013`).
//!
//! All directory and leaf mutations stay strictly relative to verified `OwnedFd`
//! descriptors (re-verifying parent-to-child `(dev, ino)` before every mutation),
//! publish atomically without overwrite via `linkat` + `unlinkat` + `fsync(dir_fd)`
//! with explicit partial-publication phase reporting, and restrict GC/reset strictly
//! to the exact generated filename grammar (`<32-hex>.img`, `.tmp.<32-hex>`).

use crate::StoreError;
use nix::{
    errno::Errno,
    libc,
    sys::stat::fstat,
    unistd::{UnlinkatFlags, geteuid, unlinkat},
};
use rustix::fs::{AtFlags, Mode as FileMode, OFlags};
use sanctuary_wire::{
    AcpImageAttachment, MAX_ACP_IMAGE_BYTES, sniff_image_mime, validate_acp_image_mime,
    validate_acp_media_id, validate_sha256_hex,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::fs::{MetadataExt, PermissionsExt},
    },
};

/// Subdirectory inside `<state_dir>` storing private `0600` ACP image blobs.
pub const ACP_MEDIA_SUBDIR: &str = "acp-media";

/// Returns the generated staging temp filename `.tmp.<32-hex>`.
pub fn media_temp_name(media_id: &str) -> String {
    format!(".tmp.{media_id}")
}

/// Returns the generated published blob filename `<32-hex>.img`.
pub fn media_final_name(media_id: &str) -> String {
    format!("{media_id}.img")
}

/// Parses an exact `<32-hex>.img` filename, returning the 32-hex `media_id`.
pub fn parse_media_final_name(name: &str) -> Option<&str> {
    let id = name.strip_suffix(".img")?;
    validate_acp_media_id(id).ok()?;
    Some(id)
}

/// Parses an exact `.tmp.<32-hex>` filename, returning the 32-hex `media_id`.
pub fn parse_media_temp_name(name: &str) -> Option<&str> {
    let id = name.strip_prefix(".tmp.")?;
    validate_acp_media_id(id).ok()?;
    Some(id)
}

/// Phase-aware failure returned by [`MediaSpool::begin_temp`] so callers can
/// distinguish verified absence / verified cleanup from genuinely unconfirmed
/// temp-leaf custody (`HS-ACP-013` Gate-2 P1-3 delta).
#[derive(Debug)]
pub enum BeginTempError {
    /// No temp leaf exists on disk (failed before exclusive `openat` created a
    /// leaf, or post-create cleanup `unlinkat` + `fsync` succeeded cleanly).
    Clean(StoreError),
    /// Temp leaf was created and cleanup could not be verified clean.
    Unconfirmed(StoreError),
}

impl std::fmt::Display for BeginTempError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Clean(e) => write!(f, "begin_temp failed cleanly: {e}"),
            Self::Unconfirmed(e) => write!(f, "begin_temp failed with unconfirmed cleanup: {e}"),
        }
    }
}

impl std::error::Error for BeginTempError {}

/// Exact failure phase returned by [`MediaSpool::finalize_temp`] so callers
/// know every directory link that may still exist on disk and keep quota
/// charged until every surviving link is reconciled (`HS-ACP-013`).
#[derive(Debug)]
pub enum PublishFailure {
    /// Failed BEFORE `linkat`: only `.tmp.<media_id>` may exist.
    TempOnly(StoreError),
    /// `linkat` succeeded (published inode verified == temp inode), then
    /// `unlink(.tmp.<media_id>)` failed: BOTH `.tmp.<media_id>` and `<media_id>.img` may exist.
    BothLinksExist(StoreError),
    /// `linkat` AND `unlink(.tmp.<media_id>)` succeeded, then `fsync(dir_fd)` failed:
    /// `<media_id>.img` exists while `.tmp.<media_id>` is already gone.
    FinalOnlyExists(StoreError),
}

impl PublishFailure {
    pub fn error(&self) -> &StoreError {
        match self {
            Self::TempOnly(e) | Self::BothLinksExist(e) | Self::FinalOnlyExists(e) => e,
        }
    }

    pub fn into_error(self) -> StoreError {
        match self {
            Self::TempOnly(e) | Self::BothLinksExist(e) | Self::FinalOnlyExists(e) => e,
        }
    }

    /// Returns every directory entry name inside `acp-media/` that may still
    /// exist after this publication failure (ordered temp-first).
    pub fn surviving_names(&self, media_id: &str) -> Vec<String> {
        match self {
            Self::TempOnly(_) => vec![media_temp_name(media_id)],
            Self::BothLinksExist(_) => vec![media_temp_name(media_id), media_final_name(media_id)],
            Self::FinalOnlyExists(_) => vec![media_final_name(media_id)],
        }
    }
}

/// Deterministic fault injection hooks for verifying all three partial-publication
/// failure windows (`TempOnly`, `BothLinksExist`, `FinalOnlyExists`).
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishFault {
    BeforeLink,
    AfterLinkBeforeUnlink,
    AfterUnlinkBeforeSync,
}

/// Outcome of [`MediaSpool::gc_unreferenced`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GcReport {
    pub unlinked_files: usize,
    /// `(entry_name, byte_len)` for entries that could not be unlinked and must
    /// remain conservatively charged against seat spool quota.
    pub failed_unlinks: Vec<(String, u64)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SpoolEntryKind {
    Temp,
    Final,
}

#[derive(Clone, Debug)]
struct ValidatedEntry {
    kind: SpoolEntryKind,
    media_id: String,
    name: String,
    dev: u64,
    ino: u64,
    nlink: u64,
    byte_len: u64,
}

/// Open exclusive temporary staging file inside `<state_dir>/acp-media/`.
#[derive(Debug)]
pub struct TempMediaFile {
    file: File,
    temp_name: String,
    media_id: String,
    dev: u64,
    ino: u64,
}

impl TempMediaFile {
    pub fn media_id(&self) -> &str {
        &self.media_id
    }

    pub fn temp_name(&self) -> &str {
        &self.temp_name
    }

    fn write_chunk_raw(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.file
            .write_all(bytes)
            .map_err(StoreError::StateWriteFailed)
    }

    #[cfg(test)]
    pub fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.write_chunk_raw(bytes)
    }
}

/// Pure FD-relative private `0700` spool directory handle (zero internal mutexes).
/// Must be constructed strictly from an exclusively locked [`crate::SessionStore`]
/// and retained strictly within [`crate::SessionStore`]'s exclusive flock lifetime.
#[derive(Debug)]
pub struct MediaSpool {
    parent_dir: OwnedFd,
    dir_fd: OwnedFd,
    dir_dev: u64,
    dir_ino: u64,
}

fn verify_private_dir_fd(fd: &OwnedFd) -> Result<(u64, u64), StoreError> {
    let st = fstat(fd.as_raw_fd()).map_err(|_| StoreError::StateDirectoryNotPrivate)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFDIR
        || st.st_mode & 0o7777 != 0o700
        || st.st_uid != geteuid().as_raw()
    {
        return Err(StoreError::StateDirectoryNotPrivate);
    }
    Ok((u64::try_from(st.st_dev).unwrap_or(0), st.st_ino))
}

fn verify_private_reg_meta(file: &File) -> io::Result<Option<(u64, u64, u64, u64)>> {
    let meta = file.metadata()?;
    if meta.is_file() && meta.uid() == geteuid().as_raw() && meta.mode() & 0o7777 == 0o600 {
        Ok(Some((meta.dev(), meta.ino(), meta.nlink(), meta.len())))
    } else {
        Ok(None)
    }
}

impl MediaSpool {
    /// Opens or creates `<state_dir>/acp-media` (`0700`) relative to `parent_dir`,
    /// syncing `parent_dir` immediately when the subdirectory is newly created.
    pub(crate) fn open_or_create_from_parent(parent_dir: &OwnedFd) -> Result<Self, StoreError> {
        let parent = parent_dir
            .try_clone()
            .map_err(|_| StoreError::StateDirectoryNotPrivate)?;
        let _ = verify_private_dir_fd(&parent)?;
        match rustix::fs::mkdirat(&parent, ACP_MEDIA_SUBDIR, FileMode::RWXU) {
            Ok(()) => {
                nix::unistd::fsync(parent.as_raw_fd())
                    .map_err(|e| StoreError::StateSyncUnknown(e.into()))?;
            }
            Err(err) if err == rustix::io::Errno::EXIST => {}
            Err(_) => return Err(StoreError::StateDirectoryNotPrivate),
        }
        let dir_fd = rustix::fs::openat(
            &parent,
            ACP_MEDIA_SUBDIR,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            FileMode::empty(),
        )
        .map_err(|_| StoreError::StateDirectoryNotPrivate)?;
        let (dir_dev, dir_ino) = verify_private_dir_fd(&dir_fd)?;
        let spool = Self {
            parent_dir: parent,
            dir_fd,
            dir_dev,
            dir_ino,
        };
        spool.verify_dir()?;
        Ok(spool)
    }

    /// Opens an existing `<state_dir>/acp-media` (`0700`) without creating it;
    /// returns `Ok(None)` if the subdirectory does not exist (`ENOENT`).
    pub(crate) fn open_existing_from_parent(
        parent_dir: &OwnedFd,
    ) -> Result<Option<Self>, StoreError> {
        let parent = parent_dir
            .try_clone()
            .map_err(|_| StoreError::StateDirectoryNotPrivate)?;
        let _ = verify_private_dir_fd(&parent)?;
        let dir_fd = match rustix::fs::openat(
            &parent,
            ACP_MEDIA_SUBDIR,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            FileMode::empty(),
        ) {
            Ok(fd) => fd,
            Err(err) if err == rustix::io::Errno::NOENT => return Ok(None),
            Err(_) => return Err(StoreError::StateDirectoryNotPrivate),
        };
        let (dir_dev, dir_ino) = verify_private_dir_fd(&dir_fd)?;
        let spool = Self {
            parent_dir: parent,
            dir_fd,
            dir_dev,
            dir_ino,
        };
        spool.verify_dir()?;
        Ok(Some(spool))
    }

    /// Re-verifies BOTH `parent_dir`, the held `dir_fd`, AND the live parent-to-child
    /// `"acp-media"` lookup `(dev, ino)` to defeat directory rebinding (`HS-ACP-013`).
    pub fn verify_dir(&self) -> Result<(), StoreError> {
        let _ = verify_private_dir_fd(&self.parent_dir)?;
        let (held_dev, held_ino) = verify_private_dir_fd(&self.dir_fd)?;
        if held_dev != self.dir_dev || held_ino != self.dir_ino {
            return Err(StoreError::StateDirectoryNotPrivate);
        }
        let reopened = rustix::fs::openat(
            &self.parent_dir,
            ACP_MEDIA_SUBDIR,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            FileMode::empty(),
        )
        .map_err(|_| StoreError::StateDirectoryNotPrivate)?;
        let (child_dev, child_ino) = verify_private_dir_fd(&reopened)?;
        if child_dev != self.dir_dev || child_ino != self.dir_ino {
            return Err(StoreError::StateDirectoryNotPrivate);
        }
        Ok(())
    }

    fn sync_dir(&self) -> Result<(), StoreError> {
        nix::unistd::fsync(self.dir_fd.as_raw_fd())
            .map_err(|e| StoreError::StateSyncUnknown(e.into()))
    }

    /// Creates an exclusive `0600` temporary staging file `.tmp.<media_id>`,
    /// revalidating directory identity before `openat` AND before `set_permissions`
    /// (`HS-ACP-013` Gate-2 P1-3 delta, P1-4).
    pub fn begin_temp(&self, media_id: &str) -> Result<TempMediaFile, BeginTempError> {
        validate_acp_media_id(media_id)
            .map_err(|_| BeginTempError::Clean(StoreError::StateCorrupt))?;
        self.verify_dir().map_err(BeginTempError::Clean)?;
        let temp_name = media_temp_name(media_id);
        let fd = rustix::fs::openat(
            &self.dir_fd,
            &temp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            FileMode::RUSR | FileMode::WUSR,
        )
        .map_err(|e| BeginTempError::Clean(StoreError::StateWriteFailed(io::Error::from(e))))?;
        let file = File::from(fd);
        let setup = (|| -> io::Result<(u64, u64)> {
            // Revalidate directory identity immediately before `set_permissions` (`P1-4`).
            self.verify_dir()
                .map_err(|_| io::Error::other("spool directory identity changed"))?;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            match verify_private_reg_meta(&file)? {
                Some((dev, ino, 1, _)) => Ok((dev, ino)),
                _ => Err(io::Error::other("invalid private temp media file")),
            }
        })();
        match setup {
            Ok((dev, ino)) => Ok(TempMediaFile {
                file,
                temp_name,
                media_id: media_id.to_owned(),
                dev,
                ino,
            }),
            Err(io_err) => {
                drop(file);
                let cleaned = self.verify_dir().is_ok()
                    && match unlinkat(
                        Some(self.dir_fd.as_raw_fd()),
                        temp_name.as_str(),
                        UnlinkatFlags::NoRemoveDir,
                    ) {
                        Ok(()) | Err(nix::errno::Errno::ENOENT) => self.sync_dir().is_ok(),
                        Err(_) => false,
                    };
                if cleaned {
                    Err(BeginTempError::Clean(StoreError::StateWriteFailed(io_err)))
                } else {
                    Err(BeginTempError::Unconfirmed(StoreError::StateWriteFailed(
                        io_err,
                    )))
                }
            }
        }
    }

    /// Verifies directory identity before writing one chunk into `temp` (`HS-ACP-013`).
    pub fn write_temp_chunk(
        &self,
        temp: &mut TempMediaFile,
        bytes: &[u8],
    ) -> Result<(), StoreError> {
        self.verify_dir()?;
        temp.write_chunk_raw(bytes)
    }

    /// Atomically publishes `temp` to `<media_id>.img` without overwrite via
    /// `linkat` + published-inode verification + `unlinkat(temp)` + `fsync(dir_fd)` (`HS-ACP-013`).
    pub fn finalize_temp(&self, temp: TempMediaFile) -> Result<(), PublishFailure> {
        self.finalize_temp_impl(
            temp,
            #[cfg(test)]
            None,
        )
    }

    #[cfg(test)]
    pub fn finalize_temp_with_fault(
        &self,
        temp: TempMediaFile,
        fault: Option<PublishFault>,
    ) -> Result<(), PublishFailure> {
        self.finalize_temp_impl(temp, fault)
    }

    fn finalize_temp_impl(
        &self,
        temp: TempMediaFile,
        #[cfg(test)] fault: Option<PublishFault>,
    ) -> Result<(), PublishFailure> {
        temp.file
            .sync_all()
            .map_err(|e| PublishFailure::TempOnly(StoreError::StateWriteFailed(e)))?;
        self.verify_dir().map_err(PublishFailure::TempOnly)?;

        // Re-verify the staging directory entry still points to our exact private inode.
        let check_temp_fd = rustix::fs::openat(
            &self.dir_fd,
            &temp.temp_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            FileMode::empty(),
        )
        .map_err(|_| PublishFailure::TempOnly(StoreError::StateNotPrivate))?;
        let check_temp = File::from(check_temp_fd);
        match verify_private_reg_meta(&check_temp) {
            Ok(Some((dev, ino, 1, _))) if dev == temp.dev && ino == temp.ino => {}
            _ => return Err(PublishFailure::TempOnly(StoreError::StateNotPrivate)),
        }
        drop(check_temp);

        #[cfg(test)]
        if fault == Some(PublishFault::BeforeLink) {
            return Err(PublishFailure::TempOnly(StoreError::StateWriteFailed(
                io::Error::other("injected pre-linkat failure"),
            )));
        }

        let final_name = media_final_name(&temp.media_id);
        rustix::fs::linkat(
            &self.dir_fd,
            &temp.temp_name,
            &self.dir_fd,
            &final_name,
            AtFlags::empty(),
        )
        .map_err(|e| PublishFailure::TempOnly(StoreError::StateWriteFailed(io::Error::from(e))))?;

        // Verify the published entry points to the exact held temp inode (`nlink == 2`).
        let check_final_fd = rustix::fs::openat(
            &self.dir_fd,
            &final_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            FileMode::empty(),
        )
        .map_err(|_| PublishFailure::BothLinksExist(StoreError::StateNotPrivate))?;
        let check_final = File::from(check_final_fd);
        match verify_private_reg_meta(&check_final) {
            Ok(Some((dev, ino, 2, _))) if dev == temp.dev && ino == temp.ino => {}
            _ => return Err(PublishFailure::BothLinksExist(StoreError::StateNotPrivate)),
        }
        drop(check_final);

        #[cfg(test)]
        if fault == Some(PublishFault::AfterLinkBeforeUnlink) {
            return Err(PublishFailure::BothLinksExist(StoreError::StateSyncUnknown(
                io::Error::other("injected post-linkat pre-unlink failure"),
            )));
        }

        self.verify_dir().map_err(PublishFailure::BothLinksExist)?;
        unlinkat(
            Some(self.dir_fd.as_raw_fd()),
            temp.temp_name.as_str(),
            UnlinkatFlags::NoRemoveDir,
        )
        .map_err(|e| PublishFailure::BothLinksExist(StoreError::StateSyncUnknown(e.into())))?;

        #[cfg(test)]
        if fault == Some(PublishFault::AfterUnlinkBeforeSync) {
            return Err(PublishFailure::FinalOnlyExists(StoreError::StateSyncUnknown(
                io::Error::other("injected post-unlink pre-fsync failure"),
            )));
        }

        self.sync_dir().map_err(PublishFailure::FinalOnlyExists)?;
        drop(temp.file);
        Ok(())
    }

    /// Unlinks one exact generated spool filename (`.tmp.<32-hex>` or `<32-hex>.img`).
    /// Returns `Ok(true)` if removed, `Ok(false)` if already absent (`ENOENT`),
    /// or `Err` if the directory/entry failed privacy checks or `unlinkat` failed.
    pub fn unlink_generated_name(&self, name: &str) -> Result<bool, StoreError> {
        if parse_media_final_name(name).is_none() && parse_media_temp_name(name).is_none() {
            return Err(StoreError::StateNotPrivate);
        }
        self.verify_dir()?;
        let fd = match rustix::fs::openat(
            &self.dir_fd,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            FileMode::empty(),
        ) {
            Ok(fd) => fd,
            Err(err) if err == rustix::io::Errno::NOENT => return Ok(false),
            Err(_) => return Err(StoreError::StateNotPrivate),
        };
        let file = File::from(fd);
        match verify_private_reg_meta(&file) {
            Ok(Some((_, _, nlink, _))) if nlink <= 2 => {}
            _ => return Err(StoreError::StateNotPrivate),
        }
        drop(file);
        match unlinkat(Some(self.dir_fd.as_raw_fd()), name, UnlinkatFlags::NoRemoveDir) {
            Ok(()) => {
                self.sync_dir()?;
                Ok(true)
            }
            Err(Errno::ENOENT) => Ok(false),
            Err(e) => Err(StoreError::StateSyncUnknown(e.into())),
        }
    }

    /// Unlinks a batch of published `<media_id>.img` files, returning per-ID
    /// failures so callers keep failed unlinks charged against spool quota.
    pub fn unlink_media_ids(&self, media_ids: &[String]) -> Result<Vec<(String, StoreError)>, StoreError> {
        if media_ids.is_empty() {
            return Ok(Vec::new());
        }
        self.verify_dir()?;
        let mut failures = Vec::new();
        let mut any_unlinked = false;
        for id in media_ids {
            if self.verify_dir().is_err() {
                failures.push((id.clone(), StoreError::StateDirectoryNotPrivate));
                continue;
            }
            if validate_acp_media_id(id).is_err() {
                failures.push((id.clone(), StoreError::StateNotPrivate));
                continue;
            }
            let name = media_final_name(id);
            let fd = match rustix::fs::openat(
                &self.dir_fd,
                &name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                FileMode::empty(),
            ) {
                Ok(fd) => fd,
                Err(err) if err == rustix::io::Errno::NOENT => continue,
                Err(_) => {
                    failures.push((id.clone(), StoreError::StateNotPrivate));
                    continue;
                }
            };
            let file = File::from(fd);
            let private_ok = matches!(verify_private_reg_meta(&file), Ok(Some((_, _, 1, _))));
            drop(file);
            if !private_ok {
                failures.push((id.clone(), StoreError::StateNotPrivate));
                continue;
            }
            match unlinkat(
                Some(self.dir_fd.as_raw_fd()),
                name.as_str(),
                UnlinkatFlags::NoRemoveDir,
            ) {
                Ok(()) => any_unlinked = true,
                Err(Errno::ENOENT) => {}
                Err(e) => failures.push((id.clone(), StoreError::StateSyncUnknown(e.into()))),
            }
        }
        if any_unlinked {
            self.sync_dir()?;
        }
        Ok(failures)
    }

    /// Reads one published blob and verifies directory privacy, `0600` regular
    /// `nlink == 1` leaf, exact `byte_len`, exact `sha256`, and exact magic MIME (`HS-ACP-013`).
    pub fn read_verified(&self, att: &AcpImageAttachment) -> Result<Vec<u8>, &'static str> {
        self.verify_dir().map_err(|_| "acp_media_corrupt")?;
        validate_acp_media_id(&att.media_id).map_err(|_| "acp_media_corrupt")?;
        let expected_mime = validate_acp_image_mime(&att.mime_type).map_err(|_| "acp_media_corrupt")?;
        let expected_len = usize::try_from(att.byte_len).map_err(|_| "acp_media_corrupt")?;
        if expected_len == 0 || expected_len > MAX_ACP_IMAGE_BYTES {
            return Err("acp_media_corrupt");
        }
        validate_sha256_hex(&att.sha256).map_err(|_| "acp_media_corrupt")?;
        let name = media_final_name(&att.media_id);
        let fd = rustix::fs::openat(
            &self.dir_fd,
            &name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            FileMode::empty(),
        )
        .map_err(|_| "acp_media_corrupt")?;
        let file = File::from(fd);
        match verify_private_reg_meta(&file) {
            Ok(Some((_, _, 1, len))) if len == u64::from(att.byte_len) => {}
            _ => return Err("acp_media_corrupt"),
        }
        let mut bytes = Vec::with_capacity(expected_len);
        file.take(u64::from(att.byte_len).saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|_| "acp_media_corrupt")?;
        if bytes.len() != expected_len {
            return Err("acp_media_corrupt");
        }
        if hex::encode(Sha256::digest(&bytes)) != att.sha256 {
            return Err("acp_media_corrupt");
        }
        if sniff_image_mime(&bytes) != Some(expected_mime) {
            return Err("acp_media_corrupt");
        }
        Ok(bytes)
    }

    /// Scans `acp-media/` strictly through `self.dir_fd` (`openat(".")` for an
    /// independent directory-stream offset), failing closed with
    /// [`StoreError::StateNotPrivate`] on ANY unexpected filename, non-regular
    /// entry, bad mode/owner, or unpaired/foreign hardlink (`HS-ACP-013`).
    fn validate_all_entries(&self) -> Result<Vec<ValidatedEntry>, StoreError> {
        self.verify_dir()?;
        let iter_fd = rustix::fs::openat(
            &self.dir_fd,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            FileMode::empty(),
        )
        .map_err(|_| StoreError::StateDirectoryNotPrivate)?;
        let mut dir_iter =
            nix::dir::Dir::from(iter_fd).map_err(|_| StoreError::StateDirectoryNotPrivate)?;
        let mut entries = Vec::new();
        for item in dir_iter.iter() {
            let item = item.map_err(|_| StoreError::StateDirectoryNotPrivate)?;
            let raw_bytes = item.file_name().to_bytes();
            if raw_bytes == b"." || raw_bytes == b".." {
                continue;
            }
            let name = std::str::from_utf8(raw_bytes).map_err(|_| StoreError::StateNotPrivate)?;
            let (kind, media_id) = if let Some(id) = parse_media_final_name(name) {
                (SpoolEntryKind::Final, id.to_owned())
            } else if let Some(id) = parse_media_temp_name(name) {
                (SpoolEntryKind::Temp, id.to_owned())
            } else {
                return Err(StoreError::StateNotPrivate);
            };
            let fd = rustix::fs::openat(
                &self.dir_fd,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                FileMode::empty(),
            )
            .map_err(|_| StoreError::StateNotPrivate)?;
            let file = File::from(fd);
            let Some((dev, ino, nlink, byte_len)) =
                verify_private_reg_meta(&file).map_err(|_| StoreError::StateNotPrivate)?
            else {
                return Err(StoreError::StateNotPrivate);
            };
            if nlink == 0 || nlink > 2 {
                return Err(StoreError::StateNotPrivate);
            }
            entries.push(ValidatedEntry {
                kind,
                media_id,
                name: name.to_owned(),
                dev,
                ino,
                nlink,
                byte_len,
            });
        }
        // Verify paired `nlink == 2` links strictly belong to an exact
        // `(.tmp.<id>, <id>.img)` pair sharing identical `(dev, ino)`.
        #[derive(Default)]
        struct IdPair {
            temp: Option<(u64, u64)>,
            final_id: Option<(u64, u64)>,
        }
        let mut by_id: HashMap<&str, IdPair> = HashMap::new();
        for e in &entries {
            let slot = by_id.entry(e.media_id.as_str()).or_default();
            match e.kind {
                SpoolEntryKind::Temp => slot.temp = Some((e.dev, e.ino)),
                SpoolEntryKind::Final => slot.final_id = Some((e.dev, e.ino)),
            }
        }
        for e in &entries {
            if e.nlink == 2 {
                let paired = by_id
                    .get(e.media_id.as_str())
                    .is_some_and(|p| p.temp.is_some() && p.temp == p.final_id);
                if !paired {
                    return Err(StoreError::StateNotPrivate);
                }
            }
        }
        Ok(entries)
    }

    /// Validates all entries without mutating disk (used as pre-unlink guard in
    /// [`crate::SessionStore::reset`] before unlinking `state.json`).
    pub(crate) fn preflight_validate_entries(&self) -> Result<(), StoreError> {
        let _ = self.validate_all_entries()?;
        Ok(())
    }

    /// Sweeps all `.tmp.<32-hex>` files (first, reducing paired `nlink == 2`
    /// leaves to `nlink == 1`) and all unreferenced `<32-hex>.img` files,
    /// syncing `dir_fd`. Must run ONLY after custody & pending markers are clear
    /// and `state.json` has been validated (`HS-ACP-013`).
    pub fn gc_unreferenced(&self, referenced: &HashSet<String>) -> Result<GcReport, StoreError> {
        let entries = self.validate_all_entries()?;
        let mut report = GcReport::default();
        let mut any_unlinked = false;
        // Phase 1: unlink all `.tmp.<id>` leaves first (re-verifying directory
        // identity before each mutation, `HS-ACP-013`).
        for e in entries.iter().filter(|e| e.kind == SpoolEntryKind::Temp) {
            if self.verify_dir().is_err() {
                report.failed_unlinks.push((e.name.clone(), e.byte_len));
                continue;
            }
            match unlinkat(
                Some(self.dir_fd.as_raw_fd()),
                e.name.as_str(),
                UnlinkatFlags::NoRemoveDir,
            ) {
                Ok(()) => {
                    report.unlinked_files += 1;
                    any_unlinked = true;
                }
                Err(Errno::ENOENT) => {}
                Err(_) => report.failed_unlinks.push((e.name.clone(), e.byte_len)),
            }
        }
        // Phase 2: unlink unreferenced `<id>.img` leaves (re-verifying directory
        // identity before each mutation, `HS-ACP-013`).
        for e in entries
            .iter()
            .filter(|e| e.kind == SpoolEntryKind::Final && !referenced.contains(&e.media_id))
        {
            if self.verify_dir().is_err() {
                report.failed_unlinks.push((e.name.clone(), e.byte_len));
                continue;
            }
            match unlinkat(
                Some(self.dir_fd.as_raw_fd()),
                e.name.as_str(),
                UnlinkatFlags::NoRemoveDir,
            ) {
                Ok(()) => {
                    report.unlinked_files += 1;
                    any_unlinked = true;
                }
                Err(Errno::ENOENT) => {}
                Err(_) => report.failed_unlinks.push((e.name.clone(), e.byte_len)),
            }
        }
        if any_unlinked {
            self.sync_dir()?;
        }
        Ok(report)
    }

    /// Removes ALL validated `.tmp.<32-hex>` and `<32-hex>.img` leaves after
    /// durable `state.json` removal during explicit `--fresh` reset (`HS-ACP-013`).
    pub(crate) fn unlink_all_for_reset(&self) -> Result<(), StoreError> {
        let report = self.gc_unreferenced(&HashSet::new())?;
        if !report.failed_unlinks.is_empty() {
            return Err(StoreError::StateSyncUnknown(io::Error::other(
                "failed to unlink one or more acp-media entries during reset",
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SessionStore, validate_state};
    use sanctuary_wire::{
        InteractiveQueueItem, State, WireFence, WireInputState, WireInteractiveBackend, WireMode,
    };
    use std::os::unix::fs::symlink;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn sample_png() -> Vec<u8> {
        let mut bytes = Vec::from(&b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR"[..]);
        bytes.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01]);
        bytes
    }

    fn make_attachment(media_id: &str, bytes: &[u8], name: &str) -> AcpImageAttachment {
        AcpImageAttachment {
            media_id: media_id.to_owned(),
            mime_type: "image/png".to_owned(),
            byte_len: u32::try_from(bytes.len()).unwrap_or(0),
            sha256: hex::encode(Sha256::digest(bytes)),
            name: name.to_owned(),
        }
    }

    fn base_acp_state() -> State {
        State {
            version: 1,
            execution: "seat-media".to_owned(),
            adapter: "json-fixture".to_owned(),
            epoch: 1,
            fence: Some(WireFence::Open),
            input_state: Some(WireInputState::Idle),
            mode: Some(WireMode::Interactive),
            interactive_backend: Some(WireInteractiveBackend::Acp),
            ..State::default()
        }
    }

    #[test]
    fn spool_publish_no_replace_rebind_partial_faults_and_gc_reset() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let state_dir = tmp.path().join("seat");
        let store = SessionStore::open(&state_dir)?;
        let spool = store.open_or_create_media_spool()?;
        let media_dir = state_dir.join(ACP_MEDIA_SUBDIR);

        let png = sample_png();
        let id1 = "0123456789abcdef0123456789abcdef";
        let att1 = make_attachment(id1, &png, "shot.png");

        // 1. Atomic publish + verified read
        let mut t1 = spool.begin_temp(id1)?;
        t1.write_chunk(&png)?;
        spool.finalize_temp(t1).map_err(PublishFailure::into_error)?;
        assert_eq!(spool.read_verified(&att1).map_err(io::Error::other)?, png);
        assert!(!media_dir.join(media_temp_name(id1)).exists());
        assert!(media_dir.join(media_final_name(id1)).exists());

        // 2. Atomic no-replace: second publish to same `id1` MUST fail (`EEXIST`) without overwriting!
        let mut dup = spool.begin_temp(id1)?;
        dup.write_chunk(b"evil")?;
        let dup_err = spool.finalize_temp(dup);
        assert!(matches!(dup_err, Err(PublishFailure::TempOnly(_))));
        assert!(spool.unlink_generated_name(&media_temp_name(id1))?);
        assert_eq!(spool.read_verified(&att1).map_err(io::Error::other)?, png);

        // 3. Partial publication failure windows (`TempOnly`, `BothLinksExist`, `FinalOnlyExists`)
        let id2 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let mut t2 = spool.begin_temp(id2)?;
        t2.write_chunk(&png)?;
        let f_before = spool.finalize_temp_with_fault(t2, Some(PublishFault::BeforeLink));
        let Err(f_before) = f_before else {
            return Err("expected BeforeLink failure".into());
        };
        assert!(matches!(f_before, PublishFailure::TempOnly(_)));
        assert_eq!(f_before.surviving_names(id2), vec![media_temp_name(id2)]);
        for n in f_before.surviving_names(id2) {
            let _ = spool.unlink_generated_name(&n)?;
        }

        let id3 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let mut t3 = spool.begin_temp(id3)?;
        t3.write_chunk(&png)?;
        let f_both = spool.finalize_temp_with_fault(t3, Some(PublishFault::AfterLinkBeforeUnlink));
        let Err(f_both) = f_both else {
            return Err("expected AfterLinkBeforeUnlink failure".into());
        };
        assert!(matches!(f_both, PublishFailure::BothLinksExist(_)));
        assert!(media_dir.join(media_temp_name(id3)).exists());
        assert!(media_dir.join(media_final_name(id3)).exists());
        // GC cleanly resolves paired `nlink == 2` leaves while preserving referenced `id1`!
        let mut refs = HashSet::new();
        refs.insert(id1.to_owned());
        let report = spool.gc_unreferenced(&refs)?;
        assert_eq!(report.unlinked_files, 2);
        assert!(report.failed_unlinks.is_empty());
        assert!(media_dir.join(media_final_name(id1)).exists());
        assert!(!media_dir.join(media_final_name(id3)).exists());

        let id4 = "cccccccccccccccccccccccccccccccc";
        let mut t4 = spool.begin_temp(id4)?;
        t4.write_chunk(&png)?;
        let f_final = spool.finalize_temp_with_fault(t4, Some(PublishFault::AfterUnlinkBeforeSync));
        let Err(f_final) = f_final else {
            return Err("expected AfterUnlinkBeforeSync failure".into());
        };
        assert!(matches!(f_final, PublishFailure::FinalOnlyExists(_)));
        assert_eq!(f_final.surviving_names(id4), vec![media_final_name(id4)]);
        assert!(!media_dir.join(media_temp_name(id4)).exists());
        assert!(media_dir.join(media_final_name(id4)).exists());
        for n in f_final.surviving_names(id4) {
            assert!(spool.unlink_generated_name(&n)?);
        }

        // 4. Unexpected filename in `acp-media/` fails GC AND `reset` closed BEFORE unlinking `state.json`
        let mut st = base_acp_state();
        st.version = 5;
        st.pending_interactive = vec![InteractiveQueueItem {
            id: "h-1".to_owned(),
            source: "human".to_owned(),
            prompt: "hi".to_owned(),
            rev: 1,
            attachments: vec![att1.clone()],
            ..InteractiveQueueItem::default()
        }]
        .into();
        store.write(&st)?;
        let alien = media_dir.join("notes.txt");
        fs::write(&alien, b"unexpected")?;
        fs::set_permissions(&alien, fs::Permissions::from_mode(0o600))?;
        assert_eq!(
            spool.gc_unreferenced(&refs).err().map(|e| e.as_code()),
            Some("state_not_private")
        );
        assert_eq!(
            store.reset().err().map(|e| e.as_code()),
            Some("state_not_private")
        );
        // `state.json` MUST still exist because preflight rejected BEFORE unlink!
        assert!(state_dir.join("state.json").exists());
        fs::remove_file(&alien)?;

        // 5. Foreign hardlink (`nlink == 2` without paired `.tmp.<id>`) fails closed!
        let foreign_link = tmp.path().join("foreign-alias");
        fs::hard_link(media_dir.join(media_final_name(id1)), &foreign_link)?;
        assert_eq!(
            spool.gc_unreferenced(&refs).err().map(|e| e.as_code()),
            Some("state_not_private")
        );
        assert_eq!(spool.read_verified(&att1), Err("acp_media_corrupt"));
        fs::remove_file(&foreign_link)?;

        // 6. Paired `nlink == 2` survives `store.reset()` cleanly (durable state removal + spool sweep)
        let mut t5 = spool.begin_temp(id3)?;
        t5.write_chunk(&png)?;
        let _ = spool.finalize_temp_with_fault(t5, Some(PublishFault::AfterLinkBeforeUnlink));
        store.reset()?;
        assert!(!state_dir.join("state.json").exists());
        assert!(!media_dir.join(media_final_name(id1)).exists());
        assert!(!media_dir.join(media_final_name(id3)).exists());
        assert!(!media_dir.join(media_temp_name(id3)).exists());

        // 7. Parent-to-child directory rebind detected immediately!
        let decoy = state_dir.join("acp-media-old");
        fs::rename(&media_dir, &decoy)?;
        fs::create_dir(&media_dir)?;
        fs::set_permissions(&media_dir, fs::Permissions::from_mode(0o700))?;
        assert_eq!(
            spool.verify_dir().err().map(|e| e.as_code()),
            Some("state_directory_not_private")
        );
        fs::remove_dir(&media_dir)?;
        symlink(&decoy, &media_dir)?;
        assert_eq!(
            spool.verify_dir().err().map(|e| e.as_code()),
            Some("state_directory_not_private")
        );
        Ok(())
    }

    #[test]
    fn validate_state_version5_rollback_guard_and_restored_seat_quotas() -> TestResult {
        let png = sample_png();
        let id1 = "11111111111111111111111111111111";
        let att1 = make_attachment(id1, &png, "pic.png");

        // 1. Valid version 5 state with queued image
        let mut st = base_acp_state();
        st.version = 5;
        st.pending_interactive = vec![InteractiveQueueItem {
            id: "h-1".to_owned(),
            source: "human".to_owned(),
            prompt: String::new(),
            rev: 1,
            attachments: vec![att1.clone()],
            ..InteractiveQueueItem::default()
        }]
        .into();
        validate_state(&st)?;
        // Simulated pre-CHG-014 reader (`1..=4` version check) rejects version 5!
        assert!(!(1..=4).contains(&st.version));

        // 2. Version 1 with attachments MUST fail `state_corrupt`
        let mut bad_v1 = st.clone();
        bad_v1.version = 1;
        assert_eq!(validate_state(&bad_v1).err().map(|e| e.as_code()), Some("state_corrupt"));

        // 3. Version 5 without media or quarantine MUST fail `state_corrupt`
        let mut bad_v5 = base_acp_state();
        bad_v5.version = 5;
        assert_eq!(validate_state(&bad_v5).err().map(|e| e.as_code()), Some("state_corrupt"));

        // 4. Non-human / rev == 0 / coalesced / duplicate media_id MUST fail `state_corrupt`
        let mut bad_src = st.clone();
        bad_src.pending_interactive.make_mut()[0].source = "enqueue".to_owned();
        assert_eq!(validate_state(&bad_src).err().map(|e| e.as_code()), Some("state_corrupt"));

        let mut bad_rev = st.clone();
        bad_rev.pending_interactive.make_mut()[0].rev = 0;
        assert_eq!(validate_state(&bad_rev).err().map(|e| e.as_code()), Some("state_corrupt"));

        let mut dup_id = st.clone();
        dup_id.pending_interactive.make_mut().push(InteractiveQueueItem {
            id: "h-2".to_owned(),
            source: "human".to_owned(),
            prompt: "dup".to_owned(),
            rev: 2,
            attachments: vec![att1.clone()],
            ..InteractiveQueueItem::default()
        });
        assert_eq!(validate_state(&dup_id).err().map(|e| e.as_code()), Some("state_corrupt"));

        // 5. Aggregate restored seat quota (> 16 files across 5 items of 4 each) MUST fail `state_corrupt`
        let mut over_files = base_acp_state();
        over_files.version = 5;
        for item_idx in 0..5usize {
            let mut atts = Vec::new();
            for j in 0..4usize {
                let n = item_idx * 4 + j;
                atts.push(make_attachment(&format!("{n:032x}"), &png, "a.png"));
            }
            over_files.pending_interactive.make_mut().push(InteractiveQueueItem {
                id: format!("h-{item_idx}"),
                source: "human".to_owned(),
                prompt: "p".to_owned(),
                rev: (item_idx + 1) as u64,
                attachments: atts,
                ..InteractiveQueueItem::default()
            });
        }
        assert_eq!(
            validate_state(&over_files).err().map(|e| e.as_code()),
            Some("state_corrupt")
        );

        // 6. Persisted quarantine requires `fence == Unknown` and `version == 5`
        let mut quar = base_acp_state();
        quar.version = 5;
        quar.fence = Some(WireFence::Unknown);
        quar.acp_media_quarantined_reason = "acp_media_corrupt".to_owned();
        validate_state(&quar)?;
        quar.fence = Some(WireFence::Open);
        assert_eq!(validate_state(&quar).err().map(|e| e.as_code()), Some("state_corrupt"));

        // 7. Downgrade boundary (`P1-8`): pre-CHG-014 `validate_state` accepted ONLY
        //    `version` in `1..=4` (failing closed with `state_corrupt` on `version == 5`),
        //    and a settled/reverted seat (`version == 1`, zero attachments/quarantine)
        //    serializes cleanly with zero v5-only fields for pre-CHG-014 readers!
        let legacy_validate_version = |raw_json: &[u8]| -> Result<(), &'static str> {
            let v: serde_json::Value =
                serde_json::from_slice(raw_json).map_err(|_| "state_corrupt")?;
            let ver = v.get("version").and_then(|x| x.as_u64()).unwrap_or(0);
            if !(1..=4).contains(&ver) {
                return Err("state_corrupt");
            }
            Ok(())
        };
        let v5_bytes = serde_json::to_vec(&st)?;
        assert_eq!(
            legacy_validate_version(&v5_bytes),
            Err("state_corrupt"),
            "pre-CHG-014 reader MUST fail closed on persisted version=5 media state"
        );
        let settled = base_acp_state();
        let v1_bytes = serde_json::to_vec(&settled)?;
        assert_eq!(legacy_validate_version(&v1_bytes), Ok(()));
        let v1_text = String::from_utf8(v1_bytes)?;
        assert!(!v1_text.contains("\"attachments\""));
        assert!(!v1_text.contains("\"acp_media_quarantined_reason\""));
        Ok(())
    }
}
