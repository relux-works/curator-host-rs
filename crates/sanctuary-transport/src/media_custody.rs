//! Host-level media spool custody gate, detached OS worker runner, and 5-state
//! quota/ownership registry (`SPEC-013` `HS-ACP-013`).
//!
//! Guarantees by construction:
//! 1. Every live spool operation (including detached blocking workers) pins
//!    `Arc<SessionStore>` via [`SpoolOpGuard`], dropping all worker-owned
//!    [`TempMediaFile`] and [`MediaSpool`] descriptors BEFORE decrementing
//!    `SpoolCustodyGate.active` BEFORE releasing `Arc<SessionStore>` (`host.lock`).
//! 2. Spool disk I/O runs on bounded detached OS threads (`spawn_spool_io`), NOT
//!    `tokio::task::spawn_blocking`, so a wedged filesystem call can NEVER block
//!    Tokio runtime teardown while still retaining exclusive flock custody.
//! 3. All 5 quota-bearing ownership states (`ActiveUpload`, `Staged`, `Committing`,
//!    `Committed`, `Deleting`/`Uncertain`/`Unreclaimed`) are charged against
//!    `(MAX_ACP_SEAT_SPOOL_FILES, MAX_ACP_SEAT_SPOOL_BYTES)` until verified
//!    `unlinkat` (`Ok` or `ENOENT`).

use crate::{TransportError, util::coded};
use base64::Engine as _;
use ring::rand::{SecureRandom, SystemRandom};
use sanctuary_store::{
    BeginTempError, MediaSpool, PublishFailure, SessionStore, TempMediaFile, media_final_name,
    media_temp_name,
};
use sanctuary_wire::{
    AcpImageAttachment, MAX_ACP_IMAGE_BYTES, MAX_ACP_MEDIA_CHUNK_BYTES, MAX_ACP_SEAT_SPOOL_BYTES,
    MAX_ACP_SEAT_SPOOL_FILES, MAX_ACP_TURN_IMAGE_BYTES, MAX_ACP_TURN_IMAGES,
    MEDIA_MAGIC_PREFIX_BYTES, State, sniff_image_mime,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::sync::{Notify, oneshot};

/// Bounded per-connection `used_upload_ids` history cap preventing unbounded
/// memory growth over long-lived attach sessions while preserving 100%
/// stale-abort isolation (`HS-ACP-013` Gate-2 R3 P2-4).
pub(crate) const MAX_CONN_UPLOAD_IDS: usize = 1024;

/// Bounded shutdown drain budget for active spool workers before latching
/// `custody.unresolved` (`HS-ACP-010`, `HS-ACP-013`).
pub(crate) const SPOOL_TEARDOWN_BUDGET: Duration = Duration::from_secs(5);

fn lock_unpoison<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Generates a fresh 128-bit lowercase hex `media_id` via `ring::rand::SystemRandom`.
pub(crate) fn mint_media_id() -> Result<String, TransportError> {
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| coded("host_unavailable"))?;
    Ok(hex::encode(bytes))
}

#[derive(Default)]
struct SpoolGateState {
    closed: bool,
    active: usize,
}

/// Host-level custody gate independent of `accept_loop` RPC permits (`HS-ACP-013`).
#[derive(Default)]
pub(crate) struct SpoolCustodyGate {
    state: Mutex<SpoolGateState>,
    notify: Notify,
}

impl SpoolCustodyGate {
    /// Marks admission closed immediately (called BEFORE joining `dispatcher_task`).
    pub(crate) fn close_admission(&self) {
        let mut s = lock_unpoison(&self.state);
        s.closed = true;
        if s.active == 0 {
            self.notify.notify_waiters();
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        lock_unpoison(&self.state).closed
    }

    pub(crate) fn active_count(&self) -> usize {
        lock_unpoison(&self.state).active
    }

    /// Acquires one active spool-op slot iff admission is open.
    pub(crate) fn try_acquire(
        self: &Arc<Self>,
        spool: Arc<MediaSpool>,
        store_custody: Arc<SessionStore>,
    ) -> Option<SpoolOpGuard> {
        let mut s = lock_unpoison(&self.state);
        if s.closed {
            return None;
        }
        s.active = s.active.saturating_add(1);
        Some(SpoolOpGuard {
            spool: Some(spool),
            gate: Arc::clone(self),
            store_custody,
        })
    }

    /// Acquires one active spool-op slot BEFORE the first `open_or_create_media_spool`
    /// filesystem operation so shutdown accounting and `Arc<SessionStore>` pinning
    /// cover the initial open/create syscall as well (`HS-ACP-013` Gate-2 P1-1).
    pub(crate) fn try_acquire_unopened(
        self: &Arc<Self>,
        store_custody: Arc<SessionStore>,
    ) -> Option<SpoolOpGuard> {
        let mut s = lock_unpoison(&self.state);
        if s.closed {
            return None;
        }
        s.active = s.active.saturating_add(1);
        Some(SpoolOpGuard {
            spool: None,
            gate: Arc::clone(self),
            store_custody,
        })
    }

    fn release_one(&self) {
        let mut s = lock_unpoison(&self.state);
        s.active = s.active.saturating_sub(1);
        if s.active == 0 {
            self.notify.notify_waiters();
        }
    }

    /// Closes admission and waits up to `timeout` for all active `SpoolOpGuard`s
    /// to drop their spool descriptors. Returns `true` iff `active == 0`.
    pub(crate) async fn close_and_drain(&self, timeout: Duration) -> bool {
        self.close_admission();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.notify.notified();
            if self.active_count() == 0 {
                return true;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return self.active_count() == 0;
            }
        }
    }
}

/// Type-level custody guard pinning `Arc<SessionStore>` (`host.lock`) strictly
/// past the lifetime of every worker-owned spool FD (`HS-ACP-013`).
///
/// Field drop order matters:
/// 1. `Drop::drop` explicitly drops `self.spool` (closing `MediaSpool` FDs) FIRST.
/// 2. `Drop::drop` decrements `SpoolCustodyGate.active` & notifies waiters SECOND.
/// 3. `_store_custody: Arc<SessionStore>` drops LAST, guaranteeing `host.lock`
///    cannot release while ANY spool FD survives (even after final `Arc<Host>` drops).
pub(crate) struct SpoolOpGuard {
    spool: Option<Arc<MediaSpool>>,
    gate: Arc<SpoolCustodyGate>,
    store_custody: Arc<SessionStore>,
}

impl SpoolOpGuard {
    pub(crate) fn spool(&self) -> Option<&MediaSpool> {
        self.spool.as_deref()
    }

    pub(crate) fn store_custody(&self) -> &SessionStore {
        &self.store_custody
    }

    pub(crate) fn attach_spool(&mut self, spool: Arc<MediaSpool>) {
        self.spool = Some(spool);
    }
}

impl Drop for SpoolOpGuard {
    fn drop(&mut self) {
        drop(self.spool.take());
        self.gate.release_one();
    }
}

/// Awaits a oneshot receiver up to `budget`; on timeout, atomically closes the
/// receiver BEFORE dropping it and drains any result accepted before `close()`,
/// guaranteeing 100% total partition of cleanup ownership across the timeout
/// boundary (`HS-ACP-013` Gate-2 P1-2).
pub(crate) async fn recv_or_close_drain<T>(
    rx: oneshot::Receiver<T>,
    budget: Duration,
) -> Option<T> {
    recv_or_close_drain_inner(rx, budget, || {}).await
}

#[cfg(test)]
pub(crate) async fn recv_or_close_drain_with_hook<T>(
    rx: oneshot::Receiver<T>,
    budget: Duration,
    before_close: impl FnOnce(),
) -> Option<T> {
    recv_or_close_drain_inner(rx, budget, before_close).await
}

async fn recv_or_close_drain_inner<T>(
    mut rx: oneshot::Receiver<T>,
    budget: Duration,
    before_close: impl FnOnce(),
) -> Option<T> {
    match tokio::time::timeout(budget, &mut rx).await {
        Ok(Ok(val)) => Some(val),
        Ok(Err(_)) => None,
        Err(_) => {
            before_close();
            rx.close();
            rx.try_recv().ok()
        }
    }
}

/// Runs one blocking spool I/O closure on an independent detached OS thread
/// (NEVER `tokio::task::spawn_blocking`), so Tokio runtime destruction on
/// daemon exit never hangs if a filesystem call is wedged while the worker
/// retains its [`SpoolOpGuard`] (`Arc<SessionStore>` flock custody, `HS-ACP-013`).
pub(crate) fn spawn_spool_io<T: Send + 'static>(
    name: &str,
    f: impl FnOnce() -> T + Send + 'static,
) -> oneshot::Receiver<T> {
    let (tx, rx) = oneshot::channel();
    let res = std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            let out = f();
            let _ = tx.send(out);
        });
    if res.is_err() {
        drop(rx);
        let (_dead_tx, dead_rx) = oneshot::channel();
        return dead_rx;
    }
    rx
}

#[derive(Clone, Debug)]
pub(crate) struct ActiveUploadRecord {
    pub upload_id: String,
    pub media_id: String,
    pub declared_byte_len: usize,
    pub mime_type: String,
    pub sha256: String,
    pub name: String,
}

#[derive(Clone, Debug)]
pub(crate) struct StagedMediaRecord {
    pub conn_id: u64,
    pub upload_id: String,
    pub attachment: AcpImageAttachment,
}

#[derive(Clone, Debug)]
pub(crate) struct CommittingMediaRecord {
    pub attachment: AcpImageAttachment,
}

/// Explicit cleanup verification outcome for spool deletion (`HS-ACP-013` Gate-2 P1-3).
/// Quota is released ONLY on [`CleanupOutcome::VerifiedClean`]; worker failures,
/// timeouts, or failed unlinks MUST retain quota in `unreclaimed`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CleanupOutcome {
    VerifiedClean,
    UnreclaimedNames(Vec<String>),
    Unconfirmed { include_final: bool },
}

impl CleanupOutcome {
    pub(crate) fn from_failed_names(names: Vec<String>) -> Self {
        if names.is_empty() {
            Self::VerifiedClean
        } else {
            Self::UnreclaimedNames(names)
        }
    }
}

/// Per-host 5-state ownership & quota ledger owned strictly inside `Host::inner`
/// (ZERO disk I/O under locks, `HS-ACP-013`).
#[derive(Default)]
pub(crate) struct MediaRegistry {
    pub active_uploads: HashMap<u64, ActiveUploadRecord>,
    pub staged: HashMap<String, StagedMediaRecord>,
    pub committing: HashMap<String, CommittingMediaRecord>,
    pub deleting: HashMap<String, usize>,
    pub uncertain: HashMap<String, usize>,
    pub unreclaimed: HashMap<String, usize>,
    /// Queue of verified committed `media_id`s removed from `State.pending_interactive`
    /// awaiting lock-free unlink (already accounted inside `deleting`).
    pub pending_media_deletes: Vec<(String, usize)>,
    /// Upload IDs already bound on each connection (`conn_id -> set<upload_id>`).
    pub used_upload_ids: HashMap<u64, HashSet<String>>,
    /// Live spawned media worker count per connection (`conn_id -> count`).
    pub conn_ops_inflight: HashMap<u64, usize>,
    /// Connections currently in disconnect teardown (`conn_id -> disconnect_sweep_finished`).
    /// Retired automatically once BOTH the disconnect sweep and every live media
    /// worker for `conn_id` finish so metadata never grows unboundedly (`P2-1`).
    pub closing_conns: HashMap<u64, bool>,
}

impl MediaRegistry {
    /// Returns aggregate `(files, bytes)` across ALL quota-bearing states:
    /// committed, active uploads, staged, committing, deleting, uncertain, unreclaimed.
    pub(crate) fn spool_usage(&self, state: &State) -> (usize, usize) {
        let mut files: usize = 0;
        let mut bytes: usize = 0;
        for item in state.pending_interactive.iter() {
            for att in &item.attachments {
                files = files.saturating_add(1);
                bytes = bytes.saturating_add(usize::try_from(att.byte_len).unwrap_or(usize::MAX));
            }
        }
        for active in self.active_uploads.values() {
            files = files.saturating_add(1);
            bytes = bytes.saturating_add(active.declared_byte_len);
        }
        for s in self.staged.values() {
            files = files.saturating_add(1);
            bytes = bytes.saturating_add(usize::try_from(s.attachment.byte_len).unwrap_or(usize::MAX));
        }
        for c in self.committing.values() {
            files = files.saturating_add(1);
            bytes = bytes.saturating_add(usize::try_from(c.attachment.byte_len).unwrap_or(usize::MAX));
        }
        for &b in self.deleting.values() {
            files = files.saturating_add(1);
            bytes = bytes.saturating_add(b);
        }
        for &b in self.uncertain.values() {
            files = files.saturating_add(1);
            bytes = bytes.saturating_add(b);
        }
        for &b in self.unreclaimed.values() {
            files = files.saturating_add(1);
            bytes = bytes.saturating_add(b);
        }
        (files, bytes)
    }

    pub(crate) fn can_reserve(&self, state: &State, add_files: usize, add_bytes: usize) -> bool {
        let (f, b) = self.spool_usage(state);
        f.saturating_add(add_files) <= MAX_ACP_SEAT_SPOOL_FILES
            && b.saturating_add(add_bytes) <= MAX_ACP_SEAT_SPOOL_BYTES
    }

    pub(crate) fn begin_conn_media_op(&mut self, conn_id: u64) {
        let count = self.conn_ops_inflight.entry(conn_id).or_insert(0);
        *count = count.saturating_add(1);
    }

    pub(crate) fn end_conn_media_op(&mut self, conn_id: u64) {
        if let Some(count) = self.conn_ops_inflight.get_mut(&conn_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.conn_ops_inflight.remove(&conn_id);
                if self.closing_conns.get(&conn_id).copied() == Some(true) {
                    self.closing_conns.remove(&conn_id);
                    self.used_upload_ids.remove(&conn_id);
                }
            }
        }
    }

    pub(crate) fn mark_conn_closing(&mut self, conn_id: u64) {
        self.closing_conns.insert(conn_id, false);
    }

    pub(crate) fn finish_conn_disconnect(&mut self, conn_id: u64) {
        if self.conn_ops_inflight.get(&conn_id).copied().unwrap_or(0) == 0 {
            self.closing_conns.remove(&conn_id);
            self.used_upload_ids.remove(&conn_id);
        } else {
            self.closing_conns.insert(conn_id, true);
        }
    }

    pub(crate) fn is_conn_closing(&self, conn_id: u64) -> bool {
        self.closing_conns.contains_key(&conn_id)
    }

    /// Reserves one active upload slot for `(conn_id, upload_id)`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reserve_active_upload(
        &mut self,
        state: &State,
        conn_id: u64,
        upload_id: String,
        media_id: String,
        byte_len: usize,
        mime_type: String,
        sha256: String,
        name: String,
    ) -> Result<(), &'static str> {
        if self.closing_conns.contains_key(&conn_id) {
            return Err("host_unavailable");
        }
        if self.active_uploads.contains_key(&conn_id) {
            return Err("request_in_progress");
        }
        if let Some(used) = self.used_upload_ids.get(&conn_id) {
            if used.contains(&upload_id) {
                return Err("invalid_attachment");
            }
            if used.len() >= MAX_CONN_UPLOAD_IDS {
                return Err("media_spool_full");
            }
        }
        if !self.can_reserve(state, 1, byte_len) {
            return Err("media_spool_full");
        }
        self.used_upload_ids
            .entry(conn_id)
            .or_default()
            .insert(upload_id.clone());
        self.active_uploads.insert(
            conn_id,
            ActiveUploadRecord {
                upload_id,
                media_id,
                declared_byte_len: byte_len,
                mime_type,
                sha256,
                name,
            },
        );
        Ok(())
    }

    /// Transitions an active upload on `conn_id` to `Staged` after verified publication.
    /// Fails closed (returning `None`) if `conn_id` has entered disconnect teardown
    /// so late upload completions never orphan blobs after the disconnect sweep (`P1-2`).
    pub(crate) fn promote_active_to_staged(
        &mut self,
        conn_id: u64,
        upload_id: &str,
        media_id: &str,
    ) -> Option<AcpImageAttachment> {
        if self.closing_conns.contains_key(&conn_id) {
            return None;
        }
        let matches = self
            .active_uploads
            .get(&conn_id)
            .is_some_and(|a| a.upload_id == upload_id && a.media_id == media_id);
        if !matches {
            return None;
        }
        let rec = self.active_uploads.remove(&conn_id)?;
        let att = AcpImageAttachment {
            media_id: rec.media_id.clone(),
            mime_type: rec.mime_type,
            byte_len: u32::try_from(rec.declared_byte_len).unwrap_or(u32::MAX),
            sha256: rec.sha256,
            name: rec.name,
        };
        self.staged.insert(
            rec.media_id,
            StagedMediaRecord {
                conn_id,
                upload_id: rec.upload_id,
                attachment: att.clone(),
            },
        );
        Some(att)
    }

    /// Finishes removing an aborted/failed active upload after disk cleanup;
    /// releases quota ONLY on [`CleanupOutcome::VerifiedClean`] (`P1-3`).
    pub(crate) fn finish_failed_active_upload(
        &mut self,
        conn_id: u64,
        upload_id: &str,
        outcome: CleanupOutcome,
    ) {
        let matches = self
            .active_uploads
            .get(&conn_id)
            .is_some_and(|a| a.upload_id == upload_id);
        if !matches {
            return;
        }
        if let Some(rec) = self.active_uploads.remove(&conn_id) {
            match outcome {
                CleanupOutcome::VerifiedClean => {}
                CleanupOutcome::UnreclaimedNames(failed_names) => {
                    for name in failed_names {
                        self.unreclaimed.insert(name, rec.declared_byte_len);
                    }
                }
                CleanupOutcome::Unconfirmed { include_final } => {
                    self.unreclaimed
                        .insert(media_temp_name(&rec.media_id), rec.declared_byte_len);
                    if include_final {
                        self.unreclaimed
                            .insert(media_final_name(&rec.media_id), rec.declared_byte_len);
                    }
                }
            }
        }
    }

    /// Validates that ALL `media_ids` are unique, bounded (`<= 4`, `<= 8 MiB`),
    /// and currently `Staged` by `conn_id`, atomically moving them into `Committing`
    /// BEFORE `store.write(&next)` (`HS-ACP-013`). On aggregate-size refusal AFTER
    /// verifying `conn_id` ownership of every ID, transitions ONLY those verified
    /// staged entries to `Deleting` so they are reclaimed cleanly (`P2-2`).
    pub(crate) fn begin_commit_media(
        &mut self,
        conn_id: u64,
        media_ids: &[String],
    ) -> Result<Vec<AcpImageAttachment>, &'static str> {
        if media_ids.is_empty() {
            return Ok(Vec::new());
        }
        if media_ids.len() > MAX_ACP_TURN_IMAGES {
            return Err("invalid_attachment");
        }
        let mut seen = HashSet::with_capacity(media_ids.len());
        let mut total_bytes: usize = 0;
        for id in media_ids {
            if !seen.insert(id.as_str()) {
                return Err("invalid_attachment");
            }
            let Some(rec) = self.staged.get(id) else {
                return Err("attachment_not_found");
            };
            if rec.conn_id != conn_id {
                return Err("attachment_not_found");
            }
            let len = usize::try_from(rec.attachment.byte_len).unwrap_or(usize::MAX);
            total_bytes = total_bytes.saturating_add(len);
        }
        if total_bytes > MAX_ACP_TURN_IMAGE_BYTES {
            for id in media_ids {
                if let Some(rec) = self.staged.remove(id) {
                    let len = usize::try_from(rec.attachment.byte_len).unwrap_or(usize::MAX);
                    self.deleting.insert(id.clone(), len);
                    self.pending_media_deletes.push((id.clone(), len));
                }
            }
            return Err("attachment_too_large");
        }
        let mut attachments = Vec::with_capacity(media_ids.len());
        for id in media_ids {
            if let Some(rec) = self.staged.remove(id) {
                attachments.push(rec.attachment.clone());
                self.committing.insert(
                    id.clone(),
                    CommittingMediaRecord {
                        attachment: rec.attachment,
                    },
                );
            }
        }
        Ok(attachments)
    }

    /// Ownership transfer `Committing -> Committed` inside `commit_transition`'s
    /// `publish` callback after `store.write(&next)` succeeds.
    pub(crate) fn complete_commit_media(&mut self, media_ids: &[String]) {
        for id in media_ids {
            self.committing.remove(id);
        }
    }

    /// Detaches `Committing -> Uncertain` atomically on `StateUpdateUnknown` /
    /// `StateSyncUnknown` / `StateUnreadable` BEFORE returning error, so
    /// connection disconnect or `media_abort` NEVER unlinks potentially committed blobs!
    pub(crate) fn mark_committing_uncertain(&mut self, media_ids: &[String]) {
        for id in media_ids {
            if let Some(rec) = self.committing.remove(id) {
                let len = usize::try_from(rec.attachment.byte_len).unwrap_or(usize::MAX);
                self.uncertain.insert(id.clone(), len);
            }
        }
    }

    /// Moves verified `conn_id`-owned `Committing -> Deleting` on definite
    /// non-uncertain admission failure (semantic soft refusal or `StateWriteFailed`),
    /// returning `(media_id, byte_len)` pairs for lock-free disk unlink.
    pub(crate) fn abort_committing_for_delete(&mut self, media_ids: &[String]) -> Vec<(String, usize)> {
        let mut to_delete = Vec::new();
        for id in media_ids {
            if let Some(rec) = self.committing.remove(id) {
                let len = usize::try_from(rec.attachment.byte_len).unwrap_or(usize::MAX);
                self.deleting.insert(id.clone(), len);
                to_delete.push((id.clone(), len));
            }
        }
        to_delete
    }

    /// Moves ONE `Staged` entry matching `(conn_id, upload_id)` into `Deleting`
    /// for `upload_id`-scoped `media_abort`, returning `Some((media_id, byte_len))`
    /// without touching any other active or staged upload (`HS-ACP-013`).
    pub(crate) fn take_staged_for_abort(
        &mut self,
        conn_id: u64,
        upload_id: &str,
    ) -> Option<(String, usize)> {
        let found_id = self
            .staged
            .iter()
            .find(|(_, rec)| rec.conn_id == conn_id && rec.upload_id == upload_id)
            .map(|(id, _)| id.clone())?;
        let rec = self.staged.remove(&found_id)?;
        let len = usize::try_from(rec.attachment.byte_len).unwrap_or(usize::MAX);
        self.deleting.insert(found_id.clone(), len);
        Some((found_id, len))
    }

    /// Moves ALL remaining `Staged` entries owned by `conn_id` into `Deleting`
    /// on connection disconnect (NEVER touches `Uncertain` or `Committed`!).
    pub(crate) fn take_all_conn_staged_for_disconnect(
        &mut self,
        conn_id: u64,
    ) -> Vec<(String, usize)> {
        self.used_upload_ids.remove(&conn_id);
        let ids: Vec<String> = self
            .staged
            .iter()
            .filter(|(_, rec)| rec.conn_id == conn_id)
            .map(|(id, _)| id.clone())
            .collect();
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(rec) = self.staged.remove(&id) {
                let len = usize::try_from(rec.attachment.byte_len).unwrap_or(usize::MAX);
                self.deleting.insert(id.clone(), len);
                out.push((id, len));
            }
        }
        out
    }

    /// Enqueues committed `media_id`s removed by a durable `State` transition
    /// into `deleting` + `pending_media_deletes` while holding `Host::inner`.
    pub(crate) fn enqueue_removed_committed(&mut self, removed: Vec<(String, usize)>) {
        for (id, len) in removed {
            if !self.staged.contains_key(&id)
                && !self.committing.contains_key(&id)
                && !self.uncertain.contains_key(&id)
            {
                self.deleting.insert(id.clone(), len);
                self.pending_media_deletes.push((id, len));
            }
        }
    }

    /// Completes disk deletion for a batch of `(media_id, byte_len)`, releasing
    /// quota for unlinked entries and moving any failed unlinks into `unreclaimed`.
    pub(crate) fn finish_deleted_media(
        &mut self,
        attempted: &[(String, usize)],
        failed_ids: &HashSet<String>,
    ) {
        for (id, len) in attempted {
            self.deleting.remove(id);
            if failed_ids.contains(id) {
                self.unreclaimed.insert(media_final_name(id), *len);
            }
        }
    }
}

/// Per-connection in-flight upload I/O state owned strictly outside `Host::inner`
/// (`serve_attach_acp_inner` + `spawn_spool_io`).
///
/// Field drop order invariant: `temp_file` is declared BEFORE `guard` so any
/// open temp `File` FD is ALWAYS closed BEFORE [`SpoolOpGuard`] drops `MediaSpool`
/// and releases `Arc<SessionStore>` (`host.lock`)!
pub(crate) struct ActiveUploadIo {
    pub upload_id: String,
    pub media_id: String,
    pub declared_byte_len: usize,
    pub declared_mime_type: String,
    pub declared_sha256: String,
    pub expected_seq: u32,
    pub written_bytes: usize,
    pub hasher: Sha256,
    pub magic_prefix: Vec<u8>,
    pub temp_file: Option<TempMediaFile>,
    pub guard: SpoolOpGuard,
}

impl ActiveUploadIo {
    pub(crate) fn open_new(
        upload_id: String,
        media_id: String,
        declared_byte_len: usize,
        declared_mime_type: String,
        declared_sha256: String,
        guard: SpoolOpGuard,
    ) -> Result<Self, (&'static str, CleanupOutcome)> {
        let Some(spool) = guard.spool() else {
            return Err(("host_unavailable", CleanupOutcome::VerifiedClean));
        };
        let temp = spool.begin_temp(&media_id).map_err(|err| match err {
            BeginTempError::Clean(_) => ("host_storage_unavailable", CleanupOutcome::VerifiedClean),
            BeginTempError::Unconfirmed(_) => (
                "host_storage_unavailable",
                CleanupOutcome::Unconfirmed {
                    include_final: false,
                },
            ),
        })?;
        Ok(Self {
            upload_id,
            media_id,
            declared_byte_len,
            declared_mime_type,
            declared_sha256,
            expected_seq: 0,
            written_bytes: 0,
            hasher: Sha256::new(),
            magic_prefix: Vec::with_capacity(MEDIA_MAGIC_PREFIX_BYTES),
            temp_file: Some(temp),
            guard,
        })
    }

    /// Decodes & appends one strict sequential chunk (`1..=24 KiB`, cumulative
    /// `<= declared_byte_len`) using bounded pre-allocation decoding and per-chunk
    /// directory identity verification (`HS-ACP-013` Gate-2 P1-4, P2-3).
    pub(crate) fn append_chunk(
        mut self,
        upload_id: &str,
        seq: u32,
        data_b64: &str,
    ) -> Result<Self, (&'static str, Vec<String>)> {
        if upload_id != self.upload_id
            || seq != self.expected_seq
            || data_b64.is_empty()
            || data_b64.len() > sanctuary_wire::MAX_ACP_MEDIA_CHUNK_B64_BYTES
        {
            let failed = self.cleanup_temp_now();
            return Err(("invalid_attachment", failed));
        }
        let mut raw_buf = [0u8; MAX_ACP_MEDIA_CHUNK_BYTES + 4];
        let Ok(decoded_len) =
            base64::engine::general_purpose::STANDARD.decode_slice(data_b64, &mut raw_buf)
        else {
            let failed = self.cleanup_temp_now();
            return Err(("invalid_attachment", failed));
        };
        if decoded_len == 0 || decoded_len > MAX_ACP_MEDIA_CHUNK_BYTES {
            let failed = self.cleanup_temp_now();
            return Err(("invalid_attachment", failed));
        }
        let raw = &raw_buf[..decoded_len];
        let next_written = self.written_bytes.saturating_add(raw.len());
        if next_written > self.declared_byte_len || next_written > MAX_ACP_IMAGE_BYTES {
            let failed = self.cleanup_temp_now();
            return Err(("attachment_too_large", failed));
        }
        let Some(spool) = self.guard.spool() else {
            let failed = self.cleanup_temp_now();
            return Err(("host_unavailable", failed));
        };
        let Some(temp) = self.temp_file.as_mut() else {
            let failed = self.cleanup_temp_now();
            return Err(("host_storage_unavailable", failed));
        };
        if spool.write_temp_chunk(temp, raw).is_err() {
            let failed = self.cleanup_temp_now();
            return Err(("host_storage_unavailable", failed));
        }
        self.hasher.update(raw);
        if self.magic_prefix.len() < MEDIA_MAGIC_PREFIX_BYTES {
            let need = MEDIA_MAGIC_PREFIX_BYTES - self.magic_prefix.len();
            let take = need.min(raw.len());
            self.magic_prefix.extend_from_slice(&raw[..take]);
        }
        self.written_bytes = next_written;
        self.expected_seq = self.expected_seq.saturating_add(1);
        Ok(self)
    }

    /// Verifies chunk count, exact length, SHA-256, and magic bytes, then
    /// publishes atomically via `MediaSpool::finalize_temp` (reconciling ALL
    /// surviving links on `PublishFailure`!).
    pub(crate) fn finalize(
        mut self,
        upload_id: &str,
        media_id: &str,
        expected_chunks: u32,
    ) -> Result<(), (&'static str, Vec<String>)> {
        if upload_id != self.upload_id
            || media_id != self.media_id
            || expected_chunks != self.expected_seq
        {
            let failed = self.cleanup_temp_now();
            return Err(("invalid_attachment", failed));
        }
        if self.written_bytes != self.declared_byte_len {
            let failed = self.cleanup_temp_now();
            return Err(("attachment_hash_mismatch", failed));
        }
        let actual_sha = hex::encode(self.hasher.clone().finalize());
        if actual_sha != self.declared_sha256 {
            let failed = self.cleanup_temp_now();
            return Err(("attachment_hash_mismatch", failed));
        }
        if sniff_image_mime(&self.magic_prefix) != Some(self.declared_mime_type.as_str()) {
            let failed = self.cleanup_temp_now();
            return Err(("invalid_image_magic", failed));
        }
        let Some(temp) = self.temp_file.take() else {
            let failed = self.cleanup_temp_now();
            return Err(("host_storage_unavailable", failed));
        };
        let Some(spool) = self.guard.spool() else {
            drop(temp);
            return Err(("host_unavailable", vec![media_temp_name(&self.media_id)]));
        };
        match spool.finalize_temp(temp) {
            Ok(()) => Ok(()),
            Err(failure) => {
                let mut failed_names = Vec::new();
                for name in failure.surviving_names(&self.media_id) {
                    if spool.unlink_generated_name(&name).is_err() {
                        failed_names.push(name);
                    }
                }
                let code = match failure {
                    PublishFailure::TempOnly(_)
                    | PublishFailure::BothLinksExist(_)
                    | PublishFailure::FinalOnlyExists(_) => "host_storage_unavailable",
                };
                Err((code, failed_names))
            }
        }
    }

    /// Drops `temp_file` FIRST and unlinks `.tmp.<media_id>`, returning any
    /// surviving entry names whose unlink failed (to keep in `unreclaimed`).
    pub(crate) fn cleanup_temp_now(&mut self) -> Vec<String> {
        drop(self.temp_file.take());
        let name = media_temp_name(&self.media_id);
        let Some(spool) = self.guard.spool() else {
            return vec![name];
        };
        match spool.unlink_generated_name(&name) {
            Ok(_) => Vec::new(),
            Err(_) => vec![name],
        }
    }
}
