#![forbid(unsafe_code)]
//! Private, crash-durable persistence for Sanctuary (SPEC-011).
//! No process signalling, socket reclamation, or session state transitions live
//! here. Callers supply states admitted by the core; the store checks integrity.

mod config;
mod error;
mod media;
mod paths;
mod session;

pub use config::*;
pub use error::StoreError;
pub use media::{
    ACP_MEDIA_SUBDIR, BeginTempError, GcReport, MediaSpool, PublishFailure, TempMediaFile,
    media_final_name, media_temp_name, parse_media_final_name, parse_media_temp_name,
};
pub use paths::*;
pub use session::{
    AlternateDirStatus, HostLockGuard, PrivateStateDir, PrivateSubDir, SessionStore,
    has_unresolved_custody, is_lock_held, preflight_read_state, probe_alternate_session_dir,
    resolve_home_dir, serialized_state_len, validate_state,
};
