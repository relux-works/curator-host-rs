#![forbid(unsafe_code)]
//! Go-compatible frontend. Runtime and durable state remain owned by the
//! pinned transport/store APIs; argument validation has no side effects.

pub mod acp_tui;
pub mod args;
mod bootstrap;
mod commands;
pub use bootstrap::bootstrap;
pub mod duration;
mod help;
mod host;
pub mod local_media;
pub mod runtime_usage;
mod term_width;
pub mod terminal;
pub mod ui_theme;
pub use commands::{run, up_utf8_error};

/// Executes `run` inside a multi-threaded Tokio runtime, deriving bounded
/// teardown (`shutdown_timeout`) directly from parsed dispatch (`rpc_ask` /
/// `request` `enqueue.ask`) so an abandoned blocking preparation task past
/// deadline cannot stall process exit (`HS-RSHELL-021`) while never diverging
/// from value-aware CLI argument parsing.
pub fn run_in_runtime(args: &[String]) -> Result<u8> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let bounded_teardown = std::sync::atomic::AtomicBool::new(false);
    let outcome = runtime.block_on(commands::run_with_teardown_flag(args, &bounded_teardown));
    if bounded_teardown.load(std::sync::atomic::Ordering::Acquire) {
        runtime.shutdown_timeout(std::time::Duration::from_millis(50));
    }
    outcome
}

#[derive(Debug)]
pub struct CliError {
    pub exit: u8,
    pub message: String,
}
pub type Result<T> = std::result::Result<T, CliError>;
impl CliError {
    pub fn args(message: impl Into<String>) -> Self {
        Self {
            exit: 2,
            message: message.into(),
        }
    }
    pub fn runtime(message: impl Into<String>) -> Self {
        Self {
            exit: 1,
            message: message.into(),
        }
    }
}
impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for CliError {}
impl From<std::io::Error> for CliError {
    fn from(error: std::io::Error) -> Self {
        Self::runtime(error.to_string())
    }
}
impl From<serde_json::Error> for CliError {
    fn from(error: serde_json::Error) -> Self {
        Self::runtime(error.to_string())
    }
}
impl From<sanctuary_transport::TransportError> for CliError {
    fn from(error: sanctuary_transport::TransportError) -> Self {
        Self::runtime(error.to_string())
    }
}
impl From<sanctuary_store::StoreError> for CliError {
    fn from(error: sanctuary_store::StoreError) -> Self {
        Self::runtime(error.to_string())
    }
}
pub fn first_env(keys: &[&str]) -> String {
    first_env_with(keys, |key| std::env::var(key).ok())
}
pub fn first_env_with(keys: &[&str], lookup: impl Fn(&str) -> Option<String>) -> String {
    keys.iter()
        .filter_map(|key| lookup(key))
        .map(|s| s.trim().to_owned())
        .find(|s| !s.is_empty())
        .unwrap_or_default()
}
pub const EXECUTION_ENV: &[&str] = &sanctuary_store::EXECUTION_ENV_VARS;
pub const SELF_TOKEN_ENV: &[&str] = &sanctuary_store::SELF_TOKEN_ENV_VARS;
