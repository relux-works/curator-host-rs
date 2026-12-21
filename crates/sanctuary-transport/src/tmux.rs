//! `tmux` interactive backend (`SPEC-006`). Fails closed with an explicit
//! `tmux_unavailable` refusal when the binary is missing (never a silent no-op).

use crate::{TransportError, pty::sanitize_pty_paste_text, util::coded};
#[cfg(test)]
use sha2::{Digest, Sha256};
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::{path::Path, process::Stdio, time::Duration};
use tokio::io::AsyncWriteExt;

const TMUX_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(test)]
static TMUX_BUFFER_NONCE: AtomicU64 = AtomicU64::new(1);

/// Resolves `tmux` on `PATH`.
pub(crate) fn tmux_binary() -> Result<std::path::PathBuf, TransportError> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join("tmux");
        if let Ok(info) = std::fs::metadata(&candidate) {
            use std::os::unix::fs::PermissionsExt;
            if info.is_file() && info.permissions().mode() & 0o111 != 0 {
                return Ok(candidate);
            }
        }
    }
    Err(TransportError::coded(
        "tmux_unavailable",
        "tmux binary not found on PATH",
    ))
}

/// Derives a unique, collision-free, fixed-width tmux buffer name per paste
/// from the SHA-256 digest of `(pid, monotonic_nonce, timestamp, identity)` so
/// concurrent executions or hooks sharing an ID can never overwrite each
/// other's paste buffer in tmux's server-global buffer namespace.
#[cfg(test)]
pub(crate) fn sanitize_buffer_id(id: &str) -> String {
    let nonce = TMUX_BUFFER_NONCE.fetch_add(1, Ordering::Relaxed);
    let mut hasher = Sha256::new();
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(nonce.to_le_bytes());
    hasher.update(crate::util::now_nanos().to_le_bytes());
    hasher.update(b"\0");
    hasher.update(id.as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..16])
}

fn require_resolved_pane_id(target: &str) -> Result<&str, TransportError> {
    if target.starts_with('%') && target.len() > 1 && target[1..].bytes().all(|b| b.is_ascii_digit()) {
        Ok(target)
    } else {
        Err(coded("tmux_pane_unavailable"))
    }
}

async fn run(args: &[&str], stdin: Option<&[u8]>) -> Result<Vec<u8>, TransportError> {
    let bin = tmux_binary()?;
    let mut command = tokio::process::Command::new(bin);
    command
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for key in sanctuary_store::DETACHED_ENV_VARS {
        command.env_remove(key);
    }
    let mut child = command
        .spawn()
        .map_err(|e| TransportError::coded("tmux_unavailable", e.to_string()))?;
    let output = tokio::time::timeout(TMUX_TIMEOUT, async {
        if let (Some(data), Some(mut pipe)) = (stdin, child.stdin.take()) {
            pipe.write_all(data).await?;
            drop(pipe);
        }
        child.wait_with_output().await
    })
    .await
    .map_err(|_| coded("tmux_timeout"))??;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(TransportError::coded("tmux_command_failed", detail));
    }
    Ok(output.stdout)
}

#[derive(Clone, Debug)]
pub(crate) struct TmuxBackend {
    pub session: String,
}

/// Applies secret environment variables (such as `SELF_TOKEN_ENV_VARS`) to a
/// tmux session via a private `0600` temporary config file passed to
/// `tmux source-file`, NEVER serializing secret values into process `argv`
/// visible in `ps`. The temporary file is unlinked immediately on drop.
pub(crate) async fn apply_secret_env_via_source_file(
    target_session: &str,
    secrets: &[(String, String)],
) -> Result<(), TransportError> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    if target_session.is_empty() || secrets.is_empty() {
        return Ok(());
    }
    let mut cfg = String::new();
    for (k, v) in secrets {
        if k.is_empty() || v.contains('\0') || v.contains('\n') || v.contains('\r') {
            continue;
        }
        let escaped = v.replace('\'', "'\\''");
        cfg.push_str(&format!("set-environment -t {target_session} {k} '{escaped}'\n"));
    }
    if cfg.is_empty() {
        return Ok(());
    }
    let tmp = tempfile::Builder::new()
        .prefix(".curator-tmux-env-")
        .tempfile()?;
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o600))?;
    tmp.as_file().write_all(cfg.as_bytes())?;
    tmp.as_file().sync_all()?;
    let path_str = tmp.path().to_string_lossy().into_owned();
    let res = run(&["source-file", &path_str], None).await;
    drop(tmp);
    res.map(|_| ())
}

/// Scrubs all four detach markers from a tmux session's environment.
pub(crate) async fn scrub_detached_env(target_session: &str) {
    if target_session.is_empty() {
        return;
    }
    for key in sanctuary_store::DETACHED_ENV_VARS {
        let _ = run(&["set-environment", "-t", target_session, "-u", key], None).await;
    }
}

impl TmuxBackend {
    pub(crate) async fn start(
        &self,
        workdir: &Path,
        command: &[String],
        public_env: &[(String, String)],
        secret_env: &[(String, String)],
    ) -> Result<(), TransportError> {
        if self.session.is_empty() {
            return Err(coded("invalid_tmux_session"));
        }
        let mut args: Vec<String> = vec![
            "new-session".to_owned(),
            "-d".to_owned(),
            "-s".to_owned(),
            self.session.clone(),
        ];
        let dir = workdir.to_string_lossy();
        if !workdir.as_os_str().is_empty() {
            args.push("-c".to_owned());
            args.push(dir.into_owned());
        }
        // Only non-secret home/execution vars go in `-e`; secret tokens are
        // applied strictly via a `0600` `source-file` (never in argv).
        for (k, v) in public_env {
            args.push("-e".to_owned());
            args.push(format!("{k}={v}"));
        }
        args.extend(command.iter().cloned());
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        run(&arg_refs, None).await?;
        for (k, v) in public_env {
            let _ = run(&["set-environment", "-t", &self.session, k, v], None).await;
        }
        scrub_detached_env(&self.session).await;
        let _ = apply_secret_env_via_source_file(&self.session, secret_env).await;
        Ok(())
    }

    pub(crate) async fn stop(&self) -> Result<(), TransportError> {
        run(&["kill-session", "-t", &self.session], None)
            .await
            .map(|_| ())
    }

    pub(crate) async fn is_alive(&self) -> bool {
        run(&["has-session", "-t", &self.session], None)
            .await
            .is_ok()
    }

    /// Returns `true` when at least one local/direct tmux client is attached to
    /// this session (in which case Sanctuary cannot observe direct user edits
    /// and must hold automatic Tier-2 submission).
    pub(crate) async fn has_attached_client(&self) -> Result<bool, TransportError> {
        let out = run(
            &["list-clients", "-t", &self.session, "-F", "#{client_pid}"],
            None,
        )
        .await?;
        Ok(String::from_utf8_lossy(&out)
            .lines()
            .any(|line| !line.trim().is_empty()))
    }

    pub(crate) async fn active_pane_id(&self) -> Result<String, TransportError> {
        let out = run(
            &["display-message", "-p", "-t", &self.session, "#{pane_id}"],
            None,
        )
        .await?;
        let pane = String::from_utf8_lossy(&out).trim().to_owned();
        require_resolved_pane_id(&pane)?;
        Ok(pane)
    }

    pub(crate) async fn capture_pane(&self, target: &str) -> Result<String, TransportError> {
        let out = run(&["capture-pane", "-p", "-t", target], None).await?;
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    pub(crate) async fn process_pid(&self) -> Option<i64> {
        let out = run(
            &["list-panes", "-t", &self.session, "-F", "#{pane_pid}"],
            None,
        )
        .await
        .ok()?;
        String::from_utf8_lossy(&out)
            .lines()
            .find_map(|l| l.trim().parse::<i64>().ok())
    }

    /// WakeHook tmux submission boundary: fails closed with
    /// `empty_sanitized_payload` when sanitization leaves no safe text (never
    /// returning `Ok(())` after 0 bytes written), and holds automatic Enter
    /// fail-closed (`tmux_unmediated_ownership`) because direct `tmux attach`
    /// clients cannot be serialized with revocable Enter submission.
    pub(crate) async fn paste(&self, _buffer_id: &str, text: &str) -> Result<(), TransportError> {
        let sanitized = sanitize_pty_paste_text(text);
        if sanitized.trim_end_matches('\n').is_empty() {
            return Err(coded("empty_sanitized_payload"));
        }
        let _target = self.active_pane_id().await?;
        Err(coded("tmux_unmediated_ownership"))
    }

    /// Sends translated keys strictly to an already-resolved immutable tmux
    /// `target_pane` (`%<id>`), never falling back to the mutable session name.
    pub(crate) async fn send_keys(
        &self,
        target_pane: &str,
        payload: &str,
    ) -> Result<(), TransportError> {
        let target = require_resolved_pane_id(target_pane)?;
        let submit = payload.ends_with('\n');
        let body = payload.trim_end_matches('\n');
        let mut rest = body;
        let mut literal = String::new();
        let flush = |literal: &mut String| {
            let text = std::mem::take(literal);
            async move {
                if text.is_empty() {
                    Ok(())
                } else {
                    run(&["send-keys", "-t", target, "-l", &text], None)
                        .await
                        .map(|_| ())
                }
            }
        };
        while !rest.is_empty() {
            if rest.starts_with('<')
                && let Some(end) = rest.find('>') {
                    let key = match rest[1..end].to_ascii_lowercase().as_str() {
                        "down" => Some("Down"),
                        "up" => Some("Up"),
                        "left" => Some("Left"),
                        "right" => Some("Right"),
                        "enter" | "cr" => Some("Enter"),
                        "esc" | "escape" => Some("Escape"),
                        "tab" => Some("Tab"),
                        "c-c" | "ctrl-c" => Some("C-c"),
                        "c-u" | "ctrl-u" => Some("C-u"),
                        "c-d" | "ctrl-d" => Some("C-d"),
                        _ => None,
                    };
                    if let Some(key) = key {
                        flush(&mut literal).await?;
                        run(&["send-keys", "-t", target, key], None).await?;
                        rest = &rest[end + 1..];
                        continue;
                    }
                }
            let mut chars = rest.chars();
            if let Some(ch) = chars.next() {
                literal.push(ch);
            }
            rest = chars.as_str();
        }
        flush(&mut literal).await?;
        if submit {
            run(&["send-keys", "-t", target, "Enter"], None).await?;
        }
        Ok(())
    }
}

/// Foreground `tmux attach -t <session>` with inherited stdio.
pub(crate) fn attach(session: &str) -> Result<(), TransportError> {
    if session.trim().is_empty() {
        return Err(coded("invalid_tmux_session"));
    }
    let bin = tmux_binary()?;
    let status = std::process::Command::new(bin)
        .args(["attach", "-t", session])
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(TransportError::coded(
            "attach_failed",
            format!("tmux attach exited with {status}"),
        ))
    }
}
