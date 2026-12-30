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
    run_with_socket(None, args, stdin).await
}

async fn run_with_bin(
    bin: &Path,
    socket_name: Option<&str>,
    args: &[&str],
    stdin: Option<&[u8]>,
) -> Result<Vec<u8>, TransportError> {
    let mut command = tokio::process::Command::new(bin);
    if let Some(sock) = socket_name {
        command.args(["-L", sock]);
    }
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

async fn run_with_socket(
    socket_name: Option<&str>,
    args: &[&str],
    stdin: Option<&[u8]>,
) -> Result<Vec<u8>, TransportError> {
    let bin = tmux_binary()?;
    run_with_bin(&bin, socket_name, args, stdin).await
}

#[derive(Clone, Debug)]
pub(crate) struct TmuxBackend {
    pub session: String,
}

fn is_immutable_tmux_session_id(target: &str) -> bool {
    let Some(digits) = target.strip_prefix('$') else {
        return false;
    };
    !digits.is_empty() && digits.len() <= 16 && digits.bytes().all(|b| b.is_ascii_digit())
}

pub(crate) fn validate_tmux_target(target: &str) -> Result<(), TransportError> {
    if sanctuary_wire::validate_tmux_session_name(target).is_ok()
        || is_immutable_tmux_session_id(target)
    {
        Ok(())
    } else {
        Err(coded("invalid_tmux_session"))
    }
}

/// Formats a validated tmux target for session-scoped `-t` commands
/// (`set-environment`, `kill-session`, `has-session`, `list-clients`, `attach`):
/// immutable session IDs (`$0`) stay verbatim while session names receive a
/// leading `=` to force exact-name resolution (preventing tmux prefix matching
/// between `sanctuary-team_one` and `sanctuary-team_one-<hash>`).
pub(crate) fn exact_tmux_target(target: &str) -> Result<String, TransportError> {
    validate_tmux_target(target)?;
    if is_immutable_tmux_session_id(target) {
        Ok(target.to_owned())
    } else {
        Ok(format!("={target}"))
    }
}

/// Formats a validated tmux target for window/pane-scoped `-t` commands
/// (`display-message`, `list-panes`): immutable session IDs (`$0`) stay
/// verbatim while session names receive `=<name>:` so tmux unambiguously
/// qualifies the session component before resolving the active window/pane.
pub(crate) fn exact_tmux_window_target(target: &str) -> Result<String, TransportError> {
    validate_tmux_target(target)?;
    if is_immutable_tmux_session_id(target) {
        Ok(target.to_owned())
    } else {
        Ok(format!("={target}:"))
    }
}

/// Maps a pre-hardening stored `sanctuary-<execution>` tmux session name to
/// the runtime name tmux actually created (`session_check_name` in tmux
/// replaces `.` and `:` with `_` while leaving `+`, `@`, etc. intact).
pub(crate) fn legacy_tmux_runtime_name(stored_name: &str) -> String {
    stored_name
        .chars()
        .map(|c| if matches!(c, '.' | ':') { '_' } else { c })
        .collect()
}

fn is_confirmed_no_tmux_server_error(err: &TransportError) -> bool {
    let TransportError::Coded { code, message } = err else {
        return false;
    };
    if code != "tmux_command_failed" {
        return false;
    }
    let msg = message.trim();
    if msg.contains('\n') || msg.contains('\r') {
        return false;
    }
    let lower = msg.to_ascii_lowercase();
    lower == "no sessions"
        || lower.starts_with("no server running on ")
        || (lower.starts_with("error connecting to ")
            && lower.ends_with(" (no such file or directory)"))
}

/// Checks via `tmux show-environment -t <$id>` that at least one recognized
/// `EXECUTION_ENV_VARS` key on `session_id` equals `execution` and no
/// recognized key identifies a conflicting execution. Propagates inspection
/// errors fail-closed.
async fn session_owned_by(
    socket_name: Option<&str>,
    session_id: &str,
    execution: &str,
) -> Result<bool, TransportError> {
    if !is_immutable_tmux_session_id(session_id) {
        return Err(coded("invalid_tmux_session"));
    }
    let env_out =
        run_with_socket(socket_name, &["show-environment", "-t", session_id], None).await?;
    let mut matched_self = false;
    let mut conflicting_owner = false;
    for entry in String::from_utf8_lossy(&env_out).lines() {
        for key in sanctuary_store::EXECUTION_ENV_VARS {
            if let Some(val) = entry.strip_prefix(key).and_then(|r| r.strip_prefix('=')) {
                if val == execution {
                    matched_self = true;
                } else if !val.is_empty() {
                    conflicting_owner = true;
                }
            }
        }
    }
    Ok(matched_self && !conflicting_owner)
}

/// Reconciles a surviving live legacy tmux session before persisting the
/// hardened canonical name: lists sessions without interpolating the legacy
/// name into `-t`, verifies ownership via `show-environment` on the immutable
/// `$<id>` for both any existing `canonical_name` (refusing foreign conflicts
/// with `tmux_session_conflict`) and any `legacy_tmux_runtime_name` match, and
/// renames a verified legacy session to `canonical_name`. Propagates
/// inconclusive inspection failures (`tmux_unavailable`, `tmux_timeout`,
/// `show-environment` / unexpected `list-sessions` errors) fail-closed;
/// returns `Ok(false)` only on confirmed absence.
pub(crate) async fn reconcile_legacy_session(
    legacy_stored_name: &str,
    execution: &str,
    canonical_name: &str,
) -> Result<bool, TransportError> {
    reconcile_legacy_session_on(None, legacy_stored_name, execution, canonical_name).await
}

async fn reconcile_legacy_session_on(
    socket_name: Option<&str>,
    legacy_stored_name: &str,
    execution: &str,
    canonical_name: &str,
) -> Result<bool, TransportError> {
    if !sanctuary_wire::is_legacy_generated_tmux_session_name(execution, legacy_stored_name) {
        return Err(coded("invalid_tmux_session"));
    }
    sanctuary_wire::validate_tmux_session_name(canonical_name)
        .map_err(|_| coded("invalid_tmux_session"))?;
    let list_out = match run_with_socket(
        socket_name,
        &["list-sessions", "-F", "#{session_id}\t#{session_name}"],
        None,
    )
    .await
    {
        Ok(out) => out,
        Err(err) if is_confirmed_no_tmux_server_error(&err) => return Ok(false),
        Err(err) => return Err(err),
    };
    let sessions: Vec<(String, String)> = String::from_utf8_lossy(&list_out)
        .lines()
        .filter_map(|line| {
            let (id, name) = line.split_once('\t')?;
            Some((id.to_owned(), name.to_owned()))
        })
        .collect();

    // First check any existing session with `canonical_name`: adopt only after
    // verifying execution ownership on its immutable `$<id>`, and fail closed
    // on a foreign or unverified conflict.
    for (session_id, session_name) in &sessions {
        if session_name == canonical_name {
            if !is_immutable_tmux_session_id(session_id) {
                return Err(coded("tmux_session_conflict"));
            }
            if session_owned_by(socket_name, session_id, execution).await? {
                return Ok(true);
            }
            return Err(coded("tmux_session_conflict"));
        }
    }

    // Otherwise locate a surviving legacy runtime-named session, verify
    // execution ownership, and rename it in place to `canonical_name`.
    let expected_runtime = legacy_tmux_runtime_name(legacy_stored_name);
    for (session_id, session_name) in &sessions {
        if *session_name != expected_runtime || !is_immutable_tmux_session_id(session_id) {
            continue;
        }
        if !session_owned_by(socket_name, session_id, execution).await? {
            continue;
        }
        run_with_socket(
            socket_name,
            &["rename-session", "-t", session_id, canonical_name],
            None,
        )
        .await?;
        return Ok(true);
    }
    Ok(false)
}

fn is_valid_env_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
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

    if target_session.is_empty() {
        return Ok(());
    }
    let exact_target = exact_tmux_target(target_session)?;
    if secrets.is_empty() {
        return Ok(());
    }
    let mut cfg = String::new();
    for (k, v) in secrets {
        if !is_valid_env_key(k) || v.contains('\0') || v.contains('\n') || v.contains('\r') {
            continue;
        }
        let escaped = v.replace('\'', "'\\''");
        cfg.push_str(&format!(
            "set-environment -t '{exact_target}' {k} '{escaped}'\n"
        ));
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
    let Ok(exact_target) = exact_tmux_target(target_session) else {
        return;
    };
    for key in sanctuary_store::DETACHED_ENV_VARS {
        let _ = run(&["set-environment", "-t", &exact_target, "-u", key], None).await;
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
        sanctuary_wire::validate_tmux_session_name(&self.session)
            .map_err(|_| coded("invalid_tmux_session"))?;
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
        let exact_target = exact_tmux_target(&self.session)?;
        for (k, v) in public_env {
            let _ = run(&["set-environment", "-t", &exact_target, k, v], None).await;
        }
        scrub_detached_env(&self.session).await;
        let _ = apply_secret_env_via_source_file(&self.session, secret_env).await;
        Ok(())
    }

    pub(crate) async fn stop(&self) -> Result<(), TransportError> {
        let exact_target = exact_tmux_target(&self.session)?;
        run(&["kill-session", "-t", &exact_target], None)
            .await
            .map(|_| ())
    }

    pub(crate) async fn is_alive(&self) -> bool {
        let Ok(exact_target) = exact_tmux_target(&self.session) else {
            return false;
        };
        run(&["has-session", "-t", &exact_target], None)
            .await
            .is_ok()
    }

    /// Returns `true` when at least one local/direct tmux client is attached to
    /// this session (in which case Sanctuary cannot observe direct user edits
    /// and must hold automatic Tier-2 submission).
    pub(crate) async fn has_attached_client(&self) -> Result<bool, TransportError> {
        let exact_target = exact_tmux_target(&self.session)?;
        let out = run(
            &["list-clients", "-t", &exact_target, "-F", "#{client_pid}"],
            None,
        )
        .await?;
        Ok(String::from_utf8_lossy(&out)
            .lines()
            .any(|line| !line.trim().is_empty()))
    }

    async fn active_pane_id_with_bin(
        &self,
        bin: &Path,
        socket_name: Option<&str>,
    ) -> Result<String, TransportError> {
        let exact_target = exact_tmux_window_target(&self.session)?;
        let out = run_with_bin(
            bin,
            socket_name,
            &["display-message", "-p", "-t", &exact_target, "#{pane_id}"],
            None,
        )
        .await?;
        let pane = String::from_utf8_lossy(&out).trim().to_owned();
        require_resolved_pane_id(&pane)?;
        Ok(pane)
    }

    pub(crate) async fn active_pane_id(&self) -> Result<String, TransportError> {
        let bin = tmux_binary()?;
        self.active_pane_id_with_bin(&bin, None).await
    }

    pub(crate) async fn capture_pane(&self, target: &str) -> Result<String, TransportError> {
        let out = run(&["capture-pane", "-p", "-t", target], None).await?;
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    pub(crate) async fn process_pid(&self) -> Option<i64> {
        let exact_target = exact_tmux_window_target(&self.session).ok()?;
        let out = run(
            &["list-panes", "-t", &exact_target, "-F", "#{pane_pid}"],
            None,
        )
        .await
        .ok()?;
        String::from_utf8_lossy(&out)
            .lines()
            .find_map(|l| l.trim().parse::<i64>().ok())
    }

    async fn paste_with_bin(
        &self,
        bin: &Path,
        socket_name: Option<&str>,
        _buffer_id: &str,
        text: &str,
    ) -> Result<(), TransportError> {
        let sanitized = sanitize_pty_paste_text(text);
        if sanitized.trim_end_matches('\n').is_empty() {
            return Err(coded("empty_sanitized_payload"));
        }
        let _target = self.active_pane_id_with_bin(bin, socket_name).await?;
        Err(coded("tmux_unmediated_ownership"))
    }

    /// WakeHook tmux submission boundary: fails closed with
    /// `empty_sanitized_payload` when sanitization leaves no safe text (never
    /// returning `Ok(())` after 0 bytes written), and holds automatic Enter
    /// fail-closed (`tmux_unmediated_ownership`) because direct `tmux attach`
    /// clients cannot be serialized with revocable Enter submission.
    pub(crate) async fn paste(&self, buffer_id: &str, text: &str) -> Result<(), TransportError> {
        let sanitized = sanitize_pty_paste_text(text);
        if sanitized.trim_end_matches('\n').is_empty() {
            return Err(coded("empty_sanitized_payload"));
        }
        let bin = tmux_binary()?;
        self.paste_with_bin(&bin, None, buffer_id, text).await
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

/// Foreground `tmux attach -t =<session>` (or immutable `$id`) with inherited stdio.
pub(crate) fn attach(session: &str) -> Result<(), TransportError> {
    let exact_target = exact_tmux_target(session)?;
    let bin = tmux_binary()?;
    let status = std::process::Command::new(bin)
        .args(["attach", "-t", &exact_target])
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_tmux_target_and_exact_prefix_isolation() {
        for (input, expected_session, expected_window) in [
            ("sanctuary-seat_1", "=sanctuary-seat_1", "=sanctuary-seat_1:"),
            ("sanctuary-team_one", "=sanctuary-team_one", "=sanctuary-team_one:"),
            (
                "sanctuary-team_one-a1b2c3d4e5f6",
                "=sanctuary-team_one-a1b2c3d4e5f6",
                "=sanctuary-team_one-a1b2c3d4e5f6:",
            ),
            ("pane", "=pane", "=pane:"),
            ("$0", "$0", "$0"),
            ("$42", "$42", "$42"),
        ] {
            assert!(
                validate_tmux_target(input).is_ok(),
                "rejected valid tmux target: {input}"
            );
            assert_eq!(
                exact_tmux_target(input).ok().as_deref(),
                Some(expected_session),
                "unexpected exact session target for {input}"
            );
            assert_eq!(
                exact_tmux_window_target(input).ok().as_deref(),
                Some(expected_window),
                "unexpected exact window target for {input}"
            );
        }
        for invalid in [
            "",
            "$",
            "$abc",
            "-flag",
            "=already",
            "seat; run-shell id",
            "seat\nrun-shell id",
            "seat name",
            "seat'quote",
            "team.one",
            "seat:0",
        ] {
            assert_eq!(
                validate_tmux_target(invalid).err().map(|e| e.code().to_owned()),
                Some("invalid_tmux_session".to_owned()),
                "accepted unsafe tmux target: {invalid}"
            );
            assert_eq!(
                exact_tmux_target(invalid).err().map(|e| e.code().to_owned()),
                Some("invalid_tmux_session".to_owned()),
                "exact_tmux_target accepted unsafe target: {invalid}"
            );
            assert_eq!(
                exact_tmux_window_target(invalid).err().map(|e| e.code().to_owned()),
                Some("invalid_tmux_session".to_owned()),
                "exact_tmux_window_target accepted unsafe target: {invalid}"
            );
        }
    }

    #[tokio::test]
    async fn apply_secret_env_rejects_injected_target_before_spawning_tmux() {
        let secrets = vec![("CURATOR_HOST_SELF_TOKEN".to_owned(), "tok-123".to_owned())];
        for bad in [
            "seat; run-shell id",
            "seat\nrun-shell id",
            "seat name",
            "-flag",
            "$notdigits",
        ] {
            let err = apply_secret_env_via_source_file(bad, &secrets).await;
            assert_eq!(
                err.err().map(|e| e.code().to_owned()),
                Some("invalid_tmux_session".to_owned()),
                "expected invalid_tmux_session for {bad:?}"
            );
        }
    }

    #[test]
    fn exact_tmux_targets_isolate_overlapping_session_and_window_names()
    -> Result<(), Box<dyn std::error::Error>> {
        let Ok(bin) = tmux_binary() else {
            // Build hosts without `tmux` still exercise `exact_tmux_target` and
            // `exact_tmux_window_target` formatting above.
            return Ok(());
        };
        let sock = format!(
            "sanctuary-test-{}-{}",
            std::process::id(),
            crate::util::now_nanos()
        );
        struct TmuxServerGuard {
            bin: std::path::PathBuf,
            sock: String,
        }
        impl Drop for TmuxServerGuard {
            fn drop(&mut self) {
                let _ = std::process::Command::new(&self.bin)
                    .args(["-L", &self.sock, "kill-server"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
        let _guard = TmuxServerGuard {
            bin: bin.clone(),
            sock: sock.clone(),
        };

        let existing = "sanctuary-team_one-a1b2c3d4e5f6";
        let prefix_and_window = "sanctuary-team_one";
        let create = std::process::Command::new(&bin)
            .args([
                "-L",
                &sock,
                "-f",
                "/dev/null",
                "new-session",
                "-d",
                "-s",
                existing,
                "-n",
                prefix_and_window,
                "sleep 30",
            ])
            .stdin(Stdio::null())
            .output()?;
        assert!(
            create.status.success(),
            "failed to create private tmux test server: {}",
            String::from_utf8_lossy(&create.stderr)
        );

        let missing_sess = exact_tmux_target(prefix_and_window)?;
        let has_missing = std::process::Command::new(&bin)
            .args(["-L", &sock, "has-session", "-t", &missing_sess])
            .stdin(Stdio::null())
            .output()?;
        assert!(
            !has_missing.status.success(),
            "exact_tmux_target matched prefix session unexpectedly"
        );

        let existing_sess = exact_tmux_target(existing)?;
        let has_existing = std::process::Command::new(&bin)
            .args(["-L", &sock, "has-session", "-t", &existing_sess])
            .stdin(Stdio::null())
            .output()?;
        assert!(
            has_existing.status.success(),
            "exact_tmux_target failed on existing session"
        );

        let missing_win = exact_tmux_window_target(prefix_and_window)?;
        let panes_missing = std::process::Command::new(&bin)
            .args([
                "-L",
                &sock,
                "list-panes",
                "-t",
                &missing_win,
                "-F",
                "#{session_name} #{pane_pid}",
            ])
            .stdin(Stdio::null())
            .output()?;
        assert!(
            !panes_missing.status.success(),
            "exact_tmux_window_target matched window inside another session: {}",
            String::from_utf8_lossy(&panes_missing.stdout)
        );

        let disp_missing = std::process::Command::new(&bin)
            .args([
                "-L",
                &sock,
                "display-message",
                "-p",
                "-t",
                &missing_win,
                "#{pane_id}",
            ])
            .stdin(Stdio::null())
            .output()?;
        assert!(
            require_resolved_pane_id(String::from_utf8_lossy(&disp_missing.stdout).trim()).is_err(),
            "display-message with missing exact_tmux_window_target resolved a pane: {:?}",
            String::from_utf8_lossy(&disp_missing.stdout)
        );

        let existing_win = exact_tmux_window_target(existing)?;
        let panes_existing = std::process::Command::new(&bin)
            .args([
                "-L",
                &sock,
                "list-panes",
                "-t",
                &existing_win,
                "-F",
                "#{session_name} #{pane_pid}",
            ])
            .stdin(Stdio::null())
            .output()?;
        assert!(panes_existing.status.success());
        let panes_out = String::from_utf8_lossy(&panes_existing.stdout);
        assert!(
            panes_out.trim().starts_with(existing),
            "unexpected list-panes output: {panes_out:?}"
        );

        let disp_existing = std::process::Command::new(&bin)
            .args([
                "-L",
                &sock,
                "display-message",
                "-p",
                "-t",
                &existing_win,
                "#{pane_id}",
            ])
            .stdin(Stdio::null())
            .output()?;
        assert!(disp_existing.status.success());
        require_resolved_pane_id(String::from_utf8_lossy(&disp_existing.stdout).trim())?;
        Ok(())
    }

    #[test]
    fn legacy_tmux_runtime_name_and_server_absence_classification() {
        assert_eq!(
            legacy_tmux_runtime_name("sanctuary-team.one"),
            "sanctuary-team_one"
        );
        assert_eq!(
            legacy_tmux_runtime_name("sanctuary-team:one"),
            "sanctuary-team_one"
        );
        assert_eq!(
            legacy_tmux_runtime_name("sanctuary-team+one"),
            "sanctuary-team+one"
        );
        assert_eq!(
            legacy_tmux_runtime_name("sanctuary-team@one"),
            "sanctuary-team@one"
        );
        // Confirmed server absence returns true; inconclusive errors fail closed.
        assert!(is_confirmed_no_tmux_server_error(&TransportError::coded(
            "tmux_command_failed",
            "no server running on /tmp/tmux-501/default",
        )));
        assert!(is_confirmed_no_tmux_server_error(&TransportError::coded(
            "tmux_command_failed",
            "no sessions",
        )));
        assert!(is_confirmed_no_tmux_server_error(&TransportError::coded(
            "tmux_command_failed",
            "error connecting to /private/tmp/tmux-501/sock (No such file or directory)",
        )));
        assert!(!is_confirmed_no_tmux_server_error(&TransportError::coded(
            "tmux_command_failed",
            "error connecting to /tmp/tmux-501/default (Permission denied)",
        )));
        assert!(!is_confirmed_no_tmux_server_error(&TransportError::coded(
            "tmux_command_failed",
            "error connecting to /tmp/no sessions/tmux-501/default (Permission denied)",
        )));
        assert!(!is_confirmed_no_tmux_server_error(&TransportError::coded(
            "tmux_command_failed",
            "error connecting to /tmp/no server running on/tmux-501/default (Permission denied)",
        )));
        assert!(!is_confirmed_no_tmux_server_error(&TransportError::coded(
            "tmux_command_failed",
            "error connecting to /tmp/No such file or directory/sock (Permission denied)",
        )));
        assert!(!is_confirmed_no_tmux_server_error(&coded("tmux_timeout")));
        assert!(!is_confirmed_no_tmux_server_error(&coded("tmux_unavailable")));
    }

    #[tokio::test]
    async fn reconcile_legacy_session_preserves_verified_owner_and_avoids_foreign_collision()
    -> Result<(), Box<dyn std::error::Error>> {
        let Ok(bin) = tmux_binary() else {
            return Ok(());
        };
        let sock = format!(
            "sanctuary-reconcile-{}-{}",
            std::process::id(),
            crate::util::now_nanos()
        );
        struct Guard {
            bin: std::path::PathBuf,
            sock: String,
        }
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = std::process::Command::new(&self.bin)
                    .args(["-L", &self.sock, "kill-server"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
        let _guard = Guard {
            bin: bin.clone(),
            sock: sock.clone(),
        };

        // Case 0: Confirmed absent server returns Ok(false).
        assert!(
            !reconcile_legacy_session_on(
                Some(&sock),
                "sanctuary-team.one",
                "team.one",
                "sanctuary-team_one-a1b2c3d4e5f6",
            )
            .await?,
            "absent tmux server must return confirmed Ok(false)"
        );

        // Case 1: Foreign session `sanctuary-team_one` owned by `team_one` must
        // NOT be stolen by upgrading `team.one`.
        let create_foreign = std::process::Command::new(&bin)
            .args([
                "-L",
                &sock,
                "-f",
                "/dev/null",
                "new-session",
                "-d",
                "-s",
                "sanctuary-team_one",
                "sleep 30",
            ])
            .stdin(Stdio::null())
            .output()?;
        assert!(create_foreign.status.success());
        let set_foreign_env = std::process::Command::new(&bin)
            .args([
                "-L",
                &sock,
                "set-environment",
                "-t",
                "=sanctuary-team_one",
                "CURATOR_HOST_EXECUTION",
                "team_one",
            ])
            .stdin(Stdio::null())
            .output()?;
        assert!(set_foreign_env.status.success());

        let canonical_dotted = "sanctuary-team_one-a1b2c3d4e5f6";
        assert!(
            !reconcile_legacy_session_on(
                Some(&sock),
                "sanctuary-team.one",
                "team.one",
                canonical_dotted,
            )
            .await?,
            "reconcile must refuse to adopt a foreign seat's tmux session"
        );
        assert!(
            run_with_socket(Some(&sock), &["has-session", "-t", "=sanctuary-team_one"], None)
                .await
                .is_ok(),
            "foreign session must remain intact"
        );

        // Case 1b: Existing canonical session owned by a foreign execution must
        // fail closed with `tmux_session_conflict` rather than being adopted.
        let foreign_canonical = "sanctuary-team_one-deadbeefcafe";
        let create_foreign_canon = std::process::Command::new(&bin)
            .args([
                "-L",
                &sock,
                "new-session",
                "-d",
                "-s",
                foreign_canonical,
                "sleep 30",
            ])
            .stdin(Stdio::null())
            .output()?;
        assert!(create_foreign_canon.status.success());
        run_with_socket(
            Some(&sock),
            &[
                "set-environment",
                "-t",
                &exact_tmux_target(foreign_canonical)?,
                "CURATOR_HOST_EXECUTION",
                "other_seat",
            ],
            None,
        )
        .await?;
        let conflict = reconcile_legacy_session_on(
            Some(&sock),
            "sanctuary-team.one",
            "team.one",
            foreign_canonical,
        )
        .await;
        assert_eq!(
            conflict.err().map(|e| e.code().to_owned()),
            Some("tmux_session_conflict".to_owned()),
            "foreign-owned canonical session must fail closed"
        );

        // Case 2: Clear `CURATOR_HOST_EXECUTION` and set recognized legacy
        // alias `HALIGWARD_SESSION_EXECUTION=team.one` (simulating a real
        // legacy `sanctuary-team.one` session tmux normalized to
        // `sanctuary-team_one`) and confirm ownership verification renames it
        // in place while preserving the exact live pane PID.
        let pid_before = String::from_utf8_lossy(
            &run_with_socket(
                Some(&sock),
                &["list-panes", "-t", "=sanctuary-team_one:", "-F", "#{pane_pid}"],
                None,
            )
            .await?,
        )
        .trim()
        .to_owned();
        run_with_socket(
            Some(&sock),
            &[
                "set-environment",
                "-t",
                "=sanctuary-team_one",
                "-u",
                "CURATOR_HOST_EXECUTION",
            ],
            None,
        )
        .await?;
        run_with_socket(
            Some(&sock),
            &[
                "set-environment",
                "-t",
                "=sanctuary-team_one",
                "HALIGWARD_SESSION_EXECUTION",
                "team.one",
            ],
            None,
        )
        .await?;
        assert!(
            reconcile_legacy_session_on(
                Some(&sock),
                "sanctuary-team.one",
                "team.one",
                canonical_dotted,
            )
            .await?,
            "verified legacy dotted session must be reconciled in place"
        );
        let pid_after = String::from_utf8_lossy(
            &run_with_socket(
                Some(&sock),
                &[
                    "list-panes",
                    "-t",
                    &exact_tmux_window_target(canonical_dotted)?,
                    "-F",
                    "#{pane_pid}",
                ],
                None,
            )
            .await?,
        )
        .trim()
        .to_owned();
        assert_eq!(pid_before, pid_after, "surviving pane PID must be preserved");
        // Re-running reconciliation on the now-canonical owned session succeeds.
        assert!(
            reconcile_legacy_session_on(
                Some(&sock),
                "sanctuary-team.one",
                "team.one",
                canonical_dotted,
            )
            .await?,
            "already-canonical session with verified ownership must be adopted idempotently"
        );

        // Case 3: Legacy `+` and `@` execution names reconcile via immutable `$id`.
        for (exec, stored, canonical) in [
            (
                "team+one",
                "sanctuary-team+one",
                "sanctuary-team_one-111111111111",
            ),
            (
                "team@one",
                "sanctuary-team@one",
                "sanctuary-team_one-222222222222",
            ),
        ] {
            let created = std::process::Command::new(&bin)
                .args([
                    "-L",
                    &sock,
                    "-f",
                    "/dev/null",
                    "new-session",
                    "-d",
                    "-s",
                    stored,
                    "sleep 30",
                ])
                .stdin(Stdio::null())
                .output()?;
            assert!(created.status.success());
            let list = String::from_utf8_lossy(
                &run_with_socket(
                    Some(&sock),
                    &["list-sessions", "-F", "#{session_id}\t#{session_name}"],
                    None,
                )
                .await?,
            )
            .into_owned();
            let sid = list
                .lines()
                .find_map(|l| l.split_once('\t').filter(|(_, n)| *n == stored).map(|(id, _)| id))
                .ok_or("missing created special legacy tmux session")?;
            run_with_socket(
                Some(&sock),
                &["set-environment", "-t", sid, "CURATOR_HOST_EXECUTION", exec],
                None,
            )
            .await?;
            assert!(
                reconcile_legacy_session_on(Some(&sock), stored, exec, canonical).await?,
                "expected legacy reconciliation for {exec}"
            );
            assert!(
                run_with_socket(
                    Some(&sock),
                    &["has-session", "-t", &exact_tmux_target(canonical)?],
                    None,
                )
                .await
                .is_ok(),
                "canonical session missing after legacy reconciliation for {exec}"
            );
        }
        Ok(())
    }

    // Claim (CONF-001 / CONF-002 / SPEC-011 HS-RSHELL-011): `TmuxBackend::paste`
    // fails closed with `empty_sanitized_payload` on empty/escape-only input and
    // with `tmux_unmediated_ownership` on valid text against a live isolated tmux
    // session (never injecting unmediated automatic paste bytes).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tmux_paste_fails_closed_with_unmediated_ownership_and_empty_sanitized()
    -> Result<(), Box<dyn std::error::Error>> {
        let bin = tmux_binary().ok().or_else(|| {
            ["/opt/homebrew/bin/tmux", "/usr/local/bin/tmux", "/usr/bin/tmux"]
                .into_iter()
                .map(std::path::PathBuf::from)
                .find(|p| p.is_file())
        });
        let Some(bin) = bin else {
            return Ok(());
        };
        let sock = format!(
            "sanctuary-paste-test-{}-{}",
            std::process::id(),
            crate::util::now_nanos()
        );
        struct KillServer {
            bin: std::path::PathBuf,
            sock: String,
        }
        impl Drop for KillServer {
            fn drop(&mut self) {
                let _ = std::process::Command::new(&self.bin)
                    .args(["-L", &self.sock, "kill-server"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
        let _cleanup = KillServer {
            bin: bin.clone(),
            sock: sock.clone(),
        };

        let created = std::process::Command::new(&bin)
            .args([
                "-L",
                &sock,
                "-f",
                "/dev/null",
                "new-session",
                "-d",
                "-s",
                "paste-seat",
                "sleep 30",
            ])
            .stdin(Stdio::null())
            .output()?;
        assert!(created.status.success(), "tmux new-session failed");

        let backend = TmuxBackend {
            session: "paste-seat".to_owned(),
        };
        let empty_err = backend
            .paste_with_bin(&bin, Some(&sock), "buf-empty", "\x1b[31m\x1b[0m\n")
            .await
            .err()
            .ok_or("expected empty_sanitized_payload")?;
        assert_eq!(empty_err.code(), "empty_sanitized_payload");

        let unmediated_err = backend
            .paste_with_bin(&bin, Some(&sock), "buf-live", "do not inject unmediated")
            .await
            .err()
            .ok_or("expected tmux_unmediated_ownership")?;
        assert_eq!(unmediated_err.code(), "tmux_unmediated_ownership");
        Ok(())
    }
}
