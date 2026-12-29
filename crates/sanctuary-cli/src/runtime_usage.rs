//! Non-blocking client-side live `/usage` provider quota integration
//! (`SPEC-013` `HS-ACP-012`, `DIR-287`).
//!
//! Invokes the abstract local `curator-runtime usage --json --timeout 12s`
//! CLI in its own process group (`process_group(0)`), enforces one absolute
//! `15s` total deadline (`13s` run + `2s` group teardown checking independent
//! `killpg(pgid, None)` extinction), caps stdout at `256 KiB` (immediate group
//! kill on exceed) and stderr at `4 KiB`, rejects duplicate JSON keys and
//! non-finite numbers, clamps only finite percentages to `0.0..=100.0`,
//! sanitizes every rendered field via `sanitize_terminal_text`, and never
//! reads provider credentials or OS Keychain entries directly.

use nix::{
    errno::Errno,
    sys::signal::{Signal, killpg},
    unistd::Pid,
};
use sanctuary_wire::{
    has_ascii_control, reject_duplicate_json_keys, sanitize_terminal_text, truncate_utf8_bytes,
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    process::Command,
    sync::{oneshot, watch},
    task::JoinHandle,
    time::Instant,
};

pub const RUNTIME_USAGE_SCHEMA: &str = "curator-runtime-usage/v1";
pub const CURATOR_RUNTIME_BIN_ENV: &str = "CURATOR_RUNTIME_BIN";
pub const MAX_USAGE_STDOUT_BYTES: usize = 256 * 1024;
pub const MAX_USAGE_STDERR_BYTES: usize = 4096;
pub const MAX_USAGE_PROVIDERS: usize = 32;
pub const MAX_USAGE_WINDOWS_PER_PROVIDER: usize = 32;
const MAX_USAGE_FIELD_BYTES: usize = 96;

/// Hard absolute deadline covering active execution + group teardown (`HS-ACP-012`).
pub const RUNTIME_USAGE_TOTAL_DEADLINE: Duration = Duration::from_secs(15);
/// Active run budget reserving 2 seconds for `SIGTERM -> SIGKILL` group reap & drainer join.
pub const RUNTIME_USAGE_RUN_BUDGET: Duration = Duration::from_secs(13);
/// Bounded teardown ceiling applied on early cancel (detach) so cleanup never exceeds 2s.
const RUNTIME_USAGE_TEARDOWN_BUDGET: Duration = Duration::from_secs(2);
const SIGTERM_GRACE: Duration = Duration::from_millis(300);
const DRAINER_JOIN_RESERVE: Duration = Duration::from_millis(250);
const ABORT_JOIN_RESERVE: Duration = Duration::from_millis(25);

/// Closed displayable failure diagnostic codes (`SPEC-013` `HS-ACP-012`).
/// Internal detach cancellation uses [`RuntimeUsageOutcome::Cancelled`] and is
/// never displayed as a transcript failure code.
pub const CLOSED_USAGE_DIAGNOSTIC_CODES: &[&str] = &[
    "runtime_binary_not_found",
    "usage_invalid_bin",
    "usage_exec_failed",
    "usage_timeout",
    "usage_output_too_large",
    "usage_invalid_json",
    "usage_invalid_schema",
    "usage_cleanup_unresolved",
];

#[derive(Clone, Debug, PartialEq)]
pub struct RuntimeUsageWindow {
    pub id: String,
    pub label: String,
    pub pool: String,
    pub window_label: String,
    pub kind: String,
    pub window_minutes: Option<u64>,
    pub used_pct: Option<f64>,
    pub remaining_pct: Option<f64>,
    pub reset_at: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RuntimeUsageCredits {
    pub balance: Option<f64>,
    pub unit: String,
    pub unlimited: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RuntimeUsageProvider {
    pub id: String,
    pub vendor: String,
    pub harness: String,
    pub plan: String,
    pub status: String,
    pub stale: bool,
    pub error_code: String,
    pub windows: Vec<RuntimeUsageWindow>,
    pub credits: Option<RuntimeUsageCredits>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RuntimeUsageReport {
    pub partial: bool,
    pub truncated: bool,
    pub providers: Vec<RuntimeUsageProvider>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum RuntimeUsageOutcome {
    Live(RuntimeUsageReport),
    /// Internal cancellation (e.g. attach detach); never rendered to transcript.
    Cancelled { cleanup_resolved: bool },
    /// Closed displayable failure code (`SPEC-013` `HS-ACP-012`), carrying
    /// whether process-group cleanup reached confirmed extinction.
    Unavailable {
        code: &'static str,
        cleanup_resolved: bool,
    },
}

impl RuntimeUsageOutcome {
    pub const fn cleanup_resolved(&self) -> bool {
        match self {
            Self::Live(_) => true,
            Self::Cancelled { cleanup_resolved } | Self::Unavailable { cleanup_resolved, .. } => {
                *cleanup_resolved
            }
        }
    }
}

fn is_executable_file(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file())
        && nix::unistd::access(path, nix::unistd::AccessFlags::X_OK).is_ok()
}

fn which_executable_in_path(binary: &str, path_var: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    let path_var = path_var?;
    std::env::split_paths(path_var)
        .filter(|d| d.is_absolute())
        .map(|d| d.join(binary))
        .find(|p| is_executable_file(p))
}

fn resolve_bin_with(
    env_override: Option<std::result::Result<String, std::env::VarError>>,
    path_var: Option<&std::ffi::OsStr>,
    home_dir: Option<&Path>,
    cwd: Option<&Path>,
) -> std::result::Result<PathBuf, &'static str> {
    if let Some(env_res) = env_override {
        let raw = env_res.map_err(|_| "usage_invalid_bin")?;
        if has_ascii_control(&raw) {
            return Err("usage_invalid_bin");
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('-') {
            return Err("usage_invalid_bin");
        }
        // When explicitly configured, fail closed WITHOUT falling back to default
        // `curator-runtime` or `~/.local/bin/curator-runtime` (`HS-ACP-012`).
        if trimmed.contains('/') {
            let p = Path::new(trimmed);
            let resolved = if p.is_absolute() {
                p.to_path_buf()
            } else if let Some(base) = cwd {
                base.join(p)
            } else {
                p.to_path_buf()
            };
            if is_executable_file(&resolved) {
                return Ok(resolved);
            }
            return Err("runtime_binary_not_found");
        }
        return which_executable_in_path(trimmed, path_var).ok_or("runtime_binary_not_found");
    }

    if let Some(found) = which_executable_in_path("curator-runtime", path_var) {
        return Ok(found);
    }
    if let Some(home) = home_dir.filter(|h| h.is_absolute()) {
        let local = home.join(".local").join("bin").join("curator-runtime");
        if is_executable_file(&local) {
            return Ok(local);
        }
    }
    Err("runtime_binary_not_found")
}

pub fn resolve_curator_runtime_bin() -> std::result::Result<PathBuf, &'static str> {
    let env_override = match std::env::var(CURATOR_RUNTIME_BIN_ENV) {
        Ok(v) => Some(Ok(v)),
        Err(std::env::VarError::NotPresent) => None,
        Err(err) => Some(Err(err)),
    };
    let path_var = std::env::var_os("PATH");
    let home_dir = std::env::var_os("HOME").map(PathBuf::from);
    let cwd = std::env::current_dir().ok();
    resolve_bin_with(env_override, path_var.as_deref(), home_dir.as_deref(), cwd.as_deref())
}

fn sanitize_field(raw: &str) -> String {
    let clean = sanitize_terminal_text(raw, true);
    truncate_utf8_bytes(clean.trim(), MAX_USAGE_FIELD_BYTES).to_owned()
}

fn optional_string_field(obj: &serde_json::Map<String, Value>, key: &str) -> std::result::Result<String, &'static str> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) => Ok(sanitize_field(s)),
        Some(_) => Err("usage_invalid_schema"),
    }
}

fn optional_finite_f64(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    clamp_pct: bool,
) -> std::result::Result<Option<f64>, &'static str> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            let v = n.as_f64().ok_or("usage_invalid_schema")?;
            if !v.is_finite() {
                return Err("usage_invalid_schema");
            }
            if clamp_pct {
                Ok(Some(v.clamp(0.0, 100.0)))
            } else {
                Ok(Some(v))
            }
        }
        Some(_) => Err("usage_invalid_schema"),
    }
}

fn optional_u64_field(
    obj: &serde_json::Map<String, Value>,
    key: &str,
) -> std::result::Result<Option<u64>, &'static str> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n.as_u64().map(Some).ok_or("usage_invalid_schema"),
        Some(_) => Err("usage_invalid_schema"),
    }
}

fn optional_bool_field(
    obj: &serde_json::Map<String, Value>,
    key: &str,
) -> std::result::Result<bool, &'static str> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err("usage_invalid_schema"),
    }
}

/// Strictly parses `curator-runtime-usage/v1` JSON (`HS-ACP-012`):
/// rejects duplicate keys, non-object roots, wrong schemas, malformed field
/// types, oversized arrays (`> 32` providers or `> 32` windows), and non-finite
/// floats; clamps ONLY finite percentages to `0.0..=100.0`; sanitizes every
/// string field for safe single-line terminal rendering.
pub fn parse_runtime_usage_json(raw: &[u8]) -> std::result::Result<RuntimeUsageReport, &'static str> {
    if raw.len() > MAX_USAGE_STDOUT_BYTES {
        return Err("usage_output_too_large");
    }
    reject_duplicate_json_keys(raw).map_err(|_| "usage_invalid_json")?;
    let root: Value = serde_json::from_slice(raw).map_err(|_| "usage_invalid_json")?;
    let obj = root.as_object().ok_or("usage_invalid_schema")?;
    if obj.get("schema").and_then(Value::as_str) != Some(RUNTIME_USAGE_SCHEMA) {
        return Err("usage_invalid_schema");
    }
    let partial = optional_bool_field(obj, "partial")?;
    let truncated = optional_bool_field(obj, "truncated")?;
    let providers_arr = obj
        .get("providers")
        .and_then(Value::as_array)
        .ok_or("usage_invalid_schema")?;
    if providers_arr.len() > MAX_USAGE_PROVIDERS {
        return Err("usage_invalid_schema");
    }

    let mut providers = Vec::with_capacity(providers_arr.len());
    for p_val in providers_arr {
        let p_obj = p_val.as_object().ok_or("usage_invalid_schema")?;
        let id = optional_string_field(p_obj, "id")?;
        if id.is_empty() {
            return Err("usage_invalid_schema");
        }
        let vendor = optional_string_field(p_obj, "vendor")?;
        let harness = optional_string_field(p_obj, "harness")?;
        let plan = optional_string_field(p_obj, "plan")?;
        let status = optional_string_field(p_obj, "status")?;
        if status.is_empty() {
            return Err("usage_invalid_schema");
        }
        let stale = optional_bool_field(p_obj, "stale")?;
        let error_code = optional_string_field(p_obj, "error_code")?;

        let w_arr = p_obj
            .get("windows")
            .and_then(Value::as_array)
            .ok_or("usage_invalid_schema")?;
        if w_arr.len() > MAX_USAGE_WINDOWS_PER_PROVIDER {
            return Err("usage_invalid_schema");
        }
        let mut windows = Vec::with_capacity(w_arr.len());
        for w_item in w_arr {
            let w_obj = w_item.as_object().ok_or("usage_invalid_schema")?;
            let wid = optional_string_field(w_obj, "id")?;
            let label = optional_string_field(w_obj, "label")?;
            let pool = optional_string_field(w_obj, "pool")?;
            let window_label = optional_string_field(w_obj, "window_label")?;
            let kind = optional_string_field(w_obj, "kind")?;
            let window_minutes = optional_u64_field(w_obj, "window_minutes")?;
            let used_pct = optional_finite_f64(w_obj, "used_pct", true)?;
            let remaining_pct = optional_finite_f64(w_obj, "remaining_pct", true)?;
            let reset_at = optional_string_field(w_obj, "reset_at")?;
            windows.push(RuntimeUsageWindow {
                id: wid,
                label,
                pool,
                window_label,
                kind,
                window_minutes,
                used_pct,
                remaining_pct,
                reset_at,
            });
        }

        let credits = match p_obj.get("credits") {
            None | Some(Value::Null) => None,
            Some(cv) => {
                let c_obj = cv.as_object().ok_or("usage_invalid_schema")?;
                let balance = optional_finite_f64(c_obj, "balance", false)?;
                let unit = optional_string_field(c_obj, "unit")?;
                let unlimited = optional_bool_field(c_obj, "unlimited")?;
                Some(RuntimeUsageCredits {
                    balance,
                    unit,
                    unlimited,
                })
            }
        };

        providers.push(RuntimeUsageProvider {
            id,
            vendor,
            harness,
            plan,
            status,
            stale,
            error_code,
            windows,
            credits,
        });
    }

    Ok(RuntimeUsageReport {
        partial,
        truncated,
        providers,
    })
}

fn format_window_name(w: &RuntimeUsageWindow) -> String {
    if !w.window_label.is_empty() {
        return w.window_label.clone();
    }
    if let Some(mins) = w.window_minutes {
        let dur = if mins >= 1440 && mins.is_multiple_of(1440) {
            format!("{}d", mins / 1440)
        } else if mins >= 60 && mins.is_multiple_of(60) {
            format!("{}h", mins / 60)
        } else {
            format!("{mins}m")
        };
        if !w.kind.is_empty() {
            return format!("{} ({dur})", w.kind);
        }
        return dur;
    }
    if !w.kind.is_empty() {
        return w.kind.clone();
    }
    if !w.label.is_empty() {
        return w.label.clone();
    }
    if !w.id.is_empty() {
        return w.id.clone();
    }
    "window".to_owned()
}

fn format_pct(v: f64) -> String {
    let rounded = v.round();
    if (v - rounded).abs() < 0.05 {
        format!("{:.0}%", rounded.clamp(0.0, 100.0))
    } else {
        format!("{:.1}%", v.clamp(0.0, 100.0))
    }
}

fn format_single_window(w: &RuntimeUsageWindow) -> String {
    let name = format_window_name(w);
    let pct_str = match (w.remaining_pct, w.used_pct) {
        (Some(rem), _) => format!("{} left", format_pct(rem)),
        (None, Some(used)) => format!("{} used", format_pct(used)),
        (None, None) => "n/a".to_owned(),
    };
    if w.reset_at.is_empty() {
        format!("{name}: {pct_str}")
    } else {
        format!("{name}: {pct_str} (resets {})", w.reset_at)
    }
}

/// Formats parsed `curator-runtime-usage/v1` quotas into calm, bounded lines
/// suitable for the `/usage` transcript panel (`HS-ACP-012`).
pub fn format_runtime_usage_lines(report: &RuntimeUsageReport, ascii: bool) -> Vec<String> {
    let sep = if ascii { " | " } else { " · " };
    let mut flags = Vec::new();
    if report.partial {
        flags.push("partial");
    }
    if report.truncated {
        flags.push("truncated");
    }
    let header_suffix = if flags.is_empty() {
        "live".to_owned()
    } else {
        format!("live, {}", flags.join(", "))
    };
    let mut lines = vec![format!("  quota (curator-runtime{sep}{header_suffix}):")];

    let mut other_parts: Vec<String> = Vec::new();
    let mut showed_ok = false;

    for prov in &report.providers {
        if prov.status == "ok" {
            showed_ok = true;
            let mut tags = Vec::new();
            if !prov.plan.is_empty() {
                tags.push(prov.plan.clone());
            }
            if prov.stale {
                tags.push("stale".to_owned());
            }
            let title = if tags.is_empty() {
                prov.id.clone()
            } else {
                format!("{} ({})", prov.id, tags.join(", "))
            };
            let credits_suffix = match &prov.credits {
                Some(c) if c.unlimited => format!("{sep}credits: unlimited"),
                Some(c) => match c.balance {
                    Some(bal) if !c.unit.is_empty() && c.unit != "credits" => {
                        format!("{sep}credits: {bal:.2} {}", c.unit)
                    }
                    Some(bal) => format!("{sep}credits: {bal:.2}"),
                    None => String::new(),
                },
                None => String::new(),
            };
            if prov.windows.is_empty() {
                lines.push(format!("    {title}: ok{credits_suffix}"));
                continue;
            }
            // Group windows by `pool` preserving first-seen pool order.
            let mut pool_order: Vec<String> = Vec::new();
            let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for w in &prov.windows {
                match grouped.entry(w.pool.clone()) {
                    std::collections::btree_map::Entry::Vacant(v) => {
                        pool_order.push(w.pool.clone());
                        v.insert(vec![format_single_window(w)]);
                    }
                    std::collections::btree_map::Entry::Occupied(mut o) => {
                        o.get_mut().push(format_single_window(w));
                    }
                }
            }
            if pool_order.len() == 1 && pool_order[0].is_empty() {
                let joined = grouped
                    .get("")
                    .map(|v| v.join(sep))
                    .unwrap_or_default();
                lines.push(format!("    {title}: {joined}{credits_suffix}"));
            } else {
                lines.push(format!("    {title}:{credits_suffix}"));
                for pool in pool_order {
                    if let Some(items) = grouped.get(&pool) {
                        if pool.is_empty() {
                            lines.push(format!("      {}", items.join(sep)));
                        } else {
                            lines.push(format!("      {pool}{sep}{}", items.join(sep)));
                        }
                    }
                }
            }
        } else {
            let reason = if prov.error_code.is_empty() {
                prov.status.clone()
            } else {
                format!("{}: {}", prov.status, prov.error_code)
            };
            other_parts.push(format!("{} ({reason})", prov.id));
        }
    }

    if !showed_ok {
        lines.push("    no authenticated provider quotas available".to_owned());
    }
    if !other_parts.is_empty() {
        lines.push(format!("    other: {}", other_parts.join(sep)));
    }
    lines
}

fn process_group_alive(pgid: Pid) -> bool {
    match killpg(pgid, None) {
        Ok(()) => true,
        Err(Errno::ESRCH) => false,
        // `EPERM` or any indeterminate error fails conservative ("still alive").
        Err(_) => true,
    }
}

async fn join_or_abort<T>(task: &mut Option<JoinHandle<T>>, abs_deadline: Instant) -> bool {
    let Some(mut handle) = task.take() else {
        return true;
    };
    let wait_deadline = abs_deadline
        .checked_sub(ABORT_JOIN_RESERVE)
        .unwrap_or(abs_deadline);
    let rem = wait_deadline.saturating_duration_since(Instant::now());
    if !rem.is_zero() {
        match tokio::time::timeout(rem, &mut handle).await {
            Ok(Ok(_)) => return true,
            Ok(Err(_)) => return false,
            Err(_) => {}
        }
    }
    handle.abort();
    let abort_rem = abs_deadline.saturating_duration_since(Instant::now());
    if !abort_rem.is_zero() {
        let _ = tokio::time::timeout(abort_rem, handle).await;
    }
    false
}

/// Explicitly terminates and reaps the process group independently of direct
/// child exit (`HS-ACP-012`), escalating to `SIGKILL` whenever `killpg(pgid, 0)`
/// reports surviving descendants, joining both drainers concurrently inside
/// reserved budget before `abs_deadline`, and returning `true` ONLY when direct
/// child reap, process-group extinction (`ESRCH`), and both drainer joins are
/// confirmed cleanly (`Ok(Ok(_))`).
async fn teardown_usage_process_group(
    child: &mut tokio::process::Child,
    child_reaped: &mut bool,
    pgid: Option<Pid>,
    stdout_task: &mut Option<JoinHandle<std::result::Result<Vec<u8>, &'static str>>>,
    stderr_task: &mut Option<JoinHandle<()>>,
    abs_deadline: Instant,
) -> bool {
    let kill_deadline = abs_deadline
        .checked_sub(DRAINER_JOIN_RESERVE)
        .unwrap_or(abs_deadline);
    if let Some(pg) = pgid {
        let _ = killpg(pg, Signal::SIGTERM);
    } else if !*child_reaped {
        let _ = child.start_kill();
    }

    let term_deadline = (Instant::now() + SIGTERM_GRACE).min(kill_deadline);
    loop {
        if !*child_reaped
            && let Ok(Some(_)) = child.try_wait()
        {
            *child_reaped = true;
        }
        let group_extinct = pgid.is_none_or(|pg| !process_group_alive(pg));
        if *child_reaped && group_extinct {
            break;
        }
        if Instant::now() >= term_deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Independently check group extinction: even if direct leader exited on
    // `SIGTERM`, a surviving pipe-holding descendant triggers `SIGKILL`!
    let need_kill = !*child_reaped || pgid.is_some_and(process_group_alive);
    if need_kill {
        if let Some(pg) = pgid {
            let _ = killpg(pg, Signal::SIGKILL);
        }
        if !*child_reaped {
            let _ = child.start_kill();
        }
        loop {
            if !*child_reaped
                && let Ok(Some(_)) = child.try_wait()
            {
                *child_reaped = true;
            }
            let group_extinct = pgid.is_none_or(|pg| !process_group_alive(pg));
            if *child_reaped && group_extinct {
                break;
            }
            if Instant::now() >= kill_deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    let (stdout_joined, stderr_joined) = tokio::join!(
        join_or_abort(stdout_task, abs_deadline),
        join_or_abort(stderr_task, abs_deadline),
    );
    if !*child_reaped
        && let Ok(Some(_)) = child.try_wait()
    {
        *child_reaped = true;
    }
    let group_extinct = pgid.is_none_or(|pg| !process_group_alive(pg));
    *child_reaped && group_extinct && stdout_joined && stderr_joined
}

/// Group-owning RAII guard transferred through the spawn `oneshot` channel
/// (`HS-ACP-012` R3 P1-5). Any abandoned handoff (simultaneous `tx.send` +
/// cancel/timeout or external future drop) deterministically `SIGKILL`s the
/// entire process group `pgid` on `Drop` unless disarmed via `into_parts`.
struct OwnedUsageGroup {
    child: Option<tokio::process::Child>,
    pgid: Option<Pid>,
}

impl OwnedUsageGroup {
    fn new(child: tokio::process::Child) -> Self {
        let pgid = child
            .id()
            .and_then(|raw| i32::try_from(raw).ok())
            .filter(|&p| p > 0)
            .map(Pid::from_raw);
        Self {
            child: Some(child),
            pgid,
        }
    }

    fn into_parts(mut self) -> Option<(tokio::process::Child, Option<Pid>)> {
        let pgid = self.pgid.take();
        self.child.take().map(|child| (child, pgid))
    }

    fn reap_blocking(mut self) {
        if let Some(pg) = self.pgid.take() {
            let _ = killpg(pg, Signal::SIGKILL);
        }
        if let Some(mut orphan) = self.child.take() {
            let _ = orphan.start_kill();
            for _ in 0..50 {
                if matches!(orphan.try_wait(), Ok(Some(_))) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

impl Drop for OwnedUsageGroup {
    fn drop(&mut self) {
        if let Some(pg) = self.pgid.take() {
            let _ = killpg(pg, Signal::SIGKILL);
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
            let _ = child.try_wait();
        }
    }
}

/// Closes the spawn `oneshot` receiver and deterministically tears down any
/// `OwnedUsageGroup` that was sent concurrently with cancel/timeout (`P1-5`).
async fn drain_abandoned_spawn_rx(
    rx: &mut oneshot::Receiver<std::result::Result<OwnedUsageGroup, &'static str>>,
    abs_deadline: Instant,
) -> bool {
    rx.close();
    match rx.try_recv() {
        Ok(Ok(group)) => {
            if let Some((mut child, pgid)) = group.into_parts() {
                let mut reaped = false;
                let mut no_out = None;
                let mut no_err = None;
                return teardown_usage_process_group(
                    &mut child,
                    &mut reaped,
                    pgid,
                    &mut no_out,
                    &mut no_err,
                    abs_deadline,
                )
                .await;
            }
            true
        }
        Ok(Err(_)) => true,
        Err(_) => false,
    }
}

/// Resolves and spawns the usage child inside a detached OS thread so hung
/// filesystems or slow `execve` can NEVER hold Tokio runtime shutdown
/// indefinitely (`HS-ACP-012`). Transfers an `OwnedUsageGroup` RAII guard
/// through the `oneshot` channel so simultaneous `tx.send` + cancellation/
/// timeout NEVER loses process-group ownership or leaks descendants (`P1-5`).
async fn resolve_and_spawn_bounded<F>(
    resolver: F,
    cancel_rx: &mut watch::Receiver<bool>,
    run_deadline: Instant,
    abs_deadline: Instant,
) -> std::result::Result<(tokio::process::Child, Option<Pid>), RuntimeUsageOutcome>
where
    F: FnOnce() -> std::result::Result<PathBuf, &'static str> + Send + 'static,
{
    if *cancel_rx.borrow() {
        return Err(RuntimeUsageOutcome::Cancelled {
            cleanup_resolved: true,
        });
    }
    if Instant::now() >= run_deadline {
        return Err(RuntimeUsageOutcome::Unavailable {
            code: "usage_timeout",
            cleanup_resolved: true,
        });
    }

    let rt_handle = tokio::runtime::Handle::current();
    let (tx, mut rx) = oneshot::channel::<std::result::Result<OwnedUsageGroup, &'static str>>();
    let spawn_thread = std::thread::Builder::new()
        .name("usage-spawn".to_owned())
        .spawn(move || {
            let bin = match resolver() {
                Ok(p) => p,
                Err(code) => {
                    let _ = tx.send(Err(code));
                    return;
                }
            };
            if tx.is_closed() {
                return;
            }
            let _guard = rt_handle.enter();
            let mut cmd = Command::new(&bin);
            cmd.args(["usage", "--json", "--timeout", "12s"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            // Safe stdlib `CommandExt::process_group(0)` — zero `unsafe`.
            cmd.process_group(0);
            let child = match cmd.spawn() {
                Ok(c) => c,
                Err(_) => {
                    let _ = tx.send(Err("usage_exec_failed"));
                    return;
                }
            };
            let group = OwnedUsageGroup::new(child);
            if let Err(Ok(orphan_group)) = tx.send(Ok(group)) {
                orphan_group.reap_blocking();
            }
        });
    if spawn_thread.is_err() {
        return Err(RuntimeUsageOutcome::Unavailable {
            code: "usage_exec_failed",
            cleanup_resolved: true,
        });
    }

    loop {
        if *cancel_rx.borrow() {
            let teardown_deadline =
                (Instant::now() + RUNTIME_USAGE_TEARDOWN_BUDGET).min(abs_deadline);
            let clean = drain_abandoned_spawn_rx(&mut rx, teardown_deadline).await;
            return Err(RuntimeUsageOutcome::Cancelled {
                cleanup_resolved: clean,
            });
        }
        tokio::select! {
            res = &mut rx => {
                return match res {
                    Ok(Ok(group)) => match group.into_parts() {
                        Some(parts) => Ok(parts),
                        None => Err(RuntimeUsageOutcome::Unavailable {
                            code: "usage_exec_failed",
                            cleanup_resolved: true,
                        }),
                    },
                    Ok(Err(code)) => Err(RuntimeUsageOutcome::Unavailable {
                        code,
                        cleanup_resolved: true,
                    }),
                    Err(_) => Err(RuntimeUsageOutcome::Unavailable {
                        code: "usage_exec_failed",
                        cleanup_resolved: true,
                    }),
                };
            }
            () = tokio::time::sleep_until(run_deadline) => {
                let clean = drain_abandoned_spawn_rx(&mut rx, abs_deadline).await;
                return Err(RuntimeUsageOutcome::Unavailable {
                    code: "usage_timeout",
                    cleanup_resolved: clean,
                });
            }
            changed = cancel_rx.changed() => {
                if changed.is_err() || *cancel_rx.borrow() {
                    let teardown_deadline =
                        (Instant::now() + RUNTIME_USAGE_TEARDOWN_BUDGET).min(abs_deadline);
                    let clean = drain_abandoned_spawn_rx(&mut rx, teardown_deadline).await;
                    return Err(RuntimeUsageOutcome::Cancelled {
                        cleanup_resolved: clean,
                    });
                }
            }
        }
    }
}

async fn run_usage_fetch_loop(
    mut child: tokio::process::Child,
    pgid: Option<Pid>,
    mut stdout_task: Option<JoinHandle<std::result::Result<Vec<u8>, &'static str>>>,
    mut stderr_task: Option<JoinHandle<()>>,
    mut cancel_rx: watch::Receiver<bool>,
    run_deadline: Instant,
    abs_deadline: Instant,
) -> RuntimeUsageOutcome {
    let mut child_reaped = false;
    let mut exit_status: Option<std::process::ExitStatus> = None;
    let mut stdout_res: Option<std::result::Result<Vec<u8>, &'static str>> = None;
    // Track stdout drainer join verdict independently of handle ownership so an
    // aborted/panicked `stdout_task` can NEVER be reported as `cleanup_resolved: true`
    // after `stdout_task` is cleared to `None` (`HS-ACP-012` R3 P2-2).
    let mut stdout_join_ok = true;

    enum LoopStop {
        Complete,
        Cancelled,
        Failed(&'static str),
    }

    let stop_reason = loop {
        if *cancel_rx.borrow() {
            break LoopStop::Cancelled;
        }
        if exit_status.is_some() && stdout_res.is_some() {
            break LoopStop::Complete;
        }
        tokio::select! {
            () = tokio::time::sleep_until(run_deadline) => {
                break LoopStop::Failed("usage_timeout");
            }
            changed = cancel_rx.changed() => {
                if changed.is_err() || *cancel_rx.borrow() {
                    break LoopStop::Cancelled;
                }
            }
            status = child.wait(), if !child_reaped => {
                match status {
                    Ok(st) => {
                        child_reaped = true;
                        exit_status = Some(st);
                    }
                    Err(_) => break LoopStop::Failed("usage_exec_failed"),
                }
            }
            out_join = async {
                match stdout_task.as_mut() {
                    Some(h) => h.await,
                    None => std::future::pending().await,
                }
            }, if stdout_task.is_some() => {
                stdout_task = None;
                match out_join {
                    Ok(Ok(bytes)) => stdout_res = Some(Ok(bytes)),
                    Ok(Err(code)) => break LoopStop::Failed(code),
                    Err(_) => {
                        stdout_join_ok = false;
                        break LoopStop::Failed("usage_exec_failed");
                    }
                }
            }
        }
    };

    match stop_reason {
        LoopStop::Cancelled => {
            let teardown_deadline =
                (Instant::now() + RUNTIME_USAGE_TEARDOWN_BUDGET).min(abs_deadline);
            let clean = teardown_usage_process_group(
                &mut child,
                &mut child_reaped,
                pgid,
                &mut stdout_task,
                &mut stderr_task,
                teardown_deadline,
            )
            .await
                && stdout_join_ok;
            return RuntimeUsageOutcome::Cancelled {
                cleanup_resolved: clean,
            };
        }
        LoopStop::Failed(code) => {
            let clean = teardown_usage_process_group(
                &mut child,
                &mut child_reaped,
                pgid,
                &mut stdout_task,
                &mut stderr_task,
                abs_deadline,
            )
            .await
                && stdout_join_ok;
            return RuntimeUsageOutcome::Unavailable {
                code,
                cleanup_resolved: clean,
            };
        }
        LoopStop::Complete => {}
    }

    // Even after direct leader exit + stdout EOF, require confirmed reap,
    // process-group extinction (`ESRCH`), and clean drainer joins before
    // admitting `Live` (`HS-ACP-012`); unresolved cleanup fails closed!
    let cleanup_ok = if pgid.is_some_and(process_group_alive) {
        teardown_usage_process_group(
            &mut child,
            &mut child_reaped,
            pgid,
            &mut stdout_task,
            &mut stderr_task,
            abs_deadline,
        )
        .await
            && stdout_join_ok
    } else {
        let stderr_ok = join_or_abort(&mut stderr_task, abs_deadline).await;
        child_reaped
            && stdout_join_ok
            && stderr_ok
            && pgid.is_none_or(|pg| !process_group_alive(pg))
    };
    if !cleanup_ok {
        return RuntimeUsageOutcome::Unavailable {
            code: "usage_cleanup_unresolved",
            cleanup_resolved: false,
        };
    }

    let Some(status) = exit_status else {
        return RuntimeUsageOutcome::Unavailable {
            code: "usage_exec_failed",
            cleanup_resolved: true,
        };
    };
    if !status.success() {
        return RuntimeUsageOutcome::Unavailable {
            code: "usage_exec_failed",
            cleanup_resolved: true,
        };
    }
    let Some(Ok(raw)) = stdout_res else {
        return RuntimeUsageOutcome::Unavailable {
            code: "usage_exec_failed",
            cleanup_resolved: true,
        };
    };
    match parse_runtime_usage_json(&raw) {
        Ok(report) => RuntimeUsageOutcome::Live(report),
        Err(code) => RuntimeUsageOutcome::Unavailable {
            code,
            cleanup_resolved: true,
        },
    }
}

async fn fetch_runtime_usage_with_resolver<F>(
    resolver: F,
    mut cancel_rx: watch::Receiver<bool>,
    run_deadline: Instant,
    abs_deadline: Instant,
) -> RuntimeUsageOutcome
where
    F: FnOnce() -> std::result::Result<PathBuf, &'static str> + Send + 'static,
{
    let (mut child, pgid) = match resolve_and_spawn_bounded(
        resolver,
        &mut cancel_rx,
        run_deadline,
        abs_deadline,
    )
    .await
    {
        Ok(parts) => parts,
        Err(outcome) => return outcome,
    };
    let Some(mut stdout) = child.stdout.take() else {
        let mut reaped = false;
        let mut no_out = None;
        let mut no_err = None;
        let clean = teardown_usage_process_group(
            &mut child,
            &mut reaped,
            pgid,
            &mut no_out,
            &mut no_err,
            abs_deadline,
        )
        .await;
        return RuntimeUsageOutcome::Unavailable {
            code: "usage_exec_failed",
            cleanup_resolved: clean,
        };
    };
    let Some(mut stderr) = child.stderr.take() else {
        let mut reaped = false;
        let mut no_out = None;
        let mut no_err = None;
        let clean = teardown_usage_process_group(
            &mut child,
            &mut reaped,
            pgid,
            &mut no_out,
            &mut no_err,
            abs_deadline,
        )
        .await;
        return RuntimeUsageOutcome::Unavailable {
            code: "usage_exec_failed",
            cleanup_resolved: clean,
        };
    };

    let stdout_task: Option<JoinHandle<std::result::Result<Vec<u8>, &'static str>>> =
        Some(tokio::spawn(async move {
            let mut out = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match stdout.read(&mut buf).await {
                    Ok(0) => return Ok(out),
                    Ok(n) => {
                        if out.len().saturating_add(n) > MAX_USAGE_STDOUT_BYTES {
                            return Err("usage_output_too_large");
                        }
                        out.extend_from_slice(&buf[..n]);
                    }
                    Err(_) => return Err("usage_exec_failed"),
                }
            }
        }));
    let stderr_task: Option<JoinHandle<()>> = Some(tokio::spawn(async move {
        let mut buf = [0u8; MAX_USAGE_STDERR_BYTES];
        while let Ok(n) = stderr.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    }));

    run_usage_fetch_loop(
        child,
        pgid,
        stdout_task,
        stderr_task,
        cancel_rx,
        run_deadline,
        abs_deadline,
    )
    .await
}

/// Executes `curator-runtime usage --json --timeout 12s` asynchronously under
/// full process-group custody and ONE hard `15s` absolute deadline established
/// at fetch entry (covering detached bounded resolution/spawn, active run, and
/// group teardown; `HS-ACP-012`).
pub async fn fetch_runtime_usage(cancel_rx: watch::Receiver<bool>) -> RuntimeUsageOutcome {
    let start = Instant::now();
    let run_deadline = start + RUNTIME_USAGE_RUN_BUDGET;
    let abs_deadline = start + RUNTIME_USAGE_TOTAL_DEADLINE;
    fetch_runtime_usage_with_resolver(
        resolve_curator_runtime_bin,
        cancel_rx,
        run_deadline,
        abs_deadline,
    )
    .await
}

#[cfg(test)]
async fn fetch_runtime_usage_with_budgets(
    bin: &Path,
    cancel_rx: watch::Receiver<bool>,
    run_budget: Duration,
    total_deadline: Duration,
) -> RuntimeUsageOutcome {
    let start = Instant::now();
    let owned = bin.to_path_buf();
    fetch_runtime_usage_with_resolver(
        move || Ok(owned),
        cancel_rx,
        start + run_budget,
        start + total_deadline,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const REAL_CAPTURED_USAGE_JSON: &str = r#"{
        "protocol":"runtime-provider/v1",
        "provider":"curator-runtime",
        "schema":"curator-runtime-usage/v1",
        "generated_at":"2026-12-28T20:49:42.872148Z",
        "timeout_ms":15000,
        "partial":true,
        "truncated":false,
        "providers":[
            {
                "id":"agy",
                "origin":"builtin",
                "vendor":"google",
                "harness":"antigravity",
                "runtime":"agy",
                "account":"runtime-agy",
                "status":"ok",
                "authenticated":"yes",
                "source":"agy-print-usage",
                "stale":false,
                "windows":[
                    {"id":"3p-5h","label":"Five Hour Limit Remaining","pool":"Claude and GPT models","window_minutes":300,"window_label":"5h","used_pct":0,"remaining_pct":100},
                    {"id":"3p-weekly","label":"Weekly Limit Remaining","pool":"Claude and GPT models","window_minutes":10080,"window_label":"weekly","used_pct":0,"remaining_pct":100},
                    {"id":"gemini-5h","label":"Five Hour Limit Remaining","pool":"Gemini Models","window_minutes":300,"window_label":"5h","used_pct":6.729495525360107,"remaining_pct":93.27050447463989,"reset_at":"2026-12-29T00:42:15Z"},
                    {"id":"gemini-weekly","label":"Weekly Limit Remaining","pool":"Gemini Models","window_minutes":10080,"window_label":"weekly","used_pct":44.356769323349,"remaining_pct":55.643230676651,"reset_at":"2027-01-02T21:51:19Z"}
                ]
            },
            {
                "id":"claude",
                "status":"unauthenticated",
                "stale":false,
                "windows":[],
                "error_code":"subscription_missing"
            },
            {
                "id":"codex",
                "status":"ok",
                "plan":"pro",
                "stale":false,
                "windows":[
                    {"id":"codex","kind":"primary","window_minutes":10080,"used_pct":9,"remaining_pct":91,"reset_at":"2027-01-04T00:13:37Z"}
                ],
                "credits":{"balance":47830.19768525,"unit":"credits","unlimited":false}
            },
            {
                "id":"muse",
                "status":"unavailable",
                "stale":false,
                "windows":[],
                "error_code":"binary_not_found"
            }
        ]
    }"#;

    fn write_exec_script(dir: &Path, name: &str, body: &str) -> std::io::Result<PathBuf> {
        let p = dir.join(name);
        std::fs::write(&p, body)?;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755))?;
        Ok(p)
    }

    #[test]
    fn parses_real_captured_usage_sanitizes_and_rejects_malformed() -> std::io::Result<()> {
        let report = parse_runtime_usage_json(REAL_CAPTURED_USAGE_JSON.as_bytes())
            .map_err(std::io::Error::other)?;
        assert!(report.partial);
        assert_eq!(report.providers.len(), 4);
        assert_eq!(report.providers[0].windows.len(), 4);

        let lines = format_runtime_usage_lines(&report, false).join("\n");
        assert!(lines.contains("agy:"));
        assert!(lines.contains("Claude and GPT models"));
        assert!(lines.contains("Gemini Models"));
        assert!(lines.contains("93.3% left"));
        assert!(lines.contains("55.6% left"));
        assert!(lines.contains("codex (pro):"));
        assert!(lines.contains("primary (7d): 91% left"));
        assert!(lines.contains("credits: 47830.20"));
        assert!(lines.contains("claude (unauthenticated: subscription_missing)"));
        assert!(lines.contains("muse (unavailable: binary_not_found)"));

        // Duplicate JSON keys rejected BEFORE decoding!
        let dup = r#"{"schema":"curator-runtime-usage/v1","schema":"curator-runtime-usage/v1","providers":[]}"#;
        assert_eq!(parse_runtime_usage_json(dup.as_bytes()), Err("usage_invalid_json"));

        // Wrong schema, non-array providers, AND missing/null provider `windows` rejected!
        assert_eq!(
            parse_runtime_usage_json(br#"{"schema":"wrong/v1","providers":[]}"#),
            Err("usage_invalid_schema")
        );
        assert_eq!(
            parse_runtime_usage_json(br#"{"schema":"curator-runtime-usage/v1","providers":{}}"#),
            Err("usage_invalid_schema")
        );
        assert_eq!(
            parse_runtime_usage_json(
                br#"{"schema":"curator-runtime-usage/v1","providers":[{"id":"p","status":"ok"}]}"#
            ),
            Err("usage_invalid_schema")
        );
        assert_eq!(
            parse_runtime_usage_json(
                br#"{"schema":"curator-runtime-usage/v1","providers":[{"id":"p","status":"ok","windows":null}]}"#
            ),
            Err("usage_invalid_schema")
        );

        // Non-finite numbers rejected (invalid JSON in RFC 8259 or overflow to inf)!
        const HUGE_NUM: &str = r#"{"schema":"curator-runtime-usage/v1","providers":[{"id":"p","status":"ok","windows":[{"remaining_pct":1e500}]}]}"#;
        assert!(parse_runtime_usage_json(HUGE_NUM.as_bytes()).is_err());

        // Finite out-of-range percentages clamped cleanly to 0..=100, and hostile ANSI/OSC/bidi stripped!
        let hostile = r#"{"schema":"curator-runtime-usage/v1","providers":[{"id":"a\u001b[31m\u001b]52;c;YQ==\u0007\u202e","status":"ok","windows":[{"pool":"P\u001b[2J","window_label":"5h","remaining_pct":142.5,"used_pct":-9.0,"reset_at":"2026\u001b[0m"}]}]}"#;
        let parsed = parse_runtime_usage_json(hostile.as_bytes())
            .map_err(std::io::Error::other)?;
        assert_eq!(parsed.providers[0].windows[0].remaining_pct, Some(100.0));
        assert_eq!(parsed.providers[0].windows[0].used_pct, Some(0.0));
        let rendered = format_runtime_usage_lines(&parsed, false).join("\n");
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\x07'));
        assert!(!rendered.contains('\u{202e}'));
        Ok(())
    }

    #[test]
    fn explicit_bin_override_fails_closed_without_path_fallback() -> std::io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let fake_home = tmp.path().join("home");
        let local_bin = fake_home.join(".local").join("bin");
        std::fs::create_dir_all(&local_bin)?;
        let _default_bin = write_exec_script(&local_bin, "curator-runtime", "#!/bin/sh\nexit 0\n")?;

        // Without override -> finds `$HOME/.local/bin/curator-runtime`.
        let found = resolve_bin_with(None, None, Some(&fake_home), Some(tmp.path()));
        assert!(found.is_ok(), "default home fallback should work when env unset");

        // With invalid override -> MUST fail closed (never falling back to default!).
        assert_eq!(
            resolve_bin_with(Some(Ok("--evil".to_owned())), None, Some(&fake_home), Some(tmp.path())),
            Err("usage_invalid_bin")
        );
        assert_eq!(
            resolve_bin_with(Some(Ok("bad\nbin".to_owned())), None, Some(&fake_home), Some(tmp.path())),
            Err("usage_invalid_bin")
        );
        assert_eq!(
            resolve_bin_with(
                Some(Ok(tmp.path().join("missing-bin").display().to_string())),
                None,
                Some(&fake_home),
                Some(tmp.path()),
            ),
            Err("runtime_binary_not_found")
        );
        Ok(())
    }

    #[tokio::test]
    async fn enforces_stdout_cap_group_extinction_on_sigterm_ignoring_grandchild_and_detach_cancel()
    -> std::io::Result<()> {
        let tmp = tempfile::tempdir()?;

        // 1. Oversized stdout (> 256 KiB) triggers immediate kill & `usage_output_too_large`!
        let big_bin = write_exec_script(
            tmp.path(),
            "big-runtime",
            "#!/bin/sh\ndd if=/dev/zero bs=4096 count=80 2>/dev/null | tr '\\0' 'a'\n",
        )?;
        let (_tx1, rx1) = watch::channel(false);
        let res_big = fetch_runtime_usage_with_budgets(
            &big_bin,
            rx1,
            Duration::from_secs(5),
            Duration::from_secs(7),
        )
        .await;
        assert_eq!(
            res_big,
            RuntimeUsageOutcome::Unavailable {
                code: "usage_output_too_large",
                cleanup_resolved: true,
            }
        );

        // 2a. Leader exits on SIGTERM while a pipe-holding grandchild ignores SIGTERM:
        //     wait deterministically for `grandchild.pid` before cancelling so
        //     CPU load never races shell startup, then prove independent
        //     `killpg(pgid, 0)` escalates to `SIGKILL` and extinguishes `gpid`!
        let pid_file = tmp.path().join("grandchild.pid");
        let pid_tmp = tmp.path().join("grandchild.pid.tmp");
        let trap_bin = write_exec_script(
            tmp.path(),
            "trap-runtime",
            &format!(
                "#!/bin/sh\n(trap '' TERM; exec sleep 60) &\necho $! > '{}' && mv '{}' '{}'\ntrap 'exit 0' TERM\nsleep 60\n",
                pid_tmp.display(),
                pid_tmp.display(),
                pid_file.display()
            ),
        )?;
        let (tx2, rx2) = watch::channel(false);
        let trap_handle = tokio::spawn(async move {
            fetch_runtime_usage_with_budgets(
                &trap_bin,
                rx2,
                Duration::from_secs(15),
                Duration::from_secs(18),
            )
            .await
        });
        let ready_dl = Instant::now() + Duration::from_secs(10);
        while !pid_file.exists() && Instant::now() < ready_dl {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let pid_str = std::fs::read_to_string(&pid_file)
            .map_err(|e| std::io::Error::other(format!("read grandchild.pid: {e}")))?;
        let gpid: i32 = pid_str
            .trim()
            .parse()
            .map_err(std::io::Error::other)?;
        // Small grace so the grandchild installs `trap '' TERM` before SIGTERM arrives.
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = tx2.send_replace(true);
        let res_trap = trap_handle.await.map_err(std::io::Error::other)?;
        assert_eq!(
            res_trap,
            RuntimeUsageOutcome::Cancelled {
                cleanup_resolved: true
            }
        );
        assert!(
            matches!(nix::sys::signal::kill(Pid::from_raw(gpid), None), Err(Errno::ESRCH)),
            "SIGTERM-ignoring pipe-holding grandchild pid={gpid} must be SIGKILLed!"
        );

        // 2b. Run-budget timeout returns `usage_timeout` cleanly and kills process group!
        let slow_bin = write_exec_script(
            tmp.path(),
            "slow-runtime",
            "#!/bin/sh\nsleep 30\n",
        )?;
        let (_tx_to, rx_to) = watch::channel(false);
        let t_to = Instant::now();
        let res_to = fetch_runtime_usage_with_budgets(
            &slow_bin,
            rx_to,
            Duration::from_millis(250),
            Duration::from_secs(4),
        )
        .await;
        assert_eq!(
            res_to,
            RuntimeUsageOutcome::Unavailable {
                code: "usage_timeout",
                cleanup_resolved: true,
            }
        );
        assert!(t_to.elapsed() < Duration::from_secs(5));

        // 3. Cancel signal (detach) aborts cleanly and kills child process group!
        let slow_bin2 = slow_bin.clone();
        let (tx3, rx3) = watch::channel(false);
        let handle = tokio::spawn(async move {
            fetch_runtime_usage_with_budgets(
                &slow_bin2,
                rx3,
                Duration::from_secs(10),
                Duration::from_secs(12),
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = tx3.send_replace(true);
        let res_cancel = handle.await.map_err(std::io::Error::other)?;
        assert!(
            matches!(res_cancel, RuntimeUsageOutcome::Cancelled { .. }),
            "expected Cancelled, got {res_cancel:?}"
        );

        // 4. Pre-cancelled watch channel MUST refuse BEFORE spawning the binary!
        let marker = tmp.path().join("must-not-run");
        let guard_bin = write_exec_script(
            tmp.path(),
            "guard-runtime",
            &format!("#!/bin/sh\ntouch '{}'\nexit 0\n", marker.display()),
        )?;
        let (_tx4, rx4) = watch::channel(true);
        let res_pre = fetch_runtime_usage_with_budgets(
            &guard_bin,
            rx4,
            Duration::from_secs(5),
            Duration::from_secs(7),
        )
        .await;
        assert_eq!(
            res_pre,
            RuntimeUsageOutcome::Cancelled {
                cleanup_resolved: true
            }
        );
        assert!(!marker.exists(), "pre-cancelled fetch must not spawn subprocess");

        // 5. Cleanup exhaustion MUST return `false` from teardown and NEVER allow
        //    `Live` to return while an orphan descendant is still alive!
        let orphan_pid_file = tmp.path().join("orphan.pid");
        let orphan_pid_tmp = tmp.path().join("orphan.pid.tmp");
        let orphan_bin = write_exec_script(
            tmp.path(),
            "orphan-runtime",
            &format!(
                "#!/bin/sh\n(trap '' TERM; exec sleep 60) </dev/null >/dev/null 2>&1 &\necho $! > '{}' && mv '{}' '{}'\nprintf '%s' '{{\"schema\":\"curator-runtime-usage/v1\",\"providers\":[]}}'\nexit 0\n",
                orphan_pid_tmp.display(),
                orphan_pid_tmp.display(),
                orphan_pid_file.display()
            ),
        )?;
        let (_tx5, rx5) = watch::channel(false);
        let res_orphan = fetch_runtime_usage_with_budgets(
            &orphan_bin,
            rx5,
            Duration::from_secs(10),
            Duration::from_secs(12),
        )
        .await;
        let opid_str = std::fs::read_to_string(&orphan_pid_file)
            .map_err(|e| std::io::Error::other(format!("read orphan.pid: {e}")))?;
        let opid: i32 = opid_str.trim().parse().map_err(std::io::Error::other)?;
        match res_orphan {
            RuntimeUsageOutcome::Live(_) => {
                assert!(
                    matches!(nix::sys::signal::kill(Pid::from_raw(opid), None), Err(Errno::ESRCH)),
                    "Live MUST NOT return while orphan pid={opid} is still alive!"
                );
            }
            RuntimeUsageOutcome::Unavailable {
                code: "usage_cleanup_unresolved",
                cleanup_resolved: false,
            } => {
                let _ = nix::sys::signal::kill(Pid::from_raw(opid), Signal::SIGKILL);
            }
            other => {
                let _ = nix::sys::signal::kill(Pid::from_raw(opid), Signal::SIGKILL);
                return Err(std::io::Error::other(format!(
                    "unexpected orphan outcome: {other:?}"
                )));
            }
        }

        // 6. Direct deterministic teardown checks (`P2 #2`):
        //    (a) Aborted drainer (`JoinError`) MUST return `false` from `join_or_abort`.
        //    (b) Expired deadline with stalled drainers joins concurrently without overshooting!
        let aborted_h = tokio::spawn(async {
            std::future::pending::<()>().await;
        });
        aborted_h.abort();
        let mut aborted_opt = Some(aborted_h);
        assert!(
            !join_or_abort(&mut aborted_opt, Instant::now() + Duration::from_secs(1)).await,
            "aborted JoinHandle (JoinError) must NOT be treated as a clean join"
        );

        let mut stuck_cmd = Command::new("/bin/sleep");
        stuck_cmd
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        let mut stuck_child = stuck_cmd.spawn()?;
        let stuck_pgid = stuck_child
            .id()
            .and_then(|raw| i32::try_from(raw).ok())
            .filter(|&p| p > 0)
            .map(Pid::from_raw);
        let mut stuck_reaped = false;
        let mut stalled_stdout: Option<JoinHandle<std::result::Result<Vec<u8>, &'static str>>> =
            Some(tokio::spawn(async {
                std::future::pending::<std::result::Result<Vec<u8>, &'static str>>().await
            }));
        let mut stalled_stderr: Option<JoinHandle<()>> = Some(tokio::spawn(async {
            std::future::pending::<()>().await;
        }));
        let t_conc = Instant::now();
        let conc_dl = t_conc + Duration::from_millis(80);
        let clean = teardown_usage_process_group(
            &mut stuck_child,
            &mut stuck_reaped,
            stuck_pgid,
            &mut stalled_stdout,
            &mut stalled_stderr,
            conc_dl,
        )
        .await;
        assert!(!clean, "stalled drainers hitting deadline must report unresolved cleanup");
        assert!(
            t_conc.elapsed() < Duration::from_millis(250),
            "concurrent drainer join must not sequentially overshoot deadline: {:?}",
            t_conc.elapsed()
        );
        let _ = stuck_child.kill().await;
        let _ = stuck_child.wait().await;
        if let Some(pg) = stuck_pgid {
            let _ = killpg(pg, Signal::SIGKILL);
        }

        // 7. Delayed blocking resolution (`P2 #1`) MUST time out at the original
        //    entry deadline WITHOUT holding Tokio runtime shutdown indefinitely!
        let t_res = Instant::now();
        let (_tx_r, rx_r) = watch::channel(false);
        let res_delay = fetch_runtime_usage_with_resolver(
            || {
                std::thread::sleep(Duration::from_secs(5));
                Err("runtime_binary_not_found")
            },
            rx_r,
            t_res + Duration::from_millis(120),
            t_res + Duration::from_millis(250),
        )
        .await;
        assert_eq!(
            res_delay,
            RuntimeUsageOutcome::Unavailable {
                code: "usage_timeout",
                cleanup_resolved: false,
            }
        );
        assert!(
            t_res.elapsed() < Duration::from_millis(500),
            "delayed resolution must honor entry deadline: {:?}",
            t_res.elapsed()
        );

        // 8. Exhaustive diagnostic code membership check (`SPEC-013` `HS-ACP-012` P2 #5):
        for code in [
            "runtime_binary_not_found",
            "usage_invalid_bin",
            "usage_exec_failed",
            "usage_timeout",
            "usage_output_too_large",
            "usage_invalid_json",
            "usage_invalid_schema",
            "usage_cleanup_unresolved",
        ] {
            assert!(
                CLOSED_USAGE_DIAGNOSTIC_CODES.contains(&code),
                "missing code {code} from CLOSED_USAGE_DIAGNOSTIC_CODES"
            );
        }
        assert!(
            !CLOSED_USAGE_DIAGNOSTIC_CODES.contains(&"usage_cancelled"),
            "internal Cancelled must never appear in displayable failure codes"
        );

        // 9. Simultaneous successful `oneshot` send + cancellation/drop MUST
        //    kill the entire process group via `OwnedUsageGroup` (R3 P1-5)!
        // 9a. Abandoned `oneshot` receiver dropped with queued `OwnedUsageGroup`:
        let drop_pid_file = tmp.path().join("handoff-drop.pid");
        let drop_pid_tmp = tmp.path().join("handoff-drop.pid.tmp");
        let handoff_bin = write_exec_script(
            tmp.path(),
            "handoff-runtime",
            &format!(
                "#!/bin/sh\n(trap '' TERM; exec sleep 60) </dev/null >/dev/null 2>&1 &\necho $! > '{}' && mv '{}' '{}'\nsleep 60\n",
                drop_pid_tmp.display(),
                drop_pid_tmp.display(),
                drop_pid_file.display()
            ),
        )?;
        let mut ho_cmd = Command::new(&handoff_bin);
        ho_cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .process_group(0);
        let ho_child = ho_cmd.spawn()?;
        let ho_group = OwnedUsageGroup::new(ho_child);
        let ho_dl = Instant::now() + Duration::from_secs(10);
        while !drop_pid_file.exists() && Instant::now() < ho_dl {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let ho_gpid: i32 = std::fs::read_to_string(&drop_pid_file)?
            .trim()
            .parse()
            .map_err(std::io::Error::other)?;
        let (ho_tx, ho_rx) = oneshot::channel::<std::result::Result<OwnedUsageGroup, &'static str>>();
        assert!(ho_tx.send(Ok(ho_group)).is_ok());
        // Drop `ho_rx` without receiving: simulates `select!` taking cancel branch
        // after `tx.send(Ok(group))` already succeeded!
        drop(ho_rx);
        let kill_dl = Instant::now() + Duration::from_secs(3);
        while Instant::now() < kill_dl
            && !matches!(nix::sys::signal::kill(Pid::from_raw(ho_gpid), None), Err(Errno::ESRCH))
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            matches!(nix::sys::signal::kill(Pid::from_raw(ho_gpid), None), Err(Errno::ESRCH)),
            "abandoned oneshot OwnedUsageGroup must SIGKILL surviving descendant pid={ho_gpid}"
        );

        // 9b. `drain_abandoned_spawn_rx` with an already-queued `OwnedUsageGroup`
        //     confirms full reap + group extinction (`cleanup_resolved == true`)!
        let drain_pid_file = tmp.path().join("handoff-drain.pid");
        let drain_pid_tmp = tmp.path().join("handoff-drain.pid.tmp");
        let drain_bin = write_exec_script(
            tmp.path(),
            "drain-runtime",
            &format!(
                "#!/bin/sh\n(trap '' TERM; exec sleep 60) </dev/null >/dev/null 2>&1 &\necho $! > '{}' && mv '{}' '{}'\nsleep 60\n",
                drain_pid_tmp.display(),
                drain_pid_tmp.display(),
                drain_pid_file.display()
            ),
        )?;
        let mut dr_cmd = Command::new(&drain_bin);
        dr_cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .process_group(0);
        let dr_child = dr_cmd.spawn()?;
        let dr_group = OwnedUsageGroup::new(dr_child);
        let dr_dl = Instant::now() + Duration::from_secs(10);
        while !drain_pid_file.exists() && Instant::now() < dr_dl {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let dr_gpid: i32 = std::fs::read_to_string(&drain_pid_file)?
            .trim()
            .parse()
            .map_err(std::io::Error::other)?;
        let (dr_tx, mut dr_rx) =
            oneshot::channel::<std::result::Result<OwnedUsageGroup, &'static str>>();
        assert!(dr_tx.send(Ok(dr_group)).is_ok());
        let drained_clean =
            drain_abandoned_spawn_rx(&mut dr_rx, Instant::now() + Duration::from_secs(4)).await;
        assert!(drained_clean, "queued OwnedUsageGroup teardown must confirm clean extinction");
        assert!(
            matches!(nix::sys::signal::kill(Pid::from_raw(dr_gpid), None), Err(Errno::ESRCH)),
            "drain_abandoned_spawn_rx must extinguish surviving descendant pid={dr_gpid}"
        );

        // 10. Aborted active `stdout_task` (`JoinError`) inside `run_usage_fetch_loop`
        //     MUST report `cleanup_resolved: false` even when child exited cleanly (R3 P2-2)!
        let mut ok_cmd = Command::new("/usr/bin/true");
        ok_cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        let ok_child = ok_cmd.spawn()?;
        let ok_pgid = ok_child
            .id()
            .and_then(|raw| i32::try_from(raw).ok())
            .filter(|&p| p > 0)
            .map(Pid::from_raw);
        let aborted_stdout: JoinHandle<std::result::Result<Vec<u8>, &'static str>> =
            tokio::spawn(async {
                std::future::pending::<std::result::Result<Vec<u8>, &'static str>>().await
            });
        aborted_stdout.abort();
        let (_tx_ab, rx_ab) = watch::channel(false);
        let t_ab = Instant::now();
        let ab_outcome = run_usage_fetch_loop(
            ok_child,
            ok_pgid,
            Some(aborted_stdout),
            None,
            rx_ab,
            t_ab + Duration::from_secs(3),
            t_ab + Duration::from_secs(5),
        )
        .await;
        assert_eq!(
            ab_outcome,
            RuntimeUsageOutcome::Unavailable {
                code: "usage_exec_failed",
                cleanup_resolved: false,
            },
            "aborted stdout drainer in active fetch loop must preserve cleanup_resolved=false"
        );
        Ok(())
    }
}
