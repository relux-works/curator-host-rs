//! Strict `launch-spec/v1` validation and `seat-runtime/v1` resume resolution
//! (`HS-WIRE-007`).
//!
//! A LaunchSpec never carries a raw shell string: every field is a closed
//! value forwarded as one argv element, so validation rejects anything that
//! could be mistaken for an option (leading `-`) or corrupt a terminal or log
//! line (ASCII control characters).

use crate::{
    CompactionAction, CompactionPolicy, ExecutionId, GoSlice, LaunchCompaction, LaunchSpec,
    MAX_RUNTIME_PROVIDER_RESPONSE, RuntimeSnapshot,
};
use std::collections::BTreeSet;

pub const LAUNCH_SPEC_VERSION: &str = "launch-spec/v1";
pub const SEAT_RUNTIME_VERSION: &str = "seat-runtime/v1";
pub const LAUNCH_MODE_INTERACTIVE: &str = "interactive";
pub const LAUNCH_MODE_HEADLESS: &str = "headless";
/// Shared 256 KiB serialized `launch.json` budget across Go and Rust readers.
pub const MAX_LAUNCH_SPEC_BYTES: usize = MAX_RUNTIME_PROVIDER_RESPONSE;
/// Shared maximum JSON container nesting depth for `launch.json` documents.
pub const MAX_LAUNCH_SPEC_JSON_DEPTH: usize = 64;

/// A LaunchSpec that violates the closed `launch-spec/v1` contract.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct LaunchSpecError(pub String);

fn invalid(message: impl Into<String>) -> LaunchSpecError {
    LaunchSpecError(message.into())
}

/// Maps short CLI aliases to canonical harness IDs; other values are trimmed
/// and returned unchanged (case-sensitive).
pub fn canonical_harness_id(raw: &str) -> String {
    let trimmed = raw.trim();
    match trimmed {
        "claude" => "claude_code",
        "codex" => "codex_cli",
        "agy" => "antigravity",
        "kimi" => "kimi_code",
        other => other,
    }
    .to_owned()
}

/// True when `value` contains an ASCII control byte (`< 0x20` or `0x7f`).
pub fn has_ascii_control(value: &str) -> bool {
    value.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` without any `..` sequence.
pub fn valid_seat_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some(first) = bytes.first() else {
        return false;
    };
    bytes.len() <= 64
        && first.is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !name.contains("..")
}

/// Validates a non-empty configured supervisor seat name for `execution`:
/// MUST satisfy [`valid_seat_name`] on the raw string (zero whitespace,
/// control/ANSI/Markdown/shell metacharacters, leading `-`, or `..`) AND MUST
/// NOT equal `execution` (no self-supervision, `HS-RSHELL-021`).
pub fn validate_supervisor(execution: &str, supervisor: &str) -> Result<(), &'static str> {
    if !valid_seat_name(supervisor) || supervisor == execution {
        return Err("invalid_supervisor");
    }
    Ok(())
}

/// Maximum byte budget for the rendered `## Fleet Surroundings` block
/// (including surrounding `\n\n` separators). Fixed template = 214 bytes;
/// max `ExecutionId` (128 B) + `2 *` max `supervisor` (128 B) = 470 B (472 B
/// with separators), strictly `<= 512` B (`HS-RSHELL-021`).
pub const MAX_FLEET_SURROUNDINGS_BYTES: usize = 512;

/// Formats the compact, injection-safe `## Fleet Surroundings` section for
/// `curator-host guide`. Returns `None` (0 bytes emitted) whenever `supervisor`
/// is empty or fails defense-in-depth validation against `execution`.
#[must_use]
pub fn format_fleet_surroundings(execution: &str, supervisor: &str) -> Option<String> {
    if supervisor.is_empty()
        || ExecutionId::parse(execution).is_err()
        || validate_supervisor(execution, supervisor).is_err()
    {
        return None;
    }
    let rendered = format!(
        "## Fleet Surroundings\n\n\
         - **Me**: `{execution}`\n\
         - **Supervisor**: `{supervisor}`\n\
         - Ask directly via `curator-host enqueue --ask --execution {supervisor} --prompt-stdin` when blocked on architecture/blockers/cross-team seams. No founder relay needed.\n"
    );
    (rendered.len() + 2 <= MAX_FLEET_SURROUNDINGS_BYTES).then_some(rendered)
}

/// Canonical harness system ID: `^[a-z0-9][a-z0-9_-]{0,63}$` (lowercase, no
/// leading `-`, no slash, space or control character).
pub fn valid_harness_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    let Some(first) = bytes.first() else {
        return false;
    };
    bytes.len() <= 64
        && (first.is_ascii_lowercase() || first.is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

/// Opaque argv value (model, effort, resume, conversation ID): no control
/// character and no leading `-` so it can never be parsed as an option.
pub fn valid_option_value(value: &str) -> bool {
    !has_ascii_control(value) && !value.starts_with('-')
}

/// Raw abstract slot and parameter name: `^[a-z][a-z0-9_-]{0,31}$`.
pub fn valid_attachment_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() <= 32
        && bytes.first().is_some_and(u8::is_ascii_lowercase)
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-')
        })
}

/// Closed compaction adapter identifier: `^[a-z][a-z0-9._-]{0,63}$`.
/// Excludes raw slash commands, whitespace, uppercase, leading flags, and
/// shell metacharacters (`ADR-010`).
pub fn valid_compaction_adapter_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes.first().is_some_and(u8::is_ascii_lowercase)
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// Closed compaction release identifier: `^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`,
/// rejecting `"schematic"` (case-insensitive) and `".."` (`ADR-010`).
pub fn valid_compaction_release(release: &str) -> bool {
    let bytes = release.as_bytes();
    (1..=64).contains(&bytes.len())
        && !release.eq_ignore_ascii_case("schematic")
        && !release.contains("..")
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.iter().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-')
        })
}

impl LaunchCompaction {
    /// Effective trigger policy: omitted `policy` defaults to [`CompactionPolicy::Manual`].
    pub const fn effective_policy(&self) -> CompactionPolicy {
        match self.policy {
            Some(policy) => policy,
            None => CompactionPolicy::Manual,
        }
    }

    /// Validates `LaunchCompaction` against raw canonical `(mode, backend, interactive_delivery)`
    /// for a built-in harness (`is_external_plugin = false`).
    pub fn validate_for(
        &self,
        mode: Option<&str>,
        backend: Option<&str>,
        interactive_delivery: Option<&str>,
    ) -> Result<(), LaunchSpecError> {
        self.validate_for_harness_class(mode, backend, interactive_delivery, false)
    }

    /// Validates `LaunchCompaction` against raw canonical `(mode, backend, interactive_delivery)`
    /// plus trusted external-harness classification (`is_external_plugin`) supplied by the
    /// integration boundary (never a host-side hardcoded harness registry, `HS-WIRE-006`).
    pub fn validate_for_harness_class(
        &self,
        mode: Option<&str>,
        backend: Option<&str>,
        interactive_delivery: Option<&str>,
        is_external_plugin: bool,
    ) -> Result<(), LaunchSpecError> {
        let mode = mode.filter(|s| !s.is_empty());
        let backend = backend.filter(|s| !s.is_empty());
        match self.action {
            None | Some(CompactionAction::Unsupported) => {
                if self.adapter_id.is_some() || self.verified_release.is_some() {
                    return Err(invalid(
                        "compaction adapter_id and verified_release require a qualified action",
                    ));
                }
            }
            Some(CompactionAction::NativeSlash) => {
                if !self
                    .adapter_id
                    .as_deref()
                    .is_some_and(valid_compaction_adapter_id)
                {
                    return Err(invalid("invalid compaction adapter_id"));
                }
                if !self
                    .verified_release
                    .as_deref()
                    .is_some_and(valid_compaction_release)
                {
                    return Err(invalid("invalid compaction verified_release"));
                }
                if mode.is_some_and(|m| m != LAUNCH_MODE_INTERACTIVE) {
                    return Err(invalid(
                        "compaction action native_slash requires interactive mode",
                    ));
                }
                if backend.is_some_and(|b| b != "native") {
                    return Err(invalid(
                        "compaction action native_slash requires native backend",
                    ));
                }
                if interactive_delivery.is_some_and(|d| d != "auto") {
                    return Err(invalid(
                        "compaction action native_slash is forbidden under wait_only delivery",
                    ));
                }
            }
            Some(CompactionAction::SessionRotate) => {
                if is_external_plugin {
                    return Err(invalid(
                        "compaction action session_rotate is forbidden for external harness plugins",
                    ));
                }
                if !self
                    .adapter_id
                    .as_deref()
                    .is_some_and(valid_compaction_adapter_id)
                {
                    return Err(invalid("invalid compaction adapter_id"));
                }
                if !self
                    .verified_release
                    .as_deref()
                    .is_some_and(valid_compaction_release)
                {
                    return Err(invalid("invalid compaction verified_release"));
                }
                if mode != Some(LAUNCH_MODE_HEADLESS) {
                    return Err(invalid(
                        "compaction action session_rotate requires headless mode",
                    ));
                }
                if backend.is_some() {
                    return Err(invalid("compaction action session_rotate forbids backend"));
                }
                if interactive_delivery.is_some() {
                    return Err(invalid(
                        "compaction action session_rotate forbids interactive_delivery",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Parses and validates a raw `launch-spec/v1` JSON document enforcing:
/// - shared 256 KiB document cap ([`MAX_LAUNCH_SPEC_BYTES`]),
/// - valid UTF-8 and root JSON object shape (rejecting positional arrays,
///   scalars, empty input, and non-JSON whitespace such as `\x0c`),
/// - recursive duplicate-key rejection and bounded nesting depth (`<= 64`),
/// - strict schema decoding (`deny_unknown_fields`, non-null scalar/compaction
///   fields, exact-case keys, non-empty explicit `interactive_delivery`), and
/// - semantic [`LaunchSpec::validate`] returning the normalized spec.
pub fn parse_launch_spec_json(raw: &[u8]) -> Result<LaunchSpec, LaunchSpecError> {
    if raw.len() > MAX_LAUNCH_SPEC_BYTES {
        return Err(invalid(format!(
            "launch.json exceeds {MAX_LAUNCH_SPEC_BYTES} bytes"
        )));
    }
    if std::str::from_utf8(raw).is_err() {
        return Err(invalid("launch.json is not valid UTF-8"));
    }
    match raw
        .iter()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
    {
        Some(b'{') => {}
        _ => return Err(invalid("launch.json: document must be a JSON object")),
    }
    crate::reject_duplicate_json_keys_with_max_depth(raw, MAX_LAUNCH_SPEC_JSON_DEPTH)
        .map_err(|e| invalid(format!("launch.json: {e}")))?;
    let spec: LaunchSpec =
        serde_json::from_slice(raw).map_err(|e| invalid(format!("launch.json: {e}")))?;
    spec.validate()
}

fn trimmed_list(values: &GoSlice<String>, dedupe: bool) -> GoSlice<String> {
    if values.0.is_none() {
        return GoSlice::default();
    }
    let mut out: Vec<String> = Vec::new();
    for value in values.iter() {
        let value = value.trim();
        if value.is_empty() || dedupe && out.iter().any(|v| v == value) {
            continue;
        }
        out.push(value.to_owned());
    }
    GoSlice::from(out)
}

impl LaunchSpec {
    /// Whitespace-trimmed, alias-canonicalized and lowercased copy (Go
    /// `Normalize`). `extra_args` is preserved verbatim.
    pub fn normalized(&self) -> LaunchSpec {
        LaunchSpec {
            version: self.version.trim().to_owned(),
            seat: self.seat.trim().to_owned(),
            environment: self.environment.trim().to_owned(),
            harness: canonical_harness_id(&self.harness),
            model: self.model.trim().to_owned(),
            effort: self.effort.trim().to_owned(),
            permissions: self.permissions.trim().to_ascii_lowercase(),
            cwd: self.cwd.trim().to_owned(),
            workspaces: trimmed_list(&self.workspaces, false),
            resume: self.resume.trim().to_owned(),
            supervisor: self.supervisor.trim().to_owned(),
            backend: self.backend.trim().to_ascii_lowercase(),
            tags: trimmed_list(&self.tags, true),
            mode: self.mode.trim().to_ascii_lowercase(),
            extra_args: self.extra_args.clone(),
            attachments: self.attachments.clone(),
            interactive_delivery: self.interactive_delivery.trim().to_ascii_lowercase(),
            ui: self.ui.clone(),
            compaction: self.compaction.clone(),
        }
    }

    /// Effective compaction trigger policy (`manual` when omitted).
    pub fn effective_compaction_policy(&self) -> CompactionPolicy {
        self.compaction
            .as_ref()
            .map_or(CompactionPolicy::Manual, LaunchCompaction::effective_policy)
    }

    /// `interactive` unless the spec selects `headless`.
    pub fn effective_mode(&self) -> &'static str {
        if self.mode.trim().eq_ignore_ascii_case(LAUNCH_MODE_HEADLESS) {
            LAUNCH_MODE_HEADLESS
        } else {
            LAUNCH_MODE_INTERACTIVE
        }
    }

    /// Validates the closed contract and returns the normalized spec.
    /// Does not maintain a host-side harness registry (`HS-WIRE-006`); callers
    /// with trusted external-plugin classification may use
    /// [`Self::validate_with_external_plugin`].
    pub fn validate(&self) -> Result<LaunchSpec, LaunchSpecError> {
        self.validate_with_external_plugin(false)
    }

    /// Validates the closed contract with trusted external-harness classification
    /// supplied by an integration boundary (`is_external_plugin = true` forbids
    /// `headless`, `acp`, and `compaction.action = session_rotate`, matching
    /// `ADR-010` Layer 1).
    pub fn validate_with_external_plugin(
        &self,
        is_external_plugin: bool,
    ) -> Result<LaunchSpec, LaunchSpecError> {
        // Control characters are refused on the raw values: trimming must not
        // silently launder a trailing newline into an accepted value.
        let raw_scalars = [
            ("version", &self.version),
            ("seat", &self.seat),
            ("environment", &self.environment),
            ("harness", &self.harness),
            ("model", &self.model),
            ("effort", &self.effort),
            ("permissions", &self.permissions),
            ("cwd", &self.cwd),
            ("resume", &self.resume),
            ("supervisor", &self.supervisor),
            ("backend", &self.backend),
            ("mode", &self.mode),
            ("interactive_delivery", &self.interactive_delivery),
        ];
        for (name, value) in raw_scalars {
            if has_ascii_control(value) {
                return Err(invalid(format!(
                    "control characters are forbidden in {name}"
                )));
            }
        }
        for (name, list) in [
            ("workspaces", &self.workspaces),
            ("tags", &self.tags),
            ("extra_args", &self.extra_args),
        ] {
            if list.iter().any(|v| has_ascii_control(v)) {
                return Err(invalid(format!(
                    "control characters are forbidden in {name}"
                )));
            }
        }
        // The version is a closed identifier compared on the raw value: a
        // space-padded version is a different (unsupported) schema.
        if self.version != LAUNCH_SPEC_VERSION {
            return Err(invalid(format!(
                "unsupported version {:?} (want {LAUNCH_SPEC_VERSION:?})",
                self.version
            )));
        }
        let n = self.normalized();
        if !valid_seat_name(&n.seat) {
            return Err(invalid(format!("invalid seat {:?}", n.seat)));
        }
        if n.harness.is_empty() {
            return Err(invalid("harness is required"));
        }
        if !valid_harness_id(&n.harness) {
            return Err(invalid(format!("invalid harness {:?}", n.harness)));
        }
        if !n.environment.is_empty() && !valid_seat_name(&n.environment) {
            return Err(invalid(format!("invalid environment {:?}", n.environment)));
        }
        for (name, value) in [
            ("model", &n.model),
            ("effort", &n.effort),
            ("resume", &n.resume),
        ] {
            if !value.is_empty() && !valid_option_value(value) {
                return Err(invalid(format!("invalid {name} {value:?}")));
            }
        }
        if !matches!(n.permissions.as_str(), "" | "native" | "yolo") {
            return Err(invalid(format!(
                "invalid permissions {:?} (want native or yolo)",
                n.permissions
            )));
        }
        if !matches!(
            n.mode.as_str(),
            "" | LAUNCH_MODE_INTERACTIVE | LAUNCH_MODE_HEADLESS
        ) {
            return Err(invalid(format!(
                "invalid mode {:?} (want interactive or headless)",
                n.mode
            )));
        }
        if !matches!(n.backend.as_str(), "" | "native" | "tmux" | "acp") {
            return Err(invalid(format!(
                "invalid backend {:?} (want native, tmux, or acp)",
                n.backend
            )));
        }
        if n.mode == LAUNCH_MODE_HEADLESS && !n.backend.is_empty() {
            return Err(invalid(
                "backend applies only to interactive seats (mode is headless)",
            ));
        }
        if !matches!(n.interactive_delivery.as_str(), "" | "auto" | "wait_only") {
            return Err(invalid(format!(
                "invalid interactive_delivery {:?} (want auto or wait_only)",
                n.interactive_delivery
            )));
        }
        if n.mode == LAUNCH_MODE_HEADLESS && !n.interactive_delivery.is_empty() {
            return Err(invalid(
                "interactive_delivery applies only to interactive seats (mode is headless)",
            ));
        }
        if !self.supervisor.is_empty()
            && validate_supervisor(&n.seat, &self.supervisor).is_err()
        {
            return Err(invalid(format!("invalid supervisor {:?}", self.supervisor)));
        }
        if !n.cwd.is_empty() && !n.cwd.starts_with('/') {
            return Err(invalid(format!(
                "cwd must be an absolute path: {:?}",
                n.cwd
            )));
        }
        if let Some(ws) = n.workspaces.iter().find(|w| !w.starts_with('/')) {
            return Err(invalid(format!(
                "workspace must be an absolute path: {ws:?}"
            )));
        }
        if self.attachments.len() > 16 {
            return Err(invalid("at most 16 attachments are allowed"));
        }
        let mut slots = BTreeSet::new();
        for attachment in self.attachments.iter() {
            if !valid_attachment_name(&attachment.slot) {
                return Err(invalid("invalid attachment slot"));
            }
            if !slots.insert(&attachment.slot) {
                return Err(invalid("duplicate attachment slot"));
            }
            if attachment.params.len() > 16 {
                return Err(invalid("at most 16 parameters are allowed per attachment"));
            }
            for (key, value) in &attachment.params {
                if !valid_attachment_name(key) {
                    return Err(invalid("invalid attachment parameter name"));
                }
                if value.len() > 512 || has_ascii_control(value) {
                    return Err(invalid("invalid attachment parameter value"));
                }
            }
        }
        if let Some(compaction) = &self.compaction {
            // Compaction-bearing documents require canonical raw mode, backend,
            // and interactive_delivery values (no case-folding or whitespace
            // padding) to match `curator-rs` and `curator-runtime-go`, while
            // legacy non-compaction specs retain existing normalization.
            if !matches!(
                self.mode.as_str(),
                "" | LAUNCH_MODE_INTERACTIVE | LAUNCH_MODE_HEADLESS
            ) {
                return Err(invalid(format!(
                    "compaction requires canonical raw mode, got {:?}",
                    self.mode
                )));
            }
            if !matches!(self.backend.as_str(), "" | "native" | "tmux" | "acp") {
                return Err(invalid(format!(
                    "compaction requires canonical raw backend, got {:?}",
                    self.backend
                )));
            }
            if !matches!(
                self.interactive_delivery.as_str(),
                "" | "auto" | "wait_only"
            ) {
                return Err(invalid(format!(
                    "compaction requires canonical raw interactive_delivery, got {:?}",
                    self.interactive_delivery
                )));
            }
            compaction.validate_for_harness_class(
                (!self.mode.is_empty()).then_some(self.mode.as_str()),
                (!self.backend.is_empty()).then_some(self.backend.as_str()),
                (!self.interactive_delivery.is_empty()).then_some(self.interactive_delivery.as_str()),
                is_external_plugin,
            )?;
        }
        if is_external_plugin && (n.mode == LAUNCH_MODE_HEADLESS || n.backend == "acp") {
            return Err(invalid(
                "external harness plugins require interactive non-acp mode",
            ));
        }
        Ok(n)
    }
}

impl RuntimeSnapshot {
    pub fn is_quarantined(&self) -> bool {
        !self.quarantined_conversation_id.trim().is_empty()
            || !self.quarantined_reason.trim().is_empty()
    }

    /// A snapshot is honoured only when it carries the current schema version
    /// and belongs to `seat`.
    pub fn is_valid_for(&self, seat: &str) -> bool {
        self.validate_for(seat).is_ok()
    }

    /// Strict `seat-runtime/v1` check for a snapshot read from `seat`'s
    /// directory: the raw version is exactly [`SEAT_RUNTIME_VERSION`], the
    /// seat matches, no string field carries an ASCII control character and
    /// `last_conversation_id` can never be read as an option (leading `-`,
    /// also after trimming).
    pub fn validate_for(&self, seat: &str) -> Result<(), LaunchSpecError> {
        if self.version != SEAT_RUNTIME_VERSION {
            return Err(invalid(format!(
                "unsupported runtime version {:?} (want {SEAT_RUNTIME_VERSION:?})",
                self.version
            )));
        }
        for (name, value) in [
            ("seat", &self.seat),
            ("last_conversation_id", &self.last_conversation_id),
            ("profile_rev", &self.profile_rev),
            ("started_at", &self.started_at),
            ("quarantined_conversation_id", &self.quarantined_conversation_id),
            ("quarantined_reason", &self.quarantined_reason),
            ("quarantined_at", &self.quarantined_at),
        ] {
            if has_ascii_control(value) {
                return Err(invalid(format!(
                    "control characters are forbidden in runtime {name}"
                )));
            }
        }
        if self.seat != seat {
            return Err(invalid(format!(
                "runtime seat {:?} does not match {seat:?}",
                self.seat
            )));
        }
        for (name, id) in [
            ("last_conversation_id", &self.last_conversation_id),
            ("quarantined_conversation_id", &self.quarantined_conversation_id),
        ] {
            if id.trim_start().starts_with('-') {
                return Err(invalid(format!("invalid runtime {name} {id:?}")));
            }
        }
        Ok(())
    }
}

/// Resume flags for `haligward run`:
/// - `""` without quarantine omits resume flags (backward-compatible)
/// - `"new"` (case-insensitive) emits `["--resume", "new"]` so `haligward run
///   --seat <seat>` never falls back to a saved `resume` field in `launch.json`
/// - `"last"` / `"continue"` resolves to `["--resume", id]` for a valid
///   unquarantined `last_conversation_id`, `["--resume", "new"]` when
///   quarantined, or `["--continue"]` otherwise
/// - explicit `<id>` resolves to `["--resume", "new"]` when quarantined (either
///   `last_conversation_id == quarantined_conversation_id` or
///   `quarantined_conversation_id == <id>`), else `["--resume", <id>]`
///
/// `runtime` must already be checked with [`RuntimeSnapshot::is_valid_for`].
pub fn resume_args(spec: &LaunchSpec, runtime: Option<&RuntimeSnapshot>) -> Vec<String> {
    let fresh = || vec!["--resume".to_owned(), "new".to_owned()];
    let resume = spec.resume.trim();
    if resume.eq_ignore_ascii_case("new") {
        return fresh();
    }
    if resume.is_empty() {
        return if runtime.is_some_and(RuntimeSnapshot::is_quarantined) {
            fresh()
        } else {
            Vec::new()
        };
    }
    if runtime.is_some_and(|rt| {
        !rt.quarantined_conversation_id.trim().is_empty()
            && rt.last_conversation_id.trim() == rt.quarantined_conversation_id.trim()
    }) {
        return fresh();
    }
    if resume.eq_ignore_ascii_case("last") || resume.eq_ignore_ascii_case("continue") {
        let recorded = runtime
            .map(|rt| rt.last_conversation_id.as_str())
            .filter(|id| !has_ascii_control(id))
            .map(str::trim)
            .filter(|id| !id.is_empty() && valid_option_value(id));
        return match recorded {
            Some(id) => vec!["--resume".to_owned(), id.to_owned()],
            None if runtime.is_some_and(RuntimeSnapshot::is_quarantined) => fresh(),
            None => vec!["--continue".to_owned()],
        };
    }
    if runtime.is_some_and(|rt| {
        !rt.quarantined_conversation_id.trim().is_empty()
            && rt.quarantined_conversation_id.trim() == resume
    }) {
        return fresh();
    }
    vec!["--resume".to_owned(), resume.to_owned()]
}
