//! Persisted Go schemas. Declaration order follows the Go JSON field order.
use crate::{
    codec::{is_zero, zero_time},
    *,
};
use serde::{Deserialize, Deserializer, Serialize, de};
use std::collections::BTreeMap;

/// A single execution path component, validated at the trust boundary.
#[derive(Debug, PartialEq, Eq)]
pub struct ExecutionId(String);

impl ExecutionId {
    pub fn parse(value: &str) -> Result<Self, &'static str> {
        Self::try_from(value.to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ExecutionId {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if !is_scalar(&value)
            || value.starts_with('-')
            || value.contains('/')
            || value.contains("..")
            || matches!(value.as_str(), "." | "..")
        {
            return Err("invalid_execution");
        }
        Ok(Self(value))
    }
}

/// Validates an external tmux session name (`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`):
/// forbids whitespace, semicolons, quotes, control characters, `$`, `.`, `:`,
/// and leading `-` so session names cannot inject tmux commands or flags.
pub fn validate_tmux_session_name(name: &str) -> Result<(), &'static str> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err("invalid_tmux_session");
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err("invalid_tmux_session");
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err("invalid_tmux_session");
    }
    Ok(())
}

/// Narrow legacy-upgrade predicate for pre-hardening persisted `state.json`
/// files where `Host::new` auto-generated `sanctuary-<execution>` for any
/// valid `ExecutionId` (including dotted/special scalar characters such as
/// `team.one`, `team+one`, `team@one`, `team:one`, and IDs up to the 128-byte
/// `is_scalar` limit -> 138 bytes total). Strictly refuses any name that does
/// not match `sanctuary-<execution>` verbatim or any invalid `ExecutionId`.
pub fn is_legacy_generated_tmux_session_name(execution: &str, name: &str) -> bool {
    ExecutionId::parse(execution).is_ok() && name.strip_prefix("sanctuary-") == Some(execution)
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Notice {
    pub id: String,
    pub reference: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prompt: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub urgent: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub interrupt: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub coalesce_key: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub coalesced_count: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub preserve_prompt: bool,
}

/// Exact host-internal origin and generation attached to internally generated
/// queued notices (`goal_nudge`, `goal_step`, `reminder`) so provably obsolete
/// queued items can be suppressed strictly by exact origin + generation (never
/// by ID prefix, and never touching external/user/ingress/hook notices).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InternalNoticeOrigin {
    /// `"goal_nudge"` | `"goal_step"` | `"reminder"`
    pub kind: String,
    /// Exact `goal.spec.id` or `reminder.id`.
    pub origin_id: String,
    /// Monotonic host-assigned generation distinguishing replacement goals or
    /// reminders even if they reuse the same `origin_id`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub generation: u64,
    /// Active step index (`goal.current_index`) for `"goal_nudge"` / `"goal_step"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_index: Option<i64>,
    /// Durable invalidation latch stamped onto protected in-flight `"reminder"`
    /// interactive items when their definition is removed, cleared, or replaced,
    /// so claim release / restart suppresses them while distinguishing naturally
    /// retired one-shot reminders (`invalidated == false`).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub invalidated: bool,
}

impl InternalNoticeOrigin {
    #[must_use]
    pub fn goal_nudge(goal_id: &str, generation: u64, step_index: i64) -> Self {
        Self {
            kind: "goal_nudge".to_owned(),
            origin_id: goal_id.to_owned(),
            generation,
            step_index: Some(step_index),
            invalidated: false,
        }
    }

    #[must_use]
    pub fn goal_step(goal_id: &str, generation: u64, step_index: i64) -> Self {
        Self {
            kind: "goal_step".to_owned(),
            origin_id: goal_id.to_owned(),
            generation,
            step_index: Some(step_index),
            invalidated: false,
        }
    }

    #[must_use]
    pub fn reminder(reminder_id: &str, generation: u64) -> Self {
        Self {
            kind: "reminder".to_owned(),
            origin_id: reminder_id.to_owned(),
            generation,
            step_index: None,
            invalidated: false,
        }
    }

    /// Strict structural validation for persisted `internal_origin` metadata:
    /// requires a recognized kind, non-empty `origin_id`, non-negative
    /// `step_index` for goal origins (`!invalidated` for `"goal_step"`, while
    /// `"goal_nudge"` permits durable `invalidated` on interactive items;
    /// headless records continue rejecting `invalidated` in `validate_state`),
    /// and `step_index == None` for reminder origins.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        if self.origin_id.is_empty() {
            return false;
        }
        match self.kind.as_str() {
            "goal_nudge" => self.step_index.is_some_and(|idx| idx >= 0),
            "goal_step" => self.step_index.is_some_and(|idx| idx >= 0) && !self.invalidated,
            "reminder" => self.step_index.is_none(),
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub notice: Notice,
    pub digest: String,
    pub sequence: u64,
    pub state: WireRecordState,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub native_accepted: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub native_session: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub native_turn: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub native_receipt: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub outcome: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub effective_urgent: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub effective_interrupt: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_origin: Option<InternalNoticeOrigin>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub suppressed: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub version: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notice_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission: Option<GoRawJson>,
    pub execution: String,
    pub runner_instance: String,
    pub adapter: String,
    pub selection: Selection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_selection: Option<Selection>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub revert_on_event: String,
    pub epoch: u64,
    pub sequence: u64,
    #[serde(with = "crate::codec::empty_enum")]
    pub fence: Option<WireFence>,
    pub records: GoSlice<Record>,
    pub stop_requested: bool,
    #[serde(with = "crate::codec::empty_enum")]
    pub input_state: Option<WireInputState>,
    pub security_stopped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<ProtocolState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notification: Option<GoRawJson>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub debug_attach: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debug: Option<GoRawJson>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::codec::empty_enum::deserialize"
    )]
    pub mode: Option<WireMode>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::codec::empty_enum::deserialize"
    )]
    pub access_mode: Option<WireAccessMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub features: Option<Features>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::codec::empty_enum::deserialize"
    )]
    pub interactive_backend: Option<WireInteractiveBackend>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub interactive_scrollback_lines: i64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::codec::empty_enum::deserialize"
    )]
    pub interactive_scroll_mode: Option<WireScrollMode>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub interactive_detach_key: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::codec::empty_enum::deserialize"
    )]
    pub interactive_delivery: Option<WireInteractiveDelivery>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tmux_session: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub native_session: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub acp_session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acp_inflight: Option<AcpInflightTurn>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal: Option<GoalStatus>,
    #[serde(default, skip_serializing_if = "GoSlice::is_empty")]
    pub unstuck_events: GoSlice<UnstuckEvent>,
    #[serde(default, skip_serializing_if = "GoSlice::is_empty")]
    pub wake_hooks: GoSlice<WakeHook>,
    #[serde(default, skip_serializing_if = "GoSlice::is_empty")]
    pub reminders: GoSlice<Reminder>,
    #[serde(default, skip_serializing_if = "GoSlice::is_empty")]
    pub pending_interactive: GoSlice<InteractiveQueueItem>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub background_work: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub runner_pid: i64,
    /// RFC 3339 start instant of `runner_pid`, recorded with the PID so
    /// liveness probes can reject a recycled PID (absent in legacy state).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub runner_started_at: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub frozen: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub frozen_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub freeze_reason: String,
    #[serde(default, skip_serializing_if = "GoSlice::is_empty")]
    pub frozen_pids: GoSlice<i64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::codec::empty_enum::deserialize"
    )]
    pub pre_freeze_fence: Option<WireFence>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub wait_subscribers: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_status: Option<crate::osc7501::ProgramStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_attachments: Option<StartupAttachments>,
    #[serde(default, skip_serializing_if = "GoSlice::is_empty")]
    pub ingress: GoSlice<IngressStatus>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub item_rev_seq: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub internal_gen_seq: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub starvation_episode_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starvation: Option<QueueStarvationFinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_pty_submit: Option<PendingPtySubmit>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_pty_submits: Vec<PendingPtySubmit>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session_id: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub coalesced_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusive_consumer: Option<ExclusiveConsumer>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProtocolState {
    pub boundary_version: i64,
    pub observed_release: String,
    pub checkpoint: GoRawJson,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub refusal: String,
    pub wire_sequence: u64,
    pub pending: GoSlice<WireAction>,
    pub view: DriverView,
    #[serde(skip_serializing_if = "GoSlice::is_empty")]
    pub attention: GoSlice<DriverAttention>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<DriverUsage>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WireAction {
    pub sequence: u64,
    pub key: String,
    pub input_id: String,
    pub data: GoBytes,
    pub digest: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub receipt: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Features {
    pub auto_unstuck: bool,
    pub auto_supervisor_hook: bool,
    pub goal_chain: bool,
    pub agent_self_goals: bool,
    pub wake_hooks: bool,
    pub reminders: bool,
    pub model_switch: bool,
    pub live_mode_switch: bool,
    pub external_attach: bool,
    pub external_prompt: bool,
    pub external_goals: bool,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::codec::empty_enum::deserialize"
    )]
    pub interactive_backend: Option<WireInteractiveBackend>,
    #[serde(skip_serializing_if = "is_zero")]
    pub interactive_scrollback_lines: i64,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::codec::empty_enum::deserialize"
    )]
    pub interactive_scroll_mode: Option<WireScrollMode>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub interactive_detach_key: String,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::codec::empty_enum::deserialize"
    )]
    pub interactive_delivery: Option<WireInteractiveDelivery>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GlobalConfig {
    pub default_access: WireAccessMode,
    pub max_access: WireAccessMode,
    pub features: Features,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct InteractiveQueueItem {
    pub id: String,
    pub source: String,
    pub prompt: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub urgent: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub interrupt: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub first_pending_at: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub rev: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub coalesce_key: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub coalesced_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_origin: Option<InternalNoticeOrigin>,
}

/// Host-enforced opt-in exclusive consumer lease for stateless `exec-loop`
/// consumers (`HS-RSHELL-018`). Omitted from legacy sessions (`None`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExclusiveConsumer {
    pub consumer_id: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub pid: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub started_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_acked_delivery_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_acked_item_id: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub last_acked_item_rev: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub active_turn_id: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub active_turn_rev: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct QueueStarvationFinding {
    pub episode_id: u64,
    pub oldest_age_ms: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub oldest_item_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub blocking_reason: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub first_seen_at: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub updated_at: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub escalated: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub escalation_status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub escalation_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub escalation_notice_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub escalation_payload: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub escalation_rendered: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_escalation_error: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PendingPtySubmitItem {
    pub id: String,
    pub rev: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub created_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prompt_digest: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PendingSubmitPhase {
    Pasted,
    Submit,
    /// Legacy persisted marker whose `"phase"` field was omitted (or empty).
    /// Semantically identical to `Submit` (submit-uncertain), while re-serializing
    /// with `"phase"` omitted so capacity-boundary legacy snapshots never expand.
    #[default]
    LegacyOmitted,
}

impl PendingSubmitPhase {
    pub const fn is_legacy_omitted(&self) -> bool {
        matches!(self, Self::LegacyOmitted)
    }

    pub const fn is_pasted(self) -> bool {
        matches!(self, Self::Pasted)
    }

    pub const fn is_submit_uncertain(self) -> bool {
        matches!(self, Self::Submit | Self::LegacyOmitted)
    }
}

impl Serialize for PendingSubmitPhase {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Pasted => serializer.serialize_str("pasted"),
            Self::Submit => serializer.serialize_str("submit"),
            Self::LegacyOmitted => serializer.serialize_str(""),
        }
    }
}

impl<'de> Deserialize<'de> for PendingSubmitPhase {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "pasted" => Ok(Self::Pasted),
            "submit" => Ok(Self::Submit),
            "" => Ok(Self::LegacyOmitted),
            other => Err(serde::de::Error::unknown_variant(
                other,
                &["pasted", "submit"],
            )),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PendingPtySubmit {
    pub token: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<PendingPtySubmitItem>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub created_at: String,
    /// Fixed-width lifecycle phase: `"pasted"` (Phase-1 reservation persisted
    /// BEFORE paste; blocks blind Tier-2 re-paste across restart while keeping
    /// Tier-1 recovery open) or `"submit"` (Phase-2 Enter in-flight; blocks
    /// BOTH tiers across restart). Legacy omitted phase preserves omitted wire
    /// representation with submit-uncertain semantics.
    #[serde(default, skip_serializing_if = "PendingSubmitPhase::is_legacy_omitted")]
    pub phase: PendingSubmitPhase,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Reminder {
    pub id: String,
    pub prompt: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub every_seconds: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub after_seconds: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub trigger_event: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub next_fire_at: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_fired_at: String,
    pub fired_count: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub once: bool,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub generation: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WakeHook {
    pub id: String,
    #[serde(skip_serializing_if = "GoSlice::is_empty")]
    pub events: GoSlice<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub target_execution: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub target_socket: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tmux_session: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub command: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub prompt_template: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub once: bool,
    pub fired_count: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_fired_at: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_trigger_key: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_delivery_error: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UnstuckEvent {
    pub rule_id: String,
    pub action: String,
    pub payload: String,
    pub attempt: i64,
    pub timestamp: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct StandaloneTmuxFreezeRecord {
    pub session: String,
    pub pane_pid: i64,
    pub pids: GoSlice<i64>,
    pub frozen_at: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FallbackFreezeRecord {
    pub execution: String,
    pub reason: String,
    pub frozen_at: String,
    pub pids: GoSlice<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DoctorFinding {
    pub code: String,
    pub severity: String,
    pub execution: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub subject: String,
    pub detail: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub hint: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DoctorSessionStatus {
    pub execution: String,
    pub host_socket_exists: bool,
    pub host_alive: bool,
    pub runner_alive: bool,
    #[serde(skip_serializing_if = "is_zero")]
    pub runner_pid: i64,
    pub wake_hook_count: i64,
    pub broken_symlinks: i64,
    pub finding_count: i64,
    #[serde(default, skip_serializing_if = "GoSlice::is_empty")]
    pub ingress: GoSlice<IngressStatus>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DoctorReport {
    pub home_dir: String,
    pub checked_at: String,
    pub sessions_total: i64,
    pub active_sessions: i64,
    pub healthy: bool,
    pub error_count: i64,
    pub warn_count: i64,
    pub findings: GoSlice<DoctorFinding>,
    pub sessions: GoSlice<DoctorSessionStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clis: Option<GoRawJson>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionSummary {
    pub execution: String,
    pub adapter: String,
    pub mode: WireMode,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::codec::empty_enum::deserialize"
    )]
    pub interactive_backend: Option<WireInteractiveBackend>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tmux_session: String,
    #[serde(with = "crate::codec::empty_enum")]
    pub input_state: Option<WireInputState>,
    #[serde(with = "crate::codec::empty_enum")]
    pub fence: Option<WireFence>,
    pub epoch: u64,
    pub bg_children: i64,
    #[serde(with = "crate::codec::empty_enum")]
    pub goal_status: Option<WireGoalState>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub goal_paused: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub goal_objective: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub native_session: String,
    pub runner_alive: bool,
    pub host_alive: bool,
    #[serde(skip_serializing_if = "is_zero")]
    pub runner_pid: i64,
    pub unstuck_count: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub frozen: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub freeze_reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GoalStep {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub id: String,
    pub objective: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub check_cmd: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub axiloom_story: String,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::codec::empty_enum::deserialize"
    )]
    pub state: Option<WireGoalStepState>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GoalSpec {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub objective: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub check_cmd: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub axiloom_story: String,
    #[serde(skip_serializing_if = "GoSlice::is_empty")]
    pub steps: GoSlice<GoalStep>,
    #[serde(skip_serializing_if = "is_zero")]
    pub grace_ms: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub max_nudges: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub self_goal: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GoalStatus {
    pub spec: GoalSpec,
    #[serde(skip_serializing_if = "GoSlice::is_empty")]
    pub steps: GoSlice<GoalStep>,
    pub current_index: i64,
    pub state: WireGoalState,
    #[serde(skip_serializing_if = "is_zero")]
    pub completed: bool,
    pub nudges_sent: i64,
    pub active_background_work: i64,
    pub predicate_satisfied: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_reason: String,
    #[serde(default = "zero_time", serialize_with = "crate::codec::serialize_time")]
    pub idle_since: String,
    #[serde(default = "zero_time", serialize_with = "crate::codec::serialize_time")]
    pub last_nudge_at: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub generation: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub paused: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub paused_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pause_reason: String,
}

/// Maximum UTF-8 byte length of a persisted `GoalStatus.pause_reason` (`REG-001`, `HS-RSHELL-020`).
pub const MAX_GOAL_PAUSE_REASON_BYTES: usize = 256;

/// Returns `true` iff `c` is disallowed in a `goal.pause` reason: any Unicode
/// control character (C0/C1), Unicode line/paragraph separator (`U+2028`/`U+2029`),
/// or Unicode bidirectional formatting control (`U+061C`, `U+200E..=U+200F`,
/// `U+202A..=U+202E`, `U+2066..=U+2069`).
#[must_use]
pub const fn is_disallowed_goal_pause_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{2028}'
                | '\u{2029}'
                | '\u{061C}'
                | '\u{200E}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// Validates raw `goal.pause` reason BEFORE trimming (so surrounding control,
/// bidi, or line-separator bytes are rejected fail-closed), then trims
/// surrounding whitespace and enforces `<= MAX_GOAL_PAUSE_REASON_BYTES`.
pub fn normalize_goal_pause_reason(raw: &str) -> Result<String, &'static str> {
    if raw.chars().any(is_disallowed_goal_pause_char) {
        return Err("invalid_request");
    }
    let trimmed = raw.trim();
    if trimmed.len() > MAX_GOAL_PAUSE_REASON_BYTES {
        return Err("invalid_request");
    }
    Ok(trimmed.to_owned())
}

/// Validates a persisted `GoalStatus.pause_reason` (already trimmed, bounded,
/// and free of control, line-separator, and bidi formatting characters).
#[must_use]
pub fn validate_stored_goal_pause_reason(stored: &str) -> bool {
    !stored.chars().any(is_disallowed_goal_pause_char)
        && stored.trim() == stored
        && stored.len() <= MAX_GOAL_PAUSE_REASON_BYTES
}

/// Strict RFC 3339 timestamp validator (`YYYY-MM-DDTHH:MM:SS(.frac)?(Z|[+-]HH:MM)`)
/// with calendar and clock bounds and zero control/whitespace characters.
#[must_use]
pub fn is_valid_goal_pause_timestamp(ts: &str) -> bool {
    let b = ts.as_bytes();
    if b.len() < 20 || b.len() > 64 || !b.is_ascii() {
        return false;
    }
    let parse_u32 = |slice: &[u8]| -> Option<u32> {
        let mut acc = 0u32;
        for &byte in slice {
            if !byte.is_ascii_digit() {
                return None;
            }
            acc = acc.checked_mul(10)?.checked_add(u32::from(byte - b'0'))?;
        }
        Some(acc)
    };
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return false;
    }
    let Some(year) = parse_u32(&b[0..4]) else { return false };
    let Some(month) = parse_u32(&b[5..7]) else { return false };
    let Some(day) = parse_u32(&b[8..10]) else { return false };
    let Some(hour) = parse_u32(&b[11..13]) else { return false };
    let Some(min) = parse_u32(&b[14..16]) else { return false };
    let Some(sec) = parse_u32(&b[17..19]) else { return false };
    if year == 0 || !(1..=12).contains(&month) || hour > 23 || min > 59 || sec > 59 {
        return false;
    }
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    if day == 0 || day > max_day {
        return false;
    }
    let mut pos = 19;
    if b.get(pos) == Some(&b'.') {
        pos += 1;
        let frac_start = pos;
        while pos < b.len() && b[pos].is_ascii_digit() {
            pos += 1;
        }
        let frac_len = pos - frac_start;
        if frac_len == 0 || frac_len > 9 {
            return false;
        }
    }
    match b.get(pos) {
        Some(b'Z') => pos + 1 == b.len(),
        Some(b'+' | b'-') => {
            if pos + 6 != b.len() || b[pos + 3] != b':' {
                return false;
            }
            let Some(oh) = parse_u32(&b[pos + 1..pos + 3]) else { return false };
            let Some(om) = parse_u32(&b[pos + 4..pos + 6]) else { return false };
            oh <= 23 && om <= 59
        }
        _ => false,
    }
}

impl GoalStatus {
    /// Returns the objective for the active GoalChain step when `steps` is
    /// non-empty, falling back to `spec.objective` when `steps` is empty or the
    /// indexed step has an empty objective.
    #[must_use]
    pub fn active_objective(&self) -> &str {
        if !self.steps.is_empty() {
            if let Some(step) = usize::try_from(self.current_index)
                .ok()
                .and_then(|i| self.steps.get(i))
            {
                let obj = step.objective.trim();
                if !obj.is_empty() {
                    return obj;
                }
            }
            if (self.completed || self.state == WireGoalState::Satisfied)
                && let Some(last) = self.steps.last()
            {
                let obj = last.objective.trim();
                if !obj.is_empty() {
                    return obj;
                }
            }
        }
        self.spec.objective.as_str()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SeatAttachment {
    pub slot: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub required: bool,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
}

impl<'de> Deserialize<'de> for SeatAttachment {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            slot: String,
            #[serde(default)]
            required: bool,
            #[serde(default, deserialize_with = "deserialize_unique_strings")]
            params: BTreeMap<String, String>,
        }

        struct AttachmentVisitor;
        impl<'de> de::Visitor<'de> for AttachmentVisitor {
            type Value = SeatAttachment;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a seat attachment object")
            }

            fn visit_map<M: de::MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                let Fields { slot, required, params } =
                    Fields::deserialize(de::value::MapAccessDeserializer::new(map))?;
                Ok(SeatAttachment { slot, required, params })
            }
        }
        deserializer.deserialize_map(AttachmentVisitor)
    }
}

fn deserialize_unique_strings<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, String>, D::Error> {
    struct UniqueStrings;
    impl<'de> de::Visitor<'de> for UniqueStrings {
        type Value = BTreeMap<String, String>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an object with unique keys and string values")
        }

        fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut params = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, String>()? {
                match params.entry(key) {
                    std::collections::btree_map::Entry::Vacant(entry) => { entry.insert(value); }
                    std::collections::btree_map::Entry::Occupied(entry) => {
                        return Err(de::Error::custom(format!("duplicate map key {:?}", entry.key())));
                    }
                }
            }
            Ok(params)
        }
    }
    deserializer.deserialize_map(UniqueStrings)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AttachmentDiagnostic {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub code: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub message: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub hint: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StartupAttachmentResult {
    pub slot: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub provider: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub required: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "GoSlice::is_empty")]
    pub env_keys: GoSlice<String>,
    #[serde(skip_serializing_if = "GoSlice::is_empty")]
    pub warnings: GoSlice<AttachmentDiagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<AttachmentDiagnostic>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StartupAttachments {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ts: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub seat: String,
    pub overall_status: String,
    #[serde(default, skip_serializing_if = "GoSlice::is_empty")]
    pub attachments: GoSlice<StartupAttachmentResult>,
}

/// Live status of a supervised `attachment-ingress/v1` bridge child surfaced
/// in `status` JSON and `doctor` checks.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IngressStatus {
    pub slot: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub provider: String,
    /// `"running"` | `"restarting"` | `"stopped"`
    pub state: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub pid: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub restarts: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_event_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_error: String,
}

/// One host-approved `ingress[]` entry emitted by `curator attachment resolve`
/// (legacy compat: `haligward attachment resolve`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResolvedIngressEntry {
    pub slot: String,
    pub provider: String,
    pub executable: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_unique_strings")]
    pub env: BTreeMap<String, String>,
}

/// `curator-attachments-resolved/v1` (legacy compat:
/// `haligward-attachments-resolved/v1`) payload emitted by
/// `curator attachment resolve --seat <seat> --json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResolvedAttachments {
    pub protocol: String,
    pub seat: String,
    #[serde(default)]
    pub startup_attachments: Option<StartupAttachments>,
    #[serde(default)]
    pub ingress: Vec<ResolvedIngressEntry>,
}

/// Inbound JSONL event (`attachment-ingress/v1`) emitted on child `stdout`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IngressEvent {
    pub protocol: String,
    pub id: String,
    pub prompt: String,
    #[serde(default)]
    pub reference: String,
    #[serde(default)]
    pub urgent: bool,
}

/// Outbound JSONL ack (`attachment-ingress/v1`) written to child `stdin`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngressAck {
    pub id: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LaunchSpec {
    pub version: String,
    pub seat: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub environment: String,
    pub harness: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub model: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub effort: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub permissions: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cwd: String,
    #[serde(skip_serializing_if = "GoSlice::is_empty")]
    pub workspaces: GoSlice<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub resume: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub supervisor: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub backend: String,
    #[serde(skip_serializing_if = "GoSlice::is_empty")]
    pub tags: GoSlice<String>,
    /// `""` (interactive), `"interactive"` or `"headless"`; omitted when empty
    /// so specs without it keep the exact 13-field JSON shape.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mode: String,
    /// Forwarded verbatim after `--` to `haligward run`; omitted when empty.
    #[serde(skip_serializing_if = "GoSlice::is_empty")]
    pub extra_args: GoSlice<String>,
    #[serde(default, skip_serializing_if = "GoSlice::is_empty")]
    pub attachments: GoSlice<SeatAttachment>,
    /// `""` (`auto`), `"auto"`, or `"wait_only"`; omitted when empty.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub interactive_delivery: String,
    /// Optional per-seat `"ui"` mini-brandbook override (`DIR-264`). Strictly
    /// validated by the CLI TUI theme resolver (`deny_unknown_fields`); retained
    /// opaquely here so `up` never breaks on UI overrides while keeping strict
    /// `deny_unknown_fields` on all other `LaunchSpec` keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RuntimeSnapshot {
    pub version: String,
    pub seat: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_conversation_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub profile_rev: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub started_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_status: Option<i64>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub quarantined_conversation_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub quarantined_reason: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub quarantined_at: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Selection {
    pub vendor: String,
    pub model: String,
    pub reasoning: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DriverView {
    #[serde(rename = "InputID")]
    pub input_id: String,
    #[serde(rename = "Activity", with = "crate::codec::empty_enum")]
    pub activity: Option<WireInputState>,
    #[serde(rename = "NativeSession")]
    pub native_session: String,
    #[serde(rename = "CurrentTurn")]
    pub current_turn: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct DriverAttention {
    pub kind: String,
    pub key: String,
    pub class: String,
    pub owner_only: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct DriverUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub native_session: String,
    pub native_turn: String,
}

/// Maximum byte length of a persisted ACP `sessionId` (`SPEC-013` `HS-ACP-002`).
pub const MAX_ACP_SESSION_ID_BYTES: usize = 256;
/// Maximum byte length of an ACP attach prompt correlation `req_id` (`HS-ACP-008`).
pub const MAX_ACP_REQ_ID_BYTES: usize = 64;
/// Maximum byte length of a runtime model identifier (`DIR-259`).
pub const MAX_ACP_MODEL_ID_BYTES: usize = 128;
/// Maximum serialized UTF-8 JSON size of one `AcpAttachEvent` before Base64
/// framing (`<= 43,723 B` inside `MAX_FRAME_BYTES = 65_536`, `HS-ACP-008`).
pub const MAX_ACP_ATTACH_EVENT_BYTES: usize = 32_768;
/// Maximum UTF-8 byte length per chunk when splitting long ACP text events.
pub const MAX_ACP_TEXT_CHUNK_BYTES: usize = 16_384;
/// Maximum serialized UTF-8 JSON size of a `PromptAck` / `SetModelAck` event (`HS-ACP-008`).
pub const MAX_ACP_PROMPT_ACK_JSON_BYTES: usize = 1024;

/// Validates an ACP `sessionId` (`1..=256` bytes, zero ASCII control bytes `< 0x20` or `0x7f`).
pub fn validate_acp_session_id(id: &str) -> Result<(), &'static str> {
    if id.is_empty()
        || id.len() > MAX_ACP_SESSION_ID_BYTES
        || id.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("acp_protocol_error");
    }
    Ok(())
}

/// Validates a runtime model identifier (`1..=128` bytes, no ASCII control bytes `< 0x20` or `0x7f`).
pub fn validate_acp_model_id(id: &str) -> Result<(), &'static str> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed.len() != id.len()
        || id.len() > MAX_ACP_MODEL_ID_BYTES
        || id.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("invalid_model_selection");
    }
    Ok(())
}

/// Validates an ACP attach prompt correlation `req_id` (`1..=64` ASCII `[A-Za-z0-9._-]`).
pub fn validate_acp_req_id(id: &str) -> Result<(), &'static str> {
    if id.is_empty()
        || id.len() > MAX_ACP_REQ_ID_BYTES
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("invalid_frame");
    }
    Ok(())
}

/// Truncates `s` to at most `max_bytes` along a valid UTF-8 character boundary.
pub fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Splits `text` into valid UTF-8 slices each at most `max_bytes` bytes long.
pub fn split_utf8_chunks(text: &str, max_bytes: usize) -> Vec<&str> {
    let cap = max_bytes.max(4);
    if text.is_empty() {
        return vec![""];
    }
    let mut chunks = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let piece = truncate_utf8_bytes(rest, cap);
        chunks.push(piece);
        rest = &rest[piece.len()..];
    }
    chunks
}

/// Durable pending-intent record persisted BEFORE writing `session/prompt` to
/// an ACP child's `stdin` (`SPEC-013` `HS-ACP-005`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AcpInflightTurn {
    pub item_id: String,
    pub item_rev: u64,
    pub source: String,
    pub acp_session_id: String,
    pub rpc_id: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub started_at: String,
}

/// Runtime-agnostic slash command advertised by a structured backend (`DIR-259`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SlashCommand {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub input_hint: String,
}

/// Runtime-agnostic model option advertised by a structured backend (`DIR-259`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ModelOption {
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
}

/// Runtime-agnostic turn / session token & quota metering snapshot (`DIR-259`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TurnUsage {
    pub input_tokens: u64,
    pub cached_tokens: u64,
    pub output_tokens: u64,
    pub turns: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_remaining_pct: Option<u8>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub quota_reset_at: String,
}

/// Bounded preview of one waiting item in the unified interactive queue
/// surfaced by v2 `AcpAttachEvent::QueueSnapshot` (`DIR-264`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct QueuedPromptPreview {
    pub id: String,
    pub rev: u64,
    pub source: String,
    pub preview: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub urgent: bool,
}

/// Structured client->host prompt submission payload carried inside
/// `AttachFrame { kind: "prompt", data: <UTF-8 JSON> }` (`HS-ACP-008`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcpPromptSubmit {
    pub req_id: String,
    pub text: String,
}

/// Structured client->host runtime model switch payload carried inside
/// `AttachFrame { kind: "set_model", data: <UTF-8 JSON> }` (`DIR-259`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcpSetModelSubmit {
    pub req_id: String,
    pub model_id: String,
}

/// Structured client->host immediate-promote request (`Alt+M`) carried inside
/// `AttachFrame { kind: "promote_queued", data: <UTF-8 JSON> }` (`DIR-264`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcpPromoteQueuedSubmit {
    pub req_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub item_id: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub item_rev: u64,
}

/// Structured host->client event payload carried inside
/// `AttachFrame { kind: "acp_event", data: <UTF-8 JSON> }` (`HS-ACP-008`, `DIR-259`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum AcpAttachEvent {
    ReplayEnd {
        seq: u64,
        input_state: WireInputState,
        queued: usize,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        acp_session_id: String,
    },
    Status {
        seq: u64,
        input_state: WireInputState,
        queued: usize,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        acp_session_id: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        detail: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        model: String,
    },
    TurnStart {
        seq: u64,
        turn_id: String,
        source: String,
        text: String,
        #[serde(default, skip_serializing_if = "is_zero")]
        continuation: bool,
    },
    ThoughtChunk {
        seq: u64,
        turn_id: String,
        text: String,
    },
    AssistantChunk {
        seq: u64,
        turn_id: String,
        text: String,
    },
    ToolCall {
        seq: u64,
        turn_id: String,
        tool_call_id: String,
        title: String,
        status: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        kind: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        detail: String,
    },
    TurnEnd {
        seq: u64,
        turn_id: String,
        stop_reason: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        error: String,
    },
    SystemNotice {
        seq: u64,
        level: String,
        text: String,
    },
    PromptAck {
        seq: u64,
        req_id: String,
        accepted: bool,
        code: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        detail: String,
    },
    AvailableCommands {
        seq: u64,
        #[serde(default)]
        commands: Vec<SlashCommand>,
    },
    ModelInfo {
        seq: u64,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        current_model: String,
        #[serde(default)]
        available_models: Vec<ModelOption>,
    },
    UsageUpdate {
        seq: u64,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        model: String,
        #[serde(default)]
        turn: TurnUsage,
        #[serde(default)]
        session: TurnUsage,
    },
    SetModelAck {
        seq: u64,
        req_id: String,
        accepted: bool,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        model_id: String,
        code: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        detail: String,
    },
    /// Explicit v2 daemon capability advertisement (`DIR-264`), enabling safe
    /// feature gating against both pre-DIR-259 v1 daemons and DIR-259 v2 daemons.
    Capabilities {
        seq: u64,
        #[serde(default, skip_serializing_if = "is_zero")]
        supports_promote_queued: bool,
    },
    /// Monotonically versioned waiting-queue preview (`DIR-264`, v2-only).
    QueueSnapshot {
        seq: u64,
        version: u64,
        total_queued: usize,
        #[serde(default)]
        items: Vec<QueuedPromptPreview>,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        promotable_human_id: String,
        #[serde(default, skip_serializing_if = "is_zero")]
        promotable_human_rev: u64,
    },
    /// Private per-request acknowledgement for `promote_queued` (`DIR-264`, v2-only).
    PromoteAck {
        seq: u64,
        req_id: String,
        accepted: bool,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        item_id: String,
        #[serde(default, skip_serializing_if = "is_zero")]
        item_rev: u64,
        code: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        detail: String,
    },
}

impl AcpAttachEvent {
    pub fn seq(&self) -> u64 {
        match self {
            Self::ReplayEnd { seq, .. }
            | Self::Status { seq, .. }
            | Self::TurnStart { seq, .. }
            | Self::ThoughtChunk { seq, .. }
            | Self::AssistantChunk { seq, .. }
            | Self::ToolCall { seq, .. }
            | Self::TurnEnd { seq, .. }
            | Self::SystemNotice { seq, .. }
            | Self::PromptAck { seq, .. }
            | Self::AvailableCommands { seq, .. }
            | Self::ModelInfo { seq, .. }
            | Self::UsageUpdate { seq, .. }
            | Self::SetModelAck { seq, .. }
            | Self::Capabilities { seq, .. }
            | Self::QueueSnapshot { seq, .. }
            | Self::PromoteAck { seq, .. } => *seq,
        }
    }

    pub fn set_seq(&mut self, next: u64) {
        match self {
            Self::ReplayEnd { seq, .. }
            | Self::Status { seq, .. }
            | Self::TurnStart { seq, .. }
            | Self::ThoughtChunk { seq, .. }
            | Self::AssistantChunk { seq, .. }
            | Self::ToolCall { seq, .. }
            | Self::TurnEnd { seq, .. }
            | Self::SystemNotice { seq, .. }
            | Self::PromptAck { seq, .. }
            | Self::AvailableCommands { seq, .. }
            | Self::ModelInfo { seq, .. }
            | Self::UsageUpdate { seq, .. }
            | Self::SetModelAck { seq, .. }
            | Self::Capabilities { seq, .. }
            | Self::QueueSnapshot { seq, .. }
            | Self::PromoteAck { seq, .. } => *seq = next,
        }
    }

    /// Builds a `PromptAck` guaranteed to serialize within
    /// `MAX_ACP_PROMPT_ACK_JSON_BYTES` (`1024 B`) even under worst-case JSON
    /// escaping (e.g. 512 quotation marks in `detail`).
    pub fn prompt_ack(
        seq: u64,
        req_id: impl Into<String>,
        accepted: bool,
        code: impl Into<String>,
        detail: &str,
    ) -> Self {
        let req_id = truncate_utf8_bytes(&req_id.into(), MAX_ACP_REQ_ID_BYTES).to_owned();
        let code = truncate_utf8_bytes(&code.into(), 64).to_owned();
        let mut max_detail = detail.len().min(512);
        loop {
            let candidate = Self::PromptAck {
                seq,
                req_id: req_id.clone(),
                accepted,
                code: code.clone(),
                detail: truncate_utf8_bytes(detail, max_detail).to_owned(),
            };
            if serde_json::to_vec(&candidate)
                .is_ok_and(|raw| raw.len() <= MAX_ACP_PROMPT_ACK_JSON_BYTES)
                || max_detail == 0
            {
                return candidate;
            }
            max_detail /= 2;
        }
    }

    /// Builds a `SetModelAck` guaranteed to serialize within
    /// `MAX_ACP_PROMPT_ACK_JSON_BYTES` (`1024 B`) even under worst-case escaping.
    pub fn set_model_ack(
        seq: u64,
        req_id: impl Into<String>,
        accepted: bool,
        model_id: impl Into<String>,
        code: impl Into<String>,
        detail: &str,
    ) -> Self {
        let req_id = truncate_utf8_bytes(&req_id.into(), MAX_ACP_REQ_ID_BYTES).to_owned();
        let model_id = truncate_utf8_bytes(&model_id.into(), MAX_ACP_MODEL_ID_BYTES).to_owned();
        let code = truncate_utf8_bytes(&code.into(), 64).to_owned();
        let mut max_detail = detail.len().min(512);
        loop {
            let candidate = Self::SetModelAck {
                seq,
                req_id: req_id.clone(),
                accepted,
                model_id: model_id.clone(),
                code: code.clone(),
                detail: truncate_utf8_bytes(detail, max_detail).to_owned(),
            };
            if serde_json::to_vec(&candidate)
                .is_ok_and(|raw| raw.len() <= MAX_ACP_PROMPT_ACK_JSON_BYTES)
                || max_detail == 0
            {
                return candidate;
            }
            max_detail /= 2;
        }
    }

    /// Builds a `PromoteAck` guaranteed to serialize within
    /// `MAX_ACP_PROMPT_ACK_JSON_BYTES` (`1024 B`) even under worst-case escaping.
    pub fn promote_ack(
        seq: u64,
        req_id: impl Into<String>,
        accepted: bool,
        item_id: impl Into<String>,
        item_rev: u64,
        code: impl Into<String>,
        detail: &str,
    ) -> Self {
        let req_id = truncate_utf8_bytes(&req_id.into(), MAX_ACP_REQ_ID_BYTES).to_owned();
        let item_id = truncate_utf8_bytes(&item_id.into(), 128).to_owned();
        let code = truncate_utf8_bytes(&code.into(), 64).to_owned();
        let mut max_detail = detail.len().min(512);
        loop {
            let candidate = Self::PromoteAck {
                seq,
                req_id: req_id.clone(),
                accepted,
                item_id: item_id.clone(),
                item_rev,
                code: code.clone(),
                detail: truncate_utf8_bytes(detail, max_detail).to_owned(),
            };
            if serde_json::to_vec(&candidate)
                .is_ok_and(|raw| raw.len() <= MAX_ACP_PROMPT_ACK_JSON_BYTES)
                || max_detail == 0
            {
                return candidate;
            }
            max_detail /= 2;
        }
    }
}

/// Encodes one `AcpAttachEvent` into an `AttachFrame { kind: "acp_event" }`,
/// enforcing BOTH `MAX_ACP_ATTACH_EVENT_BYTES` (`32_768 B`) and the newline-
/// inclusive `MAX_FRAME_BYTES` (`65_536 B`) IPC wire ceiling (`HS-ACP-008`).
pub fn encode_acp_attach_frame(event: &AcpAttachEvent) -> Result<AttachFrame, &'static str> {
    let payload = serde_json::to_vec(event).map_err(|_| "invalid_frame")?;
    if payload.len() > MAX_ACP_ATTACH_EVENT_BYTES {
        return Err("frame_too_large");
    }
    let frame = AttachFrame {
        kind: "acp_event".to_owned(),
        data: GoBytes::from(payload),
        rows: 0,
        cols: 0,
    };
    let wire = to_go_json(&frame).map_err(|_| "invalid_frame")?;
    if wire.len().saturating_add(1) > MAX_FRAME_BYTES {
        return Err("frame_too_large");
    }
    Ok(frame)
}

/// Encodes and preflights a client `AcpPromptSubmit` into an
/// `AttachFrame { kind: "prompt" }`, enforcing `validate_acp_req_id` and the
/// exact serialized JSON+Base64+newline `MAX_FRAME_BYTES` ceiling (`HS-ACP-008`).
pub fn encode_acp_prompt_frame(submit: &AcpPromptSubmit) -> Result<AttachFrame, &'static str> {
    validate_acp_req_id(&submit.req_id)?;
    let payload = serde_json::to_vec(submit).map_err(|_| "invalid_frame")?;
    let frame = AttachFrame {
        kind: "prompt".to_owned(),
        data: GoBytes::from(payload),
        rows: 0,
        cols: 0,
    };
    let wire = to_go_json(&frame).map_err(|_| "invalid_frame")?;
    if wire.len().saturating_add(1) > MAX_FRAME_BYTES {
        return Err("frame_too_large");
    }
    Ok(frame)
}

/// Encodes and preflights a client `AcpSetModelSubmit` into an
/// `AttachFrame { kind: "set_model" }`, enforcing `validate_acp_req_id`,
/// `validate_acp_model_id`, and `MAX_FRAME_BYTES` (`DIR-259`).
pub fn encode_acp_set_model_frame(submit: &AcpSetModelSubmit) -> Result<AttachFrame, &'static str> {
    validate_acp_req_id(&submit.req_id)?;
    validate_acp_model_id(&submit.model_id)?;
    let payload = serde_json::to_vec(submit).map_err(|_| "invalid_frame")?;
    let frame = AttachFrame {
        kind: "set_model".to_owned(),
        data: GoBytes::from(payload),
        rows: 0,
        cols: 0,
    };
    let wire = to_go_json(&frame).map_err(|_| "invalid_frame")?;
    if wire.len().saturating_add(1) > MAX_FRAME_BYTES {
        return Err("frame_too_large");
    }
    Ok(frame)
}

/// Encodes and preflights a client `AcpPromoteQueuedSubmit` into an
/// `AttachFrame { kind: "promote_queued" }`, enforcing `validate_acp_req_id`
/// and `MAX_FRAME_BYTES` (`DIR-264`).
pub fn encode_acp_promote_frame(
    submit: &AcpPromoteQueuedSubmit,
) -> Result<AttachFrame, &'static str> {
    validate_acp_req_id(&submit.req_id)?;
    if submit.item_id.len() > 128 {
        return Err("invalid_frame");
    }
    let payload = serde_json::to_vec(submit).map_err(|_| "invalid_frame")?;
    let frame = AttachFrame {
        kind: "promote_queued".to_owned(),
        data: GoBytes::from(payload),
        rows: 0,
        cols: 0,
    };
    let wire = to_go_json(&frame).map_err(|_| "invalid_frame")?;
    if wire.len().saturating_add(1) > MAX_FRAME_BYTES {
        return Err("frame_too_large");
    }
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ingress_and_attachment_maps_require_unique_decoded_keys() -> serde_json::Result<()> {
        let entry: ResolvedIngressEntry = serde_json::from_str(r#"{"env":{"A":"1","B":"2"}}"#)?;
        assert_eq!(entry.env["B"], "2");
        assert!(serde_json::from_str::<ResolvedIngressEntry>(
            r#"{"env":{"A":"1","\u0041":"2"}}"#
        ).is_err());
        assert!(serde_json::from_str::<SeatAttachment>(
            r#"{"slot":"chat","params":{"k":"1","k":"2"}}"#
        ).is_err());
        Ok(())
    }

    #[test]
    fn pending_submit_phase_preserves_legacy_and_rejects_unknown() -> serde_json::Result<()> {
        for raw in [r#"{}"#, r#"{"phase":""}"#] {
            let marker: PendingPtySubmit = serde_json::from_str(raw)?;
            assert_eq!(marker.phase, PendingSubmitPhase::LegacyOmitted);
            assert!(marker.phase.is_submit_uncertain());
            assert!(!marker.phase.is_pasted());
            assert!(serde_json::to_value(&marker)?.get("phase").is_none());
        }
        let submit: PendingPtySubmit = serde_json::from_str(r#"{"phase":"submit"}"#)?;
        assert_eq!(submit.phase, PendingSubmitPhase::Submit);
        assert!(submit.phase.is_submit_uncertain());
        assert_eq!(serde_json::to_value(&submit)?["phase"], "submit");
        let pasted: PendingPtySubmit = serde_json::from_str(r#"{"phase":"pasted"}"#)?;
        assert_eq!(pasted.phase, PendingSubmitPhase::Pasted);
        assert!(!pasted.phase.is_submit_uncertain());
        assert_eq!(serde_json::to_value(&pasted)?["phase"], "pasted");
        assert_eq!(
            serde_json::to_string(&pasted)?.len(),
            serde_json::to_string(&submit)?.len()
        );
        assert!(serde_json::from_str::<PendingPtySubmit>(r#"{"phase":"other"}"#).is_err());
        Ok(())
    }

    #[test]
    fn dir264_launch_spec_ui_normalization_and_promote_wire_bounds() -> serde_json::Result<()> {
        // LaunchSpec accepts optional `ui`, propagates it in `normalized()`, omits when None,
        // and still enforces `deny_unknown_fields` on unknown sibling keys.
        let with_ui: LaunchSpec = serde_json::from_str(
            r#"{"seat":"s1","ui":{"preset":"light","max_input_rows":8}}"#,
        )?;
        assert!(with_ui.ui.is_some());
        let norm = with_ui.normalized();
        assert_eq!(norm.ui, with_ui.ui);

        let without_ui: LaunchSpec = serde_json::from_str(r#"{"seat":"s1"}"#)?;
        assert!(without_ui.ui.is_none());
        let val = serde_json::to_value(&without_ui)?;
        assert!(val.get("ui").is_none());

        assert!(serde_json::from_str::<LaunchSpec>(r#"{"seat":"s1","bogus":1}"#).is_err());

        // `PromoteAck` stays strictly within `MAX_ACP_PROMPT_ACK_JSON_BYTES` (1024 B).
        let huge_ack = AcpAttachEvent::promote_ack(
            7,
            "prm-1",
            false,
            "id".repeat(120),
            99,
            "item_protected",
            &"x".repeat(2000),
        );
        let ack_json = serde_json::to_vec(&huge_ack)?;
        assert!(ack_json.len() <= MAX_ACP_PROMPT_ACK_JSON_BYTES);

        // `encode_acp_promote_frame` validates `req_id` & `item_id` length; `deny_unknown_fields` rejects extra keys.
        let ok = encode_acp_promote_frame(&AcpPromoteQueuedSubmit {
            req_id: "prm-1".to_owned(),
            item_id: "h-1".to_owned(),
            item_rev: 2,
        });
        assert!(ok.is_ok());
        assert!(
            encode_acp_promote_frame(&AcpPromoteQueuedSubmit {
                req_id: "bad req".to_owned(),
                item_id: "h-1".to_owned(),
                item_rev: 1,
            })
            .is_err()
        );
        assert!(
            encode_acp_promote_frame(&AcpPromoteQueuedSubmit {
                req_id: "prm-2".to_owned(),
                item_id: "a".repeat(129),
                item_rev: 1,
            })
            .is_err()
        );
        assert!(
            serde_json::from_str::<AcpPromoteQueuedSubmit>(
                r#"{"req_id":"prm-1","item_id":"x","item_rev":1,"extra":true}"#
            )
            .is_err()
        );
        Ok(())
    }
}
