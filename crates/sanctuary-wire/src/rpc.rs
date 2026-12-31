//! Control and runner NDJSON contracts.
use crate::{codec::is_zero, *};
use serde::{Deserialize, Serialize};

// DisallowUnknownFields applies recursively in Go. Persistence DTOs remain
// additive-tolerant; validate only the request's nested objects at this boundary.
mod strict {
    use super::*;
    use serde::{
        Deserializer,
        de::{DeserializeOwned, Error},
    };
    use serde_json::Value;

    fn require_object<E: Error>(value: &Value, allowed: &[&str]) -> Result<(), E> {
        let Value::Object(object) = value else {
            return Err(E::custom("expected JSON object"));
        };
        for key in object.keys() {
            if !allowed.contains(&key.as_str()) {
                return Err(E::custom(format!("unknown field `{key}`")));
            }
        }
        Ok(())
    }

    fn decode<'de, D: Deserializer<'de>, T: DeserializeOwned>(
        d: D,
        allowed: &[&str],
    ) -> Result<T, D::Error> {
        let value = Value::deserialize(d)?;
        if !value.is_null() {
            require_object::<D::Error>(&value, allowed)?;
        }
        serde_json::from_value(value).map_err(D::Error::custom)
    }

    pub fn notice<'de, D: Deserializer<'de>>(d: D) -> Result<Notice, D::Error> {
        let value = Value::deserialize(d)?;
        if value.is_null() {
            return Ok(Notice::default());
        }
        require_object::<D::Error>(
            &value,
            &[
                "id",
                "reference",
                "prompt",
                "urgent",
                "interrupt",
                "coalesce_key",
                "coalesced_count",
                "preserve_prompt",
            ],
        )?;
        serde_json::from_value(value).map_err(D::Error::custom)
    }
    pub fn goal<'de, D: Deserializer<'de>>(d: D) -> Result<Option<GoalControl>, D::Error> {
        let value = Value::deserialize(d)?;
        if value.is_null() {
            return Ok(None);
        }
        if !value.is_object() {
            return Err(D::Error::custom("expected JSON object"));
        }
        serde_json::from_value(value).map(Some).map_err(D::Error::custom)
    }
    pub fn model_ctrl<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<ModelSwitchControl>, D::Error> {
        let value = Value::deserialize(d)?;
        if value.is_null() {
            return Ok(None);
        }
        if !value.is_object() {
            return Err(D::Error::custom("expected JSON object"));
        }
        serde_json::from_value(value).map(Some).map_err(D::Error::custom)
    }
    pub fn hook<'de, D: Deserializer<'de>>(d: D) -> Result<Option<WakeHook>, D::Error> {
        decode(
            d,
            &[
                "id",
                "events",
                "target_execution",
                "target_socket",
                "tmux_session",
                "command",
                "prompt_template",
                "once",
                "fired_count",
                "last_fired_at",
                "last_trigger_key",
                "last_delivery_error",
            ],
        )
    }
    pub fn reminder<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Reminder>, D::Error> {
        decode(
            d,
            &[
                "id",
                "prompt",
                "every_seconds",
                "after_seconds",
                "trigger_event",
                "next_fire_at",
                "last_fired_at",
                "fired_count",
                "once",
                "enabled",
            ],
        )
    }
    pub fn serialize_request_reminder<S: serde::Serializer>(
        value: &Option<Reminder>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(rem) => {
                let mut wire = rem.clone();
                // Host-assigned `generation` is persisted in State/Response,
                // never part of the inbound `Request.reminder` wire contract.
                wire.generation = 0;
                serde::Serialize::serialize(&wire, serializer)
            }
            None => serializer.serialize_none(),
        }
    }
    pub fn steps<'de, D: Deserializer<'de>>(d: D) -> Result<GoSlice<GoalStep>, D::Error> {
        let value = Value::deserialize(d)?;
        if value.is_null() {
            return Ok(GoSlice::default());
        }
        let Value::Array(steps) = &value else {
            return Err(D::Error::custom("expected JSON array"));
        };
        for step in steps {
            require_object::<D::Error>(
                step,
                &["id", "objective", "check_cmd", "axiloom_story", "state"],
            )?;
        }
        serde_json::from_value(value).map_err(D::Error::custom)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub op: String,
    #[serde(default)]
    pub execution: String,
    #[serde(default)]
    pub epoch: u64,
    #[serde(default, deserialize_with = "strict::notice")]
    // Go does not omit a zero-valued struct, despite the omitempty tag.
    pub notice: Notice,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub offset: i64,
    #[serde(
        default,
        deserialize_with = "strict::goal",
        skip_serializing_if = "Option::is_none"
    )]
    pub goal: Option<GoalControl>,
    #[serde(
        default,
        deserialize_with = "strict::hook",
        skip_serializing_if = "Option::is_none"
    )]
    pub hook: Option<WakeHook>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hook_id: String,
    #[serde(
        default,
        serialize_with = "strict::serialize_request_reminder",
        deserialize_with = "strict::reminder",
        skip_serializing_if = "Option::is_none"
    )]
    pub reminder: Option<Reminder>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reminder_id: String,
    #[serde(
        default,
        deserialize_with = "strict::model_ctrl",
        skip_serializing_if = "Option::is_none"
    )]
    pub model_ctrl: Option<ModelSwitchControl>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub interactive_backend: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub self_token: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub wait_timeout_ms: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub wait_stream: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_max_items: Option<u32>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub consumer_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expected_session_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub delivery_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub item_id: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub item_rev: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub attach_rows: u16,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub attach_cols: u16,
    /// Opt-in negotiation for additive ACP v2 attach events (`thought_chunk`,
    /// `available_commands`, `model_info`, `usage_update`, `set_model_ack`) and
    /// client `set_model` frames (`DIR-259`). Omitted (`false`) preserves the
    /// strict `SPEC-013` §3 v1 attach event set and closed frame grammar.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub attach_acp_v2: bool,
    /// Requires atomic target-compatibility and persisted-state verification
    /// inside `ControlOp::Stop` (`HS-ACP-001`, `DIR-287`). Older daemons that
    /// lack conditional-stop enforcement reject this unknown field at JSON
    /// decode (`invalid_request`) before touching the live workload.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub require_stop_target_check: bool,
}

impl Request {
    pub fn parsed_op(&self) -> Option<ControlOp> {
        self.op.parse().ok()
    }
    pub fn parsed_mode(&self) -> Option<WireMode> {
        self.mode.parse().ok()
    }
    pub fn parsed_interactive_backend(&self) -> Option<WireInteractiveBackend> {
        self.interactive_backend.parse().ok()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Response {
    pub code: String,
    pub state: State,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runner: Option<RunnerResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wait_delivery: Option<WaitDelivery>,
    #[serde(skip_serializing_if = "GoSlice::is_empty")]
    pub interrupted_pids: GoSlice<i64>,
    /// `ssh-ed25519 <b64>` host key served by an active remote TLS listener
    /// (`status` only); absent in local mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_host_public_key: Option<String>,
}

/// Validates a host-generated opaque `enqueue.ask` correlation ID
/// (`^ask-[0-9a-f]{32}$`, 36 ASCII bytes, `HS-RSHELL-021`).
#[must_use]
pub fn validate_ask_correlation_id(id: &str) -> bool {
    let Some(hex_part) = id.strip_prefix("ask-") else {
        return false;
    };
    hex_part.len() == 32
        && hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// True when `source` originates from `ControlOp::EnqueueAsk` (`"ask"` or
/// `"ask:<principal>"`). Used to preserve multiplicity across queue, PTY,
/// wait-combined, and unstuck deduplication boundaries (`HS-RSHELL-021`).
#[must_use]
pub fn is_ask_source(source: &str) -> bool {
    source == "ask" || source.starts_with("ask:")
}

/// Strict validator for persisted ask-origin attribution (`"ask"` or
/// `"ask:<valid_seat_name>"`).
#[must_use]
pub fn validate_ask_source(source: &str) -> bool {
    source == "ask"
        || source
            .strip_prefix("ask:")
            .is_some_and(crate::valid_seat_name)
}

/// Closed set of server-emitted wire refusal codes for `ControlOp::EnqueueAsk`
/// (`HS-RSHELL-021`, `REG-001`). Never emits free-form error details or rule IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AskRefusalCode {
    AskUnauthorized,
    PeerRefused,
    AccessLocked,
    ExecutionMismatch,
    InvalidRequest,
    InvalidExecution,
    EmptyPrompt,
    PayloadTooLarge,
    InvalidNotice,
    InvalidFrame,
    FrameTooLarge,
    InputGuardBlocked,
    SecurityStopped,
    SessionStopped,
    QueueCapacityExceeded,
    StateCapacityExceeded,
    AdapterInputRefused,
    RequestConflict,
    SequenceExhausted,
    StateUpdateUnknown,
    HostUnavailable,
}

impl AskRefusalCode {
    pub const ALL: &'static [Self] = &[
        Self::AskUnauthorized,
        Self::PeerRefused,
        Self::AccessLocked,
        Self::ExecutionMismatch,
        Self::InvalidRequest,
        Self::InvalidExecution,
        Self::EmptyPrompt,
        Self::PayloadTooLarge,
        Self::InvalidNotice,
        Self::InvalidFrame,
        Self::FrameTooLarge,
        Self::InputGuardBlocked,
        Self::SecurityStopped,
        Self::SessionStopped,
        Self::QueueCapacityExceeded,
        Self::StateCapacityExceeded,
        Self::AdapterInputRefused,
        Self::RequestConflict,
        Self::SequenceExhausted,
        Self::StateUpdateUnknown,
        Self::HostUnavailable,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AskUnauthorized => "ask_unauthorized",
            Self::PeerRefused => "peer_refused",
            Self::AccessLocked => "access_locked",
            Self::ExecutionMismatch => "execution_mismatch",
            Self::InvalidRequest => "invalid_request",
            Self::InvalidExecution => "invalid_execution",
            Self::EmptyPrompt => "empty_prompt",
            Self::PayloadTooLarge => "payload_too_large",
            Self::InvalidNotice => "invalid_notice",
            Self::InvalidFrame => "invalid_frame",
            Self::FrameTooLarge => "frame_too_large",
            Self::InputGuardBlocked => "input_guard_blocked",
            Self::SecurityStopped => "security_stopped",
            Self::SessionStopped => "session_stopped",
            Self::QueueCapacityExceeded => "queue_capacity_exceeded",
            Self::StateCapacityExceeded => "state_capacity_exceeded",
            Self::AdapterInputRefused => "adapter_input_refused",
            Self::RequestConflict => "request_conflict",
            Self::SequenceExhausted => "sequence_exhausted",
            Self::StateUpdateUnknown => "state_update_unknown",
            Self::HostUnavailable => "host_unavailable",
        }
    }

    #[must_use]
    pub fn parse_wire(code: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.as_str() == code)
    }
}

/// Restricted ack-only response returned by `ControlOp::EnqueueAsk`
/// (`HS-RSHELL-021`). Carries strictly `{code, correlation_id}` on success and
/// `{code}` on refusal — NEVER target `State`, records, hooks, goals, or
/// pending metadata.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskResponse {
    pub code: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub correlation_id: String,
}

impl AskResponse {
    pub fn ok(correlation_id: String) -> Result<Self, &'static str> {
        if !validate_ask_correlation_id(&correlation_id) {
            return Err("host_response_unknown");
        }
        Ok(Self {
            code: "ok".to_owned(),
            correlation_id,
        })
    }

    #[must_use]
    pub fn refused(code: AskRefusalCode) -> Self {
        Self {
            code: code.as_str().to_owned(),
            correlation_id: String::new(),
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.code == "ok" {
            if validate_ask_correlation_id(&self.correlation_id) {
                Ok(())
            } else {
                Err("host_response_unknown")
            }
        } else if AskRefusalCode::parse_wire(&self.code).is_some()
            && self.correlation_id.is_empty()
        {
            Ok(())
        } else {
            Err("host_response_unknown")
        }
    }
}

const PERMITTED_ASK_TOP_KEYS: &[&str] = &["op", "execution", "epoch", "notice"];
const PERMITTED_ASK_NOTICE_KEYS: &[&str] = &["id", "reference", "prompt", "preserve_prompt"];

/// Validates the raw JSON object of an inbound `enqueue.ask` request BEFORE
/// serde defaulting so explicit zero/default-valued unrelated fields (e.g.
/// `"urgent":false`, `"coalesce_key":""`, `"wait_stream":false`, `"goal":null`)
/// and nonzero `epoch` fail closed with `"invalid_request"` (`HS-RSHELL-021`).
pub fn validate_raw_ask_json(raw: &[u8]) -> Result<(), &'static str> {
    crate::reject_duplicate_json_keys(raw).map_err(|_| "invalid_frame")?;
    let value: serde_json::Value = serde_json::from_slice(raw).map_err(|_| "invalid_frame")?;
    let serde_json::Value::Object(map) = value else {
        return Err("invalid_frame");
    };
    if map.get("op").and_then(serde_json::Value::as_str) != Some("enqueue.ask") {
        return Err("invalid_request");
    }
    if let Some(epoch) = map.get("epoch")
        && epoch.as_u64() != Some(0)
    {
        return Err("invalid_request");
    }
    if !map
        .keys()
        .all(|k| PERMITTED_ASK_TOP_KEYS.contains(&k.as_str()))
    {
        return Err("invalid_request");
    }
    if let Some(notice) = map.get("notice") {
        let serde_json::Value::Object(nmap) = notice else {
            return Err("invalid_frame");
        };
        if !nmap
            .keys()
            .all(|k| PERMITTED_ASK_NOTICE_KEYS.contains(&k.as_str()))
        {
            return Err("invalid_request");
        }
    }
    Ok(())
}

/// Strictly decodes an `enqueue.ask` response line from wire bytes:
/// - Rejects duplicate JSON keys and non-object JSON values (arrays/scalars).
/// - Requires exact key set `{"code","correlation_id"}` on `"ok"` with valid
///   `^ask-[0-9a-f]{32}$`.
/// - Requires exact key set `{"code"}` on refusals with a closed
///   [`AskRefusalCode`] (rejects explicit empty/null `correlation_id`).
/// - Maps documented down-rev `Response` envelopes with
///   `code == "unsupported_operation"` and a JSON object `"state"` (forbidding
///   `correlation_id` and unknown keys) to `Err("ask_unsupported")` without
///   echoing `"state"`.
pub fn decode_ask_response(raw: &[u8]) -> Result<AskResponse, &'static str> {
    const DOWNREV_RESPONSE_KEYS: &[&str] = &[
        "code",
        "state",
        "runner",
        "wait_delivery",
        "interrupted_pids",
        "tls_host_public_key",
    ];
    crate::reject_duplicate_json_keys(raw).map_err(|_| "host_response_unknown")?;
    let value: serde_json::Value =
        serde_json::from_slice(raw).map_err(|_| "host_response_unknown")?;
    let serde_json::Value::Object(map) = value else {
        return Err("host_response_unknown");
    };
    let Some(serde_json::Value::String(code)) = map.get("code") else {
        return Err("host_response_unknown");
    };
    if code == "ok" {
        if map.len() != 2 {
            return Err("host_response_unknown");
        }
        let Some(serde_json::Value::String(cid)) = map.get("correlation_id") else {
            return Err("host_response_unknown");
        };
        return AskResponse::ok(cid.clone());
    }
    if map.len() == 1 && AskRefusalCode::parse_wire(code).is_some() {
        return Ok(AskResponse {
            code: code.clone(),
            correlation_id: String::new(),
        });
    }
    if code == "unsupported_operation"
        && map.get("state").is_some_and(serde_json::Value::is_object)
        && map
            .keys()
            .all(|key| DOWNREV_RESPONSE_KEYS.contains(&key.as_str()))
    {
        return Err("ask_unsupported");
    }
    Err("host_response_unknown")
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WaitDelivery {
    pub delivery_id: String,
    pub items: GoSlice<InteractiveQueueItem>,
    pub combined: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WaitAck {
    pub delivery_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub item_id: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub item_rev: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AttachFrame {
    pub kind: String,
    #[serde(skip_serializing_if = "GoBytes::is_empty")]
    pub data: GoBytes,
    #[serde(skip_serializing_if = "is_zero")]
    pub rows: u16,
    #[serde(skip_serializing_if = "is_zero")]
    pub cols: u16,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GoalControl {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reference: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub objective: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub check_cmd: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub axiloom_story: String,
    #[serde(
        deserialize_with = "strict::steps",
        skip_serializing_if = "GoSlice::is_empty"
    )]
    pub steps: GoSlice<GoalStep>,
    #[serde(skip_serializing_if = "is_zero")]
    pub grace_ms: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub max_nudges: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub self_goal: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ModelSwitchControl {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub vendor: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub model: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reasoning: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub revert_on_event: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RunnerRequest {
    pub op: String,
    pub execution: String,
    pub epoch: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub sequence: u64,
    #[serde(skip_serializing_if = "GoBytes::is_empty")]
    pub data: GoBytes,
    #[serde(skip_serializing_if = "is_zero")]
    pub offset: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub digest: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RunnerResponse {
    pub protocol_version: i64,
    pub write_receipt_version: i64,
    pub code: String,
    pub instance: String,
    pub epoch: u64,
    pub pid: i64,
    pub exited: bool,
    pub output_ended: bool,
    pub exit_code: i64,
    #[serde(skip_serializing_if = "GoBytes::is_empty")]
    pub data: GoBytes,
    pub offset: i64,
    pub base_offset: i64,
    pub at_tail: bool,
    pub overflow: bool,
    pub writes: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RunnerPlan {
    pub binary: String,
    pub args: GoSlice<String>,
    pub cwd: String,
    pub env: GoSlice<String>,
}
