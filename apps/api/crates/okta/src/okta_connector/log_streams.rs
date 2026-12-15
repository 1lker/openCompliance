//! Okta Log Streaming check (`okta.log-streaming-enabled@1`): confirms that at least one active
//! Okta Log Stream (`status == "ACTIVE"`) exports Okta's append-only System Log in near real time
//! to AWS EventBridge or Splunk Cloud, matching any optional operator filters (`required_stream_type`
//! and `allowed_stream_names`).
//!
//! Uses the optional fifth read-only scope `okta.logStreams.read` acquired in its own token
//! request so missing consent degrades only this check and never affects `okta.admin-mfa`.
//! Only non-secret destination metadata (`accountId`, `region`, `eventSourceName`, `host`,
//! `edition`) is deserialized and recorded; Splunk HEC tokens and any unknown secret fields are
//! discarded at the wire boundary and never stored, logged, or emitted.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use super::{
    MAX_ID_LENGTH,
    client::{AccessToken, Okta, array},
    rules::{SourceError, coverage_reason},
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, Observation, Outcome,
        Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
        settle,
    },
    test_settings::{
        self, Control, Kind, Parameter, ParameterInput, RuleParameterInput, RuleParameters,
        Settings,
    },
};

/// Optional read-only scope for `GET /api/v1/logStreams`.
/// <https://developer.okta.com/docs/api/openapi/okta-management/management/tag/LogStream/#tag/LogStream/operation/listLogStreams>
pub const SCOPE: &str = "okta.logStreams.read";
pub const SCOPES: [&str; 1] = [SCOPE];

/// Okta Management API Log Streams listing endpoint.
pub(crate) const ENDPOINT: &str = "/api/v1/logStreams";
/// Maximum page size documented by Okta's `listLogStreams` API reference (`1..=200`, default `20`):
/// <https://developer.okta.com/docs/api/openapi/okta-management/management/tag/LogStream/#tag/LogStream/operation/listLogStreams>
pub const PAGE_LIMIT: &str = "200";

/// Okta Log Stream provider type for Amazon EventBridge.
pub const TYPE_AWS_EVENTBRIDGE: &str = "aws_eventbridge";
/// Okta Log Stream provider type for Splunk Cloud.
pub const TYPE_SPLUNK_CLOUD: &str = "splunk_cloud_logstreaming";
/// Documented Okta Log Stream destination types.
pub const STREAM_TYPES: [&str; 2] = [TYPE_AWS_EVENTBRIDGE, TYPE_SPLUNK_CLOUD];

/// Lifecycle status of an enabled Okta Log Stream.
pub const STATUS_ACTIVE: &str = "ACTIVE";
/// Lifecycle status of a paused or disabled Okta Log Stream.
pub const STATUS_INACTIVE: &str = "INACTIVE";

const SOURCE: &str = "Okta Management API";
const COLLECTOR_VERSION: &str = "okta-log-streams-collector@1";
pub const RULE_VERSION: &str = "okta.log-streaming-enabled@1";

pub const RULE: RuleIdentity = RuleIdentity {
    id: "okta.log-streaming-enabled",
    version: RULE_VERSION,
    provider: Provider::Okta,
    permissions: &SCOPES,
    check_prefix: "okta-log-streaming-enabled",
    record_addressed: true,
    title: "Okta System Log streaming enabled",
    statement: "At least one active Okta Log Stream (AWS EventBridge or Splunk Cloud) exports Okta System Log events in near real time to an external destination, matching any configured stream type or stream name allowlist. Partial coverage: confirms active export from Okta before its 90-day System Log expiry, not destination-side log immutability or downstream SIEM alerting and analysis.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Configured Okta Log Streams (GET /api/v1/logStreams) for one Okta org. Partial coverage: verifies active near-real-time export from Okta System Log, not destination tamper protection (ISM-1815) or downstream SIEM alerting and incident analysis (ISM-1228).",
    how_to_fix: "Configure and activate at least one Okta Log Stream to AWS EventBridge or Splunk Cloud in the Okta Admin Console (Reports > Log Streaming), matching any required stream type or stream name allowlist configured in this test's Settings section. When evidence is insufficient, grant the optional okta.logStreams.read scope to the Okta API service app and run the check again.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Lists all Okta Log Streams via GET /api/v1/logStreams (following RFC 5988 Link rel=\"next\" pagination) using the optional okta.logStreams.read scope and verifies that at least one stream has status ACTIVE and satisfies any optional required_stream_type or allowed_stream_names filter configured in Settings. Records non-secret destination metadata only (accountId, region, eventSourceName, host, edition; never Splunk HEC tokens). Partial coverage: confirms active export from Okta, not destination-side log immutability or downstream SIEM analysis.",
        passes_when: "The log stream listing completed in full with no malformed or duplicate records, and at least one log stream has status ACTIVE and matches any configured required_stream_type and allowed_stream_names filters.",
        fails_when: "The log stream listing completed in full with valid stream statuses, and either zero log streams exist, every configured log stream has status INACTIVE, or no ACTIVE log stream matches the configured required_stream_type or allowed_stream_names filters.",
        insufficient_when: "The optional okta.logStreams.read scope was not granted (token invalid_scope or HTTP 403), the service app credential failed (HTTP 401), Okta rate-limited the request (HTTP 429) beyond the run deadline, RFC 5988 Link pagination stopped early or failed on a later page, Okta was unavailable, or the response contained duplicate IDs, malformed records, or an unrecognized stream status with no active matching stream.",
    }],
};

/// Whether `value` names one of the documented Okta Log Stream types (ASCII case-insensitive).
pub fn valid_stream_type(value: &str) -> bool {
    let trimmed = value.trim();
    STREAM_TYPES
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(trimmed))
}

/// Optional destination type filter (`aws_eventbridge` or `splunk_cloud_logstreaming`).
pub const REQUIRED_STREAM_TYPE: Parameter = Parameter {
    key: "required_stream_type",
    label: "Required stream type",
    description: "Optional Okta Log Stream destination type required to satisfy the check (aws_eventbridge or splunk_cloud_logstreaming). Leave unset to accept any active log stream type.",
    kind: Kind::Label,
    default: None,
    valid_name: valid_stream_type,
    name_hint: "aws_eventbridge or splunk_cloud_logstreaming",
    ignore_case: true,
};

/// Optional allowlist of Okta Log Stream display names.
pub const ALLOWED_STREAM_NAMES: Parameter = Parameter {
    key: "allowed_stream_names",
    label: "Allowed stream names",
    description: "Optional allowlist of Okta Log Stream display names; at least one active stream must match a listed name when set. Leave unset or set to none to accept any active log stream name.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Okta log stream name",
    ignore_case: true,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[REQUIRED_STREAM_TYPE, ALLOWED_STREAM_NAMES],
};

pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[RuleParameterInput {
    rule_id: RULE.id,
    key: REQUIRED_STREAM_TYPE.key,
    input: ParameterInput {
        control: Control::Choice,
        bounds: None,
        options: &STREAM_TYPES,
    },
}];

pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_log_streams,
};

/// Allowlisted non-secret destination metadata for one Okta Log Stream.
/// Never carries Splunk Cloud HEC tokens or other destination credentials.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Destination {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_source_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edition: Option<String>,
}

/// One Okta Log Stream observed from `GET /api/v1/logStreams`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LogStream {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub stream_type: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_updated: Option<DateTime<Utc>>,
    #[serde(default)]
    pub destination: Destination,
}

/// What one run observed from `GET /api/v1/logStreams` (or why the listing stopped).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inputs {
    pub org: String,
    pub observed_at: DateTime<Utc>,
    pub streams: Vec<LogStream>,
    pub error: Option<SourceError>,
}

/// Wire shape of `GET /api/v1/logStreams` items. Unknown keys (such as `_links` or Splunk HEC
/// `token`) are intentionally omitted so serde drops them before they reach domain structs.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawLogStream {
    id: String,
    name: String,
    #[serde(rename = "type")]
    stream_type: String,
    status: String,
    #[serde(default)]
    created: Option<String>,
    #[serde(default)]
    last_updated: Option<String>,
    #[serde(default)]
    settings: Option<RawDestinationSettings>,
}

/// Wire shape of allowlisted non-secret `settings` fields only.
/// Splunk HEC `token` and any other credential fields are intentionally excluded.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct RawDestinationSettings {
    #[serde(default)]
    account_id: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    event_source_name: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    edition: Option<String>,
}

fn valid_stream_id(id: &str) -> bool {
    (1..=MAX_ID_LENGTH).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn clean_required(value: &str) -> Result<String, SourceError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(SourceError::InvalidResponse);
    }
    Ok(trimmed.to_owned())
}

fn clean_optional(value: Option<String>) -> Result<Option<String>, SourceError> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().any(char::is_control) {
        return Err(SourceError::InvalidResponse);
    }
    Ok(Some(trimmed.to_owned()))
}

fn parse_optional_timestamp(value: Option<String>) -> Result<Option<DateTime<Utc>>, SourceError> {
    let Some(raw) = clean_optional(value)? else {
        return Ok(None);
    };
    DateTime::parse_from_rfc3339(&raw)
        .map(|dt| Some(dt.with_timezone(&Utc)))
        .map_err(|_| SourceError::InvalidResponse)
}

fn parse_stream(raw: RawLogStream) -> Result<LogStream, SourceError> {
    let id = raw.id.trim().to_owned();
    if !valid_stream_id(&id) {
        return Err(SourceError::InvalidResponse);
    }
    let name = clean_required(&raw.name)?;
    let stream_type = clean_required(&raw.stream_type)?;
    let status = clean_required(&raw.status)?;
    let created = parse_optional_timestamp(raw.created)?;
    let last_updated = parse_optional_timestamp(raw.last_updated)?;
    let settings = raw.settings.unwrap_or_default();
    let destination = if stream_type.eq_ignore_ascii_case(TYPE_AWS_EVENTBRIDGE) {
        Destination {
            account_id: clean_optional(settings.account_id)?,
            region: clean_optional(settings.region)?,
            event_source_name: clean_optional(settings.event_source_name)?,
            host: None,
            edition: None,
        }
    } else if stream_type.eq_ignore_ascii_case(TYPE_SPLUNK_CLOUD) {
        Destination {
            account_id: None,
            region: None,
            event_source_name: None,
            host: clean_optional(settings.host)?,
            edition: clean_optional(settings.edition)?,
        }
    } else {
        Destination {
            account_id: clean_optional(settings.account_id)?,
            region: clean_optional(settings.region)?,
            event_source_name: clean_optional(settings.event_source_name)?,
            host: clean_optional(settings.host)?,
            edition: clean_optional(settings.edition)?,
        }
    };
    Ok(LogStream {
        id,
        name,
        stream_type,
        status,
        created,
        last_updated,
        destination,
    })
}

impl Okta {
    /// Lists every Okta Log Stream via `GET /api/v1/logStreams?limit=200`, following every RFC
    /// 5988 `Link rel="next"` page until absent and rejecting duplicate or malformed entries.
    pub(crate) async fn list_log_streams(
        &self,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Vec<LogStream>, SourceError> {
        let raw_streams: Vec<RawLogStream> = self
            .list(ENDPOINT, &[("limit", PAGE_LIMIT)], array, token, deadline)
            .await?;
        let mut seen = BTreeSet::new();
        let mut streams = Vec::with_capacity(raw_streams.len());
        for raw in raw_streams {
            let stream = parse_stream(raw)?;
            if !seen.insert(stream.id.clone()) {
                return Err(SourceError::InvalidResponse);
            }
            streams.push(stream);
        }
        streams.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.name.cmp(&b.name)));
        Ok(streams)
    }
}

/// Compact per-stream record stored in `record.judged` for deterministic offline replay.
/// Contains no destination credentials.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct JudgedStream {
    id: String,
    name: String,
    #[serde(rename = "type")]
    stream_type: String,
    status: String,
}

/// Recorded inputs stored in `record.judged` and verified by [`JUDGE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct JudgedInputs {
    read_complete: bool,
    total_streams: usize,
    active_streams: usize,
    inactive_streams: usize,
    unknown_status_streams: usize,
    streams: Vec<JudgedStream>,
}

impl JudgedInputs {
    fn from_inputs(inputs: &Inputs) -> Self {
        if inputs.error.is_some() {
            return Self {
                read_complete: false,
                total_streams: 0,
                active_streams: 0,
                inactive_streams: 0,
                unknown_status_streams: 0,
                streams: Vec::new(),
            };
        }
        let mut streams: Vec<JudgedStream> = inputs
            .streams
            .iter()
            .map(|stream| JudgedStream {
                id: stream.id.clone(),
                name: stream.name.clone(),
                stream_type: stream.stream_type.clone(),
                status: stream.status.clone(),
            })
            .collect();
        streams.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.name.cmp(&b.name)));
        let mut active_streams = 0usize;
        let mut inactive_streams = 0usize;
        let mut unknown_status_streams = 0usize;
        for stream in &streams {
            match stream.status.as_str() {
                STATUS_ACTIVE => active_streams = active_streams.saturating_add(1),
                STATUS_INACTIVE => inactive_streams = inactive_streams.saturating_add(1),
                _ => unknown_status_streams = unknown_status_streams.saturating_add(1),
            }
        }
        Self {
            read_complete: true,
            total_streams: streams.len(),
            active_streams,
            inactive_streams,
            unknown_status_streams,
            streams,
        }
    }

    /// Validates internal invariants with checked arithmetic so a tampered record cannot replay.
    fn consistent(&self) -> bool {
        let Some(sum) = self
            .active_streams
            .checked_add(self.inactive_streams)
            .and_then(|subtotal| subtotal.checked_add(self.unknown_status_streams))
        else {
            return false;
        };
        if sum != self.total_streams || self.streams.len() != self.total_streams {
            return false;
        }
        if !self.read_complete {
            return self.total_streams == 0;
        }
        let mut seen = BTreeSet::new();
        let mut active = 0usize;
        let mut inactive = 0usize;
        let mut unknown = 0usize;
        for stream in &self.streams {
            if !valid_stream_id(&stream.id)
                || clean_required(&stream.name).is_err()
                || clean_required(&stream.stream_type).is_err()
                || clean_required(&stream.status).is_err()
                || !seen.insert(stream.id.as_str())
            {
                return false;
            }
            match stream.status.as_str() {
                STATUS_ACTIVE => {
                    let Some(next) = active.checked_add(1) else {
                        return false;
                    };
                    active = next;
                }
                STATUS_INACTIVE => {
                    let Some(next) = inactive.checked_add(1) else {
                        return false;
                    };
                    inactive = next;
                }
                _ => {
                    let Some(next) = unknown.checked_add(1) else {
                        return false;
                    };
                    unknown = next;
                }
            }
        }
        active == self.active_streams
            && inactive == self.inactive_streams
            && unknown == self.unknown_status_streams
    }
}

struct Filters {
    required_type: Option<String>,
    allowed_names: Option<BTreeSet<String>>,
}

impl Filters {
    fn from_settings(settings: &Settings) -> Option<Self> {
        let required_type = match settings.label(REQUIRED_STREAM_TYPE.key) {
            None => None,
            Some(label) => {
                let normalized = label.trim().to_ascii_lowercase();
                if !valid_stream_type(&normalized) {
                    return None;
                }
                Some(normalized)
            }
        };
        let allowed_names = match settings.names(ALLOWED_STREAM_NAMES.key) {
            None => None,
            Some(names) if names.is_empty() => None,
            Some(names) => {
                let mut set = BTreeSet::new();
                for name in names {
                    let normalized = name.trim().to_ascii_lowercase();
                    if normalized.is_empty() || normalized.chars().any(char::is_control) {
                        return None;
                    }
                    set.insert(normalized);
                }
                Some(set)
            }
        };
        Some(Self {
            required_type,
            allowed_names,
        })
    }

    fn matches(&self, stream_type: &str, name: &str) -> bool {
        let type_ok = self
            .required_type
            .as_deref()
            .is_none_or(|required| stream_type.eq_ignore_ascii_case(required));
        let name_ok = self
            .allowed_names
            .as_ref()
            .is_none_or(|allowed| allowed.contains(&name.trim().to_ascii_lowercase()));
        type_ok && name_ok
    }

    fn describe(&self) -> Option<String> {
        let mut parts = Vec::new();
        if let Some(required_type) = &self.required_type {
            parts.push(format!("type {required_type}"));
        }
        if let Some(allowed_names) = &self.allowed_names {
            let names: Vec<&str> = allowed_names.iter().map(String::as_str).collect();
            parts.push(format!("name allowlist [{}]", names.join(", ")));
        }
        (!parts.is_empty()).then(|| parts.join(" and "))
    }
}

fn evaluate(judged: &JudgedInputs, settings: &Settings) -> Outcome {
    if !judged.read_complete {
        return Outcome::InsufficientEvidence;
    }
    let Some(filters) = Filters::from_settings(settings) else {
        return Outcome::InsufficientEvidence;
    };
    let has_active_match = judged.streams.iter().any(|stream| {
        stream.status == STATUS_ACTIVE && filters.matches(&stream.stream_type, &stream.name)
    });
    if has_active_match {
        Outcome::Passed
    } else if judged.unknown_status_streams > 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Failed
    }
}

fn judge_log_streams(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<JudgedInputs>(judged.judged.clone())
        .ok()
        .filter(JudgedInputs::consistent)?;
    Some(evaluate(&inputs, &judged.settings))
}

fn error_detail(error: SourceError) -> String {
    match error {
        SourceError::ScopeDenied => format!(
            "Okta Log Streams could not be read because the optional {SCOPE} scope was not granted (token invalid_scope or HTTP 403). Grant {SCOPE} to the Okta API service app to enable this check; okta.admin-mfa is unaffected."
        ),
        SourceError::Authentication => {
            "Okta Log Streams could not be read because Okta rejected the service app credential or access token (HTTP 401).".to_owned()
        }
        SourceError::RateLimited => {
            "Okta Log Streams could not be read because Okta rate-limited GET /api/v1/logStreams (HTTP 429) beyond the run's retry budget.".to_owned()
        }
        SourceError::PaginationGap => {
            "Okta Log Streams listing stopped before the last page (truncated or failing RFC 5988 Link pagination).".to_owned()
        }
        SourceError::Unavailable => {
            "Okta Log Streams could not be read because GET /api/v1/logStreams was unavailable.".to_owned()
        }
        SourceError::InvalidResponse => {
            "Okta returned a malformed, duplicate, or invalid response for GET /api/v1/logStreams.".to_owned()
        }
        SourceError::ResponseTooLarge => format!(
            "Okta Log Streams could not be read: {}",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
        ),
    }
}

fn destination_detail(destination: &Destination) -> String {
    let mut fields = Vec::new();
    if let Some(account_id) = &destination.account_id {
        fields.push(format!("accountId={account_id}"));
    }
    if let Some(region) = &destination.region {
        fields.push(format!("region={region}"));
    }
    if let Some(event_source_name) = &destination.event_source_name {
        fields.push(format!("eventSourceName={event_source_name}"));
    }
    if let Some(host) = &destination.host {
        fields.push(format!("host={host}"));
    }
    if let Some(edition) = &destination.edition {
        fields.push(format!("edition={edition}"));
    }
    if fields.is_empty() {
        "destination metadata not reported".to_owned()
    } else {
        format!("destination {}", fields.join(", "))
    }
}

fn stream_detail(stream: &LogStream, matches_filters: bool) -> String {
    let created = stream
        .created
        .map(|ts| ts.to_rfc3339())
        .unwrap_or_else(|| "unknown".to_owned());
    let last_updated = stream
        .last_updated
        .map(|ts| ts.to_rfc3339())
        .unwrap_or_else(|| "unknown".to_owned());
    let filter_note = if matches_filters {
        "matches configured filters"
    } else {
        "excluded by configured filters"
    };
    format!(
        "Stream \"{}\" (id {}, type {}, status {}): {}; created {}; lastUpdated {}; {filter_note}.",
        stream.name,
        stream.id,
        stream.stream_type,
        stream.status,
        destination_detail(&stream.destination),
        created,
        last_updated,
    )
}

/// Builds a `CheckResult` containing `fixed_facts` plus the longest prefix of `item_facts` whose
/// exported bundle fits within `portable::MAX_BYTES`, appending an omission summary if truncated.
fn fit_observations(
    workspace: &str,
    build: impl Fn(Vec<Observation>) -> CheckResult,
    fixed_facts: Vec<Observation>,
    item_facts: Vec<Observation>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let keeping = |kept: usize| {
        let mut facts = fixed_facts.clone();
        facts.extend(item_facts.iter().take(kept).cloned());
        let omitted = item_facts.len().saturating_sub(kept);
        if omitted > 0 {
            let noun = if omitted == 1 {
                "log stream"
            } else {
                "log streams"
            };
            facts.push(Observation {
                key: "streams-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{omitted} additional {noun} omitted so the record fits in one export."
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        build(facts)
    };
    let whole = keeping(item_facts.len());
    if item_facts.is_empty() || portable::fits(workspace, &whole) {
        return whole;
    }
    let mut low = 0usize;
    let mut high = item_facts.len();
    while high - low > 1 {
        let mid = low + (high - low) / 2;
        if portable::fits(workspace, &keeping(mid)) {
            low = mid;
        } else {
            high = mid;
        }
    }
    keeping(low)
}

/// Evaluates `inputs` against `settings` and constructs the recorded `CheckResult` with settings
/// and judged inputs for deterministic offline replay.
pub fn result(
    workspace: &str,
    inputs: &Inputs,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at.max(started_at);
    let judged = JudgedInputs::from_inputs(inputs);
    let evaluated = evaluate(&judged, settings);
    let coverage = match inputs.error {
        Some(error) => Coverage::interrupted(false, coverage_reason(error)),
        None if evaluated == Outcome::InsufficientEvidence => Coverage::interrupted(
            !inputs.streams.is_empty(),
            CoverageReason::SourceUnavailable,
        ),
        None => Coverage::complete(),
    };
    let settled = settle(&coverage, evaluated);
    let filters = Filters::from_settings(settings);

    let summary_detail = match inputs.error {
        Some(error) => error_detail(error),
        None => {
            let matching_active = filters.as_ref().map_or(0usize, |filters| {
                inputs
                    .streams
                    .iter()
                    .filter(|stream| {
                        stream.status == STATUS_ACTIVE
                            && filters.matches(&stream.stream_type, &stream.name)
                    })
                    .count()
            });
            let filter_suffix = filters
                .as_ref()
                .and_then(Filters::describe)
                .map(|desc| format!(" matching {desc}"))
                .unwrap_or_default();
            match settled {
                Outcome::Passed => format!(
                    "Found {matching_active} active Okta Log Stream(s){filter_suffix} out of {} configured stream(s) ({} active, {} inactive) on {} at {}.",
                    judged.total_streams,
                    judged.active_streams,
                    judged.inactive_streams,
                    inputs.org,
                    finished_at.to_rfc3339()
                ),
                Outcome::Failed if judged.total_streams == 0 => format!(
                    "No Okta Log Streams are configured on {} (observed at {}).",
                    inputs.org,
                    finished_at.to_rfc3339()
                ),
                Outcome::Failed => format!(
                    "Zero active Okta Log Streams{filter_suffix} across {} configured stream(s) ({} active, {} inactive) on {} at {}.",
                    judged.total_streams,
                    judged.active_streams,
                    judged.inactive_streams,
                    inputs.org,
                    finished_at.to_rfc3339()
                ),
                _ => format!(
                    "Okta Log Streams on {} could not be decided ({} stream(s) had an unrecognized status, observed at {}).",
                    inputs.org,
                    judged.unknown_status_streams,
                    finished_at.to_rfc3339()
                ),
            }
        }
    };

    let fixed_facts = vec![
        Observation {
            key: "summary".to_owned(),
            label: "Okta Log Streaming status".to_owned(),
            detail: summary_detail,
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        },
        Observation {
            key: "scope-boundary".to_owned(),
            label: "Partial coverage boundary".to_owned(),
            detail: "Confirms active near-real-time System Log export from Okta (AWS EventBridge or Splunk Cloud) before Okta's 90-day native expiry; destination-side log immutability (ISM-1815) and downstream SIEM alerting and analysis (ISM-1228) are verified separately.".to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        },
    ];

    let mut ordered_streams: Vec<(&LogStream, bool)> = inputs
        .streams
        .iter()
        .map(|stream| {
            let matches = filters
                .as_ref()
                .is_some_and(|filters| filters.matches(&stream.stream_type, &stream.name));
            (stream, matches)
        })
        .collect();
    // Keep matching active streams first, then other active streams, then inactive/unknown, by ID.
    ordered_streams.sort_by(|(a, a_match), (b, b_match)| {
        let rank = |s: &LogStream, matched: bool| match (s.status.as_str(), matched) {
            (STATUS_ACTIVE, true) => 0u8,
            (STATUS_ACTIVE, false) => 1u8,
            (STATUS_INACTIVE, _) => 2u8,
            _ => 3u8,
        };
        rank(a, *a_match)
            .cmp(&rank(b, *b_match))
            .then_with(|| a.id.cmp(&b.id))
    });

    let item_facts: Vec<Observation> = if inputs.error.is_some() {
        Vec::new()
    } else {
        ordered_streams
            .into_iter()
            .map(|(stream, matches)| Observation {
                key: format!("stream-{}", stream.id),
                label: format!("Log stream: {}", stream.name),
                detail: stream_detail(stream, matches),
                source: format!("{SOURCE}, {ENDPOINT}/{}", stream.id),
                observed_at: finished_at,
            })
            .collect()
    };

    let description = match settled {
        Outcome::Passed => format!(
            "Active Okta Log Streaming is configured for Okta {}.",
            inputs.org
        ),
        Outcome::Failed => format!(
            "No active matching Okta Log Stream is configured for Okta {}.",
            inputs.org
        ),
        _ => format!(
            "Okta Log Streaming for Okta {} could not be verified in full.",
            inputs.org
        ),
    };
    let judged_value = serde_json::to_value(&judged).unwrap_or_default();

    fit_observations(
        workspace,
        |facts| {
            CheckResult::new(
                Collection {
                    rule: RULE,
                    target: Target {
                        id: inputs.org.clone(),
                        name: format!("Okta {}", inputs.org),
                    },
                    run: CollectionRun {
                        requested_scope: vec![inputs.org.clone()],
                        window_from: None,
                        as_of: finished_at,
                        collector_version: COLLECTOR_VERSION,
                        started_at,
                        finished_at,
                    },
                    coverage: coverage.clone(),
                },
                evaluated,
                facts,
                description.clone(),
            )
            .with_settings(settings.clone())
            .with_judged(judged_value.clone())
        },
        fixed_facts,
        item_facts,
        finished_at,
    )
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use serde_json::json;

    use super::*;
    use crate::{
        connector_contract::CoverageState,
        test_settings::{Setting, State, Value as SettingValue},
    };

    fn ts(hour: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 9, hour, 0, 0).unwrap()
    }

    fn aws_stream(id: &str, name: &str, status: &str) -> LogStream {
        LogStream {
            id: id.to_owned(),
            name: name.to_owned(),
            stream_type: TYPE_AWS_EVENTBRIDGE.to_owned(),
            status: status.to_owned(),
            created: Some(ts(8)),
            last_updated: Some(ts(9)),
            destination: Destination {
                account_id: Some("123456789012".to_owned()),
                region: Some("us-east-1".to_owned()),
                event_source_name: Some("aws.partner/okta.com/northwind".to_owned()),
                host: None,
                edition: None,
            },
        }
    }

    fn splunk_stream(id: &str, name: &str, status: &str) -> LogStream {
        LogStream {
            id: id.to_owned(),
            name: name.to_owned(),
            stream_type: TYPE_SPLUNK_CLOUD.to_owned(),
            status: status.to_owned(),
            created: Some(ts(7)),
            last_updated: Some(ts(10)),
            destination: Destination {
                account_id: None,
                region: None,
                event_source_name: None,
                host: Some("northwind.splunkcloud.com".to_owned()),
                edition: Some("aws".to_owned()),
            },
        }
    }

    fn default_settings() -> Settings {
        Settings::defaults(PARAMETERS.parameters)
    }

    fn replay_check(check: &CheckResult) -> portable::Verification {
        let bundle = portable::export("northwind", check).unwrap();
        bundle.replay_judged([RULE], &[JUDGE]).unwrap()
    }

    #[test]
    fn active_eventbridge_or_splunk_stream_passes_and_replays() {
        for stream in [
            aws_stream("lst001", "AWS SIEM Stream", STATUS_ACTIVE),
            splunk_stream("lst002", "Splunk Cloud SIEM", STATUS_ACTIVE),
        ] {
            let inputs = Inputs {
                org: "northwind.okta.com".to_owned(),
                observed_at: ts(12),
                streams: vec![stream],
                error: None,
            };
            let check = result("northwind", &inputs, &default_settings(), ts(11));
            assert_eq!(check.outcome(), Outcome::Passed);
            assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
            let verified = replay_check(&check);
            assert_eq!(verified.outcome, Outcome::Passed);
        }
    }

    #[test]
    fn empty_or_all_inactive_streams_fail_and_replay() {
        for streams in [
            Vec::new(),
            vec![
                aws_stream("lst001", "AWS SIEM Stream", STATUS_INACTIVE),
                splunk_stream("lst002", "Splunk Cloud SIEM", STATUS_INACTIVE),
            ],
        ] {
            let inputs = Inputs {
                org: "northwind.okta.com".to_owned(),
                observed_at: ts(12),
                streams,
                error: None,
            };
            let check = result("northwind", &inputs, &default_settings(), ts(11));
            assert_eq!(check.outcome(), Outcome::Failed);
            assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
            let verified = replay_check(&check);
            assert_eq!(verified.outcome, Outcome::Failed);
        }
    }

    #[test]
    fn operator_filters_require_matching_active_stream_and_normalize_case() {
        let inputs = Inputs {
            org: "northwind.okta.com".to_owned(),
            observed_at: ts(12),
            streams: vec![
                aws_stream("lst001", "AWS SIEM Prod", STATUS_ACTIVE),
                splunk_stream("lst002", "Splunk Legacy", STATUS_INACTIVE),
            ],
            error: None,
        };

        // Matching normalized type + name allowlist passes.
        let matching = default_settings()
            .with_for(
                PARAMETERS.parameters,
                REQUIRED_STREAM_TYPE.key,
                SettingValue::Label {
                    label: "  AWS_EventBridge ".to_owned(),
                },
            )
            .with_for(
                PARAMETERS.parameters,
                ALLOWED_STREAM_NAMES.key,
                SettingValue::Names {
                    names: vec![
                        "  aws siem prod ".to_owned(),
                        "AWS SIEM PROD".to_owned(),
                        "Other Stream".to_owned(),
                    ],
                },
            );
        let pass = result("northwind", &inputs, &matching, ts(11));
        assert_eq!(pass.outcome(), Outcome::Passed);
        assert_eq!(replay_check(&pass).outcome, Outcome::Passed);

        // Non-matching required_stream_type fails (only inactive Splunk exists).
        let wrong_type = default_settings().with_for(
            PARAMETERS.parameters,
            REQUIRED_STREAM_TYPE.key,
            SettingValue::Label {
                label: TYPE_SPLUNK_CLOUD.to_owned(),
            },
        );
        let fail_type = result("northwind", &inputs, &wrong_type, ts(11));
        assert_eq!(fail_type.outcome(), Outcome::Failed);
        assert_eq!(replay_check(&fail_type).outcome, Outcome::Failed);

        // Non-matching allowed_stream_names fails.
        let wrong_name = default_settings().with_for(
            PARAMETERS.parameters,
            ALLOWED_STREAM_NAMES.key,
            SettingValue::Names {
                names: vec!["Splunk Legacy".to_owned()],
            },
        );
        let fail_name = result("northwind", &inputs, &wrong_name, ts(11));
        assert_eq!(fail_name.outcome(), Outcome::Failed);
        assert_eq!(replay_check(&fail_name).outcome, Outcome::Failed);

        // Confirmed-empty State::None on allowed_stream_names imposes no name restriction.
        let confirmed_none = default_settings().with_for(
            PARAMETERS.parameters,
            ALLOWED_STREAM_NAMES.key,
            SettingValue::Names { names: Vec::new() },
        );
        assert_eq!(
            confirmed_none.get(ALLOWED_STREAM_NAMES.key).unwrap().state,
            State::None
        );
        let pass_none = result("northwind", &inputs, &confirmed_none, ts(11));
        assert_eq!(pass_none.outcome(), Outcome::Passed);
        assert_eq!(replay_check(&pass_none).outcome, Outcome::Passed);
    }

    #[test]
    fn unrecognized_stream_status_fails_closed_when_no_active_match_exists() {
        let inputs = Inputs {
            org: "northwind.okta.com".to_owned(),
            observed_at: ts(12),
            streams: vec![aws_stream("lst001", "AWS SIEM", "PROVISIONING")],
            error: None,
        };
        let check = result("northwind", &inputs, &default_settings(), ts(11));
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
        assert_eq!(
            check.collection().coverage.reasons(),
            &[CoverageReason::SourceUnavailable]
        );
        assert_eq!(replay_check(&check).outcome, Outcome::InsufficientEvidence);
    }

    #[test]
    fn source_errors_produce_insufficient_evidence_and_replay() {
        for (error, expected_reason) in [
            (SourceError::ScopeDenied, CoverageReason::MissingPermission),
            (
                SourceError::Authentication,
                CoverageReason::MissingPermission,
            ),
            (SourceError::RateLimited, CoverageReason::RateLimit),
            (SourceError::PaginationGap, CoverageReason::PaginationGap),
            (SourceError::Unavailable, CoverageReason::SourceUnavailable),
            (
                SourceError::InvalidResponse,
                CoverageReason::SourceUnavailable,
            ),
        ] {
            let inputs = Inputs {
                org: "northwind.okta.com".to_owned(),
                observed_at: ts(12),
                streams: Vec::new(),
                error: Some(error),
            };
            let check = result("northwind", &inputs, &default_settings(), ts(11));
            assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{error:?}");
            assert_eq!(
                check.collection().coverage.reasons(),
                &[expected_reason],
                "{error:?}"
            );
            assert_eq!(
                replay_check(&check).outcome,
                Outcome::InsufficientEvidence,
                "{error:?}"
            );
        }
    }

    #[test]
    fn splunk_hec_token_and_unknown_settings_are_discarded_at_deserialization() {
        const HEC_SECRET: &str = "splunk-hec-secret-token-a1b2c3d4-9999";
        const EXTRA_SECRET: &str = "extra-credential-should-never-appear";
        let wire = json!({
            "id": "lstsplunk1",
            "name": "Splunk Cloud Prod",
            "type": "splunk_cloud_logstreaming",
            "status": "ACTIVE",
            "created": "2026-01-10T09:00:00.000Z",
            "lastUpdated": "2026-06-15T14:30:00.000Z",
            "settings": {
                "host": "prod.splunkcloud.com",
                "edition": "aws",
                "token": HEC_SECRET,
                "secretKey": EXTRA_SECRET
            },
            "_links": {
                "self": { "href": "https://northwind.okta.com/api/v1/logStreams/lstsplunk1" }
            }
        });
        let raw: RawLogStream = serde_json::from_value(wire).unwrap();
        let stream = parse_stream(raw).unwrap();
        assert_eq!(
            stream.destination.host.as_deref(),
            Some("prod.splunkcloud.com")
        );
        assert_eq!(stream.destination.edition.as_deref(), Some("aws"));
        assert_eq!(stream.destination.account_id, None);
        assert_eq!(stream.destination.region, None);

        let inputs = Inputs {
            org: "northwind.okta.com".to_owned(),
            observed_at: ts(12),
            streams: vec![stream],
            error: None,
        };
        let check = result("northwind", &inputs, &default_settings(), ts(11));
        let bundle = portable::export("northwind", &check).unwrap();
        let encoded = serde_json::to_string(&bundle).unwrap();
        assert!(!encoded.contains(HEC_SECRET), "Splunk HEC token leaked!");
        assert!(!encoded.contains(EXTRA_SECRET), "extra secret leaked!");
        assert!(encoded.contains("prod.splunkcloud.com"));
        assert!(encoded.contains("edition=aws"));
    }

    #[test]
    fn replay_judge_rejects_inconsistent_counts_and_unnormalized_settings() {
        let consistent = JudgedInputs {
            read_complete: true,
            total_streams: 1,
            active_streams: 1,
            inactive_streams: 0,
            unknown_status_streams: 0,
            streams: vec![JudgedStream {
                id: "lst001".to_owned(),
                name: "AWS SIEM".to_owned(),
                stream_type: TYPE_AWS_EVENTBRIDGE.to_owned(),
                status: STATUS_ACTIVE.to_owned(),
            }],
        };
        assert!(consistent.consistent());

        // Mismatched count fails consistency check.
        let mut tampered = consistent.clone();
        tampered.active_streams = 2;
        assert!(!tampered.consistent());
        assert_eq!(
            judge_log_streams(&Judged {
                settings: default_settings(),
                judged: &serde_json::to_value(&tampered).unwrap(),
                finished_at: ts(12),
            }),
            None
        );

        // Overflowing sum fails checked arithmetic.
        let mut overflow = consistent.clone();
        overflow.active_streams = usize::MAX;
        overflow.inactive_streams = 1;
        assert!(!overflow.consistent());

        // Unnormalized setting label fails `Settings::conforms`.
        let unnormalized = Settings::new(vec![
            Setting {
                key: REQUIRED_STREAM_TYPE.key.to_owned(),
                label: REQUIRED_STREAM_TYPE.label.to_owned(),
                state: State::Operator {
                    value: SettingValue::Label {
                        label: "AWS_EVENTBRIDGE".to_owned(),
                    },
                },
            },
            Setting {
                key: ALLOWED_STREAM_NAMES.key.to_owned(),
                label: ALLOWED_STREAM_NAMES.label.to_owned(),
                state: State::Unset,
            },
        ]);
        assert_eq!(
            judge_log_streams(&Judged {
                settings: unnormalized,
                judged: &serde_json::to_value(&consistent).unwrap(),
                finished_at: ts(12),
            }),
            None
        );

        // Tampered parameter label fails `Settings::conforms`.
        let wrong_label = Settings::new(vec![
            Setting {
                key: REQUIRED_STREAM_TYPE.key.to_owned(),
                label: "Wrong label".to_owned(),
                state: State::Unset,
            },
            Setting {
                key: ALLOWED_STREAM_NAMES.key.to_owned(),
                label: ALLOWED_STREAM_NAMES.label.to_owned(),
                state: State::Unset,
            },
        ]);
        assert_eq!(
            judge_log_streams(&Judged {
                settings: wrong_label,
                judged: &serde_json::to_value(&consistent).unwrap(),
                finished_at: ts(12),
            }),
            None
        );
    }

    #[test]
    fn parameter_validation_accepts_documented_types_and_rejects_invalid_values() {
        assert!(REQUIRED_STREAM_TYPE.accepts(&SettingValue::Label {
            label: "aws_eventbridge".to_owned()
        }));
        assert!(REQUIRED_STREAM_TYPE.accepts(&SettingValue::Label {
            label: "  SPLUNK_CLOUD_LOGSTREAMING ".to_owned()
        }));
        assert!(!REQUIRED_STREAM_TYPE.accepts(&SettingValue::Label {
            label: "datadog".to_owned()
        }));
        assert!(!REQUIRED_STREAM_TYPE.accepts(&SettingValue::Label {
            label: "   ".to_owned()
        }));
        assert!(ALLOWED_STREAM_NAMES.accepts(&SettingValue::Names {
            names: vec!["AWS SIEM".to_owned(), "Splunk Prod".to_owned()]
        }));
        assert!(!ALLOWED_STREAM_NAMES.accepts(&SettingValue::Names {
            names: vec!["Bad\nName".to_owned()]
        }));
    }
}
