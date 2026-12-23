//! `azure-devops-auditing-and-stream-protection`: verifies that Azure DevOps Services organisation
//! auditing is turned on (it is disabled by default) and that at least one active Audit Stream
//! exports audit events to an external destination before Azure DevOps deletes native audit logs
//! after 90 days (`ISM-1815`, ML2/ML3, partial).
//!
//! Uses only the read-only OAuth scope `vso.auditlog` paired with the Azure DevOps permission
//! `View audit log` (`Manage audit streams` is never requested). Neither stream destination
//! details (`displayName`, `consumerInputs`) nor raw audit event bodies are ever deserialized,
//! stored, logged, or emitted in receipts.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::{COLLECTOR_VERSION, CONFIRM_AUDITING_STEP, SOURCE_NAME, fitting, non_empty};
use crate::{
    azure_devops::{
        client::{AuditLogSample, AuditStream},
        constants::{
            AUDIT_ACTIVITY_DAYS, AUDIT_STREAM_CONSUMER_TYPES, AUDIT_STREAM_STATUS_DELETED,
            AUDIT_STREAM_STATUS_DISABLED_BY_SYSTEM, AUDIT_STREAM_STATUS_DISABLED_BY_USER,
            AUDIT_STREAM_STATUS_ENABLED, PERM_VIEW_AUDIT_LOG, SCOPE_AUDIT_LOG,
        },
    },
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, Observation, Outcome, Provider,
        RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{Judge, Judged},
    },
    test_settings::{
        Control, Kind, Parameter, ParameterInput, RuleParameterInput, RuleParameters, Settings,
    },
};

pub const RULE: RuleIdentity = RuleIdentity {
    id: "azure-devops-auditing-and-stream-protection",
    version: "azure-devops-auditing-and-stream-protection@1",
    provider: Provider::AzureDevops,
    permissions: &[SCOPE_AUDIT_LOG, PERM_VIEW_AUDIT_LOG],
    check_prefix: "azure-devops",
    record_addressed: true,
    title: "Organisation auditing and audit stream protection",
    statement: "Azure DevOps organisation auditing is enabled and at least one enabled Audit Stream exports audit events to an external destination (matching any configured required consumer types) before 90-day native log expiry. Streams automatically disabled on repeated delivery failures (disabledBySystem) fail this check. Partial coverage for ISM-1815: confirms active export from Azure DevOps, while immutability of the downstream Azure Monitor Logs, Splunk, or Azure Event Grid store must be verified at the destination.",
};

/// Matches an Audit Stream `consumerType` value or an operator setting entry against the
/// identifiers this check offers (ASCII case-insensitive, no other spellings), returning the
/// identifier. `None` means the value is not one this check recognises.
pub(crate) fn canonical_consumer_type(value: &str) -> Option<&'static str> {
    let trimmed = value.trim();
    AUDIT_STREAM_CONSUMER_TYPES
        .iter()
        .copied()
        .find(|known| known.eq_ignore_ascii_case(trimmed))
}

/// Validates one entry of `required_consumer_types` against the identifiers this check offers
/// (`AzureMonitorLogs`, `Splunk`, `EventGrid`, ASCII case-insensitive).
pub fn valid_audit_stream_consumer_type(value: &str) -> bool {
    canonical_consumer_type(value).is_some()
}

pub const PARAM_REQUIRED_CONSUMER_TYPES: Parameter = Parameter {
    key: "required_consumer_types",
    label: "Required audit stream consumer types",
    description: "Optional list of Azure DevOps audit stream consumer types that must each have at least one enabled stream (AzureMonitorLogs, Splunk, or EventGrid). Leave unset or set to none to accept any enabled audit stream.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_audit_stream_consumer_type,
    name_hint: "AzureMonitorLogs, Splunk, or EventGrid",
    ignore_case: true,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[PARAM_REQUIRED_CONSUMER_TYPES],
};

pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[RuleParameterInput {
    rule_id: RULE.id,
    key: PARAM_REQUIRED_CONSUMER_TYPES.key,
    input: ParameterInput {
        control: Control::MultiChoice,
        bounds: None,
        options: &AUDIT_STREAM_CONSUMER_TYPES,
    },
}];

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Organisation audit log enablement (GET /_apis/audit/auditlog?batchSize=1&api-version=7.1-preview.1) and configured Audit Streams (GET /_apis/audit/streams?api-version=7.1-preview.1) for the connected Microsoft Entra-backed Azure DevOps Services organisation. Partial coverage for ISM-1815: verifies active export before 90-day native expiry, not downstream SIEM or storage immutability.",
    how_to_fix: "Turn on Log Audit Events under Organization settings > Security > Policies (requires a Microsoft Entra ID-backed organisation), configure and enable at least one Audit Stream under Organization settings > Auditing > Streams (Azure Monitor Logs, Splunk, or Azure Event Grid) matching any required_consumer_types setting, and re-enable any stream disabled after delivery failures (disabledBySystem). When evidence is insufficient, grant the connector identity vso.auditlog and the View audit log permission under Organization settings > Permissions (Manage audit streams is not requested).",
    versions: &[RuleVersion {
        version: RULE.version,
        checks: "A minimal enablement probe of GET /_apis/audit/auditlog?batchSize=1&api-version=7.1-preview.1 (and any operator confirmation that auditing is off) together with all configured Audit Streams from GET /_apis/audit/streams?api-version=7.1-preview.1, recording organisation name, probe status, when the newest audit entry the probe returned happened, and non-secret stream metadata (id, consumerType, status, statusReason, updatedTime). Stream display names, destination credentials (consumerInputs) and raw audit event bodies are never read or stored. Streams automatically disabled on delivery failures (disabledBySystem) fail this check; downstream destination immutability must be verified at the destination.",
        passes_when: "Organisation auditing is enabled (the audit log probe returned at least one entry from the last 8 days or hasMore=true; the evidence shows when the newest returned entry happened) and at least one Audit Stream has status enabled (satisfying every configured required_consumer_types target when set).",
        fails_when: "The operator confirmed organisation auditing is off, zero Audit Streams are configured, every configured Audit Stream is disabled or deleted (including disabledBySystem after repeated delivery failures), or no enabled stream satisfies a configured required_consumer_types entry.",
        insufficient_when: "The connector lacks vso.auditlog or View audit log (HTTP 401/403 or AuditLog Read denied), the Auditing API is unavailable (HTTP 404/5xx/timeout/429, which includes an organisation not backed by Microsoft Entra ID), the audit log probe returned no entry from the last 8 days while an enabled stream exists, a stream reports backfilling or unknown status with no qualifying enabled stream, or an enabled stream reports a consumer type this check does not recognise while a required type is unmatched.",
        ..RuleVersion::BASE
    }],
};

pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_auditing_and_streams,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditingProbeStatus {
    /// Audit log probe succeeded and returned at least one entry or `hasMore == true`.
    Enabled,
    /// The operator confirmed organisation auditing is turned off.
    Disabled,
    /// Audit log probe returned HTTP 200 with zero entries and `hasMore == false`.
    Empty,
    /// Missing `vso.auditlog` scope or `View audit log` permission (HTTP 401/403 or Read denied).
    MissingPermission,
    /// Non-Entra-backed organisation (HTTP 404), preview API outage, timeout, rate limit, or invalid JSON.
    Unavailable,
}

impl AuditingProbeStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::Empty => "empty",
            Self::MissingPermission => "missing_permission",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditStreamsReadStatus {
    /// `GET /_apis/audit/streams` succeeded and returned all configured streams.
    Read,
    /// Streams were not requested because the audit log probe did not succeed or the operator
    /// confirmed auditing is off.
    NotQueried,
    /// Missing `vso.auditlog` scope or `View audit log` permission (HTTP 401/403).
    MissingPermission,
    /// Preview endpoint unavailable (HTTP 404/5xx/timeout/429/malformed JSON).
    Unavailable,
}

/// Non-secret metadata for one Audit Stream stored in `record.judged` for deterministic replay.
/// Never carries `consumerInputs` credentials or the stream's display name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JudgedAuditStream {
    pub id: i64,
    pub consumer_type: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_time: Option<DateTime<Utc>>,
}

impl From<&AuditStream> for JudgedAuditStream {
    fn from(stream: &AuditStream) -> Self {
        Self {
            id: stream.id,
            consumer_type: stream.consumer_type.clone(),
            status: stream.status.clone(),
            status_reason: stream.status_reason.clone(),
            updated_time: stream.updated_time,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamClass {
    Enabled,
    DisabledByUser,
    DisabledBySystem,
    Deleted,
    NonFinalOrUnknown,
}

fn classify_stream_status(status: &str) -> StreamClass {
    match status.trim() {
        AUDIT_STREAM_STATUS_ENABLED => StreamClass::Enabled,
        AUDIT_STREAM_STATUS_DISABLED_BY_USER => StreamClass::DisabledByUser,
        AUDIT_STREAM_STATUS_DISABLED_BY_SYSTEM => StreamClass::DisabledBySystem,
        AUDIT_STREAM_STATUS_DELETED => StreamClass::Deleted,
        _ => StreamClass::NonFinalOrUnknown,
    }
}

/// How many streams fall into each class, counted from the streams themselves.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct StreamTally {
    enabled: usize,
    disabled: usize,
    disabled_by_system: usize,
    non_final_or_unknown: usize,
}

impl StreamTally {
    fn of(streams: &[JudgedAuditStream]) -> Self {
        let mut tally = Self::default();
        for stream in streams {
            match classify_stream_status(&stream.status) {
                StreamClass::Enabled => tally.enabled += 1,
                StreamClass::DisabledBySystem => {
                    tally.disabled += 1;
                    tally.disabled_by_system += 1;
                }
                StreamClass::DisabledByUser | StreamClass::Deleted => tally.disabled += 1,
                StreamClass::NonFinalOrUnknown => tally.non_final_or_unknown += 1,
            }
        }
        tally
    }
}

/// Complete, deterministic judged input for `azure-devops-auditing-and-stream-protection@1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JudgedAuditingStreams {
    pub organization: String,
    pub auditing_probe: AuditingProbeStatus,
    pub audit_log_entry_count: usize,
    pub audit_log_has_more: bool,
    /// When the newest audit entry the probe returned happened, so a reader sees how recent the
    /// proof that auditing is on is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_log_latest_entry: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auditing_policy_confirmed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_note: Option<String>,
    pub streams_read: AuditStreamsReadStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streams_note: Option<String>,
    pub total_streams: usize,
    pub enabled_streams: usize,
    pub disabled_streams: usize,
    pub disabled_by_system_streams: usize,
    pub non_final_or_unknown_streams: usize,
    #[serde(default)]
    pub streams: Vec<JudgedAuditStream>,
}

impl JudgedAuditingStreams {
    #[allow(clippy::too_many_arguments)]
    pub fn from_observed(
        organization: String,
        auditing_probe: AuditingProbeStatus,
        sample: Option<&AuditLogSample>,
        auditing_policy_confirmed: Option<String>,
        probe_note: Option<String>,
        streams_read: AuditStreamsReadStatus,
        streams_note: Option<String>,
        observed_streams: &[AuditStream],
    ) -> Self {
        let mut streams: Vec<JudgedAuditStream> = if streams_read == AuditStreamsReadStatus::Read {
            observed_streams
                .iter()
                .map(JudgedAuditStream::from)
                .collect()
        } else {
            Vec::new()
        };
        streams.sort_by_key(|stream| stream.id);
        let tally = StreamTally::of(&streams);

        Self {
            organization,
            auditing_probe,
            audit_log_entry_count: sample.map_or(0, |s| s.entry_count),
            audit_log_has_more: sample.is_some_and(|s| s.has_more),
            audit_log_latest_entry: sample.and_then(|s| s.latest_timestamp),
            auditing_policy_confirmed,
            probe_note,
            streams_read,
            streams_note,
            total_streams: streams.len(),
            enabled_streams: tally.enabled,
            disabled_streams: tally.disabled,
            disabled_by_system_streams: tally.disabled_by_system,
            non_final_or_unknown_streams: tally.non_final_or_unknown,
            streams,
        }
    }

    /// Validates that every recorded count matches the recorded streams, so a tampered or corrupt
    /// receipt cannot replay.
    pub fn consistent(&self) -> bool {
        if self.organization.trim().is_empty() || self.organization.chars().any(char::is_control) {
            return false;
        }
        if self.streams_read != AuditStreamsReadStatus::Read && !self.streams.is_empty() {
            return false;
        }
        let mut seen_ids = BTreeSet::new();
        for stream in &self.streams {
            if !seen_ids.insert(stream.id)
                || stream.consumer_type.trim().is_empty()
                || stream.consumer_type.chars().any(char::is_control)
                || stream.status.trim().is_empty()
                || stream.status.chars().any(char::is_control)
                || stream
                    .status_reason
                    .as_deref()
                    .is_some_and(|s| s.chars().any(char::is_control))
            {
                return false;
            }
        }
        let tally = StreamTally::of(&self.streams);
        self.total_streams == self.streams.len()
            && self.enabled_streams == tally.enabled
            && self.disabled_streams == tally.disabled
            && self.disabled_by_system_streams == tally.disabled_by_system
            && self.non_final_or_unknown_streams == tally.non_final_or_unknown
    }
}

fn resolve_required_consumer_types(settings: &Settings) -> Option<Option<BTreeSet<&'static str>>> {
    match settings.names(PARAM_REQUIRED_CONSUMER_TYPES.key) {
        None => Some(None),
        Some(names) if names.is_empty() => Some(None),
        Some(names) => {
            let mut set = BTreeSet::new();
            for raw in names {
                set.insert(canonical_consumer_type(&raw)?);
            }
            Some(Some(set))
        }
    }
}

/// Pure, deterministic evaluation of `azure-devops-auditing-and-stream-protection`.
/// Returns `None` only when `judged` fails consistency checks or `settings` are malformed.
pub fn evaluate_auditing_and_streams(
    judged: &JudgedAuditingStreams,
    settings: &Settings,
) -> Option<(Outcome, String)> {
    if !judged.consistent() {
        return None;
    }
    let required_types = resolve_required_consumer_types(settings)?;

    // 1. Operator-confirmed auditing off -> Failed with a plain reason (never an error).
    if judged
        .auditing_policy_confirmed
        .as_deref()
        .is_some_and(|v| v.eq_ignore_ascii_case("off"))
        || judged.auditing_probe == AuditingProbeStatus::Disabled
    {
        return Some((
            Outcome::Failed,
            "The operator confirmed that Azure DevOps organisation auditing is turned off (Log Audit Events is off by default); enable auditing under Organization settings > Security > Policies and configure at least one active Audit Stream."
                .to_owned(),
        ));
    }

    // 2. Permission or availability failure on the audit log probe -> InsufficientEvidence.
    match judged.auditing_probe {
        AuditingProbeStatus::MissingPermission => {
            let detail = non_empty(judged.probe_note.as_deref())
                .unwrap_or("Azure DevOps refused access to the Auditing API; grant the vso.auditlog scope and View audit log permission.")
                .to_owned();
            return Some((Outcome::InsufficientEvidence, detail));
        }
        AuditingProbeStatus::Unavailable => {
            let detail = non_empty(judged.probe_note.as_deref())
                .unwrap_or("Azure DevOps Auditing API is unavailable (requires a Microsoft Entra ID-backed organisation).")
                .to_owned();
            return Some((Outcome::InsufficientEvidence, detail));
        }
        AuditingProbeStatus::Enabled
        | AuditingProbeStatus::Empty
        | AuditingProbeStatus::Disabled => {}
    }

    // 3. Permission or availability failure on Audit Streams -> InsufficientEvidence.
    match judged.streams_read {
        AuditStreamsReadStatus::MissingPermission => {
            let detail = non_empty(judged.streams_note.as_deref())
                .unwrap_or("Azure DevOps refused access to Audit Streams; grant the vso.auditlog scope and View audit log permission.")
                .to_owned();
            return Some((Outcome::InsufficientEvidence, detail));
        }
        AuditStreamsReadStatus::Unavailable | AuditStreamsReadStatus::NotQueried => {
            let detail = non_empty(judged.streams_note.as_deref())
                .unwrap_or("Azure DevOps Audit Streams endpoint was unavailable.")
                .to_owned();
            return Some((Outcome::InsufficientEvidence, detail));
        }
        AuditStreamsReadStatus::Read => {}
    }

    // 4. Zero configured streams -> Failed with a plain reason.
    if judged.total_streams == 0 {
        let detail = if judged.auditing_probe == AuditingProbeStatus::Enabled {
            "Azure DevOps auditing is enabled, but no Audit Stream is configured to export audit events before 90-day native log expiry."
                .to_owned()
        } else {
            "No Azure DevOps Audit Stream is configured to export audit events before 90-day native log expiry, and the audit log probe returned no entries."
                .to_owned()
        };
        return Some((Outcome::Failed, detail));
    }

    // 5. No enabled stream -> Failed when all streams are disabled/deleted; InsufficientEvidence
    //    when a stream is still backfilling or reports an unknown status.
    if judged.enabled_streams == 0 {
        if judged.non_final_or_unknown_streams > 0 {
            return Some((
                Outcome::InsufficientEvidence,
                format!(
                    "No Azure DevOps Audit Stream is currently enabled ({} stream(s) are backfilling or report an unknown status; {} disabled).",
                    judged.non_final_or_unknown_streams, judged.disabled_streams
                ),
            ));
        }
        let detail = if judged.disabled_by_system_streams > 0 {
            format!(
                "No active Azure DevOps Audit Stream is running; all {} configured stream(s) are disabled or deleted ({} automatically disabled by Azure DevOps after repeated delivery failures).",
                judged.total_streams, judged.disabled_by_system_streams
            )
        } else {
            format!(
                "No active Azure DevOps Audit Stream is running; all {} configured stream(s) are disabled or deleted.",
                judged.total_streams
            )
        };
        return Some((Outcome::Failed, detail));
    }

    // 6. Optional required_consumer_types filter: every required type must have >= 1 enabled stream.
    if let Some(required) = required_types {
        let enabled: Vec<&JudgedAuditStream> = judged
            .streams
            .iter()
            .filter(|stream| classify_stream_status(&stream.status) == StreamClass::Enabled)
            .collect();
        let enabled_types: BTreeSet<&'static str> = enabled
            .iter()
            .filter_map(|stream| canonical_consumer_type(&stream.consumer_type))
            .collect();
        let missing: Vec<&'static str> = required
            .iter()
            .copied()
            .filter(|req| !enabled_types.contains(req))
            .collect();
        if !missing.is_empty() {
            let missing_labels = missing.join(", ");
            // An enabled stream whose consumer type this check does not recognise may be the
            // required destination under another spelling, so it can never prove a failure.
            let unrecognised: BTreeSet<&str> = enabled
                .iter()
                .filter(|stream| canonical_consumer_type(&stream.consumer_type).is_none())
                .map(|stream| stream.consumer_type.as_str())
                .collect();
            if !unrecognised.is_empty() {
                return Some((
                    Outcome::InsufficientEvidence,
                    format!(
                        "Required Audit Stream consumer type(s) [{missing_labels}] were not found, but an enabled stream reports a consumer type this check does not recognise ({}).",
                        unrecognised.into_iter().collect::<Vec<_>>().join(", ")
                    ),
                ));
            }
            let missing_has_non_final = judged.streams.iter().any(|stream| {
                classify_stream_status(&stream.status) == StreamClass::NonFinalOrUnknown
                    && canonical_consumer_type(&stream.consumer_type)
                        .is_some_and(|ct| missing.contains(&ct))
            });
            if missing_has_non_final {
                return Some((
                    Outcome::InsufficientEvidence,
                    format!(
                        "Required Audit Stream consumer type(s) [{missing_labels}] have no enabled stream yet (a matching stream is backfilling or reports an unknown status)."
                    ),
                ));
            }
            return Some((
                Outcome::Failed,
                format!(
                    "No enabled Azure DevOps Audit Stream matches required consumer type(s): {missing_labels}."
                ),
            ));
        }
    }

    // 7. At least one qualifying enabled stream exists, but the audit log probe returned 0 entries
    //    and hasMore=false -> fail closed to InsufficientEvidence.
    if judged.auditing_probe == AuditingProbeStatus::Empty {
        return Some((
            Outcome::InsufficientEvidence,
            format!(
                "At least one Azure DevOps Audit Stream is enabled, but the audit log holds no entry from the last {AUDIT_ACTIVITY_DAYS} days, so auditing may be off: {CONFIRM_AUDITING_STEP}."
            ),
        ));
    }

    // 8. Auditing enabled + at least one qualifying enabled Audit Stream -> Passed.
    let active_destinations: Vec<String> = judged
        .streams
        .iter()
        .filter(|stream| classify_stream_status(&stream.status) == StreamClass::Enabled)
        .map(|stream| format!("#{} {}", stream.id, stream.consumer_type))
        .collect();
    let system_disabled_note = if judged.disabled_by_system_streams > 0 {
        format!(
            " Note: {} other stream(s) were automatically disabled by Azure DevOps after repeated delivery failures.",
            judged.disabled_by_system_streams
        )
    } else {
        String::new()
    };
    Some((
        Outcome::Passed,
        format!(
            "Azure DevOps organisation auditing is enabled ({}) and {} active Audit Stream(s) export events before 90-day native expiry ({}).{} Downstream destination immutability must be verified at the destination.",
            latest_entry_text(judged),
            judged.enabled_streams,
            active_destinations.join(", "),
            system_disabled_note
        ),
    ))
}

/// Says when the newest audit entry the probe returned happened.
fn latest_entry_text(judged: &JudgedAuditingStreams) -> String {
    match judged.audit_log_latest_entry {
        Some(at) => format!(
            "the newest audit entry the probe returned is from {}",
            at.to_rfc3339()
        ),
        None => "the probe returned no entry time".to_owned(),
    }
}

fn format_stream_observation(stream: &JudgedAuditStream) -> String {
    let mut parts = vec![
        format!("id={}", stream.id),
        format!("consumerType={}", stream.consumer_type),
        format!("status={}", stream.status),
    ];
    if let Some(reason) = non_empty(stream.status_reason.as_deref()) {
        parts.push(format!("statusReason={reason}"));
    }
    if let Some(updated) = stream.updated_time {
        parts.push(format!("updatedTime={}", updated.to_rfc3339()));
    }
    if classify_stream_status(&stream.status) == StreamClass::DisabledBySystem {
        parts.push("autoDisabledOnDeliveryFailure=true".to_owned());
    }
    parts.join("; ")
}

pub(crate) fn auditing_and_streams_check(
    workspace: &str,
    target: Target,
    judged: &JudgedAuditingStreams,
    settings: &Settings,
    coverage: Coverage,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let (outcome, summary_detail) = evaluate_auditing_and_streams(judged, settings).unwrap_or((
        Outcome::InsufficientEvidence,
        "audit stream evaluation failed consistency check".to_owned(),
    ));
    let probe_detail = match judged.auditing_probe {
        AuditingProbeStatus::Enabled => format!(
            "organisation={}, status=enabled (probe returned {} entry/entries, hasMore={}; {})",
            judged.organization,
            judged.audit_log_entry_count,
            judged.audit_log_has_more,
            latest_entry_text(judged)
        ),
        AuditingProbeStatus::Disabled => format!(
            "organisation={}, status=disabled ({})",
            judged.organization,
            non_empty(judged.probe_note.as_deref()).unwrap_or("Log Audit Events is turned off")
        ),
        AuditingProbeStatus::Empty => format!(
            "organisation={}, status=empty (no entry from the last {AUDIT_ACTIVITY_DAYS} days, hasMore=false)",
            judged.organization
        ),
        AuditingProbeStatus::MissingPermission => format!(
            "organisation={}, status=missing_permission ({})",
            judged.organization,
            non_empty(judged.probe_note.as_deref())
                .unwrap_or("requires vso.auditlog and View audit log")
        ),
        AuditingProbeStatus::Unavailable => format!(
            "organisation={}, status=unavailable ({})",
            judged.organization,
            non_empty(judged.probe_note.as_deref()).unwrap_or("Auditing API unavailable")
        ),
    };
    let source = format!("{SOURCE_NAME}, {}", target.name);

    let build_with = |kept_streams: usize| {
        let mut observations = vec![
            Observation {
                key: "auditing-streams-summary".to_owned(),
                label: "Auditing and audit streams".to_owned(),
                detail: summary_detail.clone(),
                source: source.clone(),
                observed_at: finished_at,
            },
            Observation {
                key: "auditing-probe".to_owned(),
                label: "Audit log enablement probe".to_owned(),
                detail: probe_detail.clone(),
                source: source.clone(),
                observed_at: finished_at,
            },
        ];
        for stream in judged.streams.iter().take(kept_streams) {
            observations.push(Observation {
                key: format!("audit-stream-{}", stream.id),
                label: format!("Audit stream #{}", stream.id),
                detail: format_stream_observation(stream),
                source: source.clone(),
                observed_at: finished_at,
            });
        }
        if kept_streams < judged.streams.len() {
            observations.push(Observation {
                key: "audit-streams-omitted".to_owned(),
                label: "Additional audit streams".to_owned(),
                detail: format!(
                    "{} additional audit stream(s) omitted to fit export size",
                    judged.streams.len() - kept_streams
                ),
                source: source.clone(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: RULE,
                target: target.clone(),
                run: CollectionRun {
                    requested_scope: vec![target.id.clone()],
                    window_from: None,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: coverage.clone(),
            },
            outcome,
            observations,
            format!("{} on {}.", RULE.title, target.name),
        )
        .with_settings(settings.clone())
        .with_judged(serde_json::to_value(judged).expect("JudgedAuditingStreams serializes"))
    };

    fitting(workspace, judged.streams.len(), build_with)
}

fn judge_auditing_and_streams(input: &Judged<'_>) -> Option<Outcome> {
    if !input.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let judged: JudgedAuditingStreams = serde_json::from_value(input.judged.clone()).ok()?;
    evaluate_auditing_and_streams(&judged, &input.settings).map(|(outcome, _)| outcome)
}
