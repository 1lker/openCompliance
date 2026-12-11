//! `azure-devops-auditing-and-stream-protection`: verifies that Azure DevOps Services organisation
//! auditing is turned on (it is disabled by default) and that at least one active Audit Stream
//! exports audit events to an external destination before Azure DevOps deletes native audit logs
//! after 90 days (`ISM-1815`, ML2/ML3, partial).
//!
//! Uses only the read-only OAuth scope `vso.auditlog` paired with the Azure DevOps permission
//! `View audit log` (`Manage audit streams` is never requested). Neither stream destination
//! secrets (`consumerInputs`) nor raw audit event bodies are ever deserialized, stored, logged, or
//! emitted in receipts.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::{COLLECTOR_VERSION, SOURCE_NAME, fitting, non_empty};
use crate::{
    azure_devops::{
        client::AuditStream,
        constants::{
            AUDIT_STREAM_CONSUMER_TYPES, AUDIT_STREAM_STATUS_BACKFILLING,
            AUDIT_STREAM_STATUS_DELETED, AUDIT_STREAM_STATUS_DISABLED_BY_SYSTEM,
            AUDIT_STREAM_STATUS_DISABLED_BY_USER, AUDIT_STREAM_STATUS_ENABLED,
            AUDIT_STREAM_STATUS_UNKNOWN, PERM_VIEW_AUDIT_LOG, SCOPE_AUDIT_LOG,
        },
    },
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, Observation, Outcome, Provider,
        RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
    },
    test_settings::{
        Control, Kind, Parameter, ParameterInput, RuleParameterInput, RuleParameters, Settings,
    },
};

fn is_zero(value: &usize) -> bool {
    *value == 0
}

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

/// Canonicalizes an Azure DevOps Audit Stream `consumerType` value or operator setting entry into
/// its lowercase comparison form (`"azuremonitorlogs"`, `"splunk"`, or `"eventgrid"`).
pub(crate) fn canonical_consumer_type(value: &str) -> Option<&'static str> {
    let normalized = value.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "azuremonitorlogs" | "azure monitor logs" | "azure_monitor_logs" => {
            Some("azuremonitorlogs")
        }
        "splunk" => Some("splunk"),
        "eventgrid" | "azureeventgrid" | "event grid" | "azure event grid" | "event_grid"
        | "azure_event_grid" => Some("eventgrid"),
        _ => None,
    }
}

fn display_consumer_type(canonical: &str) -> &'static str {
    match canonical {
        "azuremonitorlogs" => "AzureMonitorLogs",
        "splunk" => "Splunk",
        "eventgrid" => "EventGrid",
        _ => "Unknown",
    }
}

/// Validates one entry of `required_consumer_types` against Microsoft's documented Azure DevOps
/// Audit Stream targets (`AzureMonitorLogs`, `Splunk`, `EventGrid`, ASCII case-insensitive).
pub fn valid_audit_stream_consumer_type(value: &str) -> bool {
    let trimmed = value.trim();
    AUDIT_STREAM_CONSUMER_TYPES
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(trimmed))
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
        checks: "A minimal enablement probe of GET /_apis/audit/auditlog?batchSize=1&api-version=7.1-preview.1 (and any operator confirmation that auditing is off) together with all configured Audit Streams from GET /_apis/audit/streams?api-version=7.1-preview.1, recording organisation name, probe status, and non-secret stream metadata (id, displayName, consumerType, status, statusReason, updatedTime). Destination credentials (consumerInputs) and raw audit event bodies are never read or stored. Streams automatically disabled on delivery failures (disabledBySystem) fail this check; downstream destination immutability must be verified at the destination.",
        passes_when: "Organisation auditing is enabled (audit log probe returned at least one entry or hasMore=true) and at least one Audit Stream has status enabled (satisfying every configured required_consumer_types target when set).",
        fails_when: "Organisation auditing is disabled (reported disabled by Azure DevOps or confirmed off by the operator), zero Audit Streams are configured, every configured Audit Stream is disabled or deleted (including disabledBySystem after repeated delivery failures), or no enabled stream satisfies a configured required_consumer_types entry.",
        insufficient_when: "The connector lacks vso.auditlog or View audit log (HTTP 401/403 or AuditLog Read denied), the organisation is not backed by Microsoft Entra ID or the preview endpoint is unavailable (HTTP 404/5xx/timeout/429), the audit log probe returned zero entries while an enabled stream exists, or a stream reports backfilling/unknown status with no qualifying enabled stream.",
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
    /// Organisation auditing is disabled (API reported auditing disabled or operator confirmed off).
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
    /// Streams were not queried because the auditing probe already determined auditing was disabled or unreadable.
    NotQueried,
    /// Missing `vso.auditlog` scope or `View audit log` permission (HTTP 401/403).
    MissingPermission,
    /// Preview endpoint unavailable (HTTP 404/5xx/timeout/429/malformed JSON).
    Unavailable,
}

/// Non-secret metadata for one Audit Stream stored in `record.judged` for deterministic replay.
/// Never carries `consumerInputs` credentials.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JudgedAuditStream {
    pub id: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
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
            display_name: stream.display_name.clone(),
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
        AUDIT_STREAM_STATUS_BACKFILLING | AUDIT_STREAM_STATUS_UNKNOWN => {
            StreamClass::NonFinalOrUnknown
        }
        _ => StreamClass::NonFinalOrUnknown,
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
    #[serde(default, skip_serializing_if = "is_zero")]
    pub omitted_enabled_streams: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub omitted_disabled_streams: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub omitted_disabled_by_system_streams: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub omitted_non_final_or_unknown_streams: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub omitted_enabled_consumer_types: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub omitted_non_final_consumer_types: Vec<String>,
}

impl JudgedAuditingStreams {
    #[allow(clippy::too_many_arguments)]
    pub fn from_observed(
        organization: String,
        auditing_probe: AuditingProbeStatus,
        audit_log_entry_count: usize,
        audit_log_has_more: bool,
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
        streams.sort_by(|a, b| {
            a.id.cmp(&b.id)
                .then_with(|| a.consumer_type.cmp(&b.consumer_type))
                .then_with(|| a.display_name.cmp(&b.display_name))
        });

        let mut enabled_streams = 0usize;
        let mut disabled_streams = 0usize;
        let mut disabled_by_system_streams = 0usize;
        let mut non_final_or_unknown_streams = 0usize;
        for stream in &streams {
            match classify_stream_status(&stream.status) {
                StreamClass::Enabled => enabled_streams = enabled_streams.saturating_add(1),
                StreamClass::DisabledBySystem => {
                    disabled_streams = disabled_streams.saturating_add(1);
                    disabled_by_system_streams = disabled_by_system_streams.saturating_add(1);
                }
                StreamClass::DisabledByUser | StreamClass::Deleted => {
                    disabled_streams = disabled_streams.saturating_add(1);
                }
                StreamClass::NonFinalOrUnknown => {
                    non_final_or_unknown_streams = non_final_or_unknown_streams.saturating_add(1);
                }
            }
        }

        Self {
            organization,
            auditing_probe,
            audit_log_entry_count,
            audit_log_has_more,
            auditing_policy_confirmed,
            probe_note,
            streams_read,
            streams_note,
            total_streams: streams.len(),
            enabled_streams,
            disabled_streams,
            disabled_by_system_streams,
            non_final_or_unknown_streams,
            streams,
            omitted_enabled_streams: 0,
            omitted_disabled_streams: 0,
            omitted_disabled_by_system_streams: 0,
            omitted_non_final_or_unknown_streams: 0,
            omitted_enabled_consumer_types: Vec::new(),
            omitted_non_final_consumer_types: Vec::new(),
        }
    }

    /// Validates internal invariants with checked arithmetic so a tampered or corrupt receipt
    /// cannot replay.
    pub fn consistent(&self) -> bool {
        if self.organization.trim().is_empty() || self.organization.chars().any(char::is_control) {
            return false;
        }
        if self.streams_read != AuditStreamsReadStatus::Read {
            return self.total_streams == 0
                && self.enabled_streams == 0
                && self.disabled_streams == 0
                && self.disabled_by_system_streams == 0
                && self.non_final_or_unknown_streams == 0
                && self.streams.is_empty()
                && self.omitted_enabled_streams == 0
                && self.omitted_disabled_streams == 0
                && self.omitted_disabled_by_system_streams == 0
                && self.omitted_non_final_or_unknown_streams == 0
                && self.omitted_enabled_consumer_types.is_empty()
                && self.omitted_non_final_consumer_types.is_empty();
        }
        let Some(sum) = self
            .enabled_streams
            .checked_add(self.disabled_streams)
            .and_then(|subtotal| subtotal.checked_add(self.non_final_or_unknown_streams))
        else {
            return false;
        };
        let Some(omitted_total) = self
            .omitted_enabled_streams
            .checked_add(self.omitted_disabled_streams)
            .and_then(|subtotal| subtotal.checked_add(self.omitted_non_final_or_unknown_streams))
        else {
            return false;
        };
        let Some(accounted_streams) = self.streams.len().checked_add(omitted_total) else {
            return false;
        };
        if sum != self.total_streams
            || accounted_streams != self.total_streams
            || self.disabled_by_system_streams > self.disabled_streams
            || self.omitted_disabled_by_system_streams > self.omitted_disabled_streams
        {
            return false;
        }
        if (self.omitted_enabled_streams == 0 && !self.omitted_enabled_consumer_types.is_empty())
            || (self.omitted_non_final_or_unknown_streams == 0
                && !self.omitted_non_final_consumer_types.is_empty())
        {
            return false;
        }
        for list in [
            &self.omitted_enabled_consumer_types,
            &self.omitted_non_final_consumer_types,
        ] {
            let mut seen_ct = BTreeSet::new();
            for ct in list {
                if canonical_consumer_type(ct) != Some(ct.as_str()) || !seen_ct.insert(ct.as_str())
                {
                    return false;
                }
            }
        }
        let mut seen_ids = BTreeSet::new();
        let mut enabled = 0usize;
        let mut disabled = 0usize;
        let mut disabled_by_system = 0usize;
        let mut non_final = 0usize;
        for stream in &self.streams {
            if !seen_ids.insert(stream.id)
                || stream.consumer_type.trim().is_empty()
                || stream.consumer_type.chars().any(char::is_control)
                || stream.status.trim().is_empty()
                || stream.status.chars().any(char::is_control)
                || stream
                    .display_name
                    .as_deref()
                    .is_some_and(|s| s.chars().any(char::is_control))
                || stream
                    .status_reason
                    .as_deref()
                    .is_some_and(|s| s.chars().any(char::is_control))
            {
                return false;
            }
            match classify_stream_status(&stream.status) {
                StreamClass::Enabled => {
                    let Some(next) = enabled.checked_add(1) else {
                        return false;
                    };
                    enabled = next;
                }
                StreamClass::DisabledBySystem => {
                    let Some(next_d) = disabled.checked_add(1) else {
                        return false;
                    };
                    let Some(next_s) = disabled_by_system.checked_add(1) else {
                        return false;
                    };
                    disabled = next_d;
                    disabled_by_system = next_s;
                }
                StreamClass::DisabledByUser | StreamClass::Deleted => {
                    let Some(next_d) = disabled.checked_add(1) else {
                        return false;
                    };
                    disabled = next_d;
                }
                StreamClass::NonFinalOrUnknown => {
                    let Some(next_n) = non_final.checked_add(1) else {
                        return false;
                    };
                    non_final = next_n;
                }
            }
        }
        let Some(total_enabled) = enabled.checked_add(self.omitted_enabled_streams) else {
            return false;
        };
        let Some(total_disabled) = disabled.checked_add(self.omitted_disabled_streams) else {
            return false;
        };
        let Some(total_disabled_by_system) =
            disabled_by_system.checked_add(self.omitted_disabled_by_system_streams)
        else {
            return false;
        };
        let Some(total_non_final) =
            non_final.checked_add(self.omitted_non_final_or_unknown_streams)
        else {
            return false;
        };
        total_enabled == self.enabled_streams
            && total_disabled == self.disabled_streams
            && total_disabled_by_system == self.disabled_by_system_streams
            && total_non_final == self.non_final_or_unknown_streams
    }
}

fn resolve_required_consumer_types(settings: &Settings) -> Option<Option<BTreeSet<&'static str>>> {
    match settings.names(PARAM_REQUIRED_CONSUMER_TYPES.key) {
        None => Some(None),
        Some(names) if names.is_empty() => Some(None),
        Some(names) => {
            let mut set = BTreeSet::new();
            for raw in names {
                let canonical = canonical_consumer_type(&raw)?;
                set.insert(canonical);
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

    // 1. Confirmed auditing disabled -> Failed with a plain reason (never an error).
    if judged
        .auditing_policy_confirmed
        .as_deref()
        .is_some_and(|v| v.eq_ignore_ascii_case("off"))
        || judged.auditing_probe == AuditingProbeStatus::Disabled
    {
        return Some((
            Outcome::Failed,
            "Azure DevOps organisation auditing is turned off (Log Audit Events is disabled by default); enable auditing under Organization settings > Security > Policies and configure at least one active Audit Stream."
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
        let mut enabled_types: BTreeSet<&'static str> = judged
            .streams
            .iter()
            .filter(|stream| classify_stream_status(&stream.status) == StreamClass::Enabled)
            .filter_map(|stream| canonical_consumer_type(&stream.consumer_type))
            .collect();
        for omitted in &judged.omitted_enabled_consumer_types {
            if let Some(canonical) = canonical_consumer_type(omitted) {
                enabled_types.insert(canonical);
            }
        }
        let missing: Vec<&'static str> = required
            .iter()
            .copied()
            .filter(|req| !enabled_types.contains(req))
            .collect();
        if !missing.is_empty() {
            let missing_has_non_final = judged.streams.iter().any(|stream| {
                classify_stream_status(&stream.status) == StreamClass::NonFinalOrUnknown
                    && canonical_consumer_type(&stream.consumer_type)
                        .is_some_and(|ct| missing.contains(&ct))
            }) || judged.omitted_non_final_consumer_types.iter().any(
                |ct| canonical_consumer_type(ct).is_some_and(|canon| missing.contains(&canon)),
            );
            let missing_labels: Vec<&'static str> =
                missing.iter().map(|ct| display_consumer_type(ct)).collect();
            if missing_has_non_final {
                return Some((
                    Outcome::InsufficientEvidence,
                    format!(
                        "Required Audit Stream consumer type(s) [{}] have no enabled stream yet (a matching stream is backfilling or reports an unknown status).",
                        missing_labels.join(", ")
                    ),
                ));
            }
            return Some((
                Outcome::Failed,
                format!(
                    "No enabled Azure DevOps Audit Stream matches required consumer type(s): {}.",
                    missing_labels.join(", ")
                ),
            ));
        }
    }

    // 7. At least one qualifying enabled stream exists, but the audit log probe returned 0 entries
    //    and hasMore=false -> fail closed to InsufficientEvidence.
    if judged.auditing_probe == AuditingProbeStatus::Empty {
        return Some((
            Outcome::InsufficientEvidence,
            "At least one Azure DevOps Audit Stream is enabled, but the audit log probe returned zero entries over the 90-day retention window so auditing enablement could not be confirmed from the API alone."
                .to_owned(),
        ));
    }

    // 8. Auditing enabled + at least one qualifying enabled Audit Stream -> Passed.
    let active_destinations: Vec<String> = judged
        .streams
        .iter()
        .filter(|stream| classify_stream_status(&stream.status) == StreamClass::Enabled)
        .map(|stream| {
            let label = non_empty(stream.display_name.as_deref())
                .map(|name| format!("{} ({})", stream.consumer_type, name))
                .unwrap_or_else(|| stream.consumer_type.clone());
            format!("#{} {label}", stream.id)
        })
        .collect();
    let active_summary = if active_destinations.is_empty() {
        "stream details omitted to fit export size".to_owned()
    } else if judged.omitted_enabled_streams > 0 {
        format!(
            "{}, plus {} omitted to fit export size",
            active_destinations.join(", "),
            judged.omitted_enabled_streams
        )
    } else {
        active_destinations.join(", ")
    };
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
            "Azure DevOps organisation auditing is enabled and {} active Audit Stream(s) export events before 90-day native expiry ({}).{} Downstream destination immutability must be verified at the destination.",
            judged.enabled_streams, active_summary, system_disabled_note
        ),
    ))
}

fn format_stream_observation(stream: &JudgedAuditStream) -> String {
    let mut parts = vec![
        format!("id={}", stream.id),
        format!("consumerType={}", stream.consumer_type),
        format!("status={}", stream.status),
    ];
    if let Some(name) = non_empty(stream.display_name.as_deref()) {
        parts.push(format!("displayName={name}"));
    }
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

#[allow(clippy::too_many_arguments)]
pub(crate) fn auditing_and_streams_check(
    workspace: &str,
    target: Target,
    judged: &JudgedAuditingStreams,
    settings: &Settings,
    coverage: Coverage,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> (CheckResult, JudgedAuditingStreams) {
    let (outcome, summary_detail) = evaluate_auditing_and_streams(judged, settings).unwrap_or((
        Outcome::InsufficientEvidence,
        "audit stream evaluation failed consistency check".to_owned(),
    ));
    let probe_detail = match judged.auditing_probe {
        AuditingProbeStatus::Enabled => format!(
            "organisation={}, status=enabled (probe returned {} entry/entries, hasMore={})",
            judged.organization, judged.audit_log_entry_count, judged.audit_log_has_more
        ),
        AuditingProbeStatus::Disabled => format!(
            "organisation={}, status=disabled ({})",
            judged.organization,
            non_empty(judged.probe_note.as_deref()).unwrap_or("Log Audit Events is turned off")
        ),
        AuditingProbeStatus::Empty => format!(
            "organisation={}, status=empty (0 entries in 90-day retention window, hasMore=false)",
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
    let total_streams = judged.streams.len();

    let build_with = |kept_obs: usize, current_judged: &JudgedAuditingStreams| {
        let mut observations = vec![
            Observation {
                key: "auditing-streams-summary".to_owned(),
                label: "Auditing and audit streams".to_owned(),
                detail: summary_detail.clone(),
                source: format!("{SOURCE_NAME}, {}", target.name),
                observed_at: finished_at,
            },
            Observation {
                key: "auditing-probe".to_owned(),
                label: "Audit log enablement probe".to_owned(),
                detail: probe_detail.clone(),
                source: format!("{SOURCE_NAME}, {}", target.name),
                observed_at: finished_at,
            },
        ];
        for stream in judged.streams.iter().take(kept_obs) {
            observations.push(Observation {
                key: format!("audit-stream-{}", stream.id),
                label: non_empty(stream.display_name.as_deref())
                    .map(|name| format!("Audit stream #{} ({name})", stream.id))
                    .unwrap_or_else(|| format!("Audit stream #{}", stream.id)),
                detail: format_stream_observation(stream),
                source: format!("{SOURCE_NAME}, {}", target.name),
                observed_at: finished_at,
            });
        }
        if kept_obs < total_streams {
            observations.push(Observation {
                key: "audit-streams-omitted".to_owned(),
                label: "Additional audit streams".to_owned(),
                detail: format!(
                    "{} additional audit stream(s) omitted to fit export size",
                    total_streams.saturating_sub(kept_obs)
                ),
                source: format!("{SOURCE_NAME}, {}", target.name),
                observed_at: finished_at,
            });
        }
        let judged_value =
            serde_json::to_value(current_judged).expect("JudgedAuditingStreams serializes");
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
        .with_judged(judged_value)
    };

    // Phase 1: keep all `streams` in `judged` and binary-search observations to fit 64 KiB.
    let first_pass = fitting(workspace, total_streams, |kept| build_with(kept, judged));
    if portable::fits(workspace, &first_pass) {
        return (first_pass, judged.clone());
    }

    // Phase 2: trim `streams` in `judged` (preserving enabled streams first, then disabledBySystem,
    // then remaining streams) into exact `omitted_*` counters and canonical consumer-type sets so
    // offline replay produces the identical outcome within 64 KiB.
    let mut ordered_streams = judged.streams.clone();
    ordered_streams.sort_by_key(|stream| {
        let priority = match classify_stream_status(&stream.status) {
            StreamClass::Enabled => 0u8,
            StreamClass::DisabledBySystem => 1u8,
            StreamClass::NonFinalOrUnknown => 2u8,
            StreamClass::DisabledByUser => 3u8,
            StreamClass::Deleted => 4u8,
        };
        (priority, stream.id)
    });

    let trim_judged = |kept_streams: usize| -> JudgedAuditingStreams {
        let mut omitted_enabled = judged.omitted_enabled_streams;
        let mut omitted_disabled = judged.omitted_disabled_streams;
        let mut omitted_disabled_by_system = judged.omitted_disabled_by_system_streams;
        let mut omitted_non_final = judged.omitted_non_final_or_unknown_streams;
        let mut omitted_enabled_types: BTreeSet<String> = judged
            .omitted_enabled_consumer_types
            .iter()
            .cloned()
            .collect();
        let mut omitted_non_final_types: BTreeSet<String> = judged
            .omitted_non_final_consumer_types
            .iter()
            .cloned()
            .collect();
        for stream in &ordered_streams[kept_streams..] {
            match classify_stream_status(&stream.status) {
                StreamClass::Enabled => {
                    omitted_enabled = omitted_enabled.saturating_add(1);
                    if let Some(ct) = canonical_consumer_type(&stream.consumer_type) {
                        omitted_enabled_types.insert(ct.to_owned());
                    }
                }
                StreamClass::DisabledBySystem => {
                    omitted_disabled = omitted_disabled.saturating_add(1);
                    omitted_disabled_by_system = omitted_disabled_by_system.saturating_add(1);
                }
                StreamClass::DisabledByUser | StreamClass::Deleted => {
                    omitted_disabled = omitted_disabled.saturating_add(1);
                }
                StreamClass::NonFinalOrUnknown => {
                    omitted_non_final = omitted_non_final.saturating_add(1);
                    if let Some(ct) = canonical_consumer_type(&stream.consumer_type) {
                        omitted_non_final_types.insert(ct.to_owned());
                    }
                }
            }
        }
        JudgedAuditingStreams {
            streams: ordered_streams[..kept_streams].to_vec(),
            omitted_enabled_streams: omitted_enabled,
            omitted_disabled_streams: omitted_disabled,
            omitted_disabled_by_system_streams: omitted_disabled_by_system,
            omitted_non_final_or_unknown_streams: omitted_non_final,
            omitted_enabled_consumer_types: omitted_enabled_types.into_iter().collect(),
            omitted_non_final_consumer_types: omitted_non_final_types.into_iter().collect(),
            ..judged.clone()
        }
    };

    let mut low = 0usize;
    let mut high = ordered_streams.len();
    while high > low {
        let mid = low + (high - low).div_ceil(2);
        let candidate = trim_judged(mid);
        if portable::fits(workspace, &build_with(0, &candidate)) {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    let fitted_judged = trim_judged(low);
    let fitted_result = fitting(workspace, total_streams, |kept| {
        build_with(kept, &fitted_judged)
    });
    (fitted_result, fitted_judged)
}

fn judge_auditing_and_streams(input: &Judged<'_>) -> Option<Outcome> {
    if !input.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let judged: JudgedAuditingStreams = serde_json::from_value(input.judged.clone()).ok()?;
    evaluate_auditing_and_streams(&judged, &input.settings).map(|(outcome, _)| outcome)
}
