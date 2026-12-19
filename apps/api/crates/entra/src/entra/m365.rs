//! Microsoft 365 posture rules for the Microsoft Entra ID connector (`IAN-565`):
//! 1. `microsoft-entra-id-m365-sharepoint-external-sharing` (`SharePointTenantSettings.Read.All`)
//! 2. `microsoft-entra-id-m365-security-alerts-triage` (`SecurityAlert.Read.All`)
//! 3. `microsoft-entra-id-m365-secure-score-controls` (`SecurityEvents.Read.All`)
//! 4. `microsoft-entra-id-m365-audit-log-activity` (`AuditLogsQuery-*.Read.All`)
//!
//! Every rule is a pure function over one collected [`Snapshot`] and the workspace's resolved
//! [`M365Settings`]. Each result records its settings and judged inputs so offline replay verifies
//! the exact recorded outcome against the recorded settings without calling Microsoft Graph.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use super::{
    Config,
    collect::{
        EffectiveControlState, SecureScoreControlOverride, SecureScoreControlProfile,
        SecureScoreControlScore, SecurityAlert, SecurityAlertSeverity, SecurityAlertStatus,
        SharePointDomainRestrictionMode, SharePointSharingCapability, Snapshot,
    },
    constants::{
        AUDIT_LOGS_QUERY_ENTRA, AUDIT_LOGS_QUERY_EXCHANGE, AUDIT_LOGS_QUERY_ONEDRIVE,
        AUDIT_LOGS_QUERY_SHAREPOINT, DEFENDER_XDR_LICENCE, M365_AUDIT_WORKLOADS,
        PURVIEW_AUDIT_LICENCE, SECURE_SCORE_LICENCE, SECURITY_ALERT_READ, SECURITY_EVENTS_READ,
        SHAREPOINT_ONLINE_LICENCE, SHAREPOINT_TENANT_SETTINGS,
    },
    source::SourceError,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
        settle,
    },
    test_settings::{
        self, Bounds, Control, Kind, Parameter, ParameterInput, RuleParameterInput, RuleParameters,
        Settings, Value as SettingValue,
    },
};

const COLLECTOR_VERSION: &str = "microsoft-graph-collector@1";
const SOURCE: &str = "Microsoft Graph";
const SETTINGS_SOURCE: &str = "Open Compliance test settings";

const fn rule(
    id: &'static str,
    version: &'static str,
    permissions: &'static [&'static str],
    title: &'static str,
    statement: &'static str,
) -> RuleIdentity {
    RuleIdentity {
        id,
        version,
        provider: Provider::Entra,
        permissions,
        check_prefix: id,
        record_addressed: true,
        title,
        statement,
    }
}

pub const M365_SHAREPOINT_EXTERNAL_SHARING: RuleIdentity = rule(
    "microsoft-entra-id-m365-sharepoint-external-sharing",
    "microsoft-entra-id-m365-sharepoint-external-sharing@1",
    &[SHAREPOINT_TENANT_SETTINGS],
    "SharePoint and OneDrive external sharing restricted",
    "Tenant-wide SharePoint and OneDrive external sharing, domain restrictions, and legacy authentication protocol settings satisfy the workspace's configured requirements.",
);

pub const M365_SECURITY_ALERTS_TRIAGE: RuleIdentity = rule(
    "microsoft-entra-id-m365-security-alerts-triage",
    "microsoft-entra-id-m365-security-alerts-triage@1",
    &[SECURITY_ALERT_READ],
    "Microsoft 365 security alerts resolved within SLA",
    "Active Microsoft 365 and Defender XDR security alerts in the configured severities are resolved within the workspace's configured maximum open age.",
);

pub const M365_SECURE_SCORE_CONTROLS: RuleIdentity = rule(
    "microsoft-entra-id-m365-secure-score-controls",
    "microsoft-entra-id-m365-secure-score-controls@1",
    &[SECURITY_EVENTS_READ],
    "Microsoft 365 Secure Score controls implemented",
    "Required Microsoft Secure Score controls report full points in a recent Microsoft Secure Score daily posture snapshot.",
);

pub const M365_AUDIT_LOG_ACTIVITY: RuleIdentity = rule(
    "microsoft-entra-id-m365-audit-log-activity",
    "microsoft-entra-id-m365-audit-log-activity@1",
    &[
        AUDIT_LOGS_QUERY_EXCHANGE,
        AUDIT_LOGS_QUERY_SHAREPOINT,
        AUDIT_LOGS_QUERY_ONEDRIVE,
        AUDIT_LOGS_QUERY_ENTRA,
    ],
    "Microsoft Purview Unified Audit Log activity observed",
    "Completed Microsoft Purview Unified Audit Log queries visible to the app registration show recent audit records across every required Microsoft 365 workload.",
);

pub const M365_RULES: [RuleIdentity; 4] = [
    M365_SHAREPOINT_EXTERNAL_SHARING,
    M365_SECURITY_ALERTS_TRIAGE,
    M365_SECURE_SCORE_CONTROLS,
    M365_AUDIT_LOG_ACTIVITY,
];

pub const CATALOG_M365_SHAREPOINT_EXTERNAL_SHARING: CatalogRule = CatalogRule {
    rule: M365_SHAREPOINT_EXTERNAL_SHARING,
    resource_scope: "Tenant-wide SharePoint and OneDrive sharing settings reported by Microsoft Graph GET /v1.0/admin/sharepoint/settings (excluding OneDrive-only sharing capability, anonymous link expiry, and default link permissions, which are not exposed by Microsoft Graph v1.0 or beta).",
    how_to_fix: "Restrict SharePoint and OneDrive external sharing in the SharePoint admin center (Policies -> Sharing), configure domain allow-list or block-list restrictions if required, disable legacy authentication protocols if required, grant SharePointTenantSettings.Read.All, and configure all three policy settings in this test's Settings section.",
    versions: &[RuleVersion {
        version: M365_SHAREPOINT_EXTERNAL_SHARING.version,
        why_it_matters: None,
        checks: "Checks tenant-wide SharePoint and OneDrive sharing, domain limits, and legacy sign-in. Reads GET /v1.0/admin/sharepoint/settings to inspect sharingCapability, sharingDomainRestrictionMode, allowed/blocked sharing domain lists, and isLegacyAuthProtocolsEnabled, along with informational external-resharing, invited-user matching, unmanaged sync restriction, and idle-session sign-out settings. Microsoft Graph v1.0 and beta do not expose OneDriveSharingCapability, anonymous link expiry, or default link permissions.",
        passes_when: "SharePoint tenant settings were read in full, all three operator policy settings are set, sharingCapability is at or stricter than the configured maximum, any required domain restriction mode has at least one configured domain (or external sharing is disabled), and legacy authentication protocols are disabled when required.",
        fails_when: "SharePoint tenant settings were read and all three operator policy settings are set, and sharingCapability is more permissive than the configured maximum (including anonymous guest links), required domain restrictions are absent or have an empty domain list while external sharing is enabled, or legacy authentication protocols are enabled when required disabled.",
        insufficient_when: "SharePointTenantSettings.Read.All was not granted or the tenant lacks a SharePoint Online licence (403/404), the access token was rejected (401), Microsoft Graph rate-limited the request or returned an unreadable payload, any of the three operator policy settings is not set, or Microsoft Graph omitted a required field (sharingDomainRestrictionMode or isLegacyAuthProtocolsEnabled).",
    }],
};

pub const CATALOG_M365_SECURITY_ALERTS_TRIAGE: CatalogRule = CatalogRule {
    rule: M365_SECURITY_ALERTS_TRIAGE,
    resource_scope: "Unresolved Microsoft 365 and Defender XDR security alerts reported by Microsoft Graph GET /v1.0/security/alerts_v2.",
    how_to_fix: "Investigate and resolve overdue security alerts in the Microsoft Defender portal, grant SecurityAlert.Read.All on a licensed Microsoft Defender XDR / Microsoft 365 Defender tenant, and configure alert severities and maximum open alert age (hours) in this test's Settings section.",
    versions: &[RuleVersion {
        version: M365_SECURITY_ALERTS_TRIAGE.version,
        why_it_matters: None,
        checks: "Checks that open Microsoft 365 security alerts are resolved within the workspace's SLA. Reads GET /v1.0/security/alerts_v2 (filtered to unresolved alerts and paged to the last page with Prefer: include-unknown-enum-members) and compares each active alert's createdDateTime against the workspace's configured maximum open alert age for in-scope severities.",
        passes_when: "Unresolved security alerts were listed in full, alert severities and maximum open alert age are set, no alert has unclassified status/severity or a missing/corrupt/future createdDateTime, and every active in-scope alert is within the configured maximum open age (or none are open).",
        fails_when: "Alert severities and maximum open alert age are set, and at least one observed active security alert in a configured severity has remained open longer than the configured maximum age in hours (including on partial pagination).",
        insufficient_when: "SecurityAlert.Read.All was not granted or the tenant lacks Microsoft Defender XDR / Microsoft 365 Defender (403/404), the access token was rejected (401), pagination stopped before the last page without observing an overdue in-scope alert, any alert had unknown/future status or severity or a missing/unparseable/future createdDateTime, or either operator policy setting is unset or empty.",
    }],
};

pub const CATALOG_M365_SECURE_SCORE_CONTROLS: CatalogRule = CatalogRule {
    rule: M365_SECURE_SCORE_CONTROLS,
    resource_scope: "Latest daily Microsoft Secure Score posture snapshot (GET /v1.0/security/secureScores?$top=1) and control profiles (GET /v1.0/security/secureScoreControlProfiles). Secure Score is aggregated daily posture telemetry rather than raw Exchange or Purview policy proof, and non-default portal controlStateUpdates overrides (such as ThirdParty, Alternate, Ignored, or RiskAccepted) never settle to passing even when Microsoft awards full points.",
    how_to_fix: "Implement each required Microsoft Secure Score control in Microsoft 365 until it earns full points (score == maxScore), wait for the daily Secure Score snapshot to refresh, grant SecurityEvents.Read.All, and configure required Secure Score control IDs and maximum snapshot age in this test's Settings section.",
    versions: &[RuleVersion {
        version: M365_SECURE_SCORE_CONTROLS.version,
        why_it_matters: None,
        checks: "Checks that required Microsoft Secure Score controls earn full points in a fresh snapshot. Reads GET /v1.0/security/secureScores?$top=1 and GET /v1.0/security/secureScoreControlProfiles, verifies snapshot freshness within max_snapshot_age_days, and checks that every required control achieves full points (score == maxScore > 0) without a non-default portal controlStateUpdates override (such as ThirdParty, Alternate, Ignored, or RiskAccepted). Secure Score is aggregated daily posture telemetry (lagging policy changes), not raw Exchange or Purview configuration proof; non-default portal overrides never settle to passing even when Microsoft awards full points, because Microsoft has no visibility into completeness of third-party or alternate implementations.",
        passes_when: "Both Secure Score endpoints were read in full with no conflicting duplicate control entries, required controls and maximum snapshot age are set, the latest snapshot is fresh, and every required control is present, non-deprecated, has Default portal control state (no non-default controlStateUpdates override), and scores full points (score == maxScore > 0).",
        fails_when: "Both Secure Score endpoints were read, operator settings are set, the latest snapshot is fresh, and at least one required non-deprecated control scores fewer points than its positive maxScore.",
        insufficient_when: "SecurityEvents.Read.All was not granted or Secure Score returned 403/404 or an empty snapshot list (unlicensed / not enabled), the access token was rejected (401), profiles failed or truncated, duplicate control entries conflicted, the snapshot timestamp is missing, corrupt, future, or older than max_snapshot_age_days, a required control is missing, deprecated, corrupt, has zero maxScore, or has a non-default or corrupt portal controlStateUpdates override, or either operator setting is unset or empty.",
    }],
};

pub const CATALOG_M365_AUDIT_LOG_ACTIVITY: CatalogRule = CatalogRule {
    rule: M365_AUDIT_LOG_ACTIVITY,
    resource_scope: "Completed Microsoft Purview Unified Audit Log search queries visible to the connected Entra app registration (GET /v1.0/security/auditLog/queries and .../records, strictly HTTP GET). Microsoft Graph lists only queries created under the same app registration authentication context (not interactive Microsoft Purview portal searches); reading UnifiedAuditLogIngestionEnabled directly requires Exchange Online PowerShell.",
    how_to_fix: "Ensure Microsoft Purview Unified Audit Logging is enabled (off by default on Microsoft 365 Business plans), grant the required AuditLogsQuery-*.Read.All permissions, schedule Unified Audit Log search queries under the same Entra app registration authentication context so completed queries appear via GET /v1.0/security/auditLog/queries, and configure required audit workloads and activity window in this test's Settings section.",
    versions: &[RuleVersion {
        version: M365_AUDIT_LOG_ACTIVITY.version,
        why_it_matters: None,
        checks: "Checks that completed Purview Unified Audit Log queries show recent activity per workload. Lists Microsoft Purview Unified Audit Log queries via GET /v1.0/security/auditLog/queries and scans succeeded query records (strictly GET, using Prefer: include-unknown-enum-members and validating every query GUID before reading records) to confirm recent audit records exist for every required workload within audit_activity_window_days. Because GET /v1.0/security/auditLog/queries exposes only queries created under the same app registration context and cannot read UnifiedAuditLogIngestionEnabled directly, missing, zero-query, or truncated (isRecordCountLimitExceeded) results record insufficient evidence rather than passing or failing.",
        passes_when: "Queries and scanned records were read in full with zero truncated scanned queries (isRecordCountLimitExceeded=false) and zero corrupt or future timestamps, required workloads and activity window are set, and every required workload has at least one verified audit record within audit_activity_window_days.",
        fails_when: "This check never records Failed on empty or missing search results because Microsoft Graph GET /v1.0/security/auditLog/queries cannot distinguish disabled Unified Audit Logging from low activity, query truncation (isRecordCountLimitExceeded), or missing app-context search jobs.",
        insufficient_when: "AuditLogsQuery-*.Read.All permissions were not granted or the tenant lacks Microsoft Purview Audit or is outside the global cloud (403/404), the access token was rejected (401), a query ID was invalid, pagination failed, any scanned query was truncated (isRecordCountLimitExceeded=true), any record had a missing/corrupt/future createdDateTime, no succeeded app-context queries or records covered a required workload within the window, or either operator setting is unset or empty.",
    }],
};

pub const M365_CATALOG: [CatalogRule; 4] = [
    CATALOG_M365_SHAREPOINT_EXTERNAL_SHARING,
    CATALOG_M365_SECURITY_ALERTS_TRIAGE,
    CATALOG_M365_SECURE_SCORE_CONTROLS,
    CATALOG_M365_AUDIT_LOG_ACTIVITY,
];

pub const MAX_SHARING_CAPABILITY_OPTIONS: &[&str] = &[
    "disabled",
    "existing-guests-only",
    "authenticated-guests-only",
];

pub const REQUIRED_DOMAIN_RESTRICTION_MODE_OPTIONS: &[&str] =
    &["none", "allow-list", "block-list", "allow-or-block-list"];

pub const ALERT_SEVERITY_OPTIONS: &[&str] = &["high", "medium", "low", "informational"];

pub const AUDIT_WORKLOAD_OPTIONS: &[&str] = &M365_AUDIT_WORKLOADS;

/// Validates one `max_sharing_capability` operator choice (ASCII case-insensitive).
pub fn valid_max_sharing_capability(value: &str) -> bool {
    let trimmed = value.trim();
    MAX_SHARING_CAPABILITY_OPTIONS
        .iter()
        .any(|option| option.eq_ignore_ascii_case(trimmed))
}

/// Validates one `required_domain_restriction_mode` operator choice (ASCII case-insensitive).
pub fn valid_domain_restriction_mode(value: &str) -> bool {
    let trimmed = value.trim();
    REQUIRED_DOMAIN_RESTRICTION_MODE_OPTIONS
        .iter()
        .any(|option| option.eq_ignore_ascii_case(trimmed))
}

/// Validates one `alert_severities` operator choice (ASCII case-insensitive).
pub fn valid_alert_severity(value: &str) -> bool {
    let trimmed = value.trim();
    ALERT_SEVERITY_OPTIONS
        .iter()
        .any(|option| option.eq_ignore_ascii_case(trimmed))
}

/// Validates one `required_control_names` Microsoft Secure Score control ID: non-empty ASCII
/// `[A-Za-z0-9_.-]` with no whitespace or control characters (total payload bounded by
/// `test_settings::BODY_LIMIT` in `Parameter::accepts`).
pub fn valid_secure_score_control_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

/// Validates one `required_audit_workloads` operator choice (ASCII case-insensitive).
pub fn valid_audit_workload(value: &str) -> bool {
    let trimmed = value.trim();
    AUDIT_WORKLOAD_OPTIONS
        .iter()
        .any(|option| option.eq_ignore_ascii_case(trimmed))
}

pub const MAX_SHARING_CAPABILITY: Parameter = Parameter {
    key: "max_sharing_capability",
    label: "Maximum external sharing level",
    description: "Most permissive SharePoint and OneDrive tenant external sharing level permitted (anonymous Anyone links fail under all options).",
    kind: Kind::Label,
    default: None,
    valid_name: valid_max_sharing_capability,
    name_hint: "disabled, existing-guests-only, or authenticated-guests-only",
    ignore_case: true,
};

pub const REQUIRED_DOMAIN_RESTRICTION_MODE: Parameter = Parameter {
    key: "required_domain_restriction_mode",
    label: "Required sharing domain restriction",
    description: "Domain restriction mode required for SharePoint external sharing when external sharing is enabled.",
    kind: Kind::Label,
    default: None,
    valid_name: valid_domain_restriction_mode,
    name_hint: "none, allow-list, block-list, or allow-or-block-list",
    ignore_case: true,
};

pub const REQUIRE_LEGACY_AUTH_DISABLED: Parameter = Parameter {
    key: "require_legacy_auth_disabled",
    label: "Require legacy authentication disabled",
    description: "Whether SharePoint legacy authentication protocols (isLegacyAuthProtocolsEnabled) must be disabled.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_bool_label,
    name_hint: "true or false",
    ignore_case: true,
};

pub const ALERT_SEVERITIES: Parameter = Parameter {
    key: "alert_severities",
    label: "Alert severities in scope",
    description: "Microsoft 365 and Defender XDR security alert severities that must be resolved within the configured maximum open age.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_alert_severity,
    name_hint: "high, medium, low, or informational",
    ignore_case: true,
};

pub const MAX_OPEN_ALERT_AGE_HOURS: Parameter = Parameter {
    key: "max_open_alert_age_hours",
    label: "Maximum open alert age",
    description: "Maximum age in whole hours an unresolved in-scope security alert may remain open before failing the SLA.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole hours (for example 24)",
    ignore_case: false,
};

pub const REQUIRED_CONTROL_NAMES: Parameter = Parameter {
    key: "required_control_names",
    label: "Required Secure Score controls",
    description: "Microsoft Secure Score control IDs (controlName / profile id) that must report full points in the latest snapshot.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_secure_score_control_name,
    name_hint: "Secure Score control ID (ASCII letters, digits, _, ., -)",
    ignore_case: true,
};

pub const MAX_SNAPSHOT_AGE_DAYS: Parameter = Parameter {
    key: "max_snapshot_age_days",
    label: "Maximum Secure Score snapshot age",
    description: "Maximum age in whole days allowed for the latest Microsoft Secure Score daily snapshot.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "positive whole days (1 to 65535)",
    ignore_case: false,
};

pub const REQUIRED_AUDIT_WORKLOADS: Parameter = Parameter {
    key: "required_audit_workloads",
    label: "Required audit log workloads",
    description: "Microsoft 365 workloads that must show Purview Unified Audit Log records within the configured activity window.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_audit_workload,
    name_hint: "exchange, sharepoint, onedrive, or entra",
    ignore_case: true,
};

pub const AUDIT_ACTIVITY_WINDOW_DAYS: Parameter = Parameter {
    key: "audit_activity_window_days",
    label: "Audit log activity window",
    description: "Maximum age in whole days of the newest Purview Unified Audit Log record required for each configured workload.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "positive whole days (1 to 65535)",
    ignore_case: false,
};

pub const M365_PARAMETERS: [RuleParameters; 4] = [
    RuleParameters {
        rule_id: M365_SHAREPOINT_EXTERNAL_SHARING.id,
        parameters: &[
            MAX_SHARING_CAPABILITY,
            REQUIRED_DOMAIN_RESTRICTION_MODE,
            REQUIRE_LEGACY_AUTH_DISABLED,
        ],
    },
    RuleParameters {
        rule_id: M365_SECURITY_ALERTS_TRIAGE.id,
        parameters: &[ALERT_SEVERITIES, MAX_OPEN_ALERT_AGE_HOURS],
    },
    RuleParameters {
        rule_id: M365_SECURE_SCORE_CONTROLS.id,
        parameters: &[REQUIRED_CONTROL_NAMES, MAX_SNAPSHOT_AGE_DAYS],
    },
    RuleParameters {
        rule_id: M365_AUDIT_LOG_ACTIVITY.id,
        parameters: &[REQUIRED_AUDIT_WORKLOADS, AUDIT_ACTIVITY_WINDOW_DAYS],
    },
];

pub const M365_PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
        rule_id: M365_SHAREPOINT_EXTERNAL_SHARING.id,
        key: MAX_SHARING_CAPABILITY.key,
        input: ParameterInput {
            control: Control::Choice,
            bounds: None,
            options: MAX_SHARING_CAPABILITY_OPTIONS,
        },
    },
    RuleParameterInput {
        rule_id: M365_SHAREPOINT_EXTERNAL_SHARING.id,
        key: REQUIRED_DOMAIN_RESTRICTION_MODE.key,
        input: ParameterInput {
            control: Control::Choice,
            bounds: None,
            options: REQUIRED_DOMAIN_RESTRICTION_MODE_OPTIONS,
        },
    },
    RuleParameterInput {
        rule_id: M365_SHAREPOINT_EXTERNAL_SHARING.id,
        key: REQUIRE_LEGACY_AUTH_DISABLED.key,
        input: ParameterInput {
            control: Control::Boolean,
            bounds: None,
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: M365_SECURITY_ALERTS_TRIAGE.id,
        key: ALERT_SEVERITIES.key,
        input: ParameterInput {
            control: Control::MultiChoice,
            bounds: None,
            options: ALERT_SEVERITY_OPTIONS,
        },
    },
    RuleParameterInput {
        rule_id: M365_SECURITY_ALERTS_TRIAGE.id,
        key: MAX_OPEN_ALERT_AGE_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds {
                min: 1,
                max: Some(u32::MAX),
            }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: M365_SECURE_SCORE_CONTROLS.id,
        key: MAX_SNAPSHOT_AGE_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: 1,
                max: Some(test_settings::MAX_DAYS as u32),
            }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: M365_AUDIT_LOG_ACTIVITY.id,
        key: REQUIRED_AUDIT_WORKLOADS.key,
        input: ParameterInput {
            control: Control::MultiChoice,
            bounds: None,
            options: AUDIT_WORKLOAD_OPTIONS,
        },
    },
    RuleParameterInput {
        rule_id: M365_AUDIT_LOG_ACTIVITY.id,
        key: AUDIT_ACTIVITY_WINDOW_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: 1,
                max: Some(test_settings::MAX_DAYS as u32),
            }),
            options: &[],
        },
    },
];

pub const M365_JUDGES: [Judge; 4] = [
    Judge {
        rule_id: M365_SHAREPOINT_EXTERNAL_SHARING.id,
        rule_version: M365_SHAREPOINT_EXTERNAL_SHARING.version,
        judge: judge_sharepoint_sharing,
    },
    Judge {
        rule_id: M365_SECURITY_ALERTS_TRIAGE.id,
        rule_version: M365_SECURITY_ALERTS_TRIAGE.version,
        judge: judge_security_alerts,
    },
    Judge {
        rule_id: M365_SECURE_SCORE_CONTROLS.id,
        rule_version: M365_SECURE_SCORE_CONTROLS.version,
        judge: judge_secure_score,
    },
    Judge {
        rule_id: M365_AUDIT_LOG_ACTIVITY.id,
        rule_version: M365_AUDIT_LOG_ACTIVITY.version,
        judge: judge_audit_log_activity,
    },
];

/// Resolved operator settings for Microsoft 365 rules during one Microsoft Entra ID run.
#[derive(Clone, Debug)]
pub struct M365Settings {
    pub sharepoint_external_sharing: Settings,
    pub security_alerts_triage: Settings,
    pub secure_score_controls: Settings,
    pub audit_log_activity: Settings,
}

pub(super) fn with_normalized(
    settings: Settings,
    parameter: &Parameter,
    value: SettingValue,
) -> Settings {
    let normalized = parameter.normalized(value);
    settings.with(parameter.key, normalized)
}

impl M365Settings {
    /// All parameters unset, as in a workspace that has not configured Microsoft 365 settings yet.
    pub fn defaults() -> Self {
        Self {
            sharepoint_external_sharing: Settings::defaults(M365_PARAMETERS[0].parameters),
            security_alerts_triage: Settings::defaults(M365_PARAMETERS[1].parameters),
            secure_score_controls: Settings::defaults(M365_PARAMETERS[2].parameters),
            audit_log_activity: Settings::defaults(M365_PARAMETERS[3].parameters),
        }
    }

    /// Loads current stored test settings for all Microsoft 365 rules.
    pub async fn resolve(
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Self, sqlx::Error> {
        Ok(Self {
            sharepoint_external_sharing: test_settings::resolve(
                &mut *connection,
                workspace,
                &M365_PARAMETERS[0],
            )
            .await?,
            security_alerts_triage: test_settings::resolve(
                &mut *connection,
                workspace,
                &M365_PARAMETERS[1],
            )
            .await?,
            secure_score_controls: test_settings::resolve(
                &mut *connection,
                workspace,
                &M365_PARAMETERS[2],
            )
            .await?,
            audit_log_activity: test_settings::resolve(
                &mut *connection,
                workspace,
                &M365_PARAMETERS[3],
            )
            .await?,
        })
    }

    pub fn with_sharepoint_sharing(
        mut self,
        max_sharing_capability: &str,
        required_domain_restriction_mode: &str,
        require_legacy_auth_disabled: bool,
    ) -> Self {
        self.sharepoint_external_sharing = with_normalized(
            self.sharepoint_external_sharing,
            &MAX_SHARING_CAPABILITY,
            SettingValue::Label {
                label: max_sharing_capability.to_owned(),
            },
        );
        self.sharepoint_external_sharing = with_normalized(
            self.sharepoint_external_sharing,
            &REQUIRED_DOMAIN_RESTRICTION_MODE,
            SettingValue::Label {
                label: required_domain_restriction_mode.to_owned(),
            },
        );
        self.sharepoint_external_sharing = with_normalized(
            self.sharepoint_external_sharing,
            &REQUIRE_LEGACY_AUTH_DISABLED,
            SettingValue::Label {
                label: require_legacy_auth_disabled.to_string(),
            },
        );
        self
    }

    pub fn with_max_sharing_capability(mut self, max_sharing_capability: &str) -> Self {
        self.sharepoint_external_sharing = with_normalized(
            self.sharepoint_external_sharing,
            &MAX_SHARING_CAPABILITY,
            SettingValue::Label {
                label: max_sharing_capability.to_owned(),
            },
        );
        self
    }

    pub fn with_required_domain_restriction_mode(
        mut self,
        required_domain_restriction_mode: &str,
    ) -> Self {
        self.sharepoint_external_sharing = with_normalized(
            self.sharepoint_external_sharing,
            &REQUIRED_DOMAIN_RESTRICTION_MODE,
            SettingValue::Label {
                label: required_domain_restriction_mode.to_owned(),
            },
        );
        self
    }

    pub fn with_security_alerts_triage(
        self,
        severities: &[&str],
        max_open_alert_age_hours: u32,
    ) -> Self {
        self.with_alert_severities(severities)
            .with_max_open_alert_age_hours(max_open_alert_age_hours)
    }

    pub fn with_alert_severities(mut self, severities: &[&str]) -> Self {
        self.security_alerts_triage = with_normalized(
            self.security_alerts_triage,
            &ALERT_SEVERITIES,
            SettingValue::Names {
                names: severities.iter().map(|s| (*s).to_owned()).collect(),
            },
        );
        self
    }

    pub fn with_max_open_alert_age_hours(mut self, hours: u32) -> Self {
        self.security_alerts_triage = with_normalized(
            self.security_alerts_triage,
            &MAX_OPEN_ALERT_AGE_HOURS,
            SettingValue::Label {
                label: hours.to_string(),
            },
        );
        self
    }

    pub fn with_secure_score_controls(
        self,
        control_names: &[&str],
        max_snapshot_age_days: u16,
    ) -> Self {
        self.with_required_control_names(control_names)
            .with_max_snapshot_age_days(max_snapshot_age_days)
    }

    pub fn with_required_control_names(mut self, control_names: &[&str]) -> Self {
        self.secure_score_controls = with_normalized(
            self.secure_score_controls,
            &REQUIRED_CONTROL_NAMES,
            SettingValue::Names {
                names: control_names.iter().map(|c| (*c).to_owned()).collect(),
            },
        );
        self
    }

    pub fn with_max_snapshot_age_days(mut self, days: u16) -> Self {
        self.secure_score_controls = with_normalized(
            self.secure_score_controls,
            &MAX_SNAPSHOT_AGE_DAYS,
            SettingValue::Days { days },
        );
        self
    }

    pub fn with_audit_log_activity(
        self,
        workloads: &[&str],
        audit_activity_window_days: u16,
    ) -> Self {
        self.with_required_audit_workloads(workloads)
            .with_audit_activity_window_days(audit_activity_window_days)
    }

    pub fn with_required_audit_workloads(mut self, workloads: &[&str]) -> Self {
        self.audit_log_activity = with_normalized(
            self.audit_log_activity,
            &REQUIRED_AUDIT_WORKLOADS,
            SettingValue::Names {
                names: workloads.iter().map(|w| (*w).to_owned()).collect(),
            },
        );
        self
    }

    pub fn with_audit_activity_window_days(mut self, days: u16) -> Self {
        self.audit_log_activity = with_normalized(
            self.audit_log_activity,
            &AUDIT_ACTIVITY_WINDOW_DAYS,
            SettingValue::Days { days },
        );
        self
    }
}

pub(crate) fn add_m365_gap(coverage: Coverage, observed: bool, error: SourceError) -> Coverage {
    match error {
        SourceError::Refused => coverage
            .and(observed, CoverageReason::MissingPermission)
            .and(observed, CoverageReason::OutOfLicence),
        SourceError::NotFound => coverage.and(observed, CoverageReason::OutOfLicence),
        SourceError::Unauthorized
        | SourceError::NoToken
        | SourceError::Unavailable
        | SourceError::ResponseTooLarge => {
            coverage.and(observed, CoverageReason::SourceUnavailable)
        }
        SourceError::RateLimited => coverage.and(observed, CoverageReason::RateLimit),
        SourceError::PaginationGap => coverage.and(observed, CoverageReason::PaginationGap),
    }
}

pub(crate) fn read_m365_error_text(error: SourceError, permission: &str, licence: &str) -> String {
    match error {
        SourceError::Refused => format!(
            "Not observed: Microsoft Graph refused the request (403 or licence refusal). Requires {permission} and {licence}."
        ),
        SourceError::NotFound => format!(
            "Not observed: Microsoft Graph returned 404 Not Found. The Microsoft 365 workload ({licence}) is not provisioned or not licensed for this tenant."
        ),
        SourceError::Unauthorized => {
            "Not observed: Microsoft Graph rejected the access token as expired or invalid (401)."
                .to_owned()
        }
        SourceError::NoToken => {
            "Not observed: the app registration had no token, so Microsoft Graph was not asked."
                .to_owned()
        }
        SourceError::RateLimited => {
            "Not observed: Microsoft Graph rate-limited the request (429).".to_owned()
        }
        SourceError::PaginationGap => {
            "Not observed in full: Microsoft Graph pagination stopped before the last page."
                .to_owned()
        }
        SourceError::Unavailable => {
            "Not observed: Microsoft Graph could not be read in full or returned an unexpected payload."
                .to_owned()
        }
        SourceError::ResponseTooLarge => format!(
            "Not observed: {}",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
        ),
    }
}

pub(super) fn obs(
    key: impl Into<String>,
    label: &str,
    detail: impl Into<String>,
    observed_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> Observation {
    Observation {
        key: key.into(),
        label: label.to_owned(),
        detail: detail.into(),
        source: SOURCE.to_owned(),
        observed_at: observed_at.min(finished_at),
    }
}

pub(super) fn setting_missing_obs(
    parameter: &Parameter,
    finished_at: DateTime<Utc>,
) -> Observation {
    Observation {
        key: format!("setting-missing:{}", parameter.key),
        label: "Setting not set".to_owned(),
        detail: test_settings::missing_setting_detail(parameter),
        source: SETTINGS_SOURCE.to_owned(),
        observed_at: finished_at,
    }
}

fn collection(
    rule: RuleIdentity,
    config: &Config,
    coverage: Coverage,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> Collection {
    Collection {
        rule,
        target: Target {
            id: config.tenant_id.clone(),
            name: config.tenant_id.clone(),
        },
        run: CollectionRun {
            requested_scope: vec![config.tenant_id.clone()],
            window_from: None,
            as_of: finished_at,
            collector_version: COLLECTOR_VERSION,
            started_at,
            finished_at,
        },
        coverage,
    }
}

pub(super) struct OmittedNotice {
    pub(super) key: &'static str,
    pub(super) singular: &'static str,
    pub(super) plural: &'static str,
}

/// Builds a `CheckResult` containing `fixed_facts` plus the longest prefix of `item_facts` whose
/// exported bundle fits within `portable::MAX_BYTES`, appending a summary observation when any
/// per-item observations are omitted.
pub(super) fn fit_observations(
    workspace: &str,
    build: impl Fn(Vec<Observation>) -> CheckResult,
    fixed_facts: Vec<Observation>,
    item_facts: Vec<Observation>,
    notice: OmittedNotice,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let keeping = |kept: usize| {
        let mut facts = fixed_facts.clone();
        facts.extend(item_facts.iter().take(kept).cloned());
        let omitted = item_facts.len().saturating_sub(kept);
        if omitted > 0 {
            let noun = if omitted == 1 {
                notice.singular
            } else {
                notice.plural
            };
            facts.push(Observation {
                key: notice.key.to_owned(),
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

/// Reads a required non-empty `Kind::Names` setting; both `State::Unset` and confirmed-empty
/// `State::None` return `None`.
fn non_empty_names(settings: &Settings, key: &str) -> Option<Vec<String>> {
    settings.names(key).filter(|list| !list.is_empty())
}

/// Reads a positive whole-days (`>= 1`) setting, or `None` when unset or zero.
fn parse_positive_days_setting(settings: &Settings, key: &str) -> Option<u16> {
    settings.days(key).filter(|days| *days >= 1)
}

/// Exact overflow-safe age comparison (`finished_at - timestamp > limit_secs`) using `u128`
/// seconds and `subsec_nanos`, handling up to `u32::MAX` hours without `TimeDelta` overflow.
pub(super) fn age_exceeds_seconds(
    timestamp: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    limit_secs: u128,
) -> bool {
    if timestamp > finished_at {
        return true;
    }
    let delta = finished_at.signed_duration_since(timestamp);
    let Ok(secs) = u128::try_from(delta.num_seconds()) else {
        return true;
    };
    let subsec_nanos = delta.subsec_nanos();
    secs > limit_secs || (secs == limit_secs && subsec_nanos > 0)
}

fn format_score_millis(millis: u64) -> String {
    let whole = millis / 1000;
    let frac = millis % 1000;
    if frac == 0 {
        whole.to_string()
    } else {
        let frac_str = format!("{frac:03}");
        let trimmed = frac_str.trim_end_matches('0');
        format!("{whole}.{trimmed}")
    }
}

fn attach_missing_settings(
    coverage: &mut Coverage,
    settled: Outcome,
    missing_params: &[&Parameter],
    blocking_settings: &mut Vec<&'static str>,
    fixed_facts: &mut Vec<Observation>,
    finished_at: DateTime<Utc>,
) {
    if coverage.state() != CoverageState::Unknown
        && settled == Outcome::InsufficientEvidence
        && !missing_params.is_empty()
    {
        *coverage = coverage.clone().and(true, CoverageReason::SettingNotSet);
        for parameter in missing_params {
            blocking_settings.push(parameter.key);
            fixed_facts.push(setting_missing_obs(parameter, finished_at));
        }
    }
}

// ===========================================================================
// Rule 1: microsoft-entra-id-m365-sharepoint-external-sharing
// ===========================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequiredDomainRestrictionMode {
    None,
    AllowList,
    BlockList,
    AllowOrBlockList,
}

impl RequiredDomainRestrictionMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::AllowList => "allow-list",
            Self::BlockList => "block-list",
            Self::AllowOrBlockList => "allow-or-block-list",
        }
    }
}

fn parse_max_sharing_capability(settings: &Settings) -> Option<SharePointSharingCapability> {
    let label = settings.label(MAX_SHARING_CAPABILITY.key)?;
    let trimmed = label.trim();
    if trimmed.eq_ignore_ascii_case("disabled") {
        Some(SharePointSharingCapability::Disabled)
    } else if trimmed.eq_ignore_ascii_case("existing-guests-only") {
        Some(SharePointSharingCapability::ExistingExternalUserSharingOnly)
    } else if trimmed.eq_ignore_ascii_case("authenticated-guests-only") {
        Some(SharePointSharingCapability::ExternalUserSharingOnly)
    } else {
        None
    }
}

fn max_sharing_capability_label(capability: SharePointSharingCapability) -> &'static str {
    match capability {
        SharePointSharingCapability::Disabled => "disabled",
        SharePointSharingCapability::ExistingExternalUserSharingOnly => "existing-guests-only",
        SharePointSharingCapability::ExternalUserSharingOnly => "authenticated-guests-only",
        SharePointSharingCapability::ExternalUserAndGuestSharing => "externalUserAndGuestSharing",
    }
}

fn parse_required_domain_restriction_mode(
    settings: &Settings,
) -> Option<RequiredDomainRestrictionMode> {
    let label = settings.label(REQUIRED_DOMAIN_RESTRICTION_MODE.key)?;
    let trimmed = label.trim();
    if trimmed.eq_ignore_ascii_case("none") {
        Some(RequiredDomainRestrictionMode::None)
    } else if trimmed.eq_ignore_ascii_case("allow-list") {
        Some(RequiredDomainRestrictionMode::AllowList)
    } else if trimmed.eq_ignore_ascii_case("block-list") {
        Some(RequiredDomainRestrictionMode::BlockList)
    } else if trimmed.eq_ignore_ascii_case("allow-or-block-list") {
        Some(RequiredDomainRestrictionMode::AllowOrBlockList)
    } else {
        None
    }
}

fn domain_restriction_satisfied(
    required: RequiredDomainRestrictionMode,
    observed: SharePointDomainRestrictionMode,
    allowed_domain_count: usize,
    blocked_domain_count: usize,
) -> bool {
    match required {
        RequiredDomainRestrictionMode::None => true,
        RequiredDomainRestrictionMode::AllowList => {
            observed == SharePointDomainRestrictionMode::AllowList && allowed_domain_count > 0
        }
        RequiredDomainRestrictionMode::BlockList => {
            observed == SharePointDomainRestrictionMode::BlockList && blocked_domain_count > 0
        }
        RequiredDomainRestrictionMode::AllowOrBlockList => {
            (observed == SharePointDomainRestrictionMode::AllowList && allowed_domain_count > 0)
                || (observed == SharePointDomainRestrictionMode::BlockList
                    && blocked_domain_count > 0)
        }
    }
}

fn format_optional_bool(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "true",
        Some(false) => "false",
        None => "not returned by Microsoft Graph",
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SharePointSharingInputs {
    settings_read: bool,
    sharing_capability: Option<SharePointSharingCapability>,
    domain_restriction_mode: Option<SharePointDomainRestrictionMode>,
    allowed_domain_count: usize,
    blocked_domain_count: usize,
    legacy_auth_protocols_enabled: Option<bool>,
}

impl SharePointSharingInputs {
    fn consistent(&self) -> bool {
        if self.settings_read {
            self.sharing_capability.is_some()
        } else {
            self.sharing_capability.is_none()
                && self.domain_restriction_mode.is_none()
                && self.allowed_domain_count == 0
                && self.blocked_domain_count == 0
                && self.legacy_auth_protocols_enabled.is_none()
        }
    }
}

fn sharepoint_sharing_outcome(inputs: &SharePointSharingInputs, settings: &Settings) -> Outcome {
    let (Some(max_capability), Some(required_mode), Some(require_legacy_disabled)) = (
        parse_max_sharing_capability(settings),
        parse_required_domain_restriction_mode(settings),
        test_settings::parse_bool_setting(settings, REQUIRE_LEGACY_AUTH_DISABLED.key),
    ) else {
        return Outcome::InsufficientEvidence;
    };
    if !inputs.settings_read {
        return Outcome::InsufficientEvidence;
    }
    let Some(observed_capability) = inputs.sharing_capability else {
        return Outcome::InsufficientEvidence;
    };

    let mut any_failed = false;
    let mut any_indeterminate = false;

    if observed_capability.rank() > max_capability.rank() {
        any_failed = true;
    }

    if observed_capability != SharePointSharingCapability::Disabled
        && required_mode != RequiredDomainRestrictionMode::None
    {
        match inputs.domain_restriction_mode {
            None => {
                any_indeterminate = true;
            }
            Some(observed_mode) => {
                if !domain_restriction_satisfied(
                    required_mode,
                    observed_mode,
                    inputs.allowed_domain_count,
                    inputs.blocked_domain_count,
                ) {
                    any_failed = true;
                }
            }
        }
    }

    if require_legacy_disabled {
        match inputs.legacy_auth_protocols_enabled {
            Some(true) => any_failed = true,
            None => any_indeterminate = true,
            Some(false) => {}
        }
    }

    if any_failed {
        Outcome::Failed
    } else if any_indeterminate {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_sharepoint_sharing(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(M365_PARAMETERS[0].parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<SharePointSharingInputs>(judged.judged.clone())
        .ok()
        .filter(SharePointSharingInputs::consistent)?;
    Some(sharepoint_sharing_outcome(&inputs, &judged.settings))
}

fn evaluate_sharepoint_external_sharing(
    snapshot: &Snapshot,
    config: &Config,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let observed_at = snapshot.sharepoint_settings.observed_at;
    let (mut coverage, inputs) = match &snapshot.sharepoint_settings.value {
        Ok(sp) => (
            Coverage::complete(),
            SharePointSharingInputs {
                settings_read: true,
                sharing_capability: Some(sp.sharing_capability),
                domain_restriction_mode: sp.sharing_domain_restriction_mode,
                allowed_domain_count: sp.sharing_allowed_domain_list.len(),
                blocked_domain_count: sp.sharing_blocked_domain_list.len(),
                legacy_auth_protocols_enabled: sp.is_legacy_auth_protocols_enabled,
            },
        ),
        Err(error) => (
            add_m365_gap(Coverage::complete(), false, *error),
            SharePointSharingInputs {
                settings_read: false,
                sharing_capability: None,
                domain_restriction_mode: None,
                allowed_domain_count: 0,
                blocked_domain_count: 0,
                legacy_auth_protocols_enabled: None,
            },
        ),
    };

    let evaluated = sharepoint_sharing_outcome(&inputs, settings);
    let settled = settle(&coverage, evaluated);

    let max_capability = parse_max_sharing_capability(settings);
    let required_mode = parse_required_domain_restriction_mode(settings);
    let require_legacy_disabled =
        test_settings::parse_bool_setting(settings, REQUIRE_LEGACY_AUTH_DISABLED.key);

    let mut fixed_facts = vec![
        obs(
            "endpoint:sharepoint-settings",
            "SharePoint tenant settings endpoint",
            match &snapshot.sharepoint_settings.value {
                Ok(_) => format!(
                    "Read GET /v1.0/admin/sharepoint/settings for tenant {} using {SHAREPOINT_TENANT_SETTINGS}.",
                    config.tenant_id
                ),
                Err(error) => format!(
                    "Tenant {}: {}",
                    config.tenant_id,
                    read_m365_error_text(
                        *error,
                        SHAREPOINT_TENANT_SETTINGS,
                        SHAREPOINT_ONLINE_LICENCE
                    )
                ),
            },
            observed_at,
            finished_at,
        ),
        obs(
            "summary:api-scope-boundary",
            "Microsoft Graph API scope",
            "Microsoft Graph GET /v1.0/admin/sharepoint/settings (and beta) does not expose OneDriveSharingCapability, anonymous link expiry (RequireAnonymousLinksExpireInDays), or default link permissions; this check covers tenant-wide SharePoint and OneDrive settings exposed by that endpoint.",
            observed_at,
            finished_at,
        ),
    ];

    let mut item_facts = Vec::new();
    let mut blocking_settings: Vec<&'static str> = Vec::new();

    if let Ok(sp) = &snapshot.sharepoint_settings.value {
        fixed_facts.push(obs(
            "summary:sharing-capability",
            "External sharing capability",
            format!(
                "sharingCapability: {} (strictness rank {}).",
                sp.sharing_capability.as_graph_str(),
                sp.sharing_capability.rank()
            ),
            observed_at,
            finished_at,
        ));
        fixed_facts.push(obs(
            "summary:domain-restriction-mode",
            "Sharing domain restriction mode",
            format!(
                "sharingDomainRestrictionMode: {}; allowed domains: {}; blocked domains: {}.",
                sp.sharing_domain_restriction_mode.map_or(
                    "not returned by Microsoft Graph",
                    SharePointDomainRestrictionMode::as_graph_str
                ),
                sp.sharing_allowed_domain_list.len(),
                sp.sharing_blocked_domain_list.len()
            ),
            observed_at,
            finished_at,
        ));
        fixed_facts.push(obs(
            "summary:legacy-auth-protocols",
            "Legacy authentication protocols",
            format!(
                "isLegacyAuthProtocolsEnabled: {}.",
                format_optional_bool(sp.is_legacy_auth_protocols_enabled)
            ),
            observed_at,
            finished_at,
        ));
        fixed_facts.push(obs(
            "summary:informational-settings",
            "Additional SharePoint sharing controls",
            format!(
                "isResharingByExternalUsersEnabled: {}; isRequireAcceptingUserToMatchInvitedUserEnabled: {}; isUnmanagedSyncAppForTenantRestricted: {}; idleSessionSignOut.isEnabled: {}.",
                format_optional_bool(sp.is_resharing_by_external_users_enabled),
                format_optional_bool(sp.is_require_accepting_user_to_match_invited_user_enabled),
                format_optional_bool(sp.is_unmanaged_sync_app_for_tenant_restricted),
                format_optional_bool(sp.idle_session_sign_out_enabled)
            ),
            observed_at,
            finished_at,
        ));

        for domain in &sp.sharing_allowed_domain_list {
            item_facts.push(obs(
                format!("allowed-domain:{domain}"),
                "Allowed sharing domain",
                format!("Domain {domain} is listed in sharingAllowedDomainList."),
                observed_at,
                finished_at,
            ));
        }
        for domain in &sp.sharing_blocked_domain_list {
            item_facts.push(obs(
                format!("blocked-domain:{domain}"),
                "Blocked sharing domain",
                format!("Domain {domain} is listed in sharingBlockedDomainList."),
                observed_at,
                finished_at,
            ));
        }

        let mut missing_params: Vec<&Parameter> = Vec::new();
        if max_capability.is_none() {
            missing_params.push(&MAX_SHARING_CAPABILITY);
        }
        if required_mode.is_none() {
            missing_params.push(&REQUIRED_DOMAIN_RESTRICTION_MODE);
        }
        if require_legacy_disabled.is_none() {
            missing_params.push(&REQUIRE_LEGACY_AUTH_DISABLED);
        }
        attach_missing_settings(
            &mut coverage,
            settled,
            &missing_params,
            &mut blocking_settings,
            &mut fixed_facts,
            finished_at,
        );

        let summary_detail = match (max_capability, required_mode, require_legacy_disabled) {
            (Some(max_cap), Some(req_mode), Some(req_legacy)) => {
                let mut failed_reasons = Vec::new();
                let mut indeterminate_reasons = Vec::new();

                if sp.sharing_capability.rank() > max_cap.rank() {
                    failed_reasons.push(format!(
                        "sharingCapability ({}) is more permissive than configured maximum ({})",
                        sp.sharing_capability.as_graph_str(),
                        max_sharing_capability_label(max_cap)
                    ));
                }

                if sp.sharing_capability != SharePointSharingCapability::Disabled
                    && req_mode != RequiredDomainRestrictionMode::None
                {
                    match sp.sharing_domain_restriction_mode {
                        None => indeterminate_reasons.push(
                            "sharingDomainRestrictionMode was omitted by Microsoft Graph"
                                .to_owned(),
                        ),
                        Some(mode)
                            if !domain_restriction_satisfied(
                                req_mode,
                                mode,
                                sp.sharing_allowed_domain_list.len(),
                                sp.sharing_blocked_domain_list.len(),
                            ) =>
                        {
                            failed_reasons.push(format!(
                                "sharingDomainRestrictionMode ({}) with {} allowed and {} blocked domains does not satisfy required mode ({})",
                                mode.as_graph_str(),
                                sp.sharing_allowed_domain_list.len(),
                                sp.sharing_blocked_domain_list.len(),
                                req_mode.as_str()
                            ));
                        }
                        Some(_) => {}
                    }
                }

                if req_legacy {
                    match sp.is_legacy_auth_protocols_enabled {
                        Some(true) => failed_reasons.push(
                            "isLegacyAuthProtocolsEnabled is true while legacy authentication must be disabled"
                                .to_owned(),
                        ),
                        None => indeterminate_reasons.push(
                            "isLegacyAuthProtocolsEnabled was omitted by Microsoft Graph"
                                .to_owned(),
                        ),
                        Some(false) => {}
                    }
                }

                if !failed_reasons.is_empty() {
                    format!("Failed: {}.", failed_reasons.join("; "))
                } else if !indeterminate_reasons.is_empty() {
                    format!(
                        "Insufficient evidence: {}.",
                        indeterminate_reasons.join("; ")
                    )
                } else {
                    "Passed: SharePoint and OneDrive external sharing capability, domain restrictions, and legacy authentication protocol settings satisfy all configured workspace requirements.".to_owned()
                }
            }
            _ => "Waiting on required operator settings before evaluating SharePoint and OneDrive external sharing.".to_owned(),
        };
        fixed_facts.push(obs(
            "summary:evaluation",
            "Evaluation summary",
            summary_detail,
            observed_at,
            finished_at,
        ));
    }

    let description = match settled {
        Outcome::Passed => {
            "SharePoint and OneDrive external sharing, domain restrictions, and legacy authentication protocol settings satisfy the workspace's requirements."
        }
        Outcome::Failed => {
            "SharePoint and OneDrive external sharing, domain restrictions, or legacy authentication protocol settings violate the workspace's requirements."
        }
        _ => "SharePoint and OneDrive external sharing settings could not be verified in full.",
    };
    let judged_value = serde_json::to_value(&inputs).unwrap_or_default();

    fit_observations(
        &config.workspace,
        |facts| {
            CheckResult::new(
                collection(
                    M365_SHAREPOINT_EXTERNAL_SHARING,
                    config,
                    coverage.clone(),
                    started_at,
                    finished_at,
                ),
                evaluated,
                facts,
                description.to_owned(),
            )
            .with_judged(judged_value.clone())
            .with_settings(settings.clone())
            .with_blocking_settings(blocking_settings.iter().copied())
        },
        fixed_facts,
        item_facts,
        OmittedNotice {
            key: "domains-not-listed",
            singular: "sharing domain entry",
            plural: "sharing domain entries",
        },
        finished_at,
    )
}

// ===========================================================================
// Rule 2: microsoft-entra-id-m365-security-alerts-triage
// ===========================================================================

fn is_canonical_alert_severity(value: &str) -> bool {
    matches!(value, "high" | "medium" | "low" | "informational")
}

fn parse_alert_severities(settings: &Settings) -> Option<BTreeSet<String>> {
    let names = non_empty_names(settings, ALERT_SEVERITIES.key)?;
    let mut set = BTreeSet::new();
    for raw in names {
        let normalized = raw.trim().to_ascii_lowercase();
        if !is_canonical_alert_severity(&normalized) {
            return None;
        }
        set.insert(normalized);
    }
    (!set.is_empty()).then_some(set)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SeverityAlertSummary {
    severity: String,
    open_count: usize,
    oldest_open_created_at: DateTime<Utc>,
    newest_open_created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SecurityAlertsInputs {
    listed: bool,
    total_alerts: usize,
    resolved_alerts: usize,
    unclassified_alerts: usize,
    corrupt_timestamp_alerts: usize,
    active_by_severity: Vec<SeverityAlertSummary>,
}

impl SecurityAlertsInputs {
    fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        let entries_valid = self.active_by_severity.iter().all(|entry| {
            is_canonical_alert_severity(&entry.severity)
                && entry.open_count > 0
                && entry.oldest_open_created_at <= entry.newest_open_created_at
                && (entry.open_count > 1
                    || entry.oldest_open_created_at == entry.newest_open_created_at)
                && entry.newest_open_created_at <= finished_at
        });
        let strictly_sorted = self
            .active_by_severity
            .windows(2)
            .all(|pair| pair[0].severity < pair[1].severity);
        if !entries_valid || !strictly_sorted {
            return false;
        }
        let mut sum = Some(0usize);
        sum = sum.and_then(|acc| acc.checked_add(self.resolved_alerts));
        sum = sum.and_then(|acc| acc.checked_add(self.unclassified_alerts));
        sum = sum.and_then(|acc| acc.checked_add(self.corrupt_timestamp_alerts));
        for entry in &self.active_by_severity {
            sum = sum.and_then(|acc| acc.checked_add(entry.open_count));
        }
        sum == Some(self.total_alerts)
    }
}

fn security_alerts_outcome(
    inputs: &SecurityAlertsInputs,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> Outcome {
    let (Some(severities), Some(max_hours)) = (
        parse_alert_severities(settings),
        test_settings::parse_hours_setting(settings, MAX_OPEN_ALERT_AGE_HOURS.key),
    ) else {
        return Outcome::InsufficientEvidence;
    };
    let limit_secs = u128::from(max_hours) * 3_600;
    // Check overdue in-scope alerts FIRST (even on partial pagination or when unclassified/corrupt
    // alerts also exist) so an observed SLA breach always surfaces as Failed.
    let any_overdue = inputs.active_by_severity.iter().any(|summary| {
        severities.contains(&summary.severity)
            && age_exceeds_seconds(summary.oldest_open_created_at, finished_at, limit_secs)
    });
    if any_overdue {
        Outcome::Failed
    } else if !inputs.listed
        || inputs.unclassified_alerts > 0
        || inputs.corrupt_timestamp_alerts > 0
    {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_security_alerts(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(M365_PARAMETERS[1].parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<SecurityAlertsInputs>(judged.judged.clone())
        .ok()
        .filter(|inputs| inputs.consistent(judged.finished_at))?;
    Some(security_alerts_outcome(
        &inputs,
        &judged.settings,
        judged.finished_at,
    ))
}

enum AlertBucket {
    Resolved,
    Unclassified,
    CorruptTimestamp,
    Active(&'static str, DateTime<Utc>),
}

fn classify_alert(alert: &SecurityAlert, finished_at: DateTime<Utc>) -> AlertBucket {
    if alert.status == Some(SecurityAlertStatus::Resolved) {
        return AlertBucket::Resolved;
    }
    if !matches!(
        alert.status,
        Some(SecurityAlertStatus::New | SecurityAlertStatus::InProgress)
    ) {
        return AlertBucket::Unclassified;
    }
    let Some(severity) = alert
        .severity
        .and_then(SecurityAlertSeverity::canonical_str)
    else {
        return AlertBucket::Unclassified;
    };
    if alert.created_at_unparseable {
        return AlertBucket::CorruptTimestamp;
    }
    match alert.created_at {
        Some(created_at) if created_at <= finished_at => AlertBucket::Active(severity, created_at),
        _ => AlertBucket::CorruptTimestamp,
    }
}

fn evaluate_security_alerts_triage(
    snapshot: &Snapshot,
    config: &Config,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let observed_at = snapshot.security_alerts.observed_at;
    let (mut coverage, listed, raw_alerts) = match &snapshot.security_alerts.value {
        Ok(alerts) => (Coverage::complete(), true, alerts.as_slice()),
        Err(error) => {
            let observed = !snapshot.security_alerts_unfinished.is_empty();
            (
                add_m365_gap(Coverage::complete(), observed, *error),
                false,
                snapshot.security_alerts_unfinished.as_slice(),
            )
        }
    };

    // Deduplicate defensively by lowercase ID so buckets and `alert:<id>` observation keys are
    // strictly unique even on hand-constructed snapshots.
    let mut seen_ids = BTreeSet::new();
    let mut alerts: Vec<&SecurityAlert> = Vec::with_capacity(raw_alerts.len());
    for alert in raw_alerts {
        if seen_ids.insert(alert.id.to_ascii_lowercase()) {
            alerts.push(alert);
        }
    }

    let mut resolved_alerts = 0usize;
    let mut unclassified_alerts = 0usize;
    let mut corrupt_timestamp_alerts = 0usize;
    let mut active_map: BTreeMap<&'static str, SeverityAlertSummary> = BTreeMap::new();

    for alert in &alerts {
        match classify_alert(alert, finished_at) {
            AlertBucket::Resolved => resolved_alerts += 1,
            AlertBucket::Unclassified => unclassified_alerts += 1,
            AlertBucket::CorruptTimestamp => corrupt_timestamp_alerts += 1,
            AlertBucket::Active(severity, created_at) => {
                active_map
                    .entry(severity)
                    .and_modify(|summary| {
                        summary.open_count += 1;
                        if created_at < summary.oldest_open_created_at {
                            summary.oldest_open_created_at = created_at;
                        }
                        if created_at > summary.newest_open_created_at {
                            summary.newest_open_created_at = created_at;
                        }
                    })
                    .or_insert(SeverityAlertSummary {
                        severity: severity.to_owned(),
                        open_count: 1,
                        oldest_open_created_at: created_at,
                        newest_open_created_at: created_at,
                    });
            }
        }
    }

    let inputs = SecurityAlertsInputs {
        listed,
        total_alerts: alerts.len(),
        resolved_alerts,
        unclassified_alerts,
        corrupt_timestamp_alerts,
        active_by_severity: active_map.into_values().collect(),
    };

    let evaluated = security_alerts_outcome(&inputs, settings, finished_at);
    let settled = settle(&coverage, evaluated);

    let severities = parse_alert_severities(settings);
    let max_hours = test_settings::parse_hours_setting(settings, MAX_OPEN_ALERT_AGE_HOURS.key);
    let limit_secs = max_hours.map(|hours| u128::from(hours) * 3_600);

    let mut fixed_facts = vec![obs(
        "endpoint:security-alerts-v2",
        "Microsoft 365 security alerts endpoint",
        match &snapshot.security_alerts.value {
            Ok(_) => format!(
                "Read GET /v1.0/security/alerts_v2 for tenant {} using {SECURITY_ALERT_READ} ({} alert(s) returned).",
                config.tenant_id,
                alerts.len()
            ),
            Err(error) => {
                let partial_note = if alerts.is_empty() {
                    String::new()
                } else {
                    format!(" Evaluated {} alert(s) read before the gap.", alerts.len())
                };
                format!(
                    "Tenant {}: {}{partial_note}",
                    config.tenant_id,
                    read_m365_error_text(*error, SECURITY_ALERT_READ, DEFENDER_XDR_LICENCE)
                )
            }
        },
        observed_at,
        finished_at,
    )];

    let mut blocking_settings: Vec<&'static str> = Vec::new();
    let mut missing_params: Vec<&Parameter> = Vec::new();
    if severities.is_none() {
        missing_params.push(&ALERT_SEVERITIES);
    }
    if max_hours.is_none() {
        missing_params.push(&MAX_OPEN_ALERT_AGE_HOURS);
    }
    attach_missing_settings(
        &mut coverage,
        settled,
        &missing_params,
        &mut blocking_settings,
        &mut fixed_facts,
        finished_at,
    );

    if listed || !alerts.is_empty() {
        let active_summary = if inputs.active_by_severity.is_empty() {
            "none".to_owned()
        } else {
            inputs
                .active_by_severity
                .iter()
                .map(|entry| format!("{}={}", entry.severity, entry.open_count))
                .collect::<Vec<_>>()
                .join(", ")
        };
        fixed_facts.push(obs(
            "summary:alerts-counts",
            "Security alert counts",
            format!(
                "Total alerts: {}; active by severity: {}; resolved: {}; unclassified: {}; corrupt or missing timestamp: {}; listing complete: {}.",
                inputs.total_alerts,
                active_summary,
                inputs.resolved_alerts,
                inputs.unclassified_alerts,
                inputs.corrupt_timestamp_alerts,
                inputs.listed
            ),
            observed_at,
            finished_at,
        ));

        let eval_detail = match (&severities, max_hours) {
            (Some(in_scope), Some(hours)) => {
                let overdue_severities: Vec<&str> = inputs
                    .active_by_severity
                    .iter()
                    .filter(|summary| {
                        in_scope.contains(&summary.severity)
                            && age_exceeds_seconds(
                                summary.oldest_open_created_at,
                                finished_at,
                                u128::from(hours) * 3_600,
                            )
                    })
                    .map(|summary| summary.severity.as_str())
                    .collect();
                if !overdue_severities.is_empty() {
                    format!(
                        "Failed: active security alerts in severity {} exceed the {hours}-hour resolution SLA.",
                        overdue_severities.join(", ")
                    )
                } else if !inputs.listed {
                    "Insufficient evidence: alert listing stopped before the last page and no observed in-scope alert exceeded the resolution SLA.".to_owned()
                } else if inputs.unclassified_alerts > 0 || inputs.corrupt_timestamp_alerts > 0 {
                    format!(
                        "Insufficient evidence: {} unclassified alert(s) and {} alert(s) with missing, corrupt, or future createdDateTime prevent verifying full alert resolution compliance.",
                        inputs.unclassified_alerts, inputs.corrupt_timestamp_alerts
                    )
                } else {
                    format!(
                        "Passed: every active alert in configured severities ({}) is within the {hours}-hour resolution SLA.",
                        in_scope
                            .iter()
                            .map(String::as_str)
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                }
            }
            _ => "Waiting on required operator settings before evaluating Microsoft 365 security alert resolution SLA.".to_owned(),
        };
        fixed_facts.push(obs(
            "summary:evaluation",
            "Evaluation summary",
            eval_detail,
            observed_at,
            finished_at,
        ));
    }

    // Prioritize overdue in-scope alerts first so bundle trimming preserves actionable SLA breaches.
    let mut prioritized: Vec<(u8, &SecurityAlert)> = alerts
        .iter()
        .copied()
        .map(|alert| {
            let priority = match classify_alert(alert, finished_at) {
                AlertBucket::Active(sev, created_at) => {
                    let is_in_scope = severities.as_ref().is_some_and(|set| set.contains(sev));
                    let is_overdue = limit_secs
                        .is_some_and(|limit| age_exceeds_seconds(created_at, finished_at, limit));
                    if is_in_scope && is_overdue {
                        0
                    } else if is_in_scope {
                        2
                    } else {
                        3
                    }
                }
                AlertBucket::Unclassified | AlertBucket::CorruptTimestamp => 1,
                AlertBucket::Resolved => 4,
            };
            (priority, alert)
        })
        .collect();
    prioritized.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.id.cmp(&b.1.id)));

    let failed = prioritized
        .iter()
        .take_while(|(priority, _)| *priority == 0)
        .map(|(_, alert)| alert.id.as_str())
        .collect::<Vec<_>>();
    let item_facts: Vec<Observation> = prioritized
        .into_iter()
        .map(|(_, alert)| {
            let id_key = alert.id.to_ascii_lowercase();
            let title = alert.title.as_deref().unwrap_or("Untitled alert");
            let severity = alert.severity.map_or("missing", SecurityAlertSeverity::as_str);
            let status = alert.status.map_or("missing", SecurityAlertStatus::as_str);
            let source = alert.service_source.as_deref().unwrap_or("unknown");
            let assigned = alert.assigned_to.as_deref().unwrap_or("unassigned");
            let created_text = if alert.created_at_unparseable {
                "unparseable".to_owned()
            } else {
                match alert.created_at {
                    Some(ts) if ts > finished_at => format!("future ({})", ts.to_rfc3339()),
                    Some(ts) => ts.to_rfc3339(),
                    None => "missing".to_owned(),
                }
            };
            obs(
                format!("alert:{id_key}"),
                "Security alert",
                format!(
                    "{title} (severity: {severity}; status: {status}; source: {source}; assignedTo: {assigned}; createdDateTime: {created_text})."
                ),
                observed_at,
                finished_at,
            )
        })
        .collect();

    let description = match settled {
        Outcome::Passed => {
            "Active Microsoft 365 security alerts in the configured severities are within the workspace's resolution SLA."
        }
        Outcome::Failed => {
            "One or more active Microsoft 365 security alerts in the configured severities exceed the workspace's resolution SLA."
        }
        _ => "Microsoft 365 security alert resolution compliance could not be verified in full.",
    };
    let judged_value = serde_json::to_value(&inputs).unwrap_or_default();

    let check = fit_observations(
        &config.workspace,
        |facts| {
            CheckResult::new(
                collection(
                    M365_SECURITY_ALERTS_TRIAGE,
                    config,
                    coverage.clone(),
                    started_at,
                    finished_at,
                ),
                evaluated,
                facts,
                description.to_owned(),
            )
            .with_judged(judged_value.clone())
            .with_settings(settings.clone())
            .with_blocking_settings(blocking_settings.iter().copied())
        },
        fixed_facts,
        item_facts,
        OmittedNotice {
            key: "alerts-not-listed",
            singular: "security alert",
            plural: "security alerts",
        },
        finished_at,
    );
    if unclassified_alerts == 0 && corrupt_timestamp_alerts == 0 {
        super::rules::name_failures(check, config, "alert", failed)
    } else {
        check
    }
}

// ===========================================================================
// Rule 3: microsoft-entra-id-m365-secure-score-controls
// ===========================================================================

fn parse_required_control_names(settings: &Settings) -> Option<Vec<String>> {
    let names = non_empty_names(settings, REQUIRED_CONTROL_NAMES.key)?;
    let mut set = BTreeSet::new();
    for raw in names {
        let trimmed = raw.trim();
        if !valid_secure_score_control_name(trimmed) {
            return None;
        }
        set.insert(trimmed.to_ascii_lowercase());
    }
    (!set.is_empty()).then(|| set.into_iter().collect())
}

struct EvaluatedSecureScoreControl<'a> {
    in_snapshot: bool,
    profile_present: bool,
    deprecated: bool,
    score_millis: Option<u64>,
    max_score_millis: Option<u64>,
    corrupt_score: bool,
    control_state: Option<&'a EffectiveControlState>,
}

fn is_canonical_control_name(name: &str) -> bool {
    valid_secure_score_control_name(name) && !name.bytes().any(|byte| byte.is_ascii_uppercase())
}

fn is_strictly_sorted_canonical_names(names: &[String]) -> bool {
    names.iter().all(|name| is_canonical_control_name(name))
        && names.windows(2).all(|pair| pair[0] < pair[1])
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SecureScoreInputs {
    score_read: bool,
    profiles_listed: bool,
    snapshot_created_at: Option<DateTime<Utc>>,
    corrupt_snapshot_timestamp: bool,
    duplicate_control_conflict: bool,
    /// Required controls present in snapshot & profiles, non-deprecated, non-corrupt,
    /// effective state == Default, and `score == maxScore > 0`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    passed: Vec<String>,
    /// Required controls present in snapshot & profiles, non-deprecated, non-corrupt,
    /// and `0 <= score < maxScore` (`maxScore > 0`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    failed: Vec<String>,
    /// Required controls with `score == maxScore > 0` (non-deprecated, non-corrupt score)
    /// whose latest `controlStateUpdates` entry is a non-default portal override,
    /// grouped by override state. Never settles to `Passed`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    overridden: BTreeMap<SecureScoreControlOverride, Vec<String>>,
}

impl SecureScoreInputs {
    fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        if !is_strictly_sorted_canonical_names(&self.passed)
            || !is_strictly_sorted_canonical_names(&self.failed)
        {
            return false;
        }
        if self
            .overridden
            .values()
            .any(|names| names.is_empty() || !is_strictly_sorted_canonical_names(names))
        {
            return false;
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for name in self
            .passed
            .iter()
            .chain(&self.failed)
            .chain(self.overridden.values().flatten())
        {
            if !seen.insert(name.as_str()) {
                return false;
            }
        }
        if (!self.score_read || !self.profiles_listed)
            && (!self.passed.is_empty() || !self.failed.is_empty() || !self.overridden.is_empty())
        {
            return false;
        }
        if self.snapshot_created_at.is_some_and(|ts| ts > finished_at) {
            return false;
        }
        if self.corrupt_snapshot_timestamp && self.snapshot_created_at.is_some() {
            return false;
        }
        if !self.score_read
            && (self.snapshot_created_at.is_some() || self.corrupt_snapshot_timestamp)
        {
            return false;
        }
        if !self.score_read && !self.profiles_listed && self.duplicate_control_conflict {
            return false;
        }
        true
    }
}

fn secure_score_outcome(
    inputs: &SecureScoreInputs,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> Outcome {
    let (Some(required_controls), Some(max_age_days)) = (
        parse_required_control_names(settings),
        parse_positive_days_setting(settings, MAX_SNAPSHOT_AGE_DAYS.key),
    ) else {
        return Outcome::InsufficientEvidence;
    };
    if !inputs.score_read
        || !inputs.profiles_listed
        || inputs.duplicate_control_conflict
        || inputs.corrupt_snapshot_timestamp
    {
        return Outcome::InsufficientEvidence;
    }
    let Some(created_at) = inputs.snapshot_created_at else {
        return Outcome::InsufficientEvidence;
    };
    let max_age_secs = u128::from(max_age_days) * 86_400;
    if age_exceeds_seconds(created_at, finished_at, max_age_secs) {
        return Outcome::InsufficientEvidence;
    }

    let mut any_failed = false;
    let mut any_indeterminate = false;
    for required in &required_controls {
        if inputs.failed.binary_search(required).is_ok() {
            any_failed = true;
        } else if inputs.passed.binary_search(required).is_ok() {
            // Satisfied.
        } else {
            // Either portal-overridden (`inputs.overridden`) or absent (missing, deprecated,
            // zero maxScore, corrupt score, or corrupt controlStateUpdates).
            any_indeterminate = true;
        }
    }

    if any_failed {
        Outcome::Failed
    } else if any_indeterminate {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_secure_score(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(M365_PARAMETERS[2].parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<SecureScoreInputs>(judged.judged.clone())
        .ok()
        .filter(|inputs| inputs.consistent(judged.finished_at))?;
    Some(secure_score_outcome(
        &inputs,
        &judged.settings,
        judged.finished_at,
    ))
}

fn evaluate_secure_score_controls(
    snapshot: &Snapshot,
    config: &Config,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let score_observed_at = snapshot.secure_score.observed_at;
    let profiles_observed_at = snapshot.secure_score_profiles.observed_at;
    let latest_observed_at = score_observed_at.max(profiles_observed_at);

    let score_snap = snapshot
        .secure_score
        .value
        .as_ref()
        .ok()
        .and_then(Option::as_ref);
    let profiles_data = snapshot.secure_score_profiles.value.as_ref().ok();
    let score_read = score_snap.is_some();
    let profiles_listed = profiles_data.is_some();
    let observed_any = score_read || profiles_listed;

    let mut coverage = Coverage::complete();
    match &snapshot.secure_score.value {
        Ok(Some(_)) => {}
        // Empty `secureScores` (`200 OK` with `value: []`) maps deterministically to OutOfLicence.
        Ok(None) => {
            coverage = coverage.and(observed_any, CoverageReason::OutOfLicence);
        }
        Err(error) => {
            coverage = add_m365_gap(coverage, observed_any, *error);
        }
    }
    if let Err(error) = &snapshot.secure_score_profiles.value {
        coverage = add_m365_gap(coverage, observed_any, *error);
    }

    let (snapshot_created_at, corrupt_snapshot_timestamp) = match score_snap {
        Some(snap) if snap.created_at_unparseable => (None, true),
        Some(snap) => match snap.created_at {
            Some(ts) if ts <= finished_at => (Some(ts), false),
            Some(_) => (None, true),
            None => (None, false),
        },
        None => (None, false),
    };

    let duplicate_control_conflict = score_snap.is_some_and(|snap| snap.duplicate_control_conflict)
        || profiles_data.is_some_and(|profiles| profiles.duplicate_profile_conflict);

    let mut score_by_name: BTreeMap<String, &SecureScoreControlScore> = BTreeMap::new();
    if let Some(snap) = score_snap {
        for entry in &snap.control_scores {
            score_by_name
                .entry(entry.control_name.to_ascii_lowercase())
                .or_insert(entry);
        }
    }
    let mut profile_by_name: BTreeMap<String, &SecureScoreControlProfile> = BTreeMap::new();
    if let Some(profiles) = profiles_data {
        for profile in &profiles.profiles {
            profile_by_name
                .entry(profile.id.to_ascii_lowercase())
                .or_insert(profile);
        }
    }

    let all_control_names: BTreeSet<String> = score_by_name
        .keys()
        .chain(profile_by_name.keys())
        .cloned()
        .collect();
    let mut merged: BTreeMap<String, EvaluatedSecureScoreControl<'_>> = BTreeMap::new();
    for name in &all_control_names {
        let score_entry = score_by_name.get(name).copied();
        let profile_entry = profile_by_name.get(name).copied();
        let state = EvaluatedSecureScoreControl {
            in_snapshot: score_entry.is_some(),
            profile_present: profile_entry.is_some(),
            deprecated: profile_entry.is_some_and(|profile| profile.deprecated),
            score_millis: score_entry.and_then(|entry| entry.score_millis),
            max_score_millis: profile_entry.and_then(|profile| profile.max_score_millis),
            corrupt_score: score_entry.is_some_and(|entry| entry.corrupt_score)
                || profile_entry.is_some_and(|profile| profile.corrupt_max_score),
            control_state: profile_entry.map(|profile| &profile.control_state),
        };
        merged.insert(name.clone(), state);
    }

    let required_controls = parse_required_control_names(settings);
    let max_age_days = parse_positive_days_setting(settings, MAX_SNAPSHOT_AGE_DAYS.key);

    // Group evaluated required controls into strictly pairwise-disjoint compact buckets so every
    // accepted `required_control_names` list produces a replayable receipt within
    // `portable::MAX_BYTES` without inventing extra caps.
    let mut passed = Vec::new();
    let mut failed = Vec::new();
    let mut overridden: BTreeMap<SecureScoreControlOverride, Vec<String>> = BTreeMap::new();
    if score_read
        && profiles_listed
        && let Some(required) = &required_controls
    {
        for name in required {
            let Some(state) = merged.get(name) else {
                continue;
            };
            let Some(control_state) = state.control_state else {
                continue;
            };
            if !state.in_snapshot
                || !state.profile_present
                || state.deprecated
                || state.corrupt_score
                || matches!(control_state, EffectiveControlState::Corrupt)
            {
                continue;
            }
            if let (Some(score), Some(max_score)) = (state.score_millis, state.max_score_millis)
                && max_score > 0
                && score <= max_score
            {
                if score < max_score {
                    failed.push(name.clone());
                } else {
                    match control_state {
                        EffectiveControlState::Default => passed.push(name.clone()),
                        EffectiveControlState::Override { kind, .. } => {
                            overridden.entry(*kind).or_default().push(name.clone());
                        }
                        EffectiveControlState::Corrupt => {}
                    }
                }
            }
        }
    }

    let inputs = SecureScoreInputs {
        score_read,
        profiles_listed,
        snapshot_created_at,
        corrupt_snapshot_timestamp,
        duplicate_control_conflict,
        passed,
        failed,
        overridden,
    };

    let evaluated = secure_score_outcome(&inputs, settings, finished_at);
    let settled = settle(&coverage, evaluated);

    let mut fixed_facts = vec![
        obs(
            "endpoint:secure-scores",
            "Microsoft Secure Score snapshot endpoint",
            match &snapshot.secure_score.value {
                Ok(Some(snap)) => format!(
                    "Read GET /v1.0/security/secureScores?$top=1 for tenant {} using {SECURITY_EVENTS_READ} ({} control score(s)).",
                    config.tenant_id,
                    snap.control_scores.len()
                ),
                Ok(None) => format!(
                    "Tenant {}: GET /v1.0/security/secureScores?$top=1 returned an empty value list (no Secure Score snapshot available; requires {SECURE_SCORE_LICENCE}).",
                    config.tenant_id
                ),
                Err(error) => format!(
                    "Tenant {}: {}",
                    config.tenant_id,
                    read_m365_error_text(*error, SECURITY_EVENTS_READ, SECURE_SCORE_LICENCE)
                ),
            },
            score_observed_at,
            finished_at,
        ),
        obs(
            "endpoint:secure-score-control-profiles",
            "Microsoft Secure Score control profiles endpoint",
            match &snapshot.secure_score_profiles.value {
                Ok(profiles) => format!(
                    "Read GET /v1.0/security/secureScoreControlProfiles for tenant {} using {SECURITY_EVENTS_READ} ({} profile(s)).",
                    config.tenant_id,
                    profiles.profiles.len()
                ),
                Err(error) => format!(
                    "Tenant {}: {}",
                    config.tenant_id,
                    read_m365_error_text(*error, SECURITY_EVENTS_READ, SECURE_SCORE_LICENCE)
                ),
            },
            profiles_observed_at,
            finished_at,
        ),
        obs(
            "summary:secure-score-semantics",
            "Secure Score telemetry semantics",
            "Microsoft Secure Score reports aggregated daily posture telemetry (which may lag live configuration changes) rather than raw Exchange or Purview policy proof. Non-default portal controlStateUpdates overrides (such as ThirdParty, Alternate, Ignored, or RiskAccepted) never settle to passing even when Microsoft awards full points (score == maxScore > 0), because Microsoft has no visibility into completeness of third-party or alternate implementations.",
            latest_observed_at,
            finished_at,
        ),
    ];

    let mut blocking_settings: Vec<&'static str> = Vec::new();
    let mut missing_params: Vec<&Parameter> = Vec::new();
    if required_controls.is_none() {
        missing_params.push(&REQUIRED_CONTROL_NAMES);
    }
    if max_age_days.is_none() {
        missing_params.push(&MAX_SNAPSHOT_AGE_DAYS);
    }
    attach_missing_settings(
        &mut coverage,
        settled,
        &missing_params,
        &mut blocking_settings,
        &mut fixed_facts,
        finished_at,
    );

    if let Some(snap) = score_snap {
        let created_text = if snap.created_at_unparseable {
            "unparseable".to_owned()
        } else {
            match snap.created_at {
                Some(ts) if ts > finished_at => format!("future ({})", ts.to_rfc3339()),
                Some(ts) => ts.to_rfc3339(),
                None => "missing".to_owned(),
            }
        };
        let services_text = if snap.enabled_services.is_empty() {
            "none reported".to_owned()
        } else {
            snap.enabled_services.join(", ")
        };
        fixed_facts.push(obs(
            "summary:snapshot",
            "Secure Score snapshot details",
            format!(
                "createdDateTime: {created_text}; enabledServices: {services_text}; duplicateControlConflict: {duplicate_control_conflict}."
            ),
            score_observed_at,
            finished_at,
        ));
    }

    if observed_any {
        let eval_detail = match (&required_controls, max_age_days) {
            (Some(required), Some(max_days)) => {
                if !score_read || !profiles_listed {
                    "Insufficient evidence: both the latest Secure Score snapshot and control profiles must be read in full.".to_owned()
                } else if duplicate_control_conflict {
                    "Insufficient evidence: conflicting duplicate control entries were returned by Microsoft Graph.".to_owned()
                } else if corrupt_snapshot_timestamp {
                    "Insufficient evidence: Secure Score snapshot createdDateTime is unparseable or in the future.".to_owned()
                } else if let Some(created_at) = snapshot_created_at {
                    if age_exceeds_seconds(created_at, finished_at, u128::from(max_days) * 86_400) {
                        format!(
                            "Insufficient evidence: latest Secure Score snapshot ({}) is older than the configured {max_days}-day freshness limit.",
                            created_at.to_rfc3339()
                        )
                    } else {
                        let total = required.len();
                        let failed_count = inputs.failed.len();
                        let overridden_count: usize =
                            inputs.overridden.values().map(Vec::len).sum();
                        let passed_count = inputs.passed.len();
                        let indeterminate_count =
                            total.saturating_sub(passed_count + failed_count + overridden_count);
                        if failed_count > 0 {
                            format!(
                                "Failed: {failed_count} of {total} required Secure Score control(s) scored below full points (portal-overridden: {overridden_count}; missing, deprecated, zero-max, or corrupt: {indeterminate_count})."
                            )
                        } else if overridden_count > 0 || indeterminate_count > 0 {
                            format!(
                                "Insufficient evidence: of {total} required Secure Score control(s), {passed_count} passed, {overridden_count} have a non-default portal controlStateUpdates override, and {indeterminate_count} are missing, deprecated, zero-max, or corrupt."
                            )
                        } else {
                            format!(
                                "Passed: all {total} required Secure Score control(s) achieved full points with Default portal state in a fresh snapshot."
                            )
                        }
                    }
                } else {
                    "Insufficient evidence: Secure Score snapshot omitted createdDateTime."
                        .to_owned()
                }
            }
            _ => "Waiting on required operator settings before evaluating Microsoft Secure Score controls.".to_owned(),
        };
        fixed_facts.push(obs(
            "summary:evaluation",
            "Evaluation summary",
            eval_detail,
            latest_observed_at,
            finished_at,
        ));
    }

    // Prioritize required controls first in `item_facts` so bundle trimming preserves every
    // configured control's observation before trimming non-required catalog entries.
    let mut item_facts = Vec::new();
    let mut emitted = BTreeSet::new();
    let build_control_obs = |name: &str| {
        let state = merged.get(name);
        let profile = profile_by_name.get(name).copied();
        let score_entry = score_by_name.get(name).copied();
        let title = profile
            .and_then(|p| p.title.as_deref())
            .unwrap_or("No control profile title");
        let service = profile
            .and_then(|p| p.service.as_deref())
            .or_else(|| score_entry.and_then(|s| s.control_category.as_deref()))
            .unwrap_or("unknown");
        let detail = match state {
            Some(st) => {
                let control_state_text = match st.control_state {
                    Some(EffectiveControlState::Default) => "Default".to_owned(),
                    Some(EffectiveControlState::Override { kind, raw }) => {
                        format!("{raw} ({}, portal override)", kind.as_str())
                    }
                    Some(EffectiveControlState::Corrupt) => "corrupt".to_owned(),
                    None => "not observed".to_owned(),
                };
                format!(
                    "{title} (service: {service}; inSnapshot: {}; profilePresent: {}; deprecated: {}; controlState: {control_state_text}; score: {}; maxScore: {}; corruptScore: {}).",
                    st.in_snapshot,
                    st.profile_present,
                    st.deprecated,
                    st.score_millis
                        .map_or_else(|| "none".to_owned(), format_score_millis),
                    st.max_score_millis
                        .map_or_else(|| "none".to_owned(), format_score_millis),
                    st.corrupt_score
                )
            }
            None => "Required Secure Score control was absent from both the latest snapshot and control profiles.".to_owned(),
        };
        obs(
            format!("control:{name}"),
            "Secure Score control",
            detail,
            latest_observed_at,
            finished_at,
        )
    };

    if observed_any {
        if let Some(required) = &required_controls {
            let mut failed_tier = Vec::new();
            let mut overridden_tier = Vec::new();
            let mut indeterminate_tier = Vec::new();
            let mut passed_tier = Vec::new();
            for name in required {
                if inputs.failed.binary_search(name).is_ok() {
                    failed_tier.push(name);
                } else if inputs
                    .overridden
                    .values()
                    .any(|list| list.binary_search(name).is_ok())
                {
                    overridden_tier.push(name);
                } else if inputs.passed.binary_search(name).is_ok() {
                    passed_tier.push(name);
                } else {
                    indeterminate_tier.push(name);
                }
            }
            for name in failed_tier
                .into_iter()
                .chain(overridden_tier)
                .chain(indeterminate_tier)
                .chain(passed_tier)
            {
                if emitted.insert(name.clone()) {
                    item_facts.push(build_control_obs(name));
                }
            }
        }
        for name in &all_control_names {
            if emitted.insert(name.clone()) {
                item_facts.push(build_control_obs(name));
            }
        }
    }

    let description = match settled {
        Outcome::Passed => {
            "All required Microsoft Secure Score controls report full points with Default portal state in a recent posture snapshot."
        }
        Outcome::Failed => {
            "One or more required Microsoft Secure Score controls report less than full points."
        }
        _ => "Microsoft Secure Score control compliance could not be verified in full.",
    };
    let judged_value = serde_json::to_value(&inputs).unwrap_or_default();

    let check = fit_observations(
        &config.workspace,
        |facts| {
            CheckResult::new(
                collection(
                    M365_SECURE_SCORE_CONTROLS,
                    config,
                    coverage.clone(),
                    started_at,
                    finished_at,
                ),
                evaluated,
                facts,
                description.to_owned(),
            )
            .with_judged(judged_value.clone())
            .with_settings(settings.clone())
            .with_blocking_settings(blocking_settings.iter().copied())
        },
        fixed_facts,
        item_facts,
        OmittedNotice {
            key: "controls-not-listed",
            singular: "Secure Score control",
            plural: "Secure Score controls",
        },
        finished_at,
    );
    if required_controls
        .as_ref()
        .is_some_and(|required| required.len() == inputs.passed.len() + inputs.failed.len())
    {
        super::rules::name_failures(
            check,
            config,
            "secure-score-control",
            inputs.failed.iter().map(String::as_str),
        )
    } else {
        check
    }
}

// ===========================================================================
// Rule 4: microsoft-entra-id-m365-audit-log-activity
// ===========================================================================

fn is_canonical_audit_workload(value: &str) -> bool {
    matches!(value, "entra" | "exchange" | "onedrive" | "sharepoint")
}

pub(crate) fn parse_required_audit_workloads(settings: &Settings) -> Option<BTreeSet<String>> {
    let names = non_empty_names(settings, REQUIRED_AUDIT_WORKLOADS.key)?;
    let mut set = BTreeSet::new();
    for raw in names {
        let normalized = raw.trim().to_ascii_lowercase();
        if !is_canonical_audit_workload(&normalized) {
            return None;
        }
        set.insert(normalized);
    }
    (!set.is_empty()).then_some(set)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AuditWorkloadActivity {
    workload: String,
    newest_record_at: DateTime<Utc>,
    record_count: usize,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AuditLogActivityInputs {
    queries_listed: bool,
    succeeded_query_count: usize,
    records_limit_exceeded_queries: usize,
    corrupt_timestamp_records: usize,
    workloads: Vec<AuditWorkloadActivity>,
}

impl AuditLogActivityInputs {
    fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        let entries_valid = self.workloads.iter().all(|entry| {
            is_canonical_audit_workload(&entry.workload)
                && entry.record_count > 0
                && entry.newest_record_at <= finished_at
        });
        let strictly_sorted = self
            .workloads
            .windows(2)
            .all(|pair| pair[0].workload < pair[1].workload);
        if !entries_valid || !strictly_sorted {
            return false;
        }
        if self.records_limit_exceeded_queries > self.succeeded_query_count {
            return false;
        }
        if self.succeeded_query_count == 0
            && (self.corrupt_timestamp_records != 0 || !self.workloads.is_empty())
        {
            return false;
        }
        if !self.queries_listed
            && (self.succeeded_query_count != 0
                || self.records_limit_exceeded_queries != 0
                || self.corrupt_timestamp_records != 0
                || !self.workloads.is_empty())
        {
            return false;
        }
        true
    }
}

fn audit_log_activity_outcome(
    inputs: &AuditLogActivityInputs,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> Outcome {
    let (Some(required_workloads), Some(window_days)) = (
        parse_required_audit_workloads(settings),
        parse_positive_days_setting(settings, AUDIT_ACTIVITY_WINDOW_DAYS.key),
    ) else {
        return Outcome::InsufficientEvidence;
    };
    if !inputs.queries_listed
        || inputs.succeeded_query_count == 0
        || inputs.records_limit_exceeded_queries > 0
        || inputs.corrupt_timestamp_records > 0
    {
        return Outcome::InsufficientEvidence;
    }
    let window_secs = u128::from(window_days) * 86_400;
    let all_observed = required_workloads.iter().all(|required| {
        inputs
            .workloads
            .iter()
            .find(|entry| entry.workload == *required)
            .is_some_and(|entry| {
                !age_exceeds_seconds(entry.newest_record_at, finished_at, window_secs)
            })
    });
    if all_observed {
        Outcome::Passed
    } else {
        // Honest fail-closed rule: empty queries, empty records, query truncation, or missing
        // activity never pass and never emit a false Failed.
        Outcome::InsufficientEvidence
    }
}

fn judge_audit_log_activity(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(M365_PARAMETERS[3].parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<AuditLogActivityInputs>(judged.judged.clone())
        .ok()
        .filter(|inputs| inputs.consistent(judged.finished_at))?;
    Some(audit_log_activity_outcome(
        &inputs,
        &judged.settings,
        judged.finished_at,
    ))
}

fn evaluate_audit_log_activity(
    snapshot: &Snapshot,
    config: &Config,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let observed_at = snapshot.audit_log_activity.observed_at;
    let permissions_list = [
        AUDIT_LOGS_QUERY_EXCHANGE,
        AUDIT_LOGS_QUERY_SHAREPOINT,
        AUDIT_LOGS_QUERY_ONEDRIVE,
        AUDIT_LOGS_QUERY_ENTRA,
    ]
    .join(", ");

    let (mut coverage, inputs, scanned_set) = match &snapshot.audit_log_activity.value {
        Ok(activity) => {
            let succeeded_query_count = activity.queries.len();
            let scanned_set: BTreeSet<String> = activity
                .scanned_query_ids
                .iter()
                .map(|id| id.to_ascii_lowercase())
                .collect();
            let records_limit_exceeded_queries = activity
                .queries
                .iter()
                .filter(|query| {
                    scanned_set.contains(&query.id.to_ascii_lowercase())
                        && query.is_record_count_limit_exceeded
                })
                .count();
            let mut corrupt_timestamp_records = 0usize;
            let mut by_workload: BTreeMap<&'static str, AuditWorkloadActivity> = BTreeMap::new();
            let mut seen_record_ids = BTreeSet::new();

            for record in &activity.records {
                if !seen_record_ids.insert(record.id.to_ascii_lowercase()) {
                    continue;
                }
                if record.created_at_unparseable {
                    corrupt_timestamp_records += 1;
                    continue;
                }
                let Some(created_at) = record.created_at else {
                    corrupt_timestamp_records += 1;
                    continue;
                };
                if created_at > finished_at {
                    corrupt_timestamp_records += 1;
                    continue;
                }
                if let Some(workload) = record.workload {
                    by_workload
                        .entry(workload)
                        .and_modify(|entry| {
                            entry.record_count += 1;
                            if created_at > entry.newest_record_at {
                                entry.newest_record_at = created_at;
                            }
                        })
                        .or_insert(AuditWorkloadActivity {
                            workload: workload.to_owned(),
                            newest_record_at: created_at,
                            record_count: 1,
                        });
                }
            }

            let mut cov = Coverage::complete();
            if records_limit_exceeded_queries > 0 {
                cov = cov.and(true, CoverageReason::PaginationGap);
            }

            (
                cov,
                AuditLogActivityInputs {
                    queries_listed: true,
                    succeeded_query_count,
                    records_limit_exceeded_queries,
                    corrupt_timestamp_records,
                    workloads: by_workload.into_values().collect(),
                },
                scanned_set,
            )
        }
        Err(error) => (
            add_m365_gap(Coverage::complete(), false, *error),
            AuditLogActivityInputs {
                queries_listed: false,
                succeeded_query_count: 0,
                records_limit_exceeded_queries: 0,
                corrupt_timestamp_records: 0,
                workloads: Vec::new(),
            },
            BTreeSet::new(),
        ),
    };

    let evaluated = audit_log_activity_outcome(&inputs, settings, finished_at);
    let settled = settle(&coverage, evaluated);

    let required_workloads = parse_required_audit_workloads(settings);
    let window_days = parse_positive_days_setting(settings, AUDIT_ACTIVITY_WINDOW_DAYS.key);

    let mut fixed_facts = vec![
        obs(
            "endpoint:audit-log-queries",
            "Microsoft Purview Unified Audit Log queries endpoint",
            match &snapshot.audit_log_activity.value {
                Ok(activity) => format!(
                    "Read GET /v1.0/security/auditLog/queries for tenant {} ({} succeeded query/queries; {} scanned for records; permissions: {permissions_list}).",
                    config.tenant_id,
                    activity.queries.len(),
                    activity.scanned_query_ids.len()
                ),
                Err(error) => format!(
                    "Tenant {}: {}",
                    config.tenant_id,
                    read_m365_error_text(*error, &permissions_list, PURVIEW_AUDIT_LICENCE)
                ),
            },
            observed_at,
            finished_at,
        ),
        obs(
            "summary:audit-scope-boundary",
            "Purview audit query scope and auth-context isolation",
            "Microsoft Graph GET /v1.0/security/auditLog/queries lists only search queries created under the same Entra app registration authentication context (interactive Microsoft Purview compliance portal searches are not visible). Reading UnifiedAuditLogIngestionEnabled directly requires Phase 2 Exchange Online PowerShell; Unified Audit Logging is off by default on Microsoft 365 Business plans.",
            observed_at,
            finished_at,
        ),
    ];

    if inputs.records_limit_exceeded_queries > 0 {
        fixed_facts.push(obs(
            "summary:record-count-limit-exceeded",
            "Truncated Purview audit query results",
            format!(
                "Microsoft Graph reported isRecordCountLimitExceeded=true on {} scanned audit log query/queries; result sets were truncated by Microsoft and may omit matching workload records.",
                inputs.records_limit_exceeded_queries
            ),
            observed_at,
            finished_at,
        ));
    }

    let mut blocking_settings: Vec<&'static str> = Vec::new();
    let mut missing_params: Vec<&Parameter> = Vec::new();
    if required_workloads.is_none() {
        missing_params.push(&REQUIRED_AUDIT_WORKLOADS);
    }
    if window_days.is_none() {
        missing_params.push(&AUDIT_ACTIVITY_WINDOW_DAYS);
    }
    attach_missing_settings(
        &mut coverage,
        settled,
        &missing_params,
        &mut blocking_settings,
        &mut fixed_facts,
        finished_at,
    );
    if coverage.state() == CoverageState::Complete && settled == Outcome::InsufficientEvidence {
        coverage = coverage.and(
            inputs.succeeded_query_count > 0,
            CoverageReason::SourceUnavailable,
        );
    }

    let mut item_facts = Vec::new();
    if let Ok(activity) = &snapshot.audit_log_activity.value {
        let observed_workloads_text = if inputs.workloads.is_empty() {
            "none".to_owned()
        } else {
            inputs
                .workloads
                .iter()
                .map(|entry| {
                    format!(
                        "{} ({} record(s), newest {})",
                        entry.workload,
                        entry.record_count,
                        entry.newest_record_at.to_rfc3339()
                    )
                })
                .collect::<Vec<_>>()
                .join("; ")
        };
        fixed_facts.push(obs(
            "summary:audit-activity",
            "Observed Unified Audit Log activity",
            format!(
                "Succeeded queries: {}; scanned queries: {}; truncated scanned queries: {}; corrupt or future record timestamps: {}; canonical workloads observed: {observed_workloads_text}.",
                inputs.succeeded_query_count,
                activity.scanned_query_ids.len(),
                inputs.records_limit_exceeded_queries,
                inputs.corrupt_timestamp_records
            ),
            observed_at,
            finished_at,
        ));

        let eval_detail = match (&required_workloads, window_days) {
            (Some(required), Some(days)) => {
                if inputs.corrupt_timestamp_records > 0 {
                    format!(
                        "Insufficient evidence: {} audit log record(s) had missing, unparseable, or future createdDateTime values.",
                        inputs.corrupt_timestamp_records
                    )
                } else if inputs.succeeded_query_count == 0 {
                    "Insufficient evidence: zero succeeded Purview Unified Audit Log queries exist under this Entra app registration's authentication context.".to_owned()
                } else if inputs.records_limit_exceeded_queries > 0 {
                    format!(
                        "Insufficient evidence: {} scanned Purview Unified Audit Log query/queries hit Microsoft's record count limit (isRecordCountLimitExceeded=true), so audit activity could not be verified in full.",
                        inputs.records_limit_exceeded_queries
                    )
                } else {
                    let window_secs = u128::from(days) * 86_400;
                    let missing: Vec<String> = required
                        .iter()
                        .filter(|workload| {
                            !inputs.workloads.iter().any(|entry| {
                                entry.workload == **workload
                                    && !age_exceeds_seconds(
                                        entry.newest_record_at,
                                        finished_at,
                                        window_secs,
                                    )
                            })
                        })
                        .cloned()
                        .collect();
                    if missing.is_empty() {
                        format!(
                            "Passed: verified Purview Unified Audit Log records within the last {days} day(s) for every required workload ({}).",
                            required
                                .iter()
                                .map(String::as_str)
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    } else {
                        format!(
                            "Insufficient evidence: no audit log record within the last {days} day(s) was observed for workload(s): {}.",
                            missing.join(", ")
                        )
                    }
                }
            }
            _ => "Waiting on required operator settings before evaluating Purview Unified Audit Log activity.".to_owned(),
        };
        fixed_facts.push(obs(
            "summary:evaluation",
            "Evaluation summary",
            eval_detail,
            observed_at,
            finished_at,
        ));

        // Emit per-workload observations first so bundle trimming always keeps workload summaries.
        for workload in ["entra", "exchange", "onedrive", "sharepoint"] {
            let detail = match inputs
                .workloads
                .iter()
                .find(|entry| entry.workload == workload)
            {
                Some(entry) => format!(
                    "Observed {} audit record(s); newest createdDateTime: {}.",
                    entry.record_count,
                    entry.newest_record_at.to_rfc3339()
                ),
                None => "No audit record observed in scanned queries.".to_owned(),
            };
            item_facts.push(obs(
                format!("workload:{workload}"),
                "Audit workload activity",
                detail,
                observed_at,
                finished_at,
            ));
        }

        let mut emitted_queries = BTreeSet::new();
        for query in &activity.queries {
            let id_lower = query.id.to_ascii_lowercase();
            if !emitted_queries.insert(id_lower.clone()) {
                continue;
            }
            let name = query.display_name.as_deref().unwrap_or("Unnamed query");
            let start = query
                .filter_start_at
                .map_or_else(|| "unbounded".to_owned(), |ts| ts.to_rfc3339());
            let end = query
                .filter_end_at
                .map_or_else(|| "unbounded".to_owned(), |ts| ts.to_rfc3339());
            let scan_state = if scanned_set.contains(&id_lower) {
                "scanned"
            } else {
                "skipped (required workloads already had newer verified records)"
            };
            item_facts.push(obs(
                format!("query:{id_lower}"),
                "Purview audit log query",
                format!(
                    "{name} (filterStartDateTime: {start}; filterEndDateTime: {end}; isRecordCountLimitExceeded: {}; state: {scan_state}).",
                    query.is_record_count_limit_exceeded
                ),
                observed_at,
                finished_at,
            ));
        }
    }

    let description = match settled {
        Outcome::Passed => {
            "Recent Microsoft Purview Unified Audit Log activity was observed for every required workload."
        }
        _ => {
            "Recent Microsoft Purview Unified Audit Log activity could not be verified for every required workload."
        }
    };
    let judged_value = serde_json::to_value(&inputs).unwrap_or_default();

    fit_observations(
        &config.workspace,
        |facts| {
            CheckResult::new(
                collection(
                    M365_AUDIT_LOG_ACTIVITY,
                    config,
                    coverage.clone(),
                    started_at,
                    finished_at,
                ),
                evaluated,
                facts,
                description.to_owned(),
            )
            .with_judged(judged_value.clone())
            .with_settings(settings.clone())
            .with_blocking_settings(blocking_settings.iter().copied())
        },
        fixed_facts,
        item_facts,
        OmittedNotice {
            key: "audit-items-not-listed",
            singular: "audit query entry",
            plural: "audit query entries",
        },
        finished_at,
    )
}

/// Evaluates all shipped Microsoft 365 Entra ID rules over one collected tenant snapshot.
pub fn results(
    snapshot: &Snapshot,
    config: &Config,
    settings: &M365Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> [CheckResult; 4] {
    [
        evaluate_sharepoint_external_sharing(
            snapshot,
            config,
            &settings.sharepoint_external_sharing,
            started_at,
            finished_at,
        ),
        evaluate_security_alerts_triage(
            snapshot,
            config,
            &settings.security_alerts_triage,
            started_at,
            finished_at,
        ),
        evaluate_secure_score_controls(
            snapshot,
            config,
            &settings.secure_score_controls,
            started_at,
            finished_at,
        ),
        evaluate_audit_log_activity(
            snapshot,
            config,
            &settings.audit_log_activity,
            started_at,
            finished_at,
        ),
    ]
}
