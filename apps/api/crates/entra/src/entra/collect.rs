//! One read of the tenant: the directory role holders (active, eligible through Privileged
//! Identity Management, and members of role-holding groups), the account state of each user who
//! holds a role or was selected, the registration details of the selected accounts, and the
//! enforcement data (security defaults and Conditional Access). Each part keeps the time it was
//! read, so the receipt shows the observation time of every fact.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{
    Config,
    constants::{
        AUDIT_LOG_QUERIES_BASE_URL, AUDIT_LOG_QUERIES_URL, DAYS_PER_NON_LEAP_YEAR, DAYS_PER_WEEK,
        HOURS_PER_DAY, M365_AUDIT_WORKLOADS, RISK_DETECTIONS_URL,
        SECURE_SCORE_CONTROL_PROFILES_URL, SECURE_SCORES_LATEST_URL, SECURITY_ALERTS_V2_URL,
        SHAREPOINT_SETTINGS_URL, normalize_audit_log_service,
    },
    roster,
    run::Lease,
    schedule::{Renewal, renew_lease},
    source::{Fetch, GRAPH, Listing, SourceError, list_all, list_all_with_lease},
    valid_guid,
};

/// What one read returned and when it was read.
#[derive(Clone, Debug, PartialEq)]
pub struct Read<T> {
    pub value: Result<T, SourceError>,
    pub observed_at: DateTime<Utc>,
}

impl<T> Read<T> {
    fn now(value: Result<T, SourceError>) -> Self {
        Self {
            value,
            observed_at: Utc::now(),
        }
    }
}

/// How a principal holds a directory role.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraRoleHeld)]
pub enum Held {
    /// An active assignment, made directly or activated through Privileged Identity Management.
    Active,
    /// An eligible assignment through Privileged Identity Management.
    Eligible,
    /// Membership of a group that holds the role.
    Group,
}

/// What a role assignment applies to, from its `directoryScopeId`. Conditional Access targets
/// a role only where it is assigned to the whole tenant.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraRoleScope)]
pub enum Scope {
    /// `/`: the whole tenant.
    Tenant,
    /// `/administrativeUnits/{id}`: the members of one administrative unit.
    AdministrativeUnit,
    /// `/{id}`: one directory object, such as an app registration.
    Object,
    /// Any other part of the directory.
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PrincipalKind {
    User,
    Group,
    ServicePrincipal,
    Other,
}

/// One principal holding one role in one way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Holding {
    pub principal_id: String,
    pub kind: PrincipalKind,
    pub display_name: Option<String>,
    pub role_id: String,
    pub held: Held,
    pub scope: Scope,
    /// Whether the role is active now: an active assignment, or membership of a group whose
    /// assignment is active. Conditional Access applies to a role only while it is active.
    pub active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleDefinition {
    pub name: String,
    /// The template ID Conditional Access names roles by.
    pub template_id: String,
}

/// A user's account state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    pub display_name: Option<String>,
    pub user_principal_name: Option<String>,
    pub enabled: Option<bool>,
    pub guest: bool,
}

/// A user's registration details from the authentication methods registration report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    pub registered: bool,
    pub capable: bool,
    pub methods: Vec<String>,
}

/// One Microsoft Entra directory device from `GET /v1.0/devices`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub id: String,
    pub display_name: Option<String>,
    pub operating_system: Option<String>,
    pub operating_system_version: Option<String>,
    pub trust_type: Option<String>,
    pub is_managed: Option<bool>,
    pub is_compliant: Option<bool>,
    pub account_enabled: Option<bool>,
    pub approximate_last_sign_in_at: Option<DateTime<Utc>>,
    pub last_sign_in_unparseable: bool,
}

/// A Microsoft 365 Backup workload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BackupWorkload {
    Exchange,
    SharePoint,
    OneDrive,
}

impl BackupWorkload {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exchange => "exchange",
            Self::SharePoint => "sharepoint",
            Self::OneDrive => "onedrive",
        }
    }

    pub fn from_odata_type(odata_type: &str) -> Option<Self> {
        let normalized = odata_type.trim();
        if normalized.eq_ignore_ascii_case("#microsoft.graph.exchangeProtectionPolicy")
            || normalized.eq_ignore_ascii_case("#microsoft.graph.exchangeRestoreSession")
        {
            Some(Self::Exchange)
        } else if normalized.eq_ignore_ascii_case("#microsoft.graph.sharePointProtectionPolicy")
            || normalized.eq_ignore_ascii_case("#microsoft.graph.sharePointRestoreSession")
        {
            Some(Self::SharePoint)
        } else if normalized
            .eq_ignore_ascii_case("#microsoft.graph.oneDriveForBusinessProtectionPolicy")
            || normalized.eq_ignore_ascii_case("#microsoft.graph.oneDriveForBusinessRestoreSession")
        {
            Some(Self::OneDrive)
        } else {
            None
        }
    }
}

/// Service activation state from `GET /v1.0/solutions/backupRestore`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupServiceStatus {
    pub status: String,
    pub consumer: Option<String>,
}

/// One Microsoft 365 Backup protection policy from `GET /v1.0/solutions/backupRestore/protectionPolicies`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupProtectionPolicy {
    pub id: String,
    pub display_name: Option<String>,
    pub workload: Option<BackupWorkload>,
    pub status: Option<String>,
    /// Longest valid retention period parsed from `retentionSettings[].period`, in whole days.
    pub retention_days: Option<u64>,
    pub retention_unparseable: bool,
}

/// One Microsoft 365 Backup restore session from `GET /v1.0/solutions/backupRestore/restoreSessions`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupRestoreSession {
    pub id: String,
    pub workload: Option<BackupWorkload>,
    pub status: Option<String>,
    pub restore_job_type: Option<String>,
    pub completed_at: Option<DateTime<Utc>>,
    pub completed_at_unparseable: bool,
    pub total_artifacts: Option<u64>,
    pub completed_artifacts: Option<u64>,
    pub in_progress_artifacts: Option<u64>,
    pub failed_artifacts: Option<u64>,
    pub artifact_count_corrupt: bool,
}

/// Tenant-wide SharePoint and OneDrive external sharing capability from Microsoft Graph
/// `GET /v1.0/admin/sharepoint/settings` (`sharingCapability`).
/// Source: <https://learn.microsoft.com/en-us/graph/api/resources/sharepointsettings?view=graph-rest-1.0>
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SharePointSharingCapability {
    Disabled,
    ExistingExternalUserSharingOnly,
    ExternalUserSharingOnly,
    ExternalUserAndGuestSharing,
}

impl SharePointSharingCapability {
    /// Strictness rank where higher numbers are more permissive (`0` = disabled, `3` = anonymous
    /// Anyone links).
    pub fn rank(self) -> u8 {
        match self {
            Self::Disabled => 0,
            Self::ExistingExternalUserSharingOnly => 1,
            Self::ExternalUserSharingOnly => 2,
            Self::ExternalUserAndGuestSharing => 3,
        }
    }

    pub fn as_graph_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::ExistingExternalUserSharingOnly => "existingExternalUserSharingOnly",
            Self::ExternalUserSharingOnly => "externalUserSharingOnly",
            Self::ExternalUserAndGuestSharing => "externalUserAndGuestSharing",
        }
    }

    pub fn parse_graph(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("disabled") {
            Some(Self::Disabled)
        } else if trimmed.eq_ignore_ascii_case("existingExternalUserSharingOnly") {
            Some(Self::ExistingExternalUserSharingOnly)
        } else if trimmed.eq_ignore_ascii_case("externalUserSharingOnly") {
            Some(Self::ExternalUserSharingOnly)
        } else if trimmed.eq_ignore_ascii_case("externalUserAndGuestSharing") {
            Some(Self::ExternalUserAndGuestSharing)
        } else {
            None
        }
    }
}

/// Tenant-wide SharePoint sharing domain restriction mode from Microsoft Graph
/// `GET /v1.0/admin/sharepoint/settings` (`sharingDomainRestrictionMode`).
/// Source: <https://learn.microsoft.com/en-us/graph/api/resources/sharepointsettings?view=graph-rest-1.0>
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SharePointDomainRestrictionMode {
    None,
    AllowList,
    BlockList,
}

impl SharePointDomainRestrictionMode {
    pub fn as_graph_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::AllowList => "allowList",
            Self::BlockList => "blockList",
        }
    }

    pub fn parse_graph(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("none") {
            Some(Self::None)
        } else if trimmed.eq_ignore_ascii_case("allowList") {
            Some(Self::AllowList)
        } else if trimmed.eq_ignore_ascii_case("blockList") {
            Some(Self::BlockList)
        } else {
            None
        }
    }
}

/// Tenant-wide SharePoint and OneDrive settings from `GET /v1.0/admin/sharepoint/settings`.
/// Source: <https://learn.microsoft.com/en-us/graph/api/resources/sharepointsettings?view=graph-rest-1.0>
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharePointTenantSettings {
    pub sharing_capability: SharePointSharingCapability,
    pub sharing_domain_restriction_mode: Option<SharePointDomainRestrictionMode>,
    pub sharing_allowed_domain_list: Vec<String>,
    pub sharing_blocked_domain_list: Vec<String>,
    pub is_legacy_auth_protocols_enabled: Option<bool>,
    pub is_resharing_by_external_users_enabled: Option<bool>,
    pub is_require_accepting_user_to_match_invited_user_enabled: Option<bool>,
    pub is_unmanaged_sync_app_for_tenant_restricted: Option<bool>,
    pub idle_session_sign_out_enabled: Option<bool>,
}

/// Microsoft Graph `security.alertSeverity` values from `GET /v1.0/security/alerts_v2`.
/// Source: <https://learn.microsoft.com/en-us/graph/api/resources/security-alert?view=graph-rest-1.0>
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SecurityAlertSeverity {
    High,
    Medium,
    Low,
    Informational,
    Unknown,
    UnknownFutureValue,
}

impl SecurityAlertSeverity {
    /// Canonical severity key for the four classifiable severities, or `None` for unknown/future
    /// severities that must fail closed in `unclassified_alerts`.
    pub fn canonical_str(self) -> Option<&'static str> {
        match self {
            Self::High => Some("high"),
            Self::Medium => Some("medium"),
            Self::Low => Some("low"),
            Self::Informational => Some("informational"),
            Self::Unknown | Self::UnknownFutureValue => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Informational => "informational",
            Self::Unknown => "unknown",
            Self::UnknownFutureValue => "unknownFutureValue",
        }
    }

    pub fn parse_graph(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("high") {
            Self::High
        } else if trimmed.eq_ignore_ascii_case("medium") {
            Self::Medium
        } else if trimmed.eq_ignore_ascii_case("low") {
            Self::Low
        } else if trimmed.eq_ignore_ascii_case("informational") {
            Self::Informational
        } else if trimmed.eq_ignore_ascii_case("unknown") {
            Self::Unknown
        } else {
            // Includes explicit `unknownFutureValue` and any future evolvable enum member returned
            // when `Prefer: include-unknown-enum-members` is set; all fail closed as unclassified.
            Self::UnknownFutureValue
        }
    }
}

/// Microsoft Graph `security.alertStatus` values from `GET /v1.0/security/alerts_v2`.
/// Source: <https://learn.microsoft.com/en-us/graph/api/resources/security-alert?view=graph-rest-1.0>
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityAlertStatus {
    Unknown,
    New,
    InProgress,
    Resolved,
    UnknownFutureValue,
}

impl SecurityAlertStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::New => "new",
            Self::InProgress => "inProgress",
            Self::Resolved => "resolved",
            Self::UnknownFutureValue => "unknownFutureValue",
        }
    }

    pub fn parse_graph(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("unknown") {
            Self::Unknown
        } else if trimmed.eq_ignore_ascii_case("new") {
            Self::New
        } else if trimmed.eq_ignore_ascii_case("inProgress") {
            Self::InProgress
        } else if trimmed.eq_ignore_ascii_case("resolved") {
            Self::Resolved
        } else {
            Self::UnknownFutureValue
        }
    }
}

/// One Microsoft 365 / Defender XDR security alert from `GET /v1.0/security/alerts_v2`.
/// Source: <https://learn.microsoft.com/en-us/graph/api/resources/security-alert?view=graph-rest-1.0>
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityAlert {
    pub id: String,
    pub title: Option<String>,
    pub severity: Option<SecurityAlertSeverity>,
    pub status: Option<SecurityAlertStatus>,
    pub service_source: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
    pub created_at_unparseable: bool,
    pub last_update_at: Option<DateTime<Utc>>,
    pub assigned_to: Option<String>,
}

/// One control score entry inside a Microsoft Secure Score snapshot (`controlScores[]`).
/// Source: <https://learn.microsoft.com/en-us/graph/api/resources/controlscore?view=graph-rest-1.0>
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecureScoreControlScore {
    pub control_name: String,
    pub score_millis: Option<u64>,
    pub corrupt_score: bool,
    pub control_category: Option<String>,
}

/// Latest Microsoft Secure Score daily posture snapshot from `GET /v1.0/security/secureScores?$top=1`.
/// Source: <https://learn.microsoft.com/en-us/graph/api/resources/securescore?view=graph-rest-1.0>
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecureScoreSnapshot {
    pub created_at: Option<DateTime<Utc>>,
    pub created_at_unparseable: bool,
    pub enabled_services: Vec<String>,
    pub control_scores: Vec<SecureScoreControlScore>,
    pub duplicate_control_conflict: bool,
}

/// Effective tenant portal state derived from the latest `controlStateUpdates` entry on a
/// `secureScoreControlProfile`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecureScoreControlOverride {
    ThirdParty,
    Alternate,
    Ignored,
    RiskAccepted,
    Planned,
    Reviewed,
    Other,
}

impl SecureScoreControlOverride {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ThirdParty => "third_party",
            Self::Alternate => "alternate",
            Self::Ignored => "ignored",
            Self::RiskAccepted => "risk_accepted",
            Self::Planned => "planned",
            Self::Reviewed => "reviewed",
            Self::Other => "other",
        }
    }
}

/// Effective tenant portal state of one Microsoft Secure Score control profile derived from its
/// `controlStateUpdates` history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EffectiveControlState {
    /// No `controlStateUpdates` entries, or latest entry has `state` = `"Default"`
    /// (case-insensitive).
    Default,
    /// Latest `controlStateUpdates` entry is a non-default portal state override (carries
    /// canonical bucket plus raw trimmed label for observations).
    Override {
        kind: SecureScoreControlOverride,
        raw: String,
    },
    /// `controlStateUpdates` contained an entry with missing/blank `state`, an unparseable
    /// `updatedDateTime`, missing `updatedDateTime` among multiple entries with disagreeing
    /// states, or tied maximum `updatedDateTime` with conflicting states.
    Corrupt,
}

pub(crate) fn same_normalized_state(a: &EffectiveControlState, b: &EffectiveControlState) -> bool {
    match (a, b) {
        (EffectiveControlState::Default, EffectiveControlState::Default)
        | (EffectiveControlState::Corrupt, EffectiveControlState::Corrupt) => true,
        (
            EffectiveControlState::Override {
                kind: SecureScoreControlOverride::Other,
                raw: ra,
            },
            EffectiveControlState::Override {
                kind: SecureScoreControlOverride::Other,
                raw: rb,
            },
        ) => ra.eq_ignore_ascii_case(rb),
        (
            EffectiveControlState::Override { kind: ka, .. },
            EffectiveControlState::Override { kind: kb, .. },
        ) => ka == kb,
        _ => false,
    }
}

/// One Microsoft Secure Score control profile from `GET /v1.0/security/secureScoreControlProfiles`.
/// Source: <https://learn.microsoft.com/en-us/graph/api/resources/securescorecontrolprofile?view=graph-rest-1.0>
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecureScoreControlProfile {
    pub id: String,
    pub title: Option<String>,
    pub service: Option<String>,
    pub max_score_millis: Option<u64>,
    pub corrupt_max_score: bool,
    pub deprecated: bool,
    pub control_state: EffectiveControlState,
}

/// All Microsoft Secure Score control profiles listed from `GET /v1.0/security/secureScoreControlProfiles`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SecureScoreProfiles {
    pub profiles: Vec<SecureScoreControlProfile>,
    pub duplicate_profile_conflict: bool,
}

/// One succeeded Microsoft Purview Unified Audit Log query from `GET /v1.0/security/auditLog/queries`.
/// Source: <https://learn.microsoft.com/en-us/graph/api/resources/security-auditlogquery?view=graph-rest-1.0>
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditLogQuery {
    pub id: String,
    pub display_name: Option<String>,
    pub status: String,
    pub filter_start_at: Option<DateTime<Utc>>,
    pub filter_end_at: Option<DateTime<Utc>>,
    pub is_record_count_limit_exceeded: bool,
}

/// One Purview Unified Audit Log record from `GET /v1.0/security/auditLog/queries/{id}/records`.
/// Source: <https://learn.microsoft.com/en-us/graph/api/resources/security-auditlogrecord?view=graph-rest-1.0>
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditLogRecord {
    pub id: String,
    pub service: Option<String>,
    pub workload: Option<&'static str>,
    pub created_at: Option<DateTime<Utc>>,
    pub created_at_unparseable: bool,
}

/// Collected Purview Unified Audit Log queries and scanned records (`GET` only).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditLogActivityCollection {
    pub queries: Vec<AuditLogQuery>,
    pub scanned_query_ids: Vec<String>,
    pub records: Vec<AuditLogRecord>,
}

/// Microsoft Graph `microsoft.graph.riskLevel` values from
/// `GET /v1.0/identityProtection/riskDetections`.
/// Source: <https://learn.microsoft.com/en-us/graph/api/resources/riskdetection?view=graph-rest-1.0>
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RiskLevel {
    High,
    Medium,
    Low,
    Hidden,
    None,
    UnknownFutureValue,
}

impl RiskLevel {
    /// Canonical lowercase triage level (`high`, `medium`, `low`), or `None` for `hidden`, `none`,
    /// or unknown/future values that cannot be ranked against operator SLA thresholds.
    pub fn canonical_triage_str(self) -> Option<&'static str> {
        match self {
            Self::High => Some("high"),
            Self::Medium => Some("medium"),
            Self::Low => Some("low"),
            Self::Hidden | Self::None | Self::UnknownFutureValue => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Hidden => "hidden",
            Self::None => "none",
            Self::UnknownFutureValue => "unknownFutureValue",
        }
    }

    pub fn parse_graph(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("high") {
            Self::High
        } else if trimmed.eq_ignore_ascii_case("medium") {
            Self::Medium
        } else if trimmed.eq_ignore_ascii_case("low") {
            Self::Low
        } else if trimmed.eq_ignore_ascii_case("hidden") {
            Self::Hidden
        } else if trimmed.eq_ignore_ascii_case("none") {
            Self::None
        } else {
            Self::UnknownFutureValue
        }
    }
}

/// Microsoft Graph `microsoft.graph.riskState` values from
/// `GET /v1.0/identityProtection/riskDetections`.
/// Source: <https://learn.microsoft.com/en-us/graph/api/resources/riskdetection?view=graph-rest-1.0>
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RiskState {
    AtRisk,
    ConfirmedCompromised,
    Dismissed,
    Remediated,
    ConfirmedSafe,
    None,
    UnknownFutureValue,
}

impl RiskState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AtRisk => "atRisk",
            Self::ConfirmedCompromised => "confirmedCompromised",
            Self::Dismissed => "dismissed",
            Self::Remediated => "remediated",
            Self::ConfirmedSafe => "confirmedSafe",
            Self::None => "none",
            Self::UnknownFutureValue => "unknownFutureValue",
        }
    }

    pub fn parse_graph(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("atRisk") {
            Self::AtRisk
        } else if trimmed.eq_ignore_ascii_case("confirmedCompromised") {
            Self::ConfirmedCompromised
        } else if trimmed.eq_ignore_ascii_case("dismissed") {
            Self::Dismissed
        } else if trimmed.eq_ignore_ascii_case("remediated") {
            Self::Remediated
        } else if trimmed.eq_ignore_ascii_case("confirmedSafe") {
            Self::ConfirmedSafe
        } else if trimmed.eq_ignore_ascii_case("none") {
            Self::None
        } else {
            Self::UnknownFutureValue
        }
    }
}

/// One Microsoft Entra ID Protection risk detection from
/// `GET /v1.0/identityProtection/riskDetections?$top=500`.
/// Source: <https://learn.microsoft.com/en-us/graph/api/resources/riskdetection?view=graph-rest-1.0>
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RiskDetection {
    pub id: String,
    pub risk_event_type: Option<String>,
    pub risk_level: Option<RiskLevel>,
    pub risk_state: Option<RiskState>,
    pub user_id: Option<String>,
    pub user_principal_name: Option<String>,
    pub detected_at: Option<DateTime<Utc>>,
    pub detected_at_unparseable: bool,
    pub last_updated_at: Option<DateTime<Utc>>,
    pub source: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Snapshot {
    pub tenant_id: String,
    pub roles: Read<BTreeMap<String, RoleDefinition>>,
    pub active: Read<Vec<Holding>>,
    pub eligible: Read<Vec<Holding>>,
    /// Users and service principals who hold a role through a role-holding group, one holding
    /// per group role.
    pub via_groups: Read<Vec<Holding>>,
    /// Users and service principals who can activate a membership of a role-holding group through
    /// Privileged Identity Management for Groups. Their role is never active until they do.
    pub eligible_via_groups: Read<Vec<Holding>>,
    /// Holdings read from a role listing or a group before it stopped early. They were observed,
    /// so they count, while the listing they come from stays incomplete.
    pub unfinished: Vec<Holding>,
    /// Every user who holds a role or was selected; `None` when Graph has no such user.
    pub users: BTreeMap<String, Read<Option<User>>>,
    /// Every selected account; `None` when the report does not list it.
    pub registration: BTreeMap<String, Read<Option<Registration>>>,
    pub security_defaults: Read<bool>,
    pub policies: Read<Vec<Value>>,
    /// Entra directory devices (`GET /v1.0/devices`).
    pub devices: Read<Vec<Device>>,
    /// Devices read before a pagination or transport gap on `GET /v1.0/devices`.
    pub devices_unfinished: Vec<Device>,
    /// Microsoft 365 Backup Storage root service status (`GET /v1.0/solutions/backupRestore`);
    /// `Ok(None)` when Graph answers 404 (not configured/unavailable).
    pub backup_service: Read<Option<BackupServiceStatus>>,
    /// Microsoft 365 Backup protection policies (`GET /v1.0/solutions/backupRestore/protectionPolicies`).
    pub backup_policies: Read<Vec<BackupProtectionPolicy>>,
    /// Microsoft 365 Backup restore sessions (`GET /v1.0/solutions/backupRestore/restoreSessions`).
    pub backup_restore_sessions: Read<Vec<BackupRestoreSession>>,
    /// Tenant-wide SharePoint and OneDrive sharing settings (`GET /v1.0/admin/sharepoint/settings`).
    pub sharepoint_settings: Read<SharePointTenantSettings>,
    /// Unresolved Microsoft 365 / Defender XDR security alerts (`GET /v1.0/security/alerts_v2`).
    pub security_alerts: Read<Vec<SecurityAlert>>,
    /// Alerts read before a pagination or transport gap on `GET /v1.0/security/alerts_v2`.
    pub security_alerts_unfinished: Vec<SecurityAlert>,
    /// Latest daily Microsoft Secure Score snapshot (`GET /v1.0/security/secureScores?$top=1`);
    /// `Ok(None)` when Graph returns `200 OK` with an empty `value` array (no snapshot / unlicensed).
    pub secure_score: Read<Option<SecureScoreSnapshot>>,
    /// Microsoft Secure Score control profiles (`GET /v1.0/security/secureScoreControlProfiles`).
    pub secure_score_profiles: Read<SecureScoreProfiles>,
    /// Microsoft Purview Unified Audit Log succeeded queries and scanned records (`GET` only).
    pub audit_log_activity: Read<AuditLogActivityCollection>,
    /// Microsoft Entra ID Protection risk detections
    /// (`GET /v1.0/identityProtection/riskDetections?$top=500`).
    pub risk_detections: Read<Vec<RiskDetection>>,
    /// Risk detections read before a pagination or transport gap on
    /// `GET /v1.0/identityProtection/riskDetections?$top=500`.
    pub risk_detections_unfinished: Vec<RiskDetection>,
}

impl Snapshot {
    /// Every role holding the run observed, also from a listing that stopped early.
    pub fn holdings(&self) -> impl Iterator<Item = &Holding> {
        [
            &self.active,
            &self.eligible,
            &self.via_groups,
            &self.eligible_via_groups,
        ]
        .into_iter()
        .filter_map(|read| read.value.as_ref().ok())
        .flatten()
        .chain(&self.unfinished)
    }
}

pub(crate) fn roles_url() -> String {
    format!("{GRAPH}/roleManagement/directory/roleDefinitions?$select=id,displayName,templateId")
}

pub(crate) fn active_url() -> String {
    format!("{GRAPH}/roleManagement/directory/roleAssignments?$expand=principal")
}

pub(crate) fn eligible_url() -> String {
    format!("{GRAPH}/roleManagement/directory/roleEligibilityScheduleInstances?$expand=principal")
}

pub fn members_url(group: &str) -> String {
    format!("{GRAPH}/groups/{group}/transitiveMembers?$select=id,displayName")
}

/// The principals who can activate a membership of `group`. Graph refuses the listing without a
/// filter on the group or the principal, and `transitiveMembers` lists only active members.
/// Source: <https://learn.microsoft.com/en-us/graph/api/privilegedaccessgroup-list-eligibilityscheduleinstances?view=graph-rest-1.0>
pub(crate) fn eligible_members_url(group: &str) -> String {
    format!(
        "{GRAPH}/identityGovernance/privilegedAccess/group/eligibilityScheduleInstances?$filter=groupId%20eq%20'{group}'&$expand=principal"
    )
}

pub(crate) fn user_url(id: &str) -> String {
    format!("{GRAPH}/users/{id}?$select=id,displayName,userPrincipalName,accountEnabled,userType")
}

pub(crate) fn registration_url(id: &str) -> String {
    format!("{GRAPH}/reports/authenticationMethods/userRegistrationDetails/{id}")
}

pub(crate) fn security_defaults_url() -> String {
    format!("{GRAPH}/policies/identitySecurityDefaultsEnforcementPolicy")
}

pub(crate) fn policies_url() -> String {
    format!("{GRAPH}/identity/conditionalAccess/policies")
}

/// Microsoft Graph v1.0 `/v1.0/devices` documents a maximum page size of `$top=999` (default 100).
/// Source: <https://learn.microsoft.com/en-us/graph/api/device-list?view=graph-rest-1.0>
pub(crate) fn devices_url() -> String {
    format!(
        "{GRAPH}/devices?$select=id,displayName,operatingSystem,operatingSystemVersion,trustType,isManaged,isCompliant,accountEnabled,approximateLastSignInDateTime&$top=999"
    )
}

pub(crate) fn backup_restore_root_url() -> String {
    format!("{GRAPH}/solutions/backupRestore")
}

pub(crate) fn backup_protection_policies_url() -> String {
    format!("{GRAPH}/solutions/backupRestore/protectionPolicies")
}

pub(crate) fn backup_restore_sessions_url() -> String {
    format!("{GRAPH}/solutions/backupRestore/restoreSessions")
}

/// Microsoft Graph v1.0 SharePoint tenant settings endpoint (`GET` only).
/// Source: <https://learn.microsoft.com/en-us/graph/api/sharepointsettings-get?view=graph-rest-1.0>
pub(crate) fn sharepoint_settings_url() -> String {
    SHAREPOINT_SETTINGS_URL.to_owned()
}

/// Microsoft Graph v1.0 unresolved security alerts endpoint (`GET` only).
/// Source: <https://learn.microsoft.com/en-us/graph/api/security-list-alerts_v2?view=graph-rest-1.0>
pub(crate) fn security_alerts_v2_url() -> String {
    SECURITY_ALERTS_V2_URL.to_owned()
}

/// Microsoft Graph v1.0 latest Secure Score snapshot endpoint (`GET` only).
/// Source: <https://learn.microsoft.com/en-us/graph/api/security-list-securescores?view=graph-rest-1.0>
pub(crate) fn secure_scores_latest_url() -> String {
    SECURE_SCORES_LATEST_URL.to_owned()
}

/// Microsoft Graph v1.0 Secure Score control profiles endpoint (`GET` only).
/// Source: <https://learn.microsoft.com/en-us/graph/api/security-list-securescorecontrolprofiles?view=graph-rest-1.0>
pub(crate) fn secure_score_control_profiles_url() -> String {
    SECURE_SCORE_CONTROL_PROFILES_URL.to_owned()
}

/// Microsoft Graph v1.0 Purview Unified Audit Log queries endpoint (`GET` only).
/// Source: <https://learn.microsoft.com/en-us/graph/api/security-auditcoreroot-list-auditlogqueries?view=graph-rest-1.0>
pub(crate) fn audit_log_queries_url() -> String {
    AUDIT_LOG_QUERIES_URL.to_owned()
}

/// Microsoft Graph v1.0 Purview Unified Audit Log records endpoint for one validated query GUID
/// (`GET` only).
/// Source: <https://learn.microsoft.com/en-us/graph/api/security-auditlogquery-list-records?view=graph-rest-1.0>
pub(crate) fn audit_log_query_records_url(id: &str) -> String {
    format!("{AUDIT_LOG_QUERIES_BASE_URL}/{id}/records")
}

/// Microsoft Graph v1.0 Entra ID Protection risk detections endpoint (`GET` only, `$top=500`).
/// Source: <https://learn.microsoft.com/en-us/graph/api/riskdetection-list?view=graph-rest-1.0>
pub fn risk_detections_url() -> String {
    RISK_DETECTIONS_URL.to_owned()
}

fn text(value: &Value, key: &str) -> Option<String> {
    value[key].as_str().map(str::to_owned)
}

fn kind(principal: &Value) -> PrincipalKind {
    match principal["@odata.type"].as_str() {
        Some("#microsoft.graph.user") => PrincipalKind::User,
        Some("#microsoft.graph.group") => PrincipalKind::Group,
        Some("#microsoft.graph.servicePrincipal") => PrincipalKind::ServicePrincipal,
        _ => PrincipalKind::Other,
    }
}

/// An object ID Microsoft Graph returned, in lowercase; None when it is not a GUID, so it never
/// shapes a request path.
pub(super) fn object_id(value: &Value, key: &str) -> Option<String> {
    text(value, key)
        .map(|id| id.to_ascii_lowercase())
        .filter(|id| valid_guid(id))
}

/// The scope of an assignment; None when the item names none.
fn scope(item: &Value) -> Option<Scope> {
    let path = item["directoryScopeId"].as_str()?.strip_prefix('/')?;
    Some(match path.split_once('/') {
        None if path.is_empty() => Scope::Tenant,
        None => Scope::Object,
        Some((kind, id)) if kind.eq_ignore_ascii_case("administrativeUnits") && !id.is_empty() => {
            Scope::AdministrativeUnit
        }
        Some(_) => Scope::Other,
    })
}

/// The holdings of a role assignment or eligibility listing. An item without a principal, a
/// role or a scope is refused as an invalid answer.
fn holdings(items: &[Value], held: Held) -> Result<Vec<Holding>, SourceError> {
    items
        .iter()
        .map(|item| {
            let principal_id = object_id(item, "principalId").ok_or(SourceError::Unavailable)?;
            let role_id = text(item, "roleDefinitionId")
                .map(|id| id.to_ascii_lowercase())
                .ok_or(SourceError::Unavailable)?;
            Ok(Holding {
                kind: kind(&item["principal"]),
                display_name: text(&item["principal"], "displayName"),
                principal_id,
                role_id,
                held,
                scope: scope(item).ok_or(SourceError::Unavailable)?,
                active: held == Held::Active,
            })
        })
        .collect()
}

/// Why reading optional Microsoft 365 endpoints stopped early before finishing every endpoint.
pub(crate) enum PopulateStop {
    Disconnected,
    Closed,
    Database(sqlx::Error),
}

pub(super) async fn renew_m365_lease(
    fetch: &impl Fetch,
    lease: Option<(&str, Lease<'_>)>,
) -> Result<(), PopulateStop> {
    let Some((workspace, lease)) = lease else {
        return Ok(());
    };
    match renew_lease(lease.pool, workspace, lease.claim).await {
        Ok(Renewal::Renewed) => {
            fetch.renew_deadline();
            Ok(())
        }
        Ok(Renewal::Disconnected) => Err(PopulateStop::Disconnected),
        Ok(Renewal::Closed) => Err(PopulateStop::Closed),
        Err(error) => Err(PopulateStop::Database(error)),
    }
}

async fn listing_with_lease<T>(
    fetch: &impl Fetch,
    url: String,
    lease: Option<(&str, Lease<'_>)>,
    parse: impl FnOnce(&[Value]) -> Result<T, SourceError>,
) -> Result<Read<T>, PopulateStop> {
    let listing = list_all_with_lease(fetch, url, || renew_m365_lease(fetch, lease)).await?;
    Ok(Read::now(match listing.gap {
        Some(error) => Err(error),
        None => parse(&listing.items),
    }))
}

async fn listing<T>(
    fetch: &impl Fetch,
    url: String,
    parse: impl FnOnce(&[Value]) -> Result<T, SourceError>,
) -> Read<T> {
    let listing = list_all(fetch, url).await;
    Read::now(match listing.gap {
        Some(error) => Err(error),
        None => parse(&listing.items),
    })
}

/// A role holding listing, and the holdings of the pages read before it stopped early.
fn holding_listing(listing: Listing, held: Held) -> (Read<Vec<Holding>>, Vec<Holding>) {
    let parsed = holdings(&listing.items, held);
    match (listing.gap, parsed) {
        (None, parsed) => (Read::now(parsed), Vec::new()),
        (Some(error), Ok(read)) => (Read::now(Err(error)), read),
        (Some(error), Err(_)) => (Read::now(Err(error)), Vec::new()),
    }
}

/// Adds the roles a group holds, each as `(role, scope, active)`, to every user and service
/// principal among its `members`. A member whose type or ID is not stated is an invalid answer:
/// it may be a person who holds the role. The others are still added.
fn add_group_holdings(
    holdings: &mut Vec<Holding>,
    members: &[Value],
    roles: &[(&str, Scope, bool)],
) -> Result<(), SourceError> {
    let mut result = Ok(());
    for member in members {
        if member["@odata.type"].as_str().is_none() {
            result = Err(SourceError::Unavailable);
            continue;
        }
        let member_kind = kind(member);
        if !matches!(
            member_kind,
            PrincipalKind::User | PrincipalKind::ServicePrincipal
        ) {
            continue;
        }
        let Some(id) = object_id(member, "id") else {
            result = Err(SourceError::Unavailable);
            continue;
        };
        holdings.extend(roles.iter().map(|(role, scope, active)| Holding {
            principal_id: id.clone(),
            kind: member_kind,
            display_name: text(member, "displayName"),
            role_id: (*role).to_owned(),
            held: Held::Group,
            scope: *scope,
            active: *active,
        }));
    }
    result
}

/// Reads a list of Privileged Identity Management. An answer that the tenant has no licence for it
/// counts only when nothing was listed before: otherwise the two contradict each other.
async fn eligibility_listing(fetch: &impl Fetch, url: String) -> Listing {
    let mut listing = list_all(fetch, url).await;
    if listing.gap == Some(SourceError::NoPrivilegedIdentityManagement) && !listing.items.is_empty()
    {
        listing.gap = Some(SourceError::Refused);
    }
    listing
}

/// Every principal who can activate a membership of `group`, with the first error that kept the
/// list from being complete. A group that is eligible itself counts with its members.
async fn eligible_principals(fetch: &impl Fetch, group: &str) -> (Vec<Value>, Option<SourceError>) {
    let listing = eligibility_listing(fetch, eligible_members_url(group)).await;
    let mut error = listing.gap;
    let mut principals = Vec::new();
    for item in &listing.items {
        // An eligible owner can change the group but does not hold its roles.
        if item["accessId"].as_str() == Some("owner") {
            continue;
        }
        let principal = &item["principal"];
        match kind(principal) {
            PrincipalKind::User | PrincipalKind::ServicePrincipal => {
                principals.push(principal.clone());
            }
            PrincipalKind::Group => match object_id(principal, "id") {
                Some(id) => {
                    let members = list_all(fetch, members_url(&id)).await;
                    error = error.or(members.gap);
                    principals.extend(members.items);
                }
                None => error = error.or(Some(SourceError::Unavailable)),
            },
            PrincipalKind::Other => error = error.or(Some(SourceError::Unavailable)),
        }
    }
    (principals, error)
}

/// One read that answers `None` when Graph has no such object.
async fn single<T>(
    fetch: &impl Fetch,
    url: String,
    parse: impl FnOnce(&Value) -> Result<T, SourceError>,
) -> Read<Option<T>> {
    Read::now(match fetch.get(url).await {
        Ok(body) => parse(&body).map(Some),
        Err(SourceError::NotFound) => Ok(None),
        Err(error) => Err(error),
    })
}

fn user(body: &Value) -> Result<User, SourceError> {
    Ok(User {
        display_name: text(body, "displayName"),
        user_principal_name: text(body, "userPrincipalName"),
        enabled: body["accountEnabled"].as_bool(),
        guest: body["userType"]
            .as_str()
            .is_some_and(|kind| kind.eq_ignore_ascii_case("guest")),
    })
}

/// The registration details of one account. Both flags must be booleans: a missing one is an
/// invalid answer, never "not capable".
fn registration(body: &Value) -> Result<Registration, SourceError> {
    let flag = |key: &str| body[key].as_bool().ok_or(SourceError::Unavailable);
    Ok(Registration {
        registered: flag("isMfaRegistered")?,
        capable: flag("isMfaCapable")?,
        methods: body["methodsRegistered"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
    })
}

fn parse_optional_timestamp(value: &Value) -> (Option<DateTime<Utc>>, bool) {
    match value {
        Value::Null => (None, false),
        Value::String(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                (None, true)
            } else {
                match DateTime::parse_from_rfc3339(trimmed) {
                    Ok(dt) => (Some(dt.with_timezone(&Utc)), false),
                    Err(_) => (None, true),
                }
            }
        }
        _ => (None, true),
    }
}

/// Parses an ISO 8601 duration string (e.g. `P365D`, `P1Y`, `P4W`, `P1Y10D`, `PT48H`) into a
/// conservative whole-day count using checked arithmetic. Ambiguous calendar months (`M` before
/// `T`), negative, empty, malformed, duplicate-unit, or overflowing durations return `None`.
pub(crate) fn parse_iso8601_duration_days(raw: &str) -> Option<u64> {
    let rest = raw.trim().strip_prefix('P')?;
    if rest.is_empty() {
        return None;
    }
    let (date_part, time_part) = match rest.split_once('T') {
        Some((date, time)) => {
            if time.is_empty() || time.contains('T') {
                return None;
            }
            (date, Some(time))
        }
        None => (rest, None),
    };
    let mut total_days: u64 = 0;
    let mut seen_any = false;
    let mut seen_units = BTreeSet::new();
    let mut parse_section = |section: &str, in_time: bool| -> Option<()> {
        let mut digits = String::new();
        for ch in section.chars() {
            if ch.is_ascii_digit() {
                digits.push(ch);
            } else {
                if digits.is_empty() || !seen_units.insert((in_time, ch)) {
                    return None;
                }
                let amount = digits.parse::<u64>().ok()?;
                digits.clear();
                seen_any = true;
                let add_days = if in_time {
                    match ch {
                        'H' => amount / HOURS_PER_DAY,
                        'M' => amount / (HOURS_PER_DAY * 60),
                        'S' => amount / (HOURS_PER_DAY * 3600),
                        _ => return None,
                    }
                } else {
                    match ch {
                        'Y' => amount.checked_mul(DAYS_PER_NON_LEAP_YEAR)?,
                        'W' => amount.checked_mul(DAYS_PER_WEEK)?,
                        'D' => amount,
                        // Calendar months vary between 28 and 31 days; never invent a month length.
                        _ => return None,
                    }
                };
                total_days = total_days.checked_add(add_days)?;
            }
        }
        if !digits.is_empty() {
            return None;
        }
        Some(())
    };
    if !date_part.is_empty() {
        parse_section(date_part, false)?;
    }
    if let Some(time_part) = time_part {
        parse_section(time_part, true)?;
    }
    seen_any.then_some(total_days)
}

fn parse_devices(items: &[Value]) -> Result<Vec<Device>, SourceError> {
    let mut seen_ids = BTreeSet::new();
    let mut devices = Vec::with_capacity(items.len());
    for item in items {
        let id = text(item, "id")
            .map(|id| id.trim().to_ascii_lowercase())
            .filter(|id| !id.is_empty())
            .ok_or(SourceError::Unavailable)?;
        if !seen_ids.insert(id.clone()) {
            continue;
        }
        let (approximate_last_sign_in_at, last_sign_in_unparseable) =
            parse_optional_timestamp(&item["approximateLastSignInDateTime"]);
        devices.push(Device {
            id,
            display_name: text(item, "displayName"),
            operating_system: text(item, "operatingSystem"),
            operating_system_version: text(item, "operatingSystemVersion"),
            trust_type: text(item, "trustType"),
            is_managed: item["isManaged"].as_bool(),
            is_compliant: item["isCompliant"].as_bool(),
            account_enabled: item["accountEnabled"].as_bool(),
            approximate_last_sign_in_at,
            last_sign_in_unparseable,
        });
    }
    Ok(devices)
}

fn backup_service_status(body: &Value) -> Result<BackupServiceStatus, SourceError> {
    let service = &body["serviceStatus"];
    let status = service["status"]
        .as_str()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .ok_or(SourceError::Unavailable)?;
    Ok(BackupServiceStatus {
        status,
        consumer: text(service, "backupServiceConsumer"),
    })
}

fn parse_backup_policies(items: &[Value]) -> Result<Vec<BackupProtectionPolicy>, SourceError> {
    items
        .iter()
        .map(|item| {
            let id = text(item, "id")
                .map(|id| id.trim().to_owned())
                .filter(|id| !id.is_empty())
                .ok_or(SourceError::Unavailable)?;
            let odata_type = text(item, "@odata.type")
                .map(|kind| kind.trim().to_owned())
                .filter(|kind| !kind.is_empty())
                .ok_or(SourceError::Unavailable)?;
            let workload = BackupWorkload::from_odata_type(&odata_type);
            let status = text(item, "status")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let mut retention_days: Option<u64> = None;
            let mut retention_unparseable = false;
            match &item["retentionSettings"] {
                Value::Null => {}
                Value::Array(settings) => {
                    for setting in settings {
                        match setting["period"]
                            .as_str()
                            .and_then(parse_iso8601_duration_days)
                        {
                            Some(days) => {
                                retention_days =
                                    Some(retention_days.map_or(days, |prev| prev.max(days)));
                            }
                            None => {
                                retention_unparseable = true;
                            }
                        }
                    }
                }
                _ => {
                    retention_unparseable = true;
                }
            }
            if retention_unparseable {
                retention_days = None;
            }
            Ok(BackupProtectionPolicy {
                id,
                display_name: text(item, "displayName"),
                workload,
                status,
                retention_days,
                retention_unparseable,
            })
        })
        .collect()
}

fn parse_backup_restore_sessions(
    items: &[Value],
) -> Result<Vec<BackupRestoreSession>, SourceError> {
    items
        .iter()
        .map(|item| {
            let id = text(item, "id")
                .map(|id| id.trim().to_owned())
                .filter(|id| !id.is_empty())
                .ok_or(SourceError::Unavailable)?;
            let odata_type = text(item, "@odata.type")
                .map(|kind| kind.trim().to_owned())
                .filter(|kind| !kind.is_empty())
                .ok_or(SourceError::Unavailable)?;
            let workload = BackupWorkload::from_odata_type(&odata_type);
            let status = text(item, "status")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let (completed_at, completed_at_unparseable) =
                parse_optional_timestamp(&item["completedDateTime"]);
            let counts = &item["restoreSessionArtifactCount"];
            let mut artifact_count_corrupt = false;
            let (total_artifacts, completed_artifacts, in_progress_artifacts, failed_artifacts) =
                match counts {
                    Value::Null => (None, None, None, None),
                    Value::Object(_) => {
                        let read_u64 = |key: &str, corrupt: &mut bool| match &counts[key] {
                            Value::Null => None,
                            Value::Number(num) => match num.as_u64() {
                                Some(n) => Some(n),
                                None => {
                                    *corrupt = true;
                                    None
                                }
                            },
                            _ => {
                                *corrupt = true;
                                None
                            }
                        };
                        let total = read_u64("total", &mut artifact_count_corrupt);
                        let completed = read_u64("completed", &mut artifact_count_corrupt);
                        let in_progress = read_u64("inProgress", &mut artifact_count_corrupt);
                        let failed = read_u64("failed", &mut artifact_count_corrupt);
                        if let Some(t) = total
                            && (completed.is_some_and(|c| c > t)
                                || in_progress.is_some_and(|p| p > t)
                                || failed.is_some_and(|f| f > t))
                        {
                            artifact_count_corrupt = true;
                        }
                        match completed
                            .unwrap_or(0)
                            .checked_add(in_progress.unwrap_or(0))
                            .and_then(|sum| sum.checked_add(failed.unwrap_or(0)))
                        {
                            None => artifact_count_corrupt = true,
                            Some(sum) if total.is_some_and(|t| sum > t) => {
                                artifact_count_corrupt = true;
                            }
                            Some(_) => {}
                        }
                        (total, completed, in_progress, failed)
                    }
                    _ => {
                        artifact_count_corrupt = true;
                        (None, None, None, None)
                    }
                };
            Ok(BackupRestoreSession {
                id,
                workload,
                status,
                restore_job_type: text(item, "restoreJobType"),
                completed_at,
                completed_at_unparseable,
                total_artifacts,
                completed_artifacts,
                in_progress_artifacts,
                failed_artifacts,
                artifact_count_corrupt,
            })
        })
        .collect()
}

fn parse_optional_bool(body: &Value, key: &str) -> Result<Option<bool>, SourceError> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(flag)) => Ok(Some(*flag)),
        Some(_) => Err(SourceError::Unavailable),
    }
}

fn parse_domain_list(body: &Value, key: &str) -> Result<Vec<String>, SourceError> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut domains = BTreeSet::new();
            for item in items {
                let Some(raw) = item.as_str() else {
                    return Err(SourceError::Unavailable);
                };
                let normalized = raw.trim().to_ascii_lowercase();
                if normalized.is_empty() || normalized.chars().any(char::is_control) {
                    return Err(SourceError::Unavailable);
                }
                domains.insert(normalized);
            }
            Ok(domains.into_iter().collect())
        }
        Some(_) => Err(SourceError::Unavailable),
    }
}

pub(crate) fn parse_sharepoint_settings(
    body: &Value,
) -> Result<SharePointTenantSettings, SourceError> {
    if !body.is_object() {
        return Err(SourceError::Unavailable);
    }
    let sharing_capability = body
        .get("sharingCapability")
        .and_then(Value::as_str)
        .and_then(SharePointSharingCapability::parse_graph)
        .ok_or(SourceError::Unavailable)?;
    let sharing_domain_restriction_mode = match body.get("sharingDomainRestrictionMode") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => Some(
            SharePointDomainRestrictionMode::parse_graph(raw).ok_or(SourceError::Unavailable)?,
        ),
        Some(_) => return Err(SourceError::Unavailable),
    };
    let sharing_allowed_domain_list = parse_domain_list(body, "sharingAllowedDomainList")?;
    let sharing_blocked_domain_list = parse_domain_list(body, "sharingBlockedDomainList")?;
    let is_legacy_auth_protocols_enabled =
        parse_optional_bool(body, "isLegacyAuthProtocolsEnabled")?;
    let is_resharing_by_external_users_enabled =
        parse_optional_bool(body, "isResharingByExternalUsersEnabled")?;
    let is_require_accepting_user_to_match_invited_user_enabled =
        parse_optional_bool(body, "isRequireAcceptingUserToMatchInvitedUserEnabled")?;
    let is_unmanaged_sync_app_for_tenant_restricted =
        parse_optional_bool(body, "isUnmanagedSyncAppForTenantRestricted")?;
    let idle_session_sign_out_enabled = match body.get("idleSessionSignOut") {
        None | Some(Value::Null) => None,
        Some(Value::Object(map)) => match map.get("isEnabled") {
            None | Some(Value::Null) => None,
            Some(Value::Bool(enabled)) => Some(*enabled),
            Some(_) => return Err(SourceError::Unavailable),
        },
        Some(_) => return Err(SourceError::Unavailable),
    };
    Ok(SharePointTenantSettings {
        sharing_capability,
        sharing_domain_restriction_mode,
        sharing_allowed_domain_list,
        sharing_blocked_domain_list,
        is_legacy_auth_protocols_enabled,
        is_resharing_by_external_users_enabled,
        is_require_accepting_user_to_match_invited_user_enabled,
        is_unmanaged_sync_app_for_tenant_restricted,
        idle_session_sign_out_enabled,
    })
}

fn parse_optional_string(body: &Value, key: &str) -> Result<Option<String>, SourceError> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
        }
        Some(_) => Err(SourceError::Unavailable),
    }
}

fn parse_strict_optional_timestamp(
    body: &Value,
    key: &str,
) -> Result<Option<DateTime<Utc>>, SourceError> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(SourceError::Unavailable);
            }
            DateTime::parse_from_rfc3339(trimmed)
                .map(|dt| Some(dt.with_timezone(&Utc)))
                .map_err(|_| SourceError::Unavailable)
        }
        Some(_) => Err(SourceError::Unavailable),
    }
}

/// Converts a finite non-negative Microsoft Secure Score float in `0.0..=1_000_000_000.0` to exact
/// integer thousandths (`round()` avoids IEEE-754 truncation like `0.29 * 1000.0 -> 289`).
pub(crate) fn float_to_score_millis(val: f64) -> Option<u64> {
    if val.is_finite() && (0.0..=1_000_000_000.0).contains(&val) {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Some((val * 1000.0).round() as u64)
    } else {
        None
    }
}

pub(crate) fn parse_score_millis(value: Option<&Value>) -> (Option<u64>, bool) {
    match value {
        None | Some(Value::Null) => (None, false),
        Some(Value::Number(num)) => match num.as_f64().and_then(float_to_score_millis) {
            Some(millis) => (Some(millis), false),
            None => (None, true),
        },
        Some(_) => (None, true),
    }
}

pub(crate) fn parse_risk_detections(items: &[Value]) -> Result<Vec<RiskDetection>, SourceError> {
    let mut seen_ids = BTreeSet::new();
    let mut detections = Vec::with_capacity(items.len());
    for item in items {
        if !item.is_object() {
            return Err(SourceError::Unavailable);
        }
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .map(|id| id.trim().to_ascii_lowercase())
            .filter(|id| !id.is_empty())
            .ok_or(SourceError::Unavailable)?;
        if !seen_ids.insert(id.clone()) {
            continue;
        }
        let risk_event_type = parse_optional_string(item, "riskEventType")?;
        let risk_level = match item.get("riskLevel") {
            None | Some(Value::Null) => None,
            Some(Value::String(raw)) => Some(RiskLevel::parse_graph(raw)),
            Some(_) => return Err(SourceError::Unavailable),
        };
        let risk_state = match item.get("riskState") {
            None | Some(Value::Null) => None,
            Some(Value::String(raw)) => Some(RiskState::parse_graph(raw)),
            Some(_) => return Err(SourceError::Unavailable),
        };
        let user_id = parse_optional_string(item, "userId")?;
        let user_principal_name = parse_optional_string(item, "userPrincipalName")?;
        let (detected_at, detected_at_unparseable) =
            parse_optional_timestamp(&item["detectedDateTime"]);
        let (last_updated_at, _) = parse_optional_timestamp(&item["lastUpdatedDateTime"]);
        let source = parse_optional_string(item, "source")?;
        detections.push(RiskDetection {
            id,
            risk_event_type,
            risk_level,
            risk_state,
            user_id,
            user_principal_name,
            detected_at,
            detected_at_unparseable,
            last_updated_at,
            source,
        });
    }
    Ok(detections)
}

pub(crate) fn parse_security_alerts(items: &[Value]) -> Result<Vec<SecurityAlert>, SourceError> {
    let mut seen_ids = BTreeSet::new();
    let mut alerts = Vec::with_capacity(items.len());
    for item in items {
        if !item.is_object() {
            return Err(SourceError::Unavailable);
        }
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .map(|id| id.trim().to_ascii_lowercase())
            .filter(|id| !id.is_empty())
            .ok_or(SourceError::Unavailable)?;
        if !seen_ids.insert(id.clone()) {
            continue;
        }
        let severity = match item.get("severity") {
            None | Some(Value::Null) => None,
            Some(Value::String(raw)) => Some(SecurityAlertSeverity::parse_graph(raw)),
            Some(_) => return Err(SourceError::Unavailable),
        };
        let status = match item.get("status") {
            None | Some(Value::Null) => None,
            Some(Value::String(raw)) => Some(SecurityAlertStatus::parse_graph(raw)),
            Some(_) => return Err(SourceError::Unavailable),
        };
        let title = parse_optional_string(item, "title")?;
        let service_source = parse_optional_string(item, "serviceSource")?;
        let assigned_to = parse_optional_string(item, "assignedTo")?;
        let (created_at, created_at_unparseable) =
            parse_optional_timestamp(&item["createdDateTime"]);
        let (last_update_at, _) = parse_optional_timestamp(&item["lastUpdateDateTime"]);
        alerts.push(SecurityAlert {
            id,
            title,
            severity,
            status,
            service_source,
            created_at,
            created_at_unparseable,
            last_update_at,
            assigned_to,
        });
    }
    Ok(alerts)
}

pub(crate) fn parse_secure_score_response(
    body: &Value,
) -> Result<Option<SecureScoreSnapshot>, SourceError> {
    if !body.is_object() {
        return Err(SourceError::Unavailable);
    }
    let Some(items) = body.get("value").and_then(Value::as_array) else {
        return Err(SourceError::Unavailable);
    };
    let Some(first) = items.first() else {
        return Ok(None);
    };
    if !first.is_object() {
        return Err(SourceError::Unavailable);
    }
    let (created_at, created_at_unparseable) = parse_optional_timestamp(&first["createdDateTime"]);
    let enabled_services = match first.get("enabledServices") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(services)) => {
            let mut normalized = BTreeSet::new();
            for service in services {
                let Some(raw) = service.as_str() else {
                    return Err(SourceError::Unavailable);
                };
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    normalized.insert(trimmed.to_owned());
                }
            }
            normalized.into_iter().collect()
        }
        Some(_) => return Err(SourceError::Unavailable),
    };

    let mut duplicate_control_conflict = false;
    let mut control_map: BTreeMap<String, SecureScoreControlScore> = BTreeMap::new();
    match first.get("controlScores") {
        None | Some(Value::Null) => {}
        Some(Value::Array(scores)) => {
            for item in scores {
                if !item.is_object() {
                    return Err(SourceError::Unavailable);
                }
                let control_name = item
                    .get("controlName")
                    .and_then(Value::as_str)
                    .map(|name| name.trim().to_ascii_lowercase())
                    .filter(|name| !name.is_empty())
                    .ok_or(SourceError::Unavailable)?;
                let (score_millis, corrupt_score) = parse_score_millis(item.get("score"));
                let control_category = parse_optional_string(item, "controlCategory")?;
                let entry = SecureScoreControlScore {
                    control_name: control_name.clone(),
                    score_millis,
                    corrupt_score,
                    control_category,
                };
                if let Some(existing) = control_map.get(&control_name) {
                    if existing.score_millis != entry.score_millis
                        || existing.corrupt_score != entry.corrupt_score
                    {
                        duplicate_control_conflict = true;
                    }
                } else {
                    control_map.insert(control_name, entry);
                }
            }
        }
        Some(_) => return Err(SourceError::Unavailable),
    }

    Ok(Some(SecureScoreSnapshot {
        created_at,
        created_at_unparseable,
        enabled_services,
        control_scores: control_map.into_values().collect(),
        duplicate_control_conflict,
    }))
}

fn parse_control_state_label(raw: &str) -> EffectiveControlState {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return EffectiveControlState::Corrupt;
    }
    if trimmed.eq_ignore_ascii_case("default") {
        return EffectiveControlState::Default;
    }
    let kind = if trimmed.eq_ignore_ascii_case("thirdparty")
        || trimmed.eq_ignore_ascii_case("third_party")
    {
        SecureScoreControlOverride::ThirdParty
    } else if trimmed.eq_ignore_ascii_case("alternate")
        || trimmed.eq_ignore_ascii_case("alternative")
    {
        SecureScoreControlOverride::Alternate
    } else if trimmed.eq_ignore_ascii_case("ignored") {
        SecureScoreControlOverride::Ignored
    } else if trimmed.eq_ignore_ascii_case("riskaccepted")
        || trimmed.eq_ignore_ascii_case("risk_accepted")
    {
        SecureScoreControlOverride::RiskAccepted
    } else if trimmed.eq_ignore_ascii_case("planned") {
        SecureScoreControlOverride::Planned
    } else if trimmed.eq_ignore_ascii_case("reviewed") {
        SecureScoreControlOverride::Reviewed
    } else {
        SecureScoreControlOverride::Other
    };
    EffectiveControlState::Override {
        kind,
        raw: trimmed.to_owned(),
    }
}

fn parse_control_state_updates(
    value: Option<&Value>,
) -> Result<EffectiveControlState, SourceError> {
    let updates = match value {
        None | Some(Value::Null) => return Ok(EffectiveControlState::Default),
        Some(Value::Array(items)) if items.is_empty() => {
            return Ok(EffectiveControlState::Default);
        }
        Some(Value::Array(items)) => items,
        Some(_) => return Err(SourceError::Unavailable),
    };

    let mut corrupt = false;
    let mut parsed: Vec<(EffectiveControlState, Option<DateTime<Utc>>)> =
        Vec::with_capacity(updates.len());
    for update in updates {
        let Some(obj) = update.as_object() else {
            return Err(SourceError::Unavailable);
        };
        let state = match obj.get("state") {
            None | Some(Value::Null) => {
                corrupt = true;
                EffectiveControlState::Corrupt
            }
            Some(Value::String(raw)) => {
                let parsed_state = parse_control_state_label(raw);
                if parsed_state == EffectiveControlState::Corrupt {
                    corrupt = true;
                }
                parsed_state
            }
            Some(_) => return Err(SourceError::Unavailable),
        };
        let updated_at = match obj.get("updatedDateTime") {
            None | Some(Value::Null) => None,
            Some(Value::String(raw)) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    corrupt = true;
                    None
                } else {
                    match DateTime::parse_from_rfc3339(trimmed) {
                        Ok(dt) => Some(dt.with_timezone(&Utc)),
                        Err(_) => {
                            corrupt = true;
                            None
                        }
                    }
                }
            }
            Some(_) => return Err(SourceError::Unavailable),
        };
        parsed.push((state, updated_at));
    }
    if corrupt {
        return Ok(EffectiveControlState::Corrupt);
    }

    let first = &parsed[0].0;
    if parsed
        .iter()
        .all(|(state, _)| same_normalized_state(state, first))
    {
        return Ok(first.clone());
    }
    if parsed.iter().any(|(_, ts)| ts.is_none()) {
        return Ok(EffectiveControlState::Corrupt);
    }
    let Some(max_ts) = parsed.iter().filter_map(|(_, ts)| *ts).max() else {
        return Ok(EffectiveControlState::Corrupt);
    };
    let mut tied = parsed
        .iter()
        .filter(|(_, ts)| *ts == Some(max_ts))
        .map(|(state, _)| state);
    let Some(winner) = tied.next() else {
        return Ok(EffectiveControlState::Corrupt);
    };
    if tied.all(|state| same_normalized_state(state, winner)) {
        Ok(winner.clone())
    } else {
        Ok(EffectiveControlState::Corrupt)
    }
}

pub(crate) fn parse_secure_score_profiles(
    items: &[Value],
) -> Result<SecureScoreProfiles, SourceError> {
    let mut duplicate_profile_conflict = false;
    let mut profile_map: BTreeMap<String, SecureScoreControlProfile> = BTreeMap::new();
    for item in items {
        if !item.is_object() {
            return Err(SourceError::Unavailable);
        }
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .map(|id| id.trim().to_ascii_lowercase())
            .filter(|id| !id.is_empty())
            .ok_or(SourceError::Unavailable)?;
        let title = parse_optional_string(item, "title")?;
        let service = parse_optional_string(item, "service")?;
        let (max_score_millis, corrupt_max_score) = parse_score_millis(item.get("maxScore"));
        let deprecated = parse_optional_bool(item, "deprecated")?.unwrap_or(false);
        let control_state = parse_control_state_updates(item.get("controlStateUpdates"))?;
        let entry = SecureScoreControlProfile {
            id: id.clone(),
            title,
            service,
            max_score_millis,
            corrupt_max_score,
            deprecated,
            control_state,
        };
        if let Some(existing) = profile_map.get(&id) {
            if existing.max_score_millis != entry.max_score_millis
                || existing.corrupt_max_score != entry.corrupt_max_score
                || existing.deprecated != entry.deprecated
                || !same_normalized_state(&existing.control_state, &entry.control_state)
            {
                duplicate_profile_conflict = true;
            }
        } else {
            profile_map.insert(id, entry);
        }
    }
    Ok(SecureScoreProfiles {
        profiles: profile_map.into_values().collect(),
        duplicate_profile_conflict,
    })
}

/// Parses `GET /v1.0/security/auditLog/queries` items and enforces the upfront GUID path-traversal
/// guard on EVERY returned `succeeded` query before any `/records` request is made.
pub(crate) fn parse_audit_log_queries(items: &[Value]) -> Result<Vec<AuditLogQuery>, SourceError> {
    let mut seen: BTreeMap<String, AuditLogQuery> = BTreeMap::new();
    for item in items {
        if !item.is_object() {
            return Err(SourceError::Unavailable);
        }
        let status = item
            .get("status")
            .and_then(Value::as_str)
            .map(|status| status.trim().to_ascii_lowercase())
            .filter(|status| !status.is_empty())
            .ok_or(SourceError::Unavailable)?;
        if status != "succeeded" {
            continue;
        }
        let raw_id = item
            .get("id")
            .and_then(Value::as_str)
            .ok_or(SourceError::Unavailable)?;
        if !valid_guid(raw_id) {
            return Err(SourceError::Unavailable);
        }
        let id = raw_id.to_ascii_lowercase();
        let display_name = parse_optional_string(item, "displayName")?;
        let filter_start_at = parse_strict_optional_timestamp(item, "filterStartDateTime")?;
        let filter_end_at = parse_strict_optional_timestamp(item, "filterEndDateTime")?;
        let is_record_count_limit_exceeded =
            parse_optional_bool(item, "isRecordCountLimitExceeded")?.unwrap_or(false);
        let entry = AuditLogQuery {
            id: id.clone(),
            display_name,
            status,
            filter_start_at,
            filter_end_at,
            is_record_count_limit_exceeded,
        };
        if let Some(existing) = seen.get(&id) {
            if existing.filter_start_at != entry.filter_start_at
                || existing.filter_end_at != entry.filter_end_at
                || existing.is_record_count_limit_exceeded != entry.is_record_count_limit_exceeded
            {
                return Err(SourceError::Unavailable);
            }
        } else {
            seen.insert(id, entry);
        }
    }
    Ok(seen.into_values().collect())
}

pub(crate) fn parse_audit_log_records(items: &[Value]) -> Result<Vec<AuditLogRecord>, SourceError> {
    let mut records = Vec::with_capacity(items.len());
    for item in items {
        if !item.is_object() {
            return Err(SourceError::Unavailable);
        }
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .map(|id| id.trim().to_ascii_lowercase())
            .filter(|id| !id.is_empty())
            .ok_or(SourceError::Unavailable)?;
        let service = parse_optional_string(item, "service")?;
        let workload = service.as_deref().and_then(normalize_audit_log_service);
        let (created_at, created_at_unparseable) =
            parse_optional_timestamp(&item["createdDateTime"]);
        records.push(AuditLogRecord {
            id,
            service,
            workload,
            created_at,
            created_at_unparseable,
        });
    }
    Ok(records)
}

async fn collect_audit_log_activity(
    fetch: &impl Fetch,
    required_workloads: Option<&BTreeSet<String>>,
    lease: Option<(&str, Lease<'_>)>,
) -> Result<Read<AuditLogActivityCollection>, PopulateStop> {
    let queries_listing = list_all_with_lease(fetch, audit_log_queries_url(), || {
        renew_m365_lease(fetch, lease)
    })
    .await?;
    if let Some(error) = queries_listing.gap {
        return Ok(Read::now(Err(error)));
    }
    // Step A: upfront path-traversal guard validates EVERY returned succeeded query ID before any
    // `/records` request or early-exit.
    let parsed_queries = match parse_audit_log_queries(&queries_listing.items) {
        Ok(queries) => queries,
        Err(error) => return Ok(Read::now(Err(error))),
    };

    // Step B: partition into unbounded (`filterEndDateTime == None`, scanned first) and bounded
    // (`Some(end)`, sorted descending by `filterEndDateTime`, tie-broken by `id`).
    let (mut unbounded, mut bounded): (Vec<AuditLogQuery>, Vec<AuditLogQuery>) = parsed_queries
        .into_iter()
        .partition(|query| query.filter_end_at.is_none());
    unbounded.sort_by(|a, b| a.id.cmp(&b.id));
    bounded.sort_by(|a, b| {
        b.filter_end_at
            .cmp(&a.filter_end_at)
            .then_with(|| a.id.cmp(&b.id))
    });

    let target_workloads: Vec<&str> = match required_workloads {
        Some(set) if !set.is_empty() => set.iter().map(String::as_str).collect(),
        _ => M365_AUDIT_WORKLOADS.to_vec(),
    };

    let mut seen_record_ids = BTreeSet::new();
    let mut records = Vec::new();
    let mut scanned_query_ids = Vec::new();
    let mut latest_by_workload: BTreeMap<&'static str, DateTime<Utc>> = BTreeMap::new();

    // Scan all unbounded queries first.
    for query in &unbounded {
        if !valid_guid(&query.id) {
            return Ok(Read::now(Err(SourceError::Unavailable)));
        }
        renew_m365_lease(fetch, lease).await?;
        let url = audit_log_query_records_url(&query.id);
        let rec_listing =
            list_all_with_lease(fetch, url, || renew_m365_lease(fetch, lease)).await?;
        if let Some(error) = rec_listing.gap {
            return Ok(Read::now(Err(error)));
        }
        let parsed_records = match parse_audit_log_records(&rec_listing.items) {
            Ok(recs) => recs,
            Err(error) => return Ok(Read::now(Err(error))),
        };
        scanned_query_ids.push(query.id.clone());
        for record in parsed_records {
            if seen_record_ids.insert(record.id.clone()) {
                if !record.created_at_unparseable
                    && let (Some(workload), Some(created_at)) = (record.workload, record.created_at)
                {
                    latest_by_workload
                        .entry(workload)
                        .and_modify(|newest| {
                            if created_at > *newest {
                                *newest = created_at;
                            }
                        })
                        .or_insert(created_at);
                }
                records.push(record);
            }
        }
    }

    // Step C: scan bounded queries descending by `filterEndDateTime`, skipping `q_next` and all
    // remaining older queries once every target workload already has a verified
    // `createdDateTime >= q_next.filter_end_at`.
    for query in &bounded {
        let Some(next_end) = query.filter_end_at else {
            continue;
        };
        let all_workloads_covered = target_workloads.iter().all(|workload| {
            latest_by_workload
                .get(*workload)
                .is_some_and(|newest| *newest >= next_end)
        });
        if all_workloads_covered {
            break;
        }
        if !valid_guid(&query.id) {
            return Ok(Read::now(Err(SourceError::Unavailable)));
        }
        renew_m365_lease(fetch, lease).await?;
        let url = audit_log_query_records_url(&query.id);
        let rec_listing =
            list_all_with_lease(fetch, url, || renew_m365_lease(fetch, lease)).await?;
        if let Some(error) = rec_listing.gap {
            return Ok(Read::now(Err(error)));
        }
        let parsed_records = match parse_audit_log_records(&rec_listing.items) {
            Ok(recs) => recs,
            Err(error) => return Ok(Read::now(Err(error))),
        };
        scanned_query_ids.push(query.id.clone());
        for record in parsed_records {
            if seen_record_ids.insert(record.id.clone()) {
                if !record.created_at_unparseable
                    && let (Some(workload), Some(created_at)) = (record.workload, record.created_at)
                {
                    latest_by_workload
                        .entry(workload)
                        .and_modify(|newest| {
                            if created_at > *newest {
                                *newest = created_at;
                            }
                        })
                        .or_insert(created_at);
                }
                records.push(record);
            }
        }
    }

    let mut queries = unbounded;
    queries.extend(bounded);
    Ok(Read::now(Ok(AuditLogActivityCollection {
        queries,
        scanned_query_ids,
        records,
    })))
}

/// Reads core Microsoft Entra ID and Essential Eight facts for the configured tenant.
#[cfg(any(test, feature = "test-support"))]
pub(crate) async fn snapshot_core(fetch: &impl Fetch, config: &Config) -> Snapshot {
    snapshot_core_with_roster(
        fetch,
        config,
        &roster::from_accounts(config.legacy_accounts().unwrap_or(&[])),
    )
    .await
}

/// Reads core Microsoft Entra ID and Essential Eight facts for the configured tenant using the
/// workspace's confirmed roster and exclusions.
pub(crate) async fn snapshot_core_with_roster(
    fetch: &impl Fetch,
    config: &Config,
    decisions: &roster::Decisions,
) -> Snapshot {
    let roles = listing(fetch, roles_url(), |items| {
        Ok(items
            .iter()
            .filter_map(|item| {
                let id = text(item, "id")?.to_ascii_lowercase();
                Some((
                    id.clone(),
                    RoleDefinition {
                        name: text(item, "displayName").unwrap_or_else(|| id.clone()),
                        template_id: text(item, "templateId")
                            .map_or_else(|| id.clone(), |template| template.to_ascii_lowercase()),
                    },
                ))
            })
            .collect())
    })
    .await;
    let (active, active_unfinished) =
        holding_listing(list_all(fetch, active_url()).await, Held::Active);
    let (eligible, eligible_unfinished) = holding_listing(
        eligibility_listing(fetch, eligible_url()).await,
        Held::Eligible,
    );
    let mut unfinished: Vec<Holding> = active_unfinished
        .into_iter()
        .chain(eligible_unfinished)
        .collect();
    // Role-assignable groups cannot be nested, so one transitive listing names every member.
    let groups: BTreeSet<(String, String, Scope, bool)> = [&active, &eligible]
        .into_iter()
        .filter_map(|read| read.value.as_ref().ok())
        .flatten()
        .chain(&unfinished)
        .filter(|holding| holding.kind == PrincipalKind::Group)
        .map(|holding| {
            (
                holding.principal_id.clone(),
                holding.role_id.clone(),
                holding.scope,
                holding.active,
            )
        })
        .collect();
    let mut members = Vec::new();
    let mut members_error = None;
    let mut eligible_members = Vec::new();
    let mut eligible_members_error = None;
    for group in groups
        .iter()
        .map(|(group, _, _, _)| group)
        .collect::<BTreeSet<_>>()
    {
        let listing = list_all(fetch, members_url(group)).await;
        if let Some(error) = listing.gap {
            members_error.get_or_insert(error);
        }
        let held_roles: Vec<_> = groups
            .iter()
            .filter(|(held_by, _, _, _)| held_by == group)
            .map(|(_, role, scope, active)| (role.as_str(), *scope, *active))
            .collect();
        if let Err(error) = add_group_holdings(&mut members, &listing.items, &held_roles) {
            members_error.get_or_insert(error);
        }

        let (principals, error) = eligible_principals(fetch, group).await;
        // A missing licence stands only when no group's list failed for another reason.
        if let Some(error) = error
            && eligible_members_error
                .is_none_or(|first| first == SourceError::NoPrivilegedIdentityManagement)
        {
            eligible_members_error = Some(error);
        }
        let inactive_roles: Vec<_> = held_roles
            .iter()
            .map(|(role, scope, _)| (*role, *scope, false))
            .collect();
        if let Err(error) = add_group_holdings(&mut eligible_members, &principals, &inactive_roles)
        {
            eligible_members_error.get_or_insert(error);
        }
    }
    let via_groups = Read::now(match members_error {
        Some(error) => {
            unfinished.extend(members);
            Err(error)
        }
        None => Ok(members),
    });
    let eligible_via_groups = Read::now(match eligible_members_error {
        Some(error) => {
            unfinished.extend(eligible_members);
            Err(error)
        }
        None => Ok(eligible_members),
    });
    let expected = decisions.expected();
    let mut user_ids: BTreeSet<String> = expected
        .iter()
        .cloned()
        .chain(decisions.excluded_ids())
        .collect();
    user_ids.extend(
        [&active, &eligible, &via_groups, &eligible_via_groups]
            .into_iter()
            .filter_map(|read| read.value.as_ref().ok())
            .flatten()
            .chain(&unfinished)
            .filter(|holding| holding.kind == PrincipalKind::User)
            .map(|holding| holding.principal_id.clone()),
    );
    let mut users = BTreeMap::new();
    for id in user_ids {
        let read = single(fetch, user_url(&id), user).await;
        users.insert(id, read);
    }
    let mut registrations = BTreeMap::new();
    for id in &expected {
        let read = single(fetch, registration_url(id), registration).await;
        registrations.insert(id.clone(), read);
    }
    let security_defaults = Read::now(
        fetch
            .get(security_defaults_url())
            .await
            .and_then(|body| body["isEnabled"].as_bool().ok_or(SourceError::Unavailable)),
    );
    let policies = listing(fetch, policies_url(), |items| Ok(items.to_vec())).await;
    let devices_listing = list_all(fetch, devices_url()).await;
    let (devices, devices_unfinished) =
        match (devices_listing.gap, parse_devices(&devices_listing.items)) {
            (None, parsed) => (Read::now(parsed), Vec::new()),
            (Some(error), Ok(read)) => (Read::now(Err(error)), read),
            (Some(error), Err(_)) => (Read::now(Err(error)), Vec::new()),
        };
    let backup_service = single(fetch, backup_restore_root_url(), backup_service_status).await;
    let backup_policies = listing(
        fetch,
        backup_protection_policies_url(),
        parse_backup_policies,
    )
    .await;
    let backup_restore_sessions = listing(
        fetch,
        backup_restore_sessions_url(),
        parse_backup_restore_sessions,
    )
    .await;
    Snapshot {
        tenant_id: config.tenant_id.clone(),
        roles,
        active,
        eligible,
        via_groups,
        eligible_via_groups,
        unfinished,
        users,
        registration: registrations,
        security_defaults,
        policies,
        devices,
        devices_unfinished,
        backup_service,
        backup_policies,
        backup_restore_sessions,
        sharepoint_settings: Read::now(Err(SourceError::Unavailable)),
        security_alerts: Read::now(Err(SourceError::Unavailable)),
        security_alerts_unfinished: Vec::new(),
        secure_score: Read::now(Err(SourceError::Unavailable)),
        secure_score_profiles: Read::now(Err(SourceError::Unavailable)),
        audit_log_activity: Read::now(Err(SourceError::Unavailable)),
        risk_detections: Read::now(Err(SourceError::Unavailable)),
        risk_detections_unfinished: Vec::new(),
    }
}

/// Reads optional Microsoft 365 workload settings into an existing tenant snapshot (strictly GET),
/// renewing the run lease and Graph HTTP deadline between endpoints, between Purview audit
/// queries, and across paginated listings so long-running reads do not outlive the run lease.
pub(crate) async fn populate_m365(
    fetch: &impl Fetch,
    snapshot: &mut Snapshot,
    required_audit_workloads: Option<&BTreeSet<String>>,
    lease: Option<(&str, Lease<'_>)>,
) -> Result<(), PopulateStop> {
    snapshot.sharepoint_settings = Read::now(
        fetch
            .get(sharepoint_settings_url())
            .await
            .and_then(|body| parse_sharepoint_settings(&body)),
    );
    renew_m365_lease(fetch, lease).await?;

    let url = security_alerts_v2_url();
    let alerts_listing = list_all_with_lease(fetch, url, || renew_m365_lease(fetch, lease)).await?;
    let (security_alerts, security_alerts_unfinished) = match (
        alerts_listing.gap,
        parse_security_alerts(&alerts_listing.items),
    ) {
        (None, parsed) => (Read::now(parsed), Vec::new()),
        (Some(error), Ok(read)) => (Read::now(Err(error)), read),
        (Some(error), Err(_)) => (Read::now(Err(error)), Vec::new()),
    };
    snapshot.security_alerts = security_alerts;
    snapshot.security_alerts_unfinished = security_alerts_unfinished;
    renew_m365_lease(fetch, lease).await?;

    snapshot.secure_score = Read::now(
        fetch
            .get(secure_scores_latest_url())
            .await
            .and_then(|body| parse_secure_score_response(&body)),
    );
    renew_m365_lease(fetch, lease).await?;

    snapshot.secure_score_profiles = listing_with_lease(
        fetch,
        secure_score_control_profiles_url(),
        lease,
        parse_secure_score_profiles,
    )
    .await?;
    renew_m365_lease(fetch, lease).await?;

    snapshot.audit_log_activity =
        collect_audit_log_activity(fetch, required_audit_workloads, lease).await?;
    Ok(())
}

/// Reads optional Microsoft Entra ID Protection risk detections into an existing tenant snapshot
/// (strictly `GET /v1.0/identityProtection/riskDetections?$top=500`), renewing both the run lease
/// and the Graph HTTP deadline across paginated `@odata.nextLink` pages.
pub(crate) async fn populate_identity_protection(
    fetch: &impl Fetch,
    snapshot: &mut Snapshot,
    lease: Option<(&str, Lease<'_>)>,
) -> Result<(), PopulateStop> {
    let url = risk_detections_url();
    let listing = list_all_with_lease(fetch, url, || renew_m365_lease(fetch, lease)).await?;
    let (risk_detections, risk_detections_unfinished) =
        match (listing.gap, parse_risk_detections(&listing.items)) {
            (None, parsed) => (Read::now(parsed), Vec::new()),
            (Some(error), Ok(read)) => (Read::now(Err(error)), read),
            (Some(error), Err(_)) => (Read::now(Err(error)), Vec::new()),
        };
    snapshot.risk_detections = risk_detections;
    snapshot.risk_detections_unfinished = risk_detections_unfinished;
    Ok(())
}

/// Reads everything the administrator MFA, Essential Eight, Microsoft 365, and Entra ID Protection
/// rules need for the configured tenant.
#[cfg(any(test, feature = "test-support"))]
pub async fn snapshot(fetch: &impl Fetch, config: &Config) -> Snapshot {
    let mut snapshot = snapshot_core(fetch, config).await;
    let _ = populate_m365(fetch, &mut snapshot, None, None).await;
    let _ = populate_identity_protection(fetch, &mut snapshot, None).await;
    snapshot
}
