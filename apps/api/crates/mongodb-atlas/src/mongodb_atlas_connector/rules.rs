//! Pure evaluation of all 25 strictly read-only MongoDB Atlas compliance rules and their
//! offline-replayable receipts. Zero secrets or tokens ever enter [`Inputs`] or [`Receipt`].

mod access_rules;
pub(crate) mod catalog;
mod platform_rules;
mod untested;

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

pub(crate) use self::access_rules::TRACKED_WEAKENING_PAIRS;
#[cfg(test)]
pub(crate) use self::catalog::{
    BACKUP_PITR_AND_RETENTION, BACKUP_RESTORE_TESTED, CLOUD_BACKUPS_ENABLED,
    CLUSTER_HARDENING_PROCESS_ARGS, CMK_ENCRYPTION_AT_REST, DATABASE_USERS_AUTH_METHOD,
    ORG_MFA_REQUIRED, PRIVATE_CONNECTIVITY, SERVICE_ACCOUNT_SECRET_HYGIENE,
    TLS_MIN_VERSION_AND_CIPHERS,
};
pub use self::catalog::{CATALOG, RULES, TARGET_DEFAULT, V1_RULES};
pub(crate) use self::catalog::{COLLECTOR_VERSION, SCOPE_PURPOSES};
use crate::{
    ErrorCode,
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FAILING_RESOURCES_MAX, FailingResource, Observation, Outcome, Provider, RuleIdentity,
        Target, portable,
    },
    hr_roster,
};

/// Worst-case valid workspace ID length (`core::valid_id` permits 1..=64 bytes), so deterministic
/// portable-export size checks inside rule evaluation stay valid for every workspace ID.
const EXPORT_BOUND_WORKSPACE: &str =
    "wwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwww";

/// Exact `chrono::NaiveDate` arithmetic ceiling for any 4-digit RFC 3339 calendar date
/// (`0001-01-01..=9999-12-31`), guaranteeing `checked_add_days` and `checked_sub_days` cannot
/// overflow on valid calendar dates.
pub(crate) fn max_calendar_offset_days() -> u32 {
    let rfc3339_max = NaiveDate::from_ymd_opt(9999, 12, 31).expect("valid date");
    let rfc3339_min = NaiveDate::from_ymd_opt(1, 1, 1).expect("valid date");
    let forward = NaiveDate::MAX.signed_duration_since(rfc3339_max).num_days();
    let backward = rfc3339_min.signed_duration_since(NaiveDate::MIN).num_days();
    u32::try_from(forward.min(backward)).unwrap_or(u32::MAX)
}

/// Exact hour ceiling corresponding to [`max_calendar_offset_days`], guaranteeing hour-based
/// duration arithmetic cannot overflow `chrono::NaiveDate` or `chrono::Duration`.
pub(crate) fn max_calendar_offset_hours() -> u32 {
    max_calendar_offset_days().saturating_mul(24)
}

/// Why a MongoDB Atlas Administration API read did not finish.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = MongodbAtlasSourceError)]
pub enum SourceError {
    /// HTTP 401: service account credentials or Bearer token refused.
    Authentication,
    /// HTTP 403: caller lacks the required Atlas role or API IP access list entry.
    PermissionDenied,
    /// HTTP 402 or HTTP 400 tier/plan error: feature requires M10+ dedicated cluster tier.
    PlanNotIncluded,
    /// HTTP 429: Atlas token-bucket rate limit exceeded within the run budget.
    RateLimited,
    /// A later page of a paginated listing failed or truncated after earlier pages succeeded.
    PaginationGap,
    /// HTTP 5xx, timeout, or network transport error.
    Unavailable,
    /// Malformed or unexpected JSON payload.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::Authentication | SourceError::PermissionDenied => {
            CoverageReason::MissingPermission
        }
        SourceError::PlanNotIncluded => CoverageReason::OutOfLicence,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Unavailable | SourceError::InvalidResponse | SourceError::ResponseTooLarge => {
            CoverageReason::SourceUnavailable
        }
    }
}

pub(crate) fn error_detail(error: SourceError, required_role: &str, endpoint: &str) -> String {
    match error {
        SourceError::Authentication => {
            format!("MongoDB Atlas returned HTTP 401 authenticating for {endpoint}.")
        }
        SourceError::PermissionDenied => format!(
            "MongoDB Atlas returned HTTP 403 reading {endpoint}; requires {required_role} (and an allowed Service Account API IP access list entry)."
        ),
        SourceError::PlanNotIncluded => format!(
            "MongoDB Atlas reported that {endpoint} is not included in the cluster tier (requires M10+ dedicated tier)."
        ),
        SourceError::RateLimited => {
            format!("MongoDB Atlas rate-limited (HTTP 429) reads of {endpoint}.")
        }
        SourceError::PaginationGap => {
            format!("Listing {endpoint} stopped before all pages were read.")
        }
        SourceError::Unavailable => {
            format!("MongoDB Atlas was unavailable while reading {endpoint}.")
        }
        SourceError::InvalidResponse => {
            format!("MongoDB Atlas returned an unreadable payload from {endpoint}.")
        }
        SourceError::ResponseTooLarge => {
            format!(
                "MongoDB Atlas returned a response from {endpoint}, but {}.",
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
            )
        }
    }
}

/// Scope level for [`BACKUP_RESTORE_TESTED`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = MongodbAtlasRestoreScopeLevel)]
pub enum RestoreScopeLevel {
    Cluster,
    Project,
}

/// Operator-supplied parameters for MongoDB Atlas rules. Organization-specific thresholds remain
/// `Option<...>` with no invented defaults; unset thresholds yield `InsufficientEvidence`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = MongodbAtlasParameters)]
pub struct Parameters {
    #[serde(default)]
    pub min_org_owners: Option<u32>,
    #[serde(default)]
    pub max_org_owners: Option<u32>,
    #[serde(default)]
    pub approved_org_owner_usernames: Option<Vec<String>>,
    #[serde(default)]
    pub approved_owner_programmatic_ids: Option<Vec<String>>,
    #[serde(default)]
    pub leaver_grace_days: Option<u32>,
    #[serde(default)]
    pub check_database_users: Option<bool>,
    #[serde(default)]
    pub approved_privileged_db_users: Option<Vec<String>>,
    #[serde(default)]
    pub require_explicit_scopes: Option<bool>,
    #[serde(default)]
    pub allowed_email_domains: Option<Vec<String>>,
    #[serde(default)]
    pub approved_external_usernames: Option<Vec<String>>,
    #[serde(default)]
    pub max_user_inactivity_days: Option<u32>,
    #[serde(default)]
    pub max_pending_invite_days: Option<u32>,
    #[serde(default)]
    pub exempt_usernames: Option<Vec<String>>,
    #[serde(default)]
    pub max_secret_validity_hours: Option<u32>,
    #[serde(default)]
    pub max_secret_age_days: Option<u32>,
    #[serde(default)]
    pub max_unused_secret_days: Option<u32>,
    #[serde(default)]
    pub approved_legacy_api_key_ids: Option<Vec<String>>,
    #[serde(default)]
    pub approved_scram_db_users: Option<Vec<String>>,
    #[serde(default)]
    pub min_cert_days_remaining: Option<u32>,
    #[serde(default)]
    pub max_idle_session_timeout_seconds: Option<u32>,
    #[serde(default)]
    pub max_absolute_session_timeout_seconds: Option<u32>,
    #[serde(default)]
    pub require_restrict_employee_access: Option<bool>,
    #[serde(default)]
    pub lookback_days: Option<u32>,
    #[serde(default)]
    pub min_allowed_cidr_prefix_length: Option<u8>,
    #[serde(default)]
    pub approved_cidr_exceptions: Option<Vec<String>>,
    #[serde(default)]
    pub minimum_tls_protocol: Option<String>,
    #[serde(default)]
    pub allow_custom_cipher_config: Option<bool>,
    #[serde(default)]
    pub approved_custom_ciphers: Option<Vec<String>>,
    #[serde(default)]
    pub max_snapshot_age_hours: Option<u32>,
    #[serde(default)]
    pub require_private_only: Option<bool>,
    #[serde(default)]
    pub require_search_node_cmk: Option<bool>,
    #[serde(default)]
    pub min_restore_window_days: Option<u32>,
    #[serde(default)]
    pub min_snapshot_retention_days: Option<u32>,
    #[serde(default)]
    pub require_cross_region_copy: Option<bool>,
    #[serde(default)]
    pub required_alert_event_types: Option<Vec<String>>,
    #[serde(default)]
    pub max_open_alert_age_days: Option<u32>,
    #[serde(default)]
    pub in_scope_projects_or_tags: Option<Vec<String>>,
    #[serde(default)]
    pub max_restore_test_age_days: Option<u32>,
    #[serde(default)]
    pub scope_level: Option<RestoreScopeLevel>,
    #[serde(default)]
    pub require_log_redaction: Option<bool>,
    #[serde(default)]
    pub require_no_table_scan: Option<bool>,
    #[serde(default)]
    pub approved_support_grants: Option<Vec<String>>,
    #[serde(default)]
    pub require_gen_ai_disabled: Option<bool>,
    #[serde(default)]
    pub require_data_explorer_disabled: Option<bool>,
}

impl Parameters {
    /// Returns a normalized copy: lists are trimmed, deduplicated, sorted, and case-folded where
    /// case-insensitive.
    pub(crate) fn normalized(&self) -> Self {
        Self {
            min_org_owners: self.min_org_owners,
            max_org_owners: self.max_org_owners,
            approved_org_owner_usernames: norm_list(
                self.approved_org_owner_usernames.as_ref(),
                CaseFold::Lower,
            ),
            approved_owner_programmatic_ids: norm_list(
                self.approved_owner_programmatic_ids.as_ref(),
                CaseFold::Keep,
            ),
            leaver_grace_days: self.leaver_grace_days,
            check_database_users: self.check_database_users,
            approved_privileged_db_users: norm_list(
                self.approved_privileged_db_users.as_ref(),
                CaseFold::Keep,
            ),
            require_explicit_scopes: self.require_explicit_scopes,
            allowed_email_domains: norm_domains(self.allowed_email_domains.as_ref()),
            approved_external_usernames: norm_list(
                self.approved_external_usernames.as_ref(),
                CaseFold::Lower,
            ),
            max_user_inactivity_days: self.max_user_inactivity_days,
            max_pending_invite_days: self.max_pending_invite_days,
            exempt_usernames: norm_list(self.exempt_usernames.as_ref(), CaseFold::Lower),
            max_secret_validity_hours: self.max_secret_validity_hours,
            max_secret_age_days: self.max_secret_age_days,
            max_unused_secret_days: self.max_unused_secret_days,
            approved_legacy_api_key_ids: norm_list(
                self.approved_legacy_api_key_ids.as_ref(),
                CaseFold::Keep,
            ),
            approved_scram_db_users: norm_list(
                self.approved_scram_db_users.as_ref(),
                CaseFold::Keep,
            ),
            min_cert_days_remaining: self.min_cert_days_remaining,
            max_idle_session_timeout_seconds: self.max_idle_session_timeout_seconds,
            max_absolute_session_timeout_seconds: self.max_absolute_session_timeout_seconds,
            require_restrict_employee_access: self.require_restrict_employee_access,
            lookback_days: self.lookback_days,
            min_allowed_cidr_prefix_length: self.min_allowed_cidr_prefix_length,
            approved_cidr_exceptions: norm_list(
                self.approved_cidr_exceptions.as_ref(),
                CaseFold::Lower,
            ),
            minimum_tls_protocol: self
                .minimum_tls_protocol
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_ascii_uppercase),
            allow_custom_cipher_config: self.allow_custom_cipher_config,
            approved_custom_ciphers: norm_list(
                self.approved_custom_ciphers.as_ref(),
                CaseFold::Keep,
            ),
            max_snapshot_age_hours: self.max_snapshot_age_hours,
            require_private_only: self.require_private_only,
            require_search_node_cmk: self.require_search_node_cmk,
            min_restore_window_days: self.min_restore_window_days,
            min_snapshot_retention_days: self.min_snapshot_retention_days,
            require_cross_region_copy: self.require_cross_region_copy,
            required_alert_event_types: norm_list(
                self.required_alert_event_types.as_ref(),
                CaseFold::Upper,
            ),
            max_open_alert_age_days: self.max_open_alert_age_days,
            in_scope_projects_or_tags: norm_list(
                self.in_scope_projects_or_tags.as_ref(),
                CaseFold::Lower,
            ),
            max_restore_test_age_days: self.max_restore_test_age_days,
            scope_level: self.scope_level,
            require_log_redaction: self.require_log_redaction,
            require_no_table_scan: self.require_no_table_scan,
            approved_support_grants: norm_list(
                self.approved_support_grants.as_ref(),
                CaseFold::Lower,
            ),
            require_gen_ai_disabled: self.require_gen_ai_disabled,
            require_data_explorer_disabled: self.require_data_explorer_disabled,
        }
    }

    /// Validates parameter ranges and consistency when an operator saves configuration.
    ///
    /// Vendor-documented bounds follow the MongoDB Atlas Administration API v2 OpenAPI spec
    /// (<https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2.json>):
    /// - `OrganizationSettings.maxServiceAccountSecretValidityInHours`: `8..=8760`
    /// - `CustomSessionTimeouts.absoluteSessionTimeoutInSeconds`: `3600..=43200`
    /// - `CustomSessionTimeouts.idleSessionTimeoutInSeconds`: `300..=43200` and `<= absolute`
    /// - `DiskBackupSnapshotSchedule20240805.restoreWindowDays`: positive non-zero `int32` (`1..=i32::MAX`)
    /// - `ClusterDescriptionProcessArgs20240805.minimumEnabledTlsProtocol`: `TLS1_2` or `TLS1_3`
    /// - IPv4/IPv6 CIDR prefix length (RFC 4632 / RFC 4291): `0..=128`
    ///
    /// Calendar day/hour offset parameters are bounded by [`max_calendar_offset_days`] /
    /// [`max_calendar_offset_hours`] so `chrono` date arithmetic cannot overflow.
    pub(crate) fn validate(&self) -> Result<(), ErrorCode> {
        let max_days = max_calendar_offset_days();
        let max_hours = max_calendar_offset_hours();

        if let (Some(min), Some(max)) = (self.min_org_owners, self.max_org_owners)
            && min > max
        {
            return Err(ErrorCode::InvalidMinOrgOwners);
        }
        if let Some(days) = self.leaver_grace_days
            && days > max_days
        {
            return Err(ErrorCode::InvalidLeaverGraceDays);
        }
        if let Some(days) = self.max_user_inactivity_days
            && days > max_days
        {
            return Err(ErrorCode::InvalidMaxUserInactivityDays);
        }
        if let Some(days) = self.max_pending_invite_days
            && days > max_days
        {
            return Err(ErrorCode::InvalidMaxPendingInviteDays);
        }
        if let Some(hours) = self.max_secret_validity_hours
            && !(8..=8760).contains(&hours)
        {
            return Err(ErrorCode::InvalidMaxSecretValidityHours);
        }
        if let Some(days) = self.max_secret_age_days
            && days > max_days
        {
            return Err(ErrorCode::InvalidMaxSecretAgeDays);
        }
        if let Some(days) = self.max_unused_secret_days
            && days > max_days
        {
            return Err(ErrorCode::InvalidMaxUnusedSecretDays);
        }
        if let Some(days) = self.min_cert_days_remaining
            && days > max_days
        {
            return Err(ErrorCode::InvalidMinCertDaysRemaining);
        }
        if let Some(abs) = self.max_absolute_session_timeout_seconds
            && !(3_600..=43_200).contains(&abs)
        {
            return Err(ErrorCode::InvalidMaxAbsoluteSessionTimeoutSeconds);
        }
        if let Some(idle) = self.max_idle_session_timeout_seconds {
            let abs_cap = self
                .max_absolute_session_timeout_seconds
                .unwrap_or(catalog::DEFAULT_ABSOLUTE_SESSION_TIMEOUT_SECONDS);
            if !(300..=43_200).contains(&idle) || idle > abs_cap {
                return Err(ErrorCode::InvalidMaxIdleSessionTimeoutSeconds);
            }
        }
        if let Some(days) = self.lookback_days
            && days > max_days
        {
            return Err(ErrorCode::InvalidLookbackDays);
        }
        if let Some(prefix) = self.min_allowed_cidr_prefix_length
            && prefix > 128
        {
            return Err(ErrorCode::InvalidMinAllowedCidrPrefixLength);
        }
        if let Some(tls) = &self.minimum_tls_protocol {
            let trimmed = tls.trim().to_ascii_uppercase();
            if trimmed != "TLS1_2" && trimmed != "TLS1_3" {
                return Err(ErrorCode::InvalidMinimumTlsProtocol);
            }
        }
        if let Some(hours) = self.max_snapshot_age_hours
            && hours > max_hours
        {
            return Err(ErrorCode::InvalidMaxSnapshotAgeHours);
        }
        if let Some(days) = self.min_restore_window_days
            && (days == 0 || days > i32::MAX as u32)
        {
            return Err(ErrorCode::InvalidMinRestoreWindowDays);
        }
        if let Some(days) = self.min_snapshot_retention_days
            && days > max_days
        {
            return Err(ErrorCode::InvalidMinSnapshotRetentionDays);
        }
        if let Some(days) = self.max_open_alert_age_days
            && days > max_days
        {
            return Err(ErrorCode::InvalidMaxOpenAlertAgeDays);
        }
        if let Some(days) = self.max_restore_test_age_days
            && days > max_days
        {
            return Err(ErrorCode::InvalidMaxRestoreTestAgeDays);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum CaseFold {
    Keep,
    Lower,
    Upper,
}

fn norm_list(values: Option<&Vec<String>>, fold: CaseFold) -> Option<Vec<String>> {
    let values = values?;
    let mut out: Vec<String> = values
        .iter()
        .map(|entry| entry.trim())
        .filter(|entry| !entry.is_empty())
        .map(|entry| match fold {
            CaseFold::Keep => entry.to_owned(),
            CaseFold::Lower => entry.to_ascii_lowercase(),
            CaseFold::Upper => entry.to_ascii_uppercase(),
        })
        .collect();
    out.sort();
    out.dedup();
    Some(out)
}

fn norm_domains(values: Option<&Vec<String>>) -> Option<Vec<String>> {
    let values = values?;
    let mut out: Vec<String> = values
        .iter()
        .map(|entry| entry.trim().trim_start_matches('@').to_ascii_lowercase())
        .filter(|entry| !entry.is_empty())
        .collect();
    out.sort();
    out.dedup();
    Some(out)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasSessionTimeouts)]
pub struct SessionTimeouts {
    #[serde(default)]
    pub idle_session_timeout_in_seconds: Option<u32>,
    #[serde(default)]
    pub absolute_session_timeout_in_seconds: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasOrgSettings)]
pub struct OrgSettings {
    #[serde(default)]
    pub multi_factor_auth_required: Option<bool>,
    #[serde(default)]
    pub api_access_list_required: Option<bool>,
    #[serde(default)]
    pub max_service_account_secret_validity_in_hours: Option<u32>,
    #[serde(default)]
    pub restrict_employee_access: Option<bool>,
    #[serde(default)]
    pub security_contact: Option<String>,
    #[serde(default)]
    pub operations_contact: Option<String>,
    #[serde(default, rename = "genAIFeaturesEnabled")]
    pub gen_ai_features_enabled: Option<bool>,
    #[serde(default)]
    pub custom_session_timeouts: Option<SessionTimeouts>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasOrgUser)]
pub struct OrgUser {
    pub id: String,
    pub username: String,
    pub org_membership_status: String,
    #[serde(default)]
    pub org_roles: Vec<String>,
    #[serde(default)]
    pub group_roles: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_auth: Option<DateTime<Utc>>,
    #[serde(default)]
    pub invitation_created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub invitation_expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub inviter_username: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasRoleAssignment)]
pub struct RoleAssignment {
    #[serde(default)]
    pub org_id: Option<String>,
    #[serde(default)]
    pub group_id: Option<String>,
    pub role_name: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasAccessListEntry)]
pub struct AccessListEntry {
    #[serde(default)]
    pub cidr_block: Option<String>,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub aws_security_group: Option<String>,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub created: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_used: Option<DateTime<Utc>>,
    #[serde(default)]
    pub delete_after_date: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasApiKey)]
pub struct ApiKey {
    pub id: String,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub desc: Option<String>,
    #[serde(default)]
    pub atlas_roles: Vec<RoleAssignment>,
    #[serde(default)]
    pub access_list: Vec<AccessListEntry>,
    #[serde(default)]
    pub access_list_error: Option<SourceError>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasServiceAccountSecret)]
pub struct ServiceAccountSecret {
    pub id: String,
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_used_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasServiceAccount)]
pub struct ServiceAccount {
    pub client_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub atlas_roles: Vec<String>,
    #[serde(default)]
    pub secrets: Vec<ServiceAccountSecret>,
    #[serde(default)]
    pub access_list: Vec<AccessListEntry>,
    #[serde(default)]
    pub access_list_error: Option<SourceError>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasActivityEvent)]
pub struct ActivityEvent {
    pub id: String,
    pub created: DateTime<Utc>,
    pub event_type_name: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub api_key_id: Option<String>,
    #[serde(default)]
    pub remote_address: Option<String>,
    #[serde(default)]
    pub group_id: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasResourcePolicy)]
pub struct ResourcePolicy {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub last_updated_date: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasNonCompliantResource)]
pub struct NonCompliantResource {
    pub resource_id: String,
    #[serde(default)]
    pub resource_name: String,
    #[serde(default)]
    pub resource_type: String,
    #[serde(default)]
    pub violated_policy_ids: Vec<String>,
    #[serde(default)]
    pub violated_policy_names: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasGroupUser)]
pub struct GroupUser {
    pub id: String,
    pub username: String,
    #[serde(default)]
    pub org_membership_status: Option<String>,
    #[serde(default)]
    pub atlas_roles: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasDatabaseUserRole)]
pub struct DatabaseUserRole {
    pub role_name: String,
    #[serde(default)]
    pub database_name: String,
    #[serde(default)]
    pub collection_name: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasDatabaseUserScope)]
pub struct DatabaseUserScope {
    pub name: String,
    #[serde(default)]
    pub scope_type: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasDatabaseUser)]
pub struct DatabaseUser {
    pub username: String,
    pub database_name: String,
    #[serde(default)]
    pub x509_type: String,
    #[serde(default)]
    pub aws_iam_type: String,
    #[serde(default)]
    pub ldap_auth_type: String,
    #[serde(default)]
    pub oidc_auth_type: String,
    #[serde(default)]
    pub atlas_roles: Vec<DatabaseUserRole>,
    #[serde(default)]
    pub scopes: Vec<DatabaseUserScope>,
    #[serde(default)]
    pub delete_after_date: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasCustomDbRoleInherited)]
pub struct CustomDbRoleInherited {
    pub role_name: String,
    #[serde(default)]
    pub database_name: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasCustomDbRole)]
pub struct CustomDbRole {
    pub role_name: String,
    #[serde(default)]
    pub inherited_roles: Vec<CustomDbRoleInherited>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasX509Cert)]
pub struct X509Cert {
    pub id: String,
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub not_after: Option<DateTime<Utc>>,
    #[serde(default)]
    pub subject: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasSupportGrant)]
pub struct SupportGrant {
    #[serde(default)]
    pub grant_type: String,
    #[serde(default)]
    pub expiration_time: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasProcessArgs)]
pub struct ProcessArgs {
    #[serde(default)]
    pub minimum_enabled_tls_protocol: Option<String>,
    #[serde(default)]
    pub tls_cipher_config_mode: Option<String>,
    #[serde(default)]
    pub custom_openssl_cipher_config_tls12: Vec<String>,
    #[serde(default)]
    pub custom_openssl_cipher_config_tls13: Vec<String>,
    #[serde(default)]
    pub javascript_enabled: Option<bool>,
    #[serde(default)]
    pub no_table_scan: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasBackupSnapshot)]
pub struct BackupSnapshot {
    pub id: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub finish_time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub frequency_type: Option<String>,
    #[serde(default)]
    pub snapshot_type: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasBackupPolicyItem)]
pub struct BackupPolicyItem {
    #[serde(default)]
    pub frequency_type: String,
    #[serde(default)]
    pub frequency_interval: u32,
    #[serde(default)]
    pub retention_unit: String,
    #[serde(default)]
    pub retention_value: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasBackupPolicy)]
pub struct BackupPolicy {
    #[serde(default)]
    pub policy_items: Vec<BackupPolicyItem>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasBackupCopySetting)]
pub struct BackupCopySetting {
    #[serde(default)]
    pub cloud_provider: String,
    #[serde(default)]
    pub region_name: String,
    #[serde(default)]
    pub should_copy_oplogs: Option<bool>,
    /// Atlas `2024-08-05` replication-spec zone identifier (`DiskBackupCopySetting20240805.zoneId`)
    /// identifying the zone whose snapshots are copied to `regionName`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_id: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasReplicationZone)]
pub struct ClusterReplicationZone {
    /// Atlas `2024-08-05` zone identifier (`ReplicationSpec20240805.zoneId`), when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_id: Option<String>,
    /// Sorted unique unambiguous primary (highest-priority electable) Atlas region names for
    /// this zone's replication spec(s). Empty when omitted or ambiguous.
    #[serde(default)]
    pub primary_region_names: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasBackupSchedule)]
pub struct BackupSchedule {
    #[serde(default)]
    pub restore_window_days: Option<u32>,
    #[serde(default)]
    pub policies: Vec<BackupPolicy>,
    #[serde(default)]
    pub copy_settings: Vec<BackupCopySetting>,
    #[serde(default)]
    pub auto_export_enabled: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasRestoreJob)]
pub struct RestoreJob {
    pub id: String,
    #[serde(default)]
    pub delivery_type: String,
    #[serde(default)]
    pub snapshot_id: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub finished_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub failed: Option<bool>,
    #[serde(default)]
    pub cancelled: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasCluster)]
pub struct Cluster {
    #[serde(default)]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub cluster_type: String,
    #[serde(default)]
    pub paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub create_date: Option<DateTime<Utc>>,
    /// Instance tier size such as `M0`, `M2`, `M5`, `M10`, `M30`, or `INFINITE`.
    #[serde(default)]
    pub tier: String,
    /// Backing or direct cloud provider names (`AWS`, `AZURE`, `GCP`, or `TENANT`).
    #[serde(default)]
    pub provider_names: Vec<String>,
    /// Cloud providers extracted for private networking lookups (`AWS`, `AZURE`, `GCP`).
    #[serde(default)]
    pub cloud_providers: Vec<String>,
    /// Sorted unique Atlas region names hosting this cluster's replication specs (e.g. `US_EAST_1`).
    #[serde(default)]
    pub region_names: Vec<String>,
    /// Sorted unique primary (highest-priority electable) Atlas region names per `replicationSpec`
    /// where default Cloud Backup snapshots originate. Empty when omitted or ambiguous.
    #[serde(default)]
    pub primary_region_names: Vec<String>,
    /// Per-zone primary (highest-priority electable) Atlas region metadata from `replicationSpecs`,
    /// used to verify `requireCrossRegionCopy` per `zoneId` on multi-zone / `GEOSHARDED` clusters.
    /// Empty when omitted or ambiguous.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replication_zones: Vec<ClusterReplicationZone>,
    #[serde(default)]
    pub backup_enabled: Option<bool>,
    #[serde(default)]
    pub pit_enabled: Option<bool>,
    #[serde(default)]
    pub encryption_at_rest_provider: Option<String>,
    #[serde(default)]
    pub effective_database_edition: Option<String>,
    #[serde(default)]
    pub mongo_db_major_version: Option<String>,
    #[serde(default)]
    pub mongo_db_version: Option<String>,
    #[serde(default)]
    pub feature_compatibility_version: Option<String>,
    #[serde(default)]
    pub version_release_system: Option<String>,
    #[serde(default)]
    pub termination_protection_enabled: Option<bool>,
    #[serde(default)]
    pub redact_client_log_data: Option<bool>,
    #[serde(default)]
    pub root_cert_type: Option<String>,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
    #[serde(default)]
    pub employee_access_grant: Option<SupportGrant>,
    #[serde(default)]
    pub process_args: Option<ProcessArgs>,
    #[serde(default)]
    pub process_args_error: Option<SourceError>,
    #[serde(default)]
    pub backup_snapshots: Vec<BackupSnapshot>,
    #[serde(default)]
    pub backup_snapshots_error: Option<SourceError>,
    #[serde(default)]
    pub backup_schedule: Option<BackupSchedule>,
    #[serde(default)]
    pub backup_schedule_error: Option<SourceError>,
    #[serde(default)]
    pub restore_jobs: Vec<RestoreJob>,
    #[serde(default)]
    pub restore_jobs_error: Option<SourceError>,
}

impl Cluster {
    /// True when the cluster runs on a documented Free (`M0`), shared (`M2`/`M5`/`TENANT`), or
    /// `FLEX` tier that does not include M10+ dedicated features.
    ///
    /// Atlas Admin API v2 `TenantHardwareSpec20240805.instanceSize` (`M0`, `M2`, `M5`):
    /// <https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2.json>
    pub(crate) fn is_free_or_shared(&self) -> bool {
        let tier = self.tier.trim().to_ascii_uppercase();
        matches!(tier.as_str(), "M0" | "M2" | "M5" | "FLEX")
            || self.provider_names.iter().any(|provider| {
                let p = provider.trim();
                p.eq_ignore_ascii_case("TENANT") || p.eq_ignore_ascii_case("FLEX")
            })
    }

    /// True when the cluster explicitly declares a documented dedicated M10+ (or R40+ /
    /// Atlas Infinite) tier on a dedicated cloud provider (`AWS`, `AZURE`, or `GCP`).
    ///
    /// Atlas Admin API v2 `AWSHardwareSpec20240805`, `AzureHardwareSpec20240805`, and
    /// `GCPHardwareSpec20240805` (`M10`+, `R40`+, optional `_NVME` / `_GEN_2` suffixes):
    /// <https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2.json>
    pub(crate) fn is_dedicated(&self) -> bool {
        if self.is_free_or_shared() {
            return false;
        }
        if self.is_infinite() {
            return true;
        }
        let provider_ok = self.provider_names.is_empty()
            || self.provider_names.iter().any(|provider| {
                matches!(
                    provider.trim().to_ascii_uppercase().as_str(),
                    "AWS" | "AZURE" | "GCP"
                )
            });
        provider_ok && is_dedicated_instance_size(&self.tier)
    }

    /// True when the cluster tier/provider could not be classified as either Free/shared or
    /// dedicated M10+ (e.g., omitted `replicationSpecs` or an unknown instance size).
    pub(crate) fn is_unknown_tier(&self) -> bool {
        !self.is_free_or_shared() && !self.is_dedicated()
    }

    pub(crate) fn is_infinite(&self) -> bool {
        self.effective_database_edition
            .as_deref()
            .is_some_and(|edition| edition.eq_ignore_ascii_case("INFINITE"))
    }

    pub(crate) fn is_sharded(&self) -> bool {
        let kind = self.cluster_type.trim().to_ascii_uppercase();
        matches!(kind.as_str(), "SHARDED" | "GEOSHARDED")
    }
}

fn is_dedicated_instance_size(raw: &str) -> bool {
    let tier = raw.trim().to_ascii_uppercase();
    if tier.is_empty() {
        return false;
    }
    let mut segments = tier.split('_');
    let Some(base) = segments.next() else {
        return false;
    };
    if !segments.all(|seg| !seg.is_empty() && seg.bytes().all(|byte| byte.is_ascii_alphanumeric()))
    {
        return false;
    }
    if let Some(digits) = base.strip_prefix('M') {
        digits.parse::<u32>().is_ok_and(|size| size >= 10)
    } else if let Some(digits) = base.strip_prefix('R') {
        digits.parse::<u32>().is_ok_and(|size| size >= 40)
    } else {
        false
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasFlexCluster)]
pub struct FlexCluster {
    #[serde(default)]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub create_date: Option<DateTime<Utc>>,
    #[serde(default)]
    pub mongo_db_version: Option<String>,
    #[serde(default)]
    pub version_release_system: Option<String>,
    #[serde(default)]
    pub termination_protection_enabled: Option<bool>,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
    #[serde(default)]
    pub backup_enabled: Option<bool>,
    #[serde(default)]
    pub cloud_provider: Option<String>,
    #[serde(default)]
    pub region_name: Option<String>,
    #[serde(default)]
    pub backup_snapshots: Vec<BackupSnapshot>,
    #[serde(default)]
    pub backup_snapshots_error: Option<SourceError>,
    #[serde(default)]
    pub restore_jobs: Vec<RestoreJob>,
    #[serde(default)]
    pub restore_jobs_error: Option<SourceError>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasAwsKms)]
pub struct AwsKms {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub valid: Option<bool>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub customer_master_key_id: Option<String>,
    #[serde(default)]
    pub require_private_networking: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasAzureKeyVault)]
pub struct AzureKeyVault {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub valid: Option<bool>,
    #[serde(default)]
    pub key_vault_name: Option<String>,
    #[serde(default)]
    pub key_identifier: Option<String>,
    #[serde(default)]
    pub require_private_networking: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasGcpKms)]
pub struct GcpKms {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub valid: Option<bool>,
    #[serde(default)]
    pub key_version_resource_id: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasEncryptionAtRest)]
pub struct EncryptionAtRest {
    #[serde(default)]
    pub aws_kms: Option<AwsKms>,
    #[serde(default)]
    pub azure_key_vault: Option<AzureKeyVault>,
    #[serde(default)]
    pub google_cloud_kms: Option<GcpKms>,
    #[serde(default)]
    pub enabled_for_search_nodes: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasPrivateEndpointService)]
pub struct PrivateEndpointService {
    pub id: String,
    #[serde(default)]
    pub cloud_provider: String,
    #[serde(default)]
    pub region_name: Option<String>,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub interface_endpoints: Vec<String>,
    #[serde(default)]
    pub private_endpoints: Vec<String>,
    #[serde(default)]
    pub service_attachment_names: Vec<String>,
    #[serde(default)]
    pub endpoint_group_names: Vec<String>,
    #[serde(default)]
    pub port_mapping_enabled: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasNetworkPeer)]
pub struct NetworkPeer {
    pub id: String,
    #[serde(default)]
    pub provider_name: String,
    #[serde(default)]
    pub status_name: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub vpc_id: Option<String>,
    #[serde(default)]
    pub vnet_name: Option<String>,
    #[serde(default)]
    pub network_name: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasAlertNotification)]
pub struct AlertNotification {
    #[serde(default)]
    pub type_name: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasAlertConfig)]
pub struct AlertConfig {
    pub id: String,
    pub event_type_name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub notifications: Vec<AlertNotification>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasAlert)]
pub struct Alert {
    pub id: String,
    pub event_type_name: String,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub status: String,
    pub created: DateTime<Utc>,
    #[serde(default)]
    pub updated: Option<DateTime<Utc>>,
    #[serde(default)]
    pub acknowledged_until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub acknowledging_username: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasGroupSettings)]
pub struct GroupSettings {
    #[serde(default)]
    pub is_data_explorer_enabled: Option<bool>,
    #[serde(default)]
    pub is_data_explorer_gen_ai_features_enabled: Option<bool>,
    #[serde(default)]
    pub is_data_explorer_gen_ai_sample_document_passing_enabled: Option<bool>,
    #[serde(default)]
    pub is_atlas_home_page_ai_assistant_enabled: Option<bool>,
    #[serde(default)]
    pub is_cluster_ai_assistant_enabled: Option<bool>,
    #[serde(default)]
    pub is_native_reranking_enabled: Option<bool>,
    #[serde(default)]
    pub is_collect_database_specifics_statistics_enabled: Option<bool>,
    #[serde(default)]
    pub is_performance_advisor_enabled: Option<bool>,
    #[serde(default)]
    pub is_schema_advisor_enabled: Option<bool>,
    #[serde(default)]
    pub is_data_validation_enabled: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasGroupData)]
pub struct GroupData {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub users: Vec<GroupUser>,
    #[serde(default)]
    pub users_error: Option<SourceError>,
    #[serde(default)]
    pub service_accounts: Vec<ServiceAccount>,
    #[serde(default)]
    pub service_accounts_error: Option<SourceError>,
    #[serde(default)]
    pub database_users: Vec<DatabaseUser>,
    #[serde(default)]
    pub database_users_error: Option<SourceError>,
    #[serde(default)]
    pub custom_db_roles: Vec<CustomDbRole>,
    #[serde(default)]
    pub custom_db_roles_error: Option<SourceError>,
    #[serde(default)]
    pub user_certs: BTreeMap<String, Vec<X509Cert>>,
    #[serde(default)]
    pub user_certs_errors: BTreeMap<String, SourceError>,
    #[serde(default)]
    pub ip_access_list: Vec<AccessListEntry>,
    #[serde(default)]
    pub ip_access_list_error: Option<SourceError>,
    #[serde(default)]
    pub events: Vec<ActivityEvent>,
    #[serde(default)]
    pub events_error: Option<SourceError>,
    #[serde(default)]
    pub clusters: Vec<Cluster>,
    #[serde(default)]
    pub clusters_error: Option<SourceError>,
    #[serde(default)]
    pub flex_clusters: Vec<FlexCluster>,
    #[serde(default)]
    pub flex_clusters_error: Option<SourceError>,
    #[serde(default)]
    pub supported_mongodb_versions: Vec<String>,
    #[serde(default)]
    pub supported_mongodb_versions_error: Option<SourceError>,
    #[serde(default)]
    pub private_endpoints: Vec<PrivateEndpointService>,
    #[serde(default)]
    pub private_endpoints_error: Option<SourceError>,
    #[serde(default)]
    pub network_peers: Vec<NetworkPeer>,
    #[serde(default)]
    pub network_peers_error: Option<SourceError>,
    #[serde(default)]
    pub encryption_at_rest: Option<EncryptionAtRest>,
    #[serde(default)]
    pub encryption_at_rest_error: Option<SourceError>,
    #[serde(default)]
    pub alert_configs: Vec<AlertConfig>,
    #[serde(default)]
    pub alert_configs_error: Option<SourceError>,
    #[serde(default)]
    pub open_alerts: Vec<Alert>,
    #[serde(default)]
    pub open_alerts_error: Option<SourceError>,
    #[serde(default)]
    pub settings: Option<GroupSettings>,
    #[serde(default)]
    pub settings_error: Option<SourceError>,
}

/// Complete sanitized snapshot of one collection run. Contains zero secrets, tokens, or masked
/// credentials, and is stored inside [`Receipt`] for deterministic offline replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasInputs)]
pub struct Inputs {
    pub org_id: String,
    pub org_name: String,
    pub observed_at: DateTime<Utc>,
    #[serde(default)]
    pub parameters: Parameters,
    #[serde(default)]
    pub hr_roster: Option<hr_roster::Roster>,
    #[serde(default)]
    pub hr_roster_provider: Option<Provider>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hr_roster_conflicts: Vec<Provider>,
    #[serde(default)]
    pub org_settings: Option<OrgSettings>,
    #[serde(default)]
    pub org_settings_error: Option<SourceError>,
    #[serde(default)]
    pub mfa_events: Vec<ActivityEvent>,
    #[serde(default)]
    pub mfa_events_error: Option<SourceError>,
    #[serde(default)]
    pub org_users: Vec<OrgUser>,
    #[serde(default)]
    pub org_users_error: Option<SourceError>,
    #[serde(default)]
    pub org_api_keys: Vec<ApiKey>,
    #[serde(default)]
    pub org_api_keys_error: Option<SourceError>,
    #[serde(default)]
    pub org_service_accounts: Vec<ServiceAccount>,
    #[serde(default)]
    pub org_service_accounts_error: Option<SourceError>,
    #[serde(default)]
    pub org_security_events: Vec<ActivityEvent>,
    #[serde(default)]
    pub org_security_events_error: Option<SourceError>,
    #[serde(default)]
    pub resource_policies: Vec<ResourcePolicy>,
    #[serde(default)]
    pub resource_policies_error: Option<SourceError>,
    #[serde(default)]
    pub non_compliant_resources: Vec<NonCompliantResource>,
    #[serde(default)]
    pub non_compliant_resources_error: Option<SourceError>,
    #[serde(default)]
    pub groups: Vec<GroupData>,
    #[serde(default)]
    pub groups_error: Option<SourceError>,
}

impl Inputs {
    pub(crate) fn empty(org_id: &str, org_name: &str, observed_at: DateTime<Utc>) -> Self {
        Self {
            org_id: org_id.to_owned(),
            org_name: org_name.to_owned(),
            observed_at,
            parameters: Parameters::default(),
            hr_roster: None,
            hr_roster_provider: None,
            hr_roster_conflicts: Vec::new(),
            org_settings: None,
            org_settings_error: None,
            mfa_events: Vec::new(),
            mfa_events_error: None,
            org_users: Vec::new(),
            org_users_error: None,
            org_api_keys: Vec::new(),
            org_api_keys_error: None,
            org_service_accounts: Vec::new(),
            org_service_accounts_error: None,
            org_security_events: Vec::new(),
            org_security_events_error: None,
            resource_policies: Vec::new(),
            resource_policies_error: None,
            non_compliant_resources: Vec::new(),
            non_compliant_resources_error: None,
            groups: Vec::new(),
            groups_error: None,
        }
    }

    pub(crate) fn with_fatal_error(mut self, error: SourceError) -> Self {
        self.org_settings_error = Some(error);
        self.mfa_events_error = Some(error);
        self.org_users_error = Some(error);
        self.org_api_keys_error = Some(error);
        self.org_service_accounts_error = Some(error);
        self.org_security_events_error = Some(error);
        self.resource_policies_error = Some(error);
        self.non_compliant_resources_error = Some(error);
        self.groups_error = Some(error);
        self
    }

    pub(crate) fn target(&self) -> Target {
        let id = if self.org_id.trim().is_empty() {
            TARGET_DEFAULT.to_owned()
        } else {
            self.org_id.trim().to_owned()
        };
        let name = if self.org_name.trim().is_empty() {
            format!("MongoDB Atlas {id}")
        } else {
            format!("MongoDB Atlas {}", self.org_name.trim())
        };
        Target { id, name }
    }

    pub(crate) fn observed_any(&self) -> bool {
        self.org_settings.is_some()
            || !self.org_users.is_empty()
            || !self.org_api_keys.is_empty()
            || !self.org_service_accounts.is_empty()
            || !self.groups.is_empty()
            || !self.resource_policies.is_empty()
    }
}

/// Standing of one terminated person evaluated by [`catalog::LEAVERS_REMOVED`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeaverStanding {
    NoAccount,
    NotDue,
    ActiveAfterGrace,
    NoEndDate,
    NoWorkEmail,
    Ambiguous,
}

/// Outcome of one MongoDB Atlas compliance rule evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = MongodbAtlasRuleOutcome)]
pub enum RuleOutcome {
    Passed,
    Failed,
    InsufficientEvidence,
    NotApplicable,
}

impl From<Outcome> for RuleOutcome {
    fn from(outcome: Outcome) -> Self {
        match outcome {
            Outcome::Passed => Self::Passed,
            Outcome::Failed => Self::Failed,
            Outcome::InsufficientEvidence => Self::InsufficientEvidence,
            Outcome::NotApplicable => Self::NotApplicable,
        }
    }
}

/// Summary verdict for one rule stored in [`Receipt`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasRuleAssessment)]
pub struct RuleAssessment {
    pub rule_id: String,
    /// Rule version that produced this assessment (e.g. `mongodb-atlas-private-connectivity@2`).
    /// Omitted (`None`) on legacy pre-versioning `@1` receipts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_version: Option<String>,
    pub outcome: RuleOutcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub summary: String,
}

/// Self-contained run receipt that replays offline to the identical assessments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasReceipt)]
pub struct Receipt {
    pub inputs: Inputs,
    pub assessments: Vec<RuleAssessment>,
}

impl Receipt {
    pub(crate) fn new(inputs: Inputs) -> Self {
        let results = evaluate_all(&inputs, inputs.observed_at, inputs.observed_at);
        let assessments = results
            .iter()
            .map(|result| RuleAssessment {
                rule_id: result.collection().rule.id.to_owned(),
                rule_version: Some(result.collection().rule.version.to_owned()),
                outcome: RuleOutcome::from(result.outcome()),
                coverage: result.collection().coverage.state(),
                coverage_reasons: result.collection().coverage.reasons().to_vec(),
                summary: result.description().to_owned(),
            })
            .collect();
        Self {
            inputs,
            assessments,
        }
    }

    /// Deterministically re-evaluates all 25 rules from the recorded inputs with no network or DB,
    /// honoring each assessment's recorded `rule_version` (and replaying pre-versioning `@1`
    /// receipts whose assessments omit `rule_version` under `@1` semantics).
    pub fn replay(&self) -> Self {
        let is_legacy_unversioned = !self.assessments.is_empty()
            && self
                .assessments
                .iter()
                .all(|assessment| assessment.rule_version.is_none());
        let versions = if is_legacy_unversioned {
            EvalVersions::all_v1()
        } else {
            EvalVersions::from_assessments(&self.assessments)
        };
        let results = evaluate_all_with_versions(
            &self.inputs,
            self.inputs.observed_at,
            self.inputs.observed_at,
            versions,
        );
        let assessments = results
            .iter()
            .map(|result| RuleAssessment {
                rule_id: result.collection().rule.id.to_owned(),
                rule_version: if is_legacy_unversioned {
                    None
                } else {
                    Some(result.collection().rule.version.to_owned())
                },
                outcome: RuleOutcome::from(result.outcome()),
                coverage: result.collection().coverage.state(),
                coverage_reasons: result.collection().coverage.reasons().to_vec(),
                summary: result.description().to_owned(),
            })
            .collect();
        Self {
            inputs: self.inputs.clone(),
            assessments,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct EvalVersions {
    org_mfa_v1: bool,
    db_auth_v1: bool,
    org_sessions_v1: bool,
    cloud_backups_v1: bool,
    private_connectivity_v1: bool,
    backup_pitr_v1: bool,
}

impl EvalVersions {
    fn current() -> Self {
        Self {
            org_mfa_v1: false,
            db_auth_v1: false,
            org_sessions_v1: false,
            cloud_backups_v1: false,
            private_connectivity_v1: false,
            backup_pitr_v1: false,
        }
    }

    fn all_v1() -> Self {
        Self {
            org_mfa_v1: true,
            db_auth_v1: true,
            org_sessions_v1: true,
            cloud_backups_v1: true,
            private_connectivity_v1: true,
            backup_pitr_v1: true,
        }
    }

    fn from_assessments(assessments: &[RuleAssessment]) -> Self {
        let is_v1 = |identity: RuleIdentity| {
            assessments.iter().any(|assessment| {
                assessment.rule_id == identity.id
                    && assessment.rule_version.as_deref() == Some(identity.version)
            })
        };
        Self {
            org_mfa_v1: is_v1(catalog::ORG_MFA_REQUIRED_V1),
            db_auth_v1: is_v1(catalog::DATABASE_USERS_AUTH_METHOD_V1),
            org_sessions_v1: is_v1(catalog::ORG_SESSION_TIMEOUTS_AND_SUPPORT_ACCESS_V1),
            cloud_backups_v1: is_v1(catalog::CLOUD_BACKUPS_ENABLED_V1),
            private_connectivity_v1: is_v1(catalog::PRIVATE_CONNECTIVITY_V1),
            backup_pitr_v1: is_v1(catalog::BACKUP_PITR_AND_RETENTION_V1),
        }
    }
}

/// Evaluates all 25 strictly read-only MongoDB Atlas rules from one collection snapshot.
pub(crate) fn evaluate_all(
    inputs: &Inputs,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> Vec<CheckResult> {
    evaluate_all_with_versions(inputs, started_at, finished_at, EvalVersions::current())
}

fn evaluate_all_with_versions(
    inputs: &Inputs,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    versions: EvalVersions,
) -> Vec<CheckResult> {
    let params = inputs.parameters.normalized();
    let started_at = started_at.min(finished_at);
    let ctx = EvalCtx {
        inputs,
        params: &params,
        started_at,
        finished_at,
    };
    let results = vec![
        access_rules::eval_org_mfa_required(&ctx, versions.org_mfa_v1),
        access_rules::eval_org_owners_bounded(&ctx),
        access_rules::eval_leavers_removed(&ctx),
        access_rules::eval_org_api_access_list_required(&ctx),
        access_rules::eval_database_users_least_privilege(&ctx),
        access_rules::eval_org_users_allowed_domains(&ctx),
        access_rules::eval_inactive_users_and_stale_invites(&ctx),
        access_rules::eval_service_account_secret_hygiene(&ctx),
        access_rules::eval_database_users_auth_method(&ctx, versions.db_auth_v1),
        access_rules::eval_org_session_timeouts_and_support_access(&ctx, versions.org_sessions_v1),
        access_rules::eval_control_plane_events(&ctx),
        platform_rules::eval_ip_access_list_no_wildcard(&ctx),
        platform_rules::eval_tls_min_version_and_ciphers(&ctx),
        platform_rules::eval_cloud_backups_enabled(&ctx, versions.cloud_backups_v1),
        platform_rules::eval_supported_mongodb_version(&ctx),
        platform_rules::eval_private_connectivity(&ctx, versions.private_connectivity_v1),
        platform_rules::eval_cmk_encryption_at_rest(&ctx),
        platform_rules::eval_backup_pitr_and_retention(&ctx, versions.backup_pitr_v1),
        platform_rules::eval_resource_policy_compliance(&ctx),
        platform_rules::eval_security_alerts(&ctx),
        platform_rules::eval_cluster_termination_protection(&ctx),
        platform_rules::eval_backup_restore_tested(&ctx),
        platform_rules::eval_cluster_hardening_process_args(&ctx),
        platform_rules::eval_cmk_private_networking(&ctx),
        platform_rules::eval_project_ai_and_data_explorer_settings(&ctx),
    ];
    untested::note(inputs, results)
}

pub(crate) struct EvalCtx<'a> {
    pub(crate) inputs: &'a Inputs,
    pub(crate) params: &'a Parameters,
    pub(crate) started_at: DateTime<Utc>,
    pub(crate) finished_at: DateTime<Utc>,
}

impl EvalCtx<'_> {
    pub(crate) fn collection(
        &self,
        rule: RuleIdentity,
        mut scope: Vec<String>,
        window_from: Option<DateTime<Utc>>,
        coverage: Coverage,
    ) -> Collection {
        let target = self.inputs.target();
        scope.retain(|entry| !entry.trim().is_empty());
        if scope.is_empty() {
            scope.push(target.id.clone());
        }
        let window_from = window_from.map(|from| from.min(self.finished_at));
        Collection {
            rule,
            target,
            run: CollectionRun {
                requested_scope: scope,
                window_from,
                as_of: self.finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at: self.started_at,
                finished_at: self.finished_at,
            },
            coverage,
        }
    }

    pub(crate) fn facts(&self) -> Facts {
        Facts::new(self.finished_at)
    }

    /// Builds a [`CheckResult`] guaranteed to fit within one portable export bundle
    /// (`portable::fits`) for any valid workspace ID. When observations or `requested_scope`
    /// exceed the export cap, keeps pinned summaries and failing rows first, then coverage gaps,
    /// then compliant/informational rows, appending one omitted-count observation (matching
    /// `google_directory::within_export`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn finish(
        &self,
        rule: RuleIdentity,
        scope: Vec<String>,
        window_from: Option<DateTime<Utc>>,
        coverage: Coverage,
        outcome: Outcome,
        facts: Facts,
        description: String,
    ) -> CheckResult {
        self.finish_with_blocking_settings(
            rule,
            scope,
            window_from,
            coverage,
            outcome,
            facts,
            description,
            &[],
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn finish_with_blocking_settings(
        &self,
        rule: RuleIdentity,
        scope: Vec<String>,
        window_from: Option<DateTime<Utc>>,
        coverage: Coverage,
        outcome: Outcome,
        mut facts: Facts,
        description: String,
        blocking_settings: &[&str],
    ) -> CheckResult {
        let mut collection = self.collection(rule, scope, window_from, coverage);
        let resources = facts.take_resources();
        let items = facts.into_items();
        let full_observations: Vec<Observation> =
            items.iter().map(|(_, obs)| obs.clone()).collect();
        let full = CheckResult::new(
            collection.clone(),
            outcome,
            full_observations,
            description.clone(),
        )
        .with_blocking_settings(blocking_settings.iter().copied());
        if portable::fits(EXPORT_BOUND_WORKSPACE, &full) {
            if outcome == Outcome::Failed && collection.coverage.state() == CoverageState::Complete
            {
                return portable::without_unfit_resources(
                    EXPORT_BOUND_WORKSPACE,
                    full.with_failing_resources(resources),
                );
            }
            return full;
        }

        let mut pinned: Vec<Observation> = Vec::new();
        let mut failures: Vec<Observation> = Vec::new();
        let mut gaps: Vec<Observation> = Vec::new();
        let mut infos: Vec<Observation> = Vec::new();
        for (kind, obs) in items {
            match kind {
                FactKind::Pinned => pinned.push(obs),
                FactKind::Failure => failures.push(obs),
                FactKind::Gap => gaps.push(obs),
                FactKind::Info => infos.push(obs),
            }
        }

        // Deduplicate `requested_scope` up front so both the half-budget scope probe and
        // omitted-project counts operate on the exact set `CheckResult::new` keeps.
        collection.run.requested_scope.sort_unstable();
        collection.run.requested_scope.dedup();

        if collection.run.requested_scope.len() > 1 {
            // Collapse `requested_scope` to the org target ID when project IDs alone consume
            // more than half the portable export budget (a 2x synthetic scope no longer fits),
            // leaving room for pinned summaries and failing observations. Synthetic entries are
            // strictly distinct so `CheckResult::new`'s `sort_unstable` + `dedup` cannot collapse
            // them back to 1x scope.
            let mut doubled_scope =
                Vec::with_capacity(collection.run.requested_scope.len().saturating_mul(2));
            for (idx, entry) in collection.run.requested_scope.iter().enumerate() {
                let target_len = serde_json::to_string(entry)
                    .map_or(entry.len(), |encoded| encoded.len().saturating_sub(2));
                doubled_scope.push(scope_probe_entry('a', idx, target_len));
                doubled_scope.push(scope_probe_entry('b', idx, target_len));
            }
            let mut scope_probe_col = collection.clone();
            scope_probe_col.run.requested_scope = doubled_scope;
            let scope_probe = CheckResult::new(
                scope_probe_col,
                outcome,
                pinned.clone(),
                description.clone(),
            )
            .with_blocking_settings(blocking_settings.iter().copied());
            if !portable::fits(EXPORT_BOUND_WORKSPACE, &scope_probe) {
                let omitted_projects = collection.run.requested_scope.len().saturating_sub(1);
                collection.run.requested_scope = vec![self.inputs.target().id];
                pinned.push(Observation {
                    key: "requested-scope-truncated".to_owned(),
                    label: "Requested scope summarized".to_owned(),
                    detail: format!(
                        "{omitted_projects} project ID(s) omitted from requestedScope so that the check record fits in one portable export."
                    ),
                    source: catalog::SOURCE.to_owned(),
                    observed_at: self.finished_at,
                });
            }
        }

        let mut removable: Vec<(FactKind, Observation)> =
            Vec::with_capacity(failures.len() + gaps.len() + infos.len());
        for obs in failures {
            removable.push((FactKind::Failure, obs));
        }
        for obs in gaps {
            removable.push((FactKind::Gap, obs));
        }
        for obs in infos {
            removable.push((FactKind::Info, obs));
        }

        let build = |col: &Collection, pinned_obs: &[Observation], kept: usize| -> CheckResult {
            let mut obs = Vec::with_capacity(pinned_obs.len() + kept + 1);
            obs.extend(pinned_obs.iter().cloned());
            obs.extend(removable[..kept].iter().map(|(_, item)| item.clone()));
            let omitted = &removable[kept..];
            if !omitted.is_empty() {
                let omitted_failures = omitted
                    .iter()
                    .filter(|(kind, _)| *kind == FactKind::Failure)
                    .count();
                let omitted_gaps = omitted
                    .iter()
                    .filter(|(kind, _)| *kind == FactKind::Gap)
                    .count();
                let omitted_info = omitted
                    .iter()
                    .filter(|(kind, _)| *kind == FactKind::Info)
                    .count();
                let mut parts = Vec::new();
                if omitted_failures > 0 {
                    parts.push(format!("{omitted_failures} failing"));
                }
                if omitted_gaps > 0 {
                    parts.push(format!("{omitted_gaps} coverage gap"));
                }
                if omitted_info > 0 {
                    parts.push(format!("{omitted_info} informational"));
                }
                obs.push(Observation {
                    key: "observations-omitted".to_owned(),
                    label: "Observations omitted for portable export".to_owned(),
                    detail: format!(
                        "{} additional observation(s) ({}) not listed here so that the check record fits in one portable export.",
                        omitted.len(),
                        parts.join(", ")
                    ),
                    source: catalog::SOURCE.to_owned(),
                    observed_at: self.finished_at,
                });
            }
            if obs.is_empty() {
                obs.push(Observation {
                    key: "summary".to_owned(),
                    label: "Summary".to_owned(),
                    detail: "Evaluation completed.".to_owned(),
                    source: catalog::SOURCE.to_owned(),
                    observed_at: self.finished_at,
                });
            }
            CheckResult::new(col.clone(), outcome, obs, description.clone())
                .with_blocking_settings(blocking_settings.iter().copied())
        };

        let fit_removable = |col: &Collection, pinned_obs: &[Observation]| -> Option<CheckResult> {
            let all_candidate = build(col, pinned_obs, removable.len());
            if portable::fits(EXPORT_BOUND_WORKSPACE, &all_candidate) {
                return Some(all_candidate);
            }
            if !portable::fits(EXPORT_BOUND_WORKSPACE, &build(col, pinned_obs, 0)) {
                return None;
            }
            let (mut fitting, mut over) = (0usize, removable.len());
            while over - fitting > 1 {
                let middle = fitting + (over - fitting) / 2;
                if portable::fits(EXPORT_BOUND_WORKSPACE, &build(col, pinned_obs, middle)) {
                    fitting = middle;
                } else {
                    over = middle;
                }
            }
            Some(build(col, pinned_obs, fitting))
        };

        if let Some(fitted) = fit_removable(&collection, &pinned) {
            return fitted;
        }

        // Collapse scope if not yet collapsed and re-run binary search over `removable` so
        // failing observations are retained before dropping pinned rows.
        if collection.run.requested_scope.len() > 1 {
            let omitted_projects = collection.run.requested_scope.len().saturating_sub(1);
            collection.run.requested_scope = vec![self.inputs.target().id];
            pinned.push(Observation {
                key: "requested-scope-truncated".to_owned(),
                label: "Requested scope summarized".to_owned(),
                detail: format!(
                    "{omitted_projects} project ID(s) omitted from requestedScope so that the check record fits in one portable export."
                ),
                source: catalog::SOURCE.to_owned(),
                observed_at: self.finished_at,
            });
            if let Some(fitted) = fit_removable(&collection, &pinned) {
                return fitted;
            }
        }

        let total_omitted = pinned.len().saturating_add(removable.len());
        CheckResult::new(
            collection,
            outcome,
            vec![Observation {
                key: "observations-omitted".to_owned(),
                label: "Observations omitted for portable export".to_owned(),
                detail: format!(
                    "{total_omitted} observation(s) omitted so that the check record fits in one portable export."
                ),
                source: catalog::SOURCE.to_owned(),
                observed_at: self.finished_at,
            }],
            description,
        )
        .with_blocking_settings(blocking_settings.iter().copied())
    }
}

fn scope_probe_entry(prefix: char, idx: usize, target_len: usize) -> String {
    let mut entry = format!("{prefix}{idx:x}");
    if entry.len() < target_len {
        entry.reserve(target_len - entry.len());
        while entry.len() < target_len {
            entry.push('_');
        }
    }
    entry
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FactKind {
    Pinned,
    Failure,
    Gap,
    Info,
}

/// Use Atlas identifiers verbatim, never the lossy observation slug. Only the final
/// component can contain a slash (e.g. a CIDR or database username).
fn resource(kind: &str, parts: &[&str], name: &str) -> Option<FailingResource> {
    let valid = |s: &str| {
        !s.is_empty()
            && s.trim() == s
            && !s.chars().any(char::is_control)
            && s.chars().count() <= 256
    };
    let (_, parents) = parts.split_last()?;
    if !valid(name)
        || !parts.iter().all(|part| valid(part))
        || parents.iter().any(|part| part.contains('/'))
    {
        return None;
    }
    Some(FailingResource::new(
        format!("{kind}/{}", parts.join("/")),
        name,
    ))
}

fn database_user(group_id: &str, user: &DatabaseUser) -> Option<FailingResource> {
    resource(
        "database-user",
        &[group_id, &user.database_name, &user.username],
        &format!("{} ({} / {})", user.username, group_id, user.database_name),
    )
}

impl AccessListEntry {
    fn resource(&self, kind: &str, owner: &str) -> Option<FailingResource> {
        if let Some(cidr) = &self.cidr_block {
            return access_entry(kind, owner, cidr);
        }
        let value = if let Some(address) = &self.ip_address {
            address.parse::<std::net::IpAddr>().ok()?;
            address
        } else {
            let group = self.aws_security_group.as_deref()?;
            if !group.starts_with("sg-") || group.contains('/') {
                return None;
            }
            group
        };
        resource(kind, &[owner, value], &format!("{value} ({owner})"))
    }
}

fn access_entry(kind: &str, owner: &str, cidr: &str) -> Option<FailingResource> {
    let (address, prefix) = cidr.split_once('/')?;
    let ip = address.parse::<std::net::IpAddr>().ok()?;
    if prefix.parse::<u8>().ok()? > if ip.is_ipv4() { 32 } else { 128 } {
        return None;
    }
    resource(kind, &[owner, cidr], &format!("{cidr} ({owner})"))
}

/// Builder guaranteeing non-empty, uniquely keyed observations with `observed_at <= finished_at`.
pub(crate) struct Facts {
    finished_at: DateTime<Utc>,
    // None is sticky: one unnamed failure or gap rules out a resource exception.
    resources: Option<BTreeMap<String, String>>,
    keys: BTreeSet<String>,
    items: Vec<(FactKind, Observation)>,
}

impl Facts {
    fn new(finished_at: DateTime<Utc>) -> Self {
        Self {
            finished_at,
            resources: Some(BTreeMap::new()),
            keys: BTreeSet::new(),
            items: Vec::new(),
        }
    }

    pub(crate) fn push_pinned(
        &mut self,
        key: impl Into<String>,
        label: impl Into<String>,
        detail: impl Into<String>,
        source: impl Into<String>,
    ) {
        self.push_kind_at(
            FactKind::Pinned,
            key,
            label,
            detail,
            source,
            self.finished_at,
        );
    }

    fn record_resource(&mut self, resource: Option<FailingResource>) {
        if let (Some(entries), Some(resource)) = (&mut self.resources, resource) {
            let previous = entries.insert(resource.id, resource.name.clone());
            if entries.len() <= FAILING_RESOURCES_MAX
                && previous.is_none_or(|old| old == resource.name)
            {
                return;
            }
        }
        self.resources = None;
    }

    fn take_resources(&mut self) -> Option<Vec<FailingResource>> {
        let entries = self.resources.take()?;
        // The picker shows only the name. Cluster names can repeat across projects.
        let mut seen = BTreeSet::new();
        let mut repeated = BTreeSet::new();
        for name in entries.values() {
            if !seen.insert(name) {
                repeated.insert(name.clone());
            }
        }
        Some(
            entries
                .into_iter()
                .map(|(id, mut name)| {
                    if repeated.contains(&name) {
                        name = format!("{name} ({id})");
                    }
                    FailingResource::new(id, name)
                })
                .collect(),
        )
    }

    pub(crate) fn push_failure(
        &mut self,
        resource: Option<FailingResource>,
        key: impl Into<String>,
        label: impl Into<String>,
        detail: impl Into<String>,
        source: impl Into<String>,
    ) {
        self.record_resource(resource);
        self.push_kind_at(
            FactKind::Failure,
            key,
            label,
            detail,
            source,
            self.finished_at,
        );
    }

    pub(crate) fn push_failure_at(
        &mut self,
        resource: Option<FailingResource>,
        key: impl Into<String>,
        label: impl Into<String>,
        detail: impl Into<String>,
        source: impl Into<String>,
        observed_at: DateTime<Utc>,
    ) {
        self.record_resource(resource);
        self.push_kind_at(FactKind::Failure, key, label, detail, source, observed_at);
    }

    pub(crate) fn push_gap(
        &mut self,
        key: impl Into<String>,
        label: impl Into<String>,
        detail: impl Into<String>,
        source: impl Into<String>,
    ) {
        self.resources = None;
        self.push_kind_at(FactKind::Gap, key, label, detail, source, self.finished_at);
    }

    pub(crate) fn push(
        &mut self,
        key: impl Into<String>,
        label: impl Into<String>,
        detail: impl Into<String>,
        source: impl Into<String>,
    ) {
        self.push_kind_at(FactKind::Info, key, label, detail, source, self.finished_at);
    }

    pub(crate) fn push_at(
        &mut self,
        key: impl Into<String>,
        label: impl Into<String>,
        detail: impl Into<String>,
        source: impl Into<String>,
        observed_at: DateTime<Utc>,
    ) {
        self.push_kind_at(FactKind::Info, key, label, detail, source, observed_at);
    }

    fn push_kind_at(
        &mut self,
        kind: FactKind,
        key: impl Into<String>,
        label: impl Into<String>,
        detail: impl Into<String>,
        source: impl Into<String>,
        observed_at: DateTime<Utc>,
    ) {
        let raw_key = key.into();
        let base_key = if raw_key.trim().is_empty() {
            "observation".to_owned()
        } else {
            raw_key
        };
        let unique_key = if self.keys.insert(base_key.clone()) {
            base_key
        } else {
            let mut suffix = 2usize;
            loop {
                let candidate = format!("{base_key}-{suffix}");
                if self.keys.insert(candidate.clone()) {
                    break candidate;
                }
                suffix = suffix.saturating_add(1);
            }
        };
        let label = non_empty(label.into(), "Observation");
        let detail = non_empty(detail.into(), "Observed during MongoDB Atlas collection.");
        let source = non_empty(source.into(), catalog::SOURCE);
        self.items.push((
            kind,
            Observation {
                key: unique_key,
                label,
                detail,
                source,
                observed_at: observed_at.min(self.finished_at),
            },
        ));
    }

    fn into_items(mut self) -> Vec<(FactKind, Observation)> {
        if self.items.is_empty() {
            self.push_pinned(
                "summary",
                "Summary",
                "Evaluation completed with no additional observations.",
                catalog::SOURCE,
            );
        }
        self.items
    }
}

fn non_empty(value: String, fallback: &str) -> String {
    if value.trim().is_empty() {
        fallback.to_owned()
    } else {
        value
    }
}

/// Parses a CIDR prefix length from strings like `0.0.0.0/0`, `10.0.0.0/24`, or `::/0`.
pub(crate) fn cidr_prefix_length(cidr: &str) -> Option<u8> {
    let (_, prefix) = cidr.trim().rsplit_once('/')?;
    prefix.trim().parse::<u8>().ok()
}

pub(crate) fn is_wildcard_cidr(cidr: &str) -> bool {
    cidr_prefix_length(cidr) == Some(0)
}

/// Parses a MongoDB version string such as `"7.0.11"` or `"8.0"` into `(major, minor, patch)`.
pub(crate) fn parse_mongo_version(version: &str) -> Option<(u32, u32, u32)> {
    let trimmed = version.trim();
    if trimmed.is_empty() {
        return None;
    }
    let clean = trimmed.split(['-', '+']).next().unwrap_or(trimmed);
    let mut parts = clean.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    Some((major, minor, patch))
}

/// Extracts `"<major>.<minor>"` from a full or major version string.
pub(crate) fn major_minor_version(version: &str) -> Option<String> {
    let (major, minor, _) = parse_mongo_version(version)?;
    Some(format!("{major}.{minor}"))
}

pub(crate) fn slug(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' {
            out.push(byte.to_ascii_lowercase() as char);
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "item".to_owned()
    } else {
        trimmed.to_owned()
    }
}
