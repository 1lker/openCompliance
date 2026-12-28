//! Pure evaluation of all 32 automated DigitalOcean posture checks.
//!
//! Every rule is a deterministic function of [`Inputs`], producing both a [`Receipt`] for offline
//! replay and a contract [`CheckResult`] whose outcome always obeys coverage settlement. Paid-plan
//! and invite-only features report [`Outcome::InsufficientEvidence`] with
//! [`CoverageReason::OutOfLicence`] — never [`Outcome::Failed`].

mod catalog;
mod eval;
mod eval_platform;
mod eval_security;

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

pub(crate) use self::catalog::{
    APP_PLATFORM_SECRETS_ENCRYPTED, APP_PLATFORM_TLS_AND_THREAT_CONTROL, CDN_CUSTOM_DOMAIN_TLS,
    CERTIFICATES_VALID_AND_NOT_EXPIRING, CSPM_RECENT_SCAN_COMPLETED, DATABASE_TLS_ENFORCED,
    DATABASE_TRUSTED_SOURCES_RESTRICTED, DOKS_HA_AND_SURGE_UPGRADE, DROPLETS_HAVE_FIREWALL,
    FIREWALL_NO_OPEN_ADMIN_PORTS, FIREWALL_NO_OPEN_SENSITIVE_PORTS, LB_HTTPS_AND_REDIRECT,
    LB_STRONG_TLS_CIPHER_POLICY, MICROVM_TOKENS_EXPIRE, PERMS_APPS, PERMS_CDN_TLS,
    PERMS_CERTIFICATES, PERMS_DATABASE, PERMS_DATABASE_HA, PERMS_DOKS, PERMS_DOKS_HA,
    PERMS_DOKS_NET, PERMS_DROPLET_BACKUPS, PERMS_DROPLET_FIREWALL, PERMS_FIREWALL,
    PERMS_LOAD_BALANCER, PERMS_LOG_EXPORT, PERMS_MICROVM, PERMS_MONITORING_ALERTS, PERMS_SECURITY,
    PERMS_SPACES_KEYS, PERMS_SSH_KEYS, PERMS_VOLUME_SNAPSHOTS, PERMS_VPC_ISOLATION, SCOPE_PURPOSES,
    SECRETS_MANAGER_ROTATION_HYGIENE, SPACES_KEYS_LEAST_PRIVILEGE, SPACES_KEYS_ROTATED,
    SSH_KEYS_APPROVED_INVENTORY, SSH_KEYS_STRONG_ALGORITHMS, VOLUME_SNAPSHOTS_RECENT,
    VPC_CUSTOM_ISOLATION,
};
pub use self::catalog::{CATALOG, RULES, V1_RULES};
#[cfg(test)]
pub(crate) use self::catalog::{
    CSPM_NO_CRITICAL_HIGH_FINDINGS, DATABASE_BACKUPS_PRESENT, DATABASE_SUPPORTED_VERSION,
};
use crate::{
    ErrorCode, address_ranges,
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FAILING_RESOURCES_MAX, FailingResource, Observation, Outcome, RuleIdentity, Target,
        health::{HealthChange, HealthState},
        portable,
    },
};

pub(crate) const COLLECTOR_VERSION: &str = "digitalocean-collector@1";
pub const TARGET_DEFAULT: &str = "digitalocean";

/// IANA/DigitalOcean SSH port (22) and RDP port (3389) checked by Cloud Firewall admin-port rules.
/// Source: https://docs.digitalocean.com/products/networking/firewalls/how-to/configure-rules/
pub(crate) const SSH_PORT: u16 = 22;
/// The ports browsers use for `http://` and `https://` addresses.
pub(crate) const HTTP_PORT: u16 = 80;
pub(crate) const HTTPS_PORT: u16 = 443;
pub(crate) const RDP_PORT: u16 = 3389;

/// DigitalOcean auto-applied tag on ephemeral DOKS worker Droplets.
/// Source: https://docs.digitalocean.com/products/kubernetes/details/features/
pub(crate) const DOKS_WORKER_TAG: &str = "k8s-worker";

/// DigitalOcean REST API v2 maximum `per_page` value (default 20, max 200).
/// Source: https://docs.digitalocean.com/reference/api/reference/public-apis/
pub(crate) const MAX_PER_PAGE: u16 = 200;

/// OpenSSH RSA maximum modulus size (`OPENSSL_RSA_MAX_MODULUS_BITS = 16384`).
/// Source: https://man.openbsd.org/ssh-keygen.1
const MAX_RSA_KEY_BITS: u32 = 16_384;

/// DigitalOcean account/CSPM plan tier as recorded on the connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DigitaloceanPlan)]
pub enum Plan {
    #[default]
    Standard,
    CspmBasic,
    Unknown,
}

impl Plan {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::CspmBasic => "cspm_basic",
            Self::Unknown => "unknown",
        }
    }

    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "standard" => Some(Self::Standard),
            "cspm_basic" => Some(Self::CspmBasic),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Why reading one DigitalOcean API surface did not complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DigitaloceanSourceError)]
pub enum SourceError {
    /// HTTP 401: the PAT is invalid, expired, or revoked (never a missing scope).
    Authentication,
    /// HTTP 403: the PAT lacks one or more required custom read-only scopes.
    PermissionDenied,
    /// HTTP 402 or plan/trial/invite-only entitlement gate.
    PlanNotIncluded,
    /// HTTP 429: global or endpoint-specific rate limit exceeded.
    RateLimited,
    /// Listing stopped before the last page, encountered a cycle, or fell short of `meta.total`.
    PaginationGap,
    /// HTTP 5xx, network timeout, or connection refusal.
    Unavailable,
    /// Malformed or unexpected JSON body.
    InvalidResponse,
    /// Optional/preview endpoint returned HTTP 404 on this account.
    NotSupported,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
    /// DigitalOcean answered, but left out the part the check reads.
    NotStated,
}

impl SourceError {
    /// The error to report when two reads ended early: a read that failed wins over an answer that
    /// only left a fact out.
    pub(crate) fn real_failure_first(first: Option<Self>, second: Option<Self>) -> Option<Self> {
        [first, second]
            .into_iter()
            .flatten()
            .find(|error| *error != Self::NotStated)
            .or(first)
            .or(second)
    }

    pub(crate) fn coverage_reason(self) -> CoverageReason {
        match self {
            Self::Authentication | Self::PermissionDenied => CoverageReason::MissingPermission,
            Self::PlanNotIncluded | Self::NotSupported => CoverageReason::OutOfLicence,
            Self::RateLimited => CoverageReason::RateLimit,
            Self::PaginationGap => CoverageReason::PaginationGap,
            Self::Unavailable | Self::InvalidResponse | Self::ResponseTooLarge => {
                CoverageReason::SourceUnavailable
            }
            Self::NotStated => CoverageReason::NotStated,
        }
    }

    pub(crate) fn describe(self, required_scopes: &[&str]) -> String {
        match self {
            Self::Authentication => {
                "DigitalOcean returned HTTP 401 Unauthorized: the Personal Access Token was refused or expired."
                    .to_owned()
            }
            Self::PermissionDenied => format!(
                "DigitalOcean returned HTTP 403 Forbidden: grant custom read-only scope(s) [{}].",
                required_scopes.join(", ")
            ),
            Self::PlanNotIncluded => {
                "Feature is gated by a paid DigitalOcean plan, free-trial restriction, or invite-only entitlement."
                    .to_owned()
            }
            Self::RateLimited => {
                "DigitalOcean returned HTTP 429 Too Many Requests before the read finished."
                    .to_owned()
            }
            Self::PaginationGap => {
                "DigitalOcean listing did not finish all pages cleanly (pagination gap)."
                    .to_owned()
            }
            Self::Unavailable => {
                "DigitalOcean API was unavailable or timed out while reading this resource."
                    .to_owned()
            }
            Self::InvalidResponse => {
                "DigitalOcean API returned a response body the connector could not parse."
                    .to_owned()
            }
            Self::NotSupported => {
                "This optional DigitalOcean endpoint is not live on the connected account."
                    .to_owned()
            }
            Self::ResponseTooLarge => format!(
                "DigitalOcean API returned a response, but {}.",
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
            ),
            Self::NotStated => {
                "DigitalOcean answered, but its response left out the list this check reads."
                    .to_owned()
            }
        }
    }
}

/// Serializable rule outcome matching [`Outcome`], prefixed for OpenAPI schemas.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DigitaloceanOutcome)]
pub enum RuleOutcome {
    Passed,
    Failed,
    InsufficientEvidence,
    NotApplicable,
}

impl RuleOutcome {
    pub(crate) fn from_contract(outcome: Outcome) -> Self {
        match outcome {
            Outcome::Passed => Self::Passed,
            Outcome::Failed => Self::Failed,
            Outcome::InsufficientEvidence => Self::InsufficientEvidence,
            Outcome::NotApplicable => Self::NotApplicable,
        }
    }
}

/// Operator-configured parameters for DigitalOcean checks.
///
/// Every org-specific threshold or allowlist is optional (`None` when unset) with NO invented
/// numeric defaults. Rules requiring an unset parameter return `InsufficientEvidence`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanParameters)]
pub struct Parameters {
    #[serde(default)]
    pub approved_full_access_key_names: Option<Vec<String>>,
    #[serde(default)]
    pub max_spaces_key_age_days: Option<u32>,
    #[serde(default)]
    pub min_rsa_key_bits: Option<u32>,
    #[serde(default)]
    pub approved_ssh_key_fingerprints: Option<Vec<String>>,
    #[serde(default)]
    pub in_scope_regions: Option<Vec<String>>,
    #[serde(default)]
    pub min_log_retention_days: Option<u32>,
    #[serde(default)]
    pub max_microvm_token_lifetime_days: Option<u32>,
    #[serde(default)]
    pub exempt_firewall_ids: Option<Vec<String>>,
    #[serde(default)]
    pub sensitive_ports: Option<Vec<u16>>,
    #[serde(default)]
    pub exempt_droplet_ids: Option<Vec<u64>>,
    #[serde(default)]
    pub exempt_droplet_tags: Option<Vec<String>>,
    #[serde(default)]
    pub production_tags: Option<Vec<String>>,
    #[serde(default)]
    pub exempt_load_balancer_ids: Option<Vec<String>>,
    #[serde(default)]
    pub eol_warning_days: Option<u32>,
    #[serde(default)]
    pub max_backup_age_hours: Option<u32>,
    #[serde(default)]
    pub production_database_cluster_ids: Option<Vec<String>>,
    #[serde(default)]
    pub production_project_ids: Option<Vec<String>>,
    #[serde(default)]
    pub production_doks_cluster_ids: Option<Vec<String>>,
    #[serde(default)]
    pub require_isolated_workers: Option<bool>,
    #[serde(default)]
    pub min_certificate_validity_days: Option<u32>,
    #[serde(default)]
    pub require_enhanced_threat_control: Option<bool>,
    #[serde(default)]
    pub exempt_certificate_ids: Option<Vec<String>>,
    #[serde(default)]
    pub max_droplet_backup_age_days: Option<u32>,
    #[serde(default)]
    pub max_volume_snapshot_age_days: Option<u32>,
    #[serde(default)]
    pub exempt_volume_ids: Option<Vec<String>>,
    #[serde(default)]
    pub exempt_volume_tags: Option<Vec<String>>,
    #[serde(default)]
    pub required_alert_types: Option<Vec<String>>,
    #[serde(default)]
    pub exempt_resource_ids: Option<Vec<String>>,
    #[serde(default)]
    pub secret_key_patterns: Option<Vec<String>>,
    #[serde(default)]
    pub exempt_env_keys: Option<Vec<String>>,
    #[serde(default)]
    pub max_secret_age_days: Option<u32>,
    #[serde(default)]
    pub exempt_secret_names: Option<Vec<String>>,
    #[serde(default)]
    pub max_scan_age_days: Option<u32>,
    #[serde(default)]
    pub require_basic_workload_coverage: Option<bool>,
    #[serde(default)]
    pub max_finding_age_days: Option<u32>,
}

fn normalize_strings(values: Option<Vec<String>>, lowercase: bool) -> Option<Vec<String>> {
    values.map(|list| {
        let set: BTreeSet<String> = list
            .into_iter()
            .map(|item| {
                let trimmed = item.trim();
                if lowercase {
                    trimmed.to_ascii_lowercase()
                } else {
                    trimmed.to_owned()
                }
            })
            .filter(|item| !item.is_empty())
            .collect();
        set.into_iter().collect()
    })
}

fn normalize_u16(values: Option<Vec<u16>>) -> Option<Vec<u16>> {
    values.map(|list| {
        let set: BTreeSet<u16> = list.into_iter().filter(|&p| p > 0).collect();
        set.into_iter().collect()
    })
}

fn normalize_u64(values: Option<Vec<u64>>) -> Option<Vec<u64>> {
    values.map(|list| {
        let set: BTreeSet<u64> = list.into_iter().collect();
        set.into_iter().collect()
    })
}

/// Exact representable `chrono::DateTime<Utc>` day-span check (no arbitrary cap).
fn valid_day_span(days: u32, now: DateTime<Utc>) -> bool {
    checked_days(now, days).is_some()
}

/// Exact representable `chrono::DateTime<Utc>` hour-span check (no arbitrary cap).
fn valid_hour_span(hours: u32, now: DateTime<Utc>) -> bool {
    checked_hours(now, hours).is_some()
}

/// Checked `observed_at + days`, returning `None` if `days` overflows `chrono::TimeDelta` or
/// `DateTime<Utc>`.
pub(crate) fn checked_future_cutoff(
    observed_at: DateTime<Utc>,
    days: u32,
) -> Option<DateTime<Utc>> {
    let delta = checked_days(observed_at, days)?;
    observed_at.checked_add_signed(delta)
}

/// Checked `TimeDelta::try_days(i64::from(days))` verified to fit inside representable
/// `chrono::DateTime<Utc>` bounds relative to `observed_at` (matching `Parameters::validate`).
pub(crate) fn checked_days(observed_at: DateTime<Utc>, days: u32) -> Option<TimeDelta> {
    let delta = TimeDelta::try_days(i64::from(days))?;
    observed_at.checked_sub_signed(delta)?;
    observed_at.checked_add_signed(delta)?;
    Some(delta)
}

/// Checked `TimeDelta::try_hours(i64::from(hours))` verified to fit inside representable
/// `chrono::DateTime<Utc>` bounds relative to `observed_at` (matching `Parameters::validate`).
pub(crate) fn checked_hours(observed_at: DateTime<Utc>, hours: u32) -> Option<TimeDelta> {
    let delta = TimeDelta::try_hours(i64::from(hours))?;
    observed_at.checked_sub_signed(delta)?;
    observed_at.checked_add_signed(delta)?;
    Some(delta)
}

impl Parameters {
    /// Validates every numeric parameter against exact computable bounds (no arbitrary caps
    /// beyond safe `chrono::DateTime<Utc>` arithmetic and OpenSSH's documented RSA modulus bound).
    /// Returns the error code naming the offending parameter on failure.
    pub(crate) fn validate(&self, now: DateTime<Utc>) -> Result<(), ErrorCode> {
        if let Some(days) = self.max_spaces_key_age_days
            && !valid_day_span(days, now)
        {
            return Err(ErrorCode::InvalidMaxSpacesKeyAgeDays);
        }
        if let Some(bits) = self.min_rsa_key_bits
            && !(1..=MAX_RSA_KEY_BITS).contains(&bits)
        {
            return Err(ErrorCode::InvalidMinRsaKeyBits);
        }
        if let Some(days) = self.min_log_retention_days
            && !valid_day_span(days, now)
        {
            return Err(ErrorCode::InvalidMinLogRetentionDays);
        }
        if let Some(days) = self.max_microvm_token_lifetime_days
            && !valid_day_span(days, now)
        {
            return Err(ErrorCode::InvalidMaxMicrovmTokenLifetimeDays);
        }
        if let Some(days) = self.eol_warning_days
            && !valid_day_span(days, now)
        {
            return Err(ErrorCode::InvalidEolWarningDays);
        }
        if let Some(hours) = self.max_backup_age_hours
            && !valid_hour_span(hours, now)
        {
            return Err(ErrorCode::InvalidMaxBackupAgeHours);
        }
        if let Some(days) = self.min_certificate_validity_days
            && !valid_day_span(days, now)
        {
            return Err(ErrorCode::InvalidMinCertificateValidityDays);
        }
        if let Some(days) = self.max_droplet_backup_age_days
            && !valid_day_span(days, now)
        {
            return Err(ErrorCode::InvalidMaxDropletBackupAgeDays);
        }
        if let Some(days) = self.max_volume_snapshot_age_days
            && !valid_day_span(days, now)
        {
            return Err(ErrorCode::InvalidMaxVolumeSnapshotAgeDays);
        }
        if let Some(days) = self.max_secret_age_days
            && !valid_day_span(days, now)
        {
            return Err(ErrorCode::InvalidMaxSecretAgeDays);
        }
        if let Some(days) = self.max_scan_age_days
            && !valid_day_span(days, now)
        {
            return Err(ErrorCode::InvalidMaxScanAgeDays);
        }
        if let Some(days) = self.max_finding_age_days
            && !valid_day_span(days, now)
        {
            return Err(ErrorCode::InvalidMaxFindingAgeDays);
        }
        Ok(())
    }

    /// Returns a normalized copy: trimmed, deduplicated, sorted, and lowercased for
    /// case-insensitive identifiers.
    pub(crate) fn normalized(self) -> Self {
        Self {
            approved_full_access_key_names: normalize_strings(
                self.approved_full_access_key_names,
                false,
            ),
            max_spaces_key_age_days: self.max_spaces_key_age_days,
            min_rsa_key_bits: self.min_rsa_key_bits,
            approved_ssh_key_fingerprints: normalize_strings(
                self.approved_ssh_key_fingerprints,
                true,
            ),
            in_scope_regions: normalize_strings(self.in_scope_regions, true),
            min_log_retention_days: self.min_log_retention_days,
            max_microvm_token_lifetime_days: self.max_microvm_token_lifetime_days,
            exempt_firewall_ids: normalize_strings(self.exempt_firewall_ids, true),
            sensitive_ports: normalize_u16(self.sensitive_ports),
            exempt_droplet_ids: normalize_u64(self.exempt_droplet_ids),
            exempt_droplet_tags: normalize_strings(self.exempt_droplet_tags, true),
            production_tags: normalize_strings(self.production_tags, true),
            exempt_load_balancer_ids: normalize_strings(self.exempt_load_balancer_ids, true),
            eol_warning_days: self.eol_warning_days,
            max_backup_age_hours: self.max_backup_age_hours,
            production_database_cluster_ids: normalize_strings(
                self.production_database_cluster_ids,
                true,
            ),
            production_project_ids: normalize_strings(self.production_project_ids, true),
            production_doks_cluster_ids: normalize_strings(self.production_doks_cluster_ids, true),
            require_isolated_workers: self.require_isolated_workers,
            min_certificate_validity_days: self.min_certificate_validity_days,
            require_enhanced_threat_control: self.require_enhanced_threat_control,
            exempt_certificate_ids: normalize_strings(self.exempt_certificate_ids, true),
            max_droplet_backup_age_days: self.max_droplet_backup_age_days,
            max_volume_snapshot_age_days: self.max_volume_snapshot_age_days,
            exempt_volume_ids: normalize_strings(self.exempt_volume_ids, true),
            exempt_volume_tags: normalize_strings(self.exempt_volume_tags, true),
            required_alert_types: normalize_strings(self.required_alert_types, true),
            exempt_resource_ids: normalize_strings(self.exempt_resource_ids, true),
            secret_key_patterns: normalize_strings(self.secret_key_patterns, true),
            exempt_env_keys: normalize_strings(self.exempt_env_keys, true),
            max_secret_age_days: self.max_secret_age_days,
            exempt_secret_names: normalize_strings(self.exempt_secret_names, false),
            max_scan_age_days: self.max_scan_age_days,
            require_basic_workload_coverage: self.require_basic_workload_coverage,
            max_finding_age_days: self.max_finding_age_days,
        }
    }
}

// ============================================================================
// Normalized, secret-free resource inputs stored in Receipt
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanSpacesGrant)]
pub struct SpacesKeyGrant {
    pub bucket: String,
    pub permission: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanSpacesKey)]
pub struct SpacesKey {
    pub access_key: String,
    pub name: String,
    #[schema(required = true)]
    pub created_at: Option<DateTime<Utc>>,
    pub grants: Vec<SpacesKeyGrant>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanSshKey)]
pub struct SshKey {
    pub id: u64,
    pub name: String,
    pub fingerprint: String,
    pub public_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanFirewallInboundRule)]
pub struct FirewallInboundRule {
    pub protocol: String,
    pub ports: String,
    /// `allow` or `deny`; DigitalOcean defaults omitted action to `allow`.
    #[schema(required = true)]
    pub action: Option<String>,
    pub source_addresses: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanFirewall)]
pub struct Firewall {
    pub id: String,
    pub name: String,
    pub status: String,
    pub droplet_ids: Vec<u64>,
    pub tags: Vec<String>,
    pub inbound_rules: Vec<FirewallInboundRule>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanDroplet)]
pub struct Droplet {
    pub id: u64,
    pub name: String,
    pub status: String,
    pub region: String,
    #[schema(required = true)]
    pub created_at: Option<DateTime<Utc>>,
    pub tags: Vec<String>,
    pub features: Vec<String>,
    pub has_public_ipv4: bool,
    pub has_public_ipv6: bool,
    #[schema(required = true)]
    pub latest_backup_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanDropletBackupPolicy)]
pub struct DropletBackupPolicy {
    pub droplet_id: u64,
    pub backup_enabled: bool,
    #[schema(required = true)]
    pub plan: Option<String>,
    #[schema(required = true)]
    pub retention_period_days: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanVpcMember)]
pub struct VpcMember {
    pub urn: String,
    pub name: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanVpc)]
pub struct Vpc {
    pub id: String,
    pub name: String,
    pub region: String,
    pub ip_range: String,
    pub is_default: bool,
    pub urn: String,
    pub members: Vec<VpcMember>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanLbForwardingRule)]
pub struct LbForwardingRule {
    pub entry_protocol: String,
    pub entry_port: u16,
    pub target_protocol: String,
    pub target_port: u16,
    #[schema(required = true)]
    pub certificate_id: Option<String>,
    pub tls_passthrough: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanLoadBalancer)]
pub struct LoadBalancer {
    pub id: String,
    pub name: String,
    pub lb_type: String,
    pub network: String,
    pub status: String,
    pub redirect_http_to_https: bool,
    #[schema(required = true)]
    pub tls_cipher_policy: Option<String>,
    #[serde(default)]
    #[schema(required = true)]
    pub tag: Option<String>,
    #[serde(default)]
    pub droplet_ids: Vec<u64>,
    pub forwarding_rules: Vec<LbForwardingRule>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanDatabaseFirewallRule)]
pub struct DatabaseFirewallRule {
    pub rule_type: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanDatabaseLogsink)]
pub struct DatabaseLogsink {
    pub sink_id: String,
    pub sink_name: String,
    pub sink_type: String,
    #[schema(required = true)]
    pub rsyslog_tls: Option<bool>,
    #[schema(required = true)]
    pub index_days_max: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanDatabaseBackup)]
pub struct DatabaseBackup {
    pub created_at: DateTime<Utc>,
    #[schema(required = true)]
    pub size_gigabytes: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanDatabaseCluster)]
pub struct DatabaseCluster {
    pub id: String,
    pub name: String,
    pub engine: String,
    pub version: String,
    #[schema(required = true)]
    pub semantic_version: Option<String>,
    pub region: String,
    pub size: String,
    pub num_nodes: u32,
    #[schema(required = true)]
    pub project_id: Option<String>,
    pub tags: Vec<String>,
    #[schema(required = true)]
    pub created_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub connection_ssl: Option<bool>,
    #[schema(required = true)]
    pub private_connection_ssl: Option<bool>,
    pub has_standby_connection: bool,
    #[schema(required = true)]
    pub version_end_of_availability: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub version_end_of_life: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub maintenance_window_day: Option<String>,
    #[schema(required = true)]
    pub maintenance_window_hour: Option<String>,
    #[schema(required = true)]
    pub firewall_rules: Option<Vec<DatabaseFirewallRule>>,
    #[schema(required = true)]
    pub firewall_error: Option<SourceError>,
    #[schema(required = true)]
    pub redis_ssl: Option<bool>,
    #[schema(required = true)]
    pub valkey_ssl: Option<bool>,
    #[schema(required = true)]
    pub redis_persistence: Option<String>,
    #[schema(required = true)]
    pub valkey_persistence: Option<String>,
    #[schema(required = true)]
    pub pgaudit_enabled: Option<bool>,
    #[schema(required = true)]
    pub opensearch_security_audit: Option<bool>,
    #[schema(required = true)]
    pub config_error: Option<SourceError>,
    #[schema(required = true)]
    pub backups: Option<Vec<DatabaseBackup>>,
    #[schema(required = true)]
    pub backups_error: Option<SourceError>,
    #[schema(required = true)]
    pub logsinks: Option<Vec<DatabaseLogsink>>,
    #[schema(required = true)]
    pub logsink_error: Option<SourceError>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanDatabaseVersionOption)]
pub struct DatabaseVersionOption {
    pub engine: String,
    pub version: String,
    #[schema(required = true)]
    pub end_of_availability: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub end_of_life: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanDoksControlPlaneFirewall)]
pub struct DoksControlPlaneFirewall {
    pub enabled: bool,
    pub allowed_addresses: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanDoksSso)]
pub struct DoksSso {
    pub enabled: bool,
    pub required: bool,
    pub issuer_url: String,
    pub client_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanDoksCluster)]
pub struct DoksCluster {
    pub id: String,
    pub name: String,
    pub region: String,
    pub version: String,
    pub auto_upgrade: bool,
    pub surge_upgrade: bool,
    pub ha: bool,
    #[schema(required = true)]
    pub vpc_uuid: Option<String>,
    pub isolated_workers: bool,
    pub tags: Vec<String>,
    #[schema(required = true)]
    pub maintenance_policy_day: Option<String>,
    #[schema(required = true)]
    pub maintenance_policy_start_time: Option<String>,
    #[schema(required = true)]
    pub control_plane_firewall: Option<DoksControlPlaneFirewall>,
    #[schema(required = true)]
    pub sso: Option<DoksSso>,
    pub available_upgrade_versions: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanCertificate)]
pub struct Certificate {
    pub id: String,
    pub name: String,
    pub cert_type: String,
    pub state: String,
    pub dns_names: Vec<String>,
    #[schema(required = true)]
    pub not_after: Option<DateTime<Utc>>,
    pub sha1_fingerprint: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanCdnEndpoint)]
pub struct CdnEndpoint {
    pub id: String,
    pub origin: String,
    pub endpoint: String,
    #[schema(required = true)]
    pub custom_domain: Option<String>,
    #[schema(required = true)]
    pub certificate_id: Option<String>,
    #[schema(required = true)]
    pub ttl: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanAppDomain)]
pub struct AppDomain {
    pub domain: String,
    pub domain_type: String,
    #[schema(required = true)]
    pub minimum_tls_version: Option<String>,
    pub phase: String,
    #[schema(required = true)]
    pub certificate_expires_at: Option<DateTime<Utc>>,
}

/// Metadata-only App Platform environment variable record.
/// NEVER stores `envs[].value`!
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanAppEnvVarMeta)]
pub struct AppEnvVarMeta {
    pub component_name: String,
    pub key: String,
    pub scope: String,
    /// `GENERAL` (plaintext default) or `SECRET` (encrypted).
    pub env_type: String,
}

/// Metadata-only App Platform log destination record. NEVER stores credentials/tokens!
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanAppLogDestination)]
pub struct AppLogDestination {
    pub component_name: String,
    pub name: String,
    pub provider: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanAppPlatformApp)]
pub struct AppPlatformApp {
    pub id: String,
    pub name: String,
    #[schema(required = true)]
    pub tier_slug: Option<String>,
    pub enhanced_threat_control_enabled: bool,
    pub domains: Vec<AppDomain>,
    pub env_vars: Vec<AppEnvVarMeta>,
    pub log_destinations: Vec<AppLogDestination>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanVolume)]
pub struct Volume {
    pub id: String,
    pub name: String,
    pub region: String,
    pub size_gigabytes: u64,
    pub droplet_ids: Vec<u64>,
    pub tags: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanVolumeSnapshot)]
pub struct VolumeSnapshot {
    pub id: String,
    pub name: String,
    pub resource_id: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanMonitoringAlertPolicy)]
pub struct MonitoringAlertPolicy {
    pub uuid: String,
    pub description: String,
    pub alert_type: String,
    pub enabled: bool,
    pub entities: Vec<String>,
    pub tags: Vec<String>,
    pub has_notification_target: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanMonitoringSink)]
pub struct MonitoringSink {
    pub id: String,
    pub name: String,
    pub destination_type: String,
    #[schema(required = true)]
    pub retention_days: Option<u32>,
    pub resource_urns: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanInsightsAlertRule)]
pub struct InsightsAlertRule {
    pub uuid: String,
    pub name: String,
    pub status: String,
    pub alert_type: String,
    pub resource_urns: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub has_notification_channel: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanInsightsLogDestination)]
pub struct InsightsLogDestination {
    pub uuid: String,
    pub name: String,
    pub endpoint_host: String,
    pub enabled: bool,
    pub status: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanInsightsLogPolicy)]
pub struct InsightsLogPolicy {
    pub uuid: String,
    pub name: String,
    pub destination_uuid: String,
    pub region: String,
    pub resource_urns: Vec<String>,
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanMicroVmToken)]
pub struct MicroVmToken {
    pub id: String,
    pub micro_vm_id: String,
    pub name: String,
    pub created_at: DateTime<Utc>,
    #[schema(required = true)]
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanMicroVm)]
pub struct MicroVm {
    pub id: String,
    pub name: String,
    pub tokens: Vec<MicroVmToken>,
}

/// Metadata-only Secrets Manager record from `GET /v2/security/secrets` (`security:read`).
/// NEVER stores secret values!
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanSecretMetadata)]
pub struct SecretMetadata {
    pub name: String,
    pub region: String,
    pub version: String,
    #[schema(required = true)]
    pub created_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub updated_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub delete_requested_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanCspmScan)]
pub struct CspmScan {
    pub id: String,
    pub status: String,
    #[schema(required = true)]
    pub created_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanCspmFinding)]
pub struct CspmFinding {
    pub uuid: String,
    pub rule_uuid: String,
    pub name: String,
    pub severity: String,
    pub affected_resources_count: u64,
    #[schema(required = true)]
    pub found_at: Option<DateTime<Utc>>,
    pub suppressed: bool,
    pub affected_resource_urns: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanCspmSettings)]
pub struct CspmSettings {
    pub has_basic_tier_coverage: bool,
    pub basic_covered_workloads: u64,
    #[serde(default)]
    pub basic_covered_tags: u64,
    pub suppressions_count: u64,
}

/// Recorded when DigitalOcean's `/v2/account` identity no longer matches the stored connection
/// target under a sealed credential.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanTargetMismatch)]
pub struct TargetMismatch {
    pub stored_target_id: String,
    pub observed_target_id: String,
}

/// All read-only DigitalOcean inputs collected in one run, with per-endpoint error state.
/// Contains ZERO tokens, ZERO passwords, ZERO App Platform env var values, and ZERO secret values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanInputs)]
pub struct Inputs {
    pub target_id: String,
    pub target_name: String,
    pub observed_at: DateTime<Utc>,
    #[serde(default)]
    pub parameters: Parameters,
    #[serde(default)]
    #[schema(required = true)]
    pub account_error: Option<SourceError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_mismatch: Option<TargetMismatch>,

    // Spaces keys
    #[serde(default)]
    pub spaces_keys: Vec<SpacesKey>,
    #[serde(default)]
    #[schema(required = true)]
    pub spaces_keys_error: Option<SourceError>,

    // SSH keys
    #[serde(default)]
    pub ssh_keys: Vec<SshKey>,
    #[serde(default)]
    #[schema(required = true)]
    pub ssh_keys_error: Option<SourceError>,

    // Firewalls
    #[serde(default)]
    pub firewalls: Vec<Firewall>,
    #[serde(default)]
    #[schema(required = true)]
    pub firewalls_error: Option<SourceError>,
    /// Whether `droplet:read` / `tag:read` attachment enrichment was available.
    #[serde(default)]
    pub firewall_attachments_enriched: bool,

    // Droplets & backup policies
    #[serde(default)]
    pub droplets: Vec<Droplet>,
    #[serde(default)]
    #[schema(required = true)]
    pub droplets_error: Option<SourceError>,
    #[serde(default)]
    pub droplet_backup_policies: Vec<DropletBackupPolicy>,
    #[serde(default)]
    #[schema(required = true)]
    pub droplet_backup_policies_error: Option<SourceError>,
    #[serde(default)]
    #[schema(required = true)]
    pub droplet_backups_error: Option<SourceError>,

    // VPCs
    #[serde(default)]
    pub vpcs: Vec<Vpc>,
    #[serde(default)]
    #[schema(required = true)]
    pub vpcs_error: Option<SourceError>,
    #[serde(default)]
    #[schema(required = true)]
    pub vpc_members_error: Option<SourceError>,

    // Load Balancers
    #[serde(default)]
    pub load_balancers: Vec<LoadBalancer>,
    #[serde(default)]
    #[schema(required = true)]
    pub load_balancers_error: Option<SourceError>,

    // Managed Databases
    #[serde(default)]
    pub databases: Vec<DatabaseCluster>,
    #[serde(default)]
    #[schema(required = true)]
    pub databases_error: Option<SourceError>,
    #[serde(default)]
    pub database_options: Vec<DatabaseVersionOption>,
    /// Supported major/minor versions per engine from `GET /v2/databases/options` (`options.<engine>.versions`).
    /// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
    #[serde(default)]
    pub database_supported_versions: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    #[schema(required = true)]
    pub database_options_error: Option<SourceError>,

    // DOKS
    #[serde(default)]
    pub doks_clusters: Vec<DoksCluster>,
    #[serde(default)]
    #[schema(required = true)]
    pub doks_error: Option<SourceError>,
    #[serde(default)]
    pub doks_supported_versions: Vec<String>,
    #[serde(default)]
    #[schema(required = true)]
    pub doks_options_error: Option<SourceError>,

    // Certificates & CDN
    #[serde(default)]
    pub certificates: Vec<Certificate>,
    #[serde(default)]
    #[schema(required = true)]
    pub certificates_error: Option<SourceError>,
    #[serde(default)]
    pub cdn_endpoints: Vec<CdnEndpoint>,
    #[serde(default)]
    #[schema(required = true)]
    pub cdn_endpoints_error: Option<SourceError>,

    // App Platform
    #[serde(default)]
    pub apps: Vec<AppPlatformApp>,
    #[serde(default)]
    #[schema(required = true)]
    pub apps_error: Option<SourceError>,

    // Volumes & Volume Snapshots
    #[serde(default)]
    pub volumes: Vec<Volume>,
    #[serde(default)]
    #[schema(required = true)]
    pub volumes_error: Option<SourceError>,
    #[serde(default)]
    pub volume_snapshots: Vec<VolumeSnapshot>,
    #[serde(default)]
    #[schema(required = true)]
    pub volume_snapshots_error: Option<SourceError>,

    // Monitoring & Insights
    #[serde(default)]
    pub monitoring_alerts: Vec<MonitoringAlertPolicy>,
    #[serde(default)]
    #[schema(required = true)]
    pub monitoring_alerts_error: Option<SourceError>,
    #[serde(default)]
    pub monitoring_sinks: Vec<MonitoringSink>,
    #[serde(default)]
    #[schema(required = true)]
    pub monitoring_sinks_error: Option<SourceError>,
    #[serde(default)]
    pub insights_alert_rules: Vec<InsightsAlertRule>,
    #[serde(default)]
    #[schema(required = true)]
    pub insights_alert_rules_error: Option<SourceError>,
    #[serde(default)]
    pub insights_log_destinations: Vec<InsightsLogDestination>,
    #[serde(default)]
    pub insights_log_policies: Vec<InsightsLogPolicy>,
    #[serde(default)]
    #[schema(required = true)]
    pub insights_log_export_error: Option<SourceError>,

    // MicroVMs
    #[serde(default)]
    pub microvms: Vec<MicroVm>,
    #[serde(default)]
    #[schema(required = true)]
    pub microvms_error: Option<SourceError>,
    #[serde(default)]
    #[schema(required = true)]
    pub microvm_tokens_error: Option<SourceError>,

    // Secrets Manager metadata (security:read only)
    #[serde(default)]
    pub secrets_metadata: Vec<SecretMetadata>,
    #[serde(default)]
    pub secrets_unavailable_regions: Vec<String>,
    #[serde(default)]
    #[schema(required = true)]
    pub secrets_error: Option<SourceError>,

    // CSPM (security:read only)
    #[serde(default)]
    #[schema(required = true)]
    pub cspm_latest_scan: Option<CspmScan>,
    #[serde(default)]
    #[schema(required = true)]
    pub cspm_prior_completed_scan: Option<CspmScan>,
    #[serde(default)]
    pub cspm_critical_high_findings: Vec<CspmFinding>,
    #[serde(default)]
    #[schema(required = true)]
    pub cspm_settings: Option<CspmSettings>,
    #[serde(default)]
    #[schema(required = true)]
    pub cspm_scan_error: Option<SourceError>,
    #[serde(default)]
    #[schema(required = true)]
    pub cspm_scans_error: Option<SourceError>,
    #[serde(default)]
    #[schema(required = true)]
    pub cspm_findings_error: Option<SourceError>,
    #[serde(default)]
    #[schema(required = true)]
    pub cspm_settings_error: Option<SourceError>,
}

impl Inputs {
    /// Creates an empty [`Inputs`] for a target and observation time with all errors unset.
    pub(crate) fn empty(
        target_id: impl Into<String>,
        target_name: impl Into<String>,
        observed_at: DateTime<Utc>,
    ) -> Self {
        Self {
            target_id: target_id.into(),
            target_name: target_name.into(),
            observed_at,
            parameters: Parameters::default(),
            account_error: None,
            target_mismatch: None,
            spaces_keys: Vec::new(),
            spaces_keys_error: None,
            ssh_keys: Vec::new(),
            ssh_keys_error: None,
            firewalls: Vec::new(),
            firewalls_error: None,
            firewall_attachments_enriched: false,
            droplets: Vec::new(),
            droplets_error: None,
            droplet_backup_policies: Vec::new(),
            droplet_backup_policies_error: None,
            droplet_backups_error: None,
            vpcs: Vec::new(),
            vpcs_error: None,
            vpc_members_error: None,
            load_balancers: Vec::new(),
            load_balancers_error: None,
            databases: Vec::new(),
            databases_error: None,
            database_options: Vec::new(),
            database_supported_versions: BTreeMap::new(),
            database_options_error: None,
            doks_clusters: Vec::new(),
            doks_error: None,
            doks_supported_versions: Vec::new(),
            doks_options_error: None,
            certificates: Vec::new(),
            certificates_error: None,
            cdn_endpoints: Vec::new(),
            cdn_endpoints_error: None,
            apps: Vec::new(),
            apps_error: None,
            volumes: Vec::new(),
            volumes_error: None,
            volume_snapshots: Vec::new(),
            volume_snapshots_error: None,
            monitoring_alerts: Vec::new(),
            monitoring_alerts_error: None,
            monitoring_sinks: Vec::new(),
            monitoring_sinks_error: None,
            insights_alert_rules: Vec::new(),
            insights_alert_rules_error: None,
            insights_log_destinations: Vec::new(),
            insights_log_policies: Vec::new(),
            insights_log_export_error: None,
            microvms: Vec::new(),
            microvms_error: None,
            microvm_tokens_error: None,
            secrets_metadata: Vec::new(),
            secrets_unavailable_regions: Vec::new(),
            secrets_error: None,
            cspm_latest_scan: None,
            cspm_prior_completed_scan: None,
            cspm_critical_high_findings: Vec::new(),
            cspm_settings: None,
            cspm_scan_error: None,
            cspm_scans_error: None,
            cspm_findings_error: None,
            cspm_settings_error: None,
        }
    }

    /// Marks every collection surface with the same top-level error (e.g., when authentication fails).
    pub(crate) fn set_all_errors(&mut self, error: SourceError) {
        self.account_error = Some(error);
        self.spaces_keys_error = Some(error);
        self.ssh_keys_error = Some(error);
        self.firewalls_error = Some(error);
        self.droplets_error = Some(error);
        self.droplet_backup_policies_error = Some(error);
        self.droplet_backups_error = Some(error);
        self.vpcs_error = Some(error);
        self.vpc_members_error = Some(error);
        self.load_balancers_error = Some(error);
        self.databases_error = Some(error);
        self.database_options_error = Some(error);
        self.doks_error = Some(error);
        self.doks_options_error = Some(error);
        self.certificates_error = Some(error);
        self.cdn_endpoints_error = Some(error);
        self.apps_error = Some(error);
        self.volumes_error = Some(error);
        self.volume_snapshots_error = Some(error);
        self.monitoring_alerts_error = Some(error);
        self.monitoring_sinks_error = Some(error);
        self.insights_alert_rules_error = Some(error);
        self.insights_log_export_error = Some(error);
        self.microvms_error = Some(error);
        self.microvm_tokens_error = Some(error);
        self.secrets_error = Some(error);
        self.cspm_scan_error = Some(error);
        self.cspm_scans_error = Some(error);
        self.cspm_findings_error = Some(error);
        self.cspm_settings_error = Some(error);
    }

    /// Every core endpoint error recorded during this run (excluding optional paid/preview gates).
    pub(crate) fn primary_errors(&self) -> Vec<SourceError> {
        let mut errors: Vec<SourceError> = [
            self.account_error,
            self.spaces_keys_error,
            self.ssh_keys_error,
            self.firewalls_error,
            self.droplets_error,
            self.droplet_backup_policies_error,
            self.droplet_backups_error,
            self.vpcs_error,
            self.vpc_members_error,
            self.load_balancers_error,
            self.databases_error,
            self.database_options_error,
            self.doks_error,
            self.doks_options_error,
            self.certificates_error,
            self.cdn_endpoints_error,
            self.apps_error,
            self.volumes_error,
            self.volume_snapshots_error,
            self.monitoring_alerts_error,
            self.monitoring_sinks_error,
            self.secrets_error,
            self.cspm_scan_error,
            self.cspm_scans_error,
            self.cspm_findings_error,
            self.cspm_settings_error
                .filter(|_| self.parameters.require_basic_workload_coverage == Some(true)),
        ]
        .into_iter()
        .flatten()
        .collect();
        for db in &self.databases {
            for err in [
                db.firewall_error,
                db.config_error,
                db.backups_error,
                db.logsink_error,
            ]
            .into_iter()
            .flatten()
            {
                errors.push(err);
            }
        }
        errors
    }

    /// Every endpoint error recorded during this run across both core and optional surfaces.
    pub(crate) fn all_errors(&self) -> Vec<SourceError> {
        let mut errors = self.primary_errors();
        for err in [
            self.insights_alert_rules_error,
            self.insights_log_export_error,
            self.microvms_error,
            self.microvm_tokens_error,
        ]
        .into_iter()
        .flatten()
        {
            errors.push(err);
        }
        errors
    }

    /// Whether at least one unconditionally read DigitalOcean API surface succeeded (including
    /// empty HTTP 200 listings).
    pub(crate) fn observed_any(&self) -> bool {
        self.target_mismatch.is_none()
            && (self.account_error.is_none()
                || self.spaces_keys_error.is_none()
                || self.ssh_keys_error.is_none()
                || self.firewalls_error.is_none()
                || self.droplets_error.is_none()
                || self.droplet_backup_policies_error.is_none()
                || self.vpcs_error.is_none()
                || self.load_balancers_error.is_none()
                || self.databases_error.is_none()
                || self.database_options_error.is_none()
                || self.doks_error.is_none()
                || self.doks_options_error.is_none()
                || self.certificates_error.is_none()
                || self.cdn_endpoints_error.is_none()
                || self.apps_error.is_none()
                || self.volumes_error.is_none()
                || self.volume_snapshots_error.is_none()
                || self.monitoring_alerts_error.is_none()
                || self.monitoring_sinks_error.is_none()
                || self.insights_alert_rules_error.is_none()
                || self.insights_log_export_error.is_none()
                || self.microvms_error.is_none()
                || self.secrets_error.is_none()
                || self.cspm_scan_error.is_none()
                || self.cspm_settings_error.is_none())
    }

    /// True when the token holds the documented minimal starting scope (`account:read` +
    /// `firewall:read`) with no transient, auth, parse, or pagination errors anywhere.
    pub(crate) fn is_minimal_starting_scope(&self) -> bool {
        let is_scope_or_plan_gate = |err: Option<SourceError>| {
            matches!(
                err,
                Some(
                    SourceError::PermissionDenied
                        | SourceError::PlanNotIncluded
                        | SourceError::NotSupported
                )
            )
        };
        if self.target_mismatch.is_some()
            || self.account_error.is_some()
            || self.firewalls_error.is_some()
        {
            return false;
        }
        let non_firewall_gated = [
            self.spaces_keys_error,
            self.ssh_keys_error,
            self.droplets_error,
            self.vpcs_error,
            self.load_balancers_error,
            self.databases_error,
            self.doks_error,
            self.certificates_error,
            self.cdn_endpoints_error,
            self.apps_error,
            self.volumes_error,
            self.volume_snapshots_error,
            self.monitoring_alerts_error,
            self.monitoring_sinks_error,
            self.secrets_error,
            self.cspm_scan_error,
        ]
        .into_iter()
        .all(is_scope_or_plan_gate);
        if !non_firewall_gated {
            return false;
        }
        self.all_errors().into_iter().all(|err| {
            matches!(
                err,
                SourceError::PermissionDenied
                    | SourceError::PlanNotIncluded
                    | SourceError::NotSupported
            )
        })
    }

    /// Derives connector health from collected inputs.
    pub(crate) fn health(&self) -> HealthChange {
        if self.target_mismatch.is_some() {
            return HealthChange {
                state: HealthState::Revoked,
                reason: None,
            };
        }
        if self.is_minimal_starting_scope() {
            return HealthChange {
                state: HealthState::Verified,
                reason: None,
            };
        }
        // An answer that only leaves a fact out is no fault of the connection.
        let mut errors = self.primary_errors();
        errors.retain(|error| *error != SourceError::NotStated);
        if errors.is_empty() {
            return HealthChange {
                state: HealthState::Verified,
                reason: None,
            };
        }
        if errors.iter().all(|&e| e == SourceError::Authentication) && !self.observed_any() {
            return HealthChange {
                state: HealthState::Revoked,
                reason: None,
            };
        }
        let non_plan = errors
            .iter()
            .copied()
            .find(|e| !matches!(e, SourceError::PlanNotIncluded | SourceError::NotSupported));
        match non_plan {
            Some(err) => HealthChange {
                state: HealthState::Degraded,
                reason: Some(err.coverage_reason()),
            },
            None => HealthChange {
                state: HealthState::Verified,
                reason: None,
            },
        }
    }
}

/// Summary assessment for one rule inside [`Receipt`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanRuleAssessment)]
pub struct RuleAssessment {
    pub rule_id: String,
    pub rule_version: String,
    pub outcome: RuleOutcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub evaluated_count: usize,
    pub failing_count: usize,
    pub summary: String,
}

/// Offline-replayable receipt capturing all secret-free inputs and rule assessments of one run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DigitaloceanReceipt)]
pub struct Receipt {
    pub collector_version: String,
    pub inputs: Inputs,
    pub assessments: Vec<RuleAssessment>,
}

impl Receipt {
    pub(crate) fn new(inputs: Inputs) -> Self {
        let assessments = assess_all(&inputs);
        Self {
            collector_version: COLLECTOR_VERSION.to_owned(),
            inputs,
            assessments,
        }
    }

    fn rule_for_replay(&self, active_rule: RuleIdentity) -> RuleIdentity {
        self.assessments
            .iter()
            .find(|a| a.rule_id == active_rule.id)
            .and_then(|a| {
                V1_RULES
                    .iter()
                    .copied()
                    .find(|v1| v1.id == active_rule.id && v1.version == a.rule_version)
            })
            .unwrap_or(active_rule)
    }

    fn replay_evaluations(&self, observed_at: DateTime<Utc>) -> Vec<Evaluation> {
        RULES
            .iter()
            .map(|&active_rule| {
                let rule = self.rule_for_replay(active_rule);
                evaluate_rule_internal(rule, &self.inputs, observed_at)
            })
            .collect()
    }

    /// Deterministically replays every rule assessment offline from stored [`Inputs`],
    /// dispatching bumped rules by their recorded `rule_version` so historical `@1` receipts
    /// reproduce their pre-`@2` versions, outcomes, coverage, and summaries.
    pub fn replay(&self) -> Self {
        let assessments = self
            .replay_evaluations(self.inputs.observed_at)
            .into_iter()
            .map(Evaluation::into_assessment)
            .collect();
        Self {
            collector_version: self.collector_version.clone(),
            inputs: self.inputs.clone(),
            assessments,
        }
    }
}

/// Count findings for receipt replay, but accept only a complete set of resource identities.
/// Several findings can belong to one resource (for example, variables in the same app).
#[derive(Default)]
struct Failures {
    count: usize,
    names: BTreeMap<String, String>,
    incomplete: bool,
}

impl Failures {
    fn unnamed(&mut self) {
        self.count += 1;
        self.incomplete = true;
    }

    fn record(&mut self, kind: &str, id: &str, name: &str) {
        self.count += 1;
        self.identify(kind, id, name);
    }

    fn scoped(&mut self, kind: &str, scope: &str, id: &str, name: &str) {
        if scope.is_empty()
            || !scope
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            self.unnamed();
            return;
        }
        self.record(&format!("{kind}/{scope}"), id, name);
    }

    fn spaces_key(&mut self, key: &SpacesKey) {
        // Use the public key ID from the observation, never a secret access key.
        self.record("spaces-key", &key.access_key, &key.name);
    }

    fn identify(&mut self, kind: &str, id: &str, name: &str) {
        if self.incomplete {
            return;
        }
        let invalid_urn = matches!(kind, "vpc-member" | "resource")
            && !id
                .strip_prefix("do:")
                .and_then(|urn| urn.split_once(':'))
                .is_some_and(|(ty, value)| !ty.is_empty() && !value.is_empty());
        if invalid_urn
            || id.is_empty()
            || id == "0"
            || id.contains('/')
            || id.chars().any(char::is_whitespace)
            || id.chars().any(char::is_control)
            || name.chars().any(char::is_control)
            || name.trim().is_empty()
            || name.chars().count() > 256
            || kind.chars().count() + 1 + id.chars().count() > 256
        {
            self.incomplete = true;
            return;
        }
        self.names.insert(format!("{kind}/{id}"), name.to_owned());
        self.incomplete = self.names.len() > FAILING_RESOURCES_MAX;
    }

    fn resources(self, coverage: &Coverage) -> Option<Vec<FailingResource>> {
        if self.incomplete || coverage.state() != CoverageState::Complete || self.count == 0 {
            return None;
        }
        Some(
            self.names
                .into_iter()
                .map(|(id, name)| FailingResource::new(id, name))
                .collect(),
        )
    }
}

/// Internal per-rule evaluation output used to build both [`RuleAssessment`] and [`CheckResult`].
pub(crate) struct Evaluation {
    pub(crate) rule: RuleIdentity,
    pub(crate) coverage: Coverage,
    pub(crate) evaluated: Outcome,
    pub(crate) evaluated_count: usize,
    failures: Failures,
    pub(crate) observations: Vec<Observation>,
    pub(crate) description: String,
    pub(crate) blocking_settings: Vec<&'static str>,
}

impl Evaluation {
    fn into_assessment(self) -> RuleAssessment {
        let settled = crate::connector_contract::settle(&self.coverage, self.evaluated);
        let coverage = if settled != Outcome::InsufficientEvidence {
            self.coverage.without_setting_not_set()
        } else {
            self.coverage
        };
        RuleAssessment {
            rule_id: self.rule.id.to_owned(),
            rule_version: self.rule.version.to_owned(),
            outcome: RuleOutcome::from_contract(settled),
            coverage: coverage.state(),
            coverage_reasons: coverage.reasons().to_vec(),
            evaluated_count: self.evaluated_count,
            failing_count: self.failures.count,
            summary: self.description,
        }
    }

    fn into_check_result(
        mut self,
        workspace: &str,
        inputs: &Inputs,
        started_at: DateTime<Utc>,
        finished_at: DateTime<Utc>,
    ) -> CheckResult {
        let finished_at = finished_at.max(started_at);
        let target_id = if inputs.target_id.trim().is_empty() {
            TARGET_DEFAULT.to_owned()
        } else {
            inputs.target_id.trim().to_owned()
        };
        let target_name = if inputs.target_name.trim().is_empty() {
            format!("DigitalOcean {target_id}")
        } else {
            inputs.target_name.trim().to_owned()
        };

        // Ensure every observation obeys CheckResult invariants: non-empty fields,
        // unique keys, and observed_at <= finished_at.
        let mut used_keys: BTreeSet<String> = BTreeSet::new();
        for (idx, obs) in self.observations.iter_mut().enumerate() {
            if obs.observed_at > finished_at {
                obs.observed_at = finished_at;
            }
            if obs.key.trim().is_empty() {
                obs.key = format!("fact-{idx}");
            }
            if !used_keys.insert(obs.key.clone()) {
                let base = obs.key.clone();
                let mut suffix = 2_usize;
                while !used_keys.insert(format!("{base}-{suffix}")) {
                    suffix = suffix.saturating_add(1);
                }
                obs.key = format!("{base}-{suffix}");
            }
            if obs.label.trim().is_empty() {
                obs.label = "Observation".to_owned();
            }
            if obs.detail.trim().is_empty() {
                obs.detail = "Recorded.".to_owned();
            }
            if obs.source.trim().is_empty() {
                obs.source = "DigitalOcean API v2".to_owned();
            }
        }
        if self.observations.is_empty() {
            self.observations.push(Observation {
                key: "summary".to_owned(),
                label: "Summary".to_owned(),
                detail: if self.description.trim().is_empty() {
                    "Rule evaluated.".to_owned()
                } else {
                    self.description.clone()
                },
                source: "DigitalOcean API v2".to_owned(),
                observed_at: finished_at,
            });
        }

        let collection = Collection {
            rule: self.rule,
            target: Target {
                id: target_id.clone(),
                name: target_name,
            },
            run: CollectionRun {
                requested_scope: vec![target_id],
                window_from: None,
                as_of: finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage: self.coverage,
        };

        let resources = self.failures.resources(&collection.coverage);
        let result = within_export(
            workspace,
            &collection,
            self.evaluated,
            self.observations,
            &self.description,
            finished_at,
            &self.blocking_settings,
        )
        .with_failing_resources(resources);
        let result = portable::without_unfit_resources(workspace, result);
        if DROPLET_TESTS
            .iter()
            .any(|test| test.id == collection.rule.id)
        {
            result.passing_over(droplets_off(inputs))
        } else {
            result
        }
    }
}

impl Droplet {
    /// Whether the Droplet is on.
    pub(crate) fn is_active(&self) -> bool {
        self.status.eq_ignore_ascii_case("active")
    }
}

/// The tests that judge Droplets only while they are on.
const DROPLET_TESTS: [RuleIdentity; 3] = [
    catalog::DROPLETS_HAVE_FIREWALL,
    catalog::DROPLET_BACKUPS_ENABLED,
    catalog::MONITORING_ALERT_POLICIES_ACTIVE,
];

/// The Droplets those tests pass over because they are not on, named as their failures name them.
fn droplets_off(inputs: &Inputs) -> Vec<String> {
    inputs
        .droplets
        .iter()
        .filter(|droplet| !droplet.is_active())
        .map(|droplet| format!("droplet/{}", droplet.id))
        .collect()
}

fn is_pinned_observation(obs: &Observation) -> bool {
    obs.key.ends_with("-error")
        || obs.key.starts_with("param-")
        || matches!(
            obs.key.as_str(),
            "summary"
                | "secrets-unavailable-regions"
                | "cspm-tier-scope"
                | "cspm-scan-not-fresh"
                | "cspm-latest-scan"
                | "cspm-prior-scan"
                | "cspm-basic-coverage"
        )
}

fn observation_priority(obs: &Observation) -> u8 {
    if obs.detail.contains("FAIL") {
        0
    } else if obs.detail.contains("insufficientEvidence")
        || obs.detail.contains("undetermined")
        || obs.detail.contains("UNKNOWN")
    {
        1
    } else {
        2
    }
}

fn urn_count_in_detail(detail: &str) -> usize {
    const PREFIX: &str = "urns=[";
    const SUFFIX: &str = "], found_at=";
    let Some(start) = detail.find(PREFIX) else {
        return 0;
    };
    let list_start = start + PREFIX.len();
    let Some(rel_end) = detail[list_start..].find(SUFFIX) else {
        return 0;
    };
    let inner = &detail[list_start..list_start + rel_end];
    if inner.is_empty() {
        0
    } else {
        inner.split(", ").filter(|s| !s.is_empty()).count()
    }
}

fn cap_urns_in_detail(detail: &str, max_urns: usize) -> Option<String> {
    const PREFIX: &str = "urns=[";
    const SUFFIX: &str = "], found_at=";
    let start = detail.find(PREFIX)?;
    let list_start = start + PREFIX.len();
    let rel_end = detail[list_start..].find(SUFFIX)?;
    let list_end = list_start + rel_end;
    let inner = &detail[list_start..list_end];
    if inner.is_empty() {
        return None;
    }
    let urns: Vec<&str> = inner.split(", ").filter(|s| !s.is_empty()).collect();
    if urns.len() <= max_urns {
        return None;
    }
    let omitted = urns.len() - max_urns;
    let replacement = if max_urns == 0 {
        format!("... (+{omitted} omitted)")
    } else {
        format!("{}, ... (+{omitted} omitted)", urns[..max_urns].join(", "))
    };
    Some(format!(
        "{}{}{}",
        &detail[..list_start],
        replacement,
        &detail[list_end..]
    ))
}

fn apply_urn_cap(observations: &[Observation], max_urns: usize) -> Vec<Observation> {
    observations
        .iter()
        .map(|o| {
            let mut copy = o.clone();
            if let Some(updated) = cap_urns_in_detail(&o.detail, max_urns) {
                copy.detail = updated;
            }
            copy
        })
        .collect()
}

/// Bounds both per-finding `affected_resource_urns` lists and per-item observations so the
/// exported record always fits within [`portable::fits`], keeping failing rows first and
/// recording one omitted-count observation when items are left out.
fn within_export(
    workspace: &str,
    collection: &Collection,
    evaluated: Outcome,
    mut observations: Vec<Observation>,
    description: &str,
    finished_at: DateTime<Utc>,
    blocking_settings: &[&'static str],
) -> CheckResult {
    let full = CheckResult::new(
        collection.clone(),
        evaluated,
        observations.clone(),
        description.to_owned(),
    )
    .with_blocking_settings(blocking_settings.iter().copied());
    if portable::fits(workspace, &full) {
        return full;
    }

    // Phase 1: bound oversized `urns=[...]` lists inside CSPM finding observations via binary search.
    let max_urn_len = observations
        .iter()
        .map(|o| urn_count_in_detail(&o.detail))
        .max()
        .unwrap_or(0);
    if max_urn_len > 0 {
        let zero_urns = CheckResult::new(
            collection.clone(),
            evaluated,
            apply_urn_cap(&observations, 0),
            description.to_owned(),
        )
        .with_blocking_settings(blocking_settings.iter().copied());
        if portable::fits(workspace, &zero_urns) {
            let (mut fitting, mut over) = (0_usize, max_urn_len);
            while over - fitting > 1 {
                let middle = fitting + (over - fitting) / 2;
                let candidate = CheckResult::new(
                    collection.clone(),
                    evaluated,
                    apply_urn_cap(&observations, middle),
                    description.to_owned(),
                )
                .with_blocking_settings(blocking_settings.iter().copied());
                if portable::fits(workspace, &candidate) {
                    fitting = middle;
                } else {
                    over = middle;
                }
            }
            return CheckResult::new(
                collection.clone(),
                evaluated,
                apply_urn_cap(&observations, fitting),
                description.to_owned(),
            )
            .with_blocking_settings(blocking_settings.iter().copied());
        }
        observations = apply_urn_cap(&observations, 0);
    }

    // Phase 2: trim per-item observations (failing first, undecided second, passing last) via
    // largest-prefix binary search against `portable::fits`, keeping one omitted-count row.
    let mut pinned = Vec::new();
    let mut trimmable = Vec::new();
    for fact in observations {
        if is_pinned_observation(&fact) {
            pinned.push(fact);
        } else {
            trimmable.push(fact);
        }
    }
    if trimmable.is_empty() {
        return CheckResult::new(
            collection.clone(),
            evaluated,
            pinned,
            description.to_owned(),
        )
        .with_blocking_settings(blocking_settings.iter().copied());
    }
    trimmable.sort_by_key(observation_priority);

    let keeping = |kept: usize| {
        let mut kept_obs = pinned.clone();
        kept_obs.extend(trimmable[..kept].iter().cloned());
        let omitted = trimmable.len() - kept;
        if omitted > 0 {
            let omitted_failing = trimmable[kept..]
                .iter()
                .filter(|o| observation_priority(o) == 0)
                .count();
            let noun = if omitted == 1 { "item" } else { "items" };
            let verb = if omitted == 1 { "is" } else { "are" };
            let detail = if omitted_failing > 0 {
                format!(
                    "{omitted} {noun} ({omitted_failing} failing) {verb} not listed here, so that the record fits in one export."
                )
            } else {
                format!(
                    "{omitted} {noun} {verb} not listed here, so that the record fits in one export."
                )
            };
            kept_obs.push(Observation {
                key: "items-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail,
                source: "Open Compliance DigitalOcean connection".to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            collection.clone(),
            evaluated,
            kept_obs,
            description.to_owned(),
        )
        .with_blocking_settings(blocking_settings.iter().copied())
    };

    let (mut fitting, mut over) = (0_usize, trimmable.len());
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if portable::fits(workspace, &keeping(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    keeping(fitting)
}

fn evaluate_rule_internal(
    rule: RuleIdentity,
    inputs: &Inputs,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let params = inputs.parameters.clone().normalized();
    match rule.id {
        "digitalocean-spaces-keys-least-privilege" => {
            eval::spaces_keys_least_privilege(inputs, &params, observed_at)
        }
        "digitalocean-spaces-keys-rotated" => {
            eval::spaces_keys_rotated(inputs, &params, observed_at)
        }
        "digitalocean-ssh-keys-strong-algorithms" => {
            eval::ssh_keys_strong_algorithms(inputs, &params, observed_at)
        }
        "digitalocean-ssh-keys-approved-inventory" => {
            eval::ssh_keys_approved_inventory(inputs, &params, observed_at)
        }
        "digitalocean-log-export-configured" => {
            eval::log_export_configured(rule, inputs, &params, observed_at)
        }
        "digitalocean-microvm-tokens-expire" => {
            eval::microvm_tokens_expire(inputs, &params, observed_at)
        }
        "digitalocean-firewall-no-open-admin-ports" => {
            eval::firewall_no_open_admin_ports(inputs, &params, observed_at)
        }
        "digitalocean-firewall-no-open-sensitive-ports" => {
            eval::firewall_no_open_sensitive_ports(inputs, &params, observed_at)
        }
        "digitalocean-droplets-have-firewall" => {
            eval::droplets_have_firewall(inputs, &params, observed_at)
        }
        "digitalocean-vpc-custom-isolation" => {
            eval::vpc_custom_isolation(inputs, &params, observed_at)
        }
        "digitalocean-lb-https-and-redirect" => {
            eval::lb_https_and_redirect(inputs, &params, observed_at)
        }
        "digitalocean-lb-strong-tls-cipher-policy" => {
            eval::lb_strong_tls_cipher_policy(inputs, &params, observed_at)
        }
        "digitalocean-database-trusted-sources-restricted" => {
            eval_platform::database_trusted_sources_restricted(inputs, observed_at)
        }
        "digitalocean-database-tls-enforced" => {
            eval_platform::database_tls_enforced(inputs, observed_at)
        }
        "digitalocean-database-supported-version" => {
            eval_platform::database_supported_version(rule, inputs, &params, observed_at)
        }
        "digitalocean-database-backups-present" => {
            eval_platform::database_backups_present(rule, inputs, &params, observed_at)
        }
        "digitalocean-database-high-availability" => {
            eval_platform::database_high_availability(rule, inputs, &params, observed_at)
        }
        "digitalocean-database-logsink-and-audit-logging" => {
            eval_platform::database_logsink_and_audit_logging(rule, inputs, observed_at)
        }
        "digitalocean-doks-supported-version-and-auto-upgrade" => {
            eval_platform::doks_supported_version_and_auto_upgrade(rule, inputs, observed_at)
        }
        "digitalocean-doks-ha-and-surge-upgrade" => {
            eval_platform::doks_ha_and_surge_upgrade(inputs, &params, observed_at)
        }
        "digitalocean-doks-network-isolation-and-control-plane-firewall" => {
            eval_platform::doks_network_isolation_and_cpf(rule, inputs, &params, observed_at)
        }
        "digitalocean-doks-sso-enforced" => {
            eval_platform::doks_sso_enforced(rule, inputs, observed_at)
        }
        "digitalocean-certificates-valid-and-not-expiring" => {
            eval_security::certificates_valid_and_not_expiring(inputs, &params, observed_at)
        }
        "digitalocean-cdn-custom-domain-tls" => {
            eval_security::cdn_custom_domain_tls(inputs, &params, observed_at)
        }
        "digitalocean-app-platform-tls-and-threat-control" => {
            eval_security::app_platform_tls_and_threat_control(inputs, &params, observed_at)
        }
        "digitalocean-droplet-backups-enabled" => {
            eval_security::droplet_backups_enabled(rule, inputs, &params, observed_at)
        }
        "digitalocean-volume-snapshots-recent" => {
            eval_security::volume_snapshots_recent(inputs, &params, observed_at)
        }
        "digitalocean-monitoring-alert-policies-active" => {
            eval_security::monitoring_alert_policies_active(rule, inputs, &params, observed_at)
        }
        "digitalocean-app-platform-secrets-encrypted" => {
            eval_security::app_platform_secrets_encrypted(inputs, &params, observed_at)
        }
        "digitalocean-secrets-manager-rotation-hygiene" => {
            eval_security::secrets_manager_rotation_hygiene(inputs, &params, observed_at)
        }
        "digitalocean-cspm-recent-scan-completed" => {
            eval_security::cspm_recent_scan_completed(inputs, &params, observed_at)
        }
        "digitalocean-cspm-no-critical-high-findings" => {
            eval_security::cspm_no_critical_high_findings(rule, inputs, &params, observed_at)
        }
        _ => unreachable!("every shipped DigitalOcean rule is handled"),
    }
}

/// Evaluates all 32 automated rules into [`RuleAssessment`] summaries for a [`Receipt`].
pub(crate) fn assess_all(inputs: &Inputs) -> Vec<RuleAssessment> {
    RULES
        .iter()
        .map(|&rule| evaluate_rule_internal(rule, inputs, inputs.observed_at).into_assessment())
        .collect()
}

/// Evaluates all 32 automated rules into contract [`CheckResult`] records.
pub(crate) fn evaluate_all(
    workspace: &str,
    inputs: &Inputs,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> Vec<CheckResult> {
    let observed_at = inputs.observed_at.min(finished_at.max(started_at));
    RULES
        .iter()
        .map(|&rule| {
            evaluate_rule_internal(rule, inputs, observed_at).into_check_result(
                workspace,
                inputs,
                started_at,
                finished_at,
            )
        })
        .collect()
}

/// Evaluates a single rule into a contract [`CheckResult`].
#[cfg(test)]
pub(crate) fn evaluate_one(
    workspace: &str,
    rule: RuleIdentity,
    inputs: &Inputs,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let observed_at = inputs.observed_at.min(finished_at.max(started_at));
    evaluate_rule_internal(rule, inputs, observed_at).into_check_result(
        workspace,
        inputs,
        started_at,
        finished_at,
    )
}

// ============================================================================
// Pure parsing helpers shared by evaluators
// ============================================================================

/// Whether the addresses together hold the entire IPv4 or IPv6 internet.
pub(crate) fn open_to_internet<'a>(addresses: impl IntoIterator<Item = &'a String>) -> bool {
    let addresses: Vec<&str> = addresses.into_iter().map(String::as_str).collect();
    !address_ranges::public_sources(&addresses, &address_ranges::EVERY_ADDRESS).is_empty()
}

/// Evaluates whether a DigitalOcean firewall `ports` string covers `target_port`.
/// DigitalOcean uses `"0"` (or `"all"`) to denote all ports, single integers like `"22"`,
/// or inclusive hyphen ranges like `"20-25"`.
/// Returns `None` if `ports` cannot be parsed cleanly.
pub(crate) fn firewall_ports_cover(ports: &str, target_port: u16) -> Option<bool> {
    let trimmed = ports.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed == "0" || trimmed.eq_ignore_ascii_case("all") {
        return Some(true);
    }
    if let Some((start_str, end_str)) = trimmed.split_once('-') {
        let start: u16 = start_str.trim().parse().ok()?;
        let end: u16 = end_str.trim().parse().ok()?;
        if start > end {
            return None;
        }
        return Some(start <= target_port && target_port <= end);
    }
    let single: u16 = trimmed.parse().ok()?;
    Some(single == target_port)
}

/// Parsed OpenSSH public key algorithm and optional RSA modulus bit length.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedSshKey {
    pub(crate) algorithm: String,
    pub(crate) rsa_bits: Option<u32>,
}

/// Parses an OpenSSH `authorized_keys`-format public key string (`<type> <base64> [comment]`).
/// For `ssh-rsa`, decodes the RFC 4253 wire format (`string key_type`, `mpint e`, `mpint n`) to
/// determine the exact RSA modulus bit length.
pub(crate) fn parse_ssh_public_key(public_key: &str) -> Option<ParsedSshKey> {
    let mut parts = public_key.split_whitespace();
    let algorithm = parts.next()?.trim().to_owned();
    let blob_b64 = parts.next()?;
    let bytes = decode_base64(blob_b64)?;
    let (wire_type, rest) = read_ssh_string(&bytes)?;
    let wire_type_str = std::str::from_utf8(wire_type).ok()?;
    if wire_type_str != algorithm {
        return None;
    }
    let rsa_bits = if algorithm == "ssh-rsa" {
        let (_exponent, after_e) = read_ssh_string(rest)?;
        let (modulus, _tail) = read_ssh_string(after_e)?;
        let stripped = strip_leading_zeros(modulus);
        if stripped.is_empty() {
            return None;
        }
        let leading_bits = 8_u32.checked_sub(stripped[0].leading_zeros())?;
        let rest_bits = u32::try_from(stripped.len().saturating_sub(1))
            .ok()?
            .checked_mul(8)?;
        Some(rest_bits.checked_add(leading_bits)?)
    } else {
        None
    };
    Some(ParsedSshKey {
        algorithm,
        rsa_bits,
    })
}

fn read_ssh_string(input: &[u8]) -> Option<(&[u8], &[u8])> {
    if input.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([input[0], input[1], input[2], input[3]]) as usize;
    let body = input.get(4..)?;
    if body.len() < len {
        return None;
    }
    Some((&body[..len], &body[len..]))
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_non_zero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[first_non_zero..]
}

/// Strict RFC 4648 standard Base64 decoder (zero external crate dependency).
fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4).saturating_mul(3));
    let total_chunks = bytes.len() / 4;
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = idx.saturating_add(1) == total_chunks;
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if (pad2 || pad3) && !is_last {
            return None;
        }
        if pad2 && !pad3 {
            return None;
        }
        let c = if pad2 { 0 } else { b64_val(chunk[2])? };
        let d = if pad3 { 0 } else { b64_val(chunk[3])? };
        out.push((a << 2) | (b >> 4));
        if !pad2 {
            out.push((b << 4) | (c >> 2));
        }
        if !pad3 {
            out.push((c << 6) | d);
        }
    }
    Some(out)
}

fn b64_val(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub(crate) fn obs(
    key: impl Into<String>,
    label: impl Into<String>,
    detail: impl Into<String>,
    source: impl Into<String>,
    observed_at: DateTime<Utc>,
) -> Observation {
    Observation {
        key: key.into(),
        label: label.into(),
        detail: detail.into(),
        source: source.into(),
        observed_at,
    }
}
