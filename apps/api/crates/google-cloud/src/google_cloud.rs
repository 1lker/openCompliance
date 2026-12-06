//! Google Cloud connector: a read-only service account reads the selected projects, or
//! every project of an organization it can see, and the security tests run on a
//! schedule. Each test records one check per project through the connector contract.

pub mod auth;
pub mod collect;
pub mod essential_eight;
pub mod essential_eight_constants;
pub mod routes;
pub mod rules;
pub mod run;
pub mod schedule;
pub mod source;

use std::{io, sync::Arc};

use crate::{access, config::setting};

/// Google's project ID format: 6 to 30 lowercase letters, digits or hyphens, starting
/// with a letter and not ending with a hyphen.
const PROJECT_ID_MIN: usize = 6;
const PROJECT_ID_MAX: usize = 30;

/// Research defaults of the test parameters (Google's Security Health Analytics findings
/// page, read 4 December 2026).
/// `maxServiceAccountKeyAgeDays`: SERVICE_ACCOUNT_KEY_NOT_ROTATED, CIS GCP 3.0 1.7.
pub(crate) const DEFAULT_MAX_KEY_AGE_DAYS: i64 = 90;
/// `publicSourceRanges`: the first condition of OPEN_FIREWALL.
pub(crate) const DEFAULT_PUBLIC_SOURCE_RANGES: &[&str] = &["0.0.0.0/0"];
/// `sshProtocolPorts`: the protocol-ports OPEN_SSH_PORT checks.
pub(crate) const SSH_PROTOCOL_PORTS: &[&str] = &["TCP:22", "SCTP:22"];
/// `rdpProtocolPorts`: the protocol-ports OPEN_RDP_PORT checks.
pub(crate) const RDP_PROTOCOL_PORTS: &[&str] = &["TCP:3389", "UDP:3389"];

/// Which projects the connector reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    /// The listed projects, for an account with no organization.
    Projects(Vec<String>),
    /// Every active project under the organization that the service account can see.
    Organization(String),
}

/// Operator parameters of the tests. Baseline parameters carry their research defaults;
/// Essential Eight parameters whose ISM controls state no fixed number default to `None`
/// (unset -> `insufficient_evidence`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parameters {
    pub max_key_age_days: i64,
    pub public_source_ranges: Vec<String>,
    /// Buckets served publicly on purpose: listed, not failed.
    pub intentionally_public_buckets: Vec<String>,
    /// Approved backup administrator IAM principals (ISM-1705/1706/1707/1812/1813/1814).
    pub approved_backup_admin_principals: Option<Vec<String>>,
    /// Designated VM Manager OS Policy Assignment IDs enforcing application control (ISM-1490/1656).
    pub app_control_policy_assignment_ids: Option<Vec<String>>,
    /// Operator-configured vendor-supported N/N-1 OS releases (`<shortName>:<version>`) (ISM-1407/1501).
    pub supported_os_releases: Option<Vec<String>>,
    /// Operator-configured vendor-unsupported or older-than-N-1 OS releases (ISM-1407/1501).
    pub unsupported_os_releases: Option<Vec<String>>,
    /// Minimum backup retention period in days for Backup and DR plans (ISM-1511) and optional
    /// floor for BackupVault / Cloud Storage immutability locks (ISM-1708).
    pub min_backup_retention_days: Option<u32>,
    /// Maximum age in hours of the latest successful Backup and DR backup (ISM-1511).
    pub max_backup_age_hours: Option<u32>,
    /// Maximum interval in days between completed Backup and DR restore operations (ISM-1515).
    pub restore_test_interval_days: Option<u32>,
    /// Whether BackupVaults must use Customer-Managed Encryption Keys (CMEK) (ISM-1811).
    pub require_backup_vault_cmek: Option<bool>,
    /// Allowed Google Cloud locations for BackupVault resilience/isolation (ISM-1811).
    pub allowed_backup_vault_locations: Option<Vec<String>>,
    /// Lookback window in hours for centralised application control logs in Cloud Logging (ISM-1660).
    pub app_control_log_window_hours: Option<u32>,
    /// Designated backup Cloud Storage bucket names that must enforce Bucket Lock (ISM-1708).
    pub backup_buckets: Option<Vec<String>>,
    /// Operator-configured supported Cloud Functions, App Engine, and GKE runtimes (ISM-1905).
    pub supported_online_service_runtimes: Option<Vec<String>>,
    /// Operator-configured unsupported Cloud Functions, App Engine, and GKE runtimes (ISM-1905).
    pub unsupported_online_service_runtimes: Option<Vec<String>>,
}

impl Default for Parameters {
    fn default() -> Self {
        Self {
            max_key_age_days: DEFAULT_MAX_KEY_AGE_DAYS,
            public_source_ranges: DEFAULT_PUBLIC_SOURCE_RANGES
                .iter()
                .map(|range| (*range).to_owned())
                .collect(),
            intentionally_public_buckets: Vec::new(),
            approved_backup_admin_principals: None,
            app_control_policy_assignment_ids: None,
            supported_os_releases: None,
            unsupported_os_releases: None,
            min_backup_retention_days: None,
            max_backup_age_hours: None,
            restore_test_interval_days: None,
            require_backup_vault_cmek: None,
            allowed_backup_vault_locations: None,
            app_control_log_window_hours: None,
            backup_buckets: None,
            supported_online_service_runtimes: None,
            unsupported_online_service_runtimes: None,
        }
    }
}

pub struct Config {
    pub workspace: String,
    pub scope: Scope,
    pub credentials: auth::Credentials,
    pub parameters: Parameters,
}

fn list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

fn non_empty_normalized_list(value: &str, key: &str) -> io::Result<Vec<String>> {
    let items = essential_eight_constants::normalize_list_lower(&list(value));
    if items.is_empty() {
        return Err(io::Error::other(format!(
            "OPEN_COMPLIANCE_GCP_{key} must list at least one value"
        )));
    }
    Ok(items)
}

fn positive_u32(value: &str, key: &str, unit: &str) -> io::Result<u32> {
    value
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|parsed| *parsed > 0)
        .ok_or_else(|| {
            io::Error::other(format!(
                "OPEN_COMPLIANCE_GCP_{key} must be a positive number of {unit}"
            ))
        })
}

fn parse_bool(value: &str, key: &str) -> io::Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(io::Error::other(format!(
            "OPEN_COMPLIANCE_GCP_{key} must be true or false"
        ))),
    }
}

pub(crate) fn valid_project_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    (PROJECT_ID_MIN..=PROJECT_ID_MAX).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[bytes.len() - 1] != b'-'
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn valid_organization_id(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

fn valid_service_account(value: &str) -> bool {
    value.split_once('@').is_some_and(|(name, domain)| {
        !name.is_empty() && domain.contains('.') && !value.contains(char::is_whitespace)
    })
}

impl Config {
    /// Reads the connector settings. None when nothing is set; an error naming the setting
    /// or the reason when the settings are incomplete or malformed, so the server does not
    /// start with a half-configured connector. Credentials themselves are read only when a run starts.
    /// Like the other connectors that hold provider credentials, Google Cloud refuses to
    /// configure without shared OIDC sign-in and in public demo mode.
    pub fn load(policy: &access::AccessPolicy, shared_oidc: bool) -> io::Result<Option<Arc<Self>>> {
        Self::from_settings(policy, shared_oidc, |key| {
            setting(&format!("OPEN_COMPLIANCE_GCP_{key}"))
        })
    }

    pub fn from_settings(
        policy: &access::AccessPolicy,
        shared_oidc: bool,
        read: impl Fn(&str) -> Option<String>,
    ) -> io::Result<Option<Arc<Self>>> {
        let keys = [
            "WORKSPACE",
            "PROJECTS",
            "ORGANIZATION_ID",
            "SERVICE_ACCOUNT",
            "CREDENTIALS_FILE",
        ];
        let [
            workspace,
            projects,
            organization,
            service_account,
            credentials_file,
        ] = keys.map(&read);
        let optional = ["MAX_KEY_AGE_DAYS", "PUBLIC_SOURCE_RANGES", "PUBLIC_BUCKETS"].map(&read);
        let e8_optional = [
            "APPROVED_BACKUP_ADMIN_PRINCIPALS",
            "APP_CONTROL_POLICY_ASSIGNMENT_IDS",
            "SUPPORTED_OS_RELEASES",
            "UNSUPPORTED_OS_RELEASES",
            "MIN_BACKUP_RETENTION_DAYS",
            "MAX_BACKUP_AGE_HOURS",
            "RESTORE_TEST_INTERVAL_DAYS",
            "REQUIRE_BACKUP_VAULT_CMEK",
            "ALLOWED_BACKUP_VAULT_LOCATIONS",
            "APP_CONTROL_LOG_WINDOW_HOURS",
            "BACKUP_BUCKETS",
            "SUPPORTED_ONLINE_SERVICE_RUNTIMES",
            "UNSUPPORTED_ONLINE_SERVICE_RUNTIMES",
        ]
        .map(&read);
        if [
            &workspace,
            &projects,
            &organization,
            &service_account,
            &credentials_file,
        ]
        .into_iter()
        .chain(optional.iter())
        .chain(e8_optional.iter())
        .all(Option::is_none)
        {
            return Ok(None);
        }
        let refused = |reason: &str| io::Error::other(reason.to_owned());
        if policy.public_demo {
            return Err(refused("Google Cloud is unavailable in public demo mode"));
        }
        if !shared_oidc {
            return Err(refused(
                "configure shared OIDC sign-in before enabling Google Cloud",
            ));
        }
        let workspace = workspace
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                refused("set OPEN_COMPLIANCE_GCP_WORKSPACE to the ID of a private workspace")
            })?;
        let scope = match (projects, organization) {
            (Some(projects), None) => {
                let mut ids = list(&projects);
                ids.sort_unstable();
                ids.dedup();
                if ids.is_empty() || !ids.iter().all(|id| valid_project_id(id)) {
                    return Err(refused(
                        "OPEN_COMPLIANCE_GCP_PROJECTS must list Google Cloud project IDs: 6 to 30 lowercase letters, digits or hyphens, starting with a letter",
                    ));
                }
                Scope::Projects(ids)
            }
            (None, Some(organization)) => {
                if !valid_organization_id(organization.trim()) {
                    return Err(refused(
                        "OPEN_COMPLIANCE_GCP_ORGANIZATION_ID must be the numeric organization ID",
                    ));
                }
                Scope::Organization(organization.trim().to_owned())
            }
            _ => {
                return Err(refused(
                    "set exactly one of OPEN_COMPLIANCE_GCP_PROJECTS and OPEN_COMPLIANCE_GCP_ORGANIZATION_ID",
                ));
            }
        };
        let credentials = match (service_account, credentials_file) {
            (Some(account), None) => {
                if !valid_service_account(account.trim()) {
                    return Err(refused(
                        "OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT must be the service account's email address",
                    ));
                }
                auth::Credentials::Impersonate {
                    service_account: account.trim().to_owned(),
                }
            }
            (None, Some(file)) if !file.trim().is_empty() => {
                auth::Credentials::KeyFile(file.trim().into())
            }
            _ => {
                return Err(refused(
                    "set exactly one of OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT and OPEN_COMPLIANCE_GCP_CREDENTIALS_FILE",
                ));
            }
        };
        let [max_age, ranges, buckets] = optional;
        let [
            approved_backup_admins,
            app_control_assignments,
            supported_os,
            unsupported_os,
            min_backup_retention,
            max_backup_age,
            restore_test_interval,
            require_cmek,
            allowed_vault_locations,
            app_control_log_window,
            backup_buckets,
            supported_runtimes,
            unsupported_runtimes,
        ] = e8_optional;
        let mut parameters = Parameters::default();
        if let Some(days) = max_age {
            parameters.max_key_age_days = days
                .trim()
                .parse::<i64>()
                .ok()
                .filter(|days| *days > 0)
                .ok_or_else(|| {
                    refused(
                        "OPEN_COMPLIANCE_GCP_MAX_KEY_AGE_DAYS must be a positive number of days",
                    )
                })?;
        }
        if let Some(ranges) = ranges {
            parameters.public_source_ranges = list(&ranges);
            if parameters.public_source_ranges.is_empty() {
                return Err(refused(
                    "OPEN_COMPLIANCE_GCP_PUBLIC_SOURCE_RANGES must list at least one source range",
                ));
            }
        }
        if let Some(buckets) = buckets {
            parameters.intentionally_public_buckets = list(&buckets);
        }
        if let Some(principals) = approved_backup_admins {
            parameters.approved_backup_admin_principals = Some(non_empty_normalized_list(
                &principals,
                "APPROVED_BACKUP_ADMIN_PRINCIPALS",
            )?);
        }
        if let Some(assignments) = app_control_assignments {
            parameters.app_control_policy_assignment_ids = Some(non_empty_normalized_list(
                &assignments,
                "APP_CONTROL_POLICY_ASSIGNMENT_IDS",
            )?);
        }
        if let Some(releases) = supported_os {
            parameters.supported_os_releases = Some(non_empty_normalized_list(
                &releases,
                "SUPPORTED_OS_RELEASES",
            )?);
        }
        if let Some(releases) = unsupported_os {
            parameters.unsupported_os_releases = Some(non_empty_normalized_list(
                &releases,
                "UNSUPPORTED_OS_RELEASES",
            )?);
        }
        if let Some(days) = min_backup_retention {
            parameters.min_backup_retention_days =
                Some(positive_u32(&days, "MIN_BACKUP_RETENTION_DAYS", "days")?);
        }
        if let Some(hours) = max_backup_age {
            parameters.max_backup_age_hours =
                Some(positive_u32(&hours, "MAX_BACKUP_AGE_HOURS", "hours")?);
        }
        if let Some(days) = restore_test_interval {
            parameters.restore_test_interval_days =
                Some(positive_u32(&days, "RESTORE_TEST_INTERVAL_DAYS", "days")?);
        }
        if let Some(flag) = require_cmek {
            parameters.require_backup_vault_cmek =
                Some(parse_bool(&flag, "REQUIRE_BACKUP_VAULT_CMEK")?);
        }
        if let Some(locations) = allowed_vault_locations {
            parameters.allowed_backup_vault_locations = Some(non_empty_normalized_list(
                &locations,
                "ALLOWED_BACKUP_VAULT_LOCATIONS",
            )?);
        }
        if let Some(hours) = app_control_log_window {
            parameters.app_control_log_window_hours = Some(positive_u32(
                &hours,
                "APP_CONTROL_LOG_WINDOW_HOURS",
                "hours",
            )?);
        }
        if let Some(buckets) = backup_buckets {
            parameters.backup_buckets =
                Some(non_empty_normalized_list(&buckets, "BACKUP_BUCKETS")?);
        }
        if let Some(runtimes) = supported_runtimes {
            parameters.supported_online_service_runtimes = Some(non_empty_normalized_list(
                &runtimes,
                "SUPPORTED_ONLINE_SERVICE_RUNTIMES",
            )?);
        }
        if let Some(runtimes) = unsupported_runtimes {
            parameters.unsupported_online_service_runtimes = Some(non_empty_normalized_list(
                &runtimes,
                "UNSUPPORTED_ONLINE_SERVICE_RUNTIMES",
            )?);
        }
        Ok(Some(Arc::new(Self {
            workspace,
            scope,
            credentials,
            parameters,
        })))
    }
}
