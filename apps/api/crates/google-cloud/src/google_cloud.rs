//! Google Cloud connector: a read-only service account reads the selected projects, or
//! every project of an organization it can see, and the security tests run on a
//! schedule. Each test records one check per project through the connector contract.

pub mod auth;
pub mod collect;
pub mod critical_tests;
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
/// `requiredAuditLogTypes`: Cloud Audit Logs `AuditLogConfig.LogType` values required for
/// Data Access audit logging (Google Cloud IAM `auditConfigs` / `AuditLogConfig` documentation;
/// CIS Google Cloud Platform Foundation Benchmark 2.1).
pub(crate) const DEFAULT_REQUIRED_AUDIT_LOG_TYPES: &[&str] =
    &["ADMIN_READ", "DATA_READ", "DATA_WRITE"];
/// `allowedPublicProtocolPorts`: protocol-ports excluded from Google's `OPEN_FIREWALL`
/// Security Health Analytics finding (Google Cloud Security Command Center SHA findings
/// documentation: ICMP, HTTPS `tcp:443`, and SSH/RDP which have dedicated findings).
pub(crate) const DEFAULT_ALLOWED_PUBLIC_PROTOCOL_PORTS: &[&str] = &[
    "icmp", "sctp:22", "tcp:22", "tcp:443", "tcp:3389", "udp:3389",
];
/// `cloudRunNonPublicIngress`: Cloud Run v2 `IngressTraffic` values that restrict a service
/// from direct public internet ingress (Google Cloud Run v2 API `Service.ingress` documentation).
pub(crate) const DEFAULT_CLOUD_RUN_NON_PUBLIC_INGRESS: &[&str] =
    &["INGRESS_TRAFFIC_INTERNAL_ONLY", "INGRESS_TRAFFIC_NONE"];
/// `functionsNonPublicIngress`: Cloud Functions `IngressSettings` values that restrict
/// invocation to internal VPC traffic only (Google Cloud Functions v1/v2 API `ingressSettings`
/// documentation).
pub(crate) const DEFAULT_FUNCTIONS_NON_PUBLIC_INGRESS: &[&str] = &["ALLOW_INTERNAL_ONLY"];

/// Restricting Cloud Run v2 `IngressTraffic` values accepted for
/// `OPEN_COMPLIANCE_GCP_CLOUD_RUN_NON_PUBLIC_INGRESS`. Public-internet `INGRESS_TRAFFIC_ALL` and
/// `INGRESS_TRAFFIC_UNSPECIFIED` are refused at config load time:
/// https://docs.cloud.google.com/run/docs/reference/rest/v2/IngressTraffic
const ALLOWED_CLOUD_RUN_INGRESS: &[&str] = &[
    "INGRESS_TRAFFIC_INTERNAL_ONLY",
    "INGRESS_TRAFFIC_NONE",
    "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER",
];
/// Restricting Cloud Functions `IngressSettings` values accepted for
/// `OPEN_COMPLIANCE_GCP_FUNCTIONS_NON_PUBLIC_INGRESS`. Public-internet `ALLOW_ALL` and
/// `INGRESS_SETTINGS_UNSPECIFIED` are refused at config load time:
/// https://docs.cloud.google.com/functions/docs/reference/rest/v2/projects.locations.functions#IngressSettings
const ALLOWED_FUNCTIONS_INGRESS: &[&str] = &["ALLOW_INTERNAL_ONLY", "ALLOW_INTERNAL_AND_GCLB"];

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
    /// Cloud Audit Logs `AuditLogConfig.LogType` values required for Data Access audit logging.
    pub required_audit_log_types: Vec<String>,
    /// Protocol-ports permitted in public ingress firewall rules (`proto`, `proto:port`, or
    /// `proto:low-high`).
    pub allowed_public_protocol_ports: Vec<String>,
    /// Firewall rule names explicitly exempted from public ingress checks.
    pub exempt_firewall_rules: Vec<String>,
    /// Cloud Run services served publicly on purpose: listed, not failed.
    pub intentionally_public_services: Vec<String>,
    /// Cloud Run v2 `IngressTraffic` values treated as non-public.
    pub cloud_run_non_public_ingress: Vec<String>,
    /// Cloud Functions served publicly on purpose: listed, not failed.
    pub intentionally_public_functions: Vec<String>,
    /// Cloud Functions `IngressSettings` values treated as non-public.
    pub functions_non_public_ingress: Vec<String>,
    /// Optional minimum number of retained Cloud SQL automated backups.
    pub min_retained_sql_backups: Option<u32>,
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
            required_audit_log_types: DEFAULT_REQUIRED_AUDIT_LOG_TYPES
                .iter()
                .map(|log_type| (*log_type).to_owned())
                .collect(),
            allowed_public_protocol_ports: DEFAULT_ALLOWED_PUBLIC_PROTOCOL_PORTS
                .iter()
                .map(|entry| (*entry).to_owned())
                .collect(),
            exempt_firewall_rules: Vec::new(),
            intentionally_public_services: Vec::new(),
            cloud_run_non_public_ingress: DEFAULT_CLOUD_RUN_NON_PUBLIC_INGRESS
                .iter()
                .map(|ingress| (*ingress).to_owned())
                .collect(),
            intentionally_public_functions: Vec::new(),
            functions_non_public_ingress: DEFAULT_FUNCTIONS_NON_PUBLIC_INGRESS
                .iter()
                .map(|ingress| (*ingress).to_owned())
                .collect(),
            min_retained_sql_backups: None,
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

fn non_empty_enum_list(value: &str, key: &str, allowed: &[&str]) -> io::Result<Vec<String>> {
    let mut items: Vec<String> = list(value)
        .into_iter()
        .map(|item| item.to_ascii_uppercase())
        .collect();
    items.sort_unstable();
    items.dedup();
    if items.is_empty() || !items.iter().all(|item| allowed.contains(&item.as_str())) {
        return Err(io::Error::other(format!(
            "OPEN_COMPLIANCE_GCP_{key} must list one or more of: {}",
            allowed.join(", ")
        )));
    }
    Ok(items)
}

/// Normalizes a Compute Engine firewall `IPProtocol` token (trimmed, lowercase) by mapping
/// documented IANA protocol numbers to their canonical names.
///
/// Compute Engine VPC firewall named IP protocols and IANA protocol numbers:
/// - https://cloud.google.com/firewall/docs/firewalls#protocols_and_ports
/// - https://cloud.google.com/compute/docs/reference/rest/v1/firewalls
/// - https://www.iana.org/assignments/protocol-numbers/protocol-numbers.xhtml
pub(crate) fn normalize_firewall_protocol(raw: &str) -> Option<String> {
    let token = essential_eight_constants::normalize_token_lower(raw)?;
    Some(match token.as_str() {
        "1" => "icmp".to_owned(),
        "4" => "ipip".to_owned(),
        "6" => "tcp".to_owned(),
        "17" => "udp".to_owned(),
        "50" => "esp".to_owned(),
        "51" => "ah".to_owned(),
        "58" => "icmpv6".to_owned(),
        "132" => "sctp".to_owned(),
        _ => token,
    })
}

/// Protocols that accept destination ports in Compute Engine firewall rules and Security Health
/// Analytics `OPEN_FIREWALL` / `OPEN_SSH_PORT` / `OPEN_RDP_PORT` specs (`tcp`, `udp`, `sctp`).
/// `all` and non-port protocols (`icmp`, `ipip`, `esp`, `ah`, `icmpv6`, etc.) do not take ports:
/// https://cloud.google.com/firewall/docs/firewalls#protocols_and_ports
pub(crate) const PORT_BEARING_FIREWALL_PROTOCOLS: &[&str] = &["tcp", "udp", "sctp"];

fn is_valid_protocol_name(proto: &str) -> bool {
    !proto.is_empty()
        && !proto.starts_with('-')
        && !proto.ends_with('-')
        && proto
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn parse_port_u16(raw: &str) -> Option<u16> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u16>().ok()
}

fn parse_protocol_port_entry(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return None;
    }
    match trimmed.split_once(':') {
        None => {
            let proto = normalize_firewall_protocol(trimmed)?;
            is_valid_protocol_name(&proto).then_some(proto)
        }
        Some((raw_proto, raw_ports)) => {
            let proto = normalize_firewall_protocol(raw_proto)?;
            if !PORT_BEARING_FIREWALL_PROTOCOLS.contains(&proto.as_str()) {
                return None;
            }
            if let Some((low, high)) = raw_ports.split_once('-') {
                let low = parse_port_u16(low)?;
                let high = parse_port_u16(high)?;
                (low <= high).then(|| format!("{proto}:{low}-{high}"))
            } else {
                let port = parse_port_u16(raw_ports)?;
                Some(format!("{proto}:{port}"))
            }
        }
    }
}

fn parse_protocol_ports(value: &str, key: &str) -> io::Result<Vec<String>> {
    let raw_items = list(value);
    if raw_items.is_empty() {
        return Err(io::Error::other(format!(
            "OPEN_COMPLIANCE_GCP_{key} must list at least one protocol or protocol:port"
        )));
    }
    let mut normalized = Vec::with_capacity(raw_items.len());
    for item in raw_items {
        let parsed = parse_protocol_port_entry(&item).ok_or_else(|| {
            io::Error::other(format!(
                "OPEN_COMPLIANCE_GCP_{key} contains malformed protocol/port entry: {item}"
            ))
        })?;
        normalized.push(parsed);
    }
    normalized.sort_unstable();
    normalized.dedup();
    Ok(normalized)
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
        let critical_optional = [
            "REQUIRED_AUDIT_LOG_TYPES",
            "ALLOWED_PUBLIC_PROTOCOL_PORTS",
            "EXEMPT_FIREWALL_RULES",
            "PUBLIC_CLOUD_RUN_SERVICES",
            "CLOUD_RUN_NON_PUBLIC_INGRESS",
            "PUBLIC_FUNCTIONS",
            "FUNCTIONS_NON_PUBLIC_INGRESS",
            "SQL_MIN_RETAINED_BACKUPS",
        ]
        .map(&read);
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
        .chain(critical_optional.iter())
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
            required_audit_log_types,
            allowed_public_protocol_ports,
            exempt_firewall_rules,
            public_cloud_run_services,
            cloud_run_non_public_ingress,
            public_functions,
            functions_non_public_ingress,
            sql_min_retained_backups,
        ] = critical_optional;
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
        if let Some(log_types) = required_audit_log_types {
            parameters.required_audit_log_types = non_empty_enum_list(
                &log_types,
                "REQUIRED_AUDIT_LOG_TYPES",
                DEFAULT_REQUIRED_AUDIT_LOG_TYPES,
            )?;
        }
        if let Some(protocol_ports) = allowed_public_protocol_ports {
            parameters.allowed_public_protocol_ports =
                parse_protocol_ports(&protocol_ports, "ALLOWED_PUBLIC_PROTOCOL_PORTS")?;
        }
        if let Some(rules) = exempt_firewall_rules {
            parameters.exempt_firewall_rules =
                essential_eight_constants::normalize_list_lower(&list(&rules));
        }
        if let Some(services) = public_cloud_run_services {
            parameters.intentionally_public_services =
                essential_eight_constants::normalize_list_lower(&list(&services));
        }
        if let Some(ingress) = cloud_run_non_public_ingress {
            parameters.cloud_run_non_public_ingress = non_empty_enum_list(
                &ingress,
                "CLOUD_RUN_NON_PUBLIC_INGRESS",
                ALLOWED_CLOUD_RUN_INGRESS,
            )?;
        }
        if let Some(functions) = public_functions {
            parameters.intentionally_public_functions =
                essential_eight_constants::normalize_list_lower(&list(&functions));
        }
        if let Some(ingress) = functions_non_public_ingress {
            parameters.functions_non_public_ingress = non_empty_enum_list(
                &ingress,
                "FUNCTIONS_NON_PUBLIC_INGRESS",
                ALLOWED_FUNCTIONS_INGRESS,
            )?;
        }
        if let Some(backups) = sql_min_retained_backups {
            parameters.min_retained_sql_backups = Some(positive_u32(
                &backups,
                "SQL_MIN_RETAINED_BACKUPS",
                "backups",
            )?);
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
