//! Google Cloud connector: a read-only service account reads the selected projects, or
//! every project of an organization it can see, and the first security tests run on a
//! schedule. Each test records one check per project through the connector contract.

pub(crate) mod auth;
pub(crate) mod collect;
pub(crate) mod routes;
pub(crate) mod rules;
pub(crate) mod run;
pub(crate) mod schedule;
pub(crate) mod source;

#[cfg(test)]
mod tests;

use std::{io, sync::Arc};

use crate::{access, oidc_routes::setting};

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
pub(crate) enum Scope {
    /// The listed projects, for an account with no organization.
    Projects(Vec<String>),
    /// Every active project under the organization that the service account can see.
    Organization(String),
}

/// Operator parameters of the tests, with the research defaults.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Parameters {
    pub(crate) max_key_age_days: i64,
    pub(crate) public_source_ranges: Vec<String>,
    /// Buckets served publicly on purpose: listed, not failed.
    pub(crate) intentionally_public_buckets: Vec<String>,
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
        }
    }
}

pub(crate) struct Config {
    pub(crate) workspace: String,
    pub(crate) scope: Scope,
    pub(crate) credentials: auth::Credentials,
    pub(crate) parameters: Parameters,
}

fn list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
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
    pub(crate) fn load(
        policy: &access::AccessPolicy,
        shared_oidc: bool,
    ) -> io::Result<Option<Arc<Self>>> {
        Self::from_settings(policy, shared_oidc, |key| {
            setting(&format!("OPEN_COMPLIANCE_GCP_{key}"))
        })
    }

    pub(crate) fn from_settings(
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
        if [
            &workspace,
            &projects,
            &organization,
            &service_account,
            &credentials_file,
        ]
        .iter()
        .chain(optional.iter().collect::<Vec<_>>().iter())
        .all(|value| value.is_none())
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
        Ok(Some(Arc::new(Self {
            workspace,
            scope,
            credentials,
            parameters,
        })))
    }
}
