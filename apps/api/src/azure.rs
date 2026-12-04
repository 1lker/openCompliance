//! Azure connector: a read-only identity reads the configured subscriptions and the first
//! security tests run on a schedule. Each test records one check per subscription through
//! the connector contract.

pub(crate) mod auth;
pub(crate) mod collect;
pub(crate) mod routes;
pub(crate) mod rules;
pub(crate) mod run;
pub(crate) mod schedule;
pub(crate) mod source;

#[cfg(test)]
mod tests;

use std::{io, path::PathBuf, sync::Arc};

use crate::{access, oidc_routes::setting};

/// Prefix of every Azure connector setting.
const SETTING_PREFIX: &str = "OPEN_COMPLIANCE_AZURE_";

/// Research defaults of the test parameters (audited research, 4 December 2026).
/// `requiredDefenderPlans`: the plans behind the Defender for Cloud recommendations
/// "Microsoft Defender for <service> should be enabled".
pub(crate) const DEFAULT_DEFENDER_PLANS: &[&str] = &[
    "VirtualMachines",
    "SqlServers",
    "SqlServerVirtualMachines",
    "OpenSourceRelationalDatabases",
    "StorageAccounts",
    "AppServices",
    "KeyVaults",
    "Arm",
    "Containers",
    "Dns",
    "Api",
];
/// `acceptedMinimalSeverities`: the Alert notification severities that satisfy the test.
pub(crate) const DEFAULT_ALERT_SEVERITIES: &[&str] = &["High"];
/// `requiredNotifiedRoles`: the roles that must receive alert notifications.
pub(crate) const DEFAULT_NOTIFIED_ROLES: &[&str] = &["Owner"];
/// `minimumTlsVersion`: the lowest minimum TLS version a storage account may have.
pub(crate) const DEFAULT_MINIMUM_TLS_VERSION: &str = "TLS1_2";
/// `internetSourcePrefixes`: the source values that mean any address on the internet. The
/// security rule reference: "Asterisk '*' can also be used to match all source IPs" and the
/// `Internet` service tag; `0.0.0.0/0` is every IPv4 address.
/// https://learn.microsoft.com/en-us/rest/api/virtualnetwork/security-rules/get
pub(crate) const DEFAULT_INTERNET_SOURCES: &[&str] = &["*", "Internet", "0.0.0.0/0"];
/// `rdpPorts` and `sshPorts`: "22 - SSH, 3389 - RDP" in Defender for Cloud just-in-time access.
/// https://learn.microsoft.com/en-us/azure/defender-for-cloud/just-in-time-access-usage
pub(crate) const DEFAULT_RDP_PORTS: &[u16] = &[3389];
pub(crate) const DEFAULT_SSH_PORTS: &[u16] = &[22];
/// `requiredActivityLogCategories`: CIS Microsoft Azure Foundations 2.0.0, 5.1.2, "Check the
/// following categories: Administrative, Alert, Policy, and Security."
pub(crate) const DEFAULT_ACTIVITY_LOG_CATEGORIES: &[&str] =
    &["Administrative", "Alert", "Policy", "Security"];

/// Where the server gets an Azure Resource Manager token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Credentials {
    /// An app registration with a client secret read from a server-side file.
    ClientSecret { client_id: String, file: PathBuf },
    /// An app registration with a certificate and its private key in a PEM file.
    ClientCertificate { client_id: String, file: PathBuf },
    /// The signed-in Azure CLI on the server host, for local use.
    AzureCli,
}

/// Operator parameters of the tests. Every list starts from its documented default; the SQL
/// exception list starts empty, so a server with the allow-Azure-services rule fails until
/// an operator accepts it by name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Parameters {
    pub(crate) defender_plans: Vec<String>,
    pub(crate) alert_severities: Vec<String>,
    pub(crate) notified_roles: Vec<String>,
    pub(crate) minimum_tls_version: String,
    pub(crate) internet_sources: Vec<String>,
    pub(crate) rdp_ports: Vec<u16>,
    pub(crate) ssh_ports: Vec<u16>,
    /// SQL servers on which the allow-Azure-services firewall rule is accepted.
    pub(crate) azure_services_exceptions: Vec<String>,
    pub(crate) activity_log_categories: Vec<String>,
    /// Empty: any destination kind counts.
    pub(crate) activity_log_destinations: Vec<String>,
}

fn owned(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

impl Default for Parameters {
    fn default() -> Self {
        Self {
            defender_plans: owned(DEFAULT_DEFENDER_PLANS),
            alert_severities: owned(DEFAULT_ALERT_SEVERITIES),
            notified_roles: owned(DEFAULT_NOTIFIED_ROLES),
            minimum_tls_version: DEFAULT_MINIMUM_TLS_VERSION.to_owned(),
            internet_sources: owned(DEFAULT_INTERNET_SOURCES),
            rdp_ports: DEFAULT_RDP_PORTS.to_vec(),
            ssh_ports: DEFAULT_SSH_PORTS.to_vec(),
            azure_services_exceptions: Vec::new(),
            activity_log_categories: owned(DEFAULT_ACTIVITY_LOG_CATEGORIES),
            activity_log_destinations: Vec::new(),
        }
    }
}

pub(crate) struct Config {
    pub(crate) workspace: String,
    pub(crate) tenant_id: String,
    /// Subscription IDs in lowercase, sorted, without repeats.
    pub(crate) subscriptions: Vec<String>,
    pub(crate) credentials: Credentials,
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

/// A GUID as Azure prints tenant, subscription and client IDs.
pub(crate) fn valid_guid(value: &str) -> bool {
    let groups: Vec<&str> = value.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(group, length)| group.len() == length)
        && groups
            .iter()
            .all(|group| group.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Destination kinds of a subscription diagnostic setting.
pub(crate) const DESTINATION_KINDS: &[&str] = &["workspace", "storage", "event_hub"];
/// Minimum TLS versions a storage account can require, oldest first.
pub(crate) const TLS_VERSIONS: &[&str] = &["TLS1_0", "TLS1_1", "TLS1_2", "TLS1_3"];
/// Alert severities a security contact can be notified from.
pub(crate) const ALERT_SEVERITIES: &[&str] = &["High", "Medium", "Low"];

impl Config {
    /// Reads the connector settings. None when nothing is set; an error when the settings
    /// are incomplete or malformed, or when the installation has no shared sign-in or is a
    /// public demo, so the server does not start with a connector it must not run.
    /// Credentials themselves are read only when a run starts.
    pub(crate) fn load(
        policy: &access::AccessPolicy,
        shared_oidc: bool,
    ) -> io::Result<Option<Arc<Self>>> {
        Self::from_settings(policy, shared_oidc, |key| {
            setting(&format!("{SETTING_PREFIX}{key}"))
        })
    }

    pub(crate) fn from_settings(
        policy: &access::AccessPolicy,
        shared_oidc: bool,
        read: impl Fn(&str) -> Option<String>,
    ) -> io::Result<Option<Arc<Self>>> {
        let [
            workspace,
            tenant,
            subscriptions,
            client,
            secret_file,
            certificate_file,
        ] = [
            "WORKSPACE",
            "TENANT_ID",
            "SUBSCRIPTIONS",
            "CLIENT_ID",
            "CLIENT_SECRET_FILE",
            "CLIENT_CERTIFICATE_FILE",
        ]
        .map(&read);
        let [
            plans,
            severities,
            roles,
            tls,
            sources,
            rdp,
            ssh,
            exceptions,
            categories,
            destinations,
        ] = [
            "DEFENDER_PLANS",
            "ALERT_SEVERITIES",
            "ALERT_ROLES",
            "MIN_TLS_VERSION",
            "INTERNET_SOURCES",
            "RDP_PORTS",
            "SSH_PORTS",
            "SQL_AZURE_SERVICES_EXCEPTIONS",
            "ACTIVITY_LOG_CATEGORIES",
            "ACTIVITY_LOG_DESTINATIONS",
        ]
        .map(&read);
        let connection = [
            &workspace,
            &tenant,
            &subscriptions,
            &client,
            &secret_file,
            &certificate_file,
        ];
        if connection.iter().all(|value| value.is_none()) {
            return Ok(None);
        }
        let invalid = || io::Error::other("Invalid Azure connector configuration");
        let (Some(workspace), Some(tenant), Some(subscriptions)) =
            (workspace, tenant, subscriptions)
        else {
            return Err(invalid());
        };
        if !shared_oidc
            || policy.public_demo
            || !crate::valid_id(&workspace)
            || workspace == access::DEMO_WORKSPACE
        {
            return Err(invalid());
        }
        let tenant_id = tenant.trim().to_ascii_lowercase();
        if !valid_guid(&tenant_id) {
            return Err(invalid());
        }
        let mut subscriptions: Vec<String> = list(&subscriptions)
            .into_iter()
            .map(|id| id.to_ascii_lowercase())
            .collect();
        subscriptions.sort_unstable();
        subscriptions.dedup();
        if subscriptions.is_empty() || !subscriptions.iter().all(|id| valid_guid(id)) {
            return Err(invalid());
        }
        let file = |value: String| {
            let value = value.trim();
            (!value.is_empty()).then(|| PathBuf::from(value))
        };
        let credentials = match (client, secret_file, certificate_file) {
            (None, None, None) => Credentials::AzureCli,
            (Some(client), Some(secret), None) if valid_guid(client.trim()) => {
                Credentials::ClientSecret {
                    client_id: client.trim().to_ascii_lowercase(),
                    file: file(secret).ok_or_else(invalid)?,
                }
            }
            (Some(client), None, Some(certificate)) if valid_guid(client.trim()) => {
                Credentials::ClientCertificate {
                    client_id: client.trim().to_ascii_lowercase(),
                    file: file(certificate).ok_or_else(invalid)?,
                }
            }
            _ => return Err(invalid()),
        };
        let parameters = parameters([
            plans,
            severities,
            roles,
            tls,
            sources,
            rdp,
            ssh,
            exceptions,
            categories,
            destinations,
        ])
        .ok_or_else(invalid)?;
        Ok(Some(Arc::new(Self {
            workspace,
            tenant_id,
            subscriptions,
            credentials,
            parameters,
        })))
    }
}

fn ports(value: &str) -> Option<Vec<u16>> {
    let ports: Option<Vec<u16>> = list(value)
        .iter()
        .map(|port| port.parse::<u16>().ok().filter(|port| *port > 0))
        .collect();
    ports.filter(|ports| !ports.is_empty())
}

fn one_of(values: Vec<String>, allowed: &[&str]) -> Option<Vec<String>> {
    values
        .into_iter()
        .map(|value| {
            allowed
                .iter()
                .find(|known| known.eq_ignore_ascii_case(&value))
                .map(|known| (*known).to_owned())
        })
        .collect()
}

fn parameters(values: [Option<String>; 10]) -> Option<Parameters> {
    let [
        plans,
        severities,
        roles,
        tls,
        sources,
        rdp,
        ssh,
        exceptions,
        categories,
        destinations,
    ] = values;
    let mut parameters = Parameters::default();
    let non_empty = |value: String| Some(list(&value)).filter(|items| !items.is_empty());
    if let Some(plans) = plans {
        parameters.defender_plans = non_empty(plans)?;
    }
    if let Some(severities) = severities {
        parameters.alert_severities = one_of(non_empty(severities)?, ALERT_SEVERITIES)?;
    }
    if let Some(roles) = roles {
        parameters.notified_roles = non_empty(roles)?;
    }
    if let Some(tls) = tls {
        parameters.minimum_tls_version =
            one_of(vec![tls.trim().to_owned()], TLS_VERSIONS)?.pop()?;
    }
    if let Some(sources) = sources {
        parameters.internet_sources = non_empty(sources)?;
    }
    if let Some(rdp) = rdp {
        parameters.rdp_ports = ports(&rdp)?;
    }
    if let Some(ssh) = ssh {
        parameters.ssh_ports = ports(&ssh)?;
    }
    if let Some(exceptions) = exceptions {
        parameters.azure_services_exceptions = list(&exceptions);
    }
    if let Some(categories) = categories {
        parameters.activity_log_categories = non_empty(categories)?;
    }
    if let Some(destinations) = destinations {
        parameters.activity_log_destinations = one_of(non_empty(destinations)?, DESTINATION_KINDS)?;
    }
    Some(parameters)
}
