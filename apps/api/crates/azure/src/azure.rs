//! Azure connector: a read-only identity reads the configured subscriptions and the security
//! tests run on a schedule. Each test records one check per subscription through the connector
//! contract.

pub mod accounts;
mod assets;
pub mod auth;
pub mod collect;
pub mod collect_immutability;
pub mod constants;
pub mod groups;
pub mod routes;
pub mod rules;
pub mod run;
pub mod schedule;
pub mod source;
pub mod subscriptions;

#[cfg(test)]
mod tests;

use std::{io, path::PathBuf, sync::Arc};

use crate::{access, config::setting};

/// Prefix of every Azure connector setting.
const SETTING_PREFIX: &str = "OPEN_COMPLIANCE_AZURE_";

/// Research defaults of the test parameters (audited research, 4 December 2026).
/// `requiredDefenderPlans`: the plans behind the Defender for Cloud recommendations
/// "Microsoft Defender for <service> should be enabled".
pub const DEFAULT_DEFENDER_PLANS: &[&str] = &[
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
/// `acceptedMinimalSeverities`: the Alert notification severities that satisfy the test. A
/// contact's minimal severity is a threshold: it is sent every alert at or above it, so it
/// passes when it is at or below the most severe accepted value.
pub const DEFAULT_ALERT_SEVERITIES: &[&str] = &["High"];
/// `requiredNotifiedRoles`: the roles that must receive alert notifications.
pub(crate) const DEFAULT_NOTIFIED_ROLES: &[&str] = &["Owner"];
/// `minimumTlsVersion`: the lowest minimum TLS version a storage account may have.
pub(crate) const DEFAULT_MINIMUM_TLS_VERSION: &str = "TLS1_2";
/// `internetSourcePrefixes`: the source values that mean any address on the internet. The
/// security rule reference: "Asterisk '*' can also be used to match all source IPs" and the
/// `Internet` service tag; `0.0.0.0/0` is every IPv4 address and `::/0` every IPv6
/// address.
/// https://learn.microsoft.com/en-us/rest/api/virtualnetwork/security-rules/get
pub(crate) const DEFAULT_INTERNET_SOURCES: &[&str] = &["*", "Internet", "0.0.0.0/0", "::/0"];
/// The default before IPv6 was added. A setting that only repeats it reads as the default.
const FORMER_INTERNET_SOURCES: &[&str] = &["*", "Internet", "0.0.0.0/0"];
/// `rdpPorts` and `sshPorts`: "22 - SSH, 3389 - RDP" in Defender for Cloud just-in-time access.
/// https://learn.microsoft.com/en-us/azure/defender-for-cloud/just-in-time-access-usage
pub(crate) const DEFAULT_RDP_PORTS: &[u16] = &[3389];
pub(crate) const DEFAULT_SSH_PORTS: &[u16] = &[22];
/// `requiredActivityLogCategories`: CIS Microsoft Azure Foundations 2.0.0, 5.1.2, "Check the
/// following categories: Administrative, Alert, Policy, and Security."
pub(crate) const DEFAULT_ACTIVITY_LOG_CATEGORIES: &[&str] =
    &["Administrative", "Alert", "Policy", "Security"];
/// `maxSubscriptionOwners`: Defender for Cloud recommendation "A maximum of 3 owners should be
/// designated for subscriptions".
/// https://learn.microsoft.com/en-us/azure/defender-for-cloud/recommendations-reference-identity-access
pub const DEFAULT_MAX_SUBSCRIPTION_OWNERS: u32 = 3;

/// Where the server gets an Azure Resource Manager token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Credentials {
    /// An app registration with a client secret read from a server-side file.
    ClientSecret { client_id: String, file: PathBuf },
    /// An app registration with a certificate and its private key in a PEM file.
    ClientCertificate { client_id: String, file: PathBuf },
    /// The signed-in Azure CLI on the server host, for local use.
    AzureCli,
}

/// Operator parameters of the core Azure tests. Lists with a documented research default start
/// from it; Essential Eight organisation-specific parameters are stored per workspace as test
/// settings (see [`rules::PARAMETERS`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parameters {
    pub defender_plans: Vec<String>,
    pub alert_severities: Vec<String>,
    pub notified_roles: Vec<String>,
    pub minimum_tls_version: String,
    pub internet_sources: Vec<String>,
    pub rdp_ports: Vec<u16>,
    pub ssh_ports: Vec<u16>,
    /// SQL servers on which the allow-Azure-services firewall rule is accepted.
    pub azure_services_exceptions: Vec<String>,
    pub activity_log_categories: Vec<String>,
    /// Empty: any destination kind counts.
    pub activity_log_destinations: Vec<String>,
    pub max_subscription_owners: u32,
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
            max_subscription_owners: DEFAULT_MAX_SUBSCRIPTION_OWNERS,
        }
    }
}

pub struct Config {
    pub workspace: String,
    pub tenant_id: String,
    /// Subscription IDs in lowercase, sorted, without repeats.
    pub subscriptions: Vec<String>,
    pub credentials: Credentials,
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

/// A GUID as Azure prints tenant, subscription and client IDs.
pub(crate) use open_compliance_connectors::microsoft_graph::valid_guid;

/// Destination kinds of a subscription diagnostic setting.
pub(crate) const DESTINATION_KINDS: &[&str] = &["workspace", "storage", "event_hub"];
/// Minimum TLS versions a storage account can require, oldest first.
pub(crate) const TLS_VERSIONS: &[&str] = &["TLS1_0", "TLS1_1", "TLS1_2", "TLS1_3"];
/// Alert severities a security contact can be notified from, most severe first.
pub(crate) const ALERT_SEVERITIES: &[&str] = &["High", "Medium", "Low"];

impl Config {
    /// Reads the connector settings. None when nothing is set; an error when the settings
    /// are incomplete or malformed, or when the installation has no shared sign-in or is a
    /// public demo. The server then leaves the connector off and logs why, and Setup check fails
    /// with the reason. Credentials themselves are read only when a run starts.
    pub fn load(policy: &access::AccessPolicy, shared_oidc: bool) -> io::Result<Option<Arc<Self>>> {
        Self::from_settings(policy, shared_oidc, |key| {
            setting(&format!("{SETTING_PREFIX}{key}"))
        })
    }

    pub fn from_settings(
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
            use_azure_cli,
        ] = [
            "WORKSPACE",
            "TENANT_ID",
            "SUBSCRIPTIONS",
            "CLIENT_ID",
            "CLIENT_SECRET_FILE",
            "CLIENT_CERTIFICATE_FILE",
            "USE_AZURE_CLI",
        ]
        .map(&read);
        let core_params = [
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
            "MAX_SUBSCRIPTION_OWNERS",
        ]
        .map(&read);
        let use_azure_cli = parse_use_azure_cli(use_azure_cli.as_deref())?;
        let connection = [
            &workspace,
            &tenant,
            &subscriptions,
            &client,
            &secret_file,
            &certificate_file,
        ];
        if connection.iter().all(|value| value.is_none()) && !use_azure_cli {
            return Ok(None);
        }
        if policy.public_demo {
            return Err(io::Error::other(
                "the Azure connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Azure connector",
            ));
        }
        let workspace = workspace
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid(
                    "WORKSPACE",
                    "must name the workspace that owns the connector",
                )
            })?;
        let tenant_id = tenant
            .map(|tenant| tenant.trim().to_ascii_lowercase())
            .filter(|tenant| valid_guid(tenant))
            .ok_or_else(|| invalid("TENANT_ID", "must be the tenant ID, a GUID"))?;
        let mut subscriptions: Vec<String> = list(subscriptions.as_deref().unwrap_or_default())
            .into_iter()
            .map(|id| id.to_ascii_lowercase())
            .collect();
        subscriptions.sort_unstable();
        subscriptions.dedup();
        if subscriptions.is_empty() || !subscriptions.iter().all(|id| valid_guid(id)) {
            return Err(invalid(
                "SUBSCRIPTIONS",
                "must list one or more subscription IDs, separated by commas",
            ));
        }
        let credentials = credentials(client, secret_file, certificate_file, use_azure_cli)?;
        let parameters = parameters(core_params)?;
        Ok(Some(Arc::new(Self {
            workspace,
            tenant_id,
            subscriptions,
            credentials,
            parameters,
        })))
    }
}

/// A refusal that names the setting at fault.
fn invalid(key: &str, problem: &str) -> io::Error {
    io::Error::other(format!("{SETTING_PREFIX}{key} {problem}"))
}

/// Parses `OPEN_COMPLIANCE_AZURE_USE_AZURE_CLI` as an explicit boolean opt-in.
fn parse_use_azure_cli(raw: Option<&str>) -> io::Result<bool> {
    match raw.map(str::trim) {
        None => Ok(false),
        Some(value) if value.eq_ignore_ascii_case("true") || value == "1" => Ok(true),
        Some(value) if value.eq_ignore_ascii_case("false") || value == "0" => Ok(false),
        Some(_) => Err(invalid("USE_AZURE_CLI", "must be true, false, 1, or 0")),
    }
}

/// The credential source: an app registration with exactly one of a secret or a certificate
/// file, or the host's Azure CLI login when `OPEN_COMPLIANCE_AZURE_USE_AZURE_CLI=true`.
fn credentials(
    client: Option<String>,
    secret_file: Option<String>,
    certificate_file: Option<String>,
    use_azure_cli: bool,
) -> io::Result<Credentials> {
    let file = |key: &str, value: String| {
        let value = value.trim();
        (!value.is_empty())
            .then(|| PathBuf::from(value))
            .ok_or_else(|| invalid(key, "must name a file on the server"))
    };
    let client_id = |client: Option<String>| {
        client
            .map(|client| client.trim().to_ascii_lowercase())
            .filter(|client| valid_guid(client))
            .ok_or_else(|| {
                invalid(
                    "CLIENT_ID",
                    "must be the application (client) ID, a GUID, when a secret or certificate file is set",
                )
            })
    };
    if use_azure_cli {
        if client.is_some() || secret_file.is_some() || certificate_file.is_some() {
            return Err(invalid(
                "USE_AZURE_CLI",
                "cannot be set together with OPEN_COMPLIANCE_AZURE_CLIENT_ID, OPEN_COMPLIANCE_AZURE_CLIENT_SECRET_FILE, or OPEN_COMPLIANCE_AZURE_CLIENT_CERTIFICATE_FILE",
            ));
        }
        return Ok(Credentials::AzureCli);
    }
    match (client, secret_file, certificate_file) {
        (None, None, None) => Err(invalid(
            "CLIENT_ID",
            "and OPEN_COMPLIANCE_AZURE_CLIENT_SECRET_FILE or OPEN_COMPLIANCE_AZURE_CLIENT_CERTIFICATE_FILE are required, or set OPEN_COMPLIANCE_AZURE_USE_AZURE_CLI=true to use the Azure CLI login on this host",
        )),
        (_, Some(_), Some(_)) => Err(invalid(
            "CLIENT_SECRET_FILE",
            "and OPEN_COMPLIANCE_AZURE_CLIENT_CERTIFICATE_FILE are both set; set only one",
        )),
        (client, Some(secret), None) => Ok(Credentials::ClientSecret {
            client_id: client_id(client)?,
            file: file("CLIENT_SECRET_FILE", secret)?,
        }),
        (client, None, Some(certificate)) => Ok(Credentials::ClientCertificate {
            client_id: client_id(client)?,
            file: file("CLIENT_CERTIFICATE_FILE", certificate)?,
        }),
        (Some(_), None, None) => Err(invalid(
            "CLIENT_ID",
            "needs OPEN_COMPLIANCE_AZURE_CLIENT_SECRET_FILE or OPEN_COMPLIANCE_AZURE_CLIENT_CERTIFICATE_FILE",
        )),
    }
}

/// The ports of a list; an emptied list (only separators) is empty.
fn ports(value: &str) -> Option<Vec<u16>> {
    list(value)
        .iter()
        .map(|port| port.parse::<u16>().ok().filter(|port| *port > 0))
        .collect()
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

fn positive_u32(key: &str, value: &str) -> io::Result<u32> {
    value
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|parsed| *parsed > 0)
        .ok_or_else(|| invalid(key, "must be a positive whole number"))
}

/// The test parameters. A list whose test records insufficient evidence without values
/// (internet sources, RDP and SSH ports, Activity Log categories) may be emptied with only
/// separators, such as a single comma; every other list needs at least one value.
fn parameters(values: [Option<String>; 11]) -> io::Result<Parameters> {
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
        max_owners,
    ] = values;
    let mut parameters = Parameters::default();
    let non_empty = |key: &str, value: String| {
        Some(list(&value))
            .filter(|items| !items.is_empty())
            .ok_or_else(|| invalid(key, "must list at least one value"))
    };
    let known = |key: &str, values: Vec<String>, allowed: &[&str]| {
        one_of(values, allowed).ok_or_else(|| {
            invalid(
                key,
                &format!("accepts only these values: {}", allowed.join(", ")),
            )
        })
    };
    let port_list = |key: &str, value: String| {
        ports(&value).ok_or_else(|| invalid(key, "must list port numbers, separated by commas"))
    };
    if let Some(plans) = plans {
        parameters.defender_plans = non_empty("DEFENDER_PLANS", plans)?;
    }
    if let Some(severities) = severities {
        parameters.alert_severities = known(
            "ALERT_SEVERITIES",
            non_empty("ALERT_SEVERITIES", severities)?,
            ALERT_SEVERITIES,
        )?;
    }
    if let Some(roles) = roles {
        parameters.notified_roles = non_empty("ALERT_ROLES", roles)?;
    }
    if let Some(tls) = tls {
        parameters.minimum_tls_version = TLS_VERSIONS
            .iter()
            .find(|known| known.eq_ignore_ascii_case(tls.trim()))
            .map(|known| (*known).to_owned())
            .ok_or_else(|| {
                invalid(
                    "MIN_TLS_VERSION",
                    &format!("accepts only these values: {}", TLS_VERSIONS.join(", ")),
                )
            })?;
    }
    if let Some(sources) = sources {
        let sources = list(&sources);
        let former = sources.len() == FORMER_INTERNET_SOURCES.len()
            && FORMER_INTERNET_SOURCES.iter().all(|former| {
                sources
                    .iter()
                    .any(|source| source.eq_ignore_ascii_case(former))
            });
        if !former {
            parameters.internet_sources = sources;
        }
    }
    if let Some(rdp) = rdp {
        parameters.rdp_ports = port_list("RDP_PORTS", rdp)?;
    }
    if let Some(ssh) = ssh {
        parameters.ssh_ports = port_list("SSH_PORTS", ssh)?;
    }
    if let Some(exceptions) = exceptions {
        parameters.azure_services_exceptions = list(&exceptions);
    }
    if let Some(categories) = categories {
        parameters.activity_log_categories = list(&categories);
    }
    if let Some(destinations) = destinations {
        parameters.activity_log_destinations = known(
            "ACTIVITY_LOG_DESTINATIONS",
            non_empty("ACTIVITY_LOG_DESTINATIONS", destinations)?,
            DESTINATION_KINDS,
        )?;
    }
    if let Some(value) = max_owners {
        parameters.max_subscription_owners = positive_u32("MAX_SUBSCRIPTION_OWNERS", &value)?;
    }
    Ok(parameters)
}
