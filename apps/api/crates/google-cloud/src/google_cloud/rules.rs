//! The first Google Cloud tests. Each evaluates one project's snapshot into a check
//! through the connector contract; anything that could not be read keeps the test from
//! passing.

use chrono::{DateTime, Utc};
use serde_json::Value;

pub use super::critical_tests::{
    AUDIT_LOGS_DATA_ACCESS, BQ_DATASET_NOT_PUBLIC, CATALOG_AUDIT_LOGS_DATA_ACCESS,
    CATALOG_BQ_DATASET_NOT_PUBLIC, CATALOG_FUNCTIONS_NO_PUBLIC_INVOKER,
    CATALOG_FW_NO_PUBLIC_ALL_PORTS, CATALOG_IAM_SA_NO_ADMIN_ROLES, CATALOG_KMS_KEY_NOT_PUBLIC,
    CATALOG_RUN_NO_PUBLIC_INVOKER, CATALOG_SQL_AUTOMATED_BACKUPS, CRITICAL_TESTS_CATALOG,
    FUNCTIONS_NO_PUBLIC_INVOKER, FW_NO_PUBLIC_ALL_PORTS, IAM_SA_NO_ADMIN_ROLES, KMS_KEY_NOT_PUBLIC,
    RUN_NO_PUBLIC_INVOKER, SQL_AUTOMATED_BACKUPS,
};
pub use super::essential_eight::{
    BACKUPDR_PLAN_COVERAGE_AND_JOBS, BACKUPDR_PLAN_COVERAGE_AND_JOBS_V1,
    BACKUPDR_RESTORE_OPERATIONS, BACKUPDR_RESTORE_OPERATIONS_V1, BACKUPDR_VAULT_IAM_CONTROLS,
    BACKUPDR_VAULT_IAM_CONTROLS_V1, BACKUPDR_VAULT_IMMUTABILITY_LOCK,
    BACKUPDR_VAULT_IMMUTABILITY_LOCK_V1, BACKUPDR_VAULT_SECURITY_AND_RESILIENCE,
    BACKUPDR_VAULT_SECURITY_AND_RESILIENCE_V1, CATALOG_BACKUPDR_PLAN_COVERAGE_AND_JOBS,
    CATALOG_BACKUPDR_RESTORE_OPERATIONS, CATALOG_BACKUPDR_VAULT_IAM_CONTROLS,
    CATALOG_BACKUPDR_VAULT_IMMUTABILITY_LOCK, CATALOG_BACKUPDR_VAULT_SECURITY_AND_RESILIENCE,
    CATALOG_CLOUD_LOGGING_APP_CONTROL_EVENTS, CATALOG_OSCONFIG_APP_CONTROL_POLICIES,
    CATALOG_OSCONFIG_WINDOWS_INVENTORY, CATALOG_SCC_VULNERABILITY_SLA,
    CATALOG_STORAGE_BUCKET_LOCK_IMMUTABILITY, CATALOG_UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    CATALOG_VM_OS_RELEASE_CURRENCY, CATALOG_VM_OS_VERSION_AND_EOL,
    CATALOG_VM_OS_VULNERABILITY_REMEDIATION_SLA, CATALOG_VULNERABILITY_SCANNING_CADENCE,
    CLOUD_LOGGING_APP_CONTROL_EVENTS, CLOUD_LOGGING_APP_CONTROL_EVENTS_V1, ESSENTIAL_EIGHT_CATALOG,
    EssentialEightSettings, JUDGES, OSCONFIG_APP_CONTROL_POLICIES,
    OSCONFIG_APP_CONTROL_POLICIES_V1, OSCONFIG_WINDOWS_INVENTORY, PARAMETER_INPUTS, PARAMETERS,
    SCC_VULNERABILITY_SLA, STORAGE_BUCKET_LOCK_IMMUTABILITY, STORAGE_BUCKET_LOCK_IMMUTABILITY_V1,
    UNSUPPORTED_ONLINE_SERVICE_RUNTIMES, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES_V1, V1_RULES,
    VM_OS_RELEASE_CURRENCY, VM_OS_VERSION_AND_EOL, VM_OS_VERSION_AND_EOL_V1,
    VM_OS_VULNERABILITY_REMEDIATION_SLA, VULNERABILITY_SCANNING_CADENCE,
};
use super::{
    Parameters, RDP_PROTOCOL_PORTS, SSH_PROTOCOL_PORTS, Scope,
    collect::{InheritedPolicy, Snapshot},
    critical_tests, essential_eight, normalize_firewall_protocol,
    source::{Listing, SourceError},
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, Observation, Outcome, Provider,
        RuleIdentity, Target, portable,
    },
    test_settings::Settings,
};

/// Conservative maximum-length workspace ID (`open_compliance_core::limits::ID_MAX == 64`) used
/// when checking [`portable::fits`] so exported records stay within `portable::MAX_BYTES` for any
/// valid workspace.
const MAX_WORKSPACE_ID: &str = "wwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwww";

pub(crate) const COLLECTOR_VERSION: &str = "google-cloud-collector@1";

pub(crate) const fn rule(
    id: &'static str,
    version: &'static str,
    permissions: &'static [&'static str],
    check_prefix: &'static str,
    title: &'static str,
    statement: &'static str,
) -> RuleIdentity {
    RuleIdentity {
        id,
        version,
        provider: Provider::GoogleCloud,
        permissions,
        check_prefix,
        record_addressed: true,
        title,
        statement,
    }
}

/// Read on the folders above a project: only an organization run reads their policies.
pub const FOLDER_POLICY_PERMISSION: &str = "resourcemanager.folders.getIamPolicy";
/// Read on the organization above a project: only an organization run reads its policy.
pub const ORGANIZATION_POLICY_PERMISSION: &str = "resourcemanager.organizations.getIamPolicy";
/// Opt-in Cloud Logging entry read permission: probed only when `app_control_log_window_hours`
/// is set on `google-cloud.cloud-logging-app-control-events`'s Settings page, and missing it makes
/// only that test insufficient evidence without degrading connector health.
pub(crate) const LOG_ENTRIES_PERMISSION: &str = "logging.logEntries.list";

pub const BASIC_ROLES: RuleIdentity = rule(
    "google-cloud.iam-basic-roles-not-used",
    "google-cloud.iam-basic-roles-not-used@1",
    &[
        "resourcemanager.projects.getIamPolicy",
        FOLDER_POLICY_PERMISSION,
        ORGANIZATION_POLICY_PERMISSION,
    ],
    "gcp-basic-roles",
    "No one holds the basic Owner, Editor or Viewer roles on the project",
    "No binding in the project's allow policy grants roles/owner, roles/editor or roles/viewer. When the connector reads an organization, the policies of the organization and of each folder above the project count too.",
);
pub const KEYS_ROTATED: RuleIdentity = rule(
    "google-cloud.iam-sa-keys-rotated",
    "google-cloud.iam-sa-keys-rotated@1",
    &["iam.serviceAccounts.list", "iam.serviceAccountKeys.list"],
    "gcp-sa-keys-rotated",
    "User-managed service account keys are rotated within the key-age limit",
    "Every user-managed service account key in the project became valid within the key-age limit, or there are no such keys.",
);
pub const BUCKET_NOT_PUBLIC: RuleIdentity = rule(
    "google-cloud.bucket-not-public",
    "google-cloud.bucket-not-public@1",
    &["storage.buckets.list", "storage.buckets.getIamPolicy"],
    "gcp-bucket-not-public",
    "No Cloud Storage bucket is open to the public",
    "No bucket outside the intentionally public list grants access to allUsers or allAuthenticatedUsers through its allow policy, its ACL or its default object ACL.",
);
pub const BUCKET_UNIFORM_ACCESS: RuleIdentity = rule(
    "google-cloud.bucket-uniform-access",
    "google-cloud.bucket-uniform-access@1",
    &["storage.buckets.list"],
    "gcp-bucket-uniform-access",
    "Buckets use uniform bucket-level access",
    "Every bucket in the project has uniform bucket-level access enabled.",
);
pub const NO_DEFAULT_NETWORK: RuleIdentity = rule(
    "google-cloud.no-default-network",
    "google-cloud.no-default-network@1",
    &["compute.networks.list"],
    "gcp-no-default-network",
    "No project has the default network",
    "The project has no VPC network named default.",
);
pub const NO_PUBLIC_SSH: RuleIdentity = rule(
    "google-cloud.fw-no-public-ssh",
    "google-cloud.fw-no-public-ssh@1",
    &["compute.firewalls.list"],
    "gcp-fw-no-public-ssh",
    "No firewall rule opens SSH to the internet",
    "No enabled ingress firewall rule allows SSH (TCP or SCTP port 22) from a public source range.",
);
pub const NO_PUBLIC_RDP: RuleIdentity = rule(
    "google-cloud.fw-no-public-rdp",
    "google-cloud.fw-no-public-rdp@1",
    &["compute.firewalls.list"],
    "gcp-fw-no-public-rdp",
    "No firewall rule opens RDP to the internet",
    "No enabled ingress firewall rule allows RDP (TCP or UDP port 3389) from a public source range.",
);
pub const SQL_NOT_OPEN: RuleIdentity = rule(
    "google-cloud.sql-not-open-to-internet",
    "google-cloud.sql-not-open-to-internet@1",
    &["cloudsql.instances.list"],
    "gcp-sql-not-open",
    "Cloud SQL instances do not accept connections from any address",
    "No Cloud SQL instance has an authorized network of 0.0.0.0/0 or ::/0.",
);
pub const SQL_SSL_ENFORCED: RuleIdentity = rule(
    "google-cloud.sql-ssl-enforced",
    "google-cloud.sql-ssl-enforced@1",
    &["cloudsql.instances.list"],
    "gcp-sql-ssl-enforced",
    "Cloud SQL instances only accept encrypted connections",
    "Every Cloud SQL instance accepts only encrypted connections.",
);

/// Every shipped rule, in the order the connection screen lists them.
pub const RULES: &[RuleIdentity] = &[
    BASIC_ROLES,
    KEYS_ROTATED,
    BUCKET_NOT_PUBLIC,
    BUCKET_UNIFORM_ACCESS,
    NO_DEFAULT_NETWORK,
    NO_PUBLIC_SSH,
    NO_PUBLIC_RDP,
    SQL_NOT_OPEN,
    SQL_SSL_ENFORCED,
    BACKUPDR_VAULT_IAM_CONTROLS,
    VM_OS_VULNERABILITY_REMEDIATION_SLA,
    VULNERABILITY_SCANNING_CADENCE,
    SCC_VULNERABILITY_SLA,
    OSCONFIG_APP_CONTROL_POLICIES,
    OSCONFIG_WINDOWS_INVENTORY,
    VM_OS_VERSION_AND_EOL,
    VM_OS_RELEASE_CURRENCY,
    BACKUPDR_PLAN_COVERAGE_AND_JOBS,
    BACKUPDR_RESTORE_OPERATIONS,
    BACKUPDR_VAULT_IMMUTABILITY_LOCK,
    BACKUPDR_VAULT_SECURITY_AND_RESILIENCE,
    CLOUD_LOGGING_APP_CONTROL_EVENTS,
    STORAGE_BUCKET_LOCK_IMMUTABILITY,
    UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    AUDIT_LOGS_DATA_ACCESS,
    IAM_SA_NO_ADMIN_ROLES,
    FW_NO_PUBLIC_ALL_PORTS,
    RUN_NO_PUBLIC_INVOKER,
    FUNCTIONS_NO_PUBLIC_INVOKER,
    SQL_AUTOMATED_BACKUPS,
    KMS_KEY_NOT_PUBLIC,
    BQ_DATASET_NOT_PUBLIC,
];

/// Whether a permission is checked on a folder or the organization above a project rather
/// than on the project.
pub fn is_inherited(permission: &str) -> bool {
    permission == FOLDER_POLICY_PERMISSION || permission == ORGANIZATION_POLICY_PERMISSION
}

/// Whether a permission is opt-in (excluded from default Verify checks and never degrades
/// connector health when missing).
pub(crate) fn is_opt_in(permission: &str) -> bool {
    permission == LOG_ENTRIES_PERMISSION
}

/// Every required permission the shipped rules read with in this scope, for default Verify
/// connection (opt-in log-content permissions excluded). A list of projects never reads the
/// folders or the organization above them.
pub fn permissions(scope: &Scope) -> Vec<&'static str> {
    let mut all: Vec<&str> = RULES
        .iter()
        .flat_map(|rule| rule.permissions.iter().copied())
        .filter(|permission| {
            !is_opt_in(permission)
                && (matches!(scope, Scope::Organization(_)) || !is_inherited(permission))
        })
        .collect();
    all.sort_unstable();
    all.dedup();
    all
}

/// Every permission Verify probes for `scope` and `e8_settings`. Opt-in
/// `logging.logEntries.list` is probed only when `app_control_log_window_hours` is set.
pub fn permissions_for(scope: &Scope, e8_settings: &EssentialEightSettings) -> Vec<&'static str> {
    let mut all = permissions(scope);
    if e8_settings.app_control_log_window_hours().is_some() {
        all.push(LOG_ENTRIES_PERMISSION);
        all.sort_unstable();
        all.dedup();
    }
    all
}

const BASIC_ROLE_NAMES: &[&str] = &["roles/owner", "roles/editor", "roles/viewer"];
const PUBLIC_MEMBERS: &[&str] = &["allUsers", "allAuthenticatedUsers"];
const OPEN_SQL_NETWORKS: &[&str] = &["0.0.0.0/0", "::/0"];
const ENCRYPTED_SSL_MODES: &[&str] = &["ENCRYPTED_ONLY", "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"];
const UNSPECIFIED_SSL_MODE: &str = "SSL_MODE_UNSPECIFIED";

pub(crate) struct Fact {
    pub(crate) key: String,
    pub(crate) label: &'static str,
    pub(crate) detail: String,
    pub(crate) source: &'static str,
}

pub(crate) struct Evaluation {
    pub(crate) outcome: Outcome,
    pub(crate) coverage: Coverage,
    pub(crate) facts: Vec<Fact>,
}

pub(crate) struct RuleEvaluation {
    pub(crate) evaluation: Evaluation,
    pub(crate) settings: Option<Settings>,
    pub(crate) blocking_settings: Vec<&'static str>,
    pub(crate) judged: Option<Value>,
}

impl From<Evaluation> for RuleEvaluation {
    fn from(evaluation: Evaluation) -> Self {
        Self {
            evaluation,
            settings: None,
            blocking_settings: Vec::new(),
            judged: None,
        }
    }
}

pub(crate) fn coverage(observed_any: bool, gaps: &[SourceError]) -> Coverage {
    gaps.iter().fold(Coverage::complete(), |coverage, gap| {
        coverage.and(observed_any, gap.reason())
    })
}

pub(crate) fn gap_facts(source: &'static str, gaps: &[SourceError]) -> Vec<Fact> {
    gaps.iter()
        .enumerate()
        .map(|(index, gap)| Fact {
            key: format!("not-read-{index}"),
            label: "Not read",
            detail: format!("Part of the project could not be read: {}.", gap.describe()),
            source,
        })
        .collect()
}

fn verdict(failed: bool) -> Outcome {
    if failed {
        Outcome::Failed
    } else {
        Outcome::Passed
    }
}

pub(crate) fn listed(listing: &Listing) -> impl Iterator<Item = &Value> {
    listing.items.iter()
}

const RESOURCE_MANAGER_SOURCE: &str = "Cloud Resource Manager projects.getIamPolicy";
const INHERITED_SOURCE: &str =
    "Cloud Resource Manager organizations.getIamPolicy and folders.getIamPolicy";
const IAM_SOURCE: &str = "IAM serviceAccounts.keys.list";
const STORAGE_SOURCE: &str = "Cloud Storage buckets.list and buckets.getIamPolicy";
const NETWORK_SOURCE: &str = "Compute Engine networks.list";
const FIREWALL_SOURCE: &str = "Compute Engine firewalls.list";
const SQL_SOURCE: &str = "Cloud SQL Admin instances.list";

fn basic_role_grants(policy: &Value) -> Vec<(&str, &str)> {
    policy["bindings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|binding| {
            let role = binding["role"]
                .as_str()
                .filter(|role| BASIC_ROLE_NAMES.contains(role))?;
            Some(
                binding["members"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(move |member| (role, member)),
            )
        })
        .flatten()
        .collect()
}

fn basic_roles(snapshot: &Snapshot) -> Evaluation {
    let policy = match &snapshot.iam_policy {
        Ok(policy) => policy,
        Err(error) => {
            return Evaluation {
                outcome: Outcome::InsufficientEvidence,
                coverage: coverage(false, &[*error]),
                facts: gap_facts(RESOURCE_MANAGER_SOURCE, &[*error]),
            };
        }
    };
    let mut facts: Vec<Fact> = basic_role_grants(policy)
        .into_iter()
        .map(|(role, member)| Fact {
            key: format!("{role}:{member}"),
            label: "Basic role granted",
            detail: format!("{member} holds {role} on the project."),
            source: RESOURCE_MANAGER_SOURCE,
        })
        .collect();
    let mut gaps = Vec::new();
    if let Some(inherited) = &snapshot.inherited_policies {
        for InheritedPolicy { resource, policy } in inherited {
            match policy {
                Ok(policy) => {
                    facts.extend(basic_role_grants(policy).into_iter().map(|(role, member)| {
                        Fact {
                            key: format!("{resource}:{role}:{member}"),
                            label: "Basic role inherited",
                            detail: format!(
                                "{member} holds {role} on {resource}, which the project inherits."
                            ),
                            source: INHERITED_SOURCE,
                        }
                    }));
                }
                Err(error) => gaps.push(*error),
            }
        }
    }
    let failed = !facts.is_empty();
    if snapshot.inherited_policies.is_none() {
        facts.push(Fact {
            key: "inherited-not-read".to_owned(),
            label: "Inherited roles not read",
            detail: "Roles granted on a folder or the organization above the project were not read: with a list of projects the connector reads only each project's own allow policy.".to_owned(),
            source: RESOURCE_MANAGER_SOURCE,
        });
    }
    facts.extend(gap_facts(INHERITED_SOURCE, &gaps));
    Evaluation {
        outcome: verdict(failed),
        coverage: coverage(true, &gaps),
        facts,
    }
}

fn keys_rotated(snapshot: &Snapshot, parameters: &Parameters, now: DateTime<Utc>) -> Evaluation {
    let mut gaps = snapshot.service_accounts.gaps.clone();
    gaps.extend(&snapshot.key_gaps);
    let mut facts = gap_facts(IAM_SOURCE, &gaps);
    let mut failed = false;
    for key in &snapshot.keys {
        let age = key
            .valid_after
            .as_deref()
            .and_then(|time| DateTime::parse_from_rfc3339(time).ok())
            .map(|time| (now - time.with_timezone(&Utc)).num_days());
        let Some(age) = age else {
            gaps.push(SourceError::Unavailable);
            facts.push(Fact {
                key: format!("key-{}", key.key),
                label: "Key age unknown",
                detail: format!(
                    "Key {} of {} has no readable validity start.",
                    key.key, key.account
                ),
                source: IAM_SOURCE,
            });
            continue;
        };
        let too_old = age > parameters.max_key_age_days;
        failed |= too_old;
        facts.push(Fact {
            key: format!("key-{}", key.key),
            label: if too_old {
                "Key not rotated"
            } else {
                "Key within the age limit"
            },
            detail: format!(
                "Key {} of {} is {age} days old; the limit is {} days.",
                key.key, key.account, parameters.max_key_age_days
            ),
            source: IAM_SOURCE,
        });
    }
    Evaluation {
        outcome: verdict(failed),
        coverage: coverage(!snapshot.service_accounts.items.is_empty(), &gaps),
        facts,
    }
}

fn public_acl(bucket: &Value) -> Vec<String> {
    ["acl", "defaultObjectAcl"]
        .iter()
        .flat_map(|field| bucket[*field].as_array().into_iter().flatten())
        .filter_map(|entry| entry["entity"].as_str())
        .filter(|entity| PUBLIC_MEMBERS.contains(entity))
        .map(str::to_owned)
        .collect()
}

fn bucket_not_public(snapshot: &Snapshot, parameters: &Parameters) -> Evaluation {
    let mut gaps = snapshot.buckets.gaps.clone();
    let mut facts = Vec::new();
    let mut failed = false;
    for bucket in listed(&snapshot.buckets) {
        let Some(name) = bucket["name"].as_str() else {
            continue;
        };
        let mut grants = public_acl(bucket);
        match snapshot
            .bucket_policies
            .iter()
            .find(|policy| policy.bucket == name)
            .map(|policy| &policy.policy)
        {
            Some(Ok(policy)) => {
                for binding in policy["bindings"].as_array().into_iter().flatten() {
                    for member in binding["members"].as_array().into_iter().flatten() {
                        if let Some(member) = member.as_str().filter(|m| PUBLIC_MEMBERS.contains(m))
                        {
                            grants.push(format!(
                                "{member} through {}",
                                binding["role"].as_str().unwrap_or("a role")
                            ));
                        }
                    }
                }
            }
            Some(Err(error)) => {
                gaps.push(*error);
                facts.push(Fact {
                    key: format!("bucket-{name}"),
                    label: "Bucket policy not read",
                    detail: format!(
                        "The allow policy of {name} could not be read: {}.",
                        error.describe()
                    ),
                    source: STORAGE_SOURCE,
                });
                continue;
            }
            None => {
                gaps.push(SourceError::Unavailable);
                continue;
            }
        }
        if grants.is_empty() {
            continue;
        }
        let intended = parameters
            .intentionally_public_buckets
            .iter()
            .any(|listed| listed == name);
        failed |= !intended;
        grants.sort_unstable();
        grants.dedup();
        facts.push(Fact {
            key: format!("bucket-{name}"),
            label: if intended {
                "Public on purpose"
            } else {
                "Public bucket"
            },
            detail: format!("{name} grants public access: {}.", grants.join(", ")),
            source: STORAGE_SOURCE,
        });
    }
    facts.extend(gap_facts(STORAGE_SOURCE, &snapshot.buckets.gaps));
    Evaluation {
        outcome: verdict(failed),
        coverage: coverage(!snapshot.buckets.items.is_empty(), &gaps),
        facts,
    }
}

fn bucket_uniform_access(snapshot: &Snapshot) -> Evaluation {
    let mut facts = gap_facts(STORAGE_SOURCE, &snapshot.buckets.gaps);
    let mut failed = false;
    for bucket in listed(&snapshot.buckets) {
        let Some(name) = bucket["name"].as_str() else {
            continue;
        };
        if bucket["iamConfiguration"]["uniformBucketLevelAccess"]["enabled"] != Value::Bool(true) {
            failed = true;
            facts.push(Fact {
                key: format!("bucket-{name}"),
                label: "Fine-grained access",
                detail: format!(
                    "{name} uses fine-grained ACLs instead of uniform bucket-level access."
                ),
                source: STORAGE_SOURCE,
            });
        }
    }
    Evaluation {
        outcome: verdict(failed),
        coverage: coverage(!snapshot.buckets.items.is_empty(), &snapshot.buckets.gaps),
        facts,
    }
}

fn no_default_network(snapshot: &Snapshot) -> Evaluation {
    let mut facts = gap_facts(NETWORK_SOURCE, &snapshot.networks.gaps);
    let found = listed(&snapshot.networks).any(|network| network["name"] == "default");
    if found {
        facts.push(Fact {
            key: "network-default".to_owned(),
            label: "Default network",
            detail: "The project has a VPC network named default.".to_owned(),
            source: NETWORK_SOURCE,
        });
    }
    Evaluation {
        outcome: verdict(found),
        coverage: coverage(!snapshot.networks.items.is_empty(), &snapshot.networks.gaps),
        facts,
    }
}

fn port_covered(spec: &str, port: u16) -> bool {
    match spec.split_once('-') {
        Some((low, high)) => match (low.trim().parse::<u16>(), high.trim().parse::<u16>()) {
            (Ok(low), Ok(high)) => (low..=high).contains(&port),
            _ => false,
        },
        None => spec.trim().parse::<u16>() == Ok(port),
    }
}

/// Whether an allow entry covers `PROTOCOL:port`. An entry with no ports covers every
/// port of its protocol, and `all` covers every protocol.
fn allows(entry: &Value, protocol_port: &str) -> bool {
    let Some((wanted, port)) = protocol_port.split_once(':') else {
        return false;
    };
    let Ok(port) = port.parse::<u16>() else {
        return false;
    };
    let Some(listed) = entry["IPProtocol"]
        .as_str()
        .and_then(normalize_firewall_protocol)
    else {
        return false;
    };
    if listed != "all" && listed != wanted.to_ascii_lowercase() {
        return false;
    }
    match entry["ports"].as_array() {
        None => true,
        Some(ports) if ports.is_empty() => true,
        Some(ports) => ports
            .iter()
            .filter_map(Value::as_str)
            .any(|spec| port_covered(spec, port)),
    }
}

fn open_firewall(
    snapshot: &Snapshot,
    parameters: &Parameters,
    protocol_ports: &[&str],
) -> Evaluation {
    let mut facts = gap_facts(FIREWALL_SOURCE, &snapshot.firewalls.gaps);
    let mut failed = false;
    for rule in listed(&snapshot.firewalls) {
        let ingress = rule["direction"].as_str().is_none_or(|d| d == "INGRESS");
        if !ingress || rule["disabled"] == Value::Bool(true) {
            continue;
        }
        let public: Vec<&str> = rule["sourceRanges"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|range| parameters.public_source_ranges.iter().any(|p| p == range))
            .collect();
        if public.is_empty() {
            continue;
        }
        let matched: Vec<&str> = protocol_ports
            .iter()
            .copied()
            .filter(|protocol_port| {
                rule["allowed"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|entry| allows(entry, protocol_port))
            })
            .collect();
        if matched.is_empty() {
            continue;
        }
        failed = true;
        let name = rule["name"].as_str().unwrap_or("unnamed rule");
        let network = rule["network"]
            .as_str()
            .and_then(|network| network.rsplit('/').next())
            .unwrap_or("unknown network");
        let tags: Vec<&str> = rule["targetTags"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        facts.push(Fact {
            key: format!("firewall-{name}"),
            label: "Open to the internet",
            detail: format!(
                "Rule {name} on network {network} allows {} from {}{}.",
                matched.join(", "),
                public.join(", "),
                if tags.is_empty() {
                    " to every instance".to_owned()
                } else {
                    format!(" to instances tagged {}", tags.join(", "))
                }
            ),
            source: FIREWALL_SOURCE,
        });
    }
    Evaluation {
        outcome: verdict(failed),
        coverage: coverage(
            !snapshot.firewalls.items.is_empty(),
            &snapshot.firewalls.gaps,
        ),
        facts,
    }
}

fn sql_not_open(snapshot: &Snapshot) -> Evaluation {
    let mut facts = gap_facts(SQL_SOURCE, &snapshot.sql_instances.gaps);
    let mut failed = false;
    for instance in listed(&snapshot.sql_instances) {
        let name = instance["name"].as_str().unwrap_or("unnamed instance");
        let open: Vec<&str> = instance["settings"]["ipConfiguration"]["authorizedNetworks"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|network| network["value"].as_str())
            .filter(|value| OPEN_SQL_NETWORKS.contains(value))
            .collect();
        if open.is_empty() {
            continue;
        }
        failed = true;
        facts.push(Fact {
            key: format!("instance-{name}"),
            label: "Open to any address",
            detail: format!("{name} authorizes {}.", open.join(" and ")),
            source: SQL_SOURCE,
        });
    }
    Evaluation {
        outcome: verdict(failed),
        coverage: coverage(
            !snapshot.sql_instances.items.is_empty(),
            &snapshot.sql_instances.gaps,
        ),
        facts,
    }
}

fn sql_ssl_enforced(snapshot: &Snapshot) -> Evaluation {
    let mut facts = gap_facts(SQL_SOURCE, &snapshot.sql_instances.gaps);
    let mut failed = false;
    for instance in listed(&snapshot.sql_instances) {
        let name = instance["name"].as_str().unwrap_or("unnamed instance");
        let ip = &instance["settings"]["ipConfiguration"];
        let mode = ip["sslMode"]
            .as_str()
            .filter(|mode| *mode != UNSPECIFIED_SSL_MODE);
        let encrypted = match mode {
            Some(mode) => ENCRYPTED_SSL_MODES.contains(&mode),
            None => ip["requireSsl"] == Value::Bool(true),
        };
        if encrypted {
            continue;
        }
        failed = true;
        facts.push(Fact {
            key: format!("instance-{name}"),
            label: "Unencrypted connections allowed",
            detail: match mode {
                Some(mode) => format!("{name} has SSL mode {mode}."),
                None => format!("{name} does not require SSL."),
            },
            source: SQL_SOURCE,
        });
    }
    Evaluation {
        outcome: verdict(failed),
        coverage: coverage(
            !snapshot.sql_instances.items.is_empty(),
            &snapshot.sql_instances.gaps,
        ),
        facts,
    }
}

fn evaluate(
    rule: &RuleIdentity,
    snapshot: &Snapshot,
    parameters: &Parameters,
    e8_settings: &EssentialEightSettings,
    now: DateTime<Utc>,
) -> Option<RuleEvaluation> {
    Some(match rule.id {
        id if id == BASIC_ROLES.id => basic_roles(snapshot).into(),
        id if id == KEYS_ROTATED.id => keys_rotated(snapshot, parameters, now).into(),
        id if id == BUCKET_NOT_PUBLIC.id => bucket_not_public(snapshot, parameters).into(),
        id if id == BUCKET_UNIFORM_ACCESS.id => bucket_uniform_access(snapshot).into(),
        id if id == NO_DEFAULT_NETWORK.id => no_default_network(snapshot).into(),
        id if id == NO_PUBLIC_SSH.id => {
            open_firewall(snapshot, parameters, SSH_PROTOCOL_PORTS).into()
        }
        id if id == NO_PUBLIC_RDP.id => {
            open_firewall(snapshot, parameters, RDP_PROTOCOL_PORTS).into()
        }
        id if id == SQL_NOT_OPEN.id => sql_not_open(snapshot).into(),
        id if id == SQL_SSL_ENFORCED.id => sql_ssl_enforced(snapshot).into(),
        _ => {
            return critical_tests::evaluate(rule, snapshot, parameters)
                .map(RuleEvaluation::from)
                .or_else(|| essential_eight::evaluate(rule, snapshot, e8_settings, now));
        }
    })
}

/// One check per shipped rule for the project, using unset Essential Eight test settings.
pub fn results(
    snapshot: &Snapshot,
    parameters: &Parameters,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> Vec<CheckResult> {
    results_with_settings(
        snapshot,
        parameters,
        &EssentialEightSettings::defaults(),
        started_at,
        finished_at,
    )
}

/// One check per shipped rule for the project using resolved per-workspace Essential Eight test
/// settings.
pub fn results_with_settings(
    snapshot: &Snapshot,
    parameters: &Parameters,
    e8_settings: &EssentialEightSettings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> Vec<CheckResult> {
    RULES
        .iter()
        .filter_map(|rule| {
            // Application control log collection queries a fixed window anchored at `started_at`;
            // evaluate its entries against that same reference time while point-in-time rules use
            // `finished_at` so resources updated during collection are not treated as future.
            let now = if rule.id == CLOUD_LOGGING_APP_CONTROL_EVENTS.id {
                started_at
            } else {
                finished_at
            };
            let evaluation = evaluate(rule, snapshot, parameters, e8_settings, now)?;
            Some(check(rule, snapshot, evaluation, started_at, finished_at))
        })
        .collect()
}

/// A check for a project nothing could be read from, such as when no token could be
/// minted: every rule records insufficient evidence with the reason.
pub fn unread(
    project: &super::collect::Project,
    error: SourceError,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> Vec<CheckResult> {
    unread_with_settings(
        project,
        error,
        &EssentialEightSettings::defaults(),
        started_at,
        finished_at,
    )
}

/// [`unread`] using the workspace's resolved Essential Eight test settings so judged `@2` rules
/// carry conforming settings and explicit `unreadable` replay inputs.
pub fn unread_with_settings(
    project: &super::collect::Project,
    error: SourceError,
    e8_settings: &EssentialEightSettings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> Vec<CheckResult> {
    let snapshot = Snapshot {
        project: project.clone(),
        iam_policy: Err(error),
        inherited_policies: None,
        service_accounts: Listing::failed(error),
        keys: Vec::new(),
        key_gaps: Vec::new(),
        buckets: Listing::failed(error),
        bucket_policies: Vec::new(),
        networks: Listing::failed(error),
        firewalls: Listing::failed(error),
        sql_instances: Listing::failed(error),
        backup_vaults: Listing::failed(error),
        backup_plans: Listing::failed(error),
        backup_plan_associations: Listing::failed(error),
        backup_locations: Listing::failed(error),
        backup_operations: Listing::failed(error),
        compute_instances: Listing::failed(error),
        osconfig_vuln_reports: Listing::failed(error),
        osconfig_inventories: Listing::failed(error),
        osconfig_policy_assignments: Listing::failed(error),
        osconfig_policy_reports: Listing::failed(error),
        enabled_services: Listing::failed(error),
        web_scanner_configs: Listing::failed(error),
        web_scanner_runs: Vec::new(),
        scc_findings: Listing::failed(error),
        logging_sinks: Listing::failed(error),
        logging_app_control_entries: Listing::failed(error),
        cloud_functions: Listing::failed(error),
        app_engine_services: Listing::failed(error),
        app_engine_versions: Listing::failed(error),
        gke_clusters: Listing::failed(error),
        cloud_run_locations: Listing::failed(error),
        cloud_run_services: Listing::failed(error),
        cloud_run_location_gaps: Vec::new(),
        cloud_run_service_policies: Vec::new(),
        cloud_functions_api_disabled: false,
        cloud_functions_v1: Listing::failed(error),
        cloud_function_policies: Vec::new(),
        cloud_function_backing_services: Vec::new(),
        kms_locations: Listing::failed(error),
        kms_key_rings: Listing::failed(error),
        kms_key_ring_gaps: Vec::new(),
        kms_key_ring_policies: Vec::new(),
        kms_crypto_keys: Listing::failed(error),
        kms_crypto_key_gaps: Vec::new(),
        kms_crypto_key_policies: Vec::new(),
        bq_datasets: Listing::failed(error),
        bq_dataset_details: Vec::new(),
    };
    let parameters = super::Parameters::default();
    RULES
        .iter()
        .filter_map(|rule| {
            if let Some(result) = essential_eight::unread_check(
                rule,
                project,
                error,
                e8_settings,
                started_at,
                finished_at,
            ) {
                return Some(result);
            }
            let evaluation = evaluate(rule, &snapshot, &parameters, e8_settings, finished_at)?;
            Some(check(rule, &snapshot, evaluation, started_at, finished_at))
        })
        .collect()
}

fn check(
    rule: &RuleIdentity,
    snapshot: &Snapshot,
    rule_eval: RuleEvaluation,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let project = &snapshot.project;
    let RuleEvaluation {
        evaluation,
        settings,
        blocking_settings,
        judged,
    } = rule_eval;
    let observations: Vec<Observation> = evaluation
        .facts
        .into_iter()
        .map(|fact| Observation {
            key: fact.key,
            label: fact.label.to_owned(),
            detail: fact.detail,
            source: format!("{}, project {}", fact.source, project.id),
            observed_at: finished_at,
        })
        .collect();
    let build = |obs: Vec<Observation>| {
        let mut result = CheckResult::new(
            Collection {
                rule: *rule,
                target: Target {
                    id: project.id.clone(),
                    name: project.name.clone(),
                },
                run: CollectionRun {
                    requested_scope: vec![project.id.clone()],
                    window_from: None,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: evaluation.coverage.clone(),
            },
            evaluation.outcome,
            obs,
            format!("{} in Google Cloud project {}.", rule.title, project.name),
        );
        if let Some(ref settings) = settings {
            result = result.with_settings(settings.clone());
        }
        if !blocking_settings.is_empty() {
            result = result.with_blocking_settings(blocking_settings.iter().copied());
        }
        if let Some(ref judged) = judged {
            result = result.with_judged(judged.clone());
        }
        result
    };
    let whole = build(observations.clone());
    if observations.is_empty() || portable::fits(MAX_WORKSPACE_ID, &whole) {
        return whole;
    }
    let keeping = |kept: usize| {
        let mut obs: Vec<Observation> = observations.iter().take(kept).cloned().collect();
        let omitted = observations.len().saturating_sub(kept);
        if omitted > 0 {
            let noun = if omitted == 1 {
                "observation"
            } else {
                "observations"
            };
            obs.push(Observation {
                key: "omitted-observations".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{omitted} additional {noun} omitted so the record fits in one export."
                ),
                source: format!("Google Cloud, project {}", project.id),
                observed_at: finished_at,
            });
        }
        build(obs)
    };
    let mut low = 0usize;
    let mut high = observations.len();
    while high - low > 1 {
        let mid = low + (high - low) / 2;
        if portable::fits(MAX_WORKSPACE_ID, &keeping(mid)) {
            low = mid;
        } else {
            high = mid;
        }
    }
    keeping(low)
}
