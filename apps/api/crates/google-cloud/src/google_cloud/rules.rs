//! The first Google Cloud tests. Each evaluates one project's snapshot into a check
//! through the connector contract; anything that could not be read keeps the test from
//! passing.

use chrono::{DateTime, Utc};
use serde_json::Value;

pub use super::critical_tests::{
    AUDIT_LOGS_DATA_ACCESS, BQ_DATASET_NOT_PUBLIC, CATALOG_AUDIT_LOGS_DATA_ACCESS,
    CATALOG_BQ_DATASET_NOT_PUBLIC, CATALOG_FUNCTIONS_NO_PUBLIC_INVOKER,
    CATALOG_FW_NO_PUBLIC_ALL_PORTS, CATALOG_IAM_SA_NO_ADMIN_ROLES, CATALOG_KMS_KEY_NOT_PUBLIC,
    CATALOG_RUN_NO_PUBLIC_INVOKER, CATALOG_SQL_AUTOMATED_BACKUPS, FUNCTIONS_NO_PUBLIC_INVOKER,
    FW_NO_PUBLIC_ALL_PORTS, IAM_SA_NO_ADMIN_ROLES, KMS_KEY_NOT_PUBLIC, RUN_NO_PUBLIC_INVOKER,
    SQL_AUTOMATED_BACKUPS,
};
pub use super::essential_eight::{
    BACKUPDR_PLAN_COVERAGE_AND_JOBS, BACKUPDR_PLAN_COVERAGE_AND_JOBS_V1,
    BACKUPDR_RESTORE_OPERATIONS, BACKUPDR_RESTORE_OPERATIONS_V1, BACKUPDR_VAULT_IAM_CONTROLS,
    BACKUPDR_VAULT_IAM_CONTROLS_V1, BACKUPDR_VAULT_IMMUTABILITY_LOCK,
    BACKUPDR_VAULT_IMMUTABILITY_LOCK_V1, BACKUPDR_VAULT_SECURITY_AND_RESILIENCE,
    BACKUPDR_VAULT_SECURITY_AND_RESILIENCE_V1, CATALOG_BACKUPDR_PLAN_COVERAGE_AND_JOBS,
    CATALOG_BACKUPDR_RESTORE_OPERATIONS, CATALOG_BACKUPDR_VAULT_IAM_CONTROLS,
    CATALOG_BACKUPDR_VAULT_IMMUTABILITY_LOCK, CATALOG_BACKUPDR_VAULT_SECURITY_AND_RESILIENCE,
    CATALOG_CLOUD_LOGGING_APP_CONTROL_EVENTS, CATALOG_LOGGING_BUCKET_AND_SINK_IMMUTABILITY,
    CATALOG_LOGGING_SINKS_AND_ALERTS, CATALOG_OSCONFIG_APP_CONTROL_POLICIES,
    CATALOG_OSCONFIG_WINDOWS_INVENTORY, CATALOG_SCC_THREAT_FINDINGS_TRIAGED,
    CATALOG_SCC_VULNERABILITY_SLA, CATALOG_STORAGE_BUCKET_LOCK_IMMUTABILITY,
    CATALOG_UNSUPPORTED_ONLINE_SERVICE_RUNTIMES, CATALOG_VM_OS_RELEASE_CURRENCY,
    CATALOG_VM_OS_VERSION_AND_EOL, CATALOG_VM_OS_VULNERABILITY_REMEDIATION_SLA,
    CATALOG_VULNERABILITY_SCANNING_CADENCE, CLOUD_LOGGING_APP_CONTROL_EVENTS,
    CLOUD_LOGGING_APP_CONTROL_EVENTS_V1, ESSENTIAL_EIGHT_CATALOG, EssentialEightSettings, JUDGES,
    LOGGING_BUCKET_AND_SINK_IMMUTABILITY, LOGGING_SINKS_AND_ALERTS, OSCONFIG_APP_CONTROL_POLICIES,
    OSCONFIG_APP_CONTROL_POLICIES_V1, OSCONFIG_WINDOWS_INVENTORY, PARAMETER_INPUTS, PARAMETERS,
    SCC_THREAT_FINDINGS_TRIAGED, SCC_VULNERABILITY_SLA, STORAGE_BUCKET_LOCK_IMMUTABILITY,
    STORAGE_BUCKET_LOCK_IMMUTABILITY_V1, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    UNSUPPORTED_ONLINE_SERVICE_RUNTIMES_V1, V1_RULES, VM_OS_RELEASE_CURRENCY,
    VM_OS_VERSION_AND_EOL, VM_OS_VERSION_AND_EOL_V1, VM_OS_VULNERABILITY_REMEDIATION_SLA,
    VULNERABILITY_SCANNING_CADENCE,
};
pub use super::security_operations::{
    CATALOG_ESSENTIAL_CONTACTS_SECURITY, CATALOG_SCC_THREAT_DETECTION_ENABLED,
    ESSENTIAL_CONTACTS_SECURITY, SCC_THREAT_DETECTION_ENABLED,
};
use super::{
    Parameters, RDP_PROTOCOL_PORTS, SSH_PROTOCOL_PORTS, Scope,
    collect::{InheritedPolicy, Snapshot, resources::Resources},
    critical_tests, essential_eight,
    exclusions::{self, LeftOut},
    normalize_firewall_protocol, security_operations,
    source::{Listing, SourceError},
};
use crate::{
    address_ranges,
    connector_contract::{CheckResult, Coverage, Outcome, Provider, RuleIdentity},
    test_settings::Settings,
};

/// Conservative maximum-length workspace ID (`open_compliance_core::limits::ID_MAX == 64`) used
/// when checking [`crate::connector_contract::portable::fits`] so exported records stay within
/// `portable::MAX_BYTES` for any valid workspace.
pub(crate) const MAX_WORKSPACE_ID: &str =
    "wwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwww";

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
/// What the firewall tests read: the VPC rules, and whether firewall policies are attached.
pub(crate) const FIREWALL_PERMISSIONS: &[&str] =
    &["compute.firewalls.list", "compute.firewallPolicies.list"];
pub const NO_PUBLIC_SSH: RuleIdentity = rule(
    "google-cloud.fw-no-public-ssh",
    "google-cloud.fw-no-public-ssh@2",
    FIREWALL_PERMISSIONS,
    "gcp-fw-no-public-ssh",
    "No firewall rule opens SSH to the internet",
    "No enabled ingress firewall rule allows SSH (TCP or SCTP port 22) from a public source range.",
);
/// Historical receipts did not look for firewall policies.
pub const NO_PUBLIC_SSH_V1: RuleIdentity = RuleIdentity {
    version: "google-cloud.fw-no-public-ssh@1",
    permissions: &["compute.firewalls.list"],
    ..NO_PUBLIC_SSH
};
pub const NO_PUBLIC_RDP: RuleIdentity = rule(
    "google-cloud.fw-no-public-rdp",
    "google-cloud.fw-no-public-rdp@2",
    FIREWALL_PERMISSIONS,
    "gcp-fw-no-public-rdp",
    "No firewall rule opens RDP to the internet",
    "No enabled ingress firewall rule allows RDP (TCP or UDP port 3389) from a public source range.",
);
/// Historical receipts did not look for firewall policies.
pub const NO_PUBLIC_RDP_V1: RuleIdentity = RuleIdentity {
    version: "google-cloud.fw-no-public-rdp@1",
    permissions: &["compute.firewalls.list"],
    ..NO_PUBLIC_RDP
};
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

/// Historical `@1` identities of the firewall tests, kept replayable for recorded checks.
pub const FIREWALL_V1_RULES: [RuleIdentity; 3] = [
    NO_PUBLIC_SSH_V1,
    NO_PUBLIC_RDP_V1,
    critical_tests::FW_NO_PUBLIC_ALL_PORTS_V1,
];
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
    ESSENTIAL_CONTACTS_SECURITY,
    SCC_THREAT_DETECTION_ENABLED,
    SCC_THREAT_FINDINGS_TRIAGED,
    LOGGING_SINKS_AND_ALERTS,
    LOGGING_BUCKET_AND_SINK_IMMUTABILITY,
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
const ENCRYPTED_SSL_MODES: &[&str] = &["ENCRYPTED_ONLY", "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"];
const UNSPECIFIED_SSL_MODE: &str = "SSL_MODE_UNSPECIFIED";

pub(crate) struct Fact {
    pub(crate) key: String,
    pub(crate) label: &'static str,
    pub(crate) detail: String,
    pub(crate) source: &'static str,
}

pub(crate) struct Evaluation {
    pub(crate) resources: Resources,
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

impl RuleEvaluation {
    pub(crate) fn with_resources(mut self, resources: Resources) -> Self {
        self.evaluation.resources = resources;
        self
    }
}

impl Evaluation {
    pub(crate) fn with_resources(mut self, resources: Resources) -> Self {
        self.resources = resources;
        self
    }

    /// Records a rule that would pass as not applicable, and says so, when the project has
    /// none of the resource it judges.
    pub(crate) fn not_applicable_when_none(
        mut self,
        judged: usize,
        what: &str,
        source: &'static str,
    ) -> Self {
        if judged == 0 && self.outcome == Outcome::Passed {
            self.outcome = Outcome::NotApplicable;
            self.facts.push(Fact {
                key: "nothing-to-check".to_owned(),
                label: "Nothing to check",
                detail: format!("The project has no {what}."),
                source,
            });
        }
        self
    }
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
pub(crate) const FIREWALL_POLICY_SOURCE: &str = "Compute Engine firewallPolicies.list";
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
                resources: Default::default(),
                outcome: Outcome::InsufficientEvidence,
                coverage: coverage(false, &[*error]),
                facts: gap_facts(RESOURCE_MANAGER_SOURCE, &[*error]),
            };
        }
    };
    let mut resources = Resources::default();
    let mut facts: Vec<Fact> = basic_role_grants(policy)
        .into_iter()
        .inspect(|(_, member)| resources.principal(&snapshot.project, member))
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
                        resources.principal(&snapshot.project, member);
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
        resources,
        outcome: verdict(failed),
        coverage: coverage(true, &gaps),
        facts,
    }
}

fn keys_rotated(snapshot: &Snapshot, parameters: &Parameters, now: DateTime<Utc>) -> Evaluation {
    let mut gaps = snapshot.service_accounts.gaps.clone();
    gaps.extend(&snapshot.key_gaps);
    let mut facts = gap_facts(IAM_SOURCE, &gaps);
    let mut resources = Resources::default();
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
        if too_old {
            resources.key(&snapshot.project, &key.account, &key.key);
        }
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
        resources,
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
    let mut resources = Resources::default();
    let mut failed = false;
    for bucket in listed(&snapshot.buckets) {
        let Some(name) = bucket["name"].as_str() else {
            resources.unknown();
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
        if !intended {
            resources.child(&snapshot.project, "buckets", Some(name));
        }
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
        resources,
        outcome: verdict(failed),
        coverage: coverage(!snapshot.buckets.items.is_empty(), &gaps),
        facts,
    }
    .not_applicable_when_none(
        snapshot.buckets.items.len(),
        "Cloud Storage bucket",
        STORAGE_SOURCE,
    )
}

fn bucket_uniform_access(snapshot: &Snapshot) -> Evaluation {
    let mut facts = gap_facts(STORAGE_SOURCE, &snapshot.buckets.gaps);
    let mut resources = Resources::default();
    let mut failed = false;
    for bucket in listed(&snapshot.buckets) {
        let Some(name) = bucket["name"].as_str() else {
            resources.unknown();
            continue;
        };
        if bucket["iamConfiguration"]["uniformBucketLevelAccess"]["enabled"] != Value::Bool(true) {
            failed = true;
            resources.child(&snapshot.project, "buckets", Some(name));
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
        resources,
        outcome: verdict(failed),
        coverage: coverage(!snapshot.buckets.items.is_empty(), &snapshot.buckets.gaps),
        facts,
    }
    .not_applicable_when_none(
        snapshot.buckets.items.len(),
        "Cloud Storage bucket",
        STORAGE_SOURCE,
    )
}

fn no_default_network(snapshot: &Snapshot) -> Evaluation {
    let mut facts = gap_facts(NETWORK_SOURCE, &snapshot.networks.gaps);
    let mut resources = Resources::default();
    let found = listed(&snapshot.networks).any(|network| network["name"] == "default");
    if found {
        resources.child(&snapshot.project, "global/networks", Some("default"));
        facts.push(Fact {
            key: "network-default".to_owned(),
            label: "Default network",
            detail: "The project has a VPC network named default.".to_owned(),
            source: NETWORK_SOURCE,
        });
    }
    Evaluation {
        resources,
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
    let mut gaps = snapshot.firewalls.gaps.clone();
    let mut facts = gap_facts(FIREWALL_SOURCE, &gaps);
    let unjudged = firewall_policy_limits(snapshot, &mut gaps, &mut facts);
    let mut resources = Resources::default();
    let mut failed = false;
    for rule in listed(&snapshot.firewalls) {
        let ingress = rule["direction"].as_str().is_none_or(|d| d == "INGRESS");
        if !ingress || rule["disabled"] == Value::Bool(true) {
            continue;
        }
        let sources: Vec<&str> = rule["sourceRanges"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let public = address_ranges::public_sources(&sources, &parameters.public_source_ranges);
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
        resources.child(&snapshot.project, "global/firewalls", rule["name"].as_str());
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
        resources,
        outcome: if unjudged && !failed {
            Outcome::InsufficientEvidence
        } else {
            verdict(failed)
        },
        coverage: coverage(!snapshot.firewalls.items.is_empty(), &gaps),
        facts,
    }
}

/// Records what the firewall tests do not read, and answers whether a policy is attached. The
/// rules inside firewall policies are not judged, so an attached policy, or a policy listing that
/// did not arrive, keeps a test from passing. An attached policy is not a gap in what was read, so
/// it leaves the connector's health alone.
pub(crate) fn firewall_policy_limits(
    snapshot: &Snapshot,
    gaps: &mut Vec<SourceError>,
    facts: &mut Vec<Fact>,
) -> bool {
    let mut unjudged = false;
    let listings = [Some(&snapshot.network_firewall_policies)]
        .into_iter()
        .chain([snapshot.hierarchical_firewall_policies.as_ref()])
        .flatten();
    for gap in &snapshot.folder_gaps {
        facts.push(Fact {
            key: format!("folders-not-listed-{}", facts.len()),
            label: "Not read",
            detail: format!(
                "Not every folder of the organization could be listed, so a firewall policy one of them owns may be missing: {}.",
                gap.describe()
            ),
            source: FIREWALL_POLICY_SOURCE,
        });
        gaps.push(*gap);
    }
    for listing in listings {
        for gap in &listing.gaps {
            facts.push(Fact {
                key: format!("firewall-policies-not-read-{}", facts.len()),
                label: "Not read",
                detail: format!(
                    "Firewall policies could not be listed: {}.",
                    match gap {
                        SourceError::PermissionDenied => {
                            "the service account lacks compute.firewallPolicies.list"
                        }
                        other => other.describe(),
                    }
                ),
                source: FIREWALL_POLICY_SOURCE,
            });
            gaps.push(*gap);
        }
        if !listing.unreachable.is_empty() {
            facts.push(Fact {
                key: format!("firewall-policies-unreachable-{}", facts.len()),
                label: "Not read",
                detail: format!(
                    "Firewall policies could not be listed in: {}.",
                    listing.unreachable.join(", ")
                ),
                source: FIREWALL_POLICY_SOURCE,
            });
            gaps.push(SourceError::PartialListing);
        }
        for policy in listed(listing) {
            let attached = policy["associations"]
                .as_array()
                .is_some_and(|associations| !associations.is_empty());
            if !attached {
                continue;
            }
            let name = policy["shortName"]
                .as_str()
                .or_else(|| policy["name"].as_str())
                .unwrap_or("unnamed policy");
            facts.push(Fact {
                key: format!("firewall-policy-{}", facts.len()),
                label: "Firewall policy not judged",
                detail: format!(
                    "Firewall policy {name} is attached. Its rules are not read yet, so this test cannot pass."
                ),
                source: FIREWALL_POLICY_SOURCE,
            });
            unjudged = true;
        }
    }
    if snapshot.hierarchical_firewall_policies.is_none() {
        facts.push(Fact {
            key: "hierarchical-firewall-policies-not-read".to_owned(),
            label: "Not checked",
            detail: "Hierarchical firewall policies of folders or an organization above the project are not looked for when projects are listed one by one.".to_owned(),
            source: FIREWALL_POLICY_SOURCE,
        });
    }
    unjudged
}

fn sql_not_open(snapshot: &Snapshot) -> Evaluation {
    let mut facts = gap_facts(SQL_SOURCE, &snapshot.sql_instances.gaps);
    let mut resources = Resources::default();
    let mut failed = false;
    for instance in listed(&snapshot.sql_instances) {
        let name = instance["name"].as_str().unwrap_or("unnamed instance");
        let networks: Vec<&str> = instance["settings"]["ipConfiguration"]["authorizedNetworks"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|network| network["value"].as_str())
            .collect();
        let open = address_ranges::public_sources(&networks, &address_ranges::EVERY_ADDRESS);
        if open.is_empty() {
            continue;
        }
        failed = true;
        resources.child(&snapshot.project, "instances", instance["name"].as_str());
        facts.push(Fact {
            key: format!("instance-{name}"),
            label: "Open to any address",
            detail: format!("{name} authorizes {}.", open.join(" and ")),
            source: SQL_SOURCE,
        });
    }
    Evaluation {
        resources,
        outcome: verdict(failed),
        coverage: coverage(
            !snapshot.sql_instances.items.is_empty(),
            &snapshot.sql_instances.gaps,
        ),
        facts,
    }
    .not_applicable_when_none(
        snapshot.sql_instances.items.len(),
        "Cloud SQL instance",
        SQL_SOURCE,
    )
}

fn sql_ssl_enforced(snapshot: &Snapshot) -> Evaluation {
    let mut facts = gap_facts(SQL_SOURCE, &snapshot.sql_instances.gaps);
    let mut resources = Resources::default();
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
        resources.child(&snapshot.project, "instances", instance["name"].as_str());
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
        resources,
        outcome: verdict(failed),
        coverage: coverage(
            !snapshot.sql_instances.items.is_empty(),
            &snapshot.sql_instances.gaps,
        ),
        facts,
    }
    .not_applicable_when_none(
        snapshot.sql_instances.items.len(),
        "Cloud SQL instance",
        SQL_SOURCE,
    )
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
                .or_else(|| security_operations::evaluate(rule, snapshot))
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
    results_leaving_out(
        snapshot,
        parameters,
        e8_settings,
        &[],
        started_at,
        finished_at,
    )
}

/// [`results_with_settings`], each check naming what of the organization was left out.
pub(crate) fn results_leaving_out(
    snapshot: &Snapshot,
    parameters: &Parameters,
    e8_settings: &EssentialEightSettings,
    left_out: &[LeftOut],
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
            let mut evaluation = evaluate(rule, snapshot, parameters, e8_settings, now)?;
            evaluation
                .evaluation
                .facts
                .extend(exclusions::facts(left_out));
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
    unread_leaving_out(project, error, e8_settings, &[], started_at, finished_at)
}

/// [`unread_with_settings`], each check naming what of the organization was left out.
pub(crate) fn unread_leaving_out(
    project: &super::collect::Project,
    error: SourceError,
    e8_settings: &EssentialEightSettings,
    left_out: &[LeftOut],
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
        network_firewall_policies: Listing::failed(error),
        hierarchical_firewall_policies: None,
        folder_gaps: Vec::new(),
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
        essential_contacts: Listing::failed(error),
        scc_services: Listing::failed(error),
        scc_threat_findings: Listing::failed(error),
        ancestor_sinks: Listing::failed(error),
        alert_policies: Listing::failed(error),
        log_buckets: Listing::failed(error),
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
            let mut evaluation = evaluate(rule, &snapshot, &parameters, e8_settings, finished_at)?;
            evaluation
                .evaluation
                .facts
                .extend(exclusions::facts(left_out));
            Some(check(rule, &snapshot, evaluation, started_at, finished_at))
        })
        .collect()
}

fn check(
    rule: &RuleIdentity,
    snapshot: &Snapshot,
    mut rule_eval: RuleEvaluation,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let resources = std::mem::take(&mut rule_eval.evaluation.resources);
    let mut result =
        super::trim::fit_check_result(rule, &snapshot.project, rule_eval, started_at, finished_at);
    if let Some(passed_over) = super::untested::passed_over(rule, snapshot) {
        result = result.passing_over(passed_over);
    }
    if result.collection().coverage.state() != crate::connector_contract::CoverageState::Complete {
        return result;
    }
    crate::connector_contract::portable::without_unfit_resources(
        MAX_WORKSPACE_ID,
        result.with_failing_resources(resources.finish()),
    )
}
