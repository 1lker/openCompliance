//! The 8 critical Google Cloud tests added by IAN-218.
//!
//! Each rule evaluates one project's [`Snapshot`] against operator [`Parameters`] and produces an
//! [`Evaluation`] through the connector contract. Incomplete coverage (disabled API, missing
//! permission, rate limit, pagination gap, unreachable location, missing policy, unspecified
//! Cloud Run ingress, or Cloud Functions v1/v2 cross-check mismatch) is always recorded as a
//! coverage gap and never passes.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, Ipv6Addr},
};

use serde_json::Value;

use super::{
    PORT_BEARING_FIREWALL_PROTOCOLS, Parameters,
    collect::{
        BackingCloudRunService, InheritedPolicy, Project, ResourceGap, ResourcePolicy, Snapshot,
    },
    essential_eight_constants::{
        normalize_enum_upper, normalize_list_lower, normalize_token_lower, resource_location,
    },
    normalize_firewall_protocol,
    rules::{
        Evaluation, FOLDER_POLICY_PERMISSION, Fact, ORGANIZATION_POLICY_PERMISSION, coverage,
        listed, rule,
    },
    source::SourceError,
};
use crate::connector_contract::{
    Outcome, RuleIdentity,
    catalog::{CatalogRule, RuleVersion},
};

const RESOURCE_MANAGER_SOURCE: &str = "Cloud Resource Manager projects.getIamPolicy";
const INHERITED_POLICY_SOURCE: &str =
    "Cloud Resource Manager organizations.getIamPolicy and folders.getIamPolicy";
const SA_ADMIN_SOURCE: &str = "Cloud Resource Manager getIamPolicy and IAM serviceAccounts.list";
const FIREWALL_SOURCE: &str = "Compute Engine firewalls.list";
const CLOUD_RUN_SOURCE: &str =
    "Cloud Run v1 locations.list and v2 services.list, services.getIamPolicy";
const CLOUD_FUNCTIONS_SOURCE: &str =
    "Cloud Functions v2/v1 functions.list, getIamPolicy, and backing Cloud Run services";
const SQL_SOURCE: &str = "Cloud SQL Admin instances.list";
const KMS_SOURCE: &str =
    "Cloud KMS locations.list, keyRings.list, cryptoKeys.list, and getIamPolicy";
const BIGQUERY_SOURCE: &str = "BigQuery datasets.list and datasets.get";

// =========================================================================
// Rule identities (8 critical Google Cloud rules)
// =========================================================================

pub const AUDIT_LOGS_DATA_ACCESS: RuleIdentity = rule(
    "google-cloud.audit-logs-data-access",
    "google-cloud.audit-logs-data-access@1",
    &[
        "resourcemanager.projects.getIamPolicy",
        FOLDER_POLICY_PERMISSION,
        ORGANIZATION_POLICY_PERMISSION,
    ],
    "gcp-audit-logs-data-access",
    "Data Access audit logs are on for all services",
    "Data Access audit logs cover every required log type for allServices across the project allow policy and inherited folder and organization policies, with no exemptedMembers on any audit log configuration.",
);

pub const IAM_SA_NO_ADMIN_ROLES: RuleIdentity = rule(
    "google-cloud.iam-sa-no-admin-roles",
    "google-cloud.iam-sa-no-admin-roles@1",
    &[
        "resourcemanager.projects.getIamPolicy",
        FOLDER_POLICY_PERMISSION,
        ORGANIZATION_POLICY_PERMISSION,
        "iam.serviceAccounts.list",
    ],
    "gcp-iam-sa-no-admin-roles",
    "User-created service accounts do not hold Owner, Editor or admin roles",
    "No user-created service account holds roles/owner, roles/editor, or any admin role in the project allow policy or inherited folder and organization policies.",
);

pub const FW_NO_PUBLIC_ALL_PORTS: RuleIdentity = rule(
    "google-cloud.fw-no-public-all-ports",
    "google-cloud.fw-no-public-all-ports@1",
    &["compute.firewalls.list"],
    "gcp-fw-no-public-all-ports",
    "No firewall rule exposes ports to the whole internet beyond the allowed public ports",
    "No enabled, non-exempt ingress firewall rule exposes disallowed protocols or ports to a public source range, or exposes all TCP or all UDP ports to any non-private source range.",
);

pub const RUN_NO_PUBLIC_INVOKER: RuleIdentity = rule(
    "google-cloud.run-no-public-invoker",
    "google-cloud.run-no-public-invoker@1",
    &[
        "run.locations.list",
        "run.services.list",
        "run.services.getIamPolicy",
    ],
    "gcp-run-no-public-invoker",
    "No Cloud Run service can be invoked by the public",
    "No Cloud Run service outside the intentionally public list permits public invocation (allUsers, allAuthenticatedUsers, or invokerIamDisabled) while reachable through public ingress.",
);

pub const FUNCTIONS_NO_PUBLIC_INVOKER: RuleIdentity = rule(
    "google-cloud.functions-no-public-invoker",
    "google-cloud.functions-no-public-invoker@1",
    &[
        "cloudfunctions.functions.list",
        "cloudfunctions.functions.getIamPolicy",
        "run.locations.list",
        "run.services.list",
        "run.services.getIamPolicy",
    ],
    "gcp-functions-no-public-invoker",
    "No Cloud Function (1st or 2nd gen) can be invoked by the public",
    "No HTTP-triggered Cloud Function (1st or 2nd gen) outside the intentionally public list permits public invocation through its IAM policy or backing Cloud Run service while exposed to non-internal ingress.",
);

pub const SQL_AUTOMATED_BACKUPS: RuleIdentity = rule(
    "google-cloud.sql-automated-backups",
    "google-cloud.sql-automated-backups@1",
    &["cloudsql.instances.list"],
    "gcp-sql-automated-backups",
    "Cloud SQL instances take automated backups",
    "Every Cloud SQL primary instance in the project has automated backups enabled and meets any operator-configured minimum retained backup count.",
);

pub const KMS_KEY_NOT_PUBLIC: RuleIdentity = rule(
    "google-cloud.kms-key-not-public",
    "google-cloud.kms-key-not-public@1",
    &[
        "cloudkms.locations.list",
        "cloudkms.keyRings.list",
        "cloudkms.cryptoKeys.list",
        "cloudkms.keyRings.getIamPolicy",
        "cloudkms.cryptoKeys.getIamPolicy",
    ],
    "gcp-kms-key-not-public",
    "Cloud KMS keys are not accessible to the public",
    "No Cloud KMS key ring or crypto key in the project grants IAM access to allUsers or allAuthenticatedUsers.",
);

pub const BQ_DATASET_NOT_PUBLIC: RuleIdentity = rule(
    "google-cloud.bq-dataset-not-public",
    "google-cloud.bq-dataset-not-public@1",
    &["bigquery.datasets.get"],
    "gcp-bq-dataset-not-public",
    "No BigQuery dataset is open to the public",
    "No BigQuery dataset in the project grants access to allUsers or allAuthenticatedUsers through specialGroup or iamMember.",
);

// =========================================================================
// Catalog definitions (8 critical Google Cloud rules)
// =========================================================================

pub const CATALOG_AUDIT_LOGS_DATA_ACCESS: CatalogRule = CatalogRule {
    rule: AUDIT_LOGS_DATA_ACCESS,
    resource_scope: "The auditConfigs of each Google Cloud project's allow policy. When the connector reads an organization, also the allow policies of the organization and of each folder above the project.",
    how_to_fix: "Enable Data Access audit logs (ADMIN_READ, DATA_READ, and DATA_WRITE by default) for allServices in IAM Audit Logs on the organization or project, and remove all exemptedMembers from every audit log configuration. When evidence is insufficient, grant the connector's service account Security Reviewer on the project or organization and run the tests again.",
    versions: &[RuleVersion {
        version: AUDIT_LOGS_DATA_ACCESS.version,
        checks: "Reads auditConfigs from the project's allow policy and, when the connector reads an organization, from the organization and each folder above the project. Verifies that the union of log types configured under allServices covers every required audit log type (ADMIN_READ, DATA_READ, and DATA_WRITE by default) and checks every service and level for exemptedMembers. With a list of projects inherited policies are not read, and the result says so.",
        passes_when: "Every required audit log type is enabled under allServices across the readable policies, no audit log configuration lists any exemptedMembers, and every policy in scope was read.",
        fails_when: "Any audit log configuration at any level lists exemptedMembers, or, when all policies in scope were read, at least one required log type is missing from allServices.",
        insufficient_when: "The project's allow policy could not be read, an inherited folder or organization allow policy could not be read (including when a missing log type might be covered by an unread ancestor), or no required audit log types are configured.",
    }],
};

pub const CATALOG_IAM_SA_NO_ADMIN_ROLES: CatalogRule = CatalogRule {
    rule: IAM_SA_NO_ADMIN_ROLES,
    resource_scope: "User-created service accounts and IAM allow policies of each Google Cloud project the connector reads. When the connector reads an organization, also the allow policies of the organization and of each folder above the project.",
    how_to_fix: "Replace Owner, Editor, and admin roles on user-created service accounts with narrow least-privilege predefined or custom roles. When evidence is insufficient, grant the connector's service account Security Reviewer on the project or organization and run the tests again.",
    versions: &[RuleVersion {
        version: IAM_SA_NO_ADMIN_ROLES.version,
        checks: "Lists the project's service accounts and inspects allow policy bindings on the project (and inherited folders and organization when reading an organization) for user-created service accounts holding roles/owner, roles/editor, or any role whose name contains admin. Google-managed service agents are excluded. With a list of projects inherited policies are not read, and the result says so.",
        passes_when: "No user-created service account holds roles/owner, roles/editor, or an admin role in any policy read, and both service accounts and all policies in scope were read in full.",
        fails_when: "At least one user-created service account holds roles/owner, roles/editor, or an admin role on the project or an inherited folder or organization; each account, role, and resource is listed.",
        insufficient_when: "The IAM API is not enabled, the project or an inherited allow policy could not be read, service accounts could not be listed to their last page, or the service account lacks a permission.",
    }],
};

pub const CATALOG_FW_NO_PUBLIC_ALL_PORTS: CatalogRule = CatalogRule {
    rule: FW_NO_PUBLIC_ALL_PORTS,
    resource_scope: "Enabled ingress VPC firewall rules of each Google Cloud project the connector reads.",
    how_to_fix: "Restrict firewall rules to the specific protocols, ports, and private CIDR ranges required, or remove overly permissive ingress rules. Documented exceptions can be listed in the exempt firewall rules parameter. When evidence is insufficient, enable the Compute Engine API or grant the connector's service account Security Reviewer and run the tests again.",
    versions: &[RuleVersion {
        version: FW_NO_PUBLIC_ALL_PORTS.version,
        checks: "Inspects every enabled ingress firewall rule with allow entries. Flags rules that expose any protocol or port outside the allowed public protocol-ports parameter from a public source range (0.0.0.0/0 by default), or that allow all TCP ports (1-65535) or all UDP ports (1-65535) from any non-private IPv4 or IPv6 CIDR range.",
        passes_when: "Every enabled, non-exempt ingress firewall rule stays within the allowed public protocols and ports for public source ranges and does not open all TCP or all UDP ports to any non-private CIDR range.",
        fails_when: "At least one enabled, non-exempt ingress firewall rule exposes disallowed protocols or ports to a public source range, or allows all TCP or all UDP ports from a non-private CIDR range.",
        insufficient_when: "The Compute Engine API is not enabled, the service account lacks compute.firewalls.list, Google limited requests, or the firewall listing was incomplete.",
    }],
};

pub const CATALOG_RUN_NO_PUBLIC_INVOKER: CatalogRule = CatalogRule {
    rule: RUN_NO_PUBLIC_INVOKER,
    resource_scope: "Cloud Run v2 services and their IAM allow policies across all regions of each Google Cloud project the connector reads.",
    how_to_fix: "Remove allUsers and allAuthenticatedUsers from Cloud Run service IAM policies, keep invoker IAM authentication enabled, or restrict ingress to INGRESS_TRAFFIC_INTERNAL_ONLY or INGRESS_TRAFFIC_NONE. Services meant to be public can be listed in the intentionally public services parameter. When evidence is insufficient, enable the Cloud Run Admin API and grant Security Reviewer on the project.",
    versions: &[RuleVersion {
        version: RUN_NO_PUBLIC_INVOKER.version,
        checks: "Lists Cloud Run locations and services and reads each service's ingress setting, invokerIamDisabled flag, and IAM allow policy for grants to allUsers or allAuthenticatedUsers.",
        passes_when: "Every Cloud Run service has a specified ingress setting, every service and region policy was read, and no service outside the intentionally public list permits public invocation with public ingress.",
        fails_when: "At least one Cloud Run service outside the intentionally public list allows public invocation (allUsers, allAuthenticatedUsers, or invokerIamDisabled) with ingress outside the non-public ingress list.",
        insufficient_when: "The Cloud Run Admin API is not enabled, any region or service IAM policy could not be read, a listing was incomplete, or a service reports INGRESS_TRAFFIC_UNSPECIFIED.",
    }],
};

pub const CATALOG_FUNCTIONS_NO_PUBLIC_INVOKER: CatalogRule = CatalogRule {
    rule: FUNCTIONS_NO_PUBLIC_INVOKER,
    resource_scope: "1st and 2nd generation HTTP-triggered Cloud Functions, their IAM allow policies, and backing Cloud Run services in each Google Cloud project the connector reads.",
    how_to_fix: "Remove allUsers and allAuthenticatedUsers from invoker roles on the Cloud Function and (for 2nd gen) its backing Cloud Run service, keep invoker IAM authentication enabled, or restrict both the function ingress and backing Cloud Run ingress to non-public settings. Functions meant to be public can be listed in the intentionally public functions parameter. When evidence is insufficient, enable the Cloud Functions and Cloud Run Admin APIs and grant Security Reviewer (which includes cloudfunctions.functions.list, cloudfunctions.functions.getIamPolicy, run.locations.list, run.services.list, and run.services.getIamPolicy) on the project.",
    versions: &[RuleVersion {
        version: FUNCTIONS_NO_PUBLIC_INVOKER.version,
        checks: "Lists HTTP-triggered Cloud Functions via both the v2 and v1 APIs, cross-checks 1st gen coverage between them, reads each function's IAM allow policy (via v1 for 1st gen and v2 for 2nd gen), and for 2nd gen functions also inspects the backing Cloud Run service's ingress setting, invokerIamDisabled flag, and IAM policy.",
        passes_when: "The Cloud Functions API is enabled, v1 and v2 listings agree with no unreachable locations, all function and backing Cloud Run services and policies were read with specified backing ingress, and no HTTP function outside the intentionally public list permits public invocation while exposed by its own or its backing Cloud Run ingress.",
        fails_when: "At least one HTTP-triggered Cloud Function outside the intentionally public list grants public invocation (allUsers, allAuthenticatedUsers, or backing Cloud Run invokerIamDisabled) while either its ingressSettings or (for 2nd gen) its backing Cloud Run ingress allows public traffic.",
        insufficient_when: "The Cloud Functions API is disabled, any listing has gaps or unreachable locations, v1 and v2 listings disagree on a 1st gen function, a backing Cloud Run service reports INGRESS_TRAFFIC_UNSPECIFIED, or a function or backing Cloud Run service or IAM policy could not be read.",
    }],
};

pub const CATALOG_SQL_AUTOMATED_BACKUPS: CatalogRule = CatalogRule {
    rule: SQL_AUTOMATED_BACKUPS,
    resource_scope: "Cloud SQL primary instances in each Google Cloud project the connector reads (read replicas, read pools, and on-premises source representations are skipped).",
    how_to_fix: "Enable automated backups on every primary Cloud SQL instance and configure retained backup counts to meet your recovery policy. When evidence is insufficient, enable the Cloud SQL Admin API or grant the connector's service account Security Reviewer on the project and run the tests again.",
    versions: &[RuleVersion {
        version: SQL_AUTOMATED_BACKUPS.version,
        checks: "Reads settings.backupConfiguration for every Cloud SQL primary instance in the project (READ_REPLICA_INSTANCE, READ_POOL_INSTANCE, and ON_PREMISES_INSTANCE are skipped) to verify automated backups are enabled and, when configured, that retainedBackups meets the operator minimum.",
        passes_when: "Every evaluated Cloud SQL primary instance has automated backups enabled and meets any configured minimum retained backup count, or the project has no evaluated primary instances.",
        fails_when: "At least one evaluated Cloud SQL primary instance has automated backups disabled, or retains fewer backups than the operator-configured minimum.",
        insufficient_when: "The Cloud SQL Admin API is not enabled, the service account lacks cloudsql.instances.list, Google marked the instance listing incomplete, or retainedBackups is unreadable when a minimum count is configured.",
    }],
};

pub const CATALOG_KMS_KEY_NOT_PUBLIC: CatalogRule = CatalogRule {
    rule: KMS_KEY_NOT_PUBLIC,
    resource_scope: "Cloud KMS key rings and crypto keys across all locations of each Google Cloud project the connector reads.",
    how_to_fix: "Remove allUsers and allAuthenticatedUsers from IAM policies on all Cloud KMS key rings and crypto keys. When evidence is insufficient, enable the Cloud KMS API and grant the connector's service account Security Reviewer on the project and run the tests again.",
    versions: &[RuleVersion {
        version: KMS_KEY_NOT_PUBLIC.version,
        checks: "Lists Cloud KMS locations, key rings, and crypto keys and inspects the IAM allow policy of every key ring and crypto key for grants to allUsers or allAuthenticatedUsers.",
        passes_when: "All Cloud KMS locations, key rings, crypto keys, and IAM policies were read in full and none grants access to allUsers or allAuthenticatedUsers.",
        fails_when: "At least one Cloud KMS key ring or crypto key grants IAM access to allUsers or allAuthenticatedUsers; each resource and public binding is listed.",
        insufficient_when: "The Cloud KMS API is not enabled, the service account lacks a cloudkms list or getIamPolicy permission, any location, key ring, or key listing was incomplete, or any IAM policy could not be read.",
    }],
};

pub const CATALOG_BQ_DATASET_NOT_PUBLIC: CatalogRule = CatalogRule {
    rule: BQ_DATASET_NOT_PUBLIC,
    resource_scope: "BigQuery datasets and their access controls in each Google Cloud project the connector reads.",
    how_to_fix: "Remove allUsers and allAuthenticatedUsers entries (both specialGroup and iamMember) from BigQuery dataset access controls. When evidence is insufficient, enable the BigQuery API and grant the connector's service account roles/bigquery.metadataViewer on the project and run the tests again.",
    versions: &[RuleVersion {
        version: BQ_DATASET_NOT_PUBLIC.version,
        checks: "Lists all BigQuery datasets in the project (including hidden datasets with all=true), reads each dataset's access controls at accessPolicyVersion=3, and checks every access entry for allUsers or allAuthenticatedUsers in specialGroup or iamMember.",
        passes_when: "All BigQuery datasets and their access controls were read in full and none grants access to allUsers or allAuthenticatedUsers.",
        fails_when: "At least one BigQuery dataset grants access to allUsers or allAuthenticatedUsers via specialGroup or iamMember; each dataset and public access entry is listed.",
        insufficient_when: "The BigQuery API is not enabled, the service account lacks bigquery.datasets.get (roles/bigquery.metadataViewer), Google limited requests, or a dataset listing or get request was incomplete.",
    }],
};

pub const CRITICAL_TESTS_CATALOG: &[CatalogRule] = &[
    CATALOG_AUDIT_LOGS_DATA_ACCESS,
    CATALOG_IAM_SA_NO_ADMIN_ROLES,
    CATALOG_FW_NO_PUBLIC_ALL_PORTS,
    CATALOG_RUN_NO_PUBLIC_INVOKER,
    CATALOG_FUNCTIONS_NO_PUBLIC_INVOKER,
    CATALOG_SQL_AUTOMATED_BACKUPS,
    CATALOG_KMS_KEY_NOT_PUBLIC,
    CATALOG_BQ_DATASET_NOT_PUBLIC,
];

// =========================================================================
// Shared evaluation helpers
// =========================================================================

fn finalize(
    failed: bool,
    undecided: bool,
    observed_any: bool,
    gaps: &[SourceError],
    facts: Vec<Fact>,
) -> Evaluation {
    let outcome = if failed {
        Outcome::Failed
    } else if undecided || !gaps.is_empty() {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    Evaluation {
        outcome,
        coverage: coverage(observed_any, gaps),
        facts,
    }
}

fn push_unique_gap(target: &mut Vec<SourceError>, error: SourceError) {
    if !target.contains(&error) {
        target.push(error);
    }
}

fn push_unique_gaps(target: &mut Vec<SourceError>, extra: &[SourceError]) {
    for &gap in extra {
        push_unique_gap(target, gap);
    }
}

fn listing_gap_facts(prefix: &str, source: &'static str, gaps: &[SourceError]) -> Vec<Fact> {
    gaps.iter()
        .enumerate()
        .map(|(index, gap)| Fact {
            key: format!("{prefix}-gap-{index}"),
            label: "Not read",
            detail: format!("Part of the project could not be read: {}.", gap.describe()),
            source,
        })
        .collect()
}

struct GapSink<'a> {
    gaps: &'a mut Vec<SourceError>,
    facts: &'a mut Vec<Fact>,
}

impl GapSink<'_> {
    fn record_resource_gaps(
        &mut self,
        prefix: &str,
        label: &'static str,
        action: &str,
        source: &'static str,
        resource_gaps: &[ResourceGap],
    ) {
        for (index, gap) in resource_gaps.iter().enumerate() {
            push_unique_gap(self.gaps, gap.error);
            self.facts.push(Fact {
                key: format!("{prefix}-{index}"),
                label,
                detail: format!(
                    "{action} in {} could not be read: {}.",
                    gap.resource,
                    gap.error.describe()
                ),
                source,
            });
        }
    }

    fn record_unattributed_listing_gaps(
        &mut self,
        prefix: &str,
        source: &'static str,
        listing_gaps: &[SourceError],
        attributed: &[ResourceGap],
    ) {
        push_unique_gaps(self.gaps, listing_gaps);
        let unattributed: Vec<SourceError> = listing_gaps
            .iter()
            .copied()
            .filter(|err| !attributed.iter().any(|gap| gap.error == *err))
            .collect();
        self.facts
            .extend(listing_gap_facts(prefix, source, &unattributed));
    }

    fn record_unreachable(
        &mut self,
        prefix: &str,
        label: &'static str,
        context: &str,
        source: &'static str,
        unreachable: &[String],
    ) {
        for (index, location) in unreachable.iter().enumerate() {
            push_unique_gap(self.gaps, SourceError::PartialListing);
            self.facts.push(Fact {
                key: format!("{prefix}-unreachable-{index}"),
                label,
                detail: format!("{context} reported unreachable location {location}."),
                source,
            });
        }
    }
}

fn normalize_list_upper(items: &[String]) -> Vec<String> {
    items
        .iter()
        .map(|item| item.trim().to_ascii_uppercase())
        .filter(|item| !item.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Rewrites `projects/{project.number}/...` to `projects/{project.id}/...` when the prefix
/// matches this project's own Resource Manager project number, leaving all other names intact.
fn canonical_project_resource(resource: &str, project: &Project) -> String {
    let trimmed = resource.trim();
    if let Some(number) = project.number.as_deref()
        && let Some(rest) = trimmed.strip_prefix("projects/")
        && let Some((proj, suffix)) = rest.split_once('/')
        && proj == number
    {
        return format!("projects/{}/{suffix}", project.id);
    }
    trimmed.to_owned()
}

fn find_project_resource_policy<'a>(
    policies: &'a [ResourcePolicy],
    resource: &str,
    project: &Project,
) -> Option<&'a Result<Value, SourceError>> {
    let target = canonical_project_resource(resource, project);
    let mut first_ok: Option<&'a Result<Value, SourceError>> = None;
    for entry in policies {
        if canonical_project_resource(&entry.resource, project) == target {
            if entry.policy.is_err() {
                return Some(&entry.policy);
            }
            first_ok.get_or_insert(&entry.policy);
        }
    }
    first_ok
}

/// The backing Cloud Run service reads of one 2nd gen Cloud Function.
struct BackingReads<'a> {
    service_name: &'a str,
    service: &'a Result<Value, SourceError>,
    policy: &'a Result<Value, SourceError>,
}

/// What the snapshot holds for the backing Cloud Run service of one 2nd gen Cloud Function.
enum BackingLookup<'a> {
    /// No entry: the backing service was not read.
    Missing,
    /// Every entry names the same backing service.
    Read(BackingReads<'a>),
    /// The entries name different backing services, so which one serves the function is not
    /// known. Holds every entry for the function, in snapshot order.
    Conflicting(Vec<&'a BackingCloudRunService>),
}

/// Finds the backing Cloud Run service reads of a 2nd gen Cloud Function. When the snapshot holds
/// more than one entry for the function and they name the same service, a failed service read and
/// a failed policy read are each chosen over a successful one, as in
/// [`find_project_resource_policy`], so another entry for the same function never hides a
/// failure. Entries that name different services are returned as conflicting.
fn find_backing_reads<'a>(
    entries: &'a [BackingCloudRunService],
    function: &str,
    project: &Project,
) -> BackingLookup<'a> {
    let target = canonical_project_resource(function, project);
    let matching: Vec<&'a BackingCloudRunService> = entries
        .iter()
        .filter(|entry| canonical_project_resource(&entry.function, project) == target)
        .collect();
    let Some((first, rest)) = matching.split_first() else {
        return BackingLookup::Missing;
    };
    let service = canonical_project_resource(&first.service_name, project);
    if rest
        .iter()
        .any(|entry| canonical_project_resource(&entry.service_name, project) != service)
    {
        return BackingLookup::Conflicting(matching);
    }
    let mut reads = BackingReads {
        service_name: &first.service_name,
        service: &first.service,
        policy: &first.policy,
    };
    for entry in rest {
        if reads.service.is_ok() && entry.service.is_err() {
            reads.service = &entry.service;
        }
        if reads.policy.is_ok() && entry.policy.is_err() {
            reads.policy = &entry.policy;
        }
    }
    BackingLookup::Read(reads)
}

fn matches_named_resource(
    list: &[String],
    full_name: &str,
    location: Option<&str>,
    short_name: &str,
) -> bool {
    let full = normalize_token_lower(full_name);
    let short = normalize_token_lower(short_name);
    let loc_short = match (location.and_then(normalize_token_lower), &short) {
        (Some(loc), Some(name)) => Some(format!("{loc}/{name}")),
        _ => None,
    };
    list.iter().any(|entry| {
        full.as_deref() == Some(entry.as_str())
            || short.as_deref() == Some(entry.as_str())
            || loc_short.as_deref() == Some(entry.as_str())
    })
}

fn is_public_member(member: &str) -> bool {
    normalize_token_lower(member)
        .is_some_and(|value| value == "allusers" || value == "allauthenticatedusers")
}

fn format_condition(condition: &Value) -> Option<String> {
    if !condition.is_object() {
        return None;
    }
    let title = condition["title"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let expression = condition["expression"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match (title, expression) {
        (Some(t), Some(e)) => Some(format!("{t} ({e})")),
        (Some(t), None) => Some(t.to_owned()),
        (None, Some(e)) => Some(e.to_owned()),
        (None, None) => None,
    }
}

struct PublicBinding {
    role: String,
    member: String,
    condition: Option<String>,
}

fn extract_public_bindings(policy: &Value) -> Vec<PublicBinding> {
    let mut bindings = Vec::new();
    for binding in policy["bindings"].as_array().into_iter().flatten() {
        let role = binding["role"]
            .as_str()
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .unwrap_or("unspecified role");
        let condition = format_condition(&binding["condition"]);
        for member in binding["members"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|m| is_public_member(m))
        {
            bindings.push(PublicBinding {
                role: role.to_owned(),
                member: member.to_owned(),
                condition: condition.clone(),
            });
        }
    }
    bindings
}

fn format_public_bindings(bindings: &[PublicBinding]) -> String {
    let mut formatted: Vec<String> = bindings
        .iter()
        .map(|binding| match &binding.condition {
            Some(cond) => format!(
                "{} via {} [condition: {cond}]",
                binding.member, binding.role
            ),
            None => format!("{} via {}", binding.member, binding.role),
        })
        .collect();
    formatted.sort_unstable();
    formatted.dedup();
    formatted.join(", ")
}

// =========================================================================
// Rule 1: google-cloud.audit-logs-data-access
// =========================================================================

#[derive(Default)]
struct AuditLogState {
    covered_all_services: BTreeSet<String>,
    exempt_index: usize,
    exempted_fail: bool,
    facts: Vec<Fact>,
}

impl AuditLogState {
    fn inspect_policy(
        &mut self,
        resource: &str,
        fact_key: String,
        policy: &Value,
        source: &'static str,
    ) {
        let configs = policy["auditConfigs"].as_array();
        let mut summaries = Vec::new();

        for config in configs.into_iter().flatten() {
            let service = config["service"].as_str().map_or("", str::trim);
            let service_display = if service.is_empty() {
                "unknown-service"
            } else {
                service
            };
            let is_all_services = service == "allServices";
            let mut log_summaries = Vec::new();

            for log_cfg in config["auditLogConfigs"].as_array().into_iter().flatten() {
                let log_type = log_cfg["logType"].as_str().and_then(normalize_enum_upper);
                if is_all_services && let Some(lt) = &log_type {
                    self.covered_all_services.insert(lt.clone());
                }
                let exempted: Vec<&str> = log_cfg["exemptedMembers"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|member| !member.is_empty())
                    .collect();
                let lt_display = log_type.as_deref().unwrap_or("UNSPECIFIED");
                if exempted.is_empty() {
                    log_summaries.push(lt_display.to_owned());
                } else {
                    self.exempted_fail = true;
                    let idx = self.exempt_index;
                    self.exempt_index += 1;
                    let joined = exempted.join(", ");
                    log_summaries.push(format!("{lt_display} (exempted: {joined})"));
                    self.facts.push(Fact {
                        key: format!("exempt-{idx}"),
                        label: "Audit log exemption",
                        detail: format!(
                            "{resource} exempts {joined} from {lt_display} audit logs on service {service_display}."
                        ),
                        source,
                    });
                }
            }

            if log_summaries.is_empty() {
                summaries.push(format!("{service_display}: []"));
            } else {
                summaries.push(format!("{service_display}: [{}]", log_summaries.join(", ")));
            }
        }

        let detail = if summaries.is_empty() {
            format!("{resource} defines no auditConfigs.")
        } else {
            format!("{resource} auditConfigs: {}.", summaries.join("; "))
        };
        self.facts.push(Fact {
            key: fact_key,
            label: "Audit log configuration",
            detail,
            source,
        });
    }
}

fn audit_logs_data_access(snapshot: &Snapshot, parameters: &Parameters) -> Evaluation {
    let project_resource = format!("projects/{}", snapshot.project.id);
    let mut state = AuditLogState::default();
    let mut gaps = Vec::new();
    let mut observed_any = false;

    match &snapshot.iam_policy {
        Ok(project_policy) => {
            observed_any = true;
            state.inspect_policy(
                &project_resource,
                "audit-configs-project".to_owned(),
                project_policy,
                RESOURCE_MANAGER_SOURCE,
            );
        }
        Err(error) => {
            push_unique_gap(&mut gaps, *error);
            state.facts.push(Fact {
                key: "project-policy-not-read".to_owned(),
                label: "Project allow policy not read",
                detail: format!(
                    "The allow policy of {project_resource} could not be read: {}.",
                    error.describe()
                ),
                source: RESOURCE_MANAGER_SOURCE,
            });
        }
    }

    if let Some(inherited) = &snapshot.inherited_policies {
        for (idx, InheritedPolicy { resource, policy }) in inherited.iter().enumerate() {
            match policy {
                Ok(anc_policy) => {
                    observed_any = true;
                    state.inspect_policy(
                        resource,
                        format!("audit-configs-ancestor-{idx}"),
                        anc_policy,
                        INHERITED_POLICY_SOURCE,
                    );
                }
                Err(error) => {
                    push_unique_gap(&mut gaps, *error);
                    state.facts.push(Fact {
                        key: format!("inherited-not-read-{idx}"),
                        label: "Inherited allow policy not read",
                        detail: format!(
                            "The allow policy of {resource} could not be read: {}.",
                            error.describe()
                        ),
                        source: INHERITED_POLICY_SOURCE,
                    });
                }
            }
        }
    } else {
        state.facts.push(Fact {
            key: "inherited-not-read".to_owned(),
            label: "Inherited policies not read",
            detail: "Audit log configurations on a folder or the organization above the project were not read: with a list of projects the connector reads only each project's own allow policy.".to_owned(),
            source: RESOURCE_MANAGER_SOURCE,
        });
    }

    let required = normalize_list_upper(&parameters.required_audit_log_types);
    if required.is_empty() {
        state.facts.push(Fact {
            key: "required-log-types-empty".to_owned(),
            label: "Required audit log types unset",
            detail: "No required Data Access audit log types were configured.".to_owned(),
            source: RESOURCE_MANAGER_SOURCE,
        });
    }

    let missing: Vec<&str> = required
        .iter()
        .map(String::as_str)
        .filter(|lt| !state.covered_all_services.contains(*lt))
        .collect();

    if !missing.is_empty() {
        if gaps.is_empty() {
            state.facts.push(Fact {
                key: "missing-log-types".to_owned(),
                label: "Data Access audit log types missing",
                detail: format!(
                    "allServices is missing required Data Access audit log type(s): {}.",
                    missing.join(", ")
                ),
                source: RESOURCE_MANAGER_SOURCE,
            });
        } else if observed_any {
            let source = if snapshot.iam_policy.is_err() {
                RESOURCE_MANAGER_SOURCE
            } else {
                INHERITED_POLICY_SOURCE
            };
            state.facts.push(Fact {
                key: "missing-log-types-incomplete".to_owned(),
                label: "Data Access audit log types incomplete",
                detail: format!(
                    "Readable policies are missing allServices Data Access audit log type(s): {}, and one or more project, folder, or organization allow policies could not be read.",
                    missing.join(", ")
                ),
                source,
            });
        }
    }

    let failed = state.exempted_fail || (!missing.is_empty() && gaps.is_empty());
    let undecided = required.is_empty() || (!missing.is_empty() && !gaps.is_empty());
    finalize(failed, undecided, observed_any, &gaps, state.facts)
}

// =========================================================================
// Rule 2: google-cloud.iam-sa-no-admin-roles
// =========================================================================

fn is_admin_role(role: &str) -> bool {
    let normalized = role.trim().to_ascii_lowercase();
    let role_id = normalized.rsplit('/').next().unwrap_or(&normalized);
    normalized == "roles/owner" || normalized == "roles/editor" || role_id.contains("admin")
}

fn is_ascii_digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn is_digits_then_identifier(value: &str) -> bool {
    value
        .split_once('-')
        .is_some_and(|(number, id)| is_ascii_digits(number) && !id.is_empty())
}

fn has_prefixed_digits(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(is_ascii_digits)
}

fn has_prefixed_digits_id(value: &str, prefix: &str) -> bool {
    value
        .strip_prefix(prefix)
        .is_some_and(is_digits_then_identifier)
}

fn is_service_scoped_local(local: &str) -> bool {
    has_prefixed_digits(local, "service-")
        || has_prefixed_digits(local, "service-org-")
        || has_prefixed_digits(local, "service-folder-")
}

/// Non-`gcp-sa-*` `.iam.gserviceaccount.com` domains whose documented Google-managed service agent
/// email format is `service-PROJECT_NUMBER@<domain>`.
///
/// Reference: https://docs.cloud.google.com/iam/docs/service-agents
const FIXED_SERVICE_PROJECT_AGENT_DOMAINS: &[&str] = &[
    "cloud-filer.iam.gserviceaccount.com",
    "cloud-memcache-sa.iam.gserviceaccount.com",
    "cloud-ml.iam.gserviceaccount.com",
    "cloud-redis.iam.gserviceaccount.com",
    "cloud-tpu.iam.gserviceaccount.com",
    "cloudcomposer-accounts.iam.gserviceaccount.com",
    "compute-system.iam.gserviceaccount.com",
    "container-analysis.iam.gserviceaccount.com",
    "container-engine-robot.iam.gserviceaccount.com",
    "containerregistry.iam.gserviceaccount.com",
    "dataflow-service-producer-prod.iam.gserviceaccount.com",
    "dataproc-accounts.iam.gserviceaccount.com",
    "dlp-api.iam.gserviceaccount.com",
    "firebase-rules.iam.gserviceaccount.com",
    "gae-api-prod.iam.gserviceaccount.com",
    "gcf-admin-robot.iam.gserviceaccount.com",
    "gcp-gae-service.iam.gserviceaccount.com",
    "gcp-ri-aiplatform.iam.gserviceaccount.com",
    "gcp-ri-contactcenterinsights.iam.gserviceaccount.com",
    "gcp-ri-identitypool.iam.gserviceaccount.com",
    "gs-project-accounts.iam.gserviceaccount.com",
    "remotebuildexecution.iam.gserviceaccount.com",
    "serverless-robot-prod.iam.gserviceaccount.com",
    "service-consumer-management.iam.gserviceaccount.com",
    "service-networking.iam.gserviceaccount.com",
];

fn matches_gcp_sa_special_local(local: &str, domain: &str) -> bool {
    match domain {
        "gcp-sa-accessapproval.iam.gserviceaccount.com" => {
            has_prefixed_digits(local, "service-p")
                || has_prefixed_digits(local, "service-f")
                || has_prefixed_digits(local, "service-o")
        }
        "gcp-sa-alloydb.iam.gserviceaccount.com" => has_prefixed_digits_id(local, "c-"),
        "gcp-sa-backupdr-pr.iam.gserviceaccount.com" => has_prefixed_digits_id(local, "vault-"),
        "gcp-sa-biglakerestcatalog.iam.gserviceaccount.com" => {
            has_prefixed_digits_id(local, "blirc-")
        }
        "gcp-sa-bigquery-condel.iam.gserviceaccount.com" => {
            has_prefixed_digits_id(local, "bqcx-") || has_prefixed_digits_id(local, "connection-")
        }
        "gcp-sa-bigquery-consp.iam.gserviceaccount.com" => has_prefixed_digits_id(local, "bqcx-"),
        "gcp-sa-bundles.iam.gserviceaccount.com" => has_prefixed_digits_id(local, "b"),
        "gcp-sa-cloud-sql.iam.gserviceaccount.com"
        | "gcp-sa-logging.iam.gserviceaccount.com"
        | "gcp-sa-playbooks.iam.gserviceaccount.com" => {
            has_prefixed_digits_id(local, "p")
                || has_prefixed_digits_id(local, "f")
                || has_prefixed_digits_id(local, "o")
        }
        "gcp-sa-discoveryengine.iam.gserviceaccount.com" => local
            .strip_prefix("service-workspace-c")
            .is_some_and(|id| !id.is_empty()),
        "gcp-sa-ftp.iam.gserviceaccount.com"
        | "gcp-sa-generativelanguage.iam.gserviceaccount.com" => {
            has_prefixed_digits_id(local, "p-")
        }
        "gcp-sa-lakehouse.iam.gserviceaccount.com" => has_prefixed_digits(local, "lh-"),
        "gcp-sa-riskmanager.iam.gserviceaccount.com" => {
            has_prefixed_digits(local, "organizations-")
        }
        _ => false,
    }
}

/// Matches only Google-managed service agent email formats documented by Google Cloud IAM.
///
/// Customer project IDs may start with `gcp-sa-` or end with `-robot`, so wildcard `-robot`
/// domains are not excluded and `gcp-sa-*` domains require a documented service-agent local part.
/// Accounts returned by `iam.serviceAccounts.list` are never excluded here because Google-managed
/// service agents are not created in customer projects.
///
/// References:
/// - https://docs.cloud.google.com/iam/docs/service-agents
/// - https://docs.cloud.google.com/iam/docs/service-account-types#service-agents
fn is_google_managed_service_agent(email: &str) -> bool {
    let normalized = email.trim().to_ascii_lowercase();
    let Some((local, domain)) = normalized.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.contains('@') {
        return false;
    }
    match domain {
        "cloudservices.gserviceaccount.com" | "cloudbuild.gserviceaccount.com" => {
            is_ascii_digits(local)
        }
        "system.gserviceaccount.com" => true,
        "bigquery-encryption.iam.gserviceaccount.com" => has_prefixed_digits(local, "bq-"),
        "storage-transfer-service.iam.gserviceaccount.com" => {
            has_prefixed_digits(local, "project-")
        }
        "security-center-api.iam.gserviceaccount.com" => {
            has_prefixed_digits(local, "service-") || has_prefixed_digits(local, "service-org-")
        }
        _ if FIXED_SERVICE_PROJECT_AGENT_DOMAINS.contains(&domain) => {
            has_prefixed_digits(local, "service-")
        }
        _ => {
            let is_gcp_sa_domain = domain
                .strip_prefix("gcp-sa-")
                .and_then(|rest| rest.strip_suffix(".iam.gserviceaccount.com"))
                .is_some_and(|service| !service.is_empty());
            is_gcp_sa_domain
                && (is_service_scoped_local(local) || matches_gcp_sa_special_local(local, domain))
        }
    }
}

/// Default Compute Engine (`<project-number>-compute@developer.gserviceaccount.com`) and App
/// Engine (`<project-id>@appspot.gserviceaccount.com`) service accounts are user-managed service
/// accounts wherever they appear (cross-project, inherited, or when `serviceAccounts.list` fails).
///
/// Reference: https://docs.cloud.google.com/iam/docs/service-account-types#default
fn is_default_user_managed_sa(email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && matches!(
            domain,
            "developer.gserviceaccount.com" | "appspot.gserviceaccount.com"
        )
}

const CRM_PRINCIPAL_SET_PREFIX: &str = "principalset://cloudresourcemanager.googleapis.com/";

/// Matches IAM allow-policy principal sets covering all user-managed service accounts in a
/// project, folder, or organization (`type/ServiceAccount`), while excluding `type/ServiceAgent`.
///
/// References:
/// - https://docs.cloud.google.com/iam/docs/principal-identifiers#allow
/// - https://docs.cloud.google.com/iam/docs/principal-identifiers#deny
fn is_service_account_principal_set(member: &str) -> bool {
    let normalized = member.trim().to_ascii_lowercase();
    let Some(rest) = normalized.strip_prefix(CRM_PRINCIPAL_SET_PREFIX) else {
        return false;
    };
    let mut segments = rest.split('/');
    let (Some(scope), Some(resource_id), Some(kind), Some(principal_type), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return false;
    };
    matches!(scope, "projects" | "folders" | "organizations")
        && !resource_id.is_empty()
        && kind == "type"
        && principal_type == "serviceaccount"
}

fn parse_service_account_member(member: &str) -> Option<String> {
    let (prefix, rest) = member.trim().split_once(':')?;
    if !prefix.eq_ignore_ascii_case("serviceaccount") {
        return None;
    }
    let email = rest.trim().to_ascii_lowercase();
    (!email.is_empty()).then_some(email)
}

fn is_user_created_sa(member: &str, listed_user_sas: &BTreeSet<String>) -> bool {
    if is_service_account_principal_set(member) {
        return true;
    }
    let Some(email) = parse_service_account_member(member) else {
        return false;
    };
    if listed_user_sas.contains(&email) {
        return true;
    }
    if is_default_user_managed_sa(&email) {
        return true;
    }
    !is_google_managed_service_agent(&email) && email.ends_with(".iam.gserviceaccount.com")
}

struct SaAdminState {
    listed_user_sas: BTreeSet<String>,
    finding_index: usize,
    failed: bool,
    facts: Vec<Fact>,
}

impl SaAdminState {
    fn scan_bindings(&mut self, resource: &str, policy: &Value, source: &'static str) {
        for binding in policy["bindings"].as_array().into_iter().flatten() {
            let Some(role) = binding["role"]
                .as_str()
                .map(str::trim)
                .filter(|r| !r.is_empty())
            else {
                continue;
            };
            if !is_admin_role(role) {
                continue;
            }
            let cond_suffix = format_condition(&binding["condition"])
                .map_or_else(String::new, |cond| format!(" [condition: {cond}]"));
            for member in binding["members"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::trim)
            {
                if is_user_created_sa(member, &self.listed_user_sas) {
                    self.failed = true;
                    let idx = self.finding_index;
                    self.finding_index += 1;
                    self.facts.push(Fact {
                        key: format!("sa-admin-{idx}"),
                        label: "Service account holds admin role",
                        detail: format!("{member} holds {role} on {resource}{cond_suffix}."),
                        source,
                    });
                }
            }
        }
    }
}

fn iam_sa_no_admin_roles(snapshot: &Snapshot) -> Evaluation {
    // `iam.serviceAccounts.list` returns only user-managed service accounts (never Google-managed
    // service agents), so every listed email is kept unconditionally.
    // Reference: https://docs.cloud.google.com/iam/docs/service-account-types#service-agents
    let listed_user_sas: BTreeSet<String> = listed(&snapshot.service_accounts)
        .filter_map(|sa| sa["email"].as_str())
        .filter_map(normalize_token_lower)
        .collect();

    let mut gaps = Vec::new();
    let mut state = SaAdminState {
        listed_user_sas,
        finding_index: 0,
        failed: false,
        facts: Vec::new(),
    };

    push_unique_gaps(&mut gaps, &snapshot.service_accounts.gaps);
    state.facts.extend(listing_gap_facts(
        "service-accounts",
        SA_ADMIN_SOURCE,
        &snapshot.service_accounts.gaps,
    ));
    GapSink {
        gaps: &mut gaps,
        facts: &mut state.facts,
    }
    .record_unreachable(
        "service-accounts",
        "Service accounts listing incomplete",
        "IAM serviceAccounts.list",
        SA_ADMIN_SOURCE,
        &snapshot.service_accounts.unreachable,
    );

    let project_resource = format!("projects/{}", snapshot.project.id);
    match &snapshot.iam_policy {
        Ok(policy) => state.scan_bindings(&project_resource, policy, RESOURCE_MANAGER_SOURCE),
        Err(error) => {
            push_unique_gap(&mut gaps, *error);
            state.facts.push(Fact {
                key: "project-policy-not-read".to_owned(),
                label: "Project allow policy not read",
                detail: format!(
                    "The allow policy of {project_resource} could not be read: {}.",
                    error.describe()
                ),
                source: RESOURCE_MANAGER_SOURCE,
            });
        }
    }

    if let Some(inherited) = &snapshot.inherited_policies {
        for (idx, InheritedPolicy { resource, policy }) in inherited.iter().enumerate() {
            match policy {
                Ok(anc_policy) => {
                    state.scan_bindings(resource, anc_policy, INHERITED_POLICY_SOURCE)
                }
                Err(error) => {
                    push_unique_gap(&mut gaps, *error);
                    state.facts.push(Fact {
                        key: format!("inherited-not-read-{idx}"),
                        label: "Inherited allow policy not read",
                        detail: format!(
                            "The allow policy of {resource} could not be read: {}.",
                            error.describe()
                        ),
                        source: INHERITED_POLICY_SOURCE,
                    });
                }
            }
        }
    } else {
        state.facts.push(Fact {
            key: "inherited-not-read".to_owned(),
            label: "Inherited roles not read",
            detail: "Roles granted on a folder or the organization above the project were not read: with a list of projects the connector reads only each project's own allow policy.".to_owned(),
            source: RESOURCE_MANAGER_SOURCE,
        });
    }

    let observed_inherited = snapshot
        .inherited_policies
        .as_ref()
        .is_some_and(|policies| policies.iter().any(|entry| entry.policy.is_ok()));
    let service_accounts_observed = !snapshot.service_accounts.items.is_empty()
        || (snapshot.service_accounts.gaps.is_empty()
            && snapshot.service_accounts.unreachable.is_empty());
    let observed_any =
        snapshot.iam_policy.is_ok() || observed_inherited || service_accounts_observed;
    finalize(state.failed, false, observed_any, &gaps, state.facts)
}

// =========================================================================
// Rule 3: google-cloud.fw-no-public-all-ports
// =========================================================================

const IPV4_PRIVATE_BLOCKS: &[(u32, u32)] = &[
    // 10.0.0.0/8
    (
        u32::from_be_bytes([10, 0, 0, 0]),
        u32::from_be_bytes([10, 255, 255, 255]),
    ),
    // 172.16.0.0/12
    (
        u32::from_be_bytes([172, 16, 0, 0]),
        u32::from_be_bytes([172, 31, 255, 255]),
    ),
    // 192.168.0.0/16
    (
        u32::from_be_bytes([192, 168, 0, 0]),
        u32::from_be_bytes([192, 168, 255, 255]),
    ),
    // 127.0.0.0/8
    (
        u32::from_be_bytes([127, 0, 0, 0]),
        u32::from_be_bytes([127, 255, 255, 255]),
    ),
    // 169.254.0.0/16
    (
        u32::from_be_bytes([169, 254, 0, 0]),
        u32::from_be_bytes([169, 254, 255, 255]),
    ),
    // 100.64.0.0/10
    (
        u32::from_be_bytes([100, 64, 0, 0]),
        u32::from_be_bytes([100, 127, 255, 255]),
    ),
];

const IPV6_PRIVATE_BLOCKS: &[(u128, u128)] = &[
    // ::1/128
    (1, 1),
    // fc00::/7
    (
        0xfc00_0000_0000_0000_0000_0000_0000_0000,
        0xfdff_ffff_ffff_ffff_ffff_ffff_ffff_ffff,
    ),
    // fe80::/10
    (
        0xfe80_0000_0000_0000_0000_0000_0000_0000,
        0xfebf_ffff_ffff_ffff_ffff_ffff_ffff_ffff,
    ),
];

fn ipv4_cidr_bounds(raw: &str) -> Option<(u32, u32)> {
    let (addr_str, prefix_str) = raw.trim().split_once('/')?;
    let addr: Ipv4Addr = addr_str.trim().parse().ok()?;
    let prefix: u32 = prefix_str.trim().parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let bits = u32::from(addr);
    let mask = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix)
    };
    let start = bits & mask;
    let end = start | !mask;
    Some((start, end))
}

fn ipv6_cidr_bounds(raw: &str) -> Option<(u128, u128)> {
    let (addr_str, prefix_str) = raw.trim().split_once('/')?;
    let addr: Ipv6Addr = addr_str.trim().parse().ok()?;
    let prefix: u32 = prefix_str.trim().parse().ok()?;
    if prefix > 128 {
        return None;
    }
    let bits = u128::from(addr);
    let mask = if prefix == 0 {
        0u128
    } else {
        !0u128 << (128 - prefix)
    };
    let start = bits & mask;
    let end = start | !mask;
    Some((start, end))
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum CanonicalRange {
    Ipv4(u32, u32),
    Ipv6(u128, u128),
    Raw(String),
}

fn canonical_range(raw: &str) -> Option<CanonicalRange> {
    if let Some((start, end)) = ipv4_cidr_bounds(raw) {
        return Some(CanonicalRange::Ipv4(start, end));
    }
    if let Some((start, end)) = ipv6_cidr_bounds(raw) {
        return Some(CanonicalRange::Ipv6(start, end));
    }
    normalize_token_lower(raw).map(CanonicalRange::Raw)
}

/// Returns `true` only when `raw` parses as an IPv4 or IPv6 CIDR whose entire address span
/// (both start and end) lies within a single private/reserved block. Unparseable inputs return
/// `false` (treated conservatively as non-private).
fn is_private_cidr(raw: &str) -> bool {
    if let Some((start, end)) = ipv4_cidr_bounds(raw) {
        return IPV4_PRIVATE_BLOCKS
            .iter()
            .any(|&(block_start, block_end)| start >= block_start && end <= block_end);
    }
    if let Some((start, end)) = ipv6_cidr_bounds(raw) {
        return IPV6_PRIVATE_BLOCKS
            .iter()
            .any(|&(block_start, block_end)| start >= block_start && end <= block_end);
    }
    false
}

fn parse_port_spec(spec: &str) -> Option<(u16, u16)> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.split_once('-') {
        Some((low, high)) => {
            let low = low.trim().parse::<u16>().ok()?;
            let high = high.trim().parse::<u16>().ok()?;
            (low <= high).then_some((low, high))
        }
        None => {
            let port = trimmed.parse::<u16>().ok()?;
            Some((port, port))
        }
    }
}

fn merge_port_ranges(mut ranges: Vec<(u16, u16)>) -> Vec<(u16, u16)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u16, u16)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut()
            && u32::from(start) <= u32::from(last.1) + 1
        {
            if end > last.1 {
                last.1 = end;
            }
        } else {
            merged.push((start, end));
        }
    }
    merged
}

fn merged_covers_range(merged: &[(u16, u16)], low: u16, high: u16) -> bool {
    merged.iter().any(|&(a, b)| a <= low && high <= b)
}

#[derive(Debug, Default)]
struct AllowedPublicSpecs {
    bare_protocols: BTreeSet<String>,
    protocol_port_ranges: BTreeMap<String, Vec<(u16, u16)>>,
}

impl AllowedPublicSpecs {
    fn parse(specs: &[String]) -> Self {
        let mut parsed = Self::default();
        for raw in specs {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((proto_raw, port_raw)) = trimmed.split_once(':') {
                let Some(proto) = normalize_firewall_protocol(proto_raw) else {
                    continue;
                };
                if !PORT_BEARING_FIREWALL_PROTOCOLS.contains(&proto.as_str()) {
                    continue;
                }
                let Some(range) = parse_port_spec(port_raw) else {
                    continue;
                };
                parsed
                    .protocol_port_ranges
                    .entry(proto)
                    .or_default()
                    .push(range);
            } else if let Some(proto) = normalize_firewall_protocol(trimmed) {
                parsed.bare_protocols.insert(proto);
            }
        }
        for ranges in parsed.protocol_port_ranges.values_mut() {
            let taken = std::mem::take(ranges);
            *ranges = merge_port_ranges(taken);
        }
        parsed
    }

    fn allows_entry(&self, entry: &Value) -> bool {
        let Some(proto) = entry["IPProtocol"]
            .as_str()
            .and_then(normalize_firewall_protocol)
        else {
            return false;
        };
        if proto == "all" {
            return self.bare_protocols.contains("all");
        }
        if self.bare_protocols.contains("all") || self.bare_protocols.contains(&proto) {
            return true;
        }
        let Some(ports) = entry["ports"].as_array().filter(|list| !list.is_empty()) else {
            return false;
        };
        let Some(allowed_ranges) = self.protocol_port_ranges.get(&proto) else {
            return false;
        };
        ports.iter().all(|port_val| {
            port_val
                .as_str()
                .and_then(parse_port_spec)
                .is_some_and(|(low, high)| merged_covers_range(allowed_ranges, low, high))
        })
    }
}

fn allows_all_tcp_or_udp_ports(allowed_entries: &[Value]) -> bool {
    let mut tcp_ranges = Vec::new();
    let mut udp_ranges = Vec::new();
    for entry in allowed_entries {
        let Some(proto) = entry["IPProtocol"]
            .as_str()
            .and_then(normalize_firewall_protocol)
        else {
            continue;
        };
        if proto == "all" {
            return true;
        }
        let target = match proto.as_str() {
            "tcp" => &mut tcp_ranges,
            "udp" => &mut udp_ranges,
            _ => continue,
        };
        match entry["ports"].as_array() {
            None => return true,
            Some(ports) if ports.is_empty() => return true,
            Some(ports) => {
                for port_val in ports {
                    if let Some(range) = port_val.as_str().and_then(parse_port_spec) {
                        target.push(range);
                    }
                }
            }
        }
    }
    let merged_tcp = merge_port_ranges(tcp_ranges);
    if merged_covers_range(&merged_tcp, 1, 65_535) {
        return true;
    }
    let merged_udp = merge_port_ranges(udp_ranges);
    merged_covers_range(&merged_udp, 1, 65_535)
}

fn format_firewall_allowed(allowed_entries: &[Value]) -> String {
    allowed_entries
        .iter()
        .map(|entry| {
            let proto = entry["IPProtocol"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown");
            let ports: Vec<&str> = entry["ports"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if ports.is_empty() {
                proto.to_owned()
            } else {
                format!("{proto}:{}", ports.join(","))
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn fw_no_public_all_ports(snapshot: &Snapshot, parameters: &Parameters) -> Evaluation {
    let mut gaps = snapshot.firewalls.gaps.clone();
    let mut facts = listing_gap_facts("firewalls", FIREWALL_SOURCE, &snapshot.firewalls.gaps);
    GapSink {
        gaps: &mut gaps,
        facts: &mut facts,
    }
    .record_unreachable(
        "firewalls",
        "Firewall listing incomplete",
        "Compute Engine firewalls.list",
        FIREWALL_SOURCE,
        &snapshot.firewalls.unreachable,
    );

    let public_ranges: BTreeSet<CanonicalRange> = parameters
        .public_source_ranges
        .iter()
        .filter_map(|range| canonical_range(range))
        .collect();
    let allowed_specs = AllowedPublicSpecs::parse(&parameters.allowed_public_protocol_ports);
    let exempt_rules = normalize_list_lower(&parameters.exempt_firewall_rules);
    let mut failed = false;

    for (index, fw_rule) in listed(&snapshot.firewalls).enumerate() {
        let direction_raw = fw_rule["direction"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(dir) = direction_raw
            && normalize_enum_upper(dir).as_deref() != Some("INGRESS")
        {
            continue;
        }
        if fw_rule["disabled"] == Value::Bool(true) {
            continue;
        }
        let Some(allowed_entries) = fw_rule["allowed"]
            .as_array()
            .filter(|list| !list.is_empty())
        else {
            continue;
        };

        let source_ranges: Vec<&str> = fw_rule["sourceRanges"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if source_ranges.is_empty() {
            continue;
        }

        let has_public_range = source_ranges.iter().any(|range| {
            canonical_range(range).is_some_and(|canon| public_ranges.contains(&canon))
        });
        let has_non_private_range = source_ranges.iter().any(|range| !is_private_cidr(range));

        let cond_a = has_public_range
            && allowed_entries
                .iter()
                .any(|e| !allowed_specs.allows_entry(e));
        let cond_b = has_non_private_range && allows_all_tcp_or_udp_ports(allowed_entries);

        if !cond_a && !cond_b {
            continue;
        }

        let name = fw_rule["name"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("unnamed-rule");
        let network = fw_rule["network"]
            .as_str()
            .and_then(|n| n.rsplit('/').next())
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        let direction = direction_raw.unwrap_or("INGRESS");
        let tags: Vec<&str> = fw_rule["targetTags"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let targets = if tags.is_empty() {
            "all instances".to_owned()
        } else {
            tags.join(", ")
        };
        let allowed_desc = format_firewall_allowed(allowed_entries);
        let is_exempt =
            normalize_token_lower(name).is_some_and(|norm| exempt_rules.contains(&norm));

        if is_exempt {
            facts.push(Fact {
                key: format!("exempt-firewall-{index}-{name}"),
                label: "Exempt firewall rule",
                detail: format!(
                    "Rule {name} (network={network}, direction={direction}, disabled=false, sourceRanges=[{}], allowed=[{allowed_desc}], targetTags=[{targets}]) is exempt by operator configuration.",
                    source_ranges.join(", ")
                ),
                source: FIREWALL_SOURCE,
            });
        } else {
            failed = true;
            let mut reasons = Vec::new();
            if cond_a {
                reasons.push("disallowed protocol/ports from a public source range");
            }
            if cond_b {
                reasons.push("all TCP or UDP ports from a non-private source range");
            }
            facts.push(Fact {
                key: format!("firewall-{index}-{name}"),
                label: "Open firewall rule",
                detail: format!(
                    "Rule {name} (network={network}, direction={direction}, disabled=false, sourceRanges=[{}], allowed=[{allowed_desc}], targetTags=[{targets}]) matched: {}.",
                    source_ranges.join(", "),
                    reasons.join(" and ")
                ),
                source: FIREWALL_SOURCE,
            });
        }
    }

    let observed_any = !snapshot.firewalls.items.is_empty();
    finalize(failed, false, observed_any, &gaps, facts)
}

// =========================================================================
// Rule 4: google-cloud.run-no-public-invoker
// =========================================================================

fn run_no_public_invoker(snapshot: &Snapshot, parameters: &Parameters) -> Evaluation {
    let mut gaps = Vec::new();
    let mut facts = Vec::new();

    push_unique_gaps(&mut gaps, &snapshot.cloud_run_locations.gaps);
    facts.extend(listing_gap_facts(
        "run-locations",
        CLOUD_RUN_SOURCE,
        &snapshot.cloud_run_locations.gaps,
    ));
    {
        let mut sink = GapSink {
            gaps: &mut gaps,
            facts: &mut facts,
        };
        sink.record_unreachable(
            "run-locations",
            "Cloud Run locations unreachable",
            "Cloud Run locations.list",
            CLOUD_RUN_SOURCE,
            &snapshot.cloud_run_locations.unreachable,
        );
        sink.record_resource_gaps(
            "run-location-gap",
            "Cloud Run region not read",
            "Cloud Run services",
            CLOUD_RUN_SOURCE,
            &snapshot.cloud_run_location_gaps,
        );
        sink.record_unattributed_listing_gaps(
            "run-services",
            CLOUD_RUN_SOURCE,
            &snapshot.cloud_run_services.gaps,
            &snapshot.cloud_run_location_gaps,
        );
        sink.record_unreachable(
            "run-services",
            "Cloud Run services listing incomplete",
            "Cloud Run services.list",
            CLOUD_RUN_SOURCE,
            &snapshot.cloud_run_services.unreachable,
        );
    }

    let non_public_ingress = normalize_list_upper(&parameters.cloud_run_non_public_ingress);
    let intentionally_public = normalize_list_lower(&parameters.intentionally_public_services);
    let mut failed = false;

    for (index, service) in listed(&snapshot.cloud_run_services).enumerate() {
        let name = service["name"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("unnamed-service");
        let region = resource_location(name);
        let short_name = name.rsplit('/').next().unwrap_or(name);
        let ingress = service["ingress"]
            .as_str()
            .and_then(normalize_enum_upper)
            .unwrap_or_else(|| "INGRESS_TRAFFIC_UNSPECIFIED".to_owned());
        let invoker_iam_disabled = service["invokerIamDisabled"] == Value::Bool(true);
        let iap_enabled = service["iapEnabled"].as_bool();
        let default_uri_disabled = service["defaultUriDisabled"].as_bool();

        let mut policy_read = false;
        let mut policy_etag: Option<&str> = None;
        let mut public_bindings = Vec::new();
        match find_project_resource_policy(
            &snapshot.cloud_run_service_policies,
            name,
            &snapshot.project,
        ) {
            Some(Ok(policy)) => {
                policy_read = true;
                policy_etag = policy["etag"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                public_bindings = extract_public_bindings(policy);
            }
            Some(Err(error)) => {
                push_unique_gap(&mut gaps, *error);
                facts.push(Fact {
                    key: format!("run-service-policy-gap-{index}"),
                    label: "Cloud Run service policy not read",
                    detail: format!(
                        "The IAM policy of Cloud Run service {name} could not be read: {}.",
                        error.describe()
                    ),
                    source: CLOUD_RUN_SOURCE,
                });
            }
            None => {
                push_unique_gap(&mut gaps, SourceError::Unavailable);
                facts.push(Fact {
                    key: format!("run-service-policy-missing-{index}"),
                    label: "Cloud Run service policy not read",
                    detail: format!("The IAM policy of Cloud Run service {name} was not read."),
                    source: CLOUD_RUN_SOURCE,
                });
            }
        }

        if ingress == "INGRESS_TRAFFIC_UNSPECIFIED" {
            push_unique_gap(&mut gaps, SourceError::Unavailable);
            facts.push(Fact {
                key: format!("run-service-unspecified-{index}"),
                label: "Cloud Run ingress unspecified",
                detail: format!(
                    "Cloud Run service {name} (region={}, ingress=INGRESS_TRAFFIC_UNSPECIFIED) cannot be judged because its ingress traffic setting is unspecified.",
                    region.as_deref().unwrap_or("unknown")
                ),
                source: CLOUD_RUN_SOURCE,
            });
            continue;
        }

        let publicly_invokable = !public_bindings.is_empty() || invoker_iam_disabled;
        let exposed = !non_public_ingress.contains(&ingress);

        let mut meta = vec![
            format!("region={}", region.as_deref().unwrap_or("unknown")),
            format!("ingress={ingress}"),
            format!("invokerIamDisabled={invoker_iam_disabled}"),
        ];
        if let Some(iap) = iap_enabled {
            meta.push(format!("iapEnabled={iap}"));
        }
        if let Some(uri_off) = default_uri_disabled {
            meta.push(format!("defaultUriDisabled={uri_off}"));
        }
        if !public_bindings.is_empty() {
            meta.push(format!(
                "publicBindings=[{}]",
                format_public_bindings(&public_bindings)
            ));
        }
        if let Some(etag) = policy_etag {
            meta.push(format!("policyEtag={etag}"));
        }
        let summary = format!("Cloud Run service {name} ({}).", meta.join(", "));

        let canonical_name = canonical_project_resource(name, &snapshot.project);
        if publicly_invokable && exposed {
            if matches_named_resource(&intentionally_public, name, region.as_deref(), short_name)
                || matches_named_resource(
                    &intentionally_public,
                    &canonical_name,
                    region.as_deref(),
                    short_name,
                )
            {
                facts.push(Fact {
                    key: format!("run-service-{index}"),
                    label: "Public on purpose",
                    detail: summary,
                    source: CLOUD_RUN_SOURCE,
                });
            } else {
                failed = true;
                facts.push(Fact {
                    key: format!("run-service-{index}"),
                    label: "Public Cloud Run service",
                    detail: summary,
                    source: CLOUD_RUN_SOURCE,
                });
            }
        } else if publicly_invokable {
            facts.push(Fact {
                key: format!("run-service-{index}"),
                label: "Public invoker with internal ingress",
                detail: summary,
                source: CLOUD_RUN_SOURCE,
            });
        } else if policy_read {
            facts.push(Fact {
                key: format!("run-service-{index}"),
                label: "Private Cloud Run service",
                detail: summary,
                source: CLOUD_RUN_SOURCE,
            });
        }
    }

    let observed_any = !snapshot.cloud_run_locations.items.is_empty()
        || !snapshot.cloud_run_services.items.is_empty();
    finalize(failed, false, observed_any, &gaps, facts)
}

// =========================================================================
// Rule 5: google-cloud.functions-no-public-invoker
// =========================================================================

fn resolve_v2_generation(v2_func: &Value, present_in_v1: bool) -> &'static str {
    match v2_func["environment"]
        .as_str()
        .and_then(normalize_enum_upper)
        .as_deref()
    {
        Some("GEN_1") => "GEN_1",
        Some("GEN_2") => "GEN_2",
        _ => {
            if v2_func["serviceConfig"].is_object() || !present_in_v1 {
                "GEN_2"
            } else {
                "GEN_1"
            }
        }
    }
}

fn functions_no_public_invoker(snapshot: &Snapshot, parameters: &Parameters) -> Evaluation {
    if snapshot.cloud_functions_api_disabled {
        return Evaluation {
            outcome: Outcome::InsufficientEvidence,
            coverage: coverage(false, &[SourceError::ApiDisabled]),
            facts: vec![Fact {
                key: "functions-api-disabled".to_owned(),
                label: "Cloud Functions API disabled",
                detail: "cloudfunctions.googleapis.com is not enabled in the project.".to_owned(),
                source: CLOUD_FUNCTIONS_SOURCE,
            }],
        };
    }

    let mut gaps = Vec::new();
    let mut facts = Vec::new();

    push_unique_gaps(&mut gaps, &snapshot.cloud_functions.gaps);
    facts.extend(listing_gap_facts(
        "functions-v2",
        CLOUD_FUNCTIONS_SOURCE,
        &snapshot.cloud_functions.gaps,
    ));
    push_unique_gaps(&mut gaps, &snapshot.cloud_functions_v1.gaps);
    facts.extend(listing_gap_facts(
        "functions-v1",
        CLOUD_FUNCTIONS_SOURCE,
        &snapshot.cloud_functions_v1.gaps,
    ));

    {
        let mut sink = GapSink {
            gaps: &mut gaps,
            facts: &mut facts,
        };
        sink.record_unreachable(
            "functions-v2",
            "Cloud Functions v2 location unreachable",
            "Cloud Functions v2 functions.list",
            CLOUD_FUNCTIONS_SOURCE,
            &snapshot.cloud_functions.unreachable,
        );
        sink.record_unreachable(
            "functions-v1",
            "Cloud Functions v1 location unreachable",
            "Cloud Functions v1 functions.list",
            CLOUD_FUNCTIONS_SOURCE,
            &snapshot.cloud_functions_v1.unreachable,
        );
    }

    let mut v2_http: BTreeMap<String, &Value> = BTreeMap::new();
    for (idx, func) in listed(&snapshot.cloud_functions).enumerate() {
        if func["eventTrigger"].is_object() {
            continue;
        }
        let Some(name) = func["name"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            push_unique_gap(&mut gaps, SourceError::Unavailable);
            facts.push(Fact {
                key: format!("functions-v2-unnamed-{idx}"),
                label: "Cloud Function unreadable",
                detail: "A Cloud Functions v2 entry lacked a readable name.".to_owned(),
                source: CLOUD_FUNCTIONS_SOURCE,
            });
            continue;
        };
        v2_http.insert(canonical_project_resource(name, &snapshot.project), func);
    }

    let mut v1_http: BTreeMap<String, &Value> = BTreeMap::new();
    for (idx, func) in listed(&snapshot.cloud_functions_v1).enumerate() {
        if func["eventTrigger"].is_object() && !func["httpsTrigger"].is_object() {
            continue;
        }
        let Some(name) = func["name"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            push_unique_gap(&mut gaps, SourceError::Unavailable);
            facts.push(Fact {
                key: format!("functions-v1-unnamed-{idx}"),
                label: "Cloud Function unreadable",
                detail: "A Cloud Functions v1 entry lacked a readable name.".to_owned(),
                source: CLOUD_FUNCTIONS_SOURCE,
            });
            continue;
        };
        v1_http.insert(canonical_project_resource(name, &snapshot.project), func);
    }

    let mut missing_v1_idx = 0usize;
    for (name, v2_func) in &v2_http {
        let present_in_v1 = v1_http.contains_key(name);
        if resolve_v2_generation(v2_func, present_in_v1) == "GEN_1" && !present_in_v1 {
            push_unique_gap(&mut gaps, SourceError::PartialListing);
            facts.push(Fact {
                key: format!("functions-crosscheck-missing-v1-{missing_v1_idx}"),
                label: "Cloud Functions v1/v2 cross-check mismatch",
                detail: format!(
                    "1st gen Cloud Function {name} appeared in the v2 listing but was missing from the v1 listing."
                ),
                source: CLOUD_FUNCTIONS_SOURCE,
            });
            missing_v1_idx += 1;
        }
    }

    let mut missing_v2_idx = 0usize;
    for name in v1_http.keys() {
        if !v2_http.contains_key(name) {
            push_unique_gap(&mut gaps, SourceError::PartialListing);
            facts.push(Fact {
                key: format!("functions-crosscheck-missing-v2-{missing_v2_idx}"),
                label: "Cloud Functions v1/v2 cross-check mismatch",
                detail: format!(
                    "Cloud Function {name} appeared in the v1 listing but was missing from the v2 listing."
                ),
                source: CLOUD_FUNCTIONS_SOURCE,
            });
            missing_v2_idx += 1;
        }
    }

    let all_names: BTreeSet<&String> = v2_http.keys().chain(v1_http.keys()).collect();
    let non_public_ingress = normalize_list_upper(&parameters.functions_non_public_ingress);
    let cloud_run_non_public_ingress =
        normalize_list_upper(&parameters.cloud_run_non_public_ingress);
    let intentionally_public = normalize_list_lower(&parameters.intentionally_public_functions);
    let mut failed = false;

    for (index, name) in all_names.into_iter().enumerate() {
        let v2_opt = v2_http.get(name).copied();
        let v1_opt = v1_http.get(name).copied();
        let raw_name = v2_opt
            .or(v1_opt)
            .and_then(|f| f["name"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(name.as_str());
        let location = resource_location(name);
        let short_name = name.rsplit('/').next().unwrap_or(name);
        let generation = match v2_opt {
            Some(v2_func) => resolve_v2_generation(v2_func, v1_opt.is_some()),
            None => "GEN_1",
        };
        // Cloud Functions `IngressSettings` defaults unspecified/omitted values to `ALLOW_ALL`:
        // https://docs.cloud.google.com/functions/docs/reference/rest/v2/projects.locations.functions#IngressSettings
        let ingress = v2_opt
            .and_then(|f| f["serviceConfig"]["ingressSettings"].as_str())
            .and_then(normalize_enum_upper)
            .filter(|val| val != "INGRESS_SETTINGS_UNSPECIFIED")
            .or_else(|| {
                v1_opt
                    .and_then(|f| f["ingressSettings"].as_str())
                    .and_then(normalize_enum_upper)
                    .filter(|val| val != "INGRESS_SETTINGS_UNSPECIFIED")
            })
            .unwrap_or_else(|| "ALLOW_ALL".to_owned());

        let mut all_policies_read = true;
        let mut public_bindings = Vec::new();
        let mut etags = Vec::new();

        match find_project_resource_policy(
            &snapshot.cloud_function_policies,
            name,
            &snapshot.project,
        ) {
            Some(Ok(policy)) => {
                if let Some(etag) = policy["etag"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    etags.push(format!("function:{etag}"));
                }
                public_bindings.extend(extract_public_bindings(policy));
            }
            Some(Err(error)) => {
                all_policies_read = false;
                push_unique_gap(&mut gaps, *error);
                facts.push(Fact {
                    key: format!("function-policy-gap-{index}"),
                    label: "Cloud Function policy not read",
                    detail: format!(
                        "The IAM policy of Cloud Function {name} could not be read: {}.",
                        error.describe()
                    ),
                    source: CLOUD_FUNCTIONS_SOURCE,
                });
            }
            None => {
                all_policies_read = false;
                push_unique_gap(&mut gaps, SourceError::Unavailable);
                facts.push(Fact {
                    key: format!("function-policy-missing-{index}"),
                    label: "Cloud Function policy not read",
                    detail: format!("The IAM policy of Cloud Function {name} was not read."),
                    source: CLOUD_FUNCTIONS_SOURCE,
                });
            }
        }

        // Set only from a backing Cloud Run service that was read.
        let mut backing_invoker_iam_disabled: Option<bool> = None;
        let mut backing_ingress: Option<String> = None;
        let mut backing_service_name = v2_opt
            .and_then(|f| f["serviceConfig"]["service"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        if generation == "GEN_2" {
            match find_backing_reads(
                &snapshot.cloud_function_backing_services,
                name,
                &snapshot.project,
            ) {
                BackingLookup::Missing => {
                    all_policies_read = false;
                    push_unique_gap(&mut gaps, SourceError::Unavailable);
                    facts.push(Fact {
                        key: format!("function-backing-missing-{index}"),
                        label: "Backing Cloud Run service not read",
                        detail: format!(
                            "The backing Cloud Run service ({}) of 2nd gen Cloud Function {name} was not read.",
                            backing_service_name
                                .as_deref()
                                .unwrap_or("unspecified backing service")
                        ),
                        source: CLOUD_FUNCTIONS_SOURCE,
                    });
                }
                BackingLookup::Conflicting(entries) => {
                    // The function cannot be judged on a backing service that may not be its
                    // own, so record none of their facts; keep each failed read's reason.
                    all_policies_read = false;
                    backing_service_name = None;
                    push_unique_gap(&mut gaps, SourceError::Unavailable);
                    let mut named = Vec::new();
                    for entry in entries {
                        let trimmed = entry.service_name.trim();
                        let svc_label = if trimmed.is_empty() {
                            "unspecified backing service"
                        } else {
                            trimmed
                        };
                        let state = match (&entry.service, &entry.policy) {
                            (Err(error), _) => format!("not read: {}", error.describe()),
                            (Ok(_), Err(error)) => {
                                format!("policy not read: {}", error.describe())
                            }
                            (Ok(_), Ok(_)) => "read".to_owned(),
                        };
                        for error in [&entry.service, &entry.policy]
                            .into_iter()
                            .filter_map(|read| read.as_ref().err())
                        {
                            push_unique_gap(&mut gaps, *error);
                        }
                        named.push(format!("{svc_label} ({state})"));
                    }
                    facts.push(Fact {
                        key: format!("function-backing-conflict-{index}"),
                        label: "Backing Cloud Run services disagree",
                        detail: format!(
                            "The Cloud Functions v2 listing named more than one backing Cloud Run service for 2nd gen Cloud Function {name}, so which one serves it is not known: {}.",
                            named.join("; ")
                        ),
                        source: CLOUD_FUNCTIONS_SOURCE,
                    });
                }
                BackingLookup::Read(reads) => {
                    if !reads.service_name.trim().is_empty() {
                        backing_service_name = Some(reads.service_name.trim().to_owned());
                    }
                    let svc_label = backing_service_name
                        .as_deref()
                        .unwrap_or("unspecified backing service");
                    match reads.service {
                        Ok(svc) => {
                            backing_invoker_iam_disabled =
                                Some(svc["invokerIamDisabled"] == Value::Bool(true));
                            // 2nd gen HTTP functions enforce runtime ingress on their backing
                            // Cloud Run v2 service; evaluate it against
                            // `cloud_run_non_public_ingress` and fail closed on
                            // `INGRESS_TRAFFIC_UNSPECIFIED`:
                            // https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services#Service
                            // https://docs.cloud.google.com/run/docs/reference/rest/v2/IngressTraffic
                            let parsed_backing_ingress = svc["ingress"]
                                .as_str()
                                .and_then(normalize_enum_upper)
                                .unwrap_or_else(|| "INGRESS_TRAFFIC_UNSPECIFIED".to_owned());
                            if parsed_backing_ingress == "INGRESS_TRAFFIC_UNSPECIFIED" {
                                all_policies_read = false;
                                push_unique_gap(&mut gaps, SourceError::Unavailable);
                                facts.push(Fact {
                                    key: format!("function-backing-ingress-unspecified-{index}"),
                                    label: "Backing Cloud Run ingress unspecified",
                                    detail: format!(
                                        "Backing Cloud Run service {svc_label} of 2nd gen Cloud Function {name} reported ingress=INGRESS_TRAFFIC_UNSPECIFIED and cannot be judged."
                                    ),
                                    source: CLOUD_FUNCTIONS_SOURCE,
                                });
                            }
                            backing_ingress = Some(parsed_backing_ingress);
                        }
                        Err(error) => {
                            all_policies_read = false;
                            push_unique_gap(&mut gaps, *error);
                            facts.push(Fact {
                                key: format!("function-backing-service-gap-{index}"),
                                label: "Backing Cloud Run service not read",
                                detail: format!(
                                    "Backing Cloud Run service {svc_label} of 2nd gen Cloud Function {name} could not be read: {}.",
                                    error.describe()
                                ),
                                source: CLOUD_FUNCTIONS_SOURCE,
                            });
                        }
                    }
                    match reads.policy {
                        Ok(policy) => {
                            if let Some(etag) = policy["etag"]
                                .as_str()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                etags.push(format!("run:{etag}"));
                            }
                            public_bindings.extend(extract_public_bindings(policy));
                        }
                        Err(error) => {
                            all_policies_read = false;
                            push_unique_gap(&mut gaps, *error);
                            facts.push(Fact {
                                key: format!("function-backing-policy-gap-{index}"),
                                label: "Backing Cloud Run policy not read",
                                detail: format!(
                                    "IAM policy of backing Cloud Run service {svc_label} for 2nd gen Cloud Function {name} could not be read: {}.",
                                    error.describe()
                                ),
                                source: CLOUD_FUNCTIONS_SOURCE,
                            });
                        }
                    }
                }
            }
        }

        let publicly_invokable =
            !public_bindings.is_empty() || backing_invoker_iam_disabled == Some(true);
        let fn_exposed = !non_public_ingress.contains(&ingress);
        let backing_exposed = backing_ingress.as_deref().is_some_and(|value| {
            value != "INGRESS_TRAFFIC_UNSPECIFIED"
                && !cloud_run_non_public_ingress
                    .iter()
                    .any(|allowed| allowed == value)
        });
        let exposed = fn_exposed || backing_exposed;
        // A 2nd gen function's runtime ingress is its backing service's, so its ingress is known
        // to be internal only when that service was read and reported an ingress that is neither
        // public nor unspecified.
        let ingress_known_internal = generation != "GEN_2"
            || backing_ingress.as_deref().is_some_and(|value| {
                value != "INGRESS_TRAFFIC_UNSPECIFIED"
                    && cloud_run_non_public_ingress
                        .iter()
                        .any(|allowed| allowed == value)
            });

        let mut meta = vec![
            format!("location={}", location.as_deref().unwrap_or("unknown")),
            format!("generation={generation}"),
            "trigger=HTTP".to_owned(),
            format!("ingress={ingress}"),
        ];
        if generation == "GEN_2" {
            if let Some(svc_name) = &backing_service_name {
                meta.push(format!("backingService={svc_name}"));
            }
            if let Some(bi) = &backing_ingress {
                meta.push(format!("backingIngress={bi}"));
            }
            if let Some(disabled) = backing_invoker_iam_disabled {
                meta.push(format!("invokerIamDisabled={disabled}"));
            }
        }
        if !public_bindings.is_empty() {
            meta.push(format!(
                "publicBindings=[{}]",
                format_public_bindings(&public_bindings)
            ));
        }
        if !etags.is_empty() {
            meta.push(format!("policyEtag=[{}]", etags.join(", ")));
        }
        let summary = format!("Cloud Function {name} ({}).", meta.join(", "));

        if publicly_invokable && exposed {
            if matches_named_resource(&intentionally_public, name, location.as_deref(), short_name)
                || matches_named_resource(
                    &intentionally_public,
                    raw_name,
                    location.as_deref(),
                    short_name,
                )
            {
                facts.push(Fact {
                    key: format!("function-{index}"),
                    label: "Public on purpose",
                    detail: summary,
                    source: CLOUD_FUNCTIONS_SOURCE,
                });
            } else {
                failed = true;
                facts.push(Fact {
                    key: format!("function-{index}"),
                    label: "Public Cloud Function",
                    detail: summary,
                    source: CLOUD_FUNCTIONS_SOURCE,
                });
            }
        } else if publicly_invokable && ingress_known_internal {
            facts.push(Fact {
                key: format!("function-{index}"),
                label: "Public invoker with internal ingress",
                detail: summary,
                source: CLOUD_FUNCTIONS_SOURCE,
            });
        } else if all_policies_read {
            facts.push(Fact {
                key: format!("function-{index}"),
                label: "Private Cloud Function",
                detail: summary,
                source: CLOUD_FUNCTIONS_SOURCE,
            });
        }
    }

    let observed_any =
        !snapshot.cloud_functions.items.is_empty() || !snapshot.cloud_functions_v1.items.is_empty();
    finalize(failed, false, observed_any, &gaps, facts)
}

// =========================================================================
// Rule 6: google-cloud.sql-automated-backups
// =========================================================================

/// Cloud SQL Admin API v1 `SqlInstanceType` values not judged for Cloud SQL automated backups:
/// - `READ_REPLICA_INSTANCE`: read replica (backups configured on primary)
/// - `READ_POOL_INSTANCE`: Enterprise Plus read pool (backups managed on primary)
/// - `ON_PREMISES_INSTANCE`: external on-premises source representation not managed by Cloud SQL
///
/// https://cloud.google.com/sql/docs/mysql/admin-api/rest/v1/instances#SqlInstanceType
const SKIPPED_SQL_INSTANCE_TYPES: &[&str] = &[
    "READ_REPLICA_INSTANCE",
    "READ_POOL_INSTANCE",
    "ON_PREMISES_INSTANCE",
];

fn sql_automated_backups(snapshot: &Snapshot, parameters: &Parameters) -> Evaluation {
    let mut gaps = snapshot.sql_instances.gaps.clone();
    let mut facts = listing_gap_facts("sql-instances", SQL_SOURCE, &snapshot.sql_instances.gaps);
    GapSink {
        gaps: &mut gaps,
        facts: &mut facts,
    }
    .record_unreachable(
        "sql-instances",
        "Cloud SQL listing incomplete",
        "Cloud SQL Admin instances.list",
        SQL_SOURCE,
        &snapshot.sql_instances.unreachable,
    );
    let mut failed = false;

    for (index, instance) in listed(&snapshot.sql_instances).enumerate() {
        if instance["instanceType"]
            .as_str()
            .and_then(normalize_enum_upper)
            .is_some_and(|kind| SKIPPED_SQL_INSTANCE_TYPES.contains(&kind.as_str()))
        {
            continue;
        }
        let name = instance["name"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("unnamed-instance");
        let backup = &instance["settings"]["backupConfiguration"];
        let enabled = backup["enabled"] == Value::Bool(true);
        let start_time = backup["startTime"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let retention = &backup["backupRetentionSettings"];
        let retained = retention["retainedBackups"].as_u64();
        let retention_unit = retention["retentionUnit"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mut meta = vec![format!("enabled={enabled}")];
        if let Some(count) = retained {
            match retention_unit {
                Some(unit) => meta.push(format!("retainedBackups={count} ({unit})")),
                None => meta.push(format!("retainedBackups={count}")),
            }
        }
        if let Some(start) = start_time {
            meta.push(format!("startTime={start}"));
        }

        if !enabled {
            failed = true;
            facts.push(Fact {
                key: format!("sql-backup-{index}"),
                label: "Automated backups off",
                detail: format!(
                    "Cloud SQL instance {name} does not have automated backups enabled ({}).",
                    meta.join(", ")
                ),
                source: SQL_SOURCE,
            });
        } else if let Some(min_retained) = parameters.min_retained_sql_backups {
            match retained {
                Some(count) if count < u64::from(min_retained) => {
                    failed = true;
                    facts.push(Fact {
                        key: format!("sql-backup-{index}"),
                        label: "Too few retained backups",
                        detail: format!(
                            "Cloud SQL instance {name} retains {count} backup(s), below the configured minimum of {min_retained} ({}).",
                            meta.join(", ")
                        ),
                        source: SQL_SOURCE,
                    });
                }
                Some(_) => {
                    facts.push(Fact {
                        key: format!("sql-backup-{index}"),
                        label: "Automated backups enabled",
                        detail: format!(
                            "Cloud SQL instance {name} has automated backups enabled ({}, minimumRequired={min_retained}).",
                            meta.join(", ")
                        ),
                        source: SQL_SOURCE,
                    });
                }
                None => {
                    push_unique_gap(&mut gaps, SourceError::Unavailable);
                    facts.push(Fact {
                        key: format!("sql-backup-{index}"),
                        label: "Retention count unreadable",
                        detail: format!(
                            "Cloud SQL instance {name} has automated backups enabled, but backupRetentionSettings.retainedBackups could not be read to verify the configured minimum of {min_retained}."
                        ),
                        source: SQL_SOURCE,
                    });
                }
            }
        } else {
            facts.push(Fact {
                key: format!("sql-backup-{index}"),
                label: "Automated backups enabled",
                detail: format!(
                    "Cloud SQL instance {name} has automated backups enabled ({}).",
                    meta.join(", ")
                ),
                source: SQL_SOURCE,
            });
        }
    }

    let observed_any = !snapshot.sql_instances.items.is_empty();
    finalize(failed, false, observed_any, &gaps, facts)
}

// =========================================================================
// Rule 7: google-cloud.kms-key-not-public
// =========================================================================

fn kms_key_not_public(snapshot: &Snapshot) -> Evaluation {
    let mut gaps = Vec::new();
    let mut facts = Vec::new();
    let mut failed = false;

    push_unique_gaps(&mut gaps, &snapshot.kms_locations.gaps);
    facts.extend(listing_gap_facts(
        "kms-locations",
        KMS_SOURCE,
        &snapshot.kms_locations.gaps,
    ));
    {
        let mut sink = GapSink {
            gaps: &mut gaps,
            facts: &mut facts,
        };
        sink.record_unreachable(
            "kms-locations",
            "Cloud KMS locations unreachable",
            "Cloud KMS locations.list",
            KMS_SOURCE,
            &snapshot.kms_locations.unreachable,
        );
        sink.record_resource_gaps(
            "kms-keyring-list-gap",
            "Cloud KMS key rings not read",
            "Cloud KMS key rings",
            KMS_SOURCE,
            &snapshot.kms_key_ring_gaps,
        );
        sink.record_unattributed_listing_gaps(
            "kms-keyrings",
            KMS_SOURCE,
            &snapshot.kms_key_rings.gaps,
            &snapshot.kms_key_ring_gaps,
        );
        sink.record_unreachable(
            "kms-keyrings",
            "Cloud KMS key rings listing incomplete",
            "Cloud KMS keyRings.list",
            KMS_SOURCE,
            &snapshot.kms_key_rings.unreachable,
        );
        sink.record_resource_gaps(
            "kms-cryptokey-list-gap",
            "Cloud KMS crypto keys not read",
            "Cloud KMS crypto keys",
            KMS_SOURCE,
            &snapshot.kms_crypto_key_gaps,
        );
        sink.record_unattributed_listing_gaps(
            "kms-cryptokeys",
            KMS_SOURCE,
            &snapshot.kms_crypto_keys.gaps,
            &snapshot.kms_crypto_key_gaps,
        );
        sink.record_unreachable(
            "kms-cryptokeys",
            "Cloud KMS crypto keys listing incomplete",
            "Cloud KMS cryptoKeys.list",
            KMS_SOURCE,
            &snapshot.kms_crypto_keys.unreachable,
        );
    }

    for (index, key_ring) in listed(&snapshot.kms_key_rings).enumerate() {
        let Some(name) = key_ring["name"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            push_unique_gap(&mut gaps, SourceError::Unavailable);
            facts.push(Fact {
                key: format!("kms-keyring-unnamed-{index}"),
                label: "KMS key ring unreadable",
                detail: "A listed Cloud KMS key ring lacked a readable name.".to_owned(),
                source: KMS_SOURCE,
            });
            continue;
        };
        match find_project_resource_policy(&snapshot.kms_key_ring_policies, name, &snapshot.project)
        {
            Some(Ok(policy)) => {
                let public = extract_public_bindings(policy);
                if !public.is_empty() {
                    failed = true;
                    facts.push(Fact {
                        key: format!("kms-keyring-{index}"),
                        label: "Public KMS key ring",
                        detail: format!(
                            "Cloud KMS key ring {name} grants public access: {}.",
                            format_public_bindings(&public)
                        ),
                        source: KMS_SOURCE,
                    });
                }
            }
            Some(Err(error)) => {
                push_unique_gap(&mut gaps, *error);
                facts.push(Fact {
                    key: format!("kms-keyring-policy-gap-{index}"),
                    label: "KMS key ring policy not read",
                    detail: format!(
                        "The IAM policy of Cloud KMS key ring {name} could not be read: {}.",
                        error.describe()
                    ),
                    source: KMS_SOURCE,
                });
            }
            None => {
                push_unique_gap(&mut gaps, SourceError::Unavailable);
                facts.push(Fact {
                    key: format!("kms-keyring-policy-missing-{index}"),
                    label: "KMS key ring policy not read",
                    detail: format!("The IAM policy of Cloud KMS key ring {name} was not read."),
                    source: KMS_SOURCE,
                });
            }
        }
    }

    for (index, crypto_key) in listed(&snapshot.kms_crypto_keys).enumerate() {
        let Some(name) = crypto_key["name"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            push_unique_gap(&mut gaps, SourceError::Unavailable);
            facts.push(Fact {
                key: format!("kms-cryptokey-unnamed-{index}"),
                label: "KMS key unreadable",
                detail: "A listed Cloud KMS crypto key lacked a readable name.".to_owned(),
                source: KMS_SOURCE,
            });
            continue;
        };
        match find_project_resource_policy(
            &snapshot.kms_crypto_key_policies,
            name,
            &snapshot.project,
        ) {
            Some(Ok(policy)) => {
                let public = extract_public_bindings(policy);
                if !public.is_empty() {
                    failed = true;
                    facts.push(Fact {
                        key: format!("kms-cryptokey-{index}"),
                        label: "Public KMS key",
                        detail: format!(
                            "Cloud KMS crypto key {name} grants public access: {}.",
                            format_public_bindings(&public)
                        ),
                        source: KMS_SOURCE,
                    });
                }
            }
            Some(Err(error)) => {
                push_unique_gap(&mut gaps, *error);
                facts.push(Fact {
                    key: format!("kms-cryptokey-policy-gap-{index}"),
                    label: "KMS key policy not read",
                    detail: format!(
                        "The IAM policy of Cloud KMS crypto key {name} could not be read: {}.",
                        error.describe()
                    ),
                    source: KMS_SOURCE,
                });
            }
            None => {
                push_unique_gap(&mut gaps, SourceError::Unavailable);
                facts.push(Fact {
                    key: format!("kms-cryptokey-policy-missing-{index}"),
                    label: "KMS key policy not read",
                    detail: format!("The IAM policy of Cloud KMS crypto key {name} was not read."),
                    source: KMS_SOURCE,
                });
            }
        }
    }

    let observed_any = !snapshot.kms_locations.items.is_empty()
        || !snapshot.kms_key_rings.items.is_empty()
        || !snapshot.kms_crypto_keys.items.is_empty();
    finalize(failed, false, observed_any, &gaps, facts)
}

// =========================================================================
// Rule 8: google-cloud.bq-dataset-not-public
// =========================================================================

fn bq_dataset_not_public(snapshot: &Snapshot) -> Evaluation {
    let mut gaps = snapshot.bq_datasets.gaps.clone();
    let mut facts = Vec::new();
    for (index, error) in snapshot.bq_datasets.gaps.iter().enumerate() {
        let (label, detail) = if *error == SourceError::PermissionDenied {
            (
                "BigQuery permission missing",
                format!(
                    "BigQuery dataset access in project {} could not be verified: {} (requires bigquery.datasets.get).",
                    snapshot.project.id,
                    error.describe()
                ),
            )
        } else {
            (
                "Not read",
                format!(
                    "BigQuery datasets in project {} could not be read: {}.",
                    snapshot.project.id,
                    error.describe()
                ),
            )
        };
        facts.push(Fact {
            key: format!("bq-datasets-gap-{index}"),
            label,
            detail,
            source: BIGQUERY_SOURCE,
        });
    }
    GapSink {
        gaps: &mut gaps,
        facts: &mut facts,
    }
    .record_unreachable(
        "bq-datasets",
        "BigQuery datasets listing incomplete",
        "BigQuery datasets.list",
        BIGQUERY_SOURCE,
        &snapshot.bq_datasets.unreachable,
    );
    let mut failed = false;

    for (index, dataset) in listed(&snapshot.bq_datasets).enumerate() {
        let Some(dataset_id) = dataset["datasetReference"]["datasetId"]
            .as_str()
            .or_else(|| dataset["id"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            push_unique_gap(&mut gaps, SourceError::Unavailable);
            facts.push(Fact {
                key: format!("bq-dataset-unnamed-{index}"),
                label: "BigQuery dataset unreadable",
                detail: "A listed BigQuery dataset lacked a readable datasetId.".to_owned(),
                source: BIGQUERY_SOURCE,
            });
            continue;
        };

        // Pair each listed entry with its own fetch/validation result by listing index so a
        // rejected cross-project/malformed entry or a failed paginated duplicate can never be
        // shadowed by an earlier readable dataset sharing the same `datasetId`.
        let detail = snapshot
            .bq_dataset_details
            .iter()
            .find(|entry| entry.listing_index == index);

        match detail.map(|entry| &entry.dataset) {
            None => {
                push_unique_gap(&mut gaps, SourceError::Unavailable);
                facts.push(Fact {
                    key: format!("bq-dataset-missing-{index}"),
                    label: "BigQuery dataset not read",
                    detail: format!(
                        "BigQuery dataset {dataset_id} in project {} was not read.",
                        snapshot.project.id
                    ),
                    source: BIGQUERY_SOURCE,
                });
            }
            Some(Err(error)) => {
                push_unique_gap(&mut gaps, *error);
                let display_id = detail
                    .and_then(|entry| entry.project_id.as_deref())
                    .filter(|project| *project != snapshot.project.id && !dataset_id.contains(':'))
                    .map_or_else(
                        || dataset_id.to_owned(),
                        |project| format!("{project}:{dataset_id}"),
                    );
                facts.push(Fact {
                    key: format!("bq-dataset-gap-{index}"),
                    label: "BigQuery dataset not read",
                    detail: format!(
                        "BigQuery dataset {display_id} in project {} could not be read: {}.",
                        snapshot.project.id,
                        error.describe()
                    ),
                    source: BIGQUERY_SOURCE,
                });
            }
            Some(Ok(body)) => {
                let mut public_entries = Vec::new();
                for access in body["access"].as_array().into_iter().flatten() {
                    let role = access["role"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("unspecified role");
                    let cond_suffix = format_condition(&access["condition"])
                        .map_or_else(String::new, |cond| format!(" [condition: {cond}]"));
                    if let Some(special) = access["specialGroup"]
                        .as_str()
                        .map(str::trim)
                        .filter(|value| is_public_member(value))
                    {
                        public_entries
                            .push(format!("specialGroup={special} role={role}{cond_suffix}"));
                    }
                    if let Some(iam_member) = access["iamMember"]
                        .as_str()
                        .map(str::trim)
                        .filter(|value| is_public_member(value))
                    {
                        public_entries
                            .push(format!("iamMember={iam_member} role={role}{cond_suffix}"));
                    }
                }
                if !public_entries.is_empty() {
                    failed = true;
                    public_entries.sort_unstable();
                    public_entries.dedup();
                    facts.push(Fact {
                        key: format!("bq-dataset-{index}"),
                        label: "Public BigQuery dataset",
                        detail: format!(
                            "BigQuery dataset {dataset_id} in project {} grants public access: {}.",
                            snapshot.project.id,
                            public_entries.join(", ")
                        ),
                        source: BIGQUERY_SOURCE,
                    });
                }
            }
        }
    }

    let observed_any = !snapshot.bq_datasets.items.is_empty();
    finalize(failed, false, observed_any, &gaps, facts)
}

// =========================================================================
// Dispatch
// =========================================================================

pub(crate) fn evaluate(
    rule: &RuleIdentity,
    snapshot: &Snapshot,
    parameters: &Parameters,
) -> Option<Evaluation> {
    Some(match rule.id {
        id if id == AUDIT_LOGS_DATA_ACCESS.id => audit_logs_data_access(snapshot, parameters),
        id if id == IAM_SA_NO_ADMIN_ROLES.id => iam_sa_no_admin_roles(snapshot),
        id if id == FW_NO_PUBLIC_ALL_PORTS.id => fw_no_public_all_ports(snapshot, parameters),
        id if id == RUN_NO_PUBLIC_INVOKER.id => run_no_public_invoker(snapshot, parameters),
        id if id == FUNCTIONS_NO_PUBLIC_INVOKER.id => {
            functions_no_public_invoker(snapshot, parameters)
        }
        id if id == SQL_AUTOMATED_BACKUPS.id => sql_automated_backups(snapshot, parameters),
        id if id == KMS_KEY_NOT_PUBLIC.id => kms_key_not_public(snapshot),
        id if id == BQ_DATASET_NOT_PUBLIC.id => bq_dataset_not_public(snapshot),
        _ => return None,
    })
}

// =========================================================================
// Unit tests (pure helper logic & catalog invariants)
// =========================================================================

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::json;

    use super::{
        AllowedPublicSpecs, CRITICAL_TESTS_CATALOG, Project, ResourcePolicy, SourceError,
        allows_all_tcp_or_udp_ports, canonical_range, find_project_resource_policy, is_admin_role,
        is_google_managed_service_agent, is_private_cidr, is_user_created_sa,
        matches_named_resource, merge_port_ranges, merged_covers_range,
        normalize_firewall_protocol, parse_port_spec,
    };
    use crate::connector_contract::Provider;

    #[test]
    fn cidr_private_and_non_private_classification() {
        // Private IPv4 ranges
        for cidr in [
            "10.0.0.0/8",
            "10.1.2.0/24",
            "10.255.255.255/32",
            "172.16.0.0/12",
            "172.20.10.0/24",
            "172.31.255.255/32",
            "192.168.0.0/16",
            "192.168.1.0/24",
            "127.0.0.0/8",
            "127.0.0.1/32",
            "169.254.0.0/16",
            "169.254.169.254/32",
            "100.64.0.0/10",
            "100.127.255.0/24",
        ] {
            assert!(is_private_cidr(cidr), "expected {cidr} to be private");
        }

        // Non-private IPv4 ranges (including supernets spanning past private blocks)
        for cidr in [
            "10.0.0.0/7",
            "172.15.0.0/16",
            "172.32.0.0/16",
            "172.16.0.0/11",
            "192.167.0.0/16",
            "192.168.0.0/15",
            "100.63.0.0/16",
            "100.128.0.0/16",
            "203.0.113.0/24",
            "0.0.0.0/0",
        ] {
            assert!(!is_private_cidr(cidr), "expected {cidr} to be non-private");
        }

        // Private IPv6 ranges
        for cidr in [
            "::1/128",
            "fc00::/7",
            "fd12:3456:789a::/48",
            "fe80::/10",
            "febf::/16",
        ] {
            assert!(is_private_cidr(cidr), "expected {cidr} to be private");
        }

        // Non-private IPv6 ranges & malformed inputs
        for cidr in [
            "::/0",
            "::1/127",
            "fc00::/6",
            "fe80::/9",
            "2001:db8::/32",
            "not-a-cidr",
            "10.0.0.1",
            "10.0.0.0/33",
            "::1/129",
            "",
        ] {
            assert!(!is_private_cidr(cidr), "expected {cidr} to be non-private");
        }
    }

    #[test]
    fn port_range_coverage_and_all_ports_detection() {
        assert_eq!(parse_port_spec("443"), Some((443, 443)));
        assert_eq!(parse_port_spec("1-1000"), Some((1, 1000)));
        assert_eq!(parse_port_spec("0-65535"), Some((0, 65_535)));
        assert_eq!(parse_port_spec("444-442"), None);
        assert_eq!(parse_port_spec("not-a-port"), None);

        let split = merge_port_ranges(vec![(1001, 65_535), (1, 1000)]);
        assert_eq!(split, vec![(1, 65_535)]);
        assert!(merged_covers_range(&split, 1, 65_535));

        let gapped = merge_port_ranges(vec![(1, 1000), (1002, 65_535)]);
        assert!(!merged_covers_range(&gapped, 1, 65_535));

        // All-ports detection across 0-65535, 1-65535, split ranges, and omitted ports
        assert!(allows_all_tcp_or_udp_ports(&[
            json!({ "IPProtocol": "tcp", "ports": ["0-65535"] })
        ]));
        assert!(allows_all_tcp_or_udp_ports(&[
            json!({ "IPProtocol": "tcp", "ports": ["1-65535"] })
        ]));
        assert!(allows_all_tcp_or_udp_ports(&[
            json!({ "IPProtocol": "tcp", "ports": ["1-1000", "1001-65535"] })
        ]));
        assert!(allows_all_tcp_or_udp_ports(&[
            json!({ "IPProtocol": "6", "ports": ["1-1000"] }),
            json!({ "IPProtocol": "TCP", "ports": ["1001-65535"] }),
        ]));
        assert!(allows_all_tcp_or_udp_ports(&[
            json!({ "IPProtocol": "udp" })
        ]));
        assert!(allows_all_tcp_or_udp_ports(&[
            json!({ "IPProtocol": "all" })
        ]));
        assert!(!allows_all_tcp_or_udp_ports(&[
            json!({ "IPProtocol": "tcp", "ports": ["443"] })
        ]));
        assert!(!allows_all_tcp_or_udp_ports(&[
            json!({ "IPProtocol": "tcp", "ports": ["1-1000", "1002-65535"] })
        ]));
        assert!(!allows_all_tcp_or_udp_ports(&[
            json!({ "IPProtocol": "icmp" })
        ]));

        // Allowed public protocol-ports matching
        let specs = AllowedPublicSpecs::parse(&[
            "icmp".to_owned(),
            "sctp:22".to_owned(),
            "tcp:22".to_owned(),
            "tcp:443".to_owned(),
            "tcp:3389".to_owned(),
            "udp:3389".to_owned(),
        ]);
        assert!(specs.allows_entry(&json!({ "IPProtocol": "tcp", "ports": ["443"] })));
        assert!(specs.allows_entry(&json!({ "IPProtocol": "6", "ports": ["22", "443"] })));
        assert!(specs.allows_entry(&json!({ "IPProtocol": "icmp" })));
        assert!(specs.allows_entry(&json!({ "IPProtocol": "1" })));
        assert!(!specs.allows_entry(&json!({ "IPProtocol": "tcp", "ports": ["442-444"] })));
        assert!(!specs.allows_entry(&json!({ "IPProtocol": "tcp", "ports": ["80"] })));
        assert!(!specs.allows_entry(&json!({ "IPProtocol": "tcp" })));
        assert!(!specs.allows_entry(&json!({ "IPProtocol": "all" })));
        assert!(!specs.allows_entry(&json!({ "IPProtocol": "tcp", "ports": ["443-22"] })));

        assert_eq!(normalize_firewall_protocol("1").as_deref(), Some("icmp"));
        assert_eq!(normalize_firewall_protocol("4").as_deref(), Some("ipip"));
        assert_eq!(normalize_firewall_protocol("6").as_deref(), Some("tcp"));
        assert_eq!(normalize_firewall_protocol("17").as_deref(), Some("udp"));
        assert_eq!(normalize_firewall_protocol("50").as_deref(), Some("esp"));
        assert_eq!(normalize_firewall_protocol("51").as_deref(), Some("ah"));
        assert_eq!(normalize_firewall_protocol("58").as_deref(), Some("icmpv6"));
        assert_eq!(normalize_firewall_protocol("132").as_deref(), Some("sctp"));

        // Compute Engine named IP protocols match their IANA numbers, and ports on `all` or
        // non-port protocols are ignored even if passed directly to AllowedPublicSpecs::parse.
        let extra_specs = AllowedPublicSpecs::parse(&[
            "esp".to_owned(),
            "ah".to_owned(),
            "ipip".to_owned(),
            "icmpv6".to_owned(),
            "all:443".to_owned(),
            "icmp:8".to_owned(),
        ]);
        assert!(extra_specs.allows_entry(&json!({ "IPProtocol": "50" })));
        assert!(extra_specs.allows_entry(&json!({ "IPProtocol": "esp" })));
        assert!(extra_specs.allows_entry(&json!({ "IPProtocol": "51" })));
        assert!(extra_specs.allows_entry(&json!({ "IPProtocol": "4" })));
        assert!(extra_specs.allows_entry(&json!({ "IPProtocol": "58" })));
        assert!(!extra_specs.allows_entry(&json!({ "IPProtocol": "all" })));
        assert!(!extra_specs.allows_entry(&json!({ "IPProtocol": "tcp", "ports": ["443"] })));
        assert!(!extra_specs.allows_entry(&json!({ "IPProtocol": "icmp" })));
    }

    #[test]
    fn find_project_resource_policy_prefers_errors_over_earlier_ok_entries() {
        let project = Project {
            id: "northwind-prod-421".to_owned(),
            name: "Northwind production".to_owned(),
            number: Some("415104041262".to_owned()),
            ancestors: None,
        };
        let by_id = "projects/northwind-prod-421/locations/us-central1/services/api-svc";
        let by_num = "projects/415104041262/locations/us-central1/services/api-svc";

        // Duplicate entries where Ok precedes Err must never shadow the Err.
        let ok_then_err = vec![
            ResourcePolicy {
                resource: by_id.to_owned(),
                policy: Ok(json!({ "bindings": [] })),
            },
            ResourcePolicy {
                resource: by_id.to_owned(),
                policy: Err(SourceError::RateLimited),
            },
        ];
        assert_eq!(
            find_project_resource_policy(&ok_then_err, by_id, &project),
            Some(&Err(SourceError::RateLimited))
        );

        // Project-ID Ok must not shadow a project-number Err for the same resource.
        let id_ok_then_num_err = vec![
            ResourcePolicy {
                resource: by_id.to_owned(),
                policy: Ok(json!({ "bindings": [] })),
            },
            ResourcePolicy {
                resource: by_num.to_owned(),
                policy: Err(SourceError::PermissionDenied),
            },
        ];
        assert_eq!(
            find_project_resource_policy(&id_ok_then_num_err, by_id, &project),
            Some(&Err(SourceError::PermissionDenied))
        );
        assert_eq!(
            find_project_resource_policy(&id_ok_then_num_err, by_num, &project),
            Some(&Err(SourceError::PermissionDenied))
        );

        // Single Ok under project ID resolves when looked up by project number, and foreign
        // resources return None.
        let only_ok = vec![ResourcePolicy {
            resource: by_id.to_owned(),
            policy: Ok(json!({ "etag": "e1", "bindings": [] })),
        }];
        assert!(
            find_project_resource_policy(&only_ok, by_num, &project).is_some_and(Result::is_ok)
        );
        assert_eq!(
            find_project_resource_policy(
                &only_ok,
                "projects/999999999999/locations/us-central1/services/api-svc",
                &project
            ),
            None
        );
    }

    #[test]
    fn service_account_and_admin_role_classification() {
        let mut listed = BTreeSet::new();
        listed.insert("123456-compute@developer.gserviceaccount.com".to_owned());
        listed.insert("app-worker@my-project.iam.gserviceaccount.com".to_owned());
        listed.insert("service-123@gcp-sa-tools.iam.gserviceaccount.com".to_owned());
        let empty = BTreeSet::new();

        // User-created service accounts (listed or .iam.gserviceaccount.com non-agent)
        assert!(is_user_created_sa(
            "serviceAccount:app-worker@my-project.iam.gserviceaccount.com",
            &listed
        ));
        assert!(is_user_created_sa(
            "SERVICEACCOUNT:cross-proj@other-project.iam.gserviceaccount.com",
            &listed
        ));
        assert!(is_user_created_sa(
            "serviceAccount:123456-compute@developer.gserviceaccount.com",
            &listed
        ));
        // Accounts returned by iam.serviceAccounts.list are never excluded by agent heuristics.
        assert!(is_user_created_sa(
            "serviceAccount:service-123@gcp-sa-tools.iam.gserviceaccount.com",
            &listed
        ));
        // Customer project IDs like acme-deploy-robot and gcp-sa-tools must not be excluded.
        for customer_sa in [
            "ci@acme-deploy-robot.iam.gserviceaccount.com",
            "service-123@acme-deploy-robot.iam.gserviceaccount.com",
            "ci@gcp-sa-tools.iam.gserviceaccount.com",
        ] {
            assert!(
                !is_google_managed_service_agent(customer_sa),
                "expected customer SA {customer_sa} not to match service-agent heuristics"
            );
            assert!(
                is_user_created_sa(&format!("serviceAccount:{customer_sa}"), &empty),
                "expected customer SA {customer_sa} to be flagged"
            );
        }

        // Default Compute Engine and App Engine service accounts count as user-managed everywhere
        // (even when absent from iam.serviceAccounts.list).
        for default_sa in [
            "987654321-compute@developer.gserviceaccount.com",
            "proj-b@appspot.gserviceaccount.com",
        ] {
            assert!(
                !is_google_managed_service_agent(default_sa),
                "expected default SA {default_sa} not to be treated as service agent"
            );
            assert!(
                is_user_created_sa(&format!("serviceAccount:{default_sa}"), &empty),
                "expected unlisted default SA {default_sa} to be flagged"
            );
        }

        // principalSet://.../type/ServiceAccount fails; type/ServiceAgent stays excluded.
        for pset in [
            "principalSet://cloudresourcemanager.googleapis.com/projects/123456789012/type/ServiceAccount",
            "principalSet://cloudresourcemanager.googleapis.com/folders/77/type/ServiceAccount",
            "principalSet://cloudresourcemanager.googleapis.com/organizations/1234/type/ServiceAccount",
            "PRINCIPALSET://cloudresourcemanager.googleapis.com/projects/123456789012/type/serviceaccount",
        ] {
            assert!(
                is_user_created_sa(pset, &empty),
                "expected {pset} to be flagged"
            );
        }
        for excluded_pset in [
            "principalSet://cloudresourcemanager.googleapis.com/projects/123456789012/type/ServiceAgent",
            "principalSet://cloudresourcemanager.googleapis.com/folders/77/type/ServiceAgent",
            "principalSet://cloudresourcemanager.googleapis.com/organizations/1234/type/ServiceAgent",
            "principalSet://iam.googleapis.com/locations/global/workforcePools/pool/group/admins",
            "principalSet://cloudresourcemanager.googleapis.com/projects//type/ServiceAccount",
        ] {
            assert!(
                !is_user_created_sa(excluded_pset, &empty),
                "expected {excluded_pset} not to be flagged"
            );
        }

        // Google-managed service agents must not be treated as user-created SAs
        for agent in [
            "service-123@gcp-sa-compute.iam.gserviceaccount.com",
            "service-123@gcp-sa-cloudasset.iam.gserviceaccount.com",
            "service-org-123@gcp-sa-scc-notification.iam.gserviceaccount.com",
            "service-folder-456@gcp-sa-assuredworkloads.iam.gserviceaccount.com",
            "p123456-abcde@gcp-sa-cloud-sql.iam.gserviceaccount.com",
            "bqcx-123456-jujw@gcp-sa-bigquery-condel.iam.gserviceaccount.com",
            "service-123@containerregistry.iam.gserviceaccount.com",
            "service-org-123@security-center-api.iam.gserviceaccount.com",
            "123@cloudservices.gserviceaccount.com",
            "service-agent-manager@system.gserviceaccount.com",
            "service-123@compute-system.iam.gserviceaccount.com",
            "service-123@cloud-filer.iam.gserviceaccount.com",
            "123@cloudbuild.gserviceaccount.com",
            "service-123@serverless-robot-prod.iam.gserviceaccount.com",
            "service-123@container-engine-robot.iam.gserviceaccount.com",
            "service-123@gcf-admin-robot.iam.gserviceaccount.com",
            "bq-123456@bigquery-encryption.iam.gserviceaccount.com",
            "project-123456@storage-transfer-service.iam.gserviceaccount.com",
        ] {
            assert!(
                is_google_managed_service_agent(agent),
                "expected {agent} to be Google-managed service agent"
            );
            assert!(
                !is_user_created_sa(&format!("serviceAccount:{agent}"), &listed),
                "expected {agent} not to be flagged as user-created SA"
            );
        }

        // Non-service-account principals
        assert!(!is_user_created_sa("user:alice@example.com", &listed));
        assert!(!is_user_created_sa("group:admins@example.com", &listed));

        // Admin role matching (checks role ID segment, not project ID)
        assert!(is_admin_role("roles/owner"));
        assert!(is_admin_role("roles/editor"));
        assert!(is_admin_role("roles/iam.securityAdmin"));
        assert!(is_admin_role("projects/my-proj/roles/customStorageAdmin"));
        assert!(!is_admin_role(
            "projects/admin-ops-prod/roles/readOnlyViewer"
        ));
        assert!(!is_admin_role("roles/viewer"));
        assert!(!is_admin_role("roles/storage.objectViewer"));

        // Canonical IPv6 CIDR matching
        assert_eq!(
            canonical_range("::/0"),
            canonical_range("0:0:0:0:0:0:0:0/0")
        );

        // Resource name matching for Cloud Run / Cloud Functions allowlists
        let allowed = vec![
            "us-central1/public-api".to_owned(),
            "health-check".to_owned(),
        ];
        assert!(matches_named_resource(
            &allowed,
            "projects/p/locations/us-central1/services/public-api",
            Some("us-central1"),
            "public-api"
        ));
        assert!(!matches_named_resource(
            &allowed,
            "projects/p/locations/europe-west1/services/public-api",
            Some("europe-west1"),
            "public-api"
        ));
        assert!(matches_named_resource(
            &allowed,
            "projects/p/locations/europe-west1/services/health-check",
            Some("europe-west1"),
            "health-check"
        ));
    }

    /// The backing Cloud Run service reads of 2nd gen Cloud Functions in
    /// `google-cloud.functions-no-public-invoker`, collected from hand-written Google responses.
    mod function_backing_reads {
        use std::{
            collections::{HashMap, VecDeque},
            sync::Mutex,
        };

        use chrono::{TimeZone, Utc};
        use serde_json::{Value, json};

        use super::super::{BackingCloudRunService, functions_no_public_invoker};
        use crate::{
            connector_contract::{CoverageReason, CoverageState, Outcome},
            google_cloud::{
                Parameters,
                collect::{self, AncestorPolicies, Project, Snapshot},
                rules::Evaluation,
                source::{
                    CLOUD_FUNCTIONS, CLOUD_RUN_V2, Fetch, Request, SERVICE_USAGE, SourceError,
                },
            },
        };

        const PROJECT: &str = "northwind-prod-421";
        const LOCATION: &str = "australia-southeast1";

        /// Answers each scripted URL with its responses in order, repeating the last one, and
        /// every other read with an empty object.
        #[derive(Default)]
        struct Scripted {
            responses: Mutex<HashMap<String, VecDeque<Result<Value, SourceError>>>>,
            requests: Mutex<Vec<String>>,
        }

        impl Scripted {
            fn set(&self, url: &str, responses: Vec<Result<Value, SourceError>>) {
                self.responses
                    .lock()
                    .unwrap()
                    .insert(sent_form(url), responses.into());
            }

            fn sent_urls(&self) -> Vec<String> {
                self.requests.lock().unwrap().clone()
            }

            fn sent_to(&self, url: &str) -> usize {
                let url = sent_form(url);
                self.requests
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|sent| **sent == url)
                    .count()
            }
        }

        impl Fetch for Scripted {
            async fn fetch(&self, request: Request) -> Result<Value, SourceError> {
                let url = request.url().to_owned();
                let response = match self.responses.lock().unwrap().get_mut(&url) {
                    Some(queue) if queue.len() > 1 => queue.pop_front().unwrap(),
                    Some(queue) => queue.front().cloned().unwrap_or_else(|| Ok(json!({}))),
                    None => Ok(json!({})),
                };
                self.requests.lock().unwrap().push(url);
                response
            }
        }

        /// A URL as the listing reads send it, after parsing.
        fn sent_form(url: &str) -> String {
            reqwest::Url::parse(url).map_or_else(|_| url.to_owned(), String::from)
        }

        fn function_name() -> String {
            format!("projects/{PROJECT}/locations/{LOCATION}/functions/invoice-fn")
        }

        fn service_name() -> String {
            format!("projects/{PROJECT}/locations/{LOCATION}/services/invoice-fn")
        }

        fn functions_url() -> String {
            format!("{CLOUD_FUNCTIONS}/projects/{PROJECT}/locations/-/functions")
        }

        fn function_policy_url() -> String {
            format!(
                "{CLOUD_FUNCTIONS}/{}:getIamPolicy?options.requestedPolicyVersion=3",
                function_name()
            )
        }

        fn region_services_url() -> String {
            format!("{CLOUD_RUN_V2}/projects/{PROJECT}/locations/{LOCATION}/services")
        }

        fn backing_policy_url() -> String {
            format!(
                "{CLOUD_RUN_V2}/{}:getIamPolicy?options.requestedPolicyVersion=3",
                service_name()
            )
        }

        fn function(ingress: &str) -> Value {
            function_backed_by(ingress, &service_name())
        }

        fn function_backed_by(ingress: &str, service: &str) -> Value {
            json!({
                "name": function_name(),
                "environment": "GEN_2",
                "serviceConfig": { "service": service, "ingressSettings": ingress }
            })
        }

        fn no_bindings(etag: &str) -> Result<Value, SourceError> {
            Ok(json!({ "etag": etag, "bindings": [] }))
        }

        fn all_users(role: &str) -> Result<Value, SourceError> {
            Ok(json!({
                "etag": "public",
                "bindings": [{ "role": role, "members": ["allUsers"] }]
            }))
        }

        /// A project with the Cloud Functions API on and one 2nd gen HTTP function whose backing
        /// Cloud Run service is found by listing its region, as when the Cloud Run listing did not
        /// return it. No policy grants anyone public access.
        fn one_function(ingress: &str, backing_ingress: &str) -> Scripted {
            let source = Scripted::default();
            source.set(
                &format!("{SERVICE_USAGE}/projects/{PROJECT}/services?filter=state:ENABLED"),
                vec![Ok(json!({ "services": [{
                    "name": format!("projects/{PROJECT}/services/cloudfunctions.googleapis.com"),
                    "state": "ENABLED"
                }] }))],
            );
            source.set(
                &functions_url(),
                vec![Ok(json!({ "functions": [function(ingress)] }))],
            );
            source.set(&function_policy_url(), vec![no_bindings("fn-etag")]);
            source.set(
                &region_services_url(),
                vec![Ok(json!({ "services": [{
                    "name": service_name(),
                    "ingress": backing_ingress,
                    "invokerIamDisabled": false
                }] }))],
            );
            source.set(&backing_policy_url(), vec![no_bindings("run-etag")]);
            source
        }

        async fn collect(source: &Scripted) -> Snapshot {
            let project = Project {
                id: PROJECT.to_owned(),
                name: "Northwind production".to_owned(),
                number: None,
                ancestors: None,
            };
            let now = Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap();
            collect::snapshot(source, project, &mut AncestorPolicies::default(), None, now).await
        }

        fn evaluate(snapshot: &Snapshot) -> Evaluation {
            functions_no_public_invoker(snapshot, &Parameters::default())
        }

        fn fact_labels(evaluation: &Evaluation) -> Vec<&'static str> {
            evaluation.facts.iter().map(|fact| fact.label).collect()
        }

        #[tokio::test]
        async fn a_function_listed_twice_reads_its_backing_service_once() {
            // IAN-534 (review finding 313-18): the listing repeats the function on an overlapping
            // page, and a second read of the backing service policy would fail. Before the fix,
            // both reads were recorded and the test judged the first.
            let source = one_function("ALLOW_ALL", "INGRESS_TRAFFIC_ALL");
            source.set(
                &functions_url(),
                vec![Ok(json!({
                    "functions": [function("ALLOW_ALL")],
                    "nextPageToken": "page-2"
                }))],
            );
            source.set(
                &format!("{}?pageToken=page-2", functions_url()),
                vec![Ok(json!({ "functions": [function("ALLOW_ALL")] }))],
            );
            source.set(
                &backing_policy_url(),
                vec![no_bindings("run-etag"), Err(SourceError::RateLimited)],
            );

            let snapshot = collect(&source).await;
            assert_eq!(snapshot.cloud_functions.items.len(), 2);
            assert_eq!(
                source.sent_to(&backing_policy_url()),
                1,
                "a function listed twice must read its backing service policy once"
            );
            assert_eq!(snapshot.cloud_function_backing_services.len(), 1);

            let evaluation = evaluate(&snapshot);
            assert_eq!(
                (evaluation.outcome, evaluation.coverage.state()),
                (Outcome::Passed, CoverageState::Complete)
            );
        }

        #[tokio::test]
        async fn a_repeat_that_names_another_backing_service_is_kept_and_never_passes() {
            // Review of IAN-534: the repeat names a missing, malformed, foreign or different
            // backing service. The first entry's service is private, so dropping the repeat would
            // pass the test with complete coverage.
            let other = |service: &str| {
                format!("projects/{PROJECT}/locations/{LOCATION}/services/{service}")
            };
            let foreign =
                format!("projects/other-project/locations/{LOCATION}/services/invoice-fn");
            let cases = [
                ("missing", String::new(), None),
                ("malformed", "invoice-fn".to_owned(), None),
                ("foreign", foreign, None),
                ("public", other("invoice-fn-public"), None),
                (
                    "unreadable",
                    other("invoice-fn-denied"),
                    Some(CoverageReason::MissingPermission),
                ),
            ];
            for (case, repeat_service, reason) in cases {
                for repeat_first in [false, true] {
                    let source = one_function("ALLOW_ALL", "INGRESS_TRAFFIC_ALL");
                    let own_service = service_name();
                    let (first, second) = if repeat_first {
                        (&repeat_service, &own_service)
                    } else {
                        (&own_service, &repeat_service)
                    };
                    source.set(
                        &functions_url(),
                        vec![Ok(json!({
                            "functions": [function_backed_by("ALLOW_ALL", first)],
                            "nextPageToken": "page-2"
                        }))],
                    );
                    source.set(
                        &format!("{}?pageToken=page-2", functions_url()),
                        vec![Ok(json!({
                            "functions": [function_backed_by("ALLOW_ALL", second)]
                        }))],
                    );
                    source.set(
                        &region_services_url(),
                        vec![Ok(json!({ "services": [
                            { "name": service_name(), "ingress": "INGRESS_TRAFFIC_ALL" },
                            { "name": other("invoice-fn-public"), "ingress": "INGRESS_TRAFFIC_ALL" },
                            { "name": other("invoice-fn-denied"), "ingress": "INGRESS_TRAFFIC_ALL" }
                        ] }))],
                    );
                    source.set(
                        &format!(
                            "{CLOUD_RUN_V2}/{}:getIamPolicy?options.requestedPolicyVersion=3",
                            other("invoice-fn-public")
                        ),
                        vec![all_users("roles/run.invoker")],
                    );
                    source.set(
                        &format!(
                            "{CLOUD_RUN_V2}/{}:getIamPolicy?options.requestedPolicyVersion=3",
                            other("invoice-fn-denied")
                        ),
                        vec![Err(SourceError::PermissionDenied)],
                    );

                    let snapshot = collect(&source).await;
                    assert_eq!(
                        snapshot.cloud_function_backing_services.len(),
                        2,
                        "{case} (repeat first: {repeat_first}): both backing services are kept"
                    );
                    let evaluation = evaluate(&snapshot);
                    assert_eq!(
                        evaluation.outcome,
                        Outcome::InsufficientEvidence,
                        "{case} (repeat first: {repeat_first})"
                    );
                    assert_ne!(evaluation.coverage.state(), CoverageState::Complete);
                    let labels = fact_labels(&evaluation);
                    assert!(
                        labels.contains(&"Backing Cloud Run services disagree"),
                        "{case} (repeat first: {repeat_first}): {labels:?}"
                    );
                    assert!(!labels.contains(&"Private Cloud Function"), "{labels:?}");
                    if let Some(reason) = reason {
                        assert!(
                            evaluation.coverage.reasons().contains(&reason),
                            "{case}: {:?}",
                            evaluation.coverage.reasons()
                        );
                    }
                    assert_eq!(source.sent_to(&backing_policy_url()), 1, "{case}");
                    assert!(
                        source
                            .sent_urls()
                            .iter()
                            .all(|url| !url.contains("other-project")),
                        "{case}: a foreign backing service is never read"
                    );
                }
            }
        }

        #[tokio::test]
        async fn a_failed_backing_read_is_never_hidden_by_another_entry_for_the_function() {
            // IAN-534 (review finding 313-18): whatever the order of the entries, a failed backing
            // service or policy read of the function decides its coverage.
            let read = collect(&one_function("ALLOW_ALL", "INGRESS_TRAFFIC_ALL")).await;
            let evaluation = evaluate(&read);
            assert_eq!(
                (evaluation.outcome, evaluation.coverage.state()),
                (Outcome::Passed, CoverageState::Complete)
            );
            assert_eq!(fact_labels(&evaluation), ["Private Cloud Function"]);

            let entry = read.cloud_function_backing_services[0].clone();
            let failed_entries = [
                (
                    BackingCloudRunService {
                        service: Err(SourceError::RateLimited),
                        ..entry.clone()
                    },
                    "Backing Cloud Run service not read",
                ),
                (
                    BackingCloudRunService {
                        policy: Err(SourceError::RateLimited),
                        ..entry.clone()
                    },
                    "Backing Cloud Run policy not read",
                ),
            ];
            for (failed, label) in failed_entries {
                for failed_first in [false, true] {
                    let mut snapshot = read.clone();
                    if failed_first {
                        snapshot
                            .cloud_function_backing_services
                            .insert(0, failed.clone());
                    } else {
                        snapshot
                            .cloud_function_backing_services
                            .push(failed.clone());
                    }
                    let evaluation = evaluate(&snapshot);
                    assert_eq!(
                        evaluation.outcome,
                        Outcome::InsufficientEvidence,
                        "{label} must not be hidden (failed entry first: {failed_first})"
                    );
                    assert_ne!(evaluation.coverage.state(), CoverageState::Complete);
                    let labels = fact_labels(&evaluation);
                    assert!(labels.contains(&label), "{label} missing from {labels:?}");
                    assert!(!labels.contains(&"Private Cloud Function"));
                }
            }

            // A failed service read in one entry and a failed policy read in the other, with
            // different errors: both are recorded, with both coverage reasons, in either order.
            let service_failed = BackingCloudRunService {
                service: Err(SourceError::RateLimited),
                ..entry.clone()
            };
            let policy_failed = BackingCloudRunService {
                policy: Err(SourceError::PermissionDenied),
                ..entry.clone()
            };
            for pair in [
                [service_failed.clone(), policy_failed.clone()],
                [policy_failed, service_failed],
            ] {
                let mut snapshot = read.clone();
                snapshot.cloud_function_backing_services = pair.to_vec();
                let evaluation = evaluate(&snapshot);
                assert_eq!(evaluation.outcome, Outcome::InsufficientEvidence);
                let labels = fact_labels(&evaluation);
                for label in [
                    "Backing Cloud Run service not read",
                    "Backing Cloud Run policy not read",
                ] {
                    assert!(labels.contains(&label), "{label} missing from {labels:?}");
                }
                for reason in [CoverageReason::RateLimit, CoverageReason::MissingPermission] {
                    assert!(
                        evaluation.coverage.reasons().contains(&reason),
                        "{reason:?} missing from {:?}",
                        evaluation.coverage.reasons()
                    );
                }
            }
        }

        #[tokio::test]
        async fn backing_service_facts_are_recorded_only_when_the_service_was_read() {
            // IAN-535 (review finding 313-19): a publicly invokable function on internal-only
            // ingress, with its backing service read, not read, and read without an ingress.
            let read = one_function("ALLOW_INTERNAL_ONLY", "INGRESS_TRAFFIC_INTERNAL_ONLY");
            read.set(
                &function_policy_url(),
                vec![all_users("roles/cloudfunctions.invoker")],
            );
            let evaluation = evaluate(&collect(&read).await);
            assert_eq!(
                (evaluation.outcome, evaluation.coverage.state()),
                (Outcome::Passed, CoverageState::Complete)
            );
            let observed = evaluation
                .facts
                .iter()
                .find(|fact| fact.label == "Public invoker with internal ingress")
                .expect("a read internal backing service records the public invoker");
            assert!(
                observed
                    .detail
                    .contains("backingIngress=INGRESS_TRAFFIC_INTERNAL_ONLY")
                    && observed.detail.contains("invokerIamDisabled=false"),
                "{}",
                observed.detail
            );

            let unread = one_function("ALLOW_INTERNAL_ONLY", "INGRESS_TRAFFIC_INTERNAL_ONLY");
            unread.set(
                &function_policy_url(),
                vec![all_users("roles/cloudfunctions.invoker")],
            );
            unread.set(
                &region_services_url(),
                vec![Err(SourceError::PermissionDenied)],
            );
            let snapshot = collect(&unread).await;
            assert_eq!(
                snapshot.cloud_function_backing_services[0].service,
                Err(SourceError::PermissionDenied)
            );
            let evaluation = evaluate(&snapshot);
            assert_eq!(evaluation.outcome, Outcome::InsufficientEvidence);
            let labels = fact_labels(&evaluation);
            assert!(labels.contains(&"Backing Cloud Run service not read"));
            assert!(
                !labels.contains(&"Public invoker with internal ingress"),
                "{labels:?}"
            );
            for fact in &evaluation.facts {
                assert!(
                    !fact.detail.contains("invokerIamDisabled")
                        && !fact.detail.contains("backingIngress"),
                    "unread backing service recorded in {:?}: {}",
                    fact.label,
                    fact.detail
                );
            }

            // On public ingress the function fails on its own policy, and the record still states
            // nothing about the backing service it could not read.
            let exposed_unread = one_function("ALLOW_ALL", "INGRESS_TRAFFIC_ALL");
            exposed_unread.set(
                &function_policy_url(),
                vec![all_users("roles/cloudfunctions.invoker")],
            );
            exposed_unread.set(
                &region_services_url(),
                vec![Err(SourceError::PermissionDenied)],
            );
            let evaluation = evaluate(&collect(&exposed_unread).await);
            assert_eq!(evaluation.outcome, Outcome::Failed);
            let public = evaluation
                .facts
                .iter()
                .find(|fact| fact.label == "Public Cloud Function")
                .expect("the function's own public policy on public ingress fails");
            assert!(
                public.detail.contains("publicBindings=")
                    && !public.detail.contains("invokerIamDisabled")
                    && !public.detail.contains("backingIngress"),
                "{}",
                public.detail
            );
            assert!(fact_labels(&evaluation).contains(&"Backing Cloud Run service not read"));

            let unspecified = one_function("ALLOW_INTERNAL_ONLY", "INGRESS_TRAFFIC_UNSPECIFIED");
            unspecified.set(
                &function_policy_url(),
                vec![all_users("roles/cloudfunctions.invoker")],
            );
            let evaluation = evaluate(&collect(&unspecified).await);
            assert_eq!(evaluation.outcome, Outcome::InsufficientEvidence);
            let labels = fact_labels(&evaluation);
            assert!(labels.contains(&"Backing Cloud Run ingress unspecified"));
            assert!(
                !labels.contains(&"Public invoker with internal ingress"),
                "{labels:?}"
            );
        }
    }

    #[test]
    fn critical_tests_catalog_invariants() {
        assert_eq!(CRITICAL_TESTS_CATALOG.len(), 8);
        let mut ids = BTreeSet::new();
        let mut prefixes = BTreeSet::new();

        for entry in CRITICAL_TESTS_CATALOG {
            assert_eq!(entry.rule.provider, Provider::GoogleCloud);
            assert!(
                entry.rule.id.starts_with("google-cloud."),
                "rule id {} must start with google-cloud.",
                entry.rule.id
            );
            assert!(
                ids.insert(entry.rule.id),
                "duplicate rule id {}",
                entry.rule.id
            );
            assert_eq!(
                entry.rule.version,
                format!("{}@1", entry.rule.id),
                "version must match <id>@1"
            );
            assert!(
                entry.rule.check_prefix.starts_with("gcp-"),
                "check prefix {} must start with gcp-",
                entry.rule.check_prefix
            );
            assert!(
                prefixes.insert(entry.rule.check_prefix),
                "duplicate check prefix {}",
                entry.rule.check_prefix
            );
            assert!(!entry.rule.title.trim().is_empty());
            assert!(!entry.rule.statement.trim().is_empty());
            assert!(!entry.resource_scope.trim().is_empty());
            assert!(!entry.how_to_fix.trim().is_empty());
            assert_eq!(entry.versions.len(), 1);
            assert_eq!(entry.versions[0].version, entry.rule.version);
            assert!(!entry.versions[0].checks.trim().is_empty());
            assert!(!entry.versions[0].passes_when.trim().is_empty());
            assert!(!entry.versions[0].fails_when.trim().is_empty());
            assert!(!entry.versions[0].insufficient_when.trim().is_empty());
            assert!(
                !entry.rule.permissions.is_empty(),
                "rule {} must declare read-only permissions",
                entry.rule.id
            );
            for permission in entry.rule.permissions {
                assert!(
                    permission.ends_with(".list")
                        || permission.ends_with(".get")
                        || permission.ends_with(".getIamPolicy"),
                    "permission {permission} on {} must be read-only",
                    entry.rule.id
                );
            }
        }
    }
}
