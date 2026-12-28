//! Which names a ticket carries by default. A tracker is often open to a whole company, so a name
//! that identifies a person, or may do so, leaves only when the member adds it. A name counts as
//! harmless only when the kind of its resource is listed here: anything new or unknown is held.

use open_compliance_controls::custom_tests::source::Source;

use crate::connector_contract::{FailingResource, FindingUnit};

/// Kinds of resource, as the connectors write them before the first `/` of an ID, that are never a
/// person, a person's device or something named after its holder (a key, a token, a session).
const NOT_PEOPLE: &[&str] = &[
    "agentcore-browser",
    "agentcore-code-interpreter",
    "agentcore-gateway",
    "agentcore-runtime",
    "autoscaling-launch-configuration",
    "backup-plan",
    "backup-recovery-point",
    "bucket",
    "certificate",
    "cluster",
    "codebuild-project",
    "database",
    "dax-cluster",
    "dms-replication-instance",
    "doks",
    "domain",
    "drain",
    "droplet",
    "ebs-volume",
    "ec2-security-group",
    "efs-file-system",
    "elasticache-replication-group",
    "emr-cluster",
    "firewall",
    "github-code-security-configuration",
    "github-repository",
    "key-value",
    "lambda-function",
    "load-balancer",
    "log-group",
    "log-index",
    "merge-request",
    "monitor",
    "msk-cluster",
    "opensearch-domain",
    "okta-policy",
    "okta-policy-rule",
    "postgres",
    "project",
    "pull-request",
    "rds",
    "redshift-cluster",
    "redshift-serverless-workgroup",
    "repository",
    "s3-bucket",
    "sagemaker-notebook",
    "security-rule",
    "service",
    "site",
    "ssm-document",
    "trail",
    "volume",
    "zone",
];

/// Parts of a cloud resource path that name an identity.
const IDENTITY_PATHS: &[&str] = &["/serviceaccounts", "/users", "/roleassignments"];

/// Whether the text could be an email address or hold one.
fn has_address(text: &str) -> bool {
    text.contains('@')
}

/// Whether the resource is known not to identify a person.
pub(super) fn harmless(resource: &FailingResource) -> bool {
    if has_address(&resource.id) || has_address(&resource.name) {
        return false;
    }
    let id = resource.id.to_ascii_lowercase();
    // A cloud path starts with its subscription (Azure) or project (Google Cloud).
    if id.starts_with("/subscriptions/") || id.starts_with("projects/") {
        return !IDENTITY_PATHS.iter().any(|path| id.contains(path));
    }
    // The one AWS resource named by its bare ARN is an IAM policy.
    if id.starts_with("arn:") {
        return id.contains(":policy/");
    }
    id.split_once('/')
        .is_some_and(|(kind, _)| NOT_PEOPLE.contains(&kind))
}

/// Whether every item a finding counts is known not to identify a person. `Resource` says nothing
/// about its kind.
pub(super) fn harmless_unit(unit: FindingUnit) -> bool {
    match unit {
        FindingUnit::Region | FindingUnit::Bucket | FindingUnit::Policy => true,
        FindingUnit::Resource | FindingUnit::ConsoleUser | FindingUnit::Administrator => false,
    }
}

/// Whether what the source lists is known not to identify a person. A device often carries the name
/// of the person who uses it.
pub(super) fn harmless_source(source: Source) -> bool {
    match source {
        Source::GithubRepositories
        | Source::AwsEc2Instances
        | Source::AwsRdsInstances
        | Source::AwsRdsClusters
        | Source::AwsS3Buckets
        | Source::AwsLambdaFunctions
        | Source::AwsEksClusters => true,
        Source::GoogleWorkspaceAccounts
        | Source::IntuneDevices
        | Source::JamfProDevices
        | Source::JumpcloudDevices
        | Source::KandjiDevices
        | Source::FleetDevices
        | Source::RipplingDevices
        | Source::People
        | Source::CustomList => false,
    }
}

/// Splits names into those a ticket carries by default and those it holds back.
pub(super) fn split(
    names: impl IntoIterator<Item = String>,
    harmless: bool,
) -> (Vec<String>, Vec<String>) {
    names
        .into_iter()
        .partition(|name| harmless && !has_address(name))
}
