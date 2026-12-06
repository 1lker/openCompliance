//! The data at rest tests on hand-written provider responses.

use super::{
    CallError, CoverageReason, CoverageState, DaxCluster, Domain, EU, Fake, FileSystem, Outcome,
    Page, RecoveryPoint, RedshiftCluster, ReplicationGroup, SecurityGroupRule, US, Workgroup,
    evaluated, healthy, page, region_fact, rules, settled,
};

const UPLOADS: &str = "fs-0123456789abcdef0";
const PLAIN_FILE_SYSTEM: &str = "fs-0fedcba9876543210";
const SESSIONS: &str = "sessions";
const PLAIN_CACHE: &str = "legacy-cache";
const SEARCH: &str = "search";
const PLAIN_DOMAIN: &str = "legacy-logs";
const WAREHOUSE: &str = "warehouse";
const PLAIN_WAREHOUSE: &str = "staging-warehouse";
pub(super) const REDSHIFT_PORT: i32 = 5439;
pub(super) const WAREHOUSE_GROUP: &str = "sg-0aaaaaaaaaaaaaaa1";
const ACCELERATOR: &str = "orders-cache";
const VAULT: &str = "Default";
const SECOND_VAULT: &str = "compliance-vault";

fn file_system(id: &str, name: Option<&str>, encrypted: Option<bool>) -> FileSystem {
    FileSystem {
        id: id.to_owned(),
        name: name.map(str::to_owned),
        encrypted,
    }
}

fn replication_group(
    id: &str,
    encryption_type: Option<&str>,
    at_rest_enabled: Option<bool>,
) -> ReplicationGroup {
    ReplicationGroup {
        id: id.to_owned(),
        engine: Some("valkey".to_owned()),
        encryption_type: encryption_type.map(str::to_owned),
        at_rest_enabled,
    }
}

fn domain(name: &str, engine: &str) -> Domain {
    Domain {
        name: name.to_owned(),
        engine: Some(engine.to_owned()),
    }
}

/// An inbound rule of the Redshift clusters' security group from `source`.
fn warehouse_rule(protocol: &str, ports: Option<(i32, i32)>, source: &str) -> SecurityGroupRule {
    SecurityGroupRule {
        group_id: WAREHOUSE_GROUP.to_owned(),
        rule_id: "sgr-0warehouse00000001".to_owned(),
        egress: false,
        protocol: protocol.to_owned(),
        from_port: ports.map(|(from, _)| from),
        to_port: ports.map(|(_, to)| to),
        cidr_ipv4: Some(source.to_owned()),
        cidr_ipv6: None,
    }
}

/// Adds `rule` to the security group rules Fake answers for `region`.
fn add_rule(fake: &mut Fake, region: &str, rule: SecurityGroupRule) {
    if let Some(Ok(page)) = fake.group_rules.get_mut(&(region.to_owned(), None)) {
        page.items.push(rule);
    }
}

fn workgroup(name: &str, public: Option<bool>) -> Workgroup {
    Workgroup {
        name: name.to_owned(),
        public,
    }
}

pub(super) fn redshift_cluster(id: &str, encrypted: Option<bool>) -> RedshiftCluster {
    RedshiftCluster {
        id: id.to_owned(),
        encrypted,
        public: Some(false),
        port: Some(REDSHIFT_PORT),
        security_groups: Some(vec![WAREHOUSE_GROUP.to_owned()]),
    }
}

fn dax_cluster(at_rest: Option<&str>, endpoint: Option<&str>) -> DaxCluster {
    DaxCluster {
        name: ACCELERATOR.to_owned(),
        at_rest: at_rest.map(str::to_owned),
        endpoint: endpoint.map(str::to_owned),
    }
}

fn recovery_point(id: &str, encrypted: bool) -> RecoveryPoint {
    RecoveryPoint {
        id: id.to_owned(),
        resource_type: Some("EBS".to_owned()),
        encrypted,
    }
}

/// Every resource of a Region where each data at rest test passes.
pub(super) fn healthy_region(fake: &mut Fake, region: &str) {
    fake.file_systems.insert(
        (region.to_owned(), None),
        page(vec![file_system(
            UPLOADS,
            Some("shared-uploads"),
            Some(true),
        )]),
    );
    fake.replication_groups.insert(
        (region.to_owned(), None),
        page(vec![replication_group(
            SESSIONS,
            Some("sse-elasticache"),
            Some(true),
        )]),
    );
    fake.domains
        .insert(region.to_owned(), Ok(vec![domain(SEARCH, "OpenSearch")]));
    fake.domain_encryption
        .insert((region.to_owned(), SEARCH.to_owned()), Ok(Some(true)));
    fake.redshift_clusters.insert(
        (region.to_owned(), None),
        page(vec![redshift_cluster(WAREHOUSE, Some(true))]),
    );
    fake.dax_clusters.insert(
        (region.to_owned(), None),
        page(vec![dax_cluster(Some("ENABLED"), Some("TLS"))]),
    );
    fake.backup_vaults
        .insert((region.to_owned(), None), page(vec![VAULT.to_owned()]));
    fake.recovery_points.insert(
        (region.to_owned(), VAULT.to_owned(), None),
        page(vec![recovery_point("snap-0123456789abcdef0", true)]),
    );
    fake.workgroups.insert(
        (region.to_owned(), None),
        page(vec![workgroup("analytics", Some(false))]),
    );
}

/// The healthy account, except that each data at rest test finds one resource that fails.
pub(super) fn failing_account(fake: &mut Fake) {
    fake.file_systems.insert(
        (US.to_owned(), None),
        page(vec![file_system(PLAIN_FILE_SYSTEM, None, Some(false))]),
    );
    fake.replication_groups.insert(
        (US.to_owned(), None),
        page(vec![replication_group(
            PLAIN_CACHE,
            Some("none"),
            Some(false),
        )]),
    );
    fake.domains.insert(
        US.to_owned(),
        Ok(vec![domain(PLAIN_DOMAIN, "Elasticsearch")]),
    );
    fake.domain_encryption
        .insert((US.to_owned(), PLAIN_DOMAIN.to_owned()), Ok(Some(false)));
    fake.redshift_clusters.insert(
        (US.to_owned(), None),
        page(vec![RedshiftCluster {
            public: Some(true),
            ..redshift_cluster(PLAIN_WAREHOUSE, Some(false))
        }]),
    );
    add_rule(
        fake,
        US,
        warehouse_rule("tcp", Some((REDSHIFT_PORT, REDSHIFT_PORT)), "0.0.0.0/0"),
    );
    fake.dax_clusters.insert(
        (US.to_owned(), None),
        page(vec![dax_cluster(Some("DISABLED"), Some("TLS"))]),
    );
    fake.recovery_points.insert(
        (US.to_owned(), VAULT.to_owned(), None),
        page(vec![recovery_point("snap-0fedcba9876543210", false)]),
    );
    fake.workgroups.insert(
        (US.to_owned(), None),
        page(vec![workgroup("public-analytics", Some(true))]),
    );
}

/// Every read of the data at rest tests in `region` is denied.
pub(super) fn denied_region(fake: &mut Fake, region: &str) {
    fake.file_systems
        .insert((region.to_owned(), None), Err(CallError::Denied));
    fake.replication_groups
        .insert((region.to_owned(), None), Err(CallError::Denied));
    fake.domains
        .insert(region.to_owned(), Err(CallError::Denied));
    fake.redshift_clusters
        .insert((region.to_owned(), None), Err(CallError::Denied));
    fake.dax_clusters
        .insert((region.to_owned(), None), Err(CallError::Denied));
    fake.backup_vaults
        .insert((region.to_owned(), None), Err(CallError::Denied));
    fake.workgroups
        .insert((region.to_owned(), None), Err(CallError::Denied));
}

/// A file system that is not encrypted fails and is named, on the second page of its listing
/// too; a Region whose file systems are all encrypted says how many it read.
#[tokio::test]
async fn an_unencrypted_file_system_fails_and_names_it_on_any_page() {
    let mut fake = healthy();
    fake.file_systems.insert(
        (US.to_owned(), None),
        Ok(Page {
            items: vec![file_system(UPLOADS, Some("shared-uploads"), Some(true))],
            next: Some("page-2".to_owned()),
        }),
    );
    fake.file_systems.insert(
        (US.to_owned(), Some("page-2".to_owned())),
        page(vec![file_system(
            PLAIN_FILE_SYSTEM,
            Some("legacy-exports"),
            Some(false),
        )]),
    );
    assert_eq!(
        settled(&fake, rules::EFS_ENCRYPTED).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
    let evaluation = evaluated(&fake, rules::EFS_ENCRYPTED).await;
    let us = region_fact(&evaluation, US);
    assert!(
        us.contains("file system fs-0fedcba9876543210 (legacy-exports) is not encrypted"),
        "{us}"
    );
    assert!(!us.contains(UPLOADS), "{us}");
    assert_eq!(
        region_fact(&evaluation, EU),
        "1 file system read; each is encrypted at rest."
    );
    assert!(evaluation.unread.is_empty());
}

/// A file system EFS said nothing about is a gap that names the call and the file system, and
/// a failure next to it stands; alone, it leaves the test unproven, never passed.
#[tokio::test]
async fn a_file_system_efs_said_nothing_about_is_a_gap_never_a_pass() {
    let mut fake = healthy();
    fake.file_systems.insert(
        (US.to_owned(), None),
        page(vec![
            file_system(PLAIN_FILE_SYSTEM, None, Some(false)),
            file_system(UPLOADS, None, None),
        ]),
    );
    assert_eq!(
        settled(&fake, rules::EFS_ENCRYPTED).await,
        (
            Outcome::Failed,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
    let evaluation = evaluated(&fake, rules::EFS_ENCRYPTED).await;
    let us = region_fact(&evaluation, US);
    assert!(
        us.contains(
            "EFS DescribeFileSystems did not say whether the file system fs-0123456789abcdef0 is encrypted at rest."
        ),
        "{us}"
    );
    assert!(us.contains("fs-0fedcba9876543210 is not encrypted"), "{us}");
    assert_eq!(evaluation.unread, vec![US.to_owned()]);

    fake.file_systems.insert(
        (US.to_owned(), None),
        page(vec![file_system(UPLOADS, None, None)]),
    );
    assert_eq!(
        settled(&fake, rules::EFS_ENCRYPTED).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
}

/// A Region with no file system passes and says so.
#[tokio::test]
async fn a_region_without_file_systems_passes() {
    let mut fake = healthy();
    fake.file_systems
        .insert((EU.to_owned(), None), page(Vec::new()));
    assert_eq!(
        settled(&fake, rules::EFS_ENCRYPTED).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
    let evaluation = evaluated(&fake, rules::EFS_ENCRYPTED).await;
    assert_eq!(region_fact(&evaluation, EU), "No file system.");
}

/// ElastiCache's storage encryption type settles a replication group before the older flag:
/// `none` fails on any page, and an encryption type passes even next to a flag that reads
/// false.
#[tokio::test]
async fn a_replication_group_is_judged_by_its_storage_encryption_type_first() {
    let mut fake = healthy();
    fake.replication_groups.insert(
        (US.to_owned(), None),
        Ok(Page {
            items: vec![replication_group(SESSIONS, Some("sse-kms"), Some(false))],
            next: Some("page-2".to_owned()),
        }),
    );
    fake.replication_groups.insert(
        (US.to_owned(), Some("page-2".to_owned())),
        page(vec![replication_group(
            PLAIN_CACHE,
            Some("none"),
            Some(true),
        )]),
    );
    assert_eq!(
        settled(&fake, rules::ELASTICACHE_ENCRYPTED).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
    let evaluation = evaluated(&fake, rules::ELASTICACHE_ENCRYPTED).await;
    let us = region_fact(&evaluation, US);
    assert!(
        us.contains("replication group legacy-cache (valkey) is not encrypted at rest"),
        "{us}"
    );
    assert!(!us.contains(SESSIONS), "{us}");
    assert_eq!(
        region_fact(&evaluation, EU),
        "1 replication group read; each is encrypted at rest."
    );

    fake.replication_groups.insert(
        (US.to_owned(), Some("page-2".to_owned())),
        page(vec![replication_group(PLAIN_CACHE, None, Some(true))]),
    );
    assert_eq!(
        settled(&fake, rules::ELASTICACHE_ENCRYPTED).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
}

/// A replication group ElastiCache gave no encryption type for, and whose flag reads false or
/// is missing, or one with a type ElastiCache does not document, is a gap that names the call
/// and the group: it leaves the test unproven, never passed, and a failure next to it stands.
#[tokio::test]
async fn a_replication_group_without_a_settled_encryption_state_is_a_gap_never_a_pass() {
    let mut fake = healthy();
    for (group, why) in [
        (
            replication_group(SESSIONS, None, Some(false)),
            "AtRestEncryptionEnabled false and no StorageEncryptionType",
        ),
        (
            replication_group(SESSIONS, None, None),
            "no encryption state",
        ),
        (
            replication_group(SESSIONS, Some("sse-other"), Some(true)),
            "does not document: sse-other",
        ),
    ] {
        fake.replication_groups
            .insert((US.to_owned(), None), page(vec![group]));
        assert_eq!(
            settled(&fake, rules::ELASTICACHE_ENCRYPTED).await,
            (
                Outcome::InsufficientEvidence,
                CoverageState::Partial,
                vec![CoverageReason::SourceUnavailable]
            ),
            "{why}"
        );
        let evaluation = evaluated(&fake, rules::ELASTICACHE_ENCRYPTED).await;
        let us = region_fact(&evaluation, US);
        assert!(
            us.contains(
                "ElastiCache DescribeReplicationGroups did not say whether the replication group sessions (valkey) is encrypted at rest"
            ),
            "{us}"
        );
        assert!(us.contains(why), "{us}");
        assert_eq!(evaluation.unread, vec![US.to_owned()]);
    }

    fake.replication_groups.insert(
        (US.to_owned(), None),
        page(vec![
            replication_group(SESSIONS, None, None),
            replication_group(PLAIN_CACHE, Some("none"), None),
        ]),
    );
    assert_eq!(
        settled(&fake, rules::ELASTICACHE_ENCRYPTED).await,
        (
            Outcome::Failed,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
}

/// A domain whose encryption at rest is off fails and is named with its engine, next to a
/// domain that is encrypted; a Region whose domains are all encrypted says how many it read.
#[tokio::test]
async fn an_unencrypted_domain_fails_and_names_it_with_its_engine() {
    let mut fake = healthy();
    fake.domains.insert(
        US.to_owned(),
        Ok(vec![
            domain(SEARCH, "OpenSearch"),
            domain(PLAIN_DOMAIN, "Elasticsearch"),
        ]),
    );
    fake.domain_encryption
        .insert((US.to_owned(), SEARCH.to_owned()), Ok(Some(true)));
    fake.domain_encryption
        .insert((US.to_owned(), PLAIN_DOMAIN.to_owned()), Ok(Some(false)));
    assert_eq!(
        settled(&fake, rules::OPENSEARCH_ENCRYPTED).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
    let evaluation = evaluated(&fake, rules::OPENSEARCH_ENCRYPTED).await;
    let us = region_fact(&evaluation, US);
    assert!(
        us.contains("domain legacy-logs (Elasticsearch) is not encrypted at rest"),
        "{us}"
    );
    assert!(!us.contains("domain search"), "{us}");
    assert_eq!(
        region_fact(&evaluation, EU),
        "1 domain read; each is encrypted at rest."
    );

    fake.domains.insert(EU.to_owned(), Ok(Vec::new()));
    let evaluation = evaluated(&fake, rules::OPENSEARCH_ENCRYPTED).await;
    assert_eq!(region_fact(&evaluation, EU), "No domain.");
}

/// A domain DescribeDomain did not answer for, or answered without the flag, is a gap that
/// names the call and the domain: alone it leaves the test unproven, never passed, and a
/// failure next to it stands.
#[tokio::test]
async fn a_domain_describe_domain_did_not_settle_is_a_gap_never_a_pass() {
    let mut fake = healthy();
    for (answer, says) in [
        (
            Ok(None),
            "OpenSearch DescribeDomain did not say whether the domain search (OpenSearch) is encrypted at rest.",
        ),
        (
            Err(CallError::Denied),
            "OpenSearch DescribeDomain for domain search (OpenSearch)",
        ),
    ] {
        let reason = match answer {
            Err(CallError::Denied) => CoverageReason::MissingPermission,
            _ => CoverageReason::SourceUnavailable,
        };
        fake.domain_encryption
            .insert((US.to_owned(), SEARCH.to_owned()), answer);
        assert_eq!(
            settled(&fake, rules::OPENSEARCH_ENCRYPTED).await,
            (
                Outcome::InsufficientEvidence,
                CoverageState::Partial,
                vec![reason]
            ),
            "{says}"
        );
        let evaluation = evaluated(&fake, rules::OPENSEARCH_ENCRYPTED).await;
        let us = region_fact(&evaluation, US);
        assert!(us.contains(says), "{us}");
        assert_eq!(evaluation.unread, vec![US.to_owned()]);
    }

    fake.domains.insert(
        US.to_owned(),
        Ok(vec![
            domain(SEARCH, "OpenSearch"),
            domain(PLAIN_DOMAIN, "Elasticsearch"),
        ]),
    );
    fake.domain_encryption
        .insert((US.to_owned(), PLAIN_DOMAIN.to_owned()), Ok(Some(false)));
    assert_eq!(
        settled(&fake, rules::OPENSEARCH_ENCRYPTED).await,
        (
            Outcome::Failed,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );
    let evaluation = evaluated(&fake, rules::OPENSEARCH_ENCRYPTED).await;
    let us = region_fact(&evaluation, US);
    assert!(
        us.contains("The domain legacy-logs (Elasticsearch) is not encrypted at rest."),
        "{us}"
    );
    assert!(
        us.contains("OpenSearch DescribeDomain for domain search (OpenSearch) was denied."),
        "{us}"
    );
    assert_eq!(evaluation.unread, vec![US.to_owned()]);
}

/// A Redshift cluster that is not encrypted fails and is named, on the second page of its
/// listing too; one Redshift said nothing about is a gap that names the call and the cluster,
/// never a pass.
#[tokio::test]
async fn an_unencrypted_redshift_cluster_fails_and_an_unreported_one_is_a_gap() {
    let mut fake = healthy();
    fake.redshift_clusters.insert(
        (US.to_owned(), None),
        Ok(Page {
            items: vec![redshift_cluster(WAREHOUSE, Some(true))],
            next: Some("marker-2".to_owned()),
        }),
    );
    fake.redshift_clusters.insert(
        (US.to_owned(), Some("marker-2".to_owned())),
        page(vec![redshift_cluster(PLAIN_WAREHOUSE, Some(false))]),
    );
    assert_eq!(
        settled(&fake, rules::REDSHIFT_ENCRYPTED).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
    let evaluation = evaluated(&fake, rules::REDSHIFT_ENCRYPTED).await;
    let us = region_fact(&evaluation, US);
    assert!(
        us.contains("cluster staging-warehouse is not encrypted at rest"),
        "{us}"
    );
    assert!(!us.contains("cluster warehouse "), "{us}");
    assert_eq!(
        region_fact(&evaluation, EU),
        "1 cluster read; each is encrypted at rest."
    );

    fake.redshift_clusters.insert(
        (US.to_owned(), Some("marker-2".to_owned())),
        page(vec![redshift_cluster(PLAIN_WAREHOUSE, None)]),
    );
    assert_eq!(
        settled(&fake, rules::REDSHIFT_ENCRYPTED).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
    let evaluation = evaluated(&fake, rules::REDSHIFT_ENCRYPTED).await;
    let us = region_fact(&evaluation, US);
    assert!(
        us.contains(
            "Redshift DescribeClusters did not say whether the cluster staging-warehouse is encrypted at rest."
        ),
        "{us}"
    );
    assert_eq!(evaluation.unread, vec![US.to_owned()]);

    // A cluster that fails next to one Redshift said nothing about, in the same Region: the
    // failure stands and the gap stays.
    fake.redshift_clusters.insert(
        (US.to_owned(), None),
        Ok(Page {
            items: vec![redshift_cluster(WAREHOUSE, None)],
            next: Some("marker-2".to_owned()),
        }),
    );
    fake.redshift_clusters.insert(
        (US.to_owned(), Some("marker-2".to_owned())),
        page(vec![redshift_cluster(PLAIN_WAREHOUSE, Some(false))]),
    );
    assert_eq!(
        settled(&fake, rules::REDSHIFT_ENCRYPTED).await,
        (
            Outcome::Failed,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
    let evaluation = evaluated(&fake, rules::REDSHIFT_ENCRYPTED).await;
    let us = region_fact(&evaluation, US);
    assert!(
        us.contains("The cluster staging-warehouse is not encrypted at rest."),
        "{us}"
    );
    assert!(
        us.contains(
            "Redshift DescribeClusters did not say whether the cluster warehouse is encrypted at rest."
        ),
        "{us}"
    );
    assert_eq!(evaluation.unread, vec![US.to_owned()]);
}

/// Each DAX setting is judged on its own: a documented SSE state other than ENABLED fails,
/// an endpoint without TLS fails, and both are named; a cluster with both settings on passes,
/// on any page.
#[tokio::test]
async fn a_dax_cluster_fails_on_either_setting_and_names_it() {
    let mut fake = healthy();
    for (at_rest, endpoint, says) in [
        (
            "DISABLED",
            "TLS",
            "The DAX cluster orders-cache is not encrypted at rest: its SSEDescription status is DISABLED.",
        ),
        (
            "ENABLING",
            "TLS",
            "The DAX cluster orders-cache is not encrypted at rest: its SSEDescription status is ENABLING.",
        ),
        (
            "DISABLING",
            "TLS",
            "The DAX cluster orders-cache is not encrypted at rest: its SSEDescription status is DISABLING.",
        ),
        (
            "ENABLED",
            "NONE",
            "The DAX cluster orders-cache endpoint does not use TLS: its ClusterEndpointEncryptionType is NONE.",
        ),
    ] {
        fake.dax_clusters.insert(
            (US.to_owned(), None),
            Ok(Page {
                items: Vec::new(),
                next: Some("token-2".to_owned()),
            }),
        );
        fake.dax_clusters.insert(
            (US.to_owned(), Some("token-2".to_owned())),
            page(vec![dax_cluster(Some(at_rest), Some(endpoint))]),
        );
        assert_eq!(
            settled(&fake, rules::DAX_ENCRYPTED).await,
            (Outcome::Failed, CoverageState::Complete, Vec::new()),
            "{says}"
        );
        let evaluation = evaluated(&fake, rules::DAX_ENCRYPTED).await;
        let us = region_fact(&evaluation, US);
        assert!(us.contains(says), "{us}");
    }

    // A cluster that fails both settings is named for each.
    fake.dax_clusters.insert(
        (US.to_owned(), Some("token-2".to_owned())),
        page(vec![dax_cluster(Some("DISABLED"), Some("NONE"))]),
    );
    assert_eq!(
        settled(&fake, rules::DAX_ENCRYPTED).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
    let evaluation = evaluated(&fake, rules::DAX_ENCRYPTED).await;
    let us = region_fact(&evaluation, US);
    assert!(
        us.contains(
            "The DAX cluster orders-cache is not encrypted at rest: its SSEDescription status is DISABLED."
        ),
        "{us}"
    );
    assert!(
        us.contains(
            "The DAX cluster orders-cache endpoint does not use TLS: its ClusterEndpointEncryptionType is NONE."
        ),
        "{us}"
    );

    fake.dax_clusters.insert(
        (US.to_owned(), Some("token-2".to_owned())),
        page(vec![dax_cluster(Some("ENABLED"), Some("TLS"))]),
    );
    assert_eq!(
        settled(&fake, rules::DAX_ENCRYPTED).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
    let evaluation = evaluated(&fake, rules::DAX_ENCRYPTED).await;
    assert_eq!(
        region_fact(&evaluation, US),
        "1 DAX cluster read; each is encrypted at rest and its endpoint uses TLS."
    );

    // A Region without a DAX cluster passes and says so.
    fake.dax_clusters
        .insert((EU.to_owned(), None), page(Vec::new()));
    assert_eq!(
        settled(&fake, rules::DAX_ENCRYPTED).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
    let evaluation = evaluated(&fake, rules::DAX_ENCRYPTED).await;
    assert_eq!(region_fact(&evaluation, EU), "No DAX cluster.");
}

/// A DAX setting that is missing, or holds a value DAX does not document, is a gap that names
/// the cluster and the field, never a pass; a failure on the other setting still stands.
#[tokio::test]
async fn a_dax_setting_dax_did_not_settle_is_a_gap_never_a_pass() {
    let mut fake = healthy();
    for (cluster, says) in [
        (
            dax_cluster(None, Some("TLS")),
            "DAX DescribeClusters did not say whether the DAX cluster orders-cache is encrypted at rest.",
        ),
        (
            dax_cluster(Some("ENABLED"), None),
            "DAX DescribeClusters did not say whether the DAX cluster orders-cache endpoint uses TLS.",
        ),
        (
            dax_cluster(Some("ARCHIVED"), Some("TLS")),
            "an SSEDescription status DAX does not document for the DAX cluster orders-cache: ARCHIVED.",
        ),
        (
            dax_cluster(Some("ENABLED"), Some("MTLS")),
            "an endpoint encryption type DAX does not document for the DAX cluster orders-cache: MTLS.",
        ),
    ] {
        fake.dax_clusters
            .insert((US.to_owned(), None), page(vec![cluster]));
        assert_eq!(
            settled(&fake, rules::DAX_ENCRYPTED).await,
            (
                Outcome::InsufficientEvidence,
                CoverageState::Partial,
                vec![CoverageReason::SourceUnavailable]
            ),
            "{says}"
        );
        let evaluation = evaluated(&fake, rules::DAX_ENCRYPTED).await;
        let us = region_fact(&evaluation, US);
        assert!(us.contains(says), "{us}");
        assert_eq!(evaluation.unread, vec![US.to_owned()]);
    }
    fake.dax_clusters.insert(
        (US.to_owned(), None),
        page(vec![dax_cluster(None, Some("NONE"))]),
    );
    assert_eq!(
        settled(&fake, rules::DAX_ENCRYPTED).await,
        (
            Outcome::Failed,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
    let evaluation = evaluated(&fake, rules::DAX_ENCRYPTED).await;
    let us = region_fact(&evaluation, US);
    assert!(
        us.contains(
            "The DAX cluster orders-cache endpoint does not use TLS: its ClusterEndpointEncryptionType is NONE."
        ),
        "{us}"
    );
    assert!(
        us.contains(
            "DAX DescribeClusters did not say whether the DAX cluster orders-cache is encrypted at rest."
        ),
        "{us}"
    );
    assert_eq!(evaluation.unread, vec![US.to_owned()]);
}

/// Every vault is read to its last page: a recovery point that is not encrypted fails and is
/// named by its ID, resource type and vault, in the second vault and on a second page too; a
/// Region whose recovery points are all encrypted says how many it read in how many vaults.
#[tokio::test]
async fn an_unencrypted_recovery_point_fails_and_names_it_and_its_vault() {
    let mut fake = healthy();
    fake.backup_vaults.insert(
        (US.to_owned(), None),
        Ok(Page {
            items: vec![VAULT.to_owned()],
            next: Some("token-2".to_owned()),
        }),
    );
    fake.backup_vaults.insert(
        (US.to_owned(), Some("token-2".to_owned())),
        page(vec![SECOND_VAULT.to_owned()]),
    );
    fake.recovery_points.insert(
        (US.to_owned(), SECOND_VAULT.to_owned(), None),
        Ok(Page {
            items: vec![recovery_point("snap-0123456789abcdef1", true)],
            next: Some("token-3".to_owned()),
        }),
    );
    fake.recovery_points.insert(
        (
            US.to_owned(),
            SECOND_VAULT.to_owned(),
            Some("token-3".to_owned()),
        ),
        page(vec![recovery_point("snap-0fedcba9876543210", false)]),
    );
    assert_eq!(
        settled(&fake, rules::RECOVERY_POINTS_ENCRYPTED).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
    let evaluation = evaluated(&fake, rules::RECOVERY_POINTS_ENCRYPTED).await;
    let us = region_fact(&evaluation, US);
    assert!(
        us.contains(
            "The recovery point snap-0fedcba9876543210 (EBS) in vault compliance-vault is not encrypted."
        ),
        "{us}"
    );
    assert!(!us.contains("snap-0123456789abcdef"), "{us}");
    assert_eq!(
        region_fact(&evaluation, EU),
        "1 recovery point in 1 backup vault read; each is encrypted."
    );

    fake.recovery_points
        .insert((EU.to_owned(), VAULT.to_owned(), None), page(Vec::new()));
    let evaluation = evaluated(&fake, rules::RECOVERY_POINTS_ENCRYPTED).await;
    assert_eq!(
        region_fact(&evaluation, EU),
        "No recovery point in 1 backup vault."
    );
    fake.backup_vaults
        .insert((EU.to_owned(), None), page(Vec::new()));
    let evaluation = evaluated(&fake, rules::RECOVERY_POINTS_ENCRYPTED).await;
    assert_eq!(region_fact(&evaluation, EU), "No backup vault.");
}

/// A vault whose recovery points could not be read is a gap that names the call and the
/// vault: alone it leaves the test unproven, never passed, and a failure in another vault
/// still stands.
#[tokio::test]
async fn a_vault_whose_recovery_points_were_not_read_is_a_gap_never_a_pass() {
    let mut fake = healthy();
    fake.backup_vaults.insert(
        (US.to_owned(), None),
        page(vec![VAULT.to_owned(), SECOND_VAULT.to_owned()]),
    );
    fake.recovery_points.insert(
        (US.to_owned(), SECOND_VAULT.to_owned(), None),
        Err(CallError::Throttled),
    );
    assert_eq!(
        settled(&fake, rules::RECOVERY_POINTS_ENCRYPTED).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::RateLimit]
        )
    );
    let evaluation = evaluated(&fake, rules::RECOVERY_POINTS_ENCRYPTED).await;
    let us = region_fact(&evaluation, US);
    assert!(
        us.contains("Backup ListRecoveryPointsByBackupVault for vault compliance-vault"),
        "{us}"
    );
    assert_eq!(evaluation.unread, vec![US.to_owned()]);

    fake.recovery_points.insert(
        (US.to_owned(), VAULT.to_owned(), None),
        page(vec![recovery_point("snap-0fedcba9876543210", false)]),
    );
    assert_eq!(
        settled(&fake, rules::RECOVERY_POINTS_ENCRYPTED).await,
        (
            Outcome::Failed,
            CoverageState::Partial,
            vec![CoverageReason::RateLimit]
        )
    );
    let evaluation = evaluated(&fake, rules::RECOVERY_POINTS_ENCRYPTED).await;
    let us = region_fact(&evaluation, US);
    assert!(
        us.contains(
            "The recovery point snap-0fedcba9876543210 (EBS) in vault Default is not encrypted."
        ),
        "{us}"
    );
    assert!(
        us.contains(
            "Backup ListRecoveryPointsByBackupVault for vault compliance-vault was rate limited."
        ),
        "{us}"
    );
    assert_eq!(evaluation.unread, vec![US.to_owned()]);
}

/// A publicly accessible cluster fails and is named; one Redshift did not say about is a gap,
/// never a pass; a Region whose clusters are all private says how many it read.
#[tokio::test]
async fn a_publicly_accessible_redshift_cluster_fails_and_an_unreported_one_is_a_gap() {
    let mut fake = healthy();
    fake.redshift_clusters.insert(
        (US.to_owned(), None),
        page(vec![
            redshift_cluster(WAREHOUSE, Some(true)),
            RedshiftCluster {
                public: Some(true),
                ..redshift_cluster(PLAIN_WAREHOUSE, Some(true))
            },
        ]),
    );
    assert_eq!(
        settled(&fake, rules::REDSHIFT_NOT_PUBLIC).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
    let evaluation = evaluated(&fake, rules::REDSHIFT_NOT_PUBLIC).await;
    let us = region_fact(&evaluation, US);
    assert!(
        us.contains("The cluster staging-warehouse is publicly accessible."),
        "{us}"
    );
    assert!(!us.contains("cluster warehouse "), "{us}");
    assert_eq!(
        region_fact(&evaluation, EU),
        "1 cluster read; none is publicly accessible."
    );

    fake.redshift_clusters.insert(
        (US.to_owned(), None),
        page(vec![RedshiftCluster {
            public: None,
            ..redshift_cluster(WAREHOUSE, Some(true))
        }]),
    );
    assert_eq!(
        settled(&fake, rules::REDSHIFT_NOT_PUBLIC).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
    let evaluation = evaluated(&fake, rules::REDSHIFT_NOT_PUBLIC).await;
    assert!(
        region_fact(&evaluation, US).contains(
            "Redshift DescribeClusters did not say whether the cluster warehouse is publicly accessible."
        )
    );
    assert_eq!(evaluation.unread, vec![US.to_owned()]);

    // A public cluster next to one Redshift said nothing about, in the same Region: the
    // failure stands and the gap stays.
    fake.redshift_clusters.insert(
        (US.to_owned(), None),
        page(vec![
            RedshiftCluster {
                public: None,
                ..redshift_cluster(WAREHOUSE, Some(true))
            },
            RedshiftCluster {
                public: Some(true),
                ..redshift_cluster(PLAIN_WAREHOUSE, Some(true))
            },
        ]),
    );
    assert_eq!(
        settled(&fake, rules::REDSHIFT_NOT_PUBLIC).await,
        (
            Outcome::Failed,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
    let evaluation = evaluated(&fake, rules::REDSHIFT_NOT_PUBLIC).await;
    let us = region_fact(&evaluation, US);
    assert!(
        us.contains("The cluster staging-warehouse is publicly accessible."),
        "{us}"
    );
    assert!(
        us.contains(
            "Redshift DescribeClusters did not say whether the cluster warehouse is publicly accessible."
        ),
        "{us}"
    );
    assert_eq!(evaluation.unread, vec![US.to_owned()]);
}

/// An inbound rule from the whole internet on a cluster's security group fails when it admits
/// TCP and covers the cluster port, by its own range, by having none, or by allowing every
/// protocol; a rule that opens another port, only UDP, or only a private range, does not.
#[tokio::test]
async fn a_rule_that_opens_the_cluster_port_to_the_internet_fails_and_names_the_group() {
    for (rule, fails) in [
        (warehouse_rule("tcp", Some((5000, 6000)), "0.0.0.0/0"), true),
        (warehouse_rule("tcp", None, "0.0.0.0/0"), true),
        (warehouse_rule("-1", Some((-1, -1)), "0.0.0.0/0"), true),
        (
            SecurityGroupRule {
                cidr_ipv4: None,
                cidr_ipv6: Some("::/0".to_owned()),
                ..warehouse_rule("6", Some((REDSHIFT_PORT, REDSHIFT_PORT)), "")
            },
            true,
        ),
        (
            warehouse_rule("tcp", Some((5432, 5432)), "0.0.0.0/0"),
            false,
        ),
        // Clients reach a cluster over TCP: a UDP rule does not open its port.
        (
            warehouse_rule("udp", Some((1024, 65535)), "0.0.0.0/0"),
            false,
        ),
        (
            warehouse_rule("17", Some((REDSHIFT_PORT, REDSHIFT_PORT)), "0.0.0.0/0"),
            false,
        ),
        (
            warehouse_rule("tcp", Some((REDSHIFT_PORT, REDSHIFT_PORT)), "10.0.0.0/8"),
            false,
        ),
        (
            SecurityGroupRule {
                group_id: "sg-0bbbbbbbbbbbbbbb2".to_owned(),
                ..warehouse_rule("tcp", Some((REDSHIFT_PORT, REDSHIFT_PORT)), "0.0.0.0/0")
            },
            false,
        ),
    ] {
        let mut fake = healthy();
        add_rule(&mut fake, US, rule.clone());
        let expected = if fails {
            Outcome::Failed
        } else {
            Outcome::Passed
        };
        assert_eq!(
            settled(&fake, rules::REDSHIFT_PORT_NOT_OPEN).await,
            (expected, CoverageState::Complete, Vec::new()),
            "{rule:?}"
        );
        let evaluation = evaluated(&fake, rules::REDSHIFT_PORT_NOT_OPEN).await;
        let us = region_fact(&evaluation, US);
        if fails {
            assert!(
                us.contains(
                    "The cluster warehouse accepts its port 5439 from the whole internet through security group sg-0aaaaaaaaaaaaaaa1: rule sgr-0warehouse00000001 allows"
                ),
                "{us}"
            );
        } else {
            assert_eq!(
                us,
                "1 cluster read; no security group of one allows its port from the whole internet."
            );
        }
    }
}

/// A cluster without its port or security group, with a security group Redshift listed
/// without its ID, or in a Region whose security group rules could not be read, is a gap that
/// names it, never a pass; the other Redshift tests still judge the cluster, and a cluster
/// whose port is open next to the gap still fails.
#[tokio::test]
async fn a_cluster_port_the_test_cannot_check_is_a_gap_never_a_pass() {
    for (cluster, rules_denied, reason, says) in [
        (
            RedshiftCluster {
                port: None,
                ..redshift_cluster(WAREHOUSE, Some(true))
            },
            false,
            CoverageReason::SourceUnavailable,
            "Redshift DescribeClusters did not give the port of the cluster warehouse.",
        ),
        (
            RedshiftCluster {
                security_groups: Some(Vec::new()),
                ..redshift_cluster(WAREHOUSE, Some(true))
            },
            false,
            CoverageReason::SourceUnavailable,
            "Redshift DescribeClusters named no VPC security group of the cluster warehouse.",
        ),
        (
            RedshiftCluster {
                security_groups: None,
                ..redshift_cluster(WAREHOUSE, Some(true))
            },
            false,
            CoverageReason::SourceUnavailable,
            "Redshift DescribeClusters listed a VPC security group of the cluster warehouse without its ID.",
        ),
        (
            redshift_cluster(WAREHOUSE, Some(true)),
            true,
            CoverageReason::MissingPermission,
            "EC2 DescribeSecurityGroupRules for cluster warehouse was denied.",
        ),
    ] {
        let mut fake = healthy();
        fake.redshift_clusters
            .insert((US.to_owned(), None), page(vec![cluster.clone()]));
        if rules_denied {
            fake.group_rules
                .insert((US.to_owned(), None), Err(CallError::Denied));
        }
        assert_eq!(
            settled(&fake, rules::REDSHIFT_PORT_NOT_OPEN).await,
            (
                Outcome::InsufficientEvidence,
                CoverageState::Partial,
                vec![reason]
            ),
            "{says}"
        );
        let evaluation = evaluated(&fake, rules::REDSHIFT_PORT_NOT_OPEN).await;
        let us = region_fact(&evaluation, US);
        assert!(us.contains(says), "{us}");
        assert_eq!(evaluation.unread, vec![US.to_owned()]);
        for other in [rules::REDSHIFT_ENCRYPTED, rules::REDSHIFT_NOT_PUBLIC] {
            assert_eq!(
                settled(&fake, other).await,
                (Outcome::Passed, CoverageState::Complete, Vec::new()),
                "{}: {says}",
                other.id
            );
        }

        // A cluster whose port is open, next to the one the test cannot check, in the same
        // Region: the failure stands and the gap stays.
        if !rules_denied {
            fake.redshift_clusters.insert(
                (US.to_owned(), None),
                page(vec![cluster, redshift_cluster(PLAIN_WAREHOUSE, Some(true))]),
            );
            add_rule(
                &mut fake,
                US,
                warehouse_rule("tcp", Some((REDSHIFT_PORT, REDSHIFT_PORT)), "0.0.0.0/0"),
            );
            assert_eq!(
                settled(&fake, rules::REDSHIFT_PORT_NOT_OPEN).await,
                (Outcome::Failed, CoverageState::Partial, vec![reason]),
                "{says}"
            );
            let evaluation = evaluated(&fake, rules::REDSHIFT_PORT_NOT_OPEN).await;
            let us = region_fact(&evaluation, US);
            assert!(
                us.contains(
                    "The cluster staging-warehouse accepts its port 5439 from the whole internet through security group sg-0aaaaaaaaaaaaaaa1: rule sgr-0warehouse00000001 allows tcp port 5439 from 0.0.0.0/0."
                ),
                "{us}"
            );
            assert!(us.contains(says), "{us}");
            assert_eq!(evaluation.unread, vec![US.to_owned()]);
        }
    }
}

/// A publicly accessible workgroup fails and is named, on the second page of its listing too;
/// one the service did not say about is a gap, never a pass.
#[tokio::test]
async fn a_publicly_accessible_workgroup_fails_and_an_unreported_one_is_a_gap() {
    let mut fake = healthy();
    fake.workgroups.insert(
        (US.to_owned(), None),
        Ok(Page {
            items: vec![workgroup("analytics", Some(false))],
            next: Some("token-2".to_owned()),
        }),
    );
    fake.workgroups.insert(
        (US.to_owned(), Some("token-2".to_owned())),
        page(vec![workgroup("public-analytics", Some(true))]),
    );
    assert_eq!(
        settled(&fake, rules::REDSHIFT_SERVERLESS_NOT_PUBLIC).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
    let evaluation = evaluated(&fake, rules::REDSHIFT_SERVERLESS_NOT_PUBLIC).await;
    let us = region_fact(&evaluation, US);
    assert!(
        us.contains("The workgroup public-analytics is publicly accessible."),
        "{us}"
    );
    assert!(!us.contains("workgroup analytics "), "{us}");
    assert_eq!(
        region_fact(&evaluation, EU),
        "1 workgroup read; none is publicly accessible."
    );

    fake.workgroups.insert(
        (US.to_owned(), Some("token-2".to_owned())),
        page(vec![workgroup("reports", None)]),
    );
    assert_eq!(
        settled(&fake, rules::REDSHIFT_SERVERLESS_NOT_PUBLIC).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
    let evaluation = evaluated(&fake, rules::REDSHIFT_SERVERLESS_NOT_PUBLIC).await;
    assert!(
        region_fact(&evaluation, US).contains(
            "Redshift Serverless ListWorkgroups did not say whether the workgroup reports is publicly accessible."
        )
    );
    assert_eq!(evaluation.unread, vec![US.to_owned()]);

    // A public workgroup next to one the service said nothing about, in the same Region: the
    // failure stands and the gap stays.
    fake.workgroups.insert(
        (US.to_owned(), Some("token-2".to_owned())),
        page(vec![
            workgroup("public-analytics", Some(true)),
            workgroup("reports", None),
        ]),
    );
    assert_eq!(
        settled(&fake, rules::REDSHIFT_SERVERLESS_NOT_PUBLIC).await,
        (
            Outcome::Failed,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
    let evaluation = evaluated(&fake, rules::REDSHIFT_SERVERLESS_NOT_PUBLIC).await;
    let us = region_fact(&evaluation, US);
    assert!(
        us.contains("The workgroup public-analytics is publicly accessible."),
        "{us}"
    );
    assert!(
        us.contains(
            "Redshift Serverless ListWorkgroups did not say whether the workgroup reports is publicly accessible."
        ),
        "{us}"
    );
    assert_eq!(evaluation.unread, vec![US.to_owned()]);
    fake.workgroups
        .insert((EU.to_owned(), None), page(Vec::new()));
    let evaluation = evaluated(&fake, rules::REDSHIFT_SERVERLESS_NOT_PUBLIC).await;
    assert_eq!(region_fact(&evaluation, EU), "No workgroup.");
}

/// A listing that was refused leaves its Region unread and names the call, for every data at
/// rest and Redshift exposure test; it is never a pass.
#[tokio::test]
async fn every_new_test_names_the_listing_it_could_not_read() {
    let mut fake = healthy();
    denied_region(&mut fake, US);
    for (rule, call) in [
        (rules::EFS_ENCRYPTED, "EFS DescribeFileSystems"),
        (
            rules::ELASTICACHE_ENCRYPTED,
            "ElastiCache DescribeReplicationGroups",
        ),
        (rules::OPENSEARCH_ENCRYPTED, "OpenSearch ListDomainNames"),
        (rules::REDSHIFT_ENCRYPTED, "Redshift DescribeClusters"),
        (rules::DAX_ENCRYPTED, "DAX DescribeClusters"),
        (rules::RECOVERY_POINTS_ENCRYPTED, "Backup ListBackupVaults"),
        (rules::REDSHIFT_NOT_PUBLIC, "Redshift DescribeClusters"),
        (rules::REDSHIFT_PORT_NOT_OPEN, "Redshift DescribeClusters"),
        (
            rules::REDSHIFT_SERVERLESS_NOT_PUBLIC,
            "Redshift Serverless ListWorkgroups",
        ),
    ] {
        assert_eq!(
            settled(&fake, rule).await,
            (
                Outcome::InsufficientEvidence,
                CoverageState::Partial,
                vec![CoverageReason::MissingPermission]
            ),
            "{}",
            rule.id
        );
        let evaluation = evaluated(&fake, rule).await;
        let us = region_fact(&evaluation, US);
        assert!(us.contains(call), "{}: {us}", rule.id);
        assert_eq!(evaluation.unread, vec![US.to_owned()], "{}", rule.id);
    }
}
