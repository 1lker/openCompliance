//! The data at rest tests on hand-written provider responses.

use super::{
    CoverageReason, CoverageState, DaxCluster, Domain, Fake, FileSystem, Outcome, RecoveryPoint,
    RedshiftCluster, ReplicationGroup, US, Workgroup, evaluated, healthy, page, region_fact, rules,
    settled,
};

const UPLOADS: &str = "fs-0123456789abcdef0";
const SESSIONS: &str = "sessions";
const PLAIN_CACHE: &str = "legacy-cache";
const SEARCH: &str = "search";
const WAREHOUSE: &str = "warehouse";
pub(super) const REDSHIFT_PORT: i32 = 5439;
pub(super) const WAREHOUSE_GROUP: &str = "sg-0aaaaaaaaaaaaaaa1";
const ACCELERATOR: &str = "orders-cache";
const VAULT: &str = "Default";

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

    // A failure alone names its group, which an exception can accept one by one.
    fake.replication_groups.insert(
        (US.to_owned(), None),
        page(vec![replication_group(PLAIN_CACHE, Some("none"), None)]),
    );
    let evaluation = evaluated(&fake, rules::ELASTICACHE_ENCRYPTED).await;
    assert_eq!(evaluation.outcome, Outcome::Failed);
    let named = evaluation
        .failing_resources
        .expect("the failing group is named");
    assert_eq!(named.len(), 1);
    assert!(named[0].id.contains(PLAIN_CACHE), "{named:?}");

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

    // A running EMR cluster has a primary node: a listing that names none is a gap too.
    let mut fake = healthy();
    for (key, answer) in &mut fake.emr_primary_instances {
        if key.0 == US {
            *answer = page(Vec::new());
        }
    }
    assert_eq!(
        settled(&fake, rules::EMR_PRIMARY_NODE_NO_PUBLIC_IP).await.0,
        Outcome::InsufficientEvidence
    );
}
