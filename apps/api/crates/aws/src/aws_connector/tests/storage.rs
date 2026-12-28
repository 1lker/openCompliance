//! The data at rest tests on hand-written provider responses.

use super::{
    CallError, CoverageReason, CoverageState, DaxCluster, Domain, EU, Fake, FileSystem, Outcome,
    RecoveryPoint, RedshiftCluster, ReplicationGroup, US, Workgroup, db_instance, db_resource,
    evaluated, healthy, kms, page, region_fact, replay_eval, rules, settled,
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

    // Automated backups of RDS: the retention RDS did not state, and an instance whose cluster is
    // not listed, are gaps. A read replica is left out, and an instance follows its cluster.
    let database = |days: Option<u32>, replica: bool, cluster: Option<&str>| {
        let mut instance = db_instance("orders", Some(false), kms());
        instance.backup_days = days;
        instance.read_replica = replica;
        instance.cluster = cluster.map(str::to_owned);
        instance
    };
    for (instance, cluster_days, expected) in [
        (database(Some(7), false, None), Some(7), Outcome::Passed),
        (database(Some(6), false, None), Some(7), Outcome::Failed),
        (database(Some(0), false, None), None, Outcome::Failed),
        (
            database(None, false, None),
            Some(7),
            Outcome::InsufficientEvidence,
        ),
        (database(Some(0), true, None), Some(7), Outcome::Passed),
        (
            database(Some(0), false, Some("billing")),
            Some(7),
            Outcome::Passed,
        ),
        (
            database(Some(7), false, Some("billing")),
            Some(1),
            Outcome::Failed,
        ),
        (
            database(Some(7), false, Some("elsewhere")),
            Some(7),
            Outcome::InsufficientEvidence,
        ),
    ] {
        let mut fake = healthy();
        let label = format!("{instance:?}, cluster {cluster_days:?}");
        let mut cluster = db_resource("billing", "aurora-postgresql", kms());
        cluster.backup_days = cluster_days;
        fake.db_instances
            .insert((US.to_owned(), None), page(vec![instance]));
        fake.db_clusters
            .insert((US.to_owned(), None, None), page(vec![cluster]));
        assert_eq!(
            settled(&fake, rules::RDS_BACKUPS).await.0,
            expected,
            "{label}"
        );
        let evaluation = evaluated(&fake, rules::RDS_BACKUPS).await;
        assert_eq!(
            replay_eval(&fake, rules::RDS_BACKUPS, evaluation, fake.now_utc).unwrap(),
            expected,
            "{label}"
        );
    }
    // No database anywhere does not apply, but only when every listing answered.
    let mut fake = healthy();
    for region in [EU, US] {
        fake.db_instances
            .insert((region.to_owned(), None), page(Vec::new()));
        fake.db_clusters
            .insert((region.to_owned(), None, None), page(Vec::new()));
    }
    assert_eq!(
        settled(&fake, rules::RDS_BACKUPS).await.0,
        Outcome::NotApplicable
    );
    fake.db_clusters
        .insert((US.to_owned(), None, None), Err(CallError::Denied));
    let evaluation = evaluated(&fake, rules::RDS_BACKUPS).await;
    assert_eq!(
        settled(&fake, rules::RDS_BACKUPS).await.0,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        replay_eval(&fake, rules::RDS_BACKUPS, evaluation, fake.now_utc).unwrap(),
        Outcome::InsufficientEvidence
    );
    // Boxed: together the runs in these would overflow the stack of a test thread.
    Box::pin(super::posture::nothing_unread_passes()).await;
    Box::pin(super::posture::open_ports_are_judged_by_every_range()).await;
}
