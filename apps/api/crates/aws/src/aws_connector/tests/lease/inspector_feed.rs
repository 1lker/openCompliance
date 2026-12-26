//! What Amazon Inspector reports enters the vulnerability register, and what closes it there.

use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::Ordering},
};

use chrono::Utc;
use open_compliance_connectors::vulnerability_feed_setting::{self, FeedReadState, FeedSource};
use sqlx::PgPool;

use super::{collected_from, healthy};
use crate::aws_connector::{
    Config, Trigger,
    inspector_feed::InspectorFeed,
    source::{
        CallError, Ec2Instance, InspectorCoveredResource, InspectorFinding, InspectorReport,
        MetadataService,
    },
    store_run,
    tests::{EU, Fake, fixtures::ec2_instance, page},
};

const SERVER: &str = "i-0feed000000000001";
const OTHER_SERVER: &str = "i-0feed000000000002";
const IMAGE: &str = "repo/worker:v3";

fn finding(id: &str, kind: &str, resource: &str) -> InspectorFinding {
    InspectorFinding {
        id: id.to_owned(),
        status: Some("ACTIVE".to_owned()),
        finding_type: Some("PACKAGE_VULNERABILITY".to_owned()),
        severity: Some("HIGH".to_owned()),
        exploit_available: None,
        fix_available: Some("NO".to_owned()),
        first_observed_at: Some(Utc::now()),
        vendor_created_at: None,
        vendor_severity: None,
        vulnerability_id: Some("CVE-2026-0002".to_owned()),
        resource_type: Some(kind.to_owned()),
        resource_id: Some(resource.to_owned()),
        report: InspectorReport::default(),
    }
}

fn coverage(kind: &str, resource: &str, status: &str, reason: &str) -> InspectorCoveredResource {
    InspectorCoveredResource {
        account: None,
        resource_id: resource.to_owned(),
        resource_type: Some(kind.to_owned()),
        scan_type: Some("PACKAGE".to_owned()),
        status_code: Some(status.to_owned()),
        status_reason: Some(reason.to_owned()),
        last_scanned_at: Some(Utc::now()),
    }
}

/// A finding enters only while the feed is on. It is closed when Inspector scanned its resource and
/// no longer reports it, and never because a read broke off, a finding changed pages meanwhile, a
/// rating is missing, a rule suppressed it, the scanning of its resource stopped, or Inspector was
/// turned off and on and has not scanned yet. One that stays open although it is no longer listed
/// says so.
pub(super) async fn only_a_scanned_absence_closes(pool: &PgPool, config: &Config, workspace: &str) {
    const EC2: &str = "AWS_EC2_INSTANCE";
    const ECR: &str = "AWS_ECR_CONTAINER_IMAGE";
    let key = || (EU.to_owned(), None);
    let statuses = async || -> BTreeMap<String, (String, bool)> {
        sqlx::query_as::<_, (String, String, bool)>(
            "SELECT external_key, status, upstream_ignored FROM vulnerabilities
             WHERE workspace_id = $1 AND scanner_name = 'Amazon Inspector'",
        )
        .bind(workspace)
        .fetch_all(pool)
        .await
        .unwrap()
        .into_iter()
        .map(|(key, status, ignored)| {
            let id = key.rsplit(':').next().unwrap().to_owned();
            (id, (status, ignored))
        })
        .collect()
    };
    let run = async |fake: &Fake| {
        let mut fake = fake.clone();
        fake.inspector_feed = Arc::new(InspectorFeed::new(true));
        let collected = collected_from(config, &fake, Utc::now()).await;
        let mut tx = pool.begin().await.unwrap();
        store_run(&mut tx, config, Trigger::Scheduled, None, collected)
            .await
            .unwrap();
        let feed =
            vulnerability_feed_setting::read(&mut tx, workspace, FeedSource::AmazonInspector)
                .await
                .unwrap();
        tx.commit().await.unwrap();
        (feed.read_state, feed.unrated_count)
    };
    let open = |ignored| ("open".to_owned(), ignored);
    let unlisted = async || -> Vec<String> {
        sqlx::query_scalar(
            "SELECT split_part(external_key, ':', 6) FROM vulnerabilities
             WHERE workspace_id = $1 AND source_unlisted_at IS NOT NULL ORDER BY 1",
        )
        .bind(workspace)
        .fetch_all(pool)
        .await
        .unwrap()
    };

    let mut fake = healthy();
    fake.inspector_findings.insert(
        key(),
        page(vec![
            finding("fixed-later", EC2, SERVER),
            finding("unrated-later", EC2, OTHER_SERVER),
            InspectorFinding {
                status: Some("SUPPRESSED".to_owned()),
                ..finding("suppressed", ECR, IMAGE)
            },
            InspectorFinding {
                report: InspectorReport {
                    account: Some("999900001111".to_owned()),
                    ..InspectorReport::default()
                },
                ..finding("of-another-account", EC2, SERVER)
            },
        ]),
    );
    // Turned off while the run read: nothing enters.
    assert_eq!(run(&fake).await, (None, None));
    assert!(statuses().await.is_empty());

    let mut connection = pool.acquire().await.unwrap();
    vulnerability_feed_setting::set(
        &mut connection,
        workspace,
        FeedSource::AmazonInspector,
        true,
        "priya",
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO vulnerability_policies
             (workspace_id, critical_days, high_days, medium_days, low_days,
              default_severity_scale, close_missing_on_complete_scan, updated_by_member_id)
         VALUES ($1, 7, 30, 60, 90, 'cvss_v3', true, 'priya')",
    )
    .bind(workspace)
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(run(&fake).await, (Some(FeedReadState::Complete), Some(0)));
    let mut expected = BTreeMap::from([
        // The healthy account's own, in the other Region.
        ("finding-within-sla".to_owned(), open(false)),
        ("fixed-later".to_owned(), open(false)),
        ("suppressed".to_owned(), open(true)),
        ("unrated-later".to_owned(), open(false)),
    ]);
    assert_eq!(statuses().await, expected);

    let listed = fake
        .inspector_findings
        .insert(key(), Err(CallError::Unavailable))
        .unwrap();
    assert_eq!(run(&fake).await, (Some(FeedReadState::Partial), Some(0)));
    assert_eq!(statuses().await, expected);

    // Turned off and on again: nothing found yet, and nothing scanned.
    fake.inspector_findings.insert(key(), page(Vec::new()));
    let covered = fake.inspector_coverage.clone();
    fake.inspector_coverage.insert(key(), page(Vec::new()));
    assert_eq!(run(&fake).await, (Some(FeedReadState::Complete), Some(0)));
    assert_eq!(statuses().await, expected);
    // Each record says so, for nobody else would look at a finding that only turns overdue.
    assert_eq!(
        unlisted().await,
        ["fixed-later", "suppressed", "unrated-later"]
    );
    fake.inspector_coverage.insert(
        key(),
        page(vec![
            coverage(EC2, SERVER, "ACTIVE", "PENDING_INITIAL_SCAN"),
            coverage(EC2, OTHER_SERVER, "ACTIVE", "PENDING_INITIAL_SCAN"),
        ]),
    );
    assert_eq!(run(&fake).await, (Some(FeedReadState::Complete), Some(0)));
    assert_eq!(statuses().await, expected);

    // Both servers are scanned, and the first of the two readings misses their findings.
    fake.inspector_coverage = covered;
    let covered = fake.inspector_coverage.get_mut(&key()).unwrap();
    covered.as_mut().unwrap().items.extend([
        coverage(EC2, SERVER, "ACTIVE", "SUCCESSFUL"),
        coverage(EC2, OTHER_SERVER, "ACTIVE", "SUCCESSFUL"),
        coverage(ECR, IMAGE, "INACTIVE", "SCAN_ELIGIBILITY_EXPIRED"),
    ]);
    fake.inspector_findings.insert(key(), listed);
    fake.inspector_misses_once.store(true, Ordering::SeqCst);
    assert_eq!(run(&fake).await, (Some(FeedReadState::Complete), Some(0)));
    assert!(!fake.inspector_misses_once.load(Ordering::SeqCst));
    assert_eq!(statuses().await, expected);
    assert!(unlisted().await.is_empty());

    fake.inspector_findings.insert(
        key(),
        page(vec![InspectorFinding {
            severity: Some("UNTRIAGED".to_owned()),
            ..finding("unrated-later", EC2, OTHER_SERVER)
        }]),
    );
    assert_eq!(run(&fake).await, (Some(FeedReadState::Complete), Some(1)));
    expected.insert("fixed-later".to_owned(), ("fixed".to_owned(), false));
    assert_eq!(statuses().await, expected);
    assert_eq!(unlisted().await, ["suppressed"]);

    // EC2 lists the other server as terminated, whatever Inspector still says of it.
    fake.inspector_findings.insert(key(), page(Vec::new()));
    let covered = fake.inspector_coverage.get_mut(&key()).unwrap();
    covered
        .as_mut()
        .unwrap()
        .items
        .push(coverage(EC2, OTHER_SERVER, "INACTIVE", "INTERNAL_ERROR"));
    assert_eq!(run(&fake).await, (Some(FeedReadState::Complete), Some(0)));
    assert_eq!(statuses().await, expected);
    let servers = fake.ec2_instances.get_mut(&key()).unwrap();
    servers.as_mut().unwrap().items.push(Ec2Instance {
        metadata: MetadataService::Terminated,
        ..ec2_instance(OTHER_SERVER, false, false, false)
    });
    assert_eq!(run(&fake).await, (Some(FeedReadState::Complete), Some(0)));
    expected.insert("unrated-later".to_owned(), ("fixed".to_owned(), false));
    assert_eq!(statuses().await, expected);
}
