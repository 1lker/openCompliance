use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Duration, TimeZone, Utc};
use serde_json::{Map, json};
use sqlx::PgPool;

use super::*;

fn unique_workspace_id(prefix: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    format!("{prefix}-{}-{seq}-{nanos}", std::process::id())
        .chars()
        .take(60)
        .collect()
}

async fn database(prefix: &str) -> (PgPool, String) {
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    let pool = open_compliance_core::test_support::connect_test_pool(&url).await;
    open_compliance_core::test_support::migrate_once(
        &url,
        &pool,
        &open_compliance_migrations::MIGRATOR,
    )
    .await
    .unwrap();
    let workspace = unique_workspace_id(prefix);
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    (pool, workspace)
}

fn repository(id: &str, name: &str, archived: bool) -> Observed {
    let mut details = Map::new();
    details.insert("archived".into(), json!(archived));
    Observed {
        provider_id: id.into(),
        name: name.into(),
        details,
    }
}

const SOURCE: Source<'static> = Source {
    provider: Provider::Github,
    source: "4242",
    kind: Kind::Repository,
};

fn day(n: i64) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 11, 1, 6, 0, 0).unwrap() + Duration::days(n)
}

async fn sync(
    pool: &PgPool,
    workspace: &str,
    at: DateTime<Utc>,
    listing: Option<&[Observed]>,
) -> Option<Reconciled> {
    let mut tx = pool.begin().await.unwrap();
    let reconciled = reconcile(&mut tx, workspace, SOURCE, at, listing)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    reconciled
}

async fn assets(pool: &PgPool, workspace: &str) -> Vec<(String, String, String)> {
    sqlx::query_as(
        "SELECT provider_id, name, state FROM assets WHERE workspace_id = $1 ORDER BY provider_id",
    )
    .bind(workspace)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn events(pool: &PgPool, workspace: &str, provider_id: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT event.event FROM asset_events event
         JOIN assets asset ON (asset.workspace_id, asset.id) = (event.workspace_id, event.asset_id)
         WHERE event.workspace_id = $1 AND asset.provider_id = $2
         ORDER BY event.id",
    )
    .bind(workspace)
    .bind(provider_id)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn sync_state(pool: &PgPool, workspace: &str) -> (bool, Option<DateTime<Utc>>) {
    sqlx::query_as(
        "SELECT complete, completed_at FROM asset_syncs
         WHERE workspace_id = $1 AND provider = 'github' AND source = '4242' AND kind = 'repository'",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn complete_syncs_reconcile_assets_once_and_partial_syncs_change_nothing() {
    let (pool, workspace) = database("assets-reconcile").await;
    let first = [
        repository("101", "northwind/payments-api", false),
        repository("102", "northwind/web", false),
    ];

    // Two complete syncs with the same data create each asset once and record nothing new.
    let created = sync(&pool, &workspace, day(0), Some(&first)).await.unwrap();
    assert_eq!(created.appeared, 2);
    let again = sync(&pool, &workspace, day(1), Some(&first)).await.unwrap();
    assert_eq!(again, Reconciled::default());
    assert_eq!(
        assets(&pool, &workspace).await,
        vec![
            (
                "101".into(),
                "northwind/payments-api".into(),
                "active".into()
            ),
            ("102".into(), "northwind/web".into(), "active".into()),
        ]
    );
    assert_eq!(events(&pool, &workspace, "101").await, vec!["appeared"]);

    // A new repository appears unowned and in no scope entry.
    let added = [
        repository("101", "northwind/payments-api", false),
        repository("102", "northwind/web", false),
        repository("103", "northwind/infra", false),
    ];
    let reconciled = sync(&pool, &workspace, day(2), Some(&added)).await.unwrap();
    assert_eq!(reconciled.appeared, 1);
    let (owner, scope): (Option<String>, Option<i64>) = sqlx::query_as(
        "SELECT owner_member_id, scope_entry_id FROM assets WHERE workspace_id = $1 AND provider_id = '103'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((owner, scope), (None, None));

    // A sync that read part of the listing changes no asset and marks the source incomplete.
    assert_eq!(sync(&pool, &workspace, day(3), None).await, None);
    assert_eq!(assets(&pool, &workspace).await.len(), 3);
    assert!(
        assets(&pool, &workspace)
            .await
            .iter()
            .all(|(_, _, state)| state == "active")
    );
    assert_eq!(sync_state(&pool, &workspace).await, (false, Some(day(2))));

    // A rename keeps the record through the immutable ID; a missing repository is not seen.
    let renamed = [
        repository("101", "northwind/payments", false),
        repository("103", "northwind/infra", true),
    ];
    let reconciled = sync(&pool, &workspace, day(4), Some(&renamed))
        .await
        .unwrap();
    assert_eq!(reconciled.changed, 2);
    assert_eq!(reconciled.not_seen, 1);
    assert_eq!(
        assets(&pool, &workspace).await,
        vec![
            ("101".into(), "northwind/payments".into(), "active".into()),
            ("102".into(), "northwind/web".into(), "not_seen".into()),
            ("103".into(), "northwind/infra".into(), "active".into()),
        ]
    );
    assert_eq!(
        events(&pool, &workspace, "101").await,
        vec!["appeared", "renamed"]
    );
    assert_eq!(
        events(&pool, &workspace, "103").await,
        vec!["appeared", "changed"]
    );
    let last_seen: DateTime<Utc> = sqlx::query_scalar(
        "SELECT last_seen_at FROM assets WHERE workspace_id = $1 AND provider_id = '102'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(last_seen, day(2));
    assert_eq!(sync_state(&pool, &workspace).await, (true, Some(day(4))));

    // A sync older than the last complete one is ignored.
    assert_eq!(sync(&pool, &workspace, day(3), Some(&first)).await, None);
    assert_eq!(
        events(&pool, &workspace, "102").await,
        vec!["appeared", "not_seen"]
    );

    // Still missing 30 days after it was last seen, it is removed and keeps its history.
    let reconciled = sync(&pool, &workspace, day(31), Some(&renamed))
        .await
        .unwrap();
    assert_eq!(reconciled, Reconciled::default());
    let reconciled = sync(&pool, &workspace, day(32), Some(&renamed))
        .await
        .unwrap();
    assert_eq!(reconciled.removed, 1);
    assert_eq!(
        events(&pool, &workspace, "102").await,
        vec!["appeared", "not_seen", "removed"]
    );

    // Seen again, it returns.
    let reconciled = sync(&pool, &workspace, day(33), Some(&added))
        .await
        .unwrap();
    assert_eq!(reconciled.returned, 1);
    assert_eq!(
        events(&pool, &workspace, "102").await,
        vec!["appeared", "not_seen", "removed", "returned"]
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn each_source_reconciles_only_its_own_assets() {
    let (pool, workspace) = database("assets-sources").await;
    let mut tx = pool.begin().await.unwrap();
    let other = Source {
        source: "5151",
        ..SOURCE
    };
    reconcile(
        &mut tx,
        &workspace,
        other,
        day(0),
        Some(&[repository("900", "fabrikam/site", false)]),
    )
    .await
    .unwrap();
    reconcile(
        &mut tx,
        &workspace,
        SOURCE,
        day(1),
        Some(&[repository("101", "northwind/api", false)]),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        assets(&pool, &workspace).await,
        vec![
            ("101".into(), "northwind/api".into(), "active".into()),
            ("900".into(), "fabrikam/site".into(), "active".into()),
        ]
    );
}

fn device(id: &str, hostname: &str) -> device_roster::Device {
    device_roster::Device {
        id: id.into(),
        serial_number: Some(format!("SERIAL-{id}")),
        hostname: Some(hostname.into()),
        entra_device_id: None,
        platform: device_roster::Platform::Macos,
        source_platform: None,
    }
}

async fn record_roster(pool: &PgPool, workspace: &str, roster: &device_roster::Roster) {
    let mut tx = pool.begin().await.unwrap();
    device_roster::record(&mut tx, workspace, Provider::Intune, roster)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn device_sync(pool: &PgPool, workspace: &str) -> (bool, Option<DateTime<Utc>>) {
    sqlx::query_as(
        "SELECT complete, completed_at FROM asset_syncs
         WHERE workspace_id = $1 AND provider = 'intune' AND source = '' AND kind = 'device'",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_device_roster_read_in_part_or_not_at_all_changes_no_device() {
    let (pool, workspace) = database("assets-devices").await;
    let both = vec![
        device("d-1", "ilker-macbook"),
        device("d-2", "caner-macbook"),
    ];
    record_roster(
        &pool,
        &workspace,
        &device_roster::Roster {
            as_of: day(0),
            complete: true,
            devices: both.clone(),
        },
    )
    .await;
    let listed = vec![
        (
            "d-1".to_owned(),
            "ilker-macbook".to_owned(),
            "active".to_owned(),
        ),
        (
            "d-2".to_owned(),
            "caner-macbook".to_owned(),
            "active".to_owned(),
        ),
    ];
    assert_eq!(assets(&pool, &workspace).await, listed);
    assert_eq!(device_sync(&pool, &workspace).await, (true, Some(day(0))));

    // A roster whose listing stopped after one device misses no device.
    record_roster(
        &pool,
        &workspace,
        &device_roster::Roster {
            as_of: day(1),
            complete: false,
            devices: vec![device("d-1", "ilker-macbook")],
        },
    )
    .await;
    assert_eq!(assets(&pool, &workspace).await, listed);
    assert_eq!(device_sync(&pool, &workspace).await, (false, Some(day(0))));

    // Nor does a run that read no roster at all.
    let mut tx = pool.begin().await.unwrap();
    device_roster::record_incomplete(&mut tx, &workspace, Provider::Intune, day(2))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(assets(&pool, &workspace).await, listed);
    assert_eq!(device_sync(&pool, &workspace).await, (false, Some(day(0))));
    assert_eq!(events(&pool, &workspace, "d-2").await, vec!["appeared"]);

    // The next complete roster reconciles again.
    record_roster(
        &pool,
        &workspace,
        &device_roster::Roster {
            as_of: day(3),
            complete: true,
            devices: vec![device("d-1", "ilker-macbook")],
        },
    )
    .await;
    assert_eq!(
        events(&pool, &workspace, "d-2").await,
        vec!["appeared", "not_seen"]
    );
    assert_eq!(device_sync(&pool, &workspace).await, (true, Some(day(3))));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn aws_system_absence_requires_a_complete_listing_of_the_same_region() {
    let (pool, workspace) = database("assets-aws").await;
    let mut tx = pool.begin().await.unwrap();
    let west = Source {
        provider: Provider::Aws,
        source: "123456789012/eu-west-1/EKS",
        kind: Kind::System,
    };
    let east = Source {
        source: "123456789012/us-east-1/EKS",
        ..west
    };
    let cluster = Observed {
        provider_id: "api".into(),
        name: "api".into(),
        details: Map::from_iter([("ownerTag".into(), json!("Operations"))]),
    };
    for source in [west, east] {
        reconcile(
            &mut tx,
            &workspace,
            source,
            day(0),
            Some(std::slice::from_ref(&cluster)),
        )
        .await
        .unwrap();
    }
    reconcile(&mut tx, &workspace, west, day(1), None)
        .await
        .unwrap();
    reconcile(&mut tx, &workspace, east, day(1), Some(&[]))
        .await
        .unwrap();
    let rows: Vec<(String, String, DateTime<Utc>, Option<String>)> = sqlx::query_as(
        "SELECT source, state, last_seen_at, owner_member_id FROM assets
         WHERE workspace_id = $1 ORDER BY source",
    )
    .bind(&workspace)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert_eq!(
        rows,
        vec![
            (west.source.into(), "active".into(), day(0), None),
            (east.source.into(), "not_seen".into(), day(0), None),
        ]
    );
}
