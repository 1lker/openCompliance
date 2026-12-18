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

async fn assets(pool: &PgPool, workspace: &str) -> Vec<(String, String, String)> {
    sqlx::query_as(
        "SELECT provider_id, name, state FROM assets WHERE workspace_id = $1 ORDER BY provider_id",
    )
    .bind(workspace)
    .fetch_all(pool)
    .await
    .unwrap()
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
