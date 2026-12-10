use std::{
    fs, net::TcpListener, os::unix::fs::PermissionsExt, panic::AssertUnwindSafe, path::Path,
    time::Duration,
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use futures_util::FutureExt;
use serde_json::{Value, json};
use sqlx::{PgPool, migrate::Migrate, postgres::PgPoolOptions};
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy},
    evidence_store::EvidenceStore,
};

const ORIGIN: &str = "http://127.0.0.1:3000";

fn test_app(pool: PgPool, evidence_store: Option<EvidenceStore>) -> Router {
    let access = AccessPolicy::new(ORIGIN, false, false).unwrap();
    crate::app(
        AppState {
            pool,
            evidence_store,
            access,
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    )
}

async fn get_health(app: &Router, path: &str) -> (StatusCode, String, Value) {
    let response = app
        .clone()
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    assert_eq!(
        response.headers()[header::CACHE_CONTROL],
        "no-store",
        "{path}"
    );
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    let body: Value = serde_json::from_str(&text).unwrap();
    (status, text, body)
}

#[tokio::test]
async fn liveness_stays_200_and_readiness_fails_closed_without_leaking_paths_or_secrets() {
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(250))
        .connect_lazy(&format!(
            "postgres://health-secret-user:health-secret-pass@127.0.0.1:{port}/unused"
        ))
        .unwrap();

    let parent = tempfile::tempdir().unwrap();
    let evidence_dir = parent
        .path()
        .join("sentinel-evidence-host-path-must-not-leak");
    fs::create_dir(&evidence_dir).unwrap();
    fs::set_permissions(&evidence_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let store = EvidenceStore::open(evidence_dir.clone()).unwrap();
    fs::remove_dir_all(&evidence_dir).unwrap();

    let app = test_app(pool, Some(store));

    let (live_status, _, live_body) = get_health(&app, "/api/health/live").await;
    assert_eq!(live_status, StatusCode::OK);
    assert_eq!(live_body, json!({ "status": "ok" }));

    let evidence_dir_str = evidence_dir.to_string_lossy();
    for path in ["/api/health/ready", "/api/health"] {
        let (status, text, body) = get_health(&app, path).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {text}");
        assert_eq!(
            body,
            json!({
                "status": "not_ready",
                "checks": {
                    "database": "unavailable",
                    "migrations": "unavailable",
                    "evidenceDirectory": "unavailable",
                }
            }),
            "{path}"
        );
        for forbidden in [
            "sentinel-evidence-host-path-must-not-leak",
            evidence_dir_str.as_ref(),
            "health-secret-user",
            "health-secret-pass",
        ] {
            assert!(
                !text.contains(forbidden),
                "{path} leaked {forbidden:?} in {text}"
            );
        }
    }

    // Recreating the evidence directory turns its check ok while the unreachable DB still keeps
    // readiness failing.
    fs::create_dir(&evidence_dir).unwrap();
    fs::set_permissions(&evidence_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let (status, _, body) = get_health(&app, "/api/health/ready").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        body,
        json!({
            "status": "not_ready",
            "checks": {
                "database": "unavailable",
                "migrations": "unavailable",
                "evidenceDirectory": "ok",
            }
        })
    );
    let (live_status, _, live_body) = get_health(&app, "/api/health/live").await;
    assert_eq!(live_status, StatusCode::OK);
    assert_eq!(live_body, json!({ "status": "ok" }));
}

#[test]
fn compose_and_dockerfile_configure_app_healthcheck() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let dockerfile = fs::read_to_string(root.join("../../Dockerfile")).unwrap();
    assert!(
        dockerfile.contains(r#"HEALTHCHECK CMD ["open-compliance-api", "healthcheck"]"#),
        "Dockerfile must keep the container HEALTHCHECK"
    );

    let compose = fs::read_to_string(root.join("../../compose.yaml")).unwrap();
    let app_section = compose
        .split_once("\n  db:")
        .expect("compose.yaml defines app before db")
        .0;
    assert!(
        app_section.contains("healthcheck:"),
        "compose.yaml app service must define a healthcheck"
    );
    assert!(
        app_section.contains(r#"test: ["CMD", "open-compliance-api", "healthcheck"]"#),
        "compose.yaml app healthcheck must run open-compliance-api healthcheck"
    );
    for setting in ["interval:", "timeout:", "retries:", "start_period:"] {
        assert!(
            !app_section.contains(setting),
            "compose.yaml app healthcheck must use Docker defaults instead of setting {setting}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn readiness_checks_database_migrations_and_evidence_directory() {
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    let admin_pool = crate::test_support::connect_test_pool(&url).await;
    let token = access::random_token().unwrap();
    let schema = format!("ops_health_{}", &token[..16]);
    sqlx::query(&format!(r#"CREATE SCHEMA "{schema}""#))
        .execute(&admin_pool)
        .await
        .unwrap();

    let schema_options = crate::test_support::test_connect_options(&url)
        .options([("timezone", "UTC"), ("search_path", schema.as_str())]);
    let schema_pool = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(3))
        .connect_with(schema_options)
        .await
        .unwrap();

    let outcome = AssertUnwindSafe(async {
        let parent = tempfile::tempdir().unwrap();
        let evidence_dir = parent
            .path()
            .join("sentinel-evidence-dir-readiness-test");
        fs::create_dir(&evidence_dir).unwrap();
        fs::set_permissions(&evidence_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let store = EvidenceStore::open(evidence_dir.clone()).unwrap();

        let app_with_store = test_app(schema_pool.clone(), Some(store));
        let app_without_store = test_app(schema_pool.clone(), None);

        // 1. Blank schema: DB reachable, migrations pending -> 503; liveness stays 200.
        let (status, _, body) = get_health(&app_with_store, "/api/health/live").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({ "status": "ok" }));

        for path in ["/api/health/ready", "/api/health"] {
            let (status, _, body) = get_health(&app_with_store, path).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}");
            assert_eq!(
                body,
                json!({
                    "status": "not_ready",
                    "checks": {
                        "database": "ok",
                        "migrations": "pending",
                        "evidenceDirectory": "ok",
                    }
                }),
                "{path}"
            );
        }

        // 2. Behind (only the first migration applied): still pending -> 503.
        {
            let first = open_compliance_migrations::MIGRATOR
                .iter()
                .next()
                .expect("at least one embedded migration");
            let mut conn = schema_pool.acquire().await.unwrap();
            conn.ensure_migrations_table().await.unwrap();
            conn.apply(first).await.unwrap();
        }
        let (status, _, body) = get_health(&app_with_store, "/api/health/ready").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["checks"]["database"], "ok");
        assert_eq!(body["checks"]["migrations"], "pending");

        // 3. Fully migrated: 200 with or without a configured evidence directory.
        crate::test_support::run_migrations_without_lock_timeout(
            &schema_pool,
            &open_compliance_migrations::MIGRATOR,
        )
        .await;

        let (status, _, body) = get_health(&app_without_store, "/api/health/ready").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            json!({
                "status": "ok",
                "checks": {
                    "database": "ok",
                    "migrations": "ok",
                    "evidenceDirectory": "not_configured",
                }
            })
        );

        for path in ["/api/health/ready", "/api/health"] {
            let (status, _, body) = get_health(&app_with_store, path).await;
            assert_eq!(status, StatusCode::OK, "{path}");
            assert_eq!(
                body,
                json!({
                    "status": "ok",
                    "checks": {
                        "database": "ok",
                        "migrations": "ok",
                        "evidenceDirectory": "ok",
                    }
                }),
                "{path}"
            );
        }

        let leftover_probe = fs::read_dir(&evidence_dir)
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".health-probe-")
            });
        assert!(!leftover_probe, "readiness probe file must be removed");

        // 4. Unwritable (0500), non-private (0755), and missing evidence directory all fail
        // readiness with 503 without leaking the host path, while liveness stays 200.
        fs::set_permissions(&evidence_dir, fs::Permissions::from_mode(0o500)).unwrap();
        let (status, text, body) = get_health(&app_with_store, "/api/health/ready").await;
        fs::set_permissions(&evidence_dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body,
            json!({
                "status": "not_ready",
                "checks": {
                    "database": "ok",
                    "migrations": "ok",
                    "evidenceDirectory": "unavailable",
                }
            })
        );
        assert!(
            !text.contains("sentinel-evidence-dir-readiness-test")
                && !text.contains(evidence_dir.to_string_lossy().as_ref()),
            "readiness response leaked evidence directory path: {text}"
        );
        let (live_status, _, _) = get_health(&app_with_store, "/api/health/live").await;
        assert_eq!(live_status, StatusCode::OK);

        fs::set_permissions(&evidence_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let (status, _, body) = get_health(&app_with_store, "/api/health/ready").await;
        fs::set_permissions(&evidence_dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["checks"]["evidenceDirectory"], "unavailable");

        fs::remove_dir_all(&evidence_dir).unwrap();
        let (status, _, body) = get_health(&app_with_store, "/api/health/ready").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["checks"]["evidenceDirectory"], "unavailable");
        let (live_status, _, _) = get_health(&app_with_store, "/api/health/live").await;
        assert_eq!(live_status, StatusCode::OK);

        // Restoring the directory restores readiness.
        fs::create_dir(&evidence_dir).unwrap();
        fs::set_permissions(&evidence_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let (status, _, body) = get_health(&app_with_store, "/api/health/ready").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["checks"]["evidenceDirectory"], "ok");

        // 5. Dirty migration (`success = false`) -> 503 with migrations = dirty.
        let checksum: Vec<u8> = sqlx::query_scalar(
            "UPDATE _sqlx_migrations SET success = false WHERE version = 1 RETURNING checksum",
        )
        .fetch_one(&schema_pool)
        .await
        .unwrap();
        let (status, _, body) = get_health(&app_with_store, "/api/health/ready").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body,
            json!({
                "status": "not_ready",
                "checks": {
                    "database": "ok",
                    "migrations": "dirty",
                    "evidenceDirectory": "ok",
                }
            })
        );
        let (live_status, _, _) = get_health(&app_with_store, "/api/health/live").await;
        assert_eq!(live_status, StatusCode::OK);

        // 6. Checksum mismatch -> 503 with migrations = incompatible.
        sqlx::query(
            "UPDATE _sqlx_migrations SET success = true, checksum = decode('00', 'hex') WHERE version = 1",
        )
        .execute(&schema_pool)
        .await
        .unwrap();
        let (status, _, body) = get_health(&app_with_store, "/api/health/ready").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["checks"]["migrations"], "incompatible");

        // Restore version 1 checksum and add an unknown extra migration -> incompatible.
        sqlx::query("UPDATE _sqlx_migrations SET checksum = $1 WHERE version = 1")
            .bind(&checksum)
            .execute(&schema_pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO _sqlx_migrations (version, description, installed_on, success, checksum, execution_time)
             SELECT 999999, description, installed_on, true, checksum, execution_time
             FROM _sqlx_migrations
             WHERE version = 1",
        )
        .execute(&schema_pool)
        .await
        .unwrap();
        let (status, _, body) = get_health(&app_with_store, "/api/health/ready").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["checks"]["migrations"], "incompatible");

        sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 999999")
            .execute(&schema_pool)
            .await
            .unwrap();
        let (status, _, body) = get_health(&app_with_store, "/api/health/ready").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["checks"]["migrations"], "ok");

        // 7. Closing the pool flips readiness to 503 while liveness stays 200.
        schema_pool.close().await;
        for path in ["/api/health/ready", "/api/health"] {
            let (status, _, body) = get_health(&app_with_store, path).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}");
            assert_eq!(
                body,
                json!({
                    "status": "not_ready",
                    "checks": {
                        "database": "unavailable",
                        "migrations": "unavailable",
                        "evidenceDirectory": "ok",
                    }
                }),
                "{path}"
            );
        }
        let (live_status, _, live_body) = get_health(&app_with_store, "/api/health/live").await;
        assert_eq!(live_status, StatusCode::OK);
        assert_eq!(live_body, json!({ "status": "ok" }));
    })
    .catch_unwind()
    .await;

    schema_pool.close().await;
    sqlx::query(&format!(r#"DROP SCHEMA IF EXISTS "{schema}" CASCADE"#))
        .execute(&admin_pool)
        .await
        .unwrap();
    if let Err(payload) = outcome {
        std::panic::resume_unwind(payload);
    }
}
