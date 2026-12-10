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

#[test]
fn compose_hardens_runtime_networks_and_omits_default_database_password() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let compose = fs::read_to_string(root.join("compose.yaml")).unwrap();
    let https = fs::read_to_string(root.join("compose.https.yaml")).unwrap();
    let example = fs::read_to_string(root.join("compose.approval-example.yaml")).unwrap();
    let external = fs::read_to_string(root.join("compose.external-postgres.yaml")).unwrap();

    // No fixed database password outside compose.approval-example.yaml.
    assert!(
        !compose.contains("portable:portable") && !compose.contains("POSTGRES_PASSWORD: portable"),
        "compose.yaml must not ship a fixed database password"
    );
    assert!(
        example.contains("POSTGRES_PASSWORD: portable"),
        "compose.approval-example.yaml keeps the synthetic example password"
    );
    for entry in fs::read_dir(&root).unwrap() {
        let path = entry.unwrap().path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with("compose.")
            && name.ends_with(".yaml")
            && name != "compose.approval-example.yaml"
        {
            let content = fs::read_to_string(&path).unwrap();
            assert!(
                !content.contains("portable:portable")
                    && !content.contains("POSTGRES_PASSWORD: portable"),
                "{name} must not ship a fixed database password"
            );
        }
    }

    let (app_section, rest) = compose
        .split_once("\n  db:")
        .expect("compose.yaml defines app before db");
    let (db_section, compose_tail) = rest
        .split_once("\nnetworks:")
        .expect("compose.yaml defines top-level networks after db");
    let (_, proxy_section) = https
        .split_once("\n  proxy:")
        .expect("compose.https.yaml defines proxy");

    for (name, section) in [
        ("app", app_section),
        ("db", db_section),
        ("proxy", proxy_section),
    ] {
        for directive in [
            "read_only: true",
            "no-new-privileges:true",
            "cap_drop:",
            "- ALL",
            "mem_limit:",
            "pids_limit:",
            "tmpfs:",
        ] {
            assert!(
                section.contains(directive),
                "{name} service must set {directive}"
            );
        }
    }

    // Non-root users for db and proxy (app runs as 10001:10001 via Dockerfile).
    assert!(db_section.contains("user: \"70:70\""));
    assert!(proxy_section.contains("user: \"101:101\""));
    assert!(proxy_section.contains("condition: service_healthy"));
    assert!(proxy_section.contains("healthcheck:"));

    // Network segmentation: proxy shares frontend with app and cannot reach db on internal backend.
    assert!(compose_tail.contains("frontend:"));
    assert!(compose_tail.contains("backend:\n    internal: true"));
    assert!(app_section.contains("- frontend") && app_section.contains("- backend"));
    assert!(db_section.contains("- backend") && !db_section.contains("- frontend"));
    assert!(proxy_section.contains("- frontend") && !proxy_section.contains("- backend"));
    assert!(
        external.contains("networks: !override") && external.contains("- frontend"),
        "compose.external-postgres.yaml must keep app on the non-internal frontend network"
    );
}

#[test]
fn nginx_template_hardens_tls_headers_and_callback_error_log() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let template = fs::read_to_string(root.join("deploy/nginx/open-compliance.conf.template"))
        .expect("read deploy/nginx/open-compliance.conf.template");

    assert!(template.contains("pid /tmp/nginx.pid;"));
    assert!(template.contains("server_tokens off;"));
    assert!(template.contains("listen 8443 ssl default_server;"));
    assert!(template.contains("ssl_session_tickets off;"));
    assert!(template.contains("add_header Strict-Transport-Security $hsts_policy always;"));

    let cipher_line = template
        .lines()
        .find(|line| line.trim_start().starts_with("ssl_ciphers "))
        .expect("nginx template must configure AEAD-only TLS 1.2 ciphers");
    assert!(cipher_line.contains("GCM") && cipher_line.contains("CHACHA20-POLY1305"));
    for weak in ["CBC", "3DES", "RC4", "MD5", "SHA;"] {
        assert!(
            !cipher_line.contains(weak),
            "nginx ssl_ciphers must exclude weak token {weak}"
        );
    }

    // Application security headers belong to the API (IAN-645); nginx emits HSTS only.
    for duplicate in [
        "add_header Content-Security-Policy",
        "add_header X-Content-Type-Options",
        "add_header Referrer-Policy",
    ] {
        assert!(
            !template.contains(duplicate),
            "nginx template must not duplicate API header directive: {duplicate}"
        );
    }

    // Callback error-log suppression must cover OIDC, Google Workspace, and Slack callbacks.
    assert!(
        template.contains("location ~ ^/api/(oidc|connectors/[a-z0-9-]+)/callback$"),
        "nginx callback error_log suppression must cover all connector OAuth callbacks"
    );
}

#[test]
fn cloud_setup_scripts_avoid_pipefail_races_unquoted_lists_and_json_pasting() {
    use std::process::Command;

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let temp = tempfile::tempdir().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir(&bin_dir).unwrap();

    let system_path = std::env::var("PATH").unwrap_or_default();
    let stub_path = format!("{}:{system_path}", bin_dir.display());
    let write_stub = |name: &str, body: &str| {
        let path = bin_dir.join(name);
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    };

    // 1. AWS setup script: builds valid JSON via jq, detects AWS partition dynamically,
    //    and rejects JSON-injection inputs before invoking aws.
    let aws_log = temp.path().join("aws.log");
    write_stub(
        "aws",
        &format!(
            r#"#!/usr/bin/env bash
set -eu
printf '%s\n' "$*" >> "{log}"
if [ "$1" = "sts" ] && [ "$2" = "get-caller-identity" ]; then
  echo "arn:aws-us-gov:sts::111122223333:assumed-role/admin/session"
elif [ "$1" = "iam" ] && [ "$2" = "create-role" ]; then
  echo "arn:aws-us-gov:iam::111122223333:role/OpenComplianceReadOnly"
fi
"#,
            log = aws_log.display()
        ),
    );
    let aws_script = root.join("deploy/aws/create-read-only-role.sh");
    let bad_aws = Command::new("bash")
        .arg(&aws_script)
        .arg("arn:aws:iam::111122223333:root")
        .arg(r#"bad","Effect":"Allow"#)
        .env("PATH", &stub_path)
        .output()
        .unwrap();
    assert_eq!(
        bad_aws.status.code(),
        Some(64),
        "AWS script must reject invalid external IDs before calling aws"
    );
    assert!(!aws_log.exists(), "invalid input must not invoke aws");

    let good_aws = Command::new("bash")
        .arg(&aws_script)
        .arg("arn:aws-us-gov:iam::111122223333:root")
        .arg("ext-id-123456")
        .env("PATH", &stub_path)
        .output()
        .unwrap();
    assert!(
        good_aws.status.success(),
        "AWS script failed: {}",
        String::from_utf8_lossy(&good_aws.stderr)
    );
    let aws_calls = fs::read_to_string(&aws_log).unwrap();
    assert!(
        aws_calls.contains("--policy-arn arn:aws-us-gov:iam::aws:policy/SecurityAudit"),
        "AWS script must derive the partition dynamically from caller identity: {aws_calls}"
    );
    let trust_json_str = aws_calls
        .lines()
        .find_map(|line| {
            let after = line.split_once("--assume-role-policy-document ")?.1;
            Some(after.split_once(" --query")?.0)
        })
        .expect("create-role trust policy JSON logged");
    let trust_json: Value = serde_json::from_str(trust_json_str).expect("valid trust policy JSON");
    assert_eq!(
        trust_json["Statement"][0]["Principal"]["AWS"],
        "arn:aws-us-gov:iam::111122223333:root"
    );
    assert_eq!(
        trust_json["Statement"][0]["Condition"]["StringEquals"]["sts:ExternalId"],
        "ext-id-123456"
    );

    // 2. Azure setup script: large owner list (> 64 KiB pipe buffer) must not trigger a
    //    SIGPIPE race under `set -euo pipefail`.
    write_stub(
        "az",
        r#"#!/usr/bin/env bash
set -eu
case "$1 $2 $3" in
  "account show "*) echo "tenant-1" ;;
  "ad app list") echo "app-1" ;;
  "ad signed-in-user show") echo "owner-me" ;;
  "ad app owner")
    echo "owner-me"
    for _ in $(seq 1 5000); do
      echo "00000000-0000-0000-0000-000000000001"
    done
    ;;
  "ad sp list") echo "sp-1" ;;
  "role assignment create") ;;
  "ad app permission") echo "df021288-bdef-4463-88db-98f22de89214" ;;
  "rest --method get") echo "df021288-bdef-4463-88db-98f22de89214" ;;
  "ad app credential") echo "synthetic-azure-secret" ;;
esac
"#,
    );
    let azure_secret = temp.path().join("azure-secret");
    let azure_out = Command::new("bash")
        .arg(root.join("deploy/azure/setup-read-only.sh"))
        .arg("--secret-file")
        .arg(&azure_secret)
        .arg("sub-1")
        .env("PATH", &stub_path)
        .output()
        .unwrap();
    assert!(
        azure_out.status.success(),
        "Azure script must survive >64 KiB owner output without SIGPIPE: {}",
        String::from_utf8_lossy(&azure_out.stderr)
    );

    // 3. GCP setup script: large `services list` output (> 64 KiB) must not trigger SIGPIPE,
    //    and project arguments must never be glob-expanded.
    let gcp_log = temp.path().join("gcloud.log");
    write_stub(
        "gcloud",
        &format!(
            r#"#!/usr/bin/env bash
set -eu
printf '%s\n' "$*" >> "{log}"
if [ "$1" = "services" ] && [ "$2" = "list" ]; then
  echo "compute.googleapis.com"
  for _ in $(seq 1 5000); do
    echo "storage.googleapis.com"
  done
fi
"#,
            log = gcp_log.display()
        ),
    );
    // Create a file in cwd that would match an unquoted `proj-*` glob.
    fs::write(temp.path().join("proj-glob-expanded"), "x").unwrap();
    let gcp_out = Command::new("bash")
        .arg(root.join("deploy/gcp/setup-read-only.sh"))
        .args([
            "--projects",
            "proj-a,proj-*",
            "--operator",
            "ops@example.test",
            "--workspace",
            "default",
        ])
        .current_dir(temp.path())
        .env("PATH", &stub_path)
        .output()
        .unwrap();
    assert!(
        gcp_out.status.success(),
        "GCP script failed: {}",
        String::from_utf8_lossy(&gcp_out.stderr)
    );
    let gcp_stdout = String::from_utf8_lossy(&gcp_out.stdout);
    assert!(
        !gcp_stdout.contains("Compute Engine API is off"),
        "GCP script must not misreport Compute Engine API as off due to SIGPIPE: {gcp_stdout}"
    );
    let gcp_calls = fs::read_to_string(&gcp_log).unwrap();
    assert!(
        !gcp_calls.contains("proj-glob-expanded") && gcp_calls.contains("--project proj-*"),
        "GCP script must quote project list elements without glob expansion: {gcp_calls}"
    );
}
