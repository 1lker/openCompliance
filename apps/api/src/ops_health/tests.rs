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
    assert_eq!(live_body, json!({ "status": "ok", "version": "dev" }));

    let evidence_dir_str = evidence_dir.to_string_lossy();
    for path in ["/api/health/ready", "/api/health"] {
        let (status, text, body) = get_health(&app, path).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {text}");
        assert_eq!(
            body,
            json!({
                "version": "dev",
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
            "version": "dev",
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
    assert_eq!(live_body, json!({ "status": "ok", "version": "dev" }));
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
    sqlx::query(sqlx::AssertSqlSafe(format!(r#"CREATE SCHEMA "{schema}""#)))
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
        assert_eq!(body, json!({ "status": "ok", "version": "dev" }));

        for path in ["/api/health/ready", "/api/health"] {
            let (status, _, body) = get_health(&app_with_store, path).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}");
            assert_eq!(
                body,
                json!({
                    "version": "dev",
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
            conn.ensure_migrations_table(&open_compliance_migrations::MIGRATOR.table_name).await.unwrap();
            conn.apply(&open_compliance_migrations::MIGRATOR.table_name, first).await.unwrap();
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
                "version": "dev",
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
                    "version": "dev",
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
                "version": "dev",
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
                "version": "dev",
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
                    "version": "dev",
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
        assert_eq!(live_body, json!({ "status": "ok", "version": "dev" }));
    })
    .catch_unwind()
    .await;

    schema_pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        r#"DROP SCHEMA IF EXISTS "{schema}" CASCADE"#
    )))
    .execute(&admin_pool)
    .await
    .unwrap();
    if let Err(payload) = outcome {
        std::panic::resume_unwind(payload);
    }
}

#[test]
fn compose_hardens_runtime_networks_and_omits_default_database_password() {
    use std::process::Command;

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let compose = fs::read_to_string(root.join("compose.yaml")).unwrap();
    let https = fs::read_to_string(root.join("compose.https.yaml")).unwrap();
    let example = fs::read_to_string(root.join("deploy/compose/approval-example.yaml")).unwrap();
    let external = fs::read_to_string(root.join("deploy/compose/external-postgres.yaml")).unwrap();
    let readme = fs::read_to_string(root.join("docs/self-hosting.md")).unwrap();
    let checks_workflow = fs::read_to_string(root.join(".github/workflows/checks.yml")).unwrap();
    let legacy_creds = concat!("portable", ":", "portable");

    // No fixed database password outside deploy/compose/approval-example.yaml.
    assert!(
        !compose.contains(legacy_creds) && !compose.contains("POSTGRES_PASSWORD: portable"),
        "compose.yaml must not ship a fixed database password"
    );
    assert!(
        example.contains("POSTGRES_PASSWORD: portable"),
        "deploy/compose/approval-example.yaml keeps the synthetic example password"
    );
    let overlays = root.join("deploy/compose");
    let compose_files = fs::read_dir(&root)
        .unwrap()
        .chain(fs::read_dir(&overlays).unwrap())
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let in_root = path.parent() == Some(root.as_path());
            name.ends_with(".yaml") && (!in_root || name.starts_with("compose."))
        })
        .filter(|path| *path != overlays.join("approval-example.yaml"));
    let mut checked = 0;
    for path in compose_files {
        let content = fs::read_to_string(&path).unwrap();
        assert!(
            !content.contains(legacy_creds) && !content.contains("POSTGRES_PASSWORD: portable"),
            "{} must not ship a fixed database password",
            path.display()
        );
        checked += 1;
    }
    assert!(
        checked > 50,
        "expected every Compose file to be checked, checked {checked}"
    );
    for entry in fs::read_dir(root.join("scripts")).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            let content = fs::read_to_string(&path).unwrap();
            assert!(
                !content.contains(legacy_creds),
                "{} must not contain fixed database credentials",
                path.display()
            );
        }
    }

    // Both Compose `up` steps in checks.yml must supply a generated database password.
    let workflow_lines: Vec<&str> = checks_workflow.lines().collect();
    let compose_up_lines: Vec<usize> = workflow_lines
        .iter()
        .enumerate()
        .filter_map(|(idx, line)| {
            (line.contains("docker compose") && line.contains(" up ")).then_some(idx)
        })
        .collect();
    assert_eq!(
        compose_up_lines.len(),
        2,
        "expected two Compose up steps in .github/workflows/checks.yml"
    );
    for idx in compose_up_lines {
        let prev = idx.checked_sub(1).map_or("", |i| workflow_lines[i]);
        assert!(
            workflow_lines[idx].contains("OPEN_COMPLIANCE_POSTGRES_PASSWORD")
                || prev.contains("OPEN_COMPLIANCE_POSTGRES_PASSWORD"),
            "checks.yml Compose up line {} must supply OPEN_COMPLIANCE_POSTGRES_PASSWORD",
            idx + 1
        );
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

    for (name, section, mem_var, pids_var) in [
        (
            "app",
            app_section,
            "OPEN_COMPLIANCE_APP_MEM_LIMIT",
            "OPEN_COMPLIANCE_APP_PIDS_LIMIT",
        ),
        (
            "db",
            db_section,
            "OPEN_COMPLIANCE_DB_MEM_LIMIT",
            "OPEN_COMPLIANCE_DB_PIDS_LIMIT",
        ),
        (
            "proxy",
            proxy_section,
            "OPEN_COMPLIANCE_PROXY_MEM_LIMIT",
            "OPEN_COMPLIANCE_PROXY_PIDS_LIMIT",
        ),
    ] {
        for directive in [
            "read_only: true",
            "no-new-privileges:true",
            "cap_drop:",
            "- ALL",
        ] {
            assert!(
                section.contains(directive),
                "{name} service must set {directive}"
            );
        }
        assert!(
            !section.contains("cap_add:"),
            "{name} service must not add Linux capabilities"
        );
        assert!(
            section.contains(&format!(r#"mem_limit: "${{{mem_var}:-0}}""#)),
            "{name} service must read optional mem_limit from {mem_var} (defaulting to 0 / unlimited)"
        );
        assert!(
            section.contains(&format!(r#"pids_limit: "${{{pids_var}:-0}}""#)),
            "{name} service must read optional pids_limit from {pids_var} (defaulting to 0 / unlimited)"
        );
        assert!(
            readme.contains(mem_var) && readme.contains(pids_var),
            "docs/self-hosting.md must document {mem_var} and {pids_var}"
        );
    }

    // app mounts /tmp on a disk-backed volume (for staged chunked migration uploads), not tmpfs.
    assert!(
        !app_section.contains("tmpfs:"),
        "app service must not mount /tmp as RAM tmpfs"
    );
    assert!(
        app_section.contains("- app-tmp:/tmp") && compose_tail.contains("app-tmp:"),
        "app service must mount a disk-backed Compose volume at /tmp"
    );
    assert!(
        db_section.contains("tmpfs:") && proxy_section.contains("tmpfs:"),
        "db and proxy services must keep tmpfs mounts for sockets and runtime temp files"
    );

    // Non-root users for db and proxy (app runs as 10001:10001 via Dockerfile).
    assert!(db_section.contains("user: \"70:70\""));
    assert!(proxy_section.contains("user: \"101:101\""));
    assert!(proxy_section.contains("condition: service_healthy"));
    assert!(proxy_section.contains("healthcheck:"));

    // db entrypoint must fail fast when both POSTGRES_PASSWORD and POSTGRES_PASSWORD_FILE are empty.
    let db_entrypoint_script = {
        let mut script_lines = Vec::new();
        let mut in_block = false;
        for line in db_section.lines() {
            if !in_block {
                if line.trim() == "- |" {
                    in_block = true;
                }
                continue;
            }
            if let Some(stripped) = line.strip_prefix("        ") {
                script_lines.push(stripped.replace("$$", "$"));
            } else {
                break;
            }
        }
        assert!(
            !script_lines.is_empty(),
            "db service must define an entrypoint fail-fast guard script"
        );
        script_lines.join("\n")
    };
    let temp = tempfile::tempdir().unwrap();
    let bin_dir = temp.path().join("bin");
    fs::create_dir(&bin_dir).unwrap();
    let marker = temp.path().join("docker-entrypoint.called");
    let stub = bin_dir.join("docker-entrypoint.sh");
    fs::write(
        &stub,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"{}\"\n",
            marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
    let stub_path = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let missing_pw = Command::new("/bin/sh")
        .args(["-ec", &db_entrypoint_script, "--", "postgres"])
        .env_clear()
        .env("PATH", &stub_path)
        .env("POSTGRES_PASSWORD", "")
        .output()
        .unwrap();
    assert!(
        !missing_pw.status.success(),
        "db entrypoint must fail when both POSTGRES_PASSWORD and POSTGRES_PASSWORD_FILE are empty"
    );
    assert!(
        !marker.exists(),
        "db entrypoint must exit before execing docker-entrypoint.sh when password is missing"
    );

    let with_pw = Command::new("/bin/sh")
        .args(["-ec", &db_entrypoint_script, "--", "postgres"])
        .env_clear()
        .env("PATH", &stub_path)
        .env("POSTGRES_PASSWORD", "test-password-value")
        .output()
        .unwrap();
    assert!(
        with_pw.status.success(),
        "db entrypoint must succeed when POSTGRES_PASSWORD is set: {}",
        String::from_utf8_lossy(&with_pw.stderr)
    );
    assert_eq!(fs::read_to_string(&marker).unwrap().trim(), "postgres");

    fs::remove_file(&marker).unwrap();
    let with_pw_file = Command::new("/bin/sh")
        .args(["-ec", &db_entrypoint_script, "--", "postgres"])
        .env_clear()
        .env("PATH", &stub_path)
        .env("POSTGRES_PASSWORD", "")
        .env("POSTGRES_PASSWORD_FILE", "/run/secrets/db_password")
        .output()
        .unwrap();
    assert!(
        with_pw_file.status.success(),
        "db entrypoint must succeed when POSTGRES_PASSWORD_FILE is set: {}",
        String::from_utf8_lossy(&with_pw_file.stderr)
    );
    assert_eq!(fs::read_to_string(&marker).unwrap().trim(), "postgres");

    // Network segmentation: proxy shares frontend with app and cannot reach db on internal backend.
    assert!(compose_tail.contains("frontend:"));
    assert!(compose_tail.contains("backend:\n    internal: true"));
    assert!(app_section.contains("- frontend") && app_section.contains("- backend"));
    assert!(db_section.contains("- backend") && !db_section.contains("- frontend"));
    assert!(proxy_section.contains("- frontend") && !proxy_section.contains("- backend"));
    assert!(
        external.contains("networks: !override") && external.contains("- frontend"),
        "deploy/compose/external-postgres.yaml must keep app on the non-internal frontend network"
    );
}

#[test]
fn nginx_template_hardens_tls_headers_and_callback_error_log() {
    const ALLOWED_TLS12_CIPHERS: [&str; 6] = [
        "ECDHE-ECDSA-AES128-GCM-SHA256",
        "ECDHE-RSA-AES128-GCM-SHA256",
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        "ECDHE-RSA-AES256-GCM-SHA384",
        "ECDHE-ECDSA-CHACHA20-POLY1305",
        "ECDHE-RSA-CHACHA20-POLY1305",
    ];
    const API_OWNED_HEADERS: [&str; 5] = [
        "content-security-policy",
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy",
        "permissions-policy",
    ];

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let template = fs::read_to_string(root.join("deploy/nginx/open-compliance.conf.template"))
        .expect("read deploy/nginx/open-compliance.conf.template");

    assert!(template.contains("pid /tmp/nginx.pid;"));
    assert!(template.contains("server_tokens off;"));
    assert!(template.contains("listen 8443 ssl default_server;"));
    assert!(template.contains("ssl_protocols TLSv1.2 TLSv1.3;"));
    assert!(template.contains("ssl_prefer_server_ciphers off;"));
    assert!(template.contains("ssl_session_tickets off;"));
    assert!(template.contains("add_header Strict-Transport-Security $hsts_policy always;"));

    let cipher_lines: Vec<&str> = template
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#') && line.starts_with("ssl_ciphers "))
        .collect();
    assert_eq!(
        cipher_lines.len(),
        1,
        "nginx template must define exactly one ssl_ciphers directive"
    );
    let cipher_value = cipher_lines[0]
        .strip_prefix("ssl_ciphers ")
        .and_then(|rest| rest.strip_suffix(';'))
        .expect("ssl_ciphers directive ends with ';'")
        .trim();
    let configured_ciphers: Vec<&str> = cipher_value.split(':').collect();
    assert_eq!(
        configured_ciphers, ALLOWED_TLS12_CIPHERS,
        "nginx ssl_ciphers must match the exact allowed AEAD-only TLS 1.2 cipher list"
    );

    // Application security headers belong to the API (IAN-645); nginx emits HSTS only.
    let mut configured_headers = Vec::new();
    for line in template.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        let mut tokens = trimmed.split_whitespace();
        if let Some(directive) = tokens.next()
            && directive.eq_ignore_ascii_case("add_header")
        {
            let header_name = tokens
                .next()
                .expect("add_header directive names a header")
                .trim_matches('"')
                .to_ascii_lowercase();
            assert!(
                !API_OWNED_HEADERS.contains(&header_name.as_str()),
                "nginx template must not set API-owned header {header_name}"
            );
            configured_headers.push(header_name);
        }
    }
    assert_eq!(
        configured_headers,
        vec!["strict-transport-security"],
        "nginx template must only add Strict-Transport-Security"
    );

    // Compression covers the hashed build files only, never API responses (BREACH).
    let gzip_on: Vec<usize> = template
        .lines()
        .enumerate()
        .filter(|(_, line)| line.trim() == "gzip on;")
        .map(|(index, _)| index)
        .collect();
    assert_eq!(
        gzip_on.len(),
        1,
        "nginx template must enable gzip exactly once"
    );
    let assets_location = template
        .lines()
        .position(|line| line.trim() == "location /assets/ {")
        .expect("nginx template compresses the /assets/ location");
    assert_eq!(
        gzip_on[0],
        assets_location + 1,
        "gzip must be enabled only inside location /assets/"
    );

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

    // 1. AWS setup script: avoids BSD-incompatible ERE bounds > 255, validates 2..=1224-char
    //    external IDs, builds valid JSON via jq, detects AWS partition dynamically, and rejects
    //    invalid inputs before invoking aws.
    let aws_script = root.join("deploy/aws/create-read-only-role.sh");
    let aws_source = fs::read_to_string(&aws_script).unwrap();
    for line in aws_source.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || !trimmed.contains("=~") {
            continue;
        }
        let bytes = trimmed.as_bytes();
        let mut idx = 0;
        while idx < bytes.len() {
            if bytes[idx] == b'{'
                && let Some(end_rel) = trimmed[idx + 1..].find('}')
            {
                let inside = &trimmed[idx + 1..idx + 1 + end_rel];
                for part in inside.split(',') {
                    if !part.is_empty()
                        && part.bytes().all(|b| b.is_ascii_digit())
                        && let Ok(bound) = part.parse::<usize>()
                    {
                        assert!(
                            bound <= 255,
                            "AWS regex repetition bound {{{inside}}} exceeds POSIX/BSD RE_DUP_MAX (255)"
                        );
                    }
                }
                idx += end_rel + 2;
                continue;
            }
            idx += 1;
        }
    }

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
    for invalid_id in [
        r#"bad","Effect":"Allow"#.to_string(),
        "a".to_string(),
        "a".repeat(1225),
    ] {
        let bad_aws = Command::new("bash")
            .arg(&aws_script)
            .arg("arn:aws:iam::111122223333:root")
            .arg(&invalid_id)
            .env("PATH", &stub_path)
            .output()
            .unwrap();
        assert_eq!(
            bad_aws.status.code(),
            Some(64),
            "AWS script must reject invalid external ID of len {} before calling aws",
            invalid_id.len()
        );
        assert!(!aws_log.exists(), "invalid input must not invoke aws");
    }

    for valid_id in [
        "ab".to_string(),
        "ext-id-123456".to_string(),
        "a".repeat(1224),
    ] {
        let _ = fs::remove_file(&aws_log);
        let good_aws = Command::new("bash")
            .arg(&aws_script)
            .arg("arn:aws-us-gov:iam::111122223333:root")
            .arg(&valid_id)
            .env("PATH", &stub_path)
            .output()
            .unwrap();
        assert!(
            good_aws.status.success(),
            "AWS script failed for external ID of len {}: {}",
            valid_id.len(),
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
        let trust_json: Value =
            serde_json::from_str(trust_json_str).expect("valid trust policy JSON");
        assert_eq!(
            trust_json["Statement"][0]["Principal"]["AWS"],
            "arn:aws-us-gov:iam::111122223333:root"
        );
        assert_eq!(
            trust_json["Statement"][0]["Condition"]["StringEquals"]["sts:ExternalId"],
            valid_id
        );
    }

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

    // 3. GCP setup script: whitespace-only --projects exits cleanly with usage error (2),
    //    large `services list` output (> 64 KiB) matches the 1-line enabled baseline without
    //    SIGPIPE, and project arguments are never glob-expanded.
    let gcp_log = temp.path().join("gcloud.log");
    write_stub(
        "gcloud",
        &format!(
            r#"#!/usr/bin/env bash
set -eu
printf '%s\n' "$*" >> "{log}"
if [ "$1" = "services" ] && [ "$2" = "list" ]; then
  case "${{STUB_COMPUTE_MODE:-large}}" in
    one)
      echo "compute.googleapis.com"
      ;;
    off)
      ;;
    large)
      echo "compute.googleapis.com"
      for _ in $(seq 1 5000); do
        echo "storage.googleapis.com"
      done
      ;;
  esac
fi
"#,
            log = gcp_log.display()
        ),
    );
    let gcp_script = root.join("deploy/gcp/setup-read-only.sh");
    for whitespace_projects in ["   ", " \t "] {
        let bad_gcp = Command::new("bash")
            .arg(&gcp_script)
            .args([
                "--projects",
                whitespace_projects,
                "--operator",
                "ops@example.test",
                "--workspace",
                "default",
            ])
            .current_dir(temp.path())
            .env("PATH", &stub_path)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&bad_gcp.stderr);
        assert_eq!(
            bad_gcp.status.code(),
            Some(2),
            "GCP script must refuse whitespace-only --projects with exit 2, got {:?}: {stderr}",
            bad_gcp.status.code()
        );
        assert!(
            !stderr.trim().is_empty() && !stderr.contains("unbound variable"),
            "GCP script must print a clear error instead of crashing: {stderr}"
        );
        assert!(
            !gcp_log.exists(),
            "whitespace-only --projects must not invoke gcloud"
        );
    }

    // Create a file in cwd that would match an unquoted `proj-*` glob.
    fs::write(temp.path().join("proj-glob-expanded"), "x").unwrap();
    let run_gcp = |mode: &str| {
        let _ = fs::remove_file(&gcp_log);
        Command::new("bash")
            .arg(&gcp_script)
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
            .env("STUB_COMPUTE_MODE", mode)
            .output()
            .unwrap()
    };

    let baseline_enabled = run_gcp("one");
    assert!(
        baseline_enabled.status.success(),
        "GCP 1-line enabled baseline failed: {}",
        String::from_utf8_lossy(&baseline_enabled.stderr)
    );
    let baseline_disabled = run_gcp("off");
    assert!(
        baseline_disabled.status.success(),
        "GCP off-API baseline failed: {}",
        String::from_utf8_lossy(&baseline_disabled.stderr)
    );
    assert_ne!(
        baseline_enabled.stdout, baseline_disabled.stdout,
        "GCP output must distinguish enabled vs disabled Compute Engine API"
    );

    let gcp_large = run_gcp("large");
    assert!(
        gcp_large.status.success(),
        "GCP script failed under >64 KiB services output: {}",
        String::from_utf8_lossy(&gcp_large.stderr)
    );
    assert_eq!(
        gcp_large.stdout, baseline_enabled.stdout,
        "GCP >64 KiB enabled output must match the 1-line enabled baseline without SIGPIPE"
    );
    let gcp_calls = fs::read_to_string(&gcp_log).unwrap();
    assert!(
        !gcp_calls.contains("proj-glob-expanded") && gcp_calls.contains("--project proj-*"),
        "GCP script must quote project list elements without glob expansion: {gcp_calls}"
    );
}
