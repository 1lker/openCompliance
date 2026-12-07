//! Integration tests for IAN-87:
//! - Restored/cloned installations pause all collection (zero provider requests) until confirmed.
//! - Confirming `drill` keeps collection paused; confirming `production` resumes collection.
//! - Only workspace administrators can read/confirm installation identity via API.
//! - Restore-drill records appear in Workspace Activity, attach as control evidence (counting
//!   toward control freshness when passing), and are refused to reviewers across every path.
//! - Checkpoint regression after restore creates zero duplicate check revisions on re-collection.

use std::{
    num::NonZeroU64,
    panic::AssertUnwindSafe,
    path::Path,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use futures_util::FutureExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

use crate::{
    AppState,
    access::{self, AccessPolicy, OidcSessionPolicy, Role},
    capabilities::Preset,
    deployment_check::live::{
        self, ConnectorSetup, ProbeId, Scope, Setup, Status, Target, Threshold, Thresholds,
    },
    github_routes::Connection,
    github_transport::{AppCredentials, GitHubTransport, fake_listing},
    installation_identity::{
        self, InstallationMode, RecoveryDatabaseState, RecoveryPrivateEvidence,
        RecoveryTransientSignIn, RecoveryVerificationReport,
    },
};

const MAIN_DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const ORIGIN: &str = "http://127.0.0.1:3000";
const FIXTURE_REPOSITORY_ID: u64 = 987;
const FIXTURE_PULL_REQUEST: u32 = 10;

/// An isolated disposable PostgreSQL database created on the test server and unconditionally
/// dropped when the test finishes, so singleton `installation_identity` mutations never affect
/// parallel tests running on the shared `_main` database.
struct IsolatedDb {
    pool: PgPool,
    admin_url: String,
    db_name: String,
}

impl IsolatedDb {
    async fn create() -> Self {
        let base_url = std::env::var(MAIN_DATABASE).unwrap();
        let mut parsed = Url::parse(&base_url).unwrap();
        parsed.set_path("/postgres");
        let admin_url = parsed.to_string();

        let suffix = &access::random_token().unwrap()[..16];
        let db_name = format!("oc_ian87_{suffix}");
        let admin_pool = PgPool::connect(&admin_url).await.unwrap();
        sqlx::query(&format!(r#"CREATE DATABASE "{db_name}""#))
            .execute(&admin_pool)
            .await
            .unwrap();
        admin_pool.close().await;

        let mut db_parsed = Url::parse(&base_url).unwrap();
        db_parsed.set_path(&format!("/{db_name}"));
        let pool = PgPool::connect(db_parsed.as_str()).await.unwrap();
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();

        Self {
            pool,
            admin_url,
            db_name,
        }
    }

    async fn cleanup(self) {
        self.pool.close().await;
        if let Ok(admin_pool) = PgPool::connect(&self.admin_url).await {
            let _ = sqlx::query(
                "SELECT pg_terminate_backend(pid)
                 FROM pg_stat_activity
                 WHERE datname = $1 AND pid <> pg_backend_pid()",
            )
            .bind(&self.db_name)
            .execute(&admin_pool)
            .await;
            let _ = sqlx::query(&format!(r#"DROP DATABASE IF EXISTS "{}""#, self.db_name))
                .execute(&admin_pool)
                .await;
            admin_pool.close().await;
        }
    }
}

async fn with_isolated_db<F, Fut>(body: F)
where
    F: FnOnce(PgPool) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let db = IsolatedDb::create().await;
    let pool = db.pool.clone();
    let result = AssertUnwindSafe(body(pool)).catch_unwind().await;
    db.cleanup().await;
    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}

async fn counting_github_source() -> (Url, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let requests = Arc::new(AtomicUsize::new(0));
    let c1 = Arc::clone(&requests);
    let c2 = Arc::clone(&requests);
    let c3 = Arc::clone(&requests);
    let c4 = Arc::clone(&requests);
    let c5 = Arc::clone(&requests);
    let c6 = Arc::clone(&requests);

    let server = Router::new()
        .route(
            "/app/installations/2/access_tokens",
            post(move || {
                let counter = Arc::clone(&c1);
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::CREATED,
                        Json(json!({"token": "synthetic-installation-token"})),
                    )
                }
            }),
        )
        .route(
            "/installation/repositories",
            get(move || {
                let counter = Arc::clone(&c2);
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Json(json!({"total_count": 1, "repositories": [
                        {"id": FIXTURE_REPOSITORY_ID, "full_name": "example/app"}
                    ]}))
                }
            }),
        )
        .route(
            "/graphql",
            post(move || {
                let counter = Arc::clone(&c3);
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Json(fake_listing::page(
                        1,
                        vec![fake_listing::pull(
                            746,
                            FIXTURE_PULL_REQUEST.into(),
                            (FIXTURE_REPOSITORY_ID, "example/app"),
                            "2026-01-01T00:04:00Z",
                            Some("2026-01-01T00:03:00Z"),
                        )],
                        false,
                    ))
                }
            }),
        )
        .route(
            "/repos/example/app/pulls/10",
            get(move || {
                let counter = Arc::clone(&c4);
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Json(json!({
                        "id": 746,
                        "number": FIXTURE_PULL_REQUEST,
                        "base": {"repo": {"id": FIXTURE_REPOSITORY_ID, "full_name": "example/app"}},
                        "head": {"sha": "abcdef0123abcdef0123abcdef0123abcdef0123"},
                        "user": {"id": 1},
                        "merged": true,
                        "merged_at": "2026-01-01T00:03:00Z"
                    }))
                }
            }),
        )
        .route(
            "/repos/example/app/pulls/10/reviews",
            get(move || {
                let counter = Arc::clone(&c5);
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Json(json!([{
                        "id": 5,
                        "commit_id": "abcdef0123abcdef0123abcdef0123abcdef0123",
                        "user": {"id": 2},
                        "submitted_at": "2026-01-01T00:01:00Z",
                        "state": "APPROVED"
                    }]))
                }
            }),
        )
        .route(
            "/repos/example/app/issues/10/events",
            get(move || {
                let counter = Arc::clone(&c6);
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Json(json!([]))
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, server).await.unwrap();
    });
    (api, requests, handle)
}

fn github_connection_value(workspace: &str, api: &Url) -> Connection {
    let key = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .unwrap();
    assert!(key.status.success());
    Connection::fixture(
        workspace.to_owned(),
        AppCredentials::new(
            NonZeroU64::new(1).unwrap(),
            NonZeroU64::new(2).unwrap(),
            &key.stdout,
        )
        .unwrap(),
        GitHubTransport::with_api(api.clone()).unwrap(),
    )
}

fn github_connection(workspace: &str, api: &Url) -> Arc<Connection> {
    Arc::new(github_connection_value(workspace, api))
}

async fn oidc_session_as(
    pool: &PgPool,
    access_policy: &AccessPolicy,
    workspace: &str,
    member: &str,
    role: Role,
    presets: &[Preset],
) -> String {
    let policy = access_policy.oidc.as_ref().unwrap();
    let mut tx = pool.begin().await.unwrap();
    access::grant(&mut tx, workspace, member, role, None)
        .await
        .unwrap();
    if role == Role::Operator && !presets.is_empty() {
        sqlx::query(
            "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(workspace)
        .bind(member)
        .bind(presets)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    crate::oidc_store::link(&mut tx, workspace, member, &policy.issuer, member)
        .await
        .unwrap();
    let token = access::random_token().unwrap();
    let digest = access::digest_token(&token).unwrap();
    sqlx::query(
        "INSERT INTO sessions (digest, workspace_id, member_id, authentication_method, identity_issuer,
                               identity_subject, identity_acr, oidc_generation)
         VALUES ($1, $2, $3, 'oidc', $4, $3, $5, $6)",
    )
    .bind(digest.as_slice())
    .bind(workspace)
    .bind(member)
    .bind(&policy.issuer)
    .bind(&policy.acr)
    .bind(policy.generation)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    access_policy.cookie(&token, 3600)[0]
        .1
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn preview_sign_in_as(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    role: Role,
    presets: &[Preset],
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    if role == Role::Operator && !presets.is_empty() {
        sqlx::query(
            "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(workspace)
        .bind(member)
        .bind(presets)
        .execute(pool)
        .await
        .unwrap();
    }
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn send(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie);
    let body = match body {
        Some(value) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn restored_install_pauses_collection_blocks_provider_requests_and_confirms_admin_only() {
    with_isolated_db(|pool| async move {
        let generation = crate::oidc_store::activate_policy(&pool, Some(b"ian87-oidc"), false)
            .await
            .unwrap()
            .unwrap();
        let mut access_policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
        access_policy.oidc = Some(OidcSessionPolicy {
            issuer: "https://issuer.ian87.example".to_owned(),
            acr: "urn:ian87:mfa".to_owned(),
            generation,
        });

        let workspace = access::random_token().unwrap();
        let other_workspace = access::random_token().unwrap();
        let (api, requests, source_task) = counting_github_source().await;
        let connection = github_connection(&workspace, &api);
        let state = AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: access_policy.clone(),
            oidc: None,
            github: Some(Arc::clone(&connection) as Arc<dyn std::any::Any + Send + Sync>),
        };
        let app = crate::app(state.clone(), Path::new("unused"));

        let admin = oidc_session_as(
            &pool,
            &access_policy,
            &workspace,
            "admin",
            Role::Operator,
            &[Preset::Administrator],
        )
        .await;
        let manager = oidc_session_as(
            &pool,
            &access_policy,
            &workspace,
            "manager",
            Role::Operator,
            &[Preset::ComplianceManager],
        )
        .await;
        let owner = oidc_session_as(
            &pool,
            &access_policy,
            &workspace,
            "owner",
            Role::Operator,
            &[Preset::ControlOwner],
        )
        .await;
        let contributor = oidc_session_as(
            &pool,
            &access_policy,
            &workspace,
            "contributor",
            Role::Operator,
            &[Preset::Contributor],
        )
        .await;
        let reviewer = oidc_session_as(
            &pool,
            &access_policy,
            &workspace,
            "reviewer",
            Role::Reviewer,
            &[],
        )
        .await;
        let tester = oidc_session_as(
            &pool,
            &access_policy,
            &workspace,
            "tester",
            Role::Tester,
            &[],
        )
        .await;
        let participant = oidc_session_as(
            &pool,
            &access_policy,
            &workspace,
            "participant",
            Role::Participant,
            &[],
        )
        .await;
        let other_admin = oidc_session_as(
            &pool,
            &access_policy,
            &other_workspace,
            "other-admin",
            Role::Operator,
            &[Preset::Administrator],
        )
        .await;

        // Configure overdue schedules across GitHub, Okta, and Rippling before marking restored.
        sqlx::query(
            "INSERT INTO github_check_schedules
                 (workspace_id, installation_id, repository_id, start_at, interval_hours, enabled, next_due_at)
             VALUES ($1, 2, $2, '2026-01-01T00:00:00Z', 6, true, '2026-01-01T06:00:00Z')",
        )
        .bind(&workspace)
        .bind(FIXTURE_REPOSITORY_ID as i64)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO okta_check_schedules
                 (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
             VALUES ($1, 6, true, '2026-01-01T00:00:00Z', 'admin')",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO rippling_check_schedules
                 (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
             VALUES ($1, 6, true, '2026-01-01T00:00:00Z', 'admin')",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

        // Mark database restored from backup at T and run startup reconciliation.
        let backup_taken_at: DateTime<Utc> = "2026-12-06T18:30:00Z".parse().unwrap();
        let backup_digest = "b".repeat(64);
        {
            let mut tx = pool.begin().await.unwrap();
            installation_identity::mark_restored(&mut tx, backup_taken_at, Some(&backup_digest))
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
        let reconciled = installation_identity::reconcile_on_startup(&pool, ORIGIN)
            .await
            .unwrap();
        assert_eq!(reconciled.mode, InstallationMode::Unconfirmed);
        assert!(reconciled.collection_paused);
        assert_eq!(reconciled.restored_from_backup_at, Some(backup_taken_at));
        assert_eq!(
            reconciled.source_backup_digest.as_deref(),
            Some(format!("sha256:{backup_digest}").as_str())
        );

        // Background schedulers must claim nothing and make zero HTTP calls while paused.
        let catch_up = crate::github_schedule::settings().unwrap();
        assert!(!crate::github_schedule::run_once(&state, &catch_up).await.unwrap());
        assert!(crate::okta_connector::claim_due(&pool, &workspace).await.unwrap().is_none());
        assert!(crate::rippling::claim_due(&pool, &workspace).await.unwrap().is_none());
        let dns = crate::email_domain::system_resolver();
        assert!(
            !crate::email_domain::schedule::run_once(&pool, dns.as_ref())
                .await
                .unwrap()
        );
        assert_eq!(
            crate::control_register::evidence_schedule::job::run_for(&pool, None, Some(&workspace))
                .await
                .unwrap(),
            0
        );
        assert_eq!(requests.load(Ordering::SeqCst), 0);

        // Interactive provider-calling endpoints refuse with 409 collection_paused (after auth/role!).
        let (status, body) = send(
            &app,
            Method::POST,
            "/api/connectors/github/verify",
            &admin,
            Some(json!({ "workspaceId": workspace, "memberId": "admin" })),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["error"], "collection_paused");

        let (status, body) = send(
            &app,
            Method::POST,
            "/api/connectors/github/capture",
            &admin,
            Some(json!({ "workspaceId": workspace, "pullRequest": FIXTURE_PULL_REQUEST })),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["error"], "collection_paused");

        // Role guard still takes precedence over collection_paused for unauthorized roles.
        let (status, body) = send(
            &app,
            Method::POST,
            "/api/connectors/github/verify",
            &reviewer,
            Some(json!({ "workspaceId": workspace, "memberId": "reviewer" })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "role_not_allowed");

        // Live setup-check skips connector probes without calling GitHub while paused.
        let live_target = Target {
            origin: ORIGIN.to_owned(),
            public_demo: false,
            oidc: Setup::Disabled,
            github: Setup::Ready(github_connection_value(&workspace, &api)),
            google: Setup::Disabled,
            google_cloud: Setup::Disabled,
            aws: Ok(None),
            prowler_workspace: Setup::Disabled,
            azure: Setup::Disabled,
            entra: ConnectorSetup::Disabled,
            okta: ConnectorSetup::Disabled,
            rippling: ConnectorSetup::Disabled,
            evidence_directory: None,
            thresholds: Thresholds {
                tls_warning_days: Threshold::Unset,
                clock_skew_seconds: Threshold::Unset,
                min_free_mebibytes: Threshold::Unset,
            },
        };
        let live_report = live::run(&live_target, Some(&pool), Scope::Installation).await;
        let gh_probe = live_report
            .probes
            .iter()
            .find(|probe| probe.id == ProbeId::GithubApp)
            .expect("paused live check should report a skipped GitHub probe");
        assert_eq!(gh_probe.status, Status::Skipped);
        assert_eq!(gh_probe.code, "collection_paused");
        assert_eq!(requests.load(Ordering::SeqCst), 0);

        // Non-administrators cannot read or confirm installation identity.
        for (cookie, member_id) in [
            (&manager, "manager"),
            (&owner, "owner"),
            (&contributor, "contributor"),
            (&reviewer, "reviewer"),
            (&tester, "tester"),
            (&participant, "participant"),
        ] {
            let (status, body) =
                send(&app, Method::GET, "/api/installation/identity", cookie, None).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "GET denied for {member_id}");
            assert_eq!(body["error"], "role_not_allowed");

            let (status, body) = send(
                &app,
                Method::POST,
                "/api/installation/identity",
                cookie,
                Some(json!({
                    "workspaceId": workspace,
                    "memberId": member_id,
                    "mode": "production"
                })),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "POST denied for {member_id}");
            assert_eq!(body["error"], "role_not_allowed");
        }

        // Cross-workspace confirmation returns 404; mismatched memberId returns 403.
        let (status, _) = send(
            &app,
            Method::POST,
            "/api/installation/identity",
            &other_admin,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "other-admin",
                "mode": "production"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (status, body) = send(
            &app,
            Method::POST,
            "/api/installation/identity",
            &admin,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "someone-else",
                "mode": "production"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "session_binding_mismatch");

        // Administrator reads paused identity with backup timestamp.
        let (status, body) =
            send(&app, Method::GET, "/api/installation/identity", &admin, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["identity"]["mode"], "unconfirmed");
        assert_eq!(body["identity"]["collectionPaused"], true);
        assert_eq!(
            body["identity"]["restoredFromBackupAt"],
            "2026-12-06T18:30:00Z"
        );

        // Confirming `drill` keeps collection paused and preserves zero provider requests.
        let (status, body) = send(
            &app,
            Method::POST,
            "/api/installation/identity",
            &admin,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "admin",
                "mode": "drill"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["identity"]["mode"], "drill");
        assert_eq!(body["identity"]["collectionPaused"], true);
        assert_eq!(body["identity"]["confirmedBy"], "admin");

        assert!(!crate::github_schedule::run_once(&state, &catch_up).await.unwrap());
        let (status, body) = send(
            &app,
            Method::POST,
            "/api/connectors/github/verify",
            &admin,
            Some(json!({ "workspaceId": workspace, "memberId": "admin" })),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["error"], "collection_paused");
        assert_eq!(requests.load(Ordering::SeqCst), 0);

        // Confirming `production` unpauses collection and allows provider requests.
        let (status, body) = send(
            &app,
            Method::POST,
            "/api/installation/identity",
            &admin,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "admin",
                "mode": "production"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["identity"]["mode"], "production");
        assert_eq!(body["identity"]["collectionPaused"], false);

        // Activity records `installation_identity_confirmed`.
        let (status, activity) =
            send(&app, Method::GET, "/api/workspace/activity", &admin, None).await;
        assert_eq!(status, StatusCode::OK);
        let events = activity["events"].as_array().unwrap();
        assert!(
            events
                .iter()
                .any(|event| event["kind"] == "installation_identity_confirmed"),
            "Activity feed did not contain installation_identity_confirmed: {activity}"
        );

        // Manual capture now reaches the synthetic GitHub source.
        let (status, _) = send(
            &app,
            Method::POST,
            "/api/connectors/github/capture",
            &admin,
            Some(json!({ "workspaceId": workspace, "pullRequest": FIXTURE_PULL_REQUEST })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(requests.load(Ordering::SeqCst) > 0);

        source_task.abort();
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn startup_reconciliation_pauses_unassisted_clone_on_fingerprint_change() {
    with_isolated_db(|pool| async move {
        // Fresh database initializes as production.
        let first = installation_identity::reconcile_on_startup(&pool, "http://127.0.0.1:3000")
            .await
            .unwrap();
        assert_eq!(first.mode, InstallationMode::Production);
        assert!(!first.collection_paused);

        // Restarting with the same origin stays production.
        let same = installation_identity::reconcile_on_startup(&pool, "http://127.0.0.1:3000")
            .await
            .unwrap();
        assert_eq!(same.mode, InstallationMode::Production);
        assert!(!same.collection_paused);

        // Starting the same database under a different APP_ORIGIN (unassisted clone) pauses collection.
        let cloned = installation_identity::reconcile_on_startup(&pool, "https://drill.example")
            .await
            .unwrap();
        assert_eq!(cloned.mode, InstallationMode::Unconfirmed);
        assert!(cloned.collection_paused);
        assert!(cloned.restored_from_backup_at.is_some());

        // Legacy staging table `_open_compliance_pending_restore` is drained into `installation_identity`.
        let legacy_taken_at: DateTime<Utc> = "2026-12-05T11:22:33Z".parse().unwrap();
        let legacy_digest = "c".repeat(64);
        sqlx::query(
            "CREATE TABLE public._open_compliance_pending_restore (
                 backup_taken_at timestamptz,
                 source_backup_digest text,
                 recorded_at timestamptz NOT NULL DEFAULT statement_timestamp()
             )",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO public._open_compliance_pending_restore (backup_taken_at, source_backup_digest)
             VALUES ($1, $2)",
        )
        .bind(legacy_taken_at)
        .bind(&legacy_digest)
        .execute(&pool)
        .await
        .unwrap();

        let drained = installation_identity::reconcile_on_startup(&pool, "https://drill.example")
            .await
            .unwrap();
        assert_eq!(drained.mode, InstallationMode::Unconfirmed);
        assert!(drained.collection_paused);
        assert_eq!(drained.restored_from_backup_at, Some(legacy_taken_at));
        assert_eq!(
            drained.source_backup_digest.as_deref(),
            Some(format!("sha256:{legacy_digest}").as_str())
        );
        let staging_exists: bool = sqlx::query_scalar(
            "SELECT to_regclass('public._open_compliance_pending_restore') IS NOT NULL",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(!staging_exists);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn restore_drill_records_appear_in_activity_attach_to_controls_and_refuse_reviewers() {
    let pool = PgPool::connect(&std::env::var(MAIN_DATABASE).unwrap())
        .await
        .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state, Path::new("unused"));

    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let admin = preview_sign_in_as(
        &pool,
        &app,
        &workspace,
        "admin",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let manager = preview_sign_in_as(
        &pool,
        &app,
        &workspace,
        "manager",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let owner = preview_sign_in_as(
        &pool,
        &app,
        &workspace,
        "owner",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let other_owner = preview_sign_in_as(
        &pool,
        &app,
        &workspace,
        "other-owner",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let contributor = preview_sign_in_as(
        &pool,
        &app,
        &workspace,
        "contributor",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let reviewer =
        preview_sign_in_as(&pool, &app, &workspace, "reviewer", Role::Reviewer, &[]).await;
    let other_admin = preview_sign_in_as(
        &pool,
        &app,
        &other_workspace,
        "other-admin",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;

    // Create two controls owned by `owner`.
    let (status, ctrl_body) = send(
        &app,
        Method::POST,
        "/api/controls",
        &manager,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "drill-ctrl-1",
            "title": "Database restore drill",
            "objective": "Prove backups restore cleanly without duplicate collection.",
            "scope": "Primary PostgreSQL database",
            "ownerMemberId": "owner",
            "applicability": "applicable",
            "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let control_id = ctrl_body["control"]["id"].as_str().unwrap().to_owned();
    assert_eq!(ctrl_body["control"]["freshness"]["state"], "never_provided");

    let (status, ctrl2_body) = send(
        &app,
        Method::POST,
        "/api/controls",
        &manager,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "drill-ctrl-2",
            "title": "Failing drill control",
            "objective": "Ensure failing drills do not mark control evidence current.",
            "scope": "Secondary drill check",
            "ownerMemberId": "owner",
            "applicability": "applicable",
            "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let control2_id = ctrl2_body["control"]["id"].as_str().unwrap().to_owned();

    // Record a passing restore drill as administrator (with uppercase/whitespace digest & notes).
    let digest_hex = "d".repeat(64);
    let passing_report = RecoveryVerificationReport {
        database: RecoveryDatabaseState::Current,
        transient_sign_in: RecoveryTransientSignIn::Absent,
        private_evidence: RecoveryPrivateEvidence::Verified,
    };
    let drill_payload = json!({
        "workspaceId": workspace,
        "memberId": "admin",
        "requestId": "drill-req-1",
        "performedAt": "2026-12-07T09:15:00Z",
        "sourceBackupDigest": format!("  SHA256:{}  ", digest_hex.to_uppercase()),
        "verifyRecoveryResult": passing_report,
        "durationSeconds": 185,
        "notes": "  Isolated restore verified and confirmed as drill.  "
    });
    let (status, drill_body) = send(
        &app,
        Method::POST,
        "/api/recovery/drills",
        &admin,
        Some(drill_payload.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let drill_id = drill_body["drill"]["id"].as_str().unwrap().to_owned();
    assert_eq!(drill_body["drill"]["verifyRecoveryPassed"], true);
    assert_eq!(
        drill_body["drill"]["sourceBackupDigest"],
        format!("sha256:{digest_hex}")
    );
    assert_eq!(drill_body["drill"]["durationSeconds"], 185);
    assert_eq!(
        drill_body["drill"]["notes"],
        "Isolated restore verified and confirmed as drill."
    );
    assert_eq!(drill_body["drill"]["performedBy"]["id"], "admin");

    // Idempotent replay returns 200; reusing requestId with different payload returns 409.
    let (status, replay) = send(
        &app,
        Method::POST,
        "/api/recovery/drills",
        &admin,
        Some(drill_payload),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay["drill"]["id"], drill_id);

    let (status, conflict) = send(
        &app,
        Method::POST,
        "/api/recovery/drills",
        &admin,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "admin",
            "requestId": "drill-req-1",
            "performedAt": "2026-12-07T09:15:00Z",
            "sourceBackupDigest": digest_hex,
            "verifyRecoveryResult": passing_report,
            "durationSeconds": 999
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(conflict["error"], "request_id_reused");

    // Negative duration and invalid digest are refused 400.
    let (status, _) = send(
        &app,
        Method::POST,
        "/api/recovery/drills",
        &admin,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "admin",
            "requestId": "drill-req-bad-dur",
            "performedAt": "2026-12-07T09:15:00Z",
            "sourceBackupDigest": digest_hex,
            "verifyRecoveryResult": passing_report,
            "durationSeconds": -1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Record a failing restore drill (transient sign-in present -> verifyRecoveryPassed == false).
    let failing_report = RecoveryVerificationReport {
        database: RecoveryDatabaseState::Current,
        transient_sign_in: RecoveryTransientSignIn::Present,
        private_evidence: RecoveryPrivateEvidence::NotReferenced,
    };
    let (status, failed_body) = send(
        &app,
        Method::POST,
        "/api/recovery/drills",
        &admin,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "admin",
            "requestId": "drill-req-fail",
            "performedAt": "2026-12-07T10:00:00Z",
            "sourceBackupDigest": "e".repeat(64),
            "verifyRecoveryResult": failing_report,
            "durationSeconds": 60
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let failed_drill_id = failed_body["drill"]["id"].as_str().unwrap().to_owned();
    assert_eq!(failed_body["drill"]["verifyRecoveryPassed"], false);

    // Drill appears in Workspace Activity with structured restoreDrill details.
    let (status, activity) = send(&app, Method::GET, "/api/workspace/activity", &admin, None).await;
    assert_eq!(status, StatusCode::OK);
    let drill_event = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| {
            event["kind"] == "restore_drill_recorded"
                && event["restoreDrill"]["id"].as_str() == Some(drill_id.as_str())
        })
        .expect("Workspace Activity should include restore_drill_recorded with restoreDrill");
    assert_eq!(drill_event["restoreDrill"]["verifyRecoveryPassed"], true);
    assert_eq!(drill_event["restoreDrill"]["durationSeconds"], 185);
    assert_eq!(
        drill_event["restoreDrill"]["sourceBackupDigest"],
        format!("sha256:{digest_hex}")
    );

    // ControlOwner can list and read restore drills, and attach them to their own control.
    let (status, list) = send(&app, Method::GET, "/api/recovery/drills", &owner, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        list["drills"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["id"] == drill_id)
    );
    let (status, detail) = send(
        &app,
        Method::GET,
        &format!("/api/recovery/drills/{drill_id}"),
        &owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["drill"]["id"], drill_id);

    // Another ControlOwner who does NOT own this control is refused attachment.
    let (status, body) = send(
        &app,
        Method::POST,
        &format!("/api/controls/{control_id}/restore-drills"),
        &other_owner,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "other-owner",
            "restoreDrillId": drill_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "role_not_allowed");

    // ControlOwner attaches the passing drill to their control (idempotent on replay).
    let (status, link) = send(
        &app,
        Method::POST,
        &format!("/api/controls/{control_id}/restore-drills"),
        &owner,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "owner",
            "restoreDrillId": drill_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(link["link"]["restoreDrillId"], drill_id);
    assert_eq!(link["link"]["verifyRecoveryPassed"], true);

    let (status, replay_link) = send(
        &app,
        Method::POST,
        &format!("/api/controls/{control_id}/restore-drills"),
        &owner,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "owner",
            "restoreDrillId": drill_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay_link["link"]["id"], link["link"]["id"]);

    let (status, attached_page) = send(
        &app,
        Method::GET,
        &format!("/api/controls/{control_id}/restore-drills"),
        &owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(attached_page["links"].as_array().unwrap().len(), 1);
    assert_eq!(attached_page["links"][0]["restoreDrillId"], drill_id);

    // Attach failing drill to control 2.
    let (status, _) = send(
        &app,
        Method::POST,
        &format!("/api/controls/{control2_id}/restore-drills"),
        &owner,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "owner",
            "restoreDrillId": failed_drill_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Control 1 (passing drill) now has `freshness.state == "current"` dated 2026-12-07;
    // Control 2 (failing drill only) stays `never_provided`.
    let (status, controls) = send(&app, Method::GET, "/api/controls", &owner, None).await;
    assert_eq!(status, StatusCode::OK);
    let items = controls["controls"].as_array().unwrap();
    let ctrl1 = items.iter().find(|c| c["id"] == control_id).unwrap();
    assert_eq!(ctrl1["freshness"]["state"], "current");
    assert_eq!(ctrl1["freshness"]["date"], "2026-12-07");
    let ctrl2 = items.iter().find(|c| c["id"] == control2_id).unwrap();
    assert_eq!(ctrl2["freshness"]["state"], "never_provided");

    // Cross-workspace administrator gets byte-identical 404 for foreign vs missing IDs.
    let (foreign_status, foreign_body) = send(
        &app,
        Method::GET,
        &format!("/api/recovery/drills/{drill_id}"),
        &other_admin,
        None,
    )
    .await;
    let (missing_status, missing_body) = send(
        &app,
        Method::GET,
        "/api/recovery/drills/999999999",
        &other_admin,
        None,
    )
    .await;
    assert_eq!(foreign_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_body, missing_body);

    let other_manager = preview_sign_in_as(
        &pool,
        &app,
        &other_workspace,
        "other-manager",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let (status, other_ctrl_body) = send(
        &app,
        Method::POST,
        "/api/controls",
        &other_manager,
        Some(json!({
            "workspaceId": other_workspace,
            "memberId": "other-manager",
            "requestId": "other-ctrl-1",
            "title": "Other workspace control",
            "objective": "Verify cross-workspace drill attachment is refused identically.",
            "scope": "Other workspace",
            "ownerMemberId": "other-manager",
            "applicability": "applicable",
            "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let other_ctrl_id = other_ctrl_body["control"]["id"].as_str().unwrap();

    // Attaching a foreign drill to own control gives byte-identical 404 vs missing drill ID.
    let (foreign_drill_status, foreign_drill_body) = send(
        &app,
        Method::POST,
        &format!("/api/controls/{other_ctrl_id}/restore-drills"),
        &other_manager,
        Some(json!({
            "workspaceId": other_workspace,
            "memberId": "other-manager",
            "restoreDrillId": drill_id
        })),
    )
    .await;
    let (missing_drill_status, missing_drill_body) = send(
        &app,
        Method::POST,
        &format!("/api/controls/{other_ctrl_id}/restore-drills"),
        &other_manager,
        Some(json!({
            "workspaceId": other_workspace,
            "memberId": "other-manager",
            "restoreDrillId": "999999999"
        })),
    )
    .await;
    assert_eq!(foreign_drill_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_drill_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_drill_body, missing_drill_body);

    // Attaching to a foreign control gives byte-identical 404 vs missing control ID.
    let (foreign_ctrl_status, foreign_ctrl_body) = send(
        &app,
        Method::POST,
        &format!("/api/controls/{control_id}/restore-drills"),
        &other_manager,
        Some(json!({
            "workspaceId": other_workspace,
            "memberId": "other-manager",
            "restoreDrillId": "999999999"
        })),
    )
    .await;
    let (missing_ctrl_status, missing_ctrl_body) = send(
        &app,
        Method::POST,
        "/api/controls/999999999/restore-drills",
        &other_manager,
        Some(json!({
            "workspaceId": other_workspace,
            "memberId": "other-manager",
            "restoreDrillId": "999999999"
        })),
    )
    .await;
    assert_eq!(foreign_ctrl_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_ctrl_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_ctrl_body, missing_ctrl_body);

    // Contributor and Reviewer are refused on every restore-drill & activity path.
    for (cookie, member_id) in [(&reviewer, "reviewer"), (&contributor, "contributor")] {
        for path in [
            "/api/recovery/drills".to_owned(),
            format!("/api/recovery/drills/{drill_id}"),
            format!("/api/controls/{control_id}/restore-drills"),
            "/api/workspace/activity".to_owned(),
        ] {
            let (status, body) = send(&app, Method::GET, &path, cookie, None).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{member_id} should be refused GET {path}"
            );
            assert_eq!(body["error"], "role_not_allowed");
        }
        let (status, body) = send(
            &app,
            Method::POST,
            "/api/recovery/drills",
            cookie,
            Some(json!({
                "workspaceId": workspace,
                "memberId": member_id,
                "requestId": "denied-drill",
                "performedAt": "2026-12-07T09:15:00Z",
                "sourceBackupDigest": digest_hex,
                "verifyRecoveryResult": passing_report,
                "durationSeconds": 10
            })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "role_not_allowed");

        let (status, body) = send(
            &app,
            Method::POST,
            &format!("/api/controls/{control_id}/restore-drills"),
            cookie,
            Some(json!({
                "workspaceId": workspace,
                "memberId": member_id,
                "restoreDrillId": drill_id
            })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "role_not_allowed");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn checkpoint_regression_after_restore_creates_no_duplicate_check_revisions() {
    with_isolated_db(|pool| async move {
        let workspace = access::random_token().unwrap();
        let (api, requests, source_task) = counting_github_source().await;
        let connection = github_connection(&workspace, &api);
        let state = AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: Some(Arc::clone(&connection) as Arc<dyn std::any::Any + Send + Sync>),
        };
        let app = crate::app(state, Path::new("unused"));
        let admin = preview_sign_in_as(
            &pool,
            &app,
            &workspace,
            "admin",
            Role::Operator,
            &[Preset::Administrator, Preset::ControlOwner],
        )
        .await;

        let window_body = json!({
            "workspaceId": workspace,
            "memberId": "admin",
            "from": "2026-01-01T00:00:00Z",
            "until": "2026-01-01T01:00:00Z"
        });
        let (status, first_run) = send(
            &app,
            Method::POST,
            "/api/connectors/github/window",
            &admin,
            Some(window_body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "initial window collection failed: {first_run}");
        assert_eq!(first_run["captured"], 1);
        let check_ids: Vec<String> = sqlx::query_scalar(
            "SELECT id FROM checks WHERE workspace_id = $1 ORDER BY id",
        )
        .bind(&workspace)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(check_ids.len(), 1);
        let check_id = &check_ids[0];
        let requests_after_first = requests.load(Ordering::SeqCst);
        assert!(requests_after_first > 0);

        let (status, review_before) = send(
            &app,
            Method::GET,
            &format!("/api/checks/{check_id}/review"),
            &admin,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let digest_before = review_before["evidenceRevisionDigest"]
            .as_str()
            .unwrap()
            .to_owned();
        let checks_before: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT id, checked_at::text, status::text FROM checks WHERE workspace_id = $1 ORDER BY id",
        )
        .bind(&workspace)
        .fetch_all(&pool)
        .await
        .unwrap();
        let captures_before: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM github_change_captures WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();

        // Simulate restoring a backup whose checkpoint moved backwards (deleting the run record so
        // the collector must actually re-query GitHub for the exact same time window).
        sqlx::query(
            "UPDATE github_collection_checkpoints
             SET checkpoint = '2026-01-01T00:00:00Z'
             WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("DELETE FROM github_collection_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();
        {
            let mut tx = pool.begin().await.unwrap();
            installation_identity::mark_restored(
                &mut tx,
                "2026-01-01T00:00:00Z".parse().unwrap(),
                Some(&"f".repeat(64)),
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }

        // Collection is blocked while restored DB is unconfirmed.
        let (status, paused) = send(
            &app,
            Method::POST,
            "/api/connectors/github/window",
            &admin,
            Some(window_body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(paused["error"], "collection_paused");
        assert_eq!(requests.load(Ordering::SeqCst), requests_after_first);

        // Confirm production and re-collect the regressed window.
        let (status, _) = send(
            &app,
            Method::POST,
            "/api/installation/identity",
            &admin,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "admin",
                "mode": "production"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, second_run) = send(
            &app,
            Method::POST,
            "/api/connectors/github/window",
            &admin,
            Some(window_body),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "re-collection after checkpoint regression failed: {second_run}");
        assert_eq!(second_run["captured"], 1);
        assert!(
            requests.load(Ordering::SeqCst) > requests_after_first,
            "re-collection should actually query the source after checkpoint regression"
        );

        let checks_after: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT id, checked_at::text, status::text FROM checks WHERE workspace_id = $1 ORDER BY id",
        )
        .bind(&workspace)
        .fetch_all(&pool)
        .await
        .unwrap();
        let captures_after: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM github_change_captures WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        let (status, review_after) = send(
            &app,
            Method::GET,
            &format!("/api/checks/{check_id}/review"),
            &admin,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let digest_after = review_after["evidenceRevisionDigest"]
            .as_str()
            .unwrap()
            .to_owned();

        assert_eq!(checks_after, checks_before, "re-collecting after checkpoint regression must not duplicate checks");
        assert_eq!(captures_after, captures_before, "re-collecting must not duplicate capture rows");
        assert_eq!(digest_after, digest_before, "re-collecting must not produce a new check revision digest");

        source_task.abort();
    })
    .await;
}
