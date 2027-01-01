//! Integration tests for IAN-87:
//! - Restored/cloned installations pause all collection (zero provider requests) until confirmed.
//! - Confirming `drill` keeps collection paused; confirming `production` resumes collection.
//! - Only workspace administrators can read/confirm installation identity via API.
//! - Restore-drill records appear in Workspace Activity, attach as control evidence (counting
//!   toward control freshness when passing), and are refused to reviewers across every path.
//! - Checkpoint regression after restore creates zero duplicate check revisions on re-collection.

use std::{
    num::NonZeroU64,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Extension, Json, Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Method, Request, StatusCode, header},
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use open_compliance_connectors::token_account::claim_due;
use open_compliance_core::scratch_database::ScratchDatabase;
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tokio::{net::TcpListener, sync::Barrier, task::JoinSet};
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

/// Runs `body` against an isolated disposable PostgreSQL database created on the test server and
/// unconditionally dropped via [`ScratchDatabase::run`], so singleton `installation_identity`
/// mutations never affect parallel tests running on the shared `_main` database.
async fn with_isolated_db<F, Fut>(body: F)
where
    F: FnOnce(PgPool) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let base_url = std::env::var(MAIN_DATABASE).unwrap();
    ScratchDatabase::run(
        ScratchDatabase::migrated(&base_url, &open_compliance_migrations::MIGRATOR),
        "oc_ian87",
        |pool| async move {
            body(pool).await;
        },
    )
    .await;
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
    Connection::fixture(
        workspace.to_owned(),
        AppCredentials::new(
            NonZeroU64::new(1).unwrap(),
            NonZeroU64::new(2).unwrap(),
            crate::test_support::rsa_private_key_pem(),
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
        sqlx::query(
            "INSERT INTO kandji_check_schedules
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
        assert!(claim_due::<crate::rippling::Config>(&pool, Some(&*workspace)).await.unwrap().is_none());
        assert!(claim_due::<crate::supabase::Config>(&pool, Some(&*workspace)).await.unwrap().is_none());
        assert!(claim_due::<crate::vercel::Config>(&pool, Some(&*workspace)).await.unwrap().is_none());
        assert!(claim_due::<crate::cloudflare::Config>(&pool, Some(&*workspace)).await.unwrap().is_none());
        assert!(claim_due::<crate::netlify::Config>(&pool, Some(&*workspace)).await.unwrap().is_none());
        assert!(claim_due::<crate::kandji::Config>(&pool, Some(&*workspace)).await.unwrap().is_none());
        let kandji_due_while_paused: DateTime<Utc> = sqlx::query_scalar(
            "SELECT next_due_at FROM kandji_check_schedules WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            kandji_due_while_paused,
            "2026-01-01T00:00:00Z".parse::<DateTime<Utc>>().unwrap()
        );
        assert!(claim_due::<crate::knowbe4::Config>(&pool, Some(&*workspace)).await.unwrap().is_none());
        let dns = crate::email_domain::system_resolver();
        assert!(
            !crate::email_domain::schedule::run_once(&pool, dns.as_ref())
                .await
                .unwrap()
        );
        let websites = crate::websites::public_reader();
        assert!(
            !crate::websites::schedule::run_once(&pool, websites.as_ref())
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
            github: ConnectorSetup::Ready(github_connection_value(&workspace, &api)),
            google: ConnectorSetup::Disabled,
            google_cloud: ConnectorSetup::Disabled,
            aws: Ok(None),
            prowler_workspace: Setup::Disabled,
            azure: ConnectorSetup::Disabled,
            entra: ConnectorSetup::Disabled,
            okta: ConnectorSetup::Disabled,
            rippling: ConnectorSetup::Disabled,
            jumpcloud: ConnectorSetup::Disabled,
            supabase: ConnectorSetup::Disabled,
            vercel: ConnectorSetup::Disabled,
            cloudflare: ConnectorSetup::Disabled,
            netlify: ConnectorSetup::Disabled,
            render: ConnectorSetup::Disabled,
            digitalocean: ConnectorSetup::Disabled,
            mongodb_atlas: ConnectorSetup::Disabled,
            intune: ConnectorSetup::Disabled,
            jamf_pro: ConnectorSetup::Disabled,
            kandji: ConnectorSetup::Disabled,
            fleet: ConnectorSetup::Disabled,
            personio: ConnectorSetup::Disabled,
            hibob: ConnectorSetup::Disabled,
            auth0: ConnectorSetup::Disabled,
            tailscale: ConnectorSetup::Disabled,
            sentinelone: ConnectorSetup::Disabled,
            oci: ConnectorSetup::Disabled,
            anthropic: ConnectorSetup::Disabled,
            openai: ConnectorSetup::Disabled,
            clerk: ConnectorSetup::Disabled,
            doppler: ConnectorSetup::Disabled,
            hetzner: ConnectorSetup::Disabled,
            terraform: ConnectorSetup::Disabled,
            kubernetes: ConnectorSetup::Disabled,
            sentry: ConnectorSetup::Disabled,
            posthog: ConnectorSetup::Disabled,
            notion: ConnectorSetup::Disabled,
            confluence: ConnectorSetup::Disabled,
            zendesk: ConnectorSetup::Disabled,
            azure_devops: ConnectorSetup::Disabled,
            bitbucket: ConnectorSetup::Disabled,
            gitlab: ConnectorSetup::Disabled,
            crowdstrike_falcon: ConnectorSetup::Disabled,
            microsoft_defender_endpoint: ConnectorSetup::Disabled,
            datadog: ConnectorSetup::Disabled,
            knowbe4: ConnectorSetup::Disabled,
            onepassword: ConnectorSetup::Disabled,
            pagerduty: ConnectorSetup::Disabled,
            bamboohr: ConnectorSetup::Disabled,
            deel: ConnectorSetup::Disabled,
            jira: ConnectorSetup::Disabled,
            linear: ConnectorSetup::Disabled,
            snyk: ConnectorSetup::Disabled,
            sophos_central: ConnectorSetup::Disabled,
            snowflake: ConnectorSetup::Disabled,
            tenable_vm: ConnectorSetup::Disabled,
            qualys_vmdr: ConnectorSetup::Disabled,
            evidence_directory: None,
            backup_status: None,
            malware_scanner: Ok(None),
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

        // Confirming `drill` keeps collection paused permanently for this copy and preserves zero
        // provider requests.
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
        assert!(claim_due::<crate::kandji::Config>(&pool, Some(&*workspace)).await.unwrap().is_none());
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

        // Drill mode is final: attempting to promote a drill copy to `production` is refused with
        // 409 and guidance telling the administrator to restore the backup again and confirm it
        // as production.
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
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(
            body["error"],
            installation_identity::DRILL_MODE_PERMANENT_ERROR
        );
        let message = body["message"]
            .as_str()
            .expect("drill refusal should include operator guidance message")
            .to_ascii_lowercase();
        assert!(
            message.contains("restore") && message.contains("production"),
            "drill refusal message must explain how to get a production copy: {body}"
        );

        let (status, still_drill) =
            send(&app, Method::GET, "/api/installation/identity", &admin, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(still_drill["identity"]["mode"], "drill");
        assert_eq!(still_drill["identity"]["collectionPaused"], true);
        assert_eq!(requests.load(Ordering::SeqCst), 0);

        // Re-confirming `drill` on an already-drill database stays paused cleanly.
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

        // Restoring the backup again (marking the database unconfirmed) and confirming
        // `production` unpauses collection and allows provider requests.
        {
            let mut tx = pool.begin().await.unwrap();
            installation_identity::mark_restored(&mut tx, backup_taken_at, Some(&backup_digest))
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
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

        // Resuming production lets due Kandji schedules claim again without double-claiming.
        assert!(claim_due::<crate::kandji::Config>(&pool, Some(&*workspace)).await.unwrap().is_some());
        assert!(claim_due::<crate::kandji::Config>(&pool, Some(&*workspace)).await.unwrap().is_none());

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
    let pool = crate::test_support::connect_and_migrate_env(MAIN_DATABASE).await;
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
    let admin_owner = preview_sign_in_as(
        &pool,
        &app,
        &workspace,
        "admin-owner",
        Role::Operator,
        &[Preset::Administrator, Preset::ControlOwner],
    )
    .await;
    let other_admin_owner = preview_sign_in_as(
        &pool,
        &app,
        &workspace,
        "other-admin-owner",
        Role::Operator,
        &[Preset::Administrator, Preset::ControlOwner],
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

    // Create two controls owned by `admin_owner`.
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
            "ownerMemberId": "admin-owner",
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
            "ownerMemberId": "admin-owner",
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
        encryption_secret: None,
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
        encryption_secret: None,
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

    // Workspace administrator can list and read restore drills.
    let (status, list) = send(&app, Method::GET, "/api/recovery/drills", &admin, None).await;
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
        &admin,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["drill"]["id"], drill_id);

    // A pure Administrator without control-evidence capability is refused attachment.
    let (status, body) = send(
        &app,
        Method::POST,
        &format!("/api/controls/{control_id}/restore-drills"),
        &admin,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "admin",
            "restoreDrillId": drill_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "role_not_allowed");

    // Another Administrator+ControlOwner who does NOT own this control is refused attachment.
    let (status, body) = send(
        &app,
        Method::POST,
        &format!("/api/controls/{control_id}/restore-drills"),
        &other_admin_owner,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "other-admin-owner",
            "restoreDrillId": drill_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "role_not_allowed");

    // Administrator+ControlOwner attaches the passing drill to their control (idempotent on replay).
    let (status, link) = send(
        &app,
        Method::POST,
        &format!("/api/controls/{control_id}/restore-drills"),
        &admin_owner,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "admin-owner",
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
        &admin_owner,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "admin-owner",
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
        &admin_owner,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "admin-owner",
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
        &[Preset::Administrator, Preset::ComplianceManager],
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
async fn restore_drills_require_workspace_administration_and_refuse_control_owners_and_reviewers() {
    let pool = crate::test_support::connect_and_migrate_env(MAIN_DATABASE).await;
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state, Path::new("unused"));

    let workspace = access::random_token().unwrap();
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
    let admin_owner = preview_sign_in_as(
        &pool,
        &app,
        &workspace,
        "admin-owner",
        Role::Operator,
        &[Preset::Administrator, Preset::ControlOwner],
    )
    .await;
    let control_owner = preview_sign_in_as(
        &pool,
        &app,
        &workspace,
        "control-owner",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let reviewer =
        preview_sign_in_as(&pool, &app, &workspace, "reviewer", Role::Reviewer, &[]).await;

    let (status, owner_ctrl) = send(
        &app,
        Method::POST,
        "/api/controls",
        &manager,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "access-drill-owner-ctrl",
            "title": "Owner backup control",
            "objective": "Verify non-admin control owners cannot read or attach restore drills.",
            "scope": "Primary database",
            "ownerMemberId": "control-owner",
            "applicability": "applicable",
            "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let owner_control_id = owner_ctrl["control"]["id"].as_str().unwrap().to_owned();

    let (status, admin_ctrl) = send(
        &app,
        Method::POST,
        "/api/controls",
        &manager,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "access-drill-admin-ctrl",
            "title": "Admin backup control",
            "objective": "Verify administrator with control contribution can attach restore drills.",
            "scope": "Primary database",
            "ownerMemberId": "admin-owner",
            "applicability": "applicable",
            "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let admin_control_id = admin_ctrl["control"]["id"].as_str().unwrap().to_owned();

    let digest_hex = "c".repeat(64);
    let drill_note = "Admin-only recovery verification note.";
    let passing_report = RecoveryVerificationReport {
        database: RecoveryDatabaseState::Current,
        transient_sign_in: RecoveryTransientSignIn::Absent,
        private_evidence: RecoveryPrivateEvidence::Verified,
        encryption_secret: None,
    };
    let (status, drill_body) = send(
        &app,
        Method::POST,
        "/api/recovery/drills",
        &admin,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "admin",
            "requestId": "access-drill-1",
            "performedAt": "2026-12-08T10:00:00Z",
            "sourceBackupDigest": digest_hex,
            "verifyRecoveryResult": passing_report,
            "durationSeconds": 140,
            "notes": drill_note
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let drill_id = drill_body["drill"]["id"].as_str().unwrap().to_owned();

    // ControlOwner without workspace administration is refused on listing, reading, recording, and
    // attaching drills, returning no drill data.
    for (cookie, member_id) in [(&control_owner, "control-owner"), (&reviewer, "reviewer")] {
        for path in [
            "/api/recovery/drills".to_owned(),
            format!("/api/recovery/drills/{drill_id}"),
        ] {
            let (status, body) = send(&app, Method::GET, &path, cookie, None).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{member_id} must be refused GET {path}"
            );
            assert_eq!(body["error"], "role_not_allowed");
            assert!(body.get("drills").is_none(), "no drills list on refusal");
            assert!(body.get("drill").is_none(), "no drill record on refusal");
            let text = body.to_string();
            assert!(!text.contains(&digest_hex), "no backup digest leaked");
            assert!(!text.contains(drill_note), "no drill notes leaked");
        }

        let (status, body) = send(
            &app,
            Method::POST,
            "/api/recovery/drills",
            cookie,
            Some(json!({
                "workspaceId": workspace,
                "memberId": member_id,
                "requestId": format!("denied-record-{member_id}"),
                "performedAt": "2026-12-08T11:00:00Z",
                "sourceBackupDigest": "b".repeat(64),
                "verifyRecoveryResult": passing_report,
                "durationSeconds": 45
            })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "role_not_allowed");
        assert!(body.get("drill").is_none());

        let (status, body) = send(
            &app,
            Method::POST,
            &format!("/api/controls/{owner_control_id}/restore-drills"),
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
        assert!(body.get("link").is_none());
        let text = body.to_string();
        assert!(
            !text.contains(&digest_hex),
            "no backup digest leaked on attach refusal"
        );
        assert!(
            !text.contains(drill_note),
            "no drill notes leaked on attach refusal"
        );
    }

    // Reviewer also stays refused on control-attached drill listing.
    let (status, body) = send(
        &app,
        Method::GET,
        &format!("/api/controls/{owner_control_id}/restore-drills"),
        &reviewer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "role_not_allowed");
    assert!(body.get("links").is_none());

    // Pure Administrator (without control contribution) can list/read drills but cannot attach.
    let (status, list_body) = send(&app, Method::GET, "/api/recovery/drills", &admin, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list_body["drills"].as_array().unwrap().len(), 1);
    let (status, attach_refused) = send(
        &app,
        Method::POST,
        &format!("/api/controls/{admin_control_id}/restore-drills"),
        &admin,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "admin",
            "restoreDrillId": drill_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(attach_refused["error"], "role_not_allowed");
    assert!(attach_refused.get("link").is_none());

    // Administrator who also holds control-evidence capability can attach to their own control.
    let (status, attached) = send(
        &app,
        Method::POST,
        &format!("/api/controls/{admin_control_id}/restore-drills"),
        &admin_owner,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "admin-owner",
            "restoreDrillId": drill_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(attached["link"]["restoreDrillId"], drill_id);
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

async fn logged_github_source() -> (Url, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    let log = Arc::new(Mutex::new(Vec::<String>::new()));
    let l1 = Arc::clone(&log);
    let l2 = Arc::clone(&log);

    let server = Router::new()
        .route(
            "/app/installations/2/access_tokens",
            post(move || {
                let log = Arc::clone(&l1);
                async move {
                    log.lock()
                        .unwrap()
                        .push("POST /app/installations/2/access_tokens".to_owned());
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "token": "synthetic-installation-token",
                            "permissions": {"metadata": "read", "pull_requests": "read"}
                        })),
                    )
                }
            }),
        )
        .route(
            "/installation/repositories",
            get(move || {
                let log = Arc::clone(&l2);
                async move {
                    log.lock()
                        .unwrap()
                        .push("GET /installation/repositories".to_owned());
                    Json(json!({
                        "total_count": 1,
                        "repositories": [{"id": FIXTURE_REPOSITORY_ID, "full_name": "example/app"}]
                    }))
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, server).await.unwrap();
    });
    (api, log, handle)
}

async fn logged_model_server() -> (String, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    let log = Arc::new(Mutex::new(Vec::<String>::new()));
    let captured = Arc::clone(&log);

    let server = Router::new().route(
        "/v1/chat/completions",
        post(move |headers: HeaderMap| {
            let log = Arc::clone(&captured);
            async move {
                let has_auth = headers.contains_key(header::AUTHORIZATION);
                log.lock()
                    .unwrap()
                    .push(format!("POST /v1/chat/completions auth={has_auth}"));
                Json(json!({
                    "model": "synthetic-model",
                    "choices": [{
                        "message": {
                            "content": r#"{"request":"Please share the approval record for deploy run 812.","citations":["deploy-run"]}"#
                        }
                    }]
                }))
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
    let handle = tokio::spawn(async move {
        axum::serve(listener, server).await.unwrap();
    });
    (url, log, handle)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn paused_install_blocks_github_schedule_with_zero_provider_requests() {
    with_isolated_db(|pool| async move {
        let generation = crate::oidc_store::activate_policy(&pool, Some(b"ian87-318-1"), false)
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
        let (api, request_log, source_task) = logged_github_source().await;
        let connection = github_connection(&workspace, &api);
        let state = AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: access_policy.clone(),
            oidc: None,
            github: Some(Arc::clone(&connection) as Arc<dyn std::any::Any + Send + Sync>),
        };
        let app = crate::app(state, Path::new("unused"));
        let admin = oidc_session_as(
            &pool,
            &access_policy,
            &workspace,
            "admin",
            Role::Operator,
            &[Preset::Administrator],
        )
        .await;

        let backup_taken_at: DateTime<Utc> = "2026-12-06T18:30:00Z".parse().unwrap();
        {
            let mut tx = pool.begin().await.unwrap();
            installation_identity::mark_restored(&mut tx, backup_taken_at, Some(&"a".repeat(64)))
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }

        let schedule_payload = json!({
            "workspaceId": workspace,
            "memberId": "admin",
            "intervalHours": 6,
            "enabled": true
        });

        // While unconfirmed, POST /api/connectors/github/schedule refuses with 409
        // collection_paused and sends zero HTTP requests to GitHub.
        let (status, body) = send(
            &app,
            Method::POST,
            "/api/connectors/github/schedule",
            &admin,
            Some(schedule_payload.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"], "collection_paused");
        assert!(
            request_log.lock().unwrap().is_empty(),
            "GitHub must receive zero requests while unconfirmed: {:?}",
            *request_log.lock().unwrap()
        );

        // While confirmed as drill, POST /api/connectors/github/schedule still refuses with 409
        // collection_paused and sends zero HTTP requests to GitHub.
        let (status, _) = send(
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
        let (status, body) = send(
            &app,
            Method::POST,
            "/api/connectors/github/schedule",
            &admin,
            Some(schedule_payload.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"], "collection_paused");
        assert!(
            request_log.lock().unwrap().is_empty(),
            "GitHub must receive zero requests in drill mode: {:?}",
            *request_log.lock().unwrap()
        );

        // After a fresh restore confirmed as production, the same payload succeeds and reaches
        // the synthetic GitHub server via prepare_window().
        {
            let mut tx = pool.begin().await.unwrap();
            installation_identity::mark_restored(&mut tx, backup_taken_at, Some(&"a".repeat(64)))
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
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

        let (status, body) = send(
            &app,
            Method::POST,
            "/api/connectors/github/schedule",
            &admin,
            Some(schedule_payload),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(
            !request_log.lock().unwrap().is_empty(),
            "once production is confirmed, enabling the bootstrap schedule reaches GitHub"
        );

        source_task.abort();
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn paused_install_blocks_check_draft_generation_with_zero_model_requests() {
    with_isolated_db(|pool| async move {
        let (model_url, model_log, model_task) = logged_model_server().await;
        let provider = crate::check_drafts::provider::Provider::http_fixture(
            &model_url,
            "synthetic-model",
            Some("synthetic-prod-token"),
        )
        .unwrap();

        let state = AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        };
        let app = crate::app(state, Path::new("unused")).layer(Extension(provider));

        let workspace = access::random_token().unwrap();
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
            &[Preset::ComplianceManager, Preset::ControlOwner],
        )
        .await;

        sqlx::query(
            "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
             VALUES ($1, 'draft-chk-1', 'Deploy approval', 'Requires approval', 'example/app', '2026-12-01T09:00:00Z', 'insufficient_evidence', 'Approval')",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO observations (workspace_id, id, check_id, label, detail, recorded_at, source)
             VALUES ($1, 'deploy-run', 'draft-chk-1', 'Deploy run', 'Run 812 lacked approval', '2026-12-01T08:59:00Z', 'GitHub Actions')",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

        let (status, review) = send(
            &app,
            Method::GET,
            "/api/checks/draft-chk-1/review",
            &manager,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{review}");
        let revision_digest = review["evidenceRevisionDigest"]
            .as_str()
            .unwrap()
            .to_owned();

        let backup_taken_at: DateTime<Utc> = "2026-12-06T18:30:00Z".parse().unwrap();
        {
            let mut tx = pool.begin().await.unwrap();
            installation_identity::mark_restored(&mut tx, backup_taken_at, Some(&"b".repeat(64)))
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }

        let draft_payload = json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "draft-req-1",
            "evidenceRevisionDigest": revision_digest
        });

        // While unconfirmed, POST /api/checks/{id}/drafts refuses with 409 collection_paused
        // and sends zero HTTP requests to the external model provider.
        let (status, body) = send(
            &app,
            Method::POST,
            "/api/checks/draft-chk-1/drafts",
            &manager,
            Some(draft_payload.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"], "collection_paused");
        assert!(
            model_log.lock().unwrap().is_empty(),
            "model endpoint must receive zero requests while unconfirmed: {:?}",
            *model_log.lock().unwrap()
        );

        // In drill mode, POST /api/checks/{id}/drafts stays blocked with zero requests.
        let (status, _) = send(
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
        let (status, body) = send(
            &app,
            Method::POST,
            "/api/checks/draft-chk-1/drafts",
            &manager,
            Some(draft_payload.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"], "collection_paused");
        assert!(
            model_log.lock().unwrap().is_empty(),
            "model endpoint must receive zero requests in drill mode: {:?}",
            *model_log.lock().unwrap()
        );

        // After a fresh restore confirmed as production, draft generation reaches the model server.
        {
            let mut tx = pool.begin().await.unwrap();
            installation_identity::mark_restored(&mut tx, backup_taken_at, Some(&"b".repeat(64)))
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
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

        let (status, body) = send(
            &app,
            Method::POST,
            "/api/checks/draft-chk-1/drafts",
            &manager,
            Some(draft_payload),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(
            model_log.lock().unwrap().as_slice(),
            &["POST /v1/chat/completions auth=true"]
        );

        model_task.abort();
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn paused_live_check_preserves_workspace_scoping_and_invalid_config_failures() {
    with_isolated_db(|pool| async move {
        let workspace_a = access::random_token().unwrap();
        let workspace_b = access::random_token().unwrap();
        for workspace in [&workspace_a, &workspace_b] {
            sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
                .bind(workspace)
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO workspace_members (workspace_id, member_id, role)
                 VALUES ($1, 'admin', 'operator')",
            )
            .bind(workspace)
            .execute(&pool)
            .await
            .unwrap();
        }
        {
            let mut tx = pool.begin().await.unwrap();
            installation_identity::mark_restored(
                &mut tx,
                "2026-12-06T18:30:00Z".parse().unwrap(),
                Some(&"d".repeat(64)),
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }

        let (api, request_log, source_task) = logged_github_source().await;
        let policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let okta_key_path = dir.path().join("okta.pem");
        std::fs::write(&okta_key_path, crate::test_support::rsa_private_key_pem()).unwrap();
        let okta_key_str = okta_key_path.to_str().unwrap().to_owned();

        let lookup_entries = |entries: Vec<(&'static str, String)>| {
            move |name: &str| {
                entries
                    .iter()
                    .find_map(|(k, v)| (*k == name).then(|| v.clone()))
            }
        };

        let target = Target {
            origin: ORIGIN.to_owned(),
            public_demo: false,
            oidc: Setup::Disabled,
            github: ConnectorSetup::Ready(github_connection_value(&workspace_a, &api)),
            google: ConnectorSetup::Disabled,
            google_cloud: ConnectorSetup::Invalid {
                workspace: None,
                issue: live::google_cloud::Issue::Credential,
            },
            aws: Err(crate::aws_connector::ConfigError::Invalid(
                "OPEN_COMPLIANCE_AWS_ACCOUNT_ID",
            )),
            prowler_workspace: Setup::Disabled,
            azure: ConnectorSetup::Disabled,
            // Invalid Entra config bound to workspace_a (missing tenant ID).
            entra: live::entra::load_with(
                &policy,
                lookup_entries(vec![(
                    "OPEN_COMPLIANCE_ENTRA_WORKSPACE",
                    workspace_a.clone(),
                )]),
            ),
            // Valid Okta config bound to workspace_a.
            okta: live::okta::load_with(
                &policy,
                lookup_entries(vec![
                    ("OPEN_COMPLIANCE_OKTA_WORKSPACE", workspace_a.clone()),
                    (
                        "OPEN_COMPLIANCE_OKTA_ORG_URL",
                        "https://northwind.okta.com".to_owned(),
                    ),
                    (
                        "OPEN_COMPLIANCE_OKTA_CLIENT_ID",
                        "0oanorthwind0service".to_owned(),
                    ),
                    ("OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE", okta_key_str),
                ]),
            ),
            rippling: ConnectorSetup::Disabled,
            jumpcloud: ConnectorSetup::Disabled,
            supabase: ConnectorSetup::Disabled,
            vercel: ConnectorSetup::Disabled,
            cloudflare: ConnectorSetup::Disabled,
            netlify: ConnectorSetup::Disabled,
            render: ConnectorSetup::Disabled,
            digitalocean: ConnectorSetup::Disabled,
            mongodb_atlas: ConnectorSetup::Disabled,
            intune: ConnectorSetup::Disabled,
            jamf_pro: ConnectorSetup::Disabled,
            kandji: ConnectorSetup::Disabled,
            fleet: ConnectorSetup::Disabled,
            personio: ConnectorSetup::Disabled,
            hibob: ConnectorSetup::Disabled,
            auth0: ConnectorSetup::Disabled,
            tailscale: ConnectorSetup::Disabled,
            sentinelone: ConnectorSetup::Disabled,
            oci: ConnectorSetup::Disabled,
            anthropic: ConnectorSetup::Disabled,
            openai: ConnectorSetup::Disabled,
            clerk: ConnectorSetup::Disabled,
            doppler: ConnectorSetup::Disabled,
            hetzner: ConnectorSetup::Disabled,
            terraform: ConnectorSetup::Disabled,
            kubernetes: ConnectorSetup::Disabled,
            sentry: ConnectorSetup::Disabled,
            posthog: ConnectorSetup::Disabled,
            notion: ConnectorSetup::Disabled,
            confluence: ConnectorSetup::Disabled,
            zendesk: ConnectorSetup::Disabled,
            azure_devops: ConnectorSetup::Disabled,
            bitbucket: ConnectorSetup::Disabled,
            gitlab: ConnectorSetup::Disabled,
            crowdstrike_falcon: ConnectorSetup::Disabled,
            microsoft_defender_endpoint: ConnectorSetup::Disabled,
            datadog: ConnectorSetup::Disabled,
            knowbe4: ConnectorSetup::Disabled,
            onepassword: ConnectorSetup::Disabled,
            pagerduty: ConnectorSetup::Disabled,
            bamboohr: ConnectorSetup::Disabled,
            deel: ConnectorSetup::Disabled,
            jira: ConnectorSetup::Disabled,
            linear: ConnectorSetup::Disabled,
            snyk: ConnectorSetup::Disabled,
            sophos_central: ConnectorSetup::Disabled,
            snowflake: ConnectorSetup::Disabled,
            tenable_vm: ConnectorSetup::Disabled,
            qualys_vmdr: ConnectorSetup::Disabled,
            evidence_directory: None,
            backup_status: None,
            malware_scanner: Ok(None),
            thresholds: Thresholds {
                tls_warning_days: Threshold::Unset,
                clock_skew_seconds: Threshold::Unset,
                min_free_mebibytes: Threshold::Unset,
            },
        };

        fn find_probe(report: &live::Report, id: ProbeId) -> &live::Probe {
            report
                .probes
                .iter()
                .find(|probe| probe.id == id)
                .unwrap_or_else(|| panic!("missing probe {id:?}"))
        }

        // Workspace B must NOT learn that workspace A has GitHub, Okta, or invalid Entra
        // configured, and must still report global invalid connector configs (ready: false).
        let report_b = live::run(&target, Some(&pool), Scope::Workspace(&workspace_b)).await;
        assert!(
            !report_b.ready,
            "invalid AWS/GCP configuration must keep ready=false while paused"
        );
        let gh_b = find_probe(&report_b, ProbeId::GithubApp);
        assert_eq!((gh_b.status, gh_b.code), (Status::Skipped, "not_enabled"));
        let okta_b = find_probe(&report_b, ProbeId::OktaConnection);
        assert_eq!(
            (okta_b.status, okta_b.code),
            (Status::Skipped, "not_enabled")
        );
        let entra_b = find_probe(&report_b, ProbeId::EntraConnection);
        assert_eq!(
            (entra_b.status, entra_b.code),
            (Status::Skipped, "not_enabled")
        );
        let aws_b = find_probe(&report_b, ProbeId::AwsAccount);
        assert_eq!(
            (aws_b.status, aws_b.code),
            (Status::Failed, "account_id_invalid")
        );
        let gcp_b = find_probe(&report_b, ProbeId::GoogleCloud);
        assert_eq!(
            (gcp_b.status, gcp_b.code),
            (Status::Failed, "credential_source_invalid")
        );

        // Workspace A sees collection_paused for its ready outbound connector (GitHub), ok for its
        // local-file-only connector (Okta), Failed for its invalid connectors (Entra, AWS, GCP),
        // and not_enabled for disabled ones (Rippling).
        let report_a = live::run(&target, Some(&pool), Scope::Workspace(&workspace_a)).await;
        assert!(
            !report_a.ready,
            "invalid connector configuration must keep ready=false while paused"
        );
        let gh_a = find_probe(&report_a, ProbeId::GithubApp);
        assert_eq!(
            (gh_a.status, gh_a.code),
            (Status::Skipped, "collection_paused")
        );
        let okta_a = find_probe(&report_a, ProbeId::OktaConnection);
        assert_eq!((okta_a.status, okta_a.code), (Status::Ok, "configured"));
        let entra_a = find_probe(&report_a, ProbeId::EntraConnection);
        assert_eq!(
            (entra_a.status, entra_a.code),
            (Status::Failed, "tenant_id_missing")
        );
        let aws_a = find_probe(&report_a, ProbeId::AwsAccount);
        assert_eq!(
            (aws_a.status, aws_a.code),
            (Status::Failed, "account_id_invalid")
        );
        let rippling_a = find_probe(&report_a, ProbeId::RipplingConnection);
        assert_eq!(
            (rippling_a.status, rippling_a.code),
            (Status::Skipped, "not_enabled")
        );
        assert!(
            request_log.lock().unwrap().is_empty(),
            "zero provider HTTP requests may fire while paused: {:?}",
            *request_log.lock().unwrap()
        );

        source_task.abort();
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn live_check_fails_closed_on_missing_pool_db_error_pre_0157_pending_restore_and_drift() {
    let base_url = std::env::var(MAIN_DATABASE).unwrap();
    ScratchDatabase::run(
        ScratchDatabase::migrated(&base_url, &open_compliance_migrations::MIGRATOR),
        "oc_ian87",
        |pool| async move {
            let workspace = access::random_token().unwrap();
            sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
                .bind(&workspace)
                .execute(&pool)
                .await
                .unwrap();
            let (api, request_log, source_task) = logged_github_source().await;
            let target = Target {
                origin: ORIGIN.to_owned(),
                public_demo: false,
                oidc: Setup::Disabled,
                github: ConnectorSetup::Ready(github_connection_value(&workspace, &api)),
                google: ConnectorSetup::Disabled,
                google_cloud: ConnectorSetup::Disabled,
                aws: Ok(None),
                prowler_workspace: Setup::Disabled,
                azure: ConnectorSetup::Disabled,
                entra: ConnectorSetup::Disabled,
                okta: ConnectorSetup::Disabled,
                rippling: ConnectorSetup::Disabled,
                jumpcloud: ConnectorSetup::Disabled,
                supabase: ConnectorSetup::Disabled,
                vercel: ConnectorSetup::Disabled,
                cloudflare: ConnectorSetup::Disabled,
                netlify: ConnectorSetup::Disabled,
                render: ConnectorSetup::Disabled,
                digitalocean: ConnectorSetup::Disabled,
                mongodb_atlas: ConnectorSetup::Disabled,
                intune: ConnectorSetup::Disabled,
                jamf_pro: ConnectorSetup::Disabled,
                kandji: ConnectorSetup::Disabled,
                fleet: ConnectorSetup::Disabled,
                personio: ConnectorSetup::Disabled,
                hibob: ConnectorSetup::Disabled,
                auth0: ConnectorSetup::Disabled,
                tailscale: ConnectorSetup::Disabled,
                sentinelone: ConnectorSetup::Disabled,
                oci: ConnectorSetup::Disabled,
                anthropic: ConnectorSetup::Disabled,
                openai: ConnectorSetup::Disabled,
                clerk: ConnectorSetup::Disabled,
                doppler: ConnectorSetup::Disabled,
                hetzner: ConnectorSetup::Disabled,
                terraform: ConnectorSetup::Disabled,
                kubernetes: ConnectorSetup::Disabled,
                sentry: ConnectorSetup::Disabled,
                posthog: ConnectorSetup::Disabled,
                notion: ConnectorSetup::Disabled,
                confluence: ConnectorSetup::Disabled,
                zendesk: ConnectorSetup::Disabled,
                azure_devops: ConnectorSetup::Disabled,
                bitbucket: ConnectorSetup::Disabled,
                gitlab: ConnectorSetup::Disabled,
                crowdstrike_falcon: ConnectorSetup::Disabled,
                microsoft_defender_endpoint: ConnectorSetup::Disabled,
                datadog: ConnectorSetup::Disabled,
                knowbe4: ConnectorSetup::Disabled,
                onepassword: ConnectorSetup::Disabled,
                pagerduty: ConnectorSetup::Disabled,
                bamboohr: ConnectorSetup::Disabled,
                deel: ConnectorSetup::Disabled,
                jira: ConnectorSetup::Disabled,
                linear: ConnectorSetup::Disabled,
                snyk: ConnectorSetup::Disabled,
                sophos_central: ConnectorSetup::Disabled,
                snowflake: ConnectorSetup::Disabled,
                tenable_vm: ConnectorSetup::Disabled,
                qualys_vmdr: ConnectorSetup::Disabled,
                evidence_directory: None,
                backup_status: None,
                malware_scanner: Ok(None),
                thresholds: Thresholds {
                    tls_warning_days: Threshold::Unset,
                    clock_skew_seconds: Threshold::Unset,
                    min_free_mebibytes: Threshold::Unset,
                },
            };

            let assert_paused = |report: &live::Report, label: &str| {
                let probe = report
                    .probes
                    .iter()
                    .find(|probe| probe.id == ProbeId::GithubApp)
                    .unwrap_or_else(|| panic!("{label}: missing GithubApp probe"));
                assert_eq!(
                    (probe.status, probe.code),
                    (Status::Skipped, "collection_paused"),
                    "{label}: expected fail-closed collection_paused, got {probe:?}"
                );
                assert!(
                    request_log.lock().unwrap().is_empty(),
                    "{label}: expected zero provider requests, got {:?}",
                    *request_log.lock().unwrap()
                );
            };

            // (a) Missing pool (None) fails closed.
            let report = live::run(&target, None, Scope::Installation).await;
            assert_paused(&report, "pool=None");

            // (b) Unreachable database / DB error fails closed.
            let unreachable_pool = PgPoolOptions::new()
                .acquire_timeout(Duration::from_millis(200))
                .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
                .unwrap();
            let report = live::run(&target, Some(&unreachable_pool), Scope::Installation).await;
            assert_paused(&report, "db-error");

            // (c) Unassisted clone fingerprint drift (stored production origin differs from target).
            installation_identity::reconcile_on_startup(&pool, "https://original-prod.example")
                .await
                .unwrap();
            let report = live::run(&target, Some(&pool), Scope::Installation).await;
            assert_paused(&report, "fingerprint-drift");

            // (d) Staged pre-0157 pending restore table fails closed even while production row exists.
            installation_identity::reconcile_on_startup(&pool, ORIGIN)
                .await
                .unwrap();
            {
                let mut tx = pool.begin().await.unwrap();
                installation_identity::confirm(
                    &mut tx,
                    installation_identity::ConfirmableInstallationMode::Production,
                    "admin",
                    Some(ORIGIN),
                )
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }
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
            let report = live::run(&target, Some(&pool), Scope::Installation).await;
            assert_paused(&report, "pending-restore-table");
            sqlx::query("DROP TABLE public._open_compliance_pending_restore")
                .execute(&pool)
                .await
                .unwrap();

            // (e) Sanity check: confirmed production with matching origin and no pending restore DOES
            // run the live GitHub probe.
            let report = live::run(&target, Some(&pool), Scope::Installation).await;
            let gh = report
                .probes
                .iter()
                .find(|probe| probe.id == ProbeId::GithubApp)
                .unwrap();
            assert_eq!(
                (gh.status, gh.code),
                (Status::Ok, "repository_visible"),
                "active production install should run live probe: {gh:?}"
            );
            assert!(
                !request_log.lock().unwrap().is_empty(),
                "active production install should reach synthetic GitHub source"
            );
            request_log.lock().unwrap().clear();

            // (f) Pre-0157 database (installation_identity table missing) fails closed.
            sqlx::query("DROP TABLE public.installation_identity")
                .execute(&pool)
                .await
                .unwrap();
            let report = live::run(&target, Some(&pool), Scope::Installation).await;
            assert_paused(&report, "pre-0157-missing-table");

            source_task.abort();
        },
    )
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn scoped_readiness_classifies_stale_restore_drill_only_control_as_stale() {
    let pool = crate::test_support::connect_and_migrate_env(MAIN_DATABASE).await;
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state, Path::new("unused"));

    let workspace = access::random_token().unwrap();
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
        &[
            Preset::Administrator,
            Preset::ComplianceManager,
            Preset::ControlOwner,
        ],
    )
    .await;

    let (status, scope_body) = send(
        &app,
        Method::POST,
        "/api/program/scope",
        &manager,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "readiness-scope-1",
            "kind": "system",
            "name": "Recovery platform",
            "description": "Scope entry for stale restore-drill readiness test"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scope_body}");
    let scope_entry_id: i64 = scope_body["entry"]["id"].as_str().unwrap().parse().unwrap();

    // Two periodic controls linked to this scope at revision 1, created a year ago so prior
    // quarterly periods exist in the past.
    let stale_control_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_controls
            (workspace_id, title, objective, scope, owner_member_id, applicability, next_review_on,
             created_at, created_by_member_id, request_id, evidence_cadence, evidence_interval)
         VALUES ($1, 'Restore drill passing stale', 'Prove recovery periodically', 'Recovery platform',
                 'manager', 'applicable', '2028-01-01', statement_timestamp() - interval '1 year',
                 'manager', 'ctrl-drill-stale', 'periodic_manual', 'quarterly')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let failing_control_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_controls
            (workspace_id, title, objective, scope, owner_member_id, applicability, next_review_on,
             created_at, created_by_member_id, request_id, evidence_cadence, evidence_interval)
         VALUES ($1, 'Restore drill failing only', 'Failing drills must not count', 'Recovery platform',
                 'manager', 'applicable', '2028-01-01', statement_timestamp() - interval '1 year',
                 'manager', 'ctrl-drill-failing', 'periodic_manual', 'quarterly')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    for control_id in [stale_control_id, failing_control_id] {
        sqlx::query(
            "INSERT INTO control_scope_links
                (workspace_id, control_id, control_revision, scope_entry_id, linked_by_member_id)
             VALUES ($1, $2, 1, $3, 'manager')",
        )
        .bind(&workspace)
        .bind(control_id)
        .bind(scope_entry_id)
        .execute(&pool)
        .await
        .unwrap();
    }

    // Record a passing restore drill and a failing restore drill performed 180 days ago (a prior
    // completed quarter, so freshness is stale for the passing drill).
    let old_performed_at = (Utc::now() - chrono::Duration::days(180)).to_rfc3339();
    let (status, passing_drill) = send(
        &app,
        Method::POST,
        "/api/recovery/drills",
        &admin,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "admin",
            "requestId": "stale-passing-drill",
            "performedAt": old_performed_at,
            "sourceBackupDigest": "1".repeat(64),
            "verifyRecoveryResult": RecoveryVerificationReport {
                database: RecoveryDatabaseState::Current,
                transient_sign_in: RecoveryTransientSignIn::Absent,
                private_evidence: RecoveryPrivateEvidence::Verified,
                encryption_secret: None,
            },
            "durationSeconds": 120
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{passing_drill}");
    let passing_drill_id = passing_drill["drill"]["id"].as_str().unwrap();

    let (status, failing_drill) = send(
        &app,
        Method::POST,
        "/api/recovery/drills",
        &admin,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "admin",
            "requestId": "stale-failing-drill",
            "performedAt": old_performed_at,
            "sourceBackupDigest": "2".repeat(64),
            "verifyRecoveryResult": RecoveryVerificationReport {
                database: RecoveryDatabaseState::Current,
                transient_sign_in: RecoveryTransientSignIn::Present,
                private_evidence: RecoveryPrivateEvidence::NotReferenced,
                encryption_secret: None,
            },
            "durationSeconds": 90
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{failing_drill}");
    let failing_drill_id = failing_drill["drill"]["id"].as_str().unwrap();

    let (status, _) = send(
        &app,
        Method::POST,
        &format!("/api/controls/{stale_control_id}/restore-drills"),
        &manager,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "restoreDrillId": passing_drill_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = send(
        &app,
        Method::POST,
        &format!("/api/controls/{failing_control_id}/restore-drills"),
        &manager,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "restoreDrillId": failing_drill_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, readiness) = send(
        &app,
        Method::GET,
        &format!("/api/workspace/readiness/control-evidence?scopeEntryId={scope_entry_id}"),
        &manager,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{readiness}");

    let controls = readiness["controls"].as_array().unwrap();
    let stale_id = stale_control_id.to_string();
    let failing_id = failing_control_id.to_string();
    let stale_ctrl = controls
        .iter()
        .find(|item| item["id"].as_str() == Some(stale_id.as_str()))
        .expect("stale restore-drill control must be listed");
    assert_eq!(stale_ctrl["freshness"]["state"], "stale");
    assert_eq!(
        stale_ctrl["evidenceStatus"], "stale",
        "stale passing restore-drill-only control must report evidenceStatus=stale: {stale_ctrl}"
    );
    assert_eq!(stale_ctrl["evidenced"], false);

    let failing_ctrl = controls
        .iter()
        .find(|item| item["id"].as_str() == Some(failing_id.as_str()))
        .expect("failing restore-drill control must be listed");
    assert_eq!(failing_ctrl["freshness"]["state"], "never_provided");
    assert_eq!(failing_ctrl["evidenceStatus"], "none");

    assert_eq!(readiness["counts"]["currentEvidence"], 0);
    assert_eq!(readiness["counts"]["staleEvidence"], 1);
    assert_eq!(readiness["counts"]["noEvidence"], 1);
    assert_eq!(readiness["counts"]["freshness"]["stale"], 1);
    assert_eq!(readiness["counts"]["freshness"]["neverProvided"], 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn concurrent_startup_reconciliation_handles_fresh_and_pending_restore_databases() {
    let base_url = std::env::var(MAIN_DATABASE).unwrap();
    ScratchDatabase::run_with_max_connections(ScratchDatabase::migrated(&base_url, &open_compliance_migrations::MIGRATOR), "oc_ian87", 12, |pool| async move {
        const CONCURRENCY: usize = 8;

        // Fresh DB (no installation_identity row): 8 concurrent replicas across multiple rounds
        // must all initialize cleanly without unique-key violation 23505.
        for round in 0..5 {
            sqlx::query("DELETE FROM installation_identity")
                .execute(&pool)
                .await
                .unwrap();
            let barrier = Arc::new(Barrier::new(CONCURRENCY));
            let mut tasks = JoinSet::new();
            for _ in 0..CONCURRENCY {
                let pool = pool.clone();
                let barrier = Arc::clone(&barrier);
                tasks.spawn(async move {
                    barrier.wait().await;
                    installation_identity::reconcile_on_startup(&pool, ORIGIN).await
                });
            }
            while let Some(joined) = tasks.join_next().await {
                let identity = joined
                    .unwrap()
                    .unwrap_or_else(|error| panic!("fresh round {round} failed: {error}"));
                assert_eq!(identity.mode, InstallationMode::Production);
                assert!(!identity.collection_paused);
            }
        }

        // Pending restore table present: 8 concurrent replicas across multiple rounds must drain
        // public._open_compliance_pending_restore idempotently without 42P01/23505 failures.
        let legacy_taken_at: DateTime<Utc> = "2026-12-05T11:22:33Z".parse().unwrap();
        let legacy_digest = "c".repeat(64);
        let expected_digest = format!("sha256:{legacy_digest}");
        for round in 0..5 {
            sqlx::query("DELETE FROM installation_identity")
                .execute(&pool)
                .await
                .unwrap();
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

            let barrier = Arc::new(Barrier::new(CONCURRENCY));
            let mut tasks = JoinSet::new();
            for _ in 0..CONCURRENCY {
                let pool = pool.clone();
                let barrier = Arc::clone(&barrier);
                tasks.spawn(async move {
                    barrier.wait().await;
                    installation_identity::reconcile_on_startup(&pool, ORIGIN).await
                });
            }
            while let Some(joined) = tasks.join_next().await {
                let identity = joined
                    .unwrap()
                    .unwrap_or_else(|error| panic!("pending-restore round {round} failed: {error}"));
                assert_eq!(identity.mode, InstallationMode::Unconfirmed);
                assert!(identity.collection_paused);
                assert_eq!(identity.restored_from_backup_at, Some(legacy_taken_at));
                assert_eq!(
                    identity.source_backup_digest.as_deref(),
                    Some(expected_digest.as_str())
                );
            }
            let staging_exists: bool = sqlx::query_scalar(
                "SELECT to_regclass('public._open_compliance_pending_restore') IS NOT NULL",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            assert!(!staging_exists);
        }
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn paused_install_redirects_browser_form_oauth_completions_via_presenting_refusals() {
    with_isolated_db(|pool| async move {
        let state = AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        };
        let app = crate::app(state, Path::new("unused"));
        let workspace = access::random_token().unwrap();
        let admin = preview_sign_in_as(
            &pool,
            &app,
            &workspace,
            "admin",
            Role::Operator,
            &[Preset::Administrator],
        )
        .await;
        let reviewer =
            preview_sign_in_as(&pool, &app, &workspace, "reviewer", Role::Reviewer, &[]).await;

        {
            let mut tx = pool.begin().await.unwrap();
            installation_identity::mark_restored(
                &mut tx,
                "2026-12-06T18:30:00Z".parse().unwrap(),
                Some(&"e".repeat(64)),
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }

        let submit_form = |path: &str, cookie: &str| {
            let app = app.clone();
            let path = path.to_owned();
            let cookie = cookie.to_owned();
            async move {
                let response = app
                    .oneshot(
                        Request::post(&path)
                            .header(header::ORIGIN, ORIGIN)
                            .header(header::COOKIE, cookie)
                            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                            .body(Body::from("state=fixture&code=fixture"))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = response.status();
                let location = response
                    .headers()
                    .get(header::LOCATION)
                    .map(|value| value.to_str().unwrap().to_owned());
                (status, location)
            }
        };

        // While paused, browser-form OAuth completions redirect with 303 See Other via
        // presenting_refusals rather than returning raw 409 JSON.
        for (path, expected_prefix, role_reason) in [
            (
                "/api/connectors/google-workspace/complete",
                "/google-workspace?consentError=",
                "google_role_not_allowed",
            ),
            (
                "/api/connectors/slack/complete",
                "/slack?slackError=",
                "slack_role_not_allowed",
            ),
        ] {
            let (status, location) = submit_form(path, &admin).await;
            assert_eq!(
                status,
                StatusCode::SEE_OTHER,
                "{path} must redirect via presenting_refusals while paused"
            );
            assert!(
                location
                    .as_deref()
                    .is_some_and(|loc| loc.starts_with(expected_prefix)),
                "{path} redirected to unexpected location: {location:?}"
            );

            // Role refusal still takes precedence over collection_paused.
            let (status, location) = submit_form(path, &reviewer).await;
            assert_eq!(status, StatusCode::SEE_OTHER);
            assert_eq!(
                location.as_deref(),
                Some(format!("{expected_prefix}{role_reason}").as_str())
            );
        }
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn unassisted_clone_after_prior_restore_overwrites_timestamp_and_clears_digest() {
    with_isolated_db(|pool| async move {
        let state = AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        };
        let app = crate::app(state, Path::new("unused"));
        let workspace = access::random_token().unwrap();
        let admin = preview_sign_in_as(
            &pool,
            &app,
            &workspace,
            "admin",
            Role::Operator,
            &[Preset::Administrator],
        )
        .await;

        // Instance was restored from an older backup and confirmed production under its
        // original APP_ORIGIN.
        let old_backup_at: DateTime<Utc> = "2020-01-15T00:00:00Z".parse().unwrap();
        let old_digest = "a".repeat(64);
        {
            let mut tx = pool.begin().await.unwrap();
            installation_identity::mark_restored(&mut tx, old_backup_at, Some(&old_digest))
                .await
                .unwrap();
            let confirmed = installation_identity::confirm(
                &mut tx,
                installation_identity::ConfirmableInstallationMode::Production,
                "admin",
                Some("https://previous-prod.example"),
            )
            .await
            .unwrap();
            assert_eq!(confirmed.mode, InstallationMode::Production);
            assert_eq!(confirmed.restored_from_backup_at, Some(old_backup_at));
            assert_eq!(
                confirmed.source_backup_digest.as_deref(),
                Some(format!("sha256:{old_digest}").as_str())
            );
            tx.commit().await.unwrap();
        }

        // Later, an unassisted clone boots under a different APP_ORIGIN (ORIGIN).
        let cloned = installation_identity::reconcile_on_startup(&pool, ORIGIN)
            .await
            .unwrap();
        assert_eq!(cloned.mode, InstallationMode::Unconfirmed);
        assert!(cloned.collection_paused);
        assert!(
            cloned
                .restored_from_backup_at
                .is_some_and(|ts| ts > old_backup_at),
            "unassisted clone must overwrite old backup timestamp, got {:?}",
            cloned.restored_from_backup_at
        );
        assert_eq!(
            cloned.source_backup_digest, None,
            "unassisted clone must clear stale source_backup_digest"
        );

        let (status, body) = send(
            &app,
            Method::GET,
            "/api/installation/identity",
            &admin,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["identity"]["mode"], "unconfirmed");
        assert!(
            body["identity"].get("sourceBackupDigest").is_none(),
            "API must not expose stale sourceBackupDigest after unassisted clone: {body}"
        );
        assert_ne!(
            body["identity"]["restoredFromBackupAt"],
            "2020-01-15T00:00:00Z"
        );
    })
    .await;
}
