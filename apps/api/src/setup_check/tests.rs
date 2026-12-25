use std::{
    future::{Future, poll_fn},
    num::NonZeroU64,
    path::Path,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    task::Poll,
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::{net::TcpListener, sync::Notify};
use tower::ServiceExt;
use url::Url;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    deployment_check::live::{
        self, ConnectorSetup, Probe, ProbeId, Report, Setup, Target, Thresholds,
    },
    github_routes::Connection,
    github_transport::{AppCredentials, GitHubTransport},
    route_guard_app,
};

use super::{InFlight, NextStep, SetupCheck, check, next_step};

const ORIGIN: &str = "http://127.0.0.1:3000";
const SETUP_CHECK: &str = "/api/workspace/setup-check";

async fn sign_in(pool: &PgPool, app: &Router, workspace: &str, member: &str, role: Role) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"code":code}).to_string()))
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

async fn get(app: &Router, cookie: Option<&str>) -> (StatusCode, Value) {
    let mut request = Request::get(SETUP_CHECK);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

fn status_of<'a>(body: &'a Value, id: &str) -> (&'a str, &'a str) {
    let probe = body["probes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|probe| probe["id"] == id)
        .unwrap_or_else(|| panic!("{id} is reported"));
    (
        probe["status"].as_str().unwrap(),
        probe["code"].as_str().unwrap(),
    )
}

#[test]
fn the_next_step_follows_failures_then_existing_checks_then_the_connector() {
    let failing = Report::new(vec![Probe::failed(
        ProbeId::OidcDiscovery,
        "issuer_discovery_failed",
        "Fix.",
    )]);
    let github = Report::new(vec![Probe::ok(ProbeId::GithubApp, "repository_visible")]);
    let no_connector = Report::new(vec![Probe::skipped(
        ProbeId::GithubApp,
        "not_enabled",
        "Not enabled.",
    )]);
    assert_eq!(next_step(&failing, true), NextStep::FixFailedProbes);
    assert_eq!(next_step(&failing, false), NextStep::FixFailedProbes);
    assert_eq!(next_step(&github, true), NextStep::OpenEvidence);
    assert_eq!(next_step(&github, false), NextStep::OpenGithubConnection);
    assert_eq!(next_step(&no_connector, false), NextStep::EnableConnector);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_an_operator_reads_the_setup_check_for_its_own_workspace() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state, Path::new("unused"));
    let operator = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let other_operator = sign_in(&pool, &app, &other_workspace, "owner", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;

    assert_eq!(get(&app, None).await.0, StatusCode::UNAUTHORIZED);
    for cookie in [&reviewer, &tester, &participant] {
        assert_eq!(get(&app, Some(cookie)).await.0, StatusCode::FORBIDDEN);
    }
    let (status, own) = get(&app, Some(&operator)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(own["access"]["workspaceId"], workspace.as_str());
    assert_eq!(own["access"]["role"], "operator");
    assert_eq!(
        status_of(&own, "active_operator"),
        ("ok", "operator_present")
    );
    assert_eq!(status_of(&own, "oidc_discovery").0, "skipped");
    assert_eq!(
        status_of(&own, "entra_connection"),
        ("skipped", "not_enabled")
    );
    assert_eq!(
        status_of(&own, "okta_connection"),
        ("skipped", "not_enabled")
    );
    assert_eq!(
        status_of(&own, "rippling_connection"),
        ("skipped", "not_enabled")
    );
    assert_eq!(
        status_of(&own, "jumpcloud_connection"),
        ("skipped", "not_enabled")
    );
    assert_eq!(
        status_of(&own, "intune_connection"),
        ("skipped", "not_enabled")
    );
    assert_eq!(
        status_of(&own, "jamf_pro_connection"),
        ("skipped", "not_enabled")
    );
    assert_eq!(
        status_of(&own, "kandji_connection"),
        ("skipped", "not_enabled")
    );
    assert_eq!(
        status_of(&own, "azure_devops_connection"),
        ("skipped", "not_enabled")
    );
    assert_eq!(
        status_of(&own, "bitbucket_connection"),
        ("skipped", "not_enabled")
    );
    assert_eq!(
        status_of(&own, "gitlab_connection"),
        ("skipped", "not_enabled")
    );
    assert_eq!(
        status_of(&own, "crowdstrike_falcon_connection"),
        ("skipped", "not_enabled")
    );
    assert_eq!(
        status_of(&own, "microsoft_defender_endpoint_connection"),
        ("skipped", "not_enabled")
    );
    assert_eq!(
        status_of(&own, "knowbe4_connection"),
        ("skipped", "not_enabled")
    );
    assert_eq!(
        status_of(&own, "onepassword_connection"),
        ("skipped", "not_enabled")
    );
    assert_eq!(
        status_of(&own, "pagerduty_connection"),
        ("skipped", "not_enabled")
    );
    assert_eq!(
        status_of(&own, "bamboohr_connection"),
        ("skipped", "not_enabled")
    );
    assert_eq!(
        status_of(&own, "deel_connection"),
        ("skipped", "not_enabled")
    );
    assert_eq!(
        status_of(&own, "jira_connection"),
        ("skipped", "not_enabled")
    );
    assert_eq!(
        status_of(&own, "linear_connection"),
        ("skipped", "not_enabled")
    );
    assert_eq!(
        status_of(&own, "snyk_connection"),
        ("skipped", "not_enabled")
    );
    assert_eq!(
        status_of(&own, "sophos_central_connection"),
        ("skipped", "not_enabled")
    );
    assert_eq!(
        status_of(&own, "snowflake_connection"),
        ("skipped", "not_enabled")
    );
    assert_eq!(
        status_of(&own, "tenable_vm_connection"),
        ("skipped", "not_enabled")
    );
    assert_eq!(
        status_of(&own, "qualys_vmdr_connection"),
        ("skipped", "not_enabled")
    );
    assert_eq!(status_of(&own, "tls_certificate").0, "skipped");
    assert_eq!(status_of(&own, "clock_skew").0, "ok");
    assert_eq!(own["ready"], true);
    assert_eq!(own["nextStep"], "enable_connector");
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,'check-one','Fixture','Synthetic','fixture/evidence','2026-01-01','passed','Fixture')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (_, with_checks) = get(&app, Some(&operator)).await;
    assert_eq!(with_checks["nextStep"], "open_evidence");

    let (status, other) = get(&app, Some(&other_operator)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(other["access"]["workspaceId"], other_workspace.as_str());
    assert!(!other.to_string().contains(&workspace));
    assert!(!own.to_string().contains(&other_workspace));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_setup_check_does_not_exist_in_public_demo_mode() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let state = AppState {
        pool,
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, true, true).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state, Path::new("unused"));
    assert_eq!(get(&app, None).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn requests_that_arrive_during_a_run_share_it_instead_of_starting_another() {
    let runs = InFlight::<u32>::new();
    let started = AtomicU32::new(0);
    let release = Notify::new();
    let start = || async {
        started.fetch_add(1, Ordering::SeqCst);
        release.notified().await;
        7
    };
    let mut first = pin!(runs.run("workspace", start));
    let mut second = pin!(runs.run("workspace", start));
    poll_fn(|context| {
        assert!(first.as_mut().poll(context).is_pending());
        assert!(second.as_mut().poll(context).is_pending());
        Poll::Ready(())
    })
    .await;
    assert_eq!(started.load(Ordering::SeqCst), 1);
    release.notify_one();
    let (first, second) = tokio::join!(first, second);
    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(*first, 7);
    assert_eq!(*runs.run("workspace", || async { 8 }).await, 8);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn another_workspaces_connector_reads_exactly_like_no_connector() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state.clone(), Path::new("unused"));
    let cookie = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, cookie.parse().unwrap());

    let clerk = crate::clerk::Config::from_settings(&state.access, true, |key| match key {
        "OPEN_COMPLIANCE_CLERK_WORKSPACE" => Some(other_workspace.clone()),
        "OPEN_COMPLIANCE_CLERK_INSTANCE_ID" => Some("ins_Other".into()),
        "OPEN_COMPLIANCE_CLERK_SECRET_KEY_FILE" => Some("unused".into()),
        _ => None,
    })
    .unwrap()
    .unwrap();
    let foreign = app.clone().layer(axum::Extension(clerk));
    for (method, suffix, expected) in [
        (Method::GET, "", StatusCode::OK),
        (Method::POST, "/runs", StatusCode::NOT_FOUND),
        (Method::POST, "/schedule", StatusCode::NOT_FOUND),
    ] {
        let mut payload = json!({"workspaceId":workspace,"memberId":"owner"});
        if suffix == "/schedule" {
            payload["intervalHours"] = json!(24);
            payload["enabled"] = json!(true);
        }
        let mut responses = Vec::new();
        for router in [&app, &foreign] {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri(format!("/api/connectors/clerk{suffix}"))
                        .header(header::COOKIE, &cookie)
                        .header(header::ORIGIN, ORIGIN)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(payload.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
            responses.push(to_bytes(response.into_body(), 65536).await.unwrap());
        }
        assert_eq!(responses[0], responses[1]);
    }

    let cluster = crate::kubernetes::Config::from_settings(&state.access, true, |key| {
        Some(match key {
            "OPEN_COMPLIANCE_KUBERNETES_WORKSPACE" => other_workspace.clone(),
            "OPEN_COMPLIANCE_KUBERNETES_URL" => "https://api.example.com".into(),
            _ => "unused".into(),
        })
    })
    .unwrap()
    .unwrap();
    for path in [
        "/api/connectors/kubernetes",
        "/api/connectors/kubernetes/runs",
        "/api/connectors/kubernetes/schedule",
    ] {
        let mut answers = Vec::new();
        for router in [
            app.clone(),
            app.clone().layer(axum::Extension(cluster.clone())),
        ] {
            let request = if path.ends_with("kubernetes") {
                Request::get(path).body(Body::empty()).unwrap()
            } else {
                let mut body = serde_json::json!({"workspaceId":workspace,"memberId":"owner"});
                if path.ends_with("schedule") {
                    body["enabled"] = true.into();
                    body["intervalHours"] = 24.into();
                }
                Request::post(path)
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap()
            };
            let mut request = request;
            request
                .headers_mut()
                .insert(header::COOKIE, cookie.parse().unwrap());
            let response = router.oneshot(request).await.unwrap();
            assert_eq!(
                response.status(),
                if path.ends_with("kubernetes") {
                    StatusCode::OK
                } else {
                    StatusCode::NOT_FOUND
                }
            );
            answers.push(to_bytes(response.into_body(), 65536).await.unwrap());
        }
        assert_eq!(answers[0], answers[1]);
    }
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = Url::parse(&format!("http://{}/", closed.local_addr().unwrap())).unwrap();
    drop(closed);
    // An unreadable key records one incomplete run in its own workspace only.
    let local_oci =
        crate::oci::test_support::fixture(workspace.clone(), api.clone(), "missing-oci-key".into());
    let claim = crate::oci::claim_now(&mut pool.acquire().await.unwrap(), &workspace)
        .await
        .unwrap()
        .unwrap();
    let run_id = crate::oci::run(
        &pool,
        &local_oci,
        &claim,
        crate::oci::deadline(),
        crate::oci::Trigger::Manual,
        Some("owner"),
    )
    .await
    .unwrap();
    let recorded = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM oci_runs r JOIN connector_check_records c
         ON c.workspace_id = r.workspace_id AND c.check_id = ANY(r.check_ids)
         WHERE r.id = $1 AND r.workspace_id = $2 AND NOT r.complete
         AND r.failure = 'secret_unreadable' AND c.provider = 'oci' AND c.coverage = 'unknown'",
    )
    .bind(run_id)
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(recorded, 5);
    let other_oci = std::sync::Arc::new(crate::oci::test_support::fixture(
        other_workspace.clone(),
        api.clone(),
        "unused".into(),
    ));
    assert!(
        crate::oci::routes::configured_for(&Some(axum::Extension(other_oci.clone())), &workspace)
            .is_none()
    );
    let connector = Connection::fixture(
        other_workspace,
        AppCredentials::new(
            NonZeroU64::new(1).unwrap(),
            NonZeroU64::new(2).unwrap(),
            crate::test_support::rsa_private_key_pem(),
        )
        .unwrap(),
        GitHubTransport::with_api(api).unwrap(),
    );
    let target = |github: ConnectorSetup<Connection, live::github::Issue>| Target {
        origin: ORIGIN.to_owned(),
        public_demo: false,
        oidc: Setup::Disabled,
        github,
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
        thresholds: Thresholds::from_environment(),
    };
    let github_app = |report: &SetupCheck| {
        let probe = report
            .probes
            .iter()
            .find(|probe| probe.id == ProbeId::GithubApp)
            .unwrap();
        serde_json::to_value(probe).unwrap()
    };

    let serve = |target| {
        route_guard_app::serving(
            &state.access,
            Method::GET,
            "/workspace/setup-check",
            check(&state, &headers, target),
        )
    };
    let (disabled, mut ready) = (
        target(ConnectorSetup::Disabled),
        target(ConnectorSetup::Ready(connector)),
    );
    ready.oci = ConnectorSetup::Ready(other_oci);
    let Ok(without) = serve(&disabled).await else {
        panic!("the operator reads the setup check");
    };
    let Ok(with_other) = serve(&ready).await else {
        panic!("the operator reads the setup check");
    };
    let oci_probe = |report: &SetupCheck| {
        serde_json::to_value(
            report
                .probes
                .iter()
                .find(|p| p.id == ProbeId::OciConnection)
                .unwrap(),
        )
        .unwrap()
    };
    assert_eq!(oci_probe(&with_other), oci_probe(&without));
    assert_eq!(github_app(&with_other), github_app(&without));
    assert_eq!(with_other.next_step, without.next_step);
    assert_eq!(with_other.ready, without.ready);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn another_workspaces_entra_okta_and_rippling_connectors_read_like_not_enabled() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: policy.clone(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state.clone(), Path::new("unused"));
    let cookie = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, cookie.parse().unwrap());

    let directory = tempfile::tempdir().unwrap();
    let entra_secret = "setup-check-entra-secret-sentinel";
    let rippling_token = "setup-check-rippling-token-sentinel";
    let jumpcloud_api_key = "setup-check-jumpcloud-api-key-sentinel";
    let okta_key_pem = std::str::from_utf8(crate::test_support::rsa_private_key_pem())
        .unwrap()
        .to_owned();
    let entra_file = directory.path().join("entra-secret");
    let okta_file = directory.path().join("okta-key.pem");
    let rippling_file = directory.path().join("rippling-token");
    let jumpcloud_file = directory.path().join("jumpcloud-api-key");
    let ado_file = directory.path().join("ado-pat");
    let bb_file = directory.path().join("bb-token");
    let gl_file = directory.path().join("gl-token");
    let ado_pat = "setup-check-ado-pat-sentinel";
    let bb_token = "setup-check-bb-token-sentinel";
    let gl_token = "setup-check-gl-token-sentinel";
    std::fs::write(&entra_file, entra_secret).unwrap();
    std::fs::write(&okta_file, &okta_key_pem).unwrap();
    std::fs::write(&rippling_file, rippling_token).unwrap();
    std::fs::write(&jumpcloud_file, jumpcloud_api_key).unwrap();
    std::fs::write(&ado_file, ado_pat).unwrap();
    std::fs::write(&bb_file, bb_token).unwrap();
    std::fs::write(&gl_file, gl_token).unwrap();
    let supabase_token = "sbp_setup_check_supabase_secret";
    let supabase_file = directory.path().join("supabase-token");
    std::fs::write(&supabase_file, supabase_token).unwrap();
    let vercel_token = "vcp_setup_check_vercel_secret";
    let vercel_file = directory.path().join("vercel-token");
    std::fs::write(&vercel_file, vercel_token).unwrap();
    let cloudflare_token = "cf_setup_check_cloudflare_secret";
    let cloudflare_file = directory.path().join("cloudflare-token");
    std::fs::write(&cloudflare_file, cloudflare_token).unwrap();
    let netlify_token = "nfp_setup_check_netlify_secret";
    let netlify_file = directory.path().join("netlify-token");
    std::fs::write(&netlify_file, netlify_token).unwrap();
    let enc = || {
        Ok(Some(
            open_compliance_core::server_secret::EncryptionSecret::from_bytes(&[7u8; 32]),
        ))
    };

    let configured_target = |owner: &str| {
        let entra_entries = [
            ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", owner),
            (
                "OPEN_COMPLIANCE_ENTRA_TENANT_ID",
                "11111111-1111-1111-1111-111111111111",
            ),
            (
                "OPEN_COMPLIANCE_ENTRA_CLIENT_ID",
                "22222222-2222-2222-2222-222222222222",
            ),
            (
                "OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE",
                entra_file.to_str().unwrap(),
            ),
        ];
        let okta_entries = [
            ("OPEN_COMPLIANCE_OKTA_WORKSPACE", owner),
            ("OPEN_COMPLIANCE_OKTA_ORG_URL", "https://northwind.okta.com"),
            ("OPEN_COMPLIANCE_OKTA_CLIENT_ID", "0oanorthwind0service"),
            (
                "OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE",
                okta_file.to_str().unwrap(),
            ),
        ];
        let rippling_entries = [
            ("OPEN_COMPLIANCE_RIPPLING_WORKSPACE", owner),
            (
                "OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE",
                rippling_file.to_str().unwrap(),
            ),
        ];
        let jumpcloud_entries = [
            ("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", owner),
            (
                "OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE",
                jumpcloud_file.to_str().unwrap(),
            ),
        ];
        let supabase_entries = [
            ("OPEN_COMPLIANCE_SUPABASE_WORKSPACE", owner),
            ("OPEN_COMPLIANCE_SUPABASE_ORG_SLUG", "northwind-org"),
            (
                "OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE",
                supabase_file.to_str().unwrap(),
            ),
        ];
        let vercel_entries = [
            ("OPEN_COMPLIANCE_VERCEL_WORKSPACE", owner),
            ("OPEN_COMPLIANCE_VERCEL_TEAM_ID", "team_northwind"),
            (
                "OPEN_COMPLIANCE_VERCEL_TOKEN_FILE",
                vercel_file.to_str().unwrap(),
            ),
        ];
        let cloudflare_entries = [
            ("OPEN_COMPLIANCE_CLOUDFLARE_WORKSPACE", owner),
            (
                "OPEN_COMPLIANCE_CLOUDFLARE_ACCOUNT_ID",
                "0123456789abcdef0123456789abcdef",
            ),
            (
                "OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE",
                cloudflare_file.to_str().unwrap(),
            ),
        ];
        let netlify_entries = [
            ("OPEN_COMPLIANCE_NETLIFY_WORKSPACE", owner),
            ("OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG", "northwind-team"),
            (
                "OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE",
                netlify_file.to_str().unwrap(),
            ),
        ];
        let ado_entries = [
            ("OPEN_COMPLIANCE_AZURE_DEVOPS_WORKSPACE", owner),
            (
                "OPEN_COMPLIANCE_AZURE_DEVOPS_PAT_FILE",
                ado_file.to_str().unwrap(),
            ),
        ];
        let bb_entries = [
            ("OPEN_COMPLIANCE_BITBUCKET_WORKSPACE", owner),
            (
                "OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE",
                bb_file.to_str().unwrap(),
            ),
        ];
        let gl_entries = [
            ("OPEN_COMPLIANCE_GITLAB_WORKSPACE", owner),
            (
                "OPEN_COMPLIANCE_GITLAB_TOKEN_FILE",
                gl_file.to_str().unwrap(),
            ),
        ];
        let find = |entries: &[(&str, &str)]| {
            let owned: Vec<(String, String)> = entries
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            move |key: &str| {
                owned
                    .iter()
                    .find_map(|(name, value)| (name == key).then(|| value.clone()))
            }
        };
        Target {
            origin: ORIGIN.to_owned(),
            public_demo: false,
            oidc: Setup::Disabled,
            github: ConnectorSetup::Disabled,
            google: ConnectorSetup::Disabled,
            google_cloud: ConnectorSetup::Disabled,
            aws: Ok(None),
            prowler_workspace: Setup::Disabled,
            azure: ConnectorSetup::Disabled,
            entra: live::entra::load_with(&policy, find(&entra_entries)),
            okta: live::okta::load_with(&policy, find(&okta_entries)),
            rippling: live::rippling::load_with(&policy, find(&rippling_entries)),
            jumpcloud: live::jumpcloud::load_with(&policy, find(&jumpcloud_entries), enc),
            supabase: live::supabase::load_with(&policy, find(&supabase_entries)),
            vercel: live::vercel::load_with(&policy, find(&vercel_entries)),
            cloudflare: live::cloudflare::load_with(&policy, find(&cloudflare_entries)),
            netlify: live::netlify::load_with(&policy, find(&netlify_entries)),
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
            azure_devops: live::azure_devops::load_with(&policy, find(&ado_entries), enc),
            bitbucket: live::bitbucket::load_with(&policy, find(&bb_entries), enc),
            gitlab: live::gitlab::load_with(&policy, find(&gl_entries), enc),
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
            thresholds: Thresholds::from_environment(),
        }
    };
    let disabled_target = Target {
        origin: ORIGIN.to_owned(),
        public_demo: false,
        oidc: Setup::Disabled,
        github: ConnectorSetup::Disabled,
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
        thresholds: Thresholds::from_environment(),
    };
    let serve = |target| {
        route_guard_app::serving(
            &state.access,
            Method::GET,
            "/workspace/setup-check",
            check(&state, &headers, target),
        )
    };
    let Ok(without) = serve(&disabled_target).await else {
        panic!("the operator reads the setup check");
    };
    let other_target = configured_target(&other_workspace);
    let Ok(with_other) = serve(&other_target).await else {
        panic!("the operator reads the setup check");
    };
    for id in [
        ProbeId::EntraConnection,
        ProbeId::OktaConnection,
        ProbeId::RipplingConnection,
        ProbeId::JumpcloudConnection,
        ProbeId::SupabaseConnection,
        ProbeId::VercelConnection,
        ProbeId::CloudflareConnection,
        ProbeId::NetlifyConnection,
        ProbeId::AzureDevopsConnection,
        ProbeId::BitbucketConnection,
        ProbeId::GitlabConnection,
    ] {
        let find = |report: &SetupCheck| {
            serde_json::to_value(report.probes.iter().find(|probe| probe.id == id).unwrap())
                .unwrap()
        };
        assert_eq!(find(&with_other), find(&without));
    }
    assert!(!with_other.probes.iter().any(|probe| matches!(
        probe.id,
        ProbeId::EntraWorkspace
            | ProbeId::OktaWorkspace
            | ProbeId::RipplingWorkspace
            | ProbeId::JumpcloudWorkspace
            | ProbeId::SupabaseWorkspace
            | ProbeId::VercelWorkspace
            | ProbeId::CloudflareWorkspace
            | ProbeId::NetlifyWorkspace
            | ProbeId::AzureDevopsWorkspace
            | ProbeId::BitbucketWorkspace
            | ProbeId::GitlabWorkspace
    )));

    let own_target = configured_target(&workspace);
    let Ok(with_own) = serve(&own_target).await else {
        panic!("the operator reads the setup check");
    };
    let own_json = serde_json::to_value(&with_own).unwrap();
    assert_eq!(
        status_of(&own_json, "entra_connection"),
        ("ok", "client_secret_configured")
    );
    assert_eq!(
        status_of(&own_json, "entra_workspace"),
        ("ok", "workspace_exists")
    );
    assert_eq!(
        status_of(&own_json, "okta_connection"),
        ("ok", "configured")
    );
    assert_eq!(
        status_of(&own_json, "okta_workspace"),
        ("ok", "workspace_exists")
    );
    assert_eq!(
        status_of(&own_json, "rippling_connection"),
        ("ok", "configured")
    );
    assert_eq!(
        status_of(&own_json, "rippling_workspace"),
        ("ok", "workspace_exists")
    );
    assert_eq!(
        status_of(&own_json, "jumpcloud_connection"),
        ("ok", "configured")
    );
    assert_eq!(
        status_of(&own_json, "jumpcloud_workspace"),
        ("ok", "workspace_exists")
    );
    for (conn_id, ws_id) in [
        ("supabase_connection", "supabase_workspace"),
        ("vercel_connection", "vercel_workspace"),
        ("cloudflare_connection", "cloudflare_workspace"),
        ("netlify_connection", "netlify_workspace"),
    ] {
        assert_eq!(status_of(&own_json, conn_id), ("ok", "configured"));
        assert_eq!(status_of(&own_json, ws_id), ("ok", "workspace_exists"));
    }
    assert_eq!(
        status_of(&own_json, "azure_devops_connection"),
        ("ok", "pat_configured")
    );
    assert_eq!(
        status_of(&own_json, "azure_devops_workspace"),
        ("ok", "workspace_exists")
    );
    assert_eq!(
        status_of(&own_json, "bitbucket_connection"),
        ("ok", "configured")
    );
    assert_eq!(
        status_of(&own_json, "bitbucket_workspace"),
        ("ok", "workspace_exists")
    );
    assert_eq!(
        status_of(&own_json, "gitlab_connection"),
        ("ok", "configured")
    );
    assert_eq!(
        status_of(&own_json, "gitlab_workspace"),
        ("ok", "workspace_exists")
    );
    let serialized = own_json.to_string();
    assert!(!serialized.contains(entra_secret));
    assert!(!serialized.contains(rippling_token));
    assert!(!serialized.contains(jumpcloud_api_key));
    assert!(!serialized.contains(supabase_token));
    assert!(!serialized.contains(vercel_token));
    assert!(!serialized.contains(cloudflare_token));
    assert!(!serialized.contains(netlify_token));
    assert!(!serialized.contains(ado_pat));
    assert!(!serialized.contains(bb_token));
    assert!(!serialized.contains(gl_token));
    for line in okta_key_pem
        .lines()
        .filter(|line| !line.starts_with("-----") && !line.is_empty())
    {
        assert!(!serialized.contains(line));
    }

    // Retired OPEN_COMPLIANCE_ENTRA_ACCOUNTS surfaces as a warning only to the owning workspace,
    // and a standalone global setting stays skipped in workspace-scoped setup checks.
    let retired_entries = |owner: Option<&str>| {
        let mut entries: Vec<(String, String)> = vec![(
            "OPEN_COMPLIANCE_ENTRA_ACCOUNTS".to_owned(),
            "not-a-guid-setup-check-token".to_owned(),
        )];
        if let Some(owner) = owner {
            entries.extend([
                (
                    "OPEN_COMPLIANCE_ENTRA_WORKSPACE".to_owned(),
                    owner.to_owned(),
                ),
                (
                    "OPEN_COMPLIANCE_ENTRA_TENANT_ID".to_owned(),
                    "11111111-1111-1111-1111-111111111111".to_owned(),
                ),
                (
                    "OPEN_COMPLIANCE_ENTRA_CLIENT_ID".to_owned(),
                    "22222222-2222-2222-2222-222222222222".to_owned(),
                ),
                (
                    "OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE".to_owned(),
                    entra_file.to_str().unwrap().to_owned(),
                ),
            ]);
        }
        move |key: &str| {
            entries
                .iter()
                .find_map(|(name, value)| (name == key).then(|| value.clone()))
        }
    };
    let mut own_retired = configured_target(&workspace);
    own_retired.entra = live::entra::load_with(&policy, retired_entries(Some(&workspace)));
    let Ok(with_retired) = serve(&own_retired).await else {
        panic!("the operator reads the setup check with retired Entra accounts setting");
    };
    let retired_json = serde_json::to_value(&with_retired).unwrap();
    assert_eq!(
        status_of(&retired_json, "entra_connection"),
        ("warning", "retired_accounts_setting")
    );
    assert!(
        !retired_json
            .to_string()
            .contains("not-a-guid-setup-check-token")
    );

    let mut other_retired = configured_target(&other_workspace);
    other_retired.entra = live::entra::load_with(&policy, retired_entries(Some(&other_workspace)));
    let Ok(with_other_retired) = serve(&other_retired).await else {
        panic!("the operator reads the setup check when another workspace sets retired accounts");
    };
    assert_eq!(
        status_of(
            &serde_json::to_value(&with_other_retired).unwrap(),
            "entra_connection"
        ),
        ("skipped", "not_enabled")
    );

    let mut standalone_retired = configured_target(&other_workspace);
    standalone_retired.entra = live::entra::load_with(&policy, retired_entries(None));
    let Ok(with_standalone_retired) = serve(&standalone_retired).await else {
        panic!("the operator reads the setup check with standalone retired Entra accounts");
    };
    assert_eq!(
        status_of(
            &serde_json::to_value(&with_standalone_retired).unwrap(),
            "entra_connection"
        ),
        ("skipped", "not_enabled")
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn another_workspaces_intune_and_jamf_pro_connectors_read_like_not_enabled() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: policy.clone(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state.clone(), Path::new("unused"));
    let cookie = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, cookie.parse().unwrap());

    let directory = tempfile::tempdir().unwrap();
    let intune_secret = "setup-check-intune-secret-sentinel";
    let jamf_secret = "setup-check-jamf-pro-secret-sentinel";
    let kandji_secret = "setup-check-kandji-token-sentinel";
    let intune_file = directory.path().join("intune-secret");
    let jamf_file = directory.path().join("jamf-pro-secret");
    let kandji_file = directory.path().join("kandji-token");
    std::fs::write(&intune_file, intune_secret).unwrap();
    std::fs::write(&jamf_file, jamf_secret).unwrap();
    std::fs::write(&kandji_file, kandji_secret).unwrap();

    let configured_target = |owner: &str| {
        let intune_entries = [
            ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", owner),
            (
                "OPEN_COMPLIANCE_INTUNE_TENANT_ID",
                "11111111-1111-1111-1111-111111111111",
            ),
            (
                "OPEN_COMPLIANCE_INTUNE_CLIENT_ID",
                "22222222-2222-2222-2222-222222222222",
            ),
            (
                "OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE",
                intune_file.to_str().unwrap(),
            ),
        ];
        let jamf_entries = [
            ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", owner),
            (
                "OPEN_COMPLIANCE_JAMF_PRO_URL",
                "https://northwind.jamfcloud.com",
            ),
            ("OPEN_COMPLIANCE_JAMF_PRO_CLIENT_ID", "jamf-client"),
            (
                "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE",
                jamf_file.to_str().unwrap(),
            ),
        ];
        let kandji_entries = [
            ("OPEN_COMPLIANCE_KANDJI_WORKSPACE", owner),
            (
                "OPEN_COMPLIANCE_KANDJI_URL",
                "https://northwind.api.kandji.io",
            ),
            (
                "OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE",
                kandji_file.to_str().unwrap(),
            ),
        ];
        let find = |entries: &[(&str, &str)]| {
            let owned: Vec<(String, String)> = entries
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            move |key: &str| {
                owned
                    .iter()
                    .find_map(|(name, value)| (name == key).then(|| value.clone()))
            }
        };
        Target {
            origin: ORIGIN.to_owned(),
            public_demo: false,
            oidc: Setup::Disabled,
            github: ConnectorSetup::Disabled,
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
            intune: live::intune::load_with(&policy, find(&intune_entries)),
            jamf_pro: live::jamf_pro::load_with(&policy, find(&jamf_entries)),
            kandji: live::kandji::load_with(&policy, find(&kandji_entries)),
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
            thresholds: Thresholds::from_environment(),
        }
    };
    let disabled_target = Target {
        origin: ORIGIN.to_owned(),
        public_demo: false,
        oidc: Setup::Disabled,
        github: ConnectorSetup::Disabled,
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
        thresholds: Thresholds::from_environment(),
    };
    let serve = |target| {
        route_guard_app::serving(
            &state.access,
            Method::GET,
            "/workspace/setup-check",
            check(&state, &headers, target),
        )
    };
    let Ok(without) = serve(&disabled_target).await else {
        panic!("the operator reads the setup check");
    };
    let other_target = configured_target(&other_workspace);
    let Ok(with_other) = serve(&other_target).await else {
        panic!("the operator reads the setup check");
    };
    for id in [
        ProbeId::IntuneConnection,
        ProbeId::JamfProConnection,
        ProbeId::KandjiConnection,
    ] {
        let find = |report: &SetupCheck| {
            serde_json::to_value(report.probes.iter().find(|probe| probe.id == id).unwrap())
                .unwrap()
        };
        assert_eq!(find(&with_other), find(&without));
    }
    let normalized_bytes = |report: &SetupCheck| {
        let mut value = serde_json::to_value(report).unwrap();
        value["checkedAt"] = Value::Null;
        serde_json::to_vec(&value).unwrap()
    };
    assert_eq!(normalized_bytes(&with_other), normalized_bytes(&without));
    assert!(!with_other.probes.iter().any(|probe| matches!(
        probe.id,
        ProbeId::IntuneWorkspace | ProbeId::JamfProWorkspace | ProbeId::KandjiWorkspace
    )));

    let own_target = configured_target(&workspace);
    let Ok(with_own) = serve(&own_target).await else {
        panic!("the operator reads the setup check");
    };
    let own_json = serde_json::to_value(&with_own).unwrap();
    assert_eq!(
        status_of(&own_json, "intune_connection"),
        ("ok", "client_secret_configured")
    );
    assert_eq!(
        status_of(&own_json, "intune_workspace"),
        ("ok", "workspace_exists")
    );
    assert_eq!(
        status_of(&own_json, "jamf_pro_connection"),
        ("ok", "configured")
    );
    assert_eq!(
        status_of(&own_json, "jamf_pro_workspace"),
        ("ok", "workspace_exists")
    );
    assert_eq!(
        status_of(&own_json, "kandji_connection"),
        ("ok", "configured")
    );
    assert_eq!(
        status_of(&own_json, "kandji_workspace"),
        ("ok", "workspace_exists")
    );
    let serialized = own_json.to_string();
    assert!(!serialized.contains(intune_secret));
    assert!(!serialized.contains(jamf_secret));
    assert!(!serialized.contains(kandji_secret));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn crowdstrike_falcon_and_defender_probes_are_reported_for_own_workspace_only() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: policy.clone(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state.clone(), Path::new("unused"));
    let operator = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let _other = sign_in(&pool, &app, &other_workspace, "owner", Role::Operator).await;
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, operator.parse().unwrap());

    let directory = tempfile::tempdir().unwrap();
    let falcon_file = directory.path().join("falcon-secret");
    let defender_file = directory.path().join("defender-secret");
    let falcon_secret = "falcon-setup-check-sentinel-secret";
    let defender_secret = "defender-setup-check-sentinel-secret";
    std::fs::write(&falcon_file, format!("{falcon_secret}\n")).unwrap();
    std::fs::write(&defender_file, format!("{defender_secret}\n")).unwrap();

    let configured_target = |owner_workspace: &str| {
        let falcon_entries = [
            (
                "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE",
                owner_workspace,
            ),
            (
                "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
                "https://api.crowdstrike.com",
            ),
            ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID", "falcon-id"),
            (
                "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE",
                falcon_file.to_str().unwrap(),
            ),
        ];
        let defender_entries = [
            (
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
                owner_workspace,
            ),
            (
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
                "11111111-1111-1111-1111-111111111111",
            ),
            (
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID",
                "22222222-2222-2222-2222-222222222222",
            ),
            (
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE",
                defender_file.to_str().unwrap(),
            ),
        ];
        let find = |entries: &[(&str, &str)]| {
            let owned: Vec<(String, String)> = entries
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            move |key: &str| {
                owned
                    .iter()
                    .find_map(|(name, value)| (name == key).then(|| value.clone()))
            }
        };
        Target {
            origin: ORIGIN.to_owned(),
            public_demo: false,
            oidc: Setup::Disabled,
            github: ConnectorSetup::Disabled,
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
            crowdstrike_falcon: live::crowdstrike_falcon::load_with(&policy, find(&falcon_entries)),
            microsoft_defender_endpoint: live::microsoft_defender_endpoint::load_with(
                &policy,
                find(&defender_entries),
            ),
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
            thresholds: Thresholds::from_environment(),
        }
    };
    let disabled_target = Target {
        origin: ORIGIN.to_owned(),
        public_demo: false,
        oidc: Setup::Disabled,
        github: ConnectorSetup::Disabled,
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
        thresholds: Thresholds::from_environment(),
    };
    let serve = |target| {
        route_guard_app::serving(
            &state.access,
            Method::GET,
            "/workspace/setup-check",
            check(&state, &headers, target),
        )
    };
    let Ok(without) = serve(&disabled_target).await else {
        panic!("the operator reads the setup check");
    };
    let other_target = configured_target(&other_workspace);
    let Ok(with_other) = serve(&other_target).await else {
        panic!("the operator reads the setup check");
    };
    for id in [
        ProbeId::CrowdstrikeFalconConnection,
        ProbeId::MicrosoftDefenderEndpointConnection,
    ] {
        let find = |report: &SetupCheck| {
            serde_json::to_value(report.probes.iter().find(|probe| probe.id == id).unwrap())
                .unwrap()
        };
        assert_eq!(find(&with_other), find(&without));
    }
    assert!(!with_other.probes.iter().any(|probe| matches!(
        probe.id,
        ProbeId::CrowdstrikeFalconWorkspace | ProbeId::MicrosoftDefenderEndpointWorkspace
    )));

    let own_target = configured_target(&workspace);
    let Ok(with_own) = serve(&own_target).await else {
        panic!("the operator reads the setup check");
    };
    let own_json = serde_json::to_value(&with_own).unwrap();
    assert_eq!(
        status_of(&own_json, "crowdstrike_falcon_connection"),
        ("ok", "configured")
    );
    assert_eq!(
        status_of(&own_json, "crowdstrike_falcon_workspace"),
        ("ok", "workspace_exists")
    );
    assert_eq!(
        status_of(&own_json, "microsoft_defender_endpoint_connection"),
        ("ok", "client_secret_configured")
    );
    assert_eq!(
        status_of(&own_json, "microsoft_defender_endpoint_workspace"),
        ("ok", "workspace_exists")
    );
    let serialized = own_json.to_string();
    assert!(!serialized.contains(falcon_secret));
    assert!(!serialized.contains(defender_secret));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn datadog_probes_are_reported_for_own_workspace_only() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: policy.clone(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state.clone(), Path::new("unused"));
    let operator = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let _other = sign_in(&pool, &app, &other_workspace, "owner", Role::Operator).await;
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, operator.parse().unwrap());

    let directory = tempfile::tempdir().unwrap();
    let api_key_file = directory.path().join("datadog-api-key");
    let app_key_file = directory.path().join("datadog-app-key");
    let missing_app_key_file = directory.path().join("missing-datadog-app-key");
    let api_secret = "datadog-setup-check-api-sentinel";
    let app_secret = "datadog-setup-check-app-sentinel";
    std::fs::write(&api_key_file, format!("{api_secret}\n")).unwrap();
    std::fs::write(&app_key_file, format!("{app_secret}\n")).unwrap();

    let configured_target = |owner_workspace: &str, app_path: &Path| {
        let entries = [
            ("OPEN_COMPLIANCE_DATADOG_WORKSPACE", owner_workspace),
            ("OPEN_COMPLIANCE_DATADOG_SITE", "datadoghq.com"),
            (
                "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE",
                api_key_file.to_str().unwrap(),
            ),
            (
                "OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE",
                app_path.to_str().unwrap(),
            ),
        ];
        let owned: Vec<(String, String)> = entries
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let read = move |key: &str| {
            owned
                .iter()
                .find_map(|(name, value)| (name == key).then(|| value.clone()))
        };
        Target {
            origin: ORIGIN.to_owned(),
            public_demo: false,
            oidc: Setup::Disabled,
            github: ConnectorSetup::Disabled,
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
            datadog: live::datadog::load_with(&policy, read),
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
            thresholds: Thresholds::from_environment(),
        }
    };
    let disabled_target = Target {
        origin: ORIGIN.to_owned(),
        public_demo: false,
        oidc: Setup::Disabled,
        github: ConnectorSetup::Disabled,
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
        thresholds: Thresholds::from_environment(),
    };
    let serve = |target| {
        route_guard_app::serving(
            &state.access,
            Method::GET,
            "/workspace/setup-check",
            check(&state, &headers, target),
        )
    };
    let Ok(without) = serve(&disabled_target).await else {
        panic!("the operator reads the setup check");
    };
    let other_target = configured_target(&other_workspace, &app_key_file);
    let Ok(with_other) = serve(&other_target).await else {
        panic!("the operator reads the setup check");
    };
    let find_probe = |report: &SetupCheck, id: ProbeId| {
        serde_json::to_value(report.probes.iter().find(|probe| probe.id == id).unwrap()).unwrap()
    };
    assert_eq!(
        find_probe(&with_other, ProbeId::DatadogConnection),
        find_probe(&without, ProbeId::DatadogConnection)
    );
    assert!(
        !with_other
            .probes
            .iter()
            .any(|probe| probe.id == ProbeId::DatadogWorkspace)
    );

    let own_target = configured_target(&workspace, &app_key_file);
    let Ok(with_own) = serve(&own_target).await else {
        panic!("the operator reads the setup check");
    };
    let own_json = serde_json::to_value(&with_own).unwrap();
    assert_eq!(
        status_of(&own_json, "datadog_connection"),
        ("ok", "configured")
    );
    assert_eq!(
        status_of(&own_json, "datadog_workspace"),
        ("ok", "workspace_exists")
    );
    let serialized = own_json.to_string();
    assert!(!serialized.contains(api_secret));
    assert!(!serialized.contains(app_secret));

    let missing_app_target = configured_target(&workspace, &missing_app_key_file);
    let Ok(with_missing_app) = serve(&missing_app_target).await else {
        panic!("the operator reads the setup check");
    };
    let missing_json = serde_json::to_value(&with_missing_app).unwrap();
    assert_eq!(
        status_of(&missing_json, "datadog_connection"),
        ("failed", "app_key_unreadable")
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn knowbe4_probes_are_reported_for_own_workspace_only() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: policy.clone(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state.clone(), Path::new("unused"));
    let operator = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let _other = sign_in(&pool, &app, &other_workspace, "owner", Role::Operator).await;
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, operator.parse().unwrap());

    let directory = tempfile::tempdir().unwrap();
    let key_file = directory.path().join("knowbe4-api-key");
    let knowbe4_secret = "knowbe4-setup-check-sentinel-secret";
    std::fs::write(&key_file, format!("{knowbe4_secret}\n")).unwrap();

    let configured_target = |owner_workspace: &str| {
        let knowbe4_entries = [
            ("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", owner_workspace),
            (
                "OPEN_COMPLIANCE_KNOWBE4_BASE_URL",
                "https://us.api.knowbe4.com",
            ),
            (
                "OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE",
                key_file.to_str().unwrap(),
            ),
        ];
        let find = |entries: &[(&str, &str)]| {
            let owned: Vec<(String, String)> = entries
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            move |key: &str| {
                owned
                    .iter()
                    .find_map(|(name, value)| (name == key).then(|| value.clone()))
            }
        };
        Target {
            origin: ORIGIN.to_owned(),
            public_demo: false,
            oidc: Setup::Disabled,
            github: ConnectorSetup::Disabled,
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
            knowbe4: live::knowbe4::load_with(&policy, find(&knowbe4_entries)),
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
            thresholds: Thresholds::from_environment(),
        }
    };
    let disabled_target = Target {
        origin: ORIGIN.to_owned(),
        public_demo: false,
        oidc: Setup::Disabled,
        github: ConnectorSetup::Disabled,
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
        thresholds: Thresholds::from_environment(),
    };
    let serve = |target| {
        route_guard_app::serving(
            &state.access,
            Method::GET,
            "/workspace/setup-check",
            check(&state, &headers, target),
        )
    };
    let Ok(without) = serve(&disabled_target).await else {
        panic!("the operator reads the setup check");
    };
    let other_target = configured_target(&other_workspace);
    let Ok(with_other) = serve(&other_target).await else {
        panic!("the operator reads the setup check");
    };
    let find_probe = |report: &SetupCheck| {
        serde_json::to_value(
            report
                .probes
                .iter()
                .find(|probe| probe.id == ProbeId::Knowbe4Connection)
                .unwrap(),
        )
        .unwrap()
    };
    assert_eq!(find_probe(&with_other), find_probe(&without));
    assert!(
        !with_other
            .probes
            .iter()
            .any(|probe| probe.id == ProbeId::Knowbe4Workspace)
    );

    let own_target = configured_target(&workspace);
    let Ok(with_own) = serve(&own_target).await else {
        panic!("the operator reads the setup check");
    };
    let own_json = serde_json::to_value(&with_own).unwrap();
    assert_eq!(
        status_of(&own_json, "knowbe4_connection"),
        ("ok", "configured")
    );
    assert_eq!(
        status_of(&own_json, "knowbe4_workspace"),
        ("ok", "workspace_exists")
    );
    let serialized = own_json.to_string();
    assert!(!serialized.contains(knowbe4_secret));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn onepassword_probes_are_reported_for_own_workspace_only() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: policy.clone(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state.clone(), Path::new("unused"));
    let operator = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let _other = sign_in(&pool, &app, &other_workspace, "owner", Role::Operator).await;
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, operator.parse().unwrap());

    let directory = tempfile::tempdir().unwrap();
    let op_file = directory.path().join("onepassword-secret");
    let op_secret = "onepassword-setup-check-sentinel-secret";
    std::fs::write(&op_file, format!("{op_secret}\n")).unwrap();

    let configured_target = |owner_workspace: &str| {
        let entries = [
            ("OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE", owner_workspace),
            (
                "OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL",
                "https://api.1password.com",
            ),
            (
                "OPEN_COMPLIANCE_ONEPASSWORD_ACCOUNT_ID",
                "WX52YXL2MVEPBK43P3R4XMWKXI",
            ),
            ("OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_ID", "op-client-id"),
            (
                "OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE",
                op_file.to_str().unwrap(),
            ),
        ];
        let owned: Vec<(String, String)> = entries
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let find = move |key: &str| {
            owned
                .iter()
                .find_map(|(name, value)| (name == key).then(|| value.clone()))
        };
        Target {
            origin: ORIGIN.to_owned(),
            public_demo: false,
            oidc: Setup::Disabled,
            github: ConnectorSetup::Disabled,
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
            onepassword: live::onepassword::load_with(&policy, find),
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
            thresholds: Thresholds::from_environment(),
        }
    };
    let disabled_target = Target {
        origin: ORIGIN.to_owned(),
        public_demo: false,
        oidc: Setup::Disabled,
        github: ConnectorSetup::Disabled,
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
        thresholds: Thresholds::from_environment(),
    };
    let serve = |target| {
        route_guard_app::serving(
            &state.access,
            Method::GET,
            "/workspace/setup-check",
            check(&state, &headers, target),
        )
    };
    let Ok(without) = serve(&disabled_target).await else {
        panic!("the operator reads the setup check");
    };
    let other_target = configured_target(&other_workspace);
    let Ok(with_other) = serve(&other_target).await else {
        panic!("the operator reads the setup check");
    };
    let find_probe = |report: &SetupCheck| {
        serde_json::to_value(
            report
                .probes
                .iter()
                .find(|probe| probe.id == ProbeId::OnepasswordConnection)
                .unwrap(),
        )
        .unwrap()
    };
    assert_eq!(find_probe(&with_other), find_probe(&without));
    assert!(
        !with_other
            .probes
            .iter()
            .any(|probe| probe.id == ProbeId::OnepasswordWorkspace)
    );

    let own_target = configured_target(&workspace);
    let Ok(with_own) = serve(&own_target).await else {
        panic!("the operator reads the setup check");
    };
    let own_json = serde_json::to_value(&with_own).unwrap();
    assert_eq!(
        status_of(&own_json, "onepassword_connection"),
        ("ok", "configured")
    );
    assert_eq!(
        status_of(&own_json, "onepassword_workspace"),
        ("ok", "workspace_exists")
    );
    assert!(!own_json.to_string().contains(op_secret));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn jira_and_linear_probes_are_reported_for_own_workspace_only() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: policy.clone(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state.clone(), Path::new("unused"));
    let operator = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let _other = sign_in(&pool, &app, &other_workspace, "owner", Role::Operator).await;
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, operator.parse().unwrap());

    let directory = tempfile::tempdir().unwrap();
    let jira_file = directory.path().join("jira-token");
    let linear_file = directory.path().join("linear-token");
    let jira_secret = "jira-setup-check-sentinel-secret";
    let linear_secret = "linear-setup-check-sentinel-secret";
    let personal_key_secret = "lin_api_setup_check_sentinel_key";
    std::fs::write(&jira_file, format!("{jira_secret}\n")).unwrap();
    std::fs::write(&linear_file, format!("{linear_secret}\n")).unwrap();

    let configured_target = |owner_workspace: &str| {
        let jira_entries = [
            ("OPEN_COMPLIANCE_JIRA_WORKSPACE", owner_workspace),
            (
                "OPEN_COMPLIANCE_JIRA_CLOUD_ID",
                crate::jira::test_support::CLOUD_ID,
            ),
            (
                "OPEN_COMPLIANCE_JIRA_TOKEN_FILE",
                jira_file.to_str().unwrap(),
            ),
            (
                "OPEN_COMPLIANCE_JIRA_ACCOUNT_EMAIL",
                crate::jira::test_support::ACCOUNT_EMAIL,
            ),
        ];
        let linear_entries = [
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", owner_workspace),
            (
                "OPEN_COMPLIANCE_LINEAR_ORGANIZATION",
                crate::linear::test_support::ORGANIZATION,
            ),
            (
                "OPEN_COMPLIANCE_LINEAR_TOKEN_FILE",
                linear_file.to_str().unwrap(),
            ),
        ];
        let find = |entries: &[(&str, &str)]| {
            let owned: Vec<(String, String)> = entries
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            move |key: &str| {
                owned
                    .iter()
                    .find_map(|(name, value)| (name == key).then(|| value.clone()))
            }
        };
        Target {
            origin: ORIGIN.to_owned(),
            public_demo: false,
            oidc: Setup::Disabled,
            github: ConnectorSetup::Disabled,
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
            jira: live::jira::load_with(&policy, find(&jira_entries)),
            linear: live::linear::load_with(&policy, find(&linear_entries)),
            snyk: ConnectorSetup::Disabled,
            sophos_central: ConnectorSetup::Disabled,
            snowflake: ConnectorSetup::Disabled,
            tenable_vm: ConnectorSetup::Disabled,
            qualys_vmdr: ConnectorSetup::Disabled,
            evidence_directory: None,
            thresholds: Thresholds::from_environment(),
        }
    };
    let disabled_target = Target {
        origin: ORIGIN.to_owned(),
        public_demo: false,
        oidc: Setup::Disabled,
        github: ConnectorSetup::Disabled,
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
        thresholds: Thresholds::from_environment(),
    };
    let serve = |target| {
        route_guard_app::serving(
            &state.access,
            Method::GET,
            "/workspace/setup-check",
            check(&state, &headers, target),
        )
    };

    // 1. Cross-workspace isolation: another workspace's Jira/Linear config reads identically to
    // disabled, emits no workspace probe, and leaks neither workspace ID nor secrets.
    let Ok(without) = serve(&disabled_target).await else {
        panic!("the operator reads the setup check");
    };
    let other_target = configured_target(&other_workspace);
    let Ok(with_other) = serve(&other_target).await else {
        panic!("the operator reads the setup check");
    };
    for id in [ProbeId::JiraConnection, ProbeId::LinearConnection] {
        let find = |report: &SetupCheck| {
            serde_json::to_value(report.probes.iter().find(|probe| probe.id == id).unwrap())
                .unwrap()
        };
        assert_eq!(find(&with_other), find(&without));
    }
    assert!(
        !with_other
            .probes
            .iter()
            .any(|probe| matches!(probe.id, ProbeId::JiraWorkspace | ProbeId::LinearWorkspace))
    );
    let other_serialized = serde_json::to_value(&with_other).unwrap().to_string();
    assert!(!other_serialized.contains(&other_workspace));
    assert!(!other_serialized.contains(jira_secret));
    assert!(!other_serialized.contains(linear_secret));

    // 2. Own-workspace configured: connection & workspace probes succeed with zero secret leak.
    let own_target = configured_target(&workspace);
    let Ok(with_own) = serve(&own_target).await else {
        panic!("the operator reads the setup check");
    };
    let own_json = serde_json::to_value(&with_own).unwrap();
    assert_eq!(
        status_of(&own_json, "jira_connection"),
        ("ok", "configured")
    );
    assert_eq!(
        status_of(&own_json, "jira_workspace"),
        ("ok", "workspace_exists")
    );
    assert_eq!(
        status_of(&own_json, "linear_connection"),
        ("ok", "configured")
    );
    assert_eq!(
        status_of(&own_json, "linear_workspace"),
        ("ok", "workspace_exists")
    );
    let serialized = own_json.to_string();
    assert!(!serialized.contains(jira_secret));
    assert!(!serialized.contains(linear_secret));

    // 3. A Linear lin_api_ personal API key is a usable credential, reported without leaking
    // the key.
    std::fs::write(&linear_file, format!("{personal_key_secret}\n")).unwrap();
    let Ok(with_pak) = serve(&own_target).await else {
        panic!("the operator reads the setup check");
    };
    let pak_json = serde_json::to_value(&with_pak).unwrap();
    assert_eq!(
        status_of(&pak_json, "linear_connection"),
        ("ok", "configured")
    );
    assert!(!pak_json.to_string().contains(personal_key_secret));

    // 4. Linear OAuth client_credentials mode: reports oauth_configured for own workspace only,
    // stays identical to disabled for another workspace, fails with client_secret_unreadable when
    // blank, and never leaks the client secret or other workspace ID.
    let linear_oauth_file = directory.path().join("linear-client-secret");
    let linear_oauth_secret = "linear-setup-check-oauth-client-secret-sentinel";
    std::fs::write(&linear_oauth_file, format!("{linear_oauth_secret}\n")).unwrap();
    let oauth_target_for = |target_workspace: &str| {
        let entries = [
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", target_workspace),
            (
                "OPEN_COMPLIANCE_LINEAR_ORGANIZATION",
                crate::linear::test_support::ORGANIZATION,
            ),
            (
                "OPEN_COMPLIANCE_LINEAR_CLIENT_ID",
                crate::linear::test_support::CLIENT_ID,
            ),
            (
                "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE",
                linear_oauth_file.to_str().unwrap(),
            ),
        ];
        Target {
            origin: ORIGIN.to_owned(),
            public_demo: false,
            oidc: Setup::Disabled,
            github: ConnectorSetup::Disabled,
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
            linear: live::linear::load_with(&policy, |key| {
                entries
                    .iter()
                    .find_map(|(name, value)| (*name == key).then(|| (*value).to_owned()))
            }),
            snyk: ConnectorSetup::Disabled,
            sophos_central: ConnectorSetup::Disabled,
            snowflake: ConnectorSetup::Disabled,
            tenable_vm: ConnectorSetup::Disabled,
            qualys_vmdr: ConnectorSetup::Disabled,
            evidence_directory: None,
            thresholds: Thresholds::from_environment(),
        }
    };
    let linear_connection_probe = |report: &SetupCheck| {
        serde_json::to_value(
            report
                .probes
                .iter()
                .find(|probe| probe.id == ProbeId::LinearConnection)
                .unwrap(),
        )
        .unwrap()
    };

    let other_oauth_target = oauth_target_for(&other_workspace);
    let Ok(with_other_oauth) = serve(&other_oauth_target).await else {
        panic!("the operator reads the setup check");
    };
    assert_eq!(
        linear_connection_probe(&with_other_oauth),
        linear_connection_probe(&without)
    );
    assert!(
        !with_other_oauth
            .probes
            .iter()
            .any(|probe| probe.id == ProbeId::LinearWorkspace)
    );
    let other_oauth_serialized = serde_json::to_value(&with_other_oauth).unwrap().to_string();
    assert!(!other_oauth_serialized.contains(&other_workspace));
    assert!(!other_oauth_serialized.contains(linear_oauth_secret));

    let oauth_target = oauth_target_for(&workspace);
    let Ok(with_oauth) = serve(&oauth_target).await else {
        panic!("the operator reads the setup check");
    };
    let oauth_json = serde_json::to_value(&with_oauth).unwrap();
    assert_eq!(
        status_of(&oauth_json, "linear_connection"),
        ("ok", "oauth_configured")
    );
    assert_eq!(
        status_of(&oauth_json, "linear_workspace"),
        ("ok", "workspace_exists")
    );
    assert!(!oauth_json.to_string().contains(linear_oauth_secret));

    std::fs::write(&linear_oauth_file, "   \n").unwrap();
    let Ok(with_blank_oauth) = serve(&oauth_target).await else {
        panic!("the operator reads the setup check");
    };
    let blank_oauth_json = serde_json::to_value(&with_blank_oauth).unwrap();
    assert_eq!(
        status_of(&blank_oauth_json, "linear_connection"),
        ("failed", "client_secret_unreadable")
    );
    assert!(!blank_oauth_json.to_string().contains(linear_oauth_secret));

    let Ok(with_other_blank_oauth) = serve(&other_oauth_target).await else {
        panic!("the operator reads the setup check");
    };
    assert_eq!(
        linear_connection_probe(&with_other_blank_oauth),
        linear_connection_probe(&without)
    );
    assert!(
        !with_other_blank_oauth
            .probes
            .iter()
            .any(|probe| probe.id == ProbeId::LinearWorkspace)
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn snyk_setup_check_probes_scope_to_workspace_and_never_leak_secrets() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: policy.clone(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state.clone(), Path::new("unused"));
    let operator = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let _other = sign_in(&pool, &app, &other_workspace, "priya-shah", Role::Operator).await;
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, operator.parse().unwrap());

    let dir = tempfile::tempdir().unwrap();
    let snyk_file = dir.path().join("snyk-token");
    let snyk_secret = "snyk-setup-sentinel-token-never-print";
    std::fs::write(&snyk_file, format!("{snyk_secret}\n")).unwrap();

    let make_target = |owner_workspace: Option<&str>| {
        let snyk = match owner_workspace {
            Some(owner) => {
                let entries = [
                    ("OPEN_COMPLIANCE_SNYK_WORKSPACE", owner),
                    ("OPEN_COMPLIANCE_SNYK_REGION", "SNYK-US-01"),
                    (
                        "OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE",
                        snyk_file.to_str().unwrap(),
                    ),
                    (
                        "OPEN_COMPLIANCE_SNYK_ORG_ID",
                        crate::snyk::test_support::ORG_NORTHWIND_ID,
                    ),
                ];
                let owned: Vec<(String, String)> = entries
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect();
                live::snyk::load_with(&policy, move |key| {
                    owned
                        .iter()
                        .find_map(|(name, value)| (name == key).then(|| value.clone()))
                })
            }
            None => ConnectorSetup::Disabled,
        };
        Target {
            origin: ORIGIN.to_owned(),
            public_demo: false,
            oidc: Setup::Disabled,
            github: ConnectorSetup::Disabled,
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
            snyk,
            sophos_central: ConnectorSetup::Disabled,
            snowflake: ConnectorSetup::Disabled,
            tenable_vm: ConnectorSetup::Disabled,
            qualys_vmdr: ConnectorSetup::Disabled,
            evidence_directory: None,
            thresholds: Thresholds::from_environment(),
        }
    };
    let serve = |target| {
        route_guard_app::serving(
            &state.access,
            Method::GET,
            "/workspace/setup-check",
            check(&state, &headers, target),
        )
    };

    // Another workspace's Snyk configuration reads byte-identically to disabled.
    let disabled = make_target(None);
    let other = make_target(Some(&other_workspace));
    let Ok(without) = serve(&disabled).await else {
        panic!("operator reads setup check");
    };
    let Ok(with_other) = serve(&other).await else {
        panic!("operator reads setup check");
    };
    let snyk_probe = |report: &SetupCheck| {
        serde_json::to_value(
            report
                .probes
                .iter()
                .find(|probe| probe.id == ProbeId::SnykConnection)
                .unwrap(),
        )
        .unwrap()
    };
    assert_eq!(snyk_probe(&with_other), snyk_probe(&without));
    assert!(
        !with_other
            .probes
            .iter()
            .any(|probe| probe.id == ProbeId::SnykWorkspace)
    );
    let other_text = serde_json::to_value(&with_other).unwrap().to_string();
    assert!(!other_text.contains(&other_workspace));
    assert!(!other_text.contains(snyk_secret));

    // Own workspace configured -> both snyk_connection and snyk_workspace succeed with zero leak.
    let own = make_target(Some(&workspace));
    let Ok(with_own) = serve(&own).await else {
        panic!("operator reads setup check");
    };
    let own_json = serde_json::to_value(&with_own).unwrap();
    assert_eq!(
        status_of(&own_json, "snyk_connection"),
        ("ok", "configured")
    );
    assert_eq!(
        status_of(&own_json, "snyk_workspace"),
        ("ok", "workspace_exists")
    );
    let own_text = own_json.to_string();
    assert!(!own_text.contains(snyk_secret));
    assert!(!own_text.contains(snyk_file.to_str().unwrap()));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn sophos_central_setup_check_probes_scope_to_workspace_and_never_leak_secrets() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: policy.clone(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state.clone(), Path::new("unused"));
    let operator = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let _other = sign_in(&pool, &app, &other_workspace, "priya-shah", Role::Operator).await;
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, operator.parse().unwrap());

    let dir = tempfile::tempdir().unwrap();
    let secret_file = dir.path().join("sophos-secret");
    let secret_sentinel = "sophos-setup-sentinel-secret-never-print";
    std::fs::write(&secret_file, format!("{secret_sentinel}\n")).unwrap();

    let make_target = |owner_workspace: Option<&str>| {
        let sophos_central = match owner_workspace {
            Some(owner) => {
                let entries = [
                    ("OPEN_COMPLIANCE_SOPHOS_CENTRAL_WORKSPACE", owner.to_owned()),
                    (
                        "OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_ID",
                        "client-id-1".to_owned(),
                    ),
                    (
                        "OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_SECRET_FILE",
                        secret_file.to_str().unwrap().to_owned(),
                    ),
                ];
                live::sophos_central::load_with(&policy, move |key| {
                    entries
                        .iter()
                        .find_map(|(name, value)| (*name == key).then(|| value.clone()))
                })
            }
            None => ConnectorSetup::Disabled,
        };
        Target {
            origin: ORIGIN.to_owned(),
            public_demo: false,
            oidc: Setup::Disabled,
            github: ConnectorSetup::Disabled,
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
            sophos_central,
            snowflake: ConnectorSetup::Disabled,
            tenable_vm: ConnectorSetup::Disabled,
            qualys_vmdr: ConnectorSetup::Disabled,
            evidence_directory: None,
            thresholds: Thresholds::from_environment(),
        }
    };
    let serve = |target| {
        route_guard_app::serving(
            &state.access,
            Method::GET,
            "/workspace/setup-check",
            check(&state, &headers, target),
        )
    };

    let disabled = make_target(None);
    let other = make_target(Some(&other_workspace));
    let Ok(without) = serve(&disabled).await else {
        panic!("operator reads setup check");
    };
    let Ok(with_other) = serve(&other).await else {
        panic!("operator reads setup check");
    };
    let probe = |report: &SetupCheck| {
        serde_json::to_value(
            report
                .probes
                .iter()
                .find(|probe| probe.id == ProbeId::SophosCentralConnection)
                .unwrap(),
        )
        .unwrap()
    };
    assert_eq!(probe(&with_other), probe(&without));
    assert!(
        !with_other
            .probes
            .iter()
            .any(|probe| probe.id == ProbeId::SophosCentralWorkspace)
    );
    let other_text = serde_json::to_value(&with_other).unwrap().to_string();
    assert!(!other_text.contains(&other_workspace));
    assert!(!other_text.contains(secret_sentinel));

    let own = make_target(Some(&workspace));
    let Ok(with_own) = serve(&own).await else {
        panic!("operator reads setup check");
    };
    let own_json = serde_json::to_value(&with_own).unwrap();
    assert_eq!(
        status_of(&own_json, "sophos_central_connection"),
        ("ok", "configured")
    );
    assert_eq!(
        status_of(&own_json, "sophos_central_workspace"),
        ("ok", "workspace_exists")
    );
    let own_text = own_json.to_string();
    assert!(!own_text.contains(secret_sentinel));
    assert!(!own_text.contains(secret_file.to_str().unwrap()));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn tenable_vm_and_qualys_vmdr_setup_check_probes_scope_to_workspace_and_never_leak_secrets() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: policy.clone(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state.clone(), Path::new("unused"));
    let operator = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let _other = sign_in(&pool, &app, &other_workspace, "priya-shah", Role::Operator).await;
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, operator.parse().unwrap());

    let dir = tempfile::tempdir().unwrap();
    let tenable_access_file = dir.path().join("tenable-access");
    let tenable_secret_file = dir.path().join("tenable-secret");
    let tenable_access_secret = "tenable-setup-access-sentinel-never-print";
    let tenable_secret_secret = "tenable-setup-secret-sentinel-never-print";
    std::fs::write(&tenable_access_file, format!("{tenable_access_secret}\n")).unwrap();
    std::fs::write(&tenable_secret_file, format!("{tenable_secret_secret}\n")).unwrap();

    let qualys_user_file = dir.path().join("qualys-user");
    let qualys_pass_file = dir.path().join("qualys-pass");
    let qualys_user_secret = "qualys_setup_user_sentinel";
    let qualys_pass_secret = "qualys-setup-pass-sentinel-never-print";
    std::fs::write(&qualys_user_file, format!("{qualys_user_secret}\n")).unwrap();
    std::fs::write(&qualys_pass_file, format!("{qualys_pass_secret}\n")).unwrap();

    let make_target = |owner_workspace: Option<&str>| {
        let tenable_vm = match owner_workspace {
            Some(owner) => {
                let owned = [
                    (
                        "OPEN_COMPLIANCE_TENABLE_VM_WORKSPACE".to_owned(),
                        owner.to_owned(),
                    ),
                    (
                        "OPEN_COMPLIANCE_TENABLE_VM_DEPLOYMENT".to_owned(),
                        "cloud".to_owned(),
                    ),
                    (
                        "OPEN_COMPLIANCE_TENABLE_VM_ACCESS_KEY_FILE".to_owned(),
                        tenable_access_file.to_str().unwrap().to_owned(),
                    ),
                    (
                        "OPEN_COMPLIANCE_TENABLE_VM_SECRET_KEY_FILE".to_owned(),
                        tenable_secret_file.to_str().unwrap().to_owned(),
                    ),
                ];
                live::tenable_vm::load_with(&policy, move |key| {
                    owned
                        .iter()
                        .find_map(|(name, value)| (name == key).then(|| value.clone()))
                })
            }
            None => ConnectorSetup::Disabled,
        };
        let qualys_vmdr = match owner_workspace {
            Some(owner) => {
                let owned = [
                    (
                        "OPEN_COMPLIANCE_QUALYS_VMDR_WORKSPACE".to_owned(),
                        owner.to_owned(),
                    ),
                    (
                        "OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM".to_owned(),
                        "US1".to_owned(),
                    ),
                    (
                        "OPEN_COMPLIANCE_QUALYS_VMDR_USERNAME_FILE".to_owned(),
                        qualys_user_file.to_str().unwrap().to_owned(),
                    ),
                    (
                        "OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE".to_owned(),
                        qualys_pass_file.to_str().unwrap().to_owned(),
                    ),
                ];
                live::qualys_vmdr::load_with(&policy, move |key| {
                    owned
                        .iter()
                        .find_map(|(name, value)| (name == key).then(|| value.clone()))
                })
            }
            None => ConnectorSetup::Disabled,
        };
        Target {
            origin: ORIGIN.to_owned(),
            public_demo: false,
            oidc: Setup::Disabled,
            github: ConnectorSetup::Disabled,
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
            tenable_vm,
            qualys_vmdr,
            evidence_directory: None,
            thresholds: Thresholds::from_environment(),
        }
    };
    let serve = |target| {
        route_guard_app::serving(
            &state.access,
            Method::GET,
            "/workspace/setup-check",
            check(&state, &headers, target),
        )
    };

    let disabled = make_target(None);
    let other = make_target(Some(&other_workspace));
    let Ok(without) = serve(&disabled).await else {
        panic!("operator reads setup check");
    };
    let Ok(with_other) = serve(&other).await else {
        panic!("operator reads setup check");
    };
    for probe_id in [ProbeId::TenableVmConnection, ProbeId::QualysVmdrConnection] {
        let pick = |report: &SetupCheck| {
            serde_json::to_value(
                report
                    .probes
                    .iter()
                    .find(|probe| probe.id == probe_id)
                    .unwrap(),
            )
            .unwrap()
        };
        assert_eq!(pick(&with_other), pick(&without));
    }
    for ws_probe_id in [ProbeId::TenableVmWorkspace, ProbeId::QualysVmdrWorkspace] {
        assert!(
            !with_other
                .probes
                .iter()
                .any(|probe| probe.id == ws_probe_id)
        );
    }
    let other_text = serde_json::to_value(&with_other).unwrap().to_string();
    for secret in [
        other_workspace.as_str(),
        tenable_access_secret,
        tenable_secret_secret,
        qualys_user_secret,
        qualys_pass_secret,
        tenable_access_file.to_str().unwrap(),
        tenable_secret_file.to_str().unwrap(),
        qualys_user_file.to_str().unwrap(),
        qualys_pass_file.to_str().unwrap(),
    ] {
        assert!(!other_text.contains(secret), "leaked {secret}");
    }

    let own = make_target(Some(&workspace));
    let Ok(with_own) = serve(&own).await else {
        panic!("operator reads setup check");
    };
    let own_json = serde_json::to_value(&with_own).unwrap();
    for (id, expected) in [
        ("tenable_vm_connection", ("ok", "configured")),
        ("tenable_vm_workspace", ("ok", "workspace_exists")),
        ("qualys_vmdr_connection", ("ok", "configured")),
        ("qualys_vmdr_workspace", ("ok", "workspace_exists")),
    ] {
        assert_eq!(status_of(&own_json, id), expected, "{id}");
    }
    let own_text = own_json.to_string();
    for secret in [
        tenable_access_secret,
        tenable_secret_secret,
        qualys_user_secret,
        qualys_pass_secret,
        tenable_access_file.to_str().unwrap(),
        tenable_secret_file.to_str().unwrap(),
        qualys_user_file.to_str().unwrap(),
        qualys_pass_file.to_str().unwrap(),
    ] {
        assert!(!own_text.contains(secret), "leaked {secret}");
    }
}
