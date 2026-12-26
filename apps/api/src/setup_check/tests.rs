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
    server_secret::EncryptionSecret,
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

/// A deployment with no connector set up.
fn disabled_target() -> Target {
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
        tenable_vm: ConnectorSetup::Disabled,
        qualys_vmdr: ConnectorSetup::Disabled,
        evidence_directory: None,
        backup_status: None,
        malware_scanner: Ok(None),
        thresholds: Thresholds::from_environment(),
    }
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
    let foreign = app
        .clone()
        .layer(axum::Extension(crate::clerk::Connector::of(clerk)));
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
        github,
        ..disabled_target()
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

/// The settings each connector needs besides its workspace and its secret files.
const CONNECTOR_SETTINGS: &[(&str, &str)] = &[
    (
        "OPEN_COMPLIANCE_ENTRA_TENANT_ID",
        "11111111-1111-1111-1111-111111111111",
    ),
    (
        "OPEN_COMPLIANCE_ENTRA_CLIENT_ID",
        "22222222-2222-2222-2222-222222222222",
    ),
    ("OPEN_COMPLIANCE_OKTA_ORG_URL", "https://northwind.okta.com"),
    ("OPEN_COMPLIANCE_OKTA_CLIENT_ID", "0oanorthwind0service"),
    ("OPEN_COMPLIANCE_SUPABASE_ORG_SLUG", "northwind-org"),
    ("OPEN_COMPLIANCE_VERCEL_TEAM_ID", "team_northwind"),
    (
        "OPEN_COMPLIANCE_CLOUDFLARE_ACCOUNT_ID",
        "0123456789abcdef0123456789abcdef",
    ),
    ("OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG", "northwind-team"),
    (
        "OPEN_COMPLIANCE_INTUNE_TENANT_ID",
        "11111111-1111-1111-1111-111111111111",
    ),
    (
        "OPEN_COMPLIANCE_INTUNE_CLIENT_ID",
        "22222222-2222-2222-2222-222222222222",
    ),
    (
        "OPEN_COMPLIANCE_JAMF_PRO_URL",
        "https://northwind.jamfcloud.com",
    ),
    ("OPEN_COMPLIANCE_JAMF_PRO_CLIENT_ID", "jamf-client"),
    (
        "OPEN_COMPLIANCE_KANDJI_URL",
        "https://northwind.api.kandji.io",
    ),
    (
        "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
        "https://api.crowdstrike.com",
    ),
    ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID", "falcon-id"),
    (
        "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
        "11111111-1111-1111-1111-111111111111",
    ),
    (
        "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID",
        "22222222-2222-2222-2222-222222222222",
    ),
    ("OPEN_COMPLIANCE_DATADOG_SITE", "datadoghq.com"),
    (
        "OPEN_COMPLIANCE_KNOWBE4_BASE_URL",
        "https://us.api.knowbe4.com",
    ),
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
        "OPEN_COMPLIANCE_JIRA_CLOUD_ID",
        crate::jira::test_support::CLOUD_ID,
    ),
    (
        "OPEN_COMPLIANCE_JIRA_ACCOUNT_EMAIL",
        crate::jira::test_support::ACCOUNT_EMAIL,
    ),
    (
        "OPEN_COMPLIANCE_LINEAR_ORGANIZATION",
        crate::linear::test_support::ORGANIZATION,
    ),
    ("OPEN_COMPLIANCE_SNYK_REGION", "SNYK-US-01"),
    (
        "OPEN_COMPLIANCE_SNYK_ORG_ID",
        crate::snyk::test_support::ORG_NORTHWIND_ID,
    ),
    ("OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_ID", "client-id-1"),
    ("OPEN_COMPLIANCE_TENABLE_VM_DEPLOYMENT", "cloud"),
    ("OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM", "US1"),
];

/// The settings that name a secret file. Each file holds a value of its own that no answer may show.
const CONNECTOR_SECRET_FILES: &[&str] = &[
    "OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE",
    "OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE",
    "OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE",
    "OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE",
    "OPEN_COMPLIANCE_VERCEL_TOKEN_FILE",
    "OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE",
    "OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE",
    "OPEN_COMPLIANCE_AZURE_DEVOPS_PAT_FILE",
    "OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE",
    "OPEN_COMPLIANCE_GITLAB_TOKEN_FILE",
    "OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE",
    "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE",
    "OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE",
    "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE",
    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE",
    "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE",
    "OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE",
    "OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE",
    "OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE",
    "OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE",
    "OPEN_COMPLIANCE_JIRA_TOKEN_FILE",
    "OPEN_COMPLIANCE_LINEAR_TOKEN_FILE",
    "OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE",
    "OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_SECRET_FILE",
    "OPEN_COMPLIANCE_TENABLE_VM_ACCESS_KEY_FILE",
    "OPEN_COMPLIANCE_TENABLE_VM_SECRET_KEY_FILE",
    "OPEN_COMPLIANCE_QUALYS_VMDR_USERNAME_FILE",
    "OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE",
];

/// Each connector of [`connected_target`], with the code its connection answers once it is set up.
const CONNECTED: &[(&str, &str)] = &[
    ("entra", "client_secret_configured"),
    ("okta", "configured"),
    ("rippling", "configured"),
    ("jumpcloud", "configured"),
    ("supabase", "configured"),
    ("vercel", "configured"),
    ("cloudflare", "configured"),
    ("netlify", "configured"),
    ("azure_devops", "pat_configured"),
    ("bitbucket", "configured"),
    ("gitlab", "configured"),
    ("intune", "client_secret_configured"),
    ("jamf_pro", "configured"),
    ("kandji", "configured"),
    ("crowdstrike_falcon", "configured"),
    ("microsoft_defender_endpoint", "client_secret_configured"),
    ("datadog", "configured"),
    ("knowbe4", "configured"),
    ("onepassword", "configured"),
    ("pagerduty", "api_key_configured"),
    ("jira", "configured"),
    ("linear", "configured"),
    ("snyk", "configured"),
    ("sophos_central", "configured"),
    ("tenable_vm", "configured"),
    ("qualys_vmdr", "configured"),
];

/// Every connector of [`CONNECTED`], set up from what `read` answers.
fn connected_target(policy: &AccessPolicy, read: impl Fn(&str) -> Option<String>) -> Target {
    let encryption = || Ok(Some(EncryptionSecret::from_bytes(&[7u8; 32])));
    Target {
        entra: live::entra::load_with(policy, &read),
        okta: live::okta::load_with(policy, &read),
        rippling: live::rippling::load_with(policy, &read),
        jumpcloud: live::jumpcloud::load_with(policy, &read, encryption),
        supabase: live::supabase::load_with(policy, &read),
        vercel: live::vercel::load_with(policy, &read),
        cloudflare: live::cloudflare::load_with(policy, &read),
        netlify: live::netlify::load_with(policy, &read),
        azure_devops: live::azure_devops::load_with(policy, &read, encryption),
        bitbucket: live::bitbucket::load_with(policy, &read, encryption),
        gitlab: live::gitlab::load_with(policy, &read, encryption),
        intune: live::intune::load_with(policy, &read),
        jamf_pro: live::jamf_pro::load_with(policy, &read),
        kandji: live::kandji::load_with(policy, &read),
        crowdstrike_falcon: live::crowdstrike_falcon::load_with(policy, &read),
        microsoft_defender_endpoint: live::microsoft_defender_endpoint::load_with(policy, &read),
        datadog: live::datadog::load_with(policy, &read),
        knowbe4: live::knowbe4::load_with(policy, &read),
        onepassword: live::onepassword::load_with(policy, &read),
        pagerduty: live::pagerduty::load_with(policy, &read),
        jira: live::jira::load_with(policy, &read),
        linear: live::linear::load_with(policy, &read),
        snyk: live::snyk::load_with(policy, &read),
        sophos_central: live::sophos_central::load_with(policy, &read),
        tenable_vm: live::tenable_vm::load_with(policy, &read),
        qualys_vmdr: live::qualys_vmdr::load_with(policy, &read),
        ..disabled_target()
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_connectors_setup_is_reported_to_its_own_workspace_only_and_never_shows_a_secret() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let own = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state.clone(), Path::new("unused"));
    let cookie = sign_in(&pool, &app, &own, "owner", Role::Operator).await;
    sign_in(&pool, &app, &other, "owner", Role::Operator).await;
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, cookie.parse().unwrap());

    let directory = tempfile::tempdir().unwrap();
    let file = |name: &str| directory.path().join(name).to_str().unwrap().to_owned();
    let secret_in = |name: &str| format!("sentinel-{}", name.to_lowercase().replace('_', "-"));
    let mut settings: Vec<(&str, String)> = CONNECTOR_SETTINGS
        .iter()
        .map(|(name, value)| (*name, (*value).to_owned()))
        .collect();
    let mut secrets = Vec::new();
    for name in CONNECTOR_SECRET_FILES {
        std::fs::write(file(name), format!("{}\n", secret_in(name))).unwrap();
        settings.push((name, file(name)));
        secrets.push(secret_in(name));
    }
    let okta_key = std::str::from_utf8(crate::test_support::rsa_private_key_pem()).unwrap();
    std::fs::write(file("okta-key.pem"), okta_key).unwrap();
    settings.push((
        "OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE",
        file("okta-key.pem"),
    ));
    secrets.extend(
        okta_key
            .lines()
            .filter(|line| !line.starts_with("-----") && !line.is_empty())
            .map(str::to_owned),
    );

    // The connectors of one workspace. `changes` replaces settings; `None` takes one away.
    let target = |owner: &str, changes: &[(&str, Option<String>)]| {
        connected_target(&state.access, |key| {
            if let Some((_, value)) = changes.iter().find(|(name, _)| *name == key) {
                return value.clone();
            }
            if key.ends_with("_WORKSPACE") {
                return Some(owner.to_owned());
            }
            settings
                .iter()
                .find_map(|(name, value)| (*name == key).then(|| value.clone()))
        })
    };
    let report = async |target: Target| {
        let Ok(report) = route_guard_app::serving(
            &state.access,
            Method::GET,
            "/workspace/setup-check",
            check(&state, &headers, &target),
        )
        .await
        else {
            panic!("the operator reads the setup check");
        };
        let mut body = serde_json::to_value(report).unwrap();
        body["checkedAt"] = Value::Null;
        let text = body.to_string();
        for hidden in secrets
            .iter()
            .map(String::as_str)
            .chain([other.as_str(), directory.path().to_str().unwrap()])
        {
            assert!(!text.contains(hidden), "the setup check shows {hidden}");
        }
        body
    };

    // Another workspace's connectors read exactly like none.
    let none = report(disabled_target()).await;
    for (name, _) in CONNECTED {
        assert_eq!(
            status_of(&none, &format!("{name}_connection")),
            ("skipped", "not_enabled")
        );
    }
    assert_eq!(report(target(&other, &[])).await, none);

    let answer = report(target(&own, &[])).await;
    for (name, configured) in CONNECTED {
        assert_eq!(
            status_of(&answer, &format!("{name}_connection")),
            ("ok", *configured),
            "{name}"
        );
        assert_eq!(
            status_of(&answer, &format!("{name}_workspace")),
            ("ok", "workspace_exists"),
            "{name}"
        );
    }

    let missing_key = [("OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE", Some(file("none")))];
    assert_eq!(
        status_of(
            &report(target(&own, &missing_key)).await,
            "datadog_connection"
        ),
        ("failed", "app_key_unreadable")
    );

    // The retired accounts setting is a warning to the workspace that has it, never to another one,
    // and never on its own. Its value is not shown.
    let retired = (
        "OPEN_COMPLIANCE_ENTRA_ACCOUNTS",
        Some("not-a-guid-setup-check-token".to_owned()),
    );
    let warned = report(target(&own, std::slice::from_ref(&retired))).await;
    assert_eq!(
        status_of(&warned, "entra_connection"),
        ("warning", "retired_accounts_setting")
    );
    assert!(!warned.to_string().contains("not-a-guid-setup-check-token"));
    assert_eq!(
        report(target(&other, std::slice::from_ref(&retired))).await,
        none
    );
    let alone = [
        retired,
        ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", None),
        ("OPEN_COMPLIANCE_ENTRA_TENANT_ID", None),
        ("OPEN_COMPLIANCE_ENTRA_CLIENT_ID", None),
        ("OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE", None),
    ];
    assert_eq!(report(target(&other, &alone)).await, none);

    // Linear also signs in with a personal API key or with an OAuth client.
    let personal_key = "lin_api_setup_check_sentinel_key";
    std::fs::write(file("personal-key"), format!("{personal_key}\n")).unwrap();
    let with_key = [(
        "OPEN_COMPLIANCE_LINEAR_TOKEN_FILE",
        Some(file("personal-key")),
    )];
    let answer = report(target(&own, &with_key)).await;
    assert_eq!(
        status_of(&answer, "linear_connection"),
        ("ok", "configured")
    );
    assert!(!answer.to_string().contains(personal_key));

    let client_secret = "linear-setup-check-oauth-client-secret-sentinel";
    std::fs::write(file("client-secret"), format!("{client_secret}\n")).unwrap();
    let with_client = [
        ("OPEN_COMPLIANCE_LINEAR_TOKEN_FILE", None),
        (
            "OPEN_COMPLIANCE_LINEAR_CLIENT_ID",
            Some(crate::linear::test_support::CLIENT_ID.to_owned()),
        ),
        (
            "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE",
            Some(file("client-secret")),
        ),
    ];
    assert_eq!(report(target(&other, &with_client)).await, none);
    let answer = report(target(&own, &with_client)).await;
    assert_eq!(
        status_of(&answer, "linear_connection"),
        ("ok", "oauth_configured")
    );
    assert_eq!(
        status_of(&answer, "linear_workspace"),
        ("ok", "workspace_exists")
    );
    assert!(!answer.to_string().contains(client_secret));

    std::fs::write(file("client-secret"), "   \n").unwrap();
    assert_eq!(report(target(&other, &with_client)).await, none);
    assert_eq!(
        status_of(
            &report(target(&own, &with_client)).await,
            "linear_connection"
        ),
        ("failed", "client_secret_unreadable")
    );
}
