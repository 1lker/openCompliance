use std::{
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

use super::*;
use crate::access::Role;
use crate::evidence_store::EvidenceStore;
use crate::github_transport::fake_listing;

const ORIGIN: &str = "http://127.0.0.1:3000";

async fn fixture_capture(router: &Router, cookie: &str, workspace: &str) -> (StatusCode, Value) {
    post_fixture(
        router,
        cookie,
        "/api/connectors/github/capture",
        json!({"workspaceId": workspace, "pullRequest": 10}),
    )
    .await
}

async fn post_fixture(
    router: &Router,
    cookie: &str,
    path: &str,
    body: Value,
) -> (StatusCode, Value) {
    request_fixture(router, cookie, axum::http::Method::POST, path, body).await
}

async fn post_fixture_response(router: &Router, cookie: &str, path: &str, body: Value) -> Response {
    request_fixture_response(router, cookie, axum::http::Method::POST, path, body).await
}

async fn request_fixture(
    router: &Router,
    cookie: &str,
    method: axum::http::Method,
    path: &str,
    body: Value,
) -> (StatusCode, Value) {
    let response = request_fixture_response(router, cookie, method, path, body).await;
    (
        response.status(),
        serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap(),
    )
}

async fn request_fixture_response(
    router: &Router,
    cookie: &str,
    method: axum::http::Method,
    path: &str,
    body: Value,
) -> Response {
    router
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, cookie)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn sign_in_fixture(router: &Router, code: &str) -> String {
    let response = post_fixture_response(router, "", "/api/session", json!({"code": code})).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn oidc_fixture_session(
    pool: &sqlx::PgPool,
    access_policy: &AccessPolicy,
    workspace: &str,
    member: &str,
) -> String {
    let policy = access_policy.oidc.as_ref().unwrap();
    let mut tx = pool.begin().await.unwrap();
    access::grant(&mut tx, workspace, member, Role::Operator, None)
        .await
        .unwrap();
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
    .bind(digest.as_slice()).bind(workspace).bind(member).bind(&policy.issuer)
    .bind(&policy.acr).bind(policy.generation).execute(&mut *tx).await.unwrap();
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

async fn schedule_history(router: &Router, cookie: &str, path: &str) -> (StatusCode, Value) {
    let response = router
        .clone()
        .oneshot(
            Request::get(path)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn seed_limit_run(
    pool: &sqlx::PgPool,
    workspace: &str,
    id: i64,
    installation: i64,
    repository: i64,
    window: std::ops::Range<&str>,
) {
    sqlx::query(
        "INSERT INTO github_scheduled_check_runs
             (workspace_id, id, installation_id, repository_id, due_at, window_from,
              rule_version, outcome, complete, reason)
         VALUES ($1, $2, $3::bigint::numeric, $4::bigint::numeric,
                 $5::text::timestamptz, $6::text::timestamptz, $7,
                 'insufficient_evidence', false, 'source_window_limit')",
    )
    .bind(workspace)
    .bind(id)
    .bind(installation)
    .bind(repository)
    .bind(window.end)
    .bind(window.start)
    .bind(crate::github_approval::RULE_VERSION)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_CAPTURE_POLICY_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn operator_captures_scoped_evidence_and_advances_only_complete_contiguous_windows() {
    let pool = sqlx::PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_CAPTURE_POLICY_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();

    let block_events = Arc::new(AtomicBool::new(false));
    let fixture_events = Arc::clone(&block_events);
    let source_unavailable = Arc::new(AtomicBool::new(false));
    let installation_down = Arc::clone(&source_unavailable);
    let list_reads = Arc::new(AtomicUsize::new(0));
    let fixture_lists = Arc::clone(&list_reads);
    let switch_policy = Arc::new(AtomicBool::new(false));
    let revoke_worker = Arc::clone(&switch_policy);
    let policy_database = pool.clone();
    let server = Router::new()
        .route(
            "/app/installations/2/access_tokens",
            post(
                |headers: HeaderMap, Json(restrictions): Json<Value>| async move {
                    let assertion = headers[header::AUTHORIZATION].to_str().unwrap();
                    assert!(assertion.starts_with("Bearer ") && assertion.split('.').count() == 3);
                    // By name before the repository is selected, by its ID once it is.
                    assert!(
                        (restrictions["repositories"] == json!(["app"])
                            && restrictions.get("repository_ids").is_none())
                            || (restrictions["repository_ids"] == json!([987])
                                && restrictions.get("repositories").is_none()),
                        "{restrictions}"
                    );
                    let permissions = &restrictions["permissions"];
                    assert!(
                        permissions == &json!({"pull_requests": "read"})
                            || permissions == &json!({"pull_requests": "read", "metadata": "read"})
                    );
                    (
                        StatusCode::CREATED,
                        Json(json!({"token": "synthetic-installation-token"})),
                    )
                },
            ),
        )
        .route(
            "/installation/repositories",
            get(move |headers: HeaderMap| async move {
                assert_eq!(headers[header::AUTHORIZATION], "Bearer synthetic-installation-token");
                if installation_down.load(Ordering::Relaxed) {
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
                Json(json!({"total_count": 1, "repositories": [{"id": 987, "full_name": "example/app"}]})).into_response()
            }),
        )
        .route(
            "/graphql",
            post(move || async move {
                fixture_lists.fetch_add(1, Ordering::Relaxed);
                if revoke_worker.swap(false, Ordering::Relaxed) {
                    crate::oidc_store::activate_policy(&policy_database, None, true).await.unwrap();
                }
                Json(fake_listing::page(1, vec![fake_listing::pull(
                    746,
                    10,
                    (987, "example/app"),
                    "2026-01-01T00:04:00Z",
                    Some("2026-01-01T00:03:00Z"),
                )], false))
            }),
        )
        .route(
            "/repos/example/app/pulls/10",
            get(|headers: HeaderMap| async move {
                assert_eq!(
                    headers[header::AUTHORIZATION],
                    "Bearer synthetic-installation-token"
                );
                Json(json!({
                    "id": 746,
                    "number": 10,
                    "base": {"repo": {"id": 987, "full_name": "example/app"}},
                    "head": {"sha": "abcdef0123abcdef0123abcdef0123abcdef0123"},
                    "user": {"id": 1},
                    "merged": true,
                    "merged_at": "2026-01-01T00:03:00Z"
                }))
            }),
        )
        .route(
            "/repos/example/app/pulls/10/reviews",
            get(|| async {
                Json(json!([{
                    "id": 5,
                    "commit_id": "abcdef0123abcdef0123abcdef0123abcdef0123",
                    "user": {"id": 2},
                    "submitted_at": "2026-01-01T00:01:00Z",
                    "state": "APPROVED"
                }]))
            }),
        )
        .route(
            "/repos/example/app/issues/10/events",
            get(move || async move {
                if fixture_events.load(Ordering::Relaxed) {
                    StatusCode::FORBIDDEN.into_response()
                } else {
                    Json(json!([])).into_response()
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let listener_task = tokio::spawn(axum::serve(listener, server).into_future());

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
    let workspace = access::random_token().unwrap();
    let code =
        crate::members::codes::issue_code(&pool, &workspace, "operator", Role::Operator, None)
            .await
            .unwrap();
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let evidence_store = EvidenceStore::open(directory.path().to_path_buf()).unwrap();
    let connection = |workspace: String, installation: u64| {
        Arc::new(Connection::fixture(
            workspace,
            AppCredentials::new(
                NonZeroU64::new(1).unwrap(),
                NonZeroU64::new(installation).unwrap(),
                &key.stdout,
            )
            .unwrap(),
            GitHubTransport::with_api(api.clone()).unwrap(),
        ))
    };
    let state = AppState {
        pool: pool.clone(),
        evidence_store: Some(evidence_store),
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: Some(connection(workspace.clone(), 2)),
    };
    let router = crate::app(state.clone(), Path::new("unused"));
    let cookie = sign_in_fixture(&router, &code).await;
    let cookie = cookie.as_str();

    assert_eq!(
        fixture_capture(&router, "", &workspace).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        fixture_capture(&router, cookie, "different-workspace")
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let first = fixture_capture(&router, cookie, &workspace).await;
    assert_eq!(first.0, StatusCode::OK);
    assert_eq!(first.1["outcome"], "passed");
    assert_eq!(first, fixture_capture(&router, cookie, &workspace).await);
    let check = first.1["checkId"].as_str().unwrap();
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND member_id = 'operator'
           AND kind = 'github_evidence_captured' AND check_id = $2",
    )
    .bind(&workspace)
    .bind(check)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audited, 2);
    let saved: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM github_change_captures WHERE workspace_id = $1 AND check_id = $2
         AND record IS NULL AND artifact_digest IS NOT NULL",
    )
    .bind(&workspace)
    .bind(check)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(saved, 1);

    let bundle_path = format!("/api/checks/{check}/bundle");
    let denied = post_fixture(
        &router,
        cookie,
        &bundle_path,
        json!({"workspaceId": "different-workspace"}),
    )
    .await;
    assert_eq!(
        denied,
        (StatusCode::NOT_FOUND, json!({"error": "not_found"}))
    );
    let bundle = post_fixture_response(
        &router,
        cookie,
        &bundle_path,
        json!({"workspaceId": workspace}),
    )
    .await;
    assert_eq!(bundle.status(), StatusCode::OK);
    assert_eq!(bundle.headers()[header::CONTENT_TYPE], "application/x-tar");
    assert_eq!(
        bundle.headers()[header::CONTENT_DISPOSITION],
        "attachment; filename=evidence-bundle.tar"
    );
    let archive = to_bytes(bundle.into_body(), 128 * 1024).await.unwrap();
    let verified = crate::portable_bundle::verify(archive.as_ref()).unwrap();
    assert_eq!(
        serde_json::to_value(verified).unwrap(),
        json!({
            "checkId": check,
            "ruleVersion": crate::github_approval::RULE_VERSION,
            "recordedOutcome": "passed",
            "outcome": "passed",
            "source": {
                "kind": "github",
                "repository": "example/app",
                "repositoryId": 987,
                "pullRequest": 10,
                "url": "https://github.com/example/app/pull/10"
            }
        })
    );

    let window_path = "/api/connectors/github/window";
    let from = "2026-01-01T00:00:00Z";
    let until = "2026-01-02T00:00:00Z";
    let payload = |workspace: &str, from: &str, until: &str| {
        json!({
            "workspaceId": workspace, "from": from, "until": until
        })
    };
    assert_eq!(
        post_fixture(&router, "", window_path, payload(&workspace, from, until))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post_fixture(&router, cookie, window_path, payload("other", from, until))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post_fixture(
            &router,
            cookie,
            window_path,
            payload(&workspace, from, from)
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    block_events.store(true, Ordering::Relaxed);
    let partial = post_fixture(
        &router,
        cookie,
        window_path,
        payload(&workspace, from, until),
    )
    .await;
    assert_eq!(partial.0, StatusCode::OK);
    assert_eq!(partial.1["status"], "incomplete");
    assert!(partial.1["checkpoint"].is_null());
    assert_eq!(partial.1["reason"], "source_scope_unavailable");

    block_events.store(false, Ordering::Relaxed);
    let window = post_fixture(
        &router,
        cookie,
        window_path,
        payload(&workspace, from, until),
    )
    .await;
    assert_eq!(window.0, StatusCode::OK);
    assert_eq!(
        window.1,
        json!({"status":"complete", "checkpoint": until, "captured": 1})
    );
    let linked = post_fixture_response(
        &router,
        cookie,
        &bundle_path,
        json!({"workspaceId": workspace}),
    )
    .await;
    assert_eq!(linked.status(), StatusCode::OK);
    let linked = to_bytes(linked.into_body(), 128 * 1024).await.unwrap();
    let mut tar = tar::Archive::new(linked.as_ref());
    let manifest = tar
        .entries()
        .unwrap()
        .map(Result::unwrap)
        .find(|entry| entry.path_bytes() == b"manifest.json".as_slice())
        .unwrap();
    let manifest: Value = serde_json::from_reader(manifest).unwrap();
    assert_eq!(
        manifest["window"],
        json!({"from": from, "until": until, "complete": true})
    );
    assert_eq!(manifest["scope"]["workspaceId"], workspace);
    let verified_lists = list_reads.load(Ordering::Relaxed);
    block_events.store(true, Ordering::Relaxed);
    assert_eq!(
        window,
        post_fixture(
            &router,
            cookie,
            window_path,
            payload(&workspace, from, until)
        )
        .await
    );

    let later = "2026-01-03T00:00:00Z";
    let gap = post_fixture(
        &router,
        cookie,
        window_path,
        payload(&workspace, later, "2026-01-04T00:00:00Z"),
    )
    .await;
    assert_eq!(gap.0, StatusCode::CONFLICT);
    assert_eq!(gap.1["checkpoint"], until);
    assert_eq!(list_reads.load(Ordering::Relaxed), verified_lists);
    block_events.store(false, Ordering::Relaxed);
    let empty = post_fixture(
        &router,
        cookie,
        window_path,
        payload(&workspace, until, later),
    )
    .await;
    assert_eq!(empty.0, StatusCode::OK);
    assert_eq!(
        empty.1,
        json!({"status":"complete", "checkpoint": later, "captured": 0})
    );
    let (one, two) = tokio::join!(
        post_fixture(
            &router,
            cookie,
            window_path,
            payload(&workspace, later, "2026-01-04T00:00:00Z")
        ),
        post_fixture(
            &router,
            cookie,
            window_path,
            payload(&workspace, later, "2026-01-05T00:00:00Z")
        ),
    );
    let (winner, competing) = if one.0 == StatusCode::OK {
        (one, two)
    } else {
        (two, one)
    };
    assert_eq!(winner.0, StatusCode::OK);
    assert_eq!(competing.0, StatusCode::CONFLICT);
    assert_eq!(winner.1["checkpoint"], competing.1["checkpoint"]);
    let window_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND member_id = 'operator'
           AND kind = 'github_window_collected'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(window_events, 5);

    let path = "/api/connectors/github/schedule";
    let reviewer = crate::members::codes::issue_code(
        &pool,
        &workspace,
        "reviewer",
        Role::Reviewer,
        Some(check),
    )
    .await
    .unwrap();
    let reviewer_cookie = sign_in_fixture(&router, &reviewer).await;
    assert_eq!(
        schedule_history(&router, &reviewer_cookie, path).await.0,
        StatusCode::FORBIDDEN
    );

    let scheduled_workspace = access::random_token().unwrap();
    let generation = crate::oidc_store::activate_policy(&pool, Some(&[0x4a; 32]), false)
        .await
        .unwrap()
        .unwrap();
    let mut policy = state.access.clone();
    policy.oidc = Some(access::OidcSessionPolicy {
        issuer: "https://issuer.example.invalid".into(),
        acr: "fixture-mfa".into(),
        generation,
    });
    let state = AppState {
        github: Some(connection(scheduled_workspace.clone(), 2)),
        access: policy,
        ..state
    };
    let scheduled_router = crate::app(state.clone(), Path::new("unused"));
    let scheduled_cookie =
        oidc_fixture_session(&pool, &state.access, &scheduled_workspace, "owner").await;
    let stale_cookie = oidc_fixture_session(
        &pool,
        &state.access,
        &scheduled_workspace,
        "different-owner",
    )
    .await;
    let settings = |enabled: bool| json!({"workspaceId": scheduled_workspace, "memberId": "owner", "intervalHours": 24, "enabled": enabled});
    assert_eq!(
        schedule_history(&scheduled_router, "", path).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post_fixture(
            &scheduled_router,
            &scheduled_cookie,
            path,
            json!({"workspaceId": workspace, "memberId": "owner", "intervalHours": 24, "enabled": true})
        )
        .await
        .0,
        StatusCode::FORBIDDEN,
    );
    assert_eq!(
        post_fixture(&scheduled_router, &stale_cookie, path, settings(true))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let csrf_response = scheduled_router
        .clone()
        .oneshot(
            Request::post(path)
                .header(header::ORIGIN, "https://other.example.invalid")
                .header(header::COOKIE, &scheduled_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(settings(true).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(csrf_response.status(), StatusCode::FORBIDDEN);
    let (status, response) =
        post_fixture(&scheduled_router, &scheduled_cookie, path, settings(true)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response["workspaceId"], scheduled_workspace);
    assert_eq!(response["memberId"], "owner");
    assert_eq!(response["runs"], json!([]));
    let moved = crate::app(
        AppState {
            github: Some(connection(scheduled_workspace.clone(), 3)),
            ..state.clone()
        },
        Path::new("unused"),
    );
    let (status, stale_scope) = schedule_history(&moved, &scheduled_cookie, path).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(stale_scope["requiresScopeRefresh"], true);
    assert_eq!(stale_scope["schedule"]["enabled"], true);
    assert!(stale_scope["schedule"]["nextRunAt"].is_null());
    let configured_events: i64 = sqlx::query_scalar("SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'github_schedule_configured'")
        .bind(&scheduled_workspace).fetch_one(&pool).await.unwrap();
    assert_eq!(configured_events, 1);

    let first_workspace = access::random_token().unwrap();
    let first_router = crate::app(
        AppState {
            github: Some(connection(first_workspace.clone(), 2)),
            ..state.clone()
        },
        Path::new("unused"),
    );
    let first_cookie = oidc_fixture_session(&pool, &state.access, &first_workspace, "owner").await;
    assert_eq!(post_fixture(&first_router, &first_cookie, path,
        json!({"workspaceId": first_workspace, "memberId": "owner", "intervalHours": 24, "enabled": true})).await.0, StatusCode::OK);
    seed_limit_run(&pool, &first_workspace, 8000, 2, 987, from..until).await;
    let first_cutoff = "2026-01-01T00:02:00Z";
    let first_request = |start: &str| {
        json!({"workspaceId": first_workspace, "memberId": "owner",
        "backfillRunId": "8000", "from": start, "until": first_cutoff})
    };
    let before_gap = list_reads.load(Ordering::Relaxed);
    let (status, gap) = post_fixture(
        &first_router,
        &first_cookie,
        window_path,
        first_request("2026-01-01T00:01:00Z"),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(gap["checkpoint"], from);
    assert_eq!(gap["reason"], "non_contiguous_window");
    assert_eq!(list_reads.load(Ordering::Relaxed), before_gap);
    let (status, backfilled) = post_fixture(
        &first_router,
        &first_cookie,
        window_path,
        first_request(from),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(backfilled["checkpoint"], first_cutoff);

    sqlx::query("UPDATE github_check_schedules SET start_at = $2::text::timestamptz, next_due_at = $3::text::timestamptz WHERE workspace_id = $1")
        .bind(&scheduled_workspace).bind(from).bind(until).execute(&pool).await.unwrap();

    let catch_up = crate::github_schedule::settings().unwrap();
    let (first_delivery, repeat_delivery) = tokio::join!(
        crate::github_schedule::run_once(&state, &catch_up),
        crate::github_schedule::run_once(&state, &catch_up)
    );
    assert_ne!(first_delivery.unwrap(), repeat_delivery.unwrap());
    let (status, complete) = schedule_history(&scheduled_router, &scheduled_cookie, path).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(complete["runs"].as_array().unwrap().len(), 1);
    let completed = &complete["runs"][0];
    assert_eq!(
        completed["ruleVersion"],
        crate::github_approval::RULE_VERSION
    );
    assert_eq!(completed["result"], "passed");
    assert_eq!(completed["complete"], true);
    assert_eq!(completed["checkIds"], json!([check]));
    assert_eq!(completed["checks"].as_array().unwrap().len(), 1);
    let linked = completed["checks"][0].as_object().unwrap();
    assert_eq!(
        linked.keys().map(String::as_str).collect::<Vec<_>>(),
        ["checkedAt", "id", "repository", "status", "title"]
    );
    assert_eq!(linked["id"], check);
    assert_eq!(linked["status"], "passed");
    assert_eq!(
        completed["sourceScope"],
        json!({"installationId": "2", "repositoryId": "987"})
    );
    let other_cookie =
        oidc_fixture_session(&pool, &state.access, &workspace, "schedule-reader").await;
    let (status, other_history) = schedule_history(&scheduled_router, &other_cookie, path).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(other_history["workspaceId"], workspace);
    assert_eq!(other_history["runs"], json!([]));

    source_unavailable.store(true, Ordering::Relaxed);
    assert!(
        crate::github_schedule::run_once(&state, &catch_up)
            .await
            .unwrap()
    );
    let (_, unavailable) = schedule_history(&scheduled_router, &scheduled_cookie, path).await;
    assert_eq!(unavailable["runs"].as_array().unwrap().len(), 2);
    assert_eq!(unavailable["runs"][0]["result"], "insufficient_evidence");
    assert_eq!(unavailable["runs"][0]["complete"], false);
    assert!(unavailable["runs"][0]["reason"].is_string());
    assert_eq!(&unavailable["runs"][1], completed);
    let checkpoint: chrono::DateTime<Utc> = sqlx::query_scalar(
        "SELECT checkpoint FROM github_collection_checkpoints WHERE workspace_id = $1",
    )
    .bind(&scheduled_workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(checkpoint, until.parse::<chrono::DateTime<Utc>>().unwrap());

    source_unavailable.store(false, Ordering::Relaxed);
    let backfill_end = "2026-01-02T12:00:00Z";
    for (id, installation, repository) in [(9000, 2, 987), (9001, 2, 988), (9002, 3, 987)] {
        seed_limit_run(
            &pool,
            &scheduled_workspace,
            id,
            installation,
            repository,
            until.."2026-01-03T12:00:00Z",
        )
        .await;
    }
    let backfill_request = |id: &str| {
        json!({
            "workspaceId": scheduled_workspace, "memberId": "owner", "backfillRunId": id,
            "from": until, "until": backfill_end,
        })
    };
    let lists_before = list_reads.load(Ordering::Relaxed);
    for other_scope in ["9001", "9002"] {
        let (status, response) = post_fixture(
            &scheduled_router,
            &scheduled_cookie,
            window_path,
            backfill_request(other_scope),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(response["error"], "backfill_scope_changed");
    }
    assert_eq!(list_reads.load(Ordering::Relaxed), lists_before);
    assert_eq!(
        post_fixture(
            &scheduled_router,
            &scheduled_cookie,
            window_path,
            backfill_request("9999")
        )
        .await
        .0,
        StatusCode::NOT_FOUND,
    );
    assert_eq!(
        post_fixture(
            &scheduled_router,
            &stale_cookie,
            window_path,
            backfill_request("9000")
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (status, backfill) = post_fixture(
        &scheduled_router,
        &scheduled_cookie,
        window_path,
        backfill_request("9000"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(backfill["checkpoint"], backfill_end);
    assert!(
        crate::github_schedule::run_once(&state, &catch_up)
            .await
            .unwrap()
    );
    let (_, caught_up) = schedule_history(&scheduled_router, &scheduled_cookie, path).await;
    let runs = caught_up["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 6);
    let empty = runs
        .iter()
        .find(|run| run["dueAt"] == "2026-01-04T00:00:00Z")
        .unwrap();
    assert_eq!(empty["windowFrom"], backfill_end);
    assert_eq!(empty["result"], "insufficient_evidence");
    assert_eq!(empty["complete"], true);
    assert_eq!(empty["reason"], "no_changes");
    assert_eq!(empty["checkIds"], json!([]));
    assert!(runs.contains(&unavailable["runs"][0]));
    source_unavailable.store(true, Ordering::Relaxed);
    let (status, paused) =
        post_fixture(&scheduled_router, &scheduled_cookie, path, settings(false)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(paused["schedule"]["enabled"], false);
    assert!(
        !crate::github_schedule::run_once(&state, &catch_up)
            .await
            .unwrap()
    );
    assert_eq!(paused["runs"], caught_up["runs"]);

    source_unavailable.store(false, Ordering::Relaxed);
    assert_eq!(
        post_fixture(&scheduled_router, &scheduled_cookie, path, settings(true))
            .await
            .0,
        StatusCode::OK
    );
    sqlx::query("UPDATE github_check_schedules SET next_due_at = '2026-01-05T00:00:00Z' WHERE workspace_id = $1")
        .bind(&scheduled_workspace).execute(&pool).await.unwrap();
    let list_count = list_reads.load(Ordering::Relaxed);
    switch_policy.store(true, Ordering::Relaxed);
    assert!(
        !crate::github_schedule::run_once(&state, &catch_up)
            .await
            .unwrap()
    );
    assert!(!switch_policy.load(Ordering::Relaxed));
    let after_revocation = list_reads.load(Ordering::Relaxed);
    assert!(after_revocation > list_count);
    assert!(
        !crate::github_schedule::run_once(&state, &catch_up)
            .await
            .unwrap()
    );
    assert_eq!(list_reads.load(Ordering::Relaxed), after_revocation);
    let run_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM github_scheduled_check_runs WHERE workspace_id = $1",
    )
    .bind(&scheduled_workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(run_count, 6);
    let checkpoint: chrono::DateTime<Utc> = sqlx::query_scalar(
        "SELECT checkpoint FROM github_collection_checkpoints WHERE workspace_id = $1",
    )
    .bind(&scheduled_workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        checkpoint,
        "2026-01-04T00:00:00Z"
            .parse::<chrono::DateTime<Utc>>()
            .unwrap()
    );
    listener_task.abort();
}

mod bundle_window;
mod connection_health;
pub(crate) mod harness;
pub(crate) mod kit;
mod verify;
mod window_clock;
mod window_member_binding;
mod writer_policy_lock;
