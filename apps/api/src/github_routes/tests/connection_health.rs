//! GitHub connection page actions record connection health with the same four states and reason
//! categories as Validate on Connectors, and Verify connection works without the legacy
//! `OPEN_COMPLIANCE_GITHUB_REPOSITORY` setting.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
    sync::Mutex,
};

use axum::extract::Path as AxumPath;

use super::{harness::*, *};

const API_REPO: u64 = 101;
const WEB_REPO: u64 = 102;
const HEAD: &str = "abcdef0123abcdef0123abcdef0123abcdef0123";
const MERGED_AT: &str = "2026-01-01T00:03:00Z";
const UPDATED_AT: &str = "2026-01-01T00:04:00Z";

#[derive(Default)]
struct SourceState {
    repositories: BTreeMap<u64, String>,
    token_status: Option<StatusCode>,
    denied_repositories: BTreeSet<u64>,
    graphql_status: Option<StatusCode>,
    reviews_status: Option<StatusCode>,
    missing_pulls: BTreeSet<u64>,
    token_permissions: Option<Value>,
    requests: usize,
}

#[derive(Clone)]
struct HealthSource(Arc<Mutex<SourceState>>);

impl HealthSource {
    fn new() -> Self {
        let mut state = SourceState::default();
        state.repositories.insert(API_REPO, "acme/api".to_owned());
        state.repositories.insert(WEB_REPO, "acme/web".to_owned());
        Self(Arc::new(Mutex::new(state)))
    }

    fn set(&self, update: impl FnOnce(&mut SourceState)) {
        update(&mut self.0.lock().unwrap());
    }

    fn reset(&self) {
        self.set(|state| {
            state.token_status = None;
            state.denied_repositories.clear();
            state.graphql_status = None;
            state.reviews_status = None;
            state.missing_pulls.clear();
            state.token_permissions = None;
        });
    }

    fn requests(&self) -> usize {
        self.0.lock().unwrap().requests
    }

    fn by_name(&self, owner: &str, name: &str) -> Option<u64> {
        let full_name = format!("{owner}/{name}");
        self.0
            .lock()
            .unwrap()
            .repositories
            .iter()
            .find(|(_, known)| known.eq_ignore_ascii_case(&full_name))
            .map(|(id, _)| *id)
    }

    fn router(self) -> Router {
        Router::new()
            .route(
                "/app/installations/2/access_tokens",
                post(health_access_token),
            )
            .route(
                "/installation/repositories",
                get(health_installation_repositories),
            )
            .route("/graphql", post(health_listing))
            .route("/repos/{owner}/{name}/pulls/{number}", get(health_detail))
            .route(
                "/repos/{owner}/{name}/pulls/{number}/reviews",
                get(health_reviews),
            )
            .route(
                "/repos/{owner}/{name}/issues/{number}/events",
                get(|| async { Json(json!([])) }),
            )
            .with_state(self)
    }
}

async fn health_access_token(
    State(source): State<HealthSource>,
    Json(request): Json<Value>,
) -> Response {
    let (override_status, known, denied, token_permissions) = {
        let mut state = source.0.lock().unwrap();
        state.requests += 1;
        (
            state.token_status,
            state.repositories.clone(),
            state.denied_repositories.clone(),
            state.token_permissions.clone(),
        )
    };
    if let Some(status) = override_status {
        return status.into_response();
    }
    let token = match request.get("repository_ids").and_then(Value::as_array) {
        Some(ids) => {
            let ids: Vec<u64> = ids.iter().filter_map(Value::as_u64).collect();
            if ids.is_empty()
                || ids
                    .iter()
                    .any(|id| !known.contains_key(id) || denied.contains(id))
            {
                return StatusCode::UNPROCESSABLE_ENTITY.into_response();
            }
            format!(
                "ids-{}",
                ids.iter().map(u64::to_string).collect::<Vec<_>>().join(",")
            )
        }
        None if request.get("repositories").is_none() => "listing".to_owned(),
        None => return StatusCode::UNPROCESSABLE_ENTITY.into_response(),
    };
    let permissions = token_permissions.unwrap_or_else(|| request["permissions"].clone());
    (
        StatusCode::CREATED,
        Json(json!({
            "token": token,
            "permissions": permissions,
        })),
    )
        .into_response()
}

fn token_repositories(source: &HealthSource, headers: &HeaderMap) -> Vec<(u64, String)> {
    let bearer = headers[header::AUTHORIZATION]
        .to_str()
        .unwrap()
        .trim_start_matches("Bearer ");
    let repositories = source.0.lock().unwrap().repositories.clone();
    match bearer.strip_prefix("ids-") {
        Some(ids) => ids
            .split(',')
            .filter_map(|id| id.parse::<u64>().ok())
            .filter_map(|id| repositories.get(&id).map(|name| (id, name.clone())))
            .collect(),
        None => repositories.into_iter().collect(),
    }
}

async fn health_installation_repositories(
    State(source): State<HealthSource>,
    headers: HeaderMap,
) -> Json<Value> {
    source.set(|state| state.requests += 1);
    let repositories: Vec<Value> = token_repositories(&source, &headers)
        .into_iter()
        .map(|(id, full_name)| json!({"id": id, "full_name": full_name, "archived": false}))
        .collect();
    Json(json!({"total_count": repositories.len(), "repositories": repositories}))
}

async fn health_listing(
    State(source): State<HealthSource>,
    Json(request): Json<fake_listing::ListingRequest>,
) -> Response {
    if let Some(status) = source.0.lock().unwrap().graphql_status {
        return status.into_response();
    }
    let Some(id) = source.by_name(&request.variables.owner, &request.variables.name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let full_name = format!("{}/{}", request.variables.owner, request.variables.name);
    Json(fake_listing::page(
        request.page(),
        vec![fake_listing::pull(
            id * 1_000 + 1,
            1,
            (id, &full_name),
            UPDATED_AT,
            Some(MERGED_AT),
        )],
        false,
    ))
    .into_response()
}

async fn health_detail(
    State(source): State<HealthSource>,
    AxumPath((owner, name, number)): AxumPath<(String, String, u64)>,
) -> Response {
    if source.0.lock().unwrap().missing_pulls.contains(&number) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(id) = source.by_name(&owner, &name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    Json(json!({
        "id": id * 1_000 + number,
        "number": number,
        "base": {"repo": {"id": id, "full_name": format!("{owner}/{name}")}},
        "head": {"sha": HEAD},
        "user": {"id": 1},
        "merged": true,
        "merged_at": MERGED_AT,
    }))
    .into_response()
}

async fn health_reviews(State(source): State<HealthSource>) -> Response {
    if let Some(status) = source.0.lock().unwrap().reviews_status {
        return status.into_response();
    }
    Json(json!([{
        "id": 5,
        "commit_id": HEAD,
        "user": {"id": 2},
        "submitted_at": "2026-01-01T00:01:00Z",
        "state": "APPROVED"
    }]))
    .into_response()
}

async fn start_source() -> (HealthSource, Url, tokio::task::JoinHandle<()>) {
    let source = HealthSource::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let routes = source.clone().router();
    let server = tokio::spawn(async move {
        axum::serve(listener, routes).await.unwrap();
    });
    (source, api, server)
}

fn fixture_key() -> Vec<u8> {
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
    key.stdout
}

async fn setup_without_legacy_repository() -> (
    sqlx::PgPool,
    Router,
    HealthSource,
    String,
    String,
    String,
    tokio::task::JoinHandle<()>,
) {
    let pool = scratch_pool(MAIN_DATABASE).await;
    let (source, api, server) = start_source().await;
    let workspace = access::random_token().unwrap();
    let credentials =
        AppCredentials::new(NonZeroU64::MIN, NonZeroU64::new(2).unwrap(), &fixture_key()).unwrap();
    let transport = GitHubTransport::with_api(api).unwrap();
    let connection = Arc::new(Connection::fixture_without_repository(
        workspace.clone(),
        credentials,
        transport,
    ));
    let router = router(&pool, Some(connection));
    let member = "operator".to_owned();
    let code = crate::members::codes::issue_code(&pool, &workspace, &member, Role::Operator, None)
        .await
        .unwrap();
    let cookie = sign_in_fixture(&router, &code).await;
    (pool, router, source, workspace, member, cookie, server)
}

async fn github_inventory(router: &Router, cookie: &str) -> Value {
    let response = router
        .clone()
        .oneshot(
            Request::get("/api/connectors/inventory")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 1024 * 1024).await.unwrap())
            .unwrap();
    body["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "github")
        .cloned()
        .unwrap()
}

async fn assert_health(router: &Router, cookie: &str, health: &str, reason: Option<&str>) {
    let github = github_inventory(router, cookie).await;
    assert_eq!(github["health"], health, "inventory: {github}");
    match reason {
        Some(expected) => assert_eq!(github["healthReason"], expected, "inventory: {github}"),
        None => assert_eq!(github["healthReason"], Value::Null, "inventory: {github}"),
    }
}

async fn health_event_count(pool: &sqlx::PgPool, workspace: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM connector_health_events
         WHERE workspace_id = $1 AND provider = 'github'",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn select_repositories(
    pool: &sqlx::PgPool,
    router: &Router,
    cookie: &str,
    workspace: &str,
    member: &str,
    ids: &[u64],
) {
    let scope_entry: String = sqlx::query_scalar(
        "INSERT INTO program_scope_entries
             (workspace_id, kind, name, description, created_by_member_id, request_id)
         VALUES ($1, 'system', 'Core API', 'Core API services', $2, 'scope-health-1')
         RETURNING id::text",
    )
    .bind(workspace)
    .bind(member)
    .fetch_one(pool)
    .await
    .unwrap();
    let (status, body) = post_fixture(
        router,
        cookie,
        "/api/connectors/github/repositories/verify",
        json!({"workspaceId": workspace, "memberId": member}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let decisions: Vec<Value> = ids
        .iter()
        .map(|id| {
            json!({
                "repositoryId": id.to_string(),
                "decision": "selected",
                "scopeEntryId": scope_entry,
            })
        })
        .collect();
    let (status, body) = post_fixture(
        router,
        cookie,
        "/api/connectors/github/repositories/decisions",
        json!({
            "workspaceId": workspace,
            "memberId": member,
            "decisions": decisions,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn verify_connection_works_without_legacy_repository_and_records_health() {
    let (pool, router, source, workspace, member, operator, server) =
        setup_without_legacy_repository().await;
    let reviewer_code =
        crate::members::codes::issue_code(&pool, &workspace, "reviewer", Role::Reviewer, None)
            .await
            .unwrap();
    let reviewer = sign_in_fixture(&router, &reviewer_code).await;

    assert_health(&router, &operator, "unchecked", None).await;

    // Unauthenticated and non-operator calls are refused without recording health.
    let (status, _) = post_fixture(
        &router,
        "",
        "/api/connectors/github/verify",
        json!({"workspaceId": workspace, "memberId": member}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = post_fixture(
        &router,
        &reviewer,
        "/api/connectors/github/verify",
        json!({"workspaceId": workspace, "memberId": "reviewer"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_health(&router, &operator, "unchecked", None).await;
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_health_events
         WHERE workspace_id = $1 AND provider = 'github'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(events, 0);

    // With no legacy repository and no repositories selected yet, Verify connection probes the
    // installation and succeeds (never 404).
    let (status, body) = post_fixture(
        &router,
        &operator,
        "/api/connectors/github/verify",
        json!({"workspaceId": workspace, "memberId": member}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["reachability"], "reachable");
    assert_eq!(body["coverage"]["checkpoint"], Value::Null);
    assert_eq!(body["coverage"]["lastWindow"], Value::Null);
    assert_health(&router, &operator, "healthy", None).await;

    // Every installation-read failure records the same health states and reasons as Validate.
    for (upstream, expected_status, expected_code, health, reason) in [
        (
            StatusCode::FORBIDDEN,
            StatusCode::BAD_GATEWAY,
            "source_scope_unavailable",
            "failing",
            Some("missing_permission"),
        ),
        (
            StatusCode::UNAUTHORIZED,
            StatusCode::BAD_GATEWAY,
            "source_authentication_failed",
            "failing",
            None,
        ),
        (
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::TOO_MANY_REQUESTS,
            "source_rate_limited",
            "degraded",
            Some("rate_limit"),
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::BAD_GATEWAY,
            "source_unavailable",
            "failing",
            Some("source_unavailable"),
        ),
    ] {
        source.set(|state| state.token_status = Some(upstream));
        let (status, body) = post_fixture(
            &router,
            &operator,
            "/api/connectors/github/verify",
            json!({"workspaceId": workspace, "memberId": member}),
        )
        .await;
        assert_eq!(status, expected_status, "{body}");
        assert_eq!(body["error"], expected_code, "{body}");
        assert_health(&router, &operator, health, reason).await;
    }

    // Recovery restores healthy state.
    source.reset();
    let (status, body) = post_fixture(
        &router,
        &operator,
        "/api/connectors/github/verify",
        json!({"workspaceId": workspace, "memberId": member}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_health(&router, &operator, "healthy", None).await;

    // With two repositories selected, Verify connection probes each selected repository and
    // records degraded on partial reachability or failing when none is reachable.
    select_repositories(
        &pool,
        &router,
        &operator,
        &workspace,
        &member,
        &[API_REPO, WEB_REPO],
    )
    .await;

    source.set(|state| {
        state.denied_repositories.insert(WEB_REPO);
    });
    let (status, body) = post_fixture(
        &router,
        &operator,
        "/api/connectors/github/verify",
        json!({"workspaceId": workspace, "memberId": member}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(body["error"], "source_scope_unavailable");
    assert_health(&router, &operator, "degraded", Some("missing_permission")).await;

    source.set(|state| {
        state.denied_repositories.insert(API_REPO);
    });
    let (status, body) = post_fixture(
        &router,
        &operator,
        "/api/connectors/github/verify",
        json!({"workspaceId": workspace, "memberId": member}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(body["error"], "source_scope_unavailable");
    assert_health(&router, &operator, "failing", Some("missing_permission")).await;

    source.reset();
    let (status, body) = post_fixture(
        &router,
        &operator,
        "/api/connectors/github/verify",
        json!({"workspaceId": workspace, "memberId": member}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_health(&router, &operator, "healthy", None).await;

    server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn verify_repositories_capture_and_window_record_connection_health() {
    let (pool, router, source, workspace, member, operator, server) =
        setup_without_legacy_repository().await;

    // 1. Verify repositories records failures and recovery.
    for (upstream, expected_status, health, reason) in [
        (
            StatusCode::UNAUTHORIZED,
            StatusCode::BAD_GATEWAY,
            "failing",
            None,
        ),
        (
            StatusCode::FORBIDDEN,
            StatusCode::BAD_GATEWAY,
            "failing",
            Some("missing_permission"),
        ),
        (
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::TOO_MANY_REQUESTS,
            "degraded",
            Some("rate_limit"),
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::BAD_GATEWAY,
            "failing",
            Some("source_unavailable"),
        ),
    ] {
        source.set(|state| state.token_status = Some(upstream));
        let (status, body) = post_fixture(
            &router,
            &operator,
            "/api/connectors/github/repositories/verify",
            json!({"workspaceId": workspace, "memberId": member}),
        )
        .await;
        assert_eq!(status, expected_status, "{body}");
        assert_health(&router, &operator, health, reason).await;
    }

    source.reset();
    select_repositories(&pool, &router, &operator, &workspace, &member, &[API_REPO]).await;
    assert_health(&router, &operator, "healthy", None).await;

    // 2. Record pull request records hard failures, partial review failure, and complete success.
    for (upstream, expected_status, health, reason) in [
        (
            StatusCode::FORBIDDEN,
            StatusCode::BAD_GATEWAY,
            "failing",
            Some("missing_permission"),
        ),
        (
            StatusCode::UNAUTHORIZED,
            StatusCode::BAD_GATEWAY,
            "failing",
            None,
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::BAD_GATEWAY,
            "failing",
            Some("source_unavailable"),
        ),
    ] {
        source.set(|state| state.token_status = Some(upstream));
        let (status, body) = post_fixture(
            &router,
            &operator,
            "/api/connectors/github/capture",
            json!({"workspaceId": workspace, "pullRequest": 1}),
        )
        .await;
        assert_eq!(status, expected_status, "{body}");
        assert_health(&router, &operator, health, reason).await;
    }

    source.reset();
    source.set(|state| state.reviews_status = Some(StatusCode::TOO_MANY_REQUESTS));
    let (status, body) = post_fixture(
        &router,
        &operator,
        "/api/connectors/github/capture",
        json!({"workspaceId": workspace, "pullRequest": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_health(&router, &operator, "degraded", Some("rate_limit")).await;

    source.reset();
    let (status, body) = post_fixture(
        &router,
        &operator,
        "/api/connectors/github/capture",
        json!({"workspaceId": workspace, "pullRequest": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_health(&router, &operator, "healthy", None).await;

    // 3. Collect window records prepare failures, capture failures, incomplete windows, and
    // complete success.
    let window_body = json!({
        "workspaceId": workspace,
        "memberId": member,
        "from": "2026-01-01T00:00:00Z",
        "until": "2026-01-01T01:00:00Z",
    });

    source.set(|state| state.token_status = Some(StatusCode::FORBIDDEN));
    let (status, body) = post_fixture(
        &router,
        &operator,
        "/api/connectors/github/window",
        window_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_health(&router, &operator, "failing", Some("missing_permission")).await;

    source.set(|state| state.token_status = Some(StatusCode::UNAUTHORIZED));
    let (status, body) = post_fixture(
        &router,
        &operator,
        "/api/connectors/github/window",
        window_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_health(&router, &operator, "failing", None).await;

    source.reset();
    source.set(|state| state.graphql_status = Some(StatusCode::TOO_MANY_REQUESTS));
    let (status, body) = post_fixture(
        &router,
        &operator,
        "/api/connectors/github/window",
        window_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "incomplete", "{body}");
    assert_eq!(body["reason"], "source_rate_limited", "{body}");
    assert_health(&router, &operator, "degraded", Some("rate_limit")).await;

    // Captured pull request with unavailable reviews records an incomplete window and degraded
    // health (the repository was reached and one pull request was captured).
    source.reset();
    source.set(|state| state.reviews_status = Some(StatusCode::SERVICE_UNAVAILABLE));
    let (status, body) = post_fixture(
        &router,
        &operator,
        "/api/connectors/github/window",
        window_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "incomplete", "{body}");
    assert_eq!(body["reason"], "source_unavailable", "{body}");
    assert_health(&router, &operator, "degraded", Some("source_unavailable")).await;

    // Complete window restores healthy state, and Verify connection (without legacy repository)
    // reports the recorded checkpoint and last window.
    source.reset();
    let (status, body) = post_fixture(
        &router,
        &operator,
        "/api/connectors/github/window",
        window_body,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "complete", "{body}");
    assert_health(&router, &operator, "healthy", None).await;

    let (status, verified) = post_fixture(
        &router,
        &operator,
        "/api/connectors/github/verify",
        json!({"workspaceId": workspace, "memberId": member}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(verified["coverage"]["checkpoint"], "2026-01-01T01:00:00Z");
    assert_eq!(verified["coverage"]["lastWindow"]["complete"], true);
    assert_health(&router, &operator, "healthy", None).await;

    server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn capture_nonexistent_pull_request_leaves_verified_connection_healthy() {
    let (pool, router, source, workspace, member, operator, server) =
        setup_without_legacy_repository().await;
    select_repositories(&pool, &router, &operator, &workspace, &member, &[API_REPO]).await;

    let (status, body) = post_fixture(
        &router,
        &operator,
        "/api/connectors/github/verify",
        json!({"workspaceId": workspace, "memberId": member}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_health(&router, &operator, "healthy", None).await;

    let events_before = health_event_count(&pool, &workspace).await;
    source.set(|state| {
        state.missing_pulls.insert(99_999);
    });

    let (status, body) = post_fixture(
        &router,
        &operator,
        "/api/connectors/github/capture",
        json!({"workspaceId": workspace, "pullRequest": 99_999}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_health(&router, &operator, "healthy", None).await;
    assert_eq!(health_event_count(&pool, &workspace).await, events_before);

    server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn disconnected_connector_refuses_verify_endpoints_without_calling_github_or_writing_health()
 {
    let (pool, router, source, workspace, member, operator, server) =
        setup_without_legacy_repository().await;
    select_repositories(&pool, &router, &operator, &workspace, &member, &[API_REPO]).await;

    let (status, body) = post_fixture(
        &router,
        &operator,
        "/api/connectors/github/verify",
        json!({"workspaceId": workspace, "memberId": member}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_health(&router, &operator, "healthy", None).await;

    let response = router
        .clone()
        .oneshot(
            Request::post("/api/connectors/inventory/github/disconnect")
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, &operator)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let body = String::from_utf8_lossy(&body);
    assert_eq!(status, StatusCode::OK, "{body}");

    let events_before = health_event_count(&pool, &workspace).await;
    let requests_before = source.requests();
    source.set(|state| state.token_status = Some(StatusCode::UNAUTHORIZED));

    for path in [
        "/api/connectors/github/verify",
        "/api/connectors/github/repositories/verify",
    ] {
        let (status, body) = post_fixture(
            &router,
            &operator,
            path,
            json!({"workspaceId": workspace, "memberId": member}),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}: {body}");
        assert_eq!(body["error"], "connector_disconnected", "{path}: {body}");
        assert_eq!(source.requests(), requests_before, "{path}");
        assert_eq!(
            health_event_count(&pool, &workspace).await,
            events_before,
            "{path}"
        );
    }

    server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn verify_connection_without_legacy_repository_enforces_exact_read_only_permissions() {
    let (pool, router, source, workspace, member, operator, server) =
        setup_without_legacy_repository().await;
    select_repositories(&pool, &router, &operator, &workspace, &member, &[API_REPO]).await;

    let (status, body) = post_fixture(
        &router,
        &operator,
        "/api/connectors/github/verify",
        json!({"workspaceId": workspace, "memberId": member}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_health(&router, &operator, "healthy", None).await;

    for permissions in [
        // Missing pull_requests:read.
        json!({"metadata": "read"}),
        // Overly broad write grant.
        json!({"metadata": "read", "pull_requests": "write"}),
        // Overly broad extra permission.
        json!({"metadata": "read", "pull_requests": "read", "contents": "read"}),
    ] {
        source.set(|state| state.token_permissions = Some(permissions.clone()));
        let (status, body) = post_fixture(
            &router,
            &operator,
            "/api/connectors/github/verify",
            json!({"workspaceId": workspace, "memberId": member}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{permissions}: {body}");
        assert_eq!(
            body["error"],
            "source_scope_unavailable",
            "{permissions}: {body}"
        );
        assert_health(&router, &operator, "failing", Some("missing_permission")).await;

        source.reset();
        let (status, body) = post_fixture(
            &router,
            &operator,
            "/api/connectors/github/verify",
            json!({"workspaceId": workspace, "memberId": member}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_health(&router, &operator, "healthy", None).await;
    }

    server.abort();
}
