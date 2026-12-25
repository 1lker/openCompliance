//! Repository selection, per-repository collection and the roll-up, through the real router
//! with real session cookies, against a synthetic GitHub App installation of five
//! repositories that can lose access to one and rename another.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
    path::Path as FsPath,
    sync::{Arc, Mutex},
};

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{Path, State},
    http::{HeaderMap, Method, Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

use crate::{
    AppState,
    access::{self, AccessPolicy, OidcSessionPolicy, Role},
    connector_contract::{CoverageReason, Target},
    github_inventory::{ServerConflict, server_conflict, use_server},
    github_routes::Connection,
    github_schedule,
    github_tests::{
        evaluate::{self, Gap},
        rules::ORGANIZATION_TWO_FACTOR,
        run::{organization_target, record, result},
    },
    github_transport::{AppCredentials, GitHubServer, GitHubTransport, fake_listing},
};

const ORIGIN: &str = "http://127.0.0.1:3000";
const DATABASE: &str = "OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL";
/// The fingerprint the collection policy tests share, so activating it never moves the
/// generation another test of the same database holds.
const POLICY_FINGERPRINT: [u8; 32] = [0x4a; 32];
const INSTALLATION_ID: u64 = 2;
const MERGED_AT: &str = "2026-01-01T00:03:00Z";
const UPDATED_AT: &str = "2026-01-01T00:04:00Z";
const HEAD: &str = "abcdef0123abcdef0123abcdef0123abcdef0123";

/// The installation's five repositories, by ID.
const API: u64 = 101;
const WEB: u64 = 102;
const WORKER: u64 = 103;
const DOCS: u64 = 104;
const INFRA: u64 = 105;

#[derive(Default)]
struct Installation {
    /// Every repository the installation reaches, by ID, with its current name.
    repositories: BTreeMap<u64, String>,
    /// Repositories whose pull request listing fails.
    failing: BTreeSet<u64>,
    /// Every installation token request body, in order.
    token_requests: Vec<Value>,
    /// Decisions an operator posts while GitHub lists this repository's pull requests.
    decide_while_listing: Option<(u64, Router, String, Value)>,
}

#[derive(Clone)]
struct Synthetic(Arc<Mutex<Installation>>);

impl Synthetic {
    fn new() -> Self {
        let mut installation = Installation::default();
        for (id, name) in [
            (API, "acme/api"),
            (WEB, "acme/web"),
            (WORKER, "acme/worker"),
            (DOCS, "acme/docs"),
            (INFRA, "acme/infra"),
        ] {
            installation.repositories.insert(id, name.to_owned());
        }
        Self(Arc::new(Mutex::new(installation)))
    }

    fn with<T>(&self, change: impl FnOnce(&mut Installation) -> T) -> T {
        change(&mut self.0.lock().unwrap())
    }

    fn by_name(&self, owner: &str, name: &str) -> Option<u64> {
        let full_name = format!("{owner}/{name}");
        self.with(|installation| {
            installation
                .repositories
                .iter()
                .find(|(_, known)| known.eq_ignore_ascii_case(&full_name))
                .map(|(id, _)| *id)
        })
    }

    fn router(self) -> Router {
        Router::new()
            .route(
                "/app/installations/{installation}/access_tokens",
                post(access_token),
            )
            .route("/installation/repositories", get(installation_repositories))
            .route("/graphql", post(listing))
            .route("/repos/{owner}/{name}/pulls/{number}", get(detail))
            .route(
                "/repos/{owner}/{name}/pulls/{number}/reviews",
                get(|| async {
                    Json(json!([{
                        "id": 5, "commit_id": HEAD, "user": {"id": 2},
                        "submitted_at": "2026-01-01T00:01:00Z", "state": "APPROVED"
                    }]))
                }),
            )
            .route(
                "/repos/{owner}/{name}/issues/{number}/events",
                get(|| async { Json(json!([])) }),
            )
            .with_state(self)
    }
}

/// A token names what it reaches: `listing`, or `ids-<id>,<id>`.
async fn access_token(State(source): State<Synthetic>, Json(request): Json<Value>) -> Response {
    let known = source.with(|installation| {
        installation.token_requests.push(request.clone());
        installation.repositories.clone()
    });
    let token = match request.get("repository_ids").and_then(Value::as_array) {
        Some(ids) => {
            let ids: Vec<u64> = ids.iter().filter_map(Value::as_u64).collect();
            // GitHub refuses a token naming a repository outside the installation.
            if ids.is_empty() || ids.iter().any(|id| !known.contains_key(id)) {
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
    (
        StatusCode::CREATED,
        Json(json!({
            "token": token,
            "permissions": request["permissions"].clone(),
        })),
    )
        .into_response()
}

fn bearer(headers: &HeaderMap) -> String {
    headers[header::AUTHORIZATION]
        .to_str()
        .unwrap()
        .trim_start_matches("Bearer ")
        .to_owned()
}

/// The repositories a token reaches: all of them for a listing token, else those it names.
fn reached(source: &Synthetic, token: &str) -> Vec<(u64, String)> {
    let repositories = source.with(|installation| installation.repositories.clone());
    match token.strip_prefix("ids-") {
        Some(ids) => ids
            .split(',')
            .filter_map(|id| id.parse::<u64>().ok())
            .filter_map(|id| repositories.get(&id).map(|name| (id, name.clone())))
            .collect(),
        None => repositories.into_iter().collect(),
    }
}

async fn installation_repositories(
    State(source): State<Synthetic>,
    headers: HeaderMap,
) -> Json<Value> {
    let repositories: Vec<Value> = reached(&source, &bearer(&headers))
        .into_iter()
        .map(|(id, full_name)| json!({"id": id, "full_name": full_name, "archived": false}))
        .collect();
    Json(json!({"total_count": repositories.len(), "repositories": repositories}))
}

/// One merged pull request, number 1, in every repository.
async fn listing(
    State(source): State<Synthetic>,
    headers: HeaderMap,
    Json(request): Json<fake_listing::ListingRequest>,
) -> Response {
    let Some(id) = source.by_name(&request.variables.owner, &request.variables.name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !reached(&source, &bearer(&headers))
        .iter()
        .any(|(reached, _)| *reached == id)
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    if source.with(|installation| installation.failing.contains(&id)) {
        return StatusCode::BAD_GATEWAY.into_response();
    }
    let decide = source.with(|installation| {
        installation
            .decide_while_listing
            .take_if(|(repository, ..)| *repository == id)
    });
    if let Some((_, router, cookie, decisions)) = decide {
        let (status, body) = call(
            &router,
            &cookie,
            Method::POST,
            "/api/connectors/github/repositories/decisions",
            Some(decisions),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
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

async fn detail(
    State(source): State<Synthetic>,
    Path((owner, name, number)): Path<(String, String, u64)>,
) -> Response {
    let Some(id) = source.by_name(&owner, &name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    Json(json!({
        "id": id * 1_000 + number, "number": number,
        "base": {"repo": {"id": id, "full_name": format!("{owner}/{name}")}},
        "head": {"sha": HEAD}, "user": {"id": 1},
        "merged": true, "merged_at": MERGED_AT,
    }))
    .into_response()
}

struct Harness {
    pool: sqlx::PgPool,
    state: AppState,
    router: Router,
    source: Synthetic,
    workspace: String,
    operator: String,
    scope_entry: String,
    server: tokio::task::JoinHandle<()>,
    api: Url,
}

fn private_key() -> Vec<u8> {
    crate::test_support::rsa_private_key_pem().to_vec()
}

async fn session(
    pool: &sqlx::PgPool,
    policy: &AccessPolicy,
    workspace: &str,
    member: &str,
    role: Role,
) -> String {
    let oidc = policy.oidc.as_ref().unwrap();
    let mut tx = pool.begin().await.unwrap();
    access::grant(&mut tx, workspace, member, role, None)
        .await
        .unwrap();
    crate::oidc_store::link(&mut tx, workspace, member, &oidc.issuer, member)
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
    .bind(&oidc.issuer)
    .bind(&oidc.acr)
    .bind(oidc.generation)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    policy.cookie(&token, 3600)[0]
        .1
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

/// A workspace whose GitHub connection names no bootstrap repository, or `bootstrap`.
async fn harness(bootstrap: Option<(&str, &str)>) -> Harness {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let generation = crate::oidc_store::activate_policy(&pool, Some(&POLICY_FINGERPRINT), false)
        .await
        .unwrap()
        .unwrap();
    let mut policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
    policy.oidc = Some(OidcSessionPolicy {
        issuer: "https://issuer.example.invalid".into(),
        acr: "fixture-mfa".into(),
        generation,
    });
    let source = Synthetic::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let routes = source.clone().router();
    let server = tokio::spawn(async move {
        axum::serve(listener, routes).await.unwrap();
    });
    let workspace = access::random_token().unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    let credentials = AppCredentials::new(
        NonZeroU64::MIN,
        NonZeroU64::new(INSTALLATION_ID).unwrap(),
        &private_key(),
    )
    .unwrap();
    let transport = GitHubTransport::with_api(api.clone()).unwrap();
    let connection = match bootstrap {
        Some(repository) => {
            Connection::fixture_for(workspace.clone(), repository, credentials, transport, None)
        }
        None => Connection::fixture_without_repository(workspace.clone(), credentials, transport),
    };
    let operator = session(&pool, &policy, &workspace, "operator", Role::Operator).await;
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: policy,
        oidc: None,
        github: Some(Arc::new(connection)),
    };
    let router = crate::app(state.clone(), FsPath::new("unused"));
    let scope_entry: String = sqlx::query_scalar(
        "INSERT INTO program_scope_entries
             (workspace_id, kind, name, description, created_by_member_id, request_id)
         VALUES ($1, 'system', 'Payments platform', 'The services that move money', 'operator', 'scope-1')
         RETURNING id::text",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    Harness {
        pool,
        state,
        router,
        source,
        workspace,
        operator,
        scope_entry,
        server,
        api,
    }
}

async fn call(
    router: &Router,
    cookie: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie);
    let body = match body {
        Some(body) => {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Body::from(body.to_string())
        }
        None => Body::empty(),
    };
    let response = router
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

impl Harness {
    async fn repositories(&self) -> Value {
        let (status, body) = call(
            &self.router,
            &self.operator,
            Method::GET,
            "/api/connectors/github/repositories",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn verify(&self) -> Value {
        let (status, body) = call(
            &self.router,
            &self.operator,
            Method::POST,
            "/api/connectors/github/repositories/verify",
            Some(json!({"workspaceId": self.workspace, "memberId": "operator"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn decide(&self, decisions: Value) -> (StatusCode, Value) {
        call(
            &self.router,
            &self.operator,
            Method::POST,
            "/api/connectors/github/repositories/decisions",
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "operator",
                "decisions": decisions,
            })),
        )
        .await
    }

    async fn select(&self, ids: &[u64]) {
        let decisions: Vec<Value> = ids
            .iter()
            .map(|id| {
                json!({"repositoryId": id.to_string(), "decision": "selected", "scopeEntryId": self.scope_entry})
            })
            .collect();
        let (status, body) = self.decide(json!(decisions)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    async fn set_schedule(&self, enabled: bool) {
        let (status, body) = call(
            &self.router,
            &self.operator,
            Method::POST,
            "/api/connectors/github/schedule",
            Some(json!({
                "workspaceId": self.workspace, "memberId": "operator",
                "intervalHours": crate::connector_contract::schedule::FIRST_INTERVAL_HOURS,
                "enabled": enabled,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// Makes the schedule due, with its window starting before the synthetic merges, and runs it.
    async fn run_due(&self) {
        sqlx::query(
            "UPDATE github_check_schedules
             SET start_at = '2025-12-31T00:00:00Z', lease_expires_at = NULL,
                 next_due_at = GREATEST(next_due_at, '2026-01-02T00:00:00Z'::timestamptz)
             WHERE workspace_id = $1",
        )
        .bind(&self.workspace)
        .execute(&self.pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE github_check_schedules SET next_due_at = LEAST(next_due_at, statement_timestamp())
             WHERE workspace_id = $1",
        )
        .bind(&self.workspace)
        .execute(&self.pool)
        .await
        .unwrap();
        let settings = github_schedule::settings().unwrap();
        assert!(
            github_schedule::run_once(&self.state, &settings)
                .await
                .unwrap(),
            "the due job runs"
        );
    }

    fn repository(report: &Value, id: u64) -> &Value {
        report["repositories"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| repository_id(item) == Some(id))
            .unwrap_or(&Value::Null)
    }

    fn not_covered(report: &Value) -> BTreeMap<String, String> {
        report["notCovered"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| {
                (
                    item["repositoryId"].as_str().unwrap().to_owned(),
                    item["change"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    }

    /// The latest scheduled run of each repository: complete and reason.
    async fn latest_runs(&self) -> BTreeMap<u64, (bool, Option<String>)> {
        let rows: Vec<(String, bool, Option<String>)> = sqlx::query_as(
            "SELECT DISTINCT ON (repository_id) repository_id::text, complete, reason
             FROM github_scheduled_check_runs WHERE workspace_id = $1
             ORDER BY repository_id, id DESC",
        )
        .bind(&self.workspace)
        .fetch_all(&self.pool)
        .await
        .unwrap();
        rows.into_iter()
            .map(|(id, complete, reason)| (id.parse().unwrap(), (complete, reason)))
            .collect()
    }

    async fn checkpoint(&self, id: u64) -> Option<String> {
        sqlx::query_scalar(
            "SELECT to_char(checkpoint AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS') FROM github_collection_checkpoints
             WHERE workspace_id = $1 AND repository_id = $2",
        )
        .bind(&self.workspace)
        .bind(db_id(id))
        .fetch_optional(&self.pool)
        .await
        .unwrap()
        .flatten()
    }

    /// GitHub's connector health as the inventory reports it.
    async fn connector_health(&self) -> Value {
        let (status, inventory) = call(
            &self.router,
            &self.operator,
            Method::GET,
            "/api/connectors/inventory",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{inventory}");
        inventory["connectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["provider"] == "github")
            .map(|item| item["health"].clone())
            .unwrap_or(Value::Null)
    }

    /// Every installation token request that can read pull requests.
    fn collection_tokens(&self) -> Vec<Value> {
        self.source.with(|installation| {
            installation
                .token_requests
                .iter()
                .filter(|request| request["permissions"].get("pull_requests").is_some())
                .cloned()
                .collect()
        })
    }
}

fn repository_id(item: &Value) -> Option<u64> {
    item["repositoryId"].as_str()?.parse().ok()
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn access_changes_and_renames_show_as_not_covered_and_keep_each_history() {
    let mut test = harness(None).await;
    test.verify().await;
    test.select(&[API, WEB, WORKER]).await;
    // Selection alone must make every repository eligible for the next scheduled run.
    test.run_due().await;
    let worker_checks = |pool: sqlx::PgPool, workspace: String| async move {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM github_scheduled_check_run_checks link
             JOIN github_scheduled_check_runs run ON (run.workspace_id, run.id) = (link.workspace_id, link.run_id)
             WHERE link.workspace_id = $1 AND run.repository_id = $2",
        )
        .bind(workspace)
        .bind(db_id(WORKER))
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let before = worker_checks(test.pool.clone(), test.workspace.clone()).await;
    assert_eq!(before, 1);
    let api_checkpoint = test.checkpoint(API).await;
    assert!(api_checkpoint.is_some());

    // A repository added to the installation appears as not covered after verification.
    test.source.with(|installation| {
        installation
            .repositories
            .insert(106, "acme/payments".to_owned());
        // The App loses access to a selected repository; another is renamed.
        installation.repositories.remove(&WORKER);
        installation
            .repositories
            .insert(API, "acme/api-gateway".to_owned());
    });
    let report = test.verify().await;
    let not_covered = Harness::not_covered(&report);
    assert_eq!(not_covered["106"], "undecided");
    assert_eq!(not_covered[&WORKER.to_string()], "no_longer_accessible");
    assert_eq!(not_covered[&API.to_string()], "renamed");
    let api = Harness::repository(&report, API);
    assert_eq!(api["fullName"], "acme/api-gateway");
    assert_eq!(api["previousNames"], json!(["acme/api"]));
    assert_eq!(api["decision"], "selected");
    assert_eq!(
        report["repositories"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| repository_id(item) == Some(API))
            .count(),
        1,
        "a rename never adds a repository"
    );
    let worker = Harness::repository(&report, WORKER);
    assert_eq!(worker["coverage"], "not_covered");
    assert_eq!(worker["health"], "failing");

    // The next job: the revoked repository's run is incomplete, its past evidence stays, and
    // the renamed one continues from its own checkpoint under the same ID.
    sqlx::query(
        "UPDATE github_collection_checkpoints SET checkpoint = '2025-12-31T12:00:00Z'
         WHERE workspace_id = $1",
    )
    .bind(&test.workspace)
    .execute(&test.pool)
    .await
    .unwrap();
    test.run_due().await;
    let runs = test.latest_runs().await;
    assert_eq!(
        runs[&WORKER],
        (false, Some("source_scope_unavailable".to_owned()))
    );
    assert!(runs[&API].0, "{runs:?}");
    assert!(runs[&WEB].0, "{runs:?}");
    let renamed_from: String = sqlx::query_scalar(
        "SELECT to_char(window_from AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS')
         FROM github_scheduled_check_runs WHERE workspace_id = $1 AND repository_id = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(&test.workspace)
    .bind(db_id(API))
    .fetch_one(&test.pool)
    .await
    .unwrap();
    assert_eq!(
        renamed_from, "2025-12-31T12:00:00",
        "the same checkpoint, not a new one"
    );
    assert_eq!(
        worker_checks(test.pool.clone(), test.workspace.clone()).await,
        before
    );
    // The pull request captured under both names is one check, linked from both runs.
    let (runs_linked, checks_linked): (i64, i64) = sqlx::query_as(
        "SELECT count(DISTINCT run.id), count(DISTINCT link.check_id)
         FROM github_scheduled_check_run_checks link
         JOIN github_scheduled_check_runs run ON (run.workspace_id, run.id) = (link.workspace_id, link.run_id)
         WHERE link.workspace_id = $1 AND run.repository_id = $2",
    )
    .bind(&test.workspace)
    .bind(db_id(API))
    .fetch_one(&test.pool)
    .await
    .unwrap();
    assert_eq!((runs_linked, checks_linked), (2, 1));
    let report = test.repositories().await;
    assert_eq!(report["rollUp"]["selected"], 3);
    // The renamed and the revoked repository are on the Not covered list.
    assert_eq!(report["rollUp"]["complete"], 1);
    assert_eq!(Harness::repository(&report, WORKER)["health"], "failing");
    // One revoked repository of three leaves the connector degraded, not failing.
    assert_eq!(test.connector_health().await, "degraded");

    // Deciding every repository empties the not-covered list.
    let (status, body) = test
        .decide(json!([
            {"repositoryId": API.to_string(), "decision": "selected", "scopeEntryId": test.scope_entry},
            {"repositoryId": WORKER.to_string(), "decision": "out_of_scope", "reason": "Moved to another organisation"},
            {"repositoryId": DOCS.to_string(), "decision": "out_of_scope", "reason": "Documentation only"},
            {"repositoryId": INFRA.to_string(), "decision": "out_of_scope", "reason": "Not a production system"},
            {"repositoryId": "106", "decision": "selected", "scopeEntryId": test.scope_entry},
        ]))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["notCovered"], json!([]));
    assert_eq!(body["rollUp"]["selected"], 3);
    let docs = Harness::repository(&body, DOCS);
    assert_eq!(docs["decision"], "out_of_scope");
    assert_eq!(docs["decidedBy"]["id"], "operator");
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1
         AND kind IN ('github_repository_selected', 'github_repository_out_of_scope')",
    )
    .bind(&test.workspace)
    .fetch_one(&test.pool)
    .await
    .unwrap();
    assert_eq!(events, 3 + 5, "one Activity entry per decision");
    // Each entry names the repository it decided, under its current name.
    let (status, activity) = call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/workspace/activity",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let named: BTreeSet<(String, String)> = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| {
            event["kind"]
                .as_str()
                .unwrap()
                .starts_with("github_repository_")
        })
        .map(|event| {
            (
                event["kind"].as_str().unwrap().to_owned(),
                event["githubRepositoryName"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert!(named.contains(&(
        "github_repository_out_of_scope".to_owned(),
        "acme/docs".to_owned()
    )));
    assert!(named.contains(&(
        "github_repository_selected".to_owned(),
        "acme/payments".to_owned()
    )));

    // The connection moves to another account: once its repositories are listed, no result of the
    // former account's counts. Back on that account, the next run brings back what it reads. An
    // account of the same name on another GitHub is another account.
    let acme = test
        .source
        .with(|installation| installation.repositories.clone());
    for (moved, listed, left) in [
        (1, Some("northwind/api"), vec![API, WEB, WORKER]),
        (0, None, vec![WORKER]),
        (2, Some("acme/api"), vec![API, WEB, WORKER]),
    ] {
        let credentials = AppCredentials::new(
            NonZeroU64::MIN,
            NonZeroU64::new(INSTALLATION_ID + moved).unwrap(),
            &private_key(),
        )
        .unwrap();
        test.state.github = Some(Arc::new(Connection::fixture_without_repository(
            test.workspace.clone(),
            credentials,
            GitHubTransport::with_api(test.api.clone()).unwrap(),
        )));
        test.router = crate::app(test.state.clone(), FsPath::new("unused"));
        test.source.with(|installation| {
            installation.repositories = listed.map_or_else(
                || acme.clone(),
                |name| [(200 + moved, name.to_owned())].into(),
            );
        });
        if moved == 2 {
            sqlx::query(
                "INSERT INTO github_installation_servers (workspace_id, installation_id, host)
                 VALUES ($1, $2::text::numeric, 'github.example.com')",
            )
            .bind(&test.workspace)
            .bind((INSTALLATION_ID + moved).to_string())
            .execute(&test.pool)
            .await
            .unwrap();
        }
        test.verify().await;
        if moved == 0 {
            test.run_due().await;
        }
        let gone: BTreeSet<String> = sqlx::query_scalar(
            "SELECT repository_id FROM connector_repositories_left
             WHERE workspace_id = $1 AND provider = 'github' AND returned_at IS NULL",
        )
        .bind(&test.workspace)
        .fetch_all(&test.pool)
        .await
        .unwrap()
        .into_iter()
        .collect();
        for repository in [API, WEB, WORKER] {
            assert_eq!(
                gone.contains(&repository.to_string()),
                left.contains(&repository),
                "{repository} moved: {moved}, {gone:?}"
            );
        }
        if moved != 2 {
            continue;
        }
        // A GitHub Enterprise gives an organization a repository's number: this one has the number of a
        // repository that is out of scope.
        let target = organization_target("github.example.com", WORKER);
        let organization = Target {
            id: target.clone(),
            name: "acme".to_owned(),
        };
        let unread =
            evaluate::organization_unreadable(Gap::because(CoverageReason::SourceUnavailable));
        let now = chrono::Utc::now();
        let result_of = |target, judged| {
            result(
                &test.workspace,
                ORGANIZATION_TWO_FACTOR,
                target,
                judged,
                now,
                now,
            )
        };
        let result = result_of(organization, unread);
        let mut database = test.pool.acquire().await.unwrap();
        let installation = NonZeroU64::new(INSTALLATION_ID + moved).unwrap();
        record(&mut database, &test.workspace, installation, &[result])
            .await
            .unwrap();
        // On github.com an organization had the number of a repository chosen on this GitHub.
        let chosen = (200 + moved).to_string();
        sqlx::query(
            "UPDATE github_repositories
             SET decision = 'selected', decided_name = full_name, decided_at = now()
             WHERE workspace_id = $1 AND installation_id = $2::text::numeric",
        )
        .bind(&test.workspace)
        .bind(installation.to_string())
        .execute(&mut *database)
        .await
        .unwrap();
        let former = Target {
            id: chosen.clone(),
            name: "acme".to_owned(),
        };
        let unread =
            evaluate::organization_unreadable(Gap::because(CoverageReason::SourceUnavailable));
        let former = result_of(former, unread);
        record(
            &mut database,
            &test.workspace,
            NonZeroU64::new(INSTALLATION_ID).unwrap(),
            &[former],
        )
        .await
        .unwrap();
        drop(database);
        test.verify().await;
        let left: (bool, bool, bool, bool, bool) = sqlx::query_as(
            "SELECT connector_repository_left($1, 'github', $2, 'failed', $4, statement_timestamp()),
                    connector_repository_left($1, 'github', $3, 'failed', $4, statement_timestamp()),
                    connector_repository_left($1, 'github', $5, 'passed', $4, statement_timestamp()),
                    connector_repository_left($1, 'github', $5, 'passed', $4 + interval '1 microsecond', statement_timestamp()),
                    connector_repository_unread($1, 'github', $6, NULL)",
        )
        .bind(&test.workspace)
        .bind(&target)
        .bind(WORKER.to_string())
        .bind(now)
        .bind(&chosen)
        .bind(ORGANIZATION_TWO_FACTOR.id)
        .fetch_one(&test.pool)
        .await
        .unwrap();
        assert_eq!(
            left,
            (false, true, true, false, false),
            "the organization, the repository out of scope, the former organization, the chosen repository read since, and no test that waits for the former organization"
        );
    }

    // The workspace has results of one GitHub Enterprise now, so a second one is refused.
    for (address, conflict) in [
        ("https://github.com", None),
        ("https://github.example.com", None),
        (
            "https://github.example.net",
            Some(ServerConflict::SecondEnterprise),
        ),
    ] {
        let credentials = AppCredentials::new(
            NonZeroU64::MIN,
            NonZeroU64::new(INSTALLATION_ID + 3).unwrap(),
            &private_key(),
        )
        .unwrap();
        let connection = Connection::fixture_without_repository(
            test.workspace.clone(),
            credentials,
            GitHubTransport::for_server(GitHubServer::parse(address).unwrap(), Vec::new()).unwrap(),
        );
        let mut database = test.pool.acquire().await.unwrap();
        assert_eq!(
            server_conflict(&mut database, &connection).await.unwrap(),
            conflict,
            "{address}"
        );
        drop(database);
        // What the installation only listed on a wrong first address does not hold it there.
        sqlx::query(
            "INSERT INTO github_repositories (workspace_id, installation_id, repository_id, full_name, accessible)
             VALUES ($1, $2::text::numeric, 7, 'staging/api', true)
             ON CONFLICT DO NOTHING",
        )
        .bind(&test.workspace)
        .bind((INSTALLATION_ID + 3).to_string())
        .execute(&test.pool)
        .await
        .unwrap();
        let used = use_server(&test.pool, &connection).await.unwrap();
        assert_eq!(used.is_ok(), conflict.is_none(), "{address}");
        if address == "https://github.com" {
            // The address alone ends what the other GitHub brought, before anybody lists repositories.
            let ended: bool = sqlx::query_scalar(
                "SELECT connector_repository_left($1, 'github', $2, 'passed', now(), statement_timestamp())",
            )
            .bind(&test.workspace)
            .bind(organization_target("github.example.com", WORKER))
            .fetch_one(&test.pool)
            .await
            .unwrap();
            assert!(ended, "the organization of the GitHub used before");
        }
        let listed: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM github_repositories
             WHERE workspace_id = $1 AND installation_id = $2::text::numeric",
        )
        .bind(&test.workspace)
        .bind((INSTALLATION_ID + 3).to_string())
        .fetch_one(&test.pool)
        .await
        .unwrap();
        assert_eq!(
            listed,
            i64::from(address != "https://github.example.com"),
            "{address}"
        );
    }
    test.server.abort();
}

fn db_id(id: u64) -> i64 {
    i64::try_from(id).unwrap()
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn only_operators_of_the_workspace_decide_and_only_listed_repositories_can_be_selected() {
    let test = harness(None).await;
    test.verify().await;

    // A repository the installation never listed cannot be selected by ID.
    let (status, _) = test
        .decide(json!([{"repositoryId": "999", "decision": "selected", "scopeEntryId": test.scope_entry}]))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM github_repositories WHERE workspace_id = $1 AND repository_id = 999",
    )
    .bind(&test.workspace)
    .fetch_one(&test.pool)
    .await
    .unwrap();
    assert_eq!(rows, 0);
    // Nor one it no longer reaches.
    test.source
        .with(|installation| installation.repositories.remove(&INFRA));
    test.verify().await;
    let (status, body) = test
        .decide(json!([{"repositoryId": INFRA.to_string(), "decision": "selected", "scopeEntryId": test.scope_entry}]))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    // A scope entry of another workspace is refused.
    let foreign = access::random_token().unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
        .bind(&foreign)
        .execute(&test.pool)
        .await
        .unwrap();
    let foreign_entry: String = sqlx::query_scalar(
        "INSERT INTO program_scope_entries
             (workspace_id, kind, name, description, created_by_member_id, request_id)
         VALUES ($1, 'system', 'Elsewhere', 'Another workspace', 'operator', 'scope-1')
         RETURNING id::text",
    )
    .bind(&foreign)
    .fetch_one(&test.pool)
    .await
    .unwrap();
    let (status, _) = test
        .decide(json!([{"repositoryId": API.to_string(), "decision": "selected", "scopeEntryId": foreign_entry}]))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // An operator of another workspace can neither see nor select these repositories.
    let other = session(
        &test.pool,
        &test.state.access,
        &foreign,
        "other-operator",
        Role::Operator,
    )
    .await;
    let (status, _) = call(
        &test.router,
        &other,
        Method::GET,
        "/api/connectors/github/repositories",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    for (path, body) in [
        (
            "/api/connectors/github/repositories/decisions",
            json!({"workspaceId": test.workspace, "memberId": "other-operator", "decisions": [
                {"repositoryId": API.to_string(), "decision": "selected", "scopeEntryId": test.scope_entry}
            ]}),
        ),
        (
            "/api/connectors/github/repositories/verify",
            json!({"workspaceId": test.workspace, "memberId": "other-operator"}),
        ),
    ] {
        let (status, _) = call(&test.router, &other, Method::POST, path, Some(body)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }

    // Other roles of the same workspace are refused, as on every GitHub connector route.
    for (member, role, refused) in [
        ("tester", Role::Tester, StatusCode::FORBIDDEN),
        ("participant", Role::Participant, StatusCode::FORBIDDEN),
    ] {
        let cookie = session(
            &test.pool,
            &test.state.access,
            &test.workspace,
            member,
            role,
        )
        .await;
        let (status, _) = call(
            &test.router,
            &cookie,
            Method::GET,
            "/api/connectors/github/repositories",
            None,
        )
        .await;
        assert_eq!(status, refused, "{member}");
        let (status, _) = call(
            &test.router,
            &cookie,
            Method::POST,
            "/api/connectors/github/repositories/decisions",
            Some(json!({"workspaceId": test.workspace, "memberId": member, "decisions": [
                {"repositoryId": API.to_string(), "decision": "selected", "scopeEntryId": test.scope_entry}
            ]})),
        )
        .await;
        assert_eq!(status, refused, "{member}");
        let (status, _) = call(
            &test.router,
            &cookie,
            Method::POST,
            "/api/connectors/github/repositories/verify",
            Some(json!({"workspaceId": test.workspace, "memberId": member})),
        )
        .await;
        assert_eq!(status, refused, "{member}");
    }
    let report = test.repositories().await;
    assert_eq!(report["rollUp"]["selected"], 0);
    test.server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn an_upgraded_deployment_keeps_collecting_its_repository_from_its_checkpoint() {
    let test = harness(Some(("acme", "api"))).await;
    // What the earlier version recorded: a schedule for the configured repository, its
    // checkpoint and a complete window.
    sqlx::query(
        "INSERT INTO github_check_schedules
             (workspace_id, installation_id, repository_id, start_at, interval_hours, enabled, next_due_at)
         VALUES ($1, 2, 101, '2025-12-30T00:00:00Z', 24, true, '2026-01-02T00:00:00Z')",
    )
    .bind(&test.workspace)
    .execute(&test.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO github_collection_checkpoints (workspace_id, installation_id, repository_id, checkpoint)
         VALUES ($1, 2, 101, '2025-12-31T06:00:00Z')",
    )
    .bind(&test.workspace)
    .execute(&test.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO github_collection_runs
             (workspace_id, installation_id, repository_id, window_from, window_until, captured, check_ids)
         VALUES ($1, 2, 101, '2025-12-30T00:00:00Z', '2025-12-31T06:00:00Z', 0, ARRAY[]::text[])",
    )
    .bind(&test.workspace)
    .execute(&test.pool)
    .await
    .unwrap();

    // No member acts: the next scheduled job selects it at upgrade and goes on collecting.
    sqlx::query("UPDATE github_check_schedules SET next_due_at = statement_timestamp() WHERE workspace_id = $1")
        .bind(&test.workspace)
        .execute(&test.pool)
        .await
        .unwrap();
    let settings = github_schedule::settings().unwrap();
    assert!(
        github_schedule::run_once(&test.state, &settings)
            .await
            .unwrap()
    );
    let window_from: String = sqlx::query_scalar(
        "SELECT to_char(window_from AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS')
         FROM github_scheduled_check_runs WHERE workspace_id = $1 AND repository_id = 101",
    )
    .bind(&test.workspace)
    .fetch_one(&test.pool)
    .await
    .unwrap();
    assert_eq!(
        window_from, "2025-12-31T06:00:00",
        "it continues from its checkpoint"
    );
    assert!(test.latest_runs().await[&API].0);
    let windows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM github_collection_runs WHERE workspace_id = $1 AND repository_id = 101",
    )
    .bind(&test.workspace)
    .fetch_one(&test.pool)
    .await
    .unwrap();
    assert!(windows >= 2, "the earlier window stays");
    for request in test.collection_tokens() {
        assert_eq!(request["repository_ids"], json!([API]), "{request}");
    }

    let report = test.repositories().await;
    let api = Harness::repository(&report, API);
    assert_eq!(api["decision"], "selected");
    assert_eq!(api["decidedAtUpgrade"], true);
    assert_eq!(api["decidedBy"], Value::Null);
    assert_eq!(report["rollUp"]["selected"], 1);
    assert_eq!(
        Harness::not_covered(&report)[&API.to_string()],
        "no_scope_entry"
    );
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'github_repository_selected'",
    )
    .bind(&test.workspace)
    .fetch_one(&test.pool)
    .await
    .unwrap();
    assert_eq!(events, 0, "no member made the upgrade selection");
    test.server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn the_first_verification_after_the_upgrade_selects_the_configured_repository_by_id() {
    let test = harness(Some(("Acme", "Web"))).await;
    let report = test.verify().await;
    let web = Harness::repository(&report, WEB);
    assert_eq!(web["decision"], "selected");
    assert_eq!(web["decidedAtUpgrade"], true);
    assert_eq!(report["rollUp"]["selected"], 1);

    // Simulate an installation selected before default schedules were introduced.
    let connection = crate::github_routes::connection(&test.state).unwrap();
    sqlx::query("DELETE FROM github_check_schedules WHERE workspace_id = $1")
        .bind(&test.workspace)
        .execute(&test.pool)
        .await
        .unwrap();
    crate::github_inventory::load_at_startup(&test.pool, connection)
        .await
        .unwrap();
    let schedule = || {
        sqlx::query_as::<_, (bool, i32)>(
            "SELECT enabled, interval_hours FROM github_check_schedules WHERE workspace_id = $1",
        )
        .bind(&test.workspace)
        .fetch_one(&test.pool)
    };
    let interval = crate::connector_contract::schedule::FIRST_INTERVAL_HOURS;
    assert_eq!(schedule().await.unwrap(), (true, interval));
    test.set_schedule(false).await;
    test.select(&[WEB]).await;
    crate::github_inventory::load_at_startup(&test.pool, connection)
        .await
        .unwrap();
    assert_eq!(schedule().await.unwrap(), (false, interval));

    // Later verifications never select it again once a member decided otherwise.
    let (status, _) = test
        .decide(json!([{"repositoryId": WEB.to_string(), "decision": "out_of_scope", "reason": "Archived product"}]))
        .await;
    assert_eq!(status, StatusCode::OK);
    let report = test.verify().await;
    assert_eq!(
        Harness::repository(&report, WEB)["decision"],
        "out_of_scope"
    );
    assert_eq!(report["rollUp"]["selected"], 0);
    test.server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn a_repository_whose_scope_entry_left_the_program_is_not_covered() {
    let test = harness(None).await;
    test.verify().await;
    test.select(&[API]).await;
    assert!(!Harness::not_covered(&test.repositories().await).contains_key(&API.to_string()));
    sqlx::query(
        "UPDATE program_scope_periods
         SET retired_on = (statement_timestamp() AT TIME ZONE 'UTC')::date,
             retired_at = statement_timestamp(), retired_by_member_id = 'operator',
             retirement_reason = 'Payments moved to a vendor', retirement_request_id = 'retire-1'
         WHERE workspace_id = $1 AND retired_on IS NULL",
    )
    .bind(&test.workspace)
    .execute(&test.pool)
    .await
    .unwrap();
    let report = test.repositories().await;
    test.server.abort();
    assert_eq!(
        Harness::not_covered(&report)[&API.to_string()],
        "scope_entry_retired"
    );
    assert_eq!(report["rollUp"]["notCovered"], 5);
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn a_selected_repository_listed_as_not_covered_is_neither_covered_nor_complete() {
    let test = harness(None).await;
    test.verify().await;
    test.select(&[API, WEB, WORKER]).await;
    test.set_schedule(true).await;
    test.run_due().await;
    let report = test.repositories().await;
    assert_eq!(report["rollUp"]["complete"], 3);
    let collected = Harness::repository(&report, WEB).clone();
    assert_eq!(collected["coverage"], "complete");

    // A rename lists the repository as not covered: it no longer counts as complete, and what
    // was collected for it stays as it was.
    test.source.with(|installation| {
        installation
            .repositories
            .insert(WEB, "acme/web-app".to_owned());
    });
    let report = test.verify().await;
    assert_eq!(Harness::not_covered(&report)[&WEB.to_string()], "renamed");
    let web = Harness::repository(&report, WEB);
    assert_eq!(web["coverage"], "not_covered");
    assert_eq!(web["decision"], "selected");
    assert_eq!(web["checkpoint"], collected["checkpoint"]);
    assert_eq!(web["lastWindow"], collected["lastWindow"]);
    assert_eq!(Harness::repository(&report, API)["coverage"], "complete");
    assert_eq!(
        report["rollUp"],
        json!({"complete": 2, "selected": 3, "notCovered": 3})
    );

    // So does a scope entry that left the program.
    sqlx::query(
        "UPDATE program_scope_periods
         SET retired_on = (statement_timestamp() AT TIME ZONE 'UTC')::date,
             retired_at = statement_timestamp(), retired_by_member_id = 'operator',
             retirement_reason = 'Payments moved to a vendor', retirement_request_id = 'retire-1'
         WHERE workspace_id = $1 AND retired_on IS NULL",
    )
    .bind(&test.workspace)
    .execute(&test.pool)
    .await
    .unwrap();
    let report = test.repositories().await;
    assert_eq!(
        Harness::not_covered(&report)[&API.to_string()],
        "scope_entry_retired"
    );
    assert_eq!(Harness::repository(&report, API)["coverage"], "not_covered");
    assert_eq!(
        report["rollUp"],
        json!({"complete": 0, "selected": 3, "notCovered": 5})
    );

    // Collection carries on for every selected repository; only the claim changed.
    sqlx::query(
        "UPDATE github_collection_checkpoints SET checkpoint = '2025-12-31T12:00:00Z'
         WHERE workspace_id = $1",
    )
    .bind(&test.workspace)
    .execute(&test.pool)
    .await
    .unwrap();
    test.run_due().await;
    let runs = test.latest_runs().await;
    assert_eq!(runs.keys().copied().collect::<Vec<_>>(), [API, WEB, WORKER]);
    assert!(runs.values().all(|(complete, _)| *complete), "{runs:?}");
    let report = test.repositories().await;
    test.server.abort();
    for id in [API, WEB, WORKER] {
        assert_eq!(Harness::repository(&report, id)["coverage"], "not_covered");
    }
    assert_eq!(report["rollUp"]["complete"], 0);
}
