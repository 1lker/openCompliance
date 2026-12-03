use std::sync::Mutex;

use tokio::sync::Notify;

use super::*;

const PATH: &str = "/api/connectors/github/verify";

#[derive(Clone, Copy)]
enum Probe {
    Reachable,
    Authentication,
    MissingGrant,
    BroadGrant,
    WrongRepository,
    RateLimited,
    Unavailable,
    PausedSuccess,
}

struct Fixture {
    probe: Mutex<Probe>,
    tokens: AtomicUsize,
    metadata: AtomicUsize,
    started: Notify,
    proceed: Notify,
}

async fn installation_token(
    State(fixture): State<Arc<Fixture>>,
    headers: HeaderMap,
    Json(restrictions): Json<Value>,
) -> Response {
    fixture.tokens.fetch_add(1, Ordering::SeqCst);
    let assertion = headers[header::AUTHORIZATION].to_str().unwrap();
    assert!(assertion.starts_with("Bearer ") && assertion.split('.').count() == 3);
    assert_eq!(
        restrictions,
        json!({"repositories":["app"],"permissions":{"pull_requests":"read","metadata":"read"}})
    );
    let permissions = match *fixture.probe.lock().unwrap() {
        Probe::Authentication => {
            return (StatusCode::UNAUTHORIZED, "private fixture assertion error").into_response();
        }
        Probe::MissingGrant => json!({"metadata":"read"}),
        Probe::BroadGrant => json!({"metadata":"read","pull_requests":"read","contents":"read"}),
        _ => json!({"metadata":"read","pull_requests":"read"}),
    };
    (
        StatusCode::CREATED,
        Json(json!({"token":"fixture-verification-token","permissions":permissions})),
    )
        .into_response()
}

async fn installation_repositories(
    State(fixture): State<Arc<Fixture>>,
    headers: HeaderMap,
) -> Response {
    fixture.metadata.fetch_add(1, Ordering::SeqCst);
    assert_eq!(
        headers[header::AUTHORIZATION],
        "Bearer fixture-verification-token"
    );
    let probe = *fixture.probe.lock().unwrap();
    let repository = match probe {
        Probe::PausedSuccess => {
            fixture.started.notify_one();
            fixture.proceed.notified().await;
            "Example/App"
        }
        Probe::Unavailable => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "private fixture source error",
            )
                .into_response();
        }
        Probe::RateLimited => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                "private fixture rate limit error",
            )
                .into_response();
        }
        Probe::WrongRepository => "foreign/app",
        _ => "Example/App",
    };
    Json(json!({"total_count":1,"repositories":[{"id":51,"full_name":repository}]})).into_response()
}

async fn workspace_snapshot(pool: &sqlx::PgPool, workspace: &str) -> Value {
    sqlx::query_scalar(
        "SELECT jsonb_build_object(
            'checks', (SELECT count(*) FROM checks WHERE workspace_id = $1),
            'captures', (SELECT count(*) FROM github_change_captures WHERE workspace_id = $1),
            'runs', (SELECT count(*) FROM github_collection_runs WHERE workspace_id = $1),
            'checkpoints', (SELECT jsonb_agg(to_jsonb(c) ORDER BY installation_id, repository_id)
                            FROM github_collection_checkpoints c WHERE workspace_id = $1),
            'auditEvents', (SELECT count(*) FROM access_events WHERE workspace_id = $1)
        )",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn verifies_only_configured_read_scope_and_rechecks_access_without_recording_evidence() {
    let pool = sqlx::PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    sqlx::migrate!().run(&pool).await.unwrap();
    let upstream = Arc::new(Fixture {
        probe: Mutex::new(Probe::Reachable),
        tokens: AtomicUsize::new(0),
        metadata: AtomicUsize::new(0),
        started: Notify::new(),
        proceed: Notify::new(),
    });
    let fake = Router::new()
        .route(
            "/app/installations/2/access_tokens",
            post(installation_token),
        )
        .route("/installation/repositories", get(installation_repositories))
        .with_state(upstream.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let server = tokio::spawn(axum::serve(listener, fake).into_future());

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
    let foreign_workspace = access::random_token().unwrap();
    let code = access::issue_code(&pool, &workspace, "operator", Role::Operator, None)
        .await
        .unwrap();
    let foreign_code =
        access::issue_code(&pool, &foreign_workspace, "operator", Role::Operator, None)
            .await
            .unwrap();
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,'existing','Fixture','Synthetic','example/app','2026-01-01','passed','Fixture')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let reviewer_code = access::issue_code(
        &pool,
        &workspace,
        "reviewer",
        Role::Reviewer,
        Some("existing"),
    )
    .await
    .unwrap();

    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: Some(Arc::new(Connection {
            workspace: workspace.clone(),
            owner: "example".into(),
            name: "app".into(),
            credentials: AppCredentials::new(
                NonZeroU64::new(1).unwrap(),
                NonZeroU64::new(2).unwrap(),
                &key.stdout,
            )
            .unwrap(),
            transport: GitHubTransport::with_api(api).unwrap(),
        })),
    };
    let router = crate::app(state, Path::new("unused"));
    let operator = sign_in_fixture(&router, &code).await;
    let foreign = sign_in_fixture(&router, &foreign_code).await;
    let reviewer = sign_in_fixture(&router, &reviewer_code).await;
    let body = json!({"workspaceId":workspace,"memberId":"operator"});
    let snapshot = workspace_snapshot(&pool, &workspace).await;
    assert_eq!(
        post_fixture(&router, "", PATH, body.clone()).await,
        (
            StatusCode::UNAUTHORIZED,
            json!({"error":"sign_in_required"})
        )
    );
    assert_eq!(
        post_fixture(
            &router,
            &reviewer,
            PATH,
            json!({"workspaceId":workspace,"memberId":"reviewer"})
        )
        .await,
        (StatusCode::FORBIDDEN, json!({"error":"permission_denied"}))
    );
    assert_eq!(
        post_fixture(&router, &foreign, PATH, body.clone()).await,
        (StatusCode::FORBIDDEN, json!({"error":"permission_denied"}))
    );
    assert_eq!(
        post_fixture(
            &router,
            &foreign,
            PATH,
            json!({"workspaceId":foreign_workspace,"memberId":"operator"})
        )
        .await,
        (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
    );
    assert_eq!(
        post_fixture(
            &router,
            &operator,
            PATH,
            json!({"workspaceId":workspace,"memberId":"stale-member"})
        )
        .await,
        (StatusCode::FORBIDDEN, json!({"error":"permission_denied"}))
    );
    let wrong_origin = Request::post(PATH)
        .header(header::ORIGIN, "http://127.0.0.1:3009")
        .header(header::COOKIE, &operator)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    assert_eq!(
        router.clone().oneshot(wrong_origin).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(upstream.tokens.load(Ordering::SeqCst), 0);

    let success = post_fixture_response(&router, &operator, PATH, body.clone()).await;
    assert_eq!(success.status(), StatusCode::OK);
    assert_eq!(success.headers()[header::CACHE_CONTROL], "no-store");
    let verified: Value =
        serde_json::from_slice(&to_bytes(success.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(
        verified,
        json!({
            "workspaceId":workspace,"memberId":"operator","reachability":"reachable",
            "coverage":{"checkpoint":null,"lastWindow":null}
        })
    );
    assert_eq!(upstream.tokens.load(Ordering::SeqCst), 1);
    assert_eq!(upstream.metadata.load(Ordering::SeqCst), 1);
    assert_eq!(workspace_snapshot(&pool, &workspace).await, snapshot);

    let installed = NonZeroU64::new(2).unwrap();
    let repository_id = NonZeroU64::new(51).unwrap();
    let from = "2026-01-01T00:00:00Z";
    let checkpoint = "2026-01-02T00:00:00Z";
    let until = "2026-01-03T00:00:00Z";
    let complete_at = record_fixture_window(
        &pool,
        &workspace,
        installed,
        from..checkpoint,
        WindowCaptures {
            repository_id,
            captures: Vec::new(),
            failure: None,
        },
    )
    .await;
    let (status, complete) = post_fixture(&router, &operator, PATH, body.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        complete["coverage"],
        json!({
            "checkpoint": checkpoint,
            "lastWindow": {"from":from,"until":checkpoint,"recordedAt":complete_at,"complete":true,"reason":null}
        })
    );
    let failure_at = record_fixture_window(
        &pool,
        &workspace,
        installed,
        checkpoint..until,
        WindowCaptures {
            repository_id,
            captures: vec![(
                NonZeroU64::new(7).unwrap(),
                crate::github_transport::Capture {
                    repository_id: Some(repository_id),
                    review_failure: Some(SourceError::RateLimited),
                    dismissal_failure: None,
                    snapshot: serde_json::from_value(json!({
                        "authorId":1,"mergedAt":"2026-01-02T12:00:00Z",
                        "headSha":"abcdef0123abcdef0123abcdef0123abcdef0123",
                        "reviewsComplete":false,"dismissalHistoryComplete":true,
                        "reviews":[],"dismissals":[]
                    }))
                    .unwrap(),
                },
            )],
            failure: None,
        },
    )
    .await;

    // Include newer complete windows that differ by just one scope component.
    for (other_workspace, other_installation, other_repository) in [
        (foreign_workspace.as_str(), 2, 51),
        (workspace.as_str(), 3, 51),
        (workspace.as_str(), 2, 52),
    ] {
        record_fixture_window(
            &pool,
            other_workspace,
            NonZeroU64::new(other_installation).unwrap(),
            until.."2026-01-04T00:00:00Z",
            WindowCaptures {
                repository_id: NonZeroU64::new(other_repository).unwrap(),
                captures: Vec::new(),
                failure: None,
            },
        )
        .await;
    }
    let snapshot = workspace_snapshot(&pool, &workspace).await;
    let (status, partial) = post_fixture(&router, &operator, PATH, body.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        partial,
        json!({
            "workspaceId":workspace,"memberId":"operator","reachability":"reachable",
            "coverage":{
                "checkpoint":checkpoint,
                "lastWindow":{
                    "from":checkpoint,"until":until,"recordedAt":failure_at,
                    "complete":false,"reason":"source_rate_limited"
                }
            }
        })
    );
    assert_eq!(snapshot["captures"], 1);
    assert_eq!(workspace_snapshot(&pool, &workspace).await, snapshot);

    for (probe, status, code) in [
        (
            Probe::Authentication,
            StatusCode::BAD_GATEWAY,
            "source_authentication_failed",
        ),
        (
            Probe::MissingGrant,
            StatusCode::BAD_GATEWAY,
            "source_scope_unavailable",
        ),
        (
            Probe::BroadGrant,
            StatusCode::BAD_GATEWAY,
            "source_scope_unavailable",
        ),
        (
            Probe::WrongRepository,
            StatusCode::BAD_GATEWAY,
            "source_scope_unavailable",
        ),
        (
            Probe::RateLimited,
            StatusCode::TOO_MANY_REQUESTS,
            "source_rate_limited",
        ),
        (
            Probe::Unavailable,
            StatusCode::BAD_GATEWAY,
            "source_unavailable",
        ),
    ] {
        *upstream.probe.lock().unwrap() = probe;
        assert_eq!(
            post_fixture(&router, &operator, PATH, body.clone()).await,
            (status, json!({"error":code}))
        );
    }
    assert_eq!(upstream.tokens.load(Ordering::SeqCst), 9);
    assert_eq!(upstream.metadata.load(Ordering::SeqCst), 6);
    assert_eq!(workspace_snapshot(&pool, &workspace).await, snapshot);

    *upstream.probe.lock().unwrap() = Probe::PausedSuccess;
    let pending = tokio::spawn({
        let router = router.clone();
        async move { post_fixture(&router, &operator, PATH, body).await }
    });
    tokio::time::timeout(Duration::from_secs(5), upstream.started.notified())
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(3),
        access::revoke(&pool, &workspace, "operator"),
    )
    .await
    .expect("no membership lock may span a provider probe")
    .unwrap();
    upstream.proceed.notify_one();
    assert_eq!(
        pending.await.unwrap(),
        (
            StatusCode::UNAUTHORIZED,
            json!({"error":"sign_in_required"})
        )
    );
    server.abort();
}

async fn record_fixture_window(
    pool: &sqlx::PgPool,
    workspace: &str,
    installation_id: NonZeroU64,
    range: std::ops::Range<&str>,
    captures: WindowCaptures,
) -> DateTime<Utc> {
    let repository_id = captures.repository_id;
    let mut tx = pool.begin().await.unwrap();
    github_window_store::record(
        &mut tx,
        None,
        workspace,
        installation_id,
        &Repository {
            owner: "example",
            name: "app",
        },
        range.start.parse().unwrap()..range.end.parse().unwrap(),
        captures,
    )
    .await
    .unwrap();
    let recorded_at = sqlx::query_scalar(
        "SELECT recorded_at FROM github_collection_runs
         WHERE workspace_id=$1 AND installation_id=$2::text::numeric AND repository_id=$3::text::numeric
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(installation_id.to_string())
    .bind(repository_id.to_string())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    recorded_at
}
