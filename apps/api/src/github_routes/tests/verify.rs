use std::sync::Mutex;

use tokio::sync::Notify;

use super::*;

const PATH: &str = "/api/connectors/github/verify";
const COVERAGE_PATH: &str = "/api/connectors/github/coverage";

#[derive(Clone, Copy)]
enum Probe {
    Reachable,
    Replacement,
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
    let id = if matches!(probe, Probe::Replacement) {
        52
    } else {
        51
    };
    Json(json!({"total_count":1,"repositories":[{"id":id,"full_name":repository}]})).into_response()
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

async fn recorded(router: &Router, cookie: &str) -> (StatusCode, Value) {
    let response = router
        .clone()
        .oneshot(
            Request::get(COVERAGE_PATH)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    (
        response.status(),
        serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap(),
    )
}

fn coverage_with_count(response: &Value, count: Option<i64>) -> Value {
    let mut coverage = response["coverage"].clone();
    coverage["lastWindow"]["captured"] = json!(count);
    coverage
}

fn fixture_capture(
    repository_id: NonZeroU64,
    review_failure: Option<SourceError>,
) -> (NonZeroU64, crate::github_transport::Capture) {
    (
        NonZeroU64::new(7).unwrap(),
        crate::github_transport::Capture {
            repository_id: Some(repository_id),
            review_failure,
            dismissal_failure: None,
            snapshot: serde_json::from_value(json!({
                "authorId":1,"mergedAt":"2026-01-02T12:00:00Z",
                "headSha":"abcdef0123abcdef0123abcdef0123abcdef0123",
                "reviewsComplete":review_failure.is_none(),"dismissalHistoryComplete":true,
                "reviews":[],"dismissals":[]
            }))
            .unwrap(),
        },
    )
}

async fn recorded_identity(pool: &sqlx::PgPool, workspace: &str) -> Option<Value> {
    sqlx::query_scalar("SELECT to_jsonb(o) FROM github_scope_observations o WHERE workspace_id=$1")
        .bind(workspace)
        .fetch_optional(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_VERIFY_POLICY_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn verifies_only_configured_read_scope_and_rechecks_access_without_recording_evidence() {
    let pool = sqlx::PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_VERIFY_POLICY_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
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
    let code =
        crate::members::codes::issue_code(&pool, &workspace, "operator", Role::Operator, None)
            .await
            .unwrap();
    let foreign_code = crate::members::codes::issue_code(
        &pool,
        &foreign_workspace,
        "operator",
        Role::Operator,
        None,
    )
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
    let reviewer_code = crate::members::codes::issue_code(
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
        github: Some(Arc::new(Connection::fixture(
            workspace.clone(),
            AppCredentials::new(
                NonZeroU64::new(1).unwrap(),
                NonZeroU64::new(2).unwrap(),
                &key.stdout,
            )
            .unwrap(),
            GitHubTransport::with_api(api.clone()).unwrap(),
        ))),
    };
    let router = crate::app(state.clone(), Path::new("unused"));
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
        (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}))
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
    assert_eq!(recorded(&router, "").await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(recorded(&router, &reviewer).await.0, StatusCode::FORBIDDEN);
    let (foreign_status, other) = recorded(&router, &foreign).await;
    assert_eq!(foreign_status, StatusCode::OK);
    assert_eq!(other["workspaceId"], foreign_workspace);
    assert_eq!(other["scopeStatus"], "not_configured");
    assert_eq!(other["repository"], Value::Null);
    assert_eq!(other["coverage"], Value::Null);
    let (read_status, before) = recorded(&router, &operator).await;
    assert_eq!(read_status, StatusCode::OK);
    assert_eq!(before["repository"], "example/app");
    assert_eq!(before["scopeStatus"], "unverified");
    assert_eq!(before["freshness"], "unknown");
    assert_eq!(before["coverage"], Value::Null);
    assert_eq!(before["lastVerifiedAt"], Value::Null);
    assert_eq!(recorded_identity(&pool, &workspace).await, None);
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
    let (read_status, verified_locally) = recorded(&router, &operator).await;
    assert_eq!(read_status, StatusCode::OK);
    assert_eq!(verified_locally["scopeStatus"], "recorded");
    assert_eq!(verified_locally["memberId"], "operator");
    assert_eq!(verified_locally["coverage"], verified["coverage"]);
    assert_eq!(verified_locally["freshness"], "unknown");
    assert!(verified_locally["lastVerifiedAt"].as_str().is_some());
    assert_eq!(upstream.metadata.load(Ordering::SeqCst), 1);
    // The verification records no evidence; its only audit event is the bootstrap selection.
    let mut selected = snapshot.clone();
    selected["auditEvents"] = json!(snapshot["auditEvents"].as_i64().unwrap() + 1);
    assert_eq!(workspace_snapshot(&pool, &workspace).await, selected);
    let selection: Value = sqlx::query_scalar(
        "SELECT jsonb_build_object('kind', kind, 'memberId', member_id,
                                   'repositoryId', github_repository_id::text)
         FROM access_events WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        selection,
        json!({"kind":"github_repository_selected","memberId":"operator","repositoryId":"51"})
    );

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
            fits_before: None,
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
    let (_, complete_locally) = recorded(&router, &operator).await;
    assert_eq!(
        complete_locally["coverage"],
        coverage_with_count(&complete, Some(0))
    );
    assert_eq!(complete_locally["freshness"], "unscheduled");
    assert_eq!(complete_locally["cadence"], Value::Null);
    let failure_at = record_fixture_window(
        &pool,
        &workspace,
        installed,
        checkpoint..until,
        WindowCaptures {
            repository_id,
            captures: vec![fixture_capture(
                repository_id,
                Some(SourceError::RateLimited),
            )],
            failure: None,
            fits_before: None,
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
                fits_before: None,
            },
        )
        .await;
    }
    let snapshot = workspace_snapshot(&pool, &workspace).await;
    // Persist cadence separately; a recent attempt does not make an old checkpoint current.
    sqlx::query(
        "INSERT INTO github_check_schedules
         (workspace_id,installation_id,repository_id,start_at,interval_hours,enabled,next_due_at)
         VALUES ($1,2,51,'2026-01-01',24,true,'2026-01-03')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (_, stale) = recorded(&router, &operator).await;
    assert_eq!(stale["freshness"], "stale");
    assert_eq!(
        stale["cadence"],
        json!({"intervalHours":24,"nextDueAt":until})
    );
    assert_eq!(stale["coverage"]["checkpoint"], checkpoint);
    assert_eq!(stale["coverage"]["lastWindow"]["complete"], false);
    assert_eq!(upstream.tokens.load(Ordering::SeqCst), 2);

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

    let (_, partial_locally) = recorded(&router, &operator).await;
    assert_eq!(
        partial_locally["coverage"],
        coverage_with_count(&partial, None)
    );
    let verified_identity = recorded_identity(&pool, &workspace).await.unwrap();
    assert_eq!(verified_identity["repository_id"], 51);
    assert_eq!(verified_identity["repository"], "example/app");
    assert_eq!(upstream.tokens.load(Ordering::SeqCst), 3);

    for (owner, name, installation, expected_scope) in [
        ("Example", "APP", 2, "recorded"),
        ("example", "replacement", 2, "unverified"),
        ("example", "app", 3, "unverified"),
    ] {
        let changed = crate::app(
            AppState {
                github: Some(Arc::new(Connection::fixture_for(
                    workspace.clone(),
                    (owner, name),
                    AppCredentials::new(
                        NonZeroU64::new(1).unwrap(),
                        NonZeroU64::new(installation).unwrap(),
                        &key.stdout,
                    )
                    .unwrap(),
                    GitHubTransport::with_api(api.clone()).unwrap(),
                    None,
                ))),
                ..state.clone()
            },
            Path::new("unused"),
        );
        let (status, coverage) = recorded(&changed, &operator).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(coverage["scopeStatus"], expected_scope);
        if expected_scope == "unverified" {
            assert_eq!(coverage["coverage"], Value::Null);
            assert_eq!(coverage["cadence"], Value::Null);
            assert_eq!(coverage["lastVerifiedAt"], Value::Null);
        } else {
            assert_eq!(coverage["coverage"], partial_locally["coverage"]);
        }
    }

    let checkpoint_near_now: DateTime<Utc> =
        sqlx::query_scalar("SELECT statement_timestamp() - interval '1 hour'")
            .fetch_one(&pool)
            .await
            .unwrap();
    // A complete window with a captured failed check still advances the coverage horizon.
    let recent_end = checkpoint_near_now.to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    record_fixture_window(
        &pool,
        &workspace,
        installed,
        checkpoint..&recent_end,
        WindowCaptures {
            repository_id,
            captures: vec![fixture_capture(repository_id, None)],
            failure: None,
            fits_before: None,
        },
    )
    .await;
    let snapshot = workspace_snapshot(&pool, &workspace).await;
    let (_, current) = recorded(&router, &operator).await;
    assert_eq!(current["freshness"], "current");
    assert_eq!(current["coverage"]["lastWindow"]["complete"], true);
    assert_eq!(current["coverage"]["lastWindow"]["captured"], 1);
    assert_eq!(
        current["coverage"]["checkpoint"],
        json!(checkpoint_near_now)
    );

    for (repository, enabled) in [(52, true), (51, false)] {
        sqlx::query(
            "UPDATE github_check_schedules SET repository_id=$2::int, enabled=$3 WHERE workspace_id=$1",
        )
        .bind(&workspace)
        .bind(repository)
        .bind(enabled)
        .execute(&pool)
        .await
        .unwrap();
        let (_, unscheduled) = recorded(&router, &operator).await;
        assert_eq!(unscheduled["freshness"], "unscheduled");
        assert_eq!(unscheduled["cadence"], Value::Null);
    }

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

    assert_eq!(
        recorded_identity(&pool, &workspace).await,
        Some(verified_identity.clone())
    );
    assert_eq!(recorded(&router, &foreign).await.1["coverage"], Value::Null);

    *upstream.probe.lock().unwrap() = Probe::PausedSuccess;
    let pending = tokio::spawn({
        let router = router.clone();
        let operator = operator.clone();
        async move { post_fixture(&router, &operator, PATH, body).await }
    });
    tokio::time::timeout(Duration::from_secs(5), upstream.started.notified())
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(3),
        crate::members::codes::revoke(&pool, &workspace, "operator"),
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
    assert_eq!(
        recorded(&router, &operator).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        recorded_identity(&pool, &workspace).await,
        Some(verified_identity)
    );
    let generation = crate::oidc_store::activate_policy(&pool, Some(&[45; 32]), false)
        .await
        .unwrap()
        .unwrap();
    let mut signed_in_state = state;
    signed_in_state.access.oidc = Some(access::OidcSessionPolicy {
        issuer: "https://fixture.example.invalid".into(),
        acr: "fixture".into(),
        generation,
    });
    let replacement_operator =
        oidc_fixture_session(&pool, &signed_in_state.access, &workspace, "replacement").await;
    let signed_in_router = crate::app(signed_in_state, Path::new("unused"));
    let replacement_body = json!({"workspaceId":workspace,"memberId":"replacement"});
    let hold_old_probe = || {
        *upstream.probe.lock().unwrap() = Probe::PausedSuccess;
        let router = signed_in_router.clone();
        let cookie = replacement_operator.clone();
        let body = replacement_body.clone();
        tokio::spawn(async move { post_fixture(&router, &cookie, PATH, body).await })
    };
    let older = hold_old_probe();
    tokio::time::timeout(Duration::from_secs(5), upstream.started.notified())
        .await
        .unwrap();
    *upstream.probe.lock().unwrap() = Probe::Replacement;
    let (status, verification) = post_fixture(
        &signed_in_router,
        &replacement_operator,
        PATH,
        replacement_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, replaced) = recorded(&signed_in_router, &replacement_operator).await;
    assert_eq!(
        replaced["coverage"],
        coverage_with_count(&verification, Some(0))
    );
    assert_eq!(replaced["coverage"]["checkpoint"], "2026-01-04T00:00:00Z");
    assert_eq!(replaced["memberId"], "replacement");
    let replacement_identity = recorded_identity(&pool, &workspace).await.unwrap();
    assert_eq!(replacement_identity["repository_id"], 52);

    upstream.proceed.notify_one();
    let (status, older_verification) = older.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    let (_, after_older) = recorded(&signed_in_router, &replacement_operator).await;
    assert_eq!(after_older["coverage"], replaced["coverage"]);
    assert_eq!(after_older["lastVerifiedAt"], replaced["lastVerifiedAt"]);
    assert_eq!(older_verification, verification);
    assert_eq!(
        recorded_identity(&pool, &workspace).await.unwrap(),
        replacement_identity
    );

    let accepted_before_failure = hold_old_probe();
    tokio::time::timeout(Duration::from_secs(5), upstream.started.notified())
        .await
        .unwrap();
    *upstream.probe.lock().unwrap() = Probe::Unavailable;
    assert_eq!(
        post_fixture(
            &signed_in_router,
            &replacement_operator,
            PATH,
            replacement_body.clone()
        )
        .await,
        (
            StatusCode::BAD_GATEWAY,
            json!({"error":"source_unavailable"})
        )
    );
    assert_eq!(
        recorded_identity(&pool, &workspace).await.unwrap(),
        replacement_identity
    );
    upstream.proceed.notify_one();
    let (status, accepted) = accepted_before_failure.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    let (_, final_observation) = recorded(&signed_in_router, &replacement_operator).await;
    assert_eq!(
        final_observation["coverage"],
        coverage_with_count(&accepted, Some(1))
    );
    assert_eq!(
        final_observation["coverage"]["checkpoint"],
        json!(checkpoint_near_now)
    );
    assert_eq!(
        recorded_identity(&pool, &workspace).await.unwrap()["repository_id"],
        51
    );
    assert_eq!(upstream.tokens.load(Ordering::SeqCst), 14);
    assert_eq!(upstream.metadata.load(Ordering::SeqCst), 11);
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
