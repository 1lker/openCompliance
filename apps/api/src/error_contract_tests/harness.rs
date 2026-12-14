use super::*;

pub(super) const ORIGIN: &str = "http://127.0.0.1:3000";

#[derive(Clone, Default)]
pub(super) struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl LogBuffer {
    pub(super) fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

pub(super) struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogBuffer {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter(Arc::clone(&self.0))
    }
}

pub(super) fn error_log_subscriber(logs: LogBuffer) -> tracing::Dispatch {
    // Keep one dormant Dispatch registered so tracing_core never uses its single-dispatcher
    // fast path (where another thread with NoSubscriber can cache Interest::never() on a newly
    // hit callsite while a scoped `.with_subscriber(...)` is active).
    static MULTI_DISPATCH_SENTINEL: std::sync::OnceLock<tracing::Dispatch> =
        std::sync::OnceLock::new();
    let _ = MULTI_DISPATCH_SENTINEL.get_or_init(|| {
        tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .with_writer(io::sink)
                .with_max_level(tracing_subscriber::filter::LevelFilter::OFF)
                .finish(),
        )
    });
    tracing::Dispatch::new(
        tracing_subscriber::fmt()
            .with_writer(logs)
            .with_ansi(false)
            .with_max_level(tracing::Level::ERROR)
            .finish(),
    )
}

/// Dates computed relative to PostgreSQL's current UTC date so DB fixtures never expire.
pub(super) struct FixtureDates {
    pub(super) period_from: NaiveDate,
    pub(super) period_until: NaiveDate,
    pub(super) past_week: NaiveDate,
    pub(super) dsr_closed_received_on: NaiveDate,
    pub(super) month_start: NaiveDate,
    pub(super) access_starts_on: NaiveDate,
    pub(super) access_ends_on: NaiveDate,
    pub(super) expires_on: NaiveDate,
    pub(super) next_review_on: NaiveDate,
    pub(super) planned_date: NaiveDate,
    pub(super) detected_at: String,
}

impl FixtureDates {
    pub(super) fn from_utc_date(today: NaiveDate) -> Self {
        let period_from = today.checked_sub_days(Days::new(90)).unwrap();
        let period_until = today.checked_sub_days(Days::new(1)).unwrap();
        let past_week = today.checked_sub_days(Days::new(7)).unwrap();
        let dsr_closed_received_on = today.checked_sub_days(Days::new(60)).unwrap();
        let month_start = NaiveDate::from_ymd_opt(today.year(), today.month(), 1).unwrap();
        let access_starts_on = today.checked_add_days(Days::new(1)).unwrap();
        let access_ends_on = today.checked_add_days(Days::new(30)).unwrap();
        let expires_on = today.checked_add_days(Days::new(30)).unwrap();
        let next_review_on = today.checked_add_days(Days::new(30)).unwrap();
        let planned_date = today.checked_add_days(Days::new(60)).unwrap();
        Self {
            period_from,
            period_until,
            past_week,
            dsr_closed_received_on,
            month_start,
            access_starts_on,
            access_ends_on,
            expires_on,
            next_review_on,
            planned_date,
            detected_at: format!("{past_week}T10:00:00Z"),
        }
    }

    pub(super) async fn from_pool(pool: &PgPool) -> Self {
        let today = sqlx::query_scalar::<_, NaiveDate>(
            "SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        Self::from_utc_date(today)
    }
}

#[test]
fn fixture_dates_stay_valid_across_future_utc_dates() {
    for (year, month, day) in [(2027, 1, 1), (2027, 2, 2), (2028, 2, 29), (2035, 12, 31)] {
        let today = NaiveDate::from_ymd_opt(year, month, day).unwrap();
        let dates = FixtureDates::from_utc_date(today);
        let earliest_expiry = today.checked_add_days(Days::new(1)).unwrap();
        let latest_expiry = today.checked_add_days(Days::new(366)).unwrap();
        assert!(dates.expires_on >= earliest_expiry && dates.expires_on <= latest_expiry);
        assert!(dates.access_starts_on <= dates.access_ends_on);
        assert!(dates.access_ends_on >= today);
        assert!(dates.period_from <= dates.period_until);
        assert!(dates.past_week < today);
        assert!(dates.dsr_closed_received_on < today);
        assert!(dates.month_start <= today);
        assert_eq!(dates.month_start.day(), 1);
    }
}

pub(super) fn test_database_url() -> String {
    std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .expect("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL must be set")
}

async fn db_pool() -> PgPool {
    let url = test_database_url();
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect_with(crate::test_support::test_connect_options(&url))
        .await
        .unwrap();
    crate::test_support::migrate_once(&url, &pool).await;
    pool
}

fn fixture_rsa_pem() -> &'static [u8] {
    crate::test_support::rsa_private_key_pem()
}

fn fixture_github_connection(workspace: &str) -> Arc<Connection> {
    let credentials = AppCredentials::new(
        NonZeroU64::MIN,
        NonZeroU64::new(2).unwrap(),
        fixture_rsa_pem(),
    )
    .unwrap();
    let transport = GitHubTransport::with_api(Url::parse("http://127.0.0.1:9/").unwrap()).unwrap();
    Arc::new(Connection::for_test(
        workspace.to_owned(),
        credentials,
        transport,
    ))
}

pub(super) async fn send_request(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Value,
) -> (StatusCode, Value) {
    let builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie);
    let request = if body.is_null() {
        builder.body(Body::empty()).unwrap()
    } else {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

pub(super) async fn send_json(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Value,
) -> (StatusCode, Value) {
    send_request(app, method, path, cookie, body).await
}

pub(super) async fn send_raw(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    content_type: &str,
    bytes: Vec<u8>,
) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, content_type)
                .body(Body::from(bytes))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    let json = serde_json::from_slice(&body).unwrap_or(Value::Null);
    (status, json)
}

async fn sign_in_as(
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
    if !presets.is_empty() {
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

pub(super) struct TestHarness {
    pub(super) pool: PgPool,
    pub(super) app: Router,
    pub(super) workspace: String,
    pub(super) operator: String,
    pub(super) reviewer: String,
    pub(super) dates: FixtureDates,
    _store_dir: tempfile::TempDir,
    _dist: tempfile::TempDir,
}

impl TestHarness {
    pub(super) async fn new() -> Self {
        Self::from_pool(db_pool().await).await
    }

    pub(super) async fn from_scratch(scratch: &ScratchPool) -> Self {
        Self::from_pool(scratch.pool().clone()).await
    }

    async fn from_pool(pool: PgPool) -> Self {
        let dates = FixtureDates::from_pool(&pool).await;
        let store_dir = tempfile::tempdir().unwrap();
        let store = EvidenceStore::create(store_dir.path().join("evidence")).unwrap();
        let dist = tempfile::tempdir().unwrap();
        fs::write(dist.path().join("index.html"), "workspace").unwrap();
        let workspace = access::random_token().unwrap();
        let secret_path = store_dir.path().join("fixture-secret");
        fs::write(
            &secret_path,
            b"synthetic-webhook-secret-of-32-bytes-or-more",
        )
        .unwrap();
        let secret_str = secret_path.to_str().unwrap().to_owned();
        let notifier_env = |key: &str| match key {
            "OPEN_COMPLIANCE_WEBHOOK_URL" => {
                Some("https://hooks.northwind.example/compliance".to_owned())
            }
            "OPEN_COMPLIANCE_WEBHOOK_SECRET_FILE" => Some(secret_str.clone()),
            _ => None,
        };
        let notifier_config =
            crate::notifications::config::configure_with(&notifier_env, ORIGIN, None)
                .unwrap()
                .unwrap();
        let synthetic_origin = Url::parse("https://127.0.0.1").unwrap();
        let access = AccessPolicy::new(ORIGIN, false, false).unwrap();
        let github = fixture_github_connection(&workspace);
        let app = crate::app(
            AppState {
                pool: pool.clone(),
                evidence_store: Some(store),
                access,
                oidc: None,
                github: Some(github as Arc<dyn std::any::Any + Send + Sync>),
            },
            dist.path(),
        )
        .layer(Extension(crate::email_domain::system_resolver()))
        .layer(Extension(Arc::new(
            crate::handoff_package::signing::SigningSecret::derive(&[9; 32]),
        )))
        .layer(Extension(notifier_config))
        .layer(Extension(crate::google_routes::Config::fixture(
            workspace.clone(),
            &secret_str,
        )))
        .layer(Extension(crate::okta_connector::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            secret_path.clone(),
        )))
        .layer(Extension(crate::rippling::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            secret_path.clone(),
        )))
        .layer(Extension(crate::heroku_connector::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            secret_path.clone(),
        )))
        .layer(Extension(crate::render_connector::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            secret_path.clone(),
            None,
            None,
        )))
        .layer(Extension(crate::digitalocean_connector::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            secret_path.clone(),
        )))
        .layer(Extension(crate::mongodb_atlas_connector::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            Some("507f1f77bcf86cd799439011"),
            Some("fixture-atlas-client"),
            secret_path.clone(),
        )))
        .layer(Extension(crate::azure_devops::Config::fixture_file(
            workspace.clone(),
            crate::azure_devops::auth::AuthKind::Pat,
            secret_path.clone(),
        )))
        .layer(Extension(crate::bitbucket::Config::fixture(
            &workspace,
            secret_path.clone(),
        )))
        .layer(Extension(crate::gitlab::Config::fixture(
            workspace.clone(),
            secret_path.clone(),
        )))
        .layer(Extension(crate::crowdstrike_falcon::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            "falcon-fixture-client-id",
            secret_path.clone(),
        )))
        .layer(Extension(
            crate::microsoft_defender_endpoint::Config::fixture(
                &workspace,
                "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356",
                "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340",
                synthetic_origin.clone(),
                synthetic_origin.clone(),
                crate::microsoft_defender_endpoint::FixtureCredentials::ClientSecret(
                    secret_path.clone(),
                ),
            ),
        ))
        .layer(Extension(crate::datadog::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            secret_path.clone(),
            secret_path.clone(),
        )))
        .layer(Extension(crate::knowbe4::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            secret_path.clone(),
        )))
        .layer(Extension(crate::onepassword::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            "WX52YXL2MVEPBK43P3R4XMWKXI",
            "onepassword-fixture-client-id",
            secret_path.clone(),
        )))
        .layer(Extension(
            crate::pagerduty_connector::Config::fixture_api_key(
                &workspace,
                crate::pagerduty_connector::auth::Region::Us,
                Some("northwind"),
                synthetic_origin.clone(),
                secret_path.clone(),
            ),
        ))
        .layer(Extension(crate::jira::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            crate::jira::test_support::CLOUD_ID,
            secret_path.clone(),
            None,
            Some(crate::jira::test_support::SITE_URL),
        )))
        .layer(Extension(crate::linear::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            crate::linear::test_support::ORGANIZATION,
            secret_path.clone(),
        )))
        .layer(Extension(crate::snyk::Config::with_origin_for_test(
            &workspace,
            crate::snyk::Region::Us01,
            Some(crate::snyk::test_support::ORG_NORTHWIND_ID),
            synthetic_origin.clone(),
            secret_path.clone(),
        )))
        .layer(Extension(crate::sophos_central::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            crate::sophos_central::test_support::CLIENT_ID,
            secret_path.clone(),
        )))
        .layer(Extension(crate::snowflake::Config::with_origin_for_test(
            &workspace,
            crate::snowflake::test_support::ACCOUNT,
            crate::snowflake::test_support::USER,
            crate::snowflake::test_support::ROLE,
            crate::snowflake::test_support::WAREHOUSE,
            synthetic_origin.clone(),
            secret_path.clone(),
        )))
        .layer(Extension(crate::tenable_vm::Config::with_origin_for_test(
            &workspace,
            crate::tenable_vm::Deployment::Cloud,
            synthetic_origin.clone(),
            secret_path.clone(),
            secret_path.clone(),
        )))
        .layer(Extension(crate::qualys_vmdr::Config::with_origin_for_test(
            &workspace,
            crate::qualys_vmdr::QualysPlatform::Us1,
            synthetic_origin,
            secret_path.clone(),
            secret_path,
        )));

        let operator = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &PRESETS).await;
        let reviewer = sign_in_as(&pool, &app, &workspace, "auditor", Role::Reviewer, &[]).await;
        let _tester = sign_in_as(&pool, &app, &workspace, "tester", Role::Tester, &[]).await;

        Self {
            pool,
            app,
            workspace,
            operator,
            reviewer,
            dates,
            _store_dir: store_dir,
            _dist: dist,
        }
    }

    /// Seeds `constraint-check`, `remediation-check`, an observation, a reviewer grant, and a
    /// connector check record, returning the evidence revision digest for `constraint-check`.
    pub(super) async fn seed_checks(&self) -> String {
        sqlx::query(
            "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
             VALUES
                 ($1, 'constraint-check', 'Constraint check', 'Fixture', 'example/repo',
                  statement_timestamp() - interval '7 days', 'failed', 'Constraint rule'),
                 ($1, 'remediation-check', 'Remediation check', 'Fixture', 'example/repo',
                  statement_timestamp(), 'failed', 'Constraint rule')",
        )
        .bind(&self.workspace)
        .execute(&self.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO observations (workspace_id, id, check_id, label, detail, recorded_at, source)
             VALUES ($1, 'obs-1', 'constraint-check', 'Finding', 'Fixture observation',
                     statement_timestamp() - interval '7 days', 'Synthetic')",
        )
        .bind(&self.workspace)
        .execute(&self.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO review_grants (workspace_id, member_id, check_id)
             VALUES ($1, 'auditor', 'constraint-check')",
        )
        .bind(&self.workspace)
        .execute(&self.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO connector_check_records
                 (workspace_id, check_id, provider, rule_id, rule_version, target_id, target_name,
                  coverage, coverage_reasons, record)
             VALUES ($1, 'remediation-check', 'github', 'rule', '1', 'remediation-check',
                     'remediation-check', 'complete', '{}', '{}')",
        )
        .bind(&self.workspace)
        .execute(&self.pool)
        .await
        .unwrap();
        let (status, review_view) = self
            .app
            .clone()
            .oneshot(
                Request::get("/api/checks/constraint-check/review")
                    .header(header::COOKIE, &self.operator)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .into_parts();
        assert_eq!(status.status, StatusCode::OK);
        let review_bytes = to_bytes(review_view, 128 * 1024).await.unwrap();
        let review_json: Value = serde_json::from_slice(&review_bytes).unwrap();
        review_json["evidenceRevisionDigest"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

pub(super) fn layer_migrated_connectors(app: Router, workspace: &str) -> Router {
    let aws_values = std::collections::HashMap::from([
        ("OPEN_COMPLIANCE_AWS_WORKSPACE", workspace.to_owned()),
        ("OPEN_COMPLIANCE_AWS_ACCOUNT_ID", "111122223333".to_owned()),
    ]);
    let aws_config = crate::aws_connector::Config::from_settings(
        |key| aws_values.get(key).cloned(),
        false,
        true,
    )
    .unwrap()
    .unwrap();
    let azure_config = Arc::new(crate::azure::Config {
        workspace: workspace.to_owned(),
        tenant_id: "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356".to_owned(),
        subscriptions: vec!["0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01".to_owned()],
        credentials: crate::azure::Credentials::ClientSecret {
            client_id: "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340".to_owned(),
            file: PathBuf::from("/nonexistent/open-compliance-azure-secret"),
        },
        parameters: crate::azure::Parameters::default(),
    });
    let entra_config = Arc::new(crate::entra::Config::fixture(
        workspace.to_owned(),
        "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356".to_owned(),
        vec!["0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01".to_owned()],
        crate::entra::Credentials::ClientSecret {
            client_id: "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340".to_owned(),
            file: PathBuf::from("/nonexistent/open-compliance-entra-secret"),
        },
    ));
    let gcp_config = Arc::new(crate::google_cloud::Config {
        workspace: workspace.to_owned(),
        scope: crate::google_cloud::Scope::Projects(vec!["northwind-prod-421".to_owned()]),
        credentials: crate::google_cloud::auth::Credentials::KeyFile(PathBuf::from(
            "/nonexistent/open-compliance-gcp.json",
        )),
        parameters: crate::google_cloud::Parameters::default(),
    });
    let slack_client =
        crate::slack_connector::client::Slack::new(Url::parse("http://127.0.0.1/").unwrap())
            .unwrap();
    let slack_config = crate::slack_connector::Config::fixture(
        workspace.to_owned(),
        crate::slack_connector::Install::OAuth {
            client_id: "1111.2222".to_owned(),
            client_secret: crate::slack_connector::ClientSecret::new(
                "northwind-client-secret".to_owned(),
            ),
            redirect_uri: "https://compliance.northwind.example/api/connectors/slack/callback"
                .to_owned(),
        },
        slack_client,
    );
    app.layer(Extension(aws_config))
        .layer(Extension(azure_config))
        .layer(Extension(entra_config))
        .layer(Extension(gcp_config))
        .layer(Extension(slack_config))
}

pub(super) async fn start_mock_slack(
    replies: Vec<(&'static str, Value)>,
) -> (
    crate::slack_connector::client::Slack,
    Arc<Mutex<Vec<String>>>,
) {
    let mut map: std::collections::HashMap<String, std::collections::VecDeque<Value>> =
        std::collections::HashMap::new();
    for (method, body) in replies {
        map.entry(method.to_owned()).or_default().push_back(body);
    }
    let queue = Arc::new(Mutex::new(map));
    let calls = Arc::new(Mutex::new(Vec::<String>::new()));
    let q = Arc::clone(&queue);
    let c = Arc::clone(&calls);
    let server = Router::new().route(
        "/api/{method}",
        axum::routing::post(
            move |axum::extract::Path(method): axum::extract::Path<String>| {
                let q = Arc::clone(&q);
                let c = Arc::clone(&c);
                async move {
                    c.lock().unwrap().push(method.clone());
                    let reply = q
                        .lock()
                        .unwrap()
                        .get_mut(&method)
                        .and_then(|list| list.pop_front())
                        .unwrap_or_else(|| json!({ "ok": true }));
                    axum::Json(reply)
                }
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, server).await.unwrap();
    });
    let slack = crate::slack_connector::client::Slack::new(
        Url::parse(&format!("http://{address}/api/")).unwrap(),
    )
    .unwrap();
    (slack, calls)
}
