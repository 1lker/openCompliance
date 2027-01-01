use super::*;

pub(super) const ORIGIN: &str = "http://127.0.0.1:3000";

/// Dates computed relative to PostgreSQL's current UTC date so DB fixtures never expire.
pub(super) struct FixtureDates {
    pub(super) past_week: NaiveDate,
    pub(super) expires_on: NaiveDate,
    pub(super) next_review_on: NaiveDate,
}

impl FixtureDates {
    pub(super) fn from_utc_date(today: NaiveDate) -> Self {
        let past_week = today.checked_sub_days(Days::new(7)).unwrap();
        let expires_on = today.checked_add_days(Days::new(30)).unwrap();
        let next_review_on = today.checked_add_days(Days::new(30)).unwrap();
        Self {
            past_week,
            expires_on,
            next_review_on,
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

pub(super) fn test_database_url() -> String {
    std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .expect("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL must be set")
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
    pub(super) dates: FixtureDates,
    _store_dir: tempfile::TempDir,
    _dist: tempfile::TempDir,
}

impl TestHarness {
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
        .layer(Extension(crate::websites::public_reader()))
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
        .layer(Extension(crate::rippling::Connector::of(
            crate::rippling::Config::fixture(
                &workspace,
                synthetic_origin.clone(),
                secret_path.clone(),
            ),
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
        .layer(Extension(crate::datadog::Connector::of(
            crate::datadog::Config::fixture(
                &workspace,
                synthetic_origin.clone(),
                secret_path.clone(),
                secret_path.clone(),
            ),
        )))
        .layer(Extension(crate::knowbe4::Connector::of(
            crate::knowbe4::Config::fixture(
                &workspace,
                synthetic_origin.clone(),
                secret_path.clone(),
            ),
        )))
        .layer(Extension(crate::onepassword::Connector::of(
            crate::onepassword::Config::fixture(
                &workspace,
                synthetic_origin.clone(),
                "WX52YXL2MVEPBK43P3R4XMWKXI",
                "onepassword-fixture-client-id",
                secret_path.clone(),
            ),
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
        .layer(Extension(crate::sophos_central::Connector::of(
            crate::sophos_central::Config::fixture(
                &workspace,
                synthetic_origin.clone(),
                crate::sophos_central::test_support::CLIENT_ID,
                secret_path.clone(),
            ),
        )))
        .layer(Extension(crate::snowflake::Connector::of(
            crate::snowflake::Config::with_origin_for_test(
                &workspace,
                crate::snowflake::test_support::ACCOUNT,
                crate::snowflake::test_support::USER,
                crate::snowflake::test_support::ROLE,
                crate::snowflake::test_support::WAREHOUSE,
                synthetic_origin.clone(),
                secret_path.clone(),
            ),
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
        sign_in_as(&pool, &app, &workspace, "auditor", Role::Reviewer, &[]).await;
        let _tester = sign_in_as(&pool, &app, &workspace, "tester", Role::Tester, &[]).await;

        Self {
            pool,
            app,
            workspace,
            operator,
            dates,
            _store_dir: store_dir,
            _dist: dist,
        }
    }
}
