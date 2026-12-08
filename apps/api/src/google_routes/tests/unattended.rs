//! Unattended collection through the real router with real session cookies, against the
//! synthetic Google.

use std::{
    io::Write,
    path::Path,
    sync::{Arc, Mutex},
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use open_compliance_google_workspace::{Directory, READ_SCOPE, SCOPES, oauth::OAuth};
use ring::digest::SHA256_OUTPUT_LEN;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use url::Url;

use super::fake_google::{self, CUSTOMER, REFRESH, User};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    google_routes::{Config, grant::TokenSeal},
    google_schedule,
    server_secret::EncryptionSecret,
};

pub(super) const ORIGIN: &str = "http://localhost:3000";
pub(super) const BASE: &str = "/api/connectors/google-workspace";

/// Every response body and log line the test saw, to prove the token never appears in them.
#[derive(Clone, Default)]
pub(super) struct Seen(pub(super) Arc<Mutex<Vec<u8>>>);

impl Write for Seen {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(super) struct Client {
    pub(super) app: Router,
    pub(super) seen: Seen,
}

impl Client {
    pub(super) async fn send(
        &self,
        method: &str,
        path: &str,
        cookie: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, cookie)
            .header(header::ORIGIN, ORIGIN);
        let body = match body {
            Some(body) => {
                request = request.header(header::CONTENT_TYPE, "application/json");
                Body::from(body.to_string())
            }
            None => Body::empty(),
        };
        let response = self
            .app
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 8 << 20).await.unwrap();
        self.seen.clone().write_all(&bytes).unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    pub(super) async fn consent(&self, cookie: &str) -> (StatusCode, Value) {
        let state = self.start_consent(cookie).await;
        self.complete_consent(cookie, &state).await
    }

    /// Starts a consent and returns the state Google would send back.
    pub(super) async fn start_consent(&self, cookie: &str) -> String {
        let (status, start) = self
            .send("POST", &format!("{BASE}/start"), cookie, None)
            .await;
        assert_eq!(status, StatusCode::OK);
        let url = Url::parse(start["authorizationUrl"].as_str().unwrap()).unwrap();
        let params: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        // Exactly the documented read-only scopes, with offline access.
        assert_eq!(params["scope"], SCOPES.join(" "));
        assert_eq!(params["access_type"], "offline");
        assert_eq!(params["prompt"], "consent");
        params["state"].clone()
    }

    /// Completes a consent Google answered with `state`.
    pub(super) async fn complete_consent(&self, cookie: &str, state: &str) -> (StatusCode, Value) {
        let form = format!("state={state}&code=consent-code");
        let response = self
            .app
            .clone()
            .oneshot(
                Request::post(format!("{BASE}/complete"))
                    .header(header::COOKIE, cookie)
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .unwrap();
        self.seen.clone().write_all(&bytes).unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// Completes a consent the way a browser submits the consent page's form, and returns
    /// where the answer sends the browser.
    pub(super) async fn complete_consent_as_page(&self, cookie: &str) -> (StatusCode, String) {
        let state = self.start_consent(cookie).await;
        let response = self
            .app
            .clone()
            .oneshot(
                Request::post(format!("{BASE}/complete"))
                    .header(header::COOKIE, cookie)
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::ACCEPT, "text/html,application/xhtml+xml,*/*;q=0.8")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!("state={state}&code=consent-code")))
                    .unwrap(),
            )
            .await
            .unwrap();
        let location = response
            .headers()
            .get(header::LOCATION)
            .map(|value| value.to_str().unwrap().to_owned())
            .unwrap_or_default();
        (response.status(), location)
    }
}

pub(super) async fn sign_in(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    role: Role,
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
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

pub(super) async fn force_due(pool: &PgPool, workspace: &str) {
    sqlx::query(
        "UPDATE google_workspace_schedules SET next_due_at = statement_timestamp() - interval '1 hour'
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .execute(pool)
    .await
    .unwrap();
}

pub(super) async fn latest_run(pool: &PgPool, workspace: &str) -> (String, String, Value, String) {
    sqlx::query_as(
        "SELECT run.id::text, run.trigger, run.receipt, run.check_id FROM google_directory_runs run
         WHERE run.workspace_id = $1 ORDER BY run.id DESC LIMIT 1",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap()
}

pub(super) fn kinds(status: &Value) -> Vec<(String, String)> {
    status["roster"]["differences"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            (
                d["userId"].as_str().unwrap().to_owned(),
                d["kind"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn scheduled_collection_runs_without_a_browser_and_never_absorbs_roster_changes() {
    let seen = Seen::default();
    let writer = seen.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _logs = tracing::subscriber::set_default(subscriber);

    let pool = PgPool::connect(&std::env::var("OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL").unwrap())
        .await
        .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let state = AppState {
        pool: pool.clone(),
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        github: None,
        oidc: None,
        evidence_store: None,
    };
    let workspace = access::random_token().unwrap()[..32].to_owned();
    let other = access::random_token().unwrap()[..32].to_owned();

    // Thirty administrators: direct super admins, one delegated, two through a group.
    let directory = Arc::new(Mutex::new(fake_google::Directory {
        consent_scopes: fake_google::all_scopes(),
        ..Default::default()
    }));
    {
        let mut google = directory.lock().unwrap();
        for id in 1..=27 {
            google.add_admin(&format!("{}", 1000 + id), User::default());
        }
        google.delegated.push("2001".into());
        google.users.insert("2001".into(), User::default());
        for id in ["3001", "3002"] {
            google.group.push(id.into());
            google.users.insert(id.into(), User::default());
        }
    }
    let base = fake_google::serve(directory.clone()).await;
    let oauth = OAuth::new("fixture", &format!("{ORIGIN}{BASE}/callback"))
        .unwrap()
        .with_endpoints(&format!("{base}/token"), &format!("{base}/revoke"))
        .unwrap();
    let config = Arc::new(Config::synthetic(
        workspace.clone(),
        "/run/secrets/google_client_secret",
        oauth,
        Directory::with_endpoint(Url::parse(&format!("{base}/")).unwrap())
            .unwrap()
            .with_backoff_unit(std::time::Duration::from_millis(1)),
        Some(TokenSeal::new(&EncryptionSecret::from_bytes(
            &[7; SHA256_OUTPUT_LEN],
        ))),
    ));
    let app = crate::app(state.clone(), Path::new("unused")).layer(axum::Extension(config.clone()));
    let client = Client {
        app: app.clone(),
        seen: seen.clone(),
    };
    let operator = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let refused = [
        (
            sign_in(&pool, &app, &workspace, "auditor", Role::Reviewer).await,
            StatusCode::FORBIDDEN,
        ),
        (
            sign_in(&pool, &app, &workspace, "pentester", Role::Tester).await,
            StatusCode::FORBIDDEN,
        ),
        (
            sign_in(&pool, &app, &workspace, "staff", Role::Participant).await,
            StatusCode::FORBIDDEN,
        ),
        (
            sign_in(&pool, &app, &other, "owner", Role::Operator).await,
            StatusCode::NOT_FOUND,
        ),
    ];

    // Consent stores a sealed token and runs the first discovery: nothing is in the roster yet,
    // so every administrator is unexpected and coverage is not complete.
    let (status, run) = client.consent(&operator).await;
    assert_eq!(status, StatusCode::OK, "{run}");
    assert_eq!(
        run["receipt"]["administrators"].as_array().unwrap().len(),
        30
    );
    assert_eq!(run["receipt"]["coverage"], "partial");
    assert_eq!(run["receipt"]["check"]["outcome"], "insufficient_evidence");
    let (_, status) = client
        .send("GET", &format!("{BASE}/status"), &operator, None)
        .await;
    assert_eq!(status["unattended"], "available");
    assert_eq!(
        status["grant"]["grantedScopes"].as_array().unwrap().len(),
        SCOPES.len()
    );
    let differences = kinds(&status);
    assert_eq!(differences.len(), 30);
    assert!(differences.iter().all(|(_, kind)| kind == "unexpected"));
    let group_member = &status["roster"]["differences"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["userId"] == "3001")
        .unwrap()["administrator"];
    assert_eq!(group_member["viaGroup"], true);
    for (id, _) in &differences {
        let (code, _) = client
            .send(
                "POST",
                &format!("{BASE}/roster/{id}"),
                &operator,
                Some(json!({"decision": "accept", "reason": "Confirmed administrator"})),
            )
            .await;
        assert_eq!(code, StatusCode::OK);
    }
    let (code, _) = client
        .send(
            "POST",
            &format!("{BASE}/roster/1001"),
            &operator,
            Some(json!({"decision": "accept", "reason": "Again"})),
        )
        .await;
    assert_eq!(
        code,
        StatusCode::CONFLICT,
        "no open difference is left for it"
    );

    // Every role but the operator, and an operator of another workspace, is refused.
    for (cookie, expected) in &refused {
        for (method, path, body) in [
            ("GET", format!("{BASE}/status"), None),
            (
                "PUT",
                format!("{BASE}/schedule"),
                Some(json!({"intervalHours": 24, "enabled": true})),
            ),
            (
                "POST",
                format!("{BASE}/roster/1001"),
                Some(json!({"decision": "exclude", "reason": "No"})),
            ),
            ("POST", format!("{BASE}/disconnect"), None),
            ("POST", format!("{BASE}/start"), None),
        ] {
            let (code, _) = client.send(method, &path, cookie, body).await;
            assert_eq!(code, *expected, "{method} {path}");
        }
    }

    // A scheduled run completes without a browser and records time, roster size and coverage.
    let (code, status) = client
        .send(
            "PUT",
            &format!("{BASE}/schedule"),
            &operator,
            Some(json!({"intervalHours": 24, "enabled": true})),
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(status["schedule"]["enabled"], true);
    assert!(
        !google_schedule::run_once(&state, &config).await.unwrap(),
        "not due yet"
    );
    force_due(&pool, &workspace).await;
    assert!(google_schedule::run_once(&state, &config).await.unwrap());
    let (_, trigger, receipt, check_id) = latest_run(&pool, &workspace).await;
    assert_eq!(trigger, "schedule");
    assert_eq!(receipt["rosterUserIds"].as_array().unwrap().len(), 30);
    assert_eq!(receipt["coverage"], "complete");
    assert_eq!(receipt["check"]["outcome"], "passed");
    let passed_check = check_id;
    assert!(
        directory
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|request| request == "assignments:second-page"),
        "an empty page with a token is not the last page"
    );

    // A missing role-management scope yields partial coverage, never a pass.
    directory.lock().unwrap().consent_scopes = vec![READ_SCOPE.to_owned()];
    let (status, run) = client.consent(&operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(run["receipt"]["coverage"], "partial");
    assert_eq!(run["receipt"]["sourceErrors"]["discovery"], "scope_denied");
    assert_eq!(run["receipt"]["check"]["outcome"], "insufficient_evidence");
    assert_eq!(
        run["receipt"]["missingScopes"].as_array().unwrap().len(),
        SCOPES.len() - 1
    );
    directory.lock().unwrap().consent_scopes = fake_google::all_scopes();
    let (status, _) = client.consent(&operator).await;
    assert_eq!(status, StatusCode::OK);

    // An administrator added after the roster was confirmed is new, not absorbed.
    directory.lock().unwrap().add_admin(
        "4001",
        User {
            enrolled: true,
            enforced: false,
            ..User::default()
        },
    );
    force_due(&pool, &workspace).await;
    assert!(google_schedule::run_once(&state, &config).await.unwrap());
    let (_, _, receipt, _) = latest_run(&pool, &workspace).await;
    assert_eq!(
        receipt["differences"],
        json!([{"userId": "4001", "kind": "new"}])
    );
    assert_eq!(receipt["coverage"], "partial");
    assert_ne!(receipt["check"]["outcome"], "passed");
    assert_eq!(receipt["rosterUserIds"].as_array().unwrap().len(), 30);
    let (_, status) = client
        .send("GET", &format!("{BASE}/status"), &operator, None)
        .await;
    assert_eq!(kinds(&status), [("4001".to_owned(), "new".to_owned())]);

    // Once accepted, an enrolled but not enforced administrator fails the enforcement part only.
    let (code, _) = client
        .send(
            "POST",
            &format!("{BASE}/roster/4001"),
            &operator,
            Some(json!({"decision": "accept", "reason": "Promoted on purpose"})),
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    force_due(&pool, &workspace).await;
    assert!(google_schedule::run_once(&state, &config).await.unwrap());
    let (_, _, receipt, failed_check) = latest_run(&pool, &workspace).await;
    assert_eq!(receipt["coverage"], "complete");
    assert_eq!(receipt["check"]["outcome"], "failed");
    assert_eq!(receipt["enrollment"], json!({"satisfied": 31, "total": 31}));
    assert_eq!(
        receipt["enforcement"],
        json!({"satisfied": 30, "total": 31})
    );

    // The check exports and replays offline.
    for check in [&passed_check, &failed_check] {
        let response = app
            .clone()
            .oneshot(
                Request::post(format!("/api/checks/{check}/connector-record"))
                    .header(header::COOKIE, &operator)
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "workspaceId": workspace }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let digest = response.headers()["x-content-sha256"]
            .to_str()
            .unwrap()
            .to_owned();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        seen.clone().write_all(&bytes).unwrap();
        let replayed = crate::connector_contract::portable::verify_judged(
            bytes.as_ref(),
            &digest,
            crate::test_catalog::replayable_rules(),
            &crate::test_catalog::replay_judges(),
        )
        .unwrap();
        assert_eq!(&replayed.check_id, check);
    }

    // Revoking the token at Google turns health to revoked and the next run to insufficient
    // evidence; earlier runs and checks stay.
    let runs_before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM google_directory_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    let google_inventory = || async {
        let (status, inventory) = client
            .send("GET", "/api/connectors/inventory", &operator, None)
            .await;
        assert_eq!(status, StatusCode::OK);
        inventory["connectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["provider"] == "google_workspace")
            .cloned()
            .unwrap()
    };
    let verified = google_inventory().await;
    assert_eq!(verified["health"], "healthy");
    assert_eq!(verified["healthReason"], Value::Null);
    assert_ne!(verified["lastCompleteRunAt"], Value::Null);
    directory.lock().unwrap().valid_refresh = None;
    force_due(&pool, &workspace).await;
    assert!(google_schedule::run_once(&state, &config).await.unwrap());
    let (_, _, receipt, _) = latest_run(&pool, &workspace).await;
    assert_eq!(receipt["check"]["outcome"], "insufficient_evidence");
    let (_, status) = client
        .send("GET", &format!("{BASE}/status"), &operator, None)
        .await;
    assert_eq!(status["health"], "revoked");
    assert!(status["grant"].is_null());
    // Connectors and the connection pages read the refusal with its reason, and the last
    // complete run and the earlier checks stay.
    let revoked = google_inventory().await;
    assert_eq!(revoked["health"], "failing");
    assert_eq!(revoked["healthReason"], "missing_permission");
    assert_eq!(revoked["lastCompleteRunAt"], verified["lastCompleteRunAt"]);
    for check in [&passed_check, &failed_check] {
        let (status, _) = client
            .send("GET", &format!("/api/checks/{check}"), &operator, None)
            .await;
        assert_eq!(status, StatusCode::OK);
    }
    let runs_after: i64 =
        sqlx::query_scalar("SELECT count(*) FROM google_directory_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(runs_after, runs_before + 1);
    let kept: i64 =
        sqlx::query_scalar("SELECT count(*) FROM checks WHERE workspace_id = $1 AND id = ANY($2)")
            .bind(&workspace)
            .bind([&passed_check, &failed_check])
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(kept, 2);

    // Disconnect revokes the token at Google, deletes it and stops the schedule. The browser
    // that reconnects comes back from the consent page to the screen, and the run is saved.
    let (status, location) = client.complete_consent_as_page(&operator).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/google-workspace");
    let runs_reconnected: i64 =
        sqlx::query_scalar("SELECT count(*) FROM google_directory_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(runs_reconnected, runs_after + 1);
    let sealed: Vec<u8> = sqlx::query_scalar(
        "SELECT sealed_refresh_token FROM google_workspace_grants WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        !sealed
            .windows(8)
            .any(|window| REFRESH.as_bytes().windows(8).any(|part| part == window))
    );
    let (code, disconnected) = client
        .send("POST", &format!("{BASE}/disconnect"), &operator, None)
        .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(disconnected["revokedAtGoogle"], true);
    assert!(disconnected["status"]["grant"].is_null());
    assert_eq!(disconnected["status"]["schedule"]["enabled"], false);
    assert!(
        directory
            .lock()
            .unwrap()
            .revoked
            .iter()
            .any(|token| token.starts_with(REFRESH))
    );
    let (code, _) = client
        .send("POST", &format!("{BASE}/disconnect"), &operator, None)
        .await;
    assert_eq!(code, StatusCode::CONFLICT);
    let (code, _) = client
        .send(
            "PUT",
            &format!("{BASE}/schedule"),
            &operator,
            Some(json!({"intervalHours": 24, "enabled": true})),
        )
        .await;
    assert_eq!(code, StatusCode::CONFLICT, "no grant is stored");

    // Consent, collection, roster changes, the schedule and disconnect are in Activity.
    let events: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT kind FROM access_events WHERE workspace_id = $1 AND kind LIKE 'google_%' ORDER BY kind",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        events,
        [
            "google_roster_changed",
            "google_schedule_configured",
            "google_workspace_collected",
            "google_workspace_consented",
            "google_workspace_disconnected",
        ]
    );

    // The disconnect also left the connector disconnected in the inventory, which stores
    // nothing from a consent.
    let resources: Vec<String> = sqlx::query_scalar(
        "SELECT resources FROM connector_inventory
         WHERE workspace_id = $1 AND provider = 'google_workspace' AND disconnected_at IS NOT NULL",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(resources, [CUSTOMER]);
    let (code, _) = client
        .send("POST", &format!("{BASE}/start"), &operator, None)
        .await;
    assert_eq!(code, StatusCode::CONFLICT);

    // The refresh token never appeared in a response, an export or a log line.
    let seen = seen.0.lock().unwrap();
    assert!(!seen.is_empty());
    assert!(
        !seen
            .windows(REFRESH.len())
            .any(|window| window == REFRESH.as_bytes()),
        "the refresh token leaked into a response or a log"
    );
    assert!(!seen.windows(14).any(|window| window == b"refresh-secret"));
}
