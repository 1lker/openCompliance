//! The checks over the full Google user list through the real router with real session cookies,
//! against the synthetic Google: every outcome, the starter control each result belongs to, the
//! offline replay of each record, and who may read it. The leaver check also reads the people
//! roster an HR connector recorded for the workspace.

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
use open_compliance_connectors::hr_roster::{self, Person, Roster, Status};
use open_compliance_google_workspace::{
    CHROME_POLICY_SCOPE, CHROME_REPORTS_SCOPE, CHROMEOS_DEVICES_SCOPE, Directory,
    GROUP_MEMBER_SCOPE, MOBILE_DEVICES_SCOPE, ORGUNIT_SCOPE, POLICY_SCOPE, READ_SCOPE, ROLE_SCOPE,
    oauth::OAuth,
};
use ring::digest::SHA256_OUTPUT_LEN;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use url::Url;

use super::{
    fake_google::{self, REFRESH, User, policy},
    unattended::{BASE, Client, ORIGIN, Seen, force_due, sign_in},
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    google_routes::{Config, grant::TokenSeal},
    google_schedule,
    server_secret::EncryptionSecret,
};
use tracing::subscriber::DefaultGuard;

const ALL_USERS: &str = "google-workspace.all-users-2sv";
const SUPER_ADMIN_COUNT: &str = "google-workspace.super-admin-count";
const ENFORCEMENT: &str = "google-workspace.2sv-enforced-policy";
const LEAVERS: &str = "google-workspace.leavers-suspended";
const IN_FORCE: &str = "2026-01-15T00:00:00Z";

/// A start time that is still in the future whenever the test runs, and the date a record shows
/// for it.
fn later() -> (String, String) {
    let at = chrono::Utc::now() + chrono::TimeDelta::days(30);
    (
        at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        at.format("%-d %b %Y").to_string(),
    )
}

/// Every log line of the test's thread, at every level, until the guard drops.
///
/// Tracing caches whether a callsite is wanted once, when the first thread reaches it. While a
/// single dispatcher is registered it asks only that thread's own default, so a sibling test
/// without a subscriber would cache a shared callsite as never wanted and this capture would miss
/// it. A second dispatcher that lives as long as the process makes tracing ask every registered
/// one instead.
fn capture_logs() -> (Seen, DefaultGuard) {
    static KEEPER: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    KEEPER.get_or_init(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new()));
    let seen = Seen::default();
    let writer = seen.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    (seen, tracing::subscriber::set_default(subscriber))
}

struct Setup {
    /// The log lines of the whole test; the guard keeps the capture on.
    logs: Seen,
    _capture: DefaultGuard,
    pool: PgPool,
    state: AppState,
    config: Arc<Config>,
    app: Router,
    client: Client,
    directory: fake_google::Shared,
    workspace: String,
    operator: String,
}

/// One test setting an operator sets through the test's page: the rule, the parameter and the
/// value.
type TestSetting = (&'static str, &'static str, Value);

/// A workspace with an operator signed in, a synthetic Google holding `users` and the operator's
/// `settings`, each set through the route of the test's page.
async fn setup(settings: Vec<TestSetting>, users: &[(&str, User)]) -> Setup {
    let (logs, capture) = capture_logs();
    let pool =
        crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL")
            .await;
    let state = AppState {
        pool: pool.clone(),
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        github: None,
        oidc: None,
        evidence_store: None,
    };
    let workspace = access::random_token().unwrap()[..32].to_owned();
    let directory = Arc::new(Mutex::new(fake_google::Directory {
        consent_scopes: fake_google::all_scopes(),
        ..Default::default()
    }));
    {
        let mut google = directory.lock().unwrap();
        google.add_admin("1001", User::default());
        for (id, user) in users {
            google.users.insert((*id).to_owned(), user.clone());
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
    let operator = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let client = Client {
        app: app.clone(),
        seen: Seen::default(),
    };
    for (rule, key, value) in settings {
        let (status, body) = client
            .send(
                "PUT",
                &format!("/api/test-catalog/{rule}/settings/{key}"),
                &operator,
                Some(value),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{rule} {key}: {body}");
    }
    Setup {
        logs,
        _capture: capture,
        pool,
        state,
        config,
        app: app.clone(),
        client,
        directory,
        workspace,
        operator,
    }
}

impl Setup {
    /// The newest check of `rule`: its ID, outcome and recorded document.
    async fn latest(&self, rule: &str) -> (String, String, Value) {
        sqlx::query_as::<_, (String, String, sqlx::types::Json<Value>)>(
            "SELECT record.check_id, checks.status::text, record.record
             FROM connector_check_records record
             JOIN checks ON checks.workspace_id = record.workspace_id AND checks.id = record.check_id
             WHERE record.workspace_id = $1 AND record.rule_id = $2
             ORDER BY checks.checked_at DESC, record.check_id DESC LIMIT 1",
        )
        .bind(&self.workspace)
        .bind(rule)
        .fetch_one(&self.pool)
        .await
        .map(|(id, outcome, record)| (id, outcome, record.0))
        .unwrap()
    }

    async fn export(
        &self,
        cookie: &str,
        workspace: &str,
        check: &str,
    ) -> (StatusCode, Vec<u8>, String) {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::post(format!("/api/checks/{check}/connector-record"))
                    .header(header::COOKIE, cookie)
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "workspaceId": workspace }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let digest = response
            .headers()
            .get("x-content-sha256")
            .map(|value| value.to_str().unwrap().to_owned())
            .unwrap_or_default();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        self.client.seen.clone().write_all(&bytes).unwrap();
        (status, bytes.to_vec(), digest)
    }

    /// Exports the check as the operator and replays the file offline.
    async fn replay(&self, check: &str) -> crate::connector_contract::portable::Verification {
        let (status, bytes, digest) = self.export(&self.operator, &self.workspace, check).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&bytes)
        );
        crate::connector_contract::portable::verify_judged(
            bytes.as_slice(),
            &digest,
            crate::test_catalog::replayable_rules(),
            &crate::test_catalog::replay_judges(),
        )
        .unwrap()
    }

    async fn run_scheduled(&self) {
        force_due(&self.pool, &self.workspace).await;
        assert!(
            google_schedule::run_once(&self.state, &self.config)
                .await
                .unwrap()
        );
    }

    /// No token, consent code or client secret appeared in a response, an export or a log line
    /// of the test. The logs must hold the statements that recorded the checks, so a capture that
    /// saw nothing cannot pass.
    fn assert_no_secret_leaked(&self) {
        let logs = self.logs.0.lock().unwrap().clone();
        let recorded = b"connector_check_records";
        assert!(
            logs.windows(recorded.len())
                .any(|window| window == recorded),
            "the log capture missed the statements that recorded the checks"
        );
        let responses = self.client.seen.0.lock().unwrap().clone();
        assert!(!responses.is_empty());
        for (place, bytes) in [("a log line", logs), ("a response or export", responses)] {
            for secret in [
                REFRESH,
                "fixture-access",
                "consent-code",
                "fixture-client-secret",
            ] {
                assert!(
                    !bytes
                        .windows(secret.len())
                        .any(|window| window == secret.as_bytes()),
                    "{secret} leaked into {place}"
                );
            }
        }
    }

    async fn enable_schedule(&self) {
        let (code, body) = self
            .client
            .send(
                "PUT",
                &format!("{BASE}/schedule"),
                &self.operator,
                Some(json!({"intervalHours": 24, "enabled": true})),
            )
            .await;
        assert_eq!(code, StatusCode::OK, "{body}");
    }
}

fn user(enrolled: bool, unit: &'static str) -> User {
    User {
        enrolled,
        enforced: enrolled,
        org_unit: unit,
        ..User::default()
    }
}

fn keys(record: &Value) -> Vec<&str> {
    record["observations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|fact| fact["key"].as_str().unwrap())
        .collect()
}

/// Both excluded account lists set to `ids` ("none" when empty), and no break-glass account.
fn excluding(ids: &[&str]) -> Vec<TestSetting> {
    let names = json!({"state": "operator", "value": {"kind": "names", "names": ids}});
    vec![
        (ALL_USERS, "excluded_accounts", names.clone()),
        (ENFORCEMENT, "excluded_accounts", names),
        (
            SUPER_ADMIN_COUNT,
            "break_glass_accounts",
            json!({"state": "none"}),
        ),
    ]
}

/// The `(framework, code)` pairs the test catalog lists for `rule`.
async fn mapped_codes(setup: &Setup, rule: &str) -> Vec<(String, String)> {
    let (status, catalog) = setup
        .client
        .send("GET", "/api/test-catalog", &setup.operator, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let entry = catalog["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["ruleId"] == rule)
        .unwrap_or_else(|| panic!("{rule} is not in the test catalog"));
    let mut codes: Vec<(String, String)> = entry["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|requirement| {
            (
                requirement["framework"].as_str().unwrap().to_owned(),
                requirement["identifier"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    codes.sort();
    codes
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_listing_that_did_not_finish_or_a_scope_not_granted_is_insufficient_evidence_never_a_pass()
 {
    let setup = setup(excluding(&[]), &[("5001", user(true, "/Sales"))]).await;
    setup.client.consent(&setup.operator).await;
    assert_eq!(setup.latest(ALL_USERS).await.1, "passed");
    setup.enable_schedule().await;

    // Google refuses or limits the listing on a scheduled run.
    for (refusal, reason) in [
        (StatusCode::FORBIDDEN, "missing_permission"),
        (StatusCode::TOO_MANY_REQUESTS, "rate_limit"),
        (StatusCode::INTERNAL_SERVER_ERROR, "source_unavailable"),
    ] {
        setup.directory.lock().unwrap().list_refusal = Some(refusal);
        setup.run_scheduled().await;
        let (check, outcome, record) = setup.latest(ALL_USERS).await;
        assert_eq!(outcome, "insufficient_evidence", "{refusal}");
        assert_eq!(record["coverage"]["reasons"], json!([reason]), "{refusal}");
        assert_ne!(record["coverage"]["state"], "complete");
        assert_eq!(
            setup.replay(&check).await.outcome.as_str(),
            "insufficient_evidence"
        );
        let (count_check, outcome, _) = setup.latest(SUPER_ADMIN_COUNT).await;
        assert_eq!(outcome, "insufficient_evidence", "{refusal}");
        assert_eq!(
            setup.replay(&count_check).await.outcome.as_str(),
            "insufficient_evidence"
        );
    }
    setup.directory.lock().unwrap().list_refusal = None;
    setup.run_scheduled().await;
    assert_eq!(setup.latest(ALL_USERS).await.1, "passed");

    // The administrator did not approve the user scope: the result names it.
    setup.directory.lock().unwrap().consent_scopes = vec![ROLE_SCOPE.to_owned()];
    let (status, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK);
    let (check, outcome, record) = setup.latest(ALL_USERS).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert_eq!(record["coverage"]["reasons"], json!(["missing_permission"]));
    let gap = record["observations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|fact| fact["key"] == "evidence-gap")
        .unwrap();
    assert!(
        gap["detail"].as_str().unwrap().contains(READ_SCOPE),
        "{gap}"
    );
    assert_eq!(
        setup.replay(&check).await.outcome.as_str(),
        "insufficient_evidence"
    );
    setup.assert_no_secret_leaked();
}

/// The detail of the observation `key` of a record.
fn detail<'a>(record: &'a Value, key: &str) -> &'a str {
    record["observations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|fact| fact["key"] == key)
        .unwrap_or_else(|| panic!("{key} is not in {record}"))["detail"]
        .as_str()
        .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_policy_read_that_was_refused_or_a_scope_not_granted_is_insufficient_evidence_never_a_pass()
 {
    let setup = setup(excluding(&[]), &[("5001", user(true, "/Sales"))]).await;
    setup.directory.lock().unwrap().policies = vec![policy("root", Some(IN_FORCE))];
    setup.client.consent(&setup.operator).await;
    assert_eq!(setup.latest(ENFORCEMENT).await.1, "passed");
    setup.enable_schedule().await;

    // The consenting administrator is not a super administrator, or Google limits the reads.
    for (refusal, reason, named) in [
        (
            StatusCode::FORBIDDEN,
            "missing_permission",
            "Only a super administrator",
        ),
        (
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limit",
            "could not be read in full",
        ),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "source_unavailable",
            "could not be read in full",
        ),
    ] {
        setup.directory.lock().unwrap().policy_refusal = Some(refusal);
        setup.run_scheduled().await;
        let (check, outcome, record) = setup.latest(ENFORCEMENT).await;
        assert_eq!(outcome, "insufficient_evidence", "{refusal}");
        assert_eq!(record["coverage"]["reasons"], json!([reason]), "{refusal}");
        assert!(
            detail(&record, "evidence-gap-policies").contains(named),
            "{refusal}: {record}"
        );
        assert_eq!(
            setup.replay(&check).await.outcome.as_str(),
            "insufficient_evidence"
        );
    }
    // The other tests of the same run do not depend on the policy read.
    assert_eq!(setup.latest(ALL_USERS).await.1, "passed");
    setup.directory.lock().unwrap().policy_refusal = None;
    setup.run_scheduled().await;
    assert_eq!(setup.latest(ENFORCEMENT).await.1, "passed");

    // The user list failing does not hide a policy that is not in force, and cannot pass.
    setup.directory.lock().unwrap().list_refusal = Some(StatusCode::FORBIDDEN);
    setup.run_scheduled().await;
    let (_, outcome, record) = setup.latest(ENFORCEMENT).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert_eq!(record["coverage"]["state"], "partial");
    // Google refused the list although the user scope was granted: the gap names that scope.
    assert!(detail(&record, "evidence-gap-users").contains(READ_SCOPE));
    setup.directory.lock().unwrap().policies = vec![policy("root", Some(&later().0))];
    setup.run_scheduled().await;
    let (_, outcome, record) = setup.latest(ENFORCEMENT).await;
    assert_eq!(outcome, "failed");
    assert_eq!(record["coverage"]["state"], "partial");
    setup.directory.lock().unwrap().list_refusal = None;

    // The administrator did not approve the policy scope: the result names it.
    {
        let mut google = setup.directory.lock().unwrap();
        google.policies = vec![policy("root", Some(IN_FORCE))];
        google.consent_scopes = vec![READ_SCOPE.to_owned(), ROLE_SCOPE.to_owned()];
    }
    let (status, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK);
    let (check, outcome, record) = setup.latest(ENFORCEMENT).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert_eq!(record["coverage"]["reasons"], json!(["missing_permission"]));
    assert!(detail(&record, "evidence-gap-policies").contains(POLICY_SCOPE));
    assert_eq!(
        setup.replay(&check).await.outcome.as_str(),
        "insufficient_evidence"
    );
    // The scope Google did not grant is also named in the administrator receipt.
    let (_, _, receipt, _) = super::unattended::latest_run(&setup.pool, &setup.workspace).await;
    assert_eq!(
        receipt["missingScopes"],
        json!([
            GROUP_MEMBER_SCOPE,
            POLICY_SCOPE,
            ORGUNIT_SCOPE,
            CHROME_POLICY_SCOPE,
            CHROMEOS_DEVICES_SCOPE,
            MOBILE_DEVICES_SCOPE,
            CHROME_REPORTS_SCOPE,
        ])
    );
    setup.assert_no_secret_leaked();
}

/// A person of the roster an HR connector read; `left` is their end date when they left.
fn person(id: &str, email: &str, left: Option<chrono::NaiveDate>) -> Person {
    Person {
        id: id.to_owned(),
        status: if left.is_some() {
            Status::Leaver
        } else {
            Status::Active
        },
        source_status: if left.is_some() {
            "TERMINATED"
        } else {
            "ACTIVE"
        }
        .to_owned(),
        start_date: None,
        end_date: left,
        work_email: Some(email.to_owned()),
        manager_id: None,
        department: None,
        title: None,
        sources: Vec::new(),
        country: None,
        candidate_id: None,
        screening: None,
    }
}

/// The roster Rippling read for the workspace now: 5001 is employed, 5002 left 30 days ago and
/// can still sign in, 5003 left and is suspended, and a fourth person left with no account.
fn leavers_roster() -> Vec<Person> {
    let left = Some(chrono::Utc::now().date_naive() - chrono::Days::new(30));
    vec![
        person("w-5001", "admin-5001@northwind.example", None),
        person("w-5002", "Admin-5002@Northwind.example", left),
        person("w-5003", "admin-5003@northwind.example", left),
        person("w-gone", "gone@northwind.example", left),
    ]
}

fn leavers_directory() -> [(&'static str, User); 3] {
    [
        ("5001", user(true, "/Sales")),
        ("5002", user(true, "/Sales")),
        (
            "5003",
            User {
                suspended: true,
                ..user(true, "/Sales")
            },
        ),
    ]
}

impl Setup {
    /// Records `people` as the roster an HR connector read at `as_of` for `provider`.
    async fn record_roster_for(
        &self,
        provider: crate::connector_contract::Provider,
        as_of: chrono::DateTime<chrono::Utc>,
        people: Vec<Person>,
        complete: bool,
    ) {
        let mut connection = self.pool.acquire().await.unwrap();
        hr_roster::record(
            &mut connection,
            &self.workspace,
            provider,
            &Roster {
                as_of,
                complete,
                people,
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        )
        .await
        .unwrap();
    }

    /// Records `people` as the roster an HR connector read now.
    async fn record_roster(&self, people: Vec<Person>, complete: bool) {
        self.record_roster_for(
            crate::connector_contract::Provider::Rippling,
            chrono::Utc::now(),
            people,
            complete,
        )
        .await;
    }
}

fn label<'a>(record: &'a Value, key: &str) -> &'a str {
    record["observations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|fact| fact["key"] == key)
        .unwrap_or_else(|| panic!("no {key} in {record}"))["label"]
        .as_str()
        .unwrap()
}

/// The test's settings as its page reads them.
async fn page_settings(setup: &Setup, rule: &str) -> Vec<Value> {
    let (status, detail) = setup
        .client
        .send(
            "GET",
            &format!("/api/test-catalog/{rule}"),
            &setup.operator,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    detail["settings"].as_array().unwrap().clone()
}

/// The settings a record says its rule was judged with, by key.
fn recorded(record: &Value, key: &str) -> Value {
    record["settings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|setting| setting["key"] == key)
        .unwrap_or_else(|| panic!("{key} not recorded in {record}"))
        .clone()
}

async fn change(setup: &Setup, rule: &str, key: &str, body: Value) -> (StatusCode, Value) {
    setup
        .client
        .send(
            "PUT",
            &format!("/api/test-catalog/{rule}/settings/{key}"),
            &setup.operator,
            Some(body),
        )
        .await
}

/// The label of the observation of the person `id` who left.
fn leaver<'a>(record: &'a Value, id: &str) -> &'a str {
    record["observations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|fact| {
            fact["key"].as_str().is_some_and(|key| {
                key.strip_prefix("who-left-")
                    .and_then(|rest| rest.split_once('-'))
                    .is_some_and(|(_, person)| person == id)
            })
        })
        .unwrap_or_else(|| panic!("no {id} in {record}"))["label"]
        .as_str()
        .unwrap()
}

/// Whether `record` lists the person `id` who left.
fn lists(record: &Value, id: &str) -> bool {
    keys(record)
        .iter()
        .any(|key| key.starts_with("who-left-") && key.ends_with(&format!("-{id}")))
}

/// The leaver grace days set to `days` through the test's page.
fn grace_days(days: u16) -> TestSetting {
    (
        LEAVERS,
        "leaver_grace_days",
        json!({"state": "operator", "value": {"kind": "days", "days": days}}),
    )
}

/// The maximum HR roster age set to `days` through the test's page.
fn max_roster_age_days(days: u16) -> TestSetting {
    (
        LEAVERS,
        "max_roster_age_days",
        json!({"state": "operator", "value": {"kind": "days", "days": days}}),
    )
}

/// Whether the connector coverage view counts the leaver test as covering its requirements.
async fn leavers_cover(setup: &Setup) -> bool {
    let (status, view) = setup
        .client
        .send("GET", "/api/connector-coverage", &setup.operator, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    view["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|connector| connector["tests"].as_array().unwrap())
        .find(|test| test["ruleId"] == LEAVERS)
        .unwrap_or_else(|| panic!("{LEAVERS} is missing"))["covers"]
        == true
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_leaver_check_reads_the_hr_roster_and_unset_grace_days_decide_only_an_active_account() {
    let setup = setup(vec![max_roster_age_days(7)], &leavers_directory()).await;

    // No HR connector has recorded a roster: insufficient evidence, never a pass.
    let (status, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK);
    let (check, outcome, record) = setup.latest(LEAVERS).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert_eq!(record["coverage"]["reasons"], json!(["no_people_roster"]));
    assert_eq!(label(&record, "evidence-gap-roster"), "Evidence gap");
    assert_eq!(
        setup.replay(&check).await.outcome.as_str(),
        "insufficient_evidence"
    );

    // A missing list is a gap the workspace can close, so the test applies. While it can give no
    // answer it can be marked as not applicable; that is no pass.
    let applicability = format!("/api/test-catalog/{LEAVERS}/applicability");
    let decide = json!({"applies": false, "reason": "Nobody has left yet."});
    let (status, body) = setup
        .client
        .send("PUT", &applicability, &setup.operator, Some(decide.clone()))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "test_can_answer");
    sqlx::query(
        "UPDATE connector_check_records SET coverage_reasons = '{not_in_use}'
         WHERE (workspace_id, check_id) = ($1, $2)",
    )
    .bind(&setup.workspace)
    .bind(&check)
    .execute(&setup.pool)
    .await
    .unwrap();
    let (status, body) = setup
        .client
        .send("PUT", &applicability, &setup.operator, Some(decide.clone()))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["notApplicable"], true);
    assert!(!leavers_cover(&setup).await);

    // A list kept by hand counts only once a member confirmed it with a reason. The run then
    // answers, which ends the decision above and refuses another.
    sqlx::query(
        "INSERT INTO policy_directory_people (workspace_id, display_name, email, active, joined_on, left_on, left_at)
         VALUES ($1, 'Current Person', 'current@elsewhere.example', true, '2024-01-01', NULL, NULL),
                ($1, 'Left Person', 'left@elsewhere.example', false, '2024-01-01', '2025-01-01', now())",
    )
    .bind(&setup.workspace)
    .execute(&setup.pool)
    .await
    .unwrap();
    let by_hand = "/api/program/people-source/by-hand";
    let member = json!({"workspaceId": setup.workspace, "memberId": "owner"});
    let with_reason = |reason: &str| {
        let mut body = member.clone();
        body["reason"] = json!(reason);
        body
    };
    let (status, body) = setup
        .client
        .send("PUT", by_hand, &setup.operator, Some(with_reason(" ")))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) = setup
        .client
        .send(
            "PUT",
            by_hand,
            &setup.operator,
            Some(with_reason("Checked with payroll.")),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    setup.client.consent(&setup.operator).await;
    let (check, outcome, _) = setup.latest(LEAVERS).await;
    assert_eq!(outcome, "passed");
    let (status, basis) = setup
        .client
        .send(
            "GET",
            &format!("/api/checks/{check}/basis"),
            &setup.operator,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{basis}");
    assert_eq!(
        basis["peopleList"]["confirmation"]["reason"],
        "Checked with payroll."
    );
    assert_eq!(basis["applicability"]["notApplicable"], false);
    assert!(basis["applicability"]["decisions"][0]["answeredAt"].is_string());
    let (status, body) = setup
        .client
        .send("PUT", &applicability, &setup.operator, Some(decide))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    // A result that never names the list still shows it, by the source it saved.
    sqlx::query(
        "WITH unnamed AS (
             UPDATE observations SET detail = 'Checked', source = 'Checked'
             WHERE (workspace_id, check_id) = ($1, $2))
         UPDATE connector_check_records SET record = record || '{\"hrSource\": \"people_joins\"}'
         WHERE (workspace_id, check_id) = ($1, $2)",
    )
    .bind(&setup.workspace)
    .bind(&check)
    .execute(&setup.pool)
    .await
    .unwrap();
    let (_, basis) = setup
        .client
        .send(
            "GET",
            &format!("/api/checks/{check}/basis"),
            &setup.operator,
            None,
        )
        .await;
    assert!(basis["peopleList"].is_object(), "{basis}");

    // An HR system connected later is the source at once, also before it delivers its list.
    sqlx::query(
        "INSERT INTO connector_inventory (workspace_id, provider, resources, updated_by_member_id)
         VALUES ($1, 'bamboohr', '{company}', 'owner')",
    )
    .bind(&setup.workspace)
    .execute(&setup.pool)
    .await
    .unwrap();
    setup.client.consent(&setup.operator).await;
    let (_, _, record) = setup.latest(LEAVERS).await;
    assert_eq!(record["coverage"]["reasons"], json!(["no_people_roster"]));
    sqlx::query(
        "DELETE FROM connector_inventory WHERE workspace_id = $1 AND provider = 'bamboohr'",
    )
    .bind(&setup.workspace)
    .execute(&setup.pool)
    .await
    .unwrap();
    setup.client.consent(&setup.operator).await;
    assert_eq!(setup.latest(LEAVERS).await.1, "passed");

    // Withdrawn, the list is no roster again.
    let (status, body) = setup
        .client
        .send(
            "POST",
            &format!("{by_hand}/withdraw"),
            &setup.operator,
            Some(member.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    setup.client.consent(&setup.operator).await;
    let (_, _, record) = setup.latest(LEAVERS).await;
    assert_eq!(record["coverage"]["reasons"], json!(["no_people_roster"]));

    // Rippling records its roster. The grace days are not set, so the account 5002 that can
    // still sign in after its owner's end date is undecided and not judged: coverage is not
    // complete, the record names the gap and the setting it was judged with, and the test covers
    // nothing.
    setup.record_roster(leavers_roster(), true).await;
    setup.client.consent(&setup.operator).await;
    let (check, outcome, record) = setup.latest(LEAVERS).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert_eq!(record["coverage"]["state"], "partial");
    assert_eq!(label(&record, "evidence-gap-grace-days"), "Evidence gap");
    assert_eq!(
        recorded(&record, "leaver_grace_days")["state"],
        json!("unset")
    );
    assert_eq!(leaver(&record, "w-5002"), "Undecided");
    assert_eq!(leaver(&record, "w-5003"), "Account suspended");
    assert_eq!(leaver(&record, "w-gone"), "No account");
    assert!(!lists(&record, "w-5001"));
    assert_eq!(
        setup.replay(&check).await.outcome.as_str(),
        "insufficient_evidence"
    );
    assert!(!leavers_cover(&setup).await);

    // The grace days are set on the test's page: the next run judges 5002 and covers the test.
    let (_, key, value) = grace_days(60);
    let (status, body) = change(&setup, LEAVERS, key, value).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    setup.client.consent(&setup.operator).await;
    let (check, outcome, record) = setup.latest(LEAVERS).await;
    assert_eq!(outcome, "passed");
    assert_eq!(record["coverage"]["state"], "complete");
    assert_eq!(leaver(&record, "w-5002"), "Not due yet");
    assert_eq!(
        recorded(&record, "leaver_grace_days")["value"],
        json!({"kind": "days", "days": 60})
    );
    assert_eq!(setup.replay(&check).await.outcome.as_str(), "passed");
    assert!(leavers_cover(&setup).await);
    setup.assert_no_secret_leaked();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_person_who_left_with_an_active_account_after_the_grace_days_fails_until_a_roster_read_in_part()
 {
    let setup = setup(
        vec![grace_days(14), max_roster_age_days(7)],
        &leavers_directory(),
    )
    .await;
    setup.record_roster(leavers_roster(), true).await;
    let (status, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK);
    let (failed, outcome, record) = setup.latest(LEAVERS).await;
    assert_eq!(outcome, "failed");
    assert_eq!(leaver(&record, "w-5002"), "Account still active");
    assert_eq!(
        recorded(&record, "leaver_grace_days")["value"],
        json!({"kind": "days", "days": 14})
    );
    assert_eq!(setup.replay(&failed).await.outcome.as_str(), "failed");

    // A later roster read in part lists nobody: the next scheduled run decides nothing, and the
    // earlier failure stays recorded.
    setup.enable_schedule().await;
    setup.record_roster(Vec::new(), false).await;
    setup.run_scheduled().await;
    let (partial, outcome, record) = setup.latest(LEAVERS).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert_eq!(record["coverage"]["state"], "unknown");
    assert_ne!(partial, failed);
    assert_eq!(setup.replay(&failed).await.outcome.as_str(), "failed");
    assert_eq!(
        setup.replay(&partial).await.outcome.as_str(),
        "insufficient_evidence"
    );

    // Google itself as the source of people: its suspended account is a leaver nobody confirmed,
    // and a listing Google refuses leaves no people list, without the HR system standing in.
    const SOURCE: &str = "/api/program/people-source";
    let member = json!({"workspaceId": setup.workspace, "memberId": "owner"});
    let mut choice = member.clone();
    choice["provider"] = json!("google_workspace");
    let (status, chosen) = setup
        .client
        .send("PUT", SOURCE, &setup.operator, Some(choice))
        .await;
    assert_eq!(status, StatusCode::OK, "{chosen}");
    let suspended = setup
        .directory
        .lock()
        .unwrap()
        .users
        .values()
        .filter(|user| user.suspended || user.archived)
        .count();
    assert!(suspended > 0);
    assert_eq!(chosen["source"]["current"], true, "{chosen}");
    assert_eq!(chosen["source"]["toConfirm"], suspended, "{chosen}");
    setup.directory.lock().unwrap().list_refusal = Some(StatusCode::FORBIDDEN);
    let (status, refused) = setup
        .client
        .send(
            "POST",
            &format!("{SOURCE}/read"),
            &setup.operator,
            Some(member),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{refused}");
    assert_eq!(refused["source"]["failure"], "refused", "{refused}");
    assert_eq!(refused["source"]["current"], false, "{refused}");
    assert_eq!(refused["source"]["people"], chosen["source"]["people"]);

    // The test supports only what its reviewed mapping lists.
    assert_eq!(
        mapped_codes(&setup, LEAVERS).await,
        [
            ("aicpa-soc2-security", "CC6.2"),
            ("aicpa-soc2-security", "CC6.3"),
            ("cmmc", "AC.L1-b.1.i"),
            ("cmmc", "AC.L2-3.1.1"),
            ("cmmc", "PS.L2-3.9.2"),
            ("eu-dora", "RTS-1774-ART-20"),
            ("eu-dora", "RTS-1774-ART-21"),
            ("eu-dora", "RTS-1774-ART-33"),
            ("eu-nis2", "CIR-11.2.2"),
            ("eu-nis2", "CIR-11.5.4"),
            ("ftc-safeguards", "314.4(c)(1)(i)"),
            ("hipaa-security-rule", "164.308(a)(3)(ii)(C)"),
            ("iso-iec-27001", "A.5.18"),
            ("nist-csf", "PR.AA-01"),
            ("nist-csf", "PR.AA-05"),
            ("nist-sp-800-171", "03.01.01"),
            ("nist-sp-800-171", "03.09.02"),
            ("nist-sp-800-53", "AC-2(3)"),
            ("nist-sp-800-53", "PS-4"),
            ("nydfs-500", "500.7(a)(6)"),
            ("tr-big-rehberi", "3.1.12.8"),
            ("uk-cyber-essentials", "CE-4.3"),
        ]
        .map(|(framework, code)| (framework.to_owned(), code.to_owned()))
    );
    setup.assert_no_secret_leaked();
}

/// A roster another workspace recorded, even a newer one, never reaches this workspace's leaver
/// test: without a roster of its own it judges nobody, and with one it judges only its own
/// people.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_roster_of_another_workspace_never_decides_this_workspaces_leaver_test() {
    let setup = setup(
        vec![grace_days(14), max_roster_age_days(7)],
        &leavers_directory(),
    )
    .await;
    // This workspace's own roster, read a day ago: one person who left with no account.
    let left = Some(chrono::Utc::now().date_naive() - chrono::Days::new(30));
    let own = Roster {
        as_of: chrono::Utc::now() - chrono::TimeDelta::days(1),
        complete: true,
        people: vec![person("w-own", "own-leaver@northwind.example", left)],
        sources: Vec::new(),
        conflicts: Vec::new(),
    };
    // Another workspace records a newer roster in which 5002, active here, left.
    let other = access::random_token().unwrap()[..32].to_owned();
    sign_in(&setup.pool, &setup.app, &other, "owner", Role::Operator).await;
    let mut connection = setup.pool.acquire().await.unwrap();
    hr_roster::record(
        &mut connection,
        &other,
        crate::connector_contract::Provider::Rippling,
        &Roster {
            as_of: chrono::Utc::now(),
            complete: true,
            people: leavers_roster(),
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        hr_roster::latest(&mut connection, &setup.workspace)
            .await
            .unwrap(),
        hr_roster::Latest::None
    );
    setup.client.consent(&setup.operator).await;
    let (_, outcome, record) = setup.latest(LEAVERS).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert_eq!(label(&record, "evidence-gap-roster"), "Evidence gap");
    assert!(!lists(&record, "w-5002"));

    hr_roster::record(
        &mut connection,
        &setup.workspace,
        crate::connector_contract::Provider::Rippling,
        &own,
    )
    .await
    .unwrap();
    drop(connection);
    setup.client.consent(&setup.operator).await;
    let (_, outcome, record) = setup.latest(LEAVERS).await;
    assert_eq!(outcome, "passed");
    assert_eq!(leaver(&record, "w-own"), "No account");
    for id in ["w-5002", "w-5003", "w-gone"] {
        assert!(!lists(&record, id), "{id} of the other workspace is listed");
    }
    assert!(!record.to_string().contains("gone@northwind.example"));
    setup.assert_no_secret_leaked();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn stale_complete_hr_roster_and_unset_max_roster_age_read_insufficient_evidence() {
    let left = Some(chrono::Utc::now().date_naive() - chrono::Days::new(30));
    let passing_roster = vec![
        person("w-5001", "admin-5001@northwind.example", None),
        person("w-5003", "admin-5003@northwind.example", left),
        person("w-gone", "gone@northwind.example", left),
    ];
    let setup = setup(vec![grace_days(14)], &leavers_directory()).await;

    // 0 days is refused by the positive-days validator for max_roster_age_days.
    let (status, _) = change(
        &setup,
        LEAVERS,
        "max_roster_age_days",
        json!({"state": "operator", "value": {"kind": "days", "days": 0}}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 1. Fresh complete roster with max_roster_age_days unset -> insufficient_evidence
    //    (setting_not_set + blockingSettings) even though every leaver passes.
    let stale_as_of = chrono::Utc::now() - chrono::TimeDelta::days(10);
    setup
        .record_roster_for(
            crate::connector_contract::Provider::Rippling,
            stale_as_of,
            passing_roster.clone(),
            true,
        )
        .await;
    let (status, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK);
    let (unset_check, outcome, record) = setup.latest(LEAVERS).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert_eq!(record["coverage"]["state"], "partial");
    assert_eq!(record["coverage"]["reasons"], json!(["setting_not_set"]));
    assert_eq!(record["blockingSettings"], json!(["max_roster_age_days"]));
    assert_eq!(
        label(&record, "evidence-gap-max-roster-age"),
        "Evidence gap"
    );
    assert_eq!(
        recorded(&record, "max_roster_age_days")["state"],
        json!("unset")
    );
    assert_eq!(
        setup.replay(&unset_check).await.outcome.as_str(),
        "insufficient_evidence"
    );

    // 2. Configure max_roster_age_days = 7: the 10-day-old complete roster reads
    //    insufficient_evidence naming source, as_of, and age limit without judging leavers.
    let (_, key, value) = max_roster_age_days(7);
    let (status, body) = change(&setup, LEAVERS, key, value).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK);
    let (stale_check, outcome, record) = setup.latest(LEAVERS).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert_eq!(record["coverage"]["state"], "unknown");
    assert_eq!(record["coverage"]["reasons"], json!(["source_unavailable"]));
    let stale_gap = record["observations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|fact| fact["key"] == "evidence-gap-roster-age")
        .expect("evidence-gap-roster-age observation");
    let detail = stale_gap["detail"].as_str().unwrap();
    assert!(detail.contains("Rippling"), "{detail}");
    assert!(
        detail.contains(&stale_as_of.format("%-d %b %Y").to_string()),
        "{detail}"
    );
    assert!(detail.contains("7 days"), "{detail}");
    assert!(!lists(&record, "w-5003"));
    assert_eq!(
        setup.replay(&stale_check).await.outcome.as_str(),
        "insufficient_evidence"
    );

    // 3. Record a fresh complete roster -> passes and replays cleanly offline.
    setup.record_roster(passing_roster, true).await;
    let (status, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK);
    let (fresh_check, outcome, record) = setup.latest(LEAVERS).await;
    assert_eq!(outcome, "passed");
    assert_eq!(record["coverage"]["state"], "complete");
    assert_eq!(leaver(&record, "w-5003"), "Account suspended");
    assert_eq!(setup.replay(&fresh_check).await.outcome.as_str(), "passed");
    setup.assert_no_secret_leaked();
}

/// The test's page as `cookie` reads it.
async fn rule_page(setup: &Setup, cookie: &str, rule: &str) -> (StatusCode, Value) {
    setup
        .client
        .send("GET", &format!("/api/test-catalog/{rule}"), cookie, None)
        .await
}

/// Each recorded setting change of `workspace`, oldest first: the test, the setting, the state
/// before and after.
async fn setting_events(pool: &PgPool, workspace: &str) -> Vec<(String, String, Value, Value)> {
    sqlx::query_as::<
        _,
        (
            String,
            String,
            sqlx::types::Json<Value>,
            sqlx::types::Json<Value>,
        ),
    >(
        "SELECT test_rule_id, test_setting, test_setting_before, test_setting_after
         FROM access_events WHERE workspace_id = $1 AND kind = 'test_setting_changed' ORDER BY id",
    )
    .bind(workspace)
    .fetch_all(pool)
    .await
    .unwrap()
    .into_iter()
    .map(|(rule, key, before, after)| (rule, key, before.0, after.0))
    .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn settings_stay_in_their_workspace_and_an_unknown_test_or_setting_is_not_found() {
    let setup = setup(
        excluding(&["5005"]),
        &[
            ("5001", user(true, "/Sales")),
            ("5005", user(false, "/Service accounts")),
        ],
    )
    .await;
    let other = access::random_token().unwrap()[..32].to_owned();
    let foreign = sign_in(&setup.pool, &setup.app, &other, "owner", Role::Operator).await;

    // Reads: the other workspace sees its own list, unset.
    let (status, page) = rule_page(&setup, &foreign, ALL_USERS).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["settings"][0]["current"], json!({"state": "unset"}));
    assert_eq!(page["settings"][0]["setBy"], Value::Null);

    // Writes: its change leaves this workspace's value as it was.
    let (status, _) = setup
        .client
        .send(
            "PUT",
            &format!("/api/test-catalog/{ALL_USERS}/settings/excluded_accounts"),
            &foreign,
            Some(json!({"state": "none"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        page_settings(&setup, ALL_USERS).await[0]["current"]["value"]["names"],
        json!(["5005"])
    );

    // Activity: each workspace records its own changes only.
    let foreign_events = setting_events(&setup.pool, &other).await;
    assert_eq!(foreign_events.len(), 1);
    assert_eq!(foreign_events[0].3, json!({"state": "none"}));
    let own_events = setting_events(&setup.pool, &setup.workspace).await;
    let own: Vec<_> = own_events
        .iter()
        .filter(|(rule, _, _, _)| rule == ALL_USERS)
        .collect();
    assert_eq!(own.len(), 1);
    assert_eq!(own[0].3["value"]["names"], json!(["5005"]));
    let (status, activity) = setup
        .client
        .send("GET", "/api/workspace/activity", &foreign, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let listed: Vec<&Value> = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["kind"] == "test_setting_changed")
        .collect();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["testRuleId"], ALL_USERS);

    // Runs: this workspace judges with its own list, so the service account stays excluded.
    setup.client.consent(&setup.operator).await;
    let (_, outcome, record) = setup.latest(ALL_USERS).await;
    assert_eq!(outcome, "passed");
    assert_eq!(
        recorded(&record, "excluded_accounts")["value"]["names"],
        json!(["5005"])
    );

    // A test that is not in the catalogue, one without settings, and a setting the test does
    // not have are not found.
    for path in [
        "/api/test-catalog/no-such.rule/settings/excluded_accounts",
        "/api/test-catalog/google-workspace.selected-super-admin-2sv/settings/excluded_accounts",
        "/api/test-catalog/google-workspace.all-users-2sv/settings/break_glass_accounts",
    ] {
        let (status, _) = setup
            .client
            .send("PUT", path, &setup.operator, Some(json!({"state": "none"})))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
    setup.assert_no_secret_leaked();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn five_thousand_unenrolled_and_unenforced_accounts_export_and_replay_offline() {
    let owned: Vec<(String, User)> = (1..=5_000)
        .map(|n| (format!("1000000000000000{n:05}"), user(false, "/Sales")))
        .collect();
    let users: Vec<(&str, User)> = owned
        .iter()
        .map(|(id, account)| (id.as_str(), account.clone()))
        .collect();
    let setup = setup(excluding(&[]), &users).await;
    setup.directory.lock().unwrap().policies = vec![policy("root", Some(IN_FORCE))];
    let (status, body) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (enrollment_check, outcome, record) = setup.latest(ALL_USERS).await;
    assert_eq!(outcome, "failed");
    let (status, bytes, digest) = setup
        .export(&setup.operator, &setup.workspace, &enrollment_check)
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    assert!(
        bytes.len() <= open_compliance_google_workspace::portable::MAX_BYTES,
        "{} bytes",
        bytes.len()
    );
    let verified = crate::connector_contract::portable::verify_judged(
        bytes.as_slice(),
        &digest,
        crate::test_catalog::replayable_rules(),
        &crate::test_catalog::replay_judges(),
    )
    .unwrap();
    assert_eq!(verified.outcome.as_str(), "failed");
    let listed_users = keys(&record)
        .into_iter()
        .filter(|key| key.starts_with("user-"))
        .count();
    let enrollment_judged = record["judged"]["notEnrolled"].as_array().unwrap().len();
    let enrollment_omitted = record["judged"]["notEnrolledOmitted"].as_u64().unwrap() as usize;
    assert!(listed_users > 0 && listed_users < 5_000, "{listed_users}");
    assert_eq!(enrollment_judged, listed_users);
    assert_eq!(enrollment_omitted, 5_000 - listed_users);
    assert!(
        detail(&record, "accounts-not-listed").starts_with(&format!("{enrollment_omitted} ")),
        "{}",
        detail(&record, "accounts-not-listed")
    );

    let (enforcement_check, outcome, record) = setup.latest(ENFORCEMENT).await;
    assert_eq!(outcome, "failed");
    let (status, bytes, digest) = setup
        .export(&setup.operator, &setup.workspace, &enforcement_check)
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    assert!(
        bytes.len() <= open_compliance_google_workspace::portable::MAX_BYTES,
        "{} bytes",
        bytes.len()
    );
    let verified = crate::connector_contract::portable::verify_judged(
        bytes.as_slice(),
        &digest,
        crate::test_catalog::replayable_rules(),
        &crate::test_catalog::replay_judges(),
    )
    .unwrap();
    assert_eq!(verified.outcome.as_str(), "failed");
    let enforcement_judged = record["judged"]["accounts"]["notEnforced"]
        .as_array()
        .unwrap()
        .len();
    let enforcement_omitted = record["judged"]["accounts"]["notEnforcedOmitted"]
        .as_u64()
        .unwrap() as usize;
    assert!(
        enforcement_judged > 0 && enforcement_judged < 5_000,
        "{enforcement_judged}"
    );
    assert_eq!(enforcement_omitted, 5_000 - enforcement_judged);
    assert!(
        detail(&record, "accounts-not-listed").starts_with(&format!("{enforcement_omitted} "))
            && detail(&record, "accounts-not-listed").contains("judged account list")
            && !detail(&record, "accounts-not-listed").contains("not listed here"),
        "{}",
        detail(&record, "accounts-not-listed")
    );
    setup.assert_no_secret_leaked();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn multi_ou_and_policy_two_step_checks_export_and_replay_offline() {
    static UNITS: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    let units = UNITS.get_or_init(|| {
        (1..=215)
            .map(|n| -> &'static str {
                Box::leak(format!("/Org/Division-{n:03}/Team-{n:03}").into_boxed_str())
            })
            .collect()
    });
    let owned: Vec<(String, User)> = units
        .iter()
        .copied()
        .enumerate()
        .map(|(index, unit)| {
            (
                format!("1000000000000000{:05}", index + 1),
                user(false, unit),
            )
        })
        .collect();
    let users: Vec<(&str, User)> = owned
        .iter()
        .map(|(id, account)| (id.as_str(), account.clone()))
        .collect();
    let setup = setup(excluding(&[]), &users).await;
    setup.directory.lock().unwrap().policies = (1..=120)
        .map(|n| policy(&format!("division-{n:03}-team-{n:03}"), Some(IN_FORCE)))
        .collect();
    let (status, body) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    for rule in [ALL_USERS, ENFORCEMENT] {
        let (check_id, outcome, record) = setup.latest(rule).await;
        assert_eq!(outcome, "failed", "{rule}");
        let (status, bytes, digest) = setup
            .export(&setup.operator, &setup.workspace, &check_id)
            .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "{rule}: {}",
            String::from_utf8_lossy(&bytes)
        );
        assert!(
            bytes.len() <= open_compliance_google_workspace::portable::MAX_BYTES,
            "{rule}: {} bytes",
            bytes.len()
        );
        let verified = crate::connector_contract::portable::verify_judged(
            bytes.as_slice(),
            &digest,
            crate::test_catalog::replayable_rules(),
            &crate::test_catalog::replay_judges(),
        )
        .unwrap();
        assert_eq!(verified.outcome.as_str(), "failed", "{rule}");
        assert!(
            keys(&record).contains(&"units-not-listed"),
            "{rule}: {:?}",
            keys(&record)
        );
        if rule == ENFORCEMENT {
            assert!(
                keys(&record).contains(&"policies-not-listed"),
                "{:?}",
                keys(&record)
            );
            assert!(
                detail(&record, "accounts-not-listed").contains("judged account list")
                    && !detail(&record, "accounts-not-listed").contains("not listed here"),
                "{}",
                detail(&record, "accounts-not-listed")
            );
        }
    }
    setup.assert_no_secret_leaked();
}
