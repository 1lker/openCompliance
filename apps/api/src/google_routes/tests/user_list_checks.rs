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
    Directory, GROUP_MEMBER_SCOPE, POLICY_SCOPE, READ_SCOPE, ROLE_SCOPE, oauth::OAuth,
    users::Parameters,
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

/// A workspace with an operator signed in, a synthetic Google holding `users` and the operator's
/// `parameters`.
async fn setup(parameters: Parameters, users: &[(&str, User)]) -> Setup {
    let (logs, capture) = capture_logs();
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
    let config = Arc::new(
        Config::synthetic(
            workspace.clone(),
            "/run/secrets/google_client_secret",
            oauth,
            Directory::with_endpoint(Url::parse(&format!("{base}/")).unwrap())
                .unwrap()
                .with_backoff_unit(std::time::Duration::from_millis(1)),
            Some(TokenSeal::new(&EncryptionSecret::from_bytes(
                &[7; SHA256_OUTPUT_LEN],
            ))),
        )
        .with_parameters(parameters),
    );
    let app = crate::app(state.clone(), Path::new("unused")).layer(axum::Extension(config.clone()));
    let operator = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    Setup {
        logs,
        _capture: capture,
        pool,
        state,
        config,
        app: app.clone(),
        client: Client {
            app,
            seen: Seen::default(),
        },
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
        crate::connector_contract::portable::verify(
            bytes.as_slice(),
            &digest,
            crate::test_catalog::replayable_rules(),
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

fn excluding(ids: &[&str]) -> Parameters {
    Parameters::new(ids.iter().map(ToString::to_string).collect()).unwrap()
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
async fn every_active_user_is_judged_each_fixture_gives_its_outcome_and_the_record_replays() {
    let mut users = vec![
        ("5001", user(true, "/Sales")),
        ("5002", user(false, "/Sales")),
        (
            "5003",
            User {
                suspended: true,
                ..user(false, "/Sales")
            },
        ),
        (
            "5004",
            User {
                archived: true,
                ..user(false, "/Sales")
            },
        ),
        ("5005", user(false, "/Service accounts")),
    ];
    // Enough users for the listing to need more than one page.
    let filler: Vec<(String, User)> = (0..24)
        .map(|n| (format!("6{n:03}"), user(true, "/Engineering")))
        .collect();
    users.extend(filler.iter().map(|(id, user)| (id.as_str(), user.clone())));
    let setup = setup(excluding(&["5005"]), &users).await;
    let (status, run) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK, "{run}");
    assert!(
        setup
            .directory
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|request| request == "users:from-10"),
        "an empty page with a token is not the last page"
    );

    // One user is not enrolled: the check fails and names that user, and only the users that
    // decide the outcome.
    let (failed_id, outcome, record) = setup.latest(ALL_USERS).await;
    assert_eq!(outcome, "failed");
    assert_eq!(record["coverage"]["state"], "complete");
    assert_eq!(
        record["rule"]["version"],
        "google-workspace.all-users-2sv@1"
    );
    assert_eq!(record["target"]["id"], fake_google::CUSTOMER);
    let facts = keys(&record);
    assert!(facts.contains(&"user-5002"), "{facts:?}");
    assert!(facts.contains(&"excluded-5005"), "{facts:?}");
    for ignored in ["user-5001", "user-5003", "user-5004", "user-5005"] {
        assert!(!facts.contains(&ignored), "{ignored} in {facts:?}");
    }
    let summary = record["observations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|fact| fact["key"] == "summary")
        .unwrap();
    assert!(
        summary["detail"]
            .as_str()
            .unwrap()
            .contains("1 suspended, 1 archived and 1 excluded"),
        "{summary}"
    );
    assert_eq!(setup.replay(&failed_id).await.outcome.as_str(), "failed");

    // The user enrolls: the same tenant now passes, and the earlier failure stays recorded.
    setup
        .directory
        .lock()
        .unwrap()
        .users
        .insert("5002".into(), user(true, "/Sales"));
    let (status, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK);
    let (passed_id, outcome, _) = setup.latest(ALL_USERS).await;
    assert_eq!(outcome, "passed");
    assert_ne!(passed_id, failed_id);
    assert_eq!(setup.replay(&passed_id).await.outcome.as_str(), "passed");
    assert_eq!(setup.replay(&failed_id).await.outcome.as_str(), "failed");

    // The test supports only what its reviewed mapping lists, not every code of the starter
    // control that names it.
    assert_eq!(
        mapped_codes(&setup, ALL_USERS).await,
        [
            ("aicpa-soc2-security", "CC6.1"),
            ("au-essential-eight", "ISM-1679"),
            ("iso-iec-27001", "A.8.5"),
        ]
        .map(|(framework, code)| (framework.to_owned(), code.to_owned()))
    );

    // Neither a reviewer nor a tester nor a participant, and no other workspace, reads the file.
    let reviewer = sign_in(
        &setup.pool,
        &setup.app,
        &setup.workspace,
        "auditor",
        Role::Reviewer,
    )
    .await;
    let tester = sign_in(
        &setup.pool,
        &setup.app,
        &setup.workspace,
        "pentester",
        Role::Tester,
    )
    .await;
    let participant = sign_in(
        &setup.pool,
        &setup.app,
        &setup.workspace,
        "staff",
        Role::Participant,
    )
    .await;
    let other = access::random_token().unwrap()[..32].to_owned();
    let foreign = sign_in(&setup.pool, &setup.app, &other, "owner", Role::Operator).await;
    for (cookie, workspace, expected) in [
        (&reviewer, &setup.workspace, StatusCode::NOT_FOUND),
        (&tester, &setup.workspace, StatusCode::NOT_FOUND),
        (&participant, &setup.workspace, StatusCode::FORBIDDEN),
        (&foreign, &other, StatusCode::NOT_FOUND),
        (&foreign, &setup.workspace, StatusCode::NOT_FOUND),
    ] {
        let (status, _, _) = setup.export(cookie, workspace, &passed_id).await;
        assert_eq!(status, expected);
    }

    setup.assert_no_secret_leaked();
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_number_of_super_admins_below_inside_and_above_the_range_gives_the_stated_outcome() {
    // The account "1002" is the operator's break-glass account.
    let parameters = Parameters::default()
        .with_break_glass_accounts(vec!["1002".into()])
        .unwrap();
    let setup = setup(parameters, &[("5001", user(true, "/Sales"))]).await;
    let counted = |setup: &Setup| setup.directory.lock().unwrap().direct.len();
    assert_eq!(counted(&setup), 1);

    // One active super admin is below the minimum of two.
    let (status, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK);
    let (below, outcome, record) = setup.latest(SUPER_ADMIN_COUNT).await;
    assert_eq!(outcome, "failed");
    assert_eq!(record["coverage"]["state"], "complete");
    assert_eq!(setup.replay(&below).await.outcome.as_str(), "failed");

    // A break-glass account and a suspended super admin are not counted.
    {
        let mut google = setup.directory.lock().unwrap();
        google.add_admin("1002", User::default());
        google.add_admin(
            "1003",
            User {
                suspended: true,
                ..User::default()
            },
        );
    }
    setup.client.consent(&setup.operator).await;
    let (_, outcome, record) = setup.latest(SUPER_ADMIN_COUNT).await;
    assert_eq!(outcome, "failed");
    let facts = keys(&record);
    assert!(facts.contains(&"break-glass-1002"), "{facts:?}");
    assert!(facts.contains(&"super-admin-1001"), "{facts:?}");
    assert!(!facts.contains(&"super-admin-1003"), "{facts:?}");

    // Two counted super admins are inside the range.
    setup
        .directory
        .lock()
        .unwrap()
        .add_admin("1004", User::default());
    setup.client.consent(&setup.operator).await;
    let (inside, outcome, record) = setup.latest(SUPER_ADMIN_COUNT).await;
    assert_eq!(outcome, "passed");
    assert_eq!(setup.replay(&inside).await.outcome.as_str(), "passed");
    let summary = record["observations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|fact| fact["key"] == "summary")
        .unwrap();
    assert!(
        summary["detail"]
            .as_str()
            .unwrap()
            .starts_with("2 active super admin accounts are counted; the allowed range is 2 to 8."),
        "{summary}"
    );

    // Nine are above the maximum of eight.
    {
        let mut google = setup.directory.lock().unwrap();
        for id in 1005..=1011 {
            google.add_admin(&id.to_string(), User::default());
        }
    }
    setup.client.consent(&setup.operator).await;
    let (above, outcome, _) = setup.latest(SUPER_ADMIN_COUNT).await;
    assert_eq!(outcome, "failed");
    assert_eq!(setup.replay(&above).await.outcome.as_str(), "failed");

    // The test supports only what its reviewed mapping lists, not every code of the starter
    // control for privileged access.
    assert_eq!(
        mapped_codes(&setup, SUPER_ADMIN_COUNT).await,
        [("aicpa-soc2-security", "CC6.1"), ("iso-iec-27001", "A.8.2")]
            .map(|(framework, code)| (framework.to_owned(), code.to_owned()))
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
async fn enforcement_is_judged_per_unit_and_group_and_per_account_and_each_outcome_replays() {
    let setup = setup(
        excluding(&[]),
        &[
            ("5001", user(true, "/Sales")),
            ("5002", user(true, "/Engineering")),
        ],
    )
    .await;
    // The synthetic admin "1001" is in the root unit; every account here reports enforcement.
    {
        let mut google = setup.directory.lock().unwrap();
        google.policies = vec![
            policy("root", Some(IN_FORCE)),
            policy("sales", Some(IN_FORCE)),
            policy("engineering", Some(IN_FORCE)),
        ];
    }
    let (status, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        setup
            .directory
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|request| request == "policies:from-2"),
        "an empty page with a token is not the last page"
    );
    let (enforced, outcome, record) = setup.latest(ENFORCEMENT).await;
    assert_eq!(outcome, "passed");
    assert_eq!(record["coverage"]["state"], "complete");
    assert_eq!(
        record["rule"]["version"],
        "google-workspace.2sv-enforced-policy@1"
    );
    let facts = keys(&record);
    for target in ["orgUnits/root", "orgUnits/sales", "orgUnits/engineering"] {
        assert!(
            facts.contains(&format!("policy-unit-{target}").as_str()),
            "{facts:?}"
        );
    }
    assert_eq!(setup.replay(&enforced).await.outcome.as_str(), "passed");

    // A unit whose start time is in the future is not enforced yet.
    let (start, start_date) = later();
    setup.directory.lock().unwrap().policies = vec![
        policy("root", Some(IN_FORCE)),
        policy("sales", Some(&start)),
        policy("engineering", Some(IN_FORCE)),
    ];
    setup.client.consent(&setup.operator).await;
    let (scheduled, outcome, record) = setup.latest(ENFORCEMENT).await;
    assert_eq!(outcome, "failed");
    assert!(
        detail(&record, "policy-unit-orgUnits/sales").contains(&start_date),
        "{record}"
    );
    assert_eq!(setup.replay(&scheduled).await.outcome.as_str(), "failed");

    // A unit whose setting has no start time is not enforced.
    setup.directory.lock().unwrap().policies = vec![
        policy("root", Some(IN_FORCE)),
        policy("sales", None),
        policy("engineering", Some(IN_FORCE)),
    ];
    setup.client.consent(&setup.operator).await;
    let (_, outcome, record) = setup.latest(ENFORCEMENT).await;
    assert_eq!(outcome, "failed");
    assert!(
        !detail(&record, "policy-unit-orgUnits/sales").contains("in force"),
        "{record}"
    );

    // No policy at all is Google's default, not enforced.
    {
        let mut google = setup.directory.lock().unwrap();
        google.policies = Vec::new();
        for user in google.users.values_mut() {
            user.enforced = false;
        }
    }
    setup.client.consent(&setup.operator).await;
    let (none, outcome, record) = setup.latest(ENFORCEMENT).await;
    assert_eq!(outcome, "failed");
    assert_eq!(record["coverage"]["state"], "complete");
    assert_eq!(setup.replay(&none).await.outcome.as_str(), "failed");

    // An account in a unit that has no policy of its own reports no enforcement: named by unit.
    {
        let mut google = setup.directory.lock().unwrap();
        google.policies = vec![policy("root", Some(IN_FORCE))];
        for (id, user) in google.users.iter_mut() {
            user.enforced = id != "5002";
        }
    }
    setup.client.consent(&setup.operator).await;
    let (_, outcome, record) = setup.latest(ENFORCEMENT).await;
    assert_eq!(outcome, "failed");
    assert!(
        detail(&record, "unit-/Engineering").starts_with("1 of 1 active users in /Engineering"),
        "{record}"
    );

    // The test supports only what its reviewed mapping lists, not every code of the two starter
    // controls that name it.
    assert_eq!(
        mapped_codes(&setup, ENFORCEMENT).await,
        [
            ("aicpa-soc2-security", "CC6.1"),
            ("au-essential-eight", "ISM-1679"),
            ("eu-gdpr", "ART-32"),
            ("iso-iec-27001", "A.8.5"),
            ("tr-kvkk", "MADDE-12-1"),
        ]
        .map(|(framework, code)| (framework.to_owned(), code.to_owned()))
    );
    setup.assert_no_secret_leaked();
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
        json!([GROUP_MEMBER_SCOPE, POLICY_SCOPE])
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
    /// Records `people` as the roster an HR connector read now.
    async fn record_roster(&self, people: Vec<Person>, complete: bool) {
        let mut connection = self.pool.acquire().await.unwrap();
        hr_roster::record(
            &mut connection,
            &self.workspace,
            crate::connector_contract::Provider::Rippling,
            &Roster {
                as_of: chrono::Utc::now(),
                complete,
                people,
            },
        )
        .await
        .unwrap();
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_leaver_check_reads_the_hr_roster_and_unset_grace_days_decide_only_an_active_account() {
    let setup = setup(Parameters::default(), &leavers_directory()).await;

    // No HR connector has recorded a roster: insufficient evidence, never a pass.
    let (status, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK);
    let (check, outcome, record) = setup.latest(LEAVERS).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert_eq!(record["coverage"]["reasons"], json!(["source_unavailable"]));
    assert_eq!(label(&record, "evidence-gap-roster"), "Evidence gap");
    assert_eq!(
        setup.replay(&check).await.outcome.as_str(),
        "insufficient_evidence"
    );

    // Rippling records its roster. The grace days are not set, so the account 5002 that can
    // still sign in after its owner's end date is undecided; the others are judged.
    setup.record_roster(leavers_roster(), true).await;
    setup.client.consent(&setup.operator).await;
    let (check, outcome, record) = setup.latest(LEAVERS).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert_eq!(record["coverage"]["state"], "complete");
    assert_eq!(
        label(&record, "parameter-leaverGraceDays"),
        "Parameter not set"
    );
    assert_eq!(label(&record, "leaver-w-5002"), "Undecided");
    assert_eq!(label(&record, "leaver-w-5003"), "Account suspended");
    assert_eq!(label(&record, "leaver-w-gone"), "No account");
    assert!(!keys(&record).contains(&"leaver-w-5001"));
    assert_eq!(
        setup.replay(&check).await.outcome.as_str(),
        "insufficient_evidence"
    );

    // Once 5002 is suspended no grace days would change the verdict: it passes unset.
    setup.directory.lock().unwrap().users.insert(
        "5002".into(),
        User {
            suspended: true,
            ..user(true, "/Sales")
        },
    );
    setup.client.consent(&setup.operator).await;
    let (check, outcome, _) = setup.latest(LEAVERS).await;
    assert_eq!(outcome, "passed");
    assert_eq!(setup.replay(&check).await.outcome.as_str(), "passed");
    setup.assert_no_secret_leaked();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_person_who_left_with_an_active_account_after_the_grace_days_fails_until_a_roster_read_in_part()
 {
    let setup = setup(
        Parameters::default().with_leaver_grace_days(Some(14)),
        &leavers_directory(),
    )
    .await;
    setup.record_roster(leavers_roster(), true).await;
    let (status, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK);
    let (failed, outcome, record) = setup.latest(LEAVERS).await;
    assert_eq!(outcome, "failed");
    assert_eq!(label(&record, "leaver-w-5002"), "Account still active");
    assert_eq!(
        label(&record, "parameter-leaverGraceDays"),
        "Leaver grace days"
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

    // The test supports only what its reviewed mapping lists.
    assert_eq!(
        mapped_codes(&setup, LEAVERS).await,
        [
            ("aicpa-soc2-security", "CC6.2"),
            ("aicpa-soc2-security", "CC6.3"),
            ("iso-iec-27001", "A.5.18")
        ]
        .map(|(framework, code)| (framework.to_owned(), code.to_owned()))
    );
    setup.assert_no_secret_leaked();
}
