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
    capabilities::Preset,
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
        "google-workspace.all-users-2sv@2"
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
            ("eu-dora", "RTS-1774-ART-21"),
            ("eu-dora", "RTS-1774-ART-33"),
            ("eu-gdpr", "ART-32"),
            ("eu-nis2", "ART-21(2)(j)"),
            ("eu-nis2", "CIR-11.7.1"),
            ("iso-iec-27001", "A.8.5"),
            ("tr-kvkk", "MADDE-12-1"),
            ("uk-cyber-essentials", "CE-4.4"),
            ("uk-gdpr", "ART-32"),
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
    let setup = setup(
        vec![(
            SUPER_ADMIN_COUNT,
            "break_glass_accounts",
            json!({"state": "operator", "value": {"kind": "names", "names": ["1002"]}}),
        )],
        &[("5001", user(true, "/Sales"))],
    )
    .await;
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
        [
            ("aicpa-soc2-security", "CC6.1"),
            ("eu-dora", "RTS-1774-ART-21"),
            ("eu-dora", "RTS-1774-ART-33"),
            ("eu-nis2", "CIR-11.3.2"),
            ("iso-iec-27001", "A.8.2"),
        ]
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
        "google-workspace.2sv-enforced-policy@2"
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
            ("eu-dora", "RTS-1774-ART-21"),
            ("eu-dora", "RTS-1774-ART-33"),
            ("eu-gdpr", "ART-32"),
            ("eu-nis2", "ART-21(2)(j)"),
            ("eu-nis2", "CIR-11.7.1"),
            ("iso-iec-27001", "A.8.5"),
            ("tr-kvkk", "MADDE-12-1"),
            ("uk-cyber-essentials", "CE-4.4"),
            ("uk-gdpr", "ART-32"),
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
    assert_eq!(record["coverage"]["reasons"], json!(["source_unavailable"]));
    assert_eq!(label(&record, "evidence-gap-roster"), "Evidence gap");
    assert_eq!(
        setup.replay(&check).await.outcome.as_str(),
        "insufficient_evidence"
    );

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

    // The test supports only what its reviewed mapping lists.
    assert_eq!(
        mapped_codes(&setup, LEAVERS).await,
        [
            ("aicpa-soc2-security", "CC6.2"),
            ("aicpa-soc2-security", "CC6.3"),
            ("eu-dora", "RTS-1774-ART-20"),
            ("eu-dora", "RTS-1774-ART-21"),
            ("eu-dora", "RTS-1774-ART-33"),
            ("eu-nis2", "CIR-11.2.2"),
            ("eu-nis2", "CIR-11.5.4"),
            ("iso-iec-27001", "A.5.18"),
            ("tr-big-rehberi", "3.1.12.8"),
            ("uk-cyber-essentials", "CE-4.3"),
        ]
        .map(|(framework, code)| (framework.to_owned(), code.to_owned()))
    );
    setup.assert_no_secret_leaked();
}

/// Google returns the aliases the listing asks for: a person whose work email is only an alias
/// of an account that can still sign in fails, and passes once the account is suspended.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_person_who_left_is_matched_to_an_account_through_its_alias() {
    let aliased = User {
        aliases: &["Dana@Northwind.example"],
        ..user(true, "/Sales")
    };
    let setup = setup(
        vec![grace_days(14), max_roster_age_days(7)],
        &[("5010", aliased.clone())],
    )
    .await;
    let left = Some(chrono::Utc::now().date_naive() - chrono::Days::new(30));
    setup
        .record_roster(vec![person("w-dana", "dana@northwind.example", left)], true)
        .await;
    setup.client.consent(&setup.operator).await;
    let (check, outcome, record) = setup.latest(LEAVERS).await;
    assert_eq!(outcome, "failed");
    assert_eq!(leaver(&record, "w-dana"), "Account still active");
    assert_eq!(setup.replay(&check).await.outcome.as_str(), "failed");

    setup.directory.lock().unwrap().users.insert(
        "5010".into(),
        User {
            suspended: true,
            ..aliased
        },
    );
    setup.client.consent(&setup.operator).await;
    let (_, outcome, record) = setup.latest(LEAVERS).await;
    assert_eq!(outcome, "passed");
    assert_eq!(leaver(&record, "w-dana"), "Account suspended");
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn two_active_hr_systems_bamboohr_and_deel_combine_for_google_workspace_leavers() {
    let left = Some(chrono::Utc::now().date_naive() - chrono::Days::new(30));
    let directory = [
        (
            "5001",
            User {
                suspended: true,
                ..user(true, "/Sales")
            },
        ),
        (
            "5002",
            User {
                suspended: true,
                ..user(true, "/Sales")
            },
        ),
        // Contractor who left Deel but is active in BambooHR: active overrides leaver.
        ("5003", user(true, "/Sales")),
    ];
    let setup = setup(vec![grace_days(14), max_roster_age_days(7)], &directory).await;

    let now = chrono::Utc::now();
    // BambooHR: 5001 left (suspended), 5003 active (overrides Deel leaver).
    setup
        .record_roster_for(
            crate::connector_contract::Provider::Bamboohr,
            now - chrono::TimeDelta::hours(1),
            vec![
                person("bhr-1", "admin-5001@northwind.example", left),
                person("bhr-conv", "admin-5003@northwind.example", None),
            ],
            true,
        )
        .await;
    // Deel: 5002 left (suspended), 5003 left (overridden by BambooHR active).
    setup
        .record_roster_for(
            crate::connector_contract::Provider::Deel,
            now - chrono::TimeDelta::hours(2),
            vec![
                person("deel-2", "admin-5002@northwind.example", left),
                person("deel-conv", "admin-5003@northwind.example", left),
            ],
            true,
        )
        .await;

    let (status, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK);
    let (passed_check, outcome, record) = setup.latest(LEAVERS).await;
    assert_eq!(outcome, "passed");
    assert_eq!(leaver(&record, "bamboohr:bhr-1"), "Account suspended");
    assert_eq!(leaver(&record, "deel:deel-2"), "Account suspended");
    assert!(!lists(&record, "bamboohr:bhr-conv"));
    assert!(!lists(&record, "deel:deel-conv"));
    let obs = record["observations"].as_array().unwrap();
    let roster_detail = obs.iter().find(|f| f["key"] == "roster").unwrap()["detail"]
        .as_str()
        .unwrap();
    assert!(
        roster_detail.contains("BambooHR and Deel"),
        "{roster_detail}"
    );
    let bhr_source = obs
        .iter()
        .find(|f| {
            f["key"]
                .as_str()
                .is_some_and(|k| k.ends_with("-bamboohr:bhr-1"))
        })
        .unwrap()["source"]
        .as_str()
        .unwrap();
    assert!(bhr_source.contains("BambooHR"), "{bhr_source}");
    let deel_source = obs
        .iter()
        .find(|f| {
            f["key"]
                .as_str()
                .is_some_and(|k| k.ends_with("-deel:deel-2"))
        })
        .unwrap()["source"]
        .as_str()
        .unwrap();
    assert!(deel_source.contains("Deel"), "{deel_source}");
    assert_eq!(setup.replay(&passed_check).await.outcome.as_str(), "passed");

    // Introduce a cross-source conflict (active in BambooHR vs not_started in Deel) ->
    // reported as hr-roster-conflict-0 and yields insufficient_evidence (never guessed).
    let conflict_bhr = person("bhr-conflict", "conflict@northwind.example", None);
    let mut conflict_deel = person("deel-conflict", "conflict@northwind.example", None);
    conflict_deel.status = Status::NotStarted;
    conflict_deel.source_status = "PENDING".to_owned();
    let later = chrono::Utc::now();
    setup
        .record_roster_for(
            crate::connector_contract::Provider::Bamboohr,
            later,
            vec![
                person("bhr-1", "admin-5001@northwind.example", left),
                person("bhr-conv", "admin-5003@northwind.example", None),
                conflict_bhr,
            ],
            true,
        )
        .await;
    setup
        .record_roster_for(
            crate::connector_contract::Provider::Deel,
            later,
            vec![
                person("deel-2", "admin-5002@northwind.example", left),
                person("deel-conv", "admin-5003@northwind.example", left),
                conflict_deel,
            ],
            true,
        )
        .await;

    let (status, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK);
    let (conflict_check, outcome, record) = setup.latest(LEAVERS).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert_eq!(
        label(&record, "hr-roster-conflict-0"),
        "Conflicting HR record"
    );
    assert_eq!(
        setup.replay(&conflict_check).await.outcome.as_str(),
        "insufficient_evidence"
    );
    setup.assert_no_secret_leaked();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn settings_set_on_the_test_page_judge_the_next_run_are_recorded_and_replay_with_the_recorded_values()
 {
    let setup = setup(
        Vec::new(),
        &[
            ("5001", user(true, "/Sales")),
            ("5005", user(false, "/Service accounts")),
        ],
    )
    .await;

    // Nothing set: the excluded accounts are unset and the range is the published default.
    let enrollment = page_settings(&setup, ALL_USERS).await;
    assert_eq!(enrollment.len(), 1);
    assert_eq!(enrollment[0]["key"], "excluded_accounts");
    assert_eq!(enrollment[0]["current"], json!({"state": "unset"}));
    assert_eq!(enrollment[0]["default"], Value::Null);
    let count = page_settings(&setup, SUPER_ADMIN_COUNT).await;
    let range = count
        .iter()
        .find(|setting| setting["key"] == "super_admin_range")
        .unwrap();
    assert_eq!(range["current"]["state"], "default");
    assert_eq!(
        range["current"]["value"],
        json!({"kind": "range", "min": 2, "max": 8})
    );
    assert_eq!(
        range["default"]["source"],
        "CISA SCuBA Google Workspace baseline"
    );
    assert_eq!(range["default"]["version"], "GWS.COMMONCONTROLS.6.2v1");

    // An account is not enrolled and the excluded accounts are unset: it could be one the
    // operator excludes, so the run waits for the setting and names it.
    setup.client.consent(&setup.operator).await;
    let (unset_check, outcome, record) = setup.latest(ALL_USERS).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert_eq!(record["coverage"]["state"], "partial");
    assert_eq!(record["coverage"]["reasons"], json!(["setting_not_set"]));
    assert!(keys(&record).contains(&"setting-missing"), "{record}");
    assert_eq!(recorded(&record, "excluded_accounts")["state"], "unset");
    assert_eq!(
        setup.replay(&unset_check).await.outcome.as_str(),
        "insufficient_evidence"
    );
    // One super admin is below the default minimum whatever the break-glass accounts are.
    let (_, outcome, record) = setup.latest(SUPER_ADMIN_COUNT).await;
    assert_eq!(outcome, "failed");
    assert_eq!(recorded(&record, "super_admin_range")["state"], "default");
    assert_eq!(recorded(&record, "break_glass_accounts")["state"], "unset");

    // The operator confirms that no account is excluded; Activity records before and after.
    let (status, body) = change(
        &setup,
        ALL_USERS,
        "excluded_accounts",
        json!({"state": "none"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["settings"][0]["current"], json!({"state": "none"}));
    assert!(
        body["settings"][0]["setBy"]["displayName"].is_string(),
        "{body}"
    );
    let (status, activity) = setup
        .client
        .send("GET", "/api/workspace/activity", &setup.operator, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let event = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["kind"] == "test_setting_changed")
        .unwrap()
        .clone();
    assert_eq!(event["testRuleId"], ALL_USERS);
    assert_eq!(event["testSetting"], "excluded_accounts");
    assert_eq!(event["testSettingLabel"], "Excluded accounts");
    assert_eq!(event["testSettingBefore"], json!({"state": "unset"}));
    assert_eq!(event["testSettingAfter"], json!({"state": "none"}));
    // The same value again changes nothing and records nothing.
    change(
        &setup,
        ALL_USERS,
        "excluded_accounts",
        json!({"state": "none"}),
    )
    .await;
    let recorded_changes: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'test_setting_changed'",
    )
    .bind(&setup.workspace)
    .fetch_one(&setup.pool)
    .await
    .unwrap();
    assert_eq!(recorded_changes, 1);

    // The change applies from the next run: the earlier record keeps its values and replays to
    // its own outcome, and the next run fails on the account that is not enrolled.
    let (_, outcome, record) = setup.latest(ALL_USERS).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert_eq!(recorded(&record, "excluded_accounts")["state"], "unset");
    setup.client.consent(&setup.operator).await;
    let (none_check, outcome, record) = setup.latest(ALL_USERS).await;
    assert_eq!(outcome, "failed");
    assert_eq!(recorded(&record, "excluded_accounts")["state"], "none");
    assert_eq!(setup.replay(&none_check).await.outcome.as_str(), "failed");
    assert_eq!(
        setup.replay(&unset_check).await.outcome.as_str(),
        "insufficient_evidence"
    );

    // Excluding the service account passes the next run, and its record says the operator set it.
    let (status, _) = change(
        &setup,
        ALL_USERS,
        "excluded_accounts",
        json!({"state": "operator", "value": {"kind": "names", "names": [" 5005 "]}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    setup.client.consent(&setup.operator).await;
    let (passed_check, outcome, record) = setup.latest(ALL_USERS).await;
    assert_eq!(outcome, "passed");
    assert_eq!(
        recorded(&record, "excluded_accounts"),
        json!({"key": "excluded_accounts", "label": "Excluded accounts", "state": "operator",
               "value": {"kind": "names", "names": ["5005"]}})
    );
    let verified = setup.replay(&passed_check).await;
    assert_eq!(verified.outcome.as_str(), "passed");
    assert_eq!(verified.settings.len(), 1);

    // A value that does not fit is refused and changes nothing; an unknown setting is not found.
    for (key, body) in [
        (
            "excluded_accounts",
            json!({"state": "operator", "value": {"kind": "names", "names": ["user one"]}}),
        ),
        (
            "excluded_accounts",
            json!({"state": "operator", "value": {"kind": "days", "days": 3}}),
        ),
    ] {
        let (status, _) = change(&setup, ALL_USERS, key, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    for (key, body) in [
        ("super_admin_range", json!({"state": "none"})),
        (
            "super_admin_range",
            json!({"state": "operator", "value": {"kind": "range", "min": 5, "max": 3}}),
        ),
    ] {
        let (status, _) = change(&setup, SUPER_ADMIN_COUNT, key, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let (status, _) = change(&setup, ALL_USERS, "max_days", json!({"state": "cleared"})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        page_settings(&setup, ALL_USERS).await[0]["current"]["value"]["names"],
        json!(["5005"])
    );

    // Clearing the range returns it to the published default.
    change(
        &setup,
        SUPER_ADMIN_COUNT,
        "super_admin_range",
        json!({"state": "operator", "value": {"kind": "range", "min": 1, "max": 3}}),
    )
    .await;
    let (status, body) = change(
        &setup,
        SUPER_ADMIN_COUNT,
        "super_admin_range",
        json!({"state": "cleared"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let range = body["settings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|setting| setting["key"] == "super_admin_range")
        .unwrap();
    assert_eq!(range["current"]["state"], "default");
    assert_eq!(range["setBy"], Value::Null);
    setup.assert_no_secret_leaked();
}

/// A member of the setup's workspace with `role` and `presets`, signed in.
async fn member(setup: &Setup, id: &str, role: Role, presets: &[Preset]) -> String {
    let code = crate::members::codes::issue_code(&setup.pool, &setup.workspace, id, role, None)
        .await
        .unwrap();
    if !presets.is_empty() {
        sqlx::query(
            "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(&setup.workspace)
        .bind(id)
        .bind(presets)
        .execute(&setup.pool)
        .await
        .unwrap();
    }
    let response = setup
        .app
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

/// Selects `check` in a released engagement assigned to the reviewer `reviewer`.
async fn share_with(setup: &Setup, reviewer: &str, check: &str) {
    const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let engagement = access::random_token().unwrap();
    for statement in [
        "INSERT INTO audit_engagements
             (workspace_id, id, title, period_from, period_until, reviewer_member_id,
              created_by_member_id, request_id, request_digest, released_at, released_by_member_id)
         VALUES ($1, $2, 'Northwind 2026 SOC 2 audit', '2026-01-01', '2027-01-01', $3,
                 'owner', $2, decode(repeat('a', 64), 'hex'), statement_timestamp(), 'owner')",
        "INSERT INTO audit_engagement_reviewers (workspace_id, engagement_id, member_id)
         VALUES ($1, $2, $3)",
    ] {
        sqlx::query(statement)
            .bind(&setup.workspace)
            .bind(&engagement)
            .bind(reviewer)
            .execute(&setup.pool)
            .await
            .unwrap();
    }
    sqlx::query(
        "INSERT INTO review_evidence_receipts (workspace_id, check_id, evidence_revision_digest, evidence)
         VALUES ($1, $2, $3, '{}') ON CONFLICT DO NOTHING",
    )
    .bind(&setup.workspace)
    .bind(check)
    .bind(DIGEST)
    .execute(&setup.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_checks
             (workspace_id, engagement_id, check_id, evidence_revision_digest, effective_on)
         VALUES ($1, $2, $3, $4, '2026-06-01')",
    )
    .bind(&setup.workspace)
    .bind(&engagement)
    .bind(check)
    .bind(DIGEST)
    .execute(&setup.pool)
    .await
    .unwrap();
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

fn names(ids: &[&str]) -> Value {
    json!({"state": "operator", "value": {"kind": "names", "names": ids}})
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn whoever_may_change_a_setting_reads_every_test_and_a_reviewer_reads_no_live_settings() {
    let setup = setup(excluding(&["5005"]), &[("5001", user(true, "/Sales"))]).await;
    setup.client.consent(&setup.operator).await;
    let (check, _, _) = setup.latest(ALL_USERS).await;

    // A member holding only the administrator preset opens the catalogue and the test's page,
    // and changes a setting there.
    let administrator = member(&setup, "admin", Role::Operator, &[Preset::Administrator]).await;
    let (status, catalog) = setup
        .client
        .send("GET", "/api/test-catalog", &administrator, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{catalog}");
    assert!(
        catalog["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["ruleId"] == ALL_USERS)
    );
    let (status, page) = rule_page(&setup, &administrator, ALL_USERS).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(
        page["settings"][0]["current"]["value"]["names"],
        json!(["5005"])
    );
    let (status, body) = setup
        .client
        .send(
            "PUT",
            &format!("/api/test-catalog/{ALL_USERS}/settings/excluded_accounts"),
            &administrator,
            Some(json!({"state": "none"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // A control owner reads the settings and who set them, and changes none.
    let owner = member(
        &setup,
        "control-owner",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let (status, page) = rule_page(&setup, &owner, ALL_USERS).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["settings"][0]["current"], json!({"state": "none"}));
    assert!(
        page["settings"][0]["setBy"]["displayName"].is_string(),
        "{page}"
    );
    let (status, _) = setup
        .client
        .send(
            "PUT",
            &format!("/api/test-catalog/{ALL_USERS}/settings/excluded_accounts"),
            &owner,
            Some(names(&["5001"])),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A reviewer reads the test through the result shared with them, whose record carries the
    // values it was judged with, and never the workspace's live settings.
    let reviewer = member(&setup, "auditor", Role::Reviewer, &[]).await;
    share_with(&setup, "auditor", &check).await;
    let (status, page) = rule_page(&setup, &reviewer, ALL_USERS).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["settings"], json!([]));
    setup.assert_no_secret_leaked();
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
async fn changes_made_at_once_record_each_exact_transition_and_one_event_for_the_same_value() {
    let setup = setup(Vec::new(), &[("5001", user(true, "/Sales"))]).await;
    let (first, second) = change_at_once(
        &setup,
        ALL_USERS,
        "excluded_accounts",
        names(&["5001"]),
        names(&["5002"]),
    )
    .await;
    assert_eq!(first.0, StatusCode::OK, "{}", first.1);
    assert_eq!(second.0, StatusCode::OK, "{}", second.1);
    let events = setting_events(&setup.pool, &setup.workspace).await;
    assert_eq!(events.len(), 2, "{events:?}");
    // The later change replaces the earlier one's value, not the state both started from.
    assert_eq!(events[0].2, json!({"state": "unset"}));
    assert_eq!(events[1].2, events[0].3);

    // The same first value sent twice at once is one change.
    let (first, second) = change_at_once(
        &setup,
        ENFORCEMENT,
        "excluded_accounts",
        names(&["5003"]),
        names(&["5003"]),
    )
    .await;
    assert_eq!((first.0, second.0), (StatusCode::OK, StatusCode::OK));
    let events = setting_events(&setup.pool, &setup.workspace).await;
    assert_eq!(events.len(), 3, "{events:?}");
    assert_eq!(events[2].2, json!({"state": "unset"}));
}

/// Sends `first` and `second` to the `key` setting of `rule` at once. An uncommitted value of
/// that setting makes both wait until each waits, so both start from the same stored state.
async fn change_at_once(
    setup: &Setup,
    rule: &str,
    key: &str,
    first: Value,
    second: Value,
) -> ((StatusCode, Value), (StatusCode, Value)) {
    let mut holder = setup.pool.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO test_settings (workspace_id, rule_id, parameter, value, set_by_member_id)
         VALUES ($1, $2, $3, '{\"kind\": \"names\", \"names\": []}', 'owner')",
    )
    .bind(&setup.workspace)
    .bind(rule)
    .bind(key)
    .execute(&mut *holder)
    .await
    .unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *holder)
        .await
        .unwrap();
    let release = async move {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: i64 = sqlx::query_scalar(
                    "WITH RECURSIVE waiting(pid) AS (
                         SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))
                         UNION
                         SELECT activity.pid FROM pg_stat_activity activity
                         JOIN waiting ON waiting.pid = ANY(pg_blocking_pids(activity.pid))
                     )
                     SELECT count(*) FROM waiting",
                )
                .bind(pid)
                .fetch_one(&setup.pool)
                .await
                .unwrap();
                if waiting >= 2 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("both changes should wait for the uncommitted value");
        holder.rollback().await.unwrap();
    };
    let path = format!("/api/test-catalog/{rule}/settings/{key}");
    let client = &setup.client;
    let (first, second, ()) = tokio::join!(
        client.send("PUT", &path, &setup.operator, Some(first)),
        client.send("PUT", &path, &setup.operator, Some(second)),
        release,
    );
    (first, second)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_setting_change_waits_for_a_membership_change_of_its_workspace_and_both_finish() {
    let setup = setup(Vec::new(), &[("5001", user(true, "/Sales"))]).await;
    // A membership change in progress holds the workspace row, as every membership change takes
    // it first, and locks the member's row next.
    let (pool, workspace) = (setup.pool.clone(), setup.workspace.clone());
    let mut membership = pool.begin().await.unwrap();
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *membership)
        .await
        .unwrap();
    access::lock_workspace(&mut membership, &workspace)
        .await
        .unwrap();
    let membership_change = async move {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let blocked: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                     WHERE wait_event_type = 'Lock' AND $1 = ANY(pg_blocking_pids(pid)))",
                )
                .bind(holder)
                .fetch_one(&pool)
                .await
                .unwrap();
                if blocked {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the setting change should wait for the workspace row");
        sqlx::query(
            "SELECT 1 FROM workspace_members
             WHERE workspace_id = $1 AND member_id = 'owner' FOR UPDATE",
        )
        .bind(&workspace)
        .execute(&mut *membership)
        .await
        .unwrap();
        membership.commit().await.unwrap();
    };
    let ((status, body), ()) = tokio::join!(
        change(&setup, ALL_USERS, "excluded_accounts", names(&["5001"])),
        membership_change,
    );
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(setting_events(&setup.pool, &setup.workspace).await.len(), 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn clearing_removes_a_stored_value_the_setting_no_longer_accepts_and_records_nothing() {
    let setup = setup(Vec::new(), &[("5001", user(true, "/Sales"))]).await;
    // A value stored before its parameter refused it: a name that cannot be a user ID.
    sqlx::query(
        "INSERT INTO test_settings (workspace_id, rule_id, parameter, value, set_by_member_id)
         VALUES ($1, $2, 'excluded_accounts', $3, 'owner')",
    )
    .bind(&setup.workspace)
    .bind(ALL_USERS)
    .bind(sqlx::types::Json(
        json!({"kind": "names", "names": ["user one"]}),
    ))
    .execute(&setup.pool)
    .await
    .unwrap();
    assert_eq!(
        page_settings(&setup, ALL_USERS).await[0]["current"],
        json!({"state": "unset"})
    );
    let (status, body) = change(
        &setup,
        ALL_USERS,
        "excluded_accounts",
        json!({"state": "cleared"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let stored: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM test_settings WHERE workspace_id = $1 AND rule_id = $2",
    )
    .bind(&setup.workspace)
    .bind(ALL_USERS)
    .fetch_one(&setup.pool)
    .await
    .unwrap();
    assert_eq!(stored, 0);
    assert!(
        setting_events(&setup.pool, &setup.workspace)
            .await
            .is_empty()
    );

    // Only a test setting event names a test or a setting.
    let event = |columns: &str, values: &str| {
        let statement = format!(
            "INSERT INTO access_events (workspace_id, member_id, kind{columns})
             VALUES ($1, 'owner', 'signed_in'{values})"
        );
        let (pool, workspace) = (setup.pool.clone(), setup.workspace.clone());
        async move {
            sqlx::query(sqlx::AssertSqlSafe(&statement[..]))
                .bind(&workspace)
                .execute(&pool)
                .await
        }
    };
    event("", "").await.unwrap();
    for (columns, values) in [
        (", test_rule_id", ", 'google-workspace.all-users-2sv'"),
        (", test_setting", ", 'excluded_accounts'"),
        (", test_setting_after", ", '{\"state\": \"none\"}'"),
    ] {
        assert!(event(columns, values).await.is_err(), "{columns}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_list_stored_in_another_form_reads_judges_and_records_in_the_form_a_change_stores() {
    let setup = setup(
        Vec::new(),
        &[
            ("5001", user(true, "/Sales")),
            ("5005", user(false, "/Service accounts")),
        ],
    )
    .await;
    // A list no change stores: untrimmed, unsorted and with a repeat.
    sqlx::query(
        "INSERT INTO test_settings (workspace_id, rule_id, parameter, value, set_by_member_id)
         VALUES ($1, $2, 'excluded_accounts', $3, 'owner')",
    )
    .bind(&setup.workspace)
    .bind(ALL_USERS)
    .bind(sqlx::types::Json(
        json!({"kind": "names", "names": ["9999", "\n5005 ", "9999"]}),
    ))
    .execute(&setup.pool)
    .await
    .unwrap();
    let stored = names(&["5005", "9999"]);
    assert_eq!(page_settings(&setup, ALL_USERS).await[0]["current"], stored);
    // The same list in the form a change stores it is the same value: nothing is recorded.
    let (status, body) = change(&setup, ALL_USERS, "excluded_accounts", stored.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        setting_events(&setup.pool, &setup.workspace)
            .await
            .is_empty()
    );

    // The run judges with that form and records it, so the record replays.
    setup.client.consent(&setup.operator).await;
    let (check, outcome, record) = setup.latest(ALL_USERS).await;
    assert_eq!(outcome, "passed");
    assert_eq!(
        recorded(&record, "excluded_accounts")["value"],
        stored["value"]
    );
    assert_eq!(setup.replay(&check).await.outcome.as_str(), "passed");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_longest_list_one_change_carries_is_saved_and_each_next_record_still_exports() {
    let setup = setup(
        Vec::new(),
        &[
            ("5001", user(true, "/Sales")),
            ("5005", user(false, "/Service accounts")),
        ],
    )
    .await;
    // As many user IDs as the body of one change holds, none of them in the user list.
    let mut ids: Vec<String> = Vec::new();
    for n in 0.. {
        let mut next = ids.clone();
        next.push(format!("u{n:04}"));
        let body = json!({"state": "operator", "value": {"kind": "names", "names": next}});
        if serde_json::to_vec(&body).unwrap().len()
            > open_compliance_connectors::test_settings::BODY_LIMIT
        {
            break;
        }
        ids = next;
    }
    let list = json!({"state": "operator", "value": {"kind": "names", "names": ids}});
    for (rule, key) in [
        (ALL_USERS, "excluded_accounts"),
        (SUPER_ADMIN_COUNT, "break_glass_accounts"),
        (ENFORCEMENT, "excluded_accounts"),
    ] {
        let (status, body) = change(&setup, rule, key, list.clone()).await;
        assert_eq!(status, StatusCode::OK, "{rule}: {body}");
    }
    // A name longer than a Directory user ID can be is refused.
    let (status, body) = change(
        &setup,
        ALL_USERS,
        "excluded_accounts",
        names(&[&"a".repeat(129)]),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_test_setting");

    setup.client.consent(&setup.operator).await;
    for (rule, key) in [
        (ALL_USERS, "excluded_accounts"),
        (SUPER_ADMIN_COUNT, "break_glass_accounts"),
        (ENFORCEMENT, "excluded_accounts"),
    ] {
        let (check, outcome, record) = setup.latest(rule).await;
        assert_eq!(
            recorded(&record, key)["value"]["names"]
                .as_array()
                .unwrap()
                .len(),
            ids.len()
        );
        assert_eq!(
            setup.replay(&check).await.outcome.as_str(),
            outcome,
            "{rule}"
        );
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
