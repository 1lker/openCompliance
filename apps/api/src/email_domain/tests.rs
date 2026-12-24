use std::{collections::HashMap, path::Path, time::Duration};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use futures_util::future::BoxFuture;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

use super::{
    resolver::{Answer, DnsResolver, Dnssec, Read, Reason},
    rules::{Domain, Rule},
    run::{deadline, run_domain},
    schedule,
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    connector_contract::{CoverageState, Outcome},
};

const KEY_2048: &str = include_str!("tests/rsa2048.b64");

struct Recorded {
    answers: HashMap<String, Read>,
    dnssec: Dnssec,
}

impl Recorded {
    fn new(entries: &[(&str, &[&str])]) -> Self {
        Self {
            answers: entries
                .iter()
                .map(|(name, texts)| ((*name).to_owned(), Ok(Answer::texts(texts))))
                .collect(),
            dnssec: Dnssec::NotSigned,
        }
    }

    fn failing(mut self, name: &str, reason: Reason) -> Self {
        self.answers.insert(name.to_owned(), Err(reason));
        self
    }

    fn everything_failing(reason: Reason) -> Self {
        let mut recorded = Self::new(&[]);
        for name in [
            "example.com",
            "_dmarc.example.com",
            "google._domainkey.example.com",
            "_spf.google.com",
            "dmarc.example.net._report._dmarc.example.com",
        ] {
            recorded.answers.insert(name.to_owned(), Err(reason));
        }
        recorded
    }

    fn signed(mut self, dnssec: Dnssec) -> Self {
        self.dnssec = dnssec;
        self
    }
}

/// Recorded answers that a test changes between two runs.
struct Changing(Mutex<Arc<Recorded>>);

impl DnsResolver for Changing {
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Read> {
        let answers = self.0.lock().unwrap().clone();
        Box::pin(async move { answers.txt(name).await })
    }

    fn dnssec<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Dnssec> {
        let answers = self.0.lock().unwrap().clone();
        Box::pin(async move { answers.dnssec(name).await })
    }

    fn describe(&self) -> &str {
        "recorded answers"
    }
}

impl DnsResolver for Recorded {
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Read> {
        Box::pin(async move {
            self.answers
                .get(name)
                .cloned()
                .unwrap_or_else(|| Ok(Answer::none()))
        })
    }

    fn dnssec<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Dnssec> {
        Box::pin(async move { self.dnssec })
    }

    fn describe(&self) -> &str {
        "recorded answers"
    }
}

fn key(bits_key: &str) -> String {
    format!("v=DKIM1; k=rsa; p={}", bits_key.trim())
}

const SPF: &str = "v=spf1 include:_spf.google.com ~all";
const GOOGLE_SPF: &str = "v=spf1 ip4:35.190.247.0/24 ~all";
const DMARC: &str =
    "v=DMARC1; p=reject; rua=mailto:dmarc@example.com; ruf=mailto:dmarc@example.com";

fn sending() -> Domain {
    Domain {
        name: "example.com".to_owned(),
        sends_mail: true,
        selectors: vec!["google".to_owned()],
    }
}

fn parked() -> Domain {
    Domain {
        name: "example.com".to_owned(),
        sends_mail: false,
        selectors: Vec::new(),
    }
}

/// A resolver that holds a domain with every record in order.
fn complete() -> Vec<(&'static str, Vec<String>)> {
    vec![
        ("example.com", vec![SPF.to_owned()]),
        ("_spf.google.com", vec![GOOGLE_SPF.to_owned()]),
        ("_dmarc.example.com", vec![DMARC.to_owned()]),
        ("google._domainkey.example.com", vec![key(KEY_2048)]),
    ]
}

fn recorded_with(changes: &[(&str, Option<&str>)]) -> Recorded {
    let mut entries: HashMap<&str, Vec<String>> = complete().into_iter().collect();
    for (name, text) in changes {
        match text {
            Some(text) => entries.insert(name, vec![(*text).to_owned()]),
            None => entries.insert(name, Vec::new()),
        };
    }
    let mut recorded = Recorded::new(&[]);
    for (name, texts) in entries {
        recorded.answers.insert(
            name.to_owned(),
            Ok(Answer {
                texts,
                alias: None,
                nonexistent: false,
            }),
        );
    }
    recorded
}

async fn outcomes(
    domain: Domain,
    resolver: &Recorded,
) -> HashMap<&'static str, (Outcome, CoverageState)> {
    run_domain(resolver, domain, deadline())
        .await
        .results
        .iter()
        .map(|result| {
            (
                result.collection().rule.id,
                (result.outcome(), result.collection().coverage.state()),
            )
        })
        .collect()
}

async fn assert_outcome(domain: Domain, resolver: &Recorded, expected: &[(Rule, Outcome)]) {
    let found = outcomes(domain, resolver).await;
    for (rule, outcome) in expected {
        assert_eq!(
            found[rule.identity().id].0,
            *outcome,
            "{}",
            rule.identity().id
        );
    }
}

#[tokio::test]
async fn a_parked_domain_must_refuse_all_mail() {
    let good = Recorded::new(&[
        ("example.com", &["v=spf1 -all"]),
        ("_dmarc.example.com", &["v=DMARC1; p=reject"]),
    ]);
    let found = outcomes(parked(), &good).await;
    assert_eq!(found.len(), 1);
    assert_outcome(parked(), &good, &[(Rule::ParkedDomain, Outcome::Passed)]).await;
    let lists_senders = Recorded::new(&[
        ("example.com", &["v=spf1 include:_spf.google.com -all"]),
        ("_dmarc.example.com", &["v=DMARC1; p=reject"]),
    ]);
    assert_outcome(
        parked(),
        &lists_senders,
        &[(Rule::ParkedDomain, Outcome::Failed)],
    )
    .await;
    let weak = Recorded::new(&[
        ("example.com", &["v=spf1 -all"]),
        ("_dmarc.example.com", &["v=DMARC1; p=none"]),
    ]);
    assert_outcome(parked(), &weak, &[(Rule::ParkedDomain, Outcome::Failed)]).await;
    for unenforced in [
        "v=DMARC1; p=reject; t=y",
        "v=DMARC1; p=reject; pct=50",
        "v=DMARC1; p=reject; sp=rejct",
        "v=DMARC1; p=reject; np=rejct",
    ] {
        let resolver = Recorded::new(&[
            ("example.com", &["v=spf1 -all"]),
            ("_dmarc.example.com", &[unenforced]),
        ]);
        assert_outcome(
            parked(),
            &resolver,
            &[(Rule::ParkedDomain, Outcome::Failed)],
        )
        .await;
        let resolver = recorded_with(&[("_dmarc.example.com", Some(unenforced))]);
        assert_outcome(
            sending(),
            &resolver,
            &[
                (Rule::DmarcPolicy, Outcome::Failed),
                (Rule::DmarcSubdomainPolicy, Outcome::Failed),
            ],
        )
        .await;
    }
    // A term that is not valid SPF breaks the whole record, also after all.
    let broken = recorded_with(&[(
        "example.com",
        Some("v=spf1 include:_spf.google.com -all ipv4:192.0.2.1"),
    )]);
    assert_outcome(
        sending(),
        &broken,
        &[
            (Rule::SpfFailsUnapproved, Outcome::Failed),
            (Rule::SpfLookupLimit, Outcome::Failed),
        ],
    )
    .await;
    // Without sp, a weaker p applies to subdomains too.
    let inherited = recorded_with(&[("_dmarc.example.com", Some("v=DMARC1; p=none"))]);
    assert_outcome(
        sending(),
        &inherited,
        &[(Rule::DmarcSubdomainPolicy, Outcome::Failed)],
    )
    .await;
    // Reports may go to a sibling domain of the same organisation, and only there, unasked.
    for (address, outcome) in [
        ("reports.example.com", Outcome::Passed),
        ("reports.example.net", Outcome::Failed),
    ] {
        let policy = format!("v=DMARC1; p=reject; rua=mailto:dmarc@{address}");
        let mut resolver = recorded_with(&[("_dmarc.mail.example.com", Some(&policy))]);
        resolver.answers.insert(
            "mail.example.com".to_owned(),
            Ok(Answer {
                // Receivers ignore what follows all, and a name may end in a dot.
                texts: vec![
                    "v=spf1 IP6:2001:db8::/32 A/24//64 exists:%{i}._spf.%{d2} include:_spf.google.com. -ALL include:gone.example.com".to_owned(),
                ],
                alias: None,
                nonexistent: false,
            }),
        );
        let domain = Domain {
            name: "mail.example.com".to_owned(),
            ..sending()
        };
        assert_outcome(
            domain,
            &resolver,
            &[
                (Rule::DmarcReportAuthorised, outcome),
                (Rule::SpfLookupLimit, Outcome::Passed),
                (Rule::SpfFailsUnapproved, Outcome::Passed),
            ],
        )
        .await;
    }
    let timeout = Recorded::new(&[("_dmarc.example.com", &["v=DMARC1; p=reject"])])
        .failing("example.com", Reason::Timeout);
    assert_outcome(
        parked(),
        &timeout,
        &[(Rule::ParkedDomain, Outcome::InsufficientEvidence)],
    )
    .await;
}

// The routes and the schedule, against the database.

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const ORIGIN: &str = "http://127.0.0.1:3000";

struct Fixture {
    pool: sqlx::PgPool,
    router: Router,
    workspace: String,
    operator: String,
}

async fn fixture(resolver: Recorded) -> Fixture {
    fixture_with(Arc::new(resolver)).await
}

async fn fixture_with(resolver: Arc<dyn DnsResolver>) -> Fixture {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let router = crate::app(state, Path::new("unused")).layer(Extension(resolver.clone()));
    let operator = session(&pool, &router, &workspace, "priya", Role::Operator).await;
    Fixture {
        pool,
        router,
        workspace,
        operator,
    }
}

async fn session(
    pool: &sqlx::PgPool,
    router: &Router,
    workspace: &str,
    member: &str,
    role: Role,
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    let response = send(
        router,
        "",
        Method::POST,
        "/api/session",
        Some(json!({"code": code})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn send(
    router: &Router,
    cookie: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> axum::response::Response {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/json");
    router
        .clone()
        .oneshot(
            request
                .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn call(
    router: &Router,
    cookie: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let response = send(router, cookie, method, path, body).await;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn add(test: &Fixture, name: &str, selectors: &[&str]) -> (StatusCode, Value) {
    call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/email-domains",
        Some(json!({"name": name, "sendsMail": true, "selectors": selectors})),
    )
    .await
}

/// Waits, at most ten seconds, until a run has ended and its results are listed. The state is
/// read once more after that, so every part of it was read after the run recorded.
async fn finished(test: &Fixture) -> Value {
    let read = || {
        call(
            &test.router,
            &test.operator,
            Method::GET,
            "/api/email-domains",
            None,
        )
    };
    for _ in 0..1000 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let (_, state) = read().await;
        if state["running"] == json!(false) && state["lastRun"] != Value::Null {
            return read().await.1;
        }
    }
    panic!("the run did not end");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_dns_failure_is_recorded_as_insufficient_evidence_and_degrades_health() {
    let unreadable =
        || Recorded::everything_failing(Reason::Timeout).signed(Dnssec::NotDeterminable);
    let resolver = Arc::new(Changing(Mutex::new(Arc::new(unreadable()))));
    let test = fixture_with(resolver.clone()).await;
    add(&test, "example.com", &["google"]).await;
    call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/email-domains/run",
        None,
    )
    .await;
    let state = finished(&test).await;
    let domain = &state["domains"][0];
    for result in domain["results"].as_array().unwrap() {
        assert_eq!(
            result["outcome"], "insufficient_evidence",
            "{}",
            result["ruleId"]
        );
        assert_ne!(result["coverage"], "complete");
    }
    assert_eq!(domain["dnssec"], "not_determinable");
    assert_eq!(state["lastRun"]["complete"], false);
    let health = crate::connector_contract::health::current(
        &mut test.pool.acquire().await.unwrap(),
        &test.workspace,
        crate::connector_contract::Provider::EmailDomain,
    )
    .await
    .unwrap();
    assert_eq!(
        health,
        crate::connector_contract::health::HealthState::Degraded
    );

    // Vendor suggestions know the domain's senders from the last record that could be read, and
    // tell a domain that was never read from one without senders.
    let mut connection = test.pool.acquire().await.unwrap();
    let never_read = super::spf_targets(&mut connection, &test.workspace).await;
    assert_eq!(never_read.unwrap(), [("example.com".to_owned(), None)]);
    let published = Recorded::new(&[("example.com", &["v=spf1 include:sendgrid.net -all"])]);
    for answers in [published, unreadable()] {
        *resolver.0.lock().unwrap() = Arc::new(answers);
        call(
            &test.router,
            &test.operator,
            Method::POST,
            "/api/email-domains/run",
            None,
        )
        .await;
        finished(&test).await;
    }
    let newest: String = sqlx::query_scalar(
        "SELECT checks.status::text FROM connector_check_records record
         JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
         WHERE record.workspace_id = $1 AND record.rule_id = $2
         ORDER BY checks.checked_at DESC LIMIT 1",
    )
    .bind(&test.workspace)
    .bind(Rule::SpfPublished.identity().id)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(newest, "insufficient_evidence");
    let kept = super::spf_targets(&mut connection, &test.workspace).await;
    assert_eq!(
        kept.unwrap(),
        [(
            "example.com".to_owned(),
            Some(vec!["sendgrid.net".to_owned()])
        )]
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn only_operators_reach_the_routes_and_each_workspace_sees_only_its_domains() {
    let test = fixture(recorded_with(&[])).await;
    add(&test, "example.com", &["google"]).await;
    call(
        &test.router,
        &test.operator,
        Method::PUT,
        "/api/email-domains/schedule",
        Some(json!({"intervalHours": 12})),
    )
    .await;
    let routes = [
        (Method::GET, "/api/email-domains", None),
        (
            Method::POST,
            "/api/email-domains",
            Some(json!({"name": "other.example", "sendsMail": true, "selectors": []})),
        ),
        (
            Method::PUT,
            "/api/email-domains/schedule",
            Some(json!({"intervalHours": 12})),
        ),
        (Method::DELETE, "/api/email-domains/schedule", None),
        (Method::POST, "/api/email-domains/run", None),
        (Method::DELETE, "/api/email-domains/example.com", None),
    ];
    // The route guard refuses every role but the operator with its one answer for a wrong role.
    for (member, role) in [
        ("reviewer", Role::Reviewer),
        ("tester", Role::Tester),
        ("participant", Role::Participant),
    ] {
        let cookie = session(&test.pool, &test.router, &test.workspace, member, role).await;
        for (method, path, body) in routes.clone() {
            let (status, answer) = call(&test.router, &cookie, method, path, body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{member} {path}");
            assert_eq!(answer["error"], "role_not_allowed", "{member} {path}");
        }
    }
    let anonymous = call(&test.router, "", Method::GET, "/api/email-domains", None).await;
    assert_eq!(anonymous.0, StatusCode::UNAUTHORIZED);
    let foreign_workspace = access::random_token().unwrap();
    let foreign = session(
        &test.pool,
        &test.router,
        &foreign_workspace,
        "operator",
        Role::Operator,
    )
    .await;
    let (status, state) = call(
        &test.router,
        &foreign,
        Method::GET,
        "/api/email-domains",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(state["domains"], json!([]));
    assert_eq!(
        call(
            &test.router,
            &foreign,
            Method::DELETE,
            "/api/email-domains/example.com",
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(
            &test.router,
            &foreign,
            Method::POST,
            "/api/email-domains/run",
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    // Another workspace's operator turns off their own schedule only.
    let (status, theirs) = call(
        &test.router,
        &foreign,
        Method::DELETE,
        "/api/email-domains/schedule",
        None,
    )
    .await;
    assert_eq!(
        (status, theirs["schedule"].clone()),
        (StatusCode::OK, Value::Null)
    );
    let (_, mine) = call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/email-domains",
        None,
    )
    .await;
    assert_eq!(mine["domains"].as_array().unwrap().len(), 1);
    assert_eq!(
        mine["schedule"]["intervalHours"],
        json!(12),
        "the refused roles and another workspace left this workspace's schedule on"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn invalid_requests_are_refused_and_a_removed_domain_is_no_longer_listed() {
    let test = fixture(recorded_with(&[])).await;
    assert_eq!(
        call(
            &test.router,
            &test.operator,
            Method::POST,
            "/api/email-domains/run",
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    for name in ["example", "http://example.com", "exa mple.com", ""] {
        assert_eq!(
            add(&test, name, &[]).await.0,
            StatusCode::BAD_REQUEST,
            "{name}"
        );
    }
    assert_eq!(
        add(&test, "example.com", &["bad selector"]).await.0,
        StatusCode::BAD_REQUEST
    );
    let parked_with_selector = call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/email-domains",
        Some(json!({"name": "example.com", "sendsMail": false, "selectors": ["google"]})),
    )
    .await;
    assert_eq!(parked_with_selector.0, StatusCode::BAD_REQUEST);
    assert_eq!(
        add(&test, "example.com", &["Google", "google"]).await.1["domains"][0]["selectors"],
        json!(["google"])
    );
    for hours in [0, 169, -1] {
        let (status, _) = call(
            &test.router,
            &test.operator,
            Method::PUT,
            "/api/email-domains/schedule",
            Some(json!({"intervalHours": hours})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{hours}");
    }
    let (status, state) = call(
        &test.router,
        &test.operator,
        Method::PUT,
        "/api/email-domains/schedule",
        Some(json!({"intervalHours": 6})),
    )
    .await;
    assert_eq!(
        (status, state["schedule"]["intervalHours"].clone()),
        (StatusCode::OK, json!(6))
    );
    let (status, state) = call(
        &test.router,
        &test.operator,
        Method::DELETE,
        "/api/email-domains/example.com",
        None,
    )
    .await;
    assert_eq!(
        (status, state["domains"].clone()),
        (StatusCode::OK, json!([]))
    );
    assert_eq!(
        call(
            &test.router,
            &test.operator,
            Method::DELETE,
            "/api/email-domains/example.com",
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    let events: Vec<String> = sqlx::query_scalar(
        "SELECT kind FROM access_events WHERE workspace_id = $1 AND kind LIKE 'email_domain_%' ORDER BY id",
    )
    .bind(&test.workspace)
    .fetch_all(&test.pool)
    .await
    .unwrap();
    assert_eq!(
        events,
        [
            "email_domain_added",
            "email_domain_schedule_changed",
            "email_domain_removed"
        ]
    );
    let wrong_origin = Request::builder()
        .method(Method::POST)
        .uri("/api/email-domains")
        .header(header::ORIGIN, "http://evil.example")
        .header(header::COOKIE, &test.operator)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"name": "example.org", "sendsMail": true, "selectors": []}).to_string(),
        ))
        .unwrap();
    assert_eq!(
        test.router
            .clone()
            .oneshot(wrong_origin)
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
}

/// Holds every lookup until the test opens the gate, so a run is still reading while the test
/// acts.
struct Gated {
    inner: Recorded,
    open: tokio::sync::Semaphore,
    entered: tokio::sync::watch::Sender<bool>,
}

impl Gated {
    fn new(inner: Recorded) -> Self {
        let (entered, _rx) = tokio::sync::watch::channel(false);
        Self {
            inner,
            open: tokio::sync::Semaphore::new(0),
            entered,
        }
    }
}

impl DnsResolver for Gated {
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Read> {
        Box::pin(async move {
            self.entered.send_replace(true);
            let _permit = self.open.acquire().await.unwrap();
            self.inner.txt(name).await
        })
    }

    fn dnssec<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Dnssec> {
        self.inner.dnssec(name)
    }

    fn describe(&self) -> &str {
        "recorded answers"
    }
}

struct GatedFixture {
    pool: sqlx::PgPool,
    router: Router,
    gate: Arc<Gated>,
    workspace: String,
    operator: String,
}

async fn gated_fixture(inner: Recorded) -> GatedFixture {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let workspace = access::random_token().unwrap();
    let gate = Arc::new(Gated::new(inner));
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let dns: Arc<dyn DnsResolver> = gate.clone();
    let router = crate::app(state, Path::new("unused")).layer(Extension(dns));
    let operator = session(&pool, &router, &workspace, "priya", Role::Operator).await;
    let body = json!({"name": "example.com", "sendsMail": true, "selectors": ["google"]});
    let (status, _) = call(
        &router,
        &operator,
        Method::POST,
        "/api/email-domains",
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    GatedFixture {
        pool,
        router,
        gate,
        workspace,
        operator,
    }
}

impl GatedFixture {
    async fn run_now(&self) -> StatusCode {
        call(
            &self.router,
            &self.operator,
            Method::POST,
            "/api/email-domains/run",
            None,
        )
        .await
        .0
    }

    async fn count(&self, sql: &str) -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(&self.workspace)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// Opens the gate and waits, at most ten seconds, until `runs` runs are recorded; then
    /// waits as long again for any further run that should not record.
    async fn release_and_settle(&self, runs: i64) {
        self.gate
            .open
            .add_permits(tokio::sync::Semaphore::MAX_PERMITS);
        for _ in 0..1000 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            if self.count(RUNS).await >= runs {
                break;
            }
        }
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if self.count(RUNS).await > runs {
                break;
            }
        }
    }
}

const RUNS: &str = "SELECT count(*) FROM email_domain_runs WHERE workspace_id = $1";
const CHECK_RECORDS: &str = "SELECT count(*) FROM connector_check_records WHERE workspace_id = $1 AND target_id = 'example.com'";

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_run_that_outlives_its_lease_records_nothing_once_another_run_takes_it() {
    let test = gated_fixture(recorded_with(&[])).await;
    assert_eq!(test.run_now().await, StatusCode::ACCEPTED);
    assert_eq!(test.run_now().await, StatusCode::CONFLICT);
    // A run that died holds Run now off no longer than the shared lease.
    let within_lease: bool = sqlx::query_scalar(
        "SELECT lease_expires_at <= statement_timestamp() + make_interval(secs => $2)
         FROM email_domain_schedules WHERE workspace_id = $1",
    )
    .bind(&test.workspace)
    .bind(f64::from(
        crate::connector_contract::schedule::LEASE_SECONDS,
    ))
    .fetch_one(&test.pool)
    .await
    .unwrap();
    assert!(within_lease);
    // The first run is still reading when its lease ends.
    sqlx::query(
        "UPDATE email_domain_schedules SET lease_expires_at = statement_timestamp() - interval '1 second'
         WHERE workspace_id = $1",
    )
    .bind(&test.workspace)
    .execute(&test.pool)
    .await
    .unwrap();
    assert_eq!(test.run_now().await, StatusCode::ACCEPTED);
    test.release_and_settle(1).await;
    assert_eq!(test.count(RUNS).await, 1);
    let rules = super::rules::ALL
        .iter()
        .filter(|rule| rule.applies(&sending()))
        .count();
    assert_eq!(
        test.count(CHECK_RECORDS).await,
        i64::try_from(rules).unwrap()
    );
}

async fn schedule_fence(test: &GatedFixture) -> i64 {
    sqlx::query_scalar("SELECT claim_fence FROM email_domain_schedules WHERE workspace_id = $1")
        .bind(&test.workspace)
        .fetch_one(&test.pool)
        .await
        .unwrap()
}

const SCHEDULED_RUNS: &str =
    "SELECT count(*) FROM email_domain_runs WHERE workspace_id = $1 AND trigger = 'scheduled'";

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn the_scheduled_claim_waits_for_a_live_lease_and_takes_an_expired_one() {
    // Run now reads failing answers, which would degrade health if that run recorded.
    let test = gated_fixture(Recorded::everything_failing(Reason::Timeout)).await;
    assert_eq!(test.run_now().await, StatusCode::ACCEPTED);
    sqlx::query("UPDATE email_domain_schedules SET interval_hours = 24, next_due_at = statement_timestamp() - interval '1 second' WHERE workspace_id = $1")
        .bind(&test.workspace).execute(&test.pool).await.unwrap();
    let fence = schedule_fence(&test).await;
    let healthy = recorded_with(&[]);
    // Other workspaces' due schedules are in the same table: claim until none is left.
    for _ in 0..50 {
        if !schedule::run_once(&test.pool, &healthy).await.unwrap() {
            break;
        }
    }
    assert_eq!(schedule_fence(&test).await, fence);
    // A run that ended without recording is not read again a few minutes later.
    sqlx::query("UPDATE email_domain_schedules SET lease_expires_at = statement_timestamp() - interval '1 second' WHERE workspace_id = $1")
        .bind(&test.workspace).execute(&test.pool).await.unwrap();
    for _ in 0..50 {
        if !schedule::run_once(&test.pool, &healthy).await.unwrap() {
            break;
        }
    }
    assert_eq!(schedule_fence(&test).await, fence);
    assert_eq!(test.count(SCHEDULED_RUNS).await, 0);
    sqlx::query("UPDATE email_domain_schedules SET lease_expires_at = statement_timestamp() - interval '1 hour' WHERE workspace_id = $1")
        .bind(&test.workspace).execute(&test.pool).await.unwrap();
    for _ in 0..50 {
        if !schedule::run_once(&test.pool, &healthy).await.unwrap()
            || test.count(SCHEDULED_RUNS).await > 0
        {
            break;
        }
    }
    assert_eq!(schedule_fence(&test).await, fence + 1);
    assert_eq!(test.count(SCHEDULED_RUNS).await, 1);
    // The fenced-out Run now run ends and records nothing.
    test.release_and_settle(1).await;
    assert_eq!(test.count(RUNS).await, 1);
    let rules = super::rules::ALL
        .iter()
        .filter(|rule| rule.applies(&sending()))
        .count();
    assert_eq!(
        test.count(CHECK_RECORDS).await,
        i64::try_from(rules).unwrap()
    );
    let health = crate::connector_contract::health::current(
        &mut test.pool.acquire().await.unwrap(),
        &test.workspace,
        crate::connector_contract::Provider::EmailDomain,
    )
    .await
    .unwrap();
    assert_eq!(
        health,
        crate::connector_contract::health::HealthState::Verified
    );
}

/// Whether Connector coverage counts the email domain DMARC record test, and how many SOC 2
/// requirements it names.
async fn dmarc_test_coverage(test: &Fixture) -> (bool, usize) {
    let dmarc = dmarc_test(test).await;
    (
        dmarc["covers"] == json!(true),
        dmarc["requirements"].as_array().unwrap().len(),
    )
}

/// The email domain DMARC record test as Connector coverage lists it.
async fn dmarc_test(test: &Fixture) -> Value {
    email_test(test, Rule::DmarcPublished).await
}

/// An email domain test as Connector coverage lists it.
async fn email_test(test: &Fixture, rule: Rule) -> Value {
    let (status, view) = call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/connector-coverage",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    let connector = view["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|connector| connector["provider"] == "email_domain")
        .unwrap();
    let listed = connector["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["ruleId"] == rule.identity().id)
        .unwrap();
    listed.clone()
}

async fn activate_soc2(test: &Fixture) {
    activate(test, "aicpa-soc2-security/2017").await;
}

async fn activate(test: &Fixture, pack: &str) {
    let (status, body) = call(
        &test.router,
        &test.operator,
        Method::POST,
        &format!("/api/framework-packs/shipped/{pack}/activation"),
        Some(json!({
            "workspaceId": test.workspace, "memberId": "priya",
            "requestId": access::random_token().unwrap(), "active": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn connector_coverage_counts_an_email_domain_test_once_its_latest_run_read_its_whole_scope() {
    let test = fixture(recorded_with(&[])).await;
    activate_soc2(&test).await;
    let (covers, requirements) = dmarc_test_coverage(&test).await;
    assert!(!covers);
    assert!(requirements > 0);
    add(&test, "example.com", &["google"]).await;
    let (status, _) = call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/email-domains/run",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    finished(&test).await;
    assert_eq!(dmarc_test_coverage(&test).await, (true, requirements));

    // A run whose lookups failed read only part of its scope: the test does not count.
    let partial = fixture(Recorded::everything_failing(Reason::Timeout)).await;
    activate_soc2(&partial).await;
    add(&partial, "example.com", &["google"]).await;
    let (status, _) = call(
        &partial.router,
        &partial.operator,
        Method::POST,
        "/api/email-domains/run",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    finished(&partial).await;
    assert!(!dmarc_test_coverage(&partial).await.0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn updating_a_domain_validates_input_and_isolates_workspaces() {
    let test = fixture(Recorded::new(&[])).await;
    assert_eq!(
        add(&test, "example.com", &["google"]).await.0,
        StatusCode::OK
    );

    let long_selector = "a".repeat(250);
    for body in [
        json!({"sendsMail": false, "selectors": ["google"]}),
        json!({"sendsMail": true, "selectors": ["bad selector!"]}),
        json!({"sendsMail": true, "selectors": [long_selector]}),
    ] {
        let (status, reply) = call(
            &test.router,
            &test.operator,
            Method::PUT,
            "/api/email-domains/example.com",
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");
        assert_eq!(reply["error"], "invalid_domain");
    }

    // Stored domain remains unchanged after rejected updates.
    let (_, current) = call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/email-domains",
        None,
    )
    .await;
    assert_eq!(current["domains"][0]["sendsMail"], true);
    assert_eq!(current["domains"][0]["selectors"], json!(["google"]));

    // Non-operator role is refused with 403.
    let reviewer = session(
        &test.pool,
        &test.router,
        &test.workspace,
        "sam",
        Role::Reviewer,
    )
    .await;
    let (status, _) = call(
        &test.router,
        &reviewer,
        Method::PUT,
        "/api/email-domains/example.com",
        Some(json!({"sendsMail": false, "selectors": []})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Another workspace's domain answers byte-identically to a missing domain (404).
    let other_workspace = access::random_token().unwrap();
    let other_operator = session(
        &test.pool,
        &test.router,
        &other_workspace,
        "alex",
        Role::Operator,
    )
    .await;
    let body = Some(json!({"sendsMail": false, "selectors": []}));
    let missing_resp = send(
        &test.router,
        &other_operator,
        Method::PUT,
        "/api/email-domains/missing.example",
        body.clone(),
    )
    .await;
    let other_resp = send(
        &test.router,
        &other_operator,
        Method::PUT,
        "/api/email-domains/example.com",
        body,
    )
    .await;
    assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(other_resp.status(), StatusCode::NOT_FOUND);
    let missing_bytes = to_bytes(missing_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let other_bytes = to_bytes(other_resp.into_body(), 1024 * 1024).await.unwrap();
    assert_eq!(missing_bytes, other_bytes);
}
