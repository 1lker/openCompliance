use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{Duration, SecondsFormat, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use std::{num::NonZeroU64, path::Path};

use crate::{
    access::{self, Role},
    api_tokens::tests::{Answer, Credentials, app, database, revoke, secret, send, state, stored},
    capabilities::Preset,
    control_register::PAGE_SIZE,
    github_routes::tests::harness::{backend, waiting_for},
    github_store,
    github_transport::{Capture, Repository},
    test_catalog::tests::{pin_to_control, select_for_reviewer, sign_in},
};

const RULES: &str = "/api/custom-rules";
const TOKENS: &str = "/api/api-tokens";
const CATALOG: &str = "/api/test-catalog";
const CUSTOM_CATALOG: &str = "/api/test-catalog/custom-rules";
const STATUS: &str = "/api/v1/status";
const ACTIVITY: &str = "/api/workspace/activity";
const RULE_A: &str = "backups.restore-tested";
const RULE_B: &str = "endpoints.disk-encrypted";

fn results_path(rule: &str) -> String {
    format!("/api/v1/custom-rules/{rule}/results")
}

/// An operator who administers the workspace and manages its program.
async fn operator(pool: &PgPool, app: &Router, workspace: &str) -> String {
    let cookie = sign_in(pool, app, workspace, "operator", Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(workspace)
    .bind("operator")
    .bind(&[Preset::Administrator, Preset::ComplianceManager][..])
    .execute(pool)
    .await
    .unwrap();
    cookie
}

/// A definition of rule `id`, its request ID derived from the identifier.
fn definition_body(id: &str) -> Value {
    json!({
        "requestId": format!("define-{}", id.replace('.', "-")),
        "id": id,
        "title": format!("Rule {id}"),
        "description": "Restores the latest backup into a scratch environment.",
        "passesWhen": "The restore finished and the restored data matched.",
        "failsWhen": "The restore failed or the data did not match.",
        "cadenceHours": 24,
    })
}

async fn define(app: &Router, cookie: &str, id: &str, cadence_hours: i32) -> Answer {
    let mut body = definition_body(id);
    body["cadenceHours"] = json!(cadence_hours);
    send(
        app,
        Method::POST,
        RULES,
        Credentials::Session(cookie),
        Some(body),
    )
    .await
}

/// Defines rule `id` under the request ID given.
async fn define_with(app: &Router, cookie: &str, request_id: &str, id: &str) -> Answer {
    let mut body = definition_body(id);
    body["requestId"] = json!(request_id);
    send(
        app,
        Method::POST,
        RULES,
        Credentials::Session(cookie),
        Some(body),
    )
    .await
}

/// Creates a token with `scopes` and, for the push scope, `rules`; its ID and value.
async fn token(
    app: &Router,
    cookie: &str,
    name: &str,
    scopes: &[&str],
    rules: &[&str],
) -> (String, String) {
    let answer = create_token(app, cookie, name, scopes, rules).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    (
        answer.body["token"]["id"].as_str().unwrap().to_owned(),
        answer.body["value"].as_str().unwrap().to_owned(),
    )
}

async fn create_token(
    app: &Router,
    cookie: &str,
    name: &str,
    scopes: &[&str],
    rules: &[&str],
) -> Answer {
    let register = send(app, Method::GET, TOKENS, Credentials::Session(cookie), None).await;
    send(
        app,
        Method::POST,
        TOKENS,
        Credentials::Session(cookie),
        Some(json!({
            "requestId": format!("token-{}", name.to_lowercase().replace(' ', "-")),
            "name": name,
            "scopes": scopes,
            "customRules": rules,
            "expiresOn": register.body["expiry"]["defaultExpiresOn"],
        })),
    )
    .await
}

fn timestamp(at: chrono::DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// A result observed `hours_ago` hours before now, with the coverage given.
fn result(subject: &str, outcome: &str, coverage: Option<Value>, hours_ago: i64) -> Value {
    let mut body = json!({
        "subject": subject,
        "observedAt": timestamp(Utc::now() - Duration::hours(hours_ago)),
        "outcome": outcome,
        "observations": [{ "label": "Restore", "detail": "Restored 1,204 tables." }],
    });
    if let Some(coverage) = coverage {
        body["coverage"] = coverage;
    }
    body
}

fn complete() -> Option<Value> {
    Some(json!({ "state": "complete" }))
}

async fn push(app: &Router, value: &str, rule: &str, key: Option<&str>, body: &str) -> Answer {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(results_path(rule))
        .header(header::AUTHORIZATION, format!("Bearer {value}"))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(key) = key {
        request = request.header("Idempotency-Key", key);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    Answer {
        status,
        headers,
        body: serde_json::from_str(&text).unwrap_or(Value::Null),
        text,
    }
}

async fn push_value(app: &Router, value: &str, rule: &str, key: &str, body: &Value) -> Answer {
    push(app, value, rule, Some(key), &body.to_string()).await
}

async fn get(app: &Router, cookie: &str, path: &str) -> Answer {
    send(app, Method::GET, path, Credentials::Session(cookie), None).await
}

fn custom_entry<'a>(catalog: &'a Value, rule: &str) -> Option<&'a Value> {
    catalog["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["rule"]["id"] == rule)
}

async fn events(app: &Router, cookie: &str) -> Vec<Value> {
    let answer = get(app, cookie, ACTIVITY).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    answer.body["events"].as_array().unwrap().clone()
}

fn of_kind<'a>(events: &'a [Value], kind: &str) -> Vec<&'a Value> {
    events
        .iter()
        .filter(|event| event["kind"] == kind)
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_push_token_reports_only_for_its_rules_and_reads_no_status_or_evidence() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    for rule in [RULE_A, RULE_B] {
        let answer = define(&app, &cookie, rule, 24).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    }
    let (_, value) = token(&app, &cookie, "Backup script", &["push_results"], &[RULE_A]).await;
    // Another token reports for rule B: that grant is its own, not this token's.
    token(&app, &cookie, "Disk script", &["push_results"], &[RULE_B]).await;

    let pushed = push_value(
        &app,
        &value,
        RULE_A,
        "first",
        &result("db-1", "passed", complete(), 1),
    )
    .await;
    assert_eq!(pushed.status, StatusCode::CREATED, "{}", pushed.text);
    let check_id = pushed.body["resultId"].as_str().unwrap().to_owned();

    // Rule B, and a rule that does not exist, are refused alike, whatever the body says.
    let other = push_value(
        &app,
        &value,
        RULE_B,
        "second",
        &result("db-1", "passed", complete(), 1),
    )
    .await;
    assert_eq!(other.status, StatusCode::FORBIDDEN, "{}", other.text);
    assert_eq!(other.error(), "scope_not_granted");
    let missing = push(&app, &value, "no.such-rule", None, "not json").await;
    assert_eq!(missing.status, StatusCode::FORBIDDEN);
    assert_eq!(missing.text, other.text);

    // No read: status, the check, the rule's record, the catalog and documents.
    let status = send(&app, Method::GET, STATUS, Credentials::Token(&value), None).await;
    assert_eq!(status.status, StatusCode::FORBIDDEN, "{}", status.text);
    for path in [
        format!("/api/checks/{check_id}"),
        format!("{RULES}/{RULE_A}"),
        CATALOG.to_owned(),
        CUSTOM_CATALOG.to_owned(),
        RULES.to_owned(),
        "/api/documents".to_owned(),
    ] {
        let read = send(&app, Method::GET, &path, Credentials::Token(&value), None).await;
        assert_eq!(
            read.status,
            StatusCode::UNAUTHORIZED,
            "{path}: {}",
            read.text
        );
    }
    // A token without the push scope reports for no rule.
    let (_, reader) = token(&app, &cookie, "Dashboard", &["read_status"], &[]).await;
    let refused = push_value(
        &app,
        &reader,
        RULE_A,
        "third",
        &result("db-1", "passed", complete(), 1),
    )
    .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);

    let events = events(&app, &cookie).await;
    let pushes = of_kind(&events, "api_token_result_pushed");
    assert_eq!(pushes.len(), 1);
    assert_eq!(pushes[0]["apiTokenName"], "Backup script");
    assert_eq!(pushes[0]["customRuleTitle"], format!("Rule {RULE_A}"));
    let refusals = of_kind(&events, "api_token_refused");
    assert!(refusals.len() >= 3, "{refusals:?}");
    assert!(
        refusals
            .iter()
            .all(|event| event["apiTokenRefusal"] == "out_of_scope")
    );
    assert!(!stored(&pool, &workspace, secret(&value)).await);
    assert!(
        !serde_json::to_string(&events)
            .unwrap()
            .contains(secret(&value))
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_push_token_names_its_rules_and_only_rules_of_its_workspace() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    assert_eq!(
        define(&app, &cookie, RULE_A, 24).await.status,
        StatusCode::OK
    );
    let no_rules = create_token(&app, &cookie, "No rules", &["push_results"], &[]).await;
    assert_eq!(
        no_rules.status,
        StatusCode::BAD_REQUEST,
        "{}",
        no_rules.text
    );
    let rules_without_scope =
        create_token(&app, &cookie, "Reader", &["read_status"], &[RULE_A]).await;
    assert_eq!(rules_without_scope.status, StatusCode::BAD_REQUEST);
    let unknown = create_token(&app, &cookie, "Unknown", &["push_results"], &[RULE_B]).await;
    assert_eq!(
        unknown.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        unknown.text
    );

    // Another workspace's rule of the same identifier is not this workspace's.
    let other = access::random_token().unwrap();
    let other_cookie = operator(&pool, &app, &other).await;
    assert_eq!(
        define(&app, &other_cookie, RULE_B, 24).await.status,
        StatusCode::OK
    );
    let foreign = create_token(&app, &cookie, "Foreign", &["push_results"], &[RULE_B]).await;
    assert_eq!(foreign.status, StatusCode::UNPROCESSABLE_ENTITY);
    let (_, other_value) = token(
        &app,
        &other_cookie,
        "Other script",
        &["push_results"],
        &[RULE_B],
    )
    .await;
    let crossing = push_value(
        &app,
        &other_value,
        RULE_A,
        "cross",
        &result("db-1", "passed", complete(), 1),
    )
    .await;
    assert_eq!(crossing.status, StatusCode::FORBIDDEN);
    let pushed = push_value(
        &app,
        &other_value,
        RULE_B,
        "own",
        &result("db-1", "passed", complete(), 1),
    )
    .await;
    assert_eq!(pushed.status, StatusCode::CREATED, "{}", pushed.text);
    // The first workspace neither reads the other's rule nor sees its result.
    let record = get(&app, &cookie, &format!("{RULES}/{RULE_B}")).await;
    let none = get(&app, &cookie, &format!("{RULES}/no.such-rule")).await;
    assert_eq!(record.status, StatusCode::NOT_FOUND);
    assert_eq!(record.text, none.text);
    let catalog = get(&app, &cookie, CUSTOM_CATALOG).await;
    assert!(custom_entry(&catalog.body, RULE_B).is_none());
    let check = get(
        &app,
        &cookie,
        &format!("/api/checks/{}", pushed.body["resultId"].as_str().unwrap()),
    )
    .await;
    assert_eq!(check.status, StatusCode::NOT_FOUND);

    let register = get(&app, &other_cookie, TOKENS).await;
    assert_eq!(register.body["tokens"][0]["customRules"][0]["id"], RULE_B);

    let session = Credentials::Session(&cookie);
    let expiry = &register.body["expiry"]["defaultExpiresOn"];
    let created = send(
        &app,
        Method::POST,
        TOKENS,
        session,
        Some(json!({
            "serviceAccount":true,"name":"Collector","requestId":"collector",
            "scopes":["push_results","rotate_token"],"customRules":[RULE_A],"expiresOn":expiry,
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::OK);
    let account = created.body["token"]["serviceAccountId"].as_str().unwrap();
    let report = result("db-1", "passed", complete(), 1);
    let first = push_value(
        &app,
        created.body["value"].as_str().unwrap(),
        RULE_A,
        "retry-rotation",
        &report,
    )
    .await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.text);
    let rotated = send(
        &app,
        Method::POST,
        "/api/v1/service-account/tokens",
        Credentials::Token(created.body["value"].as_str().unwrap()),
        Some(json!({"expiresOn":expiry})),
    )
    .await;
    assert_eq!(rotated.status, StatusCode::OK);
    let next = rotated.body["value"].as_str().unwrap();
    let replay = push_value(&app, next, RULE_A, "retry-rotation", &report).await;
    assert_eq!(replay.status, StatusCode::OK, "{}", replay.text);
    assert_eq!(replay.body["resultId"], first.body["resultId"]);
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM custom_rule_results WHERE workspace_id=$1 AND idempotency_key='retry-rotation'")
        .bind(&workspace).fetch_one(&pool).await.unwrap();
    assert_eq!(count, 1);
    assert_eq!(
        push_value(&app, next, RULE_A, "granted", &report)
            .await
            .status,
        StatusCode::CREATED
    );
    assert_eq!(
        push_value(&app, next, RULE_B, "foreign", &report)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let removed = send(
        &app,
        Method::POST,
        &format!("/api/service-accounts/{account}/grants/revoke"),
        session,
        Some(json!({"kind":"rule","id":RULE_A})),
    )
    .await;
    assert_eq!(removed.status, StatusCode::OK);
    assert_eq!(removed.body["token"]["customRules"], json!([]));
    assert_eq!(
        push_value(&app, next, RULE_A, "removed", &report)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_revoked_or_expired_push_token_is_refused_with_401() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    assert_eq!(
        define(&app, &cookie, RULE_A, 24).await.status,
        StatusCode::OK
    );
    let (revoked_id, revoked) = token(&app, &cookie, "Revoked", &["push_results"], &[RULE_A]).await;
    let (expired_id, expired) = token(&app, &cookie, "Expired", &["push_results"], &[RULE_A]).await;
    assert_eq!(
        revoke(&app, &cookie, &revoked_id).await.status,
        StatusCode::OK
    );
    sqlx::query(
        "UPDATE api_tokens SET created_at = statement_timestamp() - interval '2 days',
                               expires_at = statement_timestamp() - interval '1 day'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(expired_id.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    for (value, error) in [
        (&revoked, "api_token_revoked"),
        (&expired, "api_token_expired"),
    ] {
        let answer = push_value(
            &app,
            value,
            RULE_A,
            "late",
            &result("db-1", "passed", complete(), 1),
        )
        .await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.text);
        assert_eq!(answer.error(), error);
    }
    let results: i64 =
        sqlx::query_scalar("SELECT count(*) FROM custom_rule_results WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(results, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_result_marked_incomplete_or_without_coverage_never_shows_as_passed() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    assert_eq!(
        define(&app, &cookie, RULE_A, 24).await.status,
        StatusCode::OK
    );
    let (_, value) = token(&app, &cookie, "Backup script", &["push_results"], &[RULE_A]).await;
    let incomplete =
        Some(json!({ "state": "incomplete", "reason": "Two shards could not be read." }));
    let cases = [
        ("complete-pass", "passed", complete(), "passed"),
        (
            "incomplete-pass",
            "passed",
            incomplete.clone(),
            "insufficient_evidence",
        ),
        ("unstated-pass", "passed", None, "insufficient_evidence"),
        ("incomplete-fail", "failed", incomplete, "failed"),
        ("unstated-fail", "failed", None, "insufficient_evidence"),
    ];
    let mut checks = Vec::new();
    for (subject, outcome, coverage, stored_as) in cases {
        let answer = push_value(
            &app,
            &value,
            RULE_A,
            subject,
            &result(subject, outcome, coverage, 1),
        )
        .await;
        assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text);
        assert_eq!(answer.body["outcome"], stored_as, "{subject}");
        assert_eq!(answer.body["reportedOutcome"], outcome, "{subject}");
        let check_id = answer.body["resultId"].as_str().unwrap().to_owned();
        let check = get(&app, &cookie, &format!("/api/checks/{check_id}")).await;
        assert_eq!(check.body["check"]["status"], stored_as, "{subject}");
        let source = &check.body["check"]["selfReported"];
        assert_eq!(source["ruleId"], RULE_A, "{subject}");
        assert_eq!(source["tokenName"], "Backup script", "{subject}");
        assert!(check.body["check"]["source"].is_null(), "{subject}");
        checks.push((subject, stored_as));
    }
    let missing = push_value(
        &app,
        &value,
        RULE_A,
        "reasonless",
        &result("x", "passed", Some(json!({ "state": "incomplete" })), 1),
    )
    .await;
    assert_eq!(missing.status, StatusCode::BAD_REQUEST);

    let catalog = get(&app, &cookie, CUSTOM_CATALOG).await;
    let entry = custom_entry(&catalog.body, RULE_A).unwrap();
    assert_eq!(
        entry["results"],
        json!({
            "subjects": 5, "passed": 1, "failed": 1, "insufficientEvidence": 3,
            "notApplicable": 0,
        })
    );
    let record = get(&app, &cookie, &format!("{RULES}/{RULE_A}")).await;
    assert_eq!(record.status, StatusCode::OK, "{}", record.text);
    assert_eq!(record.body["entry"]["results"], entry["results"]);
    for (subject, stored_as) in checks {
        let row = record.body["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["subject"] == subject)
            .unwrap();
        assert_eq!(row["result"], stored_as, "{subject}");
    }
    let (_, reader) = token(&app, &cookie, "Dashboard", &["read_status"], &[]).await;
    let status = send(&app, Method::GET, STATUS, Credentials::Token(&reader), None).await;
    assert_eq!(status.body["checks"]["passed"], 1, "{}", status.text);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_same_idempotency_key_sent_twice_creates_one_result() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    assert_eq!(
        define(&app, &cookie, RULE_A, 24).await.status,
        StatusCode::OK
    );
    let (_, value) = token(&app, &cookie, "Backup script", &["push_results"], &[RULE_A]).await;
    let body = result("db-1", "passed", complete(), 1);
    let first = push_value(&app, &value, RULE_A, "nightly-2026-12-06", &body).await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.text);
    // The same request, its members in another order.
    let reordered = format!(
        r#"{{"outcome":"passed","observations":{},"coverage":{{"state":"complete"}},"observedAt":{},"subject":"db-1"}}"#,
        body["observations"], body["observedAt"]
    );
    let again = push(&app, &value, RULE_A, Some("nightly-2026-12-06"), &reordered).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text);
    assert_eq!(again.body, first.body);

    let changed = push_value(
        &app,
        &value,
        RULE_A,
        "nightly-2026-12-06",
        &result("db-1", "failed", complete(), 1),
    )
    .await;
    assert_eq!(changed.status, StatusCode::CONFLICT);
    assert_eq!(changed.error(), "idempotency_key_reused");
    for key in [None, Some("Not Valid")] {
        let answer = push(&app, &value, RULE_A, key, &body.to_string()).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST);
        assert_eq!(answer.error(), "idempotency_key_required");
    }
    let counted: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM custom_rule_results WHERE workspace_id = $1),
                (SELECT count(*) FROM checks WHERE workspace_id = $1)",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(counted, (1, 1));
    assert_eq!(
        of_kind(&events(&app, &cookie).await, "api_token_result_pushed").len(),
        1
    );

    // Another token's key is its own.
    let (_, second) = token(&app, &cookie, "Second script", &["push_results"], &[RULE_A]).await;
    let other = push_value(&app, &second, RULE_A, "nightly-2026-12-06", &body).await;
    assert_eq!(other.status, StatusCode::CREATED);
    assert_ne!(other.body["resultId"], first.body["resultId"]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_rule_with_no_result_within_its_cadence_is_not_reported() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    for rule in [RULE_A, RULE_B] {
        assert_eq!(define(&app, &cookie, rule, 24).await.status, StatusCode::OK);
    }
    let state = |catalog: &Value, rule: &str| custom_entry(catalog, rule).unwrap()["state"].clone();
    let catalog = get(&app, &cookie, CUSTOM_CATALOG).await;
    assert_eq!(state(&catalog.body, RULE_A), "not_reported");
    assert_eq!(
        custom_entry(&catalog.body, RULE_A).unwrap()["latestReportedAt"],
        Value::Null
    );

    let (_, value) = token(
        &app,
        &cookie,
        "Script",
        &["push_results"],
        &[RULE_A, RULE_B],
    )
    .await;
    let recent = push_value(
        &app,
        &value,
        RULE_A,
        "recent",
        &result("db-1", "passed", complete(), 1),
    )
    .await;
    assert_eq!(recent.status, StatusCode::CREATED, "{}", recent.text);
    let old = push_value(
        &app,
        &value,
        RULE_B,
        "old",
        &result("laptop-7", "passed", complete(), 25),
    )
    .await;
    assert_eq!(old.status, StatusCode::CREATED, "{}", old.text);

    let catalog = get(&app, &cookie, CUSTOM_CATALOG).await;
    assert_eq!(state(&catalog.body, RULE_A), "reported");
    assert_eq!(state(&catalog.body, RULE_B), "not_reported");
    let record = get(&app, &cookie, &format!("{RULES}/{RULE_B}")).await;
    assert_eq!(record.body["entry"]["state"], "not_reported");
    assert_eq!(record.body["results"][0]["result"], "passed");

    // An observation time in the future counts as the time the result arrived.
    let future = push_value(
        &app,
        &value,
        RULE_B,
        "future",
        &json!({
            "subject": "laptop-8",
            "observedAt": timestamp(Utc::now() + Duration::days(400)),
            "outcome": "passed",
            "coverage": { "state": "complete" },
        }),
    )
    .await;
    assert_eq!(future.status, StatusCode::CREATED, "{}", future.text);
    let shown = get(&app, &cookie, &format!("{RULES}/{RULE_B}")).await;
    let checked_at = chrono::DateTime::parse_from_rfc3339(
        shown.body["results"][0]["checkedAt"].as_str().unwrap(),
    )
    .unwrap();
    assert!(
        checked_at <= Utc::now() + Duration::minutes(1),
        "{checked_at}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_reviewer_reads_only_selected_results_and_only_program_managers_define_rules() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    for rule in [RULE_A, RULE_B] {
        assert_eq!(define(&app, &cookie, rule, 24).await.status, StatusCode::OK);
    }
    let (_, value) = token(
        &app,
        &cookie,
        "Script",
        &["push_results"],
        &[RULE_A, RULE_B],
    )
    .await;
    let selected = push_value(
        &app,
        &value,
        RULE_A,
        "selected",
        &result("db-1", "passed", complete(), 1),
    )
    .await;
    let hidden = push_value(
        &app,
        &value,
        RULE_A,
        "hidden",
        &result("db-2", "failed", complete(), 1),
    )
    .await;
    assert_eq!(
        push_value(
            &app,
            &value,
            RULE_B,
            "b",
            &result("db-3", "passed", complete(), 1)
        )
        .await
        .status,
        StatusCode::CREATED
    );
    let selected_id = selected.body["resultId"].as_str().unwrap().to_owned();
    assert_eq!(hidden.status, StatusCode::CREATED);

    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let catalog = get(&app, &reviewer, CUSTOM_CATALOG).await;
    assert_eq!(catalog.status, StatusCode::OK, "{}", catalog.text);
    assert_eq!(catalog.body["rules"], json!([]));
    assert_eq!(catalog.body["total"], 0);
    assert_eq!(
        get(&app, &reviewer, &format!("{RULES}/{RULE_A}"))
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    select_for_reviewer(&pool, &workspace, "reviewer", &selected_id).await;
    let catalog = get(&app, &reviewer, CUSTOM_CATALOG).await;
    assert_eq!(catalog.body["total"], 1);
    let custom = catalog.body["rules"].as_array().unwrap();
    assert_eq!(custom.len(), 1);
    assert_eq!(custom[0]["rule"]["id"], RULE_A);
    // Only the selected result is counted: db-1 passed; db-2's failure is not the reviewer's.
    assert_eq!(custom[0]["results"]["subjects"], 1);
    assert_eq!(custom[0]["results"]["passed"], 1);
    assert_eq!(custom[0]["results"]["failed"], 0);
    let record = get(&app, &reviewer, &format!("{RULES}/{RULE_A}")).await;
    assert_eq!(record.status, StatusCode::OK, "{}", record.text);
    assert_eq!(record.body["results"].as_array().unwrap().len(), 1);
    assert_eq!(record.body["controls"], json!([]));
    // The evidence a review keeps, which a reviewer's engagement and the handoff carry, names the
    // result self-reported.
    let review = get(&app, &cookie, &format!("/api/checks/{selected_id}/review")).await;
    assert_eq!(review.status, StatusCode::OK, "{}", review.text);
    assert_eq!(review.body["evidence"]["selfReported"]["ruleId"], RULE_A);
    assert_eq!(
        review.body["evidence"]["selfReported"]["tokenName"],
        "Script"
    );
    assert_eq!(
        get(&app, &reviewer, &format!("{RULES}/{RULE_B}"))
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    // A pinned result shows on the rule's record for the operator.
    let control = pin_to_control(&pool, &workspace, &selected_id).await;
    let record = get(&app, &cookie, &format!("{RULES}/{RULE_A}")).await;
    assert_eq!(record.body["controls"][0]["controlId"], control);

    for (member, role) in [
        ("reviewer-2", Role::Reviewer),
        ("tester", Role::Tester),
        ("participant", Role::Participant),
    ] {
        let session = sign_in(&pool, &app, &workspace, member, role).await;
        let defined = define(&app, &session, "tests.by-another-role", 24).await;
        assert_eq!(
            defined.status,
            StatusCode::FORBIDDEN,
            "{member}: {}",
            defined.text
        );
        let pushed = send(
            &app,
            Method::POST,
            &results_path(RULE_A),
            Credentials::Session(&session),
            Some(result("db-1", "passed", complete(), 1)),
        )
        .await;
        assert_eq!(
            pushed.status,
            StatusCode::UNAUTHORIZED,
            "{member}: {}",
            pushed.text
        );
    }
    for (member, role) in [("tester", Role::Tester), ("participant", Role::Participant)] {
        let session = sign_in(&pool, &app, &workspace, &format!("{member}-2"), role).await;
        assert_eq!(
            get(&app, &session, &format!("{RULES}/{RULE_A}"))
                .await
                .status,
            StatusCode::FORBIDDEN
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_rule_needs_a_free_identifier_and_a_repeated_request_defines_it_once() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    let first = define(&app, &cookie, RULE_A, 24).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text);
    assert_eq!(first.body["rule"]["cadenceHours"], 24);
    let again = define(&app, &cookie, RULE_A, 24).await;
    assert_eq!(again.status, StatusCode::OK);
    assert_eq!(again.body["rule"], first.body["rule"]);
    let reused = define(&app, &cookie, RULE_A, 48).await;
    assert_eq!(reused.status, StatusCode::CONFLICT);
    assert_eq!(reused.error(), "request_id_reused");
    // Another request for an identifier that is already defined.
    let taken = define_with(&app, &cookie, "another-request", RULE_A).await;
    assert_eq!(taken.status, StatusCode::CONFLICT, "{}", taken.text);
    assert_eq!(taken.error(), "rule_id_taken");
    let shipped = define(&app, &cookie, "github.change-approval", 24).await;
    assert_eq!(shipped.status, StatusCode::CONFLICT);
    assert_eq!(shipped.error(), "rule_id_taken");
    for (id, cadence) in [("Backups", 24), ("backups..x", 24), (RULE_B, 0)] {
        let invalid = define(&app, &cookie, id, cadence).await;
        assert_eq!(invalid.status, StatusCode::BAD_REQUEST, "{id}");
    }
    let created = of_kind(&events(&app, &cookie).await, "custom_rule_created")
        .into_iter()
        .map(|event| event["customRuleTitle"].clone())
        .collect::<Vec<_>>();
    assert_eq!(created, vec![json!(format!("Rule {RULE_A}"))]);
    let list = get(&app, &cookie, RULES).await;
    assert_eq!(list.body["rules"].as_array().unwrap().len(), 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_rule_list_pages_by_identifier() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    let ids = (0..=PAGE_SIZE)
        .map(|n| format!("script.rule-{n:03}"))
        .collect::<Vec<_>>();
    for id in ids.iter().rev() {
        let created = define(&app, &cookie, id, 24).await;
        assert_eq!(created.status, StatusCode::OK, "{}", created.text);
    }
    let listed = |answer: &Answer| {
        answer.body["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|rule| rule["id"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let first = get(&app, &cookie, RULES).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text);
    assert_eq!(listed(&first), ids[..PAGE_SIZE]);
    assert_eq!(first.body["nextAfter"], ids[PAGE_SIZE - 1]);
    let next = get(
        &app,
        &cookie,
        &format!("{RULES}?after={}", ids[PAGE_SIZE - 1]),
    )
    .await;
    assert_eq!(next.status, StatusCode::OK, "{}", next.text);
    assert_eq!(listed(&next), ids[PAGE_SIZE..]);
    assert_eq!(next.body["nextAfter"], Value::Null);
    let invalid = get(&app, &cookie, &format!("{RULES}?after=%00")).await;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
}

/// An edit of rule `id` made from `version`, under the request ID given.
fn revision_body(request_id: &str, version: i64) -> Value {
    json!({
        "requestId": request_id,
        "version": version,
        "title": "Restore drill",
        "description": "Restores last night's backup into an empty database.",
        "passesWhen": "Every table restored and its row count matched.",
        "failsWhen": "A table failed to restore or its row count differed.",
        "cadenceHours": 48,
    })
}

async fn revise(app: &Router, cookie: &str, id: &str, body: Value) -> Answer {
    send(
        app,
        Method::POST,
        &format!("{RULES}/{id}/versions"),
        Credentials::Session(cookie),
        Some(body),
    )
    .await
}

async fn retire(app: &Router, cookie: &str, id: &str, request_id: &str) -> Answer {
    send(
        app,
        Method::POST,
        &format!("{RULES}/{id}/retire"),
        Credentials::Session(cookie),
        Some(json!({ "requestId": request_id })),
    )
    .await
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_edit_is_a_new_version_and_a_past_check_keeps_the_wording_it_was_reported_under() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    let defined = define(&app, &cookie, RULE_A, 24).await;
    assert_eq!(defined.status, StatusCode::OK, "{}", defined.text);
    assert_eq!(defined.body["rule"]["version"], 1);
    let (_, value) = token(&app, &cookie, "Backup script", &["push_results"], &[RULE_A]).await;
    let before = push_value(
        &app,
        &value,
        RULE_A,
        "before-edit",
        &result("orders-db", "passed", complete(), 2),
    )
    .await;
    assert_eq!(before.status, StatusCode::CREATED, "{}", before.text);
    let before = before.body["resultId"].as_str().unwrap().to_owned();

    let edited = revise(&app, &cookie, RULE_A, revision_body("edit-1", 1)).await;
    assert_eq!(edited.status, StatusCode::OK, "{}", edited.text);
    let rule = &edited.body["rule"];
    assert_eq!(rule["id"], RULE_A);
    assert_eq!(rule["version"], 2);
    assert_eq!(rule["title"], "Restore drill");
    assert_eq!(rule["cadenceHours"], 48);
    // The same request again returns the rule and records nothing more; another request under the
    // same request ID, an edit of a version that is no longer current and an edit that changes
    // nothing are refused.
    let again = revise(&app, &cookie, RULE_A, revision_body("edit-1", 1)).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text);
    assert_eq!(again.body["rule"], edited.body["rule"]);
    let mut other = revision_body("edit-1", 1);
    other["title"] = json!("Another title");
    let reused = revise(&app, &cookie, RULE_A, other).await;
    assert_eq!(reused.status, StatusCode::CONFLICT, "{}", reused.text);
    assert_eq!(reused.error(), "request_id_reused");
    let mut stale = revision_body("edit-2", 1);
    stale["title"] = json!("Another title");
    let stale = revise(&app, &cookie, RULE_A, stale).await;
    assert_eq!(stale.status, StatusCode::CONFLICT, "{}", stale.text);
    assert_eq!(stale.error(), "revision_changed");
    let unchanged = revise(&app, &cookie, RULE_A, revision_body("edit-3", 2)).await;
    assert_eq!(unchanged.status, StatusCode::CONFLICT, "{}", unchanged.text);
    assert_eq!(unchanged.error(), "custom_rule_unchanged");
    let mut invalid = revision_body("edit-4", 2);
    invalid["title"] = json!("  ");
    let invalid = revise(&app, &cookie, RULE_A, invalid).await;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST, "{}", invalid.text);

    let after = push_value(
        &app,
        &value,
        RULE_A,
        "after-edit",
        &result("orders-db", "passed", complete(), 1),
    )
    .await;
    assert_eq!(after.status, StatusCode::CREATED, "{}", after.text);
    let after = after.body["resultId"].as_str().unwrap().to_owned();

    // The check reported before the edit keeps the wording it was reported under; the new one has
    // the new wording.
    let old_check = get(&app, &cookie, &format!("/api/checks/{before}")).await;
    assert_eq!(old_check.status, StatusCode::OK, "{}", old_check.text);
    assert_eq!(old_check.body["check"]["title"], format!("Rule {RULE_A}"));
    assert_eq!(
        old_check.body["check"]["rule"],
        "The restore finished and the restored data matched."
    );
    assert_eq!(
        old_check.body["check"]["selfReported"]["ruleTitle"],
        format!("Rule {RULE_A}")
    );
    let new_check = get(&app, &cookie, &format!("/api/checks/{after}")).await;
    assert_eq!(new_check.status, StatusCode::OK, "{}", new_check.text);
    assert_eq!(new_check.body["check"]["title"], "Restore drill");
    assert_eq!(
        new_check.body["check"]["rule"],
        "Every table restored and its row count matched."
    );
    assert_eq!(
        new_check.body["check"]["selfReported"]["ruleTitle"],
        "Restore drill"
    );
    let summaries = get(&app, &cookie, "/api/check-summaries").await;
    assert_eq!(summaries.status, StatusCode::OK, "{}", summaries.text);
    assert_eq!(
        find_by(&summaries.body["checks"], "id", &before)["selfReported"]["ruleTitle"],
        format!("Rule {RULE_A}")
    );
    assert_eq!(
        find_by(&summaries.body["checks"], "id", &after)["selfReported"]["ruleTitle"],
        "Restore drill"
    );

    // The record shows the current definition.
    let record = get(&app, &cookie, &format!("{RULES}/{RULE_A}")).await;
    assert_eq!(record.status, StatusCode::OK, "{}", record.text);
    assert_eq!(record.body["entry"]["rule"]["title"], "Restore drill");
    assert_eq!(record.body["entry"]["rule"]["version"], 2);
    assert_eq!(record.body["results"].as_array().unwrap().len(), 2);
    let revised = of_kind(&events(&app, &cookie).await, "custom_rule_revised")
        .into_iter()
        .map(|event| event["customRuleId"].clone())
        .collect::<Vec<_>>();
    assert_eq!(revised, vec![json!(RULE_A)]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_retired_rule_takes_no_result_and_is_listed_only_under_archived() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    for rule in [RULE_A, RULE_B] {
        let answer = define(&app, &cookie, rule, 24).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    }
    let (_, value) = token(
        &app,
        &cookie,
        "Backup script",
        &["push_results"],
        &[RULE_A, RULE_B],
    )
    .await;
    let first = result("orders-db", "failed", complete(), 1);
    let pushed = push_value(&app, &value, RULE_A, "before-retire", &first).await;
    assert_eq!(pushed.status, StatusCode::CREATED, "{}", pushed.text);
    let check = pushed.body["resultId"].as_str().unwrap().to_owned();

    let retired = retire(&app, &cookie, RULE_A, "retire-1").await;
    assert_eq!(retired.status, StatusCode::OK, "{}", retired.text);
    assert!(retired.body["rule"]["retirement"]["retiredAt"].is_string());
    assert_eq!(
        retired.body["rule"]["retirement"]["retiredBy"]["id"],
        "operator"
    );
    let again = retire(&app, &cookie, RULE_A, "retire-1").await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text);
    assert_eq!(again.body["rule"], retired.body["rule"]);
    let other = retire(&app, &cookie, RULE_A, "retire-2").await;
    assert_eq!(other.status, StatusCode::CONFLICT, "{}", other.text);
    assert_eq!(other.error(), "custom_rule_retired");

    // No new result and no edit; the key it took before still returns its result.
    let refused = push_value(
        &app,
        &value,
        RULE_A,
        "after-retire",
        &result("orders-db", "passed", complete(), 0),
    )
    .await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.text);
    assert_eq!(refused.error(), "custom_rule_retired");
    let replayed = push_value(&app, &value, RULE_A, "before-retire", &first).await;
    assert_eq!(replayed.status, StatusCode::OK, "{}", replayed.text);
    assert_eq!(replayed.body["resultId"], check.as_str());
    let edit = revise(&app, &cookie, RULE_A, revision_body("edit-1", 1)).await;
    assert_eq!(edit.status, StatusCode::CONFLICT, "{}", edit.text);
    assert_eq!(edit.error(), "custom_rule_retired");
    let other_rule = push_value(
        &app,
        &value,
        RULE_B,
        "other-rule",
        &result("orders-db", "passed", complete(), 0),
    )
    .await;
    assert_eq!(
        other_rule.status,
        StatusCode::CREATED,
        "{}",
        other_rule.text
    );

    // Out of the default lists and the token form's choices, listed under archived.
    let ids = |rules: &Value, key: fn(&Value) -> &Value| {
        rules
            .as_array()
            .unwrap()
            .iter()
            .map(|rule| key(rule).as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let listed = get(&app, &cookie, RULES).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text);
    assert_eq!(ids(&listed.body["rules"], |rule| &rule["id"]), vec![RULE_B]);
    let catalog = get(&app, &cookie, CUSTOM_CATALOG).await;
    assert_eq!(catalog.status, StatusCode::OK, "{}", catalog.text);
    assert_eq!(
        ids(&catalog.body["rules"], |entry| &entry["rule"]["id"]),
        vec![RULE_B]
    );
    assert_eq!(catalog.body["total"], 1);
    let archived = get(&app, &cookie, &format!("{CUSTOM_CATALOG}?archived=true")).await;
    assert_eq!(archived.status, StatusCode::OK, "{}", archived.text);
    assert_eq!(
        ids(&archived.body["rules"], |entry| &entry["rule"]["id"]),
        vec![RULE_A]
    );
    assert_eq!(archived.body["total"], 1);
    assert_eq!(archived.body["rules"][0]["state"], "retired");
    let refused_token = create_token(
        &app,
        &cookie,
        "Retired script",
        &["push_results"],
        &[RULE_A],
    )
    .await;
    assert_eq!(
        refused_token.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        refused_token.text
    );
    assert_eq!(refused_token.error(), "unknown_custom_rule");

    // Its record says it is retired, and its past result stays.
    let record = get(&app, &cookie, &format!("{RULES}/{RULE_A}")).await;
    assert_eq!(record.status, StatusCode::OK, "{}", record.text);
    assert_eq!(record.body["entry"]["state"], "retired");
    assert!(record.body["entry"]["rule"]["retirement"].is_object());
    let results = record.body["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["checkId"], check.as_str());
    let past = get(&app, &cookie, &format!("/api/checks/{check}")).await;
    assert_eq!(past.status, StatusCode::OK, "{}", past.text);
    assert_eq!(past.body["check"]["status"], "failed");
    let events = events(&app, &cookie).await;
    let retirements = of_kind(&events, "custom_rule_retired");
    assert_eq!(retirements.len(), 1);
    assert_eq!(retirements[0]["customRuleId"], RULE_A);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn another_workspaces_rule_reads_exactly_like_no_rule_to_edit_or_retire() {
    let pool = database().await;
    let app = app(&pool, None);
    let owner_workspace = access::random_token().unwrap();
    let owner = operator(&pool, &app, &owner_workspace).await;
    let defined = define(&app, &owner, RULE_A, 24).await;
    assert_eq!(defined.status, StatusCode::OK, "{}", defined.text);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    // Its own rule this member edits and retires.
    let own = define(&app, &cookie, RULE_B, 24).await;
    assert_eq!(own.status, StatusCode::OK, "{}", own.text);
    let edited = revise(&app, &cookie, RULE_B, revision_body("edit-own", 1)).await;
    assert_eq!(edited.status, StatusCode::OK, "{}", edited.text);
    let retired = retire(&app, &cookie, RULE_B, "retire-own").await;
    assert_eq!(retired.status, StatusCode::OK, "{}", retired.text);

    let foreign = revise(&app, &cookie, RULE_A, revision_body("edit-foreign", 1)).await;
    let missing = revise(
        &app,
        &cookie,
        "no.such-rule",
        revision_body("edit-missing", 1),
    )
    .await;
    assert_eq!(foreign.status, StatusCode::NOT_FOUND, "{}", foreign.text);
    assert_eq!(foreign.text, missing.text);
    assert_eq!(foreign.status, missing.status);
    let foreign = retire(&app, &cookie, RULE_A, "retire-foreign").await;
    let missing = retire(&app, &cookie, "no.such-rule", "retire-missing").await;
    assert_eq!(foreign.status, StatusCode::NOT_FOUND, "{}", foreign.text);
    assert_eq!(foreign.text, missing.text);
    assert_eq!(foreign.status, missing.status);

    // The other workspace's rule is untouched.
    let record = get(&app, &owner, &format!("{RULES}/{RULE_A}")).await;
    assert_eq!(record.status, StatusCode::OK, "{}", record.text);
    assert_eq!(record.body["entry"]["rule"]["version"], 1);
    assert_eq!(record.body["entry"]["state"], "not_reported");
}

/// A check the GitHub connector recorded for a change merged at `merged_at`.
async fn connector_check(pool: &PgPool, workspace: &str, merged_at: &str) -> String {
    let mut tx = pool.begin().await.unwrap();
    let captured = github_store::store_capture(
        &mut tx,
        None,
        workspace,
        &Repository {
            owner: "fixture",
            name: "custom-rules",
        },
        NonZeroU64::new(1).unwrap(),
        Capture {
            repository_id: NonZeroU64::new(800),
            snapshot: serde_json::from_value(json!({
                "authorId": 1, "mergedAt": merged_at,
                "headSha": "abcdabcdabcdabcdabcdabcdabcdabcdabcdabcd",
                "reviewsComplete": true, "dismissalHistoryComplete": true,
                "reviews": [], "dismissals": []
            }))
            .unwrap(),
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    captured.check_id
}

/// The check's current evidence revision, which a pin and an engagement name.
async fn revision(app: &Router, cookie: &str, check_id: &str) -> String {
    let review = get(app, cookie, &format!("/api/checks/{check_id}/review")).await;
    assert_eq!(review.status, StatusCode::OK, "{}", review.text);
    review.body["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn find_by<'a>(list: &'a Value, key: &str, id: &str) -> &'a Value {
    list.as_array()
        .unwrap()
        .iter()
        .find(|item| item[key] == id)
        .unwrap_or_else(|| panic!("{id} is missing from {list}"))
}

/// The item names the rule and the token that pushed the result, and the coverage stated.
fn assert_self_reported(item: &Value) {
    let source = &item["selfReported"];
    assert_eq!(source["ruleId"], RULE_A, "{item}");
    assert_eq!(source["ruleTitle"], format!("Rule {RULE_A}"), "{item}");
    assert_eq!(source["tokenName"], "Backup script", "{item}");
    assert_eq!(source["coverage"], "complete", "{item}");
    assert_eq!(source["coverageReason"], Value::Null, "{item}");
}

fn assert_not_self_reported(item: &Value) {
    assert!(item.get("selfReported").is_none(), "{item}");
}

/// A workspace with a result pushed for rule A and a GitHub check, both inside January 2026.
struct Pushed {
    pool: PgPool,
    app: Router,
    workspace: String,
    cookie: String,
    reviewer: String,
    pushed: String,
    connector: String,
}

async fn pushed_and_connector_checks() -> Pushed {
    let pool = database().await;
    let app = crate::handoff_package::signed_app(state(&pool, false), Path::new("unused"));
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    let reviewer = sign_in(&pool, &app, &workspace, "auditor", Role::Reviewer).await;
    assert_eq!(
        define(&app, &cookie, RULE_A, 24).await.status,
        StatusCode::OK
    );
    let (_, value) = token(&app, &cookie, "Backup script", &["push_results"], &[RULE_A]).await;
    let mut body = result("orders-db", "passed", complete(), 1);
    body["observedAt"] = json!("2026-01-12T00:00:00Z");
    let pushed = push_value(&app, &value, RULE_A, "january", &body).await;
    assert_eq!(pushed.status, StatusCode::CREATED, "{}", pushed.text);
    let connector = connector_check(&pool, &workspace, "2026-01-12T00:00:00Z").await;
    Pushed {
        pushed: pushed.body["resultId"].as_str().unwrap().to_owned(),
        pool,
        app,
        workspace,
        cookie,
        reviewer,
        connector,
    }
}

/// Creates and releases an engagement for January 2026 that selects `checks` for the reviewer
/// `auditor`; its ID.
async fn engagement(fixture: &Pushed, checks: &[&str]) -> String {
    let Pushed {
        app,
        workspace,
        cookie,
        ..
    } = fixture;
    let mut selections = Vec::new();
    for check in checks {
        selections.push(json!({
            "kind": "check", "checkId": check,
            "evidenceRevisionDigest": revision(app, cookie, check).await,
        }));
    }
    let created = send(
        app,
        Method::POST,
        "/api/audit-engagements",
        Credentials::Session(cookie),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "audit-1",
            "title": "January sample", "periodFrom": "2026-01-10", "periodUntil": "2026-01-20",
            "accessStartsOn": "2026-01-01", "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor", "selections": selections,
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let id = created.body["id"].as_str().unwrap().to_owned();
    let released = send(
        app,
        Method::POST,
        &format!("/api/audit-engagements/{id}/release"),
        Credentials::Session(cookie),
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(released.status, StatusCode::OK, "{}", released.text);
    id
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_pushed_result_is_labelled_self_reported_in_check_lists_pins_and_engagements() {
    let fixture = pushed_and_connector_checks().await;
    let Pushed {
        pool,
        app,
        workspace,
        cookie,
        pushed,
        connector,
        ..
    } = &fixture;

    let summaries = get(app, cookie, "/api/check-summaries").await;
    assert_eq!(summaries.status, StatusCode::OK, "{}", summaries.text);
    assert_self_reported(find_by(&summaries.body["checks"], "id", pushed));
    assert_not_self_reported(find_by(&summaries.body["checks"], "id", connector));
    let overview = get(app, cookie, "/api/overview").await;
    assert_eq!(overview.status, StatusCode::OK, "{}", overview.text);
    assert_self_reported(find_by(&overview.body["recentChecks"], "id", pushed));
    assert_not_self_reported(find_by(&overview.body["recentChecks"], "id", connector));

    // Pinned to a control through the route, and listed with the control's evidence.
    let control: i64 = sqlx::query_scalar(
        "INSERT INTO program_controls
             (workspace_id, title, objective, scope, owner_member_id, applicability,
              next_review_on, created_by_member_id, request_id)
         VALUES ($1, 'Restore tests', 'Backups restore.', 'Orders', 'operator', 'applicable',
                 '2027-03-01', 'operator', 'control-1')
         RETURNING id",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap();
    let links = format!("/api/controls/{control}/evidence-links");
    for check in [pushed, connector] {
        let linked = send(
            app,
            Method::POST,
            &links,
            Credentials::Session(cookie),
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "expectedRevision": 1,
                "checkId": check, "evidenceRevisionDigest": revision(app, cookie, check).await,
            })),
        )
        .await;
        assert_eq!(linked.status, StatusCode::CREATED, "{}", linked.text);
        if check == pushed {
            assert_self_reported(&linked.body["link"]);
        } else {
            assert_not_self_reported(&linked.body["link"]);
        }
    }
    let listed = get(app, cookie, &links).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text);
    assert_self_reported(find_by(&listed.body["links"], "checkId", pushed));
    assert_not_self_reported(find_by(&listed.body["links"], "checkId", connector));

    // Selected for an engagement through the route.
    let id = engagement(&fixture, &[pushed.as_str(), connector.as_str()]).await;
    for viewer in [cookie, &fixture.reviewer] {
        let detail = get(app, viewer, &format!("/api/audit-engagements/{id}")).await;
        assert_eq!(detail.status, StatusCode::OK, "{}", detail.text);
        assert_self_reported(find_by(&detail.body["selections"], "checkId", pushed));
        assert_not_self_reported(find_by(&detail.body["selections"], "checkId", connector));
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_pushed_check_a_framework_counts_as_not_passing_is_labelled_self_reported() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    assert_eq!(
        define(&app, &cookie, RULE_A, 24).await.status,
        StatusCode::OK
    );
    let (_, value) = token(&app, &cookie, "Backup script", &["push_results"], &[RULE_A]).await;
    let answer = push_value(
        &app,
        &value,
        RULE_A,
        "failed",
        &result("orders-db", "failed", complete(), 1),
    )
    .await;
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text);
    let pushed = answer.body["resultId"].as_str().unwrap().to_owned();
    // A connector's failed check beside it.
    let connector = format!("fixture-{}", "c".repeat(72));
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,$2,'Branch protection','Synthetic','northwind/payments-api',statement_timestamp(),'failed','Fixture')",
    )
    .bind(&workspace)
    .bind(&connector)
    .execute(&pool)
    .await
    .unwrap();

    // Each check is pinned to its own control, mapped to the requirement of an active framework.
    let imported = send(
        &app,
        Method::POST,
        "/api/framework-packs/imports",
        Credentials::Session(&cookie),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "readiness-pack",
            "format": "csv", "content": "identifier,title,parent\nR1,Backups restore,\n",
            "framework": "readiness-ops", "name": "Readiness operations", "edition": "2026",
            "sourceNote": "Written by the operator", "licenceNote": "Internal use",
        })),
    )
    .await;
    assert_eq!(imported.status, StatusCode::CREATED, "{}", imported.text);
    let pack = "/api/framework-packs/custom/readiness-ops/2026";
    for check in [&pushed, &connector] {
        let control = pin_to_control(&pool, &workspace, check).await;
        let mapped = send(
            &app,
            Method::POST,
            &format!("{pack}/mappings"),
            Credentials::Session(&cookie),
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "requestId": format!("map-{control}"),
                "requirementIdentifier": "R1", "controlId": control,
            })),
        )
        .await;
        assert_eq!(mapped.status, StatusCode::CREATED, "{}", mapped.text);
    }

    // Checks not passing names both; only the pushed one says it was self-reported.
    let readiness = get(&app, &cookie, &format!("{pack}/readiness")).await;
    assert_eq!(readiness.status, StatusCode::OK, "{}", readiness.text);
    let missing = &readiness.body["readiness"]["checks"]["missing"];
    assert_self_reported(find_by(missing, "checkId", &pushed));
    assert_not_self_reported(find_by(missing, "checkId", &connector));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_pinned_check_whose_rule_is_not_reported_on_the_judged_day_does_not_pass_in_readiness() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    assert_eq!(
        define(&app, &cookie, RULE_A, 48).await.status,
        StatusCode::OK
    );
    let (_, value) = token(&app, &cookie, "Backup script", &["push_results"], &[RULE_A]).await;
    // Every date comes from the database's UTC day, with twelve hours of margin either side of
    // the rule's 48 hours, so the test reads the same across midnight.
    let day: chrono::NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let noon = |days_ago: u64| {
        (day - chrono::Days::new(days_ago))
            .and_hms_opt(12, 0, 0)
            .unwrap()
            .and_utc()
    };
    // A passing result observed at noon three days ago: past the rule's 48 hours today.
    let observed = noon(3);
    let mut body = result("orders-db", "passed", complete(), 0);
    body["observedAt"] = json!(timestamp(observed));
    let answer = push_value(&app, &value, RULE_A, "restore", &body).await;
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text);
    let pushed = answer.body["resultId"].as_str().unwrap().to_owned();
    let imported = send(
        &app,
        Method::POST,
        "/api/framework-packs/imports",
        Credentials::Session(&cookie),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "readiness-pack",
            "format": "csv", "content": "identifier,title,parent\nR1,Backups restore,\n",
            "framework": "readiness-ops", "name": "Readiness operations", "edition": "2026",
            "sourceNote": "Written by the operator", "licenceNote": "Internal use",
        })),
    )
    .await;
    assert_eq!(imported.status, StatusCode::CREATED, "{}", imported.text);
    let pack = "/api/framework-packs/custom/readiness-ops/2026";
    let control = pin_to_control(&pool, &workspace, &pushed).await;
    let mapped = send(
        &app,
        Method::POST,
        &format!("{pack}/mappings"),
        Credentials::Session(&cookie),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "map-backups",
            "requirementIdentifier": "R1", "controlId": control,
        })),
    )
    .await;
    assert_eq!(mapped.status, StatusCode::CREATED, "{}", mapped.text);
    // The control is in a program scope, so the scoped control readiness lists it too.
    let scope = send(
        &app,
        Method::POST,
        "/api/program/scope",
        Credentials::Session(&cookie),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "scope-backups",
            "kind": "system", "name": "Orders database", "description": "Synthetic readiness fixture",
        })),
    )
    .await;
    assert_eq!(scope.status, StatusCode::CREATED, "{}", scope.text);
    let scope = scope.body["entry"]["id"].as_str().unwrap().to_owned();
    sqlx::query(
        "INSERT INTO control_scope_links
            (workspace_id, control_id, control_revision, scope_entry_id, linked_by_member_id)
         VALUES ($1, $2::bigint, 1, $3::bigint, 'operator')",
    )
    .bind(&workspace)
    .bind(&control)
    .bind(&scope)
    .execute(&pool)
    .await
    .unwrap();
    let scoped = format!("/api/workspace/readiness/control-evidence?scopeEntryId={scope}");

    // Today the rule is not reported, so its passed result is listed as not passing.
    let today = get(&app, &cookie, &format!("{pack}/readiness")).await;
    assert_eq!(today.status, StatusCode::OK, "{}", today.text);
    let checks = &today.body["readiness"]["checks"];
    assert_eq!((&checks["met"], &checks["total"]), (&json!(0), &json!(1)));
    let gap = find_by(&checks["missing"], "checkId", &pushed);
    assert_eq!(
        (&gap["result"], &gap["notReported"]),
        (&json!("passed"), &json!(true))
    );
    assert_self_reported(gap);
    let requirements = get(&app, &cookie, &format!("{pack}/requirements")).await;
    let item = find_by(&requirements.body["requirements"], "identifier", "R1");
    assert_eq!(
        item["controls"][0]["evidence"]["checks"],
        json!({"passed":0,"failed":0,"insufficientEvidence":0,"notReported":1})
    );
    // The scoped control readiness judges the check the same way: it does not pass, and it
    // holds the control back from evidenced.
    let in_scope = get(&app, &cookie, &scoped).await;
    assert_eq!(in_scope.status, StatusCode::OK, "{}", in_scope.text);
    let not_reported = json!({
        "passed":0,"failed":0,"insufficientEvidence":0,"notApplicable":0,"notReported":1
    });
    assert_eq!(
        in_scope.body["counts"]["currentCheckOutcomes"],
        not_reported
    );
    assert_eq!(
        in_scope.body["controls"][0]["currentCheckOutcomes"],
        not_reported
    );
    assert_eq!(in_scope.body["controls"][0]["evidenced"], json!(false));
    assert_eq!(
        (
            &in_scope.body["counts"]["freshness"]["evidenced"],
            &in_scope.body["counts"]["freshness"]["checkNotPassing"]
        ),
        (&json!(0), &json!(1))
    );

    // Everything was recorded when the result was observed. A closed audit period of the
    // framework ended two days ago: the result was then 36 hours old, inside the rule's 48, so
    // the check passed.
    for statement in [
        "UPDATE custom_rule_results SET received_at = $2 WHERE workspace_id = $1",
        "UPDATE program_controls SET created_at = $2 WHERE workspace_id = $1",
        "UPDATE framework_requirement_mappings SET mapped_at = $2 WHERE workspace_id = $1",
        "UPDATE control_evidence_links SET linked_at = $2 WHERE workspace_id = $1",
    ] {
        sqlx::query(statement)
            .bind(&workspace)
            .bind(observed)
            .execute(&pool)
            .await
            .unwrap();
    }
    let engagement = |request: &'static str, until: chrono::NaiveDate| {
        let pool = pool.clone();
        let workspace = workspace.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "INSERT INTO audit_engagements
                    (workspace_id, title, period_from, period_until, created_by_member_id, request_id,
                     request_digest, framework_pack_id)
                 SELECT $1, 'Backups audit', $3::date - 30, $3, 'operator', $2,
                        sha256($2::bytea), p.id
                 FROM framework_packs p
                 WHERE p.workspace_id = $1 AND p.framework = 'readiness-ops'
                 RETURNING id",
            )
            .bind(&workspace)
            .bind(request)
            .bind(until)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let period = engagement("backups-audit", day - chrono::Days::new(1)).await;
    let then = get(&app, &cookie, &format!("{pack}/readiness?period={period}")).await;
    assert_eq!(then.status, StatusCode::OK, "{}", then.text);
    let checks = &then.body["readiness"]["checks"];
    assert_eq!(
        (&checks["met"], &checks["total"], &checks["missing"]),
        (&json!(1), &json!(1), &json!([]))
    );
    assert_eq!(
        then.body["readiness"]["judgedOn"],
        then.body["period"]["lastDay"]
    );
    // Today's figure is unchanged.
    let again = get(&app, &cookie, &format!("{pack}/readiness")).await;
    assert_eq!(
        again.body["readiness"]["checks"],
        today.body["readiness"]["checks"]
    );

    // A fresh result arrives today: the rule is reported again, so the pinned check passes today
    // in both readings.
    let answer = push_value(
        &app,
        &value,
        RULE_A,
        "restore-again",
        &result("orders-db", "passed", complete(), 0),
    )
    .await;
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text);
    let now = get(&app, &cookie, &format!("{pack}/readiness")).await;
    let checks = &now.body["readiness"]["checks"];
    assert_eq!(
        (&checks["met"], &checks["total"], &checks["missing"]),
        (&json!(1), &json!(1), &json!([]))
    );
    let in_scope = get(&app, &cookie, &scoped).await;
    assert_eq!(
        in_scope.body["counts"]["currentCheckOutcomes"],
        json!({"passed":1,"failed":0,"insufficientEvidence":0,"notApplicable":0,"notReported":0})
    );
    assert_eq!(in_scope.body["controls"][0]["evidenced"], json!(true));
    // A closed period that ended yesterday: the result before it was then 60 hours old, and
    // today's result came after it, so the check was not reported on its last day.
    let later = engagement("backups-audit-later", day).await;
    let then = get(&app, &cookie, &format!("{pack}/readiness?period={later}")).await;
    assert_eq!(then.status, StatusCode::OK, "{}", then.text);
    let checks = &then.body["readiness"]["checks"];
    assert_eq!((&checks["met"], &checks["total"]), (&json!(0), &json!(1)));
    let gap = find_by(&checks["missing"], "checkId", &pushed);
    assert_eq!(
        (&gap["result"], &gap["notReported"]),
        (&json!("passed"), &json!(true))
    );
}

/// A closed audit period is judged by the definition of the rule in force on its last day: an
/// edit of the cadence made after it ended, shorter or longer, leaves its readiness as it was,
/// while today's figure follows the current definition.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_edit_of_the_cadence_leaves_a_closed_audit_periods_readiness_as_it_was() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    assert_eq!(
        define(&app, &cookie, RULE_A, 48).await.status,
        StatusCode::OK
    );
    let (_, value) = token(&app, &cookie, "Backup script", &["push_results"], &[RULE_A]).await;
    // Every date comes from the database's UTC day, with twelve hours of margin around each
    // cadence the test compares an age with, so it reads the same across midnight.
    let day: chrono::NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let at = |days_ago: u64, hour: u32| {
        (day - chrono::Days::new(days_ago))
            .and_hms_opt(hour, 0, 0)
            .unwrap()
            .and_utc()
    };
    let observed = at(3, 12);
    let mut body = result("orders-db", "passed", complete(), 0);
    body["observedAt"] = json!(timestamp(observed));
    let answer = push_value(&app, &value, RULE_A, "restore", &body).await;
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text);
    let pushed = answer.body["resultId"].as_str().unwrap().to_owned();
    let imported = send(
        &app,
        Method::POST,
        "/api/framework-packs/imports",
        Credentials::Session(&cookie),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "cadence-pack",
            "format": "csv", "content": "identifier,title,parent\nR1,Backups restore,\n",
            "framework": "cadence-ops", "name": "Cadence operations", "edition": "2026",
            "sourceNote": "Written by the operator", "licenceNote": "Internal use",
        })),
    )
    .await;
    assert_eq!(imported.status, StatusCode::CREATED, "{}", imported.text);
    let pack = "/api/framework-packs/custom/cadence-ops/2026";
    let control = pin_to_control(&pool, &workspace, &pushed).await;
    let mapped = send(
        &app,
        Method::POST,
        &format!("{pack}/mappings"),
        Credentials::Session(&cookie),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "map-backups",
            "requirementIdentifier": "R1", "controlId": control,
        })),
    )
    .await;
    assert_eq!(mapped.status, StatusCode::CREATED, "{}", mapped.text);
    // Everything, the rule and its first version included, was recorded when the result was
    // observed.
    for statement in [
        "UPDATE custom_rules SET created_at = $2 WHERE workspace_id = $1",
        "UPDATE custom_rule_versions SET recorded_at = $2 WHERE workspace_id = $1",
        "UPDATE custom_rule_results SET received_at = $2 WHERE workspace_id = $1",
        "UPDATE program_controls SET created_at = $2 WHERE workspace_id = $1",
        "UPDATE framework_requirement_mappings SET mapped_at = $2 WHERE workspace_id = $1",
        "UPDATE control_evidence_links SET linked_at = $2 WHERE workspace_id = $1",
    ] {
        sqlx::query(statement)
            .bind(&workspace)
            .bind(observed)
            .execute(&pool)
            .await
            .unwrap();
    }
    let mut periods = Vec::new();
    for (request, until) in [("cadence-audit", 1), ("cadence-audit-later", 0)] {
        let period = sqlx::query_scalar::<_, String>(
            "INSERT INTO audit_engagements
                (workspace_id, title, period_from, period_until, created_by_member_id, request_id,
                 request_digest, framework_pack_id)
             SELECT $1, 'Backups audit', $3::date - 30, $3, 'operator', $2, sha256($2::bytea), p.id
             FROM framework_packs p
             WHERE p.workspace_id = $1 AND p.framework = 'cadence-ops'
             RETURNING id",
        )
        .bind(&workspace)
        .bind(request)
        .bind(day - chrono::Days::new(until))
        .fetch_one(&pool)
        .await
        .unwrap();
        periods.push(period);
    }
    // The figure, the checks and the unmet requirements of the readiness as of a period, or today.
    let judged = |period: Option<String>| {
        let (app, cookie) = (app.clone(), cookie.clone());
        async move {
            let query = period.map_or_else(String::new, |period| format!("?period={period}"));
            let answer = get(&app, &cookie, &format!("{pack}/readiness{query}")).await;
            assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
            let readiness = &answer.body["readiness"];
            json!([
                readiness["figure"],
                readiness["checks"],
                readiness["requirements"]
            ])
        }
    };
    let met = |seen: &Value| (seen[1]["met"].clone(), seen[1]["total"].clone());
    // The earlier period's last day was two days ago: the result was then 36 hours old, inside
    // the rule's 48, so the check passed. The later one's was yesterday: 60 hours, so the rule
    // was not reported and the check did not pass.
    let earlier = judged(Some(periods[0].clone())).await;
    let later = judged(Some(periods[1].clone())).await;
    assert_eq!(met(&earlier), (json!(1), json!(1)), "{earlier}");
    assert_eq!(met(&later), (json!(0), json!(1)), "{later}");
    let gap = find_by(&later[1]["missing"], "checkId", &pushed);
    assert_eq!(gap["notReported"], json!(true));
    // Today the result is about 72 hours old.
    assert_eq!(met(&judged(None).await), (json!(0), json!(1)));

    // A shorter cadence would hold the earlier period back, and a longer one would let the later
    // one pass: neither changes what either period showed.
    for (version, cadence, today) in [(1, 24, 0), (2, 2160, 1)] {
        let mut edit = revision_body(&format!("cadence-{cadence}"), version);
        edit["cadenceHours"] = json!(cadence);
        let answer = revise(&app, &cookie, RULE_A, edit).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
        assert_eq!(answer.body["rule"]["cadenceHours"], json!(cadence));
        assert_eq!(
            judged(Some(periods[0].clone())).await,
            earlier,
            "{cadence} hours"
        );
        assert_eq!(
            judged(Some(periods[1].clone())).await,
            later,
            "{cadence} hours"
        );
        // Today's figure follows the current definition.
        assert_eq!(
            met(&judged(None).await),
            (json!(today), json!(1)),
            "{cadence} hours"
        );
    }

    // Had both edits been made yesterday morning, the later period, which ended at yesterday's
    // end, is judged by the 2160 hours then in force; the earlier one still by the first 48.
    sqlx::query(
        "UPDATE custom_rule_versions SET recorded_at = $2::timestamptz + (version - 2) * interval '1 hour'
         WHERE workspace_id = $1 AND version > 1",
    )
    .bind(&workspace)
    .bind(at(1, 5))
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(judged(Some(periods[0].clone())).await, earlier);
    let later = judged(Some(periods[1].clone())).await;
    assert_eq!(met(&later), (json!(1), json!(1)), "{later}");
}

/// A push that reads the rule while its retirement is being saved waits for it, and is refused
/// once the retirement commits: no result lands after a rule is retired.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_push_that_meets_a_retirement_being_saved_waits_and_is_refused() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    assert_eq!(
        define(&app, &cookie, RULE_A, 24).await.status,
        StatusCode::OK
    );
    let (_, value) = token(&app, &cookie, "Backup script", &["push_results"], &[RULE_A]).await;
    // The operator's retirement, as the retire route saves it, not committed yet.
    let mut retirement = pool.begin().await.unwrap();
    let pid = backend(&mut retirement).await;
    for statement in [
        "SELECT 1 FROM custom_rules WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
        "UPDATE custom_rules
         SET retired_at = statement_timestamp(), retired_by_member_id = 'operator',
             retirement_request_id = 'retire-race'
         WHERE workspace_id = $1 AND id = $2",
    ] {
        sqlx::query(statement)
            .bind(&workspace)
            .bind(RULE_A)
            .execute(&mut *retirement)
            .await
            .unwrap();
    }
    let request = tokio::spawn({
        let (app, value) = (app.clone(), value.clone());
        async move {
            push_value(
                &app,
                &value,
                RULE_A,
                "during-retire",
                &result("orders-db", "passed", complete(), 0),
            )
            .await
        }
    });
    assert!(
        waiting_for(&pool, pid, &request).await.is_some(),
        "the push did not wait for the retirement"
    );
    retirement.commit().await.unwrap();
    let answer = request.await.unwrap();
    assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.text);
    assert_eq!(answer.error(), "custom_rule_retired");
    let stored: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM custom_rule_results WHERE workspace_id = $1 AND rule_id = $2",
    )
    .bind(&workspace)
    .bind(RULE_A)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored, 0);
}

/// The custom-rule checks My Work asks the operator about.
/// The given checks My work lists, each with whether it is labelled self-reported.
async fn waiting_checks(app: &Router, cookie: &str, checks: &[&str]) -> Vec<(String, Value)> {
    let work = get(app, cookie, "/api/my-work").await;
    assert_eq!(work.status, StatusCode::OK, "{}", work.text);
    [
        "overdue", "dueToday", "dueSoon", "upcoming", "waiting", "noDate",
    ]
    .into_iter()
    .flat_map(|group| {
        work.body["groups"][group]["items"]
            .as_array()
            .unwrap()
            .clone()
    })
    .filter_map(|item| {
        let check = item["checkId"].as_str()?.to_owned();
        Some((check, item["selfReported"].clone()))
    })
    .filter(|(check, _)| checks.contains(&check.as_str()))
    .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_later_result_for_the_same_rule_and_subject_clears_the_earlier_failure_from_my_work() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    assert_eq!(
        define(&app, &cookie, RULE_A, 24).await.status,
        StatusCode::OK
    );
    let (_, value) = token(&app, &cookie, "Backup script", &["push_results"], &[RULE_A]).await;
    let mut pushed = Vec::new();
    for (key, subject, outcome, hours_ago) in [
        ("day-1", "orders-db", "failed", 48),
        ("other", "billing-db", "failed", 48),
        ("day-2", "orders-db", "passed", 24),
    ] {
        let answer = push_value(
            &app,
            &value,
            RULE_A,
            key,
            &result(subject, outcome, complete(), hours_ago),
        )
        .await;
        assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text);
        pushed.push(answer.body["resultId"].as_str().unwrap().to_owned());
    }
    // A connector's failed check beside them.
    let connector = format!("fixture-{}", "c".repeat(72));
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,$2,'Branch protection','Synthetic','northwind/payments-api',statement_timestamp(),'failed','Fixture')",
    )
    .bind(&workspace)
    .bind(&connector)
    .execute(&pool)
    .await
    .unwrap();
    let ids = pushed
        .iter()
        .chain([&connector])
        .map(String::as_str)
        .collect::<Vec<_>>();
    // The day-1 failure of orders-db is superseded; billing-db's failure is its own subject's
    // latest, and it says it was self-reported. The connector's check does not.
    let mut waiting = waiting_checks(&app, &cookie, &ids).await;
    waiting.sort_by(|left, right| left.0.cmp(&right.0));
    let mut expected = vec![
        (pushed[1].clone(), json!(true)),
        (connector.clone(), Value::Null),
    ];
    expected.sort_by(|left, right| left.0.cmp(&right.0));
    assert_eq!(waiting, expected);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_coverage_statement_with_an_unknown_member_is_refused_before_anything_is_stored() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    assert_eq!(
        define(&app, &cookie, RULE_A, 24).await.status,
        StatusCode::OK
    );
    let (_, value) = token(&app, &cookie, "Backup script", &["push_results"], &[RULE_A]).await;
    let refused = push_value(
        &app,
        &value,
        RULE_A,
        "complete-with-reason",
        &result(
            "orders-db",
            "passed",
            Some(json!({ "state": "complete", "reason": "Two shards timed out." })),
            1,
        ),
    )
    .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.text);
    assert_eq!(refused.error(), "invalid_result");
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM custom_rule_results WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_observation_time_outside_the_iso_years_is_refused_before_anything_is_stored() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    assert_eq!(
        define(&app, &cookie, RULE_A, 24).await.status,
        StatusCode::OK
    );
    let (_, value) = token(&app, &cookie, "Backup script", &["push_results"], &[RULE_A]).await;
    for (key, observed_at) in [
        ("year-zero", "0000-01-01T00:00:00Z"),
        ("year-ten-thousand", "+10000-01-01T00:00:00Z"),
    ] {
        let mut body = result("orders-db", "passed", complete(), 1);
        body["observedAt"] = json!(observed_at);
        let refused = push_value(&app, &value, RULE_A, key, &body).await;
        assert_eq!(
            refused.status,
            StatusCode::BAD_REQUEST,
            "{observed_at}: {}",
            refused.text
        );
        assert_eq!(refused.error(), "invalid_result", "{observed_at}");
    }
    let stored: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM custom_rule_results WHERE workspace_id = $1),
                (SELECT count(*) FROM checks WHERE workspace_id = $1)",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored, (0, 0));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_nul_character_in_a_definition_or_a_result_is_refused() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    assert_eq!(
        define(&app, &cookie, RULE_A, 24).await.status,
        StatusCode::OK
    );
    let (_, value) = token(&app, &cookie, "Backup script", &["push_results"], &[RULE_A]).await;
    let defined = send(
        &app,
        Method::POST,
        RULES,
        Credentials::Session(&cookie),
        Some(json!({
            "requestId": "define-nul", "id": RULE_B, "title": "Disk\u{0}encryption",
            "description": "Every laptop's disk is encrypted.", "passesWhen": "Encrypted.",
            "failsWhen": "Not encrypted.", "cadenceHours": 24,
        })),
    )
    .await;
    assert_eq!(defined.status, StatusCode::BAD_REQUEST, "{}", defined.text);
    assert_eq!(defined.error(), "invalid_custom_rule");
    let pushed = push_value(
        &app,
        &value,
        RULE_A,
        "nul-subject",
        &result("orders\u{0}db", "passed", complete(), 1),
    )
    .await;
    assert_eq!(pushed.status, StatusCode::BAD_REQUEST, "{}", pushed.text);
    assert_eq!(pushed.error(), "invalid_result");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_token_that_names_a_rule_with_a_nul_character_is_refused() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    assert_eq!(
        define(&app, &cookie, RULE_A, 24).await.status,
        StatusCode::OK
    );
    let named = create_token(
        &app,
        &cookie,
        "Nul script",
        &["push_results"],
        &[RULE_A, "backups\u{0}restore"],
    )
    .await;
    assert_eq!(named.status, StatusCode::BAD_REQUEST, "{}", named.text);
    assert_eq!(named.error(), "invalid_custom_rules");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_push_path_that_names_no_rule_is_refused_as_out_of_scope() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    assert_eq!(
        define(&app, &cookie, RULE_A, 24).await.status,
        StatusCode::OK
    );
    let (_, value) = token(&app, &cookie, "Backup script", &["push_results"], &[RULE_A]).await;
    let refusals = |events: &[Value]| of_kind(events, "api_token_refused").len();
    let before = refusals(&events(&app, &cookie).await);
    let out_of_scope = push_value(
        &app,
        &value,
        RULE_B,
        "b",
        &result("db-1", "passed", complete(), 1),
    )
    .await;
    assert_eq!(out_of_scope.status, StatusCode::FORBIDDEN);
    for rule in ["bad%00rule", "%ff", "Not.A.Rule"] {
        let refused = push_value(
            &app,
            &value,
            rule,
            "bad-path",
            &result("db-1", "passed", complete(), 1),
        )
        .await;
        assert_eq!(
            refused.status,
            StatusCode::FORBIDDEN,
            "{rule}: {}",
            refused.text
        );
        assert_eq!(refused.text, out_of_scope.text, "{rule}");
    }
    assert_eq!(refusals(&events(&app, &cookie).await), before + 4);
    // A token that is not one is refused first.
    let unknown = push(&app, "oc_not_a_token", "%ff", Some("k"), "{}").await;
    assert_eq!(unknown.status, StatusCode::UNAUTHORIZED, "{}", unknown.text);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_record_path_that_names_no_rule_reads_like_a_missing_rule() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    assert_eq!(
        define(&app, &cookie, RULE_A, 24).await.status,
        StatusCode::OK
    );
    let missing = get(&app, &cookie, &format!("{RULES}/no.such-rule")).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    for rule in ["foo%00bar", "%ff", "Not.A.Rule"] {
        let read = get(&app, &cookie, &format!("{RULES}/{rule}")).await;
        assert_eq!(read.status, StatusCode::NOT_FOUND, "{rule}: {}", read.text);
        assert_eq!(read.text, missing.text, "{rule}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_push_with_more_than_one_idempotency_key_is_refused() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    assert_eq!(
        define(&app, &cookie, RULE_A, 24).await.status,
        StatusCode::OK
    );
    let (_, value) = token(&app, &cookie, "Backup script", &["push_results"], &[RULE_A]).await;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(results_path(RULE_A))
                .header(header::AUTHORIZATION, format!("Bearer {value}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("Idempotency-Key", "run-1")
                .header("Idempotency-Key", "run-2")
                .body(Body::from(
                    result("orders-db", "passed", complete(), 1).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 1024 * 1024).await.unwrap())
            .unwrap();
    assert_eq!(body["error"], "idempotency_key_required");
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM custom_rule_results WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored, 0);
}

/// A definition the operator's concurrent request stored and has not committed yet: rule `id`
/// with `define`'s text under `request_id`. The transaction and its backend.
async fn uncommitted_definition(
    pool: &PgPool,
    workspace: &str,
    request_id: &str,
    id: &str,
) -> (sqlx::Transaction<'static, sqlx::Postgres>, i32) {
    let mut concurrent = pool.begin().await.unwrap();
    let pid = backend(&mut concurrent).await;
    sqlx::query(
        "INSERT INTO custom_rules (workspace_id, id, title, description, passes_when, fails_when,
                                   cadence_hours, created_by_member_id, request_id)
         VALUES ($1, $2, 'Rule ' || $2, 'Restores the latest backup into a scratch environment.',
                 'The restore finished and the restored data matched.',
                 'The restore failed or the data did not match.', 24, 'operator', $3)",
    )
    .bind(workspace)
    .bind(id)
    .bind(request_id)
    .execute(&mut *concurrent)
    .await
    .unwrap();
    (concurrent, pid)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_definition_that_waits_for_a_concurrent_one_replays_it_or_names_the_conflict() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    // The same request sent twice at once; then the same request ID for another identifier.
    for (stored, requested, expected) in [
        (RULE_A, RULE_A, None),
        (RULE_B, "endpoints.other-rule", Some("request_id_reused")),
    ] {
        let request_id = format!("define-{}", stored.replace('.', "-"));
        let (concurrent, pid) =
            uncommitted_definition(&pool, &workspace, &request_id, stored).await;
        let request = tokio::spawn({
            let (app, cookie, requested) = (app.clone(), cookie.clone(), requested.to_owned());
            async move {
                let mut body = definition_body(&requested);
                body["requestId"] = json!(request_id);
                send(
                    &app,
                    Method::POST,
                    RULES,
                    Credentials::Session(&cookie),
                    Some(body),
                )
                .await
            }
        });
        assert!(
            waiting_for(&pool, pid, &request).await.is_some(),
            "{requested}: the request did not wait for the concurrent definition"
        );
        concurrent.commit().await.unwrap();
        let answer = request.await.unwrap();
        match expected {
            None => {
                assert_eq!(
                    answer.status,
                    StatusCode::OK,
                    "{requested}: {}",
                    answer.text
                );
                assert_eq!(answer.body["rule"]["id"], stored);
            }
            Some(error) => {
                assert_eq!(
                    answer.status,
                    StatusCode::CONFLICT,
                    "{requested}: {}",
                    answer.text
                );
                assert_eq!(answer.error(), error, "{requested}");
            }
        }
    }
    let list = get(&app, &cookie, RULES).await;
    assert_eq!(list.body["rules"].as_array().unwrap().len(), 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_token_names_each_rule_once_and_a_repeated_request_must_name_the_same_rules() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    for rule in [RULE_A, RULE_B] {
        assert_eq!(define(&app, &cookie, rule, 24).await.status, StatusCode::OK);
    }
    let first = create_token(
        &app,
        &cookie,
        "Script",
        &["push_results"],
        &[RULE_B, RULE_A, RULE_B],
    )
    .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text);
    let id = first.body["token"]["id"].clone();
    let granted: Vec<String> = sqlx::query_scalar(
        "SELECT rule_id FROM api_token_custom_rules WHERE workspace_id = $1
         ORDER BY rule_id COLLATE \"C\"",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(granted, [RULE_A, RULE_B]);
    // The same rules in another order, and once each, are the same request.
    let again = create_token(
        &app,
        &cookie,
        "Script",
        &["push_results"],
        &[RULE_A, RULE_B],
    )
    .await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text);
    assert_eq!(again.body["token"]["id"], id);
    let fewer = create_token(&app, &cookie, "Script", &["push_results"], &[RULE_A]).await;
    assert_eq!(fewer.status, StatusCode::CONFLICT, "{}", fewer.text);
    assert_eq!(fewer.error(), "request_id_reused");
    let tokens: i64 = sqlx::query_scalar("SELECT count(*) FROM api_tokens WHERE workspace_id = $1")
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(tokens, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_idempotency_key_sent_again_for_another_rule_is_refused() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    for rule in [RULE_A, RULE_B] {
        assert_eq!(define(&app, &cookie, rule, 24).await.status, StatusCode::OK);
    }
    let (_, value) = token(
        &app,
        &cookie,
        "Script",
        &["push_results"],
        &[RULE_A, RULE_B],
    )
    .await;
    let body = result("orders-db", "passed", complete(), 1);
    let first = push_value(&app, &value, RULE_A, "nightly", &body).await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.text);
    let other = push_value(&app, &value, RULE_B, "nightly", &body).await;
    assert_eq!(other.status, StatusCode::CONFLICT, "{}", other.text);
    assert_eq!(other.error(), "idempotency_key_reused");
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM custom_rule_results WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_custom_rule_subject_is_not_counted_as_a_repository() {
    let fixture = pushed_and_connector_checks().await;
    let overview = get(&fixture.app, &fixture.cookie, "/api/overview").await;
    assert_eq!(overview.status, StatusCode::OK, "{}", overview.text);
    // The GitHub check's repository; the pushed result's subject is not one.
    assert_eq!(overview.body["repositoryCount"], 1, "{}", overview.text);
    assert_eq!(overview.body["total"], 2, "{}", overview.text);
}

fn rule_ids(page: &Answer) -> Vec<String> {
    page.body["rules"]
        .as_array()
        .unwrap_or_else(|| panic!("{}", page.text))
        .iter()
        .map(|entry| entry["rule"]["id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_custom_catalog_pages_by_identifier_and_searches_titles_and_identifiers() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    let mut drill = definition_body(RULE_A);
    drill["title"] = json!("Nightly Restore Drill");
    let defined = send(
        &app,
        Method::POST,
        RULES,
        Credentials::Session(&cookie),
        Some(drill),
    )
    .await;
    assert_eq!(defined.status, StatusCode::OK, "{}", defined.text);
    let scripted = (0..=PAGE_SIZE)
        .map(|n| format!("script.rule-{n:03}"))
        .collect::<Vec<_>>();
    for id in scripted.iter().rev() {
        let created = define(&app, &cookie, id, 24).await;
        assert_eq!(created.status, StatusCode::OK, "{}", created.text);
    }
    let mut ids = vec![RULE_A.to_owned()];
    ids.extend(scripted);

    let first = get(&app, &cookie, CUSTOM_CATALOG).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text);
    assert_eq!(rule_ids(&first), ids[..PAGE_SIZE]);
    assert_eq!(first.body["nextAfter"], ids[PAGE_SIZE - 1]);
    assert_eq!(first.body["total"], ids.len());
    let next = get(
        &app,
        &cookie,
        &format!("{CUSTOM_CATALOG}?after={}", ids[PAGE_SIZE - 1]),
    )
    .await;
    assert_eq!(next.status, StatusCode::OK, "{}", next.text);
    assert_eq!(rule_ids(&next), ids[PAGE_SIZE..]);
    assert_eq!(next.body["nextAfter"], Value::Null);
    assert_eq!(next.body["total"], ids.len());

    // A search matches the title or the identifier, ignoring case; blank is no search.
    for (search, expected) in [
        ("restore%20DRILL", vec![RULE_A.to_owned()]),
        ("RESTORE-TESTED", vec![RULE_A.to_owned()]),
        ("Rule-030", vec![format!("script.rule-{PAGE_SIZE:03}")]),
    ] {
        let found = get(&app, &cookie, &format!("{CUSTOM_CATALOG}?search={search}")).await;
        assert_eq!(found.status, StatusCode::OK, "{search}: {}", found.text);
        assert_eq!(rule_ids(&found), expected, "{search}");
        assert_eq!(found.body["total"], expected.len(), "{search}");
        assert_eq!(found.body["nextAfter"], Value::Null, "{search}");
    }
    let blank = get(&app, &cookie, &format!("{CUSTOM_CATALOG}?search=%20%20")).await;
    assert_eq!(blank.body["total"], ids.len(), "{}", blank.text);
    let paged_search = get(
        &app,
        &cookie,
        &format!("{CUSTOM_CATALOG}?search=script&after=script.rule-028"),
    )
    .await;
    assert_eq!(
        rule_ids(&paged_search),
        ["script.rule-029", "script.rule-030"]
    );
    assert_eq!(paged_search.body["total"], PAGE_SIZE + 1);

    for query in [
        "after=Not.A.Rule".to_owned(),
        "after=%00".to_owned(),
        "search=a%00b".to_owned(),
        format!(
            "search={}",
            "a".repeat(crate::control_register::TITLE_MAX + 1)
        ),
    ] {
        let refused = get(&app, &cookie, &format!("{CUSTOM_CATALOG}?{query}")).await;
        assert_eq!(
            refused.status,
            StatusCode::BAD_REQUEST,
            "{query}: {}",
            refused.text
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_custom_catalog_counts_each_subjects_latest_result() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    assert_eq!(
        define(&app, &cookie, RULE_A, 24).await.status,
        StatusCode::OK
    );
    let (_, value) = token(&app, &cookie, "Backup script", &["push_results"], &[RULE_A]).await;
    for (key, subject, outcome, hours_ago) in [
        ("orders-1", "orders-db", "failed", 48),
        ("billing-1", "billing-db", "passed", 24),
        ("orders-2", "orders-db", "passed", 1),
    ] {
        let answer = push_value(
            &app,
            &value,
            RULE_A,
            key,
            &result(subject, outcome, complete(), hours_ago),
        )
        .await;
        assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text);
    }
    let counts = json!({
        "subjects": 2, "passed": 2, "failed": 0, "insufficientEvidence": 0, "notApplicable": 0,
    });
    let catalog = get(&app, &cookie, CUSTOM_CATALOG).await;
    assert_eq!(catalog.status, StatusCode::OK, "{}", catalog.text);
    assert_eq!(
        custom_entry(&catalog.body, RULE_A).unwrap()["results"],
        counts
    );
    let record = get(&app, &cookie, &format!("{RULES}/{RULE_A}")).await;
    assert_eq!(record.body["entry"]["results"], counts, "{}", record.text);
    assert!(record.body["entry"].get("subjects").is_none());
    // The shipped catalogue no longer carries custom rules.
    let shipped = get(&app, &cookie, CATALOG).await;
    assert_eq!(shipped.status, StatusCode::OK, "{}", shipped.text);
    assert!(shipped.body.get("custom").is_none(), "{}", shipped.text);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_reviewer_receipt_and_the_signed_handoff_keep_a_pushed_result_self_reported() {
    let fixture = pushed_and_connector_checks().await;
    let Pushed {
        app,
        workspace,
        cookie,
        reviewer,
        pushed,
        ..
    } = &fixture;
    let digest = revision(app, cookie, pushed).await;
    let id = engagement(&fixture, &[pushed.as_str()]).await;
    let source = "Self-reported through the API token Backup script";

    let receipt = get(
        app,
        reviewer,
        &format!("/api/audit-engagements/{id}/checks/{pushed}/revisions/{digest}"),
    )
    .await;
    assert_eq!(receipt.status, StatusCode::OK, "{}", receipt.text);
    assert_self_reported(&receipt.body["evidence"]);
    assert_eq!(
        receipt.body["evidence"]["observations"][0]["source"],
        source
    );

    let exported = app
        .clone()
        .oneshot(
            Request::post(format!("/api/audit-engagements/{id}/export"))
                .header(header::ORIGIN, "http://127.0.0.1:3000")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, reviewer.as_str())
                .body(Body::from(
                    json!({ "workspaceId": workspace, "memberId": "auditor" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exported.status(), StatusCode::OK);
    let bytes = to_bytes(exported.into_body(), 1024 * 1024).await.unwrap();
    let handoff = crate::handoff_package::test_support::unpack(&bytes);
    let check = find_by(&handoff["checks"], "checkId", pushed);
    assert_self_reported(&check["evidence"]);
    assert_eq!(check["evidence"]["observations"][0]["source"], source);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_rule_record_pages_its_results_and_refuses_a_cursor_the_viewer_cannot_see() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = operator(&pool, &app, &workspace).await;
    assert_eq!(
        define(&app, &cookie, RULE_A, 24).await.status,
        StatusCode::OK
    );
    let (_, value) = token(&app, &cookie, "Backup script", &["push_results"], &[RULE_A]).await;
    // One result an hour, newest last, so the record lists them in reverse.
    let mut pushed = Vec::new();
    for n in 0..=PAGE_SIZE {
        let hours_ago = i64::try_from(PAGE_SIZE - n + 1).unwrap();
        let answer = push_value(
            &app,
            &value,
            RULE_A,
            &format!("run-{n:03}"),
            &result(&format!("db-{n:03}"), "passed", complete(), hours_ago),
        )
        .await;
        assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text);
        pushed.push(answer.body["resultId"].as_str().unwrap().to_owned());
    }
    pushed.reverse();
    let listed = |page: &Answer| {
        page.body["results"]
            .as_array()
            .unwrap_or_else(|| panic!("{}", page.text))
            .iter()
            .map(|row| row["checkId"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let record = format!("{RULES}/{RULE_A}");
    let first = get(&app, &cookie, &record).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text);
    assert_eq!(listed(&first), pushed[..PAGE_SIZE]);
    assert_eq!(first.body["nextAfter"], pushed[PAGE_SIZE - 1]);
    let next = get(
        &app,
        &cookie,
        &format!("{record}?after={}", pushed[PAGE_SIZE - 1]),
    )
    .await;
    assert_eq!(next.status, StatusCode::OK, "{}", next.text);
    assert_eq!(listed(&next), pushed[PAGE_SIZE..]);
    assert_eq!(next.body["nextAfter"], Value::Null);
    for cursor in ["no-such-result", "%00"] {
        let refused = get(&app, &cookie, &format!("{record}?after={cursor}")).await;
        assert_eq!(
            refused.status,
            StatusCode::BAD_REQUEST,
            "{cursor}: {}",
            refused.text
        );
    }
    // A reviewer pages only through the results selected for them.
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    select_for_reviewer(&pool, &workspace, "reviewer", &pushed[0]).await;
    let shared = get(&app, &reviewer, &record).await;
    assert_eq!(listed(&shared), [pushed[0].clone()]);
    let unselected = get(&app, &reviewer, &format!("{record}?after={}", pushed[1])).await;
    assert_eq!(
        unselected.status,
        StatusCode::BAD_REQUEST,
        "{}",
        unselected.text
    );
}

#[test]
fn serde_json_value_rejects_deeply_nested_raw_value_key() {
    // RUSTSEC-2026-0650 (serde-rs/json#1383): multi-layer escaped-string
    // `$serde_json::private::RawValue` payloads reset the 128-level recursion counter per layer
    // in serde_json < 1.0.157 when `raw_value` is enabled transitively by `sqlx-postgres`.
    let mut payload = "1".to_owned();
    for _ in 0..3 {
        let text = format!("{}{payload}{}", "[".repeat(120), "]".repeat(120))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        payload = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
    }
    assert!(
        serde_json::from_str::<Value>(&payload).is_err(),
        "nested escaped-string $serde_json::private::RawValue must be rejected"
    );
}
