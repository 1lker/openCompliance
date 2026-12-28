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
    connector_contract::Provider,
    control_register::PAGE_SIZE,
    github_routes::tests::harness::{backend, waiting_for},
    github_store,
    github_transport::{Capture, Repository},
    test_catalog::tests::{pin_to_control, select_for_reviewer, sign_in},
};
use open_compliance_connectors::{
    asset_inventory::{self, Kind, Observed, Source},
    connector_inventory::store::set_connected,
    device_roster::{self, Device, DevicePosture, Platform, Roster},
};
use open_compliance_controls::custom_tests::evaluate;
use open_compliance_views::test_owners;

const RULES: &str = "/api/custom-rules";
const CUSTOM_TESTS: &str = "/api/custom-tests";
const LISTS: &str = "/api/custom-lists";
const TOKENS: &str = "/api/api-tokens";
const CATALOG: &str = "/api/test-catalog";
const CUSTOM_CATALOG: &str = "/api/test-catalog/custom-rules";
const STATUS: &str = "/api/v1/status";
const ACTIVITY: &str = "/api/workspace/activity";
const RULE_A: &str = "backups.restore-tested";
const RULE_B: &str = "endpoints.disk-encrypted";

fn records_path(list: &str) -> String {
    format!("/api/v1/custom-lists/{list}/records")
}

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
    push_to(app, value, &results_path(rule), key, body).await
}

async fn push_to(app: &Router, value: &str, path: &str, key: Option<&str>, body: &str) -> Answer {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(path)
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

/// Records a listing of the workspace's GitHub repositories, or a failed one, as the connector does.
async fn collect(pool: &PgPool, workspace: &str, listing: Option<&[(&str, Value)]>) {
    let listing = listing.map(|repositories| {
        repositories
            .iter()
            .map(|(name, details)| Observed {
                provider_id: (*name).to_owned(),
                name: (*name).to_owned(),
                details: details.as_object().unwrap().clone(),
            })
            .collect::<Vec<_>>()
    });
    asset_inventory::reconcile(
        &mut pool.acquire().await.unwrap(),
        workspace,
        Source {
            provider: Provider::Github,
            source: "1",
            kind: Kind::Repository,
        },
        Utc::now(),
        listing.as_deref(),
    )
    .await
    .unwrap();
}

/// A test that every GitHub repository meets one condition.
fn repository_test(request_id: &str, field: &str, value: &str, controls: &[&str]) -> Value {
    json!({
        "requestId": request_id,
        "title": "Repositories are private",
        "conditions": {
            "source": "github_repositories", "appliesTo": [], "match": "all",
            "passesWhen": [{ "field": field, "operator": "is", "value": value }],
        },
        "controlIds": controls,
    })
}

async fn post(app: &Router, cookie: &str, path: &str, body: Value) -> Answer {
    send(
        app,
        Method::POST,
        path,
        Credentials::Session(cookie),
        Some(body),
    )
    .await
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

    // A test on connected data follows the same rule: a fact the source left out, or a collection
    // that did not read everything, is never a pass.
    let private = json!({ "visibility": "private", "archived": false });
    let unreported = json!({ "archived": false });
    let conditions = |request| {
        let mut test = repository_test(request, "visibility", "private", &[]);
        test["ownerMemberId"] = json!("operator");
        test
    };
    let unread = post(&app, &cookie, CUSTOM_TESTS, conditions("never-collected")).await;
    assert_eq!(unread.status, StatusCode::NOT_FOUND, "{}", unread.text);
    collect(
        &pool,
        &workspace,
        Some(&[("api", private.clone()), ("web", unreported)]),
    )
    .await;
    let preview = post(
        &app,
        &cookie,
        &format!("{CUSTOM_TESTS}/preview"),
        json!({ "conditions": conditions("preview")["conditions"] }),
    )
    .await;
    assert_eq!(preview.body["result"], "insufficient_evidence");
    assert_eq!(preview.body["evaluation"]["undecided"], 1);
    let mut owned = conditions("create");
    owned["ownerMemberId"] = json!("operator");
    let created = post(&app, &cookie, CUSTOM_TESTS, owned).await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.text);
    let record_path = format!("{RULES}/custom.repositories-are-private");
    let complete_listing = [("api", private.clone()), ("web", private)];
    collect(&pool, &workspace, Some(&complete_listing)).await;
    evaluate::run_due(&pool).await.unwrap();
    collect(&pool, &workspace, None).await;
    evaluate::run_due(&pool).await.unwrap();
    // Nothing changed, so nothing is recorded again.
    evaluate::run_due(&pool).await.unwrap();
    // An edit is judged at once, and earlier results keep the conditions that produced them.
    let mut edit = repository_test("edit", "archived", "true", &[]);
    edit["version"] = json!(1);
    collect(&pool, &workspace, Some(&complete_listing)).await;
    let edited = post(
        &app,
        &cookie,
        &format!("{CUSTOM_TESTS}/custom.repositories-are-private/versions"),
        edit,
    )
    .await;
    assert_eq!(edited.status, StatusCode::OK, "{}", edited.text);
    let record = get(&app, &cookie, &record_path).await;
    let results: Vec<_> = record.body["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["result"].as_str().unwrap(),
                row["ruleVersion"].as_i64().unwrap(),
                row["conditions"]["passesWhen"][0]["field"]
                    .as_str()
                    .unwrap(),
            )
        })
        .collect();
    assert_eq!(
        results,
        [
            ("failed", 2, "archived"),
            ("insufficient_evidence", 1, "visibility"),
            ("passed", 1, "visibility"),
            ("insufficient_evidence", 1, "visibility"),
        ],
        "{}",
        record.text
    );

    // Resources may name people, so somebody who only sets up tests reads how many, not which.
    let presets = async |presets: &[Preset]| {
        sqlx::query("UPDATE workspace_members SET presets = $2 WHERE workspace_id = $1")
            .bind(&workspace)
            .bind(presets)
            .execute(&pool)
            .await
            .unwrap();
    };
    assert_ne!(
        record.body["results"][0]["evaluation"]["resources"],
        json!([])
    );
    presets(&[Preset::Administrator]).await;
    let counted = get(&app, &cookie, &record_path).await;
    presets(&[Preset::Administrator, Preset::ComplianceManager]).await;
    let counted = &counted.body["results"][0]["evaluation"];
    assert_eq!(
        (&counted["resources"], &counted["failed"]),
        (
            &json!([]),
            &record.body["results"][0]["evaluation"]["failed"]
        )
    );

    // A device without a name does not pass or leave a condition on its name, and a number that
    // is no version does not pass one.
    let device = |id: &str, hostname: Option<&str>| Device {
        id: id.to_owned(),
        serial_number: Some(format!("SN-{id}")),
        hostname: hostname.map(str::to_owned),
        entra_device_id: None,
        platform: Platform::Windows,
        source_platform: None,
    };
    let posture = |id: &str, version: &str| DevicePosture {
        device_id: id.to_owned(),
        os_version: Some(version.to_owned()),
        ..DevicePosture::default()
    };
    device_roster::record_with_postures(
        &mut pool.acquire().await.unwrap(),
        &workspace,
        Provider::Fleet,
        &Roster {
            as_of: Utc::now(),
            complete: true,
            devices: vec![device("1", Some("laptop")), device("2", None)],
        },
        &[
            posture("1", "Windows 10.0.22631"),
            posture("2", "Windows Server 2012 R2"),
        ],
    )
    .await
    .unwrap();
    let named = json!({ "field": "name", "operator": "does_not_contain", "value": "kiosk" });
    let kiosk = json!({ "field": "name", "operator": "contains", "value": "kiosk" });
    let recent = json!({ "field": "os_version", "operator": "at_least", "value": "10.0.17763" });
    for (applies_to, passes_when) in [
        (json!([]), named),
        (json!([]), recent.clone()),
        (json!([kiosk]), recent),
    ] {
        let preview = post(
            &app,
            &cookie,
            &format!("{CUSTOM_TESTS}/preview"),
            json!({ "conditions": {
                "source": "fleet_devices", "appliesTo": applies_to, "match": "all",
                "passesWhen": [passes_when],
            }}),
        )
        .await;
        assert_eq!(
            preview.body["result"], "insufficient_evidence",
            "{}",
            preview.text
        );
        assert_eq!(
            preview.body["evaluation"]["undecided"], 1,
            "{}",
            preview.text
        );
    }

    // A test across two sources passes only when both were read whole, lately, and hold something
    // to compare: a second source that says too little is never a match, nor the lack of one.
    let across = |expected: &str| {
        json!({
            "source": "github_repositories", "appliesTo": [], "match": "all", "passesWhen": [],
            "comparedWith": {
                "source": "kandji_devices", "matchBy": "name", "expected": expected, "having": [],
            },
        })
    };
    let preview_across = async |conditions: Value| {
        post(
            &app,
            &cookie,
            &format!("{CUSTOM_TESTS}/preview"),
            json!({ "conditions": conditions }),
        )
        .await
    };
    let kandji = async |days_ago: i64, complete: bool, names: &[Option<&str>]| {
        let devices = names.iter().enumerate();
        device_roster::record_with_postures(
            &mut pool.acquire().await.unwrap(),
            &workspace,
            Provider::Kandji,
            &Roster {
                as_of: Utc::now() - Duration::days(days_ago),
                complete,
                devices: devices
                    .map(|(at, name)| device(&at.to_string(), *name))
                    .collect(),
            },
            &[],
        )
        .await
        .unwrap();
    };
    // Another workspace's devices are no source of this one.
    let other_workspace = access::random_token().unwrap();
    operator(&pool, &app, &other_workspace).await;
    device_roster::record_with_postures(
        &mut pool.acquire().await.unwrap(),
        &other_workspace,
        Provider::Kandji,
        &Roster {
            as_of: Utc::now(),
            complete: true,
            devices: vec![device("1", Some("api")), device("2", Some("web"))],
        },
        &[],
    )
    .await
    .unwrap();
    let unread = preview_across(across("present")).await;
    assert_eq!(unread.status, StatusCode::NOT_FOUND, "{}", unread.text);
    let both: &[Option<&str>] = &[Some("API "), Some("web")];
    for (case, days_ago, complete, names, present, absent) in [
        (
            "old",
            60,
            true,
            both,
            "insufficient_evidence",
            "insufficient_evidence",
        ),
        (
            "in part",
            0,
            false,
            both,
            "insufficient_evidence",
            "insufficient_evidence",
        ),
        (
            "empty",
            0,
            true,
            &[],
            "insufficient_evidence",
            "insufficient_evidence",
        ),
        (
            "no name",
            0,
            true,
            &[Some("api"), None],
            "insufficient_evidence",
            "failed",
        ),
        (
            "one unnamed",
            0,
            true,
            &[None],
            "insufficient_evidence",
            "insufficient_evidence",
        ),
        (
            "one name on two",
            0,
            true,
            &[Some("api"), Some("web"), Some("web")],
            "insufficient_evidence",
            "failed",
        ),
        ("no match", 0, true, &[Some("laptop")], "failed", "passed"),
        (
            "written another way",
            0,
            true,
            &[Some("API."), Some(" web ")],
            "passed",
            "failed",
        ),
        ("whole", 0, true, both, "passed", "failed"),
    ] {
        kandji(days_ago, complete, names).await;
        for (expected, result) in [("present", present), ("absent", absent)] {
            let preview = preview_across(across(expected)).await;
            assert_eq!(
                preview.body["result"], result,
                "{case}, {expected}: {}",
                preview.text
            );
        }
    }
    // People read from the accounts they are compared with match every one of them, which proves
    // nothing.
    asset_inventory::reconcile(
        &mut pool.acquire().await.unwrap(),
        &workspace,
        Source {
            provider: Provider::GoogleWorkspace,
            source: "directory",
            kind: Kind::Account,
        },
        Utc::now(),
        Some(&[Observed {
            provider_id: "g1".to_owned(),
            name: "former@example.com".to_owned(),
            details: serde_json::Map::new(),
        }]),
    )
    .await
    .unwrap();
    sqlx::query(
        "WITH source AS (
             INSERT INTO people_sources (workspace_id, provider, chosen_by_member_id)
             VALUES ($1, 'google_workspace', 'operator') RETURNING workspace_id, provider)
         INSERT INTO people_source_accounts
             (workspace_id, provider, account_id, email, state, source_status, created_on)
         SELECT workspace_id, provider, 'g1', 'former@example.com', 'active', 'active', current_date
         FROM source",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let same_system = preview_across(json!({
        "source": "google_workspace_accounts", "appliesTo": [], "match": "all", "passesWhen": [],
        "comparedWith": {
            "source": "people", "matchBy": "email", "expected": "present", "having": [],
        },
    }))
    .await;
    assert_eq!(
        (
            &same_system.body["result"],
            &same_system.body["evaluation"]["compared"]["sameSystem"]
        ),
        (&json!("insufficient_evidence"), &json!(true)),
        "{}",
        same_system.text
    );
    // A pass gives way once the second source is gone, or its devices are another account's.
    let created = post(
        &app,
        &cookie,
        CUSTOM_TESTS,
        json!({
            "requestId": "across", "title": "Repositories have a device",
            "conditions": across("present"), "controlIds": [],
        }),
    )
    .await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.text);
    device_roster::remove(
        &mut pool.acquire().await.unwrap(),
        &workspace,
        Provider::Kandji,
    )
    .await
    .unwrap();
    evaluate::run_due(&pool).await.unwrap();
    kandji(0, true, both).await;
    evaluate::run_due(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO connector_inventory
             (workspace_id, provider, resources, updated_by_member_id, disconnected_by_member_id,
              disconnected_at)
         VALUES ($1, 'kandji', '{all}', 'operator', 'operator', now())",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    evaluate::run_due(&pool).await.unwrap();
    let across_record = get(
        &app,
        &cookie,
        &format!("{RULES}/custom.repositories-have-a-device"),
    )
    .await;
    let across_results: Vec<_> = across_record.body["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["result"].as_str().unwrap())
        .collect();
    assert_eq!(
        across_results,
        [
            "insufficient_evidence",
            "passed",
            "insufficient_evidence",
            "passed"
        ],
        "{}",
        across_record.text
    );

    // A list the workspace sends itself: only a token that names it sends it, and only a whole,
    // current one that still holds every record decides.
    let mut lists = Vec::new();
    for name in ["Badge holders", "Payroll"] {
        let body = json!({ "requestId": name.to_lowercase().replace(' ', "-"), "name": name });
        let list = post(&app, &cookie, LISTS, body).await;
        assert_eq!(list.status, StatusCode::OK, "{}", list.text);
        lists.push(list.body["list"]["id"].as_str().unwrap().to_owned());
    }
    let expires_on = get(&app, &cookie, TOKENS).await.body["expiry"]["defaultExpiresOn"].clone();
    let sender = async |cookie: &str, name: &str, list: &str| {
        let body = json!({
            "requestId": name, "name": name, "scopes": ["push_records"], "customLists": [list],
            "expiresOn": expires_on,
        });
        post(&app, cookie, TOKENS, body).await
    };
    let badges = sender(&cookie, "badges", &lists[0]).await;
    let badges = badges.body["value"].as_str().unwrap();
    let payroll = sender(&cookie, "payroll", &lists[1]).await;
    let payroll = payroll.body["value"].as_str().unwrap();
    let elsewhere = operator(&pool, &app, &other_workspace).await;
    let foreign = sender(&elsewhere, "foreign", &lists[0]).await;
    let unknown = sender(&elsewhere, "foreign", "999999999").await;
    assert_ne!(foreign.status, StatusCode::OK);
    assert_eq!(
        (foreign.status, &foreign.text),
        (unknown.status, &unknown.text)
    );

    let send_list = async |token: &str, list: &str, key: &str, body: &Value| {
        push_to(
            &app,
            token,
            &records_path(list),
            Some(key),
            &body.to_string(),
        )
        .await
    };
    let people = |hours_ago: i64, complete: bool, emails: &[&str]| {
        let records: Vec<Value> = emails
            .iter()
            .enumerate()
            .map(|(at, email)| json!({ "id": at.to_string(), "email": email, "fields": { "active": true } }))
            .collect();
        json!({
            "readAt": timestamp(Utc::now() - Duration::hours(hours_ago)), "complete": complete,
            "expectedCount": records.len(), "records": records,
        })
    };
    let emails = ["ada@example.com", "sam@example.com"];
    let whole = people(9, true, &emails);
    for list in [lists[1].as_str(), "999999999", "none"] {
        let refused = send_list(badges, list, "first", &whole).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text);
        assert_eq!(refused.error(), "scope_not_granted");
    }
    for (token, list) in [(badges, &lists[0]), (payroll, &lists[1])] {
        let sent = send_list(token, list, "first", &whole).await;
        assert_eq!(sent.status, StatusCode::CREATED, "{}", sent.text);
    }
    let created = post(
        &app,
        &cookie,
        CUSTOM_TESTS,
        json!({
            "requestId": "own-lists", "title": "Badge holders are paid",
            "conditions": {
                "source": "custom_list", "sourceList": { "id": lists[0], "name": "" },
                "appliesTo": [], "match": "all",
                "passesWhen": [
                    { "field": "column", "key": "active", "columnType": "yes_no", "operator": "is", "value": "true" },
                ],
                "comparedWith": {
                    "source": "custom_list", "sourceList": { "id": lists[1], "name": "" },
                    "matchBy": "email", "expected": "present", "having": [],
                },
            },
            "controlIds": [],
        }),
    )
    .await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.text);
    let latest = async || {
        evaluate::run_due(&pool).await.unwrap();
        let record = get(
            &app,
            &cookie,
            &format!("{RULES}/custom.badge-holders-are-paid"),
        )
        .await;
        record.body["results"][0]["result"].clone()
    };
    assert_eq!(latest().await, "passed");

    // What is refused leaves the list as it was.
    let mut short = people(1, true, &emails);
    short["expectedCount"] = json!(3);
    for (key, body, status, error) in [
        (
            "first",
            &people(1, true, &emails),
            StatusCode::CONFLICT,
            "idempotency_key_reused",
        ),
        (
            "second",
            &short,
            StatusCode::BAD_REQUEST,
            "record_count_mismatch",
        ),
        (
            "second",
            &people(10, true, &[]),
            StatusCode::CONFLICT,
            "records_older_than_stored",
        ),
        (
            "second",
            &people(1, true, &emails),
            StatusCode::TOO_MANY_REQUESTS,
            "records_sent_too_soon",
        ),
    ] {
        let refused = send_list(payroll, &lists[1], key, body).await;
        assert_eq!(
            (refused.status, refused.error()),
            (status, error),
            "{}",
            refused.text
        );
    }
    let again = send_list(payroll, &lists[1], "first", &whole).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text);
    assert_eq!(latest().await, "passed");

    for (key, hours_ago, complete, emails, result) in [
        ("missing", 8, true, &emails[..1], "failed"),
        ("in-part", 7, false, &emails[..], "insufficient_evidence"),
        ("empty", 6, true, &[], "insufficient_evidence"),
        ("whole", 5, true, &emails[..], "passed"),
    ] {
        sqlx::query(
            "UPDATE custom_lists SET received_at = received_at - interval '1 hour'
             WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
        let sent = send_list(
            payroll,
            &lists[1],
            key,
            &people(hours_ago, complete, emails),
        )
        .await;
        assert_eq!(sent.status, StatusCode::CREATED, "{key}: {}", sent.text);
        assert_eq!(latest().await, result, "{key}");
    }
    // A column that changed its type decides nothing, neither in a filter nor for a pass.
    let mixed = json!({
        "readAt": timestamp(Utc::now() - Duration::hours(4)), "complete": true, "expectedCount": 2,
        "records": [
            { "id": "0", "email": emails[0], "fields": { "active": true, "level": 3 } },
            { "id": "1", "email": emails[1], "fields": { "active": "yes", "level": 1 } },
        ],
    });
    let mixed_sent = send_list(badges, &lists[0], "mixed", &mixed).await;
    assert_eq!(
        mixed_sent.status,
        StatusCode::CREATED,
        "{}",
        mixed_sent.text
    );
    assert_eq!(latest().await, "insufficient_evidence");
    let record = get(
        &app,
        &cookie,
        &format!("{RULES}/custom.badge-holders-are-paid"),
    )
    .await;
    assert_eq!(
        record.body["results"][0]["evaluation"]["changedColumns"],
        json!([{ "name": "active", "listName": "Badge holders", "type": "text" }])
    );
    let active = |kind: &str, operator: &str, value: &str| {
        json!({
            "field": "column", "key": "active", "columnType": kind, "operator": operator, "value": value,
        })
    };
    let level = json!({
        "field": "column", "key": "level", "columnType": "number", "operator": "at_least", "value": "3",
    });
    for (applies_to, passes_when) in [
        (json!([active("yes_no", "is", "true")]), level),
        (json!([]), active("text", "is_not", "no")),
    ] {
        let judged = post(
            &app,
            &cookie,
            &format!("{CUSTOM_TESTS}/preview"),
            json!({ "conditions": {
                "source": "custom_list", "sourceList": { "id": lists[0], "name": "" },
                "appliesTo": applies_to, "match": "all", "passesWhen": [passes_when],
            } }),
        )
        .await;
        let evaluation = &judged.body["evaluation"];
        assert_eq!(
            (&evaluation["passed"], &evaluation["undecided"]),
            (&json!(1), &json!(1)),
            "{}",
            judged.text
        );
    }
    let twice = mixed
        .to_string()
        .replace(r#""active":true"#, r#""active":false,"active":true"#);
    let huge = " ".repeat(2 * 1024 * 1024 + 1);
    for (body, status, error) in [
        (&twice, StatusCode::BAD_REQUEST, "invalid_records"),
        (&huge, StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large"),
    ] {
        let path = records_path(&lists[0]);
        let refused = push_to(&app, badges, &path, Some("refused"), body).await;
        assert_eq!((refused.status, refused.error()), (status, error));
    }

    // A column without any value keeps its type, and one that is left out is named.
    for (key, hours_ago, fields, columns, changed) in [
        (
            "no-values",
            3,
            json!({ "active": null, "level": null, "team": "" }),
            json!([
                { "name": "active", "type": "text" },
                { "name": "level", "type": "number" },
                { "name": "team", "type": null },
            ]),
            Value::Null,
        ),
        (
            "left-out",
            2,
            json!({ "level": 3 }),
            json!([{ "name": "level", "type": "number" }]),
            json!([{ "name": "active", "listName": "Badge holders", "type": null }]),
        ),
    ] {
        sqlx::query(
            "UPDATE custom_lists SET received_at = received_at - interval '1 hour'
             WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
        let body = json!({
            "readAt": timestamp(Utc::now() - Duration::hours(hours_ago)), "complete": true,
            "expectedCount": 1, "records": [{ "id": "0", "email": emails[0], "fields": fields }],
        });
        let sent = send_list(badges, &lists[0], key, &body).await;
        assert_eq!(sent.status, StatusCode::CREATED, "{key}: {}", sent.text);
        latest().await;
        let stored = get(&app, &cookie, LISTS).await;
        assert_eq!(stored.body["lists"][0]["columns"], columns, "{key}");
        let path = format!("{RULES}/custom.badge-holders-are-paid");
        let record = get(&app, &cookie, &path).await;
        let evaluation = &record.body["results"][0]["evaluation"];
        assert_eq!(evaluation["changedColumns"], changed, "{key}");
    }

    // An erased record leaves a list that is no longer whole.
    sqlx::query(
        "DELETE FROM custom_list_records WHERE workspace_id = $1 AND list_id = $2 AND email = $3",
    )
    .bind(&workspace)
    .bind(lists[1].parse::<i64>().unwrap())
    .bind(emails[0])
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(latest().await, "insufficient_evidence");
    let remove = async |cookie: &str, list: &str| {
        let path = format!("{LISTS}/{list}");
        send(
            &app,
            Method::DELETE,
            &path,
            Credentials::Session(cookie),
            None,
        )
        .await
    };
    let used = remove(&cookie, &lists[0]).await;
    assert_eq!(
        (used.status, used.error()),
        (StatusCode::CONFLICT, "custom_list_in_use")
    );
    let foreign = remove(&elsewhere, &lists[0]).await;
    let missing = remove(&elsewhere, "999999999").await;
    assert_eq!(foreign.status, StatusCode::NOT_FOUND);
    assert_eq!(foreign.text, missing.text);

    // A pass stops counting for a control, pinned or as its own test, once the source is
    // disconnected.
    let pinned_check = record.body["results"].as_array().unwrap().last().unwrap()["checkId"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut second = repository_test("create-second", "visibility", "private", &[]);
    second["title"] = json!("Listed repositories are private");
    let second_path = format!("{RULES}/custom.listed-repositories-are-private");
    let created = post(&app, &cookie, CUSTOM_TESTS, second.clone()).await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.text);
    let own = get(&app, &cookie, &second_path).await;
    assert_eq!(own.body["results"][0]["result"], "passed", "{}", own.text);
    let own_check = own.body["results"][0]["checkId"].as_str().unwrap();
    let pinning = pin_to_control(&pool, &workspace, own_check).await;
    let naming = pin_to_control(&pool, &workspace, &pinned_check).await;
    second["requestId"] = json!("name-control");
    second["version"] = json!(1);
    second["controlIds"] = json!([naming]);
    let named = post(
        &app,
        &cookie,
        &format!("{CUSTOM_TESTS}/custom.listed-repositories-are-private/versions"),
        second,
    )
    .await;
    assert_eq!(named.status, StatusCode::OK, "{}", named.text);
    let health = async |control: &str| {
        let list = get(&app, &cookie, "/api/controls").await;
        let controls = list.body["controls"].as_array().unwrap();
        let read = controls.iter().find(|row| row["id"] == control).unwrap();
        let health = &read["health"];
        [&health["passedChecks"], &health["notReportedChecks"]].map(|count| count.as_i64())
    };
    let connected = (health(&pinning).await, health(&naming).await);

    // Without its source a test takes no new version, which would stand on an older result.
    sqlx::query(
        "INSERT INTO connector_inventory
             (workspace_id, provider, resources, updated_by_member_id, disconnected_by_member_id,
              disconnected_at)
         VALUES ($1, 'github', '{}', 'operator', 'operator', now())",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let mut edit = repository_test("edit-disconnected", "archived", "false", &[]);
    edit["version"] = json!(2);
    let refused = post(
        &app,
        &cookie,
        &format!("{CUSTOM_TESTS}/custom.repositories-are-private/versions"),
        edit,
    )
    .await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND, "{}", refused.text);
    let record = get(&app, &cookie, &record_path).await;
    assert_eq!(
        record.body["entry"]["rule"]["version"], 2,
        "{}",
        record.text
    );

    assert_eq!(connected.0, [Some(1), Some(0)]);
    assert_eq!(health(&pinning).await, [Some(0), Some(1)]);
    assert_eq!(
        connected.1[0].unwrap() - health(&naming).await[0].unwrap(),
        1
    );
    // The control's own page counts the same way, and no longer lists the pass it left out.
    let tests = get(&app, &cookie, &format!("/api/controls/{naming}/tests")).await;
    assert_eq!(
        tests.body["health"]["passedChecks"].as_i64(),
        health(&naming).await[0],
        "{}",
        tests.text
    );
    assert_eq!(tests.body["tests"], json!([]));
    assert_eq!(tests.body["testsWithoutResult"], 1);
    // A test that never ran says nothing while its source was never connected; once it is, it is missing.
    sqlx::query(
        "INSERT INTO custom_rules
             (workspace_id, id, title, description, passes_when, fails_when, cadence_hours,
              conditions, control_ids, created_by_member_id, request_id)
         VALUES ($1, 'custom.never-ran', 'Never ran', 'd', 'p', 'f', 24,
                 '{\"source\": \"fleet_devices\"}', ARRAY[$2::bigint], 'operator', 'never-ran')",
    )
    .bind(&workspace)
    .bind(naming.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let without_result = async || {
        get(&app, &cookie, &format!("/api/controls/{naming}/tests"))
            .await
            .body["testsWithoutResult"]
            .clone()
    };
    assert_eq!(without_result().await, 1);
    sqlx::query(
        "INSERT INTO connector_inventory (workspace_id, provider, resources, updated_by_member_id)
         VALUES ($1, 'fleet', '{fleet}', 'operator')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(without_result().await, 2);
    let disconnected = get(&app, &cookie, &second_path).await;
    assert_eq!(disconnected.body["entry"]["state"], "source_disconnected");
    let conditions = repository_test("preview", "archived", "false", &[])["conditions"].clone();
    let preview = async || {
        let path = format!("{CUSTOM_TESTS}/preview");
        post(&app, &cookie, &path, json!({ "conditions": conditions })).await
    };
    let waiting = async || {
        let sources = get(&app, &cookie, &format!("{CUSTOM_TESTS}/sources")).await;
        let named = |list: &str, source: &dyn Fn(&Value) -> bool| {
            sources.body[list].as_array().unwrap().iter().any(source)
        };
        [
            named("sources", &|row| row["source"] == "github_repositories"),
            named("waiting", &|row| row == "github_repositories"),
        ]
    };
    let refused = preview().await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND, "{}", refused.text);
    assert_eq!(waiting().await, [false, false]);

    // Connected again it waits for its next read, and its earlier pass still counts for nothing.
    set_connected(
        &mut pool.acquire().await.unwrap(),
        &workspace,
        Provider::Github,
        true,
        "operator",
    )
    .await
    .unwrap();
    let connected_again = get(&app, &cookie, &second_path).await;
    assert_eq!(connected_again.body["entry"]["state"], "source_waiting");
    assert_eq!(connected_again.body["sourceDisconnectedAt"], Value::Null);
    let refused = preview().await;
    assert_eq!(
        (refused.status, refused.error()),
        (StatusCode::CONFLICT, "source_not_read_yet")
    );
    assert_eq!(waiting().await, [false, true]);
    assert_eq!(health(&pinning).await, [Some(0), Some(1)]);

    // Retiring a failing test closes its task, which no later run could, and none opens again.
    let open = || test_owners::open_for_workspace(&pool, &workspace);
    assert_eq!(open().await.unwrap(), 1);
    let told: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM notification_events
         WHERE workspace_id = $1 AND event_kind = 'assignment' AND actor_member_id IS NULL",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        told, 1,
        "the owner is told about the task the server opened"
    );
    let retired = retire(&app, &cookie, "custom.repositories-are-private", "retire").await;
    assert_eq!(retired.status, StatusCode::OK, "{}", retired.text);
    assert_eq!(open().await.unwrap(), 0);
    let tasks: Vec<(Option<String>, bool)> = sqlx::query_as(
        "SELECT closure_note, verified_at IS NOT NULL FROM remediation_tasks
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(tasks, [(Some("The test was retired.".to_owned()), true)]);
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
    // A reviewer given a result of a test on connected data does not learn its controls or owner.
    collect(&pool, &workspace, Some(&[("api", json!({}))])).await;
    let mut test = repository_test("create", "visibility", "private", &[&control]);
    test["ownerMemberId"] = json!("operator");
    let created = post(&app, &cookie, CUSTOM_TESTS, test).await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.text);
    let test_path = format!("{RULES}/custom.repositories-are-private");
    let record = get(&app, &cookie, &test_path).await;
    assert_eq!(record.body["checkedControls"][0]["controlId"], control);
    assert_eq!(record.body["owner"]["person"]["id"], "operator");
    let check = record.body["results"][0]["checkId"].as_str().unwrap();
    select_for_reviewer(&pool, &workspace, "reviewer", check).await;
    let record = get(&app, &reviewer, &test_path).await;
    assert_eq!(record.status, StatusCode::OK, "{}", record.text);
    assert_eq!(record.body["checkedControls"], json!([]));
    assert!(record.body["owner"].is_null(), "{}", record.text);
    assert_eq!(record.body["entry"]["rule"]["controlIds"], json!([]));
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

    // Nor does its test on connected data, or a control of it.
    collect(&pool, &owner_workspace, Some(&[("api", json!({}))])).await;
    collect(&pool, &workspace, Some(&[("api", json!({}))])).await;
    let created = post(
        &app,
        &owner,
        CUSTOM_TESTS,
        repository_test("create", "visibility", "private", &[]),
    )
    .await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.text);
    let check = connector_check(&pool, &owner_workspace, "2026-07-01T10:00:00Z").await;
    let foreign_control = pin_to_control(&pool, &owner_workspace, &check).await;
    let mut answers = Vec::new();
    for (rule, request) in [
        ("custom.repositories-are-private", "edit-foreign-test"),
        ("custom.no-such-test", "edit-missing-test"),
    ] {
        let mut body = repository_test(request, "archived", "false", &[]);
        body["version"] = json!(1);
        let path = format!("{CUSTOM_TESTS}/{rule}/versions");
        answers.push(post(&app, &cookie, &path, body).await);
    }
    for (control, request) in [
        (foreign_control.as_str(), "foreign-control"),
        ("999999999999", "missing-control"),
    ] {
        let body = repository_test(request, "archived", "false", &[control]);
        answers.push(post(&app, &cookie, CUSTOM_TESTS, body).await);
    }
    for answer in &answers {
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{}", answer.text);
        assert_eq!(answer.text, missing.text);
    }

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
            server: None,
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

/// A workspace with a result pushed for rule A and a GitHub check, both inside January 2026.
struct Pushed {
    app: Router,
    workspace: String,
    cookie: String,
    reviewer: String,
    pushed: String,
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
    connector_check(&pool, &workspace, "2026-01-12T00:00:00Z").await;
    Pushed {
        pushed: pushed.body["resultId"].as_str().unwrap().to_owned(),
        app,
        workspace,
        cookie,
        reviewer,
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
    let large = "a".repeat(open_compliance_core::limits::BODY_LIMIT_64K);
    for (coverage, status, answer) in [
        (
            json!({ "state": "complete", "reason": "Two shards timed out." }),
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_result", "field": "coverage.reason", "problem": "unknown"}),
        ),
        (
            json!({ "state": "incomplete", "reason": 7 }),
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_result", "field": "coverage.reason", "problem": "invalid"}),
        ),
        (
            json!({ "state": "incomplete", "reason": large }),
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({"error": "payload_too_large"}),
        ),
    ] {
        let refused = push_value(
            &app,
            &value,
            RULE_A,
            "refused-coverage",
            &result("orders-db", "passed", Some(coverage), 1),
        )
        .await;
        assert_eq!((refused.status, refused.body), (status, answer));
    }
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
        assert_eq!(
            refused.body,
            json!({"error": "invalid_result", "field": "observedAt", "problem": "invalid"}),
            "{observed_at}"
        );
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
