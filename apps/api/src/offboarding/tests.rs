use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{DateTime, Days, Duration, NaiveDate, NaiveTime, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::Preset,
    control_register::tests::{ORIGIN, sign_in},
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const OFFBOARDING: &str = "/api/program/offboarding";
const GOOGLE_RULE: &str = "google-workspace.leavers-suspended";

struct Fixture {
    pool: PgPool,
    app: Router,
    workspace: String,
    /// Priya: compliance manager, who reads leavers and confirms removals.
    priya: String,
    /// Sam: a participant.
    sam: String,
    /// Rita: an outside reviewer.
    rita: String,
}

fn router(pool: &PgPool) -> Router {
    crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    )
}

async fn member(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    id: &str,
    name: &str,
    role: Role,
    presets: &[Preset],
) -> String {
    let cookie = sign_in(pool, app, workspace, id, role).await;
    if role == Role::Operator {
        sqlx::query(
            "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(workspace)
        .bind(id)
        .bind(presets)
        .execute(pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name, contact_email)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (workspace_id, member_id)
         DO UPDATE SET display_name = EXCLUDED.display_name, contact_email = EXCLUDED.contact_email",
    )
    .bind(workspace)
    .bind(id)
    .bind(name)
    .bind(format!("{id}@example.com"))
    .execute(pool)
    .await
    .unwrap();
    cookie
}

async fn fixture() -> Fixture {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let priya = member(
        &pool,
        &app,
        &workspace,
        "priya",
        "Priya Shah",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let sam = member(
        &pool,
        &app,
        &workspace,
        "sam",
        "Sam Ito",
        Role::Participant,
        &[],
    )
    .await;
    let rita = member(
        &pool,
        &app,
        &workspace,
        "rita",
        "Rita Auditor",
        Role::Reviewer,
        &[],
    )
    .await;
    Fixture {
        pool,
        app,
        workspace,
        priya,
        sam,
        rita,
    }
}

async fn send(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::COOKIE, cookie)
        .header(header::ORIGIN, ORIGIN);
    if body.is_some() {
        request = request.header(header::CONTENT_TYPE, "application/json");
    }
    let response = app
        .clone()
        .oneshot(
            request
                .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, bytes.to_vec())
}

fn json_of(bytes: &[u8]) -> Value {
    if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(bytes).unwrap()
    }
}

fn today() -> NaiveDate {
    Utc::now().date_naive()
}

fn at(day: NaiveDate, hours: i64) -> DateTime<Utc> {
    day.and_time(NaiveTime::MIN).and_utc() + Duration::hours(hours)
}

impl Fixture {
    async fn get(&self, path: &str, cookie: &str) -> (StatusCode, Value) {
        let (status, bytes) = send(&self.app, Method::GET, path, cookie, None).await;
        (status, json_of(&bytes))
    }

    async fn write(
        &self,
        method: Method,
        path: &str,
        cookie: &str,
        member: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut payload = json!({ "workspaceId": self.workspace, "memberId": member });
        payload
            .as_object_mut()
            .unwrap()
            .extend(body.as_object().unwrap().clone());
        let (status, bytes) = send(&self.app, method, path, cookie, Some(payload)).await;
        (status, json_of(&bytes))
    }

    async fn post(
        &self,
        path: &str,
        cookie: &str,
        member: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        self.write(Method::POST, path, cookie, member, body).await
    }

    /// A person of the HR roster who left on `left_on`, with their departure. Returns the
    /// departure ID.
    async fn leaver(&self, name: &str, hr_id: &str, email: &str, left_on: NaiveDate) -> i64 {
        let person: i64 = sqlx::query_scalar(
            "INSERT INTO policy_directory_people
                 (workspace_id, external_ref, display_name, email, active, joined_on, left_on, left_at)
             VALUES ($1, $2, $3, $4, false, $5, $6, $7)
             RETURNING id",
        )
        .bind(&self.workspace)
        .bind(format!("rippling:{hr_id}"))
        .bind(name)
        .bind(email)
        .bind(left_on - Days::new(400))
        .bind(left_on)
        .bind(at(left_on, 12))
        .fetch_one(&self.pool)
        .await
        .unwrap();
        sqlx::query_scalar(
            "INSERT INTO policy_directory_person_departures
                 (workspace_id, person_id, left_on, left_at, reason)
             VALUES ($1, $2, $3, $4, 'Left in the HR roster')
             RETURNING id",
        )
        .bind(&self.workspace)
        .bind(person)
        .bind(left_on)
        .bind(at(left_on, 12))
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    /// A recorded run of the Google Workspace leaver rule that finished at `finished`, listing the
    /// HR person `hr_id` with standing `order`.
    async fn run(&self, finished: DateTime<Utc>, complete: bool, listed: &[(u8, &str)]) -> String {
        let facts: Vec<_> = listed
            .iter()
            .map(|(order, id)| (format!("who-left-{order}-{id}"), "Leaver", "Leaver"))
            .collect();
        self.connector_run(finished, complete, "google_workspace", GOOGLE_RULE, &facts)
            .await
    }

    async fn connector_run(
        &self,
        finished: DateTime<Utc>,
        complete: bool,
        provider: &str,
        rule: &str,
        facts: &[(String, &str, &str)],
    ) -> String {
        let check = format!("{rule}-{}", access::random_token().unwrap());
        sqlx::query(
            "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
             VALUES ($1, $2, 'Accounts of people who left are suspended', 'Leavers', 'example.com', $3,
                     'passed', 'statement')",
        )
        .bind(&self.workspace)
        .bind(&check)
        .bind(finished)
        .execute(&self.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO connector_check_records
                 (workspace_id, check_id, provider, rule_id, rule_version, target_id, target_name,
                  coverage, coverage_reasons, record)
             VALUES ($1, $2, $6, $3, $3 || '@2', 'C0example', 'example.com', $4, $5,
                     '{}'::jsonb)",
        )
        .bind(&self.workspace)
        .bind(&check)
        .bind(rule)
        .bind(if complete { "complete" } else { "partial" })
        .bind(if complete {
            Vec::<String>::new()
        } else {
            vec!["pagination_gap".to_owned()]
        })
        .bind(provider)
        .execute(&self.pool)
        .await
        .unwrap();
        for (key, label, detail) in facts {
            sqlx::query(
                "INSERT INTO observations (workspace_id, id, check_id, label, detail, recorded_at, source)
                 VALUES ($1, $2, $3, $5, $6, $4, 'Rippling')",
            )
            .bind(&self.workspace)
            .bind(format!("{check}:{key}"))
            .bind(&check)
            .bind(finished)
            .bind(label)
            .bind(detail)
            .execute(&self.pool)
            .await
            .unwrap();
        }
        check
    }

    async fn record(&self, departure: i64) -> Value {
        let (status, body) = self
            .get(&format!("{OFFBOARDING}/{departure}"), &self.priya)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["record"].clone()
    }
}

fn google_item(record: &Value) -> &Value {
    record["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["kind"] == "connector")
        .expect("a connected system")
}

async fn historical_leaver_evidence_survives_the_shared_key_transition() {
    let fixture = fixture().await;
    let left = today() - Days::new(10);
    let departure = fixture
        .leaver("Lena Ortiz", "P-1", "lena@example.com", left)
        .await;
    let other = fixture
        .leaver("Alex Lee", "p-1", "alex@example.com", left)
        .await;
    for (provider, rule, key, label, detail) in [
        (
            "supabase",
            "supabase-org-leavers-removed",
            "leaver-3-12-P-1",
            "Removed",
            "Absent",
        ),
        (
            "netlify",
            "netlify-leavers-removed",
            "leaver-3-P-1",
            "Removed",
            "Absent",
        ),
        (
            "vercel",
            "vercel-leavers-removed",
            "leaver-3-rippling:P-1",
            "Removed",
            "Absent",
        ),
        (
            "heroku",
            "heroku-leavers-removed",
            "ok-leaver-removed-P-1",
            "Leaver removed",
            "Absent",
        ),
        (
            "render",
            "render-leavers-removed",
            "leaver-P-1",
            "Leaver inactive",
            "Absent",
        ),
        (
            "mongodb_atlas",
            "mongodb-atlas-leavers-removed",
            "leaver-p-1",
            "Leaver standing: NoAccount",
            "HR leaver P-1 (lena@example.com, end_date=None, source=Rippling): no matching Atlas account.",
        ),
        (
            "onepassword",
            "onepassword-enrolment-and-leavers",
            "person-P-1",
            "Person lena@example.com",
            "HR status Leaver; matched no matched 1Password account. Leaver has no 1Password vault account.",
        ),
    ] {
        fixture
            .connector_run(
                at(left, 2),
                true,
                provider,
                rule,
                &[(key.to_owned(), label, detail)],
            )
            .await;
        fixture
            .connector_run(
                at(left, 4),
                true,
                provider,
                rule,
                &[
                    ("who-left-3-P-1".to_owned(), "Removed", "Removed"),
                    ("who-left-0-p-1".to_owned(), "Active", "Still active"),
                ],
            )
            .await;
    }
    let record = fixture.record(departure).await;
    let items = record["items"].as_array().unwrap();
    assert_eq!(items.len(), 7, "{record}");
    for item in items {
        assert_eq!(
            item["observedAt"]
                .as_str()
                .unwrap()
                .parse::<DateTime<Utc>>()
                .unwrap(),
            at(left, 2),
            "{item}"
        );
    }
    for item in fixture.record(other).await["items"].as_array().unwrap() {
        assert_eq!(item["removedOn"], Value::Null, "{item}");
        assert_eq!(item["evidence"], "still_active", "{item}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn an_account_suspended_two_hours_after_the_end_date_is_removed_on_time() {
    let fixture = fixture().await;
    let left_on = today() - Days::new(10);
    let departure = fixture
        .leaver("Lena Ortiz", "1001", "lena@example.com", left_on)
        .await;
    let check = fixture.run(at(left_on, 2), true, &[(3, "1001")]).await;

    let record = fixture.record(departure).await;
    assert_eq!(record["leftOn"], left_on.to_string());
    assert_eq!(record["deadlineOn"], (left_on + Days::new(1)).to_string());
    assert_eq!(record["state"], "on_time");
    let item = google_item(&record);
    assert_eq!(item["state"], "on_time");
    assert_eq!(item["evidence"], "observed");
    assert_eq!(item["name"], "Google Workspace");
    assert_eq!(item["targetName"], "example.com");
    assert_eq!(item["observedCheckId"], check);
    assert_eq!(
        item["observedAt"]
            .as_str()
            .unwrap()
            .parse::<DateTime<Utc>>()
            .unwrap(),
        at(left_on, 2)
    );
    // Evidence a connector recorded under an older shared key still counts, in a workspace of its own.
    historical_leaver_evidence_survives_the_shared_key_transition().await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn an_account_still_active_after_the_deadline_is_overdue_and_stays_late_once_suspended() {
    let fixture = fixture().await;
    let left_on = today() - Days::new(10);
    let departure = fixture
        .leaver("Omar Haddad", "1002", "omar@example.com", left_on)
        .await;
    // Before the end date the account is gone: that run does not count.
    fixture.run(at(left_on, -30), true, &[(3, "1002")]).await;
    fixture.run(at(left_on, 72), true, &[(0, "1002")]).await;

    let record = fixture.record(departure).await;
    assert_eq!(record["state"], "overdue");
    let item = google_item(&record);
    assert_eq!(item["evidence"], "still_active");
    assert_eq!(
        item["lastActiveAt"]
            .as_str()
            .unwrap()
            .parse::<DateTime<Utc>>()
            .unwrap(),
        at(left_on, 72)
    );

    fixture.run(at(left_on, 120), true, &[(3, "1002")]).await;
    let record = fixture.record(departure).await;
    assert_eq!(record["state"], "late");
    let item = google_item(&record);
    assert_eq!(item["state"], "late");
    assert_eq!(item["evidence"], "observed");
    assert_eq!(item["removedOn"], (left_on + Days::new(5)).to_string());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn an_incomplete_run_proves_nothing() {
    let fixture = fixture().await;
    let left_on = today();
    let departure = fixture
        .leaver("Ines Duarte", "1003", "ines@example.com", left_on)
        .await;
    fixture.run(at(left_on, 1), false, &[(3, "1003")]).await;

    let record = fixture.record(departure).await;
    let item = google_item(&record);
    assert_eq!(item["evidence"], "not_verified");
    assert_eq!(item["state"], "open");
    assert_eq!(item["removedOn"], Value::Null);
    assert_eq!(record["state"], "open");

    let path = format!("{OFFBOARDING}/{departure}/confirmations");
    let mut input = json!({"itemKey": item["key"], "removedOn": left_on, "reference": ""});
    let (status, _) = fixture
        .post(&path, &fixture.priya, "priya", input.clone())
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    input["reference"] = json!("IT-101");
    let (status, body) = fixture.post(&path, &fixture.priya, "priya", input).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(google_item(&body["record"])["evidence"], "confirmed");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_manual_system_needs_a_confirmer_other_than_the_leaver_and_a_reference() {
    let fixture = fixture().await;
    let left_on = today() - Days::new(3);
    // Lena left, and still signs in with the same contact email.
    let lena = member(
        &fixture.pool,
        &fixture.app,
        &fixture.workspace,
        "lena",
        "Lena Ortiz",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let departure = fixture
        .leaver("Lena Ortiz", "1004", "lena@example.com", left_on)
        .await;
    let (status, created) = fixture
        .post(
            &format!("{OFFBOARDING}/systems"),
            &fixture.priya,
            "priya",
            json!({ "name": "Payroll portal", "kind": "system" }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let system = created["system"]["id"].as_str().unwrap().to_owned();
    let (status, _) = fixture
        .post(
            &format!("{OFFBOARDING}/systems"),
            &fixture.priya,
            "priya",
            json!({ "name": "payroll PORTAL", "kind": "shared_account" }),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let record = fixture.record(departure).await;
    let item = record["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["key"] == format!("system:{system}"))
        .unwrap();
    assert_eq!(item["state"], "overdue");
    assert_eq!(item["evidence"], "not_verified");

    let path = format!("{OFFBOARDING}/{departure}/confirmations");
    let confirm = |reference: &str, day: NaiveDate| {
        json!({
            "itemKey": format!("system:{system}"),
            "removedOn": day.to_string(),
            "reference": reference,
        })
    };
    let (status, body) = fixture
        .post(&path, &fixture.priya, "priya", confirm("   ", left_on))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) = fixture
        .post(&path, &lena, "lena", confirm("IT-881", left_on))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "offboarding_self_confirmation");
    let (status, body) = fixture
        .post(
            &path,
            &fixture.priya,
            "priya",
            confirm("IT-881", today() + Days::new(1)),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "offboarding_removal_date_invalid");

    // Proof is an evidence document of this workspace: another workspace's reads like a missing one.
    let other = self::fixture().await;
    let mut documents = Vec::new();
    for workspace in [&fixture.workspace, &other.workspace] {
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO evidence_documents
                 (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
             VALUES ($1, 'Payroll portal user list', 'confidential', 'priya', 'priya', 'proof-1')
             RETURNING id",
        )
        .bind(workspace)
        .fetch_one(&fixture.pool)
        .await
        .unwrap();
        documents.push(id.to_string());
    }
    let with_proof = |document: &str| {
        let mut body = confirm("IT-881", left_on);
        body["documentIds"] = json!([document]);
        body
    };
    let (status, foreign) = fixture
        .post(&path, &fixture.priya, "priya", with_proof(&documents[1]))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{foreign}");
    let (status, missing) = fixture
        .post(&path, &fixture.priya, "priya", with_proof("999999999999"))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(foreign, missing);

    let (status, body) = fixture
        .post(&path, &fixture.priya, "priya", with_proof(&documents[0]))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let item = body["record"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["key"] == format!("system:{system}"))
        .unwrap()
        .clone();
    assert_eq!(item["state"], "on_time");
    assert_eq!(item["evidence"], "confirmed");
    assert_eq!(item["confirmation"]["reference"], "IT-881");
    assert_eq!(
        item["confirmation"]["documents"],
        json!([{ "id": documents[0], "title": "Payroll portal user list" }])
    );
    // Nothing is overdue any more, so the leaver is not in the work queue.
    let overdue_items = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM offboarding_overdue_items WHERE workspace_id = $1 AND departure_id = $2",
        )
        .bind(&fixture.workspace)
        .bind(departure)
        .fetch_one(&fixture.pool)
        .await
        .unwrap()
    };
    assert_eq!(overdue_items().await, 0);
    assert_eq!(item["confirmation"]["confirmedBy"]["id"], "priya");
    assert_eq!(
        item["confirmation"]["confirmedBy"]["displayName"],
        "Priya Shah"
    );
    let (status, body) = fixture
        .post(&path, &fixture.priya, "priya", confirm("IT-882", left_on))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "offboarding_already_confirmed");

    let confirmation = item["confirmation"]["id"].as_str().unwrap();
    let (status, body) = fixture
        .post(
            &format!("{path}/{confirmation}/withdraw"),
            &fixture.priya,
            "priya",
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["record"]["state"], "overdue");

    // Overdue again: the leaver is work for program management, and the overdue item is announced
    // once however often the records are swept.
    assert_eq!(overdue_items().await, 1);
    crate::offboarding::sweep_workspace(&fixture.pool, &fixture.workspace)
        .await
        .unwrap();
    let (status, queue) = fixture.get("/api/my-work", &fixture.priya).await;
    assert_eq!(status, StatusCode::OK, "{queue}");
    let rows: Vec<&Value> = queue["groups"]["overdue"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["kind"] == "offboarding_overdue")
        .collect();
    assert_eq!(rows.len(), 1, "{queue}");
    assert_eq!(rows[0]["id"], departure.to_string());
    assert_eq!(rows[0]["title"], "Lena Ortiz");
    let (status, queue) = fixture.get("/api/my-work", &fixture.sam).await;
    assert_eq!(status, StatusCode::OK, "{queue}");
    assert!(
        !queue.to_string().contains("offboarding_overdue"),
        "{queue}"
    );
    let announced: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM notification_events
         WHERE workspace_id = $1 AND event_kind = 'offboarding_overdue' AND target_id = $2",
    )
    .bind(&fixture.workspace)
    .bind(departure.to_string())
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    assert_eq!(announced, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn the_population_of_a_period_lists_every_leaver_and_exports_it() {
    let fixture = fixture().await;
    let base = today() - Days::new(40);
    let early = fixture
        .leaver("Ada Early", "2001", "ada@example.com", base)
        .await;
    let inside = fixture
        .leaver("Bo Inside", "2002", "bo@example.com", base + Days::new(10))
        .await;
    let open = fixture
        .leaver("Cy Open", "2003", "cy@example.com", base + Days::new(20))
        .await;
    fixture
        .run(at(base + Days::new(10), 3), true, &[(3, "2002")])
        .await;

    let from = base + Days::new(5);
    let to = base + Days::new(25);
    let (status, page) = fixture
        .get(
            &format!("{OFFBOARDING}?from={from}&to={to}"),
            &fixture.priya,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let ids: Vec<&str> = page["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| record["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [open.to_string(), inside.to_string()]);
    assert!(!ids.contains(&early.to_string().as_str()));
    assert_eq!(page["summary"]["leavers"], 2);
    assert_eq!(page["summary"]["onTime"], 1);
    assert_eq!(page["summary"]["overdue"], 1);
    assert_eq!(page["settings"]["removalDays"], 1);
    assert_eq!(page["settings"]["isDefault"], true);
    assert_eq!(page["connectors"][0]["provider"], "google_workspace");

    let (status, page) = fixture
        .get(
            &format!("{OFFBOARDING}?from={from}&to={to}&state=unresolved"),
            &fixture.priya,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["total"], 1);
    assert_eq!(page["records"][0]["id"], open.to_string());

    let (status, body) = fixture
        .get(
            &format!("{OFFBOARDING}?from={to}&to={from}"),
            &fixture.priya,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "offboarding_period_invalid");

    let (status, bytes) = send(
        &fixture.app,
        Method::GET,
        &format!("{OFFBOARDING}/export?from={from}&to={to}"),
        &fixture.priya,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let text = String::from_utf8(bytes).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines[0].starts_with("Leaver,Email,Department,End date,Deadline"));
    assert_eq!(lines.len(), 3, "{text}");
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("Bo Inside,") && line.contains("Removed on time"))
    );
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("Cy Open,") && line.contains("Overdue"))
    );

    // The removal days follow the setting.
    let (status, body) = fixture
        .write(
            Method::PUT,
            &format!("{OFFBOARDING}/settings"),
            &fixture.priya,
            "priya",
            json!({ "removalDays": 31 }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "offboarding_removal_days_invalid");
    let (status, _) = fixture
        .write(
            Method::PUT,
            &format!("{OFFBOARDING}/settings"),
            &fixture.priya,
            "priya",
            json!({ "removalDays": 30 }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let record = fixture.record(open).await;
    assert_eq!(record["deadlineOn"], (base + Days::new(50)).to_string());
    assert_eq!(record["state"], "open");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn participants_and_auditors_cannot_read_leavers_and_other_workspaces_read_as_missing() {
    let fixture = fixture().await;
    let departure = fixture
        .leaver("Dee Private", "3001", "dee@example.com", today())
        .await;
    for cookie in [&fixture.sam, &fixture.rita] {
        let (status, body) = fixture.get(OFFBOARDING, cookie).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "role_not_allowed");
        let (status, _) = fixture
            .get(&format!("{OFFBOARDING}/{departure}"), cookie)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    let other = self::fixture().await;
    let (status, missing) = other
        .get(&format!("{OFFBOARDING}/999999999999"), &other.priya)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, foreign) = other
        .get(&format!("{OFFBOARDING}/{departure}"), &other.priya)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(foreign, missing);
    let (status, _) = other
        .post(
            &format!("{OFFBOARDING}/{departure}/confirmations"),
            &other.priya,
            "priya",
            json!({ "itemKey": "system:1", "removedOn": today().to_string(), "reference": "x" }),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, page) = other.get(OFFBOARDING, &other.priya).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["total"], 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn checklist_owner_eligibility_follows_custom_program_management() {
    let f = fixture().await;
    let admin = member(
        &f.pool,
        &f.app,
        &f.workspace,
        "admin",
        "Alex Example",
        Role::Operator,
        &[Preset::Administrator, Preset::ComplianceManager],
    )
    .await;
    member(
        &f.pool,
        &f.app,
        &f.workspace,
        "dana",
        "Dana Example",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let roles = "/api/workspace/roles";
    let (status, catalog) = f
        .post(
            roles,
            &admin,
            "admin",
            json!({
                "requestId": "create-leads",
                "change": {
                    "action": "create", "name": "Program leads",
                    "grants": [{"capability": "program_management", "reach": "workspace"}]
                }
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{catalog}");
    let role = &catalog["roles"][0]["id"];
    let assignment = |action: &str| {
        json!({
            "requestId": action,
            "change": {"action": action, "member": "dana", "id": role}
        })
    };
    let (status, body) = f.post(roles, &admin, "admin", assignment("assign")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = f
        .post(
            &format!("{OFFBOARDING}/systems"),
            &f.priya,
            "priya",
            json!({
                "kind": "checklist", "name": "Laptop", "ownerMemberId": "dana",
                "dueOffsetDays": 5, "evidenceRequired": true
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["system"]["ownerEligible"], true);

    // The task must predate the departure, regardless of the current time of day.
    let left_on = today();
    sqlx::query("UPDATE offboarding_systems SET created_at = $2 WHERE workspace_id = $1")
        .bind(&f.workspace)
        .bind(at(left_on, 0))
        .execute(&f.pool)
        .await
        .unwrap();
    let departure = f
        .leaver("Lee Example", "1042", "lee@example.com", left_on)
        .await;
    for eligible in [true, false] {
        if !eligible {
            let (status, body) = f.post(roles, &admin, "admin", assignment("remove")).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        let (status, page) = f.get(OFFBOARDING, &f.priya).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let record = f.record(departure).await;
        for item in [&page["systems"][0], &record["items"][0]] {
            assert_eq!(item["owner"]["id"], "dana");
            assert_eq!(item["ownerEligible"], eligible);
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn checklist_owners_evidence_and_incomplete_filter_follow_each_item() {
    let f = fixture().await;
    let left_on = today() - Days::new(3);
    let departure = f
        .leaver("Lee Example", "1042", "lee@example.com", left_on)
        .await;
    let systems = format!("{OFFBOARDING}/systems");
    let task = |name: &str, owner: &str, days: i32, required: bool| {
        json!({
            "kind": "checklist", "name": name, "ownerMemberId": owner,
            "dueOffsetDays": days, "evidenceRequired": required
        })
    };
    let (status, _) = f
        .post(
            &systems,
            &f.priya,
            "priya",
            json!({"name": "HR", "kind": "connector"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let other = fixture().await;
    member(
        &other.pool,
        &other.app,
        &other.workspace,
        "elsewhere",
        "Alex Example",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let missing = f
        .post(
            &systems,
            &f.priya,
            "priya",
            task("Laptop", "absent", 0, false),
        )
        .await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    for owner in ["elsewhere", "sam", "rita"] {
        let result = f
            .post(&systems, &f.priya, "priya", task("Laptop", owner, 0, false))
            .await;
        assert_eq!(result, missing);
    }
    member(
        &f.pool,
        &f.app,
        &f.workspace,
        "alex",
        "Alex Example",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let mut keys = Vec::new();
    for input in [
        task("Laptop", "alex", 0, false),
        task("Badge", "priya", 365, true),
    ] {
        let (status, body) = f.post(&systems, &f.priya, "priya", input).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let system = &body["system"];
        assert_eq!(system["ownerEligible"], true);
        keys.push(format!("system:{}", system["id"].as_str().unwrap()));
    }
    let path = format!("{OFFBOARDING}/{departure}/confirmations");
    let completion = |key: &str| json!({ "itemKey": key, "removedOn": today(), "reference": " " });
    assert_eq!(f.record(departure).await["items"], json!([]));
    let (status, _) = f.post(&path, &f.priya, "priya", completion(&keys[0])).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    sqlx::query(
        "UPDATE workspace_members SET presets = $2 WHERE workspace_id = $1 AND member_id = 'alex'",
    )
    .bind(&f.workspace)
    .bind(vec![Preset::Contributor])
    .execute(&f.pool)
    .await
    .unwrap();

    // Simulate definitions that were in force before this departure.
    sqlx::query("UPDATE offboarding_systems SET created_at = $2 WHERE workspace_id = $1")
        .bind(&f.workspace)
        .bind(at(left_on, 0))
        .execute(&f.pool)
        .await
        .unwrap();
    for change in [
        "UPDATE offboarding_systems SET due_offset_days = 366 WHERE workspace_id = $1",
        "UPDATE offboarding_systems SET owner_member_id = NULL WHERE workspace_id = $1",
    ] {
        let error = sqlx::query(change)
            .bind(&f.workspace)
            .execute(&f.pool)
            .await
            .unwrap_err();
        assert_eq!(
            error.as_database_error().unwrap().code().as_deref(),
            Some("23514")
        );
    }
    // An insert cannot bypass the required task's evidence rule by changing the flag.
    let error = sqlx::query(
        "INSERT INTO offboarding_confirmations
            (workspace_id, departure_id, system_id, removed_on, reference,
             confirmed_by_member_id, evidence_required)
         SELECT workspace_id, $2, id, $3, '', 'priya', false FROM offboarding_systems
         WHERE workspace_id = $1 AND name = 'Badge'",
    )
    .bind(&f.workspace)
    .bind(departure)
    .bind(today())
    .execute(&f.pool)
    .await
    .unwrap_err();
    assert!(
        error
            .as_database_error()
            .unwrap()
            .is_foreign_key_violation()
    );

    let (status, _) = f.post(&path, &f.priya, "priya", completion(&keys[1])).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = f.post(&path, &f.priya, "priya", completion(&keys[0])).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["record"]["state"], "late");
    let laptop = body["record"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["name"] == "Laptop")
        .unwrap();
    assert_eq!(laptop["owner"]["displayName"], "Alex Example");
    assert_eq!(laptop["ownerEligible"], false);
    let (status, page) = f
        .get(&format!("{OFFBOARDING}?state=unresolved"), &f.priya)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["total"], 1);
    assert_eq!(page["records"][0]["counts"]["open"], 1);
}
