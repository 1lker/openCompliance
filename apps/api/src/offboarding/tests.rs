use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{DateTime, Days, Duration, NaiveDate, NaiveTime, Utc};
use open_compliance_connectors::{
    connector_contract::Provider,
    device_roster::{self, Device, DevicePosture, Platform, Roster},
};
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
const NEW_HIRES: &str = "/api/program/new-hires";
const OKTA_RULE: &str = "okta.leavers-deactivated";
const GOOGLE_RULE: &str = "google-workspace.leavers-suspended";
const BACKGROUND_CHECK_RULE: &str = "people-joins-background-check-before-start";
const AWS_RULE: &str = "aws-identity-center-leavers-deactivated";
/// An AWS account read beside the connection's own one.
const ADDED_AWS_ACCOUNT: &str = "444455556666";
/// The connection's own account, and the one its settings name later.
const AWS_ACCOUNT: &str = "111122223333";
const NEW_AWS_ACCOUNT: &str = "777788889999";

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
    /// Brings the directory in line with an HR roster that lists Noor with this first day.
    async fn sync_noor(&self, start: NaiveDate) {
        let roster = json!({ "asOf": Utc::now(), "complete": true, "people": [{
            "id": "3", "status": "active", "sourceStatus": "ACTIVE", "startDate": start,
            "endDate": null, "workEmail": "noor@example.com", "managerId": null,
            "department": "Engineering", "title": "Engineer",
        }]});
        sqlx::query(
            "INSERT INTO hr_rosters (workspace_id, provider, as_of, complete, roster)
             VALUES ($1, 'rippling', statement_timestamp(), true, $2)
             ON CONFLICT (workspace_id, provider) DO UPDATE SET roster = EXCLUDED.roster",
        )
        .bind(&self.workspace)
        .bind(roster)
        .execute(&self.pool)
        .await
        .unwrap();
        let (status, body) = self
            .post(
                "/api/program/policy-audience/people/sync",
                &self.priya,
                "priya",
                json!({ "requestId": format!("sync-{start}") }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// One read of a device manager: Noor's laptop, and Priya's once she has one.
    async fn read_laptops(&self, days_ago: i64, complete: bool, noor: bool, priya: Option<bool>) {
        let as_of = Utc::now() - Duration::days(days_ago);
        let laptops: Vec<_> = [("noor", Some(noor)), ("priya", priya)]
            .into_iter()
            .filter_map(|(name, encrypted)| Some((name, encrypted?)))
            .collect();
        let roster = Roster {
            as_of,
            complete,
            devices: laptops
                .iter()
                .map(|(name, _)| Device {
                    id: (*name).to_owned(),
                    serial_number: None,
                    hostname: Some(format!("{name}-laptop")),
                    entra_device_id: None,
                    platform: Platform::Macos,
                    source_platform: Some("macOS".to_owned()),
                })
                .collect(),
        };
        let postures: Vec<_> = laptops
            .iter()
            .map(|(name, encrypted)| DevicePosture {
                device_id: (*name).to_owned(),
                user_email: Some(format!("{name}@example.com")),
                disk_encrypted: Some(*encrypted),
                screen_lock: None,
                firewall: None,
                antivirus: None,
                reportable: Vec::new(),
                outdated: Vec::new(),
                needs_setup: Vec::new(),
                left_out: Vec::new(),
                os_version: None,
                last_seen_at: Some(as_of),
            })
            .collect();
        let mut tx = self.pool.begin().await.unwrap();
        device_roster::record_with_postures(
            &mut tx,
            &self.workspace,
            Provider::Intune,
            &roster,
            &postures,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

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
        self.connector_run(
            "C0example",
            finished,
            complete,
            "google_workspace",
            GOOGLE_RULE,
            &facts,
        )
        .await
    }

    async fn connector_run(
        &self,
        target: &str,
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
             VALUES ($1, $2, $6, $3, $3 || '@2', $7, 'example.com', $4, $5,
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
        .bind(target)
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
        .find(|item| item["provider"] == "google_workspace")
        .expect("a connected system")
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
    // An added AWS account is no further system to confirm: the record could never be complete.
    fixture
        .connector_run(
            ADDED_AWS_ACCOUNT,
            at(left_on, 1),
            true,
            "aws",
            AWS_RULE,
            &[],
        )
        .await;
    let systems = async || {
        let record = fixture.record(departure).await;
        let items = record["items"].as_array().unwrap();
        items
            .iter()
            .filter(|item| item["kind"] == "connector")
            .count()
    };
    assert_eq!(systems().await, 2);
    sqlx::query(
        "INSERT INTO aws_accounts
             (workspace_id, account_id, name, role_arn, external_id, added_by_member_id)
         VALUES ($1, $2, 'Production', 'arn:aws:iam::' || $2 || ':role/read', 'external', 'priya')",
    )
    .bind(&fixture.workspace)
    .bind(ADDED_AWS_ACCOUNT)
    .execute(&fixture.pool)
    .await
    .unwrap();
    assert_eq!(systems().await, 1);
    // An account that takes over as the connection's own adds no second system, and what was
    // confirmed under the earlier one stands and is not confirmed twice.
    let path = format!("{OFFBOARDING}/{departure}/confirmations");
    let mut input = json!({"itemKey": "", "removedOn": left_on, "reference": "IT-100"});
    for (account, hour, expected) in [
        (AWS_ACCOUNT, 1, StatusCode::CREATED),
        (NEW_AWS_ACCOUNT, 2, StatusCode::CONFLICT),
    ] {
        fixture
            .connector_run(account, at(left_on, hour), true, "aws", AWS_RULE, &[])
            .await;
        assert_eq!(systems().await, 2);
        input["itemKey"] = json!(format!("connector:aws/{AWS_RULE}/{account}"));
        let (status, _) = fixture
            .post(&path, &fixture.priya, "priya", input.clone())
            .await;
        assert_eq!(status, expected);
        let record = fixture.record(departure).await;
        let items = record["items"].as_array().unwrap();
        let aws = items.iter().find(|item| item["key"] == input["itemKey"]);
        assert_eq!(aws.unwrap()["evidence"], "confirmed", "{record}");
    }

    let record = fixture.record(departure).await;
    let item = google_item(&record);
    assert_eq!(item["evidence"], "not_verified");
    assert_eq!(item["state"], "open");
    assert_eq!(item["removedOn"], Value::Null);
    assert_eq!(record["state"], "open");

    let mut input = json!({"itemKey": item["key"], "removedOn": left_on, "reference": ""});
    let (status, _) = fixture
        .post(&path, &fixture.priya, "priya", input.clone())
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    input["reference"] = json!("IT-101");
    let (status, body) = fixture.post(&path, &fixture.priya, "priya", input).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(google_item(&body["record"])["evidence"], "confirmed");
    // A run that finds the account active after the confirmation overrules it, until one does not.
    fixture.run(Utc::now(), true, &[(0, "1003")]).await;
    let record = fixture.record(departure).await;
    assert_eq!(google_item(&record)["evidence"], "still_active", "{record}");
    assert_eq!(google_item(&record)["removedOn"], Value::Null);
    fixture.run(Utc::now(), true, &[(3, "1003")]).await;
    let record = fixture.record(departure).await;
    assert_eq!(google_item(&record)["evidence"], "observed", "{record}");

    // A complete run proves it for a person from an identity provider, whom it lists by the bare
    // account ID, also when they left under an earlier HR system.
    let from_okta = fixture
        .leaver("Omar Haddad", "1004", "omar@example.com", left_on)
        .await;
    sqlx::query(
        "UPDATE policy_directory_person_departures SET roster_ref = 'okta:00uomar'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&fixture.workspace)
    .bind(from_okta)
    .execute(&fixture.pool)
    .await
    .unwrap();
    let from_hr = fixture
        .leaver("Uma Lind", "1005", "uma@example.com", left_on)
        .await;
    sqlx::query(
        "WITH source AS (
             INSERT INTO people_sources (workspace_id, provider, chosen_by_member_id)
             VALUES ($1, 'okta', 'priya') RETURNING workspace_id, provider)
         INSERT INTO people_source_accounts
             (workspace_id, provider, account_id, email, state, source_status, created_on)
         SELECT workspace_id, provider, account.id, account.email, 'suspended', 'SUSPENDED',
                account.created_on
         FROM source, (VALUES ('00uuma', 'Uma@example.com', $2::date),
                              ('00uuma2', 'uma@example.com', $2::date + 1),
                              ('00uomar0', 'omar@example.com', $2::date))
              AS account(id, email, created_on)",
    )
    .bind(&fixture.workspace)
    .bind(left_on)
    .execute(&fixture.pool)
    .await
    .unwrap();
    // Whoever had Omar's address before, or was given Uma's since, still has an open account.
    fixture
        .run(
            at(left_on, 2),
            true,
            &[
                (3, "00uomar"),
                (3, "00uuma"),
                (0, "00uomar0"),
                (0, "00uuma2"),
            ],
        )
        .await;
    for departure in [from_okta, from_hr] {
        let record = fixture.record(departure).await;
        assert_eq!(google_item(&record)["state"], "on_time", "{record}");
        assert_eq!(google_item(&record)["evidence"], "observed", "{record}");
    }

    // A test that arrives after the departures were finished leaves one out only when its first
    // run already found the account closed. Open, undecided or unnamed, the system stays.
    let fixture = self::fixture().await;
    let left_on = today() - Days::new(60);
    let mut departures = Vec::new();
    for id in ["2001", "2002", "2003", "2004", "2005"] {
        let email = format!("leaver-{id}@example.com");
        departures.push(fixture.leaver(id, id, &email, left_on).await);
    }
    let closed = ["2001", "2002", "2003", "2004", "2005"].map(|id| (3, id));
    fixture.run(at(left_on, 1), true, &closed).await;
    let arrived = at(today() - Days::new(1), 1);
    for (hours, orders) in [
        (0, vec![(3, "2001"), (0, "2002"), (1, "2003"), (3, "2005")]),
        (
            1,
            vec![
                (3, "2001"),
                (0, "2002"),
                (1, "2003"),
                (3, "2004"),
                (3, "2005"),
            ],
        ),
    ] {
        let facts: Vec<_> = orders
            .iter()
            .map(|(order, id)| (format!("who-left-{order}-{id}"), "Leaver", "Leaver"))
            .collect();
        let finished = arrived + Duration::hours(hours);
        fixture
            .connector_run("northwind", finished, true, "okta", OKTA_RULE, &facts)
            .await;
        let unnamed = if hours == 0 { "overdue" } else { "late" };
        for (departure, expected) in departures
            .iter()
            .zip(["on_time", "overdue", "overdue", unnamed, "on_time"])
        {
            let record = fixture.record(*departure).await;
            assert_eq!(record["state"], expected, "{record}");
            let systems = record["items"].as_array().unwrap().len();
            assert_eq!(systems, if expected == "on_time" { 1 } else { 2 });
        }
    }
    // Once a later run cannot judge the account, also one that read only a part or that names the
    // person as an HR conflict, it is back. Snowflake once wrote an undecided person as closed.
    for (departure, provider, rule, key, label, detail, state) in [
        (
            0,
            "okta",
            OKTA_RULE,
            "who-left-1-2001",
            "Undecided",
            "Leaver",
            "late",
        ),
        (
            4,
            "okta",
            OKTA_RULE,
            "hr-roster-conflict-0",
            "Conflicting HR record",
            "Leaver-2005@example.com has conflicting end dates.",
            "late",
        ),
        (
            0,
            "snowflake",
            "snowflake.leavers-disabled",
            "who-left-3-2001",
            "Undecided leaver",
            "Leaver",
            "overdue",
        ),
    ] {
        fixture
            .connector_run(
                "northwind",
                arrived + Duration::hours(2 + departure),
                false,
                provider,
                rule,
                &[(key.to_owned(), label, detail)],
            )
            .await;
        let record = fixture.record(departures[departure as usize]).await;
        assert_eq!(record["state"], state, "{record}");
    }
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

    // Every leaver counts, also past the 2,000 read at a time.
    sqlx::query(
        "WITH people AS (
             INSERT INTO policy_directory_people
                 (workspace_id, external_ref, display_name, active, joined_on, left_on, left_at)
             SELECT $1, 'rippling:many-' || n, 'Leaver ' || n, false, day - 400, day, day
             FROM generate_series(1, 2001) n, (SELECT $2::date AS day) ended
             RETURNING id, left_on, left_at
         )
         INSERT INTO policy_directory_person_departures
             (workspace_id, person_id, left_on, left_at, reason)
         SELECT $1, id, left_on, left_at, 'Left in the HR roster' FROM people",
    )
    .bind(&other.workspace)
    .bind(today())
    .execute(&other.pool)
    .await
    .unwrap();
    let (status, page) = other.get(OFFBOARDING, &other.priya).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["summary"]["leavers"], 2001);

    a_recorded_vendor_joins_only_the_list_it_is_put_on(&fixture, &other, departure).await;
    new_hires_start_after_the_first_read_and_only_proof_completes_a_step(&fixture, &other).await;
    a_departure_closes_a_membership_only_for_who_manages_members(&fixture, &other).await;
}

/// Part of `participants_and_auditors_cannot_read_leavers_and_other_workspaces_read_as_missing`:
/// a vendor is offered until it is on the list, joins no other leaver's, and stays inside its
/// workspace.
async fn a_recorded_vendor_joins_only_the_list_it_is_put_on(
    fixture: &Fixture,
    other: &Fixture,
    departure: i64,
) {
    let mut ids = Vec::new();
    for (workspace, name, status, catalog) in [
        (&fixture.workspace, "Figma", "in_use", None),
        (&fixture.workspace, "Trial tool", "proposed", None),
        (&fixture.workspace, "Gone before", "ended", None),
        (
            &fixture.workspace,
            "Google for our team",
            "in_use",
            Some("google-workspace"),
        ),
        (&other.workspace, "Foreign", "in_use", None),
    ] {
        let id: String = sqlx::query_scalar(
            "WITH created AS (
                 INSERT INTO vendors (workspace_id, created_by_member_id, request_id, catalog_vendor_id)
                 VALUES ($1, 'priya', $2, $4) RETURNING id
             )
             INSERT INTO vendor_revisions
                 (workspace_id, vendor_id, revision, change, name, service, owner_member_id,
                  data_shared, processing_role, country, status, approved_by_member_id, approved_on,
                  ended_on, data_disposition, disposition_confirmation,
                  revised_by_member_id, request_id, request_digest)
             SELECT $1, id, 1, 'created', $2, 'Tool', 'priya', 'none', 'none', 'Ireland',
                    $3::vendor_status,
                    CASE WHEN $3 = 'in_use' THEN 'priya' END,
                    CASE WHEN $3 = 'in_use' THEN DATE '2026-01-01' END,
                    CASE WHEN $3 = 'ended' THEN DATE '2026-01-02' END,
                    CASE WHEN $3 = 'ended' THEN 'deleted'::vendor_data_disposition END,
                    CASE WHEN $3 = 'ended' THEN 'Letter' END,
                    'priya', $2, decode(repeat('00', 32), 'hex')
             FROM created RETURNING vendor_id::text",
        )
        .bind(workspace)
        .bind(name)
        .bind(status)
        .bind(catalog)
        .fetch_one(&fixture.pool)
        .await
        .unwrap();
        ids.push(id);
    }
    fixture.run(at(today(), 1), false, &[]).await;
    let second = fixture
        .leaver("Eli Second", "3002", "eli@example.com", today())
        .await;
    let path = format!("{OFFBOARDING}/{departure}/vendors");
    let offered = async || {
        let (status, body) = fixture.get(&path, &fixture.priya).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let vendors = body["vendors"].as_array().unwrap().clone();
        vendors
            .iter()
            .map(|vendor| vendor["name"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    // Neither one that ended before the last day nor the one its connector follows.
    assert_eq!(offered().await, ["Figma", "Trial tool"]);
    let (status, _) = other.get(&path, &other.priya).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let add = async |vendor: &str| {
        let body = json!({ "vendorIds": [vendor] });
        fixture.post(&path, &fixture.priya, "priya", body).await
    };
    for refused in [&ids[2], &ids[4]] {
        assert_eq!(add(refused).await.0, StatusCode::NOT_FOUND);
    }
    let vendor_item = |record: &Value| {
        let items = record["items"].as_array().unwrap().clone();
        items.into_iter().find(|item| item["vendorId"] == *ids[0])
    };
    // Added twice, it stands there once, and one its connector follows by now is not added at all.
    for vendor in [&ids[0], &ids[0], &ids[3]] {
        let (status, body) = add(vendor).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["record"]["counts"]["systems"], 2, "{body}");
    }
    assert_eq!(offered().await, ["Trial tool"]);
    assert!(vendor_item(&fixture.record(second).await).is_none());
    let (_, page) = fixture.get(OFFBOARDING, &fixture.priya).await;
    assert_eq!(page["systems"], json!([]));

    let key = vendor_item(&fixture.record(departure).await).unwrap()["key"].clone();
    let confirm = json!({ "itemKey": key, "removedOn": today().to_string(), "reference": "IT-7" });
    let (status, _) = fixture
        .post(
            &format!("{OFFBOARDING}/{second}/confirmations"),
            &fixture.priya,
            "priya",
            confirm.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let confirmations = format!("{OFFBOARDING}/{departure}/confirmations");
    let (status, body) = fixture
        .post(&confirmations, &fixture.priya, "priya", confirm)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let confirmation = vendor_item(&body["record"]).unwrap()["confirmation"]["id"].clone();
    // A confirmed removal is evidence: it is withdrawn before the vendor leaves the list.
    let take_off = format!("{path}/{}/remove", ids[0]);
    let post = async |path: &str| fixture.post(path, &fixture.priya, "priya", json!({})).await;
    assert_eq!(post(&take_off).await.0, StatusCode::CONFLICT);
    let withdraw = format!(
        "{confirmations}/{}/withdraw",
        confirmation.as_str().unwrap()
    );
    assert_eq!(post(&withdraw).await.0, StatusCode::OK);
    let (status, body) = post(&take_off).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(vendor_item(&body["record"]).is_none());
    // It leaves a trace of who put it there and who took it off.
    let changes: Vec<_> = body["record"]["vendorChanges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|change| json!([change["name"], change["added"], change["by"]["id"]]))
        .collect();
    assert_eq!(
        changes,
        [
            json!(["Figma", false, "priya"]),
            json!(["Figma", true, "priya"])
        ]
    );
    assert_eq!(offered().await, ["Figma", "Trial tool"]);
}

/// Part of `participants_and_auditors_cannot_read_leavers_and_other_workspaces_read_as_missing`:
/// whether somebody who left can still sign in, and who may change that.
async fn a_departure_closes_a_membership_only_for_who_manages_members(
    fixture: &Fixture,
    other: &Fixture,
) {
    let administrator = [Preset::Administrator, Preset::ComplianceManager];
    let Fixture {
        pool,
        app,
        workspace,
        ..
    } = fixture;
    let ada = member(
        pool,
        app,
        workspace,
        "ada",
        "Ada Cole",
        Role::Operator,
        &administrator,
    )
    .await;
    let kim = member(
        pool,
        app,
        workspace,
        "kim",
        "Kim Reyes",
        Role::Participant,
        &[],
    )
    .await;
    let (status, people) = fixture
        .get("/api/program/policy-audience/people", &fixture.priya)
        .await;
    assert_eq!(status, StatusCode::OK, "{people}");
    let person = |member: &str| {
        let people = people["people"].as_array().unwrap();
        let person = people.iter().find(|person| person["memberId"] == member);
        person.unwrap().clone()
    };
    assert_eq!(person("kim")["appMembership"], "open");
    assert_eq!(person("ada")["appMembership"], "last_administrator");
    let id = person("kim")["id"].as_str().unwrap().to_owned();
    let leave = format!("/api/program/policy-audience/people/{id}/leave");
    let undo = format!("/api/program/people/{id}/departure/undo");
    let mark_account = |request: &str, close: Value, account: &str| json!({ "requestId": request, "closeMembership": close, "accountMemberId": account });
    let mark = |request: &str, close: Value| mark_account(request, close, "kim");

    // A compliance manager records the departure, and the open membership becomes the
    // administrators' work.
    let (status, body) = fixture
        .post(&leave, &fixture.priya, "priya", mark("left-1", json!(true)))
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("role_not_allowed"))
    );
    let (status, body) = fixture
        .post(&leave, &fixture.priya, "priya", mark("left-2", Value::Null))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["membershipClosed"], false);
    assert_eq!(fixture.get("/api/my-work", &kim).await.0, StatusCode::OK);
    let asked = async |cookie: &str| {
        let (status, work) = fixture.get("/api/my-work", cookie).await;
        assert_eq!(status, StatusCode::OK, "{work}");
        work["groups"].to_string().contains("leaver_membership")
    };
    assert!(asked(&ada).await);
    assert!(!asked(&fixture.priya).await);

    // A session embedded in another site neither closes nor opens a membership.
    let embedded = embedded_session(pool, workspace, "ada").await;
    let (status, body) = fixture
        .post(&leave, &embedded, "ada", mark("left-embedded", json!(true)))
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("role_not_allowed"))
    );

    // Undone, nothing is asked, and the administrator's own mark closes the membership, also after
    // another tab chose to keep it.
    let risk: i64 = sqlx::query_scalar(
        "INSERT INTO program_risks (workspace_id, title, risk_statement, owner_member_id,
             active_owner_member_id, created_by_member_id, request_id)
         VALUES ($1, 'Lost laptop', 'A laptop is lost.', 'kim', 'kim', 'priya', 'kim-risk')
         RETURNING id",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap();
    let (status, body) = fixture
        .post(&undo, &fixture.priya, "priya", json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!asked(&ada).await);
    let (status, body) = fixture
        .post(&leave, &ada, "ada", mark("left-kept", json!(false)))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let kept: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND kind = 'people_membership_kept'",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(kept, 1);
    let (status, body) = fixture
        .post(&leave, &ada, "ada", mark("left-3", json!(true)))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["membershipClosed"], true);
    assert_eq!(body["person"]["appMembership"], "closed_with_departure");
    assert_eq!(
        fixture.get("/api/my-work", &kim).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert!(!asked(&ada).await);

    // Opening it again takes the same right, gives the old role back and revives no session.
    let (status, _) = fixture
        .post(&undo, &fixture.priya, "priya", json!({}))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = fixture.post(&undo, &embedded, "ada", json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = other.post(&undo, &other.priya, "priya", json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = fixture.post(&undo, &ada, "ada", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["membershipOpened"], true);
    let role: String = sqlx::query_scalar(
        "SELECT role::text FROM workspace_members WHERE workspace_id = $1 AND member_id = 'kim'",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(role, "participant");
    assert_eq!(
        fixture.get("/api/my-work", &kim).await.0,
        StatusCode::UNAUTHORIZED
    );

    let owns_risk = async || {
        sqlx::query_scalar::<_, Option<String>>(
            "SELECT active_owner_member_id FROM program_risks WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace)
        .bind(risk)
        .fetch_one(pool)
        .await
        .unwrap()
        .as_deref()
            == Some("kim")
    };
    assert!(owns_risk().await);

    // The source lists the same person a second time. Closing the membership from there makes both
    // rows leavers, undoing either puts both back, and nobody who never left is a new hire.
    let listed: i64 = sqlx::query_scalar(
        "INSERT INTO policy_directory_people
             (workspace_id, external_ref, display_name, email, joined_on, joined_on_known)
         VALUES ($1, 'rippling:kim', 'Kim Reyes', 'kim@example.com', $2, true) RETURNING id",
    )
    .bind(workspace)
    .bind(today() - Days::new(400))
    .fetch_one(pool)
    .await
    .unwrap();
    let mut left = mark("left-listed", json!(true));
    left["leftOn"] = json!(today() - Days::new(60));
    let (status, body) = fixture
        .post(
            &format!("/api/program/policy-audience/people/{listed}/leave"),
            &ada,
            "ada",
            left,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["membershipClosed"], true);
    assert!(!owns_risk().await);
    let (status, body) = fixture
        .post(
            "/api/program/policy-audience/people/sync",
            &ada,
            "ada",
            json!({ "requestId": "sync-both" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = fixture.post(&undo, &ada, "ada", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["membershipOpened"], true);
    assert!(owns_risk().await);
    let working: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM policy_directory_people
         WHERE workspace_id = $1 AND email = 'kim@example.com' AND active",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(working, 2);
    let (status, hires) = fixture.get(NEW_HIRES, &fixture.priya).await;
    assert_eq!(status, StatusCode::OK, "{hires}");
    assert!(!hires.to_string().contains("Kim Reyes"), "{hires}");

    // Marked in the member's row, the other row stays in use and does not stand in the way of undoing.
    let (status, body) = fixture
        .post(&leave, &ada, "ada", mark("left-member-row", json!(true)))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = fixture.post(&undo, &ada, "ada", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["membershipOpened"], true);

    // Nobody closes their own membership this way.
    let own = person("ada")["id"].as_str().unwrap().to_owned();
    let (status, _) = fixture
        .post(
            &format!("/api/program/policy-audience/people/{own}/leave"),
            &ada,
            "ada",
            mark_account("left-4", json!(true), "ada"),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    undoing_opens_only_what_the_departure_closed(fixture, &ada, &id, listed).await;
}

/// Part of `participants_and_auditors_cannot_read_leavers_and_other_workspaces_read_as_missing`:
/// undoing a departure gives back neither a role that was taken away since nor an address somebody
/// else has. `kim` is the member with the directory row `linked`; `listed` is their other row.
async fn undoing_opens_only_what_the_departure_closed(
    fixture: &Fixture,
    ada: &str,
    linked: &str,
    listed: i64,
) {
    use open_compliance_identity::members::store;

    let Fixture {
        pool, workspace, ..
    } = fixture;
    let leave = |person: &str| format!("/api/program/policy-audience/people/{person}/leave");
    let undo = |person: &str| format!("/api/program/people/{person}/departure/undo");
    let listed = listed.to_string();
    let close = |request: &str, account: &str| json!({ "requestId": request, "closeMembership": true, "accountMemberId": account });
    let open = async |member: &str, role: Role, presets: &[Preset]| {
        let mut connection = pool.acquire().await.unwrap();
        sqlx::query(
            "INSERT INTO workspace_members (workspace_id, member_id, role, presets)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (workspace_id, member_id) DO UPDATE SET role = $3, presets = $4",
        )
        .bind(workspace)
        .bind(member)
        .bind(role)
        .bind(presets)
        .execute(&mut *connection)
        .await
        .unwrap();
        store::save_profile(
            &mut connection,
            workspace,
            member,
            member,
            Some("kim@example.com"),
            Some("ada"),
        )
        .await
        .unwrap();
    };
    let presets = async || {
        sqlx::query_scalar::<_, Vec<Preset>>(
            "SELECT presets FROM workspace_members WHERE workspace_id = $1 AND member_id = 'kim'",
        )
        .bind(workspace)
        .fetch_optional(pool)
        .await
        .unwrap()
    };

    // An administrator who left, was added again as a participant and removed stays removed.
    open("kim", Role::Operator, &[Preset::Administrator]).await;
    let (status, body) = fixture
        .post(&leave(&listed), ada, "ada", close("left-admin", "kim"))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["person"]["closedRole"]["presets"],
        json!(["administrator"])
    );
    let departure: i64 = sqlx::query_scalar(
        "SELECT id FROM policy_directory_person_departures
         WHERE workspace_id = $1 AND person_id = $2 AND rejoined_at IS NULL",
    )
    .bind(workspace)
    .bind(listed.parse::<i64>().unwrap())
    .fetch_one(pool)
    .await
    .unwrap();
    open("kim", Role::Participant, &[]).await;
    store::deactivate(&mut pool.acquire().await.unwrap(), workspace, "kim", "ada")
        .await
        .unwrap();
    let (status, body) = fixture.post(&undo(&listed), ada, "ada", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["membershipOpened"], false);
    assert_eq!(body["membershipLost"], true);
    assert_eq!(presets().await, None);

    // Nothing is left to do for a departure that was undone.
    let record = format!("{OFFBOARDING}/{departure}");
    let (status, _) = fixture.get(&record, &fixture.priya).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Two open accounts have the address: neither is closed by guessing, and undoing does not add
    // a second one to it.
    open("kai", Role::Participant, &[]).await;
    open("kim", Role::Participant, &[]).await;
    sqlx::query(
        "UPDATE policy_directory_people SET member_id = 'kim' WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(linked.parse::<i64>().unwrap())
    .execute(pool)
    .await
    .unwrap();
    let (status, body) = fixture
        .post(&leave(&listed), ada, "ada", close("left-other", "kai"))
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("person_account_changed"))
    );
    let (status, body) = fixture
        .post(&leave(linked), ada, "ada", close("left-shared", "kim"))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = fixture.post(&undo(linked), ada, "ada", json!({})).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("member_exists"))
    );
    store::deactivate(&mut pool.acquire().await.unwrap(), workspace, "kai", "ada")
        .await
        .unwrap();
    let (status, body) = fixture.post(&undo(linked), ada, "ada", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(presets().await, Some(vec![]));

    // Ended under Members, or with a custom role that is gone: the answer says it stays closed.
    store::deactivate(&mut pool.acquire().await.unwrap(), workspace, "kim", "ada")
        .await
        .unwrap();
    let sync = "/api/program/policy-audience/people/sync";
    let (status, body) = fixture
        .post(sync, ada, "ada", json!({ "requestId": "sync-ended" }))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let membership = async || {
        let (status, body) = fixture
            .get("/api/program/policy-audience/people", ada)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let people = body["people"].as_array().unwrap();
        let person = people.iter().find(|person| person["id"] == linked).unwrap();
        (
            person["appMembership"].clone(),
            person["closedRole"].clone(),
        )
    };
    assert_eq!(membership().await, (json!("closed_since"), Value::Null));
    // Added again under a new member ID, they have an account and nothing stays closed.
    open("kim-2", Role::Participant, &[]).await;
    assert_eq!(membership().await, (Value::Null, Value::Null));
    store::deactivate(
        &mut pool.acquire().await.unwrap(),
        workspace,
        "kim-2",
        "ada",
    )
    .await
    .unwrap();
    let (status, body) = fixture.post(&undo(linked), ada, "ada", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["membershipLost"], true, "{body}");
    open("kim", Role::Participant, &[]).await;
    sqlx::query(
        "UPDATE policy_directory_people SET member_id = 'kim' WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(linked.parse::<i64>().unwrap())
    .execute(pool)
    .await
    .unwrap();
    let (status, body) = fixture
        .post(&leave(linked), ada, "ada", close("left-role", "kim"))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    sqlx::query(
        "UPDATE policy_directory_person_departures SET closed_custom_role_id = 'deleted'
         WHERE workspace_id = $1 AND closed_member_id = 'kim' AND rejoined_at IS NULL",
    )
    .bind(workspace)
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(membership().await, (json!("closed_since"), Value::Null));
    let (status, body) = fixture.post(&undo(linked), ada, "ada", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (&body["membershipOpened"], &body["membershipLost"]),
        (&json!(false), &json!(true))
    );
    sqlx::query(
        "UPDATE policy_directory_people SET member_id = 'kim' WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(linked.parse::<i64>().unwrap())
    .execute(pool)
    .await
    .unwrap();

    // The directory took the group away while the membership was closed, then ended the account.
    open("kim", Role::Operator, &[Preset::Contributor]).await;
    let user: i64 = sqlx::query_scalar(
        "INSERT INTO scim_users (workspace_id, member_id, user_name, applied_presets)
         VALUES ($1, 'kim', 'kim@example.com', ARRAY['contributor']::member_preset[]) RETURNING id",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap();
    let (status, body) = fixture
        .post(&leave(linked), ada, "ada", close("left-group", "kim"))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = fixture.post(&undo(linked), ada, "ada", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(presets().await, Some(vec![]));

    let (status, body) = fixture
        .post(&leave(linked), ada, "ada", close("left-directory", "kim"))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token = open_compliance_core::api_tokens::mint().unwrap();
    sqlx::query(
        "INSERT INTO api_tokens (workspace_id, public_id, secret_digest, name, scopes,
             created_by_member_id, expires_at, request_id)
         VALUES ($1, $2, $3, 'Directory', ARRAY['scim'], 'ada', now() + interval '1 hour', 'scim')",
    )
    .bind(workspace)
    .bind(token.public_id)
    .bind(token.secret_digest)
    .execute(pool)
    .await
    .unwrap();
    let answer = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/scim/v2/{workspace}/Users/{user}"))
                .header(header::AUTHORIZATION, format!("Bearer {}", token.value))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "Operations": [{ "op": "replace", "path": "active", "value": false }] })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    let (status, body) = fixture.post(&undo(linked), ada, "ada", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["membershipOpened"], false);
    assert_eq!(presets().await, None);
}

/// The cookie of a session of `member` in a page embedded in another site.
async fn embedded_session(pool: &PgPool, workspace: &str, member: &str) -> String {
    const SITE: &str = "https://intranet.example.org";
    sqlx::query("UPDATE workspaces SET frame_origins = ARRAY[$2::text] WHERE id = $1")
        .bind(workspace)
        .bind(SITE)
        .execute(pool)
        .await
        .unwrap();
    let token = open_compliance_core::api_tokens::mint().unwrap();
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO api_tokens (workspace_id, public_id, secret_digest, name, scopes,
             created_by_member_id, expires_at, request_id)
         VALUES ($1, $2, $3, 'Embedded pages', ARRAY['embed_sign_in'], $4,
                 now() + interval '1 hour', 'embedded') RETURNING id",
    )
    .bind(workspace)
    .bind(token.public_id)
    .bind(token.secret_digest)
    .bind(member)
    .fetch_one(pool)
    .await
    .unwrap();
    let value = access::random_token().unwrap();
    sqlx::query(
        "INSERT INTO sessions (digest, workspace_id, member_id, embedded_origin,
             embedded_token_id, embedded_grantor)
         VALUES ($1, $2, $3, $4, $5, $3)",
    )
    .bind(access::digest_token(&value).unwrap().as_slice())
    .bind(workspace)
    .bind(member)
    .bind(SITE)
    .bind(id)
    .execute(pool)
    .await
    .unwrap();
    format!("__Host-oc_embed={value}")
}

/// Part of `participants_and_auditors_cannot_read_leavers_and_other_workspaces_read_as_missing`:
/// a new hire's checklist has the same boundaries, nobody employed at the first read of a source
/// is on it, and only a standing confirmation or a complete record finishes a step.
async fn new_hires_start_after_the_first_read_and_only_proof_completes_a_step(
    f: &Fixture,
    other: &Fixture,
) {
    let first_read = today() - Days::new(20);
    sqlx::query(
        "INSERT INTO people_source_first_reads (workspace_id, provider, first_read_on)
         VALUES ($1, 'rippling', $2)",
    )
    .bind(&f.workspace)
    .bind(first_read)
    .execute(&f.pool)
    .await
    .unwrap();
    // Priya is also a new hire, so she cannot confirm her own steps.
    for (hr_id, name, email, joined_on) in [
        (
            "1",
            "Worked Here Already",
            "old@example.com",
            first_read - Days::new(1),
        ),
        ("2", "Started That Day", "same@example.com", first_read),
        ("3", "Noor New", "noor@example.com", today() - Days::new(10)),
        (
            "4",
            "Priya Shah",
            "priya@example.com",
            today() - Days::new(9),
        ),
        // Added by hand without a start date before the source listed them: the day is a filler.
        ("5", "No Start Date", "no-date@example.com", today()),
    ] {
        sqlx::query(
            "INSERT INTO policy_directory_people
                 (workspace_id, external_ref, display_name, email, joined_on, joined_on_known)
             VALUES ($1, 'rippling:' || $2, $3, $4, $5, $2 <> '5')",
        )
        .bind(&f.workspace)
        .bind(hr_id)
        .bind(name)
        .bind(email)
        .bind(joined_on)
        .execute(&f.pool)
        .await
        .unwrap();
    }
    let (status, page) = f.get(NEW_HIRES, &f.priya).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let names: Vec<_> = page["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| record["person"]["displayName"].clone())
        .collect();
    assert_eq!(names, [json!("Priya Shah"), json!("Noor New")], "{page}");
    // Nothing is tracked, so nothing is complete.
    assert_eq!(page["records"][1]["state"], "in_progress");
    let own = page["records"][0]["id"].as_str().unwrap();
    let noor = page["records"][1]["id"].as_str().unwrap();
    let record = format!("{NEW_HIRES}/{noor}");

    for cookie in [&f.sam, &f.rita] {
        for path in [NEW_HIRES, record.as_str(), "/api/program/new-hires/export"] {
            let (status, body) = f.get(path, cookie).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(body["error"], "role_not_allowed");
        }
    }
    let missing = other
        .get(&format!("{NEW_HIRES}/999999999999"), &other.priya)
        .await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    assert_eq!(other.get(&record, &other.priya).await, missing);

    // Screening due on the first day, by Priya, and a team step that needs a reference.
    let (status, body) = f
        .write(
            Method::PUT,
            &format!("{NEW_HIRES}/recorded-steps/screening"),
            &f.priya,
            "priya",
            json!({"tracked": true, "ownerMemberId": "priya", "dueOffsetDays": 0}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = f
        .post(
            &format!("{NEW_HIRES}/steps"),
            &f.priya,
            "priya",
            json!({
                "name": "Confidentiality agreement signed", "ownerMemberId": "priya",
                "dueOffsetDays": 30, "evidenceRequired": true, "appliesFrom": first_read
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let agreement = format!("step:{}", body["teamSteps"][0]["id"].as_str().unwrap());
    let (_, body) = f.get(&record, &f.priya).await;
    assert_eq!(body["record"]["state"], "overdue", "{body}");
    assert_eq!(body["record"]["done"], 0);
    assert_eq!(body["record"]["total"], 2);
    let (status, work) = f.get("/api/my-work?kind=new_hire_step", &f.priya).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    let queued = work.to_string();
    assert!(queued.contains("Noor New"), "{work}");
    assert!(queued.contains("2 steps"), "{work}");

    let done = |key: &str, reference: &str| json!({ "stepKey": key, "completedOn": today(), "reference": reference });
    let confirmations = format!("{record}/confirmations");
    let foreign = other
        .post(
            &confirmations,
            &other.priya,
            "priya",
            done("screening", "HR-1"),
        )
        .await;
    assert_eq!(foreign, missing);
    let (status, body) = f
        .post(
            &format!("{NEW_HIRES}/{own}/confirmations"),
            &f.priya,
            "priya",
            done("screening", "HR-1"),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "new_hire_self_confirmation");
    let (status, _) = f
        .post(&confirmations, &f.priya, "priya", done(&agreement, " "))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let mut last = Value::Null;
    for key in ["screening", agreement.as_str()] {
        let (status, body) = f
            .post(&confirmations, &f.priya, "priya", done(key, "HR-1"))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        last = body["record"].clone();
    }
    assert_eq!(last["state"], "completed_late", "{last}");
    let screening = last["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|step| step["key"] == "screening")
        .unwrap();
    // A withdrawn confirmation no longer counts, and the step is open and queued again.
    let (status, body) = f
        .post(
            &format!(
                "{confirmations}/{}/withdraw",
                screening["confirmation"]["id"].as_str().unwrap()
            ),
            &f.priya,
            "priya",
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["record"]["state"], "overdue");
    let (_, work) = f.get("/api/my-work?kind=new_hire_step", &f.priya).await;
    assert!(work.to_string().contains("Background screening"), "{work}");

    // A completed screening proves nothing while the workspace has not said which outcomes it
    // accepts, and a start date the source corrects is listed with the checklist.
    sqlx::query(
        "INSERT INTO people_joins_screening_imports
             (workspace_id, source_kind, source_name, source_sha256, complete, record_count,
              records, imported_by_member_id)
         VALUES ($1, 'screening_csv', 'Screening', repeat('0', 64), true, 1, $2, 'priya')",
    )
    .bind(&f.workspace)
    .bind(json!([{
        "workEmail": "noor@example.com", "status": "completed", "outcomeCategory": "refused",
        "completedOn": today() - Days::new(12)
    }]))
    .execute(&f.pool)
    .await
    .unwrap();
    f.sync_noor(today() - Days::new(11)).await;
    f.get(NEW_HIRES, &f.priya).await;
    let (_, body) = f.get(&record, &f.priya).await;
    let step = |body: &Value, key: &str| {
        let steps = body["record"]["steps"].as_array().unwrap();
        steps
            .iter()
            .find(|step| step["key"] == key)
            .unwrap()
            .clone()
    };
    assert_eq!(
        step(&body, "screening")["evidence"],
        "outcomes_not_set",
        "{body}"
    );
    assert_eq!(body["record"]["state"], "overdue");
    assert_eq!(
        body["record"]["startOn"],
        json!(today() - Days::new(11)),
        "{body}"
    );
    assert_eq!(body["record"]["dateChanges"].as_array().unwrap().len(), 1);

    // A date the source shows to be before it was connected takes them off the list until it is
    // corrected again. The day a member recorded is never replaced.
    f.sync_noor(first_read - Days::new(900)).await;
    let (_, page) = f.get(NEW_HIRES, &f.priya).await;
    assert_eq!(page["total"], 1, "{page}");
    f.sync_noor(today() - Days::new(11)).await;
    f.get(NEW_HIRES, &f.priya).await;
    let recorded: NaiveDate = sqlx::query_scalar(
        "SELECT joined_on FROM policy_directory_people
         WHERE workspace_id = $1 AND email = 'noor@example.com'",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(recorded, today() - Days::new(10));

    // Whoever the background check test exempts is not asked for a screening.
    sqlx::query(
        "INSERT INTO test_settings (workspace_id, rule_id, parameter, value, set_by_member_id)
         VALUES ($1, $2, 'exempt_roles_or_countries',
                 '{\"kind\":\"names\",\"names\":[\"role:engineer\"]}', 'priya')",
    )
    .bind(&f.workspace)
    .bind(BACKGROUND_CHECK_RULE)
    .execute(&f.pool)
    .await
    .unwrap();
    let (_, body) = f.get(&record, &f.priya).await;
    let exempt = step(&body, "screening");
    assert_eq!(exempt["state"], "not_required", "{body}");
    assert_eq!(exempt["evidence"], "exempt", "{body}");
    sqlx::query("DELETE FROM test_settings WHERE workspace_id = $1")
        .bind(&f.workspace)
        .execute(&f.pool)
        .await
        .unwrap();

    // Turning an overdue step off does not hide that it was asked and overdue.
    let (status, body) = f
        .write(
            Method::PUT,
            &format!("{NEW_HIRES}/recorded-steps/screening"),
            &f.priya,
            "priya",
            json!({"tracked": false}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, body) = f.get(&record, &f.priya).await;
    let removed = step(&body, "screening");
    assert_eq!(removed["state"], "not_required", "{body}");
    assert_eq!(removed["removal"]["removedBy"]["id"], "priya", "{body}");
    assert_eq!(body["record"]["state"], "completed_late", "{body}");

    // Only a whole read after the due date shows a laptop late. Noor's was not encrypted at the last
    // whole read before it, and the read after it failed; Priya's was seen unencrypted too late.
    let (status, body) = f
        .write(
            Method::PUT,
            &format!("{NEW_HIRES}/recorded-steps/device"),
            &f.priya,
            "priya",
            json!({"tracked": true, "ownerMemberId": "priya", "dueOffsetDays": 5}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Priya's laptop is found by her email, which her account's own directory entry has too.
    sqlx::query(
        "UPDATE policy_directory_people SET email = NULL
         WHERE workspace_id = $1 AND member_id = 'priya'",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    for (days_ago, complete, noor_encrypted, priya_encrypted) in [
        (7, true, false, None),
        (3, false, false, None),
        (2, true, true, Some(false)),
        (1, true, true, Some(true)),
    ] {
        f.read_laptops(days_ago, complete, noor_encrypted, priya_encrypted)
            .await;
        open_compliance_controls::new_hires::sweep_workspace(&f.pool, &f.workspace)
            .await
            .unwrap();
    }
    for (path, state) in [
        (record.clone(), "done"),
        (format!("{NEW_HIRES}/{own}"), "late"),
    ] {
        let (_, body) = f.get(&path, &f.priya).await;
        assert_eq!(step(&body, "device")["state"], state, "{body}");
    }

    // Someone who is not a new hire after all is not found again. It takes a reason, and nobody
    // takes their own checklist off the list.
    let reason = json!({ "reason": "Added by mistake" });
    let (status, _) = f
        .post(
            &format!("{record}/dismiss"),
            &f.priya,
            "priya",
            json!({ "reason": " " }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = f
        .post(
            &format!("{NEW_HIRES}/{own}/dismiss"),
            &f.priya,
            "priya",
            reason.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "new_hire_own_checklist");
    let (status, body) = f
        .post(&format!("{record}/dismiss"), &f.priya, "priya", reason)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, page) = f.get(NEW_HIRES, &f.priya).await;
    assert_eq!(page["total"], 1, "{page}");
    assert_eq!(f.get(&record, &f.priya).await.0, StatusCode::NOT_FOUND);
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
    // Another deadline counts for who left already, so Activity keeps each change of it.
    for removal_days in [5, 5, 1] {
        let (status, body) = f
            .write(
                Method::PUT,
                &format!("{OFFBOARDING}/settings"),
                &f.priya,
                "priya",
                json!({ "removalDays": removal_days }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let changes: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT member_id, program_record ->> 'previousName', program_record ->> 'currentName'
         FROM access_events
         WHERE workspace_id = $1 AND kind = 'offboarding_removal_days_changed' ORDER BY id",
    )
    .bind(&f.workspace)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert_eq!(
        changes,
        [("1", "5"), ("5", "1")].map(|(from, to)| (
            "priya".to_owned(),
            from.to_owned(),
            to.to_owned()
        ))
    );
    let path = format!("{OFFBOARDING}/{departure}/confirmations");
    let completion = |key: &str| json!({ "itemKey": key, "removedOn": today(), "reference": " " });
    // Nothing applies to the leaver, which is no proof of a removal on time.
    let nothing = f.record(departure).await;
    assert_eq!(nothing["items"], json!([]));
    assert_eq!(nothing["state"], "nothing_to_check");
    let (_, page) = f
        .get(&format!("{OFFBOARDING}?state=nothing_to_check"), &f.priya)
        .await;
    assert_eq!(page["total"], 1);
    assert_eq!(page["summary"]["nothingToCheck"], 1);
    assert_eq!(page["summary"]["onTime"], 0);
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
    // Access cannot end before the first day, once that day is known.
    sqlx::query(
        "UPDATE policy_directory_people SET joined_on_known = true WHERE workspace_id = $1",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    let mut early = completion(&keys[0]);
    early["removedOn"] = json!(left_on - Days::new(401));
    let (status, body) = f.post(&path, &f.priya, "priya", early).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "offboarding_removal_before_start", "{body}");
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

    a_leavers_service_accounts_are_items_until_revoked_or_handed_over().await;
}

/// Part of `checklist_owners_evidence_and_incomplete_filter_follow_each_item`: a service account
/// is an item that ends on its own.
async fn a_leavers_service_accounts_are_items_until_revoked_or_handed_over() {
    let f = fixture().await;
    let omar = member(
        &f.pool,
        &f.app,
        &f.workspace,
        "omar",
        "Omar Haddad",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let ada = member(
        &f.pool,
        &f.app,
        &f.workspace,
        "ada",
        "Ada Lovell",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let expires_on = (today() + Days::new(30)).to_string();
    let mut accounts = Vec::new();
    for (cookie, name) in [
        (&omar, "Nightly export"),
        (&omar, "Ticket sync"),
        (&omar, "Old importer"),
        (&omar, "Billing sync"),
        (&ada, "Ada's report"),
        (&ada, "Shared sync"),
        (&omar, "New robot"),
    ] {
        let (status, bytes) = send(
            &f.app,
            Method::POST,
            "/api/api-tokens",
            cookie,
            Some(json!({
                "serviceAccount": true,
                "requestId": format!("offboarding-{}", accounts.len()),
                "name": name,
                "scopes": ["read_status"],
                "expiresOn": expires_on,
            })),
        )
        .await;
        let body = json_of(&bytes);
        assert_eq!(status, StatusCode::OK, "{body}");
        accounts.push(
            body["token"]["serviceAccountId"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
    }
    let [nightly, sync, old, billing, report, shared, robot] = accounts.as_slice() else {
        unreachable!()
    };
    let left_on = today() - Days::new(3);
    let before = at(left_on - Days::new(7), 9);
    // Every account but the new one is older than the end date.
    sqlx::query(
        "UPDATE api_tokens SET created_at = $3
         WHERE workspace_id = $1 AND service_account_id <> $2::bigint",
    )
    .bind(&f.workspace)
    .bind(robot)
    .bind(before - Duration::days(1))
    .execute(&f.pool)
    .await
    .unwrap();
    let hand_over = async |account: &str, to: &str| {
        let (status, bytes) = send(
            &f.app,
            Method::POST,
            &format!("/api/service-accounts/{account}/responsible"),
            &omar,
            Some(json!({"memberId": to})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{}", json_of(&bytes));
    };
    // A week before the end date Ada gave Omar her report and took over his billing sync.
    hand_over(report, "omar").await;
    hand_over(billing, "ada").await;
    sqlx::query(
        "UPDATE access_events SET occurred_at = $2
         WHERE workspace_id = $1 AND kind = 'service_account_reassigned'",
    )
    .bind(&f.workspace)
    .bind(before)
    .execute(&f.pool)
    .await
    .unwrap();
    // Given to Omar after the end date, so it is not part of what he left behind.
    hand_over(shared, "omar").await;
    // Revoked a week before the end date: no longer the leaver's to hand over.
    sqlx::query(
        "UPDATE api_tokens SET revoked_at = $3, revoked_by_member_id = 'omar'
         WHERE workspace_id = $1 AND service_account_id = $2::bigint",
    )
    .bind(&f.workspace)
    .bind(old)
    .bind(before)
    .execute(&f.pool)
    .await
    .unwrap();
    // The HR roster names Omar by the contact email of his member profile.
    let departure = f
        .leaver("Omar Haddad", "2071", "Omar@Example.com", left_on)
        .await;

    let services = |record: &Value| -> Vec<Value> {
        record["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item["kind"] == "service_account")
            .cloned()
            .collect()
    };
    let record = f.record(departure).await;
    let items = services(&record);
    let names: Vec<_> = items.iter().map(|item| item["name"].clone()).collect();
    assert_eq!(
        names,
        [
            json!("Ada's report"),
            json!("Nightly export"),
            json!("Ticket sync")
        ],
        "{record}"
    );
    for (item, account) in items.iter().zip([report, nightly, sync]) {
        assert_eq!(item["key"], format!("service-account:{account}"));
        assert_eq!(item["serviceAccountId"], account.as_str());
        assert_eq!(item["owner"]["id"], "omar");
        assert_eq!(item["ownerEligible"], Value::Null);
        assert_eq!(item["state"], "overdue");
        assert_eq!(item["evidence"], "not_verified");
        assert_eq!(item["serviceAccountEnd"], Value::Null);
        assert_eq!(item["removedOn"], Value::Null);
    }

    // A service account item ends on its own; nobody confirms it.
    let (status, _) = f
        .post(
            &format!("{OFFBOARDING}/{departure}/confirmations"),
            &f.priya,
            "priya",
            json!({"itemKey": format!("service-account:{nightly}"), "removedOn": today()}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // An account Omar only answered for stays on his record too, and a later hand-over between
    // other members does not change who took it from him.
    hand_over(report, "priya").await;
    hand_over(nightly, "priya").await;
    hand_over(nightly, "ada").await;
    let (status, bytes) = send(
        &f.app,
        Method::POST,
        &format!("/api/service-accounts/{sync}/revoke"),
        &omar,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", json_of(&bytes));

    let record = f.record(departure).await;
    let items = services(&record);
    assert_eq!(items.len(), 3, "{record}");
    for handed in &items[..2] {
        assert_eq!(handed["state"], "late");
        assert_eq!(handed["evidence"], "recorded");
        assert_eq!(handed["serviceAccountEnd"], "handed_over");
        assert_eq!(handed["owner"]["id"], "priya");
        assert_eq!(handed["removedOn"], today().to_string());
    }
    let revoked = &items[2];
    assert_eq!(revoked["state"], "late");
    assert_eq!(revoked["serviceAccountEnd"], "revoked");
    assert_eq!(revoked["owner"]["id"], "omar");
    assert_eq!(record["counts"]["late"], 3);

    let (status, bytes) = send(
        &f.app,
        Method::GET,
        &format!("{OFFBOARDING}/export?from={left_on}&to={left_on}"),
        &f.priya,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let csv = String::from_utf8(bytes).unwrap();
    assert!(
        csv.contains("Service account (hand over or revoke)"),
        "{csv}"
    );
    assert!(
        csv.contains("Service account handed to Priya Shah"),
        "{csv}"
    );
    assert!(csv.contains("Service account revoked"), "{csv}");

    // Once the person is linked to a member, the roster's email adds nobody else's accounts. Ada's
    // own entry in the directory gives the link up first: a member has one.
    for link in [
        "UPDATE policy_directory_people SET member_id = NULL
         WHERE workspace_id = $1 AND member_id = 'ada'",
        "UPDATE policy_directory_people SET member_id = 'ada'
         WHERE workspace_id = $1 AND external_ref = 'rippling:2071'",
    ] {
        sqlx::query(link)
            .bind(&f.workspace)
            .execute(&f.pool)
            .await
            .unwrap();
    }

    // Hand-overs within the end date itself: Omar's relay reached Ada at 10:00 and went back to
    // him at 15:00, and Ada's round trip went to Omar at 10:00 and back to her at 15:00.
    let mut same_day = Vec::new();
    for (cookie, name) in [(&omar, "Morning relay"), (&ada, "Round trip")] {
        let (status, bytes) = send(
            &f.app,
            Method::POST,
            "/api/api-tokens",
            cookie,
            Some(json!({
                "serviceAccount": true,
                "requestId": format!("offboarding-same-day-{}", same_day.len()),
                "name": name,
                "scopes": ["read_status"],
                "expiresOn": expires_on,
            })),
        )
        .await;
        let body = json_of(&bytes);
        assert_eq!(status, StatusCode::OK, "{body}");
        let account = body["token"]["serviceAccountId"]
            .as_str()
            .unwrap()
            .to_owned();
        sqlx::query(
            "UPDATE api_tokens SET created_at = $3
             WHERE workspace_id = $1 AND service_account_id = $2::bigint",
        )
        .bind(&f.workspace)
        .bind(&account)
        .bind(before - Duration::days(1))
        .execute(&f.pool)
        .await
        .unwrap();
        same_day.push(account);
    }
    for (account, first, second) in [(&same_day[0], "ada", "omar"), (&same_day[1], "omar", "ada")] {
        for (to, hour) in [(first, 10), (second, 15)] {
            hand_over(account, to).await;
            sqlx::query(
                "UPDATE access_events SET occurred_at = $4
                 WHERE workspace_id = $1 AND kind = 'service_account_reassigned'
                   AND api_token_id = $2::bigint AND service_responsibility->>'to' = $3",
            )
            .bind(&f.workspace)
            .bind(account)
            .bind(to)
            .bind(at(left_on, hour))
            .execute(&f.pool)
            .await
            .unwrap();
        }
    }

    let record = f.record(departure).await;
    let items = services(&record);
    let names: Vec<_> = items.iter().map(|item| item["name"].clone()).collect();
    assert_eq!(
        names,
        [
            json!("Billing sync"),
            json!("Morning relay"),
            json!("Round trip"),
            json!("Shared sync")
        ],
        "{record}"
    );
    assert_eq!(items[0]["state"], "overdue");
    // Ada answered for the relay for part of her end date, and it left her that day.
    assert_eq!(items[1]["state"], "on_time");
    assert_eq!(items[1]["serviceAccountEnd"], "handed_over");
    assert_eq!(items[1]["removedOn"], left_on.to_string());
    assert_eq!(items[1]["owner"]["id"], "omar");
    // The round trip came back to Ada the same day, so it was still hers when the day ended.
    assert_eq!(items[2]["state"], "overdue");
    assert_eq!(items[2]["serviceAccountEnd"], Value::Null);
    assert_eq!(items[2]["owner"]["id"], "ada");
    assert_eq!(items[3]["serviceAccountEnd"], "handed_over");
    assert_eq!(items[3]["owner"]["id"], "omar");
}
