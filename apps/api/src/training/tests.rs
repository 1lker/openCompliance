use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{Days, Utc};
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
const TRAININGS: &str = "/api/program/trainings";

struct Fixture {
    pool: PgPool,
    app: Router,
    workspace: String,
    /// Priya: compliance manager, who writes trainings and records completions.
    priya: String,
    /// Sam: a participant, who completes their own trainings.
    sam: String,
    /// Lee: a participant in the Engineering group.
    lee: String,
    /// Rita: an outside reviewer, never part of "everyone".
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
    let lee = member(
        &pool,
        &app,
        &workspace,
        "lee",
        "Lee Park",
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
        lee,
        rita,
    }
}

async fn send(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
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
    if bytes.is_empty() {
        return (status, Value::Null);
    }
    (status, serde_json::from_slice(&bytes).unwrap())
}

impl Fixture {
    async fn get(&self, path: &str, cookie: &str) -> (StatusCode, Value) {
        send(&self.app, Method::GET, path, cookie, None).await
    }

    async fn post(
        &self,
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
        send(&self.app, Method::POST, path, cookie, Some(payload)).await
    }

    async fn create(&self, request: &str, body: Value) -> (StatusCode, Value) {
        let mut payload = json!({
            "requestId": request,
            "title": "Security awareness 2027",
            "materialKind": "video",
            "materialUrl": "https://videos.example.com/awareness",
            "dueDays": 30,
            "renewalMonths": 12,
            "audience": { "everyone": true },
        });
        payload
            .as_object_mut()
            .unwrap()
            .extend(body.as_object().unwrap().clone());
        self.post(TRAININGS, &self.priya, "priya", payload).await
    }

    async fn person_id(&self, member: &str) -> String {
        sqlx::query_scalar::<_, i64>(
            "SELECT id FROM policy_directory_people WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(&self.workspace)
        .bind(member)
        .fetch_one(&self.pool)
        .await
        .unwrap()
        .to_string()
    }

    async fn group(&self, name: &str, members: &[&str]) -> String {
        // Reading the register adds every member to the directory.
        let (status, _) = self.get("/api/program/people", &self.priya).await;
        assert_eq!(status, StatusCode::OK);
        let group = sqlx::query_scalar::<_, i64>(
            "INSERT INTO policy_audience_groups (workspace_id, name, created_by_member_id)
             VALUES ($1, $2, 'priya') RETURNING id",
        )
        .bind(&self.workspace)
        .bind(name)
        .fetch_one(&self.pool)
        .await
        .unwrap();
        for member in members {
            let person: i64 = self.person_id(member).await.parse().unwrap();
            sqlx::query(
                "INSERT INTO policy_audience_group_members
                     (workspace_id, group_id, person_id, added_by_member_id)
                 VALUES ($1, $2, $3, 'priya')",
            )
            .bind(&self.workspace)
            .bind(group)
            .bind(person)
            .execute(&self.pool)
            .await
            .unwrap();
        }
        group.to_string()
    }
}

fn state_of<'a>(detail: &'a Value, name: &str) -> &'a Value {
    &detail["people"]
        .as_array()
        .unwrap()
        .iter()
        .find(|person| person["displayName"] == name)
        .unwrap_or_else(|| panic!("{name} is not assigned: {detail}"))["state"]
}

fn days_ago(days: u64) -> String {
    Utc::now()
        .date_naive()
        .checked_sub_days(Days::new(days))
        .unwrap()
        .to_string()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_participant_completes_a_training_assigned_to_everyone_and_the_manager_sees_it() {
    let fixture = fixture().await;
    let (status, created) = fixture.create("awareness-1", json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["training"]["id"].as_str().unwrap().to_owned();
    assert_eq!(created["training"]["audience"]["everyone"], true);
    // Everyone is the workforce: the manager and both participants, never the outside reviewer.
    assert_eq!(created["training"]["counts"]["assigned"], 3, "{created}");
    assert_eq!(created["training"]["counts"]["due"], 3);
    assert!(
        created["people"]
            .as_array()
            .unwrap()
            .iter()
            .all(|person| person["displayName"] != "Rita Auditor")
    );

    // The same request again answers the training it created.
    let (status, again) = fixture.create("awareness-1", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["training"]["id"], id.as_str());

    let (status, mine) = fixture.get("/api/trainings/mine", &fixture.sam).await;
    assert_eq!(status, StatusCode::OK, "{mine}");
    assert_eq!(mine["trainings"][0]["id"], id.as_str());
    assert_eq!(mine["trainings"][0]["state"], "due");
    assert_eq!(
        mine["trainings"][0]["materialUrl"],
        "https://videos.example.com/awareness"
    );

    // It is on Sam's work list, with completing it as the action.
    let (status, work) = fixture.get("/api/my-work", &fixture.sam).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    let rows = work["groups"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|group| group["items"].as_array().unwrap().clone())
        .filter(|item| item["kind"] == "training")
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 1, "{work}");
    assert_eq!(rows[0]["id"], id.as_str());
    assert_eq!(rows[0]["primaryAction"], "complete_training");

    let (status, rita) = fixture.get("/api/trainings/mine", &fixture.rita).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rita["trainings"], json!([]));

    let future = Utc::now()
        .date_naive()
        .checked_add_days(Days::new(1))
        .unwrap()
        .to_string();
    let (status, refused) = fixture
        .post(
            &format!("/api/trainings/{id}/complete"),
            &fixture.sam,
            "sam",
            json!({ "completedOn": future }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refused["error"], "training_completion_date_invalid");

    let (status, done) = fixture
        .post(
            &format!("/api/trainings/{id}/complete"),
            &fixture.sam,
            "sam",
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(done["state"], "complete");
    // The renewal date is a year after today.
    assert!(done["dueOn"].as_str().unwrap() > days_ago(0).as_str());

    // Completing again on the same day changes nothing.
    let (status, _) = fixture
        .post(
            &format!("/api/trainings/{id}/complete"),
            &fixture.sam,
            "sam",
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let completions: i64 =
        sqlx::query_scalar("SELECT count(*) FROM training_completions WHERE workspace_id = $1")
            .bind(&fixture.workspace)
            .fetch_one(&fixture.pool)
            .await
            .unwrap();
    assert_eq!(completions, 1);

    let (_, work) = fixture.get("/api/my-work", &fixture.sam).await;
    assert!(!work.to_string().contains("complete_training"), "{work}");

    let (status, detail) = fixture
        .get(&format!("{TRAININGS}/{id}"), &fixture.priya)
        .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(state_of(&detail, "Sam Ito"), "complete");
    let sam = detail["people"]
        .as_array()
        .unwrap()
        .iter()
        .find(|person| person["displayName"] == "Sam Ito")
        .unwrap();
    assert_eq!(sam["completion"]["selfAttested"], true);
    assert_eq!(sam["completion"]["recordedBy"]["id"], "sam");
    assert_eq!(detail["training"]["counts"]["complete"], 1);
    assert_eq!(detail["training"]["counts"]["due"], 2);

    // Inline material is copied into the assignment and cannot be missing or ambiguous.
    let mut lesson = json!({
        "title": "Reporting",
        "materialKind": "text",
        "materialUrl": null,
        "description": "Report promptly.\nInclude the time.",
    });
    for (field, value) in [
        ("materialUrl", json!("https://example.com")),
        ("materialFileId", json!("1")),
        ("description", json!("  \n")),
    ] {
        let mut invalid = lesson.clone();
        invalid[field] = value;
        assert_eq!(
            fixture.create("lesson", invalid).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    let (status, saved) = fixture.create("lesson", lesson.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{saved}");
    let (_, mine) = fixture.get("/api/trainings/mine", &fixture.sam).await;
    let assigned = mine["trainings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == saved["training"]["id"])
        .unwrap();
    assert_eq!(assigned["description"], lesson["description"]);
    assert_eq!(assigned["materialKind"], "text");
    lesson["description"] = json!("Different lesson");
    assert_eq!(
        fixture.create("lesson", lesson).await.0,
        StatusCode::CONFLICT
    );

    // A participant reads no one else's trainings and cannot write them.
    let (status, _) = fixture.get(TRAININGS, &fixture.sam).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_group_training_reaches_only_its_group_and_follows_the_audience_when_it_changes() {
    let fixture = fixture().await;
    let engineering = fixture.group("Engineering", &["lee"]).await;
    let (status, created) = fixture
        .create(
            "secure-coding",
            json!({
                "title": "Secure coding",
                "materialKind": "link",
                "materialUrl": "https://learn.example.com/secure-coding",
                "renewalMonths": null,
                "audience": { "groupIds": [engineering] },
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["training"]["id"].as_str().unwrap().to_owned();
    assert_eq!(created["training"]["counts"]["assigned"], 1);
    assert_eq!(
        created["training"]["audience"]["groups"][0]["name"],
        "Engineering"
    );
    assert_eq!(state_of(&created, "Lee Park"), "due");

    // Sam is not in the group: the training is not theirs to complete.
    let (status, _) = fixture
        .post(
            &format!("/api/trainings/{id}/complete"),
            &fixture.sam,
            "sam",
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // A second active training with the same title is refused.
    let (status, taken) = fixture
        .create("secure-coding-2", json!({ "title": "secure coding" }))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{taken}");
    assert_eq!(taken["error"], "training_title_taken");

    // Nobody to assign it to, or a group of another workspace, is refused.
    let (status, empty) = fixture
        .create("nobody", json!({ "title": "Nobody", "audience": {} }))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(empty["error"], "training_audience_empty");
    let (status, unknown) = fixture
        .create(
            "unknown-group",
            json!({ "title": "Unknown", "audience": { "groupIds": ["999999999"] } }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(unknown["error"], "training_audience_unknown");

    // Assigned to Sam by name instead of the group: Lee drops out, Sam comes in.
    let sam = fixture.person_id("sam").await;
    let (status, updated) = send(
        &fixture.app,
        Method::PUT,
        &format!("{TRAININGS}/{id}"),
        &fixture.priya,
        Some(json!({
            "workspaceId": fixture.workspace,
            "memberId": "priya",
            "title": "Secure coding",
            "materialKind": "link",
            "materialUrl": "https://learn.example.com/secure-coding",
            "dueDays": 14,
            "audience": { "personIds": [sam] },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["training"]["counts"]["assigned"], 1);
    assert_eq!(
        updated["training"]["audience"]["people"][0]["displayName"],
        "Sam Ito"
    );
    assert_eq!(state_of(&updated, "Sam Ito"), "due");
    let (_, lee) = fixture.get("/api/trainings/mine", &fixture.lee).await;
    assert_eq!(lee["trainings"], json!([]));

    // Archived, it asks nobody any more.
    let (status, _) = fixture
        .post(
            &format!("{TRAININGS}/{id}/archive"),
            &fixture.priya,
            "priya",
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, sam_mine) = fixture.get("/api/trainings/mine", &fixture.sam).await;
    assert_eq!(sam_mine["trainings"], json!([]));
    let (status, _) = fixture
        .get(&format!("{TRAININGS}/{id}"), &fixture.priya)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_lapsed_completion_is_due_again_then_overdue_and_an_exclusion_takes_a_person_out() {
    let fixture = fixture().await;
    let (status, created) = fixture.create("annual", json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["training"]["id"].as_str().unwrap().to_owned();
    let sam = fixture.person_id("sam").await;
    let lee = fixture.person_id("lee").await;
    let completions = format!("{TRAININGS}/{id}/completions");

    // Sam completed it 400 days ago: it lapsed a year later and its 30 days ran out.
    let (status, recorded) = fixture
        .post(
            &completions,
            &fixture.priya,
            "priya",
            json!({ "personId": sam, "completedOn": days_ago(400), "reference": "CERT-1" }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");
    assert_eq!(recorded["person"]["state"], "overdue");
    assert_eq!(recorded["person"]["completion"]["selfAttested"], false);
    assert_eq!(recorded["person"]["completion"]["reference"], "CERT-1");

    // Proof is an evidence document of this workspace: another workspace's reads like none.
    let elsewhere = access::random_token().unwrap();
    member(
        &fixture.pool,
        &fixture.app,
        &elsewhere,
        "omar",
        "Omar Haddad",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let mut documents = Vec::new();
    for (workspace, owner) in [
        (&fixture.workspace, "priya"),
        (&elsewhere, "omar"),
        (&fixture.workspace, "priya"),
    ] {
        let document: i64 = sqlx::query_scalar(
            "INSERT INTO evidence_documents
                 (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
             VALUES ($1, 'Awareness certificate', 'confidential', $2, $2, $3)
             RETURNING id",
        )
        .bind(workspace)
        .bind(owner)
        .bind(format!("certificate-{}", documents.len()))
        .fetch_one(&fixture.pool)
        .await
        .unwrap();
        documents.push(document.to_string());
    }
    let lee_completed = |document: &str| json!({ "personId": lee, "completedOn": days_ago(380), "documentId": document });
    let foreign = fixture
        .post(
            &completions,
            &fixture.priya,
            "priya",
            lee_completed(&documents[1]),
        )
        .await;
    assert_eq!(foreign.0, StatusCode::NOT_FOUND);
    assert_eq!(
        foreign,
        fixture
            .post(
                &completions,
                &fixture.priya,
                "priya",
                lee_completed("999999999")
            )
            .await
    );

    // Lee completed it 380 days ago: lapsed, still within the 30 days.
    let (_, lee_recorded) = fixture
        .post(
            &completions,
            &fixture.priya,
            "priya",
            lee_completed(&documents[0]),
        )
        .await;
    assert_eq!(lee_recorded["person"]["state"], "due");
    assert_eq!(
        lee_recorded["person"]["completion"]["document"]["id"],
        documents[0]
    );
    // Proof named for a day that already has a completion without one is kept, not dropped.
    let (status, proven) = fixture
        .post(
            &completions,
            &fixture.priya,
            "priya",
            json!({ "personId": sam, "completedOn": days_ago(400), "documentId": documents[0] }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{proven}");
    assert_eq!(
        proven["person"]["completion"]["document"]["id"],
        documents[0]
    );

    // Another proof never replaces the recorded one.
    let (status, refused) = fixture
        .post(
            &completions,
            &fixture.priya,
            "priya",
            json!({ "personId": sam, "completedOn": days_ago(400), "documentId": documents[2] }),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");

    // A recent completion of Sam stands; withdrawn, Sam is overdue again.
    let (_, recent) = fixture
        .post(
            &completions,
            &fixture.priya,
            "priya",
            json!({ "personId": sam, "completedOn": days_ago(10) }),
        )
        .await;
    assert_eq!(recent["person"]["state"], "complete");
    let completion = recent["person"]["completion"]["id"].as_str().unwrap();
    let (status, _) = fixture
        .post(
            &format!("{completions}/{completion}/withdraw"),
            &fixture.priya,
            "priya",
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, detail) = fixture
        .get(&format!("{TRAININGS}/{id}"), &fixture.priya)
        .await;
    assert_eq!(state_of(&detail, "Sam Ito"), "overdue");
    // Overdue people come first.
    assert_eq!(detail["people"][0]["displayName"], "Sam Ito");
    // Every change is in the training's activity, newest first; a refused completion is not.
    let activity: Vec<&str> = detail["activity"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        activity,
        [
            "completion_withdrawn",
            "completion_recorded",
            "completion_proof_added",
            "completion_recorded",
            "completion_recorded",
            "created"
        ]
    );
    assert_eq!(detail["activity"][0]["personName"], "Sam Ito");

    // An exclusion takes Sam out of the counts; ended, Sam counts again.
    let exclusion: i64 = sqlx::query_scalar(
        "INSERT INTO policy_directory_exclusions
             (workspace_id, person_id, reason, excluded_by_member_id)
         VALUES ($1, $2, 'Parental leave', 'priya') RETURNING id",
    )
    .bind(&fixture.workspace)
    .bind(sam.parse::<i64>().unwrap())
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    let (_, detail) = fixture
        .get(&format!("{TRAININGS}/{id}"), &fixture.priya)
        .await;
    assert_eq!(state_of(&detail, "Sam Ito"), "excluded");
    assert_eq!(detail["training"]["counts"]["overdue"], 0);
    let (_, register) = fixture.get("/api/program/people", &fixture.priya).await;
    let row = register["people"]
        .as_array()
        .unwrap()
        .iter()
        .find(|person| person["displayName"] == "Sam Ito")
        .unwrap();
    assert_eq!(row["excludedReason"], "Parental leave");
    assert_eq!(row["trainings"]["overdue"], 0);
    sqlx::query(
        "UPDATE policy_directory_exclusions
         SET ended_at = statement_timestamp(), ended_by_member_id = 'priya'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&fixture.workspace)
    .bind(exclusion)
    .execute(&fixture.pool)
    .await
    .unwrap();
    let (_, detail) = fixture
        .get(&format!("{TRAININGS}/{id}"), &fixture.priya)
        .await;
    assert_eq!(state_of(&detail, "Sam Ito"), "overdue");

    // A person not assigned to the training gets no completion.
    let rita = fixture.person_id("rita").await;
    let (status, _) = fixture
        .post(
            &completions,
            &fixture.priya,
            "priya",
            json!({ "personId": rita, "completedOn": days_ago(1) }),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn the_people_register_shows_each_persons_trainings_screening_and_overdue_work() {
    let fixture = fixture().await;
    let (_, created) = fixture.create("register", json!({ "dueDays": 1 })).await;
    let id = created["training"]["id"].as_str().unwrap().to_owned();
    // Assigned five days ago with one day to complete it: overdue for everyone not done.
    sqlx::query(
        "UPDATE training_audience SET added_at = statement_timestamp() - interval '5 days'
         WHERE workspace_id = $1",
    )
    .bind(&fixture.workspace)
    .execute(&fixture.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_directory_people SET joined_on = joined_on - 10, department = 'Sales'
         WHERE workspace_id = $1",
    )
    .bind(&fixture.workspace)
    .execute(&fixture.pool)
    .await
    .unwrap();
    fixture
        .post(
            &format!("/api/trainings/{id}/complete"),
            &fixture.lee,
            "lee",
            json!({}),
        )
        .await;
    sqlx::query(
        "INSERT INTO people_joins_screening_imports
             (workspace_id, source_kind, source_name, source_sha256, complete, record_count,
              records, imported_by_member_id)
         VALUES ($1, 'screening_csv', 'Checkr export', repeat('a', 64), true, 1,
                 jsonb_build_array(jsonb_build_object(
                     'workEmail', 'LEE@example.com', 'status', 'completed',
                     'completedOn', '2026-01-05')),
                 'priya')",
    )
    .bind(&fixture.workspace)
    .execute(&fixture.pool)
    .await
    .unwrap();

    let (status, register) = fixture.get("/api/program/people", &fixture.priya).await;
    assert_eq!(status, StatusCode::OK, "{register}");
    let names = register["people"]
        .as_array()
        .unwrap()
        .iter()
        .map(|person| person["displayName"].as_str().unwrap())
        .collect::<Vec<_>>();
    // Overdue people come first, then the complete, then those with nothing assigned, each by name.
    assert_eq!(names, ["Priya Shah", "Sam Ito", "Lee Park", "Rita Auditor"]);
    assert_eq!(register["total"], 4);
    assert_eq!(
        register["sections"],
        json!({ "overdue": 2, "inProgress": 0, "complete": 1, "nothingAssigned": 1, "excluded": 0, "left": 0 })
    );
    let person = |name: &str| {
        register["people"]
            .as_array()
            .unwrap()
            .iter()
            .find(|person| person["displayName"] == name)
            .unwrap()
            .clone()
    };
    let lee = &person("Lee Park");
    assert_eq!(lee["section"], "complete");
    assert_eq!(lee["source"], "member");
    assert_eq!(lee["memberRole"], "participant");
    assert_eq!(
        lee["trainings"],
        json!({ "assigned": 1, "done": 1, "overdue": 0 })
    );
    assert_eq!(lee["screening"], "completed");
    assert_eq!(lee["screeningCompletedOn"], "2026-01-05");
    let sam = &person("Sam Ito");
    assert_eq!(
        sam["trainings"],
        json!({ "assigned": 1, "done": 0, "overdue": 1 })
    );
    assert_eq!(sam["screening"], "not_recorded");
    assert_eq!(sam["section"], "overdue");

    let (_, overdue) = fixture
        .get("/api/program/people?overdue=true&q=sam", &fixture.priya)
        .await;
    assert_eq!(overdue["total"], 1);
    assert_eq!(overdue["people"][0]["displayName"], "Sam Ito");
    assert_eq!(overdue["sections"]["overdue"], 1);
    assert_eq!(overdue["sections"]["complete"], 0);
    let (_, nobody) = fixture
        .get("/api/program/people?q=%25", &fixture.priya)
        .await;
    assert_eq!(nobody["total"], 0);
    let (status, _) = fixture
        .get("/api/program/people?page=0", &fixture.priya)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = fixture.get("/api/program/people", &fixture.sam).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn another_workspaces_training_reads_exactly_like_no_training() {
    let fixture = fixture().await;
    let other = fixture_in_other_workspace(&fixture).await;
    let (_, created) = fixture.create("mine", json!({})).await;
    let id = created["training"]["id"].as_str().unwrap();
    let (missing_status, missing) = fixture.get(&format!("{TRAININGS}/999999999"), &other).await;
    let (status, theirs) = fixture.get(&format!("{TRAININGS}/{id}"), &other).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!((status, theirs), (missing_status, missing));
    // A person's training tool records answer the same way across workspaces.
    let sam = fixture.person_id("sam").await;
    let records = |person: &str| format!("/api/program/people/{person}/training-records");
    assert_eq!(
        fixture.get(&records(&sam), &fixture.priya).await.0,
        StatusCode::OK
    );
    let theirs = fixture.get(&records(&sam), &other).await;
    assert_eq!(theirs.0, StatusCode::NOT_FOUND);
    assert_eq!(theirs, fixture.get(&records("999999999"), &other).await);
}

async fn fixture_in_other_workspace(fixture: &Fixture) -> String {
    let workspace = access::random_token().unwrap();
    member(
        &fixture.pool,
        &fixture.app,
        &workspace,
        "omar",
        "Omar Haddad",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await
}

mod material;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_workspace_keeps_at_most_the_active_trainings_its_list_shows() {
    use crate::training::MAX_ACTIVE_TRAININGS;
    let fixture = fixture().await;
    sqlx::query(
        "INSERT INTO trainings (workspace_id, request_id, created_by_member_id, title,
                                material_kind, material_url, due_days, updated_by_member_id)
         SELECT $1, 'seed-' || n, 'priya', 'Seeded training ' || n, 'link',
                'https://training.example.com/' || n, 30, 'priya'
         FROM generate_series(1, $2::bigint - 1) AS n",
    )
    .bind(&fixture.workspace)
    .bind(MAX_ACTIVE_TRAININGS)
    .execute(&fixture.pool)
    .await
    .unwrap();
    let (status, last) = fixture.create("the-last-one", json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{last}");
    let (status, refused) = fixture
        .create("one-too-many", json!({ "title": "One too many" }))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "training_limit");
    // Every active training is on the list.
    let (status, list) = fixture.get(TRAININGS, &fixture.priya).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(
        list["trainings"].as_array().unwrap().len(),
        usize::try_from(MAX_ACTIVE_TRAININGS).unwrap()
    );
}

const CHART: &str = "/api/program/people/org-chart";

impl Fixture {
    async fn manager(&self, person: &str, manager: Option<&str>) -> (StatusCode, Value) {
        send(
            &self.app,
            Method::PUT,
            &format!("/api/program/people/{person}/manager"),
            &self.priya,
            Some(json!({
                "workspaceId": self.workspace, "memberId": "priya", "managerId": manager,
            })),
        )
        .await
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn org_chart_syncs_before_paging_and_preserves_register_links() {
    let f = fixture().await;
    assert_eq!(f.get(CHART, &f.rita).await.0, StatusCode::FORBIDDEN);
    let (status, first) = f.get(CHART, &f.priya).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let sam = f.person_id("sam").await;
    let lee = f.person_id("lee").await;
    sqlx::query(
        "INSERT INTO policy_directory_people (workspace_id, display_name)
         SELECT $1, 'Ada' FROM generate_series(1, 50)",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    // Excluded, the 50 come after Lee, Priya, Rita and Sam in the register: the chart's page
    // links follow the register's order, not the alphabet.
    sqlx::query(
        "INSERT INTO policy_directory_exclusions
             (workspace_id, person_id, reason, excluded_by_member_id)
         SELECT $1, id, 'Contractor', 'priya' FROM policy_directory_people
         WHERE workspace_id = $1 AND display_name = 'Ada'",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    assert_eq!(f.manager(&sam, Some(&lee)).await.0, StatusCode::NO_CONTENT);
    let (_, page) = f.get(CHART, &f.priya).await;
    assert_eq!(page["people"].as_array().unwrap().len(), 50);
    assert_eq!(page["hasMore"], true);
    let (_, last) = f.get(&format!("{CHART}?page=2"), &f.priya).await;
    assert_eq!(last["hasMore"], false);
    assert!(!last["people"].as_array().unwrap().is_empty());
    let (_, found) = f.get(&format!("{CHART}?q=lee"), &f.priya).await;
    let report = &found["people"][0];
    assert_eq!(report["id"], sam);
    assert_eq!(report["managerId"], lee);
    assert_eq!(report["page"], 1);
    let (_, register) = f
        .get(
            &format!("/api/program/people?page={}", report["page"]),
            &f.priya,
        )
        .await;
    assert!(
        register["people"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| { p["id"] == report["id"] && p["manager"]["id"] == report["managerId"] })
    );
    assert_eq!(
        f.get(&format!("{CHART}?page=0"), &f.priya).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(f.manager(&sam, None).await.0, StatusCode::NO_CONTENT);
    let (_, cleared) = f.get(&format!("{CHART}?q=sam"), &f.priya).await;
    assert_eq!(cleared["people"][0]["managerId"], Value::Null);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn org_chart_enforces_workspace_and_manager_chain_through_departure_and_deletion() {
    let f = fixture().await;
    let other = fixture().await;
    f.get(CHART, &f.priya).await;
    other.get(CHART, &other.priya).await;
    let sam = f.person_id("sam").await;
    let lee = f.person_id("lee").await;
    let priya = f.person_id("priya").await;
    let foreign = other.person_id("sam").await;
    let missing = f.manager("9223372036854775807", None).await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    assert_eq!(f.manager(&foreign, None).await, missing);
    assert_eq!(f.manager(&sam, Some(&foreign)).await, missing);
    let (_, page) = f.get(CHART, &f.priya).await;
    assert!(
        page["people"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["id"] != foreign)
    );
    for (id, code) in [(&sam, "23514"), (&foreign, "23503")] {
        let error = sqlx::query(
            "UPDATE policy_directory_people SET manager_id = $3::text::bigint
             WHERE workspace_id = $1 AND id = $2::text::bigint",
        )
        .bind(&f.workspace)
        .bind(&sam)
        .bind(id)
        .execute(&f.pool)
        .await
        .unwrap_err();
        assert_eq!(
            error.as_database_error().unwrap().code().as_deref(),
            Some(code)
        );
    }
    assert_eq!(f.manager(&sam, Some(&sam)).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(f.manager(&sam, Some(&lee)).await.0, StatusCode::NO_CONTENT);
    assert_eq!(
        f.manager(&lee, Some(&priya)).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        f.manager(&priya, Some(&sam)).await.0,
        StatusCode::BAD_REQUEST
    );
    sqlx::query(
        "UPDATE policy_directory_people SET active = false, left_on = CURRENT_DATE, left_at = now()
         WHERE workspace_id = $1 AND member_id = 'lee'",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    assert_eq!(f.manager(&sam, Some(&lee)).await, missing);
    let (_, chart) = f.get(&format!("{CHART}?q=sam"), &f.priya).await;
    assert_eq!(chart["people"][0]["id"], sam);
    assert_eq!(chart["people"][0]["managerId"], Value::Null);
    sqlx::query(
        "DELETE FROM policy_directory_people WHERE workspace_id = $1 AND member_id = 'lee'",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    let manager: Option<i64> = sqlx::query_scalar(
        "SELECT manager_id FROM policy_directory_people WHERE workspace_id = $1 AND member_id = 'sam'",
    ).bind(&f.workspace).fetch_one(&f.pool).await.unwrap();
    assert_eq!(manager, None);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn org_chart_concurrent_reversals_cannot_both_commit() {
    let f = fixture().await;
    f.get(CHART, &f.priya).await;
    let sam = f.person_id("sam").await;
    let lee = f.person_id("lee").await;
    let (a, b) = tokio::join!(f.manager(&sam, Some(&lee)), f.manager(&lee, Some(&sam)));
    let mut statuses = [a.0, b.0];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::NO_CONTENT, StatusCode::BAD_REQUEST]);
}
