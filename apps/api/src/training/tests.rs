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
    let (status, denied) = fixture
        .post(
            "/api/program/training-files",
            &fixture.sam,
            "sam",
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(denied["error"], "document_access_denied");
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

    // A completion that lapsed before the assignment leaves the assignment's full 30 days.
    let (status, lapsed) = fixture
        .post(
            &format!("/api/trainings/{id}/complete"),
            &fixture.sam,
            "sam",
            json!({ "completedOn": days_ago(500) }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{lapsed}");
    assert_eq!(lapsed["state"], "due", "{lapsed}");
    assert!(lapsed["dueOn"].as_str().unwrap() > days_ago(0).as_str());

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
    assert_eq!(completions, 2);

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
    a_training_with_questions_is_complete_once_every_answer_is_right(&fixture).await;
}

/// The right answers stay on the server, a wrong answer records nothing, and the completion names the
/// version of the questions that was answered.
async fn a_training_with_questions_is_complete_once_every_answer_is_right(fixture: &Fixture) {
    let questions = json!([
        { "question": "Who do you tell first?", "options": ["Nobody", "Security"], "answer": 1 },
        { "question": "When?", "options": ["At once", "Next week", "Never"], "answer": 0 },
    ]);
    let mut twice = questions.clone();
    twice[0]["options"][1] = json!(" Nobody ");
    let (status, refused) = fixture
        .create("asked", json!({ "title": "Asked", "questions": twice }))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refused["error"], "training_questions_invalid");
    let (status, created) = fixture
        .create("asked", json!({ "title": "Asked", "questions": questions }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["questionVersions"][0]["questions"], questions);
    let id = created["training"]["id"].as_str().unwrap();
    let read_mine = || async {
        let (_, mine) = fixture.get("/api/trainings/mine", &fixture.sam).await;
        mine["trainings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] == id)
            .unwrap()
            .clone()
    };
    let mine = read_mine().await;
    assert_eq!(mine["questionVersion"], 1);
    assert_eq!(
        mine["questions"],
        json!([
            { "question": "Who do you tell first?", "options": ["Nobody", "Security"] },
            { "question": "When?", "options": ["At once", "Next week", "Never"] },
        ])
    );

    let (status, refused) = fixture
        .post(
            &format!("/api/trainings/{id}/complete"),
            &fixture.sam,
            "sam",
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["error"], "training_questions_unanswered");

    let answer = |version: i32, answers: Value| async move {
        fixture
            .post(
                &format!("/api/trainings/{id}/answers"),
                &fixture.sam,
                "sam",
                json!({ "questionVersion": version, "answers": answers }),
            )
            .await
    };
    assert_eq!(answer(1, json!([1])).await.0, StatusCode::BAD_REQUEST);
    let (status, wrong) = answer(1, json!([0, 0])).await;
    assert_eq!(status, StatusCode::OK, "{wrong}");
    assert_eq!(wrong["wrong"], json!([0]));
    assert_eq!(wrong["training"], mine);
    assert_eq!(read_mine().await["state"], "due");

    // A save that says nothing about questions keeps them; other questions are the next version.
    let save = |read: Value, questions: Option<Value>| async move {
        let mut body = json!({
            "workspaceId": fixture.workspace, "memberId": "priya", "title": "Asked",
            "materialKind": "video", "materialUrl": "https://videos.example.com/awareness",
            "dueDays": 30, "audience": { "everyone": true },
            "expectedUpdatedAt": read["training"]["updatedAt"],
        });
        if let Some(questions) = questions {
            body["questions"] = questions;
        }
        let path = format!("{TRAININGS}/{id}");
        let (status, saved) =
            send(&fixture.app, Method::PUT, &path, &fixture.priya, Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{saved}");
        saved
    };
    let kept = save(created.clone(), None).await;
    assert_eq!(kept["training"]["questionVersion"], 1);
    let changed = save(kept, Some(json!([questions[0]]))).await;
    assert_eq!(changed["training"]["questionVersion"], 2);
    let (status, stale) = answer(1, json!([1, 0])).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(stale["error"], "training_questions_changed");
    let (status, right) = answer(2, json!([1])).await;
    assert_eq!(status, StatusCode::OK, "{right}");
    assert_eq!(right["wrong"], json!([]));
    assert_eq!(right["training"]["state"], "complete");

    // The version that was answered stays readable after the questions are removed.
    let removed = save(changed, Some(json!([]))).await;
    assert_eq!(removed["training"]["questionVersion"], Value::Null);
    assert_eq!(removed["questionVersions"][0]["version"], 2);
    let sam = removed["people"]
        .as_array()
        .unwrap()
        .iter()
        .find(|person| person["displayName"] == "Sam Ito")
        .unwrap();
    assert_eq!(sam["completion"]["questionVersion"], 2);
    assert_eq!(sam["completion"]["selfAttested"], true);

    // A manager's record of the same day keeps what it says and names the version passed after it.
    let person = sam["personId"].as_str().unwrap();
    let completion = sam["completion"]["id"].as_str().unwrap();
    let path = format!("{TRAININGS}/{id}/completions/{completion}/withdraw");
    let (status, withdrawn) = fixture
        .post(&path, &fixture.priya, "priya", json!({}))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{withdrawn}");
    let asked = save(removed.clone(), Some(questions.clone())).await;
    assert_eq!(asked["training"]["questionVersion"], 3);
    let (status, recorded) = fixture
        .post(
            &format!("{TRAININGS}/{id}/completions"),
            &fixture.priya,
            "priya",
            json!({ "personId": person, "completedOn": Utc::now().date_naive(), "reference": "CERT-7" }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");
    assert_eq!(answer(3, json!([1, 0])).await.0, StatusCode::OK);
    assert_eq!(answer(3, json!([1, 0])).await.0, StatusCode::OK);
    let (_, detail) = fixture
        .get(&format!("{TRAININGS}/{id}"), &fixture.priya)
        .await;
    let sam = detail["people"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["personId"] == person)
        .unwrap();
    assert_eq!(sam["completion"]["questionVersion"], 3);
    assert_eq!(sam["completion"]["selfAttested"], false);
    assert_eq!(sam["completion"]["reference"], "CERT-7");
    let activity: Vec<_> = detail["activity"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| {
            (
                event["kind"].as_str().unwrap(),
                event["questionVersion"].as_i64(),
            )
        })
        .collect();
    assert_eq!(
        activity,
        [
            ("questions_passed", Some(3)),
            ("completion_recorded", None),
            ("questions_changed", Some(3)),
            ("completion_withdrawn", None),
            ("questions_changed", None),
            ("completion_recorded", Some(2)),
            ("questions_changed", Some(2)),
            ("changed", None),
            ("created", None),
        ]
    );

    // The new hire checklist, which an audit samples, names the version too.
    sqlx::query(
        "INSERT INTO new_hires (workspace_id, person_id, start_on, added_by_member_id)
         VALUES ($1, $2, $3, 'priya')",
    )
    .bind(&fixture.workspace)
    .bind(person.parse::<i64>().unwrap())
    .bind(Utc::now().date_naive())
    .execute(&fixture.pool)
    .await
    .unwrap();
    let (status, hires) = fixture.get("/api/program/new-hires", &fixture.priya).await;
    assert_eq!(status, StatusCode::OK, "{hires}");
    let trainings = hires["records"][0]["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|step| step["key"] == "trainings")
        .unwrap();
    assert_eq!(
        trainings["questionsPassed"],
        json!([{ "training": "Asked", "questionVersion": 3 }])
    );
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
    let path = format!("{TRAININGS}/{id}");
    let (_, read) = fixture.get(&path, &fixture.priya).await;
    let save = |title: &str, read: &Value| {
        send(
            &fixture.app,
            Method::PUT,
            &path,
            &fixture.priya,
            Some(json!({
                "workspaceId": fixture.workspace,
                "memberId": "priya",
                "title": title,
                "materialKind": "link",
                "materialUrl": "https://learn.example.com/secure-coding",
                "dueDays": 14,
                "audience": { "personIds": [sam] },
                "expectedUpdatedAt": read,
            })),
        )
    };
    let (status, updated) = save("Secure coding", &read["training"]["updatedAt"]).await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    // A save on the training as it was before that change, or on none by name, replaces nothing.
    for (stale, status, error) in [
        (
            &read["training"]["updatedAt"],
            StatusCode::CONFLICT,
            "revision_changed",
        ),
        (
            &Value::Null,
            StatusCode::BAD_REQUEST,
            "expected_updated_at_required",
        ),
    ] {
        assert_eq!(
            save("Lost update", stale).await,
            (status, json!({ "error": error }))
        );
    }
    let (_, kept) = fixture.get(&path, &fixture.priya).await;
    assert_eq!(kept["training"]["title"], "Secure coding");
    assert_eq!(updated["training"]["counts"]["assigned"], 1);
    assert_eq!(
        updated["training"]["audience"]["people"][0]["displayName"],
        "Sam Ito"
    );
    assert_eq!(state_of(&updated, "Sam Ito"), "due");
    let (_, lee) = fixture.get("/api/trainings/mine", &fixture.lee).await;
    assert_eq!(lee["trainings"], json!([]));

    // Each was told once, when the training became theirs: a save that changes nobody tells nobody, and
    // a member added to a group is told of the training it has.
    let (status, renamed) = save("Secure coding basics", &updated["training"]["updatedAt"]).await;
    assert_eq!(status, StatusCode::OK, "{renamed}");
    let (status, created) = fixture
        .create(
            "code-review",
            json!({ "title": "Code review", "audience": { "groupIds": [engineering] } }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let (status, added) = fixture
        .post(
            &format!("/api/program/policy-audience/groups/{engineering}/members"),
            &fixture.priya,
            "priya",
            json!({ "requestId": "add-sam", "memberIds": ["sam"] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{added}");
    let told: Vec<(String, Value)> = sqlx::query_as(
        "SELECT target_title, recipient_scope->'ids' FROM notification_events
         WHERE workspace_id = $1 AND event_kind = 'assignment' AND target_kind = 'training'
         ORDER BY id",
    )
    .bind(&fixture.workspace)
    .fetch_all(&fixture.pool)
    .await
    .unwrap();
    assert_eq!(
        told,
        [
            ("Secure coding".to_owned(), json!(["lee"])),
            ("Secure coding".to_owned(), json!(["sam"])),
            ("Code review".to_owned(), json!(["lee"])),
            ("Code review".to_owned(), json!(["sam"])),
        ]
    );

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
    let left = sam_mine["trainings"].as_array().unwrap();
    assert_eq!(left.len(), 1, "{sam_mine}");
    assert_eq!(left[0]["title"], "Code review");
    let (status, _) = fixture
        .get(&format!("{TRAININGS}/{id}"), &fixture.priya)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn another_workspaces_training_reads_exactly_like_no_training() {
    let fixture = fixture().await;
    let (other_workspace, other) = fixture_in_other_workspace(&fixture).await;
    let (_, created) = fixture.create("mine", json!({})).await;
    let id = created["training"]["id"].as_str().unwrap();
    let (missing_status, missing) = fixture.get(&format!("{TRAININGS}/999999999"), &other).await;
    let (status, theirs) = fixture.get(&format!("{TRAININGS}/{id}"), &other).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!((status, theirs), (missing_status, missing));
    let mut answers = Vec::new();
    for training in [id, "999999999"] {
        let body = json!({
            "workspaceId": other_workspace, "memberId": "omar", "questionVersion": 1, "answers": [0],
        });
        let path = format!("/api/trainings/{training}/answers");
        answers.push(send(&fixture.app, Method::POST, &path, &other, Some(body)).await);
    }
    assert_eq!(answers[0].0, StatusCode::NOT_FOUND);
    assert_eq!(answers[0], answers[1]);
    // A person's training tool records answer the same way across workspaces.
    let sam = fixture.person_id("sam").await;
    let records = |person: &str| format!("/api/program/people/{person}/training-records");
    let enrollments = ["primary", "unknown", "shared"].map(|name| {
        json!({
            "workEmail": format!("{name}@example.com"), "recordId": name,
            "status": "completed", "completedOn": "2026-10-02"
        })
    });
    let snapshot = json!({
        "asOf": Utc::now(), "complete": true,
        "users": [
            ["primary@example.com", "sam@example.com"],
            ["unknown@example.com"],
            ["shared@example.com", "lee@example.com", "priya@example.com"],
            ["no-course@example.com"]
        ],
        "records": enrollments
    });
    sqlx::query(
        "INSERT INTO training_completion_snapshots (workspace_id, provider, as_of, complete, snapshot)
         VALUES ($1, 'knowbe4', now(), true, $2)",
    )
    .bind(&fixture.workspace)
    .bind(snapshot)
    .execute(&fixture.pool)
    .await
    .unwrap();
    let (status, panel) = fixture.get(&records(&sam), &fixture.priya).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(panel["records"][0]["completedOn"], "2026-10-02");
    let (_, list) = fixture.get(TRAININGS, &fixture.priya).await;
    let unmatched = list["unmatched"].as_array().unwrap();
    assert_eq!(unmatched.len(), 3);
    assert_eq!(unmatched[0]["email"], "no-course@example.com");
    assert_eq!(unmatched[1]["email"], "shared@example.com");
    assert_eq!(unmatched[2]["records"][0]["status"], "completed");
    assert_eq!(
        fixture.get(TRAININGS, &other).await.1["unmatched"],
        json!([])
    );
    let theirs = fixture.get(&records(&sam), &other).await;
    assert_eq!(theirs.0, StatusCode::NOT_FOUND);
    assert_eq!(theirs, fixture.get(&records("999999999"), &other).await);
    // So does the person's own record, which names their policies, trainings and accounts.
    let record = |person: &str| format!("/api/program/people/{person}");
    let (status, mine) = fixture.get(&record(&sam), &fixture.priya).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(mine["person"]["id"], sam);
    let theirs = fixture.get(&record(&sam), &other).await;
    assert_eq!(theirs.0, StatusCode::NOT_FOUND);
    assert_eq!(theirs, fixture.get(&record("999999999"), &other).await);
}

/// Another workspace and the session of its manager, `omar`.
async fn fixture_in_other_workspace(fixture: &Fixture) -> (String, String) {
    let workspace = access::random_token().unwrap();
    let omar = member(
        &fixture.pool,
        &fixture.app,
        &workspace,
        "omar",
        "Omar Haddad",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    (workspace, omar)
}

const CHART: &str = "/api/program/people/org-chart";

impl Fixture {
    async fn manager(&self, person: &str, manager: Option<&str>) -> (StatusCode, Value) {
        self.manager_read_as(person, None, manager).await
    }

    /// Sets the manager of a person who was read with the manager `expected`, empty for none.
    async fn manager_read_as(
        &self,
        person: &str,
        expected: Option<&str>,
        manager: Option<&str>,
    ) -> (StatusCode, Value) {
        send(
            &self.app,
            Method::PUT,
            &format!("/api/program/people/{person}/manager"),
            &self.priya,
            Some(json!({
                "workspaceId": self.workspace, "memberId": "priya", "managerId": manager,
                "expectedManagerId": expected,
            })),
        )
        .await
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn org_chart_concurrent_reversals_cannot_both_commit() {
    let f = fixture().await;
    f.get(CHART, &f.priya).await;
    let sam = f.person_id("sam").await;
    let lee = f.person_id("lee").await;
    // Two managers chosen for a person who had none: the later choice does not replace the earlier.
    let priya = f.person_id("priya").await;
    let (a, b) = tokio::join!(
        f.manager_read_as(&priya, Some(""), Some(&lee)),
        f.manager_read_as(&priya, Some(""), Some(&sam)),
    );
    let mut statuses = [a.0, b.0];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::NO_CONTENT, StatusCode::CONFLICT]);
    let (a, b) = tokio::join!(f.manager(&sam, Some(&lee)), f.manager(&lee, Some(&sam)));
    let mut statuses = [a.0, b.0];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::NO_CONTENT, StatusCode::BAD_REQUEST]);
}
