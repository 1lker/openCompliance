use chrono::Days;

use super::*;

const REGISTER: &str = "/api/workspace/evidence-requests";
const REASSIGN: &str = "/api/workspace/evidence-requests/reassign";
const DUE_DATE: &str = "/api/workspace/evidence-requests/due-date";
const MY_WORK: &str = "/api/my-work";

async fn database() -> PgPool {
    crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .await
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

/// The `(control, request)` keys of every request a register page lists, in its order.
fn keys(register: &Value) -> Vec<(String, String)> {
    register["requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|request| {
            (
                request["controlId"].as_str().unwrap().to_owned(),
                request["id"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

/// The evidence requests in a member's My work, every group, as `(control, request)` keys.
fn my_work_requests(body: &Value) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for group in body["groups"].as_object().unwrap().values() {
        for item in group["items"].as_array().unwrap() {
            if item["kind"] == "evidence_request" {
                found.push((
                    item["parentId"].as_str().unwrap().to_owned(),
                    item["id"].as_str().unwrap().to_owned(),
                ));
            }
        }
    }
    found.sort();
    found
}

struct Fixture {
    app: Router,
    workspace: String,
    operator: String,
    today: NaiveDate,
}

impl Fixture {
    async fn control(&self, request_id: &str, title: &str) -> String {
        let (status, body) = call(
            &self.app,
            CONTROLS,
            Some(&self.operator),
            Some(json!({"workspaceId":self.workspace,"memberId":"operator","requestId":request_id,
                "title":title,"objective":"Keep the evidence current.","scope":"Production",
                "ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2030-01-02"})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["control"]["id"].as_str().unwrap().to_owned()
    }

    async fn request(
        &self,
        control: &str,
        request_id: &str,
        assignee: &str,
        due_on: NaiveDate,
    ) -> (String, String) {
        let (status, body) = call(
            &self.app,
            &format!("{CONTROLS}/{control}/evidence-requests"),
            Some(&self.operator),
            Some(
                json!({"workspaceId":self.workspace,"memberId":"operator","requestId":request_id,
                "expectedRevision":1,"assigneeMemberId":assignee,
                "prompt":"Provide the access review export.","dueOn":due_on}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        (
            control.to_owned(),
            body["request"]["id"].as_str().unwrap().to_owned(),
        )
    }

    async fn register(&self, query: &str) -> Value {
        let (status, body) = call(
            &self.app,
            &format!("{REGISTER}{query}"),
            Some(&self.operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{query}: {body}");
        body
    }
}

fn key_json(key: &(String, String)) -> Value {
    json!({"controlId":key.0,"id":key.1})
}

/// The state the register gives each request, by `(control, request)` key.
fn states(register: &Value) -> std::collections::BTreeMap<(String, String), String> {
    register["requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|request| {
            (
                (
                    request["controlId"].as_str().unwrap().to_owned(),
                    request["id"].as_str().unwrap().to_owned(),
                ),
                request["state"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

impl Fixture {
    /// The fixture operator, as assignee, submits a custody record for request `key`.
    async fn submit(&self, key: &(String, String), request_id: &str) {
        let (status, body) = call(
            &self.app,
            &format!("{CONTROLS}/{}/evidence-requests/{}/submit", key.0, key.1),
            Some(&self.operator),
            Some(
                json!({"workspaceId":self.workspace,"memberId":"operator","requestId":request_id,
                "submission":{"kind":"record","title":"Access review export",
                    "documentReference":format!("private-{request_id}"),
                    "documentDigest":format!("sha256:{}","d".repeat(64)),"evidenceOn":self.today}}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }

    /// `reviewer` records decision `kind` on the first submission to request `key`.
    async fn review(&self, reviewer: &str, key: &(String, String), kind: &str) {
        let (status, body) = call(
            &self.app,
            &format!("{CONTROLS}/{}/evidence-requests/{}/review", key.0, key.1),
            Some(reviewer),
            Some(json!({"workspaceId":self.workspace,"memberId":"priya",
                "requestId":format!("review-{}-{kind}", key.1),"attempt":1,
                "review":{"kind":kind,"reason":"Checked against the export."}})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }

    /// A control whose monthly evidence covers last month but not this month, with its grace
    /// window still open today: its evidence is due soon.
    async fn due_soon_control(&self, pool: &PgPool) -> String {
        let (start, previous_start, previous_end): (NaiveDate, NaiveDate, NaiveDate) =
            sqlx::query_as(
                "SELECT lower(current_period),lower(previous_period),upper(previous_period)-1
                 FROM (SELECT control_evidence_period('monthly',$1) AS current_period) now
                 CROSS JOIN LATERAL (
                     SELECT control_evidence_period('monthly',lower(current_period)-1) AS previous_period
                 ) earlier",
            )
            .bind(self.today)
            .fetch_one(pool)
            .await
            .unwrap();
        let grace = i32::try_from((self.today - start).num_days()).unwrap() + 1;
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO program_controls
                (workspace_id,title,objective,scope,owner_member_id,applicability,next_review_on,
                 created_by_member_id,request_id,evidence_cadence,evidence_interval,evidence_grace_days,
                 created_at)
             VALUES ($1,'Monthly access review','Review who can reach production','Production',
                     'operator','applicable','2030-01-02','operator','due-soon-control',
                     'periodic_manual','monthly',$2,statement_timestamp()-interval '1 year')
             RETURNING id",
        )
        .bind(&self.workspace)
        .bind(grace)
        .fetch_one(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO control_manual_evidence
                (workspace_id,control_id,control_revision,title,document_reference,document_digest,
                 evidence_on,covers_from,covers_to,submitted_by_member_id,request_id)
             VALUES ($1,$2,1,'Access review','access-review','sha256:' || repeat('b',64),
                     $4,$3,$4,'operator','last-month-review')",
        )
        .bind(&self.workspace)
        .bind(id)
        .bind(previous_start)
        .bind(previous_end)
        .execute(pool)
        .await
        .unwrap();
        id.to_string()
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_request_is_collected_only_once_a_reviewer_accepted_its_evidence() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let priya = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let fixture = Fixture {
        app: app.clone(),
        workspace: workspace.clone(),
        operator: operator.clone(),
        today,
    };
    let due = today.checked_add_days(Days::new(10)).unwrap();
    let yesterday = today.checked_sub_days(Days::new(1)).unwrap();
    // A control with no evidence at all, one whose only request is accepted, one with expired
    // evidence and one whose monthly evidence is due soon.
    let bare = fixture.control("bare-control", "Access reviews").await;
    let accepted_control = fixture
        .control("accepted-control", "Change approvals")
        .await;
    let stale = fixture.control("stale-control", "Backups").await;
    let due_soon = fixture.due_soon_control(&pool).await;
    let open = fixture.request(&bare, "open", "operator", due).await;
    let unreviewed = fixture.request(&bare, "unreviewed", "operator", due).await;
    let rejected = fixture.request(&bare, "rejected", "operator", due).await;
    let returned = fixture.request(&bare, "returned", "operator", due).await;
    let overdue = fixture.request(&bare, "overdue", "operator", due).await;
    let accepted = fixture
        .request(&accepted_control, "accepted", "operator", due)
        .await;
    let stale_open = fixture.request(&stale, "stale-open", "operator", due).await;
    let due_soon_open = fixture
        .request(&due_soon, "due-soon-open", "operator", due)
        .await;
    sqlx::query(
        "UPDATE control_evidence_requests SET due_on=$2 WHERE workspace_id=$1 AND request_id='overdue'",
    )
    .bind(&workspace)
    .bind(yesterday)
    .execute(&pool)
    .await
    .unwrap();
    for (key, nonce) in [
        (&unreviewed, "unreviewed-submission"),
        (&rejected, "rejected-submission"),
        (&returned, "returned-submission"),
        (&accepted, "accepted-submission"),
    ] {
        fixture.submit(key, nonce).await;
    }
    fixture.review(&priya, &rejected, "rejected").await;
    fixture.review(&priya, &returned, "returned").await;
    fixture.review(&priya, &accepted, "accepted").await;
    let (status, recorded) = call(
        &app,
        &format!("{CONTROLS}/{stale}/manual-evidence"),
        Some(&operator),
        Some(json!({"workspaceId":workspace,"memberId":"operator","requestId":"expired-backup",
            "expectedRevision":1,"title":"Backup restore test","documentReference":"private-backup-test",
            "documentDigest":format!("sha256:{}","b".repeat(64)),
            "evidenceOn":today.checked_sub_days(Days::new(2)).unwrap(),"validUntil":yesterday})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");

    let register = fixture.register("").await;
    let found = states(&register);
    for (key, expected) in [
        (&accepted, "collected"),
        // Waiting for review, rejected or returned: no control evidence came of it.
        (&unreviewed, "never_provided"),
        (&rejected, "never_provided"),
        (&returned, "never_provided"),
        (&open, "never_provided"),
        (&overdue, "overdue"),
        (&stale_open, "stale"),
        (&due_soon_open, "due_soon"),
    ] {
        assert_eq!(found[key], expected, "{key:?}: {register}");
    }
    assert_eq!(
        register["counts"],
        json!({"collected":1,"dueSoon":1,"overdue":1,"stale":1,"neverProvided":4,"total":8})
    );
    let returned_row = register["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|request| request["id"] == returned.1.as_str())
        .unwrap();
    assert_eq!(returned_row["awaitingSubmission"], true);
    let collected = fixture.register("?state=collected").await;
    assert_eq!(keys(&collected), std::slice::from_ref(&accepted));
    let due_soon_only = fixture.register("?state=due_soon").await;
    assert_eq!(keys(&due_soon_only), std::slice::from_ref(&due_soon_open));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_register_lists_every_request_with_its_freshness_state_and_counts_that_add_up() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let _left = sign_in(&pool, &app, &workspace, "left", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let foreign = sign_in(
        &pool,
        &app,
        &access::random_token().unwrap(),
        "operator",
        Role::Operator,
    )
    .await;
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let fixture = Fixture {
        app: app.clone(),
        workspace: workspace.clone(),
        operator: operator.clone(),
        today,
    };
    let yesterday = today.checked_sub_days(Days::new(1)).unwrap();
    let tomorrow = today.checked_add_days(Days::new(1)).unwrap();

    let fresh = fixture.control("fresh-control", "Access reviews").await;
    let stale = fixture.control("stale-control", "Backups").await;
    let overdue_mine = fixture
        .request(&fresh, "overdue-mine", "operator", tomorrow)
        .await;
    let overdue_left = fixture
        .request(&fresh, "overdue-left", "left", tomorrow)
        .await;
    let open_left = fixture.request(&fresh, "open-left", "left", tomorrow).await;
    let answered = fixture
        .request(&fresh, "answered", "operator", tomorrow)
        .await;
    let stale_open = fixture
        .request(&stale, "stale-open", "operator", tomorrow)
        .await;
    sqlx::query(
        "UPDATE control_evidence_requests SET due_on=$2 WHERE workspace_id=$1 AND request_id IN ('overdue-mine','overdue-left')",
    )
    .bind(&workspace)
    .bind(yesterday)
    .execute(&pool)
    .await
    .unwrap();
    let (status, submitted) = call(
        &app,
        &format!("{CONTROLS}/{}/evidence-requests/{}/submit", answered.0, answered.1),
        Some(&operator),
        Some(json!({"workspaceId":workspace,"memberId":"operator","requestId":"answered-submission",
            "submission":{"kind":"record","title":"Access review export",
                "documentReference":"private-access-review","documentDigest":format!("sha256:{}","a".repeat(64)),
                "evidenceOn":today}})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{submitted}");
    // Evidence on the backup control that expired yesterday: it exists but no longer counts.
    let (status, recorded) = call(
        &app,
        &format!("{CONTROLS}/{stale}/manual-evidence"),
        Some(&operator),
        Some(json!({"workspaceId":workspace,"memberId":"operator","requestId":"expired-backup",
            "expectedRevision":1,"title":"Backup restore test","documentReference":"private-backup-test",
            "documentDigest":format!("sha256:{}","b".repeat(64)),
            "evidenceOn":today.checked_sub_days(Days::new(2)).unwrap(),"validUntil":yesterday})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");
    crate::members::codes::revoke(&pool, &workspace, "left")
        .await
        .unwrap();

    let all = fixture.register("").await;
    assert_eq!(all["asOf"], json!(fixture.today));
    assert_eq!(all["matching"], 5);
    assert_eq!(
        all["counts"],
        json!({"collected":0,"dueSoon":0,"overdue":2,"stale":1,"neverProvided":2,"total":5})
    );
    assert_eq!(all["nextAfter"], Value::Null);
    let state_of = |key: &(String, String)| {
        all["requests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|request| {
                request["controlId"] == key.0.as_str() && request["id"] == key.1.as_str()
            })
            .map(|request| request["state"].clone())
            .unwrap()
    };
    assert_eq!(state_of(&overdue_mine), "overdue");
    assert_eq!(state_of(&overdue_left), "overdue");
    assert_eq!(state_of(&open_left), "never_provided");
    // Submitted and not reviewed yet: nothing became control evidence.
    assert_eq!(state_of(&answered), "never_provided");
    assert_eq!(state_of(&stale_open), "stale");
    let answered_row = all["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|request| request["id"] == answered.1.as_str())
        .unwrap();
    assert_eq!(answered_row["awaitingSubmission"], false);
    assert!(answered_row["lastSubmittedAt"].is_string());
    // Earliest due first.
    assert_eq!(
        &keys(&all)[..2],
        &[overdue_mine.clone(), overdue_left.clone()]
    );
    assert_eq!(all["controls"].as_array().unwrap().len(), 2);
    // Only active members are owner choices; the request of the member who left is under No owner.
    assert_eq!(
        all["owners"]
            .as_array()
            .unwrap()
            .iter()
            .map(|owner| owner["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["operator"]
    );

    // Overdue with no owner: the one overdue request whose assignee left.
    let filtered = fixture.register("?state=overdue&owner=none").await;
    assert_eq!(keys(&filtered), std::slice::from_ref(&overdue_left));
    assert_eq!(filtered["matching"], 1);
    assert_eq!(filtered["counts"]["total"], 2);
    assert_eq!(filtered["counts"]["neverProvided"], 1);
    let by_control = fixture.register(&format!("?control={stale}")).await;
    assert_eq!(keys(&by_control), std::slice::from_ref(&stale_open));
    let several = fixture.register("?state=stale,never_provided").await;
    assert_eq!(several["matching"], 3);
    let owner = fixture.register("?owner=operator").await;
    assert_eq!(owner["counts"]["total"], 3);

    for refused in [
        "?state=late",
        "?owner=Bad%20Id",
        "?control=0",
        "?state=overdue,,stale",
        "?afterDueOn=2026-01-01",
    ] {
        let (status, _) = call(&app, &format!("{REGISTER}{refused}"), Some(&operator), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    }
    let (status, _) = call(&app, REGISTER, Some(&reviewer), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, other) = call(&app, REGISTER, Some(&foreign), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(other["counts"]["total"], 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_register_pages_every_request_without_losing_one() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let fixture = Fixture {
        app: app.clone(),
        workspace: workspace.clone(),
        operator,
        today: NaiveDate::MIN,
    };
    let control = fixture.control("paged-control", "Change approvals").await;
    let control_id = control.parse::<i64>().unwrap();
    sqlx::query(
        "INSERT INTO control_evidence_requests (workspace_id,control_id,control_revision,assignee_member_id,prompt,due_on,requested_by_member_id,request_id)
         SELECT $1,$2,1,'operator','Paged request ' || n,DATE '2030-01-01' + (n % 3),'operator','paged-' || n
         FROM generate_series(1,65) n",
    )
    .bind(&workspace)
    .bind(control_id)
    .execute(&pool)
    .await
    .unwrap();
    let mut seen = Vec::new();
    let mut query = String::new();
    loop {
        let page = fixture.register(&query).await;
        assert_eq!(page["counts"]["total"], 65);
        seen.extend(keys(&page));
        let Some(next) = page["nextAfter"].as_object() else {
            break;
        };
        query = format!(
            "?afterDueOn={}&afterControlId={}&afterId={}",
            next["dueOn"].as_str().unwrap(),
            next["controlId"].as_str().unwrap(),
            next["id"].as_str().unwrap()
        );
    }
    assert_eq!(seen.len(), 65);
    let distinct: std::collections::BTreeSet<_> = seen.iter().collect();
    assert_eq!(distinct.len(), 65);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reassigning_three_requests_at_once_moves_them_to_the_new_owners_my_work() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let priya = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let fixture = Fixture {
        app: app.clone(),
        workspace: workspace.clone(),
        operator: operator.clone(),
        today,
    };
    let due = today.checked_add_days(Days::new(10)).unwrap();
    let first = fixture.control("first-control", "Access reviews").await;
    let second = fixture.control("second-control", "Backups").await;
    let a = fixture.request(&first, "a", "operator", due).await;
    let b = fixture.request(&first, "b", "operator", due).await;
    let c = fixture.request(&second, "c", "participant", due).await;
    let untouched = fixture.request(&second, "untouched", "operator", due).await;
    let (_, before) = call(&app, MY_WORK, Some(&priya), None).await;
    assert!(my_work_requests(&before).is_empty());

    let batch = json!({"workspaceId":workspace,"memberId":"operator","requestId":"bulk-reassign",
        "requests":[key_json(&a),key_json(&b),key_json(&c)],
        "assigneeMemberId":"priya","reason":"Priya runs the access review this quarter."});
    let (status, moved) = call(&app, REASSIGN, Some(&operator), Some(batch.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{moved}");
    assert_eq!(moved["updated"].as_array().unwrap().len(), 3);
    assert_eq!(moved["skipped"], json!([]));
    let (_, after) = call(&app, MY_WORK, Some(&priya), None).await;
    let mut expected = vec![a.clone(), b.clone(), c.clone()];
    expected.sort();
    assert_eq!(my_work_requests(&after), expected);
    let (_, left_behind) = call(&app, MY_WORK, Some(&participant), None).await;
    assert!(my_work_requests(&left_behind).is_empty());
    let (_, still_mine) = call(&app, MY_WORK, Some(&operator), None).await;
    assert_eq!(
        my_work_requests(&still_mine),
        std::slice::from_ref(&untouched)
    );
    // The reason and the earlier assignee stay on each request.
    let (_, detail) = call(
        &app,
        &format!("{CONTROLS}/{}/evidence-requests/{}", c.0, c.1),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(
        detail["request"]["reassignments"][0]["from"]["id"],
        "participant"
    );
    assert_eq!(detail["request"]["reassignments"][0]["to"]["id"], "priya");

    // An exact retry answers the same; the request ID with other content is refused.
    let (status, again) = call(&app, REASSIGN, Some(&operator), Some(batch.clone())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again["updated"], moved["updated"]);
    let mut reused = batch.clone();
    reused["reason"] = json!("Another reason.");
    let (status, _) = call(&app, REASSIGN, Some(&operator), Some(reused)).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // A request already with the assignee, or answered, is skipped and named.
    let (status, submitted) = call(
        &app,
        &format!("{CONTROLS}/{}/evidence-requests/{}/submit", untouched.0, untouched.1),
        Some(&operator),
        Some(json!({"workspaceId":workspace,"memberId":"operator","requestId":"untouched-submission",
            "submission":{"kind":"record","title":"Backup export",
                "documentReference":"private-backup","documentDigest":format!("sha256:{}","c".repeat(64)),
                "evidenceOn":today}})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{submitted}");
    let (status, partial) = call(
        &app,
        REASSIGN,
        Some(&operator),
        Some(json!({"workspaceId":workspace,"memberId":"operator","requestId":"second-batch",
            "requests":[key_json(&a),key_json(&untouched)],"assigneeMemberId":"priya","reason":"Again."})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{partial}");
    assert_eq!(partial["updated"], json!([]));
    assert_eq!(
        partial["skipped"],
        json!([{"controlId":a.0,"id":a.1,"reason":"unchanged"},
               {"controlId":untouched.0,"id":untouched.1,"reason":"not_open"}])
    );

    // A new due date for two requests at once, kept with the earlier one.
    let new_due = today.checked_add_days(Days::new(20)).unwrap();
    let (status, dated) = call(
        &app,
        DUE_DATE,
        Some(&operator),
        Some(
            json!({"workspaceId":workspace,"memberId":"operator","requestId":"bulk-due",
            "requests":[key_json(&a),key_json(&b)],"dueOn":new_due,"reason":"The audit moved."}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{dated}");
    assert_eq!(dated["updated"].as_array().unwrap().len(), 2);
    let register = fixture.register(&format!("?control={first}")).await;
    for request in register["requests"].as_array().unwrap() {
        assert_eq!(request["dueOn"], json!(new_due));
    }
    let changes: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM control_evidence_request_due_changes WHERE workspace_id=$1 AND from_due_on=$2 AND to_due_on=$3",
    )
    .bind(&workspace)
    .bind(due)
    .bind(new_due)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(changes, 2);

    // Refusals: no requests, a repeated request, an assignee who may not be asked, another role.
    for (input, expected) in [
        (json!({"requests":[]}), StatusCode::BAD_REQUEST),
        (
            json!({"requests":[key_json(&a),key_json(&a)]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"assigneeMemberId":"reviewer"}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({"requests":[{"controlId":first,"id":"999999"}]}),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let mut body = json!({"workspaceId":workspace,"memberId":"operator","requestId":format!("refused-{}", expected.as_u16()),
            "requests":[key_json(&b)],"assigneeMemberId":"participant","reason":"Refused."});
        for (field, value) in input.as_object().unwrap() {
            body[field] = value.clone();
        }
        let (status, answer) = call(&app, REASSIGN, Some(&operator), Some(body)).await;
        assert_eq!(status, expected, "{input}: {answer}");
    }
    let (status, _) = call(&app, REASSIGN, Some(&reviewer), Some(batch)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// A framework pack with one requirement mapped to `control`, active or deactivated after it was
/// activated. Returns the pack ID.
async fn mapped_pack(
    pool: &PgPool,
    workspace: &str,
    edition: &str,
    control: &str,
    active: bool,
) -> String {
    let pack: i64 = sqlx::query_scalar(
        "INSERT INTO framework_packs (workspace_id,origin,framework,edition,name,source_note,
             licence_note,content_digest,recorded_by_member_id,request_id)
         VALUES ($1,'custom','soc2',$2,'SOC 2 ' || $2,'Northwind import','Internal use',
             repeat('a',64),'operator','pack-' || $2)
         RETURNING id",
    )
    .bind(workspace)
    .bind(edition)
    .fetch_one(pool)
    .await
    .unwrap();
    let requirement: i64 = sqlx::query_scalar(
        "INSERT INTO framework_pack_requirements (workspace_id,pack_id,position,identifier,title)
         VALUES ($1,$2,0,'CC6.1','Logical access') RETURNING id",
    )
    .bind(workspace)
    .bind(pack)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO framework_requirement_mappings (workspace_id,requirement_id,control_id,
             control_revision,mapped_by_member_id,request_id)
         VALUES ($1,$2,$3::bigint,1,'operator','map-' || $4)",
    )
    .bind(workspace)
    .bind(requirement)
    .bind(control)
    .bind(edition)
    .execute(pool)
    .await
    .unwrap();
    for (index, state) in std::iter::once(true)
        .chain((!active).then_some(false))
        .enumerate()
    {
        sqlx::query(
            "INSERT INTO framework_pack_activations (workspace_id,pack_id,active,recorded_by_member_id,request_id)
             VALUES ($1,$2,$3,'operator','activation-' || $4 || '-' || $5)",
        )
        .bind(workspace)
        .bind(pack)
        .bind(state)
        .bind(edition)
        .bind(index.to_string())
        .execute(pool)
        .await
        .unwrap();
    }
    pack.to_string()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_framework_filter_and_requirements_follow_only_active_frameworks() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let fixture = Fixture {
        app: app.clone(),
        workspace: workspace.clone(),
        operator,
        today,
    };
    let due = today.checked_add_days(Days::new(10)).unwrap();
    let mapped_active = fixture.control("active-mapped", "Access reviews").await;
    let mapped_retired = fixture.control("retired-mapped", "Backups").await;
    let in_active = fixture
        .request(&mapped_active, "in-active", "operator", due)
        .await;
    let in_retired = fixture
        .request(&mapped_retired, "in-retired", "operator", due)
        .await;
    let active = mapped_pack(&pool, &workspace, "2017", &mapped_active, true).await;
    let retired = mapped_pack(&pool, &workspace, "2022", &mapped_retired, false).await;

    let all = fixture.register("").await;
    assert_eq!(
        all["frameworks"],
        json!([{"id":active,"name":"SOC 2 2017","slug":"soc2","origin":"custom"}]),
        "{all}"
    );
    let requirements = |key: &(String, String)| {
        all["requests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|request| request["id"] == key.1.as_str())
            .map(|request| request["requirements"].clone())
            .unwrap()
    };
    assert_eq!(
        requirements(&in_active),
        json!([{"packId":active,"framework":"SOC 2 2017","slug":"soc2","origin":"custom","identifier":"CC6.1"}])
    );
    assert_eq!(requirements(&in_retired), json!([]));
    let by_active = fixture.register(&format!("?framework={active}")).await;
    assert_eq!(keys(&by_active), std::slice::from_ref(&in_active));
    assert_eq!(by_active["counts"]["total"], 1);
    // A deactivated framework matches nothing, as if it were not offered.
    let by_retired = fixture.register(&format!("?framework={retired}")).await;
    assert_eq!(keys(&by_retired), Vec::<(String, String)>::new());
    assert_eq!(by_retired["counts"]["total"], 0);
    let both = fixture
        .register(&format!("?framework={active},{retired}"))
        .await;
    assert_eq!(keys(&both), std::slice::from_ref(&in_active));
}

/// Backends that wait, directly or behind another waiter, on a lock `holder` holds.
async fn waiting_on(pool: &PgPool, holder: i32) -> i64 {
    sqlx::query_scalar(
        "WITH RECURSIVE waiting(pid) AS (
             SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))
             UNION
             SELECT activity.pid FROM pg_stat_activity activity
             JOIN waiting ON waiting.pid = ANY(pg_blocking_pids(activity.pid))
         )
         SELECT count(*) FROM waiting",
    )
    .bind(holder)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Returns once `count` backends wait on the locks `holder` holds; fails after ten seconds.
async fn until_waiting(pool: &PgPool, holder: i32, count: i64) {
    for _ in 0..400 {
        if waiting_on(pool, holder).await >= count {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("{count} calls never waited on backend {holder}");
}

/// Sends `body` to `path` as the cookie's member, on its own task.
fn send(
    app: &Router,
    path: &'static str,
    cookie: &str,
    body: Value,
) -> tokio::task::JoinHandle<(StatusCode, Value)> {
    let (app, cookie) = (app.clone(), cookie.to_owned());
    tokio::spawn(async move { call(&app, path, Some(&cookie), Some(body)).await })
}

/// A transaction that holds `statement` (a row lock) and the backend it runs on.
async fn hold(
    pool: &PgPool,
    statement: &str,
    workspace: &str,
) -> (sqlx::Transaction<'static, sqlx::Postgres>, i32) {
    let mut held = pool.begin().await.unwrap();
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *held)
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(statement))
        .bind(workspace)
        .execute(&mut *held)
        .await
        .unwrap();
    (held, holder)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_retry_that_races_the_first_bulk_call_reads_its_answer() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let _priya = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let fixture = Fixture {
        app: app.clone(),
        workspace: workspace.clone(),
        operator: operator.clone(),
        today,
    };
    let control = fixture.control("raced-control", "Access reviews").await;
    let due = today.checked_add_days(Days::new(10)).unwrap();
    let a = fixture.request(&control, "a", "operator", due).await;
    let b = fixture.request(&control, "b", "operator", due).await;
    let requests = json!([key_json(&a), key_json(&b)]);
    for (path, body, other) in [
        (
            REASSIGN,
            json!({"workspaceId":workspace,"memberId":"operator","requestId":"raced-reassign",
                "requests":requests,"assigneeMemberId":"priya","reason":"Priya runs it."}),
            ("reason", json!("Another reason.")),
        ),
        (
            DUE_DATE,
            json!({"workspaceId":workspace,"memberId":"operator","requestId":"raced-due",
                "requests":requests,"dueOn":today.checked_add_days(Days::new(20)).unwrap(),
                "reason":"The audit moved."}),
            (
                "dueOn",
                json!(today.checked_add_days(Days::new(30)).unwrap()),
            ),
        ),
    ] {
        // The first call waits on the control; its retry and a reuse of its request ID with other
        // content arrive while it waits.
        let (held, holder) = hold(
            &pool,
            &format!(
                "SELECT 1 FROM program_controls WHERE workspace_id=$1 AND id={control} FOR UPDATE"
            ),
            &workspace,
        )
        .await;
        let first = send(&app, path, &operator, body.clone());
        until_waiting(&pool, holder, 1).await;
        let retry = send(&app, path, &operator, body.clone());
        let mut changed = body.clone();
        changed[other.0] = other.1;
        let reused = send(&app, path, &operator, changed);
        until_waiting(&pool, holder, 3).await;
        held.commit().await.unwrap();
        let (status, answer) = first.await.unwrap();
        assert_eq!(status, StatusCode::CREATED, "{path}: {answer}");
        assert_eq!(answer["updated"].as_array().unwrap().len(), 2, "{answer}");
        assert_eq!(retry.await.unwrap(), (StatusCode::OK, answer), "{path}");
        assert_eq!(
            reused.await.unwrap(),
            (StatusCode::CONFLICT, json!({"error":"request_id_reused"})),
            "{path}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn two_bulk_calls_that_share_controls_in_another_order_both_finish() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let fixture = Fixture {
        app: app.clone(),
        workspace: workspace.clone(),
        operator: operator.clone(),
        today,
    };
    let due = today.checked_add_days(Days::new(10)).unwrap();
    let first = fixture.control("first-control", "Access reviews").await;
    let second = fixture.control("second-control", "Backups").await;
    let r1 = fixture.request(&first, "r1", "operator", due).await;
    let r2 = fixture.request(&second, "r2", "operator", due).await;
    let r1b = fixture.request(&first, "r1b", "operator", due).await;
    let r2b = fixture.request(&second, "r2b", "operator", due).await;
    // Each call stops at its first request while holding that request's control, until both wait.
    let (held, holder) = hold(
        &pool,
        &format!(
            "SELECT 1 FROM control_evidence_requests
             WHERE workspace_id=$1 AND (control_id,id) IN (({},{}),({},{})) FOR UPDATE",
            r1.0, r1.1, r2b.0, r2b.1
        ),
        &workspace,
    )
    .await;
    let new_due = today.checked_add_days(Days::new(20)).unwrap();
    let batch = |nonce: &str, requests: [&(String, String); 2]| {
        json!({"workspaceId":workspace,"memberId":"operator","requestId":nonce,
            "requests":[key_json(requests[0]),key_json(requests[1])],"dueOn":new_due,
            "reason":"The audit moved."})
    };
    let forward = send(&app, DUE_DATE, &operator, batch("forward", [&r1, &r2]));
    until_waiting(&pool, holder, 1).await;
    let backward = send(&app, DUE_DATE, &operator, batch("backward", [&r2b, &r1b]));
    until_waiting(&pool, holder, 2).await;
    held.commit().await.unwrap();
    let (status, forward) = forward.await.unwrap();
    assert_eq!(status, StatusCode::CREATED, "{forward}");
    let (status, backward) = backward.await.unwrap();
    assert_eq!(status, StatusCode::CREATED, "{backward}");
    // Each answer keeps the order the client sent.
    assert_eq!(forward["updated"], json!([key_json(&r1), key_json(&r2)]));
    assert_eq!(backward["updated"], json!([key_json(&r2b), key_json(&r1b)]));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_new_due_date_before_today_is_refused_as_at_request_creation() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let fixture = Fixture {
        app: app.clone(),
        workspace: workspace.clone(),
        operator: operator.clone(),
        today,
    };
    let control = fixture.control("dated-control", "Access reviews").await;
    let request = fixture
        .request(
            &control,
            "dated",
            "operator",
            today.checked_add_days(Days::new(10)).unwrap(),
        )
        .await;
    let move_to = |nonce: &str, due_on: NaiveDate| {
        json!({"workspaceId":workspace,"memberId":"operator","requestId":nonce,
            "requests":[key_json(&request)],"dueOn":due_on,"reason":"The audit moved."})
    };
    let yesterday = today.checked_sub_days(Days::new(1)).unwrap();
    assert_eq!(
        call(
            &app,
            DUE_DATE,
            Some(&operator),
            Some(move_to("past", yesterday))
        )
        .await,
        (StatusCode::BAD_REQUEST, json!({"error":"invalid_due_date"}))
    );
    let unchanged = fixture.register("").await;
    assert_eq!(
        unchanged["requests"][0]["dueOn"],
        json!(today.checked_add_days(Days::new(10)).unwrap())
    );
    let (status, moved) = call(
        &app,
        DUE_DATE,
        Some(&operator),
        Some(move_to("today", today)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{moved}");
    assert_eq!(moved["updated"], json!([key_json(&request)]));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_due_date_change_shows_in_activity_and_in_the_request_detail() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let fixture = Fixture {
        app: app.clone(),
        workspace: workspace.clone(),
        operator: operator.clone(),
        today,
    };
    let control = fixture.control("moved-control", "Access reviews").await;
    let (first_due, second_due, third_due) = (
        today.checked_add_days(Days::new(10)).unwrap(),
        today.checked_add_days(Days::new(20)).unwrap(),
        today.checked_add_days(Days::new(5)).unwrap(),
    );
    let request = fixture
        .request(&control, "moved", "participant", first_due)
        .await;
    for (nonce, due_on, reason) in [
        ("later", second_due, "The audit moved."),
        ("sooner", third_due, "Fieldwork starts earlier."),
    ] {
        let (status, moved) = call(
            &app,
            DUE_DATE,
            Some(&operator),
            Some(
                json!({"workspaceId":workspace,"memberId":"operator","requestId":nonce,
                "requests":[key_json(&request)],"dueOn":due_on,"reason":reason}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{moved}");
    }

    let (status, activity) = call(&app, "/api/workspace/activity", Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let changes: Vec<&Value> = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["kind"] == "control_evidence_request_due_date_changed")
        .collect();
    assert_eq!(changes.len(), 2, "{activity}");
    // Newest first: the second change, from the date the first one set.
    for (event, (from, to, reason)) in changes.iter().zip([
        (second_due, third_due, "Fieldwork starts earlier."),
        (first_due, second_due, "The audit moved."),
    ]) {
        assert_eq!(event["previousDueOn"], json!(from), "{event}");
        assert_eq!(event["dueOn"], json!(to), "{event}");
        assert_eq!(event["dueChangeReason"], reason);
        assert_eq!(
            event["evidenceRequestPrompt"],
            "Provide the access review export."
        );
        assert_eq!(event["member"]["id"], "operator");
        assert_eq!(event["controlId"], control.as_str());
        assert_eq!(event["controlRevision"], 1);
        assert_eq!(event["controlTitle"], "Access reviews");
    }

    let (status, detail) = call(
        &app,
        &format!("{CONTROLS}/{}/evidence-requests/{}", request.0, request.1),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let listed = detail["request"]["dueDateChanges"].as_array().unwrap();
    assert_eq!(listed.len(), 2, "{detail}");
    for (change, (from, to, reason)) in listed.iter().zip([
        (first_due, second_due, "The audit moved."),
        (second_due, third_due, "Fieldwork starts earlier."),
    ]) {
        assert_eq!(change["fromDueOn"], json!(from), "{change}");
        assert_eq!(change["toDueOn"], json!(to));
        assert_eq!(change["reason"], reason);
        assert!(change["changedAt"].is_string());
        assert_eq!(change["changedBy"]["id"], "operator");
        // The operator is told whether the member who made the change still belongs to the workspace.
        assert_eq!(change["changedBy"]["active"], true, "{change}");
    }

    // The participant who holds the request reads who made each change, never whether they still belong.
    let (status, own) = call(
        &app,
        &format!("{CONTROLS}/{}/evidence-requests/{}", request.0, request.1),
        Some(&participant),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{own}");
    let seen = own["request"]["dueDateChanges"].as_array().unwrap();
    assert_eq!(seen.len(), 2, "{own}");
    for change in seen {
        assert_eq!(change["changedBy"]["id"], "operator", "{change}");
        assert!(change["changedBy"].get("active").is_none(), "{change}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_due_date_change_answers_retries_reuse_skips_and_refusals() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let _priya = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let fixture = Fixture {
        app: app.clone(),
        workspace: workspace.clone(),
        operator: operator.clone(),
        today,
    };
    let (due, new_due) = (
        today.checked_add_days(Days::new(10)).unwrap(),
        today.checked_add_days(Days::new(20)).unwrap(),
    );
    let control = fixture.control("due-control", "Access reviews").await;
    let open = fixture.request(&control, "open", "operator", due).await;
    let answered = fixture.request(&control, "answered", "operator", due).await;
    let already = fixture
        .request(&control, "already", "operator", new_due)
        .await;
    fixture.submit(&answered, "answered-submission").await;
    let batch = |nonce: &str, due_on: NaiveDate, requests: Vec<Value>| {
        json!({"workspaceId":workspace,"memberId":"operator","requestId":nonce,
            "requests":requests,"dueOn":due_on,"reason":"The audit moved."})
    };
    let first = batch(
        "due-1",
        new_due,
        vec![key_json(&answered), key_json(&open), key_json(&already)],
    );

    // Only the open request that does not have the date yet moves; the others are named, in
    // the order sent.
    let (status, moved) = call(&app, DUE_DATE, Some(&operator), Some(first.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{moved}");
    assert_eq!(moved["updated"], json!([key_json(&open)]));
    assert_eq!(
        moved["skipped"],
        json!([{"controlId":answered.0,"id":answered.1,"reason":"not_open"},
               {"controlId":already.0,"id":already.1,"reason":"unchanged"}])
    );
    let after = fixture.register("").await;
    for request in after["requests"].as_array().unwrap() {
        let expected = if request["id"] == answered.1.as_str() {
            due
        } else {
            new_due
        };
        assert_eq!(request["dueOn"], json!(expected), "{request}");
    }

    // An exact retry answers the same; the request ID with other content, or already used by a
    // bulk reassignment, is refused.
    let (status, again) = call(&app, DUE_DATE, Some(&operator), Some(first.clone())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again["updated"], moved["updated"]);
    assert_eq!(again["skipped"], moved["skipped"]);
    let reused = (StatusCode::CONFLICT, json!({"error":"request_id_reused"}));
    let mut other_date = first.clone();
    other_date["dueOn"] = json!(today.checked_add_days(Days::new(30)).unwrap());
    assert_eq!(
        call(&app, DUE_DATE, Some(&operator), Some(other_date)).await,
        reused
    );
    let reassignment = json!({"workspaceId":workspace,"memberId":"operator","requestId":"due-1",
        "requests":[key_json(&open)],"assigneeMemberId":"priya","reason":"Priya runs it."});
    assert_eq!(
        call(&app, REASSIGN, Some(&operator), Some(reassignment.clone())).await,
        reused
    );
    let mut reassigned = reassignment.clone();
    reassigned["requestId"] = json!("move-1");
    let (status, body) = call(&app, REASSIGN, Some(&operator), Some(reassigned)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(
        call(
            &app,
            DUE_DATE,
            Some(&operator),
            Some(batch(
                "move-1",
                today.checked_add_days(Days::new(30)).unwrap(),
                vec![key_json(&open)]
            ))
        )
        .await,
        reused
    );

    // Refusals: no requests, a repeated request, a blank reason, a request that does not exist,
    // another member's actor binding and another role.
    let later = today.checked_add_days(Days::new(40)).unwrap();
    for (body, expected) in [
        (batch("empty", later, vec![]), StatusCode::BAD_REQUEST),
        (
            batch("repeated", later, vec![key_json(&open), key_json(&open)]),
            StatusCode::BAD_REQUEST,
        ),
        (
            {
                let mut blank = batch("blank", later, vec![key_json(&open)]);
                blank["reason"] = json!("  ");
                blank
            },
            StatusCode::BAD_REQUEST,
        ),
        (
            batch(
                "missing",
                later,
                vec![json!({"controlId":control,"id":i64::MAX.to_string()})],
            ),
            StatusCode::NOT_FOUND,
        ),
        (
            {
                let mut bound = batch("bound", later, vec![key_json(&open)]);
                bound["memberId"] = json!("priya");
                bound
            },
            StatusCode::FORBIDDEN,
        ),
    ] {
        let (status, answer) = call(&app, DUE_DATE, Some(&operator), Some(body.clone())).await;
        assert_eq!(status, expected, "{body}: {answer}");
    }
    let mut as_reviewer = batch("reviewer", later, vec![key_json(&open)]);
    as_reviewer["memberId"] = json!("reviewer");
    assert_eq!(
        call(&app, DUE_DATE, Some(&reviewer), Some(as_reviewer)).await,
        (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}))
    );
    let unchanged = fixture.register(&format!("?control={control}")).await;
    let open_row = unchanged["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|request| request["id"] == open.1.as_str())
        .cloned()
        .unwrap();
    assert_eq!(open_row["dueOn"], json!(new_due));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_bulk_actions_read_another_workspace_as_missing_and_roll_back_the_whole_batch() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let _priya = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    let foreign = sign_in(&pool, &app, &other_workspace, "operator", Role::Operator).await;
    let _outsider = sign_in(&pool, &app, &other_workspace, "outsider", Role::Operator).await;
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let fixture = Fixture {
        app: app.clone(),
        workspace: workspace.clone(),
        operator: operator.clone(),
        today,
    };
    let elsewhere = Fixture {
        app: app.clone(),
        workspace: other_workspace.clone(),
        operator: foreign,
        today,
    };
    let due = today.checked_add_days(Days::new(10)).unwrap();
    let control = fixture.control("own-control", "Access reviews").await;
    let first = fixture.request(&control, "first", "operator", due).await;
    let foreign_control = elsewhere.control("foreign-control", "Backups").await;
    let foreign_request = elsewhere
        .request(&foreign_control, "foreign", "operator", due)
        .await;
    let absent = i64::MAX.to_string();
    let new_due = today.checked_add_days(Days::new(20)).unwrap();
    let bodies = |nonce: &str, requests: Vec<Value>| {
        [
            (
                REASSIGN,
                json!({"workspaceId":workspace,"memberId":"operator","requestId":format!("{nonce}-reassign"),
                    "requests":requests,"assigneeMemberId":"priya","reason":"Priya runs it."}),
            ),
            (
                DUE_DATE,
                json!({"workspaceId":workspace,"memberId":"operator","requestId":format!("{nonce}-due"),
                    "requests":requests,"dueOn":new_due,"reason":"The audit moved."}),
            ),
        ]
    };
    // Another workspace's control and request, or its request under one of ours, answer exactly
    // as ones that do not exist.
    for (foreign_key, absent_key) in [
        (
            key_json(&foreign_request),
            json!({"controlId":absent,"id":foreign_request.1}),
        ),
        (
            json!({"controlId":control,"id":foreign_request.1}),
            json!({"controlId":control,"id":absent}),
        ),
    ] {
        for ((path, named), (_, missing)) in bodies("foreign", vec![key_json(&first), foreign_key])
            .into_iter()
            .zip(bodies("absent", vec![key_json(&first), absent_key]))
        {
            let refused = call(&app, path, Some(&operator), Some(named)).await;
            assert_eq!(refused.0, StatusCode::NOT_FOUND, "{path}: {}", refused.1);
            assert_eq!(
                refused,
                call(&app, path, Some(&operator), Some(missing)).await,
                "{path}"
            );
        }
    }
    // A member of another workspace answers as a member who does not exist.
    let assignee = |member: &str| {
        json!({"workspaceId":workspace,"memberId":"operator","requestId":format!("to-{member}"),
            "requests":[key_json(&first)],"assigneeMemberId":member,"reason":"Moved."})
    };
    let refused = call(&app, REASSIGN, Some(&operator), Some(assignee("outsider"))).await;
    assert_eq!(refused.0, StatusCode::NOT_FOUND, "{}", refused.1);
    assert_eq!(
        refused,
        call(&app, REASSIGN, Some(&operator), Some(assignee("nobody"))).await
    );

    // The first request was changed before the later one was refused; nothing of it stays, and
    // the request ID was not used.
    let unchanged = fixture.register("").await;
    assert_eq!(unchanged["requests"][0]["assignee"]["id"], "operator");
    assert_eq!(unchanged["requests"][0]["dueOn"], json!(due));
    let recorded: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM control_evidence_request_reassignments WHERE workspace_id=$1)
              + (SELECT count(*) FROM control_evidence_request_due_changes WHERE workspace_id=$1)
              + (SELECT count(*) FROM control_evidence_request_batches WHERE workspace_id=$1)
              + (SELECT count(*) FROM access_events WHERE workspace_id=$1
                   AND kind IN ('control_evidence_request_reassigned','control_evidence_request_due_date_changed'))",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(recorded, 0);
    for (path, body) in bodies("absent", vec![key_json(&first)]) {
        let (status, answer) = call(&app, path, Some(&operator), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{path}: {answer}");
        assert_eq!(answer["updated"], json!([key_json(&first)]));
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn evidence_register_filters_by_search_query() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let fixture = Fixture {
        app: app.clone(),
        workspace: workspace.clone(),
        operator: operator.clone(),
        today,
    };
    let due = today.checked_add_days(Days::new(10)).unwrap();
    let access_ctrl = fixture
        .control("q-ctrl-access", "Quarterly access review")
        .await;
    let backup_ctrl = fixture
        .control("q-ctrl-backup", "Database backup restore drill")
        .await;

    let (s1, req1_body) = call(
        &app,
        &format!("{CONTROLS}/{access_ctrl}/evidence-requests"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "q-req-1",
            "expectedRevision": 1, "assigneeMemberId": "operator",
            "prompt": "Export Okta production admin group members.", "dueOn": due
        })),
    )
    .await;
    assert_eq!(s1, StatusCode::CREATED, "{req1_body}");
    let req1 = (
        access_ctrl.clone(),
        req1_body["request"]["id"].as_str().unwrap().to_owned(),
    );

    let (s2, req2_body) = call(
        &app,
        &format!("{CONTROLS}/{backup_ctrl}/evidence-requests"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "q-req-2",
            "expectedRevision": 1, "assigneeMemberId": "operator",
            "prompt": "Attach the recovery timing worksheet.", "dueOn": due
        })),
    )
    .await;
    assert_eq!(s2, StatusCode::CREATED, "{req2_body}");
    let req2 = (
        backup_ctrl.clone(),
        req2_body["request"]["id"].as_str().unwrap().to_owned(),
    );

    // Map an active pack (SOC 2 2026 / CC6.1) to access_ctrl, a deactivated pack (SOC 2 2019 / CC6.1
    // with custom identifier A.9.4) to backup_ctrl, and an unmapped requirement (HIPAA 2026 / 164.312)
    // on an active pack to backup_ctrl.
    let _active_pack = mapped_pack(&pool, &workspace, "2026", &access_ctrl, true).await;
    let inactive_pack: i64 = sqlx::query_scalar(
        "INSERT INTO framework_packs (workspace_id,origin,framework,edition,name,source_note,
             licence_note,content_digest,recorded_by_member_id,request_id)
         VALUES ($1,'custom','iso27001','2022','ISO 27001 Retired','Northwind import','Internal use',
             repeat('b',64),'operator','pack-iso-retired')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let inactive_req: i64 = sqlx::query_scalar(
        "INSERT INTO framework_pack_requirements (workspace_id,pack_id,position,identifier,title)
         VALUES ($1,$2,0,'A.9.4','System and application access control') RETURNING id",
    )
    .bind(&workspace)
    .bind(inactive_pack)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO framework_requirement_mappings (workspace_id,requirement_id,control_id,
             control_revision,mapped_by_member_id,request_id)
         VALUES ($1,$2,$3::bigint,1,'operator','map-iso-retired')",
    )
    .bind(&workspace)
    .bind(inactive_req)
    .bind(&backup_ctrl)
    .execute(&pool)
    .await
    .unwrap();
    for (index, state) in [(0, true), (1, false)] {
        sqlx::query(
            "INSERT INTO framework_pack_activations (workspace_id,pack_id,active,recorded_by_member_id,request_id)
             VALUES ($1,$2,$3,'operator','act-iso-' || $4)",
        )
        .bind(&workspace)
        .bind(inactive_pack)
        .bind(state)
        .bind(index.to_string())
        .execute(&pool)
        .await
        .unwrap();
    }

    let unmapped_pack: i64 = sqlx::query_scalar(
        "INSERT INTO framework_packs (workspace_id,origin,framework,edition,name,source_note,
             licence_note,content_digest,recorded_by_member_id,request_id)
         VALUES ($1,'custom','hipaa','2026','HIPAA Safeguards','Northwind import','Internal use',
             repeat('c',64),'operator','pack-hipaa-unmapped')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let unmapped_req: i64 = sqlx::query_scalar(
        "INSERT INTO framework_pack_requirements (workspace_id,pack_id,position,identifier,title)
         VALUES ($1,$2,0,'164.312','Technical safeguards') RETURNING id",
    )
    .bind(&workspace)
    .bind(unmapped_pack)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO framework_pack_activations (workspace_id,pack_id,active,recorded_by_member_id,request_id)
         VALUES ($1,$2,true,'operator','act-hipaa')",
    )
    .bind(&workspace)
    .bind(unmapped_pack)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO framework_requirement_mappings (workspace_id,requirement_id,control_id,
             control_revision,mapped_by_member_id,request_id,unmapped_at,unmapped_by_member_id)
         VALUES ($1,$2,$3::bigint,1,'operator','map-hipaa-unmapped',statement_timestamp(),'operator')",
    )
    .bind(&workspace)
    .bind(unmapped_req)
    .bind(&backup_ctrl)
    .execute(&pool)
    .await
    .unwrap();

    // Search by prompt substring (case-insensitive).
    let by_prompt = fixture.register("?q=OKTA%20PRODUCTION").await;
    assert_eq!(keys(&by_prompt), vec![req1.clone()]);
    assert_eq!(by_prompt["matching"], 1);
    assert_eq!(by_prompt["counts"]["total"], 1);

    // Search by control title substring (case-insensitive).
    let by_control = fixture.register("?q=restore%20drill").await;
    assert_eq!(keys(&by_control), vec![req2.clone()]);
    assert_eq!(by_control["matching"], 1);
    assert_eq!(by_control["counts"]["total"], 1);

    // Search by active mapped framework requirement identifier and pack name (case-insensitive).
    let by_requirement = fixture.register("?q=cc6.1").await;
    assert_eq!(keys(&by_requirement), vec![req1.clone()]);
    assert_eq!(by_requirement["matching"], 1);
    assert_eq!(by_requirement["counts"]["total"], 1);

    let by_pack_name = fixture.register("?q=soc%202%202026").await;
    assert_eq!(keys(&by_pack_name), vec![req1.clone()]);
    assert_eq!(by_pack_name["matching"], 1);
    assert_eq!(by_pack_name["counts"]["total"], 1);

    // Inactive framework packs and unmapped requirements do not match search.
    for ignored in [
        "a.9.4",
        "ISO%2027001%20Retired",
        "164.312",
        "HIPAA%20Safeguards",
    ] {
        let empty = fixture.register(&format!("?q={ignored}")).await;
        assert_eq!(empty["matching"], 0, "{ignored}: {empty}");
        assert_eq!(empty["counts"]["total"], 0, "{ignored}: {empty}");
    }

    // Blank q acts as unfiltered.
    let blank = fixture.register("?q=%20%20").await;
    assert_eq!(blank["matching"], 2);
    assert_eq!(blank["counts"]["total"], 2);

    // Control chars and >160 chars are rejected with 400.
    let (ctrl_status, ctrl_body) = call(
        &app,
        &format!("{REGISTER}?q=bad%0Aline"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(
        (ctrl_status, ctrl_body),
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
    );
    let long_q = "a".repeat(161);
    let (long_status, long_body) = call(
        &app,
        &format!("{REGISTER}?q={long_q}"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(
        (long_status, long_body),
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_register_pages_by_number_and_counts_the_requests_a_bulk_action_changes() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let fixture = Fixture {
        app: app.clone(),
        workspace: workspace.clone(),
        operator: operator.clone(),
        today: NaiveDate::MIN,
    };
    let control = fixture
        .control("numbered-control", "Change approvals")
        .await;
    sqlx::query(
        "INSERT INTO control_evidence_requests (workspace_id,control_id,control_revision,assignee_member_id,prompt,due_on,requested_by_member_id,request_id)
         SELECT $1,$2,1,'operator','Numbered request ' || n,DATE '2030-01-01' + (n % 3),'operator','numbered-' || n
         FROM generate_series(1,65) n",
    )
    .bind(&workspace)
    .bind(control.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();

    let first = fixture.register("").await;
    assert_eq!(first["matching"], 65);
    assert_eq!(first["awaitingMatching"], 65);
    let mut by_number = Vec::new();
    for page in 1..=3 {
        let body = fixture.register(&format!("?page={page}")).await;
        assert_eq!(body["matching"], 65);
        by_number.extend(keys(&body));
    }
    assert_eq!(by_number.len(), 65);
    assert_eq!(&by_number[..30], keys(&first).as_slice());
    let distinct: std::collections::BTreeSet<_> = by_number.iter().collect();
    assert_eq!(distinct.len(), 65);
    assert!(keys(&fixture.register("?page=4").await).is_empty());

    for refused in [
        "?page=0",
        "?page=two",
        "?page=2&afterDueOn=2030-01-01&afterControlId=1&afterId=1",
    ] {
        let (status, body) =
            call(&app, &format!("{REGISTER}{refused}"), Some(&operator), None).await;
        assert_eq!(
            (status, body),
            (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"})),
            "{refused}"
        );
    }
}

/// The `(control, request)` keys of every request a bulk answer took, changed or skipped.
fn taken(answer: &Value) -> Vec<(String, String)> {
    ["updated", "skipped"]
        .iter()
        .flat_map(|field| answer[*field].as_array().unwrap().iter())
        .map(|key| {
            (
                key["controlId"].as_str().unwrap().to_owned(),
                key["id"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

/// Runs a bulk action over the filters to its end as the register does, one call at a time, each
/// under its own request ID: every later call sends the previous answer's `remaining` as its count,
/// `nextAfter` as `after` and its `fingerprint`. Each call must take a page of requests, or all that remain, so the
/// count the next call sends is smaller than the last one's and the run ends: after at most
/// `count` calls, and after one call per page when nothing changes under it. Returns every answer.
async fn run_matching(
    app: &Router,
    operator: &str,
    path: &str,
    mut body: Value,
    prefix: &str,
) -> Vec<Value> {
    let confirmed = body["matching"]["count"].as_i64().unwrap();
    let mut answers: Vec<Value> = Vec::new();
    loop {
        assert!(
            (answers.len() as i64) < confirmed,
            "the run took more calls than requests"
        );
        body["requestId"] = json!(format!("{prefix}-{}", answers.len()));
        let (status, answer) = call(app, path, Some(operator), Some(body.clone())).await;
        assert_eq!(status, StatusCode::CREATED, "{answer}");
        let count = body["matching"]["count"].as_i64().unwrap();
        let took = taken(&answer).len() as i64;
        assert_eq!(took, count.min(PAGE_SIZE as i64), "{answer}");
        let remaining = answer["remaining"].as_i64().unwrap();
        assert_eq!(remaining, count - took, "{answer}");
        if remaining == 0 {
            assert!(answer["nextAfter"].is_null(), "{answer}");
            assert!(answer["fingerprint"].is_null(), "{answer}");
            answers.push(answer);
            return answers;
        }
        assert_eq!(
            answer["fingerprint"].as_str().unwrap().len(),
            64,
            "{answer}"
        );
        let last = taken(&answer)
            .into_iter()
            .max_by_key(|(control, id)| {
                (control.parse::<i64>().unwrap(), id.parse::<i64>().unwrap())
            })
            .unwrap();
        assert_eq!(answer["nextAfter"], key_json(&last), "{answer}");
        body["matching"]["count"] = json!(remaining);
        body["matching"]["after"] = answer["nextAfter"].clone();
        body["matching"]["fingerprint"] = answer["fingerprint"].clone();
        answers.push(answer);
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_bulk_action_over_the_filters_changes_every_matching_request_a_page_at_a_time() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let _priya = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let fixture = Fixture {
        app: app.clone(),
        workspace: workspace.clone(),
        operator: operator.clone(),
        today,
    };
    let approvals = fixture
        .control("matching-approvals", "Change approvals")
        .await;
    let backups = fixture.control("matching-backups", "Backups").await;
    let insert = |control: String, assignee: &'static str, prefix: &'static str, count: i32| {
        let (pool, workspace) = (pool.clone(), workspace.clone());
        async move {
            sqlx::query(
                "INSERT INTO control_evidence_requests (workspace_id,control_id,control_revision,assignee_member_id,prompt,due_on,requested_by_member_id,request_id)
                 SELECT $1,$2,1,$3,'Matching request ' || n,DATE '2030-01-01' + (n % 3),'operator',$4 || n
                 FROM generate_series(1,$5) n",
            )
            .bind(&workspace)
            .bind(control.parse::<i64>().unwrap())
            .bind(assignee)
            .bind(prefix)
            .bind(count)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    // 35 open requests on two pages, one already Priya's, and one answered (it waits for review,
    // not for a submission, so a bulk action never counts or changes it).
    insert(approvals.clone(), "operator", "approval-", 35).await;
    insert(approvals.clone(), "priya", "priya-", 1).await;
    let answered = fixture
        .request(
            &approvals,
            "answered",
            "operator",
            today.checked_add_days(Days::new(3)).unwrap(),
        )
        .await;
    fixture.submit(&answered, "answered-submission").await;
    // Another control's requests stay out of the filter.
    insert(backups.clone(), "operator", "backup-", 2).await;

    let filtered = fixture.register(&format!("?control={approvals}")).await;
    assert_eq!(filtered["matching"], 37);
    assert_eq!(filtered["awaitingMatching"], 36);
    let assigned_to = |register: &Value, member: &str| {
        register["requests"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|request| request["assigneeMemberId"] == member)
            .count()
    };
    let owners = |pool: PgPool, workspace: String| async move {
        sqlx::query_as::<_, (String, i64)>(
            "SELECT assignee_member_id,count(*) FROM control_evidence_requests WHERE workspace_id=$1
             GROUP BY assignee_member_id ORDER BY assignee_member_id",
        )
        .bind(&workspace)
        .fetch_all(&pool)
        .await
        .unwrap()
    };
    let before = owners(pool.clone(), workspace.clone()).await;
    assert_eq!(
        before,
        vec![("operator".to_owned(), 38), ("priya".to_owned(), 1)]
    );

    let batch = |request_id: &str, count: i64| {
        json!({"workspaceId":workspace,"memberId":"operator","requestId":request_id,
            "matching":{"control":approvals,"count":count},
            "assigneeMemberId":"priya","reason":"Priya runs change approvals this quarter."})
    };
    // A count other than the server's refuses the whole call and changes nothing.
    let (status, body) = call(
        &app,
        REASSIGN,
        Some(&operator),
        Some(batch("stale-count", 35)),
    )
    .await;
    assert_eq!(
        (status, body),
        (
            StatusCode::CONFLICT,
            json!({"error":"evidence_requests_changed"})
        )
    );
    assert_eq!(owners(pool.clone(), workspace.clone()).await, before);

    // A list and filters together, a count below one, or a malformed `after` are refused.
    let mut both = batch("both", 36);
    both["requests"] = json!([{"controlId":approvals,"id":answered.1}]);
    let mut empty = batch("empty", 36);
    empty["matching"]["count"] = json!(0);
    let mut malformed = batch("malformed", 36);
    malformed["matching"]["after"] = json!({"controlId":approvals,"id":"first"});
    for refused in [both, empty, malformed] {
        let (status, body) = call(&app, REASSIGN, Some(&operator), Some(refused)).await;
        assert_eq!(
            (status, body),
            (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
        );
    }

    // The first call takes one page of the 36, the first by control and request ID, and says how
    // many come after it.
    let (status, first) = call(
        &app,
        REASSIGN,
        Some(&operator),
        Some(batch("all-matching-0", 36)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    assert_eq!(taken(&first).len(), PAGE_SIZE);
    assert_eq!(first["remaining"], 6);
    let moved_first = first["updated"].as_array().unwrap().len() as i64;
    assert_eq!(
        owners(pool.clone(), workspace.clone()).await,
        vec![
            ("operator".to_owned(), 38 - moved_first),
            ("priya".to_owned(), 1 + moved_first)
        ]
    );
    // An exact retry of that call answers as it did, and changes nothing more.
    let (status, again) = call(
        &app,
        REASSIGN,
        Some(&operator),
        Some(batch("all-matching-0", 36)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    for field in [
        "updated",
        "skipped",
        "remaining",
        "nextAfter",
        "fingerprint",
    ] {
        assert_eq!(again[field], first[field], "{field}");
    }
    // A later call that expects another number than the requests after `after` changes nothing.
    let mut wrong = batch("wrong-count", 7);
    wrong["matching"]["after"] = first["nextAfter"].clone();
    wrong["matching"]["fingerprint"] = first["fingerprint"].clone();
    let (status, body) = call(&app, REASSIGN, Some(&operator), Some(wrong)).await;
    assert_eq!(
        (status, body),
        (
            StatusCode::CONFLICT,
            json!({"error":"evidence_requests_changed"})
        )
    );
    let mut rest = batch("all-matching-1", 6);
    rest["matching"]["after"] = first["nextAfter"].clone();
    rest["matching"]["fingerprint"] = first["fingerprint"].clone();
    let (status, second) = call(&app, REASSIGN, Some(&operator), Some(rest)).await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    assert_eq!(taken(&second).len(), 6);
    assert_eq!(second["remaining"], 0);
    assert!(second["nextAfter"].is_null());
    assert!(second["fingerprint"].is_null());
    let mut every = taken(&first);
    every.extend(taken(&second));
    every.sort();
    every.dedup();
    assert_eq!(every.len(), 36, "no request was taken twice");
    let skipped: Vec<&Value> = [&first, &second]
        .iter()
        .flat_map(|answer| answer["skipped"].as_array().unwrap())
        .collect();
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0]["reason"], "unchanged");
    // Every open request of the filter moved, on both pages; the answered one and the other
    // control's requests did not.
    assert_eq!(
        owners(pool.clone(), workspace.clone()).await,
        vec![("operator".to_owned(), 3), ("priya".to_owned(), 36)]
    );
    let second_page = fixture
        .register(&format!("?control={approvals}&page=2"))
        .await;
    // The answered request is due first, so it is on page 1: page 2 holds seven open requests,
    // every one of them moved.
    assert_eq!(second_page["requests"].as_array().unwrap().len(), 7);
    assert_eq!(assigned_to(&second_page, "priya"), 7);

    // The due date takes the same filters, with the state filter too.
    let due = today.checked_add_days(Days::new(20)).unwrap();
    let due_batch = json!({"workspaceId":workspace,"memberId":"operator","requestId":"",
        "matching":{"control":approvals,"owner":"priya","state":"never_provided","count":36},
        "dueOn":due,"reason":"The change board meets later."});
    let moved_dates = |pool: PgPool, workspace: String| async move {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM control_evidence_requests WHERE workspace_id=$1 AND due_on=$2",
        )
        .bind(&workspace)
        .bind(due)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    // A request added after the first call's last one changes what remains: the next call is
    // refused and changes nothing.
    let mut first_due = due_batch.clone();
    first_due["requestId"] = json!("all-due-0");
    let (status, dated) = call(&app, DUE_DATE, Some(&operator), Some(first_due)).await;
    assert_eq!(status, StatusCode::CREATED, "{dated}");
    assert_eq!(dated["updated"].as_array().unwrap().len(), PAGE_SIZE);
    assert_eq!(moved_dates(pool.clone(), workspace.clone()).await, 30);
    insert(approvals.clone(), "priya", "late-", 1).await;
    let mut stale = due_batch.clone();
    stale["requestId"] = json!("all-due-1");
    stale["matching"]["count"] = dated["remaining"].clone();
    stale["matching"]["after"] = dated["nextAfter"].clone();
    stale["matching"]["fingerprint"] = dated["fingerprint"].clone();
    let (status, body) = call(&app, DUE_DATE, Some(&operator), Some(stale)).await;
    assert_eq!(
        (status, body),
        (
            StatusCode::CONFLICT,
            json!({"error":"evidence_requests_changed"})
        )
    );
    assert_eq!(moved_dates(pool.clone(), workspace.clone()).await, 30);
    // Read again, the register counts 37 waiting; a run over them from the start skips the 30 that
    // already have the date and gives it to the other seven.
    let recounted = fixture
        .register(&format!(
            "?control={approvals}&owner=priya&state=never_provided"
        ))
        .await;
    assert_eq!(recounted["awaitingMatching"], 37);
    let mut restart = due_batch.clone();
    restart["matching"]["count"] = json!(37);
    let answers = run_matching(&app, &operator, DUE_DATE, restart, "all-due-again").await;
    assert_eq!(answers.len(), 2);
    let changed: usize = answers
        .iter()
        .map(|answer| answer["updated"].as_array().unwrap().len())
        .sum();
    assert_eq!(changed, 7);
    assert_eq!(moved_dates(pool.clone(), workspace.clone()).await, 37);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_bulk_action_over_the_filters_ends_whether_its_changes_keep_move_or_drop_the_requests() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let _priya = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let fixture = Fixture {
        app: app.clone(),
        workspace: workspace.clone(),
        operator: operator.clone(),
        today,
    };
    let first = fixture.control("ending-first", "Change approvals").await;
    let second = fixture.control("ending-second", "Backups").await;
    // 70 open requests on two controls, due on many days; five of the second control's already
    // fall on the date the run gives, and five are already Priya's.
    // Later than every other due date, which all fall in early 2030.
    let target = NaiveDate::from_ymd_opt(2031, 1, 1).unwrap();
    for (control, count, prefix) in [(&first, 40, "first-"), (&second, 30, "second-")] {
        sqlx::query(
            "INSERT INTO control_evidence_requests (workspace_id,control_id,control_revision,assignee_member_id,prompt,due_on,requested_by_member_id,request_id)
             SELECT $1,$2,1,CASE WHEN n<=5 AND $4='second-' THEN 'priya' ELSE 'operator' END,
                    'Ending request ' || n,
                    CASE WHEN n>25 AND $4='second-' THEN $5 ELSE DATE '2030-01-01' + (n % 7) END,
                    'operator',$4 || n
             FROM generate_series(1,$3) n",
        )
        .bind(&workspace)
        .bind(control.parse::<i64>().unwrap())
        .bind(count)
        .bind(prefix)
        .bind(target)
        .execute(&pool)
        .await
        .unwrap();
    }
    let awaiting = |register: Value| register["awaitingMatching"].as_i64().unwrap();
    assert_eq!(awaiting(fixture.register("").await), 70);
    let every_once = |answers: &[Value]| {
        let mut keys: Vec<(String, String)> = answers.iter().flat_map(taken).collect();
        let all = keys.len();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), all, "a request was taken twice");
        all
    };

    // A new due date later than every other moves each changed request past the ones not reached
    // yet in the register's order. The run still takes each request once and ends after one call
    // per page, and the five that had the date are skipped once.
    let answers = run_matching(
        &app,
        &operator,
        DUE_DATE,
        json!({"workspaceId":workspace,"memberId":"operator","requestId":"",
            "matching":{"count":70},"dueOn":target,"reason":"The audit moved."}),
        "ending-due",
    )
    .await;
    assert_eq!(answers.len(), 70_usize.div_ceil(PAGE_SIZE));
    assert_eq!(every_once(&answers), 70);
    let unchanged: Vec<&Value> = answers
        .iter()
        .flat_map(|answer| answer["skipped"].as_array().unwrap())
        .collect();
    assert_eq!(unchanged.len(), 5);
    assert!(unchanged.iter().all(|key| key["reason"] == "unchanged"));

    // A reassignment under no owner filter leaves each changed request matching; one under the
    // owner filter drops each from it. Both take every request once and end.
    let reassign = |request_id: &str, count: i64, owner: Option<&str>| {
        let mut body = json!({"workspaceId":workspace,"memberId":"operator","requestId":request_id,
            "matching":{"count":count},"assigneeMemberId":"priya","reason":"Priya takes them over."});
        if let Some(owner) = owner {
            body["matching"]["owner"] = json!(owner);
        }
        body
    };
    let kept = run_matching(
        &app,
        &operator,
        REASSIGN,
        reassign("", 70, None),
        "ending-kept",
    )
    .await;
    assert_eq!(kept.len(), 3);
    assert_eq!(every_once(&kept), 70);
    let skipped: usize = kept
        .iter()
        .map(|answer| answer["skipped"].as_array().unwrap().len())
        .sum();
    assert_eq!(skipped, 5);
    assert_eq!(
        awaiting(fixture.register("?owner=priya").await),
        70,
        "every request is Priya's"
    );
    let dropped = run_matching(
        &app,
        &operator,
        REASSIGN,
        {
            let mut body = reassign("", 70, Some("priya"));
            body["assigneeMemberId"] = json!("operator");
            body
        },
        "ending-dropped",
    )
    .await;
    assert_eq!(dropped.len(), 3);
    assert_eq!(every_once(&dropped), 70);
    assert_eq!(awaiting(fixture.register("?owner=priya").await), 0);
    assert_eq!(awaiting(fixture.register("?owner=operator").await), 70);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_bulk_action_over_the_filters_refuses_when_its_remaining_requests_change_but_not_their_count()
 {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let _priya = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    let _alex = sign_in(&pool, &app, &workspace, "alex", Role::Operator).await;
    let fixture = Fixture {
        app: app.clone(),
        workspace: workspace.clone(),
        operator: operator.clone(),
        today: NaiveDate::MIN,
    };
    // Each control holds first one request of Alex's, so it comes before every other by request
    // ID, then 36 of the operator's, on two pages of a run under the owner filter.
    let insert = |control: i64, assignee: &'static str, prefix: String, count: i32| {
        let (pool, workspace) = (pool.clone(), workspace.clone());
        async move {
            sqlx::query(
                "INSERT INTO control_evidence_requests (workspace_id,control_id,control_revision,assignee_member_id,prompt,due_on,requested_by_member_id,request_id)
                 SELECT $1,$2,1,$3,'Changing request ' || n,DATE '2030-01-01' + (n % 3),'operator',$4 || n
                 FROM generate_series(1,$5) n",
            )
            .bind(&workspace)
            .bind(control)
            .bind(assignee)
            .bind(prefix)
            .bind(count)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    let control = |request_id: &'static str| {
        let fixture = &fixture;
        let insert = &insert;
        async move {
            let control: i64 = fixture
                .control(request_id, "Change approvals")
                .await
                .parse()
                .unwrap();
            insert(control, "alex", format!("{request_id}-early-"), 1).await;
            insert(control, "operator", format!("{request_id}-"), 36).await;
            control
        }
    };
    let reassign = |request_id: &str, control: i64| {
        json!({"workspaceId":workspace,"memberId":"operator","requestId":request_id,
            "matching":{"control":control.to_string(),"owner":"operator","count":36},
            "assigneeMemberId":"priya","reason":"Priya runs change approvals this quarter."})
    };
    let next = |mut body: Value, request_id: &str, answer: &Value| {
        body["requestId"] = json!(request_id);
        body["matching"]["count"] = answer["remaining"].clone();
        body["matching"]["after"] = answer["nextAfter"].clone();
        body["matching"]["fingerprint"] = answer["fingerprint"].clone();
        body
    };
    let held_by = |control: i64, member: &'static str| {
        let (pool, workspace) = (pool.clone(), workspace.clone());
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM control_evidence_requests
                 WHERE workspace_id=$1 AND control_id=$2 AND assignee_member_id=$3",
            )
            .bind(&workspace)
            .bind(control)
            .bind(member)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let changed = (
        StatusCode::CONFLICT,
        json!({"error":"evidence_requests_changed"}),
    );

    // One request after the first call's leaves the filter and a new one joins it there: the next
    // call counts the same number, but not the requests the first call left, and changes nothing.
    let swapped = control("swapped-control").await;
    let (status, first) = call(
        &app,
        REASSIGN,
        Some(&operator),
        Some(reassign("swapped-0", swapped)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    assert_eq!(first["updated"].as_array().unwrap().len(), PAGE_SIZE);
    assert_eq!(first["remaining"], 6);
    let fingerprint = first["fingerprint"].as_str().unwrap();
    assert_eq!(fingerprint.len(), 64);
    // The fingerprint goes with `after`: either one alone, or a malformed one, is refused.
    let mut alone = next(reassign("", swapped), "fingerprint-alone", &first);
    alone["matching"]
        .as_object_mut()
        .unwrap()
        .remove("after")
        .unwrap();
    let mut missing = next(reassign("", swapped), "fingerprint-missing", &first);
    missing["matching"]
        .as_object_mut()
        .unwrap()
        .remove("fingerprint")
        .unwrap();
    let mut malformed = next(reassign("", swapped), "fingerprint-malformed", &first);
    malformed["matching"]["fingerprint"] = json!(fingerprint.to_uppercase());
    for refused in [alone, missing, malformed] {
        let (status, body) = call(&app, REASSIGN, Some(&operator), Some(refused)).await;
        assert_eq!(
            (status, body),
            (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
        );
    }
    let last = first["nextAfter"]["id"]
        .as_str()
        .unwrap()
        .parse::<i64>()
        .unwrap();
    sqlx::query(
        "UPDATE control_evidence_requests SET assignee_member_id='alex'
         WHERE workspace_id=$1 AND control_id=$2
           AND id=(SELECT max(id) FROM control_evidence_requests WHERE workspace_id=$1 AND control_id=$2)",
    )
    .bind(&workspace)
    .bind(swapped)
    .execute(&pool)
    .await
    .unwrap();
    insert(swapped, "operator", "swapped-late-".to_owned(), 1).await;
    let recounted = fixture
        .register(&format!("?control={swapped}&owner=operator"))
        .await;
    assert_eq!(recounted["awaitingMatching"], 6, "the count stays the same");
    let before = held_by(swapped, "priya").await;
    let (status, body) = call(
        &app,
        REASSIGN,
        Some(&operator),
        Some(next(reassign("", swapped), "swapped-1", &first)),
    )
    .await;
    assert_eq!((status, body), changed);
    assert_eq!(held_by(swapped, "priya").await, before);
    let late: i64 = sqlx::query_scalar(
        "SELECT id FROM control_evidence_requests WHERE workspace_id=$1 AND request_id='swapped-late-1'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(late > last, "the new request comes after the first call's");

    // A request before the first call's last one that the run passed over joins the filter: the
    // requests after it are the same, but the run would never reach this one, so the next call
    // changes nothing.
    let behind = control("behind-control").await;
    let (status, first) = call(
        &app,
        REASSIGN,
        Some(&operator),
        Some(reassign("behind-0", behind)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    assert_eq!(first["remaining"], 6);
    sqlx::query(
        "UPDATE control_evidence_requests SET assignee_member_id='operator'
         WHERE workspace_id=$1 AND request_id='behind-control-early-1'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let before = held_by(behind, "priya").await;
    let (status, body) = call(
        &app,
        REASSIGN,
        Some(&operator),
        Some(next(reassign("", behind), "behind-1", &first)),
    )
    .await;
    assert_eq!((status, body), changed);
    assert_eq!(held_by(behind, "priya").await, before);
    // Read again, the register counts the seven that match now, and a run over them from the start
    // moves every one, the one passed over included.
    let recounted = fixture
        .register(&format!("?control={behind}&owner=operator"))
        .await;
    assert_eq!(recounted["awaitingMatching"], 7);
    let mut restart = reassign("", behind);
    restart["matching"]["count"] = json!(7);
    let answers = run_matching(&app, &operator, REASSIGN, restart, "behind-again").await;
    assert_eq!(answers.len(), 1);
    assert_eq!(held_by(behind, "operator").await, 0);
    assert_eq!(held_by(behind, "priya").await, 37);

    // A new due date: a request the first call already gave it, then given another date, matches
    // the filters again without the date the run gives, and the next call changes nothing.
    let dated = control("dated-control").await;
    let target = NaiveDate::from_ymd_opt(2031, 1, 1).unwrap();
    let due = json!({"workspaceId":workspace,"memberId":"operator","requestId":"dated-0",
        "matching":{"control":dated.to_string(),"count":37},"dueOn":target,"reason":"The audit moved."});
    let (status, first) = call(&app, DUE_DATE, Some(&operator), Some(due.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    assert_eq!(first["remaining"], 7);
    sqlx::query(
        "UPDATE control_evidence_requests SET due_on=$2 WHERE workspace_id=$1 AND request_id='dated-control-early-1'",
    )
    .bind(&workspace)
    .bind(target.checked_add_days(Days::new(1)).unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let moved = |pool: PgPool, workspace: String| async move {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM control_evidence_requests WHERE workspace_id=$1 AND due_on=$2",
        )
        .bind(&workspace)
        .bind(target)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    assert_eq!(moved(pool.clone(), workspace.clone()).await, 29);
    let (status, body) = call(
        &app,
        DUE_DATE,
        Some(&operator),
        Some(next(due, "dated-1", &first)),
    )
    .await;
    assert_eq!((status, body), changed);
    assert_eq!(moved(pool.clone(), workspace.clone()).await, 29);
}
