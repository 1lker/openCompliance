use chrono::{Days, Months};

use super::*;
use crate::control_register::evidence_schedule::job;

const READINESS: &str = "/api/workspace/readiness/control-evidence";

struct Fixture {
    pool: PgPool,
    app: Router,
    workspace: String,
    operator: String,
    participant: String,
    foreign: String,
    today: NaiveDate,
    scope: i64,
}

async fn fixture() -> Fixture {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    sqlx::migrate!().run(&pool).await.unwrap();
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let _ = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let _ = sign_in(&pool, &app, &workspace, "deputy", Role::Operator).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
    let today = sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
        .fetch_one(&pool)
        .await
        .unwrap();
    let (status, scope) = call(
        &app,
        "/api/program/scope",
        Some(&operator),
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"scope",
            "kind":"system","name":"Northwind payments","description":"Payments platform"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scope}");
    let scope = scope["entry"]["id"].as_str().unwrap().parse().unwrap();
    Fixture {
        pool,
        app,
        workspace,
        operator,
        participant,
        foreign,
        today,
        scope,
    }
}

impl Fixture {
    /// Inserts an applicable control with the given schedule, linked to the fixture scope.
    async fn control(
        &self,
        name: &str,
        cadence: &str,
        interval: Option<&str>,
        grace_days: Option<i32>,
        assignee: Option<&str>,
    ) -> i64 {
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO program_controls
                (workspace_id,title,objective,scope,owner_member_id,applicability,next_review_on,
                 created_by_member_id,request_id,evidence_cadence,evidence_interval,
                 evidence_grace_days,evidence_assignee_member_id)
             VALUES ($1,$2,'Review who can reach production','Payments platform','owner','applicable',
                     '2028-01-01','operator',$2,$3,$4,$5,$6)
             RETURNING id",
        )
        .bind(&self.workspace)
        .bind(name)
        .bind(cadence)
        .bind(interval)
        .bind(grace_days)
        .bind(assignee)
        .fetch_one(&self.pool)
        .await
        .unwrap();
        // The schedule has been in force for a year, so its periods reach into the past.
        sqlx::query(
            "UPDATE program_controls SET created_at=statement_timestamp()-interval '1 year'
             WHERE workspace_id=$1 AND id=$2",
        )
        .bind(&self.workspace)
        .bind(id)
        .execute(&self.pool)
        .await
        .unwrap();
        self.link(id, 1).await;
        id
    }

    async fn link(&self, control: i64, revision: i32) {
        sqlx::query(
            "INSERT INTO control_scope_links
                (workspace_id,control_id,control_revision,scope_entry_id,linked_by_member_id)
             VALUES ($1,$2,$3,$4,'operator')",
        )
        .bind(&self.workspace)
        .bind(control)
        .bind(revision)
        .bind(self.scope)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    /// Records manual evidence on revision 1 dated `on`, covering `covers` when given.
    async fn evidence(&self, control: i64, on: NaiveDate, covers: Option<(NaiveDate, NaiveDate)>) {
        sqlx::query(
            "INSERT INTO control_manual_evidence
                (workspace_id,control_id,control_revision,title,document_reference,document_digest,
                 evidence_on,covers_from,covers_to,submitted_by_member_id,request_id)
             VALUES ($1,$2,1,'Access review','access-review','sha256:' || repeat('b',64),
                     $3,$4,$5,'operator',gen_random_uuid()::text)",
        )
        .bind(&self.workspace)
        .bind(control)
        .bind(on)
        .bind(covers.map(|period| period.0))
        .bind(covers.map(|period| period.1))
        .execute(&self.pool)
        .await
        .unwrap();
    }

    /// First and last day of the period of `interval` containing `day`.
    async fn period(&self, interval: &str, day: NaiveDate) -> (NaiveDate, NaiveDate) {
        sqlx::query_as(
            "SELECT lower(range),upper(range)-1 FROM control_evidence_period($1,$2) AS range",
        )
        .bind(interval)
        .bind(day)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    async fn readiness(&self) -> Value {
        let (status, body) = call(
            &self.app,
            &format!("{READINESS}?scopeEntryId={}", self.scope),
            Some(&self.operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn row(&self, control: i64) -> Value {
        let body = self.readiness().await;
        body["controls"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"].as_str().and_then(|id| id.parse().ok()) == Some(control))
            .cloned()
            .unwrap()
    }

    async fn periods(&self, control: i64, query: &str) -> Value {
        let (status, body) = call(
            &self.app,
            &format!("{CONTROLS}/{control}/evidence-periods{query}"),
            Some(&self.operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn request_rows(&self, control: i64) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM control_evidence_requests WHERE workspace_id=$1 AND control_id=$2",
        )
        .bind(&self.workspace)
        .bind(control)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }
}

fn previous(day: NaiveDate, months: u32) -> NaiveDate {
    day.checked_sub_months(Months::new(months)).unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn quarterly_control_shows_the_skipped_quarter_as_a_gap_and_goes_stale_after_grace() {
    let fixture = fixture().await;
    let current = fixture.period("quarterly", fixture.today).await;
    let q3 = fixture.period("quarterly", previous(current.0, 3)).await;
    let q2 = fixture.period("quarterly", previous(current.0, 6)).await;
    let q1 = fixture.period("quarterly", previous(current.0, 9)).await;
    let elapsed = i32::try_from((fixture.today - current.0).num_days()).unwrap();
    // A grace window still open today, and one that has passed.
    let open = fixture
        .control(
            "open-grace",
            "periodic_manual",
            Some("quarterly"),
            Some(elapsed + 1),
            None,
        )
        .await;
    let passed = fixture
        .control(
            "passed-grace",
            "periodic_manual",
            Some("quarterly"),
            Some(elapsed),
            None,
        )
        .await;
    for control in [open, passed] {
        fixture.evidence(control, q1.1, Some(q1)).await;
        fixture.evidence(control, q3.1, Some(q3)).await;
    }

    let periods = fixture.periods(passed, &format!("?from={}", q1.0)).await;
    let listed: Vec<(String, String)> = periods["periods"]
        .as_array()
        .unwrap()
        .iter()
        .map(|period| {
            (
                period["start"].as_str().unwrap().to_owned(),
                period["state"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        listed,
        vec![
            (current.0.to_string(), "open".to_owned()),
            (q3.0.to_string(), "covered".to_owned()),
            (q2.0.to_string(), "gap".to_owned()),
            (q1.0.to_string(), "covered".to_owned()),
        ]
    );
    assert_eq!(periods["evidenceInterval"], "quarterly");

    let due_soon = fixture.row(open).await;
    assert_eq!(due_soon["freshness"]["state"], "due_soon", "{due_soon}");
    assert_eq!(
        due_soon["freshness"]["date"],
        (current.0 + chrono::Duration::days(i64::from(elapsed + 1))).to_string()
    );
    assert_eq!(due_soon["evidenced"], true);
    let stale = fixture.row(passed).await;
    assert_eq!(stale["freshness"]["state"], "stale", "{stale}");
    assert_eq!(stale["evidenced"], false);
    let counts = &fixture.readiness().await["counts"]["freshness"];
    assert_eq!(counts["dueSoon"], 1);
    assert_eq!(counts["stale"], 1);
    assert_eq!(counts["evidenced"], 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn evidence_dated_before_the_current_period_never_makes_the_control_current() {
    let fixture = fixture().await;
    let current = fixture.period("quarterly", fixture.today).await;
    let earlier = fixture.period("quarterly", previous(current.0, 3)).await;
    let late = fixture
        .control("late", "periodic_manual", Some("quarterly"), None, None)
        .await;
    // Uploaded today, but the activity happened in the previous quarter.
    fixture.evidence(late, earlier.1, None).await;
    let fresh = fixture
        .control("fresh", "periodic_manual", Some("quarterly"), None, None)
        .await;
    fixture.evidence(fresh, fixture.today, None).await;

    let late_row = fixture.row(late).await;
    assert_eq!(late_row["freshness"]["state"], "stale", "{late_row}");
    assert_eq!(late_row["freshness"]["date"], earlier.1.to_string());
    assert_eq!(late_row["evidenced"], false);
    let fresh_row = fixture.row(fresh).await;
    assert_eq!(fresh_row["freshness"]["state"], "current", "{fresh_row}");
    assert_eq!(fresh_row["evidenced"], true);
    let counts = &fixture.readiness().await["counts"]["freshness"];
    assert_eq!(
        (
            counts["current"].clone(),
            counts["stale"].clone(),
            counts["evidenced"].clone()
        ),
        (json!(1), json!(1), json!(1))
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn one_time_design_evidence_stays_current_until_the_revision_changes() {
    let fixture = fixture().await;
    let design = fixture
        .control("design", "one_time_design", None, None, None)
        .await;
    fixture
        .evidence(design, NaiveDate::from_ymd_opt(2021, 3, 1).unwrap(), None)
        .await;
    assert_eq!(fixture.row(design).await["freshness"]["state"], "current");

    let (status, revised) = call(
        &fixture.app,
        &format!("{CONTROLS}/{design}/revisions"),
        Some(&fixture.operator),
        Some(json!({
            "workspaceId":fixture.workspace,"memberId":"operator","requestId":"design-2","expectedRevision":1,
            "title":"design","objective":"Review who can reach production","scope":"Payments platform",
            "ownerMemberId":"owner","applicability":"applicable","nextReviewOn":"2028-01-01",
            "evidenceCadence":"one_time_design"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    fixture.link(design, 2).await;
    let row = fixture.row(design).await;
    assert_eq!(row["freshness"]["state"], "never_provided", "{row}");
    assert_eq!(row["freshness"]["date"], Value::Null);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn fresh_manual_evidence_does_not_count_while_a_pinned_check_fails() {
    let fixture = fixture().await;
    let control = fixture
        .control("with-check", "periodic_manual", Some("monthly"), None, None)
        .await;
    fixture.evidence(control, fixture.today, None).await;
    let check_id = format!("northwind-{}", "d".repeat(72));
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,$2,'Branch protection','Synthetic','northwind/payments-api','2026-01-01','failed','Fixture')",
    )
    .bind(&fixture.workspace)
    .bind(&check_id)
    .execute(&fixture.pool)
    .await
    .unwrap();
    let (status, review) = call(
        &fixture.app,
        &format!("/api/checks/{check_id}/review"),
        Some(&fixture.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{review}");
    let (status, attached) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control}/evidence-links"),
        Some(&fixture.operator),
        Some(json!({
            "workspaceId":fixture.workspace,"memberId":"operator","expectedRevision":1,
            "checkId":check_id,"evidenceRevisionDigest":review["evidenceRevisionDigest"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{attached}");
    let row = fixture.row(control).await;
    assert_eq!(row["freshness"]["state"], "current", "{row}");
    assert_eq!(row["currentCheckOutcomes"]["failed"], 1);
    assert_eq!(row["evidenced"], false);
    assert_eq!(
        fixture.readiness().await["counts"]["freshness"]["checkNotPassing"],
        1
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_scheduler_asks_once_per_period_even_when_it_runs_twice() {
    let fixture = fixture().await;
    let control = fixture
        .control("monthly", "periodic_manual", Some("monthly"), None, None)
        .await;
    let (first, second) = tokio::join!(
        job::run_for(&fixture.pool, None, Some(&fixture.workspace)),
        job::run_for(&fixture.pool, None, Some(&fixture.workspace))
    );
    let third = job::run_for(&fixture.pool, None, Some(&fixture.workspace))
        .await
        .unwrap();
    assert_eq!(fixture.request_rows(control).await, 1);
    assert_eq!(first.unwrap() + second.unwrap() + third, 1);
    let current = fixture.period("monthly", fixture.today).await;
    let periods = fixture.periods(control, "").await;
    let request = &periods["periods"][0]["request"];
    assert_eq!(periods["periods"][0]["start"], current.0.to_string());
    assert_eq!(request["assignee"]["id"], "owner");
    assert_eq!(request["reassignedFrom"], Value::Null);
    assert_eq!(request["dueOn"], fixture.today.to_string());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn schedule_values_are_per_control_and_changing_them_keeps_history() {
    let fixture = fixture().await;
    let base = json!({
        "workspaceId":fixture.workspace,"memberId":"operator","requestId":"schedule",
        "title":"Quarterly access review","objective":"Review who can reach production","scope":"Payments platform",
        "ownerMemberId":"owner","applicability":"applicable","nextReviewOn":"2028-01-01",
        "evidenceCadence":"periodic_manual","evidenceInterval":"quarterly","evidenceGraceDays":10,
        "evidenceAssigneeMemberId":"deputy"
    });
    for (field, value) in [
        ("evidenceInterval", Value::Null),
        ("evidenceGraceDays", json!(90)),
        ("evidenceGraceDays", json!(-1)),
        ("evidenceCadence", json!("event_driven")),
        ("evidenceInterval", json!("weekly")),
    ] {
        let mut invalid = base.clone();
        invalid[field] = value;
        let (status, body) = call(
            &fixture.app,
            CONTROLS,
            Some(&fixture.operator),
            Some(invalid),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {body}");
    }
    let mut not_operator = base.clone();
    not_operator["evidenceAssigneeMemberId"] = json!("participant");
    assert_eq!(
        call(
            &fixture.app,
            CONTROLS,
            Some(&fixture.operator),
            Some(not_operator)
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    let (status, created) = call(
        &fixture.app,
        CONTROLS,
        Some(&fixture.operator),
        Some(base.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["control"]["evidenceInterval"], "quarterly");
    assert_eq!(created["control"]["evidenceGraceDays"], 10);
    assert_eq!(
        call(
            &fixture.app,
            CONTROLS,
            Some(&fixture.operator),
            Some(base.clone())
        )
        .await
        .0,
        StatusCode::OK
    );
    let id = created["control"]["id"].as_str().unwrap();
    let mut monthly = base.clone();
    monthly["requestId"] = json!("monthly");
    monthly["expectedRevision"] = json!(1);
    monthly["evidenceInterval"] = json!("monthly");
    monthly["evidenceGraceDays"] = json!(5);
    let revisions = format!("{CONTROLS}/{id}/revisions");
    assert_eq!(
        call(
            &fixture.app,
            &revisions,
            Some(&fixture.participant),
            Some(monthly.clone())
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    let (status, revised) = call(
        &fixture.app,
        &revisions,
        Some(&fixture.operator),
        Some(monthly),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    assert_eq!(revised["control"]["revision"], 2);
    let (status, history) = call(&fixture.app, &revisions, Some(&fixture.operator), None).await;
    assert_eq!(status, StatusCode::OK);
    let intervals: Vec<&str> = history["revisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|revision| revision["evidenceInterval"].as_str().unwrap())
        .collect();
    assert_eq!(intervals, ["monthly", "quarterly"]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_deactivated_assignee_hands_the_next_request_to_the_owner_with_a_flag() {
    let fixture = fixture().await;
    let control = fixture
        .control(
            "assigned",
            "periodic_manual",
            Some("monthly"),
            None,
            Some("deputy"),
        )
        .await;
    let last_month = previous(fixture.today, 1);
    assert_eq!(
        job::run_for(&fixture.pool, Some(last_month), Some(&fixture.workspace))
            .await
            .unwrap(),
        1
    );
    let mut connection = fixture.pool.acquire().await.unwrap();
    crate::members::store::deactivate(&mut connection, &fixture.workspace, "deputy", "operator")
        .await
        .unwrap();
    drop(connection);
    assert_eq!(
        job::run_for(&fixture.pool, None, Some(&fixture.workspace))
            .await
            .unwrap(),
        1
    );

    let periods = fixture
        .periods(control, &format!("?from={last_month}"))
        .await;
    let now = &periods["periods"][0]["request"];
    assert_eq!(now["assignee"]["id"], "owner", "{periods}");
    assert_eq!(now["reassignedFrom"]["id"], "deputy");
    assert_eq!(now["reassignedFrom"]["active"], false);
    let before = &periods["periods"][1]["request"];
    assert_eq!(before["assignee"]["id"], "deputy");
    assert_eq!(before["reassignedFrom"], Value::Null);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn monthly_control_across_two_intervals_lists_the_submitted_period_and_the_gap() {
    let fixture = fixture().await;
    let control = fixture
        .control(
            "monthly-flow",
            "periodic_manual",
            Some("monthly"),
            None,
            None,
        )
        .await;
    let two_back = previous(fixture.today, 2);
    let one_back = previous(fixture.today, 1);
    for day in [Some(two_back), Some(one_back), None] {
        job::run_for(&fixture.pool, day, Some(&fixture.workspace))
            .await
            .unwrap();
    }
    assert_eq!(fixture.request_rows(control).await, 3);
    let owner = sign_in(
        &fixture.pool,
        &fixture.app,
        &fixture.workspace,
        "owner",
        Role::Operator,
    )
    .await;
    let last_period = fixture.period("monthly", one_back).await;
    let request: String = sqlx::query_scalar(
        "SELECT evidence_request_id::text FROM control_evidence_request_periods
         WHERE workspace_id=$1 AND control_id=$2 AND period_start=$3",
    )
    .bind(&fixture.workspace)
    .bind(control)
    .bind(last_period.0)
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    let (status, submitted) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control}/evidence-requests/{request}/submit"),
        Some(&owner),
        Some(json!({
            "workspaceId":fixture.workspace,"memberId":"owner","requestId":"monthly-submission",
            "submission":{"kind":"record","title":"Backup restore test","documentReference":"backup-restore",
                "documentDigest":format!("sha256:{}","c".repeat(64)),"evidenceOn":last_period.1}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{submitted}");
    assert_eq!(
        submitted["request"]["submission"]["evidence"]["coversFrom"],
        last_period.0.to_string()
    );
    assert_eq!(
        submitted["request"]["period"]["start"],
        last_period.0.to_string()
    );

    let periods = fixture.periods(control, &format!("?from={two_back}")).await;
    let states: Vec<&str> = periods["periods"]
        .as_array()
        .unwrap()
        .iter()
        .map(|period| period["state"].as_str().unwrap())
        .collect();
    assert_eq!(states, ["open", "covered", "gap"]);
    assert_eq!(periods["periods"][1]["request"]["submitted"], true);
    let row = fixture.row(control).await;
    assert_eq!(row["freshness"]["state"], "stale", "{row}");
    assert_eq!(row["evidenced"], false);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn period_requests_reject_overlaps_other_roles_and_other_workspaces_and_replay_exactly() {
    let fixture = fixture().await;
    let control = fixture
        .control("requests", "periodic_manual", Some("monthly"), None, None)
        .await;
    let path = format!("{CONTROLS}/{control}/evidence-periods");
    let last = fixture.period("monthly", previous(fixture.today, 1)).await;
    let body = json!({"workspaceId":fixture.workspace,"memberId":"operator","requestId":"gap-request",
        "expectedRevision":1,"periodStart":last.0});
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    assert_eq!(
        call(&fixture.app, &path, Some(&fixture.participant), None).await,
        hidden
    );
    assert_eq!(
        call(
            &fixture.app,
            &path,
            Some(&fixture.participant),
            Some(body.clone())
        )
        .await,
        hidden
    );
    assert_eq!(
        call(&fixture.app, &path, Some(&fixture.foreign), None).await,
        hidden
    );
    let mut foreign = body.clone();
    foreign["memberId"] = json!("operator");
    assert_eq!(
        call(&fixture.app, &path, Some(&fixture.foreign), Some(foreign)).await,
        hidden
    );

    let (status, created) = call(
        &fixture.app,
        &path,
        Some(&fixture.operator),
        Some(body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let (status, replayed) = call(
        &fixture.app,
        &path,
        Some(&fixture.operator),
        Some(body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replayed["request"]["id"], created["request"]["id"]);
    assert_eq!(fixture.request_rows(control).await, 1);

    let mut duplicate = body.clone();
    duplicate["requestId"] = json!("duplicate");
    assert_eq!(
        call(
            &fixture.app,
            &path,
            Some(&fixture.operator),
            Some(duplicate)
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"period_overlaps"}))
    );
    let mut changed = body.clone();
    changed["periodStart"] = json!(fixture.period("monthly", fixture.today).await.0);
    assert_eq!(
        call(&fixture.app, &path, Some(&fixture.operator), Some(changed)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    let mut mid_period = body.clone();
    mid_period["requestId"] = json!("mid-period");
    mid_period["periodStart"] = json!(last.0.checked_add_days(Days::new(1)).unwrap());
    assert_eq!(
        call(
            &fixture.app,
            &path,
            Some(&fixture.operator),
            Some(mid_period)
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    // A wider period that contains the requested month overlaps it.
    sqlx::query(
        "UPDATE program_controls SET evidence_interval='yearly' WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&fixture.workspace)
    .bind(control)
    .execute(&fixture.pool)
    .await
    .unwrap();
    let year = fixture.period("yearly", last.0).await;
    let mut yearly = body.clone();
    yearly["requestId"] = json!("yearly");
    yearly["periodStart"] = json!(year.0);
    assert_eq!(
        call(&fixture.app, &path, Some(&fixture.operator), Some(yearly)).await,
        (StatusCode::CONFLICT, json!({"error":"period_overlaps"}))
    );
    assert_eq!(fixture.request_rows(control).await, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_old_activity_date_never_covers_a_later_period_through_either_route() {
    let fixture = fixture().await;
    let current = fixture.period("monthly", fixture.today).await;
    let old = NaiveDate::from_ymd_opt(2020, 1, 15).unwrap();
    let outside = (
        StatusCode::BAD_REQUEST,
        json!({"error":"evidence_date_outside_period"}),
    );

    // A scheduled request for the current month, answered with an activity from 2020.
    let requested = fixture
        .control(
            "old-submission",
            "periodic_manual",
            Some("monthly"),
            None,
            None,
        )
        .await;
    job::run_for(&fixture.pool, None, Some(&fixture.workspace))
        .await
        .unwrap();
    let owner = sign_in(
        &fixture.pool,
        &fixture.app,
        &fixture.workspace,
        "owner",
        Role::Operator,
    )
    .await;
    let request: String = sqlx::query_scalar(
        "SELECT evidence_request_id::text FROM control_evidence_request_periods
         WHERE workspace_id=$1 AND control_id=$2 AND period_start=$3",
    )
    .bind(&fixture.workspace)
    .bind(requested)
    .bind(current.0)
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    let submit = |request_id: &str, evidence_on: NaiveDate| {
        json!({"workspaceId":fixture.workspace,"memberId":"owner","requestId":request_id,
            "submission":{"kind":"record","title":"Backup restore test","documentReference":"backup-restore",
                "documentDigest":format!("sha256:{}","c".repeat(64)),"evidenceOn":evidence_on}})
    };
    let path = format!("{CONTROLS}/{requested}/evidence-requests/{request}/submit");
    assert_eq!(
        call(
            &fixture.app,
            &path,
            Some(&owner),
            Some(submit("old-file", old))
        )
        .await,
        outside
    );
    let row = fixture.row(requested).await;
    assert_eq!(row["freshness"]["state"], "never_provided", "{row}");
    assert_eq!(row["evidenced"], false);
    let periods = fixture.periods(requested, "").await;
    assert_eq!(periods["periods"][0]["state"], "open", "{periods}");
    assert_eq!(periods["periods"][0]["request"]["submitted"], false);
    let (status, body) = call(
        &fixture.app,
        &path,
        Some(&owner),
        Some(submit("in-period", fixture.today)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(
        fixture.row(requested).await["freshness"]["state"],
        "current"
    );

    // Manual evidence that claims the current month for an activity from 2020.
    let recorded = fixture
        .control("old-covers", "periodic_manual", Some("monthly"), None, None)
        .await;
    let manual = |request_id: &str, evidence_on: NaiveDate| {
        json!({"workspaceId":fixture.workspace,"memberId":"operator","requestId":request_id,
            "expectedRevision":1,"title":"Access review","documentReference":"access-review",
            "documentDigest":format!("sha256:{}","d".repeat(64)),"evidenceOn":evidence_on,
            "coversFrom":current.0,"coversTo":current.1})
    };
    let path = format!("{CONTROLS}/{recorded}/manual-evidence");
    assert_eq!(
        call(
            &fixture.app,
            &path,
            Some(&fixture.operator),
            Some(manual("old-covers", old))
        )
        .await,
        outside
    );
    let row = fixture.row(recorded).await;
    assert_eq!(row["freshness"]["state"], "never_provided", "{row}");
    assert_eq!(row["evidenced"], false);
    let (status, body) = call(
        &fixture.app,
        &path,
        Some(&fixture.operator),
        Some(manual("in-period", fixture.today)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(fixture.row(recorded).await["freshness"]["state"], "current");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_stale_control_is_not_counted_as_evidenced_in_readiness_or_needs_attention() {
    let fixture = fixture().await;
    let stale = fixture
        .control("stale", "periodic_manual", Some("monthly"), None, None)
        .await;
    fixture
        .evidence(stale, previous(fixture.today, 2), None)
        .await;
    let fresh = fixture
        .control("fresh", "periodic_manual", Some("monthly"), None, None)
        .await;
    fixture.evidence(fresh, fixture.today, None).await;

    let readiness = fixture.readiness().await;
    let row = |id: i64| {
        let id = id.to_string();
        readiness["controls"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == id.as_str())
            .cloned()
            .unwrap()
    };
    let stale_row = row(stale);
    assert_eq!(stale_row["freshness"]["state"], "stale", "{stale_row}");
    assert_eq!(stale_row["evidenceStatus"], "stale");
    assert_eq!(stale_row["evidenced"], false);
    assert_eq!(stale_row["owner"]["id"], "owner");
    assert_eq!(row(fresh)["evidenceStatus"], "current");
    let counts = &readiness["counts"];
    assert_eq!(counts["currentEvidence"], 1, "{counts}");
    assert_eq!(counts["staleEvidence"], 1);
    assert_eq!(counts["freshness"]["evidenced"], 1);

    let (status, attention) = call(
        &fixture.app,
        "/api/workspace/readiness/needs-attention",
        Some(&fixture.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{attention}");
    let gaps = &attention["groups"]["scopeEvidenceGaps"];
    assert_eq!(gaps["total"], 1, "{gaps}");
    assert_eq!(gaps["rows"][0]["id"], stale.to_string());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn periods_start_with_the_schedule_and_keep_their_cut_after_the_interval_changes() {
    let fixture = fixture().await;
    let control = fixture
        .control("late-schedule", "one_time_design", None, None, None)
        .await;
    let revision = |request: &str, expected: i32, interval: &str| {
        json!({
            "workspaceId":fixture.workspace,"memberId":"operator","requestId":request,"expectedRevision":expected,
            "title":"late-schedule","objective":"Review who can reach production","scope":"Payments platform",
            "ownerMemberId":"owner","applicability":"applicable","nextReviewOn":"2028-01-01",
            "evidenceCadence":"periodic_manual","evidenceInterval":interval
        })
    };
    let path = format!("{CONTROLS}/{control}/revisions");
    let (status, body) = call(
        &fixture.app,
        &path,
        Some(&fixture.operator),
        Some(revision("to-monthly", 1, "monthly")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let current = fixture.period("monthly", fixture.today).await;
    let listed = |periods: &Value| -> Vec<(String, String, bool)> {
        periods["periods"]
            .as_array()
            .unwrap()
            .iter()
            .map(|period| {
                (
                    period["start"].as_str().unwrap().to_owned(),
                    period["end"].as_str().unwrap().to_owned(),
                    period["request"].is_object(),
                )
            })
            .collect()
    };
    // The control existed for a year without a schedule: no gaps before the schedule.
    assert_eq!(
        listed(&fixture.periods(control, "").await),
        [(current.0.to_string(), current.1.to_string(), false)]
    );
    assert_eq!(
        job::run_for(&fixture.pool, None, Some(&fixture.workspace))
            .await
            .unwrap(),
        1
    );

    let (status, body) = call(
        &fixture.app,
        &path,
        Some(&fixture.operator),
        Some(revision("to-yearly", 2, "yearly")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    // The month already under way keeps its monthly cut and its request; the yearly interval
    // starts with the next period.
    assert_eq!(
        listed(&fixture.periods(control, "").await),
        [(current.0.to_string(), current.1.to_string(), true)]
    );
    assert_eq!(
        job::run_for(&fixture.pool, None, Some(&fixture.workspace))
            .await
            .unwrap(),
        0
    );
    assert_eq!(fixture.request_rows(control).await, 1);
    // Next year the yearly interval takes over.
    let next_year = fixture
        .period("yearly", current.1.checked_add_days(Days::new(1)).unwrap())
        .await;
    let ahead: Vec<(NaiveDate, NaiveDate)> = sqlx::query_as(
        "SELECT lower(period),upper(period)-1 FROM control_evidence_schedule_periods($1,$2,$3) period",
    )
    .bind(&fixture.workspace)
    .bind(control)
    .bind(next_year.1)
    .fetch_all(&fixture.pool)
    .await
    .unwrap();
    assert_eq!(ahead, [current, next_year]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_scheduled_request_is_not_overdue_on_the_day_it_is_made() {
    let fixture = fixture().await;
    let control = fixture
        .control("mid-period", "periodic_manual", Some("monthly"), None, None)
        .await;
    assert_eq!(
        job::run_for(&fixture.pool, None, Some(&fixture.workspace))
            .await
            .unwrap(),
        1
    );
    let owner = sign_in(
        &fixture.pool,
        &fixture.app,
        &fixture.workspace,
        "owner",
        Role::Operator,
    )
    .await;
    let (status, work) = call(&fixture.app, "/api/my-work", Some(&owner), None).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    assert_eq!(work["groups"]["overdue"]["total"], 0, "{work}");
    let request = &fixture.periods(control, "").await["periods"][0]["request"];
    assert_eq!(request["dueOn"], fixture.today.to_string());
    assert_eq!(request["overdue"], false);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_database_refuses_overlapping_periods_for_one_control() {
    let fixture = fixture().await;
    let control = fixture
        .control("overlap", "periodic_manual", Some("monthly"), None, None)
        .await;
    job::run_for(&fixture.pool, None, Some(&fixture.workspace))
        .await
        .unwrap();
    let year = fixture.period("yearly", fixture.today).await;
    let error = sqlx::query(
        "WITH request AS (
            INSERT INTO control_evidence_requests
                (workspace_id,control_id,control_revision,assignee_member_id,prompt,due_on,
                 requested_by_member_id,request_id)
            VALUES ($1,$2,1,'owner','Yearly review',$3,'operator','yearly') RETURNING id
         )
         INSERT INTO control_evidence_request_periods
             (workspace_id,control_id,evidence_request_id,period_start,period_end)
         SELECT $1,$2,id,$3,$4 FROM request",
    )
    .bind(&fixture.workspace)
    .bind(control)
    .bind(year.0)
    .bind(year.1)
    .execute(&fixture.pool)
    .await
    .unwrap_err();
    assert_eq!(
        error
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some("23P01"),
        "{error}"
    );
}
