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
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    let today = open_compliance_core::test_support::utc_today(&pool).await;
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
        self.evidence_valid_until(control, on, covers, None).await;
    }

    /// [`Self::evidence`] that stops counting as current after `valid_until` when given.
    async fn evidence_valid_until(
        &self,
        control: i64,
        on: NaiveDate,
        covers: Option<(NaiveDate, NaiveDate)>,
        valid_until: Option<NaiveDate>,
    ) {
        self.insert_evidence(control, on, covers, valid_until)
            .execute(&self.pool)
            .await
            .unwrap();
    }

    /// The statement that records manual evidence on revision 1, for a caller that runs it in its
    /// own transaction.
    fn insert_evidence(
        &self,
        control: i64,
        on: NaiveDate,
        covers: Option<(NaiveDate, NaiveDate)>,
        valid_until: Option<NaiveDate>,
    ) -> sqlx::query::Query<'_, sqlx::Postgres, sqlx::postgres::PgArguments> {
        sqlx::query(
            "INSERT INTO control_manual_evidence
                (workspace_id,control_id,control_revision,title,document_reference,document_digest,
                 evidence_on,covers_from,covers_to,valid_until,submitted_by_member_id,request_id)
             VALUES ($1,$2,1,'Access review','access-review','sha256:' || repeat('b',64),
                     $3,$4,$5,$6,'operator',gen_random_uuid()::text)",
        )
        .bind(&self.workspace)
        .bind(control)
        .bind(on)
        .bind(covers.map(|period| period.0))
        .bind(covers.map(|period| period.1))
        .bind(valid_until)
    }

    /// Records manual evidence dated today through the route, on the control's `revision`.
    async fn record_today(&self, control: i64, revision: i32, request_id: &str) {
        let (status, body) = call(
            &self.app,
            &format!("{CONTROLS}/{control}/manual-evidence"),
            Some(&self.operator),
            Some(json!({
                "workspaceId":self.workspace,"memberId":"operator","requestId":request_id,
                "expectedRevision":revision,"title":"Access review",
                "documentReference":format!("access-review-{request_id}"),
                "documentDigest":format!("sha256:{}","e".repeat(64)),"evidenceOn":self.today
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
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

    /// Records the next revision with `interval` (or no schedule) through the route and dates it
    /// `on` (UTC noon).
    async fn revise_on(&self, control: i64, revision: i32, interval: Option<&str>, on: NaiveDate) {
        let cadence = if interval.is_some() {
            "periodic_manual"
        } else {
            "one_time_design"
        };
        let (status, body) = call(
            &self.app,
            &format!("{CONTROLS}/{control}/revisions"),
            Some(&self.operator),
            Some(json!({
                "workspaceId":self.workspace,"memberId":"operator","requestId":format!("revision-{revision}"),
                "expectedRevision":revision-1,"title":"Scheduled control","objective":"Review who can reach production",
                "scope":"Payments platform","ownerMemberId":"owner","applicability":"applicable",
                "nextReviewOn":"2028-01-01","evidenceCadence":cadence,"evidenceInterval":interval
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        sqlx::query(
            "UPDATE program_control_revisions SET revised_at=($4::date+time '12:00') AT TIME ZONE 'UTC'
             WHERE workspace_id=$1 AND control_id=$2 AND revision=$3",
        )
        .bind(&self.workspace)
        .bind(control)
        .bind(revision)
        .bind(on)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    /// Gives `revision` a grace window that is still open today and returns the day this month's
    /// evidence is due.
    async fn open_grace(&self, control: i64, revision: i32) -> NaiveDate {
        let current = self.period("monthly", self.today).await;
        let grace = (self.today - current.0).num_days() + 1;
        sqlx::query(
            "UPDATE program_control_revisions
             SET definition=definition||jsonb_build_object('evidenceGraceDays',$4::integer)
             WHERE workspace_id=$1 AND control_id=$2 AND revision=$3",
        )
        .bind(&self.workspace)
        .bind(control)
        .bind(revision)
        .bind(i32::try_from(grace).unwrap())
        .execute(&self.pool)
        .await
        .unwrap();
        current.0 + Days::new(u64::try_from(grace).unwrap())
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

/// The period of a period list response that starts on `start`.
fn period_starting(page: &Value, start: NaiveDate) -> Value {
    page["periods"]
        .as_array()
        .unwrap()
        .iter()
        .find(|period| period["start"] == start.to_string())
        .cloned()
        .unwrap()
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
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    assert_eq!(
        call(&fixture.app, &path, Some(&fixture.participant), None).await,
        wrong_role
    );
    assert_eq!(
        call(
            &fixture.app,
            &path,
            Some(&fixture.participant),
            Some(body.clone())
        )
        .await,
        wrong_role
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
async fn the_database_refuses_overlapping_periods_for_one_control() {
    let fixture = fixture().await;
    let control = fixture
        .control("overlap", "periodic_manual", Some("monthly"), None, None)
        .await;
    job::run_for(&fixture.pool, None, Some(&fixture.workspace))
        .await
        .unwrap();
    let year = fixture.period("yearly", fixture.today).await;
    // From the second day on: in January the year and the month start on the same day, which the
    // unique start of a period refuses before the overlap is looked at.
    let start = year.0.succ_opt().unwrap();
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
    .bind(start)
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_revised_control_is_asked_for_a_period_only_its_earlier_revision_covers() {
    let fixture = fixture().await;
    // Two controls that had a one-time design and are revised to Recurring evidence, monthly.
    // This month's record sits on the first revision of one and on the second of the other.
    let earlier = fixture
        .control("record-on-revision-1", "one_time_design", None, None, None)
        .await;
    let current = fixture
        .control("record-on-revision-2", "one_time_design", None, None, None)
        .await;
    fixture.record_today(earlier, 1, "earlier").await;
    for control in [earlier, current] {
        fixture
            .revise_on(control, 2, Some("monthly"), fixture.today)
            .await;
        fixture.link(control, 2).await;
    }
    fixture.record_today(current, 2, "current").await;

    // Readiness counts the current revision only.
    assert_eq!(
        fixture.row(earlier).await["freshness"]["state"],
        "never_provided"
    );
    assert_eq!(fixture.row(current).await["freshness"]["state"], "current");

    // The job asks for what readiness says is missing, and for nothing else.
    let created = job::run_for(&fixture.pool, None, Some(&fixture.workspace))
        .await
        .unwrap();
    assert_eq!(created, 1);
    assert_eq!(fixture.request_rows(earlier).await, 1);
    assert_eq!(fixture.request_rows(current).await, 0);
    let periods = fixture.periods(earlier, "").await;
    assert!(
        periods["periods"][0]["request"].is_object(),
        "the month shows its request: {periods}"
    );
    // The schedule tells the assignee, with nobody as the one who asked.
    let told: Vec<(String, Option<String>, String)> = sqlx::query_as(
        "SELECT target_id, actor_member_id, link_path FROM notification_events
         WHERE workspace_id = $1 AND event_kind = 'assignment'",
    )
    .bind(&fixture.workspace)
    .fetch_all(&fixture.pool)
    .await
    .unwrap();
    let request = periods["periods"][0]["request"]["id"].as_str().unwrap();
    let link = format!("/my-work?peek=evidence_request%3A{request}%3A{earlier}");
    assert_eq!(told, [(request.to_owned(), None, link)]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_record_on_a_later_revision_closes_last_month_while_its_grace_is_open() {
    let fixture = fixture().await;
    let current = fixture.period("monthly", fixture.today).await;
    let before = fixture.period("monthly", previous(current.0, 1)).await;
    let control = fixture
        .control(
            "revised-in-grace",
            "periodic_manual",
            Some("monthly"),
            None,
            None,
        )
        .await;
    // Last month has no record. The control is revised today, inside this month's grace window.
    fixture
        .revise_on(control, 2, Some("monthly"), fixture.today)
        .await;
    fixture.link(control, 2).await;
    fixture.open_grace(control, 2).await;
    let last_month = |page: &Value| period_starting(page, before.0);
    assert_eq!(
        last_month(&fixture.periods(control, "").await)["state"],
        "gap"
    );
    assert_eq!(
        fixture.row(control).await["freshness"]["state"],
        "never_provided"
    );

    // Last month's record can only be written on the current revision, 2.
    let (status, body) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control}/manual-evidence"),
        Some(&fixture.operator),
        Some(json!({
            "workspaceId":fixture.workspace,"memberId":"operator","requestId":"last-month",
            "expectedRevision":2,"title":"Access review","documentReference":"access-review-last-month",
            "documentDigest":format!("sha256:{}","f".repeat(64)),"evidenceOn":before.1,
            "coversFrom":before.0,"coversTo":before.1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // Last month stays judged by revision 1 and the later record covers it.
    let page = fixture.periods(control, "").await;
    let closed = last_month(&page);
    assert_eq!(closed["state"], "covered", "{closed}");
    assert_eq!(closed["revision"], 1);
    assert_eq!(closed["evidenceCount"], 1);
    assert_eq!(
        closed["otherRevisionEvidence"],
        json!([{"revision": 2, "evidenceCount": 1, "counted": true}])
    );
    assert_eq!(page["periods"][0]["state"], "open", "{page}");
    // Readiness sees last month covered and this month still open within grace.
    assert_eq!(fixture.row(control).await["freshness"]["state"], "due_soon");
    // The job opens nothing for last month, and asks for this month.
    assert_eq!(
        job::run_for(&fixture.pool, Some(before.0), Some(&fixture.workspace))
            .await
            .unwrap(),
        0
    );
    assert_eq!(fixture.request_rows(control).await, 0);
    assert_eq!(
        job::run_for(&fixture.pool, None, Some(&fixture.workspace))
            .await
            .unwrap(),
        1
    );
    // This month's record makes the control current, and the list agrees.
    fixture.record_today(control, 2, "this-month").await;
    assert_eq!(fixture.row(control).await["freshness"]["state"], "current");
    assert_eq!(
        fixture.periods(control, "").await["periods"][0]["state"],
        "covered"
    );
}

/// The fixture operator pins version 1 of `document` to `control` as evidence dated `evidence_on`.
async fn pin_version(
    fixture: &Fixture,
    control: i64,
    document: i64,
    request_id: &str,
    evidence_on: NaiveDate,
) {
    let (status, pinned) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control}/document-pins"),
        Some(&fixture.operator),
        Some(
            json!({"workspaceId":fixture.workspace,"memberId":"operator",
            "requestId":request_id,"expectedRevision":1,"documentId":document.to_string(),
            "version":1,"evidenceOn":evidence_on}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pinned}");
}

/// The evidence request ids in a member's My work.
fn requests_in_work(work: &Value) -> Vec<String> {
    [
        "overdue", "dueToday", "dueSoon", "upcoming", "waiting", "noDate",
    ]
    .into_iter()
    .flat_map(|group| work["groups"][group]["items"].as_array().unwrap().clone())
    .filter(|item| item["kind"] == "evidence_request")
    .map(|item| item["id"].as_str().unwrap().to_owned())
    .collect()
}

/// A document the fixture operator owns, with one version, for the pins of a test.
async fn seed_document(fixture: &Fixture, tag: &str) -> i64 {
    let document: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_documents
            (workspace_id,title,classification,owner_member_id,created_by_member_id,request_id)
         VALUES ($1,$2,'internal','operator','operator',$3)
         RETURNING id",
    )
    .bind(&fixture.workspace)
    .bind(format!("Access review {tag}"))
    .bind(format!("doc-{tag}"))
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO evidence_document_versions
            (workspace_id,document_id,version,content_digest,size_bytes,content_type,file_name,
             uploaded_by_member_id,request_id)
         VALUES ($1,$2,1,$3,128,'application/pdf','access-review.pdf','operator',$4)",
    )
    .bind(&fixture.workspace)
    .bind(document)
    .bind("e".repeat(64))
    .bind(format!("ver-{tag}"))
    .execute(&fixture.pool)
    .await
    .unwrap();
    document
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_document_dated_ahead_is_refused_like_a_submission_and_closes_no_request() {
    let fixture = fixture().await;
    let control = fixture
        .control(
            "pinned-ahead",
            "periodic_manual",
            Some("monthly"),
            None,
            None,
        )
        .await;
    let current = fixture.period("monthly", fixture.today).await;
    let (status, created) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control}/evidence-periods"),
        Some(&fixture.operator),
        Some(
            json!({"workspaceId":fixture.workspace,"memberId":"operator",
            "requestId":"ahead-period","expectedRevision":1,"periodStart":current.0}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let request = created["request"]["id"].as_str().unwrap().to_owned();
    let detail = format!("{CONTROLS}/{control}/evidence-requests/{request}");
    let document = seed_document(&fixture, "ahead").await;

    // Two days ahead has begun nowhere, so a record of that day is refused, as on submit.
    let ahead = fixture.today.checked_add_days(Days::new(2)).unwrap();
    let (status, refused) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control}/document-pins"),
        Some(&fixture.operator),
        Some(
            json!({"workspaceId":fixture.workspace,"memberId":"operator",
            "requestId":"pin-ahead","expectedRevision":1,"documentId":document.to_string(),
            "version":1,"evidenceOn":ahead}),
        ),
    )
    .await;
    assert_eq!(
        (status, refused),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error":"evidence_date_after_upload"})
        )
    );
    let (status, pins) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control}/document-pins"),
        Some(&fixture.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pins}");
    assert!(pins["pins"].as_array().unwrap().is_empty(), "{pins}");
    let period = period_starting(&fixture.periods(control, "").await, current.0);
    assert_ne!(period["state"], "covered", "{period}");
    let (status, read) = call(&fixture.app, &detail, Some(&fixture.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["request"]["period"]["covered"], false, "{read}");

    // A pin dated today is evidence for the period, and answers the request.
    pin_version(&fixture, control, document, "pin-today", fixture.today).await;
    let period = period_starting(&fixture.periods(control, "").await, current.0);
    assert_eq!(period["state"], "covered", "{period}");
    let (_, read) = call(&fixture.app, &detail, Some(&fixture.operator), None).await;
    assert_eq!(read["request"]["period"]["covered"], true, "{read}");
}

mod request_cover;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn evidence_forms_are_atomic_scoped_and_only_applicable_answers_cover_controls() {
    let f = fixture().await;
    let other = fixture().await;
    let a = f.control("first", "event_driven", None, None, None).await;
    let b = f
        .control("second", "periodic_manual", Some("monthly"), None, None)
        .await;
    let foreign = other
        .control("foreign", "event_driven", None, None, None)
        .await;
    let root = tempfile::tempdir().unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let app = crate::app(
        AppState {
            pool: f.pool.clone(),
            evidence_store: Some(
                crate::evidence_store::EvidenceStore::open(root.path().to_path_buf()).unwrap(),
            ),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let submit = |body| call(&app, "/api/evidence-forms", Some(&f.operator), Some(body));
    let mut input = json!({
        "workspaceId":f.workspace, "memberId":"operator", "requestId":"minutes",
        "evidence":{"evidenceOn":f.today,
            "controls":[{"id":a.to_string(),"revision":1},{"id":foreign.to_string(),"revision":1}],
            "answers":{"kind":"not_applicable","form":"board_minutes","reason":"No meeting"}}
    });
    let refused = submit(input.clone()).await;
    assert_eq!(refused.0, StatusCode::NOT_FOUND);
    input["evidence"]["controls"][1]["id"] = json!(i64::MAX.to_string());
    assert_eq!(refused, submit(input.clone()).await);
    input["evidence"]["controls"][1] = json!({"id":b.to_string(),"revision":2});
    assert_eq!(submit(input.clone()).await.0, StatusCode::CONFLICT);
    let documents: i64 =
        sqlx::query_scalar("SELECT count(*) FROM evidence_documents WHERE workspace_id=$1")
            .bind(&f.workspace)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(documents, 0);
    assert_eq!(
        std::fs::read_dir(root.path().join("objects"))
            .map(|entries| entries.count())
            .unwrap_or(0),
        0
    );

    input["evidence"]["controls"][1]["revision"] = json!(1);
    let (status, receipt) = submit(input.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{receipt}");
    input["evidence"]["controls"]
        .as_array_mut()
        .unwrap()
        .reverse();
    assert_eq!(submit(input.clone()).await, (StatusCode::OK, receipt));
    let pins: i64 =
        sqlx::query_scalar("SELECT count(*) FROM control_document_pins WHERE workspace_id=$1")
            .bind(&f.workspace)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(pins, 2);
    let uploads: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id=$1 AND kind='document_uploaded'",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(uploads, 1);
    let month = f.period("monthly", f.today).await.0;
    let period = period_starting(&f.periods(b, "").await, month);
    assert_ne!(period["state"], "covered", "{period}");
    assert_eq!(
        job::run_for(&f.pool, None, Some(&f.workspace))
            .await
            .unwrap(),
        1
    );
    assert_eq!(f.request_rows(b).await, 1);
    let mut changed = input.clone();
    changed["evidence"]["controls"]
        .as_array_mut()
        .unwrap()
        .pop();
    assert_eq!(submit(changed).await.0, StatusCode::CONFLICT);
    for id in [a, b] {
        let row = f.row(id).await;
        assert_eq!(row["evidenceStatus"], "none", "{row}");
        assert_eq!(row["freshness"]["state"], "never_provided", "{row}");
    }
    // A regular upload, even with identical content and metadata, has no form pins.
    let digest: String = sqlx::query_scalar(
        "SELECT content_digest FROM evidence_document_versions WHERE workspace_id=$1",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let bytes = crate::evidence_store::EvidenceStore::open(root.path().to_path_buf())
        .unwrap()
        .read(&digest)
        .await
        .unwrap();
    // People and auditors read this file, so it is text and not the request.
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(
        text.ends_with("\nWhy this form is not applicable\n  No meeting\n"),
        "{text}"
    );
    // The ID keeps a retry for another control of the same title from matching this file.
    for (title, id) in [("first", a), ("second", b)] {
        let line = format!("Control: {title} (ID {id}), revision 1\n");
        assert!(text.contains(&line), "{text}");
    }
    let path = format!(
        "/api/documents?workspaceId={}&memberId=operator&requestId=ordinary&title=Board%20meeting%20minutes%20(not%20applicable)%20%C2%B7%20{}&classification=restricted&ownerMemberId=operator&fileName=board_minutes.txt&sha256=sha256:{digest}",
        f.workspace,
        f.today.format("%d %b %Y").to_string().replace(' ', "%20")
    );
    let upload = app
        .clone()
        .oneshot(
            Request::post(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, &f.operator)
                .header(header::CONTENT_TYPE, "text/plain")
                .body(Body::from(bytes))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upload.status(), StatusCode::CREATED);
    let mut ordinary = input.clone();
    ordinary["requestId"] = json!("ordinary");
    assert_eq!(
        submit(ordinary).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );

    input["evidence"]["answers"] = json!({"kind":"board_minutes","attendees":"Board",
        "agenda":"Budget","decisions":"Approved","actions":"Publish"});
    assert_eq!(submit(input.clone()).await.0, StatusCode::CONFLICT);
    input["requestId"] = json!("completed");
    assert_eq!(submit(input).await.0, StatusCode::CREATED);
    for id in [a, b] {
        assert_eq!(f.row(id).await["freshness"]["state"], "current");
    }
}
