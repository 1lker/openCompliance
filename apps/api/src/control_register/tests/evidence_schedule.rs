use std::time::Duration;

use chrono::{Days, Months};

use super::*;
use crate::control_register::{PAGE_SIZE, evidence_schedule::job};

const READINESS: &str = "/api/workspace/readiness/control-evidence";
/// How long a job run is given to finish while another transaction holds the control it works on.
const JOB_BLOCKED_FOR: Duration = Duration::from_millis(1500);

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

    /// The fixture operator accepts the first submission to an evidence request.
    async fn accept(&self, control: i64, request: &str) {
        let (status, body) = call(
            &self.app,
            &format!("{CONTROLS}/{control}/evidence-requests/{request}/review"),
            Some(&self.operator),
            Some(json!({"workspaceId":self.workspace,"memberId":"operator",
                "requestId":format!("accept-{request}"),"attempt":1,
                "review":{"kind":"accepted","reason":"Covers the period."}})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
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

    /// Dates the control's creation, and so its original schedule, `on` (UTC noon).
    async fn created_on(&self, control: i64, on: NaiveDate) {
        sqlx::query(
            "UPDATE program_controls SET created_at=($3::date+time '12:00') AT TIME ZONE 'UTC'
             WHERE workspace_id=$1 AND id=$2",
        )
        .bind(&self.workspace)
        .bind(control)
        .bind(on)
        .execute(&self.pool)
        .await
        .unwrap();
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

    /// The control's schedule periods that start by `through`, oldest first, as first and last day.
    async fn schedule(&self, control: i64, through: NaiveDate) -> Vec<(NaiveDate, NaiveDate)> {
        sqlx::query_as(
            "SELECT lower(period),upper(period)-1
             FROM control_evidence_schedule_periods($1,$2,$3) period",
        )
        .bind(&self.workspace)
        .bind(control)
        .bind(through)
        .fetch_all(&self.pool)
        .await
        .unwrap()
    }

    /// Records manual evidence on `revision` dated `on`, covering `covers` when given.
    async fn record_on(
        &self,
        control: i64,
        revision: i32,
        on: NaiveDate,
        covers: Option<(NaiveDate, NaiveDate)>,
    ) {
        sqlx::query(
            "INSERT INTO control_manual_evidence
                (workspace_id,control_id,control_revision,title,document_reference,document_digest,
                 evidence_on,covers_from,covers_to,submitted_by_member_id,request_id)
             VALUES ($1,$2,$3,'Access review','access-review','sha256:' || repeat('c',64),
                     $4,$5,$6,'operator',gen_random_uuid()::text)",
        )
        .bind(&self.workspace)
        .bind(control)
        .bind(revision)
        .bind(on)
        .bind(covers.map(|period| period.0))
        .bind(covers.map(|period| period.1))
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

    /// Moves the time `revision` was recorded to `time` (UTC) on `day`.
    async fn revised_at(&self, control: i64, revision: i32, day: NaiveDate, time: &str) {
        sqlx::query(
            "UPDATE program_control_revisions SET revised_at=($4::date+$5::time) AT TIME ZONE 'UTC'
             WHERE workspace_id=$1 AND control_id=$2 AND revision=$3",
        )
        .bind(&self.workspace)
        .bind(control)
        .bind(revision)
        .bind(day)
        .bind(time)
        .execute(&self.pool)
        .await
        .unwrap();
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

fn day(year: i32, month: u32, day: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(year, month, day).unwrap()
}

/// Each period starts the day after the previous one ends: no day is in no period or in two.
fn assert_contiguous(periods: &[(NaiveDate, NaiveDate)]) {
    for pair in periods.windows(2) {
        assert_eq!(
            pair[0].1.checked_add_days(Days::new(1)),
            Some(pair[1].0),
            "{periods:?}"
        );
    }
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

/// The first and last day of each period of a period list response, oldest first.
fn listed_periods(page: &Value) -> Vec<(NaiveDate, NaiveDate)> {
    let mut periods: Vec<(NaiveDate, NaiveDate)> = page["periods"]
        .as_array()
        .unwrap()
        .iter()
        .map(|period| {
            (
                period["start"].as_str().unwrap().parse().unwrap(),
                period["end"].as_str().unwrap().parse().unwrap(),
            )
        })
        .collect();
    periods.reverse();
    periods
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
            "title":"design","objective":"Review who can reach production","scope":"Payments platform v2",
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
async fn a_policy_control_counts_valid_evidence_on_its_current_revision_and_is_never_asked() {
    let fixture = fixture().await;
    let policy = fixture.control("policy", "policy", None, None, None).await;
    assert_eq!(
        fixture.row(policy).await["freshness"]["state"],
        "never_provided"
    );
    fixture
        .evidence(policy, NaiveDate::from_ymd_opt(2021, 3, 1).unwrap(), None)
        .await;
    assert_eq!(fixture.row(policy).await["freshness"]["state"], "current");
    assert_eq!(
        job::run_for(&fixture.pool, None, Some(&fixture.workspace))
            .await
            .unwrap(),
        0
    );
    let periods = fixture.periods(policy, "").await;
    assert_eq!(periods["evidenceCadence"], "policy");
    assert_eq!(periods["periods"], json!([]));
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
async fn a_pinned_check_that_was_not_applicable_is_counted_but_never_evidences_or_fails_a_control()
{
    let fixture = fixture().await;
    let alone = fixture
        .control(
            "not-applicable-alone",
            "periodic_manual",
            Some("monthly"),
            None,
            None,
        )
        .await;
    let beside = fixture
        .control(
            "not-applicable-beside",
            "periodic_manual",
            Some("monthly"),
            None,
            None,
        )
        .await;
    for (control, result, letter) in [
        (alone, "not_applicable", "e"),
        (beside, "not_applicable", "f"),
        (beside, "passed", "g"),
    ] {
        let check_id = format!("northwind-{}", letter.repeat(72));
        sqlx::query(
            "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
             VALUES ($1,$2,'Backup restore tested','Synthetic','orders-db',statement_timestamp(),$3::check_status,'Fixture')",
        )
        .bind(&fixture.workspace)
        .bind(&check_id)
        .bind(result)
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
        assert_eq!(attached["link"]["result"], result);
    }

    // The only pinned check was not applicable: the control has no evidence, and the pin is counted.
    let row = fixture.row(alone).await;
    assert_eq!(row["hasCurrentCheckEvidence"], false, "{row}");
    assert_eq!(row["evidenceStatus"], "none");
    assert_eq!(row["freshness"]["state"], "never_provided");
    assert_eq!(row["evidenced"], false);
    assert_eq!(
        row["currentCheckOutcomes"],
        json!({"passed":0,"failed":0,"insufficientEvidence":0,"notApplicable":1,"notReported":0})
    );
    // Beside a passed check it holds nothing back.
    let row = fixture.row(beside).await;
    assert_eq!(row["hasCurrentCheckEvidence"], true, "{row}");
    assert_eq!(row["evidenceStatus"], "current");
    assert_eq!(row["freshness"]["state"], "current");
    assert_eq!(row["evidenced"], true);
    assert_eq!(
        row["currentCheckOutcomes"],
        json!({"passed":1,"failed":0,"insufficientEvidence":0,"notApplicable":1,"notReported":0})
    );
    let counts = fixture.readiness().await["counts"].clone();
    assert_eq!(
        (&counts["currentEvidence"], &counts["noEvidence"]),
        (&json!(1), &json!(1)),
        "{counts}"
    );
    assert_eq!(
        counts["currentCheckOutcomes"],
        json!({"passed":1,"failed":0,"insufficientEvidence":0,"notApplicable":2,"notReported":0})
    );
    assert_eq!(
        counts["freshness"],
        json!({"current":1,"dueSoon":0,"stale":0,"neverProvided":1,"evidenced":1,"checkNotPassing":0})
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
    // Never due on the day it is made: without a grace window, the next day.
    assert_eq!(
        request["dueOn"],
        fixture.today.succ_opt().unwrap().to_string()
    );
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
        StatusCode::FORBIDDEN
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
    assert_eq!(now["assigneeActive"], true);
    let before = &periods["periods"][1]["request"];
    assert_eq!(before["assignee"]["id"], "deputy");
    assert_eq!(before["assigneeActive"], false);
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

    let states = |periods: &Value| -> Vec<String> {
        periods["periods"]
            .as_array()
            .unwrap()
            .iter()
            .map(|period| period["state"].as_str().unwrap().to_owned())
            .collect()
    };
    // Waiting for review, the submission covers nothing yet.
    let periods = fixture.periods(control, &format!("?from={two_back}")).await;
    assert_eq!(states(&periods), ["open", "gap", "gap"]);
    assert_eq!(periods["periods"][1]["request"]["submitted"], true);

    fixture.accept(control, &request).await;
    let periods = fixture.periods(control, &format!("?from={two_back}")).await;
    assert_eq!(states(&periods), ["open", "covered", "gap"]);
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
        "never_provided"
    );
    fixture.accept(requested, &request).await;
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

/// Every control of the register under `filters`, newest first, following the page cursor, as
/// its ID and the evidence state its row shows; each page but the last is full.
async fn evidence_states(app: &Router, cookie: &str, filters: &str) -> Vec<(i64, String)> {
    let mut rows = Vec::new();
    let mut before = String::new();
    loop {
        let path = format!("{CONTROLS}?{filters}{before}");
        let (status, page) = call(app, &path, Some(cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {page}");
        let controls = page["controls"].as_array().unwrap();
        rows.extend(controls.iter().map(|control| {
            (
                control["id"].as_str().unwrap().parse().unwrap(),
                control["freshness"]["state"].as_str().unwrap().to_owned(),
            )
        }));
        assert_eq!(page["hasMore"], page["nextBefore"].is_string(), "{path}");
        match page["nextBefore"].as_str() {
            Some(next) => {
                assert_eq!(controls.len(), PAGE_SIZE, "{path}");
                before = format!("&before={next}");
            }
            None => return rows,
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_register_filters_by_the_evidence_state_its_rows_show_across_pages() {
    let fixture = fixture().await;
    let current = fixture
        .control("current", "periodic_manual", Some("monthly"), None, None)
        .await;
    fixture.evidence(current, fixture.today, None).await;
    let stale = fixture
        .control("stale", "periodic_manual", Some("monthly"), None, None)
        .await;
    fixture
        .evidence(stale, previous(fixture.today, 2), None)
        .await;
    // Last month is covered and this month's grace window, set by revision 2, is open.
    let due_soon = fixture
        .control("due-soon", "periodic_manual", Some("monthly"), None, None)
        .await;
    fixture
        .revise_on(due_soon, 2, Some("monthly"), fixture.today)
        .await;
    fixture.open_grace(due_soon, 2).await;
    let this_month = fixture.period("monthly", fixture.today).await;
    fixture
        .record_on(due_soon, 2, previous(this_month.0, 1), None)
        .await;
    // Its evidence is on revision 1, so the current revision has none.
    let revised = fixture
        .control("revised", "one_time_design", None, None, None)
        .await;
    fixture.evidence(revised, fixture.today, None).await;
    fixture.revise_on(revised, 2, None, fixture.today).await;
    // More than a page of newer controls stands before every one of them.
    sqlx::query(
        "INSERT INTO program_controls
             (workspace_id,title,objective,scope,owner_member_id,applicability,next_review_on,
              created_by_member_id,request_id)
         SELECT $1, 'Newer ' || n, 'Objective', 'Scope',
                CASE WHEN n % 2 = 0 THEN 'deputy' ELSE 'owner' END,
                'applicable', '2028-01-01', 'operator', 'newer-' || n
         FROM generate_series(1, $2) n",
    )
    .bind(&fixture.workspace)
    .bind(i32::try_from(PAGE_SIZE).unwrap() + 5)
    .execute(&fixture.pool)
    .await
    .unwrap();

    let shown = evidence_states(&fixture.app, &fixture.operator, "").await;
    assert_eq!(shown.len(), PAGE_SIZE + 9);
    let state_of = |id: i64| {
        let position = shown.iter().position(|row| row.0 == id).unwrap();
        assert!(position >= PAGE_SIZE, "{id} is past the first page");
        shown[position].1.as_str()
    };
    assert_eq!(state_of(current), "current");
    assert_eq!(state_of(stale), "stale");
    assert_eq!(state_of(due_soon), "due_soon");
    assert_eq!(state_of(revised), "never_provided");

    // Each filter finds exactly the controls whose rows show that state, in the same order.
    for state in ["current", "due_soon", "stale", "never_provided"] {
        let expected: Vec<_> = shown.iter().filter(|row| row.1 == state).cloned().collect();
        let filter = format!("freshness={state}");
        let found = evidence_states(&fixture.app, &fixture.operator, &filter).await;
        assert_eq!(found, expected, "{state}");
        let foreign = evidence_states(&fixture.app, &fixture.foreign, &filter).await;
        assert!(foreign.is_empty(), "{state}: {foreign:?}");
    }

    // Numbered pages are cut after the filter too, and it narrows along with the others.
    let path = format!("{CONTROLS}?freshness=never_provided&sort=title_asc&page=2");
    let (status, page) = call(&fixture.app, &path, Some(&fixture.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["controls"].as_array().unwrap().len(), 6);
    assert_eq!(page["hasMore"], false);
    let deputy = "freshness=never_provided&owner=deputy";
    let deputys = evidence_states(&fixture.app, &fixture.operator, deputy).await;
    assert_eq!(deputys.len(), (PAGE_SIZE + 5) / 2);
    let none = "freshness=stale&owner=deputy";
    let none = evidence_states(&fixture.app, &fixture.operator, none).await;
    assert!(none.is_empty(), "{none:?}");

    for refused in ["not_required", "Stale", ""] {
        let path = format!("{CONTROLS}?freshness={refused}");
        assert_eq!(
            call(&fixture.app, &path, Some(&fixture.operator), None).await,
            (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"})),
            "{refused}"
        );
    }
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
    // The yearly interval takes over the day after the month ends and runs to the end of that
    // year, whatever month this runs in.
    let next = current.1.checked_add_days(Days::new(1)).unwrap();
    let next_year = fixture.period("yearly", next).await;
    assert_eq!(
        fixture.schedule(control, next_year.1).await,
        [current, (next, next_year.1)]
    );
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
    assert_eq!(
        request["dueOn"],
        fixture.today.succ_opt().unwrap().to_string()
    );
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_interval_change_mid_period_leaves_no_day_outside_a_period_and_none_in_two() {
    let fixture = fixture().await;
    let through = day(2026, 12, 31);
    // Monthly to yearly on the 10th of every month of 2025: the month under way keeps its end
    // date and the yearly interval runs from the next day to the end of 2025.
    for month in 1..=12 {
        let control = fixture
            .control(
                &format!("monthly-to-yearly-{month}"),
                "periodic_manual",
                Some("monthly"),
                None,
                None,
            )
            .await;
        fixture.created_on(control, day(2024, 11, 20)).await;
        fixture
            .revise_on(control, 2, Some("yearly"), day(2025, month, 10))
            .await;
        let periods = fixture.schedule(control, through).await;
        assert_contiguous(&periods);
        let mut expected = vec![
            (day(2024, 11, 1), day(2024, 11, 30)),
            (day(2024, 12, 1), day(2024, 12, 31)),
        ];
        for earlier in 1..=month {
            expected.push(fixture.period("monthly", day(2025, earlier, 1)).await);
        }
        if month < 12 {
            expected.push((day(2025, month + 1, 1), day(2025, 12, 31)));
        }
        expected.push((day(2026, 1, 1), day(2026, 12, 31)));
        assert_eq!(periods, expected, "change in month {month}");
    }

    // Monthly to quarterly on 10 February: March runs alone to the quarter's end.
    let quarterly = fixture
        .control(
            "monthly-to-quarterly",
            "periodic_manual",
            Some("monthly"),
            None,
            None,
        )
        .await;
    fixture.created_on(quarterly, day(2026, 1, 15)).await;
    fixture
        .revise_on(quarterly, 2, Some("quarterly"), day(2026, 2, 10))
        .await;
    assert_eq!(
        fixture.schedule(quarterly, day(2026, 6, 30)).await,
        [
            (day(2026, 1, 1), day(2026, 1, 31)),
            (day(2026, 2, 1), day(2026, 2, 28)),
            (day(2026, 3, 1), day(2026, 3, 31)),
            (day(2026, 4, 1), day(2026, 6, 30)),
        ]
    );

    // Two changes within one month, then a schedule switched off and on again later.
    let busy = fixture
        .control(
            "changes-in-one-month",
            "periodic_manual",
            Some("monthly"),
            None,
            None,
        )
        .await;
    fixture.created_on(busy, day(2026, 1, 15)).await;
    fixture
        .revise_on(busy, 2, Some("yearly"), day(2026, 3, 10))
        .await;
    fixture
        .revise_on(busy, 3, Some("half_yearly"), day(2026, 3, 20))
        .await;
    fixture.revise_on(busy, 4, None, day(2026, 8, 5)).await;
    fixture
        .revise_on(busy, 5, Some("monthly"), day(2026, 10, 20))
        .await;
    // The half year under way when the schedule was switched off keeps its end date, so the
    // monthly schedule switched on within it starts the day after.
    assert_eq!(
        fixture.schedule(busy, day(2027, 1, 31)).await,
        [
            (day(2026, 1, 1), day(2026, 1, 31)),
            (day(2026, 2, 1), day(2026, 2, 28)),
            (day(2026, 3, 1), day(2026, 3, 31)),
            (day(2026, 4, 1), day(2026, 6, 30)),
            (day(2026, 7, 1), day(2026, 12, 31)),
            (day(2027, 1, 1), day(2027, 1, 31)),
        ]
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn periods_do_not_depend_on_the_end_date_and_every_listed_gap_can_be_requested() {
    let fixture = fixture().await;
    let control = fixture
        .control(
            "fixed-history",
            "periodic_manual",
            Some("monthly"),
            None,
            None,
        )
        .await;
    fixture.created_on(control, day(2025, 7, 3)).await;
    fixture
        .revise_on(control, 2, Some("yearly"), day(2025, 10, 3))
        .await;
    fixture.link(control, 2).await;

    let full = listed_periods(&fixture.periods(control, "").await);
    assert_eq!(
        full[..5],
        [
            (day(2025, 7, 1), day(2025, 7, 31)),
            (day(2025, 8, 1), day(2025, 8, 31)),
            (day(2025, 9, 1), day(2025, 9, 30)),
            (day(2025, 10, 1), day(2025, 10, 31)),
            (day(2025, 11, 1), day(2025, 12, 31)),
        ]
    );
    assert_contiguous(&full);
    let current = *full.last().unwrap();
    assert!(
        current.0 <= fixture.today && fixture.today <= current.1,
        "{full:?}"
    );
    // An earlier end date returns the start of the same list, never a period of its own: none
    // starts before the control existed.
    for to in [
        day(2025, 6, 30),
        day(2025, 9, 15),
        day(2025, 12, 31),
        day(2026, 6, 30),
    ] {
        let shown = listed_periods(&fixture.periods(control, &format!("?to={to}")).await);
        let prefix: Vec<_> = full
            .iter()
            .copied()
            .filter(|period| period.0 <= to)
            .collect();
        assert_eq!(shown, prefix, "to={to}");
    }
    assert!(listed_periods(&fixture.periods(control, "?to=2025-06-30").await).is_empty());

    let ask = |start: NaiveDate| {
        json!({"workspaceId":fixture.workspace,"memberId":"operator","requestId":format!("ask-{start}"),
            "expectedRevision":2,"periodStart":start})
    };
    let path = format!("{CONTROLS}/{control}/evidence-periods");
    assert_eq!(
        call(
            &fixture.app,
            &path,
            Some(&fixture.operator),
            Some(ask(day(2025, 1, 1)))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    // Every gap the list shows can be asked for, the shortened yearly period included.
    for (start, _) in &full[..full.len() - 1] {
        let (status, body) = call(
            &fixture.app,
            &path,
            Some(&fixture.operator),
            Some(ask(*start)),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{start}: {body}");
    }
    // The scheduler asks for the period containing today, and evidence dated today makes the
    // control current.
    assert_eq!(
        job::run_for(&fixture.pool, None, Some(&fixture.workspace))
            .await
            .unwrap(),
        1
    );
    let listed = fixture.periods(control, "").await;
    assert!(
        listed["periods"]
            .as_array()
            .unwrap()
            .iter()
            .all(|period| period["request"].is_object()),
        "{listed}"
    );
    let (status, body) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control}/manual-evidence"),
        Some(&fixture.operator),
        Some(
            json!({"workspaceId":fixture.workspace,"memberId":"operator","requestId":"today",
            "expectedRevision":2,"title":"Access review","documentReference":"access-review-today",
            "documentDigest":format!("sha256:{}","e".repeat(64)),"evidenceOn":fixture.today}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(fixture.row(control).await["freshness"]["state"], "current");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_existing_record_answers_a_period_request_only_when_dated_inside_its_period() {
    let fixture = fixture().await;
    let control = fixture
        .control(
            "existing-record",
            "periodic_manual",
            Some("monthly"),
            None,
            None,
        )
        .await;
    let owner = sign_in(
        &fixture.pool,
        &fixture.app,
        &fixture.workspace,
        "owner",
        Role::Operator,
    )
    .await;
    let record = |request_id: &str, evidence_on: NaiveDate| {
        json!({"workspaceId":fixture.workspace,"memberId":"owner","requestId":request_id,"expectedRevision":1,
            "title":"Access review","documentReference":format!("access-review-{request_id}"),
            "documentDigest":format!("sha256:{}","f".repeat(64)),"evidenceOn":evidence_on})
    };
    // The month is asked for before any evidence counts for it.
    job::run_for(&fixture.pool, None, Some(&fixture.workspace))
        .await
        .unwrap();
    let recorded = |request_id: &'static str, evidence_on: NaiveDate| {
        let body = record(request_id, evidence_on);
        let app = &fixture.app;
        let owner = &owner;
        let path = format!("{CONTROLS}/{control}/manual-evidence");
        async move {
            let (status, body) = call(app, &path, Some(owner), Some(body)).await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            body["evidence"]["id"].as_str().unwrap().to_owned()
        }
    };
    let old = recorded("old", day(2020, 1, 15)).await;
    let request: String = sqlx::query_scalar(
        "SELECT evidence_request_id::text FROM control_evidence_request_periods
         WHERE workspace_id=$1 AND control_id=$2",
    )
    .bind(&fixture.workspace)
    .bind(control)
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    let path = format!("{CONTROLS}/{control}/evidence-requests/{request}/submit");
    let submit = |request_id: &str, evidence: &str| {
        json!({"workspaceId":fixture.workspace,"memberId":"owner","requestId":request_id,
            "submission":{"kind":"existing","manualEvidenceId":evidence}})
    };
    let open_requests = || async {
        let (status, work) = call(&fixture.app, "/api/my-work", Some(&owner), None).await;
        assert_eq!(status, StatusCode::OK, "{work}");
        [
            "overdue", "dueToday", "dueSoon", "upcoming", "waiting", "noDate",
        ]
        .into_iter()
        .flat_map(|group| work["groups"][group]["items"].as_array().unwrap().clone())
        .filter(|item| item["kind"] == "evidence_request")
        .count()
    };
    assert_eq!(open_requests().await, 1);

    // A record of an activity from 2020 does not answer this month's request.
    assert_eq!(
        call(&fixture.app, &path, Some(&owner), Some(submit("old", &old))).await,
        (
            StatusCode::BAD_REQUEST,
            json!({"error":"evidence_date_outside_period"})
        )
    );
    assert_eq!(open_requests().await, 1);
    let periods = fixture.periods(control, "").await;
    assert_eq!(
        periods["periods"][0]["request"]["submitted"], false,
        "{periods}"
    );

    // A record dated inside the period does: it covers the period, so the request no longer waits
    // for a submission and leaves the assignee's work.
    let current = recorded("current", fixture.today).await;
    assert_eq!(open_requests().await, 0);
    let periods = fixture.periods(control, "").await;
    assert_eq!(periods["periods"][0]["state"], "covered", "{periods}");
    assert_eq!(periods["periods"][0]["request"]["submitted"], false);
    assert_eq!(periods["periods"][0]["request"]["overdue"], false);
    assert_eq!(
        call(
            &fixture.app,
            &path,
            Some(&owner),
            Some(submit("current", &current))
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error":"evidence_request_covered"})
        )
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
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_revised_control_gets_one_answer_per_period_from_the_list_readiness_and_the_job() {
    let fixture = fixture().await;
    let current = fixture.period("monthly", fixture.today).await;
    let before = fixture.period("monthly", previous(current.0, 1)).await;
    let control = fixture
        .control(
            "revised-monthly",
            "periodic_manual",
            Some("monthly"),
            None,
            None,
        )
        .await;
    // Revision 1 has a record for last month and one dated today.
    fixture.evidence(control, before.1, Some(before)).await;
    fixture.evidence(control, fixture.today, None).await;
    // Revision 2 takes effect today, so last month ended under revision 1. Its only record is
    // dated before last month, and its grace window is still open today.
    fixture
        .revise_on(control, 2, Some("monthly"), fixture.today)
        .await;
    fixture.link(control, 2).await;
    fixture.open_grace(control, 2).await;
    fixture
        .record_on(control, 2, previous(before.0, 1), None)
        .await;

    // The list judges this month by revision 2 and last month by revision 1, and shows the
    // record revision 2 does not count with the revision it was recorded on.
    let page = fixture.periods(control, "").await;
    assert_eq!(page["revision"], 2, "{page}");
    let (this_month, last_month) = (
        period_starting(&page, current.0),
        period_starting(&page, before.0),
    );
    assert_eq!(this_month["state"], "open", "{this_month}");
    assert_eq!(this_month["revision"], 2);
    assert_eq!(this_month["evidenceCount"], 0);
    assert_eq!(
        this_month["otherRevisionEvidence"],
        json!([{"revision": 1, "evidenceCount": 1, "counted": false}])
    );
    assert_eq!(last_month["state"], "covered", "{last_month}");
    assert_eq!(last_month["revision"], 1);
    assert_eq!(last_month["evidenceCount"], 1);
    assert_eq!(last_month["otherRevisionEvidence"], json!([]));

    // Readiness reads the same two answers: this month is not covered, last month is, and the
    // grace window is open, so the control is due soon.
    let row = fixture.row(control).await;
    assert_eq!(row["freshness"]["state"], "due_soon", "{row}");

    // The job asks for this month and not for last month.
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
    let page = fixture.periods(control, "").await;
    assert_eq!(page["periods"][0]["start"], current.0.to_string());
    assert_eq!(page["periods"][0]["state"], "open");
    assert!(page["periods"][0]["request"].is_object(), "{page}");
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_control_revised_today_is_due_soon_from_last_month_before_its_new_revision_has_a_record()
{
    let fixture = fixture().await;
    let current = fixture.period("monthly", fixture.today).await;
    let before = fixture.period("monthly", previous(current.0, 1)).await;
    let control = fixture
        .control(
            "revised-without-a-record",
            "periodic_manual",
            Some("monthly"),
            None,
            None,
        )
        .await;
    // Last month is covered on revision 1. Revision 2 takes effect today with no record yet, and
    // its grace window is open.
    fixture.evidence(control, before.1, Some(before)).await;
    fixture
        .revise_on(control, 2, Some("monthly"), fixture.today)
        .await;
    fixture.link(control, 2).await;
    let due_on = fixture.open_grace(control, 2).await;

    let page = fixture.periods(control, "").await;
    let (this_month, last_month) = (
        period_starting(&page, current.0),
        period_starting(&page, before.0),
    );
    assert_eq!(this_month["state"], "open", "{page}");
    assert_eq!(last_month["state"], "covered", "{page}");
    let row = fixture.row(control).await;
    assert_eq!(
        row["freshness"],
        json!({"state": "due_soon", "date": due_on}),
        "{row}"
    );
    assert_eq!(row["evidenceStatus"], "current");
    let (status, attention) = call(
        &fixture.app,
        "/api/workspace/readiness/needs-attention",
        Some(&fixture.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{attention}");
    assert_eq!(
        attention["groups"]["scopeEvidenceGaps"]["total"], 0,
        "{attention}"
    );

    // A revision-2 record that covers neither period changes none of these answers.
    fixture
        .record_on(control, 2, previous(before.0, 2), None)
        .await;
    assert_eq!(fixture.row(control).await["freshness"], row["freshness"]);
    let page = fixture.periods(control, "").await;
    assert_eq!(period_starting(&page, current.0), this_month);
    assert_eq!(period_starting(&page, before.0), last_month);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_period_judged_by_a_revision_without_recurring_evidence_is_not_required() {
    let fixture = fixture().await;
    let current = fixture.period("monthly", fixture.today).await;
    let before = fixture.period("monthly", previous(current.0, 1)).await;
    let control = fixture
        .control(
            "monthly-one-time-monthly",
            "periodic_manual",
            Some("monthly"),
            None,
            None,
        )
        .await;
    // Last month has a record on revision 1. On its tenth day the control became a one-time
    // design (revision 2), and today it asks for monthly evidence again (revision 3).
    fixture
        .evidence(control, before.0 + Days::new(5), Some(before))
        .await;
    fixture
        .revise_on(control, 2, None, before.0 + Days::new(9))
        .await;
    fixture
        .revise_on(control, 3, Some("monthly"), fixture.today)
        .await;
    fixture.link(control, 3).await;
    fixture.open_grace(control, 3).await;

    // Last month ended under revision 2, which asked for no recurring evidence. Its record stays
    // listed with the revision it was recorded on.
    let page = fixture.periods(control, "").await;
    let last_month = period_starting(&page, before.0);
    assert_eq!(last_month["state"], "not_required", "{last_month}");
    assert_eq!(last_month["revision"], 2);
    assert_eq!(last_month["evidenceCount"], 0);
    assert_eq!(
        last_month["otherRevisionEvidence"],
        json!([{"revision": 1, "evidenceCount": 1, "counted": false}])
    );
    let this_month = period_starting(&page, current.0);
    assert_eq!(this_month["state"], "open", "{this_month}");
    assert_eq!(this_month["revision"], 3);

    // The job never asks for it.
    assert_eq!(
        job::run_for(&fixture.pool, Some(before.0), Some(&fixture.workspace))
            .await
            .unwrap(),
        0
    );
    assert_eq!(fixture.request_rows(control).await, 0);

    // A record for it on the current revision is listed too, and still neither covers it nor
    // gives readiness a covered previous period to be due soon from.
    fixture.record_on(control, 3, before.1, Some(before)).await;
    let last_month = period_starting(&fixture.periods(control, "").await, before.0);
    assert_eq!(last_month["state"], "not_required", "{last_month}");
    assert_eq!(last_month["evidenceCount"], 1);
    assert_eq!(
        last_month["otherRevisionEvidence"],
        json!([
            {"revision": 1, "evidenceCount": 1, "counted": false},
            {"revision": 3, "evidenceCount": 1, "counted": true}
        ])
    );
    let row = fixture.row(control).await;
    assert_eq!(row["freshness"]["state"], "stale", "{row}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_operator_cannot_request_a_period_that_required_no_evidence() {
    let fixture = fixture().await;
    let current = fixture.period("monthly", fixture.today).await;
    let before = fixture.period("monthly", previous(current.0, 1)).await;
    let control = fixture
        .control(
            "request-not-required",
            "periodic_manual",
            Some("monthly"),
            None,
            None,
        )
        .await;
    // Last month ended under a one-time design (revision 2); today the control is monthly again.
    fixture
        .revise_on(control, 2, None, before.0 + Days::new(9))
        .await;
    fixture
        .revise_on(control, 3, Some("monthly"), fixture.today)
        .await;
    let path = format!("{CONTROLS}/{control}/evidence-periods");
    let request = |request_id: &str, start: NaiveDate| {
        json!({"workspaceId":fixture.workspace,"memberId":"operator","requestId":request_id,
            "expectedRevision":3,"periodStart":start})
    };

    let (status, body) = call(
        &fixture.app,
        &path,
        Some(&fixture.operator),
        Some(request("last-month", before.0)),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body, json!({"error": "period_not_required"}));
    assert_eq!(fixture.request_rows(control).await, 0);
    assert!(period_starting(&fixture.periods(control, "").await, before.0)["request"].is_null());

    // This month requires evidence under revision 3 and can still be requested.
    let (status, body) = call(
        &fixture.app,
        &path,
        Some(&fixture.operator),
        Some(request("this-month", current.0)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(fixture.request_rows(control).await, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_revision_judges_the_period_whose_last_day_it_was_recorded_on_and_not_the_one_before() {
    let fixture = fixture().await;
    let current = fixture.period("monthly", fixture.today).await;
    let before = fixture.period("monthly", previous(current.0, 1)).await;
    // Each control has a revision-1 record for last month and is revised to monthly again: one at
    // 00:00:00 UTC on the first day of this month, one at 23:59:59 UTC on last month's last day.
    let next_day = fixture
        .control(
            "revised-at-midnight",
            "periodic_manual",
            Some("monthly"),
            None,
            None,
        )
        .await;
    let last_day = fixture
        .control(
            "revised-in-the-last-second",
            "periodic_manual",
            Some("monthly"),
            None,
            None,
        )
        .await;
    for (control, day, time) in [
        (next_day, current.0, "00:00:00"),
        (last_day, before.1, "23:59:59"),
    ] {
        fixture.evidence(control, before.1, Some(before)).await;
        fixture.revise_on(control, 2, Some("monthly"), day).await;
        fixture.revised_at(control, 2, day, time).await;
    }

    // Last month ended under revision 1 for the first control, so its record covers it.
    let judged = period_starting(&fixture.periods(next_day, "").await, before.0);
    assert_eq!(judged["revision"], 1, "{judged}");
    assert_eq!(judged["state"], "covered");
    // Revision 2 was in force on last month's last day for the second, so the record does not count.
    let judged = period_starting(&fixture.periods(last_day, "").await, before.0);
    assert_eq!(judged["revision"], 2, "{judged}");
    assert_eq!(judged["state"], "gap");
    // The job asks for last month for the second control only.
    assert_eq!(
        job::run_for(&fixture.pool, Some(before.0), Some(&fixture.workspace))
            .await
            .unwrap(),
        1
    );
    assert_eq!(fixture.request_rows(next_day).await, 0);
    assert_eq!(fixture.request_rows(last_day).await, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn evidence_recorded_while_the_job_waits_for_the_control_is_seen_and_no_request_is_made() {
    let fixture = fixture().await;
    let control = fixture
        .control(
            "recorded-meanwhile",
            "periodic_manual",
            Some("monthly"),
            None,
            None,
        )
        .await;
    // The record is written but not committed. The job finds the month uncovered, then waits for
    // the control's row that the write holds.
    let mut writing = fixture.pool.begin().await.unwrap();
    fixture
        .insert_evidence(control, fixture.today, None, None)
        .execute(&mut *writing)
        .await
        .unwrap();
    let (pool, workspace) = (fixture.pool.clone(), fixture.workspace.clone());
    let run = tokio::spawn(async move { job::run_for(&pool, None, Some(&workspace)).await });
    tokio::time::sleep(JOB_BLOCKED_FOR).await;
    assert!(
        !run.is_finished(),
        "the job went ahead while evidence was being written"
    );
    writing.commit().await.unwrap();
    // Once the write commits, the job looks again and finds the month covered.
    assert_eq!(run.await.unwrap().unwrap(), 0);
    assert_eq!(fixture.request_rows(control).await, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_expired_record_does_not_cover_a_period() {
    let fixture = fixture().await;
    let (first_day, last_day) = fixture.period("monthly", previous(fixture.today, 1)).await;
    let expired = fixture
        .control(
            "expired-record",
            "periodic_manual",
            Some("monthly"),
            None,
            None,
        )
        .await;
    let valid = fixture
        .control(
            "valid-record",
            "periodic_manual",
            Some("monthly"),
            None,
            None,
        )
        .await;
    // Both records are dated the first day of last month. One stops counting that day, the other
    // after the month's last day.
    fixture
        .evidence_valid_until(expired, first_day, None, Some(first_day))
        .await;
    fixture
        .evidence_valid_until(valid, first_day, None, Some(last_day))
        .await;
    for (control, state) in [(expired, "gap"), (valid, "covered")] {
        let periods = fixture.periods(control, "").await;
        let month = periods["periods"]
            .as_array()
            .unwrap()
            .iter()
            .find(|period| period["start"] == first_day.to_string())
            .unwrap();
        assert_eq!(month["state"], state, "{month}");
    }
    let created = job::run_for(&fixture.pool, Some(first_day), Some(&fixture.workspace))
        .await
        .unwrap();
    assert_eq!(created, 1);
    assert_eq!(fixture.request_rows(expired).await, 1);
    assert_eq!(fixture.request_rows(valid).await, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_pinned_document_updates_control_freshness_and_covers_a_periodic_period() {
    let fixture = fixture().await;
    let event_control = fixture
        .control("pinned-event", "event_driven", None, None, None)
        .await;
    let periodic_control = fixture
        .control(
            "pinned-periodic",
            "periodic_manual",
            Some("monthly"),
            None,
            None,
        )
        .await;
    assert_eq!(
        fixture.row(event_control).await["freshness"]["state"],
        "never_provided"
    );
    assert_eq!(
        fixture.row(periodic_control).await["freshness"]["state"],
        "never_provided"
    );

    let digest = "a".repeat(64);
    let doc_id: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_documents
            (workspace_id,title,classification,owner_member_id,created_by_member_id,request_id)
         VALUES ($1,'Access review register','confidential','operator','operator','doc-pin-freshness')
         RETURNING id",
    )
    .bind(&fixture.workspace)
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO evidence_document_versions
            (workspace_id,document_id,version,content_digest,size_bytes,content_type,file_name,
             uploaded_by_member_id,request_id)
         VALUES ($1,$2,1,$3,128,'text/csv','access-review.csv','operator','doc-ver-pin-freshness')",
    )
    .bind(&fixture.workspace)
    .bind(doc_id)
    .bind(&digest)
    .execute(&fixture.pool)
    .await
    .unwrap();

    for (control, req) in [
        (event_control, "pin-event"),
        (periodic_control, "pin-periodic"),
    ] {
        sqlx::query(
            "INSERT INTO control_document_pins
                (workspace_id,control_id,control_revision,document_id,document_version,
                 content_digest,evidence_on,pinned_by_member_id,request_id)
             VALUES ($1,$2,1,$3,1,$4,$5,'operator',$6)",
        )
        .bind(&fixture.workspace)
        .bind(control)
        .bind(doc_id)
        .bind(&digest)
        .bind(fixture.today)
        .bind(req)
        .execute(&fixture.pool)
        .await
        .unwrap();
    }

    let event_row = fixture.row(event_control).await;
    assert_eq!(event_row["freshness"]["state"], "current", "{event_row}");
    assert_eq!(
        event_row["freshness"]["date"],
        fixture.today.to_string(),
        "{event_row}"
    );
    assert_eq!(event_row["evidenceStatus"], "current");

    let periodic_row = fixture.row(periodic_control).await;
    assert_eq!(
        periodic_row["freshness"]["state"], "current",
        "{periodic_row}"
    );
    let (month_start, _) = fixture.period("monthly", fixture.today).await;
    let periods = fixture.periods(periodic_control, "").await;
    let current_month = periods["periods"]
        .as_array()
        .unwrap()
        .iter()
        .find(|period| period["start"] == month_start.to_string())
        .unwrap();
    assert_eq!(current_month["state"], "covered", "{current_month}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn out_of_period_and_prior_revision_pinned_documents_report_stale_gap_and_earlier_only() {
    let fixture = fixture().await;
    let periodic_control = fixture
        .control(
            "pinned-stale-periodic",
            "periodic_manual",
            Some("monthly"),
            Some(0),
            None,
        )
        .await;
    let revised_control = fixture
        .control("pinned-prior-rev", "event_driven", None, None, None)
        .await;

    let digest = "c".repeat(64);
    let doc_id: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_documents
            (workspace_id,title,classification,owner_member_id,created_by_member_id,request_id)
         VALUES ($1,'Older access review','confidential','operator','operator','doc-pin-stale-prior')
         RETURNING id",
    )
    .bind(&fixture.workspace)
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO evidence_document_versions
            (workspace_id,document_id,version,content_digest,size_bytes,content_type,file_name,
             uploaded_by_member_id,request_id)
         VALUES ($1,$2,1,$3,128,'text/csv','older-review.csv','operator','doc-ver-stale-prior')",
    )
    .bind(&fixture.workspace)
    .bind(doc_id)
    .bind(&digest)
    .execute(&fixture.pool)
    .await
    .unwrap();

    // 1. Periodic monthly control: pin a document dated two months ago (out of current and
    //    previous period). Freshness and scoped readiness must stay stale, never current, and the
    //    ended previous month stays a gap.
    let two_months_ago = fixture.today.checked_sub_months(Months::new(2)).unwrap();
    let prev_month_day = fixture.today.checked_sub_months(Months::new(1)).unwrap();
    let (prev_month_start, _) = fixture.period("monthly", prev_month_day).await;
    let (current_month_start, _) = fixture.period("monthly", fixture.today).await;
    sqlx::query(
        "INSERT INTO control_document_pins
            (workspace_id,control_id,control_revision,document_id,document_version,
             content_digest,evidence_on,pinned_by_member_id,request_id)
         VALUES ($1,$2,1,$3,1,$4,$5,'operator','pin-out-of-period')",
    )
    .bind(&fixture.workspace)
    .bind(periodic_control)
    .bind(doc_id)
    .bind(&digest)
    .bind(two_months_ago)
    .execute(&fixture.pool)
    .await
    .unwrap();

    let stale_row = fixture.row(periodic_control).await;
    assert_eq!(stale_row["freshness"]["state"], "stale", "{stale_row}");
    assert_eq!(stale_row["evidenceStatus"], "stale", "{stale_row}");
    assert_eq!(stale_row["evidenced"], false, "{stale_row}");

    let periods = fixture.periods(periodic_control, "").await;
    let period_list = periods["periods"].as_array().unwrap();
    let current_period = period_list
        .iter()
        .find(|p| p["start"] == current_month_start.to_string())
        .unwrap();
    let previous_period = period_list
        .iter()
        .find(|p| p["start"] == prev_month_start.to_string())
        .unwrap();
    assert_eq!(current_period["state"], "open", "{current_period}");
    assert_eq!(previous_period["state"], "gap", "{previous_period}");

    // 2. Event-driven control: pin a document on revision 1, then revise to revision 2 and keep
    //    the scope entry linked on revision 2. Freshness must be never_provided and scoped
    //    readiness must classify it as earlier_only (not current, not none).
    sqlx::query(
        "INSERT INTO control_document_pins
            (workspace_id,control_id,control_revision,document_id,document_version,
             content_digest,evidence_on,pinned_by_member_id,request_id)
         VALUES ($1,$2,1,$3,1,$4,$5,'operator','pin-prior-rev')",
    )
    .bind(&fixture.workspace)
    .bind(revised_control)
    .bind(doc_id)
    .bind(&digest)
    .bind(fixture.today)
    .execute(&fixture.pool)
    .await
    .unwrap();
    assert_eq!(
        fixture.row(revised_control).await["evidenceStatus"],
        "current"
    );

    fixture
        .revise_on(revised_control, 2, None, fixture.today)
        .await;
    fixture.link(revised_control, 2).await;

    let prior_row = fixture.row(revised_control).await;
    assert_eq!(prior_row["revision"], 2, "{prior_row}");
    assert_eq!(
        prior_row["freshness"]["state"], "never_provided",
        "{prior_row}"
    );
    assert_eq!(prior_row["evidenceStatus"], "earlier_only", "{prior_row}");
    assert_eq!(prior_row["evidenced"], false, "{prior_row}");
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_document_another_member_pins_for_the_period_closes_the_participants_request() {
    let fixture = fixture().await;
    let control = fixture
        .control(
            "covered-by-pin",
            "periodic_manual",
            Some("monthly"),
            None,
            None,
        )
        .await;
    let last = fixture.period("monthly", previous(fixture.today, 1)).await;
    let (status, created) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control}/evidence-periods"),
        Some(&fixture.operator),
        Some(
            json!({"workspaceId":fixture.workspace,"memberId":"operator",
            "requestId":"covered-gap","expectedRevision":1,"periodStart":last.0}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let request = created["request"]["id"].as_str().unwrap().to_owned();
    // The request is with an engagement participant now, and its due date has passed.
    sqlx::query(
        "UPDATE control_evidence_requests SET assignee_member_id='participant',due_on=$3
         WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&fixture.workspace)
    .bind(request.parse::<i64>().unwrap())
    .bind(previous(fixture.today, 1))
    .execute(&fixture.pool)
    .await
    .unwrap();
    let detail = format!("{CONTROLS}/{control}/evidence-requests/{request}");

    let period = period_starting(&fixture.periods(control, "").await, last.0);
    assert_eq!(period["state"], "gap", "{period}");
    assert_eq!(period["request"]["assignee"]["id"], "participant");
    // An active participant may answer the request, so the period names them as they are.
    assert_eq!(period["request"]["assigneeActive"], true, "{period}");
    assert_eq!(period["request"]["overdue"], true);
    let (status, work) = call(
        &fixture.app,
        "/api/my-work",
        Some(&fixture.participant),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{work}");
    assert_eq!(requests_in_work(&work), vec![request.clone()]);

    let digest = "d".repeat(64);
    let document: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_documents
            (workspace_id,title,classification,owner_member_id,created_by_member_id,request_id)
         VALUES ($1,'Access review','internal','operator','operator','doc-covered-request')
         RETURNING id",
    )
    .bind(&fixture.workspace)
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO evidence_document_versions
            (workspace_id,document_id,version,content_digest,size_bytes,content_type,file_name,
             uploaded_by_member_id,request_id)
         VALUES ($1,$2,1,$3,128,'application/pdf','access-review.pdf','operator','ver-covered-request')",
    )
    .bind(&fixture.workspace)
    .bind(document)
    .bind(&digest)
    .execute(&fixture.pool)
    .await
    .unwrap();
    // Evidence for an earlier period leaves the request open.
    pin_version(
        &fixture,
        control,
        document,
        "pin-earlier",
        previous(last.0, 1),
    )
    .await;
    let period = period_starting(&fixture.periods(control, "").await, last.0);
    assert_eq!(period["state"], "gap", "{period}");
    assert_eq!(period["request"]["overdue"], true);

    // The operator uploads evidence for the period itself: the request closes for its assignee.
    pin_version(&fixture, control, document, "pin-period", last.1).await;
    let period = period_starting(&fixture.periods(control, "").await, last.0);
    assert_eq!(period["state"], "covered", "{period}");
    assert_eq!(period["request"]["overdue"], false, "{period}");
    assert_eq!(period["request"]["submitted"], false);
    let (_, work) = call(
        &fixture.app,
        "/api/my-work",
        Some(&fixture.participant),
        None,
    )
    .await;
    assert!(requests_in_work(&work).is_empty(), "{work}");
    let (status, read) = call(&fixture.app, &detail, Some(&fixture.participant), None).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["request"]["status"], "open");
    assert_eq!(read["request"]["overdue"], false);
    assert_eq!(read["request"]["period"]["covered"], true, "{read}");
    let (status, register) = call(
        &fixture.app,
        &format!("/api/workspace/evidence-requests?control={control}"),
        Some(&fixture.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{register}");
    let row = &register["requests"][0];
    assert_eq!(row["id"], request.as_str(), "{register}");
    assert_eq!(row["awaitingSubmission"], false, "{row}");
    assert_ne!(row["state"], "overdue", "{row}");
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
