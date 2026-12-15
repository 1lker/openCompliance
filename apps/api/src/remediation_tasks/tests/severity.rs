use chrono::{Days, NaiveDate};

use super::*;

const DUE_DATES: &str = "/api/remediations/due-dates";

fn day(value: &Value) -> NaiveDate {
    value.as_str().unwrap().parse().unwrap()
}

fn after(date: NaiveDate, days: u64) -> String {
    (date + Days::new(days)).to_string()
}

fn with_severity(mut body: Value, severity: &str) -> Value {
    body["severity"] = json!(severity);
    body
}

/// An opening that takes the severity's default due date.
fn default_opening(
    workspace: &str,
    request: &str,
    kind: &str,
    source: &str,
    severity: &str,
) -> Value {
    json!({"workspaceId":workspace,"memberId":"operator","requestId":request,"sourceKind":kind,
           "sourceId":source,"ownerMemberId":"operator","severity":severity})
}

impl Fixture {
    async fn external_finding(&self, request: &str, assessed_days_ago: i32) -> String {
        sqlx::query_scalar(
            "WITH finding AS (
                 INSERT INTO external_findings (workspace_id, created_by_member_id, request_id, title, scope,
                                                tester_member_id, remediation_owner_member_id)
                 VALUES ($1, 'operator', $2, 'Public storage bucket', 'Production', 'tester', 'operator')
                 RETURNING id)
             INSERT INTO external_finding_reports (workspace_id, finding_id, revision_number, recorded_by_member_id,
                                                   request_id, assessed_on, document_reference, document_digest,
                                                   summary, outcome)
             SELECT $1, id, 1, 'tester', $2, (statement_timestamp() AT TIME ZONE 'UTC')::date - $3,
                    'pentest-report.pdf', 'sha256:' || repeat('c', 64), 'Bucket lists objects anonymously.',
                    'finding_confirmed'
             FROM finding RETURNING finding_id",
        )
        .bind(&self.workspace)
        .bind(request)
        .bind(assessed_days_ago)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    async fn noted_disposition(&self, check: &str) {
        sqlx::query(
            "WITH receipt AS (
                 INSERT INTO review_evidence_receipts (workspace_id, check_id, evidence_revision_digest, evidence)
                 VALUES ($1, $2, 'sha256:' || repeat('b', 64), '{}'::jsonb) RETURNING evidence_revision_digest)
             INSERT INTO review_dispositions (workspace_id, check_id, revision_number, disposition, rationale,
                                              reviewer_member_id, evidence_revision_digest)
             SELECT $1, $2, 1, 'exception_noted', 'Recorded.', 'reviewer', evidence_revision_digest FROM receipt",
        )
        .bind(&self.workspace)
        .bind(check)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    async fn today(&self) -> NaiveDate {
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn each_severity_defaults_from_the_discovery_date_of_each_source() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "tester", Role::Tester, None).await;
    let today = f.today().await;
    let ran = Utc::now() - Duration::days(2);
    let failed = f.google_run("C03northwind", ran, &[false], None).await;
    let finding = f.external_finding("finding", 10).await;
    let noted = f
        .google_run(
            "C04contoso",
            Utc::now() - Duration::hours(1),
            &[false],
            None,
        )
        .await;
    f.noted_disposition(&noted).await;
    let sources = [
        (
            "connector_check",
            failed.as_str(),
            ran.date_naive(),
            "critical",
        ),
        (
            "external_finding",
            finding.as_str(),
            today - Days::new(10),
            "medium",
        ),
        ("review_disposition", noted.as_str(), today, "low"),
    ];
    for (kind, source, discovered, severity) in sources {
        let (status, read) = f
            .call(
                &format!("{DUE_DATES}?sourceKind={kind}&sourceId={source}"),
                &operator,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{kind}: {read}");
        assert_eq!(day(&read["discoveredOn"]), discovered, "{kind}");
        assert_eq!(day(&read["today"]), today);
        assert_eq!(
            read["defaults"],
            json!([
                {"severity":"critical","dueOn":after(discovered, 30)},
                {"severity":"high","dueOn":after(discovered, 30)},
                {"severity":"medium","dueOn":after(discovered, 90)},
                {"severity":"low","dueOn":after(discovered, 180)},
            ]),
            "{kind}"
        );
        let expected = read["defaults"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["severity"] == severity)
            .unwrap()["dueOn"]
            .clone();
        let (status, task) = f
            .call(
                "/api/remediations",
                &operator,
                Some(default_opening(&w, kind, kind, source, severity)),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{kind}: {task}");
        assert_eq!(task["severity"], severity);
        assert_eq!(task["defaultDueOn"], expected);
        assert_eq!(task["dueOn"], expected);
        assert_eq!(task["dueReason"], Value::Null);
        let opened = &task["history"][0];
        assert_eq!(opened["kind"], "assigned");
        assert_eq!(opened["severity"], severity);
        assert_eq!(opened["defaultDueOn"], expected);
        assert_eq!(opened["dueOn"], expected);
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_different_due_date_needs_a_reason_and_the_history_keeps_both_dates() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    let ran = Utc::now() - Duration::hours(1);
    let failed = f.google_run("C03northwind", ran, &[false], None).await;
    let default = after(ran.date_naive(), 30);
    let chosen = after(ran.date_naive(), 45);
    let mut body = default_opening(&w, "later", "connector_check", &failed, "high");
    body["dueOn"] = json!(chosen);
    let (status, refused) = f
        .call("/api/remediations", &operator, Some(body.clone()))
        .await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("due_reason_required"))
    );
    body["requestId"] = json!("later-with-reason");
    body["dueReason"] = json!("The supplier ships the fix in six weeks.");
    let (status, task) = f.call("/api/remediations", &operator, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{task}");
    assert_eq!(task["severity"], "high");
    assert_eq!(task["defaultDueOn"], default.as_str());
    assert_eq!(task["dueOn"], chosen.as_str());
    assert_eq!(
        task["dueReason"],
        "The supplier ships the fix in six weeks."
    );
    let opened = &task["history"][0];
    assert_eq!(opened["actor"]["id"], "operator");
    assert_eq!(opened["severity"], "high");
    assert_eq!(opened["defaultDueOn"], default.as_str());
    assert_eq!(opened["dueOn"], chosen.as_str());
    assert_eq!(
        opened["dueReason"],
        "The supplier ships the fix in six weeks."
    );
    let recorded: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM remediation_tasks WHERE workspace_id = $1 AND source_kind = 'connector_check'",
    )
    .bind(&w)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(recorded, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_connector_task_counts_from_the_first_failure_since_the_last_complete_pass() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    let now = Utc::now();
    f.google_run("C03northwind", now - Duration::days(20), &[false], None)
        .await;
    f.google_run("C03northwind", now - Duration::days(15), &[true], None)
        .await;
    let found = now - Duration::days(10);
    f.google_run("C03northwind", found, &[false], None).await;
    f.google_run("C03northwind", now - Duration::days(5), &[false], None)
        .await;
    let latest = f
        .google_run("C03northwind", now - Duration::days(1), &[false], None)
        .await;
    // Opened late, from the newest failing run, the task still counts from the first one.
    let (status, read) = f
        .call(
            &format!("{DUE_DATES}?sourceKind=connector_check&sourceId={latest}"),
            &operator,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(day(&read["discoveredOn"]), found.date_naive());
    let expected = after(found.date_naive(), 30);
    assert_eq!(
        read["defaults"][1],
        json!({"severity":"high","dueOn":expected})
    );
    let (status, task) = f
        .call(
            "/api/remediations",
            &operator,
            Some(default_opening(
                &w,
                "late",
                "connector_check",
                &latest,
                "high",
            )),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{task}");
    assert_eq!(task["defaultDueOn"], expected.as_str());
    assert_eq!(task["dueOn"], expected.as_str());
    assert_eq!(task["checkId"], latest.as_str());
    let failed_at: DateTime<Utc> = task["failedAt"].as_str().unwrap().parse().unwrap();
    assert!((failed_at - found).num_seconds().abs() < 1, "{failed_at}");
    assert_eq!(task["history"][0]["defaultDueOn"], expected.as_str());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_pass_recorded_late_before_the_run_a_task_was_opened_from_leaves_it_open() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    let now = Utc::now();
    let found = now - Duration::days(10);
    f.google_run("C03northwind", found, &[false], None).await;
    f.google_run("C03northwind", now - Duration::days(5), &[false], None)
        .await;
    let opened_from = f
        .google_run("C03northwind", now - Duration::days(1), &[false], None)
        .await;
    let opening =
        |request: &str| default_opening(&w, request, "connector_check", &opened_from, "low");
    let (status, task) = f
        .call("/api/remediations", &operator, Some(opening("open")))
        .await;
    assert_eq!(status, StatusCode::OK, "{task}");
    // A complete pass observed between the first failure and the opening run arrives late.
    f.google_run("C03northwind", now - Duration::days(7), &[true], None)
        .await;
    let (status, list) = f.call("/api/remediations", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let read = &list["tasks"][0];
    assert_eq!(read["id"], task["id"]);
    assert_eq!(read["status"], "open");
    assert_eq!(read["checkId"], opened_from.as_str());
    let failed_at: DateTime<Utc> = read["failedAt"].as_str().unwrap().parse().unwrap();
    assert!((failed_at - found).num_seconds().abs() < 1, "{failed_at}");
    let (status, again) = f
        .call("/api/remediations", &operator, Some(opening("again")))
        .await;
    assert_eq!((status, &again["id"]), (StatusCode::OK, &task["id"]));
    // A complete pass after the opening run closes it.
    let proof = f
        .google_run("C03northwind", now - Duration::hours(1), &[true], None)
        .await;
    let (_, list) = f.call("/api/remediations", &operator, None).await;
    assert_eq!(list["tasks"][0]["status"], "verified");
    assert_eq!(list["tasks"][0]["proofCheckId"], proof.as_str());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_default_in_the_past_is_not_saved_silently() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "tester", Role::Tester, None).await;
    let today = f.today().await;
    // Entered late: a high finding assessed 200 days ago was due 170 days ago.
    let finding = f.external_finding("late", 200).await;
    let (_, read) = f
        .call(
            &format!("{DUE_DATES}?sourceKind=external_finding&sourceId={finding}"),
            &operator,
            None,
        )
        .await;
    assert!(day(&read["defaults"][1]["dueOn"]) < day(&read["today"]));
    let (status, refused) = f
        .call(
            "/api/remediations",
            &operator,
            Some(default_opening(
                &w,
                "late",
                "external_finding",
                &finding,
                "high",
            )),
        )
        .await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_due_date"))
    );
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM remediation_tasks WHERE workspace_id = $1")
            .bind(&w)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(count, 0);
    let mut body = default_opening(&w, "late-today", "external_finding", &finding, "high");
    body["dueOn"] = json!(today.to_string());
    body["dueReason"] = json!("Reported late; fixing now.");
    let (status, task) = f.call("/api/remediations", &operator, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{task}");
    assert_eq!(task["dueOn"], today.to_string());
    assert_eq!(task["defaultDueOn"], after(today - Days::new(200), 30));
    assert_eq!(task["overdue"], false);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_task_needs_a_severity_and_keeps_it() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    let failed = f
        .google_run(
            "C03northwind",
            Utc::now() - Duration::hours(1),
            &[false],
            None,
        )
        .await;
    let due = due_in(14);
    let mut missing = assignment(&w, "missing", &failed, "operator", &due);
    missing.as_object_mut().unwrap().remove("severity");
    let (status, _) = f.call("/api/remediations", &operator, Some(missing)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, task) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "open", &failed, "operator", &due)),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{task}");
    // The open task keeps its severity: another one is refused, the same one reassigns.
    let (status, refused) = f
        .call(
            "/api/remediations",
            &operator,
            Some(with_severity(
                assignment(&w, "lower", &failed, "owner", &due),
                "low",
            )),
        )
        .await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::CONFLICT, Some("severity_fixed"))
    );
    let reassign = json!({"workspaceId":w,"memberId":"operator","requestId":"reassign",
        "sourceKind":"connector_check","sourceId":failed,"ownerMemberId":"owner","severity":"high"});
    let (status, reassigned) = f.call("/api/remediations", &operator, Some(reassign)).await;
    assert_eq!(status, StatusCode::OK, "{reassigned}");
    assert_eq!(reassigned["id"], task["id"]);
    assert_eq!(reassigned["owner"]["id"], "owner");
    assert_eq!(reassigned["severity"], "high");
    assert_eq!(reassigned["dueOn"], due.as_str());
    assert_eq!(reassigned["history"][1]["severity"], Value::Null);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn due_dates_refuse_other_roles_and_workspaces() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    let failed = f
        .google_run(
            "C03northwind",
            Utc::now() - Duration::hours(1),
            &[false],
            None,
        )
        .await;
    let reviewer = f.login(&w, "reviewer", Role::Reviewer, Some(&failed)).await;
    let tester = f.login(&w, "tester", Role::Tester, None).await;
    let participant = f.login(&w, "participant", Role::Participant, None).await;
    let foreign = f
        .login(
            &access::random_token().unwrap(),
            "operator",
            Role::Operator,
            None,
        )
        .await;
    let route = format!("{DUE_DATES}?sourceKind=connector_check&sourceId={failed}");
    assert_eq!(f.call(&route, &operator, None).await.0, StatusCode::OK);
    for (cookie, refused) in [
        (&reviewer, StatusCode::FORBIDDEN),
        (&tester, StatusCode::FORBIDDEN),
        (&participant, StatusCode::FORBIDDEN),
        (&foreign, StatusCode::NOT_FOUND),
    ] {
        assert_eq!(f.call(&route, cookie, None).await.0, refused);
    }
    let (status, _) = f
        .call(
            &format!("{DUE_DATES}?sourceKind=connector_check"),
            &operator,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
