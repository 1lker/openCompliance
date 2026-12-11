use super::*;

/// Every item of `group` as `(kind, primaryAction, id)`.
fn rows(body: &Value, group: &str) -> Vec<(String, String, String)> {
    body["groups"][group]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["kind"].as_str().unwrap().to_owned(),
                item["primaryAction"].as_str().unwrap().to_owned(),
                item["id"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn row(kind: &str, action: &str, id: &str) -> (String, String, String) {
    (kind.to_owned(), action.to_owned(), id.to_owned())
}

/// Shares the finding's first report with the engagement, so an auditor can ask about it.
async fn share_report(pool: &PgPool, workspace: &str, engagement: &str, finding: &str) -> String {
    let report: String = sqlx::query_scalar(
        "SELECT id FROM external_finding_reports WHERE workspace_id=$1 AND finding_id=$2 AND revision_number=1",
    )
    .bind(workspace)
    .bind(finding)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_reports (workspace_id,engagement_id,finding_id,report_id) VALUES ($1,$2,$3,$4)",
    )
    .bind(workspace)
    .bind(engagement)
    .bind(finding)
    .bind(&report)
    .execute(pool)
    .await
    .unwrap();
    report
}

/// Records one feedback event on the shared report and returns its ID.
#[allow(clippy::too_many_arguments)]
async fn feedback(
    pool: &PgPool,
    workspace: &str,
    engagement: &str,
    (finding, report): (&str, &str),
    kind: &str,
    follow_up: Option<i64>,
    author: (&str, &str),
    request: &str,
) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO audit_engagement_feedback
            (workspace_id,engagement_id,finding_id,report_id,follow_up_id,kind,message,
             author_member_id,author_role,request_id,request_digest)
         VALUES ($1,$2,$3,$4,$5,$6::audit_feedback_kind,'Synthetic question',$7,$8::workspace_role,$9,
                 decode(repeat('b',64),'hex'))
         RETURNING id",
    )
    .bind(workspace)
    .bind(engagement)
    .bind(finding)
    .bind(report)
    .bind(follow_up)
    .bind(kind)
    .bind(author.0)
    .bind(author.1)
    .bind(request)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_auditor_follow_up_waits_for_operators_until_answered_or_resolved() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let ines = sign_in(&pool, &app, &workspace, "ines-ortega", Role::Reviewer).await;
    sign_in(&pool, &app, &workspace, "tomas-novak", Role::Tester).await;
    let today = today(&pool).await;

    let engagement =
        seed::engagement(&pool, &workspace, "ines-ortega", "FY2026 SOC 2 Type II").await;
    let finding = seed::finding(&pool, &workspace, "tomas-novak", "Weak TLS ciphers").await;
    seed::report(
        &pool,
        &workspace,
        &finding,
        1,
        "tomas-novak",
        "finding_confirmed",
    )
    .await;
    let report = share_report(&pool, &workspace, &engagement, &finding).await;
    let target = (finding.as_str(), report.as_str());
    let auditor = ("ines-ortega", "reviewer");
    let answered = feedback(
        &pool,
        &workspace,
        &engagement,
        target,
        "follow_up",
        None,
        auditor,
        "first",
    )
    .await;
    let resolved = feedback(
        &pool,
        &workspace,
        &engagement,
        target,
        "follow_up",
        None,
        auditor,
        "second",
    )
    .await;

    let path = format!("{MY_WORK}?kind=engagement");
    let (status, body) = call(&app, &path, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut waiting = rows(&body, "waiting");
    waiting.sort();
    let mut asked = vec![
        row("engagement", "answer_follow_up", &answered.to_string()),
        row("engagement", "answer_follow_up", &resolved.to_string()),
    ];
    asked.sort();
    assert_eq!(waiting, asked);
    let item = &body["groups"]["waiting"]["items"][0];
    assert_eq!(item["parentId"], json!(engagement));
    assert_eq!(item["title"], "FY2026 SOC 2 Type II");
    assert_eq!(item["waitingSince"], json!(today));
    assert_eq!(item["dueOn"], Value::Null);
    // Home reads the same queue, so the follow-up counts there too.
    let (_, all) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(all["groups"]["waiting"]["total"], json!(2), "{all}");
    let (status, everyone) =
        call(&app, &format!("{path}&scope=everyone"), Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{everyone}");
    assert_eq!(rows(&everyone, "waiting").len(), 2, "{everyone}");
    // The auditor who asked is not asked to answer.
    let (_, auditor_work) = call(&app, MY_WORK, Some(&ines), None).await;
    assert_eq!(auditor_work["asked"], json!(["engagement"]));
    assert!(rows(&auditor_work, "waiting").is_empty(), "{auditor_work}");

    feedback(
        &pool,
        &workspace,
        &engagement,
        target,
        "response",
        Some(answered),
        ("priya-shah", "operator"),
        "answer",
    )
    .await;
    feedback(
        &pool,
        &workspace,
        &engagement,
        target,
        "resolution",
        Some(resolved),
        auditor,
        "resolve",
    )
    .await;
    let (_, body) = call(&app, &path, Some(&priya), None).await;
    assert!(rows(&body, "waiting").is_empty(), "{body}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_reviewer_engagement_is_due_on_the_last_day_of_access() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let ines = sign_in(&pool, &app, &workspace, "ines-ortega", Role::Reviewer).await;
    let today = today(&pool).await;
    let engagement =
        seed::engagement(&pool, &workspace, "ines-ortega", "FY2026 SOC 2 Type II").await;
    sqlx::query(
        "UPDATE audit_engagements SET access_starts_on=$3,access_ends_on=$4 WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&workspace)
    .bind(&engagement)
    .bind(behind(today, 1))
    .bind(ahead(today, 40))
    .execute(&pool)
    .await
    .unwrap();

    let (status, body) = call(&app, MY_WORK, Some(&ines), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        rows(&body, "upcoming"),
        [row("engagement", "review_audit", &engagement)]
    );
    assert_eq!(
        body["groups"]["upcoming"]["items"][0]["dueOn"],
        json!(ahead(today, 40))
    );
    assert!(rows(&body, "noDate").is_empty(), "{body}");

    // Open-ended access has no deadline.
    sqlx::query(
        "UPDATE audit_engagements SET access_ends_on=DATE '9999-12-31' WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&workspace)
    .bind(&engagement)
    .execute(&pool)
    .await
    .unwrap();
    let (_, body) = call(&app, MY_WORK, Some(&ines), None).await;
    assert_eq!(
        rows(&body, "noDate"),
        [row("engagement", "review_audit", &engagement)]
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_finding_asks_its_tester_for_the_next_report_and_its_owner_for_a_remediation_task() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let tomas = sign_in(&pool, &app, &workspace, "tomas-novak", Role::Tester).await;

    let new = seed::finding(&pool, &workspace, "tomas-novak", "Public bucket listing").await;
    let confirmed = seed::finding(&pool, &workspace, "tomas-novak", "Weak TLS ciphers").await;
    seed::report(
        &pool,
        &workspace,
        &confirmed,
        1,
        "tomas-novak",
        "finding_confirmed",
    )
    .await;
    let resolved = seed::finding(&pool, &workspace, "tomas-novak", "Open admin port").await;
    seed::report(
        &pool,
        &workspace,
        &resolved,
        1,
        "tomas-novak",
        "finding_confirmed",
    )
    .await;
    seed::report(&pool, &workspace, &resolved, 2, "tomas-novak", "resolved").await;
    sqlx::query("UPDATE external_findings SET remediation_owner_member_id='priya-shah' WHERE workspace_id=$1")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

    let (status, body) = call(&app, MY_WORK, Some(&tomas), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut tester_rows = rows(&body, "noDate");
    tester_rows.sort();
    let mut expected = vec![
        row("finding", "record_report", &new),
        row("finding", "record_retest", &confirmed),
    ];
    expected.sort();
    assert_eq!(tester_rows, expected);

    let findings = format!("{MY_WORK}?kind=finding");
    let (status, body) = call(&app, &findings, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        rows(&body, "noDate"),
        [row("finding", "assign_remediation", &confirmed)]
    );
    // The workspace queue lists each finding once, for its tester.
    let (status, everyone) =
        call(&app, &format!("{findings}&scope=everyone"), Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{everyone}");
    let mut team_rows = rows(&everyone, "noDate");
    team_rows.sort();
    assert_eq!(team_rows, expected);

    sqlx::query(
        "INSERT INTO remediation_tasks
            (workspace_id,source_kind,source_id,owner_member_id,opened_by,assigned_by,severity,default_due_on,due_on)
         VALUES ($1,'external_finding',$2,'priya-shah','priya-shah','priya-shah','high',DATE '2027-01-15',DATE '2027-01-15')",
    )
    .bind(&workspace)
    .bind(&confirmed)
    .execute(&pool)
    .await
    .unwrap();
    let (_, body) = call(&app, &findings, Some(&priya), None).await;
    assert!(rows(&body, "noDate").is_empty(), "{body}");
}
