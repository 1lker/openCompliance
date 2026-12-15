use std::collections::BTreeSet;

use super::review_follow_ups::seed_check;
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

/// The row of an auditor's follow-up on an engagement record.
fn follow_up_row(id: i64) -> (String, String, String) {
    row("review_follow_up", "respond", &format!("engagement:{id}"))
}

/// The waiting items of an operator's queue that are auditor follow-ups, by ID.
fn follow_ups(body: &Value) -> BTreeSet<String> {
    body["groups"]["waiting"]["items"]
        .as_array()
        .unwrap_or_else(|| panic!("no waiting group: {body}"))
        .iter()
        .filter(|item| item["kind"] == "review_follow_up")
        .map(|item| item["id"].as_str().unwrap().to_owned())
        .collect()
}

fn ids(follow_ups: &[i64]) -> BTreeSet<String> {
    follow_ups
        .iter()
        .map(|id| format!("engagement:{id}"))
        .collect()
}

const FOLLOW_UPS: &str = "/api/my-work?kind=review_follow_up";

/// Confirms a new finding and shares its first report with the engagement, so an auditor can ask
/// about it. Returns the finding and report IDs.
async fn shared_report(
    pool: &PgPool,
    workspace: &str,
    engagement: &str,
    title: &str,
) -> (String, String) {
    let finding = seed::finding(pool, workspace, "tomas-novak", title).await;
    seed::report(
        pool,
        workspace,
        &finding,
        1,
        "tomas-novak",
        "finding_confirmed",
    )
    .await;
    let report: String = sqlx::query_scalar(
        "SELECT id FROM external_finding_reports WHERE workspace_id=$1 AND finding_id=$2 AND revision_number=1",
    )
    .bind(workspace)
    .bind(&finding)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_reports (workspace_id,engagement_id,finding_id,report_id) VALUES ($1,$2,$3,$4)",
    )
    .bind(workspace)
    .bind(engagement)
    .bind(&finding)
    .bind(&report)
    .execute(pool)
    .await
    .unwrap();
    (finding, report)
}

/// Uploads version 1 of a document, pins it to a control and shares it with the engagement, so an
/// auditor can ask about it. Returns the document ID.
async fn shared_document_version(
    pool: &PgPool,
    workspace: &str,
    engagement: &str,
    title: &str,
    today: NaiveDate,
) -> i64 {
    let digest = "d".repeat(64);
    let document: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_documents
            (workspace_id,title,classification,owner_member_id,created_by_member_id,request_id)
         VALUES ($1,$2,'internal','priya-shah','priya-shah',$2)
         RETURNING id",
    )
    .bind(workspace)
    .bind(title)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO evidence_document_versions
            (workspace_id,document_id,version,content_digest,size_bytes,content_type,file_name,
             uploaded_by_member_id,request_id)
         VALUES ($1,$2,1,$3,128,'application/pdf','bridge-letter.pdf','priya-shah',$4)",
    )
    .bind(workspace)
    .bind(document)
    .bind(&digest)
    .bind(format!("{title} v1"))
    .execute(pool)
    .await
    .unwrap();
    let control = seed::control(pool, workspace, "priya-shah", title, ahead(today, 30)).await;
    let pin: i64 = sqlx::query_scalar(
        "INSERT INTO control_document_pins
            (workspace_id,control_id,control_revision,document_id,document_version,content_digest,
             evidence_on,pinned_by_member_id,request_id)
         VALUES ($1,$2,1,$3,1,$4,$5,'priya-shah',$6)
         RETURNING id",
    )
    .bind(workspace)
    .bind(control)
    .bind(document)
    .bind(&digest)
    .bind(today)
    .bind(format!("{title} pin"))
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_document_versions
            (workspace_id,engagement_id,control_id,pin_id,document_id,document_version,content_digest,
             evidence_on)
         VALUES ($1,$2,$3,$4,$5,1,$6,$7)",
    )
    .bind(workspace)
    .bind(engagement)
    .bind(control)
    .bind(pin)
    .bind(document)
    .bind(&digest)
    .bind(today)
    .execute(pool)
    .await
    .unwrap();
    document
}

/// Records one feedback event on a shared report and returns its ID.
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

/// The auditor asks about `selection` through the engagement's feedback route.
async fn ask(
    app: &Router,
    workspace: &str,
    engagement: &str,
    auditor: &str,
    selection: Value,
    request: &str,
) -> i64 {
    ask_as(
        app,
        workspace,
        engagement,
        ("ines-ortega", auditor),
        selection,
        request,
    )
    .await
}

/// `auditor` (`(member_id, cookie)`) asks about `selection` through the engagement's feedback
/// route.
async fn ask_as(
    app: &Router,
    workspace: &str,
    engagement: &str,
    auditor: (&str, &str),
    selection: Value,
    request: &str,
) -> i64 {
    let (status, opened) = call(
        app,
        &format!("/api/audit-engagements/{engagement}/feedback"),
        Some(auditor.1),
        Some(json!({
            "workspaceId": workspace, "memberId": auditor.0, "requestId": request,
            "action": "follow_up", "selection": selection, "prompt": "Who approved this?",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{opened}");
    opened["id"].as_str().unwrap().parse().unwrap()
}

/// The auditor follow-ups waiting for the operator signed in with `cookie`, by ID.
async fn listed(app: &Router, cookie: &str) -> BTreeSet<String> {
    let (status, body) = call(app, FOLLOW_UPS, Some(cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    follow_ups(&body)
}

/// The auditor follow-ups waiting in the workspace-wide queue, by ID.
async fn listed_everyone(app: &Router, cookie: &str) -> BTreeSet<String> {
    let path = format!("{FOLLOW_UPS}&scope=everyone");
    let (status, body) = call(app, &path, Some(cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    follow_ups(&body)
}

/// Auditor follow-ups waiting in `GET /api/my-work` (also read by Home). The shared finding's
/// remediation step waits there too, on its owner, so only follow-up rows are counted.
async fn waiting_total(app: &Router, cookie: &str) -> usize {
    let (status, body) = call(app, MY_WORK, Some(cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    rows(&body, "waiting")
        .into_iter()
        .filter(|(kind, _, _)| kind == "review_follow_up")
        .count()
}

/// The operator `priya-shah` withdraws a shared record through its withdraw route at `path`.
async fn withdraw(app: &Router, workspace: &str, cookie: &str, path: &str, request: &str) {
    let (status, withdrawn) = call(
        app,
        path,
        Some(cookie),
        Some(json!({
            "workspaceId": workspace, "memberId": "priya-shah", "requestId": request,
            "reason": "Shared by mistake",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{withdrawn}");
}

/// Sets `columns` on the engagement; `$3` onwards are `dates`.
async fn update_engagement(
    pool: &PgPool,
    workspace: &str,
    engagement: &str,
    columns: &str,
    dates: &[NaiveDate],
) {
    let sql = format!("UPDATE audit_engagements SET {columns} WHERE workspace_id=$1 AND id=$2");
    let mut query = sqlx::query(sqlx::AssertSqlSafe(&sql[..]))
        .bind(workspace)
        .bind(engagement);
    for date in dates {
        query = query.bind(*date);
    }
    query.execute(pool).await.unwrap();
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
    let (tls, tls_report) = shared_report(&pool, &workspace, &engagement, "Weak TLS ciphers").await;
    let (port, port_report) =
        shared_report(&pool, &workspace, &engagement, "Open admin port").await;
    let auditor = ("ines-ortega", "reviewer");
    let answered = feedback(
        &pool,
        &workspace,
        &engagement,
        (&tls, &tls_report),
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
        (&port, &port_report),
        "follow_up",
        None,
        auditor,
        "second",
    )
    .await;

    // The Kind filter's "Auditor follow-up" finds them beside follow-ups on checks.
    let (status, body) = call(&app, FOLLOW_UPS, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut waiting = rows(&body, "waiting");
    waiting.sort();
    let mut asked = vec![follow_up_row(answered), follow_up_row(resolved)];
    asked.sort();
    assert_eq!(waiting, asked);
    // Each row names the record it asks about, so two on one engagement are told apart.
    let items = body["groups"]["waiting"]["items"].as_array().unwrap();
    let title = |id: i64| {
        items
            .iter()
            .find(|item| item["id"] == json!(format!("engagement:{id}")))
            .unwrap()["title"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert!(title(answered).contains("Weak TLS ciphers"), "{body}");
    assert!(title(resolved).contains("Open admin port"), "{body}");
    for item in items {
        assert_eq!(item["parentId"], json!(engagement));
        assert_eq!(item["waitingSince"], json!(today));
        assert_eq!(item["dueOn"], Value::Null);
    }
    // Home reads the same queue, so the follow-ups count there too.
    // The two confirmed findings wait there as well, on their remediation owner.
    let (_, all) = call(&app, MY_WORK, Some(&priya), None).await;
    let follow_ups = rows(&all, "waiting")
        .into_iter()
        .filter(|(kind, _, _)| kind == "review_follow_up")
        .count();
    assert_eq!(follow_ups, 2, "{all}");
    // An operator is asked for auditor follow-ups, not for audit engagements: an empty queue
    // promises only work that reaches it.
    let operator_kinds = all["asked"].as_array().unwrap();
    assert!(operator_kinds.contains(&json!("review_follow_up")), "{all}");
    assert!(!operator_kinds.contains(&json!("engagement")), "{all}");
    let (status, everyone) = call(
        &app,
        &format!("{FOLLOW_UPS}&scope=everyone"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{everyone}");
    assert_eq!(rows(&everyone, "waiting").len(), 2, "{everyone}");
    // The auditor who asked is not asked to answer.
    let (_, auditor_work) = call(&app, MY_WORK, Some(&ines), None).await;
    assert_eq!(
        auditor_work["asked"],
        json!(["policy_acknowledgement", "engagement", "training"])
    );
    assert!(rows(&auditor_work, "waiting").is_empty(), "{auditor_work}");

    feedback(
        &pool,
        &workspace,
        &engagement,
        (&tls, &tls_report),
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
        (&port, &port_report),
        "resolution",
        Some(resolved),
        auditor,
        "resolve",
    )
    .await;
    let (_, body) = call(&app, FOLLOW_UPS, Some(&priya), None).await;
    assert!(rows(&body, "waiting").is_empty(), "{body}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_follow_up_leaves_once_the_check_report_or_document_it_asks_about_is_withdrawn() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let ines = sign_in(&pool, &app, &workspace, "ines-ortega", Role::Reviewer).await;
    sign_in(&pool, &app, &workspace, "tomas-novak", Role::Tester).await;
    let today = today(&pool).await;
    let engagement =
        seed::engagement(&pool, &workspace, "ines-ortega", "FY2026 SOC 2 Type II").await;

    seed_check(&pool, &workspace, "change-approval", "Change approval").await;
    let (status, review) = call(
        &app,
        "/api/checks/change-approval/review",
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{review}");
    let digest = review["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    // The receipt an engagement pins: the evidence revision the operator reviewed.
    sqlx::query(
        "INSERT INTO review_evidence_receipts (workspace_id,check_id,evidence_revision_digest,evidence)
         VALUES ($1,'change-approval',$2,$3)",
    )
    .bind(&workspace)
    .bind(&digest)
    .bind(sqlx::types::Json(&review["evidence"]))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_checks (workspace_id,engagement_id,check_id,evidence_revision_digest,effective_on)
         VALUES ($1,$2,'change-approval',$3,DATE '2026-06-01')",
    )
    .bind(&workspace)
    .bind(&engagement)
    .bind(&digest)
    .execute(&pool)
    .await
    .unwrap();
    let (finding, report) = shared_report(&pool, &workspace, &engagement, "Weak TLS ciphers").await;
    let document =
        shared_document_version(&pool, &workspace, &engagement, "Bridge letter", today).await;

    let on_check = ask(
        &app,
        &workspace,
        &engagement,
        &ines,
        json!({"kind": "check", "checkId": "change-approval", "evidenceRevisionDigest": digest}),
        "ask-check",
    )
    .await;
    let on_report = ask(
        &app,
        &workspace,
        &engagement,
        &ines,
        json!({"kind": "report", "findingId": finding, "reportId": report}),
        "ask-report",
    )
    .await;
    let on_document = ask(
        &app,
        &workspace,
        &engagement,
        &ines,
        json!({"kind": "document_version", "documentId": document.to_string(), "version": 1}),
        "ask-document",
    )
    .await;
    assert_eq!(
        listed(&app, &priya).await,
        ids(&[on_check, on_report, on_document])
    );

    // Neither side can answer a follow-up on a withdrawn record, so it no longer waits.
    withdraw(
        &app,
        &workspace,
        &priya,
        &format!(
            "/api/audit-engagements/{engagement}/checks/change-approval/revisions/{digest}/withdraw"
        ),
        "withdraw-check",
    )
    .await;
    assert_eq!(listed(&app, &priya).await, ids(&[on_report, on_document]));
    withdraw(
        &app,
        &workspace,
        &priya,
        &format!(
            "/api/audit-engagements/{engagement}/findings/{finding}/reports/{report}/withdraw"
        ),
        "withdraw-report",
    )
    .await;
    assert_eq!(listed(&app, &priya).await, ids(&[on_document]));
    withdraw(
        &app,
        &workspace,
        &priya,
        &format!("/api/audit-engagements/{engagement}/documents/{document}/versions/1/withdraw"),
        "withdraw-document",
    )
    .await;
    assert!(listed(&app, &priya).await.is_empty());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_follow_up_leaves_when_the_engagement_is_revoked_completed_or_its_access_ended() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let ines = sign_in(&pool, &app, &workspace, "ines-ortega", Role::Reviewer).await;
    sign_in(&pool, &app, &workspace, "tomas-novak", Role::Tester).await;
    let today = today(&pool).await;
    let engagement =
        seed::engagement(&pool, &workspace, "ines-ortega", "FY2026 SOC 2 Type II").await;
    let (finding, report) = shared_report(&pool, &workspace, &engagement, "Weak TLS ciphers").await;
    let asked = ask(
        &app,
        &workspace,
        &engagement,
        &ines,
        json!({"kind": "report", "findingId": finding, "reportId": report}),
        "ask",
    )
    .await;
    assert_eq!(listed(&app, &priya).await, ids(&[asked]));

    update_engagement(
        &pool,
        &workspace,
        &engagement,
        "revoked_at=now(),revoked_by_member_id='priya-shah'",
        &[],
    )
    .await;
    assert!(listed(&app, &priya).await.is_empty(), "revoked");
    update_engagement(
        &pool,
        &workspace,
        &engagement,
        "revoked_at=NULL,revoked_by_member_id=NULL,completed_at=now(),completed_by_member_id='priya-shah'",
        &[],
    )
    .await;
    assert!(listed(&app, &priya).await.is_empty(), "completed");
    // Access that ended by date: the auditor can no longer read an answer.
    update_engagement(
        &pool,
        &workspace,
        &engagement,
        "completed_at=NULL,completed_by_member_id=NULL,access_starts_on=$3,access_ends_on=$4",
        &[behind(today, 10), behind(today, 1)],
    )
    .await;
    assert!(listed(&app, &priya).await.is_empty(), "access ended");
    // Its last day of access still takes an answer.
    update_engagement(
        &pool,
        &workspace,
        &engagement,
        "access_ends_on=$3",
        &[today],
    )
    .await;
    assert_eq!(
        listed(&app, &priya).await,
        ids(&[asked]),
        "last day of access"
    );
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
    let marta = sign_in(&pool, &app, &workspace, "marta-silva", Role::Operator).await;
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

    // An owner who may open the remediation task is asked, and no other program manager. The
    // finding waits on the owner from the day its original report confirmed it.
    let findings = format!("{MY_WORK}?kind=finding");
    let (status, body) = call(&app, &findings, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        rows(&body, "waiting"),
        [row("finding", "assign_remediation", &confirmed)]
    );
    assert!(rows(&body, "noDate").is_empty(), "{body}");
    let item = &body["groups"]["waiting"]["items"][0];
    assert_eq!(item["ownerActive"], true, "{item}");
    assert_eq!(item["waitingSince"], json!(today(&pool).await), "{item}");
    let (_, body) = call(&app, &findings, Some(&marta), None).await;
    assert!(rows(&body, "waiting").is_empty(), "{body}");
    // The workspace queue lists each finding once, for its tester.
    let (status, everyone) = call(
        &app,
        &format!("{findings}&scope=everyone"),
        Some(&priya),
        None,
    )
    .await;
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
    assert!(rows(&body, "waiting").is_empty(), "{body}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_remediation_owner_who_may_not_open_the_task_leaves_it_to_program_managers() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let marta = sign_in(&pool, &app, &workspace, "marta-silva", Role::Operator).await;
    let carl = sign_in(&pool, &app, &workspace, "carl-contrib", Role::Operator).await;
    sign_in(&pool, &app, &workspace, "tomas-novak", Role::Tester).await;
    sqlx::query(
        "UPDATE workspace_members SET presets=ARRAY['contributor']::member_preset[]
         WHERE workspace_id=$1 AND member_id='carl-contrib'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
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
    sqlx::query("UPDATE external_findings SET remediation_owner_member_id='carl-contrib' WHERE workspace_id=$1")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

    let findings = format!("{MY_WORK}?kind=finding");
    let (status, body) = call(&app, MY_WORK, Some(&carl), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        !flat(&body).iter().any(|(_, kind, _)| kind == "finding"),
        "{body}"
    );
    // Every member who may open the task is asked, and the row names the owner who may not.
    for manager in [&priya, &marta] {
        let (status, body) = call(&app, &findings, Some(manager), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            rows(&body, "waiting"),
            [row("finding", "assign_remediation", &finding)]
        );
        let item = &body["groups"]["waiting"]["items"][0];
        assert_eq!(item["owner"]["id"], "carl-contrib", "{item}");
        assert_eq!(item["ownerActive"], false, "{item}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn two_engagements_asking_about_one_shared_record_name_each_engagement() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let ines = sign_in(&pool, &app, &workspace, "ines-ortega", Role::Reviewer).await;
    let marcus = sign_in(&pool, &app, &workspace, "marcus-auditor", Role::Reviewer).await;
    sign_in(&pool, &app, &workspace, "tomas-novak", Role::Tester).await;

    let soc2 = seed::engagement(&pool, &workspace, "ines-ortega", "FY2026 SOC 2 Type II").await;
    let iso = seed::engagement(&pool, &workspace, "marcus-auditor", "FY2026 ISO 27001").await;
    let (finding, report) = shared_report(&pool, &workspace, &soc2, "Weak TLS ciphers").await;
    sqlx::query(
        "INSERT INTO audit_engagement_reports (workspace_id,engagement_id,finding_id,report_id)
         VALUES ($1,$2,$3,$4)",
    )
    .bind(&workspace)
    .bind(&iso)
    .bind(&finding)
    .bind(&report)
    .execute(&pool)
    .await
    .unwrap();

    let selection = json!({"kind": "report", "findingId": finding, "reportId": report});
    let on_soc2 = ask_as(
        &app,
        &workspace,
        &soc2,
        ("ines-ortega", &ines),
        selection.clone(),
        "ask-soc2",
    )
    .await;
    let on_iso = ask_as(
        &app,
        &workspace,
        &iso,
        ("marcus-auditor", &marcus),
        selection,
        "ask-iso",
    )
    .await;

    let everyone = format!("{FOLLOW_UPS}&scope=everyone");
    for path in [FOLLOW_UPS, everyone.as_str()] {
        let (status, body) = call(&app, path, Some(&priya), None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        let mut waiting = rows(&body, "waiting");
        waiting.sort();
        let mut asked = vec![follow_up_row(on_soc2), follow_up_row(on_iso)];
        asked.sort();
        assert_eq!(waiting, asked, "{path}");

        let items = body["groups"]["waiting"]["items"].as_array().unwrap();
        let find = |id: i64| {
            items
                .iter()
                .find(|item| item["id"] == json!(format!("engagement:{id}")))
                .unwrap()
        };
        let soc2_item = find(on_soc2);
        let iso_item = find(on_iso);
        let soc2_title = soc2_item["title"].as_str().unwrap();
        let iso_title = iso_item["title"].as_str().unwrap();
        assert_ne!(soc2_title, iso_title, "{path}: {body}");
        assert!(soc2_title.contains("Weak TLS ciphers"), "{soc2_title}");
        assert!(soc2_title.contains("FY2026 SOC 2 Type II"), "{soc2_title}");
        assert!(iso_title.contains("Weak TLS ciphers"), "{iso_title}");
        assert!(iso_title.contains("FY2026 ISO 27001"), "{iso_title}");
        assert_eq!(soc2_item["parentId"], json!(soc2));
        assert_eq!(iso_item["parentId"], json!(iso));
        assert_ne!(soc2_item["parentId"], iso_item["parentId"]);
    }
    assert_eq!(waiting_total(&app, &priya).await, 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_follow_up_leaves_when_no_active_reviewer_remains_on_the_engagement() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let foreign = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let ines = sign_in(&pool, &app, &workspace, "ines-ortega", Role::Reviewer).await;
    sign_in(&pool, &app, &workspace, "second-auditor", Role::Reviewer).await;
    sign_in(&pool, &app, &workspace, "returning-auditor", Role::Reviewer).await;
    sign_in(&pool, &app, &workspace, "tomas-novak", Role::Tester).await;

    // An engagement with two active reviewers: removing only the author leaves the follow-up
    // waiting for the remaining reviewer, and removing the last reviewer clears it everywhere.
    let engagement =
        seed::engagement(&pool, &workspace, "ines-ortega", "FY2026 SOC 2 Type II").await;
    let (status, invited) = call(
        &app,
        &format!("/api/audit-engagements/{engagement}/reviewers"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "invite-second",
            "person": {"kind": "member", "memberId": "second-auditor"},
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{invited}");

    let (finding, report) = shared_report(&pool, &workspace, &engagement, "Weak TLS ciphers").await;
    let asked = ask(
        &app,
        &workspace,
        &engagement,
        &ines,
        json!({"kind": "report", "findingId": finding, "reportId": report}),
        "ask-two-reviewers",
    )
    .await;
    assert_eq!(listed(&app, &priya).await, ids(&[asked]));
    assert_eq!(waiting_total(&app, &priya).await, 1);

    let remove = |member: &str| {
        let app = app.clone();
        let workspace = workspace.clone();
        let engagement = engagement.clone();
        let priya = priya.clone();
        let member = member.to_owned();
        async move {
            let (status, body) = call(
                &app,
                &format!("/api/audit-engagements/{engagement}/reviewers/{member}/remove"),
                Some(&priya),
                Some(json!({"workspaceId": workspace, "memberId": "priya-shah"})),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{member}: {body}");
        }
    };

    remove("ines-ortega").await;
    assert_eq!(listed(&app, &priya).await, ids(&[asked]));
    assert_eq!(listed_everyone(&app, &priya).await, ids(&[asked]));
    assert_eq!(waiting_total(&app, &priya).await, 1);

    // The same reviewer IDs active in another workspace must not keep this workspace's follow-up
    // alive once the last reviewer here is removed.
    sign_in(&pool, &app, &foreign, "ines-ortega", Role::Reviewer).await;
    sign_in(&pool, &app, &foreign, "second-auditor", Role::Reviewer).await;
    seed::engagement(&pool, &foreign, "second-auditor", "Foreign Audit").await;

    remove("second-auditor").await;
    assert!(listed(&app, &priya).await.is_empty());
    assert!(listed_everyone(&app, &priya).await.is_empty());
    assert_eq!(waiting_total(&app, &priya).await, 0);

    // Inviting a new active reviewer onto the engagement returns the unanswered follow-up.
    let (status, reinvited) = call(
        &app,
        &format!("/api/audit-engagements/{engagement}/reviewers"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "invite-returning",
            "person": {"kind": "member", "memberId": "returning-auditor"},
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reinvited}");
    assert_eq!(listed(&app, &priya).await, ids(&[asked]));
    assert_eq!(listed_everyone(&app, &priya).await, ids(&[asked]));
    assert_eq!(waiting_total(&app, &priya).await, 1);

    // Deactivating a sole reviewer clears that engagement's follow-up even when the same member ID
    // is still an active reviewer in another workspace.
    let departed = sign_in(&pool, &app, &workspace, "sole-deactivated", Role::Reviewer).await;
    sign_in(&pool, &app, &foreign, "sole-deactivated", Role::Reviewer).await;
    seed::engagement(&pool, &foreign, "sole-deactivated", "Foreign HIPAA").await;
    let hipaa = seed::engagement(&pool, &workspace, "sole-deactivated", "FY2026 HIPAA").await;
    let (hipaa_finding, hipaa_report) =
        shared_report(&pool, &workspace, &hipaa, "Unencrypted backup").await;
    let on_hipaa = ask_as(
        &app,
        &workspace,
        &hipaa,
        ("sole-deactivated", &departed),
        json!({"kind": "report", "findingId": hipaa_finding, "reportId": hipaa_report}),
        "ask-hipaa",
    )
    .await;
    assert_eq!(listed(&app, &priya).await, ids(&[asked, on_hipaa]));
    assert_eq!(waiting_total(&app, &priya).await, 2);

    let (status, deactivated) = call(
        &app,
        "/api/members/sole-deactivated/deactivate",
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "deactivate-sole-reviewer",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deactivated}");
    assert_eq!(listed(&app, &priya).await, ids(&[asked]));
    assert_eq!(listed_everyone(&app, &priya).await, ids(&[asked]));
    assert_eq!(waiting_total(&app, &priya).await, 1);

    // Changing a sole reviewer's role away from Reviewer clears that engagement's follow-up, and a
    // stale reviewer row whose member is no longer a Reviewer here (even while Reviewer in another
    // workspace) still does not keep the follow-up alive.
    let moved = sign_in(&pool, &app, &workspace, "sole-reassigned", Role::Reviewer).await;
    sign_in(&pool, &app, &foreign, "sole-reassigned", Role::Reviewer).await;
    seed::engagement(&pool, &foreign, "sole-reassigned", "Foreign PCI").await;
    let pci = seed::engagement(&pool, &workspace, "sole-reassigned", "FY2026 PCI DSS").await;
    let (pci_finding, pci_report) =
        shared_report(&pool, &workspace, &pci, "Shared admin key").await;
    let on_pci = ask_as(
        &app,
        &workspace,
        &pci,
        ("sole-reassigned", &moved),
        json!({"kind": "report", "findingId": pci_finding, "reportId": pci_report}),
        "ask-pci",
    )
    .await;
    assert_eq!(listed(&app, &priya).await, ids(&[asked, on_pci]));
    assert_eq!(waiting_total(&app, &priya).await, 2);

    let (status, changed) = call(
        &app,
        "/api/members/sole-reassigned/role",
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "reassigned-to-participant",
            "role": "participant",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(listed(&app, &priya).await, ids(&[asked]));
    assert_eq!(listed_everyone(&app, &priya).await, ids(&[asked]));
    assert_eq!(waiting_total(&app, &priya).await, 1);

    sqlx::query(
        "INSERT INTO audit_engagement_reviewers (workspace_id,engagement_id,member_id)
         VALUES ($1,$2,'sole-reassigned')",
    )
    .bind(&workspace)
    .bind(&pci)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(listed(&app, &priya).await, ids(&[asked]));
    assert_eq!(listed_everyone(&app, &priya).await, ids(&[asked]));
    assert_eq!(waiting_total(&app, &priya).await, 1);
}
