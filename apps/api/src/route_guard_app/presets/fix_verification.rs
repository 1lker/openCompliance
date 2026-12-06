//! Who records a remediation fix and who verifies it, through the real router: only the assignee
//! records it, another member with program management verifies it, and the fixer verifies only
//! when no one else could.

use super::*;

const ATTENTION: &str = "/api/workspace/readiness/needs-attention";

/// The rows of `cookie`'s work queue that name the task `task`: their group and their action.
async fn queued_in(app: &Router, cookie: &str, task: &str) -> Vec<(String, String)> {
    let (status, work) = call(app, Method::GET, "/api/my-work", cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    work["groups"]
        .as_object()
        .unwrap()
        .iter()
        .flat_map(|(group, rows)| {
            rows["items"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|item| item["kind"] == "remediation_task" && item["id"] == task)
                .map(|item| {
                    (
                        group.clone(),
                        item["primaryAction"].as_str().unwrap().to_owned(),
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

/// The IDs of the rows of the needs-attention group `group` that are remediation tasks.
async fn attention(app: &Router, cookie: &str, group: &str) -> Vec<String> {
    let (status, attention) = call(app, Method::GET, ATTENTION, cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{attention}");
    attention["groups"][group]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["recordKind"] == "remediation")
        .map(|row| row["id"].as_str().unwrap().to_owned())
        .collect()
}

async fn read_task(app: &Router, cookie: &str, task: &str) -> (StatusCode, Value) {
    call(
        app,
        Method::GET,
        &format!("/api/remediations/{task}"),
        cookie,
        None,
    )
    .await
}

fn not_found() -> (StatusCode, Value) {
    (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
}

fn conflict(error: &str) -> (StatusCode, Value) {
    (StatusCode::CONFLICT, json!({ "error": error }))
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_the_assignee_records_a_fix_and_another_member_verifies_it() {
    let pool = pool().await;
    let app = crate::app(state(pool.clone()), Path::new("unused"));
    let workspace = access::random_token().unwrap();
    let priya = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let mona = sign_in_as(
        &pool,
        &app,
        &workspace,
        "mona",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let cara = sign_in_as(
        &pool,
        &app,
        &workspace,
        "cara",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let dan = sign_in_as(
        &pool,
        &app,
        &workspace,
        "dan",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;

    // A compliance manager does not record the fix of another member's task, neither its
    // document nor the fix: they reassign the task to themselves first. Another contributor's
    // task reads as not found to a contributor.
    let caras = check_task(&pool, &workspace, "cara").await;
    let priyas_document = stored_document(&pool, &workspace, "priya-document", "priya").await;
    assert_eq!(
        record_fix(&app, &workspace, &caras, ("priya", &priya), priyas_document).await,
        conflict("remediation_not_assignee")
    );
    let upload = |task: &str, member: &str| {
        format!(
            "/api/remediations/{task}/documents?workspaceId={workspace}&memberId={member}\
             &requestId=fix&title=Fix&classification=internal&fileName=fix.pdf\
             &sha256=sha256:{}",
            "a".repeat(64)
        )
    };
    assert_eq!(
        upload_file(&app, &upload(&caras, "priya"), &priya, b"%PDF-1.7").await,
        conflict("remediation_not_assignee")
    );
    let dans_document = stored_document(&pool, &workspace, "dan-document", "dan").await;
    assert_eq!(
        record_fix(&app, &workspace, &caras, ("dan", &dan), dans_document).await,
        not_found()
    );
    let caras_document = stored_document(&pool, &workspace, "cara-document", "cara").await;
    let (status, fixed) =
        record_fix(&app, &workspace, &caras, ("cara", &cara), caras_document).await;
    assert_eq!(status, StatusCode::OK, "{fixed}");

    // The assignee still reads the task and finds it in their full task list, awaiting
    // verification, while their work queue no longer asks for it.
    let (status, read) = read_task(&app, &cara, &caras).await;
    assert_eq!((status, &read["status"]), (StatusCode::OK, &json!("fixed")));
    let (status, listed) = call(&app, Method::GET, "/api/remediations", &cara, None).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let statuses: Vec<(&str, &str)> = listed["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|task| {
            (
                task["id"].as_str().unwrap(),
                task["status"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(statuses, [(caras.as_str(), "fixed")], "{listed}");
    assert!(queued_in(&app, &cara, &caras).await.is_empty());
    let (status, verified) = verify_fix(&app, &workspace, &caras, ("mona", &mona)).await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(verified["selfVerified"], false, "{verified}");

    // A fix the verifier recorded themselves waits for another member with program management.
    let priyas = remediation_task(&pool, &workspace, "priya").await;
    let (status, fixed) = record_fix(
        &app,
        &workspace,
        &priyas,
        ("priya", &priya),
        priyas_document,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fixed}");
    assert_eq!(fixed["fixerMayVerify"], false, "{fixed}");
    assert_eq!(
        verify_fix(&app, &workspace, &priyas, ("priya", &priya)).await,
        conflict("remediation_self_verification")
    );
    assert!(queued_in(&app, &priya, &priyas).await.is_empty());
    assert_eq!(
        queued_in(&app, &mona, &priyas)
            .await
            .into_iter()
            .map(|(_, action)| action)
            .collect::<Vec<_>>(),
        ["verify_fix"]
    );
    let (status, verified) = verify_fix(&app, &workspace, &priyas, ("mona", &mona)).await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(verified["verifiedBy"]["id"], "mona", "{verified}");
    assert_eq!(verified["selfVerified"], false, "{verified}");

    // When no other member holds program management, the fixer verifies, and the task says so.
    change_presets(&pool, &workspace, "mona", &[Preset::Contributor]).await;
    let alone = check_task(&pool, &workspace, "priya").await;
    let second = stored_document(&pool, &workspace, "priya-second", "priya").await;
    let (status, fixed) = record_fix(&app, &workspace, &alone, ("priya", &priya), second).await;
    assert_eq!(status, StatusCode::OK, "{fixed}");
    assert_eq!(fixed["fixerMayVerify"], true, "{fixed}");
    assert_eq!(
        queued_in(&app, &priya, &alone)
            .await
            .into_iter()
            .map(|(_, action)| action)
            .collect::<Vec<_>>(),
        ["verify_fix"]
    );
    let (status, verified) = verify_fix(&app, &workspace, &alone, ("priya", &priya)).await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(verified["status"], "verified", "{verified}");
    assert_eq!(verified["selfVerified"], true, "{verified}");
    assert_eq!(
        read_task(&app, &priya, &alone).await.1["selfVerified"],
        true
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_fix_whose_assignee_left_waits_for_program_management_and_no_new_owner() {
    let pool = pool().await;
    let app = crate::app(state(pool.clone()), Path::new("unused"));
    let workspace = access::random_token().unwrap();
    let priya = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let cara = sign_in_as(
        &pool,
        &app,
        &workspace,
        "cara",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let dan = sign_in_as(
        &pool,
        &app,
        &workspace,
        "dan",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let task = check_task(&pool, &workspace, "cara").await;
    let document = stored_document(&pool, &workspace, "fix-document", "cara").await;
    let (status, fixed) = record_fix(&app, &workspace, &task, ("cara", &cara), document).await;
    assert_eq!(status, StatusCode::OK, "{fixed}");

    // Program management cannot hand a recorded fix to a new owner: it waits for verification,
    // and the assignee keeps the task and its check.
    sqlx::query(
        "WITH receipt AS (
             INSERT INTO review_evidence_receipts (workspace_id, check_id, evidence_revision_digest, evidence)
             VALUES ($1, 'branch-protection-cara', 'sha256:' || repeat('b', 64), '{}'::jsonb)
             RETURNING evidence_revision_digest)
         INSERT INTO review_dispositions (workspace_id, check_id, revision_number, disposition, rationale,
                                          reviewer_member_id, evidence_revision_digest)
         SELECT $1, 'branch-protection-cara', 1, 'exception_noted', 'Recorded.', 'reviewer',
                evidence_revision_digest
         FROM receipt",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, refused) = call(
        &app,
        Method::POST,
        "/api/remediations",
        &priya,
        Some(
            json!({"workspaceId":workspace,"memberId":"priya","requestId":"to-dan",
            "sourceKind":"review_disposition","sourceId":"branch-protection-cara",
            "ownerMemberId":"dan","severity":"high"}),
        ),
    )
    .await;
    assert_eq!(
        (status, refused),
        conflict("remediation_fix_recorded"),
        "{task}"
    );
    let (status, read) = read_task(&app, &cara, &task).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["owner"]["id"], "cara", "{read}");
    assert_eq!(read["history"].as_array().unwrap().len(), 1, "{read}");
    assert_eq!(read_task(&app, &dan, &task).await, not_found());
    let (status, check) = call(
        &app,
        Method::GET,
        "/api/checks/branch-protection-cara",
        &dan,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{check}");

    // The assignee leaves: the task has no owner. A contributor reads it as not found, exactly as
    // a missing task, and program management reads it and verifies the fix.
    let mut tx = pool.begin().await.unwrap();
    crate::members::store::deactivate(&mut tx, &workspace, "cara", "priya")
        .await
        .ok()
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(read_task(&app, &dan, &task).await, not_found());
    assert_eq!(read_task(&app, &dan, "999999999").await, not_found());
    let other_document = stored_document(&pool, &workspace, "dan-document", "dan").await;
    assert_eq!(
        record_fix(&app, &workspace, &task, ("dan", &dan), other_document).await,
        not_found()
    );
    let (status, read) = read_task(&app, &priya, &task).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(
        (&read["owner"], &read["status"]),
        (&Value::Null, &json!("fixed"))
    );
    // It waits for verification, not for an owner, in My work and in Needs attention alike.
    assert_eq!(
        queued_in(&app, &priya, &task)
            .await
            .into_iter()
            .map(|(_, action)| action)
            .collect::<Vec<_>>(),
        ["verify_fix"]
    );
    assert!(
        !attention(&app, &priya, "missingOwners")
            .await
            .contains(&task)
    );
    let (status, verified) = verify_fix(&app, &workspace, &task, ("priya", &priya)).await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(verified["status"], "verified", "{verified}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn verify_answers_another_workspace_as_missing_and_refuses_tasks_no_fix_closes() {
    let pool = pool().await;
    let app = crate::app(state(pool.clone()), Path::new("unused"));
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let priya = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let cara = sign_in_as(
        &pool,
        &app,
        &workspace,
        "cara",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let foreign = sign_in_as(
        &pool,
        &app,
        &foreign_workspace,
        "priya",
        Role::Operator,
        &[],
    )
    .await;
    let task = check_task(&pool, &workspace, "cara").await;
    let document = stored_document(&pool, &workspace, "fix-document", "cara").await;
    let (status, fixed) = record_fix(&app, &workspace, &task, ("cara", &cara), document).await;
    assert_eq!(status, StatusCode::OK, "{fixed}");

    // Another workspace's program management reads the task exactly as a missing one.
    let missing = verify_fix(&app, &foreign_workspace, "999999999", ("priya", &foreign)).await;
    assert_eq!(missing, not_found());
    assert_eq!(
        verify_fix(&app, &foreign_workspace, &task, ("priya", &foreign)).await,
        missing
    );
    assert_eq!(read_task(&app, &priya, &task).await.1["status"], "fixed");

    // A task a run or a decision closes is never verified as a fix.
    for (kind, failure) in [
        ("connector_check", Some("branch-protection-cara")),
        ("vendor_finding", None),
        ("control_review", None),
    ] {
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO remediation_tasks
                 (workspace_id, source_kind, source_id, failure_check_id, first_failure_check_id,
                  owner_member_id, opened_by, assigned_by, severity, default_due_on, due_on)
             VALUES ($1, $2, $3, $4, $4, 'cara', 'priya', 'priya', 'high', '2030-01-02', '2030-01-02')
             RETURNING id",
        )
        .bind(&workspace)
        .bind(kind)
        .bind(format!("{kind}-source"))
        .bind(failure)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            verify_fix(&app, &workspace, &id.to_string(), ("priya", &priya)).await,
            conflict("remediation_not_eligible"),
            "{kind}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_fix_recorded_by_its_due_date_is_not_overdue_and_a_late_one_is_until_verified() {
    let pool = pool().await;
    let app = crate::app(state(pool.clone()), Path::new("unused"));
    let workspace = access::random_token().unwrap();
    let priya = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let cara = sign_in_as(
        &pool,
        &app,
        &workspace,
        "cara",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let on_time = remediation_task(&pool, &workspace, "cara").await;
    let late = check_task(&pool, &workspace, "cara").await;
    for (task, request) in [(&on_time, "on-time"), (&late, "late")] {
        let document = stored_document(&pool, &workspace, request, "cara").await;
        let (status, fixed) = record_fix(&app, &workspace, task, ("cara", &cara), document).await;
        assert_eq!(status, StatusCode::OK, "{fixed}");
    }
    // Both were due three days ago; one fix came the day before, the other came yesterday.
    for (task, fixed_days_ago) in [(&on_time, 4), (&late, 1)] {
        sqlx::query(
            "UPDATE remediation_tasks
             SET due_on = (statement_timestamp() AT TIME ZONE 'UTC')::date - 3,
                 default_due_on = (statement_timestamp() AT TIME ZONE 'UTC')::date - 3,
                 fixed_at = statement_timestamp() - make_interval(days => $3)
             WHERE workspace_id = $1 AND id = $2::bigint",
        )
        .bind(&workspace)
        .bind(task)
        .bind(fixed_days_ago)
        .execute(&pool)
        .await
        .unwrap();
    }

    assert_eq!(read_task(&app, &priya, &on_time).await.1["overdue"], false);
    assert_eq!(read_task(&app, &priya, &late).await.1["overdue"], true);
    assert_eq!(
        queued_in(&app, &priya, &on_time).await,
        [("waiting".to_owned(), "verify_fix".to_owned())]
    );
    assert_eq!(
        queued_in(&app, &priya, &late).await,
        [("overdue".to_owned(), "verify_fix".to_owned())]
    );
    assert_eq!(
        attention(&app, &priya, "overdueRemediations").await,
        [late.as_str()]
    );

    // The late fix reads overdue until it is verified.
    let (status, verified) = verify_fix(&app, &workspace, &late, ("priya", &priya)).await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(verified["overdue"], false, "{verified}");
    assert!(
        attention(&app, &priya, "overdueRemediations")
            .await
            .is_empty()
    );
}
