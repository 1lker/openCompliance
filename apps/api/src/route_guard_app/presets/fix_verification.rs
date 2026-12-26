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
    // The assignee replaces the fix after the verifier read it: a decision on the earlier fix, or on
    // none by name, is refused.
    let replacement = stored_document(&pool, &workspace, "cara-replacement", "cara").await;
    let (status, replaced) =
        record_fix(&app, &workspace, &caras, ("cara", &cara), replacement).await;
    assert_eq!(status, StatusCode::OK, "{replaced}");
    for action in ["verify", "send-back"] {
        for (read, status, error) in [
            (
                Value::Null,
                StatusCode::BAD_REQUEST,
                "expected_fixed_at_required",
            ),
            (
                fixed["fixedAt"].clone(),
                StatusCode::CONFLICT,
                "revision_changed",
            ),
        ] {
            let mut input =
                json!({"workspaceId": workspace, "memberId": "mona", "expectedFixedAt": read});
            if action == "send-back" {
                input["reason"] = json!("Read the earlier fix.");
            }
            let path = format!("/api/remediations/{caras}/{action}");
            assert_eq!(
                call(&app, Method::POST, &path, &mona, Some(input)).await,
                (status, json!({ "error": error })),
                "{action}"
            );
        }
    }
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

    // A task only a run or a decision closes is never verified as a fix.
    for (kind, failure) in [
        ("connector_check", Some("branch-protection-cara")),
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn program_management_sends_a_fix_back_with_a_reason_and_the_assignee_replaces_it() {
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
    let mut refused_cookies = Vec::new();
    for (member, role, presets) in [
        ("cara", Role::Operator, vec![Preset::Contributor]),
        ("dan", Role::Operator, vec![Preset::Contributor]),
        ("omar", Role::Operator, vec![Preset::ControlOwner]),
        ("ada", Role::Operator, vec![Preset::Administrator]),
        ("ruth", Role::Reviewer, vec![]),
        ("tara", Role::Tester, vec![]),
        ("paul", Role::Participant, vec![]),
    ] {
        let cookie = sign_in_as(&pool, &app, &workspace, member, role, &presets).await;
        refused_cookies.push((member, cookie));
    }
    let cara = refused_cookies[0].1.as_str();
    let dan = refused_cookies[1].1.as_str();
    let task = remediation_task(&pool, &workspace, "cara").await;
    sqlx::query(
        "WITH finding AS (
             INSERT INTO external_findings (workspace_id,id,title,scope,created_by_member_id,
                 tester_member_id,remediation_owner_member_id,request_id)
             VALUES ($1,'finding-cara','Weak password rule','Sign-in','priya','tara','cara','finding')
             RETURNING workspace_id,id)
         INSERT INTO external_finding_reports (workspace_id,finding_id,revision_number,
             recorded_by_member_id,request_id,assessed_on,document_reference,document_digest,summary,outcome)
         SELECT workspace_id,id,1,'tara','report','2026-02-01','report.pdf',
             'sha256:' || repeat('d',64),'Synthetic summary','finding_confirmed' FROM finding",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO external_finding_assignments (workspace_id, finding_id, member_id)
         VALUES ($1, 'finding-cara', 'tara')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let first = stored_document(&pool, &workspace, "first-fix", "cara").await;
    let second = stored_document(&pool, &workspace, "second-fix", "cara").await;

    // Nothing to send back before a fix is recorded.
    assert_eq!(
        send_back_fix(
            &app,
            &workspace,
            &task,
            ("priya", &priya),
            "Missing screenshot.",
        )
        .await,
        conflict("remediation_not_fixed")
    );

    let (status, fixed) = record_fix(&app, &workspace, &task, ("cara", cara), first).await;
    assert_eq!(status, StatusCode::OK, "{fixed}");
    assert_eq!(fixed["status"], "fixed", "{fixed}");
    assert!(queued_in(&app, cara, &task).await.is_empty());
    assert_eq!(
        queued_in(&app, &priya, &task)
            .await
            .into_iter()
            .map(|(_, action)| action)
            .collect::<Vec<_>>(),
        ["verify_fix"]
    );

    // Every role without program management is refused send-back, the assignee included.
    for (member, cookie) in &refused_cookies {
        assert_eq!(
            send_back_fix(
                &app,
                &workspace,
                &task,
                (member, cookie),
                "Wrong evidence file.",
            )
            .await,
            wrong_role(),
            "{member}"
        );
    }

    // A send-back requires a non-empty reason within TEXT_MAX and without NUL bytes.
    let too_long = "a".repeat(2001);
    for bad_reason in ["", "   ", "bad\0reason", too_long.as_str()] {
        assert_eq!(
            send_back_fix(&app, &workspace, &task, ("priya", &priya), bad_reason).await,
            (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"})),
            "{bad_reason:?}"
        );
    }

    // Program management sends the fix back with a reason: the task returns to open, history keeps
    // the returned fix and reason, and the task returns to the assignee's My work queue.
    let (status, returned) = send_back_fix(
        &app,
        &workspace,
        &task,
        ("priya", &priya),
        "  Include the updated bucket policy JSON.  ",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{returned}");
    assert_eq!(returned["status"], "open", "{returned}");
    assert_eq!(returned["fixDocument"], Value::Null, "{returned}");
    assert_eq!(returned["fixedAt"], Value::Null, "{returned}");
    assert_eq!(returned["fixedBy"], Value::Null, "{returned}");
    assert_eq!(returned["fixerMayVerify"], false, "{returned}");
    assert_eq!(returned["verifiedAt"], Value::Null, "{returned}");
    assert_eq!(returned["verifiedBy"], Value::Null, "{returned}");
    assert_eq!(returned["closedBy"], Value::Null, "{returned}");
    let history = returned["history"].as_array().unwrap();
    assert_eq!(history.len(), 2, "{returned}");
    assert_eq!(history[0]["kind"], "fixed");
    assert_eq!(history[0]["actor"]["id"], "cara");
    assert_eq!(history[0]["fixDocument"]["id"], first.to_string());
    assert_eq!(history[1]["kind"], "returned");
    assert_eq!(history[1]["actor"]["id"], "priya");
    assert_eq!(history[1]["fixDocument"]["id"], first.to_string());
    assert_eq!(
        history[1]["note"],
        "Include the updated bucket policy JSON."
    );
    assert_eq!(
        queued_in(&app, cara, &task)
            .await
            .into_iter()
            .map(|(_, action)| action)
            .collect::<Vec<_>>(),
        ["open_check"]
    );
    assert!(queued_in(&app, &priya, &task).await.is_empty());

    // Sending back again with no fix recorded is refused.
    assert_eq!(
        send_back_fix(&app, &workspace, &task, ("priya", &priya), "Again.").await,
        conflict("remediation_not_fixed")
    );

    // Non-assignees cannot record the replacement fix.
    let priya_doc = stored_document(&pool, &workspace, "priya-doc", "priya").await;
    assert_eq!(
        record_fix(&app, &workspace, &task, ("priya", &priya), priya_doc).await,
        conflict("remediation_not_assignee")
    );
    let dan_doc = stored_document(&pool, &workspace, "dan-doc", "dan").await;
    assert_eq!(
        record_fix(&app, &workspace, &task, ("dan", dan), dan_doc).await,
        not_found()
    );

    // The assignee records the replacement fix and program management verifies it.
    let (status, refixed) = record_fix(&app, &workspace, &task, ("cara", cara), second).await;
    assert_eq!(status, StatusCode::OK, "{refixed}");
    assert_eq!(refixed["status"], "fixed", "{refixed}");
    assert_eq!(refixed["fixDocument"]["id"], second.to_string());
    assert_eq!(refixed["history"].as_array().unwrap().len(), 3);
    assert_eq!(refixed["history"][2]["kind"], "fixed");
    assert_eq!(
        refixed["history"][2]["fixDocument"]["id"],
        second.to_string()
    );
    assert!(queued_in(&app, cara, &task).await.is_empty());
    assert_eq!(
        queued_in(&app, &mona, &task)
            .await
            .into_iter()
            .map(|(_, action)| action)
            .collect::<Vec<_>>(),
        ["verify_fix"]
    );

    let (status, verified) = verify_fix(&app, &workspace, &task, ("mona", &mona)).await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(verified["status"], "verified", "{verified}");
    assert_eq!(verified["closedBy"], "evidence");
    assert_eq!(verified["verifiedBy"]["id"], "mona");
    let kinds: Vec<&str> = verified["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["fixed", "returned", "fixed", "verified"]);
    assert_eq!(
        verified["history"][3]["fixDocument"]["id"],
        second.to_string()
    );

    // The assignee was told that the fix came back, and the tester that the retest can start.
    let told: Vec<(String, String, Value)> = sqlx::query_as(
        "SELECT event_kind, link_path, recipient_scope->'ids' FROM notification_events
         WHERE workspace_id = $1 ORDER BY id",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        told,
        [
            (
                "returned_for_changes".to_owned(),
                format!("/my-work?peek=remediation_task%3A{task}"),
                json!(["cara"]),
            ),
            (
                "retest_ready".to_owned(),
                "/audits/findings?finding=finding-cara".to_owned(),
                json!(["tara"]),
            ),
        ]
    );

    // The retest's result reaches who assigned the finding, not its tester nor an owner who may not open it.
    let mut report = json!({
        "workspaceId": workspace, "memberId": "tara", "requestId": "retest", "assessedOn": "2026-03-01",
        "documentReference": "retest.pdf", "documentDigest": format!("sha256:{}", "e".repeat(64)),
        "summary": "Synthetic retest", "outcome": "still_open",
    });
    let (status, body) = call(
        &app,
        Method::POST,
        "/api/external-findings/finding-cara/reports",
        &refused_cookies[5].1,
        Some(report.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let reported: (Value, Value) = sqlx::query_as(
        "SELECT payload, recipient_scope->'ids' FROM notification_events
         WHERE workspace_id = $1 AND event_kind = 'finding_reported'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        reported,
        (json!({ "outcome": "still_open" }), json!(["priya"]))
    );

    // A verified task cannot be sent back.
    assert_eq!(
        send_back_fix(
            &app,
            &workspace,
            &task,
            ("priya", &priya),
            "Too late to return.",
        )
        .await,
        conflict("remediation_conflict")
    );

    // Once the member who assigned it has left, the next report reaches those who manage the program.
    sqlx::query("DELETE FROM workspace_members WHERE workspace_id = $1 AND member_id = 'priya'")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    report["requestId"] = json!("second-retest");
    let (status, body) = call(
        &app,
        Method::POST,
        "/api/external-findings/finding-cara/reports",
        &refused_cookies[5].1,
        Some(report),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let scope: Value = sqlx::query_scalar(
        "SELECT recipient_scope FROM notification_events
         WHERE workspace_id = $1 AND event_kind = 'finding_reported' ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        scope,
        json!({ "kind": "capability", "name": "program_management" })
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_assignee_replaces_an_unverified_fix_while_other_roles_and_verified_tasks_fail() {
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
    let ada = sign_in_as(
        &pool,
        &app,
        &workspace,
        "ada",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let task = remediation_task(&pool, &workspace, "cara").await;
    let first = stored_document(&pool, &workspace, "doc-1", "cara").await;
    let second = stored_document(&pool, &workspace, "doc-2", "cara").await;
    let third = stored_document(&pool, &workspace, "doc-3", "cara").await;
    let priya_doc = stored_document(&pool, &workspace, "priya-doc", "priya").await;
    let dan_doc = stored_document(&pool, &workspace, "dan-doc", "dan").await;

    let (status, fixed) = record_fix(&app, &workspace, &task, ("cara", &cara), first).await;
    assert_eq!(status, StatusCode::OK, "{fixed}");

    // Non-assignees and unauthorized roles cannot replace the recorded fix.
    assert_eq!(
        record_fix(&app, &workspace, &task, ("priya", &priya), priya_doc).await,
        conflict("remediation_not_assignee")
    );
    assert_eq!(
        record_fix(&app, &workspace, &task, ("dan", &dan), dan_doc).await,
        not_found()
    );
    assert_eq!(
        record_fix(&app, &workspace, &task, ("ada", &ada), first).await,
        wrong_role()
    );

    // The assignee can replace the unverified fix directly; both fix documents stay in history.
    let (status, replaced) = record_fix(&app, &workspace, &task, ("cara", &cara), second).await;
    assert_eq!(status, StatusCode::OK, "{replaced}");
    assert_eq!(replaced["status"], "fixed", "{replaced}");
    assert_eq!(replaced["fixDocument"]["id"], second.to_string());
    let history = replaced["history"].as_array().unwrap();
    assert_eq!(history.len(), 2, "{replaced}");
    assert_eq!(history[0]["kind"], "fixed");
    assert_eq!(history[0]["fixDocument"]["id"], first.to_string());
    assert_eq!(history[1]["kind"], "fixed");
    assert_eq!(history[1]["fixDocument"]["id"], second.to_string());

    // Exact replay stays idempotent without adding another history entry.
    assert_eq!(
        record_fix(&app, &workspace, &task, ("cara", &cara), second).await,
        (StatusCode::OK, replaced)
    );

    // Once verified, the assignee can no longer replace the fix with another document.
    let (status, verified) = verify_fix(&app, &workspace, &task, ("priya", &priya)).await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(
        record_fix(&app, &workspace, &task, ("cara", &cara), third).await,
        conflict("remediation_conflict")
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn separation_of_duties_and_the_overdue_rule_still_hold_after_a_send_back() {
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

    // 1. Separation of duties holds on a replacement fix after send-back.
    let own = remediation_task(&pool, &workspace, "priya").await;
    let doc1 = stored_document(&pool, &workspace, "priya-doc-1", "priya").await;
    let doc2 = stored_document(&pool, &workspace, "priya-doc-2", "priya").await;
    let (status, _) = record_fix(&app, &workspace, &own, ("priya", &priya), doc1).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send_back_fix(
        &app,
        &workspace,
        &own,
        ("mona", &mona),
        "Attach the production export.",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, refixed) = record_fix(&app, &workspace, &own, ("priya", &priya), doc2).await;
    assert_eq!(status, StatusCode::OK, "{refixed}");
    assert_eq!(refixed["fixerMayVerify"], false, "{refixed}");
    assert_eq!(
        verify_fix(&app, &workspace, &own, ("priya", &priya)).await,
        conflict("remediation_self_verification")
    );
    assert!(queued_in(&app, &priya, &own).await.is_empty());
    assert_eq!(
        queued_in(&app, &mona, &own)
            .await
            .into_iter()
            .map(|(_, action)| action)
            .collect::<Vec<_>>(),
        ["verify_fix"]
    );
    let (status, verified) = verify_fix(&app, &workspace, &own, ("mona", &mona)).await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(verified["selfVerified"], false);

    // 2. Overdue rule: an on-time fix that is sent back after the due date makes the task overdue
    // again, and a late replacement fix stays overdue until verified.
    let task = check_task(&pool, &workspace, "cara").await;
    let cara_doc1 = stored_document(&pool, &workspace, "cara-doc-1", "cara").await;
    let cara_doc2 = stored_document(&pool, &workspace, "cara-doc-2", "cara").await;
    let (status, _) = record_fix(&app, &workspace, &task, ("cara", &cara), cara_doc1).await;
    assert_eq!(status, StatusCode::OK);
    sqlx::query(
        "UPDATE remediation_tasks
         SET due_on = (statement_timestamp() AT TIME ZONE 'UTC')::date - 3,
             default_due_on = (statement_timestamp() AT TIME ZONE 'UTC')::date - 3,
             fixed_at = statement_timestamp() - interval '4 days'
         WHERE workspace_id = $1 AND id = $2::bigint",
    )
    .bind(&workspace)
    .bind(&task)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(read_task(&app, &priya, &task).await.1["overdue"], false);
    assert!(
        !attention(&app, &priya, "overdueRemediations")
            .await
            .contains(&task)
    );

    let (status, returned) = send_back_fix(
        &app,
        &workspace,
        &task,
        ("priya", &priya),
        "Evidence does not show main branch rules.",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{returned}");
    assert_eq!(returned["overdue"], true, "{returned}");
    assert_eq!(
        queued_in(&app, &cara, &task).await,
        [("overdue".to_owned(), "open_check".to_owned())]
    );
    assert_eq!(
        attention(&app, &priya, "overdueRemediations").await,
        [task.as_str()]
    );

    let (status, late_replacement) =
        record_fix(&app, &workspace, &task, ("cara", &cara), cara_doc2).await;
    assert_eq!(status, StatusCode::OK, "{late_replacement}");
    assert_eq!(late_replacement["overdue"], true, "{late_replacement}");
    assert_eq!(
        queued_in(&app, &priya, &task).await,
        [("overdue".to_owned(), "verify_fix".to_owned())]
    );
    assert_eq!(
        attention(&app, &priya, "overdueRemediations").await,
        [task.as_str()]
    );
    let (status, verified) = verify_fix(&app, &workspace, &task, ("priya", &priya)).await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(verified["overdue"], false, "{verified}");
    assert!(
        attention(&app, &priya, "overdueRemediations")
            .await
            .is_empty()
    );

    // 3. Sending back a fix whose assignee left puts the reopened task back into missingOwners.
    let orphaned = remediation_task(&pool, &workspace, "cara").await;
    let cara_doc3 = stored_document(&pool, &workspace, "cara-doc-3", "cara").await;
    let (status, _) = record_fix(&app, &workspace, &orphaned, ("cara", &cara), cara_doc3).await;
    assert_eq!(status, StatusCode::OK);
    let mut tx = pool.begin().await.unwrap();
    crate::members::store::deactivate(&mut tx, &workspace, "cara", "priya")
        .await
        .ok()
        .unwrap();
    tx.commit().await.unwrap();
    assert!(
        !attention(&app, &priya, "missingOwners")
            .await
            .contains(&orphaned)
    );
    let (status, returned) = send_back_fix(
        &app,
        &workspace,
        &orphaned,
        ("priya", &priya),
        "Reassign and provide a complete export.",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{returned}");
    assert!(
        attention(&app, &priya, "missingOwners")
            .await
            .contains(&orphaned)
    );
    assert_eq!(
        queued_in(&app, &priya, &orphaned)
            .await
            .into_iter()
            .map(|(_, action)| action)
            .collect::<Vec<_>>(),
        ["assign_owner"]
    );
    // Those who manage the program are told, as nobody is there to record another fix.
    let told: Value = sqlx::query_scalar(
        "SELECT recipient_scope || payload FROM notification_events
         WHERE workspace_id = $1 AND target_id = $2 AND event_kind = 'returned_for_changes'",
    )
    .bind(&workspace)
    .bind(&orphaned)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        told,
        json!({"kind": "capability", "name": "program_management", "unassigned": true})
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn send_back_answers_another_workspace_as_missing_and_refuses_tasks_no_fix_closes() {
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

    let missing = send_back_fix(
        &app,
        &foreign_workspace,
        "999999999",
        ("priya", &foreign),
        "Not ours.",
    )
    .await;
    assert_eq!(missing, not_found());
    assert_eq!(
        send_back_fix(
            &app,
            &foreign_workspace,
            &task,
            ("priya", &foreign),
            "Not ours.",
        )
        .await,
        missing
    );
    assert_eq!(read_task(&app, &priya, &task).await.1["status"], "fixed");

    for (kind, failure) in [
        ("connector_check", Some("branch-protection-cara")),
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
            send_back_fix(
                &app,
                &workspace,
                &id.to_string(),
                ("priya", &priya),
                "Not a fix task.",
            )
            .await,
            conflict("remediation_not_eligible"),
            "{kind}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vendor_finding_fixes_are_recorded_sent_back_and_verified_by_admitted_presets() {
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
    let mut refused_cookies = Vec::new();
    for (member, role, presets) in [
        ("cara", Role::Operator, vec![Preset::Contributor]),
        ("dan", Role::Operator, vec![Preset::Contributor]),
        ("omar", Role::Operator, vec![Preset::ControlOwner]),
        ("ada", Role::Operator, vec![Preset::Administrator]),
        ("ruth", Role::Reviewer, vec![]),
        ("tara", Role::Tester, vec![]),
        ("paul", Role::Participant, vec![]),
    ] {
        let cookie = sign_in_as(&pool, &app, &workspace, member, role, &presets).await;
        refused_cookies.push((member, cookie));
    }
    let cara = refused_cookies[0].1.as_str();
    let dan = refused_cookies[1].1.as_str();
    let ada = refused_cookies[3].1.as_str();

    // Create a tiered vendor with a review finding and open a remediation task assigned to Cara.
    let (status, created_vendor) = call(
        &app,
        Method::POST,
        "/api/vendors",
        &priya,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "vendor-preset-create",
            "name": "Northwind Payroll",
            "service": "Hosted payroll",
            "ownerMemberId": "priya",
            "dataShared": "none",
            "processingRole": "processor",
            "country": "Ireland",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_vendor}");
    let vendor_id = created_vendor["vendor"]["id"].as_str().unwrap().to_owned();
    let (status, tiered) = call(
        &app,
        Method::POST,
        &format!("/api/vendors/{vendor_id}/tier"),
        &priya,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "vendor-preset-tier",
            "expectedRevision": created_vendor["vendor"]["revision"],
            "answers": {"system_access": "no", "service_dependency": "no"},
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{tiered}");
    let today: chrono::NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let (status, reviewed) = call(
        &app,
        Method::POST,
        &format!("/api/vendors/{vendor_id}/reviews"),
        &priya,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "vendor-preset-review",
            "expectedRevision": tiered["vendor"]["revision"],
            "reviewedOn": today,
            "decision": "continue",
            "findings": [{
                "title": "No breach notice window",
                "description": "The contract sets no breach notice window.",
            }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed}");
    let finding_id = reviewed["review"]["findings"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, opened) = call(
        &app,
        Method::POST,
        "/api/remediations",
        &priya,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "vendor-preset-task",
            "sourceKind": "vendor_finding",
            "sourceId": finding_id,
            "ownerMemberId": "cara",
            "severity": "high",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{opened}");
    let task = opened["id"].as_str().unwrap().to_owned();

    let first = stored_document(&pool, &workspace, "vendor-fix-1", "cara").await;
    let second = stored_document(&pool, &workspace, "vendor-fix-2", "cara").await;
    let priya_doc = stored_document(&pool, &workspace, "priya-vendor-doc", "priya").await;
    let dan_doc = stored_document(&pool, &workspace, "dan-vendor-doc", "dan").await;

    // Non-assignees and unadmitted presets cannot record a vendor finding fix.
    assert_eq!(
        record_fix(&app, &workspace, &task, ("priya", &priya), priya_doc).await,
        conflict("remediation_not_assignee")
    );
    assert_eq!(
        record_fix(&app, &workspace, &task, ("dan", dan), dan_doc).await,
        not_found()
    );
    assert_eq!(
        record_fix(&app, &workspace, &task, ("ada", ada), first).await,
        wrong_role()
    );

    // Assignee records the fix; non-managers are refused verify and send-back.
    let (status, fixed) = record_fix(&app, &workspace, &task, ("cara", cara), first).await;
    assert_eq!(status, StatusCode::OK, "{fixed}");
    assert_eq!(fixed["status"], "fixed", "{fixed}");
    assert!(queued_in(&app, cara, &task).await.is_empty());
    assert_eq!(
        queued_in(&app, &priya, &task)
            .await
            .into_iter()
            .map(|(_, action)| action)
            .collect::<Vec<_>>(),
        ["verify_fix"]
    );
    for (member, cookie) in &refused_cookies {
        assert_eq!(
            verify_fix(&app, &workspace, &task, (member, cookie)).await,
            wrong_role(),
            "verify {member}"
        );
        assert_eq!(
            send_back_fix(
                &app,
                &workspace,
                &task,
                (member, cookie),
                "Need signed addendum.",
            )
            .await,
            wrong_role(),
            "send-back {member}"
        );
    }

    // Program management sends back; assignee replaces fix; another manager verifies it.
    let (status, returned) = send_back_fix(
        &app,
        &workspace,
        &task,
        ("priya", &priya),
        "Attach the countersigned breach notice clause.",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{returned}");
    assert_eq!(returned["status"], "open", "{returned}");
    assert_eq!(
        queued_in(&app, cara, &task)
            .await
            .into_iter()
            .map(|(_, action)| action)
            .collect::<Vec<_>>(),
        ["open_check"]
    );
    assert!(queued_in(&app, &priya, &task).await.is_empty());

    let (status, refixed) = record_fix(&app, &workspace, &task, ("cara", cara), second).await;
    assert_eq!(status, StatusCode::OK, "{refixed}");
    assert_eq!(refixed["status"], "fixed", "{refixed}");
    let (status, verified) = verify_fix(&app, &workspace, &task, ("mona", &mona)).await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(verified["status"], "verified", "{verified}");
    assert_eq!(verified["closedBy"], "evidence", "{verified}");
    assert_eq!(verified["verifiedBy"]["id"], "mona", "{verified}");
    assert_eq!(verified["selfVerified"], false, "{verified}");
    assert!(queued_in(&app, &mona, &task).await.is_empty());
}
