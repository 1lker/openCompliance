use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn ian99_full_success_flow_audit_nonconformity_review_and_engagement_selection() {
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let priya = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let marcus = sign_in_as(&pool, &app, &workspace, "marcus", Role::Operator, &[]).await;
    let ines = sign_in_as(&pool, &app, &workspace, "ines", Role::Reviewer, &[]).await;
    let today = today(&pool).await;

    let control_id = create_control(
        &app,
        &workspace,
        ("priya", &priya),
        "priya",
        days_ahead(today, 90),
        "ctrl-access",
        "Quarterly access review",
    )
    .await;

    // 1. Plan internal audit, complete it via revision 2, and record a finding.
    let (status, created_audit) = post(
        &app,
        "/api/internal-audits",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "audit-1",
            "title": "ISO 27001 Clause 9.2 Internal Audit",
            "scope": "Access control and change management processes",
            "criteria": "ISO/IEC 27001:2022 clauses 9.2 and A.5.18",
            "frameworkCodes": ["iso-iec-27001:2022"],
            "plannedDate": days_ago(today, 10),
            "auditorName": "Nadia Okafor",
            "auditorAffiliation": "Independent Assurance",
            "independenceNote": "External auditor with no ownership of audited controls.",
            "auditedControlIds": [&control_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_audit}");
    let audit_id = created_audit["audit"]["id"].as_str().unwrap().to_owned();
    assert_eq!(created_audit["audit"]["status"], "planned");
    assert_eq!(created_audit["audit"]["revision"], 1);

    let (status, completed_audit) = post(
        &app,
        &format!("/api/internal-audits/{audit_id}/revisions"),
        &priya,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "audit-1-rev2",
            "title": "ISO 27001 Clause 9.2 Internal Audit",
            "scope": "Access control and change management processes",
            "criteria": "ISO/IEC 27001:2022 clauses 9.2 and A.5.18",
            "frameworkCodes": ["iso-iec-27001:2022"],
            "plannedDate": days_ago(today, 10),
            "status": "completed",
            "auditorName": "Nadia Okafor",
            "auditorAffiliation": "Independent Assurance",
            "independenceNote": "External auditor with no ownership of audited controls.",
            "auditedControlIds": [&control_id],
            "auditDate": days_ago(today, 8),
            "areasCovered": "Production access reviews and approval workflows",
            "evidenceReviewed": "Q4 access review log and PR approval history",
            "summary": "One minor nonconformity identified on access review timeliness."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{completed_audit}");
    assert_eq!(completed_audit["audit"]["status"], "completed");
    assert_eq!(completed_audit["audit"]["revision"], 2);

    let (status, with_finding) = post(
        &app,
        &format!("/api/internal-audits/{audit_id}/findings"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "finding-1",
            "grade": "minor_nonconformity",
            "title": "Access review signed off late",
            "description": "Quarterly access review completed 12 days after deadline.",
            "controlId": &control_id,
            "clauseRef": "A.5.18"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{with_finding}");
    let finding_id = with_finding["audit"]["findings"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. Raise nonconformity from the internal audit finding; default due date = discoveredOn + 30 (high).
    let discovered = days_ago(today, 5);
    let (status, nc_created) = post(
        &app,
        "/api/nonconformities",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-1",
            "sourceKind": "internal_audit",
            "internalAuditId": &audit_id,
            "internalAuditFindingId": &finding_id,
            "controlId": &control_id,
            "title": "Late quarterly access review",
            "description": "Access review sign-off missed SLA.",
            "correction": "Completed immediate account audit.",
            "rootCause": "No automated pre-due escalation.",
            "correctiveAction": "Enable automated 14-day escalation reminders.",
            "severity": "high",
            "ownerMemberId": "priya",
            "discoveredOn": discovered
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{nc_created}");
    let nc_id = nc_created["nonconformity"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        nc_created["nonconformity"]["dueOn"],
        json!(days_ahead(discovered, 30))
    );
    assert!(nc_created["nonconformity"]["remediationTaskId"].is_string());

    // Cannot close directly through revision endpoint without effectiveness review.
    let (status, refused_close) = post(
        &app,
        &format!("/api/nonconformities/{nc_id}/revisions"),
        &priya,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-1-direct-close",
            "title": "Late quarterly access review",
            "description": "Access review sign-off missed SLA.",
            "correction": "Completed immediate account audit.",
            "rootCause": "No automated pre-due escalation.",
            "correctiveAction": "Enable automated 14-day escalation reminders.",
            "ownerMemberId": "priya",
            "dueOn": days_ahead(discovered, 30),
            "controlId": &control_id,
            "status": "closed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused_close}");
    assert_eq!(refused_close["error"], "effectiveness_review_required");

    // Same-person (owner) effectiveness review is strictly refused (Acceptance 3).
    let (status, self_review) = post(
        &app,
        &format!("/api/nonconformities/{nc_id}/effectiveness-reviews"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "eff-self",
            "reviewedOn": today,
            "outcome": "effective",
            "notes": "Self-verification attempt must fail."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{self_review}");
    assert_eq!(self_review["error"], "same_person_effectiveness_review");

    // Independent non-owner (marcus) records not_effective (stays open), then effective (closes).
    let (status, not_eff) = post(
        &app,
        &format!("/api/nonconformities/{nc_id}/effectiveness-reviews"),
        &marcus,
        json!({
            "workspaceId": workspace,
            "memberId": "marcus",
            "requestId": "eff-1",
            "reviewedOn": today,
            "outcome": "not_effective",
            "notes": "Escalation rule not yet tested end to end."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{not_eff}");
    assert_eq!(not_eff["nonconformity"]["status"], "open");

    let (status, closed_nc) = post(
        &app,
        &format!("/api/nonconformities/{nc_id}/effectiveness-reviews"),
        &marcus,
        json!({
            "workspaceId": workspace,
            "memberId": "marcus",
            "requestId": "eff-2",
            "reviewedOn": today,
            "outcome": "effective",
            "notes": "Verified automated reminders fired on dry-run schedule."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{closed_nc}");
    assert_eq!(closed_nc["nonconformity"]["status"], "closed");
    assert_eq!(
        closed_nc["nonconformity"]["effectivenessReviews"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // Linked remediation_tasks row is verified and closed by marcus.
    let task_id = closed_nc["nonconformity"]["remediationTaskId"]
        .as_str()
        .unwrap()
        .parse::<i64>()
        .unwrap();
    let verified_by: Option<String> = sqlx::query_scalar(
        "SELECT verified_by FROM remediation_tasks WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(task_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(verified_by.as_deref(), Some("marcus"));

    // 3. Hold a management review listing the audit and nonconformity; test Acc 1 gate.
    let (status, draft_review) = post(
        &app,
        "/api/management-reviews",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "mr-1",
            "title": "Q4 ISMS Management Review",
            "reviewDate": today,
            "attendees": [
                { "memberId": "priya", "name": "Priya Shah", "roleTitle": "ISMS Manager" },
                { "memberId": "marcus", "name": "Marcus Lee", "roleTitle": "Executive Sponsor" }
            ],
            "inputs": [
                { "key": "prior_actions", "status": "addressed", "summary": "Closed prior actions." }
            ],
            "internalAuditIds": [&audit_id],
            "nonconformityIds": [&nc_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{draft_review}");
    let review_id = draft_review["review"]["id"].as_str().unwrap().to_owned();
    assert_eq!(draft_review["review"]["pendingCount"], 7);

    // Attempting completion while required inputs are pending is refused (Acceptance 1).
    let (status, incomplete) = post(
        &app,
        &format!("/api/management-reviews/{review_id}/complete"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "mr-1-complete-early",
            "expectedRevision": 1
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{incomplete}");
    assert_eq!(incomplete["error"], "management_review_inputs_incomplete");
    assert_eq!(incomplete["missingInputKeys"].as_array().unwrap().len(), 7);

    // Marking an input not_applicable without a reason is rejected (400).
    let (status, _) = post(
        &app,
        &format!("/api/management-reviews/{review_id}/revisions"),
        &priya,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "mr-1-bad-na",
            "title": "Q4 ISMS Management Review",
            "reviewDate": today,
            "attendees": [{ "memberId": "priya", "name": "Priya Shah", "roleTitle": "ISMS Manager" }],
            "inputs": [{ "key": "supplier_security", "status": "not_applicable" }]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Address all 8 inputs (7 addressed + 1 N/A with reason), record decisions, add action, complete.
    let (status, revised_review) = post(
        &app,
        &format!("/api/management-reviews/{review_id}/revisions"),
        &priya,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "mr-1-rev2",
            "title": "Q4 ISMS Management Review",
            "reviewDate": today,
            "attendees": [
                { "memberId": "priya", "name": "Priya Shah", "roleTitle": "ISMS Manager" },
                { "memberId": "marcus", "name": "Marcus Lee", "roleTitle": "Executive Sponsor" }
            ],
            "inputs": complete_inputs_json(),
            "decisions": [
                { "category": "continual_improvement", "summary": "Expand automated access checks." },
                { "category": "resource_allocation", "summary": "Fund Q1 internal audit support." }
            ],
            "summary": "Leadership reviewed audit results and confirmed corrective action closure.",
            "internalAuditIds": [&audit_id],
            "nonconformityIds": [&nc_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised_review}");
    assert_eq!(revised_review["review"]["pendingCount"], 0);

    let (status, with_action) = post(
        &app,
        &format!("/api/management-reviews/{review_id}/actions"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "mr-action-1",
            "title": "Schedule Q1 follow-up audit",
            "ownerMemberId": "marcus",
            "dueOn": days_ahead(today, 30)
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{with_action}");
    let action_id = with_action["review"]["actions"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, completed_action) = post(
        &app,
        &format!("/api/management-reviews/{review_id}/actions/{action_id}/complete"),
        &priya,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{completed_action}");
    assert_eq!(
        completed_action["review"]["actions"][0]["status"],
        "completed"
    );

    let (status, completed_review) = post(
        &app,
        &format!("/api/management-reviews/{review_id}/complete"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "mr-1-complete",
            "expectedRevision": 4
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{completed_review}");
    assert_eq!(completed_review["review"]["status"], "completed");

    // Completed management review cannot be revised further.
    let (status, already_done) = post(
        &app,
        &format!("/api/management-reviews/{review_id}/revisions"),
        &priya,
        json!({
            "expectedRevision": 5,
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "mr-1-rev4",
            "title": "Q4 ISMS Management Review",
            "reviewDate": today,
            "attendees": [{ "memberId": "priya", "name": "Priya Shah", "roleTitle": "ISMS Manager" }],
            "inputs": complete_inputs_json()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{already_done}");
    assert_eq!(already_done["error"], "management_review_completed");

    // 4. Select all three records for an audit engagement and verify detail + handoff export.
    let (status, eng) = post(
        &app,
        "/api/audit-engagements",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "eng-gov-1",
            "title": "ISO 27001 Surveillance Audit",
            "reviewerMemberId": "ines",
            "periodFrom": days_ago(today, 30),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 30),
            "selections": [],
            "internalAuditIds": [&audit_id],
            "managementReviewIds": [&review_id],
            "nonconformityIds": [&nc_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng}");
    let eng_id = eng["id"].as_str().unwrap().to_owned();

    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/release"),
        &priya,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Re-adding the same 3 records via /evidence is idempotent (200 OK).
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/evidence"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "internalAuditIds": [&audit_id],
            "managementReviewIds": [&review_id],
            "nonconformityIds": [&nc_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Reviewer reads engagement detail and sees all three pinned records.
    let (status, detail) = get(&app, &format!("/api/audit-engagements/{eng_id}"), &ines).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["internalAudits"][0]["id"], audit_id);
    assert_eq!(detail["managementReviews"][0]["id"], review_id);
    assert_eq!(detail["nonconformities"][0]["id"], nc_id);

    // Signed handoff export carries all three pinned governance sections.
    let (status, handoff) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/export"),
        &ines,
        json!({ "workspaceId": workspace, "memberId": "ines" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{handoff}");
    assert_eq!(handoff["internalAudits"][0]["id"], audit_id);
    assert_eq!(handoff["managementReviews"][0]["id"], review_id);
    assert_eq!(handoff["nonconformities"][0]["id"], nc_id);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn internal_audit_independence_warning_requires_acknowledgement_and_clears_when_resolved() {
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let priya = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let today = today(&pool).await;

    let owned_control = create_control(
        &app,
        &workspace,
        ("priya", &priya),
        "priya",
        days_ahead(today, 90),
        "ctrl-owned",
        "Change approval control",
    )
    .await;

    // Auditor is owner of audited control without acknowledgement reason -> 409 warning (Acc 2).
    let (status, conflict) = post(
        &app,
        "/api/internal-audits",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "audit-conflict-refused",
            "title": "Change Control Internal Audit",
            "scope": "Change approvals",
            "criteria": "ISO 27001 A.8.32",
            "plannedDate": today,
            "auditorMemberId": "priya",
            "auditorName": "Priya Shah",
            "independenceNote": "Small team review",
            "auditedControlIds": [&owned_control]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(
        conflict["error"],
        "independence_warning_acknowledgement_required"
    );
    assert_eq!(
        conflict["conflictedControls"][0]["controlId"],
        owned_control
    );

    // Providing an acknowledgement reason records the conflict acknowledgement.
    let (status, created) = post(
        &app,
        "/api/internal-audits",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "audit-conflict-ack",
            "title": "Change Control Internal Audit",
            "scope": "Change approvals",
            "criteria": "ISO 27001 A.8.32",
            "plannedDate": today,
            "auditorMemberId": "priya",
            "auditorName": "Priya Shah",
            "independenceNote": "Small team review",
            "independenceConflictReason": "External reviewer will co-sign working papers.",
            "auditedControlIds": [&owned_control]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let audit_id = created["audit"]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        created["audit"]["independenceConflictControlIds"],
        json!([owned_control])
    );
    assert_eq!(
        created["audit"]["independenceConflictReason"],
        "External reviewer will co-sign working papers."
    );
    assert!(created["audit"]["independenceAcknowledgedAt"].is_string());

    // Revising to an independent external auditor clears the conflict and acknowledgement fields.
    let (status, cleared) = post(
        &app,
        &format!("/api/internal-audits/{audit_id}/revisions"),
        &priya,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "audit-conflict-cleared",
            "title": "Change Control Internal Audit",
            "scope": "Change approvals",
            "criteria": "ISO 27001 A.8.32",
            "plannedDate": today,
            "status": "planned",
            "auditorName": "Nadia Okafor",
            "independenceNote": "Assigned independent external auditor.",
            "independenceConflictReason": "Stale reason must be cleared when conflict disappears.",
            "auditedControlIds": [&owned_control]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{cleared}");
    assert_eq!(
        cleared["audit"]["independenceConflictControlIds"],
        json!([])
    );
    assert!(cleared["audit"]["independenceConflictReason"].is_null());
    assert!(cleared["audit"]["independenceAcknowledgedAt"].is_null());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn completed_internal_audit_locks_status_and_preserves_completer_attribution() {
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let op_a = sign_in_as(&pool, &app, &workspace, "op-a", Role::Operator, &[]).await;
    let op_b = sign_in_as(&pool, &app, &workspace, "op-b", Role::Operator, &[]).await;
    let today = today(&pool).await;

    // Operator A creates an internal audit and completes it.
    let (status, created) = post(
        &app,
        "/api/internal-audits",
        &op_a,
        json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "ia-lock-1",
            "title": "Annual Clause 9.2 Audit",
            "scope": "Production change and access controls",
            "criteria": "ISO/IEC 27001:2022 clause 9.2",
            "plannedDate": days_ago(today, 5),
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent external auditor."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let audit_id = created["audit"]["id"].as_str().unwrap().to_owned();

    let (status, completed) = post(
        &app,
        &format!("/api/internal-audits/{audit_id}/revisions"),
        &op_a,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "ia-lock-complete",
            "title": "Annual Clause 9.2 Audit",
            "scope": "Production change and access controls",
            "criteria": "ISO/IEC 27001:2022 clause 9.2",
            "plannedDate": days_ago(today, 5),
            "status": "completed",
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent external auditor.",
            "auditDate": days_ago(today, 2),
            "areasCovered": "Access reviews and deployment pipelines",
            "evidenceReviewed": "Q4 access review export and PR approvals",
            "summary": "Initial completed audit summary."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{completed}");
    assert_eq!(completed["audit"]["status"], "completed");
    assert_eq!(completed["audit"]["completedBy"]["id"], "op-a");
    let completed_at = completed["audit"]["completedAt"].clone();
    assert!(completed_at.is_string(), "{completed}");
    let completed_rev = completed["audit"]["revision"].as_i64().unwrap();

    // Operator B attempting to revert status to in_progress is refused with 409 internal_audit_completed.
    let (status, revert_attempt) = post(
        &app,
        &format!("/api/internal-audits/{audit_id}/revisions"),
        &op_b,
        json!({
            "expectedRevision": completed_rev,
            "workspaceId": workspace,
            "memberId": "op-b",
            "requestId": "ia-lock-revert",
            "title": "Annual Clause 9.2 Audit",
            "scope": "Production change and access controls",
            "criteria": "ISO/IEC 27001:2022 clause 9.2",
            "plannedDate": days_ago(today, 5),
            "status": "in_progress",
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent external auditor.",
            "auditDate": days_ago(today, 2),
            "areasCovered": "Access reviews and deployment pipelines",
            "evidenceReviewed": "Q4 access review export and PR approvals",
            "summary": "Attempting to reopen completed audit."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{revert_attempt}");
    assert_eq!(revert_attempt["error"], "internal_audit_completed");

    // Operator B attempting to revise a completed audit while keeping status == completed is also refused.
    let (status, edit_attempt) = post(
        &app,
        &format!("/api/internal-audits/{audit_id}/revisions"),
        &op_b,
        json!({
            "expectedRevision": completed_rev,
            "workspaceId": workspace,
            "memberId": "op-b",
            "requestId": "ia-lock-edit",
            "title": "Annual Clause 9.2 Audit",
            "scope": "Production change and access controls",
            "criteria": "ISO/IEC 27001:2022 clause 9.2",
            "plannedDate": days_ago(today, 5),
            "status": "completed",
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent external auditor.",
            "auditDate": days_ago(today, 2),
            "areasCovered": "Access reviews and deployment pipelines",
            "evidenceReviewed": "Q4 access review export and PR approvals",
            "summary": "Edited summary after completion."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{edit_attempt}");
    assert_eq!(edit_attempt["error"], "internal_audit_completed");

    // Re-read IA and verify completion attribution and summary remained intact.
    let (status, reread) = get(&app, &format!("/api/internal-audits/{audit_id}"), &op_a).await;
    assert_eq!(status, StatusCode::OK, "{reread}");
    assert_eq!(reread["audit"]["status"], "completed");
    assert_eq!(reread["audit"]["revision"], completed_rev);
    assert_eq!(reread["audit"]["completedBy"]["id"], "op-a");
    assert_eq!(reread["audit"]["completedAt"], completed_at);
    assert_eq!(
        reread["audit"]["summary"],
        "Initial completed audit summary."
    );

    // Operator B records a finding: succeeds (201), increments revision, and preserves op-a's completion attribution.
    let (status, with_finding) = post(
        &app,
        &format!("/api/internal-audits/{audit_id}/findings"),
        &op_b,
        json!({
            "workspaceId": workspace,
            "memberId": "op-b",
            "requestId": "ia-lock-finding-1",
            "grade": "minor_nonconformity",
            "title": "Late access review sign-off",
            "description": "Recorded after audit completion by another operator."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{with_finding}");
    assert_eq!(
        with_finding["audit"]["revision"],
        completed_rev + 1,
        "{with_finding}"
    );
    assert_eq!(with_finding["audit"]["status"], "completed");
    assert_eq!(
        with_finding["audit"]["completedBy"]["id"], "op-a",
        "{with_finding}"
    );
    assert_eq!(
        with_finding["audit"]["completedAt"], completed_at,
        "{with_finding}"
    );
    assert_eq!(
        with_finding["audit"]["findings"].as_array().unwrap().len(),
        1
    );

    let (status, final_read) = get(&app, &format!("/api/internal-audits/{audit_id}"), &op_a).await;
    assert_eq!(status, StatusCode::OK, "{final_read}");
    assert_eq!(final_read["audit"]["revision"], completed_rev + 1);
    assert_eq!(final_read["audit"]["completedBy"]["id"], "op-a");
    assert_eq!(final_read["audit"]["completedAt"], completed_at);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn governance_revision_summaries_return_per_revision_link_ids_and_respect_reviewer_scope() {
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let priya = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let ines = sign_in_as(&pool, &app, &workspace, "ines", Role::Reviewer, &[]).await;
    let today = today(&pool).await;

    let ctrl1 = create_control(
        &app,
        &workspace,
        ("priya", &priya),
        "priya",
        days_ahead(today, 90),
        "rev-links-ctrl-1",
        "Access review control",
    )
    .await;
    let ctrl2 = create_control(
        &app,
        &workspace,
        ("priya", &priya),
        "priya",
        days_ahead(today, 90),
        "rev-links-ctrl-2",
        "Change approval control",
    )
    .await;

    let mut scope_ids = Vec::new();
    for (req, name) in [
        ("rev-links-scope-1", "Checkout"),
        ("rev-links-scope-2", "Ledger"),
    ] {
        let (status, body) = post(
            &app,
            "/api/program/scope",
            &priya,
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": req,
                "kind": "system",
                "name": name,
                "description": "Synthetic scope entry"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        scope_ids.push(body["entry"]["id"].as_str().unwrap().to_owned());
    }

    // Internal audit rev 1 links ctrl1 and scope1; rev 2 changes only links to [ctrl1, ctrl2] and [scope2].
    let (status, audit1_res) = post(
        &app,
        "/api/internal-audits",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "rev-links-ia-1",
            "title": "Primary Internal Audit",
            "scope": "Core production services",
            "criteria": "ISO/IEC 27001:2022 clause 9.2",
            "plannedDate": today,
            "auditorName": "Nadia Okafor",
            "independenceNote": "External auditor.",
            "auditedControlIds": [&ctrl1],
            "scopeEntryIds": [&scope_ids[0]]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{audit1_res}");
    let audit1_id = audit1_res["audit"]["id"].as_str().unwrap().to_owned();

    let (status, audit1_rev2) = post(
        &app,
        &format!("/api/internal-audits/{audit1_id}/revisions"),
        &priya,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "rev-links-ia-1-r2",
            "title": "Primary Internal Audit",
            "scope": "Core production services",
            "criteria": "ISO/IEC 27001:2022 clause 9.2",
            "plannedDate": today,
            "status": "planned",
            "auditorName": "Nadia Okafor",
            "independenceNote": "External auditor.",
            "auditedControlIds": [&ctrl1, &ctrl2],
            "scopeEntryIds": [&scope_ids[1]]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{audit1_rev2}");

    let (status, ia_revs) = get(
        &app,
        &format!("/api/internal-audits/{audit1_id}/revisions"),
        &priya,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ia_revs}");
    let revs = ia_revs["revisions"].as_array().unwrap();
    assert_eq!(revs.len(), 2, "{ia_revs}");
    assert_eq!(revs[0]["revision"], 2);
    assert_eq!(revs[0]["auditedControlIds"], json!([&ctrl1, &ctrl2]));
    assert_eq!(revs[0]["scopeEntryIds"], json!([&scope_ids[1]]));
    assert_eq!(revs[1]["revision"], 1);
    assert_eq!(revs[1]["auditedControlIds"], json!([&ctrl1]));
    assert_eq!(revs[1]["scopeEntryIds"], json!([&scope_ids[0]]));

    // Second internal audit and two corrective actions for management review link diffs and scope filtering.
    let (status, audit2_res) = post(
        &app,
        "/api/internal-audits",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "rev-links-ia-2",
            "title": "Unshared Internal Audit",
            "scope": "Internal tooling",
            "criteria": "ISO/IEC 27001:2022 clause 9.2",
            "plannedDate": today,
            "auditorName": "Nadia Okafor",
            "independenceNote": "External auditor."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{audit2_res}");
    let audit2_id = audit2_res["audit"]["id"].as_str().unwrap().to_owned();

    let mut nc_ids = Vec::new();
    for (req, title) in [
        ("rev-links-nc-1", "Shared Corrective Action"),
        ("rev-links-nc-2", "Unshared Corrective Action"),
    ] {
        let (status, nc_res) = post(
            &app,
            "/api/nonconformities",
            &priya,
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": req,
                "sourceKind": "incident",
                "title": title,
                "description": "Synthetic gap",
                "severity": "medium",
                "ownerMemberId": "priya"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{nc_res}");
        nc_ids.push(nc_res["nonconformity"]["id"].as_str().unwrap().to_owned());
    }

    // Management review rev 1 links [audit1] and [nc1]; rev 2 changes only links to [audit1, audit2] and [nc1, nc2].
    let (status, mr_res) = post(
        &app,
        "/api/management-reviews",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "rev-links-mr-1",
            "title": "Q4 Management Review",
            "reviewDate": today,
            "attendees": [{ "memberId": "priya", "name": "Priya", "roleTitle": "ISMS Manager" }],
            "inputs": complete_inputs_json(),
            "internalAuditIds": [&audit1_id],
            "nonconformityIds": [&nc_ids[0]]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mr_res}");
    let mr_id = mr_res["review"]["id"].as_str().unwrap().to_owned();

    let (status, mr_rev2) = post(
        &app,
        &format!("/api/management-reviews/{mr_id}/revisions"),
        &priya,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "rev-links-mr-1-r2",
            "title": "Q4 Management Review",
            "reviewDate": today,
            "attendees": [{ "memberId": "priya", "name": "Priya", "roleTitle": "ISMS Manager" }],
            "inputs": complete_inputs_json(),
            "internalAuditIds": [&audit1_id, &audit2_id],
            "nonconformityIds": [&nc_ids[0], &nc_ids[1]]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mr_rev2}");

    let (status, mr_revs_op) = get(
        &app,
        &format!("/api/management-reviews/{mr_id}/revisions"),
        &priya,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{mr_revs_op}");
    let op_revs = mr_revs_op["revisions"].as_array().unwrap();
    assert_eq!(op_revs.len(), 2, "{mr_revs_op}");
    assert_eq!(op_revs[0]["revision"], 2);
    assert_eq!(
        op_revs[0]["internalAuditIds"],
        json!([&audit1_id, &audit2_id])
    );
    assert_eq!(
        op_revs[0]["nonconformityIds"],
        json!([&nc_ids[0], &nc_ids[1]])
    );
    assert_eq!(op_revs[1]["revision"], 1);
    assert_eq!(op_revs[1]["internalAuditIds"], json!([&audit1_id]));
    assert_eq!(op_revs[1]["nonconformityIds"], json!([&nc_ids[0]]));

    // Pin the review, audit1, and nc1 (leaving audit2 and nc2 unshared) for reviewer ines.
    let (status, eng) = post(
        &app,
        "/api/audit-engagements",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "rev-links-eng",
            "title": "Scoped Link Check",
            "reviewerMemberId": "ines",
            "periodFrom": days_ago(today, 10),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 10),
            "selections": [],
            "internalAuditIds": [&audit1_id],
            "managementReviewIds": [&mr_id],
            "nonconformityIds": [&nc_ids[0]]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng}");
    let eng_id = eng["id"].as_str().unwrap().to_owned();
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/release"),
        &priya,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, mr_revs_rev) = get(
        &app,
        &format!("/api/management-reviews/{mr_id}/revisions"),
        &ines,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{mr_revs_rev}");
    let rev_rows = mr_revs_rev["revisions"].as_array().unwrap();
    assert_eq!(rev_rows.len(), 2, "{mr_revs_rev}");
    assert_eq!(rev_rows[0]["internalAuditIds"], json!([&audit1_id]));
    assert_eq!(rev_rows[0]["nonconformityIds"], json!([&nc_ids[0]]));
    assert_eq!(rev_rows[1]["internalAuditIds"], json!([&audit1_id]));
    assert_eq!(rev_rows[1]["nonconformityIds"], json!([&nc_ids[0]]));

    let (status, mr_list_rev) = get(&app, "/api/management-reviews", &ines).await;
    assert_eq!(status, StatusCode::OK, "{mr_list_rev}");
    assert_eq!(
        mr_list_rev["reviews"][0]["internalAuditIds"],
        json!([&audit1_id])
    );
    assert_eq!(
        mr_list_rev["reviews"][0]["nonconformityIds"],
        json!([&nc_ids[0]])
    );
}
