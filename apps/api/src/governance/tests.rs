//! Router-level integration tests for IAN-99 (internal audits, management reviews,
//! nonconformities/corrective actions, engagement pinning, exception-noted conversion,
//! Overview/My work overdue surfacing, and permission boundaries).

use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{Days, NaiveDate};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::Preset,
    control_register::TODAY_UTC,
};

const ORIGIN: &str = "http://127.0.0.1:3000";

async fn pool() -> PgPool {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    pool
}

fn signed_app(pool: &PgPool) -> Router {
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    crate::handoff_package::signed_app(state, Path::new("unused"))
}

async fn raw_call(
    app: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>, bool) {
    let mut request = Request::builder().method(method).uri(path);
    if body.is_some() {
        request = request
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/json");
    }
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let request = request
        .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let is_zip = response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|value| value == "application/zip");
    let bytes = to_bytes(response.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, bytes, is_zip)
}

async fn call(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, bytes, is_zip) = raw_call(app, method, path, Some(cookie), body).await;
    if is_zip {
        return (status, crate::handoff_package::test_support::unpack(&bytes));
    }
    let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

async fn get(app: &Router, path: &str, cookie: &str) -> (StatusCode, Value) {
    call(app, Method::GET, path, cookie, None).await
}

async fn post(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    call(app, Method::POST, path, cookie, Some(body)).await
}

async fn put(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    call(app, Method::PUT, path, cookie, Some(body)).await
}

async fn today(pool: &PgPool) -> NaiveDate {
    sqlx::query_scalar(&format!("SELECT {TODAY_UTC}"))
        .fetch_one(pool)
        .await
        .unwrap()
}

fn days_ago(day: NaiveDate, days: u64) -> NaiveDate {
    day.checked_sub_days(Days::new(days)).unwrap()
}

fn days_ahead(day: NaiveDate, days: u64) -> NaiveDate {
    day.checked_add_days(Days::new(days)).unwrap()
}

async fn sign_in_as(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    role: Role,
    presets: &[Preset],
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    if !presets.is_empty() {
        sqlx::query(
            "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(workspace)
        .bind(member)
        .bind(presets)
        .execute(pool)
        .await
        .unwrap();
    }
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn create_control(
    app: &Router,
    workspace: &str,
    (actor, cookie): (&str, &str),
    owner: &str,
    next_review_on: NaiveDate,
    request_id: &str,
    title: &str,
) -> String {
    let (status, body) = post(
        app,
        "/api/controls",
        cookie,
        json!({
            "workspaceId": workspace,
            "memberId": actor,
            "requestId": request_id,
            "title": title,
            "objective": "Synthetic objective for internal audit test",
            "scope": "Synthetic scope",
            "ownerMemberId": owner,
            "applicability": "applicable",
            "nextReviewOn": next_review_on
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["control"]["id"].as_str().unwrap().to_owned()
}

fn complete_inputs_json() -> Value {
    json!([
        { "key": "prior_actions", "status": "addressed", "summary": "All prior actions reviewed." },
        { "key": "context_and_scope_changes", "status": "addressed", "summary": "Scope unchanged." },
        { "key": "performance_and_control_health", "status": "addressed", "summary": "Controls monitored." },
        { "key": "incidents_and_exercises", "status": "addressed", "summary": "Zero major incidents." },
        { "key": "audit_results_and_nonconformities", "status": "addressed", "summary": "Internal audit and closed nonconformity reviewed." },
        { "key": "risk_assessment_and_exceptions", "status": "addressed", "summary": "Risk register current." },
        { "key": "supplier_security", "status": "not_applicable", "notApplicableReason": "No new critical suppliers onboarded in period." },
        { "key": "stakeholder_feedback_and_improvement", "status": "addressed", "summary": "Approved continuous improvement priorities." }
    ])
}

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
            "expectedRevision": 2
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
            "expectedRevision": 3,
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
async fn auditor_exception_noted_disposition_converts_into_linked_nonconformity() {
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let priya = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let ines = sign_in_as(&pool, &app, &workspace, "ines", Role::Reviewer, &[]).await;
    let today = today(&pool).await;

    // Insert two checks (one passed, one failed) within the engagement period.
    for (check_id, title, status_val) in [
        ("chk-pass", "Branch protection enabled", "passed"),
        ("chk-fail", "Production change approval", "failed"),
    ] {
        sqlx::query(
            "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
             VALUES ($1, $2, $3, 'Synthetic check', 'northwind/api', statement_timestamp(), $4::check_status, 'rule')",
        )
        .bind(&workspace)
        .bind(check_id)
        .bind(title)
        .bind(status_val)
        .execute(&pool)
        .await
        .unwrap();
    }

    let (_, pass_rev) = get(&app, "/api/checks/chk-pass/review", &priya).await;
    let (_, fail_rev) = get(&app, "/api/checks/chk-fail/review", &priya).await;
    let pass_sel = json!({
        "kind": "check",
        "checkId": "chk-pass",
        "evidenceRevisionDigest": pass_rev["evidenceRevisionDigest"]
    });
    let fail_sel = json!({
        "kind": "check",
        "checkId": "chk-fail",
        "evidenceRevisionDigest": fail_rev["evidenceRevisionDigest"]
    });

    let (status, eng) = post(
        &app,
        "/api/audit-engagements",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "eng-exc-1",
            "title": "SOC 2 Type II Audit",
            "reviewerMemberId": "ines",
            "periodFrom": days_ago(today, 7),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 30),
            "selections": [&pass_sel, &fail_sel]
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

    let (status, accepted_fb) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/feedback"),
        &ines,
        json!({
            "workspaceId": workspace,
            "memberId": "ines",
            "requestId": "fb-accept",
            "action": "disposition",
            "selection": &pass_sel,
            "disposition": "accepted",
            "rationale": "Evidence complete."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{accepted_fb}");
    let accepted_id = accepted_fb["id"].as_str().unwrap().to_owned();

    let (status, exception_fb) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/feedback"),
        &ines,
        json!({
            "workspaceId": workspace,
            "memberId": "ines",
            "requestId": "fb-exception",
            "action": "disposition",
            "selection": &fail_sel,
            "disposition": "exception_noted",
            "rationale": "Production merge lacked independent second approval."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{exception_fb}");
    let exception_id = exception_fb["id"].as_str().unwrap().to_owned();

    // Non-exception disposition cannot be converted into a nonconformity.
    let (status, wrong_disp) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/feedback/{accepted_id}/nonconformity"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-from-accepted",
            "severity": "medium",
            "ownerMemberId": "priya"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{wrong_disp}");
    assert_eq!(wrong_disp["error"], "disposition_not_exception_noted");

    // Turning exception_noted into a nonconformity links back to the engagement item (Acceptance 4).
    let body = json!({
        "workspaceId": workspace,
        "memberId": "priya",
        "requestId": "nc-from-exception",
        "severity": "high",
        "ownerMemberId": "priya",
        "correctiveAction": "Enforce branch protection requiring independent review."
    });
    let (status, raised) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/feedback/{exception_id}/nonconformity"),
        &priya,
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{raised}");
    let nc = &raised["nonconformity"];
    assert_eq!(nc["sourceKind"], "external_audit");
    assert_eq!(nc["engagementSource"]["engagementId"], eng_id);
    assert_eq!(nc["engagementSource"]["feedbackId"], exception_id);
    assert_eq!(nc["engagementSource"]["selection"]["kind"], "check");
    assert_eq!(nc["engagementSource"]["selection"]["checkId"], "chk-fail");
    assert_eq!(
        nc["description"],
        "Production merge lacked independent second approval."
    );

    // Exact retry replays 200 OK; different requestId for same feedback is refused with 409.
    let (status, replayed) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/feedback/{exception_id}/nonconformity"),
        &priya,
        body,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["nonconformity"]["id"], nc["id"]);

    let (status, duplicate) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/feedback/{exception_id}/nonconformity"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-from-exception-dup",
            "severity": "high",
            "ownerMemberId": "priya"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{duplicate}");
    assert_eq!(duplicate["error"], "nonconformity_already_exists");

    // List filter ?auditEngagementId= returns the linked nonconformity with its auditFeedbackId.
    let (status, listed) = get(
        &app,
        &format!("/api/nonconformities?auditEngagementId={eng_id}"),
        &priya,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let rows = listed["nonconformities"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], nc["id"]);
    assert_eq!(rows[0]["auditFeedbackId"], exception_id);

    // Direct /api/remediations creation with sourceKind=nonconformity is refused (409).
    let (status, direct_rem) = post(
        &app,
        "/api/remediations",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "rem-direct-nc",
            "sourceKind": "nonconformity",
            "sourceId": nc["id"],
            "ownerMemberId": "priya",
            "severity": "high"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{direct_rem}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn overdue_management_reviews_audits_and_corrective_actions_appear_in_overview_and_my_work() {
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let priya = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let marcus = sign_in_as(&pool, &app, &workspace, "marcus", Role::Operator, &[]).await;
    let today = today(&pool).await;
    let yesterday = days_ago(today, 1);

    // Cadences start null ("not_set") until operator configures them.
    let (status, initial_cadence) = get(&app, "/api/governance/cadence", &priya).await;
    assert_eq!(status, StatusCode::OK, "{initial_cadence}");
    assert!(initial_cadence["cadence"]["internalAudit"]["intervalMonths"].is_null());
    assert_eq!(
        initial_cadence["cadence"]["internalAudit"]["state"],
        "not_set"
    );
    assert!(initial_cadence["cadence"]["managementReview"]["intervalMonths"].is_null());
    assert_eq!(
        initial_cadence["cadence"]["managementReview"]["state"],
        "not_set"
    );
    assert!(initial_cadence["cadence"]["effectivenessCheckDays"].is_null());

    // Setting overdue cadences surfaces them in /api/my-work (HomeQueue) and needs-attention (Acc 5).
    let (status, updated_cadence) = put(
        &app,
        "/api/governance/cadence",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "internalAuditIntervalMonths": 12,
            "internalAuditNextDueOn": yesterday,
            "managementReviewIntervalMonths": 12,
            "managementReviewNextDueOn": yesterday,
            "effectivenessCheckDays": 30
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated_cadence}");
    assert_eq!(
        updated_cadence["cadence"]["managementReview"]["state"],
        "overdue"
    );

    let (status, work) = get(&app, "/api/my-work", &priya).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    let overdue_items = work["groups"]["overdue"]["items"].as_array().unwrap();
    assert!(overdue_items.iter().any(|item| {
        item["kind"] == "management_review"
            && item["id"] == "cadence"
            && item["primaryAction"] == "open_management_review"
    }));
    assert!(overdue_items.iter().any(|item| {
        item["kind"] == "internal_audit"
            && item["id"] == "cadence"
            && item["primaryAction"] == "open_internal_audit"
    }));

    let (status, attention) = get(&app, "/api/workspace/readiness/needs-attention", &priya).await;
    assert_eq!(status, StatusCode::OK, "{attention}");
    assert_eq!(attention["groups"]["overdueManagementReviews"]["total"], 1);
    assert_eq!(attention["groups"]["overdueInternalAudits"]["total"], 1);

    // Creating an overdue draft management review and an overdue corrective action (owned by marcus)
    // surfaces both in priya's Overview queue (/api/my-work) and needs-attention (Acceptance 5).
    let (status, draft_mr) = post(
        &app,
        "/api/management-reviews",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "mr-overdue",
            "title": "Overdue Q1 Management Review",
            "reviewDate": days_ago(today, 3),
            "attendees": [{ "memberId": "priya", "name": "Priya Shah", "roleTitle": "ISMS Manager" }],
            "inputs": complete_inputs_json()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{draft_mr}");
    let mr_id = draft_mr["review"]["id"].as_str().unwrap().to_owned();

    let (status, overdue_nc) = post(
        &app,
        "/api/nonconformities",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-overdue",
            "sourceKind": "incident",
            "title": "Overdue backup encryption fix",
            "description": "Unencrypted snapshot detected.",
            "correctiveAction": "Re-encrypt snapshots with KMS key.",
            "severity": "high",
            "ownerMemberId": "marcus",
            "discoveredOn": days_ago(today, 40)
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{overdue_nc}");
    let nc_id = overdue_nc["nonconformity"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Priya sees both the overdue management review AND marcus's overdue corrective action in /api/my-work.
    let (status, priya_work) = get(&app, "/api/my-work", &priya).await;
    assert_eq!(status, StatusCode::OK, "{priya_work}");
    let priya_overdue = priya_work["groups"]["overdue"]["items"].as_array().unwrap();
    assert!(priya_overdue.iter().any(|item| {
        item["kind"] == "management_review"
            && item["id"] == mr_id
            && item["title"] == "Overdue Q1 Management Review"
    }));
    // Draft replaces the synthetic cadence row (no duplicate management_review row).
    assert!(
        !priya_overdue
            .iter()
            .any(|item| item["kind"] == "management_review" && item["id"] == "cadence")
    );
    assert!(priya_overdue.iter().any(|item| {
        item["kind"] == "corrective_action"
            && item["id"] == nc_id
            && item["primaryAction"] == "open_corrective_action"
    }));

    // Marcus (the owner) gets the corrective_action row and NO duplicate remediation_task row.
    let (status, marcus_work) = get(&app, "/api/my-work", &marcus).await;
    assert_eq!(status, StatusCode::OK, "{marcus_work}");
    let marcus_overdue = marcus_work["groups"]["overdue"]["items"]
        .as_array()
        .unwrap();
    assert_eq!(
        marcus_overdue
            .iter()
            .filter(|item| item["title"] == "Overdue backup encryption fix")
            .count(),
        1
    );
    assert!(
        !marcus_overdue
            .iter()
            .any(|item| item["kind"] == "remediation_task")
    );

    // needs-attention also reports both groups with nonconformityId on overdueRemediations.
    let (status, attention) = get(&app, "/api/workspace/readiness/needs-attention", &priya).await;
    assert_eq!(status, StatusCode::OK, "{attention}");
    assert_eq!(
        attention["groups"]["overdueManagementReviews"]["rows"][0]["id"],
        mr_id
    );
    assert_eq!(
        attention["groups"]["overdueRemediations"]["rows"][0]["nonconformityId"],
        nc_id
    );

    // Closing the corrective action (via non-owner priya) and completing the review clears both from overdue.
    let (status, _) = post(
        &app,
        &format!("/api/nonconformities/{nc_id}/effectiveness-reviews"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "eff-close-overdue",
            "reviewedOn": today,
            "outcome": "effective",
            "notes": "Confirmed KMS encryption active."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = post(
        &app,
        &format!("/api/management-reviews/{mr_id}/complete"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "mr-overdue-complete",
            "expectedRevision": 1
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, work_after) = get(&app, "/api/my-work", &priya).await;
    assert_eq!(status, StatusCode::OK, "{work_after}");
    let overdue_after = work_after["groups"]["overdue"]["items"].as_array().unwrap();
    assert!(
        !overdue_after
            .iter()
            .any(|item| item["kind"] == "management_review" || item["kind"] == "corrective_action")
    );

    let (status, attention_after) =
        get(&app, "/api/workspace/readiness/needs-attention", &priya).await;
    assert_eq!(status, StatusCode::OK, "{attention_after}");
    assert_eq!(
        attention_after["groups"]["overdueManagementReviews"]["total"],
        0
    );
    assert_eq!(attention_after["groups"]["overdueRemediations"]["total"], 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewer_sees_only_selected_records_at_pinned_revisions_and_cross_workspace_is_byte_identical_404()
 {
    let pool = pool().await;
    let app = signed_app(&pool);
    let ws_a = access::random_token().unwrap();
    let ws_b = access::random_token().unwrap();

    let op_a = sign_in_as(&pool, &app, &ws_a, "op-a", Role::Operator, &[]).await;
    let op_a2 = sign_in_as(&pool, &app, &ws_a, "op-a2", Role::Operator, &[]).await;
    let reviewer_a = sign_in_as(&pool, &app, &ws_a, "rev-a", Role::Reviewer, &[]).await;
    let tester_a = sign_in_as(&pool, &app, &ws_a, "tester-a", Role::Tester, &[]).await;
    let participant_a = sign_in_as(&pool, &app, &ws_a, "part-a", Role::Participant, &[]).await;
    let control_owner_a = sign_in_as(
        &pool,
        &app,
        &ws_a,
        "owner-a",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let op_b = sign_in_as(&pool, &app, &ws_b, "op-b", Role::Operator, &[]).await;
    let today = today(&pool).await;

    // Seed 2 internal audits, 2 management reviews, 2 nonconformities in ws_a.
    let mut audit_ids = Vec::new();
    for (req, title) in [("a1", "Selected Audit"), ("a2", "Unselected Audit")] {
        let (status, body) = post(
            &app,
            "/api/internal-audits",
            &op_a,
            json!({
                "workspaceId": ws_a,
                "memberId": "op-a",
                "requestId": req,
                "title": title,
                "scope": "Audit scope",
                "criteria": "ISO 27001",
                "plannedDate": today,
                "auditorName": "Nadia Okafor",
                "independenceNote": "Independent auditor."
            }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        audit_ids.push(body["audit"]["id"].as_str().unwrap().to_owned());
    }
    // Finding 1 recorded on Audit 1 at revision 1.
    let (status, _) = post(
        &app,
        &format!("/api/internal-audits/{}/findings", audit_ids[0]),
        &op_a,
        json!({
            "workspaceId": ws_a,
            "memberId": "op-a",
            "requestId": "f1",
            "grade": "observation",
            "title": "Rev 1 finding",
            "description": "Visible in pinned rev 1."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let mut review_ids = Vec::new();
    for (req, title) in [("r1", "Selected Review"), ("r2", "Unselected Review")] {
        let (status, body) = post(
            &app,
            "/api/management-reviews",
            &op_a,
            json!({
                "workspaceId": ws_a,
                "memberId": "op-a",
                "requestId": req,
                "title": title,
                "reviewDate": today,
                "attendees": [{ "memberId": "op-a", "name": "Op A", "roleTitle": "ISMS Manager" }],
                "inputs": complete_inputs_json()
            }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        review_ids.push(body["review"]["id"].as_str().unwrap().to_owned());
    }

    let mut nc_ids = Vec::new();
    for (req, title) in [("n1", "Selected NC"), ("n2", "Unselected NC")] {
        let (status, body) = post(
            &app,
            "/api/nonconformities",
            &op_a,
            json!({
                "workspaceId": ws_a,
                "memberId": "op-a",
                "requestId": req,
                "sourceKind": "incident",
                "title": title,
                "description": "Description",
                "correctiveAction": "Fix it",
                "severity": "medium",
                "ownerMemberId": "op-a"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        nc_ids.push(body["nonconformity"]["id"].as_str().unwrap().to_owned());
    }

    // Create engagement selecting ONLY index [0] of each, and release to rev-a.
    let (status, eng) = post(
        &app,
        "/api/audit-engagements",
        &op_a,
        json!({
            "workspaceId": ws_a,
            "memberId": "op-a",
            "requestId": "eng-scope",
            "title": "Scoped Review",
            "reviewerMemberId": "rev-a",
            "periodFrom": days_ago(today, 10),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 10),
            "selections": [],
            "internalAuditIds": [&audit_ids[0]],
            "managementReviewIds": [&review_ids[0]],
            "nonconformityIds": [&nc_ids[0]]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng}");
    let eng_id = eng["id"].as_str().unwrap().to_owned();
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/release"),
        &op_a,
        json!({ "workspaceId": ws_a, "memberId": "op-a" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Mutate selected records AFTER pinning (rev 2 + post-pin finding + post-pin effectiveness review).
    let (status, _) = post(
        &app,
        &format!("/api/internal-audits/{}/revisions", audit_ids[0]),
        &op_a,
        json!({
            "expectedRevision": 1,
            "workspaceId": ws_a,
            "memberId": "op-a",
            "requestId": "a1-rev2",
            "title": "Selected Audit — Post-Pin Revision 2",
            "scope": "Updated scope",
            "criteria": "ISO 27001",
            "plannedDate": today,
            "status": "in_progress",
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent auditor."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = post(
        &app,
        &format!("/api/internal-audits/{}/findings", audit_ids[0]),
        &op_a,
        json!({
            "workspaceId": ws_a,
            "memberId": "op-a",
            "requestId": "f2",
            "grade": "opportunity",
            "title": "Rev 2 finding",
            "description": "Must stay hidden from reviewer pinned to rev 1."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = post(
        &app,
        &format!("/api/management-reviews/{}/revisions", review_ids[0]),
        &op_a,
        json!({
            "expectedRevision": 1,
            "workspaceId": ws_a,
            "memberId": "op-a",
            "requestId": "r1-rev2",
            "title": "Selected Review — Post-Pin Revision 2",
            "reviewDate": today,
            "attendees": [{ "memberId": "op-a", "name": "Op A", "roleTitle": "ISMS Manager" }],
            "inputs": complete_inputs_json()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = post(
        &app,
        &format!("/api/nonconformities/{}/revisions", nc_ids[0]),
        &op_a,
        json!({
            "expectedRevision": 1,
            "workspaceId": ws_a,
            "memberId": "op-a",
            "requestId": "n1-rev2",
            "title": "Selected NC — Post-Pin Revision 2",
            "description": "Updated",
            "correctiveAction": "Fix it",
            "ownerMemberId": "op-a",
            "dueOn": days_ahead(today, 90),
            "status": "action_completed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = post(
        &app,
        &format!("/api/nonconformities/{}/effectiveness-reviews", nc_ids[0]),
        &op_a2,
        json!({
            "workspaceId": ws_a,
            "memberId": "op-a2",
            "requestId": "n1-eff-rev2",
            "reviewedOn": today,
            "outcome": "not_effective",
            "notes": "Post-pin effectiveness review at rev 2 must stay hidden from rev-1 reviewer."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Reviewer sees ONLY selected records pinned at revision 1.
    let (status, rev_audits) = get(&app, "/api/internal-audits", &reviewer_a).await;
    assert_eq!(status, StatusCode::OK, "{rev_audits}");
    assert_eq!(rev_audits["audits"].as_array().unwrap().len(), 1);
    assert_eq!(rev_audits["audits"][0]["id"], audit_ids[0]);
    assert_eq!(rev_audits["audits"][0]["revision"], 1);
    assert_eq!(rev_audits["audits"][0]["title"], "Selected Audit");

    let (status, rev_audit_detail) = get(
        &app,
        &format!("/api/internal-audits/{}", audit_ids[0]),
        &reviewer_a,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev_audit_detail}");
    assert_eq!(rev_audit_detail["audit"]["revision"], 1);
    assert_eq!(
        rev_audit_detail["audit"]["findings"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        rev_audit_detail["audit"]["findings"][0]["title"],
        "Rev 1 finding"
    );

    let (status, rev_audit_revs) = get(
        &app,
        &format!("/api/internal-audits/{}/revisions", audit_ids[0]),
        &reviewer_a,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev_audit_revs}");
    assert_eq!(rev_audit_revs["revisions"].as_array().unwrap().len(), 1);

    let (status, rev_reviews) = get(&app, "/api/management-reviews", &reviewer_a).await;
    assert_eq!(status, StatusCode::OK, "{rev_reviews}");
    assert_eq!(rev_reviews["reviews"].as_array().unwrap().len(), 1);
    assert_eq!(rev_reviews["reviews"][0]["id"], review_ids[0]);
    assert_eq!(rev_reviews["reviews"][0]["revision"], 1);
    assert_eq!(rev_reviews["reviews"][0]["title"], "Selected Review");

    let (status, rev_review_detail) = get(
        &app,
        &format!("/api/management-reviews/{}", review_ids[0]),
        &reviewer_a,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev_review_detail}");
    assert_eq!(rev_review_detail["review"]["revision"], 1);
    assert_eq!(rev_review_detail["review"]["title"], "Selected Review");

    let (status, rev_ncs) = get(&app, "/api/nonconformities", &reviewer_a).await;
    assert_eq!(status, StatusCode::OK, "{rev_ncs}");
    assert_eq!(rev_ncs["nonconformities"].as_array().unwrap().len(), 1);
    assert_eq!(rev_ncs["nonconformities"][0]["id"], nc_ids[0]);
    assert_eq!(rev_ncs["nonconformities"][0]["revision"], 1);

    let (status, rev_nc_detail) = get(
        &app,
        &format!("/api/nonconformities/{}", nc_ids[0]),
        &reviewer_a,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev_nc_detail}");
    assert_eq!(rev_nc_detail["nonconformity"]["revision"], 1);
    assert_eq!(
        rev_nc_detail["nonconformity"]["effectivenessReviews"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // Unselected records answer 404 byte-identical to missing for the reviewer.
    for (unselected, missing) in [
        (
            format!("/api/internal-audits/{}", audit_ids[1]),
            "/api/internal-audits/99999999".to_owned(),
        ),
        (
            format!("/api/management-reviews/{}", review_ids[1]),
            "/api/management-reviews/99999999".to_owned(),
        ),
        (
            format!("/api/nonconformities/{}", nc_ids[1]),
            "/api/nonconformities/99999999".to_owned(),
        ),
    ] {
        let (s1, b1, _) = raw_call(&app, Method::GET, &unselected, Some(&reviewer_a), None).await;
        let (s2, b2, _) = raw_call(&app, Method::GET, &missing, Some(&reviewer_a), None).await;
        assert_eq!(s1, StatusCode::NOT_FOUND, "{unselected}");
        assert_eq!(s2, StatusCode::NOT_FOUND, "{missing}");
        assert_eq!(b1, b2, "{unselected} vs {missing}");
    }

    // Cross-workspace reads answer 404 byte-identical to missing.
    for (foreign_path, missing_path) in [
        (
            format!("/api/internal-audits/{}", audit_ids[0]),
            "/api/internal-audits/99999999".to_owned(),
        ),
        (
            format!("/api/internal-audits/{}/revisions", audit_ids[0]),
            "/api/internal-audits/99999999/revisions".to_owned(),
        ),
        (
            format!("/api/management-reviews/{}", review_ids[0]),
            "/api/management-reviews/99999999".to_owned(),
        ),
        (
            format!("/api/management-reviews/{}/revisions", review_ids[0]),
            "/api/management-reviews/99999999/revisions".to_owned(),
        ),
        (
            format!("/api/nonconformities/{}", nc_ids[0]),
            "/api/nonconformities/99999999".to_owned(),
        ),
        (
            format!("/api/nonconformities/{}/revisions", nc_ids[0]),
            "/api/nonconformities/99999999/revisions".to_owned(),
        ),
    ] {
        let (s1, b1, _) = raw_call(&app, Method::GET, &foreign_path, Some(&op_b), None).await;
        let (s2, b2, _) = raw_call(&app, Method::GET, &missing_path, Some(&op_b), None).await;
        assert_eq!(s1, StatusCode::NOT_FOUND, "{foreign_path}");
        assert_eq!(s2, StatusCode::NOT_FOUND, "{missing_path}");
        assert_eq!(b1, b2, "{foreign_path} vs {missing_path}");
    }

    // Cross-workspace engagement pinning is refused (409 selection_unavailable).
    let (status, cross_pin) = post(
        &app,
        "/api/audit-engagements",
        &op_b,
        json!({
            "workspaceId": ws_b,
            "memberId": "op-b",
            "requestId": "eng-b-cross",
            "title": "Cross Workspace Pin Attempt",
            "periodFrom": days_ago(today, 5),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 5),
            "selections": [],
            "internalAuditIds": [&audit_ids[0]]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{cross_pin}");
    assert_eq!(cross_pin["error"], "selection_unavailable");

    // Non-admitted roles & presets receive 403 role_not_allowed.
    let forbidden = (
        StatusCode::FORBIDDEN,
        json!({ "error": "role_not_allowed" }),
    );
    assert_eq!(
        get(&app, "/api/governance/cadence", &reviewer_a).await,
        forbidden
    );
    for cookie in [&tester_a, &participant_a, &control_owner_a] {
        for path in [
            "/api/governance/cadence",
            "/api/internal-audits",
            "/api/management-reviews",
            "/api/nonconformities",
        ] {
            assert_eq!(get(&app, path, cookie).await, forbidden, "{path}");
        }
    }

    // Reviewer read events were recorded against the open engagement.
    let read_events: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT kind FROM access_events
         WHERE workspace_id = $1 AND member_id = 'rev-a' AND audit_engagement_id = $2
         ORDER BY kind",
    )
    .bind(&ws_a)
    .bind(&eng_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(
        read_events.contains(&"audit_internal_audit_read".to_owned()),
        "{read_events:?}"
    );
    assert!(
        read_events.contains(&"audit_management_review_read".to_owned()),
        "{read_events:?}"
    );
    assert!(
        read_events.contains(&"audit_nonconformity_read".to_owned()),
        "{read_events:?}"
    );

    // Open a second engagement for rev-a selecting only review_ids[1], then revoke eng_id:
    // rev-a stays signed in via the second engagement, immediately loses access to audit_ids[0],
    // and once the second engagement is also revoked their session ends (401).
    let (status, eng2) = post(
        &app,
        "/api/audit-engagements",
        &op_a,
        json!({
            "workspaceId": ws_a,
            "memberId": "op-a",
            "requestId": "eng-scope-2",
            "title": "Second Scoped Review",
            "reviewerMemberId": "rev-a",
            "periodFrom": days_ago(today, 10),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 10),
            "selections": [],
            "managementReviewIds": [&review_ids[1]]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng2}");
    let eng2_id = eng2["id"].as_str().unwrap().to_owned();
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng2_id}/release"),
        &op_a,
        json!({ "workspaceId": ws_a, "memberId": "op-a" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/revoke"),
        &op_a,
        json!({ "workspaceId": ws_a, "memberId": "op-a" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, after_revoke) = get(&app, "/api/internal-audits", &reviewer_a).await;
    assert_eq!(status, StatusCode::OK, "{after_revoke}");
    assert!(after_revoke["audits"].as_array().unwrap().is_empty());
    let (status, _) = get(
        &app,
        &format!("/api/internal-audits/{}", audit_ids[0]),
        &reviewer_a,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Revoking the final engagement ends the reviewer's session.
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng2_id}/revoke"),
        &op_a,
        json!({ "workspaceId": ws_a, "memberId": "op-a" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = get(&app, "/api/internal-audits", &reviewer_a).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewer_linked_and_source_records_only_expose_selected_items_at_pinned_revisions() {
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let priya = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let ines = sign_in_as(&pool, &app, &workspace, "ines", Role::Reviewer, &[]).await;
    let today = today(&pool).await;

    let (status, sel_audit) = post(
        &app,
        "/api/internal-audits",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "iso-audit-selected",
            "title": "Selected Audit Rev 1",
            "scope": "Selected scope",
            "criteria": "ISO 27001",
            "plannedDate": today,
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{sel_audit}");
    let audit_sel_id = sel_audit["audit"]["id"].as_str().unwrap().to_owned();

    let (status, sel_finding) = post(
        &app,
        &format!("/api/internal-audits/{audit_sel_id}/findings"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "iso-finding-selected",
            "grade": "minor_nonconformity",
            "title": "Selected Audit Finding",
            "description": "Pinned finding on selected audit."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{sel_finding}");
    let finding_sel_id = sel_finding["audit"]["findings"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, unsel_audit) = post(
        &app,
        "/api/internal-audits",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "iso-audit-unselected",
            "title": "Secret Unselected Audit",
            "scope": "Private scope",
            "criteria": "ISO 27001",
            "plannedDate": today,
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{unsel_audit}");
    let audit_unsel_id = unsel_audit["audit"]["id"].as_str().unwrap().to_owned();

    let (status, unsel_finding) = post(
        &app,
        &format!("/api/internal-audits/{audit_unsel_id}/findings"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "iso-finding-unselected",
            "grade": "minor_nonconformity",
            "title": "Secret Unselected Finding",
            "description": "Must never leak to reviewer."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{unsel_finding}");
    let finding_unsel_id = unsel_finding["audit"]["findings"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Selected NC references the UNSELECTED audit, and unselected NC references the SELECTED audit.
    let (status, sel_nc) = post(
        &app,
        "/api/nonconformities",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "iso-nc-selected",
            "sourceKind": "internal_audit",
            "internalAuditId": &audit_unsel_id,
            "internalAuditFindingId": &finding_unsel_id,
            "title": "Selected NC Rev 1",
            "description": "Pinned NC referencing an unselected audit.",
            "severity": "medium",
            "ownerMemberId": "priya"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{sel_nc}");
    let nc_sel_id = sel_nc["nonconformity"]["id"].as_str().unwrap().to_owned();

    let (status, unsel_nc) = post(
        &app,
        "/api/nonconformities",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "iso-nc-unselected",
            "sourceKind": "internal_audit",
            "internalAuditId": &audit_sel_id,
            "internalAuditFindingId": &finding_sel_id,
            "title": "Secret Unselected NC",
            "description": "Unselected NC referencing the selected audit.",
            "severity": "medium",
            "ownerMemberId": "priya"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{unsel_nc}");
    let nc_unsel_id = unsel_nc["nonconformity"]["id"].as_str().unwrap().to_owned();

    // Management review links BOTH selected and unselected audits and nonconformities.
    let (status, sel_review) = post(
        &app,
        "/api/management-reviews",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "iso-review-selected",
            "title": "Selected Management Review",
            "reviewDate": today,
            "attendees": [{ "memberId": "priya", "name": "Priya Shah", "roleTitle": "ISMS Manager" }],
            "inputs": complete_inputs_json(),
            "internalAuditIds": [&audit_sel_id, &audit_unsel_id],
            "nonconformityIds": [&nc_sel_id, &nc_unsel_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{sel_review}");
    let review_sel_id = sel_review["review"]["id"].as_str().unwrap().to_owned();

    let (status, eng) = post(
        &app,
        "/api/audit-engagements",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "iso-eng",
            "title": "Isolation Verification Audit",
            "reviewerMemberId": "ines",
            "periodFrom": days_ago(today, 5),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 10),
            "selections": [],
            "internalAuditIds": [&audit_sel_id],
            "managementReviewIds": [&review_sel_id],
            "nonconformityIds": [&nc_sel_id]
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

    // Mutate selected audit & selected NC after pinning (post-pin rev 2 must not leak to reviewer).
    let (status, _) = post(
        &app,
        &format!("/api/internal-audits/{audit_sel_id}/revisions"),
        &priya,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "iso-audit-selected-rev2",
            "title": "Selected Audit Post-Pin Rev 2",
            "scope": "Updated scope",
            "criteria": "ISO 27001",
            "plannedDate": today,
            "status": "in_progress",
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = post(
        &app,
        &format!("/api/nonconformities/{nc_sel_id}/revisions"),
        &priya,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "iso-nc-selected-rev2",
            "title": "Selected NC Post-Pin Rev 2",
            "description": "Post-pin update",
            "ownerMemberId": "priya",
            "dueOn": days_ahead(today, 90),
            "status": "action_completed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Operator sees all linked/source records at their latest revisions.
    let (status, op_review) = get(
        &app,
        &format!("/api/management-reviews/{review_sel_id}"),
        &priya,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{op_review}");
    assert_eq!(
        op_review["review"]["linkedAudits"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        op_review["review"]["linkedNonconformities"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let (status, op_nc) = get(&app, &format!("/api/nonconformities/{nc_sel_id}"), &priya).await;
    assert_eq!(status, StatusCode::OK, "{op_nc}");
    assert_eq!(
        op_nc["nonconformity"]["internalAuditSource"]["auditId"],
        audit_unsel_id
    );

    // Reviewer standalone endpoints & engagement detail see ONLY selected linked/source records at rev 1.
    let (status, rev_review) = get(
        &app,
        &format!("/api/management-reviews/{review_sel_id}"),
        &ines,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev_review}");
    let (status, eng_detail) = get(&app, &format!("/api/audit-engagements/{eng_id}"), &ines).await;
    assert_eq!(status, StatusCode::OK, "{eng_detail}");

    for review_obj in [&rev_review["review"], &eng_detail["managementReviews"][0]] {
        let audits = review_obj["linkedAudits"].as_array().unwrap();
        assert_eq!(audits.len(), 1, "{review_obj}");
        assert_eq!(audits[0]["id"], audit_sel_id);
        assert_eq!(audits[0]["title"], "Selected Audit Rev 1");

        let ncs = review_obj["linkedNonconformities"].as_array().unwrap();
        assert_eq!(ncs.len(), 1, "{review_obj}");
        assert_eq!(ncs[0]["id"], nc_sel_id);
        assert_eq!(ncs[0]["title"], "Selected NC Rev 1");
    }

    let (status, rev_nc) = get(&app, &format!("/api/nonconformities/{nc_sel_id}"), &ines).await;
    assert_eq!(status, StatusCode::OK, "{rev_nc}");
    assert!(rev_nc["nonconformity"]["internalAuditSource"].is_null());
    assert!(eng_detail["nonconformities"][0]["internalAuditSource"].is_null());

    let (status, rev_audit) =
        get(&app, &format!("/api/internal-audits/{audit_sel_id}"), &ines).await;
    assert_eq!(status, StatusCode::OK, "{rev_audit}");
    assert_eq!(
        rev_audit["audit"]["findings"][0]["nonconformityIds"],
        json!([])
    );
    assert_eq!(
        eng_detail["internalAudits"][0]["findings"][0]["nonconformityIds"],
        json!([])
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn interval_only_governance_cadence_surfaces_overdue_in_overview_and_needs_attention() {
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let priya = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let today = today(&pool).await;
    let completed_day = days_ago(today, 45);

    // Complete one audit and one management review 45 days ago.
    let (status, _) = post(
        &app,
        "/api/internal-audits",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "cad-audit-1",
            "title": "Prior Internal Audit",
            "scope": "ISMS scope",
            "criteria": "ISO 27001",
            "plannedDate": completed_day,
            "status": "completed",
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent.",
            "auditDate": completed_day,
            "areasCovered": "Controls",
            "evidenceReviewed": "Logs"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, mr) = post(
        &app,
        "/api/management-reviews",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "cad-mr-1",
            "title": "Prior Management Review",
            "reviewDate": completed_day,
            "attendees": [{ "memberId": "priya", "name": "Priya Shah", "roleTitle": "ISMS Manager" }],
            "inputs": complete_inputs_json()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mr}");
    let mr_id = mr["review"]["id"].as_str().unwrap().to_owned();
    let (status, _) = post(
        &app,
        &format!("/api/management-reviews/{mr_id}/complete"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "cad-mr-1-complete",
            "expectedRevision": 1
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Configure ONLY intervalMonths (1 month) with explicit nextDueOn left null.
    let (status, cadence) = put(
        &app,
        "/api/governance/cadence",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "internalAuditIntervalMonths": 1,
            "managementReviewIntervalMonths": 1
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cadence}");
    assert_eq!(cadence["cadence"]["internalAudit"]["state"], "overdue");
    assert_eq!(cadence["cadence"]["managementReview"]["state"], "overdue");
    let expected_ia_due = cadence["cadence"]["internalAudit"]["nextDueOn"].clone();
    let expected_mr_due = cadence["cadence"]["managementReview"]["nextDueOn"].clone();

    let (status, work) = get(&app, "/api/my-work", &priya).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    let overdue = work["groups"]["overdue"]["items"].as_array().unwrap();
    assert!(overdue.iter().any(|item| {
        item["kind"] == "management_review"
            && item["id"] == "cadence"
            && item["dueOn"] == expected_mr_due
    }));
    assert!(overdue.iter().any(|item| {
        item["kind"] == "internal_audit"
            && item["id"] == "cadence"
            && item["dueOn"] == expected_ia_due
    }));

    let (status, attention) = get(&app, "/api/workspace/readiness/needs-attention", &priya).await;
    assert_eq!(status, StatusCode::OK, "{attention}");
    assert_eq!(attention["groups"]["overdueManagementReviews"]["total"], 1);
    assert_eq!(attention["groups"]["overdueInternalAudits"]["total"], 1);
}
