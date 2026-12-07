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

fn assert_no_active_key(value: &Value, context: &str) {
    match value {
        Value::Object(map) => {
            assert!(
                !map.contains_key("active"),
                "restricted field `active` leaked in {context}: {value}"
            );
            for child in map.values() {
                assert_no_active_key(child, context);
            }
        }
        Value::Array(items) => {
            for item in items {
                assert_no_active_key(item, context);
            }
        }
        _ => {}
    }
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

    // Mutate selected records AFTER pinning (post-pin revision + finding + effectiveness review).
    let (status, _) = post(
        &app,
        &format!("/api/internal-audits/{}/revisions", audit_ids[0]),
        &op_a,
        json!({
            "expectedRevision": 2,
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

    // Reviewer sees ONLY selected records pinned at their selection-time revisions.
    let (status, rev_audits) = get(&app, "/api/internal-audits", &reviewer_a).await;
    assert_eq!(status, StatusCode::OK, "{rev_audits}");
    assert_eq!(rev_audits["audits"].as_array().unwrap().len(), 1);
    assert_eq!(rev_audits["audits"][0]["id"], audit_ids[0]);
    assert_eq!(rev_audits["audits"][0]["revision"], 2);
    assert_eq!(rev_audits["audits"][0]["title"], "Selected Audit");

    let (status, rev_audit_detail) = get(
        &app,
        &format!("/api/internal-audits/{}", audit_ids[0]),
        &reviewer_a,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev_audit_detail}");
    assert_eq!(rev_audit_detail["audit"]["revision"], 2);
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
    assert_eq!(rev_audit_revs["revisions"].as_array().unwrap().len(), 2);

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
    for cookie in [&tester_a, &participant_a] {
        for path in [
            "/api/governance/cadence",
            "/api/internal-audits",
            "/api/management-reviews",
            "/api/nonconformities",
        ] {
            assert_eq!(get(&app, path, cookie).await, forbidden, "{path}");
        }
    }
    for path in [
        "/api/governance/cadence",
        "/api/internal-audits",
        "/api/management-reviews",
    ] {
        assert_eq!(get(&app, path, &control_owner_a).await, forbidden, "{path}");
    }
    let (status, owner_ncs) = get(&app, "/api/nonconformities", &control_owner_a).await;
    assert_eq!(status, StatusCode::OK, "{owner_ncs}");
    assert_eq!(owner_ncs["total"], 0, "{owner_ncs}");
    assert!(owner_ncs["nonconformities"].as_array().unwrap().is_empty());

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

    // Mutate selected audit & selected NC after pinning (post-pin revisions must not leak to reviewer).
    let (status, _) = post(
        &app,
        &format!("/api/internal-audits/{audit_sel_id}/revisions"),
        &priya,
        json!({
            "expectedRevision": 2,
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

    // Operator responses include `active` on PersonRef; reviewer responses omit `active` everywhere.
    assert!(op_review["review"]["revisedBy"]["active"].is_boolean());
    assert!(op_nc["nonconformity"]["owner"]["active"].is_boolean());
    assert_no_active_key(&rev_audit["audit"], "reviewer internal audit detail");
    assert_no_active_key(&rev_review["review"], "reviewer management review detail");
    assert_no_active_key(&rev_nc["nonconformity"], "reviewer nonconformity detail");
    assert_no_active_key(&eng_detail, "reviewer engagement detail");

    let (status, rev_ia_list) = get(&app, "/api/internal-audits", &ines).await;
    assert_eq!(status, StatusCode::OK, "{rev_ia_list}");
    assert_no_active_key(&rev_ia_list["audits"], "reviewer internal audits list");

    let (status, rev_mr_list) = get(&app, "/api/management-reviews", &ines).await;
    assert_eq!(status, StatusCode::OK, "{rev_mr_list}");
    assert_no_active_key(&rev_mr_list["reviews"], "reviewer management reviews list");

    let (status, rev_nc_list) = get(&app, "/api/nonconformities", &ines).await;
    assert_eq!(status, StatusCode::OK, "{rev_nc_list}");
    assert_no_active_key(
        &rev_nc_list["nonconformities"],
        "reviewer nonconformities list",
    );
    assert!(rev_nc_list["nonconformities"][0]["internalAuditId"].is_null());

    let (status, rev_nc_revs) = get(
        &app,
        &format!("/api/nonconformities/{nc_sel_id}/revisions"),
        &ines,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev_nc_revs}");
    assert_no_active_key(
        &rev_nc_revs["revisions"],
        "reviewer nonconformity revisions",
    );
    assert!(rev_nc_revs["revisions"][0]["internalAuditId"].is_null());

    // Signed handoff export for reviewer also omits `active` on every governance PersonRef.
    let (status, handoff) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/export"),
        &ines,
        json!({ "workspaceId": workspace, "memberId": "ines" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{handoff}");
    assert_no_active_key(&handoff["internalAudits"], "handoff internal audits");
    assert_no_active_key(&handoff["managementReviews"], "handoff management reviews");
    assert_no_active_key(&handoff["nonconformities"], "handoff nonconformities");

    // Unselected records' `/revisions` endpoints return 404 to the reviewer.
    for path in [
        format!("/api/internal-audits/{audit_unsel_id}/revisions"),
        format!("/api/nonconformities/{nc_unsel_id}/revisions"),
    ] {
        let (status, _) = get(&app, &path, &ines).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "unselected {path}");
    }

    // Unselected evidenceDocument, checkSource, managementReviewSource, and engagementSource are
    // visible to operators but redacted to null for reviewers.
    let lena = sign_in_as(&pool, &app, &workspace, "lena", Role::Operator, &[]).await;
    let doc_id: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_documents
            (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
         VALUES ($1, 'Unselected Effectiveness Evidence', 'internal', 'priya', 'priya', 'doc-unsel-1')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO evidence_document_versions
            (workspace_id, document_id, version, content_digest, size_bytes, content_type, file_name, uploaded_by_member_id, request_id)
         VALUES ($1, $2, 1, repeat('a', 64), 128, 'application/pdf', 'proof.pdf', 'priya', 'doc-unsel-v1')",
    )
    .bind(&workspace)
    .bind(doc_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-unsel-1', 'Unselected Failed Check', 'Synthetic', 'acme/api', statement_timestamp(), 'failed'::check_status, 'rule')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let (status, unsel_mr) = post(
        &app,
        "/api/management-reviews",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "mr-unsel-src",
            "title": "Unselected Source Review",
            "reviewDate": today,
            "attendees": [{ "name": "Priya", "roleTitle": "ISMS Manager" }],
            "inputs": complete_inputs_json()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{unsel_mr}");
    let unsel_mr_id = unsel_mr["review"]["id"].as_str().unwrap().to_owned();
    let (status, _) = get(
        &app,
        &format!("/api/management-reviews/{unsel_mr_id}/revisions"),
        &ines,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Nonconformity from unselected failed check + effectiveness review with unselected document.
    let (status, chk_nc) = post(
        &app,
        "/api/nonconformities",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-unsel-chk",
            "sourceKind": "failed_check",
            "checkId": "chk-unsel-1",
            "title": "Check Source NC",
            "description": "Linked to unselected check",
            "severity": "medium",
            "ownerMemberId": "priya"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{chk_nc}");
    let chk_nc_id = chk_nc["nonconformity"]["id"].as_str().unwrap().to_owned();
    let (status, chk_nc_done) = post(
        &app,
        &format!("/api/nonconformities/{chk_nc_id}/revisions"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-unsel-chk-done",
            "expectedRevision": 1,
            "title": "Check Source NC",
            "description": "Linked to unselected check",
            "correctiveAction": "Enforced required check on repository",
            "ownerMemberId": "priya",
            "dueOn": days_ahead(today, 90),
            "status": "action_completed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{chk_nc_done}");
    let (status, eff_res) = post(
        &app,
        &format!("/api/nonconformities/{chk_nc_id}/effectiveness-reviews"),
        &lena,
        json!({
            "workspaceId": workspace,
            "memberId": "lena",
            "requestId": "eff-unsel-doc",
            "reviewedOn": today,
            "outcome": "effective",
            "notes": "Verified with unselected doc.",
            "evidenceDocumentId": doc_id.to_string(),
            "evidenceDocumentVersion": 1
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eff_res}");

    // Nonconformity from unselected management review.
    let (status, mr_nc) = post(
        &app,
        "/api/nonconformities",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-unsel-mr",
            "sourceKind": "review",
            "managementReviewId": &unsel_mr_id,
            "title": "Review Source NC",
            "description": "Linked to unselected review",
            "severity": "medium",
            "ownerMemberId": "priya"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mr_nc}");
    let mr_nc_id = mr_nc["nonconformity"]["id"].as_str().unwrap().to_owned();

    // Nonconformity from an unselected engagement exception disposition.
    let (_, unsel_chk_rev) = get(&app, "/api/checks/chk-unsel-1/review", &priya).await;
    let (status, other_eng) = post(
        &app,
        "/api/audit-engagements",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "eng-unsel-src",
            "title": "Other Auditor Engagement",
            "reviewerMemberId": "ines",
            "periodFrom": days_ago(today, 7),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 14),
            "selections": [{
                "kind": "check",
                "checkId": "chk-unsel-1",
                "evidenceRevisionDigest": unsel_chk_rev["evidenceRevisionDigest"]
            }]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{other_eng}");
    let other_eng_id = other_eng["id"].as_str().unwrap().to_owned();
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{other_eng_id}/release"),
        &priya,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, exc_disp) = post(
        &app,
        &format!("/api/audit-engagements/{other_eng_id}/feedback"),
        &ines,
        json!({
            "workspaceId": workspace,
            "memberId": "ines",
            "requestId": "fb-unsel-exc",
            "action": "disposition",
            "selection": {
                "kind": "check",
                "checkId": "chk-unsel-1",
                "evidenceRevisionDigest": unsel_chk_rev["evidenceRevisionDigest"]
            },
            "disposition": "exception_noted",
            "rationale": "Exception in other engagement."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{exc_disp}");
    let exc_feedback_id = exc_disp["id"].as_str().unwrap().to_owned();
    let (status, exc_nc) = post(
        &app,
        &format!("/api/audit-engagements/{other_eng_id}/feedback/{exc_feedback_id}/nonconformity"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-from-other-eng",
            "title": "Other Engagement Exception NC",
            "description": "From other engagement",
            "severity": "medium",
            "ownerMemberId": "priya"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{exc_nc}");
    let exc_nc_id = exc_nc["nonconformity"]["id"].as_str().unwrap().to_owned();

    // Complete `other_eng` so reviewer no longer has access to `other_eng` or `chk-unsel-1`.
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{other_eng_id}/complete"),
        &priya,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Pin all three nonconformities to `eng_id` (none of their sources or evidence docs are pinned).
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/evidence"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "nonconformityIds": [&chk_nc_id, &mr_nc_id, &exc_nc_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Operator sees all sources and evidence documents; reviewer sees null for all unselected refs.
    let (status, op_chk_nc) = get(&app, &format!("/api/nonconformities/{chk_nc_id}"), &priya).await;
    assert_eq!(status, StatusCode::OK, "{op_chk_nc}");
    assert_eq!(
        op_chk_nc["nonconformity"]["checkSource"]["checkId"],
        "chk-unsel-1"
    );
    assert_eq!(
        op_chk_nc["nonconformity"]["effectivenessReviews"][0]["evidenceDocument"]["documentId"],
        doc_id.to_string()
    );
    let (status, rev_chk_nc) = get(&app, &format!("/api/nonconformities/{chk_nc_id}"), &ines).await;
    assert_eq!(status, StatusCode::OK, "{rev_chk_nc}");
    assert!(rev_chk_nc["nonconformity"]["checkSource"].is_null());
    assert!(rev_chk_nc["nonconformity"]["effectivenessReviews"][0]["evidenceDocument"].is_null());
    assert_no_active_key(&rev_chk_nc["nonconformity"], "reviewer chk_nc");

    let (status, op_mr_nc) = get(&app, &format!("/api/nonconformities/{mr_nc_id}"), &priya).await;
    assert_eq!(status, StatusCode::OK, "{op_mr_nc}");
    assert_eq!(
        op_mr_nc["nonconformity"]["managementReviewSource"]["reviewId"],
        unsel_mr_id
    );
    let (status, rev_mr_nc) = get(&app, &format!("/api/nonconformities/{mr_nc_id}"), &ines).await;
    assert_eq!(status, StatusCode::OK, "{rev_mr_nc}");
    assert!(rev_mr_nc["nonconformity"]["managementReviewSource"].is_null());

    let (status, op_exc_nc) = get(&app, &format!("/api/nonconformities/{exc_nc_id}"), &priya).await;
    assert_eq!(status, StatusCode::OK, "{op_exc_nc}");
    assert_eq!(
        op_exc_nc["nonconformity"]["engagementSource"]["engagementId"],
        other_eng_id
    );
    let (status, rev_exc_nc) = get(&app, &format!("/api/nonconformities/{exc_nc_id}"), &ines).await;
    assert_eq!(status, StatusCode::OK, "{rev_exc_nc}");
    assert!(rev_exc_nc["nonconformity"]["engagementSource"].is_null());

    // Reviewer list redacts flat checkId, managementReviewId, and auditEngagementId for unselected sources.
    let (status, rev_nc_list2) = get(&app, "/api/nonconformities", &ines).await;
    assert_eq!(status, StatusCode::OK, "{rev_nc_list2}");
    for row in rev_nc_list2["nonconformities"].as_array().unwrap() {
        assert!(row["internalAuditId"].is_null(), "{row}");
        assert!(row["checkId"].is_null(), "{row}");
        assert!(row["managementReviewId"].is_null(), "{row}");
        assert!(row["auditEngagementId"].is_null(), "{row}");
        assert!(row["auditFeedbackId"].is_null(), "{row}");
    }

    // Completing (closing) an engagement removes reviewer access to its pinned governance records:
    // create an empty open engagement to keep the reviewer's session alive while `eng_id` completes.
    let (status, keepalive_eng) = post(
        &app,
        "/api/audit-engagements",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "eng-keepalive",
            "title": "Keepalive Engagement",
            "reviewerMemberId": "ines",
            "periodFrom": days_ago(today, 7),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 14),
            "selections": [{
                "kind": "check",
                "checkId": "chk-unsel-1",
                "evidenceRevisionDigest": unsel_chk_rev["evidenceRevisionDigest"]
            }]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{keepalive_eng}");
    let keepalive_id = keepalive_eng["id"].as_str().unwrap().to_owned();
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{keepalive_id}/release"),
        &priya,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/complete"),
        &priya,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    for path in [
        format!("/api/internal-audits/{audit_sel_id}"),
        format!("/api/internal-audits/{audit_sel_id}/revisions"),
        format!("/api/management-reviews/{review_sel_id}"),
        format!("/api/management-reviews/{review_sel_id}/revisions"),
        format!("/api/nonconformities/{nc_sel_id}"),
        format!("/api/nonconformities/{nc_sel_id}/revisions"),
    ] {
        let (status, _) = get(&app, &path, &ines).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "after complete {path}");
    }
    let (status, after_close_ia) = get(&app, "/api/internal-audits", &ines).await;
    assert_eq!(status, StatusCode::OK);
    assert!(after_close_ia["audits"].as_array().unwrap().is_empty());

    // Completing the final engagement ends the reviewer's access with 401.
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{keepalive_id}/complete"),
        &priya,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = get(&app, "/api/internal-audits", &ines).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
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

fn all_work_items(work: &Value) -> Vec<&Value> {
    ["overdue", "dueSoon", "upcoming", "waiting", "noDate"]
        .into_iter()
        .flat_map(|group| {
            work["groups"][group]["items"]
                .as_array()
                .into_iter()
                .flatten()
        })
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn pinned_engagement_snapshots_and_handoff_stay_frozen_after_post_pin_writes() {
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let op_a = sign_in_as(&pool, &app, &workspace, "op-a", Role::Operator, &[]).await;
    let op_b = sign_in_as(&pool, &app, &workspace, "op-b", Role::Operator, &[]).await;
    let reviewer = sign_in_as(&pool, &app, &workspace, "rev-a", Role::Reviewer, &[]).await;
    let today = today(&pool).await;

    // Seed an internal audit, a management review with 1 open action (A1), and a nonconformity.
    let (status, created_ia) = post(
        &app,
        "/api/internal-audits",
        &op_a,
        json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "freeze-ia-1",
            "title": "Frozen Snapshot Internal Audit",
            "scope": "Access reviews and deployment controls",
            "criteria": "ISO/IEC 27001:2022 clause 9.2",
            "plannedDate": today,
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent external auditor."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_ia}");
    let ia_id = created_ia["audit"]["id"].as_str().unwrap().to_owned();

    let (status, created_mr) = post(
        &app,
        "/api/management-reviews",
        &op_a,
        json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "freeze-mr-1",
            "title": "Frozen Snapshot Management Review",
            "reviewDate": today,
            "attendees": [{ "memberId": "op-a", "name": "Op A", "roleTitle": "ISMS Manager" }],
            "inputs": complete_inputs_json()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_mr}");
    let mr_id = created_mr["review"]["id"].as_str().unwrap().to_owned();

    let (status, mr_with_a1) = post(
        &app,
        &format!("/api/management-reviews/{mr_id}/actions"),
        &op_a,
        json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "freeze-mr-a1",
            "title": "Pre-pin follow-up action A1",
            "ownerMemberId": "op-a",
            "dueOn": days_ahead(today, 30)
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mr_with_a1}");
    let a1_id = mr_with_a1["review"]["actions"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, created_nc) = post(
        &app,
        "/api/nonconformities",
        &op_a,
        json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "freeze-nc-1",
            "sourceKind": "incident",
            "title": "Frozen Snapshot Nonconformity",
            "description": "Gap discovered prior to engagement pinning.",
            "correctiveAction": "Enforce automated review guard.",
            "severity": "high",
            "ownerMemberId": "op-a"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_nc}");
    let nc_id = created_nc["nonconformity"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Pin all three records to an open engagement with an active external reviewer.
    let (status, eng) = post(
        &app,
        "/api/audit-engagements",
        &op_a,
        json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "freeze-eng-1",
            "title": "Frozen Snapshot Verification Audit",
            "reviewerMemberId": "rev-a",
            "periodFrom": days_ago(today, 10),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 14),
            "selections": [],
            "internalAuditIds": [&ia_id],
            "managementReviewIds": [&mr_id],
            "nonconformityIds": [&nc_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng}");
    let eng_id = eng["id"].as_str().unwrap().to_owned();

    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/release"),
        &op_a,
        json!({ "workspaceId": workspace, "memberId": "op-a" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Export the signed handoff package before post-pin writes and capture pinned revisions.
    let (status, handoff_before) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/export"),
        &reviewer,
        json!({ "workspaceId": workspace, "memberId": "rev-a" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{handoff_before}");
    let pinned_ia_rev = handoff_before["internalAudits"][0]["revision"]
        .as_i64()
        .unwrap();
    let pinned_mr_rev = handoff_before["managementReviews"][0]["revision"]
        .as_i64()
        .unwrap();
    let pinned_nc_rev = handoff_before["nonconformities"][0]["revision"]
        .as_i64()
        .unwrap();
    assert_eq!(handoff_before["internalAudits"][0]["findings"], json!([]));
    assert_eq!(
        handoff_before["managementReviews"][0]["actions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        handoff_before["managementReviews"][0]["actions"][0]["id"],
        a1_id
    );
    assert_eq!(
        handoff_before["managementReviews"][0]["actions"][0]["status"],
        "open"
    );
    assert_eq!(
        handoff_before["nonconformities"][0]["effectivenessReviews"],
        json!([])
    );

    // Post-pin write (a): record a new finding on IA.
    let (status, ia_after_finding) = post(
        &app,
        &format!("/api/internal-audits/{ia_id}/findings"),
        &op_a,
        json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "freeze-ia-post-pin-finding",
            "grade": "minor_nonconformity",
            "title": "Post-pin finding",
            "description": "Must never leak into the pinned snapshot."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ia_after_finding}");
    assert_eq!(
        ia_after_finding["audit"]["findings"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Post-pin write (b): add second action A2 on MR and complete pre-pin action A1.
    let (status, mr_with_a2) = post(
        &app,
        &format!("/api/management-reviews/{mr_id}/actions"),
        &op_a,
        json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "freeze-mr-a2",
            "title": "Post-pin follow-up action A2",
            "ownerMemberId": "op-b",
            "dueOn": days_ahead(today, 45)
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mr_with_a2}");

    let (status, mr_after_complete) = post(
        &app,
        &format!("/api/management-reviews/{mr_id}/actions/{a1_id}/complete"),
        &op_a,
        json!({ "workspaceId": workspace, "memberId": "op-a" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{mr_after_complete}");
    assert_eq!(
        mr_after_complete["review"]["actions"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // Post-pin write (c): record a not_effective effectiveness review on NC by operator B.
    let (status, nc_after_review) = post(
        &app,
        &format!("/api/nonconformities/{nc_id}/effectiveness-reviews"),
        &op_b,
        json!({
            "workspaceId": workspace,
            "memberId": "op-b",
            "requestId": "freeze-nc-post-pin-eff",
            "reviewedOn": today,
            "outcome": "not_effective",
            "notes": "Post-pin verification failed; must stay hidden from pinned snapshot."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{nc_after_review}");
    assert_eq!(
        nc_after_review["nonconformity"]["effectivenessReviews"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Re-read engagement as operator and reviewer, standalone reviewer reads, and re-export handoff.
    let (status, op_eng) = get(&app, &format!("/api/audit-engagements/{eng_id}"), &op_a).await;
    assert_eq!(status, StatusCode::OK, "{op_eng}");
    let (status, rev_eng) = get(&app, &format!("/api/audit-engagements/{eng_id}"), &reviewer).await;
    assert_eq!(status, StatusCode::OK, "{rev_eng}");

    let (status, rev_ia) = get(&app, &format!("/api/internal-audits/{ia_id}"), &reviewer).await;
    assert_eq!(status, StatusCode::OK, "{rev_ia}");
    let (status, rev_mr) = get(&app, &format!("/api/management-reviews/{mr_id}"), &reviewer).await;
    assert_eq!(status, StatusCode::OK, "{rev_mr}");
    let (status, rev_nc) = get(&app, &format!("/api/nonconformities/{nc_id}"), &reviewer).await;
    assert_eq!(status, StatusCode::OK, "{rev_nc}");

    let (status, rev_ia_list) = get(&app, "/api/internal-audits", &reviewer).await;
    assert_eq!(status, StatusCode::OK, "{rev_ia_list}");
    let (status, rev_mr_list) = get(&app, "/api/management-reviews", &reviewer).await;
    assert_eq!(status, StatusCode::OK, "{rev_mr_list}");
    let (status, rev_mr_revs) = get(
        &app,
        &format!("/api/management-reviews/{mr_id}/revisions"),
        &reviewer,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev_mr_revs}");
    let (status, rev_nc_list) = get(&app, "/api/nonconformities", &reviewer).await;
    assert_eq!(status, StatusCode::OK, "{rev_nc_list}");

    let (status, handoff_after) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/export"),
        &reviewer,
        json!({ "workspaceId": workspace, "memberId": "rev-a" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{handoff_after}");

    // Assert pinned IA still has 0 findings everywhere.
    for ia_snap in [
        &op_eng["internalAudits"][0],
        &rev_eng["internalAudits"][0],
        &handoff_after["internalAudits"][0],
        &rev_ia["audit"],
    ] {
        assert_eq!(ia_snap["id"], ia_id, "{ia_snap}");
        assert_eq!(ia_snap["revision"], pinned_ia_rev, "{ia_snap}");
        assert_eq!(ia_snap["findings"], json!([]), "{ia_snap}");
    }
    assert_eq!(rev_ia_list["audits"][0]["id"], ia_id, "{rev_ia_list}");
    assert_eq!(
        rev_ia_list["audits"][0]["findingsCount"], 0,
        "{rev_ia_list}"
    );

    // Assert pinned MR still has only A1 in open state (not A2, not completed) and frozen counts.
    for mr_snap in [
        &op_eng["managementReviews"][0],
        &rev_eng["managementReviews"][0],
        &handoff_after["managementReviews"][0],
        &rev_mr["review"],
    ] {
        assert_eq!(mr_snap["id"], mr_id, "{mr_snap}");
        assert_eq!(mr_snap["revision"], pinned_mr_rev, "{mr_snap}");
        let actions = mr_snap["actions"].as_array().unwrap();
        assert_eq!(actions.len(), 1, "{mr_snap}");
        assert_eq!(actions[0]["id"], a1_id, "{mr_snap}");
        assert_eq!(actions[0]["status"], "open", "{mr_snap}");
        assert!(actions[0]["completedBy"].is_null(), "{mr_snap}");
        assert!(actions[0]["completedAt"].is_null(), "{mr_snap}");
        if let Some(count) = mr_snap.get("actionsCount").and_then(Value::as_i64) {
            assert_eq!(count, 1, "{mr_snap}");
        }
        if let Some(open_count) = mr_snap.get("openActionsCount").and_then(Value::as_i64) {
            assert_eq!(open_count, 1, "{mr_snap}");
        }
    }
    assert_eq!(rev_mr_list["reviews"][0]["id"], mr_id, "{rev_mr_list}");
    assert_eq!(
        rev_mr_list["reviews"][0]["actionsCount"], 1,
        "{rev_mr_list}"
    );
    assert_eq!(
        rev_mr_list["reviews"][0]["openActionsCount"], 1,
        "{rev_mr_list}"
    );
    assert_eq!(
        rev_mr_revs["revisions"][0]["revision"], pinned_mr_rev,
        "{rev_mr_revs}"
    );
    assert_eq!(
        rev_mr_revs["revisions"][0]["actionsCount"], 1,
        "{rev_mr_revs}"
    );
    assert_eq!(
        rev_mr_revs["revisions"][0]["openActionsCount"], 1,
        "{rev_mr_revs}"
    );

    // Assert pinned NC still has 0 effectiveness reviews everywhere.
    for nc_snap in [
        &op_eng["nonconformities"][0],
        &rev_eng["nonconformities"][0],
        &handoff_after["nonconformities"][0],
        &rev_nc["nonconformity"],
    ] {
        assert_eq!(nc_snap["id"], nc_id, "{nc_snap}");
        assert_eq!(nc_snap["revision"], pinned_nc_rev, "{nc_snap}");
        assert_eq!(nc_snap["effectivenessReviews"], json!([]), "{nc_snap}");
    }
    assert_eq!(
        rev_nc_list["nonconformities"][0]["id"], nc_id,
        "{rev_nc_list}"
    );
    assert_eq!(
        rev_nc_list["nonconformities"][0]["effectivenessReviewsCount"], 0,
        "{rev_nc_list}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn control_owner_and_contributor_own_corrective_actions_and_missing_owners_route_cleanly() {
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let mgr = sign_in_as(
        &pool,
        &app,
        &workspace,
        "mgr",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let owner = sign_in_as(
        &pool,
        &app,
        &workspace,
        "owner",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let contrib = sign_in_as(
        &pool,
        &app,
        &workspace,
        "contrib",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let admin = sign_in_as(
        &pool,
        &app,
        &workspace,
        "admin",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let tester = sign_in_as(&pool, &app, &workspace, "tester", Role::Tester, &[]).await;
    let participant = sign_in_as(&pool, &app, &workspace, "part", Role::Participant, &[]).await;
    let today = today(&pool).await;
    let default_due = days_ahead(today, 30);

    // ComplianceManager creates 3 open nonconformities owned by ControlOwner, Contributor, and self.
    let mut created_ids = Vec::new();
    for (req, title, desc, assigned_owner) in [
        (
            "own-nc-owner",
            "Owner NC",
            "Owned by control owner.",
            "owner",
        ),
        (
            "own-nc-contrib",
            "Contributor NC",
            "Owned by contributor.",
            "contrib",
        ),
        (
            "own-nc-mgr",
            "Manager NC",
            "Owned by compliance manager.",
            "mgr",
        ),
    ] {
        let (status, body) = post(
            &app,
            "/api/nonconformities",
            &mgr,
            json!({
                "workspaceId": workspace,
                "memberId": "mgr",
                "requestId": req,
                "sourceKind": "incident",
                "title": title,
                "description": desc,
                "severity": "high",
                "ownerMemberId": assigned_owner,
                "discoveredOn": today
            }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        created_ids.push(body["nonconformity"]["id"].as_str().unwrap().to_owned());
    }
    let nc_owner = created_ids[0].clone();
    let nc_contrib = created_ids[1].clone();
    let nc_mgr = created_ids[2].clone();

    // ControlOwner sees only their own corrective action in /api/my-work and /api/nonconformities.
    let (status, owner_work) = get(&app, "/api/my-work", &owner).await;
    assert_eq!(status, StatusCode::OK, "{owner_work}");
    let owner_items = all_work_items(&owner_work);
    assert!(
        owner_items
            .iter()
            .any(|item| item["kind"] == "corrective_action" && item["id"] == nc_owner),
        "{owner_work}"
    );
    assert!(
        !owner_items
            .iter()
            .any(|item| item["id"] == nc_contrib || item["id"] == nc_mgr),
        "{owner_work}"
    );

    let (status, owner_list) = get(&app, "/api/nonconformities", &owner).await;
    assert_eq!(status, StatusCode::OK, "{owner_list}");
    assert_eq!(owner_list["total"], 1, "{owner_list}");
    let owner_rows = owner_list["nonconformities"].as_array().unwrap();
    assert_eq!(owner_rows.len(), 1, "{owner_list}");
    assert_eq!(owner_rows[0]["id"], nc_owner, "{owner_list}");

    let (status, owner_detail) =
        get(&app, &format!("/api/nonconformities/{nc_owner}"), &owner).await;
    assert_eq!(status, StatusCode::OK, "{owner_detail}");
    assert_eq!(owner_detail["nonconformity"]["id"], nc_owner);

    let (status, owner_revs) = get(
        &app,
        &format!("/api/nonconformities/{nc_owner}/revisions"),
        &owner,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{owner_revs}");
    assert_eq!(owner_revs["revisions"].as_array().unwrap().len(), 1);

    // Other NCs answer 404 byte-identical to missing ID 999999 for ControlOwner.
    let (missing_status, missing_bytes, _) = raw_call(
        &app,
        Method::GET,
        "/api/nonconformities/999999",
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    for other_id in [&nc_contrib, &nc_mgr] {
        let path = format!("/api/nonconformities/{other_id}");
        let (status, bytes, _) = raw_call(&app, Method::GET, &path, Some(&owner), None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(bytes, missing_bytes, "{path} vs missing");
    }

    // ControlOwner can update remediation details and status to action_completed on their own NC.
    let (status, owner_updated) = post(
        &app,
        &format!("/api/nonconformities/{nc_owner}/revisions"),
        &owner,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "owner",
            "requestId": "owner-nc-rev2",
            "title": "Owner NC",
            "description": "Owned by control owner.",
            "correction": "Revoked stale admin session.",
            "rootCause": "Automated offboarding webhook missed secondary IdP.",
            "correctiveAction": "Connected secondary IdP to offboarding pipeline.",
            "ownerMemberId": "owner",
            "dueOn": default_due,
            "controlId": null,
            "status": "action_completed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{owner_updated}");
    let (status, owner_readback) =
        get(&app, &format!("/api/nonconformities/{nc_owner}"), &owner).await;
    assert_eq!(status, StatusCode::OK, "{owner_readback}");
    assert_eq!(owner_readback["nonconformity"]["revision"], 2);
    assert_eq!(
        owner_readback["nonconformity"]["correction"],
        "Revoked stale admin session."
    );
    assert_eq!(
        owner_readback["nonconformity"]["rootCause"],
        "Automated offboarding webhook missed secondary IdP."
    );
    assert_eq!(
        owner_readback["nonconformity"]["correctiveAction"],
        "Connected secondary IdP to offboarding pipeline."
    );
    assert_eq!(
        owner_readback["nonconformity"]["status"],
        "action_completed"
    );

    // ControlOwner attempting to change ownerMemberId or dueOn gets 403 role_not_allowed.
    let (status, bad_owner_change) = post(
        &app,
        &format!("/api/nonconformities/{nc_owner}/revisions"),
        &owner,
        json!({
            "expectedRevision": 2,
            "workspaceId": workspace,
            "memberId": "owner",
            "requestId": "owner-nc-reassign-refused",
            "title": "Owner NC",
            "description": "Owned by control owner.",
            "correction": "Revoked stale admin session.",
            "rootCause": "Automated offboarding webhook missed secondary IdP.",
            "correctiveAction": "Connected secondary IdP to offboarding pipeline.",
            "ownerMemberId": "mgr",
            "dueOn": default_due,
            "controlId": null,
            "status": "action_completed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{bad_owner_change}");
    assert_eq!(bad_owner_change["error"], "role_not_allowed");

    let (status, bad_due_change) = post(
        &app,
        &format!("/api/nonconformities/{nc_owner}/revisions"),
        &owner,
        json!({
            "expectedRevision": 2,
            "workspaceId": workspace,
            "memberId": "owner",
            "requestId": "owner-nc-due-refused",
            "title": "Owner NC",
            "description": "Owned by control owner.",
            "correction": "Revoked stale admin session.",
            "rootCause": "Automated offboarding webhook missed secondary IdP.",
            "correctiveAction": "Connected secondary IdP to offboarding pipeline.",
            "ownerMemberId": "owner",
            "dueOn": days_ahead(today, 45),
            "dueReason": "Attempting unauthorized due date extension.",
            "controlId": null,
            "status": "action_completed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{bad_due_change}");
    assert_eq!(bad_due_change["error"], "role_not_allowed");

    let (status, owner_unchanged) =
        get(&app, &format!("/api/nonconformities/{nc_owner}"), &owner).await;
    assert_eq!(status, StatusCode::OK, "{owner_unchanged}");
    assert_eq!(owner_unchanged["nonconformity"]["revision"], 2);
    assert_eq!(owner_unchanged["nonconformity"]["ownerMemberId"], "owner");
    assert_eq!(
        owner_unchanged["nonconformity"]["dueOn"],
        json!(default_due)
    );

    // ControlOwner revising someone else's NC returns 404; recording effectiveness review returns 403.
    let (status, owner_other_revise) = post(
        &app,
        &format!("/api/nonconformities/{nc_contrib}/revisions"),
        &owner,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "owner",
            "requestId": "owner-revise-contrib",
            "title": "Contributor NC",
            "description": "Owned by contributor.",
            "correctiveAction": "Unauthorized edit",
            "ownerMemberId": "contrib",
            "dueOn": default_due,
            "controlId": null,
            "status": "action_completed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{owner_other_revise}");

    let (status, owner_eff) = post(
        &app,
        &format!("/api/nonconformities/{nc_owner}/effectiveness-reviews"),
        &owner,
        json!({
            "workspaceId": workspace,
            "memberId": "owner",
            "requestId": "owner-eff-refused",
            "reviewedOn": today,
            "outcome": "effective",
            "notes": "Control owner cannot record effectiveness reviews."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{owner_eff}");
    assert_eq!(owner_eff["error"], "role_not_allowed");

    // Contributor sees only nc_contrib in /api/my-work and /api/nonconformities.
    let (status, contrib_work) = get(&app, "/api/my-work", &contrib).await;
    assert_eq!(status, StatusCode::OK, "{contrib_work}");
    let contrib_items = all_work_items(&contrib_work);
    assert!(
        contrib_items
            .iter()
            .any(|item| item["kind"] == "corrective_action" && item["id"] == nc_contrib),
        "{contrib_work}"
    );
    assert!(
        !contrib_items
            .iter()
            .any(|item| item["id"] == nc_owner || item["id"] == nc_mgr),
        "{contrib_work}"
    );

    let (status, contrib_list) = get(&app, "/api/nonconformities", &contrib).await;
    assert_eq!(status, StatusCode::OK, "{contrib_list}");
    assert_eq!(contrib_list["total"], 1, "{contrib_list}");
    let contrib_rows = contrib_list["nonconformities"].as_array().unwrap();
    assert_eq!(contrib_rows.len(), 1, "{contrib_list}");
    assert_eq!(contrib_rows[0]["id"], nc_contrib, "{contrib_list}");

    let (status, contrib_detail) = get(
        &app,
        &format!("/api/nonconformities/{nc_contrib}"),
        &contrib,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{contrib_detail}");
    let (status, _) = get(&app, &format!("/api/nonconformities/{nc_owner}"), &contrib).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Contributor can update correctiveAction and status to action_completed on nc_contrib.
    let (status, contrib_updated) = post(
        &app,
        &format!("/api/nonconformities/{nc_contrib}/revisions"),
        &contrib,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "contrib",
            "requestId": "contrib-nc-rev2",
            "title": "Contributor NC",
            "description": "Owned by contributor.",
            "correctiveAction": "Rotated exposed service key and added secret scan.",
            "ownerMemberId": "contrib",
            "dueOn": default_due,
            "controlId": null,
            "status": "action_completed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{contrib_updated}");
    let (status, contrib_readback) = get(
        &app,
        &format!("/api/nonconformities/{nc_contrib}"),
        &contrib,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{contrib_readback}");
    assert_eq!(contrib_readback["nonconformity"]["revision"], 2);
    assert_eq!(
        contrib_readback["nonconformity"]["correctiveAction"],
        "Rotated exposed service key and added secret scan."
    );
    assert_eq!(
        contrib_readback["nonconformity"]["status"],
        "action_completed"
    );

    // Contributor attempting to change ownerMemberId or dueOn gets 403 role_not_allowed.
    let (status, contrib_bad_owner) = post(
        &app,
        &format!("/api/nonconformities/{nc_contrib}/revisions"),
        &contrib,
        json!({
            "expectedRevision": 2,
            "workspaceId": workspace,
            "memberId": "contrib",
            "requestId": "contrib-nc-reassign-refused",
            "title": "Contributor NC",
            "description": "Owned by contributor.",
            "correctiveAction": "Rotated exposed service key and added secret scan.",
            "ownerMemberId": "mgr",
            "dueOn": default_due,
            "controlId": null,
            "status": "action_completed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{contrib_bad_owner}");
    assert_eq!(contrib_bad_owner["error"], "role_not_allowed");

    let (status, contrib_bad_due) = post(
        &app,
        &format!("/api/nonconformities/{nc_contrib}/revisions"),
        &contrib,
        json!({
            "expectedRevision": 2,
            "workspaceId": workspace,
            "memberId": "contrib",
            "requestId": "contrib-nc-due-refused",
            "title": "Contributor NC",
            "description": "Owned by contributor.",
            "correctiveAction": "Rotated exposed service key and added secret scan.",
            "ownerMemberId": "contrib",
            "dueOn": days_ahead(today, 45),
            "dueReason": "Unauthorized due date change.",
            "controlId": null,
            "status": "action_completed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{contrib_bad_due}");
    assert_eq!(contrib_bad_due["error"], "role_not_allowed");

    let (status, contrib_unchanged) = get(
        &app,
        &format!("/api/nonconformities/{nc_contrib}"),
        &contrib,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{contrib_unchanged}");
    assert_eq!(contrib_unchanged["nonconformity"]["revision"], 2);
    assert_eq!(
        contrib_unchanged["nonconformity"]["ownerMemberId"],
        "contrib"
    );
    assert_eq!(
        contrib_unchanged["nonconformity"]["dueOn"],
        json!(default_due)
    );

    // Administrator, Tester, and Participant are refused /api/nonconformities and see no corrective actions.
    let forbidden = (
        StatusCode::FORBIDDEN,
        json!({ "error": "role_not_allowed" }),
    );
    for (label, cookie) in [
        ("administrator", &admin),
        ("tester", &tester),
        ("participant", &participant),
    ] {
        assert_eq!(
            get(&app, "/api/nonconformities", cookie).await,
            forbidden,
            "{label}"
        );
        let (status, work) = get(&app, "/api/my-work", cookie).await;
        assert_eq!(status, StatusCode::OK, "{label}: {work}");
        assert!(
            !all_work_items(&work)
                .iter()
                .any(|item| item["kind"] == "corrective_action"),
            "{label}: {work}"
        );
    }

    // Remove Contributor's assignment eligibility (demote to Administrator preset, as missing_owners tests do).
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&workspace)
    .bind("contrib")
    .bind(&[Preset::Administrator][..])
    .execute(&pool)
    .await
    .unwrap();

    // ComplianceManager sees nc_contrib as corrective_action with primaryAction == assign_owner and ZERO remediation_task rows.
    let (status, mgr_work) = get(&app, "/api/my-work", &mgr).await;
    assert_eq!(status, StatusCode::OK, "{mgr_work}");
    let mgr_items = all_work_items(&mgr_work);
    let nc_contrib_rows: Vec<_> = mgr_items
        .iter()
        .copied()
        .filter(|item| item["kind"] == "corrective_action" && item["id"] == nc_contrib)
        .collect();
    assert_eq!(nc_contrib_rows.len(), 1, "{mgr_work}");
    assert_eq!(
        nc_contrib_rows[0]["primaryAction"], "assign_owner",
        "{mgr_work}"
    );
    assert!(
        !mgr_items
            .iter()
            .any(|item| item["kind"] == "remediation_task"),
        "{mgr_work}"
    );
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
async fn nonconformity_due_date_rule_matches_across_prior_day_exception_and_revision() {
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let priya = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let ines = sign_in_as(&pool, &app, &workspace, "ines", Role::Reviewer, &[]).await;
    let today = today(&pool).await;

    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-due-fail', 'Production change approval', 'Synthetic check', 'northwind/api',
                 statement_timestamp(), 'failed'::check_status, 'rule')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let (_, fail_rev) = get(&app, "/api/checks/chk-due-fail/review", &priya).await;
    let fail_sel = json!({
        "kind": "check",
        "checkId": "chk-due-fail",
        "evidenceRevisionDigest": fail_rev["evidenceRevisionDigest"]
    });

    let (status, eng) = post(
        &app,
        "/api/audit-engagements",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "eng-due-1",
            "title": "Prior-Day Exception Audit",
            "reviewerMemberId": "ines",
            "periodFrom": days_ago(today, 10),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 30),
            "selections": [&fail_sel]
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

    let (status, exception_fb) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/feedback"),
        &ines,
        json!({
            "workspaceId": workspace,
            "memberId": "ines",
            "requestId": "fb-due-exception",
            "action": "disposition",
            "selection": &fail_sel,
            "disposition": "exception_noted",
            "rationale": "Production release merged without secondary approval."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{exception_fb}");
    let exception_id = exception_fb["id"].as_str().unwrap().to_owned();
    let exception_id_num: i64 = exception_id.parse().unwrap();

    // Explicitly backdate audit_engagement_feedback.recorded_at by 4 days.
    let recorded_date: NaiveDate = sqlx::query_scalar(
        "UPDATE audit_engagement_feedback
         SET recorded_at = recorded_at - interval '4 days'
         WHERE workspace_id = $1 AND engagement_id = $2 AND id = $3
         RETURNING (recorded_at AT TIME ZONE 'UTC')::date",
    )
    .bind(&workspace)
    .bind(&eng_id)
    .bind(exception_id_num)
    .fetch_one(&pool)
    .await
    .unwrap();
    let expected_default_due = days_ahead(recorded_date, 30);
    let today_plus_30 = days_ahead(today, 30);
    assert_ne!(today_plus_30, expected_default_due);

    // Passing today + 30 without dueReason MUST fail with 400 due_reason_required.
    let (status, bad_default) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/feedback/{exception_id}/nonconformity"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-due-bad-today30",
            "severity": "high",
            "ownerMemberId": "priya",
            "dueOn": today_plus_30
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_default}");
    assert_eq!(bad_default["error"], "due_reason_required");

    // Passing dueOn: null succeeds (201) with discoveredOn == recorded_date and defaultDueOn == dueOn == recorded_date + 30.
    let (status, created) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/feedback/{exception_id}/nonconformity"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-due-default",
            "severity": "high",
            "ownerMemberId": "priya",
            "dueOn": null
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let nc = &created["nonconformity"];
    let nc_id = nc["id"].as_str().unwrap().to_owned();
    let nc_title = nc["title"].as_str().unwrap().to_owned();
    let nc_desc = nc["description"].as_str().unwrap().to_owned();
    assert_eq!(nc["discoveredOn"], json!(recorded_date));
    assert_eq!(nc["defaultDueOn"], json!(expected_default_due));
    assert_eq!(nc["dueOn"], json!(expected_default_due));
    assert!(nc["dueReason"].is_null());

    // Revising dueOn to recorded_date + 45 without dueReason fails with 400 due_reason_required.
    let extended_due = days_ahead(recorded_date, 45);
    let (status, missing_reason) = post(
        &app,
        &format!("/api/nonconformities/{nc_id}/revisions"),
        &priya,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-due-rev-no-reason",
            "title": &nc_title,
            "description": &nc_desc,
            "ownerMemberId": "priya",
            "dueOn": extended_due,
            "dueReason": null,
            "status": "open"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{missing_reason}");
    assert_eq!(missing_reason["error"], "due_reason_required");

    let (status, after_refusal) = get(&app, &format!("/api/nonconformities/{nc_id}"), &priya).await;
    assert_eq!(status, StatusCode::OK, "{after_refusal}");
    assert_eq!(after_refusal["nonconformity"]["revision"], 1);
    assert_eq!(
        after_refusal["nonconformity"]["dueOn"],
        json!(expected_default_due)
    );
    assert!(after_refusal["nonconformity"]["dueReason"].is_null());

    // Supplying dueReason succeeds and persists.
    let (status, extended) = post(
        &app,
        &format!("/api/nonconformities/{nc_id}/revisions"),
        &priya,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-due-rev-with-reason",
            "title": &nc_title,
            "description": &nc_desc,
            "ownerMemberId": "priya",
            "dueOn": extended_due,
            "dueReason": "Vendor change freeze requires 45-day window.",
            "status": "open"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{extended}");
    assert_eq!(extended["nonconformity"]["revision"], 2);
    assert_eq!(extended["nonconformity"]["dueOn"], json!(extended_due));
    assert_eq!(
        extended["nonconformity"]["dueReason"],
        "Vendor change freeze requires 45-day window."
    );

    let (status, extended_readback) =
        get(&app, &format!("/api/nonconformities/{nc_id}"), &priya).await;
    assert_eq!(status, StatusCode::OK, "{extended_readback}");
    assert_eq!(
        extended_readback["nonconformity"]["dueOn"],
        json!(extended_due)
    );
    assert_eq!(
        extended_readback["nonconformity"]["dueReason"],
        "Vendor change freeze requires 45-day window."
    );

    // Revising back to defaultDueOn with dueReason: null succeeds and clears dueReason.
    let (status, restored) = post(
        &app,
        &format!("/api/nonconformities/{nc_id}/revisions"),
        &priya,
        json!({
            "expectedRevision": 2,
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-due-rev-restore-default",
            "title": &nc_title,
            "description": &nc_desc,
            "ownerMemberId": "priya",
            "dueOn": expected_default_due,
            "dueReason": null,
            "status": "open"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{restored}");
    assert_eq!(restored["nonconformity"]["revision"], 3);
    assert_eq!(
        restored["nonconformity"]["dueOn"],
        json!(expected_default_due)
    );
    assert!(restored["nonconformity"]["dueReason"].is_null());

    let (status, restored_readback) =
        get(&app, &format!("/api/nonconformities/{nc_id}"), &priya).await;
    assert_eq!(status, StatusCode::OK, "{restored_readback}");
    assert_eq!(
        restored_readback["nonconformity"]["dueOn"],
        json!(expected_default_due)
    );
    assert!(restored_readback["nonconformity"]["dueReason"].is_null());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn cadence_accepts_unbounded_calendar_intervals_and_management_review_accepts_large_payload()
{
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let priya = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let today = today(&pool).await;

    // Seed a completed audit and management review so interval-only due SQL exercises the PG path.
    let completed_day = days_ago(today, 30);
    let (status, _) = post(
        &app,
        "/api/internal-audits",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "cap-ia-1",
            "title": "Prior Audit For Long Interval",
            "scope": "ISMS scope",
            "criteria": "ISO 27001",
            "plannedDate": completed_day,
            "status": "completed",
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent.",
            "auditDate": completed_day,
            "areasCovered": "Access controls",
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
            "requestId": "cap-mr-1",
            "title": "Prior Review For Long Interval",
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
            "requestId": "cap-mr-1-complete",
            "expectedRevision": 1
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Intervals above the old invented 120-month / 3650-day caps succeed cleanly.
    let (status, cadence) = put(
        &app,
        "/api/governance/cadence",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "internalAuditIntervalMonths": 240,
            "managementReviewIntervalMonths": 240,
            "effectivenessCheckDays": 5000
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cadence}");
    assert_eq!(cadence["cadence"]["internalAudit"]["intervalMonths"], 240);
    assert_eq!(
        cadence["cadence"]["managementReview"]["intervalMonths"],
        240
    );
    assert_eq!(cadence["cadence"]["effectivenessCheckDays"], 5000);
    assert!(cadence["cadence"]["internalAudit"]["nextDueOn"].is_string());
    assert!(cadence["cadence"]["managementReview"]["nextDueOn"].is_string());

    // Queue and readiness queries handle > 120 month intervals without date overflow.
    let (status, work) = get(&app, "/api/my-work", &priya).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    let (status, attention) = get(&app, "/api/workspace/readiness/needs-attention", &priya).await;
    assert_eq!(status, StatusCode::OK, "{attention}");

    // Zero, negative, and calendar-overflow values are refused with 400 invalid_request.
    for invalid_payload in [
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "internalAuditIntervalMonths": 0
        }),
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "managementReviewIntervalMonths": 0
        }),
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "effectivenessCheckDays": 0
        }),
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "internalAuditIntervalMonths": 1_000_000
        }),
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "managementReviewIntervalMonths": 1_000_000
        }),
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "effectivenessCheckDays": 5_000_000
        }),
    ] {
        let (status, body) = put(&app, "/api/governance/cadence", &priya, invalid_payload).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "invalid_request");
    }

    // Refused writes leave the previously saved cadences untouched.
    let (status, unchanged) = get(&app, "/api/governance/cadence", &priya).await;
    assert_eq!(status, StatusCode::OK, "{unchanged}");
    assert_eq!(unchanged["cadence"]["internalAudit"]["intervalMonths"], 240);
    assert_eq!(
        unchanged["cadence"]["managementReview"]["intervalMonths"],
        240
    );
    assert_eq!(unchanged["cadence"]["effectivenessCheckDays"], 5000);

    // Clearing all cadence fields back to null really clears them and reads back as not_set.
    let (status, cleared) = put(
        &app,
        "/api/governance/cadence",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "internalAuditIntervalMonths": null,
            "internalAuditNextDueOn": null,
            "managementReviewIntervalMonths": null,
            "managementReviewNextDueOn": null,
            "effectivenessCheckDays": null
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    let (status, read_cleared) = get(&app, "/api/governance/cadence", &priya).await;
    assert_eq!(status, StatusCode::OK, "{read_cleared}");
    assert!(read_cleared["cadence"]["internalAudit"]["intervalMonths"].is_null());
    assert_eq!(read_cleared["cadence"]["internalAudit"]["state"], "not_set");
    assert!(read_cleared["cadence"]["managementReview"]["intervalMonths"].is_null());
    assert_eq!(
        read_cleared["cadence"]["managementReview"]["state"],
        "not_set"
    );
    assert!(read_cleared["cadence"]["effectivenessCheckDays"].is_null());

    // Management review accepts a valid payload well above 128 KiB without 413 Payload Too Large.
    let long_text = "a".repeat(2000);
    let decisions: Vec<Value> = (0..50)
        .map(|_| {
            json!({
                "category": "continual_improvement",
                "summary": &long_text
            })
        })
        .collect();
    let inputs: Vec<Value> = [
        "prior_actions",
        "context_and_scope_changes",
        "performance_and_control_health",
        "incidents_and_exercises",
        "audit_results_and_nonconformities",
        "risk_assessment_and_exceptions",
        "supplier_security",
        "stakeholder_feedback_and_improvement",
    ]
    .into_iter()
    .map(|key| {
        json!({
            "key": key,
            "status": "addressed",
            "summary": &long_text
        })
    })
    .collect();
    let attendees: Vec<Value> = (0..50)
        .map(|i| {
            json!({
                "name": format!("Executive Attendee {i:02} {}", "x".repeat(80)),
                "roleTitle": format!("Leadership Representative {i:02} {}", "y".repeat(80))
            })
        })
        .collect();
    let large_body = json!({
        "workspaceId": workspace,
        "memberId": "priya",
        "requestId": "mr-large-payload",
        "title": "Annual Comprehensive Management Review",
        "reviewDate": today,
        "attendees": attendees,
        "inputs": inputs,
        "decisions": decisions,
        "summary": &long_text
    });
    assert!(
        large_body.to_string().len() > 128 * 1024,
        "payload must exceed old 128 KiB cap"
    );
    let (status, created_large) = post(&app, "/api/management-reviews", &priya, large_body).await;
    assert_eq!(status, StatusCode::CREATED, "{created_large}");
    assert_eq!(
        created_large["review"]["decisions"]
            .as_array()
            .unwrap()
            .len(),
        50
    );
    assert_eq!(
        created_large["review"]["attendees"]
            .as_array()
            .unwrap()
            .len(),
        50
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn detail_read_supports_pinned_revision_and_engagement_scope_across_multiple_engagements() {
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let op = sign_in_as(&pool, &app, &workspace, "op", Role::Operator, &[]).await;
    let reviewer = sign_in_as(&pool, &app, &workspace, "rev", Role::Reviewer, &[]).await;
    let owner = sign_in_as(
        &pool,
        &app,
        &workspace,
        "owner",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let today = today(&pool).await;

    // Create rev 1 of an internal audit, a management review, and a nonconformity owned by `owner`.
    let (status, ia) = post(
        &app,
        "/api/internal-audits",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "pin-read-ia-1",
            "title": "Audit Rev 1",
            "scope": "Initial scope",
            "criteria": "ISO 27001",
            "plannedDate": today,
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ia}");
    let ia_id = ia["audit"]["id"].as_str().unwrap().to_owned();

    let (status, mr) = post(
        &app,
        "/api/management-reviews",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "pin-read-mr-1",
            "title": "Review Rev 1",
            "reviewDate": today,
            "attendees": [{ "memberId": "op", "name": "Op", "roleTitle": "ISMS Manager" }],
            "inputs": complete_inputs_json()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mr}");
    let mr_id = mr["review"]["id"].as_str().unwrap().to_owned();

    let (status, nc) = post(
        &app,
        "/api/nonconformities",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "pin-read-nc-1",
            "sourceKind": "incident",
            "title": "NC Rev 1",
            "description": "Initial NC description.",
            "severity": "medium",
            "ownerMemberId": "owner",
            "discoveredOn": today
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{nc}");
    let nc_id = nc["nonconformity"]["id"].as_str().unwrap().to_owned();

    // Engagement A pins rev 1 of all three records and is released to `rev`.
    let (status, eng_a) = post(
        &app,
        "/api/audit-engagements",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "pin-read-eng-a",
            "title": "Engagement A",
            "reviewerMemberId": "rev",
            "periodFrom": days_ago(today, 10),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 14),
            "selections": [],
            "internalAuditIds": [&ia_id],
            "managementReviewIds": [&mr_id],
            "nonconformityIds": [&nc_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_a}");
    let eng_a_id = eng_a["id"].as_str().unwrap().to_owned();
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_a_id}/release"),
        &op,
        json!({ "workspaceId": workspace, "memberId": "op" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Advance all three records after Engagement A pinned rev 1.
    let (status, _) = post(
        &app,
        &format!("/api/internal-audits/{ia_id}/revisions"),
        &op,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "pin-read-ia-rev2",
            "title": "Audit Rev 2",
            "scope": "Expanded scope",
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
        &format!("/api/internal-audits/{ia_id}/findings"),
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "pin-read-ia-f1",
            "grade": "observation",
            "title": "Post-EngA finding",
            "description": "Added after Engagement A pinned rev 1."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = post(
        &app,
        &format!("/api/management-reviews/{mr_id}/revisions"),
        &op,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "pin-read-mr-rev2",
            "title": "Review Rev 2",
            "reviewDate": today,
            "attendees": [{ "memberId": "op", "name": "Op", "roleTitle": "ISMS Manager" }],
            "inputs": complete_inputs_json()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = post(
        &app,
        &format!("/api/management-reviews/{mr_id}/actions"),
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "pin-read-mr-a1",
            "title": "Post-EngA action",
            "ownerMemberId": "op",
            "dueOn": days_ahead(today, 30)
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = post(
        &app,
        &format!("/api/nonconformities/{nc_id}/revisions"),
        &op,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "pin-read-nc-rev2",
            "title": "NC Rev 2",
            "description": "Updated NC description.",
            "ownerMemberId": "owner",
            "dueOn": days_ahead(today, 90),
            "status": "action_completed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Engagement B pins the newer revisions (IA rev 3, MR rev 3, NC rev 2) for the same reviewer.
    let (status, eng_b) = post(
        &app,
        "/api/audit-engagements",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "pin-read-eng-b",
            "title": "Engagement B",
            "reviewerMemberId": "rev",
            "periodFrom": days_ago(today, 10),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 14),
            "selections": [],
            "internalAuditIds": [&ia_id],
            "managementReviewIds": [&mr_id],
            "nonconformityIds": [&nc_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_b}");
    let eng_b_id = eng_b["id"].as_str().unwrap().to_owned();
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_b_id}/release"),
        &op,
        json!({ "workspaceId": workspace, "memberId": "op" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Both operator and multi-engagement reviewer read Engagement A's pinned rev 1 cleanly.
    for cookie in [&op, &reviewer] {
        let (status, ia_pinned) = get(
            &app,
            &format!("/api/internal-audits/{ia_id}?revision=1&engagementId={eng_a_id}"),
            cookie,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{ia_pinned}");
        assert_eq!(ia_pinned["audit"]["revision"], 1);
        assert_eq!(ia_pinned["audit"]["title"], "Audit Rev 1");
        assert_eq!(ia_pinned["audit"]["findings"], json!([]));

        let (status, mr_pinned) = get(
            &app,
            &format!("/api/management-reviews/{mr_id}?revision=1&engagementId={eng_a_id}"),
            cookie,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{mr_pinned}");
        assert_eq!(mr_pinned["review"]["revision"], 1);
        assert_eq!(mr_pinned["review"]["title"], "Review Rev 1");
        assert_eq!(mr_pinned["review"]["actions"], json!([]));

        let (status, nc_pinned) = get(
            &app,
            &format!("/api/nonconformities/{nc_id}?revision=1&engagementId={eng_a_id}"),
            cookie,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{nc_pinned}");
        assert_eq!(nc_pinned["nonconformity"]["revision"], 1);
        assert_eq!(nc_pinned["nonconformity"]["title"], "NC Rev 1");

        // Mismatched revision against Engagement A's pin returns 404.
        let (status, _) = get(
            &app,
            &format!("/api/internal-audits/{ia_id}?revision=2&engagementId={eng_a_id}"),
            cookie,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    // Reviewer read event for engagementId=eng_a was recorded only against eng_a, not eng_b.
    let eng_a_reads: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND member_id = 'rev'
           AND kind = 'audit_internal_audit_read' AND audit_engagement_id = $2",
    )
    .bind(&workspace)
    .bind(&eng_a_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let eng_b_reads: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND member_id = 'rev'
           AND kind = 'audit_internal_audit_read' AND audit_engagement_id = $2",
    )
    .bind(&workspace)
    .bind(&eng_b_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(eng_a_reads, 1);
    assert_eq!(eng_b_reads, 0);

    // Without engagementId, reviewer defaults to max pinned (rev 3) and rejects rev > max_pinned.
    let (status, rev_default) =
        get(&app, &format!("/api/internal-audits/{ia_id}"), &reviewer).await;
    assert_eq!(status, StatusCode::OK, "{rev_default}");
    assert_eq!(rev_default["audit"]["revision"], 3);
    assert_eq!(
        rev_default["audit"]["findings"].as_array().unwrap().len(),
        1
    );
    let (status, _) = get(
        &app,
        &format!("/api/internal-audits/{ia_id}?revision=4"),
        &reviewer,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = get(
        &app,
        &format!("/api/internal-audits/{ia_id}?revision=0"),
        &reviewer,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // AssignedOwner can read historical revision 1 of their own NC, but engagementId returns 404.
    let (status, owner_rev1) = get(
        &app,
        &format!("/api/nonconformities/{nc_id}?revision=1"),
        &owner,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{owner_rev1}");
    assert_eq!(owner_rev1["nonconformity"]["revision"], 1);
    assert_eq!(owner_rev1["nonconformity"]["title"], "NC Rev 1");
    let (status, _) = get(
        &app,
        &format!("/api/nonconformities/{nc_id}?engagementId={eng_a_id}"),
        &owner,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = get(
        &app,
        &format!("/api/nonconformities?engagementId={eng_a_id}"),
        &owner,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = get(
        &app,
        &format!("/api/nonconformities?auditEngagementId={eng_a_id}"),
        &owner,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn pinned_revision_history_is_scoped_and_redacted_per_engagement_and_role() {
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let op = sign_in_as(&pool, &app, &workspace, "op", Role::Operator, &[]).await;
    let reviewer = sign_in_as(&pool, &app, &workspace, "rev", Role::Reviewer, &[]).await;
    let owner = sign_in_as(
        &pool,
        &app,
        &workspace,
        "owner",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let other_owner = sign_in_as(
        &pool,
        &app,
        &workspace,
        "other-owner",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let participant = sign_in_as(&pool, &app, &workspace, "part", Role::Participant, &[]).await;
    let today = today(&pool).await;

    // Create rev 1 of IA-1, IA-2 (unselected in Eng A, selected in Eng B), MR-1, and NC-1 (linked to IA-2).
    let (status, ia) = post(
        &app,
        "/api/internal-audits",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "hist-pin-ia-1",
            "title": "History Audit Rev 1",
            "scope": "Initial scope",
            "criteria": "ISO 27001",
            "plannedDate": today,
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ia}");
    let ia_id = ia["audit"]["id"].as_str().unwrap().to_owned();

    let (status, ia_src) = post(
        &app,
        "/api/internal-audits",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "hist-pin-ia-src",
            "title": "Source Audit Only In Eng B",
            "scope": "Secondary scope",
            "criteria": "ISO 27001",
            "plannedDate": today,
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ia_src}");
    let ia_src_id = ia_src["audit"]["id"].as_str().unwrap().to_owned();

    let (status, mr) = post(
        &app,
        "/api/management-reviews",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "hist-pin-mr-1",
            "title": "History Review Rev 1",
            "reviewDate": today,
            "attendees": [{ "memberId": "op", "name": "Op", "roleTitle": "ISMS Manager" }],
            "inputs": complete_inputs_json()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mr}");
    let mr_id = mr["review"]["id"].as_str().unwrap().to_owned();

    let (status, nc) = post(
        &app,
        "/api/nonconformities",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "hist-pin-nc-1",
            "sourceKind": "internal_audit",
            "internalAuditId": ia_src_id,
            "title": "History NC Rev 1",
            "description": "Initial NC linked to IA-2.",
            "severity": "medium",
            "ownerMemberId": "owner",
            "discoveredOn": today,
            "dueReason": "Aligned with quarterly access review"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{nc}");
    let nc_id = nc["nonconformity"]["id"].as_str().unwrap().to_owned();

    // Engagement A pins rev 1 of IA-1, MR-1, and NC-1 (NOT IA-2).
    let (status, eng_a) = post(
        &app,
        "/api/audit-engagements",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "hist-pin-eng-a",
            "title": "History Engagement A",
            "reviewerMemberId": "rev",
            "periodFrom": days_ago(today, 10),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 14),
            "selections": [],
            "internalAuditIds": [&ia_id],
            "managementReviewIds": [&mr_id],
            "nonconformityIds": [&nc_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_a}");
    let eng_a_id = eng_a["id"].as_str().unwrap().to_owned();
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_a_id}/release"),
        &op,
        json!({ "workspaceId": workspace, "memberId": "op" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Advance IA-1 to rev 3, MR-1 to rev 3, and NC-1 to rev 2 after Engagement A pinned rev 1.
    let (status, _) = post(
        &app,
        &format!("/api/internal-audits/{ia_id}/revisions"),
        &op,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "hist-pin-ia-rev2",
            "title": "History Audit Rev 2",
            "scope": "Expanded scope",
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
        &format!("/api/internal-audits/{ia_id}/findings"),
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "hist-pin-ia-f1",
            "grade": "observation",
            "title": "Post-EngA finding",
            "description": "Added after Engagement A pinned rev 1."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = post(
        &app,
        &format!("/api/management-reviews/{mr_id}/revisions"),
        &op,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "hist-pin-mr-rev2",
            "title": "History Review Rev 2",
            "reviewDate": today,
            "attendees": [{ "memberId": "op", "name": "Op", "roleTitle": "ISMS Manager" }],
            "inputs": complete_inputs_json()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = post(
        &app,
        &format!("/api/management-reviews/{mr_id}/actions"),
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "hist-pin-mr-a1",
            "title": "Post-EngA action",
            "ownerMemberId": "op",
            "dueOn": days_ahead(today, 30)
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Assigned owner saves an edit while preserving the existing dueReason even though dueOn == defaultDueOn.
    let (status, nc_rev2) = post(
        &app,
        &format!("/api/nonconformities/{nc_id}/revisions"),
        &owner,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "owner",
            "requestId": "hist-pin-nc-rev2",
            "title": "History NC Rev 2",
            "description": "Updated by assigned owner.",
            "ownerMemberId": "owner",
            "dueOn": days_ahead(today, 90),
            "dueReason": "Aligned with quarterly access review",
            "status": "action_completed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{nc_rev2}");

    // Engagement B pins the newer revisions AND selects IA-2 for the same reviewer.
    let (status, eng_b) = post(
        &app,
        "/api/audit-engagements",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "hist-pin-eng-b",
            "title": "History Engagement B",
            "reviewerMemberId": "rev",
            "periodFrom": days_ago(today, 10),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 14),
            "selections": [],
            "internalAuditIds": [&ia_id, &ia_src_id],
            "managementReviewIds": [&mr_id],
            "nonconformityIds": [&nc_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_b}");
    let eng_b_id = eng_b["id"].as_str().unwrap().to_owned();
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_b_id}/release"),
        &op,
        json!({ "workspaceId": workspace, "memberId": "op" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Engagement C is completed (closed) so reviewer reads scoped to it must return 404.
    let (status, eng_c) = post(
        &app,
        "/api/audit-engagements",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "hist-pin-eng-c",
            "title": "Closed Engagement C",
            "reviewerMemberId": "rev",
            "periodFrom": days_ago(today, 10),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 14),
            "selections": [],
            "internalAuditIds": [&ia_id],
            "managementReviewIds": [&mr_id],
            "nonconformityIds": [&nc_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_c}");
    let eng_c_id = eng_c["id"].as_str().unwrap().to_owned();
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_c_id}/release"),
        &op,
        json!({ "workspaceId": workspace, "memberId": "op" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_c_id}/complete"),
        &op,
        json!({ "workspaceId": workspace, "memberId": "op" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Engagement D is open for `rev` but pins only IA-2 (not IA-1, MR-1, or NC-1).
    let (status, eng_d) = post(
        &app,
        "/api/audit-engagements",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "hist-pin-eng-d",
            "title": "Unselected Engagement D",
            "reviewerMemberId": "rev",
            "periodFrom": days_ago(today, 10),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 14),
            "selections": [],
            "internalAuditIds": [&ia_src_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_d}");
    let eng_d_id = eng_d["id"].as_str().unwrap().to_owned();
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_d_id}/release"),
        &op,
        json!({ "workspaceId": workspace, "memberId": "op" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Both operator and multi-engagement reviewer see ONLY revision 1 on Engagement A's pinned history,
    // and NC summary sources are redacted to Engagement A (hiding IA-2 even though reviewer sees IA-2 in Eng B).
    for (label, cookie) in [("operator", &op), ("reviewer", &reviewer)] {
        for suffix in [
            format!("?revision=1&engagementId={eng_a_id}"),
            format!("?engagementId={eng_a_id}"),
        ] {
            let (status, ia_hist) = get(
                &app,
                &format!("/api/internal-audits/{ia_id}/revisions{suffix}"),
                cookie,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{label} ia {suffix}: {ia_hist}");
            let ia_revs: Vec<i64> = ia_hist["revisions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["revision"].as_i64().unwrap())
                .collect();
            assert_eq!(ia_revs, vec![1], "{label} ia {suffix}: {ia_hist}");
            if label == "reviewer" {
                assert_no_active_key(&ia_hist, "reviewer pinned IA revisions");
            }

            let (status, mr_hist) = get(
                &app,
                &format!("/api/management-reviews/{mr_id}/revisions{suffix}"),
                cookie,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{label} mr {suffix}: {mr_hist}");
            let mr_revs: Vec<i64> = mr_hist["revisions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["revision"].as_i64().unwrap())
                .collect();
            assert_eq!(mr_revs, vec![1], "{label} mr {suffix}: {mr_hist}");
            if label == "reviewer" {
                assert_no_active_key(&mr_hist, "reviewer pinned MR revisions");
            }

            let (status, nc_hist) = get(
                &app,
                &format!("/api/nonconformities/{nc_id}/revisions{suffix}"),
                cookie,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{label} nc {suffix}: {nc_hist}");
            let nc_revs: Vec<i64> = nc_hist["revisions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["revision"].as_i64().unwrap())
                .collect();
            assert_eq!(nc_revs, vec![1], "{label} nc {suffix}: {nc_hist}");
            assert!(
                nc_hist["revisions"][0]["internalAuditId"].is_null(),
                "{label} nc {suffix} must redact unselected IA-2 in Engagement A: {nc_hist}"
            );
            if label == "reviewer" {
                assert_no_active_key(&nc_hist, "reviewer pinned NC revisions");
            }
        }

        // Engagement B exposes both revisions AND preserves IA-2 source because Engagement B selects IA-2.
        let (status, nc_b_hist) = get(
            &app,
            &format!("/api/nonconformities/{nc_id}/revisions?revision=2&engagementId={eng_b_id}"),
            cookie,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{label} nc eng_b: {nc_b_hist}");
        let nc_b_revs: Vec<i64> = nc_b_hist["revisions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["revision"].as_i64().unwrap())
            .collect();
        assert_eq!(nc_b_revs, vec![2, 1]);
        assert_eq!(
            nc_b_hist["revisions"][0]["internalAuditId"].as_str(),
            Some(ia_src_id.as_str())
        );

        // Mismatched revision against Engagement A's pin, unselected engagement, and out-of-range revision return 404.
        for path in [
            format!("/api/internal-audits/{ia_id}/revisions?revision=2&engagementId={eng_a_id}"),
            format!("/api/management-reviews/{mr_id}/revisions?revision=2&engagementId={eng_a_id}"),
            format!("/api/nonconformities/{nc_id}/revisions?revision=2&engagementId={eng_a_id}"),
            format!("/api/internal-audits/{ia_id}/revisions?engagementId={eng_d_id}"),
            format!("/api/management-reviews/{mr_id}/revisions?engagementId={eng_d_id}"),
            format!("/api/nonconformities/{nc_id}/revisions?engagementId={eng_d_id}"),
            format!("/api/internal-audits/{ia_id}/revisions?revision=99"),
            format!("/api/management-reviews/{mr_id}/revisions?revision=99"),
            format!("/api/nonconformities/{nc_id}/revisions?revision=99"),
        ] {
            let (status, body) = get(&app, &path, cookie).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{label} {path}: {body}");
        }

        // Invalid revision or engagementId returns 400.
        let (status, _) = get(
            &app,
            &format!("/api/internal-audits/{ia_id}/revisions?revision=0"),
            cookie,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Revision cap without engagementId caps history to revision <= 1.
        let (status, capped_ia) = get(
            &app,
            &format!("/api/internal-audits/{ia_id}/revisions?revision=1"),
            cookie,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{label} capped IA: {capped_ia}");
        assert_eq!(capped_ia["revisions"].as_array().unwrap().len(), 1);
        assert_eq!(capped_ia["revisions"][0]["revision"], 1);
    }

    // Closed engagement returns 404 to reviewer across all three revision endpoints.
    for path in [
        format!("/api/internal-audits/{ia_id}/revisions?engagementId={eng_c_id}"),
        format!("/api/management-reviews/{mr_id}/revisions?engagementId={eng_c_id}"),
        format!("/api/nonconformities/{nc_id}/revisions?engagementId={eng_c_id}"),
    ] {
        let (status, body) = get(&app, &path, &reviewer).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "closed {path}: {body}");
    }

    // AssignedOwner can cap their own NC history by revision, gets 404 for engagementId or nonexistent revision,
    // and non-owner gets 404.
    let (status, owner_hist) = get(
        &app,
        &format!("/api/nonconformities/{nc_id}/revisions?revision=1"),
        &owner,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{owner_hist}");
    assert_eq!(owner_hist["revisions"].as_array().unwrap().len(), 1);
    assert_eq!(owner_hist["revisions"][0]["revision"], 1);
    for (cookie, path) in [
        (
            &owner,
            format!("/api/nonconformities/{nc_id}/revisions?engagementId={eng_a_id}"),
        ),
        (
            &owner,
            format!("/api/nonconformities/{nc_id}/revisions?revision=99"),
        ),
        (
            &other_owner,
            format!("/api/nonconformities/{nc_id}/revisions?revision=1"),
        ),
    ] {
        let (status, body) = get(&app, &path, cookie).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
    }

    // Participant receives 403 role_not_allowed on all three revision endpoints.
    for path in [
        format!("/api/internal-audits/{ia_id}/revisions?revision=1&engagementId={eng_a_id}"),
        format!("/api/management-reviews/{mr_id}/revisions?revision=1&engagementId={eng_a_id}"),
        format!("/api/nonconformities/{nc_id}/revisions?revision=1&engagementId={eng_a_id}"),
    ] {
        let (status, body) = get(&app, &path, &participant).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {body}");
        assert_eq!(body["error"], "role_not_allowed");
    }
}
