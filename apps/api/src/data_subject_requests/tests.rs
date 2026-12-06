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
const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const BASE: &str = "/api/data-subject-requests";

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

fn router(pool: &PgPool) -> Router {
    crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    )
}

async fn send_raw(
    app: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(path);
    if body.is_some() {
        builder = builder
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/json");
    } else {
        builder = builder.header(header::ORIGIN, ORIGIN);
    }
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let request = builder
        .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, headers, bytes)
}

async fn send_json(
    app: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, _headers, bytes) = send_raw(app, method, path, cookie, body).await;
    let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

async fn setup_pool() -> PgPool {
    let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
        .await
        .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    pool
}

fn create_body(workspace: &str, member: &str, request_id: &str, received_on: &str) -> Value {
    json!({
        "workspaceId": workspace,
        "memberId": member,
        "requestId": request_id,
        "receivedOn": received_on,
        "intakeChannel": "web_form",
        "processingRole": "controller",
        "requesterType": "customer_user",
        "requestTypes": ["access"],
        "summary": "Account access request under GDPR Art. 15",
        "ownerMemberId": member,
        "identityVerificationStatus": "pending",
        "requesterDetails": {
            "fullName": "Jane Confidential",
            "contactEmail": "jane.confidential@example.invalid",
            "contactDetails": "+44 20 7946 0999",
            "identifyingNotes": "Matched internal account acct-9981"
        }
    })
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn happy_flow_month_end_leap_year_pause_verify_respond_and_pseudonymised_export() {
    let pool = setup_pool().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let privacy_cookie = sign_in_as(
        &pool,
        &app,
        &workspace,
        "priya",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;

    // Create a Program scope system to link as an affected system.
    let (scope_status, scope_resp) = send_json(
        &app,
        Method::POST,
        "/api/program/scope",
        Some(&privacy_cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "scope-crm",
            "kind": "system",
            "name": "Customer CRM",
            "description": "Primary customer profile store"
        })),
    )
    .await;
    assert_eq!(scope_status, StatusCode::CREATED, "{scope_resp}");
    let scope_id = scope_resp["entry"]["id"].as_str().unwrap().to_owned();

    // 1. Non-leap year 31 Jan -> 28 Feb
    let mut body = create_body(&workspace, "priya", "dsr-jan31-nonleap", "2026-01-31");
    body["requestTypes"] = json!(["access", "erasure"]);
    body["affectedSystemIds"] = json!([scope_id]);
    let (status, created) = send_json(
        &app,
        Method::POST,
        BASE,
        Some(&privacy_cookie),
        Some(body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["request"]["initialDueOn"], "2026-02-28");
    assert_eq!(created["request"]["effectiveDueOn"], "2026-02-28");
    assert_eq!(created["request"]["art19Applicable"], true);
    assert_eq!(created["request"]["art19NoticeStatus"], "pending");
    assert_eq!(
        created["request"]["requesterDetails"]["fullName"],
        "Jane Confidential"
    );
    assert_eq!(
        created["request"]["affectedSystems"][0]["scopeEntryId"],
        scope_id
    );
    let dsr_id = created["request"]["id"].as_str().unwrap().to_owned();

    // Idempotent replay returns 200 OK with same ID; reused requestId with different payload returns 409.
    let (replay_status, replay) = send_json(
        &app,
        Method::POST,
        BASE,
        Some(&privacy_cookie),
        Some(body.clone()),
    )
    .await;
    assert_eq!(replay_status, StatusCode::OK, "{replay}");
    assert_eq!(replay["request"]["id"], dsr_id);

    let mut mutated = body;
    mutated["summary"] = json!("Different summary for same requestId");
    let (conflict_status, conflict) = send_json(
        &app,
        Method::POST,
        BASE,
        Some(&privacy_cookie),
        Some(mutated),
    )
    .await;
    assert_eq!(conflict_status, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict["error"], "request_id_reused");

    // 2. Leap year 31 Jan 2024 -> 29 Feb 2024
    let leap_body = create_body(&workspace, "priya", "dsr-jan31-leap", "2024-01-31");
    let (leap_status, leap_created) = send_json(
        &app,
        Method::POST,
        BASE,
        Some(&privacy_cookie),
        Some(leap_body),
    )
    .await;
    assert_eq!(leap_status, StatusCode::CREATED, "{leap_created}");
    assert_eq!(leap_created["request"]["initialDueOn"], "2024-02-29");

    // 3. Pause clock for identity-verification wait (5 days: Feb 2 -> Feb 7)
    let (pause_status, paused) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/pause"),
        Some(&privacy_cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "reason": "identity_verification_wait",
            "pausedOn": "2026-02-02",
            "note": "Awaiting account email challenge response"
        })),
    )
    .await;
    assert_eq!(pause_status, StatusCode::OK, "{paused}");
    assert_eq!(paused["request"]["clockPaused"], true);

    // Cannot respond while clock is paused
    let (blocked_status, blocked) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/response"),
        Some(&privacy_cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "outcome": "fulfilled",
            "respondedOn": "2026-02-10"
        })),
    )
    .await;
    assert_eq!(blocked_status, StatusCode::CONFLICT, "{blocked}");
    assert_eq!(blocked["error"], "clock_paused");

    // Verify identity on 2026-02-07 -> auto-resumes pause and adds exactly 5 days (28 Feb + 5 = 5 Mar)
    let (verify_status, verified) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/identity"),
        Some(&privacy_cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "status": "verified",
            "method": "Account email challenge",
            "verifiedOn": "2026-02-07"
        })),
    )
    .await;
    assert_eq!(verify_status, StatusCode::OK, "{verified}");
    assert_eq!(verified["request"]["clockPaused"], false);
    assert_eq!(verified["request"]["totalPausedDays"], 5);
    assert_eq!(verified["request"]["effectiveDueOn"], "2026-03-05");
    assert_eq!(verified["request"]["steps"]["verificationDone"], true);

    // Update workflow steps, Art. 19 recipient notice, and affected system execution
    let (wf_status, wf) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/workflow"),
        Some(&privacy_cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "assessmentDone": true,
            "executionDone": true,
            "art19NoticeStatus": "sent",
            "art19RecipientsNote": "Notified analytics subprocessor on 2026-02-20",
            "art19NotifiedOn": "2026-02-20",
            "thirdPartyRightsRedacted": true,
            "systemUpdates": [{
                "scopeEntryId": scope_id,
                "executionStatus": "completed",
                "completedOn": "2026-02-19",
                "note": "Exported and erased CRM profile"
            }]
        })),
    )
    .await;
    assert_eq!(wf_status, StatusCode::OK, "{wf}");
    assert_eq!(wf["request"]["art19NoticeStatus"], "sent");
    assert_eq!(
        wf["request"]["affectedSystems"][0]["executionStatus"],
        "completed"
    );

    // Respond before effective deadline (2026-03-01 <= 2026-03-05) -> closed_on_time
    let (resp_status, closed) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/response"),
        Some(&privacy_cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "outcome": "fulfilled",
            "respondedOn": "2026-03-01",
            "responseEvidenceRef": "sha256:delivery-receipt-001"
        })),
    )
    .await;
    assert_eq!(resp_status, StatusCode::OK, "{closed}");
    assert_eq!(closed["request"]["answeredLate"], false);
    assert_eq!(closed["request"]["queueState"], "closed_on_time");
    assert_eq!(closed["request"]["effectiveDueOnAtClose"], "2026-03-05");

    // Period export MUST be strictly pseudonymised (zero requester PII anywhere in exported bytes)
    let (exp_status, exp_headers, exp_bytes) = send_raw(
        &app,
        Method::POST,
        &format!("{BASE}/export"),
        Some(&privacy_cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-04-01"
        })),
    )
    .await;
    assert_eq!(exp_status, StatusCode::OK);
    assert!(
        exp_headers[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .contains("data-subject-requests-2026-01-01-to-2026-04-01.json")
    );
    let exp_text = String::from_utf8(exp_bytes).unwrap();
    for forbidden_pii in [
        "Jane Confidential",
        "jane.confidential@example.invalid",
        "+44 20 7946 0999",
        "acct-9981",
        "requesterDetails",
    ] {
        assert!(
            !exp_text.contains(forbidden_pii),
            "export leaked restricted field/value {forbidden_pii}: {exp_text}"
        );
    }
    let exported: Value = serde_json::from_str(&exp_text).unwrap();
    assert_eq!(exported["pseudonymisedOnly"], true);
    assert_eq!(exported["timelinessSummary"]["totalReceived"], 1);
    assert_eq!(exported["timelinessSummary"]["closedOnTime"], 1);
    assert_eq!(exported["timelinessSummary"]["closedLate"], 0);
    assert_eq!(exported["rows"][0]["id"], dsr_id);
    assert_eq!(exported["rows"][0]["answeredLate"], false);

    // Activity events emitted via access_events with zero PII
    let event_kinds: Vec<String> = sqlx::query_scalar(
        "SELECT kind FROM access_events WHERE workspace_id = $1 AND kind LIKE 'dsr_%' ORDER BY id ASC",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(event_kinds.contains(&"dsr_created".to_owned()));
    assert!(event_kinds.contains(&"dsr_clock_paused".to_owned()));
    assert!(event_kinds.contains(&"dsr_identity_updated".to_owned()));
    assert!(event_kinds.contains(&"dsr_closed".to_owned()));
    assert!(event_kinds.contains(&"dsr_exported".to_owned()));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn extension_requires_reason_and_in_window_notification_date_and_applies_once() {
    let pool = setup_pool().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let cookie = sign_in_as(
        &pool,
        &app,
        &workspace,
        "priya",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;

    let (status, created) = send_json(
        &app,
        Method::POST,
        BASE,
        Some(&cookie),
        Some(create_body(&workspace, "priya", "dsr-ext", "2026-01-31")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let dsr_id = created["request"]["id"].as_str().unwrap().to_owned();
    let ext_path = format!("{BASE}/{dsr_id}/extension");

    // Refused without reason
    let (st, resp) = send_json(
        &app,
        Method::POST,
        &ext_path,
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "additionalMonths": 2,
            "extensionNotifiedOn": "2026-02-15"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{resp}");
    assert_eq!(resp["error"], "extension_reason_required");

    // Refused with blank reason
    let (st, resp) = send_json(
        &app,
        Method::POST,
        &ext_path,
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "additionalMonths": 2,
            "extensionReason": "   ",
            "extensionNotifiedOn": "2026-02-15"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{resp}");
    assert_eq!(resp["error"], "extension_reason_required");

    // Refused without notification date
    let (st, resp) = send_json(
        &app,
        Method::POST,
        &ext_path,
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "additionalMonths": 2,
            "extensionReason": "High volume of legacy archives"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{resp}");
    assert_eq!(resp["error"], "extension_notification_date_required");

    // Refused when notification date is outside initial 1-month window (after 2026-02-28)
    let (st, resp) = send_json(
        &app,
        Method::POST,
        &ext_path,
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "additionalMonths": 2,
            "extensionReason": "High volume of legacy archives",
            "extensionNotifiedOn": "2026-03-01"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{resp}");
    assert_eq!(resp["error"], "extension_notice_outside_initial_month");

    // Refused when additionalMonths > 2
    let (st, resp) = send_json(
        &app,
        Method::POST,
        &ext_path,
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "additionalMonths": 3,
            "extensionReason": "Too many months",
            "extensionNotifiedOn": "2026-02-15"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{resp}");
    assert_eq!(resp["error"], "invalid_extension_months");

    // Valid +2 month extension: 2026-01-31 + 3 months = 2026-04-30
    let (st, extended) = send_json(
        &app,
        Method::POST,
        &ext_path,
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "additionalMonths": 2,
            "extensionReason": "Complex multi-system retrieval across archived backups",
            "extensionNotifiedOn": "2026-02-15"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{extended}");
    assert_eq!(extended["request"]["extensionApplied"], true);
    assert_eq!(extended["request"]["extensionMonths"], 2);
    assert_eq!(extended["request"]["extendedDueOn"], "2026-04-30");
    assert_eq!(extended["request"]["effectiveDueOn"], "2026-04-30");

    // Second extension is refused
    let (st, second) = send_json(
        &app,
        Method::POST,
        &ext_path,
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "additionalMonths": 1,
            "extensionReason": "Attempting second extension",
            "extensionNotifiedOn": "2026-02-20"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{second}");
    assert_eq!(second["error"], "extension_already_applied");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn late_response_stays_permanently_late_after_close_and_anonymisation() {
    let pool = setup_pool().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let cookie = sign_in_as(
        &pool,
        &app,
        &workspace,
        "priya",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;

    let (status, created) = send_json(
        &app,
        Method::POST,
        BASE,
        Some(&cookie),
        Some(create_body(&workspace, "priya", "dsr-late", "2026-01-15")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let dsr_id = created["request"]["id"].as_str().unwrap().to_owned();

    // Refusal requires refusalReason
    let (st, no_reason) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/response"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "outcome": "refused",
            "respondedOn": "2026-02-20"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{no_reason}");
    assert_eq!(no_reason["error"], "refusal_reason_required");

    // Record response 5 days after 2026-02-15 deadline
    let (st, closed) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/response"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "outcome": "fulfilled",
            "respondedOn": "2026-02-20",
            "responseEvidenceRef": "late-delivery-proof-1"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{closed}");
    assert_eq!(closed["request"]["answeredLate"], true);
    assert_eq!(closed["request"]["queueState"], "closed_late");
    assert_eq!(closed["request"]["effectiveDueOnAtClose"], "2026-02-15");

    // Editing or re-closing a closed request is refused
    let (edit_st, edit_resp) = send_json(
        &app,
        Method::PUT,
        &format!("{BASE}/{dsr_id}"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intakeChannel": "email",
            "processingRole": "controller",
            "requesterType": "customer_user",
            "requestTypes": ["access"],
            "summary": "Attempt to alter closed request",
            "ownerMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(edit_st, StatusCode::CONFLICT, "{edit_resp}");
    assert_eq!(edit_resp["error"], "request_already_closed");

    // Anonymise closed request -> PII deleted, answeredLate remains permanently true
    let (anon_st, anon) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/anonymise"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya"
        })),
    )
    .await;
    assert_eq!(anon_st, StatusCode::OK, "{anon}");
    assert_eq!(anon["request"]["answeredLate"], true);
    assert_eq!(anon["request"]["queueState"], "closed_late");
    assert_eq!(anon["request"]["respondedOn"], "2026-02-20");
    assert_eq!(anon["request"]["effectiveDueOnAtClose"], "2026-02-15");
    assert!(anon["request"].get("requesterDetails").is_none());
    assert!(anon["request"]["anonymisedAt"].is_string());

    // Database trigger refuses clearing answered_late even directly in SQL
    let trigger_err = sqlx::query(
        "UPDATE data_subject_requests SET answered_late = false WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(dsr_id.parse::<i64>().unwrap())
    .execute(&pool)
    .await;
    assert!(
        trigger_err.is_err(),
        "DB trigger must forbid clearing answered_late"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn privacy_capability_and_role_boundaries_redact_non_privacy_operators_and_refuse_others() {
    let pool = setup_pool().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();

    let privacy_cookie = sign_in_as(
        &pool,
        &app,
        &workspace,
        "privacy-mgr",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let admin_cookie = sign_in_as(
        &pool,
        &app,
        &workspace,
        "sys-admin",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let owner_cookie = sign_in_as(
        &pool,
        &app,
        &workspace,
        "ctrl-owner",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let contributor_cookie = sign_in_as(
        &pool,
        &app,
        &workspace,
        "contrib",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let tester_cookie = sign_in_as(&pool, &app, &workspace, "tester", Role::Tester, &[]).await;
    let participant_cookie = sign_in_as(
        &pool,
        &app,
        &workspace,
        "participant",
        Role::Participant,
        &[],
    )
    .await;

    let (st, created) = send_json(
        &app,
        Method::POST,
        BASE,
        Some(&privacy_cookie),
        Some(create_body(
            &workspace,
            "privacy-mgr",
            "dsr-priv",
            "2026-02-01",
        )),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let dsr_id = created["request"]["id"].as_str().unwrap().to_owned();

    // Privacy holder reads identifying details on both detail and /requester
    let (st, req_resp) = send_json(
        &app,
        Method::GET,
        &format!("{BASE}/{dsr_id}/requester"),
        Some(&privacy_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{req_resp}");
    assert_eq!(
        req_resp["requesterDetails"]["fullName"],
        "Jane Confidential"
    );
    assert_eq!(
        req_resp["requesterDetails"]["contactEmail"],
        "jane.confidential@example.invalid"
    );

    // Administrator & ControlOwner (non-privacy operators):
    // - see counts, status & pseudonymous requesterRef on list & detail
    // - NEVER receive requesterDetails
    // - get 403 role_not_allowed on /requester and on write routes
    for (label, cookie) in [
        ("administrator", &admin_cookie),
        ("control_owner", &owner_cookie),
    ] {
        let (list_st, list_resp) = send_json(&app, Method::GET, BASE, Some(cookie), None).await;
        assert_eq!(list_st, StatusCode::OK, "{label}: {list_resp}");
        assert_eq!(list_resp["canReadRequesterDetails"], false, "{label}");
        assert_eq!(list_resp["canManage"], false, "{label}");
        assert_eq!(list_resp["counts"]["total"], 1, "{label}");
        assert!(
            !list_resp.to_string().contains("Jane Confidential"),
            "{label} list leaked PII"
        );

        let (det_st, det_resp) = send_json(
            &app,
            Method::GET,
            &format!("{BASE}/{dsr_id}"),
            Some(cookie),
            None,
        )
        .await;
        assert_eq!(det_st, StatusCode::OK, "{label}: {det_resp}");
        assert!(
            det_resp["request"].get("requesterDetails").is_none(),
            "{label} detail leaked PII"
        );
        assert!(
            !det_resp.to_string().contains("Jane Confidential"),
            "{label} detail leaked PII"
        );

        let (req_st, req_err) = send_json(
            &app,
            Method::GET,
            &format!("{BASE}/{dsr_id}/requester"),
            Some(cookie),
            None,
        )
        .await;
        assert_eq!(
            req_st,
            StatusCode::FORBIDDEN,
            "{label} /requester: {req_err}"
        );
        assert_eq!(req_err["error"], "role_not_allowed", "{label}");

        let (create_st, create_err) = send_json(
            &app,
            Method::POST,
            BASE,
            Some(cookie),
            Some(create_body(
                &workspace,
                "sys-admin",
                "unauth-create",
                "2026-02-02",
            )),
        )
        .await;
        assert_eq!(
            create_st,
            StatusCode::FORBIDDEN,
            "{label} POST: {create_err}"
        );
        assert_eq!(create_err["error"], "role_not_allowed", "{label}");
    }

    // Contributor, Tester, Participant get 403 role_not_allowed on list, detail, /requester, export
    for (label, cookie) in [
        ("contributor", &contributor_cookie),
        ("tester", &tester_cookie),
        ("participant", &participant_cookie),
    ] {
        for (method, path, body) in [
            (Method::GET, BASE.to_owned(), None),
            (Method::GET, format!("{BASE}/{dsr_id}"), None),
            (Method::GET, format!("{BASE}/{dsr_id}/requester"), None),
            (
                Method::POST,
                format!("{BASE}/export"),
                Some(json!({
                    "workspaceId": workspace,
                    "memberId": label,
                    "periodFrom": "2026-01-01",
                    "periodUntil": "2026-04-01"
                })),
            ),
        ] {
            let (st, resp) = send_json(&app, method, &path, Some(cookie), body).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "{label} {path}: {resp}");
            assert_eq!(resp["error"], "role_not_allowed", "{label} {path}");
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewer_sees_only_selected_pseudonymised_rows_and_cross_workspace_is_404() {
    let pool = setup_pool().await;
    let app = router(&pool);
    let workspace_a = access::random_token().unwrap();
    let workspace_b = access::random_token().unwrap();

    let op_a = sign_in_as(
        &pool,
        &app,
        &workspace_a,
        "op-a",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let rev_a = sign_in_as(&pool, &app, &workspace_a, "rev-a", Role::Reviewer, &[]).await;
    let op_b = sign_in_as(
        &pool,
        &app,
        &workspace_b,
        "op-b",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;

    // Create two DSRs in Workspace A
    let (st1, dsr1) = send_json(
        &app,
        Method::POST,
        BASE,
        Some(&op_a),
        Some(create_body(&workspace_a, "op-a", "dsr-a1", "2026-02-01")),
    )
    .await;
    assert_eq!(st1, StatusCode::CREATED);
    let dsr1_id = dsr1["request"]["id"].as_str().unwrap().to_owned();

    let (st2, dsr2) = send_json(
        &app,
        Method::POST,
        BASE,
        Some(&op_a),
        Some(create_body(&workspace_a, "op-a", "dsr-a2", "2026-02-02")),
    )
    .await;
    assert_eq!(st2, StatusCode::CREATED);
    let dsr2_id = dsr2["request"]["id"].as_str().unwrap().to_owned();

    // Reviewer sees 0 rows before engagement selection
    let (st, empty_list) = send_json(&app, Method::GET, BASE, Some(&rev_a), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(empty_list["counts"]["total"], 0);
    assert_eq!(empty_list["requests"].as_array().unwrap().len(), 0);

    // Create a vendor so the audit engagement has at least one baseline selection, then release it.
    let (v_st, vendor) = send_json(
        &app,
        Method::POST,
        "/api/vendors",
        Some(&op_a),
        Some(json!({
            "workspaceId": workspace_a,
            "memberId": "op-a",
            "requestId": "vendor-for-dsr-eng",
            "name": "Example Processor",
            "service": "Hosted analytics",
            "ownerMemberId": "op-a",
            "dataShared": "internal",
            "processingRole": "processor",
            "country": "Ireland"
        })),
    )
    .await;
    assert_eq!(v_st, StatusCode::CREATED, "{vendor}");
    let vendor_id = vendor["vendor"]["id"].as_str().unwrap().to_owned();

    // Create and release an open audit engagement for rev-a
    let (eng_st, eng) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        Some(&op_a),
        Some(json!({
            "workspaceId": workspace_a,
            "memberId": "op-a",
            "requestId": "eng-dsr-review",
            "title": "GDPR DSR audit sample",
            "reviewerMemberId": "rev-a",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-04-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "selections": [],
            "vendorIds": [vendor_id]
        })),
    )
    .await;
    assert_eq!(eng_st, StatusCode::CREATED, "{eng}");
    let eng_id = eng["id"].as_str().unwrap().to_owned();

    let (rel_st, rel) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/release"),
        Some(&op_a),
        Some(json!({ "workspaceId": workspace_a, "memberId": "op-a" })),
    )
    .await;
    assert_eq!(rel_st, StatusCode::OK, "{rel}");

    // Select ONLY dsr1 for the engagement
    let (sel_st, sel) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr1_id}/engagements"),
        Some(&op_a),
        Some(json!({
            "workspaceId": workspace_a,
            "memberId": "op-a",
            "engagementId": eng_id
        })),
    )
    .await;
    assert_eq!(sel_st, StatusCode::OK, "{sel}");

    // Reviewer sees ONLY dsr1, strictly pseudonymised
    let (st, rev_list) = send_json(&app, Method::GET, BASE, Some(&rev_a), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rev_list["counts"]["total"], 1);
    assert_eq!(rev_list["requests"][0]["id"], dsr1_id);
    assert!(!rev_list.to_string().contains("Jane Confidential"));

    let (st, rev_detail) = send_json(
        &app,
        Method::GET,
        &format!("{BASE}/{dsr1_id}"),
        Some(&rev_a),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rev_detail}");
    assert!(rev_detail["request"].get("requesterDetails").is_none());
    assert!(!rev_detail.to_string().contains("Jane Confidential"));

    // Unselected dsr2 answers 404 byte-identical to missing record 999999999
    let (unselected_st, _, unselected_bytes) = send_raw(
        &app,
        Method::GET,
        &format!("{BASE}/{dsr2_id}"),
        Some(&rev_a),
        None,
    )
    .await;
    let (missing_st, _, missing_bytes) = send_raw(
        &app,
        Method::GET,
        &format!("{BASE}/999999999"),
        Some(&rev_a),
        None,
    )
    .await;
    assert_eq!(unselected_st, StatusCode::NOT_FOUND);
    assert_eq!(missing_st, StatusCode::NOT_FOUND);
    assert_eq!(unselected_bytes, missing_bytes);

    // Reviewer export contains ONLY selected dsr1 and zero PII
    let (exp_st, _, exp_bytes) = send_raw(
        &app,
        Method::POST,
        &format!("{BASE}/export"),
        Some(&rev_a),
        Some(json!({
            "workspaceId": workspace_a,
            "memberId": "rev-a",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-04-01"
        })),
    )
    .await;
    assert_eq!(exp_st, StatusCode::OK);
    let exp_str = String::from_utf8(exp_bytes).unwrap();
    assert!(!exp_str.contains("Jane Confidential"));
    let exp_json: Value = serde_json::from_str(&exp_str).unwrap();
    assert_eq!(exp_json["rows"].as_array().unwrap().len(), 1);
    assert_eq!(exp_json["rows"][0]["id"], dsr1_id);

    // Reviewer read was recorded in access_events
    let read_recorded: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM access_events
            WHERE workspace_id = $1 AND member_id = 'rev-a' AND kind = 'audit_dsr_read'
              AND audit_engagement_id = $2 AND audit_item_id = $3
        )",
    )
    .bind(&workspace_a)
    .bind(&eng_id)
    .bind(&dsr1_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(read_recorded);

    // Cross-workspace operator (even with privacy:workspace) gets byte-identical 404
    let (x_st, _, x_bytes) = send_raw(
        &app,
        Method::GET,
        &format!("{BASE}/{dsr1_id}"),
        Some(&op_b),
        None,
    )
    .await;
    let (m_st, _, m_bytes) = send_raw(
        &app,
        Method::GET,
        &format!("{BASE}/999999999"),
        Some(&op_b),
        None,
    )
    .await;
    assert_eq!(x_st, StatusCode::NOT_FOUND);
    assert_eq!(m_st, StatusCode::NOT_FOUND);
    assert_eq!(x_bytes, m_bytes);

    let (x_req_st, _, x_req_bytes) = send_raw(
        &app,
        Method::GET,
        &format!("{BASE}/{dsr1_id}/requester"),
        Some(&op_b),
        None,
    )
    .await;
    assert_eq!(x_req_st, StatusCode::NOT_FOUND);
    assert_eq!(x_req_bytes, m_bytes);

    // Removing dsr1 from the engagement immediately revokes reviewer access
    let (rem_st, rem) = send_json(
        &app,
        Method::DELETE,
        &format!("{BASE}/{dsr1_id}/engagements/{eng_id}"),
        Some(&op_a),
        None,
    )
    .await;
    assert_eq!(rem_st, StatusCode::OK, "{rem}");
    let (after_rem_st, _) = send_json(
        &app,
        Method::GET,
        &format!("{BASE}/{dsr1_id}"),
        Some(&rev_a),
        None,
    )
    .await;
    assert_eq!(after_rem_st, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn retention_run_anonymises_closed_past_retention_and_preserves_deadline_audit_trail() {
    let pool = setup_pool().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let cookie = sign_in_as(
        &pool,
        &app,
        &workspace,
        "priya",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let today: NaiveDate = sqlx::query_scalar(&format!("SELECT {TODAY_UTC}"))
        .fetch_one(&pool)
        .await
        .unwrap();

    // Configure workspace retention to 30 days
    let (set_st, settings_resp) = send_json(
        &app,
        Method::PUT,
        &format!("{BASE}/settings"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "retentionDays": 30
        })),
    )
    .await;
    assert_eq!(set_st, StatusCode::OK, "{settings_resp}");
    assert_eq!(settings_resp["settings"]["retentionDays"], 30);
    assert!(settings_resp["settings"]["dueSoonDays"].is_null());

    // Request A: closed 45 days ago -> eligible for retention anonymisation
    let old_received = today.checked_sub_days(Days::new(60)).unwrap();
    let old_responded = today.checked_sub_days(Days::new(45)).unwrap();
    let (_, req_a) = send_json(
        &app,
        Method::POST,
        BASE,
        Some(&cookie),
        Some(create_body(
            &workspace,
            "priya",
            "dsr-ret-old",
            &old_received.to_string(),
        )),
    )
    .await;
    let id_a = req_a["request"]["id"].as_str().unwrap().to_owned();
    let (st_a, _) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{id_a}/response"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "outcome": "fulfilled",
            "respondedOn": old_responded.to_string(),
            "responseEvidenceRef": "proof-old"
        })),
    )
    .await;
    assert_eq!(st_a, StatusCode::OK);

    // Request B: closed 10 days ago -> within 30-day retention, must NOT be anonymised
    let recent_received = today.checked_sub_days(Days::new(20)).unwrap();
    let recent_responded = today.checked_sub_days(Days::new(10)).unwrap();
    let (_, req_b) = send_json(
        &app,
        Method::POST,
        BASE,
        Some(&cookie),
        Some(create_body(
            &workspace,
            "priya",
            "dsr-ret-recent",
            &recent_received.to_string(),
        )),
    )
    .await;
    let id_b = req_b["request"]["id"].as_str().unwrap().to_owned();
    let (st_b, _) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{id_b}/response"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "outcome": "fulfilled",
            "respondedOn": recent_responded.to_string()
        })),
    )
    .await;
    assert_eq!(st_b, StatusCode::OK);

    // Request C: still open -> must NOT be anonymised
    let (_, req_c) = send_json(
        &app,
        Method::POST,
        BASE,
        Some(&cookie),
        Some(create_body(
            &workspace,
            "priya",
            "dsr-ret-open",
            &old_received.to_string(),
        )),
    )
    .await;
    let id_c = req_c["request"]["id"].as_str().unwrap().to_owned();

    // Check list counts eligibleForRetention == 1
    let (_, before_list) = send_json(&app, Method::GET, BASE, Some(&cookie), None).await;
    assert_eq!(before_list["counts"]["eligibleForRetention"], 1);

    // Run retention anonymisation
    let (run_st, run_resp) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/retention/run"),
        Some(&cookie),
        Some(json!({ "workspaceId": workspace, "memberId": "priya" })),
    )
    .await;
    assert_eq!(run_st, StatusCode::OK, "{run_resp}");
    assert_eq!(run_resp["anonymisedCount"], 1);
    assert_eq!(run_resp["anonymisedIds"], json!([id_a]));

    // Request A: identifying details physically deleted; deadline audit trail completely preserved
    let (_, detail_a) = send_json(
        &app,
        Method::GET,
        &format!("{BASE}/{id_a}"),
        Some(&cookie),
        None,
    )
    .await;
    assert!(detail_a["request"].get("requesterDetails").is_none());
    assert!(detail_a["request"]["anonymisedAt"].is_string());
    assert_eq!(detail_a["request"]["receivedOn"], old_received.to_string());
    assert_eq!(
        detail_a["request"]["respondedOn"],
        old_responded.to_string()
    );
    assert_eq!(detail_a["request"]["answeredLate"], false);
    assert!(!detail_a["request"]["events"].as_array().unwrap().is_empty());

    let pii_rows_a: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM data_subject_request_requesters WHERE workspace_id = $1 AND dsr_id = $2",
    )
    .bind(&workspace)
    .bind(id_a.parse::<i64>().unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(pii_rows_a, 0);

    // Request B and Request C still retain identifying details
    for id in [&id_b, &id_c] {
        let (_, detail) = send_json(
            &app,
            Method::GET,
            &format!("{BASE}/{id}"),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(
            detail["request"]["requesterDetails"]["fullName"],
            "Jane Confidential"
        );
        assert!(detail["request"]["anonymisedAt"].is_null());
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn search_never_matches_restricted_pii_and_filters_work() {
    let pool = setup_pool().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let privacy_cookie = sign_in_as(
        &pool,
        &app,
        &workspace,
        "priya",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let admin_cookie = sign_in_as(
        &pool,
        &app,
        &workspace,
        "admin",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;

    let mut body = create_body(&workspace, "priya", "dsr-search-1", "2026-02-01");
    body["requesterRef"] = json!("DSR-SEARCH-42");
    body["requestTypes"] = json!(["objection"]);
    let (st, created) =
        send_json(&app, Method::POST, BASE, Some(&privacy_cookie), Some(body)).await;
    assert_eq!(st, StatusCode::CREATED);
    let dsr_id = created["request"]["id"].as_str().unwrap().to_owned();

    // Searching by restricted PII fullName/email returns 0 rows (prevents side-channel oracle!)
    let (st, pii_search) = send_json(
        &app,
        Method::GET,
        &format!("{BASE}?search=Jane%20Confidential"),
        Some(&admin_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pii_search["total"], 0);

    // Searching by pseudonymous requesterRef + requestType filter returns the row
    let (st, ref_search) = send_json(
        &app,
        Method::GET,
        &format!("{BASE}?search=DSR-SEARCH-42&requestType=objection"),
        Some(&admin_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ref_search["total"], 1);
    assert_eq!(ref_search["requests"][0]["requesterRef"], "DSR-SEARCH-42");

    // Explicit pause + resume and single-fact owner change
    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/pause"),
        Some(&privacy_cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "reason": "identity_verification_wait",
            "pausedOn": "2026-02-05"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, resumed) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/resume"),
        Some(&privacy_cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "resumedOn": "2026-02-08"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{resumed}");
    assert_eq!(resumed["request"]["clockPaused"], false);
    assert_eq!(resumed["request"]["totalPausedDays"], 3);
    assert_eq!(resumed["request"]["effectiveDueOn"], "2026-03-04");

    let (st, owned) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/owner"),
        Some(&privacy_cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "ownerMemberId": "admin"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{owned}");
    assert_eq!(owned["request"]["ownerMemberId"], "admin");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn period_export_includes_final_day_and_supports_same_day_range() {
    let pool = setup_pool().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let cookie = sign_in_as(
        &pool,
        &app,
        &workspace,
        "priya",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;

    let mut body = create_body(&workspace, "priya", "dsr-dec31", "2026-12-31");
    body["requesterRef"] = json!("DSR-2026-DEC31");
    let (st, created) = send_json(&app, Method::POST, BASE, Some(&cookie), Some(body)).await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let dsr_id = created["request"]["id"].as_str().unwrap().to_owned();

    // Inclusive Q4 export includes a request received on periodUntil (2026-12-31).
    let (q4_st, q4_export) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/export"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "periodFrom": "2026-10-01",
            "periodUntil": "2026-12-31"
        })),
    )
    .await;
    assert_eq!(q4_st, StatusCode::OK, "{q4_export}");
    assert_eq!(q4_export["timelinessSummary"]["totalReceived"], 1);
    let q4_rows = q4_export["rows"].as_array().unwrap();
    assert_eq!(q4_rows.len(), 1);
    assert_eq!(q4_rows[0]["id"], dsr_id);

    // Same-day export (periodFrom == periodUntil) succeeds and includes matching rows.
    let (day_st, day_export) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/export"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "periodFrom": "2026-12-31",
            "periodUntil": "2026-12-31"
        })),
    )
    .await;
    assert_eq!(day_st, StatusCode::OK, "{day_export}");
    assert_eq!(day_export["timelinessSummary"]["totalReceived"], 1);
    assert_eq!(day_export["rows"].as_array().unwrap().len(), 1);
    assert_eq!(day_export["rows"][0]["id"], dsr_id);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn overlapping_backdated_and_post_verification_pauses_are_rejected() {
    let pool = setup_pool().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let cookie = sign_in_as(
        &pool,
        &app,
        &workspace,
        "priya",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;

    let (st, created) = send_json(
        &app,
        Method::POST,
        BASE,
        Some(&cookie),
        Some(create_body(
            &workspace,
            "priya",
            "dsr-pause-overlap",
            "2026-01-31",
        )),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let dsr_id = created["request"]["id"].as_str().unwrap().to_owned();

    // First pause: 2026-02-01..2026-02-10 (+9 days -> effectiveDueOn = 2026-03-09).
    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/pause"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "reason": "identity_verification_wait",
            "pausedOn": "2026-02-01"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, resumed) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/resume"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "resumedOn": "2026-02-10"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{resumed}");
    assert_eq!(resumed["request"]["totalPausedDays"], 9);
    assert_eq!(resumed["request"]["effectiveDueOn"], "2026-03-09");

    // Overlapping second pause starting on 2026-02-01 must be rejected without inflating totalPausedDays.
    let (ov_st, ov_body) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/pause"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "reason": "identity_verification_wait",
            "pausedOn": "2026-02-01"
        })),
    )
    .await;
    assert!(
        ov_st == StatusCode::BAD_REQUEST || ov_st == StatusCode::CONFLICT,
        "expected overlapping pause rejection, got {ov_st}: {ov_body}"
    );

    // Backdated pause inside the finished interval (2026-02-05 < 2026-02-10) must also be rejected.
    let (back_st, back_body) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/pause"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "reason": "identity_verification_wait",
            "pausedOn": "2026-02-05"
        })),
    )
    .await;
    assert!(
        back_st == StatusCode::BAD_REQUEST || back_st == StatusCode::CONFLICT,
        "expected backdated pause rejection, got {back_st}: {back_body}"
    );

    // Once identity is verified, pausing for identity verification wait must be rejected.
    let (ver_st, _) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/identity"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "status": "verified",
            "verifiedOn": "2026-02-11"
        })),
    )
    .await;
    assert_eq!(ver_st, StatusCode::OK);

    let (post_ver_st, post_ver_body) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/pause"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "reason": "identity_verification_wait",
            "pausedOn": "2026-02-12"
        })),
    )
    .await;
    assert!(
        post_ver_st == StatusCode::BAD_REQUEST || post_ver_st == StatusCode::CONFLICT,
        "expected post-verification pause rejection, got {post_ver_st}: {post_ver_body}"
    );

    let (_, detail) = send_json(
        &app,
        Method::GET,
        &format!("{BASE}/{dsr_id}"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(detail["request"]["totalPausedDays"], 9);
    assert_eq!(detail["request"]["effectiveDueOn"], "2026-03-09");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn clearing_requester_details_via_put_deletes_restricted_pii_while_omission_preserves_it() {
    let pool = setup_pool().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let cookie = sign_in_as(
        &pool,
        &app,
        &workspace,
        "priya",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;

    let (st, created) = send_json(
        &app,
        Method::POST,
        BASE,
        Some(&cookie),
        Some(create_body(
            &workspace,
            "priya",
            "dsr-clear-pii",
            "2026-02-01",
        )),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let dsr_id = created["request"]["id"].as_str().unwrap().to_owned();

    // Omitting requesterDetails leaves stored PII untouched.
    let (omit_st, omit_resp) = send_json(
        &app,
        Method::PUT,
        &format!("{BASE}/{dsr_id}"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intakeChannel": "web_form",
            "processingRole": "controller",
            "requesterType": "customer_user",
            "requestTypes": ["access"],
            "summary": "Updated summary without touching requesterDetails",
            "ownerMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(omit_st, StatusCode::OK, "{omit_resp}");
    assert_eq!(
        omit_resp["request"]["requesterDetails"]["fullName"],
        "Jane Confidential"
    );

    // Explicit null requesterDetails deletes the data_subject_request_requesters row.
    let (clear_st, clear_resp) = send_json(
        &app,
        Method::PUT,
        &format!("{BASE}/{dsr_id}"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intakeChannel": "web_form",
            "processingRole": "controller",
            "requesterType": "customer_user",
            "requestTypes": ["access"],
            "summary": "Minimised request with requesterDetails cleared",
            "ownerMemberId": "priya",
            "requesterDetails": null
        })),
    )
    .await;
    assert_eq!(clear_st, StatusCode::OK, "{clear_resp}");
    assert!(
        clear_resp["request"].get("requesterDetails").is_none()
            || clear_resp["request"]["requesterDetails"].is_null(),
        "expected requesterDetails to be cleared, got: {clear_resp}"
    );

    let pii_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM data_subject_request_requesters WHERE workspace_id = $1 AND dsr_id = $2",
    )
    .bind(&workspace)
    .bind(dsr_id.parse::<i64>().unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        pii_rows, 0,
        "expected restricted requester row to be deleted"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn due_soon_window_comes_solely_from_server_config_without_default_or_cap() {
    let pool = setup_pool().await;
    let app_unset = router(&pool);
    let workspace = access::random_token().unwrap();
    let cookie = sign_in_as(
        &pool,
        &app_unset,
        &workspace,
        "priya",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;

    let today: NaiveDate = sqlx::query_scalar(&format!("SELECT {TODAY_UTC}"))
        .fetch_one(&pool)
        .await
        .unwrap();
    // Received 26 days ago -> initial due in ~2-5 days (inside old 7-day default).
    let recent_received = today.checked_sub_days(Days::new(26)).unwrap();
    let (st, created) = send_json(
        &app_unset,
        Method::POST,
        BASE,
        Some(&cookie),
        Some(create_body(
            &workspace,
            "priya",
            "dsr-due-window-1",
            &recent_received.to_string(),
        )),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let dsr_id = created["request"]["id"].as_str().unwrap().to_owned();

    // When OPEN_COMPLIANCE_DUE_SOON_DAYS is unset: no 7-day default, queueState is on_track.
    let (list_st, list_unset) = send_json(&app_unset, Method::GET, BASE, Some(&cookie), None).await;
    assert_eq!(list_st, StatusCode::OK, "{list_unset}");
    assert!(
        list_unset["settings"]["dueSoonDays"].is_null(),
        "expected null dueSoonDays when env window is unset, got: {}",
        list_unset["settings"]
    );
    assert_eq!(list_unset["counts"]["dueSoon"], 0);
    assert_eq!(list_unset["requests"][0]["queueState"], "on_track");

    // Extend by 1 month so effectiveDueOn is ~33-36 days ahead, then read with DueSoonWindow(45) (> 30!).
    let (ext_st, ext) = send_json(
        &app_unset,
        Method::POST,
        &format!("{BASE}/{dsr_id}/extension"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "additionalMonths": 1,
            "extensionReason": "Complex cross-system retrieval requiring Art. 12(3) extension",
            "extensionNotifiedOn": today.to_string()
        })),
    )
    .await;
    assert_eq!(ext_st, StatusCode::OK, "{ext}");

    let app_45 = router(&pool).layer(axum::Extension(crate::config::DueSoonWindow::of(45)));
    let (list45_st, list_45) = send_json(&app_45, Method::GET, BASE, Some(&cookie), None).await;
    assert_eq!(list45_st, StatusCode::OK, "{list_45}");
    assert_eq!(list_45["settings"]["dueSoonDays"], 45);
    assert_eq!(list_45["counts"]["dueSoon"], 1);
    assert_eq!(list_45["requests"][0]["queueState"], "due_soon");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn retention_has_no_default_returns_noop_when_unset_and_accepts_days_above_3650() {
    let pool = setup_pool().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let cookie = sign_in_as(
        &pool,
        &app,
        &workspace,
        "priya",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;

    let today: NaiveDate = sqlx::query_scalar(&format!("SELECT {TODAY_UTC}"))
        .fetch_one(&pool)
        .await
        .unwrap();
    let old_received = today.checked_sub_days(Days::new(500)).unwrap();
    let old_responded = today.checked_sub_days(Days::new(490)).unwrap();

    let (st, created) = send_json(
        &app,
        Method::POST,
        BASE,
        Some(&cookie),
        Some(create_body(
            &workspace,
            "priya",
            "dsr-ret-unset",
            &old_received.to_string(),
        )),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let dsr_id = created["request"]["id"].as_str().unwrap().to_owned();

    let (close_st, _) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/response"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "outcome": "fulfilled",
            "respondedOn": old_responded.to_string()
        })),
    )
    .await;
    assert_eq!(close_st, StatusCode::OK);

    // Fresh workspace has retentionDays: null and 0 eligible records.
    let (list_st, list) = send_json(&app, Method::GET, BASE, Some(&cookie), None).await;
    assert_eq!(list_st, StatusCode::OK, "{list}");
    assert!(
        list["settings"]["retentionDays"].is_null(),
        "expected null retentionDays by default, got: {}",
        list["settings"]
    );
    assert_eq!(list["counts"]["eligibleForRetention"], 0);

    // Running retention while unset is a 200 no-op that anonymises nothing.
    let (run_st, run_resp) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/retention/run"),
        Some(&cookie),
        Some(json!({ "workspaceId": workspace, "memberId": "priya" })),
    )
    .await;
    assert_eq!(run_st, StatusCode::OK, "{run_resp}");
    assert!(run_resp["retentionDays"].is_null(), "{run_resp}");
    assert!(run_resp["cutoffDate"].is_null(), "{run_resp}");
    assert_eq!(run_resp["anonymisedCount"], 0);
    assert_eq!(run_resp["anonymisedIds"], json!([]));

    let (_, detail) = send_json(
        &app,
        Method::GET,
        &format!("{BASE}/{dsr_id}"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(
        detail["request"]["requesterDetails"]["fullName"],
        "Jane Confidential"
    );

    // Setting retentionDays > 3650 up to u16::MAX (65535) succeeds; > u16::MAX fails with 400.
    let (set_st, set_resp) = send_json(
        &app,
        Method::PUT,
        &format!("{BASE}/settings"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "retentionDays": 5475
        })),
    )
    .await;
    assert_eq!(set_st, StatusCode::OK, "{set_resp}");
    assert_eq!(set_resp["settings"]["retentionDays"], 5475);

    let (max_st, max_resp) = send_json(
        &app,
        Method::PUT,
        &format!("{BASE}/settings"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "retentionDays": 65535
        })),
    )
    .await;
    assert_eq!(max_st, StatusCode::OK, "{max_resp}");
    assert_eq!(max_resp["settings"]["retentionDays"], 65535);

    let (over_st, _) = send_json(
        &app,
        Method::PUT,
        &format!("{BASE}/settings"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "retentionDays": 65536
        })),
    )
    .await;
    assert_eq!(over_st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reused_limits_accept_main_note_length_and_events_page_without_truncation() {
    let pool = setup_pool().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let cookie = sign_in_as(
        &pool,
        &app,
        &workspace,
        "priya",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let _other = sign_in_as(
        &pool,
        &app,
        &workspace,
        "omar",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;

    let (st, created) = send_json(
        &app,
        Method::POST,
        BASE,
        Some(&cookie),
        Some(create_body(
            &workspace,
            "priya",
            "dsr-limits-paging",
            "2026-02-01",
        )),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let dsr_id = created["request"]["id"].as_str().unwrap().to_owned();

    // Notes reuse main's TEXT_MAX (2000), so a 1200-char pause note and verification method succeed.
    let long_note = "n".repeat(1200);
    let (pause_st, pause_resp) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/pause"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "reason": "identity_verification_wait",
            "pausedOn": "2026-02-02",
            "note": long_note
        })),
    )
    .await;
    assert_eq!(pause_st, StatusCode::OK, "{pause_resp}");

    let (id_st, id_resp) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/identity"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "status": "verified",
            "verifiedOn": "2026-02-04",
            "method": long_note
        })),
    )
    .await;
    assert_eq!(id_st, StatusCode::OK, "{id_resp}");

    // Generate > 50 audit events and verify cursor paging returns every single event back to 'created'.
    for idx in 0..55 {
        let next_owner = if idx % 2 == 0 { "omar" } else { "priya" };
        let (own_st, own_resp) = send_json(
            &app,
            Method::POST,
            &format!("{BASE}/{dsr_id}/owner"),
            Some(&cookie),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "ownerMemberId": next_owner
            })),
        )
        .await;
        assert_eq!(own_st, StatusCode::OK, "{own_resp}");
    }

    let (det_st, det) = send_json(
        &app,
        Method::GET,
        &format!("{BASE}/{dsr_id}"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(det_st, StatusCode::OK, "{det}");
    let first_events = det["request"]["events"].as_array().unwrap();
    assert_eq!(
        first_events.len(),
        30,
        "expected PAGE_SIZE (30) events on first page"
    );
    let mut cursor = det["request"]["eventsNextBefore"]
        .as_str()
        .map(str::to_owned);
    assert!(
        cursor.is_some(),
        "expected eventsNextBefore cursor when > 30 events exist"
    );

    let mut all_kinds: Vec<String> = first_events
        .iter()
        .map(|ev| ev["kind"].as_str().unwrap().to_owned())
        .collect();
    while let Some(before) = cursor {
        let (page_st, page) = send_json(
            &app,
            Method::GET,
            &format!("{BASE}/{dsr_id}/events?before={before}"),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(page_st, StatusCode::OK, "{page}");
        for ev in page["events"].as_array().unwrap() {
            all_kinds.push(ev["kind"].as_str().unwrap().to_owned());
        }
        cursor = page["nextBefore"].as_str().map(str::to_owned);
    }
    // 1 created + 1 clock_paused + 1 clock_resumed + 1 identity_updated + 55 owner_changed = 59 events
    assert_eq!(all_kinds.len(), 59);
    assert_eq!(all_kinds.last().map(String::as_str), Some("created"));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn clearable_optional_fields_date_order_and_revoked_engagement_invariants() {
    let pool = setup_pool().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let cookie = sign_in_as(
        &pool,
        &app,
        &workspace,
        "priya",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let _reviewer = sign_in_as(&pool, &app, &workspace, "rev-1", Role::Reviewer, &[]).await;

    // Seed a Program scope system and an erasure request (art19Applicable = true).
    let (scope_st, scope_resp) = send_json(
        &app,
        Method::POST,
        "/api/program/scope",
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "scope-305-12",
            "kind": "system",
            "name": "Billing DB",
            "description": "Primary billing database"
        })),
    )
    .await;
    assert_eq!(scope_st, StatusCode::CREATED, "{scope_resp}");
    let scope_id = scope_resp["entry"]["id"].as_str().unwrap().to_owned();

    let mut body = create_body(&workspace, "priya", "dsr-305-12", "2026-03-10");
    body["requestTypes"] = json!(["erasure"]);
    body["affectedSystemIds"] = json!([scope_id]);
    let (st, created) = send_json(&app, Method::POST, BASE, Some(&cookie), Some(body)).await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let dsr_id = created["request"]["id"].as_str().unwrap().to_owned();

    // 1. Set and then clear identityVerificationMethod (no COALESCE trap).
    let (st, id_set) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/identity"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "status": "requested",
            "method": "Signed portal message"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{id_set}");
    assert_eq!(
        id_set["request"]["identityVerificationMethod"],
        "Signed portal message"
    );

    let (st, id_cleared) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/identity"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "status": "requested",
            "method": null
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{id_cleared}");
    assert!(
        id_cleared["request"]["identityVerificationMethod"].is_null(),
        "expected identityVerificationMethod cleared, got: {}",
        id_cleared["request"]["identityVerificationMethod"]
    );

    // 2. Reject art19NotifiedOn and system completedOn before receivedOn (2026-03-10).
    let (bad_art19, _) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/workflow"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intakeDone": true,
            "verificationDone": false,
            "assessmentDone": false,
            "executionDone": false,
            "deliveryDone": false,
            "art19NoticeStatus": "sent",
            "art19NotifiedOn": "2026-03-01",
            "thirdPartyRightsRedacted": false,
            "systemUpdates": []
        })),
    )
    .await;
    assert_eq!(bad_art19, StatusCode::BAD_REQUEST);

    let (bad_sys, _) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/workflow"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intakeDone": true,
            "verificationDone": false,
            "assessmentDone": false,
            "executionDone": false,
            "deliveryDone": false,
            "art19NoticeStatus": "pending",
            "thirdPartyRightsRedacted": false,
            "systemUpdates": [{
                "scopeEntryId": scope_id,
                "executionStatus": "completed",
                "completedOn": "2026-03-01"
            }]
        })),
    )
    .await;
    assert_eq!(bad_sys, StatusCode::BAD_REQUEST);

    // 3. Set and then clear art19RecipientsNote & art19NotifiedOn via POST /workflow.
    let (st, wf_set) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/workflow"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intakeDone": true,
            "verificationDone": false,
            "assessmentDone": false,
            "executionDone": false,
            "deliveryDone": false,
            "art19NoticeStatus": "sent",
            "art19RecipientsNote": "Notified Stripe and Mailgun",
            "art19NotifiedOn": "2026-03-15",
            "thirdPartyRightsRedacted": false,
            "systemUpdates": []
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{wf_set}");
    assert_eq!(
        wf_set["request"]["art19RecipientsNote"],
        "Notified Stripe and Mailgun"
    );
    assert_eq!(wf_set["request"]["art19NotifiedOn"], "2026-03-15");

    let (st, wf_cleared) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/workflow"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intakeDone": true,
            "verificationDone": false,
            "assessmentDone": false,
            "executionDone": false,
            "deliveryDone": false,
            "art19NoticeStatus": "pending",
            "art19RecipientsNote": null,
            "art19NotifiedOn": null,
            "thirdPartyRightsRedacted": false,
            "systemUpdates": []
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{wf_cleared}");
    assert!(wf_cleared["request"]["art19RecipientsNote"].is_null());
    assert!(wf_cleared["request"]["art19NotifiedOn"].is_null());

    // 4. Re-set Art. 19 fields, then flip requestTypes to ["access"] -> stale Art. 19 fields cleared.
    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/workflow"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intakeDone": true,
            "verificationDone": false,
            "assessmentDone": false,
            "executionDone": false,
            "deliveryDone": false,
            "art19NoticeStatus": "sent",
            "art19RecipientsNote": "Stale note",
            "art19NotifiedOn": "2026-03-15",
            "thirdPartyRightsRedacted": false,
            "systemUpdates": []
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, flipped) = send_json(
        &app,
        Method::PUT,
        &format!("{BASE}/{dsr_id}"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intakeChannel": "web_form",
            "processingRole": "controller",
            "requesterType": "customer_user",
            "requestTypes": ["access"],
            "summary": "Changed to access-only request",
            "ownerMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{flipped}");
    assert_eq!(flipped["request"]["art19Applicable"], false);
    assert!(flipped["request"]["art19RecipientsNote"].is_null());
    assert!(flipped["request"]["art19NotifiedOn"].is_null());

    // 5. Idempotent engagement selection records only one event; revoked engagement is rejected.
    let (v_st, vendor) = send_json(
        &app,
        Method::POST,
        "/api/vendors",
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "vendor-305-12",
            "name": "Example Vendor",
            "service": "Hosting",
            "ownerMemberId": "priya",
            "dataShared": "internal",
            "processingRole": "processor",
            "country": "Ireland"
        })),
    )
    .await;
    assert_eq!(v_st, StatusCode::CREATED, "{vendor}");
    let vendor_id = vendor["vendor"]["id"].as_str().unwrap().to_owned();

    let (eng_st, eng) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "eng-305-12",
            "title": "DSR selection test",
            "reviewerMemberId": "rev-1",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-04-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "selections": [],
            "vendorIds": [vendor_id]
        })),
    )
    .await;
    assert_eq!(eng_st, StatusCode::CREATED, "{eng}");
    let eng_id = eng["id"].as_str().unwrap().to_owned();

    for _ in 0..2 {
        let (sel_st, sel) = send_json(
            &app,
            Method::POST,
            &format!("{BASE}/{dsr_id}/engagements"),
            Some(&cookie),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "engagementId": eng_id
            })),
        )
        .await;
        assert_eq!(sel_st, StatusCode::OK, "{sel}");
    }
    let sel_events: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM dsr_events WHERE workspace_id = $1 AND dsr_id = $2 AND kind = 'engagement_selected'",
    )
    .bind(&workspace)
    .bind(dsr_id.parse::<i64>().unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        sel_events, 1,
        "expected idempotent selection to record exactly 1 event"
    );

    let (rev_st, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/revoke"),
        Some(&cookie),
        Some(json!({ "workspaceId": workspace, "memberId": "priya" })),
    )
    .await;
    assert_eq!(rev_st, StatusCode::OK);

    let (st2, dsr2) = send_json(
        &app,
        Method::POST,
        BASE,
        Some(&cookie),
        Some(create_body(
            &workspace,
            "priya",
            "dsr-305-12-b",
            "2026-03-11",
        )),
    )
    .await;
    assert_eq!(st2, StatusCode::CREATED);
    let dsr2_id = dsr2["request"]["id"].as_str().unwrap().to_owned();

    let (rev_sel_st, rev_sel_body) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr2_id}/engagements"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "engagementId": eng_id
        })),
    )
    .await;
    assert!(
        rev_sel_st == StatusCode::NOT_FOUND || rev_sel_st == StatusCode::CONFLICT,
        "expected revoked engagement selection to fail, got {rev_sel_st}: {rev_sel_body}"
    );

    // 6. Pause pushing effectiveDueOn past 9999-12-31 must fail on write, never corrupt GET.
    let (near_st, near_dsr) = send_json(
        &app,
        Method::POST,
        BASE,
        Some(&cookie),
        Some(create_body(
            &workspace,
            "priya",
            "dsr-305-12-maxdate",
            "9999-11-15",
        )),
    )
    .await;
    assert_eq!(near_st, StatusCode::CREATED, "{near_dsr}");
    let near_id = near_dsr["request"]["id"].as_str().unwrap().to_owned();

    let (p_st, _) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{near_id}/pause"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "reason": "identity_verification_wait",
            "pausedOn": "9999-11-16"
        })),
    )
    .await;
    assert_eq!(p_st, StatusCode::OK);

    let (res_st, _) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{near_id}/resume"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "resumedOn": "9999-12-30"
        })),
    )
    .await;
    assert_eq!(res_st, StatusCode::BAD_REQUEST);

    let (get_st, _) = send_json(
        &app,
        Method::GET,
        &format!("{BASE}/{near_id}"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(get_st, StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn concurrent_identical_create_replay_returns_200_not_409() {
    let pool = setup_pool().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let cookie = sign_in_as(
        &pool,
        &app,
        &workspace,
        "priya",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;

    for round in 0..8 {
        let mut body = create_body(
            &workspace,
            "priya",
            &format!("dsr-race-{round}"),
            "2026-04-01",
        );
        body["requesterRef"] = json!(format!("DSR-RACE-{round}"));
        let send_once = || send_json(&app, Method::POST, BASE, Some(&cookie), Some(body.clone()));
        let (r1, r2, r3, r4) = tokio::join!(send_once(), send_once(), send_once(), send_once());
        let results = [r1, r2, r3, r4];
        let created_count = results
            .iter()
            .filter(|(s, _)| *s == StatusCode::CREATED)
            .count();
        let ok_count = results.iter().filter(|(s, _)| *s == StatusCode::OK).count();
        assert_eq!(
            created_count, 1,
            "round {round}: expected exactly one 201 Created, got: {results:?}"
        );
        assert_eq!(
            ok_count, 3,
            "round {round}: expected three 200 OK replays (never 409), got: {results:?}"
        );
        let first_id = results[0].1["request"]["id"].as_str().unwrap();
        for (_, resp) in &results {
            assert_eq!(resp["request"]["id"].as_str().unwrap(), first_id);
        }
    }
}
