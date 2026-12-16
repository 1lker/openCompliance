use open_compliance_core::canonical_json::hex_lower;
use std::{fs, os::unix::fs::PermissionsExt, path::Path};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{Days, NaiveDate};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tempfile::TempDir;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Member, Role},
    capabilities::Preset,
    control_register::TODAY_UTC,
    evidence_store::EvidenceStore,
    my_work,
    notifications::message::Message,
    people,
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
    crate::test_support::connect_and_migrate_env(DATABASE).await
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

    // Public web intake cannot pick an owner or mark an identity verified. A retry creates
    // one pending request, and only the privacy holder can see what the visitor typed.
    let public = format!("/api/public/trust-center/{workspace}/privacy-requests");
    let submission = json!({
        "requestId":"visitor-retry", "email":"visitor@example.invalid",
        "details":"Private message from a visitor", "requestType":"access"
    });
    let page = format!("/api/public/trust-center/{workspace}");
    let settings = "/api/trust-center/settings";
    let set_intake = |member: &str, enabled: bool| {
        json!({
            "workspaceId": workspace, "memberId": member, "subprocessorsEnabled": false,
            "privacyRequestsEnabled": enabled
        })
    };
    // A privacy holder and a visible page are not consent to expose public intake.
    let (st, view) = send_json(&app, Method::GET, &page, None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(view["privacyRequestsEnabled"], false);
    let (st, _) = send_json(&app, Method::POST, &public, None, Some(submission.clone())).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = send_json(
        &app,
        Method::PUT,
        settings,
        Some(&privacy_cookie),
        Some(set_intake("privacy-mgr", true)),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let administrator = sign_in_as(
        &pool,
        &app,
        &workspace,
        "site-admin",
        Role::Operator,
        &[Preset::Administrator, Preset::ComplianceManager],
    )
    .await;
    let (st, saved) = send_json(
        &app,
        Method::PUT,
        settings,
        Some(&administrator),
        Some(set_intake("site-admin", true)),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{saved}");
    assert_eq!(saved["settings"]["privacyRequestsEnabled"], true);
    // An ordinary settings edit must preserve the administrator's choice.
    let (st, saved) = send_json(
        &app,
        Method::PUT,
        settings,
        Some(&privacy_cookie),
        Some(json!({
            "workspaceId": workspace, "memberId": "privacy-mgr",
            "subprocessorsEnabled": false, "title": "Example"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{saved}");
    assert_eq!(saved["settings"]["privacyRequestsEnabled"], true);
    let (_, view) = send_json(&app, Method::GET, &page, None, None).await;
    assert_eq!(view["privacyRequestsEnabled"], true);
    let mut forged = submission.clone();
    forged["identityVerificationStatus"] = json!("verified");
    let (st, _) = send_json(&app, Method::POST, &public, None, Some(forged)).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    for expected in [StatusCode::CREATED, StatusCode::OK] {
        let (st, _, response) =
            send_raw(&app, Method::POST, &public, None, Some(submission.clone())).await;
        assert_eq!(st, expected);
        assert!(response.is_empty());
    }
    let (st, saved) = send_json(
        &app,
        Method::PUT,
        settings,
        Some(&administrator),
        Some(set_intake("site-admin", false)),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{saved}");
    let (_, view) = send_json(&app, Method::GET, &page, None, None).await;
    assert_eq!(view["privacyRequestsEnabled"], false);
    let (st, _) = send_json(&app, Method::POST, &public, None, Some(submission.clone())).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, list) = send_json(&app, Method::GET, BASE, Some(&admin_cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list["counts"]["total"], 2);
    let visitor = &list["requests"][0];
    assert_eq!(visitor["identityVerificationStatus"], "pending");
    let path = format!("{BASE}/{}", visitor["id"].as_str().unwrap());
    let (st, detail) = send_json(&app, Method::GET, &path, Some(&admin_cookie), None).await;
    assert_eq!(st, StatusCode::OK);
    for response in [&list, &detail] {
        assert!(!response.to_string().contains("visitor@example.invalid"));
        assert!(
            !response
                .to_string()
                .contains("Private message from a visitor")
        );
    }
    let (st, private) = send_json(
        &app,
        Method::GET,
        &format!("{path}/requester"),
        Some(&privacy_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        private["requesterDetails"]["contactEmail"],
        submission["email"]
    );
    assert_eq!(
        private["requesterDetails"]["identifyingNotes"],
        submission["details"]
    );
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
    let today: NaiveDate = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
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

    // The summary is searched too, in any case, and the row carries it so the register can show the match
    let (st, summary_search) = send_json(
        &app,
        Method::GET,
        &format!("{BASE}?search=REQUEST%20UNDER%20gdpr"),
        Some(&admin_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(summary_search["total"], 1);
    assert_eq!(
        summary_search["requests"][0]["summary"],
        "Account access request under GDPR Art. 15"
    );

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

    let today: NaiveDate = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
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

    let today: NaiveDate = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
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

fn router_with_store(pool: &PgPool) -> (Router, TempDir) {
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: Some(EvidenceStore::open(root.path().to_path_buf()).unwrap()),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    (app, root)
}

async fn create_scope_system(
    app: &Router,
    cookie: &str,
    workspace: &str,
    member: &str,
    request_id: &str,
    name: &str,
) -> String {
    let (status, resp) = send_json(
        app,
        Method::POST,
        "/api/program/scope",
        Some(cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": member,
            "requestId": request_id,
            "kind": "system",
            "name": name,
            "description": format!("{name} production system"),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{resp}");
    resp["entry"]["id"].as_str().unwrap().to_owned()
}

#[allow(clippy::too_many_arguments)]
async fn upload_dsr_fix_document(
    app: &Router,
    workspace: &str,
    task_id: &str,
    member: &str,
    cookie: &str,
    request_id: &str,
    title: &str,
    bytes: &[u8],
) -> (StatusCode, Value) {
    let sha256 = format!("sha256:{}", hex_lower(Sha256::digest(bytes)));
    let encoded_title = title.replace(' ', "%20");
    let path = format!(
        "/api/remediations/{task_id}/documents?workspaceId={workspace}&memberId={member}\
         &requestId={request_id}&title={encoded_title}&classification=internal\
         &fileName=erasure-proof.pdf&sha256={sha256}"
    );
    let response = app
        .clone()
        .oneshot(
            Request::post(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/pdf")
                .header(header::COOKIE, cookie)
                .body(Body::from(bytes.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

async fn my_work_remediation_items(
    app: &Router,
    cookie: &str,
    task_id: &str,
) -> Vec<(String, Value)> {
    let (status, work) = send_json(app, Method::GET, "/api/my-work", Some(cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    [
        "overdue", "dueToday", "dueSoon", "upcoming", "waiting", "noDate",
    ]
    .into_iter()
    .flat_map(|group| {
        work["groups"][group]["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item["kind"] == "remediation_task" && item["id"] == task_id)
            .map(|item| (group.to_owned(), item.clone()))
            .collect::<Vec<_>>()
    })
    .collect()
}

fn assert_no_identifying_requester_pii(value: &Value, context: &str) {
    let serialized = value.to_string();
    for forbidden in [
        "Jane Confidential",
        "jane.confidential@example.invalid",
        "+44 20 7946 0999",
        "acct-9981",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "{context}: leaked restricted DSR PII `{forbidden}` in {serialized}"
        );
    }
}

fn assert_no_requester_pii(value: &Value, context: &str) {
    assert_no_identifying_requester_pii(value, context);
    let serialized = value.to_string();
    assert!(
        !serialized.contains("Sensitive requester narrative"),
        "{context}: leaked restricted DSR summary in {serialized}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn accept_opens_system_tasks_syncs_my_work_blocks_closure_until_all_tasks_closed_and_isolates_pii()
 {
    let pool = setup_pool().await;
    let (app, _store_dir) = router_with_store(&pool);
    let workspace = access::random_token().unwrap();

    let priya = sign_in_as(
        &pool,
        &app,
        &workspace,
        "priya",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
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
    let admin = sign_in_as(
        &pool,
        &app,
        &workspace,
        "admin",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let reviewer = sign_in_as(&pool, &app, &workspace, "alex", Role::Reviewer, &[]).await;

    let scope_crm = create_scope_system(
        &app,
        &priya,
        &workspace,
        "priya",
        "scope-crm",
        "Customer CRM",
    )
    .await;
    let scope_billing = create_scope_system(
        &app,
        &priya,
        &workspace,
        "priya",
        "scope-billing",
        "Billing Warehouse",
    )
    .await;

    // Create a verified erasure + restriction DSR with 2 affected systems and sensitive PII.
    let mut create = create_body(&workspace, "priya", "dsr-accept-happy", "2026-01-31");
    create["requesterRef"] = json!("DSR-2026-TASKS-1");
    create["requestTypes"] = json!(["erasure", "restriction"]);
    create["summary"] = json!("Sensitive requester narrative for erasure across core stores");
    create["identityVerificationStatus"] = json!("verified");
    create["affectedSystemIds"] = json!([scope_crm, scope_billing]);

    let (st, created) = send_json(&app, Method::POST, BASE, Some(&priya), Some(create)).await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let dsr_id = created["request"]["id"].as_str().unwrap().to_owned();
    assert!(created["request"].get("acceptedAt").is_none());
    assert!(
        created["request"]["affectedSystems"]
            .as_array()
            .unwrap()
            .iter()
            .all(|sys| sys.get("remediationTask").is_none())
    );

    // 1. Accept the DSR, assigning Customer CRM to Contributor `cara` and Billing to `priya`.
    let accept_body = json!({
        "workspaceId": workspace,
        "memberId": "priya",
        "requestId": "accept-happy-1",
        "systemAssignments": [
            { "scopeEntryId": scope_crm, "ownerMemberId": "cara" },
            { "scopeEntryId": scope_billing, "ownerMemberId": "priya" }
        ]
    });
    let (st, accepted) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/accept"),
        Some(&priya),
        Some(accept_body.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{accepted}");
    assert!(accepted["request"]["acceptedAt"].is_string());
    assert_eq!(accepted["request"]["acceptedBy"]["id"], "priya");
    assert_eq!(accepted["request"]["steps"]["assessmentDone"], true);

    let systems = accepted["request"]["affectedSystems"].as_array().unwrap();
    assert_eq!(systems.len(), 2);
    let crm_sys = systems
        .iter()
        .find(|s| s["scopeEntryId"] == scope_crm)
        .unwrap();
    let billing_sys = systems
        .iter()
        .find(|s| s["scopeEntryId"] == scope_billing)
        .unwrap();
    assert_eq!(crm_sys["executionStatus"], "pending");
    assert_eq!(billing_sys["executionStatus"], "pending");
    let crm_task_id = crm_sys["remediationTask"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let billing_task_id = billing_sys["remediationTask"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(crm_task_id, billing_task_id);
    assert_eq!(crm_sys["remediationTask"]["status"], "open");
    assert_eq!(crm_sys["remediationTask"]["owner"]["id"], "cara");
    assert_eq!(crm_sys["remediationTask"]["dueOn"], "2026-02-28");
    assert_eq!(crm_sys["remediationTask"]["severity"], Value::Null);
    assert_eq!(billing_sys["remediationTask"]["status"], "open");
    assert_eq!(billing_sys["remediationTask"]["owner"]["id"], "priya");
    assert_eq!(billing_sys["remediationTask"]["dueOn"], "2026-02-28");
    assert_eq!(billing_sys["remediationTask"]["severity"], Value::Null);

    // Events include non-PII `accepted` event.
    assert!(
        accepted["request"]["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|ev| ev["kind"] == "accepted" && ev["detail"]["taskCount"] == 2),
        "expected accepted event in {}",
        accepted["request"]["events"]
    );
    assert_no_requester_pii(&accepted["request"]["events"], "dsr events");

    // 2. Idempotency: exact replay returns 200 with same task IDs; different payload returns 409
    // request_id_reused; new requestId returns 409 already_accepted.
    let (st, replay) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/accept"),
        Some(&priya),
        Some(accept_body),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{replay}");
    let replay_crm = replay["request"]["affectedSystems"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["scopeEntryId"] == scope_crm)
        .unwrap();
    assert_eq!(replay_crm["remediationTask"]["id"], crm_task_id);

    let (st, reused) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/accept"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "accept-happy-1",
            "systemAssignments": [
                { "scopeEntryId": scope_crm, "ownerMemberId": "priya" }
            ]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{reused}");
    assert_eq!(reused["error"], "request_id_reused");

    let (st, again) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/accept"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "accept-happy-2"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{again}");
    assert_eq!(again["error"], "already_accepted");

    // 2b. Real GET /api/remediations proves exact total count = 2 (zero duplicates after replays
    // and conflicts), Contributor scoping to own task, pseudonymous titles, and zero PII.
    let (st, mgr_tasks_page) =
        send_json(&app, Method::GET, "/api/remediations", Some(&priya), None).await;
    assert_eq!(st, StatusCode::OK, "{mgr_tasks_page}");
    assert_eq!(mgr_tasks_page["nextBefore"], Value::Null);
    let mgr_tasks = mgr_tasks_page["tasks"].as_array().unwrap();
    assert_eq!(
        mgr_tasks.len(),
        2,
        "expected exactly 2 DSR tasks after replays/conflicts: {mgr_tasks_page}"
    );
    let list_crm = mgr_tasks
        .iter()
        .find(|task| task["id"] == crm_task_id)
        .expect("expected CRM task in GET /api/remediations");
    assert_eq!(list_crm["sourceKind"], "data_subject_request");
    assert_eq!(list_crm["title"], "DSR-2026-TASKS-1 · Customer CRM");
    assert_eq!(list_crm["owner"]["id"], "cara");
    let list_billing = mgr_tasks
        .iter()
        .find(|task| task["id"] == billing_task_id)
        .expect("expected Billing task in GET /api/remediations");
    assert_eq!(list_billing["sourceKind"], "data_subject_request");
    assert_eq!(
        list_billing["title"],
        "DSR-2026-TASKS-1 · Billing Warehouse"
    );
    assert_eq!(list_billing["owner"]["id"], "priya");
    assert_no_requester_pii(&mgr_tasks_page, "compliance manager remediations list");

    let (st, cara_tasks_page) =
        send_json(&app, Method::GET, "/api/remediations", Some(&cara), None).await;
    assert_eq!(st, StatusCode::OK, "{cara_tasks_page}");
    let cara_tasks = cara_tasks_page["tasks"].as_array().unwrap();
    assert_eq!(
        cara_tasks.len(),
        1,
        "expected Contributor remediation list scoped to own task: {cara_tasks_page}"
    );
    assert_eq!(cara_tasks[0]["id"], crm_task_id);
    assert_eq!(cara_tasks[0]["sourceKind"], "data_subject_request");
    assert_eq!(cara_tasks[0]["title"], "DSR-2026-TASKS-1 · Customer CRM");
    assert_no_requester_pii(&cara_tasks_page, "contributor remediations list");

    // 2c. Workspace activity records pseudonymous `dsr_updated` on accept with zero PII.
    let (st, activity) = send_json(
        &app,
        Method::GET,
        "/api/workspace/activity",
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{activity}");
    assert_no_requester_pii(&activity, "workspace activity after accept");
    let activity_events = activity["events"].as_array().unwrap();
    assert!(
        activity_events.iter().any(|ev| {
            ev["kind"] == "dsr_updated"
                && ev["auditItemId"] == dsr_id
                && ev["dsrRef"] == "DSR-2026-TASKS-1"
                && ev["memberId"] == "priya"
        }),
        "expected pseudonymous dsr_updated activity row after accept: {activity}"
    );

    // 3. Contributor `cara` (NO Privacy capability) reads her assigned task cleanly with zero PII,
    // sees it in `/api/my-work`, cannot read another assignee's task or the parent DSR.
    let (st, cara_task) = send_json(
        &app,
        Method::GET,
        &format!("/api/remediations/{crm_task_id}"),
        Some(&cara),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{cara_task}");
    assert_eq!(cara_task["sourceKind"], "data_subject_request");
    assert_eq!(cara_task["sourceId"], format!("{dsr_id}:{scope_crm}"));
    assert_eq!(cara_task["title"], "DSR-2026-TASKS-1 · Customer CRM");
    assert_eq!(cara_task["targetName"], "Customer CRM");
    assert_eq!(cara_task["severity"], Value::Null);
    assert_eq!(cara_task["dueOn"], "2026-02-28");
    assert_eq!(cara_task["dataSubjectRequest"]["dsrId"], dsr_id);
    assert_eq!(
        cara_task["dataSubjectRequest"]["requesterRef"],
        "DSR-2026-TASKS-1"
    );
    assert_eq!(
        cara_task["dataSubjectRequest"]["requestTypes"],
        json!(["erasure", "restriction"])
    );
    assert_eq!(cara_task["dataSubjectRequest"]["scopeEntryId"], scope_crm);
    assert_eq!(
        cara_task["dataSubjectRequest"]["systemName"],
        "Customer CRM"
    );
    assert_eq!(cara_task["dataSubjectRequest"]["systemKind"], "system");
    assert_no_requester_pii(&cara_task, "contributor remediation task read");

    let (st, _) = send_json(
        &app,
        Method::GET,
        &format!("/api/remediations/{billing_task_id}"),
        Some(&cara),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, _) = send_json(
        &app,
        Method::GET,
        &format!("{BASE}/{dsr_id}"),
        Some(&cara),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let cara_work = my_work_remediation_items(&app, &cara, &crm_task_id).await;
    assert_eq!(cara_work.len(), 1, "{cara_work:?}");
    assert_eq!(cara_work[0].1["primaryAction"], "open_check");
    assert_eq!(cara_work[0].1["parentId"], format!("dsr:{dsr_id}"));
    assert_eq!(cara_work[0].1["detail"], "Data subject request");
    assert_eq!(cara_work[0].1["title"], "DSR-2026-TASKS-1 · Customer CRM");
    assert_no_requester_pii(&cara_work[0].1, "contributor my-work item");

    // Needs Attention surfaces overdue DSR tasks with dsrId and zero PII.
    let (st, attention) = send_json(
        &app,
        Method::GET,
        "/api/workspace/readiness/needs-attention",
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{attention}");
    assert_no_requester_pii(&attention, "needs-attention");
    let overdue_rows = attention["groups"]["overdueRemediations"]["rows"]
        .as_array()
        .unwrap();
    let crm_attention = overdue_rows
        .iter()
        .find(|row| row["id"] == crm_task_id)
        .unwrap_or_else(|| panic!("expected CRM DSR task in overdueRemediations: {attention}"));
    assert_eq!(crm_attention["sourceKind"], "data_subject_request");
    assert_eq!(crm_attention["dsrId"], dsr_id);
    assert_eq!(crm_attention["label"], "DSR-2026-TASKS-1 · Customer CRM");

    // 3b. Work-digest notification path (my_work::due_work -> Message::digest) carries only the
    // pseudonymous DSR task title and zero requester PII for both email and webhook.
    let cara_member = Member::new(&workspace, "cara", Role::Operator, &[Preset::Contributor]);
    let mut conn = pool.acquire().await.unwrap();
    let cara_due = my_work::due_work(&mut conn, &cara_member, Some(7), None)
        .await
        .unwrap();
    drop(conn);
    assert_eq!(cara_due.items.len(), 1);
    assert_eq!(cara_due.items[0].title, "DSR-2026-TASKS-1 · Customer CRM");
    assert_eq!(
        cara_due.items[0].due_on,
        NaiveDate::from_ymd_opt(2026, 2, 28).unwrap()
    );
    assert!(cara_due.items[0].overdue);
    let digest =
        Message::digest(cara_due, Vec::new(), 0).expect("expected digest for overdue DSR task");
    let (email_subject, email_body) = digest.email(ORIGIN);
    assert!(
        email_body.contains("DSR-2026-TASKS-1 · Customer CRM"),
        "expected pseudonymous DSR task title in email digest: {email_body}"
    );
    assert_no_requester_pii(
        &json!({ "subject": email_subject, "body": email_body }),
        "work digest email",
    );
    let webhook_bytes = digest.webhook(ORIGIN, &workspace, 1, Some("cara"));
    let webhook_payload: Value = serde_json::from_slice(&webhook_bytes).unwrap();
    assert_eq!(webhook_payload["event"], "work_digest");
    assert_eq!(
        webhook_payload["items"][0]["title"],
        "DSR-2026-TASKS-1 · Customer CRM"
    );
    assert_no_requester_pii(&webhook_payload, "work digest webhook");

    // 3c. Post-acceptance DSR reads as a non-privacy operator (Administrator) and external
    // Role::Reviewer: PII redacted, `NamesPeople` strips `active` on `acceptedBy` and task owners
    // for Reviewer, and Reviewer receives 403 on GET /api/remediations/{task_id}.
    let (st, admin_list) = send_json(&app, Method::GET, BASE, Some(&admin), None).await;
    assert_eq!(st, StatusCode::OK, "{admin_list}");
    assert_eq!(admin_list["canReadRequesterDetails"], false);
    assert_eq!(admin_list["canManage"], false);
    assert_eq!(admin_list["counts"]["total"], 1);
    assert_eq!(admin_list["requests"][0]["id"], dsr_id);
    assert_eq!(
        admin_list["requests"][0]["requesterRef"],
        "DSR-2026-TASKS-1"
    );
    assert_eq!(admin_list["requests"][0]["owner"]["active"], true);
    assert_no_identifying_requester_pii(&admin_list, "non-privacy operator post-acceptance list");

    let (st, admin_detail) = send_json(
        &app,
        Method::GET,
        &format!("{BASE}/{dsr_id}"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{admin_detail}");
    assert_eq!(admin_detail["canReadRequesterDetails"], false);
    assert_eq!(admin_detail["canManage"], false);
    assert!(admin_detail["request"].get("requesterDetails").is_none());
    assert!(admin_detail["request"]["acceptedAt"].is_string());
    assert_eq!(admin_detail["request"]["acceptedBy"]["id"], "priya");
    assert_eq!(admin_detail["request"]["acceptedBy"]["active"], true);
    let admin_sys = &admin_detail["request"]["affectedSystems"];
    for sys in admin_sys.as_array().unwrap() {
        assert_eq!(sys["remediationTask"]["owner"]["active"], true);
    }
    assert_no_identifying_requester_pii(
        &admin_detail,
        "non-privacy operator post-acceptance detail",
    );

    // Select the accepted DSR for a released audit engagement so Role::Reviewer can read it.
    let (st, vendor) = send_json(
        &app,
        Method::POST,
        "/api/vendors",
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "vendor-dsr-tasks",
            "name": "Example Processor",
            "service": "Hosted analytics",
            "ownerMemberId": "priya",
            "dataShared": "internal",
            "processingRole": "processor",
            "country": "Ireland"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{vendor}");
    let vendor_id = vendor["vendor"]["id"].as_str().unwrap().to_owned();
    let (st, eng) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "eng-dsr-tasks",
            "title": "GDPR DSR task audit sample",
            "reviewerMemberId": "alex",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-04-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "selections": [],
            "vendorIds": [vendor_id]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{eng}");
    let eng_id = eng["id"].as_str().unwrap().to_owned();
    let (st, rel) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/release"),
        Some(&priya),
        Some(json!({ "workspaceId": workspace, "memberId": "priya" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rel}");
    let (st, sel) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/engagements"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "engagementId": eng_id
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{sel}");

    let (st, rev_list) = send_json(&app, Method::GET, BASE, Some(&reviewer), None).await;
    assert_eq!(st, StatusCode::OK, "{rev_list}");
    assert_eq!(rev_list["canReadRequesterDetails"], false);
    assert_eq!(rev_list["canManage"], false);
    assert_eq!(rev_list["counts"]["total"], 1);
    assert_eq!(rev_list["requests"][0]["id"], dsr_id);
    assert_eq!(rev_list["requests"][0]["requesterRef"], "DSR-2026-TASKS-1");
    assert!(rev_list["requests"][0]["owner"].get("active").is_none());
    assert_eq!(
        rev_list["requests"],
        people::without_status(&rev_list["requests"])
    );
    assert_no_identifying_requester_pii(&rev_list, "reviewer post-acceptance list");

    let (st, rev_detail) = send_json(
        &app,
        Method::GET,
        &format!("{BASE}/{dsr_id}"),
        Some(&reviewer),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rev_detail}");
    assert_eq!(rev_detail["canReadRequesterDetails"], false);
    assert_eq!(rev_detail["canManage"], false);
    assert!(rev_detail["request"].get("requesterDetails").is_none());
    assert!(rev_detail["request"]["acceptedAt"].is_string());
    assert_eq!(rev_detail["request"]["acceptedBy"]["id"], "priya");
    assert!(rev_detail["request"]["acceptedBy"].get("active").is_none());
    let rev_sys = &rev_detail["request"]["affectedSystems"];
    let rev_systems = rev_sys.as_array().unwrap();
    assert_eq!(rev_systems.len(), 2);
    for sys in rev_systems {
        assert!(sys["remediationTask"]["id"].is_string());
        assert!(sys["remediationTask"]["owner"].get("active").is_none());
    }
    assert_eq!(
        rev_detail["request"],
        people::without_status(&rev_detail["request"])
    );
    assert_no_identifying_requester_pii(&rev_detail, "reviewer post-acceptance detail");

    let (st, rev_task_err) = send_json(
        &app,
        Method::GET,
        &format!("/api/remediations/{crm_task_id}"),
        Some(&reviewer),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{rev_task_err}");
    assert_eq!(rev_task_err["error"], "role_not_allowed");

    // 4. Close Task #1 via fix document upload + /fix by Contributor + /verify by ComplianceManager.
    let (st, doc) = upload_dsr_fix_document(
        &app,
        &workspace,
        &crm_task_id,
        "cara",
        &cara,
        "crm-fix-doc-1",
        "CRM erasure confirmation",
        b"%PDF-1.7\n% synthetic CRM erasure proof\n",
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{doc}");
    let (st, fixed) = send_json(
        &app,
        Method::POST,
        &format!("/api/remediations/{crm_task_id}/fix"),
        Some(&cara),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "cara",
            "documentId": doc["document"]["id"],
            "documentVersion": doc["version"]["version"],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{fixed}");
    assert_eq!(fixed["status"], "fixed");

    // While fixed (unverified), system #1 stays pending, owner reassignment is refused with
    // `remediation_fix_recorded`, and verifier `mona` sees `verify_fix` in My Work.
    let (st, reassign_fixed_err) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/systems/{scope_crm}/owner"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "ownerMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{reassign_fixed_err}");
    assert_eq!(reassign_fixed_err["error"], "remediation_fix_recorded");
    let (st, mid_detail) = send_json(
        &app,
        Method::GET,
        &format!("{BASE}/{dsr_id}"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{mid_detail}");
    let mid_crm = mid_detail["request"]["affectedSystems"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["scopeEntryId"] == scope_crm)
        .unwrap();
    assert_eq!(mid_crm["executionStatus"], "pending");
    assert_eq!(mid_crm["remediationTask"]["status"], "fixed");

    let mona_verify = my_work_remediation_items(&app, &mona, &crm_task_id).await;
    assert_eq!(mona_verify.len(), 1, "{mona_verify:?}");
    assert_eq!(mona_verify[0].1["primaryAction"], "verify_fix");
    assert_eq!(mona_verify[0].1["parentId"], format!("dsr:{dsr_id}"));

    let (st, verified) = send_json(
        &app,
        Method::POST,
        &format!("/api/remediations/{crm_task_id}/verify"),
        Some(&mona),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "mona",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{verified}");
    assert_eq!(verified["status"], "verified");
    assert_eq!(verified["closedBy"], "evidence");

    let (st, after_crm) = send_json(
        &app,
        Method::GET,
        &format!("{BASE}/{dsr_id}"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{after_crm}");
    let done_crm = after_crm["request"]["affectedSystems"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["scopeEntryId"] == scope_crm)
        .unwrap();
    assert_eq!(done_crm["executionStatus"], "completed");
    assert!(done_crm["completedOn"].is_string());
    assert_eq!(
        done_crm["note"],
        "Verified fix document: CRM erasure confirmation"
    );
    assert_eq!(done_crm["remediationTask"]["status"], "verified");
    assert!(
        after_crm["request"]["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|ev| {
                ev["kind"] == "system_task_closed"
                    && ev["detail"]["taskId"] == crm_task_id
                    && ev["detail"]["closedBy"] == "evidence"
            }),
        "expected evidence system_task_closed event in {}",
        after_crm["request"]["events"]
    );

    // 5. While Billing task is still open, DSR closure is blocked across EVERY outcome.
    for (outcome, extra) in [
        ("fulfilled", json!({})),
        ("partially_fulfilled", json!({})),
        (
            "refused",
            json!({ "refusalReason": "Manifestly unfounded request" }),
        ),
        ("withdrawn", json!({})),
    ] {
        let mut resp_body = json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "outcome": outcome,
            "respondedOn": "2026-02-20",
        });
        for (k, v) in extra.as_object().unwrap() {
            resp_body[k] = v.clone();
        }
        let (st, blocked) = send_json(
            &app,
            Method::POST,
            &format!("{BASE}/{dsr_id}/response"),
            Some(&priya),
            Some(resp_body),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::CONFLICT,
            "expected outcome `{outcome}` to be blocked while task open, got {st}: {blocked}"
        );
        assert_eq!(blocked["error"], "dsr_open_remediation_tasks");
    }

    // 5b. With CRM verified by evidence (`fixed_at IS NOT NULL, verified_at IS NOT NULL`) and
    // Billing as the ONLY remaining unclosed task in `fixed` (unverified) state, DSR closure must
    // still fail with `409 dsr_open_remediation_tasks` and owner reassignment must fail with
    // `409 remediation_fix_recorded`.
    let (st, billing_doc) = upload_dsr_fix_document(
        &app,
        &workspace,
        &billing_task_id,
        "priya",
        &priya,
        "billing-fix-doc-1",
        "Billing purge draft confirmation",
        b"%PDF-1.7\n% synthetic billing purge draft proof\n",
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{billing_doc}");
    let (st, billing_fixed) = send_json(
        &app,
        Method::POST,
        &format!("/api/remediations/{billing_task_id}/fix"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "documentId": billing_doc["document"]["id"],
            "documentVersion": billing_doc["version"]["version"],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{billing_fixed}");
    assert_eq!(billing_fixed["status"], "fixed");

    let (st, fixed_blocked) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/response"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "outcome": "fulfilled",
            "respondedOn": "2026-02-20",
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "expected closure blocked while only remaining task is fixed: {fixed_blocked}"
    );
    assert_eq!(fixed_blocked["error"], "dsr_open_remediation_tasks");

    let (st, fixed_reassign_err) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/systems/{scope_billing}/owner"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "ownerMemberId": "cara",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{fixed_reassign_err}");
    assert_eq!(fixed_reassign_err["error"], "remediation_fix_recorded");

    // Send back the unverified Billing fix so Task #2 returns to open for decision closure below.
    let (st, sent_back) = send_json(
        &app,
        Method::POST,
        &format!("/api/remediations/{billing_task_id}/send-back"),
        Some(&mona),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "mona",
            "reason": "Close by written decision after ledger purge confirmation",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{sent_back}");
    assert_eq!(sent_back["status"], "open");

    // 6. Close Task #2 by decision with a note; system #2 becomes completed and DSR can now close.
    let (st, closed_task) = send_json(
        &app,
        Method::POST,
        &format!("/api/remediations/{billing_task_id}/close"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "note": "Purged customer ledger rows from Billing Warehouse",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{closed_task}");
    assert_eq!(closed_task["status"], "verified");
    assert_eq!(closed_task["closedBy"], "decision");

    let (st, all_done) = send_json(
        &app,
        Method::GET,
        &format!("{BASE}/{dsr_id}"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{all_done}");
    let done_billing = all_done["request"]["affectedSystems"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["scopeEntryId"] == scope_billing)
        .unwrap();
    assert_eq!(done_billing["executionStatus"], "completed");
    assert!(done_billing["completedOn"].is_string());
    assert_eq!(
        done_billing["note"],
        "Purged customer ledger rows from Billing Warehouse"
    );
    assert_eq!(done_billing["remediationTask"]["status"], "verified");
    assert_eq!(
        done_billing["remediationTask"]["closureNote"],
        "Purged customer ledger rows from Billing Warehouse"
    );
    assert!(
        all_done["request"]["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|ev| {
                ev["kind"] == "system_task_closed"
                    && ev["detail"]["taskId"] == billing_task_id
                    && ev["detail"]["closedBy"] == "decision"
            }),
        "expected decision system_task_closed event in {}",
        all_done["request"]["events"]
    );

    let (st, closed_dsr) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/response"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "outcome": "fulfilled",
            "respondedOn": "2026-02-20",
            "responseEvidenceRef": "dsr-erasure-confirmation-1",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{closed_dsr}");
    assert!(closed_dsr["request"]["closedAt"].is_string());
    assert_eq!(closed_dsr["request"]["outcome"], "fulfilled");

    // 7. Real GET /api/data-subject-requests/{id}/events post-closure includes both
    // `system_task_closed` events (evidence + decision) with zero requester PII, and strips
    // `active` for Role::Reviewer.
    let (st, events_page) = send_json(
        &app,
        Method::GET,
        &format!("{BASE}/{dsr_id}/events"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{events_page}");
    let events = events_page["events"].as_array().unwrap();
    assert!(
        events.iter().any(|ev| {
            ev["kind"] == "system_task_closed"
                && ev["detail"]["taskId"] == crm_task_id
                && ev["detail"]["closedBy"] == "evidence"
        }),
        "expected evidence system_task_closed event in {events_page}"
    );
    assert!(
        events.iter().any(|ev| {
            ev["kind"] == "system_task_closed"
                && ev["detail"]["taskId"] == billing_task_id
                && ev["detail"]["closedBy"] == "decision"
        }),
        "expected decision system_task_closed event in {events_page}"
    );
    assert!(
        events
            .iter()
            .any(|ev| ev["kind"] == "closed" && ev["detail"]["outcome"] == "fulfilled"),
        "expected closed event in {events_page}"
    );
    assert_no_requester_pii(&events_page, "dsr events endpoint post-closure");

    let (st, rev_events) = send_json(
        &app,
        Method::GET,
        &format!("{BASE}/{dsr_id}/events"),
        Some(&reviewer),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rev_events}");
    assert_eq!(
        rev_events["events"],
        people::without_status(&rev_events["events"])
    );
    assert_no_requester_pii(&rev_events, "reviewer dsr events endpoint post-closure");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn accept_idempotency_key_is_scoped_to_accepting_member() {
    let pool = setup_pool().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();

    let priya = sign_in_as(
        &pool,
        &app,
        &workspace,
        "priya",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let mona = sign_in_as(
        &pool,
        &app,
        &workspace,
        "mona",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let _cara = sign_in_as(
        &pool,
        &app,
        &workspace,
        "cara",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;

    let scope_crm = create_scope_system(
        &app,
        &priya,
        &workspace,
        "priya",
        "scope-crm-idem",
        "Customer CRM",
    )
    .await;
    let scope_billing = create_scope_system(
        &app,
        &priya,
        &workspace,
        "priya",
        "scope-billing-idem",
        "Billing Warehouse",
    )
    .await;

    let mut create = create_body(&workspace, "priya", "dsr-accept-idem", "2026-02-01");
    create["requesterRef"] = json!("DSR-2026-IDEM-1");
    create["requestTypes"] = json!(["erasure"]);
    create["identityVerificationStatus"] = json!("verified");
    create["affectedSystemIds"] = json!([scope_crm, scope_billing]);

    let (st, created) = send_json(&app, Method::POST, BASE, Some(&priya), Some(create)).await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let dsr_id = created["request"]["id"].as_str().unwrap().to_owned();

    let matching_assignments = json!([
        { "scopeEntryId": scope_crm, "ownerMemberId": "cara" },
        { "scopeEntryId": scope_billing, "ownerMemberId": "priya" }
    ]);
    let different_assignments = json!([
        { "scopeEntryId": scope_crm, "ownerMemberId": "priya" },
        { "scopeEntryId": scope_billing, "ownerMemberId": "mona" }
    ]);

    let (st, accepted) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/accept"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "accept-shared-key",
            "systemAssignments": matching_assignments
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{accepted}");
    assert_eq!(accepted["request"]["acceptedBy"]["id"], "priya");

    // Same operator replaying exact requestId + assignments gets 200 OK; different assignments ->
    // 409 request_id_reused.
    let (st, replay) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/accept"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "accept-shared-key",
            "systemAssignments": matching_assignments
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{replay}");

    let (st, priya_reused) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/accept"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "accept-shared-key",
            "systemAssignments": different_assignments
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{priya_reused}");
    assert_eq!(priya_reused["error"], "request_id_reused");

    // Another privacy operator (`mona`) reusing `priya`'s requestId MUST always receive
    // `409 already_accepted` — never `200 OK` on matching assignments and never
    // `409 request_id_reused` on different assignments.
    let (st, mona_same) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/accept"),
        Some(&mona),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "mona",
            "requestId": "accept-shared-key",
            "systemAssignments": matching_assignments
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{mona_same}");
    assert_eq!(mona_same["error"], "already_accepted");

    let (st, mona_diff) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/accept"),
        Some(&mona),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "mona",
            "requestId": "accept-shared-key",
            "systemAssignments": different_assignments
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{mona_diff}");
    assert_eq!(mona_diff["error"], "already_accepted");

    let (st, mona_fresh) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/accept"),
        Some(&mona),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "mona",
            "requestId": "accept-mona-fresh",
            "systemAssignments": matching_assignments
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{mona_fresh}");
    assert_eq!(mona_fresh["error"], "already_accepted");

    // Still exactly 2 remediation tasks exist (no duplicates created).
    let (st, tasks_page) =
        send_json(&app, Method::GET, "/api/remediations", Some(&priya), None).await;
    assert_eq!(st, StatusCode::OK, "{tasks_page}");
    assert_eq!(tasks_page["tasks"].as_array().unwrap().len(), 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn accept_enforces_preconditions_permissions_and_cross_workspace_isolation() {
    let pool = setup_pool().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();

    let priya = sign_in_as(
        &pool,
        &app,
        &workspace,
        "priya",
        Role::Operator,
        &[Preset::ComplianceManager],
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
    let cara = sign_in_as(
        &pool,
        &app,
        &workspace,
        "cara",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let reviewer = sign_in_as(&pool, &app, &workspace, "alex", Role::Reviewer, &[]).await;
    let outsider = sign_in_as(
        &pool,
        &app,
        &other_workspace,
        "outsider",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;

    let scope_crm = create_scope_system(
        &app,
        &priya,
        &workspace,
        "priya",
        "scope-crm",
        "Customer CRM",
    )
    .await;
    let scope_unlinked = create_scope_system(
        &app,
        &priya,
        &workspace,
        "priya",
        "scope-unlinked",
        "Analytics Lake",
    )
    .await;

    // 1. Non-actionable right types (`access`) -> 409 dsr_not_actionable.
    let mut access_body = create_body(&workspace, "priya", "dsr-access-only", "2026-02-01");
    access_body["requestTypes"] = json!(["access", "portability"]);
    access_body["identityVerificationStatus"] = json!("verified");
    access_body["affectedSystemIds"] = json!([scope_crm]);
    let (st, access_dsr) =
        send_json(&app, Method::POST, BASE, Some(&priya), Some(access_body)).await;
    assert_eq!(st, StatusCode::CREATED, "{access_dsr}");
    let access_id = access_dsr["request"]["id"].as_str().unwrap().to_owned();
    let (st, err) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{access_id}/accept"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "accept-access"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["error"], "dsr_not_actionable");

    // 2. Unverified identity (`pending`) -> 409 identity_verification_required; paused clock -> 409 clock_paused.
    let mut unverified_body = create_body(&workspace, "priya", "dsr-unverified", "2026-02-01");
    unverified_body["requestTypes"] = json!(["erasure"]);
    unverified_body["identityVerificationStatus"] = json!("pending");
    unverified_body["affectedSystemIds"] = json!([scope_crm]);
    let (st, unverified_dsr) = send_json(
        &app,
        Method::POST,
        BASE,
        Some(&priya),
        Some(unverified_body),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{unverified_dsr}");
    let unverified_id = unverified_dsr["request"]["id"].as_str().unwrap().to_owned();
    let (st, err) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{unverified_id}/accept"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "accept-unverified"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["error"], "identity_verification_required");

    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{unverified_id}/pause"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "reason": "identity_verification_wait",
            "pausedOn": "2026-02-03"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, err) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{unverified_id}/accept"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "accept-paused"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["error"], "clock_paused");

    // 3. Zero affected systems -> 409 dsr_affected_systems_required.
    let mut no_sys_body = create_body(&workspace, "priya", "dsr-no-sys", "2026-02-01");
    no_sys_body["requestTypes"] = json!(["restriction"]);
    no_sys_body["identityVerificationStatus"] = json!("not_needed");
    no_sys_body["affectedSystemIds"] = json!([]);
    let (st, no_sys_dsr) =
        send_json(&app, Method::POST, BASE, Some(&priya), Some(no_sys_body)).await;
    assert_eq!(st, StatusCode::CREATED, "{no_sys_dsr}");
    let no_sys_id = no_sys_dsr["request"]["id"].as_str().unwrap().to_owned();
    let (st, err) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{no_sys_id}/accept"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "accept-no-sys"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["error"], "dsr_affected_systems_required");

    // Unaccepted erasure/restriction DSR with 0 tasks can still be closed (e.g. refused) and then
    // refuses acceptance with 409 request_already_closed.
    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{no_sys_id}/response"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "outcome": "refused",
            "respondedOn": "2026-02-05",
            "refusalReason": "Statutory retention obligation applies"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, err) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{no_sys_id}/accept"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "accept-closed"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["error"], "request_already_closed");

    // 4. Admin-owned DSR (`Administrator` is in DSR_OWNERS, NOT in REMEDIATION_OWNERS):
    // omitting assignment defaults to `admin` -> 400 invalid_remediation_owner;
    // unlinked system -> 404; duplicate system -> 400; explicit `cara` succeeds with `not_needed`!
    let mut admin_owned = create_body(&workspace, "priya", "dsr-admin-owned", "2026-02-01");
    admin_owned["requestTypes"] = json!(["rectification"]);
    admin_owned["ownerMemberId"] = json!("admin");
    admin_owned["identityVerificationStatus"] = json!("not_needed");
    admin_owned["affectedSystemIds"] = json!([scope_crm]);
    let (st, admin_dsr) =
        send_json(&app, Method::POST, BASE, Some(&priya), Some(admin_owned)).await;
    assert_eq!(st, StatusCode::CREATED, "{admin_dsr}");
    let admin_dsr_id = admin_dsr["request"]["id"].as_str().unwrap().to_owned();

    let (st, err) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{admin_dsr_id}/accept"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "accept-default-admin"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");
    assert_eq!(err["error"], "invalid_remediation_owner");

    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{admin_dsr_id}/accept"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "accept-unlinked",
            "systemAssignments": [{ "scopeEntryId": scope_unlinked, "ownerMemberId": "cara" }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{admin_dsr_id}/accept"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "accept-dup",
            "systemAssignments": [
                { "scopeEntryId": scope_crm, "ownerMemberId": "cara" },
                { "scopeEntryId": scope_crm, "ownerMemberId": "priya" }
            ]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 5. Role guards & cross-workspace isolation on /accept.
    for (cookie, member_id) in [(&admin, "admin"), (&cara, "cara"), (&reviewer, "alex")] {
        let (st, _) = send_json(
            &app,
            Method::POST,
            &format!("{BASE}/{admin_dsr_id}/accept"),
            Some(cookie),
            Some(json!({
                "workspaceId": workspace,
                "memberId": member_id,
                "requestId": format!("accept-role-{member_id}"),
                "systemAssignments": [{ "scopeEntryId": scope_crm, "ownerMemberId": "cara" }]
            })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "expected 403 for {member_id}");
    }
    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{admin_dsr_id}/accept"),
        Some(&outsider),
        Some(json!({
            "workspaceId": other_workspace,
            "memberId": "outsider",
            "requestId": "accept-cross-ws",
            "systemAssignments": [{ "scopeEntryId": scope_crm, "ownerMemberId": "outsider" }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Explicit valid remediation assignee succeeds on admin-owned DSR with identity = not_needed.
    let (st, accepted) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{admin_dsr_id}/accept"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "accept-explicit-cara",
            "systemAssignments": [{ "scopeEntryId": scope_crm, "ownerMemberId": "cara" }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{accepted}");
    assert_eq!(
        accepted["request"]["affectedSystems"][0]["remediationTask"]["owner"]["id"],
        "cara"
    );

    // 6. Generic POST /api/remediations refuses opening a data_subject_request task directly.
    let (st, err) = send_json(
        &app,
        Method::POST,
        "/api/remediations",
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "generic-dsr-task",
            "sourceKind": "data_subject_request",
            "sourceId": format!("{admin_dsr_id}:{scope_crm}"),
            "ownerMemberId": "priya",
            "severity": "high"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["error"], "remediation_not_eligible");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn accepted_dsr_post_acceptance_invariants_update_workflow_deadline_sync_and_owner_reassignment()
 {
    let pool = setup_pool().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();

    let priya = sign_in_as(
        &pool,
        &app,
        &workspace,
        "priya",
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
    let admin = sign_in_as(
        &pool,
        &app,
        &workspace,
        "admin",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let outsider = sign_in_as(
        &pool,
        &app,
        &other_workspace,
        "outsider",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;

    let scope_crm = create_scope_system(
        &app,
        &priya,
        &workspace,
        "priya",
        "scope-crm",
        "Customer CRM",
    )
    .await;
    let scope_billing = create_scope_system(
        &app,
        &priya,
        &workspace,
        "priya",
        "scope-billing",
        "Billing Warehouse",
    )
    .await;

    let mut create = create_body(&workspace, "priya", "dsr-invariants", "2026-03-01");
    create["requesterRef"] = json!("DSR-2026-INV-1");
    create["requestTypes"] = json!(["rectification"]);
    create["identityVerificationStatus"] = json!("verified");
    create["affectedSystemIds"] = json!([scope_crm]);
    let (st, created) = send_json(&app, Method::POST, BASE, Some(&priya), Some(create)).await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let dsr_id = created["request"]["id"].as_str().unwrap().to_owned();

    let (st, accepted) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/accept"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "accept-inv-1",
            "systemAssignments": [{ "scopeEntryId": scope_crm, "ownerMemberId": "cara" }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{accepted}");
    let crm_task_id = accepted["request"]["affectedSystems"][0]["remediationTask"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. PUT cannot drop a system with a linked task or drop all actionable right types.
    let base_put = json!({
        "workspaceId": workspace,
        "memberId": "priya",
        "intakeChannel": "web_form",
        "processingRole": "controller",
        "requesterType": "customer_user",
        "requestTypes": ["rectification"],
        "summary": "Updated summary",
        "ownerMemberId": "priya",
        "affectedSystemIds": [scope_crm]
    });
    let mut drop_system = base_put.clone();
    drop_system["affectedSystemIds"] = json!([]);
    let (st, err) = send_json(
        &app,
        Method::PUT,
        &format!("{BASE}/{dsr_id}"),
        Some(&priya),
        Some(drop_system),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["error"], "dsr_system_has_task");

    let mut drop_right = base_put.clone();
    drop_right["requestTypes"] = json!(["access"]);
    let (st, err) = send_json(
        &app,
        Method::PUT,
        &format!("{BASE}/{dsr_id}"),
        Some(&priya),
        Some(drop_right),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["error"], "dsr_not_actionable");

    // Adding a second affected system on an accepted DSR auto-opens its remediation task.
    let mut add_system = base_put;
    add_system["affectedSystemIds"] = json!([scope_crm, scope_billing]);
    let (st, updated) = send_json(
        &app,
        Method::PUT,
        &format!("{BASE}/{dsr_id}"),
        Some(&priya),
        Some(add_system),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{updated}");
    let billing_sys = updated["request"]["affectedSystems"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["scopeEntryId"] == scope_billing)
        .unwrap();
    let billing_task_id = billing_sys["remediationTask"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(billing_sys["remediationTask"]["status"], "open");
    assert_eq!(billing_sys["remediationTask"]["owner"]["id"], "priya");
    assert_eq!(billing_sys["remediationTask"]["dueOn"], "2026-04-01");

    // 2. POST /workflow refuses manually changing executionStatus on a task-backed system,
    // while allowing unchanged status + note + Art. 19 updates.
    let (st, err) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/workflow"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "systemUpdates": [{
                "scopeEntryId": scope_crm,
                "executionStatus": "completed",
                "completedOn": "2026-03-10"
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["error"], "dsr_task_controls_system_status");

    let (st, wf_ok) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/workflow"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "art19NoticeStatus": "not_applicable",
            "systemUpdates": [{
                "scopeEntryId": scope_crm,
                "executionStatus": "pending",
                "note": "Coordinating field update with CRM owner"
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{wf_ok}");
    let crm_wf = wf_ok["request"]["affectedSystems"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["scopeEntryId"] == scope_crm)
        .unwrap();
    assert_eq!(crm_wf["executionStatus"], "pending");
    assert_eq!(crm_wf["note"], "Coordinating field update with CRM owner");

    // 3. Close Billing task, then extend DSR deadline by 1 month: open CRM task dueOn syncs to
    // 2026-05-01, while already-closed Billing task keeps 2026-04-01.
    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/remediations/{billing_task_id}/close"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "note": "No stale address fields present in Billing Warehouse"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, extended) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/extension"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "additionalMonths": 1,
            "extensionReason": "Complex legacy CRM schema migration",
            "extensionNotifiedOn": "2026-03-20"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{extended}");
    assert_eq!(extended["request"]["effectiveDueOn"], "2026-05-01");
    let ext_crm = extended["request"]["affectedSystems"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["scopeEntryId"] == scope_crm)
        .unwrap();
    let ext_billing = extended["request"]["affectedSystems"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["scopeEntryId"] == scope_billing)
        .unwrap();
    assert_eq!(ext_crm["remediationTask"]["dueOn"], "2026-05-01");
    assert_eq!(ext_billing["remediationTask"]["dueOn"], "2026-04-01");

    // 4. Reassign open CRM task owner via POST /systems/{scopeEntryId}/owner.
    let (st, err) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/systems/{scope_crm}/owner"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "ownerMemberId": "admin"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");
    assert_eq!(err["error"], "invalid_remediation_owner");

    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/systems/{scope_crm}/owner"),
        Some(&cara),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "cara",
            "ownerMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/systems/{scope_crm}/owner"),
        Some(&outsider),
        Some(json!({
            "workspaceId": other_workspace,
            "memberId": "outsider",
            "ownerMemberId": "outsider"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, before_activity) = send_json(
        &app,
        Method::GET,
        "/api/workspace/activity?kind=dsr_updated",
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{before_activity}");
    let before_count = before_activity["events"].as_array().unwrap().len();

    let (st, reassigned) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/systems/{scope_crm}/owner"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "ownerMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{reassigned}");
    let re_crm = reassigned["request"]["affectedSystems"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["scopeEntryId"] == scope_crm)
        .unwrap();
    assert_eq!(re_crm["remediationTask"]["owner"]["id"], "priya");

    // Workspace activity records a pseudonymous `dsr_updated` row on system task reassignment
    // with zero requester PII.
    let (st, after_activity) = send_json(
        &app,
        Method::GET,
        "/api/workspace/activity?kind=dsr_updated",
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{after_activity}");
    assert_no_requester_pii(
        &after_activity,
        "workspace activity after reassign_system_task_owner",
    );
    let after_events = after_activity["events"].as_array().unwrap();
    assert_eq!(
        after_events.len(),
        before_count + 1,
        "expected reassign to append one dsr_updated activity row: {after_activity}"
    );
    assert_eq!(after_events[0]["kind"], "dsr_updated");
    assert_eq!(after_events[0]["auditItemId"], dsr_id);
    assert_eq!(after_events[0]["dsrRef"], "DSR-2026-INV-1");
    assert_eq!(after_events[0]["memberId"], "priya");
    assert!(
        my_work_remediation_items(&app, &cara, &crm_task_id)
            .await
            .is_empty()
    );
    assert_eq!(
        my_work_remediation_items(&app, &priya, &crm_task_id)
            .await
            .len(),
        1
    );

    // Closed task refuses owner reassignment with 409 remediation_conflict.
    let (st, err) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{dsr_id}/systems/{scope_billing}/owner"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "ownerMemberId": "cara"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["error"], "remediation_conflict");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn same_day_pause_and_mixed_period_export_counts_stay_consistent() {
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
    let today: NaiveDate = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
        .fetch_one(&pool)
        .await
        .unwrap();

    let period_from = today.checked_sub_days(Days::new(75)).unwrap();
    let period_until = today;

    // 1. Open on-track request paused and resumed on the exact same UTC day (0 days paused).
    let on_track_received = today.checked_sub_days(Days::new(2)).unwrap();
    let mut paused_body = create_body(
        &workspace,
        "priya",
        "dsr-same-day-pause",
        &on_track_received.to_string(),
    );
    paused_body["requesterRef"] = json!("DSR-2026-PAUSE0");
    paused_body["requesterDetails"] = Value::Null;
    let (st, created_paused) =
        send_json(&app, Method::POST, BASE, Some(&cookie), Some(paused_body)).await;
    assert_eq!(st, StatusCode::CREATED, "{created_paused}");
    let paused_id = created_paused["request"]["id"].as_str().unwrap().to_owned();
    assert!(
        created_paused["request"].get("requesterDetails").is_none(),
        "request logged without PII should omit requesterDetails: {created_paused}"
    );

    let (st, paused_resp) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{paused_id}/pause"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "reason": "identity_verification_wait",
            "pausedOn": today.to_string(),
            "note": "Waiting on same-day account confirmation"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{paused_resp}");

    let (st, resumed_resp) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{paused_id}/resume"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "resumedOn": today.to_string()
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{resumed_resp}");
    assert_eq!(resumed_resp["request"]["clockPaused"], false);
    assert_eq!(resumed_resp["request"]["totalPausedDays"], 0);
    let pauses = resumed_resp["request"]["pauses"].as_array().unwrap();
    assert_eq!(pauses.len(), 1);
    assert_eq!(pauses[0]["pausedDays"], 0);

    // 2. Open overdue request (received 60 days ago, still open).
    let overdue_received = today.checked_sub_days(Days::new(60)).unwrap();
    let mut overdue_body = create_body(
        &workspace,
        "priya",
        "dsr-open-overdue",
        &overdue_received.to_string(),
    );
    overdue_body["requesterRef"] = json!("DSR-2026-OVERDUE");
    let (st, created_overdue) =
        send_json(&app, Method::POST, BASE, Some(&cookie), Some(overdue_body)).await;
    assert_eq!(st, StatusCode::CREATED, "{created_overdue}");

    // 3. Closed on-time request with no requester details.
    let closed_on_time_received = today.checked_sub_days(Days::new(20)).unwrap();
    let closed_on_time_responded = today.checked_sub_days(Days::new(15)).unwrap();
    let mut on_time_body = create_body(
        &workspace,
        "priya",
        "dsr-closed-ontime",
        &closed_on_time_received.to_string(),
    );
    on_time_body["requesterRef"] = json!("DSR-2026-ONTIME");
    on_time_body["requesterDetails"] = Value::Null;
    let (st, created_on_time) =
        send_json(&app, Method::POST, BASE, Some(&cookie), Some(on_time_body)).await;
    assert_eq!(st, StatusCode::CREATED, "{created_on_time}");
    let on_time_id = created_on_time["request"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st, closed_on_time) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{on_time_id}/response"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "outcome": "fulfilled",
            "respondedOn": closed_on_time_responded.to_string()
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{closed_on_time}");
    assert!(closed_on_time["request"].get("requesterDetails").is_none());

    // Editing a closed request is refused with 409 request_already_closed.
    let (st, edit_closed_err) = send_json(
        &app,
        Method::PUT,
        &format!("{BASE}/{on_time_id}"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intakeChannel": "email",
            "processingRole": "controller",
            "requesterType": "customer_user",
            "requestTypes": ["access"],
            "summary": "Attempted post-closure edit.",
            "ownerMemberId": "priya",
            "affectedSystemIds": []
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{edit_closed_err}");
    assert_eq!(edit_closed_err["error"], "request_already_closed");

    // 4. Closed late request.
    let closed_late_received = today.checked_sub_days(Days::new(70)).unwrap();
    let closed_late_responded = today.checked_sub_days(Days::new(10)).unwrap();
    let mut late_body = create_body(
        &workspace,
        "priya",
        "dsr-closed-late",
        &closed_late_received.to_string(),
    );
    late_body["requesterRef"] = json!("DSR-2026-LATE");
    let (st, created_late) =
        send_json(&app, Method::POST, BASE, Some(&cookie), Some(late_body)).await;
    assert_eq!(st, StatusCode::CREATED, "{created_late}");
    let late_id = created_late["request"]["id"].as_str().unwrap().to_owned();
    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/{late_id}/response"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "outcome": "fulfilled",
            "respondedOn": closed_late_responded.to_string()
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Period export counts every state bucket so they add up to totalReceived, AND counts
    // the same-day (0-day) pause in pausedCount.
    let (exp_st, exported) = send_json(
        &app,
        Method::POST,
        &format!("{BASE}/export"),
        Some(&cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "periodFrom": period_from.to_string(),
            "periodUntil": period_until.to_string()
        })),
    )
    .await;
    assert_eq!(exp_st, StatusCode::OK, "{exported}");
    let summary = &exported["timelinessSummary"];
    let total = summary["totalReceived"].as_i64().unwrap();
    let closed_on_time_count = summary["closedOnTime"].as_i64().unwrap();
    let closed_late_count = summary["closedLate"].as_i64().unwrap();
    let open_on_track = summary["openOnTrack"].as_i64().unwrap();
    let open_due_soon = summary["openDueSoon"].as_i64().unwrap();
    let open_overdue = summary["openOverdue"].as_i64().unwrap();
    assert_eq!(total, 4);
    assert_eq!(exported["rows"].as_array().unwrap().len(), 4);
    assert_eq!(closed_on_time_count, 1);
    assert_eq!(closed_late_count, 1);
    assert_eq!(open_on_track, 1);
    assert_eq!(open_due_soon, 0);
    assert_eq!(open_overdue, 1);
    assert_eq!(
        closed_on_time_count + closed_late_count + open_on_track + open_due_soon + open_overdue,
        total
    );
    assert_eq!(
        summary["pausedCount"], 1,
        "same-day (0-day) pause must still be counted in pausedCount: {summary}"
    );
}
