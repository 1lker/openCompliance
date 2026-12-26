use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use chrono::Utc;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::{Preset, UNCHANGED_INTERNAL_MEMBER},
};

mod sort;

const ORIGIN: &str = "http://127.0.0.1:3000";
const CHANGES: &str = "/api/changes";
const VULNERABILITIES: &str = "/api/vulnerabilities";
const V1_CHANGES: &str = "/api/v1/changes";
const ACTIVITY: &str = "/api/workspace/activity";

async fn database() -> PgPool {
    crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .await
}

fn app(pool: &PgPool) -> Router {
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    crate::app(state, Path::new("unused"))
}

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
    text: String,
}

impl Answer {
    fn error(&self) -> &str {
        self.body["error"].as_str().unwrap_or_default()
    }
}

/// The version of a change a member reads before deciding on it.
async fn updated_at(app: &Router, cookie: &str, change_id: &str) -> Value {
    let path = format!("{CHANGES}/{change_id}");
    let read = send(app, Method::GET, &path, Auth::Session(cookie), None).await;
    read.body["change"]["updatedAt"].clone()
}

#[derive(Clone, Copy)]
enum Auth<'a> {
    None,
    Session(&'a str),
    Token(&'a str, Option<&'a str>),
}

async fn send(
    app: &Router,
    method: Method,
    path: &str,
    auth: Auth<'_>,
    body: Option<Value>,
) -> Answer {
    let mut req = Request::builder().method(method).uri(path);
    match auth {
        Auth::None => {
            req = req.header(header::ORIGIN, ORIGIN);
        }
        Auth::Session(cookie) => {
            req = req
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, cookie);
        }
        Auth::Token(token, idempotency_key) => {
            req = req.header(header::AUTHORIZATION, format!("Bearer {token}"));
            if let Some(key) = idempotency_key {
                req = req.header("idempotency-key", key);
            }
        }
    }
    let body = match body {
        Some(value) => {
            req = req.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    Answer {
        status,
        headers,
        body: serde_json::from_str(&text).unwrap_or(Value::Null),
        text,
    }
}

async fn sign_in_member(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    display_name: &str,
    role: Role,
    presets: &[Preset],
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    if role == Role::Operator && !presets.is_empty() {
        sqlx::query(
            "UPDATE workspace_members SET presets = $3
             WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(workspace)
        .bind(member)
        .bind(presets)
        .execute(pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, $2, $3)
         ON CONFLICT (workspace_id, member_id) DO UPDATE SET display_name = EXCLUDED.display_name",
    )
    .bind(workspace)
    .bind(member)
    .bind(display_name)
    .execute(pool)
    .await
    .unwrap();
    let answer = send(
        app,
        Method::POST,
        "/api/session",
        Auth::None,
        Some(json!({ "code": code })),
    )
    .await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.text);
    answer.headers[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn seed_scope_entry(
    app: &Router,
    cookie: &str,
    workspace: &str,
    member: &str,
    request_id: &str,
    name: &str,
) -> String {
    let answer = send(
        app,
        Method::POST,
        "/api/program/scope",
        Auth::Session(cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": member,
            "requestId": request_id,
            "kind": "system",
            "name": name,
            "description": "Production system in scope",
        })),
    )
    .await;
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text);
    answer.body["entry"]["id"].as_str().unwrap().to_owned()
}

#[allow(clippy::too_many_arguments)]
async fn seed_evidence_document_with_classification(
    pool: &PgPool,
    workspace: &str,
    member: &str,
    request_id: &str,
    title: &str,
    file_name: &str,
    classification: &str,
    digest_char: char,
) -> String {
    let doc_id: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_documents
             (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
         VALUES ($1, $2, $3::evidence_document_classification, $4, $4, $5)
         RETURNING id",
    )
    .bind(workspace)
    .bind(title)
    .bind(classification)
    .bind(member)
    .bind(request_id)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO evidence_document_versions
             (workspace_id, document_id, version, content_digest, size_bytes, content_type,
              file_name, uploaded_by_member_id, request_id)
         VALUES ($1, $2, 1, $3, 128, 'application/pdf', $4, $5, $6)",
    )
    .bind(workspace)
    .bind(doc_id)
    .bind(digest_char.to_string().repeat(64))
    .bind(file_name)
    .bind(member)
    .bind(format!("{request_id}-v1"))
    .execute(pool)
    .await
    .unwrap();
    doc_id.to_string()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn csv_import_preview_validation_and_idempotent_reimport_creates_no_duplicates() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let alice = sign_in_member(
        &pool,
        &app,
        &workspace,
        "alice",
        "Alice Operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    let _sys_id =
        seed_scope_entry(&app, &alice, &workspace, "alice", "sys-fw", "Edge Firewall").await;

    // Preview with one invalid row does NOT write anything.
    let bad_csv = "external_ref,title,category,change_type,system,planned_at\n\
                   CHG-1,Open VPN egress rule,Firewall and Network,normal,Edge Firewall,2026-11-10T09:00:00Z\n\
                   CHG-2,Invalid category row,not-a-real-category,normal,,2026-11-11\n";
    let bad_preview = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/imports/preview"),
        Auth::Session(&alice),
        Some(json!({ "sourceName": "Jira", "csvText": bad_csv })),
    )
    .await;
    assert_eq!(bad_preview.status, StatusCode::OK, "{}", bad_preview.text);
    assert_eq!(bad_preview.body["summary"]["totalRows"], 2);
    assert_eq!(bad_preview.body["summary"]["newCount"], 1);
    assert_eq!(bad_preview.body["summary"]["invalidCount"], 1);
    assert_eq!(bad_preview.body["rows"][0]["status"], "new");
    assert_eq!(
        bad_preview.body["rows"][0]["category"],
        "cloud-console-and-iam"
    );
    assert_eq!(bad_preview.body["rows"][0]["systemName"], "Edge Firewall");
    assert_eq!(bad_preview.body["rows"][1]["status"], "invalid");

    // Attempting to commit CSV with invalid rows is refused atomically.
    let bad_commit = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/imports"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "imp-bad", "sourceName": "Jira", "csvText": bad_csv })),
    )
    .await;
    assert_eq!(bad_commit.status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_commit.error(), "csv_has_invalid_rows");

    // Clean CSV with 2 unique rows + 1 in-batch duplicate (different casing/whitespace on external_ref).
    let good_csv = "external_ref,title,category,change_type,system,actual_at,outcome,rollback_plan\n\
                    CHG-100,Update firewall egress allowlist,Firewall and Network,normal,Edge Firewall,2026-11-15T10:00:00Z,successful,Revert SG rules\n\
                    chg-100,Duplicate of CHG-100,Firewall and Network,normal,Edge Firewall,2026-11-15T10:00:00Z,successful,Revert SG rules\n\
                    CHG-101,Manual vacuum on billing DB,Database and backup,emergency,,2026-11-16T11:00:00Z,successful,Restore snapshot\n";

    let preview1 = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/imports/preview"),
        Auth::Session(&alice),
        Some(json!({ "sourceName": "Jira", "csvText": good_csv })),
    )
    .await;
    assert_eq!(preview1.status, StatusCode::OK, "{}", preview1.text);
    assert_eq!(preview1.body["summary"]["totalRows"], 3);
    assert_eq!(preview1.body["summary"]["newCount"], 2);
    assert_eq!(preview1.body["summary"]["duplicateCount"], 1);
    assert_eq!(preview1.body["summary"]["invalidCount"], 0);

    // Commit creates 2 rows with source = csv_import, sourceName = Jira, importedAt recorded.
    let commit1 = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/imports"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "imp-good-1", "sourceName": "Jira", "csvText": good_csv })),
    )
    .await;
    assert_eq!(commit1.status, StatusCode::CREATED, "{}", commit1.text);
    assert_eq!(commit1.body["createdCount"], 2);
    assert_eq!(commit1.body["duplicateCount"], 1);
    assert_eq!(
        commit1.body["createdChangeIds"].as_array().unwrap().len(),
        2
    );

    // Acceptance 5: Re-previewing flags all 3 rows as duplicates; re-importing with a NEW requestId
    // creates ZERO duplicates!
    let preview2 = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/imports/preview"),
        Auth::Session(&alice),
        Some(json!({ "sourceName": "  jira ", "csvText": good_csv })),
    )
    .await;
    assert_eq!(preview2.status, StatusCode::OK, "{}", preview2.text);
    assert_eq!(preview2.body["summary"]["newCount"], 0);
    assert_eq!(preview2.body["summary"]["duplicateCount"], 3);
    assert!(preview2.body["rows"][0]["existingChangeId"].is_string());

    let commit2 = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/imports"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "imp-good-2", "sourceName": "Jira", "csvText": good_csv })),
    )
    .await;
    assert_eq!(commit2.status, StatusCode::OK, "{}", commit2.text);
    assert_eq!(commit2.body["createdCount"], 0);
    assert_eq!(commit2.body["duplicateCount"], 3);
    assert_eq!(commit2.body["createdChangeIds"], json!([]));

    // Verify exactly 2 records exist in DB and carry csv_import metadata + normal unapproved state.
    let list = send(&app, Method::GET, CHANGES, Auth::Session(&alice), None).await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.text);
    assert_eq!(list.body["total"], 2);
    let rows = list.body["changes"].as_array().unwrap();
    assert!(rows.iter().all(|r| r["source"] == "csv_import"
        && r["sourceName"] == "Jira"
        && r["importedAt"].is_string()));
    let normal_row = rows.iter().find(|r| r["externalRef"] == "CHG-100").unwrap();
    assert_eq!(normal_row["state"], "implemented_without_approval");
    assert_eq!(normal_row["implementedWithoutApproval"], true);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn participant_can_request_and_submit_but_cannot_approve_implement_import_or_edit_settings() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in_member(
        &pool,
        &app,
        &workspace,
        "op",
        "Operator One",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let participant = sign_in_member(
        &pool,
        &app,
        &workspace,
        "part",
        "Pat Participant",
        Role::Participant,
        &[],
    )
    .await;

    let system_id = seed_scope_entry(
        &app,
        &operator,
        &workspace,
        "op",
        "sys-sso",
        "Corporate IdP",
    )
    .await;

    // Operator creates a separate change (participant must NOT see it).
    let op_chg = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&operator),
        Some(json!({
            "requestId": "op-only-1",
            "title": "Operator internal change",
            "category": "saas-security-configuration",
            "changeType": "normal",
        })),
    )
    .await;
    let op_chg_id = op_chg.body["change"]["id"].as_str().unwrap().to_owned();

    // Participant can list active systems to select a target system.
    let systems = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/systems"),
        Auth::Session(&participant),
        None,
    )
    .await;
    assert_eq!(systems.status, StatusCode::OK, "{}", systems.text);
    assert_eq!(systems.body["systems"][0]["id"], system_id);

    // Acceptance 6: Participant can create and submit a change request.
    let created = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&participant),
        Some(json!({
            "requestId": "part-chg-1",
            "title": "Enable Okta phishing-resistant MFA",
            "description": "Require FIDO2 for admin group.",
            "systemScopeEntryId": system_id,
            "category": "idp-and-sso-policies",
            "changeType": "normal",
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let part_id = created.body["change"]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        created.body["change"]["requester"]["displayName"],
        "Pat Participant"
    );
    // Membership `active` status is stripped for non-operators.
    assert!(created.body["change"]["requester"].get("active").is_none());

    let submitted = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{part_id}/submit"),
        Auth::Session(&participant),
        Some(json!({ "expectedUpdatedAt": created.body["change"]["updatedAt"], "requestId": "part-sub-1" })),
    )
    .await;
    assert_eq!(submitted.status, StatusCode::OK, "{}", submitted.text);
    assert_eq!(submitted.body["change"]["state"], "awaiting_approval");

    // Participant can read workspace settings without seeing member active status.
    let set_win = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/settings"),
        Auth::Session(&operator),
        Some(json!({ "emergencyApprovalWindowHours": 24 })),
    )
    .await;
    assert_eq!(set_win.status, StatusCode::OK, "{}", set_win.text);
    let part_settings = send(
        &app,
        Method::GET,
        CHANGES,
        Auth::Session(&participant),
        None,
    )
    .await;
    assert_eq!(part_settings.status, StatusCode::OK);
    assert_eq!(
        part_settings.body["settings"]["emergencyApprovalWindowHours"],
        24
    );
    assert!(
        part_settings.body["settings"]["updatedBy"]
            .get("active")
            .is_none()
    );

    // Participant sees only their own change in list; gets byte-identical 404 on operator's change.
    let part_list = send(
        &app,
        Method::GET,
        CHANGES,
        Auth::Session(&participant),
        None,
    )
    .await;
    assert_eq!(part_list.status, StatusCode::OK);
    assert_eq!(part_list.body["total"], 1);
    assert_eq!(part_list.body["changes"][0]["id"], part_id);

    let other_detail = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{op_chg_id}"),
        Auth::Session(&participant),
        None,
    )
    .await;
    let missing_detail = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/9007199254740991"),
        Auth::Session(&participant),
        None,
    )
    .await;
    assert_eq!(other_detail.status, StatusCode::NOT_FOUND);
    assert_eq!(other_detail.text, missing_detail.text);

    // Acceptance 6: Participant CANNOT approve, reject, implement, close, import, or change settings.
    for (method, path, body) in [
        (
            Method::POST,
            format!("{CHANGES}/{part_id}/approve"),
            json!({ "requestId": "p-app" }),
        ),
        (
            Method::POST,
            format!("{CHANGES}/{part_id}/reject"),
            json!({ "requestId": "p-rej", "reason": "No" }),
        ),
        (
            Method::POST,
            format!("{CHANGES}/{part_id}/implement"),
            json!({ "requestId": "p-impl", "actualAt": "2026-12-06T12:00:00Z", "outcome": "successful" }),
        ),
        (
            Method::POST,
            format!("{CHANGES}/{part_id}/close"),
            json!({ "requestId": "p-close" }),
        ),
        (
            Method::POST,
            format!("{CHANGES}/imports/preview"),
            json!({ "sourceName": "Jira", "csvText": "title,category,change_type\nA,dns-tls-and-email-auth,normal\n" }),
        ),
        (
            Method::PUT,
            format!("{CHANGES}/settings"),
            json!({ "emergencyApprovalWindowHours": 12 }),
        ),
    ] {
        let refused = send(&app, method, &path, Auth::Session(&participant), Some(body)).await;
        assert_eq!(
            (refused.status, refused.error()),
            (StatusCode::FORBIDDEN, "role_not_allowed"),
            "path={path}: {}",
            refused.text
        );
    }

    // An approver reads what waits for a decision, and nothing else: not a draft, and only the
    // vulnerability somebody proposed to accept.
    let mut vulnerabilities = Vec::new();
    for (request, title) in [("vuln-1", "Proposed"), ("vuln-2", "Not proposed")] {
        let created = send(
            &app,
            Method::POST,
            VULNERABILITIES,
            Auth::Session(&operator),
            Some(json!({
                "workspaceId": workspace, "memberId": "op", "requestId": request, "source": "manual",
                "title": title, "severity": "high", "foundAt": Utc::now().date_naive(),
                "ownerMemberId": "op",
            })),
        )
        .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
        let id = created.body["vulnerability"]["id"].as_str().unwrap();
        vulnerabilities.push(format!("{VULNERABILITIES}/{id}"));
    }
    let proposed = send(
        &app,
        Method::POST,
        &format!("{}/acceptances", vulnerabilities[0]),
        Auth::Session(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "op", "requestId": "propose-1",
            "reason": "Vendor fix next quarter.",
            "expiresOn": Utc::now().date_naive() + chrono::Days::new(30),
        })),
    )
    .await;
    assert!(proposed.status.is_success(), "{}", proposed.text);

    let approver = sign_in_member(
        &pool,
        &app,
        &workspace,
        "approver",
        "Ada Approver",
        Role::Operator,
        &[Preset::Approver],
    )
    .await;
    let other_workspace = access::random_token().unwrap();
    let outsider = sign_in_member(
        &pool,
        &app,
        &other_workspace,
        "approver",
        "Otto Outsider",
        Role::Operator,
        &[Preset::Approver],
    )
    .await;
    let part_change = format!("{CHANGES}/{part_id}");
    let proposed_id = proposed.body["vulnerability"]["acceptance"]["id"]
        .as_str()
        .unwrap();
    let decision = format!("{}/acceptances/{proposed_id}/decision", vulnerabilities[0]);
    for (register, rows, readable, hidden) in [
        (
            CHANGES,
            "changes",
            &part_change,
            format!("{CHANGES}/{op_chg_id}"),
        ),
        (
            VULNERABILITIES,
            "vulnerabilities",
            &vulnerabilities[0],
            vulnerabilities[1].clone(),
        ),
    ] {
        let auth = Auth::Session(&approver);
        let list = send(&app, Method::GET, register, auth, None).await;
        assert_eq!(list.status, StatusCode::OK, "{}", list.text);
        let rows = list.body[rows].as_array().unwrap();
        assert_eq!(rows.len(), 1, "{}", list.text);
        assert!(readable.ends_with(&format!("/{}", rows[0]["id"].as_str().unwrap())));
        let detail = send(&app, Method::GET, readable, auth, None).await;
        assert_eq!(detail.status, StatusCode::OK, "{}", detail.text);
        let refused = send(&app, Method::GET, &hidden, auth, None).await;
        let missing = format!("{register}/9007199254740991");
        let missing = send(&app, Method::GET, &missing, auth, None).await;
        assert_eq!(refused.status, StatusCode::NOT_FOUND, "{}", refused.text);
        assert_eq!(refused.text, missing.text);
        // An approver of another workspace reads none of it.
        let auth = Auth::Session(&outsider);
        let foreign = send(&app, Method::GET, readable, auth, None).await;
        assert_eq!(foreign.status, StatusCode::NOT_FOUND, "{}", foreign.text);
        assert_eq!(foreign.text, missing.text);
    }
    let hidden_history = format!("{}/history", vulnerabilities[1]);
    let refused = send(
        &app,
        Method::GET,
        &hidden_history,
        Auth::Session(&approver),
        None,
    )
    .await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND, "{}", refused.text);
    // The approver still writes nothing but the decision.
    for path in [
        format!("{part_change}/submit"),
        format!("{part_change}/implement"),
        format!("{part_change}/close"),
        vulnerabilities[0].clone(),
        format!("{}/fix", vulnerabilities[0]),
    ] {
        let auth = Auth::Session(&approver);
        let refused = send(&app, Method::POST, &path, auth, Some(json!({}))).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "path={path}");
    }

    // No other role gained a read.
    for (member, role, presets) in [
        ("admin", Role::Operator, &[Preset::Administrator][..]),
        ("control-owner", Role::Operator, &[Preset::ControlOwner]),
        ("contributor", Role::Operator, &[Preset::Contributor]),
        ("tester", Role::Tester, &[]),
    ] {
        let cookie = sign_in_member(&pool, &app, &workspace, member, member, role, presets).await;
        for path in [CHANGES, &part_change, VULNERABILITIES, &vulnerabilities[0]] {
            let refused = send(&app, Method::GET, path, Auth::Session(&cookie), None).await;
            assert_eq!(
                (refused.status, refused.error()),
                (StatusCode::FORBIDDEN, "role_not_allowed"),
                "member={member} path={path}"
            );
        }
    }

    // The vulnerability changes after the approver and a second operator read it: a decision that names no
    // version, or the one from before the change, is refused.
    let false_positive = send(
        &app,
        Method::POST,
        &format!("{}/false-positive", vulnerabilities[1]),
        Auth::Session(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "op", "requestId": "propose-fp",
            "reason": "The affected module is not installed.",
        })),
    )
    .await;
    assert!(
        false_positive.status.is_success(),
        "{}",
        false_positive.text
    );
    let false_positive_id = false_positive.body["vulnerability"]["falsePositiveProposal"]["id"]
        .as_str()
        .unwrap();
    let confirmation = format!(
        "{}/false-positive/{false_positive_id}/decision",
        vulnerabilities[1]
    );
    for (vulnerability, read, path, member, cookie, choice) in [
        (
            &vulnerabilities[0],
            &proposed,
            &decision,
            "approver",
            &approver,
            "approved",
        ),
        (
            &vulnerabilities[1],
            &false_positive,
            &confirmation,
            "op",
            &operator,
            "confirmed",
        ),
    ] {
        let raised = send(
            &app,
            Method::POST,
            vulnerability,
            Auth::Session(&operator),
            Some(json!({
                "workspaceId": workspace, "memberId": "op", "requestId": format!("raise-{member}"),
                "title": "Now exploited", "ownerMemberId": "op",
                "severityScale": "qualitative", "status": "open",
                "expectedUpdatedAt": read.body["vulnerability"]["updatedAt"],
            })),
        )
        .await;
        assert_eq!(raised.status, StatusCode::OK, "{}", raised.text);
        for (version, status, code) in [
            (
                Value::Null,
                StatusCode::BAD_REQUEST,
                "expected_updated_at_required",
            ),
            (
                read.body["vulnerability"]["updatedAt"].clone(),
                StatusCode::CONFLICT,
                "revision_changed",
            ),
        ] {
            let refused = send(
                &app,
                Method::POST,
                path,
                Auth::Session(cookie),
                Some(json!({
                    "workspaceId": workspace, "memberId": member, "requestId": format!("stale-{member}"),
                    "decision": choice, "reason": "Read an older version.", "expectedUpdatedAt": version,
                })),
            )
            .await;
            assert_eq!(
                (refused.status, refused.error()),
                (status, code),
                "{}",
                refused.text
            );
        }
    }
    let current = send(
        &app,
        Method::GET,
        &vulnerabilities[0],
        Auth::Session(&approver),
        None,
    )
    .await;
    let accepted = send(
        &app,
        Method::POST,
        &decision,
        Auth::Session(&approver),
        Some(json!({
            "workspaceId": workspace, "memberId": "approver", "requestId": "accept-1",
            "decision": "approved", "reason": "Read the newer version.",
            "expectedUpdatedAt": current.body["vulnerability"]["updatedAt"],
        })),
    )
    .await;
    assert_eq!(accepted.status, StatusCode::OK, "{}", accepted.text);
    assert_eq!(accepted.body["vulnerability"]["status"], "accepted");

    // The approver decides the participant's submitted change, and still reads it afterwards.
    let approved = send(
        &app,
        Method::POST,
        &format!("{part_change}/approve"),
        Auth::Session(&approver),
        Some(json!({ "expectedUpdatedAt": updated_at(&app, &approver, &part_id).await, "requestId": "approve-part" })),
    )
    .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.text);
    assert_eq!(approved.body["change"]["state"], "approved");
    let decided = send(
        &app,
        Method::GET,
        &part_change,
        Auth::Session(&approver),
        None,
    )
    .await;
    assert_eq!(decided.status, StatusCode::OK, "{}", decided.text);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewer_sees_only_sampled_changes_tester_refused_and_cross_workspace_is_byte_identical_404()
 {
    let pool = database().await;
    let app = app(&pool);
    let ws1 = access::random_token().unwrap();
    let ws2 = access::random_token().unwrap();

    let op1 = sign_in_member(
        &pool,
        &app,
        &ws1,
        "op1",
        "Workspace One Operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let reviewer = sign_in_member(
        &pool,
        &app,
        &ws1,
        "auditor",
        "External Auditor",
        Role::Reviewer,
        &[],
    )
    .await;
    let tester = sign_in_member(
        &pool,
        &app,
        &ws1,
        "tester",
        "External Tester",
        Role::Tester,
        &[],
    )
    .await;
    let op2 = sign_in_member(
        &pool,
        &app,
        &ws2,
        "op2",
        "Workspace Two Operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    let c1 = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&op1),
        Some(json!({
            "requestId": "ws1-c1",
            "title": "Sampled change record",
            "category": "cloud-console-and-iam",
            "changeType": "normal",
        })),
    )
    .await;
    let c1_id = c1.body["change"]["id"].as_str().unwrap().to_owned();
    let c2 = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&op1),
        Some(json!({
            "requestId": "ws1-c2",
            "title": "Unsampled change record",
            "category": "saas-security-configuration",
            "changeType": "normal",
        })),
    )
    .await;
    let c2_id = c2.body["change"]["id"].as_str().unwrap().to_owned();

    // Unauthenticated -> 401.
    let unauth = send(&app, Method::GET, CHANGES, Auth::None, None).await;
    assert_eq!(unauth.status, StatusCode::UNAUTHORIZED);

    // Tester -> 403 role_not_allowed on list and detail.
    let tester_list = send(&app, Method::GET, CHANGES, Auth::Session(&tester), None).await;
    assert_eq!(tester_list.status, StatusCode::FORBIDDEN);
    assert_eq!(tester_list.error(), "role_not_allowed");

    // Reviewer with NO sampled changes sees empty list and 404 byte-identical to missing ID.
    let rev_empty = send(&app, Method::GET, CHANGES, Auth::Session(&reviewer), None).await;
    assert_eq!(rev_empty.status, StatusCode::OK, "{}", rev_empty.text);
    assert_eq!(rev_empty.body["total"], 0);
    assert_eq!(rev_empty.body["changes"], json!([]));

    let rev_unsampled = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{c1_id}"),
        Auth::Session(&reviewer),
        None,
    )
    .await;
    let rev_missing = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/9007199254740991"),
        Auth::Session(&reviewer),
        None,
    )
    .await;
    assert_eq!(rev_unsampled.status, StatusCode::NOT_FOUND);
    assert_eq!(rev_unsampled.text, rev_missing.text);

    // Sample ONLY c1 into an open released audit engagement for this reviewer.
    let eng_id = "eng-change-sample";
    sqlx::query(
        "INSERT INTO audit_engagements
             (workspace_id, id, title, period_from, period_until, reviewer_member_id,
              created_by_member_id, request_id, request_digest,
              released_at, released_by_member_id)
         VALUES ($1, $2, 'SOC 2 Change Sample', DATE '2026-01-01', DATE '2026-12-31', 'auditor',
                 'op1', 'eng-req-1', decode(repeat('11', 32), 'hex'),
                 statement_timestamp(), 'op1')",
    )
    .bind(&ws1)
    .bind(eng_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_reviewers
             (workspace_id, engagement_id, member_id, lead, invited_by_member_id)
         VALUES ($1, $2, 'auditor', true, 'op1')",
    )
    .bind(&ws1)
    .bind(eng_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_changes (workspace_id, engagement_id, change_id)
         VALUES ($1, $2, $3::bigint)",
    )
    .bind(&ws1)
    .bind(eng_id)
    .bind(&c1_id)
    .execute(&pool)
    .await
    .unwrap();

    // Reviewer now sees ONLY c1 (and NOT c2).
    let rev_sampled_list = send(&app, Method::GET, CHANGES, Auth::Session(&reviewer), None).await;
    assert_eq!(rev_sampled_list.status, StatusCode::OK);
    assert_eq!(rev_sampled_list.body["total"], 1);
    assert_eq!(rev_sampled_list.body["changes"][0]["id"], c1_id);
    assert!(
        rev_sampled_list.body["changes"][0]["requester"]
            .get("active")
            .is_none()
    );

    let rev_c1 = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{c1_id}"),
        Auth::Session(&reviewer),
        None,
    )
    .await;
    assert_eq!(rev_c1.status, StatusCode::OK);
    let rev_c2 = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{c2_id}"),
        Auth::Session(&reviewer),
        None,
    )
    .await;
    assert_eq!(rev_c2.status, StatusCode::NOT_FOUND);
    assert_eq!(rev_c2.text, rev_missing.text);

    // Reviewer can read settings without seeing member active status.
    let set_ws1 = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/settings"),
        Auth::Session(&op1),
        Some(json!({ "emergencyApprovalWindowHours": 24 })),
    )
    .await;
    assert_eq!(set_ws1.status, StatusCode::OK, "{}", set_ws1.text);
    let rev_settings = send(&app, Method::GET, CHANGES, Auth::Session(&reviewer), None).await;
    assert_eq!(rev_settings.status, StatusCode::OK);
    assert_eq!(
        rev_settings.body["settings"]["emergencyApprovalWindowHours"],
        24
    );
    assert!(
        rev_settings.body["settings"]["updatedBy"]
            .get("active")
            .is_none()
    );

    // Adding a second open engagement (with no changes sampled) keeps the reviewer's session live
    // when the first engagement closes, directly proving our query excludes closed engagements.
    let eng_other = "eng-change-other";
    sqlx::query(
        "INSERT INTO audit_engagements
             (workspace_id, id, title, period_from, period_until, reviewer_member_id,
              created_by_member_id, request_id, request_digest,
              released_at, released_by_member_id)
         VALUES ($1, $2, 'ISO 27001 Other Sample', DATE '2026-01-01', DATE '2026-12-31', 'auditor',
                 'op1', 'eng-req-2', decode(repeat('22', 32), 'hex'),
                 statement_timestamp(), 'op1')",
    )
    .bind(&ws1)
    .bind(eng_other)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_reviewers
             (workspace_id, engagement_id, member_id, lead, invited_by_member_id)
         VALUES ($1, $2, 'auditor', true, 'op1')",
    )
    .bind(&ws1)
    .bind(eng_other)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE audit_engagements
         SET completed_at = statement_timestamp(), completed_by_member_id = 'op1'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&ws1)
    .bind(eng_id)
    .execute(&pool)
    .await
    .unwrap();
    let rev_closed_list = send(&app, Method::GET, CHANGES, Auth::Session(&reviewer), None).await;
    assert_eq!(rev_closed_list.status, StatusCode::OK);
    assert_eq!(rev_closed_list.body["total"], 0);
    let rev_closed_c1 = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{c1_id}"),
        Auth::Session(&reviewer),
        None,
    )
    .await;
    assert_eq!(rev_closed_c1.status, StatusCode::NOT_FOUND);
    assert_eq!(rev_closed_c1.text, rev_missing.text);

    // Closing the reviewer's last open engagement also ends their session (401).
    sqlx::query(
        "UPDATE audit_engagements
         SET completed_at = statement_timestamp(), completed_by_member_id = 'op1'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&ws1)
    .bind(eng_other)
    .execute(&pool)
    .await
    .unwrap();
    let rev_ended = send(&app, Method::GET, CHANGES, Auth::Session(&reviewer), None).await;
    assert_eq!(rev_ended.status, StatusCode::UNAUTHORIZED);

    // Cross-workspace operator gets 404 with byte-identical body to missing ID.
    let cross_list = send(&app, Method::GET, CHANGES, Auth::Session(&op2), None).await;
    assert_eq!(cross_list.status, StatusCode::OK);
    assert_eq!(cross_list.body["total"], 0);

    let cross_get = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{c1_id}"),
        Auth::Session(&op2),
        None,
    )
    .await;
    let op2_missing = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/9007199254740991"),
        Auth::Session(&op2),
        None,
    )
    .await;
    assert_eq!(cross_get.status, StatusCode::NOT_FOUND);
    assert_eq!(cross_get.text, op2_missing.text);

    let cross_approve = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{c1_id}/approve"),
        Auth::Session(&op2),
        Some(json!({ "expectedUpdatedAt": "2026-12-01T00:00:00Z", "requestId": "cross-app" })),
    )
    .await;
    let missing_approve = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/9007199254740991/approve"),
        Auth::Session(&op2),
        Some(json!({ "expectedUpdatedAt": "2026-12-01T00:00:00Z", "requestId": "missing-app" })),
    )
    .await;
    assert_eq!(cross_approve.status, StatusCode::NOT_FOUND);
    assert_eq!(cross_approve.text, missing_approve.text);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn automation_api_token_records_changes_idempotently_and_enforces_scope_and_creator_rights() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();

    // Pure administrator (without ComplianceManager / ProgramManagement) cannot mint record_changes.
    let pure_admin = sign_in_member(
        &pool,
        &app,
        &workspace,
        "pure-admin",
        "Pure Admin",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let full_op = sign_in_member(
        &pool,
        &app,
        &workspace,
        "full-op",
        "Full Operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    let register = send(
        &app,
        Method::GET,
        "/api/api-tokens",
        Auth::Session(&full_op),
        None,
    )
    .await;
    assert_eq!(register.status, StatusCode::OK, "{}", register.text);
    let expires_on = register.body["expiry"]["defaultExpiresOn"].clone();

    let escalated = send(
        &app,
        Method::POST,
        "/api/api-tokens",
        Auth::Session(&pure_admin),
        Some(json!({
            "requestId": "tok-escalate",
            "name": "Disallowed change bot",
            "scopes": ["record_changes"],
            "expiresOn": expires_on,
        })),
    )
    .await;
    assert_eq!(escalated.status, StatusCode::FORBIDDEN);
    assert_eq!(escalated.error(), "role_not_allowed");

    // Full operator creates a record_changes token and a read_status token.
    let change_tok_res = send(
        &app,
        Method::POST,
        "/api/api-tokens",
        Auth::Session(&full_op),
        Some(json!({
            "requestId": "tok-chg-1",
            "name": "Terraform Drift Bot",
            "scopes": ["record_changes"],
            "expiresOn": expires_on,
        })),
    )
    .await;
    assert_eq!(
        change_tok_res.status,
        StatusCode::OK,
        "{}",
        change_tok_res.text
    );
    let change_token = change_tok_res.body["value"].as_str().unwrap().to_owned();

    let status_tok_res = send(
        &app,
        Method::POST,
        "/api/api-tokens",
        Auth::Session(&full_op),
        Some(json!({
            "requestId": "tok-status-1",
            "name": "Readonly Bot",
            "scopes": ["read_status"],
            "expiresOn": expires_on,
        })),
    )
    .await;
    let status_token = status_tok_res.body["value"].as_str().unwrap().to_owned();

    let payload = json!({
        "title": "Automated DNS failover update",
        "description": "Switched primary edge CNAME via incident script.",
        "category": "dns-tls-and-email-auth",
        "changeType": "normal",
        "externalRef": "AUTO-9001",
        "outcome": "successful",
        "actualAt": "2026-12-06T16:00:00Z",
    });

    // Session cookie cannot call /api/v1/changes -> 401 api_token_required.
    let with_session = send(
        &app,
        Method::POST,
        V1_CHANGES,
        Auth::Session(&full_op),
        Some(payload.clone()),
    )
    .await;
    assert_eq!(with_session.status, StatusCode::UNAUTHORIZED);
    assert_eq!(with_session.error(), "api_token_required");

    // Wrong scope token -> 403 scope_not_granted.
    let wrong_scope = send(
        &app,
        Method::POST,
        V1_CHANGES,
        Auth::Token(&status_token, Some("key-wrong")),
        Some(payload.clone()),
    )
    .await;
    assert_eq!(wrong_scope.status, StatusCode::FORBIDDEN);
    assert_eq!(wrong_scope.error(), "scope_not_granted");

    // Missing Idempotency-Key -> 400 idempotency_key_required.
    let no_key = send(
        &app,
        Method::POST,
        V1_CHANGES,
        Auth::Token(&change_token, None),
        Some(payload.clone()),
    )
    .await;
    assert_eq!(no_key.status, StatusCode::BAD_REQUEST);
    assert_eq!(no_key.error(), "idempotency_key_required");

    // A refused change names the field and never repeats what was sent.
    let mut unknown_category = payload.clone();
    unknown_category["category"] = json!("s3cret");
    let refused = send(
        &app,
        Method::POST,
        V1_CHANGES,
        Auth::Token(&change_token, Some("refused-change")),
        Some(unknown_category),
    )
    .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        refused.body,
        json!({"error": "invalid_request", "field": "category", "problem": "invalid"})
    );

    // Valid token + Idempotency-Key creates change with automation_api metadata.
    let created = send(
        &app,
        Method::POST,
        V1_CHANGES,
        Auth::Token(&change_token, Some("auto-key-1")),
        Some(payload.clone()),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let created_id = created.body["change"]["id"].as_str().unwrap().to_owned();
    assert_eq!(created.body["change"]["source"], "automation_api");
    assert_eq!(created.body["change"]["sourceName"], "Terraform Drift Bot");
    assert_eq!(
        created.body["change"]["state"],
        "implemented_without_approval"
    );

    // Replaying exact same key + payload returns 200 OK with same change ID and zero duplicates.
    let replay = send(
        &app,
        Method::POST,
        V1_CHANGES,
        Auth::Token(&change_token, Some("auto-key-1")),
        Some(payload),
    )
    .await;
    assert_eq!(replay.status, StatusCode::OK, "{}", replay.text);
    assert_eq!(replay.body["change"]["id"], created_id);

    // Reusing key with different payload -> 409 idempotency_key_reused.
    let conflict = send(
        &app,
        Method::POST,
        V1_CHANGES,
        Auth::Token(&change_token, Some("auto-key-1")),
        Some(json!({
            "title": "Different automated change",
            "category": "dns-tls-and-email-auth",
            "changeType": "emergency",
        })),
    )
    .await;
    assert_eq!(conflict.status, StatusCode::CONFLICT);
    assert_eq!(conflict.error(), "idempotency_key_reused");

    // Activity records api_token_change_recorded with token name.
    let activity = send(&app, Method::GET, ACTIVITY, Auth::Session(&full_op), None).await;
    assert_eq!(activity.status, StatusCode::OK, "{}", activity.text);
    let token_event = activity.body["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "api_token_change_recorded")
        .expect("api_token_change_recorded event missing");
    assert_eq!(token_event["apiTokenName"], "Terraform Drift Bot");

    let service = send(
        &app,
        Method::POST,
        "/api/api-tokens",
        Auth::Session(&full_op),
        Some(json!({
            "serviceAccount":true,"requestId":"service-changes","name":"Operations",
            "scopes":["record_changes","rotate_token"],"expiresOn":expires_on
        })),
    )
    .await;
    assert_eq!(service.status, StatusCode::OK);
    let credential = service.body["value"].as_str().unwrap();
    let normal = json!({"title":"Update DNS","category":"dns-tls-and-email-auth","changeType":"normal","submit":true});
    let pending = send(
        &app,
        Method::POST,
        V1_CHANGES,
        Auth::Token(credential, Some("normal")),
        Some(normal.clone()),
    )
    .await;
    assert_eq!(pending.status, StatusCode::CREATED, "{}", pending.text);
    let rotation = send(
        &app,
        Method::POST,
        "/api/v1/service-account/tokens",
        Auth::Token(credential, None),
        Some(json!({"expiresOn":expires_on})),
    )
    .await;
    assert_eq!(rotation.status, StatusCode::OK);
    let replacement = rotation.body["value"].as_str().unwrap();
    let retry = send(
        &app,
        Method::POST,
        V1_CHANGES,
        Auth::Token(replacement, Some("normal")),
        Some(normal),
    )
    .await;
    assert_eq!(retry.status, StatusCode::OK, "{}", retry.text);
    assert_eq!(retry.body["change"]["id"], pending.body["change"]["id"]);
    let emergency=send(&app,Method::POST,V1_CHANGES,Auth::Token(replacement,Some("emergency")),
        Some(json!({"title":"Restore DNS","category":"dns-tls-and-email-auth","changeType":"emergency","outcome":"successful"}))).await;
    assert_eq!(emergency.status, StatusCode::CREATED, "{}", emergency.text);
    for (change, action, code) in [
        (&pending, "approve", "self_approval_not_allowed"),
        (&pending, "reject", "self_approval_not_allowed"),
        (&emergency, "approve", "self_approval_not_allowed"),
        (&emergency, "reject", "self_rejection_not_allowed"),
    ] {
        let id = change.body["change"]["id"].as_str().unwrap();
        let mut input = json!({
            "requestId": format!("self-{action}-{id}"),
            "expectedUpdatedAt": change.body["change"]["updatedAt"],
        });
        if action == "reject" {
            input["reason"] = json!("Review required");
        }
        let denied = send(
            &app,
            Method::POST,
            &format!("{CHANGES}/{id}/{action}"),
            Auth::Session(&full_op),
            Some(input),
        )
        .await;
        assert_eq!(denied.status, StatusCode::FORBIDDEN, "{}", denied.text);
        assert_eq!(denied.error(), code);
    }

    let list = send(&app, Method::GET, CHANGES, Auth::Session(&full_op), None).await;
    let rows = list.body["changes"].as_array().unwrap();
    assert!(
        rows.iter()
            .any(|row| row["id"] == pending.body["change"]["id"])
    );
    assert!(
        rows.iter()
            .all(|row| row.get("viewerIsIndependent").is_none()
                && row.get("independentApproverAvailable").is_none())
    );

    let id = emergency.body["change"]["id"].as_str().unwrap();
    let path = format!("{CHANGES}/{id}");
    let detail = send(&app, Method::GET, &path, Auth::Session(&full_op), None).await;
    assert_eq!(detail.body["change"]["viewerIsIndependent"], false);
    assert_eq!(detail.body["change"]["independentApproverAvailable"], false);
    assert!(
        emergency.body["change"]
            .get("viewerIsIndependent")
            .is_none()
    );
    // A different approver blocks the exception, even if the creator already loaded the page.
    sqlx::query(
        "UPDATE workspace_members SET presets=$2 WHERE workspace_id=$1 AND member_id='pure-admin'",
    )
    .bind(&workspace)
    .bind(&UNCHANGED_INTERNAL_MEMBER[..])
    .execute(&pool)
    .await
    .unwrap();
    let other = send(&app, Method::GET, &path, Auth::Session(&pure_admin), None).await;
    assert_eq!(other.body["change"]["viewerIsIndependent"], true);
    assert_eq!(other.body["change"]["independentApproverAvailable"], true);
    let pending_id = pending.body["change"]["id"].as_str().unwrap();
    let review = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{pending_id}"),
        Auth::Session(&full_op),
        None,
    )
    .await;
    assert_eq!(review.body["change"]["viewerIsIndependent"], false);
    assert_eq!(review.body["change"]["independentApproverAvailable"], true);
    let rejected = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{pending_id}/reject"),
        Auth::Session(&pure_admin),
        Some(json!({ "expectedUpdatedAt": updated_at(&app, &pure_admin, pending_id).await, "requestId":"independent-reject","reason":"Needs review"})),
    )
    .await;
    assert_eq!(rejected.status, StatusCode::OK, "{}", rejected.text);
    assert_eq!(rejected.body["change"]["state"], "rejected");
    assert!(rejected.body["change"].get("viewerIsIndependent").is_none());
    assert!(
        rejected.body["change"]
            .get("independentApproverAvailable")
            .is_none()
    );
    let blocked = send(
        &app,
        Method::POST,
        &format!("{path}/close"),
        Auth::Session(&full_op),
        Some(json!({"requestId":"service-blocked-close"})),
    )
    .await;
    assert_eq!(blocked.status, StatusCode::CONFLICT);
    assert_eq!(blocked.error(), "emergency_approval_required");
    sqlx::query(
        "UPDATE workspace_members SET presets=$2 WHERE workspace_id=$1 AND member_id='pure-admin'",
    )
    .bind(&workspace)
    .bind(&[Preset::Administrator][..])
    .execute(&pool)
    .await
    .unwrap();
    let closed = send(
        &app,
        Method::POST,
        &format!("{path}/close"),
        Auth::Session(&full_op),
        Some(json!({"requestId":"service-solo-close"})),
    )
    .await;
    assert_eq!(closed.status, StatusCode::OK, "{}", closed.text);
    assert_eq!(closed.body["change"]["implementedWithoutApproval"], true);

    // Dropping ComplianceManager preset from creator immediately invalidates the record_changes token.
    sqlx::query(
        "UPDATE workspace_members SET presets = $3
         WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&workspace)
    .bind("full-op")
    .bind(&[Preset::Administrator][..])
    .execute(&pool)
    .await
    .unwrap();
    let after_demotion = send(
        &app,
        Method::POST,
        V1_CHANGES,
        Auth::Token(&change_token, Some("auto-key-2")),
        Some(json!({
            "title": "Should be refused",
            "category": "cloud-console-and-iam",
            "changeType": "standard",
        })),
    )
    .await;
    assert_eq!(after_demotion.status, StatusCode::UNAUTHORIZED);
    assert_eq!(after_demotion.error(), "api_token_invalid");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn put_refuses_in_place_edits_once_approved_implemented_closed_or_rejected() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let alice = sign_in_member(
        &pool,
        &app,
        &workspace,
        "alice",
        "Alice Operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let bob = sign_in_member(
        &pool,
        &app,
        &workspace,
        "bob",
        "Bob Approver",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    // 1. Draft edits succeed, clear optional fields when emptied, and record audit context in history.
    let created = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "edit-guard-a",
            "title": "Original IAM policy change",
            "description": "Original scoped description",
            "category": "cloud-console-and-iam",
            "changeType": "normal",
            "plannedAt": "2026-12-05T10:00:00Z",
            "riskImpactNote": "Initial risk note",
            "testingNote": "Initial testing note",
            "rollbackPlan": "Restore IAM JSON snapshot",
            "linkedTicketRef": "OPS-100",
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let id_a = created.body["change"]["id"].as_str().unwrap().to_owned();

    let mut edit = json!({
        "title": "Refined IAM policy change",
        "description": "Original scoped description",
        "category": "cloud-console-and-iam",
        "changeType": "normal",
        "plannedAt": null,
        "riskImpactNote": "",
        "testingNote": "",
        "rollbackPlan": "",
        "linkedTicketRef": null,
    });
    let path_a = format!("{CHANGES}/{id_a}");
    let auth = Auth::Session(&alice);
    let no_version = send(&app, Method::PUT, &path_a, auth, Some(edit.clone())).await;
    assert_eq!(
        (no_version.status, no_version.error()),
        (StatusCode::BAD_REQUEST, "expected_updated_at_required")
    );
    edit["expectedUpdatedAt"] = created.body["change"]["updatedAt"].clone();
    let draft_edit = send(&app, Method::PUT, &path_a, auth, Some(edit.clone())).await;
    assert_eq!(draft_edit.status, StatusCode::OK, "{}", draft_edit.text);
    // A second save on the version both read must not write over the first one.
    edit["title"] = json!("Written over a colleague");
    let stale = send(&app, Method::PUT, &path_a, auth, Some(edit)).await;
    assert_eq!(
        (stale.status, stale.error()),
        (StatusCode::CONFLICT, "revision_changed")
    );

    let detail_after_edit = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{id_a}"),
        Auth::Session(&alice),
        None,
    )
    .await;
    assert_eq!(detail_after_edit.status, StatusCode::OK);
    assert!(detail_after_edit.body["change"]["plannedAt"].is_null());
    assert!(detail_after_edit.body["change"]["linkedTicketRef"].is_null());
    assert_eq!(detail_after_edit.body["change"]["riskImpactNote"], "");
    assert_eq!(detail_after_edit.body["change"]["testingNote"], "");
    assert_eq!(detail_after_edit.body["change"]["rollbackPlan"], "");
    let edit_event = &detail_after_edit.body["history"][0];
    assert_eq!(edit_event["action"], "edited");
    assert!(
        edit_event["note"]
            .as_str()
            .is_some_and(|note| note.to_lowercase().contains("title")),
        "expected edit history note to record changed field context, got: {}",
        edit_event
    );

    // Submit and independently approve -> state = approved. Every member who may approve is asked.
    sign_in_member(
        &pool,
        &app,
        &workspace,
        "olga",
        "Olga Approver",
        Role::Operator,
        &[Preset::Approver],
    )
    .await;
    let sub = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{id_a}/submit"),
        Auth::Session(&alice),
        Some(json!({ "expectedUpdatedAt": updated_at(&app, &alice, &id_a).await, "requestId": "edit-guard-sub-a" })),
    )
    .await;
    assert_eq!(sub.status, StatusCode::OK, "{}", sub.text);
    let asked: Vec<Value> = sqlx::query_scalar(
        "SELECT recipient_scope FROM notification_events
         WHERE workspace_id = $1 AND event_kind = 'approval_requested'",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(asked, [json!({"kind": "members", "ids": ["bob", "olga"]})]);
    let app_res = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{id_a}/approve"),
        Auth::Session(&bob),
        Some(json!({ "expectedUpdatedAt": updated_at(&app, &bob, &id_a).await, "requestId": "edit-guard-app-a" })),
    )
    .await;
    assert_eq!(app_res.status, StatusCode::OK, "{}", app_res.text);
    assert_eq!(app_res.body["change"]["state"], "approved");

    let tamper_payload = json!({
        "title": "Unapproved production IAM escalation",
        "description": "Tampered after approval",
        "category": "cloud-console-and-iam",
        "changeType": "normal",
        "rollbackPlan": "None",
    });

    // Approved: PUT must be refused with 409 invalid_state_transition and preserve approved fields.
    let edit_approved = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/{id_a}"),
        Auth::Session(&alice),
        Some(tamper_payload.clone()),
    )
    .await;
    assert_eq!(
        (edit_approved.status, edit_approved.error()),
        (StatusCode::CONFLICT, "invalid_state_transition"),
        "approved edit: {}",
        edit_approved.text
    );
    let check_a = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{id_a}"),
        Auth::Session(&alice),
        None,
    )
    .await;
    assert_eq!(check_a.body["change"]["title"], "Refined IAM policy change");

    // Implemented: PUT must be refused.
    let impl_a = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{id_a}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "edit-guard-impl-a",
            "actualAt": "2026-12-06T10:00:00Z",
            "outcome": "successful",
        })),
    )
    .await;
    assert_eq!(impl_a.status, StatusCode::OK, "{}", impl_a.text);
    let edit_implemented = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/{id_a}"),
        Auth::Session(&alice),
        Some(tamper_payload.clone()),
    )
    .await;
    assert_eq!(
        (edit_implemented.status, edit_implemented.error()),
        (StatusCode::CONFLICT, "invalid_state_transition"),
        "implemented edit: {}",
        edit_implemented.text
    );

    // Closed: PUT must be refused.
    let close_a = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{id_a}/close"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "edit-guard-close-a" })),
    )
    .await;
    assert_eq!(close_a.status, StatusCode::OK, "{}", close_a.text);
    let edit_closed = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/{id_a}"),
        Auth::Session(&alice),
        Some(tamper_payload.clone()),
    )
    .await;
    assert_eq!(
        (edit_closed.status, edit_closed.error()),
        (StatusCode::CONFLICT, "invalid_state_transition"),
        "closed edit: {}",
        edit_closed.text
    );

    // ImplementedWithoutApproval: PUT must be refused.
    let created_b = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "edit-guard-b",
            "title": "Unapproved firewall edit",
            "category": "cloud-console-and-iam",
            "changeType": "normal",
        })),
    )
    .await;
    let id_b = created_b.body["change"]["id"].as_str().unwrap().to_owned();
    let impl_b = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{id_b}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "edit-guard-impl-b",
            "actualAt": "2026-12-06T11:00:00Z",
            "outcome": "successful",
        })),
    )
    .await;
    assert_eq!(
        impl_b.body["change"]["state"],
        "implemented_without_approval"
    );
    let edit_unapproved = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/{id_b}"),
        Auth::Session(&alice),
        Some(tamper_payload.clone()),
    )
    .await;
    assert_eq!(
        (edit_unapproved.status, edit_unapproved.error()),
        (StatusCode::CONFLICT, "invalid_state_transition"),
        "implemented_without_approval edit: {}",
        edit_unapproved.text
    );

    // Rejected: PUT must be refused.
    let created_c = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "edit-guard-c",
            "title": "Rejected SSO tweak",
            "category": "idp-and-sso-policies",
            "changeType": "normal",
            "submit": true,
        })),
    )
    .await;
    let id_c = created_c.body["change"]["id"].as_str().unwrap().to_owned();
    let rej_c = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{id_c}/reject"),
        Auth::Session(&bob),
        Some(json!({ "expectedUpdatedAt": updated_at(&app, &bob, &id_c).await, "requestId": "edit-guard-rej-c", "reason": "Insufficient rollback plan" })),
    )
    .await;
    assert_eq!(rej_c.status, StatusCode::OK, "{}", rej_c.text);
    let repeated = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{id_c}/reject"),
        Auth::Session(&bob),
        Some(json!({ "requestId": "edit-guard-rej-c", "reason": "Insufficient rollback plan" })),
    )
    .await;
    assert_eq!(repeated.status, StatusCode::OK, "{}", repeated.text);
    let edit_rejected = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/{id_c}"),
        Auth::Session(&alice),
        Some(tamper_payload),
    )
    .await;
    assert_eq!(
        (edit_rejected.status, edit_rejected.error()),
        (StatusCode::CONFLICT, "invalid_state_transition"),
        "rejected edit: {}",
        edit_rejected.text
    );

    // An approved change nobody will carry out ends with a reason, and never as an implementation.
    let end =
        json!({ "requestId": "edit-guard-end-d", "reason": "The provider withdrew the feature" });
    let not_approved = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{id_c}/not-carried-out"),
        Auth::Session(&alice),
        Some(end.clone()),
    )
    .await;
    assert_eq!(not_approved.error(), "invalid_state_transition");
    let created_d = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "edit-guard-d",
            "title": "Preview feature switch",
            "category": "saas-security-configuration",
            "changeType": "standard",
            "submit": true,
        })),
    )
    .await;
    assert_eq!(created_d.body["change"]["state"], "approved");
    let path_d = format!(
        "{CHANGES}/{}",
        created_d.body["change"]["id"].as_str().unwrap()
    );
    let end_path = format!("{path_d}/not-carried-out");
    let without_reason = send(
        &app,
        Method::POST,
        &end_path,
        Auth::Session(&alice),
        Some(json!({ "requestId": "edit-guard-end-d", "reason": " " })),
    )
    .await;
    assert_eq!(without_reason.status, StatusCode::BAD_REQUEST);
    for _ in 0..2 {
        let ended = send(
            &app,
            Method::POST,
            &end_path,
            Auth::Session(&bob),
            Some(end.clone()),
        )
        .await;
        assert_eq!(ended.status, StatusCode::OK, "{}", ended.text);
        let change = &ended.body["change"];
        assert_eq!(change["state"], "not_carried_out");
        assert_eq!(change["closureNote"], "The provider withdrew the feature");
        assert_eq!(change["closedBy"]["id"], "bob");
        assert!(change["closedAt"].is_string() && change["implementedAt"].is_null());
        assert_eq!(
            change["checklist"].as_array().unwrap()[3..],
            [true, false, false]
        );
    }
    let late = send(
        &app,
        Method::POST,
        &format!("{path_d}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "edit-guard-impl-d",
            "actualAt": "2026-12-06T10:00:00Z",
            "outcome": "successful",
        })),
    )
    .await;
    assert_eq!(late.error(), "invalid_state_transition");
    let detail = send(&app, Method::GET, &path_d, Auth::Session(&alice), None).await;
    let actions: Vec<_> = detail.body["history"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["action"] == "not_carried_out")
        .collect();
    assert_eq!(actions.len(), 1, "{}", detail.text);

    // One reason ends several, all or none, and never one of another workspace.
    let elsewhere = access::random_token().unwrap();
    let eve = sign_in_member(
        &pool,
        &app,
        &elsewhere,
        "eve",
        "Eve",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let mut ids = Vec::new();
    for (session, name) in [(&alice, "e"), (&alice, "f"), (&alice, "g"), (&eve, "h")] {
        ids.push(standard_change(&app, session, name).await);
    }
    let several = async |body: Value| {
        send(
            &app,
            Method::POST,
            &format!("{CHANGES}/not-carried-out"),
            Auth::Session(&bob),
            Some(body),
        )
        .await
    };
    let named = |request: &str, ids: &[&String]| json!({ "requestId": request, "reason": "Old plans", "changeIds": ids });
    let foreign = several(named("several-1", &[&ids[0], &ids[3]])).await;
    assert_eq!(foreign.status, StatusCode::NOT_FOUND);
    let ended_before = path_d.rsplit('/').next().unwrap().to_owned();
    let one_ended = several(named("several-2", &[&ids[0], &ended_before])).await;
    assert_eq!(one_ended.error(), "invalid_state_transition");
    let read = async || {
        let url = format!("{CHANGES}?state=approved&q=several");
        let list = send(&app, Method::GET, &url, Auth::Session(&bob), None).await;
        (
            list.body["total"].as_i64().unwrap(),
            list.body["matchingDigest"].as_str().unwrap().to_owned(),
        )
    };
    let (seen_count, seen) = read().await;
    for _ in 0..2 {
        let ended = several(named("several-3", &[&ids[0]])).await;
        assert_eq!(ended.body["count"], 1, "{}", ended.text);
    }
    // One ended and one approved since: as many as the member saw, but not the same ones.
    standard_change(&app, &alice, "i").await;
    let (now_count, now) = read().await;
    assert_eq!(now_count, seen_count);
    let matching = |request: &str, digest: &str| json!({ "requestId": request, "reason": "Old plans", "matching": { "q": "several", "digest": digest } });
    let exchanged = several(matching("several-4", &seen)).await;
    assert_eq!(exchanged.error(), "invalid_state_transition");
    for _ in 0..2 {
        let ended = several(matching("several-5", &now)).await;
        assert_eq!(ended.body["count"], 3, "{}", ended.text);
    }
    let states: Vec<(String, i64)> = sqlx::query_as(
        "SELECT c.state::text, count(h.id) FROM change_records c
         LEFT JOIN change_record_history h
           ON h.workspace_id = c.workspace_id AND h.change_id = c.id AND h.action = 'not_carried_out'
         WHERE c.workspace_id = ANY($1) AND c.title LIKE 'Several %'
         GROUP BY c.id, c.state, c.title ORDER BY c.title",
    )
    .bind([&workspace, &elsewhere])
    .fetch_all(&pool)
    .await
    .unwrap();
    let ended = ("not_carried_out".to_owned(), 1);
    assert_eq!(
        states,
        [
            ended.clone(),
            ended.clone(),
            ended.clone(),
            ("approved".to_owned(), 0),
            ended,
        ]
    );
}

/// Records a standard change, which is approved at once, and returns its ID.
async fn standard_change(app: &Router, session: &str, name: &str) -> String {
    let created = send(
        app,
        Method::POST,
        CHANGES,
        Auth::Session(session),
        Some(json!({
            "requestId": format!("edit-guard-{name}"),
            "title": format!("Several {name}"),
            "category": "saas-security-configuration",
            "changeType": "standard",
            "submit": true,
        })),
    )
    .await;
    created.body["change"]["id"].as_str().unwrap().to_owned()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn linked_evidence_document_visibility_enforced_for_participant_and_reviewer() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in_member(
        &pool,
        &app,
        &workspace,
        "op",
        "Op Owner",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let participant = sign_in_member(
        &pool,
        &app,
        &workspace,
        "part",
        "Pat Requester",
        Role::Participant,
        &[],
    )
    .await;
    let reviewer = sign_in_member(
        &pool,
        &app,
        &workspace,
        "auditor",
        "External Auditor",
        Role::Reviewer,
        &[],
    )
    .await;

    let restricted_doc = seed_evidence_document_with_classification(
        &pool,
        &workspace,
        "op",
        "doc-restricted",
        "Restricted Firewall Export",
        "fw-secret.pdf",
        "restricted",
        'b',
    )
    .await;
    let selected_doc = seed_evidence_document_with_classification(
        &pool,
        &workspace,
        "op",
        "doc-selected",
        "Selected Audit Proof",
        "selected-proof.pdf",
        "confidential",
        'c',
    )
    .await;

    // Participant requests a change; operator implements it with both evidence documents linked.
    let created = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&participant),
        Some(json!({
            "requestId": "vis-part-chg",
            "title": "Update production firewall rules",
            "category": "cloud-console-and-iam",
            "changeType": "normal",
            "submit": true,
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let change_id = created.body["change"]["id"].as_str().unwrap().to_owned();

    let approved = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/approve"),
        Auth::Session(&operator),
        Some(json!({ "expectedUpdatedAt": updated_at(&app, &operator, &change_id).await, "requestId": "vis-app" })),
    )
    .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.text);

    let implemented = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/implement"),
        Auth::Session(&operator),
        Some(json!({
            "requestId": "vis-impl",
            "actualAt": "2026-12-06T12:00:00Z",
            "outcome": "successful",
            "evidenceDocumentIds": [restricted_doc, selected_doc],
        })),
    )
    .await;
    assert_eq!(implemented.status, StatusCode::OK, "{}", implemented.text);

    // Operator sees both linked documents.
    let op_detail = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{change_id}"),
        Auth::Session(&operator),
        None,
    )
    .await;
    assert_eq!(op_detail.status, StatusCode::OK);
    assert_eq!(
        op_detail.body["evidenceDocuments"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(op_detail.body["change"]["evidenceDocumentCount"], 2);
    assert_eq!(op_detail.text.matches("\"digest\"").count(), 2);

    // An approver who cannot open documents reads their names, never their digests.
    let approver = sign_in_member(
        &pool,
        &app,
        &workspace,
        "approver",
        "Ada Approver",
        Role::Operator,
        &[Preset::Approver],
    )
    .await;
    let named = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{change_id}"),
        Auth::Session(&approver),
        None,
    )
    .await;
    assert_eq!(named.status, StatusCode::OK, "{}", named.text);
    assert!(named.text.contains("Restricted Firewall Export"));
    assert!(!named.text.contains("digest"), "{}", named.text);

    // Participant NEVER receives linked evidence document metadata.
    let part_detail = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{change_id}"),
        Auth::Session(&participant),
        None,
    )
    .await;
    assert_eq!(part_detail.status, StatusCode::OK, "{}", part_detail.text);
    assert_eq!(part_detail.body["evidenceDocuments"], json!([]));
    assert_eq!(part_detail.body["change"]["evidenceDocumentCount"], 0);
    assert!(!part_detail.text.contains("Restricted Firewall Export"));
    assert!(!part_detail.text.contains("fw-secret.pdf"));
    assert!(!part_detail.text.contains("Selected Audit Proof"));

    // Sample the change into an open audit engagement for the reviewer, WITHOUT selecting documents yet.
    let eng_id = "eng-doc-vis";
    sqlx::query(
        "INSERT INTO audit_engagements
             (workspace_id, id, title, period_from, period_until, reviewer_member_id,
              created_by_member_id, request_id, request_digest,
              released_at, released_by_member_id)
         VALUES ($1, $2, 'Doc Visibility Audit', DATE '2026-01-01', DATE '2026-12-31', 'auditor',
                 'op', 'eng-doc-vis-req', decode(repeat('22', 32), 'hex'),
                 statement_timestamp(), 'op')",
    )
    .bind(&workspace)
    .bind(eng_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_reviewers
             (workspace_id, engagement_id, member_id, lead, invited_by_member_id)
         VALUES ($1, $2, 'auditor', true, 'op')",
    )
    .bind(&workspace)
    .bind(eng_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_changes (workspace_id, engagement_id, change_id)
         VALUES ($1, $2, $3::bigint)",
    )
    .bind(&workspace)
    .bind(eng_id)
    .bind(&change_id)
    .execute(&pool)
    .await
    .unwrap();

    // Reviewer sees NO document details while neither version is selected into their engagement.
    let rev_before = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{change_id}"),
        Auth::Session(&reviewer),
        None,
    )
    .await;
    assert_eq!(rev_before.status, StatusCode::OK, "{}", rev_before.text);
    assert_eq!(rev_before.body["evidenceDocuments"], json!([]));
    assert_eq!(rev_before.body["change"]["evidenceDocumentCount"], 0);
    assert!(!rev_before.text.contains("Restricted Firewall Export"));
    assert!(!rev_before.text.contains("Selected Audit Proof"));

    // Create a control, pin selected_doc v1, and select that version into the reviewer's engagement.
    let ctrl = send(
        &app,
        Method::POST,
        "/api/controls",
        Auth::Session(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "vis-ctrl-1",
            "title": "Non-code change control",
            "objective": "Verify non-code change evidence.",
            "scope": "Production",
            "ownerMemberId": "op",
            "applicability": "applicable",
            "nextReviewOn": "2027-03-01",
        })),
    )
    .await;
    assert_eq!(ctrl.status, StatusCode::CREATED, "{}", ctrl.text);
    let ctrl_id = ctrl.body["control"]["id"].as_str().unwrap().to_owned();

    let pin = send(
        &app,
        Method::POST,
        &format!("/api/controls/{ctrl_id}/document-pins"),
        Auth::Session(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "vis-pin-1",
            "expectedRevision": 1,
            "documentId": selected_doc,
            "version": 1,
            "evidenceOn": "2026-12-06",
        })),
    )
    .await;
    assert_eq!(pin.status, StatusCode::CREATED, "{}", pin.text);
    let pin_id: i64 = pin.body["pin"]["id"].as_str().unwrap().parse().unwrap();

    sqlx::query(
        "INSERT INTO audit_engagement_document_versions
             (workspace_id, engagement_id, control_id, pin_id, document_id, document_version,
              content_digest, evidence_on)
         SELECT workspace_id, $2, control_id, id, document_id, document_version, content_digest, evidence_on
         FROM control_document_pins
         WHERE workspace_id = $1 AND id = $3",
    )
    .bind(&workspace)
    .bind(eng_id)
    .bind(pin_id)
    .execute(&pool)
    .await
    .unwrap();

    // Reviewer now sees ONLY selected_doc, and still NEVER sees restricted_doc.
    let rev_after = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{change_id}"),
        Auth::Session(&reviewer),
        None,
    )
    .await;
    assert_eq!(rev_after.status, StatusCode::OK, "{}", rev_after.text);
    let rev_docs = rev_after.body["evidenceDocuments"].as_array().unwrap();
    assert_eq!(rev_docs.len(), 1, "{}", rev_after.text);
    assert_eq!(rev_docs[0]["documentId"], selected_doc);
    assert_eq!(rev_docs[0]["title"], "Selected Audit Proof");
    assert_eq!(rev_after.body["change"]["evidenceDocumentCount"], 1);
    assert!(!rev_after.text.contains("Restricted Firewall Export"));
    assert!(!rev_after.text.contains("fw-secret.pdf"));

    // Withdrawing the selection removes visibility again.
    sqlx::query(
        "UPDATE audit_engagement_document_versions
         SET withdrawn_at = statement_timestamp(), withdrawn_by_member_id = 'op'
         WHERE workspace_id = $1 AND engagement_id = $2 AND pin_id = $3",
    )
    .bind(&workspace)
    .bind(eng_id)
    .bind(pin_id)
    .execute(&pool)
    .await
    .unwrap();
    let rev_withdrawn = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{change_id}"),
        Auth::Session(&reviewer),
        None,
    )
    .await;
    assert_eq!(rev_withdrawn.status, StatusCode::OK);
    assert_eq!(rev_withdrawn.body["evidenceDocuments"], json!([]));
    assert_eq!(rev_withdrawn.body["change"]["evidenceDocumentCount"], 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn put_refuses_edits_while_awaiting_approval_for_requester_and_other_operator() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let alice = sign_in_member(
        &pool,
        &app,
        &workspace,
        "alice",
        "Alice Requester",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let bob = sign_in_member(
        &pool,
        &app,
        &workspace,
        "bob",
        "Bob Approver",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let sam = sign_in_member(
        &pool,
        &app,
        &workspace,
        "sam",
        "Sam Participant",
        Role::Participant,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    // 1. Operator creates and submits a Normal change -> awaiting_approval.
    let created = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "awaiting-edit-op-create",
            "title": "Rotate IdP SAML signing certificate",
            "description": "Replace expiring SAML certificate for SSO.",
            "category": "idp-and-sso-policies",
            "changeType": "normal",
            "rollbackPlan": "Re-activate prior signing certificate in IdP console.",
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let change_id = created.body["change"]["id"].as_str().unwrap().to_owned();

    let submitted = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/submit"),
        Auth::Session(&alice),
        Some(json!({ "expectedUpdatedAt": created.body["change"]["updatedAt"], "requestId": "awaiting-edit-op-submit" })),
    )
    .await;
    assert_eq!(submitted.status, StatusCode::OK, "{}", submitted.text);
    assert_eq!(submitted.body["change"]["state"], "awaiting_approval");

    let rewrite_payload = json!({
        "title": "Tampered IAM admin escalation",
        "description": "Unreviewed rewrite during approval review.",
        "category": "cloud-console-and-iam",
        "changeType": "standard",
        "rollbackPlan": "None",
    });

    // Requester operator receives 409 invalid_state_transition.
    let edit_by_requester = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/{change_id}"),
        Auth::Session(&alice),
        Some(rewrite_payload.clone()),
    )
    .await;
    assert_eq!(
        (edit_by_requester.status, edit_by_requester.error()),
        (StatusCode::CONFLICT, "invalid_state_transition"),
        "requester edit while awaiting_approval: {}",
        edit_by_requester.text
    );

    // Another operator also receives 409 invalid_state_transition.
    let edit_by_other = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/{change_id}"),
        Auth::Session(&bob),
        Some(rewrite_payload.clone()),
    )
    .await;
    assert_eq!(
        (edit_by_other.status, edit_by_other.error()),
        (StatusCode::CONFLICT, "invalid_state_transition"),
        "other operator edit while awaiting_approval: {}",
        edit_by_other.text
    );

    // Read back: row is completely unchanged and no edited history event was appended.
    let read_back = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{change_id}"),
        Auth::Session(&bob),
        None,
    )
    .await;
    assert_eq!(read_back.status, StatusCode::OK, "{}", read_back.text);
    assert_eq!(
        read_back.body["change"]["title"],
        "Rotate IdP SAML signing certificate"
    );
    assert_eq!(
        read_back.body["change"]["description"],
        "Replace expiring SAML certificate for SSO."
    );
    assert_eq!(read_back.body["change"]["category"], "idp-and-sso-policies");
    assert_eq!(read_back.body["change"]["changeType"], "normal");
    assert_eq!(read_back.body["change"]["state"], "awaiting_approval");
    assert_eq!(
        read_back.body["change"]["rollbackPlan"],
        "Re-activate prior signing certificate in IdP console."
    );
    assert!(
        read_back.body["history"]
            .as_array()
            .unwrap()
            .iter()
            .all(|ev| ev["action"] != "edited"),
        "refused PUT must not record an edited history event: {}",
        read_back.body["history"]
    );

    // A decision that does not say which version was read, or names an older one, is refused.
    for action in ["approve", "reject"] {
        for (expected, status, code) in [
            (
                Value::Null,
                StatusCode::BAD_REQUEST,
                "expected_updated_at_required",
            ),
            (
                json!("2026-12-01T00:00:00Z"),
                StatusCode::CONFLICT,
                "revision_changed",
            ),
        ] {
            let mut input = json!({ "requestId": format!("stale-{action}-{code}"), "expectedUpdatedAt": expected });
            if action == "reject" {
                input["reason"] = json!("Read an older version");
            }
            let refused = send(
                &app,
                Method::POST,
                &format!("{CHANGES}/{change_id}/{action}"),
                Auth::Session(&bob),
                Some(input),
            )
            .await;
            assert_eq!(refused.status, status, "{}", refused.text);
            assert_eq!(refused.error(), code);
        }
    }

    // Independent approval still succeeds on the unchanged record.
    let approved = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/approve"),
        Auth::Session(&bob),
        Some(json!({
            "expectedUpdatedAt": updated_at(&app, &bob, &change_id).await,
            "requestId": "awaiting-edit-op-approve",
            "note": "Verified certificate rollover plan.",
        })),
    )
    .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.text);
    assert_eq!(approved.body["change"]["state"], "approved");
    assert_eq!(
        approved.body["change"]["title"],
        "Rotate IdP SAML signing certificate"
    );
    // A repeat of the recorded decision gets its saved answer, also from a client that names no version.
    let repeated = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/approve"),
        Auth::Session(&bob),
        Some(json!({
            "requestId": "awaiting-edit-op-approve",
            "note": "Verified certificate rollover plan.",
        })),
    )
    .await;
    assert_eq!(repeated.status, StatusCode::OK, "{}", repeated.text);
    assert_eq!(approved.body["change"]["changeType"], "normal");

    // 2. Participant requester and operator are likewise refused on a submitted Participant change.
    let part_created = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&sam),
        Some(json!({
            "requestId": "awaiting-edit-part-create",
            "title": "Update marketing DNS TXT record",
            "description": "Add SPF include entry.",
            "category": "dns-tls-and-email-auth",
            "changeType": "normal",
            "submit": true,
        })),
    )
    .await;
    assert_eq!(
        part_created.status,
        StatusCode::CREATED,
        "{}",
        part_created.text
    );
    let part_id = part_created.body["change"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let part_edit = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/{part_id}"),
        Auth::Session(&sam),
        Some(rewrite_payload.clone()),
    )
    .await;
    assert_eq!(
        (part_edit.status, part_edit.error()),
        (StatusCode::CONFLICT, "invalid_state_transition"),
        "participant edit while awaiting_approval: {}",
        part_edit.text
    );

    let op_edit_part = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/{part_id}"),
        Auth::Session(&bob),
        Some(rewrite_payload),
    )
    .await;
    assert_eq!(
        (op_edit_part.status, op_edit_part.error()),
        (StatusCode::CONFLICT, "invalid_state_transition"),
        "operator edit of participant change while awaiting_approval: {}",
        op_edit_part.text
    );

    let part_approved = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{part_id}/approve"),
        Auth::Session(&bob),
        Some(json!({ "expectedUpdatedAt": updated_at(&app, &bob, &part_id).await, "requestId": "awaiting-edit-part-approve" })),
    )
    .await;
    assert_eq!(
        part_approved.status,
        StatusCode::OK,
        "{}",
        part_approved.text
    );
    assert_eq!(part_approved.body["change"]["state"], "approved");
    assert_eq!(
        part_approved.body["change"]["title"],
        "Update marketing DNS TXT record"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn return_to_draft_enforces_roles_state_history_and_replay() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();

    let operator = sign_in_member(
        &pool,
        &app,
        &workspace,
        "priya",
        "Priya Operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let approver = sign_in_member(
        &pool,
        &app,
        &workspace,
        "alex",
        "Alex Approver",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let admin_only = sign_in_member(
        &pool,
        &app,
        &workspace,
        "ada",
        "Ada Admin",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let author = sign_in_member(
        &pool,
        &app,
        &workspace,
        "sam",
        "Sam Participant",
        Role::Participant,
        &[],
    )
    .await;
    let other_participant = sign_in_member(
        &pool,
        &app,
        &workspace,
        "mira",
        "Mira Participant",
        Role::Participant,
        &[],
    )
    .await;
    let reviewer = sign_in_member(
        &pool,
        &app,
        &workspace,
        "daniel",
        "Daniel Reviewer",
        Role::Reviewer,
        &[],
    )
    .await;
    let tester = sign_in_member(
        &pool,
        &app,
        &workspace,
        "lena",
        "Lena Tester",
        Role::Tester,
        &[],
    )
    .await;
    let outsider = sign_in_member(
        &pool,
        &app,
        &other_workspace,
        "carol",
        "Carol Outsider",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    // 1. Participant author creates and submits a normal change -> awaiting_approval.
    let created = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&author),
        Some(json!({
            "requestId": "rtd-create-1",
            "title": "Tighten egress firewall",
            "description": "Limit outbound traffic to approved payment CIDRs.",
            "category": "cloud-console-and-iam",
            "changeType": "normal",
            "submit": true,
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let change_id = created.body["change"]["id"].as_str().unwrap().to_owned();
    assert_eq!(created.body["change"]["state"], "awaiting_approval");

    // 2. Disallowed roles receive 403 role_not_allowed.
    for (label, cookie) in [
        ("admin-only", &admin_only),
        ("reviewer", &reviewer),
        ("tester", &tester),
    ] {
        let denied = send(
            &app,
            Method::POST,
            &format!("{CHANGES}/{change_id}/return-to-draft"),
            Auth::Session(cookie),
            Some(json!({ "requestId": format!("rtd-denied-{label}") })),
        )
        .await;
        assert_eq!(
            (denied.status, denied.error()),
            (StatusCode::FORBIDDEN, "role_not_allowed"),
            "{label}: {}",
            denied.text
        );
    }

    // 3. Another participant and a cross-workspace operator receive byte-identical 404.
    let missing_resp = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/999999999/return-to-draft"),
        Auth::Session(&outsider),
        Some(json!({ "requestId": "rtd-missing" })),
    )
    .await;
    assert_eq!(missing_resp.status, StatusCode::NOT_FOUND);

    let cross_ws = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/return-to-draft"),
        Auth::Session(&outsider),
        Some(json!({ "requestId": "rtd-cross-ws" })),
    )
    .await;
    assert_eq!(cross_ws.status, StatusCode::NOT_FOUND);
    assert_eq!(cross_ws.text, missing_resp.text);

    let other_part = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/return-to-draft"),
        Auth::Session(&other_participant),
        Some(json!({ "requestId": "rtd-other-part" })),
    )
    .await;
    assert_eq!(other_part.status, StatusCode::NOT_FOUND);
    assert_eq!(other_part.text, missing_resp.text);

    // 4. Author returns the change to draft with a note; history preserves submission + return.
    let returned = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/return-to-draft"),
        Auth::Session(&author),
        Some(json!({
            "requestId": "rtd-author-1",
            "note": "Adding staging rollback verification details.",
        })),
    )
    .await;
    assert_eq!(returned.status, StatusCode::OK, "{}", returned.text);
    assert_eq!(returned.body["change"]["state"], "draft");
    assert!(returned.body["change"]["submittedAt"].is_null());
    assert!(returned.body["change"]["submittedBy"].is_null());

    // Exact replay returns 200; reused requestId with different note returns 409 request_id_reused.
    let replayed = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/return-to-draft"),
        Auth::Session(&author),
        Some(json!({
            "requestId": "rtd-author-1",
            "note": "Adding staging rollback verification details.",
        })),
    )
    .await;
    assert_eq!(replayed.status, StatusCode::OK, "{}", replayed.text);
    assert_eq!(replayed.body["change"]["state"], "draft");

    let reused = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/return-to-draft"),
        Auth::Session(&author),
        Some(json!({
            "requestId": "rtd-author-1",
            "note": "Different note",
        })),
    )
    .await;
    assert_eq!(
        (reused.status, reused.error()),
        (StatusCode::CONFLICT, "request_id_reused"),
        "{}",
        reused.text
    );

    // Returning again while already in draft is refused with 409 invalid_state_transition.
    let from_draft = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/return-to-draft"),
        Auth::Session(&author),
        Some(json!({ "requestId": "rtd-from-draft" })),
    )
    .await;
    assert_eq!(
        (from_draft.status, from_draft.error()),
        (StatusCode::CONFLICT, "invalid_state_transition"),
        "{}",
        from_draft.text
    );

    // History keeps created -> submitted -> returned_to_draft (newest first) and Activity logs it.
    let detail = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{change_id}"),
        Auth::Session(&operator),
        None,
    )
    .await;
    assert_eq!(detail.status, StatusCode::OK, "{}", detail.text);
    let history = detail.body["history"].as_array().unwrap();
    let actions: Vec<&str> = history
        .iter()
        .map(|entry| entry["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions, vec!["returned_to_draft", "submitted", "created"]);
    assert_eq!(history[0]["fromState"], "awaiting_approval");
    assert_eq!(history[0]["toState"], "draft");
    assert_eq!(
        history[0]["note"],
        "Adding staging rollback verification details."
    );

    let activity = send(&app, Method::GET, ACTIVITY, Auth::Session(&operator), None).await;
    assert_eq!(activity.status, StatusCode::OK, "{}", activity.text);
    let activity_kinds: Vec<&str> = activity.body["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["kind"].as_str().unwrap())
        .collect();
    assert!(
        activity_kinds.contains(&"change_record_returned_to_draft"),
        "expected change_record_returned_to_draft in {activity_kinds:?}"
    );

    // 5. Draft is editable again, can be re-submitted, and an operator can return it to draft too.
    let edited = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/{change_id}"),
        Auth::Session(&author),
        Some(json!({
            "expectedUpdatedAt": updated_at(&app, &author, &change_id).await,
            "title": "Tighten egress firewall (updated)",
            "description": "Limit outbound traffic to approved payment CIDRs with verified rollback.",
            "category": "cloud-console-and-iam",
            "changeType": "normal",
            "rollbackPlan": "Restore previous security group rule set.",
            "checklist": [true, true, true, false, false, false],
        })),
    )
    .await;
    assert_eq!(edited.status, StatusCode::OK, "{}", edited.text);

    // Submitting the text as it was before the edit is refused, and so is a submission that names no version.
    for (read, expected, code) in [
        (
            Value::Null,
            StatusCode::BAD_REQUEST,
            "expected_updated_at_required",
        ),
        (
            detail.body["change"]["updatedAt"].clone(),
            StatusCode::CONFLICT,
            "revision_changed",
        ),
    ] {
        let refused = send(
            &app,
            Method::POST,
            &format!("{CHANGES}/{change_id}/submit"),
            Auth::Session(&author),
            Some(json!({ "expectedUpdatedAt": read, "requestId": "rtd-resubmit-unread" })),
        )
        .await;
        assert_eq!(
            (refused.status, &refused.body["error"]),
            (expected, &json!(code))
        );
    }
    let resubmitted = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/submit"),
        Auth::Session(&author),
        Some(json!({ "expectedUpdatedAt": edited.body["change"]["updatedAt"], "requestId": "rtd-resubmit-1" })),
    )
    .await;
    assert_eq!(resubmitted.status, StatusCode::OK, "{}", resubmitted.text);
    assert_eq!(resubmitted.body["change"]["state"], "awaiting_approval");

    let operator_return = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/return-to-draft"),
        Auth::Session(&operator),
        Some(json!({ "requestId": "rtd-operator-1", "note": "Need target system selected." })),
    )
    .await;
    assert_eq!(
        operator_return.status,
        StatusCode::OK,
        "{}",
        operator_return.text
    );
    assert_eq!(operator_return.body["change"]["state"], "draft");

    // 6. Re-submit and move through approved -> implemented -> closed: return-to-draft is refused in every post-approval state.
    let resubmit2 = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/submit"),
        Auth::Session(&operator),
        Some(json!({ "expectedUpdatedAt": operator_return.body["change"]["updatedAt"], "requestId": "rtd-resubmit-2" })),
    )
    .await;
    assert_eq!(resubmit2.status, StatusCode::OK, "{}", resubmit2.text);

    let approved = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/approve"),
        Auth::Session(&approver),
        Some(json!({ "expectedUpdatedAt": updated_at(&app, &approver, &change_id).await, "requestId": "rtd-approve-1" })),
    )
    .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.text);

    let from_approved = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/return-to-draft"),
        Auth::Session(&operator),
        Some(json!({ "requestId": "rtd-from-approved" })),
    )
    .await;
    assert_eq!(
        (from_approved.status, from_approved.error()),
        (StatusCode::CONFLICT, "invalid_state_transition")
    );

    let implemented = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/implement"),
        Auth::Session(&operator),
        Some(json!({
            "requestId": "rtd-impl-1",
            "actualAt": "2026-12-10T10:00:00Z",
            "outcome": "successful",
        })),
    )
    .await;
    assert_eq!(implemented.status, StatusCode::OK, "{}", implemented.text);

    let from_implemented = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/return-to-draft"),
        Auth::Session(&operator),
        Some(json!({ "requestId": "rtd-from-implemented" })),
    )
    .await;
    assert_eq!(
        (from_implemented.status, from_implemented.error()),
        (StatusCode::CONFLICT, "invalid_state_transition")
    );

    let closed = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/close"),
        Auth::Session(&operator),
        Some(json!({ "requestId": "rtd-close-1" })),
    )
    .await;
    assert_eq!(closed.status, StatusCode::OK, "{}", closed.text);

    let from_closed = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/return-to-draft"),
        Auth::Session(&operator),
        Some(json!({ "requestId": "rtd-from-closed" })),
    )
    .await;
    assert_eq!(
        (from_closed.status, from_closed.error()),
        (StatusCode::CONFLICT, "invalid_state_transition")
    );

    // 7. Rejected change cannot be returned to draft either.
    let rejected_seed = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&operator),
        Some(json!({
            "requestId": "rtd-create-rej",
            "title": "Rejected test change",
            "description": "Will be rejected.",
            "category": "dns-tls-and-email-auth",
            "changeType": "normal",
            "submit": true,
        })),
    )
    .await;
    assert_eq!(rejected_seed.status, StatusCode::CREATED);
    let rej_id = rejected_seed.body["change"]["id"].as_str().unwrap();
    let rejected = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{rej_id}/reject"),
        Auth::Session(&approver),
        Some(json!({ "expectedUpdatedAt": updated_at(&app, &approver, rej_id).await, "requestId": "rtd-rej-1", "reason": "Incomplete rollback plan." })),
    )
    .await;
    assert_eq!(rejected.status, StatusCode::OK);
    let from_rejected = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{rej_id}/return-to-draft"),
        Auth::Session(&operator),
        Some(json!({ "requestId": "rtd-from-rejected" })),
    )
    .await;
    assert_eq!(
        (from_rejected.status, from_rejected.error()),
        (StatusCode::CONFLICT, "invalid_state_transition")
    );
}
