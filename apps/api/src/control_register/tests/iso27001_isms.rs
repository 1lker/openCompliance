use axum::http::Method;
use chrono::{Days, NaiveDate};

use super::*;
use crate::{capabilities::Preset, control_register::starter_controls::library};

const ISO_SOA: &str = "/api/iso-27001/soa-versions";
const ISO_READINESS: &str = "/api/iso-27001/readiness";
const ISO_OBJECTIVES: &str = "/api/iso-27001/objectives";
const ISO_PACK: &str = "/api/framework-packs/shipped/iso-iec-27001/2022";
const RISKS: &str = "/api/program/risks";
const RISK_METHOD: &str = "/api/program/risks/method";
const RISK_SNAPSHOTS: &str = "/api/program/risks/snapshots";
const POLICIES: &str = "/api/program/policies";
const STATEMENTS: &str = "/api/program/applicability-statements";

async fn db_pool() -> PgPool {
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

fn test_app(pool: &PgPool) -> Router {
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

async fn sign_in_presets(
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

async fn request_raw(
    app: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut req = Request::builder().method(method.clone()).uri(path);
    if method != Method::GET {
        req = req.header(header::ORIGIN, ORIGIN);
    }
    if body.is_some() {
        req = req.header(header::CONTENT_TYPE, "application/json");
    }
    if let Some(cookie) = cookie {
        req = req.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(
            req.body(body.map_or_else(Body::empty, |v| Body::from(v.to_string())))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, headers, bytes)
}

async fn req_json(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, _, bytes) = request_raw(app, method, path, Some(cookie), body).await;
    let parsed = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, parsed)
}

async fn db_today(pool: &PgPool) -> NaiveDate {
    sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn activate_iso_pack(app: &Router, cookie: &str, workspace: &str, member: &str) {
    let (status, body) = req_json(
        app,
        Method::POST,
        &format!("{ISO_PACK}/activation"),
        cookie,
        Some(json!({
            "workspaceId": workspace,
            "memberId": member,
            "requestId": "activate-iso-27001",
            "active": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn adopt_all_iso_starters(app: &Router, cookie: &str, workspace: &str, member: &str) {
    let shipped = library::shipped().unwrap();
    let entry_ids: Vec<&str> = shipped
        .entries
        .iter()
        .filter(|entry| !entry.codes("iso-iec-27001", "2022").is_empty())
        .map(|entry| entry.id.as_str())
        .collect();
    assert_eq!(entry_ids.len(), 65);
    let (status, body) = req_json(
        app,
        Method::POST,
        "/api/starter-controls/adoptions",
        cookie,
        Some(json!({
            "workspaceId": workspace,
            "memberId": member,
            "requestId": "adopt-iso-starters",
            "libraryVersion": shipped.version,
            "packs": [{ "framework": "iso-iec-27001", "edition": "2022" }],
            "entryIds": entry_ids,
            "ownerMemberId": member
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn iso27001_soa_lifecycle_and_version_immutability() {
    let pool = db_pool().await;
    let app = test_app(&pool);
    let workspace = access::random_token().unwrap();
    let editor = sign_in(&pool, &app, &workspace, "editor", Role::Operator).await;
    let approver = sign_in(&pool, &app, &workspace, "approver", Role::Operator).await;

    // Before adopting ISO starter controls, seed-from-adopted refuses with 409.
    let (status, before_adopt) = req_json(
        &app,
        Method::POST,
        &format!("{ISO_SOA}/seed-from-adopted"),
        &editor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "editor",
            "requestId": "seed-too-early"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{before_adopt}");
    assert_eq!(before_adopt["error"], "iso27001_no_adopted_controls");

    let (status, overview) = req_json(&app, Method::GET, ISO_READINESS, &editor, None).await;
    assert_eq!(status, StatusCode::OK, "{overview}");
    assert_eq!(overview["packActivated"], false);
    assert_eq!(overview["soaSummary"]["canSeedFromAdopted"], false);
    assert_eq!(overview["soaSummary"]["adoptedIsoControlCount"], 0);

    // Activate pack and adopt all 65 ISO starter controls.
    activate_iso_pack(&app, &editor, &workspace, "editor").await;
    adopt_all_iso_starters(&app, &editor, &workspace, "editor").await;

    // Seed first SoA draft from adopted controls.
    let seed_body = json!({
        "workspaceId": workspace,
        "memberId": "editor",
        "requestId": "seed-v1",
        "title": "FY2026 ISO 27001 SoA"
    });
    let (status, seeded) = req_json(
        &app,
        Method::POST,
        &format!("{ISO_SOA}/seed-from-adopted"),
        &editor,
        Some(seed_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{seeded}");
    let v1_id = seeded["version"]["id"].as_str().unwrap().to_owned();
    assert_eq!(seeded["version"]["versionNumber"], 1);
    assert_eq!(seeded["version"]["status"], "draft");
    assert_eq!(seeded["version"]["seededFromAdopted"], true);
    let entries = seeded["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 93);

    // Comment 3 invariant: all 93 entries start applicable = true; exactly 11 rows carry
    // suggestedExclusion from the 3 ISO-mapped default-exclusion controls, with justification = null.
    assert!(entries.iter().all(|e| e["applicable"] == true));
    let mut suggested_codes: Vec<&str> = entries
        .iter()
        .filter(|e| !e["suggestedExclusion"].is_null())
        .map(|e| e["annexACode"].as_str().unwrap())
        .collect();
    suggested_codes.sort_unstable();
    assert_eq!(
        suggested_codes,
        vec![
            "A.7.1", "A.7.11", "A.7.12", "A.7.13", "A.7.2", "A.7.3", "A.7.4", "A.7.5", "A.7.6",
            "A.7.8", "A.8.30"
        ]
    );
    for code in &suggested_codes {
        let row = entries.iter().find(|e| e["annexACode"] == *code).unwrap();
        assert_eq!(row["applicable"], true);
        assert!(row["justification"].is_null());
        assert!(row["suggestedExclusion"]["rationale"].is_string());
        assert!(row["suggestedExclusion"]["flipTrigger"].is_string());
    }
    // Live draft linked controls include live evidenceDefined & readinessState.
    let a51 = entries.iter().find(|e| e["annexACode"] == "A.5.1").unwrap();
    assert!(a51["linkedControls"][0]["evidenceDefined"].is_boolean());
    assert!(a51["linkedControls"][0]["readinessState"].is_string());

    // Idempotent retry returns 200; divergent requestId returns 409 request_id_reused.
    let (status, replay) = req_json(
        &app,
        Method::POST,
        &format!("{ISO_SOA}/seed-from-adopted"),
        &editor,
        Some(seed_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["version"]["id"], v1_id);

    let (status, dup_draft) = req_json(
        &app,
        Method::POST,
        ISO_SOA,
        &editor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "editor",
            "requestId": "second-draft-while-open"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{dup_draft}");
    assert_eq!(dup_draft["error"], "iso27001_soa_draft_already_exists");

    // Exporting a draft fails with 409 iso27001_soa_not_approved.
    let (status, draft_export) = req_json(
        &app,
        Method::POST,
        &format!("{ISO_SOA}/{v1_id}/export"),
        &editor,
        Some(json!({ "workspaceId": workspace, "memberId": "editor" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{draft_export}");
    assert_eq!(draft_export["error"], "iso27001_soa_not_approved");

    // Mark A.7.1 excluded with blank whitespace justification -> trims to null, approval refused.
    let (status, updated) = req_json(
        &app,
        Method::PUT,
        &format!("{ISO_SOA}/{v1_id}"),
        &editor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "editor",
            "expectedRevision": 1,
            "entries": [{
                "annexACode": "A.7.1",
                "applicable": false,
                "justification": "   ",
                "implementationStatus": null
            }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["version"]["revision"], 2);
    assert_eq!(updated["version"]["missingJustificationCount"], 1);
    let a71 = updated["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["annexACode"] == "A.7.1")
        .unwrap();
    assert_eq!(a71["applicable"], false);
    assert!(a71["justification"].is_null());
    assert!(a71["suggestedExclusion"].is_null());

    // Approval fails with 400 iso27001_soa_justification_required naming A.7.1.
    let (status, missing_just) = req_json(
        &app,
        Method::POST,
        &format!("{ISO_SOA}/{v1_id}/approve"),
        &approver,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "approver",
            "requestId": "approve-missing-just",
            "expectedRevision": 2
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{missing_just}");
    assert_eq!(missing_just["error"], "iso27001_soa_justification_required");
    assert_eq!(missing_just["annexACodes"], json!(["A.7.1"]));

    // Provide justification for A.7.1 and mark A.5.1 implemented.
    let (status, updated) = req_json(
        &app,
        Method::PUT,
        &format!("{ISO_SOA}/{v1_id}"),
        &editor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "editor",
            "expectedRevision": 2,
            "entries": [
                {
                    "annexACode": "A.7.1",
                    "applicable": false,
                    "justification": "Remote-first organisation with no owned physical facilities.",
                    "implementationStatus": null
                },
                {
                    "annexACode": "A.5.1",
                    "applicable": true,
                    "justification": "Core ISMS policies govern all cloud services.",
                    "implementationStatus": "implemented"
                }
            ]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["version"]["revision"], 3);
    assert_eq!(updated["version"]["missingJustificationCount"], 0);

    // Self-approval without singleOperator: true -> 403 independent_approver_required.
    let (status, self_refused) = req_json(
        &app,
        Method::POST,
        &format!("{ISO_SOA}/{v1_id}/approve"),
        &editor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "editor",
            "requestId": "self-approve-refused",
            "expectedRevision": 3
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{self_refused}");
    assert_eq!(self_refused["error"], "independent_approver_required");

    // Independent approver passing singleOperator: true -> 400 invalid_request.
    let (status, wrong_single) = req_json(
        &app,
        Method::POST,
        &format!("{ISO_SOA}/{v1_id}/approve"),
        &approver,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "approver",
            "requestId": "wrong-single-flag",
            "expectedRevision": 3,
            "singleOperator": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{wrong_single}");

    // Independent approver approves v1.
    let approve_v1_body = json!({
        "workspaceId": workspace,
        "memberId": "approver",
        "requestId": "approve-v1",
        "expectedRevision": 3,
        "approvalNote": "Approved for Stage 1 readiness."
    });
    let (status, approved_v1) = req_json(
        &app,
        Method::POST,
        &format!("{ISO_SOA}/{v1_id}/approve"),
        &approver,
        Some(approve_v1_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved_v1}");
    assert_eq!(approved_v1["version"]["status"], "approved");
    assert_eq!(approved_v1["version"]["versionNumber"], 1);
    assert_eq!(approved_v1["version"]["approvedByMemberId"], "approver");
    assert!(approved_v1["version"]["approvedAt"].is_string());
    let v1_digest = approved_v1["version"]["contentDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(v1_digest.len(), 64);
    // Live draft fields MUST be omitted on approved versions!
    let approved_a51 = approved_v1["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["annexACode"] == "A.5.1")
        .unwrap();
    assert!(
        approved_a51["linkedControls"][0]
            .get("evidenceDefined")
            .is_none()
    );
    assert!(
        approved_a51["linkedControls"][0]
            .get("readinessState")
            .is_none()
    );

    // Idempotent retry on approve returns 200 with identical digest.
    let (status, approve_retry) = req_json(
        &app,
        Method::POST,
        &format!("{ISO_SOA}/{v1_id}/approve"),
        &approver,
        Some(approve_v1_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approve_retry}");
    assert_eq!(approve_retry["version"]["contentDigest"], v1_digest);

    // Export approved v1 and verify X-Content-Digest header matches.
    let (status, headers, export_bytes) = request_raw(
        &app,
        Method::POST,
        &format!("{ISO_SOA}/{v1_id}/export"),
        Some(&editor),
        Some(json!({ "workspaceId": workspace, "memberId": "editor" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-content-digest"], v1_digest.as_str());
    let exported_json: Value = serde_json::from_slice(&export_bytes).unwrap();
    assert_eq!(exported_json["formatVersion"], 1);
    assert_eq!(exported_json["entries"].as_array().unwrap().len(), 93);

    // Attempting to edit approved v1 returns 409 iso27001_soa_not_draft.
    let (status, edit_approved) = req_json(
        &app,
        Method::PUT,
        &format!("{ISO_SOA}/{v1_id}"),
        &editor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "editor",
            "expectedRevision": 4,
            "entries": []
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{edit_approved}");
    assert_eq!(edit_approved["error"], "iso27001_soa_not_draft");

    // Snapshot v1 detail bytes before creating and approving v2.
    let (status, _, v1_bytes_before) = request_raw(
        &app,
        Method::GET,
        &format!("{ISO_SOA}/{v1_id}"),
        Some(&editor),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Create v2 draft copied from v1, exclude A.8.30 with justification, approve with singleOperator.
    let (status, v2_draft) = req_json(
        &app,
        Method::POST,
        ISO_SOA,
        &editor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "editor",
            "requestId": "create-v2",
            "title": "FY2026 ISO 27001 SoA v2",
            "copyFromVersionId": v1_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{v2_draft}");
    let v2_id = v2_draft["version"]["id"].as_str().unwrap().to_owned();
    assert_eq!(v2_draft["version"]["versionNumber"], 2);

    let (status, _) = req_json(
        &app,
        Method::PUT,
        &format!("{ISO_SOA}/{v2_id}"),
        &editor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "editor",
            "expectedRevision": 1,
            "entries": [{
                "annexACode": "A.8.30",
                "applicable": false,
                "justification": "All software engineering is performed in-house.",
                "implementationStatus": null
            }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, approved_v2) = req_json(
        &app,
        Method::POST,
        &format!("{ISO_SOA}/{v2_id}/approve"),
        &editor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "editor",
            "requestId": "approve-v2",
            "expectedRevision": 2,
            "singleOperator": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved_v2}");
    assert_eq!(approved_v2["version"]["singleOperator"], true);
    assert_ne!(approved_v2["version"]["contentDigest"], v1_digest);

    // Earlier approved v1 remains readable and byte-identical!
    let (status, _, v1_bytes_after) = request_raw(
        &app,
        Method::GET,
        &format!("{ISO_SOA}/{v1_id}"),
        Some(&editor),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v1_bytes_before, v1_bytes_after);

    let (status, listed) = req_json(&app, Method::GET, ISO_SOA, &editor, None).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let versions = listed["versions"].as_array().unwrap();
    assert_eq!(versions.len(), 2);
    assert_eq!(versions[0]["versionNumber"], 2);
    assert_eq!(versions[1]["versionNumber"], 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn applicability_statement_export_includes_pack_mappings() {
    let pool = db_pool().await;
    let app = test_app(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;

    activate_iso_pack(&app, &operator, &workspace, "operator").await;

    // Import a custom ISO-edition pack (legacy_framework = NULL in DB).
    let custom_csv = "identifier,title,parent\nA.5.1,Custom org policies,\n";
    let (status, imported) = req_json(
        &app,
        Method::POST,
        "/api/framework-packs/imports",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "import-custom-iso",
            "format": "csv",
            "content": custom_csv,
            "framework": "iso-iec-27001",
            "name": "Custom ISO 27001 Extension",
            "edition": "2022-custom",
            "sourceNote": "Internal extension",
            "licenceNote": "Internal use"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");

    // Create two controls with NO legacy control_framework_references.
    let (status, c1) = req_json(
        &app,
        Method::POST,
        CONTROLS,
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "ctrl-shipped",
            "title": "Shipped ISO control", "objective": "Satisfy A.5.1.",
            "scope": "ISMS", "ownerMemberId": "operator",
            "applicability": "applicable", "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{c1}");
    let c1_id = c1["control"]["id"].as_str().unwrap().to_owned();

    let (status, c2) = req_json(
        &app,
        Method::POST,
        CONTROLS,
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "ctrl-custom",
            "title": "Custom ISO control", "objective": "Satisfy custom ISO A.5.1.",
            "scope": "ISMS", "ownerMemberId": "operator",
            "applicability": "applicable", "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{c2}");
    let c2_id = c2["control"]["id"].as_str().unwrap().to_owned();

    // Map c1 to shipped ISO 27001:2022 A.5.1 and c2 to custom iso-iec-27001:2022-custom A.5.1.
    let (status, _) = req_json(
        &app,
        Method::POST,
        &format!("{ISO_PACK}/mappings"),
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "map-shipped",
            "requirementIdentifier": "A.5.1", "controlId": c1_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = req_json(
        &app,
        Method::POST,
        "/api/framework-packs/custom/iso-iec-27001/2022-custom/mappings",
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "map-custom",
            "requirementIdentifier": "A.5.1", "controlId": c2_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Create legacy applicability statement and export JSON.
    let (status, created_stmt) = req_json(
        &app,
        Method::POST,
        STATEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "legacy-soa-pack-citations",
            "title": "Pack-mapped legacy statement",
            "entries": [
                { "controlId": c1_id, "controlRevision": 1, "implementationStatus": "implemented" },
                { "controlId": c2_id, "controlRevision": 1, "implementationStatus": "in_progress" }
            ]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_stmt}");
    let stmt_id = created_stmt["statement"]["id"].as_str().unwrap();

    let (status, _, bytes) = request_raw(
        &app,
        Method::POST,
        &format!("{STATEMENTS}/{stmt_id}/export"),
        Some(&operator),
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let exported: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(exported.as_object().unwrap().len(), 3);
    assert_eq!(exported["formatVersion"], 1);
    let exported_entries = exported["entries"].as_array().unwrap();
    let e1 = exported_entries
        .iter()
        .find(|e| e["controlId"] == c1_id)
        .unwrap();
    let e2 = exported_entries
        .iter()
        .find(|e| e["controlId"] == c2_id)
        .unwrap();
    assert_eq!(
        e1["frameworkCitations"],
        json!([{
            "id": "1",
            "framework": "iso27001",
            "edition": "2022",
            "referenceCode": "A.5.1"
        }])
    );
    assert_eq!(
        e2["frameworkCitations"],
        json!([{
            "id": "1",
            "framework": "iso27001",
            "edition": "2022-custom",
            "referenceCode": "A.5.1"
        }])
    );
    // Verify strict 4-key citation shape.
    assert_eq!(e1["frameworkCitations"][0].as_object().unwrap().len(), 4);
    assert_eq!(e2["frameworkCitations"][0].as_object().unwrap().len(), 4);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn risk_assessment_method_treatment_plans_and_frozen_snapshots() {
    let pool = db_pool().await;
    let app = test_app(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let approver = sign_in(&pool, &app, &workspace, "approver", Role::Operator).await;
    let today = db_today(&pool).await;
    let yesterday = today.checked_sub_days(Days::new(1)).unwrap();
    let next_month = today.checked_add_days(Days::new(30)).unwrap();

    // Method starts null until documented.
    let (status, empty_method) = req_json(&app, Method::GET, RISK_METHOD, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{empty_method}");
    assert!(empty_method["method"].is_null());

    // Document risk assessment method (rev 1).
    let (status, method_v1) = req_json(
        &app,
        Method::PUT,
        RISK_METHOD,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRevision": 0,
            "title": "ISO 27001 Risk Assessment Method",
            "likelihoodCriteria": {
                "low": "Unlikely within 3 years.",
                "medium": "Possible once per year.",
                "high": "Expected multiple times per year."
            },
            "impactCriteria": {
                "low": "Minor operational inconvenience.",
                "medium": "Service degradation or limited data exposure.",
                "high": "Material breach or extended outage."
            },
            "ratingMatrixNote": "3x3 likelihood by impact matrix.",
            "acceptanceCriteria": "Medium/high residual risks require independent approval.",
            "reviewCadenceNote": "Reviewed annually and after major changes."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{method_v1}");
    assert_eq!(method_v1["method"]["revision"], 1);

    // Create a control to link on the treatment plan item.
    let (status, ctrl) = req_json(
        &app,
        Method::POST,
        CONTROLS,
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "risk-ctrl-1",
            "title": "MFA enforcement", "objective": "Enforce MFA.", "scope": "IdP",
            "ownerMemberId": "operator", "applicability": "applicable", "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ctrl}");
    let ctrl_id = ctrl["control"]["id"].as_str().unwrap().to_owned();

    // Create risk R1 with inherent + residual ratings and Annex A codes.
    let (status, r1) = req_json(
        &app,
        Method::POST,
        RISKS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "risk-1",
            "title": "Credential stuffing on admin portal",
            "riskStatement": "Weak authentication could allow unauthorized admin access.",
            "ownerMemberId": "operator",
            "likelihood": "high",
            "impact": "high",
            "residualLikelihood": "low",
            "residualImpact": "medium",
            "annexACodes": ["A.8.5", "A.5.17"],
            "treatment": {
                "strategy": "mitigate",
                "rationale": "Enforce phishing-resistant MFA."
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r1}");
    let r1_id = r1["risk"]["id"].as_str().unwrap().to_owned();
    assert_eq!(r1["risk"]["residualLikelihood"], "low");
    assert_eq!(r1["risk"]["residualImpact"], "medium");
    assert_eq!(r1["risk"]["annexACodes"], json!(["A.5.17", "A.8.5"]));

    // Add overdue treatment plan item T1 on R1.
    let (status, t1) = req_json(
        &app,
        Method::POST,
        &format!("{RISKS}/{r1_id}/treatment-items"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "item-1",
            "title": "Enforce hardware keys for admins",
            "description": "Require FIDO2 keys on all privileged accounts.",
            "ownerMemberId": "operator",
            "dueOn": yesterday,
            "controlId": ctrl_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{t1}");
    let t1_id = t1["item"]["id"].as_str().unwrap().to_owned();
    assert_eq!(t1["item"]["overdue"], true);

    // Create accepted risk R2 without approval yet.
    let (status, r2) = req_json(
        &app,
        Method::POST,
        RISKS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "risk-2",
            "title": "Minor third-party status page delay",
            "riskStatement": "Status updates may lag by 10 minutes.",
            "ownerMemberId": "operator",
            "likelihood": "low",
            "impact": "low",
            "treatment": {
                "strategy": "accept",
                "rationale": "Within risk appetite."
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r2}");
    let r2_id = r2["risk"]["id"].as_str().unwrap().to_owned();

    // Owner acceptance alone does NOT clear risk_accepted_unapproved.
    let (status, _) = req_json(
        &app,
        Method::POST,
        &format!("{RISKS}/{r2_id}/owner-acceptance"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "owner-acc-r2",
            "expectedRevision": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, readiness) = req_json(&app, Method::GET, ISO_READINESS, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{readiness}");
    let gaps = readiness["gaps"].as_array().unwrap();
    assert!(
        gaps.iter()
            .any(|g| g["kind"] == "risk_accepted_unapproved" && g["targetId"] == r2_id)
    );
    assert!(
        gaps.iter()
            .any(|g| g["kind"] == "treatment_item_overdue" && g["secondaryId"] == t1_id)
    );
    assert_eq!(readiness["riskSummary"]["acceptedWithoutApprovalCount"], 1);
    assert_eq!(readiness["riskSummary"]["overdueTreatmentItemCount"], 1);

    // Propose and independently approve R2 acceptance -> risk_accepted_unapproved gap clears!
    let (status, proposed) = req_json(
        &app,
        Method::POST,
        &format!("{RISKS}/{r2_id}/acceptances"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "prop-r2",
            "expectedRevision": 1,
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Low impact exposure within appetite.",
            "reviewOn": next_month
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    let acc_id = proposed["risk"]["acceptance"]["id"].as_str().unwrap();
    let (status, decided) = req_json(
        &app,
        Method::POST,
        &format!("{RISKS}/{r2_id}/acceptances/{acc_id}/decision"),
        &approver,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "approver",
            "requestId": "approve-r2",
            "decision": "approved",
            "reason": "Approved per documented criteria."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{decided}");

    let (status, readiness_after) =
        req_json(&app, Method::GET, ISO_READINESS, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{readiness_after}");
    assert_eq!(
        readiness_after["riskSummary"]["acceptedWithoutApprovalCount"],
        0
    );
    assert!(
        !readiness_after["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["kind"] == "risk_accepted_unapproved" && g["targetId"] == r2_id)
    );

    // Freeze dated risk assessment snapshot S1.
    let (status, snap_created) = req_json(
        &app,
        Method::POST,
        RISK_SNAPSHOTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "snap-1",
            "title": "Q4 Pre-Audit Risk Snapshot",
            "notes": "Frozen before Stage 1 audit."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{snap_created}");
    let s1_id = snap_created["snapshot"]["id"].as_str().unwrap().to_owned();
    let s1_digest = snap_created["snapshot"]["contentDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(snap_created["snapshot"]["riskCount"], 2);
    assert_eq!(snap_created["snapshot"]["hasMethod"], true);

    // Edit live risk R1, complete T1, and update method AFTER snapshot S1 was frozen.
    let (status, _) = req_json(
        &app,
        Method::POST,
        &format!("{RISKS}/{r1_id}/revisions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "revise-r1",
            "expectedRevision": 1,
            "title": "Credential stuffing (updated after freeze)",
            "riskStatement": "Updated live risk statement.",
            "ownerMemberId": "operator",
            "likelihood": "medium",
            "impact": "medium",
            "residualLikelihood": "high",
            "residualImpact": "high",
            "annexACodes": ["A.5.1"],
            "treatment": {
                "strategy": "transfer",
                "rationale": "Changed treatment after snapshot."
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, t1_done) = req_json(
        &app,
        Method::PUT,
        &format!("{RISKS}/{r1_id}/treatment-items/{t1_id}"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRevision": 1,
            "title": "Enforce hardware keys for admins",
            "ownerMemberId": "operator",
            "dueOn": yesterday,
            "status": "completed",
            "controlId": ctrl_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{t1_done}");
    assert_eq!(t1_done["item"]["overdue"], false);

    let (status, _) = req_json(
        &app,
        Method::PUT,
        RISK_METHOD,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRevision": 1,
            "title": "Updated Method After Freeze",
            "likelihoodCriteria": { "low": "L", "medium": "M", "high": "H" },
            "impactCriteria": { "low": "L", "medium": "M", "high": "H" },
            "ratingMatrixNote": "Updated matrix.",
            "acceptanceCriteria": "Updated criteria.",
            "reviewCadenceNote": "Quarterly."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Re-read frozen snapshot S1 -> original method, ratings, treatment, item status & digest intact!
    let (status, s1_after) = req_json(
        &app,
        Method::GET,
        &format!("{RISK_SNAPSHOTS}/{s1_id}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{s1_after}");
    assert_eq!(s1_after["snapshot"]["contentDigest"], s1_digest);
    assert_eq!(
        s1_after["snapshot"]["method"]["title"],
        "ISO 27001 Risk Assessment Method"
    );
    let frozen_r1 = s1_after["snapshot"]["risks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["riskId"] == r1_id)
        .unwrap();
    assert_eq!(frozen_r1["title"], "Credential stuffing on admin portal");
    assert_eq!(frozen_r1["residualLikelihood"], "low");
    assert_eq!(frozen_r1["residualImpact"], "medium");
    assert_eq!(frozen_r1["treatment"]["strategy"], "mitigate");
    assert_eq!(frozen_r1["treatmentItems"][0]["status"], "open");
    assert_eq!(frozen_r1["treatmentItems"][0]["overdueAsOfCapture"], true);

    // Snapshot export returns matching X-Content-Digest.
    let (status, headers, _) = request_raw(
        &app,
        Method::POST,
        &format!("{RISK_SNAPSHOTS}/{s1_id}/export"),
        Some(&operator),
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-content-digest"], s1_digest.as_str());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn iso27001_isms_readiness_connects_clauses_4_to_10() {
    let pool = db_pool().await;
    let app = test_app(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let approver = sign_in(&pool, &app, &workspace, "approver", Role::Operator).await;
    let today = db_today(&pool).await;
    let target = today.checked_add_days(Days::new(90)).unwrap();

    activate_iso_pack(&app, &operator, &workspace, "operator").await;

    // Clause 4: Scope entry.
    let (status, _) = req_json(
        &app,
        Method::POST,
        "/api/program/scope",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "scope-1",
            "kind": "system",
            "name": "Core SaaS Platform",
            "description": "Primary production SaaS environment.",
            "inScopeFrom": today
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Clause 5: Published in-force policy.
    let (status, pol) = req_json(
        &app,
        Method::POST,
        POLICIES,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "pol-1",
            "title": "Information Security Policy",
            "content": "Defines ISMS governance and security responsibilities."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pol}");
    let pol_id = pol["revision"]["policyId"].as_str().unwrap();
    let (status, _) = req_json(
        &app,
        Method::POST,
        &format!("{POLICIES}/{pol_id}/revisions/1/submit"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator", "requestId": "pol-sub" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = req_json(
        &app,
        Method::POST,
        &format!("{POLICIES}/{pol_id}/revisions/1/review"),
        &approver,
        Some(json!({
            "workspaceId": workspace, "memberId": "approver", "requestId": "pol-rev",
            "decision": "approved", "reason": "Approved."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = req_json(
        &app,
        Method::POST,
        &format!("{POLICIES}/{pol_id}/revisions/1/publish"),
        &approver,
        Some(json!({
            "workspaceId": workspace, "memberId": "approver", "requestId": "pol-pub",
            "effectiveFrom": today
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Clause 6.2: ISMS Objective.
    let (status, obj) = req_json(
        &app,
        Method::POST,
        ISO_OBJECTIVES,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "obj-1",
            "title": "Zero overdue high-severity vulnerabilities",
            "description": "Remediate all high-severity issues within 30 days.",
            "measurementMethod": "Monthly vulnerability register SLA audit.",
            "targetOn": target,
            "ownerMemberId": "operator"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{obj}");
    let obj_id = obj["objective"]["id"].as_str().unwrap();
    let (status, obj_upd) = req_json(
        &app,
        Method::PUT,
        &format!("{ISO_OBJECTIVES}/{obj_id}"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRevision": 1,
            "title": "Zero overdue high-severity vulnerabilities",
            "description": "Remediate all high-severity issues within 30 days.",
            "measurementMethod": "Monthly vulnerability register SLA audit.",
            "targetOn": target,
            "ownerMemberId": "operator",
            "status": "met"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{obj_upd}");
    assert_eq!(obj_upd["objective"]["revision"], 2);

    // Clause 9.2: Internal audit.
    let (status, ia) = req_json(
        &app,
        Method::POST,
        "/api/internal-audits",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ia-1",
            "title": "Annual ISMS Internal Audit",
            "scope": "All ISMS processes",
            "criteria": "ISO/IEC 27001:2022",
            "frameworkCodes": ["iso-iec-27001:2022"],
            "plannedDate": today,
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent external internal-auditor."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ia}");

    // Clause 9.3: Management review.
    let (status, mr) = req_json(
        &app,
        Method::POST,
        "/api/management-reviews",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "mr-1",
            "title": "Annual Management Review",
            "reviewDate": today,
            "attendees": [{ "memberId": "operator", "name": "Operator", "roleTitle": "ISMS Lead" }],
            "inputs": [{ "key": "prior_actions", "status": "addressed", "summary": "Reviewed." }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mr}");

    // Clause 10.2: Nonconformity.
    let (status, nc) = req_json(
        &app,
        Method::POST,
        "/api/nonconformities",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "nc-1",
            "sourceKind": "review",
            "managementReviewId": mr["review"]["id"],
            "title": "Delayed backup drill sign-off",
            "description": "Quarterly drill sign-off lagged by 5 days.",
            "severity": "medium",
            "ownerMemberId": "operator",
            "discoveredOn": today
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{nc}");

    let (status, readiness) = req_json(&app, Method::GET, ISO_READINESS, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{readiness}");
    let clauses = readiness["clauses"].as_array().unwrap();
    assert_eq!(clauses.len(), 7);
    let metric = |clause_num: &str, key: &str| -> i64 {
        clauses.iter().find(|c| c["clause"] == clause_num).unwrap()["metrics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["key"] == key)
            .unwrap()["count"]
            .as_i64()
            .unwrap()
    };
    assert_eq!(metric("4", "scope_entries_active"), 1);
    assert_eq!(metric("5", "policies_in_force"), 1);
    assert_eq!(metric("5", "active_members_total"), 2);
    assert_eq!(metric("6", "objectives_met"), 1);
    assert_eq!(metric("9", "internal_audits_total"), 1);
    assert_eq!(metric("9", "management_reviews_total"), 1);
    assert_eq!(metric("10", "nonconformities_open"), 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn iso27001_traceability_chain_end_to_end() {
    let pool = db_pool().await;
    let app = test_app(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let approver = sign_in(&pool, &app, &workspace, "approver", Role::Operator).await;
    let today = db_today(&pool).await;

    activate_iso_pack(&app, &operator, &workspace, "operator").await;

    // Create two controls: C1 (active treatment) and C2 (linked then unlinked).
    let (status, c1) = req_json(
        &app,
        Method::POST,
        CONTROLS,
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "trace-c1",
            "title": "Change Management Control", "objective": "Require PR approvals.",
            "scope": "Production", "ownerMemberId": "operator",
            "applicability": "applicable", "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{c1}");
    let c1_id = c1["control"]["id"].as_str().unwrap().to_owned();

    let (status, c2) = req_json(
        &app,
        Method::POST,
        CONTROLS,
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "trace-c2",
            "title": "Unlinked Control", "objective": "Should not appear after unlink.",
            "scope": "Legacy", "ownerMemberId": "operator",
            "applicability": "applicable", "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{c2}");
    let c2_id = c2["control"]["id"].as_str().unwrap().to_owned();

    // Map C1 to ISO 27001:2022 A.8.32.
    let (status, _) = req_json(
        &app,
        Method::POST,
        &format!("{ISO_PACK}/mappings"),
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "map-a832",
            "requirementIdentifier": "A.8.32", "controlId": c1_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Create, approve, publish and link a policy to C1.
    let (status, pol) = req_json(
        &app,
        Method::POST,
        POLICIES,
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "trace-pol",
            "title": "Change Management Policy", "content": "Every change needs review."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pol}");
    let pol_id = pol["revision"]["policyId"].as_str().unwrap().to_owned();
    assert_eq!(
        req_json(
            &app,
            Method::POST,
            &format!("{POLICIES}/{pol_id}/revisions/1/submit"),
            &operator,
            Some(json!({ "workspaceId": workspace, "memberId": "operator", "requestId": "ps1" })),
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(
        req_json(
            &app,
            Method::POST,
            &format!("{POLICIES}/{pol_id}/revisions/1/review"),
            &approver,
            Some(json!({
                "workspaceId": workspace, "memberId": "approver", "requestId": "pr1",
                "decision": "approved", "reason": "Approved."
            })),
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(
        req_json(
            &app,
            Method::POST,
            &format!("{POLICIES}/{pol_id}/revisions/1/publish"),
            &approver,
            Some(json!({
                "workspaceId": workspace, "memberId": "approver", "requestId": "pp1",
                "effectiveFrom": today
            })),
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(
        req_json(
            &app,
            Method::POST,
            &format!("{POLICIES}/{pol_id}/controls"),
            &operator,
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "requestId": "pl1",
                "controlIds": [c1_id]
            })),
        )
        .await
        .0,
        StatusCode::CREATED
    );

    // Record manual evidence and a pinned check on C1.
    let (status, me) = req_json(
        &app,
        Method::POST,
        &format!("{CONTROLS}/{c1_id}/manual-evidence"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "me-1",
            "expectedRevision": 1,
            "title": "Q4 Change Approval Sample",
            "documentReference": "CHG-2026-Q4",
            "documentDigest": format!("sha256:{}", "b".repeat(64)),
            "evidenceOn": today
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{me}");

    let chk_digest = format!("sha256:{}", "c".repeat(64));
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-a832', 'PR approval check', 'Checks PR reviews.', 'org/app', statement_timestamp(), 'passed', 'github.pr-approval')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO review_evidence_receipts (workspace_id, check_id, evidence_revision_digest, evidence)
         VALUES ($1, 'chk-a832', $2, jsonb_build_object('title', 'PR approval check', 'status', 'passed'))",
    )
    .bind(&workspace)
    .bind(&chk_digest)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_evidence_links
            (workspace_id, control_id, control_revision, check_id, evidence_revision_digest,
             check_title, result, checked_at, linked_by_member_id)
         VALUES ($1, $2, 1, 'chk-a832', $3, 'PR approval check', 'passed', statement_timestamp(), 'operator')",
    )
    .bind(&workspace)
    .bind(c1_id.parse::<i64>().unwrap())
    .bind(&chk_digest)
    .execute(&pool)
    .await
    .unwrap();

    // Create "mitigate" risk, link C1 and C2, then unlink C2.
    let (status, risk) = req_json(
        &app,
        Method::POST,
        RISKS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "trace-risk",
            "title": "Unapproved production changes",
            "riskStatement": "Unreviewed code could break security controls.",
            "ownerMemberId": "operator",
            "likelihood": "medium",
            "impact": "high",
            "treatment": {
                "strategy": "mitigate",
                "rationale": "Enforce peer review on production deployments."
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_id = risk["risk"]["id"].as_str().unwrap();

    assert_eq!(
        req_json(
            &app,
            Method::POST,
            &format!("{RISKS}/{risk_id}/treatment-controls"),
            &operator,
            Some(json!({
                "workspaceId": workspace, "memberId": "operator",
                "expectedRiskRevision": 1, "controlId": c1_id, "controlRevision": 1
            })),
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let (status, c2_link) = req_json(
        &app,
        Method::POST,
        &format!("{RISKS}/{risk_id}/treatment-controls"),
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator",
            "expectedRiskRevision": 1, "controlId": c2_id, "controlRevision": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{c2_link}");
    let c2_link_id = c2_link["link"]["id"].as_str().unwrap();
    assert_eq!(
        req_json(
            &app,
            Method::POST,
            &format!("{RISKS}/{risk_id}/treatment-controls/{c2_link_id}/unlink"),
            &operator,
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "requestId": "unlink-c2"
            })),
        )
        .await
        .0,
        StatusCode::OK
    );

    let (status, readiness) = req_json(&app, Method::GET, ISO_READINESS, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{readiness}");
    let trace = readiness["traceability"].as_array().unwrap();
    assert_eq!(trace.len(), 1);
    let row = &trace[0];
    assert_eq!(row["riskId"], risk_id);
    assert_eq!(row["traceGaps"], json!([]));
    let controls = row["controls"].as_array().unwrap();
    assert_eq!(controls.len(), 1);
    assert_eq!(controls[0]["controlId"], c1_id);
    assert_eq!(controls[0]["evidenceDefined"], true);
    assert_eq!(
        controls[0]["annexACodes"],
        json!([{ "edition": "2022", "code": "A.8.32", "source": "pack" }])
    );
    assert_eq!(controls[0]["inForcePolicies"][0]["policyId"], pol_id);
    assert_eq!(controls[0]["inForcePolicies"][0]["revision"], 1);
    assert_eq!(controls[0]["evidence"]["checks"][0]["checkId"], "chk-a832");
    assert_eq!(
        controls[0]["evidence"]["manualEvidence"][0]["controlId"],
        c1_id
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn iso27001_gaps_and_framework_journey_readiness() {
    let pool = db_pool().await;
    let app = test_app(&pool);

    // Part A: Adopting the ISO 27001 starter set leaves canonical readiness at 0% on both
    // /api/framework-packs/shipped/iso-iec-27001/2022/readiness and /api/iso-27001/readiness.
    let ws_starter = access::random_token().unwrap();
    let op_starter = sign_in(&pool, &app, &ws_starter, "operator", Role::Operator).await;
    activate_iso_pack(&app, &op_starter, &ws_starter, "operator").await;
    adopt_all_iso_starters(&app, &op_starter, &ws_starter, "operator").await;

    let (s1, pack_readiness) = req_json(
        &app,
        Method::GET,
        &format!("{ISO_PACK}/readiness"),
        &op_starter,
        None,
    )
    .await;
    assert_eq!(s1, StatusCode::OK, "{pack_readiness}");
    let (s2, isms_readiness) = req_json(&app, Method::GET, ISO_READINESS, &op_starter, None).await;
    assert_eq!(s2, StatusCode::OK, "{isms_readiness}");
    assert_eq!(
        pack_readiness["readiness"]["figure"],
        isms_readiness["readiness"]["figure"]
    );
    assert_eq!(isms_readiness["readiness"]["figure"]["percent"], 0);
    assert_eq!(isms_readiness["readiness"]["figure"]["met"], 0);
    // All 65 adopted ISO starter controls have shipped evidence items -> evidenceNotDefinedCount == 0.
    assert_eq!(isms_readiness["readiness"]["evidenceNotDefinedCount"], 0);

    // Part B: Custom control mapped to A.5.1 with ZERO evidence items and ZERO checks ->
    // evidenceNotDefined == true (NOT ready), plus all 5 gap classes detected & cleared.
    let ws = access::random_token().unwrap();
    let op = sign_in(&pool, &app, &ws, "operator", Role::Operator).await;
    let today = db_today(&pool).await;
    let yesterday = today.checked_sub_days(Days::new(1)).unwrap();

    activate_iso_pack(&app, &op, &ws, "operator").await;

    let (status, custom_ctrl) = req_json(
        &app,
        Method::POST,
        CONTROLS,
        &op,
        Some(json!({
            "workspaceId": ws, "memberId": "operator", "requestId": "custom-undef",
            "title": "Unconfigured Policy Control", "objective": "Maintain policies.",
            "scope": "Org", "ownerMemberId": "operator",
            "applicability": "applicable", "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{custom_ctrl}");
    let ctrl_id = custom_ctrl["control"]["id"].as_str().unwrap().to_owned();

    assert_eq!(
        req_json(
            &app,
            Method::POST,
            &format!("{ISO_PACK}/mappings"),
            &op,
            Some(json!({
                "workspaceId": ws, "memberId": "operator", "requestId": "map-a51",
                "requirementIdentifier": "A.5.1", "controlId": ctrl_id
            })),
        )
        .await
        .0,
        StatusCode::CREATED
    );

    // Also add an untreated risk and an accepted unapproved risk + overdue treatment item.
    let (status, untreated) = req_json(
        &app,
        Method::POST,
        RISKS,
        &op,
        Some(json!({
            "workspaceId": ws, "memberId": "operator", "requestId": "r-untreated",
            "title": "Untreated Risk", "riskStatement": "Needs a treatment decision.",
            "ownerMemberId": "operator", "likelihood": "medium", "impact": "medium"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{untreated}");
    let untreated_id = untreated["risk"]["id"].as_str().unwrap();

    let (status, unapproved) = req_json(
        &app,
        Method::POST,
        RISKS,
        &op,
        Some(json!({
            "workspaceId": ws, "memberId": "operator", "requestId": "r-accept",
            "title": "Unapproved Accepted Risk", "riskStatement": "Accepted without sign-off.",
            "ownerMemberId": "operator", "likelihood": "low", "impact": "low",
            "treatment": { "strategy": "accept", "rationale": "Low risk." }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{unapproved}");

    assert_eq!(
        req_json(
            &app,
            Method::POST,
            &format!("{RISKS}/{untreated_id}/treatment-items"),
            &op,
            Some(json!({
                "workspaceId": ws, "memberId": "operator", "requestId": "ti-overdue",
                "title": "Overdue Action", "ownerMemberId": "operator", "dueOn": yesterday
            })),
        )
        .await
        .0,
        StatusCode::CREATED
    );

    let (status, pack_r) = req_json(
        &app,
        Method::GET,
        &format!("{ISO_PACK}/readiness"),
        &op,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pack_r}");
    let (status, isms_r) = req_json(&app, Method::GET, ISO_READINESS, &op, None).await;
    assert_eq!(status, StatusCode::OK, "{isms_r}");
    assert_eq!(pack_r["readiness"]["figure"], isms_r["readiness"]["figure"]);
    assert_eq!(isms_r["readiness"]["evidenceNotDefinedCount"], 1);
    assert_eq!(
        pack_r["readiness"]["controls"]["missing"][0]["evidenceNotDefined"],
        true
    );

    let gap_kinds: Vec<&str> = isms_r["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["kind"].as_str().unwrap())
        .collect();
    assert!(gap_kinds.contains(&"annex_a_unlinked"));
    assert!(gap_kinds.contains(&"annex_a_evidence_not_defined"));
    assert!(gap_kinds.contains(&"required_policy_not_in_force"));
    assert!(gap_kinds.contains(&"risk_no_treatment"));
    assert!(gap_kinds.contains(&"risk_accepted_unapproved"));
    assert!(gap_kinds.contains(&"treatment_item_overdue"));

    // Overdue treatment item detail formats human-readable UTC date (no raw YYYY-MM-DD).
    let overdue_gap = isms_r["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["kind"] == "treatment_item_overdue")
        .unwrap();
    let overdue_detail = overdue_gap["detail"].as_str().unwrap();
    assert!(
        overdue_detail.contains(&format!("{} UTC.", yesterday.format("%-d %b %Y"))),
        "{overdue_detail}"
    );
    assert!(
        !overdue_detail.contains(&yesterday.to_string()),
        "{overdue_detail}"
    );

    // An Annex A row linked via iso27001_soa_entries.linked_controls (even without a pack
    // mapping row) must NOT also appear as annex_a_unlinked in gaps (both draft & approved).
    assert!(
        isms_r["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["kind"] == "annex_a_unlinked" && g["targetId"] == "A.5.2")
    );
    let (status, soa_draft) = req_json(
        &app,
        Method::POST,
        ISO_SOA,
        &op,
        Some(json!({
            "workspaceId": ws, "memberId": "operator", "requestId": "soa-link-check"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{soa_draft}");
    let soa_id = soa_draft["version"]["id"].as_str().unwrap().to_owned();
    let (status, soa_upd) = req_json(
        &app,
        Method::PUT,
        &format!("{ISO_SOA}/{soa_id}"),
        &op,
        Some(json!({
            "workspaceId": ws,
            "memberId": "operator",
            "expectedRevision": 1,
            "entries": [{
                "annexACode": "A.5.2",
                "applicable": true,
                "linkedControlIds": [ctrl_id]
            }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{soa_upd}");

    let (status, isms_with_draft) = req_json(&app, Method::GET, ISO_READINESS, &op, None).await;
    assert_eq!(status, StatusCode::OK, "{isms_with_draft}");
    assert!(
        !isms_with_draft["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["kind"] == "annex_a_unlinked" && g["targetId"] == "A.5.2")
    );
    assert!(
        isms_with_draft["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["kind"] == "annex_a_unlinked" && g["targetId"] == "A.5.3")
    );

    let (status, soa_app) = req_json(
        &app,
        Method::POST,
        &format!("{ISO_SOA}/{soa_id}/approve"),
        &op,
        Some(json!({
            "workspaceId": ws,
            "memberId": "operator",
            "requestId": "soa-link-approve",
            "expectedRevision": 2,
            "singleOperator": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{soa_app}");

    let (status, isms_with_approved) = req_json(&app, Method::GET, ISO_READINESS, &op, None).await;
    assert_eq!(status, StatusCode::OK, "{isms_with_approved}");
    assert!(
        !isms_with_approved["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["kind"] == "annex_a_unlinked" && g["targetId"] == "A.5.2")
    );
    assert!(
        isms_with_approved["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["kind"] == "annex_a_unlinked" && g["targetId"] == "A.5.3")
    );

    // Providing manual evidence on the custom control clears evidence_not_defined!
    assert_eq!(
        req_json(
            &app,
            Method::POST,
            &format!("{CONTROLS}/{ctrl_id}/manual-evidence"),
            &op,
            Some(json!({
                "workspaceId": ws, "memberId": "operator", "requestId": "me-fix",
                "expectedRevision": 1, "title": "Policy sign-off",
                "documentReference": "POL-2026",
                "documentDigest": format!("sha256:{}", "d".repeat(64)),
                "evidenceOn": today
            })),
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let (status, isms_fixed) = req_json(&app, Method::GET, ISO_READINESS, &op, None).await;
    assert_eq!(status, StatusCode::OK, "{isms_fixed}");
    assert_eq!(isms_fixed["readiness"]["evidenceNotDefinedCount"], 0);
    assert!(
        !isms_fixed["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["kind"] == "annex_a_evidence_not_defined")
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn iso27001_security_concurrency_and_isolation() {
    let pool = db_pool().await;
    let app = test_app(&pool);
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();

    let cm = sign_in_presets(
        &pool,
        &app,
        &workspace,
        "cm",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let admin = sign_in_presets(
        &pool,
        &app,
        &workspace,
        "admin",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let control_owner = sign_in_presets(
        &pool,
        &app,
        &workspace,
        "cowner",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let contributor = sign_in_presets(
        &pool,
        &app,
        &workspace,
        "contrib",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "foreign", Role::Operator).await;
    let today = db_today(&pool).await;

    // Seed workspace records as ComplianceManager.
    let (s, soa) = req_json(
        &app,
        Method::POST,
        ISO_SOA,
        &cm,
        Some(json!({ "workspaceId": workspace, "memberId": "cm", "requestId": "sec-soa" })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{soa}");
    let soa_id = soa["version"]["id"].as_str().unwrap().to_owned();

    let (s, _) = req_json(
        &app,
        Method::PUT,
        RISK_METHOD,
        &cm,
        Some(json!({
            "workspaceId": workspace, "memberId": "cm", "expectedRevision": 0,
            "title": "Method",
            "likelihoodCriteria": { "low": "L", "medium": "M", "high": "H" },
            "impactCriteria": { "low": "L", "medium": "M", "high": "H" },
            "ratingMatrixNote": "3x3",
            "acceptanceCriteria": "Approve high.",
            "reviewCadenceNote": "Annual"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    let (s, risk) = req_json(
        &app,
        Method::POST,
        RISKS,
        &cm,
        Some(json!({
            "workspaceId": workspace, "memberId": "cm", "requestId": "sec-risk",
            "title": "Isolation risk", "riskStatement": "Statement.",
            "ownerMemberId": "cm", "likelihood": "low", "impact": "low"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{risk}");
    let risk_id = risk["risk"]["id"].as_str().unwrap().to_owned();

    let (s, item) = req_json(
        &app,
        Method::POST,
        &format!("{RISKS}/{risk_id}/treatment-items"),
        &cm,
        Some(json!({
            "workspaceId": workspace, "memberId": "cm", "requestId": "sec-item",
            "title": "Action", "ownerMemberId": "cm", "dueOn": today
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{item}");
    let item_id = item["item"]["id"].as_str().unwrap().to_owned();

    let (s, snap) = req_json(
        &app,
        Method::POST,
        RISK_SNAPSHOTS,
        &cm,
        Some(json!({
            "workspaceId": workspace, "memberId": "cm", "requestId": "sec-snap",
            "title": "Snapshot"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{snap}");
    let snap_id = snap["snapshot"]["id"].as_str().unwrap().to_owned();

    let (s, obj) = req_json(
        &app,
        Method::POST,
        ISO_OBJECTIVES,
        &cm,
        Some(json!({
            "workspaceId": workspace, "memberId": "cm", "requestId": "sec-obj",
            "title": "Objective", "description": "Desc.", "measurementMethod": "Measure.",
            "targetOn": today, "ownerMemberId": "cm"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{obj}");
    let obj_id = obj["objective"]["id"].as_str().unwrap().to_owned();

    // 1. Stale expectedRevision -> 409 revision_changed on all 5 revisioned endpoints!
    for (method, path, body) in [
        (
            Method::PUT,
            format!("{ISO_SOA}/{soa_id}"),
            json!({ "workspaceId": workspace, "memberId": "cm", "expectedRevision": 99, "entries": [] }),
        ),
        (
            Method::POST,
            format!("{ISO_SOA}/{soa_id}/approve"),
            json!({
                "workspaceId": workspace, "memberId": "cm", "requestId": "stale-app",
                "expectedRevision": 99, "singleOperator": true
            }),
        ),
        (
            Method::PUT,
            RISK_METHOD.to_owned(),
            json!({
                "workspaceId": workspace, "memberId": "cm", "expectedRevision": 99,
                "title": "Stale",
                "likelihoodCriteria": { "low": "L", "medium": "M", "high": "H" },
                "impactCriteria": { "low": "L", "medium": "M", "high": "H" },
                "ratingMatrixNote": "3x3", "acceptanceCriteria": "A", "reviewCadenceNote": "R"
            }),
        ),
        (
            Method::PUT,
            format!("{RISKS}/{risk_id}/treatment-items/{item_id}"),
            json!({
                "workspaceId": workspace, "memberId": "cm", "expectedRevision": 99,
                "title": "Stale", "ownerMemberId": "cm", "dueOn": today, "status": "open"
            }),
        ),
        (
            Method::PUT,
            format!("{ISO_OBJECTIVES}/{obj_id}"),
            json!({
                "workspaceId": workspace, "memberId": "cm", "expectedRevision": 99,
                "title": "Stale", "description": "D", "measurementMethod": "M",
                "targetOn": today, "ownerMemberId": "cm", "status": "active"
            }),
        ),
    ] {
        let (st, res) = req_json(&app, method, &path, &cm, Some(body)).await;
        assert_eq!(st, StatusCode::CONFLICT, "{path}: {res}");
        assert_eq!(res["error"], "revision_changed", "{path}: {res}");
    }

    // 2. Role boundaries: Participant, Tester, Reviewer, ControlOwner, Contributor, pure Admin
    //    ALL receive 403 role_not_allowed on /api/iso-27001/* and /api/program/risks/*.
    for cookie in [
        &participant,
        &tester,
        &reviewer,
        &control_owner,
        &contributor,
    ] {
        for path in [
            ISO_READINESS,
            ISO_SOA,
            ISO_OBJECTIVES,
            RISK_METHOD,
            RISK_SNAPSHOTS,
        ] {
            let (st, res) = req_json(&app, Method::GET, path, cookie, None).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "{path}: {res}");
            assert_eq!(res["error"], "role_not_allowed");
        }
    }
    // Pure Administrator also lacks ProgramManagement -> 403 on ISO readiness.
    let (st, res) = req_json(&app, Method::GET, ISO_READINESS, &admin, None).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{res}");
    assert_eq!(res["error"], "role_not_allowed");

    // 3. Cross-workspace byte-identical 404 across ID endpoints and ?engagementId=.
    for (foreign_path, missing_path) in [
        (format!("{ISO_SOA}/{soa_id}"), format!("{ISO_SOA}/9999999")),
        (
            format!("{RISK_SNAPSHOTS}/{snap_id}"),
            format!("{RISK_SNAPSHOTS}/9999999"),
        ),
        (
            format!("{RISKS}/{risk_id}/treatment-items"),
            format!("{RISKS}/9999999/treatment-items"),
        ),
    ] {
        let (s_f, _, b_f) =
            request_raw(&app, Method::GET, &foreign_path, Some(&foreign), None).await;
        let (s_m, _, b_m) =
            request_raw(&app, Method::GET, &missing_path, Some(&foreign), None).await;
        assert_eq!(s_f, StatusCode::NOT_FOUND);
        assert_eq!(s_m, StatusCode::NOT_FOUND);
        assert_eq!(b_f, b_m, "non-identical 404 for {foreign_path}");
    }

    // ?engagementId validation: malformed -> 400; unknown vs foreign -> byte-identical 404.
    let (st, bad_eid) = req_json(
        &app,
        Method::GET,
        &format!("{ISO_READINESS}?engagementId=bad!id"),
        &cm,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{bad_eid}");

    let (s_e, eng) = req_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &cm,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "cm",
            "requestId": "eng-for-iso-query",
            "title": "ISO Engagement",
            "assuranceType": "iso27001_stage1",
            "asOfOn": today,
            "accessStartsOn": today,
            "accessEndsOn": today.checked_add_days(Days::new(7)).unwrap(),
            "selections": [],
            "riskSnapshotIds": [snap_id]
        })),
    )
    .await;
    assert_eq!(s_e, StatusCode::CREATED, "{eng}");
    let eng_id = eng["id"].as_str().unwrap();

    let (s_f, _, b_f) = request_raw(
        &app,
        Method::GET,
        &format!("{ISO_READINESS}?engagementId={eng_id}"),
        Some(&foreign),
        None,
    )
    .await;
    let (s_m, _, b_m) = request_raw(
        &app,
        Method::GET,
        &format!("{ISO_READINESS}?engagementId=nonexistent-engagement"),
        Some(&foreign),
        None,
    )
    .await;
    assert_eq!(s_f, StatusCode::NOT_FOUND);
    assert_eq!(s_m, StatusCode::NOT_FOUND);
    assert_eq!(b_f, b_m);

    // 4. Workspace activity projects new ISO 27001 / Risk events cleanly with titles.
    let (st, activity) = req_json(&app, Method::GET, "/api/workspace/activity", &admin, None).await;
    assert_eq!(st, StatusCode::OK, "{activity}");
    let events = activity["events"].as_array().unwrap();
    assert!(events.iter().any(|e| {
        e["kind"] == "iso27001_soa_draft_created"
            && e["auditItemId"] == soa_id
            && e["iso27001SoaTitle"].is_string()
    }));
    assert!(events.iter().any(|e| {
        e["kind"] == "risk_snapshot_created"
            && e["auditItemId"] == snap_id
            && e["riskSnapshotTitle"] == "Snapshot"
    }));
    assert!(events.iter().any(|e| {
        e["kind"] == "risk_treatment_item_created"
            && e["auditItemId"] == item_id
            && e["riskTreatmentItemTitle"] == "Action"
    }));
    assert!(events.iter().any(|e| {
        e["kind"] == "isms_objective_recorded"
            && e["auditItemId"] == obj_id
            && e["ismsObjectiveTitle"] == "Objective"
    }));
    assert!(events.iter().any(|e| e["kind"] == "risk_method_updated"));
}
