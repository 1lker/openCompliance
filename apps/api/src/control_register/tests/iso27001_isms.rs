use axum::http::Method;
use chrono::{Days, NaiveDate};
use open_compliance_core::canonical_json::hex_lower;
use sha2::{Digest, Sha256};

use super::*;
use crate::{
    capabilities::Preset,
    control_register::{
        program_risks::{
            method::RiskAssessmentMethod,
            snapshots::{FrozenRiskEntry, RiskAssessmentSnapshot},
        },
        starter_controls::library,
    },
    people,
};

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
    crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .await
}

fn recompute_snapshot_digest(snapshot: &RiskAssessmentSnapshot) -> String {
    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct DigestInput<'a> {
        title: &'a str,
        notes: Option<&'a str>,
        captured_on: NaiveDate,
        method: &'a Option<RiskAssessmentMethod>,
        risks: &'a [FrozenRiskEntry],
    }

    let payload = DigestInput {
        title: &snapshot.header.title,
        notes: snapshot.header.notes.as_deref(),
        captured_on: snapshot.header.captured_on,
        method: &snapshot.method,
        risks: &snapshot.risks,
    };
    let bytes = serde_json::to_vec(&payload).unwrap();
    hex_lower(Sha256::digest(&bytes))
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
    assert_eq!(entry_ids.len(), 85);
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

    // Activate pack and adopt all 85 ISO starter controls.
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

    // All 93 seeded entries start applicable = true with justification = null; exactly 11 rows
    // carry suggestedExclusion ({ starterControlId, starterControlTitle }) from the 3 ISO-mapped
    // default-exclusion controls, and multi-mapped codes link ALL matching adopted controls.
    assert!(
        entries
            .iter()
            .all(|e| e["applicable"] == true && e["justification"].is_null())
    );
    for multi_code in ["A.5.17", "A.5.26", "A.5.34", "A.8.5"] {
        let row = entries
            .iter()
            .find(|e| e["annexACode"] == multi_code)
            .unwrap();
        let linked = row["linkedControls"].as_array().unwrap();
        assert!(
            linked.len() >= 2,
            "expected multiple linked controls for {multi_code}, got {linked:?}"
        );
    }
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
        let suggestion = row["suggestedExclusion"].as_object().unwrap();
        assert_eq!(suggestion.len(), 2);
        assert!(suggestion["starterControlId"].is_string());
        assert!(suggestion["starterControlTitle"].is_string());
        assert!(suggestion.get("rationale").is_none());
        assert!(suggestion.get("flipTrigger").is_none());
    }
    let seeded_a71 = entries.iter().find(|e| e["annexACode"] == "A.7.1").unwrap();
    assert_eq!(
        seeded_a71["suggestedExclusion"],
        json!({
            "starterControlId": "physical-access",
            "starterControlTitle": "Physical access to sites"
        })
    );
    // Live draft linked controls include live evidenceDefined & readinessState.
    let a51 = entries.iter().find(|e| e["annexACode"] == "A.5.1").unwrap();
    assert!(a51["linkedControls"][0]["evidenceDefined"].is_boolean());
    assert!(a51["linkedControls"][0]["readinessState"].is_string());

    // Idempotent retry returns 200; divergent or cross-endpoint requestId returns 409 request_id_reused.
    let (status, replay) = req_json(
        &app,
        Method::POST,
        &format!("{ISO_SOA}/seed-from-adopted"),
        &editor,
        Some(seed_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["version"]["id"], v1_id);

    let (status, seed_cross_endpoint) = req_json(
        &app,
        Method::POST,
        ISO_SOA,
        &editor,
        Some(seed_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{seed_cross_endpoint}");
    assert_eq!(seed_cross_endpoint["error"], "request_id_reused");

    // No-op draft PUT (no title and empty entries) returns 400 without bumping revision or updatedBy.
    let (status, noop_put) = req_json(
        &app,
        Method::PUT,
        &format!("{ISO_SOA}/{v1_id}"),
        &approver,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "approver",
            "expectedRevision": 1,
            "entries": []
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{noop_put}");
    let (status, after_noop) = req_json(
        &app,
        Method::GET,
        &format!("{ISO_SOA}/{v1_id}"),
        &editor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after_noop}");
    assert_eq!(after_noop["version"]["revision"], 1);
    assert_eq!(after_noop["version"]["updatedByMemberId"], "editor");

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

    // A draft with no decided Annex A control (none excluded, no implementation status) is refused
    // with 400 iso27001_soa_no_decisions, even when adopted controls are already linked.
    let (status, undecided) = req_json(
        &app,
        Method::POST,
        &format!("{ISO_SOA}/{v1_id}/approve"),
        &approver,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "approver",
            "requestId": "approve-undecided",
            "expectedRevision": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{undecided}");
    assert_eq!(undecided["error"], "iso27001_soa_no_decisions");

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

    // Provide justification for A.7.1, mark A.5.1 implemented, and edit title to prove
    // post-edit requestId replay compares against the immutable creation digest.
    let (status, updated) = req_json(
        &app,
        Method::PUT,
        &format!("{ISO_SOA}/{v1_id}"),
        &editor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "editor",
            "expectedRevision": 2,
            "title": "FY2026 ISO 27001 SoA Revised",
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

    // Post-edit seed replay: original payload P1 -> 200; edited P2 or new P3 -> 409 request_id_reused.
    let (status, seed_post_edit_ok) = req_json(
        &app,
        Method::POST,
        &format!("{ISO_SOA}/seed-from-adopted"),
        &editor,
        Some(seed_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{seed_post_edit_ok}");
    assert_eq!(seed_post_edit_ok["version"]["id"], v1_id);
    assert_eq!(
        seed_post_edit_ok["version"]["title"],
        "FY2026 ISO 27001 SoA Revised"
    );
    for bad_title in ["FY2026 ISO 27001 SoA Revised", "Completely Different SoA"] {
        let (status, reused) = req_json(
            &app,
            Method::POST,
            &format!("{ISO_SOA}/seed-from-adopted"),
            &editor,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "editor",
                "requestId": "seed-v1",
                "title": bad_title
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{reused}");
        assert_eq!(reused["error"], "request_id_reused");
    }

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

    // Idempotent retry on approve returns 200 with identical digest; divergent note or flag -> 409.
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

    for divergent in [
        json!({
            "workspaceId": workspace,
            "memberId": "approver",
            "requestId": "approve-v1",
            "expectedRevision": 3,
            "approvalNote": "Divergent approval note."
        }),
        json!({
            "workspaceId": workspace,
            "memberId": "approver",
            "requestId": "approve-v1",
            "expectedRevision": 3,
            "approvalNote": "Approved for Stage 1 readiness.",
            "singleOperator": true
        }),
    ] {
        let (status, approve_reused) = req_json(
            &app,
            Method::POST,
            &format!("{ISO_SOA}/{v1_id}/approve"),
            &approver,
            Some(divergent),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{approve_reused}");
        assert_eq!(approve_reused["error"], "request_id_reused");
    }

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
            "title": "Attempt to edit approved v1",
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

    // Create v2 draft copied from v1, edit title & exclude A.8.30, test post-edit replay,
    // and approve with singleOperator.
    let create_v2_body = json!({
        "workspaceId": workspace,
        "memberId": "editor",
        "requestId": "create-v2",
        "title": "FY2026 ISO 27001 SoA v2",
        "copyFromVersionId": v1_id
    });
    let (status, v2_draft) = req_json(
        &app,
        Method::POST,
        ISO_SOA,
        &editor,
        Some(create_v2_body.clone()),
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
            "title": "FY2026 ISO 27001 SoA v2 Revised",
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

    // Post-edit create replay: original P1 -> 200; edited P2, new P3, or seed cross-endpoint -> 409.
    let (status, create_post_edit_ok) =
        req_json(&app, Method::POST, ISO_SOA, &editor, Some(create_v2_body)).await;
    assert_eq!(status, StatusCode::OK, "{create_post_edit_ok}");
    assert_eq!(create_post_edit_ok["version"]["id"], v2_id);
    assert_eq!(
        create_post_edit_ok["version"]["title"],
        "FY2026 ISO 27001 SoA v2 Revised"
    );
    for bad_title in ["FY2026 ISO 27001 SoA v2 Revised", "Brand New v2 Title"] {
        let (status, reused) = req_json(
            &app,
            Method::POST,
            ISO_SOA,
            &editor,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "editor",
                "requestId": "create-v2",
                "title": bad_title,
                "copyFromVersionId": v1_id
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{reused}");
        assert_eq!(reused["error"], "request_id_reused");
    }
    let (status, cross_seed) = req_json(
        &app,
        Method::POST,
        &format!("{ISO_SOA}/seed-from-adopted"),
        &editor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "editor",
            "requestId": "create-v2",
            "title": "FY2026 ISO 27001 SoA v2"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{cross_seed}");
    assert_eq!(cross_seed["error"], "request_id_reused");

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

    // DueSoonWindow threads into SoA draft enrichment: a control with current manual evidence plus
    // a required monthly periodic document pinned 15 days ago reads "current" without a window and
    // "due_soon" with DueSoonWindow(30).
    let today = db_today(&pool).await;
    let fifteen_days_ago = today.checked_sub_days(Days::new(15)).unwrap();
    let (status, due_ctrl) = req_json(
        &app,
        Method::POST,
        CONTROLS,
        &editor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "editor",
            "requestId": "due-soon-ctrl",
            "title": "Monthly Periodic Review Control",
            "objective": "Run monthly periodic evidence reviews.",
            "scope": "ISMS",
            "ownerMemberId": "editor",
            "applicability": "applicable",
            "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{due_ctrl}");
    let due_ctrl_id = due_ctrl["control"]["id"].as_str().unwrap().to_owned();
    let due_ctrl_i64: i64 = due_ctrl_id.parse().unwrap();
    let (status, due_me) = req_json(
        &app,
        Method::POST,
        &format!("{CONTROLS}/{due_ctrl_id}/manual-evidence"),
        &editor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "editor",
            "requestId": "due-soon-me",
            "expectedRevision": 1,
            "title": "Current manual evidence",
            "documentReference": "DUE-2026",
            "documentDigest": format!("sha256:{}", "e".repeat(64)),
            "evidenceOn": today
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{due_me}");

    let doc_digest = "a".repeat(64);
    let doc_id: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_documents
            (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
         VALUES ($1, 'Monthly Review Record', 'internal', 'editor', 'editor', 'due-doc')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO evidence_document_versions
            (workspace_id, document_id, version, content_digest, size_bytes, content_type,
             file_name, uploaded_by_member_id, request_id)
         VALUES ($1, $2, 1, $3, 128, 'application/pdf', 'review.pdf', 'editor', 'due-doc-v1')",
    )
    .bind(&workspace)
    .bind(doc_id)
    .bind(&doc_digest)
    .execute(&pool)
    .await
    .unwrap();
    let pin_id: i64 = sqlx::query_scalar(
        "INSERT INTO control_document_pins
            (workspace_id, control_id, control_revision, document_id, document_version,
             content_digest, evidence_on, pinned_by_member_id, request_id)
         VALUES ($1, $2, 1, $3, 1, $4, $5, 'editor', 'due-doc-pin')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(due_ctrl_i64)
    .bind(doc_id)
    .bind(&doc_digest)
    .bind(fifteen_days_ago)
    .fetch_one(&pool)
    .await
    .unwrap();
    let item_id: i64 = sqlx::query_scalar(
        "INSERT INTO control_evidence_items
            (workspace_id, control_id, created_by_member_id, request_id)
         VALUES ($1, $2, 'editor', 'due-item')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(due_ctrl_i64)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_evidence_item_revisions
            (workspace_id, item_id, revision, definition, status, revised_by_member_id, request_id)
         VALUES ($1, $2, 1, $3, 'active', 'editor', 'due-item-r1')",
    )
    .bind(&workspace)
    .bind(item_id)
    .bind(json!({
        "name": "Monthly Review Log",
        "description": "Monthly evidence review log.",
        "type": "document",
        "cadence": "periodic",
        "interval": "monthly",
        "providingRole": "Security",
        "need": "required"
    }))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_evidence_item_documents
            (workspace_id, item_id, control_id, pin_id, document_id, document_version,
             content_digest, linked_by_member_id)
         VALUES ($1, $2, $3, $4, $5, 1, $6, 'editor')",
    )
    .bind(&workspace)
    .bind(item_id)
    .bind(due_ctrl_i64)
    .bind(pin_id)
    .bind(doc_id)
    .bind(&doc_digest)
    .execute(&pool)
    .await
    .unwrap();

    let (status, v3_draft) = req_json(
        &app,
        Method::POST,
        ISO_SOA,
        &editor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "editor",
            "requestId": "create-v3-due",
            "title": "DueSoonWindow Draft"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{v3_draft}");
    let v3_id = v3_draft["version"]["id"].as_str().unwrap().to_owned();
    let (status, _) = req_json(
        &app,
        Method::PUT,
        &format!("{ISO_SOA}/{v3_id}"),
        &editor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "editor",
            "expectedRevision": 1,
            "entries": [{
                "annexACode": "A.5.2",
                "applicable": true,
                "linkedControlIds": [due_ctrl_id]
            }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, without_window) = req_json(
        &app,
        Method::GET,
        &format!("{ISO_SOA}/{v3_id}"),
        &editor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{without_window}");
    let a52_no_win = without_window["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["annexACode"] == "A.5.2")
        .unwrap();
    let ctrl_no_win = a52_no_win["linkedControls"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["controlId"] == due_ctrl_id)
        .unwrap();
    assert_eq!(ctrl_no_win["readinessState"], "current");

    let app_due_soon = test_app(&pool).layer(axum::Extension(crate::config::DueSoonWindow::of(30)));
    let (status, with_window) = req_json(
        &app_due_soon,
        Method::GET,
        &format!("{ISO_SOA}/{v3_id}"),
        &editor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{with_window}");
    let a52_win = with_window["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["annexACode"] == "A.5.2")
        .unwrap();
    let ctrl_win = a52_win["linkedControls"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["controlId"] == due_ctrl_id)
        .unwrap();
    assert_eq!(ctrl_win["readinessState"], "due_soon");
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

    // Link ctrl to R1 and attach valid 2022 (A.5.17), legacy 2013 (A.6.1), invalid 2022 (A.6.99),
    // and custom 2013 pack mapping (A.5.1) -> frozen snapshot keeps ONLY canonical 2022 codes.
    let ctrl_i64: i64 = ctrl_id.parse().unwrap();
    for (edition, code) in [("2013", "A.6.1"), ("2022", "A.6.99"), ("2022", "A.5.17")] {
        sqlx::query(
            "INSERT INTO control_framework_references
                (workspace_id, control_id, control_revision, framework, edition, reference_code,
                 mapped_by_member_id)
             VALUES ($1, $2, 1, 'iso27001', $3, $4, 'operator')",
        )
        .bind(&workspace)
        .bind(ctrl_i64)
        .bind(edition)
        .bind(code)
        .execute(&pool)
        .await
        .unwrap();
    }
    let (status, imported_2013) = req_json(
        &app,
        Method::POST,
        "/api/framework-packs/imports",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "import-iso-2013-snap",
            "format": "csv",
            "content": "identifier,title,parent\nA.5.1,Legacy 2013 policy,\n",
            "framework": "iso-iec-27001",
            "name": "Legacy ISO 27001:2013",
            "edition": "2013",
            "sourceNote": "Legacy pack",
            "licenceNote": "Internal"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported_2013}");
    let (status, _) = req_json(
        &app,
        Method::POST,
        "/api/framework-packs/custom/iso-iec-27001/2013/mappings",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "map-2013-snap",
            "requirementIdentifier": "A.5.1",
            "controlId": ctrl_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = req_json(
        &app,
        Method::POST,
        &format!("{RISKS}/{r1_id}/treatment-controls"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRiskRevision": 1,
            "controlId": ctrl_id,
            "controlRevision": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Add overdue treatment plan item T1 on R1.
    let item1_body = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "requestId": "item-1",
        "title": "Enforce hardware keys for admins",
        "description": "Require FIDO2 keys on all privileged accounts.",
        "ownerMemberId": "operator",
        "dueOn": yesterday,
        "controlId": ctrl_id
    });
    let (status, t1) = req_json(
        &app,
        Method::POST,
        &format!("{RISKS}/{r1_id}/treatment-items"),
        &operator,
        Some(item1_body.clone()),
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

    // Propose and withdraw an acceptance on R2 -> risk_accepted_unapproved gap stays open and
    // names "acceptance withdrawn".
    let (status, withdrawn_proposal) = req_json(
        &app,
        Method::POST,
        &format!("{RISKS}/{r2_id}/acceptances"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "prop-r2-withdraw",
            "expectedRevision": 1,
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Draft proposal to be withdrawn.",
            "reviewOn": next_month
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{withdrawn_proposal}");
    let withdrawn_acc_id = withdrawn_proposal["risk"]["acceptance"]["id"]
        .as_str()
        .unwrap();
    let (status, withdrawn_resp) = req_json(
        &app,
        Method::POST,
        &format!("{RISKS}/{r2_id}/acceptances/{withdrawn_acc_id}/withdraw"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "withdraw-r2"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{withdrawn_resp}");
    let (status, readiness_withdrawn) =
        req_json(&app, Method::GET, ISO_READINESS, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{readiness_withdrawn}");
    assert_eq!(
        readiness_withdrawn["riskSummary"]["acceptedWithoutApprovalCount"],
        1
    );
    let withdrawn_gap = readiness_withdrawn["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["kind"] == "risk_accepted_unapproved" && g["targetId"] == r2_id)
        .expect("withdrawn acceptance must keep risk_accepted_unapproved gap");
    assert!(
        withdrawn_gap["detail"]
            .as_str()
            .unwrap()
            .contains("acceptance withdrawn"),
        "expected 'acceptance withdrawn' in gap detail: {withdrawn_gap}"
    );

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
    let snap1_body = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "requestId": "snap-1",
        "title": "Q4 Pre-Audit Risk Snapshot",
        "notes": "Frozen before Stage 1 audit."
    });
    let (status, snap_created) = req_json(
        &app,
        Method::POST,
        RISK_SNAPSHOTS,
        &operator,
        Some(snap1_body.clone()),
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

    // Snapshot idempotent replay returns 200; divergent title/notes -> 409 request_id_reused.
    let (status, snap_replay) = req_json(
        &app,
        Method::POST,
        RISK_SNAPSHOTS,
        &operator,
        Some(snap1_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{snap_replay}");
    assert_eq!(snap_replay["snapshot"]["id"], s1_id);
    for divergent_snap in [
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "snap-1",
            "title": "Different Snapshot Title",
            "notes": "Frozen before Stage 1 audit."
        }),
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "snap-1",
            "title": "Q4 Pre-Audit Risk Snapshot",
            "notes": "Different snapshot notes."
        }),
    ] {
        let (status, snap_reused) = req_json(
            &app,
            Method::POST,
            RISK_SNAPSHOTS,
            &operator,
            Some(divergent_snap),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{snap_reused}");
        assert_eq!(snap_reused["error"], "request_id_reused");
    }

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

    // Post-edit treatment item replay: original P1 -> 200; edited P2 or new P3 -> 409 request_id_reused.
    let (status, item1_replay) = req_json(
        &app,
        Method::POST,
        &format!("{RISKS}/{r1_id}/treatment-items"),
        &operator,
        Some(item1_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{item1_replay}");
    assert_eq!(item1_replay["item"]["id"], t1_id);
    assert_eq!(item1_replay["item"]["status"], "completed");
    for bad_item in [
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "item-1",
            "title": "Enforce hardware keys for admins",
            "ownerMemberId": "operator",
            "dueOn": yesterday,
            "status": "completed",
            "controlId": ctrl_id
        }),
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "item-1",
            "title": "Brand new treatment item",
            "ownerMemberId": "operator",
            "dueOn": yesterday,
            "controlId": ctrl_id
        }),
    ] {
        let (status, item_reused) = req_json(
            &app,
            Method::POST,
            &format!("{RISKS}/{r1_id}/treatment-items"),
            &operator,
            Some(bad_item),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{item_reused}");
        assert_eq!(item_reused["error"], "request_id_reused");
    }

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
    // Strict 2022 + canonical 93 Annex A filter: 2013 (A.6.1, A.5.1) and invalid A.6.99 excluded!
    assert_eq!(
        frozen_r1["linkedControls"][0]["annexACitations"],
        json!(["A.5.17"])
    );

    // Direct SHA-256 recomputation over reviewer-stripped snapshot matches contentDigest.
    let mut s1_parsed: RiskAssessmentSnapshot =
        serde_json::from_value(s1_after["snapshot"].clone()).unwrap();
    people::as_seen_by(Role::Reviewer, std::iter::once(&mut s1_parsed));
    assert_eq!(recompute_snapshot_digest(&s1_parsed), s1_digest);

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

    // Same-day contentDigest invariance across member deactivation: capture before & after
    // deactivating a risk owner -> active flips from true to false while contentDigest stays equal!
    let _deact_owner = sign_in(&pool, &app, &workspace, "deact-owner", Role::Operator).await;
    let (status, r3) = req_json(
        &app,
        Method::POST,
        RISKS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "risk-deact-owner",
            "title": "Deactivated owner digest invariance risk",
            "riskStatement": "Owner leaves workspace between same-day captures.",
            "ownerMemberId": "deact-owner",
            "likelihood": "low",
            "impact": "medium"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r3}");
    let r3_id = r3["risk"]["id"].as_str().unwrap().to_owned();

    let (status, snap_before) = req_json(
        &app,
        Method::POST,
        RISK_SNAPSHOTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "snap-deact-before",
            "title": "Deactivation Invariance Snapshot",
            "notes": "Captured before deactivation."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{snap_before}");
    let before_r3 = snap_before["snapshot"]["risks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["riskId"] == r3_id)
        .unwrap();
    assert_eq!(before_r3["owner"]["active"], true);

    sqlx::query("DELETE FROM workspace_members WHERE workspace_id = $1 AND member_id = $2")
        .bind(&workspace)
        .bind("deact-owner")
        .execute(&pool)
        .await
        .unwrap();

    let (status, snap_after) = req_json(
        &app,
        Method::POST,
        RISK_SNAPSHOTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "snap-deact-after",
            "title": "Deactivation Invariance Snapshot",
            "notes": "Captured before deactivation."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{snap_after}");
    let after_r3 = snap_after["snapshot"]["risks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["riskId"] == r3_id)
        .unwrap();
    assert_eq!(after_r3["owner"]["active"], false);
    assert_eq!(
        snap_before["snapshot"]["contentDigest"],
        snap_after["snapshot"]["contentDigest"]
    );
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
    let obj_body = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "requestId": "obj-1",
        "title": "Zero overdue high-severity vulnerabilities",
        "description": "Remediate all high-severity issues within 30 days.",
        "measurementMethod": "Monthly vulnerability register SLA audit.",
        "targetOn": target,
        "ownerMemberId": "operator"
    });
    let (status, obj) = req_json(
        &app,
        Method::POST,
        ISO_OBJECTIVES,
        &operator,
        Some(obj_body.clone()),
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

    // Post-edit objective replay: original P1 -> 200; edited P2 (status: "met") or new P3 -> 409.
    let (status, obj_replay) = req_json(
        &app,
        Method::POST,
        ISO_OBJECTIVES,
        &operator,
        Some(obj_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{obj_replay}");
    assert_eq!(obj_replay["objective"]["id"], obj_id);
    assert_eq!(obj_replay["objective"]["status"], "met");
    assert_eq!(obj_replay["objective"]["revision"], 2);
    for bad_obj in [
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "obj-1",
            "title": "Zero overdue high-severity vulnerabilities",
            "description": "Remediate all high-severity issues within 30 days.",
            "measurementMethod": "Monthly vulnerability register SLA audit.",
            "targetOn": target,
            "ownerMemberId": "operator",
            "status": "met"
        }),
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "obj-1",
            "title": "Brand new objective title",
            "description": "Remediate all high-severity issues within 30 days.",
            "measurementMethod": "Monthly vulnerability register SLA audit.",
            "targetOn": target,
            "ownerMemberId": "operator"
        }),
    ] {
        let (status, obj_reused) =
            req_json(&app, Method::POST, ISO_OBJECTIVES, &operator, Some(bad_obj)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{obj_reused}");
        assert_eq!(obj_reused["error"], "request_id_reused");
    }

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
    assert_eq!(metric("5", "role_operators"), 2);
    let clause5_keys: Vec<&str> = clauses.iter().find(|c| c["clause"] == "5").unwrap()["metrics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["key"].as_str().unwrap())
        .collect();
    for obsolete in [
        "compliance_managers",
        "administrators",
        "control_owners",
        "contributors",
    ] {
        assert!(!clause5_keys.contains(&obsolete), "{clause5_keys:?}");
    }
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

    // Extend traceability assertions to cover all 4 traceGaps, strict 2022 / canonical Annex A
    // validation (355-4), and every canonical standing / evidenceDefined edge case (355-2).
    let yesterday = today.checked_sub_days(Days::new(1)).unwrap();
    let ten_days_ago = today.checked_sub_days(Days::new(10)).unwrap();
    let sixty_days_ago = today.checked_sub_days(Days::new(60)).unwrap();

    // 1. Mitigate risk with zero linked controls -> no_linked_control.
    let (status, r_nolink) = req_json(
        &app,
        Method::POST,
        RISKS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "trace-r-nolink",
            "title": "Unlinked mitigate risk",
            "riskStatement": "No control linked yet.",
            "ownerMemberId": "operator",
            "likelihood": "medium",
            "impact": "medium",
            "treatment": { "strategy": "mitigate", "rationale": "Pending control." }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r_nolink}");
    let r_nolink_id = r_nolink["risk"]["id"].as_str().unwrap().to_owned();

    // Helper for creating a control + linked mitigate risk for each traceability edge case.
    let make_case = |req_tag: &'static str, applicability: &'static str| {
        let app = app.clone();
        let workspace = workspace.clone();
        let operator = operator.clone();
        async move {
            let mut ctrl_body = json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": format!("trace-ctrl-{req_tag}"),
                "title": format!("Trace Control {req_tag}"),
                "objective": "Traceability standing verification.",
                "scope": "Production",
                "ownerMemberId": "operator",
                "applicability": applicability,
                "nextReviewOn": "2027-06-01"
            });
            if applicability == "excluded" {
                ctrl_body["applicabilityRationale"] = json!("Excluded for traceability test.");
            }
            let (s, ctrl) =
                req_json(&app, Method::POST, CONTROLS, &operator, Some(ctrl_body)).await;
            assert_eq!(s, StatusCode::CREATED, "{ctrl}");
            let cid = ctrl["control"]["id"].as_str().unwrap().to_owned();

            let (s, risk) = req_json(
                &app,
                Method::POST,
                RISKS,
                &operator,
                Some(json!({
                    "workspaceId": workspace,
                    "memberId": "operator",
                    "requestId": format!("trace-risk-{req_tag}"),
                    "title": format!("Trace Risk {req_tag}"),
                    "riskStatement": "Traceability case.",
                    "ownerMemberId": "operator",
                    "likelihood": "medium",
                    "impact": "medium",
                    "treatment": { "strategy": "mitigate", "rationale": "Mitigate." }
                })),
            )
            .await;
            assert_eq!(s, StatusCode::CREATED, "{risk}");
            let rid = risk["risk"]["id"].as_str().unwrap().to_owned();

            let (s, link) = req_json(
                &app,
                Method::POST,
                &format!("{RISKS}/{rid}/treatment-controls"),
                &operator,
                Some(json!({
                    "workspaceId": workspace,
                    "memberId": "operator",
                    "expectedRiskRevision": 1,
                    "controlId": cid,
                    "controlRevision": 1
                })),
            )
            .await;
            assert_eq!(s, StatusCode::CREATED, "{link}");
            (rid, cid)
        }
    };

    // 2. Legacy 2013 ref, invalid 2022 code A.6.99, and custom 2013 pack mapping -> rejected!
    let (r_bad_refs, c_bad_refs) = make_case("bad-refs", "applicable").await;
    let c_bad_refs_i64: i64 = c_bad_refs.parse().unwrap();
    for (edition, code) in [("2013", "A.6.1"), ("2022", "A.6.99")] {
        sqlx::query(
            "INSERT INTO control_framework_references
                (workspace_id, control_id, control_revision, framework, edition, reference_code,
                 mapped_by_member_id)
             VALUES ($1, $2, 1, 'iso27001', $3, $4, 'operator')",
        )
        .bind(&workspace)
        .bind(c_bad_refs_i64)
        .bind(edition)
        .bind(code)
        .execute(&pool)
        .await
        .unwrap();
    }
    let (s, imp_2013) = req_json(
        &app,
        Method::POST,
        "/api/framework-packs/imports",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "import-trace-2013",
            "format": "csv",
            "content": "identifier,title,parent\nA.5.1,Legacy 2013 policy,\n",
            "framework": "iso-iec-27001",
            "name": "Legacy ISO 27001:2013",
            "edition": "2013",
            "sourceNote": "Legacy pack",
            "licenceNote": "Internal"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{imp_2013}");
    let (s, map_2013) = req_json(
        &app,
        Method::POST,
        "/api/framework-packs/custom/iso-iec-27001/2013/mappings",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "map-trace-2013",
            "requirementIdentifier": "A.5.1",
            "controlId": c_bad_refs
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{map_2013}");

    // 3. Stale not_reported custom-rule passed check -> check_not_passing fires (evidence itself is current).
    let (r_not_reported, c_not_reported) = make_case("not-reported", "applicable").await;
    let c_not_reported_i64: i64 = c_not_reported.parse().unwrap();
    sqlx::query(
        "INSERT INTO custom_rules
            (workspace_id, id, title, description, passes_when, fails_when, cadence_hours,
             created_by_member_id, request_id)
         VALUES ($1, 'custom.stale-rule', 'Stale rule', 'Checks cadence.', 'Fresh.', 'Stale.',
                 1, 'operator', 'cr-stale')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let tok_pub = hex_lower(Sha256::digest(workspace.as_bytes()))[..16].to_owned();
    let tok_id: i64 = sqlx::query_scalar(
        "INSERT INTO api_tokens
            (workspace_id, public_id, secret_digest, name, scopes, created_by_member_id,
             expires_at, request_id)
         VALUES ($1, $2, $3, 'Trace token', ARRAY['push_custom_results'], 'operator',
                 statement_timestamp() + interval '1 day', 'tok-stale')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(&tok_pub)
    .bind([7u8; 32].as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    let nr_digest = format!("sha256:{}", "1".repeat(64));
    sqlx::query(
        "INSERT INTO checks
            (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-not-reported', 'Stale custom check', 'Custom check.', 'org/app',
                 statement_timestamp() - interval '48 hours', 'passed', 'custom.stale-rule')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO custom_rule_results
            (workspace_id, check_id, rule_id, api_token_id, idempotency_key, request_digest,
             subject, reported_outcome, observed_at, coverage)
         VALUES ($1, 'chk-not-reported', 'custom.stale-rule', $2, 'nr-key-1', $3,
                 'org/app', 'passed', statement_timestamp() - interval '48 hours', 'complete')",
    )
    .bind(&workspace)
    .bind(tok_id)
    .bind([8u8; 32].as_slice())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO review_evidence_receipts
            (workspace_id, check_id, evidence_revision_digest, evidence)
         VALUES ($1, 'chk-not-reported', $2,
                 jsonb_build_object('title', 'Stale custom check', 'status', 'passed'))",
    )
    .bind(&workspace)
    .bind(&nr_digest)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_evidence_links
            (workspace_id, control_id, control_revision, check_id, evidence_revision_digest,
             check_title, result, checked_at, linked_by_member_id)
         VALUES ($1, $2, 1, 'chk-not-reported', $3, 'Stale custom check', 'passed',
                 statement_timestamp() - interval '48 hours', 'operator')",
    )
    .bind(&workspace)
    .bind(c_not_reported_i64)
    .bind(&nr_digest)
    .execute(&pool)
    .await
    .unwrap();

    // 4. Expired manual evidence (valid_until < today) -> missing_evidence fires.
    let (r_expired_me, c_expired_me) = make_case("expired-me", "applicable").await;
    let (s, exp_me) = req_json(
        &app,
        Method::POST,
        &format!("{CONTROLS}/{c_expired_me}/manual-evidence"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "me-expired",
            "expectedRevision": 1,
            "title": "Expired manual sample",
            "documentReference": "EXP-2026",
            "documentDigest": format!("sha256:{}", "2".repeat(64)),
            "evidenceOn": ten_days_ago,
            "validUntil": yesterday
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{exp_me}");

    // 5. Stale required evidence item behind current manual evidence & pinned doc -> missing_evidence fires.
    let (r_stale_item, c_stale_item) = make_case("stale-item", "applicable").await;
    let c_stale_item_i64: i64 = c_stale_item.parse().unwrap();
    let (s, _) = req_json(
        &app,
        Method::POST,
        &format!("{CONTROLS}/{c_stale_item}/manual-evidence"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "me-masked-stale",
            "expectedRevision": 1,
            "title": "Current manual evidence",
            "documentReference": "CUR-2026",
            "documentDigest": format!("sha256:{}", "3".repeat(64)),
            "evidenceOn": today
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let stale_doc_digest = "4".repeat(64);
    let stale_doc_id: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_documents
            (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
         VALUES ($1, 'Old Monthly Log', 'internal', 'operator', 'operator', 'trace-stale-doc')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO evidence_document_versions
            (workspace_id, document_id, version, content_digest, size_bytes, content_type,
             file_name, uploaded_by_member_id, request_id)
         VALUES ($1, $2, 1, $3, 64, 'application/pdf', 'old.pdf', 'operator', 'trace-stale-doc-v1')",
    )
    .bind(&workspace)
    .bind(stale_doc_id)
    .bind(&stale_doc_digest)
    .execute(&pool)
    .await
    .unwrap();
    let stale_pin_id: i64 = sqlx::query_scalar(
        "INSERT INTO control_document_pins
            (workspace_id, control_id, control_revision, document_id, document_version,
             content_digest, evidence_on, pinned_by_member_id, request_id)
         VALUES ($1, $2, 1, $3, 1, $4, $5, 'operator', 'trace-stale-pin')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(c_stale_item_i64)
    .bind(stale_doc_id)
    .bind(&stale_doc_digest)
    .bind(sixty_days_ago)
    .fetch_one(&pool)
    .await
    .unwrap();
    let stale_item_id: i64 = sqlx::query_scalar(
        "INSERT INTO control_evidence_items
            (workspace_id, control_id, created_by_member_id, request_id)
         VALUES ($1, $2, 'operator', 'trace-stale-item')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(c_stale_item_i64)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_evidence_item_revisions
            (workspace_id, item_id, revision, definition, status, revised_by_member_id, request_id)
         VALUES ($1, $2, 1, $3, 'active', 'operator', 'trace-stale-item-r1')",
    )
    .bind(&workspace)
    .bind(stale_item_id)
    .bind(json!({
        "name": "Monthly Review",
        "description": "Monthly evidence review.",
        "type": "document",
        "cadence": "periodic",
        "interval": "monthly",
        "providingRole": "Security",
        "need": "required"
    }))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_evidence_item_documents
            (workspace_id, item_id, control_id, pin_id, document_id, document_version,
             content_digest, linked_by_member_id)
         VALUES ($1, $2, $3, $4, $5, 1, $6, 'operator')",
    )
    .bind(&workspace)
    .bind(stale_item_id)
    .bind(c_stale_item_i64)
    .bind(stale_pin_id)
    .bind(stale_doc_id)
    .bind(&stale_doc_digest)
    .execute(&pool)
    .await
    .unwrap();

    // 6. Active suggested-only evidence item with NeverProvided freshness -> evidenceDefined=true, missing_evidence!
    let (r_suggested, c_suggested) = make_case("suggested-only", "applicable").await;
    let c_suggested_i64: i64 = c_suggested.parse().unwrap();
    let sug_item_id: i64 = sqlx::query_scalar(
        "INSERT INTO control_evidence_items
            (workspace_id, control_id, created_by_member_id, request_id)
         VALUES ($1, $2, 'operator', 'trace-sug-item')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(c_suggested_i64)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_evidence_item_revisions
            (workspace_id, item_id, revision, definition, status, revised_by_member_id, request_id)
         VALUES ($1, $2, 1, $3, 'active', 'operator', 'trace-sug-item-r1')",
    )
    .bind(&workspace)
    .bind(sug_item_id)
    .bind(json!({
        "name": "Optional Architecture Note",
        "description": "Suggested supplementary note.",
        "type": "document",
        "cadence": "kept_current",
        "providingRole": "Engineering",
        "need": "suggested"
    }))
    .execute(&pool)
    .await
    .unwrap();

    // 7. Unmapped control with ONLY a not_applicable pinned check -> evidenceDefined=false & missing_evidence!
    let (r_na_check, c_na_check) = make_case("na-check", "applicable").await;
    let c_na_check_i64: i64 = c_na_check.parse().unwrap();
    let na_digest = format!("sha256:{}", "5".repeat(64));
    sqlx::query(
        "INSERT INTO checks
            (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-na-only', 'N/A check', 'Not applicable.', 'org/app',
                 statement_timestamp(), 'not_applicable', 'github.na-check')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO review_evidence_receipts
            (workspace_id, check_id, evidence_revision_digest, evidence)
         VALUES ($1, 'chk-na-only', $2,
                 jsonb_build_object('title', 'N/A check', 'status', 'not_applicable'))",
    )
    .bind(&workspace)
    .bind(&na_digest)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_evidence_links
            (workspace_id, control_id, control_revision, check_id, evidence_revision_digest,
             check_title, result, checked_at, linked_by_member_id)
         VALUES ($1, $2, 1, 'chk-na-only', $3, 'N/A check', 'not_applicable',
                 statement_timestamp(), 'operator')",
    )
    .bind(&workspace)
    .bind(c_na_check_i64)
    .bind(&na_digest)
    .execute(&pool)
    .await
    .unwrap();

    // 8. Excluded control with no evidence -> evidenceDefined=true & missing_evidence!
    let (r_excluded, _c_excluded) = make_case("excluded-ctrl", "excluded").await;

    // 9. Passed restore drill -> evidenceDefined=true & NO missing_evidence!
    let (r_drill, c_drill) = make_case("restore-drill", "applicable").await;
    let c_drill_i64: i64 = c_drill.parse().unwrap();
    let drill_id: i64 = sqlx::query_scalar(
        "INSERT INTO restore_drills
            (workspace_id, request_id, performed_by_member_id, performed_at, source_backup_digest,
             verify_recovery_passed, verify_recovery_report, duration_seconds)
         VALUES ($1, 'trace-drill-1', 'operator', statement_timestamp(), $2, true,
                 jsonb_build_object('ok', true), 45)
         RETURNING id",
    )
    .bind(&workspace)
    .bind("6".repeat(64))
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_restore_drill_links
            (workspace_id, control_id, control_revision, restore_drill_id, attached_by_member_id)
         VALUES ($1, $2, 1, $3, 'operator')",
    )
    .bind(&workspace)
    .bind(c_drill_i64)
    .bind(drill_id)
    .execute(&pool)
    .await
    .unwrap();

    let (status, r_all) = req_json(&app, Method::GET, ISO_READINESS, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{r_all}");
    let all_trace = r_all["traceability"].as_array().unwrap();
    let find_trace = |rid: &str| -> &Value {
        all_trace
            .iter()
            .find(|row| row["riskId"] == rid)
            .unwrap_or_else(|| panic!("missing traceability row for risk {rid}"))
    };
    fn trace_gaps(row: &Value) -> Vec<&str> {
        row["traceGaps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g.as_str().unwrap())
            .collect()
    }

    assert_eq!(
        trace_gaps(find_trace(&r_nolink_id)),
        vec!["no_linked_control"]
    );

    let bad_refs_row = find_trace(&r_bad_refs);
    assert_eq!(bad_refs_row["controls"][0]["annexACodes"], json!([]));
    let bad_refs_gaps = trace_gaps(bad_refs_row);
    assert!(bad_refs_gaps.contains(&"missing_annex_a_reference"));
    assert!(bad_refs_gaps.contains(&"missing_in_force_policy"));
    assert!(bad_refs_gaps.contains(&"missing_evidence"));

    let nr_row = find_trace(&r_not_reported);
    assert_eq!(nr_row["controls"][0]["evidenceDefined"], true);
    assert!(!trace_gaps(nr_row).contains(&"missing_evidence"));
    assert!(trace_gaps(nr_row).contains(&"check_not_passing"));

    let exp_row = find_trace(&r_expired_me);
    assert!(trace_gaps(exp_row).contains(&"missing_evidence"));

    let stale_row = find_trace(&r_stale_item);
    assert!(trace_gaps(stale_row).contains(&"missing_evidence"));

    let sug_row = find_trace(&r_suggested);
    assert_eq!(sug_row["controls"][0]["evidenceDefined"], true);
    assert!(trace_gaps(sug_row).contains(&"missing_evidence"));

    let na_row = find_trace(&r_na_check);
    assert_eq!(na_row["controls"][0]["evidenceDefined"], false);
    assert!(trace_gaps(na_row).contains(&"missing_evidence"));

    let excl_row = find_trace(&r_excluded);
    assert_eq!(excl_row["controls"][0]["evidenceDefined"], true);
    assert!(trace_gaps(excl_row).contains(&"missing_evidence"));

    let drill_row = find_trace(&r_drill);
    assert_eq!(drill_row["controls"][0]["evidenceDefined"], true);
    assert!(!trace_gaps(drill_row).contains(&"missing_evidence"));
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
    // All 85 adopted ISO starter controls have shipped evidence items -> evidenceNotDefinedCount == 0.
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

    // Add controls for the remaining 2 of 8 IsmsGapKind values:
    // - annex_a_evidence_missing_or_stale (active required item with no document)
    // - annex_a_check_failed (pinned failed check)
    let (status, stale_doc_ctrl) = req_json(
        &app,
        Method::POST,
        CONTROLS,
        &op,
        Some(json!({
            "workspaceId": ws, "memberId": "operator", "requestId": "zeta-stale-doc",
            "title": "Zeta Missing Required Document Control", "objective": "Collect required docs.",
            "scope": "Org", "ownerMemberId": "operator",
            "applicability": "applicable", "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{stale_doc_ctrl}");
    let stale_doc_ctrl_id = stale_doc_ctrl["control"]["id"].as_str().unwrap().to_owned();
    let stale_doc_ctrl_i64: i64 = stale_doc_ctrl_id.parse().unwrap();
    assert_eq!(
        req_json(
            &app,
            Method::POST,
            &format!("{ISO_PACK}/mappings"),
            &op,
            Some(json!({
                "workspaceId": ws, "memberId": "operator", "requestId": "map-a54-stale",
                "requirementIdentifier": "A.5.4", "controlId": stale_doc_ctrl_id
            })),
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let gap_item_id: i64 = sqlx::query_scalar(
        "INSERT INTO control_evidence_items
            (workspace_id, control_id, created_by_member_id, request_id)
         VALUES ($1, $2, 'operator', 'gap-req-item')
         RETURNING id",
    )
    .bind(&ws)
    .bind(stale_doc_ctrl_i64)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_evidence_item_revisions
            (workspace_id, item_id, revision, definition, status, revised_by_member_id, request_id)
         VALUES ($1, $2, 1, $3, 'active', 'operator', 'gap-req-item-r1')",
    )
    .bind(&ws)
    .bind(gap_item_id)
    .bind(json!({
        "name": "Required Security Sign-off",
        "description": "Signed annual management confirmation.",
        "type": "document",
        "cadence": "kept_current",
        "providingRole": "Security",
        "need": "required"
    }))
    .execute(&pool)
    .await
    .unwrap();

    let (status, failed_chk_ctrl) = req_json(
        &app,
        Method::POST,
        CONTROLS,
        &op,
        Some(json!({
            "workspaceId": ws, "memberId": "operator", "requestId": "zeta-failed-chk",
            "title": "Zeta Failed Check Control", "objective": "Pass automated checks.",
            "scope": "Org", "ownerMemberId": "operator",
            "applicability": "applicable", "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{failed_chk_ctrl}");
    let failed_chk_ctrl_id = failed_chk_ctrl["control"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let failed_chk_ctrl_i64: i64 = failed_chk_ctrl_id.parse().unwrap();
    assert_eq!(
        req_json(
            &app,
            Method::POST,
            &format!("{ISO_PACK}/mappings"),
            &op,
            Some(json!({
                "workspaceId": ws, "memberId": "operator", "requestId": "map-a55-fail",
                "requirementIdentifier": "A.5.5", "controlId": failed_chk_ctrl_id
            })),
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let fail_digest = format!("sha256:{}", "9".repeat(64));
    sqlx::query(
        "INSERT INTO checks
            (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-gap-fail', 'Branch protection check', 'Checks branch rules.',
                 'org/app', statement_timestamp(), 'failed', 'github.branch-protection')",
    )
    .bind(&ws)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO review_evidence_receipts
            (workspace_id, check_id, evidence_revision_digest, evidence)
         VALUES ($1, 'chk-gap-fail', $2,
                 jsonb_build_object('title', 'Branch protection check', 'status', 'failed'))",
    )
    .bind(&ws)
    .bind(&fail_digest)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_evidence_links
            (workspace_id, control_id, control_revision, check_id, evidence_revision_digest,
             check_title, result, checked_at, linked_by_member_id)
         VALUES ($1, $2, 1, 'chk-gap-fail', $3, 'Branch protection check', 'failed',
                 statement_timestamp(), 'operator')",
    )
    .bind(&ws)
    .bind(failed_chk_ctrl_i64)
    .bind(&fail_digest)
    .execute(&pool)
    .await
    .unwrap();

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
    assert!(gap_kinds.contains(&"annex_a_evidence_missing_or_stale"));
    assert!(gap_kinds.contains(&"annex_a_check_failed"));
    assert!(gap_kinds.contains(&"required_policy_not_in_force"));
    for gap in isms_r["gaps"].as_array().unwrap() {
        if gap["kind"] == "required_policy_not_in_force" {
            let detail = gap["detail"].as_str().unwrap();
            assert!(!detail.contains("carrier control"), "{detail}");
        }
    }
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
                "implementationStatus": "implemented",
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

    // Part C (355-3): annex_a_unlinked runs whenever an authoritative SoA exists even before the
    // shipped ISO pack is activated, and still fires when an applicable SoA row links/maps only to
    // excluded controls (while preserving NotApplicable semantics when no SoA exists).
    let ws_no_pack = access::random_token().unwrap();
    let op_no_pack = sign_in(&pool, &app, &ws_no_pack, "operator", Role::Operator).await;
    let (status, blank_soa) = req_json(
        &app,
        Method::POST,
        ISO_SOA,
        &op_no_pack,
        Some(json!({
            "workspaceId": ws_no_pack,
            "memberId": "operator",
            "requestId": "blank-soa-no-pack"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{blank_soa}");
    let (status, no_pack_isms) =
        req_json(&app, Method::GET, ISO_READINESS, &op_no_pack, None).await;
    assert_eq!(status, StatusCode::OK, "{no_pack_isms}");
    assert_eq!(no_pack_isms["packActivated"], false);
    let no_pack_unlinked = no_pack_isms["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|g| g["kind"] == "annex_a_unlinked")
        .count();
    assert_eq!(no_pack_unlinked, 93);

    let ws_excl = access::random_token().unwrap();
    let op_excl = sign_in(&pool, &app, &ws_excl, "operator", Role::Operator).await;
    activate_iso_pack(&app, &op_excl, &ws_excl, "operator").await;
    let (status, excl_ctrl) = req_json(
        &app,
        Method::POST,
        CONTROLS,
        &op_excl,
        Some(json!({
            "workspaceId": ws_excl,
            "memberId": "operator",
            "requestId": "excl-only-ctrl",
            "title": "Excluded Policy Control",
            "objective": "Out of scope.",
            "scope": "None",
            "ownerMemberId": "operator",
            "applicability": "excluded",
            "applicabilityRationale": "Not applicable to workspace.",
            "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{excl_ctrl}");
    let excl_ctrl_id = excl_ctrl["control"]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        req_json(
            &app,
            Method::POST,
            &format!("{ISO_PACK}/mappings"),
            &op_excl,
            Some(json!({
                "workspaceId": ws_excl,
                "memberId": "operator",
                "requestId": "map-excl-a51",
                "requirementIdentifier": "A.5.1",
                "controlId": excl_ctrl_id
            })),
        )
        .await
        .0,
        StatusCode::CREATED
    );

    // Without an SoA, A.5.1 mapped to an excluded control is NotApplicable -> NOT in annex_a_unlinked.
    let (status, excl_no_soa) = req_json(&app, Method::GET, ISO_READINESS, &op_excl, None).await;
    assert_eq!(status, StatusCode::OK, "{excl_no_soa}");
    assert!(
        !excl_no_soa["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["kind"] == "annex_a_unlinked" && g["targetId"] == "A.5.1")
    );
    assert!(
        excl_no_soa["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["kind"] == "annex_a_unlinked" && g["targetId"] == "A.5.2")
    );

    // Once an SoA declares A.5.1 applicable, excluded-only pack mapping STILL triggers annex_a_unlinked.
    let (status, excl_soa) = req_json(
        &app,
        Method::POST,
        ISO_SOA,
        &op_excl,
        Some(json!({
            "workspaceId": ws_excl,
            "memberId": "operator",
            "requestId": "soa-excl-check"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{excl_soa}");
    let excl_soa_id = excl_soa["version"]["id"].as_str().unwrap().to_owned();
    let (status, excl_with_soa) = req_json(&app, Method::GET, ISO_READINESS, &op_excl, None).await;
    assert_eq!(status, StatusCode::OK, "{excl_with_soa}");
    assert!(
        excl_with_soa["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["kind"] == "annex_a_unlinked" && g["targetId"] == "A.5.1")
    );

    // Linking the excluded control explicitly in se.linked_controls STILL triggers annex_a_unlinked.
    let (status, _) = req_json(
        &app,
        Method::PUT,
        &format!("{ISO_SOA}/{excl_soa_id}"),
        &op_excl,
        Some(json!({
            "workspaceId": ws_excl,
            "memberId": "operator",
            "expectedRevision": 1,
            "entries": [{
                "annexACode": "A.5.1",
                "applicable": true,
                "linkedControlIds": [excl_ctrl_id]
            }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, excl_with_link) = req_json(&app, Method::GET, ISO_READINESS, &op_excl, None).await;
    assert_eq!(status, StatusCode::OK, "{excl_with_link}");
    assert!(
        excl_with_link["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["kind"] == "annex_a_unlinked" && g["targetId"] == "A.5.1")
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
            json!({
                "workspaceId": workspace,
                "memberId": "cm",
                "expectedRevision": 99,
                "title": "Stale SoA edit",
                "entries": []
            }),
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn iso27001_soa_live_readiness_and_traceability_agree_on_covering_checks() {
    let pool = db_pool().await;
    let app = test_app(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;

    // Activate ISO 27001:2022 pack.
    let (status, act) = req_json(
        &app,
        Method::POST,
        &format!("{ISO_PACK}/activation"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "iso-cov-activate",
            "active": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{act}");

    // Create two applicable controls:
    // - ctrl_covered: has a rule-matched automated required item + an explicitly linked required item.
    // - ctrl_na: has a rule-matched automated required item with only a not_applicable check.
    let create_control = |req: &'static str, title: &'static str| {
        let app = app.clone();
        let ws = workspace.clone();
        let op = operator.clone();
        async move {
            let (status, created) = req_json(
                &app,
                Method::POST,
                CONTROLS,
                &op,
                Some(json!({
                    "workspaceId": ws,
                    "memberId": "operator",
                    "requestId": req,
                    "title": title,
                    "objective": "Verify ISO 27001 covering-check agreement.",
                    "scope": "Production",
                    "ownerMemberId": "operator",
                    "applicability": "applicable",
                    "nextReviewOn": "2028-01-01"
                })),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{created}");
            created["control"]["id"].as_str().unwrap().to_owned()
        }
    };
    let ctrl_covered = create_control("iso-cov-ctrl-1", "Check-covered ISO control").await;
    let ctrl_na = create_control("iso-cov-ctrl-2", "NA-only ISO control").await;

    let add_item = |control_id: &str, req: &str, name: &str, rule: Option<&str>| {
        let app = app.clone();
        let ws = workspace.clone();
        let op = operator.clone();
        let path = format!("{CONTROLS}/{control_id}/evidence-items");
        let req = req.to_owned();
        let name = name.to_owned();
        let rule = rule.map(str::to_owned);
        async move {
            let (status, created) = req_json(
                &app,
                Method::POST,
                &path,
                &op,
                Some(json!({
                    "workspaceId": ws,
                    "memberId": "operator",
                    "requestId": req,
                    "name": name,
                    "description": "Required automated evidence item.",
                    "type": "automated",
                    "cadence": "continuous",
                    "interval": null,
                    "providingRole": "Engineering",
                    "need": "required",
                    "requiredWhen": null,
                    "rule": rule
                })),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{created}");
            created["item"]["id"].as_str().unwrap().to_owned()
        }
    };
    let rule_item_id = add_item(
        &ctrl_covered,
        "iso-item-rule",
        "Rule-matched approval check",
        Some("github.change-approval@1"),
    )
    .await;
    let explicit_item_id = add_item(
        &ctrl_covered,
        "iso-item-explicit",
        "Explicit branch protection check",
        None,
    )
    .await;
    let na_item_id = add_item(
        &ctrl_na,
        "iso-item-na",
        "Not-applicable approval check",
        Some("github.change-approval@1"),
    )
    .await;

    // Seed passing and not_applicable checks.
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,'iso-rule-pass','ISO approval pass','Synthetic','org/app',statement_timestamp(),'passed','github.change-approval@1'),
                ($1,'iso-exp-pass','ISO branch pass','Synthetic','org/app',statement_timestamp(),'passed','github.branch-protection@1'),
                ($1,'iso-na-chk','ISO approval NA','Synthetic','org/app',statement_timestamp(),'not_applicable','github.change-approval@1')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let digest_of = |check_id: &'static str| {
        let app = app.clone();
        let op = operator.clone();
        async move {
            let (status, review) = req_json(
                &app,
                Method::GET,
                &format!("/api/checks/{check_id}/review"),
                &op,
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{review}");
            review["evidenceRevisionDigest"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };
    let rule_digest = digest_of("iso-rule-pass").await;
    let exp_digest = digest_of("iso-exp-pass").await;
    let na_digest = digest_of("iso-na-chk").await;

    // Attach rule-matched check and explicitly link check to ctrl_covered; attach NA check to ctrl_na.
    let (status, _) = req_json(
        &app,
        Method::POST,
        &format!("{CONTROLS}/{ctrl_covered}/evidence-links"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRevision": 1,
            "checkId": "iso-rule-pass",
            "evidenceRevisionDigest": rule_digest
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = req_json(
        &app,
        Method::POST,
        &format!("{CONTROLS}/{ctrl_covered}/evidence-items/{explicit_item_id}/checks"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "iso-link-explicit",
            "checkId": "iso-exp-pass",
            "evidenceRevisionDigest": exp_digest
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = req_json(
        &app,
        Method::POST,
        &format!("{CONTROLS}/{ctrl_na}/evidence-links"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRevision": 1,
            "checkId": "iso-na-chk",
            "evidenceRevisionDigest": na_digest
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Link both controls to a draft ISO 27001 SoA version and to separate risks for traceability.
    let (status, soa_draft) = req_json(
        &app,
        Method::POST,
        ISO_SOA,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "iso-cov-soa",
            "title": "Covering-check SoA"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{soa_draft}");
    let soa_id = soa_draft["version"]["id"].as_str().unwrap().to_owned();
    let (status, _) = req_json(
        &app,
        Method::PUT,
        &format!("{ISO_SOA}/{soa_id}"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRevision": 1,
            "entries": [
                {
                    "annexACode": "A.8.32",
                    "applicable": true,
                    "linkedControlIds": [ctrl_covered]
                },
                {
                    "annexACode": "A.8.9",
                    "applicable": true,
                    "linkedControlIds": [ctrl_na]
                }
            ]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let create_risk_for = |req: &'static str, title: &'static str, control_id: &str| {
        let app = app.clone();
        let ws = workspace.clone();
        let op = operator.clone();
        let ctrl = control_id.to_owned();
        async move {
            let (status, created) = req_json(
                &app,
                Method::POST,
                RISKS,
                &op,
                Some(json!({
                    "workspaceId": ws,
                    "memberId": "operator",
                    "requestId": req,
                    "title": title,
                    "riskStatement": "Synthetic ISMS risk.",
                    "ownerMemberId": "operator",
                    "likelihood": "medium",
                    "impact": "medium",
                    "treatment": { "strategy": "mitigate", "rationale": "Mitigate." }
                })),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{created}");
            let risk_id = created["risk"]["id"].as_str().unwrap().to_owned();
            let (status, linked) = req_json(
                &app,
                Method::POST,
                &format!("{RISKS}/{risk_id}/treatment-controls"),
                &op,
                Some(json!({
                    "workspaceId": ws,
                    "memberId": "operator",
                    "expectedRiskRevision": 1,
                    "controlId": ctrl,
                    "controlRevision": 1
                })),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{linked}");
            risk_id
        }
    };
    let risk_covered = create_risk_for("iso-risk-cov", "Covered risk", &ctrl_covered).await;
    let risk_na = create_risk_for("iso-risk-na", "NA risk", &ctrl_na).await;

    // 1. SoA live readiness agrees with the control page: ctrl_covered is "current", ctrl_na is "lacking".
    let (status, soa_view) = req_json(
        &app,
        Method::GET,
        &format!("{ISO_SOA}/{soa_id}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{soa_view}");
    let soa_state = |view: &Value, code: &str, ctrl_id: &str| -> String {
        view["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["annexACode"] == code)
            .unwrap()["linkedControls"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["controlId"] == ctrl_id)
            .unwrap()["readinessState"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(soa_state(&soa_view, "A.8.32", &ctrl_covered), "current");
    assert_eq!(soa_state(&soa_view, "A.8.9", &ctrl_na), "lacking");

    // 2. ISMS traceability agrees: ctrl_covered items are both "current" with no missing_evidence gap,
    //    while ctrl_na's item is "missing" and reports missing_evidence.
    let (status, trace_view) = req_json(&app, Method::GET, ISO_READINESS, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{trace_view}");
    let find_risk = |view: &Value, rid: &str| -> Value {
        view["traceability"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["riskId"] == rid)
            .unwrap()
            .clone()
    };
    let covered_trace = find_risk(&trace_view, &risk_covered);
    let covered_items = covered_trace["controls"][0]["evidence"]["requiredItems"]
        .as_array()
        .unwrap();
    for expected_id in [&rule_item_id, &explicit_item_id] {
        let row = covered_items
            .iter()
            .find(|item| item["id"] == expected_id.as_str())
            .unwrap();
        assert_eq!(row["state"], "current", "{covered_trace}");
    }
    assert!(
        !covered_trace["traceGaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g == "missing_evidence"),
        "{covered_trace}"
    );
    let na_trace = find_risk(&trace_view, &risk_na);
    let na_items = na_trace["controls"][0]["evidence"]["requiredItems"]
        .as_array()
        .unwrap();
    assert_eq!(
        na_items
            .iter()
            .find(|item| item["id"] == na_item_id.as_str())
            .unwrap()["state"],
        "missing"
    );
    assert!(
        na_trace["traceGaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g == "missing_evidence"),
        "{na_trace}"
    );

    // 3. Revise ctrl_covered to revision 2 (and add current manual evidence so only item coverage
    //    decides): both SoA live readiness and ISMS traceability flip to lacking / missing because
    //    rev-1 check links do not cover revision 2.
    let (status, revised) = req_json(
        &app,
        Method::POST,
        &format!("{CONTROLS}/{ctrl_covered}/revisions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "iso-revise-2",
            "expectedRevision": 1,
            "title": "Check-covered ISO control",
            "objective": "Updated objective on rev 2.",
            "scope": "Production",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": "2028-01-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    let today_utc: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let (status, me) = req_json(
        &app,
        Method::POST,
        &format!("{CONTROLS}/{ctrl_covered}/manual-evidence"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "iso-rev2-manual",
            "expectedRevision": 2,
            "title": "Rev 2 manual evidence",
            "documentReference": "REV2-MANUAL",
            "documentDigest": format!("sha256:{}", "a".repeat(64)),
            "evidenceOn": today_utc
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{me}");

    let (status, soa_rev2) = req_json(
        &app,
        Method::GET,
        &format!("{ISO_SOA}/{soa_id}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{soa_rev2}");
    assert_eq!(soa_state(&soa_rev2, "A.8.32", &ctrl_covered), "lacking");

    let (status, trace_rev2) = req_json(&app, Method::GET, ISO_READINESS, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{trace_rev2}");
    let covered_trace_rev2 = find_risk(&trace_rev2, &risk_covered);
    for item in covered_trace_rev2["controls"][0]["evidence"]["requiredItems"]
        .as_array()
        .unwrap()
    {
        assert_eq!(item["state"], "missing", "{covered_trace_rev2}");
    }
    assert!(
        covered_trace_rev2["traceGaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g == "missing_evidence"),
        "{covered_trace_rev2}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn iso27001_traceability_evidence_state_agrees_with_control_standing() {
    let pool = db_pool().await;
    let app = test_app(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let today = db_today(&pool).await;
    let today_str = today.format("%Y-%m-%d").to_string();

    activate_iso_pack(&app, &operator, &workspace, "operator").await;

    // Create a control with current manual evidence AND a failing pinned check (mirrors Control 21).
    let (status, ctrl) = req_json(
        &app,
        Method::POST,
        CONTROLS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "trace-agree-ctrl",
            "title": "Production change control",
            "objective": "Require approved changes in production.",
            "scope": "Production",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ctrl}");
    let ctrl_id = ctrl["control"]["id"].as_str().unwrap().to_owned();
    let ctrl_i64: i64 = ctrl_id.parse().unwrap();

    let (status, manual) = req_json(
        &app,
        Method::POST,
        &format!("{CONTROLS}/{ctrl_id}/manual-evidence"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "trace-agree-manual",
            "expectedRevision": 1,
            "title": "Quarterly change log sample",
            "documentReference": "CHG-2026-Q4",
            "documentDigest": format!("sha256:{}", "b".repeat(64)),
            "evidenceOn": today_str
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{manual}");

    let fail_digest = format!("sha256:{}", "c".repeat(64));
    sqlx::query(
        "INSERT INTO checks
            (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-failing-102', 'Branch protection check', 'Checks PR approval.', 'org/app',
                 statement_timestamp(), 'failed', 'github.branch-protection')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO review_evidence_receipts
            (workspace_id, check_id, evidence_revision_digest, evidence)
         VALUES ($1, 'chk-failing-102', $2,
                 jsonb_build_object('title', 'Branch protection check', 'status', 'failed'))",
    )
    .bind(&workspace)
    .bind(&fail_digest)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_evidence_links
            (workspace_id, control_id, control_revision, check_id, evidence_revision_digest,
             check_title, result, checked_at, linked_by_member_id)
         VALUES ($1, $2, 1, 'chk-failing-102', $3, 'Branch protection check', 'failed',
                 statement_timestamp(), 'operator')",
    )
    .bind(&workspace)
    .bind(ctrl_i64)
    .bind(&fail_digest)
    .execute(&pool)
    .await
    .unwrap();

    // Link the control as treatment for a mitigate risk.
    let (status, risk) = req_json(
        &app,
        Method::POST,
        RISKS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "trace-agree-risk",
            "title": "Unapproved change reaches production",
            "riskStatement": "Production changes bypass review.",
            "ownerMemberId": "operator",
            "likelihood": "medium",
            "impact": "high",
            "treatment": { "strategy": "mitigate", "rationale": "Enforce peer review." }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_id = risk["risk"]["id"].as_str().unwrap().to_owned();

    let (status, linked) = req_json(
        &app,
        Method::POST,
        &format!("{RISKS}/{risk_id}/treatment-controls"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRiskRevision": 1,
            "controlId": ctrl_id,
            "controlRevision": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");

    // Confirm the control's own evidence standing on /api/controls is "current".
    let (status, controls_list) = req_json(&app, Method::GET, CONTROLS, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{controls_list}");
    let listed_ctrl = controls_list["controls"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == ctrl_id)
        .unwrap();
    assert_eq!(
        listed_ctrl["freshness"]["state"], "current",
        "{listed_ctrl}"
    );

    // Traceability must agree: NOT missing_evidence, and accurately report check_not_passing.
    let (status, readiness) = req_json(&app, Method::GET, ISO_READINESS, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{readiness}");
    let row = readiness["traceability"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["riskId"] == risk_id)
        .unwrap();
    let gaps: Vec<&str> = row["traceGaps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g.as_str().unwrap())
        .collect();
    assert!(
        !gaps.contains(&"missing_evidence"),
        "control has current evidence on its own record, so Traceability must not claim missing_evidence: {row}"
    );
    assert!(
        gaps.contains(&"check_not_passing"),
        "failing pinned check should surface as check_not_passing: {row}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn isms_registers_snapshots_replay_and_isolation() {
    const PATH: &str = "/api/iso-27001/registers";
    let pool = db_pool().await;
    let app = test_app(&pool);
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let presets = &[Preset::ComplianceManager];
    let cookie = sign_in_presets(&pool, &app, &workspace, "cm", Role::Operator, presets).await;
    let foreign = sign_in_presets(&pool, &app, &other, "cm", Role::Operator, presets).await;
    sign_in_presets(&pool, &app, &workspace, "owner", Role::Operator, presets).await;
    let (status, control) = req_json(
        &app,
        Method::POST,
        CONTROLS,
        &cookie,
        Some(json!({
            "workspaceId": workspace, "memberId": "cm", "requestId": "link",
            "title": "Change checks", "objective": "Require approvals.",
            "scope": "Production", "ownerMemberId": "cm",
            "applicability": "applicable", "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let original = json!({
        "workspaceId": workspace, "memberId": "cm", "requestId": "initial",
        "kind": "context", "title": "Expansion", "details": "New region",
        "response": "Plan capacity", "ownerMemberId": "owner", "reviewOn": "2027-03-20",
        "status": "draft", "linkedControlIds": [control["control"]["id"], control["control"]["id"]]
    });
    let post = |body| req_json(&app, Method::POST, PATH, &cookie, Some(body));
    let (status, receipt) = post(original.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{receipt}");
    let mut foreign_link = original.clone();
    foreign_link["workspaceId"] = json!(other);
    foreign_link["ownerMemberId"] = json!("cm");
    let (status, _) = req_json(&app, Method::POST, PATH, &foreign, Some(foreign_link)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let id = receipt["id"].as_str().unwrap();
    let path = format!("{PATH}/{id}");
    let mut edit = original.clone();
    edit["expectedRevision"] = json!(1);
    edit["status"] = json!("active");
    edit["reviewOn"] = json!("2001-01-01");
    edit["title"] = json!("Growth");
    edit["reviewNote"] = json!("Approved");
    edit["requestId"] = json!("review");
    let put = |body| req_json(&app, Method::PUT, &path, &cookie, Some(body));
    let (status, reviewed) = put(edit.clone()).await;
    assert_eq!(status, StatusCode::OK, "{reviewed}");
    assert_eq!(reviewed["revision"], 2);
    assert_eq!(put(edit.clone()).await.1, reviewed);
    edit["requestId"] = json!("stale");
    let (status, error) = put(edit.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "revision_changed");

    let history = format!("{PATH}?kind=context&history={id}");
    let (_, page) = req_json(&app, Method::GET, &history, &cookie, None).await;
    assert_eq!(page["records"][0]["reviewNote"], "Approved");
    assert_eq!(page["records"][0]["actor"]["id"], "cm");
    assert_eq!(page["records"][1]["controls"][0]["title"], "Change checks");
    assert_eq!(page["records"][0]["overdue"], true);
    assert_eq!(page["records"][0]["controls"].as_array().unwrap().len(), 1);
    let drafts = format!("{PATH}?kind=context&status=draft");
    let (_, page) = req_json(&app, Method::GET, &drafts, &cookie, None).await;
    assert_eq!(page["records"], json!([]));
    let search = format!("{PATH}?kind=context&q=Expansion");
    let (_, page) = req_json(&app, Method::GET, &search, &cookie, None).await;
    assert_eq!(page["records"], json!([]));

    edit["workspaceId"] = json!(other);
    for (method, url, body) in [
        (Method::GET, history, None),
        (Method::PUT, path.clone(), Some(edit)),
    ] {
        let missing = format!("{}9223372036854775807", url.strip_suffix(id).unwrap());
        let (status, _, bytes) =
            request_raw(&app, method.clone(), &url, Some(&foreign), body.clone()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _, absent) = request_raw(&app, method, &missing, Some(&foreign), body).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(bytes, absent);
    }

    sqlx::query("UPDATE workspace_members SET role = 'reviewer', presets = '{}' WHERE workspace_id = $1 AND member_id = 'owner'")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(post(original.clone()).await, (StatusCode::OK, receipt));
    let mut changed = original;
    changed["title"] = json!("Different");
    let (status, error) = post(changed).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "request_id_reused");
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'isms_register_recorded'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(events, 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn isms_registers_count_records_once_and_page_history() {
    let pool = db_pool().await;
    let app = test_app(&pool);
    let workspace = access::random_token().unwrap();
    let cookie = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate_iso_pack(&app, &cookie, &workspace, "operator").await;
    let path = "/api/iso-27001/registers";
    for kind in ["context", "parties", "roles", "metrics"] {
        let mut input = json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": kind,
            "kind": kind, "title": "Service levels", "details": "Response time",
            "response": "Review monthly", "ownerMemberId": "operator", "reviewOn": "2027-03-20",
            "status": "active", "linkedControlIds": []
        });
        let (status, receipt) =
            req_json(&app, Method::POST, path, &cookie, Some(input.clone())).await;
        assert_eq!(status, StatusCode::CREATED, "{receipt}");
        let id = receipt["id"].as_str().unwrap();
        let url = format!("{path}/{id}");
        let last = if kind == "metrics" { 31 } else { 3 };
        for revision in 2..=last {
            input["requestId"] = json!(format!("{kind}-{revision}"));
            input["expectedRevision"] = json!(revision - 1);
            input["title"] = json!(format!("Target {revision}"));
            if revision == last {
                input["reviewNote"] = json!("Reviewed");
            }
            let (status, body) =
                req_json(&app, Method::PUT, &url, &cookie, Some(input.clone())).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["revision"], revision);
        }
        let history = format!("{path}?kind={kind}&history={id}");
        let (_, page) = req_json(&app, Method::GET, &history, &cookie, None).await;
        assert_eq!(page["records"][0]["revision"], last);
        assert_eq!(page["hasMore"], last > 30);
        if last > 30 {
            assert_eq!(page["records"][29]["revision"], 2);
            let next = format!("{history}&page=1");
            let (_, page) = req_json(&app, Method::GET, &next, &cookie, None).await;
            assert_eq!(page["records"][0]["revision"], 1);
            assert_eq!(page["hasMore"], false);
        }
    }
    let (_, readiness) = req_json(&app, Method::GET, ISO_READINESS, &cookie, None).await;
    let clauses = readiness["clauses"].as_array().unwrap();
    for (number, register) in [
        ("4", "context"),
        ("4", "parties"),
        ("5", "roles"),
        ("7", "roles"),
        ("9", "metrics"),
    ] {
        let clause = clauses.iter().find(|c| c["clause"] == number).unwrap();
        assert!(clause["links"].as_array().unwrap().iter().any(|link| {
            link["view"] == "iso27001-register" && link["section"] == register && link["count"] == 1
        }));
    }
}

/// Two vendors in use (one high tier, one low) and one still proposed, owned by `owner`.
async fn seed_suggestion_vendors(pool: &PgPool, workspace: &str, owner: &str) -> Vec<String> {
    let mut ids = Vec::new();
    for (name, status, change, tier) in [
        ("Mailer", "in_use", "in_use", "low"),
        ("Hosting", "approved", "approved", "high"),
        ("Archive", "proposed", "created", "high"),
    ] {
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO vendors (workspace_id, created_by_member_id, request_id)
             VALUES ($1, $2, $3) RETURNING id",
        )
        .bind(workspace)
        .bind(owner)
        .bind(format!("suggest-{name}"))
        .fetch_one(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO vendor_revisions
                 (workspace_id, vendor_id, revision, change, name, service, owner_member_id,
                  data_shared, processing_role, country, status, tier, tier_answers,
                  tier_assessed_on, next_review_on, approved_by_member_id, approved_on,
                  revised_by_member_id, request_id, request_digest)
             VALUES ($1, $2, 1, $5::vendor_change, $3, 'Email delivery', $6, 'internal',
                     'processor', 'Ireland', $4::vendor_status, $7::vendor_tier, '{}'::jsonb,
                     DATE '2026-01-01',
                     CASE WHEN $4 = 'proposed' THEN NULL ELSE DATE '2099-01-01' END,
                     $6, DATE '2026-01-01', $6, $3 || '-rev1', decode(repeat('00', 32), 'hex'))",
        )
        .bind(workspace)
        .bind(id)
        .bind(name)
        .bind(status)
        .bind(change)
        .bind(owner)
        .bind(tier)
        .execute(pool)
        .await
        .unwrap();
        ids.push(id.to_string());
    }
    ids
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn isms_register_suggestions_come_from_the_profile_and_vendors_once() {
    const SUGGESTIONS: &str = "/api/iso-27001/registers/suggestions";
    const DISMISSALS: &str = "/api/iso-27001/registers/suggestions/dismissals";
    const REGISTERS: &str = "/api/iso-27001/registers";
    let pool = db_pool().await;
    let app = test_app(&pool);
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let cookie = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let foreign = sign_in(&pool, &app, &other, "operator", Role::Operator).await;
    let get = |kind: &'static str| {
        let app = app.clone();
        let cookie = cookie.clone();
        async move {
            let url = format!("{SUGGESTIONS}?kind={kind}");
            let (status, body) = req_json(&app, Method::GET, &url, &cookie, None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            body
        }
    };
    let sources = |body: &Value| -> Vec<String> {
        body["suggestions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["source"].as_str().unwrap().to_owned())
            .collect()
    };

    let empty = get("context").await;
    assert_eq!(empty["profileStarted"], false);
    assert_eq!(empty["suggestions"], json!([]));
    assert_eq!(sources(&get("roles").await), Vec::<String>::new());

    sqlx::query(
        "INSERT INTO program_profiles (workspace_id, revision, headcount, work_model, markets,
                                       data_kinds, cloud_providers, updated_by_member_id)
         VALUES ($1, 1, 'up_to_10', 'remote', '{eu}', '{card_payments}', '{}', 'operator')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let vendors = seed_suggestion_vendors(&pool, &workspace, "operator").await;
    let (mailer, hosting) = (&vendors[0], &vendors[1]);
    let foreign_vendors = seed_suggestion_vendors(&pool, &other, "operator").await;

    let context = get("context").await;
    assert_eq!(context["profileStarted"], true);
    assert_eq!(
        sources(&context),
        [
            "profile:small_team",
            "profile:work_model:remote",
            "profile:market:eu",
            "profile:data:card_payments"
        ]
    );
    let parties = sources(&get("parties").await);
    assert!(parties.contains(&"profile:customers".to_owned()));
    assert!(parties.contains(&format!("vendor:{mailer}")));
    assert!(!parties.contains(&format!("vendor:{}", vendors[2])));
    let software = get("software").await;
    assert_eq!(
        sources(&software),
        [format!("vendor:{hosting}"), format!("vendor:{mailer}")]
    );
    assert_eq!(software["suggestions"][1]["owner"]["id"], "operator");
    assert_eq!(software["suggestions"][1]["vendor"]["name"], "Mailer");
    assert_eq!(software["suggestions"][1]["details"], "Email delivery");
    assert_eq!(
        sources(&get("continuity").await),
        [format!("vendor:{hosting}")]
    );

    // Accepting a suggestion creates an ordinary record that is not suggested again.
    let accept = |kind: &str, source: &str, request: &str| {
        json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": request,
            "kind": kind, "title": "Mailer", "details": "Email delivery",
            "response": "Approved for customer email", "ownerMemberId": "operator",
            "reviewOn": "2027-03-20", "status": "draft", "linkedControlIds": [],
            "source": source
        })
    };
    let source = format!("vendor:{mailer}");
    let body = accept("software", &source, "accept-mailer");
    let (status, receipt) =
        req_json(&app, Method::POST, REGISTERS, &cookie, Some(body.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{receipt}");
    assert_eq!(
        req_json(&app, Method::POST, REGISTERS, &cookie, Some(body)).await,
        (StatusCode::OK, receipt.clone())
    );
    let (status, error) = req_json(
        &app,
        Method::POST,
        REGISTERS,
        &cookie,
        Some(accept("software", &source, "accept-mailer-again")),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "already_accepted");
    assert_eq!(
        sources(&get("software").await),
        [format!("vendor:{hosting}")]
    );
    assert!(sources(&get("parties").await).contains(&source));
    let id = receipt["id"].as_str().unwrap();
    let history = format!("{REGISTERS}?kind=software&history={id}");
    let (_, page) = req_json(&app, Method::GET, &history, &cookie, None).await;
    assert_eq!(page["records"][0]["source"], source);

    let mut revise = accept("software", &source, "revise-mailer");
    revise["expectedRevision"] = json!(1);
    let url = format!("{REGISTERS}/{id}");
    let (status, _) = req_json(&app, Method::PUT, &url, &cookie, Some(revise.clone())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    revise.as_object_mut().unwrap().remove("source");
    let (status, body) = req_json(&app, Method::PUT, &url, &cookie, Some(revise)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, page) = req_json(&app, Method::GET, &history, &cookie, None).await;
    assert_eq!(page["records"][0]["revision"], 2);
    assert_eq!(page["records"][0]["source"], source);

    for (kind, source) in [
        ("context", format!("vendor:{hosting}")),
        ("software", "profile:customers".to_owned()),
        ("roles", "profile:customers".to_owned()),
        ("software", "vendor:01".to_owned()),
    ] {
        let (status, _) = req_json(
            &app,
            Method::POST,
            REGISTERS,
            &cookie,
            Some(accept(kind, &source, "misfit")),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{kind} {source}");
    }
    // Another workspace's vendor reads exactly like a vendor that does not exist.
    let mut statuses = Vec::new();
    for vendor in [&foreign_vendors[1], &"9223372036854775807".to_owned()] {
        let (status, _, bytes) = request_raw(
            &app,
            Method::POST,
            REGISTERS,
            Some(&cookie),
            Some(accept(
                "continuity",
                &format!("vendor:{vendor}"),
                &format!("foreign-{vendor}"),
            )),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        statuses.push(bytes);
    }
    assert_eq!(statuses[0], statuses[1]);

    // Dismissing sets a suggestion aside until it is restored; repeating either changes nothing.
    let dismiss = |dismissed: bool| {
        json!({
            "workspaceId": workspace, "memberId": "operator", "kind": "parties",
            "source": "profile:customers", "dismissed": dismissed
        })
    };
    let dismissed_flag = |body: &Value| {
        body["suggestions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["source"] == "profile:customers")
            .unwrap()["dismissed"]
            .clone()
    };
    for _ in 0..2 {
        let (status, body) =
            req_json(&app, Method::PUT, DISMISSALS, &cookie, Some(dismiss(true))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["dismissed"], true);
    }
    assert_eq!(dismissed_flag(&get("parties").await), true);
    for _ in 0..2 {
        let (status, _) =
            req_json(&app, Method::PUT, DISMISSALS, &cookie, Some(dismiss(false))).await;
        assert_eq!(status, StatusCode::OK);
    }
    assert_eq!(dismissed_flag(&get("parties").await), false);
    let mut misfit = dismiss(true);
    misfit["kind"] = json!("metrics");
    let (status, _) = req_json(&app, Method::PUT, DISMISSALS, &cookie, Some(misfit)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = req_json(&app, Method::PUT, DISMISSALS, &foreign, Some(dismiss(true))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let events: Vec<(String, String)> = sqlx::query_as(
        "SELECT kind, audit_item_id FROM access_events
         WHERE workspace_id = $1 AND kind LIKE 'isms_register_suggestion_%' ORDER BY id",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        events,
        [
            (
                "isms_register_suggestion_dismissed".to_owned(),
                "parties:profile:customers".to_owned()
            ),
            (
                "isms_register_suggestion_restored".to_owned(),
                "parties:profile:customers".to_owned()
            ),
        ]
    );
}

async fn export_register(
    app: &Router,
    cookie: &str,
    workspace: &str,
    kind: &str,
    format: &str,
    approval: Value,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let body = json!({
        "workspaceId": workspace, "memberId": "cm", "kind": kind, "format": format,
        "approvalId": approval
    });
    request_raw(
        app,
        Method::POST,
        "/api/iso-27001/registers/exports",
        Some(cookie),
        Some(body),
    )
    .await
}

/// The text of `word/document.xml` in a DOCX file: the entry's deflated data runs to the end of
/// its own stream.
fn docx_document_xml(file: &[u8]) -> String {
    use std::io::Read;
    let name = b"word/document.xml";
    let mut from = 0;
    loop {
        let header = from
            + file[from..]
                .windows(4)
                .position(|bytes| bytes == b"PK\x03\x04")
                .expect("word/document.xml in the package");
        let field = |at: usize| usize::from(u16::from_le_bytes([file[at], file[at + 1]]));
        let (name_length, extra_length) = (field(header + 26), field(header + 28));
        let start = header + 30;
        if file.get(start..start + name_length) == Some(name.as_slice()) {
            assert_eq!(field(header + 8), 8, "deflated entry");
            let mut xml = String::new();
            flate2::read::DeflateDecoder::new(&file[start + name_length + extra_length..])
                .read_to_string(&mut xml)
                .unwrap();
            return xml;
        }
        from = header + 4;
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn isms_register_approvals_track_changes_and_export_documents() {
    const REGISTERS: &str = "/api/iso-27001/registers";
    const APPROVALS: &str = "/api/iso-27001/registers/approvals";
    const STATE: &str = "/api/iso-27001/registers/approvals?kind=context";
    let pool = db_pool().await;
    let app = test_app(&pool);
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let presets = &[Preset::ComplianceManager];
    let cookie = sign_in_presets(&pool, &app, &workspace, "cm", Role::Operator, presets).await;
    let approver = sign_in(&pool, &app, &workspace, "approver", Role::Operator).await;
    let foreign = sign_in_presets(&pool, &app, &other, "cm", Role::Operator, presets).await;
    let read = || req_json(&app, Method::GET, STATE, &cookie, None);
    let body = |member: &str, request: &str, digest: &Value, single_operator: Option<bool>| {
        let mut body = json!({
            "workspaceId": workspace, "memberId": member, "requestId": request,
            "kind": "context", "expectedDigest": digest, "note": "Signed off at the review"
        });
        if let Some(single_operator) = single_operator {
            body["singleOperator"] = json!(single_operator);
        }
        body
    };
    // `cm` writes every record; `approver` wrote none of them.
    let approve = |request: &str, digest: &Value, single_operator: Option<bool>| {
        let body = body("approver", request, digest, single_operator);
        req_json(&app, Method::POST, APPROVALS, &approver, Some(body))
    };
    let approve_own = |request: &str, digest: &Value, single_operator: Option<bool>| {
        let body = body("cm", request, digest, single_operator);
        req_json(&app, Method::POST, APPROVALS, &cookie, Some(body))
    };
    let record = |request: &str, title: &str| {
        json!({
            "workspaceId": workspace, "memberId": "cm", "requestId": request,
            "kind": "context", "title": title, "details": "New region",
            "response": "Plan capacity", "ownerMemberId": "cm", "reviewOn": "2027-03-20",
            "status": "active", "linkedControlIds": []
        })
    };

    let (status, empty) = read().await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert_eq!(empty["state"], "not_approved");
    assert_eq!(empty["approval"], Value::Null);
    assert_eq!(empty["recordCount"], 0);
    assert_eq!(empty["changeCount"], 0);
    assert_eq!(empty["nextAfter"], Value::Null);
    assert_eq!(empty["editedByYou"], false);
    let (status, error) = approve("empty", &empty["currentDigest"], None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["error"], "isms_register_empty");

    let mut ids = Vec::new();
    for (request, title) in [("first", "Expansion"), ("second", "Supplier change")] {
        let (status, receipt) = req_json(
            &app,
            Method::POST,
            REGISTERS,
            &cookie,
            Some(record(request, title)),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{receipt}");
        ids.push(receipt["id"].as_str().unwrap().to_owned());
    }
    let (_, before) = read().await;
    assert_eq!(before["state"], "not_approved");
    assert_eq!(before["recordCount"], 2);
    assert_eq!(before["editedByYou"], true);
    let (_, independent) = req_json(&app, Method::GET, STATE, &approver, None).await;
    assert_eq!(independent["currentDigest"], before["currentDigest"]);
    assert_eq!(independent["editedByYou"], false);
    let (status, error) = approve("stale", &empty["currentDigest"], None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["error"], "revision_changed");

    // The member who made the latest edit to a record approves only as a single operator, and an
    // independent approver never does.
    let (status, error) = approve_own("own", &before["currentDigest"], None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{error}");
    assert_eq!(error["error"], "independent_approver_required");
    let (status, error) = approve("independent-single", &before["currentDigest"], Some(true)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(error["error"], "invalid_request");

    let (status, first) = approve("approve-1", &before["currentDigest"], None).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let approval = &first["approval"];
    assert_eq!(approval["sequence"], 1);
    assert_eq!(approval["recordCount"], 2);
    assert_eq!(approval["contentDigest"], before["currentDigest"]);
    assert_eq!(approval["approvedBy"]["id"], "approver");
    assert_eq!(approval["singleOperator"], false);
    assert_eq!(approval["note"], "Signed off at the review");
    assert_eq!(
        approve("approve-1", &before["currentDigest"], None).await,
        (StatusCode::OK, first.clone())
    );
    let (status, error) = approve("approve-1", &empty["currentDigest"], None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["error"], "request_id_reused");

    let (_, unchanged) = read().await;
    assert_eq!(unchanged["state"], "unchanged", "{unchanged}");
    assert_eq!(unchanged["approval"], first["approval"]);
    assert_eq!(unchanged["changes"], json!([]));
    assert_eq!(unchanged["changeCount"], 0);

    let mut edit = record("edit", "Growth");
    edit["expectedRevision"] = json!(1);
    edit["reviewOn"] = json!("2027-09-01");
    let path = format!("{REGISTERS}/{}", ids[0]);
    let (status, edited) = req_json(&app, Method::PUT, &path, &cookie, Some(edit)).await;
    assert_eq!(status, StatusCode::OK, "{edited}");
    let (_, changed) = read().await;
    assert_eq!(changed["state"], "changed_since_approval");
    assert_eq!(
        changed["changes"],
        json!([{ "recordId": ids[0], "title": "Growth", "change": "edited", "fields": ["title", "review_on"] }])
    );
    let (status, added) = req_json(
        &app,
        Method::POST,
        REGISTERS,
        &cookie,
        Some(record("third", "Remote work")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{added}");
    let (_, changed) = read().await;
    assert_eq!(changed["changes"][1]["change"], "added");
    assert_eq!(changed["changes"][1]["recordId"], added["id"]);
    assert_eq!(changed["changeCount"], 2);
    assert_eq!(changed["nextAfter"], Value::Null);
    assert_eq!(changed["recordCount"], 3);
    let path = format!(
        "{STATE}&after={}",
        changed["changes"][0]["recordId"].as_str().unwrap()
    );
    let (status, after) = req_json(&app, Method::GET, &path, &cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{after}");
    assert_eq!(after["changes"], json!([changed["changes"][1]]));
    assert_eq!(after["changeCount"], 2);
    let (status, error) = req_json(
        &app,
        Method::GET,
        &format!("{STATE}&after=0"),
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");

    let (status, second) = approve_own("approve-2", &changed["currentDigest"], Some(true)).await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    assert_eq!(second["approval"]["sequence"], 2);
    assert_eq!(second["approval"]["approvedBy"]["id"], "cm");
    assert_eq!(second["approval"]["singleOperator"], true);
    let (_, again) = read().await;
    assert_eq!(again["state"], "unchanged");
    assert_eq!(again["approval"], second["approval"]);

    let mut retire = record("retire", "Supplier change");
    retire["expectedRevision"] = json!(1);
    retire["status"] = json!("retired");
    let path = format!("{REGISTERS}/{}", ids[1]);
    let (status, retired) = req_json(&app, Method::PUT, &path, &cookie, Some(retire)).await;
    assert_eq!(status, StatusCode::OK, "{retired}");
    let (_, changed) = read().await;
    assert_eq!(changed["changes"][0]["change"], "retired");
    assert_eq!(changed["recordCount"], 2);

    let first_id = first["approval"]["id"].clone();
    let (status, headers, pdf) = export_register(
        &app,
        &cookie,
        &workspace,
        "context",
        "pdf",
        first_id.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "application/pdf");
    assert!(pdf.starts_with(b"%PDF-"));
    assert!(
        headers[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .contains("isms-register-context-approval-1.pdf")
    );
    assert_eq!(
        headers["x-content-digest"].to_str().unwrap(),
        first["approval"]["contentDigest"].as_str().unwrap()
    );
    let (status, headers, docx) =
        export_register(&app, &cookie, &workspace, "context", "docx", Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .contains("wordprocessingml")
    );
    assert!(headers.get("x-content-digest").is_none());
    assert!(docx.starts_with(b"PK\x03\x04"));
    assert!(docx.windows(17).any(|name| name == b"word/document.xml"));
    let mark = "None: the approver made the latest edit to a record of this register";
    assert!(!docx_document_xml(&docx).contains(mark));
    let second_id = second["approval"]["id"].clone();
    let (status, _, marked) =
        export_register(&app, &cookie, &workspace, "context", "docx", second_id).await;
    assert_eq!(status, StatusCode::OK);
    let xml = docx_document_xml(&marked);
    assert!(xml.contains("Independent approver"), "{xml}");
    assert!(xml.contains(mark), "{xml}");

    // Another workspace's approval, and this workspace's approval of another register, read
    // exactly like an approval that does not exist.
    let (status, _, missing) = export_register(
        &app,
        &foreign,
        &other,
        "context",
        "pdf",
        json!("9223372036854775807"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, foreign_body) =
        export_register(&app, &foreign, &other, "context", "pdf", first_id.clone()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_body, missing);
    let (status, _, other_kind) =
        export_register(&app, &cookie, &workspace, "parties", "pdf", first_id).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(other_kind, missing);
    let (status, _, foreign_workspace) =
        export_register(&app, &foreign, &workspace, "context", "pdf", Value::Null).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_workspace, missing);
    let (_, theirs) = req_json(&app, Method::GET, STATE, &foreign, None).await;
    assert_eq!(theirs["state"], "not_approved");
    assert_eq!(theirs["recordCount"], 0);

    let events: Vec<(String, String)> = sqlx::query_as(
        "SELECT kind, audit_item_id FROM access_events
         WHERE workspace_id = $1 AND kind IN ('isms_register_approved', 'isms_register_exported')
         ORDER BY id",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    let first_id = first["approval"]["id"].as_str().unwrap();
    let second_id = second["approval"]["id"].as_str().unwrap();
    assert_eq!(
        events,
        [
            ("isms_register_approved", first_id.to_owned()),
            ("isms_register_approved", second_id.to_owned()),
            ("isms_register_exported", format!("context:{first_id}")),
            ("isms_register_exported", "context:current".to_owned()),
            ("isms_register_exported", format!("context:{second_id}")),
        ]
        .map(|(kind, item)| (kind.to_owned(), item))
    );
}
