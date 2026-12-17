use axum::http::Method;
use chrono::Days;
use open_compliance_core::canonical_json::hex_lower;
use sha2::{Digest, Sha256};

use super::*;
use crate::control_register::program_risks::{
    method::RiskAssessmentMethod,
    snapshots::{FrozenRiskEntry, RiskAssessmentSnapshot},
};

const CONTROLS: &str = "/api/controls";
const ISO_SOA: &str = "/api/iso-27001/soa-versions";
const ISO_READINESS: &str = "/api/iso-27001/readiness";
const RISKS: &str = "/api/program/risks";
const RISK_METHOD: &str = "/api/program/risks/method";
const RISK_SNAPSHOTS: &str = "/api/program/risks/snapshots";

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

async fn req_raw(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>, bool) {
    let mut req = Request::builder()
        .method(method.clone())
        .uri(path)
        .header(header::COOKIE, cookie);
    if method != Method::GET {
        req = req.header(header::ORIGIN, ORIGIN);
    }
    if body.is_some() {
        req = req.header(header::CONTENT_TYPE, "application/json");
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
    let is_zip = response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v == "application/zip");
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, bytes, is_zip)
}

async fn req(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, bytes, is_zip) = req_raw(app, method, path, cookie, body).await;
    if is_zip {
        return (status, crate::handoff_package::test_support::unpack(&bytes));
    }
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, value)
}

/// Records one implementation status on a fresh SoA draft, so the draft has a decision to approve.
async fn decide_soa_entry(app: &Router, cookie: &str, workspace: &str, member: &str, soa_id: &str) {
    let (s, decided) = req(
        app,
        Method::PUT,
        &format!("{ISO_SOA}/{soa_id}"),
        cookie,
        Some(json!({
            "workspaceId": workspace,
            "memberId": member,
            "expectedRevision": 1,
            "entries": [{
                "annexACode": "A.5.1",
                "applicable": true,
                "implementationStatus": "implemented"
            }]
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{decided}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn engagement_scoping_for_iso_soa_and_risk_snapshots() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::handoff_package::signed_app(state, Path::new("unused"));
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let approver = sign_in(&app, &pool, &workspace, "approver", Role::Operator, None).await;
    let auditor = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;
    let outsider = sign_in(&app, &pool, &workspace, "outsider", Role::Reviewer, None).await;
    let foreign_reviewer = sign_in(
        &app,
        &pool,
        &other_workspace,
        "foreign-auditor",
        Role::Reviewer,
        None,
    )
    .await;

    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let next_week = today.checked_add_days(Days::new(7)).unwrap();

    // 1. Create a workspace control, link it to A.5.1 on SoA v1 before approval, approve v1 and v2,
    //    plus leave draft v3 unapproved.
    let (s, c_soa) = req(
        &app,
        Method::POST,
        CONTROLS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "sc-soa-ctrl",
            "title": "Information Security Policy Governance",
            "objective": "Maintain approved ISMS policies.",
            "scope": "ISMS",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{c_soa}");
    let c_soa_id = c_soa["control"]["id"].as_str().unwrap().to_owned();

    let (s, v1_draft) = req(
        &app,
        Method::POST,
        ISO_SOA,
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "soa-v1",
            "title": "ISO 27001 SoA v1"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v1_draft}");
    let v1_id = v1_draft["version"]["id"].as_str().unwrap().to_owned();
    let (s, v1_linked) = req(
        &app,
        Method::PUT,
        &format!("{ISO_SOA}/{v1_id}"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRevision": 1,
            "entries": [{
                "annexACode": "A.5.1",
                "applicable": true,
                "implementationStatus": "implemented",
                "linkedControlIds": [c_soa_id]
            }]
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v1_linked}");
    let (s, v1) = req(
        &app,
        Method::POST,
        &format!("{ISO_SOA}/{v1_id}/approve"),
        &approver,
        Some(json!({
            "workspaceId": workspace, "memberId": "approver", "requestId": "app-v1",
            "expectedRevision": 2
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v1}");

    let (s, v2_draft) = req(
        &app,
        Method::POST,
        ISO_SOA,
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "soa-v2",
            "title": "ISO 27001 SoA v2"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v2_draft}");
    let v2_id = v2_draft["version"]["id"].as_str().unwrap().to_owned();
    decide_soa_entry(&app, &operator, &workspace, "operator", &v2_id).await;
    let (s, _) = req(
        &app,
        Method::POST,
        &format!("{ISO_SOA}/{v2_id}/approve"),
        &approver,
        Some(json!({
            "workspaceId": workspace, "memberId": "approver", "requestId": "app-v2",
            "expectedRevision": 2
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    let (s, v3_draft) = req(
        &app,
        Method::POST,
        ISO_SOA,
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "soa-v3-draft",
            "title": "ISO 27001 SoA v3 Draft"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v3_draft}");
    let v3_draft_id = v3_draft["version"]["id"].as_str().unwrap().to_owned();

    // 2. Document method, record a risk + treatment item, freeze snapshots S1 and S2.
    assert_eq!(
        req(
            &app,
            Method::PUT,
            RISK_METHOD,
            &operator,
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "expectedRevision": 0,
                "title": "ISMS Risk Method",
                "likelihoodCriteria": { "low": "L", "medium": "M", "high": "H" },
                "impactCriteria": { "low": "L", "medium": "M", "high": "H" },
                "ratingMatrixNote": "3x3", "acceptanceCriteria": "High needs approval.",
                "reviewCadenceNote": "Annual"
            })),
        )
        .await
        .0,
        StatusCode::OK
    );
    let (s, risk) = req(
        &app,
        Method::POST,
        RISKS,
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "sc-risk",
            "title": "Backup exposure", "riskStatement": "Unencrypted backups.",
            "ownerMemberId": "operator", "likelihood": "medium", "impact": "high",
            "residualLikelihood": "low", "residualImpact": "low",
            "annexACodes": ["A.8.13"],
            "treatment": { "strategy": "mitigate", "rationale": "Encrypt all backups." }
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{risk}");
    let risk_id = risk["risk"]["id"].as_str().unwrap();
    assert_eq!(
        req(
            &app,
            Method::POST,
            &format!("{RISKS}/{risk_id}/treatment-items"),
            &operator,
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "requestId": "sc-item",
                "title": "Verify KMS rotation", "ownerMemberId": "operator", "dueOn": next_week
            })),
        )
        .await
        .0,
        StatusCode::CREATED
    );

    // Also add an approved accepted risk (with both ownerAcceptance AND approved acceptance
    // decision) before freezing S1 so nested PersonRef stripping is exercised end-to-end.
    let (s, risk2) = req(
        &app,
        Method::POST,
        RISKS,
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "sc-risk-accept",
            "title": "Minor archival latency", "riskStatement": "Cold archive restore takes 2h.",
            "ownerMemberId": "operator", "likelihood": "low", "impact": "low",
            "treatment": { "strategy": "accept", "rationale": "Within tolerance." }
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{risk2}");
    let risk2_id = risk2["risk"]["id"].as_str().unwrap().to_owned();
    let (s, _) = req(
        &app,
        Method::POST,
        &format!("{RISKS}/{risk2_id}/owner-acceptance"),
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "sc-owner-acc",
            "expectedRevision": 1
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, prop) = req(
        &app,
        Method::POST,
        &format!("{RISKS}/{risk2_id}/acceptances"),
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "sc-prop-acc",
            "expectedRevision": 1,
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Low impact exposure within appetite.",
            "reviewOn": next_week
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{prop}");
    let acc_id = prop["risk"]["acceptance"]["id"].as_str().unwrap();
    let (s, dec) = req(
        &app,
        Method::POST,
        &format!("{RISKS}/{risk2_id}/acceptances/{acc_id}/decision"),
        &approver,
        Some(json!({
            "workspaceId": workspace, "memberId": "approver", "requestId": "sc-dec-acc",
            "decision": "approved", "reason": "Approved per documented criteria."
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{dec}");

    let (s, s1_res) = req(
        &app,
        Method::POST,
        RISK_SNAPSHOTS,
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "snap-s1",
            "title": "Stage 1 Risk Snapshot S1"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{s1_res}");
    let s1_id = s1_res["snapshot"]["id"].as_str().unwrap().to_owned();

    let (s, s2_res) = req(
        &app,
        Method::POST,
        RISK_SNAPSHOTS,
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "snap-s2",
            "title": "Unselected Risk Snapshot S2"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{s2_res}");
    let s2_id = s2_res["snapshot"]["id"].as_str().unwrap().to_owned();

    // 3. Create engagement E1 selecting approved v1 & frozen S1 (refuses draft v3 with 409).
    let (s, draft_refused) = req(
        &app,
        Method::POST,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-draft-refused",
            "title": "Refused Draft SoA Engagement",
            "reviewerMemberId": "auditor",
            "assuranceType": "iso27001_stage1",
            "asOfOn": today,
            "accessStartsOn": today,
            "accessEndsOn": next_week,
            "selections": [],
            "iso27001SoaVersionId": v3_draft_id
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{draft_refused}");
    assert_eq!(draft_refused["error"], "iso27001_soa_not_approved");

    let (s, e1) = req(
        &app,
        Method::POST,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-iso-1",
            "title": "ISO 27001 Stage 1 Audit",
            "reviewerMemberId": "auditor",
            "assuranceType": "iso27001_stage1",
            "asOfOn": today,
            "accessStartsOn": today,
            "accessEndsOn": next_week,
            "selections": [],
            "iso27001SoaVersionId": v1_id,
            "riskSnapshotIds": [s1_id]
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e1}");
    let e1_id = e1["id"].as_str().unwrap().to_owned();

    // Also confirm PUT rejects draft SoA v3 with 409 iso27001_soa_not_approved.
    let (s, put_draft) = req(
        &app,
        Method::PUT,
        &format!("{ENGAGEMENTS}/{e1_id}/iso-27001-soa"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "soaVersionId": v3_draft_id
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{put_draft}");
    assert_eq!(put_draft["error"], "iso27001_soa_not_approved");

    // Before release, auditor receives byte-identical 404 on selected SoA & risk snapshot.
    let (s_unrel_soa, b_unrel_soa, _) = req_raw(
        &app,
        Method::GET,
        &format!("{ENGAGEMENTS}/{e1_id}/iso-27001-soa"),
        &auditor,
        None,
    )
    .await;
    let (s_unrel_snap, b_unrel_snap, _) = req_raw(
        &app,
        Method::GET,
        &format!("{ENGAGEMENTS}/{e1_id}/risk-snapshots/{s1_id}"),
        &auditor,
        None,
    )
    .await;
    let (s_missing_eng, b_missing_eng, _) = req_raw(
        &app,
        Method::GET,
        &format!("{ENGAGEMENTS}/missing-engagement/iso-27001-soa"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(s_unrel_soa, StatusCode::NOT_FOUND);
    assert_eq!(s_unrel_snap, StatusCode::NOT_FOUND);
    assert_eq!(s_missing_eng, StatusCode::NOT_FOUND);
    assert_eq!(b_unrel_soa, b_missing_eng);
    assert_eq!(b_unrel_snap, b_missing_eng);

    release(&app, &operator, &e1).await;

    // Positive control: operator reads DO carry active: true on PersonRef objects.
    let (s, op_detail) = req(
        &app,
        Method::GET,
        &format!("{ENGAGEMENTS}/{e1_id}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{op_detail}");
    assert_eq!(op_detail["iso27001Soa"]["createdBy"]["active"], true);
    assert_eq!(op_detail["iso27001Soa"]["updatedBy"]["active"], true);
    assert_eq!(op_detail["iso27001Soa"]["approvedBy"]["active"], true);
    assert_eq!(op_detail["riskSnapshots"][0]["capturedBy"]["active"], true);

    let (s, op_soa) = req(
        &app,
        Method::GET,
        &format!("{ISO_SOA}/{v1_id}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{op_soa}");
    assert_eq!(op_soa["version"]["createdBy"]["active"], true);
    assert_eq!(op_soa["version"]["updatedBy"]["active"], true);
    assert_eq!(op_soa["version"]["approvedBy"]["active"], true);

    let (s, op_snap) = req(
        &app,
        Method::GET,
        &format!("{RISK_SNAPSHOTS}/{s1_id}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{op_snap}");
    assert_eq!(op_snap["snapshot"]["capturedBy"]["active"], true);
    assert_eq!(op_snap["snapshot"]["method"]["updatedBy"]["active"], true);
    assert_eq!(op_snap["snapshot"]["risks"][0]["owner"]["active"], true);
    assert_eq!(
        op_snap["snapshot"]["risks"][0]["treatmentItems"][0]["owner"]["active"],
        true
    );
    assert_eq!(op_snap["snapshot"]["risks"][1]["owner"]["active"], true);
    assert_eq!(
        op_snap["snapshot"]["risks"][1]["ownerAcceptance"]["acceptedBy"]["active"],
        true
    );
    assert_eq!(
        op_snap["snapshot"]["risks"][1]["acceptance"]["proposedBy"]["active"],
        true
    );
    assert_eq!(
        op_snap["snapshot"]["risks"][1]["acceptance"]["decision"]["decidedBy"]["active"],
        true
    );

    // 4. Reviewer reads engagement detail, selected v1, and selected S1; person active stripped!
    let (s, detail) = req(
        &app,
        Method::GET,
        &format!("{ENGAGEMENTS}/{e1_id}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{detail}");
    assert_eq!(detail["iso27001Soa"]["id"], v1_id);
    assert_eq!(detail["riskSnapshots"].as_array().unwrap().len(), 1);
    assert_eq!(detail["riskSnapshots"][0]["id"], s1_id);
    assert_eq!(detail["engagement"]["reviewItems"], 2);
    assert_eq!(detail["engagement"]["itemsToReview"], 2);
    assert_eq!(detail["reviewSummary"]["waitingForReview"], 2);
    assert!(detail["iso27001Soa"]["createdBy"].get("active").is_none());
    assert!(detail["iso27001Soa"]["updatedBy"].get("active").is_none());
    assert!(detail["iso27001Soa"]["approvedBy"].get("active").is_none());
    assert!(
        detail["riskSnapshots"][0]["capturedBy"]
            .get("active")
            .is_none()
    );
    assert_eq!(detail, crate::people::without_status(&detail));

    let (s, soa_read) = req(
        &app,
        Method::GET,
        &format!("{ENGAGEMENTS}/{e1_id}/iso-27001-soa"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{soa_read}");
    assert_eq!(soa_read["version"]["id"], v1_id);
    let soa_read_entries = soa_read["entries"].as_array().unwrap();
    assert_eq!(soa_read_entries.len(), 93);
    assert!(
        soa_read_entries
            .iter()
            .all(|e| e["suggestedExclusion"].is_null())
    );
    let soa_read_a51 = soa_read_entries
        .iter()
        .find(|e| e["annexACode"] == "A.5.1")
        .unwrap();
    assert_eq!(soa_read_a51["linkedControls"][0]["controlId"], c_soa_id);
    assert!(
        soa_read_a51["linkedControls"][0]
            .get("evidenceDefined")
            .is_none()
    );
    assert!(
        soa_read_a51["linkedControls"][0]
            .get("readinessState")
            .is_none()
    );
    assert!(soa_read["version"]["createdBy"].get("active").is_none());
    assert!(soa_read["version"]["updatedBy"].get("active").is_none());
    assert!(soa_read["version"]["approvedBy"].get("active").is_none());
    assert_eq!(soa_read, crate::people::without_status(&soa_read));

    let (s, snap_read) = req(
        &app,
        Method::GET,
        &format!("{ENGAGEMENTS}/{e1_id}/risk-snapshots/{s1_id}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{snap_read}");
    assert_eq!(snap_read["snapshot"]["id"], s1_id);
    assert!(snap_read["snapshot"]["capturedBy"].get("active").is_none());
    assert!(
        snap_read["snapshot"]["method"]["updatedBy"]
            .get("active")
            .is_none()
    );
    assert!(
        snap_read["snapshot"]["risks"][0]["owner"]
            .get("active")
            .is_none()
    );
    assert!(
        snap_read["snapshot"]["risks"][0]["treatmentItems"][0]["owner"]
            .get("active")
            .is_none()
    );
    assert!(
        snap_read["snapshot"]["risks"][1]["owner"]
            .get("active")
            .is_none()
    );
    assert!(
        snap_read["snapshot"]["risks"][1]["ownerAcceptance"]["acceptedBy"]
            .get("active")
            .is_none()
    );
    assert!(
        snap_read["snapshot"]["risks"][1]["acceptance"]["proposedBy"]
            .get("active")
            .is_none()
    );
    assert!(
        snap_read["snapshot"]["risks"][1]["acceptance"]["decision"]["decidedBy"]
            .get("active")
            .is_none()
    );
    assert_eq!(snap_read, crate::people::without_status(&snap_read));
    // Reviewer GET snapshot hashes byte-for-byte to contentDigest without extra stripping (355-7).
    let reviewer_snap: RiskAssessmentSnapshot =
        serde_json::from_value(snap_read["snapshot"].clone()).unwrap();
    assert_eq!(
        recompute_snapshot_digest(&reviewer_snap),
        reviewer_snap.header.content_digest
    );

    // 5. Reviewer scoping boundaries: unselected S2, unassigned reviewer, foreign workspace ->
    //    byte-identical 404; operator-only routes -> 403.
    let (s_u, b_u, _) = req_raw(
        &app,
        Method::GET,
        &format!("{ENGAGEMENTS}/{e1_id}/risk-snapshots/{s2_id}"),
        &auditor,
        None,
    )
    .await;
    let (s_m, b_m, _) = req_raw(
        &app,
        Method::GET,
        &format!("{ENGAGEMENTS}/{e1_id}/risk-snapshots/999999"),
        &auditor,
        None,
    )
    .await;
    let (s_o, b_o, _) = req_raw(
        &app,
        Method::GET,
        &format!("{ENGAGEMENTS}/{e1_id}/iso-27001-soa"),
        &outsider,
        None,
    )
    .await;
    let (s_f, b_f, _) = req_raw(
        &app,
        Method::GET,
        &format!("{ENGAGEMENTS}/{e1_id}/risk-snapshots/{s1_id}"),
        &foreign_reviewer,
        None,
    )
    .await;
    assert_eq!(s_u, StatusCode::NOT_FOUND);
    assert_eq!(s_m, StatusCode::NOT_FOUND);
    assert_eq!(s_o, StatusCode::NOT_FOUND);
    assert_eq!(s_f, StatusCode::NOT_FOUND);
    assert_eq!(b_u, b_m);
    assert_eq!(b_u, b_o);
    assert_eq!(b_u, b_f);

    // 5b. Program responsibilities: until the operator shares them they read as missing; once
    //     shared, the assigned reviewer reads who holds each one, without membership status, and
    //     cannot share or stop sharing; an unassigned or foreign reviewer still reads a missing
    //     record.
    let shared_path = format!("{ENGAGEMENTS}/{e1_id}/responsibilities");
    let (s, b_unshared, _) = req_raw(&app, Method::GET, &shared_path, &auditor, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(b_unshared, b_u);
    let (s, held) = req(
        &app,
        Method::PUT,
        "/api/program/responsibilities/privacy",
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "hold-privacy",
            "expectedRevision": 0, "name": "Privacy",
            "description": "Answers for personal data.", "holderMemberId": "approver"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{held}");
    let actor = json!({"workspaceId": workspace, "memberId": "auditor"});
    let (s, refused) = req(&app, Method::PUT, &shared_path, &auditor, Some(actor)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["error"], "role_not_allowed");
    let actor = json!({"workspaceId": workspace, "memberId": "operator"});
    let (s, shared) = req(&app, Method::PUT, &shared_path, &operator, Some(actor)).await;
    assert_eq!(s, StatusCode::CREATED, "{shared}");
    let privacy = |view: &Value| {
        view["responsibilities"]["responsibilities"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["key"] == "privacy")
            .unwrap()["holder"]
            .clone()
    };
    assert_eq!(privacy(&shared)["active"], true);
    let (s, read) = req(&app, Method::GET, &shared_path, &auditor, None).await;
    assert_eq!(s, StatusCode::OK, "{read}");
    assert_eq!(
        read["responsibilities"]["responsibilities"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    assert_eq!(privacy(&read)["id"], "approver");
    assert!(privacy(&read).get("active").is_none(), "{read}");
    assert_eq!(
        read["responsibilities"]["changes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    // A holder whose access ended holds nothing from then on, though no change was recorded.
    let (s, gone) = req(
        &app,
        Method::POST,
        "/api/members/approver/deactivate",
        &operator,
        Some(
            json!({"workspaceId": workspace, "memberId": "operator", "requestId": "approver-left"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{gone}");
    let (s, read) = req(&app, Method::GET, &shared_path, &auditor, None).await;
    assert_eq!(s, StatusCode::OK, "{read}");
    assert_eq!(privacy(&read), Value::Null);
    let changes = &read["responsibilities"]["changes"];
    assert_eq!(changes.as_array().unwrap().len(), 2, "{changes}");
    assert_eq!(changes[0]["previousHolder"]["id"], "approver");
    assert_eq!(changes[0]["holder"], Value::Null);
    let (s, refused) = req(&app, Method::DELETE, &shared_path, &auditor, None).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{refused}");
    for stranger in [&outsider, &foreign_reviewer] {
        let (s, body, _) = req_raw(&app, Method::GET, &shared_path, stranger, None).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        assert_eq!(body, b_u);
    }

    for op_path in [
        format!("{ISO_SOA}/{v1_id}"),
        ISO_READINESS.to_owned(),
        format!("{RISK_SNAPSHOTS}/{s1_id}"),
    ] {
        let (st, res) = req(&app, Method::GET, &op_path, &auditor, None).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{op_path}: {res}");
        assert_eq!(res["error"], "role_not_allowed");
    }

    // 6. Reviewer records dispositions on selected SoA v1 & selected Snapshot S1; unselected -> 404.
    let fb_path = format!("{ENGAGEMENTS}/{e1_id}/feedback");
    let (s, fb_soa) = req(
        &app,
        Method::POST,
        &fb_path,
        &auditor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "requestId": "disp-soa-1",
            "action": "disposition",
            "selection": { "kind": "iso27001_soa", "soaVersionId": v1_id },
            "disposition": "accepted",
            "rationale": "All 93 Annex A controls accounted for."
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{fb_soa}");
    assert_eq!(fb_soa["selection"]["kind"], "iso27001_soa");
    assert_eq!(fb_soa["selection"]["soaVersionId"], v1_id);

    let (s, fb_snap) = req(
        &app,
        Method::POST,
        &fb_path,
        &auditor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "requestId": "disp-snap-1",
            "action": "disposition",
            "selection": { "kind": "risk_snapshot", "snapshotId": s1_id },
            "disposition": "exception_noted",
            "rationale": "Residual rating evidence needs confirmation."
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{fb_snap}");
    let fb_snap_id = fb_snap["id"].as_str().unwrap().to_owned();

    // Unselected v2 / S2 refused with 404.
    let (s, _) = req(
        &app,
        Method::POST,
        &fb_path,
        &auditor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "requestId": "disp-unselected-v2",
            "action": "disposition",
            "selection": { "kind": "iso27001_soa", "soaVersionId": v2_id },
            "disposition": "accepted",
            "rationale": "Should not be reachable."
        })),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Reviewed selections cannot be replaced or removed (409).
    let (s, _) = req(
        &app,
        Method::PUT,
        &format!("{ENGAGEMENTS}/{e1_id}/iso-27001-soa"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "soaVersionId": v2_id
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = req(
        &app,
        Method::DELETE,
        &format!("{ENGAGEMENTS}/{e1_id}/iso-27001-soa"),
        &operator,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = req(
        &app,
        Method::DELETE,
        &format!("{ENGAGEMENTS}/{e1_id}/risk-snapshots/{s1_id}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Operator converts snapshot exception_noted disposition into a nonconformity!
    let (s, nc) = req(
        &app,
        Method::POST,
        &format!("{ENGAGEMENTS}/{e1_id}/feedback/{fb_snap_id}/nonconformity"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "nc-from-snap",
            "severity": "medium",
            "ownerMemberId": "operator"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{nc}");
    assert!(
        nc["nonconformity"]["title"]
            .as_str()
            .unwrap()
            .contains("Stage 1 Risk Snapshot S1")
    );

    // Engagement review summary reflects both dispositions.
    let (s, detail_after) = req(
        &app,
        Method::GET,
        &format!("{ENGAGEMENTS}/{e1_id}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{detail_after}");
    assert_eq!(detail_after["engagement"]["itemsToReview"], 0);
    assert_eq!(detail_after["reviewSummary"]["accepted"], 1);
    assert_eq!(detail_after["reviewSummary"]["flagged"], 1);
    assert_eq!(detail_after["reviewSummary"]["waitingForReview"], 0);

    // /api/iso-27001/readiness returns reviewerDispositions separately from org readiness.
    let (s, isms) = req(
        &app,
        Method::GET,
        &format!("{ISO_READINESS}?engagementId={e1_id}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{isms}");
    let disps = isms["reviewerDispositions"].as_array().unwrap();
    assert_eq!(disps.len(), 2);
    assert!(disps.iter().any(|d| d["targetKind"] == "iso27001_soa"
        && d["targetId"] == v1_id
        && d["disposition"] == "accepted"));
    assert!(disps.iter().any(|d| {
        d["targetKind"] == "risk_snapshot"
            && d["targetId"] == s1_id
            && d["disposition"] == "exception_noted"
    }));

    // 7. Signed handoff ZIP contains selected v1 & S1 with reviewer person active stripped,
    //    omitted draft SoA fields, reproducible snapshot digest, and manifest statementOfApplicability included.
    let (s, zip_bytes, is_zip) = req_raw(
        &app,
        Method::POST,
        &format!("{ENGAGEMENTS}/{e1_id}/export"),
        &auditor,
        Some(json!({ "workspaceId": workspace, "memberId": "auditor" })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(is_zip);
    let handoff = crate::handoff_package::test_support::unpack(&zip_bytes);
    let manifest =
        serde_json::to_value(crate::handoff_package::test_support::manifest(&zip_bytes)).unwrap();
    assert!(
        manifest["sections"].as_array().unwrap().iter().any(|sec| {
            sec["name"] == "statementOfApplicability" && sec["status"] == "included"
        })
    );
    assert_eq!(handoff["iso27001Soa"]["formatVersion"], 1);
    assert_eq!(handoff["iso27001Soa"]["version"]["id"], v1_id);
    let handoff_entries = handoff["iso27001Soa"]["entries"].as_array().unwrap();
    assert_eq!(handoff_entries.len(), 93);
    assert!(
        handoff_entries
            .iter()
            .all(|e| e["suggestedExclusion"].is_null())
    );
    let handoff_a51 = handoff_entries
        .iter()
        .find(|e| e["annexACode"] == "A.5.1")
        .unwrap();
    assert_eq!(handoff_a51["linkedControls"][0]["controlId"], c_soa_id);
    assert!(
        handoff_a51["linkedControls"][0]
            .get("evidenceDefined")
            .is_none()
    );
    assert!(
        handoff_a51["linkedControls"][0]
            .get("readinessState")
            .is_none()
    );
    assert!(
        handoff["iso27001Soa"]["version"]["createdBy"]
            .get("active")
            .is_none()
    );
    assert!(
        handoff["iso27001Soa"]["version"]["updatedBy"]
            .get("active")
            .is_none()
    );
    assert!(
        handoff["iso27001Soa"]["version"]["approvedBy"]
            .get("active")
            .is_none()
    );
    assert_eq!(handoff["riskSnapshots"].as_array().unwrap().len(), 1);
    assert_eq!(handoff["riskSnapshots"][0]["id"], s1_id);
    assert!(
        handoff["riskSnapshots"][0]["capturedBy"]
            .get("active")
            .is_none()
    );
    assert!(
        handoff["riskSnapshots"][0]["method"]["updatedBy"]
            .get("active")
            .is_none()
    );
    assert!(
        handoff["riskSnapshots"][0]["risks"][0]["owner"]
            .get("active")
            .is_none()
    );
    assert!(
        handoff["riskSnapshots"][0]["risks"][0]["treatmentItems"][0]["owner"]
            .get("active")
            .is_none()
    );
    assert!(
        handoff["riskSnapshots"][0]["risks"][1]["owner"]
            .get("active")
            .is_none()
    );
    assert!(
        handoff["riskSnapshots"][0]["risks"][1]["ownerAcceptance"]["acceptedBy"]
            .get("active")
            .is_none()
    );
    assert!(
        handoff["riskSnapshots"][0]["risks"][1]["acceptance"]["proposedBy"]
            .get("active")
            .is_none()
    );
    assert!(
        handoff["riskSnapshots"][0]["risks"][1]["acceptance"]["decision"]["decidedBy"]
            .get("active")
            .is_none()
    );
    assert_eq!(handoff, crate::people::without_status(&handoff));
    let handoff_snap: RiskAssessmentSnapshot =
        serde_json::from_value(handoff["riskSnapshots"][0].clone()).unwrap();
    assert_eq!(
        recompute_snapshot_digest(&handoff_snap),
        handoff_snap.header.content_digest
    );

    // 8. Unreviewed engagement E2 supports POST/PUT/in-place replace and bodyless DELETE cleanly.
    //    Also assign auditor to E2 and release E2 so revoking E1 keeps auditor's session active
    //    and yields byte-identical 404 on revoked E1 routes.
    let (s, e2) = req(
        &app,
        Method::POST,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-iso-2",
            "title": "ISO 27001 Surveillance Audit",
            "reviewerMemberId": "auditor",
            "assuranceType": "iso27001_stage1",
            "asOfOn": today,
            "accessStartsOn": today,
            "accessEndsOn": next_week,
            "selections": [],
            "riskSnapshotIds": [s1_id]
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e2}");
    let e2_id = e2["id"].as_str().unwrap();

    // Attach v1 via PUT (201), replace with v2 (200), remove via bodyless DELETE (204).
    let (s, _) = req(
        &app,
        Method::PUT,
        &format!("{ENGAGEMENTS}/{e2_id}/iso-27001-soa"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator", "soaVersionId": v1_id })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = req(
        &app,
        Method::PUT,
        &format!("{ENGAGEMENTS}/{e2_id}/iso-27001-soa"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator", "soaVersionId": v2_id })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = req(
        &app,
        Method::DELETE,
        &format!("{ENGAGEMENTS}/{e2_id}/iso-27001-soa"),
        &operator,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    // Attach S2 via POST (201), remove S1 via bodyless DELETE (204).
    let (s, _) = req(
        &app,
        Method::POST,
        &format!("{ENGAGEMENTS}/{e2_id}/risk-snapshots"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator", "snapshotId": s2_id })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = req(
        &app,
        Method::DELETE,
        &format!("{ENGAGEMENTS}/{e2_id}/risk-snapshots/{s1_id}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    // Cross-workspace operator selection of workspace B's approved SoA & snapshot returns 404
    // on POST /audit-engagements, PUT /iso-27001-soa, and POST /risk-snapshots (355-8).
    let foreign_operator = sign_in(
        &app,
        &pool,
        &other_workspace,
        "foreign-op",
        Role::Operator,
        None,
    )
    .await;
    let (s, f_soa_draft) = req(
        &app,
        Method::POST,
        ISO_SOA,
        &foreign_operator,
        Some(json!({
            "workspaceId": other_workspace,
            "memberId": "foreign-op",
            "requestId": "foreign-soa-v1",
            "title": "Foreign SoA"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{f_soa_draft}");
    let foreign_soa_id = f_soa_draft["version"]["id"].as_str().unwrap().to_owned();
    decide_soa_entry(
        &app,
        &foreign_operator,
        &other_workspace,
        "foreign-op",
        &foreign_soa_id,
    )
    .await;
    let (s, f_soa_app) = req(
        &app,
        Method::POST,
        &format!("{ISO_SOA}/{foreign_soa_id}/approve"),
        &foreign_operator,
        Some(json!({
            "workspaceId": other_workspace,
            "memberId": "foreign-op",
            "requestId": "foreign-soa-app",
            "expectedRevision": 2,
            "singleOperator": true
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{f_soa_app}");
    let (s, f_snap) = req(
        &app,
        Method::POST,
        RISK_SNAPSHOTS,
        &foreign_operator,
        Some(json!({
            "workspaceId": other_workspace,
            "memberId": "foreign-op",
            "requestId": "foreign-snap-1",
            "title": "Foreign Risk Snapshot"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{f_snap}");
    let foreign_snap_id = f_snap["snapshot"]["id"].as_str().unwrap().to_owned();

    let (s, _) = req(
        &app,
        Method::POST,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-foreign-soa",
            "title": "Cross-Workspace SoA Attempt",
            "assuranceType": "iso27001_stage1",
            "asOfOn": today,
            "accessStartsOn": today,
            "accessEndsOn": next_week,
            "selections": [],
            "iso27001SoaVersionId": foreign_soa_id
        })),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s_f_snap, b_f_snap, _) = req_raw(
        &app,
        Method::POST,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-foreign-snap",
            "title": "Cross-Workspace Snapshot Attempt",
            "assuranceType": "iso27001_stage1",
            "asOfOn": today,
            "accessStartsOn": today,
            "accessEndsOn": next_week,
            "selections": [],
            "riskSnapshotIds": [foreign_snap_id]
        })),
    )
    .await;
    let (s_m_snap, b_m_snap, _) = req_raw(
        &app,
        Method::POST,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-missing-snap",
            "title": "Missing Snapshot Attempt",
            "assuranceType": "iso27001_stage1",
            "asOfOn": today,
            "accessStartsOn": today,
            "accessEndsOn": next_week,
            "selections": [],
            "riskSnapshotIds": ["9999999"]
        })),
    )
    .await;
    assert_eq!(s_f_snap, StatusCode::CONFLICT);
    assert_eq!(s_m_snap, StatusCode::CONFLICT);
    assert_eq!(b_f_snap, b_m_snap);
    let parsed_f_snap: Value = serde_json::from_slice(&b_f_snap).unwrap();
    assert_eq!(parsed_f_snap["error"], "selection_unavailable");
    let (s, _) = req(
        &app,
        Method::PUT,
        &format!("{ENGAGEMENTS}/{e2_id}/iso-27001-soa"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "soaVersionId": foreign_soa_id
        })),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = req(
        &app,
        Method::POST,
        &format!("{ENGAGEMENTS}/{e2_id}/risk-snapshots"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "snapshotId": foreign_snap_id
        })),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Re-attach v1 to E2 before releasing so follow_up-only lock can be verified on both SoA and S2.
    let (s, _) = req(
        &app,
        Method::PUT,
        &format!("{ENGAGEMENTS}/{e2_id}/iso-27001-soa"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator", "soaVersionId": v1_id })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);

    // 9. Release E2, verify follow_up-only feedback locks SoA & snapshot selections with 409,
    //    revoke E1, and confirm auditor receives byte-identical 404 on revoked E1.
    release(&app, &operator, &e2).await;

    let e2_fb_path = format!("{ENGAGEMENTS}/{e2_id}/feedback");
    let (s, fu_soa) = req(
        &app,
        Method::POST,
        &e2_fb_path,
        &auditor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "requestId": "fu-soa-e2",
            "action": "follow_up",
            "selection": { "kind": "iso27001_soa", "soaVersionId": v1_id },
            "prompt": "Please clarify scope of A.5.1."
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{fu_soa}");
    let (s, fu_snap) = req(
        &app,
        Method::POST,
        &e2_fb_path,
        &auditor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "requestId": "fu-snap-e2",
            "action": "follow_up",
            "selection": { "kind": "risk_snapshot", "snapshotId": s2_id },
            "prompt": "Please confirm treatment dates."
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{fu_snap}");

    let (s, _) = req(
        &app,
        Method::PUT,
        &format!("{ENGAGEMENTS}/{e2_id}/iso-27001-soa"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator", "soaVersionId": v2_id })),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = req(
        &app,
        Method::DELETE,
        &format!("{ENGAGEMENTS}/{e2_id}/iso-27001-soa"),
        &operator,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = req(
        &app,
        Method::DELETE,
        &format!("{ENGAGEMENTS}/{e2_id}/risk-snapshots/{s2_id}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, revoked) = req(
        &app,
        Method::POST,
        &format!("{ENGAGEMENTS}/{e1_id}/revoke"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{revoked}");
    let (s_rev_soa, b_rev_soa, _) = req_raw(
        &app,
        Method::GET,
        &format!("{ENGAGEMENTS}/{e1_id}/iso-27001-soa"),
        &auditor,
        None,
    )
    .await;
    let (s_rev_snap, b_rev_snap, _) = req_raw(
        &app,
        Method::GET,
        &format!("{ENGAGEMENTS}/{e1_id}/risk-snapshots/{s1_id}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(s_rev_soa, StatusCode::NOT_FOUND);
    assert_eq!(s_rev_snap, StatusCode::NOT_FOUND);
    assert_eq!(b_rev_soa, b_missing_eng);
    assert_eq!(b_rev_snap, b_missing_eng);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn engagement_selection_cap_allows_soa_replace_at_limit() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::handoff_package::signed_app(state, Path::new("unused"));
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let approver = sign_in(&app, &pool, &workspace, "approver", Role::Operator, None).await;

    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let next_week = today.checked_add_days(Days::new(7)).unwrap();

    // Approve two ISO 27001 SoA versions (v1 and v2).
    let mut soa_ids = Vec::with_capacity(2);
    for idx in 1..=2 {
        let (s, draft) = req(
            &app,
            Method::POST,
            ISO_SOA,
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": format!("cap-soa-{idx}"),
                "title": format!("Cap Test SoA v{idx}")
            })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{draft}");
        let id = draft["version"]["id"].as_str().unwrap().to_owned();
        decide_soa_entry(&app, &operator, &workspace, "operator", &id).await;
        let (s, approved) = req(
            &app,
            Method::POST,
            &format!("{ISO_SOA}/{id}/approve"),
            &approver,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "approver",
                "requestId": format!("cap-app-{idx}"),
                "expectedRevision": 2
            })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{approved}");
        soa_ids.push(id);
    }

    // Freeze 50 risk snapshots so 1 SoA + 49 snapshots fills MAX_SELECTIONS = 50, leaving 1 extra.
    let mut snap_ids = Vec::with_capacity(50);
    for idx in 1..=50 {
        let (s, snap) = req(
            &app,
            Method::POST,
            RISK_SNAPSHOTS,
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": format!("cap-snap-{idx}"),
                "title": format!("Cap Snapshot {idx}")
            })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{snap}");
        snap_ids.push(snap["snapshot"]["id"].as_str().unwrap().to_owned());
    }

    // Pin 1 SoA + 49 snapshots = 50/50 pinned records.
    let (s, eng) = req(
        &app,
        Method::POST,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "cap-eng",
            "title": "Selection Cap Engagement",
            "assuranceType": "iso27001_stage1",
            "asOfOn": today,
            "accessStartsOn": today,
            "accessEndsOn": next_week,
            "selections": [],
            "iso27001SoaVersionId": soa_ids[0],
            "riskSnapshotIds": &snap_ids[..49]
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{eng}");
    let eng_id = eng["id"].as_str().unwrap();

    // 51st selection is refused with 409 audit_selection_limit.
    let (s, capped) = req(
        &app,
        Method::POST,
        &format!("{ENGAGEMENTS}/{eng_id}/risk-snapshots"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "snapshotId": snap_ids[49]
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{capped}");
    assert_eq!(capped["error"], "audit_selection_limit");

    // In-place PUT /iso-27001-soa replacement at 50/50 succeeds with 200 OK.
    let (s, replaced) = req(
        &app,
        Method::PUT,
        &format!("{ENGAGEMENTS}/{eng_id}/iso-27001-soa"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "soaVersionId": soa_ids[1]
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{replaced}");
    assert_eq!(replaced["iso27001Soa"]["id"], soa_ids[1]);
}
