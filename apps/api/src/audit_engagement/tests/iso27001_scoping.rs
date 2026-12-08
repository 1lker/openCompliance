use axum::http::Method;
use chrono::Days;

use super::*;

const ISO_SOA: &str = "/api/iso-27001/soa-versions";
const ISO_READINESS: &str = "/api/iso-27001/readiness";
const RISKS: &str = "/api/program/risks";
const RISK_METHOD: &str = "/api/program/risks/method";
const RISK_SNAPSHOTS: &str = "/api/program/risks/snapshots";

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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn engagement_scoping_for_iso_soa_and_risk_snapshots() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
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

    // 1. Approve SoA v1 and v2, plus leave draft v3 unapproved.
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
    let (s, v1) = req(
        &app,
        Method::POST,
        &format!("{ISO_SOA}/{v1_id}/approve"),
        &approver,
        Some(json!({
            "workspaceId": workspace, "memberId": "approver", "requestId": "app-v1",
            "expectedRevision": 1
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
    let (s, _) = req(
        &app,
        Method::POST,
        &format!("{ISO_SOA}/{v2_id}/approve"),
        &approver,
        Some(json!({
            "workspaceId": workspace, "memberId": "approver", "requestId": "app-v2",
            "expectedRevision": 1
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

    release(&app, &operator, &e1).await;

    // 4. Reviewer reads engagement detail, selected v1, and selected S1; person status stripped!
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
    assert!(detail["iso27001Soa"]["createdBy"].get("status").is_none());
    assert!(detail["iso27001Soa"]["approvedBy"].get("status").is_none());
    assert!(
        detail["riskSnapshots"][0]["capturedBy"]
            .get("status")
            .is_none()
    );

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
    assert_eq!(soa_read["entries"].as_array().unwrap().len(), 93);
    assert!(soa_read["version"]["createdBy"].get("status").is_none());
    assert!(soa_read["version"]["approvedBy"].get("status").is_none());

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
    assert!(snap_read["snapshot"]["capturedBy"].get("status").is_none());
    assert!(
        snap_read["snapshot"]["method"]["updatedBy"]
            .get("status")
            .is_none()
    );
    assert!(
        snap_read["snapshot"]["risks"][0]["owner"]
            .get("status")
            .is_none()
    );
    assert!(
        snap_read["snapshot"]["risks"][0]["treatmentItems"][0]["owner"]
            .get("status")
            .is_none()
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

    // 7. Signed handoff ZIP contains selected v1 & S1 with reviewer person status stripped.
    let (s, handoff) = req(
        &app,
        Method::POST,
        &format!("{ENGAGEMENTS}/{e1_id}/export"),
        &auditor,
        Some(json!({ "workspaceId": workspace, "memberId": "auditor" })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{handoff}");
    assert_eq!(handoff["iso27001Soa"]["formatVersion"], 1);
    assert_eq!(handoff["iso27001Soa"]["version"]["id"], v1_id);
    assert_eq!(
        handoff["iso27001Soa"]["entries"].as_array().unwrap().len(),
        93
    );
    assert!(
        handoff["iso27001Soa"]["version"]["approvedBy"]
            .get("status")
            .is_none()
    );
    assert_eq!(handoff["riskSnapshots"].as_array().unwrap().len(), 1);
    assert_eq!(handoff["riskSnapshots"][0]["id"], s1_id);
    assert!(
        handoff["riskSnapshots"][0]["capturedBy"]
            .get("status")
            .is_none()
    );
    assert!(
        handoff["riskSnapshots"][0]["risks"][0]["owner"]
            .get("status")
            .is_none()
    );

    // 8. Unreviewed engagement E2 supports POST/PUT/in-place replace and bodyless DELETE cleanly.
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
}
