use std::io::Cursor;

use chrono::{DateTime, Days};

use super::*;
use crate::handoff_package::{
    format::HANDOFF_FILE,
    test_support::{archive, files},
    verify::verify,
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const RISKS: &str = "/api/program/risks";

async fn set_display_name(pool: &PgPool, workspace: &str, member: &str, display_name: &str) {
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, $2, $3)
         ON CONFLICT (workspace_id, member_id)
         DO UPDATE SET display_name = EXCLUDED.display_name",
    )
    .bind(workspace)
    .bind(member)
    .bind(display_name)
    .execute(pool)
    .await
    .unwrap();
}

async fn export_raw(
    app: &Router,
    engagement_id: &str,
    cookie: &str,
    workspace: &str,
    member: &str,
) -> (StatusCode, Vec<u8>) {
    let response = send(
        app,
        &format!("{ENGAGEMENTS}/{engagement_id}/export"),
        Some(cookie),
        Some(json!({"workspaceId": workspace, "memberId": member})),
    )
    .await;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

async fn create_accept_risk(
    app: &Router,
    cookie: &str,
    workspace: &str,
    request_id: &str,
    title: &str,
    owner: &str,
) -> Value {
    let (status, created) = call(
        app,
        RISKS,
        cookie,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "recorder",
            "requestId": request_id,
            "title": title,
            "riskStatement": "Residual exposure accepted under risk appetite.",
            "ownerMemberId": owner,
            "likelihood": "low",
            "impact": "medium",
            "treatment": {
                "strategy": "accept",
                "rationale": "Reviewed periodically against risk appetite."
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    created["risk"].clone()
}

fn find_risk<'a>(risks: &'a Value, id: &str) -> &'a Value {
    risks
        .as_array()
        .unwrap()
        .iter()
        .find(|risk| risk["id"] == id)
        .unwrap_or_else(|| panic!("risk {id} not found in {risks}"))
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn pinned_risk_detail_and_signed_handoff_carry_owner_acceptance_beside_independent_approval()
{
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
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

    let recorder = sign_in(&app, &pool, &workspace, "recorder", Role::Operator, None).await;
    let owner = sign_in(&app, &pool, &workspace, "owner", Role::Operator, None).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = ARRAY['control_owner']::member_preset[]
         WHERE workspace_id = $1 AND member_id = 'owner'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let owner2 = sign_in(&app, &pool, &workspace, "owner2", Role::Operator, None).await;
    let approver = sign_in(&app, &pool, &workspace, "approver", Role::Operator, None).await;
    let auditor = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;
    let outsider = sign_in(&app, &pool, &workspace, "outsider", Role::Reviewer, None).await;
    let _foreign_owner =
        sign_in(&app, &pool, &other_workspace, "owner", Role::Operator, None).await;

    set_display_name(&pool, &workspace, "recorder", "Priya Shah").await;
    set_display_name(&pool, &workspace, "owner", "Samira Patel").await;
    set_display_name(&pool, &workspace, "owner2", "Devon Brooks").await;
    set_display_name(&pool, &workspace, "approver", "Lena Fischer").await;
    set_display_name(&pool, &workspace, "auditor", "Daniel Okafor").await;
    // Same member_id in another workspace with a different name must never leak into this workspace.
    set_display_name(&pool, &other_workspace, "owner", "Foreign Samira").await;

    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let review_on = today.checked_add_days(Days::new(30)).unwrap().to_string();

    // Risk A: owner residual-risk acceptance AND independent approval on revision 1.
    let risk_a = create_accept_risk(
        &app,
        &recorder,
        &workspace,
        "risk-both",
        "Legacy router firmware",
        "owner",
    )
    .await;
    let risk_a_id = risk_a["id"].as_str().unwrap().to_owned();
    let (status, owner_acc_a) = call(
        &app,
        &format!("{RISKS}/{risk_a_id}/owner-acceptance"),
        &owner,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "owner",
            "requestId": "owner-acc-a",
            "expectedRevision": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{owner_acc_a}");
    let recorded_owner_a = owner_acc_a["risk"]["ownerAcceptance"].clone();
    assert_eq!(recorded_owner_a["riskRevision"], 1);
    assert_eq!(recorded_owner_a["acceptedByMemberId"], "owner");
    assert_eq!(
        recorded_owner_a["acceptedBy"]["displayName"],
        "Samira Patel"
    );
    assert_eq!(recorded_owner_a["acceptedBy"]["active"], true);
    assert!(DateTime::parse_from_rfc3339(recorded_owner_a["acceptedAt"].as_str().unwrap()).is_ok());

    let (status, proposed_a) = call(
        &app,
        &format!("{RISKS}/{risk_a_id}/acceptances"),
        &recorder,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "recorder",
            "requestId": "prop-a",
            "expectedRevision": 1,
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Residual exposure stays within approved threshold.",
            "reviewOn": review_on
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed_a}");
    let acc_a_id = proposed_a["risk"]["acceptance"]["id"].as_str().unwrap();
    let (status, decided_a) = call(
        &app,
        &format!("{RISKS}/{risk_a_id}/acceptances/{acc_a_id}/decision"),
        &approver,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "approver",
            "requestId": "dec-a",
            "decision": "approved",
            "reason": "Independently verified against appetite.",
            "singleOperator": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{decided_a}");

    // Risk B: owner residual-risk acceptance ONLY (no independent acceptance).
    let risk_b = create_accept_risk(
        &app,
        &recorder,
        &workspace,
        "risk-owner-only",
        "Batch export latency",
        "owner",
    )
    .await;
    let risk_b_id = risk_b["id"].as_str().unwrap().to_owned();
    let (status, owner_acc_b) = call(
        &app,
        &format!("{RISKS}/{risk_b_id}/owner-acceptance"),
        &owner,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "owner",
            "requestId": "owner-acc-b",
            "expectedRevision": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{owner_acc_b}");
    let recorded_owner_b = owner_acc_b["risk"]["ownerAcceptance"].clone();

    // Risk C: no owner acceptance and no independent acceptance when pinned at rev 1.
    let risk_c = create_accept_risk(
        &app,
        &recorder,
        &workspace,
        "risk-unaccepted",
        "Cold storage restore delay",
        "owner",
    )
    .await;
    let risk_c_id = risk_c["id"].as_str().unwrap().to_owned();

    // Create and release an engagement, then pin all three risks at revision 1.
    let (status, vendor) = call(
        &app,
        "/api/vendors",
        &recorder,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "recorder",
            "requestId": "eng-vendor",
            "name": "Courier Mail",
            "service": "Synthetic email",
            "ownerMemberId": "recorder",
            "dataShared": "none",
            "processingRole": "none",
            "country": "Ireland"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{vendor}");
    let (status, engagement) = call(
        &app,
        ENGAGEMENTS,
        &recorder,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "recorder",
            "requestId": "eng-risks-460",
            "title": "ISO 27001 Risk Acceptance Audit",
            "reviewerMemberId": "auditor",
            "periodFrom": "2026-01-01",
            "periodUntil": "2027-01-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "selections": [],
            "vendorIds": [vendor["vendor"]["id"]]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let engagement_id = engagement["id"].as_str().unwrap().to_owned();
    release(&app, &recorder, &engagement).await;

    let (status, added) = call(
        &app,
        &format!("{ENGAGEMENTS}/{engagement_id}/evidence"),
        &recorder,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "recorder",
            "riskIds": [&risk_a_id, &risk_b_id, &risk_c_id]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{added}");

    // 1. Operator reads engagement detail: sees ownerAcceptance (with active: true) beside acceptance.
    let (status, op_detail) = call(
        &app,
        &format!("{ENGAGEMENTS}/{engagement_id}"),
        &recorder,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{op_detail}");
    let op_a = find_risk(&op_detail["risks"], &risk_a_id);
    assert_eq!(op_a["ownerAcceptance"], recorded_owner_a);
    assert_eq!(op_a["acceptance"]["state"], "approved");
    assert_eq!(
        op_a["acceptance"]["decision"]["decidedBy"]["id"],
        "approver"
    );
    assert_eq!(op_a["acceptance"]["decision"]["singleOperator"], false);
    let op_b = find_risk(&op_detail["risks"], &risk_b_id);
    assert_eq!(op_b["ownerAcceptance"], recorded_owner_b);
    assert_eq!(op_b["acceptance"], Value::Null);
    let op_c = find_risk(&op_detail["risks"], &risk_c_id);
    assert_eq!(op_c["ownerAcceptance"], Value::Null);
    assert_eq!(op_c["acceptance"], Value::Null);

    // 2. Assigned reviewer reads engagement detail: sees who/when for ownerAcceptance beside
    //    independent approval, with internal membership status (`active`) stripped everywhere.
    let (status, rev_detail) = call(
        &app,
        &format!("{ENGAGEMENTS}/{engagement_id}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev_detail}");
    assert_eq!(rev_detail, crate::people::without_status(&rev_detail));
    let rev_a = find_risk(&rev_detail["risks"], &risk_a_id);
    assert_eq!(
        rev_a["ownerAcceptance"],
        crate::people::without_status(&recorded_owner_a)
    );
    assert!(
        rev_a["ownerAcceptance"]["acceptedBy"]
            .get("active")
            .is_none()
    );
    assert_eq!(
        rev_a["ownerAcceptance"]["acceptedBy"]["displayName"],
        "Samira Patel"
    );
    assert_eq!(
        rev_a["acceptance"]["decision"]["decidedBy"]["id"],
        "approver"
    );
    assert!(
        rev_a["acceptance"]["decision"]["decidedBy"]
            .get("active")
            .is_none()
    );
    let rev_b = find_risk(&rev_detail["risks"], &risk_b_id);
    assert_eq!(
        rev_b["ownerAcceptance"],
        crate::people::without_status(&recorded_owner_b)
    );
    assert_eq!(rev_b["acceptance"], Value::Null);
    let rev_c = find_risk(&rev_detail["risks"], &risk_c_id);
    assert_eq!(rev_c["ownerAcceptance"], Value::Null);
    assert_eq!(rev_c["acceptance"], Value::Null);

    // Unassigned reviewer cannot read the engagement or export its handoff.
    assert_eq!(
        call(
            &app,
            &format!("{ENGAGEMENTS}/{engagement_id}"),
            &outsider,
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        export_raw(&app, &engagement_id, &outsider, &workspace, "outsider")
            .await
            .0,
        StatusCode::NOT_FOUND
    );

    // 3. Signed handoff export (by both operator and reviewer) carries ownerAcceptance beside
    //    independent approval with no `active` field, passes offline verify with fingerprint, and
    //    fails offline verify when ownerAcceptance is tampered with.
    let (status, first_zip) =
        export_raw(&app, &engagement_id, &auditor, &workspace, "auditor").await;
    assert_eq!(status, StatusCode::OK);
    let (status, history) = call(
        &app,
        &format!("{ENGAGEMENTS}/{engagement_id}/exports"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{history}");
    let fingerprint = history["signingFingerprint"].as_str().unwrap().to_owned();

    let report = verify(&mut Cursor::new(&first_zip), Some(&fingerprint));
    assert!(report.passed(), "{}", report.render());
    assert!(report.origin_checked);

    let (status, op_zip) =
        export_raw(&app, &engagement_id, &recorder, &workspace, "recorder").await;
    assert_eq!(status, StatusCode::OK);
    let op_report = verify(&mut Cursor::new(&op_zip), Some(&fingerprint));
    assert!(op_report.passed(), "{}", op_report.render());
    assert!(op_report.origin_checked);

    for zip_bytes in [&first_zip, &op_zip] {
        let (_, handoff_bytes) = files(zip_bytes)
            .into_iter()
            .find(|(name, _)| name == HANDOFF_FILE)
            .unwrap();
        let handoff: Value = serde_json::from_slice(&handoff_bytes).unwrap();
        assert_eq!(handoff, crate::people::without_status(&handoff));
        assert_eq!(handoff["risks"], rev_detail["risks"]);
        let handoff_a = find_risk(&handoff["risks"], &risk_a_id);
        assert_eq!(
            handoff_a["ownerAcceptance"],
            crate::people::without_status(&recorded_owner_a)
        );
        assert!(
            handoff_a["ownerAcceptance"]["acceptedBy"]
                .get("active")
                .is_none()
        );
        assert_eq!(
            handoff_a["acceptance"]["decision"]["decidedBy"]["id"],
            "approver"
        );
    }

    // Tampering with ownerAcceptance inside handoff.json must fail offline verification.
    let mut tampered_files = files(&first_zip);
    for (name, bytes) in &mut tampered_files {
        if name == HANDOFF_FILE {
            let mut handoff: Value = serde_json::from_slice(bytes).unwrap();
            for risk in handoff["risks"].as_array_mut().unwrap() {
                if risk["id"] == risk_a_id {
                    risk["ownerAcceptance"]["acceptedByMemberId"] = json!("recorder");
                    risk["ownerAcceptance"]["acceptedBy"]["id"] = json!("recorder");
                }
            }
            *bytes = serde_json::to_vec(&handoff).unwrap();
        }
    }
    let tampered_zip = archive(&tampered_files);
    let tampered_report = verify(&mut Cursor::new(&tampered_zip), Some(&fingerprint));
    assert!(!tampered_report.passed());
    assert!(
        tampered_report
            .problems
            .iter()
            .any(|line| line.starts_with(HANDOFF_FILE)),
        "{}",
        tampered_report.render()
    );

    // 4. DB revision-pinning isolation & former-member handling:
    //    Reassess Risk A and Risk C to rev 2 with owner2, have owner2 accept rev 2 on both,
    //    and revoke `owner` from the workspace.
    for (risk_id, req_rev, req_acc) in [
        (&risk_a_id, "rev2-a", "owner2-acc-a"),
        (&risk_c_id, "rev2-c", "owner2-acc-c"),
    ] {
        let (status, revised) = call(
            &app,
            &format!("{RISKS}/{risk_id}/revisions"),
            &recorder,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "recorder",
                "requestId": req_rev,
                "expectedRevision": 1,
                "title": format!("Revised {req_rev}"),
                "riskStatement": "Reassessed after engagement pinning.",
                "ownerMemberId": "owner2",
                "likelihood": "medium",
                "impact": "medium",
                "treatment": {
                    "strategy": "accept",
                    "rationale": "Reassessed rationale."
                }
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{revised}");
        assert_eq!(revised["risk"]["revision"], 2);

        let (status, accepted_rev2) = call(
            &app,
            &format!("{RISKS}/{risk_id}/owner-acceptance"),
            &owner2,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "owner2",
                "requestId": req_acc,
                "expectedRevision": 2
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{accepted_rev2}");
        assert_eq!(accepted_rev2["risk"]["ownerAcceptance"]["riskRevision"], 2);
    }

    crate::members::codes::revoke(&pool, &workspace, "owner")
        .await
        .unwrap();

    // Verify DB state directly: engagement pins remain at revision 1 while rev 2 rows exist.
    let pinned_revs: Vec<(i64, i32)> = sqlx::query_as(
        "SELECT risk_id, risk_revision FROM audit_engagement_risks
         WHERE workspace_id = $1 AND engagement_id = $2
         ORDER BY risk_id",
    )
    .bind(&workspace)
    .bind(&engagement_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(pinned_revs.len(), 3);
    assert!(pinned_revs.iter().all(|(_, rev)| *rev == 1));
    let owner_acc_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM program_risk_owner_acceptances WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(owner_acc_count, 4);

    // Operator sees rev-1 pinned ownerAcceptance with active: false for revoked `owner`, and Risk C
    // remains ownerAcceptance: null despite owner2 accepting rev 2.
    let (status, op_after) = call(
        &app,
        &format!("{ENGAGEMENTS}/{engagement_id}"),
        &recorder,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{op_after}");
    let op_after_a = find_risk(&op_after["risks"], &risk_a_id);
    assert_eq!(op_after_a["revision"], 1);
    assert_eq!(op_after_a["ownerAcceptance"]["riskRevision"], 1);
    assert_eq!(op_after_a["ownerAcceptance"]["acceptedByMemberId"], "owner");
    assert_eq!(
        op_after_a["ownerAcceptance"]["acceptedBy"]["displayName"],
        "Samira Patel"
    );
    assert_eq!(op_after_a["ownerAcceptance"]["acceptedBy"]["active"], false);
    let op_after_c = find_risk(&op_after["risks"], &risk_c_id);
    assert_eq!(op_after_c["revision"], 1);
    assert_eq!(op_after_c["ownerAcceptance"], Value::Null);

    // Reviewer detail and post-reassessment signed handoff remain locked to rev 1 with `active`
    // stripped even after `owner` left the workspace.
    let (status, rev_after) = call(
        &app,
        &format!("{ENGAGEMENTS}/{engagement_id}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev_after}");
    assert_eq!(rev_after["risks"], rev_detail["risks"]);

    let (status, zip_after) =
        export_raw(&app, &engagement_id, &auditor, &workspace, "auditor").await;
    assert_eq!(status, StatusCode::OK);
    let report_after = verify(&mut Cursor::new(&zip_after), Some(&fingerprint));
    assert!(report_after.passed(), "{}", report_after.render());
    assert!(report_after.origin_checked);
    let (_, handoff_after_bytes) = files(&zip_after)
        .into_iter()
        .find(|(name, _)| name == HANDOFF_FILE)
        .unwrap();
    let handoff_after: Value = serde_json::from_slice(&handoff_after_bytes).unwrap();
    assert_eq!(handoff_after["risks"], rev_detail["risks"]);
}
