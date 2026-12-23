use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn ac7_per_record_auditor_withdrawal_blocks_reviewer_and_preserves_handoff_history() {
    let _job_guard = job_run_once_turn(false).await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let auditor = sign_in_as(&pool, &app, &workspace, "auditor", Role::Reviewer, &[]).await;
    let tester = sign_in_as(&pool, &app, &workspace, "tester", Role::Tester, &[]).await;

    // Prepare document, check, and external finding report with stored report file.
    let control_id =
        create_control(&app, &workspace, "operator", &operator, "ctrl-w7", "CC8.1").await;
    let doc_id = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "doc-w7",
        "WithdrawnDoc",
        "withdrawn.pdf",
        "application/pdf",
        PDF_ORIGINAL,
    )
    .await;
    let pin_id = pin_document(
        &app,
        &workspace,
        "operator",
        &operator,
        &control_id,
        &doc_id,
        1,
        "pin-w7",
    )
    .await;

    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-w7",
        "2026-01-12T00:00:00Z",
        "check to withdraw",
    )
    .await;
    let chk_digest = fetch_check_revision_digest(&app, &operator, "chk-w7").await;

    let (status, finding_resp) = send_json(
        &app,
        Method::POST,
        "/api/external-findings",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "find-w7",
            "title": "Q1 Pen Test",
            "scope": "API gateway",
            "testerMemberId": "tester",
            "remediationOwnerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{finding_resp}");
    let finding_id = finding_resp["id"].as_str().unwrap().to_owned();

    let report_file_uri = format!(
        "/api/external-findings/{finding_id}/report-files?workspaceId={workspace}&memberId=tester\
         &requestId=rf-w7&fileName=pentest.pdf"
    );
    let (status, _, rf_body) = raw_request(
        &app,
        Method::POST,
        &report_file_uri,
        &tester,
        Some("application/pdf"),
        PDF_REPORT.to_vec(),
    )
    .await;
    let rf_json: Value = serde_json::from_slice(&rf_body).unwrap();
    assert_eq!(status, StatusCode::CREATED, "{rf_json}");
    let report_file_id = rf_json["id"].as_str().unwrap().to_owned();

    let (status, report_resp) = send_json(
        &app,
        Method::POST,
        &format!("/api/external-findings/{finding_id}/reports"),
        &tester,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "tester",
            "requestId": "rep-w7",
            "assessedOn": "2026-01-12",
            "reportFileId": report_file_id,
            "summary": "Initial assessment report",
            "outcome": "finding_confirmed",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{report_resp}");
    let report_id = report_resp["id"].as_str().unwrap().to_owned();

    // Create & release engagement with all 3 records, then export 1 immutable handoff history entry.
    let (status, eng) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-w7",
            "title": "Withdrawal Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [
                { "kind": "check", "checkId": "chk-w7", "evidenceRevisionDigest": chk_digest },
                { "kind": "report", "findingId": finding_id, "reportId": report_id }
            ],
            "documentVersionSelections": [
                { "controlId": control_id, "pinId": pin_id }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng}");
    let eng_id = eng["id"].as_str().unwrap().to_owned();
    release_engagement(&app, &workspace, "operator", &operator, &eng_id).await;

    let (status, _) = send_bytes(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/export"),
        &auditor,
        Some(json!({ "workspaceId": workspace, "memberId": "auditor" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, exports_before) = send_json(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_id}/exports"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{exports_before}");
    assert_eq!(exports_before["exports"].as_array().unwrap().len(), 1);

    // Withdraw all 3 records with explicit reasons (and verify idempotency on repeat!).
    let (status, w_doc) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/documents/{doc_id}/versions/1/withdraw"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "reason": "Document shared out of scope",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{w_doc}");
    assert_eq!(
        w_doc["selection"]["withdrawnReason"],
        "Document shared out of scope"
    );
    // Repeat withdrawal stays idempotent and keeps original reason!
    let (status, w_doc_2) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/documents/{doc_id}/versions/1/withdraw"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "reason": "Different second reason must not overwrite",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{w_doc_2}");
    assert_eq!(
        w_doc_2["selection"]["withdrawnReason"],
        "Document shared out of scope"
    );

    let (status, w_chk) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/checks/chk-w7/revisions/{chk_digest}/withdraw"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ac7-withdraw-chk",
            "reason": "Check contained customer data",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{w_chk}");
    assert_eq!(w_chk["withdrawnReason"], "Check contained customer data");

    let rep_wd_path = format!(
        "/api/audit-engagements/{eng_id}/findings/{finding_id}/reports/{report_id}/withdraw"
    );
    let rep_wd_body = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "requestId": "ac7-withdraw-rep",
        "reason": "Report superseded by redacted edition",
    });
    let (status, w_rep) = send_json(
        &app,
        Method::POST,
        &rep_wd_path,
        &operator,
        Some(rep_wd_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{w_rep}");
    assert_eq!(
        w_rep["withdrawnReason"],
        "Report superseded by redacted edition"
    );
    // Exact replay returns 200; same requestId with modified reason returns 409 request_id_reused;
    // fresh requestId on already-withdrawn report returns state-idempotent 200 keeping original reason.
    let (status, w_rep_replay) = send_json(
        &app,
        Method::POST,
        &rep_wd_path,
        &operator,
        Some(rep_wd_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{w_rep_replay}");
    assert_eq!(w_rep_replay["withdrawnAt"], w_rep["withdrawnAt"]);
    let (status, w_rep_mismatch) = send_json(
        &app,
        Method::POST,
        &rep_wd_path,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ac7-withdraw-rep",
            "reason": "Mismatched report reason",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{w_rep_mismatch}");
    assert_eq!(w_rep_mismatch["error"], "request_id_reused");
    let (status, w_rep_idemp) = send_json(
        &app,
        Method::POST,
        &rep_wd_path,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ac7-withdraw-rep-second",
            "reason": "Second reason must not overwrite",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{w_rep_idemp}");
    assert_eq!(
        w_rep_idemp["withdrawnReason"],
        "Report superseded by redacted edition"
    );

    // Reviewer requests for ALL 3 (including report /file and direct check route) return 403!
    let (status, d_err) = send_json(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_id}/documents/{doc_id}/versions/1/download"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{d_err}");
    assert_eq!(d_err["error"], "document_access_denied");

    for path in [
        format!("/api/audit-engagements/{eng_id}/checks/chk-w7/revisions/{chk_digest}"),
        "/api/checks/chk-w7".to_owned(),
        format!("/api/audit-engagements/{eng_id}/findings/{finding_id}/reports/{report_id}"),
        format!("/api/audit-engagements/{eng_id}/findings/{finding_id}/reports/{report_id}/file"),
    ] {
        let (status, err) = send_json(&app, Method::GET, &path, &auditor, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {err}");
        assert_eq!(err["error"], "audit_record_withdrawn", "{path}: {err}");
    }

    // Engagement detail shows withdrawal actor, time, and reason on all 3 records.
    let (status, eng_detail) = send_json(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_id}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{eng_detail}");
    assert_eq!(
        eng_detail["documentVersions"][0]["withdrawnReason"],
        "Document shared out of scope"
    );
    let selections = eng_detail["selections"].as_array().unwrap();
    assert!(selections.iter().any(|s| {
        s["kind"] == "check"
            && s["withdrawnByMemberId"] == "operator"
            && s["withdrawnReason"] == "Check contained customer data"
    }));
    assert!(selections.iter().any(|s| {
        s["kind"] == "report"
            && s["withdrawnByMemberId"] == "operator"
            && s["withdrawnReason"] == "Report superseded by redacted edition"
    }));

    // Reviewer engagement detail masks withdrawn document metadata (including digest=null) and
    // withdrawn external report title (`356-13`), and strips PersonRef.active.
    let (status, auditor_detail) = send_json(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_id}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{auditor_detail}");
    let aud_doc = &auditor_detail["documentVersions"][0];
    assert_eq!(aud_doc["documentTitle"], "Withdrawn document");
    assert_eq!(aud_doc["fileName"], "");
    assert_eq!(aud_doc["sizeBytes"], 0);
    assert!(aud_doc["digest"].is_null(), "{aud_doc}");
    assert_eq!(aud_doc["withdrawnBy"]["id"], "operator");
    assert!(aud_doc["withdrawnBy"]["active"].is_null(), "{aud_doc}");
    let aud_selections = auditor_detail["selections"].as_array().unwrap();
    let aud_report = aud_selections
        .iter()
        .find(|s| s["kind"] == "report")
        .unwrap();
    assert_eq!(aud_report["title"], "Withdrawn report", "{aud_report}");
    assert_eq!(aud_report["withdrawnBy"]["id"], "operator");
    assert!(
        aud_report["withdrawnBy"]["active"].is_null(),
        "{aud_report}"
    );

    // Earlier handoff export history is immutable and untouched.
    let (status, exports_after) = send_json(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_id}/exports"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(exports_before["exports"], exports_after["exports"]);

    // Activity contains exactly 3 audit_record_withdrawn events (no duplicate on retry!) + denials
    // including the withdrawn document download denial (`reason = "withdrawn"`, `356-38`).
    let activity = list_all_activity(&app, &operator).await;
    let withdrawn_events: Vec<&Value> = activity
        .iter()
        .filter(|e| e["kind"] == "audit_record_withdrawn")
        .collect();
    assert_eq!(withdrawn_events.len(), 3, "{withdrawn_events:?}");
    let denied_events: Vec<&Value> = activity
        .iter()
        .filter(|e| e["kind"] == "audit_record_access_denied")
        .collect();
    assert!(denied_events.len() >= 5, "{denied_events:?}");
    assert!(
        denied_events.iter().any(|e| {
            e["lifecycleEvent"]["targetKind"] == "document_version"
                && e["lifecycleEvent"]["reason"] == "withdrawn"
        }),
        "withdrawn document download must record audit_record_access_denied with reason=withdrawn: {denied_events:?}"
    );

    // Operator deactivation flips withdrawnBy.active to false (`356-41`).
    let second_op = sign_in_as(&pool, &app, &workspace, "op-two", Role::Operator, &[]).await;
    let (status, deact) = send_json(
        &app,
        Method::POST,
        "/api/members/operator/deactivate",
        &second_op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-two",
            "requestId": "ac7-deact-op",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deact}");
    let (status, post_deact_detail) = send_json(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_id}"),
        &second_op,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{post_deact_detail}");
    assert_eq!(
        post_deact_detail["documentVersions"][0]["withdrawnBy"]["active"],
        false
    );
    for sel in post_deact_detail["selections"].as_array().unwrap() {
        if sel["withdrawnAt"].is_string() {
            assert_eq!(sel["withdrawnBy"]["active"], false, "{sel}");
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn challenger_p1_1_reviewer_metadata_and_withdrawn_report_feedback_guards() {
    let _job_guard = job_run_once_turn(false).await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let auditor = sign_in_as(&pool, &app, &workspace, "auditor", Role::Reviewer, &[]).await;
    let tester = sign_in_as(&pool, &app, &workspace, "tester", Role::Tester, &[]).await;

    // Connector checks under okta.admin-mfa (one open/visible, one restricted, one withdrawn).
    for (check_id, title, repo, target_id) in [
        (
            "chk-p11-ok",
            "Okta MFA open check",
            "public.okta.example",
            "org-open",
        ),
        (
            "chk-p11-restr",
            "PR #42 by alice.secret@acme.com",
            "acme/payroll-secret",
            "org-secret",
        ),
        (
            "chk-p11-withdrawn",
            "Withdrawn check bob.secret@acme.com",
            "acme/withdrawn-secret",
            "org-withdrawn",
        ),
    ] {
        sqlx::query(
            "INSERT INTO checks
                 (workspace_id, id, title, description, repository, checked_at, status, rule)
             VALUES ($1, $2, $3, 'Connector check', $4, '2026-01-12T00:00:00Z'::timestamptz,
                     'passed', 'okta.admin-mfa')",
        )
        .bind(&workspace)
        .bind(check_id)
        .bind(title)
        .bind(repo)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO observations
                 (workspace_id, id, check_id, label, detail, recorded_at, source)
             VALUES ($1, $2, $3, 'Scope', $4, '2026-01-12T00:00:00Z'::timestamptz,
                     'https://okta.example')",
        )
        .bind(&workspace)
        .bind(format!("obs-{check_id}"))
        .bind(check_id)
        .bind(title)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO connector_check_records
                 (workspace_id, check_id, provider, rule_id, rule_version, target_id, target_name,
                  coverage, coverage_reasons, record)
             VALUES ($1, $2, 'okta', 'okta.admin-mfa', 'okta.admin-mfa@1', $3, $4,
                     'complete', '{}', '{\"run\":{\"requestedScope\":[]}}'::jsonb)",
        )
        .bind(&workspace)
        .bind(check_id)
        .bind(target_id)
        .bind(repo)
        .execute(&pool)
        .await
        .unwrap();
    }

    // Two self-reported custom-rule checks so selfReported is populated on receipts.
    insert_custom_rule_with_result(
        &pool,
        &workspace,
        "backups.p11-secret",
        "chk-p11-custom-restr",
        "payroll-secret-subject",
        "2026-01-12T00:00:00Z",
    )
    .await;
    insert_custom_rule_with_result(
        &pool,
        &workspace,
        "backups.p11-secret",
        "chk-p11-custom-wd",
        "withdrawn-custom-subject",
        "2026-01-12T00:00:00Z",
    )
    .await;

    // Grant direct review_grants to auditor on all checks to exercise summary/overview filtering.
    for check_id in [
        "chk-p11-ok",
        "chk-p11-restr",
        "chk-p11-withdrawn",
        "chk-p11-custom-restr",
        "chk-p11-custom-wd",
    ] {
        sqlx::query(
            "INSERT INTO review_grants (workspace_id, member_id, check_id)
             VALUES ($1, 'auditor', $2)",
        )
        .bind(&workspace)
        .bind(check_id)
        .execute(&pool)
        .await
        .unwrap();
    }

    let ok_digest = fetch_check_revision_digest(&app, &operator, "chk-p11-ok").await;
    let restr_digest = fetch_check_revision_digest(&app, &operator, "chk-p11-restr").await;
    let wd_digest = fetch_check_revision_digest(&app, &operator, "chk-p11-withdrawn").await;
    let custom_restr_digest =
        fetch_check_revision_digest(&app, &operator, "chk-p11-custom-restr").await;
    let custom_wd_digest = fetch_check_revision_digest(&app, &operator, "chk-p11-custom-wd").await;

    // Create an external finding + report so we can test feedback on a withdrawn report.
    let (status, finding_resp) = send_json(
        &app,
        Method::POST,
        "/api/external-findings",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p11-finding",
            "title": "P1-1 External Finding",
            "scope": "Billing API",
            "testerMemberId": "tester",
            "remediationOwnerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{finding_resp}");
    let finding_id = finding_resp["id"].as_str().unwrap().to_owned();

    let rf_uri = format!(
        "/api/external-findings/{finding_id}/report-files?workspaceId={workspace}&memberId=tester\
         &requestId=p11-rf&fileName=p11-report.pdf"
    );
    let (status, _, rf_bytes) = raw_request(
        &app,
        Method::POST,
        &rf_uri,
        &tester,
        Some("application/pdf"),
        PDF_REPORT.to_vec(),
    )
    .await;
    let rf_json: Value = serde_json::from_slice(&rf_bytes).unwrap();
    assert_eq!(status, StatusCode::CREATED, "{rf_json}");
    let report_file_id = rf_json["id"].as_str().unwrap().to_owned();

    let (status, report_resp) = send_json(
        &app,
        Method::POST,
        &format!("/api/external-findings/{finding_id}/reports"),
        &tester,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "tester",
            "requestId": "p11-report",
            "assessedOn": "2026-01-12",
            "reportFileId": report_file_id,
            "summary": "Withdrawn assessment report",
            "outcome": "finding_confirmed",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{report_resp}");
    let report_id = report_resp["id"].as_str().unwrap().to_owned();

    // Open unrestricted engagement holding only chk-p11-ok.
    let (status, eng_open) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p11-eng-open",
            "title": "Unrestricted Open Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [
                { "kind": "check", "checkId": "chk-p11-ok", "evidenceRevisionDigest": ok_digest }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_open}");
    let eng_open_id = eng_open["id"].as_str().unwrap().to_owned();
    release_engagement(&app, &workspace, "operator", &operator, &eng_open_id).await;

    // Restricted engagement holding restricted + withdrawn checks and external report.
    let (status, eng_restr) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p11-eng-restr",
            "title": "Restricted Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [
                {
                    "kind": "check",
                    "checkId": "chk-p11-restr",
                    "evidenceRevisionDigest": restr_digest
                },
                {
                    "kind": "check",
                    "checkId": "chk-p11-withdrawn",
                    "evidenceRevisionDigest": wd_digest
                },
                {
                    "kind": "check",
                    "checkId": "chk-p11-custom-restr",
                    "evidenceRevisionDigest": custom_restr_digest
                },
                {
                    "kind": "check",
                    "checkId": "chk-p11-custom-wd",
                    "evidenceRevisionDigest": custom_wd_digest
                },
                { "kind": "report", "findingId": finding_id, "reportId": report_id }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_restr}");
    let eng_restr_id = eng_restr["id"].as_str().unwrap().to_owned();
    release_engagement(&app, &workspace, "operator", &operator, &eng_restr_id).await;

    let (status, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/audit-engagements/{eng_restr_id}/export-restrictions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "restrictedExportClasses": ["check_receipts"],
            "reason": "Restrict check receipts",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let base = format!("/api/audit-engagements/{eng_restr_id}");
    for (idx, withdraw_path) in [
        format!("{base}/checks/chk-p11-withdrawn/revisions/{wd_digest}/withdraw"),
        format!("{base}/checks/chk-p11-custom-wd/revisions/{custom_wd_digest}/withdraw"),
        format!("{base}/findings/{finding_id}/reports/{report_id}/withdraw"),
    ]
    .into_iter()
    .enumerate()
    {
        let (status, resp) = send_json(
            &app,
            Method::POST,
            &withdraw_path,
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": format!("p11-withdraw-{idx}"),
                "reason": "Withdrawn from engagement",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{withdraw_path}: {resp}");
    }

    // 1. GET /api/check-summaries and GET /api/overview exclude restricted & withdrawn checks.
    let (status, summaries) =
        send_json(&app, Method::GET, "/api/check-summaries", &auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{summaries}");
    let summary_ids: Vec<&str> = summaries["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["id"].as_str())
        .collect();
    assert_eq!(summary_ids, vec!["chk-p11-ok"]);
    let summaries_text = summaries.to_string();
    assert!(!summaries_text.contains("alice.secret@acme.com"));
    assert!(!summaries_text.contains("acme/payroll-secret"));

    let (status, search_resp) = send_json(
        &app,
        Method::GET,
        "/api/check-summaries?search=alice.secret",
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{search_resp}");
    assert!(search_resp["checks"].as_array().unwrap().is_empty());

    // The totals leave out a pass over eight days old, so for them the checks were read today.
    let dated = "UPDATE checks SET checked_at = $2 WHERE workspace_id = $1 AND id LIKE 'chk-p11-%'";
    let audited: DateTime<Utc> = "2026-01-12T00:00:00Z".parse().unwrap();
    let read_at = async |at: DateTime<Utc>| {
        sqlx::query(dated)
            .bind(&workspace)
            .bind(at)
            .execute(&pool)
            .await
            .unwrap();
    };
    read_at(Utc::now()).await;
    let (status, overview) = send_json(&app, Method::GET, "/api/overview", &auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{overview}");
    assert_eq!(overview["total"], 1);
    read_at(audited).await;
    let overview_text = overview.to_string();
    assert!(!overview_text.contains("alice.secret@acme.com"));
    assert!(!overview_text.contains("acme/payroll-secret"));

    // 2. GET /api/test-catalog/{ruleId} and GET /api/custom-rules/{ruleId} exclude them too.
    let (status, catalog_detail) = send_json(
        &app,
        Method::GET,
        "/api/test-catalog/okta.admin-mfa",
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{catalog_detail}");
    let run_ids: Vec<&str> = catalog_detail["runs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["checkId"].as_str())
        .collect();
    assert_eq!(run_ids, vec!["chk-p11-ok"]);
    let catalog_text = catalog_detail.to_string();
    assert!(!catalog_text.contains("acme/payroll-secret"));
    assert!(!catalog_text.contains("acme/withdrawn-secret"));

    let (status, custom_detail) = send_json(
        &app,
        Method::GET,
        "/api/custom-rules/backups.p11-secret",
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{custom_detail}");

    // 3. GET /api/audit-engagements/{id} hides unredacted title & selfReported on missing/withdrawn
    //    and derives selfReported from redacted payload once redacted.
    let (status, detail_before) = send_json(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_restr_id}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail_before}");
    let selections_before = detail_before["selections"].as_array().unwrap();
    let restr_missing = selections_before
        .iter()
        .find(|s| s["checkId"] == "chk-p11-restr")
        .unwrap();
    assert_eq!(restr_missing["redactionMissing"], true);
    let restr_title = restr_missing["title"].as_str().unwrap_or_default();
    assert!(!restr_title.contains("alice.secret@acme.com"));

    let custom_missing = selections_before
        .iter()
        .find(|s| s["checkId"] == "chk-p11-custom-restr")
        .unwrap();
    assert_eq!(custom_missing["redactionMissing"], true);
    assert!(
        custom_missing
            .get("selfReported")
            .is_none_or(Value::is_null)
    );
    assert!(
        !custom_missing["title"]
            .as_str()
            .unwrap_or_default()
            .contains("payroll-secret-subject")
    );

    let custom_withdrawn = selections_before
        .iter()
        .find(|s| s["checkId"] == "chk-p11-custom-wd")
        .unwrap();
    assert!(custom_withdrawn["withdrawnAt"].is_string());
    assert!(
        custom_withdrawn
            .get("selfReported")
            .is_none_or(Value::is_null)
    );
    assert!(
        !custom_withdrawn["title"]
            .as_str()
            .unwrap_or_default()
            .contains("withdrawn-custom-subject")
    );

    // Now redact both title and selfReported on chk-p11-custom-restr and verify detail again.
    let (status, red_resp) = send_json(
        &app,
        Method::POST,
        &format!("/api/checks/chk-p11-custom-restr/revisions/{custom_restr_digest}/redactions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p11-red-custom",
            "redactedFields": ["title", "selfReported"],
            "reason": "Mask custom check title and selfReported",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{red_resp}");

    let (status, detail_after) = send_json(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_restr_id}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail_after}");
    let custom_redacted = detail_after["selections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["checkId"] == "chk-p11-custom-restr")
        .unwrap();
    assert_eq!(custom_redacted["redacted"], true);
    assert_eq!(custom_redacted["title"], "[REDACTED]");
    assert!(
        custom_redacted
            .get("selfReported")
            .is_none_or(Value::is_null),
        "masked selfReported must not leak unredacted object: {custom_redacted}"
    );

    // 4. POST /api/audit-engagements/{id}/feedback on withdrawn report -> 403 + denial log.
    let (status, fb_denied) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_restr_id}/feedback"),
        &auditor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "requestId": "p11-fb-withdrawn-report",
            "action": "follow_up",
            "selection": { "kind": "report", "findingId": finding_id, "reportId": report_id },
            "prompt": "Question on withdrawn report",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{fb_denied}");
    assert_eq!(fb_denied["error"], "audit_record_withdrawn");

    let report_denials: i64 = sqlx::query_scalar(
        "SELECT count(*)
         FROM access_events e
         JOIN evidence_lifecycle_event_details d
           ON (d.workspace_id, d.id) = (e.workspace_id, e.lifecycle_event_id)
         WHERE e.workspace_id = $1
           AND e.kind = 'audit_record_access_denied'
           AND d.target_kind = 'external_report'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        report_denials, 1,
        "withdrawn report feedback refusal must commit audit_record_access_denied"
    );

    // 5. POST /api/audit-engagements/{id}/feedback on restricted check missing redaction -> 403 + denial log (`356-15`).
    let (status, fb_restr) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_restr_id}/feedback"),
        &auditor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "requestId": "p11-fb-restricted-check",
            "action": "follow_up",
            "selection": { "kind": "check", "checkId": "chk-p11-restr", "evidenceRevisionDigest": restr_digest },
            "prompt": "Question on unredacted restricted check",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{fb_restr}");
    assert_eq!(fb_restr["error"], "unredacted_export_restricted");

    let restr_check_denials: i64 = sqlx::query_scalar(
        "SELECT count(*)
         FROM access_events e
         JOIN evidence_lifecycle_event_details d
           ON (d.workspace_id, d.id) = (e.workspace_id, e.lifecycle_event_id)
         WHERE e.workspace_id = $1
           AND e.kind = 'audit_record_access_denied'
           AND d.target_kind = 'check_receipt'
           AND d.target_ref = 'chk-p11-restr'
           AND d.reason = 'unredacted_export_restricted'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        restr_check_denials, 1,
        "restricted check feedback refusal must commit audit_record_access_denied"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn challenger_p1_2_restricted_redacted_then_withdrawn_doc_verifies_offline() {
    let _job_guard = job_run_once_turn(false).await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let _auditor = sign_in_as(&pool, &app, &workspace, "auditor", Role::Reviewer, &[]).await;

    let control_id =
        create_control(&app, &workspace, "operator", &operator, "p12-ctrl", "CC6.1").await;
    let doc_id = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "p12-doc",
        "RedactedThenWithdrawn",
        "evidence.pdf",
        "application/pdf",
        PDF_ORIGINAL,
    )
    .await;
    let pin_id = pin_document(
        &app,
        &workspace,
        "operator",
        &operator,
        &control_id,
        &doc_id,
        1,
        "p12-pin",
    )
    .await;

    let (status, eng) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p12-eng",
            "title": "Restricted Withdrawn Doc Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [],
            "documentVersionSelections": [{ "controlId": control_id, "pinId": pin_id }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng}");
    let eng_id = eng["id"].as_str().unwrap().to_owned();
    release_engagement(&app, &workspace, "operator", &operator, &eng_id).await;

    // Restrict document_versions, upload a redacted derivative, then withdraw the version.
    let (status, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/audit-engagements/{eng_id}/export-restrictions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "restrictedExportClasses": ["document_versions"],
            "reason": "Require redacted document derivatives",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let red_uri = format!(
        "/api/documents/{doc_id}/versions/1/redactions?workspaceId={workspace}&memberId=operator\
         &requestId=p12-red&fileName=redacted.pdf&sha256={}&redactedFields=email\
         &reason=Mask%20email",
        sha256_prefixed_bytes(PDF_REDACTED)
    );
    let (status, _, red_body) = raw_request(
        &app,
        Method::POST,
        &red_uri,
        &operator,
        Some("application/pdf"),
        PDF_REDACTED.to_vec(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&red_body)
    );

    let (status, wd_resp) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/documents/{doc_id}/versions/1/withdraw"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "reason": "Withdrawn after redaction",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{wd_resp}");

    // Export handoff ZIP and verify offline: withdrawn metadata, redacted=false, file=null.
    let (status, zip_bytes) = send_bytes(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/export"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&zip_bytes)
    );

    let report = handoff_package::verify::verify(&mut Cursor::new(&zip_bytes), None);
    assert!(
        report.passed(),
        "withdrawn redacted document handoff must verify cleanly offline: {report:?}"
    );
    let handoff = read_zip_json(&zip_bytes, "handoff.json");
    let doc_entry = &handoff["documentVersions"][0];
    assert!(doc_entry["withdrawnAt"].is_string(), "{doc_entry}");
    assert!(
        !doc_entry["redacted"].as_bool().unwrap_or(false),
        "withdrawn document entry must not claim redacted=true: {doc_entry}"
    );
    assert!(
        doc_entry.get("file").is_none_or(Value::is_null),
        "withdrawn document entry must have no file: {doc_entry}"
    );
    assert!(
        handoff
            .get("redactions")
            .is_none_or(|v| v.as_array().is_some_and(Vec::is_empty)),
        "withdrawn document must not emit redactions ledger entry: {handoff}"
    );
}
