use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reopening_an_ended_vendor_resets_to_proposed_and_unblocks_questionnaire_drafts() {
    let fx = fixture(Some(30)).await;
    let vendor = fx
        .create("reopen-flow", "Archive Payroll", "personal", "processor")
        .await;
    let vendor = fx.tier(&vendor, "yes", "no").await;
    let approved = fx
        .changed(
            &vendor,
            "approval",
            "reopen-approve",
            json!({
                "approvedOn": fx.today.to_string(),
                "dpaExemptionReason": "Contract renewal pending legal review.",
            }),
        )
        .await;
    let in_use = fx.changed(&approved, "use", "reopen-use", json!({})).await;
    let id = in_use["id"].as_str().unwrap();

    // Reopening a non-ended vendor is refused with 409 vendor_not_ended.
    let (status, refused) = fx
        .change(
            &in_use,
            "reopen",
            "reopen-early",
            json!({ "reason": "Testing early reopen refusal." }),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "vendor_not_ended");

    // Save a questionnaire draft while active.
    let draft_path = format!("{VENDORS}/{id}/review-questions/draft");
    let put_req = Request::builder()
        .method("PUT")
        .uri(&draft_path)
        .header(header::COOKIE, &fx.operator)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "workspaceId": fx.workspace,
                "memberId": "priya",
                "answers": { "VRQ-GOV-01": "security@archive.example", "VRQ-GOV-05": "no" },
                "excludedRuleIds": [],
                "questionnaire": null,
            })
            .to_string(),
        ))
        .unwrap();
    let res = fx.app.clone().oneshot(put_req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // Offboard the vendor to ended.
    let ended = fx
        .changed(
            &in_use,
            "offboarding",
            "reopen-end",
            json!({
                "endedOn": fx.today.to_string(),
                "dataDisposition": "deleted",
                "confirmation": "Signed deletion certificate received.",
            }),
        )
        .await;
    assert_eq!(ended["status"], "ended");

    // While ended, GET draft remains readable, while PUT and DELETE return 409 vendor_ended.
    let (status, saved_draft) = call(&fx.app, &draft_path, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{saved_draft}");
    assert_eq!(
        saved_draft["draft"]["answers"]["VRQ-GOV-01"],
        "security@archive.example"
    );

    let blocked_put = Request::builder()
        .method("PUT")
        .uri(&draft_path)
        .header(header::COOKIE, &fx.operator)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "workspaceId": fx.workspace,
                "memberId": "priya",
                "answers": { "VRQ-GOV-01": "changed@archive.example" },
                "excludedRuleIds": [],
                "questionnaire": null,
            })
            .to_string(),
        ))
        .unwrap();
    let res = fx.app.clone().oneshot(blocked_put).await.unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let body: Value =
        serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 65536).await.unwrap())
            .unwrap();
    assert_eq!(body["error"], "vendor_ended");

    let blocked_del = Request::builder()
        .method("DELETE")
        .uri(&draft_path)
        .header(header::COOKIE, &fx.operator)
        .header(header::ORIGIN, ORIGIN)
        .body(Body::empty())
        .unwrap();
    let res = fx.app.clone().oneshot(blocked_del).await.unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);

    // Reviewers and foreign workspaces cannot reopen.
    let reviewer = sign_in(&fx.pool, &fx.app, &fx.workspace, "auditor", Role::Reviewer).await;
    let reopen_path = format!("{VENDORS}/{id}/reopen");
    let (status, _) = call(
        &fx.app,
        &reopen_path,
        Some(&reviewer),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "auditor",
            "requestId": "rev-reopen",
            "expectedRevision": ended["revision"],
            "reason": "Reviewer attempt.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let other_ws = access::random_token().unwrap();
    let other_op = sign_in(&fx.pool, &fx.app, &other_ws, "other", Role::Operator).await;
    let (status, _) = call(
        &fx.app,
        &reopen_path,
        Some(&other_op),
        Some(json!({
            "workspaceId": other_ws,
            "memberId": "other",
            "requestId": "other-reopen",
            "expectedRevision": ended["revision"],
            "reason": "Foreign workspace attempt.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Stale expectedRevision returns 409 revision_changed.
    let (status, stale) = call(
        &fx.app,
        &reopen_path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "reopen-stale",
            "expectedRevision": 1,
            "reason": "Stale attempt.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{stale}");
    assert_eq!(stale["error"], "revision_changed");

    // Reopen succeeds, resets to proposed, clears approval/offboarding fields, preserves tier.
    let reopen_body = json!({
        "workspaceId": fx.workspace,
        "memberId": "priya",
        "requestId": "reopen-ok",
        "expectedRevision": ended["revision"],
        "reason": "Re-engaging vendor for 2027 payroll.",
    });
    let (status, reopened_res) = call(
        &fx.app,
        &reopen_path,
        Some(&fx.operator),
        Some(reopen_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reopened_res}");
    let reopened = &reopened_res["vendor"];
    assert_eq!(reopened["status"], "proposed");
    assert_eq!(reopened["change"], "reopened");
    assert_eq!(
        reopened["reopenReason"],
        "Re-engaging vendor for 2027 payroll."
    );
    assert_eq!(reopened["tier"], "high");
    assert!(reopened["endedOn"].is_null());
    assert!(reopened["dataDisposition"].is_null());
    assert!(reopened["dispositionConfirmation"].is_null());
    assert!(reopened["approvedBy"].is_null());
    assert!(reopened["approvedOn"].is_null());
    assert!(reopened["approvalConditions"].is_null());
    assert!(reopened["dpaExemptionReason"].is_null());
    assert!(reopened["nextReviewOn"].is_null());

    // Exact replay returns 200 OK with the same revision.
    let (status, replay) = call(&fx.app, &reopen_path, Some(&fx.operator), Some(reopen_body)).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["vendor"]["revision"], reopened["revision"]);

    // Saving a questionnaire draft works again now that the vendor is reopened.
    let retry_put = Request::builder()
        .method("PUT")
        .uri(&draft_path)
        .header(header::COOKIE, &fx.operator)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "workspaceId": fx.workspace,
                "memberId": "priya",
                "answers": { "VRQ-GOV-01": "security-reopened@archive.example" },
                "excludedRuleIds": [],
                "questionnaire": null,
            })
            .to_string(),
        ))
        .unwrap();
    let res = fx.app.clone().oneshot(retry_put).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // Reopened vendor can be re-approved and returned to in_use.
    let reapproved = fx
        .changed(
            reopened,
            "approval",
            "reopen-reapprove",
            json!({
                "approvedOn": fx.today.to_string(),
                "dpaExemptionReason": "New DPA executed.",
            }),
        )
        .await;
    assert_eq!(reapproved["status"], "approved");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn in_app_questionnaire_draft_satisfies_medium_tier_review_evidence_without_upload() {
    let fx = fixture(Some(30)).await;

    // 1. Medium-tier vendor with no saved draft fails even when useQuestionnaireDraft is true.
    let med = fx
        .create("med-draft", "Linear Tracker", "internal", "none")
        .await;
    let med = fx.tier(&med, "yes", "no").await;
    assert_eq!(med["tier"], "medium");
    let med = fx.in_use(&med).await;
    let (status, missing_ev) = fx
        .review(
            &med,
            "med-empty-draft",
            json!({ "useQuestionnaireDraft": true }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{missing_ev}");
    assert_eq!(missing_ev["error"], "review_evidence_required");

    // 2. Save in-app questionnaire draft answers, then record Medium-tier review without upload.
    let med_id = med["id"].as_str().unwrap();
    let draft_path = format!("{VENDORS}/{med_id}/review-questions/draft");
    let put_req = Request::builder()
        .method("PUT")
        .uri(&draft_path)
        .header(header::COOKIE, &fx.operator)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "workspaceId": fx.workspace,
                "memberId": "priya",
                "answers": {
                    "VRQ-GOV-01": "security@linear.example",
                    "VRQ-GOV-05": "no",
                },
                "excludedRuleIds": [],
                "questionnaire": null,
            })
            .to_string(),
        ))
        .unwrap();
    let res = fx.app.clone().oneshot(put_req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let review_body = json!({
        "workspaceId": fx.workspace,
        "memberId": "priya",
        "requestId": "med-with-draft",
        "expectedRevision": med["revision"],
        "reviewedOn": fx.today.to_string(),
        "decision": "continue_with_conditions",
        "useQuestionnaireDraft": true,
        "findings": [{ "title": "No approved information security policy" }],
    });
    let review_path = format!("{VENDORS}/{med_id}/reviews");
    let (status, recorded) = call(
        &fx.app,
        &review_path,
        Some(&fx.operator),
        Some(review_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");
    assert_eq!(recorded["review"]["questionnaireAnswerCount"], 2);

    // Draft is cleared atomically when the review records.
    let (status, after_draft) = call(&fx.app, &draft_path, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{after_draft}");
    assert!(after_draft["draft"].is_null(), "{after_draft}");

    // Exact replay still succeeds with 200 OK and returns the same answer count.
    let (status, replay) = call(&fx.app, &review_path, Some(&fx.operator), Some(review_body)).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["review"]["questionnaireAnswerCount"], 2);

    // 3. High-tier vendor with saved draft ONLY still refuses (High requires report or cert).
    let high = fx
        .create("high-draft", "Stripe Billing", "personal", "processor")
        .await;
    let high = fx.tier(&high, "yes", "yes").await;
    assert_eq!(high["tier"], "high");
    let high_id = high["id"].as_str().unwrap();
    let high_draft_path = format!("{VENDORS}/{high_id}/review-questions/draft");
    let put_high = Request::builder()
        .method("PUT")
        .uri(&high_draft_path)
        .header(header::COOKIE, &fx.operator)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "workspaceId": fx.workspace,
                "memberId": "priya",
                "answers": { "VRQ-GOV-01": "security@stripe.example" },
                "excludedRuleIds": [],
                "questionnaire": null,
            })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        fx.app.clone().oneshot(put_high).await.unwrap().status(),
        StatusCode::OK
    );

    let (status, high_refused) = fx
        .review(
            &high,
            "high-draft-only",
            json!({ "useQuestionnaireDraft": true }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{high_refused}");
    assert_eq!(high_refused["error"], "review_evidence_required");

    // High-tier review WITH an assurance report AND useQuestionnaireDraft snapshots the answers too.
    let report = fx.document_version("Stripe SOC 2 Type II").await;
    let (status, high_ok) = fx
        .review(
            &high,
            "high-draft-plus-report",
            json!({ "report": report, "useQuestionnaireDraft": true }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{high_ok}");
    assert_eq!(high_ok["review"]["questionnaireAnswerCount"], 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn change_vendor_owner_updates_owner_in_place_without_overwriting_other_fields() {
    let fx = fixture(None).await;
    let omar = sign_in(&fx.pool, &fx.app, &fx.workspace, "omar", Role::Operator).await;
    let _reviewer = sign_in(&fx.pool, &fx.app, &fx.workspace, "auditor", Role::Reviewer).await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id,member_id,display_name) VALUES ($1,'omar','Omar Haddad')",
    )
    .bind(&fx.workspace)
    .execute(&fx.pool)
    .await
    .unwrap();

    let vendor = fx.create("owner-flow", "Datadog", "internal", "none").await;
    let id = vendor["id"].as_str().unwrap();
    let owner_path = format!("{VENDORS}/{id}/owner");

    // Updating owner records a new revision and preserves service/country/status.
    let body = json!({
        "workspaceId": fx.workspace,
        "memberId": "priya",
        "requestId": "owner-omar",
        "expectedRevision": vendor["revision"],
        "ownerMemberId": "omar",
    });
    let (status, updated) =
        call(&fx.app, &owner_path, Some(&fx.operator), Some(body.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{updated}");
    assert_eq!(updated["vendor"]["ownerMemberId"], "omar");
    assert_eq!(updated["vendor"]["owner"]["displayName"], "Omar Haddad");
    assert_eq!(updated["vendor"]["service"], vendor["service"]);
    assert_eq!(updated["vendor"]["revision"], 2);

    // Identical replay returns 200 OK.
    let (status, replay) = call(&fx.app, &owner_path, Some(&fx.operator), Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["vendor"]["revision"], 2);

    // Stale expectedRevision returns 409 revision_changed.
    let (status, stale) = call(
        &fx.app,
        &owner_path,
        Some(&omar),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "omar",
            "requestId": "owner-stale",
            "expectedRevision": 1,
            "ownerMemberId": "priya",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{stale}");
    assert_eq!(stale["error"], "revision_changed");

    // Non-operator target owner is rejected (404).
    let (status, bad_owner) = call(
        &fx.app,
        &owner_path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "owner-reviewer",
            "expectedRevision": 2,
            "ownerMemberId": "auditor",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{bad_owner}");

    // Ended vendor refuses owner changes with 409 vendor_ended.
    let ended = fx
        .changed(
            &updated["vendor"],
            "offboarding",
            "owner-end",
            json!({
                "endedOn": fx.today.to_string(),
                "dataDisposition": "deleted",
                "confirmation": "Confirmed.",
            }),
        )
        .await;
    let (status, ended_err) = fx
        .change(
            &ended,
            "owner",
            "owner-after-end",
            json!({ "ownerMemberId": "priya" }),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{ended_err}");
    assert_eq!(ended_err["error"], "vendor_ended");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn tiering_accepts_empty_answers_when_data_shared_determines_tier_and_clears_on_downgrade() {
    let fx = fixture(None).await;

    // Personal data -> baseline High -> empty answers accepted and yields High.
    let personal = fx
        .create("tier-personal", "Slack", "personal", "processor")
        .await;
    let (status, res) = fx
        .change(
            &personal,
            "tier",
            "tier-empty-personal",
            json!({ "answers": {} }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{res}");
    assert_eq!(res["vendor"]["tier"], "high");

    // Downgrading dataShared from Personal to None with empty tierAnswers clears stale High tier.
    let mut edit = fx.vendor_body("edit-down", "Slack", "none", "none");
    edit["expectedRevision"] = res["vendor"]["revision"].clone();
    let edit_path = format!("{VENDORS}/{}/revisions", personal["id"].as_str().unwrap());
    let (status, downgraded) = call(&fx.app, &edit_path, Some(&fx.operator), Some(edit)).await;
    assert_eq!(status, StatusCode::CREATED, "{downgraded}");
    assert!(downgraded["vendor"]["tier"].is_null(), "{downgraded}");
    assert!(
        downgraded["vendor"]["tierAnswers"].is_null(),
        "{downgraded}"
    );

    // With dataShared == none, empty answers are rejected (400).
    let (status, _) = fx
        .change(
            &downgraded["vendor"],
            "tier",
            "tier-empty-none",
            json!({ "answers": {} }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn certificate_documented_and_question_finding_titles_are_returned() {
    let fx = fixture(Some(30)).await;
    let vendor = fx.create("cert-doc", "Datadog", "none", "none").await;
    let vendor = fx.tier(&vendor, "no", "no").await;
    let vendor = fx.in_use(&vendor).await;

    // Note-only certificate (no attached document): certificateDocumented == false.
    let expiry = fx.today + Days::new(180);
    let (status, note_only) = fx
        .review(
            &vendor,
            "rev-note-cert",
            json!({
                "certificate": {
                    "name": "SOC 2 Type II",
                    "expiresOn": expiry.to_string(),
                }
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{note_only}");
    assert_eq!(note_only["vendor"]["certificateState"], "valid");
    assert_eq!(note_only["vendor"]["certificateDocumented"], false);

    let detail = fx.read(&note_only["vendor"]).await;
    assert_eq!(detail["vendor"]["certificateDocumented"], false);

    // Review with attached certificate document: certificateDocumented == true.
    let cert_doc = fx.document_version("Datadog SOC 2 Type II PDF").await;
    let (status, with_doc) = fx
        .review(
            &note_only["vendor"],
            "rev-doc-cert",
            json!({
                "certificate": {
                    "name": "SOC 2 Type II",
                    "expiresOn": expiry.to_string(),
                    "document": cert_doc,
                }
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{with_doc}");
    assert_eq!(with_doc["vendor"]["certificateDocumented"], true);

    // Every returned review question carries a non-empty findingTitle within TITLE_MAX.
    let id = with_doc["vendor"]["id"].as_str().unwrap();
    let (status, qs) = call(
        &fx.app,
        &format!("{VENDORS}/{id}/review-questions"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{qs}");
    let questions = qs["questions"].as_array().unwrap();
    assert!(!questions.is_empty());
    for q in questions {
        let title = q["findingTitle"].as_str().unwrap();
        assert!(
            !title.is_empty() && title.chars().count() <= TITLE_MAX,
            "{q}"
        );
    }
}

async fn post_raw(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Vec<u8>) {
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::COOKIE, cookie)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 65536)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

async fn put_draft(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("PUT")
        .uri(path)
        .header(header::COOKIE, cookie)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 65536)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn questionnaire_draft_and_review_validate_answers_against_vendor_scope() {
    let fx = fixture(Some(30)).await;

    // 1. Medium-tier / internal-data vendor (system_access=yes, service_dependency=no):
    // personal-data question VRQ-PRI-03, tier-gated VRQ-BCR-04, answer-gated VRQ-AI-02,
    // High-only VRQ-IAM-08, and invalid option values must all be rejected on draft save.
    let med = fx
        .create("scope-med", "Internal Tool", "internal", "none")
        .await;
    let med = fx.tier(&med, "yes", "no").await;
    assert_eq!(med["tier"], "medium");
    let med = fx.in_use(&med).await;
    let med_id = med["id"].as_str().unwrap();
    let med_draft_path = format!("{VENDORS}/{med_id}/review-questions/draft");

    // Out-of-scope personal-data question is rejected on draft save (400 invalid_request).
    let (status, body) = put_draft(
        &fx.app,
        &med_draft_path,
        &fx.operator,
        json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": { "VRQ-PRI-03": "yes" },
            "excludedRuleIds": [],
            "questionnaire": null,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_request");

    // Tier-answer-gated question (VRQ-BCR-04 requires service_dependency=yes) is rejected.
    let (status, body) = put_draft(
        &fx.app,
        &med_draft_path,
        &fx.operator,
        json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": { "VRQ-BCR-04": "yes" },
            "excludedRuleIds": [],
            "questionnaire": null,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_request");

    // Gated-off follow-up question (VRQ-AI-02 when VRQ-AI-01 is "no") is rejected on draft save.
    let (status, body) = put_draft(
        &fx.app,
        &med_draft_path,
        &fx.operator,
        json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": { "VRQ-AI-01": "no", "VRQ-AI-02": "no" },
            "excludedRuleIds": [],
            "questionnaire": null,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_request");

    // High-only question (even with system_access=yes) is rejected on a Medium-tier vendor.
    let (status, body) = put_draft(
        &fx.app,
        &med_draft_path,
        &fx.operator,
        json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": { "VRQ-IAM-08": "yes" },
            "excludedRuleIds": [],
            "questionnaire": null,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_request");

    // Invalid answer value on an in-scope question is rejected.
    let (status, body) = put_draft(
        &fx.app,
        &med_draft_path,
        &fx.operator,
        json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": { "VRQ-AI-01": "maybe" },
            "excludedRuleIds": [],
            "questionnaire": null,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_request");

    // 2. Vendor edited from personal/High down to internal/Medium after saving only VRQ-PRI-03:
    // the edit drops VRQ-PRI-03 from the stored draft so submitting useQuestionnaireDraft without
    // other evidence fails with review_evidence_required. A directly stored out-of-scope-only row
    // is likewise normalized with OutOfScope::Drop, leaving no evidence (review_evidence_required).
    let downgraded = fx
        .create("scope-down", "Downscoped SaaS", "personal", "processor")
        .await;
    let downgraded = fx.tier(&downgraded, "yes", "no").await;
    let down_id = downgraded["id"].as_str().unwrap();
    let down_id_num: i64 = down_id.parse().unwrap();
    let down_draft_path = format!("{VENDORS}/{down_id}/review-questions/draft");
    let (status, saved_pri) = put_draft(
        &fx.app,
        &down_draft_path,
        &fx.operator,
        json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": { "VRQ-PRI-03": "yes" },
            "excludedRuleIds": [],
            "questionnaire": null,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved_pri}");

    // Edit vendor down to internal/none (complete tier answers recalculate tier to Medium).
    let mut edit = fx.vendor_body("scope-down-edit", "Downscoped SaaS", "internal", "none");
    edit["expectedRevision"] = downgraded["revision"].clone();
    let (status, edited) = call(
        &fx.app,
        &format!("{VENDORS}/{down_id}/revisions"),
        Some(&fx.operator),
        Some(edit),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{edited}");
    assert_eq!(edited["vendor"]["tier"], "medium");

    // Because the edit dropped VRQ-PRI-03, no evidence remains and review_evidence_required fires.
    let (status, missing_after_prune) = fx
        .review(
            &edited["vendor"],
            "scope-down-review-empty",
            json!({ "useQuestionnaireDraft": true }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{missing_after_prune}");
    assert_eq!(missing_after_prune["error"], "review_evidence_required");

    // If an out-of-scope-only row exists directly in the table, POST /reviews drops the
    // out-of-scope entry just like GET /draft, leaving no questionnaire evidence.
    sqlx::query(
        "INSERT INTO vendor_review_questionnaire_drafts
             (workspace_id, vendor_id, member_id, answers, excluded_rule_ids)
         VALUES ($1, $2, 'priya', $3, '[]'::jsonb)",
    )
    .bind(&fx.workspace)
    .bind(down_id_num)
    .bind(sqlx::types::Json(json!({ "VRQ-PRI-03": "yes" })))
    .execute(&fx.pool)
    .await
    .unwrap();
    let (status, refused_review) = fx
        .review(
            &edited["vendor"],
            "scope-down-review",
            json!({ "useQuestionnaireDraft": true }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused_review}");
    assert_eq!(refused_review["error"], "review_evidence_required");

    // 3. One valid applicable answer on the internal/Medium vendor succeeds.
    let (status, ok_draft) = put_draft(
        &fx.app,
        &med_draft_path,
        &fx.operator,
        json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": { "VRQ-GOV-01": "security@internal.example" },
            "excludedRuleIds": [],
            "questionnaire": null,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ok_draft}");
    let (status, ok_review) = fx
        .review(
            &med,
            "scope-med-valid",
            json!({ "useQuestionnaireDraft": true }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{ok_review}");
    assert_eq!(ok_review["review"]["questionnaireAnswerCount"], 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reopening_ended_vendor_records_reason_and_allows_departed_owner() {
    let fx = fixture(Some(30)).await;
    let omar = sign_in(&fx.pool, &fx.app, &fx.workspace, "omar", Role::Operator).await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id,member_id,display_name) VALUES ($1,'omar','Omar Haddad')",
    )
    .bind(&fx.workspace)
    .execute(&fx.pool)
    .await
    .unwrap();

    // Create and offboard two vendors owned by priya.
    let v1 = fx
        .create("departed-v1", "Archive Payroll", "personal", "processor")
        .await;
    let v1_ended = fx
        .changed(
            &v1,
            "offboarding",
            "departed-end-1",
            json!({
                "endedOn": fx.today.to_string(),
                "dataDisposition": "deleted",
                "confirmation": "Deletion confirmed.",
            }),
        )
        .await;
    let v1_id = v1_ended["id"].as_str().unwrap();
    let v1_reopen_path = format!("{VENDORS}/{v1_id}/reopen");

    // Reopen requires a non-empty reason within TEXT_MAX.
    for bad_payload in [
        json!({
            "workspaceId": fx.workspace,
            "memberId": "omar",
            "requestId": "reopen-no-reason",
            "expectedRevision": v1_ended["revision"],
        }),
        json!({
            "workspaceId": fx.workspace,
            "memberId": "omar",
            "requestId": "reopen-blank-reason",
            "expectedRevision": v1_ended["revision"],
            "reason": "   ",
        }),
        json!({
            "workspaceId": fx.workspace,
            "memberId": "omar",
            "requestId": "reopen-long-reason",
            "expectedRevision": v1_ended["revision"],
            "reason": "x".repeat(TEXT_MAX + 1),
        }),
    ] {
        let (status, err) = call(&fx.app, &v1_reopen_path, Some(&omar), Some(bad_payload)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    }

    // Create a second vendor for role-changed owner check before priya leaves.
    let v2 = fx
        .create("role-changed-v2", "Legacy Billing", "internal", "none")
        .await;
    let v2_ended = fx
        .changed(
            &v2,
            "offboarding",
            "departed-end-2",
            json!({
                "endedOn": fx.today.to_string(),
                "dataDisposition": "returned",
                "confirmation": "Data exported.",
            }),
        )
        .await;
    let v2_id = v2_ended["id"].as_str().unwrap();
    let v2_reopen_path = format!("{VENDORS}/{v2_id}/reopen");

    // Scenario A: priya changes role to Reviewer -> Omar can still reopen v2.
    sqlx::query(
        "UPDATE workspace_members SET role = 'reviewer' WHERE workspace_id = $1 AND member_id = 'priya'",
    )
    .bind(&fx.workspace)
    .execute(&fx.pool)
    .await
    .unwrap();
    let (status, v2_reopened) = call(
        &fx.app,
        &v2_reopen_path,
        Some(&omar),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "omar",
            "requestId": "reopen-role-changed",
            "expectedRevision": v2_ended["revision"],
            "reason": "Re-engaging vendor after audit.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{v2_reopened}");
    assert_eq!(v2_reopened["vendor"]["status"], "proposed");
    assert_eq!(v2_reopened["vendor"]["ownerMemberId"], "priya");
    assert_eq!(
        v2_reopened["vendor"]["reopenReason"],
        "Re-engaging vendor after audit."
    );

    // Scenario B: priya leaves the workspace completely -> Omar can still reopen v1.
    sqlx::query("DELETE FROM workspace_members WHERE workspace_id = $1 AND member_id = 'priya'")
        .bind(&fx.workspace)
        .execute(&fx.pool)
        .await
        .unwrap();
    let (status, v1_reopened) = call(
        &fx.app,
        &v1_reopen_path,
        Some(&omar),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "omar",
            "requestId": "reopen-departed",
            "expectedRevision": v1_ended["revision"],
            "reason": "Renewed annual payroll contract.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{v1_reopened}");
    assert_eq!(v1_reopened["vendor"]["status"], "proposed");
    assert_eq!(v1_reopened["vendor"]["ownerMemberId"], "priya");
    assert_eq!(v1_reopened["vendor"]["owner"]["active"], false);
    assert_eq!(
        v1_reopened["vendor"]["reopenReason"],
        "Renewed annual payroll contract."
    );

    // Omar can immediately reassign ownership to himself, and the next revision clears reopenReason.
    let (status, reassigned) = call(
        &fx.app,
        &format!("{VENDORS}/{v1_id}/owner"),
        Some(&omar),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "omar",
            "requestId": "reassign-after-reopen",
            "expectedRevision": v1_reopened["vendor"]["revision"],
            "ownerMemberId": "omar",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reassigned}");
    assert_eq!(reassigned["vendor"]["ownerMemberId"], "omar");
    assert!(
        reassigned["vendor"].get("reopenReason").is_none()
            || reassigned["vendor"]["reopenReason"].is_null(),
        "{reassigned}"
    );

    // History returns reopenReason on the reopened revision and omits it on others.
    let (status, detail) = call(&fx.app, &format!("{VENDORS}/{v1_id}"), Some(&omar), None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let revisions = detail["revisions"].as_array().unwrap();
    let reopened_rev = revisions
        .iter()
        .find(|rev| rev["change"] == "reopened")
        .expect("reopened revision in history");
    assert_eq!(
        reopened_rev["reopenReason"],
        "Renewed annual payroll contract."
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn owner_and_reopen_enforce_full_refusal_matrix() {
    let fx = fixture(Some(30)).await;
    let omar = sign_in(&fx.pool, &fx.app, &fx.workspace, "omar", Role::Operator).await;
    let reviewer = sign_in(&fx.pool, &fx.app, &fx.workspace, "auditor", Role::Reviewer).await;
    let tester = sign_in(&fx.pool, &fx.app, &fx.workspace, "qa", Role::Tester).await;
    let participant = sign_in(&fx.pool, &fx.app, &fx.workspace, "staff", Role::Participant).await;

    let other_ws = access::random_token().unwrap();
    let other_op = sign_in(&fx.pool, &fx.app, &other_ws, "foreign-op", Role::Operator).await;

    let open = fx
        .create("refusal-open", "Refusal Vendor", "internal", "none")
        .await;
    let open_id = open["id"].as_str().unwrap();
    let owner_path = format!("{VENDORS}/{open_id}/owner");
    let reopen_path = format!("{VENDORS}/{open_id}/reopen");

    // 1. Foreign workspace returns byte-identical 404 to a missing vendor ID on /owner.
    let foreign_owner_body = json!({
        "workspaceId": other_ws,
        "memberId": "foreign-op",
        "requestId": "foreign-owner-404",
        "expectedRevision": open["revision"],
        "ownerMemberId": "foreign-op",
    });
    let (foreign_status, foreign_bytes) =
        post_raw(&fx.app, &owner_path, &other_op, foreign_owner_body.clone()).await;
    let (missing_status, missing_bytes) = post_raw(
        &fx.app,
        &format!("{VENDORS}/999999999/owner"),
        &other_op,
        foreign_owner_body,
    )
    .await;
    assert_eq!(foreign_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_bytes, missing_bytes);

    // 2. Assigning an operator from another workspace as ownerMemberId returns 404.
    let (status, _) = call(
        &fx.app,
        &owner_path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "owner-foreign-target",
            "expectedRevision": open["revision"],
            "ownerMemberId": "foreign-op",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // 3. Malformed ownerMemberId returns 400.
    for bad_owner in ["", "bad member!", "owner/slash"] {
        let (status, _) = call(
            &fx.app,
            &owner_path,
            Some(&fx.operator),
            Some(json!({
                "workspaceId": fx.workspace,
                "memberId": "priya",
                "requestId": format!("owner-bad-{}", bad_owner.len()),
                "expectedRevision": open["revision"],
                "ownerMemberId": bad_owner,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "owner={bad_owner:?}");
    }

    // 4. Wrong roles return 403 role_not_allowed on /owner and /reopen.
    for (cookie, member_id) in [
        (&reviewer, "auditor"),
        (&tester, "qa"),
        (&participant, "staff"),
    ] {
        let (status, err) = call(
            &fx.app,
            &owner_path,
            Some(cookie),
            Some(json!({
                "workspaceId": fx.workspace,
                "memberId": member_id,
                "requestId": format!("owner-role-{member_id}"),
                "expectedRevision": open["revision"],
                "ownerMemberId": "omar",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{err}");
        assert_eq!(err["error"], "role_not_allowed");

        let (status, err) = call(
            &fx.app,
            &reopen_path,
            Some(cookie),
            Some(json!({
                "workspaceId": fx.workspace,
                "memberId": member_id,
                "requestId": format!("reopen-role-{member_id}"),
                "expectedRevision": open["revision"],
                "reason": "Should be forbidden.",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{err}");
        assert_eq!(err["error"], "role_not_allowed");
    }

    // 5. Reopening a non-ended vendor returns 409 vendor_not_ended.
    let (status, err) = call(
        &fx.app,
        &reopen_path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "reopen-open-vendor",
            "expectedRevision": open["revision"],
            "reason": "Not ended yet.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["error"], "vendor_not_ended");

    // 6. Change owner, then verify 409 request_id_reused with differing payload and 409 revision_changed.
    let (status, moved) = call(
        &fx.app,
        &owner_path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "owner-reuse-key",
            "expectedRevision": open["revision"],
            "ownerMemberId": "omar",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{moved}");

    let (status, reused) = call(
        &fx.app,
        &owner_path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "owner-reuse-key",
            "expectedRevision": open["revision"],
            "ownerMemberId": "priya",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{reused}");
    assert_eq!(reused["error"], "request_id_reused");

    let (status, stale) = call(
        &fx.app,
        &owner_path,
        Some(&omar),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "omar",
            "requestId": "owner-stale-check",
            "expectedRevision": 1,
            "ownerMemberId": "priya",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{stale}");
    assert_eq!(stale["error"], "revision_changed");

    // 7. Offboard vendor, then check /owner (409 vendor_ended) and /reopen refusals.
    let ended = fx
        .changed(
            &moved["vendor"],
            "offboarding",
            "refusal-end",
            json!({
                "endedOn": fx.today.to_string(),
                "dataDisposition": "deleted",
                "confirmation": "Confirmed.",
            }),
        )
        .await;

    let (status, ended_owner) = call(
        &fx.app,
        &owner_path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "owner-when-ended",
            "expectedRevision": ended["revision"],
            "ownerMemberId": "priya",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{ended_owner}");
    assert_eq!(ended_owner["error"], "vendor_ended");

    // Foreign workspace returns byte-identical 404 to a missing vendor ID on /reopen.
    let foreign_reopen_body = json!({
        "workspaceId": other_ws,
        "memberId": "foreign-op",
        "requestId": "foreign-reopen-404",
        "expectedRevision": ended["revision"],
        "reason": "Cross-workspace attempt.",
    });
    let (foreign_status, foreign_bytes) = post_raw(
        &fx.app,
        &reopen_path,
        &other_op,
        foreign_reopen_body.clone(),
    )
    .await;
    let (missing_status, missing_bytes) = post_raw(
        &fx.app,
        &format!("{VENDORS}/999999999/reopen"),
        &other_op,
        foreign_reopen_body,
    )
    .await;
    assert_eq!(foreign_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_bytes, missing_bytes);

    // Stale expectedRevision on /reopen returns 409 revision_changed.
    let (status, stale_reopen) = call(
        &fx.app,
        &reopen_path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "reopen-stale-check",
            "expectedRevision": 1,
            "reason": "Stale revision.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{stale_reopen}");
    assert_eq!(stale_reopen["error"], "revision_changed");

    // Reopen, then verify 409 request_id_reused when the same requestId carries a different reason.
    let (status, reopened) = call(
        &fx.app,
        &reopen_path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "reopen-reuse-key",
            "expectedRevision": ended["revision"],
            "reason": "First reopen reason.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reopened}");

    let (status, reused_reopen) = call(
        &fx.app,
        &reopen_path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "reopen-reuse-key",
            "expectedRevision": ended["revision"],
            "reason": "Different reopen reason.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{reused_reopen}");
    assert_eq!(reused_reopen["error"], "request_id_reused");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn narrowing_vendor_scope_prunes_stored_questionnaire_draft_and_unblocks_save_and_review() {
    let fx = fixture(Some(30)).await;

    // 1. High/personal vendor saves an in-scope answer alongside answers and excluded rules
    // that only apply to High/personal scope (VRQ-PRI-03, VRQ-IAM-08).
    let vendor = fx
        .create("narrow-edit", "Signal Analytics", "personal", "processor")
        .await;
    let vendor = fx.tier(&vendor, "yes", "no").await;
    assert_eq!(vendor["tier"], "high");
    let vendor = fx.in_use(&vendor).await;
    let vendor_id = vendor["id"].as_str().unwrap();
    let vendor_id_num: i64 = vendor_id.parse().unwrap();
    let draft_path = format!("{VENDORS}/{vendor_id}/review-questions/draft");

    let (status, saved) = put_draft(
        &fx.app,
        &draft_path,
        &fx.operator,
        json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": {
                "VRQ-GOV-01": "security@signal.example",
                "VRQ-PRI-03": "yes",
                "VRQ-IAM-08": "no",
            },
            "excludedRuleIds": ["VRQ-IAM-08"],
            "questionnaire": null,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");

    // Narrow the vendor via edit from personal/High down to internal/Medium.
    let mut edit = fx.vendor_body("narrow-edit-rev", "Signal Analytics", "internal", "none");
    edit["expectedRevision"] = vendor["revision"].clone();
    let (status, edited) = call(
        &fx.app,
        &format!("{VENDORS}/{vendor_id}/revisions"),
        Some(&fx.operator),
        Some(edit),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{edited}");
    assert_eq!(edited["vendor"]["tier"], "medium");
    assert_eq!(edited["vendor"]["dataShared"], "internal");

    // Stored draft row in PostgreSQL no longer holds out-of-scope answers or excluded rules.
    let (stored_answers, stored_excluded): (Value, Value) = sqlx::query_as(
        "SELECT answers, excluded_rule_ids
         FROM vendor_review_questionnaire_drafts
         WHERE (workspace_id, vendor_id, member_id) = ($1, $2, 'priya')",
    )
    .bind(&fx.workspace)
    .bind(vendor_id_num)
    .fetch_one(&fx.pool)
    .await
    .unwrap();
    assert_eq!(
        stored_answers,
        json!({ "VRQ-GOV-01": "security@signal.example" })
    );
    assert_eq!(stored_excluded, json!([]));

    // Reading the draft returns it normalized for Medium/internal.
    let (status, read_after_edit) = call(&fx.app, &draft_path, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{read_after_edit}");
    assert_eq!(
        read_after_edit["draft"]["answers"],
        json!({ "VRQ-GOV-01": "security@signal.example" })
    );
    assert_eq!(read_after_edit["draft"]["excludedRuleIds"], json!([]));

    // Subsequent draft save carrying forward the read answers + a new answer succeeds,
    // and recording a Medium-tier review using the draft succeeds with 2 answers.
    let mut next_answers = read_after_edit["draft"]["answers"]
        .as_object()
        .unwrap()
        .clone();
    next_answers.insert("VRQ-GOV-05".to_owned(), json!("no"));
    let (status, saved_again) = put_draft(
        &fx.app,
        &draft_path,
        &fx.operator,
        json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": next_answers,
            "excludedRuleIds": read_after_edit["draft"]["excludedRuleIds"],
            "questionnaire": null,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved_again}");
    assert_eq!(
        saved_again["draft"]["answers"],
        json!({
            "VRQ-GOV-01": "security@signal.example",
            "VRQ-GOV-05": "no",
        })
    );

    let (status, reviewed) = fx
        .review(
            &edited["vendor"],
            "narrow-edit-review",
            json!({ "useQuestionnaireDraft": true }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed}");
    assert_eq!(reviewed["review"]["questionnaireAnswerCount"], 2);

    // 2. Narrowing via POST /tier (service_dependency yes -> no, Medium -> Low) deletes a draft
    // whose only answer and excluded rule were scoped to service_dependency=yes (VRQ-BCR-04).
    let tiered = fx
        .create("narrow-tier", "Batch Worker", "none", "none")
        .await;
    let tiered = fx.tier(&tiered, "no", "yes").await;
    assert_eq!(tiered["tier"], "medium");
    let tiered_id = tiered["id"].as_str().unwrap();
    let tiered_id_num: i64 = tiered_id.parse().unwrap();
    let tiered_draft_path = format!("{VENDORS}/{tiered_id}/review-questions/draft");
    let (status, saved_bcr) = put_draft(
        &fx.app,
        &tiered_draft_path,
        &fx.operator,
        json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": { "VRQ-BCR-04": "no" },
            "excludedRuleIds": ["VRQ-BCR-04"],
            "questionnaire": null,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved_bcr}");

    let retiered = fx.tier(&tiered, "no", "no").await;
    assert_eq!(retiered["tier"], "low");

    let remaining_rows: i64 = sqlx::query_scalar(
        "SELECT count(*)
         FROM vendor_review_questionnaire_drafts
         WHERE (workspace_id, vendor_id, member_id) = ($1, $2, 'priya')",
    )
    .bind(&fx.workspace)
    .bind(tiered_id_num)
    .fetch_one(&fx.pool)
    .await
    .unwrap();
    assert_eq!(remaining_rows, 0);

    let (status, read_after_tier) =
        call(&fx.app, &tiered_draft_path, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{read_after_tier}");
    assert!(read_after_tier["draft"].is_null(), "{read_after_tier}");

    // 3. Reading GET /review-questions/draft always normalizes against current vendor scope
    // even if a stored row carries an out-of-scope key.
    sqlx::query(
        "INSERT INTO vendor_review_questionnaire_drafts
             (workspace_id, vendor_id, member_id, answers, excluded_rule_ids)
         VALUES ($1, $2, 'priya', $3, $4)",
    )
    .bind(&fx.workspace)
    .bind(tiered_id_num)
    .bind(sqlx::types::Json(json!({
        "VRQ-GOV-01": "sec@batch.example",
        "VRQ-PRI-03": "yes",
    })))
    .bind(sqlx::types::Json(json!(["VRQ-PRI-03"])))
    .execute(&fx.pool)
    .await
    .unwrap();

    let (status, normalized_read) =
        call(&fx.app, &tiered_draft_path, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{normalized_read}");
    assert_eq!(
        normalized_read["draft"]["answers"],
        json!({ "VRQ-GOV-01": "sec@batch.example" })
    );
    assert_eq!(normalized_read["draft"]["excludedRuleIds"], json!([]));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn clearing_tier_preserves_saved_draft_until_retiered_then_prunes_and_reviews() {
    let fx = fixture(Some(30)).await;

    // 1. Personal-data vendor tiered via empty answers (as TierDrawer submits for High baseline)
    // saves Low/Medium/High (VRQ-GOV-01), Medium/High (VRQ-GOV-05), and High/personal (VRQ-PRI-03)
    // answers plus excluded rules.
    let vendor = fx
        .create("clear-tier-v1", "Acme CRM", "personal", "processor")
        .await;
    let vendor = fx
        .changed(
            &vendor,
            "tier",
            "clear-tier-initial",
            json!({ "answers": {} }),
        )
        .await;
    assert_eq!(vendor["tier"], "high");
    let vendor = fx.in_use(&vendor).await;
    let vendor_id = vendor["id"].as_str().unwrap();
    let vendor_id_num: i64 = vendor_id.parse().unwrap();
    let draft_path = format!("{VENDORS}/{vendor_id}/review-questions/draft");

    let initial_answers = json!({
        "VRQ-GOV-01": "security@acme.example",
        "VRQ-GOV-05": "no",
        "VRQ-PRI-03": "yes",
    });
    let initial_excluded = json!(["VRQ-GOV-05", "VRQ-PRI-03"]);
    let (status, saved) = put_draft(
        &fx.app,
        &draft_path,
        &fx.operator,
        json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": initial_answers,
            "excludedRuleIds": initial_excluded,
            "questionnaire": null,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");

    // Edit dataShared from personal -> none so Draft::settle clears tier to None.
    let mut edit = fx.vendor_body("clear-tier-edit", "Acme CRM", "none", "none");
    edit["expectedRevision"] = vendor["revision"].clone();
    let (status, cleared) = call(
        &fx.app,
        &format!("{VENDORS}/{vendor_id}/revisions"),
        Some(&fx.operator),
        Some(edit),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{cleared}");
    assert!(cleared["vendor"]["tier"].is_null(), "{cleared}");
    assert!(cleared["vendor"]["tierAnswers"].is_null(), "{cleared}");

    // While tier is unknown, GET /review-questions/draft returns empty, but the stored row keeps
    // every saved answer and excluded rule.
    let (status, read_while_untiered) = call(&fx.app, &draft_path, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{read_while_untiered}");
    assert!(
        read_while_untiered["draft"].is_null(),
        "{read_while_untiered}"
    );

    let stored_while_untiered: Option<(Value, Value)> = sqlx::query_as(
        "SELECT answers, excluded_rule_ids
         FROM vendor_review_questionnaire_drafts
         WHERE (workspace_id, vendor_id, member_id) = ($1, $2, 'priya')",
    )
    .bind(&fx.workspace)
    .bind(vendor_id_num)
    .fetch_optional(&fx.pool)
    .await
    .unwrap();
    let (stored_answers, stored_excluded) =
        stored_while_untiered.expect("clearing tier must not delete saved questionnaire draft");
    assert_eq!(stored_answers, initial_answers);
    assert_eq!(stored_excluded, initial_excluded);

    // Re-answering tier questions to Medium (system_access=yes, service_dependency=no) prunes only
    // VRQ-PRI-03 (High/personal) while preserving VRQ-GOV-01 and VRQ-GOV-05, and review submit
    // succeeds with those 2 answers.
    let retiered = fx.tier(&cleared["vendor"], "yes", "no").await;
    assert_eq!(retiered["tier"], "medium");

    let (pruned_answers, pruned_excluded): (Value, Value) = sqlx::query_as(
        "SELECT answers, excluded_rule_ids
         FROM vendor_review_questionnaire_drafts
         WHERE (workspace_id, vendor_id, member_id) = ($1, $2, 'priya')",
    )
    .bind(&fx.workspace)
    .bind(vendor_id_num)
    .fetch_one(&fx.pool)
    .await
    .unwrap();
    assert_eq!(
        pruned_answers,
        json!({
            "VRQ-GOV-01": "security@acme.example",
            "VRQ-GOV-05": "no",
        })
    );
    assert_eq!(pruned_excluded, json!(["VRQ-GOV-05"]));

    let (status, read_after_retier) = call(&fx.app, &draft_path, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{read_after_retier}");
    assert_eq!(read_after_retier["draft"]["answers"], pruned_answers);
    assert_eq!(
        read_after_retier["draft"]["excludedRuleIds"],
        pruned_excluded
    );

    let (status, reviewed) = fx
        .review(
            &retiered,
            "clear-tier-review-med",
            json!({ "useQuestionnaireDraft": true }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed}");
    assert_eq!(reviewed["review"]["questionnaireAnswerCount"], 2);

    let review_id: i64 = reviewed["review"]["id"].as_str().unwrap().parse().unwrap();
    let recorded_answers: Value = sqlx::query_scalar(
        "SELECT questionnaire_answers
         FROM vendor_reviews
         WHERE (workspace_id, id) = ($1, $2)",
    )
    .bind(&fx.workspace)
    .bind(review_id)
    .fetch_one(&fx.pool)
    .await
    .unwrap();
    assert_eq!(recorded_answers, pruned_answers);

    // 2. Internal-data vendor tiered via empty answers (Medium baseline) edited to none -> Low
    // preserves VRQ-GOV-01 while dropping Medium-only VRQ-GOV-05 on re-tier.
    let internal = fx
        .create("clear-tier-v2", "Build Cache", "internal", "none")
        .await;
    let internal = fx
        .changed(
            &internal,
            "tier",
            "clear-tier-v2-initial",
            json!({ "answers": {} }),
        )
        .await;
    assert_eq!(internal["tier"], "medium");
    let internal = fx.in_use(&internal).await;
    let internal_id = internal["id"].as_str().unwrap();
    let internal_id_num: i64 = internal_id.parse().unwrap();
    let internal_draft_path = format!("{VENDORS}/{internal_id}/review-questions/draft");

    let (status, saved_v2) = put_draft(
        &fx.app,
        &internal_draft_path,
        &fx.operator,
        json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": {
                "VRQ-GOV-01": "sec@cache.example",
                "VRQ-GOV-05": "yes",
            },
            "excludedRuleIds": [],
            "questionnaire": null,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved_v2}");

    let mut edit_v2 = fx.vendor_body("clear-tier-v2-edit", "Build Cache", "none", "none");
    edit_v2["expectedRevision"] = internal["revision"].clone();
    let (status, cleared_v2) = call(
        &fx.app,
        &format!("{VENDORS}/{internal_id}/revisions"),
        Some(&fx.operator),
        Some(edit_v2),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{cleared_v2}");
    assert!(cleared_v2["vendor"]["tier"].is_null(), "{cleared_v2}");

    let stored_v2: Option<Value> = sqlx::query_scalar(
        "SELECT answers
         FROM vendor_review_questionnaire_drafts
         WHERE (workspace_id, vendor_id, member_id) = ($1, $2, 'priya')",
    )
    .bind(&fx.workspace)
    .bind(internal_id_num)
    .fetch_optional(&fx.pool)
    .await
    .unwrap();
    assert_eq!(
        stored_v2,
        Some(json!({
            "VRQ-GOV-01": "sec@cache.example",
            "VRQ-GOV-05": "yes",
        }))
    );

    let retiered_low = fx.tier(&cleared_v2["vendor"], "no", "no").await;
    assert_eq!(retiered_low["tier"], "low");

    let pruned_v2: Value = sqlx::query_scalar(
        "SELECT answers
         FROM vendor_review_questionnaire_drafts
         WHERE (workspace_id, vendor_id, member_id) = ($1, $2, 'priya')",
    )
    .bind(&fx.workspace)
    .bind(internal_id_num)
    .fetch_one(&fx.pool)
    .await
    .unwrap();
    assert_eq!(pruned_v2, json!({ "VRQ-GOV-01": "sec@cache.example" }));

    let (status, reviewed_low) = fx
        .review(
            &retiered_low,
            "clear-tier-review-low",
            json!({ "useQuestionnaireDraft": true }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed_low}");
    assert_eq!(reviewed_low["review"]["questionnaireAnswerCount"], 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn review_submit_normalizes_legacy_stored_draft_and_records_only_in_scope_answers() {
    let fx = fixture(Some(30)).await;

    let vendor = fx
        .create("legacy-draft-v1", "Legacy Metrics", "internal", "none")
        .await;
    let vendor = fx.tier(&vendor, "yes", "no").await;
    assert_eq!(vendor["tier"], "medium");
    let vendor = fx.in_use(&vendor).await;
    let vendor_id = vendor["id"].as_str().unwrap();
    let vendor_id_num: i64 = vendor_id.parse().unwrap();
    let draft_path = format!("{VENDORS}/{vendor_id}/review-questions/draft");

    // Simulate a pre-prune legacy stored draft row containing both an in-scope answer and
    // out-of-scope High/personal answers.
    sqlx::query(
        "INSERT INTO vendor_review_questionnaire_drafts
             (workspace_id, vendor_id, member_id, answers, excluded_rule_ids)
         VALUES ($1, $2, 'priya', $3, $4)",
    )
    .bind(&fx.workspace)
    .bind(vendor_id_num)
    .bind(sqlx::types::Json(json!({
        "VRQ-GOV-01": "security@legacy.example",
        "VRQ-PRI-03": "yes",
        "VRQ-IAM-08": "no",
    })))
    .bind(sqlx::types::Json(json!(["VRQ-PRI-03"])))
    .execute(&fx.pool)
    .await
    .unwrap();

    // GET /review-questions/draft shows only the in-scope answer.
    let (status, draft_read) = call(&fx.app, &draft_path, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{draft_read}");
    assert_eq!(
        draft_read["draft"]["answers"],
        json!({ "VRQ-GOV-01": "security@legacy.example" })
    );
    assert_eq!(draft_read["draft"]["excludedRuleIds"], json!([]));

    // POST /reviews with useQuestionnaireDraft agrees with GET: it drops the out-of-scope answers,
    // succeeds for Medium tier, and records only the in-scope answer on the review.
    let (status, reviewed) = fx
        .review(
            &vendor,
            "legacy-draft-review",
            json!({ "useQuestionnaireDraft": true }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed}");
    assert_eq!(reviewed["review"]["questionnaireAnswerCount"], 1);

    let review_id: i64 = reviewed["review"]["id"].as_str().unwrap().parse().unwrap();
    let recorded_answers: Value = sqlx::query_scalar(
        "SELECT questionnaire_answers
         FROM vendor_reviews
         WHERE (workspace_id, id) = ($1, $2)",
    )
    .bind(&fx.workspace)
    .bind(review_id)
    .fetch_one(&fx.pool)
    .await
    .unwrap();
    assert_eq!(
        recorded_answers,
        json!({ "VRQ-GOV-01": "security@legacy.example" })
    );

    let remaining_drafts: i64 = sqlx::query_scalar(
        "SELECT count(*)
         FROM vendor_review_questionnaire_drafts
         WHERE (workspace_id, vendor_id, member_id) = ($1, $2, 'priya')",
    )
    .bind(&fx.workspace)
    .bind(vendor_id_num)
    .fetch_one(&fx.pool)
    .await
    .unwrap();
    assert_eq!(remaining_drafts, 0);

    // Request bodies carrying out-of-scope answers (PUT /review-questions/draft) remain rejected.
    let (status, rejected_put) = put_draft(
        &fx.app,
        &draft_path,
        &fx.operator,
        json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": {
                "VRQ-GOV-01": "security@legacy.example",
                "VRQ-PRI-03": "yes",
            },
            "excludedRuleIds": [],
            "questionnaire": null,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected_put}");
    assert_eq!(rejected_put["error"], "invalid_request");
}
