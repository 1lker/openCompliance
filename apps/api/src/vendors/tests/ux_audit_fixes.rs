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
        .change(&in_use, "reopen", "reopen-early", json!({}))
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

    // Every returned review question carries a concise findingTitle (<= 80 chars).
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
        assert!(!title.is_empty() && title.chars().count() <= 80, "{q}");
    }
}
