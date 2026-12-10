use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn overdue_management_reviews_audits_and_corrective_actions_appear_in_overview_and_my_work() {
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let priya = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let marcus = sign_in_as(&pool, &app, &workspace, "marcus", Role::Operator, &[]).await;
    let today = today(&pool).await;
    let yesterday = days_ago(today, 1);

    // Cadences start null ("not_set") until operator configures them.
    let (status, initial_cadence) = get(&app, "/api/governance/cadence", &priya).await;
    assert_eq!(status, StatusCode::OK, "{initial_cadence}");
    assert!(initial_cadence["cadence"]["internalAudit"]["intervalMonths"].is_null());
    assert_eq!(
        initial_cadence["cadence"]["internalAudit"]["state"],
        "not_set"
    );
    assert!(initial_cadence["cadence"]["managementReview"]["intervalMonths"].is_null());
    assert_eq!(
        initial_cadence["cadence"]["managementReview"]["state"],
        "not_set"
    );
    assert!(initial_cadence["cadence"]["effectivenessCheckDays"].is_null());

    // Setting overdue cadences surfaces them in /api/my-work (HomeQueue) and needs-attention (Acc 5).
    let (status, updated_cadence) = put(
        &app,
        "/api/governance/cadence",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "internalAuditIntervalMonths": 12,
            "internalAuditNextDueOn": yesterday,
            "managementReviewIntervalMonths": 12,
            "managementReviewNextDueOn": yesterday,
            "effectivenessCheckDays": 30
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated_cadence}");
    assert_eq!(
        updated_cadence["cadence"]["managementReview"]["state"],
        "overdue"
    );

    let (status, work) = get(&app, "/api/my-work", &priya).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    let overdue_items = work["groups"]["overdue"]["items"].as_array().unwrap();
    assert!(overdue_items.iter().any(|item| {
        item["kind"] == "management_review"
            && item["id"] == "cadence"
            && item["primaryAction"] == "open_management_review"
    }));
    assert!(overdue_items.iter().any(|item| {
        item["kind"] == "internal_audit"
            && item["id"] == "cadence"
            && item["primaryAction"] == "open_internal_audit"
    }));

    let (status, attention) = get(&app, "/api/workspace/readiness/needs-attention", &priya).await;
    assert_eq!(status, StatusCode::OK, "{attention}");
    assert_eq!(attention["groups"]["overdueManagementReviews"]["total"], 1);
    assert_eq!(attention["groups"]["overdueInternalAudits"]["total"], 1);

    // Creating an overdue draft management review and an overdue corrective action (owned by marcus)
    // surfaces both in priya's Overview queue (/api/my-work) and needs-attention (Acceptance 5).
    let (status, draft_mr) = post(
        &app,
        "/api/management-reviews",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "mr-overdue",
            "title": "Overdue Q1 Management Review",
            "reviewDate": days_ago(today, 3),
            "attendees": [{ "memberId": "priya", "name": "Priya Shah", "roleTitle": "ISMS Manager" }],
            "inputs": complete_inputs_json()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{draft_mr}");
    let mr_id = draft_mr["review"]["id"].as_str().unwrap().to_owned();

    let (status, overdue_nc) = post(
        &app,
        "/api/nonconformities",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-overdue",
            "sourceKind": "incident",
            "title": "Overdue backup encryption fix",
            "description": "Unencrypted snapshot detected.",
            "correctiveAction": "Re-encrypt snapshots with KMS key.",
            "severity": "high",
            "ownerMemberId": "marcus",
            "discoveredOn": days_ago(today, 40)
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{overdue_nc}");
    let nc_id = overdue_nc["nonconformity"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Priya sees both the overdue management review AND marcus's overdue corrective action in /api/my-work.
    let (status, priya_work) = get(&app, "/api/my-work", &priya).await;
    assert_eq!(status, StatusCode::OK, "{priya_work}");
    let priya_overdue = priya_work["groups"]["overdue"]["items"].as_array().unwrap();
    assert!(priya_overdue.iter().any(|item| {
        item["kind"] == "management_review"
            && item["id"] == mr_id
            && item["title"] == "Overdue Q1 Management Review"
    }));
    // Draft replaces the synthetic cadence row (no duplicate management_review row).
    assert!(
        !priya_overdue
            .iter()
            .any(|item| item["kind"] == "management_review" && item["id"] == "cadence")
    );
    assert!(priya_overdue.iter().any(|item| {
        item["kind"] == "corrective_action"
            && item["id"] == nc_id
            && item["primaryAction"] == "open_corrective_action"
    }));

    // Marcus (the owner) gets the corrective_action row and NO duplicate remediation_task row.
    let (status, marcus_work) = get(&app, "/api/my-work", &marcus).await;
    assert_eq!(status, StatusCode::OK, "{marcus_work}");
    let marcus_overdue = marcus_work["groups"]["overdue"]["items"]
        .as_array()
        .unwrap();
    assert_eq!(
        marcus_overdue
            .iter()
            .filter(|item| item["title"] == "Overdue backup encryption fix")
            .count(),
        1
    );
    assert!(
        !marcus_overdue
            .iter()
            .any(|item| item["kind"] == "remediation_task")
    );

    // needs-attention also reports both groups with nonconformityId on overdueRemediations.
    let (status, attention) = get(&app, "/api/workspace/readiness/needs-attention", &priya).await;
    assert_eq!(status, StatusCode::OK, "{attention}");
    assert_eq!(
        attention["groups"]["overdueManagementReviews"]["rows"][0]["id"],
        mr_id
    );
    assert_eq!(
        attention["groups"]["overdueRemediations"]["rows"][0]["nonconformityId"],
        nc_id
    );

    // Closing the corrective action (via non-owner priya) and completing the review clears both from overdue.
    let (status, _) = post(
        &app,
        &format!("/api/nonconformities/{nc_id}/effectiveness-reviews"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "eff-close-overdue",
            "reviewedOn": today,
            "outcome": "effective",
            "notes": "Confirmed KMS encryption active."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = post(
        &app,
        &format!("/api/management-reviews/{mr_id}/complete"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "mr-overdue-complete",
            "expectedRevision": 1
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, work_after) = get(&app, "/api/my-work", &priya).await;
    assert_eq!(status, StatusCode::OK, "{work_after}");
    let overdue_after = work_after["groups"]["overdue"]["items"].as_array().unwrap();
    assert!(
        !overdue_after
            .iter()
            .any(|item| item["kind"] == "management_review" || item["kind"] == "corrective_action")
    );

    let (status, attention_after) =
        get(&app, "/api/workspace/readiness/needs-attention", &priya).await;
    assert_eq!(status, StatusCode::OK, "{attention_after}");
    assert_eq!(
        attention_after["groups"]["overdueManagementReviews"]["total"],
        0
    );
    assert_eq!(attention_after["groups"]["overdueRemediations"]["total"], 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn interval_only_governance_cadence_surfaces_overdue_in_overview_and_needs_attention() {
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let priya = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let today = today(&pool).await;
    let completed_day = days_ago(today, 45);

    // Complete one audit and one management review 45 days ago.
    let (status, _) = post(
        &app,
        "/api/internal-audits",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "cad-audit-1",
            "title": "Prior Internal Audit",
            "scope": "ISMS scope",
            "criteria": "ISO 27001",
            "plannedDate": completed_day,
            "status": "completed",
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent.",
            "auditDate": completed_day,
            "areasCovered": "Controls",
            "evidenceReviewed": "Logs"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, mr) = post(
        &app,
        "/api/management-reviews",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "cad-mr-1",
            "title": "Prior Management Review",
            "reviewDate": completed_day,
            "attendees": [{ "memberId": "priya", "name": "Priya Shah", "roleTitle": "ISMS Manager" }],
            "inputs": complete_inputs_json()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mr}");
    let mr_id = mr["review"]["id"].as_str().unwrap().to_owned();
    let (status, _) = post(
        &app,
        &format!("/api/management-reviews/{mr_id}/complete"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "cad-mr-1-complete",
            "expectedRevision": 1
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Configure ONLY intervalMonths (1 month) with explicit nextDueOn left null.
    let (status, cadence) = put(
        &app,
        "/api/governance/cadence",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "internalAuditIntervalMonths": 1,
            "managementReviewIntervalMonths": 1
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cadence}");
    assert_eq!(cadence["cadence"]["internalAudit"]["state"], "overdue");
    assert_eq!(cadence["cadence"]["managementReview"]["state"], "overdue");
    let expected_ia_due = cadence["cadence"]["internalAudit"]["nextDueOn"].clone();
    let expected_mr_due = cadence["cadence"]["managementReview"]["nextDueOn"].clone();

    let (status, work) = get(&app, "/api/my-work", &priya).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    let overdue = work["groups"]["overdue"]["items"].as_array().unwrap();
    assert!(overdue.iter().any(|item| {
        item["kind"] == "management_review"
            && item["id"] == "cadence"
            && item["dueOn"] == expected_mr_due
    }));
    assert!(overdue.iter().any(|item| {
        item["kind"] == "internal_audit"
            && item["id"] == "cadence"
            && item["dueOn"] == expected_ia_due
    }));

    let (status, attention) = get(&app, "/api/workspace/readiness/needs-attention", &priya).await;
    assert_eq!(status, StatusCode::OK, "{attention}");
    assert_eq!(attention["groups"]["overdueManagementReviews"]["total"], 1);
    assert_eq!(attention["groups"]["overdueInternalAudits"]["total"], 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn cadence_accepts_unbounded_calendar_intervals_and_management_review_accepts_large_payload()
{
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let priya = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let today = today(&pool).await;

    // Seed a completed audit and management review so interval-only due SQL exercises the PG path.
    let completed_day = days_ago(today, 30);
    let (status, _) = post(
        &app,
        "/api/internal-audits",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "cap-ia-1",
            "title": "Prior Audit For Long Interval",
            "scope": "ISMS scope",
            "criteria": "ISO 27001",
            "plannedDate": completed_day,
            "status": "completed",
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent.",
            "auditDate": completed_day,
            "areasCovered": "Access controls",
            "evidenceReviewed": "Logs"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, mr) = post(
        &app,
        "/api/management-reviews",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "cap-mr-1",
            "title": "Prior Review For Long Interval",
            "reviewDate": completed_day,
            "attendees": [{ "memberId": "priya", "name": "Priya Shah", "roleTitle": "ISMS Manager" }],
            "inputs": complete_inputs_json()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mr}");
    let mr_id = mr["review"]["id"].as_str().unwrap().to_owned();
    let (status, _) = post(
        &app,
        &format!("/api/management-reviews/{mr_id}/complete"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "cap-mr-1-complete",
            "expectedRevision": 1
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Intervals above the old invented 120-month / 3650-day caps succeed cleanly.
    let (status, cadence) = put(
        &app,
        "/api/governance/cadence",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "internalAuditIntervalMonths": 240,
            "managementReviewIntervalMonths": 240,
            "effectivenessCheckDays": 5000
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cadence}");
    assert_eq!(cadence["cadence"]["internalAudit"]["intervalMonths"], 240);
    assert_eq!(
        cadence["cadence"]["managementReview"]["intervalMonths"],
        240
    );
    assert_eq!(cadence["cadence"]["effectivenessCheckDays"], 5000);
    assert!(cadence["cadence"]["internalAudit"]["nextDueOn"].is_string());
    assert!(cadence["cadence"]["managementReview"]["nextDueOn"].is_string());

    // Queue and readiness queries handle > 120 month intervals without date overflow.
    let (status, work) = get(&app, "/api/my-work", &priya).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    let (status, attention) = get(&app, "/api/workspace/readiness/needs-attention", &priya).await;
    assert_eq!(status, StatusCode::OK, "{attention}");

    // Zero, negative, and calendar-overflow values are refused with 400 invalid_request.
    for invalid_payload in [
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "internalAuditIntervalMonths": 0
        }),
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "managementReviewIntervalMonths": 0
        }),
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "effectivenessCheckDays": 0
        }),
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "internalAuditIntervalMonths": 1_000_000
        }),
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "managementReviewIntervalMonths": 1_000_000
        }),
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "effectivenessCheckDays": 5_000_000
        }),
    ] {
        let (status, body) = put(&app, "/api/governance/cadence", &priya, invalid_payload).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "invalid_request");
    }

    // Refused writes leave the previously saved cadences untouched.
    let (status, unchanged) = get(&app, "/api/governance/cadence", &priya).await;
    assert_eq!(status, StatusCode::OK, "{unchanged}");
    assert_eq!(unchanged["cadence"]["internalAudit"]["intervalMonths"], 240);
    assert_eq!(
        unchanged["cadence"]["managementReview"]["intervalMonths"],
        240
    );
    assert_eq!(unchanged["cadence"]["effectivenessCheckDays"], 5000);

    // Clearing all cadence fields back to null really clears them and reads back as not_set.
    let (status, cleared) = put(
        &app,
        "/api/governance/cadence",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "internalAuditIntervalMonths": null,
            "internalAuditNextDueOn": null,
            "managementReviewIntervalMonths": null,
            "managementReviewNextDueOn": null,
            "effectivenessCheckDays": null
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    let (status, read_cleared) = get(&app, "/api/governance/cadence", &priya).await;
    assert_eq!(status, StatusCode::OK, "{read_cleared}");
    assert!(read_cleared["cadence"]["internalAudit"]["intervalMonths"].is_null());
    assert_eq!(read_cleared["cadence"]["internalAudit"]["state"], "not_set");
    assert!(read_cleared["cadence"]["managementReview"]["intervalMonths"].is_null());
    assert_eq!(
        read_cleared["cadence"]["managementReview"]["state"],
        "not_set"
    );
    assert!(read_cleared["cadence"]["effectivenessCheckDays"].is_null());

    // Management review accepts a valid payload well above 128 KiB without 413 Payload Too Large.
    let long_text = "a".repeat(2000);
    let decisions: Vec<Value> = (0..50)
        .map(|_| {
            json!({
                "category": "continual_improvement",
                "summary": &long_text
            })
        })
        .collect();
    let inputs: Vec<Value> = [
        "prior_actions",
        "context_and_scope_changes",
        "performance_and_control_health",
        "incidents_and_exercises",
        "audit_results_and_nonconformities",
        "risk_assessment_and_exceptions",
        "supplier_security",
        "stakeholder_feedback_and_improvement",
    ]
    .into_iter()
    .map(|key| {
        json!({
            "key": key,
            "status": "addressed",
            "summary": &long_text
        })
    })
    .collect();
    let attendees: Vec<Value> = (0..50)
        .map(|i| {
            json!({
                "name": format!("Executive Attendee {i:02} {}", "x".repeat(80)),
                "roleTitle": format!("Leadership Representative {i:02} {}", "y".repeat(80))
            })
        })
        .collect();
    let large_body = json!({
        "workspaceId": workspace,
        "memberId": "priya",
        "requestId": "mr-large-payload",
        "title": "Annual Comprehensive Management Review",
        "reviewDate": today,
        "attendees": attendees,
        "inputs": inputs,
        "decisions": decisions,
        "summary": &long_text
    });
    assert!(
        large_body.to_string().len() > 128 * 1024,
        "payload must exceed old 128 KiB cap"
    );
    let (status, created_large) = post(&app, "/api/management-reviews", &priya, large_body).await;
    assert_eq!(status, StatusCode::CREATED, "{created_large}");
    assert_eq!(
        created_large["review"]["decisions"]
            .as_array()
            .unwrap()
            .len(),
        50
    );
    assert_eq!(
        created_large["review"]["attendees"]
            .as_array()
            .unwrap()
            .len(),
        50
    );
}
