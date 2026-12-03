use super::*;

const NEEDS_ATTENTION: &str = "/api/workspace/readiness/needs-attention";
const OVERDUE_EVIDENCE: &str = "/api/workspace/readiness/evidence-requests";

fn ids(group: &Value, kind: &str) -> Vec<String> {
    group["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["kind"] == kind)
        .map(|item| item["id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn queue_lists_a_members_work_most_urgent_first_and_never_a_colleagues() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let marcus = sign_in(&pool, &app, &workspace, "marcus-lee", Role::Operator).await;
    let today = today(&pool).await;

    let access_review = seed::control(
        &pool,
        &workspace,
        "marcus-lee",
        "Quarterly access review",
        ahead(today, 30),
    )
    .await;
    seed::evidence_request(
        &pool,
        &workspace,
        access_review,
        "priya-shah",
        "Upload the access review export",
        behind(today, 3),
    )
    .await;
    seed::control(
        &pool,
        &workspace,
        "priya-shah",
        "Backup restore test",
        ahead(today, 7),
    )
    .await;
    seed::control(
        &pool,
        &workspace,
        "priya-shah",
        "Vendor review",
        behind(today, 1),
    )
    .await;
    seed::remediation(
        &pool,
        &workspace,
        "Branch protection on main",
        1,
        "priya-shah",
    )
    .await;
    let drill = seed::control(
        &pool,
        &workspace,
        "marcus-lee",
        "Incident response drill",
        behind(today, 9),
    )
    .await;
    seed::evidence_request(
        &pool,
        &workspace,
        drill,
        "marcus-lee",
        "Provide the recovery test report",
        behind(today, 2),
    )
    .await;
    seed::remediation(
        &pool,
        &workspace,
        "Signed commits required",
        2,
        "marcus-lee",
    )
    .await;

    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        flat(&body),
        [
            entry("overdue", "evidence_request", "Quarterly access review"),
            entry("overdue", "control_review", "Vendor review"),
            entry("upcoming", "control_review", "Backup restore test"),
            entry("noDate", "remediation_task", "Branch protection on main"),
        ]
    );
    let overdue = &body["groups"]["overdue"]["items"];
    assert_eq!(overdue[0]["primaryAction"], "upload_evidence");
    assert_eq!(overdue[1]["primaryAction"], "review_control");
    assert_eq!(
        body["groups"]["noDate"]["items"][0]["primaryAction"],
        "open_check"
    );
    assert_eq!(overdue[0]["daysLate"], 3);
    assert_eq!(overdue[0]["dueOn"], json!(behind(today, 3)));
    assert_eq!(overdue[0]["parentId"], json!(access_review.to_string()));
    assert_eq!(overdue[1]["daysLate"], 1);
    assert_eq!(
        body["groups"]["upcoming"]["items"][0]["dueOn"],
        json!(ahead(today, 7))
    );
    assert_eq!(
        body["groups"]["upcoming"]["items"][0]["daysLate"],
        Value::Null
    );
    assert_eq!(body["groups"]["noDate"]["items"][0]["dueOn"], Value::Null);
    assert_eq!(body["groups"]["dueSoon"]["total"], 0);
    assert_eq!(body["dueSoonDays"], Value::Null);
    assert_eq!(body["access"]["memberId"], "priya-shah");
    assert!(body["asOf"].as_str().is_some());

    let (_, body) = call(&app, MY_WORK, Some(&marcus), None).await;
    assert_eq!(
        flat(&body),
        [
            entry("overdue", "control_review", "Incident response drill"),
            entry("overdue", "evidence_request", "Incident response drill"),
            entry("upcoming", "control_review", "Quarterly access review"),
            entry("noDate", "remediation_task", "Signed commits required"),
        ]
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn overdue_matches_the_overview_and_the_due_soon_window_comes_from_the_setting() {
    let pool = pool().await;
    let app = app(&pool, Some(7));
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let today = today(&pool).await;

    let yesterday = seed::control(
        &pool,
        &workspace,
        "priya-shah",
        "Review due yesterday",
        behind(today, 1),
    )
    .await;
    let due_today = seed::control(&pool, &workspace, "priya-shah", "Review due today", today).await;
    let in_a_week = seed::control(
        &pool,
        &workspace,
        "priya-shah",
        "Review due in a week",
        ahead(today, 7),
    )
    .await;
    let later = seed::control(
        &pool,
        &workspace,
        "priya-shah",
        "Review due later",
        ahead(today, 8),
    )
    .await;
    let late_request = seed::evidence_request(
        &pool,
        &workspace,
        later,
        "priya-shah",
        "Late upload",
        behind(today, 4),
    )
    .await;
    let soon_request = seed::evidence_request(
        &pool,
        &workspace,
        later,
        "priya-shah",
        "Soon upload",
        ahead(today, 3),
    )
    .await;

    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["dueSoonDays"], 7);
    let groups = &body["groups"];
    assert_eq!(
        ids(&groups["overdue"], "control_review"),
        [yesterday.to_string()]
    );
    assert_eq!(
        ids(&groups["overdue"], "evidence_request"),
        [late_request.to_string()]
    );
    assert_eq!(
        ids(&groups["dueSoon"], "control_review"),
        [due_today.to_string(), in_a_week.to_string()]
    );
    assert_eq!(
        ids(&groups["dueSoon"], "evidence_request"),
        [soon_request.to_string()]
    );
    assert_eq!(
        ids(&groups["upcoming"], "control_review"),
        [later.to_string()]
    );

    let (_, attention) = call(&app, NEEDS_ATTENTION, Some(&priya), None).await;
    let overview_reviews: Vec<String> = attention["groups"]["overdueReviews"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(ids(&groups["overdue"], "control_review"), overview_reviews);
    let (_, overview_requests) = call(&app, OVERDUE_EVIDENCE, Some(&priya), None).await;
    let overview_requests: Vec<String> = overview_requests["requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|request| request["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        ids(&groups["overdue"], "evidence_request"),
        overview_requests
    );

    for number in 0..30 {
        seed::control(
            &pool,
            &workspace,
            "priya-shah",
            &format!("Older review {number:02}"),
            behind(today, 10 + number),
        )
        .await;
    }
    let (_, body) = call(&app, MY_WORK, Some(&priya), None).await;
    let overdue = &body["groups"]["overdue"];
    assert_eq!(overdue["total"], 32);
    assert_eq!(overdue["partial"], true);
    assert_eq!(overdue["items"].as_array().unwrap().len(), PAGE_SIZE);
    assert_eq!(overdue["items"][0]["title"], "Older review 29");
    let (_, attention) = call(&app, NEEDS_ATTENTION, Some(&priya), None).await;
    assert_eq!(attention["groups"]["overdueReviews"]["total"], 31);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn queue_takes_no_member_or_workspace_and_needs_a_session() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let _marcus = sign_in(&pool, &app, &workspace, "marcus-lee", Role::Operator).await;
    let other = access::random_token().unwrap();
    let _foreign = sign_in(&pool, &app, &other, "priya-shah", Role::Operator).await;

    assert_eq!(
        call(&app, MY_WORK, None, None).await,
        (
            StatusCode::UNAUTHORIZED,
            json!({"error":"sign_in_required"})
        )
    );
    let other_workspace = format!("?workspaceId={other}");
    for query in [
        "?memberId=marcus-lee",
        "?member_id=marcus-lee",
        other_workspace.as_str(),
    ] {
        assert_eq!(
            call(&app, &format!("{MY_WORK}{query}"), Some(&priya), None).await,
            (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"})),
            "{query}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn each_role_sees_its_own_kinds_of_work_only() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let ines = sign_in(&pool, &app, &workspace, "ines-ortega", Role::Reviewer).await;
    let tomas = sign_in(&pool, &app, &workspace, "tomas-novak", Role::Tester).await;
    let sofia = sign_in(&pool, &app, &workspace, "sofia-rossi", Role::Participant).await;
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let _ = sign_in(&pool, &app, &workspace, "other-auditor", Role::Reviewer).await;
    let _ = sign_in(&pool, &app, &workspace, "other-tester", Role::Tester).await;
    let _ = sign_in(
        &pool,
        &app,
        &workspace,
        "other-participant",
        Role::Participant,
    )
    .await;
    let today = today(&pool).await;

    // Work that belongs to the wrong role: it exists in the data but is never offered to these members.
    for member in ["ines-ortega", "tomas-novak", "sofia-rossi"] {
        let control = seed::control(
            &pool,
            &workspace,
            member,
            &format!("Control owned by {member}"),
            behind(today, 5),
        )
        .await;
        seed::evidence_request(
            &pool,
            &workspace,
            control,
            member,
            "Wrong role request",
            behind(today, 5),
        )
        .await;
    }
    seed::remediation(
        &pool,
        &workspace,
        "Remediation owned by a participant",
        9,
        "sofia-rossi",
    )
    .await;

    seed::engagement(&pool, &workspace, "ines-ortega", "FY2026 SOC 2 Type II").await;
    seed::engagement(&pool, &workspace, "other-auditor", "FY2026 ISO 27001").await;
    let withdrawn =
        seed::engagement(&pool, &workspace, "ines-ortega", "FY2025 SOC 2 Type II").await;
    sqlx::query("UPDATE audit_engagements SET revoked_at=statement_timestamp(),revoked_by_member_id='engagement-owner' WHERE workspace_id=$1 AND id=$2")
        .bind(&workspace).bind(&withdrawn).execute(&pool).await.unwrap();
    seed::exception(
        &pool,
        &workspace,
        "Change approval",
        1,
        "priya-shah",
        "10 days",
    )
    .await;
    seed::exception(
        &pool,
        &workspace,
        "Branch protection",
        2,
        "priya-shah",
        "10 days",
    )
    .await;
    seed::exception(
        &pool,
        &workspace,
        "Signed releases",
        3,
        "ines-ortega",
        "10 days",
    )
    .await;
    seed::exception(
        &pool,
        &workspace,
        "Backup encryption",
        4,
        "priya-shah",
        "-1 day",
    )
    .await;
    for check in ["Change approval", "Signed releases", "Backup encryption"] {
        seed::grant_check(&pool, &workspace, "ines-ortega", check).await;
    }

    seed::finding(&pool, &workspace, "tomas-novak", "Public bucket listing").await;
    let retested = seed::finding(&pool, &workspace, "tomas-novak", "Weak TLS ciphers").await;
    seed::report(
        &pool,
        &workspace,
        &retested,
        1,
        "tomas-novak",
        "finding_confirmed",
    )
    .await;
    seed::report(&pool, &workspace, &retested, 2, "tomas-novak", "resolved").await;
    seed::finding(
        &pool,
        &workspace,
        "other-tester",
        "Server-side request forgery",
    )
    .await;

    seed::acknowledgement(&pool, &workspace, "sofia-rossi", "Acceptable use policy").await;
    let read =
        seed::acknowledgement(&pool, &workspace, "sofia-rossi", "Data retention policy").await;
    seed::acknowledge(&pool, &workspace, read).await;
    seed::acknowledgement(&pool, &workspace, "other-participant", "Clean desk policy").await;

    let (status, body) = call(&app, MY_WORK, Some(&ines), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        flat(&body),
        [
            entry("upcoming", "exception_decision", "Change approval"),
            entry("noDate", "engagement", "FY2026 SOC 2 Type II"),
        ]
    );
    assert_eq!(
        body["groups"]["upcoming"]["items"][0]["dueOn"],
        json!(ahead(today, 10))
    );
    assert_eq!(
        body["groups"]["upcoming"]["items"][0]["primaryAction"],
        "decide_exception"
    );
    assert_eq!(
        body["groups"]["noDate"]["items"][0]["primaryAction"],
        "review_audit"
    );
    let (_, body) = call(&app, MY_WORK, Some(&tomas), None).await;
    assert_eq!(
        flat(&body),
        [entry("noDate", "finding", "Public bucket listing")]
    );
    assert_eq!(
        body["groups"]["noDate"]["items"][0]["primaryAction"],
        "record_report"
    );
    let (_, body) = call(&app, MY_WORK, Some(&sofia), None).await;
    assert_eq!(
        flat(&body),
        [entry(
            "noDate",
            "policy_acknowledgement",
            "Acceptable use policy"
        )]
    );
    assert_eq!(
        body["groups"]["noDate"]["items"][0]["primaryAction"],
        "acknowledge_policy"
    );
    let (_, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert!(
        flat(&body)
            .iter()
            .all(|(_, kind, _)| kind != "exception_decision" && kind != "engagement")
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn finished_and_withdrawn_work_leaves_the_queue_and_a_deactivated_member_has_none() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let marcus = sign_in(&pool, &app, &workspace, "marcus-lee", Role::Operator).await;
    let ines = sign_in(&pool, &app, &workspace, "ines-ortega", Role::Reviewer).await;
    let sofia = sign_in(&pool, &app, &workspace, "sofia-rossi", Role::Participant).await;
    let today = today(&pool).await;

    let control = seed::control(
        &pool,
        &workspace,
        "marcus-lee",
        "Quarterly access review",
        ahead(today, 30),
    )
    .await;
    let request = seed::evidence_request(
        &pool,
        &workspace,
        control,
        "priya-shah",
        "Upload the access review export",
        behind(today, 2),
    )
    .await;
    let engagement =
        seed::engagement(&pool, &workspace, "ines-ortega", "FY2026 SOC 2 Type II").await;
    let assignment =
        seed::acknowledgement(&pool, &workspace, "sofia-rossi", "Acceptable use policy").await;

    let titles = |body: &Value| {
        flat(body)
            .into_iter()
            .map(|(_, _, title)| title)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        titles(&call(&app, MY_WORK, Some(&priya), None).await.1),
        ["Quarterly access review"]
    );
    assert_eq!(
        titles(&call(&app, MY_WORK, Some(&ines), None).await.1),
        ["FY2026 SOC 2 Type II"]
    );
    assert_eq!(
        titles(&call(&app, MY_WORK, Some(&sofia), None).await.1),
        ["Acceptable use policy"]
    );

    seed::submit_evidence(&pool, &workspace, control, request, "priya-shah", today).await;
    sqlx::query("UPDATE audit_engagements SET revoked_at=statement_timestamp(),revoked_by_member_id='engagement-owner' WHERE workspace_id=$1 AND id=$2")
        .bind(&workspace).bind(&engagement).execute(&pool).await.unwrap();
    seed::acknowledge(&pool, &workspace, assignment).await;
    for cookie in [&priya, &ines, &sofia] {
        let (status, body) = call(&app, MY_WORK, Some(cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(flat(&body).is_empty(), "{body}");
    }

    access::revoke(&pool, &workspace, "marcus-lee")
        .await
        .unwrap();
    assert_eq!(
        call(&app, MY_WORK, Some(&marcus), None).await,
        (
            StatusCode::UNAUTHORIZED,
            json!({"error":"sign_in_required"})
        )
    );
    assert!(flat(&call(&app, MY_WORK, Some(&priya), None).await.1).is_empty());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_same_member_id_in_two_workspaces_sees_only_its_own_workspace() {
    let pool = pool().await;
    let app = app(&pool, None);
    let northwind = access::random_token().unwrap();
    let contoso = access::random_token().unwrap();
    let in_northwind = sign_in(&pool, &app, &northwind, "priya-shah", Role::Operator).await;
    let in_contoso = sign_in(&pool, &app, &contoso, "priya-shah", Role::Operator).await;
    let today = today(&pool).await;

    for (workspace, control, remediation) in [
        (
            &northwind,
            "Northwind access review",
            "Northwind branch protection",
        ),
        (
            &contoso,
            "Contoso access review",
            "Contoso branch protection",
        ),
    ] {
        let id = seed::control(&pool, workspace, "priya-shah", control, behind(today, 2)).await;
        seed::evidence_request(
            &pool,
            workspace,
            id,
            "priya-shah",
            "Upload the export",
            behind(today, 1),
        )
        .await;
        seed::remediation(&pool, workspace, remediation, 1, "priya-shah").await;
    }

    for (cookie, prefix) in [(&in_northwind, "Northwind"), (&in_contoso, "Contoso")] {
        let (status, body) = call(&app, MY_WORK, Some(cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let items = flat(&body);
        assert_eq!(items.len(), 3, "{body}");
        assert!(
            items.iter().all(|(_, _, title)| title.starts_with(prefix)),
            "{body}"
        );
    }
}
