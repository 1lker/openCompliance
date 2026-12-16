use super::*;

const NEEDS_ATTENTION: &str = "/api/workspace/readiness/needs-attention";
const OVERDUE_EVIDENCE: &str = "/api/workspace/readiness/evidence-requests";

/// How many records the row of `kind` in a group stands for.
fn count(group: &Value, kind: &str) -> i64 {
    group["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["kind"] == kind)
        .unwrap()["count"]
        .as_i64()
        .unwrap()
}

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
        flat_without_setup(&body),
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
    let remediation_item = body["groups"]["noDate"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["kind"] == "remediation_task")
        .unwrap();
    assert_eq!(remediation_item["primaryAction"], "open_check");
    assert_eq!(overdue[0]["dueOn"], json!(behind(today, 3)));
    assert_eq!(overdue[0]["parentId"], json!(access_review.to_string()));
    assert_eq!(
        body["groups"]["upcoming"]["items"][0]["dueOn"],
        json!(ahead(today, 7))
    );
    assert_eq!(remediation_item["dueOn"], Value::Null);
    assert_eq!(body["groups"]["dueSoon"]["total"], 0);
    assert_eq!(body["dueSoonDays"], Value::Null);
    assert_eq!(body["access"]["memberId"], "priya-shah");
    assert!(body["asOf"].as_str().is_some());

    let (_, body) = call(&app, MY_WORK, Some(&marcus), None).await;
    assert_eq!(
        flat_without_setup(&body),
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
    // The review due today has a group of its own; the review in a week is due soon. The register
    // filters by the same groups, so each filter lists exactly the reviews of its group.
    assert_eq!(
        ids(&groups["dueToday"], "control_review"),
        [due_today.to_string()]
    );
    assert_eq!(count(&groups["dueToday"], "control_review"), 1);
    assert_eq!(
        ids(&groups["dueSoon"], "control_review"),
        [in_a_week.to_string()]
    );
    assert_eq!(count(&groups["dueSoon"], "control_review"), 1);
    for (state, expected) in [("due_today", due_today), ("due_soon", in_a_week)] {
        let path = format!("/api/controls?owner=priya-shah&review={state}");
        let (_, register) = call(&app, &path, Some(&priya), None).await;
        assert_eq!(control_ids(&register), sorted(&[expected]), "{state}");
    }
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
    assert_eq!(overdue["total"], 2);
    assert_eq!(overdue["items"][0]["title"], "Older review 29");
    assert_eq!(count(overdue, "control_review"), 31);
    let (_, attention) = call(&app, NEEDS_ATTENTION, Some(&priya), None).await;
    assert_eq!(attention["groups"]["overdueReviews"]["total"], 31);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn work_due_today_is_its_own_group_whether_or_not_a_due_soon_window_is_set() {
    let pool = pool().await;
    let today = today(&pool).await;
    for window in [None, Some(7)] {
        let workspace = access::random_token().unwrap();
        let app = app(&pool, window);
        let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
        let due_today =
            seed::control(&pool, &workspace, "priya-shah", "Review due today", today).await;
        let tomorrow = seed::control(
            &pool,
            &workspace,
            "priya-shah",
            "Review due tomorrow",
            ahead(today, 1),
        )
        .await;

        let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let groups = &body["groups"];
        assert_eq!(
            ids(&groups["dueToday"], "control_review"),
            [due_today.to_string()],
            "{window:?}"
        );
        assert_eq!(groups["dueToday"]["total"], 1, "{window:?}");
        assert_eq!(
            groups["dueToday"]["items"][0]["dueOn"],
            json!(today),
            "{window:?}"
        );
        let tomorrows = if window.is_some() {
            "dueSoon"
        } else {
            "upcoming"
        };
        assert_eq!(
            ids(&groups[tomorrows], "control_review"),
            [tomorrow.to_string()],
            "{window:?}"
        );
        assert!(
            ids(&groups["overdue"], "control_review").is_empty(),
            "{window:?}"
        );

        // The next page of the group is read by its own name.
        let (status, page) = call(&app, &format!("{MY_WORK}/due_today"), Some(&priya), None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(page["group"], groups["dueToday"], "{window:?}");
    }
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
    let marcus = sign_in(&pool, &app, &workspace, "marcus-lee", Role::Operator).await;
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

    // Work that belongs to the wrong role is never offered to these members; a participant does answer evidence requests.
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
        "30 days",
        "10 days",
    )
    .await;
    seed::exception(
        &pool,
        &workspace,
        "Branch protection",
        2,
        "priya-shah",
        "20 days",
        "10 days",
    )
    .await;
    seed::exception(
        &pool,
        &workspace,
        "Signed releases",
        3,
        "marcus-lee",
        "30 days",
        "10 days",
    )
    .await;
    seed::exception(
        &pool,
        &workspace,
        "Backup encryption",
        4,
        "priya-shah",
        "30 days",
        "-1 day",
    )
    .await;
    // A reviewer's grant on a check does not ask them to decide its exception.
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
        [entry("noDate", "engagement", "FY2026 SOC 2 Type II")]
    );
    assert_eq!(
        body["groups"]["noDate"]["items"][0]["primaryAction"],
        "review_audit"
    );
    // An internal approver is asked to decide the pending exceptions they neither proposed nor
    // own, and no others: not the lapsed one, nor their own.
    let decisions = |body: &Value| {
        flat(body)
            .into_iter()
            .filter(|(_, kind, _)| kind == "exception_decision")
            .collect::<Vec<_>>()
    };
    let (status, body) = call(&app, MY_WORK, Some(&marcus), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        decisions(&body),
        [
            entry("waiting", "exception_decision", "Change approval"),
            entry("waiting", "exception_decision", "Branch protection"),
        ]
    );
    let waiting = body["groups"]["waiting"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["kind"] == "exception_decision")
        .unwrap();
    assert_eq!(waiting["dueOn"], Value::Null);
    assert_eq!(waiting["waitingSince"], json!(behind(today, 30)));
    assert_eq!(waiting["primaryAction"], "decide_exception");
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
        [
            entry(
                "overdue",
                "evidence_request",
                "Control owned by sofia-rossi"
            ),
            entry("noDate", "policy_acknowledgement", "Acceptable use policy")
        ]
    );
    assert_eq!(
        body["groups"]["overdue"]["items"][0]["primaryAction"],
        "upload_evidence"
    );
    assert_eq!(
        body["groups"]["noDate"]["items"][0]["primaryAction"],
        "acknowledge_policy"
    );
    let (_, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(
        decisions(&body),
        [entry("waiting", "exception_decision", "Signed releases")]
    );
    assert!(flat(&body).iter().all(|(_, kind, _)| kind != "engagement"));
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
        flat_without_setup(body)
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
    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(flat_without_setup(&body).is_empty(), "{body}");
    let (status, body) = call(&app, MY_WORK, Some(&sofia), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(flat(&body).is_empty(), "{body}");
    // The reviewer's only engagement is revoked, so their audit access has ended.
    assert_eq!(
        call(&app, MY_WORK, Some(&ines), None).await,
        (StatusCode::UNAUTHORIZED, json!({"error":"access_ended"}))
    );

    seed::acknowledgement(&pool, &workspace, "sofia-rossi", "Data retention policy").await;
    assert_eq!(
        titles(&call(&app, MY_WORK, Some(&sofia), None).await.1),
        ["Data retention policy"]
    );
    sqlx::query("UPDATE program_policies SET retired_at=statement_timestamp(),retired_by_member_id='policy-owner',retirement_request_id='retire' WHERE workspace_id=$1 AND request_id='Data retention policy'")
        .bind(&workspace).execute(&pool).await.unwrap();
    assert!(flat(&call(&app, MY_WORK, Some(&sofia), None).await.1).is_empty());

    crate::members::codes::revoke(&pool, &workspace, "marcus-lee")
        .await
        .unwrap();
    assert_eq!(
        call(&app, MY_WORK, Some(&marcus), None).await,
        (
            StatusCode::UNAUTHORIZED,
            json!({"error":"sign_in_required"})
        )
    );
    // The control Marcus owned now has no operator as its owner.
    assert_eq!(
        flat_without_setup(&call(&app, MY_WORK, Some(&priya), None).await.1),
        [entry("noDate", "control_owner", "Quarterly access review")]
    );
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
        let items = flat_without_setup(&body);
        assert_eq!(items.len(), 3, "{body}");
        assert!(
            items.iter().all(|(_, _, title)| title.starts_with(prefix)),
            "{body}"
        );
        let (status, page) = call(&app, &format!("{MY_WORK}/overdue"), Some(cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(page["group"]["total"], 2, "{page}");
        assert!(
            page["group"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .all(|item| item["title"].as_str().unwrap().starts_with(prefix)),
            "{page}"
        );
    }
}

fn page_items(body: &Value) -> Vec<(String, String, String)> {
    body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["dueOn"].as_str().unwrap().to_owned(),
                item["kind"].as_str().unwrap().to_owned(),
                item["id"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn group_path(group: &str, cursor: Option<&str>) -> String {
    match cursor {
        Some(cursor) => format!("{MY_WORK}/{group}?cursor={}", cursor.replace('|', "%7C")),
        None => format!("{MY_WORK}/{group}"),
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_group_pages_in_a_stable_order_and_continues_after_the_last_item_seen() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let marcus = sign_in(&pool, &app, &workspace, "marcus-lee", Role::Operator).await;
    let today = today(&pool).await;

    // Ten controls over ten dates, whose overdue reviews are one row, and forty evidence requests
    // on them with their control's date, so many rows share a date: ties must still have one order.
    let mut controls = Vec::new();
    for number in 0..10u64 {
        let control = seed::control(
            &pool,
            &workspace,
            "priya-shah",
            &format!("Review {number:02}"),
            behind(today, 1 + number),
        )
        .await;
        controls.push(control);
    }
    let mut requests = Vec::new();
    for number in 0..40u64 {
        let on = usize::try_from(number % 10).unwrap();
        let request = seed::evidence_request(
            &pool,
            &workspace,
            controls[on],
            "priya-shah",
            &format!("Upload {number:02}"),
            behind(today, 1 + number % 10),
        )
        .await;
        requests.push(request);
    }
    seed::control(
        &pool,
        &workspace,
        "marcus-lee",
        "Marcus review",
        behind(today, 3),
    )
    .await;

    let (status, first) = call(&app, &group_path("overdue", None), Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["access"]["memberId"], "priya-shah");
    let total = first["group"]["total"].as_i64().unwrap();
    assert_eq!(total, 41);
    let (_, queue) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(queue["groups"]["overdue"], first["group"]);
    assert_eq!(first["group"]["items"].as_array().unwrap().len(), PAGE_SIZE);

    let mut seen = page_items(&first["group"]);
    let mut cursor = first["group"]["nextCursor"].as_str().map(str::to_owned);
    assert!(cursor.is_some());
    let first_cursor = cursor.clone();
    let mut pages = 1;
    while let Some(current) = cursor {
        if pages == 1 {
            // Work that leaves the queue after the first page does not shift the next one.
            seed::submit_evidence(
                &pool,
                &workspace,
                controls[9],
                requests[9],
                "priya-shah",
                today,
            )
            .await;
        }
        let (status, page) = call(
            &app,
            &group_path("overdue", Some(&current)),
            Some(&priya),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(page["group"]["total"], total - 1);
        seen.extend(page_items(&page["group"]));
        cursor = page["group"]["nextCursor"].as_str().map(str::to_owned);
        pages += 1;
        assert!(pages <= 3);
    }
    assert_eq!(pages, 2);
    assert_eq!(seen.len(), 41);
    let mut distinct = seen.clone();
    distinct.sort();
    distinct.dedup();
    assert_eq!(distinct.len(), seen.len(), "an item was listed twice");
    let mut expected = seen.clone();
    expected.sort();
    assert_eq!(seen, expected, "pages are not in (date, kind, id) order");

    // A position carries no member: another member's page holds only their own work.
    let (status, theirs) = call(
        &app,
        &group_path("overdue", first_cursor.as_deref()),
        Some(&marcus),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{theirs}");
    assert_eq!(theirs["access"]["memberId"], "marcus-lee");
    assert_eq!(theirs["group"]["total"], 1);
    assert!(
        theirs["group"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["title"] == "Marcus review")
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn paging_refuses_bad_cursors_unknown_groups_and_parameters_that_name_another_member() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let other = access::random_token().unwrap();
    let _foreign = sign_in(&pool, &app, &other, "priya-shah", Role::Operator).await;
    let today = today(&pool).await;
    seed::control(
        &pool,
        &workspace,
        "priya-shah",
        "Vendor review",
        behind(today, 1),
    )
    .await;

    assert_eq!(
        call(&app, &group_path("overdue", None), None, None).await,
        (
            StatusCode::UNAUTHORIZED,
            json!({"error":"sign_in_required"})
        )
    );
    let invalid = (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}));
    for cursor in [
        "garbage",
        "2026-13-45|control_review|1",
        "2026-1-1|control_review|1",
        "2026-01-01|nope|1",
        "2026-01-01|control_review|",
        "2026-01-01|control_review",
        "|control_review|1",
    ] {
        assert_eq!(
            call(
                &app,
                &group_path("overdue", Some(cursor)),
                Some(&priya),
                None
            )
            .await,
            invalid,
            "{cursor}"
        );
    }
    for path in [
        format!("{MY_WORK}/everything"),
        format!("{MY_WORK}/overdue?memberId=marcus-lee"),
        format!("{MY_WORK}/overdue?workspaceId={other}"),
        format!("{MY_WORK}/overdue?group=upcoming"),
    ] {
        assert_eq!(
            call(&app, &path, Some(&priya), None).await,
            invalid,
            "{path}"
        );
    }
    let (status, body) = call(
        &app,
        &group_path("overdue", Some("2026-01-01|control_review|1")),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["group"]["total"], 1);
    let (status, no_date) = call(
        &app,
        &group_path("no_date", Some("-|finding|a")),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{no_date}");
    assert!(
        no_date["group"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["kind"] == "setup_step"),
        "{no_date}"
    );
    let (status, no_date_end) = call(
        &app,
        &group_path("no_date", Some("-|setup_step|z")),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{no_date_end}");
    assert_eq!(no_date_end["group"]["items"], json!([]));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn pending_decisions_wait_since_their_proposal_oldest_first_and_are_never_overdue() {
    let pool = pool().await;
    let app = app(&pool, Some(7));
    let workspace = access::random_token().unwrap();
    let marcus = sign_in(&pool, &app, &workspace, "marcus-lee", Role::Operator).await;
    let today = today(&pool).await;

    // Both proposals expire soon, one of them within the due soon window; neither is dated by it.
    for (title, run, proposed_ago, expires_in) in [
        ("Change approval", 1, "3 days", "2 days"),
        ("Signed releases", 2, "20 days", "40 days"),
        ("Branch protection", 3, "9 days", "3 hours"),
    ] {
        seed::exception(
            &pool,
            &workspace,
            title,
            run,
            "priya-shah",
            proposed_ago,
            expires_in,
        )
        .await;
    }

    let (status, body) = call(&app, MY_WORK, Some(&marcus), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        flat_without_setup(&body),
        [
            entry("waiting", "exception_decision", "Signed releases"),
            entry("waiting", "exception_decision", "Branch protection"),
            entry("waiting", "exception_decision", "Change approval"),
        ]
    );
    let waiting = &body["groups"]["waiting"];
    assert_eq!(waiting["total"], 3);
    assert_eq!(
        waiting["items"][0]["waitingSince"],
        json!(behind(today, 20))
    );
    for state in ["overdue", "dueToday", "dueSoon", "upcoming"] {
        assert_eq!(body["groups"][state]["total"], 0, "{state}");
    }
    assert!(
        waiting["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["dueOn"].is_null())
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_operators_expired_exceptions_are_overdue_work_and_match_overview() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let _marcus = sign_in(&pool, &app, &workspace, "marcus-lee", Role::Operator).await;
    let today = today(&pool).await;

    let expired = seed::exception(
        &pool,
        &workspace,
        "Change approval",
        1,
        "priya-shah",
        "9 days",
        "-3 days",
    )
    .await;
    let colleagues = seed::exception(
        &pool,
        &workspace,
        "Branch protection",
        2,
        "marcus-lee",
        "9 days",
        "-3 days",
    )
    .await;
    let still_valid = seed::exception(
        &pool,
        &workspace,
        "Signed releases",
        3,
        "priya-shah",
        "9 days",
        "5 days",
    )
    .await;
    let undecided = seed::exception(
        &pool,
        &workspace,
        "Backup encryption",
        4,
        "priya-shah",
        "9 days",
        "-3 days",
    )
    .await;
    let passed = seed::exception(
        &pool,
        &workspace,
        "Vendor onboarding",
        5,
        "priya-shah",
        "9 days",
        "-3 days",
    )
    .await;
    for id in [expired, colleagues, still_valid, passed] {
        seed::approve(&pool, &workspace, id).await;
    }
    sqlx::query(
        "UPDATE checks SET status='passed' WHERE workspace_id=$1 AND id='Vendor onboarding'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let _ = undecided;

    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // The undecided proposal is past its expiry and can no longer be decided, so its failing
    // check is the operators' work again.
    assert_eq!(
        flat_without_setup(&body),
        [
            entry("overdue", "expired_exception", "Change approval"),
            entry("waiting", "failed_check", "Backup encryption"),
        ]
    );
    let item = &body["groups"]["overdue"]["items"][0];
    assert_eq!(item["id"], json!(expired.to_string()));
    assert_eq!(item["dueOn"], json!(behind(today, 3)));
    assert_eq!(item["primaryAction"], "open_check");
    assert_eq!(item["checkId"], "Change approval");
    assert!(item["evidenceRevisionDigest"].is_string());

    let (_, attention) = call(&app, NEEDS_ATTENTION, Some(&priya), None).await;
    let mine: Vec<String> = attention["groups"]["expiredExceptions"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["ownerMemberId"] == "priya-shah")
        .map(|row| row["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(ids(&body["groups"]["overdue"], "expired_exception"), mine);
    assert_eq!(attention["groups"]["expiredExceptions"]["total"], 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_empty_queue_names_only_the_kinds_of_work_its_member_can_be_asked_for() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cara = sign_in(&pool, &app, &workspace, "cara-diaz", Role::Operator).await;
    let ines = sign_in(&pool, &app, &workspace, "ines-ortega", Role::Reviewer).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = ARRAY['contributor']::member_preset[]
         WHERE workspace_id = $1 AND member_id = 'cara-diaz'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let (status, body) = call(&app, MY_WORK, Some(&cara), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["asked"],
        json!([
            "evidence_request",
            "remediation_task",
            "policy_acknowledgement",
            "risk_owner_acceptance",
            "corrective_action",
            "training",
            "mention",
            "ad_hoc_task"
        ])
    );
    let (status, body) = call(&app, MY_WORK, Some(&ines), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // The auditor is asked about their policy acknowledgements and engagements only, never to decide an exception.
    assert_eq!(
        body["asked"],
        json!(["policy_acknowledgement", "engagement", "training"])
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_exception_decision_asks_only_approvers_who_neither_proposed_nor_own_it() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let marcus = sign_in(&pool, &app, &workspace, "marcus-lee", Role::Operator).await;
    let lena = sign_in(&pool, &app, &workspace, "lena-park", Role::Operator).await;
    let cara = sign_in(&pool, &app, &workspace, "cara-diaz", Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = ARRAY['control_owner','contributor']::member_preset[]
         WHERE workspace_id = $1 AND member_id = 'cara-diaz'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    // Priya proposed it and Marcus owns it.
    let id = seed::exception(
        &pool,
        &workspace,
        "Change approval",
        1,
        "priya-shah",
        "2 days",
        "10 days",
    )
    .await;
    sqlx::query(
        "UPDATE check_exception_proposals SET owner_member_id = 'marcus-lee'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    // Neither the proposer nor the owner is asked, nor a member whose presets do not approve.
    for (member, cookie, asked) in [
        ("priya-shah", &priya, false),
        ("marcus-lee", &marcus, false),
        ("cara-diaz", &cara, false),
        ("lena-park", &lena, true),
    ] {
        let (status, body) = call(&app, MY_WORK, Some(cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let decisions: Vec<_> = flat(&body)
            .into_iter()
            .filter(|(_, kind, _)| kind == "exception_decision")
            .collect();
        let expected = if asked {
            vec![entry("waiting", "exception_decision", "Change approval")]
        } else {
            Vec::new()
        };
        assert_eq!(decisions, expected, "{member}");
    }
}
