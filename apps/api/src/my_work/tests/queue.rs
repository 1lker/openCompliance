use super::*;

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

    // The due-soon days the workspace saved replace the server's, and saved empty means none.
    let app = self::app(&pool, Some(5));
    for (saved, days, group) in [
        (None, json!(5), "upcoming"),
        (Some(Some(7_i16)), json!(7), "dueSoon"),
        (Some(None), Value::Null, "upcoming"),
    ] {
        if let Some(due_soon_days) = saved {
            sqlx::query(
                "INSERT INTO workspace_notification_settings
                     (workspace_id, digest_hour_utc, weekly_digest_day, due_soon_days, updated_by_member_id)
                 VALUES ($1, 8, 1, $2, 'priya-shah')
                 ON CONFLICT (workspace_id) DO UPDATE SET due_soon_days = EXCLUDED.due_soon_days",
            )
            .bind(&workspace)
            .bind(due_soon_days)
            .execute(&pool)
            .await
            .unwrap();
        }
        let (_, body) = call(&app, MY_WORK, Some(&priya), None).await;
        assert_eq!(body["dueSoonDays"], days);
        assert!(
            flat_without_setup(&body).contains(&entry(
                group,
                "control_review",
                "Backup restore test"
            )),
            "{body}"
        );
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
    // A confirmed finding nobody has fixed yet does not ask its tester for a retest, whatever a retest
    // before the fix said.
    let unfixed = seed::finding(&pool, &workspace, "tomas-novak", "Verbose error pages").await;
    seed::report(
        &pool,
        &workspace,
        &unfixed,
        1,
        "tomas-novak",
        "finding_confirmed",
    )
    .await;
    seed::report(
        &pool,
        &workspace,
        &unfixed,
        2,
        "tomas-novak",
        "inconclusive",
    )
    .await;
    // A verified fix asks for one, also when it was verified before the report that confirms the finding.
    let fixed = seed::finding(&pool, &workspace, "tomas-novak", "Open redirect").await;
    seed::report(
        &pool,
        &workspace,
        &fixed,
        1,
        "tomas-novak",
        "finding_confirmed",
    )
    .await;
    seed::verified_fix(&pool, &workspace, &fixed).await;
    let fixed_early = seed::finding(&pool, &workspace, "tomas-novak", "Weak session ID").await;
    seed::verified_fix(&pool, &workspace, &fixed_early).await;
    seed::report(
        &pool,
        &workspace,
        &fixed_early,
        1,
        "tomas-novak",
        "finding_confirmed",
    )
    .await;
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
    let since_at = waiting["waitingSinceAt"].as_str().unwrap();
    assert!(since_at.starts_with(&behind(today, 30).to_string()));
    assert_eq!(waiting["primaryAction"], "decide_exception");
    let (_, body) = call(&app, MY_WORK, Some(&tomas), None).await;
    let mut asked: Vec<_> = body["groups"]["noDate"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["title"].as_str().unwrap(),
                item["primaryAction"].as_str().unwrap(),
            )
        })
        .collect();
    asked.sort_unstable();
    assert_eq!(
        asked,
        [
            ("Open redirect", "record_retest"),
            ("Public bucket listing", "record_report"),
            ("Weak session ID", "record_retest"),
        ]
    );
    assert_eq!(flat(&body).len(), asked.len());
    // Each finding's own page says the same as the queue.
    for (finding, waits) in [
        (&retested, false),
        (&unfixed, false),
        (&fixed, true),
        (&fixed_early, true),
    ] {
        let path = format!("/api/external-findings/{finding}");
        let (status, body) = call(&app, &path, Some(&tomas), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["waitsForRetest"], waits, "{body}");
    }
    // Everyone's work names each finding once.
    let everyone = format!("{MY_WORK}?scope=everyone");
    let (_, body) = call(&app, &everyone, Some(&priya), None).await;
    let unfixed_items = flat(&body)
        .into_iter()
        .filter(|(_, _, title)| title == "Verbose error pages");
    assert_eq!(unfixed_items.count(), 1);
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

    // Failed checks that waited longer fill the first page. The queue still counts the decisions
    // and brings them along.
    for run in 0..31 {
        let id = format!("Failed run {run}");
        seed::connector_run(&pool, &workspace, &id, &id, "2026-01-01T00:00:00Z").await;
    }
    let (_, body) = call(&app, MY_WORK, Some(&marcus), None).await;
    let waiting = &body["groups"]["waiting"];
    let page = waiting["items"].as_array().unwrap();
    assert!(page.iter().all(|item| item["kind"] == "failed_check"));
    let kinds = body["waitingKinds"].as_array().unwrap();
    assert!(kinds.contains(&json!({"kind": "exception_decision", "records": 2})));
    let counted: i64 = kinds
        .iter()
        .map(|kind| kind["records"].as_i64().unwrap())
        .sum();
    assert_eq!(json!(counted), waiting["records"]);
    let more = body["waitingMore"].as_array().unwrap();
    assert!(more.iter().all(|item| !page.contains(item)));
    let decisions: Vec<_> = more
        .iter()
        .filter(|item| item["kind"] == "exception_decision")
        .map(|item| item["title"].as_str().unwrap())
        .collect();
    assert_eq!(decisions, ["Change approval", "Branch protection"]);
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

fn group_path(group: &str, cursor: Option<&str>) -> String {
    match cursor {
        Some(cursor) => format!("{MY_WORK}/{group}?cursor={}", cursor.replace('|', "%7C")),
        None => format!("{MY_WORK}/{group}"),
    }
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
