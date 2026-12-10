use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn leaver_deactivation_and_directory_leave_close_pending_as_not_required_preserving_acks() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let yesterday = today - Days::new(1);
    let (policy_id, _) = f
        .publish_v1(
            "a6",
            "Data Handling Policy",
            "Customer data must remain encrypted in transit and at rest.",
        )
        .await;

    let p_ack_cookie = f.participant("p-ack").await;
    f.set_profile("p-ack", "Acknowledged Leaver", None).await;

    // p-insert-leaver deliberately has NO pre-existing workspace_member_profiles row so
    // POST /api/members/p-insert-leaver/deactivate exercises the INSERT branch of the trigger.
    let _ = f.participant("p-insert-leaver").await;
    let insert_profile_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workspace_member_profiles
         WHERE workspace_id = $1 AND member_id = 'p-insert-leaver'",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(insert_profile_count, 0);

    // p-update-leaver HAS a pre-existing workspace_member_profiles row (UPDATE trigger branch).
    let _ = f.participant("p-update-leaver").await;
    f.set_profile("p-update-leaver", "Updated Profile Leaver", None)
        .await;

    let p_excl_cookie = f.participant("p-excl").await;
    f.set_profile("p-excl", "Sabbatical Member", None).await;

    let d_leaver = f
        .create_directory_person("dir-leaver", "Contractor Leaver", None)
        .await;
    let d_leaver_id = d_leaver["id"].as_str().unwrap().to_owned();

    // Exclude p-excl before the round starts.
    let (status, excl) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "excl-sabbatical",
            "targetMemberId": "p-excl",
            "reason": "On sabbatical",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{excl}");
    let exclusion_id = excl["exclusion"]["id"].as_str().unwrap().to_owned();

    let (status, created) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "round-leavers",
            "trigger": "initial",
            "memberIds": ["p-ack", "p-insert-leaver", "p-update-leaver", "p-excl"],
            "personIds": [d_leaver_id],
            "dueDays": 7,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let round_id = created["round"]["id"].as_str().unwrap().to_owned();
    let round_id_i64 = round_id.parse::<i64>().unwrap();

    // p-ack acknowledges before leaving.
    let p_ack_row = find_recipient(&created, |r| r["memberId"] == "p-ack");
    let p_ack_assignment_id = p_ack_row["assignmentId"].as_str().unwrap().to_owned();
    let acked = f
        .acknowledge_as(&p_ack_cookie, "p-ack", &p_ack_assignment_id, "ack-p-ack")
        .await;
    let recorded_ack_at = acked["acknowledgedAt"].as_str().unwrap().to_owned();

    // Make the three pending leavers overdue before they leave.
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET due_on = $3
         WHERE workspace_id = $1 AND round_id = $2 AND acknowledged_at IS NULL AND closed_state IS NULL",
    )
    .bind(&f.workspace)
    .bind(round_id_i64)
    .bind(yesterday)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, before_leave) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{before_leave}");
    assert_eq!(before_leave["counts"]["overdue"], 3);
    assert_eq!(before_leave["counts"]["acknowledged"], 1);
    assert_eq!(before_leave["counts"]["excluded"], 1);

    // 1. Deactivate p-ack (already acknowledged), p-insert-leaver (INSERT branch), p-update-leaver (UPDATE branch).
    for member_id in ["p-ack", "p-insert-leaver", "p-update-leaver"] {
        let (status, deactivated) = call(
            &f.app,
            &format!("/api/members/{member_id}/deactivate"),
            Some(&f.operator),
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "operator",
                "requestId": format!("deact-{member_id}"),
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{member_id}: {deactivated}");
    }

    // 2. Mark non-member directory person left via /leave.
    let (status, left) = call(
        &f.app,
        &format!("{AUDIENCE}/people/{d_leaver_id}/leave"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "leave-contractor",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{left}");
    assert_eq!(left["closedRecipientsCount"], 1);
    assert_eq!(left["person"]["active"], false);

    let (status, after_leave) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after_leave}");
    assert_eq!(
        after_leave["counts"],
        json!({
            "total": 5,
            "requiredTotal": 1,
            "acknowledged": 1,
            "pending": 0,
            "overdue": 0,
            "excluded": 1,
            "notRequired": 3,
        })
    );

    // Acknowledged leaver stays acknowledged with untouched timestamp and SQL row.
    let p_ack_after = find_recipient(&after_leave, |r| r["memberId"] == "p-ack");
    assert_eq!(p_ack_after["state"], "acknowledged");
    assert_eq!(p_ack_after["acknowledgedAt"], recorded_ack_at);
    let sql_ack_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM policy_acknowledgements
         WHERE workspace_id = $1 AND assignment_id = $2",
    )
    .bind(&f.workspace)
    .bind(p_ack_assignment_id.parse::<i64>().unwrap())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(sql_ack_count, 1);

    // Every pending leaver closed as not_required with reason and dropped from overdue counts.
    for row in [
        find_recipient(&after_leave, |r| r["memberId"] == "p-insert-leaver"),
        find_recipient(&after_leave, |r| r["memberId"] == "p-update-leaver"),
        find_recipient(&after_leave, |r| r["displayName"] == "Contractor Leaver"),
    ] {
        assert_eq!(row["state"], "not_required", "{row}");
        assert_eq!(row["closedReason"], "Person left the workspace", "{row}");
        assert!(row["closedAt"].is_string());
    }

    // Overview overdue policy acknowledgements count drops to 0.
    let (status, attention) = call(&f.app, NEEDS_ATTENTION, Some(&f.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{attention}");
    assert_eq!(
        attention["groups"]["overduePolicyAcknowledgements"]["total"],
        0
    );

    // 3. Ending p-excl's exclusion reopens their open-round recipient and restores participant grant.
    let (status, empty_mine) = call(&f.app, MINE, Some(&p_excl_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{empty_mine}");
    assert_eq!(empty_mine["assignments"], json!([]));

    let (status, ended) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions/{exclusion_id}/end"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "end-sabbatical",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ended}");
    assert_eq!(ended["affectedRecipientsCount"], 1);
    assert_eq!(ended["exclusion"]["active"], false);

    let (status, after_lift) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after_lift}");
    let reopened = find_recipient(&after_lift, |r| r["memberId"] == "p-excl");
    assert_eq!(reopened["state"], "pending");
    assert!(reopened["assignmentId"].is_string());
    assert_eq!(after_lift["counts"]["excluded"], 0);
    assert_eq!(after_lift["counts"]["pending"], 1);
    assert_eq!(after_lift["counts"]["requiredTotal"], 2);

    let (status, restored_mine) = call(&f.app, MINE, Some(&p_excl_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{restored_mine}");
    assert_eq!(restored_mine["assignments"].as_array().unwrap().len(), 1);

    let history_kinds: Vec<&str> = after_lift["snapshotHistory"]
        .as_array()
        .unwrap()
        .iter()
        .map(|ev| ev["kind"].as_str().unwrap())
        .collect();
    assert!(
        history_kinds.contains(&"leaver_closed"),
        "{history_kinds:?}"
    );
    assert!(
        history_kinds.contains(&"exclusion_lifted"),
        "{history_kinds:?}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn sync_people_preserves_manual_and_hr_leavers_until_membership_reactivated() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let manual_left_on = today - Days::new(2);
    let hr_left_on = today - Days::new(1);

    let _ = f.participant("p-manual").await;
    let _ = f.participant("p-hr").await;
    let _ = f.participant("p-stay").await;
    f.set_profile(
        "p-manual",
        "Manual Leaver",
        Some("manual@northwind.example"),
    )
    .await;
    f.set_profile("p-hr", "HR Leaver", Some("hrleaver@northwind.example"))
        .await;
    f.set_profile("p-stay", "Active Member", Some("stay@northwind.example"))
        .await;

    let (status, _) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "sync-init",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let group = f
        .create_group(
            "leaver-grp",
            "Company",
            vec![],
            vec![
                "p-manual".to_owned(),
                "p-hr".to_owned(),
                "p-stay".to_owned(),
            ],
        )
        .await;
    let group_id = group["id"].as_str().unwrap().to_owned();
    let p_manual_id = group["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["memberId"] == "p-manual")
        .unwrap()["personId"]
        .as_str()
        .unwrap()
        .to_owned();
    let p_hr_id = group["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["memberId"] == "p-hr")
        .unwrap()["personId"]
        .as_str()
        .unwrap()
        .to_owned();

    let (policy_id, _) = f
        .publish_v1("leaver-p1", "Code of Conduct", "Conduct rules.")
        .await;
    let (status, round) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "leaver-r1",
            "trigger": "initial",
            "groupIds": [group_id],
            "dueDays": 14,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round}");
    let round_id = round["round"]["id"].as_str().unwrap().to_owned();

    // 1. Operator marks p-manual left via /leave while p-manual still has a workspace_members row.
    let (status, left) = call(
        &f.app,
        &format!("{AUDIENCE}/people/{p_manual_id}/leave"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mark-manual-left",
            "leftOn": manual_left_on.format("%Y-%m-%d").to_string(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{left}");

    let manual_before: (bool, Option<NaiveDate>, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT active, left_on, left_at FROM policy_directory_people
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(p_manual_id.parse::<i64>().unwrap())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert!(!manual_before.0);
    assert_eq!(manual_before.1, Some(manual_left_on));
    assert!(manual_before.2.is_some());

    // Routine sync_people and memberIds lookup (ensure_member_person_in_tx) MUST NOT resurrect
    // p-manual or wipe left_on / left_at.
    let (status, sync_after_manual) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "sync-after-manual",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sync_after_manual}");

    let _ = f
        .create_group(
            "lookup-grp",
            "Lookup Check",
            vec![],
            vec!["p-manual".to_owned()],
        )
        .await;

    let manual_after: (bool, Option<NaiveDate>, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT active, left_on, left_at FROM policy_directory_people
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(p_manual_id.parse::<i64>().unwrap())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(manual_after, manual_before);

    // 2. Seed an HR roster marking p-hr (still in workspace_members) as HrStatus::Leaver.
    let hr_roster_json = json!({
        "asOf": Utc::now().to_rfc3339(),
        "complete": true,
        "people": [
            {
                "id": "rip-leaver-1",
                "status": "leaver",
                "sourceStatus": "TERMINATED",
                "startDate": (today - Days::new(100)).format("%Y-%m-%d").to_string(),
                "endDate": hr_left_on.format("%Y-%m-%d").to_string(),
                "workEmail": "hrleaver@northwind.example",
                "managerId": null,
                "department": "Engineering",
                "title": "Engineer",
            }
        ],
    });
    sqlx::query(
        "INSERT INTO hr_rosters (workspace_id, provider, as_of, complete, roster)
         VALUES ($1, 'rippling', statement_timestamp(), true, $2)",
    )
    .bind(&f.workspace)
    .bind(hr_roster_json)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, sync_hr_1) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "sync-hr-1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sync_hr_1}");
    assert_eq!(sync_hr_1["leaversClosedCount"], 1);

    let hr_after_first: (bool, Option<NaiveDate>, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT active, left_on, left_at FROM policy_directory_people
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(p_hr_id.parse::<i64>().unwrap())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert!(!hr_after_first.0);
    assert_eq!(hr_after_first.1, Some(hr_left_on));
    assert!(hr_after_first.2.is_some());

    // Repeated sync_people MUST NOT bounce p-hr (updatedCount == 0, leaversClosedCount == 0,
    // left_at unchanged, never re-enrolled into Round 1).
    let (status, sync_hr_2) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "sync-hr-2",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sync_hr_2}");
    assert_eq!(sync_hr_2["updatedCount"], 0, "{sync_hr_2}");
    assert_eq!(sync_hr_2["leaversClosedCount"], 0, "{sync_hr_2}");

    let hr_after_second: (bool, Option<NaiveDate>, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT active, left_on, left_at FROM policy_directory_people
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(p_hr_id.parse::<i64>().unwrap())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(hr_after_second, hr_after_first);

    let (status, rd_after) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rd_after}");
    assert_eq!(rd_after["counts"]["requiredTotal"], 1);
    assert_eq!(rd_after["counts"]["notRequired"], 2);

    // 3. Genuine workspace membership reactivation (save_profile sets created_at > left_at and
    // clears deactivated_at) DOES reactivate p-manual on sync.
    sqlx::query(
        "UPDATE workspace_member_profiles
         SET deactivated_at = NULL,
             created_at = statement_timestamp() + interval '1 second'
         WHERE workspace_id = $1 AND member_id = 'p-manual'",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, sync_reactivated) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "sync-reactivate",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sync_reactivated}");
    assert_eq!(sync_reactivated["updatedCount"], 1, "{sync_reactivated}");

    let manual_reactivated: (bool, Option<NaiveDate>, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT active, left_on, left_at FROM policy_directory_people
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(p_manual_id.parse::<i64>().unwrap())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(manual_reactivated, (true, None, None));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reactivating_deactivated_member_closes_departure_immediately_without_mutating_digests() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let eff_day = today - Days::new(30);
    let assigned_day = today - Days::new(25);
    let left_day = today - Days::new(15);
    let during_leave_day = today - Days::new(10);
    let erin_rejoin_day = today - Days::new(5);
    let mid_day = today - Days::new(2);

    let left_day_str = left_day.format("%Y-%m-%d").to_string();
    let during_leave_str = during_leave_day.format("%Y-%m-%d").to_string();
    let mid_day_str = mid_day.format("%Y-%m-%d").to_string();

    for member_id in ["dave", "erin", "alice", "p-manual", "p-hr"] {
        let _ = f.participant(member_id).await;
    }
    for (id, name, email) in [
        ("dave", "Dave Rejoiner", "dave@northwind.example"),
        ("erin", "Erin PastRejoin", "erin@northwind.example"),
        ("alice", "Alice Active", "alice@northwind.example"),
        ("p-manual", "Manual Leaver", "p-manual@northwind.example"),
        ("p-hr", "HR Leaver", "p-hr@northwind.example"),
    ] {
        f.set_profile(id, name, Some(email)).await;
    }

    // Seed all workspace members into policy_directory_people before marking leavers.
    let (status, init_sync) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r55-sync-init",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{init_sync}");

    let group = f
        .create_group(
            "r55-eng",
            "Engineering",
            vec![],
            vec!["alice".to_owned(), "dave".to_owned(), "erin".to_owned()],
        )
        .await;
    let eng_id = group["id"].as_str().unwrap().to_owned();

    let lookup_person_id = |member_id: &str| {
        let pool = f.pool.clone();
        let workspace = f.workspace.clone();
        let member_id = member_id.to_owned();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT id FROM policy_directory_people
                 WHERE workspace_id = $1 AND member_id = $2",
            )
            .bind(workspace)
            .bind(member_id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let dave_pid = lookup_person_id("dave").await;
    let erin_pid = lookup_person_id("erin").await;
    let p_manual_pid = lookup_person_id("p-manual").await;
    let p_hr_pid = lookup_person_id("p-hr").await;

    // Legacy policy L with round_id IS NULL assignments for dave and erin.
    let (legacy_policy_id, _) = f
        .publish_v1("r55-leg", "Legacy Roster Policy", "Legacy v1 text.")
        .await;
    let legacy_policy_i64: i64 = legacy_policy_id.parse().unwrap();
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 1",
    )
    .bind(&f.workspace)
    .bind(legacy_policy_i64)
    .bind(eff_day)
    .execute(&f.pool)
    .await
    .unwrap();
    for member_id in ["dave", "erin"] {
        let (status, assigned) = call(
            &f.app,
            &format!("{POLICIES}/{legacy_policy_id}/revisions/1/acknowledgements"),
            Some(&f.operator),
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "operator",
                "requestId": format!("r55-leg-{member_id}"),
                "recipientMemberId": member_id,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{assigned}");
        let aid: i64 = assigned["assignment"]["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        sqlx::query(
            "UPDATE policy_acknowledgement_assignments
             SET assigned_at = $3
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&f.workspace)
        .bind(aid)
        .bind(utc_noon(assigned_day))
        .execute(&f.pool)
        .await
        .unwrap();
    }

    // Mark p-manual left via /leave and p-hr left via HR leaver sync (neither has deactivated_at).
    let (status, manual_left) = call(
        &f.app,
        &format!("{AUDIENCE}/people/{p_manual_pid}/leave"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r55-leave-manual",
            "leftOn": left_day_str,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{manual_left}");

    let hr_roster_json = json!({
        "asOf": Utc::now().to_rfc3339(),
        "complete": true,
        "people": [
            {
                "id": "rip-p-hr",
                "status": "leaver",
                "sourceStatus": "TERMINATED",
                "startDate": (today - Days::new(100)).format("%Y-%m-%d").to_string(),
                "endDate": left_day_str,
                "workEmail": "p-hr@northwind.example",
                "managerId": null,
                "department": "Engineering",
                "title": "Engineer",
            }
        ],
    });
    sqlx::query(
        "INSERT INTO hr_rosters (workspace_id, provider, as_of, complete, roster)
         VALUES ($1, 'rippling', statement_timestamp(), true, $2)",
    )
    .bind(&f.workspace)
    .bind(hr_roster_json)
    .execute(&f.pool)
    .await
    .unwrap();
    let (status, sync_hr) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r55-sync-hr",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sync_hr}");
    assert_eq!(sync_hr["leaversClosedCount"], 1, "{sync_hr}");

    // Deactivate dave via real Identity endpoint, confirm immediate closure, then backdate to -15d.
    f.deactivate_member_via_api("dave", "r55-deact-dave").await;
    let dave_active_after_deact: bool = sqlx::query_scalar(
        "SELECT active FROM policy_directory_people WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(dave_pid)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert!(!dave_active_after_deact);
    let dave_open_deps: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM policy_directory_person_departures
         WHERE workspace_id = $1 AND person_id = $2 AND rejoined_at IS NULL",
    )
    .bind(&f.workspace)
    .bind(dave_pid)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(dave_open_deps, 1);

    sqlx::query(
        "UPDATE workspace_member_profiles
         SET deactivated_at = $2
         WHERE workspace_id = $1 AND member_id = 'dave'",
    )
    .bind(&f.workspace)
    .bind(utc_noon(left_day))
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_directory_people
         SET left_on = $3, left_at = $4
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(dave_pid)
    .bind(left_day)
    .bind(utc_noon(left_day))
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_directory_person_departures
         SET left_on = $3, left_at = $4
         WHERE workspace_id = $1 AND person_id = $2 AND rejoined_at IS NULL",
    )
    .bind(&f.workspace)
    .bind(dave_pid)
    .bind(left_day)
    .bind(utc_noon(left_day))
    .execute(&f.pool)
    .await
    .unwrap();

    // Deactivate erin at -15d via profile deactivation trigger.
    sqlx::query("DELETE FROM workspace_members WHERE workspace_id = $1 AND member_id = 'erin'")
        .bind(&f.workspace)
        .execute(&f.pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE workspace_member_profiles
         SET deactivated_at = $2, deactivated_by_member_id = 'operator'
         WHERE workspace_id = $1 AND member_id = 'erin'",
    )
    .bind(&f.workspace)
    .bind(utc_noon(left_day))
    .execute(&f.pool)
    .await
    .unwrap();

    // Capture historical legacy roster while both dave and erin are departed.
    let (status, roster_during_before) = call(
        &f.app,
        &format!("{POLICIES}/{legacy_policy_id}/revisions/1/roster?asOf={during_leave_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{roster_during_before}");
    assert_eq!(
        find_roster_row(&roster_during_before, "dave")["state"],
        "not_required"
    );
    assert_eq!(
        find_roster_row(&roster_during_before, "erin")["state"],
        "not_required"
    );
    let d_during_leave = roster_during_before["rosterDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Re-add dave via real Identity POST /api/members (keeping displayName/email identical).
    let _dave_cookie = f
        .readd_participant_via_api(
            "dave",
            "Dave Rejoiner",
            "dave@northwind.example",
            "r55-readd-dave",
        )
        .await;
    let rejoin_day = f.today_utc().await;
    let rejoin_day_str = rejoin_day.format("%Y-%m-%d").to_string();

    // 2. Re-add erin in workspace_members and simulate past reactivation at -5d.
    let _erin_cookie = f.participant("erin").await;
    sqlx::query(
        "UPDATE workspace_member_profiles
         SET deactivated_at = NULL,
             deactivated_by_member_id = NULL,
             created_at = $2
         WHERE workspace_id = $1 AND member_id = 'erin'",
    )
    .bind(&f.workspace)
    .bind(utc_noon(erin_rejoin_day))
    .execute(&f.pool)
    .await
    .unwrap();

    // 3. Immediately (BEFORE sync_people): DB directory rows are active and departures are closed.
    for (pid, label) in [(dave_pid, "dave"), (erin_pid, "erin")] {
        let person_state: (bool, Option<NaiveDate>, Option<DateTime<Utc>>) = sqlx::query_as(
            "SELECT active, left_on, left_at FROM policy_directory_people
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&f.workspace)
        .bind(pid)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!(
            person_state,
            (true, None, None),
            "{label} should be active immediately after reactivation"
        );
        let dep_state: (Option<NaiveDate>, Option<DateTime<Utc>>) = sqlx::query_as(
            "SELECT rejoined_on, rejoined_at FROM policy_directory_person_departures
             WHERE workspace_id = $1 AND person_id = $2
             ORDER BY id DESC LIMIT 1",
        )
        .bind(&f.workspace)
        .bind(pid)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert!(
            dep_state.0.is_some() && dep_state.1.is_some(),
            "{label} departure should close immediately: {dep_state:?}"
        );
    }

    // 4. Immediately (BEFORE sync_people): dated legacy rosters reflect rejoin with stable digests.
    let (status, roster_during_pre_sync) = call(
        &f.app,
        &format!("{POLICIES}/{legacy_policy_id}/revisions/1/roster?asOf={during_leave_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{roster_during_pre_sync}");
    assert_eq!(
        find_roster_row(&roster_during_pre_sync, "dave")["state"],
        "not_required"
    );
    assert_eq!(
        find_roster_row(&roster_during_pre_sync, "erin")["state"],
        "not_required"
    );
    assert_eq!(roster_during_pre_sync["rosterDigest"], d_during_leave);

    let (status, roster_mid_pre_sync) = call(
        &f.app,
        &format!("{POLICIES}/{legacy_policy_id}/revisions/1/roster?asOf={mid_day_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{roster_mid_pre_sync}");
    assert_eq!(
        find_roster_row(&roster_mid_pre_sync, "erin")["state"],
        "pending",
        "{roster_mid_pre_sync}"
    );
    assert_eq!(
        find_roster_row(&roster_mid_pre_sync, "dave")["state"],
        "not_required",
        "{roster_mid_pre_sync}"
    );
    let d_mid_rejoined = roster_mid_pre_sync["rosterDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, roster_today_pre_sync) = call(
        &f.app,
        &format!("{POLICIES}/{legacy_policy_id}/revisions/1/roster?asOf={rejoin_day_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{roster_today_pre_sync}");
    assert_eq!(
        find_roster_row(&roster_today_pre_sync, "dave")["state"],
        "pending",
        "{roster_today_pre_sync}"
    );
    assert_eq!(
        find_roster_row(&roster_today_pre_sync, "erin")["state"],
        "pending",
        "{roster_today_pre_sync}"
    );
    let d_today_rejoined = roster_today_pre_sync["rosterDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    // 5. Immediately (BEFORE sync_people): GET /people?active=true returns dave and erin.
    let (status, active_people) = call(
        &f.app,
        &format!("{AUDIENCE}/people?active=true"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{active_people}");
    let people_rows = active_people["people"].as_array().unwrap();
    let dave_row = people_rows
        .iter()
        .find(|p| p["memberId"] == "dave")
        .expect("reactivated dave must appear in active=true picker immediately");
    assert_eq!(dave_row["active"], true);
    let erin_row = people_rows
        .iter()
        .find(|p| p["memberId"] == "erin")
        .expect("reactivated erin must appear in active=true picker immediately");
    assert_eq!(erin_row["active"], true);
    assert!(!people_rows.iter().any(|p| p["memberId"] == "p-manual"));
    assert!(!people_rows.iter().any(|p| p["memberId"] == "p-hr"));

    // 6. Immediately (BEFORE sync_people): newly issued round for Engineering includes dave & erin.
    let (p2_id, _) = f
        .publish_v1("r55-p2", "Immediate Rejoiner Policy", "Policy P2 v1.")
        .await;
    let (status, p2_round) = call(
        &f.app,
        &format!("{POLICIES}/{p2_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r55-p2-r1",
            "trigger": "initial",
            "groupIds": [eng_id],
            "dueDays": 14,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{p2_round}");
    assert_eq!(p2_round["counts"]["requiredTotal"], 3, "{p2_round}");
    assert_eq!(
        find_recipient(&p2_round, |r| r["memberId"] == "alice")["state"],
        "pending"
    );
    assert_eq!(
        find_recipient(&p2_round, |r| r["memberId"] == "dave")["state"],
        "pending"
    );
    assert_eq!(
        find_recipient(&p2_round, |r| r["memberId"] == "erin")["state"],
        "pending"
    );

    // 7. Touch p-manual and p-hr profiles (where OLD.deactivated_at IS NULL), then run sync_people.
    sqlx::query(
        "UPDATE workspace_member_profiles
         SET display_name = display_name, deactivated_at = NULL
         WHERE workspace_id = $1 AND member_id IN ('p-manual', 'p-hr')",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, sync_after) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r55-sync-after",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sync_after}");

    // 8. Historical legacy digests across all three dates are bit-for-bit identical after sync.
    for (as_of, expected_digest) in [
        (&during_leave_str, &d_during_leave),
        (&mid_day_str, &d_mid_rejoined),
        (&rejoin_day_str, &d_today_rejoined),
    ] {
        let (status, roster_after) = call(
            &f.app,
            &format!("{POLICIES}/{legacy_policy_id}/revisions/1/roster?asOf={as_of}"),
            Some(&f.operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{roster_after}");
        assert_eq!(
            roster_after["rosterDigest"],
            expected_digest.as_str(),
            "asOf={as_of} digest mutated after sync_people"
        );
    }

    // 9. 353-4 preserved: manual & HR leavers stay inactive with open departures.
    for (pid, label) in [(p_manual_pid, "p-manual"), (p_hr_pid, "p-hr")] {
        let active: bool = sqlx::query_scalar(
            "SELECT active FROM policy_directory_people
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&f.workspace)
        .bind(pid)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert!(!active, "{label} must stay inactive");
        let open_deps: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM policy_directory_person_departures
             WHERE workspace_id = $1 AND person_id = $2 AND rejoined_at IS NULL",
        )
        .bind(&f.workspace)
        .bind(pid)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!(open_deps, 1, "{label} departure must stay open");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn sync_people_reopens_group_rejoiners_only_while_active_in_unarchived_source_group() {
    let f = Fixture::new().await;

    for member_id in ["alice", "bob", "cara", "dave", "erin"] {
        let _ = f.participant(member_id).await;
    }
    for (id, name, email) in [
        ("alice", "Alice Anchor", "alice@northwind.example"),
        ("bob", "Bob RemovedGroup", "bob@northwind.example"),
        ("cara", "Cara ArchivedGroup", "cara@northwind.example"),
        ("dave", "Dave Direct", "dave@northwind.example"),
        ("erin", "Erin AdHocGroup", "erin@northwind.example"),
    ] {
        f.set_profile(id, name, Some(email)).await;
    }

    let eng = f
        .create_group(
            "r56-eng",
            "Engineering",
            vec![],
            vec!["alice".to_owned(), "bob".to_owned()],
        )
        .await;
    let eng_id = eng["id"].as_str().unwrap().to_owned();
    let bob_person_id = eng["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["memberId"] == "bob")
        .unwrap()["personId"]
        .as_str()
        .unwrap()
        .to_owned();

    let sales = f.create_group("r56-sales", "Sales", vec![], vec![]).await;
    let sales_id = sales["id"].as_str().unwrap().to_owned();

    let legacy = f
        .create_group(
            "r56-legacy",
            "LegacyTeam",
            vec![],
            vec!["alice".to_owned(), "cara".to_owned()],
        )
        .await;
    let legacy_id = legacy["id"].as_str().unwrap().to_owned();
    let legacy_i64: i64 = legacy_id.parse().unwrap();

    let adhoc = f
        .create_group(
            "r56-adhoc",
            "AdHocTeam",
            vec![],
            vec!["alice".to_owned(), "erin".to_owned()],
        )
        .await;
    let adhoc_id = adhoc["id"].as_str().unwrap().to_owned();

    // Open rounds across the 4 policies:
    // - P_eng: group Engineering (bob) + direct (dave), saveAsPolicyDefaults = true
    // - P_sales: group Sales (empty) + direct (alice), saveAsPolicyDefaults = true
    // - P_legacy: group LegacyTeam (cara), saveAsPolicyDefaults = true
    // - P_adhoc: group AdHocTeam (erin), saveAsPolicyDefaults = false (no policy_audience_rules)
    let (p_eng_id, _) = f
        .publish_v1(
            "r56-p-eng",
            "Engineering Policy",
            "Engineering policy text.",
        )
        .await;
    let (status, p_eng_r1) = call(
        &f.app,
        &format!("{POLICIES}/{p_eng_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r56-p-eng-r1",
            "trigger": "initial",
            "groupIds": [eng_id],
            "memberIds": ["dave"],
            "dueDays": 14,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{p_eng_r1}");
    let p_eng_r1_id = p_eng_r1["round"]["id"].as_str().unwrap().to_owned();
    let p_eng_r1_i64: i64 = p_eng_r1_id.parse().unwrap();
    assert_eq!(
        find_recipient(&p_eng_r1, |r| r["memberId"] == "bob")["sourceKind"],
        "group"
    );
    assert_eq!(
        find_recipient(&p_eng_r1, |r| r["memberId"] == "dave")["sourceKind"],
        "direct"
    );

    let (p_sales_id, _) = f
        .publish_v1("r56-p-sales", "Sales Policy", "Sales policy text.")
        .await;
    let (status, p_sales_r1) = call(
        &f.app,
        &format!("{POLICIES}/{p_sales_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r56-p-sales-r1",
            "trigger": "initial",
            "groupIds": [sales_id],
            "memberIds": ["alice"],
            "dueDays": 14,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{p_sales_r1}");

    let (p_legacy_id, _) = f
        .publish_v1("r56-p-legacy", "Legacy Team Policy", "Legacy team text.")
        .await;
    let (status, p_legacy_r1) = call(
        &f.app,
        &format!("{POLICIES}/{p_legacy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r56-p-legacy-r1",
            "trigger": "initial",
            "groupIds": [legacy_id],
            "dueDays": 14,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{p_legacy_r1}");
    let p_legacy_r1_id = p_legacy_r1["round"]["id"].as_str().unwrap().to_owned();
    let p_legacy_r1_i64: i64 = p_legacy_r1_id.parse().unwrap();

    let (p_adhoc_id, _) = f
        .publish_v1("r56-p-adhoc", "Ad Hoc Group Policy", "Ad hoc group text.")
        .await;
    let p_adhoc_i64: i64 = p_adhoc_id.parse().unwrap();
    let (status, p_adhoc_r1) = call(
        &f.app,
        &format!("{POLICIES}/{p_adhoc_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r56-p-adhoc-r1",
            "trigger": "initial",
            "groupIds": [adhoc_id],
            "dueDays": 14,
            "saveAsPolicyDefaults": false,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{p_adhoc_r1}");
    let p_adhoc_r1_id = p_adhoc_r1["round"]["id"].as_str().unwrap().to_owned();
    let adhoc_rules_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM policy_audience_rules
         WHERE workspace_id = $1 AND policy_id = $2",
    )
    .bind(&f.workspace)
    .bind(p_adhoc_i64)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(adhoc_rules_count, 0);

    // 1. Deactivate bob, cara, dave, erin -> all 4 closed as leavers, grants revoked.
    for member_id in ["bob", "cara", "dave", "erin"] {
        f.deactivate_member_via_api(member_id, &format!("r56-deact-{member_id}"))
            .await;
    }

    // 2. Admin removes bob from Engineering.
    let (status, removed) = call_method(
        &f.app,
        Method::DELETE,
        &format!("{AUDIENCE}/groups/{eng_id}/members/{bob_person_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{removed}");

    // 3. Archive LegacyTeam.
    sqlx::query(
        "UPDATE policy_audience_groups
         SET archived_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(legacy_i64)
    .execute(&f.pool)
    .await
    .unwrap();

    // 4-5. Re-add bob, cara, dave, erin via Identity API (erin stays in unarchived AdHocTeam).
    let bob_cookie = f
        .readd_participant_via_api(
            "bob",
            "Bob RemovedGroup",
            "bob@northwind.example",
            "r56-readd-bob",
        )
        .await;
    let cara_cookie = f
        .readd_participant_via_api(
            "cara",
            "Cara ArchivedGroup",
            "cara@northwind.example",
            "r56-readd-cara",
        )
        .await;
    let _dave_cookie = f
        .readd_participant_via_api(
            "dave",
            "Dave Direct",
            "dave@northwind.example",
            "r56-readd-dave",
        )
        .await;
    let _erin_cookie = f
        .readd_participant_via_api(
            "erin",
            "Erin AdHocGroup",
            "erin@northwind.example",
            "r56-readd-erin",
        )
        .await;

    // 6. Add bob to Sales -> propagates into P_sales Round 1 only.
    let (status, added_sales) = call(
        &f.app,
        &format!("{AUDIENCE}/groups/{sales_id}/members"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r56-add-bob-sales",
            "memberIds": ["bob"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{added_sales}");
    assert_eq!(added_sales["propagatedRoundsCount"], 1, "{added_sales}");

    // 7. Run sync_people.
    let (status, synced) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r56-sync",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{synced}");

    // P_eng Round 1: removed group member bob stays not_required; direct dave is re-enrolled.
    let (status, p_eng_after) = call(
        &f.app,
        &format!("{POLICIES}/{p_eng_id}/distribution/rounds/{p_eng_r1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{p_eng_after}");
    assert_eq!(
        find_recipient(&p_eng_after, |r| r["memberId"] == "bob")["state"],
        "not_required",
        "{p_eng_after}"
    );
    assert_eq!(
        find_recipient(&p_eng_after, |r| r["memberId"] == "dave")["state"],
        "pending",
        "{p_eng_after}"
    );

    let (status, bob_mine) = call(&f.app, MINE, Some(&bob_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{bob_mine}");
    let bob_assignments = bob_mine["assignments"].as_array().unwrap();
    assert!(
        bob_assignments
            .iter()
            .any(|a| a["policyId"] == p_sales_id && a["roundNumber"] == 1),
        "{bob_mine}"
    );
    assert!(
        !bob_assignments.iter().any(|a| a["policyId"] == p_eng_id),
        "{bob_mine}"
    );
    let bob_eng_grants: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM policy_acknowledgement_grants
         WHERE workspace_id = $1 AND recipient_member_id = 'bob' AND round_id = $2",
    )
    .bind(&f.workspace)
    .bind(p_eng_r1_i64)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(bob_eng_grants, 0);

    // P_legacy Round 1: archived source group member cara stays not_required with zero grants.
    let (status, p_legacy_after) = call(
        &f.app,
        &format!("{POLICIES}/{p_legacy_id}/distribution/rounds/{p_legacy_r1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{p_legacy_after}");
    assert_eq!(
        find_recipient(&p_legacy_after, |r| r["memberId"] == "cara")["state"],
        "not_required",
        "{p_legacy_after}"
    );
    let (status, cara_mine) = call(&f.app, MINE, Some(&cara_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{cara_mine}");
    assert!(
        !cara_mine["assignments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["policyId"] == p_legacy_id),
        "{cara_mine}"
    );
    let cara_legacy_grants: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM policy_acknowledgement_grants
         WHERE workspace_id = $1 AND recipient_member_id = 'cara' AND round_id = $2",
    )
    .bind(&f.workspace)
    .bind(p_legacy_r1_i64)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(cara_legacy_grants, 0);

    // P_adhoc Round 1: active member erin of unarchived AdHocTeam IS re-enrolled.
    let (status, p_adhoc_after) = call(
        &f.app,
        &format!("{POLICIES}/{p_adhoc_id}/distribution/rounds/{p_adhoc_r1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{p_adhoc_after}");
    assert_eq!(
        find_recipient(&p_adhoc_after, |r| r["memberId"] == "erin")["state"],
        "pending",
        "{p_adhoc_after}"
    );

    // Re-adding bob to Engineering reopens P_eng Round 1 via propagate_group_joiner_in_tx.
    let (status, readded_eng) = call(
        &f.app,
        &format!("{AUDIENCE}/groups/{eng_id}/members"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r56-readd-bob-eng",
            "memberIds": ["bob"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{readded_eng}");
    assert_eq!(readded_eng["propagatedRoundsCount"], 1, "{readded_eng}");

    let (status, p_eng_reopened) = call(
        &f.app,
        &format!("{POLICIES}/{p_eng_id}/distribution/rounds/{p_eng_r1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{p_eng_reopened}");
    assert_eq!(
        find_recipient(&p_eng_reopened, |r| r["memberId"] == "bob")["state"],
        "pending",
        "{p_eng_reopened}"
    );

    let (status, bob_mine_after) = call(&f.app, MINE, Some(&bob_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{bob_mine_after}");
    assert!(
        bob_mine_after["assignments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["policyId"] == p_eng_id && a["roundNumber"] == 1),
        "{bob_mine_after}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn sync_people_composes_multiple_active_hr_rosters_skips_conflicts_and_fails_closed_when_incomplete()
 {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let left_day = today - Days::new(2);

    // Pre-sync workspace members so subsequent sync counts reflect only HR roster effects.
    let (status, initial_sync) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "multi-hr-initial",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{initial_sync}");
    assert!(initial_sync["hrProvider"].is_null(), "{initial_sync}");
    assert_eq!(initial_sync["hrConflictCount"], 0, "{initial_sync}");
    assert_eq!(initial_sync["hrConflicts"], json!([]), "{initial_sync}");

    // Seed two active complete HR rosters for the same workspace:
    // - rip-1 & bhr-1: disjoint active people (both synced with non-double-prefixed external_ref)
    // - shared@northwind.example: active in BambooHR, leaver in Rippling -> active overrides leaver
    // - conflict@northwind.example: active in Rippling, not_started in BambooHR -> omitted (never guessed)
    let rippling_roster = json!({
        "asOf": Utc::now().to_rfc3339(),
        "complete": true,
        "people": [
            {
                "id": "rip-1",
                "status": "active",
                "sourceStatus": "ACTIVE",
                "startDate": (today - Days::new(30)).format("%Y-%m-%d").to_string(),
                "endDate": null,
                "workEmail": "rip-only@northwind.example",
                "managerId": null,
                "department": "Engineering",
                "title": "Engineer",
            },
            {
                "id": "rip-shared",
                "status": "leaver",
                "sourceStatus": "TERMINATED",
                "startDate": (today - Days::new(120)).format("%Y-%m-%d").to_string(),
                "endDate": left_day.format("%Y-%m-%d").to_string(),
                "workEmail": "shared@northwind.example",
                "managerId": null,
                "department": "Contractors",
                "title": "Contractor",
            },
            {
                "id": "rip-conflict",
                "status": "active",
                "sourceStatus": "ACTIVE",
                "startDate": (today - Days::new(10)).format("%Y-%m-%d").to_string(),
                "endDate": null,
                "workEmail": "conflict@northwind.example",
                "managerId": null,
                "department": "Ops",
                "title": "Analyst",
            }
        ],
    });
    let bamboohr_roster = json!({
        "asOf": Utc::now().to_rfc3339(),
        "complete": true,
        "people": [
            {
                "id": "bhr-1",
                "status": "active",
                "sourceStatus": "Active",
                "startDate": (today - Days::new(20)).format("%Y-%m-%d").to_string(),
                "endDate": null,
                "workEmail": "bhr-only@northwind.example",
                "managerId": null,
                "department": "Security",
                "title": "Analyst",
            },
            {
                "id": "bhr-shared",
                "status": "active",
                "sourceStatus": "Active",
                "startDate": (today - Days::new(5)).format("%Y-%m-%d").to_string(),
                "endDate": null,
                "workEmail": "shared@northwind.example",
                "managerId": null,
                "department": "Engineering",
                "title": "FTE Engineer",
            },
            {
                "id": "bhr-conflict",
                "status": "not_started",
                "sourceStatus": "Onboarding",
                "startDate": (today + Days::new(14)).format("%Y-%m-%d").to_string(),
                "endDate": null,
                "workEmail": "conflict@northwind.example",
                "managerId": null,
                "department": "Ops",
                "title": "Analyst",
            },
            {
                "id": "bhr-2",
                "status": "leaver",
                "sourceStatus": "Inactive",
                "startDate": (today - Days::new(90)).format("%Y-%m-%d").to_string(),
                "endDate": left_day.format("%Y-%m-%d").to_string(),
                "workEmail": "bhr-left@northwind.example",
                "managerId": null,
                "department": "Security",
                "title": "Former Analyst",
            }
        ],
    });
    for (provider, roster) in [("rippling", rippling_roster), ("bamboohr", bamboohr_roster)] {
        sqlx::query(
            "INSERT INTO hr_rosters (workspace_id, provider, as_of, complete, roster)
             VALUES ($1, $2, statement_timestamp(), true, $3)",
        )
        .bind(&f.workspace)
        .bind(provider)
        .bind(roster)
        .execute(&f.pool)
        .await
        .unwrap();
    }

    // With two complete active HR sources, sync composes both, applies active-overrides-leaver,
    // and never guesses on conflicting people.
    let (status, composed_sync) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "multi-hr-composed",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{composed_sync}");
    assert_eq!(
        composed_sync["hrProvider"], "bamboohr,rippling",
        "{composed_sync}"
    );
    assert_eq!(composed_sync["addedCount"], 3, "{composed_sync}");
    assert_eq!(composed_sync["leaversClosedCount"], 0, "{composed_sync}");
    assert_eq!(composed_sync["hrConflictCount"], 1, "{composed_sync}");
    let conflicts = composed_sync["hrConflicts"].as_array().unwrap();
    assert_eq!(conflicts.len(), 1, "{composed_sync}");
    assert_eq!(conflicts[0]["workEmail"], "conflict@northwind.example");
    assert_eq!(conflicts[0]["kind"], "conflicting_status");
    assert!(
        conflicts[0]["detail"]
            .as_str()
            .unwrap()
            .contains("conflict@northwind.example"),
        "{composed_sync}"
    );
    let synced_refs: Vec<String> = sqlx::query_scalar(
        "SELECT external_ref FROM policy_directory_people
         WHERE workspace_id = $1 AND external_ref IS NOT NULL
         ORDER BY external_ref",
    )
    .bind(&f.workspace)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert_eq!(
        synced_refs,
        vec![
            "bamboohr:bhr-1".to_owned(),
            "bamboohr:bhr-shared".to_owned(),
            "rippling:rip-1".to_owned(),
        ]
    );

    // If one active HR source becomes incomplete, sync fails closed on HR (`hrProvider: null`).
    sqlx::query(
        "UPDATE hr_rosters
         SET complete = false,
             roster = jsonb_set(roster, '{complete}', 'false'::jsonb)
         WHERE workspace_id = $1 AND provider = 'rippling'",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    let (status, incomplete_sync) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "multi-hr-incomplete",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{incomplete_sync}");
    assert!(incomplete_sync["hrProvider"].is_null(), "{incomplete_sync}");
    assert_eq!(incomplete_sync["addedCount"], 0, "{incomplete_sync}");
    assert_eq!(incomplete_sync["hrConflictCount"], 0, "{incomplete_sync}");
    assert_eq!(
        incomplete_sync["hrConflicts"],
        json!([]),
        "{incomplete_sync}"
    );

    // Disconnect Rippling -> BambooHR becomes the single active HR source and syncs cleanly.
    sqlx::query(
        "INSERT INTO connector_inventory
             (workspace_id, provider, resources, disconnected_by_member_id, disconnected_at, updated_by_member_id)
         VALUES ($1, 'rippling', ARRAY['company'], 'operator', statement_timestamp(), 'operator')",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, resolved_sync) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "multi-hr-resolved",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resolved_sync}");
    assert_eq!(resolved_sync["hrProvider"], "bamboohr", "{resolved_sync}");
    assert_eq!(resolved_sync["addedCount"], 0, "{resolved_sync}");
    assert_eq!(resolved_sync["updatedCount"], 2, "{resolved_sync}");
    assert_eq!(resolved_sync["hrConflictCount"], 0, "{resolved_sync}");
    assert_eq!(resolved_sync["hrConflicts"], json!([]), "{resolved_sync}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn sync_people_reports_conflicts_on_all_conflicting_composed_hr_roster() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;

    let (status, initial_sync) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "all-conflict-initial",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{initial_sync}");

    let rippling_roster = json!({
        "asOf": Utc::now().to_rfc3339(),
        "complete": true,
        "people": [
            {
                "id": "rip-only-conflict",
                "status": "active",
                "sourceStatus": "ACTIVE",
                "startDate": (today - Days::new(10)).format("%Y-%m-%d").to_string(),
                "endDate": null,
                "workEmail": "carol@northwind.example",
                "managerId": null,
                "department": "Ops",
                "title": "Analyst",
            }
        ],
    });
    let bamboohr_roster = json!({
        "asOf": Utc::now().to_rfc3339(),
        "complete": true,
        "people": [
            {
                "id": "bhr-only-conflict",
                "status": "not_started",
                "sourceStatus": "Onboarding",
                "startDate": (today + Days::new(14)).format("%Y-%m-%d").to_string(),
                "endDate": null,
                "workEmail": "carol@northwind.example",
                "managerId": null,
                "department": "Ops",
                "title": "Analyst",
            }
        ],
    });
    for (provider, roster) in [("rippling", rippling_roster), ("bamboohr", bamboohr_roster)] {
        sqlx::query(
            "INSERT INTO hr_rosters (workspace_id, provider, as_of, complete, roster)
             VALUES ($1, $2, statement_timestamp(), true, $3)",
        )
        .bind(&f.workspace)
        .bind(provider)
        .bind(roster)
        .execute(&f.pool)
        .await
        .unwrap();
    }

    let (status, sync) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "all-conflict-sync",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sync}");
    assert_eq!(sync["hrProvider"], "bamboohr,rippling", "{sync}");
    assert_eq!(sync["addedCount"], 0, "{sync}");
    assert_eq!(sync["updatedCount"], 0, "{sync}");
    assert_eq!(sync["hrConflictCount"], 1, "{sync}");
    let conflicts = sync["hrConflicts"].as_array().unwrap();
    assert_eq!(conflicts.len(), 1, "{sync}");
    assert_eq!(conflicts[0]["workEmail"], "carol@northwind.example");
    assert_eq!(conflicts[0]["kind"], "conflicting_status");
    let detail = conflicts[0]["detail"].as_str().unwrap();
    assert!(
        detail.contains("BambooHR") && detail.contains("Rippling"),
        "{sync}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn sync_people_matches_all_contributing_external_refs_when_fresher_hr_source_alternates() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let started_day = today - Days::new(30);
    let left_day = today - Days::new(2);
    let now = Utc::now();

    let (status, initial_sync) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "alt-source-initial",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{initial_sync}");

    // Step 1: BambooHR is fresher than Rippling; both report `shared@northwind.example` as Active.
    let t_bhr_1 = now - chrono::Duration::minutes(5);
    let t_rip_1 = now - chrono::Duration::minutes(10);
    let active_person = |id: &str| {
        json!({
            "id": id,
            "status": "active",
            "sourceStatus": "ACTIVE",
            "startDate": started_day.format("%Y-%m-%d").to_string(),
            "endDate": null,
            "workEmail": "shared@northwind.example",
            "managerId": null,
            "department": "Security",
            "title": "Engineer",
        })
    };
    for (provider, as_of, id) in [
        ("bamboohr", t_bhr_1, "bhr-shared"),
        ("rippling", t_rip_1, "rip-shared"),
    ] {
        let roster = json!({
            "asOf": as_of.to_rfc3339(),
            "complete": true,
            "people": [active_person(id)],
        });
        sqlx::query(
            "INSERT INTO hr_rosters (workspace_id, provider, as_of, complete, roster)
             VALUES ($1, $2, $3, true, $4)",
        )
        .bind(&f.workspace)
        .bind(provider)
        .bind(as_of)
        .bind(roster)
        .execute(&f.pool)
        .await
        .unwrap();
    }

    let (status, sync_1) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "alt-source-sync-1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sync_1}");
    assert_eq!(sync_1["hrProvider"], "bamboohr,rippling", "{sync_1}");
    assert_eq!(sync_1["addedCount"], 1, "{sync_1}");
    assert_eq!(sync_1["hrConflictCount"], 0, "{sync_1}");

    // Add a historical inactive row sharing the same email so email fallback returns 2 rows and
    // cannot disambiguate — only matching all contributing `external_ref`s can find the active row.
    sqlx::query(
        "INSERT INTO policy_directory_people
             (workspace_id, display_name, email, active, joined_on, left_on, left_at)
         VALUES ($1, 'Prior Shared Account', 'shared@northwind.example', false, $2, $3, statement_timestamp())",
    )
    .bind(&f.workspace)
    .bind(today - Days::new(180))
    .bind(today - Days::new(60))
    .execute(&f.pool)
    .await
    .unwrap();

    // Step 2: Rippling becomes fresher than BambooHR, changing primary `external_ref` from
    // `bamboohr:bhr-shared` to `rippling:rip-shared`. Sync must update the existing active row via
    // its secondary `bamboohr:bhr-shared` ref rather than inserting a duplicate active row.
    let t_rip_2 = now - chrono::Duration::minutes(1);
    let rip_roster_2 = json!({
        "asOf": t_rip_2.to_rfc3339(),
        "complete": true,
        "people": [active_person("rip-shared")],
    });
    sqlx::query(
        "UPDATE hr_rosters
         SET as_of = $3, roster = $4
         WHERE workspace_id = $1 AND provider = $2",
    )
    .bind(&f.workspace)
    .bind("rippling")
    .bind(t_rip_2)
    .bind(rip_roster_2)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, sync_2) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "alt-source-sync-2",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sync_2}");
    assert_eq!(sync_2["addedCount"], 0, "{sync_2}");
    assert_eq!(sync_2["updatedCount"], 1, "{sync_2}");
    assert_eq!(sync_2["leaversClosedCount"], 0, "{sync_2}");

    let active_refs: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT external_ref FROM policy_directory_people
         WHERE workspace_id = $1 AND lower(email) = 'shared@northwind.example' AND active = true
         ORDER BY id",
    )
    .bind(&f.workspace)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert_eq!(
        active_refs,
        vec![Some("bamboohr:bhr-shared".to_owned())],
        "alternating fresher HR source must not duplicate active directory row"
    );

    // Step 3: Both sources mark `shared@northwind.example` as Leaver with Rippling still fresher.
    // Sync must find the existing active `bamboohr:bhr-shared` row via `ANY($2)` and close it.
    let leaver_person = |id: &str| {
        json!({
            "id": id,
            "status": "leaver",
            "sourceStatus": "TERMINATED",
            "startDate": started_day.format("%Y-%m-%d").to_string(),
            "endDate": left_day.format("%Y-%m-%d").to_string(),
            "workEmail": "shared@northwind.example",
            "managerId": null,
            "department": "Security",
            "title": "Engineer",
        })
    };
    for (provider, as_of, id) in [
        (
            "bamboohr",
            now - chrono::Duration::seconds(30),
            "bhr-shared",
        ),
        ("rippling", now, "rip-shared"),
    ] {
        let roster = json!({
            "asOf": as_of.to_rfc3339(),
            "complete": true,
            "people": [leaver_person(id)],
        });
        sqlx::query(
            "UPDATE hr_rosters
             SET as_of = $3, roster = $4
             WHERE workspace_id = $1 AND provider = $2",
        )
        .bind(&f.workspace)
        .bind(provider)
        .bind(as_of)
        .bind(roster)
        .execute(&f.pool)
        .await
        .unwrap();
    }

    let (status, sync_3) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "alt-source-sync-3",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sync_3}");
    assert_eq!(sync_3["addedCount"], 0, "{sync_3}");
    assert_eq!(sync_3["leaversClosedCount"], 1, "{sync_3}");

    let remaining_active: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM policy_directory_people
         WHERE workspace_id = $1 AND lower(email) = 'shared@northwind.example' AND active = true",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(
        remaining_active, 0,
        "leaver must be closed when fresher HR source differs from stored external_ref"
    );
}
