use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn pending_person_becomes_overdue_day_after_due_date_and_appears_in_overview_and_my_work() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let today_str = today.format("%Y-%m-%d").to_string();
    let yesterday = today - Days::new(1);
    let yesterday_str = yesterday.format("%Y-%m-%d").to_string();

    let (policy_id, _) = f
        .publish_v1(
            "a5",
            "Incident Response Policy",
            "Report suspected security incidents within one hour.",
        )
        .await;
    let p1_cookie = f.participant("p1").await;

    let (status, round) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "round-due-today",
            "trigger": "initial",
            "memberIds": ["p1"],
            "dueOn": today_str,
            "renewalIntervalMonths": 12,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round}");
    let round_id = round["round"]["id"].as_str().unwrap().to_owned();
    let round_id_i64 = round_id.parse::<i64>().unwrap();

    // Boundary: due_on == TODAY_UTC is NOT overdue yet.
    assert_eq!(round["counts"]["pending"], 1);
    assert_eq!(round["counts"]["overdue"], 0);
    assert_eq!(
        find_recipient(&round, |r| r["memberId"] == "p1")["state"],
        "pending"
    );

    assert_eq!(
        owner_work(&f, "policy_acknowledgements_overdue").await,
        Vec::<Value>::new()
    );
    assert_eq!(
        owner_work(&f, "policy_acknowledgement_renewal").await,
        Vec::<Value>::new()
    );

    let (status, work_today) = call(&f.app, MY_WORK, Some(&p1_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{work_today}");
    assert_eq!(work_today["groups"]["overdue"]["items"], json!([]));
    let non_overdue_items: Vec<&Value> = ["dueToday", "dueSoon", "upcoming", "noDate"]
        .into_iter()
        .flat_map(|bucket| work_today["groups"][bucket]["items"].as_array().unwrap())
        .collect();
    assert!(
        non_overdue_items
            .iter()
            .any(|item| item["kind"] == "policy_acknowledgement" && item["dueOn"] == today_str),
        "{work_today}"
    );

    // Day after due_on (`due_on == TODAY_UTC - 1`): immediately overdue in round, overview, and My work.
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = statement_timestamp() - interval '30 days',
             due_on = $3,
             next_renewal_on = $4
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(round_id_i64)
    .bind(yesterday)
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET due_on = $3
         WHERE workspace_id = $1 AND round_id = $2",
    )
    .bind(&f.workspace)
    .bind(round_id_i64)
    .bind(yesterday)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_acknowledgement_assignments
         SET due_on = $3
         WHERE workspace_id = $1 AND round_id = $2",
    )
    .bind(&f.workspace)
    .bind(round_id_i64)
    .bind(yesterday)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, overdue_round) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{overdue_round}");
    assert_eq!(overdue_round["counts"]["overdue"], 1);
    assert_eq!(overdue_round["counts"]["pending"], 0);
    assert_eq!(
        find_recipient(&overdue_round, |r| r["memberId"] == "p1")["state"],
        "overdue"
    );

    let chase = owner_work(&f, "policy_acknowledgements_overdue").await;
    assert_eq!(chase.len(), 1, "{chase:?}");
    assert_eq!(chase[0]["id"], policy_id);
    assert_eq!(chase[0]["primaryAction"], "send_reminders");
    assert_eq!(chase[0]["revision"], 1);
    assert_eq!(chase[0]["dueOn"], yesterday_str);
    assert_eq!(chase[0]["detail"], "1 overdue");
    let renewals = owner_work(&f, "policy_acknowledgement_renewal").await;
    assert_eq!(renewals.len(), 1, "{renewals:?}");
    assert_eq!(renewals[0]["id"], policy_id);
    assert_eq!(renewals[0]["primaryAction"], "start_renewal");
    assert_eq!(renewals[0]["dueOn"], today_str);

    let (status, work_overdue) = call(&f.app, MY_WORK, Some(&p1_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{work_overdue}");
    let overdue_work = work_overdue["groups"]["overdue"]["items"]
        .as_array()
        .unwrap();
    assert_eq!(overdue_work.len(), 1, "{work_overdue}");
    assert_eq!(overdue_work[0]["kind"], "policy_acknowledgement");
    assert_eq!(overdue_work[0]["dueOn"], yesterday_str);

    // Retiring the policy closes the open round and drops it from Overview overdue counts.
    let (status, retired) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/retire"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "retire-a5",
        })),
    )
    .await;
    assert!(
        status == StatusCode::CREATED || status == StatusCode::OK,
        "{status}: {retired}"
    );

    assert_eq!(
        owner_work(&f, "policy_acknowledgements_overdue").await,
        Vec::<Value>::new()
    );
    assert_eq!(
        owner_work(&f, "policy_acknowledgement_renewal").await,
        Vec::<Value>::new()
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_the_policy_owner_is_asked_to_chase_an_overdue_round_and_the_team_queue_lists_it() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let yesterday = today - Days::new(1);
    let (policy_id, _) = f
        .publish_v1(
            "owner-chase",
            "Acceptable Use Policy",
            "Use company systems for company work.",
        )
        .await;
    f.participant("p1").await;
    let colleague = sign_in(&f.pool, &f.app, &f.workspace, "colleague", Role::Operator).await;
    let (status, round) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "owner-chase-round",
            "trigger": "initial",
            "memberIds": ["p1"],
            "dueOn": today.format("%Y-%m-%d").to_string(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round}");
    let round_id = round["round"]["id"]
        .as_str()
        .unwrap()
        .parse::<i64>()
        .unwrap();
    for table in [
        "policy_distribution_recipients",
        "policy_acknowledgement_assignments",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE {table} SET due_on = $3 WHERE workspace_id = $1 AND round_id = $2"
        )))
        .bind(&f.workspace)
        .bind(round_id)
        .bind(yesterday)
        .execute(&f.pool)
        .await
        .unwrap();
    }

    let kind = "kind=policy_acknowledgements_overdue";
    let owned = open_work(&f, &f.operator, kind).await;
    assert_eq!(owned.len(), 1, "{owned:?}");
    assert_eq!(owned[0]["id"], policy_id);
    assert_eq!(open_work(&f, &colleague, kind).await, Vec::<Value>::new());
    let team = open_work(&f, &colleague, &format!("{kind}&scope=everyone")).await;
    assert_eq!(team.len(), 1, "{team:?}");
    assert_eq!(team[0]["id"], policy_id);

    let (status, changed) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/owner"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "owner-chase-handover",
            "ownerMemberId": "colleague",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{changed}");
    let handed_over = open_work(&f, &colleague, kind).await;
    assert_eq!(handed_over.len(), 1, "{handed_over:?}");
    assert_eq!(handed_over[0]["id"], policy_id);
    assert_eq!(open_work(&f, &f.operator, kind).await, Vec::<Value>::new());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn round_csv_and_json_export_reassign_and_remind_end_to_end() {
    let notif_config = NotificationConfig {
        smtp: Some(Smtp {
            host: "127.0.0.1".to_owned(),
            port: 2525,
            security: SmtpSecurity::None,
            from: "compliance@example.test".to_owned(),
            credentials: None,
        }),
        webhook: None,
        public_origin: ORIGIN.to_owned(),
        due_soon_days: Some(7),
        digest_hour_utc: 7,
        max_attempts: 3,
        retry_after: Duration::from_secs(300),
    };
    let f = Fixture::with_notifications(Some(notif_config)).await;
    let today = f.today_utc().await;
    let (policy_id, _) = f
        .publish_v1(
            "exp",
            "Vendor Access Policy",
            "External vendor access requires MFA and annual review.",
        )
        .await;

    let _ = f.participant("p1").await;
    f.set_profile("p1", "Priya One", Some("p1@example.test"))
        .await;
    let p2_cookie = f.participant("p2").await;
    f.set_profile("p2", "Paul Two", Some("p2@example.test"))
        .await;
    let _ = f.participant("p-rep").await;
    f.set_profile("p-rep", "Rachel Replacement", Some("rep@example.test"))
        .await;

    let formula_person = f
        .create_directory_person("formula", "=CMD('calc')", Some("+evil@example.test"))
        .await;
    let formula_id = formula_person["id"].as_str().unwrap().to_owned();

    let (status, created) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "round-export",
            "trigger": "initial",
            "memberIds": ["p1", "p2"],
            "personIds": [formula_id],
            "dueDays": 14,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let round_id = created["round"]["id"].as_str().unwrap().to_owned();

    // p2 acknowledges so the round has a mix of acknowledged and pending rows.
    let p2_aid = find_recipient(&created, |r| r["memberId"] == "p2")["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();
    let _ = f.acknowledge_as(&p2_cookie, "p2", &p2_aid, "ack-p2").await;

    let (status, screen_detail) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{screen_detail}");

    // 1. Export JSON & CSV and verify counts, digests, headers, and formula neutralization.
    let (status, json_headers, json_bytes) = call_raw(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}/export?format=json"),
        Some(&f.operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        json_headers[header::CONTENT_TYPE],
        "application/json; charset=utf-8"
    );
    let exported_json: Value = serde_json::from_slice(&json_bytes).unwrap();
    assert_eq!(exported_json["counts"], screen_detail["counts"]);
    assert_eq!(
        exported_json["revisionDigest"],
        screen_detail["round"]["revisionDigest"]
    );
    let roster_digest = exported_json["rosterDigest"].as_str().unwrap().to_owned();
    assert!(roster_digest.starts_with("sha256:"));
    assert_eq!(exported_json["rows"].as_array().unwrap().len(), 3);

    let (status, csv_headers, csv_bytes) = call_raw(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}/export?format=csv"),
        Some(&f.operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(csv_headers[header::CONTENT_TYPE], "text/csv; charset=utf-8");
    let csv_text = String::from_utf8(csv_bytes).unwrap();
    let lines: Vec<&str> = csv_text.split("\r\n").filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 4, "{csv_text}");
    assert!(lines[0].starts_with("policy_id,policy_title,revision,revision_digest,"));
    assert!(csv_text.contains(screen_detail["round"]["revisionDigest"].as_str().unwrap()));
    assert!(csv_text.contains(&roster_digest));
    assert!(csv_text.contains("'=CMD('calc')"), "{csv_text}");
    assert!(csv_text.contains("'+evil@example.test"), "{csv_text}");

    // 2. Reassign due date on p1, then reassign p1 to replacement member p-rep.
    let p1_rec_id = find_recipient(&screen_detail, |r| r["memberId"] == "p1")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let reassign_path = format!(
        "{POLICIES}/{policy_id}/distribution/rounds/{round_id}/recipients/{p1_rec_id}/reassign"
    );
    let new_due = (today + Days::new(21)).format("%Y-%m-%d").to_string();
    let (status, updated_due) = call(
        &f.app,
        &reassign_path,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "reassign-due",
            "dueOn": new_due,
            "reason": "Extended deadline",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated_due}");
    assert_eq!(
        find_recipient(&updated_due, |r| r["memberId"] == "p1")["dueOn"],
        new_due
    );

    let rep_due = (today + Days::new(25)).format("%Y-%m-%d").to_string();
    let (status, reassigned) = call(
        &f.app,
        &reassign_path,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "reassign-person",
            "dueOn": rep_due,
            "replacementMemberId": "p-rep",
            "reason": "Role handoff",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reassigned}");
    let old_p1 = find_recipient(&reassigned, |r| r["memberId"] == "p1");
    assert_eq!(old_p1["state"], "not_required");
    assert_eq!(old_p1["closedReason"], "Role handoff");
    let new_rep = find_recipient(&reassigned, |r| r["memberId"] == "p-rep");
    assert_eq!(new_rep["state"], "pending");
    assert_eq!(new_rep["addedReason"], "reassignment");
    assert_eq!(new_rep["dueOn"], rep_due);
    assert!(new_rep["assignmentId"].is_string());

    // 3. Send reminder: p-rep queued via IAN-83, non-member suppressed cleanly, p2 & p1 skipped.
    let (status, reminded) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}/remind"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "remind-1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reminded}");
    assert_eq!(reminded["remindedCount"], 1);
    assert_eq!(reminded["suppressedCount"], 1);
    assert_eq!(reminded["alreadyRemindedTodayCount"], 0);
    assert_eq!(reminded["skippedClosedCount"], 2);

    let queued_deliveries: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT event, channel, recipient_member_id
         FROM notification_deliveries
         WHERE workspace_id = $1 AND event = 'policy_acknowledgement_reminder'",
    )
    .bind(&f.workspace)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert_eq!(
        queued_deliveries,
        vec![(
            "policy_acknowledgement_reminder".to_owned(),
            "email".to_owned(),
            Some("p-rep".to_owned()),
        )]
    );

    // Second remind on the same UTC day deduplicates the sent participant while keeping the
    // suppressed non-member retryable.
    let (status, deduped) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}/remind"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "remind-2",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deduped}");
    assert_eq!(deduped["remindedCount"], 0);
    assert_eq!(deduped["suppressedCount"], 1);
    assert_eq!(deduped["alreadyRemindedTodayCount"], 1);
    assert_eq!(deduped["skippedClosedCount"], 2);

    // Exact requestId replay returns 200 with original counts; mismatched payload returns 409.
    let (status, replayed) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}/remind"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "remind-1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["remindedCount"], 1);
    assert_eq!(replayed["suppressedCount"], 1);
    assert_eq!(replayed["alreadyRemindedTodayCount"], 0);
    assert_eq!(replayed["skippedClosedCount"], 2);

    let (status, conflict) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}/remind"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "remind-1",
            "recipientIds": [p1_rec_id],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict["error"], "request_id_reused");

    // Snapshot history must never leak internal request_id markers.
    let (status, round_after_remind) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{round_after_remind}");
    let history = round_after_remind["snapshotHistory"].as_array().unwrap();
    let mut saw_reminded = false;
    for ev in history {
        let detail = ev["detail"].as_str().unwrap_or("");
        assert!(!detail.contains("request_id="), "{history:?}");
        if ev["kind"] == "recipient_reminded" {
            saw_reminded = true;
        }
    }
    assert!(saw_reminded, "{history:?}");

    // Reusing the same remind requestId on a second round returns 409 request_id_reused.
    let (status, round2) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "round-2-for-remind-idem",
            "trigger": "reissue",
            "memberIds": ["p-rep"],
            "dueDays": 14,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round2}");
    let round2_id = round2["round"]["id"].as_str().unwrap().to_owned();
    let (status, cross_round_conflict) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round2_id}/remind"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "remind-1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{cross_round_conflict}");
    assert_eq!(cross_round_conflict["error"], "request_id_reused");

    // Activity events recorded for reassignment and reminder.
    let event_kinds: Vec<String> = sqlx::query_scalar(
        "SELECT kind FROM access_events
         WHERE workspace_id = $1 AND policy_id = $2
         ORDER BY id",
    )
    .bind(&f.workspace)
    .bind(policy_id.parse::<i64>().unwrap())
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert!(
        event_kinds
            .iter()
            .any(|k| k == "policy_acknowledgement_reassigned"),
        "{event_kinds:?}"
    );
    assert!(
        event_kinds
            .iter()
            .any(|k| k == "policy_acknowledgement_reminded"),
        "{event_kinds:?}"
    );
}
