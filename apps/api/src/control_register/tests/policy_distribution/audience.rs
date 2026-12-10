use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn group_assignment_snapshots_active_members_and_marks_exclusions() {
    let f = Fixture::new().await;
    let (policy_id, _) = f
        .publish_v1(
            "a1",
            "Information Security Policy",
            "All personnel must protect workspace credentials and customer data.",
        )
        .await;

    let mut member_ids = Vec::new();
    for idx in 1..=5 {
        let member_id = format!("part-{idx}");
        let _ = f.participant(&member_id).await;
        f.set_profile(
            &member_id,
            &format!("Participant {idx}"),
            Some(&format!("part{idx}@example.test")),
        )
        .await;
        member_ids.push(member_id);
    }
    let mut person_ids = Vec::new();
    for idx in 1..=7 {
        let person = f
            .create_directory_person(
                &format!("staff-{idx}"),
                &format!("Directory Staff {idx}"),
                Some(&format!("staff{idx}@example.test")),
            )
            .await;
        person_ids.push(person["id"].as_str().unwrap().to_owned());
    }

    let group = f
        .create_group("grp-eng", "Engineering", person_ids, member_ids)
        .await;
    assert_eq!(group["memberCount"], 12);
    let group_id = group["id"].as_str().unwrap().to_owned();

    // Exclude part-5 from this policy before issuing the round.
    let (status, excl) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "excl-p5",
            "targetMemberId": "part-5",
            "policyId": policy_id,
            "reason": "Extended parental leave",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{excl}");
    assert_eq!(excl["exclusion"]["reason"], "Extended parental leave");

    let round_body = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "round-initial",
        "trigger": "initial",
        "groupIds": [group_id],
        "dueDays": 14,
    });
    let (status, created) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(round_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let round_id = created["round"]["id"].as_str().unwrap().to_owned();
    assert_eq!(created["round"]["roundNumber"], 1);
    assert_eq!(created["round"]["trigger"], "initial");
    assert_eq!(
        created["counts"],
        json!({
            "total": 12,
            "requiredTotal": 11,
            "acknowledged": 0,
            "pending": 11,
            "overdue": 0,
            "excluded": 1,
            "notRequired": 0,
        })
    );

    let recipients = created["recipients"].as_array().unwrap();
    assert_eq!(recipients.len(), 12);
    for row in recipients {
        assert_eq!(row["sourceKind"], "group");
        assert_eq!(row["sourceGroupId"], group_id);
        assert_eq!(row["sourceGroupName"], "Engineering");
        assert_eq!(row["addedReason"], "initial_snapshot");
    }

    let excluded_row = find_recipient(&created, |r| r["memberId"] == "part-5");
    assert_eq!(excluded_row["state"], "excluded");
    assert_eq!(excluded_row["closedReason"], "Extended parental leave");
    assert!(excluded_row["assignmentId"].is_null());

    for idx in 1..=4 {
        let mid = format!("part-{idx}");
        let row = find_recipient(&created, |r| r["memberId"] == mid);
        assert_eq!(row["state"], "pending");
        assert!(row["assignmentId"].is_string());
    }
    for idx in 1..=7 {
        let name = format!("Directory Staff {idx}");
        let row = find_recipient(&created, |r| r["displayName"] == name);
        assert_eq!(row["state"], "pending");
        assert!(row["memberId"].is_null());
        assert!(row["assignmentId"].is_null());
    }

    // Backdating the excluded person's due_on past today must never count them as overdue.
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET due_on = (statement_timestamp() AT TIME ZONE 'UTC')::date - 5
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(excluded_row["id"].as_str().unwrap().parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();
    let (status, reloaded) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reloaded}");
    assert_eq!(reloaded["counts"]["overdue"], 0);
    assert_eq!(reloaded["counts"]["excluded"], 1);
    assert_eq!(reloaded["counts"]["requiredTotal"], 11);

    // Exact replay returns 200 OK with the same round.
    let (status, replayed) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(round_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["round"]["id"], round_id);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn joiner_added_to_group_receives_fresh_due_date_and_snapshot_history() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let (policy_id, _) = f
        .publish_v1(
            "a2",
            "Access Control Policy",
            "Least privilege applies to every workspace and production system.",
        )
        .await;

    let _ = f.participant("initial-member").await;
    let joiner_cookie = f.participant("joiner-member").await;
    let joiner_staff = f
        .create_directory_person("joiner-staff", "Jordan Joiner", Some("jordan@example.test"))
        .await;
    let joiner_staff_id = joiner_staff["id"].as_str().unwrap().to_owned();

    let group = f
        .create_group(
            "grp-platform",
            "Platform",
            Vec::new(),
            vec!["initial-member".to_owned()],
        )
        .await;
    let group_id = group["id"].as_str().unwrap().to_owned();

    let (status, created) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "round-platform",
            "trigger": "initial",
            "groupIds": [group_id],
            "dueDays": 10,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let round_id = created["round"]["id"].as_str().unwrap().to_owned();
    let round_id_i64 = round_id.parse::<i64>().unwrap();

    // Shift initial round/recipient due_on earlier so the joiner's fresh due_on is strictly later.
    let earlier_due = today + Days::new(3);
    sqlx::query(
        "UPDATE policy_distribution_rounds SET due_on = $3 WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(round_id_i64)
    .bind(earlier_due)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_recipients SET due_on = $3
         WHERE workspace_id = $1 AND round_id = $2",
    )
    .bind(&f.workspace)
    .bind(round_id_i64)
    .bind(earlier_due)
    .execute(&f.pool)
    .await
    .unwrap();

    // Add both joiners to the targeted group.
    let (status, added) = call(
        &f.app,
        &format!("{AUDIENCE}/groups/{group_id}/members"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "add-joiners",
            "memberIds": ["joiner-member"],
            "personIds": [joiner_staff_id],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{added}");
    assert_eq!(added["addedCount"], 2);
    assert_eq!(added["propagatedRoundsCount"], 2);

    let (status, detail) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["counts"]["total"], 3);
    assert_eq!(detail["counts"]["requiredTotal"], 3);
    assert_eq!(detail["counts"]["pending"], 3);

    let expected_joiner_due = (today + Days::new(10)).format("%Y-%m-%d").to_string();
    let initial_row = find_recipient(&detail, |r| r["memberId"] == "initial-member");
    assert_eq!(
        initial_row["dueOn"],
        earlier_due.format("%Y-%m-%d").to_string()
    );

    let joiner_p = find_recipient(&detail, |r| r["memberId"] == "joiner-member");
    assert_eq!(joiner_p["state"], "pending");
    assert_eq!(joiner_p["addedReason"], "joiner_added");
    assert_eq!(joiner_p["sourceKind"], "group");
    assert_eq!(joiner_p["sourceGroupName"], "Platform");
    assert_eq!(joiner_p["dueOn"], expected_joiner_due);
    assert!(joiner_p["assignmentId"].is_string());

    let joiner_s = find_recipient(&detail, |r| r["displayName"] == "Jordan Joiner");
    assert_eq!(joiner_s["state"], "pending");
    assert_eq!(joiner_s["addedReason"], "joiner_added");
    assert_eq!(joiner_s["dueOn"], expected_joiner_due);
    assert!(joiner_s["assignmentId"].is_null());

    // Participant joiner immediately sees the assignment in /api/policy-acknowledgements.
    let (status, mine) = call(&f.app, MINE, Some(&joiner_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{mine}");
    assert_eq!(mine["assignments"].as_array().unwrap().len(), 1);
    assert_eq!(mine["assignments"][0]["dueOn"], expected_joiner_due);

    let joiner_events: Vec<&Value> = detail["snapshotHistory"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["kind"] == "joiner_added")
        .collect();
    assert_eq!(joiner_events.len(), 2, "{detail}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn idempotency_backdated_leaver_sync_draft_roster_dedup_csv_and_cross_workspace_mutations() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let _ = f.participant("p1").await;
    let _ = f.participant("p2").await;
    let _ = f.participant("-hyphen-id").await;

    // 1. POST /people/sync imports workspace members cleanly.
    let (status, synced) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "sync-1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{synced}");
    assert!(synced["addedCount"].as_i64().unwrap() >= 3, "{synced}");

    // 2. Group + direct deduplication keeps 1 row with sourceKind: "group".
    let (status, people_page) = call(
        &f.app,
        &format!("{AUDIENCE}/people"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{people_page}");
    let p1_person_id = people_page["people"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["memberId"] == "p1")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let p2_person_id = people_page["people"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["memberId"] == "p2")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let group = f
        .create_group("dedup-grp", "Core", vec![p1_person_id.clone()], vec![])
        .await;
    let group_id = group["id"].as_str().unwrap().to_owned();

    let (policy_id, _) = f
        .publish_v1("edge-v1", "Edge Case Policy", "Approved v1 content.")
        .await;
    let round_req = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "idem-round-1",
        "trigger": "initial",
        "groupIds": [group_id],
        "personIds": [p1_person_id],
        "memberIds": ["-hyphen-id"],
        "dueDays": 14,
    });
    let (status, created) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(round_req.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["counts"]["total"], 2, "{created}");
    let p1_row = find_recipient(&created, |r| r["memberId"] == "p1");
    assert_eq!(p1_row["sourceKind"], "group");
    assert_eq!(p1_row["sourceGroupName"], "Core");
    let round_id = created["round"]["id"].as_str().unwrap().to_owned();
    let r1_id = p1_row["id"].as_str().unwrap().to_owned();

    // 3. create_round exact requestId replay -> 200; mismatched payload -> 409 request_id_reused.
    let (status, replayed) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(round_req),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["round"]["id"], round_id);

    let (status, bad_replay) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "idem-round-1",
            "trigger": "initial",
            "memberIds": ["p2"],
            "dueDays": 30,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{bad_replay}");
    assert_eq!(bad_replay["error"], "request_id_reused");

    // 4. POST .../remind when notifications Config is None suppresses cleanly without 500.
    let (status, rem_none) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}/remind"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "rem-no-config",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rem_none}");
    assert_eq!(rem_none["remindedCount"], 0);
    assert_eq!(rem_none["suppressedCount"], 2);

    // Suppressed-only remind must not emit recipient_reminded or leak request_id= in history.
    let (status, suppressed_round) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{suppressed_round}");
    let suppressed_history = suppressed_round["snapshotHistory"].as_array().unwrap();
    for ev in suppressed_history {
        let detail = ev["detail"].as_str().unwrap_or("");
        assert!(!detail.contains("request_id="), "{suppressed_history:?}");
        assert_ne!(ev["kind"], "recipient_reminded", "{suppressed_history:?}");
    }

    // 5. reassign_recipient exact replay -> 200, mismatch -> 409, A -> B -> A -> 409 closed.
    let due_a = (today + Days::new(12)).format("%Y-%m-%d").to_string();
    let due_b = (today + Days::new(20)).format("%Y-%m-%d").to_string();
    let reas_url = format!(
        "{POLICIES}/{policy_id}/distribution/rounds/{round_id}/recipients/{r1_id}/reassign"
    );
    let reas_req = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "idem-reas-1",
        "dueOn": due_a,
        "replacementPersonId": p2_person_id,
    });
    let (status, reas_ok) =
        call(&f.app, &reas_url, Some(&f.operator), Some(reas_req.clone())).await;
    assert_eq!(status, StatusCode::OK, "{reas_ok}");
    let p2_rec_id = find_recipient(&reas_ok, |r| r["memberId"] == "p2")["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, reas_retry) = call(&f.app, &reas_url, Some(&f.operator), Some(reas_req)).await;
    assert_eq!(status, StatusCode::OK, "{reas_retry}");

    let (status, reas_conflict) = call(
        &f.app,
        &reas_url,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "idem-reas-1",
            "dueOn": due_b,
            "replacementPersonId": p2_person_id,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{reas_conflict}");
    assert_eq!(reas_conflict["error"], "request_id_reused");

    // Reassigning B back to already-closed A is refused with 409 policy_recipient_closed.
    let (status, aba_err) = call(
        &f.app,
        &format!(
            "{POLICIES}/{policy_id}/distribution/rounds/{round_id}/recipients/{p2_rec_id}/reassign"
        ),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "reas-b-to-a",
            "dueOn": due_b,
            "replacementPersonId": p1_person_id,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{aba_err}");
    assert_eq!(aba_err["error"], "policy_recipient_closed");

    // 6. Draft revision excluded on /timeline and 409 on /revisions/{draft}/roster.
    let (status, draft_rev) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "draft-rev-2",
            "expectedRevision": 1,
            "title": "Edge Case Policy",
            "content": "Unpublished draft content.",
            "changeClass": "material",
            "changeReason": "Drafting",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{draft_rev}");

    let today_str = today.format("%Y-%m-%d").to_string();
    let (status, timeline) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/timeline?asOf={today_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{timeline}");
    let draft_entry = timeline["versions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["revision"] == 2)
        .unwrap();
    assert_eq!(draft_entry["inForceForQuery"], false);

    let (status, draft_roster) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/2/roster"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{draft_roster}");
    assert_eq!(draft_roster["error"], "policy_revision_not_in_force");

    // 7. Backdated leftOn appears not_required in roster?asOf= and BCE date returns 400 (never 500).
    let (status, bce_err) = call(
        &f.app,
        &format!("{AUDIENCE}/people/{p2_person_id}/leave"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "leave-bce",
            "leftOn": "-05000-01-01",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bce_err}");

    // Future leftOn > TODAY_UTC is refused with 400 invalid_request (353-25).
    let (status, future_left_err) = call(
        &f.app,
        &format!("{AUDIENCE}/people/{p2_person_id}/leave"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "leave-future",
            "leftOn": (today + Days::new(5)).format("%Y-%m-%d").to_string(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{future_left_err}");
    assert_eq!(future_left_err["error"], "invalid_request");

    let eff_past = today - Days::new(30);
    let left_day = today - Days::new(10);
    let query_day = today - Days::new(5);
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 1",
    )
    .bind(&f.workspace)
    .bind(policy_id.parse::<i64>().unwrap())
    .bind(eff_past)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = statement_timestamp() - interval '25 days'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(round_id.parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET added_at = statement_timestamp() - interval '25 days',
             due_on = $3
         WHERE workspace_id = $1 AND round_id = $2",
    )
    .bind(&f.workspace)
    .bind(round_id.parse::<i64>().unwrap())
    .bind(today - Days::new(15))
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, left_ok) = call(
        &f.app,
        &format!("{AUDIENCE}/people/{p2_person_id}/leave"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "leave-backdated",
            "leftOn": left_day.format("%Y-%m-%d").to_string(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{left_ok}");

    let (status, hist_roster) = call(
        &f.app,
        &format!(
            "{POLICIES}/{policy_id}/revisions/1/roster?asOf={}",
            query_day.format("%Y-%m-%d")
        ),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hist_roster}");
    let p2_hist = hist_roster["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["memberId"] == "p2")
        .unwrap();
    assert_eq!(p2_hist["state"], "not_required");

    // 8. CSV neutralization of leading whitespace/newline and hyphen-prefixed member_id.
    use open_compliance_controls::control_register::policies::roster::csv_safe_cell;
    assert_eq!(csv_safe_cell(" =SUM(A1:A2)"), "' =SUM(A1:A2)");
    assert_eq!(csv_safe_cell("\n=cmd"), "'\n=cmd");
    let (status, _, csv_bytes) = call_raw(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}/export?format=csv"),
        Some(&f.operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let csv_text = String::from_utf8(csv_bytes).unwrap();
    assert!(csv_text.contains("'-hyphen-id"), "{csv_text}");

    // 9. Cross-workspace 404 on audience and distribution mutation routes.
    let (status, excl) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "excl-xws",
            "personId": p1_person_id,
            "policyId": policy_id,
            "reason": "Cross-workspace check",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{excl}");
    let excl_id = excl["exclusion"]["id"].as_str().unwrap().to_owned();

    let foreign_ws = f.foreign_workspace.clone();
    let foreign_op = f.foreign_operator.clone();
    for (path, body) in [
        (
            format!("{AUDIENCE}/groups/{group_id}/members"),
            json!({
                "workspaceId": foreign_ws,
                "memberId": "operator",
                "requestId": "xws-1",
                "personIds": [p1_person_id],
            }),
        ),
        (
            format!("{AUDIENCE}/people/{p1_person_id}/leave"),
            json!({
                "workspaceId": foreign_ws,
                "memberId": "operator",
                "requestId": "xws-2",
            }),
        ),
        (
            format!("{AUDIENCE}/exclusions/{excl_id}/end"),
            json!({
                "workspaceId": foreign_ws,
                "memberId": "operator",
                "requestId": "xws-3",
            }),
        ),
        (
            format!("{POLICIES}/{policy_id}/distribution/rounds"),
            json!({
                "workspaceId": foreign_ws,
                "memberId": "operator",
                "requestId": "xws-4",
                "trigger": "initial",
                "dueDays": 14,
            }),
        ),
        (
            format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}/recipients"),
            json!({
                "workspaceId": foreign_ws,
                "memberId": "operator",
                "requestId": "xws-5",
                "personIds": [p1_person_id],
            }),
        ),
        (
            format!(
                "{POLICIES}/{policy_id}/distribution/rounds/{round_id}/recipients/{r1_id}/reassign"
            ),
            json!({
                "workspaceId": foreign_ws,
                "memberId": "operator",
                "requestId": "xws-6",
                "dueOn": due_a,
            }),
        ),
        (
            format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}/remind"),
            json!({
                "workspaceId": foreign_ws,
                "memberId": "operator",
                "requestId": "xws-7",
            }),
        ),
    ] {
        let (st, res) = call(&f.app, &path, Some(&foreign_op), Some(body)).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "path={path} res={res}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn audience_and_round_post_idempotency_pagination_and_uncapped_windows() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let today_str = today.format("%Y-%m-%d").to_string();

    let _ = f.participant("p1").await;
    let _ = f.participant("p2").await;
    let _ = f.participant("p3").await;

    // 1. Exact replay and 409 request_id_reused across all 7 POST routes (353-5).
    // 1a. create_person
    let person_body = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "idem-person-1",
        "displayName": "Dana Contractor",
        "email": "dana@northwind.example",
    });
    let (s1, p_first) = call(
        &f.app,
        &format!("{AUDIENCE}/people"),
        Some(&f.operator),
        Some(person_body.clone()),
    )
    .await;
    assert_eq!(s1, StatusCode::CREATED, "{p_first}");
    let (s2, p_replay) = call(
        &f.app,
        &format!("{AUDIENCE}/people"),
        Some(&f.operator),
        Some(person_body),
    )
    .await;
    assert_eq!(s2, StatusCode::OK, "{p_replay}");
    assert_eq!(p_replay["person"]["id"], p_first["person"]["id"]);
    let (s3, p_conflict) = call(
        &f.app,
        &format!("{AUDIENCE}/people"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "idem-person-1",
            "displayName": "Different Name",
        })),
    )
    .await;
    assert_eq!(
        (s3, p_conflict["error"].as_str()),
        (StatusCode::CONFLICT, Some("request_id_reused"))
    );
    let dana_id = p_first["person"]["id"].as_str().unwrap().to_owned();

    // 1b. create_group
    let group_body = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "idem-group-1",
        "name": "Security Team",
        "memberIds": ["p1"],
    });
    let (s1, g_first) = call(
        &f.app,
        &format!("{AUDIENCE}/groups"),
        Some(&f.operator),
        Some(group_body.clone()),
    )
    .await;
    assert_eq!(s1, StatusCode::CREATED, "{g_first}");
    let (s2, g_replay) = call(
        &f.app,
        &format!("{AUDIENCE}/groups"),
        Some(&f.operator),
        Some(group_body),
    )
    .await;
    assert_eq!(s2, StatusCode::OK, "{g_replay}");
    assert_eq!(g_replay["group"]["id"], g_first["group"]["id"]);
    let (s3, g_conflict) = call(
        &f.app,
        &format!("{AUDIENCE}/groups"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "idem-group-1",
            "name": "Other Team",
            "memberIds": ["p1"],
        })),
    )
    .await;
    assert_eq!(
        (s3, g_conflict["error"].as_str()),
        (StatusCode::CONFLICT, Some("request_id_reused"))
    );
    let group_id = g_first["group"]["id"].as_str().unwrap().to_owned();

    // 1c. add_group_members
    let add_m_body = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "idem-add-m-1",
        "memberIds": ["p2"],
    });
    let (s1, am_first) = call(
        &f.app,
        &format!("{AUDIENCE}/groups/{group_id}/members"),
        Some(&f.operator),
        Some(add_m_body.clone()),
    )
    .await;
    assert_eq!(s1, StatusCode::OK, "{am_first}");
    assert_eq!(am_first["addedCount"], 1);
    let (s2, am_replay) = call(
        &f.app,
        &format!("{AUDIENCE}/groups/{group_id}/members"),
        Some(&f.operator),
        Some(add_m_body),
    )
    .await;
    assert_eq!(s2, StatusCode::OK, "{am_replay}");
    assert_eq!(am_replay["addedCount"], 1);
    let (s3, am_conflict) = call(
        &f.app,
        &format!("{AUDIENCE}/groups/{group_id}/members"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "idem-add-m-1",
            "memberIds": ["p3"],
        })),
    )
    .await;
    assert_eq!(
        (s3, am_conflict["error"].as_str()),
        (StatusCode::CONFLICT, Some("request_id_reused"))
    );

    // 1d. create_exclusion + 1e. end_exclusion
    let excl_body = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "idem-excl-1",
        "personId": dana_id,
        "reason": "Contractor scope exclusion",
    });
    let (s1, ex_first) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions"),
        Some(&f.operator),
        Some(excl_body.clone()),
    )
    .await;
    assert_eq!(s1, StatusCode::CREATED, "{ex_first}");
    let (s2, ex_replay) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions"),
        Some(&f.operator),
        Some(excl_body),
    )
    .await;
    assert_eq!(s2, StatusCode::OK, "{ex_replay}");
    assert_eq!(ex_replay["exclusion"]["id"], ex_first["exclusion"]["id"]);
    let (s3, ex_conflict) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "idem-excl-1",
            "personId": dana_id,
            "reason": "Different exclusion reason",
        })),
    )
    .await;
    assert_eq!(
        (s3, ex_conflict["error"].as_str()),
        (StatusCode::CONFLICT, Some("request_id_reused"))
    );
    let excl_id = ex_first["exclusion"]["id"].as_str().unwrap().to_owned();

    let end_excl_body = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "idem-end-excl-1",
    });
    let (s1, ee_first) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions/{excl_id}/end"),
        Some(&f.operator),
        Some(end_excl_body.clone()),
    )
    .await;
    assert_eq!(s1, StatusCode::OK, "{ee_first}");
    let (s2, ee_replay) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions/{excl_id}/end"),
        Some(&f.operator),
        Some(end_excl_body),
    )
    .await;
    assert_eq!(s2, StatusCode::OK, "{ee_replay}");
    assert_eq!(ee_replay["exclusion"]["id"], ee_first["exclusion"]["id"]);
    let (s_ex2, ex2) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "idem-excl-2",
            "personId": dana_id,
            "reason": "Second exclusion for end conflict check",
        })),
    )
    .await;
    assert_eq!(s_ex2, StatusCode::CREATED, "{ex2}");
    let excl_2_id = ex2["exclusion"]["id"].as_str().unwrap().to_owned();
    let (s3, ee_conflict) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions/{excl_2_id}/end"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "idem-end-excl-1",
        })),
    )
    .await;
    assert_eq!(
        (s3, ee_conflict["error"].as_str()),
        (StatusCode::CONFLICT, Some("request_id_reused"))
    );

    // 1f. mark_person_left
    let leave_body = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "idem-leave-1",
        "leftOn": today_str,
        "reason": "Contract ended",
    });
    let (s1, lv_first) = call(
        &f.app,
        &format!("{AUDIENCE}/people/{dana_id}/leave"),
        Some(&f.operator),
        Some(leave_body.clone()),
    )
    .await;
    assert_eq!(s1, StatusCode::OK, "{lv_first}");
    let (s2, lv_replay) = call(
        &f.app,
        &format!("{AUDIENCE}/people/{dana_id}/leave"),
        Some(&f.operator),
        Some(leave_body),
    )
    .await;
    assert_eq!(s2, StatusCode::OK, "{lv_replay}");
    assert_eq!(lv_replay["person"]["id"], lv_first["person"]["id"]);
    let (s3, lv_conflict) = call(
        &f.app,
        &format!("{AUDIENCE}/people/{dana_id}/leave"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "idem-leave-1",
            "leftOn": today_str,
            "reason": "Different leave reason",
        })),
    )
    .await;
    assert_eq!(
        (s3, lv_conflict["error"].as_str()),
        (StatusCode::CONFLICT, Some("request_id_reused"))
    );

    // 1g. add_round_recipients + 2. Uncapped dueDays / renewalIntervalMonths & 0-day fallback (353-26).
    let (policy_id, _) = f
        .publish_v1("idem-pol", "Data Retention Policy", "Retention policy v1.")
        .await;

    let (status, wide_settings) = call_method(
        &f.app,
        Method::PUT,
        &format!("{POLICIES}/{policy_id}/distribution/settings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "wide-settings",
            "dueDays": 400,
            "renewalIntervalMonths": 72,
            "groupIds": [group_id],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{wide_settings}");
    assert_eq!(wide_settings["settings"]["dueDays"], 400);
    assert_eq!(wide_settings["settings"]["renewalIntervalMonths"], 72);

    let (status, overflow_due) = call_method(
        &f.app,
        Method::PUT,
        &format!("{POLICIES}/{policy_id}/distribution/settings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "overflow-due",
            "dueDays": i32::MAX,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{overflow_due}");

    let (status, overflow_ren) = call_method(
        &f.app,
        Method::PUT,
        &format!("{POLICIES}/{policy_id}/distribution/settings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "overflow-ren",
            "renewalIntervalMonths": i32::MAX,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{overflow_ren}");

    // Clear saved dueDays, issue a same-day (0-day) round (`dueOn = today`), and verify material
    // auto-reissue preserves `dueOn == today` with `dueDays: null` (353-26).
    let (status, _) = call_method(
        &f.app,
        Method::PUT,
        &format!("{POLICIES}/{policy_id}/distribution/settings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "clear-due-days",
            "dueDays": null,
            "renewalIntervalMonths": null,
            "groupIds": [group_id],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, r1) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "same-day-r1",
            "trigger": "initial",
            "groupIds": [group_id],
            "dueOn": today_str,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r1}");
    assert_eq!(r1["round"]["dueOn"], today_str);
    assert!(r1["round"]["dueDays"].is_null());

    let _ = f
        .publish_revision(RevisionSpec {
            policy_id: &policy_id,
            expected_revision: 1,
            req: "same-day-v2",
            title: "Data Retention Policy",
            content: "Retention policy v2 material update.",
            change_class: "material",
            change_reason: Some("Updated retention rules"),
            effective_from: Some(&today_str),
        })
        .await;
    let (status, after_v2) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after_v2}");
    let r2_id = after_v2["latestOpenRoundId"].as_str().unwrap().to_owned();
    assert_eq!(after_v2["rounds"][0]["dueOn"], today_str);
    assert!(after_v2["rounds"][0]["dueDays"].is_null());

    let add_rec_body = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "idem-add-rec-1",
        "memberIds": ["p3"],
    });
    let (s1, ar_first) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{r2_id}/recipients"),
        Some(&f.operator),
        Some(add_rec_body.clone()),
    )
    .await;
    assert_eq!(s1, StatusCode::OK, "{ar_first}");
    assert_eq!(ar_first["counts"]["requiredTotal"], 3);
    let (s2, ar_replay) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{r2_id}/recipients"),
        Some(&f.operator),
        Some(add_rec_body),
    )
    .await;
    assert_eq!(s2, StatusCode::OK, "{ar_replay}");
    assert_eq!(ar_replay["counts"]["requiredTotal"], 3);
    let (s3, ar_conflict) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{r2_id}/recipients"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "idem-add-rec-1",
            "memberIds": ["p1"],
        })),
    )
    .await;
    assert_eq!(
        (s3, ar_conflict["error"].as_str()),
        (StatusCode::CONFLICT, Some("request_id_reused"))
    );

    // 3. snapshot_history cursor pagination reaches `round_issued` and `joiner_added` past >30
    // events (353-7).
    let r2_id_i64: i64 = r2_id.parse().unwrap();
    sqlx::query(
        "INSERT INTO policy_distribution_events
             (workspace_id, round_id, kind, detail, actor_member_id)
         VALUES ($1, $2, 'joiner_added', 'Joiner propagated', 'operator')",
    )
    .bind(&f.workspace)
    .bind(r2_id_i64)
    .execute(&f.pool)
    .await
    .unwrap();
    for idx in 1..=35 {
        sqlx::query(
            "INSERT INTO policy_distribution_events
                 (workspace_id, round_id, kind, detail, actor_member_id)
             VALUES ($1, $2, 'recipient_reminded', $3, 'operator')",
        )
        .bind(&f.workspace)
        .bind(r2_id_i64)
        .bind(format!("Reminder {idx}"))
        .execute(&f.pool)
        .await
        .unwrap();
    }

    let (status, hist_p1) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{r2_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hist_p1}");
    assert_eq!(hist_p1["snapshotHistory"].as_array().unwrap().len(), 30);
    assert!(hist_p1["snapshotHistoryTotal"].as_i64().unwrap() >= 37);
    let hist_cursor = hist_p1["nextHistoryBefore"].as_str().unwrap().to_owned();

    let (status, hist_p2) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{r2_id}?historyBefore={hist_cursor}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hist_p2}");
    let p2_kinds: Vec<&str> = hist_p2["snapshotHistory"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert!(p2_kinds.contains(&"joiner_added"), "{p2_kinds:?}");
    assert!(p2_kinds.contains(&"round_issued"), "{p2_kinds:?}");
    assert!(hist_p2["nextHistoryBefore"].is_null());

    // 4. Cursor pagination (`before` / `nextBefore`) on list_groups, list_exclusions, and
    // get_overview rounds, preserving latestOpenRoundId/latestOpenCounts on page 2 (353-27).
    for idx in 1..=31 {
        sqlx::query(
            "INSERT INTO policy_audience_groups (workspace_id, name, created_by_member_id)
             VALUES ($1, $2, 'operator')",
        )
        .bind(&f.workspace)
        .bind(format!("Paged Group {idx:02}"))
        .execute(&f.pool)
        .await
        .unwrap();
    }
    let (status, grp_p1) = call(
        &f.app,
        &format!("{AUDIENCE}/groups"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{grp_p1}");
    assert_eq!(grp_p1["groups"].as_array().unwrap().len(), 30);
    let grp_cursor = grp_p1["nextBefore"].as_str().unwrap().to_owned();
    let (status, grp_p2) = call(
        &f.app,
        &format!("{AUDIENCE}/groups?before={grp_cursor}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{grp_p2}");
    assert_eq!(grp_p2["groups"].as_array().unwrap().len(), 2);
    assert!(grp_p2["nextBefore"].is_null());

    // We already created 2 exclusions above (excl_1 + excl_2); insert 30 more so total is 32.
    let dana_i64: i64 = dana_id.parse().unwrap();
    for idx in 1..=30 {
        sqlx::query(
            "INSERT INTO policy_directory_exclusions
                 (workspace_id, person_id, reason, excluded_by_member_id, ended_at, ended_by_member_id)
             VALUES ($1, $2, $3, 'operator', statement_timestamp(), 'operator')",
        )
        .bind(&f.workspace)
        .bind(dana_i64)
        .bind(format!("Ended exclusion {idx:02}"))
        .execute(&f.pool)
        .await
        .unwrap();
    }
    let (status, excl_p1) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{excl_p1}");
    assert_eq!(excl_p1["exclusions"].as_array().unwrap().len(), 30);
    let excl_cursor = excl_p1["nextBefore"].as_str().unwrap().to_owned();
    let (status, excl_p2) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions?before={excl_cursor}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{excl_p2}");
    assert_eq!(excl_p2["exclusions"].as_array().unwrap().len(), 2);
    assert!(excl_p2["nextBefore"].is_null());

    let digest_hex: String = sqlx::query_scalar(
        "SELECT revision_digest FROM policy_distribution_rounds
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(r2_id_i64)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let policy_i64: i64 = policy_id.parse().unwrap();
    for rn in 3..=32 {
        sqlx::query(
            "INSERT INTO policy_distribution_rounds
                 (workspace_id, policy_id, revision, round_number, trigger, revision_digest,
                  due_on, issued_by_member_id, request_id, closed_at)
             VALUES ($1, $2, 2, $3, 'reissue', $4, $5, 'operator', $6, statement_timestamp())",
        )
        .bind(&f.workspace)
        .bind(policy_i64)
        .bind(rn)
        .bind(&digest_hex)
        .bind(today)
        .bind(format!("paged-round-{rn}"))
        .execute(&f.pool)
        .await
        .unwrap();
    }
    let (status, ov_p1) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ov_p1}");
    assert_eq!(ov_p1["rounds"].as_array().unwrap().len(), 30);
    assert_eq!(ov_p1["latestOpenRoundId"], r2_id);
    assert_eq!(ov_p1["latestOpenCounts"]["requiredTotal"], 3);
    let ov_cursor = ov_p1["nextBefore"].as_str().unwrap().to_owned();

    let (status, ov_p2) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution?before={ov_cursor}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ov_p2}");
    assert_eq!(ov_p2["rounds"].as_array().unwrap().len(), 2);
    assert!(ov_p2["nextBefore"].is_null());
    assert_eq!(ov_p2["latestOpenRoundId"], r2_id);
    assert_eq!(ov_p2["latestOpenCounts"]["requiredTotal"], 3);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn concurrent_identical_double_submits_replay_200_on_audience_create_routes() {
    let f = Fixture::new().await;
    let _ = f.participant("cp1").await;
    let (policy_id, _) = f
        .publish_v1("conc-pol", "Concurrency Policy", "Policy text.")
        .await;
    let people_path = format!("{AUDIENCE}/people");
    let groups_path = format!("{AUDIENCE}/groups");
    let exclusions_path = format!("{AUDIENCE}/exclusions");

    // 1. Concurrent identical create_person with externalRef: null (same requestId) -> {201, 200}.
    for i in 0..8 {
        let req_id = format!("conc-person-null-{i}");
        let name = format!("Concurrent Person Null {i}");
        let body = json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": req_id,
            "displayName": name,
            "email": format!("cnull{i}@northwind.example"),
        });
        let ((s1, b1), (s2, b2)) = tokio::join!(
            call(&f.app, &people_path, Some(&f.operator), Some(body.clone())),
            call(&f.app, &people_path, Some(&f.operator), Some(body)),
        );
        let mut statuses = [s1, s2];
        statuses.sort();
        assert_eq!(
            statuses,
            [StatusCode::OK, StatusCode::CREATED],
            "iter {i}: ({s1}, {b1}) vs ({s2}, {b2})"
        );
        assert_eq!(b1["person"], b2["person"]);

        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM policy_directory_people
             WHERE workspace_id = $1 AND display_name = $2",
        )
        .bind(&f.workspace)
        .bind(&name)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!(count, 1);
    }
    let (status, conflict) = call(
        &f.app,
        &people_path,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "conc-person-null-0",
            "displayName": "Different Person Name",
        })),
    )
    .await;
    assert_eq!(
        (status, conflict["error"].as_str()),
        (StatusCode::CONFLICT, Some("request_id_reused"))
    );

    // 2. Concurrent identical create_person with non-null externalRef -> {201, 200}.
    for i in 0..8 {
        let req_id = format!("conc-person-ext-{i}");
        let body = json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": req_id,
            "displayName": format!("Concurrent Person Ext {i}"),
            "externalRef": format!("hr-ext-{i}"),
        });
        let ((s1, b1), (s2, b2)) = tokio::join!(
            call(&f.app, &people_path, Some(&f.operator), Some(body.clone())),
            call(&f.app, &people_path, Some(&f.operator), Some(body)),
        );
        let mut statuses = [s1, s2];
        statuses.sort();
        assert_eq!(
            statuses,
            [StatusCode::OK, StatusCode::CREATED],
            "iter {i}: ({s1}, {b1}) vs ({s2}, {b2})"
        );
        assert_eq!(b1["person"]["id"], b2["person"]["id"]);
    }

    // 3. Concurrent identical create_group -> {201, 200}, different payload -> 409 request_id_reused.
    for i in 0..8 {
        let req_id = format!("conc-group-{i}");
        let body = json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": req_id,
            "name": format!("Concurrent Group {i}"),
            "memberIds": ["cp1"],
        });
        let ((s1, b1), (s2, b2)) = tokio::join!(
            call(&f.app, &groups_path, Some(&f.operator), Some(body.clone())),
            call(&f.app, &groups_path, Some(&f.operator), Some(body)),
        );
        let mut statuses = [s1, s2];
        statuses.sort();
        assert_eq!(
            statuses,
            [StatusCode::OK, StatusCode::CREATED],
            "iter {i}: ({s1}, {b1}) vs ({s2}, {b2})"
        );
        assert_eq!(b1["group"]["id"], b2["group"]["id"]);
    }
    let (status, conflict) = call(
        &f.app,
        &groups_path,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "conc-group-0",
            "name": "Different Group Name",
            "memberIds": ["cp1"],
        })),
    )
    .await;
    assert_eq!(
        (status, conflict["error"].as_str()),
        (StatusCode::CONFLICT, Some("request_id_reused"))
    );

    // 4. Concurrent identical create_exclusion (both policy-scoped and workspace-scoped) -> {201, 200}.
    let mut excl_people = Vec::new();
    for i in 0..8 {
        let person = f
            .create_directory_person(&format!("conc-ep-{i}"), &format!("Excl Target {i}"), None)
            .await;
        excl_people.push(person["id"].as_str().unwrap().to_owned());
    }
    let (status, _) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "conc-round",
            "trigger": "initial",
            "personIds": excl_people,
            "dueDays": 14,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    for (i, pid) in excl_people.iter().enumerate() {
        let req_id = format!("conc-excl-{i}");
        let mut body = json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": req_id,
            "personId": pid,
            "reason": format!("Concurrent leave {i}"),
        });
        if i % 2 == 0 {
            body["policyId"] = json!(policy_id);
        }
        let ((s1, b1), (s2, b2)) = tokio::join!(
            call(
                &f.app,
                &exclusions_path,
                Some(&f.operator),
                Some(body.clone()),
            ),
            call(&f.app, &exclusions_path, Some(&f.operator), Some(body)),
        );
        let mut statuses = [s1, s2];
        statuses.sort();
        assert_eq!(
            statuses,
            [StatusCode::OK, StatusCode::CREATED],
            "iter {i}: ({s1}, {b1}) vs ({s2}, {b2})"
        );
        assert_eq!(b1["exclusion"]["id"], b2["exclusion"]["id"]);
        assert_eq!(b1["affectedRecipientsCount"], 1);
        assert_eq!(b2["affectedRecipientsCount"], 1);
    }
    let (status, conflict) = call(
        &f.app,
        &exclusions_path,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "conc-excl-0",
            "personId": excl_people[0],
            "policyId": policy_id,
            "reason": "Different reason",
        })),
    )
    .await;
    assert_eq!(
        (status, conflict["error"].as_str()),
        (StatusCode::CONFLICT, Some("request_id_reused"))
    );

    // 5. Concurrent DIFFERENT requestIds excluding the same person on the same policy ->
    // {201 Created, 409 policy_exclusion_already_active}.
    for i in 0..6 {
        let target = f
            .create_directory_person(&format!("conc-dup-p-{i}"), &format!("Dup Excl {i}"), None)
            .await;
        let target_id = target["id"].as_str().unwrap().to_owned();
        let body_a = json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": format!("conc-dup-a-{i}"),
            "personId": target_id,
            "policyId": policy_id,
            "reason": "First concurrent exclusion",
        });
        let body_b = json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": format!("conc-dup-b-{i}"),
            "personId": target_id,
            "policyId": policy_id,
            "reason": "Second concurrent exclusion",
        });
        let ((s1, b1), (s2, b2)) = tokio::join!(
            call(&f.app, &exclusions_path, Some(&f.operator), Some(body_a)),
            call(&f.app, &exclusions_path, Some(&f.operator), Some(body_b)),
        );
        let pairs = [(s1, b1), (s2, b2)];
        let created = pairs
            .iter()
            .filter(|(s, _)| *s == StatusCode::CREATED)
            .count();
        let dup_conflicts = pairs
            .iter()
            .filter(|(s, b)| {
                *s == StatusCode::CONFLICT
                    && b["error"].as_str() == Some("policy_exclusion_already_active")
            })
            .count();
        assert_eq!((created, dup_conflicts), (1, 1), "iter {i}: {pairs:?}");
    }
}
