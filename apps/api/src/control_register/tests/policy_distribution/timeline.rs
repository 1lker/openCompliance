use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn policy_timeline_point_in_time_and_period_and_dated_roster_accuracy() {
    let f = Fixture::new().await;
    let (policy_id, _) = f
        .publish_v1(
            "tl",
            "Password & Authentication Policy",
            "Version 1: 12-character minimum with MFA.",
        )
        .await;
    let policy_id_i64 = policy_id.parse::<i64>().unwrap();

    let p_early_cookie = f.participant("p-early").await;
    f.set_profile("p-early", "Alice Early", Some("alice@example.test"))
        .await;
    let p_late_cookie = f.participant("p-late").await;
    f.set_profile("p-late", "Bob Late", Some("bob@example.test"))
        .await;
    let _ = f.participant("p-joiner").await;
    f.set_profile("p-joiner", "Cara Joiner", Some("cara@example.test"))
        .await;
    let _ = f.participant("p-excl").await;
    f.set_profile("p-excl", "Dana Excluded", Some("dana@example.test"))
        .await;
    let p_legacy_cookie = f.participant("p-legacy").await;
    f.set_profile("p-legacy", "Evan Legacy", Some("evan@example.test"))
        .await;

    // Exclude p-excl before issuing the round, then lift the exclusion after the round so we test
    // that point-in-time roster queries honor historical exclusion intervals.
    let (status, excl) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "excl-hist",
            "targetMemberId": "p-excl",
            "policyId": policy_id,
            "reason": "Medical leave in March",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{excl}");
    let excl_id = excl["exclusion"]["id"].as_str().unwrap().to_owned();

    let (status, round) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "round-hist",
            "trigger": "initial",
            "memberIds": ["p-early", "p-late", "p-joiner", "p-excl"],
            "dueDays": 30,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round}");
    let round_id = round["round"]["id"]
        .as_str()
        .unwrap()
        .parse::<i64>()
        .unwrap();

    // Legacy pre-0165 direct assignment (round_id IS NULL) for p-legacy on revision 1.
    let (status, legacy_assign) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/acknowledgements"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "legacy-assign",
            "recipientMemberId": "p-legacy",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{legacy_assign}");
    let legacy_aid = legacy_assign["assignment"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Record real acknowledgements for p-early, p-late, and p-legacy while v1 is in force.
    let p_early_aid = find_recipient(&round, |r| r["memberId"] == "p-early")["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();
    let p_late_aid = find_recipient(&round, |r| r["memberId"] == "p-late")["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();
    let _ = f
        .acknowledge_as(&p_early_cookie, "p-early", &p_early_aid, "ack-early")
        .await;
    let _ = f
        .acknowledge_as(&p_late_cookie, "p-late", &p_late_aid, "ack-late")
        .await;
    let _ = f
        .acknowledge_as(&p_legacy_cookie, "p-legacy", &legacy_aid, "ack-legacy")
        .await;

    // Lift p-excl's exclusion (in April in our timeline).
    let (status, lifted) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions/{excl_id}/end"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "lift-excl-hist",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{lifted}");

    // Publish v2 so timeline has v1 (effective 2026-01-01, superseded 2026-04-01) and v2 (effective 2026-04-01).
    f.publish_revision(RevisionSpec {
        policy_id: &policy_id,
        expected_revision: 1,
        req: "tl-v2",
        title: "Password & Authentication Policy",
        content: "Version 2: passkeys required for administrative access.",
        change_class: "material",
        change_reason: None,
        effective_from: None,
    })
    .await;

    // Backdate publications, round, recipient additions, acknowledgements, exclusion interval, and legacy row.
    sqlx::query(
        "UPDATE program_policy_publications SET effective_from = '2026-01-01'
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 1",
    )
    .bind(&f.workspace)
    .bind(policy_id_i64)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE program_policy_publications SET effective_from = '2026-04-01'
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 2",
    )
    .bind(&f.workspace)
    .bind(policy_id_i64)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = '2026-01-05T09:00:00Z', due_on = '2026-02-01'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(round_id)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET added_at = '2026-01-05T09:00:00Z', due_on = '2026-02-01'
         WHERE workspace_id = $1 AND round_id = $2",
    )
    .bind(&f.workspace)
    .bind(round_id)
    .execute(&f.pool)
    .await
    .unwrap();
    // p-joiner joined AFTER 2026-03-15.
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET added_at = '2026-03-18T12:00:00Z'
         WHERE workspace_id = $1 AND round_id = $2 AND member_id = 'p-joiner'",
    )
    .bind(&f.workspace)
    .bind(round_id)
    .execute(&f.pool)
    .await
    .unwrap();
    // p-early acknowledged BEFORE 2026-03-15; p-late acknowledged AFTER 2026-03-15.
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET acknowledged_at = '2026-01-20T12:00:00Z'
         WHERE workspace_id = $1 AND round_id = $2 AND member_id = 'p-early'",
    )
    .bind(&f.workspace)
    .bind(round_id)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET acknowledged_at = '2026-03-20T12:00:00Z'
         WHERE workspace_id = $1 AND round_id = $2 AND member_id = 'p-late'",
    )
    .bind(&f.workspace)
    .bind(round_id)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_directory_exclusions
         SET excluded_at = '2026-02-10T00:00:00Z', ended_at = '2026-04-05T00:00:00Z'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(excl_id.parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_acknowledgement_assignments
         SET assigned_at = '2026-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(legacy_aid.parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_acknowledgements
         SET acknowledged_at = '2026-01-03T00:00:00Z'
         WHERE workspace_id = $1 AND assignment_id = $2",
    )
    .bind(&f.workspace)
    .bind(legacy_aid.parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();

    // 1. Timeline point-in-time & operating-period queries.
    let (status, tl_mar) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/timeline?asOf=2026-03-15"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tl_mar}");
    assert_eq!(tl_mar["inForceRevisions"], json!([1]));
    assert_eq!(tl_mar["versions"][0]["effectiveFrom"], "2026-01-01");
    assert_eq!(tl_mar["versions"][0]["supersededOn"], "2026-04-01");
    assert_eq!(tl_mar["versions"][0]["inForceForQuery"], true);
    assert_eq!(tl_mar["versions"][1]["inForceForQuery"], false);
    assert_eq!(tl_mar["versions"][0]["approval"]["decision"], "approved");

    let (status, tl_apr) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/timeline?asOf=2026-04-01"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tl_apr}");
    assert_eq!(tl_apr["inForceRevisions"], json!([2]));
    assert!(tl_apr["versions"][1]["supersededOn"].is_null());

    let (status, tl_period) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/timeline?from=2026-01-01&to=2026-06-30"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tl_period}");
    assert_eq!(tl_period["inForceRevisions"], json!([1, 2]));

    // 2a. Before Round 1 existed (2026-01-04), no round governs rev 1, so legacy round_id IS NULL
    // assignments appear with roundId = null and export filename omits `-round-` (353-42, 353-52).
    let (status, pre_round_roster) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf=2026-01-04"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pre_round_roster}");
    assert!(pre_round_roster["roundId"].is_null(), "{pre_round_roster}");
    assert!(
        pre_round_roster["roundNumber"].is_null(),
        "{pre_round_roster}"
    );
    assert_eq!(
        pre_round_roster["counts"],
        json!({
            "total": 1,
            "requiredTotal": 1,
            "acknowledged": 1,
            "pending": 0,
            "overdue": 0,
            "excluded": 0,
            "notRequired": 0,
        })
    );
    let pre_round_rows = pre_round_roster["rows"].as_array().unwrap();
    assert_eq!(pre_round_rows.len(), 1);
    assert_eq!(pre_round_rows[0]["memberId"], "p-legacy");
    assert_eq!(pre_round_rows[0]["state"], "acknowledged");
    assert!(pre_round_rows[0]["dueOn"].is_null());

    let (status, leg_headers, _) = call_raw(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster/export?asOf=2026-01-04&format=csv"),
        Some(&f.operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        leg_headers[header::CONTENT_DISPOSITION],
        format!(
            "attachment; filename=\"policy-{policy_id}-r1-roster-2026-01-04.csv\"; filename*=UTF-8''policy-{policy_id}-r1-roster-2026-01-04.csv"
        )
    );

    // 2b. Point-in-time roster as of 2026-03-15 (governed by Round 1): omitted and explicit
    // roundId return identical rows, counts, and rosterDigest without merging legacy rows (353-42).
    let (status, roster) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf=2026-03-15"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{roster}");
    assert_eq!(roster["roundId"], round_id.to_string());
    assert_eq!(roster["roundNumber"], 1);
    assert_eq!(
        roster["counts"],
        json!({
            "total": 3,
            "requiredTotal": 2,
            "acknowledged": 1,
            "pending": 0,
            "overdue": 1,
            "excluded": 1,
            "notRequired": 0,
        })
    );
    let rows = roster["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    // Joiner added on 2026-03-18 MUST NOT appear as of 2026-03-15, nor does legacy p-legacy once
    // Round 1 governs the date.
    assert!(
        !rows.iter().any(|r| r["memberId"] == "p-joiner"),
        "post-cutoff joiner leaked into roster: {roster}"
    );
    assert!(
        !rows.iter().any(|r| r["memberId"] == "p-legacy"),
        "legacy row merged into governed round: {roster}"
    );
    let early = rows.iter().find(|r| r["memberId"] == "p-early").unwrap();
    assert_eq!(early["state"], "acknowledged");
    assert!(early["acknowledgedAt"].is_string());
    assert!(early["revisionDigest"].is_string());

    // Person who acknowledged on 2026-03-20 MUST appear not yet acknowledged (overdue) on 2026-03-15.
    let late = rows.iter().find(|r| r["memberId"] == "p-late").unwrap();
    assert_eq!(late["state"], "overdue");
    assert!(late["acknowledgedAt"].is_null());
    assert!(late["revisionDigest"].is_null());

    // Person excluded during March stays excluded on 2026-03-15 even though exclusion ended in April.
    let excluded = rows.iter().find(|r| r["memberId"] == "p-excl").unwrap();
    assert_eq!(excluded["state"], "excluded");
    assert_eq!(excluded["reason"], "Medical leave in March");

    // Explicit roundId produces identical rows, counts, and rosterDigest as omitted roundId.
    let (status, explicit_roster) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf=2026-03-15&roundId={round_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{explicit_roster}");
    assert_eq!(explicit_roster["counts"], roster["counts"]);
    assert_eq!(explicit_roster["rows"], roster["rows"]);
    assert_eq!(explicit_roster["rosterDigest"], roster["rosterDigest"]);

    // Refuses asOf earlier than effective_from.
    let (status, bad_as_of) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf=2025-12-31"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_as_of}");

    // Deterministic JSON and CSV roster exports match rosterDigest and include `-round-1` (353-52).
    let expected_digest = roster["rosterDigest"].as_str().unwrap();
    let (status, json_headers, json_bytes) = call_raw(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster/export?asOf=2026-03-15&format=json"),
        Some(&f.operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        json_headers[header::CONTENT_DISPOSITION],
        format!(
            "attachment; filename=\"policy-{policy_id}-r1-roster-2026-03-15-round-1.json\"; filename*=UTF-8''policy-{policy_id}-r1-roster-2026-03-15-round-1.json"
        )
    );
    let exported_json: Value = serde_json::from_slice(&json_bytes).unwrap();
    assert_eq!(exported_json["rosterDigest"], expected_digest);
    assert_eq!(exported_json["counts"], roster["counts"]);

    let (status, csv_headers, csv_bytes) = call_raw(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster/export?asOf=2026-03-15&format=csv"),
        Some(&f.operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        csv_headers[header::CONTENT_DISPOSITION],
        format!(
            "attachment; filename=\"policy-{policy_id}-r1-roster-2026-03-15-round-1.csv\"; filename*=UTF-8''policy-{policy_id}-r1-roster-2026-03-15-round-1.csv"
        )
    );
    let csv_text = String::from_utf8(csv_bytes).unwrap();
    assert!(csv_text.contains(expected_digest), "{csv_text}");
    assert!(!csv_text.contains("Cara Joiner"), "{csv_text}");

    // Querying after 2026-04-05 reflects the joiner, late acknowledgement, and lifted exclusion.
    let (status, later_roster) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf=2026-04-10"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{later_roster}");
    let later_rows = later_roster["rows"].as_array().unwrap();
    assert_eq!(later_rows.len(), 4);
    assert_eq!(
        later_rows
            .iter()
            .find(|r| r["memberId"] == "p-late")
            .unwrap()["state"],
        "acknowledged"
    );
    assert!(later_rows.iter().any(|r| r["memberId"] == "p-joiner"));
    assert_eq!(
        later_rows
            .iter()
            .find(|r| r["memberId"] == "p-excl")
            .unwrap()["state"],
        "overdue"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn dated_roster_legacy_exclusions_zero_day_refusal_and_closed_round_overdue_cap() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;

    let _ = f.participant("evan").await;
    f.set_profile("evan", "Evan Legacy", Some("evan@northwind.example"))
        .await;

    // 1. Legacy round_id IS NULL assignment respects historical policy_directory_exclusions (353-6).
    let (legacy_policy, _) = f
        .publish_v1("leg-pol", "Legacy Policy", "Legacy body text.")
        .await;
    let legacy_pid: i64 = legacy_policy.parse().unwrap();
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 1",
    )
    .bind(&f.workspace)
    .bind(legacy_pid)
    .bind(today - Days::new(20))
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, assigned) = call(
        &f.app,
        &format!("{POLICIES}/{legacy_policy}/revisions/1/acknowledgements"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "leg-assign-evan",
            "recipientMemberId": "evan",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{assigned}");
    let legacy_aid: i64 = assigned["assignment"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    sqlx::query(
        "UPDATE policy_acknowledgement_assignments
         SET assigned_at = statement_timestamp() - interval '15 days'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(legacy_aid)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, _) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "leg-sync",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let evan_person_id: i64 = sqlx::query_scalar(
        "SELECT id FROM policy_directory_people
         WHERE workspace_id = $1 AND member_id = 'evan'",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO policy_directory_exclusions
             (workspace_id, person_id, policy_id, reason, excluded_at, excluded_by_member_id,
              ended_at, ended_by_member_id)
         VALUES ($1, $2, $3, 'Medical leave',
                 statement_timestamp() - interval '10 days', 'operator',
                 statement_timestamp() - interval '5 days', 'operator')",
    )
    .bind(&f.workspace)
    .bind(evan_person_id)
    .bind(legacy_pid)
    .execute(&f.pool)
    .await
    .unwrap();

    let during_excl = (today - Days::new(7)).format("%Y-%m-%d").to_string();
    let (status, roster_excl) = call(
        &f.app,
        &format!("{POLICIES}/{legacy_policy}/revisions/1/roster?asOf={during_excl}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{roster_excl}");
    assert_eq!(roster_excl["counts"]["excluded"], 1);
    assert_eq!(roster_excl["counts"]["requiredTotal"], 0);
    assert_eq!(roster_excl["rows"][0]["state"], "excluded");
    assert_eq!(roster_excl["rows"][0]["reason"], "Medical leave");

    let after_excl = (today - Days::new(3)).format("%Y-%m-%d").to_string();
    let (status, roster_after) = call(
        &f.app,
        &format!("{POLICIES}/{legacy_policy}/revisions/1/roster?asOf={after_excl}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{roster_after}");
    assert_eq!(roster_after["counts"]["excluded"], 0);
    assert_eq!(roster_after["counts"]["pending"], 1);
    assert_eq!(roster_after["counts"]["requiredTotal"], 1);
    assert_eq!(roster_after["rows"][0]["state"], "pending");

    // 2. Zero-day revision (effective_from == superseded_on) refused consistently across timeline
    // and roster (353-6).
    let same_day = today - Days::new(10);
    let same_day_str = same_day.format("%Y-%m-%d").to_string();
    let (zero_pol, _) = f
        .publish_v1("zd-v1", "Zero Day Policy", "Superseded same day.")
        .await;
    let _ = f
        .publish_revision(RevisionSpec {
            policy_id: &zero_pol,
            expected_revision: 1,
            req: "zd-v2",
            title: "Zero Day Policy",
            content: "Replacement effective same day.",
            change_class: "material",
            change_reason: Some("Immediate replacement"),
            effective_from: None,
        })
        .await;
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2",
    )
    .bind(&f.workspace)
    .bind(zero_pol.parse::<i64>().unwrap())
    .bind(same_day)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, tl) = call(
        &f.app,
        &format!("{POLICIES}/{zero_pol}/timeline?asOf={same_day_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tl}");
    assert_eq!(tl["inForceRevisions"], json!([2]), "{tl}");

    let (status, zd_roster) = call(
        &f.app,
        &format!("{POLICIES}/{zero_pol}/revisions/1/roster?asOf={same_day_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{zd_roster}");
    assert_eq!(zd_roster["error"], "policy_revision_not_in_force");

    // 3. Round closed before due_on reports `pending` (not `overdue`) consistently in both live
    // round export and dated roster?asOf=<after due_on>&roundId=<r1> (353-28).
    let (cap_pol, _) = f
        .publish_v1("cap-v1", "Closed Round Policy", "Policy v1.")
        .await;
    let cap_pid: i64 = cap_pol.parse().unwrap();
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 1",
    )
    .bind(&f.workspace)
    .bind(cap_pid)
    .bind(today - Days::new(20))
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, cap_r1) = call(
        &f.app,
        &format!("{POLICIES}/{cap_pol}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "cap-r1",
            "trigger": "initial",
            "memberIds": ["evan"],
            "dueDays": 15,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{cap_r1}");
    let cap_r1_id = cap_r1["round"]["id"].as_str().unwrap().to_owned();
    let cap_r1_i64: i64 = cap_r1_id.parse().unwrap();

    // Round issued 20 days ago, due 5 days ago, closed 10 days ago (5 days BEFORE due_on!).
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = statement_timestamp() - interval '20 days',
             due_on = $3,
             closed_at = statement_timestamp() - interval '10 days'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(cap_r1_i64)
    .bind(today - Days::new(5))
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET added_at = statement_timestamp() - interval '20 days',
             due_on = $3
         WHERE workspace_id = $1 AND round_id = $2",
    )
    .bind(&f.workspace)
    .bind(cap_r1_i64)
    .bind(today - Days::new(5))
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, _, live_bytes) = call_raw(
        &f.app,
        &format!("{POLICIES}/{cap_pol}/distribution/rounds/{cap_r1_id}/export?format=json"),
        Some(&f.operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let live_json: Value = serde_json::from_slice(&live_bytes).unwrap();
    assert_eq!(live_json["rows"][0]["state"], "pending", "{live_json}");
    assert_eq!(live_json["counts"]["overdue"], 0);

    let after_due = (today - Days::new(2)).format("%Y-%m-%d").to_string();
    let (status, dated_closed) = call(
        &f.app,
        &format!("{POLICIES}/{cap_pol}/revisions/1/roster?asOf={after_due}&roundId={cap_r1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dated_closed}");
    assert_eq!(
        dated_closed["rows"][0]["state"], "pending",
        "{dated_closed}"
    );
    assert_eq!(dated_closed["counts"]["overdue"], 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn multi_round_closed_round_cutoff_departure_history_and_rejoiner_reenrollment() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let today_str = today.format("%Y-%m-%d").to_string();
    let eff_day = today - Days::new(60);
    let r1_due = today - Days::new(36);
    let r2_due = today - Days::new(16);
    let mid_day = today - Days::new(10);
    let mid_day_str = mid_day.format("%Y-%m-%d").to_string();
    let r2_due_str = r2_due.format("%Y-%m-%d").to_string();

    let alice_cookie = f.participant("alice").await;
    let _bob_initial_cookie = f.participant("bob").await;
    let _cara_cookie = f.participant("cara").await;
    let _dave_initial_cookie = f.participant("dave").await;
    let _eve_cookie = f.participant("eve").await;
    let _frank_cookie = f.participant("frank").await;
    let _gina_initial_cookie = f.participant("gina").await;
    for (id, name, email) in [
        ("alice", "Alice Acked", "alice@northwind.example"),
        ("bob", "Bob Rejoiner", "bob@northwind.example"),
        ("cara", "Cara Excluded", "cara@northwind.example"),
        ("dave", "Dave Direct", "dave@northwind.example"),
        ("eve", "Eve Reassigned", "eve@northwind.example"),
        ("frank", "Frank Replacement", "frank@northwind.example"),
        ("gina", "Gina GroupReopen", "gina@northwind.example"),
    ] {
        f.set_profile(id, name, Some(email)).await;
    }

    let group = f
        .create_group(
            "mr-eng",
            "Engineering",
            vec![],
            vec!["alice".to_owned(), "bob".to_owned(), "cara".to_owned()],
        )
        .await;
    let group_id = group["id"].as_str().unwrap().to_owned();
    let cara_person_id = group["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["memberId"] == "cara")
        .unwrap()["personId"]
        .as_str()
        .unwrap()
        .to_owned();

    let (policy_id, _) = f
        .publish_v1("mr-pol", "Information Security Policy", "Policy v1 text.")
        .await;
    let policy_i64: i64 = policy_id.parse().unwrap();
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 1",
    )
    .bind(&f.workspace)
    .bind(policy_i64)
    .bind(eff_day)
    .execute(&f.pool)
    .await
    .unwrap();

    // Separate legacy-only policy to verify departure history preserves legacy roster digests too.
    let (legacy_policy_id, _) = f
        .publish_v1("mr-leg-pol", "Legacy Security Policy", "Legacy v1 text.")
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
    let (status, leg_assign) = call(
        &f.app,
        &format!("{POLICIES}/{legacy_policy_id}/revisions/1/acknowledgements"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mr-leg-dave",
            "recipientMemberId": "dave",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{leg_assign}");
    let leg_aid: i64 = leg_assign["assignment"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    sqlx::query(
        "UPDATE policy_acknowledgement_assignments
         SET assigned_at = statement_timestamp() - interval '50 days'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(leg_aid)
    .execute(&f.pool)
    .await
    .unwrap();

    // 1. Open Round 1 (`alice`, `bob`, `cara`); `alice` acknowledges, `bob` & `cara` stay open.
    let (status, r1) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mr-r1",
            "trigger": "initial",
            "groupIds": [group_id],
            "dueDays": 14,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r1}");
    let r1_id = r1["round"]["id"].as_str().unwrap().to_owned();
    let r1_i64: i64 = r1_id.parse().unwrap();
    let alice_r1_aid = find_recipient(&r1, |r| r["memberId"] == "alice")["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();
    let _ = f
        .acknowledge_as(&alice_cookie, "alice", &alice_r1_aid, "mr-ack-alice-r1")
        .await;

    // 2. Open Round 2 (closing Round 1 while bob & cara are active and overdue in Round 1),
    // including direct members `dave` (will leave and be manually re-enrolled) and `eve`
    // (reassigned to `frank`, so `closed_cause = 'reassigned'`).
    let (status, r2) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mr-r2",
            "trigger": "reissue",
            "groupIds": [group_id],
            "memberIds": ["dave", "eve", "gina"],
            "dueDays": 14,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r2}");
    let r2_id = r2["round"]["id"].as_str().unwrap().to_owned();
    let r2_i64: i64 = r2_id.parse().unwrap();
    let alice_r2_aid = find_recipient(&r2, |r| r["memberId"] == "alice")["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();
    let _ = f
        .acknowledge_as(&alice_cookie, "alice", &alice_r2_aid, "mr-ack-alice-r2")
        .await;

    let eve_r2_rec_id = find_recipient(&r2, |r| r["memberId"] == "eve")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, reassigned) = call(
        &f.app,
        &format!(
            "{POLICIES}/{policy_id}/distribution/rounds/{r2_id}/recipients/{eve_r2_rec_id}/reassign"
        ),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mr-reassign-eve",
            "dueOn": (today + Days::new(14)).format("%Y-%m-%d").to_string(),
            "replacementMemberId": "frank",
            "reason": "Role transferred to Frank",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reassigned}");

    // Backdate Round 1 (issued -50d, due -36d, closed -30d) and Round 2 (issued -30d, due -16d).
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = statement_timestamp() - interval '50 days',
             due_on = $3,
             closed_at = statement_timestamp() - interval '30 days'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(r1_i64)
    .bind(r1_due)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET added_at = statement_timestamp() - interval '50 days',
             due_on = $3,
             acknowledged_at = CASE WHEN acknowledged_at IS NOT NULL
                                    THEN statement_timestamp() - interval '45 days'
                                    ELSE NULL END
         WHERE workspace_id = $1 AND round_id = $2",
    )
    .bind(&f.workspace)
    .bind(r1_i64)
    .bind(r1_due)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = statement_timestamp() - interval '30 days',
             due_on = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(r2_i64)
    .bind(r2_due)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET added_at = statement_timestamp() - interval '30 days',
             due_on = $3,
             acknowledged_at = CASE WHEN acknowledged_at IS NOT NULL
                                    THEN statement_timestamp() - interval '25 days'
                                    ELSE NULL END,
             closed_at = CASE WHEN closed_at IS NOT NULL
                              THEN statement_timestamp() - interval '25 days'
                              ELSE NULL END
         WHERE workspace_id = $1 AND round_id = $2",
    )
    .bind(&f.workspace)
    .bind(r2_i64)
    .bind(r2_due)
    .execute(&f.pool)
    .await
    .unwrap();

    // 3. At `today - 20 days` (10 days AFTER Round 1 closed):
    //    - bob, dave, and already-acknowledged alice leave the workspace (via member deactivation
    //      trigger -> policy_directory_person_departures + closing open Round 2 rows);
    //    - cara receives a policy exclusion.
    for leaver in ["bob", "dave", "alice", "gina"] {
        sqlx::query(
            "DELETE FROM workspace_members
             WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(&f.workspace)
        .bind(leaver)
        .execute(&f.pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE workspace_member_profiles
             SET deactivated_at = statement_timestamp() - interval '20 days',
                 deactivated_by_member_id = 'operator'
             WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(&f.workspace)
        .bind(leaver)
        .execute(&f.pool)
        .await
        .unwrap();
    }

    let (status, cara_excl) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mr-excl-cara",
            "personId": cara_person_id,
            "policyId": policy_id,
            "reason": "Sabbatical after Round 1 closed",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{cara_excl}");
    let cara_excl_id: i64 = cara_excl["exclusion"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    sqlx::query(
        "UPDATE policy_directory_exclusions
         SET excluded_at = statement_timestamp() - interval '20 days'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(cara_excl_id)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET closed_at = statement_timestamp() - interval '20 days'
         WHERE workspace_id = $1 AND round_id = $2 AND member_id = 'cara'",
    )
    .bind(&f.workspace)
    .bind(r2_i64)
    .execute(&f.pool)
    .await
    .unwrap();

    // 4a. Closed Round 1 as of `mid_day` caps exclusions and departures at Round 1's closed_at:
    // bob and cara MUST stay `overdue`, matching snapshot_for_round_live(r1).
    let (status, r1_mid) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={mid_day_str}&roundId={r1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r1_mid}");
    let r1_mid_rows = r1_mid["rows"].as_array().unwrap();
    assert_eq!(
        r1_mid_rows.iter().find(|r| r["memberId"] == "bob").unwrap()["state"],
        "overdue",
        "{r1_mid}"
    );
    assert_eq!(
        r1_mid_rows
            .iter()
            .find(|r| r["memberId"] == "cara")
            .unwrap()["state"],
        "overdue",
        "{r1_mid}"
    );
    assert_eq!(
        r1_mid_rows
            .iter()
            .find(|r| r["memberId"] == "alice")
            .unwrap()["state"],
        "acknowledged",
        "{r1_mid}"
    );
    let d_r1_mid = r1_mid["rosterDigest"].as_str().unwrap().to_owned();

    let (status, _, r1_live_bytes) = call_raw(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{r1_id}/export?format=json"),
        Some(&f.operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let r1_live: Value = serde_json::from_slice(&r1_live_bytes).unwrap();
    assert_eq!(r1_live["counts"], r1_mid["counts"]);
    assert_eq!(
        r1_live["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["memberId"] == "bob")
            .unwrap()["state"],
        "overdue"
    );
    assert_eq!(
        r1_live["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["memberId"] == "cara")
            .unwrap()["state"],
        "overdue"
    );

    // 4b. Open Round 2 as of `mid_day`: bob & dave are `not_required` (dueOn = r2_due), cara is
    // `excluded`, eve is `not_required` (reassigned).
    let (status, r2_mid) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={mid_day_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r2_mid}");
    let r2_mid_rows = r2_mid["rows"].as_array().unwrap();
    let bob_r2_mid = r2_mid_rows.iter().find(|r| r["memberId"] == "bob").unwrap();
    assert_eq!(bob_r2_mid["state"], "not_required");
    assert_eq!(bob_r2_mid["dueOn"], r2_due_str);
    assert_eq!(
        r2_mid_rows
            .iter()
            .find(|r| r["memberId"] == "cara")
            .unwrap()["state"],
        "excluded"
    );
    assert_eq!(
        r2_mid_rows
            .iter()
            .find(|r| r["memberId"] == "dave")
            .unwrap()["state"],
        "not_required"
    );
    assert_eq!(
        r2_mid_rows.iter().find(|r| r["memberId"] == "eve").unwrap()["state"],
        "not_required"
    );
    let d_r2_mid = r2_mid["rosterDigest"].as_str().unwrap().to_owned();

    // 4c. Legacy policy as of `mid_day`: dave is `not_required`.
    let (status, leg_mid) = call(
        &f.app,
        &format!("{POLICIES}/{legacy_policy_id}/revisions/1/roster?asOf={mid_day_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{leg_mid}");
    assert_eq!(leg_mid["rows"][0]["state"], "not_required");
    let d_leg_mid = leg_mid["rosterDigest"].as_str().unwrap().to_owned();

    // 5. On `today`, bob (with an updated profile name/email) and alice re-join the workspace and
    // `sync_people` runs.
    let bob_cookie = f.participant("bob").await;
    let _alice_rejoin_cookie = f.participant("alice").await;
    for (member_id, display_name, email) in [
        (
            "bob",
            "Bob Rejoined NewName",
            "bob.rejoined@northwind.example",
        ),
        ("alice", "Alice Acked", "alice@northwind.example"),
    ] {
        sqlx::query(
            "UPDATE workspace_member_profiles
             SET display_name = $3,
                 contact_email = $4,
                 deactivated_at = NULL,
                 deactivated_by_member_id = NULL,
                 created_at = statement_timestamp()
             WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(&f.workspace)
        .bind(member_id)
        .bind(display_name)
        .bind(email)
        .execute(&f.pool)
        .await
        .unwrap();
    }

    for member_id in ["bob", "alice"] {
        let active: bool = sqlx::query_scalar(
            "SELECT active FROM policy_directory_people
             WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(&f.workspace)
        .bind(member_id)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert!(active, "{member_id} should reactivate immediately");
    }

    let (status, synced) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mr-sync-rejoin",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{synced}");
    assert_eq!(synced["updatedCount"], 0, "{synced}");
    assert_eq!(synced["joinersPropagatedCount"], 1, "{synced}");

    // 5a. Historical digests on Round 1 and Round 2 at `mid_day` MUST be bit-for-bit unchanged
    // after re-join and re-enrollment (even though bob's display name and email changed!).
    let (status, r1_mid_after) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={mid_day_str}&roundId={r1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r1_mid_after}");
    assert_eq!(r1_mid_after["rosterDigest"], d_r1_mid);
    assert_eq!(
        r1_mid_after["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["memberId"] == "bob")
            .unwrap()["state"],
        "overdue"
    );

    let (status, r2_mid_after) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={mid_day_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r2_mid_after}");
    assert_eq!(r2_mid_after["rosterDigest"], d_r2_mid);
    let bob_r2_mid_after = r2_mid_after["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["memberId"] == "bob")
        .unwrap();
    assert_eq!(bob_r2_mid_after["state"], "not_required");
    assert_eq!(bob_r2_mid_after["dueOn"], r2_due_str);
    assert_eq!(bob_r2_mid_after["displayName"], "Bob Rejoiner");

    // 5b. Live and as-of-today Round 2: bob is re-enrolled (`pending` with fresh dueOn >= today),
    // alice stays `acknowledged`, and reassigned eve stays `not_required`.
    let (status, r2_today) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={today_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r2_today}");
    let r2_today_rows = r2_today["rows"].as_array().unwrap();
    let bob_today = r2_today_rows
        .iter()
        .find(|r| r["memberId"] == "bob")
        .unwrap();
    assert_eq!(bob_today["state"], "pending", "{r2_today}");
    assert!(
        bob_today["dueOn"].as_str().unwrap() >= today_str.as_str(),
        "{bob_today}"
    );
    assert_eq!(
        r2_today_rows
            .iter()
            .find(|r| r["memberId"] == "alice")
            .unwrap()["state"],
        "acknowledged"
    );
    assert_eq!(
        r2_today_rows
            .iter()
            .find(|r| r["memberId"] == "eve")
            .unwrap()["state"],
        "not_required"
    );

    // Bob sees Round 2 in GET /api/policy-acknowledgements and acknowledges it (201 Created).
    let (status, bob_mine) = call(&f.app, MINE, Some(&bob_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{bob_mine}");
    let bob_r2_assignment = bob_mine["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["policyId"] == policy_id)
        .unwrap();
    assert_eq!(bob_r2_assignment["roundNumber"], 2);
    let bob_aid = bob_r2_assignment["id"].as_str().unwrap().to_owned();
    let bob_acked = f
        .acknowledge_as(&bob_cookie, "bob", &bob_aid, "mr-ack-bob-rejoined")
        .await;
    assert_eq!(bob_acked["state"], "acknowledged");

    // 6. Direct-assigned leaver `dave` re-joins and is manually re-enrolled via
    // POST .../rounds/{r2}/recipients without sync_people.
    let dave_cookie = f.participant("dave").await;
    sqlx::query(
        "UPDATE workspace_member_profiles
         SET deactivated_at = NULL,
             deactivated_by_member_id = NULL,
             created_at = statement_timestamp()
         WHERE workspace_id = $1 AND member_id = 'dave'",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, dave_added) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{r2_id}/recipients"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mr-manual-reopen-dave",
            "memberIds": ["dave"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dave_added}");
    let dave_rec = find_recipient(&dave_added, |r| r["memberId"] == "dave");
    assert_eq!(dave_rec["state"], "pending");
    assert!(dave_rec["dueOn"].as_str().unwrap() >= today_str.as_str());
    let dave_aid = dave_rec["assignmentId"].as_str().unwrap().to_owned();
    let dave_acked = f
        .acknowledge_as(&dave_cookie, "dave", &dave_aid, "mr-ack-dave-rejoined")
        .await;
    assert_eq!(dave_acked["state"], "acknowledged");

    // Historical digests at `mid_day` for both Round 2 and the legacy policy remain bit-for-bit
    // unchanged after bob and dave re-joined, reopened, and acknowledged on `today`.
    let (status, r2_mid_final) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={mid_day_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r2_mid_final}");
    assert_eq!(r2_mid_final["rosterDigest"], d_r2_mid);

    let (status, leg_mid_after) = call(
        &f.app,
        &format!("{POLICIES}/{legacy_policy_id}/revisions/1/roster?asOf={mid_day_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{leg_mid_after}");
    assert_eq!(leg_mid_after["rosterDigest"], d_leg_mid);
    assert_eq!(leg_mid_after["rows"][0]["state"], "not_required");

    // 7. Leaver `gina` re-joins and is added to the targeted group via
    // POST /groups/{id}/members (exercising propagate_group_joiner_in_tx reopen).
    let gina_cookie = f.participant("gina").await;
    sqlx::query(
        "UPDATE workspace_member_profiles
         SET deactivated_at = NULL,
             deactivated_by_member_id = NULL,
             created_at = statement_timestamp()
         WHERE workspace_id = $1 AND member_id = 'gina'",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, gina_group_add) = call(
        &f.app,
        &format!("{AUDIENCE}/groups/{group_id}/members"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mr-group-reopen-gina",
            "memberIds": ["gina"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{gina_group_add}");
    assert_eq!(
        gina_group_add["propagatedRoundsCount"], 1,
        "{gina_group_add}"
    );

    let (status, r2_after_gina) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{r2_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r2_after_gina}");
    let gina_rec = find_recipient(&r2_after_gina, |r| r["memberId"] == "gina");
    assert_eq!(gina_rec["state"], "pending", "{r2_after_gina}");
    assert!(gina_rec["dueOn"].as_str().unwrap() >= today_str.as_str());
    let gina_aid = gina_rec["assignmentId"].as_str().unwrap().to_owned();
    let gina_acked = f
        .acknowledge_as(&gina_cookie, "gina", &gina_aid, "mr-ack-gina-rejoined")
        .await;
    assert_eq!(gina_acked["state"], "acknowledged");

    let (status, r2_mid_after_gina) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={mid_day_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r2_mid_after_gina}");
    assert_eq!(r2_mid_after_gina["rosterDigest"], d_r2_mid);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn closed_round_dated_roster_ignores_post_closure_backdated_leavers_and_matches_live_export()
{
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let eff_day = today - Days::new(40);
    let r1_issued_day = today - Days::new(35);
    let r1_ack_day = today - Days::new(30);
    let r1_due_day = today - Days::new(21);
    let dan_left_day = today - Days::new(15);
    let backdated_left_day = today - Days::new(14);
    let pre_close_day = today - Days::new(12);
    let closed_day = today - Days::new(10);
    let after_day = today - Days::new(5);
    let r2_due_day = today - Days::new(3);

    let dan_left_str = dan_left_day.format("%Y-%m-%d").to_string();
    let backdated_left_str = backdated_left_day.format("%Y-%m-%d").to_string();
    let pre_close_str = pre_close_day.format("%Y-%m-%d").to_string();
    let closed_day_str = closed_day.format("%Y-%m-%d").to_string();
    let after_day_str = after_day.format("%Y-%m-%d").to_string();

    let alice_cookie = f.participant("alice").await;
    for member_id in ["bob", "cara", "dan", "eve"] {
        let _ = f.participant(member_id).await;
    }
    for (id, name, email) in [
        ("alice", "Alice Acked", "alice@northwind.example"),
        ("bob", "Bob ManualBackdate", "bob@northwind.example"),
        ("cara", "Cara HrBackdate", "cara@northwind.example"),
        ("dan", "Dan PreClose", "dan@northwind.example"),
        ("eve", "Eve ClosedDayBackdate", "eve@northwind.example"),
    ] {
        f.set_profile(id, name, Some(email)).await;
    }

    let group = f
        .create_group(
            "r54-eng",
            "Engineering",
            vec![],
            vec![
                "alice".to_owned(),
                "bob".to_owned(),
                "cara".to_owned(),
                "dan".to_owned(),
                "eve".to_owned(),
            ],
        )
        .await;
    let eng_id = group["id"].as_str().unwrap().to_owned();
    let person_id_of = |member_id: &str| -> String {
        group["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["memberId"] == member_id)
            .unwrap()["personId"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let bob_person_id = person_id_of("bob");
    let dan_person_id = person_id_of("dan");
    let eve_person_id = person_id_of("eve");
    let dan_person_i64: i64 = dan_person_id.parse().unwrap();

    let (policy_id, _) = f
        .publish_v1("r54-pol", "Closed Round Policy", "Policy v1 text.")
        .await;
    let policy_i64: i64 = policy_id.parse().unwrap();
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 1",
    )
    .bind(&f.workspace)
    .bind(policy_i64)
    .bind(eff_day)
    .execute(&f.pool)
    .await
    .unwrap();

    let (legacy_policy_id, _) = f
        .publish_v1("r54-leg", "Legacy Policy", "Legacy v1 text.")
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
    let (status, leg_assign) = call(
        &f.app,
        &format!("{POLICIES}/{legacy_policy_id}/revisions/1/acknowledgements"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r54-leg-bob",
            "recipientMemberId": "bob",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{leg_assign}");
    let leg_aid: i64 = leg_assign["assignment"]["id"]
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
    .bind(leg_aid)
    .bind(utc_noon(r1_issued_day))
    .execute(&f.pool)
    .await
    .unwrap();

    // Open Round 1; alice acknowledges and dan leaves before Round 1 closes.
    let (status, r1) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r54-r1",
            "trigger": "initial",
            "groupIds": [eng_id],
            "dueDays": 14,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r1}");
    let r1_id = r1["round"]["id"].as_str().unwrap().to_owned();
    let r1_i64: i64 = r1_id.parse().unwrap();
    let alice_r1_aid = find_recipient(&r1, |r| r["memberId"] == "alice")["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();
    let _ = f
        .acknowledge_as(&alice_cookie, "alice", &alice_r1_aid, "r54-ack-alice")
        .await;

    let (status, dan_left) = call(
        &f.app,
        &format!("{AUDIENCE}/people/{dan_person_id}/leave"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r54-leave-dan",
            "leftOn": dan_left_str,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dan_left}");

    // Open Round 2, closing Round 1 while bob, cara, and eve remain active & unacknowledged.
    let (status, r2) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r54-r2",
            "trigger": "reissue",
            "groupIds": [eng_id],
            "dueDays": 14,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r2}");
    let r2_id = r2["round"]["id"].as_str().unwrap().to_owned();
    let r2_i64: i64 = r2_id.parse().unwrap();

    // Backdate Round 1, Round 2, and dan's pre-closure departure using deterministic UTC noons.
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = $3,
             due_on = $4,
             closed_at = $5
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(r1_i64)
    .bind(utc_noon(r1_issued_day))
    .bind(r1_due_day)
    .bind(utc_noon(closed_day))
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET added_at = $3,
             due_on = $4,
             acknowledged_at = CASE WHEN acknowledged_at IS NOT NULL THEN $5 ELSE NULL END,
             closed_at = CASE WHEN closed_at IS NOT NULL THEN $6 ELSE NULL END
         WHERE workspace_id = $1 AND round_id = $2",
    )
    .bind(&f.workspace)
    .bind(r1_i64)
    .bind(utc_noon(r1_issued_day))
    .bind(r1_due_day)
    .bind(utc_noon(r1_ack_day))
    .bind(utc_noon(dan_left_day))
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_directory_person_departures
         SET left_on = $3, left_at = $4
         WHERE workspace_id = $1 AND person_id = $2",
    )
    .bind(&f.workspace)
    .bind(dan_person_i64)
    .bind(dan_left_day)
    .bind(utc_noon(dan_left_day))
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_directory_people
         SET left_on = $3, left_at = $4
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(dan_person_i64)
    .bind(dan_left_day)
    .bind(utc_noon(dan_left_day))
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = $3, due_on = $4
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(r2_i64)
    .bind(utc_noon(closed_day))
    .bind(r2_due_day)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET added_at = $3, due_on = $4
         WHERE workspace_id = $1 AND round_id = $2",
    )
    .bind(&f.workspace)
    .bind(r2_i64)
    .bind(utc_noon(closed_day))
    .bind(r2_due_day)
    .execute(&f.pool)
    .await
    .unwrap();

    // Baseline before post-closure backdated departures.
    let (status, _, live_before_bytes) = call_raw(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{r1_id}/export?format=json"),
        Some(&f.operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let live_before: Value = serde_json::from_slice(&live_before_bytes).unwrap();
    assert_eq!(
        find_roster_row(&live_before, "alice")["state"],
        "acknowledged"
    );
    assert_eq!(find_roster_row(&live_before, "bob")["state"], "overdue");
    assert_eq!(find_roster_row(&live_before, "cara")["state"], "overdue");
    assert_eq!(find_roster_row(&live_before, "eve")["state"], "overdue");
    assert_eq!(
        find_roster_row(&live_before, "dan")["state"],
        "not_required"
    );
    assert_eq!(live_before["counts"]["requiredTotal"], 4);
    assert_eq!(live_before["counts"]["acknowledged"], 1);
    assert_eq!(live_before["counts"]["overdue"], 3);
    assert_eq!(live_before["counts"]["notRequired"], 1);

    let (status, dated_closed_before) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={closed_day_str}&roundId={r1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dated_closed_before}");
    assert_eq!(dated_closed_before["counts"], live_before["counts"]);
    assert_eq!(
        dated_closed_before["rosterDigest"],
        live_before["rosterDigest"]
    );

    let (status, dated_after_before) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={after_day_str}&roundId={r1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dated_after_before}");
    assert_eq!(dated_after_before["counts"], live_before["counts"]);
    let d_after_before = dated_after_before["rosterDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    // Post-closure backdated departures recorded today (10 days after Round 1 closed):
    // 1. Manual /leave with leftOn < closed_day (bob);
    // 2. Manual /leave with leftOn == closed_day (eve);
    // 3. HR HrStatus::Leaver sync with endDate < closed_day (cara).
    let (status, bob_left) = call(
        &f.app,
        &format!("{AUDIENCE}/people/{bob_person_id}/leave"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r54-leave-bob",
            "leftOn": backdated_left_str,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{bob_left}");

    let (status, eve_left) = call(
        &f.app,
        &format!("{AUDIENCE}/people/{eve_person_id}/leave"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r54-leave-eve",
            "leftOn": closed_day_str,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{eve_left}");

    let hr_roster_json = json!({
        "asOf": Utc::now().to_rfc3339(),
        "complete": true,
        "people": [
            {
                "id": "rip-cara-backdate",
                "status": "leaver",
                "sourceStatus": "TERMINATED",
                "startDate": (today - Days::new(120)).format("%Y-%m-%d").to_string(),
                "endDate": backdated_left_str,
                "workEmail": "cara@northwind.example",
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

    let (status, synced_hr) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r54-sync-hr",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{synced_hr}");
    assert_eq!(synced_hr["leaversClosedCount"], 1, "{synced_hr}");

    // Closed Round 1 live export and dated rosters on/after closed_day remain completely unchanged.
    let (status, _, live_after_bytes) = call_raw(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{r1_id}/export?format=json"),
        Some(&f.operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let live_after: Value = serde_json::from_slice(&live_after_bytes).unwrap();
    assert_eq!(live_after["rosterDigest"], live_before["rosterDigest"]);
    assert_eq!(find_roster_row(&live_after, "bob")["state"], "overdue");
    assert_eq!(find_roster_row(&live_after, "cara")["state"], "overdue");
    assert_eq!(find_roster_row(&live_after, "eve")["state"], "overdue");
    assert_eq!(find_roster_row(&live_after, "dan")["state"], "not_required");

    let (status, dated_closed_after) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={closed_day_str}&roundId={r1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dated_closed_after}");
    assert_eq!(
        find_roster_row(&dated_closed_after, "bob")["state"],
        "overdue",
        "{dated_closed_after}"
    );
    assert_eq!(
        find_roster_row(&dated_closed_after, "cara")["state"],
        "overdue",
        "{dated_closed_after}"
    );
    assert_eq!(
        find_roster_row(&dated_closed_after, "eve")["state"],
        "overdue",
        "{dated_closed_after}"
    );
    assert_eq!(
        find_roster_row(&dated_closed_after, "dan")["state"],
        "not_required",
        "{dated_closed_after}"
    );
    assert_eq!(dated_closed_after["counts"], live_after["counts"]);
    assert_eq!(
        dated_closed_after["rosterDigest"],
        live_after["rosterDigest"]
    );
    assert_eq!(
        dated_closed_after["rosterDigest"],
        dated_closed_before["rosterDigest"]
    );

    let (status, dated_after_after) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={after_day_str}&roundId={r1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dated_after_after}");
    assert_eq!(
        find_roster_row(&dated_after_after, "bob")["state"],
        "overdue",
        "{dated_after_after}"
    );
    assert_eq!(
        find_roster_row(&dated_after_after, "cara")["state"],
        "overdue",
        "{dated_after_after}"
    );
    assert_eq!(
        find_roster_row(&dated_after_after, "eve")["state"],
        "overdue",
        "{dated_after_after}"
    );
    assert_eq!(
        find_roster_row(&dated_after_after, "dan")["state"],
        "not_required",
        "{dated_after_after}"
    );
    assert_eq!(dated_after_after["counts"], live_after["counts"]);
    assert_eq!(dated_after_after["rosterDigest"], d_after_before);

    // Open Round 2 keeps left_on <= as_of_on.
    let (status, r2_after) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={after_day_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r2_after}");
    assert_eq!(r2_after["roundId"], r2_id);
    assert_eq!(find_roster_row(&r2_after, "alice")["state"], "pending");
    assert_eq!(find_roster_row(&r2_after, "bob")["state"], "not_required");
    assert_eq!(find_roster_row(&r2_after, "cara")["state"], "not_required");
    assert_eq!(find_roster_row(&r2_after, "eve")["state"], "not_required");

    // Pre-closure date on Round 1 (before closed_day) keeps left_on <= as_of_on.
    let (status, r1_pre_close) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={pre_close_str}&roundId={r1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r1_pre_close}");
    assert_eq!(
        find_roster_row(&r1_pre_close, "bob")["state"],
        "not_required",
        "{r1_pre_close}"
    );
    assert_eq!(
        find_roster_row(&r1_pre_close, "cara")["state"],
        "not_required",
        "{r1_pre_close}"
    );
    assert_eq!(
        find_roster_row(&r1_pre_close, "eve")["state"],
        "overdue",
        "{r1_pre_close}"
    );
    assert_eq!(
        find_roster_row(&r1_pre_close, "dan")["state"],
        "not_required",
        "{r1_pre_close}"
    );

    // Legacy policy L keeps left_on <= as_of_on.
    let (status, legacy_roster) = call(
        &f.app,
        &format!("{POLICIES}/{legacy_policy_id}/revisions/1/roster?asOf={pre_close_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{legacy_roster}");
    assert_eq!(
        find_roster_row(&legacy_roster, "bob")["state"],
        "not_required",
        "{legacy_roster}"
    );
}
