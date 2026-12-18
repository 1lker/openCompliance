use super::*;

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
