use super::*;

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
    let rejoin_day = today;
    let rejoin_day_str = rejoin_day.format("%Y-%m-%d").to_string();

    // 2. Simulate a past reactivation of erin at -5d, then re-add them in workspace_members. The
    // grant alone would reactivate them today.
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
    let _erin_cookie = f.participant("erin").await;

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

    // 10. A leaver the HR system lists as active is named to who may undo it, and never opened by a sync.
    let came_back = today - Days::new(3);
    let list_active = async |start: NaiveDate, complete: bool| {
        sqlx::query(
            "UPDATE hr_rosters SET as_of = statement_timestamp(), complete = $4,
                 roster = jsonb_set(jsonb_set(jsonb_set(jsonb_set(roster #- '{people,0,endDate}',
                     '{people,0,status}', '\"active\"'), '{people,0,startDate}', to_jsonb($2::text)),
                     '{asOf}', to_jsonb($3::text)), '{complete}', to_jsonb($4))
             WHERE workspace_id = $1",
        )
        .bind(&f.workspace)
        .bind(start.to_string())
        .bind(Utc::now().to_rfc3339())
        .bind(complete)
        .execute(&f.pool)
        .await
        .unwrap();
    };
    let read = async |path: String| {
        let (status, body) = call(&f.app, &path, Some(&f.operator), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    };
    let hr_active =
        async |pid: i64| read(format!("/api/program/people/{pid}")).await["hrActive"].clone();
    list_active(came_back, true).await;
    let (status, synced) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "r55-sync-active-again",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{synced}");
    let listed = hr_active(p_hr_pid).await;
    assert_eq!(listed["since"], json!(came_back), "{listed}");
    assert_eq!(listed["sources"], json!(["Rippling"]));
    assert_eq!(listed["leftSources"], json!([]));
    assert!(hr_active(p_manual_pid).await.is_null());
    let named = read("/api/program/people?status=left&hrActive=true".to_owned()).await;
    assert_eq!(named["total"], 1, "{named}");
    assert_eq!(named["people"][0]["id"], json!(p_hr_pid.to_string()));
    // A first day still ahead is a planned return, with nothing to record yet.
    let planned = today + Days::new(10);
    list_active(planned, true).await;
    let listed = hr_active(p_hr_pid).await;
    assert_eq!(listed["startsOn"], json!(planned), "{listed}");
    assert!(listed["since"].is_null(), "{listed}");
    // Without a new first day it may only lag behind, and a list not read in full says nothing.
    list_active(today - Days::new(100), true).await;
    let listed = hr_active(p_hr_pid).await;
    assert!(
        listed.is_object() && listed["since"].is_null() && listed["startsOn"].is_null(),
        "{listed}"
    );
    let count =
        async || read("/api/program/people-source".to_owned()).await["hrActiveLeavers"].clone();
    assert_eq!(count().await, 1);
    list_active(came_back, false).await;
    assert!(hr_active(p_hr_pid).await.is_null());
    assert_eq!(count().await, 0);

    // 11. A recorded return keeps the departure on record, unlike an undone one.
    let came_back_on = async |day: NaiveDate| {
        call(
            &f.app,
            &format!("/api/program/people/{p_hr_pid}/departure/return"),
            Some(&f.operator),
            Some(json!({"workspaceId": f.workspace, "memberId": "operator", "returnedOn": day})),
        )
        .await
        .0
    };
    assert_eq!(
        came_back_on(today + Days::new(2)).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(came_back_on(came_back).await, StatusCode::NO_CONTENT);
    assert_eq!(came_back_on(came_back).await, StatusCode::NO_CONTENT);
    let kept: (bool, Option<NaiveDate>, bool) = sqlx::query_as(
        "SELECT person.active, departure.rejoined_on, departure.undone_at IS NULL
         FROM policy_directory_people person
         JOIN policy_directory_person_departures departure
           ON (departure.workspace_id, departure.person_id) = (person.workspace_id, person.id)
         WHERE person.workspace_id = $1 AND person.id = $2
         ORDER BY departure.id DESC LIMIT 1",
    )
    .bind(&f.workspace)
    .bind(p_hr_pid)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(kept, (true, Some(came_back), true));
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

    // A chosen identity provider replaces the HR systems as the one source of people.
    const SOURCE: &str = "/api/program/people-source";
    const DECISIONS: &str = "/api/program/people-source/decisions";
    let decide = |decision: &str, accounts: Value| {
        json!({
            "workspaceId": f.workspace, "memberId": "operator", "provider": "okta",
            "decision": decision, "accounts": accounts,
        })
    };
    let sync = |request: &str| json!({"workspaceId": f.workspace, "memberId": "operator", "requestId": request});
    let person = async |account: &str| -> Option<(bool, Option<NaiveDate>)> {
        sqlx::query_as(
            "SELECT active, left_on FROM policy_directory_people
             WHERE workspace_id = $1 AND external_ref = 'okta:' || $2",
        )
        .bind(&f.workspace)
        .bind(account)
        .fetch_optional(&f.pool)
        .await
        .unwrap()
    };
    let refused = f
        .app
        .clone()
        .oneshot(
            Request::put(SOURCE)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &f.operator)
                .body(Body::from(
                    json!({"workspaceId": f.workspace, "memberId": "operator", "provider": "okta"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::CONFLICT, "Okta is not set up");
    sqlx::query(
        "INSERT INTO people_sources (workspace_id, provider, chosen_by_member_id, read_at, attempted_at)
         VALUES ($1, 'okta', 'operator', statement_timestamp(), statement_timestamp())",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO people_source_accounts
             (workspace_id, provider, account_id, email, display_name, state, source_status, guest)
         SELECT $1, 'okta', id, id || '@northwind.example', id, 'active', 'ACTIVE', id = 'partner'
         FROM unnest(ARRAY['ada', 'lin', 'support', 'partner']) AS id",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    let (status, directory_sync) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(sync("directory-first")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{directory_sync}");
    assert_eq!(directory_sync["hrProvider"], "okta", "{directory_sync}");
    assert_eq!(directory_sync["addedCount"], 2, "{directory_sync}");
    assert_eq!(
        person("support").await,
        None,
        "a shared mailbox is no person"
    );
    assert_eq!(person("partner").await, None, "a guest is no person");

    // A suspended account is a possible leaver: nothing about the person changes until confirmed.
    sqlx::query(
        "UPDATE people_source_accounts SET state = 'suspended', source_status = 'SUSPENDED'
         WHERE workspace_id = $1 AND account_id = 'ada'",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    let (status, suspended_sync) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(sync("directory-suspended")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{suspended_sync}");
    assert_eq!(
        suspended_sync["hrConflicts"][0]["kind"], "unconfirmed_leaver",
        "{suspended_sync}"
    );
    assert_eq!(person("ada").await, Some((true, None)));

    // Nothing is decided about an account that changed since it was listed, or that is not here.
    let ada = |state: &str| json!([{"id": "ada", "state": state}]);
    for (body, expected) in [
        (decide("left", ada("active")), StatusCode::CONFLICT),
        (
            decide("left", json!([{"id": "elsewhere", "state": "active"}])),
            StatusCode::NOT_FOUND,
        ),
        (
            decide(
                "left",
                json!([{"id": "ada", "state": "suspended", "leftOn": today + Days::new(2)}]),
            ),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, answer) = call(&f.app, DECISIONS, Some(&f.operator), Some(body)).await;
        assert_eq!(status, expected, "{answer}");
    }
    assert_eq!(person("ada").await, Some((true, None)));

    let left = decide(
        "left",
        json!([{"id": "ada", "state": "suspended", "leftOn": left_day}]),
    );
    let (status, answer) = call(&f.app, DECISIONS, Some(&f.operator), Some(left)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["source"]["left"], 1, "{answer}");
    assert_eq!(answer["source"]["toConfirm"], 0, "{answer}");
    assert_eq!(person("ada").await, Some((false, Some(left_day))));

    // The operator corrects it, and leaves out an account that is no person.
    let here = decide("here", ada("suspended"));
    let (status, answer) = call(&f.app, DECISIONS, Some(&f.operator), Some(here)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(person("ada").await, Some((true, None)));
    // The checklist a new account was given does not keep it in the directory.
    sqlx::query(
        "WITH hire AS (
             INSERT INTO new_hires (workspace_id, person_id, start_on)
             SELECT workspace_id, id, joined_on FROM policy_directory_people
             WHERE workspace_id = $1 AND external_ref = 'okta:lin'
             RETURNING workspace_id, id)
         INSERT INTO new_hire_checklist_steps (workspace_id, new_hire_id, step_key)
         SELECT workspace_id, id, 'policies' FROM hire",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    let left_out = decide("left_out", json!([{"id": "lin", "state": "active"}]));
    let (status, answer) = call(&f.app, DECISIONS, Some(&f.operator), Some(left_out)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(person("lin").await, None);

    // Three people's accounts are deleted and made again with the same address, and the account of
    // someone recorded as having left under the HR system can still be used.
    let account = async |id: &str, address: &str, state: &str| {
        sqlx::query(
            "INSERT INTO people_source_accounts
                 (workspace_id, provider, account_id, email, display_name, state, source_status)
             VALUES ($1, 'okta', $2, $3 || '@northwind.example', $2, $4, upper($4))
             ON CONFLICT (workspace_id, provider, account_id)
             DO UPDATE SET state = EXCLUDED.state, source_status = EXCLUDED.source_status",
        )
        .bind(&f.workspace)
        .bind(id)
        .bind(address)
        .bind(state)
        .execute(&f.pool)
        .await
        .unwrap();
    };
    account("kai", "kai", "active").await;
    account("mel", "mel", "active").await;
    account("pam", "pam", "active").await;
    let (status, answer) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(sync("directory-before-new-accounts")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    for id in ["kai", "mel", "pam"] {
        account(id, id, "deleted").await;
        account(&format!("{id}-new"), id, "active").await;
    }
    account("zed", "zed", "active").await;
    sqlx::query(
        "INSERT INTO policy_directory_people
             (workspace_id, member_id, external_ref, display_name, email, active, joined_on, left_on, left_at)
         VALUES ($1, 'zed-former', 'rippling:zed', 'zed', 'ZED@northwind.example', false, $2, $2,
                 statement_timestamp())",
    )
    .bind(&f.workspace)
    .bind(left_day)
    .execute(&f.pool)
    .await
    .unwrap();
    let (status, answer) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(sync("directory-new-accounts")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(person("kai").await, Some((true, None)));
    assert_eq!(
        person("kai-new").await,
        None,
        "one person until someone answers"
    );
    let (status, waiting) = call(
        &f.app,
        &format!("{SOURCE}/accounts?view=to_confirm"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{waiting}");
    let asked: Vec<_> = waiting["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|account| {
            (
                account["id"].as_str().unwrap(),
                account["addressInUse"].as_bool().unwrap(),
                account["leftOn"].clone(),
            )
        })
        .collect();
    assert_eq!(
        asked,
        [
            ("kai", true, Value::Null),
            ("mel", true, Value::Null),
            ("pam", true, Value::Null),
            ("zed", false, json!(left_day)),
        ]
    );
    // Until someone answers, tests for people who left keep looking at the recorded leaver.
    let mut connection = f.pool.acquire().await.unwrap();
    let crate::hr_roster::Latest::One(listed) =
        crate::hr_roster::latest(&mut connection, &f.workspace)
            .await
            .unwrap()
    else {
        panic!("the directory is the one source")
    };
    drop(connection);
    let zed = listed
        .roster
        .people
        .iter()
        .find(|person| person.id == "zed")
        .unwrap();
    assert_eq!(
        (zed.status, zed.end_date),
        (crate::hr_roster::Status::Leaver, Some(left_day))
    );

    // "Has left" closes the old account's person; whoever has the address now stays in the list.
    let (status, answer) = call(
        &f.app,
        DECISIONS,
        Some(&f.operator),
        Some(decide(
            "left",
            json!([{"id": "kai", "state": "deleted", "leftOn": left_day}]),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(person("kai").await, Some((false, Some(left_day))));
    assert_eq!(person("kai-new").await, Some((true, None)));
    // "Still works here" keeps the one person, under the account they use now.
    let (status, answer) = call(
        &f.app,
        DECISIONS,
        Some(&f.operator),
        Some(decide("here", json!([{"id": "mel", "state": "deleted"}]))),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(person("mel").await, None);
    assert_eq!(person("mel-new").await, Some((true, None)));
    // So does saying that the old account is no person.
    let (status, answer) = call(
        &f.app,
        DECISIONS,
        Some(&f.operator),
        Some(decide(
            "left_out",
            json!([{"id": "pam", "state": "deleted"}]),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(person("pam").await, None);
    assert_eq!(person("pam-new").await, Some((true, None)));
    // A recorded leaver comes back only by an answer.
    let (status, answer) = call(
        &f.app,
        DECISIONS,
        Some(&f.operator),
        Some(decide(
            "here",
            json!([{"id": "zed", "state": "active", "samePerson": true}]),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(person("zed").await, Some((true, None)));
    let (status, answer) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(sync("directory-answered")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["hrConflicts"], json!([]), "{answer}");
    assert_eq!(answer["addedCount"], 0, "{answer}");
    assert_eq!(answer["leaversClosedCount"], 0, "{answer}");
    assert_eq!(person("kai-new").await, Some((true, None)));
    assert_eq!(person("mel-new").await, Some((true, None)));
    assert_eq!(person("zed").await, Some((true, None)));

    // An address used again after its person left: `ira` and `noa` left with accounts of this
    // directory, `eve` under the HR system before the account that has the address was created.
    let answer = async |decision: &str, accounts: Value| {
        call(
            &f.app,
            DECISIONS,
            Some(&f.operator),
            Some(decide(decision, accounts)),
        )
        .await
    };
    let read_again = async |request: &str| {
        let (status, answer) = call(
            &f.app,
            &format!("{AUDIENCE}/people/sync"),
            Some(&f.operator),
            Some(sync(request)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        answer["hrConflicts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|conflict| {
                assert_eq!(conflict["kind"], "unconfirmed_holder", "{conflict}");
                conflict["workEmail"].as_str().unwrap().to_owned()
            })
            .collect::<Vec<_>>()
    };
    let leavers = async || -> Vec<String> {
        let mut connection = f.pool.acquire().await.unwrap();
        let crate::hr_roster::Latest::One(listed) =
            crate::hr_roster::latest(&mut connection, &f.workspace)
                .await
                .unwrap()
        else {
            panic!("the directory is the one source")
        };
        listed
            .roster
            .people
            .into_iter()
            .filter(|person| person.status == crate::hr_roster::Status::Leaver)
            .map(|person| person.id)
            .collect()
    };
    for id in ["ira", "noa"] {
        account(id, id, "active").await;
    }
    assert!(read_again("directory-before-reuse").await.is_empty());
    for id in ["ira", "noa"] {
        account(id, id, "deleted").await;
        let left = json!([{"id": id, "state": "deleted", "leftOn": left_day}]);
        let (status, body) = answer("left", left).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        account(&format!("{id}-new"), id, "active").await;
    }
    sqlx::query(
        "WITH hired AS (
             INSERT INTO people_source_accounts
                 (workspace_id, provider, account_id, email, display_name, state, source_status, created_on)
             VALUES ($1, 'okta', 'eve-new', 'eve@northwind.example', 'eve-new', 'active', 'ACTIVE',
                     $2::date + 1))
         INSERT INTO policy_directory_people
             (workspace_id, external_ref, display_name, email, active, joined_on, left_on, left_at)
         VALUES ($1, 'rippling:eve', 'eve', 'eve@northwind.example', false, $2, $2,
                 statement_timestamp())",
    )
    .bind(&f.workspace)
    .bind(left_day)
    .execute(&f.pool)
    .await
    .unwrap();
    assert_eq!(
        read_again("directory-reuse").await,
        [
            "eve@northwind.example",
            "ira@northwind.example",
            "noa@northwind.example"
        ]
    );
    assert_eq!(leavers().await, ["ira", "kai", "noa"]);
    let (status, waiting) = call(
        &f.app,
        &format!("{SOURCE}/accounts?view=to_confirm"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{waiting}");
    for (row, name) in waiting["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .zip(["eve", "ira", "noa"])
    {
        assert_eq!(
            row["addressLeaver"],
            json!({"name": name, "leftOn": left_day}),
            "{row}"
        );
        assert_eq!(row["leftOn"], Value::Null, "{row}");
    }
    // Nobody gets a leaver's record without the operator saying that it is the same person.
    let (status, body) = answer("here", json!([{"id": "ira-new", "state": "active"}])).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let newcomers = json!([
        {"id": "ira-new", "state": "active", "samePerson": false},
        {"id": "eve-new", "state": "active", "samePerson": false},
    ]);
    let (status, body) = answer("here", newcomers).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let returned = json!([{"id": "noa-new", "state": "active", "samePerson": true}]);
    let (status, body) = answer("here", returned).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let still_left = Some((false, Some(left_day)));
    assert!(read_again("directory-reuse-answered").await.is_empty());
    assert_eq!(person("ira").await, still_left);
    assert_eq!(person("ira-new").await, Some((true, None)));
    assert_eq!(person("eve-new").await, Some((true, None)));
    assert_eq!(person("noa").await, None);
    assert_eq!(person("noa-new").await, Some((true, None)));
    assert_eq!(leavers().await, ["ira", "kai"], "noa is back");
    let records: Vec<(String, bool, Option<String>)> = sqlx::query_as(
        "SELECT person.external_ref, person.active, departure.roster_ref
         FROM policy_directory_people person
         LEFT JOIN policy_directory_person_departures departure
           ON (departure.workspace_id, departure.person_id) = (person.workspace_id, person.id)
         WHERE person.workspace_id = $1 AND person.external_ref IN ('rippling:eve', 'okta:noa-new')
         ORDER BY person.external_ref",
    )
    .bind(&f.workspace)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert_eq!(
        records,
        [
            // The earlier departure keeps the account its proof names.
            ("okta:noa-new".to_owned(), true, Some("okta:noa".to_owned())),
            ("rippling:eve".to_owned(), false, None),
        ]
    );
    // The second holder leaves too. A third account waits, and is no person of the company.
    account("ira-new", "ira", "deleted").await;
    let left = json!([{"id": "ira-new", "state": "deleted", "leftOn": today}]);
    let (status, body) = answer("left", left).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    account("ira-third", "ira", "active").await;
    assert_eq!(
        read_again("directory-both-left").await,
        ["ira@northwind.example"]
    );
    let third = json!([{"id": "ira-third", "state": "active"}]);
    let (status, body) = answer("left_out", third).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(read_again("directory-no-third").await.is_empty());
    assert_eq!(person("ira").await, still_left);
    assert_eq!(person("ira-new").await, Some((false, Some(today))));
    assert_eq!(person("ira-third").await, None);

    // A CSV file adds people by address. It changes nobody who is there, and brings nobody back:
    // someone who left, or an account the source does not count as a person, is a row to correct.
    sqlx::query(
        "INSERT INTO policy_directory_people
             (workspace_id, display_name, email, active, joined_on, left_on, left_at)
         VALUES ($1, 'gus', 'gus@northwind.example', false, $2, $2, statement_timestamp())",
    )
    .bind(&f.workspace)
    .bind(left_day)
    .execute(&f.pool)
    .await
    .unwrap();
    // A team member the directory has no record of yet.
    let _ = f.participant("late").await;
    f.set_profile("late", "Late Member", Some("late@northwind.example"))
        .await;
    let directory = async || -> Vec<Value> {
        sqlx::query_scalar(
            "SELECT to_jsonb(person) FROM policy_directory_people person
             WHERE workspace_id = $1 ORDER BY id",
        )
        .bind(&f.workspace)
        .fetch_all(&f.pool)
        .await
        .unwrap()
    };
    let before = directory().await;
    let file = json!({
        "workspaceId": f.workspace, "memberId": "operator",
        "csv": "Name,Work email,Department,Joined on\n\
                Someone Else,EVE@northwind.example,,\n\
                Late,late@northwind.example,,\n\
                Support,support@northwind.example,,\n\
                Ira,ira@northwind.example,,\n\
                Gus,gus@northwind.example,,\n\
                Eve-New,eve.other@northwind.example,,\n\
                Ola,ola@northwind.example,Support,2026-03-02\n\
                Ola B,OLA@northwind.example,,\n\
                Nobody,nobody,,\n",
    });
    let path = format!("{AUDIENCE}/people/import");
    // The answers about its accounts stand while the source is disconnected.
    sqlx::query(
        "INSERT INTO connector_inventory
             (workspace_id, provider, resources, disconnected_by_member_id, disconnected_at, updated_by_member_id)
         VALUES ($1, 'okta', ARRAY['org'], 'operator', statement_timestamp(), 'operator')",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    let preview = import_csv(&f.app, &path, &f.operator, &file, 2).await;
    sqlx::query("DELETE FROM connector_inventory WHERE workspace_id = $1 AND provider = 'okta'")
        .bind(&f.workspace)
        .execute(&f.pool)
        .await
        .unwrap();
    let rows: Vec<_> = preview["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            let issues = [&row["problems"], &row["notes"]];
            let codes = issues.iter().flat_map(|list| list.as_array().unwrap());
            (
                row["outcome"].as_str().unwrap(),
                codes
                    .map(|issue| issue["code"].as_str().unwrap())
                    .collect::<Vec<_>>(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            ("existing", vec![]),
            ("existing", vec![]),
            ("problem", vec!["source_decides"]),
            ("problem", vec!["source_decides"]),
            ("problem", vec!["person_left"]),
            ("new", vec!["same_name"]),
            ("new", vec![]),
            ("problem", vec!["repeated_in_file"]),
            ("problem", vec!["invalid_email"]),
        ],
        "{preview}"
    );
    let after = directory().await;
    assert_eq!(after[..before.len()], before, "an import changed someone");
    let added: Vec<_> = after[before.len()..]
        .iter()
        .map(|person| {
            (
                &person["email"],
                &person["department"],
                &person["active"],
                // Without a date in the file the day is a filler, which makes nobody a new hire.
                &person["joined_on_known"],
            )
        })
        .collect();
    assert_eq!(
        added,
        [
            (
                &json!("eve.other@northwind.example"),
                &Value::Null,
                &json!(true),
                &json!(false)
            ),
            (
                &json!("ola@northwind.example"),
                &json!("Support"),
                &json!(true),
                &json!(true)
            ),
        ]
    );

    // A directory that could not be read is no people list, and the HR system does not stand in.
    sqlx::query("UPDATE people_sources SET failure = 'refused' WHERE workspace_id = $1")
        .bind(&f.workspace)
        .execute(&f.pool)
        .await
        .unwrap();
    let (status, failed_sync) = call(
        &f.app,
        &format!("{AUDIENCE}/people/sync"),
        Some(&f.operator),
        Some(sync("directory-failed")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{failed_sync}");
    assert!(failed_sync["hrProvider"].is_null(), "{failed_sync}");
    let (status, answer) = call(
        &f.app,
        DECISIONS,
        Some(&f.operator),
        Some(decide("here", ada("suspended"))),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");

    // Two accounts of an erased person, gone from the directory: one was given to a new hire, who
    // keeps it, and the other goes once no legal hold is open.
    sqlx::query(
        "WITH erased AS (
             INSERT INTO policy_directory_people
                 (workspace_id, display_name, active, left_on, left_at, details_erased_at)
             VALUES ($1, 'Person', false, now(), now(), now()) RETURNING id),
         hired AS (
             INSERT INTO policy_directory_people (workspace_id, external_ref, display_name)
             VALUES ($1, 'okta:given', 'New hire')),
         held AS (
             INSERT INTO evidence_legal_holds
                 (workspace_id, evidence_class, title, reason, placed_by_member_id, request_id)
             VALUES ($1, 'people_records', 'Hold', 'Case', 'operator', 'account-hold'))
         INSERT INTO people_source_accounts
             (workspace_id, provider, account_id, state, source_status, erased_person_id)
         SELECT $1, 'okta', account, 'deleted', 'DELETED', erased.id
         FROM erased, unnest(ARRAY['given', 'own']) AS account",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    for (step, left) in [
        ("held", ["given", "own"].as_slice()),
        ("released", &["given"]),
    ] {
        if step == "released" {
            sqlx::query(
                "UPDATE evidence_legal_holds
                 SET released_at = now(), released_by_member_id = 'operator', release_reason = 'Closed'
                 WHERE workspace_id = $1",
            )
            .bind(&f.workspace)
            .execute(&f.pool)
            .await
            .unwrap();
        }
        let mut connection = f.pool.acquire().await.unwrap();
        open_compliance_connectors::people_source::remove_erased(
            &mut connection,
            &f.workspace,
            open_compliance_connectors::connector_contract::Provider::Okta,
        )
        .await
        .unwrap();
        let accounts: Vec<String> = sqlx::query_scalar(
            "SELECT account_id FROM people_source_accounts
             WHERE workspace_id = $1 AND account_id IN ('given', 'own') ORDER BY account_id",
        )
        .bind(&f.workspace)
        .fetch_all(&mut *connection)
        .await
        .unwrap();
        assert_eq!(accounts, left, "{step}");
    }
}
