use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn material_revision_opens_new_round_while_minor_revision_does_not() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let (policy_id, _) = f
        .publish_v1(
            "a3",
            "Acceptable Use Policy",
            "Version 1: company equipment is for authorized work.",
        )
        .await;

    let p1_cookie = f.participant("p1").await;
    let _ = f.participant("p2").await;

    let (status, round1) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "round-v1",
            "trigger": "initial",
            "memberIds": ["p1", "p2"],
            "dueDays": 14,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round1}");
    let round1_id = round1["round"]["id"].as_str().unwrap().to_owned();
    let p1_v1_assignment = find_recipient(&round1, |r| r["memberId"] == "p1")["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();
    let _ = f
        .acknowledge_as(&p1_cookie, "p1", &p1_v1_assignment, "ack-v1")
        .await;

    // 1. Publish a MINOR v2: must NOT open a new distribution round.
    f.publish_revision(RevisionSpec {
        policy_id: &policy_id,
        expected_revision: 1,
        req: "v2-minor",
        title: "Acceptable Use Policy",
        content: "Version 2: company equipment is for authorized work (minor clarification).",
        change_class: "minor",
        change_reason: Some("Clarified phrasing without changing obligations."),
        effective_from: None,
    })
    .await;

    let (status, after_minor) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after_minor}");
    assert_eq!(after_minor["rounds"].as_array().unwrap().len(), 1);
    assert_eq!(after_minor["rounds"][0]["id"], round1_id);
    assert!(after_minor["rounds"][0]["closedAt"].is_null());
    assert_eq!(after_minor["rounds"][0]["counts"]["acknowledged"], 1);

    // 2. Publish a MATERIAL v3 effective today: automatically opens Round 2 and closes Round 1.
    f.publish_revision(RevisionSpec {
        policy_id: &policy_id,
        expected_revision: 2,
        req: "v3-material",
        title: "Acceptable Use Policy",
        content: "Version 3: added mandatory endpoint encryption requirement.",
        change_class: "material",
        change_reason: None,
        effective_from: None,
    })
    .await;

    let (status, after_material) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after_material}");
    let rounds = after_material["rounds"].as_array().unwrap();
    assert_eq!(rounds.len(), 2, "{after_material}");
    let r2 = rounds.iter().find(|r| r["roundNumber"] == 2).unwrap();
    let r1 = rounds.iter().find(|r| r["roundNumber"] == 1).unwrap();
    assert_eq!(r2["revision"], 3);
    assert_eq!(r2["trigger"], "material_revision");
    assert!(r2["closedAt"].is_null());
    assert_eq!(r2["counts"]["requiredTotal"], 2);
    assert_eq!(r2["counts"]["pending"], 2);
    assert_eq!(r2["counts"]["acknowledged"], 0);
    assert!(r1["closedAt"].is_string());
    assert_eq!(r1["counts"]["acknowledged"], 1);

    // Participant p1 receives a fresh pending assignment for v3.
    let (status, mine) = call(&f.app, MINE, Some(&p1_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{mine}");
    assert!(
        mine["assignments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["revision"] == 3 && a["acknowledgedAt"].is_null()),
        "{mine}"
    );

    // 3. Future-dated MATERIAL v4 must NOT close Round 2 prematurely.
    let future_date = (today + Days::new(30)).format("%Y-%m-%d").to_string();
    f.publish_revision(RevisionSpec {
        policy_id: &policy_id,
        expected_revision: 3,
        req: "v4-future",
        title: "Acceptable Use Policy",
        content: "Version 4: future-dated AI tool governance rules.",
        change_class: "material",
        change_reason: None,
        effective_from: Some(&future_date),
    })
    .await;

    let (status, while_future) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{while_future}");
    assert_eq!(while_future["rounds"].as_array().unwrap().len(), 2);
    let r2_still_open = while_future["rounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["roundNumber"] == 2)
        .unwrap();
    assert!(r2_still_open["closedAt"].is_null());

    // Once v4's effective_from arrives, distribution read activates Round 3 automatically.
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 4",
    )
    .bind(&f.workspace)
    .bind(policy_id.parse::<i64>().unwrap())
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, after_effective) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after_effective}");
    let rounds = after_effective["rounds"].as_array().unwrap();
    assert_eq!(rounds.len(), 3, "{after_effective}");
    let r3 = rounds.iter().find(|r| r["roundNumber"] == 3).unwrap();
    assert_eq!(r3["revision"], 4);
    assert_eq!(r3["trigger"], "material_revision");
    assert!(r3["closedAt"].is_null());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn renewal_round_opens_fresh_pending_while_preserving_prior_acknowledgements() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let (policy_id, _) = f
        .publish_v1(
            "a4",
            "Code of Conduct",
            "Annual renewal policy text for all staff.",
        )
        .await;

    let p1_cookie = f.participant("p1").await;
    let _ = f.participant("p2").await;

    let (status, round1) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "round-1",
            "trigger": "initial",
            "memberIds": ["p1", "p2"],
            "dueDays": 14,
            "renewalIntervalMonths": 6,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round1}");
    let round1_id = round1["round"]["id"].as_str().unwrap().to_owned();
    let p1_r1_assignment_str = find_recipient(&round1, |r| r["memberId"] == "p1")["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();
    let p1_r1_assignment = p1_r1_assignment_str.parse::<i64>().unwrap();
    let _ = f
        .acknowledge_as(&p1_cookie, "p1", &p1_r1_assignment_str, "ack-r1")
        .await;

    // Snapshot Round 1's recorded acknowledgement and assignment row before renewal.
    let ack_before: (i64, String, DateTime<Utc>) = sqlx::query_as(
        "SELECT assignment_id, request_id, acknowledged_at
         FROM policy_acknowledgements
         WHERE workspace_id = $1 AND assignment_id = $2",
    )
    .bind(&f.workspace)
    .bind(p1_r1_assignment)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let assignment_before: (i64, i32, String, String, DateTime<Utc>) = sqlx::query_as(
        "SELECT id, revision, recipient_member_id, revision_digest, assigned_at
         FROM policy_acknowledgement_assignments
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(p1_r1_assignment)
    .fetch_one(&f.pool)
    .await
    .unwrap();

    // Manual renewal round on the same version using saved policy audience rules.
    let (status, round2) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "round-2-renewal",
            "trigger": "renewal",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round2}");
    let round2_id = round2["round"]["id"].as_str().unwrap().to_owned();
    assert_eq!(round2["round"]["roundNumber"], 2);
    assert_eq!(round2["round"]["trigger"], "renewal");
    assert_eq!(round2["round"]["revision"], 1);
    assert_eq!(round2["counts"]["pending"], 2);
    assert_eq!(round2["counts"]["acknowledged"], 0);

    // Round 1's SQL rows remain byte-for-byte unchanged.
    let ack_after: (i64, String, DateTime<Utc>) = sqlx::query_as(
        "SELECT assignment_id, request_id, acknowledged_at
         FROM policy_acknowledgements
         WHERE workspace_id = $1 AND assignment_id = $2",
    )
    .bind(&f.workspace)
    .bind(p1_r1_assignment)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let assignment_after: (i64, i32, String, String, DateTime<Utc>) = sqlx::query_as(
        "SELECT id, revision, recipient_member_id, revision_digest, assigned_at
         FROM policy_acknowledgement_assignments
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(p1_r1_assignment)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(ack_after, ack_before);
    assert_eq!(assignment_after, assignment_before);

    let (status, r1_after) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r1_after}");
    assert_eq!(r1_after["counts"]["acknowledged"], 1);

    // Verify setup-checklist does not double-count renewal rounds (counts only active round 2).
    let read_ack_step = |checklist: &Value| -> (i64, i64) {
        let step = checklist["stages"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|stage| stage["steps"].as_array().unwrap().iter())
            .find(|step| step["key"] == "policies_acknowledged")
            .expect("policies_acknowledged step");
        (
            step["counts"][0]["done"].as_i64().unwrap(),
            step["counts"][0]["total"].as_i64().unwrap(),
        )
    };
    let (status, checklist_before_r2_ack) = call(
        &f.app,
        "/api/workspace/setup-checklist",
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{checklist_before_r2_ack}");
    assert_eq!(read_ack_step(&checklist_before_r2_ack), (0, 2));

    // Participant p1 receives a fresh pending assignment for Round 2 and can acknowledge it.
    let p1_r2_assignment = find_recipient(&round2, |r| r["memberId"] == "p1")["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(p1_r2_assignment, p1_r1_assignment_str);
    let _ = f
        .acknowledge_as(&p1_cookie, "p1", &p1_r2_assignment, "ack-r2")
        .await;

    let (status, checklist_after_r2_ack) = call(
        &f.app,
        "/api/workspace/setup-checklist",
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{checklist_after_r2_ack}");
    assert_eq!(read_ack_step(&checklist_after_r2_ack), (1, 2));

    // Link a control to the policy and verify GET /api/controls/{id}/policies reflects in-force rev.
    let (status, ctrl) = call(
        &f.app,
        "/api/controls",
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "ctrl-renewal",
            "title": "Annual Policy Review",
            "objective": "Ensure staff acknowledge the security policy annually.",
            "scope": "All staff",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": (today + Days::new(90)).format("%Y-%m-%d").to_string(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ctrl}");
    let control_id = ctrl["control"]["id"].as_str().unwrap().to_owned();
    let (status, linked) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/controls"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "link-renewal",
            "controlIds": [control_id],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    let (status, ctrl_policies) = call(
        &f.app,
        &format!("/api/controls/{control_id}/policies"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ctrl_policies}");
    assert_eq!(ctrl_policies["links"].as_array().unwrap().len(), 1);
    assert_eq!(ctrl_policies["links"][0]["policy"]["inForceRevision"], 1);

    let required_link = f.link_required_control(&policy_id, "req-renewal").await;
    assert_eq!(
        required_link["acknowledgements"],
        json!({"assigned": 2, "acknowledged": 1}),
        "{required_link}"
    );

    // Periodic renewal worker helper (`open_due_renewals_in_tx`) is idempotent.
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = statement_timestamp() - interval '200 days',
             next_renewal_on = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(round2_id.parse::<i64>().unwrap())
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();

    let mut tx1 = f.pool.begin().await.unwrap();
    let opened_first =
        open_compliance_controls::control_register::policies::distribution::open_due_renewals_in_tx(
            &mut tx1,
            Some(&f.workspace),
        )
        .await
        .unwrap();
    tx1.commit().await.unwrap();
    assert_eq!(opened_first, 1);

    let mut tx2 = f.pool.begin().await.unwrap();
    let opened_second =
        open_compliance_controls::control_register::policies::distribution::open_due_renewals_in_tx(
            &mut tx2,
            Some(&f.workspace),
        )
        .await
        .unwrap();
    tx2.commit().await.unwrap();
    assert_eq!(opened_second, 0);

    let (status, overview) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{overview}");
    assert_eq!(overview["rounds"].as_array().unwrap().len(), 3);
    let r3 = overview["rounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["roundNumber"] == 3)
        .unwrap();
    assert_eq!(r3["trigger"], "renewal");
    assert_eq!(r3["counts"]["pending"], 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn participant_acknowledges_only_self_only_in_force_and_cannot_read_audience_or_cross_workspace()
 {
    let f = Fixture::new().await;
    let (policy_id, _) = f
        .publish_v1(
            "a7",
            "Remote Work Security Policy",
            "Use encrypted company laptops on untrusted networks.",
        )
        .await;

    let p1_cookie = f.participant("p1").await;
    let p2_cookie = f.participant("p2").await;

    let (status, round) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "round-a7",
            "trigger": "initial",
            "memberIds": ["p1", "p2"],
            "dueDays": 14,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round}");
    let round_id = round["round"]["id"].as_str().unwrap().to_owned();
    let p1_aid = find_recipient(&round, |r| r["memberId"] == "p1")["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();
    let p2_aid = find_recipient(&round, |r| r["memberId"] == "p2")["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, p1_detail) =
        call(&f.app, &format!("{MINE}/{p1_aid}"), Some(&p1_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{p1_detail}");
    assert_eq!(
        p1_detail["policy"]["agreementStatement"],
        "I have read and understood this policy."
    );
    let v1_digest = p1_detail["policy"]["revisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    // p2 cannot read or acknowledge p1's assignment.
    let hidden = (StatusCode::NOT_FOUND, json!({"error": "not_found"}));
    assert_eq!(
        call(&f.app, &format!("{MINE}/{p1_aid}"), Some(&p2_cookie), None).await,
        hidden
    );
    assert_eq!(
        call(
            &f.app,
            &format!("{MINE}/{p1_aid}/acknowledge"),
            Some(&p2_cookie),
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "p2",
                "requestId": "steal-ack",
                "revisionDigest": v1_digest,
            })),
        )
        .await,
        hidden
    );

    // Participant calling operator audience/distribution/timeline/roster routes receives 403 role_not_allowed.
    let forbidden = (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}));
    for path in [
        format!("{AUDIENCE}/people"),
        format!("{AUDIENCE}/groups"),
        format!("{AUDIENCE}/exclusions"),
        format!("{POLICIES}/{policy_id}/distribution"),
        format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        format!("{POLICIES}/{policy_id}/timeline"),
        format!("{POLICIES}/{policy_id}/revisions/1/roster"),
    ] {
        assert_eq!(
            call(&f.app, &path, Some(&p1_cookie), None).await,
            forbidden,
            "path={path}"
        );
    }

    // Cross-workspace operator gets 404 byte-identical to missing policy.
    let missing_resp = call(
        &f.app,
        &format!("{POLICIES}/999999999/distribution"),
        Some(&f.foreign_operator),
        None,
    )
    .await;
    assert_eq!(missing_resp, hidden);
    for path in [
        format!("{POLICIES}/{policy_id}/distribution"),
        format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        format!("{POLICIES}/{policy_id}/timeline"),
        format!("{POLICIES}/{policy_id}/revisions/1/roster"),
    ] {
        assert_eq!(
            call(&f.app, &path, Some(&f.foreign_operator), None).await,
            missing_resp,
            "cross-workspace path={path}"
        );
    }

    // Also verify PUT /distribution/settings refuses cross-workspace with 404.
    assert_eq!(
        call_method(
            &f.app,
            Method::PUT,
            &format!("{POLICIES}/{policy_id}/distribution/settings"),
            Some(&f.foreign_operator),
            Some(json!({
                "workspaceId": f.foreign_workspace,
                "memberId": "operator",
                "requestId": "foreign-settings",
                "dueDays": 10,
            })),
        )
        .await,
        hidden
    );

    // p1 acknowledges v1 cleanly.
    let acked = f.acknowledge_as(&p1_cookie, "p1", &p1_aid, "p1-ack").await;
    assert!(acked["acknowledgedAt"].is_string());
    assert_eq!(acked["state"], "acknowledged");

    // Publish material v2 so v1 is superseded; p2 can no longer acknowledge superseded v1.
    f.publish_revision(RevisionSpec {
        policy_id: &policy_id,
        expected_revision: 1,
        req: "v2-supersede",
        title: "Remote Work Security Policy",
        content: "Version 2: mandatory hardware security keys.",
        change_class: "material",
        change_reason: None,
        effective_from: None,
    })
    .await;

    assert_eq!(
        call(&f.app, &format!("{MINE}/{p2_aid}"), Some(&p2_cookie), None).await,
        hidden
    );
    assert_eq!(
        call(
            &f.app,
            &format!("{MINE}/{p2_aid}/acknowledge"),
            Some(&p2_cookie),
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "p2",
                "requestId": "p2-late-v1",
                "revisionDigest": v1_digest,
            })),
        )
        .await,
        hidden
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn superseded_rounds_close_refuse_mutations_and_minor_revisions_preserve_renewal() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let _ = f.participant("p1").await;
    let _ = f.participant("p2").await;
    let p3 = f
        .create_directory_person("p3-extra", "Extra Staff", Some("extra@example.test"))
        .await;
    let p3_id = p3["id"].as_str().unwrap().to_owned();

    // 1. Explicit-dueOn Round 1 (no dueDays) closes and auto-reissues on material Rev 2.
    let (policy_id, _) = f
        .publish_v1("sup-v1", "Access Standard", "Version 1 text.")
        .await;
    let explicit_due = (today + Days::new(15)).format("%Y-%m-%d").to_string();
    let (status, r1) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "sup-r1",
            "trigger": "initial",
            "memberIds": ["p1"],
            "dueOn": explicit_due,
            "renewalIntervalMonths": 6,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r1}");
    let r1_id = r1["round"]["id"].as_str().unwrap().to_owned();
    let r1_rec_id = r1["recipients"][0]["id"].as_str().unwrap().to_owned();

    let today_str = today.format("%Y-%m-%d").to_string();
    f.publish_revision(RevisionSpec {
        policy_id: &policy_id,
        expected_revision: 1,
        req: "sup-v2",
        title: "Access Standard",
        content: "Version 2 material text.",
        change_class: "material",
        change_reason: Some("Material update"),
        effective_from: Some(&today_str),
    })
    .await;

    let (status, overview) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{overview}");
    let rounds = overview["rounds"].as_array().unwrap();
    assert_eq!(rounds.len(), 2, "{overview}");
    let r1_summary = rounds.iter().find(|r| r["id"] == r1_id).unwrap();
    assert!(r1_summary["closedAt"].is_string(), "{r1_summary}");
    let r2_summary = rounds.iter().find(|r| r["roundNumber"] == 2).unwrap();
    assert_eq!(r2_summary["revision"], 2);
    assert_eq!(r2_summary["trigger"], "material_revision");
    let r2_id = r2_summary["id"].as_str().unwrap().to_owned();

    // 2. Also verify explicit-dueOn Round 1 with saveAsPolicyDefaults: false still closes on Rev 2.
    let (p_no_def, _) = f
        .publish_v1("nodef-v1", "No Default Policy", "Initial text.")
        .await;
    let (status, nd_r1) = call(
        &f.app,
        &format!("{POLICIES}/{p_no_def}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "nodef-r1",
            "trigger": "initial",
            "memberIds": ["p1"],
            "dueOn": explicit_due,
            "saveAsPolicyDefaults": false,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{nd_r1}");
    f.publish_revision(RevisionSpec {
        policy_id: &p_no_def,
        expected_revision: 1,
        req: "nodef-v2",
        title: "No Default Policy",
        content: "Material v2 text.",
        change_class: "material",
        change_reason: Some("Major change"),
        effective_from: Some(&today_str),
    })
    .await;
    let (status, nd_overview) = call(
        &f.app,
        &format!("{POLICIES}/{p_no_def}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{nd_overview}");
    assert!(nd_overview["rounds"][0]["closedAt"].is_string());

    // 3. Mutating or reminding a closed superseded round returns 409 policy_recipient_closed.
    let (status, add_err) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{r1_id}/recipients"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "add-superseded",
            "personIds": [p3_id],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{add_err}");
    assert_eq!(add_err["error"], "policy_recipient_closed");

    let reas_superseded_url = format!(
        "{POLICIES}/{policy_id}/distribution/rounds/{r1_id}/recipients/{r1_rec_id}/reassign"
    );
    let (status, reas_err) = call(
        &f.app,
        &reas_superseded_url,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "reas-superseded",
            "dueOn": explicit_due,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{reas_err}");
    assert_eq!(reas_err["error"], "policy_recipient_closed");

    let (status, rem_err) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{r1_id}/remind"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "rem-superseded",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{rem_err}");
    assert_eq!(rem_err["error"], "policy_recipient_closed");

    // 4. Periodic renewal survives a minor revision (opens Round 3 on in-force Rev 3).
    f.publish_revision(RevisionSpec {
        policy_id: &policy_id,
        expected_revision: 2,
        req: "sup-v3-minor",
        title: "Access Standard",
        content: "Version 3 typo fix.",
        change_class: "minor",
        change_reason: Some("Fix typo"),
        effective_from: Some(&today_str),
    })
    .await;
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = statement_timestamp() - interval '200 days',
             next_renewal_on = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(r2_id.parse::<i64>().unwrap())
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();

    let mut tx = f.pool.begin().await.unwrap();
    let opened =
        open_compliance_controls::control_register::policies::distribution::open_due_renewals_in_tx(
            &mut tx,
            Some(&f.workspace),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(opened, 1);

    let (status, after_renewal) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after_renewal}");
    let r3 = after_renewal["rounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["roundNumber"] == 3)
        .unwrap();
    assert_eq!(r3["revision"], 3);
    assert_eq!(r3["trigger"], "renewal");
    assert!(r3["nextRenewalOn"].is_string());

    // 5. Clearing renewalIntervalMonths: null clears nextRenewalOn on the open round.
    let (status, cleared) = call_method(
        &f.app,
        Method::PUT,
        &format!("{POLICIES}/{policy_id}/distribution/settings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "clear-renewal",
            "dueDays": 14,
            "renewalIntervalMonths": null,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    let r3_after = cleared["rounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["roundNumber"] == 3)
        .unwrap();
    assert!(r3_after["nextRenewalOn"].is_null(), "{r3_after}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn minor_revision_keeps_open_round_completable_consistent_and_manageable() {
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
    let today_str = today.format("%Y-%m-%d").to_string();
    let future_str = (today + Days::new(10)).format("%Y-%m-%d").to_string();

    let p1_cookie = f.participant("p1").await;
    let p2_cookie = f.participant("p2").await;
    let _p3_cookie = f.participant("p3").await;
    let _p4_cookie = f.participant("p4").await;
    let _p5_cookie = f.participant("p5").await;
    for (id, name, email) in [
        ("p1", "Alice Acknowledged", "p1@northwind.example"),
        ("p2", "Bob Pending", "p2@northwind.example"),
        ("p3", "Cara Joiner", "p3@northwind.example"),
        ("p4", "Devon Excluded", "p4@northwind.example"),
        ("p5", "Elena DirectAdd", "p5@northwind.example"),
    ] {
        f.set_profile(id, name, Some(email)).await;
    }

    let group = f
        .create_group(
            "minor-grp",
            "Engineering",
            vec![],
            vec!["p1".to_owned(), "p2".to_owned(), "p4".to_owned()],
        )
        .await;
    let group_id = group["id"].as_str().unwrap().to_owned();
    let p4_person_id = group["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["memberId"] == "p4")
        .unwrap()["personId"]
        .as_str()
        .unwrap()
        .to_owned();

    let (policy_id, _) = f
        .publish_v1(
            "minor-p1",
            "Security Policy v1",
            "Original approved policy text.",
        )
        .await;
    let _ = f.link_required_control(&policy_id, "minor-req").await;

    // Exclude p4 before issuing Round 1 so lifting the exclusion is tested after the minor revision.
    let (status, excl) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "minor-excl-p4",
            "personId": p4_person_id,
            "policyId": policy_id,
            "reason": "Parental leave",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{excl}");
    let excl_id = excl["exclusion"]["id"].as_str().unwrap().to_owned();

    // Issue Round 1 targeting Engineering (`p1`, `p2` required; `p4` excluded).
    let (status, round1) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "minor-r1",
            "trigger": "initial",
            "groupIds": [group_id],
            "dueDays": 14,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round1}");
    let round1_id = round1["round"]["id"].as_str().unwrap().to_owned();
    let p1_aid = find_recipient(&round1, |r| r["memberId"] == "p1")["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();
    let p2_row = find_recipient(&round1, |r| r["memberId"] == "p2");
    let p2_rec_id = p2_row["id"].as_str().unwrap().to_owned();
    let p2_aid = p2_row["assignmentId"].as_str().unwrap().to_owned();

    // Capture Rev 1 digest and let p1 acknowledge Rev 1 BEFORE any minor revision.
    let (status, p2_rev1_detail) =
        call(&f.app, &format!("{MINE}/{p2_aid}"), Some(&p2_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{p2_rev1_detail}");
    let rev1_digest = p2_rev1_detail["policy"]["revisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    let p1_ack = f
        .acknowledge_as(&p1_cookie, "p1", &p1_aid, "minor-ack-p1")
        .await;
    let p1_acked_at = p1_ack["acknowledgedAt"].as_str().unwrap().to_owned();
    assert_eq!(p1_ack["revisionDigest"], rev1_digest);

    // Make p2 overdue so Overview Needs Attention and My Work overdue counts are exercised.
    let overdue_day = today - Days::new(2);
    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET due_on = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(p2_rec_id.parse::<i64>().unwrap())
    .bind(overdue_day)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE policy_acknowledgement_assignments
         SET due_on = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(p2_aid.parse::<i64>().unwrap())
    .bind(overdue_day)
    .execute(&f.pool)
    .await
    .unwrap();

    // 1. Future-dated minor rev 2 (`effectiveFrom = today + 10`) keeps Round 1 on rev 1 until
    // its effective date arrives, then follows rev 2 once effective_from <= today.
    let _ = f
        .publish_revision(RevisionSpec {
            policy_id: &policy_id,
            expected_revision: 1,
            req: "minor-v2-future",
            title: "Security Policy v2 Future Minor",
            content: "Future minor clarification.",
            change_class: "minor",
            change_reason: Some("Clarify wording"),
            effective_from: Some(&future_str),
        })
        .await;
    let (status, p2_before_eff) =
        call(&f.app, &format!("{MINE}/{p2_aid}"), Some(&p2_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{p2_before_eff}");
    assert_eq!(p2_before_eff["policy"]["revision"], 1);

    // Advance future minor rev 2 to take effect today.
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 2",
    )
    .bind(&f.workspace)
    .bind(policy_id.parse::<i64>().unwrap())
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();
    let (status, p2_on_v2) =
        call(&f.app, &format!("{MINE}/{p2_aid}"), Some(&p2_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{p2_on_v2}");
    assert_eq!(p2_on_v2["policy"]["revision"], 2);
    assert_eq!(
        p2_on_v2["policy"]["title"],
        "Security Policy v2 Future Minor"
    );

    // /revisions/{revision}/acknowledgements filters by effective.revision so rev 1 returns only
    // p1 (acknowledged rev 1) and rev 2 returns pending p2 (353-47).
    let (status, rev1_acks_on_v2) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/acknowledgements"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev1_acks_on_v2}");
    let rev1_rows_on_v2 = rev1_acks_on_v2["assignments"].as_array().unwrap();
    assert_eq!(rev1_rows_on_v2.len(), 1, "{rev1_acks_on_v2}");
    assert_eq!(rev1_rows_on_v2[0]["recipientMemberId"], "p1");
    assert_eq!(rev1_rows_on_v2[0]["revision"], 1);

    let (status, rev2_acks_on_v2) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/2/acknowledgements"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev2_acks_on_v2}");
    let rev2_rows_on_v2 = rev2_acks_on_v2["assignments"].as_array().unwrap();
    assert_eq!(rev2_rows_on_v2.len(), 1, "{rev2_acks_on_v2}");
    assert_eq!(rev2_rows_on_v2[0]["recipientMemberId"], "p2");
    assert_eq!(rev2_rows_on_v2[0]["revision"], 2);
    assert_eq!(
        rev2_rows_on_v2[0]["title"],
        "Security Policy v2 Future Minor"
    );

    // 2. Immediate minor rev 3 (`effectiveFrom = today`): Round 1 stays open, follows rev 3.
    let _ = f
        .publish_revision(RevisionSpec {
            policy_id: &policy_id,
            expected_revision: 2,
            req: "minor-v3-imm",
            title: "Security Policy v3 Typo Fix",
            content: "Updated policy text with typo fix.",
            change_class: "minor",
            change_reason: Some("Fix spelling typo"),
            effective_from: Some(&today_str),
        })
        .await;

    // 3. Pending participant p2 remains visible in /api/policy-acknowledgements and /api/my-work
    // and reads rev 3's title, content, and digest.
    let (status, p2_mine) = call(&f.app, MINE, Some(&p2_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{p2_mine}");
    assert_eq!(p2_mine["assignments"].as_array().unwrap().len(), 1);
    assert_eq!(p2_mine["assignments"][0]["revision"], 3);
    assert_eq!(
        p2_mine["assignments"][0]["title"],
        "Security Policy v3 Typo Fix"
    );
    let rev3_digest = p2_mine["assignments"][0]["revisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(rev3_digest, rev1_digest);

    let (status, p2_work) = call(&f.app, MY_WORK, Some(&p2_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{p2_work}");
    let overdue_items = p2_work["groups"]["overdue"]["items"].as_array().unwrap();
    assert_eq!(overdue_items.len(), 1, "{p2_work}");
    assert_eq!(overdue_items[0]["kind"], "policy_acknowledgement");
    assert_eq!(overdue_items[0]["revision"], 3);
    assert_eq!(overdue_items[0]["title"], "Security Policy v3 Typo Fix");

    let (status, p2_detail) =
        call(&f.app, &format!("{MINE}/{p2_aid}"), Some(&p2_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{p2_detail}");
    assert_eq!(p2_detail["policy"]["revision"], 3);
    assert_eq!(
        p2_detail["policy"]["content"],
        "Updated policy text with typo fix."
    );
    assert_eq!(p2_detail["policy"]["revisionDigest"], rev3_digest);

    // 4. All 5 surfaces agree on counts: 1 acknowledged (p1), 1 overdue (p2), 2 assigned/required.
    let (status, rd_detail) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rd_detail}");
    assert!(rd_detail["round"]["closedAt"].is_null(), "{rd_detail}");
    assert_eq!(rd_detail["policyTitle"], "Security Policy v3 Typo Fix");
    assert_eq!(rd_detail["counts"]["acknowledged"], 1);
    assert_eq!(rd_detail["counts"]["overdue"], 1);
    assert_eq!(rd_detail["counts"]["requiredTotal"], 2);
    let p1_rec_after = find_recipient(&rd_detail, |r| r["memberId"] == "p1");
    assert_eq!(p1_rec_after["acknowledgedAt"], p1_acked_at);
    assert_eq!(p1_rec_after["acknowledgedRevisionDigest"], rev1_digest);

    let (status, dist_overview) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dist_overview}");
    assert_eq!(dist_overview["latestOpenRoundId"], round1_id);
    assert_eq!(dist_overview["latestOpenCounts"]["acknowledged"], 1);
    assert_eq!(dist_overview["latestOpenCounts"]["overdue"], 1);

    let (status, attention) = call(&f.app, NEEDS_ATTENTION, Some(&f.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{attention}");
    let overdue_group = &attention["groups"]["overduePolicyAcknowledgements"];
    assert_eq!(overdue_group["total"], 1, "{attention}");
    assert_eq!(overdue_group["rows"][0]["id"], policy_id);
    assert_eq!(overdue_group["rows"][0]["revision"], 3);
    assert!(
        overdue_group["rows"][0]["label"]
            .as_str()
            .unwrap()
            .contains("1 overdue"),
        "{overdue_group}"
    );

    let (status, checklist) = call(
        &f.app,
        "/api/workspace/setup-checklist",
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{checklist}");
    let ack_step = checklist["stages"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|s| s["steps"].as_array().unwrap().iter())
        .find(|s| s["key"] == "policies_acknowledged")
        .unwrap();
    assert_eq!(ack_step["counts"][0]["done"], 1);
    assert_eq!(ack_step["counts"][0]["total"], 2);

    let req_policy = f.required_access_control_policy().await;
    assert_eq!(
        req_policy["acknowledgements"],
        json!({"assigned": 2, "acknowledged": 1}),
        "{req_policy}"
    );

    // 5. Operator management (remind, reassign, add_round_recipients, joiner, lifted exclusion)
    // all continue working cleanly on open Round 1 after the minor revision.
    let (status, reminded) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round1_id}/remind"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "minor-remind",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reminded}");
    assert_eq!(reminded["remindedCount"], 1);

    let new_due = (today + Days::new(7)).format("%Y-%m-%d").to_string();
    let (status, reassigned) = call(
        &f.app,
        &format!(
            "{POLICIES}/{policy_id}/distribution/rounds/{round1_id}/recipients/{p2_rec_id}/reassign"
        ),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "minor-reassign",
            "dueOn": new_due,
            "reason": "Extended deadline after typo fix",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reassigned}");
    assert_eq!(
        find_recipient(&reassigned, |r| r["id"] == p2_rec_id)["dueOn"],
        new_due
    );

    let (status, added_rec) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round1_id}/recipients"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "minor-add-p5",
            "memberIds": ["p5"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{added_rec}");
    assert_eq!(added_rec["counts"]["requiredTotal"], 3);

    let (status, joined) = call(
        &f.app,
        &format!("{AUDIENCE}/groups/{group_id}/members"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "minor-join-p3",
            "memberIds": ["p3"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{joined}");
    assert_eq!(joined["propagatedRoundsCount"], 1);

    let (status, ended_excl) = call(
        &f.app,
        &format!("{AUDIENCE}/exclusions/{excl_id}/end"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "minor-end-excl",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ended_excl}");
    assert_eq!(ended_excl["affectedRecipientsCount"], 1);

    // 6. Stale rev 1 digest is refused; acknowledging with rev 3 digest succeeds and preserves p1's
    // original rev 1 acknowledgement digest.
    let (status, stale_err) = call(
        &f.app,
        &format!("{MINE}/{p2_aid}/acknowledge"),
        Some(&p2_cookie),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "p2",
            "requestId": "minor-ack-p2-stale",
            "revisionDigest": rev1_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{stale_err}");
    assert_eq!(stale_err["error"], "policy_revision_digest_mismatch");

    let p2_acked = f
        .acknowledge_as(&p2_cookie, "p2", &p2_aid, "minor-ack-p2-v3")
        .await;
    assert_eq!(p2_acked["revision"], 3);
    assert_eq!(p2_acked["revisionDigest"], rev3_digest);

    // Dated roster for minor rev 3 resolves governing Round 1 cleanly (p1 + p2 acknowledged,
    // p3 + p4 + p5 pending -> 2 acknowledged, 3 pending, 5 required).
    let (status, rev3_roster) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/3/roster?asOf={today_str}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev3_roster}");
    assert_eq!(rev3_roster["counts"]["acknowledged"], 2);
    assert_eq!(rev3_roster["counts"]["requiredTotal"], 5);

    // After rev 3 takes effect and p2 acknowledges rev 3, each /revisions/{n}/acknowledgements
    // endpoint returns only rows whose projected revision equals {n} (353-47).
    let (status, rev1_acks) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/acknowledgements"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev1_acks}");
    let rev1_list = rev1_acks["assignments"].as_array().unwrap();
    assert_eq!(rev1_list.len(), 1, "{rev1_acks}");
    assert_eq!(rev1_list[0]["recipientMemberId"], "p1");
    assert_eq!(rev1_list[0]["revision"], 1);

    let (status, rev2_acks) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/2/acknowledgements"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev2_acks}");
    assert!(
        rev2_acks["assignments"].as_array().unwrap().is_empty(),
        "{rev2_acks}"
    );

    let (status, rev3_acks) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/3/acknowledgements"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev3_acks}");
    let rev3_list = rev3_acks["assignments"].as_array().unwrap();
    assert_eq!(rev3_list.len(), 4, "{rev3_acks}");
    assert!(
        rev3_list.iter().all(|row| row["revision"] == 3),
        "{rev3_acks}"
    );
    assert!(
        rev3_list
            .iter()
            .any(|row| row["recipientMemberId"] == "p2" && row["state"] == "acknowledged"),
        "{rev3_acks}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn same_day_material_revision_and_due_renewal_opens_single_material_round() {
    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let tomorrow_str = (today + Days::new(1)).format("%Y-%m-%d").to_string();

    let _ = f.participant("p1").await;
    let _ = f.participant("p2").await;
    let group = f
        .create_group(
            "col-grp",
            "Staff",
            vec![],
            vec!["p1".to_owned(), "p2".to_owned()],
        )
        .await;
    let group_id = group["id"].as_str().unwrap().to_owned();

    let (policy_id, _) = f
        .publish_v1("col-p1", "Access Control Policy", "Version 1 text.")
        .await;

    let (status, _) = call_method(
        &f.app,
        Method::PUT,
        &format!("{POLICIES}/{policy_id}/distribution/settings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "col-settings",
            "dueDays": 14,
            "renewalIntervalMonths": 12,
            "groupIds": [group_id],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, round1) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "col-r1",
            "trigger": "initial",
            "groupIds": [group_id],
            "dueDays": 14,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round1}");
    let round1_id: i64 = round1["round"]["id"].as_str().unwrap().parse().unwrap();

    // Schedule Round 1's renewal due today, AND publish a future-dated material rev 2 that arrives
    // on the exact same UTC day (`today`).
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = statement_timestamp() - interval '365 days',
             next_renewal_on = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(round1_id)
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();

    let _ = f
        .publish_revision(RevisionSpec {
            policy_id: &policy_id,
            expected_revision: 1,
            req: "col-v2-mat",
            title: "Access Control Policy",
            content: "Version 2 material update.",
            change_class: "material",
            change_reason: Some("Annual material revision"),
            effective_from: Some(&tomorrow_str),
        })
        .await;
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 2",
    )
    .bind(&f.workspace)
    .bind(policy_id.parse::<i64>().unwrap())
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();

    // 1. Direct `open_due_renewals_in_tx` MUST skip policies with an un-distributed due material
    // revision (353-3).
    let mut tx = f.pool.begin().await.unwrap();
    let skipped_renewals =
        open_compliance_controls::control_register::policies::distribution::open_due_renewals_in_tx(
            &mut tx,
            Some(&f.workspace),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(skipped_renewals, 0);

    // 2. Standalone scheduler tick (`distribution::run_once`, no SMTP/webhook required — 353-2)
    // opens exactly 1 `material_revision` round on rev 2 and 0 duplicate `renewal` rounds.
    let (activated, renewed) =
        open_compliance_controls::control_register::policies::distribution::run_once(
            &f.pool,
            Some(&f.workspace),
        )
        .await
        .unwrap();
    assert_eq!((activated, renewed), (1, 0));

    let (status, overview) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{overview}");
    let rounds = overview["rounds"].as_array().unwrap();
    assert_eq!(rounds.len(), 2, "{overview}");
    assert_eq!(rounds[0]["roundNumber"], 2);
    assert_eq!(rounds[0]["revision"], 2);
    assert_eq!(rounds[0]["trigger"], "material_revision");
    assert!(rounds[0]["closedAt"].is_null());
    assert!(rounds[1]["closedAt"].is_string());

    // Second tick is completely idempotent.
    let (activated_again, renewed_again) =
        open_compliance_controls::control_register::policies::distribution::run_once(
            &f.pool,
            Some(&f.workspace),
        )
        .await
        .unwrap();
    assert_eq!((activated_again, renewed_again), (0, 0));

    // 3. When no material revision is pending and Round 2's renewal date arrives, `run_once` opens
    // exactly 1 `renewal` round independently of SMTP/webhook.
    let round2_id: i64 = rounds[0]["id"].as_str().unwrap().parse().unwrap();
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = statement_timestamp() - interval '365 days',
             next_renewal_on = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(round2_id)
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();

    let (mat_r3, ren_r3) =
        open_compliance_controls::control_register::policies::distribution::run_once(
            &f.pool,
            Some(&f.workspace),
        )
        .await
        .unwrap();
    assert_eq!((mat_r3, ren_r3), (0, 1));
    let (mat_r3_again, ren_r3_again) =
        open_compliance_controls::control_register::policies::distribution::run_once(
            &f.pool,
            Some(&f.workspace),
        )
        .await
        .unwrap();
    assert_eq!((mat_r3_again, ren_r3_again), (0, 0));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn minor_revision_over_future_material_revision_activates_material_round_and_blocks_renewal()
{
    use open_compliance_controls::control_register::policies::distribution::{
        activate_due_material_revisions_on_day_in_tx, open_due_renewals_on_day_in_tx,
    };

    let f = Fixture::new().await;
    let today = f.today_utc().await;
    let today_str = today.format("%Y-%m-%d").to_string();
    let tomorrow_str = (today + Days::new(1)).format("%Y-%m-%d").to_string();

    let p1_cookie = f.participant("p1").await;
    let _ = f.participant("p2").await;
    let group = f
        .create_group(
            "mrm-grp",
            "Engineering",
            vec![],
            vec!["p1".to_owned(), "p2".to_owned()],
        )
        .await;
    let group_id = group["id"].as_str().unwrap().to_owned();

    // 1. Policy P1 with saved audience rules + Round 1 whose renewal arrives on the same day as
    // future material rev 2 + same-day minor rev 3 (353-40).
    let (policy_id, _) = f
        .publish_v1("mrm-p1", "Data Handling Policy", "Version 1 rules.")
        .await;
    let policy_id_i64: i64 = policy_id.parse().unwrap();

    let (status, _) = call_method(
        &f.app,
        Method::PUT,
        &format!("{POLICIES}/{policy_id}/distribution/settings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mrm-settings",
            "dueDays": 14,
            "renewalIntervalMonths": 12,
            "groupIds": [group_id],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, round1) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mrm-r1",
            "trigger": "initial",
            "groupIds": [group_id],
            "dueDays": 14,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round1}");
    let round1_id = round1["round"]["id"].as_str().unwrap().to_owned();
    let round1_i64: i64 = round1_id.parse().unwrap();

    // Publish future-dated material rev 2, then future-dated minor rev 3 on the same future day.
    let _ = f
        .publish_revision(RevisionSpec {
            policy_id: &policy_id,
            expected_revision: 1,
            req: "mrm-v2-mat",
            title: "Data Handling Policy",
            content: "Version 2 material retention changes.",
            change_class: "material",
            change_reason: Some("New retention window"),
            effective_from: Some(&tomorrow_str),
        })
        .await;
    let _ = f
        .publish_revision(RevisionSpec {
            policy_id: &policy_id,
            expected_revision: 2,
            req: "mrm-v3-min",
            title: "Data Handling Policy",
            content: "Version 3 typo fix over retention changes.",
            change_class: "minor",
            change_reason: Some("Fix typo"),
            effective_from: Some(&tomorrow_str),
        })
        .await;

    // Before the future effective date arrives, Round 1 remains open and active.
    let (status, ov_before) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ov_before}");
    assert_eq!(ov_before["latestOpenRoundId"], round1_id);
    assert_eq!(ov_before["rounds"].as_array().unwrap().len(), 1);

    // Advance rev 2 and rev 3 to take effect today, and make Round 1's renewal due today too.
    sqlx::query(
        "UPDATE policy_distribution_rounds
         SET issued_at = statement_timestamp() - interval '365 days',
             next_renewal_on = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(round1_i64)
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision IN (2, 3)",
    )
    .bind(&f.workspace)
    .bind(policy_id_i64)
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();

    // Calling open_due_renewals_on_day_in_tx FIRST must return 0 (never falls through to renewal).
    let mut tx = f.pool.begin().await.unwrap();
    let renewals = open_due_renewals_on_day_in_tx(&mut tx, Some(&f.workspace), today)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(renewals, 0);

    // Calling activate_due_material_revisions_on_day_in_tx closes Round 1 and opens Round 2
    // (`trigger = "material_revision"`, `revision = 3`).
    let mut tx = f.pool.begin().await.unwrap();
    let activated =
        activate_due_material_revisions_on_day_in_tx(&mut tx, Some(&f.workspace), None, today)
            .await
            .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(activated, 1);

    // Re-running activation is idempotent (0 opened).
    let mut tx = f.pool.begin().await.unwrap();
    let activated_again =
        activate_due_material_revisions_on_day_in_tx(&mut tx, Some(&f.workspace), None, today)
            .await
            .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(activated_again, 0);

    let (status, ov_after) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ov_after}");
    let rounds = ov_after["rounds"].as_array().unwrap();
    assert_eq!(rounds.len(), 2, "{ov_after}");
    assert_eq!(rounds[0]["roundNumber"], 2);
    assert_eq!(rounds[0]["revision"], 3);
    assert_eq!(rounds[0]["trigger"], "material_revision");
    assert!(rounds[0]["closedAt"].is_null());
    let round2_id = rounds[0]["id"].as_str().unwrap().to_owned();
    assert_eq!(ov_after["latestOpenRoundId"], round2_id);
    assert!(rounds[1]["closedAt"].is_string());

    // Participant p1 can read and acknowledge Round 2 on rev 3 (201 Created).
    let (status, p1_mine) = call(&f.app, MINE, Some(&p1_cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{p1_mine}");
    let p1_assignment = p1_mine["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["policyId"] == policy_id)
        .unwrap();
    assert_eq!(p1_assignment["revision"], 3);
    assert_eq!(p1_assignment["roundNumber"], 2);
    let p1_aid = p1_assignment["id"].as_str().unwrap().to_owned();
    let p1_acked = f
        .acknowledge_as(&p1_cookie, "p1", &p1_aid, "mrm-ack-p1-r2")
        .await;
    assert_eq!(p1_acked["revision"], 3);

    // 2. Policy P2 with NO saved audience rules: Round 1 closes without staying stranded open.
    let (p2_policy, _) = f.publish_v1("mrm-p2", "Ad-hoc Policy", "Ad-hoc v1.").await;
    let p2_pid: i64 = p2_policy.parse().unwrap();
    let (status, p2_r1) = call(
        &f.app,
        &format!("{POLICIES}/{p2_policy}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mrm-p2-r1",
            "trigger": "initial",
            "memberIds": ["p1"],
            "dueDays": 14,
            "saveAsPolicyDefaults": false,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{p2_r1}");
    let _ = f
        .publish_revision(RevisionSpec {
            policy_id: &p2_policy,
            expected_revision: 1,
            req: "mrm-p2-v2",
            title: "Ad-hoc Policy",
            content: "Ad-hoc material v2.",
            change_class: "material",
            change_reason: Some("Material"),
            effective_from: Some(&tomorrow_str),
        })
        .await;
    let _ = f
        .publish_revision(RevisionSpec {
            policy_id: &p2_policy,
            expected_revision: 2,
            req: "mrm-p2-v3",
            title: "Ad-hoc Policy",
            content: "Ad-hoc minor v3.",
            change_class: "minor",
            change_reason: Some("Typo"),
            effective_from: Some(&tomorrow_str),
        })
        .await;
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision IN (2, 3)",
    )
    .bind(&f.workspace)
    .bind(p2_pid)
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();

    let mut tx = f.pool.begin().await.unwrap();
    let p2_activated = activate_due_material_revisions_on_day_in_tx(
        &mut tx,
        Some(&f.workspace),
        Some(p2_pid),
        today,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(p2_activated, 0);

    let (status, p2_ov) = call(
        &f.app,
        &format!("{POLICIES}/{p2_policy}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{p2_ov}");
    assert!(p2_ov["latestOpenRoundId"].is_null(), "{p2_ov}");
    assert!(p2_ov["rounds"][0]["closedAt"].is_string(), "{p2_ov}");

    // 3. Policy P3: publishing an immediate minor rev 3 on top of an already-due un-activated
    // material rev 2 immediately activates Round 2 inside put_in_force.
    let (p3_policy, _) = f
        .publish_v1("mrm-p3", "Immediate Minor Policy", "V1 body.")
        .await;
    let p3_pid: i64 = p3_policy.parse().unwrap();
    let (status, _) = call(
        &f.app,
        &format!("{POLICIES}/{p3_policy}/distribution/rounds"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mrm-p3-r1",
            "trigger": "initial",
            "groupIds": [group_id],
            "dueDays": 14,
            "saveAsPolicyDefaults": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let _ = f
        .publish_revision(RevisionSpec {
            policy_id: &p3_policy,
            expected_revision: 1,
            req: "mrm-p3-v2",
            title: "Immediate Minor Policy",
            content: "Material V2.",
            change_class: "material",
            change_reason: Some("Material update"),
            effective_from: Some(&tomorrow_str),
        })
        .await;
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 2",
    )
    .bind(&f.workspace)
    .bind(p3_pid)
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();
    let _ = f
        .publish_revision(RevisionSpec {
            policy_id: &p3_policy,
            expected_revision: 2,
            req: "mrm-p3-v3",
            title: "Immediate Minor Policy",
            content: "Immediate minor V3.",
            change_class: "minor",
            change_reason: Some("Immediate typo fix"),
            effective_from: Some(&today_str),
        })
        .await;

    // Directly prove transitions.rs::put_in_force closed Round 1 and opened Round 2 BEFORE
    // GET /distribution (which also triggers activate_due_material_revisions_in_tx).
    let p3_db_rounds: Vec<(i32, i32, String, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT round_number, revision, trigger, closed_at
         FROM policy_distribution_rounds
         WHERE workspace_id = $1 AND policy_id = $2
         ORDER BY round_number ASC",
    )
    .bind(&f.workspace)
    .bind(p3_pid)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert_eq!(p3_db_rounds.len(), 2, "{p3_db_rounds:?}");
    assert_eq!(p3_db_rounds[0].0, 1);
    assert!(p3_db_rounds[0].3.is_some(), "{p3_db_rounds:?}");
    assert_eq!(p3_db_rounds[1].0, 2);
    assert_eq!(p3_db_rounds[1].1, 3);
    assert_eq!(p3_db_rounds[1].2, "material_revision");
    assert!(p3_db_rounds[1].3.is_none(), "{p3_db_rounds:?}");

    let (status, p3_ov) = call(
        &f.app,
        &format!("{POLICIES}/{p3_policy}/distribution"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{p3_ov}");
    assert_eq!(p3_ov["rounds"].as_array().unwrap().len(), 2, "{p3_ov}");
    assert_eq!(p3_ov["rounds"][0]["revision"], 3);
    assert_eq!(p3_ov["rounds"][0]["trigger"], "material_revision");
    assert!(p3_ov["rounds"][1]["closedAt"].is_string());
}
