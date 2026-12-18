use super::*;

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
