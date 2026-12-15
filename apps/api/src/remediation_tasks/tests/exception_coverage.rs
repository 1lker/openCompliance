use super::*;

const COVERAGE_ROWS: &str = "SELECT covered_check_id FROM check_exception_coverage
     WHERE workspace_id = $1 ORDER BY covered_check_id";

impl Fixture {
    /// Proposes an exception on `check` for 30 days and returns its ID; `decision` approves or
    /// rejects it as the internal approver `approver`, dated `decided_hours_ago` by the database
    /// clock.
    pub(super) async fn exception(
        &self,
        check: &str,
        operator: &str,
        approver: &str,
        decision: Option<&str>,
        decided_hours_ago: i32,
    ) -> String {
        let w = &self.workspace;
        let digest = self.digest(check, operator).await;
        let short = &check[check.len() - 12..];
        let route = format!("/api/checks/{check}/exceptions");
        let expires = (Utc::now() + Duration::days(30)).to_rfc3339();
        let (status, proposed) = self
            .call(&route, operator, Some(json!({"workspaceId":w,"memberId":"operator",
                "requestId":format!("propose-{short}"),"evidenceRevisionDigest":digest,"ownerMemberId":"owner",
                "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE",
                "reason":"Hardware keys ship next month.","expiresAt":expires})))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{proposed}");
        let id = proposed["exception"]["id"].as_str().unwrap().to_owned();
        if let Some(decision) = decision {
            let (status, decided) = self
                .call(&format!("{route}/{id}/decision"), approver, Some(json!({"workspaceId":w,
                    "memberId":"approver","requestId":format!("decide-{short}"),"evidenceRevisionDigest":digest,
                    "decision":decision,"reason":"Compensating review is in place."})))
                .await;
            assert_eq!(status, StatusCode::OK, "{decided}");
            sqlx::query(
                "UPDATE check_exception_decisions
                 SET decided_at = statement_timestamp() - make_interval(hours => $3)
                 WHERE workspace_id = $1 AND exception_id = $2",
            )
            .bind(w)
            .bind(id.parse::<i64>().unwrap())
            .bind(decided_hours_ago)
            .execute(&self.pool)
            .await
            .unwrap();
        }
        id
    }

    async fn covered(&self) -> Vec<String> {
        sqlx::query_scalar(COVERAGE_ROWS)
            .bind(&self.workspace)
            .fetch_all(&self.pool)
            .await
            .unwrap()
    }
}

fn sorted(mut ids: Vec<&String>) -> Vec<String> {
    ids.sort();
    ids.into_iter().cloned().collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn later_failing_runs_of_the_same_rule_version_and_target_are_covered_until_a_complete_pass()
{
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    let now = Utc::now();
    let excepted = f
        .google_run(
            "C03northwind",
            now - Duration::hours(10),
            &[true, false],
            None,
        )
        .await;
    let approver = f.login(&w, "approver", Role::Operator, None).await;
    let exception = f
        .exception(&excepted, &operator, &approver, Some("approved"), 9)
        .await;
    // The next failing run of the same tenant is covered when it arrives.
    let first = f
        .google_run(
            "C03northwind",
            now - Duration::hours(8),
            &[true, false],
            None,
        )
        .await;
    // Another tenant is never covered.
    let other = f
        .google_run("C04contoso", now - Duration::hours(8), &[false], None)
        .await;
    // A partial run that reads passed is not a complete pass and does not end coverage.
    let partial = f
        .google_run(
            "C03northwind",
            now - Duration::hours(7),
            &[true],
            Some(SourceError::RateLimited),
        )
        .await;
    sqlx::query("UPDATE checks SET status = 'passed' WHERE workspace_id = $1 AND id = $2")
        .bind(&w)
        .bind(&partial)
        .execute(&f.pool)
        .await
        .unwrap();
    let second = f
        .google_run(
            "C03northwind",
            now - Duration::hours(6),
            &[false, false],
            None,
        )
        .await;
    assert_eq!(f.covered().await, sorted(vec![&first, &second]));
    assert!(!f.covered().await.contains(&other));

    let digest = f.digest(&second, &operator).await;
    let (status, read) = f
        .call(
            &format!("/api/checks/{second}/exceptions?evidenceRevisionDigest={digest}"),
            &operator,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["coveredBy"]["exceptionId"], exception.as_str());
    assert_eq!(read["coveredBy"]["checkId"], excepted.as_str());
    assert_eq!(read["coveredBy"]["owner"]["id"], "owner");
    assert_eq!(read["coveredBy"]["state"], "approved");
    assert_eq!(
        read["coveredBy"]["reason"],
        "Hardware keys ship next month."
    );
    let (status, runs) = f
        .call(
            &format!("/api/checks/{excepted}/exceptions/{exception}/covered-runs"),
            &operator,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{runs}");
    assert_eq!(runs["runs"][0]["checkId"], second.as_str());
    assert_eq!(runs["runs"][1]["checkId"], first.as_str());
    assert_eq!(runs["runs"].as_array().unwrap().len(), 2);
    assert_eq!(runs["runs"][0]["evidenceRevisionDigest"], digest.as_str());
    assert!(runs["runs"][0]["ruleVersion"].is_string());
    let (status, older) = f
        .call(
            &format!("/api/checks/{excepted}/exceptions/{exception}/covered-runs?before={second}"),
            &operator,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(older["runs"][0]["checkId"], first.as_str());
    let (status, _) = f
        .call(
            &format!("/api/checks/{excepted}/exceptions/{exception}/covered-runs?before={other}"),
            &operator,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Covered runs ask nothing of anyone.
    let (_, attention) = f.call(ATTENTION, &operator, None).await;
    for group in ["expiredExceptions", "overdueRemediations", "missingOwners"] {
        assert_eq!(attention["groups"][group]["total"], 0, "{group}");
    }

    // After a complete passing run, the next failure is a new failure.
    f.google_run(
        "C03northwind",
        now - Duration::hours(5),
        &[true, true],
        None,
    )
    .await;
    let after_fix = f
        .google_run(
            "C03northwind",
            now - Duration::hours(4),
            &[false, true],
            None,
        )
        .await;
    assert!(!f.covered().await.contains(&after_fix));
    assert_eq!(f.covered().await.len(), 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn runs_outside_an_approved_exception_in_force_are_not_covered() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    let now = Utc::now();
    let pending = f
        .google_run("C01pending", now - Duration::hours(10), &[false], None)
        .await;
    let rejected = f
        .google_run("C02rejected", now - Duration::hours(10), &[false], None)
        .await;
    let approved = f
        .google_run("C03approved", now - Duration::hours(10), &[false], None)
        .await;
    let approver = f.login(&w, "approver", Role::Operator, None).await;
    f.exception(&pending, &operator, &approver, None, 0).await;
    f.exception(&rejected, &operator, &approver, Some("rejected"), 9)
        .await;
    let exception = f
        .exception(&approved, &operator, &approver, Some("approved"), 2)
        .await;
    let mut uncovered = vec![
        f.google_run("C01pending", now - Duration::hours(8), &[false], None)
            .await,
        f.google_run("C02rejected", now - Duration::hours(8), &[false], None)
            .await,
        // Finished before the decision, even though it arrives after it.
        f.google_run("C03approved", now - Duration::hours(3), &[false], None)
            .await,
    ];
    // Finished after the exception expired.
    sqlx::query(
        "UPDATE check_exception_proposals
         SET proposed_at = statement_timestamp() - interval '11 hours',
             expires_at = statement_timestamp() - interval '1 hour'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&w)
    .bind(exception.parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();
    uncovered.push(
        f.google_run("C03approved", now - Duration::minutes(30), &[false], None)
            .await,
    );
    assert_eq!(f.covered().await, Vec::<String>::new(), "{uncovered:?}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_new_rule_version_is_not_covered_and_renews_the_exception_from_the_later_run() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    let now = Utc::now();
    let excepted = f
        .google_run("C03northwind", now - Duration::hours(10), &[false], None)
        .await;
    let other_target = f
        .google_run("C04contoso", now - Duration::hours(10), &[false], None)
        .await;
    let approver = f.login(&w, "approver", Role::Operator, None).await;
    let exception = f
        .exception(&excepted, &operator, &approver, Some("approved"), 9)
        .await;
    // The rule moved on: the excepted run was recorded at an earlier rule version.
    sqlx::query(
        "UPDATE connector_check_records SET rule_version = rule_version || '-earlier'
         WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(&w)
    .bind(&excepted)
    .execute(&f.pool)
    .await
    .unwrap();
    let later = f
        .google_run("C03northwind", now - Duration::hours(2), &[false], None)
        .await;
    assert_eq!(f.covered().await, Vec::<String>::new());
    let digest = f.digest(&later, &operator).await;
    let route = format!("/api/checks/{later}/exceptions");
    let (_, read) = f
        .call(
            &format!("{route}?evidenceRevisionDigest={digest}"),
            &operator,
            None,
        )
        .await;
    assert_eq!(read["coveredBy"], Value::Null);
    assert_eq!(read["exception"], Value::Null);
    assert_eq!(read["earlier"][0]["id"], exception.as_str());

    // The renewal is proposed on the later run and names the exception of the earlier one.
    let expires = (Utc::now() + Duration::days(30)).to_rfc3339();
    let renewal = |request: &str, check_digest: &str, renews: &str| {
        json!({"workspaceId":w,"memberId":"operator","requestId":request,
            "evidenceRevisionDigest":check_digest,"ownerMemberId":"owner",
            "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE","reason":"New rule version, same gap.",
            "expiresAt":expires,"renewsExceptionId":renews})
    };
    let foreign_digest = f.digest(&other_target, &operator).await;
    let (status, _) = f
        .call(
            &format!("/api/checks/{other_target}/exceptions"),
            &operator,
            Some(renewal("foreign", &foreign_digest, &exception)),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, renewed) = f
        .call(
            &route,
            &operator,
            Some(renewal("renew", &digest, &exception)),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{renewed}");
    assert_eq!(
        renewed["exception"]["renewsExceptionId"],
        exception.as_str()
    );
    let second = renewed["exception"]["id"].as_str().unwrap().to_owned();
    let (status, _) = f
        .call(
            &format!("{route}/{second}/decision"),
            &approver,
            Some(json!({"workspaceId":w,
            "memberId":"approver","requestId":"renewal","evidenceRevisionDigest":digest,
            "decision":"approved","reason":"Accepted for the new version."})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    // Once the first exception expires, the approved renewal of its subject keeps it out of attention.
    sqlx::query(
        "UPDATE check_exception_proposals
         SET proposed_at = statement_timestamp() - interval '11 hours',
             expires_at = statement_timestamp() - interval '1 hour'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&w)
    .bind(exception.parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();
    let (_, attention) = f.call(ATTENTION, &operator, None).await;
    assert_eq!(attention["groups"]["expiredExceptions"]["total"], 0);
    // The exception is renewed once.
    let (status, _) = f
        .call(
            &route,
            &operator,
            Some(renewal("again", &digest, &exception)),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn coverage_reads_refuse_other_roles_and_workspaces() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    let now = Utc::now();
    let excepted = f
        .google_run("C03northwind", now - Duration::hours(10), &[false], None)
        .await;
    let reviewer = f
        .login(&w, "reviewer", Role::Reviewer, Some(&excepted))
        .await;
    let approver = f.login(&w, "approver", Role::Operator, None).await;
    let exception = f
        .exception(&excepted, &operator, &approver, Some("approved"), 9)
        .await;
    let covered = f
        .google_run("C03northwind", now - Duration::hours(2), &[false], None)
        .await;
    assert_eq!(f.covered().await, vec![covered.clone()]);
    let route = format!("/api/checks/{excepted}/exceptions/{exception}/covered-runs");
    assert_eq!(f.call(&route, &reviewer, None).await.0, StatusCode::OK);
    let stranger = f
        .login(&w, "stranger", Role::Reviewer, Some(&covered))
        .await;
    let tester = f.login(&w, "tester", Role::Tester, None).await;
    let participant = f.login(&w, "participant", Role::Participant, None).await;
    let foreign = f
        .login(
            &access::random_token().unwrap(),
            "operator",
            Role::Operator,
            None,
        )
        .await;
    for (cookie, refused) in [
        (&stranger, StatusCode::NOT_FOUND),
        (&tester, StatusCode::FORBIDDEN),
        (&participant, StatusCode::FORBIDDEN),
        (&foreign, StatusCode::NOT_FOUND),
    ] {
        assert_eq!(f.call(&route, cookie, None).await.0, refused);
    }
    // A reviewer of the covered run alone does not see the exception of another run.
    let digest = f.digest(&covered, &operator).await;
    let (status, read) = f
        .call(
            &format!("/api/checks/{covered}/exceptions?evidenceRevisionDigest={digest}"),
            &stranger,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["coveredBy"], Value::Null);
    assert_eq!(read["earlier"], json!([]));
    let (_, read) = f
        .call(
            &format!("/api/checks/{covered}/exceptions?evidenceRevisionDigest={digest}"),
            &operator,
            None,
        )
        .await;
    assert_eq!(read["coveredBy"]["exceptionId"], exception.as_str());
    assert_eq!(read["earlier"][0]["id"], exception.as_str());
    assert_eq!(read["earlier"][0]["checkId"], excepted.as_str());
    assert_eq!(
        read["earlier"][0]["decision"]["decidedByMemberId"],
        "approver"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_reviewer_of_a_renewal_sees_the_renewed_exception_but_not_its_runs() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    let now = Utc::now();
    let excepted = f
        .google_run("C03northwind", now - Duration::hours(10), &[false], None)
        .await;
    let reviewer = f
        .login(&w, "reviewer", Role::Reviewer, Some(&excepted))
        .await;
    let approver = f.login(&w, "approver", Role::Operator, None).await;
    let exception = f
        .exception(&excepted, &operator, &approver, Some("approved"), 9)
        .await;
    let covered = f
        .google_run("C03northwind", now - Duration::hours(2), &[false], None)
        .await;
    let auditor = f.login(&w, "auditor", Role::Reviewer, Some(&covered)).await;
    // The exception expired; the renewal is proposed on the covered run the auditor reviews.
    sqlx::query(
        "UPDATE check_exception_proposals
         SET proposed_at = statement_timestamp() - interval '11 hours',
             expires_at = statement_timestamp() - interval '1 hour'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&w)
    .bind(exception.parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();
    let digest = f.digest(&covered, &operator).await;
    let route = format!("/api/checks/{covered}/exceptions");
    let read = format!("{route}?evidenceRevisionDigest={digest}");
    let (_, before) = f.call(&read, &auditor, None).await;
    assert_eq!(before["earlier"], json!([]));
    let expires = (Utc::now() + Duration::days(30)).to_rfc3339();
    let (status, renewal) = f
        .call(
            &route,
            &operator,
            Some(
                json!({"workspaceId":w,"memberId":"operator","requestId":"renew",
                "evidenceRevisionDigest":digest,"ownerMemberId":"owner",
                "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE","reason":"The keys are late.",
                "expiresAt":expires,"renewsExceptionId":exception}),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{renewal}");
    let (status, reading) = f.call(&read, &auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{reading}");
    assert_eq!(
        reading["exception"]["renewsExceptionId"],
        exception.as_str()
    );
    assert_eq!(reading["earlier"].as_array().unwrap().len(), 1);
    assert_eq!(reading["earlier"][0]["id"], exception.as_str());
    assert_eq!(reading["earlier"][0]["state"], "expired");
    // The runs the renewed exception covered stay with the reviewers of its own run.
    let runs = format!("/api/checks/{excepted}/exceptions/{exception}/covered-runs");
    assert_eq!(f.call(&runs, &auditor, None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(f.call(&runs, &reviewer, None).await.0, StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_proposal_waits_while_another_run_of_its_subject_has_one_pending() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    let now = Utc::now();
    let first = f
        .google_run("C03northwind", now - Duration::hours(10), &[false], None)
        .await;
    let approver = f.login(&w, "approver", Role::Operator, None).await;
    let pending = f.exception(&first, &operator, &approver, None, 0).await;
    let later = f
        .google_run("C03northwind", now - Duration::hours(2), &[false], None)
        .await;
    let digest = f.digest(&later, &operator).await;
    let route = format!("/api/checks/{later}/exceptions");
    let expires = (Utc::now() + Duration::days(30)).to_rfc3339();
    let proposal = |request: &str| {
        json!({"workspaceId":w,"memberId":"operator","requestId":request,"evidenceRevisionDigest":digest,
               "ownerMemberId":"owner","reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE",
               "reason":"Hardware keys ship next month.","expiresAt":expires})
    };
    let (_, read) = f
        .call(
            &format!("{route}?evidenceRevisionDigest={digest}"),
            &operator,
            None,
        )
        .await;
    assert_eq!(read["earlier"][0]["id"], pending.as_str());
    assert_eq!(read["earlier"][0]["state"], "pending");
    assert_eq!(read["proposalWaitsFor"], pending.as_str());
    let (status, refused) = f.call(&route, &operator, Some(proposal("early"))).await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::CONFLICT, Some("exception_pending"))
    );
    // Once that proposal is decided, the later run may carry its own.
    let first_digest = f.digest(&first, &operator).await;
    let (status, decided) = f
        .call(
            &format!("/api/checks/{first}/exceptions/{pending}/decision"),
            &approver,
            Some(json!({"workspaceId":w,"memberId":"approver","requestId":"reject",
                "evidenceRevisionDigest":first_digest,"decision":"rejected","reason":"Not enough."})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{decided}");
    let (status, proposed) = f.call(&route, &operator, Some(proposal("after"))).await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_pending_exception_that_can_no_longer_be_decided_does_not_hold_up_other_runs() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    let now = Utc::now();
    let first = f
        .google_run("C03northwind", now - Duration::hours(10), &[false], None)
        .await;
    let approver = f.login(&w, "approver", Role::Operator, None).await;
    let proposed_at = f.digest(&first, &operator).await;
    let pending = f.exception(&first, &operator, &approver, None, 0).await;
    // The provider's newest health is part of every run's evidence revision.
    let health = |state: &'static str, reason: Option<&'static str>| {
        sqlx::query(
            "INSERT INTO connector_health_events (workspace_id, provider, state, reason)
             VALUES ($1, 'google_workspace', $2, $3)",
        )
        .bind(&w)
        .bind(state)
        .bind(reason)
        .execute(&f.pool)
    };
    health("degraded", Some("rate_limit")).await.unwrap();
    let moved = f.digest(&first, &operator).await;
    assert_ne!(moved, proposed_at);
    let decide = |digest: &str| {
        json!({"workspaceId":w,"memberId":"approver","requestId":format!("decide-{}", &digest[7..15]),
               "evidenceRevisionDigest":digest,"decision":"rejected","reason":"Not enough."})
    };
    let decision = format!("/api/checks/{first}/exceptions/{pending}/decision");
    for digest in [&proposed_at, &moved] {
        let (status, refused) = f.call(&decision, &approver, Some(decide(digest))).await;
        assert_eq!(
            (status, refused["error"].as_str()),
            (StatusCode::CONFLICT, Some("revision_changed"))
        );
    }

    let expires = (Utc::now() + Duration::days(30)).to_rfc3339();
    let proposal = |digest: &str, request: &str, renews: Option<&str>| {
        let mut body = json!({"workspaceId":w,"memberId":"operator","requestId":request,
            "evidenceRevisionDigest":digest,"ownerMemberId":"owner",
            "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE","reason":"Hardware keys ship next month.",
            "expiresAt":expires});
        if let Some(renews) = renews {
            body["renewsExceptionId"] = json!(renews);
        }
        body
    };
    let later = f
        .google_run("C03northwind", now - Duration::hours(2), &[false], None)
        .await;
    let later_digest = f.digest(&later, &operator).await;
    let route = format!("/api/checks/{later}/exceptions");
    let (status, read) = f
        .call(
            &format!("{route}?evidenceRevisionDigest={later_digest}"),
            &operator,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["earlier"][0]["id"], pending.as_str());
    assert!(read["proposalWaitsFor"].is_null(), "{read}");
    // A later run may renew it, and that renewal holds up other runs while it can be decided.
    let (status, renewal) = f
        .call(
            &route,
            &operator,
            Some(proposal(&later_digest, "renew", Some(&pending))),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{renewal}");
    let latest = f
        .google_run("C03northwind", now - Duration::hours(1), &[false], None)
        .await;
    let latest_route = format!("/api/checks/{latest}/exceptions");
    let latest_digest = f.digest(&latest, &operator).await;
    let (status, refused) = f
        .call(
            &latest_route,
            &operator,
            Some(proposal(&latest_digest, "held", None)),
        )
        .await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::CONFLICT, Some("exception_pending"))
    );
    // Once the renewal's run has moved as well, a fresh proposal on another run is recorded.
    health("verified", None).await.unwrap();
    let latest_digest = f.digest(&latest, &operator).await;
    let (status, proposed) = f
        .call(
            &latest_route,
            &operator,
            Some(proposal(&latest_digest, "fresh", None)),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
}
