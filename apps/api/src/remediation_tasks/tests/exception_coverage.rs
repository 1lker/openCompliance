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

    /// A run of `tenant` whose failures name the accounts that do not enforce 2-Step Verification
    /// when `named`, as a connector that names its failing resources records them.
    async fn named_run(
        &self,
        tenant: &str,
        finished: DateTime<Utc>,
        enforced: &[bool],
        named: bool,
    ) -> String {
        let failing = enforced
            .iter()
            .enumerate()
            .filter(|(_, enforced)| !**enforced)
            .map(|(n, _)| {
                crate::connector_contract::FailingResource::new(
                    format!("google-user/{}", n + 1),
                    format!("user {}", n + 1),
                )
            })
            .collect();
        let result = google_result(tenant, finished, enforced, None)
            .with_failing_resources(named.then_some(failing));
        let mut tx = self.pool.begin().await.unwrap();
        let id = contract::record(&mut tx, &self.workspace, &result)
            .await
            .unwrap();
        tx.commit().await.unwrap();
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
    // An exception that accepts one named account covers a later run only while that run fails
    // on accepted accounts alone and names every one of them.
    let chosen = f
        .named_run(
            "C04chosen",
            now - Duration::hours(10),
            &[false, false],
            true,
        )
        .await;
    let scoped = f
        .exception(&chosen, &operator, &approver, Some("approved"), 2)
        .await;
    sqlx::query(
        "UPDATE check_exception_proposals SET accepted_resources = ARRAY['google-user/1']
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&w)
    .bind(scoped.parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();
    // Fails on an account the exception did not accept.
    uncovered.push(
        f.named_run(
            "C04chosen",
            now - Duration::minutes(50),
            &[false, false],
            true,
        )
        .await,
    );
    // Names no account, so nothing shows that only the accepted one failed.
    uncovered.push(
        f.named_run(
            "C04chosen",
            now - Duration::minutes(40),
            &[false, true],
            false,
        )
        .await,
    );
    let accepted = f
        .named_run(
            "C04chosen",
            now - Duration::minutes(20),
            &[false, true],
            true,
        )
        .await;
    assert_eq!(f.covered().await, vec![accepted], "{uncovered:?}");

    // The check of infrastructure code hears of the one that would cover the next failing run, and
    // of nothing that is pending, rejected, expired, fixed, or approved for an earlier version.
    let as_version = async |version: &str| {
        sqlx::query(
            "UPDATE connector_check_records
             SET provider = 'aws', rule_id = 'aws-rds-not-public', rule_version = $2
             WHERE workspace_id = $1",
        )
        .bind(&w)
        .bind(version)
        .execute(&f.pool)
        .await
        .unwrap();
        let mut connection = f.pool.acquire().await.unwrap();
        let read = crate::check_review::exceptions::code_check::of_workspace(&mut connection, &w);
        serde_json::to_value(read.await.unwrap()).unwrap()
    };
    let current = "aws-rds-not-public@1";
    let read = as_version(current).await;
    assert_eq!(read["backupDays"], 7);
    let read = read["exceptions"].as_array().unwrap();
    assert_eq!(read.len(), 1, "{read:?}");
    assert_eq!(read[0]["id"], scoped.as_str());
    assert_eq!(read[0]["resources"], json!(["google-user/1"]));
    assert_eq!(read[0]["wholeTest"], false);
    let earlier = as_version("aws-rds-not-public@0").await;
    assert_eq!(earlier["exceptions"], json!([]));
    let fixed = now - Duration::minutes(10);
    f.google_run("C04chosen", fixed, &[true], None).await;
    assert_eq!(as_version(current).await["exceptions"], json!([]));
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
    // Renewed early, the approved exception stays the one an audit reads until the renewal is decided.
    let (status, early) = f
        .call(&route, &operator, Some(renewal("early", &digest, &second)))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{early}");
    let mut connection = f.pool.acquire().await.unwrap();
    let read =
        crate::check_review::exceptions::on_revision(&mut connection, &w, &later, &digest).await;
    let read = serde_json::to_value(read.unwrap()).unwrap();
    assert_eq!(read["id"], second.as_str());
    assert_eq!(read["state"], "approved");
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
