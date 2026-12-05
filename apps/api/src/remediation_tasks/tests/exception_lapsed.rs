use super::*;

const READINESS: &str = "/api/workspace/readiness/exceptions";
const RISKS: &str = "/api/program/risks";

impl Fixture {
    /// A risk of the workspace for an exception to accept, as its ID.
    async fn risk(&self, title: &str) -> i64 {
        sqlx::query_scalar(
            "INSERT INTO program_risks (workspace_id, title, risk_statement, owner_member_id,
                                        created_by_member_id, request_id)
             VALUES ($1, $2, 'Admins without 2-Step Verification', 'operator', 'operator',
                     md5(random()::text)) RETURNING id",
        )
        .bind(&self.workspace)
        .bind(title)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    /// Proposes an exception on `check` that accepts `risk`, and approves it when `approve` is set.
    async fn proposed_for(
        &self,
        check: &str,
        risk: i64,
        operator: &str,
        reviewer: &str,
        approve: bool,
    ) -> String {
        let w = &self.workspace;
        let digest = self.digest(check, operator).await;
        let route = format!("/api/checks/{check}/exceptions");
        let (status, proposed) = self
            .call(
                &route,
                operator,
                Some(json!({"workspaceId":w,"memberId":"operator","requestId":format!("propose-{risk}"),
                    "evidenceRevisionDigest":digest,"ownerMemberId":"owner","riskId":risk.to_string(),
                    "reason":"Hardware keys ship next month.",
                    "expiresAt":(Utc::now() + Duration::days(30)).to_rfc3339()})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{proposed}");
        let id = proposed["exception"]["id"].as_str().unwrap().to_owned();
        if approve {
            let (status, decided) = self
                .call(
                    &format!("{route}/{id}/decision"),
                    reviewer,
                    Some(json!({"workspaceId":w,"memberId":"reviewer","requestId":format!("decide-{risk}"),
                        "evidenceRevisionDigest":digest,"decision":"approved","reason":"Accepted for the period."})),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{decided}");
        }
        id
    }

    /// Moves an exception past its date by the database clock.
    async fn lapse(&self, exception: &str) {
        sqlx::query(
            "UPDATE check_exception_proposals
             SET proposed_at = statement_timestamp() - interval '31 days',
                 expires_at = statement_timestamp() - interval '1 day'
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&self.workspace)
        .bind(exception.parse::<i64>().unwrap())
        .execute(&self.pool)
        .await
        .unwrap();
    }

    async fn risk_exception(&self, risk: i64, cookie: &str) -> Value {
        let (status, risks) = self.call(RISKS, cookie, None).await;
        assert_eq!(status, StatusCode::OK, "{risks}");
        let risk = risk.to_string();
        risks["risks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|listed| listed["id"].as_str() == Some(risk.as_str()))
            .unwrap()["exceptions"][0]["state"]
            .clone()
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_exception_nobody_decided_before_its_date_lapses_and_one_that_ran_out_after_approval_expires()
 {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    let now = Utc::now();
    let approved_check = f
        .google_run("C03northwind", now - Duration::hours(3), &[false], None)
        .await;
    let undecided_check = f
        .google_run("C04contoso", now - Duration::hours(2), &[false], None)
        .await;
    let reviewer = f
        .login(&w, "reviewer", Role::Reviewer, Some(&approved_check))
        .await;
    crate::members::codes::issue_code(
        &f.pool,
        &w,
        "reviewer",
        Role::Reviewer,
        Some(&undecided_check),
    )
    .await
    .unwrap();
    let approved_risk = f.risk("Admin 2-Step gap").await;
    let undecided_risk = f.risk("Contractor 2-Step gap").await;
    let approved = f
        .proposed_for(&approved_check, approved_risk, &operator, &reviewer, true)
        .await;
    let undecided = f
        .proposed_for(
            &undecided_check,
            undecided_risk,
            &operator,
            &reviewer,
            false,
        )
        .await;

    // In their period, one is in force and the other waits for a decision.
    let open = f.readiness("open", &operator).await;
    assert_eq!(open["counts"]["approved"], 1);
    assert_eq!(open["counts"]["pending"], 1);
    assert_eq!(open["counts"]["expired"], 0);
    assert_eq!(open["counts"]["lapsed"], 0);
    assert_eq!(f.risk_exception(approved_risk, &operator).await, "approved");
    assert_eq!(f.risk_exception(undecided_risk, &operator).await, "pending");

    f.lapse(&approved).await;
    f.lapse(&undecided).await;

    // The check's own exception says which of the two it is.
    for (check, state) in [(&approved_check, "expired"), (&undecided_check, "lapsed")] {
        let digest = f.digest(check, &operator).await;
        let (status, read) = f
            .call(
                &format!("/api/checks/{check}/exceptions?evidenceRevisionDigest={digest}"),
                &operator,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{read}");
        assert_eq!(read["exception"]["state"], state);
    }
    // So does the risk register that the exception accepts a risk for.
    assert_eq!(f.risk_exception(approved_risk, &operator).await, "expired");
    assert_eq!(f.risk_exception(undecided_risk, &operator).await, "lapsed");

    // The readiness view counts them apart and lists both as closed.
    let closed = f.readiness("closed", &operator).await;
    assert_eq!(closed["counts"]["expired"], 1);
    assert_eq!(closed["counts"]["lapsed"], 1);
    assert_eq!(closed["counts"]["pending"], 0);
    assert_eq!(closed["counts"]["approved"], 0);
    let states: std::collections::BTreeMap<&str, &str> = closed["exceptions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["exceptionId"].as_str().unwrap(),
                row["state"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        states,
        [
            (approved.as_str(), "expired"),
            (undecided.as_str(), "lapsed")
        ]
        .into()
    );
    let open = f.readiness("open", &operator).await;
    assert!(open["exceptions"].as_array().unwrap().is_empty());

    // Only the one that was in force asks the operator to act: a lapsed proposal never was.
    let (status, attention) = f.call(ATTENTION, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{attention}");
    let attention_rows = &attention["groups"]["expiredExceptions"];
    assert_eq!(attention_rows["total"], 1, "{attention}");
    assert_eq!(attention_rows["rows"][0]["id"], approved.as_str());

    // A lapsed proposal can no longer be decided.
    let digest = f.digest(&undecided_check, &operator).await;
    let (status, refused) = f
        .call(
            &format!("/api/checks/{undecided_check}/exceptions/{undecided}/decision"),
            &reviewer,
            Some(
                json!({"workspaceId":w,"memberId":"reviewer","requestId":"decide-lapsed",
                "evidenceRevisionDigest":digest,"decision":"approved","reason":"Too late."}),
            ),
        )
        .await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::CONFLICT, Some("exception_expired"))
    );
}
