use super::*;

const READINESS: &str = "/api/workspace/readiness/exceptions";
const MY_WORK: &str = "/api/my-work";
const RISKS: &str = "/api/program/risks";

impl Fixture {
    /// The exceptions My work asks the member to decide, as exception IDs.
    async fn exceptions_to_decide(&self, cookie: &str) -> Vec<String> {
        let (status, work) = self.call(MY_WORK, cookie, None).await;
        assert_eq!(status, StatusCode::OK, "{work}");
        [
            "overdue", "dueToday", "dueSoon", "upcoming", "waiting", "noDate",
        ]
        .into_iter()
        .flat_map(|group| work["groups"][group]["items"].as_array().unwrap())
        .filter(|item| item["kind"] == "exception_decision")
        .map(|item| item["id"].as_str().unwrap().to_owned())
        .collect()
    }

    pub(super) async fn readiness(&self, scope: &str, cookie: &str) -> Value {
        let (status, readiness) = self
            .call(&format!("{READINESS}?scope={scope}"), cookie, None)
            .await;
        assert_eq!(status, StatusCode::OK, "{readiness}");
        readiness
    }

    async fn risk_exception_state(&self, risk: i64, cookie: &str) -> Value {
        let (status, risks) = self.call(RISKS, cookie, None).await;
        assert_eq!(status, StatusCode::OK, "{risks}");
        let risk = risk.to_string();
        let listed = risks["risks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|listed| listed["id"].as_str() == Some(risk.as_str()))
            .unwrap();
        listed["exceptions"][0]["state"].clone()
    }

    /// Makes the stored capture of `check` unreadable, as a fault of the evidence store at run time
    /// does: its artifact is kept outside the database and no evidence store answers. `false`
    /// removes it again.
    async fn evidence_unreadable(&self, check: &str, unreadable: bool) {
        let sql = if unreadable {
            "INSERT INTO github_change_captures (workspace_id, check_id, record, artifact_digest)
             VALUES ($1, $2, NULL, repeat('a', 64))"
        } else {
            "DELETE FROM github_change_captures WHERE workspace_id = $1 AND check_id = $2"
        };
        sqlx::query(sql)
            .bind(&self.workspace)
            .bind(check)
            .execute(&self.pool)
            .await
            .unwrap();
    }
}

fn exception_ids(readiness: &Value) -> Vec<&str> {
    readiness["exceptions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["exceptionId"].as_str().unwrap())
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn evidence_that_cannot_be_read_on_one_check_leaves_every_list_working_and_its_proposal_pending()
 {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    let now = Utc::now();
    let readable = f
        .google_run("C03northwind", now - Duration::hours(2), &[false], None)
        .await;
    let unreadable = f
        .google_run("C04contoso", now - Duration::hours(2), &[false], None)
        .await;
    let approver = f.login(&w, "approver", Role::Operator, None).await;
    let risk: i64 = sqlx::query_scalar(
        "INSERT INTO program_risks (workspace_id, title, risk_statement, owner_member_id,
                                    created_by_member_id, request_id)
         VALUES ($1, 'Admin 2-Step gap', 'Admins without 2-Step Verification', 'operator', 'operator',
                 md5(random()::text)) RETURNING id",
    )
    .bind(&w)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let steady = f.exception(&readable, &operator, &approver, None, 0).await;
    let digest = f.digest(&unreadable, &operator).await;
    let (status, proposed) = f
        .call(
            &format!("/api/checks/{unreadable}/exceptions"),
            &operator,
            Some(
                json!({"workspaceId":w,"memberId":"operator","requestId":"propose-unreadable",
                "evidenceRevisionDigest":digest,"ownerMemberId":"owner","riskId":risk.to_string(),
                "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE",
                "reason":"Hardware keys ship next month.",
                "expiresAt":(Utc::now() + Duration::days(30)).to_rfc3339()}),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    let stuck = proposed["exception"]["id"].as_str().unwrap().to_owned();
    let mut both = vec![steady.clone(), stuck.clone()];
    both.sort();

    f.evidence_unreadable(&unreadable, true).await;
    // Every list that reads the evidence of many checks still answers, and the proposal whose
    // evidence cannot be read now is still waiting for a decision.
    let mut queued = f.exceptions_to_decide(&approver).await;
    queued.sort();
    assert_eq!(queued, both);
    let open = f.readiness("open", &operator).await;
    assert_eq!(open["counts"]["pending"], 2);
    assert_eq!(open["counts"]["undecidable"], 0);
    let mut listed = exception_ids(&open);
    listed.sort_unstable();
    assert_eq!(listed, both);
    assert_eq!(f.risk_exception_state(risk, &operator).await, "pending");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_proposal_whose_evidence_cannot_be_read_for_now_stays_pending_and_is_decided_once_readable()
 {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    let check = f
        .google_run(
            "C03northwind",
            Utc::now() - Duration::hours(2),
            &[false],
            None,
        )
        .await;
    let reviewer = f.login(&w, "reviewer", Role::Reviewer, Some(&check)).await;
    let approver = f.login(&w, "approver", Role::Operator, None).await;
    let id = f.exception(&check, &operator, &approver, None, 0).await;
    let digest = f.digest(&check, &operator).await;
    let read = format!("/api/checks/{check}/exceptions?evidenceRevisionDigest={digest}");
    let decision = format!("/api/checks/{check}/exceptions/{id}/decision");
    let decide = |request: &str| {
        json!({"workspaceId":w,"memberId":"approver","requestId":request,
            "evidenceRevisionDigest":digest,"decision":"rejected","reason":"Not enough."})
    };

    f.evidence_unreadable(&check, true).await;
    for cookie in [&operator, &reviewer] {
        let (status, read) = f.call(&read, cookie, None).await;
        assert_eq!(status, StatusCode::OK, "{read}");
        assert_eq!(read["exception"]["state"], "pending");
    }
    // Deciding fails as the service does, not as a refusal of this proposal.
    let (status, failed) = f
        .call(&decision, &approver, Some(decide("decide-unreadable")))
        .await;
    assert_eq!(
        (status, failed["error"].as_str()),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Some("review_unavailable")
        )
    );

    f.evidence_unreadable(&check, false).await;
    let (status, read) = f.call(&read, &reviewer, None).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["exception"]["state"], "pending");
    let (status, decided) = f
        .call(&decision, &approver, Some(decide("decide-readable")))
        .await;
    assert_eq!(status, StatusCode::OK, "{decided}");
    assert_eq!(decided["exception"]["state"], "rejected");
}

impl Fixture {
    /// Proposes an exception on `check` for 30 days and answers with the status and the body;
    /// `renews` names the exception it renews.
    async fn propose_exception(
        &self,
        check: &str,
        operator: &str,
        request: &str,
        renews: Option<&str>,
    ) -> (StatusCode, Value) {
        let digest = self.digest(check, operator).await;
        let mut proposal = json!({"workspaceId":self.workspace,"memberId":"operator","requestId":request,
            "evidenceRevisionDigest":digest,"ownerMemberId":"owner",
            "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE",
            "reason":"Hardware keys ship next month.",
            "expiresAt":(Utc::now() + Duration::days(30)).to_rfc3339()});
        if let Some(renews) = renews {
            proposal["renewsExceptionId"] = json!(renews);
        }
        self.call(
            &format!("/api/checks/{check}/exceptions"),
            operator,
            Some(proposal),
        )
        .await
    }

    async fn proposal_count(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM check_exception_proposals WHERE workspace_id = $1")
            .bind(&self.workspace)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }
}

/// Two runs of one subject, the older with a proposal waiting for a decision: the operator's
/// cookie, the older run, the newer run and the waiting proposal's ID.
async fn subject_with_a_waiting_proposal(f: &Fixture) -> (String, String, String, String) {
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    let now = Utc::now();
    let older = f
        .google_run("C03northwind", now - Duration::hours(3), &[false], None)
        .await;
    let newer = f
        .google_run("C03northwind", now - Duration::hours(1), &[false], None)
        .await;
    let (status, proposed) = f
        .propose_exception(&older, &operator, "propose-older", None)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    let waiting = proposed["exception"]["id"].as_str().unwrap().to_owned();
    (operator, older, newer, waiting)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_waiting_proposal_whose_evidence_cannot_be_read_still_blocks_a_new_one_with_an_error_to_retry()
 {
    let f = fixture().await;
    let (operator, older, newer, waiting) = subject_with_a_waiting_proposal(&f).await;
    assert_eq!(f.proposal_count().await, 1);

    f.evidence_unreadable(&older, true).await;
    // Not being able to read the waiting proposal's evidence is no verdict on it: a new proposal
    // or a renewal on a later run is not recorded, and the answer is the one to retry.
    for (request, renews) in [
        ("propose-newer", None),
        ("renew-older", Some(waiting.as_str())),
    ] {
        let (status, failed) = f
            .propose_exception(&newer, &operator, request, renews)
            .await;
        assert_eq!(
            (status, failed["error"].as_str()),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Some("review_unavailable")
            ),
            "{request}"
        );
        assert_eq!(f.proposal_count().await, 1, "{request}");
    }
    // The page of the later run still answers, and says the proposal waits.
    let digest = f.digest(&newer, &operator).await;
    let (status, read) = f
        .call(
            &format!("/api/checks/{newer}/exceptions?evidenceRevisionDigest={digest}"),
            &operator,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["proposalWaitsFor"], waiting.as_str());
    assert_eq!(read["earlier"][0]["state"], "pending");
}
