use std::borrow::Cow;

use axum::Extension;
use open_compliance_core::scratch_database::ScratchDatabase;

use super::*;
use crate::audit_engagement::team::MaxAccessWindow;

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

struct Team {
    app: Router,
    pool: PgPool,
    workspace: String,
    operator: String,
}

impl Team {
    async fn new() -> Self {
        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
        Self::on(pool).await
    }

    async fn on(pool: PgPool) -> Self {
        let workspace = access::random_token().unwrap();
        let app = crate::app(
            AppState {
                pool: pool.clone(),
                evidence_store: None,
                access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
                oidc: None,
                github: None,
            },
            Path::new("unused"),
        );
        let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
        let team = Self {
            app,
            pool,
            workspace,
            operator,
        };
        team.name("operator", "Ilker Yoru").await;
        team
    }

    async fn name(&self, member: &str, display_name: &str) {
        sqlx::query(
            "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name) VALUES ($1, $2, $3)
             ON CONFLICT (workspace_id, member_id) DO UPDATE SET display_name = EXCLUDED.display_name",
        )
        .bind(&self.workspace)
        .bind(member)
        .bind(display_name)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    async fn reviewer(&self, member: &str, display_name: &str) -> String {
        let cookie = sign_in(
            &self.app,
            &self.pool,
            &self.workspace,
            member,
            Role::Reviewer,
            None,
        )
        .await;
        self.name(member, display_name).await;
        cookie
    }

    async fn check(&self, id: &str) -> Value {
        sqlx::query(
            "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
             VALUES ($1, $2, 'Approved change', 'Fixture', 'northwind/payments-api', '2026-01-09T12:00:00Z', 'passed', 'Fixture')",
        )
        .bind(&self.workspace)
        .bind(id)
        .execute(&self.pool)
        .await
        .unwrap();
        check_selection(&self.app, &self.operator, id).await
    }

    fn body(&self, member: &str, extra: Value) -> Value {
        let mut body = json!({"workspaceId": self.workspace, "memberId": member});
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        body
    }

    async fn create(&self, request: &str, lead: Option<&str>, selections: &[Value]) -> String {
        let mut input = self.body(
            "operator",
            json!({
                "requestId": request, "title": "Northwind SOC 2 fieldwork",
                "periodFrom": "2026-01-01", "periodUntil": "2026-02-01",
                "accessStartsOn": "2026-01-01", "accessEndsOn": "2999-12-31",
                "selections": selections,
            }),
        );
        if let Some(lead) = lead {
            input["reviewerMemberId"] = json!(lead);
        }
        let (status, engagement) = call(&self.app, ENGAGEMENTS, &self.operator, Some(input)).await;
        assert_eq!(status, StatusCode::CREATED, "{engagement}");
        assert_eq!(engagement["state"], "draft");
        engagement["id"].as_str().unwrap().to_owned()
    }

    async fn post(
        &self,
        cookie: &str,
        path: &str,
        member: &str,
        extra: Value,
    ) -> (StatusCode, Value) {
        call(&self.app, path, cookie, Some(self.body(member, extra))).await
    }

    async fn release(&self, id: &str) -> Value {
        let (status, engagement) = self
            .post(
                &self.operator,
                &format!("{ENGAGEMENTS}/{id}/release"),
                "operator",
                json!({}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{engagement}");
        engagement
    }

    async fn invite(&self, id: &str, request: &str, person: Value) -> (StatusCode, Value) {
        self.post(
            &self.operator,
            &format!("{ENGAGEMENTS}/{id}/reviewers"),
            "operator",
            json!({"requestId": request, "person": person}),
        )
        .await
    }

    async fn disposition(
        &self,
        cookie: &str,
        member: &str,
        id: &str,
        selection: &Value,
    ) -> (StatusCode, Value) {
        self.post(
            cookie,
            &format!("{ENGAGEMENTS}/{id}/feedback"),
            member,
            json!({
                "requestId": format!("disposition-{member}"), "action": "disposition",
                "selection": selection, "disposition": "accepted", "rationale": "Reviewed the approval record."
            }),
        )
        .await
    }

    async fn sessions(&self, member: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM sessions WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(&self.workspace)
        .bind(member)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    async fn events(&self, id: &str) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT kind FROM access_events WHERE workspace_id = $1 AND audit_engagement_id = $2
               AND kind NOT IN ('audit_engagement_read', 'audit_check_read', 'audit_feedback_read')
             ORDER BY id",
        )
        .bind(&self.workspace)
        .bind(id)
        .fetch_all(&self.pool)
        .await
        .unwrap()
    }

    async fn listed(&self, cookie: &str, id: &str) -> Option<Value> {
        let (status, page) = call(&self.app, ENGAGEMENTS, cookie, None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        page["engagements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|engagement| engagement["id"] == id)
            .cloned()
    }
}

fn revision_path(id: &str, selection: &Value) -> String {
    format!(
        "{ENGAGEMENTS}/{id}/checks/{}/revisions/{}",
        selection["checkId"].as_str().unwrap(),
        selection["evidenceRevisionDigest"].as_str().unwrap()
    )
}

/// Signs in with a fresh one-time code and expects the refusal that explains ended access.
async fn refused_sign_in(team: &Team, member: &str) -> Value {
    let mut tx = team.pool.begin().await.unwrap();
    let code = crate::members::store::issue_code(
        &mut tx,
        &team.workspace,
        member,
        None,
        None,
        crate::members::store::CodeLifetime::SignIn,
    )
    .await
    .unwrap()
    .code;
    tx.commit().await.unwrap();
    let response = send(&team.app, "/api/session", None, Some(json!({"code": code}))).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(response.headers().get(header::SET_COOKIE).is_none());
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let refusal: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(refusal["error"], "access_ended", "{refusal}");
    assert_eq!(team.sessions(member).await, 0);
    refusal
}

async fn session(team: &Team, cookie: &str) -> (StatusCode, Value) {
    let response = send(&team.app, "/api/session", Some(cookie), None).await;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn invited_audit_team_reviews_released_selections_until_completion() {
    let team = Team::new().await;
    let lead = team.reviewer("lead", "Priya Shah").await;
    let selection = team.check("approval").await;
    let id = team
        .create("fieldwork", Some("lead"), std::slice::from_ref(&selection))
        .await;

    // Unreleased selections are hidden from the audit team exactly like missing records.
    let hidden = call(&team.app, &format!("{ENGAGEMENTS}/missing"), &lead, None).await;
    assert_eq!(hidden.0, StatusCode::NOT_FOUND);
    assert_eq!(
        call(&team.app, &format!("{ENGAGEMENTS}/{id}"), &lead, None).await,
        hidden
    );
    assert_eq!(
        call(&team.app, &revision_path(&id, &selection), &lead, None).await,
        hidden
    );
    assert!(team.listed(&lead, &id).await.is_none());

    let (status, invited) = team
        .invite(
            &id,
            "invite-mina",
            json!({"kind": "new", "newMemberId": "mina", "displayName": "Mina Kaya", "contactEmail": "mina@halden.example"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{invited}");
    assert_eq!(invited["reviewer"]["lead"], false);
    assert_eq!(invited["reviewer"]["displayName"], "Mina Kaya");
    let code = invited["accessCode"]["code"].as_str().unwrap().to_owned();
    let (status, replayed) = team
        .invite(
            &id,
            "invite-mina",
            json!({"kind": "new", "newMemberId": "mina", "displayName": "Mina Kaya", "contactEmail": "mina@halden.example"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    let code = replayed["accessCode"]["code"]
        .as_str()
        .unwrap_or(&code)
        .to_owned();
    let response = send(&team.app, "/api/session", None, Some(json!({"code": code}))).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let mina = response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    let released = team.release(&id).await;
    assert_eq!(released["state"], "released");
    assert_eq!(released["activeReviewers"], 2);
    let (status, detail) = call(&team.app, &format!("{ENGAGEMENTS}/{id}"), &lead, None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["reviewers"].as_array().unwrap().len(), 2);
    assert_eq!(detail["reviewers"][0]["memberId"], "lead");
    assert_eq!(detail["reviewers"][0]["lead"], true);
    assert_eq!(
        call(&team.app, &revision_path(&id, &selection), &mina, None)
            .await
            .0,
        StatusCode::OK
    );
    let row = team.listed(&mina, &id).await.unwrap();
    assert_eq!(row["itemsToReview"], 1);
    assert_eq!(row["invitedByDisplayName"], "Ilker Yoru");

    for (cookie, member) in [(&lead, "lead"), (&mina, "mina")] {
        let (status, recorded) = team.disposition(cookie, member, &id, &selection).await;
        assert_eq!(status, StatusCode::CREATED, "{recorded}");
    }
    let (status, follow_up) = team
        .post(
            &mina,
            &format!("{ENGAGEMENTS}/{id}/feedback"),
            "mina",
            json!({"requestId": "question", "action": "follow_up", "selection": selection, "prompt": "Who approved the final commit?"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{follow_up}");
    let (status, feedback) = call(
        &team.app,
        &format!("{ENGAGEMENTS}/{id}/feedback"),
        &team.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{feedback}");
    let mut authors: Vec<(String, String)> = feedback["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["kind"] == "disposition")
        .map(|event| {
            (
                event["authorMemberId"].as_str().unwrap().to_owned(),
                event["authorDisplayName"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    authors.sort();
    assert_eq!(
        authors,
        [
            ("lead".to_owned(), "Priya Shah".to_owned()),
            ("mina".to_owned(), "Mina Kaya".to_owned())
        ]
    );
    let row = team.listed(&team.operator, &id).await.unwrap();
    assert_eq!(row["state"], "in_review");
    assert_eq!(row["itemsToReview"], 0);

    // Only the lead reviewer or the operator completes the engagement.
    let complete = format!("{ENGAGEMENTS}/{id}/complete");
    assert_eq!(
        team.post(&mina, &complete, "mina", json!({})).await.0,
        StatusCode::FORBIDDEN
    );
    let (status, completed) = team.post(&lead, &complete, "lead", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{completed}");
    assert_eq!(completed["state"], "completed");

    // Completion ends the team's access and locks dispositions and the team for everyone.
    for (cookie, member) in [(&lead, "lead"), (&mina, "mina")] {
        assert_eq!(team.sessions(member).await, 0);
        assert_eq!(session(&team, cookie).await.0, StatusCode::UNAUTHORIZED);
        let refusal = refused_sign_in(&team, member).await;
        assert_eq!(refusal["accessEnded"]["reason"], "completed");
    }
    let follow_up_id = follow_up["id"].as_str().unwrap();
    let (status, locked) = team
        .post(
            &team.operator,
            &format!("{ENGAGEMENTS}/{id}/feedback"),
            "operator",
            json!({"requestId": "late-answer", "action": "response", "followUpId": follow_up_id, "note": "Priya approved it."}),
        )
        .await;
    assert_eq!(
        (status, locked["error"].clone()),
        (StatusCode::CONFLICT, json!("engagement_completed"))
    );
    let (status, locked) = team
        .invite(
            &id,
            "late-invite",
            json!({"kind": "member", "memberId": "lead"}),
        )
        .await;
    assert_eq!(
        (status, locked["error"].clone()),
        (StatusCode::CONFLICT, json!("engagement_completed"))
    );
    let remove_mina = format!("{ENGAGEMENTS}/{id}/reviewers/mina/remove");
    let (status, locked) = team
        .post(&team.operator, &remove_mina, "operator", json!({}))
        .await;
    assert_eq!(
        (status, locked["error"].clone()),
        (StatusCode::CONFLICT, json!("engagement_completed"))
    );

    // Reopening needs a reason and is recorded with it.
    let reopen = format!("{ENGAGEMENTS}/{id}/reopen");
    let (status, refused) = team
        .post(&team.operator, &reopen, "operator", json!({"reason": "  "}))
        .await;
    assert_eq!(
        (status, refused["error"].clone()),
        (StatusCode::BAD_REQUEST, json!("reason_required"))
    );
    let (status, reopened) = team
        .post(
            &team.operator,
            &reopen,
            "operator",
            json!({"reason": "The auditor asked for one more sample."}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{reopened}");
    assert_eq!(reopened["state"], "in_review");
    let (status, removed) = team
        .post(&team.operator, &remove_mina, "operator", json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{removed}");
    assert_eq!(
        team.events(&id).await,
        [
            "audit_engagement_created",
            "audit_reviewer_invited",
            "audit_reviewer_invited",
            "audit_engagement_released",
            "audit_feedback_recorded",
            "audit_feedback_recorded",
            "audit_feedback_recorded",
            "audit_engagement_completed",
            "audit_engagement_reopened",
            "audit_reviewer_removed",
        ]
    );

    // Activity names the engagement by its title, the reviewer by name and keeps the reason.
    let (status, activity) = call(&team.app, "/api/workspace/activity", &team.operator, None).await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let recorded = |kind: &str| {
        activity["events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|event| event["kind"] == kind && event["auditEngagementId"] == id.as_str())
            .unwrap_or_else(|| panic!("{kind} missing: {activity}"))
            .clone()
    };
    let reopening = recorded("audit_engagement_reopened");
    assert_eq!(
        reopening["auditEngagementTitle"],
        "Northwind SOC 2 fieldwork"
    );
    assert_eq!(
        reopening["accessChangeReason"],
        "The auditor asked for one more sample."
    );
    let removed = recorded("audit_reviewer_removed");
    assert_eq!(removed["reviewer"]["id"], "mina");
    assert_eq!(removed["reviewer"]["displayName"], "Mina Kaya");
    assert!(removed.get("reviewerDisplayName").is_none());
    assert_eq!(
        recorded("audit_engagement_released")["auditEngagementTitle"],
        "Northwind SOC 2 fieldwork"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn access_ends_the_day_after_its_end_date_with_an_explanation() {
    let team = Team::new().await;
    let lead = team.reviewer("lead", "Priya Shah").await;
    let second = team.reviewer("second", "Mina Kaya").await;
    let selection = team.check("approval").await;
    let id = team.create("window", Some("lead"), &[selection]).await;
    let (status, _) = team
        .invite(
            &id,
            "invite-second",
            json!({"kind": "member", "memberId": "second"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    team.release(&id).await;
    let end_on = |days: i32| {
        sqlx::query(
            "UPDATE audit_engagements SET access_ends_on = (now() AT TIME ZONE 'UTC')::date + $3
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&team.workspace)
        .bind(&id)
        .bind(days)
        .execute(&team.pool)
    };

    // The end date itself is still inside the window.
    end_on(0).await.unwrap();
    for cookie in [&lead, &second] {
        assert_eq!(session(&team, cookie).await.0, StatusCode::OK);
        assert_eq!(
            call(&team.app, &format!("{ENGAGEMENTS}/{id}"), cookie, None)
                .await
                .0,
            StatusCode::OK
        );
    }

    end_on(-1).await.unwrap();
    for (cookie, member) in [(&lead, "lead"), (&second, "second")] {
        let (status, refusal) = call(&team.app, &format!("{ENGAGEMENTS}/{id}"), cookie, None).await;
        assert_eq!(
            (status, refusal["error"].clone()),
            (StatusCode::UNAUTHORIZED, json!("access_ended"))
        );
        let (status, refusal) = session(&team, cookie).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{refusal}");
        assert_eq!(refusal["accessEnded"]["reason"], "ended");
        assert_eq!(
            refusal["accessEnded"]["engagementTitle"],
            "Northwind SOC 2 fieldwork"
        );
        assert_eq!(refusal["accessEnded"]["invitedByDisplayName"], "Ilker Yoru");
        assert_eq!(team.sessions(member).await, 0);
        assert_eq!(session(&team, cookie).await.0, StatusCode::UNAUTHORIZED);

        // A new sign-in is refused with the same explanation and starts no session.
        assert_eq!(
            refused_sign_in(&team, member).await["accessEnded"]["reason"],
            "ended"
        );
    }
    let row = team.listed(&team.operator, &id).await.unwrap();
    assert_eq!(row["state"], "access_ended");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn removing_one_reviewer_leaves_the_other_working_and_shows_in_the_list() {
    let team = Team::new().await;
    let lead = team.reviewer("lead", "Priya Shah").await;
    let second = team.reviewer("second", "Mina Kaya").await;
    let selection = team.check("approval").await;
    let id = team
        .create("removal", Some("lead"), std::slice::from_ref(&selection))
        .await;
    team.invite(
        &id,
        "invite-second",
        json!({"kind": "member", "memberId": "second"}),
    )
    .await;
    team.release(&id).await;

    let remove = |member: &str| format!("{ENGAGEMENTS}/{id}/reviewers/{member}/remove");
    let (status, removed) = team
        .post(&team.operator, &remove("second"), "operator", json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{removed}");
    assert_eq!(removed["removedByDisplayName"], "Ilker Yoru");
    assert_eq!(team.sessions("second").await, 0);
    assert_eq!(session(&team, &second).await.0, StatusCode::UNAUTHORIZED);
    let refusal = refused_sign_in(&team, "second").await;
    assert_eq!(refusal["accessEnded"]["reason"], "removed");

    assert_eq!(
        call(&team.app, &format!("{ENGAGEMENTS}/{id}"), &lead, None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        team.disposition(&lead, "lead", &id, &selection).await.0,
        StatusCode::CREATED
    );
    let row = team.listed(&team.operator, &id).await.unwrap();
    assert_eq!(
        (
            row["activeReviewers"].clone(),
            row["removedReviewers"].clone()
        ),
        (json!(1), json!(1))
    );
    let (_, detail) = call(
        &team.app,
        &format!("{ENGAGEMENTS}/{id}"),
        &team.operator,
        None,
    )
    .await;
    assert_eq!(detail["reviewers"].as_array().unwrap().len(), 2);
    let (_, detail) = call(&team.app, &format!("{ENGAGEMENTS}/{id}"), &lead, None).await;
    assert_eq!(detail["reviewers"].as_array().unwrap().len(), 1);

    team.post(&team.operator, &remove("lead"), "operator", json!({}))
        .await;
    let row = team.listed(&team.operator, &id).await.unwrap();
    assert_eq!(row["state"], "reviewer_removed");
    assert_eq!(
        team.events(&id)
            .await
            .iter()
            .filter(|kind| *kind == "audit_reviewer_removed")
            .count(),
        2
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn audit_team_boundaries_hold_across_engagements_workspaces_and_roles() {
    let team = Team::new().await;
    let auditor = team.reviewer("auditor", "Priya Shah").await;
    let selection_a = team.check("approval-a").await;
    let selection_b = team.check("approval-b").await;
    let a = team
        .create("engagement-a", Some("auditor"), &[selection_a])
        .await;
    let b = team
        .create("engagement-b", None, std::slice::from_ref(&selection_b))
        .await;
    team.release(&a).await;
    team.release(&b).await;
    let hidden = call(&team.app, &format!("{ENGAGEMENTS}/missing"), &auditor, None).await;
    assert_eq!(
        call(&team.app, &format!("{ENGAGEMENTS}/{b}"), &auditor, None).await,
        hidden
    );
    assert_eq!(
        call(&team.app, &revision_path(&b, &selection_b), &auditor, None).await,
        hidden
    );
    assert!(team.listed(&auditor, &b).await.is_none());

    let participant = sign_in(
        &team.app,
        &team.pool,
        &team.workspace,
        "staff",
        Role::Participant,
        None,
    )
    .await;
    let tester = sign_in(
        &team.app,
        &team.pool,
        &team.workspace,
        "tester",
        Role::Tester,
        None,
    )
    .await;
    let foreign = Team::on(team.pool.clone()).await;
    let invite = |id: &str| format!("{ENGAGEMENTS}/{id}/reviewers");
    let person =
        json!({"requestId": "intruder", "person": {"kind": "member", "memberId": "auditor"}});
    for (cookie, member) in [
        (&participant, "staff"),
        (&tester, "tester"),
        (&auditor, "auditor"),
    ] {
        let (status, _) = team.post(cookie, &invite(&b), member, person.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{member} invited");
        let (status, _) = team
            .post(
                cookie,
                &format!("{ENGAGEMENTS}/{b}/release"),
                member,
                json!({}),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{member} released");
    }
    let mut foreign_body = person.clone();
    foreign_body["workspaceId"] = json!(foreign.workspace);
    foreign_body["memberId"] = json!("operator");
    for path in [
        invite(&b),
        format!("{ENGAGEMENTS}/{b}/release"),
        format!("{ENGAGEMENTS}/{b}/complete"),
        format!("{ENGAGEMENTS}/{b}/reviewers/auditor/remove"),
    ] {
        assert_eq!(
            call(
                &team.app,
                &path,
                &foreign.operator,
                Some(foreign_body.clone())
            )
            .await,
            hidden,
            "{path}"
        );
    }
    let (status, _) = team
        .invite(
            &b,
            "stranger",
            json!({"kind": "member", "memberId": "operator"}),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn extensions_need_a_reason_and_stay_within_the_configured_maximum() {
    let team = Team::new().await;
    team.reviewer("lead", "Priya Shah").await;
    let selection = team.check("approval").await;
    let id = team
        .create("extension", Some("lead"), std::slice::from_ref(&selection))
        .await;
    let extend = format!("{ENGAGEMENTS}/{id}/access");
    for reason in [json!(""), json!("   ")] {
        let (status, refused) = team
            .post(
                &team.operator,
                &extend,
                "operator",
                json!({"accessEndsOn": "3000-01-31", "reason": reason}),
            )
            .await;
        assert_eq!(
            (status, refused["error"].clone()),
            (StatusCode::BAD_REQUEST, json!("reason_required"))
        );
    }
    let (status, _) = team
        .post(
            &team.operator,
            &extend,
            "operator",
            json!({"accessEndsOn": "3000-01-31"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = team
        .post(
            &team.operator,
            &extend,
            "operator",
            json!({"accessEndsOn": "2999-12-30", "reason": "Shorter"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, extended) = team
        .post(
            &team.operator,
            &extend,
            "operator",
            json!({"accessEndsOn": "3000-01-31", "reason": "Fieldwork moved by two weeks."}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{extended}");
    assert_eq!(extended["accessEndsOn"], "3000-01-31");
    let recorded: (String, NaiveDate, NaiveDate) = sqlx::query_as(
        "SELECT reason, previous_ends_on, ends_on FROM audit_engagement_access_changes
         WHERE workspace_id = $1 AND engagement_id = $2 AND kind = 'extended'",
    )
    .bind(&team.workspace)
    .bind(&id)
    .fetch_one(&team.pool)
    .await
    .unwrap();
    assert_eq!(
        recorded,
        (
            "Fieldwork moved by two weeks.".to_owned(),
            NaiveDate::from_ymd_opt(2999, 12, 31).unwrap(),
            NaiveDate::from_ymd_opt(3000, 1, 31).unwrap()
        )
    );
    assert!(
        team.events(&id)
            .await
            .contains(&"audit_access_extended".to_owned())
    );
    let (status, activity) = call(&team.app, "/api/workspace/activity", &team.operator, None).await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let extension = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["kind"] == "audit_access_extended")
        .unwrap();
    assert_eq!(
        extension["accessChangeReason"],
        "Fieldwork moved by two weeks."
    );
    assert_eq!(extension["accessEndsOn"], "3000-01-31");
    assert_eq!(
        extension["auditEngagementTitle"],
        "Northwind SOC 2 fieldwork"
    );

    // A deployment maximum bounds new windows and extensions alike.
    let bounded = team.app.clone().layer(Extension(MaxAccessWindow::days(31)));
    let window = |ends: &str| {
        team.body(
            "operator",
            json!({
                "requestId": format!("bounded-{ends}"), "title": "Bounded fieldwork",
                "periodFrom": "2026-01-01", "periodUntil": "2026-02-01",
                "accessStartsOn": "2999-12-01", "accessEndsOn": ends, "selections": [selection],
            }),
        )
    };
    let (status, refused) = call(
        &bounded,
        ENGAGEMENTS,
        &team.operator,
        Some(window("3000-01-01")),
    )
    .await;
    assert_eq!(
        (status, refused["error"].clone()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!("access_window_too_long")
        )
    );
    let (status, created) = call(
        &bounded,
        ENGAGEMENTS,
        &team.operator,
        Some(window("2999-12-31")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let (status, refused) = call(
        &bounded,
        &format!("{ENGAGEMENTS}/{}/access", created["id"].as_str().unwrap()),
        &team.operator,
        Some(team.body(
            "operator",
            json!({"accessEndsOn": "3000-01-01", "reason": "One more day"}),
        )),
    )
    .await;
    assert_eq!(
        (status, refused["error"].clone()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!("access_window_too_long")
        )
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn migration_keeps_an_existing_reviewer_access_exactly() {
    let url = std::env::var(DATABASE).unwrap();
    ScratchDatabase::run(&url, "oc_team_migration", |pool| async move {
        let full = &open_compliance_migrations::MIGRATOR;
        let mut earlier = sqlx::migrate::Migrator::DEFAULT;
        earlier.migrations = Cow::Owned(
            full.migrations
                .iter()
                .filter(|migration| migration.version < 73)
                .cloned()
                .collect(),
        );
        earlier.run(&pool).await.unwrap();
        sqlx::raw_sql(
            "INSERT INTO workspaces (id) VALUES ('legacy');
             INSERT INTO workspace_members (workspace_id, member_id, role) VALUES
                 ('legacy', 'operator', 'operator'), ('legacy', 'auditor', 'reviewer'), ('legacy', 'other', 'reviewer');
             INSERT INTO audit_engagements
                 (workspace_id, id, title, period_from, period_until, reviewer_member_id, created_by_member_id, request_id, request_digest)
             VALUES
                 ('legacy', 'open', 'Open audit', '2026-01-01', '2026-02-01', 'auditor', 'operator', 'one', decode(repeat('00', 32), 'hex')),
                 ('legacy', 'revoked', 'Revoked audit', '2026-01-01', '2026-02-01', 'auditor', 'operator', 'two', decode(repeat('00', 32), 'hex'));
             UPDATE audit_engagements SET revoked_at = statement_timestamp(), revoked_by_member_id = 'operator' WHERE id = 'revoked';
             INSERT INTO audit_engagement_reviewers (workspace_id, engagement_id, member_id) VALUES
                 ('legacy', 'open', 'auditor'), ('legacy', 'revoked', 'auditor');",
        )
        .execute(&pool)
        .await
        .unwrap();
        full.run(&pool).await.unwrap();
        let rows: Vec<(String, bool, bool, Option<NaiveDate>)> = sqlx::query_as(
            "SELECT r.engagement_id, r.lead, e.released_at = e.created_at, e.access_ends_on
             FROM audit_engagement_reviewers r JOIN audit_engagements e ON (e.workspace_id, e.id) = (r.workspace_id, r.engagement_id)
             WHERE r.workspace_id = 'legacy' ORDER BY r.engagement_id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            rows,
            [
                ("open".to_owned(), true, true, None),
                ("revoked".to_owned(), true, true, None)
            ]
        );

        let app = crate::app(
            AppState {
                pool: pool.clone(),
                evidence_store: None,
                access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
                oidc: None,
                github: None,
            },
            Path::new("unused"),
        );
        let auditor = sign_in(&app, &pool, "legacy", "auditor", Role::Reviewer, None).await;
        let other = sign_in(&app, &pool, "legacy", "other", Role::Reviewer, None).await;
        assert_eq!(
            send(&app, "/api/session", Some(&auditor), None)
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            call(&app, &format!("{ENGAGEMENTS}/open"), &auditor, None)
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            call(&app, &format!("{ENGAGEMENTS}/revoked"), &auditor, None)
                .await
                .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call(&app, &format!("{ENGAGEMENTS}/open"), &other, None)
                .await
                .0,
            StatusCode::NOT_FOUND
        );
        let (_, page) = call(&app, ENGAGEMENTS, &auditor, None).await;
        let listed: Vec<&str> = page["engagements"]
            .as_array()
            .unwrap()
            .iter()
            .map(|engagement| engagement["id"].as_str().unwrap())
            .collect();
        assert_eq!(listed, ["open"]);
    })
    .await;
}

/// A reviewer on several engagements loses each one on its own: a removal, a completion, a window
/// that has not started or has passed, or an engagement never released hides that engagement while
/// the current one stays open. The account-wide access-ended check never fires here, so these
/// answers come from the per-engagement scope alone.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn each_engagement_closes_on_its_own_while_another_stays_current() {
    let team = Team::new().await;
    let auditor = team.reviewer("auditor", "Priya Shah").await;
    let selection = team.check("approval").await;
    let one = std::slice::from_ref(&selection);
    let current = team.create("current", Some("auditor"), one).await;
    let removed = team.create("removed", Some("auditor"), one).await;
    let completed = team.create("completed", Some("auditor"), one).await;
    let ended = team.create("ended", Some("auditor"), one).await;
    let unreleased = team.create("unreleased", Some("auditor"), one).await;
    let (status, scheduled) = team
        .post(
            &team.operator,
            ENGAGEMENTS,
            "operator",
            json!({
                "requestId": "scheduled", "title": "Northwind ISO 27001 surveillance",
                "periodFrom": "2026-01-01", "periodUntil": "2026-02-01",
                "accessStartsOn": "2999-01-04", "accessEndsOn": "2999-03-31",
                "reviewerMemberId": "auditor", "selections": [selection],
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{scheduled}");
    let scheduled = scheduled["id"].as_str().unwrap().to_owned();
    for id in [&current, &removed, &completed, &ended, &scheduled] {
        team.release(id).await;
    }
    for id in [&current, &removed, &completed, &ended, &scheduled] {
        assert_eq!(
            call(&team.app, &format!("{ENGAGEMENTS}/{id}"), &auditor, None)
                .await
                .0,
            if *id == scheduled {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::OK
            },
            "{id} before the changes"
        );
    }

    let (status, body) = team
        .post(
            &team.operator,
            &format!("{ENGAGEMENTS}/{removed}/reviewers/auditor/remove"),
            "operator",
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = team
        .post(
            &team.operator,
            &format!("{ENGAGEMENTS}/{completed}/complete"),
            "operator",
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    sqlx::query(
        "UPDATE audit_engagements SET access_ends_on = (now() AT TIME ZONE 'UTC')::date - 1
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&team.workspace)
    .bind(&ended)
    .execute(&team.pool)
    .await
    .unwrap();

    // The current engagement keeps the reviewer signed in and working.
    assert_eq!(session(&team, &auditor).await.0, StatusCode::OK);
    assert_eq!(
        call(
            &team.app,
            &format!("{ENGAGEMENTS}/{current}"),
            &auditor,
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert!(team.listed(&auditor, &current).await.is_some());
    let hidden = call(&team.app, &format!("{ENGAGEMENTS}/missing"), &auditor, None).await;
    for (label, id) in [
        ("removed", &removed),
        ("completed", &completed),
        ("ended", &ended),
        ("not started", &scheduled),
        ("unreleased", &unreleased),
    ] {
        assert_eq!(
            call(&team.app, &format!("{ENGAGEMENTS}/{id}"), &auditor, None).await,
            hidden,
            "{label}"
        );
        assert_eq!(
            call(&team.app, &revision_path(id, &selection), &auditor, None).await,
            hidden,
            "{label} selection"
        );
        assert_eq!(
            team.disposition(&auditor, "auditor", id, &selection)
                .await
                .0,
            StatusCode::NOT_FOUND,
            "{label} disposition"
        );
        assert!(team.listed(&auditor, id).await.is_none(), "{label} listed");
    }
    assert_eq!(
        team.disposition(&auditor, "auditor", &current, &selection)
            .await
            .0,
        StatusCode::CREATED
    );

    // The operator sees a released engagement whose window is still ahead as scheduled.
    let row = team.listed(&team.operator, &scheduled).await.unwrap();
    assert_eq!(row["state"], "access_scheduled");
    assert_eq!(row["accessStartsOn"], "2999-01-04");
}

/// The explanation at sign-in names an engagement only when the reviewer could open it.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_access_ended_explanation_never_names_an_engagement_the_reviewer_could_not_open() {
    let team = Team::new().await;
    team.reviewer("drafted", "Mina Kaya").await;
    team.reviewer("removed", "Daniel Okafor").await;
    let selection = team.check("approval").await;
    let draft = team
        .create(
            "confidential",
            Some("drafted"),
            std::slice::from_ref(&selection),
        )
        .await;
    let (status, body) = team
        .post(
            &team.operator,
            &format!("{ENGAGEMENTS}/{draft}/revoke"),
            "operator",
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let refusal = refused_sign_in(&team, "drafted").await;
    assert_eq!(refusal["accessEnded"]["reason"], "revoked");
    assert_eq!(refusal["accessEnded"]["engagementTitle"], Value::Null);

    let released = team
        .create(
            "released",
            Some("removed"),
            std::slice::from_ref(&selection),
        )
        .await;
    team.release(&released).await;
    let (status, body) = team
        .post(
            &team.operator,
            &format!("{ENGAGEMENTS}/{released}/reviewers/removed/remove"),
            "operator",
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let refusal = refused_sign_in(&team, "removed").await;
    assert_eq!(refusal["accessEnded"]["reason"], "removed");
    assert_eq!(refusal["accessEnded"]["engagementTitle"], Value::Null);
    assert_eq!(refusal["accessEnded"]["invitedByDisplayName"], "Ilker Yoru");
}

/// The digest the server keeps for a create request, computed the way `create` computes it.
fn create_digest(body: &Value) -> Vec<u8> {
    let mut input: CreateAuditEngagement = serde_json::from_value(body.clone()).unwrap();
    assert!(validate(&mut input).is_ok());
    Sha256::digest(serde_json::to_vec(&input).unwrap()).to_vec()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_create_retry_returns_the_saved_engagement_after_its_end_date_has_passed() {
    let team = Team::new().await;
    let selection = team.check("approval").await;
    let today: NaiveDate = sqlx::query_scalar("SELECT (now() AT TIME ZONE 'UTC')::date")
        .fetch_one(&team.pool)
        .await
        .unwrap();
    let body = |ends: NaiveDate| {
        team.body(
            "operator",
            json!({
                "requestId": "slow-network", "title": "Northwind SOC 2 fieldwork",
                "periodFrom": "2026-01-01", "periodUntil": "2026-02-01",
                "accessStartsOn": (ends - chrono::Days::new(30)).to_string(), "accessEndsOn": ends.to_string(),
                "selections": [selection],
            }),
        )
    };
    let (status, created) = call(&team.app, ENGAGEMENTS, &team.operator, Some(body(today))).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap();

    // The same request arrives again after its last access date: the stored request now ends
    // yesterday, as it would once the clock has moved past it.
    let yesterday = today.pred_opt().unwrap();
    sqlx::query(
        "UPDATE audit_engagements SET access_starts_on = $3, access_ends_on = $4, request_digest = $5
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&team.workspace)
    .bind(id)
    .bind(yesterday - chrono::Days::new(30))
    .bind(yesterday)
    .bind(create_digest(&body(yesterday)))
    .execute(&team.pool)
    .await
    .unwrap();
    let (status, replayed) = call(
        &team.app,
        ENGAGEMENTS,
        &team.operator,
        Some(body(yesterday)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["id"], id);
    assert_eq!(replayed["state"], "access_ended");

    // A new request with that window is still refused.
    let mut fresh = body(yesterday);
    fresh["requestId"] = json!("new-request");
    let (status, refused) = call(&team.app, ENGAGEMENTS, &team.operator, Some(fresh)).await;
    assert_eq!(
        (status, refused["error"].clone()),
        (StatusCode::BAD_REQUEST, json!("invalid_access_window"))
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_engagement_whose_access_starts_after_it_ends_is_refused_and_nothing_is_saved() {
    let team = Team::new().await;
    let selection = team.check("approval").await;
    let (status, body) = team
        .post(
            &team.operator,
            ENGAGEMENTS,
            "operator",
            json!({
                "requestId": "inverted", "title": "Northwind SOC 2 fieldwork",
                "periodFrom": "2026-01-01", "periodUntil": "2026-02-01",
                "accessStartsOn": "2999-03-31", "accessEndsOn": "2999-01-04",
                "selections": [selection],
            }),
        )
        .await;
    assert_eq!(
        (status, body["error"].clone()),
        (StatusCode::BAD_REQUEST, json!("invalid_access_window")),
        "{body}"
    );
    let saved: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_engagements WHERE workspace_id = $1 AND request_id = 'inverted'",
    )
    .bind(&team.workspace)
    .fetch_one(&team.pool)
    .await
    .unwrap();
    assert_eq!(saved, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewer_signed_in_recognizes_role_switch_and_active_session_but_not_unvisited_invite() {
    let team = Team::new().await;
    let selection = team.check("approval").await;
    let id = team
        .create("signed-in-status", None, std::slice::from_ref(&selection))
        .await;

    let mut signed_in_code = None;
    for (member_id, display_name, email) in [
        (
            "unvisited",
            "Unvisited Reviewer",
            "unvisited@halden.example",
        ),
        ("session-only", "Session Reviewer", "session@halden.example"),
        (
            "role-switched",
            "Preview Reviewer",
            "preview@halden.example",
        ),
        ("signed-in", "Code Reviewer", "code@halden.example"),
    ] {
        let (status, invited) = team
            .invite(
                &id,
                &format!("invite-{member_id}"),
                json!({
                    "kind": "new",
                    "newMemberId": member_id,
                    "displayName": display_name,
                    "contactEmail": email,
                }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{member_id}: {invited}");
        assert_eq!(
            invited["reviewer"]["signedIn"], false,
            "{member_id} right after invite: {invited}"
        );
        if member_id == "signed-in" {
            signed_in_code = Some(invited["accessCode"]["code"].as_str().unwrap().to_owned());
        }
    }

    let signed_in_of = |member_id: &str| {
        let app = team.app.clone();
        let operator = team.operator.clone();
        let path = format!("{ENGAGEMENTS}/{id}");
        let member_id = member_id.to_owned();
        async move {
            let (status, detail) = call(&app, &path, &operator, None).await;
            assert_eq!(status, StatusCode::OK, "{detail}");
            detail["reviewers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|reviewer| reviewer["memberId"] == member_id)
                .unwrap_or_else(|| panic!("reviewer {member_id} missing: {detail}"))["signedIn"]
                .as_bool()
                .unwrap()
        }
    };

    for member_id in ["unvisited", "session-only", "role-switched", "signed-in"] {
        assert!(
            !signed_in_of(member_id).await,
            "{member_id} should start signedIn=false"
        );
    }

    // An expired session or an event in another workspace does not count as signed in.
    let expired_digest = Sha256::digest(format!("{}:expired", team.workspace).as_bytes());
    sqlx::query(
        "INSERT INTO sessions (digest, workspace_id, member_id, expires_at)
         VALUES ($1, $2, 'unvisited', now() - interval '1 minute')",
    )
    .bind(expired_digest.as_slice())
    .bind(&team.workspace)
    .execute(&team.pool)
    .await
    .unwrap();
    let other = Team::on(team.pool.clone()).await;
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, previous_member_id, kind)
         VALUES ($1, 'unvisited', 'operator', 'example_role_switched')",
    )
    .bind(&other.workspace)
    .execute(&team.pool)
    .await
    .unwrap();
    assert!(!signed_in_of("unvisited").await);

    // An active session marks the reviewer as signed in even with no access_events row.
    let active_digest = Sha256::digest(format!("{}:active", team.workspace).as_bytes());
    sqlx::query(
        "INSERT INTO sessions (digest, workspace_id, member_id, expires_at)
         VALUES ($1, $2, 'session-only', now() + interval '1 hour')",
    )
    .bind(active_digest.as_slice())
    .bind(&team.workspace)
    .execute(&team.pool)
    .await
    .unwrap();
    assert!(signed_in_of("session-only").await);
    assert!(!signed_in_of("unvisited").await);

    // An example_role_switched event marks the reviewer as signed in even without an active session.
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, previous_member_id, kind)
         VALUES ($1, 'role-switched', 'operator', 'example_role_switched')",
    )
    .bind(&team.workspace)
    .execute(&team.pool)
    .await
    .unwrap();
    assert!(signed_in_of("role-switched").await);

    // A normal signed_in event marks the reviewer as signed in even after their session ends.
    let response = send(
        &team.app,
        "/api/session",
        None,
        Some(json!({"code": signed_in_code.unwrap()})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(signed_in_of("signed-in").await);
    sqlx::query("DELETE FROM sessions WHERE workspace_id = $1 AND member_id = 'signed-in'")
        .bind(&team.workspace)
        .execute(&team.pool)
        .await
        .unwrap();
    assert!(signed_in_of("signed-in").await);
    assert!(!signed_in_of("unvisited").await);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn engagement_list_and_detail_count_only_unresolved_follow_ups() {
    async fn assert_counts(
        team: &Team,
        cookies: &[&str],
        id: &str,
        items_to_review: i64,
        open_follow_ups: i64,
    ) {
        let path = format!("{ENGAGEMENTS}/{id}");
        for &cookie in cookies {
            let listed = team.listed(cookie, id).await.unwrap();
            assert_eq!(listed["itemsToReview"], items_to_review, "{listed}");
            assert_eq!(listed["openFollowUps"], open_follow_ups, "{listed}");
            let (status, detail) = call(&team.app, &path, cookie, None).await;
            assert_eq!(status, StatusCode::OK, "{detail}");
            let engagement = &detail["engagement"];
            assert_eq!(engagement["itemsToReview"], items_to_review, "{detail}");
            assert_eq!(engagement["openFollowUps"], open_follow_ups, "{detail}");
        }
    }

    let team = Team::new().await;
    let lead = team.reviewer("lead", "Priya Shah").await;
    let selection = team.check("approval").await;
    let one = std::slice::from_ref(&selection);
    let eng_1 = team.create("open-fu-1", Some("lead"), one).await;
    team.release(&eng_1).await;
    let eng_2 = team.create("open-fu-2", Some("lead"), one).await;
    team.release(&eng_2).await;

    let other = Team::on(team.pool.clone()).await;
    let other_lead = other.reviewer("lead", "Daniel Okafor").await;
    let other_selection = other.check("approval").await;
    let other_one = std::slice::from_ref(&other_selection);
    let other_eng = other.create("other-fu", Some("lead"), other_one).await;
    other.release(&other_eng).await;

    let cookies = [lead.as_str(), team.operator.as_str()];
    let other_cookies = [other_lead.as_str(), other.operator.as_str()];
    assert_counts(&team, &cookies, &eng_1, 1, 0).await;
    assert_counts(&team, &cookies, &eng_2, 1, 0).await;
    assert_counts(&other, &other_cookies, &other_eng, 1, 0).await;

    let (status, disposed) = team.disposition(&lead, "lead", &eng_1, &selection).await;
    assert_eq!(status, StatusCode::CREATED, "{disposed}");
    assert_counts(&team, &cookies, &eng_1, 0, 0).await;

    let feedback = format!("{ENGAGEMENTS}/{eng_1}/feedback");
    let (status, first) = team
        .post(
            &lead,
            &feedback,
            "lead",
            json!({
                "requestId": "follow-up-1",
                "action": "follow_up",
                "selection": selection,
                "prompt": "Please share the deployment ticket.",
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let fu_1 = first["id"].as_str().unwrap().to_owned();

    let (status, second) = team
        .post(
            &lead,
            &feedback,
            "lead",
            json!({
                "requestId": "follow-up-2",
                "action": "follow_up",
                "selection": selection,
                "prompt": "Please confirm reviewer sign-off.",
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    let fu_2 = second["id"].as_str().unwrap().to_owned();

    let other_feedback = format!("{ENGAGEMENTS}/{other_eng}/feedback");
    let (status, foreign) = other
        .post(
            &other_lead,
            &other_feedback,
            "lead",
            json!({
                "requestId": "other-follow-up",
                "action": "follow_up",
                "selection": other_selection,
                "prompt": "Unrelated workspace question.",
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{foreign}");

    assert_counts(&team, &cookies, &eng_1, 0, 2).await;
    assert_counts(&team, &cookies, &eng_2, 1, 0).await;
    assert_counts(&other, &other_cookies, &other_eng, 1, 1).await;

    // An operator response leaves the follow-up open until the reviewer resolves it.
    let (status, reply) = team
        .post(
            &team.operator,
            &feedback,
            "operator",
            json!({
                "requestId": "reply-1",
                "action": "response",
                "followUpId": fu_1,
                "note": "Linked deployment ticket #412.",
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{reply}");
    assert_counts(&team, &cookies, &eng_1, 0, 2).await;

    // Resolving one follow-up decrements the open count by one.
    let (status, resolved_1) = team
        .post(
            &lead,
            &feedback,
            "lead",
            json!({
                "requestId": "resolve-1",
                "action": "resolution",
                "followUpId": fu_1,
                "note": "Ticket confirmed.",
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{resolved_1}");
    assert_counts(&team, &cookies, &eng_1, 0, 1).await;

    // Resolving the final follow-up brings the open count back to zero.
    let (status, resolved_2) = team
        .post(
            &lead,
            &feedback,
            "lead",
            json!({
                "requestId": "resolve-2",
                "action": "resolution",
                "followUpId": fu_2,
                "note": "Sign-off confirmed.",
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{resolved_2}");
    assert_counts(&team, &cookies, &eng_1, 0, 0).await;
}

async fn sign_in_member_with_presets(
    app: &Router,
    pool: &PgPool,
    workspace: &str,
    member: &str,
    presets: &[crate::capabilities::Preset],
) -> String {
    let cookie = sign_in(app, pool, workspace, member, Role::Operator, None).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(workspace)
    .bind(member)
    .bind(presets)
    .execute(pool)
    .await
    .unwrap();
    cookie
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn compliance_manager_lists_active_reviewers_and_invites_without_administrator_preset() {
    use crate::capabilities::Preset;

    let team = Team::new().await;
    let cm = sign_in_member_with_presets(
        &team.app,
        &team.pool,
        &team.workspace,
        "cm-only",
        &[Preset::ComplianceManager],
    )
    .await;
    let admin_only = sign_in_member_with_presets(
        &team.app,
        &team.pool,
        &team.workspace,
        "admin-only",
        &[Preset::Administrator],
    )
    .await;
    let control_owner = sign_in_member_with_presets(
        &team.app,
        &team.pool,
        &team.workspace,
        "owner-only",
        &[Preset::ControlOwner],
    )
    .await;

    // Seed 31 active reviewers (rev-00..rev-30) to exercise cursor pagination, plus profiles.
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, member_id, role)
         SELECT $1, 'rev-' || lpad(n::text, 2, '0'), 'reviewer'::workspace_role
         FROM generate_series(0, 30) n
         UNION ALL SELECT $1, 'tester-1', 'tester'::workspace_role
         UNION ALL SELECT $1, 'participant-1', 'participant'::workspace_role",
    )
    .bind(&team.workspace)
    .execute(&team.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name, contact_email)
         VALUES
             ($1, 'rev-03', 'Alex Rivera', 'alex.rivera@halden.example'),
             ($1, 'rev-04', 'Dana Kim', 'dana@halden.example'),
             ($1, 'rev-deactivated', 'Former Reviewer', 'former@halden.example')",
    )
    .bind(&team.workspace)
    .execute(&team.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE workspace_member_profiles SET deactivated_at = now()
         WHERE workspace_id = $1 AND member_id = 'rev-deactivated'",
    )
    .bind(&team.workspace)
    .execute(&team.pool)
    .await
    .unwrap();

    // Another workspace's active reviewer must never leak.
    let other = Team::on(team.pool.clone()).await;
    let _other_rev = other.reviewer("foreign-rev", "Foreign Reviewer").await;

    // Compliance manager cannot read full member administration, nor can admin-only / control-owner
    // read or invite via audit engagements.
    assert_eq!(
        call(&team.app, "/api/members", &cm, None).await.0,
        StatusCode::FORBIDDEN
    );
    for denied in [&admin_only, &control_owner] {
        let (status, body) =
            call(&team.app, &format!("{ENGAGEMENTS}/reviewers"), denied, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"], "role_not_allowed");
    }

    // Compliance manager lists the first page of active reviewers and learns the sign-in method.
    let (status, page_1) = call(&team.app, &format!("{ENGAGEMENTS}/reviewers"), &cm, None).await;
    assert_eq!(status, StatusCode::OK, "{page_1}");
    assert_eq!(page_1["signInMethod"], "accessCode");
    let rows_1 = page_1["reviewers"].as_array().unwrap();
    assert_eq!(rows_1.len(), 30, "{page_1}");
    assert_eq!(rows_1[0]["memberId"], "rev-00");
    assert_eq!(rows_1[3]["displayName"], "Alex Rivera");
    assert_eq!(rows_1[3]["contactEmail"], "alex.rivera@halden.example");
    assert_eq!(page_1["nextAfter"], "rev-29");
    assert!(
        !rows_1.iter().any(|r| {
            matches!(
                r["memberId"].as_str(),
                Some("rev-deactivated" | "tester-1" | "participant-1" | "operator" | "foreign-rev")
            )
        }),
        "only active reviewers in this workspace may appear: {page_1}"
    );

    let (status, page_2) = call(
        &team.app,
        &format!("{ENGAGEMENTS}/reviewers?after=rev-29"),
        &cm,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page_2}");
    let rows_2 = page_2["reviewers"].as_array().unwrap();
    assert_eq!(rows_2.len(), 1, "{page_2}");
    assert_eq!(rows_2[0]["memberId"], "rev-30");
    assert!(page_2["nextAfter"].is_null(), "{page_2}");

    // Case-insensitive search matches display name and email, and invalid queries return 400.
    let (status, by_name) = call(
        &team.app,
        &format!("{ENGAGEMENTS}/reviewers?search=%20RIVERA%20"),
        &cm,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_name}");
    assert_eq!(
        by_name["reviewers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["memberId"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["rev-03"]
    );
    let (status, by_email) = call(
        &team.app,
        &format!("{ENGAGEMENTS}/reviewers?search=dana%40halden"),
        &cm,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_email}");
    assert_eq!(
        by_email["reviewers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["memberId"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["rev-04"]
    );
    for bad_query in ["after=Bad!", "search=a%00b", "unknown=1"] {
        let (status, err) = call(
            &team.app,
            &format!("{ENGAGEMENTS}/reviewers?{bad_query}"),
            &cm,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_query}: {err}");
    }

    // Compliance manager creates an engagement and invites both an existing and a new reviewer.
    let selection = team.check("cm-invite").await;
    let create_body = team.body(
        "cm-only",
        json!({
            "requestId": "cm-create",
            "title": "Compliance manager engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "selections": [selection],
        }),
    );
    let (status, created) = call(&team.app, ENGAGEMENTS, &cm, Some(create_body)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let eng_id = created["id"].as_str().unwrap().to_owned();

    let (status, existing_invite) = team
        .post(
            &cm,
            &format!("{ENGAGEMENTS}/{eng_id}/reviewers"),
            "cm-only",
            json!({
                "requestId": "invite-existing",
                "person": { "kind": "member", "memberId": "rev-03" },
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{existing_invite}");
    assert_eq!(existing_invite["reviewer"]["memberId"], "rev-03");
    assert_eq!(existing_invite["reviewer"]["displayName"], "Alex Rivera");

    let (status, new_invite) = team
        .post(
            &cm,
            &format!("{ENGAGEMENTS}/{eng_id}/reviewers"),
            "cm-only",
            json!({
                "requestId": "invite-new",
                "person": {
                    "kind": "new",
                    "newMemberId": "mina-new",
                    "displayName": "Mina Kaya",
                    "contactEmail": "mina@halden.example",
                },
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{new_invite}");
    assert_eq!(new_invite["reviewer"]["memberId"], "mina-new");
    assert!(new_invite["accessCode"]["code"].is_string(), "{new_invite}");

    let (status, denied_invite) = team
        .post(
            &admin_only,
            &format!("{ENGAGEMENTS}/{eng_id}/reviewers"),
            "admin-only",
            json!({
                "requestId": "admin-denied",
                "person": { "kind": "member", "memberId": "rev-04" },
            }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied_invite}");
    assert_eq!(denied_invite["error"], "role_not_allowed");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn compliance_manager_reviewer_directory_reports_oidc_and_invites_with_subject() {
    use crate::{access::OidcSessionPolicy, capabilities::Preset};

    let url = std::env::var(DATABASE).unwrap();
    ScratchDatabase::run(&url, "engagement_reviewers_oidc", |pool| async move {
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let workspace = access::random_token().unwrap();
        let issuer = "https://issuer.example.invalid";
        let acr = "fixture";
        let generation = crate::oidc_store::activate_policy(&pool, Some(&[7u8; 32]), false)
            .await
            .unwrap()
            .unwrap();
        let mut policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
        policy.oidc = Some(OidcSessionPolicy {
            issuer: issuer.to_owned(),
            acr: acr.to_owned(),
            generation,
        });
        let app = crate::app(
            AppState {
                pool: pool.clone(),
                evidence_store: None,
                access: policy,
                oidc: None,
                github: None,
            },
            Path::new("unused"),
        );

        sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO workspace_members (workspace_id, member_id, role, presets)
             VALUES ($1, 'cm-oidc', 'operator', $2)",
        )
        .bind(&workspace)
        .bind(&[Preset::ComplianceManager][..])
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO workspace_members (workspace_id, member_id, role)
             VALUES ($1, 'existing-oidc-rev', 'reviewer')",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name, contact_email)
             VALUES ($1, 'existing-oidc-rev', 'Priya Shah', 'priya@halden.example')",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

        let mut conn = pool.acquire().await.unwrap();
        crate::oidc_store::link(&mut conn, &workspace, "cm-oidc", issuer, "sub-cm-oidc")
            .await
            .unwrap();
        drop(conn);

        let token = access::random_token().unwrap();
        let digest = access::digest_token(&token).unwrap();
        sqlx::query(
            "INSERT INTO sessions
                 (digest, workspace_id, member_id, authentication_method, identity_issuer,
                  identity_subject, identity_acr, oidc_generation)
             VALUES ($1, $2, 'cm-oidc', 'oidc', $3, 'sub-cm-oidc', $4, $5)",
        )
        .bind(digest.as_slice())
        .bind(&workspace)
        .bind(issuer)
        .bind(acr)
        .bind(generation)
        .execute(&pool)
        .await
        .unwrap();
        let cm = format!("oc_loopback_session={token}");

        let (status, listed) = call(&app, &format!("{ENGAGEMENTS}/reviewers"), &cm, None).await;
        assert_eq!(status, StatusCode::OK, "{listed}");
        assert_eq!(listed["signInMethod"], "oidc");
        assert_eq!(listed["reviewers"][0]["memberId"], "existing-oidc-rev");

        sqlx::query(
            "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
             VALUES ($1, 'oidc-chk', 'OIDC check', 'Fixture', 'northwind/payments-api', '2026-01-09T12:00:00Z', 'passed', 'Fixture')",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
        let selection = check_selection(&app, &cm, "oidc-chk").await;

        let create_body = json!({
            "workspaceId": workspace,
            "memberId": "cm-oidc",
            "requestId": "oidc-create",
            "title": "OIDC engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "selections": [selection],
        });
        let (status, created) = call(&app, ENGAGEMENTS, &cm, Some(create_body)).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let eng_id = created["id"].as_str().unwrap();

        let (status, invited) = call(
            &app,
            &format!("{ENGAGEMENTS}/{eng_id}/reviewers"),
            &cm,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "cm-oidc",
                "requestId": "oidc-invite-new",
                "person": {
                    "kind": "new",
                    "newMemberId": "new-oidc-rev",
                    "displayName": "Daniel Okafor",
                    "contactEmail": "daniel@halden.example",
                    "oidcSubject": "oidc-sub-daniel",
                },
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{invited}");
        assert_eq!(invited["reviewer"]["memberId"], "new-oidc-rev");
        assert!(invited.get("accessCode").is_none(), "{invited}");
    })
    .await;
}

/// The feedback total and flag the engagement detail gives `cookie`.
async fn detail_feedback(team: &Team, cookie: &str, id: &str) -> (Value, Value) {
    let (status, detail) = call(&team.app, &format!("{ENGAGEMENTS}/{id}"), cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    (
        detail["feedbackCount"].clone(),
        detail["hasFeedback"].clone(),
    )
}

/// The events the feedback ledger lists to `cookie` across all its pages, and how many pages.
async fn ledger_events(team: &Team, cookie: &str, id: &str) -> (usize, usize) {
    let (mut events, mut pages) = (0, 0);
    let mut path = format!("{ENGAGEMENTS}/{id}/feedback");
    loop {
        let (status, page) = call(&team.app, &path, cookie, None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        events += page["entries"].as_array().unwrap().len();
        pages += 1;
        let Some(before) = page["nextBefore"].as_str() else {
            return (events, pages);
        };
        path = format!("{ENGAGEMENTS}/{id}/feedback?before={before}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn engagement_detail_counts_every_event_the_feedback_ledger_lists() {
    let team = Team::new().await;
    let lead = team.reviewer("lead", "Priya Shah").await;
    let selection = team.check("approval").await;
    let id = team
        .create("counted", Some("lead"), std::slice::from_ref(&selection))
        .await;
    let other = team
        .create("uncounted", None, std::slice::from_ref(&selection))
        .await;
    team.release(&id).await;
    for cookie in [&team.operator, &lead] {
        assert_eq!(
            detail_feedback(&team, cookie, &id).await,
            (json!(0), Value::Null)
        );
    }

    // A follow-up, its answer and its resolution, then dispositions until the ledger needs more
    // than one page.
    let feedback = format!("{ENGAGEMENTS}/{id}/feedback");
    let (status, follow_up) = team
        .post(
            &lead,
            &feedback,
            "lead",
            json!({"requestId": "question", "action": "follow_up", "selection": selection, "prompt": "Who approved the final commit?"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{follow_up}");
    let follow_up_id = follow_up["id"].as_str().unwrap();
    for (cookie, member, action) in [
        (
            &team.operator,
            "operator",
            json!({"requestId": "answer", "action": "response", "followUpId": follow_up_id, "note": "Priya approved it."}),
        ),
        (
            &lead,
            "lead",
            json!({"requestId": "resolved", "action": "resolution", "followUpId": follow_up_id, "note": "Confirmed with Priya."}),
        ),
    ] {
        let (status, recorded) = team.post(cookie, &feedback, member, action).await;
        assert_eq!(status, StatusCode::CREATED, "{recorded}");
    }
    for n in 0..50 {
        let (status, recorded) = team
            .post(
                &lead,
                &feedback,
                "lead",
                json!({"requestId": format!("disposition-{n}"), "action": "disposition", "selection": selection, "disposition": "accepted", "rationale": "Reviewed the approval record."}),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{recorded}");
    }

    // The operator and the audit team read the same total, and it is what the ledger's pages list.
    for cookie in [&team.operator, &lead] {
        let (events, pages) = ledger_events(&team, cookie, &id).await;
        assert!(pages > 1, "the ledger fits one page: {events} events");
        assert_eq!(events, 53);
        assert_eq!(
            detail_feedback(&team, cookie, &id).await,
            (json!(events), json!(true))
        );
    }
    // Another engagement of the workspace counts only its own ledger.
    assert_eq!(
        detail_feedback(&team, &team.operator, &other).await,
        (json!(0), Value::Null)
    );
}
