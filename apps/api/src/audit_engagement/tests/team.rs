use std::borrow::Cow;

use axum::Extension;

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
        let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
            .await
            .unwrap();
        sqlx::migrate!().run(&pool).await.unwrap();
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
    let code = crate::members::store::issue_code(&mut tx, &team.workspace, member, None, None)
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
        ]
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
        assert_eq!(status, StatusCode::NOT_FOUND, "{member} invited");
        let (status, _) = team
            .post(
                cookie,
                &format!("{ENGAGEMENTS}/{b}/release"),
                member,
                json!({}),
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{member} released");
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
    let base = PgPool::connect(&std::env::var(DATABASE).unwrap())
        .await
        .unwrap();
    let name: String = format!("oc_team_migration_{}", access::random_token().unwrap())
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
        .take(48)
        .collect();
    sqlx::query(&format!("CREATE DATABASE {name}"))
        .execute(&base)
        .await
        .unwrap();
    let pool = PgPool::connect_with(base.connect_options().as_ref().clone().database(&name))
        .await
        .unwrap();
    let full = sqlx::migrate!();
    let mut earlier = sqlx::migrate!();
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
    pool.close().await;
    sqlx::query(&format!("DROP DATABASE {name} WITH (FORCE)"))
        .execute(&base)
        .await
        .unwrap();
}
