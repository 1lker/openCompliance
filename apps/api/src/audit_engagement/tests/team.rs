use open_compliance_core::scratch_database::ScratchDatabase;

use super::*;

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

    // An assistant one of them had connected does not work again, neither when the window is
    // extended nor when a role change in between hides that their access had ended.
    let connect = |request: &'static str| {
        sqlx::query(
            "INSERT INTO api_tokens (workspace_id, public_id, secret_digest, name, scopes,
                                     created_by_member_id, expires_at, request_id)
             VALUES ($1, substr(md5($1 || $2), 1, 16), decode(repeat('00', 32), 'hex'), 'Assistant',
                     ARRAY['ai_assistant'], 'second', statement_timestamp() + interval '1 day', $2)",
        )
        .bind(&team.workspace)
        .bind(request)
        .execute(&team.pool)
    };
    let left = || {
        sqlx::query_as::<_, (i64, i64)>(
            "SELECT (SELECT count(*) FROM api_tokens
                     WHERE workspace_id = $1 AND created_by_member_id = 'second' AND revoked_at IS NULL),
                    (SELECT count(*) FROM access_events
                     WHERE workspace_id = $1 AND kind = 'api_token_revoked' AND member_id = 'system')",
        )
        .bind(&team.workspace)
        .fetch_one(&team.pool)
    };
    connect("extended").await.unwrap();
    let later = (chrono::Utc::now() + chrono::Duration::days(7)).date_naive();
    let (status, extended) = team
        .post(
            &team.operator,
            &format!("{ENGAGEMENTS}/{id}/access"),
            "operator",
            json!({"accessEndsOn": later, "reason": "One more week of fieldwork."}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{extended}");
    assert_eq!(left().await.unwrap(), (0, 1));

    connect("role").await.unwrap();
    end_on(-1).await.unwrap();
    let mut connection = team.pool.acquire().await.unwrap();
    crate::members::store::change_role(
        &mut connection,
        &team.workspace,
        "second",
        Role::Participant,
        &[],
        "operator",
    )
    .await
    .unwrap();
    assert_eq!(left().await.unwrap(), (0, 2));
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

    // A manager invites a reviewer, whom an administrator then gives another role: the first link
    // ends, a repeated invitation finds no reviewer, and the administrator's link stays.
    let manager = sign_in(
        &team.app,
        &team.pool,
        &team.workspace,
        "manager",
        Role::Operator,
        None,
    )
    .await;
    sqlx::query(
        "UPDATE workspace_members SET presets = ARRAY['compliance_manager']::member_preset[]
         WHERE workspace_id = $1 AND member_id = 'manager'",
    )
    .bind(&team.workspace)
    .execute(&team.pool)
    .await
    .unwrap();
    let invitation = json!({"requestId": "invite-eren", "person": {
        "kind": "new", "newMemberId": "eren", "displayName": "Eren Aksoy", "contactEmail": "eren@halden.example"}});
    let redeemed = async |issued: &Value| {
        let code = json!({"code": issued["accessCode"]["code"].as_str().unwrap()});
        send(&team.app, "/api/session", None, Some(code))
            .await
            .status()
    };
    let (status, invited) = team
        .post(&manager, &invite(&b), "manager", invitation.clone())
        .await;
    assert_eq!(status, StatusCode::OK, "{invited}");
    let (status, promoted) = team
        .post(
            &team.operator,
            "/api/members/eren/role",
            "operator",
            json!({"requestId": "role-eren", "role": "operator", "presets": ["administrator"]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{promoted}");
    assert_eq!(redeemed(&invited).await, StatusCode::UNAUTHORIZED);
    let (status, issued) = team
        .post(
            &team.operator,
            "/api/members/eren/access-code",
            "operator",
            json!({"requestId": "link-eren"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    let before = team.events(&b).await;
    let (status, repeated) = team
        .post(&manager, &invite(&b), "manager", invitation)
        .await;
    assert_eq!((status, &repeated), (StatusCode::NOT_FOUND, &hidden.1));
    assert_eq!(team.events(&b).await, before);
    assert_eq!(redeemed(&issued).await, StatusCode::NO_CONTENT);

    // A repeated invitation leaves a newer link of an administrator alone.
    let invitation = json!({"requestId": "invite-mert", "person": {
        "kind": "new", "newMemberId": "mert", "displayName": "Mert Aksoy", "contactEmail": "mert@halden.example"}});
    let (status, invited) = team
        .post(&manager, &invite(&b), "manager", invitation.clone())
        .await;
    assert_eq!(status, StatusCode::OK, "{invited}");
    let (status, issued) = team
        .post(
            &team.operator,
            "/api/members/mert/access-code",
            "operator",
            json!({"requestId": "link-mert"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    let (status, repeated) = team
        .post(&manager, &invite(&b), "manager", invitation)
        .await;
    assert_eq!(status, StatusCode::OK, "{repeated}");
    assert!(repeated["accessCode"].is_null());
    assert_eq!(redeemed(&issued).await, StatusCode::NO_CONTENT);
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

    let reviewer_of = |member_id: &str| {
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
                .unwrap_or_else(|| panic!("reviewer {member_id} missing: {detail}"))
                .clone()
        }
    };
    let signed_in_of = async |member_id: &str| reviewer_of(member_id).await["signedIn"] == true;

    for member_id in ["unvisited", "session-only", "role-switched", "signed-in"] {
        assert!(
            !signed_in_of(member_id).await,
            "{member_id} should start signedIn=false"
        );
    }

    // A member added again since their last link, as a directory does, has no invitation of their own.
    assert_eq!(reviewer_of("unvisited").await["invitationIssued"], true);
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, role, actor_member_id)
         VALUES ($1, 'unvisited', 'member_added', 'reviewer', 'operator')",
    )
    .bind(&team.workspace)
    .execute(&team.pool)
    .await
    .unwrap();
    assert_eq!(reviewer_of("unvisited").await["invitationIssued"], false);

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
async fn compliance_manager_reviewer_directory_reports_oidc_and_invites_with_subject() {
    use crate::{access::OidcSessionPolicy, capabilities::Preset};

    let url = std::env::var(DATABASE).unwrap();
    ScratchDatabase::run(ScratchDatabase::migrated(&url, &open_compliance_migrations::MIGRATOR), "engagement_reviewers_oidc", |pool| async move {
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
