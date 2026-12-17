use super::*;

async fn write(
    app: &Router,
    token: &str,
    method: Method,
    path: &str,
    key: &str,
    body: Value,
) -> Answer {
    send_with_key(
        app,
        method,
        &format!("/api/v1/{path}"),
        Credentials::Token(token),
        Some(body),
        Some(key),
    )
    .await
}

pub(super) async fn exercise(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    cookie: &str,
    other_cookie: &str,
    values: &[String],
    expiry: &Value,
) {
    let scopes = [
        "write_controls",
        "write_risks",
        "write_policies",
        "write_vendors",
        "write_tasks",
        "manage_frameworks",
    ];
    let mut tokens = Vec::new();
    for (session, service) in [(cookie, true), (other_cookie, false)] {
        let mut requested = scopes.to_vec();
        if service {
            requested.push("manage_webhooks");
        }
        let input = json!({
            "requestId":"records", "name":"Integration", "scopes":requested,
            "expiresOn":expiry, "serviceAccount":service
        });
        let created = send(
            app,
            Method::POST,
            TOKENS,
            Credentials::Session(session),
            Some(input),
        )
        .await;
        assert_eq!(created.status, StatusCode::OK, "{}", created.text);
        tokens.push(created.body["value"].as_str().unwrap().to_owned());
    }
    let service = &tokens[0];
    let foreign = &tokens[1];
    // The service account retains framework management and all five write grants alongside webhook management.
    let hooks = send(app, Method::GET, HOOKS, Credentials::Token(service), None).await;
    assert_eq!(hooks.status, StatusCode::OK);
    let denied = send(app, Method::GET, HOOKS, Credentials::Token(foreign), None).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert_eq!(denied.error(), "scope_not_granted");
    let selection = "frameworks/aicpa-soc2";
    let manager = &values[5];
    let enable = json!({"enabled":true});
    let disable = json!({"enabled":false});
    let receipt = write(
        app,
        manager,
        Method::PUT,
        selection,
        "enable",
        enable.clone(),
    )
    .await;
    assert_eq!(receipt.status, StatusCode::OK, "{}", receipt.text);
    assert_eq!(receipt.body, json!({"id":"aicpa-soc2","enabled":true}));
    let unchanged = write(app, manager, Method::PUT, selection, "same", enable.clone()).await;
    assert_eq!(unchanged.body, receipt.body);
    let conflict = write(
        app,
        manager,
        Method::PUT,
        selection,
        "same",
        disable.clone(),
    )
    .await;
    assert_eq!(conflict.error(), "idempotency_key_reused");
    let browser = send(
        app,
        Method::GET,
        "/api/framework-packs",
        Credentials::Session(cookie),
        None,
    )
    .await;
    assert!(
        browser.body["packs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["framework"] == "aicpa-soc2-security" && p["active"] == true)
    );
    let off = write(app, service, Method::PUT, selection, "off", disable.clone()).await;
    assert_eq!(
        off.body,
        json!({"id":"aicpa-soc2","enabled":false}),
        "{}",
        off.text
    );
    let replay = write(
        app,
        manager,
        Method::PUT,
        selection,
        "enable",
        enable.clone(),
    )
    .await;
    assert_eq!(replay.body, receipt.body);
    let reused = write(
        app,
        manager,
        Method::PUT,
        selection,
        "enable",
        disable.clone(),
    )
    .await;
    assert_eq!(reused.error(), "idempotency_key_reused");
    let history: Vec<bool> = sqlx::query_scalar(
        "SELECT active FROM framework_pack_activations WHERE workspace_id=$1 ORDER BY id",
    )
    .bind(workspace)
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(history, [true, false]);
    let again = write(app, service, Method::PUT, selection, "on", enable.clone()).await;
    assert_eq!(again.body, receipt.body);
    let imported = send(app, Method::POST, "/api/framework-packs/imports", Credentials::Session(cookie),
        Some(json!({"workspaceId":workspace,"memberId":"admin","requestId":"custom","format":"csv",
            "content":"identifier,title,parent\nOPS,Operations,\n","framework":"internal-ops","name":"Internal operations","edition":"2026",
            "sourceNote":"Written by the operator","licenceNote":"Internal use"}))).await;
    assert_eq!(imported.status, StatusCode::CREATED, "{}", imported.text);
    let custom = "frameworks/custom:internal-ops:2026";
    let disabled = write(app, service, Method::PUT, custom, "custom", disable.clone()).await;
    assert_eq!(disabled.status, StatusCode::OK, "{}", disabled.text);
    let unknown = write(
        app,
        foreign,
        Method::PUT,
        "frameworks/unknown",
        "missing",
        enable.clone(),
    )
    .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    for path in [
        custom,
        "frameworks/shipped:unknown:2026",
        "frameworks/shipped:aicpa-soc2-security:2026",
    ] {
        let hidden = write(app, foreign, Method::PUT, path, "missing", enable.clone()).await;
        assert_eq!(hidden.status, StatusCode::NOT_FOUND);
        assert_eq!(hidden.text, unknown.text);
    }
    let (events, _) = token_events(app, cookie).await;
    assert_eq!(
        events
            .iter()
            .filter(|e| e["kind"] == "api_token_record_written"
                && e["syncRecord"] == "framework aicpa-soc2")
            .count(),
        3
    );
    for name in ["manage_frameworks", "Integration"] {
        assert!(
            events
                .iter()
                .any(|e| e["kind"] == "api_token_record_written" && e["apiTokenName"] == name)
        );
    }
    let inputs = [
        (
            "controls",
            json!({"title":"Access","objective":"Review access","scope":"Production","ownerMemberId":"admin","applicability":"applicable","nextReviewOn":"2030-03-01"}),
        ),
        (
            "risks",
            json!({"title":"Loss","riskStatement":"Backups fail","ownerMemberId":"admin","impact":"high","likelihood":"low"}),
        ),
        (
            "policies",
            json!({"title":"Access","content":"Check accounts."}),
        ),
        (
            "vendors",
            json!({"name":"Supplier","service":"Hosting","ownerMemberId":"admin","country":"US","dataShared":"none","processingRole":"none"}),
        ),
        (
            "tasks",
            json!({"title":"Review accounts","ownerMemberId":"admin","dueOn":"2030-03-01","repeat":"none"}),
        ),
    ];
    for ((kind, body), token) in inputs.into_iter().zip(values) {
        let created = write(app, token, Method::POST, kind, "create", body.clone()).await;
        assert!(created.status.is_success(), "{kind}: {}", created.text);
        let id = created.body["id"].as_str().unwrap();
        assert_eq!(created.body, json!({"id":id,"version":1}));
        let path = format!("{kind}/{id}");
        if kind == "policies" {
            let owner:String = sqlx::query_scalar("SELECT owner_member_id FROM program_policies WHERE workspace_id=$1 AND id::text=$2")
                .bind(workspace).bind(id).fetch_one(pool).await.unwrap();
            assert_eq!(owner, "admin");
        } else {
            let saved = write(app, service, Method::POST, kind, kind, body.clone()).await;
            assert!(saved.status.is_success(), "service {kind}: {}", saved.text);
            if kind == "tasks" {
                let task = saved.body["id"].as_str().unwrap();
                let denied = write(
                    app,
                    service,
                    Method::POST,
                    &format!("tasks/{task}/complete"),
                    "complete",
                    json!({}),
                )
                .await;
                assert_eq!(denied.error(), "remediation_not_assignee");
            }
        }
        let mut edit = body.clone();
        edit["expectedVersion"] = json!(1);
        edit[if kind == "vendors" { "name" } else { "title" }] = json!("Revised");
        let hidden = write(app, foreign, Method::PUT, &path, "hidden", edit.clone()).await;
        let missing = write(
            app,
            foreign,
            Method::PUT,
            &format!("{kind}/9223372036854775807"),
            "hidden",
            edit.clone(),
        )
        .await;
        assert_eq!(
            hidden.status,
            StatusCode::NOT_FOUND,
            "{path} {}",
            hidden.text
        );
        assert_eq!(hidden.text, missing.text);
        let (one, two) = tokio::join!(
            write(app, token, Method::PUT, &path, "edit", edit.clone()),
            write(app, token, Method::PUT, &path, "edit", edit.clone())
        );
        for result in [one, two] {
            assert!(result.status.is_success(), "{path}: {}", result.text);
            assert_eq!(result.body, json!({"id":id,"version":2}));
        }
        let stale = write(app, token, Method::PUT, &path, "stale", edit.clone()).await;
        assert_eq!(stale.status, StatusCode::CONFLICT, "{path}: {}", stale.text);
        let replay = write(app, token, Method::POST, kind, "create", body).await;
        assert_eq!(replay.status, StatusCode::OK);
        assert_eq!(created.body, replay.body);
        if kind == "tasks" {
            edit["expectedVersion"] = json!(2);
            let unchanged = write(app, token, Method::PUT, &path, "unchanged", edit.clone()).await;
            assert_eq!(unchanged.status, StatusCode::OK);
            assert_eq!(unchanged.body, json!({"id":id,"version":2}));
        }
        let reused = write(app, token, Method::PUT, &path, "create", edit).await;
        assert_eq!(reused.error(), "idempotency_key_reused");
        let actions: &[(&str, Value)] = match kind {
            "controls" => &[("retire", json!({}))],
            "risks" => &[
                ("close", json!({"expectedVersion":2,"reason":"Resolved"})),
                ("reopen", json!({"expectedVersion":2,"reason":"Recurrence"})),
            ],
            "policies" => &[
                ("submit", json!({"expectedVersion":2})),
                ("retire", json!({})),
            ],
            "tasks" => &[("complete", json!({}))],
            _ => &[],
        };
        for (action, input) in actions {
            let result = write(
                app,
                token,
                Method::POST,
                &format!("{path}/{action}"),
                action,
                input.clone(),
            )
            .await;
            assert!(
                result.status.is_success(),
                "{path}/{action}: {}",
                result.text
            );
        }
        if kind == "tasks" {
            let complete = format!("{path}/complete");
            let denied = write(
                app,
                service,
                Method::POST,
                &complete,
                "already-done",
                json!({}),
            )
            .await;
            assert_eq!(denied.status, StatusCode::CONFLICT);
            assert_eq!(denied.error(), "remediation_not_assignee");
            let repeat = write(app, token, Method::POST, &complete, "repeat", json!({})).await;
            assert_eq!(repeat.status, StatusCode::OK);
            // Successful no-ops still reserve their keys even though the task is now closed.
            for key in ["unchanged", "repeat"] {
                let reused = write(
                    app,
                    token,
                    Method::POST,
                    &complete,
                    key,
                    json!({"note":"Different"}),
                )
                .await;
                assert_eq!(reused.error(), "idempotency_key_reused");
            }
            // Only the original create, edit and completion changed this task.
            let changes: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM access_events
                WHERE workspace_id=$1 AND kind='api_token_record_written' AND sync_record=$2",
            )
            .bind(workspace)
            .bind(format!("task {id}"))
            .fetch_one(pool)
            .await
            .unwrap();
            assert_eq!(changes, 3);
        }
        if kind == "vendors" {
            let denied = write(
                app,
                token,
                Method::POST,
                &format!("{path}/use"),
                "use",
                json!({"expectedVersion":2}),
            )
            .await;
            assert_eq!(denied.status, StatusCode::CONFLICT, "{}", denied.text);
            let approved = send(app,Method::POST,&format!("/api/vendors/{id}/approval"), Credentials::Session(cookie),
                Some(json!({"workspaceId":workspace,"memberId":"admin","requestId":"approve","expectedRevision":2,"approvedOn":"2026-11-01"}))).await;
            assert_eq!(approved.status, StatusCode::CREATED, "{}", approved.text);
            for (action, input) in [
                ("use", json!({"expectedVersion":3})),
                (
                    "offboarding",
                    json!({"expectedVersion":4,"endedOn":"2026-11-30","dataDisposition":"deleted","confirmation":"Confirmed by supplier"}),
                ),
                ("reopen", json!({"expectedVersion":5,"reason":"Renewal"})),
            ] {
                let saved = write(
                    app,
                    token,
                    Method::POST,
                    &format!("{path}/{action}"),
                    action,
                    input,
                )
                .await;
                assert_eq!(
                    saved.status,
                    StatusCode::CREATED,
                    "{action}: {}",
                    saved.text
                );
            }
        }
    }

    let _ = sign_in(pool, app, workspace, "owner").await;
    crate::members::codes::issue_code(pool, workspace, "guest", Role::Participant, None)
        .await
        .unwrap();
    let policy = json!({"title":"Backup","content":"Keep backups.","ownerMemberId":"owner"});
    let absent = send(
        app,
        Method::POST,
        "/api/v1/policies",
        Credentials::Token(service),
        Some(policy.clone()),
    )
    .await;
    assert_eq!(absent.error(), "idempotency_key_required");
    for owner in [
        None,
        Some("guest"),
        Some("service:1"),
        Some("missing"),
        Some("foreign-owner"),
    ] {
        let mut invalid = policy.clone();
        if let Some(owner) = owner {
            invalid["ownerMemberId"] = json!(owner);
        } else {
            invalid.as_object_mut().unwrap().remove("ownerMemberId");
        }
        let denied = write(app, service, Method::POST, "policies", "policy", invalid).await;
        assert_eq!(denied.error(), "invalid_policy_owner", "{}", denied.text);
    }
    let created = write(
        app,
        service,
        Method::POST,
        "policies",
        "policy",
        policy.clone(),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let id = created.body["id"].as_str().unwrap();
    let (owner, author): (String, String) = sqlx::query_as("SELECT owner_member_id,created_by_member_id FROM program_policies WHERE workspace_id=$1 AND id::text=$2")
        .bind(workspace).bind(id).fetch_one(pool).await.unwrap();
    assert_eq!(owner, "owner");
    assert!(author.starts_with("service:"));
    let review = send(app, Method::POST, &format!("/api/program/policies/{id}/revisions/1/review"),Credentials::Session(cookie),
        Some(json!({"workspaceId":workspace,"memberId":"admin","requestId":"review","decision":"approved","reason":"Checked"}))).await;
    assert_eq!(
        review.error(),
        "independent_approver_required",
        "{}",
        review.text
    );
    let (events, _) = token_events(app, cookie).await;
    assert!(
        events
            .iter()
            .any(|e| e["kind"] == "api_token_record_written"
                && e["apiTokenName"] == "Integration"
                && e["syncRecord"] == format!("policy {id}"))
    );

    // A cleanup batch can remove the old receipt but never the record or its Activity.
    let expired = sqlx::query(
        "UPDATE api_token_record_writes SET expires_at=now()-interval '1 minute'
        WHERE workspace_id=$1 AND idempotency_key='policy' AND record_id=$2",
    )
    .bind(workspace)
    .bind(id)
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(expired.rows_affected(), 1);
    open_compliance_core::route_guard::record_writes::purge_expired(pool)
        .await
        .unwrap();
    let (removed,live,events):(bool,bool,i64) = sqlx::query_as(
        "SELECT NOT EXISTS (SELECT 1 FROM api_token_record_writes WHERE workspace_id=$1 AND idempotency_key='policy'),
                EXISTS (SELECT 1 FROM api_token_record_writes WHERE workspace_id=$1 AND idempotency_key='unchanged'),
                (SELECT count(*) FROM access_events WHERE workspace_id=$1 AND kind='api_token_record_written' AND sync_record=$2)")
        .bind(workspace).bind(format!("policy {id}")).fetch_one(pool).await.unwrap();
    assert_eq!((removed, live, events), (true, true, 1));
}
