use super::harness::*;
use super::*;

struct InternalConstraintCase<'a> {
    label: &'a str,
    table: &'a str,
    check_expr: String,
    method: Method,
    path: &'a str,
    cookie: &'a str,
    body: Value,
    expected_code: &'a str,
}

async fn assert_constraint_returns_500_and_logs(
    pool: &ScratchPool,
    workspace: &str,
    app: &Router,
    case: InternalConstraintCase<'_>,
) {
    let tag = &workspace[..12];
    let constraint = format!("fixture_500_{}_{tag}", case.label);
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER TABLE {} ADD CONSTRAINT {constraint} CHECK ({}) NOT VALID",
        case.table, case.check_expr
    )))
    .execute(pool.pool())
    .await
    .unwrap();
    let logs = LogBuffer::default();
    let subscriber = error_log_subscriber(logs.clone());
    let (status, answer) = send_request(app, case.method, case.path, case.cookie, case.body)
        .with_subscriber(subscriber)
        .await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER TABLE {} DROP CONSTRAINT IF EXISTS {constraint}",
        case.table
    )))
    .execute(pool.pool())
    .await
    .unwrap();
    assert_eq!(
        (status, answer["error"].as_str()),
        (StatusCode::INTERNAL_SERVER_ERROR, Some(case.expected_code)),
        "internal case {} ({}) returned {status} {answer}",
        case.label,
        case.table
    );
    let logged = logs.text();
    assert!(
        logged.contains("ERROR") && logged.contains(case.expected_code),
        "internal case {} ({}) must emit tracing::error! with code {}; got: {logged:?}",
        case.label,
        case.table,
        case.expected_code
    );
}

async fn run_not_null_violation_returns_500_and_logs_error() {
    let url = test_database_url();
    ScratchDatabase::run_scratch_pool(&url, "oc_err_notnull", 5, |scratch| async move {
        open_compliance_migrations::MIGRATOR
            .run(scratch.pool())
            .await
            .unwrap();
        not_null_violation_returns_500_and_logs_error_in_scratch(scratch).await;
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn not_null_violation_returns_500_and_logs_error() {
    crate::test_support::ddl_isolation_tests::assert_isolated_from_shared_table_reader(
        "program_controls",
        run_not_null_violation_returns_500_and_logs_error,
        "SELECT count(*) FROM pg_trigger t
         JOIN pg_class c ON c.oid = t.tgrelid
         WHERE c.relnamespace = 'public'::regnamespace
           AND c.relname = 'program_controls'
           AND t.tgname LIKE 'fixture_null_title_trg_%'",
    )
    .await;
}

async fn not_null_violation_returns_500_and_logs_error_in_scratch(scratch: ScratchPool) {
    let harness = TestHarness::from_scratch(&scratch).await;
    let pool = &harness.pool;
    let workspace = &harness.workspace;
    let tag = &workspace[..12];
    let trigger_fn = format!("fixture_null_title_{tag}");
    let trigger = format!("fixture_null_title_trg_{tag}");

    // A BEFORE INSERT trigger scoped strictly to this workspace nulls a NOT NULL column so
    // PostgreSQL itself raises genuine SQLSTATE 23502 (not_null_violation) on a client-input write.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE OR REPLACE FUNCTION {trigger_fn}() RETURNS trigger AS $$
         BEGIN
             NEW.title := NULL;
             RETURN NEW;
         END;
         $$ LANGUAGE plpgsql"
    )))
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE TRIGGER {trigger}
         BEFORE INSERT ON program_controls
         FOR EACH ROW
         WHEN (NEW.workspace_id = '{workspace}')
         EXECUTE FUNCTION {trigger_fn}()"
    )))
    .execute(pool)
    .await
    .unwrap();

    let logs = LogBuffer::default();
    let subscriber = error_log_subscriber(logs.clone());
    let (status, answer) = send_json(
        &harness.app,
        Method::POST,
        "/api/controls",
        &harness.operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "req-not-null-23502",
            "title": "Trigger nulls this",
            "objective": "Verify 23502 maps to 500 and logs",
            "scope": "Production",
            "ownerMemberId": "priya",
            "applicability": "applicable",
            "nextReviewOn": harness.dates.next_review_on
        }),
    )
    .with_subscriber(subscriber)
    .await;

    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP TRIGGER IF EXISTS {trigger} ON program_controls"
    )))
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP FUNCTION IF EXISTS {trigger_fn}()"
    )))
    .execute(pool)
    .await
    .unwrap();

    assert_eq!(
        (status, answer["error"].as_str()),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Some("access_unavailable")
        ),
        "SQLSTATE 23502 returned {status} {answer}"
    );
    let logged = logs.text();
    assert!(
        logged.contains("ERROR") && logged.contains("access_unavailable"),
        "SQLSTATE 23502 must log tracing::error! with fallback code; got: {logged:?}"
    );
}

async fn run_internal_write_and_read_constraint_failures_return_500_and_log() {
    let url = test_database_url();
    ScratchDatabase::run_scratch_pool(&url, "oc_err_500", 5, |scratch| async move {
        open_compliance_migrations::MIGRATOR
            .run(scratch.pool())
            .await
            .unwrap();
        internal_write_and_read_constraint_failures_return_500_and_log_in_scratch(scratch).await;
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn internal_write_and_read_constraint_failures_return_500_and_log() {
    crate::test_support::ddl_isolation_tests::assert_isolated_from_shared_table_reader(
        "access_events",
        run_internal_write_and_read_constraint_failures_return_500_and_log,
        "SELECT count(*) FROM pg_constraint con
         JOIN pg_class c ON c.oid = con.conrelid
         WHERE c.relnamespace = 'public'::regnamespace
           AND c.relname = 'access_events'
           AND con.conname LIKE 'fixture_500_%'",
    )
    .await;
}

async fn internal_write_and_read_constraint_failures_return_500_and_log_in_scratch(
    scratch: ScratchPool,
) {
    let harness = TestHarness::from_scratch(&scratch).await;
    let pool = &scratch;
    let app = &harness.app;
    let workspace = &harness.workspace;
    let operator = &harness.operator;
    let reviewer = &harness.reviewer;
    let dates = &harness.dates;
    let ws_reject = format!("workspace_id <> '{workspace}'");
    let check_digest = harness.seed_checks().await;

    // --- Finding 323-2: internal writes & read queries in the six separated mappers ---

    // 1. members: internal access_events insert during POST /api/members.
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "members_events",
            table: "access_events",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/members",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "newMemberId": "member-500-events",
                "displayName": "Events Failure",
                "role": "operator",
                "requestId": "req-member-500-events"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 2. members: internal access_codes insert during POST /api/members.
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "members_codes",
            table: "access_codes",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/members",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "newMemberId": "member-500-codes",
                "displayName": "Codes Failure",
                "role": "operator",
                "requestId": "req-member-500-codes"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 3. github_remediation: internal access_events insert during POST /api/remediations/github.
    let gh_check_id = format!("github-approval-{}", "0".repeat(64));
    sqlx::query(
        "INSERT INTO github_check_schedules
             (workspace_id, installation_id, repository_id, start_at, interval_hours, enabled, next_due_at)
         VALUES ($1, 1, 1, statement_timestamp(), 24, true,
                 statement_timestamp() + interval '24 hours')",
    )
    .bind(workspace)
    .execute(pool.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO github_scheduled_check_runs
             (workspace_id, id, installation_id, repository_id, due_at, window_from,
              rule_version, outcome, complete)
         VALUES ($1, 1, 1, 1, statement_timestamp(), statement_timestamp() - interval '1 hour',
                 '1', 'failed', true)",
    )
    .bind(workspace)
    .execute(pool.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, $2, 'GitHub failed check', 'Fixture', 'example/repo',
                 statement_timestamp(), 'failed', 'GitHub approval rule')",
    )
    .bind(workspace)
    .bind(&gh_check_id)
    .execute(pool.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO github_scheduled_check_run_checks (workspace_id, run_id, check_id)
         VALUES ($1, 1, $2)",
    )
    .bind(workspace)
    .bind(&gh_check_id)
    .execute(pool.pool())
    .await
    .unwrap();
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "gh_rem_events",
            table: "access_events",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/remediations/github",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-gh-rem-500",
                "failureRunId": "1",
                "failureCheckId": gh_check_id,
                "ownerMemberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 4. handoff_package: internal access_events insert during key rotation.
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "handoff_rotate_events",
            table: "access_events",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/handoff-signing-keys/rotate",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-rotate-500"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 5. audit_engagement / handoff_package: server-only `signing::active` key creation during
    //    `POST /api/audit-engagements/{id}/export`.
    let (eng_status, eng_body) = send_json(
        app,
        Method::POST,
        "/api/audit-engagements",
        operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "req-eng-500",
            "title": "Handoff export test",
            "reviewerMemberId": "auditor",
            "periodFrom": dates.period_from,
            "periodUntil": dates.period_until,
            "accessStartsOn": dates.access_starts_on,
            "accessEndsOn": dates.access_ends_on,
            "selections": [{
                "kind": "check",
                "checkId": "constraint-check",
                "evidenceRevisionDigest": check_digest
            }]
        }),
    )
    .await;
    assert_eq!(eng_status, StatusCode::CREATED, "{eng_body}");
    let engagement_id = eng_body["id"].as_str().unwrap();
    let release_path = format!("/api/audit-engagements/{engagement_id}/release");
    let (rel_status, rel_body) = send_json(
        app,
        Method::POST,
        &release_path,
        operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya"
        }),
    )
    .await;
    assert_eq!(rel_status, StatusCode::OK, "{rel_body}");
    let export_path = format!("/api/audit-engagements/{engagement_id}/export");
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "handoff_active_key",
            table: "handoff_signing_keys",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: &export_path,
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 6. check_review: internal access_events insert uses module fallback `review_unavailable`.
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "check_review_events",
            table: "access_events",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/checks/constraint-check/review/disposition",
            cookie: reviewer,
            body: json!({
                "workspaceId": workspace,
                "memberId": "auditor",
                "requestId": "req-review-500",
                "evidenceRevisionDigest": check_digest,
                "disposition": "accepted",
                "rationale": "Checked"
            }),
            expected_code: "review_unavailable",
        },
    )
    .await;

    // 7. evidence_schedule/periods: class-22 (22P02) DB error inside PeriodPlan read CTE returns
    //    500 access_unavailable and logs (never 400 invalid_request).
    {
        let (ctrl_status, ctrl_body) = send_json(
            app,
            Method::POST,
            "/api/controls",
            operator,
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-period-ctrl",
                "title": "Periodic read check",
                "objective": "Verify read CTE errors map to 500",
                "scope": "Production",
                "ownerMemberId": "priya",
                "applicability": "applicable",
                "nextReviewOn": dates.next_review_on
            }),
        )
        .await;
        assert_eq!(ctrl_status, StatusCode::CREATED, "{ctrl_body}");
        let control_id = ctrl_body["control"]["id"].as_str().unwrap();
        let control_id_num: i64 = control_id.parse().unwrap();
        let rev_path = format!("/api/controls/{control_id}/revisions");
        let (rev_status, rev_body) = send_json(
            app,
            Method::POST,
            &rev_path,
            operator,
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-period-rev2",
                "expectedRevision": 1,
                "title": "Periodic read check",
                "objective": "Verify read CTE errors map to 500",
                "scope": "Production",
                "ownerMemberId": "priya",
                "applicability": "applicable",
                "nextReviewOn": dates.next_review_on,
                "evidenceCadence": "periodic_manual",
                "evidenceInterval": "monthly",
                "evidenceGraceDays": 5
            }),
        )
        .await;
        assert_eq!(rev_status, StatusCode::CREATED, "{rev_body}");
        let updated = sqlx::query(
            "UPDATE program_control_revisions
             SET definition = definition || '{\"evidenceGraceDays\":\"not-an-int\"}'::jsonb
             WHERE workspace_id = $1 AND control_id = $2 AND revision = 2",
        )
        .bind(workspace)
        .bind(control_id_num)
        .execute(pool.pool())
        .await
        .unwrap()
        .rows_affected();
        assert_eq!(updated, 1);

        let logs = LogBuffer::default();
        let subscriber = error_log_subscriber(logs.clone());
        let period_path = format!("/api/controls/{control_id}/evidence-periods");
        let (status, answer) = send_json(
            app,
            Method::POST,
            &period_path,
            operator,
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-period-read-500",
                "expectedRevision": 2,
                "periodStart": dates.month_start
            }),
        )
        .with_subscriber(subscriber)
        .await;
        assert_eq!(
            (status, answer["error"].as_str()),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Some("access_unavailable")
            ),
            "periods read CTE 22P02 returned {status} {answer}"
        );
        let logged = logs.text();
        assert!(
            logged.contains("ERROR") && logged.contains("access_unavailable"),
            "periods read CTE 22P02 must log tracing::error!; got: {logged:?}"
        );
    }

    // 8. remediation_tasks: server-computed `store::verify` update returns 500 and logs
    //    (completing 6/6 separated mappers in Finding 323-2).
    {
        let (ef_status, ef_body) = send_json(
            app,
            Method::POST,
            "/api/external-findings",
            operator,
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-rem-finding-500",
                "title": "Remediation verify finding",
                "scope": "API",
                "testerMemberId": "tester",
                "remediationOwnerMemberId": "priya"
            }),
        )
        .await;
        assert_eq!(ef_status, StatusCode::CREATED, "{ef_body}");
        let finding_id = ef_body["id"].as_str().unwrap();

        let (rem_status, rem_body) = send_json(
            app,
            Method::POST,
            "/api/remediations",
            operator,
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-rem-open-500",
                "sourceKind": "external_finding",
                "sourceId": finding_id,
                "ownerMemberId": "priya",
                "severity": "high"
            }),
        )
        .await;
        assert_eq!(rem_status, StatusCode::OK, "{rem_body}");
        let task_id = rem_body["id"].as_str().unwrap();

        let fix_bytes = b"%PDF-1.7\n% remediation fix fixture\n".to_vec();
        let fix_digest = evidence_store::sha256(&fix_bytes);
        let fix_doc_path = format!(
            "/api/remediations/{task_id}/documents?workspaceId={workspace}&memberId=priya\
             &requestId=req-rem-doc-500&title=Fix&classification=internal\
             &fileName=fix.pdf&sha256=sha256:{fix_digest}"
        );
        let (doc_status, doc_body) = send_raw(
            app,
            Method::POST,
            &fix_doc_path,
            operator,
            "application/pdf",
            fix_bytes,
        )
        .await;
        assert_eq!(doc_status, StatusCode::CREATED, "{doc_body}");
        let doc_id = doc_body["document"]["id"].as_str().unwrap();

        let fix_path = format!("/api/remediations/{task_id}/fix");
        let (fix_status, fix_body) = send_json(
            app,
            Method::POST,
            &fix_path,
            operator,
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "documentId": doc_id,
                "documentVersion": 1
            }),
        )
        .await;
        assert_eq!(fix_status, StatusCode::OK, "{fix_body}");

        let verify_path = format!("/api/remediations/{task_id}/verify");
        assert_constraint_returns_500_and_logs(
            pool,
            workspace,
            app,
            InternalConstraintCase {
                label: "rem_task_verify",
                table: "remediation_tasks",
                check_expr: ws_reject.clone(),
                method: Method::POST,
                path: &verify_path,
                cookie: operator,
                body: json!({
                    "workspaceId": workspace,
                    "memberId": "priya"
                }),
                expected_code: "access_unavailable",
            },
        )
        .await;
    }

    // --- Finding 323-3: server-computed and bodyless writes return 500 and log ---

    // 8. notifications: bodyless POST /api/notifications/test.
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "notif_test",
            table: "notification_deliveries",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/notifications/test",
            cookie: operator,
            body: Value::Null,
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 9. connector_inventory: bodyless disconnect hitting bootstrap `store::lock`.
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "inv_disconnect_lock",
            table: "connector_inventory",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/inventory/rippling/disconnect",
            cookie: operator,
            body: Value::Null,
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 10. connector_inventory: scope change hitting bootstrap `store::lock`.
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "inv_scope_lock",
            table: "connector_inventory",
            check_expr: ws_reject.clone(),
            method: Method::PUT,
            path: "/api/connectors/inventory/github/scope",
            cookie: operator,
            body: json!({
                "resources": ["example/other"]
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 11. connector_inventory: bodyless disconnect hitting `store::set_connected` after `store::lock`.
    sqlx::query(
        "INSERT INTO connector_inventory (workspace_id, provider, resources, updated_by_member_id)
         VALUES ($1, 'rippling', ARRAY['rippling'], 'priya')
         ON CONFLICT (workspace_id, provider) DO NOTHING",
    )
    .bind(workspace)
    .execute(pool.pool())
    .await
    .unwrap();
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "inv_disconnect_set",
            table: "connector_inventory",
            check_expr: format!("disconnected_at IS NULL OR workspace_id <> '{workspace}'"),
            method: Method::POST,
            path: "/api/connectors/inventory/rippling/disconnect",
            cookie: operator,
            body: Value::Null,
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 12. google_routes: bodyless disconnect hitting `begin_ending`.
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "google_disconnect_begin",
            table: "connector_inventory",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/google-workspace/disconnect",
            cookie: operator,
            body: Value::Null,
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 13. connector_inventory_routes: Google Workspace disconnect hitting `forget` (`access_events`).
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "google_disconnect_forget",
            table: "access_events",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/inventory/google_workspace/disconnect",
            cookie: operator,
            body: Value::Null,
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 14 & 15. api_tokens: bodyless `revoke` and server-minted idempotent replay update.
    let token_payload = json!({
        "requestId": "req-token-500",
        "name": "Server write token",
        "scopes": ["read_status"],
        "expiresOn": dates.expires_on
    });
    let (tok_status, tok_body) = send_json(
        app,
        Method::POST,
        "/api/api-tokens",
        operator,
        token_payload.clone(),
    )
    .await;
    assert_eq!(tok_status, StatusCode::OK, "{tok_body}");
    let token_id = tok_body["token"]["id"].as_str().unwrap();
    let revoke_path = format!("/api/api-tokens/{token_id}/revoke");
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "token_revoke",
            table: "api_tokens",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: &revoke_path,
            cookie: operator,
            body: Value::Null,
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "token_replay",
            table: "api_tokens",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/api-tokens",
            cookie: operator,
            body: token_payload,
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 16 & 17. email_domain: bodyless `clear_schedule` and `claim_now`.
    let (dom_status, dom_body) = send_json(
        app,
        Method::POST,
        "/api/email-domains",
        operator,
        json!({
            "name": "example.org",
            "sendsMail": true,
            "selectors": ["default"]
        }),
    )
    .await;
    assert!(dom_status.is_success(), "{dom_status} {dom_body}");
    sqlx::query(
        "INSERT INTO email_domain_schedules (workspace_id, interval_hours, next_due_at)
         VALUES ($1, 24, statement_timestamp() + interval '24 hours')
         ON CONFLICT (workspace_id) DO UPDATE
         SET interval_hours = 24, next_due_at = statement_timestamp() + interval '24 hours'",
    )
    .bind(workspace)
    .execute(pool.pool())
    .await
    .unwrap();
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "email_clear_schedule",
            table: "email_domain_schedules",
            check_expr: ws_reject.clone(),
            method: Method::DELETE,
            path: "/api/email-domains/schedule",
            cookie: operator,
            body: Value::Null,
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "email_claim_now",
            table: "email_domain_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/email-domains/run",
            cookie: operator,
            body: Value::Null,
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 18 & 19. rippling & okta: `claim_now` leases.
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "rippling_claim_now",
            table: "rippling_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/rippling/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "okta_claim_now",
            table: "okta_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/okta/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "crowdstrike_falcon_claim_now",
            table: "crowdstrike_falcon_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/crowdstrike-falcon/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "microsoft_defender_endpoint_claim_now",
            table: "microsoft_defender_endpoint_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/microsoft-defender-endpoint/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "datadog_claim_now",
            table: "datadog_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/datadog/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "knowbe4_claim_now",
            table: "knowbe4_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/knowbe4/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "onepassword_claim_now",
            table: "onepassword_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/onepassword/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "pagerduty_claim_now",
            table: "pagerduty_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/pagerduty/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "jira_claim_now",
            table: "jira_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/jira/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "linear_claim_now",
            table: "linear_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/linear/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "snyk_claim_now",
            table: "snyk_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/snyk/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "sophos_central_claim_now",
            table: "sophos_central_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/sophos-central/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;

    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "snowflake_claim_now",
            table: "snowflake_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/snowflake/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;

    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "tenable_vm_claim_now",
            table: "tenable_vm_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/tenable-vm/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;

    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "qualys_vmdr_claim_now",
            table: "qualys_vmdr_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/qualys-vmdr/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 19a-d. heroku, render, digitalocean, mongodb_atlas: `claim_now` leases return 500 and log.
    sqlx::query(
        "INSERT INTO heroku_connections
             (workspace_id, target_id, target_name, plan, sealed_token, connected_by_member_id)
         VALUES ($1, 'acc-500', 'Northwind Heroku', 'teams', $2, 'priya')
         ON CONFLICT (workspace_id) DO NOTHING",
    )
    .bind(workspace)
    .bind(&b"fixture-sealed"[..])
    .execute(pool.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO render_connections
             (workspace_id, target_id, target_name, plan, sealed_token, connected_by_member_id)
         VALUES ($1, 'tea-500', 'Northwind Render', 'pro', $2, 'priya')
         ON CONFLICT (workspace_id) DO NOTHING",
    )
    .bind(workspace)
    .bind(&b"fixture-sealed"[..])
    .execute(pool.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO digitalocean_connections
             (workspace_id, target_id, target_name, plan, sealed_token, connected_by_member_id)
         VALUES ($1, 'team-500', 'Northwind DO', 'standard', $2, 'priya')
         ON CONFLICT (workspace_id) DO NOTHING",
    )
    .bind(workspace)
    .bind(&b"fixture-sealed"[..])
    .execute(pool.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO mongodb_atlas_connections
             (workspace_id, target_id, target_name, client_id, sealed_client_secret, connected_by_member_id)
         VALUES ($1, '507f1f77bcf86cd799439011', 'Northwind Atlas', 'client-500', $2, 'priya')
         ON CONFLICT (workspace_id) DO NOTHING",
    )
    .bind(workspace)
    .bind(&b"fixture-sealed"[..])
    .execute(pool.pool())
    .await
    .unwrap();
    for (label, table, path) in [
        (
            "heroku_claim_now",
            "heroku_check_schedules",
            "/api/connectors/heroku/runs",
        ),
        (
            "render_claim_now",
            "render_check_schedules",
            "/api/connectors/render/runs",
        ),
        (
            "digitalocean_claim_now",
            "digitalocean_check_schedules",
            "/api/connectors/digitalocean/runs",
        ),
        (
            "mongodb_atlas_claim_now",
            "mongodb_atlas_check_schedules",
            "/api/connectors/mongodb-atlas/runs",
        ),
    ] {
        assert_constraint_returns_500_and_logs(
            pool,
            workspace,
            app,
            InternalConstraintCase {
                label,
                table,
                check_expr: ws_reject.clone(),
                method: Method::POST,
                path,
                cookie: operator,
                body: Value::Null,
                expected_code: "access_unavailable",
            },
        )
        .await;
    }

    // 19e-k. aws, azure, entra, google-cloud, and slack: internal run-claim, install-state,
    //        store-connection, and disconnect-health writes stay 500 access_unavailable and
    //        emit tracing::error!.
    let migrated_app = layer_migrated_connectors(app.clone(), workspace);
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        &migrated_app,
        InternalConstraintCase {
            label: "aws_claim_now",
            table: "aws_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/aws/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    for (label, table, path) in [
        (
            "azure_claim_now",
            "azure_runs",
            "/api/connectors/azure/runs",
        ),
        (
            "entra_claim_now",
            "entra_runs",
            "/api/connectors/entra/runs",
        ),
        (
            "google_cloud_claim_now",
            "google_cloud_runs",
            "/api/connectors/google-cloud/runs",
        ),
    ] {
        assert_constraint_returns_500_and_logs(
            pool,
            workspace,
            &migrated_app,
            InternalConstraintCase {
                label,
                table,
                check_expr: ws_reject.clone(),
                method: Method::POST,
                path,
                cookie: operator,
                body: Value::Null,
                expected_code: "access_unavailable",
            },
        )
        .await;
    }
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        &migrated_app,
        InternalConstraintCase {
            label: "slack_save_install_state",
            table: "slack_install_states",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/slack/start",
            cookie: operator,
            body: json!({
                "intervalHours": 24,
                "maxOwnersAndAdmins": null
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    let (token_file_slack, _) = start_mock_slack(vec![(
        "auth.test",
        json!({
            "ok": true,
            "team_id": "T0NORTHWIND",
            "team": "Northwind"
        }),
    )])
    .await;
    let slack_token_file_config = crate::slack_connector::Config::fixture(
        workspace.to_owned(),
        crate::slack_connector::Install::TokenFile(
            crate::slack_connector::client::UserToken::parse("xoxp-1111-2222-3333-northwind")
                .unwrap(),
        ),
        token_file_slack,
    );
    let slack_token_file_app = app.clone().layer(Extension(slack_token_file_config));
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        &slack_token_file_app,
        InternalConstraintCase {
            label: "slack_store_connection",
            table: "slack_connections",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/slack/start",
            cookie: operator,
            body: json!({
                "intervalHours": 24,
                "maxOwnersAndAdmins": null
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    sqlx::query(
        "INSERT INTO slack_connections
             (workspace_id, team_id, read_team_id, team_name, plan, sealed_token, granted_scopes,
              interval_hours, enterprise_install, sso_enforces_mfa, next_due_at,
              connected_by_member_id)
         VALUES ($1, 'T0NORTHWIND', 'T0NORTHWIND', 'Northwind', 'not_enterprise', $2,
                 ARRAY['users:read']::text[], 24, false, false,
                 statement_timestamp() + interval '24 hours', 'priya')
         ON CONFLICT (workspace_id) DO NOTHING",
    )
    .bind(workspace)
    .bind(&b"fixture-sealed"[..])
    .execute(pool.pool())
    .await
    .unwrap();
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        &migrated_app,
        InternalConstraintCase {
            label: "slack_disconnect_health",
            table: "connector_health_events",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/slack/disconnect",
            cookie: operator,
            body: Value::Null,
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 20. check_drafts: server-computed `store::close` uses module fallback `draft_unavailable`.
    let draft_id: i64 = sqlx::query_scalar(
        "INSERT INTO check_drafts
             (workspace_id, check_id, requested_by_member_id, request_id, request_digest,
              evidence_revision_digest, model, prompt_version, sources, citations)
         VALUES ($1, 'constraint-check', 'priya', 'req-seed-draft-500', $2, $3,
                 'fixture-model', 'follow-up-request-v1', '[]'::jsonb, '[]'::jsonb)
         RETURNING id",
    )
    .bind(workspace)
    .bind(&[8u8; 32][..])
    .bind(&check_digest)
    .fetch_one(pool.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO check_draft_events
             (workspace_id, check_id, draft_id, version, action, text,
              actor_member_id, request_id, request_digest)
         VALUES ($1, 'constraint-check', $2, 1, 'generated', 'Follow up on missing evidence',
                 'priya', 'req-seed-draft-500', $3)",
    )
    .bind(workspace)
    .bind(draft_id)
    .bind(&[8u8; 32][..])
    .execute(pool.pool())
    .await
    .unwrap();
    let draft_decision_path = format!("/api/checks/constraint-check/drafts/{draft_id}/decisions");
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "check_drafts_close",
            table: "check_drafts",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: &draft_decision_path,
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-draft-close-500",
                "version": 1,
                "decision": "dismiss"
            }),
            expected_code: "draft_unavailable",
        },
    )
    .await;

    // 21 & 22. data_subject_requests: zero-input `anonymise_one` and `run_retention`.
    let (dsr_status, dsr_body) = send_json(
        app,
        Method::POST,
        "/api/data-subject-requests",
        operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "req-dsr-500",
            "receivedOn": dates.dsr_closed_received_on,
            "intakeChannel": "email",
            "processingRole": "controller",
            "requesterType": "customer_user",
            "requestTypes": ["access"],
            "summary": "Copy of personal data",
            "ownerMemberId": "priya"
        }),
    )
    .await;
    assert_eq!(dsr_status, StatusCode::CREATED, "{dsr_body}");
    let dsr_id = dsr_body["request"]["id"].as_str().unwrap();
    let dsr_id_num: i64 = dsr_id.parse().unwrap();
    sqlx::query(
        "UPDATE data_subject_requests
         SET closed_at = statement_timestamp(),
             closed_by_member_id = 'priya',
             outcome = 'fulfilled',
             responded_on = received_on,
             effective_due_on_at_close = initial_due_on,
             answered_late = false
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(dsr_id_num)
    .execute(pool.pool())
    .await
    .unwrap();
    let (set_status, set_body) = send_json(
        app,
        Method::PUT,
        "/api/data-subject-requests/settings",
        operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "retentionDays": 30
        }),
    )
    .await;
    assert_eq!(set_status, StatusCode::OK, "{set_body}");
    let anonymise_path = format!("/api/data-subject-requests/{dsr_id}/anonymise");
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "dsr_anonymise",
            table: "data_subject_requests",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: &anonymise_path,
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "dsr_retention",
            table: "data_subject_requests",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/data-subject-requests/retention/run",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 23. vulnerabilities: `materialize_expired_acceptance_if_needed` writing `vulnerability_history`.
    {
        let (vuln_status, vuln_body) = send_json(
            app,
            Method::POST,
            "/api/vulnerabilities",
            operator,
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-vuln-exp-500",
                "source": "manual",
                "title": "Expired acceptance fixture",
                "description": "Triggers materialize_expired_acceptance_if_needed",
                "severity": "high",
                "foundAt": dates.past_week,
                "ownerMemberId": "priya"
            }),
        )
        .await;
        assert_eq!(vuln_status, StatusCode::CREATED, "{vuln_body}");
        let vuln_id = vuln_body["vulnerability"]["id"].as_str().unwrap();
        let vuln_id_num: i64 = vuln_id.parse().unwrap();
        sqlx::query(
            "UPDATE vulnerabilities
             SET status = 'accepted',
                 accepted_expires_on = (statement_timestamp() AT TIME ZONE 'UTC')::date - 1
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace)
        .bind(vuln_id_num)
        .execute(pool.pool())
        .await
        .unwrap();

        let vuln_fix_path = format!("/api/vulnerabilities/{vuln_id}/fix");
        assert_constraint_returns_500_and_logs(
            pool,
            workspace,
            app,
            InternalConstraintCase {
                label: "vuln_expired_history",
                table: "vulnerability_history",
                check_expr: ws_reject,
                method: Method::POST,
                path: &vuln_fix_path,
                cookie: operator,
                body: json!({
                    "workspaceId": workspace,
                    "memberId": "priya",
                    "requestId": "req-vuln-fix-500",
                    "evidenceNote": "Patched"
                }),
                expected_code: "access_unavailable",
            },
        )
        .await;
    }
}
