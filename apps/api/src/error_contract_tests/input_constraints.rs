use super::harness::*;
use super::*;

struct ConstraintCase<'a> {
    module: &'a str,
    table: &'a str,
    method: Method,
    path: &'a str,
    body: Value,
}

async fn assert_custom_check_constraint_returns_400(
    pool: &ScratchPool,
    workspace: &str,
    app: &Router,
    cookie: &str,
    check_expr: &str,
    case: ConstraintCase<'_>,
) {
    let tag = &workspace[..12];
    let constraint = format!("fixture_reject_{}_{tag}", case.module);
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER TABLE {} ADD CONSTRAINT {constraint} CHECK ({check_expr}) NOT VALID",
        case.table
    )))
    .execute(pool.pool())
    .await
    .unwrap();
    let (status, answer) = send_request(app, case.method, case.path, cookie, case.body).await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER TABLE {} DROP CONSTRAINT IF EXISTS {constraint}",
        case.table
    )))
    .execute(pool.pool())
    .await
    .unwrap();
    assert_eq!(
        (status, answer["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_request")),
        "module {} ({}) returned {status} {answer}",
        case.module,
        case.table
    );
}

async fn assert_check_constraint_returns_400(
    pool: &ScratchPool,
    workspace: &str,
    app: &Router,
    cookie: &str,
    case: ConstraintCase<'_>,
) {
    let check_expr = format!("workspace_id <> '{workspace}'");
    assert_custom_check_constraint_returns_400(pool, workspace, app, cookie, &check_expr, case)
        .await;
}

async fn run_input_constraint_violations_return_4xx_across_modules() {
    let url = test_database_url();
    ScratchDatabase::run_scratch_pool(&url, "oc_err_4xx", 5, |scratch| async move {
        open_compliance_migrations::MIGRATOR
            .run(scratch.pool())
            .await
            .unwrap();
        input_constraint_violations_return_4xx_across_modules_in_scratch(scratch).await;
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn input_constraint_violations_return_4xx_across_modules() {
    crate::test_support::ddl_isolation_tests::assert_isolated_from_shared_table_reader(
        "audit_engagements",
        run_input_constraint_violations_return_4xx_across_modules,
        "SELECT count(*) FROM pg_constraint con
         JOIN pg_class c ON c.oid = con.conrelid
         WHERE c.relnamespace = 'public'::regnamespace
           AND c.relname = 'audit_engagements'
           AND con.conname LIKE 'fixture_reject_%'",
    )
    .await;
}

async fn input_constraint_violations_return_4xx_across_modules_in_scratch(scratch: ScratchPool) {
    let harness = TestHarness::from_scratch(&scratch).await;
    let pool = &scratch;
    let app = &harness.app;
    let workspace = &harness.workspace;
    let operator = &harness.operator;
    let reviewer = &harness.reviewer;
    let dates = &harness.dates;
    let check_digest = harness.seed_checks().await;

    // 1. identity / members
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "members",
            table: "workspace_member_profiles",
            method: Method::POST,
            path: "/api/members",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "newMemberId": "new-member",
                "displayName": "New Member",
                "role": "operator",
                "requestId": "req-members"
            }),
        },
    )
    .await;

    // 2. identity / api_tokens
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "api_tokens",
            table: "api_tokens",
            method: Method::POST,
            path: "/api/api-tokens",
            body: json!({
                "requestId": "req-tokens",
                "name": "CI token",
                "scopes": ["read_status"],
                "expiresOn": dates.expires_on
            }),
        },
    )
    .await;

    // 3. controls / control_register
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "control_register",
            table: "program_controls",
            method: Method::POST,
            path: "/api/controls",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-control",
                "title": "Access review",
                "objective": "Verify access",
                "scope": "Production",
                "ownerMemberId": "priya",
                "applicability": "applicable",
                "nextReviewOn": dates.next_review_on
            }),
        },
    )
    .await;

    // 4. controls / check_review
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        reviewer,
        ConstraintCase {
            module: "check_review",
            table: "review_dispositions",
            method: Method::POST,
            path: "/api/checks/constraint-check/review/disposition",
            body: json!({
                "workspaceId": workspace,
                "memberId": "auditor",
                "requestId": "req-review",
                "evidenceRevisionDigest": check_digest,
                "disposition": "accepted",
                "rationale": "Checked"
            }),
        },
    )
    .await;

    // 5. controls / evidence_documents
    {
        let doc_bytes = b"%PDF-1.7\n% constraint fixture\n".to_vec();
        let digest = evidence_store::sha256(&doc_bytes);
        let tag = &workspace[..12];
        let constraint = format!("fixture_reject_evidence_documents_{tag}");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "ALTER TABLE evidence_documents ADD CONSTRAINT {constraint}
             CHECK (workspace_id <> '{workspace}') NOT VALID"
        )))
        .execute(pool.pool())
        .await
        .unwrap();
        let path = format!(
            "/api/documents?workspaceId={workspace}&memberId=priya&requestId=req-doc\
             &title=Policy&classification=internal&ownerMemberId=priya\
             &fileName=policy.pdf&sha256=sha256:{digest}"
        );
        let (status, answer) = send_raw(
            app,
            Method::POST,
            &path,
            operator,
            "application/pdf",
            doc_bytes,
        )
        .await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "ALTER TABLE evidence_documents DROP CONSTRAINT IF EXISTS {constraint}"
        )))
        .execute(pool.pool())
        .await
        .unwrap();
        assert_eq!(
            (status, answer["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_request")),
            "module evidence_documents returned {status} {answer}"
        );
    }

    // 6. controls / external_findings
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "external_findings",
            table: "external_findings",
            method: Method::POST,
            path: "/api/external-findings",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-finding",
                "title": "Pentest finding",
                "scope": "API",
                "testerMemberId": "tester",
                "remediationOwnerMemberId": "priya"
            }),
        },
    )
    .await;

    // 7. controls / framework_packs
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "framework_packs",
            table: "framework_pack_activations",
            method: Method::POST,
            path: "/api/framework-packs/shipped/aicpa-soc2-security/2017/activation",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-pack",
                "active": true
            }),
        },
    )
    .await;

    // 8. controls / custom_rules
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "custom_rules",
            table: "custom_rules",
            method: Method::POST,
            path: "/api/custom-rules",
            body: json!({
                "requestId": "req-custom-rule",
                "id": "custom-backup-check",
                "title": "Backup verification",
                "description": "Nightly restore verification",
                "passesWhen": "Restore succeeds",
                "failsWhen": "Restore fails",
                "cadenceHours": 24
            }),
        },
    )
    .await;

    // 9. controls / change_records
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "change_records",
            table: "change_records",
            method: Method::POST,
            path: "/api/changes",
            body: json!({
                "requestId": "req-change",
                "title": "Rotate IAM policy",
                "category": "cloud-console-and-iam",
                "changeType": "normal",
                "description": "Tighten read policy"
            }),
        },
    )
    .await;

    // 10. controls / vulnerabilities
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "vulnerabilities",
            table: "vulnerabilities",
            method: Method::POST,
            path: "/api/vulnerabilities",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-vuln",
                "source": "manual",
                "title": "Outdated TLS cipher",
                "description": "Disable CBC",
                "severity": "high",
                "foundAt": dates.past_week,
                "ownerMemberId": "priya"
            }),
        },
    )
    .await;

    // 11. remediation / remediation_tasks
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "remediation_tasks",
            table: "remediation_tasks",
            method: Method::POST,
            path: "/api/remediations",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-remediation",
                "sourceKind": "connector_check",
                "sourceId": "remediation-check",
                "ownerMemberId": "priya",
                "severity": "high"
            }),
        },
    )
    .await;

    // 12. audit / audit_engagement
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "audit_engagement",
            table: "audit_engagements",
            method: Method::POST,
            path: "/api/audit-engagements",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-engagement",
                "title": "Annual audit",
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
        },
    )
    .await;

    // 13. audit / vendors
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "vendors",
            table: "vendors",
            method: Method::POST,
            path: "/api/vendors",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-vendor",
                "name": "Acme Cloud",
                "service": "Managed storage",
                "ownerMemberId": "priya",
                "dataShared": "internal",
                "processingRole": "processor",
                "country": "United States"
            }),
        },
    )
    .await;

    // 14. audit / governance
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "governance",
            table: "internal_audits",
            method: Method::POST,
            path: "/api/internal-audits",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-audit",
                "title": "Q1 internal audit",
                "scope": "Core controls",
                "criteria": "ISO 27001",
                "plannedDate": dates.planned_date,
                "auditorName": "External Assessor",
                "independenceNote": "Independent third party"
            }),
        },
    )
    .await;

    // 15. audit / incidents
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "incidents",
            table: "incidents",
            method: Method::POST,
            path: "/api/incidents",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-incident",
                "title": "Suspicious login",
                "description": "Blocked token replay",
                "kind": "security",
                "severity": "medium",
                "detectedAt": dates.detected_at,
                "ownerMemberId": "priya"
            }),
        },
    )
    .await;

    // 16. audit / data_subject_requests
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "data_subject_requests",
            table: "data_subject_requests",
            method: Method::POST,
            path: "/api/data-subject-requests",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-dsr",
                "receivedOn": dates.past_week,
                "intakeChannel": "email",
                "processingRole": "controller",
                "requesterType": "customer_user",
                "requestTypes": ["access"],
                "summary": "Copy of personal data",
                "ownerMemberId": "priya"
            }),
        },
    )
    .await;

    // 17. audit / processing_activities
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "processing_activities",
            table: "processing_activities",
            method: Method::POST,
            path: "/api/processing-activities",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-ropa",
                "name": "Customer billing",
                "purpose": "Invoice processing",
                "role": "controller",
                "legalBasis": "contract",
                "ownerMemberId": "priya",
                "reviewIntervalDays": 365
            }),
        },
    )
    .await;

    // 18. audit / trust_center
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "trust_center",
            table: "trust_center_settings",
            method: Method::PUT,
            path: "/api/trust-center/settings",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "subprocessorsEnabled": true,
                "title": "Trust Center"
            }),
        },
    )
    .await;

    // 19. email_domain
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "email_domain",
            table: "email_domains",
            method: Method::POST,
            path: "/api/email-domains",
            body: json!({
                "name": "example.org",
                "sendsMail": true,
                "selectors": ["default"]
            }),
        },
    )
    .await;

    // 20. views / test_settings
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "test_settings",
            table: "test_settings",
            method: Method::PUT,
            path: "/api/test-catalog/google-workspace.all-users-2sv/settings/excluded_accounts",
            body: json!({
                "state": "operator",
                "value": { "kind": "names", "names": ["service-account-1"] }
            }),
        },
    )
    .await;

    // 21. controls / check_drafts
    let draft_id: i64 = sqlx::query_scalar(
        "INSERT INTO check_drafts
             (workspace_id, check_id, requested_by_member_id, request_id, request_digest,
              evidence_revision_digest, model, prompt_version, sources, citations)
         VALUES ($1, 'constraint-check', 'priya', 'req-seed-draft', $2, $3,
                 'fixture-model', 'follow-up-request-v1', '[]'::jsonb, '[]'::jsonb)
         RETURNING id",
    )
    .bind(workspace)
    .bind(&[7u8; 32][..])
    .bind(&check_digest)
    .fetch_one(pool.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO check_draft_events
             (workspace_id, check_id, draft_id, version, action, text,
              actor_member_id, request_id, request_digest)
         VALUES ($1, 'constraint-check', $2, 1, 'generated', 'Follow up on missing evidence',
                 'priya', 'req-seed-draft', $3)",
    )
    .bind(workspace)
    .bind(draft_id)
    .bind(&[7u8; 32][..])
    .execute(pool.pool())
    .await
    .unwrap();
    let draft_decision_path = format!("/api/checks/constraint-check/drafts/{draft_id}/decisions");
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "check_drafts",
            table: "check_draft_events",
            method: Method::POST,
            path: &draft_decision_path,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-draft-dismiss",
                "version": 1,
                "decision": "dismiss"
            }),
        },
    )
    .await;

    // 22. audit / handoff_package
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "handoff_package",
            table: "handoff_signing_keys",
            method: Method::POST,
            path: "/api/handoff-signing-keys/rotate",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-handoff-rotate"
            }),
        },
    )
    .await;

    // 23. audit / platform_migration
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "platform_migration",
            table: "migration_upload_sessions",
            method: Method::POST,
            path: "/api/migrations/uploads",
            body: json!({
                "sourcePlatform": "drata",
                "fileName": "export.zip"
            }),
        },
    )
    .await;

    // 24. views / connector_inventory_routes (real client-input write: scope update)
    // Constrain only the client-supplied resource value so the server bootstrap `store::lock`
    // succeeds and `store::set_resources` hits the client-input write violation (400).
    let scope_check =
        format!("workspace_id <> '{workspace}' OR NOT ('example/rejected' = ANY(resources))");
    assert_custom_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        &scope_check,
        ConstraintCase {
            module: "connector_inventory",
            table: "connector_inventory",
            method: Method::PUT,
            path: "/api/connectors/inventory/github/scope",
            body: json!({
                "resources": ["example/rejected"]
            }),
        },
    )
    .await;

    // 25. github / github_schedule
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
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "github",
            table: "github_check_schedules",
            method: Method::POST,
            path: "/api/connectors/github/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 26. google / google_routes
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "google",
            table: "google_workspace_schedules",
            method: Method::PUT,
            path: "/api/connectors/google-workspace/schedule",
            body: json!({
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 27. okta / okta_connector
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "okta",
            table: "okta_check_schedules",
            method: Method::POST,
            path: "/api/connectors/okta/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28. hr / rippling
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "hr",
            table: "rippling_check_schedules",
            method: Method::POST,
            path: "/api/connectors/rippling/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28a-d. heroku, render, digitalocean, mongodb_atlas: client-input schedule writes return 400.
    sqlx::query(
        "INSERT INTO heroku_connections
             (workspace_id, target_id, target_name, plan, sealed_token, connected_by_member_id)
         VALUES ($1, 'acc-constraint', 'Northwind Heroku', 'teams', $2, 'priya')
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
         VALUES ($1, 'tea-constraint', 'Northwind Render', 'pro', $2, 'priya')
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
         VALUES ($1, 'team-constraint', 'Northwind DO', 'standard', $2, 'priya')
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
         VALUES ($1, '507f1f77bcf86cd799439011', 'Northwind Atlas', 'client-constraint', $2, 'priya')
         ON CONFLICT (workspace_id) DO NOTHING",
    )
    .bind(workspace)
    .bind(&b"fixture-sealed"[..])
    .execute(pool.pool())
    .await
    .unwrap();
    for (module, table, path) in [
        (
            "heroku",
            "heroku_check_schedules",
            "/api/connectors/heroku/schedule",
        ),
        (
            "render",
            "render_check_schedules",
            "/api/connectors/render/schedule",
        ),
        (
            "digitalocean",
            "digitalocean_check_schedules",
            "/api/connectors/digitalocean/schedule",
        ),
        (
            "mongodb_atlas",
            "mongodb_atlas_check_schedules",
            "/api/connectors/mongodb-atlas/schedule",
        ),
    ] {
        assert_check_constraint_returns_400(
            pool,
            workspace,
            app,
            operator,
            ConstraintCase {
                module,
                table,
                method: Method::POST,
                path,
                body: json!({
                    "intervalHours": 24,
                    "enabled": false
                }),
            },
        )
        .await;
    }

    // 28e. crowdstrike-falcon / crowdstrike_falcon
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "crowdstrike_falcon",
            table: "crowdstrike_falcon_check_schedules",
            method: Method::POST,
            path: "/api/connectors/crowdstrike-falcon/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28f. microsoft-defender-endpoint / microsoft_defender_endpoint
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "microsoft_defender_endpoint",
            table: "microsoft_defender_endpoint_check_schedules",
            method: Method::POST,
            path: "/api/connectors/microsoft-defender-endpoint/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28g. datadog
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "datadog",
            table: "datadog_check_schedules",
            method: Method::POST,
            path: "/api/connectors/datadog/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28h. knowbe4 / knowbe4
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "knowbe4",
            table: "knowbe4_check_schedules",
            method: Method::POST,
            path: "/api/connectors/knowbe4/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28i. onepassword
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "onepassword",
            table: "onepassword_check_schedules",
            method: Method::POST,
            path: "/api/connectors/onepassword/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28j. pagerduty / pagerduty_connector
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "pagerduty_connector",
            table: "pagerduty_check_schedules",
            method: Method::POST,
            path: "/api/connectors/pagerduty/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28k. jira
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "jira",
            table: "jira_check_schedules",
            method: Method::POST,
            path: "/api/connectors/jira/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28l. linear
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "linear",
            table: "linear_check_schedules",
            method: Method::POST,
            path: "/api/connectors/linear/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28m. snyk
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "snyk",
            table: "snyk_check_schedules",
            method: Method::POST,
            path: "/api/connectors/snyk/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28n. sophos_central
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "sophos_central",
            table: "sophos_central_check_schedules",
            method: Method::POST,
            path: "/api/connectors/sophos-central/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28o. snowflake
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "snowflake",
            table: "snowflake_check_schedules",
            method: Method::POST,
            path: "/api/connectors/snowflake/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28p. tenable_vm
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "tenable_vm",
            table: "tenable_vm_check_schedules",
            method: Method::POST,
            path: "/api/connectors/tenable-vm/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28q. qualys_vmdr
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "qualys_vmdr",
            table: "qualys_vmdr_check_schedules",
            method: Method::POST,
            path: "/api/connectors/qualys-vmdr/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 29. azure_devops
    let sealed_placeholder: &[u8] = &[1u8];
    sqlx::query(
        "INSERT INTO azure_devops_connections
             (workspace_id, organization, auth_kind, sealed_secret, connected_by_member_id)
         VALUES ($1, 'northwind', 'pat', $2, 'priya')",
    )
    .bind(workspace)
    .bind(sealed_placeholder)
    .execute(pool.pool())
    .await
    .unwrap();
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "azure_devops",
            table: "azure_devops_connections",
            method: Method::POST,
            path: "/api/connectors/azure-devops/schedule",
            body: json!({
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 30. bitbucket
    sqlx::query(
        "INSERT INTO bitbucket_connections
             (workspace_id, bb_workspace, sealed_token, connected_by_member_id)
         VALUES ($1, 'northwind', $2, 'priya')",
    )
    .bind(workspace)
    .bind(sealed_placeholder)
    .execute(pool.pool())
    .await
    .unwrap();
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "bitbucket",
            table: "bitbucket_connections",
            method: Method::POST,
            path: "/api/connectors/bitbucket/schedule",
            body: json!({
                "intervalHours": 24,
                "scheduleEnabled": false
            }),
        },
    )
    .await;

    // 31. gitlab
    sqlx::query(
        "INSERT INTO gitlab_connections
             (workspace_id, base_url, sealed_token, connected_by_member_id)
         VALUES ($1, 'https://gitlab.northwind.example', $2, 'priya')",
    )
    .bind(workspace)
    .bind(sealed_placeholder)
    .execute(pool.pool())
    .await
    .unwrap();
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "gitlab",
            table: "gitlab_connections",
            method: Method::POST,
            path: "/api/connectors/gitlab/schedule",
            body: json!({
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 31a-e. aws, azure, entra, google-cloud, and slack: client-input schedule and choice
    //        writes turn PostgreSQL CHECK violations into 400 invalid_request.
    let migrated_app = layer_migrated_connectors(app.clone(), workspace);
    assert_check_constraint_returns_400(
        pool,
        workspace,
        &migrated_app,
        operator,
        ConstraintCase {
            module: "aws",
            table: "aws_check_schedules",
            method: Method::POST,
            path: "/api/connectors/aws/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;
    for (module, table, path) in [
        (
            "azure",
            "azure_check_schedules",
            "/api/connectors/azure/schedule",
        ),
        (
            "entra",
            "entra_check_schedules",
            "/api/connectors/entra/schedule",
        ),
        (
            "google_cloud",
            "google_cloud_schedules",
            "/api/connectors/google-cloud/schedule",
        ),
    ] {
        assert_check_constraint_returns_400(
            pool,
            workspace,
            &migrated_app,
            operator,
            ConstraintCase {
                module,
                table,
                method: Method::PUT,
                path,
                body: json!({
                    "intervalHours": 24,
                    "enabled": false
                }),
            },
        )
        .await;
    }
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
    .bind(sealed_placeholder)
    .execute(pool.pool())
    .await
    .unwrap();
    assert_check_constraint_returns_400(
        pool,
        workspace,
        &migrated_app,
        operator,
        ConstraintCase {
            module: "slack_schedule",
            table: "slack_connections",
            method: Method::POST,
            path: "/api/connectors/slack/schedule",
            body: json!({
                "intervalHours": 24,
                "maxOwnersAndAdmins": null
            }),
        },
    )
    .await;

    // 32. Unique constraint violation (SQLSTATE 23505) returns 409 Conflict instead of 500.
    {
        let tag = &workspace[..12];
        let index = format!("fixture_unique_controls_{tag}");
        let create_control = |req_id: &str| {
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": req_id,
                "title": "Unique title check",
                "objective": "Verify unique mapping",
                "scope": "Production",
                "ownerMemberId": "priya",
                "applicability": "applicable",
                "nextReviewOn": dates.next_review_on
            })
        };
        let (first_status, first_body) = send_json(
            app,
            Method::POST,
            "/api/controls",
            operator,
            create_control("req-uniq-1"),
        )
        .await;
        assert_eq!(first_status, StatusCode::CREATED, "{first_body}");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE UNIQUE INDEX {index} ON program_controls (workspace_id)
             WHERE workspace_id = '{workspace}'"
        )))
        .execute(pool.pool())
        .await
        .unwrap();
        let (dup_status, dup_body) = send_json(
            app,
            Method::POST,
            "/api/controls",
            operator,
            create_control("req-uniq-2"),
        )
        .await;
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP INDEX IF EXISTS {index}")))
            .execute(pool.pool())
            .await
            .unwrap();
        assert_eq!(
            (dup_status, dup_body["error"].as_str()),
            (StatusCode::CONFLICT, Some("conflict")),
            "unique violation returned {dup_status} {dup_body}"
        );
    }
}
