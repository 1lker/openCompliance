//! The records the Record filter offers, driven through the router.

use super::*;
use crate::capabilities::Preset;

const RECORDS: &str = "/api/workspace/activity/records";
/// The most records one answer offers.
const LIMIT: usize = open_compliance_views::workspace_activity::records::RECORD_LIMIT;

fn app_for(pool: &PgPool) -> Router {
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    crate::app(state, Path::new("unused"))
}

async fn run(pool: &PgPool, workspace: &str, statements: &[&'static str]) {
    for statement in statements {
        sqlx::query(*statement)
            .bind(workspace)
            .execute(pool)
            .await
            .unwrap_or_else(|error| panic!("{statement}: {error}"));
    }
}

/// The records one request offers as `[title, detail, state]`, and whether more match.
async fn offered(app: &Router, cookie: &str, query: &str) -> (Vec<Value>, bool) {
    let (status, page) = get(app, &format!("{RECORDS}?{query}"), Some(cookie)).await;
    assert_eq!(status, StatusCode::OK, "{query}: {page}");
    let records = page["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| json!([record["title"], record["detail"], record["state"]]))
        .collect();
    (records, page["hasMore"].as_bool().unwrap())
}

/// One record of every type the filter offers, with the states a register hides by default.
const REGISTERS: &[&str] = &[
    "INSERT INTO program_controls
        (workspace_id, title, objective, scope, owner_member_id, applicability, next_review_on,
         created_by_member_id, request_id)
     VALUES ($1, 'Quarterly access review', 'Objective', 'Scope', 'owner', 'applicable',
             '2027-03-01', 'owner', 'control')",
    "INSERT INTO program_control_revisions
        (workspace_id, control_id, revision, definition, revised_by_member_id, request_id)
     SELECT workspace_id, id, 2, '{\"title\":\"Monthly access review\"}', 'owner', 'revision'
     FROM program_controls WHERE workspace_id = $1",
    "INSERT INTO program_policies
        (workspace_id, created_by_member_id, owner_member_id, request_id, retired_at,
         retired_by_member_id, retirement_request_id)
     VALUES ($1, 'owner', 'owner', 'policy', statement_timestamp(), 'owner', 'retire')",
    "INSERT INTO program_policy_revisions
        (workspace_id, policy_id, revision, title, content, created_by_member_id)
     SELECT workspace_id, id, 1, 'Access control policy', 'Content', 'owner'
     FROM program_policies WHERE workspace_id = $1",
    "INSERT INTO evidence_documents
        (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
     VALUES ($1, 'Penetration test summary', 'internal', 'owner', 'owner', 'document')",
    "INSERT INTO checks
        (workspace_id, id, title, description, repository, checked_at, status, rule, tombstoned_at)
     VALUES ($1, 'check-new', 'Approvals', 'Fixture', 'acme/api', '2026-12-07T10:00:00Z',
             'passed', 'Fixture', NULL),
            ($1, 'check-old', 'Approvals', 'Fixture', 'acme/web', '2026-11-02T10:00:00Z',
             'passed', 'Fixture', NULL),
            ($1, 'check-gone', 'Approvals', 'Fixture', '[deleted]', '2026-10-01T10:00:00Z',
             'passed', 'Fixture', statement_timestamp())",
    "INSERT INTO audit_engagements
        (workspace_id, id, title, period_from, period_until, reviewer_member_id,
         created_by_member_id, request_id, request_digest)
     VALUES ($1, 'engagement', 'FY26 SOC 2', '2026-01-01', '2026-12-31', 'reviewer', 'owner',
             'engagement', decode(repeat('a', 64), 'hex'))",
    "INSERT INTO external_findings
        (workspace_id, id, title, scope, created_by_member_id, tester_member_id,
         remediation_owner_member_id, request_id)
     VALUES ($1, 'finding', 'Session tokens outlive sign-out', 'Synthetic', 'owner', 'tester',
             'owner', 'finding')",
    "INSERT INTO program_applicability_statements
        (workspace_id, title, created_by_member_id, request_id)
     VALUES ($1, 'ISO 27001 statement', 'owner', 'statement')",
    "INSERT INTO program_scope_entries
        (workspace_id, kind, name, description, created_by_member_id, request_id)
     VALUES ($1, 'system', 'Billing', 'Synthetic', 'owner', 'billing'),
            ($1, 'system', 'Old billing', 'Synthetic', 'owner', 'old-billing')",
    "UPDATE program_scope_periods period
     SET in_scope_from = program_scope_today() - 30, retired_on = program_scope_today(),
         retired_at = statement_timestamp(), retired_by_member_id = 'owner',
         retirement_reason = 'Decommissioned', retirement_request_id = 'retire'
     FROM program_scope_entries entry
     WHERE (entry.workspace_id, entry.id) = (period.workspace_id, period.scope_entry_id)
       AND entry.workspace_id = $1 AND entry.name = 'Old billing'",
    "INSERT INTO program_risks
        (workspace_id, title, risk_statement, owner_member_id, created_by_member_id, request_id)
     VALUES ($1, 'Unpatched edge router', 'Synthetic', 'owner', 'owner', 'risk-owner'),
            ($1, 'Single cloud region', 'Synthetic', 'admin', 'owner', 'risk-admin')",
    "INSERT INTO incidents
        (workspace_id, reference, kind, is_exercise, title, description, severity, state,
         detected_at, reported_at, reporter_member_id, owner_member_id, created_by_member_id,
         updated_by_member_id, request_id, request_digest)
     VALUES ($1, 'INC-1', 'personal_data_breach', false, 'Mailbox compromise', 'Synthetic', 'high',
             'open', '2026-12-01', '2026-12-01', 'owner', 'owner', 'owner', 'owner', 'incident',
             decode(repeat('b', 64), 'hex')),
            ($1, 'INC-2', 'personal_data_breach', true, 'Tabletop', 'Synthetic', 'high',
             'open', '2026-12-01', '2026-12-01', 'owner', 'owner', 'owner', 'owner', 'exercise',
             decode(repeat('c', 64), 'hex'))",
    "INSERT INTO vulnerabilities
        (workspace_id, source, title, severity, severity_scale, found_at, due_date,
         policy_days_at_recording, owner_member_id, external_key, created_by_member_id,
         updated_by_member_id)
     VALUES ($1, 'manual', 'Prototype pollution', 'high', 'qualitative', '2026-12-01',
             '2026-12-31', 30, 'owner', 'SNYK-JS-1', 'owner', 'owner')",
    "INSERT INTO vendors (workspace_id, created_by_member_id, request_id)
     VALUES ($1, 'owner', 'vendor')",
    "INSERT INTO vendor_revisions
        (workspace_id, vendor_id, revision, change, name, service, owner_member_id, data_shared,
         processing_role, country, status, revised_by_member_id, request_id, request_digest)
     SELECT workspace_id, id, revised.revision, revised.change::vendor_change, revised.name,
            'Hosting', 'owner', 'none', 'none', 'US', 'proposed', 'owner',
            'vendor-' || revised.revision, decode(repeat('d', 64), 'hex')
     FROM vendors
     CROSS JOIN (VALUES (1, 'created', 'Old name'), (2, 'edited', 'Northstar Cloud'))
         revised (revision, change, name)
     WHERE workspace_id = $1",
    "INSERT INTO data_subject_requests
        (workspace_id, requester_ref, received_on, intake_channel, processing_role,
         requester_type, request_types, summary, owner_member_id, initial_due_on,
         created_by_member_id, updated_by_member_id, request_id, request_digest)
     VALUES ($1, 'REQ-7', '2026-12-01', 'email', 'controller', 'customer_user',
             ARRAY['erasure']::text[], 'Synthetic', 'owner', '2026-12-31', 'owner', 'owner',
             'request', decode(repeat('e', 64), 'hex'))",
    "INSERT INTO internal_audits (workspace_id, created_by_member_id, request_id, request_digest)
     VALUES ($1, 'owner', 'audit', decode(repeat('f', 64), 'hex'))",
    "INSERT INTO internal_audit_revisions
        (workspace_id, audit_id, revision, title, scope, criteria, planned_date, status,
         auditor_name, independence_note, revised_by_member_id, request_id, request_digest)
     SELECT workspace_id, id, 1, 'Annual internal audit', 'Scope', 'ISO 27001', '2026-12-01',
            'planned', 'Priya Shah', 'Independent', 'owner', 'audit-1',
            decode(repeat('1', 64), 'hex')
     FROM internal_audits WHERE workspace_id = $1",
    "INSERT INTO management_reviews
        (workspace_id, created_by_member_id, request_id, request_digest)
     VALUES ($1, 'owner', 'review', decode(repeat('2', 64), 'hex'))",
    "INSERT INTO management_review_revisions
        (workspace_id, review_id, revision, title, review_date, status, attendees, inputs,
         revised_by_member_id, request_id, request_digest)
     SELECT workspace_id, id, 1, 'Q4 management review', '2026-12-02', 'draft', '[]'::jsonb,
            '[]'::jsonb, 'owner', 'review-1', decode(repeat('3', 64), 'hex')
     FROM management_reviews WHERE workspace_id = $1",
    "INSERT INTO nonconformities
        (workspace_id, source_kind, discovered_on, created_by_member_id, request_id,
         request_digest)
     VALUES ($1, 'incident', '2026-12-03', 'owner', 'nonconformity',
             decode(repeat('4', 64), 'hex'))",
    "INSERT INTO nonconformity_revisions
        (workspace_id, nonconformity_id, revision, title, description, severity, owner_member_id,
         due_on, status, revised_by_member_id, request_id, request_digest)
     SELECT workspace_id, id, 1, 'Backup restore missed its target', 'Synthetic', 'high', 'owner',
            '2026-12-30', 'open', 'owner', 'nonconformity-1', decode(repeat('5', 64), 'hex')
     FROM nonconformities WHERE workspace_id = $1",
    "INSERT INTO api_tokens
        (workspace_id, public_id, secret_digest, name, scopes, created_by_member_id, expires_at,
         request_id, revoked_at, revoked_by_member_id)
     VALUES ($1, substr(md5(random()::text), 1, 16), decode(repeat('00', 32), 'hex'),
             'CI results', ARRAY['push_check_results'], 'owner',
             statement_timestamp() + interval '1 day', 'token', statement_timestamp(), 'owner')",
    "INSERT INTO custom_rules
        (workspace_id, id, title, description, passes_when, fails_when, cadence_hours,
         created_by_member_id, request_id)
     VALUES ($1, 'backup.verified', 'Backup restore verified', 'Synthetic', 'Passed', 'Failed',
             24, 'owner', 'rule')",
    "INSERT INTO workspace_member_profiles
        (workspace_id, member_id, display_name, contact_email, deactivated_by_member_id,
         deactivated_at)
     VALUES ($1, 'sam-former', 'Sam Former', 'sam@example.com', 'owner', statement_timestamp())",
];

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_record_filter_offers_every_type_with_retired_records_and_exercises() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let app = app_for(&pool);
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator, None).await;
    let other = sign_in(&pool, &app, &other_workspace, "owner", Role::Operator, None).await;
    run(&pool, &workspace, REGISTERS).await;
    let none = Value::Null;

    for (record_type, expected) in [
        ("control", json!([["Monthly access review", none, none]])),
        (
            "policy",
            json!([["Access control policy", none, "retired"]]),
        ),
        (
            "document",
            json!([["Penetration test summary", none, none]]),
        ),
        (
            "check",
            json!([
                ["Approvals", "acme/api", none],
                ["Approvals", "acme/web", none],
                ["Approvals", none, "deleted"]
            ]),
        ),
        ("engagement", json!([["FY26 SOC 2", none, none]])),
        (
            "finding",
            json!([["Session tokens outlive sign-out", none, none]]),
        ),
        ("statement", json!([["ISO 27001 statement", none, none]])),
        (
            "scope_entry",
            json!([["Billing", none, none], ["Old billing", none, "retired"]]),
        ),
        (
            "risk",
            json!([
                ["Single cloud region", none, none],
                ["Unpatched edge router", none, none]
            ]),
        ),
        (
            "incident",
            json!([
                ["Mailbox compromise", "INC-1", none],
                ["Tabletop", "INC-2", "exercise"]
            ]),
        ),
        (
            "vulnerability",
            json!([["Prototype pollution", "SNYK-JS-1", none]]),
        ),
        ("vendor", json!([["Northstar Cloud", none, none]])),
        ("dsr", json!([["REQ-7", none, none]])),
        (
            "internal_audit",
            json!([["Annual internal audit", none, none]]),
        ),
        (
            "management_review",
            json!([["Q4 management review", none, none]]),
        ),
        (
            "nonconformity",
            json!([["Backup restore missed its target", none, none]]),
        ),
        ("api_token", json!([["CI results", none, "revoked"]])),
        (
            "custom_rule",
            json!([["Backup restore verified", none, none]]),
        ),
    ] {
        let query = format!("recordType={record_type}");
        let (records, has_more) = offered(&app, &owner, &query).await;
        assert_eq!(Value::Array(records), expected, "{record_type}");
        assert!(!has_more, "{record_type}");
        // A record of another workspace is never offered, by search or by its ID.
        let (_, page) = get(&app, &format!("{RECORDS}?{query}"), Some(&owner)).await;
        let id = page["records"][0]["id"].as_str().unwrap().to_owned();
        assert_eq!(
            offered(&app, &other, &query).await,
            (Vec::new(), false),
            "{record_type}"
        );
        assert_eq!(
            offered(&app, &other, &format!("{query}&recordId={id}")).await,
            (Vec::new(), false),
            "{record_type}"
        );
        // The ID the filter keeps in the URL names the same record again, and filters activity.
        let (named, _) = offered(&app, &owner, &format!("{query}&recordId={id}")).await;
        assert_eq!(named, [expected[0].clone()], "{record_type}");
        let (status, page) = get(
            &app,
            &format!("{ACTIVITY}?{query}&recordId={id}"),
            Some(&owner),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{record_type}: {page}");
    }

    let (members, _) = offered(&app, &owner, "recordType=member&search=former%20sam").await;
    assert_eq!(
        members,
        [json!(["Sam Former", "sam@example.com", "removed"])]
    );
    // A member with no recorded name comes after the named ones.
    let (members, _) = offered(&app, &owner, "recordType=member").await;
    assert_eq!(
        members,
        [
            json!(["Sam Former", "sam@example.com", "removed"]),
            json!(["", none, none])
        ]
    );
    // An ID names its record whatever the case it is typed in.
    for (record_type, id, title) in [
        ("engagement", "ENGAGEMENT", "FY26 SOC 2"),
        ("finding", "Finding", "Session tokens outlive sign-out"),
        ("custom_rule", "BACKUP.verified", "Backup restore verified"),
    ] {
        let query = format!("recordType={record_type}&search={id}");
        let (records, _) = offered(&app, &owner, &query).await;
        assert_eq!(records, [json!([title, none, none])], "{record_type}");
    }
    let (tests, more_tests) = offered(&app, &owner, "recordType=test").await;
    assert_eq!((tests.len(), more_tests), (LIMIT, true));
    let rule = crate::test_catalog::SHIPPED.last().unwrap().rule;
    let (named, _) = offered(
        &app,
        &owner,
        &format!("recordType=test&recordId={}", rule.id),
    )
    .await;
    assert_eq!(named, [json!([rule.title, none, none])]);
    let (named, _) = offered(
        &app,
        &owner,
        &format!("recordType=test&search={}", rule.id.to_uppercase()),
    )
    .await;
    assert_eq!(named, [json!([rule.title, none, none])]);

    // A check is found by its repository and its day, a token of either written form.
    for search in [
        "acme/web",
        "approvals%202026-11-02",
        "2%20Nov%202026",
        "CHECK-OLD",
    ] {
        let (records, _) =
            offered(&app, &owner, &format!("recordType=check&search={search}")).await;
        assert_eq!(
            records,
            [json!(["Approvals", "acme/web", none])],
            "{search}"
        );
    }
    let (exercise, _) = offered(&app, &owner, "recordType=incident&search=inc-2").await;
    assert_eq!(exercise, [json!(["Tabletop", "INC-2", "exercise"])]);

    for refused in [
        "",
        "recordType=governance",
        "recordType=connector",
        "recordType=change",
        "recordType=control&search=a&recordId=1",
        "recordType=control&recordId=not-a-number",
        "recordType=control&search=%00",
        "recordType=control&before=1",
    ] {
        assert_eq!(
            get(&app, &format!("{RECORDS}?{refused}"), Some(&owner)).await,
            (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"})),
            "{refused}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_record_filter_finds_any_record_of_a_large_register_in_bounded_answers() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let app = app_for(&pool);
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator, None).await;
    run(
        &pool,
        &workspace,
        &[
            "INSERT INTO program_controls
                (workspace_id, title, objective, scope, owner_member_id, applicability,
                 next_review_on, created_by_member_id, request_id)
             SELECT $1, title, 'Objective', 'Scope', 'owner', 'applicable', '2027-03-01', 'owner',
                    'control-' || position
             FROM (
                 SELECT 'A control that covers logging ' || n AS title, n AS position
                 FROM generate_series(1, 2000) n
                 UNION ALL SELECT 'Logging', 2001
                 UNION ALL SELECT 'Logging of admin access', 2002
             ) control",
            "INSERT INTO checks
                (workspace_id, id, title, description, repository, checked_at, status, rule)
             SELECT $1, 'check-' || n, 'Approvals', 'Fixture', 'acme/repo-' || n % 40,
                    timestamptz '2026-12-07T10:00:00Z' - n * interval '1 day', 'passed', 'Fixture'
             FROM generate_series(1, 2000) n",
        ],
    )
    .await;

    let (records, has_more) = offered(&app, &owner, "recordType=control").await;
    assert_eq!((records.len(), has_more), (LIMIT, true));
    // A record whose whole title many others contain still comes first.
    let (records, has_more) = offered(&app, &owner, "recordType=control&search=LOGGING").await;
    assert_eq!((records.len(), has_more), (LIMIT, true));
    let none = Value::Null;
    assert_eq!(
        records[..2],
        [
            json!(["Logging", none, none]),
            json!(["Logging of admin access", none, none])
        ]
    );
    // Words narrow the register in any order.
    let (records, has_more) =
        offered(&app, &owner, "recordType=control&search=1999%20logging").await;
    assert_eq!(
        records,
        [json!(["A control that covers logging 1999", none, none])]
    );
    assert!(!has_more);

    // Checks are offered newest first, and one day of one repository names a single run.
    let (records, has_more) = offered(&app, &owner, "recordType=check").await;
    assert_eq!((records.len(), has_more), (LIMIT, true));
    assert_eq!(records[0], json!(["Approvals", "acme/repo-1", none]));
    let (records, has_more) = offered(
        &app,
        &owner,
        "recordType=check&search=acme/repo-30%202025-11-12",
    )
    .await;
    assert_eq!((records.len(), has_more), (1, false));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_record_filter_offers_the_record_whose_id_is_searched_for_first() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let app = app_for(&pool);
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator, None).await;
    let control: i64 = sqlx::query_scalar(
        "INSERT INTO program_controls
            (workspace_id, title, objective, scope, owner_member_id, applicability,
             next_review_on, created_by_member_id, request_id)
         VALUES ($1, 'Quarterly access review', 'Objective', 'Scope', 'owner', 'applicable',
                 '2027-03-01', 'owner', 'control')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    // More controls than one answer holds carry the ID in their title, and more newer checks than
    // one answer holds have an ID that starts with the one searched for.
    sqlx::query(
        "INSERT INTO program_controls
            (workspace_id, title, objective, scope, owner_member_id, applicability,
             next_review_on, created_by_member_id, request_id)
         SELECT $1, 'Access control ' || $2::bigint || '-' || n, 'Objective', 'Scope', 'owner',
                'applicable', '2027-03-01', 'owner', 'control-' || n
         FROM generate_series(1, 60) n",
    )
    .bind(&workspace)
    .bind(control)
    .execute(&pool)
    .await
    .unwrap();
    run(
        &pool,
        &workspace,
        &["INSERT INTO checks
            (workspace_id, id, title, description, repository, checked_at, status, rule)
           SELECT $1, 'check-' || n, 'Approvals', 'Fixture', 'acme/repo-' || n,
                  timestamptz '2026-06-01T10:00:00Z' + n * interval '1 day', 'passed', 'Fixture'
           FROM generate_series(1, 199) n"],
    )
    .await;

    let none = Value::Null;
    let query = format!("recordType=control&search={control}");
    let (records, has_more) = offered(&app, &owner, &query).await;
    assert_eq!((records.len(), has_more), (LIMIT, true));
    assert_eq!(records[0], json!(["Quarterly access review", none, none]));
    let (records, has_more) = offered(&app, &owner, "recordType=check&search=CHECK-1").await;
    assert_eq!((records.len(), has_more), (LIMIT, true));
    assert_eq!(
        records[..2],
        [
            json!(["Approvals", "acme/repo-1", none]),
            json!(["Approvals", "acme/repo-199", none])
        ]
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_record_filter_offers_only_what_the_members_own_registers_show() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let app = app_for(&pool);
    sign_in(&pool, &app, &workspace, "owner", Role::Operator, None).await;
    let admin = sign_in(&pool, &app, &workspace, "admin", Role::Operator, None).await;
    run(&pool, &workspace, REGISTERS).await;
    let hold = async |presets: &[Preset]| {
        sqlx::query(
            "UPDATE workspace_members SET presets = $2 WHERE workspace_id = $1 AND member_id = 'admin'",
        )
        .bind(&workspace)
        .bind(presets)
        .execute(&pool)
        .await
        .unwrap();
    };
    let refused = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    let none = Value::Null;
    let own_risk = [json!(["Single cloud region", none, none])];

    hold(&[Preset::Administrator]).await;
    for record_type in [
        "control",
        "policy",
        "document",
        "check",
        "engagement",
        "finding",
        "statement",
        "scope_entry",
        "incident",
        "vulnerability",
        "vendor",
        "internal_audit",
        "management_review",
        "nonconformity",
    ] {
        assert_eq!(
            get(
                &app,
                &format!("{RECORDS}?recordType={record_type}"),
                Some(&admin)
            )
            .await,
            refused,
            "{record_type}"
        );
    }
    for record_type in ["dsr", "api_token", "custom_rule", "member", "test"] {
        let (records, _) = offered(&app, &admin, &format!("recordType={record_type}")).await;
        assert!(!records.is_empty(), "{record_type}");
    }
    assert_eq!(offered(&app, &admin, "recordType=risk").await.0, own_risk);

    // A contributor reads the checks and nonconformities of their own work only.
    hold(&[Preset::Administrator, Preset::Contributor]).await;
    for record_type in ["check", "nonconformity"] {
        assert_eq!(
            offered(&app, &admin, &format!("recordType={record_type}")).await,
            (Vec::new(), false),
            "{record_type}"
        );
    }
    run(
        &pool,
        &workspace,
        &[
            "INSERT INTO remediation_tasks
                (workspace_id, source_kind, source_id, owner_member_id, opened_by, assigned_by,
                 severity, default_due_on, due_on)
             VALUES ($1, 'review_disposition', 'check-old', 'admin', 'owner', 'owner', 'high',
                     '2027-01-15', '2027-01-15')",
            "INSERT INTO nonconformities
                (workspace_id, source_kind, discovered_on, created_by_member_id, request_id,
                 request_digest)
             VALUES ($1, 'incident', '2026-12-04', 'owner', 'own-nonconformity',
                     decode(repeat('6', 64), 'hex'))",
            "INSERT INTO nonconformity_revisions
                (workspace_id, nonconformity_id, revision, title, description, severity,
                 owner_member_id, due_on, status, revised_by_member_id, request_id, request_digest)
             SELECT workspace_id, id, 1, 'Access review ran late', 'Synthetic', 'high', 'admin',
                    '2026-12-30', 'open', 'owner', 'own-nonconformity-1',
                    decode(repeat('7', 64), 'hex')
             FROM nonconformities WHERE workspace_id = $1 AND request_id = 'own-nonconformity'",
        ],
    )
    .await;
    let task_check = [json!(["Approvals", "acme/web", none])];
    let only = async |record_type: &str, expected: &[Value], others: &[String]| {
        let query = format!("recordType={record_type}");
        assert_eq!(
            offered(&app, &admin, &query).await,
            (expected.to_vec(), false),
            "{record_type}"
        );
        // Naming a record by its ID reaches no further than the list does.
        for id in others {
            assert_eq!(
                offered(&app, &admin, &format!("{query}&recordId={id}")).await,
                (Vec::new(), false),
                "{record_type} {id}"
            );
        }
    };
    let owned_by = async |statement: &'static str| -> Vec<String> {
        sqlx::query_scalar(statement)
            .bind(&workspace)
            .fetch_all(&pool)
            .await
            .unwrap()
    };
    let other_nonconformities = owned_by(
        "SELECT id::text FROM nonconformities
         WHERE workspace_id = $1 AND request_id = 'nonconformity'",
    )
    .await;
    let other_risks = owned_by(
        "SELECT id::text FROM program_risks WHERE workspace_id = $1 AND owner_member_id = 'owner'",
    )
    .await;
    assert_eq!((other_nonconformities.len(), other_risks.len()), (1, 1));
    let unread_checks = ["check-new", "check-gone"].map(str::to_owned);
    only("check", &task_check, &unread_checks).await;
    only(
        "nonconformity",
        &[json!(["Access review ran late", none, none])],
        &other_nonconformities,
    )
    .await;
    only("risk", &own_risk, &other_risks).await;

    // An approver also reads risks with an acceptance proposal, and checks with an exception one.
    hold(&[Preset::Administrator, Preset::Approver]).await;
    only("risk", &own_risk, &other_risks).await;
    only(
        "check",
        &[],
        &["check-new", "check-old", "check-gone"].map(str::to_owned),
    )
    .await;
    run(
        &pool,
        &workspace,
        &[
            "INSERT INTO review_evidence_receipts
                (workspace_id, check_id, evidence_revision_digest, evidence)
             VALUES ($1, 'check-new', 'sha256:' || repeat('a', 64), '{}'::jsonb)",
            "INSERT INTO check_exception_proposals
                (workspace_id, check_id, evidence_revision_digest, owner_member_id, reason,
                 expires_at, proposed_by_member_id, request_id)
             VALUES ($1, 'check-new', 'sha256:' || repeat('a', 64), 'owner', 'Synthetic',
                     statement_timestamp() + interval '30 days', 'owner', 'exception')",
        ],
    )
    .await;
    only(
        "check",
        &[json!(["Approvals", "acme/api", none])],
        &["check-old", "check-gone"].map(str::to_owned),
    )
    .await;
    run(
        &pool,
        &workspace,
        &["INSERT INTO program_risk_acceptances
            (workspace_id, risk_id, risk_revision, reason_code, reason, review_on,
             proposed_by_member_id, request_id)
           SELECT workspace_id, id, 1, 'RESIDUAL_RISK_WITHIN_APPETITE', 'Synthetic', '2027-06-01',
                  'owner', 'acceptance'
           FROM program_risks WHERE workspace_id = $1 AND title = 'Unpatched edge router'"],
    )
    .await;
    assert_eq!(
        offered(&app, &admin, "recordType=risk").await.0,
        [
            json!(["Single cloud region", none, none]),
            json!(["Unpatched edge router", none, none])
        ]
    );
}
