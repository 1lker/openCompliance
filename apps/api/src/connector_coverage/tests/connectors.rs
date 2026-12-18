use super::*;

/// One Slack run's results, recorded as the scheduled run records them.
async fn record_slack_run(pool: &sqlx::PgPool, workspace: &str, rate_limited: bool) {
    let mut tx = pool.begin().await.unwrap();
    for result in results_of_a_run(rate_limited).await {
        checks::record(&mut tx, workspace, &result).await.unwrap();
    }
    tx.commit().await.unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn with_nothing_connected_every_connector_is_not_set_up_and_nothing_is_covered() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, None);
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2, true).await;
    adopt_starter_set(&app, &operator, &workspace, &[SOC2]).await;

    let (status, view) = get(&app, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["access"]["workspaceId"], workspace.as_str());
    let providers: Vec<&str> = view["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|connector| connector["provider"].as_str().unwrap())
        .collect();
    assert_eq!(
        providers,
        [
            "github",
            "google_workspace",
            "google_cloud",
            "slack",
            "email_domain",
            "azure",
            "aws",
            "entra",
            "okta",
            "rippling",
            "jumpcloud",
            "supabase",
            "vercel",
            "cloudflare",
            "netlify",
            "heroku",
            "render",
            "digitalocean",
            "mongodb_atlas",
            "intune",
            "jamf_pro",
            "kandji",
            "fleet",
            "personio",
            "auth0",
            "tailscale",
            "sentinelone",
            "sentry",
            "notion",
            "confluence",
            "zendesk",
            "azure_devops",
            "bitbucket",
            "gitlab",
            "crowdstrike_falcon",
            "microsoft_defender_endpoint",
            "datadog",
            "knowbe4",
            "onepassword",
            "pagerduty",
            "bamboohr",
            "deel",
            "jira",
            "linear",
            "snyk",
            "sophos_central",
            "snowflake",
            "people_joins",
            "tenable_vm",
            "qualys_vmdr",
        ]
    );
    for provider in providers {
        assert_eq!(connector(&view, provider)["state"], "not_set_up");
        assert_eq!(connector(&view, provider)["lastCompleteRunAt"], Value::Null);
        for test in connector(&view, provider)["tests"].as_array().unwrap() {
            assert_eq!(test["covers"], false);
        }
    }

    let change_approval = test_of(&view, "github", GITHUB);
    assert_eq!(
        codes(change_approval, SOC2.0),
        BTreeSet::from(["CC8.1".to_owned()])
    );
    assert_eq!(
        change_approval["intendedControls"][0]["title"],
        "Independent approval of production changes"
    );
    assert_eq!(change_approval["starterControls"], json!([]));
    let admin_2sv = test_of(&view, "google_workspace", GOOGLE);
    assert_eq!(
        codes(admin_2sv, SOC2.0),
        BTreeSet::from(["CC6.1".to_owned(), "CC6.3".to_owned()])
    );

    let soc2 = framework(&view, SOC2.0);
    assert_eq!(soc2["withTest"], shipped_soc2().codes[0].with_test.len());
    assert_eq!(soc2["covered"], 0);
    assert_eq!(
        soc2["manualOnly"].as_i64().unwrap() + soc2["withTest"].as_i64().unwrap(),
        soc2["requirementCount"].as_i64().unwrap()
    );
    assert_eq!(
        connector(&view, "github")["manualWithout"]
            .as_array()
            .unwrap()
            .len(),
        shipped_soc2().connectors[0].manual_without.len()
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_completed_github_run_covers_its_requirements_and_google_stays_not_set_up() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2, true).await;
    adopt_starter_set(&app, &operator, &workspace, &[SOC2]).await;

    // Connected and never run: listed as connected, and covering nothing.
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    assert_eq!(connector(&view, "github")["state"], "never_run");
    assert_eq!(test_of(&view, "github", GITHUB)["covers"], false);
    assert_eq!(framework(&view, SOC2.0)["covered"], 0);
    assert_eq!(
        framework(&view, SOC2.0)["withTest"],
        shipped_soc2().codes[0].with_test.len()
    );

    complete_github_run(&pool, &workspace).await;
    let (status, view) = get(&app, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(connector(&view, "github")["state"], "healthy");
    assert!(connector(&view, "github")["lastCompleteRunAt"].is_string());
    assert_eq!(test_of(&view, "github", GITHUB)["covers"], true);
    assert_eq!(
        framework(&view, SOC2.0)["covered"],
        change_approval_soc2_codes()
    );
    assert_eq!(
        framework(&view, SOC2.0)["withTest"],
        shipped_soc2().codes[0].with_test.len()
    );
    assert_eq!(connector(&view, "google_workspace")["state"], "not_set_up");
    assert_eq!(test_of(&view, "google_workspace", GOOGLE)["covers"], false);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_connected_connector_that_has_not_run_or_is_failing_covers_nothing() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2, true).await;
    adopt_starter_set(&app, &operator, &workspace, &[SOC2]).await;

    configure_google(&pool, &workspace).await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    assert_eq!(connector(&view, "google_workspace")["state"], "never_run");
    assert_eq!(framework(&view, SOC2.0)["covered"], 0);

    complete_github_run(&pool, &workspace).await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    assert_eq!(
        framework(&view, SOC2.0)["covered"],
        change_approval_soc2_codes()
    );

    // The run stays recorded; the failing connection no longer counts for it.
    record_health(&pool, &workspace, Provider::Github, HealthState::Revoked).await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    assert_eq!(connector(&view, "github")["state"], "failing");
    assert_eq!(test_of(&view, "github", GITHUB)["covers"], false);
    assert_eq!(framework(&view, SOC2.0)["covered"], 0);

    // Degraded still asks for attention, and the test whose latest run read its whole scope counts.
    record_health(&pool, &workspace, Provider::Github, HealthState::Degraded).await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    assert_eq!(connector(&view, "github")["state"], "degraded");
    assert_eq!(test_of(&view, "github", GITHUB)["covers"], true);
    assert_eq!(
        framework(&view, SOC2.0)["covered"],
        change_approval_soc2_codes()
    );

    record_health(&pool, &workspace, Provider::Github, HealthState::Verified).await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    assert_eq!(connector(&view, "github")["state"], "healthy");
    assert_eq!(
        framework(&view, SOC2.0)["covered"],
        change_approval_soc2_codes()
    );

    // Disconnected by an operator: the stored run is no longer coverage.
    let (status, _) = post(
        &app,
        "/api/connectors/inventory/github/disconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    assert_eq!(connector(&view, "github")["state"], "not_set_up");
    assert_eq!(framework(&view, SOC2.0)["covered"], 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_degraded_connector_counts_its_test_once_the_latest_run_read_the_whole_scope() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2, true).await;
    adopt_starter_set(&app, &operator, &workspace, &[SOC2]).await;

    // A run that stopped at the page limit read only part of its window.
    schedule_github(&pool, &workspace).await;
    scheduled_run(
        &pool,
        &workspace,
        1,
        "2026-11-20T09:05:00Z",
        "insufficient_evidence",
        Some("source_page_limit"),
        &[],
    )
    .await;
    record_health(&pool, &workspace, Provider::Github, HealthState::Degraded).await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    let test = test_of(&view, "github", GITHUB);
    assert_eq!(connector(&view, "github")["state"], "degraded");
    assert_eq!(test["covers"], false);
    assert_eq!(test["partialRunReason"], "source_page_limit");
    assert_eq!(framework(&view, SOC2.0)["covered"], 0);

    // The next run read the whole window: the connector still asks for attention and its test counts.
    let check = record_github(
        &pool,
        &workspace,
        42,
        "2026-11-21T09:00:00Z",
        github_approval::Outcome::Passed,
    )
    .await;
    scheduled_run(
        &pool,
        &workspace,
        2,
        "2026-11-21T09:05:00Z",
        "passed",
        None,
        &[&check],
    )
    .await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    let test = test_of(&view, "github", GITHUB);
    assert_eq!(connector(&view, "github")["state"], "degraded");
    assert_eq!(test["covers"], true);
    assert_eq!(test["partialRunReason"], Value::Null);
    assert_eq!(
        framework(&view, SOC2.0)["covered"],
        change_approval_soc2_codes()
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_github_test_counts_only_while_its_latest_run_read_the_whole_scope_whatever_it_read_before()
 {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2, true).await;
    adopt_starter_set(&app, &operator, &workspace, &[SOC2]).await;
    complete_github_run(&pool, &workspace).await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    assert_eq!(test_of(&view, "github", GITHUB)["covers"], true);

    // The next run stopped at the page limit: the earlier complete run stays recorded and no
    // longer counts, whichever way the connector reads.
    repository_run(
        &pool,
        &workspace,
        2,
        77,
        "2026-11-21T09:05:00Z",
        Some("source_page_limit"),
    )
    .await;
    for health in [
        None,
        Some(HealthState::Verified),
        Some(HealthState::Degraded),
    ] {
        if let Some(health) = health {
            record_health(&pool, &workspace, Provider::Github, health).await;
        }
        let (_, view) = get(&app, ENDPOINT, &operator).await;
        let test = test_of(&view, "github", GITHUB);
        assert_eq!(test["covers"], false, "{health:?}");
        assert_eq!(test["partialRunReason"], "source_page_limit", "{health:?}");
        assert!(test["lastCompleteRunAt"].is_string(), "{health:?}");
        assert_eq!(framework(&view, SOC2.0)["covered"], 0, "{health:?}");
    }

    // A later run that read the whole window counts again.
    repository_run(&pool, &workspace, 3, 77, "2026-11-22T09:05:00Z", None).await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    assert_eq!(test_of(&view, "github", GITHUB)["covers"], true);
    assert_eq!(
        framework(&view, SOC2.0)["covered"],
        change_approval_soc2_codes()
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_google_workspace_test_counts_only_while_its_latest_result_read_the_whole_scope() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2, true).await;
    adopt_starter_set(&app, &operator, &workspace, &[SOC2]).await;
    configure_google(&pool, &workspace).await;
    record_google(&pool, &workspace, "2026-11-19T10:00:00Z", None).await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    assert_eq!(connector(&view, "google_workspace")["state"], "healthy");
    assert_eq!(test_of(&view, "google_workspace", GOOGLE)["covers"], true);

    record_google(
        &pool,
        &workspace,
        "2026-11-20T10:00:00Z",
        Some(SourceError::ScopeDenied),
    )
    .await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    let test = test_of(&view, "google_workspace", GOOGLE);
    assert_eq!(connector(&view, "google_workspace")["state"], "healthy");
    assert_eq!(test["covers"], false);
    assert!(test["lastCompleteRunAt"].is_string());
    assert_eq!(test["partialReasons"], json!(["missing_permission"]));
    assert_eq!(framework(&view, SOC2.0)["covered"], 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_slack_test_counts_only_while_its_latest_run_read_the_whole_scope() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, None);
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2, true).await;
    adopt_starter_set(&app, &operator, &workspace, &[SOC2]).await;
    let slack_rules = [
        slack_rules::ADMINS_TWO_FACTOR.id,
        slack_rules::MEMBERS_TWO_FACTOR.id,
        slack_rules::OWNER_ADMIN_COUNT.id,
        slack_rules::LEAVERS_DEACTIVATED.id,
    ];

    // A connected workspace whose tests have not run covers nothing.
    record_health(&pool, &workspace, Provider::Slack, HealthState::Verified).await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    assert_eq!(connector(&view, "slack")["state"], "never_run");
    assert_eq!(framework(&view, SOC2.0)["covered"], 0);
    for rule in slack_rules {
        assert_eq!(test_of(&view, "slack", rule)["covers"], false);
    }

    // A run that read every page counts each of its tests once, and no more than the
    // requirements those tests name.
    record_slack_run(&pool, &workspace, false).await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    let mut reached = BTreeSet::new();
    for rule in slack_rules {
        let test = test_of(&view, "slack", rule);
        assert_eq!(test["covers"], true, "{rule}");
        reached.extend(codes(test, SOC2.0));
    }
    assert!(!reached.is_empty());
    assert_eq!(framework(&view, SOC2.0)["covered"], reached.len());
    assert!(connector(&view, "slack")["lastCompleteRunAt"].is_string());

    // The next run was rate limited part-way: the connector is degraded, its tests count
    // nothing, and the reason is named.
    record_slack_run(&pool, &workspace, true).await;
    record_health(&pool, &workspace, Provider::Slack, HealthState::Degraded).await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    assert_eq!(connector(&view, "slack")["state"], "degraded");
    for rule in slack_rules {
        let test = test_of(&view, "slack", rule);
        assert_eq!(test["covers"], false, "{rule}");
        assert!(test["lastCompleteRunAt"].is_string());
        assert_eq!(test["partialReasons"], json!(["rate_limit"]));
    }
    assert_eq!(framework(&view, SOC2.0)["covered"], 0);

    // A later run that read every page counts again.
    record_slack_run(&pool, &workspace, false).await;
    record_health(&pool, &workspace, Provider::Slack, HealthState::Verified).await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    for rule in slack_rules {
        assert_eq!(test_of(&view, "slack", rule)["covers"], true, "{rule}");
    }
    assert_eq!(framework(&view, SOC2.0)["covered"], reached.len());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_github_test_counts_only_when_every_selected_repository_read_its_whole_window() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2, true).await;
    adopt_starter_set(&app, &operator, &workspace, &[SOC2]).await;
    schedule_github(&pool, &workspace).await;
    select_repositories(&pool, &workspace, &[77, 78]).await;

    // Repository 77's latest run read its whole window; repository 78's was rate limited.
    repository_run(&pool, &workspace, 1, 77, "2026-11-20T09:05:00Z", None).await;
    repository_run(
        &pool,
        &workspace,
        2,
        78,
        "2026-11-20T09:06:00Z",
        Some("source_rate_limited"),
    )
    .await;
    record_health(&pool, &workspace, Provider::Github, HealthState::Degraded).await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    let test = test_of(&view, "github", GITHUB);
    assert_eq!(connector(&view, "github")["state"], "degraded");
    assert_eq!(test["covers"], false);
    assert_eq!(test["partialRunReason"], "source_rate_limited");
    assert!(test["lastCompleteRunAt"].is_string());
    assert_eq!(framework(&view, SOC2.0)["covered"], 0);

    // Repository 78 is read whole on its next run: both repositories did, so the test counts.
    repository_run(&pool, &workspace, 3, 78, "2026-11-21T09:06:00Z", None).await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    let test = test_of(&view, "github", GITHUB);
    assert_eq!(test["covers"], true);
    assert_eq!(test["partialRunReason"], Value::Null);
    assert_eq!(
        framework(&view, SOC2.0)["covered"],
        change_approval_soc2_codes()
    );

    // Repository 78's run after that stopped at the page limit, and the test stops counting.
    // Once the repository is out of scope it no longer holds the count back.
    repository_run(
        &pool,
        &workspace,
        4,
        78,
        "2026-11-22T09:06:00Z",
        Some("source_page_limit"),
    )
    .await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    let test = test_of(&view, "github", GITHUB);
    assert_eq!(test["covers"], false);
    assert_eq!(test["partialRunReason"], "source_page_limit");
    leave_out_of_scope(&pool, &workspace, 78).await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    let test = test_of(&view, "github", GITHUB);
    assert_eq!(test["covers"], true);
    assert_eq!(test["partialRunReason"], Value::Null);
    assert_eq!(
        framework(&view, SOC2.0)["covered"],
        change_approval_soc2_codes()
    );

    // Repository 77's next run was partial too: no repository was read whole, so nothing
    // counts and the recorded reason is given.
    repository_run(
        &pool,
        &workspace,
        5,
        77,
        "2026-11-23T09:05:00Z",
        Some("source_page_limit"),
    )
    .await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    let test = test_of(&view, "github", GITHUB);
    assert_eq!(test["covers"], false);
    assert!(test["partialRunReason"].is_string());
    assert_eq!(framework(&view, SOC2.0)["covered"], 0);
}

/// One result of an AWS test of `account`, as a run records it.
async fn record_aws_result(
    pool: &sqlx::PgPool,
    workspace: &str,
    rule: RuleIdentity,
    account: &str,
    coverage: Coverage,
) {
    let now = Utc::now();
    let result = CheckResult::new(
        Collection {
            rule,
            target: Target {
                id: account.to_owned(),
                name: format!("AWS account {account}"),
            },
            run: CollectionRun {
                requested_scope: vec!["eu-west-1".to_owned(), "us-east-1".to_owned()],
                window_from: None,
                as_of: now,
                collector_version: "aws-collector@1",
                started_at: now,
                finished_at: now,
            },
            coverage,
        },
        Outcome::Passed,
        Vec::new(),
        format!("{} for AWS account {account}.", rule.title),
    );
    let mut tx = pool.begin().await.unwrap();
    checks::record(&mut tx, workspace, &result).await.unwrap();
    tx.commit().await.unwrap();
}

/// A deployment that reads AWS account `account` for `workspace`.
fn aws_deployment(pool: &sqlx::PgPool, workspace: &str, account: &str) -> axum::Router {
    let values = BTreeMap::from([
        ("OPEN_COMPLIANCE_AWS_WORKSPACE", workspace.to_owned()),
        ("OPEN_COMPLIANCE_AWS_ACCOUNT_ID", account.to_owned()),
    ]);
    let config = aws_connector::Config::from_settings(|key| values.get(key).cloned(), false, true)
        .unwrap()
        .unwrap();
    app(pool, None).layer(axum::Extension(config))
}

/// The coverage a deployment that reads AWS account `account` shows the operator.
async fn aws_coverage(
    pool: &sqlx::PgPool,
    operator: &str,
    workspace: &str,
    account: &str,
) -> Value {
    let deployment = aws_deployment(pool, workspace, account);
    let (status, view) = get(&deployment, ENDPOINT, operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    view
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_aws_test_counts_only_while_its_configured_account_read_every_region() {
    const OLD_ACCOUNT: &str = "111122223333";
    const NEW_ACCOUNT: &str = "444455556666";
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(
        &pool,
        &app(&pool, None),
        &workspace,
        "operator",
        Role::Operator,
    )
    .await;
    record_health(&pool, &workspace, Provider::Aws, HealthState::Verified).await;
    let (guardduty, root) = (CATALOG_GUARDDUTY.rule, CATALOG_ROOT_MFA.rule);
    let test = |view: &Value, rule: RuleIdentity| test_of(view, "aws", rule.id).clone();

    // The old account was read in every Region by both tests.
    for rule in [guardduty, root] {
        record_aws_result(&pool, &workspace, rule, OLD_ACCOUNT, Coverage::complete()).await;
    }
    let view = aws_coverage(&pool, &operator, &workspace, OLD_ACCOUNT).await;
    assert_eq!(test(&view, guardduty)["covers"], true);
    assert_eq!(test(&view, root)["covers"], true);

    // The deployment now reads the new account, where one Region could not be read for the
    // GuardDuty test: it does not count, and the old account's complete result does not stand
    // in for it.
    record_aws_result(&pool, &workspace, root, NEW_ACCOUNT, Coverage::complete()).await;
    record_aws_result(
        &pool,
        &workspace,
        guardduty,
        NEW_ACCOUNT,
        Coverage::interrupted(true, CoverageReason::RateLimit),
    )
    .await;
    let view = aws_coverage(&pool, &operator, &workspace, NEW_ACCOUNT).await;
    assert_eq!(test(&view, guardduty)["covers"], false);
    assert_eq!(
        test(&view, guardduty)["partialReasons"],
        json!(["rate_limit"])
    );
    assert_eq!(test(&view, root)["covers"], true);

    // The new account's partial result does not hold back a deployment that reads the old one.
    let view = aws_coverage(&pool, &operator, &workspace, OLD_ACCOUNT).await;
    assert_eq!(test(&view, guardduty)["covers"], true);
    assert_eq!(test(&view, guardduty)["partialReasons"], json!([]));
}

/// A complete result of the Microsoft Entra ID test for `tenant`, as a run records it.
async fn record_entra_result(pool: &sqlx::PgPool, workspace: &str, tenant: &str) {
    let now = Utc::now();
    let rule = crate::entra::rules::RULE;
    let result = CheckResult::new(
        Collection {
            rule,
            target: Target {
                id: tenant.to_owned(),
                name: tenant.to_owned(),
            },
            run: CollectionRun {
                requested_scope: vec!["0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01".to_owned()],
                window_from: None,
                as_of: now,
                collector_version: "microsoft-graph-collector@1",
                started_at: now,
                finished_at: now,
            },
            coverage: Coverage::complete(),
        },
        Outcome::Passed,
        Vec::new(),
        format!("{} for tenant {tenant}.", rule.title),
    );
    let mut tx = pool.begin().await.unwrap();
    checks::record(&mut tx, workspace, &result).await.unwrap();
    tx.commit().await.unwrap();
}

/// The coverage a deployment that reads Microsoft Entra ID tenant `tenant` shows the operator.
async fn entra_coverage(
    pool: &sqlx::PgPool,
    operator: &str,
    workspace: &str,
    tenant: &str,
) -> Value {
    let config = std::sync::Arc::new(crate::entra::Config::fixture(
        workspace.to_owned(),
        tenant.to_owned(),
        vec!["0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01".to_owned()],
        crate::entra::Credentials::ClientSecret {
            client_id: "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340".to_owned(),
            file: "/run/secrets/entra".into(),
        },
    ));
    let deployment = app(pool, None).layer(axum::Extension(config));
    let (status, view) = get(&deployment, ENDPOINT, operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    view
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_entra_test_counts_only_for_the_configured_tenant() {
    const OLD_TENANT: &str = "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356";
    const NEW_TENANT: &str = "7c1d2e3f-4a5b-4c6d-8e9f-0a1b2c3d4e5f";
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(
        &pool,
        &app(&pool, None),
        &workspace,
        "operator",
        Role::Operator,
    )
    .await;
    record_health(&pool, &workspace, Provider::Entra, HealthState::Verified).await;
    let rule = crate::entra::rules::RULE.id;
    record_entra_result(&pool, &workspace, OLD_TENANT).await;

    let view = entra_coverage(&pool, &operator, &workspace, OLD_TENANT).await;
    assert_eq!(test_of(&view, "entra", rule)["covers"], true);

    // The deployment now reads another tenant that has not run: the old tenant's complete
    // result does not stand in for it.
    let view = entra_coverage(&pool, &operator, &workspace, NEW_TENANT).await;
    assert_eq!(test_of(&view, "entra", rule)["covers"], false);
}

/// The test catalog's entry for the Microsoft Entra ID test, as `deployment` serves it.
async fn entra_catalog_entry(deployment: &axum::Router, operator: &str) -> Value {
    let (status, catalog) = get(deployment, "/api/test-catalog", operator).await;
    assert_eq!(status, StatusCode::OK, "{catalog}");
    catalog["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["ruleId"] == crate::entra::rules::RULE.id)
        .cloned()
        .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn entra_is_not_set_up_once_removed_and_is_configured_with_its_schedule_before_a_run() {
    const TENANT: &str = "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356";
    let pool = database().await;
    let rule = crate::entra::rules::RULE.id;
    // An earlier passing run, then the deployment drops the Entra settings.
    let workspace = access::random_token().unwrap();
    let plain = app(&pool, None);
    let operator = sign_in(&pool, &plain, &workspace, "operator", Role::Operator).await;
    record_health(&pool, &workspace, Provider::Entra, HealthState::Verified).await;
    record_entra_result(&pool, &workspace, TENANT).await;
    let (status, view) = get(&plain, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(connector(&view, "entra")["state"], "not_set_up");
    assert_eq!(test_of(&view, "entra", rule)["covers"], false);
    assert_eq!(
        entra_catalog_entry(&plain, &operator).await["connectorHealth"],
        "not_configured"
    );

    // A deployment that reads the tenant, with the schedule on and no run yet.
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &plain, &workspace, "operator", Role::Operator).await;
    sqlx::query(
        "INSERT INTO entra_check_schedules (workspace_id, interval_hours, enabled, updated_by_member_id)
         VALUES ($1, 24, true, 'operator')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let config = std::sync::Arc::new(crate::entra::Config::fixture(
        workspace.clone(),
        TENANT.to_owned(),
        vec!["0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01".to_owned()],
        crate::entra::Credentials::ClientSecret {
            client_id: "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340".to_owned(),
            file: "/run/secrets/entra".into(),
        },
    ));
    let deployment = app(&pool, None).layer(axum::Extension(config));
    let entry = entra_catalog_entry(&deployment, &operator).await;
    assert_eq!(entry["connectorHealth"], "configured");
    assert_eq!(
        entry["cadence"],
        json!({"kind": "scheduled", "intervalHours": 24})
    );
    let (status, view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_ne!(connector(&view, "entra")["state"], "not_set_up");
}

/// A complete result of the Okta test for `org`, as a run records it.
async fn record_okta_result(pool: &sqlx::PgPool, workspace: &str, org: &str) {
    let now = Utc::now();
    let rule = crate::okta_connector::rules::RULE;
    let result = CheckResult::new(
        Collection {
            rule,
            target: Target {
                id: org.to_owned(),
                name: format!("Okta {org}"),
            },
            run: CollectionRun {
                requested_scope: vec![org.to_owned()],
                window_from: None,
                as_of: now,
                collector_version: "okta-admin-collector@1",
                started_at: now,
                finished_at: now,
            },
            coverage: Coverage::complete(),
        },
        Outcome::Passed,
        Vec::new(),
        format!("{} for Okta {org}.", rule.title),
    );
    let mut tx = pool.begin().await.unwrap();
    checks::record(&mut tx, workspace, &result).await.unwrap();
    tx.commit().await.unwrap();
}

/// The Okta settings of a deployment that serves `workspace` with org `org`.
fn okta_deployment(pool: &sqlx::PgPool, workspace: &str, org: &str) -> axum::Router {
    let config = crate::okta_connector::Config::fixture(
        workspace,
        url::Url::parse(&format!("https://{org}")).unwrap(),
        std::path::PathBuf::from("/run/secrets/okta_service_app_key"),
    );
    app(pool, None).layer(axum::Extension(config))
}

/// The coverage a deployment that reads Okta org `org` shows the operator.
async fn okta_coverage(pool: &sqlx::PgPool, operator: &str, workspace: &str, org: &str) -> Value {
    let deployment = okta_deployment(pool, workspace, org);
    let (status, view) = get(&deployment, ENDPOINT, operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    view
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_okta_test_counts_only_for_the_org_the_deployment_reads() {
    const OLD_ORG: &str = "northwind-old.okta.example";
    const NEW_ORG: &str = "northwind.okta.example";
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(
        &pool,
        &app(&pool, None),
        &workspace,
        "operator",
        Role::Operator,
    )
    .await;
    record_health(&pool, &workspace, Provider::Okta, HealthState::Verified).await;
    let rule = crate::okta_connector::rules::RULE;
    record_okta_result(&pool, &workspace, OLD_ORG).await;

    // The org the deployment reads now has not run: the old org's complete result does not
    // stand in for it.
    let view = okta_coverage(&pool, &operator, &workspace, NEW_ORG).await;
    assert_eq!(test_of(&view, "okta", rule.id)["covers"], false);
    // A deployment that still reads the old org counts it.
    let view = okta_coverage(&pool, &operator, &workspace, OLD_ORG).await;
    assert_eq!(test_of(&view, "okta", rule.id)["covers"], true);
}

/// Sets `workspace`'s Rippling device check test settings to match `parameters`.
async fn set_rippling_settings(
    pool: &sqlx::PgPool,
    workspace: &str,
    parameters: &crate::rippling::rules::Parameters,
) {
    use crate::rippling::rules::{MAX_DAYS_SINCE_MDM_SYNC, PLATFORMS_IN_SCOPE, RULE};
    use open_compliance_connectors::test_settings::{
        self, Change as SettingChange, Value as SettingValue,
    };
    let mut tx = pool.begin().await.unwrap();
    let platforms = match &parameters.platforms {
        Some(platforms) if platforms.is_empty() => SettingChange::None,
        Some(platforms) => SettingChange::Operator {
            value: SettingValue::Names {
                names: platforms
                    .iter()
                    .map(|platform| platform.as_str().to_owned())
                    .collect(),
            },
        },
        None => SettingChange::Cleared,
    };
    test_settings::change(
        &mut tx,
        workspace,
        RULE.id,
        &PLATFORMS_IN_SCOPE,
        platforms,
        "operator",
    )
    .await
    .unwrap()
    .unwrap();
    let days = match parameters.max_days_since_mdm_sync {
        Some(days) => SettingChange::Operator {
            value: SettingValue::Days {
                days: u16::try_from(days).unwrap(),
            },
        },
        None => SettingChange::Cleared,
    };
    test_settings::change(
        &mut tx,
        workspace,
        RULE.id,
        &MAX_DAYS_SINCE_MDM_SYNC,
        days,
        "operator",
    )
    .await
    .unwrap()
    .unwrap();
    tx.commit().await.unwrap();
}

/// A run of the Rippling check under `parameters`, against a synthetic company that reads in full,
/// stored as a run is.
async fn run_rippling(
    pool: &sqlx::PgPool,
    workspace: &str,
    parameters: crate::rippling::rules::Parameters,
) {
    use crate::rippling::{
        Config, Trigger, deadline, observe, store_run,
        test_support::{FakeRippling, settings_from, token_file},
    };
    let fake = FakeRippling::start().await;
    fake.only_encrypted();
    let (_directory, file) = token_file();
    let config = Config::fixture(workspace, fake.origin.clone(), file);
    let collected = observe(&config, &settings_from(&parameters), deadline()).await;
    let mut tx = pool.begin().await.unwrap();
    store_run(&mut tx, &config, Trigger::Scheduled, None, collected)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

/// The coverage a deployment that reads Rippling with `parameters` in test settings shows the
/// operator.
async fn rippling_coverage(
    pool: &sqlx::PgPool,
    operator: &str,
    workspace: &str,
    parameters: crate::rippling::rules::Parameters,
) -> Value {
    set_rippling_settings(pool, workspace, &parameters).await;
    let config = crate::rippling::Config::fixture(
        workspace,
        url::Url::parse("https://rest.ripplingapis.example").unwrap(),
        std::path::PathBuf::from("/run/secrets/rippling_token"),
    );
    let deployment = app(pool, None).layer(axum::Extension(config));
    let (status, view) = get(&deployment, ENDPOINT, operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    view
}

/// A Rippling run that read everything while a parameter was unset decided nothing, so it covers
/// no requirement: not while the parameter stays unset, and not once it is set either, until a
/// run made with both set has read the company.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_rippling_test_counts_only_from_a_run_made_with_both_parameters_set() {
    use crate::rippling::rules::{Parameters, Platform};
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(
        &pool,
        &app(&pool, None),
        &workspace,
        "operator",
        Role::Operator,
    )
    .await;
    let rule = crate::rippling::rules::RULE.id;
    let set = Parameters {
        platforms: Some(vec![Platform::Macos]),
        max_days_since_mdm_sync: Some(7),
    };
    let unsets = [
        Parameters::default(),
        Parameters {
            platforms: None,
            ..set.clone()
        },
        Parameters {
            platforms: Some(Vec::new()),
            ..set.clone()
        },
        Parameters {
            max_days_since_mdm_sync: None,
            ..set.clone()
        },
    ];
    // Each run read the company in full and was made with a parameter unset or no platform in scope.
    for unset in &unsets {
        run_rippling(&pool, &workspace, unset.clone()).await;
        for live in unsets.iter().chain([&set]) {
            let view = rippling_coverage(&pool, &operator, &workspace, live.clone()).await;
            assert_eq!(
                test_of(&view, "rippling", rule)["covers"],
                false,
                "a run made with {unset:?} counted with live settings {live:?}"
            );
        }
    }
    // The first run made with both parameters set counts, where both stay set.
    run_rippling(&pool, &workspace, set.clone()).await;
    let view = rippling_coverage(&pool, &operator, &workspace, set.clone()).await;
    assert_eq!(test_of(&view, "rippling", rule)["covers"], true);
    for unset in unsets {
        let view = rippling_coverage(&pool, &operator, &workspace, unset.clone()).await;
        assert_eq!(
            test_of(&view, "rippling", rule)["covers"],
            false,
            "{unset:?}"
        );
    }
}

/// The Rippling end-date test reads the workers, which no device parameter decides: a run that
/// read them in full counts for it whatever the device parameters, while the device test still
/// waits for a run made with both set.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_rippling_end_date_test_counts_whatever_the_device_parameters() {
    use crate::rippling::rules::{Parameters, Platform};
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(
        &pool,
        &app(&pool, None),
        &workspace,
        "operator",
        Role::Operator,
    )
    .await;
    let devices = crate::rippling::rules::RULE.id;
    let end_dates = crate::rippling::leavers::END_DATE_RULE.id;
    let set = Parameters {
        platforms: Some(vec![Platform::Macos]),
        max_days_since_mdm_sync: Some(7),
    };
    run_rippling(&pool, &workspace, Parameters::default()).await;
    for deployment in [Parameters::default(), set.clone()] {
        let view = rippling_coverage(&pool, &operator, &workspace, deployment.clone()).await;
        assert_eq!(
            test_of(&view, "rippling", end_dates)["covers"],
            true,
            "{deployment:?}"
        );
        assert_eq!(
            test_of(&view, "rippling", devices)["covers"],
            false,
            "{deployment:?}"
        );
    }
    run_rippling(&pool, &workspace, set.clone()).await;
    let view = rippling_coverage(&pool, &operator, &workspace, set).await;
    assert_eq!(test_of(&view, "rippling", end_dates)["covers"], true);
    assert_eq!(test_of(&view, "rippling", devices)["covers"], true);
}

/// The test catalog's entry for the Okta test as the list and the rule's own route serve it
/// for `deployment`.
async fn okta_catalog_entries(deployment: &axum::Router, operator: &str) -> [Value; 2] {
    let rule = crate::okta_connector::rules::RULE.id;
    let (status, catalog) = get(deployment, "/api/test-catalog", operator).await;
    assert_eq!(status, StatusCode::OK, "{catalog}");
    let listed = catalog["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["ruleId"] == rule)
        .cloned()
        .unwrap();
    let (status, detail) = get(deployment, &format!("/api/test-catalog/{rule}"), operator).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    [listed, detail["entry"].clone()]
}

/// An operator turned the Okta schedule on for `workspace`.
async fn schedule_okta(pool: &sqlx::PgPool, workspace: &str) {
    sqlx::query(
        "INSERT INTO okta_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
         VALUES ($1, 24, true, statement_timestamp(), 'operator')",
    )
    .bind(workspace)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn okta_is_not_set_up_where_the_deployment_does_not_configure_it_for_the_workspace() {
    const ORG: &str = "northwind.okta.example";
    let pool = database().await;
    let rule = crate::okta_connector::rules::RULE.id;
    let plain = app(&pool, None);
    // An earlier verified run with a complete result and a schedule that is on.
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &plain, &workspace, "operator", Role::Operator).await;
    record_health(&pool, &workspace, Provider::Okta, HealthState::Verified).await;
    record_okta_result(&pool, &workspace, ORG).await;
    schedule_okta(&pool, &workspace).await;

    // The deployment dropped its Okta settings, or gave them to another workspace, without
    // anyone disconnecting the connector.
    let another = access::random_token().unwrap();
    let reassigned = okta_deployment(&pool, &another, ORG);
    for deployment in [&plain, &reassigned] {
        let (status, view) = get(deployment, ENDPOINT, &operator).await;
        assert_eq!(status, StatusCode::OK, "{view}");
        assert_eq!(connector(&view, "okta")["state"], "not_set_up");
        assert_eq!(test_of(&view, "okta", rule)["covers"], false);
        // No result of the earlier org stands for a deployment that reads none.
        assert_eq!(connector(&view, "okta")["lastCompleteRunAt"], Value::Null);
        assert_eq!(
            test_of(&view, "okta", rule)["lastCompleteRunAt"],
            Value::Null
        );
        for entry in okta_catalog_entries(deployment, &operator).await {
            assert_eq!(entry["connectorHealth"], "not_configured");
            assert_eq!(entry["cadence"], json!({"kind": "on_request"}));
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn okta_is_configured_with_its_schedule_before_the_first_run() {
    const ORG: &str = "northwind.okta.example";
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let deployment = okta_deployment(&pool, &workspace, ORG);
    let operator = sign_in(&pool, &deployment, &workspace, "operator", Role::Operator).await;
    // The operator turned the schedule on; nothing has run yet.
    schedule_okta(&pool, &workspace).await;

    for entry in okta_catalog_entries(&deployment, &operator).await {
        assert_eq!(entry["connectorHealth"], "configured");
        assert_eq!(
            entry["cadence"],
            json!({"kind": "scheduled", "intervalHours": 24})
        );
    }
    let (status, view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(connector(&view, "okta")["state"], "never_run");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn no_aws_test_counts_where_the_deployment_does_not_configure_aws_for_the_workspace() {
    const ACCOUNT: &str = "111122223333";
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(
        &pool,
        &app(&pool, None),
        &workspace,
        "operator",
        Role::Operator,
    )
    .await;
    record_health(&pool, &workspace, Provider::Aws, HealthState::Verified).await;
    let (guardduty, root) = (CATALOG_GUARDDUTY.rule, CATALOG_ROOT_MFA.rule);
    for rule in [guardduty, root] {
        record_aws_result(&pool, &workspace, rule, ACCOUNT, Coverage::complete()).await;
    }

    // Configured for this workspace, its recorded health and complete results count.
    let view = aws_coverage(&pool, &operator, &workspace, ACCOUNT).await;
    assert_eq!(connector(&view, "aws")["state"], "healthy");
    for rule in [guardduty, root] {
        assert_eq!(test_of(&view, "aws", rule.id)["covers"], true);
    }

    // The deployment configures no AWS account, or one for another workspace: the health and
    // results this workspace recorded earlier do not make it connected or count.
    let (status, unconfigured) = get(&app(&pool, None), ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{unconfigured}");
    let elsewhere = aws_coverage(&pool, &operator, "another-workspace", ACCOUNT).await;
    for view in [unconfigured, elsewhere] {
        assert_eq!(connector(&view, "aws")["state"], "not_set_up");
        for rule in [guardduty, root] {
            assert_eq!(test_of(&view, "aws", rule.id)["covers"], false);
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_configured_aws_workspace_that_never_ran_has_never_run_and_counts_no_test() {
    const ACCOUNT: &str = "111122223333";
    let pool = database().await;
    for scheduled in [false, true] {
        let workspace = access::random_token().unwrap();
        let deployment = aws_deployment(&pool, &workspace, ACCOUNT);
        let operator = sign_in(&pool, &deployment, &workspace, "operator", Role::Operator).await;
        // No run or verification has recorded AWS health for this workspace.
        if scheduled {
            let (status, saved) = post(
                &deployment,
                "/api/connectors/aws/schedule",
                &operator,
                json!({
                    "workspaceId": workspace, "memberId": "operator",
                    "intervalHours": 24, "enabled": true
                }),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{saved}");
        }

        let (status, view) = get(&deployment, ENDPOINT, &operator).await;
        assert_eq!(status, StatusCode::OK, "{view}");
        assert_eq!(connector(&view, "aws")["state"], "never_run", "{view}");
        let tests = connector(&view, "aws")["tests"].as_array().unwrap();
        assert!(!tests.is_empty());
        for test in tests {
            assert_eq!(test["covers"], false, "{test}");
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_connector_whose_first_run_read_part_of_its_scope_has_not_run_and_keeps_the_reason() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2, true).await;
    adopt_starter_set(&app, &operator, &workspace, &[SOC2]).await;
    configure_google(&pool, &workspace).await;
    record_google(
        &pool,
        &workspace,
        "2026-11-20T10:00:00Z",
        Some(SourceError::ScopeDenied),
    )
    .await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    let test = test_of(&view, "google_workspace", GOOGLE);
    assert_eq!(connector(&view, "google_workspace")["state"], "never_run");
    assert_eq!(test["covers"], false);
    assert_eq!(test["lastCompleteRunAt"], Value::Null);
    assert_eq!(test["partialReasons"], json!(["missing_permission"]));
    assert_eq!(framework(&view, SOC2.0)["covered"], 0);
}

/// A GitHub schedule set for `repository` in the installation `installation`.
async fn schedule_github_in(
    pool: &sqlx::PgPool,
    workspace: &str,
    installation: i64,
    repository: i64,
) {
    sqlx::query(
        "INSERT INTO github_check_schedules
             (workspace_id, installation_id, repository_id, start_at, interval_hours, enabled, next_due_at)
         VALUES ($1, $2::bigint, $3::bigint, '2026-11-01T00:00:00Z', 24, true, '2026-11-02T00:00:00Z')",
    )
    .bind(workspace)
    .bind(installation)
    .bind(repository)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_github_organization_test_counts_by_the_organizations_account_and_not_by_repository() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    schedule_github(&pool, &workspace).await;
    select_repositories(&pool, &workspace, &[77]).await;
    record_health(&pool, &workspace, Provider::Github, HealthState::Verified).await;

    // The repository test read repository 77 whole. The organization test's complete result was
    // recorded before installations were recorded with it: nothing says which installation read
    // it, so it counts for none.
    record_target_result(
        &pool,
        &workspace,
        BRANCH_PROTECTED,
        "77",
        Coverage::complete(),
    )
    .await;
    record_target_result(
        &pool,
        &workspace,
        ORGANIZATION_TWO_FACTOR,
        ORGANIZATION_ACCOUNT,
        Coverage::complete(),
    )
    .await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    let organization = test_of(&view, "github", ORGANIZATION_TWO_FACTOR.id);
    assert_eq!(organization["covers"], false, "{organization}");
    assert_eq!(organization["lastCompleteRunAt"], Value::Null);

    // The next run reads the organization whole through the connection's installation: its
    // target is the account's ID, which is no repository's.
    record_organization_result(
        &pool,
        &workspace,
        CONNECTED_INSTALLATION,
        Coverage::complete(),
    )
    .await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    assert_eq!(
        test_of(&view, "github", BRANCH_PROTECTED.id)["covers"],
        true
    );
    let organization = test_of(&view, "github", ORGANIZATION_TWO_FACTOR.id);
    assert_eq!(organization["covers"], true, "{organization}");
    assert_eq!(organization["partialReasons"], json!([]));

    // The organization's next read lacked a permission: it stops counting and says why, and the
    // repository test is unaffected.
    record_organization_result(
        &pool,
        &workspace,
        CONNECTED_INSTALLATION,
        Coverage::interrupted(false, CoverageReason::MissingPermission),
    )
    .await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    let organization = test_of(&view, "github", ORGANIZATION_TWO_FACTOR.id);
    assert_eq!(organization["covers"], false, "{organization}");
    assert_eq!(
        organization["partialReasons"],
        json!(["missing_permission"])
    );
    assert!(organization["lastCompleteRunAt"].is_string());
    assert_eq!(
        test_of(&view, "github", BRANCH_PROTECTED.id)["covers"],
        true
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn github_settings_tests_count_the_selected_repositories_whether_or_not_a_schedule_is_set() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    // Repositories selected and the settings tests run on them; no schedule was ever saved.
    select_repositories(&pool, &workspace, &[77, 78]).await;
    record_health(&pool, &workspace, Provider::Github, HealthState::Verified).await;
    for repository in ["77", "78"] {
        record_target_result(
            &pool,
            &workspace,
            BRANCH_PROTECTED,
            repository,
            Coverage::complete(),
        )
        .await;
    }
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    let test = test_of(&view, "github", BRANCH_PROTECTED.id);
    assert_eq!(connector(&view, "github")["state"], "healthy");
    assert_eq!(test["covers"], true, "{test}");
    assert!(test["lastCompleteRunAt"].is_string());

    // One repository's next read was rate limited: the test says why and stops counting.
    record_target_result(
        &pool,
        &workspace,
        BRANCH_PROTECTED,
        "78",
        Coverage::interrupted(true, CoverageReason::RateLimit),
    )
    .await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    let test = test_of(&view, "github", BRANCH_PROTECTED.id);
    assert_eq!(test["covers"], false, "{test}");
    assert_eq!(test["partialReasons"], json!(["rate_limit"]));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn github_coverage_follows_the_installation_the_deployment_is_connected_to_now() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    // The schedule and a rate limited result still belong to installation 5; the deployment now
    // connects installation 2 (the test connection's), where repository 77 was read whole.
    schedule_github_in(&pool, &workspace, 5, 70).await;
    select_repositories_in(&pool, &workspace, 5, &[70]).await;
    select_repositories_in(&pool, &workspace, 2, &[77]).await;
    record_health(&pool, &workspace, Provider::Github, HealthState::Verified).await;
    record_target_result(
        &pool,
        &workspace,
        BRANCH_PROTECTED,
        "70",
        Coverage::interrupted(true, CoverageReason::RateLimit),
    )
    .await;
    record_target_result(
        &pool,
        &workspace,
        BRANCH_PROTECTED,
        "77",
        Coverage::complete(),
    )
    .await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    let test = test_of(&view, "github", BRANCH_PROTECTED.id);
    assert_eq!(test["covers"], true, "{test}");
    assert_eq!(test["partialReasons"], json!([]));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_github_test_does_not_count_while_a_selected_repository_has_no_result() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    schedule_github(&pool, &workspace).await;
    select_repositories(&pool, &workspace, &[77]).await;
    record_health(&pool, &workspace, Provider::Github, HealthState::Verified).await;
    record_target_result(
        &pool,
        &workspace,
        BRANCH_PROTECTED,
        "77",
        Coverage::complete(),
    )
    .await;
    repository_run(&pool, &workspace, 1, 77, "2026-11-20T09:05:00Z", None).await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    assert_eq!(
        test_of(&view, "github", BRANCH_PROTECTED.id)["covers"],
        true
    );
    assert_eq!(test_of(&view, "github", GITHUB)["covers"], true);

    // An operator selects a second repository; no test has run on it yet, so neither the
    // settings test nor the pull request test counts, and neither names a reason.
    select_repositories(&pool, &workspace, &[78]).await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    for rule in [BRANCH_PROTECTED.id, GITHUB] {
        let test = test_of(&view, "github", rule);
        assert_eq!(test["covers"], false, "{rule}: {test}");
        assert_eq!(test["partialReasons"], json!([]), "{rule}");
        assert!(test["lastCompleteRunAt"].is_string(), "{rule}");
    }

    // Once the tests have read it too, they count again.
    record_target_result(
        &pool,
        &workspace,
        BRANCH_PROTECTED,
        "78",
        Coverage::complete(),
    )
    .await;
    repository_run(&pool, &workspace, 2, 78, "2026-11-21T09:05:00Z", None).await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    for rule in [BRANCH_PROTECTED.id, GITHUB] {
        assert_eq!(test_of(&view, "github", rule)["covers"], true, "{rule}");
    }
}

/// One Slack test result of the Slack workspace `team`.
async fn record_slack_team(pool: &sqlx::PgPool, workspace: &str, team: &str, coverage: Coverage) {
    record_target_result(
        pool,
        workspace,
        slack_rules::ADMINS_TWO_FACTOR,
        team,
        coverage,
    )
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_slack_test_counts_only_the_workspace_the_connection_reads_now() {
    const OLD_TEAM: &str = "T0OLDTEAM";
    const NEW_TEAM: &str = "T0NEWTEAM";
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, None);
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    record_health(&pool, &workspace, Provider::Slack, HealthState::Verified).await;
    let admins = slack_rules::ADMINS_TWO_FACTOR.id;

    // The old workspace's last run was rate limited.
    record_slack_team(
        &pool,
        &workspace,
        OLD_TEAM,
        Coverage::interrupted(true, CoverageReason::RateLimit),
    )
    .await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    assert_eq!(test_of(&view, "slack", admins)["covers"], false);

    // The operator reconnected Slack to another workspace, which a run read whole: the old
    // workspace's partial result no longer holds the test back.
    sqlx::query(
        "INSERT INTO slack_connections
             (workspace_id, team_id, read_team_id, team_name, plan, sealed_token, granted_scopes,
              interval_hours, enterprise_install, sso_enforces_mfa, next_due_at,
              connected_by_member_id)
         VALUES ($1, $2, $2, 'Northwind', 'not_enterprise', convert_to('sealed', 'UTF8'), '{}', 24, false, false,
                 statement_timestamp(), 'operator')",
    )
    .bind(&workspace)
    .bind(NEW_TEAM)
    .execute(&pool)
    .await
    .unwrap();
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    let test = test_of(&view, "slack", admins);
    assert_eq!(test["covers"], false, "{test}");
    assert_eq!(test["partialReasons"], json!([]));
    record_slack_team(&pool, &workspace, NEW_TEAM, Coverage::complete()).await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    let test = test_of(&view, "slack", admins);
    assert_eq!(test["covers"], true, "{test}");
    assert_eq!(test["partialReasons"], json!([]));
}

/// One Google Workspace result of the customer `customer`; with `error`, the run read one of
/// the two selected accounts.
async fn record_google_customer(
    pool: &sqlx::PgPool,
    workspace: &str,
    customer: &str,
    error: Option<SourceError>,
) {
    let observations = ["201", "202"].map(|id| AccountObservation {
        user_id: id.into(),
        customer_id: customer.into(),
        super_admin: true,
        suspended: false,
        archived: false,
        enrolled: true,
        enforced: true,
        primary_email: None,
        name: None,
    });
    let scope = Scope::new(customer.into(), vec!["201".into(), "202".into()]).unwrap();
    let read = if error.is_some() { 1 } else { 2 };
    let now = Utc::now();
    let result =
        crate::connector_contract::google::result(&scope, now, now, &observations[..read], error);
    let mut tx = pool.begin().await.unwrap();
    checks::record(&mut tx, workspace, &result).await.unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_google_workspace_test_counts_only_the_customer_the_deployment_reads_now() {
    const OLD_CUSTOMER: &str = "C00oldcust";
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let setup = app(&pool, None);
    let operator = sign_in(&pool, &setup, &workspace, "operator", Role::Operator).await;
    // The deployment's customer is the one the fixture configures.
    let config =
        google_routes::Config::fixture(workspace.clone(), "/run/secrets/google_client_secret");
    let customer = config.customer().to_owned();
    let app = setup.layer(axum::Extension(config));
    record_health(
        &pool,
        &workspace,
        Provider::GoogleWorkspace,
        HealthState::Verified,
    )
    .await;

    // The old customer's last read was denied part-way.
    record_google_customer(
        &pool,
        &workspace,
        OLD_CUSTOMER,
        Some(SourceError::ScopeDenied),
    )
    .await;
    record_google_customer(&pool, &workspace, &customer, None).await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    let test = test_of(&view, "google_workspace", GOOGLE);
    assert_eq!(test["covers"], true, "{test}");
    assert_eq!(test["partialReasons"], json!([]));

    // The configured customer's own next read was denied: that does count against the test.
    record_google_customer(&pool, &workspace, &customer, Some(SourceError::ScopeDenied)).await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    let test = test_of(&view, "google_workspace", GOOGLE);
    assert_eq!(test["covers"], false, "{test}");
    assert_eq!(test["partialReasons"], json!(["missing_permission"]));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn platform_connectors_are_gated_by_deployment_config_across_views() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let base_app = app(&pool, None);
    let operator = sign_in(&pool, &base_app, &workspace, "operator", Role::Operator).await;

    let dir = tempfile::tempdir().unwrap();
    let token_file = dir.path().join("token");
    std::fs::write(&token_file, "tok-gating-test\n").unwrap();
    let origin = url::Url::parse("http://127.0.0.1:9").unwrap();

    let providers = [
        (Provider::Heroku, "heroku", "target-heroku-1"),
        (Provider::Render, "render", "target-render-1"),
        (Provider::Digitalocean, "digitalocean", "target-do-1"),
        (Provider::MongodbAtlas, "mongodb_atlas", "target-atlas-1"),
    ];

    // Seed DB connection rows, enabled schedules, Verified health, and a complete check record for
    // one shipped rule of each provider.
    sqlx::query(
        "INSERT INTO heroku_connections
            (workspace_id, target_id, target_name, plan, sealed_token, connected_by_member_id)
         VALUES ($1, 'target-heroku-1', 'Heroku Org', 'teams', $2, 'operator')",
    )
    .bind(&workspace)
    .bind(b"sealed".as_slice())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO render_connections
            (workspace_id, target_id, target_name, plan, sealed_token, connected_by_member_id)
         VALUES ($1, 'target-render-1', 'Render Team', 'pro', $2, 'operator')",
    )
    .bind(&workspace)
    .bind(b"sealed".as_slice())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO digitalocean_connections
            (workspace_id, target_id, target_name, plan, sealed_token, connected_by_member_id)
         VALUES ($1, 'target-do-1', 'DO Team', 'standard', $2, 'operator')",
    )
    .bind(&workspace)
    .bind(b"sealed".as_slice())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO mongodb_atlas_connections
            (workspace_id, target_id, target_name, client_id, sealed_client_secret, connected_by_member_id)
         VALUES ($1, 'target-atlas-1', 'Atlas Org', 'sa-client', $2, 'operator')",
    )
    .bind(&workspace)
    .bind(b"sealed".as_slice())
    .execute(&pool)
    .await
    .unwrap();

    for table in [
        "heroku_check_schedules",
        "render_check_schedules",
        "digitalocean_check_schedules",
        "mongodb_atlas_check_schedules",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO {table}
                (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
             VALUES ($1, 24, true, statement_timestamp() + interval '1 day', 'operator')"
        )))
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    }

    let mut rule_ids = Vec::new();
    for (provider, _, target_id) in providers {
        record_health(&pool, &workspace, provider, HealthState::Verified).await;
        let rule = SHIPPED
            .iter()
            .find(|entry| entry.rule.provider == provider)
            .unwrap()
            .rule;
        rule_ids.push((provider.as_str(), rule.id));
        let now = at(10);
        let result = CheckResult::new(
            Collection {
                rule,
                target: Target {
                    id: target_id.to_owned(),
                    name: target_id.to_owned(),
                },
                run: CollectionRun {
                    requested_scope: vec![target_id.to_owned()],
                    window_from: None,
                    as_of: now,
                    collector_version: "test",
                    started_at: now,
                    finished_at: now,
                },
                coverage: Coverage::complete(),
            },
            Outcome::Passed,
            Vec::new(),
            "passed".to_owned(),
        );
        let mut tx = pool.begin().await.unwrap();
        checks::record(&mut tx, &workspace, &result).await.unwrap();
        tx.commit().await.unwrap();
    }

    let with_configs = |ws: &str| {
        app(&pool, None)
            .layer(axum::Extension(crate::heroku_connector::Config::fixture(
                ws,
                origin.clone(),
                token_file.clone(),
            )))
            .layer(axum::Extension(crate::render_connector::Config::fixture(
                ws,
                origin.clone(),
                token_file.clone(),
                None,
                None,
            )))
            .layer(axum::Extension(
                crate::digitalocean_connector::Config::fixture(
                    ws,
                    origin.clone(),
                    token_file.clone(),
                ),
            ))
            .layer(axum::Extension(
                crate::mongodb_atlas_connector::Config::fixture(
                    ws,
                    origin.clone(),
                    None,
                    None,
                    token_file.clone(),
                ),
            ))
    };

    // 1) Without deployment config (or bound to another workspace): all 4 read as not_configured
    // in test-catalog, connector-coverage (covers=false, Listed::Only(empty)), and setup-checklist.
    for router in [base_app, with_configs(&other_workspace)] {
        let (status, catalog) = get(&router, "/api/test-catalog", &operator).await;
        assert_eq!(status, StatusCode::OK);
        for (_, rule_id) in &rule_ids {
            let entry = catalog["entries"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["ruleId"] == *rule_id)
                .unwrap();
            assert_eq!(entry["connectorHealth"], "not_configured", "{entry}");
            assert_eq!(entry["state"], "disabled", "{entry}");
            assert_eq!(entry["cadence"], json!({ "kind": "on_request" }), "{entry}");
        }

        let (status, cov) = get(&router, ENDPOINT, &operator).await;
        assert_eq!(status, StatusCode::OK);
        for (provider, rule_id) in &rule_ids {
            let conn = cov["connectors"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["provider"] == *provider)
                .unwrap();
            assert_eq!(conn["state"], "not_set_up", "{conn}");
            let test = test_of(&cov, provider, rule_id);
            assert_eq!(test["covers"], false, "{test}");
        }

        let (status, checklist) = get(&router, "/api/workspace/setup-checklist", &operator).await;
        assert_eq!(status, StatusCode::OK);
        let systems_step = checklist["stages"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|stage| stage["steps"].as_array().unwrap())
            .find(|step| step["key"] == "connectors_working")
            .unwrap();
        assert_eq!(systems_step["counts"][0]["total"], 0, "{systems_step}");
    }

    // 2) With deployment config matching this workspace: all 4 read as active, scheduled, covering,
    // and counted in setup-checklist.
    let active_app = with_configs(&workspace);
    let (status, catalog) = get(&active_app, "/api/test-catalog", &operator).await;
    assert_eq!(status, StatusCode::OK);
    for (_, rule_id) in &rule_ids {
        let entry = catalog["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["ruleId"] == *rule_id)
            .unwrap();
        assert_eq!(entry["connectorHealth"], "verified", "{entry}");
        assert_eq!(
            entry["cadence"],
            json!({ "kind": "scheduled", "intervalHours": 24 }),
            "{entry}"
        );
    }

    let (status, cov) = get(&active_app, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK);
    for (provider, rule_id) in &rule_ids {
        let test = test_of(&cov, provider, rule_id);
        assert_eq!(test["covers"], true, "{test}");
    }

    let (status, checklist) = get(&active_app, "/api/workspace/setup-checklist", &operator).await;
    assert_eq!(status, StatusCode::OK);
    let systems_step = checklist["stages"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|stage| stage["steps"].as_array().unwrap())
        .find(|step| step["key"] == "connectors_working")
        .unwrap();
    assert_eq!(systems_step["counts"][0]["done"], 4, "{systems_step}");
    assert_eq!(systems_step["counts"][0]["total"], 4, "{systems_step}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn jumpcloud_disk_encryption_coverage_tracks_checkin_setting_and_preserves_other_checks() {
    use crate::jumpcloud_connector::{
        Config,
        rules::{
            ADMIN_MFA, DIRECTORY_INSIGHTS_ENABLED, DISK_ENCRYPTION, MAX_DAYS_SINCE_LAST_CHECKIN,
            USERS_MFA_CONFIGURED,
        },
        test_support::{FakeJumpCloud, ORG_ID, PROVIDER_ID, SYNTHETIC_API_KEY, write_key_file},
    };
    use open_compliance_connectors::test_settings::{
        self, Change as SettingChange, Value as SettingValue,
    };

    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let fake = FakeJumpCloud::start().await;
    let (_dir, key_file) = write_key_file(SYNTHETIC_API_KEY);
    let config = Config::fixture(
        &workspace,
        fake.origin.clone(),
        fake.insights_origin.clone(),
        key_file,
    );
    let deployment = app(&pool, None).layer(axum::Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "operator", Role::Operator).await;

    let (status, connected) = post(
        &deployment,
        "/api/connectors/jumpcloud/connect",
        &operator,
        json!({ "orgId": ORG_ID, "providerId": PROVIDER_ID }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{connected}");

    // 1. Run with max_days_since_last_checkin unset -> disk-encryption covers = false while the
    //    existing JumpCloud identity checks cover cleanly.
    let (status, ran_unset) = post(
        &deployment,
        "/api/connectors/jumpcloud/runs",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ran_unset}");
    let (status, view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(
        test_of(&view, "jumpcloud", DISK_ENCRYPTION.id)["covers"],
        false
    );
    for rule_id in [
        ADMIN_MFA.id,
        USERS_MFA_CONFIGURED.id,
        DIRECTORY_INSIGHTS_ENABLED.id,
    ] {
        assert_eq!(
            test_of(&view, "jumpcloud", rule_id)["covers"],
            true,
            "{rule_id} must remain covered"
        );
    }

    // 2. Set max_days_since_last_checkin = 7: before re-running, latest run is still undecided so
    //    disk-encryption stays covers = false; after re-running, covers flips to true.
    {
        let mut tx = pool.begin().await.unwrap();
        test_settings::change(
            &mut tx,
            &workspace,
            DISK_ENCRYPTION.id,
            &MAX_DAYS_SINCE_LAST_CHECKIN,
            SettingChange::Operator {
                value: SettingValue::Days { days: 7 },
            },
            "operator",
        )
        .await
        .unwrap()
        .unwrap();
        tx.commit().await.unwrap();
    }
    let (status, before_rerun) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{before_rerun}");
    assert_eq!(
        test_of(&before_rerun, "jumpcloud", DISK_ENCRYPTION.id)["covers"],
        false,
        "setting parameter without re-running must not mark an undecided run as covering"
    );

    let (status, ran_set) = post(
        &deployment,
        "/api/connectors/jumpcloud/runs",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ran_set}");
    let (status, covered_view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{covered_view}");
    let covered_entry = test_of(&covered_view, "jumpcloud", DISK_ENCRYPTION.id);
    assert_eq!(covered_entry["covers"], true, "{covered_entry}");
    let last_complete = covered_entry["lastCompleteRunAt"]
        .as_str()
        .expect("complete disk-encryption run must record lastCompleteRunAt")
        .to_owned();

    // 3. Clear max_days_since_last_checkin without re-running -> covers flips immediately to false
    //    while preserving lastCompleteRunAt and leaving the other JumpCloud checks untouched.
    {
        let mut tx = pool.begin().await.unwrap();
        test_settings::change(
            &mut tx,
            &workspace,
            DISK_ENCRYPTION.id,
            &MAX_DAYS_SINCE_LAST_CHECKIN,
            SettingChange::Cleared,
            "operator",
        )
        .await
        .unwrap()
        .unwrap();
        tx.commit().await.unwrap();
    }
    let (status, after_clear) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{after_clear}");
    let cleared_entry = test_of(&after_clear, "jumpcloud", DISK_ENCRYPTION.id);
    assert_eq!(cleared_entry["covers"], false, "{cleared_entry}");
    assert_eq!(
        cleared_entry["lastCompleteRunAt"], last_complete,
        "clearing setting must preserve lastCompleteRunAt"
    );
    for rule_id in [
        ADMIN_MFA.id,
        USERS_MFA_CONFIGURED.id,
        DIRECTORY_INSIGHTS_ENABLED.id,
    ] {
        assert_eq!(
            test_of(&after_clear, "jumpcloud", rule_id)["covers"],
            true,
            "{rule_id} must remain covered after clearing disk-encryption setting"
        );
    }
}
