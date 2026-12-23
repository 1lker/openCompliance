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
    let config = aws_connector::Config::from_settings(|key| values.get(key).cloned(), false)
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

    // A control the root user test evidences, mapped to a requirement.
    let deployment = aws_deployment(&pool, &workspace, OLD_ACCOUNT);
    let (status, created) = post(
        &deployment,
        "/api/controls",
        &operator,
        frameworks::control_definition(
            &workspace,
            "root-mfa",
            "The root user signs in with a second factor",
            json!({"evidenceCadence": "continuous_automated", "automatedRule": root.version}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let control = created["control"]["id"].as_str().unwrap().to_owned();
    let (status, imported) = post(
        &deployment,
        "/api/framework-packs/imports",
        &operator,
        json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "import",
            "format": "json",
            "content": include_str!("../../../framework-packs/aicpa-soc2-security-2017.json")
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let pack = format!("custom/{}/{}", SOC2.0, SOC2.1);
    frameworks::map_control(&deployment, &operator, &workspace, &pack, "CC6.1", &control).await;
    let judged = async || {
        let (_, controls) = get(&deployment, "/api/controls", &operator).await;
        let health = controls["controls"][0]["health"].clone();
        let path = format!("/api/framework-packs/{pack}/readiness");
        let (status, readiness) = get(&deployment, &path, &operator).await;
        assert_eq!(status, StatusCode::OK, "{readiness}");
        (
            health["state"].clone(),
            readiness["readiness"]["figure"]["met"].clone(),
        )
    };
    assert_eq!(judged().await, (json!("current"), json!(1)));
    let auditor = sign_in(&pool, &deployment, &workspace, "auditor", Role::Reviewer).await;
    let shared: String = sqlx::query_scalar(
        "SELECT check_id FROM connector_check_records
         WHERE workspace_id = $1 AND rule_id = $2 AND target_id = $3",
    )
    .bind(&workspace)
    .bind(root.id)
    .bind(OLD_ACCOUNT)
    .fetch_one(&pool)
    .await
    .unwrap();
    select_for_reviewer(&pool, &workspace, "auditor", &shared).await;
    let audited = async || {
        let (_, catalog) = get(&deployment, "/api/test-catalog", &auditor).await;
        let path = format!("/api/test-catalog/{}", root.id);
        let (_, detail) = get(&deployment, &path, &auditor).await;
        assert!(!format!("{catalog}{detail}").contains(NEW_ACCOUNT));
        assert_eq!(catalog["entries"][0]["scopes"], detail["entry"]["scopes"]);
        let scopes = detail["entry"]["scopes"].as_array().unwrap();
        scopes
            .iter()
            .map(|scope| scope["result"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(audited().await, ["passed"]);

    // An account connected after the results is read by none of them, so neither the control nor
    // the requirement stands on the account that was read.
    sqlx::query(
        "INSERT INTO aws_accounts
             (workspace_id, account_id, name, role_arn, external_id, added_by_member_id)
         VALUES ($1, $2, 'Production',
                 'arn:aws:iam::444455556666:role/OpenComplianceRead', 'synthetic-id', 'operator')",
    )
    .bind(&workspace)
    .bind(NEW_ACCOUNT)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(judged().await, (json!("check_insufficient"), json!(0)));
    // The auditor, who is shared only the account that passed, is not told a pass either.
    assert_eq!(audited().await, ["passed", "insufficient_evidence"]);
    let view = aws_coverage(&pool, &operator, &workspace, OLD_ACCOUNT).await;
    assert_eq!(test(&view, root)["covers"], false);
    assert_eq!(test(&view, root)["unreadScopes"][0]["hasRun"], false);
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
