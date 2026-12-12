use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn code_host_connectors_resolve_scopes_including_repo_less_ado_projects_and_require_config() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let bb_token_file = dir.path().join("bb-token");
    let gl_token_file = dir.path().join("gl-token");
    std::fs::write(&bb_token_file, "bb-coverage-token\n").unwrap();
    std::fs::write(&gl_token_file, "glpat-coverage-token\n").unwrap();

    let policy = access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let enc = || {
        Ok(Some(
            open_compliance_core::server_secret::EncryptionSecret::from_bytes(&[7u8; 32]),
        ))
    };
    let no_enc = || Ok(None);
    let ado_entries = [
        ("OPEN_COMPLIANCE_AZURE_DEVOPS_WORKSPACE", workspace.as_str()),
        ("OPEN_COMPLIANCE_AZURE_DEVOPS_MANAGED_IDENTITY", "true"),
    ];
    let bb_entries = [
        ("OPEN_COMPLIANCE_BITBUCKET_WORKSPACE", workspace.as_str()),
        (
            "OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE",
            bb_token_file.to_str().unwrap(),
        ),
    ];
    let gl_entries = [
        ("OPEN_COMPLIANCE_GITLAB_WORKSPACE", workspace.as_str()),
        (
            "OPEN_COMPLIANCE_GITLAB_TOKEN_FILE",
            gl_token_file.to_str().unwrap(),
        ),
    ];
    let find = |entries: &[(&str, &str)]| {
        let owned: Vec<(String, String)> = entries
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |key: &str| {
            owned
                .iter()
                .find_map(|(k, v)| (k == key).then(|| v.clone()))
        }
    };
    let ado_config =
        crate::azure_devops::Config::load_with(&policy, true, &find(&ado_entries), no_enc)
            .unwrap()
            .unwrap();
    let bb_config = crate::bitbucket::Config::load_with(&policy, true, &find(&bb_entries), enc)
        .unwrap()
        .unwrap();
    let gl_config = crate::gitlab::Config::load_with(&policy, true, &find(&gl_entries), enc)
        .unwrap()
        .unwrap();

    let plain = app(&pool, None);
    let configured = app(&pool, None)
        .layer(axum::Extension(ado_config))
        .layer(axum::Extension(bb_config))
        .layer(axum::Extension(gl_config));
    let operator = sign_in(&pool, &plain, &workspace, "operator", Role::Operator).await;

    let rule_by_id = |id: &str| {
        SHIPPED
            .iter()
            .find(|entry| entry.rule.id == id)
            .unwrap_or_else(|| panic!("missing shipped rule {id}"))
            .rule
    };

    // Seed Azure DevOps: one repo-bearing project (proj-git) and one repo-less project (proj-boards).
    sqlx::query(
        "INSERT INTO azure_devops_connections
             (workspace_id, organization, auth_kind, interval_hours, schedule_enabled, connected_by_member_id)
         VALUES ($1, 'northwind-org', 'entra_managed_identity', 24, true, 'operator')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO azure_devops_projects (workspace_id, project_id, name, visibility, state, accessible)
         VALUES ($1, 'proj-git', 'Git Project', 'private', 'wellFormed', true),
                ($1, 'proj-boards', 'Boards Only', 'public', 'wellFormed', true)",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO azure_devops_repositories
             (workspace_id, repository_id, project_id, project_name, name, accessible, decision)
         VALUES ($1, 'repo-1', 'proj-git', 'Git Project', 'api', true, 'selected'),
                ($1, 'repo-2', 'proj-git', 'Git Project', 'sandbox', true, 'out_of_scope')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    record_health(
        &pool,
        &workspace,
        Provider::AzureDevops,
        HealthState::Verified,
    )
    .await;
    record_target_result(
        &pool,
        &workspace,
        rule_by_id("ado-auditing-on"),
        "northwind-org",
        Coverage::complete(),
    )
    .await;
    record_target_result(
        &pool,
        &workspace,
        rule_by_id("ado-merged-pr-approved"),
        "repo-1",
        Coverage::complete(),
    )
    .await;
    record_target_result(
        &pool,
        &workspace,
        rule_by_id("ado-public-projects-approved"),
        "proj-git",
        Coverage::complete(),
    )
    .await;

    // Seed Bitbucket Cloud: one selected repo (with nullable is_private = NULL) and one out of scope.
    sqlx::query(
        "INSERT INTO bitbucket_connections
             (workspace_id, bb_workspace, sealed_token, interval_hours, schedule_enabled, connected_by_member_id)
         VALUES ($1, 'northwind-bb', $2, 24, true, 'operator')",
    )
    .bind(&workspace)
    .bind(b"sealed-fixture".as_slice())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO bitbucket_repositories
             (workspace_id, repository_uuid, slug, full_name, is_private, accessible, decision)
         VALUES ($1, '{repo-1}', 'core', 'northwind-bb/core', NULL, true, 'selected'),
                ($1, '{repo-2}', 'docs', 'northwind-bb/docs', true, true, 'out_of_scope')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    record_health(
        &pool,
        &workspace,
        Provider::Bitbucket,
        HealthState::Verified,
    )
    .await;
    record_target_result(
        &pool,
        &workspace,
        rule_by_id("bitbucket-workspace-admins-approved"),
        "northwind-bb",
        Coverage::complete(),
    )
    .await;
    record_target_result(
        &pool,
        &workspace,
        rule_by_id("bitbucket-merged-pr-approved"),
        "{repo-1}",
        Coverage::complete(),
    )
    .await;

    // Seed GitLab: one selected project (101) and one out of scope (102).
    sqlx::query(
        "INSERT INTO gitlab_connections
             (workspace_id, base_url, sealed_token, interval_hours, schedule_enabled, connected_by_member_id)
         VALUES ($1, 'https://gitlab.example', $2, 24, true, 'operator')",
    )
    .bind(&workspace)
    .bind(b"sealed-fixture".as_slice())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO gitlab_projects
             (workspace_id, project_id, path_with_namespace, accessible, decision)
         VALUES ($1, 101, 'northwind/api', true, 'selected'),
                ($1, 102, 'northwind/sandbox', true, 'out_of_scope')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    record_health(&pool, &workspace, Provider::Gitlab, HealthState::Verified).await;
    record_target_result(
        &pool,
        &workspace,
        rule_by_id("gitlab-merged-mr-approved"),
        "101",
        Coverage::complete(),
    )
    .await;

    // With deployment configs mounted: org/repo/project scopes resolve accurately, and repo-less
    // project proj-boards holds ado-public-projects-approved back until it also has a result.
    let (status, view) = get(&configured, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(connector(&view, "azure_devops")["state"], "healthy");
    assert_eq!(
        test_of(&view, "azure_devops", "ado-auditing-on")["covers"],
        true
    );
    assert_eq!(
        test_of(&view, "azure_devops", "ado-merged-pr-approved")["covers"],
        true
    );
    let ado_public = test_of(&view, "azure_devops", "ado-public-projects-approved");
    assert_eq!(
        ado_public["covers"], false,
        "repo-less project proj-boards must be part of ado_projects scope"
    );
    assert_eq!(
        ado_public["unreadScopes"],
        json!([{
            "targetId": "proj-boards",
            "targetName": "Boards Only",
            "kind": "project",
            "hasRun": false,
            "reasons": [],
            "runReason": null,
        }]),
        "{ado_public}"
    );
    assert_eq!(connector(&view, "bitbucket")["state"], "healthy");
    assert_eq!(
        test_of(&view, "bitbucket", "bitbucket-workspace-admins-approved")["covers"],
        true
    );
    assert_eq!(
        test_of(&view, "bitbucket", "bitbucket-merged-pr-approved")["covers"],
        true
    );
    assert_eq!(connector(&view, "gitlab")["state"], "healthy");
    assert_eq!(
        test_of(&view, "gitlab", "gitlab-merged-mr-approved")["covers"],
        true
    );

    // Once repo-less proj-boards also has a complete result, ado-public-projects-approved covers.
    record_target_result(
        &pool,
        &workspace,
        rule_by_id("ado-public-projects-approved"),
        "proj-boards",
        Coverage::complete(),
    )
    .await;
    let (status, view) = get(&configured, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    let ado_public = test_of(&view, "azure_devops", "ado-public-projects-approved");
    assert_eq!(ado_public["covers"], true);
    assert_eq!(ado_public["unreadScopes"], json!([]));

    // Without deployment configs mounted (e.g. secret file removed on restart), all three views
    // report not_set_up / not_configured rather than stale green coverage.
    let (status, unconfigured_view) = get(&plain, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{unconfigured_view}");
    for (provider, rule) in [
        ("azure_devops", "ado-auditing-on"),
        ("bitbucket", "bitbucket-merged-pr-approved"),
        ("gitlab", "gitlab-merged-mr-approved"),
    ] {
        assert_eq!(
            connector(&unconfigured_view, provider)["state"],
            "not_set_up",
            "{provider}"
        );
        assert_eq!(
            test_of(&unconfigured_view, provider, rule)["covers"],
            false,
            "{provider}/{rule}"
        );
    }
    let (status, catalog) = get(&plain, "/api/test-catalog", &operator).await;
    assert_eq!(status, StatusCode::OK, "{catalog}");
    for rule in [
        "ado-auditing-on",
        "bitbucket-merged-pr-approved",
        "gitlab-merged-mr-approved",
    ] {
        let entry = catalog["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["ruleId"] == rule)
            .unwrap_or_else(|| panic!("missing rule {rule}"));
        assert_eq!(entry["connectorHealth"], "not_configured", "{rule}");
        assert_eq!(entry["cadence"], json!({"kind": "on_request"}), "{rule}");
    }
    let (status, inv) = get(&plain, "/api/connectors/inventory", &operator).await;
    assert_eq!(status, StatusCode::OK, "{inv}");
    let listed: Vec<&str> = inv["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["provider"].as_str())
        .collect();
    assert!(!listed.contains(&"azure_devops"));
    assert!(!listed.contains(&"bitbucket"));
    assert!(!listed.contains(&"gitlab"));
    let (status, checklist_plain) = get(&plain, "/api/workspace/setup-checklist", &operator).await;
    assert_eq!(status, StatusCode::OK, "{checklist_plain}");
    let (status, checklist_cfg) =
        get(&configured, "/api/workspace/setup-checklist", &operator).await;
    assert_eq!(status, StatusCode::OK, "{checklist_cfg}");
    let connectors_done = |checklist: &Value| -> (i64, i64) {
        let count = &checklist["stages"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|stage| stage["steps"].as_array().unwrap().iter())
            .find(|step| step["key"] == "connectors_working")
            .unwrap()["counts"][0];
        (
            count["done"].as_i64().unwrap(),
            count["total"].as_i64().unwrap(),
        )
    };
    assert_eq!(
        connectors_done(&checklist_plain),
        (0, 0),
        "{checklist_plain}"
    );
    assert_eq!(connectors_done(&checklist_cfg), (3, 3), "{checklist_cfg}");
}

/// One result of `rule` for `target_id` with an explicit human-readable `target_name`.
async fn record_named_target_result(
    pool: &sqlx::PgPool,
    workspace: &str,
    rule: RuleIdentity,
    target_id: &str,
    target_name: &str,
    coverage: Coverage,
) {
    let now = Utc::now();
    let result = CheckResult::new(
        Collection {
            rule,
            target: Target {
                id: target_id.to_owned(),
                name: target_name.to_owned(),
            },
            run: CollectionRun {
                requested_scope: vec![target_id.to_owned()],
                window_from: None,
                as_of: now,
                collector_version: "coverage-test@1",
                started_at: now,
                finished_at: now,
            },
            coverage,
        },
        Outcome::Passed,
        Vec::new(),
        format!("{} for {target_name}.", rule.title),
    );
    let mut tx = pool.begin().await.unwrap();
    checks::record(&mut tx, workspace, &result).await.unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn unread_scopes_name_only_unread_configured_scopes_across_scope_kinds_and_exclude_deconfigured()
 {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let base_app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &base_app, &workspace, "operator", Role::Operator).await;

    let rule_by_id = |id: &str| {
        SHIPPED
            .iter()
            .find(|entry| entry.rule.id == id)
            .unwrap_or_else(|| panic!("missing shipped rule {id}"))
            .rule
    };
    let azure_rule = crate::azure::rules::STORAGE_SECURE_TRANSFER;
    let gcp_rule = SHIPPED
        .iter()
        .find(|entry| entry.rule.provider == Provider::GoogleCloud)
        .unwrap()
        .rule;
    let dmarc_rule = rule_by_id("email-domain-dmarc-record-published");

    let azure_config = |subscriptions: &[&str]| {
        std::sync::Arc::new(crate::azure::Config {
            workspace: workspace.clone(),
            tenant_id: "northwind-tenant".to_owned(),
            subscriptions: subscriptions.iter().map(|id| (*id).to_owned()).collect(),
            credentials: crate::azure::Credentials::AzureCli,
            parameters: crate::azure::Parameters::default(),
        })
    };
    let gcp_config = |projects: &[&str]| {
        std::sync::Arc::new(crate::google_cloud::Config {
            workspace: workspace.clone(),
            scope: crate::google_cloud::Scope::Projects(
                projects.iter().map(|id| (*id).to_owned()).collect(),
            ),
            credentials: crate::google_cloud::auth::Credentials::KeyFile(
                "/nonexistent/gcp.json".into(),
            ),
            parameters: crate::google_cloud::Parameters::default(),
        })
    };

    // 1. Azure subscriptions: sub-prod is complete, sub-staging is partial, sub-retired is partial
    //    but no longer configured.
    record_health(&pool, &workspace, Provider::Azure, HealthState::Degraded).await;
    record_named_target_result(
        &pool,
        &workspace,
        azure_rule,
        "sub-prod",
        "Northwind production",
        Coverage::complete(),
    )
    .await;
    record_named_target_result(
        &pool,
        &workspace,
        azure_rule,
        "sub-staging",
        "Northwind staging",
        Coverage::interrupted(true, CoverageReason::MissingPermission),
    )
    .await;
    record_named_target_result(
        &pool,
        &workspace,
        azure_rule,
        "sub-retired",
        "Northwind retired",
        Coverage::interrupted(true, CoverageReason::RateLimit),
    )
    .await;

    // 2. Google Cloud projects: nw-prod-1 is complete, nw-stage-2 is partial, nw-old-3 is partial
    //    but no longer configured.
    record_health(
        &pool,
        &workspace,
        Provider::GoogleCloud,
        HealthState::Degraded,
    )
    .await;
    record_named_target_result(
        &pool,
        &workspace,
        gcp_rule,
        "nw-prod-1",
        "Northwind production",
        Coverage::complete(),
    )
    .await;
    record_named_target_result(
        &pool,
        &workspace,
        gcp_rule,
        "nw-stage-2",
        "Northwind staging",
        Coverage::interrupted(true, CoverageReason::SourceUnavailable),
    )
    .await;
    record_named_target_result(
        &pool,
        &workspace,
        gcp_rule,
        "nw-old-3",
        "Northwind retired",
        Coverage::interrupted(true, CoverageReason::MissingPermission),
    )
    .await;

    // 3. GitHub repositories + organization: repo 77 is complete, repo 78 has a rate-limited
    //    scheduled run and no branch-protection run yet, repo 79 is out of scope with partial runs.
    schedule_github(&pool, &workspace).await;
    select_repositories(&pool, &workspace, &[77, 78, 79]).await;
    leave_out_of_scope(&pool, &workspace, 79).await;
    record_health(&pool, &workspace, Provider::Github, HealthState::Degraded).await;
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
    repository_run(
        &pool,
        &workspace,
        3,
        79,
        "2026-11-20T09:07:00Z",
        Some("source_page_limit"),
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
    record_target_result(
        &pool,
        &workspace,
        BRANCH_PROTECTED,
        "79",
        Coverage::interrupted(true, CoverageReason::RateLimit),
    )
    .await;
    record_organization_result(
        &pool,
        &workspace,
        CONNECTED_INSTALLATION,
        Coverage::interrupted(false, CoverageReason::MissingPermission),
    )
    .await;

    // 4. Email domains: northwind.example is complete, mail.northwind.example is partial,
    //    retired.example is partial and no longer configured.
    record_health(
        &pool,
        &workspace,
        Provider::EmailDomain,
        HealthState::Degraded,
    )
    .await;
    sqlx::query(
        "INSERT INTO email_domains (workspace_id, name, sends_mail, selectors, added_by_member_id)
         VALUES ($1, 'northwind.example', true, '{}', 'operator'),
                ($1, 'mail.northwind.example', true, '{}', 'operator')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    record_named_target_result(
        &pool,
        &workspace,
        dmarc_rule,
        "northwind.example",
        "northwind.example",
        Coverage::complete(),
    )
    .await;
    record_named_target_result(
        &pool,
        &workspace,
        dmarc_rule,
        "mail.northwind.example",
        "mail.northwind.example",
        Coverage::interrupted(true, CoverageReason::SourceUnavailable),
    )
    .await;
    record_named_target_result(
        &pool,
        &workspace,
        dmarc_rule,
        "retired.example",
        "retired.example",
        Coverage::interrupted(true, CoverageReason::RateLimit),
    )
    .await;

    let configured_app = app(&pool, Some(&workspace))
        .layer(axum::Extension(azure_config(&["sub-prod", "sub-staging"])))
        .layer(axum::Extension(gcp_config(&["nw-prod-1", "nw-stage-2"])));
    let (status, view) = get(&configured_app, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");

    let azure_test = test_of(&view, "azure", azure_rule.id);
    assert_eq!(azure_test["covers"], false);
    assert_eq!(
        azure_test["unreadScopes"],
        json!([{
            "targetId": "sub-staging",
            "targetName": "Northwind staging",
            "kind": "subscription",
            "hasRun": true,
            "reasons": ["missing_permission"],
            "runReason": null,
        }]),
        "{azure_test}"
    );

    let gcp_test = test_of(&view, "google_cloud", gcp_rule.id);
    assert_eq!(gcp_test["covers"], false);
    assert_eq!(
        gcp_test["unreadScopes"],
        json!([{
            "targetId": "nw-stage-2",
            "targetName": "Northwind staging",
            "kind": "project",
            "hasRun": true,
            "reasons": ["source_unavailable"],
            "runReason": null,
        }]),
        "{gcp_test}"
    );

    let github_pr = test_of(&view, "github", GITHUB);
    assert_eq!(github_pr["covers"], false);
    assert_eq!(
        github_pr["unreadScopes"],
        json!([{
            "targetId": "78",
            "targetName": "northwind/78",
            "kind": "repository",
            "hasRun": true,
            "reasons": [],
            "runReason": "source_rate_limited",
        }]),
        "{github_pr}"
    );

    let github_branch = test_of(&view, "github", BRANCH_PROTECTED.id);
    assert_eq!(github_branch["covers"], false);
    assert_eq!(
        github_branch["unreadScopes"],
        json!([{
            "targetId": "78",
            "targetName": "northwind/78",
            "kind": "repository",
            "hasRun": false,
            "reasons": [],
            "runReason": null,
        }]),
        "{github_branch}"
    );

    let github_org = test_of(&view, "github", ORGANIZATION_TWO_FACTOR.id);
    assert_eq!(github_org["covers"], false);
    assert_eq!(
        github_org["unreadScopes"],
        json!([{
            "targetId": ORGANIZATION_ACCOUNT,
            "targetName": "northwind",
            "kind": "organization",
            "hasRun": true,
            "reasons": ["missing_permission"],
            "runReason": null,
        }]),
        "{github_org}"
    );

    let dmarc_test = test_of(&view, "email_domain", dmarc_rule.id);
    assert_eq!(dmarc_test["covers"], false);
    assert_eq!(
        dmarc_test["unreadScopes"],
        json!([{
            "targetId": "mail.northwind.example",
            "targetName": "mail.northwind.example",
            "kind": "domain",
            "hasRun": true,
            "reasons": ["source_unavailable"],
            "runReason": null,
        }]),
        "{dmarc_test}"
    );

    // Removing unread scopes from configuration removes them from unreadScopes; adding a brand-new
    // configured scope with no run yet names only that scope with hasRun = false.
    leave_out_of_scope(&pool, &workspace, 78).await;
    sqlx::query(
        "DELETE FROM email_domains WHERE workspace_id = $1 AND name = 'mail.northwind.example'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let updated_app = app(&pool, Some(&workspace))
        .layer(axum::Extension(azure_config(&["sub-prod", "sub-new"])))
        .layer(axum::Extension(gcp_config(&["nw-prod-1"])));
    let (status, view) = get(&updated_app, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");

    let azure_test = test_of(&view, "azure", azure_rule.id);
    assert_eq!(azure_test["covers"], false);
    assert_eq!(
        azure_test["unreadScopes"],
        json!([{
            "targetId": "sub-new",
            "targetName": "sub-new",
            "kind": "subscription",
            "hasRun": false,
            "reasons": [],
            "runReason": null,
        }]),
        "{azure_test}"
    );

    let gcp_test = test_of(&view, "google_cloud", gcp_rule.id);
    assert_eq!(gcp_test["covers"], true);
    assert_eq!(gcp_test["unreadScopes"], json!([]));

    let github_pr = test_of(&view, "github", GITHUB);
    assert_eq!(github_pr["covers"], true);
    assert_eq!(github_pr["unreadScopes"], json!([]));

    let github_branch = test_of(&view, "github", BRANCH_PROTECTED.id);
    assert_eq!(github_branch["covers"], true);
    assert_eq!(github_branch["unreadScopes"], json!([]));

    let dmarc_test = test_of(&view, "email_domain", dmarc_rule.id);
    assert_eq!(dmarc_test["covers"], true);
    assert_eq!(dmarc_test["unreadScopes"], json!([]));
}

/// One result of `rule` for `target_id` at an explicit timestamp, optionally carrying resolved
/// settings and blocking setting keys for `UNSET_SETTINGS_SQL`.
#[allow(clippy::too_many_arguments)]
async fn record_dated_target_result(
    pool: &sqlx::PgPool,
    workspace: &str,
    rule: RuleIdentity,
    target_id: &str,
    target_name: &str,
    coverage: Coverage,
    finished_at: DateTime<Utc>,
    settings: Option<open_compliance_connectors::test_settings::Settings>,
    blocking_settings: &[&str],
) -> String {
    let evaluated = if coverage.state() == crate::connector_contract::CoverageState::Complete {
        Outcome::Passed
    } else {
        Outcome::InsufficientEvidence
    };
    let mut result = CheckResult::new(
        Collection {
            rule,
            target: Target {
                id: target_id.to_owned(),
                name: target_name.to_owned(),
            },
            run: CollectionRun {
                requested_scope: vec![target_id.to_owned()],
                window_from: None,
                as_of: finished_at,
                collector_version: "coverage-test@1",
                started_at: finished_at,
                finished_at,
            },
            coverage,
        },
        evaluated,
        Vec::new(),
        format!("{} for {target_name}.", rule.title),
    );
    if let Some(settings) = settings {
        result = result.with_settings(settings);
    }
    if !blocking_settings.is_empty() {
        result = result.with_blocking_settings(blocking_settings.iter().copied());
    }
    let mut tx = pool.begin().await.unwrap();
    let check_id = checks::record(&mut tx, workspace, &result).await.unwrap();
    tx.commit().await.unwrap();
    check_id
}

/// Inserts one `azure_devops_runs` row mirroring `azure_devops::run`'s stored summary format.
async fn record_ado_run(
    pool: &sqlx::PgPool,
    workspace: &str,
    organization: &str,
    finished_at: DateTime<Utc>,
    complete: bool,
    failure: Option<&str>,
    checks_json: Value,
) {
    sqlx::query(
        "INSERT INTO azure_devops_runs
             (workspace_id, organization, trigger, requested_by_member_id, started_at,
              finished_at, complete, failure, checks, receipt)
         VALUES ($1, $2, 'scheduled', NULL, $3, $3, $4, $5, $6, '{}'::jsonb)",
    )
    .bind(workspace)
    .bind(organization)
    .bind(finished_at)
    .bind(complete)
    .bind(failure)
    .bind(sqlx::types::Json(checks_json))
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn ado_public_projects_never_covers_when_latest_run_failed_to_list_projects() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let ado_config =
        crate::azure_devops::Config::fixture_managed_identity(workspace.as_str(), None);
    let deployment = app(&pool, None).layer(axum::Extension(ado_config));
    let operator = sign_in(&pool, &deployment, &workspace, "operator", Role::Operator).await;
    let public_rule = crate::azure_devops::rules::PUBLIC_PROJECTS_APPROVED;

    sqlx::query(
        "INSERT INTO azure_devops_connections
             (workspace_id, organization, auth_kind, interval_hours, schedule_enabled,
              connected_by_member_id)
         VALUES ($1, 'northwind-org', 'entra_managed_identity', 24, true, 'operator')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // Run 1: fresh workspace hits non-short-circuit MissingPermission listing projects (no rows
    // in azure_devops_projects yet). Must stay uncovered and surface the org gap.
    record_health(
        &pool,
        &workspace,
        Provider::AzureDevops,
        HealthState::Degraded,
    )
    .await;
    let run1_check = record_dated_target_result(
        &pool,
        &workspace,
        public_rule,
        "northwind-org",
        "northwind-org",
        Coverage::interrupted(false, CoverageReason::MissingPermission),
        at(10),
        None,
        &[],
    )
    .await;
    record_ado_run(
        &pool,
        &workspace,
        "northwind-org",
        at(10),
        false,
        None,
        json!([{
            "checkId": run1_check,
            "ruleId": public_rule.id,
            "targetId": "northwind-org",
            "targetName": "northwind-org",
            "outcome": "insufficient_evidence",
            "coverage": "unknown",
        }]),
    )
    .await;

    let (status, view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    let ado_public = test_of(&view, "azure_devops", public_rule.id);
    assert_eq!(ado_public["covers"], false);
    assert_eq!(ado_public["lastCompleteRunAt"], Value::Null);
    assert_eq!(ado_public["partialReasons"], json!(["missing_permission"]));
    assert_eq!(
        ado_public["unreadScopes"],
        json!([{
            "targetId": "northwind-org",
            "targetName": "northwind-org",
            "kind": "organization",
            "hasRun": true,
            "reasons": ["missing_permission"],
            "runReason": null,
        }]),
        "{ado_public}"
    );

    // Run 2: project listing succeeds and checks both projects completely. Recovery must ignore
    // the stale Run 1 org-level check and report covers: true.
    sqlx::query(
        "INSERT INTO azure_devops_projects
             (workspace_id, project_id, name, visibility, state, accessible)
         VALUES ($1, 'proj-1', 'Core API', 'private', 'wellFormed', true),
                ($1, 'proj-2', 'Public Docs', 'public', 'wellFormed', true)",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    record_health(
        &pool,
        &workspace,
        Provider::AzureDevops,
        HealthState::Verified,
    )
    .await;
    let run2_p1 = record_dated_target_result(
        &pool,
        &workspace,
        public_rule,
        "proj-1",
        "Core API",
        Coverage::complete(),
        at(11),
        None,
        &[],
    )
    .await;
    let run2_p2 = record_dated_target_result(
        &pool,
        &workspace,
        public_rule,
        "proj-2",
        "Public Docs",
        Coverage::complete(),
        at(11),
        None,
        &[],
    )
    .await;
    record_ado_run(
        &pool,
        &workspace,
        "northwind-org",
        at(11),
        true,
        None,
        json!([
            {
                "checkId": run2_p1,
                "ruleId": public_rule.id,
                "targetId": "proj-1",
                "targetName": "Core API",
                "outcome": "passed",
                "coverage": "complete",
            },
            {
                "checkId": run2_p2,
                "ruleId": public_rule.id,
                "targetId": "proj-2",
                "targetName": "Public Docs",
                "outcome": "passed",
                "coverage": "complete",
            },
        ]),
    )
    .await;

    let (status, view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    let ado_public = test_of(&view, "azure_devops", public_rule.id);
    assert_eq!(ado_public["covers"], true);
    assert_eq!(ado_public["lastCompleteRunAt"], "2026-11-11T09:00:00Z");
    assert_eq!(ado_public["partialReasons"], json!([]));
    assert_eq!(ado_public["unreadScopes"], json!([]));

    // Run 3: non-short-circuit MissingPermission listing failure after an earlier complete run.
    // Prior projects stay accessible = true in DB, yet covers must flip to false while preserving
    // lastCompleteRunAt and reporting northwind-org as unread.
    record_health(
        &pool,
        &workspace,
        Provider::AzureDevops,
        HealthState::Degraded,
    )
    .await;
    let run3_check = record_dated_target_result(
        &pool,
        &workspace,
        public_rule,
        "northwind-org",
        "northwind-org",
        Coverage::interrupted(false, CoverageReason::MissingPermission),
        at(12),
        None,
        &[],
    )
    .await;
    record_ado_run(
        &pool,
        &workspace,
        "northwind-org",
        at(12),
        false,
        None,
        json!([{
            "checkId": run3_check,
            "ruleId": public_rule.id,
            "targetId": "northwind-org",
            "targetName": "northwind-org",
            "outcome": "insufficient_evidence",
            "coverage": "unknown",
        }]),
    )
    .await;

    let (status, view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    let ado_public = test_of(&view, "azure_devops", public_rule.id);
    assert_eq!(ado_public["covers"], false);
    assert_eq!(ado_public["lastCompleteRunAt"], "2026-11-11T09:00:00Z");
    assert_eq!(ado_public["partialReasons"], json!(["missing_permission"]));
    assert_eq!(
        ado_public["unreadScopes"],
        json!([{
            "targetId": "northwind-org",
            "targetName": "northwind-org",
            "kind": "organization",
            "hasRun": true,
            "reasons": ["missing_permission"],
            "runReason": null,
        }]),
        "{ado_public}"
    );

    // Run 4: short-circuit RateLimited failure writes zero new check records. Must stay uncovered,
    // preserve lastCompleteRunAt, and report only rate_limit (not Run 3's stale
    // missing_permission).
    record_ado_run(
        &pool,
        &workspace,
        "northwind-org",
        at(13),
        false,
        Some("rate_limited"),
        json!([]),
    )
    .await;

    let (status, view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    let ado_public = test_of(&view, "azure_devops", public_rule.id);
    assert_eq!(ado_public["covers"], false);
    assert_eq!(ado_public["lastCompleteRunAt"], "2026-11-11T09:00:00Z");
    assert_eq!(ado_public["partialReasons"], json!(["rate_limit"]));
    assert_eq!(
        ado_public["unreadScopes"],
        json!([{
            "targetId": "northwind-org",
            "targetName": "northwind-org",
            "kind": "organization",
            "hasRun": true,
            "reasons": ["rate_limit"],
            "runReason": null,
        }]),
        "{ado_public}"
    );

    // Run 5: clean run restores full coverage and clears unreadScopes/partialReasons.
    record_health(
        &pool,
        &workspace,
        Provider::AzureDevops,
        HealthState::Verified,
    )
    .await;
    record_ado_run(
        &pool,
        &workspace,
        "northwind-org",
        at(14),
        true,
        None,
        json!([
            {
                "checkId": run2_p1,
                "ruleId": public_rule.id,
                "targetId": "proj-1",
                "targetName": "Core API",
                "outcome": "passed",
                "coverage": "complete",
            },
            {
                "checkId": run2_p2,
                "ruleId": public_rule.id,
                "targetId": "proj-2",
                "targetName": "Public Docs",
                "outcome": "passed",
                "coverage": "complete",
            },
        ]),
    )
    .await;

    let (status, view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    let ado_public = test_of(&view, "azure_devops", public_rule.id);
    assert_eq!(ado_public["covers"], true);
    assert_eq!(ado_public["partialReasons"], json!([]));
    assert_eq!(ado_public["unreadScopes"], json!([]));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn decided_gated_providers_report_unread_scopes_and_stay_uncovered_while_undecided() {
    use open_compliance_connectors::test_settings;

    let pool = database().await;
    let workspace = access::random_token().unwrap();

    let falcon_config = crate::crowdstrike_falcon::Config::fixture(
        &workspace,
        url::Url::parse("https://api.crowdstrike.com").unwrap(),
        "falcon-client-id",
        std::path::PathBuf::from("/run/secrets/falcon_secret"),
    );
    let falcon_target = falcon_config.base_url().to_owned();
    let falcon_name = "CrowdStrike Falcon (US-1)";

    let defender_tenant = "11111111-1111-1111-1111-111111111111";
    let defender_config = crate::microsoft_defender_endpoint::Config::fixture(
        &workspace,
        defender_tenant,
        "22222222-2222-2222-2222-222222222222",
        url::Url::parse("https://login.microsoftonline.com").unwrap(),
        url::Url::parse("https://api.security.microsoft.com").unwrap(),
        crate::microsoft_defender_endpoint::FixtureCredentials::ClientSecret(
            std::path::PathBuf::from("/run/secrets/defender_secret"),
        ),
    );
    let defender_name = format!("Microsoft Defender for Endpoint ({defender_tenant})");

    let rippling_config = crate::rippling::Config::fixture(
        &workspace,
        url::Url::parse("https://rest.ripplingapis.example").unwrap(),
        std::path::PathBuf::from("/run/secrets/rippling_token"),
    );

    let intune_tenant = "33333333-3333-3333-3333-333333333333";
    let intune_config = crate::intune::Config::fixture(
        &workspace,
        intune_tenant,
        crate::entra::Credentials::ClientSecret {
            client_id: "44444444-4444-4444-4444-444444444444".to_owned(),
            file: std::path::PathBuf::from("/run/secrets/intune_secret"),
        },
    );
    let intune_name = format!("Microsoft Intune tenant {intune_tenant}");

    let jamf_config = crate::jamf_pro::Config::fixture(
        &workspace,
        url::Url::parse("https://northwind.jamfcloud.com").unwrap(),
        std::path::PathBuf::from("/run/secrets/jamf_secret"),
    );
    let jamf_host = jamf_config.server_host().to_owned();
    let jamf_name = format!("Jamf Pro {jamf_host}");

    let deployment = app(&pool, None)
        .layer(axum::Extension(falcon_config))
        .layer(axum::Extension(defender_config))
        .layer(axum::Extension(rippling_config))
        .layer(axum::Extension(intune_config))
        .layer(axum::Extension(jamf_config));
    let operator = sign_in(&pool, &deployment, &workspace, "operator", Role::Operator).await;

    let falcon_rule = crate::crowdstrike_falcon::RULE;
    let defender_rule = crate::microsoft_defender_endpoint::RULE;
    let rippling_rule = crate::rippling::rules::RULE;
    let intune_rule = crate::intune::rules::DISK_ENCRYPTION;
    let jamf_rule = crate::jamf_pro::rules::FILEVAULT_RULE;

    let (rippling_settings, intune_settings, jamf_settings) = {
        let mut conn = pool.acquire().await.unwrap();
        let r = test_settings::resolve(&mut conn, &workspace, &crate::rippling::rules::PARAMETERS)
            .await
            .unwrap();
        let i = test_settings::resolve(
            &mut conn,
            &workspace,
            &crate::intune::rules::DISK_ENCRYPTION_PARAMETERS,
        )
        .await
        .unwrap();
        let j = test_settings::resolve(
            &mut conn,
            &workspace,
            &crate::jamf_pro::rules::FILEVAULT_PARAMETERS,
        )
        .await
        .unwrap();
        (r, i, j)
    };

    let targets = [
        (
            Provider::CrowdstrikeFalcon,
            falcon_rule,
            falcon_target.as_str(),
            falcon_name,
        ),
        (
            Provider::MicrosoftDefenderEndpoint,
            defender_rule,
            defender_tenant,
            defender_name.as_str(),
        ),
        (
            Provider::Rippling,
            rippling_rule,
            crate::rippling::rules::TARGET,
            "Rippling",
        ),
        (
            Provider::Intune,
            intune_rule,
            intune_tenant,
            intune_name.as_str(),
        ),
        (
            Provider::JamfPro,
            jamf_rule,
            jamf_host.as_str(),
            jamf_name.as_str(),
        ),
    ];

    // Part 1: Each of the five decided-gated providers has an earlier complete check at t1 and a
    // newer partial or unset-setting check at t2 while undecided. All five must stay uncovered yet
    // preserve unreadScopes (with display name and unsetSettings), partialReasons, and
    // lastCompleteRunAt.
    for (provider, rule, target_id, target_name) in targets {
        record_dated_target_result(
            &pool,
            &workspace,
            rule,
            target_id,
            target_name,
            Coverage::complete(),
            at(10),
            None,
            &[],
        )
        .await;
        let state = if matches!(
            provider,
            Provider::CrowdstrikeFalcon | Provider::MicrosoftDefenderEndpoint
        ) {
            HealthState::Degraded
        } else {
            HealthState::Verified
        };
        record_health(&pool, &workspace, provider, state).await;
    }

    record_dated_target_result(
        &pool,
        &workspace,
        falcon_rule,
        &falcon_target,
        falcon_name,
        Coverage::interrupted(false, CoverageReason::MissingPermission),
        at(11),
        None,
        &[],
    )
    .await;
    record_dated_target_result(
        &pool,
        &workspace,
        defender_rule,
        defender_tenant,
        &defender_name,
        Coverage::interrupted(true, CoverageReason::RateLimit),
        at(11),
        None,
        &[],
    )
    .await;
    record_dated_target_result(
        &pool,
        &workspace,
        rippling_rule,
        crate::rippling::rules::TARGET,
        "Rippling",
        Coverage::interrupted(true, CoverageReason::SettingNotSet),
        at(11),
        Some(rippling_settings),
        &[
            crate::rippling::rules::PLATFORMS_IN_SCOPE.key,
            crate::rippling::rules::MAX_DAYS_SINCE_MDM_SYNC.key,
        ],
    )
    .await;
    record_dated_target_result(
        &pool,
        &workspace,
        intune_rule,
        intune_tenant,
        &intune_name,
        Coverage::interrupted(true, CoverageReason::SettingNotSet),
        at(11),
        Some(intune_settings),
        &[
            crate::intune::rules::MAX_DAYS_SINCE_LAST_SYNC.key,
            crate::intune::rules::INCLUDED_OWNER_TYPES.key,
        ],
    )
    .await;
    record_dated_target_result(
        &pool,
        &workspace,
        jamf_rule,
        &jamf_host,
        &jamf_name,
        Coverage::interrupted(true, CoverageReason::SettingNotSet),
        at(11),
        Some(jamf_settings),
        &[crate::jamf_pro::rules::MAX_DAYS_SINCE_INVENTORY_REPORT.key],
    )
    .await;

    let (status, view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");

    let falcon_test = test_of(&view, "crowdstrike_falcon", falcon_rule.id);
    assert_eq!(falcon_test["covers"], false);
    assert_eq!(falcon_test["lastCompleteRunAt"], "2026-11-10T09:00:00Z");
    assert_eq!(falcon_test["partialReasons"], json!(["missing_permission"]));
    assert_eq!(
        falcon_test["unreadScopes"],
        json!([{
            "targetId": falcon_target,
            "targetName": falcon_name,
            "kind": "tenant",
            "hasRun": true,
            "reasons": ["missing_permission"],
            "runReason": null,
        }]),
        "{falcon_test}"
    );

    let defender_test = test_of(&view, "microsoft_defender_endpoint", defender_rule.id);
    assert_eq!(defender_test["covers"], false);
    assert_eq!(defender_test["lastCompleteRunAt"], "2026-11-10T09:00:00Z");
    assert_eq!(defender_test["partialReasons"], json!(["rate_limit"]));
    assert_eq!(
        defender_test["unreadScopes"],
        json!([{
            "targetId": defender_tenant,
            "targetName": defender_name,
            "kind": "tenant",
            "hasRun": true,
            "reasons": ["rate_limit"],
            "runReason": null,
        }]),
        "{defender_test}"
    );

    let rippling_test = test_of(&view, "rippling", rippling_rule.id);
    assert_eq!(rippling_test["covers"], false);
    assert_eq!(rippling_test["lastCompleteRunAt"], "2026-11-10T09:00:00Z");
    assert_eq!(rippling_test["partialReasons"], json!(["setting_not_set"]));
    assert_eq!(
        rippling_test["unreadScopes"],
        json!([{
            "targetId": crate::rippling::rules::TARGET,
            "targetName": "Rippling",
            "kind": "company",
            "hasRun": true,
            "reasons": ["setting_not_set"],
            "unsetSettings": ["Platforms in scope", "Device management sync window"],
            "runReason": null,
        }]),
        "{rippling_test}"
    );

    let intune_test = test_of(&view, "intune", intune_rule.id);
    assert_eq!(intune_test["covers"], false);
    assert_eq!(intune_test["lastCompleteRunAt"], "2026-11-10T09:00:00Z");
    assert_eq!(intune_test["partialReasons"], json!(["setting_not_set"]));
    assert_eq!(
        intune_test["unreadScopes"],
        json!([{
            "targetId": intune_tenant,
            "targetName": intune_name,
            "kind": "tenant",
            "hasRun": true,
            "reasons": ["setting_not_set"],
            "unsetSettings": ["Last-sync window", "Owner types in scope"],
            "runReason": null,
        }]),
        "{intune_test}"
    );

    let jamf_test = test_of(&view, "jamf_pro", jamf_rule.id);
    assert_eq!(jamf_test["covers"], false);
    assert_eq!(jamf_test["lastCompleteRunAt"], "2026-11-10T09:00:00Z");
    assert_eq!(jamf_test["partialReasons"], json!(["setting_not_set"]));
    assert_eq!(
        jamf_test["unreadScopes"],
        json!([{
            "targetId": jamf_host,
            "targetName": jamf_name,
            "kind": "server",
            "hasRun": true,
            "reasons": ["setting_not_set"],
            "unsetSettings": ["Inventory report age window"],
            "runReason": null,
        }]),
        "{jamf_test}"
    );

    // Part 2: Decided gate invariant — even when the latest stored check row has
    // coverage = 'complete' and connector health is Verified, all five providers stay
    // covers: false while settings or latest runs remain undecided.
    for (provider, rule, target_id, target_name) in targets {
        record_health(&pool, &workspace, provider, HealthState::Verified).await;
        record_dated_target_result(
            &pool,
            &workspace,
            rule,
            target_id,
            target_name,
            Coverage::complete(),
            at(12),
            None,
            &[],
        )
        .await;
    }

    let (status, view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    for (provider, rule_id) in [
        ("crowdstrike_falcon", falcon_rule.id),
        ("microsoft_defender_endpoint", defender_rule.id),
        ("rippling", rippling_rule.id),
        ("intune", intune_rule.id),
        ("jamf_pro", jamf_rule.id),
    ] {
        let entry = test_of(&view, provider, rule_id);
        let last = &entry["lastCompleteRunAt"];
        assert_eq!(entry["covers"], false, "{provider}/{rule_id}");
        assert_eq!(last, "2026-11-12T09:00:00Z", "{provider}/{rule_id}");
        assert_eq!(entry["unreadScopes"], json!([]), "{provider}/{rule_id}");
        assert_eq!(entry["partialReasons"], json!([]), "{provider}/{rule_id}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn jira_and_linear_preserve_partial_reasons_unread_scopes_and_last_complete_run_at() {
    use open_compliance_connectors::test_settings::{
        self, Change as SettingChange, Value as SettingValue,
    };

    let pool = database().await;
    let workspace = access::random_token().unwrap();

    let jira_cloud_id = crate::jira::test_support::CLOUD_ID;
    let jira_site_url = crate::jira::test_support::SITE_URL;
    let jira_config = crate::jira::Config::fixture(
        &workspace,
        url::Url::parse("http://127.0.0.1:1").unwrap(),
        jira_cloud_id,
        std::path::PathBuf::from("/run/secrets/jira_token"),
        Some(crate::jira::test_support::ACCOUNT_EMAIL),
        Some(jira_site_url),
    );
    let jira_name = jira_config.target_name();

    let linear_org = crate::linear::test_support::ORGANIZATION;
    let linear_config = crate::linear::Config::fixture(
        &workspace,
        url::Url::parse("http://127.0.0.1:1").unwrap(),
        linear_org,
        std::path::PathBuf::from("/run/secrets/linear_token"),
    );
    let linear_name = linear_config.target_name();

    let deployment = app(&pool, None)
        .layer(axum::Extension(jira_config))
        .layer(axum::Extension(linear_config));
    let operator = sign_in(&pool, &deployment, &workspace, "operator", Role::Operator).await;

    let jira_rule = crate::jira::RULE;
    let linear_rule = crate::linear::RULE;

    let (jira_settings, linear_settings) = {
        let mut conn = pool.acquire().await.unwrap();
        let j = test_settings::resolve(&mut conn, &workspace, &crate::jira::PARAMETERS)
            .await
            .unwrap();
        let l = test_settings::resolve(&mut conn, &workspace, &crate::linear::PARAMETERS)
            .await
            .unwrap();
        (j, l)
    };

    // 1. First-ever run with SettingNotSet (no prior complete run, health Configured):
    // lastCompleteRunAt is null and connector state is never_run, while partialReasons and
    // unreadScopes (with unsetSettings) stay populated rather than [].
    record_health(&pool, &workspace, Provider::Jira, HealthState::Configured).await;
    record_health(&pool, &workspace, Provider::Linear, HealthState::Configured).await;
    record_dated_target_result(
        &pool,
        &workspace,
        jira_rule,
        jira_cloud_id,
        &jira_name,
        Coverage::interrupted(false, CoverageReason::SettingNotSet),
        at(9),
        Some(jira_settings.clone()),
        &[
            crate::jira::rules::PROJECT_KEYS.key,
            crate::jira::rules::IMPLEMENTED_STATUSES.key,
        ],
    )
    .await;
    record_dated_target_result(
        &pool,
        &workspace,
        linear_rule,
        linear_org,
        &linear_name,
        Coverage::interrupted(false, CoverageReason::SettingNotSet),
        at(9),
        Some(linear_settings.clone()),
        &[
            crate::linear::rules::TEAM_KEYS.key,
            crate::linear::rules::APPROVED_STATES.key,
        ],
    )
    .await;

    let (status, view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");

    assert_eq!(connector(&view, "jira")["state"], "never_run");
    assert_eq!(connector(&view, "jira")["lastCompleteRunAt"], Value::Null);
    let jira_test = test_of(&view, "jira", jira_rule.id);
    assert_eq!(jira_test["covers"], false);
    assert_eq!(jira_test["lastCompleteRunAt"], Value::Null);
    assert_eq!(jira_test["partialReasons"], json!(["setting_not_set"]));
    assert_eq!(
        jira_test["unreadScopes"],
        json!([{
            "targetId": jira_cloud_id,
            "targetName": jira_name,
            "kind": "tenant",
            "hasRun": true,
            "reasons": ["setting_not_set"],
            "unsetSettings": ["Jira project keys", "Implemented statuses"],
            "runReason": null,
        }]),
        "{jira_test}"
    );

    assert_eq!(connector(&view, "linear")["state"], "never_run");
    assert_eq!(connector(&view, "linear")["lastCompleteRunAt"], Value::Null);
    let linear_test = test_of(&view, "linear", linear_rule.id);
    assert_eq!(linear_test["covers"], false);
    assert_eq!(linear_test["lastCompleteRunAt"], Value::Null);
    assert_eq!(linear_test["partialReasons"], json!(["setting_not_set"]));
    assert_eq!(
        linear_test["unreadScopes"],
        json!([{
            "targetId": linear_org,
            "targetName": linear_name,
            "kind": "organization",
            "hasRun": true,
            "reasons": ["setting_not_set"],
            "unsetSettings": ["Linear team keys", "Approved workflow states"],
            "runReason": null,
        }]),
        "{linear_test}"
    );

    // 2. Prior complete run at T1 (at(10)) + newer partial run (MissingPermission / RateLimit) at
    // at(11) preserves lastCompleteRunAt == T1, partialReasons, and unreadScopes while staying
    // uncovered.
    record_dated_target_result(
        &pool,
        &workspace,
        jira_rule,
        jira_cloud_id,
        &jira_name,
        Coverage::complete(),
        at(10),
        None,
        &[],
    )
    .await;
    record_dated_target_result(
        &pool,
        &workspace,
        linear_rule,
        linear_org,
        &linear_name,
        Coverage::complete(),
        at(10),
        None,
        &[],
    )
    .await;
    record_health(&pool, &workspace, Provider::Jira, HealthState::Degraded).await;
    record_health(&pool, &workspace, Provider::Linear, HealthState::Degraded).await;
    record_dated_target_result(
        &pool,
        &workspace,
        jira_rule,
        jira_cloud_id,
        &jira_name,
        Coverage::interrupted(false, CoverageReason::MissingPermission),
        at(11),
        None,
        &[],
    )
    .await;
    record_dated_target_result(
        &pool,
        &workspace,
        linear_rule,
        linear_org,
        &linear_name,
        Coverage::interrupted(true, CoverageReason::RateLimit),
        at(11),
        None,
        &[],
    )
    .await;

    let (status, view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");

    let jira_test = test_of(&view, "jira", jira_rule.id);
    assert_eq!(connector(&view, "jira")["state"], "degraded");
    assert_eq!(jira_test["covers"], false);
    assert_eq!(jira_test["lastCompleteRunAt"], "2026-11-10T09:00:00Z");
    assert_eq!(jira_test["partialReasons"], json!(["missing_permission"]));
    assert_eq!(
        jira_test["unreadScopes"],
        json!([{
            "targetId": jira_cloud_id,
            "targetName": jira_name,
            "kind": "tenant",
            "hasRun": true,
            "reasons": ["missing_permission"],
            "runReason": null,
        }]),
        "{jira_test}"
    );

    let linear_test = test_of(&view, "linear", linear_rule.id);
    assert_eq!(connector(&view, "linear")["state"], "degraded");
    assert_eq!(linear_test["covers"], false);
    assert_eq!(linear_test["lastCompleteRunAt"], "2026-11-10T09:00:00Z");
    assert_eq!(linear_test["partialReasons"], json!(["rate_limit"]));
    assert_eq!(
        linear_test["unreadScopes"],
        json!([{
            "targetId": linear_org,
            "targetName": linear_name,
            "kind": "organization",
            "hasRun": true,
            "reasons": ["rate_limit"],
            "runReason": null,
        }]),
        "{linear_test}"
    );

    // 3. Prior complete run at T1 + newer SettingNotSet run (health Configured) keeps state ==
    // "healthy" (not "never_run"), preserves lastCompleteRunAt == T1, and reports setting_not_set
    // with unsetSettings.
    record_health(&pool, &workspace, Provider::Jira, HealthState::Configured).await;
    record_health(&pool, &workspace, Provider::Linear, HealthState::Configured).await;
    record_dated_target_result(
        &pool,
        &workspace,
        jira_rule,
        jira_cloud_id,
        &jira_name,
        Coverage::interrupted(true, CoverageReason::SettingNotSet),
        at(12),
        Some(jira_settings),
        &[crate::jira::rules::APPROVED_STATUSES.key],
    )
    .await;
    record_dated_target_result(
        &pool,
        &workspace,
        linear_rule,
        linear_org,
        &linear_name,
        Coverage::interrupted(true, CoverageReason::SettingNotSet),
        at(12),
        Some(linear_settings),
        &[crate::linear::rules::LOOKBACK_DAYS.key],
    )
    .await;

    let (status, view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");

    assert_eq!(connector(&view, "jira")["state"], "healthy");
    let jira_test = test_of(&view, "jira", jira_rule.id);
    assert_eq!(jira_test["covers"], false);
    assert_eq!(jira_test["lastCompleteRunAt"], "2026-11-10T09:00:00Z");
    assert_eq!(jira_test["partialReasons"], json!(["setting_not_set"]));
    assert_eq!(
        jira_test["unreadScopes"],
        json!([{
            "targetId": jira_cloud_id,
            "targetName": jira_name,
            "kind": "tenant",
            "hasRun": true,
            "reasons": ["setting_not_set"],
            "unsetSettings": ["Approved statuses"],
            "runReason": null,
        }]),
        "{jira_test}"
    );

    assert_eq!(connector(&view, "linear")["state"], "healthy");
    let linear_test = test_of(&view, "linear", linear_rule.id);
    assert_eq!(linear_test["covers"], false);
    assert_eq!(linear_test["lastCompleteRunAt"], "2026-11-10T09:00:00Z");
    assert_eq!(linear_test["partialReasons"], json!(["setting_not_set"]));
    assert_eq!(
        linear_test["unreadScopes"],
        json!([{
            "targetId": linear_org,
            "targetName": linear_name,
            "kind": "organization",
            "hasRun": true,
            "reasons": ["setting_not_set"],
            "unsetSettings": ["Audit period in days"],
            "runReason": null,
        }]),
        "{linear_test}"
    );

    // 4. Complete decided runs (via real observe + store_run on a fresh workspace) report
    // covers: true, partialReasons: [], unreadScopes: [], and state: "healthy".
    let decided_workspace = access::random_token().unwrap();
    let fake_jira = crate::jira::test_support::FakeJira::start().await;
    fake_jira.expect_basic_auth(
        crate::jira::test_support::ACCOUNT_EMAIL,
        crate::jira::test_support::API_TOKEN,
    );
    fake_jira.serve_approved(Utc::now());
    let (_jira_dir, jira_token_path) = crate::jira::test_support::token_file();
    let live_jira_config = crate::jira::Config::fixture(
        &decided_workspace,
        fake_jira.origin.clone(),
        jira_cloud_id,
        jira_token_path,
        Some(crate::jira::test_support::ACCOUNT_EMAIL),
        Some(jira_site_url),
    );

    let fake_linear = crate::linear::test_support::FakeLinear::start().await;
    fake_linear.serve_approved(Utc::now());
    let (_linear_dir, linear_token_path) = crate::linear::test_support::token_file();
    let live_linear_config = crate::linear::Config::fixture(
        &decided_workspace,
        fake_linear.origin.clone(),
        linear_org,
        linear_token_path,
    );

    let decided_deployment = app(&pool, None)
        .layer(axum::Extension(live_jira_config.clone()))
        .layer(axum::Extension(live_linear_config.clone()));
    let decided_operator = sign_in(
        &pool,
        &decided_deployment,
        &decided_workspace,
        "operator",
        Role::Operator,
    )
    .await;

    {
        let mut tx = pool.begin().await.unwrap();
        for (param, change) in [
            (
                &crate::jira::rules::PROJECT_KEYS,
                SettingChange::Operator {
                    value: SettingValue::Names {
                        names: vec!["CHG".to_owned()],
                    },
                },
            ),
            (
                &crate::jira::rules::ISSUE_TYPES,
                SettingChange::Operator {
                    value: SettingValue::Names {
                        names: vec!["Change".to_owned()],
                    },
                },
            ),
            (
                &crate::jira::rules::IMPLEMENTED_STATUSES,
                SettingChange::Operator {
                    value: SettingValue::Names {
                        names: vec!["Done".to_owned(), "Implemented".to_owned()],
                    },
                },
            ),
            (
                &crate::jira::rules::LOOKBACK_DAYS,
                SettingChange::Operator {
                    value: SettingValue::Days { days: 30 },
                },
            ),
        ] {
            test_settings::change(
                &mut tx,
                &decided_workspace,
                jira_rule.id,
                param,
                change,
                "operator",
            )
            .await
            .unwrap()
            .unwrap();
        }
        for (param, change) in [
            (
                &crate::linear::rules::TEAM_KEYS,
                SettingChange::Operator {
                    value: SettingValue::Names {
                        names: vec!["ENG".to_owned()],
                    },
                },
            ),
            (
                &crate::linear::rules::TICKET_LABELS,
                SettingChange::Operator {
                    value: SettingValue::Names {
                        names: vec!["change".to_owned()],
                    },
                },
            ),
            (
                &crate::linear::rules::APPROVED_STATES,
                SettingChange::Operator {
                    value: SettingValue::Names {
                        names: vec!["Approved".to_owned()],
                    },
                },
            ),
            (
                &crate::linear::rules::IMPLEMENTED_STATES,
                SettingChange::Operator {
                    value: SettingValue::Names {
                        names: vec!["Done".to_owned(), "Deployed".to_owned()],
                    },
                },
            ),
            (
                &crate::linear::rules::LOOKBACK_DAYS,
                SettingChange::Operator {
                    value: SettingValue::Days { days: 30 },
                },
            ),
        ] {
            test_settings::change(
                &mut tx,
                &decided_workspace,
                linear_rule.id,
                param,
                change,
                "operator",
            )
            .await
            .unwrap()
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    let jira_collected = crate::jira::collect(&pool, &live_jira_config, crate::jira::deadline())
        .await
        .unwrap();
    let linear_collected =
        crate::linear::collect(&pool, &live_linear_config, crate::linear::deadline())
            .await
            .unwrap();
    {
        let mut tx = pool.begin().await.unwrap();
        crate::jira::store_run(
            &mut tx,
            &live_jira_config,
            crate::jira::RunTrigger::Manual,
            Some("operator"),
            jira_collected,
        )
        .await
        .unwrap();
        crate::linear::store_run(
            &mut tx,
            &live_linear_config,
            crate::linear::RunTrigger::Manual,
            Some("operator"),
            linear_collected,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let (status, view) = get(&decided_deployment, ENDPOINT, &decided_operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    for (provider, rule_id) in [("jira", jira_rule.id), ("linear", linear_rule.id)] {
        assert_eq!(connector(&view, provider)["state"], "healthy", "{provider}");
        let entry = test_of(&view, provider, rule_id);
        assert_eq!(entry["covers"], true, "{provider}");
        assert!(entry["lastCompleteRunAt"].is_string(), "{provider}");
        assert_eq!(entry["partialReasons"], json!([]), "{provider}");
        assert_eq!(entry["unreadScopes"], json!([]), "{provider}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn snyk_coverage_tracks_unset_settings_and_decided_runs() {
    use open_compliance_connectors::test_settings::{
        self, Change as SettingChange, Value as SettingValue,
    };

    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let fake_snyk = crate::snyk::test_support::FakeSnyk::start().await;
    let (_dir, token_path) = crate::snyk::test_support::token_file();
    let config = crate::snyk::Config::with_origin_for_test(
        &workspace,
        crate::snyk::Region::Us01,
        Some(crate::snyk::test_support::ORG_NORTHWIND_ID),
        fake_snyk.origin.clone(),
        token_path,
    );

    let deployment = app(&pool, None).layer(axum::Extension(config.clone()));
    let operator = sign_in(&pool, &deployment, &workspace, "operator", Role::Operator).await;

    // 1. Run with scan_window_days unset: neither Snyk rule counts as covered, while the
    // configured scope stays listed with SettingNotSet unread reason.
    let unset_settings = crate::snyk::RuleSettings::defaults();
    let unset_collected = crate::snyk::collect_with_settings(
        &config,
        Vec::new(),
        Vec::new(),
        &unset_settings,
        crate::snyk::deadline(),
    )
    .await;
    {
        let mut tx = pool.begin().await.unwrap();
        crate::snyk::store_run(
            &mut tx,
            &config,
            crate::snyk::Trigger::Manual,
            Some("operator"),
            unset_collected,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let (status, unset_view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{unset_view}");
    for rule_id in [
        crate::snyk::rules::MONITORED_RULE_ID,
        crate::snyk::rules::SLA_RULE_ID,
    ] {
        let entry = test_of(&unset_view, "snyk", rule_id);
        assert_eq!(entry["covers"], false, "{rule_id}: {entry}");
        assert!(
            entry["partialReasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|reason| reason == "setting_not_set"),
            "{rule_id}: {entry}"
        );
        assert_eq!(
            entry["unreadScopes"][0]["targetId"],
            config.scope_id(),
            "{rule_id}: {entry}"
        );
        assert_eq!(
            entry["unreadScopes"][0]["kind"], "organization",
            "{rule_id}: {entry}"
        );
    }

    // 2. Configure scan_window_days on both Snyk rules and run clean scan: both rules become
    // decided and covered (even with 0 open critical/high findings and critical_days/high_days
    // unset).
    {
        let mut tx = pool.begin().await.unwrap();
        for rule_id in [
            crate::snyk::rules::MONITORED_RULE_ID,
            crate::snyk::rules::SLA_RULE_ID,
        ] {
            test_settings::change(
                &mut tx,
                &workspace,
                rule_id,
                &crate::snyk::rules::SCAN_WINDOW_DAYS,
                SettingChange::Operator {
                    value: SettingValue::Days { days: 7 },
                },
                "operator",
            )
            .await
            .unwrap()
            .unwrap();
        }
        tx.commit().await.unwrap();
    }
    let resolved = {
        let mut conn = pool.acquire().await.unwrap();
        crate::snyk::RuleSettings::resolve(&mut conn, &workspace)
            .await
            .unwrap()
    };
    let clean_collected = crate::snyk::collect_with_settings(
        &config,
        Vec::new(),
        Vec::new(),
        &resolved,
        crate::snyk::deadline(),
    )
    .await;
    {
        let mut tx = pool.begin().await.unwrap();
        crate::snyk::store_run(
            &mut tx,
            &config,
            crate::snyk::Trigger::Manual,
            Some("operator"),
            clean_collected,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let (status, decided_view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{decided_view}");
    assert_eq!(connector(&decided_view, "snyk")["state"], "healthy");
    for rule_id in [
        crate::snyk::rules::MONITORED_RULE_ID,
        crate::snyk::rules::SLA_RULE_ID,
    ] {
        let entry = test_of(&decided_view, "snyk", rule_id);
        assert_eq!(entry["covers"], true, "{rule_id}: {entry}");
        assert!(entry["lastCompleteRunAt"].is_string(), "{rule_id}: {entry}");
        assert_eq!(entry["partialReasons"], json!([]), "{rule_id}: {entry}");
        assert_eq!(entry["unreadScopes"], json!([]), "{rule_id}: {entry}");
    }
}

async fn collect_and_store_snyk(pool: &sqlx::PgPool, config: &crate::snyk::Config) {
    let resolved = {
        let mut conn = pool.acquire().await.unwrap();
        crate::snyk::RuleSettings::resolve(&mut conn, config.workspace())
            .await
            .unwrap()
    };
    let collected = crate::snyk::collect_with_settings(
        config,
        Vec::new(),
        Vec::new(),
        &resolved,
        crate::snyk::deadline(),
    )
    .await;
    let mut tx = pool.begin().await.unwrap();
    crate::snyk::store_run(
        &mut tx,
        config,
        crate::snyk::Trigger::Manual,
        Some("operator"),
        collected,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

async fn set_snyk_setting(
    pool: &sqlx::PgPool,
    workspace: &str,
    rule_id: &str,
    parameter: &open_compliance_connectors::test_settings::Parameter,
    change: open_compliance_connectors::test_settings::Change,
) {
    let mut tx = pool.begin().await.unwrap();
    open_compliance_connectors::test_settings::change(
        &mut tx, workspace, rule_id, parameter, change, "operator",
    )
    .await
    .unwrap()
    .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn snyk_coverage_excludes_stale_scans_empty_orgs_and_never_scanned_sla() {
    use open_compliance_connectors::test_settings::{
        Change as SettingChange, Value as SettingValue,
    };

    let pool = database().await;
    let fake_snyk = crate::snyk::test_support::FakeSnyk::start().await;
    let (_dir, token_path) = crate::snyk::test_support::token_file();

    let workspace = access::random_token().unwrap();
    let config = crate::snyk::Config::with_origin_for_test(
        &workspace,
        crate::snyk::Region::Us01,
        Some(crate::snyk::test_support::ORG_NORTHWIND_ID),
        fake_snyk.origin.clone(),
        token_path.clone(),
    );
    let deployment = app(&pool, None).layer(axum::Extension(config.clone()));
    let operator = sign_in(&pool, &deployment, &workspace, "operator", Role::Operator).await;

    for rule_id in [
        crate::snyk::rules::MONITORED_RULE_ID,
        crate::snyk::rules::SLA_RULE_ID,
    ] {
        set_snyk_setting(
            &pool,
            &workspace,
            rule_id,
            &crate::snyk::rules::SCAN_WINDOW_DAYS,
            SettingChange::Operator {
                value: SettingValue::Days { days: 7 },
            },
        )
        .await;
    }
    set_snyk_setting(
        &pool,
        &workspace,
        crate::snyk::rules::SLA_RULE_ID,
        &crate::snyk::rules::CRITICAL_DAYS,
        SettingChange::Operator {
            value: SettingValue::Days { days: 14 },
        },
    )
    .await;
    set_snyk_setting(
        &pool,
        &workspace,
        crate::snyk::rules::SLA_RULE_ID,
        &crate::snyk::rules::HIGH_DAYS,
        SettingChange::Operator {
            value: SettingValue::Days { days: 30 },
        },
    )
    .await;

    // 1. Stale scans (InsufficientEvidence on both rules): neither rule counts as covered.
    fake_snyk.stale_scan();
    collect_and_store_snyk(&pool, &config).await;
    let (status, stale_view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{stale_view}");
    for rule_id in [
        crate::snyk::rules::MONITORED_RULE_ID,
        crate::snyk::rules::SLA_RULE_ID,
    ] {
        let entry = test_of(&stale_view, "snyk", rule_id);
        assert_eq!(
            entry["covers"], false,
            "stale scan must not cover {rule_id}: {entry}"
        );
    }

    // 2. Zero accessible organizations (InsufficientEvidence on both rules): neither rule counts as covered.
    let empty_workspace = access::random_token().unwrap();
    let unpinned_config = crate::snyk::Config::with_origin_for_test(
        &empty_workspace,
        crate::snyk::Region::Us01,
        None,
        fake_snyk.origin.clone(),
        token_path,
    );
    let empty_deployment = app(&pool, None).layer(axum::Extension(unpinned_config.clone()));
    let empty_operator = sign_in(
        &pool,
        &empty_deployment,
        &empty_workspace,
        "operator",
        Role::Operator,
    )
    .await;
    for rule_id in [
        crate::snyk::rules::MONITORED_RULE_ID,
        crate::snyk::rules::SLA_RULE_ID,
    ] {
        set_snyk_setting(
            &pool,
            &empty_workspace,
            rule_id,
            &crate::snyk::rules::SCAN_WINDOW_DAYS,
            SettingChange::Operator {
                value: SettingValue::Days { days: 7 },
            },
        )
        .await;
    }
    fake_snyk.empty_orgs();
    collect_and_store_snyk(&pool, &unpinned_config).await;
    let (status, empty_view) = get(&empty_deployment, ENDPOINT, &empty_operator).await;
    assert_eq!(status, StatusCode::OK, "{empty_view}");
    for rule_id in [
        crate::snyk::rules::MONITORED_RULE_ID,
        crate::snyk::rules::SLA_RULE_ID,
    ] {
        let entry = test_of(&empty_view, "snyk", rule_id);
        assert_eq!(
            entry["covers"], false,
            "empty orgs must not cover {rule_id}: {entry}"
        );
    }

    // 3. Never-scanned repository: monitored rule is a decided Failure (covers: true), while SLA
    //    cannot decide an empty issue list over an unscanned repo (InsufficientEvidence -> covers: false).
    fake_snyk.never_scanned();
    collect_and_store_snyk(&pool, &config).await;
    let (status, never_view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{never_view}");
    assert_eq!(
        test_of(&never_view, "snyk", crate::snyk::rules::MONITORED_RULE_ID)["covers"],
        true,
        "decided monitored failure must cover: {never_view}"
    );
    assert_eq!(
        test_of(&never_view, "snyk", crate::snyk::rules::SLA_RULE_ID)["covers"],
        false,
        "never-scanned repo leaves SLA undecided and must not cover: {never_view}"
    );

    // 4. Decided Failed runs on both rules with matching settings report covers: true.
    fake_snyk.critical_and_high_past_deadline();
    collect_and_store_snyk(&pool, &config).await;
    let (status, failed_view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{failed_view}");
    for rule_id in [
        crate::snyk::rules::MONITORED_RULE_ID,
        crate::snyk::rules::SLA_RULE_ID,
    ] {
        let entry = test_of(&failed_view, "snyk", rule_id);
        assert_eq!(
            entry["covers"], true,
            "decided failure with matching settings must cover {rule_id}: {entry}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn snyk_coverage_invalidates_on_tightened_settings_and_added_in_scope_repositories() {
    use open_compliance_connectors::test_settings::{
        Change as SettingChange, Value as SettingValue,
    };

    use crate::snyk::test_support::{
        ISSUE_CRIT_OVERDUE_ID, IssueSpec, ORG_NORTHWIND_ID, OrgSpec, PROJECT_PAYMENTS_NPM_ID, Page,
        ProjectSpec, TARGET_EMPTY_ID, TARGET_PAYMENTS_ID, TargetSpec, issue_json, json_api_list,
        json_api_single, org_json, project_json, target_json,
    };

    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let fake_snyk = crate::snyk::test_support::FakeSnyk::start().await;
    let (_dir, token_path) = crate::snyk::test_support::token_file();
    let config = crate::snyk::Config::with_origin_for_test(
        &workspace,
        crate::snyk::Region::Us01,
        Some(ORG_NORTHWIND_ID),
        fake_snyk.origin.clone(),
        token_path,
    );
    let deployment = app(&pool, None).layer(axum::Extension(config.clone()));
    let operator = sign_in(&pool, &deployment, &workspace, "operator", Role::Operator).await;

    for rule_id in [
        crate::snyk::rules::MONITORED_RULE_ID,
        crate::snyk::rules::SLA_RULE_ID,
    ] {
        set_snyk_setting(
            &pool,
            &workspace,
            rule_id,
            &crate::snyk::rules::SCAN_WINDOW_DAYS,
            SettingChange::Operator {
                value: SettingValue::Days { days: 7 },
            },
        )
        .await;
    }
    set_snyk_setting(
        &pool,
        &workspace,
        crate::snyk::rules::SLA_RULE_ID,
        &crate::snyk::rules::CRITICAL_DAYS,
        SettingChange::Operator {
            value: SettingValue::Days { days: 14 },
        },
    )
    .await;
    set_snyk_setting(
        &pool,
        &workspace,
        crate::snyk::rules::SLA_RULE_ID,
        &crate::snyk::rules::HIGH_DAYS,
        SettingChange::Operator {
            value: SettingValue::Days { days: 30 },
        },
    )
    .await;

    // 1. Passing run where the repository was scanned 3 days ago (fresh under scan_window_days = 7).
    let now = Utc::now();
    let org = org_json(&OrgSpec {
        id: ORG_NORTHWIND_ID,
        name: "Northwind Engineering",
        slug: "northwind-engineering",
        group_id: None,
        is_personal: false,
    });
    fake_snyk.clear_routes();
    fake_snyk.set_org(
        ORG_NORTHWIND_ID,
        vec![Page::ok(json_api_single(org.clone()))],
    );
    fake_snyk.set_targets(
        ORG_NORTHWIND_ID,
        vec![Page::ok(json_api_list(
            vec![target_json(&TargetSpec {
                id: TARGET_PAYMENTS_ID,
                display_name: "northwind/payments-api",
                url: Some("https://github.com/northwind/payments-api"),
                is_private: true,
                integration_type: "github-cloud-app",
            })],
            None,
        ))],
    );
    fake_snyk.set_projects(
        ORG_NORTHWIND_ID,
        vec![Page::ok(json_api_list(
            vec![project_json(&ProjectSpec {
                id: PROJECT_PAYMENTS_NPM_ID,
                target_id: TARGET_PAYMENTS_ID,
                name: "northwind/payments-api:package.json",
                status: "active",
                project_type: "npm",
                issue_counts_updated_at: Some(now - chrono::Duration::days(3)),
                dependency_total_updated_at: None,
                cli_monitored_at: None,
            })],
            None,
        ))],
    );
    fake_snyk.set_issues(
        ORG_NORTHWIND_ID,
        vec![Page::ok(json_api_list(vec![], None))],
    );

    collect_and_store_snyk(&pool, &config).await;
    let (status, passing_view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{passing_view}");
    for rule_id in [
        crate::snyk::rules::MONITORED_RULE_ID,
        crate::snyk::rules::SLA_RULE_ID,
    ] {
        assert_eq!(
            test_of(&passing_view, "snyk", rule_id)["covers"],
            true,
            "initial passing run must cover {rule_id}: {passing_view}"
        );
    }

    // Tightening scan_window_days from 7 -> 1 makes the 3-day-old scan stale on replay -> covers: false.
    for rule_id in [
        crate::snyk::rules::MONITORED_RULE_ID,
        crate::snyk::rules::SLA_RULE_ID,
    ] {
        set_snyk_setting(
            &pool,
            &workspace,
            rule_id,
            &crate::snyk::rules::SCAN_WINDOW_DAYS,
            SettingChange::Operator {
                value: SettingValue::Days { days: 1 },
            },
        )
        .await;
    }
    let (status, tightened_pass_view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{tightened_pass_view}");
    for rule_id in [
        crate::snyk::rules::MONITORED_RULE_ID,
        crate::snyk::rules::SLA_RULE_ID,
    ] {
        assert_eq!(
            test_of(&tightened_pass_view, "snyk", rule_id)["covers"],
            false,
            "tightened scan_window_days after passing run must invalidate {rule_id}: {tightened_pass_view}"
        );
    }

    // Restoring scan_window_days = 7 recovers coverage; adding a repository to in_scope_repositories
    // invalidates coverage on both rules immediately until a fresh run observes the updated scope.
    for rule_id in [
        crate::snyk::rules::MONITORED_RULE_ID,
        crate::snyk::rules::SLA_RULE_ID,
    ] {
        set_snyk_setting(
            &pool,
            &workspace,
            rule_id,
            &crate::snyk::rules::SCAN_WINDOW_DAYS,
            SettingChange::Operator {
                value: SettingValue::Days { days: 7 },
            },
        )
        .await;
    }
    let (status, restored_view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{restored_view}");
    for rule_id in [
        crate::snyk::rules::MONITORED_RULE_ID,
        crate::snyk::rules::SLA_RULE_ID,
    ] {
        assert_eq!(
            test_of(&restored_view, "snyk", rule_id)["covers"],
            true,
            "{rule_id}: {restored_view}"
        );
    }

    for rule_id in [
        crate::snyk::rules::MONITORED_RULE_ID,
        crate::snyk::rules::SLA_RULE_ID,
    ] {
        set_snyk_setting(
            &pool,
            &workspace,
            rule_id,
            &crate::snyk::rules::IN_SCOPE_REPOSITORIES,
            SettingChange::Operator {
                value: SettingValue::Names {
                    names: vec![
                        "northwind/payments-api".to_owned(),
                        "northwind/new-service".to_owned(),
                    ],
                },
            },
        )
        .await;
    }
    let (status, added_repo_pass_view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{added_repo_pass_view}");
    for rule_id in [
        crate::snyk::rules::MONITORED_RULE_ID,
        crate::snyk::rules::SLA_RULE_ID,
    ] {
        assert_eq!(
            test_of(&added_repo_pass_view, "snyk", rule_id)["covers"],
            false,
            "adding repo to in_scope_repositories after passing run must invalidate {rule_id}: {added_repo_pass_view}"
        );
    }

    // 2. Failing runs on both rules (never-scanned repo + 3-day-old active repo with overdue critical):
    //    tightening scan_window_days introduces a new stale repo (invalidating coverage even though
    //    outcome stays Failed), and adding another repo to in_scope_repositories also invalidates.
    for rule_id in [
        crate::snyk::rules::MONITORED_RULE_ID,
        crate::snyk::rules::SLA_RULE_ID,
    ] {
        set_snyk_setting(
            &pool,
            &workspace,
            rule_id,
            &crate::snyk::rules::IN_SCOPE_REPOSITORIES,
            SettingChange::Operator {
                value: SettingValue::Names {
                    names: vec![
                        "northwind/payments-api".to_owned(),
                        "northwind/unscanned-service".to_owned(),
                    ],
                },
            },
        )
        .await;
    }
    fake_snyk.clear_routes();
    fake_snyk.set_org(ORG_NORTHWIND_ID, vec![Page::ok(json_api_single(org))]);
    fake_snyk.set_targets(
        ORG_NORTHWIND_ID,
        vec![Page::ok(json_api_list(
            vec![
                target_json(&TargetSpec {
                    id: TARGET_PAYMENTS_ID,
                    display_name: "northwind/payments-api",
                    url: Some("https://github.com/northwind/payments-api"),
                    is_private: true,
                    integration_type: "github-cloud-app",
                }),
                target_json(&TargetSpec {
                    id: TARGET_EMPTY_ID,
                    display_name: "northwind/unscanned-service",
                    url: Some("https://github.com/northwind/unscanned-service"),
                    is_private: true,
                    integration_type: "github-cloud-app",
                }),
            ],
            None,
        ))],
    );
    fake_snyk.set_projects(
        ORG_NORTHWIND_ID,
        vec![Page::ok(json_api_list(
            vec![project_json(&ProjectSpec {
                id: PROJECT_PAYMENTS_NPM_ID,
                target_id: TARGET_PAYMENTS_ID,
                name: "northwind/payments-api:package.json",
                status: "active",
                project_type: "npm",
                issue_counts_updated_at: Some(now - chrono::Duration::days(3)),
                dependency_total_updated_at: None,
                cli_monitored_at: None,
            })],
            None,
        ))],
    );
    fake_snyk.set_issues(
        ORG_NORTHWIND_ID,
        vec![Page::ok(json_api_list(
            vec![issue_json(&IssueSpec {
                id: ISSUE_CRIT_OVERDUE_ID,
                key: "SNYK-JS-AXIOS-999001",
                title: "Critical SSRF past remediation deadline",
                severity: "critical",
                status: "open",
                ignored: false,
                ignore_id: None,
                created_at: now - chrono::Duration::days(45),
                scan_item_id: PROJECT_PAYMENTS_NPM_ID,
                scan_item_type: "project",
                project_status: Some("active"),
                cvss_score: Some(9.8),
            })],
            None,
        ))],
    );

    collect_and_store_snyk(&pool, &config).await;
    let (status, failing_view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{failing_view}");
    for rule_id in [
        crate::snyk::rules::MONITORED_RULE_ID,
        crate::snyk::rules::SLA_RULE_ID,
    ] {
        assert_eq!(
            test_of(&failing_view, "snyk", rule_id)["covers"],
            true,
            "decided failing run must cover {rule_id}: {failing_view}"
        );
    }

    // Tighten scan_window_days 7 -> 1: payments-api becomes stale, so BOTH failing rules lose coverage.
    for rule_id in [
        crate::snyk::rules::MONITORED_RULE_ID,
        crate::snyk::rules::SLA_RULE_ID,
    ] {
        set_snyk_setting(
            &pool,
            &workspace,
            rule_id,
            &crate::snyk::rules::SCAN_WINDOW_DAYS,
            SettingChange::Operator {
                value: SettingValue::Days { days: 1 },
            },
        )
        .await;
    }
    let (status, tightened_fail_view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{tightened_fail_view}");
    for rule_id in [
        crate::snyk::rules::MONITORED_RULE_ID,
        crate::snyk::rules::SLA_RULE_ID,
    ] {
        assert_eq!(
            test_of(&tightened_fail_view, "snyk", rule_id)["covers"],
            false,
            "tightened scan_window_days after failing run introducing stale repo must invalidate {rule_id}: {tightened_fail_view}"
        );
    }

    // Restore scan_window_days = 7, then add a repo to in_scope_repositories after the failing run.
    for rule_id in [
        crate::snyk::rules::MONITORED_RULE_ID,
        crate::snyk::rules::SLA_RULE_ID,
    ] {
        set_snyk_setting(
            &pool,
            &workspace,
            rule_id,
            &crate::snyk::rules::SCAN_WINDOW_DAYS,
            SettingChange::Operator {
                value: SettingValue::Days { days: 7 },
            },
        )
        .await;
    }
    let (status, restored_fail_view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{restored_fail_view}");
    for rule_id in [
        crate::snyk::rules::MONITORED_RULE_ID,
        crate::snyk::rules::SLA_RULE_ID,
    ] {
        assert_eq!(
            test_of(&restored_fail_view, "snyk", rule_id)["covers"],
            true,
            "{rule_id}: {restored_fail_view}"
        );
    }

    for rule_id in [
        crate::snyk::rules::MONITORED_RULE_ID,
        crate::snyk::rules::SLA_RULE_ID,
    ] {
        set_snyk_setting(
            &pool,
            &workspace,
            rule_id,
            &crate::snyk::rules::IN_SCOPE_REPOSITORIES,
            SettingChange::Operator {
                value: SettingValue::Names {
                    names: vec![
                        "northwind/payments-api".to_owned(),
                        "northwind/unscanned-service".to_owned(),
                        "northwind/added-after-failure".to_owned(),
                    ],
                },
            },
        )
        .await;
    }
    let (status, added_repo_fail_view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{added_repo_fail_view}");
    for rule_id in [
        crate::snyk::rules::MONITORED_RULE_ID,
        crate::snyk::rules::SLA_RULE_ID,
    ] {
        assert_eq!(
            test_of(&added_repo_fail_view, "snyk", rule_id)["covers"],
            false,
            "adding repo to in_scope_repositories after failing run must invalidate {rule_id}: {added_repo_fail_view}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn people_joins_coverage_tracks_per_rule_decidedness_and_setting_replay() {
    use chrono::Duration;
    use open_compliance_connectors::{
        hr_roster::{self, Person, Roster, Status},
        test_settings::{
            self, Change as SettingChange, Parameter, TestParameterValue as SettingValue,
        },
    };

    use crate::people_joins::rules::{
        ACCEPTED_OUTCOMES, BACKGROUND_CHECK_BEFORE_START, EXEMPT_ROLES_OR_COUNTRIES, LOOKBACK_DAYS,
        MATCH_KEY, MAX_UNMATCHED_RECORDS, RECURRENCE_DAYS, SELECTED_TRAINING_CONTENT,
        START_DATE_TOLERANCE_DAYS, TRAINING_COMPLETED_ANNUALLY, TRAINING_COMPLETED_ON_HIRE,
        TRAINING_DUE_DAYS,
    };

    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let deployment = app(&pool, None);
    let operator = sign_in(&pool, &deployment, &workspace, "operator", Role::Operator).await;
    activate(&deployment, &operator, &workspace, ISO, true).await;

    let today = Utc::now().date_naive();
    let mk_person = |id: &str, email: &str, days_ago: i64| Person {
        id: id.to_owned(),
        status: Status::Active,
        source_status: "Active".to_owned(),
        start_date: Some(today - Duration::days(days_ago)),
        end_date: None,
        work_email: Some(email.to_owned()),
        manager_id: None,
        department: Some("Engineering".to_owned()),
        title: Some("Engineer".to_owned()),
        sources: Vec::new(),
        country: Some("US".to_owned()),
        candidate_id: Some(format!("cand-{id}")),
        screening: None,
    };

    // 1. InsufficientEvidence runs (unset settings + missing imports) report covers: false.
    {
        let mut tx = pool.begin().await.unwrap();
        hr_roster::record(
            &mut tx,
            &workspace,
            Provider::Bamboohr,
            &Roster {
                as_of: Utc::now() - Duration::minutes(10),
                complete: true,
                people: vec![
                    mk_person("bhr-1", "alice@northwind.example", 20),
                    mk_person("bhr-2", "veteran@northwind.example", 420),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let (status, run_ie) = post(&deployment, "/api/people-joins/runs", &operator, json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{run_ie}");
    assert_eq!(
        run_ie["backgroundCheck"]["outcome"],
        "insufficient_evidence"
    );
    assert_eq!(run_ie["trainingOnHire"]["outcome"], "insufficient_evidence");
    assert_eq!(run_ie["trainingAnnual"]["outcome"], "insufficient_evidence");

    let (status, view_ie) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view_ie}");
    for rule_id in [
        BACKGROUND_CHECK_BEFORE_START.id,
        TRAINING_COMPLETED_ON_HIRE.id,
        TRAINING_COMPLETED_ANNUALLY.id,
    ] {
        assert_eq!(
            test_of(&view_ie, "people_joins", rule_id)["covers"],
            false,
            "InsufficientEvidence must not cover for {rule_id}"
        );
    }

    // 2. Configure all settings, seed a veteran-only roster (0 joiners in lookback) + imports:
    //    background_check & training_on_hire are NotApplicable (coverage=complete) -> covers: false;
    //    training_annual is Passed -> covers: true!
    {
        let mut tx = pool.begin().await.unwrap();
        let changes: [(&str, &Parameter, SettingChange); 15] = [
            (
                BACKGROUND_CHECK_BEFORE_START.id,
                &LOOKBACK_DAYS,
                SettingChange::Operator {
                    value: SettingValue::Days { days: 90 },
                },
            ),
            (
                BACKGROUND_CHECK_BEFORE_START.id,
                &START_DATE_TOLERANCE_DAYS,
                SettingChange::Operator {
                    value: SettingValue::Days { days: 5 },
                },
            ),
            (
                BACKGROUND_CHECK_BEFORE_START.id,
                &ACCEPTED_OUTCOMES,
                SettingChange::Operator {
                    value: SettingValue::Names {
                        names: vec!["clear".to_owned()],
                    },
                },
            ),
            (
                BACKGROUND_CHECK_BEFORE_START.id,
                &EXEMPT_ROLES_OR_COUNTRIES,
                SettingChange::None,
            ),
            (
                BACKGROUND_CHECK_BEFORE_START.id,
                &MATCH_KEY,
                SettingChange::Operator {
                    value: SettingValue::Label {
                        label: "work_email".to_owned(),
                    },
                },
            ),
            (
                BACKGROUND_CHECK_BEFORE_START.id,
                &MAX_UNMATCHED_RECORDS,
                SettingChange::Operator {
                    value: SettingValue::Count { count: 1 },
                },
            ),
            (
                TRAINING_COMPLETED_ON_HIRE.id,
                &LOOKBACK_DAYS,
                SettingChange::Operator {
                    value: SettingValue::Days { days: 90 },
                },
            ),
            (
                TRAINING_COMPLETED_ON_HIRE.id,
                &TRAINING_DUE_DAYS,
                SettingChange::Operator {
                    value: SettingValue::Days { days: 30 },
                },
            ),
            (
                TRAINING_COMPLETED_ON_HIRE.id,
                &SELECTED_TRAINING_CONTENT,
                SettingChange::Operator {
                    value: SettingValue::Names {
                        names: vec!["Security Onboarding".to_owned()],
                    },
                },
            ),
            (
                TRAINING_COMPLETED_ON_HIRE.id,
                &EXEMPT_ROLES_OR_COUNTRIES,
                SettingChange::None,
            ),
            (
                TRAINING_COMPLETED_ON_HIRE.id,
                &MAX_UNMATCHED_RECORDS,
                SettingChange::Operator {
                    value: SettingValue::Count { count: 1 },
                },
            ),
            (
                TRAINING_COMPLETED_ANNUALLY.id,
                &RECURRENCE_DAYS,
                SettingChange::Operator {
                    value: SettingValue::Days { days: 365 },
                },
            ),
            (
                TRAINING_COMPLETED_ANNUALLY.id,
                &SELECTED_TRAINING_CONTENT,
                SettingChange::None,
            ),
            (
                TRAINING_COMPLETED_ANNUALLY.id,
                &EXEMPT_ROLES_OR_COUNTRIES,
                SettingChange::None,
            ),
            (
                TRAINING_COMPLETED_ANNUALLY.id,
                &MAX_UNMATCHED_RECORDS,
                SettingChange::Operator {
                    value: SettingValue::Count { count: 1 },
                },
            ),
        ];
        for (rule_id, param, change) in changes {
            test_settings::change(&mut tx, &workspace, rule_id, param, change, "operator")
                .await
                .unwrap()
                .unwrap();
        }
        hr_roster::record(
            &mut tx,
            &workspace,
            Provider::Bamboohr,
            &Roster {
                as_of: Utc::now() - Duration::minutes(5),
                complete: true,
                people: vec![mk_person("bhr-2", "veteran@northwind.example", 420)],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let screened_on = today - Duration::days(22);
    let annual_on = today - Duration::days(30);
    let (status, _) = post(
        &deployment,
        "/api/people-joins/screening-imports",
        &operator,
        json!({
            "sourceKind": "screening_csv",
            "sourceName": "Checkr export",
            "csv": format!("work_email,status,outcome_category,completed_on\nalice@northwind.example,completed,clear,{screened_on}\n"),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = post(
        &deployment,
        "/api/people-joins/training-imports",
        &operator,
        json!({
            "sourceKind": "knowbe4_csv",
            "sourceName": "KnowBe4 export",
            "csv": format!("work_email,campaign_name,status,completed_on\nveteran@northwind.example,Annual Security,completed,{annual_on}\n"),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, run_na) = post(&deployment, "/api/people-joins/runs", &operator, json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{run_na}");
    assert_eq!(run_na["backgroundCheck"]["outcome"], "not_applicable");
    assert_eq!(run_na["backgroundCheck"]["coverage"], "complete");
    assert_eq!(run_na["trainingOnHire"]["outcome"], "not_applicable");
    assert_eq!(run_na["trainingOnHire"]["coverage"], "complete");
    assert_eq!(run_na["trainingAnnual"]["outcome"], "passed");

    let (status, view_na) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view_na}");
    assert_eq!(
        test_of(&view_na, "people_joins", BACKGROUND_CHECK_BEFORE_START.id)["covers"],
        false,
        "NotApplicable must not cover background-check rule"
    );
    assert_eq!(
        test_of(&view_na, "people_joins", TRAINING_COMPLETED_ON_HIRE.id)["covers"],
        false,
        "NotApplicable must not cover on-hire training rule"
    );
    assert_eq!(
        test_of(&view_na, "people_joins", TRAINING_COMPLETED_ANNUALLY.id)["covers"],
        true,
        "Passed annual training rule must cover"
    );

    // 3. Roster with two joiners (alice screened, bob unmatched -> background_check Failed; both
    //    completed onboarding 5 days after start -> training_on_hire Passed; veteran -> annual
    //    Passed). Both Failed and Passed report covers: true.
    {
        let mut tx = pool.begin().await.unwrap();
        hr_roster::record(
            &mut tx,
            &workspace,
            Provider::Bamboohr,
            &Roster {
                as_of: Utc::now() - Duration::minutes(1),
                complete: true,
                people: vec![
                    mk_person("bhr-1", "alice@northwind.example", 20),
                    mk_person("bhr-3", "bob@northwind.example", 40),
                    mk_person("bhr-2", "veteran@northwind.example", 420),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let alice_trained = today - Duration::days(15);
    let bob_trained = today - Duration::days(35);
    let (status, _) = post(
        &deployment,
        "/api/people-joins/training-imports",
        &operator,
        json!({
            "sourceKind": "knowbe4_csv",
            "sourceName": "KnowBe4 export full",
            "csv": format!(
                "work_email,campaign_name,status,completed_on\n\
                 alice@northwind.example,Security Onboarding,completed,{alice_trained}\n\
                 bob@northwind.example,Security Onboarding,completed,{bob_trained}\n\
                 veteran@northwind.example,Annual Security,completed,{annual_on}\n"
            ),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, run_decided) =
        post(&deployment, "/api/people-joins/runs", &operator, json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{run_decided}");
    assert_eq!(run_decided["backgroundCheck"]["outcome"], "failed");
    assert_eq!(run_decided["trainingOnHire"]["outcome"], "passed");
    assert_eq!(run_decided["trainingAnnual"]["outcome"], "passed");

    let (status, view_decided) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view_decided}");
    let bg_decided = test_of(
        &view_decided,
        "people_joins",
        BACKGROUND_CHECK_BEFORE_START.id,
    );
    let bg_last_complete = bg_decided["lastCompleteRunAt"]
        .as_str()
        .expect("background_check must record lastCompleteRunAt")
        .to_owned();
    let hire_decided = test_of(&view_decided, "people_joins", TRAINING_COMPLETED_ON_HIRE.id);
    let hire_last_complete = hire_decided["lastCompleteRunAt"]
        .as_str()
        .expect("training_on_hire must record lastCompleteRunAt")
        .to_owned();
    for rule_id in [
        BACKGROUND_CHECK_BEFORE_START.id,
        TRAINING_COMPLETED_ON_HIRE.id,
        TRAINING_COMPLETED_ANNUALLY.id,
    ] {
        assert_eq!(
            test_of(&view_decided, "people_joins", rule_id)["covers"],
            true,
            "Decided Passed/Failed run must cover {rule_id}"
        );
    }

    // 4. Tighten max_unmatched_records (1 -> 0) on background_check so the 1 unmatched joiner
    //    replays to InsufficientEvidence, and clear training_due_days on training_on_hire so
    //    post-start completions replay to InsufficientEvidence — both flip covers to false without
    //    re-running while preserving lastCompleteRunAt and keeping training_annual covered.
    {
        let mut tx = pool.begin().await.unwrap();
        test_settings::change(
            &mut tx,
            &workspace,
            BACKGROUND_CHECK_BEFORE_START.id,
            &MAX_UNMATCHED_RECORDS,
            SettingChange::Operator {
                value: SettingValue::Count { count: 0 },
            },
            "operator",
        )
        .await
        .unwrap()
        .unwrap();
        test_settings::change(
            &mut tx,
            &workspace,
            TRAINING_COMPLETED_ON_HIRE.id,
            &TRAINING_DUE_DAYS,
            SettingChange::Cleared,
            "operator",
        )
        .await
        .unwrap()
        .unwrap();
        tx.commit().await.unwrap();
    }

    let (status, view_after_settings) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view_after_settings}");
    let bg_after = test_of(
        &view_after_settings,
        "people_joins",
        BACKGROUND_CHECK_BEFORE_START.id,
    );
    assert_eq!(bg_after["covers"], false, "{bg_after}");
    assert_eq!(bg_after["lastCompleteRunAt"], bg_last_complete);
    let hire_after = test_of(
        &view_after_settings,
        "people_joins",
        TRAINING_COMPLETED_ON_HIRE.id,
    );
    assert_eq!(hire_after["covers"], false, "{hire_after}");
    assert_eq!(hire_after["lastCompleteRunAt"], hire_last_complete);
    assert_eq!(
        test_of(
            &view_after_settings,
            "people_joins",
            TRAINING_COMPLETED_ANNUALLY.id
        )["covers"],
        true,
        "untouched annual training rule must remain covered"
    );

    // 5. Clearing recurrence_days on training_annual flips it to covers: false too.
    {
        let mut tx = pool.begin().await.unwrap();
        test_settings::change(
            &mut tx,
            &workspace,
            TRAINING_COMPLETED_ANNUALLY.id,
            &RECURRENCE_DAYS,
            SettingChange::Cleared,
            "operator",
        )
        .await
        .unwrap()
        .unwrap();
        tx.commit().await.unwrap();
    }
    let (status, view_annual_cleared) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view_annual_cleared}");
    assert_eq!(
        test_of(
            &view_annual_cleared,
            "people_joins",
            TRAINING_COMPLETED_ANNUALLY.id
        )["covers"],
        false
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn github_undecided_feature_off_alert_sla_runs_never_cover_or_inflate_framework_counts() {
    use crate::github_tests::rules::{
        CODE_SCANNING, CODE_SCANNING_CRITICAL_HIGH, DEPENDABOT_CRITICAL, DEPENDABOT_HIGH,
        DEPENDABOT_MEDIUM_LOW,
    };

    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2, true).await;
    schedule_github(&pool, &workspace).await;
    select_repositories(&pool, &workspace, &[77]).await;
    record_health(&pool, &workspace, Provider::Github, HealthState::Verified).await;

    let now = Utc::now();
    // Record complete-coverage InsufficientEvidence runs for all four off alert-SLA rules (the
    // exact shape alerts::result produces when Dependabot alerts or code scanning are off).
    for rule in [
        DEPENDABOT_CRITICAL,
        DEPENDABOT_HIGH,
        DEPENDABOT_MEDIUM_LOW,
        CODE_SCANNING_CRITICAL_HIGH,
    ] {
        let result = CheckResult::new(
            Collection {
                rule,
                target: Target {
                    id: "77".to_owned(),
                    name: "northwind/77".to_owned(),
                },
                run: CollectionRun {
                    requested_scope: vec!["77".to_owned()],
                    window_from: None,
                    as_of: now,
                    collector_version: "github-settings-collector@1",
                    started_at: now,
                    finished_at: now,
                },
                coverage: Coverage::complete(),
            },
            Outcome::InsufficientEvidence,
            Vec::new(),
            format!("{} on northwind/77.", rule.title),
        );
        let mut tx = pool.begin().await.unwrap();
        checks::record(&mut tx, &workspace, &result).await.unwrap();
        tx.commit().await.unwrap();
    }

    let (status, view) = get(&app, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(connector(&view, "github")["state"], "healthy");
    for rule in [
        DEPENDABOT_CRITICAL,
        DEPENDABOT_HIGH,
        DEPENDABOT_MEDIUM_LOW,
        CODE_SCANNING_CRITICAL_HIGH,
    ] {
        let entry = test_of(&view, "github", rule.id);
        assert_eq!(
            entry["covers"], false,
            "undecided InsufficientEvidence run must not cover {}: {entry}",
            rule.id
        );
        assert!(
            entry["lastCompleteRunAt"].is_string(),
            "complete-coverage undecided run preserves lastCompleteRunAt for {}: {entry}",
            rule.id
        );
        assert_eq!(entry["partialReasons"], json!([]), "{}: {entry}", rule.id);
        assert_eq!(entry["unreadScopes"], json!([]), "{}: {entry}", rule.id);
    }
    assert_eq!(
        framework(&view, SOC2.0)["covered"],
        0,
        "undecided alert-SLA runs must not inflate SOC 2 covered requirement count: {view}"
    );

    // Recording a decided Failed check for CODE_SCANNING covers CODE_SCANNING while keeping the
    // undecided alert-SLA rules uncovered.
    let failed = CheckResult::new(
        Collection {
            rule: CODE_SCANNING,
            target: Target {
                id: "77".to_owned(),
                name: "northwind/77".to_owned(),
            },
            run: CollectionRun {
                requested_scope: vec!["77".to_owned()],
                window_from: None,
                as_of: now,
                collector_version: "github-settings-collector@1",
                started_at: now,
                finished_at: now,
            },
            coverage: Coverage::complete(),
        },
        Outcome::Failed,
        Vec::new(),
        format!("{} on northwind/77.", CODE_SCANNING.title),
    );
    {
        let mut tx = pool.begin().await.unwrap();
        checks::record(&mut tx, &workspace, &failed).await.unwrap();
        tx.commit().await.unwrap();
    }
    let (status, after_failed) = get(&app, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{after_failed}");
    assert_eq!(
        test_of(&after_failed, "github", CODE_SCANNING.id)["covers"],
        true
    );
    assert_eq!(
        test_of(&after_failed, "github", CODE_SCANNING_CRITICAL_HIGH.id)["covers"],
        false
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn tenable_vm_coverage_tracks_unset_settings_and_decided_runs() {
    use open_compliance_connectors::test_settings::{
        self, Change as SettingChange, Value as SettingValue,
    };

    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let fake = crate::tenable_vm::test_support::FakeTenableVm::start().await;
    let (_dir, access_path, secret_path) = crate::tenable_vm::test_support::key_files();
    let config = crate::tenable_vm::Config::with_origin_for_test(
        &workspace,
        crate::tenable_vm::Deployment::Cloud,
        fake.origin.clone(),
        access_path,
        secret_path,
    );

    let deployment = app(&pool, None).layer(axum::Extension(config.clone()));
    let operator = sign_in(&pool, &deployment, &workspace, "operator", Role::Operator).await;

    // 1. Run with scan_window_days unset: neither Tenable VM rule counts as covered, while the
    // configured scope stays listed with SettingNotSet unread reason.
    let unset_settings = crate::tenable_vm::RuleSettings::defaults();
    let unset_collected = crate::tenable_vm::collect_with_settings(
        &config,
        Vec::new(),
        &unset_settings,
        crate::tenable_vm::deadline(),
    )
    .await;
    {
        let mut tx = pool.begin().await.unwrap();
        crate::tenable_vm::store_run(
            &mut tx,
            &config,
            crate::tenable_vm::Trigger::Manual,
            Some("operator"),
            unset_collected,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let (status, unset_view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{unset_view}");
    for rule_id in [
        crate::tenable_vm::rules::SCANNED_RULE_ID,
        crate::tenable_vm::rules::SLA_RULE_ID,
    ] {
        let entry = test_of(&unset_view, "tenable_vm", rule_id);
        assert_eq!(entry["covers"], false, "{rule_id}: {entry}");
        assert!(
            entry["partialReasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|reason| reason == "setting_not_set"),
            "{rule_id}: {entry}"
        );
        assert_eq!(
            entry["unreadScopes"][0]["targetId"],
            config.scope_id(),
            "{rule_id}: {entry}"
        );
        assert_eq!(
            entry["unreadScopes"][0]["kind"], "account",
            "{rule_id}: {entry}"
        );
    }

    // 2. Configure scan_window_days on both Tenable VM rules and run clean scan: both rules become
    // decided and covered.
    {
        let mut tx = pool.begin().await.unwrap();
        for rule_id in [
            crate::tenable_vm::rules::SCANNED_RULE_ID,
            crate::tenable_vm::rules::SLA_RULE_ID,
        ] {
            test_settings::change(
                &mut tx,
                &workspace,
                rule_id,
                &crate::tenable_vm::rules::SCAN_WINDOW_DAYS,
                SettingChange::Operator {
                    value: SettingValue::Days { days: 7 },
                },
                "operator",
            )
            .await
            .unwrap()
            .unwrap();
        }
        tx.commit().await.unwrap();
    }
    let resolved = {
        let mut conn = pool.acquire().await.unwrap();
        crate::tenable_vm::RuleSettings::resolve(&mut conn, &workspace)
            .await
            .unwrap()
    };
    let clean_collected = crate::tenable_vm::collect_with_settings(
        &config,
        Vec::new(),
        &resolved,
        crate::tenable_vm::deadline(),
    )
    .await;
    {
        let mut tx = pool.begin().await.unwrap();
        crate::tenable_vm::store_run(
            &mut tx,
            &config,
            crate::tenable_vm::Trigger::Manual,
            Some("operator"),
            clean_collected,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let (status, decided_view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{decided_view}");
    assert_eq!(connector(&decided_view, "tenable_vm")["state"], "healthy");
    for rule_id in [
        crate::tenable_vm::rules::SCANNED_RULE_ID,
        crate::tenable_vm::rules::SLA_RULE_ID,
    ] {
        let entry = test_of(&decided_view, "tenable_vm", rule_id);
        assert_eq!(entry["covers"], true, "{rule_id}: {entry}");
        assert!(entry["lastCompleteRunAt"].is_string(), "{rule_id}: {entry}");
        assert_eq!(entry["partialReasons"], json!([]), "{rule_id}: {entry}");
        assert_eq!(entry["unreadScopes"], json!([]), "{rule_id}: {entry}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn qualys_vmdr_coverage_tracks_unset_settings_and_decided_runs() {
    use open_compliance_connectors::test_settings::{
        self, Change as SettingChange, Value as SettingValue,
    };

    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let fake = crate::qualys_vmdr::test_support::FakeQualysVmdr::start().await;
    let (_dir, user_path, pass_path) = crate::qualys_vmdr::test_support::credential_files();
    let config = crate::qualys_vmdr::Config::with_origin_for_test(
        &workspace,
        crate::qualys_vmdr::QualysPlatform::Us1,
        fake.origin.clone(),
        user_path,
        pass_path,
    );

    let deployment = app(&pool, None).layer(axum::Extension(config.clone()));
    let operator = sign_in(&pool, &deployment, &workspace, "operator", Role::Operator).await;

    // 1. Run with scan_window_days unset: neither Qualys VMDR rule counts as covered.
    let unset_settings = crate::qualys_vmdr::RuleSettings::defaults();
    let unset_collected = crate::qualys_vmdr::collect_with_settings(
        &config,
        Vec::new(),
        &unset_settings,
        crate::qualys_vmdr::deadline(),
    )
    .await;
    {
        let mut tx = pool.begin().await.unwrap();
        crate::qualys_vmdr::store_run(
            &mut tx,
            &config,
            crate::qualys_vmdr::Trigger::Manual,
            Some("operator"),
            unset_collected,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let (status, unset_view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{unset_view}");
    for rule_id in [
        crate::qualys_vmdr::rules::SCANNED_RULE_ID,
        crate::qualys_vmdr::rules::SLA_RULE_ID,
    ] {
        let entry = test_of(&unset_view, "qualys_vmdr", rule_id);
        assert_eq!(entry["covers"], false, "{rule_id}: {entry}");
        assert!(
            entry["partialReasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|reason| reason == "setting_not_set"),
            "{rule_id}: {entry}"
        );
        assert_eq!(
            entry["unreadScopes"][0]["targetId"],
            config.scope_id(),
            "{rule_id}: {entry}"
        );
        assert_eq!(
            entry["unreadScopes"][0]["kind"], "account",
            "{rule_id}: {entry}"
        );
    }

    // 2. Configure scan_window_days on both Qualys VMDR rules and run clean scan: both rules become
    // decided and covered.
    {
        let mut tx = pool.begin().await.unwrap();
        for rule_id in [
            crate::qualys_vmdr::rules::SCANNED_RULE_ID,
            crate::qualys_vmdr::rules::SLA_RULE_ID,
        ] {
            test_settings::change(
                &mut tx,
                &workspace,
                rule_id,
                &crate::qualys_vmdr::rules::SCAN_WINDOW_DAYS,
                SettingChange::Operator {
                    value: SettingValue::Days { days: 7 },
                },
                "operator",
            )
            .await
            .unwrap()
            .unwrap();
        }
        tx.commit().await.unwrap();
    }
    let resolved = {
        let mut conn = pool.acquire().await.unwrap();
        crate::qualys_vmdr::RuleSettings::resolve(&mut conn, &workspace)
            .await
            .unwrap()
    };
    let clean_collected = crate::qualys_vmdr::collect_with_settings(
        &config,
        Vec::new(),
        &resolved,
        crate::qualys_vmdr::deadline(),
    )
    .await;
    {
        let mut tx = pool.begin().await.unwrap();
        crate::qualys_vmdr::store_run(
            &mut tx,
            &config,
            crate::qualys_vmdr::Trigger::Manual,
            Some("operator"),
            clean_collected,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let (status, decided_view) = get(&deployment, ENDPOINT, &operator).await;
    assert_eq!(status, StatusCode::OK, "{decided_view}");
    assert_eq!(connector(&decided_view, "qualys_vmdr")["state"], "healthy");
    for rule_id in [
        crate::qualys_vmdr::rules::SCANNED_RULE_ID,
        crate::qualys_vmdr::rules::SLA_RULE_ID,
    ] {
        let entry = test_of(&decided_view, "qualys_vmdr", rule_id);
        assert_eq!(entry["covers"], true, "{rule_id}: {entry}");
        assert!(entry["lastCompleteRunAt"].is_string(), "{rule_id}: {entry}");
        assert_eq!(entry["partialReasons"], json!([]), "{rule_id}: {entry}");
        assert_eq!(entry["unreadScopes"], json!([]), "{rule_id}: {entry}");
    }
}
