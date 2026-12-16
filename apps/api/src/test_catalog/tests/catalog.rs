use super::*;

#[test]
fn shipped_catalog_is_valid() {
    assert_eq!(validate(SHIPPED, shipped_library()), Ok(()));
    assert!(ensure_shipped_valid().is_ok());
}

/// A test that replays several exports holds the list once per call in its own frame, so what the
/// list hands out must stay as cheap to move as a vector's iterator, however many connectors ship.
#[test]
fn replayable_rules_hands_out_only_a_vector_iterator() {
    assert_eq!(
        std::mem::size_of_val(&super::replayable_rules()),
        std::mem::size_of::<std::vec::IntoIter<RuleIdentity>>()
    );
}

/// A shipped test whose rule the replay list does not know has its check record refused on
/// download, so every catalog entry must be replayable with the same identity, and each version
/// it lists with the same rule and provider.
#[test]
fn every_shipped_rule_is_replayable() {
    let replayable: Vec<RuleIdentity> = super::replayable_rules().collect();
    let mut missing: Vec<&str> = Vec::new();
    for entry in SHIPPED {
        let rule = entry.rule;
        if !replayable.iter().any(|known| {
            known.id == rule.id
                && known.version == rule.version
                && known.provider == rule.provider
                && known.permissions == rule.permissions
        }) {
            missing.push(rule.version);
        }
        for version in entry.versions {
            if !replayable.iter().any(|known| {
                known.id == rule.id
                    && known.version == version.version
                    && known.provider == rule.provider
            }) {
                missing.push(version.version);
            }
        }
    }
    missing.dedup();
    assert!(
        missing.is_empty(),
        "missing from replayable_rules: {missing:?}"
    );
}

#[test]
fn saas_platform_bumped_rules_preserve_v1_catalog_replay_and_judges() {
    const BUMPED_RULES: [(&str, bool); 6] = [
        ("jumpcloud.users-mfa-configured", true),
        ("supabase-security-advisor-rls-protected", false),
        ("supabase-security-advisor-no-critical-findings", false),
        ("vercel-env-no-readable-secrets", true),
        ("vercel-waf-enabled", false),
        ("cloudflare-waf-managed-rules-enabled", false),
    ];

    let replayable_versions: BTreeSet<&'static str> =
        super::replayable_rules().map(|rule| rule.version).collect();
    let judges = super::replay_judges();
    let judge_versions: BTreeSet<(&'static str, &'static str)> = judges
        .iter()
        .map(|judge| (judge.rule_id, judge.rule_version))
        .collect();
    let library = shipped_library();
    assert!(
        library.version >= 38,
        "bumped rule versions require starter library version 38 or newer"
    );

    for (rule_id, has_judge) in BUMPED_RULES {
        let v1 = format!("{rule_id}@1");
        let v2 = format!("{rule_id}@2");

        let entry = super::find(SHIPPED, rule_id)
            .unwrap_or_else(|| panic!("{rule_id} missing from SHIPPED catalog"));
        assert_eq!(entry.rule.version, v2, "{rule_id} must run at @2");
        assert!(
            entry.versions.len() >= 2,
            "{rule_id} must retain historical @1 alongside @2"
        );
        assert_eq!(
            entry.versions[0].version, v2,
            "{rule_id} versions[0] must be @2"
        );
        assert_eq!(
            entry.versions[1].version, v1,
            "{rule_id} versions[1] must retain @1"
        );

        assert!(
            replayable_versions.contains(v2.as_str()),
            "{v2} missing from replayable_rules"
        );
        assert!(
            replayable_versions.contains(v1.as_str()),
            "{v1} missing from replayable_rules"
        );

        if has_judge {
            assert!(
                judge_versions.contains(&(rule_id, v2.as_str())),
                "{v2} missing from replay_judges"
            );
            assert!(
                judge_versions.contains(&(rule_id, v1.as_str())),
                "{v1} missing from replay_judges"
            );
        }

        let names_v2 = library
            .entries
            .iter()
            .any(|starter| starter.named_rules().any(|rule| rule == v2.as_str()));
        let names_v1 = library
            .entries
            .iter()
            .any(|starter| starter.named_rules().any(|rule| rule == v1.as_str()));
        assert!(names_v2, "{v2} must be named by the starter library");
        assert!(!names_v1, "{v1} must not remain in the starter library");
    }
}

#[test]
fn essential_eight_azure_entra_and_google_workspace_rules_are_cataloged_replayable_and_linked() {
    let azure_ids = [
        "azure-defender-vulnerability-sla",
        "azure-backup-vault-rbac-controls",
        "azure-machine-config-windows-hardening",
        "azure-defender-vulnerability-scanning-coverage",
        "azure-monitor-dcr-windows-event-logging",
        "azure-vm-os-version-and-eol",
        "azure-vm-os-release-currency",
        "azure-backup-coverage-and-jobs",
        "azure-backup-restore-jobs",
        "azure-backup-vault-immutability-lock",
        "azure-backup-vault-security-and-resilience",
        "azure-unsupported-online-service-runtimes",
    ];
    let entra_ids = [
        "microsoft-entra-id-backup-role-assignment-controls",
        "microsoft-entra-id-device-os-version-inventory",
        "microsoft-entra-id-device-os-release-currency",
        "microsoft-entra-id-m365-backup-policies",
        "microsoft-entra-id-m365-backup-restore-sessions",
    ];
    let gws_ids = [
        "google-workspace.chrome-browser-policies",
        "google-workspace.chromeos-mobile-os-eol",
        "google-workspace.chromeos-mobile-os-release-currency",
        "google-workspace.chrome-browser-version-extensions",
    ];
    let all_new: Vec<&str> = azure_ids
        .into_iter()
        .chain(entra_ids)
        .chain(gws_ids)
        .collect();

    let replayable: BTreeSet<&str> = super::replayable_rules().map(|rule| rule.id).collect();
    let parameterized: BTreeSet<&str> = super::rule_parameters().map(|rule| rule.rule_id).collect();
    let judges = super::replay_judges();
    let judged: BTreeSet<&str> = judges.iter().map(|judge| judge.rule_id).collect();
    let library = shipped_library();
    assert!(
        library.version >= 23,
        "the Essential Eight entries arrived in starter library 23"
    );

    for id in &all_new {
        let entry = super::find(SHIPPED, id).unwrap_or_else(|| panic!("{id} missing from SHIPPED"));
        assert!(!entry.rule.permissions.is_empty(), "{id}");
        assert!(
            replayable.contains(id),
            "{id} missing from replayable_rules"
        );
        let named = library
            .entries
            .iter()
            .any(|starter| starter.named_rules().any(|rule| rule == entry.rule.version));
        assert!(named, "{id} not named by any starter control");
        assert!(
            !direct_codes(id).is_empty(),
            "{id} has no direct requirements"
        );
    }
    for id in entra_ids.into_iter().chain(gws_ids) {
        assert!(
            parameterized.contains(id),
            "{id} missing from rule_parameters"
        );
        assert!(judged.contains(id), "{id} missing from replay_judges");
    }
}

#[test]
fn digitalocean_and_heroku_v2_rules_keep_v1_catalog_history_and_replay_support() {
    const BUMPED_RULES: [(&str, Provider); 16] = [
        // DigitalOcean (11)
        ("digitalocean-log-export-configured", Provider::Digitalocean),
        (
            "digitalocean-database-supported-version",
            Provider::Digitalocean,
        ),
        (
            "digitalocean-database-backups-present",
            Provider::Digitalocean,
        ),
        (
            "digitalocean-database-high-availability",
            Provider::Digitalocean,
        ),
        (
            "digitalocean-database-logsink-and-audit-logging",
            Provider::Digitalocean,
        ),
        (
            "digitalocean-doks-supported-version-and-auto-upgrade",
            Provider::Digitalocean,
        ),
        (
            "digitalocean-doks-network-isolation-and-control-plane-firewall",
            Provider::Digitalocean,
        ),
        ("digitalocean-doks-sso-enforced", Provider::Digitalocean),
        (
            "digitalocean-droplet-backups-enabled",
            Provider::Digitalocean,
        ),
        (
            "digitalocean-monitoring-alert-policies-active",
            Provider::Digitalocean,
        ),
        (
            "digitalocean-cspm-no-critical-high-findings",
            Provider::Digitalocean,
        ),
        // Heroku (5)
        ("heroku-team-default-role-least-privilege", Provider::Heroku),
        (
            "heroku-private-space-tls-cipher-suite-modern",
            Provider::Heroku,
        ),
        ("heroku-postgres-high-availability-tier", Provider::Heroku),
        ("heroku-apps-supported-stack", Provider::Heroku),
        (
            "heroku-private-space-inbound-ruleset-restricted",
            Provider::Heroku,
        ),
    ];

    let replayable_by_version: BTreeMap<&'static str, RuleIdentity> = super::replayable_rules()
        .map(|rule| (rule.version, rule))
        .collect();
    let library = shipped_library();
    assert!(
        library.version >= 40,
        "DigitalOcean and Heroku @2 bumps require starter library version >= 40"
    );
    let library_rules: BTreeSet<&str> = library
        .entries
        .iter()
        .flat_map(LibraryEntry::named_rules)
        .collect();

    for (rule_id, expected_provider) in BUMPED_RULES {
        let v1 = format!("{rule_id}@1");
        let v2 = format!("{rule_id}@2");

        let catalog_rule = super::find(SHIPPED, rule_id)
            .unwrap_or_else(|| panic!("{rule_id} missing from SHIPPED catalog"));
        assert_eq!(catalog_rule.rule.provider, expected_provider, "{rule_id}");
        assert_eq!(catalog_rule.rule.version, v2, "{rule_id} active version");
        assert_eq!(
            catalog_rule.versions.len(),
            2,
            "{rule_id} must carry [v2, v1] catalog version history"
        );
        assert_eq!(catalog_rule.versions[0].version, v2, "{rule_id}");
        assert_eq!(catalog_rule.versions[1].version, v1, "{rule_id}");

        let replay_v2 = replayable_by_version
            .get(v2.as_str())
            .unwrap_or_else(|| panic!("{v2} missing from replayable_rules"));
        assert_eq!(replay_v2.id, rule_id);
        assert_eq!(replay_v2.provider, expected_provider);

        let replay_v1 = replayable_by_version
            .get(v1.as_str())
            .unwrap_or_else(|| panic!("{v1} missing from replayable_rules"));
        assert_eq!(replay_v1.id, rule_id);
        assert_eq!(replay_v1.provider, expected_provider);

        assert_eq!(
            super::rule_of(&v2).map(|entry| entry.rule.id),
            Some(rule_id),
            "{v2} must resolve via rule_of"
        );
        assert_eq!(
            super::rule_of(&v1).map(|entry| entry.rule.id),
            Some(rule_id),
            "{v1} must resolve via rule_of"
        );

        assert!(
            library_rules.contains(v2.as_str()),
            "{v2} must be named by starter library"
        );
        assert!(
            !library_rules.contains(v1.as_str()),
            "{v1} must no longer be named by starter library"
        );
    }
}

#[test]
fn render_and_mongodb_atlas_v2_rules_keep_v1_catalog_history_and_replay_support() {
    const BUMPED_RULES: [(&str, Provider); 13] = [
        // Render (7)
        ("render-leavers-removed", Provider::Render),
        ("render-admin-count", Provider::Render),
        ("render-members-linked-to-people", Provider::Render),
        ("render-members-allowed-domains", Provider::Render),
        ("render-no-inactive-members", Provider::Render),
        (
            "render-web-services-ip-allowlist-restricted",
            Provider::Render,
        ),
        ("render-postgres-storage-autoscaling", Provider::Render),
        // MongoDB Atlas (6)
        ("mongodb-atlas-org-mfa-required", Provider::MongodbAtlas),
        (
            "mongodb-atlas-database-users-auth-method",
            Provider::MongodbAtlas,
        ),
        (
            "mongodb-atlas-org-session-timeouts-and-support-access",
            Provider::MongodbAtlas,
        ),
        (
            "mongodb-atlas-cloud-backups-enabled",
            Provider::MongodbAtlas,
        ),
        ("mongodb-atlas-private-connectivity", Provider::MongodbAtlas),
        (
            "mongodb-atlas-backup-pitr-and-retention",
            Provider::MongodbAtlas,
        ),
    ];

    let replayable_by_version: BTreeMap<&'static str, RuleIdentity> = super::replayable_rules()
        .map(|rule| (rule.version, rule))
        .collect();
    let library = shipped_library();
    assert!(
        library.version >= 42,
        "Render and MongoDB Atlas @2 bumps require starter library version >= 42"
    );
    let library_rules: BTreeSet<&str> = library
        .entries
        .iter()
        .flat_map(LibraryEntry::named_rules)
        .collect();

    for (rule_id, expected_provider) in BUMPED_RULES {
        let v1 = format!("{rule_id}@1");
        let v2 = format!("{rule_id}@2");

        let catalog_rule = super::find(SHIPPED, rule_id)
            .unwrap_or_else(|| panic!("{rule_id} missing from SHIPPED catalog"));
        assert_eq!(catalog_rule.rule.provider, expected_provider, "{rule_id}");
        assert_eq!(catalog_rule.rule.version, v2, "{rule_id} active version");
        assert_eq!(
            catalog_rule.versions.len(),
            2,
            "{rule_id} must carry [v2, v1] catalog version history"
        );
        assert_eq!(catalog_rule.versions[0].version, v2, "{rule_id}");
        assert_eq!(catalog_rule.versions[1].version, v1, "{rule_id}");

        let replay_v2 = replayable_by_version
            .get(v2.as_str())
            .unwrap_or_else(|| panic!("{v2} missing from replayable_rules"));
        assert_eq!(replay_v2.id, rule_id);
        assert_eq!(replay_v2.provider, expected_provider);

        let replay_v1 = replayable_by_version
            .get(v1.as_str())
            .unwrap_or_else(|| panic!("{v1} missing from replayable_rules"));
        assert_eq!(replay_v1.id, rule_id);
        assert_eq!(replay_v1.provider, expected_provider);

        assert_eq!(
            super::rule_of(&v2).map(|entry| entry.rule.id),
            Some(rule_id),
            "{v2} must resolve via rule_of"
        );
        assert_eq!(
            super::rule_of(&v1).map(|entry| entry.rule.id),
            Some(rule_id),
            "{v1} must resolve via rule_of"
        );

        assert!(
            library_rules.contains(v2.as_str()),
            "{v2} must be named by starter library"
        );
        assert!(
            !library_rules.contains(v1.as_str()),
            "{v1} must no longer be named by starter library"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn every_shipped_rule_appears_once_with_version_permissions_scope_cadence_and_requirements() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    sqlx::query(
        "INSERT INTO github_check_schedules
             (workspace_id, installation_id, repository_id, start_at, interval_hours, enabled, next_due_at)
         VALUES ($1, 2, 77, '2026-11-01T00:00:00Z', 24, true, '2026-11-02T00:00:00Z')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let (status, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(status, StatusCode::OK);
    let entries = catalog["entries"].as_array().unwrap();
    assert_eq!(entries.len(), SHIPPED.len());
    for shipped in SHIPPED {
        let listed: Vec<&Value> = entries
            .iter()
            .filter(|entry| entry["ruleId"] == shipped.rule.id)
            .collect();
        assert_eq!(listed.len(), 1, "{}", shipped.rule.id);
        let listed = listed[0];
        assert_eq!(listed["version"], shipped.rule.version);
        assert_eq!(listed["versions"][0]["version"], shipped.rule.version);
        assert_eq!(
            listed["permissions"].as_array().unwrap().len(),
            shipped.rule.permissions.len()
        );
        // Public DNS needs no permission; every other rule names what it reads.
        assert_eq!(
            listed["permissions"].as_array().unwrap().is_empty(),
            shipped.rule.provider == Provider::EmailDomain,
            "{}",
            shipped.rule.id
        );
        assert!(!listed["resourceScope"].as_str().unwrap().is_empty());
        assert_eq!(
            listed_codes(listed),
            direct_codes(shipped.rule.id),
            "{}",
            shipped.rule.id
        );
        for requirement in listed["requirements"].as_array().unwrap() {
            assert!(!requirement["title"].as_str().unwrap().is_empty());
        }
    }
    assert_eq!(
        entry(&catalog, GITHUB)["cadence"],
        json!({"kind": "scheduled", "intervalHours": 24})
    );
    assert_eq!(
        entry(&catalog, GOOGLE)["cadence"],
        json!({"kind": "on_request"})
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn unconfigured_source_is_disabled_and_unrun_rule_is_never_run_and_neither_counts_as_passed()
{
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;

    let (status, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(entry(&catalog, GITHUB)["state"], "never_run");
    assert_eq!(entry(&catalog, GOOGLE)["state"], "disabled");
    for rule in [GITHUB, GOOGLE] {
        assert_eq!(entry(&catalog, rule)["scopes"], json!([]));
    }
    let (status, overview) = get(&app, "/api/overview", &operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(overview["passed"], 0);
    assert_eq!(overview["total"], 0);

    // A stored result does not enable a rule whose source is not configured.
    record_google(&pool, &workspace, "2026-11-20T10:00:00Z", None).await;
    let (_, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(entry(&catalog, GOOGLE)["state"], "disabled");
    configure_google(&pool, &workspace).await;
    let (_, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(entry(&catalog, GOOGLE)["state"], "run");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_disconnected_source_reads_disabled_until_it_is_reconnected() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    configure_google(&pool, &workspace).await;
    let (_, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(entry(&catalog, GITHUB)["state"], "never_run");
    assert_eq!(entry(&catalog, GOOGLE)["state"], "never_run");

    let action = |provider: &'static str, action: &'static str| {
        let app = app.clone();
        let operator = operator.clone();
        async move {
            app.oneshot(
                Request::post(format!("/api/connectors/inventory/{provider}/{action}"))
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::COOKIE, operator)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        }
    };
    assert_eq!(action("github", "disconnect").await, StatusCode::OK);
    let (_, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(entry(&catalog, GITHUB)["state"], "disabled");
    assert_eq!(entry(&catalog, GOOGLE)["state"], "never_run");

    assert_eq!(action("github", "reconnect").await, StatusCode::OK);
    let (_, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(entry(&catalog, GITHUB)["state"], "never_run");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_disconnected_source_never_reads_as_connected_for_the_control_it_checks() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace)).layer(Extension(google_routes::Config::fixture(
        workspace.clone(),
        "/run/secrets/google_client_secret",
    )));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let google_rule = format!("{GOOGLE}@1");
    let control = create_control(
        &app,
        &operator,
        &workspace,
        "Two-step verification for administrators",
        Some(&google_rule),
    )
    .await;
    configure_google(&pool, &workspace).await;
    // The control's Automated test section and the test record both read the rule's entry.
    let control = json!(control);
    let connection = |app: Router, operator: String| {
        let control = control.clone();
        async move {
            let (_, catalog) = get(&app, "/api/test-catalog", &operator).await;
            let listed = entry(&catalog, GOOGLE).clone();
            let (_, detail) = get(&app, &format!("/api/test-catalog/{GOOGLE}"), &operator).await;
            assert_eq!(
                detail["entry"]["connectorHealth"],
                listed["connectorHealth"]
            );
            assert_eq!(detail["entry"]["state"], listed["state"]);
            assert_eq!(detail["intendedControls"][0]["controlId"], control);
            (listed["connectorHealth"].clone(), listed["state"].clone())
        }
    };
    assert_eq!(
        connection(app.clone(), operator.clone()).await,
        (json!("verified"), json!("never_run"))
    );

    let action = |provider: &'static str, action: &'static str| {
        let app = app.clone();
        let operator = operator.clone();
        async move {
            app.oneshot(
                Request::post(format!("/api/connectors/inventory/{provider}/{action}"))
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::COOKIE, operator)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        }
    };
    assert_eq!(
        action("google_workspace", "disconnect").await,
        StatusCode::OK
    );
    assert_eq!(
        connection(app.clone(), operator.clone()).await,
        (json!("not_configured"), json!("disabled"))
    );
    assert_eq!(
        action("google_workspace", "reconnect").await,
        StatusCode::OK
    );
    assert_eq!(
        connection(app.clone(), operator.clone()).await,
        (json!("verified"), json!("never_run"))
    );

    // GitHub reads its recorded health while it collects, and not connected once disconnected.
    let (_, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(entry(&catalog, GITHUB)["connectorHealth"], "configured");
    let mut tx = pool.begin().await.unwrap();
    health::record(
        &mut tx,
        &workspace,
        Provider::Github,
        HealthChange {
            state: HealthState::Revoked,
            reason: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let (_, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(entry(&catalog, GITHUB)["connectorHealth"], "revoked");
    assert_eq!(action("github", "disconnect").await, StatusCode::OK);
    let (_, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(entry(&catalog, GITHUB)["connectorHealth"], "not_configured");
    assert_eq!(entry(&catalog, GITHUB)["state"], "disabled");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_selection_without_the_configured_repository_reads_github_as_disabled() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let (_, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(entry(&catalog, GITHUB)["state"], "never_run");

    let select = |repositories: Value| {
        let app = app.clone();
        let operator = operator.clone();
        async move {
            app.oneshot(
                Request::put("/api/connectors/inventory/github/scope")
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::COOKIE, operator)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({"resources": repositories}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        }
    };
    // The deployment collects northwind/payments-api; this selection leaves it out.
    assert_eq!(select(json!(["northwind/docs"])).await, StatusCode::OK);
    let (_, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(entry(&catalog, GITHUB)["state"], "disabled");
    let (_, rule) = get(&app, &format!("/api/test-catalog/{GITHUB}"), &operator).await;
    assert_eq!(rule["entry"]["state"], "disabled");

    // GitHub names compare case-insensitively.
    assert_eq!(
        select(json!(["Northwind/Payments-API", "northwind/docs"])).await,
        StatusCode::OK
    );
    let (_, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(entry(&catalog, GITHUB)["state"], "never_run");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn run_that_could_not_read_its_full_scope_shows_insufficient_evidence_with_the_reason() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, None);
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    configure_google(&pool, &workspace).await;
    record_google(&pool, &workspace, "2026-11-19T10:00:00Z", None).await;
    let partial = record_google(
        &pool,
        &workspace,
        "2026-11-20T10:00:00Z",
        Some(SourceError::ScopeDenied),
    )
    .await;

    let (status, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(status, StatusCode::OK);
    let scope = &entry(&catalog, GOOGLE)["scopes"][0];
    assert_eq!(scope["checkId"], partial);
    assert_eq!(scope["result"], "insufficient_evidence");
    assert_eq!(scope["coverage"], "partial");
    assert_eq!(scope["coverageReasons"], json!(["missing_permission"]));
    assert_eq!(
        time(scope["lastCompleteRunAt"].as_str().unwrap()),
        time("2026-11-19T10:00:00Z")
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn github_result_comes_from_the_scheduled_run_and_agrees_with_the_schedule_history() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let failed = record_github(
        &pool,
        &workspace,
        41,
        "2026-11-20T09:00:00Z",
        github_approval::Outcome::Failed,
    )
    .await;
    let passed = record_github(
        &pool,
        &workspace,
        42,
        "2026-11-20T09:00:01Z",
        github_approval::Outcome::Passed,
    )
    .await;

    // A single pull request's capture never decides the test.
    let (_, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(entry(&catalog, GITHUB)["state"], "never_run");
    assert_eq!(entry(&catalog, GITHUB)["scopes"], json!([]));

    // An earlier complete run, then a run that failed one pull request and could not
    // read its whole window: the later passed pull request does not hide either fact.
    schedule_github(&pool, &workspace).await;
    scheduled_run(
        &pool,
        &workspace,
        1,
        "2026-11-19T09:00:00Z",
        "insufficient_evidence",
        Some("no_changes"),
        &[],
    )
    .await;
    scheduled_run(
        &pool,
        &workspace,
        2,
        "2026-11-20T09:05:00Z",
        "failed",
        Some("source_page_limit"),
        &[&failed, &passed],
    )
    .await;
    let (status, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(status, StatusCode::OK);
    let github = entry(&catalog, GITHUB);
    assert_eq!(github["state"], "run");
    assert_eq!(github["scopes"].as_array().unwrap().len(), 1);
    let scope = &github["scopes"][0];
    assert_eq!(scope["result"], "failed");
    assert_eq!(scope["checkId"], failed);
    assert_eq!(scope["coverage"], "partial");
    assert_eq!(scope["runReason"], "source_page_limit");
    assert_eq!(scope["targetName"], "northwind/payments-api");
    assert_eq!(
        time(scope["lastCompleteRunAt"].as_str().unwrap()),
        time("2026-11-19T09:00:00Z")
    );

    // The schedule history shows the same latest run.
    let (status, schedule) = get(&app, "/api/connectors/github/schedule", &operator).await;
    assert_eq!(status, StatusCode::OK);
    let latest = &schedule["runs"][0];
    assert_eq!(latest["result"], scope["result"]);
    assert_eq!(latest["complete"], false);
    assert_eq!(latest["reason"], scope["runReason"]);

    // A later run that read only part of its window and failed nothing is
    // insufficient evidence with its reason, and is not a complete run.
    scheduled_run(
        &pool,
        &workspace,
        3,
        "2026-11-21T09:05:00Z",
        "insufficient_evidence",
        Some("run_budget_reached"),
        &[&passed],
    )
    .await;
    let (_, detail) = get(&app, &format!("/api/test-catalog/{GITHUB}"), &operator).await;
    let scope = &detail["entry"]["scopes"][0];
    assert_eq!(scope["result"], "insufficient_evidence");
    assert_eq!(scope["coverage"], "partial");
    assert_eq!(scope["runReason"], "run_budget_reached");
    assert_eq!(
        time(scope["lastCompleteRunAt"].as_str().unwrap()),
        time("2026-11-19T09:00:00Z")
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn operator_reaches_run_history_receipt_and_pinned_controls_from_a_rule() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    // Success flow: GitHub configured, Google not configured.
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let older = record_github(
        &pool,
        &workspace,
        41,
        "2026-11-18T09:00:00Z",
        github_approval::Outcome::Passed,
    )
    .await;
    let latest = record_github(
        &pool,
        &workspace,
        42,
        "2026-11-20T09:00:00Z",
        github_approval::Outcome::Failed,
    )
    .await;
    let control = pin_to_control(&pool, &workspace, &older).await;
    schedule_github(&pool, &workspace).await;
    scheduled_run(
        &pool,
        &workspace,
        1,
        "2026-11-20T10:00:00Z",
        "failed",
        None,
        &[&older, &latest],
    )
    .await;

    let (_, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(entry(&catalog, GITHUB)["state"], "run");
    assert_eq!(entry(&catalog, GITHUB)["scopes"][0]["result"], "failed");
    assert_eq!(entry(&catalog, GOOGLE)["state"], "disabled");

    let (status, detail) = get(&app, &format!("/api/test-catalog/{GITHUB}"), &operator).await;
    assert_eq!(status, StatusCode::OK);
    let runs: Vec<&str> = detail["runs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|run| run["checkId"].as_str().unwrap())
        .collect();
    assert_eq!(runs, [latest.as_str(), older.as_str()]);
    let pull_requests: Vec<&Value> = detail["runs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|run| &run["pullRequest"])
        .collect();
    assert_eq!(pull_requests, [&json!(42), &json!(41)]);
    assert_eq!(detail["controls"][0]["controlId"], control);
    assert_eq!(detail["controls"][0]["checkId"], older);

    let (status, receipt) = get(&app, &format!("/api/checks/{older}"), &operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(receipt["check"]["id"], older);

    let (status, google) = get(&app, &format!("/api/test-catalog/{GOOGLE}"), &operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(google["runs"], json!([]));
    let (status, _) = get(&app, "/api/test-catalog/github.not-shipped", &operator).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = get(
        &app,
        &format!("/api/test-catalog/{GITHUB}?after=not-a-run"),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn older_result_keeps_its_version_and_conditions_after_a_rule_version_change() {
    const NEXT: RuleVersion = RuleVersion {
        version: "github.change-approval@2",
        checks: "Every merged pull request was approved by a code owner other than its author.",
        passes_when: "A code owner other than the author approved the final head before merge.",
        fails_when: "No code owner other than the author approved the final head before merge.",
        insufficient_when: "Reviews or code owners could not be read in full.",
    };
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    crate::members::codes::issue_code(&pool, &workspace, "operator", Role::Operator, None)
        .await
        .unwrap();
    let older = record_github(
        &pool,
        &workspace,
        7,
        "2026-11-20T09:00:00Z",
        github_approval::Outcome::Passed,
    )
    .await;
    schedule_github(&pool, &workspace).await;
    scheduled_run(
        &pool,
        &workspace,
        1,
        "2026-11-20T10:00:00Z",
        "passed",
        None,
        &[&older],
    )
    .await;
    let mut changed = SHIPPED[0];
    changed.rule.version = NEXT.version;
    let versions: &'static [RuleVersion] = Box::leak(Box::new([NEXT, SHIPPED[0].versions[0]]));
    changed.versions = versions;
    let mut rules = SHIPPED.to_vec();
    rules[0] = changed;
    assert_eq!(validate(&rules, shipped_library()), Ok(()));

    let mut connection = pool.acquire().await.unwrap();
    let detail = view::rule(
        &mut connection,
        Viewer {
            workspace: &workspace,
            reviewer: None,
        },
        &Sources {
            health: vec![(Provider::Github, HealthState::Configured)],
            github_installation: None,
            github_interval_hours: None,
            google_cloud_interval_hours: None,
            email_domain_interval_hours: None,
            azure_interval_hours: None,
            aws_interval_hours: None,
            entra_interval_hours: None,
            okta_interval_hours: None,
            rippling_interval_hours: None,
            jumpcloud_interval_hours: None,
            supabase_interval_hours: None,
            vercel_interval_hours: None,
            cloudflare_interval_hours: None,
            netlify_interval_hours: None,
            heroku_interval_hours: None,
            render_interval_hours: None,
            digitalocean_interval_hours: None,
            mongodb_atlas_interval_hours: None,
            intune_interval_hours: None,
            jamf_pro_interval_hours: None,
            kandji_interval_hours: None,
            fleet_interval_hours: None,
            azure_devops_interval_hours: None,
            bitbucket_interval_hours: None,
            gitlab_interval_hours: None,
            crowdstrike_falcon_interval_hours: None,
            microsoft_defender_endpoint_interval_hours: None,
            datadog_interval_hours: None,
            knowbe4_interval_hours: None,
            onepassword_interval_hours: None,
            pagerduty_interval_hours: None,
            bamboohr_interval_hours: None,
            deel_interval_hours: None,
            jira_interval_hours: None,
            linear_interval_hours: None,
            snyk_interval_hours: None,
            sophos_central_interval_hours: None,
            snowflake_interval_hours: None,
            tenable_vm_interval_hours: None,
            qualys_vmdr_interval_hours: None,
        },
        &rules,
        shipped_library(),
        direct::shipped().unwrap_or_else(|_| panic!("direct mappings")),
        GITHUB,
        None,
    )
    .await
    .unwrap_or_else(|_| panic!("rule detail"));
    let detail = serde_json::to_value(&detail).unwrap();
    assert_eq!(detail["entry"]["version"], NEXT.version);
    assert_eq!(detail["runs"][0]["checkId"], older);
    assert_eq!(detail["runs"][0]["ruleVersion"], github::RULE.version);
    assert_eq!(detail["runs"][0]["versionKnown"], true);
    assert_eq!(
        detail["entry"]["scopes"][0]["ruleVersion"],
        github::RULE.version
    );
    let older_version = detail["entry"]["versions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|version| version["version"] == github::RULE.version)
        .unwrap();
    assert_eq!(
        older_version["passesWhen"],
        SHIPPED[0].versions[0].passes_when
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewers_see_only_selected_records_and_testers_and_participants_are_refused() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;
    configure_google(&pool, &workspace).await;
    let selected = record_github(
        &pool,
        &workspace,
        1,
        "2026-11-18T09:00:00Z",
        github_approval::Outcome::Passed,
    )
    .await;
    let unselected = record_github(
        &pool,
        &workspace,
        2,
        "2026-11-20T09:00:00Z",
        github_approval::Outcome::Failed,
    )
    .await;
    record_google(&pool, &workspace, "2026-11-20T10:00:00Z", None).await;
    pin_to_control(&pool, &workspace, &selected).await;
    schedule_github(&pool, &workspace).await;
    scheduled_run(
        &pool,
        &workspace,
        1,
        "2026-11-18T10:00:00Z",
        "passed",
        None,
        &[&selected],
    )
    .await;
    scheduled_run(
        &pool,
        &workspace,
        2,
        "2026-11-20T10:00:00Z",
        "failed",
        None,
        &[&unselected],
    )
    .await;

    let (status, catalog) = get(&app, "/api/test-catalog", &reviewer).await;
    assert_eq!(status, StatusCode::OK);
    let entries = catalog["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 0, "nothing is selected yet");

    select_for_reviewer(&pool, &workspace, "reviewer", &selected).await;
    let (_, catalog) = get(&app, "/api/test-catalog", &reviewer).await;
    let entries = catalog["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["ruleId"], GITHUB);
    assert_eq!(entries[0]["scopes"][0]["checkId"], selected);
    assert_eq!(entries[0]["scopes"][0]["result"], "passed");
    let (status, detail) = get(&app, &format!("/api/test-catalog/{GITHUB}"), &reviewer).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["runs"].as_array().unwrap().len(), 1);
    assert_eq!(detail["runs"][0]["checkId"], selected);
    assert_eq!(detail["controls"], json!([]));
    let (status, _) = get(
        &app,
        &format!("/api/test-catalog/{GITHUB}?after={unselected}"),
        &reviewer,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = get(&app, &format!("/api/test-catalog/{GOOGLE}"), &reviewer).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (_, operator_detail) = get(&app, &format!("/api/test-catalog/{GITHUB}"), &operator).await;
    assert_eq!(operator_detail["runs"].as_array().unwrap().len(), 2);

    for cookie in [&tester, &participant] {
        for path in [
            "/api/test-catalog".to_owned(),
            format!("/api/test-catalog/{GITHUB}"),
        ] {
            let (status, body) = get(&app, &path, cookie).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
            assert!(body.get("entries").is_none() && body.get("runs").is_none());
        }
    }

    sqlx::query(
        "UPDATE audit_engagements SET revoked_at = statement_timestamp(), revoked_by_member_id = 'operator'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    // The reviewer's only engagement is revoked, so their audit access has ended.
    assert_eq!(
        get(&app, "/api/test-catalog", &reviewer).await,
        (StatusCode::UNAUTHORIZED, json!({"error":"access_ended"}))
    );
}

/// A passing result of the organization rule `rule` on northwind at `at`, with the installation
/// that read it when it has one, as results recorded before migration 0114 have none.
async fn record_organization(
    pool: &PgPool,
    workspace: &str,
    rule: RuleIdentity,
    at: &str,
    read_through: Option<i64>,
) -> String {
    let at = time(at);
    let evaluation = evaluate::organization_two_factor(&OrganizationFacts {
        administration: true,
        rest: Ok(Some(true)),
        graphql: None,
    });
    let target = Target {
        id: "9001".to_owned(),
        name: "northwind".to_owned(),
    };
    let check_id = keep(
        pool,
        workspace,
        &run::result(workspace, rule, target, evaluation, at, at),
    )
    .await;
    if let Some(installation) = read_through {
        sqlx::query(
            "INSERT INTO github_organization_reads (workspace_id, check_id, installation_id)
             VALUES ($1, $2, $3::numeric)",
        )
        .bind(workspace)
        .bind(&check_id)
        .bind(installation)
        .execute(pool)
        .await
        .unwrap();
    }
    check_id
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_reviewer_keeps_a_selected_organization_check_the_current_installation_did_not_read() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    // The connection of the router reads through installation 2.
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let [recorded_before, other_installation, current, ..] = ORGANIZATION_RULES;
    let tested_org_rules = [recorded_before, other_installation, current];
    // A result recorded before results carried their installation, one read through another
    // installation, and one read through the connection's own.
    let day = "2026-11-18T09:00:00Z";
    let before = record_organization(&pool, &workspace, recorded_before, day, None).await;
    let earlier = record_organization(&pool, &workspace, other_installation, day, Some(3)).await;
    let now = record_organization(&pool, &workspace, current, day, Some(2)).await;
    // A newer result of the first rule, read through the connection's installation, which nobody
    // selected for the reviewer.
    let later = "2026-11-19T09:00:00Z";
    let unselected = record_organization(&pool, &workspace, recorded_before, later, Some(2)).await;
    assert_ne!(unselected, before);
    for check in [&before, &earlier, &now] {
        select_for_reviewer(&pool, &workspace, "reviewer", check).await;
    }

    let shown = |catalog: &Value| -> BTreeSet<String> {
        catalog["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["ruleId"].as_str().unwrap().to_owned())
            .collect()
    };
    let selected: BTreeSet<String> = tested_org_rules
        .iter()
        .map(|rule| rule.id.to_owned())
        .collect();

    // The list shows every selected rule, as the rule's own page does, though only the one read
    // through the connection's installation has a result to show.
    let (status, catalog) = get(&app, "/api/test-catalog", &reviewer).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(shown(&catalog), selected);
    assert_eq!(entry(&catalog, recorded_before.id)["scopes"], json!([]));
    assert_eq!(entry(&catalog, other_installation.id)["scopes"], json!([]));
    assert_eq!(entry(&catalog, current.id)["scopes"][0]["checkId"], now);
    for rule in tested_org_rules {
        let (status, detail) =
            get(&app, &format!("/api/test-catalog/{}", rule.id), &reviewer).await;
        assert_eq!(status, StatusCode::OK, "{}", rule.id);
        assert_eq!(detail["runs"].as_array().unwrap().len(), 1, "{}", rule.id);
    }

    // Without a GitHub connection at all, nothing counts as read through it, and the reviewer
    // still reads every selected rule.
    let unconfigured = super::app(&pool, None);
    let (status, catalog) = get(&unconfigured, "/api/test-catalog", &reviewer).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(shown(&catalog), selected);
    for rule in tested_org_rules {
        assert_eq!(entry(&catalog, rule.id)["scopes"], json!([]), "{}", rule.id);
    }

    // The operator's current view counts only what the connection's installation read.
    let (_, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(
        entry(&catalog, recorded_before.id)["scopes"][0]["checkId"],
        unselected
    );
    assert_eq!(entry(&catalog, other_installation.id)["scopes"], json!([]));
    assert_eq!(entry(&catalog, current.id)["scopes"][0]["checkId"], now);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn unknown_rule_is_listed_and_other_workspaces_participants_and_anonymous_requests_are_denied()
 {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let foreign = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let foreign_operator = sign_in(&pool, &app, &foreign, "operator", Role::Operator).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;
    let at = time("2026-11-20T09:00:00Z");
    let unknown = keep(
        &pool,
        &workspace,
        &CheckResult::new(
            Collection {
                rule: RETIRED,
                target: Target {
                    id: "77".into(),
                    name: "northwind/payments-api".into(),
                },
                run: CollectionRun {
                    requested_scope: vec!["northwind/payments-api".into()],
                    window_from: None,
                    as_of: at,
                    collector_version: "github-pull-request-collector@1",
                    started_at: at,
                    finished_at: at,
                },
                coverage: Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            },
            Outcome::Passed,
            Vec::new(),
            String::new(),
        ),
    )
    .await;
    let github_check = record_github(
        &pool,
        &workspace,
        9,
        "2026-11-20T09:00:00Z",
        github_approval::Outcome::Passed,
    )
    .await;

    let (status, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(catalog["unknown"][0]["ruleId"], RETIRED.id);
    assert_eq!(catalog["unknown"][0]["scopes"][0]["checkId"], unknown);
    assert_eq!(catalog["unknown"][0]["scopes"][0]["versionKnown"], false);
    assert_eq!(
        catalog["unknown"][0]["scopes"][0]["result"],
        "insufficient_evidence"
    );

    let (status, _) = get(&app, "/api/test-catalog", &participant).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = get(&app, "/api/test-catalog", "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Another workspace reads its own catalog, never this workspace's results.
    let (status, theirs) = get(&app, "/api/test-catalog", &foreign_operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(theirs["unknown"], json!([]));
    assert_eq!(entry(&theirs, GITHUB)["state"], "disabled");
    assert_eq!(entry(&theirs, GITHUB)["scopes"], json!([]));
    let (status, detail) = get(
        &app,
        &format!("/api/test-catalog/{GITHUB}"),
        &foreign_operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["runs"], json!([]));
    let (status, _) = get(
        &app,
        &format!("/api/test-catalog/{GITHUB}?after={github_check}"),
        &foreign_operator,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// The AWS settings of a deployment that reads one account for `workspace`.
fn aws_config(workspace: &str) -> Arc<aws_connector::Config> {
    let values = BTreeMap::from([
        ("OPEN_COMPLIANCE_AWS_WORKSPACE", workspace.to_owned()),
        ("OPEN_COMPLIANCE_AWS_ACCOUNT_ID", "111122223333".to_owned()),
    ]);
    aws_connector::Config::from_settings(|key| values.get(key).cloned(), false, true)
        .unwrap()
        .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn aws_reads_as_connected_only_in_the_workspace_the_deployment_configures_it_for() {
    let rule = CATALOG_GUARDDUTY.rule.id;
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, None);
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    // An earlier run or verification of this workspace recorded health.
    let mut tx = pool.begin().await.unwrap();
    health::record(
        &mut tx,
        &workspace,
        Provider::Aws,
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let read = |app: Router| {
        let operator = operator.clone();
        async move {
            let (status, catalog) = get(&app, "/api/test-catalog", &operator).await;
            assert_eq!(status, StatusCode::OK, "{catalog}");
            let (status, detail) = get(&app, &format!("/api/test-catalog/{rule}"), &operator).await;
            assert_eq!(status, StatusCode::OK, "{detail}");
            assert_eq!(detail["entry"], *entry(&catalog, rule));
            (
                entry(&catalog, rule)["connectorHealth"].clone(),
                entry(&catalog, rule)["state"].clone(),
            )
        }
    };

    // The deployment does not configure AWS, or configures it for another workspace: the
    // recorded health does not make it connected.
    let not_set_up = (json!("not_configured"), json!("disabled"));
    assert_eq!(read(app.clone()).await, not_set_up);
    let elsewhere = app
        .clone()
        .layer(Extension(aws_config("another-workspace")));
    assert_eq!(read(elsewhere).await, not_set_up);

    // The deployment configures it for this workspace, which reads its recorded health.
    let here = app.layer(Extension(aws_config(&workspace)));
    assert_eq!(read(here).await.0, "verified");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_configured_aws_workspace_that_never_ran_reads_as_configured_with_the_schedule_it_has() {
    let rule = CATALOG_GUARDDUTY.rule.id;
    let pool = database().await;
    for scheduled in [false, true] {
        let workspace = access::random_token().unwrap();
        let app = app(&pool, None).layer(Extension(aws_config(&workspace)));
        let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
        // No run or verification has recorded AWS health for this workspace.
        if scheduled {
            let (status, saved) = post(
                &app,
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

        // The connector's own page already calls it configured.
        let (status, connector) = get(&app, "/api/connectors/aws", &operator).await;
        assert_eq!(status, StatusCode::OK, "{connector}");
        assert_eq!(connector["health"], "configured");

        let (status, catalog) = get(&app, "/api/test-catalog", &operator).await;
        assert_eq!(status, StatusCode::OK, "{catalog}");
        let (status, detail) = get(&app, &format!("/api/test-catalog/{rule}"), &operator).await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        assert_eq!(detail["entry"], *entry(&catalog, rule));
        let listed = entry(&catalog, rule);
        assert_eq!(listed["connectorHealth"], "configured", "{listed}");
        assert_eq!(listed["state"], "never_run", "{listed}");
        assert_eq!(
            listed["cadence"],
            if scheduled {
                json!({"kind": "scheduled", "intervalHours": 24})
            } else {
                json!({"kind": "on_request"})
            },
            "{listed}"
        );

        // An operator disconnects it: it reads as not configured again and its schedule is not
        // read.
        let (status, _) = post(
            &app,
            "/api/connectors/inventory/aws/disconnect",
            &operator,
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (_, catalog) = get(&app, "/api/test-catalog", &operator).await;
        let listed = entry(&catalog, rule);
        assert_eq!(listed["connectorHealth"], "not_configured", "{listed}");
        assert_eq!(listed["state"], "disabled", "{listed}");
        assert_eq!(listed["cadence"], json!({"kind": "on_request"}), "{listed}");
    }
}

#[test]
fn essential_eight_aws_gcp_azure_parameterized_rules_are_registered_without_defaults_or_env_vars() {
    const PARAMETERIZED_RULES: [&str; 28] = [
        // AWS (10)
        "aws-backup-vault-access-controls",
        "aws-inspector-scanning-coverage",
        "aws-ssm-app-control-compliance",
        "aws-ssm-os-version-and-eol",
        "aws-backup-plan-coverage-and-jobs",
        "aws-backup-vault-lock-immutability",
        "aws-backup-restore-testing",
        "aws-backup-vault-security-and-resilience",
        "aws-cloudwatch-app-control-event-logging",
        "aws-s3-object-lock-compliance",
        // Google Cloud (10)
        "google-cloud.backupdr-vault-iam-controls",
        "google-cloud.osconfig-app-control-policies",
        "google-cloud.vm-os-version-and-eol",
        "google-cloud.backupdr-plan-coverage-and-jobs",
        "google-cloud.backupdr-restore-operations",
        "google-cloud.backupdr-vault-immutability-lock",
        "google-cloud.backupdr-vault-security-and-resilience",
        "google-cloud.cloud-logging-app-control-events",
        "google-cloud.storage-bucket-lock-immutability",
        "google-cloud.unsupported-online-service-runtimes",
        // Azure (8)
        "azure-backup-vault-rbac-controls",
        "azure-machine-config-windows-hardening",
        "azure-vm-os-version-and-eol",
        "azure-backup-coverage-and-jobs",
        "azure-backup-restore-jobs",
        "azure-backup-vault-immutability-lock",
        "azure-backup-vault-security-and-resilience",
        "azure-unsupported-online-service-runtimes",
    ];

    let replayable_versions: BTreeSet<&'static str> =
        super::replayable_rules().map(|rule| rule.version).collect();
    let judges = super::replay_judges();
    let judge_versions: BTreeSet<(&'static str, &'static str)> = judges
        .iter()
        .map(|judge| (judge.rule_id, judge.rule_version))
        .collect();

    for rule_id in PARAMETERIZED_RULES {
        let v1 = format!("{rule_id}@1");
        let v2 = format!("{rule_id}@2");
        let is_v3 = matches!(
            rule_id,
            "azure-vm-os-version-and-eol" | "azure-unsupported-online-service-runtimes"
        );
        let current = if is_v3 {
            format!("{rule_id}@3")
        } else {
            v2.clone()
        };

        let params = super::parameters(rule_id)
            .unwrap_or_else(|| panic!("{rule_id} missing from test_catalog::parameters"));
        assert!(
            !params.parameters.is_empty(),
            "{rule_id} must declare at least one parameter"
        );
        for parameter in params.parameters {
            assert!(
                parameter.default.is_none(),
                "{rule_id}.{} must not declare a default value",
                parameter.key
            );
            for text in [parameter.label, parameter.description, parameter.name_hint] {
                assert!(
                    !text.contains("OPEN_COMPLIANCE_"),
                    "{rule_id}.{} metadata must not reference removed env vars: {text}",
                    parameter.key
                );
            }
        }

        assert!(
            replayable_versions.contains(v1.as_str()),
            "{v1} must stay in replayable_rules for historical checks"
        );
        assert!(
            replayable_versions.contains(v2.as_str()),
            "{v2} must be registered in replayable_rules"
        );
        assert!(
            replayable_versions.contains(current.as_str()),
            "{current} must be registered in replayable_rules"
        );
        assert!(
            judge_versions.contains(&(rule_id, v2.as_str())),
            "{v2} must have a registered offline replay judge"
        );
        assert!(
            judge_versions.contains(&(rule_id, current.as_str())),
            "{current} must have a registered offline replay judge"
        );

        let catalog_rule = SHIPPED
            .iter()
            .find(|entry| entry.rule.id == rule_id)
            .unwrap_or_else(|| panic!("{rule_id} missing from SHIPPED catalog"));
        assert_eq!(catalog_rule.rule.version, current);
        if is_v3 {
            assert_eq!(
                catalog_rule.versions.len(),
                3,
                "{rule_id} must keep @1, @2, @3"
            );
            assert_eq!(catalog_rule.versions[0].version, current);
            assert_eq!(catalog_rule.versions[1].version, v2);
            assert_eq!(catalog_rule.versions[2].version, v1);
        } else {
            assert!(
                catalog_rule.versions.len() >= 2,
                "{rule_id} must keep @1 alongside @2"
            );
            assert_eq!(catalog_rule.versions[0].version, v2);
            assert_eq!(catalog_rule.versions[1].version, v1);
        }

        for text in [
            catalog_rule.how_to_fix,
            catalog_rule.versions[0].checks,
            catalog_rule.versions[0].passes_when,
            catalog_rule.versions[0].fails_when,
            catalog_rule.versions[0].insufficient_when,
        ] {
            assert!(
                !text.contains("OPEN_COMPLIANCE_"),
                "{current} catalog text must not reference removed env vars: {text}"
            );
        }
    }

    // Entra ID & Google Workspace lifecycle rules bumped to @2 keep @1 replayable and judged.
    for rule_id in [
        "microsoft-entra-id-device-os-version-inventory",
        "google-workspace.chromeos-mobile-os-eol",
        "google-workspace.chrome-browser-version-extensions",
    ] {
        let v1 = format!("{rule_id}@1");
        let v2 = format!("{rule_id}@2");
        assert!(replayable_versions.contains(v1.as_str()), "{v1}");
        assert!(replayable_versions.contains(v2.as_str()), "{v2}");
        assert!(judge_versions.contains(&(rule_id, v1.as_str())), "{v1}");
        assert!(judge_versions.contains(&(rule_id, v2.as_str())), "{v2}");
    }

    // All five ISM-1407 OS release-currency rules and the five parameterized AWS @1 rules are
    // registered, parameterized (with default: None), and judged.
    for rule_id in [
        "aws-ssm-os-release-currency",
        "google-cloud.vm-os-release-currency",
        "azure-vm-os-release-currency",
        "microsoft-entra-id-device-os-release-currency",
        "google-workspace.chromeos-mobile-os-release-currency",
        "aws-account-security-contact",
        "aws-cloudtrail-log-protection",
        "aws-cloudwatch-log-group-protection",
        "aws-cloudwatch-server-log-forwarding-and-alerts",
        "aws-security-findings-timely-triage",
    ] {
        let v1 = format!("{rule_id}@1");
        assert!(replayable_versions.contains(v1.as_str()), "{v1}");
        assert!(judge_versions.contains(&(rule_id, v1.as_str())), "{v1}");
        let params = super::parameters(rule_id)
            .unwrap_or_else(|| panic!("{rule_id} missing from test_catalog::parameters"));
        assert!(!params.parameters.is_empty(), "{rule_id}");
        for parameter in params.parameters {
            assert!(
                parameter.default.is_none(),
                "{rule_id}.{} must not declare a default value",
                parameter.key
            );
        }
    }
}

#[test]
fn intune_gitlab_bumped_rules_and_ado_legacy_permissions_stay_replayable_in_catalog() {
    use open_compliance_connectors::{
        connector_contract::{Observation, portable},
        test_settings::{Settings, TestParameterValue},
    };

    const BUMPED_RULES: [&str; 3] = [
        "microsoft-intune.antimalware-policy",
        "microsoft-intune.defender-protection-state",
        "gitlab-approval-rule-on-production-branch",
    ];

    let replayable: Vec<RuleIdentity> = super::replayable_rules().collect();
    let judges = super::replay_judges();
    let judge_versions: BTreeSet<(&'static str, &'static str)> = judges
        .iter()
        .map(|judge| (judge.rule_id, judge.rule_version))
        .collect();
    let library = shipped_library();
    assert!(
        library.version >= 41,
        "starter library must advance to at least version 41 for bumped @2 rules"
    );

    for rule_id in BUMPED_RULES {
        let v1 = format!("{rule_id}@1");
        let v2 = format!("{rule_id}@2");

        assert!(
            replayable
                .iter()
                .any(|rule| rule.id == rule_id && rule.version == v1.as_str()),
            "{v1} must stay registered in replayable_rules"
        );
        assert!(
            replayable
                .iter()
                .any(|rule| rule.id == rule_id && rule.version == v2.as_str()),
            "{v2} must be registered in replayable_rules"
        );
        assert!(
            judge_versions.contains(&(rule_id, v1.as_str())),
            "{v1} must keep an offline replay judge"
        );
        assert!(
            judge_versions.contains(&(rule_id, v2.as_str())),
            "{v2} must register an offline replay judge"
        );

        let entry = super::find(SHIPPED, rule_id)
            .unwrap_or_else(|| panic!("{rule_id} missing from SHIPPED"));
        assert_eq!(
            entry.rule.version,
            v2.as_str(),
            "{rule_id} current version must be @2"
        );
        assert!(
            entry.versions.len() >= 2,
            "{rule_id} must describe both @2 and @1"
        );
        assert_eq!(entry.versions[0].version, v2.as_str());
        assert_eq!(entry.versions[1].version, v1.as_str());
        assert!(super::rule_of(&v2).is_some());
        assert!(super::rule_of(&v1).is_some());

        let names_v2 = library
            .entries
            .iter()
            .any(|starter| starter.named_rules().any(|named| named == v2.as_str()));
        let names_v1 = library
            .entries
            .iter()
            .any(|starter| starter.named_rules().any(|named| named == v1.as_str()));
        assert!(names_v2, "{v2} must be named by the starter library");
        assert!(!names_v1, "{v1} must not remain in the starter library");
    }

    // Active Azure DevOps rules must never require vso.profile, while replayable_rules retains
    // both current and legacy vso.profile @1 identities for historical portable exports.
    for entry in SHIPPED
        .iter()
        .filter(|entry| entry.rule.provider == Provider::AzureDevops)
    {
        assert!(
            !entry.rule.permissions.contains(&"vso.profile"),
            "{} must not carry vso.profile in active SHIPPED catalog",
            entry.rule.id
        );
    }

    let ado_permission_cases: [(&str, &[&str], &[&str]); 2] = [
        (
            "ado-public-projects-approved",
            &["vso.project"],
            &["vso.project", "vso.profile"],
        ),
        (
            "ado-in-scope-repositories-covered",
            &["vso.project", "vso.code"],
            &["vso.project", "vso.profile", "vso.code"],
        ),
    ];

    for (rule_id, current_perms, legacy_perms) in ado_permission_cases {
        let v1 = format!("{rule_id}@1");
        let entry = super::find(SHIPPED, rule_id)
            .unwrap_or_else(|| panic!("{rule_id} missing from SHIPPED"));
        assert_eq!(entry.rule.version, v1.as_str());
        assert_eq!(entry.rule.permissions, current_perms);
        assert!(
            replayable.iter().any(|rule| {
                rule.id == rule_id
                    && rule.version == v1.as_str()
                    && rule.permissions == current_perms
            }),
            "{rule_id} current permissions missing from replayable_rules"
        );
        assert!(
            replayable.iter().any(|rule| {
                rule.id == rule_id
                    && rule.version == v1.as_str()
                    && rule.permissions == legacy_perms
            }),
            "{rule_id} legacy vso.profile permissions missing from replayable_rules"
        );
    }

    // End-to-end offline portable bundle replay through test_catalog::replayable_rules() and
    // test_catalog::replay_judges() for @1 and @2 Intune/GitLab bundles and both current and
    // legacy-permission Azure DevOps @1 bundles.
    let now = time("2026-12-08T10:00:00Z");
    let recent = time("2026-12-08T09:00:00Z");
    let replay_check = |rule: RuleIdentity,
                        target_id: &str,
                        collector_version: &'static str,
                        settings: Option<Settings>,
                        judged: Value| {
        let mut check = CheckResult::new(
            Collection {
                rule,
                target: Target {
                    id: target_id.to_owned(),
                    name: target_id.to_owned(),
                },
                run: CollectionRun {
                    requested_scope: vec!["scope".to_owned()],
                    window_from: None,
                    as_of: now,
                    collector_version,
                    started_at: now,
                    finished_at: now,
                },
                coverage: Coverage::complete(),
            },
            Outcome::Passed,
            vec![Observation {
                key: "summary".to_owned(),
                label: "Replay verification summary".to_owned(),
                detail: "All checks passed.".to_owned(),
                source: "Integration test".to_owned(),
                observed_at: now,
            }],
            "Cross-crate replay verification.".to_owned(),
        )
        .with_judged(judged);
        if let Some(settings) = settings {
            check = check.with_settings(settings);
        }
        let bundle = portable::export("northwind", &check).unwrap();
        let verified = bundle
            .replay_judged(super::replayable_rules(), &judges)
            .unwrap_or_else(|err| {
                panic!(
                    "bundle for {} ({:?}) failed replay: {err}",
                    rule.version, rule.permissions
                )
            });
        assert_eq!(verified.outcome, Outcome::Passed);
    };

    // Intune antimalware @1 (without unverifiedPolicyIds) and @2 (with unverifiedPolicyIds).
    let intune_am_params = super::parameters("microsoft-intune.antimalware-policy").unwrap();
    let intune_am_settings = Settings::defaults(intune_am_params.parameters)
        .with_for(
            intune_am_params.parameters,
            "selected_compliance_policy_ids",
            TestParameterValue::Names {
                names: vec!["policy-av-1".to_owned()],
            },
        )
        .with_for(
            intune_am_params.parameters,
            "max_days_since_last_sync",
            TestParameterValue::Days { days: 7 },
        )
        .with_for(
            intune_am_params.parameters,
            "included_owner_types",
            TestParameterValue::Names {
                names: vec!["company".to_owned()],
            },
        );
    let intune_am_v1 = *replayable
        .iter()
        .find(|rule| rule.version == "microsoft-intune.antimalware-policy@1")
        .unwrap();
    let intune_am_v2 = *replayable
        .iter()
        .find(|rule| rule.version == "microsoft-intune.antimalware-policy@2")
        .unwrap();
    replay_check(
        intune_am_v1,
        "tenant-1",
        "microsoft-intune-collector@1",
        Some(intune_am_settings.clone()),
        json!({
            "selectedPolicyIds": ["policy-av-1"],
            "excludedDeviceIds": [],
            "missingPolicyIds": [],
            "allPolicyStatusesComplete": true,
            "windowsByOwner": [{
                "ownerType": "company",
                "compliant": 1,
                "oldestCompliantAt": recent.to_rfc3339(),
                "nonCompliant": 0,
                "newestNonCompliantAt": null,
                "undecided": 0
            }]
        }),
    );
    replay_check(
        intune_am_v2,
        "tenant-1",
        "microsoft-intune-collector@1",
        Some(intune_am_settings),
        json!({
            "selectedPolicyIds": ["policy-av-1"],
            "excludedDeviceIds": [],
            "missingPolicyIds": [],
            "unverifiedPolicyIds": [],
            "allPolicyStatusesComplete": true,
            "windowsByOwner": [{
                "ownerType": "company",
                "compliant": 1,
                "oldestCompliantAt": recent.to_rfc3339(),
                "nonCompliant": 0,
                "newestNonCompliantAt": null,
                "undecided": 0
            }]
        }),
    );

    // Intune Defender protection state @1 and @2.
    let intune_def_params =
        super::parameters("microsoft-intune.defender-protection-state").unwrap();
    let intune_def_settings = Settings::defaults(intune_def_params.parameters)
        .with_for(
            intune_def_params.parameters,
            "max_days_since_last_sync",
            TestParameterValue::Days { days: 7 },
        )
        .with_for(
            intune_def_params.parameters,
            "included_owner_types",
            TestParameterValue::Names {
                names: vec!["company".to_owned()],
            },
        );
    for version in [
        "microsoft-intune.defender-protection-state@1",
        "microsoft-intune.defender-protection-state@2",
    ] {
        let rule = *replayable
            .iter()
            .find(|rule| rule.version == version)
            .unwrap();
        replay_check(
            rule,
            "tenant-1",
            "microsoft-intune-collector@1",
            Some(intune_def_settings.clone()),
            json!({
                "excludedDeviceIds": [],
                "windowsByOwner": [{
                    "ownerType": "company",
                    "protected": 1,
                    "oldestProtectedReportAt": recent.to_rfc3339(),
                    "unprotected": 0,
                    "newestUnprotectedReportAt": null,
                    "undecided": 0
                }]
            }),
        );
    }

    // GitLab approval rule @1 (no override boolean) and @2 (override disabled).
    let gitlab_params = super::parameters("gitlab-approval-rule-on-production-branch").unwrap();
    let gitlab_settings = Settings::defaults(gitlab_params.parameters).with_for(
        gitlab_params.parameters,
        "required_approvals",
        TestParameterValue::Range { min: 1, max: 5 },
    );
    let gitlab_v1 = *replayable
        .iter()
        .find(|rule| rule.version == "gitlab-approval-rule-on-production-branch@1")
        .unwrap();
    let gitlab_v2 = *replayable
        .iter()
        .find(|rule| rule.version == "gitlab-approval-rule-on-production-branch@2")
        .unwrap();
    replay_check(
        gitlab_v1,
        "project-101",
        "gitlab-connector@1",
        Some(gitlab_settings.clone()),
        json!({
            "projectId": 101,
            "productionBranchUnset": false,
            "productionBranch": "main",
            "planUnavailable": false,
            "sourceIncomplete": false,
            "productionIsProtected": true,
            "qualifyingRuleCount": 1,
            "qualifyingApprovalsRequired": [1]
        }),
    );
    replay_check(
        gitlab_v2,
        "project-101",
        "gitlab-connector@1",
        Some(gitlab_settings),
        json!({
            "projectId": 101,
            "productionBranchUnset": false,
            "productionBranch": "main",
            "planUnavailable": false,
            "sourceIncomplete": false,
            "productionIsProtected": true,
            "qualifyingRuleCount": 1,
            "qualifyingApprovalsRequired": [1],
            "disableOverridingApproversPerMergeRequest": true
        }),
    );

    // Azure DevOps current (vso.project) and legacy (vso.project + vso.profile) @1 bundles.
    let ado_pub_params = super::parameters("ado-public-projects-approved").unwrap();
    let pub_perm_variants: [&[&str]; 2] = [&["vso.project"], &["vso.project", "vso.profile"]];
    for perms in pub_perm_variants {
        let rule = *replayable
            .iter()
            .find(|rule| rule.id == "ado-public-projects-approved" && rule.permissions == perms)
            .unwrap();
        replay_check(
            rule,
            "proj-core",
            "azure-devops-connector@1",
            Some(Settings::defaults(ado_pub_params.parameters)),
            json!({
                "projectId": "proj-core",
                "projectName": "Core",
                "visibility": "private"
            }),
        );
    }

    let repo_perm_variants: [&[&str]; 2] = [
        &["vso.project", "vso.code"],
        &["vso.project", "vso.profile", "vso.code"],
    ];
    for perms in repo_perm_variants {
        let rule = *replayable
            .iter()
            .find(|rule| {
                rule.id == "ado-in-scope-repositories-covered" && rule.permissions == perms
            })
            .unwrap();
        replay_check(
            rule,
            "northwind",
            "azure-devops-connector@1",
            None,
            json!({
                "listingComplete": true,
                "totalListed": 1,
                "selectedCount": 1,
                "outOfScopeCount": 0,
                "missingSelectedCount": 0,
                "undecidedCount": 0,
                "disabledSelectedCount": 0,
                "inMaintenanceSelectedCount": 0,
                "noProductionBranchCount": 0
            }),
        );
    }
}
