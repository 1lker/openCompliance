use super::*;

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
        assert_eq!(listed["current"]["version"], shipped.rule.version);
        assert_eq!(
            listed["permissions"].as_array().unwrap().len(),
            shipped.rule.permissions.len()
        );
        // Public DNS and public websites need no permission; every other rule names what it reads.
        assert_eq!(
            listed["permissions"].as_array().unwrap().is_empty(),
            matches!(
                shipped.rule.provider,
                Provider::EmailDomain | Provider::Websites
            ),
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

    // What a pull request's job sent about the test, which no auditor sees.
    sqlx::query(
        "WITH token AS (
             INSERT INTO api_tokens (workspace_id, public_id, secret_digest, name, scopes,
                                     created_by_member_id, expires_at, request_id)
             VALUES ($1, substr(md5($1), 1, 16), decode(repeat('00', 32), 'hex'), 'Code checks',
                     ARRAY['push_code_check_results'], 'operator',
                     statement_timestamp() + interval '1 day', 'code-checks')
             RETURNING id
         ), report AS (
             INSERT INTO code_check_reports (workspace_id, url, plan, run, api_token_id)
             SELECT $1, 'https://github.com/acme/infra/pull/7', 'production', 1, id FROM token
             RETURNING url, plan
         )
         INSERT INTO code_check_results
         SELECT $1, url, plan, $2, 'failed', true, false, ARRAY['aws_instance.web'], 1 FROM report",
    )
    .bind(&workspace)
    .bind(GITHUB)
    .execute(&pool)
    .await
    .unwrap();
    select_for_reviewer(&pool, &workspace, "reviewer", &selected).await;
    let (_, catalog) = get(&app, "/api/test-catalog", &reviewer).await;
    let entries = catalog["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["ruleId"], GITHUB);
    assert_eq!(entries[0]["scopes"][0]["checkId"], selected);
    assert_eq!(entries[0]["scopes"][0]["result"], "passed");
    // The short form for counts holds the same entries and nothing that was not shared.
    let short = |catalog: &Value| -> Vec<Value> {
        let entries = catalog["entries"].as_array().unwrap().iter();
        entries
            .map(|entry| {
                let scope = &entry["scopes"][0];
                json!([
                    entry["state"],
                    entry["needed"],
                    scope["result"],
                    scope["lapsed"],
                    scope["checkedAt"]
                ])
            })
            .collect()
    };
    let (_, outcomes) = get(&app, "/api/test-catalog/outcomes", &reviewer).await;
    assert_eq!(short(&outcomes), short(&catalog));
    let (status, detail) = get(&app, &format!("/api/test-catalog/{GITHUB}"), &reviewer).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["runs"].as_array().unwrap().len(), 1);
    assert_eq!(detail["runs"][0]["checkId"], selected);
    assert_eq!(detail["controls"], json!([]));
    assert_eq!(detail["codeChecks"], json!([]));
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
    assert_eq!(operator_detail["codeChecks"][0]["pullRequest"], 7);

    for cookie in [&tester, &participant] {
        for path in [
            "/api/test-catalog".to_owned(),
            "/api/test-catalog/outcomes".to_owned(),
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
    crate::test_tickets::tests::tickets_leave_once_as_approved_and_never_change_a_result().await;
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
