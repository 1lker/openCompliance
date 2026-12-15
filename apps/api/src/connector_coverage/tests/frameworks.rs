use super::*;

#[test]
fn only_a_connected_connector_that_is_not_failing_counts_the_tests_that_have_run() {
    use HealthState::{Configured, Degraded, NotConfigured, Revoked, Verified};
    let direct = shipped_direct();
    let github_rule = &SHIPPED[..1];
    let cases = [
        (NotConfigured, false, ConnectorState::NotSetUp, false),
        // A result stored before the connector was disconnected is not coverage.
        (NotConfigured, true, ConnectorState::NotSetUp, false),
        (Configured, false, ConnectorState::NeverRun, false),
        (Verified, false, ConnectorState::NeverRun, false),
        (Configured, true, ConnectorState::Healthy, true),
        (Verified, true, ConnectorState::Healthy, true),
        (Degraded, true, ConnectorState::Degraded, true),
        (Degraded, false, ConnectorState::Degraded, false),
        (Revoked, true, ConnectorState::Failing, false),
        (Revoked, false, ConnectorState::Failing, false),
    ];
    for (health, ran, state, counts) in cases {
        let ran: &[&str] = if ran { &[GITHUB] } else { &[] };
        let result = assembled(
            github_rule,
            direct,
            &[pack(SOC2)],
            &progress(github_rule, health, ran),
        );
        let connector = &result.connectors[0];
        assert_eq!(connector.state, state, "{health:?} ran={ran:?}");
        assert_eq!(connector.tests[0].covers, counts, "{health:?} ran={ran:?}");
        assert_eq!(
            identifiers(&result.codes[0].covered),
            if counts {
                BTreeSet::from(["CC8.1"])
            } else {
                BTreeSet::new()
            },
            "{health:?} ran={ran:?}"
        );
        // The requirements stay listed whatever the state: they are what the test would cover.
        assert_eq!(
            identifiers(&result.codes[0].with_test),
            BTreeSet::from(["CC8.1"])
        );
    }
}

#[test]
fn a_degraded_connector_counts_the_test_that_read_its_whole_scope_and_not_the_one_that_read_part() {
    let direct = direct_with_new_rule(&["CC7.2"]);
    let rules = [SHIPPED[1], catalog_rule(NEW_RULE)];
    let mut items = progress(&rules, HealthState::Degraded, &[GOOGLE, NEW_RULE.id]);
    // The second test ran, but its latest result read only part of its scope.
    items[1].read_whole_scope = false;
    let result = assembled(&rules, &direct, &[pack(SOC2)], &items);
    let connector = &result.connectors[0];
    assert_eq!(connector.state, ConnectorState::Degraded);
    assert!(connector.tests[0].covers && !connector.tests[1].covers);
    assert_eq!(
        identifiers(&result.codes[0].covered),
        BTreeSet::from(["CC6.1", "CC6.3"])
    );
    assert_eq!(
        identifiers(&result.codes[0].with_test),
        BTreeSet::from(["CC6.1", "CC6.3", "CC7.2"])
    );
}

#[test]
fn assemble_keeps_unread_scopes_only_for_uncovered_tests_of_connected_connectors() {
    let rules = [SHIPPED[1]];
    let unread = UnreadScope {
        target_id: "C0123".to_owned(),
        target_name: "Google Workspace C0123".to_owned(),
        kind: ScopeKind::Tenant,
        has_run: true,
        reasons: vec![CoverageReason::MissingPermission],
        unset_settings: Vec::new(),
        overlapping_settings: Vec::new(),
        run_reason: None,
    };

    for (health, read_whole_scope, expected_empty) in [
        (HealthState::NotConfigured, false, true),
        (HealthState::Configured, false, false),
        (HealthState::Verified, false, false),
        (HealthState::Degraded, false, false),
        (HealthState::Verified, true, true),
    ] {
        let mut items = progress(
            &rules,
            health,
            if read_whole_scope { &[GOOGLE] } else { &[] },
        );
        items[0].unread_scopes = vec![unread.clone()];
        let result = assembled(&rules, shipped_direct(), &[pack(SOC2)], &items);
        assert_eq!(
            result.connectors[0].tests[0].unread_scopes.is_empty(),
            expected_empty,
            "{health:?} read_whole_scope={read_whole_scope}"
        );
    }
}

#[test]
fn a_healthy_connector_does_not_count_a_test_whose_latest_result_read_only_part_of_its_scope() {
    let rules = [SHIPPED[1]];
    let mut items = progress(&rules, HealthState::Verified, &[GOOGLE]);
    items[0].read_whole_scope = false;
    let result = assembled(&rules, shipped_direct(), &[pack(SOC2)], &items);
    assert_eq!(result.connectors[0].state, ConnectorState::Healthy);
    assert!(!result.connectors[0].tests[0].covers);
    assert!(result.codes[0].covered.is_empty());
}

#[test]
fn a_connected_test_that_has_not_run_does_not_cover_beside_one_that_has() {
    let direct = direct_with_new_rule(&["CC7.2"]);
    let rules = [SHIPPED[1], catalog_rule(NEW_RULE)];
    let result = assembled(
        &rules,
        &direct,
        &[pack(SOC2)],
        &progress(&rules, HealthState::Verified, &[GOOGLE]),
    );
    let tests = &result.connectors[0].tests;
    assert_eq!(result.connectors[0].state, ConnectorState::Healthy);
    assert!(tests[0].covers && !tests[1].covers);
    assert_eq!(
        identifiers(&result.codes[0].covered),
        BTreeSet::from(["CC6.1", "CC6.3"])
    );
    assert_eq!(
        identifiers(&result.codes[0].with_test),
        BTreeSet::from(["CC6.1", "CC6.3", "CC7.2"])
    );
}

#[test]
fn a_rule_added_to_the_catalog_appears_under_its_connector_with_its_codes_and_counts() {
    let before = assembled(
        GOOGLE_WORKSPACE_RULES,
        shipped_direct(),
        &[pack(SOC2)],
        &progress(GOOGLE_WORKSPACE_RULES, HealthState::NotConfigured, &[]),
    );
    assert_eq!(before.connectors.len(), 1);
    assert_eq!(before.connectors[0].tests.len(), 1);
    assert_eq!(
        identifiers(&before.codes[0].with_test),
        BTreeSet::from(["CC6.1", "CC6.3"])
    );

    let direct = direct_with_new_rule(&["CC7.2", "CC8.1"]);
    let rules = [SHIPPED[1], catalog_rule(NEW_RULE)];
    let after = assembled(
        &rules,
        &direct,
        &[pack(SOC2)],
        &progress(&rules, HealthState::NotConfigured, &[]),
    );
    assert_eq!(after.connectors.len(), 1);
    let tests = &after.connectors[0].tests;
    assert_eq!(
        tests.iter().map(|test| test.rule_id).collect::<Vec<_>>(),
        [GOOGLE, NEW_RULE.id]
    );
    let listed: BTreeSet<&str> = tests[1]
        .requirements
        .iter()
        .map(|requirement| requirement.identifier.as_str())
        .collect();
    assert_eq!(listed, BTreeSet::from(["CC7.2", "CC8.1"]));
    assert_eq!(
        identifiers(&after.codes[0].with_test),
        BTreeSet::from(["CC6.1", "CC6.3", "CC7.2", "CC8.1"])
    );
}

#[test]
fn a_catalog_lists_exactly_the_connectors_of_its_rules_in_catalog_order() {
    let direct = shipped_direct();
    let shipped = assembled(
        SHIPPED,
        direct,
        &[pack(SOC2)],
        &progress(SHIPPED, HealthState::NotConfigured, &[]),
    );
    assert_eq!(
        shipped
            .connectors
            .iter()
            .map(|connector| connector.provider)
            .collect::<Vec<_>>(),
        [
            Provider::Github,
            Provider::GoogleWorkspace,
            Provider::GoogleCloud,
            Provider::Slack,
            Provider::EmailDomain,
            Provider::Azure,
            Provider::Aws,
            Provider::Entra,
            Provider::Okta,
            Provider::Rippling,
            Provider::Jumpcloud,
            Provider::Supabase,
            Provider::Vercel,
            Provider::Cloudflare,
            Provider::Netlify,
            Provider::Heroku,
            Provider::Render,
            Provider::Digitalocean,
            Provider::MongodbAtlas,
            Provider::Intune,
            Provider::JamfPro,
            Provider::Kandji,
            Provider::Fleet,
            Provider::AzureDevops,
            Provider::Bitbucket,
            Provider::Gitlab,
            Provider::CrowdstrikeFalcon,
            Provider::MicrosoftDefenderEndpoint,
            Provider::Datadog,
            Provider::Knowbe4,
            Provider::Onepassword,
            Provider::Pagerduty,
            Provider::Bamboohr,
            Provider::Deel,
            Provider::Jira,
            Provider::Linear,
            Provider::Snyk,
            Provider::SophosCentral,
            Provider::Snowflake,
            Provider::PeopleJoins,
            Provider::TenableVm,
            Provider::QualysVmdr,
        ]
    );
    let google_only = assembled(
        GOOGLE_WORKSPACE_RULES,
        direct,
        &[pack(SOC2)],
        &progress(GOOGLE_WORKSPACE_RULES, HealthState::NotConfigured, &[]),
    );
    assert_eq!(
        google_only
            .connectors
            .iter()
            .map(|connector| connector.provider)
            .collect::<Vec<_>>(),
        [Provider::GoogleWorkspace]
    );
}

#[test]
fn a_connector_the_release_does_not_ship_is_not_listed_or_counted() {
    // A planned connector exists only as direct mappings for a rule the catalog does not
    // describe: it adds no connector and no requirement to any count. The planned rule maps every
    // SOC 2 requirement, so a count it reached would differ.
    let planned = RuleIdentity {
        id: "planned-cloud.logging",
        version: "planned-cloud.logging@1",
        ..NEW_RULE
    };
    let every_code: Vec<&str> = library::require_valid()
        .unwrap()
        .entries
        .iter()
        .flat_map(|entry| entry.codes(SOC2.0, SOC2.1))
        .map(String::as_str)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let with_planned = direct_with(planned, &every_code);
    let progress = progress(SHIPPED, HealthState::Verified, &[GITHUB, GOOGLE]);
    let without = assembled(SHIPPED, shipped_direct(), &[pack(SOC2)], &progress);
    let with = assembled(SHIPPED, &with_planned, &[pack(SOC2)], &progress);
    assert_eq!(
        serde_json::to_value(&with.connectors).unwrap(),
        serde_json::to_value(&without.connectors).unwrap()
    );
    assert_eq!(with.codes[0].with_test, without.codes[0].with_test);
    assert_eq!(with.codes[0].covered, without.codes[0].covered);
    // The comparison can tell: some requirement the planned rule maps has no shipped test.
    assert!(
        every_code
            .iter()
            .any(|code| !identifiers(&without.codes[0].with_test).contains(code))
    );
}

#[test]
fn with_only_the_email_domain_connected_only_what_its_tests_map_to_directly_is_covered() {
    // With only the email domain connected, what its tests map to directly is covered, and nothing
    // else: not what the other tests of the starter controls they evidence map to.
    let packs = [pack(SOC2), pack(ISO), pack(GDPR)];
    let email: Vec<&str> = SHIPPED
        .iter()
        .filter(|rule| rule.rule.provider == Provider::EmailDomain)
        .map(|rule| rule.rule.id)
        .collect();
    let mut items = progress(SHIPPED, HealthState::NotConfigured, &email);
    for item in &mut items {
        if item.provider == Provider::EmailDomain {
            item.health = HealthState::Verified;
        }
    }
    let result = assembled(SHIPPED, shipped_direct(), &packs, &items);
    let named = |framework: &str| -> BTreeSet<&str> {
        email
            .iter()
            .flat_map(|rule| shipped_direct().of(rule))
            .filter(|supported| supported.framework == framework)
            .map(|supported| supported.identifier)
            .collect()
    };
    assert_eq!(identifiers(&result.codes[0].covered), named(SOC2.0));
    assert_eq!(identifiers(&result.codes[1].covered), named(ISO.0));
    assert!(result.codes[2].covered.is_empty());
    assert!(!named(SOC2.0).is_empty() && !named(ISO.0).is_empty());
    let library = library::require_valid().unwrap();
    let neighbours: BTreeSet<&str> = ["configuration-management", "information-transfer"]
        .into_iter()
        .flat_map(|entry| library.entry(entry).unwrap().named_rules())
        .filter_map(|version| version.split_once('@').map(|(rule, _)| rule))
        .filter(|rule| !email.contains(rule))
        .flat_map(|rule| shipped_direct().of(rule))
        .filter(|supported| supported.framework == SOC2.0)
        .map(|supported| supported.identifier)
        .filter(|code| !named(SOC2.0).contains(code))
        .collect();
    assert!(!neighbours.is_empty());
    for code in neighbours {
        assert!(
            !identifiers(&result.codes[0].covered).contains(code),
            "{code}"
        );
    }

    // Has an automated test and covered are two numbers: connecting changes only the second.
    let unconnected = assembled(
        SHIPPED,
        shipped_direct(),
        &packs,
        &progress(SHIPPED, HealthState::NotConfigured, &[]),
    );
    for index in 0..packs.len() {
        assert!(unconnected.codes[index].covered.is_empty());
        assert_eq!(
            unconnected.codes[index].with_test,
            result.codes[index].with_test
        );
    }
}

#[test]
fn a_requirement_only_one_connector_tests_stays_manual_without_it() {
    let direct = shipped_direct();
    let result = assembled(
        GITHUB_AND_GOOGLE_WORKSPACE_RULES,
        direct,
        &[pack(SOC2)],
        &progress(
            GITHUB_AND_GOOGLE_WORKSPACE_RULES,
            HealthState::NotConfigured,
            &[],
        ),
    );
    let manual = |index: usize| -> BTreeSet<&str> {
        result.connectors[index]
            .manual_without
            .iter()
            .map(|requirement| requirement.identifier.as_str())
            .collect()
    };
    assert_eq!(manual(0), BTreeSet::from(["CC8.1"]));
    assert_eq!(manual(1), BTreeSet::from(["CC6.1", "CC6.3"]));

    // A second connector that also tests CC8.1 takes it off the first one's manual list.
    let direct = direct_with_new_rule(&["CC8.1"]);
    let mut rules = GITHUB_AND_GOOGLE_WORKSPACE_RULES.to_vec();
    rules.push(catalog_rule(NEW_RULE));
    let result = assembled(
        &rules,
        &direct,
        &[pack(SOC2)],
        &progress(&rules, HealthState::NotConfigured, &[]),
    );
    let github_manual: BTreeSet<&str> = result.connectors[0]
        .manual_without
        .iter()
        .map(|requirement| requirement.identifier.as_str())
        .collect();
    assert!(github_manual.is_empty(), "{github_manual:?}");
}

#[test]
fn only_the_requirements_of_active_frameworks_are_listed() {
    let direct = shipped_direct();
    let progress = progress(SHIPPED, HealthState::NotConfigured, &[]);
    let soc2_only = assembled(SHIPPED, direct, &[pack(SOC2)], &progress);
    let all = assembled(
        SHIPPED,
        direct,
        &[pack(SOC2), pack(ISO), pack(GDPR)],
        &progress,
    );
    let codes = |result: &Assembled, rule: usize, connector: usize| -> BTreeSet<String> {
        result.connectors[connector].tests[rule]
            .requirements
            .iter()
            .map(|requirement| format!("{}/{}", requirement.framework, requirement.identifier))
            .collect()
    };
    assert_eq!(
        codes(&soc2_only, 0, 1),
        BTreeSet::from([
            "aicpa-soc2-security/CC6.1".to_owned(),
            "aicpa-soc2-security/CC6.3".to_owned()
        ])
    );
    assert_eq!(codes(&all, 0, 1).len(), 5);
    assert!(identifiers(&all.codes[1].with_test).contains("A.5.17"));
    assert!(identifiers(&all.codes[2].with_test).contains("ART-32"));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn deactivating_a_framework_removes_its_requirements_and_keeps_its_mappings() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2, true).await;
    activate(&app, &operator, &workspace, ISO, true).await;
    activate(&app, &operator, &workspace, GDPR, true).await;
    adopt_starter_set(&app, &operator, &workspace, &[SOC2, ISO, GDPR]).await;
    complete_github_run(&pool, &workspace).await;

    let (_, all) = get(&app, ENDPOINT, &operator).await;
    let names: BTreeSet<&str> = all["frameworks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["framework"].as_str().unwrap())
        .collect();
    assert_eq!(names, BTreeSet::from([SOC2.0, ISO.0, GDPR.0]));
    assert_eq!(framework(&all, ISO.0)["covered"], 1);
    let google = test_of(&all, "google_workspace", GOOGLE);
    assert_eq!(codes(google, GDPR.0), BTreeSet::from(["ART-32".to_owned()]));
    let soc2_before = framework(&all, SOC2.0).clone();

    activate(&app, &operator, &workspace, GDPR, false).await;
    let (_, view) = get(&app, ENDPOINT, &operator).await;
    let remaining: BTreeSet<&str> = view["frameworks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["framework"].as_str().unwrap())
        .collect();
    assert_eq!(remaining, BTreeSet::from([SOC2.0, ISO.0]));
    let google = test_of(&view, "google_workspace", GOOGLE);
    assert_eq!(codes(google, GDPR.0), BTreeSet::new());
    assert_eq!(framework(&view, SOC2.0), &soc2_before);
    // The adopted control still names the test: deactivating only hides the framework's counts.
    assert_eq!(
        google["intendedControls"][0]["title"],
        "Two-step verification for administrators"
    );

    activate(&app, &operator, &workspace, SOC2, false).await;
    activate(&app, &operator, &workspace, ISO, false).await;
    let (_, none) = get(&app, ENDPOINT, &operator).await;
    assert_eq!(none["frameworks"], json!([]));
    for connector in none["connectors"].as_array().unwrap() {
        for test in connector["tests"].as_array().unwrap() {
            assert_eq!(test["requirements"], json!([]));
        }
        assert_eq!(connector["manualWithout"], json!([]));
    }

    activate(&app, &operator, &workspace, GDPR, true).await;
    let (_, back) = get(&app, ENDPOINT, &operator).await;
    let gdpr_direct: BTreeSet<&str> = SHIPPED
        .iter()
        .flat_map(|rule| shipped_direct().of(rule.rule.id))
        .filter(|supported| supported.framework == GDPR.0)
        .map(|supported| supported.identifier)
        .collect();
    assert_eq!(framework(&back, GDPR.0)["withTest"], gdpr_direct.len());
    assert_eq!(
        codes(test_of(&back, "google_workspace", GOOGLE), GDPR.0),
        BTreeSet::from(["ART-32".to_owned()])
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_an_operator_of_the_workspace_reads_its_coverage() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2, true).await;
    adopt_starter_set(&app, &operator, &workspace, &[SOC2]).await;

    for (member, role) in [
        ("reviewer", Role::Reviewer),
        ("tester", Role::Tester),
        ("participant", Role::Participant),
    ] {
        let cookie = sign_in(&pool, &app, &workspace, member, role).await;
        let (status, body) = get(&app, ENDPOINT, &cookie).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{member}: {body}");
        assert!(body.get("connectors").is_none(), "{member}: {body}");
    }
    let (status, _) = get(&app, ENDPOINT, "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Another workspace's operator reads only its own: no framework, no control of this one.
    let stranger = sign_in(&pool, &app, &other, "operator", Role::Operator).await;
    let (status, view) = get(&app, ENDPOINT, &stranger).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["access"]["workspaceId"], other.as_str());
    assert_eq!(view["frameworks"], json!([]));
    assert_eq!(
        test_of(&view, "github", GITHUB)["intendedControls"],
        json!([])
    );
    assert_eq!(connector(&view, "github")["state"], "not_set_up");
    let (_, mine) = get(&app, ENDPOINT, &operator).await;
    assert_eq!(
        test_of(&mine, "github", GITHUB)["intendedControls"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let demo = sign_in(&pool, &app, "demo", "operator", Role::Operator).await;
    let (status, _) = get(&app, ENDPOINT, &demo).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

fn control_tests_path(framework: (&str, &str), identifier: &str) -> String {
    format!(
        "/api/framework-packs/shipped/{}/{}/requirements/{identifier}/control-tests",
        framework.0, framework.1
    )
}

fn listed_rules(view: &Value) -> Vec<&str> {
    view["tests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|test| test["ruleId"].as_str().unwrap())
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_requirement_lists_the_tests_of_its_mapped_controls_that_do_not_count_apart_from_its_own()
{
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, None);
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2, true).await;

    // Before any control is mapped, a requirement lists no test of a mapped control.
    let (status, view) = get(&app, &control_tests_path(SOC2, "CC7.1"), &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["access"]["workspaceId"], workspace.as_str());
    assert_eq!(view["tests"], json!([]));

    // The vulnerability management starter control maps to CC7.1 and names the Defender plans,
    // Dependabot, code scanning and secret alert tests. The Defender plans, Dependabot and code
    // scanning remediation time tests map to CC7.1 directly and count there; the code scanning
    // test and the secret alerts test do not, so they are the ones listed, with the control each
    // checks.
    let library = library::require_valid().unwrap();
    let (status, body) = post(
        &app,
        "/api/starter-controls/adoptions",
        &operator,
        json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "adopt-vulnerability",
            "libraryVersion": library.version,
            "packs": [{"framework": SOC2.0, "edition": SOC2.1}],
            "entryIds": ["vulnerability-management"], "ownerMemberId": "operator"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, view) = get(&app, &control_tests_path(SOC2, "CC7.1"), &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    let non_cc71 = [
        "google-workspace.chromeos-mobile-os-eol",
        "google-workspace.chrome-browser-version-extensions",
        "google-workspace.chromeos-mobile-os-release-currency",
        "google-cloud.vm-os-vulnerability-remediation-sla",
        "google-cloud.vulnerability-scanning-cadence",
        "google-cloud.scc-vulnerability-sla",
        "google-cloud.vm-os-version-and-eol",
        "google-cloud.vm-os-release-currency",
        "google-cloud.unsupported-online-service-runtimes",
        "azure-defender-vulnerability-sla",
        "azure-defender-vulnerability-scanning-coverage",
        "azure-vm-os-version-and-eol",
        "azure-vm-os-release-currency",
        "azure-unsupported-online-service-runtimes",
        "github.code-scanning-enabled",
        "github.secret-alerts-resolved",
        "aws-inspector-vulnerability-sla",
        "aws-inspector-scanning-coverage",
        "aws-ssm-os-version-and-eol",
        "aws-ssm-os-release-currency",
        "aws-unsupported-online-service-runtimes",
        "microsoft-entra-id-device-os-version-inventory",
        "microsoft-entra-id-device-os-release-currency",
        "ado-advsec-scanning-enabled",
        "ado-advsec-secret-alerts-resolved",
        "crowdstrike-falcon-discover-asset-discovery",
    ];
    assert_eq!(listed_rules(&view), non_cc71);
    let entry = library.entry("vulnerability-management").unwrap();
    let code_scanning_row = view["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|test| test["ruleId"] == "github.code-scanning-enabled")
        .unwrap();
    assert_eq!(view["tests"][0]["provider"], "google_workspace");
    assert_eq!(view["tests"][3]["provider"], "google_cloud");
    assert_eq!(code_scanning_row["provider"], "github");
    assert_eq!(
        code_scanning_row["controls"][0]["title"],
        entry.title.as_str()
    );
    let direct = shipped_direct();
    for rule in [
        "azure-defender-plans-enabled",
        "github.dependabot-alerts-enabled",
        "github.dependabot-critical-within-sla",
        "github.dependabot-high-within-sla",
        "github.dependabot-medium-low-within-sla",
        "github.code-scanning-critical-high-within-sla",
        "crowdstrike-falcon-spotlight-scanner-active",
    ] {
        assert!(direct.supports(rule, SOC2.0, SOC2.1, "CC7.1"), "{rule}");
    }
    for rule in non_cc71 {
        assert!(!direct.supports(rule, SOC2.0, SOC2.1, "CC7.1"), "{rule}");
    }

    // The test does not count for CC7.1: Connector coverage does not list CC7.1 under it.
    let (_, coverage) = get(&app, ENDPOINT, &operator).await;
    let code_scanning = test_of(&coverage, "github", "github.code-scanning-enabled");
    assert!(!codes(code_scanning, SOC2.0).contains("CC7.1"));
    assert!(
        codes(
            test_of(&coverage, "github", "github.dependabot-alerts-enabled"),
            SOC2.0
        )
        .contains("CC7.1")
    );

    // A requirement no mapped control reaches lists none; an unknown one is not found; a pack that
    // is not active is refused as on its requirement list.
    let (status, view) = get(&app, &control_tests_path(SOC2, "CC1.1"), &operator).await;
    assert_eq!((status, view["tests"].clone()), (StatusCode::OK, json!([])));
    let (status, _) = get(&app, &control_tests_path(SOC2, "CC99.9"), &operator).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = get(&app, &control_tests_path(ISO, "A.8.8"), &operator).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

/// A control definition as the register takes it, with `extra` added.
fn control_definition(workspace: &str, request: &str, title: &str, extra: Value) -> Value {
    let mut body = json!({
        "workspaceId": workspace, "memberId": "operator", "requestId": request, "title": title,
        "objective": "Changes reach production only once approved.", "scope": "Production repositories",
        "ownerMemberId": "operator", "applicability": "applicable", "nextReviewOn": "2027-03-01"
    });
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    body
}

/// Maps `control` to a requirement of the pack at `pack` (`origin/framework/edition`).
async fn map_control(
    app: &axum::Router,
    cookie: &str,
    workspace: &str,
    pack: &str,
    identifier: &str,
    control: &str,
) {
    let (status, body) = post(
        app,
        &format!("/api/framework-packs/{pack}/mappings"),
        cookie,
        json!({
            "workspaceId": workspace, "memberId": "operator",
            "requestId": access::random_token().unwrap(),
            "requirementIdentifier": identifier, "controlId": control
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

fn checked_controls(view: &Value, rule: &str) -> Value {
    view["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|test| test["ruleId"] == rule)
        .map(|test| test["controls"].clone())
        .unwrap_or(Value::Null)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_mapped_control_is_listed_under_the_rule_its_current_revision_names_at_that_revision() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, None);
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2, true).await;
    let shipped_soc2 = format!("shipped/{}/{}", SOC2.0, SOC2.1);

    // The change approval starter control names the change approval test as its automated rule,
    // and other GitHub tests as its connector tests. Mapped to CC7.2, which none of them maps to
    // directly, it is listed under each of them at its first revision.
    let library = library::require_valid().unwrap();
    let (status, adopted) = post(
        &app,
        "/api/starter-controls/adoptions",
        &operator,
        json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "adopt-change-approval",
            "libraryVersion": library.version,
            "packs": [{"framework": SOC2.0, "edition": SOC2.1}],
            "entryIds": ["change-approval"], "ownerMemberId": "operator"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{adopted}");
    let control = adopted["adoption"]["created"][0]["controlId"]
        .as_str()
        .unwrap()
        .to_owned();
    let entry = library.entry("change-approval").unwrap();
    assert!(
        !entry
            .connector_tests
            .iter()
            .any(|test| test.starts_with(GITHUB)),
        "the automated rule is not also a connector test"
    );
    map_control(
        &app,
        &operator,
        &workspace,
        &shipped_soc2,
        "CC7.2",
        &control,
    )
    .await;
    let path = control_tests_path(SOC2, "CC7.2");
    let (status, view) = get(&app, &path, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(
        checked_controls(&view, GITHUB),
        json!([{"controlId": control, "controlRevision": 1, "title": entry.title}])
    );
    let connector_tests = listed_rules(&view).len() - 1;
    assert!(connector_tests > 0, "{view}");

    // At CC8.1, which the change approval test maps to directly, it counts and is not listed.
    let (_, view) = get(&app, &control_tests_path(SOC2, "CC8.1"), &operator).await;
    assert!(!listed_rules(&view).contains(&GITHUB), "{view}");

    // A later revision is listed with its own revision and title.
    let revisions = format!("/api/controls/{control}/revisions");
    let mut renamed = control_definition(
        &workspace,
        "rename",
        "Two-person approval of production changes",
        json!({"evidenceCadence": "continuous_automated", "automatedRule": "github.change-approval@1"}),
    );
    renamed["expectedRevision"] = json!(1);
    let (status, body) = post(&app, &revisions, &operator, renamed).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (_, view) = get(&app, &path, &operator).await;
    assert_eq!(
        checked_controls(&view, GITHUB),
        json!([{"controlId": control, "controlRevision": 2,
                "title": "Two-person approval of production changes"}])
    );

    // A revision that no longer names the rule is no longer listed under it, though the starter
    // entry it was adopted from once did; the entry's connector tests still check it.
    let mut manual = control_definition(
        &workspace,
        "manual",
        "Two-person approval of production changes",
        json!({"evidenceCadence": "policy"}),
    );
    manual["expectedRevision"] = json!(2);
    let (status, body) = post(&app, &revisions, &operator, manual).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (_, view) = get(&app, &path, &operator).await;
    assert!(!listed_rules(&view).contains(&GITHUB), "{view}");
    assert_eq!(listed_rules(&view).len(), connector_tests, "{view}");

    // Another workspace with the same framework active never sees this workspace's controls.
    let foreign_workspace = access::random_token().unwrap();
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
    activate(&app, &foreign, &foreign_workspace, SOC2, true).await;
    let (status, view) = get(&app, &path, &foreign).await;
    assert_eq!((status, view["tests"].clone()), (StatusCode::OK, json!([])));
    assert_eq!(view["access"]["workspaceId"], foreign_workspace.as_str());

    // A NUL byte in the path names nothing, and is answered as a requirement that does not exist.
    let missing = get(&app, &control_tests_path(SOC2, "CC99.9"), &operator).await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    for nul in [
        control_tests_path(SOC2, "CC7.2%00"),
        control_tests_path(("aicpa-soc2-security%00", SOC2.1), "CC7.2"),
        control_tests_path((SOC2.0, "2017%00"), "CC7.2"),
    ] {
        assert_eq!(get(&app, &nul, &operator).await, missing, "{nul}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_custom_pack_requirement_lists_every_test_of_its_mapped_controls_and_is_hidden_from_other_workspaces()
 {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, None);
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let (status, imported) = post(
        &app,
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
    assert_eq!(imported["pack"]["origin"], "custom");
    let custom = format!("custom/{}/{}", SOC2.0, SOC2.1);
    let (status, created) = post(
        &app,
        "/api/controls",
        &operator,
        control_definition(
            &workspace,
            "automated",
            "Independent approval of production changes",
            json!({"evidenceCadence": "continuous_automated", "automatedRule": "github.change-approval@1"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let control = created["control"]["id"].as_str().unwrap().to_owned();
    map_control(&app, &operator, &workspace, &custom, "CC8.1", &control).await;

    // No test maps to a custom pack's requirement directly, so the change approval test is listed
    // at CC8.1 here though it counts for the shipped pack's CC8.1.
    assert!(shipped_direct().supports(GITHUB, SOC2.0, SOC2.1, "CC8.1"));
    let path = format!("/api/framework-packs/{custom}/requirements/CC8.1/control-tests");
    let (status, view) = get(&app, &path, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(listed_rules(&view), [GITHUB]);
    assert_eq!(
        checked_controls(&view, GITHUB),
        json!([{"controlId": control, "controlRevision": 1,
                "title": "Independent approval of production changes"}])
    );

    // Another workspace's operator gets the answer a pack that was never imported gets.
    let foreign_workspace = access::random_token().unwrap();
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
    let hidden = get(&app, &path, &foreign).await;
    assert_eq!(hidden.0, StatusCode::NOT_FOUND);
    let never = get(
        &app,
        "/api/framework-packs/custom/never-imported/2017/requirements/CC8.1/control-tests",
        &foreign,
    )
    .await;
    assert_eq!(hidden, never);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn api_responses_are_compressed_for_a_client_that_accepts_gzip() {
    use axum::{
        body::{Body, to_bytes},
        http::{Request, header},
    };
    use tower::ServiceExt;

    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, None);
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2, true).await;
    let read = |encoding: Option<&'static str>| {
        let app = app.clone();
        let operator = operator.clone();
        async move {
            let mut request = Request::get(ENDPOINT).header(header::COOKIE, operator);
            if let Some(encoding) = encoding {
                request = request.header(header::ACCEPT_ENCODING, encoding);
            }
            let response = app
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            let encoded = response.headers().get(header::CONTENT_ENCODING).cloned();
            let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
                .await
                .unwrap();
            (encoded, bytes.len())
        }
    };
    let (plain_encoding, plain) = read(None).await;
    let (encoding, compressed) = read(Some("gzip")).await;
    assert_eq!(plain_encoding, None);
    assert_eq!(encoding.unwrap(), "gzip");
    assert!(compressed < plain, "{compressed} of {plain} bytes");
}

#[test]
fn entra_m365_complete_run_covers_gdpr_uk_gdpr_kvkk_and_nis2_cir_3_2_1() {
    let direct = shipped_direct();
    let rules = &crate::entra::rules::M365_CATALOG;
    let packs = [
        ActivePack {
            id: 1,
            ..pack(GDPR)
        },
        ActivePack {
            id: 2,
            ..pack(("uk-gdpr", "2016-679-uk-2026-09-30"))
        },
        ActivePack {
            id: 3,
            ..pack(("tr-kvkk", "6698-2024"))
        },
        ActivePack {
            id: 4,
            ..pack(("eu-nis2", "2022-2555-2024-2690"))
        },
    ];

    let per_rule: [(&str, [&[&str]; 4]); 4] = [
        (
            "microsoft-entra-id-m365-sharepoint-external-sharing",
            [&["ART-32"], &["ART-32"], &["MADDE-12-1"], &["CIR-11.2.2"]],
        ),
        (
            "microsoft-entra-id-m365-audit-log-activity",
            [&["ART-32"], &["ART-32"], &["MADDE-12-1"], &["CIR-3.2.1"]],
        ),
        (
            "microsoft-entra-id-m365-secure-score-controls",
            [&["ART-32"], &["ART-32"], &[], &["CIR-6.3.1"]],
        ),
        (
            "microsoft-entra-id-m365-security-alerts-triage",
            [&[], &[], &[], &[]],
        ),
    ];

    for (rule_id, expected_covered) in per_rule {
        let result = assembled(
            rules,
            direct,
            &packs,
            &progress(rules, HealthState::Verified, &[rule_id]),
        );
        for (index, expected) in expected_covered.iter().enumerate() {
            let want: BTreeSet<&str> = expected.iter().copied().collect();
            assert_eq!(
                identifiers(&result.codes[index].covered),
                want,
                "{rule_id} pack {}",
                packs[index].framework
            );
        }
    }

    let all_ids: Vec<&str> = rules.iter().map(|rule| rule.rule.id).collect();
    let combined = assembled(
        rules,
        direct,
        &packs,
        &progress(rules, HealthState::Verified, &all_ids),
    );
    let expected_combined: [&[&str]; 4] = [
        &["ART-32"],
        &["ART-32"],
        &["MADDE-12-1"],
        &["CIR-3.2.1", "CIR-6.3.1", "CIR-11.2.2"],
    ];
    for (index, expected) in expected_combined.iter().enumerate() {
        let want: BTreeSet<&str> = expected.iter().copied().collect();
        assert_eq!(
            identifiers(&combined.codes[index].with_test),
            want,
            "combined with_test pack {}",
            packs[index].framework
        );
        assert_eq!(
            identifiers(&combined.codes[index].covered),
            want,
            "combined covered pack {}",
            packs[index].framework
        );
    }
}

#[test]
fn knowbe4_complete_run_covers_nis2_art_21_2_g_and_us_awareness_requirements() {
    let direct = shipped_direct();
    let packs = [
        ActivePack {
            id: 1,
            ..pack(("eu-nis2", "2022-2555-2024-2690"))
        },
        ActivePack {
            id: 2,
            ..pack(("nist-csf", "2.0"))
        },
        ActivePack {
            id: 3,
            ..pack(("nist-sp-800-53", "r5-5.2.0"))
        },
        ActivePack {
            id: 4,
            ..pack(("nist-sp-800-171", "r3"))
        },
        ActivePack {
            id: 5,
            ..pack(("cmmc", "2.0-32cfr170"))
        },
        ActivePack {
            id: 6,
            ..pack(("hipaa-security-rule", "45cfr164c-2020"))
        },
    ];
    let expected_reqs = [
        ("eu-nis2", "ART-21(2)(g)"),
        ("nist-csf", "PR.AT-01"),
        ("nist-sp-800-53", "AT-2"),
        ("nist-sp-800-171", "03.02.01"),
        ("cmmc", "AT.L2-3.2.1"),
        ("hipaa-security-rule", "164.308(a)(5)(i)"),
    ];
    let expected_us_packs: [(usize, &[&str]); 5] = [
        (1, &["PR.AT-01"]),
        (2, &["AT-2"]),
        (3, &["03.02.01"]),
        (4, &["AT.L2-3.2.1"]),
        (5, &["164.308(a)(5)(i)"]),
    ];

    let items: Vec<Progress> = SHIPPED
        .iter()
        .map(|rule| {
            let is_knowbe4 = rule.rule.id == "knowbe4-training-completion";
            Progress {
                rule_id: rule.rule.id,
                provider: rule.rule.provider,
                health: if is_knowbe4 {
                    HealthState::Verified
                } else {
                    HealthState::NotConfigured
                },
                last_complete_run_at: is_knowbe4.then(|| at(20)),
                read_whole_scope: is_knowbe4,
                partial_reasons: Vec::new(),
                partial_run_reason: None,
                unread_scopes: Vec::new(),
            }
        })
        .collect();

    let covered = assembled(SHIPPED, direct, &packs, &items);
    let knowbe4 = covered
        .connectors
        .iter()
        .find(|connector| connector.provider == Provider::Knowbe4)
        .expect("KnowBe4 connector missing from assembled coverage");
    assert_eq!(knowbe4.state, ConnectorState::Healthy);
    assert_eq!(knowbe4.tests.len(), 1);
    assert_eq!(knowbe4.tests[0].rule_id, "knowbe4-training-completion");
    assert!(knowbe4.tests[0].covers);
    let listed: Vec<(&str, &str)> = knowbe4.tests[0]
        .requirements
        .iter()
        .map(|req| (req.framework.as_str(), req.identifier.as_str()))
        .collect();
    assert_eq!(listed, expected_reqs);
    let manual_without: Vec<(&str, &str)> = knowbe4
        .manual_without
        .iter()
        .map(|req| (req.framework.as_str(), req.identifier.as_str()))
        .collect();
    assert_eq!(manual_without, expected_reqs);

    assert!(identifiers(&covered.codes[0].with_test).contains("ART-21(2)(g)"));
    assert_eq!(
        identifiers(&covered.codes[0].covered),
        BTreeSet::from(["ART-21(2)(g)"])
    );
    for (index, codes) in expected_us_packs {
        let want: BTreeSet<&str> = codes.iter().copied().collect();
        assert_eq!(
            identifiers(&covered.codes[index].with_test),
            want,
            "with_test pack {}",
            packs[index].framework
        );
        assert_eq!(
            identifiers(&covered.codes[index].covered),
            want,
            "covered pack {}",
            packs[index].framework
        );
    }

    let supports_at_4 = direct.supports(
        "knowbe4-training-completion",
        "nist-sp-800-53",
        "r5-5.2.0",
        "AT-4",
    );
    assert!(!supports_at_4);
    assert!(!identifiers(&covered.codes[2].with_test).contains("AT-4"));
    assert!(!identifiers(&covered.codes[2].covered).contains("AT-4"));

    let unconfigured = assembled(
        SHIPPED,
        direct,
        &packs,
        &progress(SHIPPED, HealthState::NotConfigured, &[]),
    );
    assert!(identifiers(&unconfigured.codes[0].with_test).contains("ART-21(2)(g)"));
    assert!(!identifiers(&unconfigured.codes[0].covered).contains("ART-21(2)(g)"));
    for (index, codes) in expected_us_packs {
        let want: BTreeSet<&str> = codes.iter().copied().collect();
        assert_eq!(
            identifiers(&unconfigured.codes[index].with_test),
            want,
            "unconfigured with_test pack {}",
            packs[index].framework
        );
        assert!(
            unconfigured.codes[index].covered.is_empty(),
            "unconfigured covered pack {}",
            packs[index].framework
        );
    }
}
