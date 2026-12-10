use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use chrono::{DateTime, TimeZone, Utc};
use open_compliance_google_workspace::{AccountObservation, Scope, SourceError};
use serde_json::{Value, json};

use super::{ActivePack, Assembled, ConnectorState, Progress, ScopeKind, UnreadScope, assemble};
use crate::{
    access::{self, Role},
    aws_connector::{
        self,
        rules::{CATALOG_GUARDDUTY, CATALOG_ROOT_MFA},
    },
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, Outcome, Provider,
        RuleIdentity, Target,
        health::{self, HealthChange, HealthState},
        store as checks,
    },
    control_register::starter_controls::library::{self, Library},
    framework_packs::Origin,
    github_approval,
    github_tests::{
        self,
        rules::{BRANCH_PROTECTED, ORGANIZATION_TWO_FACTOR},
    },
    google_routes,
    slack_connector::{rules as slack_rules, tests::contract::results_of_a_run},
    test_catalog::{
        CatalogRule, DirectMappings, RuleVersion, SHIPPED, direct,
        tests::{
            app, configure_google, database, get, post, record_github, record_google,
            schedule_github, scheduled_run, sign_in,
        },
    },
};

const SOC2: (&str, &str) = ("aicpa-soc2-security", "2017");
const ISO: (&str, &str) = ("iso-iec-27001", "2022");
const GDPR: (&str, &str) = ("eu-gdpr", "2016-679");
const GITHUB: &str = "github.change-approval";
const GOOGLE: &str = "google-workspace.selected-super-admin-2sv";
const NEW_RULE: RuleIdentity = RuleIdentity {
    id: "google-workspace.inactive-account-review",
    version: "google-workspace.inactive-account-review@1",
    provider: Provider::GoogleWorkspace,
    permissions: &["directory.read"],
    check_prefix: "google-inactive",
    record_addressed: false,
    title: "Inactive account review",
    statement: "Accounts that have not signed in are reviewed.",
};
const ENDPOINT: &str = "/api/connector-coverage";
/// The shipped GitHub and Google Workspace rules, the first two of the catalog.
const GITHUB_AND_GOOGLE_WORKSPACE_RULES: &[CatalogRule] = SHIPPED.split_at(2).0;
const GOOGLE_WORKSPACE_RULES: &[CatalogRule] = SHIPPED.split_at(2).0.split_at(1).1;

fn at(day: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 11, day, 9, 0, 0).unwrap()
}

fn pack(framework: (&str, &str)) -> ActivePack {
    ActivePack {
        id: 1,
        origin: Origin::Shipped,
        framework: framework.0.to_owned(),
        edition: framework.1.to_owned(),
        name: framework.0.to_owned(),
    }
}

fn catalog_rule(rule: RuleIdentity) -> CatalogRule {
    const VERSIONS: &[RuleVersion] = &[RuleVersion {
        version: NEW_RULE.version,
        checks: "Accounts that have not signed in recently are reviewed.",
        passes_when: "Every inactive account was reviewed.",
        fails_when: "An inactive account was not reviewed.",
        insufficient_when: "The sign-in history could not be read.",
    }];
    CatalogRule {
        rule,
        resource_scope: "Accounts of the connected tenant.",
        how_to_fix: "Review each inactive account.",
        versions: VERSIONS,
    }
}

/// The shipped direct mappings.
fn shipped_direct() -> &'static DirectMappings {
    direct::shipped().unwrap_or_else(|_| panic!("direct mappings"))
}

/// How many SOC 2 requirements the change approval test maps to directly: what a complete
/// GitHub run covers there.
fn change_approval_soc2_codes() -> usize {
    let count = shipped_direct()
        .of(GITHUB)
        .iter()
        .filter(|supported| supported.framework == SOC2.0)
        .count();
    assert!(count > 0);
    count
}

/// The shipped direct mappings plus `rule`, mapped directly to the given SOC 2 codes.
fn direct_with(rule: RuleIdentity, codes: &[&str]) -> DirectMappings {
    let mut file: Value = serde_json::from_str(direct::test_support::SHIPPED_FILE).unwrap();
    file["rules"].as_array_mut().unwrap().push(json!({
        "rule": rule.id,
        "source": {"file": "tests-google-workspace.json", "test": "google-workspace-inactive-users"},
        "review": "Evidences that inactive accounts are reviewed.",
        "mappings": [{"framework": SOC2.0, "edition": SOC2.1, "requirements": codes}]
    }));
    let mut rules = SHIPPED.to_vec();
    rules.push(catalog_rule(rule));
    direct::test_support::parse(&file.to_string(), &rules).unwrap()
}

/// The shipped direct mappings plus `NEW_RULE`, mapped directly to the given SOC 2 codes.
fn direct_with_new_rule(codes: &[&str]) -> DirectMappings {
    direct_with(NEW_RULE, codes)
}

fn progress(rules: &[CatalogRule], health: HealthState, ran: &[&str]) -> Vec<Progress> {
    rules
        .iter()
        .map(|rule| Progress {
            rule_id: rule.rule.id,
            provider: rule.rule.provider,
            health,
            last_complete_run_at: ran.contains(&rule.rule.id).then(|| at(20)),
            read_whole_scope: ran.contains(&rule.rule.id),
            partial_reasons: Vec::new(),
            partial_run_reason: None,
            unread_scopes: Vec::new(),
        })
        .collect()
}

fn assembled(
    rules: &[CatalogRule],
    direct: &DirectMappings,
    packs: &[ActivePack],
    progress: &[Progress],
) -> Assembled {
    assemble(rules, direct, packs, progress, BTreeMap::new())
}

/// What the shipped catalog gives the SOC 2 framework, read without a database.
fn shipped_soc2() -> Assembled {
    assembled(
        SHIPPED,
        shipped_direct(),
        &[pack(SOC2)],
        &progress(SHIPPED, HealthState::NotConfigured, &[]),
    )
}

fn identifiers(codes: &[String]) -> BTreeSet<&str> {
    codes.iter().map(String::as_str).collect()
}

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

fn adopted_entries(library: &Library) -> Vec<&str> {
    ["change-approval", "admin-two-step-verification"]
        .into_iter()
        .filter(|id| library.entry(id).is_some())
        .collect()
}

async fn activate(
    app: &axum::Router,
    cookie: &str,
    workspace: &str,
    framework: (&str, &str),
    active: bool,
) {
    let (status, body) = post(
        app,
        &format!(
            "/api/framework-packs/shipped/{}/{}/activation",
            framework.0, framework.1
        ),
        cookie,
        json!({
            "workspaceId": workspace, "memberId": "operator",
            "requestId": access::random_token().unwrap(), "active": active
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn adopt_starter_set(
    app: &axum::Router,
    cookie: &str,
    workspace: &str,
    frameworks: &[(&str, &str)],
) {
    let library = library::require_valid().unwrap();
    let packs: Vec<Value> = frameworks
        .iter()
        .map(|(framework, edition)| json!({"framework": framework, "edition": edition}))
        .collect();
    let (status, body) = post(
        app,
        "/api/starter-controls/adoptions",
        cookie,
        json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "adopt-automated",
            "libraryVersion": library.version, "packs": packs,
            "entryIds": adopted_entries(library), "ownerMemberId": "operator"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

fn connector<'a>(view: &'a Value, provider: &str) -> &'a Value {
    view["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|connector| connector["provider"] == provider)
        .unwrap_or_else(|| panic!("{provider} is missing"))
}

fn framework<'a>(view: &'a Value, framework: &str) -> &'a Value {
    view["frameworks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["framework"] == framework)
        .unwrap_or_else(|| panic!("{framework} is missing"))
}

fn test_of<'a>(view: &'a Value, provider: &str, rule: &str) -> &'a Value {
    connector(view, provider)["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|test| test["ruleId"] == rule)
        .unwrap_or_else(|| panic!("{rule} is missing"))
}

fn codes(test: &Value, framework: &str) -> BTreeSet<String> {
    test["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|requirement| requirement["framework"] == framework)
        .map(|requirement| requirement["identifier"].as_str().unwrap().to_owned())
        .collect()
}

async fn record_health(
    pool: &sqlx::PgPool,
    workspace: &str,
    provider: Provider,
    state: HealthState,
) {
    let mut tx = pool.begin().await.unwrap();
    health::record(
        &mut tx,
        workspace,
        provider,
        HealthChange {
            state,
            reason: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

/// One Slack run's results, recorded as the scheduled run records them.
async fn record_slack_run(pool: &sqlx::PgPool, workspace: &str, rate_limited: bool) {
    let mut tx = pool.begin().await.unwrap();
    for result in results_of_a_run(rate_limited).await {
        checks::record(&mut tx, workspace, &result).await.unwrap();
    }
    tx.commit().await.unwrap();
}

/// One completed scheduled GitHub run over a passed pull request.
async fn complete_github_run(pool: &sqlx::PgPool, workspace: &str) {
    let check = record_github(
        pool,
        workspace,
        41,
        "2026-11-20T09:00:00Z",
        github_approval::Outcome::Passed,
    )
    .await;
    schedule_github(pool, workspace).await;
    scheduled_run(
        pool,
        workspace,
        1,
        "2026-11-20T09:05:00Z",
        "passed",
        None,
        &[&check],
    )
    .await;
}

/// One scheduled GitHub run of a repository; it read its whole window unless it records a reason.
async fn repository_run(
    pool: &sqlx::PgPool,
    workspace: &str,
    id: i64,
    repository: i64,
    at: &str,
    reason: Option<&str>,
) {
    sqlx::query(
        "INSERT INTO github_scheduled_check_runs
             (workspace_id, id, installation_id, repository_id, due_at, window_from, recorded_at,
              rule_version, outcome, complete, reason)
         VALUES ($1, $2, 2, $3, $4::timestamptz, $4::timestamptz - interval '1 day',
                 $4::timestamptz, $5, 'insufficient_evidence'::check_status,
                 $6::text IS NULL OR $6 = 'no_changes', $6)",
    )
    .bind(workspace)
    .bind(id)
    .bind(repository)
    .bind(at)
    .bind(crate::connector_contract::github::RULE.version)
    .bind(reason)
    .execute(pool)
    .await
    .unwrap();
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

/// The repositories the GitHub App installation of the test schedule covers, selected by an
/// operator.
async fn select_repositories(pool: &sqlx::PgPool, workspace: &str, repositories: &[i64]) {
    select_repositories_in(pool, workspace, 2, repositories).await;
}

/// Repositories an operator selected in the GitHub App installation `installation`.
async fn select_repositories_in(
    pool: &sqlx::PgPool,
    workspace: &str,
    installation: i64,
    repositories: &[i64],
) {
    for repository in repositories {
        sqlx::query(
            "INSERT INTO github_repositories
                 (workspace_id, installation_id, repository_id, full_name, accessible, decision,
                  decided_name, decided_at)
             VALUES ($1, $3::bigint, $2::bigint, 'northwind/' || $2::bigint::text, true, 'selected',
                     'northwind/' || $2::bigint::text, '2026-11-01T00:00:00Z')",
        )
        .bind(workspace)
        .bind(repository)
        .bind(installation)
        .execute(pool)
        .await
        .unwrap();
    }
}

/// An operator takes the repository out of scope.
async fn leave_out_of_scope(pool: &sqlx::PgPool, workspace: &str, repository: i64) {
    sqlx::query(
        "UPDATE github_repositories
         SET decision = 'out_of_scope', reason = 'Experiments', decided_by_member_id = 'operator'
         WHERE workspace_id = $1 AND repository_id = $2::bigint",
    )
    .bind(workspace)
    .bind(repository)
    .execute(pool)
    .await
    .unwrap();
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

/// One result of `rule` for `target`, as a run records it.
async fn record_target_result(
    pool: &sqlx::PgPool,
    workspace: &str,
    rule: RuleIdentity,
    target: &str,
    coverage: Coverage,
) {
    let now = Utc::now();
    let result = CheckResult::new(
        Collection {
            rule,
            target: Target {
                id: target.to_owned(),
                name: format!("Northwind {target}"),
            },
            run: CollectionRun {
                requested_scope: vec![target.to_owned()],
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
        format!("{} for {target}.", rule.title),
    );
    let mut tx = pool.begin().await.unwrap();
    checks::record(&mut tx, workspace, &result).await.unwrap();
    tx.commit().await.unwrap();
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

/// The GitHub account the test organization belongs to, as GitHub's installation names it.
const ORGANIZATION_ACCOUNT: &str = "9001";
/// The installation of the test app's GitHub connection.
const CONNECTED_INSTALLATION: u64 = 2;

/// One organization rule result for the organization's account, recorded as a run through
/// `installation` records it.
async fn record_organization_result(
    pool: &sqlx::PgPool,
    workspace: &str,
    installation: u64,
    coverage: Coverage,
) {
    let now = Utc::now();
    let result = CheckResult::new(
        Collection {
            rule: ORGANIZATION_TWO_FACTOR,
            target: Target {
                id: ORGANIZATION_ACCOUNT.to_owned(),
                name: "northwind".to_owned(),
            },
            run: CollectionRun {
                requested_scope: vec![ORGANIZATION_ACCOUNT.to_owned()],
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
        format!("{} on northwind.", ORGANIZATION_TWO_FACTOR.title),
    );
    let mut tx = pool.begin().await.unwrap();
    github_tests::run::record(
        &mut tx,
        workspace,
        std::num::NonZeroU64::new(installation).unwrap(),
        &[result],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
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
            "content": include_str!("../../framework-packs/aicpa-soc2-security-2017.json")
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
        sqlx::query(&format!(
            "INSERT INTO {table}
                (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
             VALUES ($1, 24, true, statement_timestamp() + interval '1 day', 'operator')"
        ))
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
