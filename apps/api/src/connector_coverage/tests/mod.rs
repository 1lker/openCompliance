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

mod connectors;
mod frameworks;
mod scopes;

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
