use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
    path::Path,
    sync::Arc,
};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::{DateTime, Utc};
use open_compliance_google_workspace::{AccountObservation, Scope, SourceError};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use url::Url;

use super::{
    CatalogProblem, RuleVersion, SHIPPED, direct, ensure_shipped_valid, ensure_valid, validate,
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    aws_connector::{self, rules::CATALOG_GUARDDUTY},
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, Outcome, Provider,
        RuleIdentity, Target, github, google,
        health::{self, HealthChange, HealthState},
        store,
    },
    control_register::starter_controls::library::{self, Library, LibraryEntry},
    github_approval,
    github_routes::Connection,
    github_tests::{
        evaluate::{self, OrganizationFacts},
        rules::ORGANIZATION_RULES,
        run,
    },
    github_transport::{AppCredentials, GitHubTransport},
    google_routes,
    test_catalog_view::{self as view, Sources, Viewer},
};

const ORIGIN: &str = "http://127.0.0.1:3000";
const GITHUB: &str = "github.change-approval";
const GOOGLE: &str = "google-workspace.selected-super-admin-2sv";
const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SOC2: (&str, &str) = ("aicpa-soc2-security", "2017");
const ISO: (&str, &str) = ("iso-iec-27001", "2022");
const GDPR: (&str, &str) = ("eu-gdpr", "2016-679");
const CODE_SCANNING: &str = "github.code-scanning-enabled";
const CODE_SCANNING_VERSION: &str = "github.code-scanning-enabled@1";

const RETIRED: RuleIdentity = RuleIdentity {
    id: "github.retired-branch-protection",
    version: "github.retired-branch-protection@3",
    provider: Provider::Github,
    permissions: &["administration:read"],
    check_prefix: "github-retired",
    record_addressed: false,
    title: "Retired branch protection",
    statement: "A rule this release no longer ships.",
};

fn time(value: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(value)
        .unwrap()
        .with_timezone(&Utc)
}

pub(crate) async fn database() -> PgPool {
    crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .await
}

/// A GitHub connection serving `workspace`; nothing in these tests calls GitHub.
fn github_connection(workspace: &str) -> Arc<Connection> {
    Arc::new(Connection::for_test(
        workspace.to_owned(),
        AppCredentials::new(
            NonZeroU64::new(1).unwrap(),
            NonZeroU64::new(2).unwrap(),
            crate::test_support::rsa_private_key_pem(),
        )
        .unwrap(),
        GitHubTransport::with_api(Url::parse("http://127.0.0.1:9/").unwrap()).unwrap(),
    ))
}

pub(crate) fn app(pool: &PgPool, github_workspace: Option<&str>) -> Router {
    crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: github_workspace.map(|workspace| {
                github_connection(workspace) as Arc<dyn std::any::Any + Send + Sync>
            }),
        },
        Path::new("/nonexistent"),
    )
}

pub(crate) async fn sign_in(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    role: Role,
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"code": code}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

pub(crate) async fn get(app: &Router, path: &str, cookie: &str) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::get(path)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn keep(pool: &PgPool, workspace: &str, result: &CheckResult) -> String {
    let mut tx = pool.begin().await.unwrap();
    let check_id = store::record(&mut tx, workspace, result).await.unwrap();
    tx.commit().await.unwrap();
    check_id
}

pub(crate) async fn record_github(
    pool: &PgPool,
    workspace: &str,
    number: u64,
    at: &str,
    outcome: github_approval::Outcome,
) -> String {
    let collection = github::collection(
        NonZeroU64::new(77),
        "northwind/payments-api",
        NonZeroU64::new(number).unwrap(),
        Coverage::complete(),
        time(at),
    );
    keep(
        pool,
        workspace,
        &github::result(collection, outcome, Vec::new()),
    )
    .await
}

/// The workspace's GitHub schedule for repository 77, which every scheduled run needs.
pub(crate) async fn schedule_github(pool: &PgPool, workspace: &str) {
    sqlx::query(
        "INSERT INTO github_check_schedules
             (workspace_id, installation_id, repository_id, start_at, interval_hours, enabled, next_due_at)
         VALUES ($1, 2, 77, '2026-11-01T00:00:00Z', 24, true, '2026-11-02T00:00:00Z')",
    )
    .bind(workspace)
    .execute(pool)
    .await
    .unwrap();
}

/// One scheduled run as the scheduler records it, linked to the pull requests it captured.
pub(crate) async fn scheduled_run(
    pool: &PgPool,
    workspace: &str,
    id: i64,
    at: &str,
    outcome: &str,
    reason: Option<&str>,
    checks: &[&String],
) {
    sqlx::query(
        "INSERT INTO github_scheduled_check_runs
             (workspace_id, id, installation_id, repository_id, due_at, window_from, recorded_at,
              rule_version, outcome, complete, reason)
         VALUES ($1, $2, 2, 77, $3, $3 - interval '1 day', $3, $4, $5::text::check_status,
                 $6::text IS NULL OR $6 = 'no_changes', $6)",
    )
    .bind(workspace)
    .bind(id)
    .bind(time(at))
    .bind(github::RULE.version)
    .bind(outcome)
    .bind(reason)
    .execute(pool)
    .await
    .unwrap();
    for check in checks {
        sqlx::query(
            "INSERT INTO github_scheduled_check_run_checks (workspace_id, run_id, check_id)
             VALUES ($1, $2, $3)",
        )
        .bind(workspace)
        .bind(id)
        .bind(check)
        .execute(pool)
        .await
        .unwrap();
    }
}

fn account(id: &str) -> AccountObservation {
    AccountObservation {
        user_id: id.into(),
        customer_id: "C03northwind".into(),
        super_admin: true,
        suspended: false,
        archived: false,
        enrolled: true,
        enforced: true,
        primary_email: None,
        name: None,
    }
}

pub(crate) async fn record_google(
    pool: &PgPool,
    workspace: &str,
    at: &str,
    error: Option<SourceError>,
) -> String {
    let scope = Scope::new("C03northwind".into(), vec!["201".into(), "202".into()]).unwrap();
    let observations = [account("201"), account("202")];
    let read = if error.is_some() { 1 } else { 2 };
    let result = google::result(&scope, time(at), time(at), &observations[..read], error);
    keep(pool, workspace, &result).await
}

pub(crate) async fn configure_google(pool: &PgPool, workspace: &str) {
    let mut tx = pool.begin().await.unwrap();
    health::record(
        &mut tx,
        workspace,
        Provider::GoogleWorkspace,
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

fn entry<'a>(catalog: &'a Value, rule_id: &str) -> &'a Value {
    catalog["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["ruleId"] == rule_id)
        .unwrap_or_else(|| panic!("{rule_id} is missing"))
}

pub(crate) async fn select_for_reviewer(
    pool: &PgPool,
    workspace: &str,
    reviewer: &str,
    check_id: &str,
) {
    let engagement = access::random_token().unwrap();
    for statement in [
        "INSERT INTO audit_engagements
             (workspace_id, id, title, period_from, period_until, reviewer_member_id,
              created_by_member_id, request_id, request_digest, released_at, released_by_member_id)
         VALUES ($1, $2, 'Northwind 2026 SOC 2 audit', '2026-01-01', '2027-01-01', $3,
                 'operator', $2, decode(repeat('a', 64), 'hex'), statement_timestamp(), 'operator')",
        "INSERT INTO audit_engagement_reviewers (workspace_id, engagement_id, member_id)
         VALUES ($1, $2, $3)",
    ] {
        sqlx::query(statement)
            .bind(workspace)
            .bind(&engagement)
            .bind(reviewer)
            .execute(pool)
            .await
            .unwrap();
    }
    sqlx::query(
        "INSERT INTO review_evidence_receipts (workspace_id, check_id, evidence_revision_digest, evidence)
         VALUES ($1, $2, $3, '{}') ON CONFLICT DO NOTHING",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(DIGEST)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_checks
             (workspace_id, engagement_id, check_id, evidence_revision_digest, effective_on)
         VALUES ($1, $2, $3, $4, '2026-06-01')",
    )
    .bind(workspace)
    .bind(&engagement)
    .bind(check_id)
    .bind(DIGEST)
    .execute(pool)
    .await
    .unwrap();
}

/// Pins `check_id` to revision 1 of `control`.
async fn pin(pool: &PgPool, workspace: &str, control: i64, check_id: &str) {
    sqlx::query(
        "INSERT INTO review_evidence_receipts (workspace_id, check_id, evidence_revision_digest, evidence)
         VALUES ($1, $2, $3, '{}') ON CONFLICT DO NOTHING",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(DIGEST)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_evidence_links
             (workspace_id, control_id, control_revision, check_id, evidence_revision_digest,
              check_title, result, checked_at, linked_by_member_id)
         SELECT $1, $2, 1, id, $4, title, status, checked_at, 'operator'
         FROM checks WHERE workspace_id = $1 AND id = $3",
    )
    .bind(workspace)
    .bind(control)
    .bind(check_id)
    .bind(DIGEST)
    .execute(pool)
    .await
    .unwrap();
}

pub(crate) async fn pin_to_control(pool: &PgPool, workspace: &str, check_id: &str) -> String {
    let control: i64 = sqlx::query_scalar(
        "INSERT INTO program_controls
             (workspace_id, title, objective, scope, owner_member_id, applicability,
              next_review_on, created_by_member_id, request_id)
         VALUES ($1, 'Independent change approval', 'Every production change is approved by a second person.',
                 'Payments API', 'operator', 'applicable', '2027-03-01', 'operator', $2)
         RETURNING id",
    )
    .bind(workspace)
    .bind(access::random_token().unwrap())
    .fetch_one(pool)
    .await
    .unwrap();
    pin(pool, workspace, control, check_id).await;
    control.to_string()
}

pub(crate) async fn post(
    app: &Router,
    path: &str,
    cookie: &str,
    body: Value,
) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::post(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn shipped_library() -> &'static Library {
    library::require_valid().unwrap()
}

/// The library entry that names `rule` as its automated test.
fn naming_entry<'a>(library: &'a Library, rule: &str) -> &'a LibraryEntry {
    library
        .entries
        .iter()
        .find(|entry| entry.automated_rule.as_deref() == Some(rule))
        .unwrap()
}

fn naming_entry_mut<'a>(library: &'a mut Library, rule: &str) -> &'a mut LibraryEntry {
    library
        .entries
        .iter_mut()
        .find(|entry| entry.automated_rule.as_deref() == Some(rule))
        .unwrap()
}

/// Every `(framework, edition, code)` the library entries naming `rule` map to.
fn library_codes(library: &Library, rule: &str) -> BTreeSet<(String, String, String)> {
    library
        .entries
        .iter()
        .filter(|entry| entry.named_rules().any(|named| named == rule))
        .flat_map(|entry| &entry.mappings)
        .flat_map(|mapping| {
            mapping.requirements.iter().map(|code| {
                (
                    mapping.framework.clone(),
                    mapping.edition.clone(),
                    code.clone(),
                )
            })
        })
        .collect()
}

/// Every `(framework, edition, code)` the shipped direct mappings give `rule`.
fn direct_codes(rule: &str) -> BTreeSet<(String, String, String)> {
    direct::shipped()
        .unwrap_or_else(|_| panic!("direct mappings"))
        .of(rule)
        .iter()
        .map(|supported| {
            (
                supported.framework.to_owned(),
                supported.edition.to_owned(),
                supported.identifier.to_owned(),
            )
        })
        .collect()
}

/// The `(framework, edition, code)` triples a catalog entry lists.
fn listed_codes(entry: &Value) -> BTreeSet<(String, String, String)> {
    entry["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|requirement| {
            (
                requirement["framework"].as_str().unwrap().to_owned(),
                requirement["edition"].as_str().unwrap().to_owned(),
                requirement["identifier"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

/// A control created through the register API that names `rule` as its automated test, or one
/// with no automated test when `rule` is `None`.
async fn create_control(
    app: &Router,
    cookie: &str,
    workspace: &str,
    title: &str,
    rule: Option<&str>,
) -> String {
    let mut body = json!({
        "workspaceId": workspace, "memberId": "operator", "requestId": title.to_lowercase().replace(' ', "-"), "title": title,
        "objective": "Keep the evidence this control needs.", "scope": "Production systems",
        "ownerMemberId": "operator", "applicability": "applicable", "nextReviewOn": "2027-03-01"
    });
    match rule {
        Some(rule) => {
            body["evidenceCadence"] = json!("continuous_automated");
            body["automatedRule"] = json!(rule);
        }
        None => body["evidenceCadence"] = json!("policy"),
    }
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/controls")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let created: Value = serde_json::from_slice(&bytes).unwrap();
    created["control"]["id"].as_str().unwrap().to_owned()
}

#[test]
fn shipped_catalog_is_valid() {
    assert_eq!(validate(SHIPPED, shipped_library()), Ok(()));
    assert!(ensure_shipped_valid().is_ok());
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

#[test]
fn each_rule_supports_its_direct_mappings_and_not_what_its_starter_entries_map_to() {
    let shipped = shipped_library();
    for rule in SHIPPED {
        let listed = direct::shipped()
            .unwrap_or_else(|_| panic!("direct mappings"))
            .of(rule.rule.id);
        let unique: BTreeSet<_> = listed
            .iter()
            .map(|code| (code.framework, code.edition, code.identifier))
            .collect();
        assert_eq!(unique.len(), listed.len(), "{}", rule.rule.id);
    }
    assert!(direct_codes(GOOGLE).contains(&(
        GDPR.0.to_owned(),
        GDPR.1.to_owned(),
        "ART-32".to_owned()
    )));
    // The starter entries naming code scanning map codes its check does not read.
    let inherited = library_codes(shipped, CODE_SCANNING_VERSION);
    let direct = direct_codes(CODE_SCANNING);
    let a_8_8 = (ISO.0.to_owned(), ISO.1.to_owned(), "A.8.8".to_owned());
    assert!(inherited.contains(&a_8_8));
    assert!(!direct.contains(&a_8_8));
}

#[test]
fn a_catalog_that_disagrees_with_the_library_refuses_to_start_naming_the_rule_and_codes() {
    // A library entry names a rule version the catalog does not describe.
    let mut library = shipped_library().clone();
    naming_entry_mut(&mut library, github::RULE.version).automated_rule =
        Some("github.change-approval@9".into());
    let problems = validate(SHIPPED, &library).unwrap_err();
    let unknown = problems
        .iter()
        .find_map(|problem| match problem {
            CatalogProblem::UnknownRule { rule, codes, .. } => Some((rule, codes)),
            _ => None,
        })
        .unwrap();
    assert_eq!(unknown.0, "github.change-approval@9");
    assert!(
        unknown
            .1
            .contains(&"aicpa-soc2-security/2017 CC8.1".to_owned())
    );
    // The catalog rule it used to name is now named by no entry.
    assert!(problems.contains(&CatalogProblem::UnnamedRule(GITHUB)));

    // A catalog rule no library entry names.
    let mut library = shipped_library().clone();
    naming_entry_mut(&mut library, google::ADMIN_RULE.version).automated_rule = None;
    assert_eq!(
        validate(SHIPPED, &library),
        Err(vec![CatalogProblem::UnnamedRule(GOOGLE)])
    );

    let mut stale = SHIPPED.to_vec();
    stale[1].versions = &[];
    assert!(validate(&stale, shipped_library()).is_err());
    let duplicate = [SHIPPED[0], SHIPPED[0], SHIPPED[1]];
    assert!(validate(&duplicate, shipped_library()).is_err());
}

/// The shipped library file with one edit applied to its JSON, as a broken release would
/// carry it.
fn library_file_with(edit: impl FnOnce(&mut Value)) -> String {
    let mut file: Value = serde_json::from_str(library::SHIPPED).unwrap();
    edit(&mut file);
    file.to_string()
}

/// The entry of the library file that names `rule`.
fn file_entry<'a>(file: &'a mut Value, rule: &str) -> &'a mut Value {
    file["entries"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|entry| entry["automatedRule"] == rule)
        .unwrap()
}

#[test]
fn a_library_file_that_disagrees_with_the_catalog_stops_the_start_naming_the_entry_the_rule_and_the_codes()
 {
    assert!(ensure_valid(SHIPPED, library::SHIPPED).is_ok());
    let shipped = shipped_library();
    let github_entry = naming_entry(shipped, github::RULE.version).id.as_str();
    let google_entry = naming_entry(shipped, google::ADMIN_RULE.version)
        .id
        .as_str();
    let refusal = |file: String, named: &[&str]| {
        let refused = ensure_valid(SHIPPED, &file).unwrap_err().to_string();
        for named in named {
            assert!(refused.contains(named), "{named}: {refused}");
        }
    };

    // An entry names a rule version the catalog does not describe.
    refusal(
        library_file_with(|file| {
            file_entry(file, github::RULE.version)["automatedRule"] =
                "github.change-approval@9".into();
        }),
        &[
            github_entry,
            "github.change-approval@9",
            GITHUB,
            "aicpa-soc2-security/2017 CC8.1",
            "iso-iec-27001/2022 A.8.32",
        ],
    );

    // A catalog rule that no entry names: its entry became a record control.
    refusal(
        library_file_with(|file| {
            let entry = file_entry(file, google::ADMIN_RULE.version);
            entry["evidenceType"] = "record".into();
            entry.as_object_mut().unwrap().remove("automatedRule");
        }),
        &[GOOGLE],
    );

    // A code the library gives a rule that no shipped pack has.
    refusal(
        library_file_with(|file| {
            let mappings = file_entry(file, google::ADMIN_RULE.version)["mappings"]
                .as_array_mut()
                .unwrap();
            let gdpr = mappings
                .iter_mut()
                .find(|mapping| mapping["framework"] == GDPR.0)
                .unwrap();
            gdpr["requirements"]
                .as_array_mut()
                .unwrap()
                .push("ART-99".into());
        }),
        &[google_entry, "ART-99", "eu-gdpr/2016-679"],
    );

    // Both checks report in one error, and a file that is not a library is refused.
    refusal(
        library_file_with(|file| {
            file_entry(file, github::RULE.version)["automatedRule"] =
                "github.change-approval@9".into();
            let entry = file_entry(file, google::ADMIN_RULE.version);
            entry["mappings"][0]["requirements"]
                .as_array_mut()
                .unwrap()
                .push("CC99.9".into());
        }),
        &["github.change-approval@9", google_entry, "CC99.9", GITHUB],
    );
    assert!(ensure_valid(SHIPPED, "{}").is_err());
    let mut stale = SHIPPED.to_vec();
    stale[1].versions = &[];
    assert!(ensure_valid(&stale, library::SHIPPED).is_err());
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
    let unconfigured = self::app(&pool, None);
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_rule_lists_the_controls_that_name_it_apart_from_those_that_pin_it_and_shows_its_connector()
 {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let other_workspace = access::random_token().unwrap();
    let other = sign_in(&pool, &app, &other_workspace, "operator", Role::Operator).await;
    let github_rule = format!("{GITHUB}@1");
    let google_rule = format!("{GOOGLE}@1");
    let first = create_control(
        &app,
        &operator,
        &workspace,
        "Change approval",
        Some(&github_rule),
    )
    .await;
    let second = create_control(
        &app,
        &operator,
        &workspace,
        "Review gate",
        Some(&github_rule),
    )
    .await;
    let policy = create_control(&app, &operator, &workspace, "Access policy", None).await;
    create_control(
        &app,
        &other,
        &other_workspace,
        "Their approval",
        Some(&github_rule),
    )
    .await;
    let google = create_control(
        &app,
        &operator,
        &workspace,
        "Two-step verification",
        Some(&google_rule),
    )
    .await;

    // The list needs no result: a rule that never ran still names its intended controls.
    let (status, detail) = get(&app, &format!("/api/test-catalog/{GITHUB}"), &operator).await;
    assert_eq!(status, StatusCode::OK);
    let intended: Vec<(&str, i64, &str)> = detail["intendedControls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|control| {
            (
                control["controlId"].as_str().unwrap(),
                control["controlRevision"].as_i64().unwrap(),
                control["ruleVersion"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        intended,
        [
            (first.as_str(), 1, "github.change-approval@1"),
            (second.as_str(), 1, "github.change-approval@1")
        ]
    );
    assert_eq!(detail["intendedControls"][0]["title"], "Change approval");
    assert_eq!(
        detail["controls"],
        json!([]),
        "naming a rule is not pinning a result"
    );
    let (_, google_detail) = get(&app, &format!("/api/test-catalog/{GOOGLE}"), &operator).await;
    assert_eq!(google_detail["intendedControls"][0]["controlId"], google);
    assert_eq!(
        google_detail["intendedControls"].as_array().unwrap().len(),
        1
    );
    assert!(!detail["intendedControls"].to_string().contains(&policy));

    // Pinning a result is a separate list.
    let check = record_github(
        &pool,
        &workspace,
        7,
        "2026-11-18T09:00:00Z",
        github_approval::Outcome::Passed,
    )
    .await;
    let pinned = pin_to_control(&pool, &workspace, &check).await;
    let (_, detail) = get(&app, &format!("/api/test-catalog/{GITHUB}"), &operator).await;
    assert_eq!(detail["controls"][0]["controlId"], pinned);
    assert_eq!(detail["intendedControls"].as_array().unwrap().len(), 2);

    // A reviewer sees no control list, and another workspace's controls never appear.
    let (status, detail) = get(&app, &format!("/api/test-catalog/{GITHUB}"), &reviewer).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{detail}");
    select_for_reviewer(&pool, &workspace, "reviewer", &check).await;
    let (status, detail) = get(&app, &format!("/api/test-catalog/{GITHUB}"), &reviewer).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["intendedControls"], json!([]));
    assert_eq!(detail["starterControls"], json!([]));
    assert_eq!(detail["detachedControls"], json!([]));

    // The connector state is the one the catalog entry already carries, never a pass.
    let (_, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(entry(&catalog, GITHUB)["connectorHealth"], "configured");
    assert_eq!(entry(&catalog, GOOGLE)["connectorHealth"], "not_configured");
    assert_eq!(entry(&catalog, GOOGLE)["state"], "disabled");
    assert_eq!(entry(&catalog, GOOGLE)["scopes"], json!([]));
    configure_google(&pool, &workspace).await;
    let (_, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(entry(&catalog, GOOGLE)["connectorHealth"], "verified");
    let (_, other_detail) = get(&app, &format!("/api/test-catalog/{GITHUB}"), &other).await;
    assert_eq!(
        other_detail["intendedControls"].as_array().unwrap().len(),
        1
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn adopted_starter_controls_are_each_rules_intended_controls_apart_from_pinned_ones() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let shipped = shipped_library();
    let rules = [
        (GITHUB, github::RULE.version),
        (GOOGLE, google::ADMIN_RULE.version),
    ];

    // Before adoption each rule names the starter entries that would give it a control.
    for (rule, version) in rules {
        let (status, detail) = get(&app, &format!("/api/test-catalog/{rule}"), &operator).await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        assert_eq!(detail["intendedControls"], json!([]));
        assert_eq!(detail["detachedControls"], json!([]));
        let entry = naming_entry(shipped, version);
        assert_eq!(
            detail["starterControls"],
            json!([{"entryId": entry.id, "title": entry.title}])
        );
    }

    // Every catalog entry and every rule's detail lists exactly the codes its direct mappings give
    // it, never what the starter entries naming it map to.
    let (_, catalog) = get(&app, "/api/test-catalog", &operator).await;
    for (rule, _) in rules {
        assert_eq!(
            listed_codes(entry(&catalog, rule)),
            direct_codes(rule),
            "{rule}"
        );
    }
    let (status, detail) = get(
        &app,
        &format!("/api/test-catalog/{CODE_SCANNING}"),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let listed = listed_codes(&detail["entry"]);
    assert_eq!(listed, direct_codes(CODE_SCANNING));
    assert_eq!(
        listed_codes(entry(&catalog, CODE_SCANNING)),
        direct_codes(CODE_SCANNING)
    );
    let inherited = library_codes(shipped, CODE_SCANNING_VERSION);
    assert!(!inherited.is_subset(&listed));
    assert!(
        inherited
            .difference(&direct_codes(CODE_SCANNING))
            .all(|code| !listed.contains(code))
    );
    assert!(listed_codes(entry(&catalog, GOOGLE)).contains(&(
        GDPR.0.to_owned(),
        GDPR.1.to_owned(),
        "ART-32".to_owned()
    )));

    let (status, body) = post(
        &app,
        &format!("/api/framework-packs/shipped/{}/{}/activation", SOC2.0, SOC2.1),
        &operator,
        json!({"workspaceId": workspace, "memberId": "operator", "requestId": "activate-soc2", "active": true}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let entries: Vec<&str> = rules
        .iter()
        .map(|(_, version)| naming_entry(shipped, version).id.as_str())
        .collect();
    let (status, body) = post(
        &app,
        "/api/starter-controls/adoptions",
        &operator,
        json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "adopt-automated",
            "libraryVersion": shipped.version,
            "packs": [{"framework": SOC2.0, "edition": SOC2.1}],
            "entryIds": entries, "ownerMemberId": "operator"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // With the starter set adopted and nothing pinned, each rule lists its adopted control.
    let mut adopted = Vec::new();
    for (rule, version) in rules {
        let (_, detail) = get(&app, &format!("/api/test-catalog/{rule}"), &operator).await;
        let intended = detail["intendedControls"].as_array().unwrap();
        assert_eq!(intended.len(), 1, "{rule}");
        assert_eq!(
            intended[0]["title"],
            naming_entry(shipped, version).title.as_str()
        );
        assert_eq!(intended[0]["ruleVersion"], version);
        assert_eq!(detail["controls"], json!([]), "{rule}");
        assert_eq!(
            detail["starterControls"],
            json!([]),
            "{rule}: an adopted entry is not offered again"
        );
        assert_eq!(detail["detachedControls"], json!([]), "{rule}");
        adopted.push(intended[0]["controlId"].as_str().unwrap().to_owned());
    }

    // A pinned result shows the control as pinned, and it stays an intended control too.
    let check = record_github(
        &pool,
        &workspace,
        12,
        "2026-11-20T09:00:00Z",
        github_approval::Outcome::Passed,
    )
    .await;
    pin(&pool, &workspace, adopted[0].parse().unwrap(), &check).await;
    let (_, detail) = get(&app, &format!("/api/test-catalog/{GITHUB}"), &operator).await;
    assert_eq!(detail["controls"][0]["controlId"], adopted[0].as_str());
    assert_eq!(detail["controls"][0]["checkId"], check.as_str());
    assert_eq!(
        detail["intendedControls"][0]["controlId"],
        adopted[0].as_str()
    );
    let (_, detail) = get(&app, &format!("/api/test-catalog/{GOOGLE}"), &operator).await;
    assert_eq!(detail["controls"], json!([]));
    assert_eq!(
        detail["intendedControls"][0]["controlId"],
        adopted[1].as_str()
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_adopted_entry_is_not_offered_again_when_its_control_stops_naming_the_rule() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let other_operator = sign_in(&pool, &app, &other, "operator", Role::Operator).await;
    let shipped = shipped_library();
    let entry = naming_entry(shipped, google::ADMIN_RULE.version);
    let (status, body) = post(
        &app,
        &format!("/api/framework-packs/shipped/{}/{}/activation", SOC2.0, SOC2.1),
        &operator,
        json!({"workspaceId": workspace, "memberId": "operator", "requestId": "activate-soc2", "active": true}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let adopt = |request: &str| {
        json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": request,
            "libraryVersion": shipped.version,
            "packs": [{"framework": SOC2.0, "edition": SOC2.1}],
            "entryIds": [entry.id], "ownerMemberId": "operator"
        })
    };
    let (status, body) = post(
        &app,
        "/api/starter-controls/adoptions",
        &operator,
        adopt("adopt-1"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let google_path = format!("/api/test-catalog/{GOOGLE}");
    let (_, detail) = get(&app, &google_path, &operator).await;
    let control = detail["intendedControls"][0]["controlId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(detail["starterControls"], json!([]));

    // The operator revises the control so that it no longer names the rule.
    let (status, body) = post(
        &app,
        &format!("/api/controls/{control}/revisions"),
        &operator,
        json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "drop-rule",
            "expectedRevision": 1, "title": entry.title, "objective": entry.objective,
            "scope": entry.scope, "ownerMemberId": "operator", "applicability": "applicable",
            "nextReviewOn": "2027-03-01", "evidenceCadence": "policy"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // The entry is adopted, so it is not offered; the control is named instead, as the
    // one that adoption gave the workspace.
    let (status, detail) = get(&app, &google_path, &operator).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["intendedControls"], json!([]));
    assert_eq!(detail["starterControls"], json!([]));
    assert_eq!(
        detail["detachedControls"],
        json!([{"controlId": control, "title": entry.title, "controlRevision": 2}])
    );
    let (status, body) = post(
        &app,
        "/api/starter-controls/adoptions",
        &operator,
        adopt("adopt-2"),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    // Naming the rule again makes it an intended control, no longer a detached one.
    let (status, body) = post(
        &app,
        &format!("/api/controls/{control}/revisions"),
        &operator,
        json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "name-rule",
            "expectedRevision": 2, "title": entry.title, "objective": entry.objective,
            "scope": entry.scope, "ownerMemberId": "operator", "applicability": "applicable",
            "nextReviewOn": "2027-03-01", "evidenceCadence": "continuous_automated",
            "automatedRule": google::ADMIN_RULE.version
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (_, detail) = get(&app, &google_path, &operator).await;
    assert_eq!(detail["intendedControls"][0]["controlId"], control.as_str());
    assert_eq!(detail["detachedControls"], json!([]));
    assert_eq!(detail["starterControls"], json!([]));

    // The other rule's entry was never adopted here, and another workspace has adopted
    // nothing, so each still offers its entries.
    let (_, github_detail) = get(&app, &format!("/api/test-catalog/{GITHUB}"), &operator).await;
    let github_entry = naming_entry(shipped, github::RULE.version);
    assert_eq!(
        github_detail["starterControls"],
        json!([{"entryId": github_entry.id, "title": github_entry.title}])
    );
    let (_, other_detail) = get(&app, &google_path, &other_operator).await;
    assert_eq!(
        other_detail["starterControls"],
        json!([{"entryId": entry.id, "title": entry.title}])
    );
    assert_eq!(other_detail["detachedControls"], json!([]));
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

async fn put(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    put_raw(app, path, cookie, body.to_string()).await
}

async fn put_raw(app: &Router, path: &str, cookie: &str, raw_body: String) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::put(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .body(Body::from(raw_body))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn essential_eight_test_settings_routes_enforce_provider_bounds_roles_and_not_found() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let app = app(&pool, None);

    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;
    let other_operator = sign_in(&pool, &app, &other_workspace, "other", Role::Operator).await;

    let too_many_securityhub_products: Vec<String> =
        (1..=21).map(|index| format!("Product{index:02}")).collect();

    // Provider-documented out-of-range and invalid inputs across AWS, Google Cloud, and Azure
    // (including out-of-u16 JsonDataError values -1 and 70000) return HTTP 400 naming the
    // parameter in both `parameter` and `detail`.
    let refused_cases: [(&str, &str, Value); 30] = [
        // Out-of-u16 JsonDataError -> must still return invalid_test_setting naming the parameter.
        (
            "aws-backup-plan-coverage-and-jobs",
            "backup_max_job_age_days",
            json!({"state": "operator", "value": {"kind": "days", "days": -1}}),
        ),
        (
            "aws-backup-plan-coverage-and-jobs",
            "backup_max_job_age_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 70000}}),
        ),
        // AWS provider bounds
        (
            "aws-backup-plan-coverage-and-jobs",
            "backup_max_job_age_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 0}}),
        ),
        (
            "aws-backup-plan-coverage-and-jobs",
            "backup_max_job_age_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 31}}),
        ),
        (
            "aws-backup-plan-coverage-and-jobs",
            "backup_min_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 0}}),
        ),
        (
            "aws-backup-plan-coverage-and-jobs",
            "backup_min_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 36501}}),
        ),
        (
            "aws-s3-object-lock-compliance",
            "s3_object_lock_min_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 0}}),
        ),
        (
            "aws-s3-object-lock-compliance",
            "s3_object_lock_min_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 36501}}),
        ),
        (
            "aws-backup-vault-security-and-resilience",
            "backup_resilience_mode",
            json!({"state": "operator", "value": {"kind": "label", "label": "cross_region"}}),
        ),
        (
            "aws-backup-vault-security-and-resilience",
            "backup_resilience_mode",
            json!({"state": "operator", "value": {"kind": "label", "label": "invalid"}}),
        ),
        (
            "aws-backup-vault-security-and-resilience",
            "backup_require_cmk",
            json!({"state": "operator", "value": {"kind": "label", "label": "maybe"}}),
        ),
        (
            "aws-cloudwatch-app-control-event-logging",
            "cw_app_control_event_window_hours",
            json!({"state": "operator", "value": {"kind": "label", "label": "0"}}),
        ),
        (
            "aws-ssm-app-control-compliance",
            "app_control_association",
            json!({
                "state": "operator",
                "value": {"kind": "label", "label": "arn:aws:ssm:us-east-1:111122223333:document/MyDoc"}
            }),
        ),
        (
            "aws-account-security-contact",
            "approved_security_contacts",
            json!({"state": "operator", "value": {"kind": "names", "names": ["not-an-email"]}}),
        ),
        (
            "aws-cloudtrail-log-protection",
            "min_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 36501}}),
        ),
        (
            "aws-cloudwatch-log-group-protection",
            "min_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 3654}}),
        ),
        (
            "aws-cloudwatch-server-log-forwarding-and-alerts",
            "siem_destination_arns",
            json!({"state": "operator", "value": {"kind": "names", "names": ["arn:aws:firehose:::*"]}}),
        ),
        (
            "aws-inspector-scanning-coverage",
            "require_ec2_hybrid_discovery",
            json!({"state": "operator", "value": {"kind": "label", "label": "maybe"}}),
        ),
        (
            "aws-security-findings-timely-triage",
            "min_severity",
            json!({"state": "operator", "value": {"kind": "label", "label": "severe"}}),
        ),
        (
            "aws-security-findings-timely-triage",
            "high_triage_sla_hours",
            json!({"state": "operator", "value": {"kind": "label", "label": "0"}}),
        ),
        (
            "aws-security-findings-timely-triage",
            "securityhub_threat_products",
            json!({
                "state": "operator",
                "value": {"kind": "names", "names": too_many_securityhub_products}
            }),
        ),
        // Google Cloud provider bounds
        (
            "google-cloud.backupdr-plan-coverage-and-jobs",
            "min_backup_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 0}}),
        ),
        (
            "google-cloud.backupdr-plan-coverage-and-jobs",
            "min_backup_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 36136}}),
        ),
        (
            "google-cloud.storage-bucket-lock-immutability",
            "min_backup_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 0}}),
        ),
        (
            "google-cloud.storage-bucket-lock-immutability",
            "min_backup_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 36526}}),
        ),
        // Azure provider bounds
        (
            "azure-backup-vault-security-and-resilience",
            "backup_soft_delete_min_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 13}}),
        ),
        (
            "azure-backup-vault-security-and-resilience",
            "backup_soft_delete_min_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 181}}),
        ),
        (
            "azure-backup-vault-security-and-resilience",
            "backup_required_redundancy",
            json!({"state": "operator", "value": {"kind": "names", "names": ["LocallyRedundant"]}}),
        ),
        (
            "azure-backup-vault-immutability-lock",
            "require_backup_mua",
            json!({"state": "operator", "value": {"kind": "label", "label": "yes"}}),
        ),
        (
            "google-cloud.unsupported-online-service-runtimes",
            "support_date_overrides",
            json!({
                "state": "operator",
                "value": {
                    "kind": "names",
                    "names": ["cloudfunctions:python310=2028-01-01"]
                }
            }),
        ),
    ];

    for (rule_id, key, payload) in refused_cases {
        let path = format!("/api/test-catalog/{rule_id}/settings/{key}");
        let (status, body) = put(&app, &path, &operator, payload.clone()).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{rule_id}.{key} {payload}: {body}"
        );
        assert_eq!(
            body["error"], "invalid_test_setting",
            "{rule_id}.{key}: {body}"
        );
        assert_eq!(body["parameter"], key, "{rule_id}.{key}: {body}");
        let detail = body["detail"].as_str().unwrap_or("");
        assert!(
            detail.to_ascii_lowercase().contains(key),
            "{rule_id}.{key} detail must name the parameter: {detail}"
        );
    }

    // IAN-442 support_date_overrides rejects conflicting duplicate keys and invalid calendar dates.
    for payload in [
        json!({
            "state": "operator",
            "value": {
                "kind": "names",
                "names": ["ubuntu:22.04=2027-04-30", "Ubuntu:22.04=2030-04-30"]
            }
        }),
        json!({
            "state": "operator",
            "value": {
                "kind": "names",
                "names": ["ubuntu:22.04=2026-02-30"]
            }
        }),
    ] {
        let path = "/api/test-catalog/aws-ssm-os-version-and-eol/settings/support_date_overrides";
        let (status, body) = put(&app, path, &operator, payload.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}: {body}");
        assert_eq!(body["error"], "invalid_test_setting", "{body}");
        assert_eq!(body["parameter"], "support_date_overrides", "{body}");
        assert!(body["detail"].as_str().is_some(), "{body}");
    }

    // Malformed JSON syntax still returns 400 invalid_request (ApiError shape, no parameter/detail).
    let (status, body) = put_raw(
        &app,
        "/api/test-catalog/aws-backup-plan-coverage-and-jobs/settings/backup_max_job_age_days",
        &operator,
        "{not valid json".to_owned(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_request", "{body}");
    assert!(body.get("parameter").is_none(), "{body}");
    assert!(body.get("detail").is_none(), "{body}");

    let max_securityhub_products: Vec<String> =
        (1..=20).map(|index| format!("Product{index:02}")).collect();

    // Boundary valid values succeed with HTTP 200 and normalize canonical forms.
    let accepted_cases: [(&str, &str, Value, Value); 22] = [
        (
            "aws-backup-plan-coverage-and-jobs",
            "backup_max_job_age_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 1}}),
            json!({"state": "operator", "value": {"kind": "days", "days": 1}}),
        ),
        (
            "aws-backup-plan-coverage-and-jobs",
            "backup_max_job_age_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 30}}),
            json!({"state": "operator", "value": {"kind": "days", "days": 30}}),
        ),
        (
            "aws-backup-plan-coverage-and-jobs",
            "backup_min_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 36500}}),
            json!({"state": "operator", "value": {"kind": "days", "days": 36500}}),
        ),
        (
            "aws-backup-vault-security-and-resilience",
            "backup_resilience_mode",
            json!({"state": "operator", "value": {"kind": "label", "label": "Cross-Region"}}),
            json!({"state": "operator", "value": {"kind": "label", "label": "cross-region"}}),
        ),
        (
            "aws-backup-vault-security-and-resilience",
            "backup_require_cmk",
            json!({"state": "operator", "value": {"kind": "label", "label": "TRUE"}}),
            json!({"state": "operator", "value": {"kind": "label", "label": "true"}}),
        ),
        (
            "google-cloud.backupdr-plan-coverage-and-jobs",
            "min_backup_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 36135}}),
            json!({"state": "operator", "value": {"kind": "days", "days": 36135}}),
        ),
        (
            "google-cloud.storage-bucket-lock-immutability",
            "min_backup_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 36525}}),
            json!({"state": "operator", "value": {"kind": "days", "days": 36525}}),
        ),
        (
            "azure-backup-vault-security-and-resilience",
            "backup_soft_delete_min_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 14}}),
            json!({"state": "operator", "value": {"kind": "days", "days": 14}}),
        ),
        (
            "azure-backup-vault-security-and-resilience",
            "backup_soft_delete_min_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 180}}),
            json!({"state": "operator", "value": {"kind": "days", "days": 180}}),
        ),
        (
            "azure-backup-vault-immutability-lock",
            "require_backup_mua",
            json!({"state": "operator", "value": {"kind": "label", "label": "false"}}),
            json!({"state": "operator", "value": {"kind": "label", "label": "false"}}),
        ),
        (
            "aws-ssm-os-version-and-eol",
            "support_date_overrides",
            json!({"state": "operator", "value": {"kind": "names", "names": ["Amazon Linux:2023=2031-06-30"]}}),
            json!({"state": "operator", "value": {"kind": "names", "names": ["amazon linux:2023=2031-06-30"]}}),
        ),
        (
            "aws-account-security-contact",
            "approved_security_contacts",
            json!({"state": "operator", "value": {"kind": "names", "names": ["SecOps@Example.COM", "@Corp.Example"]}}),
            json!({"state": "operator", "value": {"kind": "names", "names": ["@corp.example", "secops@example.com"]}}),
        ),
        (
            "aws-cloudtrail-log-protection",
            "min_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 36500}}),
            json!({"state": "operator", "value": {"kind": "days", "days": 36500}}),
        ),
        (
            "aws-cloudtrail-log-protection",
            "approved_log_admin_principals",
            json!({"state": "operator", "value": {"kind": "names", "names": ["arn:aws:iam::111122223333:role/LogAdmin"]}}),
            json!({"state": "operator", "value": {"kind": "names", "names": ["arn:aws:iam::111122223333:role/logadmin"]}}),
        ),
        (
            "aws-cloudwatch-log-group-protection",
            "min_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 3653}}),
            json!({"state": "operator", "value": {"kind": "days", "days": 3653}}),
        ),
        (
            "aws-cloudwatch-log-group-protection",
            "allow_never_expire",
            json!({"state": "operator", "value": {"kind": "label", "label": "FALSE"}}),
            json!({"state": "operator", "value": {"kind": "label", "label": "false"}}),
        ),
        (
            "aws-cloudwatch-server-log-forwarding-and-alerts",
            "required_metric_filter_alarms",
            json!({"state": "operator", "value": {"kind": "names", "names": ["prod:ssh-brute-force", "cis:root*login"]}}),
            json!({"state": "operator", "value": {"kind": "names", "names": ["cis:root*login", "prod:ssh-brute-force"]}}),
        ),
        (
            "aws-cloudwatch-server-log-forwarding-and-alerts",
            "verify_ssm_manage_agent",
            json!({"state": "operator", "value": {"kind": "label", "label": "TRUE"}}),
            json!({"state": "operator", "value": {"kind": "label", "label": "true"}}),
        ),
        (
            "aws-inspector-scanning-coverage",
            "require_ec2_hybrid_discovery",
            json!({"state": "operator", "value": {"kind": "label", "label": "TRUE"}}),
            json!({"state": "operator", "value": {"kind": "label", "label": "true"}}),
        ),
        (
            "aws-security-findings-timely-triage",
            "min_severity",
            json!({"state": "operator", "value": {"kind": "label", "label": "HIGH"}}),
            json!({"state": "operator", "value": {"kind": "label", "label": "high"}}),
        ),
        (
            "aws-security-findings-timely-triage",
            "securityhub_threat_products",
            json!({"state": "operator", "value": {"kind": "names", "names": max_securityhub_products}}),
            json!({"state": "operator", "value": {"kind": "names", "names": max_securityhub_products}}),
        ),
        (
            "aws-security-findings-timely-triage",
            "securityhub_threat_products",
            json!({"state": "operator", "value": {"kind": "names", "names": ["Inspector", "GuardDuty"]}}),
            json!({"state": "operator", "value": {"kind": "names", "names": ["GuardDuty", "Inspector"]}}),
        ),
    ];

    for (rule_id, key, payload, expected_current) in accepted_cases {
        let path = format!("/api/test-catalog/{rule_id}/settings/{key}");
        let (status, body) = put(&app, &path, &operator, payload).await;
        assert_eq!(status, StatusCode::OK, "{rule_id}.{key}: {body}");
        let setting = body["settings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["key"] == key)
            .unwrap_or_else(|| panic!("{rule_id}.{key} missing from response: {body}"));
        assert_eq!(setting["current"], expected_current, "{rule_id}.{key}");
    }

    // Another workspace remains unaffected (still unset) while workspace A sees its saved value.
    let (status, other_detail) = get(
        &app,
        "/api/test-catalog/aws-backup-plan-coverage-and-jobs",
        &other_operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{other_detail}");
    let other_age = other_detail["settings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["key"] == "backup_max_job_age_days")
        .unwrap();
    assert_eq!(other_age["current"], json!({"state": "unset"}));

    // Unauthorized roles are refused with 403 role_not_allowed.
    for (role_label, cookie) in [
        ("reviewer", &reviewer),
        ("tester", &tester),
        ("participant", &participant),
    ] {
        let (status, body) = put(
            &app,
            "/api/test-catalog/aws-backup-plan-coverage-and-jobs/settings/backup_max_job_age_days",
            cookie,
            json!({"state": "operator", "value": {"kind": "days", "days": 7}}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{role_label}: {body}");
        assert_eq!(body["error"], "role_not_allowed", "{role_label}: {body}");
    }

    // Unknown rule and unknown parameter return 404.
    for path in [
        "/api/test-catalog/aws-does-not-exist/settings/backup_max_job_age_days",
        "/api/test-catalog/aws-backup-plan-coverage-and-jobs/settings/no_such_parameter",
    ] {
        let (status, _) = put(&app, path, &operator, json!({"state": "cleared"})).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
}

#[test]
fn test_setting_parameter_inputs_match_validators_and_catalog() {
    use open_compliance_connectors::test_settings::{
        Bounds, Control, Kind, MAX_DAYS, SUPPORT_DATE_OVERRIDES_KEY, TestParameterValue,
    };

    let registered: BTreeMap<(&str, &str), &open_compliance_connectors::test_settings::Parameter> =
        super::rule_parameters()
            .flat_map(|rule| {
                rule.parameters
                    .iter()
                    .map(move |parameter| ((rule.rule_id, parameter.key), parameter))
            })
            .collect();

    // Every explicit RuleParameterInput resolves to a real registered parameter with no duplicates.
    let mut seen_inputs = BTreeSet::new();
    for entry in super::rule_parameter_inputs() {
        assert!(
            seen_inputs.insert((entry.rule_id, entry.key)),
            "duplicate RuleParameterInput for {}.{}",
            entry.rule_id,
            entry.key
        );
        assert!(
            registered.contains_key(&(entry.rule_id, entry.key)),
            "RuleParameterInput {}.{} does not match any registered rule parameter",
            entry.rule_id,
            entry.key
        );
    }

    // Every registered parameter across all connectors has input metadata consistent with its Kind
    // and Parameter::accepts validator.
    for (&(rule_id, key), parameter) in &registered {
        let input = super::parameter_input(rule_id, parameter);
        let max_days = u32::from(MAX_DAYS);
        match input.control {
            Control::Days => {
                assert_eq!(parameter.kind, Kind::Days, "{rule_id}.{key}");
                assert!(input.options.is_empty(), "{rule_id}.{key}");
                let bounds = input
                    .bounds
                    .unwrap_or_else(|| panic!("{rule_id}.{key} days control must declare bounds"));
                let max = bounds
                    .max
                    .unwrap_or_else(|| panic!("{rule_id}.{key} days control must declare max"));
                assert!(bounds.min <= max && max <= max_days, "{rule_id}.{key}");
                assert!(
                    parameter.accepts(&TestParameterValue::Days {
                        days: u16::try_from(bounds.min).unwrap(),
                    }),
                    "{rule_id}.{key} must accept min {}",
                    bounds.min
                );
                if bounds.min > 0 {
                    assert!(
                        !parameter.accepts(&TestParameterValue::Days {
                            days: u16::try_from(bounds.min - 1).unwrap(),
                        }),
                        "{rule_id}.{key} must reject min - 1 ({})",
                        bounds.min - 1
                    );
                }
                assert!(
                    parameter.accepts(&TestParameterValue::Days {
                        days: u16::try_from(max).unwrap(),
                    }),
                    "{rule_id}.{key} must accept max {max}"
                );
                if max < max_days {
                    assert!(
                        !parameter.accepts(&TestParameterValue::Days {
                            days: u16::try_from(max + 1).unwrap(),
                        }),
                        "{rule_id}.{key} must reject max + 1 ({})",
                        max + 1
                    );
                }
            }
            Control::Count => {
                assert_eq!(parameter.kind, Kind::Count, "{rule_id}.{key}");
                assert!(input.options.is_empty(), "{rule_id}.{key}");
                let bounds = input
                    .bounds
                    .unwrap_or_else(|| panic!("{rule_id}.{key} count control must declare bounds"));
                let max = bounds
                    .max
                    .unwrap_or_else(|| panic!("{rule_id}.{key} count control must declare max"));
                assert!(bounds.min <= max, "{rule_id}.{key}");
                assert!(
                    parameter.accepts(&TestParameterValue::Count { count: bounds.min }),
                    "{rule_id}.{key} must accept min {}",
                    bounds.min
                );
                assert!(
                    parameter.accepts(&TestParameterValue::Count { count: max }),
                    "{rule_id}.{key} must accept max {max}"
                );
            }
            Control::Hours => {
                assert_eq!(parameter.kind, Kind::Label, "{rule_id}.{key}");
                assert!(input.options.is_empty(), "{rule_id}.{key}");
                let bounds = input
                    .bounds
                    .unwrap_or_else(|| panic!("{rule_id}.{key} hours control must declare bounds"));
                assert!(
                    parameter.accepts(&TestParameterValue::Label {
                        label: bounds.min.to_string(),
                    }),
                    "{rule_id}.{key} must accept min {}",
                    bounds.min
                );
                if bounds.min > 0 {
                    assert!(
                        !parameter.accepts(&TestParameterValue::Label {
                            label: (bounds.min - 1).to_string(),
                        }),
                        "{rule_id}.{key} must reject min - 1"
                    );
                }
                assert!(
                    !parameter.accepts(&TestParameterValue::Label {
                        label: "1.5".to_owned(),
                    }),
                    "{rule_id}.{key} must reject fractional hours"
                );
                if let Some(max) = bounds.max {
                    assert!(bounds.min <= max, "{rule_id}.{key}");
                    assert!(
                        parameter.accepts(&TestParameterValue::Label {
                            label: max.to_string(),
                        }),
                        "{rule_id}.{key} must accept max {max}"
                    );
                    if max < u32::MAX {
                        assert!(
                            !parameter.accepts(&TestParameterValue::Label {
                                label: (max + 1).to_string(),
                            }),
                            "{rule_id}.{key} must reject max + 1"
                        );
                    }
                } else {
                    assert!(
                        parameter.accepts(&TestParameterValue::Label {
                            label: u32::MAX.to_string(),
                        }),
                        "{rule_id}.{key} unbounded hours must accept u32::MAX"
                    );
                }
            }
            Control::Boolean => {
                assert_eq!(parameter.kind, Kind::Label, "{rule_id}.{key}");
                assert!(input.bounds.is_none(), "{rule_id}.{key}");
                assert!(input.options.is_empty(), "{rule_id}.{key}");
                assert!(parameter.accepts(&TestParameterValue::Label {
                    label: "true".to_owned(),
                }));
                assert!(parameter.accepts(&TestParameterValue::Label {
                    label: "false".to_owned(),
                }));
                assert!(!parameter.accepts(&TestParameterValue::Label {
                    label: "maybe".to_owned(),
                }));
            }
            Control::Choice => {
                assert_eq!(parameter.kind, Kind::Label, "{rule_id}.{key}");
                assert!(input.bounds.is_none(), "{rule_id}.{key}");
                assert!(!input.options.is_empty(), "{rule_id}.{key}");
                for option in input.options {
                    assert!(
                        parameter.accepts(&TestParameterValue::Label {
                            label: (*option).to_owned(),
                        }),
                        "{rule_id}.{key} must accept option {option}"
                    );
                }
                assert!(!parameter.accepts(&TestParameterValue::Label {
                    label: "invalid".to_owned(),
                }));
            }
            Control::MultiChoice => {
                assert_eq!(parameter.kind, Kind::Names, "{rule_id}.{key}");
                assert!(input.bounds.is_none(), "{rule_id}.{key}");
                assert!(!input.options.is_empty(), "{rule_id}.{key}");
                for option in input.options {
                    assert!(
                        parameter.accepts(&TestParameterValue::Names {
                            names: vec![(*option).to_owned()],
                        }),
                        "{rule_id}.{key} must accept option {option}"
                    );
                }
                assert!(!parameter.accepts(&TestParameterValue::Names {
                    names: vec!["invalid".to_owned()],
                }));
            }
            Control::SupportDateOverrides => {
                assert_eq!(parameter.kind, Kind::Names, "{rule_id}.{key}");
                assert_eq!(parameter.key, SUPPORT_DATE_OVERRIDES_KEY, "{rule_id}.{key}");
                assert!(input.bounds.is_none(), "{rule_id}.{key}");
                assert!(input.options.is_empty(), "{rule_id}.{key}");
                assert!(!parameter.accepts(&TestParameterValue::Names {
                    names: vec!["not-a-date".to_owned()],
                }));
            }
            Control::Names => {
                assert_eq!(parameter.kind, Kind::Names, "{rule_id}.{key}");
                assert!(input.bounds.is_none(), "{rule_id}.{key}");
                assert!(input.options.is_empty(), "{rule_id}.{key}");
            }
            Control::Range => {
                assert_eq!(parameter.kind, Kind::Range, "{rule_id}.{key}");
                assert_eq!(
                    input.bounds,
                    Some(Bounds {
                        min: 0,
                        max: Some(max_days),
                    }),
                    "{rule_id}.{key}"
                );
                assert!(input.options.is_empty(), "{rule_id}.{key}");
            }
            Control::Label => {
                assert_eq!(parameter.kind, Kind::Label, "{rule_id}.{key}");
                assert!(input.bounds.is_none(), "{rule_id}.{key}");
                assert!(input.options.is_empty(), "{rule_id}.{key}");
            }
        }
    }

    // Explicitly verify all 40 Essential Eight parameters with specialized controls, bounds, or
    // allowed options across AWS, Google Cloud, Azure, Microsoft Entra ID, and Google Workspace.
    struct ExpectedInput(
        &'static str,
        &'static str,
        Control,
        Option<Bounds>,
        &'static [&'static str],
    );
    let expected_e8_inputs: [ExpectedInput; 40] = [
        // AWS (19)
        ExpectedInput(
            "aws-inspector-scanning-coverage",
            "require_ec2_hybrid_discovery",
            Control::Boolean,
            None,
            &[],
        ),
        ExpectedInput(
            "aws-ssm-os-version-and-eol",
            "support_date_overrides",
            Control::SupportDateOverrides,
            None,
            &[],
        ),
        ExpectedInput(
            "aws-backup-plan-coverage-and-jobs",
            "backup_min_retention_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(36_500),
            }),
            &[],
        ),
        ExpectedInput(
            "aws-backup-plan-coverage-and-jobs",
            "backup_max_job_age_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(30),
            }),
            &[],
        ),
        ExpectedInput(
            "aws-backup-vault-lock-immutability",
            "backup_min_retention_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(36_500),
            }),
            &[],
        ),
        ExpectedInput(
            "aws-backup-restore-testing",
            "restore_test_interval_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(u32::from(MAX_DAYS)),
            }),
            &[],
        ),
        ExpectedInput(
            "aws-backup-vault-security-and-resilience",
            "backup_resilience_mode",
            Control::Choice,
            None,
            &[
                "cross-region",
                "cross-account",
                "air-gapped",
                "cross-region-or-account",
            ],
        ),
        ExpectedInput(
            "aws-backup-vault-security-and-resilience",
            "backup_require_cmk",
            Control::Boolean,
            None,
            &[],
        ),
        ExpectedInput(
            "aws-cloudwatch-app-control-event-logging",
            "cw_app_control_event_window_hours",
            Control::Hours,
            Some(Bounds { min: 1, max: None }),
            &[],
        ),
        ExpectedInput(
            "aws-s3-object-lock-compliance",
            "s3_object_lock_min_retention_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(36_500),
            }),
            &[],
        ),
        ExpectedInput(
            "aws-cloudtrail-log-protection",
            "min_retention_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(36_500),
            }),
            &[],
        ),
        ExpectedInput(
            "aws-cloudwatch-log-group-protection",
            "min_retention_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(3_653),
            }),
            &[],
        ),
        ExpectedInput(
            "aws-cloudwatch-log-group-protection",
            "allow_never_expire",
            Control::Boolean,
            None,
            &[],
        ),
        ExpectedInput(
            "aws-cloudwatch-server-log-forwarding-and-alerts",
            "verify_ssm_manage_agent",
            Control::Boolean,
            None,
            &[],
        ),
        ExpectedInput(
            "aws-security-findings-timely-triage",
            "min_severity",
            Control::Choice,
            None,
            &["critical", "high", "medium", "low"],
        ),
        ExpectedInput(
            "aws-security-findings-timely-triage",
            "critical_triage_sla_hours",
            Control::Hours,
            Some(Bounds { min: 1, max: None }),
            &[],
        ),
        ExpectedInput(
            "aws-security-findings-timely-triage",
            "high_triage_sla_hours",
            Control::Hours,
            Some(Bounds { min: 1, max: None }),
            &[],
        ),
        ExpectedInput(
            "aws-security-findings-timely-triage",
            "medium_triage_sla_hours",
            Control::Hours,
            Some(Bounds { min: 1, max: None }),
            &[],
        ),
        ExpectedInput(
            "aws-security-findings-timely-triage",
            "low_triage_sla_hours",
            Control::Hours,
            Some(Bounds { min: 1, max: None }),
            &[],
        ),
        // Google Cloud (9)
        ExpectedInput(
            "google-cloud.vm-os-version-and-eol",
            "support_date_overrides",
            Control::SupportDateOverrides,
            None,
            &[],
        ),
        ExpectedInput(
            "google-cloud.backupdr-plan-coverage-and-jobs",
            "min_backup_retention_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(36_135),
            }),
            &[],
        ),
        ExpectedInput(
            "google-cloud.backupdr-plan-coverage-and-jobs",
            "max_backup_age_hours",
            Control::Hours,
            Some(Bounds { min: 1, max: None }),
            &[],
        ),
        ExpectedInput(
            "google-cloud.backupdr-restore-operations",
            "restore_test_interval_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(u32::from(MAX_DAYS)),
            }),
            &[],
        ),
        ExpectedInput(
            "google-cloud.backupdr-vault-immutability-lock",
            "min_backup_retention_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(36_135),
            }),
            &[],
        ),
        ExpectedInput(
            "google-cloud.backupdr-vault-security-and-resilience",
            "require_backup_vault_cmek",
            Control::Boolean,
            None,
            &[],
        ),
        ExpectedInput(
            "google-cloud.cloud-logging-app-control-events",
            "app_control_log_window_hours",
            Control::Hours,
            Some(Bounds { min: 1, max: None }),
            &[],
        ),
        ExpectedInput(
            "google-cloud.storage-bucket-lock-immutability",
            "min_backup_retention_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(36_525),
            }),
            &[],
        ),
        ExpectedInput(
            "google-cloud.unsupported-online-service-runtimes",
            "support_date_overrides",
            Control::SupportDateOverrides,
            None,
            &[],
        ),
        // Azure (9)
        ExpectedInput(
            "azure-vm-os-version-and-eol",
            "support_date_overrides",
            Control::SupportDateOverrides,
            None,
            &[],
        ),
        ExpectedInput(
            "azure-unsupported-online-service-runtimes",
            "support_date_overrides",
            Control::SupportDateOverrides,
            None,
            &[],
        ),
        ExpectedInput(
            "azure-backup-coverage-and-jobs",
            "backup_min_retention_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(36_135),
            }),
            &[],
        ),
        ExpectedInput(
            "azure-backup-coverage-and-jobs",
            "backup_max_age_hours",
            Control::Hours,
            Some(Bounds { min: 1, max: None }),
            &[],
        ),
        ExpectedInput(
            "azure-backup-restore-jobs",
            "backup_restore_test_interval_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(u32::from(MAX_DAYS)),
            }),
            &[],
        ),
        ExpectedInput(
            "azure-backup-restore-jobs",
            "backup_job_history_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(u32::from(MAX_DAYS)),
            }),
            &[],
        ),
        ExpectedInput(
            "azure-backup-vault-immutability-lock",
            "require_backup_mua",
            Control::Boolean,
            None,
            &[],
        ),
        ExpectedInput(
            "azure-backup-vault-security-and-resilience",
            "backup_required_redundancy",
            Control::MultiChoice,
            None,
            &[
                "GeoRedundant",
                "ZoneRedundant",
                "ReadAccessGeoRedundant",
                "ReadAccessGeoZoneRedundant",
            ],
        ),
        ExpectedInput(
            "azure-backup-vault-security-and-resilience",
            "backup_soft_delete_min_days",
            Control::Days,
            Some(Bounds {
                min: 14,
                max: Some(180),
            }),
            &[],
        ),
        // Microsoft Entra ID (1)
        ExpectedInput(
            "microsoft-entra-id-device-os-version-inventory",
            "support_date_overrides",
            Control::SupportDateOverrides,
            None,
            &[],
        ),
        // Google Workspace (2)
        ExpectedInput(
            "google-workspace.chromeos-mobile-os-eol",
            "support_date_overrides",
            Control::SupportDateOverrides,
            None,
            &[],
        ),
        ExpectedInput(
            "google-workspace.chrome-browser-version-extensions",
            "support_date_overrides",
            Control::SupportDateOverrides,
            None,
            &[],
        ),
    ];

    for ExpectedInput(rule_id, key, control, bounds, options) in expected_e8_inputs {
        let parameter = registered
            .get(&(rule_id, key))
            .unwrap_or_else(|| panic!("missing registered parameter {rule_id}.{key}"));
        let input = super::parameter_input(rule_id, parameter);
        assert_eq!(input.control, control, "{rule_id}.{key} control");
        assert_eq!(input.bounds, bounds, "{rule_id}.{key} bounds");
        assert_eq!(input.options, options, "{rule_id}.{key} options");
    }

    // OpenAPI contract declares TestParameterControl, TestParameterBounds, and optional
    // bounds/options alongside required control on TestSettingView.
    let contract = serde_json::to_value(crate::contract().unwrap()).unwrap();
    let schemas = &contract["components"]["schemas"];
    assert_eq!(
        schemas["TestParameterControl"]["enum"],
        json!([
            "days",
            "count",
            "hours",
            "boolean",
            "choice",
            "multi_choice",
            "support_date_overrides",
            "names",
            "range",
            "label",
        ])
    );
    assert_eq!(schemas["TestParameterBounds"]["required"], json!(["min"]));
    let view_required: BTreeSet<&str> = schemas["TestSettingView"]["required"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(view_required.contains("control"));
    assert!(!view_required.contains("bounds"));
    assert!(!view_required.contains("options"));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn test_catalog_get_serializes_setting_control_bounds_and_options() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, None);
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;

    let find_setting = |body: &Value, key: &str| -> Value {
        body["settings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["key"] == key)
            .unwrap_or_else(|| panic!("missing setting {key} in {body}"))
            .clone()
    };

    // AWS: bounded days
    let (status, body) = get(
        &app,
        "/api/test-catalog/aws-backup-plan-coverage-and-jobs",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let retention = find_setting(&body, "backup_min_retention_days");
    assert_eq!(retention["control"], "days");
    assert_eq!(retention["bounds"], json!({"min": 1, "max": 36500}));
    assert!(retention.get("options").is_none());
    let job_age = find_setting(&body, "backup_max_job_age_days");
    assert_eq!(job_age["control"], "days");
    assert_eq!(job_age["bounds"], json!({"min": 1, "max": 30}));
    assert!(job_age.get("options").is_none());

    // AWS: choice + boolean
    let (status, body) = get(
        &app,
        "/api/test-catalog/aws-backup-vault-security-and-resilience",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mode = find_setting(&body, "backup_resilience_mode");
    assert_eq!(mode["control"], "choice");
    assert!(mode.get("bounds").is_none());
    assert_eq!(
        mode["options"],
        json!([
            "cross-region",
            "cross-account",
            "air-gapped",
            "cross-region-or-account",
        ])
    );
    let cmk = find_setting(&body, "backup_require_cmk");
    assert_eq!(cmk["control"], "boolean");
    assert!(cmk.get("bounds").is_none());
    assert!(cmk.get("options").is_none());

    // AWS: label + hours (no upper bound)
    let (status, body) = get(
        &app,
        "/api/test-catalog/aws-cloudwatch-app-control-event-logging",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let cw_param = find_setting(&body, "cw_app_control_parameter");
    assert_eq!(cw_param["control"], "label");
    assert!(cw_param.get("bounds").is_none());
    assert!(cw_param.get("options").is_none());
    let cw_hours = find_setting(&body, "cw_app_control_event_window_hours");
    assert_eq!(cw_hours["control"], "hours");
    assert_eq!(cw_hours["bounds"], json!({"min": 1}));
    assert!(cw_hours.get("options").is_none());

    // AWS: support_date_overrides
    let (status, body) = get(
        &app,
        "/api/test-catalog/aws-ssm-os-version-and-eol",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let overrides = find_setting(&body, "support_date_overrides");
    assert_eq!(overrides["control"], "support_date_overrides");
    assert!(overrides.get("bounds").is_none());
    assert!(overrides.get("options").is_none());

    // Google Cloud: bounded days + hours + boolean + names + support_date_overrides
    let (status, body) = get(
        &app,
        "/api/test-catalog/google-cloud.backupdr-plan-coverage-and-jobs",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let gcp_retention = find_setting(&body, "min_backup_retention_days");
    assert_eq!(gcp_retention["control"], "days");
    assert_eq!(gcp_retention["bounds"], json!({"min": 1, "max": 36135}));
    let gcp_hours = find_setting(&body, "max_backup_age_hours");
    assert_eq!(gcp_hours["control"], "hours");
    assert_eq!(gcp_hours["bounds"], json!({"min": 1}));

    let (status, body) = get(
        &app,
        "/api/test-catalog/google-cloud.storage-bucket-lock-immutability",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let gcs_buckets = find_setting(&body, "backup_buckets");
    assert_eq!(gcs_buckets["control"], "names");
    assert!(gcs_buckets.get("bounds").is_none());
    assert!(gcs_buckets.get("options").is_none());
    let gcs_retention = find_setting(&body, "min_backup_retention_days");
    assert_eq!(gcs_retention["control"], "days");
    assert_eq!(gcs_retention["bounds"], json!({"min": 1, "max": 36525}));

    // Azure: multi_choice + soft-delete bounded days + PUT response preserves metadata
    let (status, body) = get(
        &app,
        "/api/test-catalog/azure-backup-vault-security-and-resilience",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let redundancy = find_setting(&body, "backup_required_redundancy");
    assert_eq!(redundancy["control"], "multi_choice");
    assert!(redundancy.get("bounds").is_none());
    assert_eq!(
        redundancy["options"],
        json!([
            "GeoRedundant",
            "ZoneRedundant",
            "ReadAccessGeoRedundant",
            "ReadAccessGeoZoneRedundant",
        ])
    );
    let soft_delete = find_setting(&body, "backup_soft_delete_min_days");
    assert_eq!(soft_delete["control"], "days");
    assert_eq!(soft_delete["bounds"], json!({"min": 14, "max": 180}));
    assert!(soft_delete.get("options").is_none());

    let (status, put_body) = put(
        &app,
        "/api/test-catalog/azure-backup-vault-security-and-resilience/settings/backup_soft_delete_min_days",
        &operator,
        json!({"state": "operator", "value": {"kind": "days", "days": 30}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{put_body}");
    let put_soft_delete = find_setting(&put_body, "backup_soft_delete_min_days");
    assert_eq!(put_soft_delete["control"], "days");
    assert_eq!(put_soft_delete["bounds"], json!({"min": 14, "max": 180}));
    let put_redundancy = find_setting(&put_body, "backup_required_redundancy");
    assert_eq!(put_redundancy["control"], "multi_choice");
    assert_eq!(
        put_redundancy["options"],
        json!([
            "GeoRedundant",
            "ZoneRedundant",
            "ReadAccessGeoRedundant",
            "ReadAccessGeoZoneRedundant",
        ])
    );

    // Non-E8 rule uses ParameterInput::default_for (names + range 0..=65535)
    let (status, body) = get(
        &app,
        "/api/test-catalog/google-workspace.super-admin-count",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let break_glass = find_setting(&body, "break_glass_accounts");
    assert_eq!(break_glass["control"], "names");
    assert!(break_glass.get("bounds").is_none());
    assert!(break_glass.get("options").is_none());
    let range = find_setting(&body, "super_admin_range");
    assert_eq!(range["control"], "range");
    assert_eq!(range["bounds"], json!({"min": 0, "max": 65535}));
    assert!(range.get("options").is_none());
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn unset_test_setting_records_setting_not_set_names_setting_and_preserves_roster_and_earlier_records()
 {
    use chrono::NaiveDate;
    use open_compliance_connectors::{
        hr_roster::{Person, Recorded, Roster, Status},
        test_settings::{Settings, Value as SettingValue},
    };
    use open_compliance_google_workspace::{
        Reading, SCOPES,
        admins::{Administrator, Collection as AdminCollection, Difference, DifferenceKind},
        users::User,
    };

    use crate::{
        connector_contract::{
            google_directory::{
                Run as DirectoryRun,
                leavers::{
                    self, LEAVER_GRACE_DAYS, LEAVERS_PARAMETERS, LEAVERS_SUSPENDED,
                    MAX_ROSTER_AGE_DAYS,
                },
            },
            portable,
        },
        github_tests::code_security,
    };

    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, None);
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    configure_google(&pool, &workspace).await;

    // 1. New run with `leaver_grace_days` unset records `setting_not_set` (never `unconfirmed_roster`)
    // and exposes the missing setting label on both `/api/checks/{id}` and `/api/test-catalog`.
    let started = time("2026-12-02T09:00:00Z");
    let finished = time("2026-12-02T09:00:05Z");
    let granted: Vec<String> = SCOPES.iter().map(ToString::to_string).collect();
    let dir_run = DirectoryRun {
        workspace: &workspace,
        customer: "C0123456",
        granted: &granted,
        started_at: started,
        finished_at: finished,
    };
    let roster = Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: finished,
            complete: true,
            people: vec![Person {
                id: "w-ana".to_owned(),
                status: Status::Leaver,
                source_status: "TERMINATED".to_owned(),
                start_date: Some(NaiveDate::from_ymd_opt(2024, 1, 1).unwrap()),
                end_date: Some(NaiveDate::from_ymd_opt(2026, 11, 1).unwrap()),
                work_email: Some("ana@northwind.example".to_owned()),
                manager_id: None,
                department: None,
                title: None,
                sources: Vec::new(),
                country: None,
                candidate_id: None,
                screening: None,
            }],
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    };
    let ana_user: User = serde_json::from_value(json!({
        "id": "u-ana",
        "customerId": "C0123456",
        "primaryEmail": "ana@northwind.example",
        "name": {"fullName": "Ana Rivera"},
        "isAdmin": false,
        "suspended": false,
        "archived": false,
        "isEnrolledIn2Sv": true,
        "isEnforcedIn2Sv": true,
        "orgUnitPath": "/Sales"
    }))
    .unwrap();
    let reading = Reading {
        users: Ok(vec![ana_user]),
        policies: Ok(Vec::new()),
    };
    let leaver_result = leavers::leavers_result(
        &dir_run,
        &reading,
        Some(&roster),
        &Settings::defaults(LEAVERS_PARAMETERS.parameters),
    );
    let leaver_check_id = {
        let mut conn = pool.acquire().await.unwrap();
        store::record(&mut conn, &workspace, &leaver_result)
            .await
            .unwrap()
    };

    let (status, check_detail) =
        get(&app, &format!("/api/checks/{leaver_check_id}"), &operator).await;
    assert_eq!(status, StatusCode::OK, "{check_detail}");
    assert_eq!(check_detail["check"]["status"], "insufficient_evidence");
    assert_eq!(
        check_detail["check"]["source"]["ruleId"],
        LEAVERS_SUSPENDED.id
    );
    assert_eq!(
        check_detail["check"]["source"]["coverageReasons"],
        json!(["setting_not_set"])
    );
    assert_eq!(
        check_detail["check"]["source"]["unsetSettings"],
        json!([LEAVER_GRACE_DAYS.label, MAX_ROSTER_AGE_DAYS.label])
    );

    let (status, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(status, StatusCode::OK, "{catalog}");
    let leaver_scope = &entry(&catalog, LEAVERS_SUSPENDED.id)["scopes"][0];
    assert_eq!(leaver_scope["coverageReasons"], json!(["setting_not_set"]));
    assert_eq!(
        leaver_scope["unsetSettings"],
        json!([LEAVER_GRACE_DAYS.label, MAX_ROSTER_AGE_DAYS.label])
    );

    let (status, detail) = get(
        &app,
        &format!("/api/test-catalog/{}", LEAVERS_SUSPENDED.id),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(
        detail["entry"]["scopes"][0]["coverageReasons"],
        json!(["setting_not_set"])
    );
    assert_eq!(
        detail["entry"]["scopes"][0]["unsetSettings"],
        json!([LEAVER_GRACE_DAYS.label, MAX_ROSTER_AGE_DAYS.label])
    );
    assert_eq!(
        detail["runs"][0]["coverageReasons"],
        json!(["setting_not_set"])
    );
    assert_eq!(
        detail["runs"][0]["unsetSettings"],
        json!([LEAVER_GRACE_DAYS.label, MAX_ROSTER_AGE_DAYS.label])
    );

    // 2. An earlier stored record with `unconfirmed_roster` stays unchanged in PostgreSQL,
    // reads back as `unconfirmed_roster` without `unsetSettings`, and replays cleanly offline.
    let earlier_finished = time("2026-12-01T09:00:05Z");
    let earlier_run = DirectoryRun {
        workspace: &workspace,
        customer: "C0123456",
        granted: &granted,
        started_at: time("2026-12-01T09:00:00Z"),
        finished_at: earlier_finished,
    };
    let earlier_result = leavers::leavers_result(
        &earlier_run,
        &reading,
        Some(&roster),
        &Settings::defaults(LEAVERS_PARAMETERS.parameters),
    );
    let earlier_export = portable::export(&workspace, &earlier_result).unwrap();
    let mut earlier_doc = earlier_export.record;
    earlier_doc["coverage"]["reasons"] = json!(["unconfirmed_roster"]);
    earlier_doc
        .as_object_mut()
        .unwrap()
        .remove("blockingSettings");
    earlier_doc.sort_all_objects();
    let earlier_digest = {
        use sha2::{Digest, Sha256};
        format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&earlier_doc).unwrap())
        )
    };
    let earlier_check_id = format!("{}-{earlier_digest}", LEAVERS_SUSPENDED.check_prefix);
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, $2, $3, $4, $5, $6, 'insufficient_evidence'::check_status, $7)",
    )
    .bind(&workspace)
    .bind(&earlier_check_id)
    .bind(LEAVERS_SUSPENDED.title)
    .bind(earlier_result.description())
    .bind("Google Workspace C0123456")
    .bind(earlier_finished)
    .bind(LEAVERS_SUSPENDED.statement)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO connector_check_records
             (workspace_id, check_id, provider, rule_id, rule_version, target_id, target_name,
              coverage, coverage_reasons, record)
         VALUES ($1, $2, 'google_workspace', $3, $4, 'C0123456', 'Google Workspace C0123456',
                 'partial', ARRAY['unconfirmed_roster']::text[], $5)",
    )
    .bind(&workspace)
    .bind(&earlier_check_id)
    .bind(LEAVERS_SUSPENDED.id)
    .bind(LEAVERS_SUSPENDED.version)
    .bind(sqlx::types::Json(&earlier_doc))
    .execute(&pool)
    .await
    .unwrap();

    let (status, earlier_check) =
        get(&app, &format!("/api/checks/{earlier_check_id}"), &operator).await;
    assert_eq!(status, StatusCode::OK, "{earlier_check}");
    assert_eq!(
        earlier_check["check"]["source"]["coverageReasons"],
        json!(["unconfirmed_roster"])
    );
    assert!(
        earlier_check["check"]["source"]
            .get("unsetSettings")
            .is_none()
    );

    let (status, detail_with_history) = get(
        &app,
        &format!("/api/test-catalog/{}", LEAVERS_SUSPENDED.id),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail_with_history}");
    let runs = detail_with_history["runs"].as_array().unwrap();
    let newest_run = runs
        .iter()
        .find(|r| r["checkId"] == leaver_check_id)
        .unwrap();
    let older_run = runs
        .iter()
        .find(|r| r["checkId"] == earlier_check_id)
        .unwrap();
    assert_eq!(newest_run["coverageReasons"], json!(["setting_not_set"]));
    assert_eq!(
        newest_run["unsetSettings"],
        json!([LEAVER_GRACE_DAYS.label, MAX_ROSTER_AGE_DAYS.label])
    );
    assert_eq!(older_run["coverageReasons"], json!(["unconfirmed_roster"]));
    assert!(older_run.get("unsetSettings").is_none());

    // 3. Confirmed-empty required-nonempty setting (`state: "none"`) still extracts the label.
    let none_settings = Settings::defaults(code_security::PARAMETERS.parameters).with(
        code_security::REQUIRED_FEATURES.key,
        SettingValue::Names { names: Vec::new() },
    );
    let code_sec_facts = code_security::CodeSecurityFacts {
        defaults: Ok(Vec::new()),
        configurations: Ok(Vec::new()),
        attachments: Ok(Vec::new()),
    };
    let code_sec_result = code_security::result(
        &workspace,
        Target {
            id: "org-1".to_owned(),
            name: "northwind".to_owned(),
        },
        &code_sec_facts,
        &[],
        &none_settings,
        started,
        finished,
    );
    let code_sec_id = {
        let mut conn = pool.acquire().await.unwrap();
        store::record(&mut conn, &workspace, &code_sec_result)
            .await
            .unwrap()
    };
    let (status, code_sec_check) =
        get(&app, &format!("/api/checks/{code_sec_id}"), &operator).await;
    assert_eq!(status, StatusCode::OK, "{code_sec_check}");
    assert_eq!(
        code_sec_check["check"]["source"]["coverageReasons"],
        json!(["setting_not_set"])
    );
    assert_eq!(
        code_sec_check["check"]["source"]["unsetSettings"],
        json!([code_security::REQUIRED_FEATURES.label])
    );

    // 4. Real roster difference (`google-workspace.selected-super-admin-2sv`) still records
    // `unconfirmed_roster` and omits `unsetSettings`.
    let admin_collection = AdminCollection {
        administrators: Ok(vec![Administrator {
            user_id: "101".to_owned(),
            super_admin: true,
            delegated: false,
            via_group: false,
        }]),
        accounts: Ok(vec![account("101")]),
    };
    let roster_diff_assessment = google::admin_result(
        "C03northwind",
        &["101".to_owned()],
        &admin_collection,
        &[Difference {
            user_id: "102".to_owned(),
            kind: DifferenceKind::New,
        }],
        started,
        finished,
    );
    let roster_diff_id = {
        let mut conn = pool.acquire().await.unwrap();
        store::record(&mut conn, &workspace, &roster_diff_assessment.result)
            .await
            .unwrap()
    };
    let (status, roster_check) =
        get(&app, &format!("/api/checks/{roster_diff_id}"), &operator).await;
    assert_eq!(status, StatusCode::OK, "{roster_check}");
    assert_eq!(
        roster_check["check"]["source"]["coverageReasons"],
        json!(["unconfirmed_roster"])
    );
    assert!(
        roster_check["check"]["source"]
            .get("unsetSettings")
            .is_none()
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn blocking_settings_ignore_optional_params_cover_partial_lists_and_stay_immutable() {
    use std::path::PathBuf;

    use chrono::NaiveDate;
    use open_compliance_connectors::{
        hr_roster::{Person, Recorded, Roster, Status},
        test_settings::{Settings, Value as SettingValue},
    };
    use open_compliance_google_workspace::{
        EssentialEightReading, Reading, SCOPES,
        devices::{DeviceReading, MobileDevice},
        users::User,
    };

    use crate::{
        connector_contract::google_directory::{
            Run as DirectoryRun,
            essential_eight::{
                self, CHROMEOS_MOBILE_OS_EOL, EssentialEightTestSettings, MAX_SYNC_AGE_DAYS,
                OS_SUPPORT_DATE_OVERRIDES,
            },
            leavers::{
                self, LEAVER_GRACE_DAYS, LEAVERS_PARAMETERS, LEAVERS_SUSPENDED, MAX_ROSTER_AGE_DAYS,
            },
        },
        entra::Credentials,
        intune::{
            self,
            rules::{
                ANTIMALWARE_POLICY, ANTIMALWARE_POLICY_PARAMETERS, DEFENDER_PROTECTION_STATE,
                DEFENDER_TAMPER_PROTECTION, DISK_ENCRYPTION, EXCLUDED_DEVICE_IDS,
                INCLUDED_OWNER_TYPES, INCLUDED_PLATFORMS, MAX_DAYS_SINCE_LAST_SYNC, RuleSettings,
                SELECTED_COMPLIANCE_POLICY_IDS,
            },
            test_support::{CLIENT_ID, TENANT_ID, configured_settings, passing_graph},
        },
        jamf_pro::{
            self,
            rules::{
                ANTIMALWARE_PARAMETERS, ANTIMALWARE_RULE, APPROVED_ANTIMALWARE_APPLICATIONS,
                EXCLUDED_COMPUTER_GROUP_IDS, FILEVAULT_PARAMETERS, FILEVAULT_RULE,
                MAX_DAYS_SINCE_INVENTORY_REPORT,
            },
            test_support::{FakeJamfPro, secret_file},
        },
    };

    async fn assert_unset_across_endpoints(
        app: &Router,
        cookie: &str,
        rule_id: &str,
        expected: &[&str],
    ) -> String {
        let expected_json = json!(expected);
        let (status, catalog) = get(app, "/api/test-catalog", cookie).await;
        assert_eq!(status, StatusCode::OK, "{catalog}");
        let scope = &entry(&catalog, rule_id)["scopes"][0];
        assert_eq!(
            scope["coverageReasons"],
            json!(["setting_not_set"]),
            "{rule_id}: {scope}"
        );
        assert_eq!(scope["unsetSettings"], expected_json, "{rule_id}: {scope}");
        let check_id = scope["checkId"].as_str().unwrap().to_owned();

        let (status, check_detail) = get(app, &format!("/api/checks/{check_id}"), cookie).await;
        assert_eq!(status, StatusCode::OK, "{check_detail}");
        assert_eq!(check_detail["check"]["status"], "insufficient_evidence");
        assert_eq!(check_detail["check"]["source"]["ruleId"], rule_id);
        assert_eq!(
            check_detail["check"]["source"]["coverageReasons"],
            json!(["setting_not_set"])
        );
        assert_eq!(
            check_detail["check"]["source"]["unsetSettings"],
            expected_json
        );

        let (status, rule_detail) = get(app, &format!("/api/test-catalog/{rule_id}"), cookie).await;
        assert_eq!(status, StatusCode::OK, "{rule_detail}");
        assert_eq!(
            rule_detail["entry"]["scopes"][0]["coverageReasons"],
            json!(["setting_not_set"])
        );
        assert_eq!(
            rule_detail["entry"]["scopes"][0]["unsetSettings"],
            expected_json
        );
        assert_eq!(
            rule_detail["runs"][0]["coverageReasons"],
            json!(["setting_not_set"])
        );
        assert_eq!(rule_detail["runs"][0]["unsetSettings"], expected_json);

        check_id
    }

    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, None);
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    configure_google(&pool, &workspace).await;

    // Scenario 1a: Optional unset `excluded_device_ids` never hijacks or appears when required
    // `selected_compliance_policy_ids` is confirmed empty (`State::None`).
    let now = Utc::now();
    let mut intune_settings = configured_settings();
    intune_settings.antimalware_policy =
        Settings::defaults(ANTIMALWARE_POLICY_PARAMETERS.parameters)
            .with(MAX_DAYS_SINCE_LAST_SYNC.key, SettingValue::Days { days: 7 })
            .with(
                INCLUDED_OWNER_TYPES.key,
                SettingValue::Names {
                    names: vec!["company".to_owned()],
                },
            )
            .with(
                SELECTED_COMPLIANCE_POLICY_IDS.key,
                SettingValue::Names { names: Vec::new() },
            );
    let intune_collected =
        intune::observe_with_fetch(&passing_graph(now), TENANT_ID, &intune_settings).await;
    let intune_config = intune::Config::fixture(
        &workspace,
        TENANT_ID,
        Credentials::ClientSecret {
            client_id: CLIENT_ID.to_owned(),
            file: PathBuf::from("/nonexistent"),
        },
    );
    {
        let mut tx = pool.begin().await.unwrap();
        intune::store_run(
            &mut tx,
            &intune_config,
            intune::Trigger::Scheduled,
            None,
            intune_collected,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    assert_unset_across_endpoints(
        &app,
        &operator,
        ANTIMALWARE_POLICY.id,
        &[SELECTED_COMPLIANCE_POLICY_IDS.label],
    )
    .await;

    // Scenario 1b: Fresh workspace with all Intune and Jamf Pro defaults unset never lists
    // optional `Excluded device IDs` or `Excluded computer groups`.
    let fresh_workspace = access::random_token().unwrap();
    let fresh_operator = sign_in(&pool, &app, &fresh_workspace, "operator", Role::Operator).await;
    let fresh_intune =
        intune::observe_with_fetch(&passing_graph(now), TENANT_ID, &RuleSettings::defaults()).await;
    let fresh_intune_config = intune::Config::fixture(
        &fresh_workspace,
        TENANT_ID,
        Credentials::ClientSecret {
            client_id: CLIENT_ID.to_owned(),
            file: PathBuf::from("/nonexistent"),
        },
    );
    {
        let mut tx = pool.begin().await.unwrap();
        intune::store_run(
            &mut tx,
            &fresh_intune_config,
            intune::Trigger::Scheduled,
            None,
            fresh_intune,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    assert_unset_across_endpoints(
        &app,
        &fresh_operator,
        DISK_ENCRYPTION.id,
        &[
            MAX_DAYS_SINCE_LAST_SYNC.label,
            INCLUDED_OWNER_TYPES.label,
            INCLUDED_PLATFORMS.label,
        ],
    )
    .await;
    assert_unset_across_endpoints(
        &app,
        &fresh_operator,
        ANTIMALWARE_POLICY.id,
        &[
            SELECTED_COMPLIANCE_POLICY_IDS.label,
            MAX_DAYS_SINCE_LAST_SYNC.label,
            INCLUDED_OWNER_TYPES.label,
        ],
    )
    .await;
    assert_unset_across_endpoints(
        &app,
        &fresh_operator,
        DEFENDER_PROTECTION_STATE.id,
        &[MAX_DAYS_SINCE_LAST_SYNC.label, INCLUDED_OWNER_TYPES.label],
    )
    .await;
    assert_unset_across_endpoints(
        &app,
        &fresh_operator,
        DEFENDER_TAMPER_PROTECTION.id,
        &[MAX_DAYS_SINCE_LAST_SYNC.label, INCLUDED_OWNER_TYPES.label],
    )
    .await;

    let fake_jamf = FakeJamfPro::start().await;
    fake_jamf.all_passing();
    let (_fresh_jamf_dir, fresh_jamf_secret) = secret_file();
    let fresh_jamf_config = jamf_pro::Config::fixture(
        &fresh_workspace,
        fake_jamf.origin.clone(),
        fresh_jamf_secret,
    );
    let fresh_jamf = jamf_pro::observe(
        &fresh_jamf_config,
        &Settings::defaults(FILEVAULT_PARAMETERS.parameters),
        &Settings::defaults(ANTIMALWARE_PARAMETERS.parameters),
        jamf_pro::deadline(),
    )
    .await;
    {
        let mut tx = pool.begin().await.unwrap();
        jamf_pro::store_run(
            &mut tx,
            &fresh_jamf_config,
            jamf_pro::Trigger::Scheduled,
            None,
            fresh_jamf,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    assert_unset_across_endpoints(
        &app,
        &fresh_operator,
        FILEVAULT_RULE.id,
        &[MAX_DAYS_SINCE_INVENTORY_REPORT.label],
    )
    .await;
    assert_unset_across_endpoints(
        &app,
        &fresh_operator,
        ANTIMALWARE_RULE.id,
        &[
            MAX_DAYS_SINCE_INVENTORY_REPORT.label,
            APPROVED_ANTIMALWARE_APPLICATIONS.label,
        ],
    )
    .await;

    // Scenario 2: Confirmed-empty optional `excluded_computer_group_ids` (`State::None`) is never
    // blamed alongside confirmed-empty required `approved_antimalware_applications`.
    let (_jamf_dir, jamf_secret) = secret_file();
    let jamf_config = jamf_pro::Config::fixture(&workspace, fake_jamf.origin.clone(), jamf_secret);
    let fv_settings = Settings::defaults(FILEVAULT_PARAMETERS.parameters)
        .with(
            EXCLUDED_COMPUTER_GROUP_IDS.key,
            SettingValue::Names { names: Vec::new() },
        )
        .with(
            MAX_DAYS_SINCE_INVENTORY_REPORT.key,
            SettingValue::Days { days: 7 },
        );
    let am_settings = Settings::defaults(ANTIMALWARE_PARAMETERS.parameters)
        .with(
            EXCLUDED_COMPUTER_GROUP_IDS.key,
            SettingValue::Names { names: Vec::new() },
        )
        .with(
            MAX_DAYS_SINCE_INVENTORY_REPORT.key,
            SettingValue::Days { days: 7 },
        )
        .with(
            APPROVED_ANTIMALWARE_APPLICATIONS.key,
            SettingValue::Names { names: Vec::new() },
        );
    let jamf_collected = jamf_pro::observe(
        &jamf_config,
        &fv_settings,
        &am_settings,
        jamf_pro::deadline(),
    )
    .await;
    {
        let mut tx = pool.begin().await.unwrap();
        jamf_pro::store_run(
            &mut tx,
            &jamf_config,
            jamf_pro::Trigger::Scheduled,
            None,
            jamf_collected,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    assert_unset_across_endpoints(
        &app,
        &operator,
        ANTIMALWARE_RULE.id,
        &[APPROVED_ANTIMALWARE_APPLICATIONS.label],
    )
    .await;
    assert_ne!(
        APPROVED_ANTIMALWARE_APPLICATIONS.label,
        EXCLUDED_COMPUTER_GROUP_IDS.label
    );
    assert_ne!(
        SELECTED_COMPLIANCE_POLICY_IDS.label,
        EXCLUDED_DEVICE_IDS.label
    );

    // Scenario 3: Configured optional `os_support_date_overrides` while required
    // `max_sync_age_days` stays unset names only `max_sync_age_days` across all 3 endpoints.
    let started = time("2026-12-02T09:00:00Z");
    let finished = time("2026-12-02T09:00:05Z");
    let granted: Vec<String> = SCOPES.iter().map(ToString::to_string).collect();
    let dir_run = DirectoryRun {
        workspace: &workspace,
        customer: "C0123456",
        granted: &granted,
        started_at: started,
        finished_at: finished,
    };
    let android_device = MobileDevice {
        resource_id: "mob-1".to_owned(),
        device_id: Some("android-1".to_owned()),
        status: Some("APPROVED".to_owned()),
        last_sync: Some("2026-12-02T08:00:00Z".to_owned()),
        os: Some("Android 15".to_owned()),
        release_version: Some("15".to_owned()),
        build_number: None,
        security_patch_level: None,
        device_type: Some("ANDROID".to_owned()),
    };
    let e8_reading = EssentialEightReading {
        chrome_policies: Err(SourceError::ScopeDenied),
        devices: DeviceReading {
            chromeos: Ok(Vec::new()),
            mobile: Ok(vec![android_device]),
        },
        chrome_reports: Err(SourceError::ScopeDenied),
    };
    let mut e8_settings = EssentialEightTestSettings::defaults();
    e8_settings.device_os_eol = e8_settings.device_os_eol.with(
        OS_SUPPORT_DATE_OVERRIDES.key,
        OS_SUPPORT_DATE_OVERRIDES.normalized(SettingValue::Names {
            names: vec!["android:15=2028-06-01".to_owned()],
        }),
    );
    let [_, os_eol_result, _, _] = essential_eight::results(&dir_run, &e8_reading, &e8_settings);
    keep(&pool, &workspace, &os_eol_result).await;
    assert_unset_across_endpoints(
        &app,
        &operator,
        CHROMEOS_MOBILE_OS_EOL.id,
        &[MAX_SYNC_AGE_DAYS.label],
    )
    .await;

    // Scenario 4: Post-PUT immutability — configuring `leaver_grace_days` afterwards leaves the
    // historical run's `unsetSettings` and `evidenceRevisionDigest` completely unchanged.
    let roster = Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: finished,
            complete: true,
            people: vec![Person {
                id: "w-ana".to_owned(),
                status: Status::Leaver,
                source_status: "TERMINATED".to_owned(),
                start_date: Some(NaiveDate::from_ymd_opt(2024, 1, 1).unwrap()),
                end_date: Some(NaiveDate::from_ymd_opt(2026, 11, 1).unwrap()),
                work_email: Some("ana@northwind.example".to_owned()),
                manager_id: None,
                department: None,
                title: None,
                sources: Vec::new(),
                country: None,
                candidate_id: None,
                screening: None,
            }],
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    };
    let ana_user: User = serde_json::from_value(json!({
        "id": "u-ana",
        "customerId": "C0123456",
        "primaryEmail": "ana@northwind.example",
        "name": {"fullName": "Ana Rivera"},
        "isAdmin": false,
        "suspended": false,
        "archived": false,
        "isEnrolledIn2Sv": true,
        "isEnforcedIn2Sv": true,
        "orgUnitPath": "/Sales"
    }))
    .unwrap();
    let reading = Reading {
        users: Ok(vec![ana_user]),
        policies: Ok(Vec::new()),
    };
    let leaver_result = leavers::leavers_result(
        &dir_run,
        &reading,
        Some(&roster),
        &Settings::defaults(LEAVERS_PARAMETERS.parameters),
    );
    let leaver_check_id = keep(&pool, &workspace, &leaver_result).await;
    let checked = assert_unset_across_endpoints(
        &app,
        &operator,
        LEAVERS_SUSPENDED.id,
        &[LEAVER_GRACE_DAYS.label, MAX_ROSTER_AGE_DAYS.label],
    )
    .await;
    assert_eq!(checked, leaver_check_id);

    let (status, review_before) = get(
        &app,
        &format!("/api/checks/{leaver_check_id}/review"),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{review_before}");
    let initial_digest = review_before["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(initial_digest.starts_with("sha256:"), "{initial_digest}");

    let (status, put_body) = put(
        &app,
        "/api/test-catalog/google-workspace.leavers-suspended/settings/leaver_grace_days",
        &operator,
        json!({"state": "operator", "value": {"kind": "days", "days": 3}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{put_body}");

    let rechecked = assert_unset_across_endpoints(
        &app,
        &operator,
        LEAVERS_SUSPENDED.id,
        &[LEAVER_GRACE_DAYS.label, MAX_ROSTER_AGE_DAYS.label],
    )
    .await;
    assert_eq!(rechecked, leaver_check_id);

    let (status, review_after) = get(
        &app,
        &format!("/api/checks/{leaver_check_id}/review"),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{review_after}");
    assert_eq!(
        review_after["evidenceRevisionDigest"].as_str().unwrap(),
        initial_digest
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn rippling_intune_jamf_pro_unset_settings_keep_runs_complete() {
    use std::path::PathBuf;

    use open_compliance_connectors::test_settings::Settings;

    use crate::{
        entra::Credentials,
        intune::{
            self,
            rules::RuleSettings,
            test_support::{CLIENT_ID, TENANT_ID, passing_graph},
        },
        jamf_pro::{
            self,
            rules::{ANTIMALWARE_PARAMETERS, FILEVAULT_PARAMETERS},
            test_support::{FakeJamfPro, secret_file},
        },
        rippling::{
            self,
            rules::PARAMETERS as RIPPLING_PARAMETERS,
            test_support::{FakeRippling, token_file},
        },
    };

    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, None);
    let _operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;

    // 1. Rippling with all test settings unset records `rippling_runs.complete = true`.
    let fake_rippling = FakeRippling::start().await;
    fake_rippling.only_encrypted();
    let (_rippling_dir, rippling_token) = token_file();
    let rippling_config =
        rippling::Config::fixture(&workspace, fake_rippling.origin.clone(), rippling_token);
    let rippling_collected = rippling::observe(
        &rippling_config,
        &Settings::defaults(RIPPLING_PARAMETERS.parameters),
        rippling::deadline(),
    )
    .await;
    {
        let mut tx = pool.begin().await.unwrap();
        rippling::store_run(
            &mut tx,
            &rippling_config,
            rippling::Trigger::Scheduled,
            None,
            rippling_collected,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let rippling_complete: bool = sqlx::query_scalar(
        "SELECT complete FROM rippling_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(rippling_complete);

    // 2. Intune with all test settings unset records `intune_runs.complete = true`.
    let intune_collected = intune::observe_with_fetch(
        &passing_graph(Utc::now()),
        TENANT_ID,
        &RuleSettings::defaults(),
    )
    .await;
    let intune_config = intune::Config::fixture(
        &workspace,
        TENANT_ID,
        Credentials::ClientSecret {
            client_id: CLIENT_ID.to_owned(),
            file: PathBuf::from("/nonexistent"),
        },
    );
    {
        let mut tx = pool.begin().await.unwrap();
        intune::store_run(
            &mut tx,
            &intune_config,
            intune::Trigger::Scheduled,
            None,
            intune_collected,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let intune_complete: bool = sqlx::query_scalar(
        "SELECT complete FROM intune_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(intune_complete);

    // 3. Jamf Pro with all test settings unset records `jamf_pro_runs.complete = true`.
    let fake_jamf = FakeJamfPro::start().await;
    fake_jamf.all_passing();
    let (_jamf_dir, jamf_secret) = secret_file();
    let jamf_config = jamf_pro::Config::fixture(&workspace, fake_jamf.origin.clone(), jamf_secret);
    let jamf_collected = jamf_pro::observe(
        &jamf_config,
        &Settings::defaults(FILEVAULT_PARAMETERS.parameters),
        &Settings::defaults(ANTIMALWARE_PARAMETERS.parameters),
        jamf_pro::deadline(),
    )
    .await;
    {
        let mut tx = pool.begin().await.unwrap();
        jamf_pro::store_run(
            &mut tx,
            &jamf_config,
            jamf_pro::Trigger::Scheduled,
            None,
            jamf_collected,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let jamf_complete: bool = sqlx::query_scalar(
        "SELECT complete FROM jamf_pro_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(jamf_complete);

    for provider in [Provider::Rippling, Provider::Intune, Provider::JamfPro] {
        let state = health::current(&mut pool.acquire().await.unwrap(), &workspace, provider)
            .await
            .unwrap();
        assert_eq!(state, HealthState::Verified, "{provider:?}");
    }
}
