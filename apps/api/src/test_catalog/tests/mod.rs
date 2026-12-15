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
    CatalogProblem, RuleVersion, SHIPPED, direct, ensure_shipped_valid, ensure_valid, find,
    parameter_input, parameters, replay_judges, replayable_rules, rule_of, rule_parameter_inputs,
    rule_parameters, validate,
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

mod catalog;
mod comments;
mod mappings;
mod owners;
mod settings;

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
