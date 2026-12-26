//! The approval example's connector results: synthetic health, runs and results for every
//! shipped test, so the example's Connectors, Tests and control pages show what each connector
//! does. No provider is called; every target is the synthetic account
//! [`connector_inventory::example::resources`] names, and every record says it is example data.

use std::error::Error;

use chrono::{DateTime, Duration, Utc};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};

use open_compliance_connectors::vendor_apps::{self, App, AppsRead};

use super::{WORKSPACE, roster};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, Observation, Outcome,
        Provider, Target, github,
        health::{self, HealthChange, HealthState},
        store,
    },
    connector_inventory::example,
    github_tests::rules::ORGANIZATION_RULES,
    test_catalog::{CatalogRule, SHIPPED},
};

/// What every example record names as its collector.
const COLLECTOR: &str = "open-compliance-example@1";
/// Where every example observation says it came from.
const SOURCE: &str = "Example data";
/// The repository ID the example's GitHub schedule says it reads.
const GITHUB_REPOSITORY: i64 = 700_000_001;
/// Runs recorded per rule, one a day, the latest today.
const RUNS: i64 = 3;
/// Days after which a public example's results are read again. A pass counts for 8 days, so this
/// leaves the example a few days without a restart before its passes stop counting.
const RENEW_AFTER_DAYS: i64 = 3;

/// The example's connector results are complete once any connector health is recorded.
pub(super) async fn seeded(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM connector_health_events WHERE workspace_id = $1)",
    )
    .bind(WORKSPACE)
    .fetch_one(pool)
    .await
}

/// A stable number per rule, so the same rules pass, fail or read partly on every example.
fn spread(rule_id: &str) -> u64 {
    let digest = Sha256::digest(rule_id.as_bytes());
    u64::from_be_bytes(digest[..8].try_into().unwrap_or([0; 8]))
}

/// The example's verdict on a rule's latest run: most pass, a few fail, a few could not read
/// everything. An earlier run of some passing rules failed, so their history shows a fix.
fn outcome(rule_id: &str, run: i64) -> (Outcome, Coverage) {
    // The resource API never exposes the storage representation of Secrets.
    if rule_id == "kubernetes.secrets-encryption" {
        return (
            Outcome::InsufficientEvidence,
            Coverage::complete().and(false, CoverageReason::SourceUnavailable),
        );
    }
    // The same reason as the connector's health, so its page tells one story.
    let read_partly = if rule_id.starts_with("kandji") {
        CoverageReason::MissingPermission
    } else {
        CoverageReason::RateLimit
    };
    let spread = spread(rule_id);
    let latest = run == RUNS - 1;
    if spread.is_multiple_of(11) {
        (Outcome::Failed, Coverage::complete())
    } else if spread % 17 == 3 {
        (
            Outcome::InsufficientEvidence,
            Coverage::complete().and(true, read_partly),
        )
    } else if !latest && spread % 5 == 1 {
        (Outcome::Failed, Coverage::complete())
    } else {
        (Outcome::Passed, Coverage::complete())
    }
}

/// The rule the example gives an owner, so a task opened for a failing test shows: the AWS
/// administrators' MFA test when it fails in the example, otherwise the first failing rule
/// outside GitHub, whose checks keep their own tasks.
pub(super) fn failing_rule() -> Option<&'static str> {
    const PREFERRED: &str = "aws-iam-admin-users-mfa";
    let failing = |rule: &&CatalogRule| {
        !rule.scheduled()
            && rule.provider() != Provider::Github
            && outcome(rule.rule.id, RUNS - 1).0 == Outcome::Failed
    };
    let rules = || SHIPPED.iter().filter(failing);
    rules()
        .find(|rule| rule.rule.id == PREFERRED)
        .or_else(|| rules().next())
        .map(|rule| rule.rule.id)
}

/// Health per provider: a few connectors show the states an operator has to act on.
fn health_of(provider: Provider) -> HealthChange {
    match provider {
        Provider::Snowflake => HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::RateLimit),
        },
        Provider::Kandji => HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::MissingPermission),
        },
        _ => HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    }
}

fn result(rule: &CatalogRule, run: i64, now: DateTime<Utc>) -> CheckResult {
    let offset = i64::try_from(spread(rule.rule.id) % 300).unwrap_or(0);
    let finished_at = now - Duration::days(RUNS - 1 - run) - Duration::minutes(20 + offset);
    let started_at = finished_at - Duration::seconds(40 + offset % 60);
    let (evaluated, coverage) = outcome(rule.rule.id, run);
    recorded(rule, (started_at, finished_at), evaluated, coverage, None)
}

/// One synthetic run of a rule, with what it found when the example says more than the verdict.
fn recorded(
    rule: &CatalogRule,
    (started_at, finished_at): (DateTime<Utc>, DateTime<Utc>),
    evaluated: Outcome,
    coverage: Coverage,
    found: Option<&str>,
) -> CheckResult {
    let provider = rule.provider();
    let target_name = example::resources(provider)
        .into_iter()
        .next()
        .unwrap_or_else(|| SOURCE.to_owned());
    // Results of an email domain or a website name it, and its page lists them under that name.
    let target = Target {
        id: if matches!(provider, Provider::EmailDomain | Provider::Websites) {
            target_name.clone()
        } else {
            format!("example:{}", provider.as_str())
        },
        name: target_name.clone(),
    };
    let version = rule.versions.first();
    let verdict = match evaluated {
        Outcome::Passed => version.map(|version| version.passes_when),
        Outcome::Failed => version.map(|version| version.fails_when),
        Outcome::InsufficientEvidence | Outcome::NotApplicable => {
            version.map(|version| version.insufficient_when)
        }
    }
    .unwrap_or(rule.rule.statement);
    let mut observations = vec![
        Observation {
            key: "example-scope".to_owned(),
            label: "Read".to_owned(),
            detail: format!(
                "{}. Example account: {target_name}. Synthetic data: no real account was read.",
                rule.resource_scope.trim_end_matches('.')
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        },
        Observation {
            key: "example-verdict".to_owned(),
            label: "Result".to_owned(),
            detail: verdict.to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        },
    ];
    if let Some(found) = found {
        observations.push(Observation {
            key: "example-found".to_owned(),
            label: "Found".to_owned(),
            detail: found.to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }
    let result = CheckResult::new(
        Collection {
            rule: rule.rule,
            target: target.clone(),
            run: CollectionRun {
                requested_scope: vec![target.id],
                window_from: None,
                as_of: finished_at,
                collector_version: COLLECTOR,
                started_at,
                finished_at,
            },
            coverage,
        },
        evaluated,
        observations,
        format!("Example run on synthetic data. {}", rule.rule.statement),
    );
    if rule.rule.id == "aws-iam-admin-users-mfa" && evaluated == Outcome::Failed {
        let administrators = ["alex", "priya"];
        return result.with_finding(crate::connector_contract::CheckFinding::new(
            crate::connector_contract::FindingUnit::Administrator,
            administrators.len(),
            &[administrators[0].to_owned()],
        ));
    }
    if evaluated == Outcome::Failed {
        let names: &[&str] = match rule.rule.id {
            "aws-documentdb-cluster-encrypted-at-rest" => &["orders-db", "archive-db"],
            "aws-lambda-function-url-auth" => &["publish-invoice"],
            "aws-cloudwatch-log-group-protection" => &["/example/trail", "/example/flows"],
            "aws-bedrockagentcore-gateway-authorizer" => &["tools-gateway"],
            _ => &[],
        };
        let resources = names
            .iter()
            .map(|name| crate::connector_contract::FailingResource::new(*name, *name))
            .collect::<Vec<_>>();
        if let Some(finding) = crate::connector_contract::CheckFinding::resources(&resources) {
            return result.with_finding(finding);
        }
    }
    result
}

/// Records one run of a rule and, for a rule about the GitHub organization, the installation that
/// read it.
async fn record_run(
    connection: &mut PgConnection,
    rule: &CatalogRule,
    run: i64,
    now: DateTime<Utc>,
) -> Result<(), Box<dyn Error>> {
    let check_id = store::record(connection, WORKSPACE, &result(rule, run, now)).await?;
    if ORGANIZATION_RULES
        .iter()
        .any(|organization| organization.id == rule.rule.id)
    {
        sqlx::query(
            "INSERT INTO github_organization_reads (workspace_id, check_id, installation_id)
             VALUES ($1, $2, $3::text::numeric) ON CONFLICT DO NOTHING",
        )
        .bind(WORKSPACE)
        .bind(&check_id)
        .bind(example::GITHUB_INSTALLATION.to_string())
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}

/// The apps the example's Okta org lists, which Vendors suggests.
fn okta_apps() -> AppsRead {
    AppsRead::Read(
        ["Figma", "Zoom", "DocuSign", "Slack", "Northwind Travel"]
            .map(|name| App {
                name: name.to_owned(),
                is_custom: false,
            })
            .into(),
    )
}

/// The apps people of the example sign in to with Google, which Vendors suggests.
fn google_apps() -> AppsRead {
    AppsRead::Read(
        ["Zoom", "Miro"]
            .map(|name| App {
                name: name.to_owned(),
                is_custom: true,
            })
            .into(),
    )
}

/// Records each connector's health and, for every shipped rule but the scheduled GitHub change
/// approval, three daily runs. The scheduled rule gets one run of the example's GitHub schedule
/// that reads the bundled pull requests. Health goes last: it marks the part done.
pub(super) async fn seed(pool: &PgPool) -> Result<(), Box<dyn Error>> {
    let now = Utc::now();
    let mut connection = pool.acquire().await?;
    for rule in SHIPPED {
        if rule.scheduled() {
            continue;
        }
        for run in 0..RUNS {
            record_run(&mut connection, rule, run, now).await?;
        }
    }
    github_schedule(&mut connection, now).await?;
    email_domain(&mut connection, now).await?;
    website(&mut connection, now).await?;
    vendor_apps::record(&mut connection, WORKSPACE, Provider::Okta, &okta_apps()).await?;
    vendor_apps::record(
        &mut connection,
        WORKSPACE,
        Provider::Entra,
        &AppsRead::NotGranted,
    )
    .await?;
    vendor_apps::record(
        &mut connection,
        WORKSPACE,
        Provider::GoogleWorkspace,
        &google_apps(),
    )
    .await?;
    for provider in example::PROVIDERS {
        health::record(&mut connection, WORKSPACE, provider, health_of(provider)).await?;
    }
    Ok(())
}

/// The Google Workspace tests whose newest run fails, with what it found. Both failures have one
/// cause: a group of accounts outside the 2-Step Verification policy. Neither rule has a failed run
/// in [`outcome`], so a failed one means these were recorded.
const GOOGLE_FAILURES: [(&str, &str); 2] = [
    (
        "google-workspace.2sv-enforced-policy",
        "2-Step Verification is not enforced for the organizational unit Contractors.",
    ),
    (
        "google-workspace.all-users-2sv",
        "1 of 3 active users is not enrolled in 2-Step Verification: aiko.tanabe@example.com, in the \
         organizational unit Contractors.",
    ),
];

/// The Google Workspace failures are complete once the last of them is recorded.
pub(super) async fn google_failures_seeded(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM connector_check_records record
             JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
             WHERE record.workspace_id = $1 AND record.rule_id = $2 AND checks.status = 'failed')",
    )
    .bind(WORKSPACE)
    .bind(GOOGLE_FAILURES[GOOGLE_FAILURES.len() - 1].0)
    .fetch_one(pool)
    .await
}

/// Records one more run of each of the [`GOOGLE_FAILURES`], newer than every earlier one.
pub(super) async fn seed_google_failures(pool: &PgPool) -> Result<(), Box<dyn Error>> {
    let mut connection = pool.acquire().await?;
    let finished_at = Utc::now() - Duration::minutes(5);
    let run = (finished_at - Duration::seconds(45), finished_at);
    for (rule_id, found) in GOOGLE_FAILURES {
        let rule = SHIPPED
            .iter()
            .find(|rule| rule.rule.id == rule_id)
            .ok_or_else(|| std::io::Error::other("a Google Workspace test is not shipped"))?;
        let failed = recorded(
            rule,
            run,
            Outcome::Failed,
            Coverage::complete(),
            Some(found),
        );
        store::record(&mut connection, WORKSPACE, &failed).await?;
    }
    Ok(())
}

/// Records today's run of every rule [`seed`] records, with the verdict its latest run had, when the
/// newest of them is over [`RENEW_AFTER_DAYS`] old. The Google Workspace failures go last, so they
/// stay the newest.
pub(super) async fn renew(pool: &PgPool) -> Result<(), Box<dyn Error>> {
    let now = Utc::now();
    let failures = GOOGLE_FAILURES.map(|(rule_id, _)| rule_id);
    let renewed: Vec<&CatalogRule> = SHIPPED
        .iter()
        .filter(|rule| !rule.scheduled() && !failures.contains(&rule.rule.id))
        .collect();
    // Only the runs the example wrote itself count: its imported scan records findings under the
    // rules they match, with the scan's own date.
    let rule_ids: Vec<&str> = renewed.iter().map(|rule| rule.rule.id).collect();
    let mut connection = pool.acquire().await?;
    let aged: Option<bool> = sqlx::query_scalar(
        "SELECT max(checks.checked_at) < $3
         FROM connector_check_records record
         JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
         WHERE record.workspace_id = $1 AND record.rule_id = ANY($2)
           AND record.record #>> '{run,collectorVersion}' = $4",
    )
    .bind(WORKSPACE)
    .bind(rule_ids)
    .bind(now - Duration::days(RENEW_AFTER_DAYS))
    .bind(COLLECTOR)
    .fetch_one(&mut *connection)
    .await?;
    if aged != Some(true) {
        return Ok(());
    }
    for rule in renewed {
        record_run(&mut connection, rule, RUNS - 1, now).await?;
    }
    drop(connection);
    seed_google_failures(pool).await
}

/// The example's one email domain, listed and read once a day like the other connectors, so the
/// Email domains page shows it with its results.
async fn email_domain(
    connection: &mut PgConnection,
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let Some(domain) = example::resources(Provider::EmailDomain).into_iter().next() else {
        return Ok(());
    };
    let checked_at: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT max(checks.checked_at)
         FROM connector_check_records record
         JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
         WHERE record.workspace_id = $1 AND record.provider = $2",
    )
    .bind(WORKSPACE)
    .bind(Provider::EmailDomain.as_str())
    .fetch_one(&mut *connection)
    .await?;
    let checked_at = checked_at.unwrap_or(now);
    let inserted = sqlx::query(
        "INSERT INTO email_domains
             (workspace_id, name, sends_mail, selectors, dnssec, last_checked_at, added_by_member_id, added_at)
         VALUES ($1, $2, true, ARRAY['google'], 'validated', $3, $4, $5)
         ON CONFLICT DO NOTHING",
    )
    .bind(WORKSPACE)
    .bind(&domain)
    .bind(checked_at)
    .bind(roster::OPERATOR)
    .bind(now - Duration::days(30))
    .execute(&mut *connection)
    .await?
    .rows_affected();
    if inserted == 1 {
        sqlx::query(
            "INSERT INTO email_domain_runs (workspace_id, trigger, started_at, finished_at, complete, domains)
             VALUES ($1, 'scheduled', $2, $3, true, 1)",
        )
        .bind(WORKSPACE)
        .bind(checked_at - Duration::seconds(20))
        .bind(checked_at)
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}

/// The example's one website, listed and read once a day in the same way.
async fn website(connection: &mut PgConnection, now: DateTime<Utc>) -> Result<(), sqlx::Error> {
    let Some(name) = example::resources(Provider::Websites).into_iter().next() else {
        return Ok(());
    };
    let checked_at: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT max(checks.checked_at)
         FROM connector_check_records record
         JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
         WHERE record.workspace_id = $1 AND record.provider = $2",
    )
    .bind(WORKSPACE)
    .bind(Provider::Websites.as_str())
    .fetch_one(&mut *connection)
    .await?;
    let checked_at = checked_at.unwrap_or(now);
    let inserted = sqlx::query(
        "INSERT INTO websites (workspace_id, name, last_checked_at, added_by_member_id, added_at)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT DO NOTHING",
    )
    .bind(WORKSPACE)
    .bind(&name)
    .bind(checked_at)
    .bind(roster::OPERATOR)
    .bind(now - Duration::days(30))
    .execute(&mut *connection)
    .await?
    .rows_affected();
    if inserted == 1 {
        sqlx::query(
            "INSERT INTO website_runs (workspace_id, trigger, started_at, finished_at, complete, websites)
             VALUES ($1, 'scheduled', $2, $3, true, 1)",
        )
        .bind(WORKSPACE)
        .bind(checked_at - Duration::seconds(20))
        .bind(checked_at)
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}

/// One run of the example's GitHub schedule over the bundled pull requests, failed when any of
/// them failed. The schedule stays off, so nothing ever runs it.
async fn github_schedule(
    connection: &mut PgConnection,
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let checks: Vec<(String, String)> = sqlx::query_as(
        "SELECT record.check_id, checks.status::text
         FROM connector_check_records record
         JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
         WHERE record.workspace_id = $1 AND record.rule_id = $2",
    )
    .bind(WORKSPACE)
    .bind(github::RULE.id)
    .fetch_all(&mut *connection)
    .await?;
    if checks.is_empty() {
        return Ok(());
    }
    let outcome = ["failed", "insufficient_evidence", "not_applicable"]
        .into_iter()
        .find(|status| checks.iter().any(|(_, stored)| stored == status))
        .unwrap_or("passed");
    // Due a moment ago, so the example's change approval population covers the period up to now.
    let due_at = now - Duration::seconds(40);
    sqlx::query(
        "INSERT INTO github_check_schedules
             (workspace_id, installation_id, repository_id, start_at, interval_hours, enabled, next_due_at)
         VALUES ($1, $2::text::numeric, $3, $4, $5, false, $6)
         ON CONFLICT (workspace_id) DO NOTHING",
    )
    .bind(WORKSPACE)
    .bind(example::GITHUB_INSTALLATION.to_string())
    .bind(GITHUB_REPOSITORY)
    .bind(now - Duration::days(30))
    .bind(example::INTERVAL_HOURS)
    .bind(due_at + Duration::hours(i64::from(example::INTERVAL_HOURS)))
    .execute(&mut *connection)
    .await?;
    let inserted = sqlx::query(
        "INSERT INTO github_scheduled_check_runs
             (workspace_id, id, installation_id, repository_id, due_at, window_from, recorded_at,
              rule_version, outcome, complete, reason)
         VALUES ($1, 1, $2::text::numeric, $3, $4, $5, $6, $7, $8::text::check_status, true, NULL)
         ON CONFLICT DO NOTHING",
    )
    .bind(WORKSPACE)
    .bind(example::GITHUB_INSTALLATION.to_string())
    .bind(GITHUB_REPOSITORY)
    .bind(due_at)
    .bind(due_at - Duration::days(30))
    .bind(due_at + Duration::seconds(20))
    .bind(github::RULE.version)
    .bind(outcome)
    .execute(&mut *connection)
    .await?
    .rows_affected();
    if inserted == 1 {
        for (check_id, _) in &checks {
            sqlx::query(
                "INSERT INTO github_scheduled_check_run_checks (workspace_id, run_id, check_id)
                 VALUES ($1, 1, $2) ON CONFLICT DO NOTHING",
            )
            .bind(WORKSPACE)
            .bind(check_id)
            .execute(&mut *connection)
            .await?;
        }
    }
    Ok(())
}
