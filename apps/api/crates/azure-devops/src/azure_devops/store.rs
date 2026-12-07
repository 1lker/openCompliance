//! PostgreSQL persistence for Azure DevOps Services connections, repository selection and
//! "not covered" tracking, retrospective approvals for emergency pull requests, run history,
//! and lease/claim-fence coordination.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json};
use utoipa::ToSchema;

use super::{
    ConfiguredScopes, Failure, Trigger,
    auth::AuthKind,
    client::Repository,
    rules::{
        JudgedRepoCoverage, Receipt, RunCheckSummary, normalize_ref_name,
        pr_approval::RetrospectiveApproval,
    },
};
use crate::{
    access::Member,
    connector_contract::schedule::LEASE_SECONDS,
    people::{PersonRef, person_sql},
};

pub const EVENT_CONNECTED: &str = "azure_devops_connected";
pub const EVENT_DISCONNECTED: &str = "azure_devops_disconnected";
pub const EVENT_COLLECTED: &str = "azure_devops_collected";
pub const EVENT_SCHEDULE_CONFIGURED: &str = "azure_devops_schedule_configured";
pub const EVENT_REPOSITORY_DECIDED: &str = "azure_devops_repository_decided";
pub const EVENT_RETROSPECTIVE_APPROVED: &str = "azure_devops_retrospective_approved";

/// Stored Azure DevOps connection row. Sealed credential bytes never print.
#[derive(FromRow)]
pub struct StoredConnection {
    pub workspace_id: String,
    pub organization: String,
    pub auth_kind: String,
    pub tenant_id: Option<String>,
    pub client_id: Option<String>,
    pub sealed_secret: Option<Vec<u8>>,
    pub api_base_url: Option<String>,
    pub token_endpoint_url: Option<String>,
    pub auditing_policy_confirmed: Option<String>,
    pub interval_hours: Option<i32>,
    pub schedule_enabled: bool,
    pub next_due_at: Option<DateTime<Utc>>,
    pub lease_until: Option<DateTime<Utc>>,
    pub claim_fence: i64,
    pub disconnected_at: Option<DateTime<Utc>>,
    pub disconnected_by_member_id: Option<String>,
    pub connected_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub connected_by: Json<PersonRef>,
    pub running: bool,
}

impl std::fmt::Debug for StoredConnection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StoredConnection")
            .field("workspace_id", &self.workspace_id)
            .field("organization", &self.organization)
            .field("auth_kind", &self.auth_kind)
            .field("disconnected", &self.disconnected_at.is_some())
            .finish_non_exhaustive()
    }
}

impl StoredConnection {
    pub fn parsed_auth_kind(&self) -> Option<AuthKind> {
        AuthKind::parse(&self.auth_kind)
    }

    pub fn is_disconnected(&self) -> bool {
        self.disconnected_at.is_some()
    }
}

pub struct NewConnection<'a> {
    pub organization: &'a str,
    pub auth_kind: AuthKind,
    pub tenant_id: Option<&'a str>,
    pub client_id: Option<&'a str>,
    pub sealed_secret: Option<&'a [u8]>,
    pub api_base_url: Option<&'a str>,
    pub token_endpoint_url: Option<&'a str>,
    pub auditing_policy_confirmed: Option<&'a str>,
    pub interval_hours: Option<i32>,
    pub schedule_enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    pub workspace_id: String,
    pub claim_fence: i64,
    pub lease_until: DateTime<Utc>,
}

pub async fn connection(
    conn: &mut PgConnection,
    workspace: &str,
    lock: bool,
) -> Result<Option<StoredConnection>, sqlx::Error> {
    let query = format!(
        "SELECT c.workspace_id, c.organization, c.auth_kind, c.tenant_id, c.client_id,
                c.sealed_secret, c.api_base_url, c.token_endpoint_url,
                c.auditing_policy_confirmed, c.interval_hours, c.schedule_enabled,
                c.next_due_at, c.lease_until, c.claim_fence, c.disconnected_at,
                c.disconnected_by_member_id, c.connected_at, c.updated_at,
                COALESCE(c.lease_until > statement_timestamp(), false) AS running,
                {} AS connected_by
         FROM azure_devops_connections c
         WHERE c.workspace_id = $1 {}",
        person_sql!("c.workspace_id", "c.connected_by_member_id"),
        if lock { "FOR UPDATE" } else { "" }
    );
    sqlx::query_as::<_, StoredConnection>(&query)
        .bind(workspace)
        .fetch_optional(conn)
        .await
}

pub async fn connect(
    conn: &mut PgConnection,
    member: &Member,
    new: NewConnection<'_>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO azure_devops_connections
             (workspace_id, organization, auth_kind, tenant_id, client_id, sealed_secret,
              api_base_url, token_endpoint_url, auditing_policy_confirmed, interval_hours,
              schedule_enabled, next_due_at, disconnected_at, disconnected_by_member_id,
              connected_by_member_id, connected_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,
                 CASE WHEN $11 THEN statement_timestamp() ELSE NULL END,
                 NULL, NULL, $12, statement_timestamp(), statement_timestamp())
         ON CONFLICT (workspace_id) DO UPDATE SET
             organization = EXCLUDED.organization,
             auth_kind = EXCLUDED.auth_kind,
             tenant_id = EXCLUDED.tenant_id,
             client_id = EXCLUDED.client_id,
             sealed_secret = EXCLUDED.sealed_secret,
             api_base_url = EXCLUDED.api_base_url,
             token_endpoint_url = EXCLUDED.token_endpoint_url,
             auditing_policy_confirmed = EXCLUDED.auditing_policy_confirmed,
             interval_hours = EXCLUDED.interval_hours,
             schedule_enabled = EXCLUDED.schedule_enabled,
             next_due_at = EXCLUDED.next_due_at,
             lease_until = NULL,
             claim_fence = azure_devops_connections.claim_fence + 1,
             disconnected_at = NULL,
             disconnected_by_member_id = NULL,
             connected_by_member_id = EXCLUDED.connected_by_member_id,
             connected_at = statement_timestamp(),
             updated_at = statement_timestamp()",
    )
    .bind(&member.workspace_id)
    .bind(new.organization)
    .bind(new.auth_kind.as_str())
    .bind(new.tenant_id)
    .bind(new.client_id)
    .bind(new.sealed_secret)
    .bind(new.api_base_url)
    .bind(new.token_endpoint_url)
    .bind(new.auditing_policy_confirmed)
    .bind(new.interval_hours)
    .bind(new.schedule_enabled)
    .bind(&member.member_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Disconnects the workspace's Azure DevOps connection: wipes the sealed secret, disables
/// scheduled runs, releases any lease, bumps `claim_fence` so in-flight runs stop recording,
/// and preserves historical runs/checks.
pub async fn disconnect(conn: &mut PgConnection, member: &Member) -> Result<bool, sqlx::Error> {
    let result = sqlx::query(
        "UPDATE azure_devops_connections
         SET sealed_secret = NULL,
             schedule_enabled = false,
             next_due_at = NULL,
             lease_until = NULL,
             claim_fence = claim_fence + 1,
             disconnected_at = statement_timestamp(),
             disconnected_by_member_id = $2,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND disconnected_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

pub async fn configure_schedule(
    conn: &mut PgConnection,
    workspace: &str,
    interval_hours: i32,
    enabled: bool,
    auditing_policy_confirmed: Option<Option<&str>>,
) -> Result<bool, sqlx::Error> {
    let result = match auditing_policy_confirmed {
        Some(confirmed) => {
            sqlx::query(
                "UPDATE azure_devops_connections
                 SET interval_hours = $2,
                     schedule_enabled = $3,
                     auditing_policy_confirmed = $4,
                     next_due_at = CASE
                         WHEN NOT $3 THEN NULL
                         WHEN schedule_enabled AND next_due_at IS NOT NULL THEN
                             LEAST(next_due_at, statement_timestamp() + make_interval(hours => $2))
                         ELSE statement_timestamp()
                     END,
                     updated_at = statement_timestamp()
                 WHERE workspace_id = $1 AND disconnected_at IS NULL",
            )
            .bind(workspace)
            .bind(interval_hours)
            .bind(enabled)
            .bind(confirmed)
            .execute(conn)
            .await?
        }
        None => {
            sqlx::query(
                "UPDATE azure_devops_connections
                 SET interval_hours = $2,
                     schedule_enabled = $3,
                     next_due_at = CASE
                         WHEN NOT $3 THEN NULL
                         WHEN schedule_enabled AND next_due_at IS NOT NULL THEN
                             LEAST(next_due_at, statement_timestamp() + make_interval(hours => $2))
                         ELSE statement_timestamp()
                     END,
                     updated_at = statement_timestamp()
                 WHERE workspace_id = $1 AND disconnected_at IS NULL",
            )
            .bind(workspace)
            .bind(interval_hours)
            .bind(enabled)
            .execute(conn)
            .await?
        }
    };
    Ok(result.rows_affected() == 1)
}

/// Claims a manual run lease for `workspace` when connected and no other run holds the lease.
pub async fn claim_now(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    let row = sqlx::query_as::<_, (i64, DateTime<Utc>)>(
        "UPDATE azure_devops_connections
         SET lease_until = statement_timestamp() + make_interval(secs => $2)
         WHERE workspace_id = $1
           AND disconnected_at IS NULL
           AND (lease_until IS NULL OR lease_until <= statement_timestamp())
         RETURNING claim_fence, lease_until",
    )
    .bind(workspace)
    .bind(f64::from(LEASE_SECONDS))
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|(claim_fence, lease_until)| Claim {
        workspace_id: workspace.to_owned(),
        claim_fence,
        lease_until,
    }))
}

/// Claims due scheduled runs across all connected workspaces whose schedule is enabled.
pub async fn claim_due(conn: &mut PgConnection) -> Result<Vec<Claim>, sqlx::Error> {
    let rows = sqlx::query_as::<_, (String, i64, DateTime<Utc>)>(
        "UPDATE azure_devops_connections
         SET lease_until = statement_timestamp() + make_interval(secs => $1),
             next_due_at = statement_timestamp() + make_interval(hours => interval_hours)
         WHERE disconnected_at IS NULL
           AND schedule_enabled = true
           AND interval_hours IS NOT NULL
           AND (next_due_at IS NULL OR next_due_at <= statement_timestamp())
           AND (lease_until IS NULL OR lease_until <= statement_timestamp())
         RETURNING workspace_id, claim_fence, lease_until",
    )
    .bind(f64::from(LEASE_SECONDS))
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(workspace_id, claim_fence, lease_until)| Claim {
            workspace_id,
            claim_fence,
            lease_until,
        })
        .collect())
}

/// Locks the connection row and checks whether it is still connected under `claim_fence`.
pub async fn still_connected(
    conn: &mut PgConnection,
    workspace: &str,
    claim_fence: i64,
) -> Result<bool, sqlx::Error> {
    let row = sqlx::query_as::<_, (i64, bool)>(
        "SELECT claim_fence, disconnected_at IS NULL
         FROM azure_devops_connections
         WHERE workspace_id = $1 FOR UPDATE",
    )
    .bind(workspace)
    .fetch_optional(conn)
    .await?;
    Ok(matches!(row, Some((fence, true)) if fence == claim_fence))
}

pub async fn release_lease(conn: &mut PgConnection, claim: &Claim) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE azure_devops_connections
         SET lease_until = NULL
         WHERE workspace_id = $1 AND lease_until = $2",
    )
    .bind(&claim.workspace_id)
    .bind(claim.lease_until)
    .execute(conn)
    .await?;
    Ok(())
}

// =============================================================================
// Repository selection and "not covered" list (GitHub pattern)
// =============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AzureDevopsRepositoryDecision)]
pub enum RepositoryDecision {
    Selected,
    OutOfScope,
}

impl RepositoryDecision {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Selected => "selected",
            Self::OutOfScope => "out_of_scope",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "selected" => Some(Self::Selected),
            "out_of_scope" => Some(Self::OutOfScope),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureDevopsRepository)]
pub struct StoredRepository {
    pub repository_id: String,
    pub project_id: String,
    pub project_name: String,
    pub name: String,
    #[schema(required = true)]
    pub default_branch: Option<String>,
    #[schema(required = true)]
    pub production_branch: Option<String>,
    #[schema(required = true)]
    pub is_disabled: Option<bool>,
    #[schema(required = true)]
    pub is_fork: Option<bool>,
    #[schema(required = true)]
    pub is_in_maintenance: Option<bool>,
    #[schema(required = true)]
    pub web_url: Option<String>,
    pub accessible: bool,
    #[schema(required = true)]
    pub decision: Option<String>,
    #[schema(required = true)]
    pub decided_name: Option<String>,
    #[schema(required = true)]
    pub out_of_scope_reason: Option<String>,
    #[schema(required = true)]
    pub decided_at: Option<DateTime<Utc>>,
    pub last_seen_at: DateTime<Utc>,
}

impl StoredRepository {
    pub fn full_name(&self) -> String {
        format!("{}/{}", self.project_name, self.name)
    }

    pub fn parsed_decision(&self) -> Option<RepositoryDecision> {
        self.decision.as_deref().and_then(RepositoryDecision::parse)
    }

    pub fn effective_production_branch(&self) -> Option<String> {
        self.production_branch
            .as_deref()
            .and_then(normalize_ref_name)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AzureDevopsNotCoveredReason)]
pub enum NotCoveredReason {
    Undecided,
    NoLongerAccessible,
    Disabled,
    InMaintenance,
    Renamed,
    NoProductionBranch,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureDevopsNotCoveredRepository)]
pub struct NotCoveredRepository {
    pub repository_id: String,
    pub full_name: String,
    pub reasons: Vec<NotCoveredReason>,
}

/// Computes the "not covered" list matching GitHub's repository coverage pattern.
pub fn not_covered_repositories(repos: &[StoredRepository]) -> Vec<NotCoveredRepository> {
    let mut out = Vec::new();
    for repo in repos {
        let mut reasons = Vec::new();
        match repo.parsed_decision() {
            None => {
                if repo.accessible {
                    reasons.push(NotCoveredReason::Undecided);
                }
            }
            Some(RepositoryDecision::OutOfScope) => {}
            Some(RepositoryDecision::Selected) => {
                if !repo.accessible {
                    reasons.push(NotCoveredReason::NoLongerAccessible);
                }
                if repo.is_disabled == Some(true) {
                    reasons.push(NotCoveredReason::Disabled);
                }
                if repo.is_in_maintenance == Some(true) {
                    reasons.push(NotCoveredReason::InMaintenance);
                }
                if let Some(ref decided_name) = repo.decided_name
                    && !decided_name.eq_ignore_ascii_case(&repo.full_name())
                {
                    reasons.push(NotCoveredReason::Renamed);
                }
                if repo.effective_production_branch().is_none() {
                    reasons.push(NotCoveredReason::NoProductionBranch);
                }
            }
        }
        if !reasons.is_empty() {
            out.push(NotCoveredRepository {
                repository_id: repo.repository_id.clone(),
                full_name: repo.full_name(),
                reasons,
            });
        }
    }
    out.sort_by(|a, b| a.full_name.cmp(&b.full_name));
    out
}

/// Builds the judged repository coverage snapshot for `ado-in-scope-repositories-covered`.
pub fn repo_coverage_judged(
    repos: &[StoredRepository],
    listing_complete: bool,
) -> JudgedRepoCoverage {
    let mut total_listed: usize = 0;
    let mut selected_count: usize = 0;
    let mut out_of_scope_count: usize = 0;
    let mut missing_selected = Vec::new();
    let mut undecided = Vec::new();
    let mut disabled_selected = Vec::new();
    let mut in_maintenance_selected = Vec::new();
    let mut no_production_branch = Vec::new();

    for repo in repos {
        if repo.accessible {
            total_listed = total_listed.saturating_add(1);
        }
        match repo.parsed_decision() {
            Some(RepositoryDecision::Selected) => {
                selected_count = selected_count.saturating_add(1);
                if !repo.accessible {
                    missing_selected.push(repo.full_name());
                } else {
                    if repo.is_disabled == Some(true) {
                        disabled_selected.push(repo.full_name());
                    }
                    if repo.is_in_maintenance == Some(true) {
                        in_maintenance_selected.push(repo.full_name());
                    }
                    if repo.effective_production_branch().is_none() {
                        no_production_branch.push(repo.full_name());
                    }
                }
            }
            Some(RepositoryDecision::OutOfScope) => {
                if repo.accessible {
                    out_of_scope_count = out_of_scope_count.saturating_add(1);
                }
            }
            None => {
                if repo.accessible {
                    undecided.push(repo.full_name());
                }
            }
        }
    }

    missing_selected.sort();
    undecided.sort();
    disabled_selected.sort();
    in_maintenance_selected.sort();
    no_production_branch.sort();

    JudgedRepoCoverage {
        listing_complete,
        total_listed,
        selected_count,
        out_of_scope_count,
        missing_selected,
        undecided,
        disabled_selected,
        in_maintenance_selected,
        no_production_branch,
    }
}

/// Persists a complete listing of organisation repositories, marking missing previously-known
/// repositories as `accessible = false`.
pub async fn record_discovered_repositories(
    conn: &mut PgConnection,
    workspace: &str,
    listed: &[Repository],
) -> Result<(), sqlx::Error> {
    let ids: Vec<&str> = listed.iter().map(|r| r.id.as_str()).collect();
    for repo in listed {
        sqlx::query(
            "INSERT INTO azure_devops_repositories
                 (workspace_id, repository_id, project_id, project_name, name, default_branch,
                  is_disabled, is_fork, is_in_maintenance, web_url, accessible, last_seen_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, true, statement_timestamp())
             ON CONFLICT (workspace_id, repository_id) DO UPDATE SET
                 project_id = EXCLUDED.project_id,
                 project_name = EXCLUDED.project_name,
                 name = EXCLUDED.name,
                 default_branch = EXCLUDED.default_branch,
                 is_disabled = EXCLUDED.is_disabled,
                 is_fork = EXCLUDED.is_fork,
                 is_in_maintenance = EXCLUDED.is_in_maintenance,
                 web_url = EXCLUDED.web_url,
                 accessible = true,
                 last_seen_at = statement_timestamp()",
        )
        .bind(workspace)
        .bind(&repo.id)
        .bind(&repo.project_id)
        .bind(&repo.project_name)
        .bind(&repo.name)
        .bind(repo.default_branch.as_deref())
        .bind(repo.is_disabled)
        .bind(repo.is_fork)
        .bind(repo.is_in_maintenance)
        .bind(repo.web_url.as_deref())
        .execute(&mut *conn)
        .await?;
    }

    sqlx::query(
        "UPDATE azure_devops_repositories
         SET accessible = false
         WHERE workspace_id = $1 AND NOT (repository_id = ANY($2))",
    )
    .bind(workspace)
    .bind(&ids)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn list_repositories(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<StoredRepository>, sqlx::Error> {
    sqlx::query_as::<_, StoredRepository>(
        "SELECT repository_id, project_id, project_name, name, default_branch,
                production_branch, is_disabled, is_fork, is_in_maintenance, web_url,
                accessible, decision, decided_name, out_of_scope_reason, decided_at, last_seen_at
         FROM azure_devops_repositories
         WHERE workspace_id = $1
         ORDER BY project_name, name, repository_id",
    )
    .bind(workspace)
    .fetch_all(conn)
    .await
}

pub struct RepositoryDecisionUpdate<'a> {
    pub decision: RepositoryDecision,
    pub production_branch: Option<&'a str>,
    pub out_of_scope_reason: Option<&'a str>,
}

pub async fn decide_repository(
    conn: &mut PgConnection,
    member: &Member,
    repository_id: &str,
    update: RepositoryDecisionUpdate<'_>,
) -> Result<Option<StoredRepository>, sqlx::Error> {
    sqlx::query_as::<_, StoredRepository>(
        "UPDATE azure_devops_repositories
         SET decision = $3,
             decided_name = project_name || '/' || name,
             production_branch = CASE
                 WHEN $3 = 'selected' THEN COALESCE($4, production_branch, default_branch)
                 ELSE NULL
             END,
             out_of_scope_reason = CASE
                 WHEN $3 = 'out_of_scope' THEN $5
                 ELSE NULL
             END,
             decided_by_member_id = $6,
             decided_at = statement_timestamp()
         WHERE workspace_id = $1 AND repository_id = $2
         RETURNING repository_id, project_id, project_name, name, default_branch,
                   production_branch, is_disabled, is_fork, is_in_maintenance, web_url,
                   accessible, decision, decided_name, out_of_scope_reason, decided_at,
                   last_seen_at",
    )
    .bind(&member.workspace_id)
    .bind(repository_id)
    .bind(update.decision.as_str())
    .bind(update.production_branch)
    .bind(update.out_of_scope_reason)
    .bind(&member.member_id)
    .fetch_optional(conn)
    .await
}

// =============================================================================
// Retrospective approvals for emergency changes
// =============================================================================

pub async fn record_retrospective_approval(
    conn: &mut PgConnection,
    member: &Member,
    repository_id: &str,
    pull_request_id: i64,
    approver_ado_id: Option<&str>,
    approved_at: DateTime<Utc>,
    reason: &str,
) -> Result<RetrospectiveApproval, sqlx::Error> {
    sqlx::query(
        "INSERT INTO azure_devops_retrospective_approvals
             (workspace_id, repository_id, pull_request_id, approver_member_id,
              approver_ado_id, approved_at, reason)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (workspace_id, repository_id, pull_request_id) DO UPDATE SET
             approver_member_id = EXCLUDED.approver_member_id,
             approver_ado_id = EXCLUDED.approver_ado_id,
             approved_at = EXCLUDED.approved_at,
             reason = EXCLUDED.reason",
    )
    .bind(&member.workspace_id)
    .bind(repository_id)
    .bind(pull_request_id)
    .bind(&member.member_id)
    .bind(approver_ado_id)
    .bind(approved_at)
    .bind(reason)
    .execute(conn)
    .await?;

    Ok(RetrospectiveApproval {
        approver_member_id: member.member_id.clone(),
        approver_ado_id: approver_ado_id.map(str::to_owned),
        approved_at,
        reason: reason.to_owned(),
    })
}

pub async fn retrospective_approvals(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<BTreeMap<(String, i64), RetrospectiveApproval>, sqlx::Error> {
    let rows = sqlx::query_as::<
        _,
        (String, i64, String, Option<String>, DateTime<Utc>, String),
    >(
        "SELECT repository_id, pull_request_id, approver_member_id, approver_ado_id,
                approved_at, reason
         FROM azure_devops_retrospective_approvals
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_all(conn)
    .await?;

    Ok(rows
        .into_iter()
        .map(
            |(repo_id, pr_id, approver_member_id, approver_ado_id, approved_at, reason)| {
                (
                    (repo_id, pr_id),
                    RetrospectiveApproval {
                        approver_member_id,
                        approver_ado_id,
                        approved_at,
                        reason,
                    },
                )
            },
        )
        .collect())
}

// =============================================================================
// Runs & Activity Events & Coverage Scopes
// =============================================================================

#[derive(Debug, Serialize, FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureDevopsRun)]
pub struct StoredRun {
    pub id: i64,
    pub organization: String,
    pub trigger: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub complete: bool,
    #[schema(required = true)]
    pub failure: Option<String>,
    #[schema(value_type = Vec<RunCheckSummary>)]
    pub checks: Json<Vec<RunCheckSummary>>,
    #[schema(value_type = Receipt)]
    pub receipt: Json<Receipt>,
}

pub struct NewRun<'a> {
    pub organization: &'a str,
    pub trigger: Trigger,
    pub requested_by: Option<&'a str>,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub complete: bool,
    pub failure: Option<Failure>,
    pub checks: &'a [RunCheckSummary],
    pub receipt: &'a Receipt,
}

pub async fn record_run(
    conn: &mut PgConnection,
    workspace: &str,
    run: NewRun<'_>,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO azure_devops_runs
             (workspace_id, organization, trigger, requested_by_member_id, started_at,
              finished_at, complete, failure, checks, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         RETURNING id",
    )
    .bind(workspace)
    .bind(run.organization)
    .bind(run.trigger.as_str())
    .bind(run.requested_by)
    .bind(run.started_at)
    .bind(run.finished_at)
    .bind(run.complete)
    .bind(run.failure.map(Failure::as_str))
    .bind(Json(run.checks))
    .bind(Json(run.receipt))
    .fetch_one(conn)
    .await
}

pub async fn latest_run(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<Option<StoredRun>, sqlx::Error> {
    sqlx::query_as::<_, StoredRun>(
        "SELECT id, organization, trigger, started_at, finished_at, complete, failure,
                checks, receipt
         FROM azure_devops_runs
         WHERE workspace_id = $1
         ORDER BY id DESC
         LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(conn)
    .await
}

pub async fn record_activity(
    conn: &mut PgConnection,
    workspace: &str,
    member_id: &str,
    kind: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind) VALUES ($1, $2, $3)",
    )
    .bind(workspace)
    .bind(member_id)
    .bind(kind)
    .execute(conn)
    .await?;
    Ok(())
}

/// Returns the connected organisation, project, and selected repository scopes for workspace
/// coverage views (`views::connector_coverage`). Returns `None` when not connected or disconnected.
pub async fn configured_scopes(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<Option<ConfiguredScopes>, sqlx::Error> {
    let row = sqlx::query_as::<_, (String, Option<i32>, bool)>(
        "SELECT organization, interval_hours, schedule_enabled
         FROM azure_devops_connections
         WHERE workspace_id = $1 AND disconnected_at IS NULL",
    )
    .bind(workspace)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((organization, interval_hours, schedule_enabled)) = row else {
        return Ok(None);
    };
    let repos = list_repositories(conn, workspace).await?;
    let mut project_set = BTreeSet::new();
    let mut repo_scopes = Vec::new();
    for repo in repos {
        if repo.accessible {
            project_set.insert(repo.project_id.clone());
        }
        if repo.parsed_decision() == Some(RepositoryDecision::Selected) {
            repo_scopes.push(repo.repository_id);
        }
    }
    Ok(Some(ConfiguredScopes {
        org_scope: organization,
        project_scopes: project_set.into_iter().collect(),
        repo_scopes,
        interval_hours: schedule_enabled.then_some(interval_hours).flatten(),
    }))
}
