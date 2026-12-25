//! PostgreSQL persistence for Azure DevOps Services connections, discovered projects and
//! repositories with "not covered" tracking, per-repository PR collection checkpoints and
//! carried-forward open emergency PRs, server-timestamped retrospective approvals, run history,
//! and lease/claim-fence coordination.

use std::collections::{BTreeMap, btree_map::Entry};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json};
use utoipa::ToSchema;

use super::{
    Failure, Trigger,
    auth::{AuthKind, valid_email, valid_guid},
    client::{Project, Repository},
    rules::{
        JudgedRepoCoverage, Receipt, RepoCoverageDetails, RunCheckSummary, normalize_ref_name,
        pr_approval::{ObservedPullRequest, RetrospectiveApproval},
    },
};
use crate::{
    access::Member,
    connector_contract::{Provider, schedule::LEASE_SECONDS},
    connector_inventory,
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
    sqlx::query_as::<_, StoredConnection>(sqlx::AssertSqlSafe(&query[..]))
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
pub async fn disconnect(
    conn: &mut PgConnection,
    workspace: &str,
    member_id: &str,
) -> Result<bool, sqlx::Error> {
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
    .bind(workspace)
    .bind(member_id)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Purges organisation-scoped operational tables when a disconnected workspace reconnects to a
/// different Azure DevOps organisation, while preserving historical `checks` and
/// `azure_devops_runs`.
///
/// Follows the canonical evidence-retention lock order documented in
/// `audit::evidence_retention::engine`: deletes `azure_devops_identities` (`PR.4`) before
/// `azure_devops_pr_authors` (`PR.5`), locking each table's rows `FOR UPDATE` in ascending
/// `COLLATE "C"` primary-key order before deleting.
pub async fn purge_org_data(conn: &mut PgConnection, workspace: &str) -> Result<(), sqlx::Error> {
    for table in [
        "azure_devops_open_emergency_prs",
        "azure_devops_pr_checkpoints",
    ] {
        let sql = format!("DELETE FROM {table} WHERE workspace_id = $1");
        sqlx::query(sqlx::AssertSqlSafe(&sql[..]))
            .bind(workspace)
            .execute(&mut *conn)
            .await?;
    }
    sqlx::query(
        "WITH doomed AS MATERIALIZED (
             SELECT identity_key
             FROM azure_devops_identities
             WHERE workspace_id = $1
             ORDER BY identity_key COLLATE \"C\" ASC
             FOR UPDATE
         )
         DELETE FROM azure_devops_identities t
         USING doomed
         WHERE t.workspace_id = $1 AND t.identity_key = doomed.identity_key",
    )
    .bind(workspace)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "WITH doomed AS MATERIALIZED (
             SELECT repository_id, pull_request_id
             FROM azure_devops_pr_authors
             WHERE workspace_id = $1
             ORDER BY repository_id COLLATE \"C\" ASC, pull_request_id ASC
             FOR UPDATE
         )
         DELETE FROM azure_devops_pr_authors t
         USING doomed
         WHERE t.workspace_id = $1
           AND t.repository_id = doomed.repository_id
           AND t.pull_request_id = doomed.pull_request_id",
    )
    .bind(workspace)
    .execute(&mut *conn)
    .await?;
    for table in [
        "azure_devops_retrospective_approvals",
        "azure_devops_repositories",
        "azure_devops_projects",
    ] {
        let sql = format!("DELETE FROM {table} WHERE workspace_id = $1");
        sqlx::query(sqlx::AssertSqlSafe(&sql[..]))
            .bind(workspace)
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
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

/// Claims a manual run lease for `workspace` when connected (including inventory state) and no
/// other run holds the lease, bumping `claim_fence` so any earlier expired run cannot commit.
pub async fn claim_now(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    let row = sqlx::query_as::<_, (i64, DateTime<Utc>)>(
        "UPDATE azure_devops_connections
         SET lease_until = statement_timestamp() + make_interval(secs => $2),
             next_due_at = CASE WHEN schedule_enabled AND next_due_at <= statement_timestamp()
                 THEN statement_timestamp() + make_interval(hours => interval_hours)
                 ELSE next_due_at END,
             claim_fence = claim_fence + 1
         WHERE workspace_id = $1
           AND disconnected_at IS NULL
           AND NOT EXISTS (
               SELECT 1 FROM connector_inventory ci
               WHERE ci.workspace_id = azure_devops_connections.workspace_id
                 AND ci.provider = 'azure_devops'
                 AND ci.disconnected_at IS NOT NULL
           )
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

/// Claims a due scheduled run for `workspace` when connected (including inventory state) and
/// scheduled, bumping `claim_fence` so expired runs cannot commit over newer claims.
/// Callers must pass a transaction so the `FOR SHARE` lock from `is_paused_held` serializes
/// cleanly with installation-identity pause transitions.
pub async fn claim_due(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    if open_compliance_core::installation_identity::is_paused_held(&mut *conn).await? {
        return Ok(None);
    }
    // Canonical lock order (325-56): hold `connector_inventory` FOR SHARE before locking
    // `azure_devops_connections` FOR UPDATE.
    if connector_inventory::disconnected_held(&mut *conn, workspace, Provider::AzureDevops).await? {
        return Ok(None);
    }
    let row = sqlx::query_as::<_, (String, i64, DateTime<Utc>)>(
        "UPDATE azure_devops_connections
         SET lease_until = statement_timestamp() + make_interval(secs => $2),
             claim_fence = claim_fence + 1,
             next_due_at = statement_timestamp() + make_interval(hours => interval_hours)
         WHERE workspace_id = $1
           AND disconnected_at IS NULL
           AND NOT EXISTS (
               SELECT 1 FROM connector_inventory ci
               WHERE ci.workspace_id = azure_devops_connections.workspace_id
                 AND ci.provider = 'azure_devops'
                 AND ci.disconnected_at IS NOT NULL
           )
           AND schedule_enabled = true
           AND interval_hours IS NOT NULL
           AND (next_due_at IS NULL OR next_due_at <= statement_timestamp())
           AND (lease_until IS NULL OR lease_until <= statement_timestamp())
         RETURNING workspace_id, claim_fence, lease_until",
    )
    .bind(workspace)
    .bind(f64::from(LEASE_SECONDS))
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|(workspace_id, claim_fence, lease_until)| Claim {
        workspace_id,
        claim_fence,
        lease_until,
    }))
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
         WHERE workspace_id = $1 AND claim_fence = $2 AND lease_until = $3",
    )
    .bind(&claim.workspace_id)
    .bind(claim.claim_fence)
    .bind(claim.lease_until)
    .execute(conn)
    .await?;
    Ok(())
}

// =============================================================================
// Discovered projects (including repo-less projects)
// =============================================================================

/// Persists a complete listing of well-formed Azure DevOps projects, marking missing
/// previously-known projects as `accessible = false`.
pub(crate) async fn record_discovered_projects(
    conn: &mut PgConnection,
    workspace: &str,
    listed: &[Project],
) -> Result<(), sqlx::Error> {
    let ids: Vec<&str> = listed.iter().map(|p| p.id.as_str()).collect();
    for project in listed {
        sqlx::query(
            "INSERT INTO azure_devops_projects
                 (workspace_id, project_id, name, visibility, state, accessible, last_seen_at)
             VALUES ($1, $2, $3, $4, $5, true, statement_timestamp())
             ON CONFLICT (workspace_id, project_id) DO UPDATE SET
                 name = EXCLUDED.name,
                 visibility = EXCLUDED.visibility,
                 state = EXCLUDED.state,
                 accessible = true,
                 last_seen_at = statement_timestamp()",
        )
        .bind(workspace)
        .bind(&project.id)
        .bind(&project.name)
        .bind(project.visibility.as_deref())
        .bind(project.state.as_deref())
        .execute(&mut *conn)
        .await?;
    }

    sqlx::query(
        "UPDATE azure_devops_projects
         SET accessible = false
         WHERE workspace_id = $1 AND NOT (project_id = ANY($2))",
    )
    .bind(workspace)
    .bind(&ids)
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
pub(crate) fn not_covered_repositories(repos: &[StoredRepository]) -> Vec<NotCoveredRepository> {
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

/// Builds the compact judged repository coverage snapshot and named observation details for
/// `ado-in-scope-repositories-covered`.
pub(crate) fn repo_coverage_judged(
    repos: &[StoredRepository],
    listing_complete: bool,
) -> (JudgedRepoCoverage, RepoCoverageDetails) {
    let mut total_listed: usize = 0;
    let mut selected_count: usize = 0;
    let mut out_of_scope_count: usize = 0;
    let mut details = RepoCoverageDetails::default();

    for repo in repos {
        if repo.accessible {
            total_listed = total_listed.saturating_add(1);
        }
        match repo.parsed_decision() {
            Some(RepositoryDecision::Selected) => {
                selected_count = selected_count.saturating_add(1);
                if !repo.accessible {
                    details.missing_selected.push(repo.full_name());
                    details
                        .failures
                        .push((repo.repository_id.clone(), repo.full_name()));
                } else {
                    if repo.is_disabled == Some(true) {
                        details.disabled_selected.push(repo.full_name());
                        details
                            .failures
                            .push((repo.repository_id.clone(), repo.full_name()));
                    }
                    if repo.is_in_maintenance == Some(true) {
                        details.in_maintenance_selected.push(repo.full_name());
                        details
                            .failures
                            .push((repo.repository_id.clone(), repo.full_name()));
                    }
                    if repo.effective_production_branch().is_none() {
                        details.no_production_branch.push(repo.full_name());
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
                    details.undecided.push(repo.full_name());
                    details
                        .failures
                        .push((repo.repository_id.clone(), repo.full_name()));
                }
            }
        }
    }

    details.missing_selected.sort();
    details.undecided.sort();
    details.disabled_selected.sort();
    details.in_maintenance_selected.sort();
    details.no_production_branch.sort();

    let judged = JudgedRepoCoverage {
        listing_complete,
        total_listed,
        selected_count,
        out_of_scope_count,
        missing_selected_count: details.missing_selected.len(),
        undecided_count: details.undecided.len(),
        disabled_selected_count: details.disabled_selected.len(),
        in_maintenance_selected_count: details.in_maintenance_selected.len(),
        no_production_branch_count: details.no_production_branch.len(),
    };
    (judged, details)
}

/// Persists a complete listing of organisation repositories, marking missing previously-known
/// repositories as `accessible = false`.
pub(crate) async fn record_discovered_repositories(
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

/// Reads all workspace repositories while holding `FOR SHARE` row locks in deterministic
/// `repository_id` order so Step 3 serializes cleanly with `decide_repository` (`FOR UPDATE`).
pub(crate) async fn list_repositories_locked(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<StoredRepository>, sqlx::Error> {
    let mut repos = sqlx::query_as::<_, StoredRepository>(
        "SELECT repository_id, project_id, project_name, name, default_branch,
                production_branch, is_disabled, is_fork, is_in_maintenance, web_url,
                accessible, decision, decided_name, out_of_scope_reason, decided_at, last_seen_at
         FROM azure_devops_repositories
         WHERE workspace_id = $1
         ORDER BY repository_id
         FOR SHARE",
    )
    .bind(workspace)
    .fetch_all(conn)
    .await?;
    repos.sort_by(|a, b| {
        a.project_name
            .cmp(&b.project_name)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.repository_id.cmp(&b.repository_id))
    });
    Ok(repos)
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
    let previous_branch: Option<Option<String>> = sqlx::query_scalar(
        "SELECT production_branch
         FROM azure_devops_repositories
         WHERE workspace_id = $1 AND repository_id = $2
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(repository_id)
    .fetch_optional(&mut *conn)
    .await?;

    let updated = sqlx::query_as::<_, StoredRepository>(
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
    .fetch_optional(&mut *conn)
    .await?;

    if let Some(ref repo) = updated {
        let old_branch = previous_branch
            .flatten()
            .as_deref()
            .and_then(normalize_ref_name);
        let new_branch = repo.effective_production_branch();
        if update.decision == RepositoryDecision::OutOfScope || old_branch != new_branch {
            sqlx::query(
                "DELETE FROM azure_devops_pr_checkpoints
                 WHERE workspace_id = $1 AND repository_id = $2",
            )
            .bind(&member.workspace_id)
            .bind(repository_id)
            .execute(&mut *conn)
            .await?;
            sqlx::query(
                "DELETE FROM azure_devops_open_emergency_prs
                 WHERE workspace_id = $1 AND repository_id = $2",
            )
            .bind(&member.workspace_id)
            .bind(repository_id)
            .execute(&mut *conn)
            .await?;
        }
    }

    Ok(updated)
}

// =============================================================================
// Per-repository PR collection checkpoints & open emergency PR carry-forward
// =============================================================================

pub async fn pr_checkpoints(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<BTreeMap<String, (String, DateTime<Utc>)>, sqlx::Error> {
    let rows = sqlx::query_as::<_, (String, String, DateTime<Utc>)>(
        "SELECT repository_id, production_branch, checkpoint
         FROM azure_devops_pr_checkpoints
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(repo_id, branch, checkpoint)| (repo_id, (branch, checkpoint)))
        .collect())
}

pub async fn advance_pr_checkpoint(
    conn: &mut PgConnection,
    workspace: &str,
    repository_id: &str,
    production_branch: &str,
    checkpoint: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO azure_devops_pr_checkpoints
             (workspace_id, repository_id, production_branch, checkpoint, updated_at)
         VALUES ($1, $2, $3, $4, statement_timestamp())
         ON CONFLICT (workspace_id, repository_id) DO UPDATE SET
             production_branch = EXCLUDED.production_branch,
             checkpoint = CASE
                 WHEN azure_devops_pr_checkpoints.production_branch = EXCLUDED.production_branch
                     THEN GREATEST(azure_devops_pr_checkpoints.checkpoint, EXCLUDED.checkpoint)
                 ELSE EXCLUDED.checkpoint
             END,
             updated_at = statement_timestamp()",
    )
    .bind(workspace)
    .bind(repository_id)
    .bind(production_branch)
    .bind(checkpoint)
    .execute(conn)
    .await?;
    Ok(())
}

pub(crate) async fn open_emergency_prs(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<BTreeMap<String, Vec<ObservedPullRequest>>, sqlx::Error> {
    let rows = sqlx::query_as::<_, (String, Json<ObservedPullRequest>)>(
        "SELECT repository_id, observed_pr
         FROM azure_devops_open_emergency_prs
         WHERE workspace_id = $1
         ORDER BY repository_id, pull_request_id",
    )
    .bind(workspace)
    .fetch_all(conn)
    .await?;
    let mut out: BTreeMap<String, Vec<ObservedPullRequest>> = BTreeMap::new();
    for (repo_id, Json(pr)) in rows {
        out.entry(repo_id).or_default().push(pr);
    }
    Ok(out)
}

pub(crate) async fn save_open_emergency_pr(
    conn: &mut PgConnection,
    workspace: &str,
    repository_id: &str,
    observed: &ObservedPullRequest,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO azure_devops_open_emergency_prs
             (workspace_id, repository_id, pull_request_id, observed_pr, updated_at)
         VALUES ($1, $2, $3, $4, statement_timestamp())
         ON CONFLICT (workspace_id, repository_id, pull_request_id) DO UPDATE SET
             observed_pr = EXCLUDED.observed_pr,
             updated_at = statement_timestamp()",
    )
    .bind(workspace)
    .bind(repository_id)
    .bind(observed.pull_request.pull_request_id)
    .bind(Json(observed))
    .execute(conn)
    .await?;
    Ok(())
}

pub(crate) async fn delete_open_emergency_pr(
    conn: &mut PgConnection,
    workspace: &str,
    repository_id: &str,
    pull_request_id: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM azure_devops_open_emergency_prs
         WHERE workspace_id = $1 AND repository_id = $2 AND pull_request_id = $3",
    )
    .bind(workspace)
    .bind(repository_id)
    .bind(pull_request_id)
    .execute(conn)
    .await?;
    Ok(())
}

// =============================================================================
// Known organisation identities & observed PR authors (325-48)
// =============================================================================

#[derive(Clone, Debug)]
pub(crate) struct KnownIdentityInput<'a> {
    pub(crate) identity_id: Option<&'a str>,
    pub(crate) principal_name: Option<&'a str>,
    pub(crate) mail_address: Option<&'a str>,
}

#[derive(Clone, Debug, FromRow)]
pub(crate) struct StoredIdentity {
    pub(crate) identity_id: Option<String>,
    pub(crate) principal_name: Option<String>,
    pub(crate) mail_address: Option<String>,
}

/// Normalized PR author identity queued for ordered persistence into `azure_devops_pr_authors`.
#[derive(Clone, Debug, Default)]
pub(crate) struct ObservedPrAuthor {
    pub(crate) created_by_id: Option<String>,
    pub(crate) created_by_unique_name: Option<String>,
}

/// Upserts known organisation identities (`PR.4`) in ascending `identity_key` (`COLLATE "C"`) order
/// to preserve the canonical evidence-retention lock order documented in
/// `audit::evidence_retention::engine`.
pub(crate) async fn record_known_identities(
    conn: &mut PgConnection,
    workspace: &str,
    identities: &[KnownIdentityInput<'_>],
) -> Result<(), sqlx::Error> {
    let mut deduped: BTreeMap<String, StoredIdentity> = BTreeMap::new();
    for item in identities {
        let identity_id = item
            .identity_id
            .map(str::trim)
            .filter(|v| !v.is_empty() && valid_guid(v))
            .map(str::to_ascii_lowercase);
        let principal_name = item
            .principal_name
            .map(str::trim)
            .filter(|v| !v.is_empty() && valid_email(v))
            .map(str::to_ascii_lowercase);
        let mail_address = item
            .mail_address
            .map(str::trim)
            .filter(|v| !v.is_empty() && valid_email(v))
            .map(str::to_ascii_lowercase);
        let Some(key) = identity_id
            .as_deref()
            .or(principal_name.as_deref())
            .or(mail_address.as_deref())
            .map(str::to_owned)
        else {
            continue;
        };
        match deduped.entry(key) {
            Entry::Occupied(mut entry) => {
                let existing = entry.get_mut();
                if identity_id.is_some() {
                    existing.identity_id = identity_id;
                }
                if principal_name.is_some() {
                    existing.principal_name = principal_name;
                }
                if mail_address.is_some() {
                    existing.mail_address = mail_address;
                }
            }
            Entry::Vacant(entry) => {
                entry.insert(StoredIdentity {
                    identity_id,
                    principal_name,
                    mail_address,
                });
            }
        }
    }
    for (key, identity) in deduped {
        sqlx::query(
            "INSERT INTO azure_devops_identities
                 (workspace_id, identity_key, identity_id, principal_name, mail_address,
                  last_seen_at)
             VALUES ($1, $2, $3, $4, $5, statement_timestamp())
             ON CONFLICT (workspace_id, identity_key) DO UPDATE SET
                 identity_id = COALESCE(EXCLUDED.identity_id, azure_devops_identities.identity_id),
                 principal_name = COALESCE(
                     EXCLUDED.principal_name,
                     azure_devops_identities.principal_name
                 ),
                 mail_address = COALESCE(
                     EXCLUDED.mail_address,
                     azure_devops_identities.mail_address
                 ),
                 last_seen_at = statement_timestamp()",
        )
        .bind(workspace)
        .bind(&key)
        .bind(identity.identity_id.as_deref())
        .bind(identity.principal_name.as_deref())
        .bind(identity.mail_address.as_deref())
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Test helper exposing `record_known_identities` to integration tests in `open-compliance-api`.
#[cfg(any(test, feature = "test-support"))]
pub async fn record_known_identities_for_test(
    conn: &mut PgConnection,
    workspace: &str,
    identities: &[(Option<&str>, Option<&str>, Option<&str>)],
) -> Result<(), sqlx::Error> {
    let inputs: Vec<KnownIdentityInput<'_>> = identities
        .iter()
        .map(
            |(identity_id, principal_name, mail_address)| KnownIdentityInput {
                identity_id: *identity_id,
                principal_name: *principal_name,
                mail_address: *mail_address,
            },
        )
        .collect();
    record_known_identities(conn, workspace, &inputs).await
}

pub(crate) async fn find_known_identities(
    conn: &mut PgConnection,
    workspace: &str,
    identifier: &str,
) -> Result<Vec<StoredIdentity>, sqlx::Error> {
    let needle = identifier.trim().to_ascii_lowercase();
    sqlx::query_as::<_, StoredIdentity>(
        "SELECT identity_id, principal_name, mail_address
         FROM azure_devops_identities
         WHERE workspace_id = $1
           AND (
               lower(identity_id) = $2
               OR lower(principal_name) = $2
               OR lower(mail_address) = $2
           )",
    )
    .bind(workspace)
    .bind(needle)
    .fetch_all(conn)
    .await
}

/// Upserts observed PR authors (`PR.5`) in ascending `(repository_id COLLATE "C", pull_request_id)`
/// order to preserve the canonical evidence-retention lock order documented in
/// `audit::evidence_retention::engine`.
pub(crate) async fn record_pr_authors(
    conn: &mut PgConnection,
    workspace: &str,
    authors: &BTreeMap<(String, i64), ObservedPrAuthor>,
) -> Result<(), sqlx::Error> {
    for ((repository_id, pull_request_id), author) in authors {
        let id = author
            .created_by_id
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty());
        let unique = author
            .created_by_unique_name
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty());
        sqlx::query(
            "INSERT INTO azure_devops_pr_authors
                 (workspace_id, repository_id, pull_request_id, created_by_id,
                  created_by_unique_name, updated_at)
             VALUES ($1, $2, $3, $4, $5, statement_timestamp())
             ON CONFLICT (workspace_id, repository_id, pull_request_id) DO UPDATE SET
                 created_by_id = COALESCE(EXCLUDED.created_by_id, azure_devops_pr_authors.created_by_id),
                 created_by_unique_name = COALESCE(
                     EXCLUDED.created_by_unique_name,
                     azure_devops_pr_authors.created_by_unique_name
                 ),
                 updated_at = statement_timestamp()",
        )
        .bind(workspace)
        .bind(repository_id)
        .bind(*pull_request_id)
        .bind(id)
        .bind(unique)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

pub(crate) async fn pr_author(
    conn: &mut PgConnection,
    workspace: &str,
    repository_id: &str,
    pull_request_id: i64,
) -> Result<Option<(Option<String>, Option<String>)>, sqlx::Error> {
    if let Some(row) = sqlx::query_as::<_, (Option<String>, Option<String>)>(
        "SELECT created_by_id, created_by_unique_name
         FROM azure_devops_pr_authors
         WHERE workspace_id = $1 AND repository_id = $2 AND pull_request_id = $3",
    )
    .bind(workspace)
    .bind(repository_id)
    .bind(pull_request_id)
    .fetch_optional(&mut *conn)
    .await?
    {
        return Ok(Some(row));
    }
    sqlx::query_as::<_, (Option<String>, Option<String>)>(
        "SELECT observed_pr->'pullRequest'->'createdBy'->>'id',
                observed_pr->'pullRequest'->'createdBy'->>'uniqueName'
         FROM azure_devops_open_emergency_prs
         WHERE workspace_id = $1 AND repository_id = $2 AND pull_request_id = $3",
    )
    .bind(workspace)
    .bind(repository_id)
    .bind(pull_request_id)
    .fetch_optional(conn)
    .await
}

// =============================================================================
// Retrospective approvals for emergency changes
// =============================================================================

/// Records (or replaces with a later valid approval) one retrospective approval with `approved_at`
/// stamped server-side from PostgreSQL UTC time (`statement_timestamp()`). Never locks the record
/// against replacement by a later valid independent approval (325-48).
pub(crate) async fn record_retrospective_approval(
    conn: &mut PgConnection,
    member: &Member,
    repository_id: &str,
    pull_request_id: i64,
    approver_ado_id: &str,
    approver_resolved_id: Option<&str>,
    reason: &str,
) -> Result<RetrospectiveApproval, sqlx::Error> {
    let approved_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO azure_devops_retrospective_approvals
             (workspace_id, repository_id, pull_request_id, approver_member_id,
              approver_ado_id, approver_resolved_id, approved_at, reason)
         VALUES ($1, $2, $3, $4, $5, $6, statement_timestamp(), $7)
         ON CONFLICT (workspace_id, repository_id, pull_request_id) DO UPDATE SET
             approver_member_id = EXCLUDED.approver_member_id,
             approver_ado_id = EXCLUDED.approver_ado_id,
             approver_resolved_id = EXCLUDED.approver_resolved_id,
             approved_at = statement_timestamp(),
             reason = EXCLUDED.reason
         RETURNING approved_at",
    )
    .bind(&member.workspace_id)
    .bind(repository_id)
    .bind(pull_request_id)
    .bind(&member.member_id)
    .bind(approver_ado_id)
    .bind(approver_resolved_id)
    .bind(reason)
    .fetch_one(conn)
    .await?;

    Ok(RetrospectiveApproval {
        approver_member_id: member.member_id.clone(),
        approver_ado_id: Some(approver_ado_id.to_owned()),
        approver_resolved_id: approver_resolved_id.map(str::to_owned),
        approved_at,
        reason: reason.to_owned(),
        recorded_by_name: None,
    })
}

pub async fn retrospective_approvals(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<BTreeMap<(String, i64), RetrospectiveApproval>, sqlx::Error> {
    #[allow(clippy::type_complexity)]
    let rows = sqlx::query_as::<
        _,
        (
            String,
            i64,
            String,
            String,
            Option<String>,
            DateTime<Utc>,
            String,
        ),
    >(
        "SELECT repository_id, pull_request_id, approver_member_id, approver_ado_id,
                approver_resolved_id, approved_at, reason
         FROM azure_devops_retrospective_approvals
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_all(conn)
    .await?;

    Ok(rows
        .into_iter()
        .map(
            |(
                repo_id,
                pr_id,
                approver_member_id,
                approver_ado_id,
                approver_resolved_id,
                approved_at,
                reason,
            )| {
                (
                    (repo_id, pr_id),
                    RetrospectiveApproval {
                        approver_member_id,
                        approver_ado_id: Some(approver_ado_id),
                        approver_resolved_id,
                        approved_at,
                        reason,
                        recorded_by_name: None,
                    },
                )
            },
        )
        .collect())
}

// =============================================================================
// Runs & Activity Events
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
    sqlx::query("INSERT INTO access_events (workspace_id, member_id, kind) VALUES ($1, $2, $3)")
        .bind(workspace)
        .bind(member_id)
        .bind(kind)
        .execute(conn)
        .await?;
    Ok(())
}
