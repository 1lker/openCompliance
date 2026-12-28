//! Database queries for Bitbucket Cloud connections, repositories, PR checkpoints, open
//! emergency PRs, retrospective approvals, manual evidence records, and collection runs.

use std::collections::BTreeMap;

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json};
use utoipa::ToSchema;

use super::{
    RunFailure, Trigger,
    client::RepositoryInfo,
    rules::{
        ManualEvidenceRecord, PullRequestObserved, RepositoryDecision, RetrospectiveApprovalRecord,
        RunReceipt, StoredRepositoryDecision,
    },
};
use crate::{
    access::Member,
    connector_contract::{Outcome, Provider, schedule::LEASE_SECONDS},
    connector_inventory,
    people::{PersonRef, person_sql},
};

/// Stored Bitbucket Cloud connection row. Sealed token bytes never print or leave the server.
#[derive(FromRow)]
pub struct StoredConnection {
    pub workspace_id: String,
    pub bb_workspace: String,
    pub account_email: Option<String>,
    pub sealed_token: Option<Vec<u8>>,
    pub api_base_url: String,
    pub interval_hours: Option<i32>,
    pub schedule_enabled: bool,
    pub next_due_at: Option<DateTime<Utc>>,
    pub claim_fence: i64,
    pub disconnected_at: Option<DateTime<Utc>>,
    #[sqlx(json(nullable))]
    pub disconnected_by: Option<PersonRef>,
    pub connected_at: DateTime<Utc>,
    #[sqlx(json)]
    pub connected_by: PersonRef,
}

impl std::fmt::Debug for StoredConnection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StoredConnection")
            .field("workspace_id", &self.workspace_id)
            .field("bb_workspace", &self.bb_workspace)
            .field("disconnected", &self.disconnected_at.is_some())
            .finish_non_exhaustive()
    }
}

pub async fn connection(
    conn: &mut PgConnection,
    workspace: &str,
    lock: bool,
) -> Result<Option<StoredConnection>, sqlx::Error> {
    let query = format!(
        "SELECT c.workspace_id, c.bb_workspace, c.account_email, c.sealed_token, c.api_base_url,
                c.interval_hours, c.schedule_enabled, c.next_due_at, c.claim_fence,
                c.disconnected_at, {} AS disconnected_by, c.connected_at, {} AS connected_by
         FROM bitbucket_connections c
         WHERE c.workspace_id = $1 {}",
        person_sql!("c.workspace_id", "c.disconnected_by_member_id"),
        person_sql!("c.workspace_id", "c.connected_by_member_id"),
        if lock { "FOR UPDATE" } else { "" }
    );
    sqlx::query_as::<_, StoredConnection>(sqlx::AssertSqlSafe(&query[..]))
        .bind(workspace)
        .fetch_optional(conn)
        .await
}

/// Parameters for storing or replacing a Bitbucket Cloud connection.
pub struct NewConnection<'a> {
    pub bb_workspace: &'a str,
    pub account_email: Option<&'a str>,
    pub sealed_token: &'a [u8],
    pub api_base_url: &'a str,
    pub interval_hours: Option<i32>,
    pub schedule_enabled: bool,
}

/// Inserts or reconnects a Bitbucket Cloud workspace connection, bumping `claim_fence` so any
/// in-flight run from an earlier connection records nothing.
pub async fn upsert_connection(
    conn: &mut PgConnection,
    member: &Member,
    new: NewConnection<'_>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO bitbucket_connections
             (workspace_id, bb_workspace, account_email, sealed_token, api_base_url,
              interval_hours, schedule_enabled, next_due_at, disconnected_at,
              disconnected_by_member_id, connected_by_member_id, connected_at, updated_at)
         VALUES (
             $1, $2, $3, $4, $5, $6, $7,
             CASE WHEN $7 THEN statement_timestamp() ELSE NULL END,
             NULL, NULL, $8, statement_timestamp(), statement_timestamp()
         )
         ON CONFLICT (workspace_id) DO UPDATE SET
             bb_workspace = EXCLUDED.bb_workspace,
             account_email = EXCLUDED.account_email,
             sealed_token = EXCLUDED.sealed_token,
             api_base_url = EXCLUDED.api_base_url,
             interval_hours = EXCLUDED.interval_hours,
             schedule_enabled = EXCLUDED.schedule_enabled,
             next_due_at = EXCLUDED.next_due_at,
             lease_until = NULL,
             claim_fence = bitbucket_connections.claim_fence + 1,
             disconnected_at = NULL,
             disconnected_by_member_id = NULL,
             connected_by_member_id = EXCLUDED.connected_by_member_id,
             connected_at = statement_timestamp(),
             updated_at = statement_timestamp()",
    )
    .bind(&member.workspace_id)
    .bind(new.bb_workspace)
    .bind(new.account_email)
    .bind(new.sealed_token)
    .bind(new.api_base_url)
    .bind(new.interval_hours)
    .bind(new.schedule_enabled)
    .bind(&member.member_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Disconnects Bitbucket Cloud: wipes `sealed_token`, disables the schedule, clears any lease,
/// bumps `claim_fence` so in-flight runs stop recording, and preserves historical runs/checks.
pub async fn disconnect(
    conn: &mut PgConnection,
    workspace: &str,
    member_id: &str,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query(
        "UPDATE bitbucket_connections
         SET sealed_token = NULL,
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

/// Purges target-scoped Bitbucket Cloud state when reconnecting after disconnect to a different
/// Bitbucket Cloud workspace: repositories, PR checkpoints, cached open emergency PRs, read
/// workspace identities, observed PR authors, manual evidence, and retrospective approvals.
/// Preserves historical runs (`bitbucket_runs`) and recorded checks (`connector_check_records`).
///
/// Follows the canonical evidence-retention lock order documented in
/// `audit::evidence_retention::engine`: locks `bitbucket_workspace_identities` (`PR.6`) rows
/// `FOR UPDATE` in ascending `user_uuid COLLATE "C"` order before deleting.
pub async fn purge_target_data(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    for table in [
        "bitbucket_open_emergency_prs",
        "bitbucket_pr_checkpoints",
        "bitbucket_pr_authors",
    ] {
        let query = format!("DELETE FROM {table} WHERE workspace_id = $1");
        sqlx::query(sqlx::AssertSqlSafe(&query[..]))
            .bind(workspace)
            .execute(&mut *conn)
            .await?;
    }
    sqlx::query(
        "WITH doomed AS MATERIALIZED (
             SELECT user_uuid
             FROM bitbucket_workspace_identities
             WHERE workspace_id = $1
             ORDER BY user_uuid COLLATE \"C\" ASC
             FOR UPDATE
         )
         DELETE FROM bitbucket_workspace_identities t
         USING doomed
         WHERE t.workspace_id = $1 AND t.user_uuid = doomed.user_uuid",
    )
    .bind(workspace)
    .execute(&mut *conn)
    .await?;
    for table in [
        "bitbucket_retrospective_approvals",
        "bitbucket_manual_evidence",
        "bitbucket_repositories",
    ] {
        let query = format!("DELETE FROM {table} WHERE workspace_id = $1");
        sqlx::query(sqlx::AssertSqlSafe(&query[..]))
            .bind(workspace)
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

/// Updates schedule cadence and enabled state for an active (non-disconnected) Bitbucket Cloud
/// connection.
pub async fn update_schedule(
    conn: &mut PgConnection,
    workspace: &str,
    interval_hours: Option<i32>,
    schedule_enabled: bool,
) -> Result<bool, sqlx::Error> {
    if connector_inventory::disconnected_held(conn, workspace, Provider::Bitbucket).await? {
        return Ok(false);
    }
    let result = sqlx::query(
        "UPDATE bitbucket_connections
         SET interval_hours = $2,
             schedule_enabled = $3,
             next_due_at = CASE
                 WHEN NOT $3 THEN NULL
                 WHEN next_due_at IS NULL THEN statement_timestamp() + make_interval(hours => $2)
                 ELSE LEAST(next_due_at, statement_timestamp() + make_interval(hours => $2))
             END,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND disconnected_at IS NULL",
    )
    .bind(workspace)
    .bind(interval_hours)
    .bind(schedule_enabled)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Locks the active connection row and checks whether `claim_fence` still matches.
pub async fn still_connected(
    conn: &mut PgConnection,
    workspace: &str,
    claim_fence: i64,
) -> Result<bool, sqlx::Error> {
    let current = sqlx::query_scalar::<_, i64>(
        "SELECT claim_fence FROM bitbucket_connections
         WHERE workspace_id = $1 AND disconnected_at IS NULL
         FOR UPDATE",
    )
    .bind(workspace)
    .fetch_optional(conn)
    .await?;
    Ok(current == Some(claim_fence))
}

/// Returns whether this workspace currently has an active, non-disconnected Bitbucket Cloud
/// connection in both `bitbucket_connections` and `connector_inventory` (holding the inventory
/// row `FOR SHARE` for the caller's transaction).
pub(crate) async fn is_actively_connected(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<bool, sqlx::Error> {
    if connector_inventory::disconnected_held(conn, workspace, Provider::Bitbucket).await? {
        return Ok(false);
    }
    let active = sqlx::query_scalar::<_, i32>(
        "SELECT 1 FROM bitbucket_connections
         WHERE workspace_id = $1 AND disconnected_at IS NULL
         FOR SHARE",
    )
    .bind(workspace)
    .fetch_optional(conn)
    .await?;
    Ok(active.is_some())
}

/// Lease claimed by a scheduled or manual Bitbucket Cloud collection run.
#[derive(Clone, Debug)]
pub struct LeaseClaim {
    pub workspace_id: String,
    pub claim_fence: i64,
    pub lease_until: DateTime<Utc>,
}

/// Result of attempting to acquire a run lease for a manual `POST /runs` invocation.
#[derive(Clone, Debug)]
pub enum ManualClaim {
    Claimed(LeaseClaim),
    Busy,
    NotConnected,
}

/// Claims the configured workspace if it is due, connected, unleased, and not disconnected in
/// `connector_inventory`, advancing `claim_fence` so stale runs cannot commit after a new claim.
pub async fn claim_due(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<Option<LeaseClaim>, sqlx::Error> {
    if open_compliance_core::installation_identity::is_paused_held(&mut *conn).await? {
        return Ok(None);
    }
    if connector_inventory::disconnected_held(&mut *conn, workspace, Provider::Bitbucket).await? {
        return Ok(None);
    }
    let row = sqlx::query_as::<_, (String, i64, DateTime<Utc>)>(
        "UPDATE bitbucket_connections
         SET lease_until = statement_timestamp() + make_interval(secs => $1),
             next_due_at = statement_timestamp() + make_interval(hours => interval_hours),
             claim_fence = claim_fence + 1
         WHERE workspace_id = (
             SELECT c.workspace_id FROM bitbucket_connections c
             WHERE c.workspace_id = $2
               AND c.disconnected_at IS NULL
               AND c.schedule_enabled
               AND c.interval_hours IS NOT NULL
               AND c.next_due_at <= statement_timestamp()
               AND (c.lease_until IS NULL OR c.lease_until <= statement_timestamp())
               AND NOT EXISTS (
                   SELECT 1 FROM connector_inventory ci
                   WHERE ci.workspace_id = c.workspace_id
                     AND ci.provider = 'bitbucket'
                     AND ci.disconnected_at IS NOT NULL
               )
             FOR UPDATE SKIP LOCKED
             LIMIT 1
         )
         RETURNING workspace_id, claim_fence, lease_until",
    )
    .bind(f64::from(LEASE_SECONDS))
    .bind(workspace)
    .fetch_optional(conn)
    .await?;
    Ok(
        row.map(|(workspace_id, claim_fence, lease_until)| LeaseClaim {
            workspace_id,
            claim_fence,
            lease_until,
        }),
    )
}

/// Claims a run lease for one workspace's manual `POST /runs` request, preventing overlapping
/// manual and scheduled runs and bumping `claim_fence` atomically.
pub async fn claim_manual(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<ManualClaim, sqlx::Error> {
    if connector_inventory::disconnected_held(conn, workspace, Provider::Bitbucket).await? {
        return Ok(ManualClaim::NotConnected);
    }
    let state = sqlx::query_as::<_, (bool, bool)>(
        "SELECT disconnected_at IS NOT NULL,
                COALESCE(lease_until > statement_timestamp(), false)
         FROM bitbucket_connections
         WHERE workspace_id = $1
         FOR UPDATE",
    )
    .bind(workspace)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((disconnected, leased)) = state else {
        return Ok(ManualClaim::NotConnected);
    };
    if disconnected {
        return Ok(ManualClaim::NotConnected);
    }
    if leased {
        return Ok(ManualClaim::Busy);
    }
    let (workspace_id, claim_fence, lease_until) =
        sqlx::query_as::<_, (String, i64, DateTime<Utc>)>(
            "UPDATE bitbucket_connections
         SET lease_until = statement_timestamp() + make_interval(secs => $2),
             next_due_at = CASE WHEN schedule_enabled AND next_due_at <= statement_timestamp()
                 THEN statement_timestamp() + make_interval(hours => interval_hours)
                 ELSE next_due_at END,
             claim_fence = claim_fence + 1
         WHERE workspace_id = $1
         RETURNING workspace_id, claim_fence, lease_until",
        )
        .bind(workspace)
        .bind(f64::from(LEASE_SECONDS))
        .fetch_one(conn)
        .await?;
    Ok(ManualClaim::Claimed(LeaseClaim {
        workspace_id,
        claim_fence,
        lease_until,
    }))
}

/// Releases only the exact lease taken by `claim`.
pub async fn release_lease(conn: &mut PgConnection, claim: &LeaseClaim) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE bitbucket_connections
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

// ============================================================================
// Repositories (selection & "not covered" tracking)
// ============================================================================

#[derive(FromRow)]
struct RepositoryRow {
    repository_uuid: String,
    slug: String,
    full_name: String,
    main_branch: Option<String>,
    production_branch: Option<String>,
    is_private: Option<bool>,
    accessible: bool,
    decision: Option<String>,
    decided_name: Option<String>,
    out_of_scope_reason: Option<String>,
    #[sqlx(json(nullable))]
    decided_by: Option<PersonRef>,
    decided_at: Option<DateTime<Utc>>,
    last_seen_at: DateTime<Utc>,
}

/// Repository view returned on `GET /api/connectors/bitbucket`.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = BitbucketRepositoryView)]
pub struct RepositoryView {
    pub repository_uuid: String,
    pub slug: String,
    pub full_name: String,
    #[schema(required = true)]
    pub main_branch: Option<String>,
    #[schema(required = true)]
    pub production_branch: Option<String>,
    #[schema(required = true)]
    pub is_private: Option<bool>,
    pub accessible: bool,
    #[schema(required = true)]
    pub decision: Option<RepositoryDecision>,
    #[schema(required = true)]
    pub decided_name: Option<String>,
    #[schema(required = true)]
    pub out_of_scope_reason: Option<String>,
    #[schema(required = true)]
    pub decided_by: Option<PersonRef>,
    #[schema(required = true)]
    pub decided_at: Option<DateTime<Utc>>,
    pub last_seen_at: DateTime<Utc>,
}

pub async fn list_repositories(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<RepositoryView>, sqlx::Error> {
    let query = format!(
        "SELECT r.repository_uuid, r.slug, r.full_name, r.main_branch, r.production_branch,
                r.is_private, r.accessible, r.decision, r.decided_name, r.out_of_scope_reason,
                {} AS decided_by, r.decided_at, r.last_seen_at
         FROM bitbucket_repositories r
         WHERE r.workspace_id = $1
         ORDER BY (r.decision IS DISTINCT FROM 'selected'), r.full_name, r.repository_uuid",
        person_sql!("r.workspace_id", "r.decided_by_member_id")
    );
    let rows = sqlx::query_as::<_, RepositoryRow>(sqlx::AssertSqlSafe(&query[..]))
        .bind(workspace)
        .fetch_all(conn)
        .await?;
    Ok(rows
        .into_iter()
        .map(|row| RepositoryView {
            repository_uuid: row.repository_uuid,
            slug: row.slug,
            full_name: row.full_name,
            main_branch: row.main_branch,
            production_branch: row.production_branch,
            is_private: row.is_private,
            accessible: row.accessible,
            decision: row.decision.as_deref().and_then(RepositoryDecision::parse),
            decided_name: row.decided_name,
            out_of_scope_reason: row.out_of_scope_reason,
            decided_by: row.decided_by,
            decided_at: row.decided_at,
            last_seen_at: row.last_seen_at,
        })
        .collect())
}

pub(crate) async fn stored_repository_decisions(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<StoredRepositoryDecision>, sqlx::Error> {
    let views = list_repositories(conn, workspace).await?;
    Ok(views
        .into_iter()
        .map(|view| StoredRepositoryDecision {
            repository_uuid: view.repository_uuid,
            slug: view.slug,
            full_name: view.full_name,
            main_branch: view.main_branch,
            production_branch: view.production_branch,
            is_private: view.is_private,
            accessible: view.accessible,
            decision: view.decision,
            decided_name: view.decided_name,
            out_of_scope_reason: view.out_of_scope_reason,
        })
        .collect())
}

/// Upserts repositories observed from Bitbucket Cloud. Never coerces `None` `is_private` to
/// `true`; missing visibility stays `NULL` so the visibility rule fails closed. When
/// `listing_complete` is true, any stored repository absent from `listed` is marked
/// `accessible = false`.
pub(crate) async fn sync_repositories(
    conn: &mut PgConnection,
    workspace: &str,
    listed: &[RepositoryInfo],
    listing_complete: bool,
) -> Result<(), sqlx::Error> {
    for repo in listed {
        sqlx::query(
            "INSERT INTO bitbucket_repositories
                 (workspace_id, repository_uuid, slug, full_name, main_branch, is_private,
                  accessible, last_seen_at)
             VALUES ($1, $2, $3, $4, $5, $6, true, statement_timestamp())
             ON CONFLICT (workspace_id, repository_uuid) DO UPDATE SET
                 slug = EXCLUDED.slug,
                 full_name = EXCLUDED.full_name,
                 main_branch = COALESCE(EXCLUDED.main_branch, bitbucket_repositories.main_branch),
                 is_private = EXCLUDED.is_private,
                 accessible = true,
                 last_seen_at = statement_timestamp()",
        )
        .bind(workspace)
        .bind(&repo.uuid)
        .bind(&repo.slug)
        .bind(&repo.full_name)
        .bind(repo.main_branch.as_deref())
        .bind(repo.is_private)
        .execute(&mut *conn)
        .await?;
    }
    if listing_complete {
        let uuids: Vec<&str> = listed.iter().map(|repo| repo.uuid.as_str()).collect();
        sqlx::query(
            "UPDATE bitbucket_repositories
             SET accessible = false
             WHERE workspace_id = $1 AND NOT (repository_uuid = ANY($2))",
        )
        .bind(workspace)
        .bind(&uuids)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Records an operator decision (`selected` or `out_of_scope`) on a known Bitbucket repository.
/// Returns `Ok(false)` when the repository UUID is unknown in this workspace.
/// Clears any stale PR checkpoint / open emergency PRs when the production branch changes or the
/// repository is marked out of scope.
pub async fn decide_repository(
    conn: &mut PgConnection,
    member: &Member,
    repository_uuid: &str,
    decision: RepositoryDecision,
    production_branch: Option<&str>,
    out_of_scope_reason: Option<&str>,
) -> Result<bool, sqlx::Error> {
    let previous = sqlx::query_scalar::<_, Option<String>>(
        "SELECT production_branch
         FROM bitbucket_repositories
         WHERE workspace_id = $1 AND repository_uuid = $2
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(repository_uuid)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(previous_branch) = previous else {
        return Ok(false);
    };

    let (updated, clear_pr_state) = match decision {
        RepositoryDecision::Selected => {
            let updated_branch = sqlx::query_scalar::<_, Option<String>>(
                "UPDATE bitbucket_repositories
                 SET decision = 'selected',
                     decided_name = full_name,
                     production_branch = COALESCE($3, production_branch),
                     out_of_scope_reason = NULL,
                     decided_by_member_id = $4,
                     decided_at = statement_timestamp()
                 WHERE workspace_id = $1 AND repository_uuid = $2
                 RETURNING production_branch",
            )
            .bind(&member.workspace_id)
            .bind(repository_uuid)
            .bind(production_branch)
            .bind(&member.member_id)
            .fetch_optional(&mut *conn)
            .await?;
            let Some(new_branch) = updated_branch else {
                return Ok(false);
            };
            let branch_changed =
                previous_branch.as_deref().map(str::trim) != new_branch.as_deref().map(str::trim);
            (true, branch_changed)
        }
        RepositoryDecision::OutOfScope => {
            let result = sqlx::query(
                "UPDATE bitbucket_repositories
                 SET decision = 'out_of_scope',
                     decided_name = full_name,
                     out_of_scope_reason = $3,
                     decided_by_member_id = $4,
                     decided_at = statement_timestamp()
                 WHERE workspace_id = $1 AND repository_uuid = $2",
            )
            .bind(&member.workspace_id)
            .bind(repository_uuid)
            .bind(out_of_scope_reason)
            .bind(&member.member_id)
            .execute(&mut *conn)
            .await?;
            (result.rows_affected() == 1, true)
        }
    };
    if clear_pr_state {
        sqlx::query(
            "DELETE FROM bitbucket_pr_checkpoints
             WHERE workspace_id = $1 AND repository_uuid = $2",
        )
        .bind(&member.workspace_id)
        .bind(repository_uuid)
        .execute(&mut *conn)
        .await?;
        sqlx::query(
            "DELETE FROM bitbucket_open_emergency_prs
             WHERE workspace_id = $1 AND repository_uuid = $2",
        )
        .bind(&member.workspace_id)
        .bind(repository_uuid)
        .execute(&mut *conn)
        .await?;
    }
    Ok(updated)
}

/// Checks whether a repository UUID exists in this workspace.
pub(crate) async fn repository_exists(
    conn: &mut PgConnection,
    workspace: &str,
    repository_uuid: &str,
) -> Result<Option<(String, Option<String>)>, sqlx::Error> {
    sqlx::query_as::<_, (String, Option<String>)>(
        "SELECT full_name, production_branch
         FROM bitbucket_repositories
         WHERE workspace_id = $1 AND repository_uuid = $2",
    )
    .bind(workspace)
    .bind(repository_uuid)
    .fetch_optional(conn)
    .await
}

// ============================================================================
// Merged PR collection checkpoints & open emergency PR retention
// ============================================================================

/// Stored merged-PR collection checkpoint for one selected repository.
#[derive(Clone, Debug, FromRow)]
pub struct PrCheckpoint {
    pub repository_uuid: String,
    pub production_branch: String,
    pub checkpoint: DateTime<Utc>,
}

pub(crate) async fn list_pr_checkpoints(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<PrCheckpoint>, sqlx::Error> {
    sqlx::query_as::<_, PrCheckpoint>(
        "SELECT repository_uuid, production_branch, checkpoint
         FROM bitbucket_pr_checkpoints
         WHERE workspace_id = $1
         ORDER BY repository_uuid",
    )
    .bind(workspace)
    .fetch_all(conn)
    .await
}

/// Advances a repository's PR collection checkpoint after a complete run. Only advances using
/// `started_at` (never `finished_at`) so pull requests merged while a run is executing are
/// covered by the next run's window.
pub async fn advance_pr_checkpoint(
    conn: &mut PgConnection,
    workspace: &str,
    repository_uuid: &str,
    production_branch: &str,
    checkpoint: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO bitbucket_pr_checkpoints
             (workspace_id, repository_uuid, production_branch, checkpoint, updated_at)
         VALUES ($1, $2, $3, $4, statement_timestamp())
         ON CONFLICT (workspace_id, repository_uuid) DO UPDATE SET
             production_branch = EXCLUDED.production_branch,
             checkpoint = CASE
                 WHEN bitbucket_pr_checkpoints.production_branch = EXCLUDED.production_branch
                 THEN GREATEST(bitbucket_pr_checkpoints.checkpoint, EXCLUDED.checkpoint)
                 ELSE EXCLUDED.checkpoint
             END,
             updated_at = statement_timestamp()",
    )
    .bind(workspace)
    .bind(repository_uuid)
    .bind(production_branch)
    .bind(checkpoint)
    .execute(conn)
    .await?;
    Ok(())
}

/// Lists retained open emergency pull requests awaiting retrospective approval or SLA expiry.
pub(crate) async fn list_open_emergency_prs(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<PullRequestObserved>, sqlx::Error> {
    let rows = sqlx::query_scalar::<_, Json<PullRequestObserved>>(
        "SELECT observed_pr
         FROM bitbucket_open_emergency_prs
         WHERE workspace_id = $1
         ORDER BY repository_uuid, pull_request_id",
    )
    .bind(workspace)
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|Json(pr)| pr).collect())
}

/// Replaces the retained open emergency PR set for ONE judgeable repository: upserts every PR
/// still awaiting retrospective approval inside its SLA window, and removes any for that
/// repository that were approved or expired. Never touches other repositories so an incomplete
/// repository cannot lose its retained open emergencies (325-51).
pub(crate) async fn sync_open_emergency_prs_for_repo(
    conn: &mut PgConnection,
    workspace: &str,
    repository_uuid: &str,
    open_prs: &[&PullRequestObserved],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM bitbucket_open_emergency_prs
         WHERE workspace_id = $1 AND repository_uuid = $2",
    )
    .bind(workspace)
    .bind(repository_uuid)
    .execute(&mut *conn)
    .await?;
    for pr in open_prs {
        let Ok(pr_id) = i64::try_from(pr.pull_request_id) else {
            continue;
        };
        if pr_id <= 0 || pr.production_branch.trim().is_empty() {
            continue;
        }
        sqlx::query(
            "INSERT INTO bitbucket_open_emergency_prs
                 (workspace_id, repository_uuid, pull_request_id, production_branch,
                  observed_pr, updated_at)
             VALUES ($1, $2, $3, $4, $5, statement_timestamp())
             ON CONFLICT (workspace_id, repository_uuid, pull_request_id) DO UPDATE SET
                 production_branch = EXCLUDED.production_branch,
                 observed_pr = EXCLUDED.observed_pr,
                 updated_at = statement_timestamp()",
        )
        .bind(workspace)
        .bind(&pr.repository_uuid)
        .bind(pr_id)
        .bind(&pr.production_branch)
        .bind(Json(*pr))
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Prunes retained open emergency PRs belonging to repositories that are no longer selected.
pub(crate) async fn prune_unselected_open_emergency_prs(
    conn: &mut PgConnection,
    workspace: &str,
    selected_repository_uuids: &[&str],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM bitbucket_open_emergency_prs
         WHERE workspace_id = $1 AND NOT (repository_uuid = ANY($2))",
    )
    .bind(workspace)
    .bind(selected_repository_uuids)
    .execute(conn)
    .await?;
    Ok(())
}

// ============================================================================
// Known workspace identities & observed PR authors (325-48)
// ============================================================================

/// Persists Bitbucket workspace user UUIDs read for `workspace` so retrospective approvals can
/// verify that `approverBitbucketUuid` names a known identity read for this workspace.
/// When `complete` is true (members listing completed without failure), prunes stale identities
/// no longer present in the workspace.
///
/// Follows the canonical evidence-retention lock order documented in
/// `audit::evidence_retention::engine`: acquires `L3(S, PR)` before pre-locking existing
/// `bitbucket_workspace_identities` (`PR.6`) rows in ascending `user_uuid COLLATE "C"` order so
/// upserts of kept rows never invert locks against stale deletes or `rules::update_rule`.
pub(crate) async fn sync_workspace_identities(
    conn: &mut PgConnection,
    workspace: &str,
    identities: &[(String, Option<String>, Option<String>)],
    complete: bool,
) -> Result<(), sqlx::Error> {
    let mut sorted: BTreeMap<&str, (Option<&str>, Option<&str>)> = BTreeMap::new();
    for (user_uuid, account_id, display_name) in identities {
        let account_id = account_id.as_deref();
        let display_name = display_name.as_deref();
        sorted
            .entry(user_uuid.as_str())
            .and_modify(|(existing_account, existing_name)| {
                if account_id.is_some() {
                    *existing_account = account_id;
                }
                if display_name.is_some() {
                    *existing_name = display_name;
                }
            })
            .or_insert((account_id, display_name));
    }
    let uuids: Vec<&str> = sorted.keys().copied().collect();

    if !sorted.is_empty() {
        sqlx::query(
            "SELECT pg_advisory_xact_lock_shared(
                 hashtextextended('evidence-retention-rule:' || $1 || ':people_records', 0)
             )",
        )
        .bind(workspace)
        .execute(&mut *conn)
        .await?;
    }
    if complete {
        sqlx::query(
            "SELECT user_uuid
             FROM bitbucket_workspace_identities
             WHERE workspace_id = $1
             ORDER BY user_uuid COLLATE \"C\" ASC
             FOR UPDATE",
        )
        .bind(workspace)
        .execute(&mut *conn)
        .await?;
    } else if !uuids.is_empty() {
        sqlx::query(
            "SELECT user_uuid
             FROM bitbucket_workspace_identities
             WHERE workspace_id = $1 AND user_uuid = ANY($2)
             ORDER BY user_uuid COLLATE \"C\" ASC
             FOR UPDATE",
        )
        .bind(workspace)
        .bind(&uuids)
        .execute(&mut *conn)
        .await?;
    }

    for (&user_uuid, &(account_id, display_name)) in &sorted {
        sqlx::query(
            "INSERT INTO bitbucket_workspace_identities
                 (workspace_id, user_uuid, account_id, display_name, last_seen_at)
             VALUES ($1, $2, $3, $4, statement_timestamp())
             ON CONFLICT (workspace_id, user_uuid) DO UPDATE SET
                 account_id = COALESCE(EXCLUDED.account_id, bitbucket_workspace_identities.account_id),
                 display_name = COALESCE(EXCLUDED.display_name, bitbucket_workspace_identities.display_name),
                 last_seen_at = statement_timestamp()",
        )
        .bind(workspace)
        .bind(user_uuid)
        .bind(account_id)
        .bind(display_name)
        .execute(&mut *conn)
        .await?;
    }
    if complete {
        sqlx::query(
            "DELETE FROM bitbucket_workspace_identities
             WHERE workspace_id = $1 AND NOT (user_uuid = ANY($2))",
        )
        .bind(workspace)
        .bind(&uuids)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Returns whether `normalized_user_uuid` matches an identity previously read for this workspace.
pub(crate) async fn is_known_workspace_identity(
    conn: &mut PgConnection,
    workspace: &str,
    normalized_user_uuid: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (
             SELECT 1 FROM bitbucket_workspace_identities
             WHERE workspace_id = $1 AND user_uuid = $2
         )",
    )
    .bind(workspace)
    .bind(normalized_user_uuid)
    .fetch_one(conn)
    .await
}

/// Records observed PR authors so `POST /retrospective-approvals` refuses self-approvals with 400.
pub(crate) async fn upsert_pr_authors(
    conn: &mut PgConnection,
    workspace: &str,
    authors: &[(&str, i64, String)],
) -> Result<(), sqlx::Error> {
    for (repository_uuid, pull_request_id, author_uuid) in authors {
        if *pull_request_id <= 0 || author_uuid.trim().is_empty() {
            continue;
        }
        sqlx::query(
            "INSERT INTO bitbucket_pr_authors
                 (workspace_id, repository_uuid, pull_request_id, author_uuid, updated_at)
             VALUES ($1, $2, $3, $4, statement_timestamp())
             ON CONFLICT (workspace_id, repository_uuid, pull_request_id) DO UPDATE SET
                 author_uuid = EXCLUDED.author_uuid,
                 updated_at = statement_timestamp()",
        )
        .bind(workspace)
        .bind(*repository_uuid)
        .bind(*pull_request_id)
        .bind(author_uuid)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Returns the observed author UUID for `(repository_uuid, pull_request_id)` if the connector has
/// read that pull request (checking `bitbucket_pr_authors` and `bitbucket_open_emergency_prs`).
pub(crate) async fn observed_pr_author(
    conn: &mut PgConnection,
    workspace: &str,
    repository_uuid: &str,
    pull_request_id: i64,
) -> Result<Option<String>, sqlx::Error> {
    if let Some(author) = sqlx::query_scalar::<_, String>(
        "SELECT author_uuid
         FROM bitbucket_pr_authors
         WHERE workspace_id = $1
           AND LOWER(repository_uuid) = LOWER($2)
           AND pull_request_id = $3",
    )
    .bind(workspace)
    .bind(repository_uuid)
    .bind(pull_request_id)
    .fetch_optional(&mut *conn)
    .await?
    {
        return Ok(Some(author));
    }
    let from_open = sqlx::query_scalar::<_, Option<String>>(
        "SELECT observed_pr->'author'->>'uuid'
         FROM bitbucket_open_emergency_prs
         WHERE workspace_id = $1
           AND LOWER(repository_uuid) = LOWER($2)
           AND pull_request_id = $3",
    )
    .bind(workspace)
    .bind(repository_uuid)
    .bind(pull_request_id)
    .fetch_optional(conn)
    .await?;
    Ok(from_open.flatten().filter(|u| !u.trim().is_empty()))
}

// ============================================================================
// Retrospective approvals
// ============================================================================

#[derive(FromRow)]
struct RetrospectiveRow {
    repository_uuid: String,
    pull_request_id: i64,
    approver_member_id: String,
    approver_bitbucket_uuid: String,
    approved_at: DateTime<Utc>,
    reason: String,
}

/// Records or replaces a validated retrospective approval for
/// `(workspace, repository_uuid, pull_request_id)` using the database's current server timestamp
/// (`statement_timestamp()`). A later valid approval replaces an earlier one (`ON CONFLICT DO
/// UPDATE`) and never locks the record (325-48).
pub(crate) async fn upsert_retrospective_approval(
    conn: &mut PgConnection,
    member: &Member,
    repository_uuid: &str,
    pull_request_id: i64,
    approver_bitbucket_uuid: &str,
    reason: &str,
) -> Result<RetrospectiveApprovalRecord, sqlx::Error> {
    let row = sqlx::query_as::<_, RetrospectiveRow>(
        "INSERT INTO bitbucket_retrospective_approvals
             (workspace_id, repository_uuid, pull_request_id, approver_member_id,
              approver_bitbucket_uuid, approved_at, reason)
         VALUES ($1, $2, $3, $4, $5, statement_timestamp(), $6)
         ON CONFLICT (workspace_id, repository_uuid, pull_request_id) DO UPDATE SET
             approver_member_id = EXCLUDED.approver_member_id,
             approver_bitbucket_uuid = EXCLUDED.approver_bitbucket_uuid,
             approved_at = statement_timestamp(),
             reason = EXCLUDED.reason
         RETURNING repository_uuid, pull_request_id, approver_member_id,
                   approver_bitbucket_uuid, approved_at, reason",
    )
    .bind(&member.workspace_id)
    .bind(repository_uuid)
    .bind(pull_request_id)
    .bind(&member.member_id)
    .bind(approver_bitbucket_uuid)
    .bind(reason)
    .fetch_one(conn)
    .await?;
    let pull_request_id = u64::try_from(row.pull_request_id)
        .map_err(|_| sqlx::Error::Protocol("negative Bitbucket pull request id".into()))?;
    Ok(RetrospectiveApprovalRecord {
        repository_uuid: row.repository_uuid,
        pull_request_id,
        approver_member_id: row.approver_member_id,
        approver_bitbucket_uuid: Some(row.approver_bitbucket_uuid),
        approved_at: row.approved_at,
        reason: row.reason,
        recorded_by_name: None,
    })
}

pub(crate) async fn list_retrospective_approvals(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<RetrospectiveApprovalRecord>, sqlx::Error> {
    let rows = sqlx::query_as::<_, RetrospectiveRow>(
        "SELECT repository_uuid, pull_request_id, approver_member_id,
                approver_bitbucket_uuid, approved_at, reason
         FROM bitbucket_retrospective_approvals
         WHERE workspace_id = $1
         ORDER BY repository_uuid, pull_request_id",
    )
    .bind(workspace)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            u64::try_from(row.pull_request_id)
                .ok()
                .map(|pr_id| RetrospectiveApprovalRecord {
                    repository_uuid: row.repository_uuid,
                    pull_request_id: pr_id,
                    approver_member_id: row.approver_member_id,
                    approver_bitbucket_uuid: Some(row.approver_bitbucket_uuid),
                    approved_at: row.approved_at,
                    reason: row.reason,
                    recorded_by_name: None,
                })
        })
        .collect())
}

// ============================================================================
// Manual evidence records (for the 3 admin-only Bitbucket tests)
// ============================================================================

#[derive(FromRow)]
struct ManualEvidenceRow {
    id: i64,
    rule_id: String,
    target_id: String,
    target_name: String,
    production_branch: Option<String>,
    evidence_document_id: Option<i64>,
    evidence_document_version: Option<i32>,
    title: String,
    evidence_date: NaiveDate,
    custodian_ref: String,
    digest: String,
    outcome: String,
    notes: Option<String>,
    recorded_by_member_id: String,
    recorded_at: DateTime<Utc>,
}

impl ManualEvidenceRow {
    fn into_record(self) -> ManualEvidenceRecord {
        let outcome = match self.outcome.as_str() {
            "passed" => Outcome::Passed,
            "failed" => Outcome::Failed,
            _ => Outcome::InsufficientEvidence,
        };
        ManualEvidenceRecord {
            id: self.id,
            rule_id: self.rule_id,
            target_id: self.target_id,
            target_name: self.target_name,
            production_branch: self.production_branch,
            evidence_document_id: self.evidence_document_id,
            evidence_document_version: self.evidence_document_version,
            title: self.title,
            evidence_date: self.evidence_date,
            custodian_ref: self.custodian_ref,
            digest: self.digest,
            outcome,
            notes: self.notes,
            recorded_by_member_id: self.recorded_by_member_id,
            recorded_at: self.recorded_at,
        }
    }
}

pub struct NewManualEvidence<'a> {
    pub rule_id: &'a str,
    pub target_id: &'a str,
    pub target_name: &'a str,
    pub production_branch: Option<&'a str>,
    pub evidence_document_id: Option<i64>,
    pub evidence_document_version: Option<i32>,
    pub title: &'a str,
    pub evidence_date: NaiveDate,
    pub custodian_ref: &'a str,
    pub digest: &'a str,
    pub outcome: Outcome,
    pub notes: Option<&'a str>,
}

/// Resolves an uploaded evidence document version and its stored lowercase SHA-256 `content_digest`
/// inside `workspace`. When `requested_version` is `None`, resolves the latest uploaded version.
pub async fn evidence_document_version(
    conn: &mut PgConnection,
    workspace: &str,
    document_id: i64,
    requested_version: Option<i32>,
) -> Result<Option<(i32, String)>, sqlx::Error> {
    match requested_version {
        Some(version) => {
            sqlx::query_as::<_, (i32, String)>(
                "SELECT version, content_digest
                 FROM evidence_document_versions
                 WHERE workspace_id = $1 AND document_id = $2 AND version = $3",
            )
            .bind(workspace)
            .bind(document_id)
            .bind(version)
            .fetch_optional(conn)
            .await
        }
        None => {
            sqlx::query_as::<_, (i32, String)>(
                "SELECT version, content_digest
                 FROM evidence_document_versions
                 WHERE workspace_id = $1 AND document_id = $2
                 ORDER BY version DESC
                 LIMIT 1",
            )
            .bind(workspace)
            .bind(document_id)
            .fetch_optional(conn)
            .await
        }
    }
}

pub(crate) async fn insert_manual_evidence(
    conn: &mut PgConnection,
    member: &Member,
    new: NewManualEvidence<'_>,
) -> Result<ManualEvidenceRecord, sqlx::Error> {
    let row = sqlx::query_as::<_, ManualEvidenceRow>(
        "INSERT INTO bitbucket_manual_evidence
             (workspace_id, rule_id, target_id, target_name, production_branch,
              evidence_document_id, evidence_document_version, title, evidence_date,
              custodian_ref, digest, outcome, notes, recorded_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
         RETURNING id, rule_id, target_id, target_name, production_branch,
                   evidence_document_id, evidence_document_version, title, evidence_date,
                   custodian_ref, digest, outcome, notes, recorded_by_member_id, recorded_at",
    )
    .bind(&member.workspace_id)
    .bind(new.rule_id)
    .bind(new.target_id)
    .bind(new.target_name)
    .bind(new.production_branch)
    .bind(new.evidence_document_id)
    .bind(new.evidence_document_version)
    .bind(new.title)
    .bind(new.evidence_date)
    .bind(new.custodian_ref)
    .bind(new.digest)
    .bind(new.outcome.as_str())
    .bind(new.notes)
    .bind(&member.member_id)
    .fetch_one(conn)
    .await?;
    Ok(row.into_record())
}

/// Returns the latest manual evidence record per `(rule_id, target_id)` in this workspace.
pub(crate) async fn latest_manual_evidence(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<ManualEvidenceRecord>, sqlx::Error> {
    let rows = sqlx::query_as::<_, ManualEvidenceRow>(
        "SELECT DISTINCT ON (rule_id, target_id)
                id, rule_id, target_id, target_name, production_branch,
                evidence_document_id, evidence_document_version, title, evidence_date,
                custodian_ref, digest, outcome, notes, recorded_by_member_id, recorded_at
         FROM bitbucket_manual_evidence
         WHERE workspace_id = $1
         ORDER BY rule_id, target_id, id DESC",
    )
    .bind(workspace)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(ManualEvidenceRow::into_record)
        .collect())
}

// ============================================================================
// Runs
// ============================================================================

/// One check recorded inside a Bitbucket Cloud run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = BitbucketTestResult)]
pub struct TestResult {
    pub rule_id: String,
    pub check_id: String,
    pub target_id: String,
    pub target_name: String,
    #[schema(value_type = String)]
    pub outcome: Outcome,
    pub description: String,
}

/// Summary of the latest Bitbucket Cloud collection run.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = BitbucketRunSummary)]
pub struct RunSummary {
    pub id: i64,
    pub bb_workspace: String,
    pub trigger: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub complete: bool,
    #[schema(required = true)]
    pub failure: Option<RunFailure>,
    pub checks: Vec<TestResult>,
}

#[derive(FromRow)]
struct RunRow {
    id: i64,
    bb_workspace: String,
    trigger: String,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    complete: bool,
    failure: Option<String>,
    checks: Json<Vec<TestResult>>,
}

pub struct NewRun<'a> {
    pub bb_workspace: &'a str,
    pub trigger: Trigger,
    pub requested_by: Option<&'a str>,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub complete: bool,
    pub failure: Option<RunFailure>,
    pub checks: &'a [TestResult],
    pub receipt: &'a RunReceipt,
}

pub async fn record_run(
    conn: &mut PgConnection,
    workspace: &str,
    new: NewRun<'_>,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar::<_, i64>(
        "INSERT INTO bitbucket_runs
             (workspace_id, bb_workspace, trigger, requested_by_member_id, started_at,
              finished_at, complete, failure, checks, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         RETURNING id",
    )
    .bind(workspace)
    .bind(new.bb_workspace)
    .bind(new.trigger.as_str())
    .bind(new.requested_by)
    .bind(new.started_at)
    .bind(new.finished_at)
    .bind(new.complete)
    .bind(new.failure.map(RunFailure::as_str))
    .bind(Json(new.checks))
    .bind(Json(new.receipt))
    .fetch_one(conn)
    .await
}

pub async fn latest_run(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<Option<RunSummary>, sqlx::Error> {
    let row = sqlx::query_as::<_, RunRow>(
        "SELECT id, bb_workspace, trigger, started_at, finished_at, complete, failure, checks
         FROM bitbucket_runs
         WHERE workspace_id = $1
         ORDER BY id DESC
         LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|row| RunSummary {
        id: row.id,
        bb_workspace: row.bb_workspace,
        trigger: row.trigger,
        started_at: row.started_at,
        finished_at: row.finished_at,
        complete: row.complete,
        failure: row.failure.as_deref().and_then(RunFailure::parse),
        checks: row.checks.0,
    }))
}
