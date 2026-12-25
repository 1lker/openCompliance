//! PostgreSQL persistence, target-switch purging, MR window idempotency decoupled from as-of
//! project config checks, bounded `collection_catch_up` scheduling, lease/fence safety, and
//! `connector_inventory` disconnect enforcement for GitLab.

use std::{
    collections::{BTreeMap, HashMap, btree_map::Entry},
    fmt,
    time::Duration,
};

use axum::http::{HeaderMap, StatusCode};
use chrono::{DateTime, SubsecRound, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, PgPool, types::Json};
use tokio::time::Instant;
use utoipa::ToSchema;

use super::{
    Config,
    client::{
        AccessToken, GitLabActor, GitLabClient, GitLabProject, Listing, SourceError, TokenMetadata,
    },
    rules::{
        self, ApprovalRuleReading, MergedMrWindowReading, MrEmergencyPersistence, MrReceipt,
        ProjectApprovalsReading, RetrospectiveApprovalReceipt, TokenExpiryWarning,
    },
};
use crate::{
    AppState, ErrorCode, access,
    collection_catch_up::{CatchUpSettings, Resume, RunBudget, Step, WindowCollector, catch_up},
    connector_contract::{
        CheckResult, CoverageState, Provider,
        health::{self, HealthState},
        schedule::{INTERVAL_HOURS, LEASE_SECONDS, UNRECORDED_RETRY_HOURS, may_claim},
        store as contract_store,
    },
    connector_inventory,
    http_defaults::REQUEST_TIMEOUT,
    people::{PersonRef, person_sql, profile_display_name_sql},
    test_settings,
};

/// Stored GitLab connection row. Never logs or prints the sealed token or CA PEM.
#[derive(FromRow)]
pub(crate) struct StoredConnection {
    pub(crate) base_url: String,
    pub(crate) ca_cert_pem: Option<String>,
    pub(crate) sealed_token: Option<Vec<u8>>,
    pub(crate) token_name: Option<String>,
    pub(crate) token_scopes: Vec<String>,
    pub(crate) token_expires_at: Option<DateTime<Utc>>,
    pub(crate) token_expiry_warning_days: Option<i32>,
    pub(crate) interval_hours: Option<i32>,
    pub(crate) schedule_enabled: bool,
    pub(crate) next_due_at: Option<DateTime<Utc>>,
    pub(crate) lease_until: Option<DateTime<Utc>>,
    pub(crate) claim_fence: i64,
    pub(crate) disconnected_at: Option<DateTime<Utc>>,
    pub(crate) disconnected_token_digests: Option<Vec<Vec<u8>>>,
    pub(crate) connected_by: Json<PersonRef>,
    pub(crate) connected_at: DateTime<Utc>,
}

impl fmt::Debug for StoredConnection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoredConnection")
            .field("base_url", &self.base_url)
            .field("token_name", &self.token_name)
            .field("token_scopes", &self.token_scopes)
            .field("token_expires_at", &self.token_expires_at)
            .field("schedule_enabled", &self.schedule_enabled)
            .field("disconnected_at", &self.disconnected_at)
            .finish_non_exhaustive()
    }
}

/// Stored GitLab project decision row.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitlabProjectRecord)]
pub struct StoredProject {
    pub project_id: i64,
    pub path_with_namespace: String,
    #[schema(required = true)]
    pub default_branch: Option<String>,
    #[schema(required = true)]
    pub production_branch: Option<String>,
    pub accessible: bool,
    pub decision: String,
    #[schema(required = true)]
    pub out_of_scope_reason: Option<String>,
    #[schema(required = true)]
    pub decided_by_member_id: Option<String>,
    #[schema(required = true)]
    pub decided_at: Option<DateTime<Utc>>,
    pub last_seen_at: DateTime<Utc>,
}

/// Summary of one recorded check inside a GitLab collection run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitlabRecordedCheck)]
pub struct RecordedCheck {
    pub check_id: String,
    pub rule_id: String,
    pub project_id: i64,
    pub project_path: String,
    pub outcome: String,
    pub coverage: CoverageState,
    pub reused_window: bool,
}

/// Stored GitLab run summary returned by API endpoints.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitlabRunSummary)]
pub struct RunSummary {
    pub id: i64,
    pub base_url: String,
    pub trigger: String,
    #[schema(required = true)]
    pub requested_by_member_id: Option<String>,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub complete: bool,
    #[schema(required = true)]
    pub failure: Option<String>,
    pub checks: Vec<RecordedCheck>,
    #[schema(required = true)]
    pub token_expiry_warning: Option<TokenExpiryWarning>,
}

/// Explicit window bounds supplied by a manual run or test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ExplicitWindow {
    pub(crate) from: DateTime<Utc>,
    pub(crate) until: DateTime<Utc>,
}

/// Claimed scheduler or manual run lease fence. Only the exact matching `(claim_fence, lease_until)`
/// may write results or release `lease_until`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ClaimedLease {
    pub(crate) claim_fence: i64,
    pub(crate) lease_until: DateTime<Utc>,
}

/// Who triggered a collection run.
pub(crate) enum Trigger<'a> {
    Scheduled {
        claim: ClaimedLease,
    },
    Manual {
        state: &'a AppState,
        headers: &'a HeaderMap,
        member: &'a access::Member,
    },
}

/// Why a GitLab collection run did not complete.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RunError {
    NotConnected,
    Disconnected,
    RunInProgress,
    InvalidWindow,
    Database,
    /// No free database connection within the request's time.
    ServerBusy,
    Refused(StatusCode, ErrorCode),
}

impl From<sqlx::Error> for RunError {
    fn from(error: sqlx::Error) -> Self {
        if crate::errors::no_free_connection(&error) {
            return Self::ServerBusy;
        }
        Self::Database
    }
}

/// Returned when an operator attempts to connect a different GitLab `base_url` while already
/// connected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TargetConflict {
    pub(crate) current_base_url: String,
    pub(crate) requested_base_url: String,
}

/// Input parameters for connecting or updating a GitLab connection.
pub(crate) struct ConnectInput<'a> {
    pub(crate) base_url: &'a str,
    pub(crate) ca_cert_pem: Option<&'a str>,
    pub(crate) sealed_token: &'a [u8],
    pub(crate) token_metadata: &'a TokenMetadata,
    pub(crate) token_expiry_warning_days: Option<i32>,
    pub(crate) interval_hours: Option<i32>,
    pub(crate) schedule_enabled: bool,
}

pub(crate) async fn connection(
    conn: &mut PgConnection,
    workspace: &str,
    lock: bool,
) -> Result<Option<StoredConnection>, sqlx::Error> {
    let suffix = if lock { " FOR UPDATE" } else { "" };
    let query = format!(
        "SELECT c.base_url, c.ca_cert_pem, c.sealed_token, c.token_name, c.token_scopes,
                c.token_expires_at, c.token_expiry_warning_days, c.interval_hours,
                c.schedule_enabled, c.next_due_at, c.lease_until, c.claim_fence,
                c.disconnected_at, c.disconnected_token_digests,
                {} AS connected_by,
                c.connected_at
         FROM gitlab_connections c
         WHERE c.workspace_id = $1{suffix}",
        person_sql!("c.workspace_id", "c.connected_by_member_id"),
    );
    sqlx::query_as::<_, StoredConnection>(sqlx::AssertSqlSafe(&query[..]))
        .bind(workspace)
        .fetch_optional(conn)
        .await
}

pub(crate) async fn inventory_resources(
    conn: &mut PgConnection,
    workspace: &str,
    base_url: &str,
) -> Result<Vec<String>, sqlx::Error> {
    let mut resources = vec![base_url.to_owned()];
    let selected: Vec<String> = sqlx::query_scalar(
        "SELECT path_with_namespace FROM gitlab_projects
         WHERE workspace_id = $1 AND decision = 'selected'
         ORDER BY path_with_namespace",
    )
    .bind(workspace)
    .fetch_all(conn)
    .await?;
    resources.extend(selected);
    Ok(resources)
}

/// Saves or updates a GitLab connection.
/// - Refuses switching to a different `base_url` while connected, returning [`TargetConflict`].
/// - After disconnect, switching to a new `base_url` purges old projects, checkpoints, cached
///   windows, and retrospective approvals while preserving historical `checks` and `gitlab_runs`.
pub(crate) async fn save_connection(
    conn: &mut PgConnection,
    member: &access::Member,
    input: &ConnectInput<'_>,
) -> Result<Result<(), TargetConflict>, sqlx::Error> {
    if let Some(existing) = connection(conn, &member.workspace_id, true).await?
        && existing.base_url != input.base_url
    {
        if existing.disconnected_at.is_none() {
            return Ok(Err(TargetConflict {
                current_base_url: existing.base_url,
                requested_base_url: input.base_url.to_owned(),
            }));
        }
        // Disconnected target switch: purge old target's instance-bound child tables while
        // preserving historical `checks` and `gitlab_runs`.
        // Canonical evidence-retention lock order (`audit::evidence_retention::engine`): delete
        // `gitlab_project_identities` (`PR.7`), `gitlab_observed_mrs` (`PR.8`), and
        // `gitlab_retrospective_approvals` (`PR.9`) in canonical table order, locking each table's
        // rows `FOR UPDATE` in ascending `COLLATE "C"` primary-key order before deleting.
        sqlx::query("DELETE FROM gitlab_projects WHERE workspace_id = $1")
            .bind(&member.workspace_id)
            .execute(&mut *conn)
            .await?;
        sqlx::query("DELETE FROM gitlab_collection_checkpoints WHERE workspace_id = $1")
            .bind(&member.workspace_id)
            .execute(&mut *conn)
            .await?;
        sqlx::query("DELETE FROM gitlab_collection_windows WHERE workspace_id = $1")
            .bind(&member.workspace_id)
            .execute(&mut *conn)
            .await?;
        sqlx::query("DELETE FROM gitlab_open_emergency_mrs WHERE workspace_id = $1")
            .bind(&member.workspace_id)
            .execute(&mut *conn)
            .await?;
        sqlx::query(
            "WITH doomed AS MATERIALIZED (
                 SELECT project_id, username_lower
                 FROM gitlab_project_identities
                 WHERE workspace_id = $1
                 ORDER BY project_id ASC, username_lower COLLATE \"C\" ASC
                 FOR UPDATE
             )
             DELETE FROM gitlab_project_identities t
             USING doomed
             WHERE t.workspace_id = $1
               AND t.project_id = doomed.project_id
               AND t.username_lower = doomed.username_lower",
        )
        .bind(&member.workspace_id)
        .execute(&mut *conn)
        .await?;
        sqlx::query(
            "WITH doomed AS MATERIALIZED (
                 SELECT project_id, merge_request_iid
                 FROM gitlab_observed_mrs
                 WHERE workspace_id = $1
                 ORDER BY project_id ASC, merge_request_iid ASC
                 FOR UPDATE
             )
             DELETE FROM gitlab_observed_mrs t
             USING doomed
             WHERE t.workspace_id = $1
               AND t.project_id = doomed.project_id
               AND t.merge_request_iid = doomed.merge_request_iid",
        )
        .bind(&member.workspace_id)
        .execute(&mut *conn)
        .await?;
        sqlx::query(
            "WITH doomed AS MATERIALIZED (
                 SELECT project_id, merge_request_iid
                 FROM gitlab_retrospective_approvals
                 WHERE workspace_id = $1
                 ORDER BY project_id ASC, merge_request_iid ASC
                 FOR UPDATE
             )
             DELETE FROM gitlab_retrospective_approvals t
             USING doomed
             WHERE t.workspace_id = $1
               AND t.project_id = doomed.project_id
               AND t.merge_request_iid = doomed.merge_request_iid",
        )
        .bind(&member.workspace_id)
        .execute(&mut *conn)
        .await?;
    }

    let next_due_at: Option<DateTime<Utc>> = sqlx::query_scalar(
        "INSERT INTO gitlab_connections
             (workspace_id, base_url, ca_cert_pem, sealed_token, token_name, token_scopes,
              token_expires_at, token_expiry_warning_days, interval_hours, schedule_enabled,
              next_due_at, lease_until, claim_fence, disconnected_at, disconnected_by_member_id,
              connected_by_member_id, connected_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
                 CASE WHEN $10 THEN statement_timestamp() ELSE NULL END,
                 NULL, 1, NULL, NULL, $11, statement_timestamp(), statement_timestamp())
         ON CONFLICT (workspace_id) DO UPDATE SET
             base_url = EXCLUDED.base_url,
             ca_cert_pem = EXCLUDED.ca_cert_pem,
             sealed_token = EXCLUDED.sealed_token,
             token_name = EXCLUDED.token_name,
             token_scopes = EXCLUDED.token_scopes,
             token_expires_at = EXCLUDED.token_expires_at,
             token_expiry_warning_days = EXCLUDED.token_expiry_warning_days,
             interval_hours = EXCLUDED.interval_hours,
             schedule_enabled = EXCLUDED.schedule_enabled,
             next_due_at = CASE WHEN EXCLUDED.schedule_enabled
                                THEN statement_timestamp()
                                ELSE NULL END,
             lease_until = NULL,
             claim_fence = gitlab_connections.claim_fence + 1,
             disconnected_at = NULL,
             disconnected_by_member_id = NULL,
             disconnected_token_digests = CASE
                 WHEN gitlab_connections.base_url = EXCLUDED.base_url
                 THEN gitlab_connections.disconnected_token_digests END,
             connected_by_member_id = EXCLUDED.connected_by_member_id,
             connected_at = statement_timestamp(),
             updated_at = statement_timestamp()
         RETURNING next_due_at",
    )
    .bind(&member.workspace_id)
    .bind(input.base_url)
    .bind(input.ca_cert_pem)
    .bind(input.sealed_token)
    .bind(Some(input.token_metadata.name.as_str()).filter(|name| !name.trim().is_empty()))
    .bind(&input.token_metadata.scopes)
    .bind(input.token_metadata.expires_at)
    .bind(input.token_expiry_warning_days)
    .bind(input.interval_hours)
    .bind(input.schedule_enabled)
    .bind(&member.member_id)
    .fetch_one(&mut *conn)
    .await?;

    let expiry_warning = rules::token_expiry_warning(
        input.token_metadata.expires_at,
        input.token_expiry_warning_days,
        next_due_at,
        Utc::now(),
    );
    health::record_change(
        conn,
        &member.workspace_id,
        Provider::Gitlab,
        rules::health_change(None, expiry_warning.is_some()),
    )
    .await?;
    access::event(
        conn,
        &member.workspace_id,
        &member.member_id,
        "gitlab_connected",
        None,
    )
    .await?;
    Ok(Ok(()))
}

/// Records the token a disconnected connection's file holds as one of the address it left, when none
/// was recorded at the disconnect.
pub(crate) async fn record_left_token(
    conn: &mut PgConnection,
    workspace: &str,
    token_digest: &[u8],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE gitlab_connections SET disconnected_token_digests = ARRAY[$2]
         WHERE workspace_id = $1 AND disconnected_at IS NOT NULL
           AND disconnected_token_digests IS NULL",
    )
    .bind(workspace)
    .bind(token_digest)
    .execute(conn)
    .await?;
    Ok(())
}

/// Disconnects an active GitLab connection row (`AND disconnected_at IS NULL`), wiping sealed
/// secret bytes, keeping `token_digests` to recognise the old address's tokens, stopping schedules,
/// and bumping `claim_fence`. Returns `false` if no active
/// connection existed. Callers must go through [`super::routes::finish_disconnect`] so central
/// inventory state, `HealthState::NotConfigured`, and the `"gitlab_disconnected"` event stay
/// synchronized across both disconnect paths.
pub(crate) async fn disconnect_by_ids(
    conn: &mut PgConnection,
    workspace: &str,
    member_id: &str,
    token_digests: Option<&[Vec<u8>]>,
) -> Result<bool, sqlx::Error> {
    let updated = sqlx::query(
        "UPDATE gitlab_connections
         SET sealed_token = NULL,
             disconnected_token_digests = CASE WHEN $3::bytea[] IS NOT NULL THEN ARRAY(
                 SELECT DISTINCT unnest(COALESCE(disconnected_token_digests, '{}') || $3)) END,
             disconnected_at = statement_timestamp(),
             disconnected_by_member_id = $2,
             schedule_enabled = false,
             next_due_at = NULL,
             lease_until = NULL,
             claim_fence = claim_fence + 1,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND disconnected_at IS NULL",
    )
    .bind(workspace)
    .bind(member_id)
    .bind(token_digests)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    Ok(updated > 0)
}

/// Updates schedule cadence/enabled state and optionally updates or clears
/// `token_expiry_warning_days` (`None` preserves the existing stored threshold).
pub(crate) async fn configure_schedule(
    conn: &mut PgConnection,
    member: &access::Member,
    interval_hours: Option<i32>,
    enabled: bool,
    token_expiry_warning_days: Option<Option<i32>>,
) -> Result<bool, sqlx::Error> {
    let update_warning = token_expiry_warning_days.is_some();
    let warning_value = token_expiry_warning_days.flatten();
    let updated = sqlx::query(
        "UPDATE gitlab_connections
         SET interval_hours = $2,
             schedule_enabled = $3,
             token_expiry_warning_days = CASE WHEN $4 THEN $5 ELSE token_expiry_warning_days END,
             next_due_at = CASE WHEN $3
                                THEN statement_timestamp() + make_interval(hours => $2)
                                ELSE NULL END,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND disconnected_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(interval_hours)
    .bind(enabled)
    .bind(update_warning)
    .bind(warning_value)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if updated == 0 {
        return Ok(false);
    }
    // Re-evaluate token expiry health warning against updated threshold / next_due_at without
    // clobbering any active non-expiry degradation or revocation.
    let latest_health = health::latest(conn, &member.workspace_id, Provider::Gitlab).await?;
    if matches!(
        (latest_health.state, latest_health.reason),
        (HealthState::Verified, None) | (HealthState::Degraded, None)
    ) && let Some(row) = connection(conn, &member.workspace_id, false).await?
    {
        let warn = rules::token_expiry_warning(
            row.token_expires_at,
            row.token_expiry_warning_days,
            row.schedule_enabled.then_some(row.next_due_at).flatten(),
            Utc::now(),
        );
        health::record_change(
            conn,
            &member.workspace_id,
            Provider::Gitlab,
            rules::health_change(None, warn.is_some()),
        )
        .await?;
    }
    access::event(
        conn,
        &member.workspace_id,
        &member.member_id,
        "gitlab_schedule_configured",
        None,
    )
    .await?;
    Ok(true)
}

pub(crate) async fn upsert_discovered_projects(
    conn: &mut PgConnection,
    workspace: &str,
    projects: &[GitLabProject],
) -> Result<(), sqlx::Error> {
    for project in projects {
        if project.id <= 0 || project.path_with_namespace.trim().is_empty() {
            continue;
        }
        sqlx::query(
            "INSERT INTO gitlab_projects
                 (workspace_id, project_id, path_with_namespace, default_branch, accessible,
                  last_seen_at)
             VALUES ($1, $2, $3, $4, true, statement_timestamp())
             ON CONFLICT (workspace_id, project_id) DO UPDATE SET
                 path_with_namespace = EXCLUDED.path_with_namespace,
                 default_branch = EXCLUDED.default_branch,
                 accessible = true,
                 last_seen_at = statement_timestamp()",
        )
        .bind(workspace)
        .bind(project.id)
        .bind(project.path_with_namespace.trim())
        .bind(project.default_branch.as_deref())
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

pub(crate) async fn projects(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<StoredProject>, sqlx::Error> {
    sqlx::query_as::<_, StoredProject>(
        "SELECT project_id, path_with_namespace, default_branch, production_branch, accessible,
                decision, out_of_scope_reason, decided_by_member_id, decided_at, last_seen_at
         FROM gitlab_projects
         WHERE workspace_id = $1
         ORDER BY project_id ASC",
    )
    .bind(workspace)
    .fetch_all(conn)
    .await
}

pub(crate) async fn selected_projects(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<StoredProject>, sqlx::Error> {
    sqlx::query_as::<_, StoredProject>(
        "SELECT project_id, path_with_namespace, default_branch, production_branch, accessible,
                decision, out_of_scope_reason, decided_by_member_id, decided_at, last_seen_at
         FROM gitlab_projects
         WHERE workspace_id = $1 AND decision = 'selected'
         ORDER BY project_id ASC",
    )
    .bind(workspace)
    .fetch_all(conn)
    .await
}

fn trimmed_non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

fn effective_branch(
    production_branch: Option<&str>,
    default_branch: Option<&str>,
) -> Option<String> {
    trimmed_non_empty(production_branch)
        .or_else(|| trimmed_non_empty(default_branch))
        .map(str::to_owned)
}

/// Records an operator decision (`selected` or `out_of_scope`) for a project by immutable ID,
/// capturing reachability from `probe`. Locks the existing project row `FOR UPDATE` and purges
/// branch-scoped checkpoints, cached windows, and open emergency MRs whenever the effective
/// `production_branch` changes (325-47, 325-58).
pub(crate) async fn decide_project(
    conn: &mut PgConnection,
    member: &access::Member,
    project_id: i64,
    decision: &str,
    production_branch: Option<&str>,
    out_of_scope_reason: Option<&str>,
    probe: Result<&GitLabProject, SourceError>,
) -> Result<StoredProject, sqlx::Error> {
    let existing_branches: Option<(Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT production_branch, default_branch FROM gitlab_projects
         WHERE workspace_id = $1 AND project_id = $2
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(project_id)
    .fetch_optional(&mut *conn)
    .await?;
    let old_effective = existing_branches
        .as_ref()
        .and_then(|(prod, def)| effective_branch(prod.as_deref(), def.as_deref()));

    let (path, default_branch, accessible) = match probe {
        Ok(project) => (
            project.path_with_namespace.trim().to_owned(),
            project.default_branch.clone(),
            true,
        ),
        Err(_) => (format!("project/{project_id}"), None, false),
    };
    let row = sqlx::query_as::<_, StoredProject>(
        "INSERT INTO gitlab_projects
             (workspace_id, project_id, path_with_namespace, default_branch, production_branch,
              accessible, decision, out_of_scope_reason, decided_by_member_id, decided_at,
              last_seen_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, statement_timestamp(), statement_timestamp())
         ON CONFLICT (workspace_id, project_id) DO UPDATE SET
             path_with_namespace = CASE WHEN EXCLUDED.accessible
                                        THEN EXCLUDED.path_with_namespace
                                        ELSE gitlab_projects.path_with_namespace END,
             default_branch = CASE WHEN EXCLUDED.accessible
                                   THEN EXCLUDED.default_branch
                                   ELSE gitlab_projects.default_branch END,
             production_branch = EXCLUDED.production_branch,
             accessible = EXCLUDED.accessible,
             decision = EXCLUDED.decision,
             out_of_scope_reason = EXCLUDED.out_of_scope_reason,
             decided_by_member_id = EXCLUDED.decided_by_member_id,
             decided_at = statement_timestamp(),
             last_seen_at = statement_timestamp()
         RETURNING project_id, path_with_namespace, default_branch, production_branch, accessible,
                   decision, out_of_scope_reason, decided_by_member_id, decided_at, last_seen_at",
    )
    .bind(&member.workspace_id)
    .bind(project_id)
    .bind(path)
    .bind(default_branch)
    .bind(production_branch)
    .bind(accessible)
    .bind(decision)
    .bind(out_of_scope_reason)
    .bind(&member.member_id)
    .fetch_one(&mut *conn)
    .await?;

    let new_effective = effective_branch(
        row.production_branch.as_deref(),
        row.default_branch.as_deref(),
    );
    if old_effective != new_effective {
        sqlx::query(
            "DELETE FROM gitlab_collection_checkpoints WHERE workspace_id = $1 AND project_id = $2",
        )
        .bind(&member.workspace_id)
        .bind(project_id)
        .execute(&mut *conn)
        .await?;
        sqlx::query(
            "DELETE FROM gitlab_collection_windows WHERE workspace_id = $1 AND project_id = $2",
        )
        .bind(&member.workspace_id)
        .bind(project_id)
        .execute(&mut *conn)
        .await?;
        sqlx::query(
            "DELETE FROM gitlab_open_emergency_mrs WHERE workspace_id = $1 AND project_id = $2",
        )
        .bind(&member.workspace_id)
        .bind(project_id)
        .execute(&mut *conn)
        .await?;
    }

    access::event(
        conn,
        &member.workspace_id,
        &member.member_id,
        "gitlab_project_decided",
        None,
    )
    .await?;
    Ok(row)
}

struct ObservedActor {
    user_id: Option<i64>,
    username: String,
}

fn collect_project_identities(
    target: &mut BTreeMap<(i64, String), ObservedActor>,
    project_id: i64,
    actors: &[GitLabActor],
) {
    for actor in actors {
        let username = actor.username.trim();
        if username.is_empty() {
            continue;
        }
        let user_id = i64::try_from(actor.id).ok().filter(|&id| id > 0);
        let lower = username.to_ascii_lowercase();
        match target.entry((project_id, lower)) {
            Entry::Occupied(mut entry) => {
                let existing = entry.get_mut();
                if user_id.is_some() {
                    existing.user_id = user_id;
                }
                existing.username = username.to_owned();
            }
            Entry::Vacant(entry) => {
                entry.insert(ObservedActor {
                    user_id,
                    username: username.to_owned(),
                });
            }
        }
    }
}

fn collect_observed_mrs(
    target: &mut BTreeMap<(i64, i64), ObservedActor>,
    project_id: i64,
    mrs: &[(i64, GitLabActor)],
) {
    for (merge_request_iid, author) in mrs {
        let username = author.username.trim();
        if *merge_request_iid <= 0 || username.is_empty() {
            continue;
        }
        let author_id = i64::try_from(author.id).ok().filter(|&id| id > 0);
        match target.entry((project_id, *merge_request_iid)) {
            Entry::Occupied(mut entry) => {
                let existing = entry.get_mut();
                if author_id.is_some() {
                    existing.user_id = author_id;
                }
                existing.username = username.to_owned();
            }
            Entry::Vacant(entry) => {
                entry.insert(ObservedActor {
                    user_id: author_id,
                    username: username.to_owned(),
                });
            }
        }
    }
}

/// Persists observed GitLab project identities (`PR.7`) followed by observed MR authors (`PR.8`)
/// in canonical ascending primary-key (`COLLATE "C"`) order, strictly after all `checks`
/// (`L3(S, CR)`) writes and before `access_events` (`L3(S, AL)`), matching
/// `audit::evidence_retention::engine`.
async fn flush_observed_identities_and_mrs(
    conn: &mut PgConnection,
    workspace: &str,
    identities: &BTreeMap<(i64, String), ObservedActor>,
    mrs: &BTreeMap<(i64, i64), ObservedActor>,
) -> Result<(), sqlx::Error> {
    for ((project_id, username_lower), actor) in identities {
        sqlx::query(
            "INSERT INTO gitlab_project_identities
                 (workspace_id, project_id, username_lower, gitlab_user_id, username, last_seen_at)
             VALUES ($1, $2, $3, $4, $5, statement_timestamp())
             ON CONFLICT (workspace_id, project_id, username_lower) DO UPDATE SET
                 gitlab_user_id = COALESCE(EXCLUDED.gitlab_user_id, gitlab_project_identities.gitlab_user_id),
                 username = EXCLUDED.username,
                 last_seen_at = statement_timestamp()",
        )
        .bind(workspace)
        .bind(*project_id)
        .bind(username_lower)
        .bind(actor.user_id)
        .bind(&actor.username)
        .execute(&mut *conn)
        .await?;
    }
    for ((project_id, merge_request_iid), actor) in mrs {
        sqlx::query(
            "INSERT INTO gitlab_observed_mrs
                 (workspace_id, project_id, merge_request_iid, author_user_id, author_username,
                  updated_at)
             VALUES ($1, $2, $3, $4, $5, statement_timestamp())
             ON CONFLICT (workspace_id, project_id, merge_request_iid) DO UPDATE SET
                 author_user_id = COALESCE(EXCLUDED.author_user_id, gitlab_observed_mrs.author_user_id),
                 author_username = EXCLUDED.author_username,
                 updated_at = statement_timestamp()",
        )
        .bind(workspace)
        .bind(*project_id)
        .bind(*merge_request_iid)
        .bind(actor.user_id)
        .bind(&actor.username)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Persists GitLab user identities observed by the connector for `(workspace, project_id)` so
/// `POST /retrospective-approvals` verifies that the supplied approver username names a known
/// identity read for that project (325-48).
pub(crate) async fn upsert_project_identities(
    conn: &mut PgConnection,
    workspace: &str,
    project_id: i64,
    actors: &[GitLabActor],
) -> Result<(), sqlx::Error> {
    let mut deduped: BTreeMap<(i64, String), ObservedActor> = BTreeMap::new();
    collect_project_identities(&mut deduped, project_id, actors);
    flush_observed_identities_and_mrs(conn, workspace, &deduped, &BTreeMap::new()).await
}

/// Test helper exposing disconnected target-switch `save_connection` to integration tests in
/// `open-compliance-api`.
#[cfg(any(test, feature = "test-support"))]
pub async fn save_connection_for_test(
    conn: &mut PgConnection,
    member: &access::Member,
    base_url: &str,
    sealed_token: &[u8],
) -> Result<bool, sqlx::Error> {
    let meta = TokenMetadata {
        name: "test-token".to_owned(),
        scopes: vec!["read_api".to_owned()],
        expires_at: None,
    };
    let input = ConnectInput {
        base_url,
        ca_cert_pem: None,
        sealed_token,
        token_metadata: &meta,
        token_expiry_warning_days: None,
        interval_hours: None,
        schedule_enabled: false,
    };
    Ok(save_connection(conn, member, &input).await?.is_ok())
}

/// Test helper exposing globally sorted multi-project GitLab identity and MR author flushes to
/// integration tests in `open-compliance-api`.
#[cfg(any(test, feature = "test-support"))]
pub async fn sync_observed_projects_for_test(
    conn: &mut PgConnection,
    workspace: &str,
    project_identities: &[(i64, u64, &str)],
    project_mrs: &[(i64, i64, u64, &str)],
) -> Result<(), sqlx::Error> {
    let mut identities: BTreeMap<(i64, String), ObservedActor> = BTreeMap::new();
    for &(project_id, user_id, username) in project_identities {
        let actor = GitLabActor {
            id: user_id,
            username: username.to_owned(),
            name: String::new(),
        };
        collect_project_identities(&mut identities, project_id, &[actor]);
    }
    let mut mrs: BTreeMap<(i64, i64), ObservedActor> = BTreeMap::new();
    for &(project_id, mr_iid, user_id, username) in project_mrs {
        let actor = GitLabActor {
            id: user_id,
            username: username.to_owned(),
            name: String::new(),
        };
        collect_observed_mrs(&mut mrs, project_id, &[(mr_iid, actor)]);
    }
    flush_observed_identities_and_mrs(conn, workspace, &identities, &mrs).await
}

/// Looks up a previously read GitLab identity for `(workspace, project_id)` by case-insensitive
/// username. Returns `(gitlab_user_id, canonical_username)` when known.
pub(crate) async fn find_project_identity(
    conn: &mut PgConnection,
    workspace: &str,
    project_id: i64,
    username: &str,
) -> Result<Option<(Option<i64>, String)>, sqlx::Error> {
    let lower = username.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return Ok(None);
    }
    sqlx::query_as(
        "SELECT gitlab_user_id, username FROM gitlab_project_identities
         WHERE workspace_id = $1 AND project_id = $2 AND username_lower = $3",
    )
    .bind(workspace)
    .bind(project_id)
    .bind(lower)
    .fetch_optional(conn)
    .await
}

/// Returns the observed `(author_user_id, author_username)` for `(workspace, project_id, mr_iid)`
/// if the connector has read that merge request (checking both carried-forward open emergency MRs
/// and the observed MR author index).
pub(crate) async fn known_mr_author(
    conn: &mut PgConnection,
    workspace: &str,
    project_id: i64,
    merge_request_iid: i64,
) -> Result<Option<(Option<i64>, String)>, sqlx::Error> {
    if let Some((author_id, author_username)) = sqlx::query_as::<_, (Option<i64>, Option<String>)>(
        "SELECT NULLIF(observed_mr->'author'->>'id', '')::bigint,
                NULLIF(btrim(observed_mr->'author'->>'username'), '')
         FROM gitlab_open_emergency_mrs
         WHERE workspace_id = $1 AND project_id = $2 AND merge_request_iid = $3",
    )
    .bind(workspace)
    .bind(project_id)
    .bind(merge_request_iid)
    .fetch_optional(&mut *conn)
    .await?
        && let Some(username) = author_username
    {
        return Ok(Some((author_id, username)));
    }
    sqlx::query_as(
        "SELECT author_user_id, author_username FROM gitlab_observed_mrs
         WHERE workspace_id = $1 AND project_id = $2 AND merge_request_iid = $3",
    )
    .bind(workspace)
    .bind(project_id)
    .bind(merge_request_iid)
    .fetch_optional(conn)
    .await
}

/// Records or replaces a retrospective approval stamped server-side with `statement_timestamp()`.
/// Per 325-48, `approver_gitlab_username` is required and a later valid approval replaces an
/// earlier one (`ON CONFLICT DO UPDATE`) so a record is never permanently locked.
pub(crate) async fn record_retrospective_approval(
    conn: &mut PgConnection,
    member: &access::Member,
    project_id: i64,
    merge_request_iid: i64,
    approver_gitlab_username: &str,
    reason: &str,
    approval_url: Option<&str>,
) -> Result<RetrospectiveApprovalReceipt, sqlx::Error> {
    let normalized_username = approver_gitlab_username.trim().to_owned();
    let trimmed_reason = reason.trim();
    let (approver_email, recorded_by_name): (Option<String>, Option<String>) =
        sqlx::query_as(concat!(
            "SELECT contact_email, ",
            profile_display_name_sql!(),
            " FROM workspace_member_profiles WHERE workspace_id = $1 AND member_id = $2"
        ))
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .fetch_optional(&mut *conn)
        .await?
        .unwrap_or_default();

    let approved_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO gitlab_retrospective_approvals
             (workspace_id, project_id, merge_request_iid, approver_member_id,
              approver_gitlab_username, approver_email, approved_at, reason, approval_url)
         VALUES ($1, $2, $3, $4, $5, $6, statement_timestamp(), $7, $8)
         ON CONFLICT (workspace_id, project_id, merge_request_iid) DO UPDATE SET
             approver_member_id = EXCLUDED.approver_member_id,
             approver_gitlab_username = EXCLUDED.approver_gitlab_username,
             approver_email = EXCLUDED.approver_email,
             approved_at = statement_timestamp(),
             reason = EXCLUDED.reason,
             approval_url = EXCLUDED.approval_url
         RETURNING approved_at",
    )
    .bind(&member.workspace_id)
    .bind(project_id)
    .bind(merge_request_iid)
    .bind(&member.member_id)
    .bind(&normalized_username)
    .bind(&approver_email)
    .bind(trimmed_reason)
    .bind(approval_url)
    .fetch_one(&mut *conn)
    .await?;

    access::event(
        conn,
        &member.workspace_id,
        &member.member_id,
        "gitlab_retrospective_approved",
        None,
    )
    .await?;
    Ok(RetrospectiveApprovalReceipt {
        approver_member_id: member.member_id.clone(),
        approver_gitlab_username: Some(normalized_username),
        approver_email,
        approved_at,
        reason: trimmed_reason.to_owned(),
        recorded_by_name,
        approval_url: approval_url.map(str::to_owned),
    })
}

async fn retrospective_approvals_for_project(
    conn: &mut PgConnection,
    workspace: &str,
    project_id: i64,
) -> Result<HashMap<i64, RetrospectiveApprovalReceipt>, sqlx::Error> {
    #[allow(clippy::type_complexity)]
    let rows = sqlx::query_as::<
        _,
        (
            i64,
            String,
            Option<String>,
            Option<String>,
            DateTime<Utc>,
            String,
            Option<String>,
            Option<String>,
        ),
    >(concat!(
        "SELECT r.merge_request_iid, r.approver_member_id, r.approver_gitlab_username,
                COALESCE(r.approver_email, p.contact_email) AS approver_email,
                r.approved_at, r.reason, ",
        profile_display_name_sql!("p"),
        ", r.approval_url
         FROM gitlab_retrospective_approvals r
         LEFT JOIN workspace_member_profiles p
           ON p.workspace_id = r.workspace_id AND p.member_id = r.approver_member_id
         WHERE r.workspace_id = $1 AND r.project_id = $2"
    ))
    .bind(workspace)
    .bind(project_id)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(
                iid,
                approver_member_id,
                approver_gitlab_username,
                approver_email,
                approved_at,
                reason,
                recorded_by_name,
                approval_url,
            )| {
                (
                    iid,
                    RetrospectiveApprovalReceipt {
                        approver_member_id,
                        approver_gitlab_username,
                        approver_email,
                        approved_at,
                        reason,
                        recorded_by_name,
                        approval_url,
                    },
                )
            },
        )
        .collect())
}

async fn project_checkpoint(
    conn: &mut PgConnection,
    workspace: &str,
    project_id: i64,
    production_branch: &str,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
        "SELECT checkpoint FROM gitlab_collection_checkpoints
         WHERE workspace_id = $1 AND project_id = $2 AND production_branch = $3",
    )
    .bind(workspace)
    .bind(project_id)
    .bind(production_branch)
    .fetch_optional(conn)
    .await?
    .flatten())
}

async fn project_approval_features_available(
    conn: &mut PgConnection,
    workspace: &str,
    project_id: i64,
) -> Result<Option<bool>, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, Option<bool>>(
        "SELECT approval_features_available FROM gitlab_projects
         WHERE workspace_id = $1 AND project_id = $2",
    )
    .bind(workspace)
    .bind(project_id)
    .fetch_optional(conn)
    .await?
    .flatten())
}

async fn open_emergency_mrs_for_project(
    conn: &mut PgConnection,
    workspace: &str,
    project_id: i64,
    production_branch: &str,
) -> Result<Vec<MrReceipt>, sqlx::Error> {
    let rows: Vec<Json<MrReceipt>> = sqlx::query_scalar(
        "SELECT observed_mr FROM gitlab_open_emergency_mrs
         WHERE workspace_id = $1 AND project_id = $2 AND production_branch = $3
         ORDER BY merge_request_iid ASC",
    )
    .bind(workspace)
    .bind(project_id)
    .bind(production_branch)
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|row| row.0).collect())
}

async fn upsert_open_emergency_mr(
    conn: &mut PgConnection,
    workspace: &str,
    project_id: i64,
    production_branch: &str,
    mr: &MrReceipt,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO gitlab_open_emergency_mrs
             (workspace_id, project_id, merge_request_iid, production_branch, observed_mr,
              updated_at)
         VALUES ($1, $2, $3, $4, $5, statement_timestamp())
         ON CONFLICT (workspace_id, project_id, merge_request_iid) DO UPDATE SET
             production_branch = EXCLUDED.production_branch,
             observed_mr = EXCLUDED.observed_mr,
             updated_at = statement_timestamp()",
    )
    .bind(workspace)
    .bind(project_id)
    .bind(mr.mr_iid)
    .bind(production_branch)
    .bind(Json(mr))
    .execute(conn)
    .await?;
    Ok(())
}

async fn delete_open_emergency_mr(
    conn: &mut PgConnection,
    workspace: &str,
    project_id: i64,
    merge_request_iid: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM gitlab_open_emergency_mrs
         WHERE workspace_id = $1 AND project_id = $2 AND merge_request_iid = $3",
    )
    .bind(workspace)
    .bind(project_id)
    .bind(merge_request_iid)
    .execute(conn)
    .await?;
    Ok(())
}

async fn completed_window_check_ids(
    conn: &mut PgConnection,
    workspace: &str,
    project_id: i64,
    production_branch: &str,
    window_from: DateTime<Utc>,
    window_until: DateTime<Utc>,
) -> Result<Option<Vec<String>>, sqlx::Error> {
    sqlx::query_scalar::<_, Vec<String>>(
        "SELECT check_ids FROM gitlab_collection_windows
         WHERE workspace_id = $1 AND project_id = $2 AND production_branch = $3
           AND window_from = $4 AND window_until = $5 AND complete = true",
    )
    .bind(workspace)
    .bind(project_id)
    .bind(production_branch)
    .bind(window_from)
    .bind(window_until)
    .fetch_optional(conn)
    .await
}

pub(crate) async fn latest_run(
    conn: &mut PgConnection,
    workspace: &str,
    expiry_warning: Option<TokenExpiryWarning>,
) -> Result<Option<RunSummary>, sqlx::Error> {
    #[allow(clippy::type_complexity)]
    let row = sqlx::query_as::<
        _,
        (
            i64,
            String,
            String,
            Option<String>,
            DateTime<Utc>,
            DateTime<Utc>,
            bool,
            Option<String>,
            Json<Vec<RecordedCheck>>,
        ),
    >(
        "SELECT id, base_url, trigger, requested_by_member_id, started_at, finished_at,
                complete, failure, checks
         FROM gitlab_runs
         WHERE workspace_id = $1
         ORDER BY id DESC
         LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(
        |(
            id,
            base_url,
            trigger,
            requested_by_member_id,
            started_at,
            finished_at,
            complete,
            failure,
            checks,
        )| RunSummary {
            id,
            base_url,
            trigger,
            requested_by_member_id,
            started_at,
            finished_at,
            complete,
            failure,
            checks: checks.0,
            token_expiry_warning: expiry_warning,
        },
    ))
}

fn error_priority(error: SourceError) -> u8 {
    match error {
        SourceError::Authentication => 0,
        SourceError::RateLimited => 1,
        SourceError::ScopeDenied => 2,
        SourceError::ProjectUnreachable => 3,
        SourceError::PaginationGap => 4,
        SourceError::ResponseTooLarge => 5,
        SourceError::InvalidResponse => 6,
        SourceError::Unavailable => 7,
        SourceError::PlanUnavailable => 8,
    }
}

fn merge_error(
    current: Option<SourceError>,
    candidate: Option<SourceError>,
) -> Option<SourceError> {
    match (current, candidate) {
        (None, other) | (other, None) => other,
        (Some(a), Some(b)) => Some(if error_priority(a) <= error_priority(b) {
            a
        } else {
            b
        }),
    }
}

fn is_abort_error(error: SourceError) -> bool {
    matches!(
        error,
        SourceError::RateLimited | SourceError::Authentication
    )
}

/// One collected MR window for a project (kept strictly separate from as-of project config checks).
struct MrWindowOutcome {
    window_from: DateTime<Utc>,
    window_until: DateTime<Utc>,
    reused_mr_check_ids: Option<Vec<String>>,
    mr_result: Option<CheckResult>,
    mr_api_complete: bool,
    advance_checkpoint: bool,
    cache_window: bool,
    failure: Option<String>,
    mr_receipts: Vec<MrReceipt>,
    open_emergency_mrs: Vec<MrReceipt>,
    resolved_emergency_iids: Vec<i64>,
    drop_from_carry_iids: Vec<i64>,
    failed_carry_mrs: Vec<MrReceipt>,
}

struct ProjectCollectionOutcome {
    project: StoredProject,
    live_project: Option<GitLabProject>,
    observed_branch: Option<String>,
    accessible_update: Option<bool>,
    approval_features_available: Option<bool>,
    mr_windows: Vec<MrWindowOutcome>,
    config_results: Vec<CheckResult>,
    observed_identities: Vec<GitLabActor>,
    observed_mrs: Vec<(i64, GitLabActor)>,
    api_error: Option<SourceError>,
    catch_up_complete: bool,
    catch_up_incomplete_reason: Option<&'static str>,
}

async fn claim_manual_lease(
    pool: &PgPool,
    workspace: &str,
    state: &AppState,
    headers: &HeaderMap,
    member: &access::Member,
) -> Result<(StoredConnection, ClaimedLease), RunError> {
    let mut tx = pool.begin().await?;
    // Verify the operator's session, role/presets, and sign-in policy BEFORE acquiring
    // connector locks or mutating `claim_fence`/`lease_until` (325-65).
    if let Err(failure) = access::require_same_member(&mut tx, state, headers, member).await {
        let _ = tx.rollback().await;
        return Err(RunError::Refused(failure.status(), failure.code()));
    }
    if connector_inventory::disconnected_held(&mut tx, workspace, Provider::Gitlab).await? {
        let _ = tx.rollback().await;
        return Err(RunError::Disconnected);
    }
    let Some(existing) = connection(&mut tx, workspace, true).await? else {
        let _ = tx.rollback().await;
        return Err(RunError::NotConnected);
    };
    if existing.disconnected_at.is_some() {
        let _ = tx.rollback().await;
        return Err(RunError::NotConnected);
    }
    let active_lease: bool = sqlx::query_scalar(
        "SELECT COALESCE(lease_until > statement_timestamp(), false)
         FROM gitlab_connections WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_one(&mut *tx)
    .await?;
    if active_lease {
        let _ = tx.rollback().await;
        return Err(RunError::RunInProgress);
    }
    let (claim_fence, lease_until): (i64, DateTime<Utc>) = sqlx::query_as(
        "UPDATE gitlab_connections
         SET lease_until = statement_timestamp() + make_interval(secs => $2),
             next_due_at = CASE WHEN schedule_enabled AND next_due_at <= statement_timestamp()
                 THEN statement_timestamp() + make_interval(hours => interval_hours)
                 ELSE next_due_at END,
             claim_fence = claim_fence + 1,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1
         RETURNING claim_fence, lease_until",
    )
    .bind(workspace)
    .bind(f64::from(LEASE_SECONDS))
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((
        existing,
        ClaimedLease {
            claim_fence,
            lease_until,
        },
    ))
}

async fn release_lease_matching(pool: &PgPool, workspace: &str, claim: ClaimedLease) {
    let _ = sqlx::query(
        "UPDATE gitlab_connections
         SET lease_until = NULL,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND claim_fence = $2 AND lease_until = $3",
    )
    .bind(workspace)
    .bind(claim.claim_fence)
    .bind(claim.lease_until)
    .execute(pool)
    .await;
}

/// Ends the lease of a run that could not be recorded and makes the next read due within
/// [`UNRECORDED_RETRY_HOURS`]. A scheduled claim leaves the due time in the past, so without this
/// the schedule would read GitLab again at every poll for as long as the database refuses the run.
async fn release_unrecorded_lease(pool: &PgPool, workspace: &str, claim: ClaimedLease) {
    let _ = sqlx::query(
        "UPDATE gitlab_connections
         SET lease_until = NULL,
             next_due_at = CASE
                 WHEN NOT schedule_enabled THEN next_due_at
                 WHEN next_due_at > statement_timestamp()
                     THEN LEAST(next_due_at, statement_timestamp() + make_interval(hours => $4))
                 ELSE statement_timestamp() + make_interval(hours => $4) END,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND claim_fence = $2 AND lease_until = $3",
    )
    .bind(workspace)
    .bind(claim.claim_fence)
    .bind(claim.lease_until)
    .bind(UNRECORDED_RETRY_HOURS)
    .execute(pool)
    .await;
}

/// Runs one GitLab collection pass across all selected projects for `workspace`, enforcing:
/// - `connector_inventory` disconnect checks before and inside every post-HTTP write transaction,
/// - `base_url` re-validation under `config.secure()` on every run,
/// - immediate stop on HTTP `429 RateLimited` or `401 Authentication`,
/// - bounded `collection_catch_up` windows when catching up behind `started_at`,
/// - MR window idempotency decoupled from as-of project config checks,
/// - open emergency MR carry-forward (`gitlab_open_emergency_mrs`) with branch checkpoints
///   advancing past persisted open emergency MRs and holding only on unset emergency settings
///   (325-47, 325-64),
/// - exact `(claim_fence, lease_until)` matched lease release on every error path (325-60).
pub(crate) async fn collect_workspace(
    pool: &PgPool,
    config: &Config,
    workspace: &str,
    trigger: Trigger<'_>,
    explicit_window: Option<ExplicitWindow>,
) -> Result<RunSummary, RunError> {
    let budget_duration = Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()));
    collect_workspace_with_options(
        pool,
        config,
        workspace,
        trigger,
        explicit_window,
        budget_duration,
        None,
    )
    .await
}

#[cfg(test)]
pub(crate) async fn collect_workspace_with_budget(
    pool: &PgPool,
    config: &Config,
    workspace: &str,
    trigger: Trigger<'_>,
    explicit_window: Option<ExplicitWindow>,
    budget_duration: Duration,
) -> Result<RunSummary, RunError> {
    collect_workspace_with_options(
        pool,
        config,
        workspace,
        trigger,
        explicit_window,
        budget_duration,
        None,
    )
    .await
}

async fn collect_workspace_with_options(
    pool: &PgPool,
    config: &Config,
    workspace: &str,
    trigger: Trigger<'_>,
    explicit_window: Option<ExplicitWindow>,
    budget_duration: Duration,
    clock_now: Option<DateTime<Utc>>,
) -> Result<RunSummary, RunError> {
    let started_at = clock_now.unwrap_or_else(Utc::now).trunc_subsecs(6);
    if let Some(window) = explicit_window
        && (window.from >= window.until || window.until > started_at)
    {
        return Err(RunError::InvalidWindow);
    }

    let (stored, claim) = match &trigger {
        Trigger::Scheduled { claim } => {
            let check = async {
                let mut conn = pool.acquire().await?;
                if connector_inventory::disconnected_held(&mut conn, workspace, Provider::Gitlab)
                    .await?
                {
                    return Err(RunError::Disconnected);
                }
                let Some(stored) = connection(&mut conn, workspace, false).await? else {
                    return Err(RunError::NotConnected);
                };
                if stored.disconnected_at.is_some()
                    || stored.claim_fence != claim.claim_fence
                    || stored.lease_until != Some(claim.lease_until)
                {
                    return Err(RunError::NotConnected);
                }
                Ok(stored)
            }
            .await;
            match check {
                Ok(stored) => (stored, *claim),
                Err(err @ (RunError::Database | RunError::ServerBusy)) => {
                    release_unrecorded_lease(pool, workspace, *claim).await;
                    return Err(err);
                }
                Err(err) => {
                    release_lease_matching(pool, workspace, *claim).await;
                    return Err(err);
                }
            }
        }
        Trigger::Manual {
            state,
            headers,
            member,
        } => claim_manual_lease(pool, workspace, state, headers, member).await?,
    };

    let result = collect_workspace_claimed(
        pool,
        config,
        workspace,
        &trigger,
        explicit_window,
        budget_duration,
        clock_now,
        started_at,
        stored,
        claim,
    )
    .await;
    match &result {
        Err(RunError::Database | RunError::ServerBusy) => {
            release_unrecorded_lease(pool, workspace, claim).await;
        }
        Err(_) => release_lease_matching(pool, workspace, claim).await,
        Ok(_) => {}
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn collect_workspace_claimed(
    pool: &PgPool,
    config: &Config,
    workspace: &str,
    trigger: &Trigger<'_>,
    explicit_window: Option<ExplicitWindow>,
    budget_duration: Duration,
    clock_now: Option<DateTime<Utc>>,
    started_at: DateTime<Utc>,
    stored: StoredConnection,
    claim: ClaimedLease,
) -> Result<RunSummary, RunError> {
    let (selected, retros_by_project, approval_avail_by_project, mr_settings, rule_settings) = {
        let mut conn = pool.acquire().await?;
        let selected = selected_projects(&mut conn, workspace).await?;
        let mut retros_by_project = HashMap::new();
        let mut approval_avail_by_project = HashMap::new();
        for project in &selected {
            let retros =
                retrospective_approvals_for_project(&mut conn, workspace, project.project_id)
                    .await?;
            retros_by_project.insert(project.project_id, retros);
            let avail =
                project_approval_features_available(&mut conn, workspace, project.project_id)
                    .await?;
            approval_avail_by_project.insert(project.project_id, avail);
        }
        let mr_settings =
            test_settings::resolve(&mut conn, workspace, &rules::PARAMETERS[0]).await?;
        let rule_settings =
            test_settings::resolve(&mut conn, workspace, &rules::PARAMETERS[1]).await?;
        (
            selected,
            retros_by_project,
            approval_avail_by_project,
            mr_settings,
            rule_settings,
        )
    };

    let interval_hours = i64::from(stored.interval_hours.unwrap_or(24).clamp(1, 168));
    let run_started_instant = Instant::now();
    let deadline = run_started_instant + budget_duration;

    let token = stored
        .sealed_token
        .as_deref()
        .and_then(|bytes| config.seal().open(workspace, &stored.base_url, bytes));
    // Re-validate stored `base_url` (including DNS/IP checks when `config.secure()` is true) on every run.
    let client = GitLabClient::connect_validated(
        &stored.base_url,
        stored.ca_cert_pem.as_deref(),
        config.secure(),
    )
    .await;

    let mut refreshed_token_meta: Option<TokenMetadata> = None;
    let mut top_error: Option<SourceError> = None;
    let mut outcomes: Vec<ProjectCollectionOutcome> = Vec::with_capacity(selected.len());
    let mut resume = Resume::Interval;

    match (token, client) {
        (None, _) => {
            top_error = Some(SourceError::Authentication);
            let finished_at = Utc::now().trunc_subsecs(6);
            for project in selected {
                let (win_from, win_until) =
                    default_single_window(explicit_window, None, interval_hours, started_at);
                outcomes.push(project_error_outcome(
                    project,
                    win_from,
                    win_until,
                    started_at,
                    finished_at,
                    SourceError::Authentication,
                    &mr_settings,
                    &rule_settings,
                ));
            }
        }
        (Some(_), Err(_)) => {
            top_error = Some(SourceError::Unavailable);
            let finished_at = Utc::now().trunc_subsecs(6);
            for project in selected {
                let (win_from, win_until) =
                    default_single_window(explicit_window, None, interval_hours, started_at);
                outcomes.push(project_error_outcome(
                    project,
                    win_from,
                    win_until,
                    started_at,
                    finished_at,
                    SourceError::Unavailable,
                    &mr_settings,
                    &rule_settings,
                ));
            }
        }
        (Some(token), Ok(client)) => {
            let mut aborted_error: Option<SourceError> = None;
            match client.inspect_token(&token, Some(deadline)).await {
                Ok(meta) => {
                    refreshed_token_meta = Some(meta);
                }
                Err(error) => {
                    top_error = merge_error(top_error, Some(error));
                    if is_abort_error(error) {
                        aborted_error = Some(error);
                    }
                }
            }

            if let Some(abort) = aborted_error {
                // Stop immediately on 429 RateLimited or 401 Authentication from `inspect_token`:
                // do NOT issue further HTTP calls to any selected project.
                let finished_at = Utc::now().trunc_subsecs(6);
                for project in selected {
                    let (win_from, win_until) =
                        default_single_window(explicit_window, None, interval_hours, started_at);
                    outcomes.push(project_error_outcome(
                        project,
                        win_from,
                        win_until,
                        started_at,
                        finished_at,
                        abort,
                        &mr_settings,
                        &rule_settings,
                    ));
                }
            } else {
                for project in selected {
                    if let Some(abort) = aborted_error {
                        let finished_at = Utc::now().trunc_subsecs(6);
                        let (win_from, win_until) = default_single_window(
                            explicit_window,
                            None,
                            interval_hours,
                            started_at,
                        );
                        outcomes.push(project_error_outcome(
                            project,
                            win_from,
                            win_until,
                            started_at,
                            finished_at,
                            abort,
                            &mr_settings,
                            &rule_settings,
                        ));
                        continue;
                    }
                    let retros = retros_by_project
                        .get(&project.project_id)
                        .cloned()
                        .unwrap_or_default();
                    let stored_avail = approval_avail_by_project
                        .get(&project.project_id)
                        .copied()
                        .flatten();
                    let (outcome, proj_resume, proj_abort) = collect_single_project(
                        pool,
                        workspace,
                        &client,
                        &token,
                        &project,
                        stored_avail,
                        explicit_window,
                        interval_hours,
                        clock_now,
                        started_at,
                        run_started_instant,
                        budget_duration,
                        deadline,
                        &retros,
                        &mr_settings,
                        &rule_settings,
                    )
                    .await?;
                    if let Some(err) = outcome.api_error {
                        top_error = merge_error(top_error, Some(err));
                    }
                    if let Some(err) = proj_abort {
                        top_error = merge_error(top_error, Some(err));
                        aborted_error = Some(err);
                    }
                    resume = combine_resume(resume, proj_resume);
                    outcomes.push(outcome);
                }
            }
        }
    }

    let finished_at = clock_now.unwrap_or_else(Utc::now).trunc_subsecs(6);

    let mut tx = pool.begin().await?;
    let (trigger_str, requested_by) = match trigger {
        Trigger::Manual {
            state,
            headers,
            member,
        } => {
            if let Err(failure) = access::require_same_member(&mut tx, state, headers, member).await
            {
                let _ = tx.rollback().await;
                return Err(RunError::Refused(failure.status(), failure.code()));
            }
            ("manual", Some(member.member_id.as_str()))
        }
        Trigger::Scheduled { .. } => ("scheduled", None),
    };

    // Enforce central connector inventory disconnect FIRST (`FOR SHARE`), before locking
    // `gitlab_connections` (`FOR UPDATE`), preserving canonical lock order (325-56).
    if connector_inventory::disconnected_held(&mut tx, workspace, Provider::Gitlab).await? {
        let _ = tx.rollback().await;
        return Err(RunError::Disconnected);
    }

    // Re-check connection row under FOR UPDATE and verify exact claimed `(claim_fence, lease_until)`.
    let Some(current) = connection(&mut tx, workspace, true).await? else {
        let _ = tx.rollback().await;
        return Err(RunError::NotConnected);
    };
    if current.disconnected_at.is_some()
        || current.claim_fence != claim.claim_fence
        || current.lease_until != Some(claim.lease_until)
    {
        let _ = tx.rollback().await;
        return Err(RunError::NotConnected);
    }

    if let Some(meta) = &refreshed_token_meta {
        sqlx::query(
            "UPDATE gitlab_connections
             SET token_name = COALESCE($2, token_name),
                 token_scopes = $3,
                 token_expires_at = $4,
                 updated_at = statement_timestamp()
             WHERE workspace_id = $1",
        )
        .bind(workspace)
        .bind(Some(meta.name.as_str()).filter(|name| !name.trim().is_empty()))
        .bind(&meta.scopes)
        .bind(meta.expires_at)
        .execute(&mut *tx)
        .await?;
    }

    let mut recorded_checks: Vec<RecordedCheck> = Vec::new();
    let mut receipt_projects = Vec::new();
    let mut all_complete = top_error.is_none();
    let mut incomplete_reason: Option<&'static str> = None;
    let mut observed_identities: BTreeMap<(i64, String), ObservedActor> = BTreeMap::new();
    let mut observed_mrs: BTreeMap<(i64, i64), ObservedActor> = BTreeMap::new();

    for outcome in outcomes {
        let project_id = outcome.project.project_id;
        let project_path = outcome.live_project.as_ref().map_or_else(
            || outcome.project.path_with_namespace.clone(),
            |project| project.path_with_namespace.clone(),
        );
        if outcome.api_error.is_some() {
            all_complete = false;
        }
        if !outcome.catch_up_complete {
            all_complete = false;
            if incomplete_reason.is_none() {
                incomplete_reason = outcome.catch_up_incomplete_reason;
            }
        }

        // Re-check current effective branch in `gitlab_projects` so a mid-run `decide_project`
        // branch switch cannot commit stale branch checkpoints, windows, or open emergencies.
        let current_branches: Option<(Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT production_branch, default_branch FROM gitlab_projects
             WHERE workspace_id = $1 AND project_id = $2
             FOR UPDATE",
        )
        .bind(workspace)
        .bind(project_id)
        .fetch_optional(&mut *tx)
        .await?;

        if let Some(live) = &outcome.live_project {
            sqlx::query(
                "UPDATE gitlab_projects
                 SET path_with_namespace = $3,
                     default_branch = $4,
                     accessible = true,
                     approval_features_available = COALESCE($5, approval_features_available),
                     last_seen_at = statement_timestamp()
                 WHERE workspace_id = $1 AND project_id = $2",
            )
            .bind(workspace)
            .bind(project_id)
            .bind(live.path_with_namespace.trim())
            .bind(live.default_branch.as_deref())
            .bind(outcome.approval_features_available)
            .execute(&mut *tx)
            .await?;
        } else if let Some(accessible) = outcome.accessible_update {
            sqlx::query(
                "UPDATE gitlab_projects
                 SET accessible = $3,
                     last_seen_at = statement_timestamp()
                 WHERE workspace_id = $1 AND project_id = $2",
            )
            .bind(workspace)
            .bind(project_id)
            .bind(accessible)
            .execute(&mut *tx)
            .await?;
        } else if let Some(avail) = outcome.approval_features_available {
            sqlx::query(
                "UPDATE gitlab_projects
                 SET approval_features_available = $3,
                     last_seen_at = statement_timestamp()
                 WHERE workspace_id = $1 AND project_id = $2",
            )
            .bind(workspace)
            .bind(project_id)
            .bind(avail)
            .execute(&mut *tx)
            .await?;
        }

        // Accumulate observed project identities and MR authors across all projects so they flush
        // in canonical lock order (`PR.7` then `PR.8`, ascending `COLLATE "C"` primary-key order)
        // after all `checks` (`L3(S, CR)`) writes and before `access_events` (`L3(S, AL)`).
        collect_project_identities(
            &mut observed_identities,
            project_id,
            &outcome.observed_identities,
        );
        collect_observed_mrs(&mut observed_mrs, project_id, &outcome.observed_mrs);

        let live_default = outcome
            .live_project
            .as_ref()
            .and_then(|p| p.default_branch.as_deref());
        let current_effective_branch = current_branches.as_ref().and_then(|(prod, stored_def)| {
            effective_branch(prod.as_deref(), live_default.or(stored_def.as_deref()))
        });
        let branch_unchanged = current_effective_branch == outcome.observed_branch;

        // 1. Record / reuse MR window checks (decoupled from as-of project config checks).
        for mr_win in outcome.mr_windows {
            if !mr_win.mr_api_complete {
                all_complete = false;
            }
            if !branch_unchanged {
                all_complete = false;
                continue;
            }
            let existing_in_tx = match mr_win.reused_mr_check_ids {
                Some(ids) => Some(ids),
                None => match outcome.observed_branch.as_deref() {
                    Some(branch) if mr_win.cache_window => {
                        completed_window_check_ids(
                            &mut tx,
                            workspace,
                            project_id,
                            branch,
                            mr_win.window_from,
                            mr_win.window_until,
                        )
                        .await?
                    }
                    _ => None,
                },
            };

            if let Some(existing_ids) = existing_in_tx {
                for check_id in existing_ids {
                    let row = sqlx::query_as::<_, (String, String, String)>(
                        "SELECT r.rule_id, c.status::text, r.coverage
                         FROM connector_check_records r
                         JOIN checks c ON c.workspace_id = r.workspace_id AND c.id = r.check_id
                         WHERE r.workspace_id = $1 AND r.check_id = $2",
                    )
                    .bind(workspace)
                    .bind(&check_id)
                    .fetch_optional(&mut *tx)
                    .await?;
                    if let Some((rule_id, status, cov)) = row {
                        recorded_checks.push(RecordedCheck {
                            check_id,
                            rule_id,
                            project_id,
                            project_path: project_path.clone(),
                            outcome: status,
                            coverage: CoverageState::parse(&cov).unwrap_or(CoverageState::Unknown),
                            reused_window: true,
                        });
                    }
                }
                receipt_projects.push(serde_json::json!({
                    "projectId": project_id,
                    "projectPath": project_path,
                    "windowFrom": mr_win.window_from,
                    "windowUntil": mr_win.window_until,
                    "reusedWindow": true,
                }));
                continue;
            }

            let mut mr_check_ids: Vec<String> = Vec::new();
            if let Some(mr_result) = &mr_win.mr_result {
                let check_id = contract_store::record(&mut tx, workspace, mr_result)
                    .await
                    .map_err(|_| RunError::Database)?;
                mr_check_ids.push(check_id.clone());
                recorded_checks.push(RecordedCheck {
                    check_id,
                    rule_id: mr_result.collection().rule.id.to_owned(),
                    project_id,
                    project_path: project_path.clone(),
                    outcome: mr_result.outcome().as_str().to_owned(),
                    coverage: mr_result.collection().coverage.state(),
                    reused_window: false,
                });
            }

            if let Some(branch) = outcome.observed_branch.as_deref() {
                // Sync carried-forward open emergency MRs ONLY when MR API coverage completed.
                if mr_win.mr_api_complete {
                    for open_mr in &mr_win.open_emergency_mrs {
                        upsert_open_emergency_mr(&mut tx, workspace, project_id, branch, open_mr)
                            .await?;
                    }
                    for resolved_iid in &mr_win.resolved_emergency_iids {
                        delete_open_emergency_mr(&mut tx, workspace, project_id, *resolved_iid)
                            .await?;
                    }
                }

                // Cache branch-scoped MR window check IDs only when complete without open or
                // carried-forward emergency MRs.
                sqlx::query(
                    "INSERT INTO gitlab_collection_windows
                         (workspace_id, project_id, production_branch, window_from, window_until,
                          complete, failure, check_ids, recorded_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, statement_timestamp())
                     ON CONFLICT (workspace_id, project_id, production_branch, window_from, window_until)
                         WHERE complete DO NOTHING",
                )
                .bind(workspace)
                .bind(project_id)
                .bind(branch)
                .bind(mr_win.window_from)
                .bind(mr_win.window_until)
                .bind(mr_win.cache_window)
                .bind(mr_win.failure.as_deref())
                .bind(&mr_check_ids)
                .execute(&mut *tx)
                .await?;

                // Advance the branch checkpoint whenever the MR window completed without
                // unset-emergency-setting holds; open emergency MRs are retained in
                // `gitlab_open_emergency_mrs` and carried forward into subsequent runs
                // (325-47, 325-64).
                if mr_win.advance_checkpoint {
                    sqlx::query(
                        "INSERT INTO gitlab_collection_checkpoints
                             (workspace_id, project_id, production_branch, checkpoint)
                         VALUES ($1, $2, $3, $4)
                         ON CONFLICT (workspace_id, project_id) DO UPDATE SET
                             production_branch = EXCLUDED.production_branch,
                             checkpoint = CASE
                                 WHEN gitlab_collection_checkpoints.production_branch = EXCLUDED.production_branch
                                 THEN GREATEST(
                                     COALESCE(gitlab_collection_checkpoints.checkpoint, EXCLUDED.checkpoint),
                                     EXCLUDED.checkpoint
                                 )
                                 ELSE EXCLUDED.checkpoint
                             END",
                    )
                    .bind(workspace)
                    .bind(project_id)
                    .bind(branch)
                    .bind(mr_win.window_until)
                    .execute(&mut *tx)
                    .await?;
                }
            }

            receipt_projects.push(serde_json::json!({
                "projectId": project_id,
                "projectPath": project_path,
                "windowFrom": mr_win.window_from,
                "windowUntil": mr_win.window_until,
                "complete": mr_win.mr_api_complete,
                "reusedWindow": false,
                "mergeRequests": mr_win.mr_receipts,
            }));
        }

        // 2. Always record fresh as-of project config checks (approval_rule, author_committer,
        //    reset_on_push) — never cached in `gitlab_collection_windows`. Skip branch-bound
        //    approval_rule if production_branch changed mid-run.
        for result in &outcome.config_results {
            if !branch_unchanged
                && result.collection().rule.id == rules::APPROVAL_RULE_ON_PRODUCTION_BRANCH.id
            {
                continue;
            }
            let check_id = contract_store::record(&mut tx, workspace, result)
                .await
                .map_err(|_| RunError::Database)?;
            recorded_checks.push(RecordedCheck {
                check_id,
                rule_id: result.collection().rule.id.to_owned(),
                project_id,
                project_path: project_path.clone(),
                outcome: result.outcome().as_str().to_owned(),
                coverage: result.collection().coverage.state(),
                reused_window: false,
            });
        }
    }

    if !observed_identities.is_empty() || !observed_mrs.is_empty() {
        flush_observed_identities_and_mrs(&mut tx, workspace, &observed_identities, &observed_mrs)
            .await?;
    }

    // Release lease ONLY matching exact claimed `(claim_fence, lease_until)` and compute the
    // updated `next_due_at` for token-expiry-before-next-run evaluation.
    let updated_next_due: Option<DateTime<Utc>> = if matches!(trigger, Trigger::Scheduled { .. }) {
        let hours = current
            .interval_hours
            .filter(|h| INTERVAL_HOURS.contains(h))
            .unwrap_or(24);
        match resume {
            Resume::Interval => sqlx::query_scalar(
                "UPDATE gitlab_connections
                 SET next_due_at = CASE WHEN schedule_enabled
                                        THEN statement_timestamp() + make_interval(hours => $4)
                                        ELSE NULL END,
                     lease_until = NULL,
                     updated_at = statement_timestamp()
                 WHERE workspace_id = $1 AND claim_fence = $2 AND lease_until = $3
                 RETURNING next_due_at",
            )
            .bind(workspace)
            .bind(claim.claim_fence)
            .bind(claim.lease_until)
            .bind(hours)
            .fetch_optional(&mut *tx)
            .await?
            .flatten(),
            Resume::After(wait) => sqlx::query_scalar(
                "UPDATE gitlab_connections
                 SET next_due_at = CASE WHEN schedule_enabled
                                        THEN statement_timestamp() + make_interval(secs => $4)
                                        ELSE NULL END,
                     lease_until = NULL,
                     updated_at = statement_timestamp()
                 WHERE workspace_id = $1 AND claim_fence = $2 AND lease_until = $3
                 RETURNING next_due_at",
            )
            .bind(workspace)
            .bind(claim.claim_fence)
            .bind(claim.lease_until)
            .bind(wait.as_secs_f64())
            .fetch_optional(&mut *tx)
            .await?
            .flatten(),
        }
    } else {
        sqlx::query(
            "UPDATE gitlab_connections
             SET lease_until = NULL,
                 updated_at = statement_timestamp()
             WHERE workspace_id = $1 AND claim_fence = $2 AND lease_until = $3",
        )
        .bind(workspace)
        .bind(claim.claim_fence)
        .bind(claim.lease_until)
        .execute(&mut *tx)
        .await?;
        current
            .schedule_enabled
            .then_some(current.next_due_at)
            .flatten()
    };

    let effective_expires_at = refreshed_token_meta
        .as_ref()
        .map_or(current.token_expires_at, |meta| meta.expires_at);
    let expiry_warning = rules::token_expiry_warning(
        effective_expires_at,
        current.token_expiry_warning_days,
        updated_next_due,
        finished_at,
    );

    health::record_change(
        &mut tx,
        workspace,
        Provider::Gitlab,
        rules::health_change(top_error, expiry_warning.is_some()),
    )
    .await?;

    let run_failure = top_error
        .map(|error| format!("{error}"))
        .or_else(|| incomplete_reason.map(str::to_owned));
    let receipt = serde_json::json!({
        "baseUrl": current.base_url,
        "observedAt": finished_at,
        "projects": receipt_projects,
    });
    let run_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO gitlab_runs
             (workspace_id, base_url, trigger, requested_by_member_id, started_at, finished_at,
              complete, failure, checks, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         RETURNING id",
    )
    .bind(workspace)
    .bind(&current.base_url)
    .bind(trigger_str)
    .bind(requested_by)
    .bind(started_at)
    .bind(finished_at)
    .bind(all_complete)
    .bind(run_failure.as_deref())
    .bind(Json(&recorded_checks))
    .bind(Json(&receipt))
    .fetch_one(&mut *tx)
    .await?;

    if let Some(member_id) = requested_by {
        access::event(&mut tx, workspace, member_id, "gitlab_collected", None).await?;
    }

    tx.commit().await?;
    Ok(RunSummary {
        id: run_id,
        base_url: current.base_url,
        trigger: trigger_str.to_owned(),
        requested_by_member_id: requested_by.map(str::to_owned),
        started_at,
        finished_at,
        complete: all_complete,
        failure: run_failure,
        checks: recorded_checks,
        token_expiry_warning: expiry_warning,
    })
}

fn default_single_window(
    explicit_window: Option<ExplicitWindow>,
    checkpoint: Option<DateTime<Utc>>,
    interval_hours: i64,
    started_at: DateTime<Utc>,
) -> (DateTime<Utc>, DateTime<Utc>) {
    match explicit_window {
        Some(win) => (win.from.trunc_subsecs(6), win.until.trunc_subsecs(6)),
        None => {
            let step = chrono::Duration::hours(interval_hours);
            match checkpoint {
                Some(cp) if cp >= started_at => (
                    (started_at - chrono::Duration::seconds(1)).trunc_subsecs(6),
                    started_at.trunc_subsecs(6),
                ),
                Some(cp) => {
                    let from = cp.trunc_subsecs(6);
                    let until = (from + step).min(started_at).trunc_subsecs(6);
                    (from, until)
                }
                None => {
                    let from = (started_at - step).trunc_subsecs(6);
                    (from, started_at.trunc_subsecs(6))
                }
            }
        }
    }
}

fn combine_resume(current: Resume, next: Resume) -> Resume {
    match (current, next) {
        (Resume::After(a), Resume::After(b)) => Resume::After(a.min(b)),
        (Resume::After(wait), Resume::Interval) | (Resume::Interval, Resume::After(wait)) => {
            Resume::After(wait)
        }
        (Resume::Interval, Resume::Interval) => Resume::Interval,
    }
}

/// Drives bounded catch-up windows (`collection_catch_up`) for one project's merged MR collection.
struct ProjectWindowCollector<'a> {
    pool: &'a PgPool,
    workspace: &'a str,
    client: &'a GitLabClient,
    token: &'a AccessToken,
    project: &'a StoredProject,
    live_path: &'a str,
    production_branch: &'a str,
    max_window: chrono::Duration,
    clock_now: Option<DateTime<Utc>>,
    started_at: DateTime<Utc>,
    deadline: Instant,
    retros: &'a HashMap<i64, RetrospectiveApprovalReceipt>,
    carried_open_emergencies: Vec<MrReceipt>,
    mr_settings: &'a test_settings::Settings,
    windows: Vec<MrWindowOutcome>,
    observed_identities: Vec<GitLabActor>,
    observed_mrs: Vec<(i64, GitLabActor)>,
    first_error: Option<SourceError>,
    abort_error: Option<SourceError>,
    approvers_available_hint: Option<bool>,
}

impl WindowCollector for ProjectWindowCollector<'_> {
    async fn collect(
        &mut self,
        from: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<Step, sqlx::Error> {
        if until - from > self.max_window {
            return Ok(Step::TooLarge {
                reason: "window_exceeds_interval",
                fits_before: Some(from + self.max_window),
            });
        }
        let has_applicable_open_emergency = self
            .carried_open_emergencies
            .iter()
            .any(|mr| mr.merged_at < until);
        let existing = if has_applicable_open_emergency {
            None
        } else {
            let mut conn = self.pool.acquire().await?;
            completed_window_check_ids(
                &mut conn,
                self.workspace,
                self.project.project_id,
                self.production_branch,
                from,
                until,
            )
            .await?
        };

        if let Some(ids) = existing {
            self.windows.push(MrWindowOutcome {
                window_from: from,
                window_until: until,
                reused_mr_check_ids: Some(ids),
                mr_result: None,
                mr_api_complete: true,
                advance_checkpoint: true,
                cache_window: true,
                failure: None,
                mr_receipts: Vec::new(),
                open_emergency_mrs: Vec::new(),
                resolved_emergency_iids: Vec::new(),
                drop_from_carry_iids: Vec::new(),
                failed_carry_mrs: Vec::new(),
            });
            return Ok(Step::Recorded {
                complete: true,
                reason: None,
            });
        }

        let (outcome, err, abort) = collect_mr_window(
            self.client,
            self.token,
            self.project.project_id,
            self.live_path,
            self.production_branch,
            from,
            until,
            self.clock_now,
            self.started_at,
            self.deadline,
            self.retros,
            &self.carried_open_emergencies,
            self.mr_settings,
            &mut self.approvers_available_hint,
            &mut self.observed_identities,
            &mut self.observed_mrs,
        )
        .await;
        if let Some(e) = err {
            self.first_error = merge_error(self.first_error, Some(e));
        }
        if let Some(a) = abort {
            self.abort_error = Some(a);
        }
        let complete = outcome.mr_api_complete;
        if complete {
            // Drop MRs that resolved cleanly (e.g. retrospectively approved) from further chunks,
            // while retaining still-open emergencies AND any expired/failed carried-forward MRs
            // through the final chunk reaching `started_at` so later catch-up chunks in the same
            // run never mask an expired emergency failure as `Outcome::Passed` (325-47).
            if !outcome.drop_from_carry_iids.is_empty() {
                self.carried_open_emergencies
                    .retain(|mr| !outcome.drop_from_carry_iids.contains(&mr.mr_iid));
            }
            for carry_mr in outcome
                .open_emergency_mrs
                .iter()
                .chain(outcome.failed_carry_mrs.iter())
            {
                if let Some(existing) = self
                    .carried_open_emergencies
                    .iter_mut()
                    .find(|mr| mr.mr_iid == carry_mr.mr_iid)
                {
                    *existing = carry_mr.clone();
                } else {
                    self.carried_open_emergencies.push(carry_mr.clone());
                }
            }
        }
        self.windows.push(outcome);

        if abort == Some(SourceError::RateLimited) {
            return Ok(Step::RateLimited {
                wait: None,
                reason: "gitlab_rate_limited",
            });
        }
        if abort == Some(SourceError::Authentication) {
            return Ok(Step::Incomplete("gitlab_token_refused"));
        }
        Ok(Step::Recorded {
            complete,
            reason: (!complete).then_some("gitlab_mr_window_incomplete"),
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn collect_mr_window(
    client: &GitLabClient,
    token: &AccessToken,
    project_id: i64,
    project_path: &str,
    production_branch: &str,
    window_from: DateTime<Utc>,
    window_until: DateTime<Utc>,
    clock_now: Option<DateTime<Utc>>,
    started_at: DateTime<Utc>,
    deadline: Instant,
    retros: &HashMap<i64, RetrospectiveApprovalReceipt>,
    carried_open_emergencies: &[MrReceipt],
    mr_settings: &test_settings::Settings,
    approvers_available_hint: &mut Option<bool>,
    observed_identities: &mut Vec<GitLabActor>,
    observed_mrs: &mut Vec<(i64, GitLabActor)>,
) -> (MrWindowOutcome, Option<SourceError>, Option<SourceError>) {
    let mr_listing = client
        .list_merged_merge_requests(
            token,
            project_id,
            production_branch,
            window_from,
            Some(deadline),
        )
        .await;
    let mut first_error = mr_listing.error;
    let mut abort_error = mr_listing.error.filter(|err| is_abort_error(*err));

    let mut mr_receipts = Vec::new();
    if abort_error.is_none() {
        for mr in mr_listing.items {
            let Some(merged_at) = mr.merged_at else {
                continue;
            };
            if mr.target_branch != production_branch
                || merged_at < window_from
                || merged_at >= window_until
            {
                continue;
            }
            observed_identities.push(mr.author.clone());
            observed_mrs.push((mr.iid, mr.author.clone()));
            if let Some(merge_user) = &mr.merge_user {
                observed_identities.push(merge_user.clone());
            }

            let approvals_res = client
                .merge_request_approvals(token, project_id, mr.iid, Some(deadline))
                .await;
            let approvals_error = approvals_res.as_ref().err().copied();
            if let Ok(data) = &approvals_res {
                for entry in &data.approved_by {
                    observed_identities.push(entry.user.clone());
                }
                // Gate Free-tier detection strictly on `merge_request_approvers_available`,
                // NOT `multiple_approval_rules_available` (325-57).
                if let Some(available) = data.merge_request_approvers_available {
                    *approvers_available_hint = Some(available);
                }
            }
            if let Some(err) = approvals_error {
                first_error = merge_error(first_error, Some(err));
                if is_abort_error(err) {
                    abort_error = Some(err);
                }
            }

            let versions_res = if abort_error.is_some() {
                Listing {
                    items: Vec::new(),
                    error: abort_error,
                }
            } else {
                client
                    .merge_request_versions(token, project_id, mr.iid, Some(deadline))
                    .await
            };
            if let Some(err) = versions_res.error {
                first_error = merge_error(first_error, Some(err));
                if is_abort_error(err) {
                    abort_error = Some(err);
                }
            }

            let notes_res = if abort_error.is_some() {
                Listing {
                    items: Vec::new(),
                    error: abort_error,
                }
            } else {
                client
                    .merge_request_system_notes(token, project_id, mr.iid, Some(deadline))
                    .await
            };
            for note in &notes_res.items {
                if let Some(author) = &note.author {
                    observed_identities.push(author.clone());
                }
            }
            if let Some(err) = notes_res.error {
                first_error = merge_error(first_error, Some(err));
                if is_abort_error(err) {
                    abort_error = Some(err);
                }
            }

            // Query `/approval_state` to detect `approval_rules_overwritten` (325-37, 325-57):
            // propagate bare 403 as `ScopeDenied` when `approvers_available_hint == Some(true)`
            // so a Premium permission failure never skips `approval_rules_overwritten`.
            let (approval_rules_overwritten, approval_state_error) = if abort_error.is_some() {
                (None, abort_error)
            } else if *approvers_available_hint == Some(false) {
                (None, None)
            } else {
                match client
                    .merge_request_approval_state(token, project_id, mr.iid, Some(deadline))
                    .await
                {
                    Ok(state) => (state.approval_rules_overwritten, None),
                    Err(SourceError::PlanUnavailable) => {
                        if *approvers_available_hint == Some(true) {
                            let err = SourceError::ScopeDenied;
                            first_error = merge_error(first_error, Some(err));
                            (None, Some(err))
                        } else {
                            (None, None)
                        }
                    }
                    Err(err) => {
                        first_error = merge_error(first_error, Some(err));
                        if is_abort_error(err) {
                            abort_error = Some(err);
                        }
                        (None, Some(err))
                    }
                }
            };

            let correlated = rules::correlate_mr_evidence(
                approvals_res.as_ref().ok(),
                &versions_res.items,
                &notes_res.items,
            );
            let (approvals_required, approvals_left) = match &approvals_res {
                Ok(data) => (data.approvals_required, data.approvals_left),
                Err(_) => (None, None),
            };
            let observed_at = clock_now.unwrap_or_else(Utc::now).trunc_subsecs(6);
            mr_receipts.push(MrReceipt {
                project_id,
                mr_iid: mr.iid,
                target_branch: mr.target_branch,
                author: mr.author,
                merge_user: mr.merge_user,
                head_sha: mr.sha,
                merge_commit_sha: mr.merge_commit_sha,
                merged_at,
                latest_version_head_sha: correlated.latest_version_head_sha,
                latest_version_created_at: correlated.latest_version_created_at,
                labels: mr.labels,
                approvals_required,
                approvals_left,
                approvers: correlated.approvers,
                saw_dismissed_or_reset_note: correlated.saw_dismissed_or_reset_note,
                approval_rules_overwritten,
                approvals_error,
                versions_error: versions_res.error,
                notes_error: notes_res.error,
                approval_state_error,
                observed_at,
                retrospective_approval: retros.get(&mr.iid).cloned(),
            });
            if abort_error.is_some() {
                break;
            }
        }
    }

    // Merge carried-forward open emergency MRs (merged before `window_until`) with fresh
    // retrospective approvals attached so they are re-evaluated until approved or expired (325-47).
    let mut used_carried = false;
    let now_obs = clock_now.unwrap_or_else(Utc::now).trunc_subsecs(6);
    for carried in carried_open_emergencies {
        if carried.merged_at >= window_until {
            continue;
        }
        if !mr_receipts
            .iter()
            .any(|fresh| fresh.mr_iid == carried.mr_iid)
        {
            let mut refreshed = carried.clone();
            refreshed.retrospective_approval = retros.get(&carried.mr_iid).cloned();
            refreshed.observed_at = now_obs;
            mr_receipts.push(refreshed);
            used_carried = true;
        }
    }

    let finished_at = clock_now.unwrap_or_else(Utc::now).trunc_subsecs(6);
    let mr_reading = MergedMrWindowReading {
        project_id,
        project_path: project_path.to_owned(),
        production_branch: Some(production_branch.to_owned()),
        window_from,
        window_until,
        started_at,
        finished_at,
        project_error: None,
        listing_error: mr_listing.error,
        merge_requests: mr_receipts.clone(),
    };
    let mr_result = rules::evaluate_merged_mr_approved(&mr_reading, mr_settings.clone());
    let mr_api_complete = first_error.is_none();

    let mut open_emergency_mrs = Vec::new();
    let mut resolved_emergency_iids = Vec::new();
    let mut drop_from_carry_iids = Vec::new();
    let mut failed_carry_mrs = Vec::new();
    let mut has_unset_emergency_settings = false;
    for mr in &mr_receipts {
        match rules::classify_mr_emergency(mr, mr_settings, finished_at) {
            MrEmergencyPersistence::PendingEmergency => {
                open_emergency_mrs.push(mr.clone());
            }
            MrEmergencyPersistence::UnsetEmergencySettings => {
                // Do NOT persist unapproved MRs into `gitlab_open_emergency_mrs` when emergency
                // settings are unset (avoids unbounded table bloat), yet still hold the checkpoint.
                has_unset_emergency_settings = true;
            }
            MrEmergencyPersistence::ResolvedFailed => {
                resolved_emergency_iids.push(mr.mr_iid);
                if carried_open_emergencies
                    .iter()
                    .any(|c| c.mr_iid == mr.mr_iid)
                {
                    failed_carry_mrs.push(mr.clone());
                }
            }
            MrEmergencyPersistence::ResolvedOther => {
                resolved_emergency_iids.push(mr.mr_iid);
                drop_from_carry_iids.push(mr.mr_iid);
            }
        }
    }
    let hold_checkpoint = has_unset_emergency_settings;
    let cache_window =
        mr_api_complete && !hold_checkpoint && open_emergency_mrs.is_empty() && !used_carried;
    // Advance checkpoint on complete MR windows unless emergency settings are unset; open
    // emergency MRs are persisted in `gitlab_open_emergency_mrs` and carried forward (325-47, 325-64).
    let advance_checkpoint = mr_api_complete && !hold_checkpoint;
    let failure = first_error.map(|err| format!("{err}"));

    (
        MrWindowOutcome {
            window_from,
            window_until,
            reused_mr_check_ids: None,
            mr_result: Some(mr_result),
            mr_api_complete,
            advance_checkpoint,
            cache_window,
            failure,
            mr_receipts,
            open_emergency_mrs,
            resolved_emergency_iids,
            drop_from_carry_iids,
            failed_carry_mrs,
        },
        first_error,
        abort_error,
    )
}

#[allow(clippy::too_many_arguments)]
async fn collect_single_project(
    pool: &PgPool,
    workspace: &str,
    client: &GitLabClient,
    token: &AccessToken,
    project: &StoredProject,
    stored_approval_features_available: Option<bool>,
    explicit_window: Option<ExplicitWindow>,
    interval_hours: i64,
    clock_now: Option<DateTime<Utc>>,
    started_at: DateTime<Utc>,
    run_started_instant: Instant,
    budget_duration: Duration,
    deadline: Instant,
    retros: &HashMap<i64, RetrospectiveApprovalReceipt>,
    mr_settings: &test_settings::Settings,
    rule_settings: &test_settings::Settings,
) -> Result<(ProjectCollectionOutcome, Resume, Option<SourceError>), sqlx::Error> {
    let live = match client
        .get_project(token, project.project_id, Some(deadline))
        .await
    {
        Ok(live) => live,
        Err(error) => {
            let finished_at = Utc::now().trunc_subsecs(6);
            let (win_from, win_until) =
                default_single_window(explicit_window, None, interval_hours, started_at);
            let mut outcome = project_error_outcome(
                project.clone(),
                win_from,
                win_until,
                started_at,
                finished_at,
                error,
                mr_settings,
                rule_settings,
            );
            outcome.accessible_update = (error == SourceError::ProjectUnreachable).then_some(false);
            let abort = is_abort_error(error).then_some(error);
            return Ok((outcome, Resume::Interval, abort));
        }
    };

    let production_branch = effective_branch(
        project.production_branch.as_deref(),
        live.default_branch.as_deref(),
    );

    let (checkpoint, open_emergencies) = match production_branch.as_deref() {
        Some(branch) => {
            let mut conn = pool.acquire().await?;
            let cp = project_checkpoint(&mut conn, workspace, project.project_id, branch).await?;
            let open =
                open_emergency_mrs_for_project(&mut conn, workspace, project.project_id, branch)
                    .await?;
            (cp, open)
        }
        None => (None, Vec::new()),
    };

    let mut api_error: Option<SourceError> = None;
    let mut abort_error: Option<SourceError> = None;
    let mut resume = Resume::Interval;
    let mut approvers_available_hint: Option<bool> = stored_approval_features_available;
    let mut mr_windows: Vec<MrWindowOutcome> = Vec::new();
    let mut observed_identities: Vec<GitLabActor> = Vec::new();
    let mut observed_mrs: Vec<(i64, GitLabActor)> = Vec::new();
    let mut catch_up_complete = true;
    let mut catch_up_incomplete_reason: Option<&'static str> = None;

    // 1. Collect merged MR window(s) for `gitlab-merged-mr-approved`.
    match &production_branch {
        None => {
            // Unset production_branch and GitLab `default_branch: null` (325-36): do NOT query
            // `"(unknown)"`; record InsufficientEvidence naming the unset production/default branch.
            let (win_from, win_until) =
                default_single_window(explicit_window, checkpoint, interval_hours, started_at);
            let finished_at = Utc::now().trunc_subsecs(6);
            let reading = MergedMrWindowReading {
                project_id: project.project_id,
                project_path: live.path_with_namespace.clone(),
                production_branch: None,
                window_from: win_from,
                window_until: win_until,
                started_at,
                finished_at,
                project_error: None,
                listing_error: None,
                merge_requests: Vec::new(),
            };
            mr_windows.push(MrWindowOutcome {
                window_from: win_from,
                window_until: win_until,
                reused_mr_check_ids: None,
                mr_result: Some(rules::evaluate_merged_mr_approved(
                    &reading,
                    mr_settings.clone(),
                )),
                mr_api_complete: true,
                advance_checkpoint: false,
                cache_window: false,
                failure: None,
                mr_receipts: Vec::new(),
                open_emergency_mrs: Vec::new(),
                resolved_emergency_iids: Vec::new(),
                drop_from_carry_iids: Vec::new(),
                failed_carry_mrs: Vec::new(),
            });
        }
        Some(branch) => match explicit_window {
            Some(win) => {
                let win_from = win.from.trunc_subsecs(6);
                let win_until = win.until.trunc_subsecs(6);
                let has_applicable_open =
                    open_emergencies.iter().any(|mr| mr.merged_at < win_until);
                let existing = if has_applicable_open {
                    None
                } else {
                    let mut conn = pool.acquire().await?;
                    completed_window_check_ids(
                        &mut conn,
                        workspace,
                        project.project_id,
                        branch,
                        win_from,
                        win_until,
                    )
                    .await?
                };
                if let Some(ids) = existing {
                    mr_windows.push(MrWindowOutcome {
                        window_from: win_from,
                        window_until: win_until,
                        reused_mr_check_ids: Some(ids),
                        mr_result: None,
                        mr_api_complete: true,
                        advance_checkpoint: true,
                        cache_window: true,
                        failure: None,
                        mr_receipts: Vec::new(),
                        open_emergency_mrs: Vec::new(),
                        resolved_emergency_iids: Vec::new(),
                        drop_from_carry_iids: Vec::new(),
                        failed_carry_mrs: Vec::new(),
                    });
                } else {
                    let (outcome, err, abort) = collect_mr_window(
                        client,
                        token,
                        project.project_id,
                        &live.path_with_namespace,
                        branch,
                        win_from,
                        win_until,
                        clock_now,
                        started_at,
                        deadline,
                        retros,
                        &open_emergencies,
                        mr_settings,
                        &mut approvers_available_hint,
                        &mut observed_identities,
                        &mut observed_mrs,
                    )
                    .await;
                    api_error = merge_error(api_error, err);
                    abort_error = abort;
                    mr_windows.push(outcome);
                }
            }
            None => {
                // Handle `checkpoint >= started_at` without re-scanning full `interval_hours` (325-62).
                if let Some(cp) = checkpoint
                    && cp >= started_at
                {
                    if !open_emergencies.is_empty() {
                        let win_from = (started_at - chrono::Duration::seconds(1)).trunc_subsecs(6);
                        let win_until = started_at.trunc_subsecs(6);
                        let finished_at = clock_now.unwrap_or_else(Utc::now).trunc_subsecs(6);
                        let mut carried_receipts: Vec<MrReceipt> = open_emergencies
                            .iter()
                            .filter(|mr| mr.merged_at < win_until)
                            .map(|mr| {
                                let mut refreshed = mr.clone();
                                refreshed.retrospective_approval = retros.get(&mr.mr_iid).cloned();
                                refreshed.observed_at = finished_at;
                                refreshed
                            })
                            .collect();
                        if !carried_receipts.is_empty() {
                            let reading = MergedMrWindowReading {
                                project_id: project.project_id,
                                project_path: live.path_with_namespace.clone(),
                                production_branch: Some(branch.clone()),
                                window_from: win_from,
                                window_until: win_until,
                                started_at,
                                finished_at,
                                project_error: None,
                                listing_error: None,
                                merge_requests: carried_receipts.clone(),
                            };
                            let mr_result =
                                rules::evaluate_merged_mr_approved(&reading, mr_settings.clone());
                            let mut open_mrs = Vec::new();
                            let mut resolved_iids = Vec::new();
                            let mut has_unset = false;
                            for mr in &carried_receipts {
                                match rules::classify_mr_emergency(mr, mr_settings, finished_at) {
                                    MrEmergencyPersistence::PendingEmergency => {
                                        open_mrs.push(mr.clone());
                                    }
                                    MrEmergencyPersistence::UnsetEmergencySettings => {
                                        has_unset = true;
                                    }
                                    MrEmergencyPersistence::ResolvedFailed
                                    | MrEmergencyPersistence::ResolvedOther => {
                                        resolved_iids.push(mr.mr_iid);
                                    }
                                }
                            }
                            let hold_cp = has_unset;
                            mr_windows.push(MrWindowOutcome {
                                window_from: win_from,
                                window_until: win_until,
                                reused_mr_check_ids: None,
                                mr_result: Some(mr_result),
                                mr_api_complete: true,
                                advance_checkpoint: !hold_cp,
                                cache_window: false,
                                failure: None,
                                mr_receipts: std::mem::take(&mut carried_receipts),
                                open_emergency_mrs: open_mrs,
                                resolved_emergency_iids: resolved_iids,
                                drop_from_carry_iids: Vec::new(),
                                failed_carry_mrs: Vec::new(),
                            });
                        }
                    }
                } else {
                    // Bounded `collection_catch_up` windows (325-39, 325-58): split overdue catch-up
                    // spans into interval-bounded contiguous chunks under the run budget.
                    let max_window = chrono::Duration::hours(interval_hours);
                    let from = checkpoint
                        .unwrap_or_else(|| started_at - max_window)
                        .trunc_subsecs(6);
                    let mut collector = ProjectWindowCollector {
                        pool,
                        workspace,
                        client,
                        token,
                        project,
                        live_path: &live.path_with_namespace,
                        production_branch: branch,
                        max_window,
                        clock_now,
                        started_at,
                        deadline,
                        retros,
                        carried_open_emergencies: open_emergencies.clone(),
                        mr_settings,
                        windows: Vec::new(),
                        observed_identities: Vec::new(),
                        observed_mrs: Vec::new(),
                        first_error: None,
                        abort_error: None,
                        approvers_available_hint,
                    };
                    let catch_up_settings = CatchUpSettings {
                        smallest_window: Duration::from_secs(1),
                        backoff_min: Duration::from_secs(60),
                        // Stop immediately on HTTP 429 without sleeping inside the run.
                        backoff_max: Duration::ZERO,
                        incomplete_runs_alert: 1,
                    };
                    let run_budget = RunBudget {
                        started: run_started_instant,
                        total: budget_duration,
                        attempt: REQUEST_TIMEOUT,
                    };
                    if let Some(progress) = catch_up(
                        &mut collector,
                        from,
                        started_at,
                        &catch_up_settings,
                        &run_budget,
                    )
                    .await?
                    {
                        resume = progress.resume;
                        if !progress.complete {
                            catch_up_complete = false;
                            catch_up_incomplete_reason = progress.reason;
                        }
                    }
                    approvers_available_hint = collector.approvers_available_hint;
                    api_error = merge_error(api_error, collector.first_error);
                    abort_error = collector.abort_error;
                    mr_windows = collector.windows;
                    observed_identities.extend(collector.observed_identities);
                    observed_mrs.extend(collector.observed_mrs);
                }
            }
        },
    }

    // Read project members (`GET /projects/:id/members/all`) so retrospective approval validation
    // knows project identities even during quiet windows with 0 merged MRs (325-48).
    if abort_error.is_none() {
        let members = client
            .list_project_members(token, project.project_id, Some(deadline))
            .await;
        observed_identities.extend(members.items);
        if let Some(err) = members.error
            && is_abort_error(err)
        {
            api_error = merge_error(api_error, Some(err));
            abort_error = Some(err);
        }
    }

    // 2. Collect the as-of project config endpoint groups (unless aborted on 429 / 401).
    let mut probed_tier = false;
    let mut project_approvals = if let Some(err) = abort_error {
        Err(err)
    } else {
        let mut res = client
            .project_approvals(token, project.project_id, Some(deadline))
            .await;
        if res.is_ok() {
            approvers_available_hint = Some(true);
        }
        if res == Err(SourceError::PlanUnavailable)
            && let Some(err) = probe_project_approval_tier(
                client,
                token,
                project.project_id,
                deadline,
                &mut probed_tier,
                &mut approvers_available_hint,
            )
            .await
        {
            res = Err(err);
            api_error = merge_error(api_error, Some(err));
            abort_error = Some(err);
        }
        // If `merge_request_approvers_available == Some(true)` (observed now or persisted from an
        // earlier run), a bare 403 on `/projects/:id/approvals` is an insufficient project role,
        // NOT Free tier (325-35, 325-57).
        if res == Err(SourceError::PlanUnavailable) && approvers_available_hint == Some(true) {
            res = Err(SourceError::ScopeDenied);
        }
        if let Err(err) = res {
            if err != SourceError::PlanUnavailable {
                api_error = merge_error(api_error, Some(err));
            }
            if is_abort_error(err) {
                abort_error = Some(err);
            }
        }
        res
    };
    let mut project_approvals_error = project_approvals.as_ref().err().copied();

    let approval_rules = if let Some(err) = abort_error {
        Listing {
            items: Vec::new(),
            error: Some(err),
        }
    } else {
        let mut listing = client
            .project_approval_rules(token, project.project_id, Some(deadline))
            .await;
        if listing.error == Some(SourceError::PlanUnavailable)
            && let Some(err) = probe_project_approval_tier(
                client,
                token,
                project.project_id,
                deadline,
                &mut probed_tier,
                &mut approvers_available_hint,
            )
            .await
        {
            listing.error = Some(err);
            api_error = merge_error(api_error, Some(err));
            abort_error = Some(err);
        }
        if listing.error == Some(SourceError::PlanUnavailable)
            && approvers_available_hint == Some(true)
        {
            listing.error = Some(SourceError::ScopeDenied);
        }
        if listing.error.is_none() && !listing.items.is_empty() {
            approvers_available_hint = Some(true);
            for rule in &listing.items {
                observed_identities.extend(rule.eligible_approvers.iter().cloned());
            }
        }
        if approvers_available_hint == Some(false)
            && listing.error.is_none()
            && listing.items.is_empty()
        {
            project_approvals_error = Some(SourceError::PlanUnavailable);
        }
        if let Some(err) = listing.error {
            if err != SourceError::PlanUnavailable {
                api_error = merge_error(api_error, Some(err));
            }
            if is_abort_error(err) {
                abort_error = Some(err);
            }
        }
        listing
    };

    // 325-66: If `/projects/:id/approval_rules` (or its tier probe) proved approval features are
    // enabled on this tier after `/projects/:id/approvals` returned bare 403 (`PlanUnavailable`),
    // retroactively promote `project_approvals` and `project_approvals_error` to `ScopeDenied`
    // and merge into `api_error` BEFORE computing `approval_plan_unavailable`.
    if approvers_available_hint == Some(true)
        && project_approvals == Err(SourceError::PlanUnavailable)
    {
        project_approvals = Err(SourceError::ScopeDenied);
        project_approvals_error = Some(SourceError::ScopeDenied);
        api_error = merge_error(api_error, Some(SourceError::ScopeDenied));
    }

    // On GitLab Free where project approval rules are `OutOfLicence` (`PlanUnavailable`),
    // `/protected_branches` is not needed for any rule and a Developer token's 403 must not
    // degrade connection health or mark the run incomplete (325-62).
    let approval_plan_unavailable = project_approvals == Err(SourceError::PlanUnavailable)
        || approval_rules.error == Some(SourceError::PlanUnavailable)
        || project_approvals_error == Some(SourceError::PlanUnavailable);

    let protected_branches = if let Some(err) = abort_error {
        Listing {
            items: Vec::new(),
            error: Some(err),
        }
    } else if approval_plan_unavailable {
        Listing {
            items: Vec::new(),
            error: None,
        }
    } else {
        let listing = client
            .project_protected_branches(token, project.project_id, Some(deadline))
            .await;
        if let Some(err) = listing.error {
            api_error = merge_error(api_error, Some(err));
            if is_abort_error(err) {
                abort_error = Some(err);
            }
        }
        listing
    };

    let finished_at = clock_now.unwrap_or_else(Utc::now).trunc_subsecs(6);
    let approval_rule_reading = ApprovalRuleReading {
        project_id: project.project_id,
        project_path: live.path_with_namespace.clone(),
        production_branch: production_branch.clone(),
        started_at,
        finished_at,
        project_error: None,
        protected_branches,
        approval_rules,
        project_approvals_error,
        disable_overriding_approvers_per_merge_request: project_approvals
            .as_ref()
            .ok()
            .and_then(|cfg| cfg.disable_overriding_approvers_per_merge_request),
    };
    let project_approvals_reading = ProjectApprovalsReading {
        project_id: project.project_id,
        project_path: live.path_with_namespace.clone(),
        started_at,
        finished_at,
        project_error: None,
        approvals: project_approvals,
    };

    let rule_result = rules::evaluate_approval_rule_on_production_branch(
        &approval_rule_reading,
        rule_settings.clone(),
    );
    let author_result =
        rules::evaluate_author_and_committers_cannot_approve(&project_approvals_reading);
    let reset_result = rules::evaluate_approvals_reset_on_push(&project_approvals_reading);

    Ok((
        ProjectCollectionOutcome {
            project: project.clone(),
            live_project: Some(live),
            observed_branch: production_branch,
            accessible_update: Some(true),
            approval_features_available: approvers_available_hint,
            mr_windows,
            config_results: vec![rule_result, author_result, reset_result],
            observed_identities,
            observed_mrs,
            api_error,
            catch_up_complete,
            catch_up_incomplete_reason,
        },
        resume,
        abort_error,
    ))
}

/// Probes the latest merge request of any state on `project_id` via `/merge_requests/:iid/approvals`
/// to learn `merge_request_approvers_available` when neither persisted state nor the current MR
/// window yielded a tier signal yet (325-57, 325-66). Runs at most once per project per pass and
/// returns an abort error (`401`/`429`) when the probe must stop collection.
async fn probe_project_approval_tier(
    client: &GitLabClient,
    token: &AccessToken,
    project_id: i64,
    deadline: Instant,
    probed_tier: &mut bool,
    approvers_available_hint: &mut Option<bool>,
) -> Option<SourceError> {
    if approvers_available_hint.is_some() || *probed_tier {
        return None;
    }
    *probed_tier = true;
    match client
        .latest_merge_request_iid(token, project_id, Some(deadline))
        .await
    {
        Ok(Some(mr_iid)) => {
            match client
                .merge_request_approvals(token, project_id, mr_iid, Some(deadline))
                .await
            {
                Ok(data) => {
                    if let Some(available) = data.merge_request_approvers_available {
                        *approvers_available_hint = Some(available);
                    }
                    None
                }
                Err(err) if is_abort_error(err) => Some(err),
                Err(_) => None,
            }
        }
        Err(err) if is_abort_error(err) => Some(err),
        Ok(None) | Err(_) => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn project_error_outcome(
    project: StoredProject,
    window_from: DateTime<Utc>,
    window_until: DateTime<Utc>,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    error: SourceError,
    mr_settings: &test_settings::Settings,
    rule_settings: &test_settings::Settings,
) -> ProjectCollectionOutcome {
    let production_branch = effective_branch(
        project.production_branch.as_deref(),
        project.default_branch.as_deref(),
    );
    let mr_reading = MergedMrWindowReading {
        project_id: project.project_id,
        project_path: project.path_with_namespace.clone(),
        production_branch: production_branch.clone(),
        window_from,
        window_until,
        started_at,
        finished_at,
        project_error: Some(error),
        listing_error: None,
        merge_requests: Vec::new(),
    };
    let approval_rule_reading = ApprovalRuleReading {
        project_id: project.project_id,
        project_path: project.path_with_namespace.clone(),
        production_branch: production_branch.clone(),
        started_at,
        finished_at,
        project_error: Some(error),
        protected_branches: Listing {
            items: Vec::new(),
            error: None,
        },
        approval_rules: Listing {
            items: Vec::new(),
            error: None,
        },
        project_approvals_error: None,
        disable_overriding_approvers_per_merge_request: None,
    };
    let approvals_reading = ProjectApprovalsReading {
        project_id: project.project_id,
        project_path: project.path_with_namespace.clone(),
        started_at,
        finished_at,
        project_error: Some(error),
        approvals: Err(error),
    };
    let mr_result = rules::evaluate_merged_mr_approved(&mr_reading, mr_settings.clone());
    let config_results = vec![
        rules::evaluate_approval_rule_on_production_branch(
            &approval_rule_reading,
            rule_settings.clone(),
        ),
        rules::evaluate_author_and_committers_cannot_approve(&approvals_reading),
        rules::evaluate_approvals_reset_on_push(&approvals_reading),
    ];
    ProjectCollectionOutcome {
        project,
        live_project: None,
        observed_branch: production_branch,
        accessible_update: None,
        approval_features_available: None,
        mr_windows: vec![MrWindowOutcome {
            window_from,
            window_until,
            reused_mr_check_ids: None,
            mr_result: Some(mr_result),
            mr_api_complete: false,
            advance_checkpoint: false,
            cache_window: false,
            failure: Some(format!("{error}")),
            mr_receipts: Vec::new(),
            open_emergency_mrs: Vec::new(),
            resolved_emergency_iids: Vec::new(),
            drop_from_carry_iids: Vec::new(),
            failed_carry_mrs: Vec::new(),
        }],
        config_results,
        observed_identities: Vec::new(),
        observed_mrs: Vec::new(),
        api_error: Some(error),
        catch_up_complete: false,
        catch_up_incomplete_reason: None,
    }
}

/// Claims and runs the due scheduled GitLab connection for `config.workspace()` (at most one pass
/// per scheduler tick), respecting installation-level collection pause, `disconnected_at IS NULL`,
/// central `connector_inventory` disconnect state (locked `FOR SHARE` before `gitlab_connections`
/// per 325-56), `lease_until`, and exact `claim_fence` bumping.
pub(crate) async fn run_due_schedules(
    pool: &PgPool,
    config: &Config,
) -> Result<usize, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(0);
    }
    if connector_inventory::disconnected_held(&mut tx, config.workspace(), Provider::Gitlab).await?
    {
        return Ok(0);
    }
    let claimed: Option<(String, i64, DateTime<Utc>)> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "UPDATE gitlab_connections
         SET lease_until = statement_timestamp() + make_interval(secs => $1),
             claim_fence = claim_fence + 1,
             updated_at = statement_timestamp()
         WHERE workspace_id = (
             SELECT workspace_id FROM gitlab_connections
             WHERE workspace_id = $2
               AND disconnected_at IS NULL
               AND schedule_enabled = true
               AND interval_hours IS NOT NULL
               AND (next_due_at IS NULL OR next_due_at <= statement_timestamp())
               AND {}
               AND NOT EXISTS (
                   SELECT 1 FROM connector_inventory ci
                   WHERE ci.workspace_id = gitlab_connections.workspace_id
                     AND ci.provider = 'gitlab'
                     AND ci.disconnected_at IS NOT NULL
               )
             ORDER BY next_due_at ASC NULLS FIRST
             LIMIT 1
             FOR UPDATE SKIP LOCKED
         )
         RETURNING workspace_id, claim_fence, lease_until",
            may_claim("lease_until")
        )))
        .bind(f64::from(LEASE_SECONDS))
        .bind(config.workspace())
        .fetch_optional(&mut *tx)
        .await?;
    tx.commit().await?;
    let Some((workspace_id, claim_fence, lease_until)) = claimed else {
        return Ok(0);
    };
    let claim = ClaimedLease {
        claim_fence,
        lease_until,
    };
    let _ = collect_workspace(
        pool,
        config,
        &workspace_id,
        Trigger::Scheduled { claim },
        None,
    )
    .await;
    Ok(1)
}

/// The selected projects only. One person with access to two projects has one account. `None` when
/// GitLab could not be read, an error when our own database could not.
pub async fn review_accounts(
    config: &Config,
    pool: &PgPool,
) -> Result<Option<Vec<open_compliance_connectors::ReviewIdentity>>, sqlx::Error> {
    let workspace = config.workspace();
    let (stored, projects) = {
        let mut db = pool.acquire().await?;
        (
            connection(&mut db, workspace, false).await?,
            selected_projects(&mut db, workspace).await?,
        )
    };
    Ok(match stored {
        Some(stored) => project_accounts(config, stored, projects).await,
        None => None,
    })
}

async fn project_accounts(
    config: &Config,
    stored: StoredConnection,
    projects: Vec<StoredProject>,
) -> Option<Vec<open_compliance_connectors::ReviewIdentity>> {
    use open_compliance_connectors::ReviewIdentity;
    let workspace = config.workspace();
    if stored.disconnected_at.is_some() {
        return None;
    }
    let token = config
        .seal()
        .open(workspace, &stored.base_url, stored.sealed_token.as_deref()?)?;
    let client = GitLabClient::connect_validated(
        &stored.base_url,
        stored.ca_cert_pem.as_deref(),
        config.secure(),
    )
    .await
    .ok()?;
    let deadline = Instant::now() + Duration::from_secs(45);
    let mut users = BTreeMap::new();
    for project in projects {
        let members = client
            .active_project_members(&token, project.project_id, deadline)
            .await?;
        for actor in members {
            let row = users.entry(actor.id).or_insert_with(|| ReviewIdentity {
                subject: Some(actor.id.to_string()),
                account: actor.username.clone(),
                display_name: (!actor.name.is_empty()).then_some(actor.name),
                ..Default::default()
            });
            if row.account != actor.username {
                return None;
            }
            row.roles.push(project.path_with_namespace.clone());
        }
    }
    Some(users.into_values().collect())
}
