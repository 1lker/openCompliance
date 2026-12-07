//! PostgreSQL persistence, window idempotency, collection runner, and scheduler for GitLab.

use std::{collections::HashMap, fmt, time::Duration};

use axum::http::{HeaderMap, StatusCode};
use chrono::{DateTime, SubsecRound, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, PgPool, types::Json};
use tokio::time::Instant;
use utoipa::ToSchema;

use super::{
    ConfiguredScopes, TokenSeal,
    client::{GitLabClient, GitLabProject, Listing, SourceError, TokenMetadata},
    rules::{
        self, ApprovalRuleReading, MergedMrWindowReading, MrApprovalReceipt, MrReceipt,
        ProjectApprovalsReading, RetrospectiveApprovalReceipt, TokenExpiryWarning,
    },
};
use crate::{
    AppState, access,
    connector_contract::{
        CheckResult, CoverageState, Outcome, Provider, health,
        schedule::{INTERVAL_HOURS, LEASE_SECONDS},
        store as contract_store,
    },
    test_settings,
};

/// Stored GitLab connection row. Never logs or prints the sealed token or CA PEM.
#[derive(FromRow)]
pub struct StoredConnection {
    pub workspace_id: String,
    pub base_url: String,
    pub ca_cert_pem: Option<String>,
    pub sealed_token: Option<Vec<u8>>,
    pub token_name: Option<String>,
    pub token_scopes: Vec<String>,
    pub token_expires_at: Option<DateTime<Utc>>,
    pub token_expiry_warning_days: Option<i32>,
    pub interval_hours: Option<i32>,
    pub schedule_enabled: bool,
    pub next_due_at: Option<DateTime<Utc>>,
    pub claim_fence: i64,
    pub disconnected_at: Option<DateTime<Utc>>,
    pub disconnected_by_member_id: Option<String>,
    pub connected_by_member_id: String,
    pub connected_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl fmt::Debug for StoredConnection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoredConnection")
            .field("workspace_id", &self.workspace_id)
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
pub struct ExplicitWindow {
    pub from: DateTime<Utc>,
    pub until: DateTime<Utc>,
}

/// Who triggered a collection run.
pub enum Trigger<'a> {
    Scheduled,
    Manual {
        state: &'a AppState,
        headers: &'a HeaderMap,
        member: &'a access::Member,
    },
}

/// Why a GitLab collection run did not complete.
#[derive(Debug, PartialEq, Eq)]
pub enum RunError {
    NotConnected,
    InvalidWindow,
    Database,
    Refused(StatusCode, &'static str),
}

impl From<sqlx::Error> for RunError {
    fn from(_: sqlx::Error) -> Self {
        Self::Database
    }
}

/// Input parameters for connecting or updating a GitLab connection.
pub struct ConnectInput<'a> {
    pub base_url: &'a str,
    pub ca_cert_pem: Option<&'a str>,
    pub sealed_token: &'a [u8],
    pub token_metadata: &'a TokenMetadata,
    pub token_expiry_warning_days: Option<i32>,
    pub interval_hours: Option<i32>,
    pub schedule_enabled: bool,
}

pub async fn connection(
    conn: &mut PgConnection,
    workspace: &str,
    lock: bool,
) -> Result<Option<StoredConnection>, sqlx::Error> {
    let suffix = if lock { " FOR UPDATE" } else { "" };
    let query = format!(
        "SELECT workspace_id, base_url, ca_cert_pem, sealed_token, token_name, token_scopes,
                token_expires_at, token_expiry_warning_days, interval_hours, schedule_enabled,
                next_due_at, claim_fence, disconnected_at, disconnected_by_member_id,
                connected_by_member_id, connected_at, updated_at
         FROM gitlab_connections
         WHERE workspace_id = $1{suffix}"
    );
    sqlx::query_as::<_, StoredConnection>(&query)
        .bind(workspace)
        .fetch_optional(conn)
        .await
}

pub async fn configured_scopes(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<Option<ConfiguredScopes>, sqlx::Error> {
    let Some(stored) = connection(conn, workspace, false).await? else {
        return Ok(None);
    };
    if stored.disconnected_at.is_some() {
        return Ok(None);
    }
    let projects = selected_projects(conn, workspace).await?;
    Ok(Some(ConfiguredScopes {
        org_scope: stored.base_url,
        repo_scopes: projects
            .into_iter()
            .map(|project| project.path_with_namespace)
            .collect(),
        interval_hours: stored
            .schedule_enabled
            .then_some(stored.interval_hours)
            .flatten(),
    }))
}

pub async fn save_connection(
    conn: &mut PgConnection,
    member: &access::Member,
    input: &ConnectInput<'_>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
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
             connected_by_member_id = EXCLUDED.connected_by_member_id,
             connected_at = statement_timestamp(),
             updated_at = statement_timestamp()",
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
    .execute(&mut *conn)
    .await?;

    health::record_change(
        conn,
        &member.workspace_id,
        Provider::Gitlab,
        rules::health_change(None, true),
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
    Ok(())
}

/// Disconnects the workspace's GitLab connection, wiping sealed secret bytes and stopping
/// scheduled and in-flight collection. Returns `false` if no connection row existed.
pub async fn disconnect(
    conn: &mut PgConnection,
    member: &access::Member,
) -> Result<bool, sqlx::Error> {
    let updated = sqlx::query(
        "UPDATE gitlab_connections
         SET sealed_token = NULL,
             disconnected_at = statement_timestamp(),
             disconnected_by_member_id = $2,
             schedule_enabled = false,
             next_due_at = NULL,
             lease_until = NULL,
             claim_fence = claim_fence + 1,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if updated == 0 {
        return Ok(false);
    }
    access::event(
        conn,
        &member.workspace_id,
        &member.member_id,
        "gitlab_disconnected",
        None,
    )
    .await?;
    Ok(true)
}

pub async fn configure_schedule(
    conn: &mut PgConnection,
    member: &access::Member,
    interval_hours: Option<i32>,
    enabled: bool,
    token_expiry_warning_days: Option<i32>,
) -> Result<bool, sqlx::Error> {
    let updated = sqlx::query(
        "UPDATE gitlab_connections
         SET interval_hours = $2,
             schedule_enabled = $3,
             token_expiry_warning_days = $4,
             next_due_at = CASE WHEN $3
                                THEN statement_timestamp() + make_interval(hours => $2)
                                ELSE NULL END,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND disconnected_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(interval_hours)
    .bind(enabled)
    .bind(token_expiry_warning_days)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if updated == 0 {
        return Ok(false);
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

pub async fn upsert_discovered_projects(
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

pub async fn projects(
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

pub async fn selected_projects(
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

/// Records an operator decision (`selected` or `out_of_scope`) for a project by immutable ID,
/// capturing reachability from `probe`.
pub async fn decide_project(
    conn: &mut PgConnection,
    member: &access::Member,
    project_id: i64,
    decision: &str,
    production_branch: Option<&str>,
    out_of_scope_reason: Option<&str>,
    probe: Result<&GitLabProject, SourceError>,
) -> Result<StoredProject, sqlx::Error> {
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

pub async fn record_retrospective_approval(
    conn: &mut PgConnection,
    member: &access::Member,
    project_id: i64,
    merge_request_iid: i64,
    approver_gitlab_username: Option<&str>,
    approved_at: DateTime<Utc>,
    reason: &str,
) -> Result<RetrospectiveApprovalReceipt, sqlx::Error> {
    let normalized_username = approver_gitlab_username
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let trimmed_reason = reason.trim();
    sqlx::query(
        "INSERT INTO gitlab_retrospective_approvals
             (workspace_id, project_id, merge_request_iid, approver_member_id,
              approver_gitlab_username, approved_at, reason)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (workspace_id, project_id, merge_request_iid) DO UPDATE SET
             approver_member_id = EXCLUDED.approver_member_id,
             approver_gitlab_username = EXCLUDED.approver_gitlab_username,
             approved_at = EXCLUDED.approved_at,
             reason = EXCLUDED.reason",
    )
    .bind(&member.workspace_id)
    .bind(project_id)
    .bind(merge_request_iid)
    .bind(&member.member_id)
    .bind(&normalized_username)
    .bind(approved_at)
    .bind(trimmed_reason)
    .execute(&mut *conn)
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
        approver_gitlab_username: normalized_username,
        approver_email: None,
        approved_at,
        reason: trimmed_reason.to_owned(),
    })
}

async fn retrospective_approvals_for_project(
    conn: &mut PgConnection,
    workspace: &str,
    project_id: i64,
) -> Result<HashMap<i64, RetrospectiveApprovalReceipt>, sqlx::Error> {
    let rows = sqlx::query_as::<_, (i64, String, Option<String>, DateTime<Utc>, String)>(
        "SELECT merge_request_iid, approver_member_id, approver_gitlab_username, approved_at, reason
         FROM gitlab_retrospective_approvals
         WHERE workspace_id = $1 AND project_id = $2",
    )
    .bind(workspace)
    .bind(project_id)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(iid, approver_member_id, approver_gitlab_username, approved_at, reason)| {
                (
                    iid,
                    RetrospectiveApprovalReceipt {
                        approver_member_id,
                        approver_gitlab_username,
                        approver_email: None,
                        approved_at,
                        reason,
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
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
        "SELECT checkpoint FROM gitlab_collection_checkpoints
         WHERE workspace_id = $1 AND project_id = $2",
    )
    .bind(workspace)
    .bind(project_id)
    .fetch_optional(conn)
    .await?
    .flatten())
}

async fn completed_window_check_ids(
    conn: &mut PgConnection,
    workspace: &str,
    project_id: i64,
    window_from: DateTime<Utc>,
    window_until: DateTime<Utc>,
) -> Result<Option<Vec<String>>, sqlx::Error> {
    sqlx::query_scalar::<_, Vec<String>>(
        "SELECT check_ids FROM gitlab_collection_windows
         WHERE workspace_id = $1 AND project_id = $2
           AND window_from = $3 AND window_until = $4 AND complete = true",
    )
    .bind(workspace)
    .bind(project_id)
    .bind(window_from)
    .bind(window_until)
    .fetch_optional(conn)
    .await
}

pub async fn latest_run(
    conn: &mut PgConnection,
    workspace: &str,
    expiry_warning: Option<TokenExpiryWarning>,
) -> Result<Option<RunSummary>, sqlx::Error> {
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

struct ProjectCollectionOutcome {
    project: StoredProject,
    window_from: DateTime<Utc>,
    window_until: DateTime<Utc>,
    reused_check_ids: Option<Vec<String>>,
    live_project: Option<GitLabProject>,
    accessible_update: Option<bool>,
    results: Vec<CheckResult>,
    complete: bool,
    failure: Option<String>,
    mr_receipts: Vec<MrReceipt>,
}

/// Runs one GitLab collection pass across all selected projects for `workspace`, enforcing strict
/// window idempotency (re-running a completed window records no duplicate checks) and verifying
/// that the connection was not disconnected or replaced before committing.
pub async fn collect_workspace(
    pool: &PgPool,
    seal: &TokenSeal,
    workspace: &str,
    trigger: Trigger<'_>,
    explicit_window: Option<ExplicitWindow>,
) -> Result<RunSummary, RunError> {
    if let Some(window) = explicit_window
        && window.from >= window.until
    {
        return Err(RunError::InvalidWindow);
    }

    let started_at = Utc::now().trunc_subsecs(6);
    let (
        stored,
        selected,
        checkpoints,
        existing_windows,
        retros_by_project,
        mr_settings,
        rule_settings,
    ) = {
        let mut conn = pool.acquire().await?;
        let Some(stored) = connection(&mut conn, workspace, false).await? else {
            return Err(RunError::NotConnected);
        };
        if stored.disconnected_at.is_some() {
            return Err(RunError::NotConnected);
        }
        let selected = selected_projects(&mut conn, workspace).await?;
        let mut checkpoints = HashMap::new();
        let mut existing_windows = HashMap::new();
        let mut retros_by_project = HashMap::new();
        for project in &selected {
            let checkpoint = project_checkpoint(&mut conn, workspace, project.project_id).await?;
            let (win_from, win_until) = match explicit_window {
                Some(win) => (win.from.trunc_subsecs(6), win.until.trunc_subsecs(6)),
                None => {
                    let until = started_at;
                    let hours = i64::from(stored.interval_hours.unwrap_or(24).clamp(1, 168));
                    let default_from = until - chrono::Duration::hours(hours);
                    let from = checkpoint
                        .filter(|cp| *cp < until)
                        .unwrap_or(default_from)
                        .trunc_subsecs(6);
                    (from, until)
                }
            };
            let reused = completed_window_check_ids(
                &mut conn,
                workspace,
                project.project_id,
                win_from,
                win_until,
            )
            .await?;
            checkpoints.insert(project.project_id, (win_from, win_until));
            if let Some(ids) = reused {
                existing_windows.insert(project.project_id, ids);
            }
            let retros =
                retrospective_approvals_for_project(&mut conn, workspace, project.project_id)
                    .await?;
            retros_by_project.insert(project.project_id, retros);
        }
        let mr_settings =
            test_settings::resolve(&mut conn, workspace, &rules::PARAMETERS[0]).await?;
        let rule_settings =
            test_settings::resolve(&mut conn, workspace, &rules::PARAMETERS[1]).await?;
        (
            stored,
            selected,
            checkpoints,
            existing_windows,
            retros_by_project,
            mr_settings,
            rule_settings,
        )
    };

    let expected_fence = stored.claim_fence;
    let budget = Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()));
    let deadline = Instant::now() + budget;

    let token = stored
        .sealed_token
        .as_deref()
        .and_then(|bytes| seal.open(workspace, &stored.base_url, bytes));
    let client = GitLabClient::for_connection(&stored.base_url, stored.ca_cert_pem.as_deref());

    let mut refreshed_token_meta: Option<TokenMetadata> = None;
    let mut top_error: Option<SourceError> = None;
    let mut observed_any = false;
    let mut outcomes: Vec<ProjectCollectionOutcome> = Vec::with_capacity(selected.len());

    match (token, client) {
        (None, _) => {
            top_error = Some(SourceError::Authentication);
            let finished_at = Utc::now().trunc_subsecs(6);
            for project in selected {
                let (window_from, window_until) = checkpoints[&project.project_id];
                if let Some(ids) = existing_windows.get(&project.project_id) {
                    outcomes.push(ProjectCollectionOutcome {
                        project,
                        window_from,
                        window_until,
                        reused_check_ids: Some(ids.clone()),
                        live_project: None,
                        accessible_update: None,
                        results: Vec::new(),
                        complete: true,
                        failure: None,
                        mr_receipts: Vec::new(),
                    });
                    continue;
                }
                let results = evaluate_project_error(
                    &project,
                    window_from,
                    window_until,
                    started_at,
                    finished_at,
                    SourceError::Authentication,
                    &mr_settings,
                    &rule_settings,
                );
                outcomes.push(ProjectCollectionOutcome {
                    project,
                    window_from,
                    window_until,
                    reused_check_ids: None,
                    live_project: None,
                    accessible_update: None,
                    results,
                    complete: false,
                    failure: Some("token_unreadable".to_owned()),
                    mr_receipts: Vec::new(),
                });
            }
        }
        (Some(_), Err(_)) => {
            top_error = Some(SourceError::Unavailable);
            let finished_at = Utc::now().trunc_subsecs(6);
            for project in selected {
                let (window_from, window_until) = checkpoints[&project.project_id];
                if let Some(ids) = existing_windows.get(&project.project_id) {
                    outcomes.push(ProjectCollectionOutcome {
                        project,
                        window_from,
                        window_until,
                        reused_check_ids: Some(ids.clone()),
                        live_project: None,
                        accessible_update: None,
                        results: Vec::new(),
                        complete: true,
                        failure: None,
                        mr_receipts: Vec::new(),
                    });
                    continue;
                }
                let results = evaluate_project_error(
                    &project,
                    window_from,
                    window_until,
                    started_at,
                    finished_at,
                    SourceError::Unavailable,
                    &mr_settings,
                    &rule_settings,
                );
                outcomes.push(ProjectCollectionOutcome {
                    project,
                    window_from,
                    window_until,
                    reused_check_ids: None,
                    live_project: None,
                    accessible_update: None,
                    results,
                    complete: false,
                    failure: Some("client_unavailable".to_owned()),
                    mr_receipts: Vec::new(),
                });
            }
        }
        (Some(token), Ok(client)) => {
            match client.inspect_token(&token).await {
                Ok(meta) => {
                    observed_any = true;
                    refreshed_token_meta = Some(meta);
                }
                Err(error) => {
                    top_error = Some(error);
                }
            }
            for project in selected {
                let (window_from, window_until) = checkpoints[&project.project_id];
                if let Some(ids) = existing_windows.get(&project.project_id) {
                    outcomes.push(ProjectCollectionOutcome {
                        project,
                        window_from,
                        window_until,
                        reused_check_ids: Some(ids.clone()),
                        live_project: None,
                        accessible_update: None,
                        results: Vec::new(),
                        complete: true,
                        failure: None,
                        mr_receipts: Vec::new(),
                    });
                    continue;
                }
                let retros = retros_by_project
                    .get(&project.project_id)
                    .cloned()
                    .unwrap_or_default();
                let outcome = collect_single_project(
                    &client,
                    &token,
                    &project,
                    window_from,
                    window_until,
                    started_at,
                    deadline,
                    &retros,
                    &mr_settings,
                    &rule_settings,
                )
                .await;
                if outcome.live_project.is_some() {
                    observed_any = true;
                }
                if outcome.failure.is_some() && top_error.is_none() {
                    top_error = Some(SourceError::Unavailable);
                }
                outcomes.push(outcome);
            }
        }
    }

    let finished_at = Utc::now().trunc_subsecs(6);
    let effective_expires_at = refreshed_token_meta
        .as_ref()
        .map_or(stored.token_expires_at, |meta| meta.expires_at);
    let expiry_warning = rules::token_expiry_warning(
        effective_expires_at,
        stored.token_expiry_warning_days,
        finished_at,
    );

    let mut tx = pool.begin().await?;
    let (trigger_str, requested_by) = match &trigger {
        Trigger::Manual {
            state,
            headers,
            member,
        } => {
            if let Err((status, axum::Json(code))) =
                access::require_same_member(&mut tx, state, headers, member).await
            {
                let _ = tx.rollback().await;
                return Err(RunError::Refused(status, code.error));
            }
            ("manual", Some(member.member_id.as_str()))
        }
        Trigger::Scheduled => ("scheduled", None),
    };

    // Re-check connection row under FOR UPDATE to ensure disconnect/reconnect stops stale runs.
    let current = connection(&mut tx, workspace, true).await?;
    let Some(current) = current else {
        let _ = tx.rollback().await;
        return Err(RunError::NotConnected);
    };
    if current.disconnected_at.is_some() || current.claim_fence != expected_fence {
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

    for outcome in outcomes {
        let project_id = outcome.project.project_id;
        let project_path = outcome.live_project.as_ref().map_or_else(
            || outcome.project.path_with_namespace.clone(),
            |project| project.path_with_namespace.clone(),
        );

        if let Some(live) = &outcome.live_project {
            sqlx::query(
                "UPDATE gitlab_projects
                 SET path_with_namespace = $3,
                     default_branch = $4,
                     accessible = true,
                     last_seen_at = statement_timestamp()
                 WHERE workspace_id = $1 AND project_id = $2",
            )
            .bind(workspace)
            .bind(project_id)
            .bind(live.path_with_namespace.trim())
            .bind(live.default_branch.as_deref())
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
        }

        // Race-safe idempotency check inside the write transaction.
        let existing_in_tx = match outcome.reused_check_ids {
            Some(ids) => Some(ids),
            None => {
                completed_window_check_ids(
                    &mut tx,
                    workspace,
                    project_id,
                    outcome.window_from,
                    outcome.window_until,
                )
                .await?
            }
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
                "windowFrom": outcome.window_from,
                "windowUntil": outcome.window_until,
                "reusedWindow": true,
            }));
            continue;
        }

        let mut window_check_ids: Vec<String> = Vec::with_capacity(outcome.results.len());
        for result in &outcome.results {
            let check_id = contract_store::record(&mut tx, workspace, result)
                .await
                .map_err(|_| RunError::Database)?;
            window_check_ids.push(check_id.clone());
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

        if !outcome.complete {
            all_complete = false;
        }
        sqlx::query(
            "INSERT INTO gitlab_collection_windows
                 (workspace_id, project_id, window_from, window_until, complete, failure,
                  check_ids, recorded_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, statement_timestamp())
             ON CONFLICT (workspace_id, project_id, window_from, window_until)
                 WHERE complete DO NOTHING",
        )
        .bind(workspace)
        .bind(project_id)
        .bind(outcome.window_from)
        .bind(outcome.window_until)
        .bind(outcome.complete)
        .bind(outcome.failure.as_deref())
        .bind(&window_check_ids)
        .execute(&mut *tx)
        .await?;

        if outcome.complete {
            sqlx::query(
                "INSERT INTO gitlab_collection_checkpoints (workspace_id, project_id, checkpoint)
                 VALUES ($1, $2, $3)
                 ON CONFLICT (workspace_id, project_id) DO UPDATE SET
                     checkpoint = GREATEST(
                         COALESCE(gitlab_collection_checkpoints.checkpoint, EXCLUDED.checkpoint),
                         EXCLUDED.checkpoint
                     )",
            )
            .bind(workspace)
            .bind(project_id)
            .bind(outcome.window_until)
            .execute(&mut *tx)
            .await?;
        }

        receipt_projects.push(serde_json::json!({
            "projectId": project_id,
            "projectPath": project_path,
            "windowFrom": outcome.window_from,
            "windowUntil": outcome.window_until,
            "complete": outcome.complete,
            "reusedWindow": false,
            "mergeRequests": outcome.mr_receipts,
        }));
    }

    health::record_change(
        &mut tx,
        workspace,
        Provider::Gitlab,
        rules::health_change(top_error, observed_any),
    )
    .await?;

    let run_failure = top_error.map(|error| format!("{error}"));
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

    if matches!(trigger, Trigger::Scheduled) {
        let hours = current
            .interval_hours
            .filter(|h| INTERVAL_HOURS.contains(h))
            .unwrap_or(24);
        sqlx::query(
            "UPDATE gitlab_connections
             SET next_due_at = CASE WHEN schedule_enabled
                                    THEN statement_timestamp() + make_interval(hours => $2)
                                    ELSE NULL END,
                 lease_until = NULL,
                 updated_at = statement_timestamp()
             WHERE workspace_id = $1",
        )
        .bind(workspace)
        .bind(hours)
        .execute(&mut *tx)
        .await?;
    } else if let Some(member_id) = requested_by {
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

#[allow(clippy::too_many_arguments)]
async fn collect_single_project(
    client: &GitLabClient,
    token: &super::client::AccessToken,
    project: &StoredProject,
    window_from: DateTime<Utc>,
    window_until: DateTime<Utc>,
    started_at: DateTime<Utc>,
    deadline: Instant,
    retros: &HashMap<i64, RetrospectiveApprovalReceipt>,
    mr_settings: &test_settings::Settings,
    rule_settings: &test_settings::Settings,
) -> ProjectCollectionOutcome {
    let live = match client
        .get_project(token, project.project_id, Some(deadline))
        .await
    {
        Ok(live) => live,
        Err(error) => {
            let finished_at = Utc::now().trunc_subsecs(6);
            let results = evaluate_project_error(
                project,
                window_from,
                window_until,
                started_at,
                finished_at,
                error,
                mr_settings,
                rule_settings,
            );
            return ProjectCollectionOutcome {
                project: project.clone(),
                window_from,
                window_until,
                reused_check_ids: None,
                live_project: None,
                accessible_update: (error == SourceError::ProjectUnreachable).then_some(false),
                results,
                complete: false,
                failure: Some(format!("{error}")),
                mr_receipts: Vec::new(),
            };
        }
    };

    let production_branch = project
        .production_branch
        .as_deref()
        .or(live.default_branch.as_deref())
        .map(str::trim)
        .filter(|branch| !branch.is_empty())
        .unwrap_or("(unknown)")
        .to_owned();

    let project_approvals = client
        .project_approvals(token, project.project_id, Some(deadline))
        .await;
    let project_approvals_error = project_approvals.as_ref().err().copied();
    let protected_branches = client
        .project_protected_branches(token, project.project_id, Some(deadline))
        .await;
    let approval_rules = client
        .project_approval_rules(token, project.project_id, Some(deadline))
        .await;
    let mr_listing = client
        .list_merged_merge_requests(
            token,
            project.project_id,
            &production_branch,
            window_from,
            Some(deadline),
        )
        .await;

    let mut mr_receipts = Vec::new();
    let mut mr_sub_error = false;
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
        let approvals_res = client
            .merge_request_approvals(token, project.project_id, mr.iid, Some(deadline))
            .await;
        let commits_res = client
            .merge_request_commits(token, project.project_id, mr.iid, Some(deadline))
            .await;
        let approval_state_overwritten = if project_approvals.is_ok() {
            client
                .merge_request_approval_state(token, project.project_id, mr.iid, Some(deadline))
                .await
                .ok()
                .and_then(|state| state.approval_rules_overwritten)
        } else {
            None
        };

        let (approvals_required, approvals_left, approvers, approvals_error) = match approvals_res {
            Ok(data) => (
                data.approvals_required,
                data.approvals_left,
                data.approved_by
                    .into_iter()
                    .map(|entry| MrApprovalReceipt {
                        user: entry.user,
                        approved_at: entry.approved_at,
                        approved_commit_sha: entry.approved_commit_sha,
                        dismissed_or_reset: entry.dismissed_or_reset,
                    })
                    .collect(),
                None,
            ),
            Err(err) => {
                mr_sub_error = true;
                (None, None, Vec::new(), Some(err))
            }
        };
        let commits_error = commits_res.error;
        if commits_error.is_some() {
            mr_sub_error = true;
        }
        let newest_commit = commits_res
            .items
            .iter()
            .max_by_key(|commit| commit.committed_date);
        let observed_at = Utc::now().trunc_subsecs(6);
        mr_receipts.push(MrReceipt {
            project_id: project.project_id,
            mr_iid: mr.iid,
            target_branch: mr.target_branch,
            author: mr.author,
            merge_user: mr.merge_user,
            head_sha: mr.sha,
            merge_commit_sha: mr.merge_commit_sha,
            merged_at,
            newest_commit_sha: newest_commit.map(|commit| commit.id.clone()),
            newest_commit_at: newest_commit.map(|commit| commit.committed_date),
            labels: mr.labels,
            approvals_required,
            approvals_left,
            approvers,
            approval_rules_overwritten: approval_state_overwritten,
            approvals_error,
            commits_error,
            observed_at,
            retrospective_approval: retros.get(&mr.iid).cloned(),
        });
    }

    let finished_at = Utc::now().trunc_subsecs(6);
    let mr_reading = MergedMrWindowReading {
        project_id: project.project_id,
        project_path: live.path_with_namespace.clone(),
        production_branch: production_branch.clone(),
        window_from,
        window_until,
        started_at,
        finished_at,
        project_error: None,
        listing_error: mr_listing.error,
        project_reset_approvals_on_push: project_approvals
            .as_ref()
            .ok()
            .map(|cfg| cfg.reset_approvals_on_push),
        project_disable_committers_approval: project_approvals
            .as_ref()
            .ok()
            .map(|cfg| cfg.merge_requests_disable_committers_approval),
        merge_requests: mr_receipts.clone(),
    };
    let approval_rule_reading = ApprovalRuleReading {
        project_id: project.project_id,
        project_path: live.path_with_namespace.clone(),
        production_branch,
        started_at,
        finished_at,
        project_error: None,
        protected_branches,
        approval_rules,
        project_approvals_error,
    };
    let project_approvals_reading = ProjectApprovalsReading {
        project_id: project.project_id,
        project_path: live.path_with_namespace.clone(),
        started_at,
        finished_at,
        project_error: None,
        approvals: project_approvals,
    };

    let mr_result = rules::evaluate_merged_mr_approved(&mr_reading, mr_settings.clone());
    let rule_result = rules::evaluate_approval_rule_on_production_branch(
        &approval_rule_reading,
        rule_settings.clone(),
    );
    let author_result =
        rules::evaluate_author_and_committers_cannot_approve(&project_approvals_reading);
    let reset_result = rules::evaluate_approvals_reset_on_push(&project_approvals_reading);

    let window_complete = mr_listing.error.is_none()
        && !mr_sub_error
        && mr_result.outcome() != Outcome::InsufficientEvidence;
    let failure = mr_listing.error.map(|err| format!("{err}"));

    ProjectCollectionOutcome {
        project: project.clone(),
        window_from,
        window_until,
        reused_check_ids: None,
        live_project: Some(live),
        accessible_update: Some(true),
        results: vec![mr_result, rule_result, author_result, reset_result],
        complete: window_complete,
        failure,
        mr_receipts,
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_project_error(
    project: &StoredProject,
    window_from: DateTime<Utc>,
    window_until: DateTime<Utc>,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    error: SourceError,
    mr_settings: &test_settings::Settings,
    rule_settings: &test_settings::Settings,
) -> Vec<CheckResult> {
    let production_branch = project
        .production_branch
        .as_deref()
        .or(project.default_branch.as_deref())
        .map(str::trim)
        .filter(|branch| !branch.is_empty())
        .unwrap_or("(unknown)")
        .to_owned();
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
        project_reset_approvals_on_push: None,
        project_disable_committers_approval: None,
        merge_requests: Vec::new(),
    };
    let approval_rule_reading = ApprovalRuleReading {
        project_id: project.project_id,
        project_path: project.path_with_namespace.clone(),
        production_branch,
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
    };
    let approvals_reading = ProjectApprovalsReading {
        project_id: project.project_id,
        project_path: project.path_with_namespace.clone(),
        started_at,
        finished_at,
        project_error: Some(error),
        approvals: Err(error),
    };
    vec![
        rules::evaluate_merged_mr_approved(&mr_reading, mr_settings.clone()),
        rules::evaluate_approval_rule_on_production_branch(
            &approval_rule_reading,
            rule_settings.clone(),
        ),
        rules::evaluate_author_and_committers_cannot_approve(&approvals_reading),
        rules::evaluate_approvals_reset_on_push(&approvals_reading),
    ]
}

/// Claims and runs every due scheduled GitLab connection respecting `disconnected_at IS NULL`,
/// `lease_until`, and `claim_fence`.
pub async fn run_due_schedules(pool: &PgPool, seal: &TokenSeal) -> Result<usize, sqlx::Error> {
    let mut ran = 0usize;
    loop {
        let claimed = sqlx::query_scalar::<_, String>(
            "UPDATE gitlab_connections
             SET lease_until = statement_timestamp() + make_interval(secs => $1)
             WHERE workspace_id = (
                 SELECT workspace_id FROM gitlab_connections
                 WHERE disconnected_at IS NULL
                   AND schedule_enabled = true
                   AND interval_hours IS NOT NULL
                   AND (next_due_at IS NULL OR next_due_at <= statement_timestamp())
                   AND (lease_until IS NULL OR lease_until <= statement_timestamp())
                 ORDER BY next_due_at ASC NULLS FIRST
                 LIMIT 1
                 FOR UPDATE SKIP LOCKED
             )
             RETURNING workspace_id",
        )
        .bind(LEASE_SECONDS)
        .fetch_optional(pool)
        .await?;
        let Some(workspace_id) = claimed else {
            break;
        };
        let _ = collect_workspace(pool, seal, &workspace_id, Trigger::Scheduled, None).await;
        ran += 1;
    }
    Ok(ran)
}
