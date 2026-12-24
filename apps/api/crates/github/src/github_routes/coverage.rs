use std::num::NonZeroU64;

use axum::{Json, extract::State, http::HeaderMap};
use chrono::{DateTime, TimeDelta, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgPool, Postgres, Transaction, types::Json as DbJson};
use utoipa::ToSchema;

use super::{CollectionCoverage, Connection, CoverageWindow, connection};
use crate::{
    ApiError, AppError, AppState,
    access::{self, AccessPolicy, Member},
    collection_catch_up::is_behind,
    connection_wait, errors,
    github_window_store::{RECORDED_COVERAGE_FIELDS, RecordedWindow},
};

const CHECKPOINT_JOIN: &str = "LEFT JOIN github_collection_checkpoints scope
           ON (scope.workspace_id,scope.installation_id,scope.repository_id) =
              (observation.workspace_id,observation.installation_id,observation.repository_id)";

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum RecordedScopeStatus {
    NotConfigured,
    Unverified,
    Recorded,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum CoverageFreshness {
    Unknown,
    Unscheduled,
    Current,
    Stale,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct CollectionCadence {
    interval_hours: i32,
    next_due_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecordedConnectionCoverage {
    workspace_id: String,
    member_id: String,
    configured: bool,
    #[schema(required = true)]
    repository: Option<String>,
    scope_status: RecordedScopeStatus,
    #[schema(required = true)]
    last_verified_at: Option<DateTime<Utc>>,
    as_of: DateTime<Utc>,
    #[schema(required = true)]
    coverage: Option<RecordedCollectionCoverage>,
    #[schema(required = true)]
    cadence: Option<CollectionCadence>,
    freshness: CoverageFreshness,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct RecordedCollectionCoverage {
    /// Exclusive end of the last complete collection window, when recorded.
    #[schema(required = true)]
    checkpoint: Option<DateTime<Utc>>,
    /// Latest recorded collection attempt, including an incomplete attempt.
    #[schema(required = true)]
    last_window: Option<RecordedCoverageWindow>,
}

#[derive(Serialize, ToSchema)]
struct RecordedCoverageWindow {
    #[serde(flatten)]
    window: CoverageWindow,
    /// Stored capture count for a complete collection. Incomplete windows return null.
    #[schema(required = true, minimum = 0)]
    captured: Option<i64>,
}

impl From<RecordedWindow> for RecordedCoverageWindow {
    fn from(window: RecordedWindow) -> Self {
        let captured = window.failure.is_none().then_some(window.captured);
        Self {
            window: window.into(),
            captured,
        }
    }
}

#[derive(FromRow)]
struct Snapshot {
    as_of: DateTime<Utc>,
    verified_at: Option<DateTime<Utc>>,
    checkpoint: Option<DateTime<Utc>>,
    last_window: Option<DbJson<RecordedWindow>>,
    interval_hours: Option<i32>,
    next_due_at: Option<DateTime<Utc>>,
}

#[utoipa::path(
    get, path = "/api/connectors/github/coverage", operation_id = "getRecordedGitHubCoverage",
    responses(
        (status = 200, description = "Recorded coverage and freshness for the last verified identity of the configured scope", body = RecordedConnectionCoverage),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 404, description = "Unavailable in this scope", body = ApiError),
        (status = 500, description = "Recorded coverage could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<RecordedConnectionCoverage>, AppError> {
    let member = access::current_member(&state, &headers).await?;
    let connection =
        connection(&state).filter(|connection| connection.workspace() == member.workspace_id);
    let repository = connection.and_then(repository_label);
    let installation = connection.map(|connection| connection.installation_id().to_string());
    let mut tx = connection_wait::begin(&state.pool)
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    let snapshot = sqlx::query_as::<_, Snapshot>(sqlx::AssertSqlSafe(format!(
        "SELECT statement_timestamp() AS as_of, observation.verified_at, {RECORDED_COVERAGE_FIELDS},
                schedule.interval_hours,schedule.next_due_at
         FROM (VALUES (1)) baseline(dummy)
         LEFT JOIN github_scope_observations observation
           ON observation.workspace_id=$1 AND observation.installation_id=$2::text::numeric AND observation.repository=$3
         {CHECKPOINT_JOIN}
         LEFT JOIN github_check_schedules schedule
           ON (schedule.workspace_id,schedule.installation_id,schedule.repository_id) =
              (observation.workspace_id,observation.installation_id,observation.repository_id) AND schedule.enabled",
    )))
    .bind(&member.workspace_id)
    .bind(installation)
    .bind(repository.as_deref())
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let configured = repository.is_some();
    let scope_status = if snapshot.verified_at.is_some() {
        RecordedScopeStatus::Recorded
    } else if configured {
        RecordedScopeStatus::Unverified
    } else {
        RecordedScopeStatus::NotConfigured
    };
    let cadence =
        snapshot
            .interval_hours
            .zip(snapshot.next_due_at)
            .map(|(interval_hours, next_due_at)| CollectionCadence {
                interval_hours,
                next_due_at,
            });
    let freshness = match (snapshot.checkpoint, cadence.as_ref()) {
        (None, _) => CoverageFreshness::Unknown,
        (Some(_), None) => CoverageFreshness::Unscheduled,
        (Some(checkpoint), Some(cadence))
            if is_behind(
                checkpoint,
                snapshot.as_of,
                TimeDelta::hours(i64::from(cadence.interval_hours)),
            ) =>
        {
            CoverageFreshness::Stale
        }
        (Some(checkpoint), Some(_)) if checkpoint <= snapshot.as_of => CoverageFreshness::Current,
        _ => CoverageFreshness::Unknown,
    };
    let coverage = snapshot.verified_at.map(|_| RecordedCollectionCoverage {
        checkpoint: snapshot.checkpoint,
        last_window: snapshot.last_window.map(|window| window.0.into()),
    });
    Ok(Json(RecordedConnectionCoverage {
        workspace_id: member.workspace_id,
        member_id: member.member_id,
        configured,
        repository,
        scope_status,
        last_verified_at: snapshot.verified_at,
        as_of: snapshot.as_of,
        coverage,
        cadence,
        freshness,
    }))
}

pub(super) async fn reserve_observation_order(pool: &PgPool) -> Result<i64, AppError> {
    sqlx::query_scalar("SELECT nextval('github_scope_observation_order')")
        .fetch_one(pool)
        .await
        .map_err(errors::database_unavailable)
}

pub(super) async fn record_observation(
    tx: &mut Transaction<'_, Postgres>,
    policy: &AccessPolicy,
    member: &Member,
    connection: &Connection,
    repository_id: NonZeroU64,
    observation_order: i64,
) -> Result<CollectionCoverage, AppError> {
    access::require_current_sign_in(tx, policy).await?;
    let installation = connection.installation_id().to_string();
    let repository = repository_label(connection).ok_or_else(errors::not_found)?;
    sqlx::query(
        "INSERT INTO github_scope_observations
             (workspace_id,installation_id,repository,repository_id,observation_order)
         VALUES ($1,$2::text::numeric,$3,$4::text::numeric,$5)
         ON CONFLICT (workspace_id,installation_id,repository) DO UPDATE
         SET repository_id=EXCLUDED.repository_id, verified_at=EXCLUDED.verified_at,
             observation_order=EXCLUDED.observation_order
         WHERE github_scope_observations.observation_order < EXCLUDED.observation_order",
    )
    .bind(&member.workspace_id)
    .bind(&installation)
    .bind(&repository)
    .bind(repository_id.to_string())
    .bind(observation_order)
    .execute(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;

    // The upsert locks the scope row even when a newer successful probe won.
    let (checkpoint, last_window): (Option<DateTime<Utc>>, Option<DbJson<RecordedWindow>>) =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {RECORDED_COVERAGE_FIELDS}
             FROM github_scope_observations observation
             {CHECKPOINT_JOIN}
             WHERE observation.workspace_id=$1
               AND observation.installation_id=$2::text::numeric AND observation.repository=$3",
        )))
        .bind(&member.workspace_id)
        .bind(&installation)
        .bind(&repository)
        .fetch_one(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(CollectionCoverage {
        checkpoint,
        last_window: last_window.map(|window| window.0.into()),
    })
}

/// Recorded coverage across the installation's selected repositories, for a connection configured
/// without the legacy `OPEN_COMPLIANCE_GITHUB_REPOSITORY` setting.
pub(super) async fn selected_coverage(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    installation: NonZeroU64,
) -> Result<CollectionCoverage, AppError> {
    let installation = installation.to_string();
    let (checkpoint, last_window): (Option<DateTime<Utc>>, Option<DbJson<RecordedWindow>>) =
        sqlx::query_as(
            "SELECT (
                 SELECT max(scope.checkpoint)
                 FROM github_repositories repo
                 JOIN github_collection_checkpoints scope
                   ON (scope.workspace_id, scope.installation_id, scope.repository_id) =
                      (repo.workspace_id, repo.installation_id, repo.repository_id)
                 WHERE repo.workspace_id = $1
                   AND repo.installation_id = $2::text::numeric
                   AND repo.decision = 'selected'
             ) AS checkpoint,
             (
                 SELECT jsonb_build_object(
                     'from', run.window_from, 'until', run.window_until,
                     'recorded_at', run.recorded_at, 'failure', run.failure, 'captured', run.captured
                 )
                 FROM github_repositories repo
                 JOIN github_collection_runs run
                   ON (run.workspace_id, run.installation_id, run.repository_id) =
                      (repo.workspace_id, repo.installation_id, repo.repository_id)
                 WHERE repo.workspace_id = $1
                   AND repo.installation_id = $2::text::numeric
                   AND repo.decision = 'selected'
                 ORDER BY run.recorded_at DESC, run.id DESC
                 LIMIT 1
             ) AS last_window",
        )
        .bind(workspace)
        .bind(&installation)
        .fetch_one(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(CollectionCoverage {
        checkpoint,
        last_window: last_window.map(|window| window.0.into()),
    })
}

fn repository_label(connection: &Connection) -> Option<String> {
    connection
        .bootstrap_name()
        .map(|name| name.to_ascii_lowercase())
}
