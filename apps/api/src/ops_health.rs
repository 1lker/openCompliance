//! Process liveness and service readiness endpoints for container and load-balancer probes.
//!
//! Liveness (`GET /api/health/live`) confirms the HTTP server can respond without touching
//! PostgreSQL or the filesystem. Readiness (`GET /api/health/ready`, also served at
//! `GET /api/health` for backwards compatibility) checks PostgreSQL connectivity, embedded
//! migration state, and evidence directory accessibility and writability using closed status enums
//! so no secrets or host filesystem paths can appear in the response body.

use std::time::Duration;

use axum::{Json, extract::State, http::StatusCode};
use serde::Serialize;
use sqlx::{PgConnection, PgPool};
use utoipa::ToSchema;

use crate::{AppState, evidence_store::EvidenceStore};

#[cfg(test)]
mod tests;

/// Upper bound on each readiness dependency check, aligned with `database_pool()`'s acquire
/// timeout so a stalled database or storage mount fails closed inside the container healthcheck
/// timeout.
const READINESS_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Health {
    Ok,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
pub(crate) struct HealthResponse {
    pub(crate) status: Health,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReadinessState {
    Ok,
    NotReady,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DatabaseCheck {
    Ok,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MigrationCheck {
    Ok,
    Pending,
    Dirty,
    Incompatible,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EvidenceDirectoryCheck {
    Ok,
    NotConfigured,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ReadinessChecks {
    pub(crate) database: DatabaseCheck,
    pub(crate) migrations: MigrationCheck,
    pub(crate) evidence_directory: EvidenceDirectoryCheck,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ReadinessResponse {
    pub(crate) status: ReadinessState,
    pub(crate) checks: ReadinessChecks,
}

#[utoipa::path(
    get,
    path = "/api/health/live",
    operation_id = "getHealthLive",
    responses(
        (status = 200, description = "Application HTTP server is running", body = HealthResponse)
    )
)]
pub(crate) async fn live() -> Json<HealthResponse> {
    Json(HealthResponse { status: Health::Ok })
}

#[utoipa::path(
    get,
    path = "/api/health/ready",
    operation_id = "getHealthReady",
    responses(
        (status = 200, description = "Application, database, migrations and evidence directory are ready", body = ReadinessResponse),
        (status = 503, description = "One or more readiness checks failed", body = ReadinessResponse)
    )
)]
pub(crate) async fn ready(
    State(state): State<AppState>,
) -> (StatusCode, Json<ReadinessResponse>) {
    evaluate_readiness(&state).await
}

#[utoipa::path(
    get,
    path = "/api/health",
    operation_id = "getHealth",
    responses(
        (status = 200, description = "Application, database, migrations and evidence directory are ready", body = ReadinessResponse),
        (status = 503, description = "One or more readiness checks failed", body = ReadinessResponse)
    )
)]
pub(crate) async fn health(
    State(state): State<AppState>,
) -> (StatusCode, Json<ReadinessResponse>) {
    evaluate_readiness(&state).await
}

async fn evaluate_readiness(state: &AppState) -> (StatusCode, Json<ReadinessResponse>) {
    let ((database, migrations), evidence_directory) = tokio::join!(
        check_database_and_migrations(&state.pool),
        check_evidence_directory(state.evidence_store.as_ref()),
    );
    let is_ready = database == DatabaseCheck::Ok
        && migrations == MigrationCheck::Ok
        && matches!(
            evidence_directory,
            EvidenceDirectoryCheck::Ok | EvidenceDirectoryCheck::NotConfigured
        );
    let (code, status) = if is_ready {
        (StatusCode::OK, ReadinessState::Ok)
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, ReadinessState::NotReady)
    };
    (
        code,
        Json(ReadinessResponse {
            status,
            checks: ReadinessChecks {
                database,
                migrations,
                evidence_directory,
            },
        }),
    )
}

async fn check_database_and_migrations(pool: &PgPool) -> (DatabaseCheck, MigrationCheck) {
    let checked = tokio::time::timeout(READINESS_TIMEOUT, async {
        let mut connection = match pool.acquire().await {
            Ok(connection) => connection,
            Err(_) => {
                tracing::warn!("Database readiness check failed");
                return (DatabaseCheck::Unavailable, MigrationCheck::Unavailable);
            }
        };
        if sqlx::query("SELECT 1")
            .execute(&mut *connection)
            .await
            .is_err()
        {
            tracing::warn!("Database readiness check failed");
            return (DatabaseCheck::Unavailable, MigrationCheck::Unavailable);
        }
        let migrations = match inspect_migrations(&mut connection).await {
            Ok(state) => state,
            Err(error) => classify_ledger_error(error),
        };
        if migrations != MigrationCheck::Ok {
            tracing::warn!(status = ?migrations, "Migration readiness check failed");
        }
        (DatabaseCheck::Ok, migrations)
    })
    .await;

    match checked {
        Ok(result) => result,
        Err(_) => {
            tracing::warn!("Database readiness check timed out");
            (DatabaseCheck::Unavailable, MigrationCheck::Unavailable)
        }
    }
}

async fn inspect_migrations(connection: &mut PgConnection) -> Result<MigrationCheck, sqlx::Error> {
    // SQLx uses the connection's search path for both the ledger and app tables.
    let (ledger_is_table, checks, observations, workspaces): (Option<bool>, bool, bool, bool) =
        sqlx::query_as(
            "SELECT
                 (SELECT relkind IN ('r', 'p')
                  FROM pg_catalog.pg_class
                  WHERE oid = pg_catalog.to_regclass('_sqlx_migrations')),
                 pg_catalog.to_regclass('checks') IS NOT NULL,
                 pg_catalog.to_regclass('observations') IS NOT NULL,
                 pg_catalog.to_regclass('workspaces') IS NOT NULL",
        )
        .fetch_one(&mut *connection)
        .await?;

    let empty = if checks || observations || workspaces {
        MigrationCheck::Incompatible
    } else {
        MigrationCheck::Pending
    };
    match ledger_is_table {
        None => return Ok(empty),
        Some(false) => return Ok(MigrationCheck::Incompatible),
        Some(true) => {}
    }

    let mut expected: Vec<_> = open_compliance_migrations::MIGRATOR
        .iter()
        .filter(|migration| !migration.migration_type.is_down_migration())
        .collect();
    expected.sort_by_key(|migration| migration.version);

    let applied: Vec<(i64, bool, Vec<u8>)> = sqlx::query_as(
        "SELECT version, success, checksum FROM _sqlx_migrations ORDER BY version LIMIT $1",
    )
    .bind((expected.len() + 1) as i64)
    .fetch_all(&mut *connection)
    .await?;

    if applied.is_empty() {
        return Ok(empty);
    }
    if applied.iter().any(|(_, success, _)| !success) {
        return Ok(MigrationCheck::Dirty);
    }
    if !checks
        || !observations
        || applied
            .last()
            .is_some_and(|(version, _, _)| *version >= 4 && !workspaces)
        || applied.len() > expected.len()
        || applied
            .iter()
            .zip(&expected)
            .any(|((version, _, checksum), migration)| {
                *version != migration.version || checksum.as_slice() != migration.checksum.as_ref()
            })
    {
        return Ok(MigrationCheck::Incompatible);
    }
    Ok(if applied.len() == expected.len() {
        MigrationCheck::Ok
    } else {
        MigrationCheck::Pending
    })
}

fn classify_ledger_error(error: sqlx::Error) -> MigrationCheck {
    match error {
        sqlx::Error::ColumnDecode { .. }
        | sqlx::Error::ColumnNotFound(_)
        | sqlx::Error::Decode(_) => MigrationCheck::Incompatible,
        sqlx::Error::Database(error)
            if error
                .code()
                .is_some_and(|code| code.starts_with("42") && code != "42501") =>
        {
            MigrationCheck::Incompatible
        }
        _ => MigrationCheck::Unavailable,
    }
}

async fn check_evidence_directory(store: Option<&EvidenceStore>) -> EvidenceDirectoryCheck {
    let Some(store) = store else {
        return EvidenceDirectoryCheck::NotConfigured;
    };
    match tokio::time::timeout(READINESS_TIMEOUT, store.check_ready()).await {
        Ok(Ok(())) => EvidenceDirectoryCheck::Ok,
        Ok(Err(_)) => {
            tracing::warn!("Evidence directory readiness check failed");
            EvidenceDirectoryCheck::Unavailable
        }
        Err(_) => {
            tracing::warn!("Evidence directory readiness check timed out");
            EvidenceDirectoryCheck::Unavailable
        }
    }
}
