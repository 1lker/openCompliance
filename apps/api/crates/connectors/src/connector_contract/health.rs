//! Connection health: an append-only record that never touches stored outcomes.

use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{CoverageReason, Provider};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ConnectorHealth)]
pub enum HealthState {
    NotConfigured,
    Configured,
    Verified,
    Degraded,
    Revoked,
}

impl HealthState {
    fn as_str(self) -> &'static str {
        match self {
            Self::NotConfigured => "not_configured",
            Self::Configured => "configured",
            Self::Verified => "verified",
            Self::Degraded => "degraded",
            Self::Revoked => "revoked",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "not_configured" => Self::NotConfigured,
            "configured" => Self::Configured,
            "verified" => Self::Verified,
            "degraded" => Self::Degraded,
            "revoked" => Self::Revoked,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HealthChange {
    pub state: HealthState,
    pub reason: Option<CoverageReason>,
}

pub async fn record(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    change: HealthChange,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO connector_health_events (workspace_id, provider, state, reason)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(change.state.as_str())
    .bind(change.reason.map(CoverageReason::as_str))
    .execute(connection)
    .await?;
    Ok(())
}

/// Records health only when it differs from the latest recorded state and reason.
pub async fn record_change(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    change: HealthChange,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO connector_health_events (workspace_id, provider, state, reason)
         SELECT $1, $2, $3, $4
         WHERE (SELECT (state, reason) IS NOT DISTINCT FROM ($3, $4)
                FROM connector_health_events
                WHERE workspace_id = $1 AND provider = $2
                ORDER BY id DESC LIMIT 1) IS NOT TRUE",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(change.state.as_str())
    .bind(change.reason.map(CoverageReason::as_str))
    .execute(connection)
    .await?;
    Ok(())
}

/// The latest recorded state; a provider with no history is not configured.
pub async fn current(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
) -> Result<HealthState, sqlx::Error> {
    Ok(latest(connection, workspace, provider).await?.state)
}

/// The latest recorded state with the reason recorded beside it; a provider with no history
/// is not configured, with no reason.
pub async fn latest(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
) -> Result<HealthChange, sqlx::Error> {
    let row = sqlx::query_as::<_, (String, Option<String>)>(
        "SELECT state, reason FROM connector_health_events
         WHERE workspace_id = $1 AND provider = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .fetch_optional(connection)
    .await?;
    Ok(row
        .and_then(|(state, reason)| {
            Some(HealthChange {
                state: HealthState::parse(&state)?,
                reason: reason.as_deref().and_then(CoverageReason::parse),
            })
        })
        .unwrap_or(HealthChange {
            state: HealthState::NotConfigured,
            reason: None,
        }))
}
