//! Shared read-only training completion snapshots recorded by API training connectors (such as
//! KnowBe4) and read by `people-joins-training-completed-annually` without cross-connector crate
//! coupling.
//!
//! Only normalized work email, opaque record identifier, optional content name, normalized
//! training status, and completion calendar date are stored — never raw API payloads or extra
//! personal PII.

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, types::Json};
use utoipa::ToSchema;

use crate::connector_contract::Provider;

/// Normalized completion status of one training enrolment or completion record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TrainingRosterStatus)]
pub enum TrainingStatus {
    Completed,
    PastDue,
    Incomplete,
    Cancelled,
    Unknown,
}

/// One normalized training enrolment or completion record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TrainingRosterRecord)]
pub struct TrainingRecord {
    pub work_email: String,
    pub record_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_name: Option<String>,
    pub status: TrainingStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_on: Option<NaiveDate>,
}

/// Latest training completion snapshot recorded by one API training connector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TrainingRosterSnapshot)]
pub struct TrainingSnapshot {
    pub as_of: DateTime<Utc>,
    /// Whether the upstream training connector finished reading its full dataset without
    /// anonymization or errors. An incomplete snapshot stores an empty record list so downstream
    /// joins fail closed rather than trusting stale completions.
    pub complete: bool,
    pub records: Vec<TrainingRecord>,
}

/// Records `snapshot` as the latest training completion snapshot `provider` observed for
/// `workspace`, preserving monotonic freshness (`WHERE as_of <= EXCLUDED.as_of`).
pub async fn record(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    snapshot: &TrainingSnapshot,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO training_completion_snapshots (workspace_id, provider, as_of, complete, snapshot)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (workspace_id, provider) DO UPDATE
         SET as_of = EXCLUDED.as_of, complete = EXCLUDED.complete, snapshot = EXCLUDED.snapshot
         WHERE training_completion_snapshots.as_of <= EXCLUDED.as_of",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(snapshot.as_of)
    .bind(snapshot.complete)
    .bind(Json(snapshot))
    .execute(connection)
    .await?;
    Ok(())
}

/// Reads every active (non-disconnected in `connector_inventory`) training completion snapshot
/// recorded for `workspace`, ordered deterministically by `provider ASC`.
pub async fn latest(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<(Provider, TrainingSnapshot)>, sqlx::Error> {
    let rows = sqlx::query_as::<_, (String, bool, Json<TrainingSnapshot>)>(
        "SELECT provider, complete, snapshot
         FROM training_completion_snapshots
         WHERE workspace_id = $1
           AND NOT EXISTS (
               SELECT 1
               FROM connector_inventory ci
               WHERE ci.workspace_id = training_completion_snapshots.workspace_id
                 AND ci.provider = training_completion_snapshots.provider
                 AND ci.disconnected_at IS NOT NULL
           )
         ORDER BY provider ASC",
    )
    .bind(workspace)
    .fetch_all(connection)
    .await?;

    let mut snapshots = Vec::with_capacity(rows.len());
    for (provider, col_complete, Json(mut snapshot)) in rows {
        let provider = Provider::parse(&provider)
            .ok_or_else(|| sqlx::Error::Decode("unknown training snapshot provider".into()))?;
        if !(col_complete && snapshot.complete) {
            snapshot.complete = false;
            snapshot.records.clear();
        }
        snapshots.push((provider, snapshot));
    }
    Ok(snapshots)
}
