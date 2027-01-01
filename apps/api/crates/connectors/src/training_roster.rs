//! Shared read-only training completion snapshots recorded by API training connectors (such as
//! KnowBe4) and read by `people-joins-training-completed-annually` without cross-connector crate
//! coupling.
//!
//! Only normalized work addresses (including aliases), opaque record identifier, optional content name, normalized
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
    /// One address set per active account, primary first. Older snapshots only have record emails.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<Vec<String>>,
}

/// Whether `provider` records training completion snapshots in `training_completion_snapshots`.
pub fn is_provider(provider: Provider) -> bool {
    matches!(provider, Provider::Knowbe4)
}

/// Acquires a transaction-scoped exclusive advisory lock for `(workspace, provider)` so
/// disconnect and run persistence serialize even before any `connector_inventory` row exists.
pub async fn lock(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(
             jsonb_build_array('training-roster'::text, $1::text, $2::text)::text, 0
         ))",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .execute(connection)
    .await?;
    Ok(())
}

/// Acquires [`lock`] for `(workspace, provider)` first, then checks that `provider` is still
/// connected and unchanged since `fence` (holding any `connector_inventory` row `FOR SHARE`).
pub async fn lock_connected_since(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    fence: Option<DateTime<Utc>>,
) -> Result<bool, sqlx::Error> {
    lock(&mut *connection, workspace, provider).await?;
    crate::connector_inventory::connected_since(connection, workspace, provider, fence).await
}

/// Records `snapshot` as the latest training completion snapshot `provider` observed for
/// `workspace`, stamping the active `connector_inventory.connection_generation` (default `0`) so a
/// fresh post-reconnect run supersedes any pre-disconnect row while preserving monotonic freshness
/// within the same connected session.
pub async fn record(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    snapshot: &TrainingSnapshot,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO training_completion_snapshots
             (workspace_id, provider, as_of, complete, snapshot, connection_generation)
         VALUES (
             $1, $2, $3, $4, $5,
             COALESCE(
                 (SELECT connection_generation
                  FROM connector_inventory
                  WHERE workspace_id = $1 AND provider = $2),
                 0::bigint
             )
         )
         ON CONFLICT (workspace_id, provider) DO UPDATE
         SET as_of = EXCLUDED.as_of,
             complete = EXCLUDED.complete,
             snapshot = EXCLUDED.snapshot,
             connection_generation = EXCLUDED.connection_generation
         WHERE training_completion_snapshots.connection_generation < EXCLUDED.connection_generation
            OR (training_completion_snapshots.connection_generation = EXCLUDED.connection_generation
                AND training_completion_snapshots.as_of <= EXCLUDED.as_of)",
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

/// Reads every active training completion snapshot recorded for `workspace`, ordered by `provider ASC`:
/// of the current connection, and read since its source was last disconnected, turned off, without
/// its settings or set to another account. The others stay stored, as retention and legal holds ask.
pub async fn latest(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<(Provider, TrainingSnapshot)>, sqlx::Error> {
    let mut snapshots = latest_for_people(connection, workspace).await?;
    // The annual check and its evidence need only the original enrollment records.
    for (_, snapshot) in &mut snapshots {
        snapshot.users.clear();
    }
    Ok(snapshots)
}

/// Includes the address sets for resolving directory matches without copying them to check evidence.
pub async fn latest_for_people(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<(Provider, TrainingSnapshot)>, sqlx::Error> {
    let rows = sqlx::query_as::<_, (String, bool, Json<TrainingSnapshot>)>(
        "SELECT t.provider, t.complete, t.snapshot
         FROM training_completion_snapshots t
         LEFT JOIN connector_inventory ci
           ON ci.workspace_id = t.workspace_id
          AND ci.provider = t.provider
         WHERE t.workspace_id = $1
           AND ci.disconnected_at IS NULL
           AND t.connection_generation = COALESCE(ci.connection_generation, 0)
           AND NOT connector_source_gone(
               t.workspace_id, t.provider, t.as_of, statement_timestamp())
         ORDER BY t.provider ASC",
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
            snapshot.users.clear();
        }
        snapshots.push((provider, snapshot));
    }
    Ok(snapshots)
}
