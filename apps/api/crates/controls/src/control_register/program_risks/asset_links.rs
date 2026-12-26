//! The assets linked to a risk and unlinked from it, for the risk's own history. The links are made and
//! ended in `views`; each change is an entry of the asset's history, which names the risk.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use crate::{
    AppError, errors,
    people::{PersonRef, person_sql},
};

/// An asset linked to the risk, or unlinked from it.
#[derive(Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RiskAssetLinkEvent {
    id: String,
    /// False when the link was ended.
    linked: bool,
    asset_id: String,
    /// The asset's name today.
    name: String,
    recorded_at: DateTime<Utc>,
    #[sqlx(json)]
    recorded_by: PersonRef,
}

/// The changes made from the time of `min_revision` until the time of `before_revision`; without them, from the
/// first and until now. An entry goes with its asset when retention or an erasure deletes an account.
pub(super) async fn list(
    connection: &mut PgConnection,
    workspace_id: &str,
    risk_id: i64,
    min_revision: Option<i32>,
    before_revision: Option<i32>,
) -> Result<Vec<RiskAssetLinkEvent>, AppError> {
    sqlx::query_as(concat!(
        "SELECT event.id::text AS id, event.event = 'risk_linked' AS linked,
                asset.id::text AS asset_id, asset.name, event.at AS recorded_at, ",
        person_sql!("event.workspace_id", "event.member_id"),
        " AS recorded_by
         FROM asset_events event
         JOIN assets asset ON (asset.workspace_id, asset.id) = (event.workspace_id, event.asset_id)
         WHERE event.workspace_id = $1 AND event.event IN ('risk_linked', 'risk_unlinked')
           AND COALESCE(event.after->>'riskId', event.before->>'riskId') = $2::bigint::text
           AND ($3::integer IS NULL OR event.at >= (
               SELECT revised_at FROM program_risk_snapshots
               WHERE (workspace_id, risk_id, revision) = ($1, $2, $3)))
           AND ($4::integer IS NULL OR event.at < (
               SELECT revised_at FROM program_risk_snapshots
               WHERE (workspace_id, risk_id, revision) = ($1, $2, $4)))
         ORDER BY event.id DESC"
    ))
    .bind(workspace_id)
    .bind(risk_id)
    .bind(min_revision)
    .bind(before_revision)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}
