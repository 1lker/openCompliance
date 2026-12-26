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
    /// What the asset is: `repository`, `account`, `device` or `system`.
    kind: String,
    /// The connector that lists it; absent for an asset recorded by hand.
    provider: Option<String>,
    /// The region, account and account name a cloud connector reports for a system: they tell two
    /// systems of one name apart. Absent for every other asset, whose details stay in the inventory.
    region: Option<String>,
    account: Option<String>,
    account_name: Option<String>,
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
                asset.id::text AS asset_id, asset.name, asset.kind, asset.provider,
                cloud.region, cloud.account, cloud.account_name,
                event.at AS recorded_at, ",
        person_sql!("event.workspace_id", "event.member_id"),
        " AS recorded_by
         FROM asset_events event
         JOIN assets asset ON (asset.workspace_id, asset.id) = (event.workspace_id, event.asset_id)
         LEFT JOIN LATERAL (
             SELECT asset.details->>'region' AS region, asset.details->>'accountName' AS account_name,
                    NULLIF(split_part(asset.source, '/', 1), '') AS account
             WHERE asset.kind = 'system' AND asset.provider IS NOT NULL) cloud ON true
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
