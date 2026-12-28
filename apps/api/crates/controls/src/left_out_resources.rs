//! The resources a member left out of the tests, as the results that skipped them name them. A
//! resource left out is counted apart from what passed or failed, with the reason and who decided.
//! The decision is made on the asset's record (`asset_routes::tests` in the `views` crate).

use chrono::{DateTime, Utc};
use open_compliance_core::people::{NamesPeople, PersonRef, person_sql};
use serde::Serialize;
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

/// A resource a run did not test, with the decision it followed.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = LeftOutResource)]
pub struct LeftOutResource {
    pub asset_id: String,
    pub name: String,
    /// The product it belongs to, such as RDS.
    pub service: String,
    pub region: String,
    /// Absent beside a redacted copy of the check, because it can repeat what the copy masks.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[sqlx(json)]
    pub decided_by: PersonRef,
    pub decided_at: DateTime<Utc>,
}

impl NamesPeople for LeftOutResource {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.decided_by]
    }
}

/// What the runs behind `checks` left out, by name. The caller has already been allowed to read
/// every one of them.
pub async fn of_checks(
    connection: &mut PgConnection,
    workspace: &str,
    checks: &[&str],
) -> Result<Vec<LeftOutResource>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT DISTINCT ON (lower(asset.name), asset.id) asset.id::text AS asset_id, asset.name,
                COALESCE(asset.details->>'service', '') AS service,
                COALESCE(asset.details->>'region', '') AS region,
                decision.after->>'reason' AS reason, decision.at AS decided_at, ",
        person_sql!("$1", "decision.member_id"),
        " AS decided_by
         FROM connector_check_left_out skipped
         JOIN asset_events decision
           ON (decision.workspace_id, decision.asset_id, decision.id)
            = (skipped.workspace_id, skipped.asset_id, skipped.event_id)
         JOIN assets asset
           ON (asset.workspace_id, asset.id) = (skipped.workspace_id, skipped.asset_id)
         WHERE skipped.workspace_id = $1 AND skipped.check_id = ANY($2) AND NOT skipped.gone
         ORDER BY lower(asset.name), asset.id, decision.id DESC"
    ))
    .bind(workspace)
    .bind(checks)
    .fetch_all(connection)
    .await
}
