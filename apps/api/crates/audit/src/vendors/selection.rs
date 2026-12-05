//! Vendors selected for an audit engagement. The engagement's reviewer reads only these.

use sqlx::PgConnection;

use crate::{ApiFailure, access, control_register::positive_id};

/// Whether every ID is a vendor ID in canonical form.
pub(crate) fn valid(vendor_ids: &[String]) -> bool {
    vendor_ids.iter().all(|id| positive_id(id).is_ok())
}

/// Selects the vendors for the engagement. Returns false, selecting nothing, when any vendor is
/// not in the workspace.
pub(crate) async fn attach(
    connection: &mut PgConnection,
    workspace_id: &str,
    engagement_id: &str,
    vendor_ids: &[String],
) -> Result<bool, ApiFailure> {
    if vendor_ids.is_empty() {
        return Ok(true);
    }
    let ids = vendor_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    let inserted = sqlx::query(
        "INSERT INTO audit_engagement_vendors (workspace_id,engagement_id,vendor_id)
         SELECT $1,$2,vendor.id FROM vendors vendor WHERE vendor.workspace_id=$1 AND vendor.id=ANY($3)",
    )
    .bind(workspace_id)
    .bind(engagement_id)
    .bind(&ids)
    .execute(connection)
    .await
    .map_err(access::unavailable)?
    .rows_affected();
    Ok(inserted == ids.len() as u64)
}

/// The vendor IDs selected for the engagement, at most `limit`.
pub(crate) async fn selected(
    connection: &mut PgConnection,
    workspace_id: &str,
    engagement_id: &str,
    limit: i64,
) -> Result<Vec<String>, ApiFailure> {
    sqlx::query_scalar(
        "SELECT vendor_id::text FROM audit_engagement_vendors
         WHERE workspace_id=$1 AND engagement_id=$2 ORDER BY vendor_id LIMIT $3",
    )
    .bind(workspace_id)
    .bind(engagement_id)
    .bind(limit)
    .fetch_all(connection)
    .await
    .map_err(access::unavailable)
}
