//! Audit reviewers' reads of a vendor, recorded in the workspace's access events against each open
//! engagement that grants the read. Operators read the register as part of their work and are not
//! recorded here.

use sqlx::PgConnection;

use super::{Reader, reviewed_by};
use crate::{
    AppError,
    access::Member,
    errors::{self, not_found},
};

/// What a reviewer read of the vendor.
#[derive(Clone, Copy)]
pub(super) enum ReviewerRead {
    /// The vendor with its latest reviews and revisions.
    Vendor,
    /// A page of the vendor's revision history.
    Revisions,
    /// A page of the vendor's comment threads.
    Comments,
}

impl ReviewerRead {
    fn kind(self) -> &'static str {
        match self {
            Self::Vendor => "audit_vendor_read",
            Self::Revisions => "audit_vendor_revisions_read",
            Self::Comments => "audit_vendor_comments_read",
        }
    }
}

/// Records a reviewer's read of vendor `vendor_id` once for every open engagement they review that
/// selects it, with the vendor as the event's audit item. A reviewer whose last granting
/// engagement closed since the access check finds nothing to read, so no read goes unrecorded.
pub(super) async fn record(
    connection: &mut PgConnection,
    member: &Member,
    reader: Reader,
    vendor_id: i64,
    read: ReviewerRead,
) -> Result<(), AppError> {
    if reader != Reader::Reviewer {
        return Ok(());
    }
    let recorded = sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_engagement_id, audit_item_id)
         SELECT selected.workspace_id, $3::text, $4::text, selected.engagement_id, selected.vendor_id::text
         FROM audit_engagement_vendors selected
         WHERE (selected.workspace_id, selected.vendor_id) = ($1, $2) AND {reviewed}
         ORDER BY selected.engagement_id",
        reviewed = reviewed_by("selected", "$3"),
    )))
    .bind(&member.workspace_id)
    .bind(vendor_id)
    .bind(&member.member_id)
    .bind(read.kind())
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?
    .rows_affected();
    if recorded == 0 {
        return Err(not_found());
    }
    Ok(())
}
