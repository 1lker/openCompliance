use super::super::{Source, WorkAction, WorkKind};
use crate::{route_guard::MANAGE_PROGRAM, vendors::attention::review_due_on};

/// Vendors the member owns, governed by the vendor's next review date until the vendor ends.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::VendorReview,
    action: WorkAction::RecordVendorReview,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items,
};

fn items() -> String {
    let due_on = review_due_on("v");
    format!(
        "SELECT v.vendor_id::text AS id,NULL::text AS parent_id,NULL::int AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,v.name AS title,
                NULL::text AS detail,{due_on} AS due_on,NULL::date AS waiting_since
         FROM vendor_current v
         WHERE v.workspace_id=$1 AND v.owner_member_id=$2 AND {due_on} IS NOT NULL"
    )
}
