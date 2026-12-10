use super::super::{Source, WorkAction, WorkKind};
use crate::{route_guard::MANAGE_PROGRAM, vendors::attention::review_due_on};

/// Vendors the member owns, governed by the vendor's next review date until the vendor ends.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::VendorReview,
    action: WorkAction::RecordVendorReview,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items,
    everyone_items: Some(everyone),
    no_owner_items: Some(no_owner),
};

const ACTIVE_OWNER: &str = "EXISTS (SELECT 1 FROM workspace_members member
    WHERE member.workspace_id=$1 AND member.member_id=v.owner_member_id AND member.role='operator')";

fn query(extra: &str) -> String {
    let due_on = review_due_on("v");
    format!(
        "SELECT v.vendor_id::text AS id,NULL::text AS parent_id,NULL::int AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,v.name AS title,
                NULL::text AS detail,{due_on} AS due_on,NULL::date AS waiting_since,
                v.owner_member_id AS owner_member_id,({ACTIVE_OWNER}) AS owner_active,
                FALSE AS can_move_due_date
         FROM vendor_current v
         WHERE v.workspace_id=$1 AND {due_on} IS NOT NULL{extra}"
    )
}

fn items() -> String {
    query(" AND v.owner_member_id=$2")
}

fn everyone() -> String {
    query("")
}

fn no_owner() -> String {
    query(&format!(" AND NOT ({ACTIVE_OWNER})"))
}
