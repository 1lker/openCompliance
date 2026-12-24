use super::{
    super::{Source, WorkAction, WorkKind},
    current_owner, owned_or_stuck,
};
use crate::{
    route_guard::MANAGE_PROGRAM,
    vendors::attention::{review_due_on, scheduled},
};

/// What a row says when the vendor's last review decided to end the relationship.
const RELATIONSHIP_TO_END: &str = "Relationship to end";

/// Vendors the member owns, governed by the vendor's next review date until the vendor ends. Once the
/// last review decided to end the relationship, the vendor waits from that review on, not from the
/// next one. A review from before the vendor was last reopened decides nothing any more.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::VendorReview,
    action: WorkAction::RecordVendorReview,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items,
    everyone_items: Some(everyone),
    no_owner_items: Some(no_owner),
};

fn query(extra: &str) -> String {
    let active = current_owner("v.owner_member_id");
    let due_on = review_due_on("v");
    let in_use = scheduled("v");
    format!(
        "SELECT v.vendor_id::text AS id,NULL::text AS parent_id,NULL::int AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,v.name AS title,
                CASE WHEN ending.reviewed_on IS NOT NULL THEN '{RELATIONSHIP_TO_END}' END AS detail,
                CASE WHEN ending.reviewed_on IS NULL THEN {due_on} END AS due_on,
                ending.reviewed_on::timestamp AT TIME ZONE 'UTC' AS waiting_since,
                v.owner_member_id AS owner_member_id,({active}) AS owner_active,
                FALSE AS can_move_due_date
         FROM vendor_current v
         LEFT JOIN LATERAL (
           SELECT last_review.reviewed_on
           FROM (SELECT r.reviewed_on,r.decision FROM vendor_reviews r
                 WHERE (r.workspace_id,r.vendor_id)=(v.workspace_id,v.vendor_id)
                   AND r.vendor_revision>COALESCE((
                     SELECT max(reopened.revision) FROM vendor_revisions reopened
                     WHERE (reopened.workspace_id,reopened.vendor_id)=(v.workspace_id,v.vendor_id)
                       AND reopened.change='reopened'),0)
                 ORDER BY r.reviewed_on DESC,r.id DESC LIMIT 1) last_review
           WHERE last_review.decision='end_relationship'
         ) ending ON TRUE
         WHERE v.workspace_id=$1 AND {in_use}
           AND ({due_on} IS NOT NULL OR ending.reviewed_on IS NOT NULL){extra}"
    )
}

fn items() -> String {
    query(&owned_or_stuck("v.owner_member_id"))
}

fn everyone() -> String {
    query("")
}

fn no_owner() -> String {
    query(&format!(
        " AND NOT ({})",
        current_owner("v.owner_member_id")
    ))
}
