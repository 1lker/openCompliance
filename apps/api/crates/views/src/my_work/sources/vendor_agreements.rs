use super::{
    super::{Source, WorkAction, WorkKind},
    current_owner, owned_or_stuck,
};
use crate::route_guard::MANAGE_PROGRAM;

/// Renewals follow the vendor owner. A newer snapshot, even an empty one, replaces all items.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::VendorAgreementRenewal,
    action: WorkAction::RenewVendorAgreement,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items,
    everyone_items: Some(everyone),
    no_owner_items: Some(no_owner),
};

fn query(extra: &str) -> String {
    let active = current_owner("v.owner_member_id");
    format!(
        "SELECT a.id::text AS id,v.vendor_id::text AS parent_id,a.revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,v.name AS title,
                a.title AS detail,a.renewal_on AS due_on,NULL::timestamptz AS waiting_since,
                v.owner_member_id AS owner_member_id,({active}) AS owner_active,
                FALSE AS can_move_due_date
         FROM vendor_current v
         JOIN vendor_agreements a USING (workspace_id,vendor_id)
         WHERE v.workspace_id=$1 AND v.status <> 'ended' AND a.renewal_on IS NOT NULL
           AND a.revision=(SELECT max(s.revision) FROM vendor_section_revisions s
                WHERE s.workspace_id=v.workspace_id AND s.vendor_id=v.vendor_id
                  AND s.section='agreements'){extra}"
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
