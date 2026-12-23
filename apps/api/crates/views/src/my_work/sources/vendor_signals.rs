use super::{
    super::{Source, WorkAction, WorkKind},
    current_owner, owned_or_stuck,
};
use crate::{
    route_guard::MANAGE_PROGRAM,
    vendors::signal_changes::{SignalChangeKind, open_sql, summary_of_many},
};

/// Vendors whose public signals changed, one row each, until someone has seen the changes or a
/// later read finds the signals in place again.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::VendorSignalChange,
    action: WorkAction::ReviewVendorSignals,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items,
    everyone_items: Some(everyone),
    no_owner_items: Some(no_owner),
};

fn query(extra: &str) -> String {
    let active = current_owner("v.owner_member_id");
    let open = open_sql("c");
    let one: String = SignalChangeKind::ALL
        .iter()
        .map(|kind| format!(" WHEN '{}' THEN '{}'", kind.as_str(), kind.summary()))
        .collect();
    let many = summary_of_many(0).replacen('0', "", 1);
    format!(
        "SELECT v.vendor_id::text AS id,NULL::text AS parent_id,NULL::int AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,v.name AS title,
                CASE WHEN count(*)=1 THEN CASE min(c.kind){one} END
                     ELSE count(*)||'{many}' END AS detail,
                NULL::date AS due_on,(min(c.found_at) AT TIME ZONE 'UTC')::date AS waiting_since,
                v.owner_member_id AS owner_member_id,({active}) AS owner_active,
                FALSE AS can_move_due_date
         FROM vendor_current v
         JOIN vendor_signal_changes c USING (workspace_id,vendor_id)
         WHERE v.workspace_id=$1 AND v.status <> 'ended' AND {open}{extra}
         GROUP BY v.vendor_id,v.name,v.owner_member_id"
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
