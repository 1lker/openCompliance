use open_compliance_controls::vulnerabilities::store::EFFECTIVE_STATUS_SQL;

use super::super::{Source, WorkAction, WorkKind};
use crate::route_guard::MANAGE_PROGRAM;

/// Open and in-progress vulnerabilities owned by the member, governed by their immutable
/// policy-computed fix-by date (`due_date`). Uses `vulnerabilities::store::EFFECTIVE_STATUS_SQL`,
/// so expired acceptances (`accepted_expires_on < today UTC`) automatically return to `open` while
/// fixed, false-positive, and actively accepted findings are excluded.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::Vulnerability,
    action: WorkAction::OpenVulnerability,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items,
    everyone_items: Some(everyone),
    no_owner_items: Some(no_owner),
};

const ACTIVE_OWNER: &str = "EXISTS (SELECT 1 FROM workspace_members owner
    WHERE owner.workspace_id = $1
      AND owner.member_id = v.owner_member_id
      AND owner.role = 'operator')";

fn query(extra: &str) -> String {
    format!(
        "SELECT v.id::text AS id, NULL::text AS parent_id, NULL::int AS revision,
                NULL::text AS check_id, NULL::text AS evidence_revision_digest,
                v.title AS title, NULLIF(btrim(v.external_key), '') AS detail,
                v.due_date AS due_on, NULL::date AS waiting_since,
                v.owner_member_id AS owner_member_id,
                ({ACTIVE_OWNER}) AS owner_active,
                FALSE AS can_move_due_date
         FROM vulnerabilities v
         WHERE v.workspace_id = $1{extra}
           AND v.status IN ('open', 'in_progress', 'accepted')
           AND ({EFFECTIVE_STATUS_SQL}) IN ('open', 'in_progress')"
    )
}

fn items() -> String {
    query("\n           AND v.owner_member_id = $2")
}

fn everyone() -> String {
    query("")
}

fn no_owner() -> String {
    query(&format!("\n           AND NOT ({ACTIVE_OWNER})"))
}
