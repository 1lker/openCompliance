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
};

fn items() -> String {
    format!(
        "SELECT v.id::text AS id, NULL::text AS parent_id, NULL::int AS revision,
                NULL::text AS check_id, NULL::text AS evidence_revision_digest,
                v.title AS title, NULLIF(btrim(v.external_key), '') AS detail,
                v.due_date AS due_on, NULL::date AS waiting_since
         FROM vulnerabilities v
         WHERE v.workspace_id = $1
           AND v.owner_member_id = $2
           AND v.status IN ('open', 'in_progress', 'accepted')
           AND ({EFFECTIVE_STATUS_SQL}) IN ('open', 'in_progress')"
    )
}
