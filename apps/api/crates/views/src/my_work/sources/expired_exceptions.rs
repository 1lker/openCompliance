use super::super::{Source, WorkAction, WorkKind};
use crate::{needs_attention::EXPIRED_EXCEPTIONS, route_guard::MANAGE_PROGRAM};

/// Approved exceptions the operator owns that have expired while their check has not passed and
/// no retest verified it: the same exceptions Overview lists. The date is the day the exception
/// expired, so the work is overdue from the next day.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::ExpiredException,
    action: WorkAction::OpenCheck,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items,
};

fn items() -> String {
    format!(
        "SELECT expired.id::text AS id,NULL::text AS parent_id,NULL::int AS revision,
                expired.check_id AS check_id,expired.evidence_revision_digest AS evidence_revision_digest,
                COALESCE(expired.title,expired.check_id) AS title,NULL::text AS detail,
                (expired.expires_at AT TIME ZONE 'UTC')::date AS due_on,NULL::date AS waiting_since
         FROM ({EXPIRED_EXCEPTIONS}) expired
         WHERE expired.owner_member_id=$2"
    )
}
