use open_compliance_audit::access_reviews::work::{
    left, left_for, manages_program, reviewer_active, waits_on_reviewer,
};

use super::super::{Source, WorkAction, WorkKind};
use crate::route_guard::{ANY_INTERNAL_MEMBER, MANAGE_PROGRAM};

/// Open access reviews with accounts still to finish: asked of the reviewer, and of program
/// management once the reviewer can finish no more of them (only their own account is left, or
/// they left the workspace). Nobody is asked about an account linked to them.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::AccessReview,
    action: WorkAction::ReviewAccess,
    asks: ANY_INTERNAL_MEMBER,
    grouped: false,
    items,
    everyone_items: Some(everyone),
    no_owner_items: None,
};

/// Finished access reviews that wait for their sign-off, asked of the members who may sign: program
/// management, without the reviewer and whoever decided one of the accounts.
pub(super) const SIGN_OFFS: Source = Source {
    kind: WorkKind::AccessReview,
    action: WorkAction::SignOffAccessReview,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: sign_offs,
    everyone_items: Some(everyone_sign_offs),
    no_owner_items: None,
};

/// `count` is the number of accounts the row says are left, an SQL expression on `review`.
fn open(count: &str, filter: &str) -> String {
    format!(
        "SELECT review.id::text AS id,NULL::text AS parent_id,NULL::integer AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,
                review.system_name AS title,
                CASE work.count WHEN 0 THEN 'Ready to sign off' WHEN 1 THEN '1 account left'
                     ELSE work.count::text || ' accounts left' END AS detail,
                review.due_on AS due_on,NULL::date AS waiting_since,
                CASE WHEN work.count>0 THEN review.reviewer_member_id END AS owner_member_id,
                CASE WHEN work.count>0 THEN {active} END AS owner_active,
                FALSE AS can_move_due_date
         FROM access_reviews review
         CROSS JOIN LATERAL (SELECT {count} AS count) work
         WHERE review.workspace_id=$1 AND review.signed_off_at IS NULL AND {filter}",
        active = reviewer_active(),
    )
}

fn items() -> String {
    open(
        &left_for("$2"),
        &format!(
            "work.count>0 AND (review.reviewer_member_id=$2 OR (NOT {} AND {}))",
            waits_on_reviewer(),
            manages_program("$2"),
        ),
    )
}

fn everyone() -> String {
    open(&left(), "work.count>0")
}

fn sign_offs() -> String {
    open(
        &left(),
        "work.count=0 AND review.reviewer_member_id<>$2
         AND NOT EXISTS (
             SELECT 1 FROM access_review_accounts account
             WHERE (account.workspace_id,account.review_id)=(review.workspace_id,review.id)
               AND account.decided_by_member_id=$2
         )",
    )
}

fn everyone_sign_offs() -> String {
    open(&left(), "work.count=0")
}
