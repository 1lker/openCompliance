use open_compliance_audit::access_reviews::work::{
    active, lacks_signer, left, left_again_for, left_for, may_sign_off, needs_other_decision, owner,
};

use super::super::{Source, WorkAction, WorkKind};
use crate::route_guard::{ANY_INTERNAL_MEMBER, MANAGE_PROGRAM};

/// Open access reviews with accounts still to finish: asked of the reviewers, and of program
/// management for the ones their reviewer cannot finish (only their own account is left, or
/// they left the workspace), and for the decided ones that need a second person before the sign-off.
/// Nobody is asked about an account linked to them.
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
/// management without the reviewers and whoever decided one of the accounts, or when that leaves
/// nobody, the program managers beside the review's reviewer. When nobody at all may sign, all of
/// program management is asked, because one of them has to bring a signer in.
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
                CASE WHEN work.count=1 THEN '1 account left'
                     WHEN work.count>0 THEN work.count::text || ' accounts left'
                     WHEN {needs_other_decision} THEN 'Needs somebody else to decide an account'
                     WHEN {lacks_signer} THEN 'Needs another manager to sign off'
                     ELSE 'Ready to sign off' END AS detail,
                review.due_on AS due_on,NULL::timestamptz AS waiting_since,
                CASE WHEN work.count>0 THEN {owner} END AS owner_member_id,
                CASE WHEN work.count>0 THEN {active} END AS owner_active,
                FALSE AS can_move_due_date
         FROM access_reviews review
         CROSS JOIN LATERAL (SELECT {count} AS count) work
         WHERE review.workspace_id=$1 AND review.signed_off_at IS NULL AND {filter}",
        owner = owner(),
        active = active(&owner()),
        needs_other_decision = needs_other_decision(),
        lacks_signer = lacks_signer(),
    )
}

fn items() -> String {
    open(
        &format!("{}+{}", left_for("$2"), left_again_for("$2")),
        "work.count>0",
    )
}

fn everyone() -> String {
    open(&left(), "work.count>0")
}

fn sign_offs() -> String {
    open(
        &left(),
        &format!(
            "work.count=0 AND ({} OR {}) AND {}=0",
            may_sign_off("$2"),
            lacks_signer(),
            left_again_for("$2"),
        ),
    )
}

fn everyone_sign_offs() -> String {
    open(&left(), "work.count=0")
}
