use super::super::{Source, WorkAction, WorkKind};
use crate::{
    control_register::{date_overdue, member_admitted},
    route_guard::{APPROVE, MANAGE_PROGRAM},
};

/// SQL: each risk's newest acceptance of its current revision, with its decision, the risk's
/// current title and owner. `$1` is the workspace ID.
const CURRENT_ACCEPTANCES: &str =
    "SELECT risk.id AS risk_id,head.revision,head.title,head.owner_member_id,
            acceptance.id AS acceptance_id,acceptance.review_on,acceptance.proposed_at,
            acceptance.proposed_by_member_id,decision.decision
     FROM program_risks risk
     JOIN LATERAL (
         SELECT revision,title,owner_member_id FROM program_risk_snapshots snapshot
         WHERE (snapshot.workspace_id,snapshot.risk_id)=(risk.workspace_id,risk.id)
         ORDER BY revision DESC LIMIT 1
     ) head ON TRUE
     JOIN LATERAL (
         SELECT * FROM program_risk_acceptances acceptance
         WHERE (acceptance.workspace_id,acceptance.risk_id,acceptance.risk_revision)
               =(risk.workspace_id,risk.id,head.revision)
         ORDER BY acceptance.id DESC LIMIT 1
     ) acceptance ON TRUE
     LEFT JOIN program_risk_acceptance_decisions decision
       ON (decision.workspace_id,decision.risk_id,decision.acceptance_id)
          =(acceptance.workspace_id,acceptance.risk_id,acceptance.id)
     WHERE risk.workspace_id=$1";

/// Risk acceptances waiting for an independent decision from an internal member whose presets
/// grant approval and who neither proposed it nor owns the risk. A proposal for an earlier
/// revision of the risk can no longer be decided, so it is not work. The work has no deadline: it
/// is dated by the day the acceptance was proposed.
pub(super) const DECISIONS: Source = Source {
    kind: WorkKind::RiskAcceptanceDecision,
    action: WorkAction::DecideRiskAcceptance,
    asks: APPROVE,
    grouped: false,
    items: decisions,
    everyone_items: Some(everyone_decisions),
    no_owner_items: None,
};

/// Accepted risks past their review date: the acceptance no longer stands, so the risk is back in
/// the queue for a new acceptance or another treatment. The risk owner is asked; a risk whose owner
/// no longer manages the program is every program manager's. The date is the review date, so the
/// work is overdue from the next day.
pub(super) const REVIEWS: Source = Source {
    kind: WorkKind::RiskAcceptanceReview,
    action: WorkAction::ReviewRiskAcceptance,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: reviews,
    everyone_items: Some(everyone_reviews),
    no_owner_items: Some(no_owner_reviews),
};

fn decisions_where(extra: &str) -> String {
    format!(
        "SELECT current.risk_id::text AS id,current.acceptance_id::text AS parent_id,current.revision AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,current.title AS title,
                NULL::text AS detail,NULL::date AS due_on,
                (current.proposed_at AT TIME ZONE 'UTC')::date AS waiting_since,
                NULL::text AS owner_member_id,NULL::boolean AS owner_active,
                FALSE AS can_move_due_date
         FROM ({CURRENT_ACCEPTANCES}) current
         WHERE current.decision IS NULL AND NOT {overdue}{extra}",
        overdue = date_overdue("current.review_on"),
    )
}

fn decisions() -> String {
    decisions_where(" AND current.proposed_by_member_id<>$2 AND current.owner_member_id<>$2")
}

fn everyone_decisions() -> String {
    decisions_where("")
}

fn reviews_where(extra: &str) -> String {
    let follows_up = member_admitted(MANAGE_PROGRAM);
    format!(
        "SELECT current.risk_id::text AS id,current.acceptance_id::text AS parent_id,current.revision AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,current.title AS title,
                NULL::text AS detail,current.review_on AS due_on,NULL::date AS waiting_since,
                current.owner_member_id AS owner_member_id,
                ({follows_up}) AS owner_active,FALSE AS can_move_due_date
         FROM ({CURRENT_ACCEPTANCES}) current
         WHERE current.decision='approved' AND {overdue}{extra}",
        overdue = date_overdue("current.review_on"),
    )
}

fn reviews() -> String {
    let follows_up = member_admitted(MANAGE_PROGRAM);
    reviews_where(&format!(
        " AND (current.owner_member_id=$2 OR NOT {follows_up})"
    ))
}

fn everyone_reviews() -> String {
    reviews_where("")
}

fn no_owner_reviews() -> String {
    let follows_up = member_admitted(MANAGE_PROGRAM);
    reviews_where(&format!(" AND NOT {follows_up}"))
}
