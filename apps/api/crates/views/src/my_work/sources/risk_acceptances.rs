use super::super::{Source, WorkAction, WorkKind};
use crate::{
    control_register::{date_overdue, member_admitted},
    route_guard::{ANY_INTERNAL_MEMBER, APPROVE, MANAGE_PROGRAM},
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
};

/// Risks whose current treatment is "accept" and whose current revision has not yet been accepted
/// by the risk owner. Any internal member who owns the risk is asked; the work has no deadline and
/// is dated by the day that revision was recorded.
pub(super) const OWNER_ACCEPTANCES: Source = Source {
    kind: WorkKind::RiskOwnerAcceptance,
    action: WorkAction::AcceptResidualRisk,
    asks: ANY_INTERNAL_MEMBER,
    grouped: false,
    items: owner_acceptances,
};

fn decisions() -> String {
    format!(
        "SELECT current.risk_id::text AS id,current.acceptance_id::text AS parent_id,current.revision AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,current.title AS title,
                NULL::text AS detail,NULL::date AS due_on,
                (current.proposed_at AT TIME ZONE 'UTC')::date AS waiting_since
         FROM ({CURRENT_ACCEPTANCES}) current
         WHERE current.decision IS NULL AND NOT {overdue}
           AND current.proposed_by_member_id<>$2 AND current.owner_member_id<>$2",
        overdue = date_overdue("current.review_on"),
    )
}

fn reviews() -> String {
    format!(
        "SELECT current.risk_id::text AS id,current.acceptance_id::text AS parent_id,current.revision AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,current.title AS title,
                NULL::text AS detail,current.review_on AS due_on,NULL::date AS waiting_since
         FROM ({CURRENT_ACCEPTANCES}) current
         WHERE current.decision='approved' AND {overdue}
           AND (current.owner_member_id=$2 OR NOT {follows_up})",
        overdue = date_overdue("current.review_on"),
        follows_up = member_admitted(MANAGE_PROGRAM),
    )
}

fn owner_acceptances() -> String {
    "SELECT risk.id::text AS id,NULL::text AS parent_id,head.revision AS revision,
            NULL::text AS check_id,NULL::text AS evidence_revision_digest,head.title AS title,
            NULL::text AS detail,NULL::date AS due_on,
            (head.revised_at AT TIME ZONE 'UTC')::date AS waiting_since
     FROM program_risks risk
     JOIN LATERAL (
         SELECT revision,title,owner_member_id,treatment_strategy,revised_at
         FROM program_risk_snapshots snapshot
         WHERE (snapshot.workspace_id,snapshot.risk_id)=(risk.workspace_id,risk.id)
         ORDER BY revision DESC LIMIT 1
     ) head ON TRUE
     WHERE risk.workspace_id=$1
       AND head.owner_member_id=$2
       AND head.treatment_strategy='accept'
       AND NOT EXISTS (
           SELECT 1 FROM program_risk_owner_acceptances owner_acceptance
           WHERE (owner_acceptance.workspace_id,owner_acceptance.risk_id,owner_acceptance.risk_revision)
                 =(risk.workspace_id,risk.id,head.revision)
       )"
    .to_owned()
}
