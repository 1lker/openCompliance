use super::{
    super::{Source, WorkAction, WorkKind},
    current_owner, owned_or_stuck,
};
use crate::{
    control_register::{
        TODAY_UTC,
        program_risks::reviews::{ACCEPTED_REVIEW_ON_SQL, OWN_REVIEW_ON_SQL},
    },
    route_guard::MANAGE_PROGRAM,
};

/// How many days before its date a risk review enters the queue: a register reviewed once a year
/// would otherwise list every risk in it all year.
const LEAD_DAYS: i32 = 30;

/// Open risks whose review date is near, today or past. The risk owner is asked; a risk whose owner
/// cannot open it is every program manager's. A risk with an approved acceptance follows that
/// acceptance's review date, which is work of its own kind.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::RiskReview,
    action: WorkAction::ReviewRisk,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items,
    everyone_items: Some(everyone),
    no_owner_items: Some(no_owner),
};

fn query(extra: &str) -> String {
    let active = current_owner("scheduled.owner_member_id");
    format!(
        "SELECT scheduled.risk_id::text AS id,NULL::text AS parent_id,scheduled.revision AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,scheduled.title AS title,
                NULL::text AS detail,scheduled.due_on AS due_on,NULL::timestamptz AS waiting_since,
                scheduled.owner_member_id AS owner_member_id,({active}) AS owner_active,
                FALSE AS can_move_due_date
         FROM (
             SELECT risk.id AS risk_id,snapshot.revision,snapshot.title,snapshot.owner_member_id,
                    {OWN_REVIEW_ON_SQL} AS due_on,{ACCEPTED_REVIEW_ON_SQL} AS accepted_review_on
             FROM program_risks risk
             JOIN LATERAL (
                 SELECT revision,title,owner_member_id FROM program_risk_snapshots
                 WHERE (workspace_id,risk_id)=(risk.workspace_id,risk.id)
                 ORDER BY revision DESC LIMIT 1
             ) snapshot ON TRUE
             WHERE risk.workspace_id=$1 AND risk.closed_at IS NULL
         ) scheduled
         WHERE scheduled.accepted_review_on IS NULL
           AND scheduled.due_on <= {TODAY_UTC} + {LEAD_DAYS}{extra}"
    )
}

fn items() -> String {
    query(&owned_or_stuck("scheduled.owner_member_id"))
}

fn everyone() -> String {
    query("")
}

fn no_owner() -> String {
    query(&format!(
        " AND NOT ({})",
        current_owner("scheduled.owner_member_id")
    ))
}
