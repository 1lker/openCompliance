use super::super::{Source, WorkAction, WorkKind};
use crate::{
    control_register::{TODAY_UTC, date_overdue},
    route_guard::MANAGE_PROGRAM,
};

/// Open distribution rounds of in-force policies with at least one recipient past their due date,
/// one row per round, due on the earliest missed date. The policy's owner is asked to chase them;
/// the team queue lists every round. Asks whom sending a round's reminders admits.
pub(super) const OVERDUE: Source = Source {
    kind: WorkKind::PolicyAcknowledgementsOverdue,
    action: WorkAction::SendReminders,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: overdue_items,
    everyone_items: Some(overdue_everyone),
    no_owner_items: None,
};

/// Open distribution rounds of in-force policies whose periodic renewal date has arrived, due on
/// that date. The policy's owner is asked to start the renewal round; the team queue lists every
/// round. Asks whom starting a round admits.
pub(super) const RENEWALS: Source = Source {
    kind: WorkKind::PolicyAcknowledgementRenewal,
    action: WorkAction::StartRenewal,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: renewal_items,
    everyone_items: Some(renewal_everyone),
    no_owner_items: None,
};

/// The columns every row shares: the policy, its revision in force, its title and its owner, who
/// is active while they may still chase the round.
fn policy_columns() -> String {
    format!(
        "policy.id::text AS id,NULL::text AS parent_id,
         active.active_revision AS revision,NULL::text AS check_id,
         NULL::text AS evidence_revision_digest,head.title AS title,
         policy.owner_member_id AS owner_member_id,
         EXISTS (
             SELECT 1 FROM workspace_members owner
             WHERE owner.workspace_id=$1 AND owner.member_id=policy.owner_member_id AND {}
         ) AS owner_active,
         FALSE AS can_move_due_date",
        MANAGE_PROGRAM.member_sql("owner")
    )
}

/// The open rounds of in-force policies in the workspace, with their policy and the revision the
/// round asks people to acknowledge.
const ACTIVE_ROUNDS: &str = "FROM policy_distribution_rounds round
     JOIN policy_distribution_active_rounds active
       ON (active.workspace_id,active.round_id)=(round.workspace_id,round.id)
     JOIN program_policies policy
       ON (policy.workspace_id,policy.id)=(round.workspace_id,round.policy_id)
     JOIN program_policy_revisions head
       ON (head.workspace_id,head.policy_id,head.revision)
          =(active.workspace_id,active.policy_id,active.active_revision)";

fn overdue(owner_filter: &str) -> String {
    format!(
        "SELECT {columns},overdue.count::text||' overdue' AS detail,
                overdue.due_on AS due_on,NULL::timestamptz AS waiting_since
         {ACTIVE_ROUNDS}
         JOIN LATERAL (
             SELECT count(*) AS count,min(recipient.due_on) AS due_on
             FROM policy_distribution_recipients recipient
             WHERE (recipient.workspace_id,recipient.round_id)=(round.workspace_id,round.id)
               AND recipient.acknowledged_at IS NULL
               AND recipient.closed_state IS NULL
               AND {recipient_overdue}
         ) overdue ON overdue.count>0
         WHERE round.workspace_id=$1{owner_filter}",
        columns = policy_columns(),
        recipient_overdue = date_overdue("recipient.due_on"),
    )
}

fn renewals(owner_filter: &str) -> String {
    format!(
        "SELECT {columns},NULL::text AS detail,
                round.next_renewal_on AS due_on,NULL::timestamptz AS waiting_since
         {ACTIVE_ROUNDS}
         WHERE round.workspace_id=$1
           AND round.next_renewal_on IS NOT NULL
           AND round.next_renewal_on<={TODAY_UTC}{owner_filter}",
        columns = policy_columns(),
    )
}

const OWN: &str = " AND policy.owner_member_id=$2";

fn overdue_items() -> String {
    overdue(OWN)
}

fn overdue_everyone() -> String {
    overdue("")
}

fn renewal_items() -> String {
    renewals(OWN)
}

fn renewal_everyone() -> String {
    renewals("")
}
