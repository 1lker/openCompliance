use super::super::{Source, WorkAction, WorkKind};
use super::current_owner;
use crate::{
    control_register::policies::exceptions::{
        ending::{ending_sql, owner_manages_sql},
        independent_approver_left_sql, independent_sql, state_sql,
    },
    route_guard::{APPROVE, MANAGE_PROGRAM},
};

/// Proposed exceptions to a policy, waiting for an approver who neither proposed them nor is exempt by them.
/// While no such approver is left, every approver is asked, because one of them may still approve. The work
/// has no deadline: it is dated by the day of the proposal.
pub(super) const DECISIONS: Source = Source {
    kind: WorkKind::PolicyExceptionDecision,
    action: WorkAction::DecidePolicyException,
    asks: APPROVE,
    grouped: false,
    items: decisions,
    everyone_items: Some(everyone_decisions),
    no_owner_items: None,
};

/// Approved exceptions near their last day, which somebody renews or lets end. The policy's owner is asked; a
/// policy whose owner does not manage the program is every program manager's. An exception that has ended is
/// no work: the policy applies again.
pub(super) const ENDING: Source = Source {
    kind: WorkKind::PolicyExceptionEnding,
    action: WorkAction::RenewPolicyException,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: ending,
    everyone_items: Some(everyone_ending),
    no_owner_items: Some(no_owner_ending),
};

fn select(due_on: &str, waiting_since: &str, owner: &str, active: &str, filter: &str) -> String {
    format!(
        "SELECT exception.id::text AS id,exception.policy_id::text AS parent_id,exception.policy_revision AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,head.title AS title,
                exception.reason AS detail,{due_on} AS due_on,{waiting_since} AS waiting_since,
                {owner} AS owner_member_id,{active} AS owner_active,FALSE AS can_move_due_date
         FROM policy_exceptions exception
         LEFT JOIN policy_exception_decisions decision
           ON (decision.workspace_id,decision.exception_id)=(exception.workspace_id,exception.id)
         JOIN program_policies policy
           ON (policy.workspace_id,policy.id)=(exception.workspace_id,exception.policy_id)
         JOIN LATERAL (
             SELECT title FROM program_policy_revisions
             WHERE (workspace_id,policy_id)=(policy.workspace_id,policy.id) ORDER BY revision DESC LIMIT 1
         ) head ON TRUE
         WHERE exception.workspace_id=$1 AND policy.retired_at IS NULL AND {filter}"
    )
}

fn decisions_where(extra: &str) -> String {
    select(
        "NULL::date",
        "exception.proposed_at",
        "NULL::text",
        "NULL::boolean",
        &format!("{}='pending'{extra}", state_sql("exception", "decision")),
    )
}

fn decisions() -> String {
    decisions_where(&format!(
        " AND ({} OR NOT {})",
        independent_sql("exception", "$2"),
        independent_approver_left_sql("exception"),
    ))
}

fn everyone_decisions() -> String {
    decisions_where("")
}

fn ending_where(extra: &str) -> String {
    select(
        "exception.expires_on",
        "NULL::timestamptz",
        "policy.owner_member_id",
        &current_owner("policy.owner_member_id"),
        &format!("{}{extra}", ending_sql("exception", "decision")),
    )
}

fn ending() -> String {
    ending_where(&format!(
        " AND (policy.owner_member_id=$2 OR NOT {})",
        owner_manages_sql()
    ))
}

fn everyone_ending() -> String {
    ending_where("")
}

fn no_owner_ending() -> String {
    ending_where(&format!(
        " AND NOT {}",
        current_owner("policy.owner_member_id")
    ))
}
