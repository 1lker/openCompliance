//! Who may be asked for evidence and who reviews what they submit.

use crate::access::Role;

/// Roles a member must hold to be assigned an evidence request and to answer it. Testers and
/// audit reviewers read evidence; they are never asked to provide it.
pub(crate) const ASSIGNABLE_ROLES: &[Role] = &[Role::Operator, Role::Participant];

/// Roles that review a submission. The reviewer is never the submitter, unless no other active
/// member in one of these roles could review it.
pub(crate) const REVIEWING_ROLES: &[Role] = &[Role::Operator];

pub(crate) fn assignable(role: Role) -> bool {
    ASSIGNABLE_ROLES.contains(&role)
}

/// SQL predicate: member `member` of workspace `workspace` is active in one of `roles`.
pub(crate) fn active_in(roles: &[Role], workspace: &str, member: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM workspace_members holder
                 WHERE (holder.workspace_id,holder.member_id)=({workspace},{member})
                   AND holder.role IN ({}))",
        role_list(roles)
    )
}

/// SQL list of `roles` as `workspace_role` literals.
pub(crate) fn role_list(roles: &[Role]) -> String {
    roles
        .iter()
        .map(|role| format!("'{}'", name(*role)))
        .collect::<Vec<_>>()
        .join(",")
}

const fn name(role: Role) -> &'static str {
    match role {
        Role::Operator => "operator",
        Role::Reviewer => "reviewer",
        Role::Tester => "tester",
        Role::Participant => "participant",
    }
}
