//! Who may be asked for evidence and who reviews what they submit, by the permission matrix.

use crate::{
    access::{Member, Role},
    capabilities::{Capability, Reach},
    route_guard::{ASSIGNED_WORK, Admits, OWN_CONTROLS},
};

/// Members who may be assigned an evidence request and answer it: those the request's submit
/// route admits. Testers and audit reviewers read evidence; they are never asked to provide it.
pub const ASSIGNEES: Admits = ASSIGNED_WORK.or(&[Role::Participant]);

/// Members who may review a submission on any control of the workspace.
pub(crate) const WORKSPACE_REVIEWERS: Admits =
    Admits::holding(Capability::Contribution, Reach::Workspace);

/// Members who may review a submission on a control they own.
pub(crate) const OWN_CONTROL_REVIEWERS: Admits = OWN_CONTROLS;

pub(crate) fn assignable(member: &Member) -> bool {
    ASSIGNEES.admits(member)
}

/// SQL predicate: member `member` of workspace `workspace` is one `admits` admits.
pub fn active_in(admits: Admits, workspace: &str, member: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM workspace_members holder
                 WHERE (holder.workspace_id,holder.member_id)=({workspace},{member})
                   AND {})",
        admits.member_sql("holder")
    )
}
