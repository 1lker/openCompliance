//! Who may be asked for evidence and who reviews what they submit, by the permission matrix.

use crate::{
    access::{Member, Role},
    route_guard::{ASSIGNED_WORK, Admits, MANAGE_PROGRAM},
};

/// Members who may be assigned an evidence request and answer it: those the request's submit
/// route admits. Testers and audit reviewers read evidence; they are never asked to provide it.
pub const ASSIGNEES: Admits = ASSIGNED_WORK.or(&[Role::Participant]);

/// Members who review a submission: those the review route admits. The reviewer is never the
/// submitter, unless no other member the review route admits could review it.
pub(crate) const REVIEWERS: Admits = MANAGE_PROGRAM;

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
