use std::error::Error;

use serde::Serialize;
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::WORKSPACE;
use crate::{
    access::{self, AccessPolicy, Role},
    members::{store, types::MemberError},
};

/// A synthetic member that the example role switch may enter.
#[derive(Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RosterMember {
    pub(crate) member_id: &'static str,
    /// The name people see for this member; the member ID stays internal.
    pub(crate) display_name: &'static str,
    pub(crate) role: Role,
}

pub(crate) const OPERATOR: &str = "example-operator";
pub(crate) const REVIEWER: &str = "example-reviewer";
pub(crate) const TESTER: &str = "example-tester";
pub(crate) const PARTICIPANT: &str = "example-participant";

/// The only members the role switch can enter, one per workspace role.
pub(crate) const ROSTER: [RosterMember; 4] = [
    RosterMember {
        member_id: OPERATOR,
        display_name: "Priya Shah",
        role: Role::Operator,
    },
    RosterMember {
        member_id: REVIEWER,
        display_name: "Daniel Okafor",
        role: Role::Reviewer,
    },
    RosterMember {
        member_id: TESTER,
        display_name: "Lena Fischer",
        role: Role::Tester,
    },
    RosterMember {
        member_id: PARTICIPANT,
        display_name: "Marco Alvarez",
        role: Role::Participant,
    },
];

pub(crate) fn find(member_id: &str) -> Option<RosterMember> {
    ROSTER
        .into_iter()
        .find(|member| member.member_id == member_id)
}

/// Roster members are part of the example itself, so member management may not change
/// their role, sign-in code or membership.
pub(crate) fn is_roster_member(policy: &AccessPolicy, workspace: &str, member_id: &str) -> bool {
    policy.approval_example && workspace == WORKSPACE && find(member_id).is_some()
}

/// Puts every roster member in the example workspace with its fixed role and name. A roster
/// member whose role differs loses that membership first; other members are left as they are.
pub(crate) async fn ensure(connection: &mut PgConnection) -> Result<(), Box<dyn Error>> {
    store::lock_workspace(connection, WORKSPACE).await?;
    for member in ROSTER {
        match store::locked_role(connection, WORKSPACE, member.member_id).await {
            Ok(role) if role != member.role => {
                store::end_access(connection, WORKSPACE, member.member_id, None).await?;
            }
            Ok(_) | Err(MemberError::NotFound) => {}
            Err(error) => return Err(error.into()),
        }
        access::grant(connection, WORKSPACE, member.member_id, member.role, None).await?;
        store::save_profile(
            connection,
            WORKSPACE,
            member.member_id,
            member.display_name,
            None,
            None,
        )
        .await?;
    }
    Ok(())
}
