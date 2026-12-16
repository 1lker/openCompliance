use std::error::Error;

use serde::Serialize;
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{store, types::MemberError};
use crate::access::{self, AccessPolicy, Role, WORKSPACE};

/// A member that the example role switch may enter.
#[derive(Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RosterMember {
    pub member_id: &'static str,
    /// The name people see for this member; the member ID stays internal.
    pub display_name: &'static str,
    pub role: Role,
}

/// What the example workspace is called: the example is the Open Compliance project's own
/// compliance program, so the account row has a name to show beside the roster's.
pub const WORKSPACE_NAME: &str = "Open Compliance";

pub const OPERATOR: &str = "example-operator";
pub const REVIEWER: &str = "example-reviewer";
pub const TESTER: &str = "example-tester";
pub const PARTICIPANT: &str = "example-participant";

/// The only members the role switch can enter, one per workspace role: the project's two
/// maintainers by their first names, and the outside roles by what they do.
pub const ROSTER: [RosterMember; 4] = [
    RosterMember {
        member_id: OPERATOR,
        display_name: "ilker",
        role: Role::Operator,
    },
    RosterMember {
        member_id: REVIEWER,
        display_name: "External auditor",
        role: Role::Reviewer,
    },
    RosterMember {
        member_id: TESTER,
        display_name: "Penetration tester",
        role: Role::Tester,
    },
    RosterMember {
        member_id: PARTICIPANT,
        display_name: "Caner",
        role: Role::Participant,
    },
];

pub fn find(member_id: &str) -> Option<RosterMember> {
    ROSTER
        .into_iter()
        .find(|member| member.member_id == member_id)
}

/// The members of the workspace's example roster, which never wait on an invitation; none outside
/// the example workspace.
pub fn roster_member_ids(policy: &AccessPolicy, workspace: &str) -> Vec<&'static str> {
    if policy.approval_example && workspace == WORKSPACE {
        ROSTER.iter().map(|member| member.member_id).collect()
    } else {
        Vec::new()
    }
}

/// Roster members are part of the example itself, so member management may not change
/// their role, sign-in code or membership.
pub fn is_roster_member(policy: &AccessPolicy, workspace: &str, member_id: &str) -> bool {
    policy.approval_example && workspace == WORKSPACE && find(member_id).is_some()
}

/// Puts every roster member in the example workspace with its fixed role and name. A roster
/// member whose role differs loses that membership first; other members are left as they are.
pub async fn ensure(connection: &mut PgConnection) -> Result<(), Box<dyn Error>> {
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
    // A name an administrator gave the workspace since stays.
    sqlx::query("UPDATE workspaces SET display_name = $2 WHERE id = $1 AND display_name IS NULL")
        .bind(WORKSPACE)
        .bind(WORKSPACE_NAME)
        .execute(&mut *connection)
        .await?;
    Ok(())
}
