//! Optional Microsoft Entra ID group membership resolution for Azure RBAC rules (IAN-445).

use std::{collections::BTreeMap, future::Future, pin::Pin};

use super::source::SourceError;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupMemberKind {
    User,
    ServicePrincipal,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupMember {
    pub id: String,
    pub kind: GroupMemberKind,
    pub display_name: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupResolutionError {
    /// Microsoft Entra ID is not configured for this workspace.
    EntraNotConfigured,
    /// Microsoft Entra ID is disconnected on the Connectors screen.
    EntraDisconnected,
    /// Microsoft Entra ID is configured for a different tenant than the Azure subscription.
    DifferentTenant,
    /// Reading the group's members through Entra ID failed.
    ReadFailed(SourceError),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupMembers {
    pub members: Vec<GroupMember>,
    pub error: Option<GroupResolutionError>,
}

impl GroupMembers {
    pub fn resolved(members: Vec<GroupMember>) -> Self {
        Self {
            members,
            error: None,
        }
    }

    pub fn failed(error: GroupResolutionError) -> Self {
        Self {
            members: Vec::new(),
            error: Some(error),
        }
    }
}

/// Resolves transitive members of Microsoft Entra ID groups using the workspace's connected
/// Microsoft Entra ID connector. Provided by the API router so `open-compliance-azure` never
/// depends on sibling crate `open-compliance-entra`.
pub trait GroupDirectory: Send + Sync {
    /// Tenant ID the Entra connector is configured for, if configured for `workspace`.
    fn tenant_for(&self, workspace: &str) -> Option<&str>;

    /// Resolves transitive members for each valid group object ID in `group_ids`.
    fn resolve_groups<'a>(
        &'a self,
        workspace: &'a str,
        group_ids: &'a [String],
    ) -> BoxFuture<'a, BTreeMap<String, GroupMembers>>;
}

#[derive(Clone, Copy)]
pub enum GroupContext<'a> {
    NotConfigured,
    Disconnected,
    Connected {
        directory: &'a dyn GroupDirectory,
        workspace: &'a str,
    },
}
