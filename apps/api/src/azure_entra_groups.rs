//! Bridges the Azure connector's backup vault RBAC group resolution (IAN-445) to the workspace's
//! Microsoft Entra ID connector without creating a crate dependency between the two sibling
//! connector crates.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use serde_json::Value;

use open_compliance_azure::azure::{
    groups::{
        BoxFuture, GroupDirectory, GroupMember, GroupMemberKind, GroupMembers,
        GroupResolutionError,
    },
    schedule as azure_schedule,
    source::SourceError as AzureSourceError,
};
use open_compliance_entra::entra::{
    self,
    auth::{self as entra_auth, AuthError as EntraAuthError},
    collect as entra_collect,
    source::{self as entra_source, Fetch as EntraFetch, Graph, SourceError as EntraSourceError},
};

/// Resolves Microsoft Entra ID security group members using the workspace's configured Microsoft
/// Entra ID connector credentials and existing `GroupMember.ReadBasic.All` read access.
pub(crate) struct EntraGroupDirectory {
    config: Arc<entra::Config>,
}

impl EntraGroupDirectory {
    pub(crate) fn new(config: Arc<entra::Config>) -> Self {
        Self { config }
    }
}

fn map_entra_error(error: EntraSourceError) -> AzureSourceError {
    match error {
        EntraSourceError::Refused => AzureSourceError::PermissionDenied,
        EntraSourceError::Unauthorized | EntraSourceError::NoToken => {
            AzureSourceError::CredentialExpired
        }
        EntraSourceError::NotFound => AzureSourceError::NotFound,
        EntraSourceError::RateLimited => AzureSourceError::RateLimited,
        EntraSourceError::PaginationGap => AzureSourceError::PaginationGap,
        EntraSourceError::Unavailable => AzureSourceError::Unavailable,
    }
}

fn map_auth_error(error: EntraAuthError) -> AzureSourceError {
    match error {
        EntraAuthError::Unavailable => AzureSourceError::Unavailable,
        EntraAuthError::Unreadable | EntraAuthError::NotRsaKey | EntraAuthError::Refused => {
            AzureSourceError::CredentialExpired
        }
    }
}

/// Parses `GET /v1.0/groups/{id}/transitiveMembers?$select=id,displayName` items into leaf
/// security principals, preserving any already-read members if pagination stopped early.
pub(crate) fn parse_transitive_members(
    items: &[Value],
    gap: Option<EntraSourceError>,
) -> GroupMembers {
    let mut members = Vec::new();
    let mut seen_ids = BTreeSet::new();
    let mut parse_error: Option<GroupResolutionError> = None;

    for item in items {
        let kind = match item["@odata.type"].as_str() {
            // `transitiveMembers` flattens nested groups and returns their leaf members alongside
            // the intermediate group objects themselves.
            Some("#microsoft.graph.group") => continue,
            Some("#microsoft.graph.user") => GroupMemberKind::User,
            Some("#microsoft.graph.servicePrincipal") => GroupMemberKind::ServicePrincipal,
            _ => GroupMemberKind::Other,
        };
        let Some(id) = item["id"]
            .as_str()
            .map(|raw| raw.trim().to_ascii_lowercase())
            .filter(|raw| entra::valid_guid(raw))
        else {
            parse_error.get_or_insert(GroupResolutionError::ReadFailed(
                AzureSourceError::Unavailable,
            ));
            continue;
        };
        if !seen_ids.insert(id.clone()) {
            continue;
        }
        let display_name = item["displayName"]
            .as_str()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_owned);
        members.push(GroupMember {
            id,
            kind,
            display_name,
        });
    }

    let error = gap
        .map(|err| GroupResolutionError::ReadFailed(map_entra_error(err)))
        .or(parse_error);
    GroupMembers { members, error }
}

/// Resolves each group ID through `fetch` using Entra's `members_url` and `list_all` paginator.
pub(crate) async fn resolve_groups_with_fetch(
    fetch: &impl EntraFetch,
    group_ids: &[String],
) -> BTreeMap<String, GroupMembers> {
    let mut resolved = BTreeMap::new();
    for group_id in group_ids {
        let normalized = group_id.trim().to_ascii_lowercase();
        if !entra::valid_guid(&normalized) {
            resolved.insert(
                normalized,
                GroupMembers::failed(GroupResolutionError::ReadFailed(
                    AzureSourceError::Unavailable,
                )),
            );
            continue;
        }
        let listing = entra_source::list_all(fetch, entra_collect::members_url(&normalized)).await;
        resolved.insert(
            normalized,
            parse_transitive_members(&listing.items, listing.gap),
        );
    }
    resolved
}

fn all_failed(group_ids: &[String], error: GroupResolutionError) -> BTreeMap<String, GroupMembers> {
    group_ids
        .iter()
        .map(|id| (id.trim().to_ascii_lowercase(), GroupMembers::failed(error)))
        .collect()
}

impl GroupDirectory for EntraGroupDirectory {
    fn tenant_for(&self, workspace: &str) -> Option<&str> {
        (self.config.workspace == workspace).then_some(self.config.tenant_id.as_str())
    }

    fn resolve_groups<'a>(
        &'a self,
        workspace: &'a str,
        group_ids: &'a [String],
    ) -> BoxFuture<'a, BTreeMap<String, GroupMembers>> {
        Box::pin(async move {
            if self.config.workspace != workspace {
                return all_failed(group_ids, GroupResolutionError::EntraNotConfigured);
            }
            if group_ids.is_empty() {
                return BTreeMap::new();
            }
            let Ok(client) = azure_schedule::client() else {
                return all_failed(
                    group_ids,
                    GroupResolutionError::ReadFailed(AzureSourceError::Unavailable),
                );
            };
            match entra_auth::token(&client, &self.config.tenant_id, &self.config.credentials).await
            {
                Ok(token) => {
                    let graph = Graph::new(client, token);
                    resolve_groups_with_fetch(&graph, group_ids).await
                }
                Err(error) => all_failed(
                    group_ids,
                    GroupResolutionError::ReadFailed(map_auth_error(error)),
                ),
            }
        })
    }
}
