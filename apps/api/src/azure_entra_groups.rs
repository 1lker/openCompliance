//! Bridges the Azure connector's backup vault RBAC group resolution (IAN-445) to the workspace's
//! Microsoft Entra ID connector without creating a crate dependency between the two sibling
//! connector crates.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    sync::Arc,
};

use serde_json::Value;

use open_compliance_azure::azure::{
    groups::{
        BoxFuture, GroupDirectory, GroupMember, GroupMemberKind, GroupMembers,
        GroupResolutionError, GroupSession, stops_remaining_lookups,
    },
    schedule as azure_schedule,
    source::SourceError as AzureSourceError,
};
use open_compliance_connectors::microsoft_graph::auth::{
    self as graph_auth, AuthError as GraphAuthError,
};
use open_compliance_entra::entra::{
    self, collect as entra_collect,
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
        EntraSourceError::ResponseTooLarge => AzureSourceError::ResponseTooLarge,
    }
}

fn map_auth_error(error: GraphAuthError) -> AzureSourceError {
    match error {
        GraphAuthError::Unavailable => AzureSourceError::Unavailable,
        GraphAuthError::ResponseTooLarge => AzureSourceError::ResponseTooLarge,
        GraphAuthError::Unreadable | GraphAuthError::NotRsaKey | GraphAuthError::Refused => {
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

/// Resolves each group ID through `fetch` using Entra's `members_url` and `list_all` paginator,
/// reusing `cache` and stopping remaining lookups after a tenant-wide or token-wide failure
/// (`403`, `401`, `429`) recorded in `aborted`. Per-object `404 NotFound` continues to remaining
/// groups.
async fn resolve_groups_with_cache(
    fetch: &impl EntraFetch,
    group_ids: &[String],
    cache: &mut BTreeMap<String, GroupMembers>,
    aborted: &mut Option<AzureSourceError>,
) -> BTreeMap<String, GroupMembers> {
    let mut resolved = BTreeMap::new();
    for group_id in group_ids {
        let normalized = group_id.trim().to_ascii_lowercase();
        if let Some(cached) = cache.get(&normalized) {
            resolved.insert(normalized, cached.clone());
            continue;
        }
        if !entra::valid_guid(&normalized) {
            resolved.insert(
                normalized,
                GroupMembers::failed(GroupResolutionError::ReadFailed(
                    AzureSourceError::Unavailable,
                )),
            );
            continue;
        }
        if let Some(err) = *aborted {
            resolved.insert(
                normalized,
                GroupMembers::failed(GroupResolutionError::ReadFailed(err)),
            );
            continue;
        }
        let listing = entra_source::list_all(fetch, entra_collect::members_url(&normalized)).await;
        let members = parse_transitive_members(&listing.items, listing.gap);
        if let Some(GroupResolutionError::ReadFailed(err)) = members.error
            && stops_remaining_lookups(err)
        {
            *aborted = Some(err);
            if !members.members.is_empty() {
                cache.insert(normalized.clone(), members.clone());
            }
        } else {
            cache.insert(normalized.clone(), members.clone());
        }
        resolved.insert(normalized, members);
    }
    resolved
}

/// Resolves each group ID through `fetch` using Entra's `members_url` and `list_all` paginator,
/// stopping remaining lookups after a tenant-wide or token-wide failure (`403`, `401`, `429`).
#[cfg(test)]
pub(crate) async fn resolve_groups_with_fetch(
    fetch: &impl EntraFetch,
    group_ids: &[String],
) -> BTreeMap<String, GroupMembers> {
    let mut cache = BTreeMap::new();
    let mut aborted = None;
    resolve_groups_with_cache(fetch, group_ids, &mut cache, &mut aborted).await
}

fn all_failed(group_ids: &[String], error: GroupResolutionError) -> BTreeMap<String, GroupMembers> {
    group_ids
        .iter()
        .map(|id| (id.trim().to_ascii_lowercase(), GroupMembers::failed(error)))
        .collect()
}

fn resolve_without_fetch(
    group_ids: &[String],
    cache: &BTreeMap<String, GroupMembers>,
    fallback: GroupResolutionError,
) -> BTreeMap<String, GroupMembers> {
    let mut resolved = BTreeMap::new();
    for raw in group_ids {
        let normalized = raw.trim().to_ascii_lowercase();
        if let Some(cached) = cache.get(&normalized) {
            resolved.insert(normalized, cached.clone());
        } else if !entra::valid_guid(&normalized) {
            resolved.insert(
                normalized,
                GroupMembers::failed(GroupResolutionError::ReadFailed(
                    AzureSourceError::Unavailable,
                )),
            );
        } else {
            resolved.insert(normalized, GroupMembers::failed(fallback));
        }
    }
    resolved
}

async fn acquire_entra_graph(config: &entra::Config) -> Result<Graph, GroupResolutionError> {
    let client = azure_schedule::client()
        .map_err(|_| GroupResolutionError::ReadFailed(AzureSourceError::Unavailable))?;
    let token = graph_auth::graph_token(&client, &config.tenant_id, &config.credentials)
        .await
        .map_err(|error| GroupResolutionError::ReadFailed(map_auth_error(error)))?;
    Ok(Graph::new(client, token))
}

struct LazyGroupSession<F, A> {
    configured_workspace: String,
    workspace: String,
    acquire: A,
    fetch: Option<Result<F, GroupResolutionError>>,
    cache: BTreeMap<String, GroupMembers>,
    aborted: Option<AzureSourceError>,
}

impl<F, A> LazyGroupSession<F, A> {
    fn new(configured_workspace: String, workspace: String, acquire: A) -> Self {
        Self {
            configured_workspace,
            workspace,
            acquire,
            fetch: None,
            cache: BTreeMap::new(),
            aborted: None,
        }
    }
}

impl<F, A, Fut> GroupSession for LazyGroupSession<F, A>
where
    F: EntraFetch + Send + Sync,
    A: FnMut() -> Fut + Send,
    Fut: Future<Output = Result<F, GroupResolutionError>> + Send,
{
    fn resolve_groups<'a>(
        &'a mut self,
        group_ids: &'a [String],
    ) -> BoxFuture<'a, BTreeMap<String, GroupMembers>> {
        Box::pin(async move {
            if self.configured_workspace != self.workspace {
                return all_failed(group_ids, GroupResolutionError::EntraNotConfigured);
            }
            if group_ids.is_empty() {
                return BTreeMap::new();
            }
            let needs_fetch = group_ids.iter().any(|raw| {
                let normalized = raw.trim().to_ascii_lowercase();
                !self.cache.contains_key(&normalized)
                    && entra::valid_guid(&normalized)
                    && self.aborted.is_none()
            });
            if !needs_fetch {
                let fallback = self.aborted.map_or(
                    GroupResolutionError::ReadFailed(AzureSourceError::Unavailable),
                    GroupResolutionError::ReadFailed,
                );
                return resolve_without_fetch(group_ids, &self.cache, fallback);
            }
            if self.fetch.is_none() {
                self.fetch = Some((self.acquire)().await);
            }
            match self.fetch.as_ref() {
                Some(Ok(fetch)) => {
                    resolve_groups_with_cache(fetch, group_ids, &mut self.cache, &mut self.aborted)
                        .await
                }
                Some(Err(err)) => resolve_without_fetch(group_ids, &self.cache, *err),
                None => unreachable!(),
            }
        })
    }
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
            let mut session = self.open_session(workspace);
            session.resolve_groups(group_ids).await
        })
    }

    fn open_session<'a>(&'a self, workspace: &'a str) -> Box<dyn GroupSession + 'a> {
        let config = Arc::clone(&self.config);
        Box::new(LazyGroupSession::new(
            self.config.workspace.clone(),
            workspace.to_owned(),
            move || {
                let config = Arc::clone(&config);
                async move { acquire_entra_graph(&config).await }
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use serde_json::json;

    use super::*;

    const GROUP_A: &str = "11111111-1111-4111-8111-111111111111";
    const GROUP_B: &str = "22222222-2222-4222-8222-222222222222";
    const GROUP_C: &str = "33333333-3333-4333-8333-333333333333";
    const USER_A: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const USER_B: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

    struct CountingEntraFetch {
        responses: HashMap<String, Result<Value, EntraSourceError>>,
        requested: Mutex<Vec<String>>,
    }

    impl CountingEntraFetch {
        fn new() -> Self {
            Self {
                responses: HashMap::new(),
                requested: Mutex::new(Vec::new()),
            }
        }

        fn set(&mut self, url: String, response: Result<Value, EntraSourceError>) {
            self.responses.insert(url, response);
        }

        fn requests(&self) -> Vec<String> {
            self.requested
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }
    }

    struct SharedCountingFetch(Arc<CountingEntraFetch>);

    impl EntraFetch for SharedCountingFetch {
        async fn get(&self, url: String) -> Result<Value, EntraSourceError> {
            self.0
                .requested
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(url.clone());
            self.0
                .responses
                .get(&url)
                .cloned()
                .unwrap_or(Err(EntraSourceError::NotFound))
        }
    }

    fn member_page(user_id: &str, name: &str) -> Value {
        json!({
            "value": [{
                "@odata.type": "#microsoft.graph.user",
                "id": user_id,
                "displayName": name
            }]
        })
    }

    #[tokio::test]
    async fn stops_remaining_entra_group_lookups_on_403_401_and_429() {
        for (entra_error, expected_azure_error) in [
            (
                EntraSourceError::Refused,
                AzureSourceError::PermissionDenied,
            ),
            (
                EntraSourceError::Unauthorized,
                AzureSourceError::CredentialExpired,
            ),
            (EntraSourceError::RateLimited, AzureSourceError::RateLimited),
        ] {
            let mut fetch = CountingEntraFetch::new();
            fetch.set(entra_collect::members_url(GROUP_A), Err(entra_error));
            fetch.set(
                entra_collect::members_url(GROUP_B),
                Ok(member_page(USER_B, "Should Not Be Queried")),
            );
            let fetch = Arc::new(fetch);
            let token_calls = Arc::new(AtomicUsize::new(0));
            let acquire = {
                let fetch = Arc::clone(&fetch);
                let token_calls = Arc::clone(&token_calls);
                move || {
                    let fetch = Arc::clone(&fetch);
                    let token_calls = Arc::clone(&token_calls);
                    async move {
                        token_calls.fetch_add(1, Ordering::SeqCst);
                        Ok(SharedCountingFetch(fetch))
                    }
                }
            };
            let mut session =
                LazyGroupSession::new("northwind".to_owned(), "northwind".to_owned(), acquire);

            // Subscription 1: GROUP_A hits 403/401/429 -> GROUP_B is not queried.
            let sub1 = session
                .resolve_groups(&[GROUP_A.to_owned(), GROUP_B.to_owned()])
                .await;
            assert_eq!(
                sub1.get(GROUP_A).and_then(|g| g.error),
                Some(GroupResolutionError::ReadFailed(expected_azure_error))
            );
            assert_eq!(
                sub1.get(GROUP_B).and_then(|g| g.error),
                Some(GroupResolutionError::ReadFailed(expected_azure_error))
            );
            assert_eq!(fetch.requests(), vec![entra_collect::members_url(GROUP_A)]);

            // Subscription 2: GROUP_C also skips HTTP and receives the same abort error.
            let sub2 = session.resolve_groups(&[GROUP_C.to_owned()]).await;
            assert_eq!(
                sub2.get(GROUP_C).and_then(|g| g.error),
                Some(GroupResolutionError::ReadFailed(expected_azure_error))
            );
            assert_eq!(fetch.requests().len(), 1);
            assert_eq!(token_calls.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn continues_after_404_and_reuses_token_and_groups_across_subscriptions() {
        let mut fetch = CountingEntraFetch::new();
        fetch.set(
            entra_collect::members_url(GROUP_A),
            Err(EntraSourceError::NotFound),
        );
        fetch.set(
            entra_collect::members_url(GROUP_B),
            Ok(member_page(USER_A, "Backup Admin A")),
        );
        fetch.set(
            entra_collect::members_url(GROUP_C),
            Ok(member_page(USER_B, "Backup Admin B")),
        );
        let fetch = Arc::new(fetch);
        let token_calls = Arc::new(AtomicUsize::new(0));
        let acquire = {
            let fetch = Arc::clone(&fetch);
            let token_calls = Arc::clone(&token_calls);
            move || {
                let fetch = Arc::clone(&fetch);
                let token_calls = Arc::clone(&token_calls);
                async move {
                    token_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(SharedCountingFetch(fetch))
                }
            }
        };
        let mut session =
            LazyGroupSession::new("northwind".to_owned(), "northwind".to_owned(), acquire);

        // Subscription 1: GROUP_A returns 404, but lookup continues to GROUP_B.
        let sub1 = session
            .resolve_groups(&[GROUP_A.to_owned(), GROUP_B.to_owned()])
            .await;
        assert_eq!(
            sub1.get(GROUP_A).and_then(|g| g.error),
            Some(GroupResolutionError::ReadFailed(AzureSourceError::NotFound))
        );
        assert!(sub1.get(GROUP_B).unwrap().error.is_none());
        assert_eq!(sub1.get(GROUP_B).unwrap().members[0].id, USER_A);
        assert_eq!(token_calls.load(Ordering::SeqCst), 1);
        assert_eq!(fetch.requests().len(), 2);

        // Subscription 2: GROUP_B is served from cache; GROUP_C reuses the same token/client.
        let sub2 = session
            .resolve_groups(&[GROUP_B.to_owned(), GROUP_C.to_owned()])
            .await;
        assert!(sub2.get(GROUP_B).unwrap().error.is_none());
        assert_eq!(sub2.get(GROUP_B).unwrap().members[0].id, USER_A);
        assert!(sub2.get(GROUP_C).unwrap().error.is_none());
        assert_eq!(sub2.get(GROUP_C).unwrap().members[0].id, USER_B);
        assert_eq!(token_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            fetch.requests(),
            vec![
                entra_collect::members_url(GROUP_A),
                entra_collect::members_url(GROUP_B),
                entra_collect::members_url(GROUP_C),
            ]
        );
    }

    #[tokio::test]
    async fn token_failure_is_not_retried_across_subscriptions_and_preserves_prior_cache() {
        let token_calls = Arc::new(AtomicUsize::new(0));
        let acquire = {
            let token_calls = Arc::clone(&token_calls);
            move || {
                let token_calls = Arc::clone(&token_calls);
                async move {
                    token_calls.fetch_add(1, Ordering::SeqCst);
                    Err(GroupResolutionError::ReadFailed(
                        AzureSourceError::CredentialExpired,
                    ))
                }
            }
        };
        let mut session = LazyGroupSession::<SharedCountingFetch, _>::new(
            "northwind".to_owned(),
            "northwind".to_owned(),
            acquire,
        );

        let sub1 = session.resolve_groups(&[GROUP_A.to_owned()]).await;
        let sub2 = session.resolve_groups(&[GROUP_B.to_owned()]).await;
        assert_eq!(
            sub1.get(GROUP_A).and_then(|g| g.error),
            Some(GroupResolutionError::ReadFailed(
                AzureSourceError::CredentialExpired
            ))
        );
        assert_eq!(
            sub2.get(GROUP_B).and_then(|g| g.error),
            Some(GroupResolutionError::ReadFailed(
                AzureSourceError::CredentialExpired
            ))
        );
        assert_eq!(token_calls.load(Ordering::SeqCst), 1);
    }
}
