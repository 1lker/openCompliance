//! Who holds a role in the subscriptions, for access reviews and the list of accounts. It reads what
//! the checks already may: role assignments, role definitions and Microsoft Graph users.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use open_compliance_connectors::ReviewIdentity;
use serde_json::Value;
use sqlx::PgPool;

use super::{
    Config, auth,
    collect::{PERMISSIONS_API, subscription, subscription_all_role_assignments_url},
    groups::{GroupContext, GroupDirectory, GroupMemberKind, GroupResolutionError, GroupRun},
    run::entra_group_context,
    schedule,
    source::{Arm, Fetch, GRAPH, RESOURCE_MANAGER, SourceError, list_all},
    valid_guid,
};

/// How many values Microsoft Graph takes in one `in` filter:
/// https://learn.microsoft.com/en-us/graph/known-issues#query-parameters
const IDS_PER_FILTER: usize = 15;

/// The roles of each principal, by its Entra object ID.
type Roles = BTreeMap<String, BTreeSet<String>>;

/// Every user who holds a role in a subscription of `config`, directly or through a group. `None`
/// when a part could not be read, an error when our own database could not.
pub async fn review_accounts(
    config: &Config,
    pool: &PgPool,
    entra_groups: Option<&dyn GroupDirectory>,
) -> Result<Option<Vec<ReviewIdentity>>, sqlx::Error> {
    let context = entra_group_context(pool, &config.workspace, entra_groups).await?;
    let Ok(client) = schedule::client() else {
        return Ok(None);
    };
    let Ok(token) = auth::token(&client, &config.tenant_id, &config.credentials).await else {
        return Ok(None);
    };
    let graph = auth::graph_token(&client, &config.tenant_id, &config.credentials).await;
    let fetch = Arm::with_graph(client, token, graph);
    Ok(accounts(
        &fetch,
        &config.tenant_id,
        &config.subscriptions,
        GroupRun::new(context),
    )
    .await)
}

/// [`review_accounts`] through `fetch`.
pub async fn accounts(
    fetch: &impl Fetch,
    tenant: &str,
    subscriptions: &[String],
    mut group_run: GroupRun<'_>,
) -> Option<Vec<ReviewIdentity>> {
    let mut users = Roles::new();
    let mut groups = Roles::new();
    let mut foreign = Roles::new();
    for id in subscriptions {
        if subscription(fetch, id, tenant).await.1.is_some() {
            return None;
        }
        let definitions = list_all(
            fetch,
            format!(
                "{RESOURCE_MANAGER}/subscriptions/{id}/providers/Microsoft.Authorization/roleDefinitions?api-version={PERMISSIONS_API}"
            ),
        )
        .await;
        let assignments = list_all(fetch, subscription_all_role_assignments_url(id)).await;
        if definitions.gap.is_some() || assignments.gap.is_some() {
            return None;
        }
        let names: HashMap<String, &str> = definitions
            .items
            .iter()
            .filter_map(|role| {
                let name = role["properties"]["roleName"].as_str()?.trim();
                Some((role_id(&role["id"])?, name)).filter(|_| !name.is_empty())
            })
            .collect();
        for assignment in &assignments.items {
            let properties = &assignment["properties"];
            let kind = properties["principalType"].as_str()?;
            let holders = if kind.eq_ignore_ascii_case("User") {
                &mut users
            } else if kind.eq_ignore_ascii_case("Group") {
                &mut groups
            } else if kind.eq_ignore_ascii_case("ForeignGroup") {
                &mut foreign
            } else {
                continue;
            };
            let principal = object_id(&properties["principalId"])?;
            let role = role_id(&properties["roleDefinitionId"])?;
            let name = names
                .get(&role)
                .map_or(role.clone(), |name| (*name).to_owned());
            holders.entry(principal).or_default().insert(name);
        }
    }

    // Another directory holds the members of a foreign group, such as a reseller's administrators.
    let mut rows: Vec<_> = foreign.into_iter().map(unnamed_group).collect();
    let ids = groups.keys().cloned().collect();
    let mut resolved = group_run.resolve_for_subscription(tenant, &ids).await;
    for (group, roles) in groups {
        let found = resolved.remove(&group)?;
        match found.error {
            None => {
                for member in found.members {
                    if member.kind == GroupMemberKind::User {
                        users
                            .entry(member.id.trim().to_ascii_lowercase())
                            .or_default()
                            .extend(roles.iter().cloned());
                    }
                }
            }
            // The group was deleted, and its assignment gives nobody a role.
            Some(GroupResolutionError::ReadFailed(SourceError::NotFound)) => {}
            Some(
                GroupResolutionError::EntraNotConfigured
                | GroupResolutionError::EntraDisconnected
                | GroupResolutionError::DifferentTenant
                | GroupResolutionError::ReadFailed(SourceError::PermissionDenied),
            ) => rows.push(unnamed_group((group, roles))),
            Some(GroupResolutionError::ReadFailed(_)) => return None,
        }
    }

    let ids: Vec<&String> = users.keys().collect();
    let mut people = Vec::with_capacity(ids.len());
    for part in ids.chunks(IDS_PER_FILTER) {
        let page = fetch.get_graph(users_url(part)).await.ok()?;
        if page.get("@odata.nextLink").is_some() {
            return None;
        }
        people.extend(page["value"].as_array()?.iter().cloned());
    }
    // An assignment outlives a deleted user, whom Graph no longer returns.
    for person in people {
        let id = object_id(&person["id"])?;
        let roles = users.remove(&id)?;
        rows.push(ReviewIdentity {
            account: text(&person["userPrincipalName"])?,
            subject: Some(id),
            display_name: text(&person["displayName"]),
            email: text(&person["mail"]),
            roles: roles.into_iter().collect(),
            blocked: person["accountEnabled"] == Value::Bool(false),
            ..Default::default()
        });
    }
    Some(rows)
}

fn unnamed_group((group, roles): (String, BTreeSet<String>)) -> ReviewIdentity {
    ReviewIdentity {
        account: format!("group:{group}"),
        subject: Some(group),
        roles: roles.into_iter().collect(),
        members_unnamed: true,
        ..Default::default()
    }
}

fn users_url(ids: &[&String]) -> String {
    let ids: Vec<String> = ids.iter().map(|id| format!("'{id}'")).collect();
    format!(
        "{GRAPH}/users?$filter=id in ({})&$select=id,displayName,userPrincipalName,mail,accountEnabled",
        ids.join(",")
    )
}

fn object_id(value: &Value) -> Option<String> {
    let id = value.as_str()?.trim().to_ascii_lowercase();
    valid_guid(&id).then_some(id)
}

/// The GUID a role definition's resource ID ends with, the same at every scope.
fn role_id(value: &Value) -> Option<String> {
    let id = value.as_str()?.trim().to_ascii_lowercase();
    let id = id.rsplit('/').next()?;
    (!id.is_empty()).then(|| id.to_owned())
}

fn text(value: &Value) -> Option<String> {
    let text = value.as_str()?.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

/// What tells the subscriptions `config` reads from others, and whether their groups can be opened:
/// an account the next list lacks lost its access only when both lists cover the same.
pub async fn scope(
    db: &mut sqlx::PgConnection,
    config: &Config,
    entra_groups: Option<&dyn GroupDirectory>,
) -> Result<String, sqlx::Error> {
    let context = entra_group_context(db, &config.workspace, entra_groups).await?;
    let groups = match context {
        GroupContext::Connected { .. } => "groups opened",
        GroupContext::NotConfigured | GroupContext::Disconnected => "groups closed",
    };
    Ok(format!(
        "{}/{}/{groups}",
        config.tenant_id,
        config.subscriptions.join(",")
    ))
}
