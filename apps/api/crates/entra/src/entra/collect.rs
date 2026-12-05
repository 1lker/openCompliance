//! One read of the tenant: the directory role holders (active, eligible through Privileged
//! Identity Management, and members of role-holding groups), the account state of each user who
//! holds a role or was selected, the registration details of the selected accounts, and the
//! enforcement data (security defaults and Conditional Access). Each part keeps the time it was
//! read, so the receipt shows the observation time of every fact.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{
    Config,
    source::{Fetch, GRAPH, SourceError, list_all},
};

/// What one read returned and when it was read.
#[derive(Clone, Debug, PartialEq)]
pub struct Read<T> {
    pub value: Result<T, SourceError>,
    pub observed_at: DateTime<Utc>,
}

impl<T> Read<T> {
    fn now(value: Result<T, SourceError>) -> Self {
        Self {
            value,
            observed_at: Utc::now(),
        }
    }
}

/// How a principal holds a directory role.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraRoleHeld)]
pub enum Held {
    /// An active assignment, made directly or activated through Privileged Identity Management.
    Active,
    /// An eligible assignment through Privileged Identity Management.
    Eligible,
    /// Membership of a group that holds the role.
    Group,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PrincipalKind {
    User,
    Group,
    ServicePrincipal,
    Other,
}

/// One principal holding one role in one way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Holding {
    pub principal_id: String,
    pub kind: PrincipalKind,
    pub display_name: Option<String>,
    pub role_id: String,
    pub held: Held,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleDefinition {
    pub name: String,
    /// The template ID Conditional Access names roles by.
    pub template_id: String,
}

/// A user's account state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    pub display_name: Option<String>,
    pub user_principal_name: Option<String>,
    pub enabled: Option<bool>,
    pub guest: bool,
}

/// A user's registration details from the authentication methods registration report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    pub registered: bool,
    pub capable: bool,
    pub methods: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Snapshot {
    pub tenant_id: String,
    pub roles: Read<BTreeMap<String, RoleDefinition>>,
    pub active: Read<Vec<Holding>>,
    pub eligible: Read<Vec<Holding>>,
    /// Users who hold a role through a role-holding group, one holding per group role.
    pub via_groups: Read<Vec<Holding>>,
    /// Every user who holds a role or was selected; `None` when Graph has no such user.
    pub users: BTreeMap<String, Read<Option<User>>>,
    /// Every selected account; `None` when the report does not list it.
    pub registration: BTreeMap<String, Read<Option<Registration>>>,
    pub security_defaults: Read<bool>,
    pub policies: Read<Vec<Value>>,
}

pub(crate) fn roles_url() -> String {
    format!("{GRAPH}/roleManagement/directory/roleDefinitions?$select=id,displayName,templateId")
}

pub(crate) fn active_url() -> String {
    format!("{GRAPH}/roleManagement/directory/roleAssignments?$expand=principal")
}

pub(crate) fn eligible_url() -> String {
    format!("{GRAPH}/roleManagement/directory/roleEligibilityScheduleInstances?$expand=principal")
}

pub(crate) fn members_url(group: &str) -> String {
    format!("{GRAPH}/groups/{group}/transitiveMembers?$select=id,displayName")
}

pub(crate) fn user_url(id: &str) -> String {
    format!("{GRAPH}/users/{id}?$select=id,displayName,userPrincipalName,accountEnabled,userType")
}

pub(crate) fn registration_url(id: &str) -> String {
    format!("{GRAPH}/reports/authenticationMethods/userRegistrationDetails/{id}")
}

pub(crate) fn security_defaults_url() -> String {
    format!("{GRAPH}/policies/identitySecurityDefaultsEnforcementPolicy")
}

pub(crate) fn policies_url() -> String {
    format!("{GRAPH}/identity/conditionalAccess/policies")
}

fn text(value: &Value, key: &str) -> Option<String> {
    value[key].as_str().map(str::to_owned)
}

fn kind(principal: &Value) -> PrincipalKind {
    match principal["@odata.type"].as_str() {
        Some("#microsoft.graph.user") => PrincipalKind::User,
        Some("#microsoft.graph.group") => PrincipalKind::Group,
        Some("#microsoft.graph.servicePrincipal") => PrincipalKind::ServicePrincipal,
        _ => PrincipalKind::Other,
    }
}

/// The holdings of a role assignment or eligibility listing. An item without a principal or
/// role is refused as an invalid answer.
fn holdings(items: &[Value], held: Held) -> Result<Vec<Holding>, SourceError> {
    items
        .iter()
        .map(|item| {
            let principal_id = text(item, "principalId")
                .map(|id| id.to_ascii_lowercase())
                .ok_or(SourceError::Unavailable)?;
            let role_id = text(item, "roleDefinitionId").ok_or(SourceError::Unavailable)?;
            Ok(Holding {
                kind: kind(&item["principal"]),
                display_name: text(&item["principal"], "displayName"),
                principal_id,
                role_id,
                held,
            })
        })
        .collect()
}

async fn listing<T>(
    fetch: &impl Fetch,
    url: String,
    parse: impl FnOnce(&[Value]) -> Result<T, SourceError>,
) -> Read<T> {
    let listing = list_all(fetch, url).await;
    Read::now(match listing.gap {
        Some(error) => Err(error),
        None => parse(&listing.items),
    })
}

/// One read that answers `None` when Graph has no such object.
async fn single<T>(
    fetch: &impl Fetch,
    url: String,
    parse: impl FnOnce(&Value) -> T,
) -> Read<Option<T>> {
    Read::now(match fetch.get(url).await {
        Ok(body) => Ok(Some(parse(&body))),
        Err(SourceError::NotFound) => Ok(None),
        Err(error) => Err(error),
    })
}

fn user(body: &Value) -> User {
    User {
        display_name: text(body, "displayName"),
        user_principal_name: text(body, "userPrincipalName"),
        enabled: body["accountEnabled"].as_bool(),
        guest: body["userType"]
            .as_str()
            .is_some_and(|kind| kind.eq_ignore_ascii_case("guest")),
    }
}

fn registration(body: &Value) -> Registration {
    Registration {
        registered: body["isMfaRegistered"].as_bool().unwrap_or(false),
        capable: body["isMfaCapable"].as_bool().unwrap_or(false),
        methods: body["methodsRegistered"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
    }
}

/// Reads everything the administrator MFA rule needs for the configured tenant.
pub async fn snapshot(fetch: &impl Fetch, config: &Config) -> Snapshot {
    let roles = listing(fetch, roles_url(), |items| {
        Ok(items
            .iter()
            .filter_map(|item| {
                let id = text(item, "id")?;
                Some((
                    id.clone(),
                    RoleDefinition {
                        name: text(item, "displayName").unwrap_or_else(|| id.clone()),
                        template_id: text(item, "templateId").unwrap_or(id),
                    },
                ))
            })
            .collect())
    })
    .await;
    let active = listing(fetch, active_url(), |items| holdings(items, Held::Active)).await;
    let eligible = listing(fetch, eligible_url(), |items| {
        holdings(items, Held::Eligible)
    })
    .await;
    // Role-assignable groups cannot be nested, so one transitive listing names every member.
    let groups: BTreeSet<(String, String)> = [&active, &eligible]
        .into_iter()
        .filter_map(|read| read.value.as_ref().ok())
        .flatten()
        .filter(|holding| holding.kind == PrincipalKind::Group)
        .map(|holding| (holding.principal_id.clone(), holding.role_id.clone()))
        .collect();
    let mut members = Vec::new();
    let mut members_error = None;
    for group in groups
        .iter()
        .map(|(group, _)| group)
        .collect::<BTreeSet<_>>()
    {
        let listing = list_all(fetch, members_url(group)).await;
        if let Some(error) = listing.gap {
            members_error.get_or_insert(error);
            continue;
        }
        for member in listing.items {
            if kind(&member) != PrincipalKind::User {
                continue;
            }
            let Some(id) = text(&member, "id").map(|id| id.to_ascii_lowercase()) else {
                members_error.get_or_insert(SourceError::Unavailable);
                continue;
            };
            for (_, role) in groups.iter().filter(|(held_by, _)| held_by == group) {
                members.push(Holding {
                    principal_id: id.clone(),
                    kind: PrincipalKind::User,
                    display_name: text(&member, "displayName"),
                    role_id: role.clone(),
                    held: Held::Group,
                });
            }
        }
    }
    let via_groups = Read::now(match members_error {
        Some(error) => Err(error),
        None => Ok(members),
    });
    let mut user_ids: BTreeSet<String> = config.accounts.iter().cloned().collect();
    for read in [&active, &eligible, &via_groups] {
        if let Ok(holdings) = &read.value {
            user_ids.extend(
                holdings
                    .iter()
                    .filter(|holding| holding.kind == PrincipalKind::User)
                    .map(|holding| holding.principal_id.clone()),
            );
        }
    }
    let mut users = BTreeMap::new();
    for id in user_ids {
        let read = single(fetch, user_url(&id), user).await;
        users.insert(id, read);
    }
    let mut registrations = BTreeMap::new();
    for id in &config.accounts {
        let read = single(fetch, registration_url(id), registration).await;
        registrations.insert(id.clone(), read);
    }
    let security_defaults = Read::now(
        fetch
            .get(security_defaults_url())
            .await
            .and_then(|body| body["isEnabled"].as_bool().ok_or(SourceError::Unavailable)),
    );
    let policies = listing(fetch, policies_url(), |items| Ok(items.to_vec())).await;
    Snapshot {
        tenant_id: config.tenant_id.clone(),
        roles,
        active,
        eligible,
        via_groups,
        users,
        registration: registrations,
        security_defaults,
        policies,
    }
}
