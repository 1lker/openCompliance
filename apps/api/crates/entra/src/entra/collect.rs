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
    valid_guid,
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

/// What a role assignment applies to, from its `directoryScopeId`. Conditional Access targets
/// a role only where it is assigned to the whole tenant.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraRoleScope)]
pub enum Scope {
    /// `/`: the whole tenant.
    Tenant,
    /// `/administrativeUnits/{id}`: the members of one administrative unit.
    AdministrativeUnit,
    /// `/{id}`: one directory object, such as an app registration.
    Object,
    /// Any other part of the directory.
    Other,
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
    pub scope: Scope,
    /// Whether the role is active now: an active assignment, or membership of a group whose
    /// assignment is active. Conditional Access applies to a role only while it is active.
    pub active: bool,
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
    /// Users and service principals who hold a role through a role-holding group, one holding
    /// per group role.
    pub via_groups: Read<Vec<Holding>>,
    /// Holdings read from a role listing or a group before it stopped early. They were observed,
    /// so they count, while the listing they come from stays incomplete.
    pub unfinished: Vec<Holding>,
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

/// An object ID Microsoft Graph returned, in lowercase; None when it is not a GUID, so it never
/// shapes a request path.
fn object_id(value: &Value, key: &str) -> Option<String> {
    text(value, key)
        .map(|id| id.to_ascii_lowercase())
        .filter(|id| valid_guid(id))
}

/// The scope of an assignment; None when the item names none.
fn scope(item: &Value) -> Option<Scope> {
    let path = item["directoryScopeId"].as_str()?.strip_prefix('/')?;
    Some(match path.split_once('/') {
        None if path.is_empty() => Scope::Tenant,
        None => Scope::Object,
        Some((kind, id)) if kind.eq_ignore_ascii_case("administrativeUnits") && !id.is_empty() => {
            Scope::AdministrativeUnit
        }
        Some(_) => Scope::Other,
    })
}

/// The holdings of a role assignment or eligibility listing. An item without a principal, a
/// role or a scope is refused as an invalid answer.
fn holdings(items: &[Value], held: Held) -> Result<Vec<Holding>, SourceError> {
    items
        .iter()
        .map(|item| {
            let principal_id = object_id(item, "principalId").ok_or(SourceError::Unavailable)?;
            let role_id = text(item, "roleDefinitionId")
                .map(|id| id.to_ascii_lowercase())
                .ok_or(SourceError::Unavailable)?;
            Ok(Holding {
                kind: kind(&item["principal"]),
                display_name: text(&item["principal"], "displayName"),
                principal_id,
                role_id,
                held,
                scope: scope(item).ok_or(SourceError::Unavailable)?,
                active: held == Held::Active,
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

/// A role holding listing, and the holdings of the pages read before it stopped early.
async fn holding_listing(
    fetch: &impl Fetch,
    url: String,
    held: Held,
) -> (Read<Vec<Holding>>, Vec<Holding>) {
    let listing = list_all(fetch, url).await;
    let parsed = holdings(&listing.items, held);
    match (listing.gap, parsed) {
        (None, parsed) => (Read::now(parsed), Vec::new()),
        (Some(error), Ok(read)) => (Read::now(Err(error)), read),
        (Some(error), Err(_)) => (Read::now(Err(error)), Vec::new()),
    }
}

/// One read that answers `None` when Graph has no such object.
async fn single<T>(
    fetch: &impl Fetch,
    url: String,
    parse: impl FnOnce(&Value) -> Result<T, SourceError>,
) -> Read<Option<T>> {
    Read::now(match fetch.get(url).await {
        Ok(body) => parse(&body).map(Some),
        Err(SourceError::NotFound) => Ok(None),
        Err(error) => Err(error),
    })
}

fn user(body: &Value) -> Result<User, SourceError> {
    Ok(User {
        display_name: text(body, "displayName"),
        user_principal_name: text(body, "userPrincipalName"),
        enabled: body["accountEnabled"].as_bool(),
        guest: body["userType"]
            .as_str()
            .is_some_and(|kind| kind.eq_ignore_ascii_case("guest")),
    })
}

/// The registration details of one account. Both flags must be booleans: a missing one is an
/// invalid answer, never "not capable".
fn registration(body: &Value) -> Result<Registration, SourceError> {
    let flag = |key: &str| body[key].as_bool().ok_or(SourceError::Unavailable);
    Ok(Registration {
        registered: flag("isMfaRegistered")?,
        capable: flag("isMfaCapable")?,
        methods: body["methodsRegistered"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
    })
}

/// Reads everything the administrator MFA rule needs for the configured tenant.
pub async fn snapshot(fetch: &impl Fetch, config: &Config) -> Snapshot {
    let roles = listing(fetch, roles_url(), |items| {
        Ok(items
            .iter()
            .filter_map(|item| {
                let id = text(item, "id")?.to_ascii_lowercase();
                Some((
                    id.clone(),
                    RoleDefinition {
                        name: text(item, "displayName").unwrap_or_else(|| id.clone()),
                        template_id: text(item, "templateId")
                            .map_or_else(|| id.clone(), |template| template.to_ascii_lowercase()),
                    },
                ))
            })
            .collect())
    })
    .await;
    let (active, active_unfinished) = holding_listing(fetch, active_url(), Held::Active).await;
    let (eligible, eligible_unfinished) =
        holding_listing(fetch, eligible_url(), Held::Eligible).await;
    let mut unfinished: Vec<Holding> = active_unfinished
        .into_iter()
        .chain(eligible_unfinished)
        .collect();
    // Role-assignable groups cannot be nested, so one transitive listing names every member.
    let groups: BTreeSet<(String, String, Scope, bool)> = [&active, &eligible]
        .into_iter()
        .filter_map(|read| read.value.as_ref().ok())
        .flatten()
        .chain(&unfinished)
        .filter(|holding| holding.kind == PrincipalKind::Group)
        .map(|holding| {
            (
                holding.principal_id.clone(),
                holding.role_id.clone(),
                holding.scope,
                holding.active,
            )
        })
        .collect();
    let mut members = Vec::new();
    let mut members_error = None;
    for group in groups
        .iter()
        .map(|(group, _, _, _)| group)
        .collect::<BTreeSet<_>>()
    {
        let listing = list_all(fetch, members_url(group)).await;
        if let Some(error) = listing.gap {
            members_error.get_or_insert(error);
        }
        for member in listing.items {
            let member_kind = kind(&member);
            if !matches!(
                member_kind,
                PrincipalKind::User | PrincipalKind::ServicePrincipal
            ) {
                continue;
            }
            let Some(id) = object_id(&member, "id") else {
                members_error.get_or_insert(SourceError::Unavailable);
                continue;
            };
            for (_, role, scope, active) in
                groups.iter().filter(|(held_by, _, _, _)| held_by == group)
            {
                members.push(Holding {
                    principal_id: id.clone(),
                    kind: member_kind,
                    display_name: text(&member, "displayName"),
                    role_id: role.clone(),
                    held: Held::Group,
                    scope: *scope,
                    active: *active,
                });
            }
        }
    }
    let via_groups = Read::now(match members_error {
        Some(error) => {
            unfinished.extend(members);
            Err(error)
        }
        None => Ok(members),
    });
    let mut user_ids: BTreeSet<String> = config.accounts.iter().cloned().collect();
    user_ids.extend(
        [&active, &eligible, &via_groups]
            .into_iter()
            .filter_map(|read| read.value.as_ref().ok())
            .flatten()
            .chain(&unfinished)
            .filter(|holding| holding.kind == PrincipalKind::User)
            .map(|holding| holding.principal_id.clone()),
    );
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
        unfinished,
        users,
        registration: registrations,
        security_defaults,
        policies,
    }
}
