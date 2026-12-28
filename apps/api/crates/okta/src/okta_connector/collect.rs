//! One collection: administrators from role assignments, direct and through groups, the
//! accounts of the roster and of every administrator found, and the Admin Console policy. A part
//! whose scope was not granted is not read and reports [`SourceError::ScopeDenied`].

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use open_compliance_connectors::people_source::{AccountState, DirectoryAccount, ReadFailure};
use serde::Deserialize;
use tokio::time::Instant;

use super::{
    client::{AccessToken, Okta, array, value},
    rules::{
        Account, AdminConsolePolicy, Administrator, AuthenticatorEnrollment, Engine, Factor,
        GROUPS_SCOPE, POLICIES_SCOPE, PolicyRule, ROLES_SCOPE, RoleGrant, SourceError, USERS_SCOPE,
    },
};

/// The label of the Okta Admin Console app, whose authentication policy guards the console.
pub(crate) const ADMIN_CONSOLE_LABEL: &str = "Okta Admin Console";
const ACCESS_POLICY: &str = "ACCESS_POLICY";

#[derive(Deserialize)]
struct Assignee {
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Role {
    #[serde(rename = "type")]
    role_type: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    assignment_type: Option<String>,
    #[serde(default)]
    status: Option<String>,
}

impl Role {
    /// The grant of this role, directly or through the group `group_id`.
    fn grant(&self, group_id: Option<&str>) -> RoleGrant {
        RoleGrant {
            role_type: self.role_type.clone(),
            label: self.label.clone(),
            group_id: group_id.map(str::to_owned),
            inactive: self.status.as_deref() == Some("INACTIVE"),
        }
    }
}

#[derive(Deserialize)]
struct Group {
    id: String,
    profile: Option<GroupProfile>,
}

#[derive(Deserialize)]
struct GroupProfile {
    name: Option<String>,
}

#[derive(Deserialize)]
struct Profile {
    email: Option<String>,
    #[serde(rename = "displayName")]
    display_name: Option<String>,
    #[serde(default)]
    login: Option<String>,
}

#[derive(Deserialize)]
struct User {
    #[serde(rename = "lastLogin")]
    last_login: Option<chrono::DateTime<chrono::Utc>>,
    id: String,
    status: String,
    #[serde(default)]
    profile: Option<Profile>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FactorItem {
    factor_type: String,
    status: String,
}

#[derive(Deserialize)]
struct Enrollment {
    #[serde(rename = "type")]
    authenticator_type: String,
    #[serde(default)]
    key: Option<String>,
    status: String,
}

#[derive(Deserialize)]
struct Policy {
    id: String,
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
struct App {
    id: String,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Deserialize, Default)]
struct IncludeExclude {
    #[serde(default)]
    include: Vec<String>,
    #[serde(default)]
    exclude: Vec<String>,
}

#[derive(Deserialize, Default)]
struct People {
    #[serde(default)]
    users: Option<IncludeExclude>,
    #[serde(default)]
    groups: Option<IncludeExclude>,
}

#[derive(Deserialize, Default)]
struct Conditions {
    #[serde(default)]
    people: Option<People>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerificationMethod {
    #[serde(rename = "type")]
    method_type: Option<String>,
    #[serde(default)]
    factor_mode: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AppSignOn {
    #[serde(default)]
    access: Option<String>,
    #[serde(default)]
    verification_method: Option<VerificationMethod>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Actions {
    #[serde(default)]
    app_sign_on: Option<AppSignOn>,
}

#[derive(Deserialize)]
struct Rule {
    id: String,
    #[serde(default)]
    name: String,
    status: String,
    #[serde(default)]
    priority: Option<i64>,
    #[serde(default)]
    conditions: Option<Conditions>,
    #[serde(default)]
    actions: Option<Actions>,
}

impl From<Rule> for PolicyRule {
    fn from(rule: Rule) -> Self {
        let people = rule
            .conditions
            .and_then(|conditions| conditions.people)
            .unwrap_or_default();
        let users = people.users.unwrap_or_default();
        let groups = people.groups.unwrap_or_default();
        let sign_on = rule.actions.and_then(|actions| actions.app_sign_on);
        let (access, method) = match sign_on {
            Some(sign_on) => (sign_on.access, sign_on.verification_method),
            None => (None, None),
        };
        let (verification_type, factor_mode) = match method {
            Some(method) => (method.method_type, method.factor_mode),
            None => (None, None),
        };
        Self {
            id: rule.id,
            name: rule.name,
            status: rule.status,
            priority: rule.priority,
            access,
            verification_type,
            factor_mode,
            users_include: users.include,
            users_exclude: users.exclude,
            groups_include: groups.include,
            groups_exclude: groups.exclude,
        }
    }
}

/// What one collection read.
#[derive(Debug, Default)]
pub struct Collection {
    pub administrators: Option<Vec<Administrator>>,
    pub discovery_error: Option<SourceError>,
    /// The engine the org published, read once before its accounts; `None` when not known.
    pub engine: Option<Engine>,
    pub accounts: Vec<Account>,
    pub accounts_error: Option<SourceError>,
    pub policy: Option<AdminConsolePolicy>,
    pub policy_error: Option<SourceError>,
}

/// An Okta object ID: letters and digits.
pub(crate) fn valid_okta_id(id: &str) -> bool {
    (1..=crate::okta_connector::MAX_ID_LENGTH).contains(&id.len())
        && id.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

pub(crate) fn checked(id: &str) -> Result<&str, SourceError> {
    if valid_okta_id(id) {
        Ok(id)
    } else {
        Err(SourceError::InvalidResponse)
    }
}

impl Okta {
    /// Discovers the administrators, then reads every account of `roster`, `excluded` and the
    /// administrators found, then the Admin Console policy.
    pub async fn collect(
        &self,
        token: &AccessToken,
        engine: Option<Engine>,
        roster: &[String],
        excluded: &[String],
        deadline: Instant,
    ) -> Collection {
        let granted = |scope: &str| token.granted.iter().any(|item| item == scope);
        let mut collection = Collection::default();
        match if granted(ROLES_SCOPE) && granted(GROUPS_SCOPE) {
            self.discover(token, deadline).await
        } else {
            Err(SourceError::ScopeDenied)
        } {
            Ok(found) => collection.administrators = Some(found),
            Err(error) => collection.discovery_error = Some(error),
        }
        let mut ids: BTreeSet<&str> = roster.iter().map(String::as_str).collect();
        ids.extend(excluded.iter().map(String::as_str));
        if let Some(found) = &collection.administrators {
            ids.extend(found.iter().map(|admin| admin.user_id.as_str()));
        }
        if granted(USERS_SCOPE) {
            collection.engine = engine;
            for id in ids {
                match self.account(id, engine, token, deadline).await {
                    Ok(Some(account)) => collection.accounts.push(account),
                    Ok(None) => {}
                    Err(error) => {
                        collection.accounts_error = Some(error);
                        break;
                    }
                }
            }
        } else {
            collection.accounts_error = Some(SourceError::ScopeDenied);
        }
        match if granted(POLICIES_SCOPE) {
            self.admin_console_policy(token, deadline).await
        } else {
            Err(SourceError::ScopeDenied)
        } {
            Ok(policy) => collection.policy = policy,
            Err(error) => collection.policy_error = Some(error),
        }
        collection
    }

    async fn discover(
        &self,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Vec<Administrator>, SourceError> {
        let mut found: BTreeMap<String, BTreeSet<RoleGrant>> = BTreeMap::new();
        let assignees: Vec<Assignee> = self
            .list("/api/v1/iam/assignees/users", &[], value, token, deadline)
            .await?;
        for assignee in assignees {
            let id = checked(&assignee.id)?;
            let roles: Vec<Role> = self
                .list(
                    &format!("/api/v1/users/{id}/roles"),
                    &[],
                    array,
                    token,
                    deadline,
                )
                .await?;
            for role in roles {
                // Roles held through a group are read from the group, with the group named.
                if role.assignment_type.as_deref() == Some("GROUP") {
                    continue;
                }
                found
                    .entry(id.to_owned())
                    .or_default()
                    .insert(role.grant(None));
            }
        }
        let groups: Vec<Group> = self
            .list("/api/v1/groups", &[], array, token, deadline)
            .await?;
        for group in groups {
            let group_id = checked(&group.id)?;
            let roles: Vec<Role> = self
                .list(
                    &format!("/api/v1/groups/{group_id}/roles"),
                    &[],
                    array,
                    token,
                    deadline,
                )
                .await?;
            if roles.is_empty() {
                continue;
            }
            let members: Vec<User> = self
                .list(
                    &format!("/api/v1/groups/{group_id}/users"),
                    &[],
                    array,
                    token,
                    deadline,
                )
                .await?;
            for member in members {
                let id = checked(&member.id)?;
                let grants = found.entry(id.to_owned()).or_default();
                for role in &roles {
                    grants.insert(role.grant(Some(group_id)));
                }
            }
        }
        Ok(found
            .into_iter()
            .filter(|(_, roles)| !roles.is_empty())
            .map(|(user_id, roles)| Administrator {
                user_id,
                roles: roles.into_iter().collect(),
            })
            .collect())
    }

    /// One account's status, factors and groups; `None` when Okta has no such user.
    async fn account(
        &self,
        id: &str,
        engine: Option<Engine>,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Option<Account>, SourceError> {
        let id = checked(id)?;
        let Some(user) = self
            .object::<User>(&format!("/api/v1/users/{id}"), token, deadline)
            .await?
        else {
            return Ok(None);
        };
        if user.id != id {
            return Err(SourceError::InvalidResponse);
        }
        self.details(user, engine, token, deadline, false)
            .await
            .map(Some)
    }

    async fn details(
        &self,
        user: User,
        engine: Option<Engine>,
        token: &AccessToken,
        deadline: Instant,
        prefer_group_names: bool,
    ) -> Result<Account, SourceError> {
        let id = checked(&user.id)?;
        let factors: Vec<Factor> = self
            .list::<FactorItem>(
                &format!("/api/v1/users/{id}/factors"),
                &[],
                array,
                token,
                deadline,
            )
            .await?
            .into_iter()
            .map(|factor| Factor {
                factor_type: factor.factor_type,
                status: factor.status,
            })
            .collect();
        // The factor list shows only the factors the enrollment policy allows, so on Identity
        // Engine the authenticator enrollments are read too when no factor counts. Classic Engine
        // has no such API: its factor list is the whole record. When the engine is not known, a
        // 404 from the enrollments is not read as "none": it ends the read.
        let classic = engine == Some(Engine::Classic);
        let authenticator_enrollments = if classic || factors.iter().any(Factor::counts) {
            None
        } else {
            let enrollments: Vec<Enrollment> = self
                .list(
                    &format!("/api/v1/users/{id}/authenticator-enrollments"),
                    &[],
                    array,
                    token,
                    deadline,
                )
                .await?;
            Some(
                enrollments
                    .into_iter()
                    .map(|enrollment| AuthenticatorEnrollment {
                        authenticator_type: enrollment.authenticator_type,
                        key: enrollment.key,
                        status: enrollment.status,
                    })
                    .collect(),
            )
        };
        let groups: Vec<Group> = self
            .list(
                &format!("/api/v1/users/{id}/groups"),
                &[],
                array,
                token,
                deadline,
            )
            .await?;
        Ok(Account {
            user_id: user.id,
            login: user.profile.and_then(|profile| profile.login),
            status: user.status,
            factors,
            authenticator_enrollments,
            group_ids: groups
                .into_iter()
                .map(|group| {
                    if prefer_group_names && let Some(name) = group.profile.and_then(|p| p.name) {
                        return name;
                    }
                    group.id
                })
                .collect(),
        })
    }

    /// The authentication policy that holds the Okta Admin Console app, with its rules; `None`
    /// when no authentication policy holds it.
    async fn admin_console_policy(
        &self,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Option<AdminConsolePolicy>, SourceError> {
        let policies: Vec<Policy> = self
            .list(
                "/api/v1/policies",
                &[("type", ACCESS_POLICY)],
                array,
                token,
                deadline,
            )
            .await?;
        for policy in policies {
            let policy_id = checked(&policy.id)?;
            let apps: Vec<App> = self
                .list(
                    &format!("/api/v1/policies/{policy_id}/app"),
                    &[],
                    array,
                    token,
                    deadline,
                )
                .await?;
            let Some(app) = apps
                .into_iter()
                .find(|app| app.label.as_deref() == Some(ADMIN_CONSOLE_LABEL))
            else {
                continue;
            };
            let rules: Vec<Rule> = self
                .list(
                    &format!("/api/v1/policies/{policy_id}/rules"),
                    &[],
                    array,
                    token,
                    deadline,
                )
                .await?;
            return Ok(Some(AdminConsolePolicy {
                policy_id: policy.id,
                policy_name: policy.name,
                app_id: app.id,
                rules: rules.into_iter().map(PolicyRule::from).collect(),
            }));
        }
        Ok(None)
    }
}

pub async fn review_accounts(
    config: &super::Config,
) -> Option<Vec<open_compliance_connectors::ReviewIdentity>> {
    use crate::connector_contract::identity_evidence::Enrollment;
    use futures_util::{StreamExt, stream};
    let key = open_compliance_connectors::saved_settings::credential(
        crate::connector_contract::Provider::Okta,
        super::PRIVATE_KEY_FILE,
        &config.key_file,
        |pem| Some(super::PrivateKey::new(pem.to_owned())),
    )
    .await?;
    let client = &config.okta;
    let token = client
        .token_for_scope(
            &key,
            &config.client_id,
            config.key_id.as_deref(),
            USERS_SCOPE,
        )
        .await
        .ok()?;
    let deadline = super::deadline();
    let users = client
        .list::<User>("/api/v1/users", &[], array, &token, deadline)
        .await
        .ok()?;
    let engine = client.engine(deadline).await;
    let token = &token;
    let rows = stream::iter(users)
        .map(|mut user| async move {
            let display_name = user.profile.as_mut().and_then(|p| p.display_name.take());
            let email = user.profile.as_mut().and_then(|p| p.email.take());
            let last_activity = user.last_login;
            let blocked = matches!(user.status.as_str(), "SUSPENDED" | "DEPROVISIONED");
            let details = client
                .details(user, engine, token, deadline, true)
                .await
                .ok()?;
            let mfa = match super::rules::enrollment(&details) {
                Enrollment::Enrolled => Some(true),
                Enrollment::NotEnrolled => Some(false),
                Enrollment::Undetermined => None,
            };
            Some(open_compliance_connectors::ReviewIdentity {
                subject: Some(details.user_id.clone()),
                account: details.login.unwrap_or(details.user_id),
                user_name: None,
                display_name,
                email,
                roles: details.group_ids,
                mfa,
                last_activity,
                blocked,
                ..Default::default()
            })
        })
        .buffered(6)
        .collect::<Vec<_>>()
        .await;
    rows.into_iter().collect()
}

/// The filter that lists deactivated users, which `GET /api/v1/users` leaves out on its own.
const DEACTIVATED: &str = "status eq \"DEPROVISIONED\"";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DirectoryUser {
    id: String,
    status: String,
    created: Option<DateTime<Utc>>,
    status_changed: Option<DateTime<Utc>>,
    profile: Option<DirectoryProfile>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DirectoryProfile {
    email: Option<String>,
    login: Option<String>,
    display_name: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
    department: Option<String>,
    title: Option<String>,
}

impl DirectoryUser {
    fn account(self) -> DirectoryAccount {
        let profile = self.profile.unwrap_or_default();
        let name = profile
            .display_name
            .filter(|name| !name.trim().is_empty())
            .or_else(|| {
                let parts: Vec<String> = [profile.first_name, profile.last_name]
                    .into_iter()
                    .flatten()
                    .collect();
                (!parts.is_empty()).then(|| parts.join(" "))
            });
        DirectoryAccount {
            id: self.id,
            email: profile.email.or(profile.login),
            display_name: name,
            department: profile.department,
            title: profile.title,
            state: match self.status.as_str() {
                "SUSPENDED" | "DEPROVISIONED" => AccountState::Suspended,
                "STAGED" => AccountState::NotStarted,
                _ => AccountState::Active,
            },
            source_status: self.status,
            guest: false,
            start_date: None,
            created_on: self.created.map(|at| at.date_naive()),
            state_since: self.status_changed.map(|at| at.date_naive()),
        }
    }
}

/// Every account of the connected org, the deactivated ones included, for the people list.
pub async fn directory_people(
    config: &super::Config,
) -> Result<Vec<DirectoryAccount>, ReadFailure> {
    let failure = |error: SourceError| match error {
        SourceError::Authentication | SourceError::ScopeDenied => ReadFailure::Refused,
        SourceError::RateLimited => ReadFailure::RateLimited,
        _ => ReadFailure::Unavailable,
    };
    let key = open_compliance_connectors::saved_settings::credential(
        crate::connector_contract::Provider::Okta,
        super::PRIVATE_KEY_FILE,
        &config.key_file,
        |pem| Some(super::PrivateKey::new(pem.to_owned())),
    )
    .await
    .ok_or(ReadFailure::Refused)?;
    let client = &config.okta;
    let token = client
        .token_for_scope(
            &key,
            &config.client_id,
            config.key_id.as_deref(),
            USERS_SCOPE,
        )
        .await
        .map_err(|error| match error {
            super::TokenFailure::Key
            | super::TokenFailure::Refused
            | super::TokenFailure::Scope => ReadFailure::Refused,
            super::TokenFailure::Unavailable | super::TokenFailure::ResponseTooLarge => {
                ReadFailure::Unavailable
            }
        })?;
    let deadline = super::deadline();
    let mut users = client
        .list::<DirectoryUser>("/api/v1/users", &[], array, &token, deadline)
        .await
        .map_err(failure)?;
    // Read second and kept over the first list, so an account deactivated in between is not
    // reported as active.
    users.extend(
        client
            .list::<DirectoryUser>(
                "/api/v1/users",
                &[("filter", DEACTIVATED)],
                array,
                &token,
                deadline,
            )
            .await
            .map_err(failure)?,
    );
    Ok(users.into_iter().map(DirectoryUser::account).collect())
}
