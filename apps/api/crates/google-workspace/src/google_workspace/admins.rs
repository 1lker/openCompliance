//! Administrator discovery from role assignments and the 2-Step Verification rule over the
//! operator-confirmed administrator roster.
//!
//! Role assignments name every administrator: a user who holds the super admin role or a
//! delegated role, directly or through a group. Discovery reads every page of roles, role
//! assignments and group members until no page token remains; an empty page that still carries
//! a token is not the end.

use std::collections::{BTreeMap, BTreeSet};

use reqwest::header::HeaderValue;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::time::Instant;
use url::Url;

use super::{
    AccountObservation, COLLECTION_TIMEOUT, Directory, GROUP_MEMBER_SCOPE, MAX_BODY,
    MAX_TOKEN_LENGTH, Outcome, READ_SCOPE, ROLE_SCOPE, SourceError, bearer, valid_id,
};

pub const RULE_VERSION: &str = "google-workspace.selected-super-admin-2sv@2";

/// The largest page Google documents for roles, role assignments and group members.
const MAX_PAGE_ITEMS: usize = 200;

/// One administrator as role assignments name them.
#[derive(utoipa::ToSchema, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GoogleDirectoryAdministrator)]
pub struct Administrator {
    pub user_id: String,
    /// Holds the super admin role.
    pub super_admin: bool,
    /// Holds a delegated administrator role.
    pub delegated: bool,
    /// Holds a role through a group rather than only directly.
    pub via_group: bool,
}

/// Facts of one collection: who role assignments name, and the settings of each account read.
pub struct Collection {
    pub administrators: Result<Vec<Administrator>, SourceError>,
    pub accounts: Result<Vec<AccountObservation>, SourceError>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page<T> {
    #[serde(
        default = "Vec::new",
        alias = "members",
        alias = "users",
        alias = "policies"
    )]
    items: Vec<T>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Role {
    role_id: String,
    #[serde(default)]
    is_super_admin_role: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Assignment {
    role_id: String,
    assigned_to: String,
    assignee_type: Option<String>,
}

#[derive(Deserialize)]
struct Member {
    id: String,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize)]
struct ErrorBody {
    error: ErrorDetail,
}

#[derive(Deserialize)]
struct ErrorDetail {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    errors: Vec<ErrorReason>,
}

#[derive(Deserialize)]
struct ErrorReason {
    reason: Option<String>,
}

/// Whether a 403 body names a quota or rate limit rather than a missing permission.
pub(super) fn quota_error(body: &[u8]) -> bool {
    serde_json::from_slice::<ErrorBody>(body).is_ok_and(|body| {
        body.error.status.as_deref() == Some("RESOURCE_EXHAUSTED")
            || body.error.errors.iter().any(|error| {
                matches!(
                    error.reason.as_deref(),
                    Some("rateLimitExceeded" | "userRateLimitExceeded" | "quotaExceeded")
                )
            })
    })
}

impl Directory {
    /// Discovers the administrators of `customer_id`, then reads the settings of every
    /// discovered and every `expected` account. A part whose scope was not granted is not read
    /// and reports [`SourceError::ScopeDenied`].
    pub async fn collect_admins(
        &self,
        customer_id: &str,
        expected: &[String],
        granted: &[String],
        access_token: &str,
    ) -> Collection {
        let authorization = match bearer(access_token) {
            Ok(authorization) => authorization,
            Err(error) => {
                return Collection {
                    administrators: Err(error),
                    accounts: Err(error),
                };
            }
        };
        let granted = |scope: &str| granted.iter().any(|item| item == scope);
        let deadline = Instant::now() + COLLECTION_TIMEOUT;
        let administrators = if granted(ROLE_SCOPE) {
            tokio::time::timeout_at(
                deadline,
                self.discover(
                    customer_id,
                    granted(GROUP_MEMBER_SCOPE),
                    &authorization,
                    deadline,
                ),
            )
            .await
            .unwrap_or(Err(SourceError::Unavailable))
        } else {
            Err(SourceError::ScopeDenied)
        };
        let mut ids: BTreeSet<&str> = expected.iter().map(String::as_str).collect();
        if let Ok(found) = &administrators {
            ids.extend(found.iter().map(|admin| admin.user_id.as_str()));
        }
        let accounts = if !granted(READ_SCOPE) {
            Err(SourceError::ScopeDenied)
        } else {
            tokio::time::timeout_at(deadline, async {
                let mut accounts = Vec::with_capacity(ids.len());
                for id in ids {
                    if !valid_id(id) {
                        return Err(SourceError::InvalidResponse);
                    }
                    accounts.extend(
                        self.read_account(customer_id, id, &authorization, deadline)
                            .await?,
                    );
                }
                Ok(accounts)
            })
            .await
            .unwrap_or(Err(SourceError::Unavailable))
        };
        Collection {
            administrators,
            accounts,
        }
    }

    async fn discover(
        &self,
        customer_id: &str,
        groups_granted: bool,
        authorization: &HeaderValue,
        deadline: Instant,
    ) -> Result<Vec<Administrator>, SourceError> {
        let customer = ["customer", customer_id];
        let roles: BTreeMap<String, bool> = self
            .pages::<Role>(
                &[customer[0], customer[1], "roles"],
                "items(roleId,isSuperAdminRole),nextPageToken",
                &[],
                authorization,
                deadline,
            )
            .await?
            .into_iter()
            .map(|role| (role.role_id, role.is_super_admin_role))
            .collect();
        let assignments = self
            .pages::<Assignment>(
                &[customer[0], customer[1], "roleassignments"],
                "items(roleId,assignedTo,assigneeType),nextPageToken",
                &[],
                authorization,
                deadline,
            )
            .await?;
        let mut found: BTreeMap<String, Administrator> = BTreeMap::new();
        let mut groups: BTreeMap<String, bool> = BTreeMap::new();
        let mut grant = |user: &str, super_admin: bool, via_group: bool| {
            let admin = found
                .entry(user.to_owned())
                .or_insert_with(|| Administrator {
                    user_id: user.to_owned(),
                    super_admin: false,
                    delegated: false,
                    via_group: false,
                });
            admin.super_admin |= super_admin;
            admin.delegated |= !super_admin;
            admin.via_group |= via_group;
        };
        for assignment in &assignments {
            if !valid_id(&assignment.assigned_to) || !valid_id(&assignment.role_id) {
                return Err(SourceError::InvalidResponse);
            }
            // A role the role list did not name is still an administrator role.
            let super_admin = roles.get(&assignment.role_id).copied().unwrap_or_default();
            match assignment.assignee_type.as_deref() {
                None | Some("user") => grant(&assignment.assigned_to, super_admin, false),
                Some("group") => {
                    *groups.entry(assignment.assigned_to.clone()).or_default() |= super_admin;
                }
                Some(_) => return Err(SourceError::InvalidResponse),
            }
        }
        if !groups.is_empty() && !groups_granted {
            return Err(SourceError::ScopeDenied);
        }
        for (group, super_admin) in groups {
            let members = self
                .pages::<Member>(
                    &["groups", &group, "members"],
                    "members(id,type),nextPageToken",
                    &[("includeDerivedMembership", "true")],
                    authorization,
                    deadline,
                )
                .await?;
            for member in members {
                match member.kind.as_str() {
                    "USER" if valid_id(&member.id) => grant(&member.id, super_admin, true),
                    // Derived membership already lists the users of nested groups.
                    "GROUP" => {}
                    _ => return Err(SourceError::InvalidResponse),
                }
            }
        }
        Ok(found.into_values().collect())
    }

    /// Every item of a paged list under the Directory API, read until no page token remains.
    pub(super) async fn pages<T: DeserializeOwned>(
        &self,
        path: &[&str],
        fields: &str,
        extra: &[(&str, &str)],
        authorization: &HeaderValue,
        deadline: Instant,
    ) -> Result<Vec<T>, SourceError> {
        self.pages_at(
            self.directory_url(path),
            fields,
            extra,
            authorization,
            deadline,
        )
        .await
    }

    /// Every item of a paged list read from `url`, until no page token remains.
    pub(super) async fn pages_at<T: DeserializeOwned>(
        &self,
        url: Url,
        fields: &str,
        extra: &[(&str, &str)],
        authorization: &HeaderValue,
        deadline: Instant,
    ) -> Result<Vec<T>, SourceError> {
        let mut items = Vec::new();
        let mut token: Option<String> = None;
        let mut seen = BTreeSet::new();
        loop {
            let mut query: Vec<(&str, &str)> = vec![("fields", fields)];
            query.extend_from_slice(extra);
            if let Some(token) = &token {
                query.push(("pageToken", token));
            }
            let bytes = self
                .fetch(
                    url.clone(),
                    &query,
                    authorization,
                    MAX_PAGE_ITEMS * MAX_BODY,
                    deadline,
                )
                .await?
                .ok_or(SourceError::ScopeDenied)?;
            let page: Page<T> =
                serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
            items.extend(page.items);
            match page.next_page_token.filter(|next| !next.is_empty()) {
                None => return Ok(items),
                Some(next) => {
                    if next.len() > MAX_TOKEN_LENGTH
                        || !next.bytes().all(|byte| byte.is_ascii_graphic())
                        || !seen.insert(next.clone())
                    {
                        return Err(SourceError::InvalidResponse);
                    }
                    token = Some(next);
                }
            }
        }
    }
}

/// How many of the evaluated administrators satisfy one part of the rule.
#[derive(utoipa::ToSchema, Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GoogleTwoStepPart)]
pub struct Part {
    pub satisfied: usize,
    pub total: usize,
}

impl Part {
    pub fn passed(self) -> bool {
        self.total > 0 && self.satisfied == self.total
    }
}

/// The rule over the expected roster. Enrollment and enforcement are evaluated as separate
/// parts. Suspended and archived accounts cannot sign in and are reported on their own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evaluation {
    pub outcome: Outcome,
    pub enrollment: Part,
    pub enforcement: Part,
    pub suspended: Vec<String>,
    pub archived: Vec<String>,
    /// Expected accounts the Directory returned no settings for.
    pub unread: Vec<String>,
}

/// `complete` says discovery and every read finished and the roster has no open difference.
pub fn evaluate(
    customer_id: &str,
    expected: &[String],
    observations: &[AccountObservation],
    complete: bool,
) -> Evaluation {
    let mut enrollment = Part {
        satisfied: 0,
        total: 0,
    };
    let mut enforcement = enrollment;
    let mut suspended = Vec::new();
    let mut archived = Vec::new();
    let mut unread = Vec::new();
    for id in expected {
        let Some(account) = observations
            .iter()
            .find(|account| &account.user_id == id && account.customer_id == customer_id)
        else {
            unread.push(id.clone());
            continue;
        };
        if account.suspended {
            suspended.push(id.clone());
        }
        if account.archived {
            archived.push(id.clone());
        }
        if account.suspended || account.archived {
            continue;
        }
        enrollment.total += 1;
        enforcement.total += 1;
        enrollment.satisfied += usize::from(account.enrolled);
        enforcement.satisfied += usize::from(account.enforced);
    }
    let failed =
        enrollment.satisfied < enrollment.total || enforcement.satisfied < enforcement.total;
    let outcome = if failed {
        Outcome::Failed
    } else if complete && unread.is_empty() && enrollment.passed() && enforcement.passed() {
        Outcome::Passed
    } else {
        Outcome::InsufficientEvidence
    };
    Evaluation {
        outcome,
        enrollment,
        enforcement,
        suspended,
        archived,
        unread,
    }
}

/// How the discovered administrators differ from the operator-confirmed roster.
#[derive(utoipa::ToSchema, Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[schema(as = GoogleRosterDifferenceKind)]
pub enum DifferenceKind {
    /// Became an administrator after the first complete discovery and is not in the roster.
    New,
    /// In the roster but no longer holds an administrator role.
    Removed,
    /// Already an administrator at the first complete discovery but not in the roster.
    Unexpected,
}

#[derive(utoipa::ToSchema, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GoogleRosterDifference)]
pub struct Difference {
    pub user_id: String,
    pub kind: DifferenceKind,
}

/// The roles an administrator holds, as an exclusion records them.
#[derive(utoipa::ToSchema, Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GoogleAdministratorRoles)]
pub struct Roles {
    pub super_admin: bool,
    pub delegated: bool,
    pub via_group: bool,
}

impl Roles {
    pub fn of(administrator: &Administrator) -> Self {
        Self {
            super_admin: administrator.super_admin,
            delegated: administrator.delegated,
            via_group: administrator.via_group,
        }
    }

    /// Whether these roles include one `covered` does not.
    pub fn exceed(self, covered: Self) -> bool {
        (self.super_admin && !covered.super_admin)
            || (self.delegated && !covered.delegated)
            || (self.via_group && !covered.via_group)
    }
}

/// Every difference between `discovered` and the roster. An exclusion covers the roles it was
/// decided on: an excluded account found with a role it did not hold then is new again.
/// `is_new` tells a new administrator from an unexpected one.
pub fn differences(
    expected: &BTreeSet<String>,
    excluded: &BTreeMap<String, Roles>,
    discovered: &[Administrator],
    is_new: impl Fn(&str) -> bool,
) -> Vec<Difference> {
    let found: BTreeSet<&str> = discovered
        .iter()
        .map(|admin| admin.user_id.as_str())
        .collect();
    let mut differences: Vec<Difference> = discovered
        .iter()
        .filter(|admin| !expected.contains(&admin.user_id))
        .filter_map(|admin| {
            let kind = match excluded.get(&admin.user_id) {
                Some(covered) if !Roles::of(admin).exceed(*covered) => return None,
                Some(_) => DifferenceKind::New,
                None if is_new(&admin.user_id) => DifferenceKind::New,
                None => DifferenceKind::Unexpected,
            };
            Some(Difference {
                user_id: admin.user_id.clone(),
                kind,
            })
        })
        .collect();
    differences.extend(
        expected
            .iter()
            .filter(|id| !found.contains(id.as_str()))
            .map(|id| Difference {
                user_id: id.clone(),
                kind: DifferenceKind::Removed,
            }),
    );
    differences.sort_by(|a, b| a.user_id.cmp(&b.user_id));
    differences.dedup_by(|a, b| a.user_id == b.user_id);
    differences
}
