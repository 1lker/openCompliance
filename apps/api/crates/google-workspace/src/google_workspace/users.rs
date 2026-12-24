//! Every user of the customer, listed once, and the rules that read the list.
//!
//! The listing reads every page until no page token remains; an empty page that still carries a
//! token is not the end. A listing that did not finish gives no users at all, so a rule never
//! judges part of the directory.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use reqwest::header::HeaderValue;
use serde::Deserialize;
use tokio::time::Instant;

use super::{AccountName, Directory, Outcome, SourceError, valid_directory_id};

/// The fields of one user the rules read. `name/fullName` and the primary email are what operators
/// recognise each account by.
const FIELDS: &str = "users(id,customerId,primaryEmail,aliases,nonEditableAliases,name/fullName,suspended,archived,isAdmin,isDelegatedAdmin,isEnrolledIn2Sv,isEnforcedIn2Sv,orgUnitPath,lastLoginTime),nextPageToken";
/// The most users Google returns on one page of `users.list`, from
/// <https://developers.google.com/workspace/admin/directory/v1/limits>.
const PAGE_SIZE: &str = "500";

/// One account of the Directory, with the settings Google reports for it.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct User {
    #[serde(rename = "id")]
    pub user_id: String,
    pub customer_id: String,
    #[serde(rename = "isAdmin")]
    pub super_admin: bool,
    /// Whether the account holds an administrator role other than super admin.
    #[serde(default, rename = "isDelegatedAdmin")]
    pub delegated_admin: bool,
    pub suspended: bool,
    pub archived: bool,
    #[serde(rename = "isEnrolledIn2Sv")]
    pub enrolled: bool,
    #[serde(rename = "isEnforcedIn2Sv")]
    pub enforced: bool,
    #[serde(default)]
    pub primary_email: Option<String>,
    /// The other addresses that reach the account: the aliases an administrator gave it and
    /// those Google derives from the domain's own aliases.
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub non_editable_aliases: Vec<String>,
    #[serde(default)]
    pub name: Option<AccountName>,
    /// The organizational unit the account sits in, such as `/Engineering`.
    #[serde(default)]
    pub org_unit_path: Option<String>,
    /// When the account last signed in. Google reports 1 January 1970 for an account that never
    /// has.
    #[serde(default)]
    pub last_login_time: Option<DateTime<Utc>>,
}

impl User {
    /// Whether the account can sign in: neither suspended nor archived.
    pub fn active(&self) -> bool {
        !self.suspended && !self.archived
    }

    /// The role an access review and the account list name for the account.
    pub fn role(&self) -> &'static str {
        if self.super_admin {
            "Super admin"
        } else if self.delegated_admin {
            "Delegated admin"
        } else {
            "User"
        }
    }
}

/// What the operator decided for the tests that read the user list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parameters {
    excluded_accounts: BTreeSet<String>,
    break_glass_accounts: BTreeSet<String>,
    min_super_admins: usize,
    max_super_admins: usize,
}

impl Default for Parameters {
    fn default() -> Self {
        Self {
            excluded_accounts: BTreeSet::new(),
            break_glass_accounts: BTreeSet::new(),
            min_super_admins: Self::DEFAULT_MIN_SUPER_ADMINS,
            max_super_admins: Self::DEFAULT_MAX_SUPER_ADMINS,
        }
    }
}

impl Parameters {
    /// The fewest active super admins the CISA SCuBA Google Workspace baseline allows
    /// (GWS.COMMONCONTROLS.6.2v1: "Keep 2 to 8 super admin accounts"), so that one lock-out does not
    /// cut the tenant off.
    pub const DEFAULT_MIN_SUPER_ADMINS: usize = 2;
    /// The most active super admins the same baseline allows, break-glass accounts not counted.
    pub const DEFAULT_MAX_SUPER_ADMINS: usize = 8;

    /// Parameters naming accounts by their Directory user ID. `Configuration` when an ID cannot be
    /// one.
    pub fn new(excluded_accounts: Vec<String>) -> Result<Self, SourceError> {
        Ok(Self {
            excluded_accounts: user_ids(excluded_accounts)?,
            ..Self::default()
        })
    }

    /// The accounts the operator keeps for emergencies; the super admin count leaves them out.
    pub fn with_break_glass_accounts(mut self, ids: Vec<String>) -> Result<Self, SourceError> {
        self.break_glass_accounts = user_ids(ids)?;
        Ok(self)
    }

    /// The range the number of active super admins must be in. `Configuration` when `min` is
    /// above `max`.
    pub fn with_super_admin_limits(mut self, min: usize, max: usize) -> Result<Self, SourceError> {
        if min > max {
            return Err(SourceError::Configuration);
        }
        self.min_super_admins = min;
        self.max_super_admins = max;
        Ok(self)
    }

    /// Accounts the operator excludes from the enrollment test, such as service accounts.
    pub fn excluded_accounts(&self) -> &BTreeSet<String> {
        &self.excluded_accounts
    }

    pub fn break_glass_accounts(&self) -> &BTreeSet<String> {
        &self.break_glass_accounts
    }

    pub fn min_super_admins(&self) -> usize {
        self.min_super_admins
    }

    pub fn max_super_admins(&self) -> usize {
        self.max_super_admins
    }
}

fn user_ids(ids: Vec<String>) -> Result<BTreeSet<String>, SourceError> {
    if ids.iter().any(|id| !valid_directory_id(id)) {
        return Err(SourceError::Configuration);
    }
    Ok(ids.into_iter().collect())
}

/// The fields of one user the people list keeps, all within the user scope the tests already use.
const PERSON_FIELDS: &str = "users(id,customerId,primaryEmail,name/fullName,suspended,archived,creationTime,organizations(department,title,primary)),nextPageToken";

/// One account as the people list reads it.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Person {
    #[serde(rename = "id")]
    pub user_id: String,
    customer_id: String,
    pub primary_email: Option<String>,
    pub name: Option<AccountName>,
    pub suspended: bool,
    pub archived: bool,
    pub creation_time: Option<DateTime<Utc>>,
    #[serde(default)]
    organizations: Vec<Organization>,
}

#[derive(Clone, Debug, Deserialize)]
struct Organization {
    department: Option<String>,
    title: Option<String>,
    #[serde(default)]
    primary: bool,
}

impl Person {
    /// The department and title of the user's primary organization, or of the only one.
    pub fn position(&self) -> (Option<&str>, Option<&str>) {
        let organization = self
            .organizations
            .iter()
            .find(|organization| organization.primary)
            .or(self.organizations.first());
        (
            organization.and_then(|organization| organization.department.as_deref()),
            organization.and_then(|organization| organization.title.as_deref()),
        )
    }
}

impl Directory {
    /// Every user of `customer_id` with what the people list keeps. `InvalidResponse` when Google
    /// names a user of another customer or an ID that cannot be one.
    pub(super) async fn list_people(
        &self,
        customer_id: &str,
        authorization: &HeaderValue,
        deadline: Instant,
    ) -> Result<Vec<Person>, SourceError> {
        let listed: Vec<Person> = self
            .pages(
                &["users"],
                PERSON_FIELDS,
                &[
                    ("customer", customer_id),
                    ("viewType", "admin_view"),
                    ("maxResults", PAGE_SIZE),
                ],
                authorization,
                deadline,
            )
            .await?;
        if listed
            .iter()
            .any(|person| !valid_directory_id(&person.user_id) || person.customer_id != customer_id)
        {
            return Err(SourceError::InvalidResponse);
        }
        Ok(listed)
    }

    /// Every user of `customer_id`, ordered by ID. `InvalidResponse` when Google names a user of
    /// another customer, an ID that cannot be one, or two different users under one ID.
    pub(super) async fn list_users(
        &self,
        customer_id: &str,
        authorization: &HeaderValue,
        deadline: Instant,
    ) -> Result<Vec<User>, SourceError> {
        let listed: Vec<User> = self
            .pages(
                &["users"],
                FIELDS,
                &[
                    ("customer", customer_id),
                    ("viewType", "admin_view"),
                    ("maxResults", PAGE_SIZE),
                ],
                authorization,
                deadline,
            )
            .await?;
        let mut users: BTreeMap<String, User> = BTreeMap::new();
        for user in listed {
            if !valid_directory_id(&user.user_id) || user.customer_id != customer_id {
                return Err(SourceError::InvalidResponse);
            }
            // A user renamed while the listing was read can come twice; the same facts twice are
            // one user.
            match users.get(&user.user_id) {
                Some(seen) if *seen != user => return Err(SourceError::InvalidResponse),
                Some(_) => {}
                None => {
                    users.insert(user.user_id.clone(), user);
                }
            }
        }
        Ok(users.into_values().collect())
    }
}

/// The enrollment rule over a complete listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enrollment {
    pub outcome: Outcome,
    /// Active accounts the rule judged.
    pub evaluated: usize,
    pub enrolled: usize,
    /// Active accounts that are not enrolled, which fail the rule.
    pub not_enrolled: Vec<User>,
    /// Excluded accounts the listing contains, in whatever state.
    pub excluded: Vec<User>,
    /// Excluded accounts the listing does not contain.
    pub excluded_unlisted: Vec<String>,
    /// Accounts that cannot sign in and are not judged.
    pub suspended: usize,
    pub archived: usize,
}

/// Every active user, other than the excluded accounts, must be enrolled in 2-Step Verification.
/// A listing with no user, or none to judge, is not evidence of a pass.
pub fn evaluate_enrollment(users: &[User], parameters: &Parameters) -> Enrollment {
    let mut enrollment = Enrollment {
        outcome: Outcome::InsufficientEvidence,
        evaluated: 0,
        enrolled: 0,
        not_enrolled: Vec::new(),
        excluded: Vec::new(),
        excluded_unlisted: parameters
            .excluded_accounts
            .iter()
            .filter(|id| users.iter().all(|user| &user.user_id != *id))
            .cloned()
            .collect(),
        suspended: 0,
        archived: 0,
    };
    for user in users {
        if parameters.excluded_accounts.contains(&user.user_id) {
            enrollment.excluded.push(user.clone());
        } else if user.suspended {
            enrollment.suspended += 1;
        } else if user.archived {
            enrollment.archived += 1;
        } else {
            enrollment.evaluated += 1;
            if user.enrolled {
                enrollment.enrolled += 1;
            } else {
                enrollment.not_enrolled.push(user.clone());
            }
        }
    }
    enrollment.outcome = if users.is_empty() {
        Outcome::InsufficientEvidence
    } else if !enrollment.not_enrolled.is_empty() {
        Outcome::Failed
    } else if enrollment.evaluated == 0 {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    enrollment
}

/// The super admin count rule over a complete listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuperAdmins {
    pub outcome: Outcome,
    /// Active super admins that count, ordered by user ID.
    pub counted: Vec<User>,
    /// Break-glass accounts the listing contains, in whatever state, which are not counted.
    pub break_glass: Vec<User>,
    /// Break-glass accounts the listing does not contain.
    pub break_glass_unlisted: Vec<String>,
    pub min: usize,
    pub max: usize,
}

/// The number of active super admins, break-glass accounts left out, must be at least the minimum
/// and at most the maximum. Counted from the full listing rather than a search for
/// administrators, because Google's search index can lag behind the directory. A listing with no
/// user is not evidence of any count.
pub fn evaluate_super_admins(users: &[User], parameters: &Parameters) -> SuperAdmins {
    let (break_glass, counted): (Vec<User>, Vec<User>) = users
        .iter()
        .filter(|user| {
            parameters.break_glass_accounts.contains(&user.user_id)
                || (user.super_admin && user.active())
        })
        .cloned()
        .partition(|user| parameters.break_glass_accounts.contains(&user.user_id));
    let count = counted.len();
    let outcome = if users.is_empty() {
        Outcome::InsufficientEvidence
    } else if count < parameters.min_super_admins || count > parameters.max_super_admins {
        Outcome::Failed
    } else {
        Outcome::Passed
    };
    SuperAdmins {
        outcome,
        counted,
        break_glass,
        break_glass_unlisted: parameters
            .break_glass_accounts
            .iter()
            .filter(|id| users.iter().all(|user| &user.user_id != *id))
            .cloned()
            .collect(),
        min: parameters.min_super_admins,
        max: parameters.max_super_admins,
    }
}

#[cfg(test)]
mod tests;
