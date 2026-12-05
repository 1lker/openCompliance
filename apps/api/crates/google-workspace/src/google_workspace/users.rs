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

use super::{AccountName, Directory, Outcome, SourceError, valid_id};

/// The fields of one user the rules read. `name/fullName` and the primary email are what operators
/// recognise each account by.
const FIELDS: &str = "users(id,customerId,primaryEmail,name/fullName,suspended,archived,isAdmin,isEnrolledIn2Sv,isEnforcedIn2Sv,orgUnitPath,lastLoginTime),nextPageToken";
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
    pub suspended: bool,
    pub archived: bool,
    #[serde(rename = "isEnrolledIn2Sv")]
    pub enrolled: bool,
    #[serde(rename = "isEnforcedIn2Sv")]
    pub enforced: bool,
    #[serde(default)]
    pub primary_email: Option<String>,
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
}

/// What the operator decided for the tests that read the user list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Parameters {
    excluded_accounts: BTreeSet<String>,
}

impl Parameters {
    /// Parameters naming accounts by their Directory user ID. `Configuration` when an ID cannot be
    /// one.
    pub fn new(excluded_accounts: Vec<String>) -> Result<Self, SourceError> {
        if excluded_accounts.iter().any(|id| !valid_id(id)) {
            return Err(SourceError::Configuration);
        }
        Ok(Self {
            excluded_accounts: excluded_accounts.into_iter().collect(),
        })
    }

    /// Accounts the operator excludes from the enrollment test, such as service accounts.
    pub fn excluded_accounts(&self) -> &BTreeSet<String> {
        &self.excluded_accounts
    }
}

impl Directory {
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
            if !valid_id(&user.user_id) || user.customer_id != customer_id {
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

#[cfg(test)]
mod tests;
