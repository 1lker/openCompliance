//! The Google Workspace tests that read the full user list: 2-Step Verification enrollment of
//! every active user. Each is a pure function of one reading, so a stored record carries every
//! input and replays offline to the outcome the run recorded.
//!
//! A record lists the accounts that decide the outcome in full: every account that fails, and
//! every account the operator excluded. The accounts that pass are counted per organizational
//! unit, because one exported record holds at most 64 KiB.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use open_compliance_google_workspace::{
    self as directory, READ_SCOPE, Reading, SourceError,
    users::{self, Parameters, User},
};

use super::{
    CheckResult, Collection, CollectionRun, Coverage, Observation, Outcome, Provider, RuleIdentity,
    Target,
    catalog::{CatalogRule, RuleVersion},
    google::reason,
};

pub const ALL_USERS_2SV: RuleIdentity = RuleIdentity {
    id: "google-workspace.all-users-2sv",
    version: "google-workspace.all-users-2sv@1",
    provider: Provider::GoogleWorkspace,
    permissions: &[READ_SCOPE],
    check_prefix: "google-all-users-2sv",
    record_addressed: true,
    title: "Every active user enrolled in 2-Step Verification",
    statement: "Every active Google Workspace user, other than the accounts the operator excluded, must be enrolled in 2-Step Verification. Suspended and archived users are counted separately.",
};

pub const ALL_USERS_2SV_CATALOG: CatalogRule = CatalogRule {
    rule: ALL_USERS_2SV,
    resource_scope: "Every user of the connected Google Workspace tenant, read from the Directory user list, except the accounts the operator excluded.",
    how_to_fix: "Ask each listed user to enroll in 2-Step Verification, and enforce it for every organizational unit in the Google Admin console under Security, Authentication, 2-Step Verification. Exclude only service accounts, by their user ID, in the connector's excluded accounts setting. When evidence is insufficient, reconnect Google Workspace with every requested read-only scope and run the check again.",
    versions: &[RuleVersion {
        version: ALL_USERS_2SV.version,
        checks: "Reads every user of the tenant and checks that each active user, one that is neither suspended nor archived, is enrolled in 2-Step Verification. The record shows how many active users are enrolled in each organizational unit and lists every user that is not enrolled and every excluded account.",
        passes_when: "The user list was read in full, at least one active user was judged, and every active user outside the excluded accounts is enrolled in 2-Step Verification.",
        fails_when: "An active user outside the excluded accounts is not enrolled in 2-Step Verification.",
        insufficient_when: "The user list could not be read in full, for example because the read-only user scope was not granted, Google limited requests or was unavailable, the list is empty, or no active user was left to judge.",
    }],
};

const COLLECTOR_VERSION: &str = "google-directory-users-collector@1";
const SOURCE: &str = "Google Admin SDK Directory API users.list";

fn evaluated(outcome: directory::Outcome) -> Outcome {
    match outcome {
        directory::Outcome::Passed => Outcome::Passed,
        directory::Outcome::Failed => Outcome::Failed,
        directory::Outcome::InsufficientEvidence => Outcome::InsufficientEvidence,
    }
}

/// The run behind every result of one reading.
pub struct Run<'a> {
    pub customer: &'a str,
    /// The scopes Google granted this connection.
    pub granted: &'a [String],
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
}

impl Run<'_> {
    fn collection(&self, rule: RuleIdentity, coverage: Coverage) -> Collection {
        Collection {
            rule,
            target: Target {
                id: self.customer.to_owned(),
                name: format!("Google Workspace {}", self.customer),
            },
            run: CollectionRun {
                requested_scope: vec![self.customer.to_owned()],
                window_from: None,
                as_of: self.finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at: self.started_at,
                finished_at: self.finished_at,
            },
            coverage,
        }
    }

    fn observation(&self, key: String, label: &str, detail: String, source: String) -> Observation {
        Observation {
            key,
            label: label.to_owned(),
            detail,
            source,
            observed_at: self.finished_at,
        }
    }

    /// Why a list is missing: the scope Google was not granted, or what went wrong reading it.
    fn gap(&self, rule: &RuleIdentity, error: SourceError) -> Vec<Observation> {
        let missing: Vec<&str> = rule
            .permissions
            .iter()
            .copied()
            .filter(|scope| !self.granted.iter().any(|granted| granted == scope))
            .collect();
        let detail = if missing.is_empty() {
            format!("Google could not be read in full: {error}.")
        } else {
            format!(
                "This connection was not granted {}. Reconnect Google Workspace, approve every requested read-only scope and run the check again.",
                missing.join(" and ")
            )
        };
        vec![self.observation(
            "evidence-gap".to_owned(),
            "Evidence gap",
            detail,
            "Open Compliance Google Workspace connection".to_owned(),
        )]
    }
}

/// How one account is named for a reader: its full name and email, or whichever Google gave.
pub fn who(user: &User) -> String {
    let name = user
        .name
        .as_ref()
        .and_then(|name| name.full_name.as_deref())
        .filter(|name| !name.is_empty());
    match (name, user.primary_email.as_deref()) {
        (Some(name), Some(email)) => format!("{name} ({email})"),
        (Some(value), None) | (None, Some(value)) => value.to_owned(),
        (None, None) => format!("User {}", user.user_id),
    }
}

fn unit(user: &User) -> &str {
    user.org_unit_path.as_deref().unwrap_or("no unit reported")
}

fn enrolled_text(user: &User) -> &'static str {
    if user.enrolled {
        "enrolled"
    } else {
        "not enrolled"
    }
}

fn enforced_text(user: &User) -> &'static str {
    if user.enforced {
        "enforced"
    } else {
        "not enforced"
    }
}

/// The enrollment rule over one reading.
pub fn all_users_result(run: &Run<'_>, reading: &Reading, parameters: &Parameters) -> CheckResult {
    let customer = run.customer;
    let users = match &reading.users {
        Ok(users) => users,
        Err(error) => {
            return CheckResult::new(
                run.collection(ALL_USERS_2SV, Coverage::interrupted(false, reason(*error))),
                Outcome::InsufficientEvidence,
                run.gap(&ALL_USERS_2SV, *error),
                format!(
                    "2-Step Verification enrollment of the users of Google Workspace {customer} could not be judged."
                ),
            );
        }
    };
    let enrollment = users::evaluate_enrollment(users, parameters);
    let mut facts = vec![run.observation(
        "summary".to_owned(),
        "Active users enrolled in 2-Step Verification",
        format!(
            "{} of {} active users are enrolled. Not judged: {} suspended, {} archived and {} excluded accounts.",
            enrollment.enrolled,
            enrollment.evaluated,
            enrollment.suspended,
            enrollment.archived,
            enrollment.excluded.len(),
        ),
        SOURCE.to_owned(),
    )];
    // Active users per unit: how many, how many enrolled, how many with enforcement on.
    let mut units: BTreeMap<&str, [usize; 3]> = BTreeMap::new();
    for user in users {
        let excluded = parameters.excluded_accounts().contains(&user.user_id);
        if user.active() && !excluded {
            let counts = units.entry(unit(user)).or_default();
            counts[0] += 1;
            counts[1] += usize::from(user.enrolled);
            counts[2] += usize::from(user.enforced);
        }
    }
    facts.extend(units.into_iter().map(|(path, [active, enrolled, enforced])| {
        run.observation(
            format!("unit-{path}"),
            "Organizational unit",
            format!(
                "{enrolled} of {active} active users in {path} are enrolled; {enforced} have enforcement on."
            ),
            format!("{SOURCE}, organizational unit {path}"),
        )
    }));
    facts.extend(enrollment.not_enrolled.iter().map(|user| {
        run.observation(
            format!("user-{}", user.user_id),
            "Active user not enrolled",
            format!(
                "{} in {} is not enrolled in 2-Step Verification; enforcement is {}.",
                who(user),
                unit(user),
                if user.enforced { "on" } else { "off" },
            ),
            format!("{SOURCE}, user {}", user.user_id),
        )
    }));
    facts.extend(enrollment.excluded.iter().map(|user| {
        run.observation(
            format!("excluded-{}", user.user_id),
            "Excluded account",
            format!(
                "{} is excluded by the operator and not judged. It is {} and {}.",
                who(user),
                enrolled_text(user),
                enforced_text(user),
            ),
            format!("{SOURCE}, user {}", user.user_id),
        )
    }));
    facts.extend(enrollment.excluded_unlisted.iter().map(|id| {
        run.observation(
            format!("excluded-{id}"),
            "Excluded account not found",
            format!("The operator excluded user ID {id}, which the user list does not contain."),
            "Open Compliance Google Workspace connection".to_owned(),
        )
    }));
    CheckResult::new(
        run.collection(ALL_USERS_2SV, Coverage::complete()),
        evaluated(enrollment.outcome),
        facts,
        format!(
            "2-Step Verification enrollment of {} active users in Google Workspace {customer}.",
            enrollment.evaluated
        ),
    )
}

#[cfg(test)]
mod tests;
