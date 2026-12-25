//! The IAM user and policy tests: MFA for console users and for administrators, and no
//! custom policy that grants full administrator access.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde_json::Value;

use super::{Evaluation, Fact, Failure, Gap, IamFacts, REPORT, account_findings, fact, yes_no};
use crate::{
    aws_connector::{
        essential_eight_settings::{to_judged_value, unreadable_judged},
        posture_settings::{AccessKeys, key_age_days, max_key_age},
        rules,
        source::{AccessKey, Authorization, CallError, ManagedPolicy, Principal},
    },
    connector_contract::{Coverage, FailingResource, Outcome},
    test_settings::Settings,
};

pub(super) const AUTHORIZATION: &str = "IAM GetAccountAuthorizationDetails";
/// The AWS managed policy that allows every action on every resource, after the partition.
pub(crate) const ADMINISTRATOR_ACCESS: &str = ":iam::aws:policy/AdministratorAccess";
/// An AWS managed policy's ARN carries `aws` where a customer managed one carries the
/// account ID.
const AWS_MANAGED: &str = ":iam::aws:policy/";
/// The values of `Action` and `Resource` that name every action and every resource.
const EVERY_ACTION: &[&str] = &["*", "*:*"];
const EVERY_RESOURCE: &[&str] = &["*"];

/// The account's users, groups, roles and managed policies, read once for the tests that
/// use them.
#[derive(Clone, Debug, Default)]
pub(crate) struct Authorizations {
    users: Vec<Principal>,
    groups: BTreeMap<String, Principal>,
    roles: Vec<Principal>,
    policies: BTreeMap<String, ManagedPolicy>,
}

impl Authorizations {
    pub(crate) fn new(items: Vec<Authorization>) -> Self {
        let mut read = Self::default();
        for item in items {
            match item {
                Authorization::User(user) => read.users.push(user),
                Authorization::Group(group) => {
                    read.groups.insert(group.name.clone(), group);
                }
                Authorization::Role(role) => read.roles.push(role),
                Authorization::Policy(policy) => {
                    read.policies.insert(policy.arn.clone(), policy);
                }
            }
        }
        read
    }

    pub(crate) fn users(&self) -> &[Principal] {
        &self.users
    }

    pub(crate) fn roles(&self) -> &[Principal] {
        &self.roles
    }

    pub(crate) fn group(&self, name: &str) -> Option<&Principal> {
        self.groups.get(name)
    }

    pub(crate) fn policy_document(&self, arn: &str) -> Option<&str> {
        self.policies
            .get(arn)
            .and_then(|policy| policy.document.as_deref())
    }

    /// The policies that make one principal an administrator, and those that could not be
    /// read, each named with where it comes from.
    fn admin_rights(&self, principal: &Principal, through: &str, rights: &mut AdminRights) {
        for arn in &principal.attached {
            let name = policy_name(arn, self.policies.get(arn));
            if arn.ends_with(ADMINISTRATOR_ACCESS) {
                rights.through.push(format!("{name}{through}"));
                continue;
            }
            match self
                .policies
                .get(arn)
                .and_then(|policy| policy.document.as_deref())
                .and_then(full_admin_statements)
            {
                None => rights.unread.push(format!("{name}{through}")),
                Some(statements) if statements.is_empty() => {}
                Some(_) => rights.through.push(format!("{name}{through}")),
            }
        }
        for policy in &principal.inline {
            match full_admin_statements(&policy.document) {
                None => rights
                    .unread
                    .push(format!("inline policy {}{through}", policy.name)),
                Some(statements) if statements.is_empty() => {}
                Some(_) => rights
                    .through
                    .push(format!("inline policy {}{through}", policy.name)),
            }
        }
    }

    fn user_rights(&self, user: &Principal) -> AdminRights {
        let mut rights = AdminRights::default();
        self.admin_rights(user, "", &mut rights);
        for group in &user.groups {
            match self.groups.get(group) {
                Some(found) => self.admin_rights(found, &format!(" (group {group})"), &mut rights),
                None => rights.unread.push(format!("group {group}")),
            }
        }
        rights
    }

    /// Who has a managed policy attached, by kind and name.
    fn holders(&self, arn: &str) -> Vec<String> {
        let mut holders = Vec::new();
        for (kind, principals) in [
            ("user", self.users.iter().collect::<Vec<_>>()),
            ("group", self.groups.values().collect()),
            ("role", self.roles.iter().collect()),
        ] {
            for principal in principals {
                if principal.attached.iter().any(|attached| attached == arn) {
                    holders.push(format!("{kind} {}", principal.name));
                }
            }
        }
        holders
    }
}

#[derive(Debug, Default)]
struct AdminRights {
    through: Vec<String>,
    unread: Vec<String>,
}

/// A managed policy's name, or the last part of its ARN when it was not listed or IAM left
/// its name out: an IAM policy name never contains `/`.
fn policy_name(arn: &str, policy: Option<&ManagedPolicy>) -> String {
    match policy {
        Some(policy) if !policy.name.is_empty() => policy.name.clone(),
        _ => arn.rsplit('/').next().unwrap_or(arn).to_owned(),
    }
}

/// One part of an observation key. Parts are joined with `/`, so a name's own `%` and `/`
/// are escaped and no two names give the same key.
fn key_part(name: &str) -> String {
    name.replace('%', "%25").replace('/', "%2F")
}

/// A customer managed policy's observation key: the resource part of its ARN, which is
/// unique in the account and carries no account ID.
fn policy_key(arn: &str) -> String {
    arn.splitn(6, ':').nth(5).unwrap_or(arn).to_owned()
}

/// Whether a value names every one of `wildcards`' kind: a string or a list of strings. None
/// when it is neither, which a policy IAM accepted never holds.
fn names_every(value: Option<&Value>, wildcards: &[&str]) -> Option<bool> {
    match value {
        None => Some(false),
        Some(Value::String(one)) => Some(wildcards.contains(&one.as_str())),
        Some(Value::Array(many)) => many.iter().try_fold(false, |found, item| {
            item.as_str().map(|one| found || wildcards.contains(&one))
        }),
        Some(_) => None,
    }
}

/// The statements of a policy document that allow every action on every resource, each
/// named by its position from 1 and its Sid. None when the document is not a policy that
/// can be read.
pub(crate) fn full_admin_statements(document: &str) -> Option<Vec<String>> {
    let policy: Value = serde_json::from_str(document).ok()?;
    let statements = match policy.get("Statement")? {
        Value::Array(many) => many.iter().collect::<Vec<_>>(),
        one @ Value::Object(_) => vec![one],
        _ => return None,
    };
    let mut found = Vec::new();
    for (index, statement) in statements.into_iter().enumerate() {
        let statement = statement.as_object()?;
        let allows = match statement.get("Effect").and_then(Value::as_str)? {
            "Allow" => true,
            "Deny" => false,
            _ => return None,
        };
        names_every(statement.get("NotAction"), EVERY_ACTION)?;
        names_every(statement.get("NotResource"), EVERY_RESOURCE)?;
        let every_action = names_every(statement.get("Action"), EVERY_ACTION)?;
        let every_resource = names_every(statement.get("Resource"), EVERY_RESOURCE)?;
        if allows && every_action && every_resource {
            found.push(match statement.get("Sid").and_then(Value::as_str) {
                Some(sid) if !sid.is_empty() => format!("{} ({sid})", index + 1),
                _ => (index + 1).to_string(),
            });
        }
    }
    Some(found)
}

fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// A test that read everything it needs settles as it found; one that could not read part
/// of it is unproven unless it already found a failure.
fn settled(
    unit: super::FindingUnit,
    total: usize,
    failing: Vec<FailingResource>,
    unread: bool,
    facts: Vec<Fact>,
) -> Evaluation {
    let failed = !failing.is_empty();
    Evaluation {
        outcome: if failed {
            Outcome::Failed
        } else if unread {
            Outcome::InsufficientEvidence
        } else {
            Outcome::Passed
        },
        coverage: if unread {
            Coverage::interrupted(true, CallError::Unavailable.reason())
        } else {
            Coverage::complete()
        },
        facts,
        unread: Vec::new(),
        settings: None,
        blocking_settings: Vec::new(),
        organization: None,
        judged: None,
        finding: failed.then(|| {
            super::CheckFinding::new(
                unit,
                total,
                &failing
                    .iter()
                    .map(|item| item.name.clone())
                    .collect::<Vec<_>>(),
            )
        }),
        failing_resources: Some(failing),
        passed_over: Vec::new(),
    }
}

/// An IAM user as a resource an exception can accept; a user name is unique in its account.
fn user_resource(name: &str) -> FailingResource {
    FailingResource::new(format!("iam-user/{name}"), format!("IAM user {name}"))
}

pub(crate) fn console_users_mfa(facts: &IamFacts) -> Evaluation {
    let report = match &facts.report {
        Err((error, call)) => return Evaluation::unreadable(call, *error),
        Ok(report) => report,
    };
    let console: Vec<_> = report
        .users
        .iter()
        .filter(|user| user.password_enabled)
        .collect();
    let without: Vec<_> = console.iter().filter(|user| !user.mfa_active).collect();
    let mut summary = if console.is_empty() && report.unread_rows {
        "No IAM user whose row could be read has a console password.".to_owned()
    } else if console.is_empty() {
        "No IAM user has a console password.".to_owned()
    } else {
        format!(
            "{} a console password; {} without MFA.",
            plural(console.len(), "IAM user has", "IAM users have"),
            without.len()
        )
    };
    if report.unread_rows {
        summary.push_str(" A user's row could not be read.");
    }
    let mut evidence = vec![fact(
        "console-users",
        "IAM users with a console password",
        summary,
        REPORT,
    )];
    for user in &without {
        evidence.push(fact(
            format!("user-{}", user.name),
            format!("IAM user {}", user.name),
            format!(
                "Console password: yes. MFA active: no. Password last used: {}.",
                user.password_last_used
            ),
            REPORT,
        ));
    }
    let failing = without
        .iter()
        .map(|user| user_resource(&user.name))
        .collect();
    settled(
        super::FindingUnit::ConsoleUser,
        console.len(),
        failing,
        report.unread_rows,
        evidence,
    )
}

/// `aws-iam-access-keys-rotated`: the age of every active access key in the credential report,
/// root left out. A key whose state or date the report did not state is a gap, never a new key.
pub(crate) fn access_keys_rotated(
    facts: &IamFacts,
    settings: &Settings,
    now: DateTime<Utc>,
) -> Evaluation {
    let report = match &facts.report {
        Err((error, call)) => {
            let unread = Evaluation::unreadable(call, *error);
            return match unreadable_judged(rules::ACCESS_KEYS_ROTATED.id, call) {
                Some(judged) => unread.with_judging(settings.clone(), judged),
                None => unread,
            };
        }
        Ok(report) => report,
    };
    // The setting has a default, so it is never unset; without it nothing could pass.
    let most = max_key_age(settings).unwrap_or(0);
    let mut judged = AccessKeys::default();
    let mut failures = Vec::new();
    let mut unread = Vec::new();
    for user in &report.users {
        for (slot, key) in (1..).zip(user.access_keys) {
            let name = format!("IAM user {}, access key {slot}", user.name);
            match key {
                AccessKey::NotActive => {}
                AccessKey::Unread => unread.push(name),
                // A date in the future says nothing about the key's age.
                AccessKey::Active(rotated) if key_age_days(rotated, now) < 0 => unread.push(name),
                AccessKey::Active(rotated) => {
                    judged.active += 1;
                    judged.oldest_rotated = Some(
                        judged
                            .oldest_rotated
                            .map_or(rotated, |oldest| oldest.min(rotated)),
                    );
                    let age = key_age_days(rotated, now);
                    if age > most {
                        failures.push(Failure::of(
                            // The report gives a slot, not a key ID. The date keeps an exception
                            // from covering another key that takes the slot later.
                            format!(
                                "iam-user/{}/access-key-{slot}/{}",
                                user.name,
                                rotated.format("%Y-%m-%dT%H:%M:%SZ")
                            ),
                            name.clone(),
                            format!(
                                "{name}: active and last replaced on {}, {age} days ago.",
                                rotated.format("%-d %B %Y")
                            ),
                        ));
                    }
                }
            }
        }
    }
    let mut gaps = Vec::new();
    if !unread.is_empty() {
        gaps.push(Gap::unreadable_for(
            REPORT,
            format!(
                "{REPORT} did not say whether these are active, or since when: {}.",
                unread.join("; ")
            ),
        ));
    }
    if report.unread_rows {
        gaps.push(Gap::unreadable_for(
            REPORT,
            format!("A user's row in {REPORT} could not be read."),
        ));
    }
    judged.read_incomplete = !gaps.is_empty();
    let none_active = judged.active == 0 && gaps.is_empty();
    let mut evaluation = account_findings(
        "access-keys",
        "Active access keys of IAM users",
        REPORT,
        true,
        failures,
        Vec::new(),
        gaps,
        if none_active {
            "No IAM user has an active access key.".to_owned()
        } else {
            format!(
                "{}; the oldest was last replaced {} days ago, within the {most} days allowed.",
                plural(judged.active, "active access key", "active access keys"),
                judged
                    .oldest_rotated
                    .map_or(0, |oldest| key_age_days(oldest, now)),
            )
        },
    );
    if none_active {
        evaluation.outcome = Outcome::NotApplicable;
    }
    evaluation.with_judging(settings.clone(), to_judged_value(judged))
}

pub(crate) fn admin_users_mfa(facts: &IamFacts) -> Evaluation {
    let authorizations = match &facts.authorization {
        Err(error) => return Evaluation::unreadable(AUTHORIZATION, *error),
        Ok(authorizations) => authorizations,
    };
    let report = match &facts.report {
        Err((error, call)) => return Evaluation::unreadable(call, *error),
        Ok(report) => report,
    };
    let source = format!("{AUTHORIZATION} and {REPORT}");
    let mut evidence = Vec::new();
    let mut failing = Vec::new();
    let (mut unread, mut admins, mut unknown) = (false, 0, 0);
    for user in &authorizations.users {
        let rights = authorizations.user_rights(user);
        if rights.through.is_empty() {
            if !rights.unread.is_empty() {
                unread = true;
                unknown += 1;
                evidence.push(fact(
                    format!("user-{}", user.name),
                    format!("IAM user {}", user.name),
                    format!(
                        "Whether this user is an administrator is unknown: {} could not be read.",
                        rights.unread.join(", ")
                    ),
                    AUTHORIZATION,
                ));
            }
            continue;
        }
        admins += 1;
        let through = rights.through.join(", ");
        let detail = match report.users.iter().find(|row| row.name == user.name) {
            None => {
                unread = true;
                format!(
                    "Administrator through {through}. The user is not in the credential report yet; IAM regenerates it at most once every four hours."
                )
            }
            Some(row) => {
                if !row.mfa_active {
                    failing.push(user_resource(&user.name));
                }
                format!(
                    "Administrator through {through}. MFA active: {}.",
                    yes_no(row.mfa_active)
                )
            }
        };
        evidence.push(fact(
            format!("user-{}", user.name),
            format!("Administrator {}", user.name),
            detail,
            source.clone(),
        ));
    }
    let mut summary = if admins == 0 && unknown > 0 {
        format!(
            "Of {}, none is known to hold administrator rights.",
            plural(authorizations.users.len(), "IAM user", "IAM users")
        )
    } else if admins == 0 {
        format!(
            "Of {}, none holds administrator rights.",
            plural(authorizations.users.len(), "IAM user", "IAM users")
        )
    } else {
        format!(
            "Of {}, {admins} {} administrator rights.",
            plural(authorizations.users.len(), "IAM user", "IAM users"),
            if admins == 1 { "holds" } else { "hold" }
        )
    };
    if unknown > 0 {
        summary.push_str(&format!(
            " Whether {} administrator rights is unknown.",
            plural(unknown, "user holds", "users hold")
        ));
    }
    evidence.insert(
        0,
        fact(
            "administrators",
            "IAM users with administrator rights",
            summary,
            source,
        ),
    );
    settled(
        super::FindingUnit::Administrator,
        admins,
        failing,
        unread,
        evidence,
    )
}

pub(crate) fn full_admin_policies(authorization: &Result<Authorizations, CallError>) -> Evaluation {
    let authorizations = match authorization {
        Err(error) => return Evaluation::unreadable(AUTHORIZATION, *error),
        Ok(authorizations) => authorizations,
    };
    let mut evidence = Vec::new();
    let mut failing = Vec::new();
    let mut unread = Vec::new();
    let (mut managed, mut inline) = (0, 0);
    for policy in authorizations.policies.values() {
        if policy.arn.contains(AWS_MANAGED) {
            continue;
        }
        let name = policy_name(&policy.arn, Some(policy));
        let holders = authorizations.holders(&policy.arn);
        // A principal that lists the policy shows it in use, whatever its count says; with
        // neither a holder nor a count, whether it is in use is unknown.
        let in_use = match policy.attachment_count {
            _ if !holders.is_empty() => Some(true),
            Some(count) => Some(count >= 1),
            None => None,
        };
        if in_use == Some(false) {
            continue;
        }
        if in_use == Some(true) {
            managed += 1;
        }
        match policy.document.as_deref().and_then(full_admin_statements) {
            None => unread.push(format!("customer managed policy {name}")),
            Some(statements) if statements.is_empty() => {}
            Some(_) if in_use.is_none() => unread.push(format!(
                "how many principals use customer managed policy {name}"
            )),
            Some(statements) => {
                failing.push(FailingResource::new(
                    policy.arn.clone(),
                    format!("Customer managed policy {name}"),
                ));
                evidence.push(fact(
                    policy_key(&policy.arn),
                    format!("Customer managed policy {name}"),
                    format!(
                        "Statement {} allows every action on every resource. Attached to {}.",
                        statements.join(", "),
                        if holders.is_empty() {
                            plural(
                                policy
                                    .attachment_count
                                    .and_then(|count| usize::try_from(count).ok())
                                    .unwrap_or(0),
                                "principal",
                                "principals",
                            )
                        } else {
                            holders.join(", ")
                        }
                    ),
                    AUTHORIZATION,
                ));
            }
        }
    }
    // A customer managed policy a principal holds that the listing left out could allow
    // anything.
    let left_out: BTreeSet<&str> = authorizations
        .users
        .iter()
        .chain(authorizations.groups.values())
        .chain(&authorizations.roles)
        .flat_map(|principal| &principal.attached)
        .filter(|arn| {
            !arn.contains(AWS_MANAGED) && !authorizations.policies.contains_key(arn.as_str())
        })
        .map(String::as_str)
        .collect();
    for arn in left_out {
        unread.push(format!(
            "customer managed policy {} of {}, which the listing left out",
            policy_name(arn, None),
            authorizations.holders(arn).join(", ")
        ));
    }
    for (kind, principals) in [
        ("user", authorizations.users.iter().collect::<Vec<_>>()),
        ("group", authorizations.groups.values().collect()),
        ("role", authorizations.roles.iter().collect()),
    ] {
        for principal in principals {
            for policy in &principal.inline {
                inline += 1;
                match full_admin_statements(&policy.document) {
                    None => unread.push(format!(
                        "inline policy {} of {kind} {}",
                        policy.name, principal.name
                    )),
                    Some(statements) if statements.is_empty() => {}
                    Some(statements) => {
                        let label =
                            format!("Inline policy {} of {kind} {}", policy.name, principal.name);
                        failing.push(FailingResource::new(
                            format!(
                                "iam-inline-policy/{kind}/{}/{}",
                                principal.name, policy.name
                            ),
                            label.clone(),
                        ));
                        evidence.push(fact(
                            format!(
                                "inline/{kind}/{}/{}",
                                key_part(&principal.name),
                                key_part(&policy.name)
                            ),
                            label,
                            format!(
                                "Statement {} allows every action on every resource.",
                                statements.join(", ")
                            ),
                            AUTHORIZATION,
                        ));
                    }
                }
            }
        }
    }
    let mut summary = format!(
        "Read {} in use and {}.",
        plural(
            managed,
            "customer managed policy",
            "customer managed policies"
        ),
        plural(inline, "inline policy", "inline policies")
    );
    if !unread.is_empty() {
        summary.push_str(&format!(" Could not be read: {}.", unread.join(", ")));
    }
    evidence.insert(
        0,
        fact("policies", "Custom policies read", summary, AUTHORIZATION),
    );
    settled(
        super::FindingUnit::Policy,
        managed + inline,
        failing,
        !unread.is_empty(),
        evidence,
    )
}
