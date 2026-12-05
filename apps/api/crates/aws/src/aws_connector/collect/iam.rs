//! The IAM user and policy tests: MFA for console users and for administrators, and no
//! custom policy that grants full administrator access.

use std::collections::BTreeMap;

use serde_json::Value;

use super::{Evaluation, Fact, IamFacts, REPORT, fact, yes_no};
use crate::{
    aws_connector::source::{Authorization, CallError, ManagedPolicy, Principal},
    connector_contract::{Coverage, Outcome},
};

pub(super) const AUTHORIZATION: &str = "IAM GetAccountAuthorizationDetails";
/// The AWS managed policy that allows every action on every resource, after the partition.
const ADMINISTRATOR_ACCESS: &str = ":iam::aws:policy/AdministratorAccess";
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

/// A managed policy's name, or the last part of its ARN when it was not listed.
fn policy_name(arn: &str, policy: Option<&ManagedPolicy>) -> String {
    policy.map_or_else(
        || arn.rsplit('/').next().unwrap_or(arn).to_owned(),
        |policy| policy.name.clone(),
    )
}

fn names_every(value: Option<&Value>, wildcards: &[&str]) -> bool {
    match value {
        Some(Value::String(one)) => wildcards.contains(&one.as_str()),
        Some(Value::Array(many)) => many
            .iter()
            .any(|item| item.as_str().is_some_and(|one| wildcards.contains(&one))),
        _ => false,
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
        if statement.get("Effect").and_then(Value::as_str) == Some("Allow")
            && names_every(statement.get("Action"), EVERY_ACTION)
            && names_every(statement.get("Resource"), EVERY_RESOURCE)
        {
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
fn settled(failed: bool, unread: bool, facts: Vec<Fact>) -> Evaluation {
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
    }
}

pub(crate) fn console_users_mfa(facts: &IamFacts) -> Evaluation {
    let report = match &facts.report {
        Err(error) => return Evaluation::unreadable(REPORT, *error),
        Ok(report) => report,
    };
    let console: Vec<_> = report
        .users
        .iter()
        .filter(|user| user.password_enabled)
        .collect();
    let without: Vec<_> = console.iter().filter(|user| !user.mfa_active).collect();
    let mut summary = if console.is_empty() {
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
    settled(!without.is_empty(), report.unread_rows, evidence)
}

pub(crate) fn admin_users_mfa(facts: &IamFacts) -> Evaluation {
    let authorizations = match &facts.authorization {
        Err(error) => return Evaluation::unreadable(AUTHORIZATION, *error),
        Ok(authorizations) => authorizations,
    };
    let report = match &facts.report {
        Err(error) => return Evaluation::unreadable(REPORT, *error),
        Ok(report) => report,
    };
    let source = format!("{AUTHORIZATION} and {REPORT}");
    let mut evidence = Vec::new();
    let (mut failed, mut unread, mut admins) = (false, false, 0);
    for user in &authorizations.users {
        let rights = authorizations.user_rights(user);
        if rights.through.is_empty() {
            if !rights.unread.is_empty() {
                unread = true;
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
                failed |= !row.mfa_active;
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
    evidence.insert(
        0,
        fact(
            "administrators",
            "IAM users with administrator rights",
            if admins == 0 {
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
            },
            source,
        ),
    );
    settled(failed, unread, evidence)
}

pub(crate) fn full_admin_policies(authorization: &Result<Authorizations, CallError>) -> Evaluation {
    let authorizations = match authorization {
        Err(error) => return Evaluation::unreadable(AUTHORIZATION, *error),
        Ok(authorizations) => authorizations,
    };
    let mut evidence = Vec::new();
    let mut unread = Vec::new();
    let (mut managed, mut inline) = (0, 0);
    for policy in authorizations.policies.values() {
        if policy.arn.contains(AWS_MANAGED) || policy.attachment_count < 1 {
            continue;
        }
        managed += 1;
        match policy.document.as_deref().and_then(full_admin_statements) {
            None => unread.push(format!("customer managed policy {}", policy.name)),
            Some(statements) if statements.is_empty() => {}
            Some(statements) => {
                let holders = authorizations.holders(&policy.arn);
                evidence.push(fact(
                    format!("policy-{}", policy.name),
                    format!("Customer managed policy {}", policy.name),
                    format!(
                        "Statement {} allows every action on every resource. Attached to {}.",
                        statements.join(", "),
                        if holders.is_empty() {
                            plural(
                                usize::try_from(policy.attachment_count).unwrap_or(0),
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
                    Some(statements) => evidence.push(fact(
                        format!("inline-{kind}-{}-{}", principal.name, policy.name),
                        format!("Inline policy {} of {kind} {}", policy.name, principal.name),
                        format!(
                            "Statement {} allows every action on every resource.",
                            statements.join(", ")
                        ),
                        AUTHORIZATION,
                    )),
                }
            }
        }
    }
    let failed = !evidence.is_empty();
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
        summary.push_str(&format!(" Could not be parsed: {}.", unread.join(", ")));
    }
    evidence.insert(
        0,
        fact("policies", "Custom policies read", summary, AUTHORIZATION),
    );
    settled(failed, !unread.is_empty(), evidence)
}

#[cfg(test)]
mod tests {
    use super::full_admin_statements;

    #[test]
    fn a_statement_allows_everything_only_with_every_action_and_every_resource() {
        assert_eq!(
            full_admin_statements(
                r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}"#
            ),
            Some(vec!["1".to_owned()])
        );
        assert_eq!(
            full_admin_statements(
                r#"{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"},
                {"Sid":"Everything","Effect":"Allow","Action":["ec2:*","*:*"],"Resource":["*"]}]}"#
            ),
            Some(vec!["2 (Everything)".to_owned()])
        );
        // A denial, a narrower resource and NotAction are not full administrator access.
        assert_eq!(
            full_admin_statements(
                r#"{"Statement":[{"Effect":"Deny","Action":"*","Resource":"*"},
                {"Effect":"Allow","Action":"*","Resource":"arn:aws:s3:::reports/*"},
                {"Effect":"Allow","NotAction":"iam:*","Resource":"*"}]}"#
            ),
            Some(Vec::new())
        );
        // A document that is not a readable policy is unread, never a pass.
        assert_eq!(full_admin_statements("not json"), None);
        assert_eq!(full_admin_statements(r#"{"Version":"2012-10-17"}"#), None);
    }
}
