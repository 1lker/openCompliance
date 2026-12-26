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
/// What the ARNs of everything in an account start with, by partition.
const ARNS: [&str; 3] = ["arn:aws:", "arn:aws-cn:", "arn:aws-us-gov:"];
/// What the actions of IAM start with.
const IAM_ACTIONS: &str = "iam:";
/// The service in the ARN of an IAM resource.
const IAM_SERVICE: &str = "iam";
/// Stands for the account in an ARN, because it is not known here: only a wildcard takes it in.
const ANY_ACCOUNT: &str = "\0\0\0\0\0\0\0\0\0\0\0\0";
/// The variable for the account of whoever uses a policy.
const OWN_ACCOUNT: &str = "${aws:PrincipalAccount}";
/// The variable for the account of the resource somebody uses.
const RESOURCE_ACCOUNT: &str = "${aws:ResourceAccount}";
/// Stands for an account that is named but not known here.
const NAMED_ACCOUNT: &str = "account";
/// What the ARN of the user who uses a policy ends with.
const OWN_USER: &str = "/${aws:username}";
/// The kind of resource an IAM user is.
const USERS: &str = "user/";
/// The version of the policy language that knows variables. An older one takes them as plain text.
const WITH_VARIABLES: &str = "2012-10-17";
/// The IAM actions by which somebody who may do nearly everything else gives any permission to
/// themselves or to another one, each with the kind of resource it changes.
/// https://docs.aws.amazon.com/IAM/latest/UserGuide/access_controlling.html
const SELF_GRANTING: [(&str, &str); 7] = [
    ("iam:AttachGroupPolicy", "group/"),
    ("iam:AttachRolePolicy", "role/"),
    ("iam:AttachUserPolicy", USERS),
    ("iam:CreatePolicyVersion", "policy/"),
    ("iam:PutGroupPolicy", "group/"),
    ("iam:PutRolePolicy", "role/"),
    ("iam:PutUserPolicy", USERS),
];
/// The IAM actions by which they take over permissions that somebody else already has, so whether
/// they reach full access depends on what else there is in the account.
const TAKING_OVER: [(&str, &str); 6] = [
    ("iam:AddUserToGroup", "group/"),
    ("iam:CreateAccessKey", USERS),
    ("iam:CreateLoginProfile", USERS),
    ("iam:SetDefaultPolicyVersion", "policy/"),
    ("iam:UpdateAssumeRolePolicy", "role/"),
    ("iam:UpdateLoginProfile", USERS),
];
/// The most values a result names of those a statement leaves out.
const NAMED_VALUES: usize = 3;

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

/// Whether the pattern of an action or an ARN matches `text`: `*` stands for any text and `?` for
/// one byte, and case does not count.
fn matches(pattern: &str, text: &[u8]) -> bool {
    let pattern = pattern.as_bytes();
    let (mut at, mut read) = (0, 0);
    // Where the last `*` stands, and how much of the text it holds up to.
    let mut star = None;
    while read < text.len() {
        match pattern.get(at) {
            Some(b'*') => {
                star = Some((at, read));
                at += 1;
            }
            Some(sign) if *sign == b'?' || sign.eq_ignore_ascii_case(&text[read]) => {
                at += 1;
                read += 1;
            }
            _ => {
                let Some((from, held)) = star else {
                    return false;
                };
                star = Some((from, held + 1));
                (at, read) = (from + 1, held + 1);
            }
        }
    }
    pattern[at..].iter().all(|sign| *sign == b'*')
}

/// Whether a pattern takes in every text that starts with `start`, as `iam:*` does with `iam:`.
fn takes_in(pattern: &str, start: &str) -> bool {
    // Bytes, because a policy can hold any character in place of an account.
    let start = start.as_bytes();
    pattern
        .strip_suffix('*')
        .is_some_and(|own| (0..=start.len()).any(|end| matches(own, &start[..end])))
}

/// What stands before the first wildcard or variable of a pattern.
fn fixed(pattern: &str) -> &str {
    pattern.split(['*', '?', '$']).next().unwrap_or_default()
}

/// Whether a pattern stands for every action, as `*`, `**` and `*:*` do.
fn is_every_action(pattern: &&str) -> bool {
    let mut parts = pattern.splitn(2, ':');
    parts.all(|part| !part.is_empty() && part.bytes().all(|sign| sign == b'*'))
}

/// Whether a pattern stands for every resource of the partition whose ARNs start with `start`, as
/// `*`, `arn:aws:*` and `arn:aws:*:*:*:*` do.
fn is_every_resource(pattern: &str, start: &str) -> bool {
    let open = pattern.trim_end_matches(['*', ':']).len();
    // The first wildcard after what is written out takes in the ones behind it.
    let end = pattern[open..].find('*').map(|at| open + at + 1);
    end.is_some_and(|end| takes_in(&pattern[..end], start))
        || pattern.strip_prefix("arn:*:").is_some_and(|rest| {
            rest.contains('*') && rest.bytes().all(|sign| b"*:".contains(&sign))
        })
}

/// How many of the IAM resources of one kind the pattern of an ARN takes in.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Cover {
    None,
    /// Some of them, or perhaps all.
    Part,
    /// All of the account and the partition it names, which may be others than this one's.
    Named,
    All,
}

/// `kind` is `user/` and the like, or empty for every kind.
fn cover(pattern: &str, kind: &str) -> Cover {
    if takes_in(pattern, &format!("arn:aws:iam::{ANY_ACCOUNT}:{kind}")) {
        return Cover::All;
    }
    let fields: Vec<&str> = pattern.split(':').collect();
    if let [_, partition, _, _, account, _, ..] = fields[..]
        && takes_in(pattern, &format!("arn:{partition}:iam::{account}:{kind}"))
    {
        return Cover::Named;
    }
    // A wildcard also stands for colons, so only what comes before the first one is sure.
    let mut sure = fixed(pattern).splitn(4, ':');
    let arn = sure.next() == Some("arn");
    let service = sure.nth(1);
    let other = match (service, sure.next()) {
        (Some(service), Some(_)) => service != IAM_SERVICE,
        (Some(service), None) => !IAM_SERVICE.starts_with(service),
        _ => false,
    };
    if arn && other {
        Cover::None
    } else {
        Cover::Part
    }
}

/// Up to [`NAMED_VALUES`] of the values a statement leaves out.
fn some_of(values: &[&str]) -> String {
    let more = values.len().saturating_sub(NAMED_VALUES);
    let mut some = values[..values.len() - more].join(", ");
    if more > 0 {
        some.push_str(&format!(" and {more} more"));
    }
    some
}

/// The values of a policy element: a string or a list of strings. None for anything else.
fn named(value: Option<&Value>) -> Option<Vec<&str>> {
    match value {
        None => Some(Vec::new()),
        Some(Value::String(one)) => Some(vec![one]),
        Some(Value::Array(many)) => many.iter().map(Value::as_str).collect(),
        Some(_) => None,
    }
}

/// Whether something is allowed or denied.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Reach {
    No,
    Unclear,
    Yes,
}

struct Statement<'p> {
    name: String,
    allows: bool,
    actions: Vec<&'p str>,
    not_actions: Option<Vec<&'p str>>,
    resources: Vec<&'p str>,
    not_resources: Option<Vec<&'p str>>,
    conditional: bool,
    /// Whether the policy may use variables.
    variables: bool,
}

impl<'p> Statement<'p> {
    /// Reads the statement that stands at `index`. None when it is not one IAM accepts.
    fn read(index: usize, statement: &'p Value, variables: bool) -> Option<Self> {
        let statement = statement.as_object()?;
        let other = |key| match statement.get(key) {
            None => Some(None),
            value => named(value).map(Some),
        };
        Some(Self {
            name: match statement.get("Sid").and_then(Value::as_str) {
                Some(sid) if !sid.is_empty() => format!("{} ({sid})", index + 1),
                _ => (index + 1).to_string(),
            },
            allows: match statement.get("Effect").and_then(Value::as_str)? {
                "Allow" => true,
                "Deny" => false,
                _ => return None,
            },
            actions: named(statement.get("Action"))?,
            not_actions: other("NotAction")?,
            resources: named(statement.get("Resource"))?,
            not_resources: other("NotResource")?,
            conditional: statement
                .get("Condition")
                .is_some_and(|condition| condition.as_object().is_none_or(|keys| !keys.is_empty())),
            variables,
        })
    }

    fn names_every_action(&self) -> bool {
        self.actions.iter().any(is_every_action)
    }

    fn names_every_resource(&self) -> bool {
        self.resources
            .iter()
            .any(|one| ARNS.iter().any(|start| is_every_resource(one, start)))
    }

    /// Whether it allows everything but some actions or resources.
    fn is_all_but(&self) -> bool {
        self.allows
            && (self.names_every_action() || self.not_actions.is_some())
            && (self.names_every_resource() || self.not_resources.is_some())
            && (self.not_actions.is_some() || self.not_resources.is_some())
            && !self.not_actions.iter().flatten().any(is_every_action)
            && !self
                .not_resources
                .iter()
                .flatten()
                .any(|one| is_every_resource(one, ARNS[0]))
    }

    /// Whether it speaks of `action`, or of all of IAM for [`IAM_ACTIONS`].
    fn is_about(&self, action: &str) -> Reach {
        let whole = action == IAM_ACTIONS;
        let takes = |pattern: &&str| {
            if whole {
                takes_in(pattern, action)
            } else {
                matches(pattern, action.as_bytes())
            }
        };
        match &self.not_actions {
            Some(left_out) if left_out.iter().any(takes) => Reach::No,
            // All of IAM is denied only when nothing of it is left out.
            Some(left_out) if whole && !self.allows => {
                let of_iam = |pattern: &&str| {
                    let sure = fixed(pattern).to_ascii_lowercase();
                    sure.starts_with(IAM_ACTIONS) || IAM_ACTIONS.starts_with(&sure)
                };
                if left_out.iter().any(of_iam) {
                    Reach::Unclear
                } else {
                    Reach::Yes
                }
            }
            Some(_) => Reach::Yes,
            None if self.actions.iter().any(takes) => Reach::Yes,
            None => Reach::No,
        }
    }

    /// How many of the IAM resources that `action` changes the pattern of an ARN takes in.
    fn cover(&self, pattern: &str, action: &str, kind: &str) -> Cover {
        if !self.variables {
            return cover(pattern, kind);
        }
        // A new key or password for oneself gives nothing new.
        let takes_over = TAKING_OVER.iter().any(|(one, _)| *one == action);
        if takes_over && kind == USERS && pattern.ends_with(OWN_USER) {
            return Cover::None;
        }
        let pattern = pattern
            .replace(OWN_ACCOUNT, ANY_ACCOUNT)
            .replace(RESOURCE_ACCOUNT, NAMED_ACCOUNT);
        cover(&pattern, kind)
    }

    /// Whether it allows or denies `action` on the IAM resources of one kind. A `Deny` counts
    /// only where it leaves no way around it: not under a condition, nor for some resources.
    fn reach(&self, action: &str, kind: &str) -> Reach {
        let widest = |patterns: &[&str]| {
            let covers = patterns.iter().map(|one| self.cover(one, action, kind));
            covers.max()
        };
        let resources = match &self.not_resources {
            Some(left_out) => match widest(left_out) {
                None | Some(Cover::None) => Reach::Yes,
                Some(Cover::Part | Cover::Named) => Reach::Unclear,
                Some(Cover::All) => Reach::No,
            },
            None => match widest(&self.resources) {
                Some(Cover::All) => Reach::Yes,
                Some(Cover::Named) if self.allows => Reach::Yes,
                Some(Cover::Named) => Reach::Unclear,
                Some(Cover::Part) | None if self.allows => Reach::Unclear,
                _ => Reach::No,
            },
        };
        match self.conditional {
            true if self.allows => resources.min(Reach::Unclear),
            true => Reach::No,
            false => resources,
        }
        .min(self.is_about(action))
    }

    /// Its name, with what it leaves out.
    fn described(&self) -> String {
        let left_out: Vec<String> = [&self.not_actions, &self.not_resources]
            .into_iter()
            .flatten()
            .filter(|values| !values.is_empty())
            .map(|values| some_of(values))
            .collect();
        if left_out.is_empty() {
            self.name.clone()
        } else {
            format!("{} (all but {})", self.name, left_out.join(" and "))
        }
    }
}

/// Whether the statements together let their holder use `action` on the IAM resources of a kind.
fn allowed(statements: &[Statement], action: &str, kind: &str) -> Reach {
    let widest = |allows: bool| {
        statements
            .iter()
            .filter(|one| one.allows == allows)
            .map(|one| one.reach(action, kind))
            .max()
            .unwrap_or(Reach::No)
    };
    match widest(false) {
        Reach::Yes => Reach::No,
        Reach::Unclear => widest(true).min(Reach::Unclear),
        Reach::No => widest(true),
    }
}

/// The statements of a policy document that give full administrator access, each named by its
/// position from 1 and its Sid. Such a statement allows every action on every resource, or, with
/// `NotAction` or `NotResource`, all but a few while the document as a whole lets its holder use
/// IAM to give themselves those too. None when the document is not a policy that can be read, or
/// when it does not tell whether it leaves full access: something that matters stands under a
/// condition, or only a part of IAM is open.
pub(crate) fn full_admin_statements(document: &str) -> Option<Vec<String>> {
    let policy: Value = serde_json::from_str(document).ok()?;
    let statements = match policy.get("Statement")? {
        Value::Array(many) => many.iter().collect::<Vec<_>>(),
        one @ Value::Object(_) => vec![one],
        _ => return None,
    };
    let variables = policy["Version"] == WITH_VARIABLES;
    let statements = statements
        .into_iter()
        .enumerate()
        .map(|(index, one)| Statement::read(index, one, variables))
        .collect::<Option<Vec<_>>>()?;
    let mut found: Vec<String> = statements
        .iter()
        .filter(|one| one.allows && one.names_every_action() && one.names_every_resource())
        .map(Statement::described)
        .collect();
    let all_but: Vec<&Statement> = statements.iter().filter(|one| one.is_all_but()).collect();
    if all_but.is_empty() {
        return Some(found);
    }
    let widest = |actions: &[(&str, &str)]| {
        let reaches = actions
            .iter()
            .map(|(action, kind)| allowed(&statements, action, kind));
        reaches.max().unwrap_or(Reach::No)
    };
    let granting = widest(&SELF_GRANTING);
    let rest = widest(&TAKING_OVER)
        .max(allowed(&statements, IAM_ACTIONS, ""))
        .min(Reach::Unclear);
    let certain = all_but.iter().filter(|one| !one.conditional);
    match granting.max(rest) {
        Reach::No => {}
        Reach::Yes if certain.clone().next().is_some() => {
            found.extend(certain.map(|one| one.described()));
        }
        _ if found.is_empty() => return None,
        _ => {}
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
                        "Whether this user is an administrator is unknown: {} could not be judged.",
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
                        "Statement {} gives full administrator access. Attached to {}.",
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
                                "Statement {} gives full administrator access.",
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
        summary.push_str(&format!(" Could not be judged: {}.", unread.join(", ")));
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
