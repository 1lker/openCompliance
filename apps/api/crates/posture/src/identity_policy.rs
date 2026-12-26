//! The reader of identity policies: which statements grant full administrator access.

use serde_json::Value;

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
/// What the names of service-linked roles start with. Only the AWS service they belong to can change
/// their permissions.
/// https://docs.aws.amazon.com/IAM/latest/UserGuide/using-service-linked-roles.html
const SERVICE_LINKED_ROLES: &str = "role/aws-service-role/";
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
pub fn is_every_action(pattern: &&str) -> bool {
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
    if fields
        .get(5)
        .is_some_and(|name| name.starts_with(SERVICE_LINKED_ROLES))
    {
        return Cover::None;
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

    /// Whether it allows every action on every resource.
    fn is_everything(&self) -> bool {
        self.allows && self.names_every_action() && self.names_every_resource()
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

/// The statements of a policy document. None when it is not a policy that can be read.
fn statements(policy: &Value) -> Option<Vec<Statement<'_>>> {
    let statements = match policy.get("Statement")? {
        Value::Array(many) => many.iter().collect::<Vec<_>>(),
        one @ Value::Object(_) => vec![one],
        _ => return None,
    };
    let variables = policy["Version"] == WITH_VARIABLES;
    statements
        .into_iter()
        .enumerate()
        .map(|(index, one)| Statement::read(index, one, variables))
        .collect()
}

/// The furthest the statements together let their holder use one of `actions`.
fn furthest(statements: &[Statement], actions: &[(&str, &str)]) -> Reach {
    let reaches = actions
        .iter()
        .map(|(action, kind)| allowed(statements, action, kind));
    reaches.max().unwrap_or(Reach::No)
}

/// Whether statements that allow all but a few things add up to full access, because the
/// statements as a whole let their holder use IAM to give themselves those too.
fn all_but_adds_up(statements: &[Statement]) -> Reach {
    let mut all_but = statements.iter().filter(|one| one.is_all_but()).peekable();
    if all_but.peek().is_none() {
        return Reach::No;
    }
    let certain = all_but.any(|one| !one.conditional);
    let rest = furthest(statements, &TAKING_OVER).max(allowed(statements, IAM_ACTIONS, ""));
    let reach = furthest(statements, &SELF_GRANTING).max(rest.min(Reach::Unclear));
    if certain {
        reach
    } else {
        reach.min(Reach::Unclear)
    }
}

/// The statements of a policy document that give full administrator access, each named by its
/// position from 1 and its Sid. Such a statement allows every action on every resource, or, with
/// `NotAction` or `NotResource`, all but a few while the document as a whole lets its holder use
/// IAM to give themselves those too. None when the document is not a policy that can be read, or
/// when it does not tell whether it leaves full access: something that matters stands under a
/// condition, or only a part of IAM is open.
pub fn full_admin_statements(document: &str) -> Option<Vec<String>> {
    let policy: Value = serde_json::from_str(document).ok()?;
    let statements = statements(&policy)?;
    let mut found: Vec<String> = statements
        .iter()
        .filter(|one| one.is_everything())
        .map(Statement::described)
        .collect();
    match all_but_adds_up(&statements) {
        Reach::No => {}
        Reach::Yes => found.extend(
            statements
                .iter()
                .filter(|one| one.is_all_but() && !one.conditional)
                .map(Statement::described),
        ),
        Reach::Unclear if found.is_empty() => return None,
        Reach::Unclear => {}
    }
    Some(found)
}

/// What all policies of one holder give together, each named by its place in the list.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Together {
    /// Those that give full administrator access by themselves.
    pub alone: Vec<usize>,
    /// Where none does: those that give it with one another, because one allows all but a few things
    /// and another one opens IAM.
    pub added_up: Vec<usize>,
    /// Those that cannot be read, or leave open whether they give it.
    pub unjudged: Vec<usize>,
}

/// Weighs the documents of all policies one user, role or permission set holds, as
/// [`full_admin_statements`] weighs the statements of one: what one policy leaves out another one
/// can give back, and a `Deny` in one closes what another one allows.
pub fn full_admin_together(documents: &[&str]) -> Together {
    let policies: Vec<Option<Value>> = documents
        .iter()
        .map(|document| serde_json::from_str(document).ok())
        .collect();
    let mut together = Together::default();
    // Every statement that could be read, and beside it the place of its policy.
    let (mut read, mut places) = (Vec::new(), Vec::new());
    for (place, policy) in policies.iter().enumerate() {
        match policy.as_ref().and_then(statements) {
            None => together.unjudged.push(place),
            Some(own) => {
                if own.iter().any(Statement::is_everything) {
                    together.alone.push(place);
                }
                places.extend(own.iter().map(|_| place));
                read.extend(own);
            }
        }
    }
    let reach = all_but_adds_up(&read);
    if reach == Reach::No {
        return together;
    }
    // Whether a statement opens IAM as far as they do together.
    let opens_iam = |one: &Statement, actions: &[(&str, &str)]| {
        one.allows
            && actions.iter().any(|(action, kind)| {
                allowed(&read, action, kind).min(one.reach(action, kind)) >= reach
            })
    };
    // The places of the policies with a statement of which `holds` is true, each once.
    let of = |holds: &dyn Fn(&Statement) -> bool| {
        let mut found: Vec<usize> = read
            .iter()
            .zip(&places)
            .filter(|(one, _)| holds(one))
            .map(|(_, place)| *place)
            .collect();
        found.dedup();
        found
    };
    if reach == Reach::Yes {
        let all_but = of(&|one| one.is_all_but() && !one.conditional);
        let opening = of(&|one| opens_iam(one, &SELF_GRANTING));
        let (alone, others): (Vec<_>, Vec<_>) = all_but
            .into_iter()
            .partition(|place| opening.contains(place));
        together.alone.extend(alone);
        if together.alone.is_empty() {
            together.added_up = others;
            together.added_up.extend(opening);
        }
        together.alone.sort_unstable();
        together.alone.dedup();
    } else {
        together.unjudged.extend(of(&|one| {
            one.is_all_but()
                || opens_iam(one, &SELF_GRANTING)
                || opens_iam(one, &TAKING_OVER)
                || opens_iam(one, &[(IAM_ACTIONS, "")])
        }));
    }
    together.added_up.sort_unstable();
    together.unjudged.sort_unstable();
    together.unjudged.dedup();
    together
}
