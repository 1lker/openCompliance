//! The reader of resource policies that the public-access tests share: which statements allow
//! everyone, and whether a condition narrows such a statement to callers named with fixed
//! values. A condition the reader cannot judge never makes a statement private: the resource
//! is insufficient evidence that names the condition key.

use super::Failure;
use std::net::IpAddr;

use serde_json::{Map, Value};

use super::{Evaluation, Gap, RegionVerdict, all_pages, regional};
use crate::aws_connector::source::{CallError, PolicyRead, PolicyResource, Source};

/// Global condition keys that, matched against fixed values, narrow a statement that allows
/// everyone to named callers. These are the keys S3 lists for a policy that is not public:
/// an AWS principal (`aws:PrincipalOrgID`, `aws:PrincipalAccount`, `aws:PrincipalArn`),
/// `aws:SourceArn`, `aws:SourceVpc`, `aws:SourceVpce`, `aws:SourceOwner`, `aws:SourceAccount`
/// and `aws:userid`. Condition keys are compared without case.
/// https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html#access-control-block-public-access-policy-status
const NARROWING_KEYS: &[&str] = &[
    "aws:principalorgid",
    "aws:principalaccount",
    "aws:principalarn",
    "aws:sourcearn",
    "aws:sourcevpc",
    "aws:sourcevpce",
    "aws:sourceowner",
    "aws:sourceaccount",
    "aws:userid",
];
/// The source IP key, which narrows only with `IpAddress` and ranges no broader than S3
/// allows for a policy that is not public.
const SOURCE_IP: &str = "aws:sourceip";
/// The operators that grant access only when the key matches one of the listed values. A
/// negated operator, `...IfExists` (true when the key is absent), a set operator, `Null`,
/// `Bool`, a numeric or a date operator never narrows a statement here.
/// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html
const MATCHING: &[&str] = &[
    "StringEquals",
    "StringEqualsIgnoreCase",
    "StringLike",
    "ArnEquals",
    "ArnLike",
];
const IP_MATCHING: &str = "IpAddress";
/// S3 treats an `aws:SourceIp` range as public when its prefix is shorter than /8 (IPv4) or /32
/// (IPv6): these are the shortest prefixes it accepts for a policy that is not public.
const BROADEST_PRIVATE_IPV4_PREFIX: u8 = 8;
const BROADEST_PRIVATE_IPV6_PREFIX: u8 = 32;

/// What a wildcard or a policy variable in a value of a condition that would otherwise narrow a
/// statement means for a test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wildcards {
    /// The test cannot say whom the wildcard lets in: the statement is insufficient evidence.
    Unjudged,
    /// The condition does not narrow the statement, as the control behind the test fails a
    /// condition that holds a wildcard or a policy variable.
    Open,
}

/// Condition keys of one service that the reader also understands, in lower case, and how the
/// test reads a wildcard.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ServiceKeys {
    /// Keys that, matched against fixed values, narrow a statement as the global ones do.
    pub(crate) narrowing: &'static [&'static str],
    /// Keys that say how a caller reaches the resource, never who the caller is.
    pub(crate) open: &'static [&'static str],
    pub(crate) wildcards: Wildcards,
}

/// No service key beyond the global ones.
pub(crate) const GLOBAL_KEYS: ServiceKeys = ServiceKeys {
    narrowing: &[],
    open: &[],
    wildcards: Wildcards::Unjudged,
};

/// One condition of a statement: an operator, a key and the values it is matched against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Condition {
    pub(crate) operator: String,
    pub(crate) key: String,
    pub(crate) values: Vec<String>,
}

/// One statement of a resource policy, as the tests read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Statement {
    /// Its position from 1 and its Sid, as evidence names it.
    pub(crate) name: String,
    pub(crate) allows: bool,
    /// The principal is `*`, or names `*` for AWS or any other principal type.
    pub(crate) everyone: bool,
    /// The statement names NotPrincipal instead of Principal.
    pub(crate) not_principal: bool,
    /// The service principals it names.
    pub(crate) services: Vec<String>,
    pub(crate) conditions: Vec<Condition>,
}

/// A string, or a list of strings; a number or a boolean is read as its text. None for
/// anything else, which a policy the service accepted never holds.
fn texts(value: &Value) -> Option<Vec<String>> {
    let one = |value: &Value| match value {
        Value::String(text) => Some(text.clone()),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    };
    match value {
        Value::Array(many) => many.iter().map(one).collect(),
        other => one(other).map(|text| vec![text]),
    }
}

/// The principals of one kind: a string, or a list of at least one string. None for anything
/// else, which IAM does not accept in a principal.
fn named_principals(value: &Value) -> Option<Vec<String>> {
    match value {
        Value::String(text) => Some(vec![text.clone()]),
        Value::Array(many) if !many.is_empty() => many
            .iter()
            .map(|one| one.as_str().map(str::to_owned))
            .collect(),
        _ => None,
    }
}

/// Whether the principal names everyone, and the service principals it names. None for a
/// principal of a shape IAM does not accept: no kind, a kind with no principal, or a principal
/// that is not a string.
fn principal(value: &Value) -> Option<(bool, Vec<String>)> {
    match value {
        Value::String(text) if text == "*" => Some((true, Vec::new())),
        Value::Object(kinds) if !kinds.is_empty() => {
            let mut everyone = false;
            let mut services = Vec::new();
            for (kind, named) in kinds {
                let named = named_principals(named)?;
                everyone |= named.iter().any(|name| name == "*");
                if kind == "Service" {
                    services.extend(named);
                }
            }
            Some((everyone, services))
        }
        _ => None,
    }
}

fn conditions(value: Option<&Value>) -> Option<Vec<Condition>> {
    let Some(value) = value else {
        return Some(Vec::new());
    };
    let mut read = Vec::new();
    for (operator, keys) in value.as_object()? {
        for (key, values) in keys.as_object()? {
            read.push(Condition {
                operator: operator.clone(),
                key: key.clone(),
                values: texts(values)?,
            });
        }
    }
    Some(read)
}

fn statement(index: usize, statement: &Map<String, Value>) -> Option<Statement> {
    let allows = match statement.get("Effect")?.as_str()? {
        "Allow" => true,
        "Deny" => false,
        _ => return None,
    };
    let ((everyone, services), not_principal) =
        match (statement.get("Principal"), statement.get("NotPrincipal")) {
            (Some(value), None) => (principal(value)?, false),
            (None, Some(value)) => {
                principal(value)?;
                ((false, Vec::new()), true)
            }
            _ => return None,
        };
    Some(Statement {
        name: match statement.get("Sid").and_then(Value::as_str) {
            Some(sid) if !sid.is_empty() => format!("{} ({sid})", index + 1),
            _ => (index + 1).to_string(),
        },
        allows,
        everyone,
        not_principal,
        services,
        conditions: conditions(statement.get("Condition"))?,
    })
}

/// The statements of a resource policy. None when the document is not a policy that can be
/// read: not JSON, no statements, an Effect other than Allow or Deny, a statement with
/// neither Principal nor NotPrincipal, or a principal or condition of a shape IAM does not
/// accept.
pub(crate) fn statements(document: &str) -> Option<Vec<Statement>> {
    let policy: Value = serde_json::from_str(document).ok()?;
    let listed = match policy.get("Statement")? {
        Value::Array(many) if !many.is_empty() => many.iter().collect::<Vec<_>>(),
        one @ Value::Object(_) => vec![one],
        _ => return None,
    };
    listed
        .into_iter()
        .enumerate()
        .map(|(index, one)| statement(index, one.as_object()?))
        .collect()
}

/// The length of a CIDR prefix: digits only, never a sign.
fn prefix_length(prefix: &str) -> Option<u8> {
    prefix
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| prefix.parse().ok())
        .flatten()
}

/// Whether one `aws:SourceIp` value names a range no broader than S3 allows for a policy that
/// is not public. None when it is not an address or a CIDR range.
fn narrow_range(value: &str) -> Option<bool> {
    let (address, prefix) = match value.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix_length(prefix)?)),
        None => (value, None),
    };
    match address.parse::<IpAddr>().ok()? {
        IpAddr::V4(_) => {
            let prefix = prefix.unwrap_or(32);
            (prefix <= 32).then_some(prefix >= BROADEST_PRIVATE_IPV4_PREFIX)
        }
        IpAddr::V6(_) => {
            let prefix = prefix.unwrap_or(128);
            (prefix <= 128).then_some(prefix >= BROADEST_PRIVATE_IPV6_PREFIX)
        }
    }
}

/// A value with a wildcard or a policy variable is not a fixed value.
fn fixed(value: &str) -> bool {
    !value.contains(['*', '?']) && !value.contains("${")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Narrowing {
    /// The condition limits the statement to callers named with fixed values.
    Narrows,
    /// The condition does not limit who the caller is.
    Open,
    /// The reader cannot judge the condition.
    Unjudged,
}

fn judge(condition: &Condition, keys: &ServiceKeys) -> Narrowing {
    let key = condition.key.to_ascii_lowercase();
    if keys.open.contains(&key.as_str()) {
        return Narrowing::Open;
    }
    if condition.values.is_empty() {
        return Narrowing::Unjudged;
    }
    if key == SOURCE_IP {
        if condition.operator != IP_MATCHING {
            return Narrowing::Unjudged;
        }
        // The values are alternatives: one range that is too broad lets that whole range in,
        // whatever else the list holds.
        let ranges: Vec<Option<bool>> = condition
            .values
            .iter()
            .map(|value| narrow_range(value))
            .collect();
        return if ranges.contains(&Some(false)) {
            Narrowing::Open
        } else if ranges.iter().all(|range| *range == Some(true)) {
            Narrowing::Narrows
        } else {
            Narrowing::Unjudged
        };
    }
    let understood =
        NARROWING_KEYS.contains(&key.as_str()) || keys.narrowing.contains(&key.as_str());
    if !understood || !MATCHING.contains(&condition.operator.as_str()) {
        Narrowing::Unjudged
    } else if condition.values.iter().all(|value| fixed(value)) {
        Narrowing::Narrows
    } else if keys.wildcards == Wildcards::Open {
        Narrowing::Open
    } else {
        Narrowing::Unjudged
    }
}

/// How a statement's conditions on `key` (lower case) limit it: `Narrows` when one limits it
/// with fixed values, `Unjudged` when none does and one is a condition the reader cannot judge,
/// `Open` when none limits it, and None when no condition names the key.
pub(crate) fn limited_by(
    statement: &Statement,
    key: &str,
    keys: &ServiceKeys,
) -> Option<Narrowing> {
    let judged: Vec<Narrowing> = statement
        .conditions
        .iter()
        .filter(|condition| condition.key.eq_ignore_ascii_case(key))
        .map(|condition| judge(condition, keys))
        .collect();
    if judged.is_empty() {
        None
    } else if judged.contains(&Narrowing::Narrows) {
        Some(Narrowing::Narrows)
    } else if judged.contains(&Narrowing::Unjudged) {
        Some(Narrowing::Unjudged)
    } else {
        Some(Narrowing::Open)
    }
}

/// What a resource policy shows about access by everyone.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Exposure {
    /// Statements that allow everyone with no condition that narrows them.
    pub(crate) public: Vec<String>,
    /// Statements that allow everyone, or everyone but the named principals, under
    /// conditions the reader cannot judge, each with the condition keys.
    pub(crate) unjudged: Vec<String>,
}

/// The statements that allow everyone and are not narrowed to fixed callers. A statement
/// with a condition that narrows it is private whatever its other conditions are, because
/// every condition of a statement must match. Deny statements are not counted.
pub(crate) fn exposure(statements: &[Statement], keys: &ServiceKeys) -> Exposure {
    let mut found = Exposure::default();
    for statement in statements.iter().filter(|statement| statement.allows) {
        if statement.not_principal {
            found.unjudged.push(format!(
                "statement {} allows everyone except the principals it names (NotPrincipal)",
                statement.name
            ));
            continue;
        }
        if !statement.everyone {
            continue;
        }
        let judged: Vec<(Narrowing, &Condition)> = statement
            .conditions
            .iter()
            .map(|condition| (judge(condition, keys), condition))
            .collect();
        if judged
            .iter()
            .any(|(narrowing, _)| *narrowing == Narrowing::Narrows)
        {
            continue;
        }
        let mut unjudged: Vec<&str> = Vec::new();
        for (_, condition) in judged
            .iter()
            .filter(|(narrowing, _)| *narrowing == Narrowing::Unjudged)
        {
            // Condition keys are compared without case, so a key named twice is named once.
            if !unjudged
                .iter()
                .any(|key| key.eq_ignore_ascii_case(&condition.key))
            {
                unjudged.push(&condition.key);
            }
        }
        if unjudged.is_empty() {
            found
                .public
                .push(format!("statement {} allows everyone", statement.name));
        } else {
            found.unjudged.push(format!(
                "statement {} allows everyone under condition key {}, which this test cannot judge",
                statement.name,
                unjudged.join(", ")
            ));
        }
    }
    found
}

/// How one per-resource policy test names and judges what it reads.
pub(crate) struct PolicyTest {
    pub(crate) kind: PolicyResource,
    /// Names the test in each Region's evidence label.
    pub(crate) label: &'static str,
    /// The calls the evidence comes from.
    pub(crate) source: &'static str,
    /// The resource kind, singular and plural.
    pub(crate) noun: (&'static str, &'static str),
    /// How a listed identifier is named in evidence.
    pub(crate) name: fn(&str) -> String,
    /// What a readable policy shows.
    pub(crate) judge: fn(&[Statement]) -> Exposure,
}

/// The exposure every policy test without service keys reads.
pub(crate) fn global_exposure(statements: &[Statement]) -> Exposure {
    exposure(statements, &GLOBAL_KEYS)
}

fn plural(count: usize, noun: (&str, &str)) -> String {
    format!("{count} {}", if count == 1 { noun.0 } else { noun.1 })
}

/// Settles one Region from what each listed resource's policy shows, one sentence for each
/// resource that is open to everyone, that the test cannot judge, or that could not be read. A
/// failure stands next to a gap; a statement the test cannot judge is insufficient evidence
/// that names its condition keys; a read that failed is a gap that names the call and the
/// resource.
pub(crate) fn region_verdict(
    test: &PolicyTest,
    region: &str,
    reads: Vec<(String, PolicyRead)>,
) -> RegionVerdict {
    let noun = test.noun.0;
    let mut failures = Vec::new();
    let mut unproven = Vec::new();
    let mut gaps = Vec::new();
    let mut judged = 0;
    for (resource, read) in reads {
        let name = (test.name)(&resource);
        let document = match read {
            PolicyRead::OutOfScope => continue,
            PolicyRead::NoPolicy => {
                judged += 1;
                continue;
            }
            PolicyRead::Failed(call, error) => {
                gaps.push(Gap::call_for(call, &format!("{noun} {name}"), error));
                continue;
            }
            PolicyRead::Unreadable(call, what) => {
                gaps.push(Gap::unreadable_for(
                    call,
                    format!(
                        "{call} for {noun} {name} answered {what}, which this test cannot read."
                    ),
                ));
                continue;
            }
            PolicyRead::Policy(document) => document,
        };
        let Some(read) = statements(&document) else {
            gaps.push(Gap::unreadable_for(
                test.kind.policy_call(),
                format!(
                    "{} returned a policy for {noun} {name} that cannot be read.",
                    test.kind.policy_call()
                ),
            ));
            continue;
        };
        judged += 1;
        let found = (test.judge)(&read);
        if !found.public.is_empty() {
            failures.push(Failure::of(
                format!("{noun}/{region}/{resource}"),
                format!("{} ({region})", capitalized(&name)),
                format!(
                    "Open to everyone: {noun} {name} ({}).",
                    found.public.join("; ")
                ),
            ));
        }
        if !found.unjudged.is_empty() {
            unproven.push(format!(
                "Not judged: {noun} {name} ({}).",
                found.unjudged.join("; ")
            ));
        }
    }
    if failures.is_empty() && unproven.is_empty() && gaps.is_empty() && judged == 0 {
        return RegionVerdict::Empty(format!("No {} to judge in this Region.", test.noun.1));
    }
    if failures.is_empty() && unproven.is_empty() && gaps.is_empty() {
        return RegionVerdict::Pass(if judged == 0 {
            format!("No {} to judge in this Region.", test.noun.1)
        } else {
            format!(
                "Read {}; no policy allows everyone.",
                plural(judged, test.noun)
            )
        });
    }
    RegionVerdict::Findings {
        failures,
        unproven,
        read: true,
        gaps,
    }
}

/// Every selected Region's resources of one kind, listed to the last page.
pub(crate) type Listings = Vec<(String, Result<Vec<String>, CallError>)>;

/// Runs one per-resource policy test in every selected Region: lists the resources to the
/// last page, then reads each one's policy.
pub(crate) async fn resource_policies<S: Source>(
    source: &S,
    test: &PolicyTest,
    regions: &[String],
) -> Evaluation {
    let mut listings = Vec::new();
    for region in regions {
        let listed = all_pages(|token| source.policy_resources(test.kind, region, token)).await;
        listings.push((region.clone(), listed));
    }
    read_policies(source, test, &listings).await
}

/// Reads the policy of each resource of a listing already read, and settles each Region.
pub(crate) async fn read_policies<S: Source>(
    source: &S,
    test: &PolicyTest,
    listings: &Listings,
) -> Evaluation {
    let mut verdicts = Vec::new();
    for (region, listed) in listings {
        let verdict = match listed {
            Err(error) => RegionVerdict::Unread(*error, test.kind.list_call().to_owned()),
            Ok(resources) => {
                let mut reads = Vec::new();
                for resource in resources {
                    let read = source.resource_policy(test.kind, region, resource).await;
                    reads.push((resource.clone(), read));
                }
                region_verdict(test, region, reads)
            }
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(test.label, test.source, verdicts)
}

/// `text` with its first letter in capitals, for a name that starts a label.
fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}
