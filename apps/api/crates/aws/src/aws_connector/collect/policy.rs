//! The reader of resource policies that the public-access tests share: which statements allow
//! everyone, and whether a condition narrows such a statement to callers named with fixed
//! values. A condition the reader cannot judge never makes a statement private: the resource
//! is insufficient evidence that names the condition key.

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
pub(crate) fn region_verdict(test: &PolicyTest, reads: Vec<(String, PolicyRead)>) -> RegionVerdict {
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
            failures.push(format!(
                "Open to everyone: {noun} {name} ({}).",
                found.public.join("; ")
            ));
        }
        if !found.unjudged.is_empty() {
            unproven.push(format!(
                "Not judged: {noun} {name} ({}).",
                found.unjudged.join("; ")
            ));
        }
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
                region_verdict(test, reads)
            }
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(test.label, test.source, verdicts)
}

#[cfg(test)]
mod tests {
    use super::{GLOBAL_KEYS, ServiceKeys, Wildcards, exposure, narrow_range, statements};

    fn public(document: &str) -> (Vec<String>, Vec<String>) {
        let found = exposure(&statements(document).unwrap(), &GLOBAL_KEYS);
        (found.public, found.unjudged)
    }

    /// A statement that allows `*` or `{"AWS": "*"}` with no condition is public; a named
    /// principal, a service principal or a denial is not.
    #[test]
    fn a_statement_that_allows_everyone_without_a_condition_is_public() {
        assert_eq!(
            public(
                r#"{"Statement":{"Sid":"Open","Effect":"Allow","Principal":"*","Action":"sqs:SendMessage","Resource":"*"}}"#
            )
            .0,
            vec!["statement 1 (Open) allows everyone".to_owned()]
        );
        assert_eq!(
            public(
                r#"{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"*"},
                {"Effect":"Allow","Principal":{"AWS":["arn:aws:iam::444455556666:root","*"]},"Action":"sns:Publish"}]}"#
            )
            .0,
            vec!["statement 2 allows everyone".to_owned()]
        );
        for private in [
            r#"{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"*"}]}"#,
            r#"{"Statement":[{"Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},"Action":"sns:Publish"}]}"#,
            r#"{"Statement":[{"Effect":"Deny","Principal":"*","Action":"*"}]}"#,
        ] {
            assert_eq!(public(private), (Vec::new(), Vec::new()), "{private}");
        }
    }

    /// A matching operator on a source or principal key with fixed values narrows the
    /// statement, keys compared without case; one narrowing condition is enough, because
    /// every condition of a statement must match.
    #[test]
    fn a_fixed_source_or_principal_condition_narrows_a_statement() {
        for condition in [
            r#"{"StringEquals":{"aws:SourceAccount":"111122223333"}}"#,
            r#"{"StringEquals":{"AWS:SourceOwner":"111122223333"}}"#,
            r#"{"ArnEquals":{"aws:SourceArn":"arn:aws:sns:us-east-1:111122223333:alerts"}}"#,
            r#"{"ArnLike":{"aws:SourceArn":["arn:aws:s3:::reports","arn:aws:s3:::exports"]}}"#,
            r#"{"StringEquals":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}}"#,
            r#"{"StringEquals":{"aws:SourceVpce":"vpce-0123456789abcdef0"}}"#,
            r#"{"IpAddress":{"aws:SourceIp":["203.0.113.0/24","2001:db8:1234::/48"]}}"#,
            r#"{"Bool":{"aws:SecureTransport":"true"},"StringEquals":{"aws:SourceAccount":"111122223333"}}"#,
        ] {
            let document = format!(
                r#"{{"Statement":[{{"Effect":"Allow","Principal":"*","Action":"*","Condition":{condition}}}]}}"#
            );
            assert_eq!(public(&document), (Vec::new(), Vec::new()), "{condition}");
        }
    }

    /// A wildcard, a policy variable, a negated, IfExists or set operator, or a key the reader
    /// does not know never makes a statement private: it is unjudged and names the key. A
    /// source range broader than S3 allows is public.
    #[test]
    fn a_condition_the_reader_cannot_judge_names_its_key_and_never_passes() {
        for (condition, key) in [
            (
                r#"{"StringLike":{"aws:SourceVpc":"vpc-*"}}"#,
                "aws:SourceVpc",
            ),
            (
                r#"{"StringEquals":{"aws:PrincipalArn":"arn:aws:iam::${aws:PrincipalAccount}:role/x"}}"#,
                "aws:PrincipalArn",
            ),
            (
                r#"{"StringNotEquals":{"aws:SourceAccount":"111122223333"}}"#,
                "aws:SourceAccount",
            ),
            (
                r#"{"StringEqualsIfExists":{"aws:SourceAccount":"111122223333"}}"#,
                "aws:SourceAccount",
            ),
            (
                r#"{"ForAnyValue:StringEquals":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}}"#,
                "aws:PrincipalOrgID",
            ),
            (
                r#"{"Bool":{"aws:SecureTransport":true}}"#,
                "aws:SecureTransport",
            ),
            (
                r#"{"NotIpAddress":{"aws:SourceIp":"10.0.0.0/8"}}"#,
                "aws:SourceIp",
            ),
            (
                r#"{"IpAddress":{"aws:SourceIp":"not-an-address"}}"#,
                "aws:SourceIp",
            ),
        ] {
            let document = format!(
                r#"{{"Statement":[{{"Effect":"Allow","Principal":"*","Action":"*","Condition":{condition}}}]}}"#
            );
            let (open, unjudged) = public(&document);
            assert!(open.is_empty(), "{condition}");
            assert_eq!(unjudged.len(), 1, "{condition}");
            assert!(unjudged[0].contains(key), "{condition}: {}", unjudged[0]);
        }
        let broad = r#"{"Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Condition":{"IpAddress":{"aws:SourceIp":["203.0.113.0/24","0.0.0.0/1"]}}}]}"#;
        assert_eq!(public(broad).0.len(), 1);
        let not_principal = r#"{"Statement":[{"Effect":"Allow","NotPrincipal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"*"}]}"#;
        assert!(public(not_principal).1[0].contains("NotPrincipal"));
    }

    /// A service's own keys: one that narrows like a global key, and one that says how a
    /// caller reaches the resource and so never narrows it.
    #[test]
    fn service_keys_narrow_or_stay_open_as_the_service_documents() {
        const KEYS: ServiceKeys = ServiceKeys {
            narrowing: &["kms:calleraccount"],
            open: &["lambda:functionurlauthtype"],
            wildcards: Wildcards::Unjudged,
        };
        let document = |condition: &str| {
            statements(&format!(
                r#"{{"Statement":[{{"Effect":"Allow","Principal":{{"AWS":"*"}},"Action":"*","Condition":{condition}}}]}}"#
            ))
            .unwrap()
        };
        let caller = document(r#"{"StringEquals":{"kms:CallerAccount":"111122223333"}}"#);
        // Narrowed: neither open nor left unjudged. Without the service key the same
        // statement is unjudged, which is how a test that ignores `narrowing` would show.
        let narrowed = exposure(&caller, &KEYS);
        assert_eq!(
            (narrowed.public, narrowed.unjudged),
            (Vec::<String>::new(), Vec::<String>::new())
        );
        assert_eq!(exposure(&caller, &GLOBAL_KEYS).unjudged.len(), 1);
        let url = document(r#"{"StringEquals":{"lambda:FunctionUrlAuthType":"NONE"}}"#);
        assert_eq!(exposure(&url, &KEYS).public.len(), 1);
    }

    /// A document that is not a readable resource policy is unread, never a policy that
    /// allows nothing.
    #[test]
    fn a_malformed_resource_policy_is_unreadable() {
        for document in [
            "not json",
            r#"{"Version":"2012-10-17"}"#,
            r#"{"Statement":[{"Effect":"Permit","Principal":"*","Action":"*"}]}"#,
            r#"{"Statement":[{"Effect":"Allow","Action":"*"}]}"#,
            r#"{"Statement":[{"Effect":"Allow","Principal":"everyone","Action":"*"}]}"#,
            r#"{"Statement":[{"Effect":"Allow","Principal":{"AWS":{"id":"*"}},"Action":"*"}]}"#,
            r#"{"Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Condition":["aws:SourceAccount"]}]}"#,
            r#"{"Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Condition":{"StringEquals":{"aws:SourceAccount":{"id":1}}}}]}"#,
            r#"{"Statement":[]}"#,
            r#"{"Statement":[{"Effect":"Allow","Principal":{},"Action":"*"}]}"#,
            r#"{"Statement":[{"Effect":"Allow","Principal":{"AWS":[]},"Action":"*"}]}"#,
            r#"{"Statement":[{"Effect":"Allow","Principal":{"AWS":true},"Action":"*"}]}"#,
            r#"{"Statement":[{"Effect":"Allow","Principal":{"AWS":123},"Action":"*"}]}"#,
            r#"{"Statement":[{"Effect":"Allow","Principal":{"AWS":["*",1]},"Action":"*"}]}"#,
            r#"{"Statement":[{"Effect":"Allow","NotPrincipal":{},"Action":"*"}]}"#,
        ] {
            assert_eq!(statements(document), None, "{document}");
        }
    }

    /// A wildcard or a policy variable in a condition that would otherwise limit a statement:
    /// a test whose control fails it reads the statement as open, the others leave it
    /// unjudged; a fixed value narrows it either way.
    #[test]
    fn a_wildcard_in_a_limiting_condition_is_open_or_unjudged_as_the_test_reads_it() {
        const FAILING: ServiceKeys = ServiceKeys {
            narrowing: &[],
            open: &[],
            wildcards: Wildcards::Open,
        };
        for condition in [
            r#"{"StringLike":{"aws:SourceAccount":"*"}}"#,
            r#"{"StringLike":{"aws:SourceArn":"arn:aws:sns:*:111122223333:*"}}"#,
            r#"{"StringEquals":{"aws:PrincipalOrgID":"${aws:PrincipalOrgID}"}}"#,
            r#"{"ArnLike":{"aws:SourceArn":["arn:aws:s3:::reports","arn:aws:s3:::*"]}}"#,
        ] {
            let policy = statements(&format!(
                r#"{{"Statement":[{{"Effect":"Allow","Principal":"*","Action":"*","Condition":{condition}}}]}}"#
            ))
            .unwrap();
            let open = exposure(&policy, &FAILING);
            assert_eq!(
                (open.public.len(), open.unjudged.len()),
                (1, 0),
                "{condition}"
            );
            let unjudged = exposure(&policy, &GLOBAL_KEYS);
            assert_eq!(
                (unjudged.public.len(), unjudged.unjudged.len()),
                (0, 1),
                "{condition}"
            );
        }
        // A condition the reader does not understand stays unjudged for every test, and a
        // fixed value that narrows the statement wins over a wildcard beside it.
        let mixed = statements(
            r#"{"Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Condition":{"Bool":{"aws:SecureTransport":"true"},"StringLike":{"aws:SourceAccount":"*"}}}]}"#,
        )
        .unwrap();
        assert_eq!(exposure(&mixed, &FAILING).unjudged.len(), 1);
        let narrowed = statements(
            r#"{"Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Condition":{"StringLike":{"aws:SourceAccount":"*"},"StringEquals":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}}}]}"#,
        )
        .unwrap();
        let found = exposure(&narrowed, &FAILING);
        assert_eq!((found.public.len(), found.unjudged.len()), (0, 0));
    }

    /// A condition key named twice, in any case, is named once, in the order it first appears.
    #[test]
    fn an_unjudged_condition_key_is_named_once() {
        let policy = statements(
            r#"{"Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Condition":{"StringNotEquals":{"aws:SourceAccount":"111122223333","aws:SourceVpc":"vpc-0123"},"StringNotLike":{"AWS:SourceAccount":"444455556666"}}}]}"#,
        )
        .unwrap();
        let named = &exposure(&policy, &GLOBAL_KEYS).unjudged[0];
        assert!(
            named.ends_with(
                "under condition key aws:SourceAccount, aws:SourceVpc, which this test cannot judge"
            ),
            "{named}"
        );
    }

    /// An `aws:SourceIp` list holding a range too broad for S3 is open, whatever else it
    /// holds, and a list that holds only what the reader cannot judge stays unjudged.
    #[test]
    fn a_broad_source_range_decides_whatever_else_the_list_holds() {
        let statement = |values: &str| {
            statements(&format!(
                r#"{{"Statement":[{{"Effect":"Allow","Principal":"*","Action":"*","Condition":{{"IpAddress":{{"aws:SourceIp":{values}}}}}}}]}}"#
            ))
            .unwrap()
        };
        let broad = exposure(
            &statement(r#"["0.0.0.0/0","not-an-address"]"#),
            &GLOBAL_KEYS,
        );
        assert_eq!((broad.public.len(), broad.unjudged.len()), (1, 0));
        let unreadable = exposure(
            &statement(r#"["203.0.113.0/24","not-an-address"]"#),
            &GLOBAL_KEYS,
        );
        assert_eq!((unreadable.public.len(), unreadable.unjudged.len()), (0, 1));
    }

    #[test]
    fn a_source_range_is_narrow_only_within_the_s3_limits() {
        assert_eq!(narrow_range("203.0.113.7"), Some(true));
        assert_eq!(narrow_range("10.0.0.0/8"), Some(true));
        assert_eq!(narrow_range("10.0.0.0/7"), Some(false));
        assert_eq!(narrow_range("0.0.0.0/1"), Some(false));
        assert_eq!(narrow_range("0.0.0.0/0"), Some(false));
        assert_eq!(narrow_range("2001:db8::/32"), Some(true));
        assert_eq!(narrow_range("2001:db8::/31"), Some(false));
        assert_eq!(narrow_range("2001::/16"), Some(false));
        assert_eq!(narrow_range("::/0"), Some(false));
        assert_eq!(narrow_range("10.0.0.0/33"), None);
        assert_eq!(narrow_range("2001:db8::/129"), None);
        assert_eq!(narrow_range("10.0.0/8"), None);
        // A prefix is digits: a sign, a space or nothing at all is not a range.
        for value in [
            "10.0.0.0/+8",
            "10.0.0.0/-8",
            "10.0.0.0/ 8",
            "10.0.0.0/",
            "2001:db8::/+32",
        ] {
            assert_eq!(narrow_range(value), None, "{value}");
        }
    }
}
