//! The reader of resource policies that the public-access tests share: which statements allow
//! everyone, and whether a condition narrows such a statement to callers named with fixed
//! values. A condition the reader cannot judge never makes a statement private: the resource
//! is insufficient evidence that names the condition key.

use std::net::IpAddr;

use serde_json::{Map, Value};

use super::{Evaluation, Gap, RegionVerdict, all_pages, regional};
use crate::aws_connector::source::{PolicyRead, PolicyResource, Source};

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
/// S3 treats `aws:SourceIp` ranges broader than /8 for IPv4 or /32 for IPv6 as public.
const NARROWEST_PUBLIC_IPV4: u8 = 8;
const NARROWEST_PUBLIC_IPV6: u8 = 32;

/// Condition keys of one service that the reader also understands, in lower case.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ServiceKeys {
    /// Keys that, matched against fixed values, narrow a statement as the global ones do.
    pub(crate) narrowing: &'static [&'static str],
    /// Keys that say how a caller reaches the resource, never who the caller is.
    pub(crate) open: &'static [&'static str],
}

/// No service key beyond the global ones.
pub(crate) const GLOBAL_KEYS: ServiceKeys = ServiceKeys {
    narrowing: &[],
    open: &[],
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

/// Whether the principal names everyone, and the service principals it names. None for a
/// principal of a shape IAM does not accept.
fn principal(value: &Value) -> Option<(bool, Vec<String>)> {
    match value {
        Value::String(text) if text == "*" => Some((true, Vec::new())),
        Value::Object(kinds) => {
            let mut everyone = false;
            let mut services = Vec::new();
            for (kind, named) in kinds {
                let named = texts(named)?;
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
        Value::Array(many) => many.iter().collect::<Vec<_>>(),
        one @ Value::Object(_) => vec![one],
        _ => return None,
    };
    listed
        .into_iter()
        .enumerate()
        .map(|(index, one)| statement(index, one.as_object()?))
        .collect()
}

/// Whether one `aws:SourceIp` value names a range no broader than S3 allows for a policy that
/// is not public. None when it is not an address or a CIDR range.
fn narrow_range(value: &str) -> Option<bool> {
    let (address, prefix) = match value.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix.parse::<u8>().ok()?)),
        None => (value, None),
    };
    match address.parse::<IpAddr>().ok()? {
        IpAddr::V4(_) => {
            let prefix = prefix.unwrap_or(32);
            (prefix <= 32).then_some(prefix >= NARROWEST_PUBLIC_IPV4)
        }
        IpAddr::V6(_) => {
            let prefix = prefix.unwrap_or(128);
            (prefix <= 128).then_some(prefix >= NARROWEST_PUBLIC_IPV6)
        }
    }
}

/// A value with a wildcard or a policy variable is not a fixed value.
fn fixed(value: &str) -> bool {
    !value.contains(['*', '?']) && !value.contains("${")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Narrowing {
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
        return match condition
            .values
            .iter()
            .map(|value| narrow_range(value))
            .collect::<Option<Vec<bool>>>()
        {
            None => Narrowing::Unjudged,
            Some(ranges) if ranges.iter().all(|narrow| *narrow) => Narrowing::Narrows,
            Some(_) => Narrowing::Open,
        };
    }
    let understood =
        NARROWING_KEYS.contains(&key.as_str()) || keys.narrowing.contains(&key.as_str());
    if understood
        && MATCHING.contains(&condition.operator.as_str())
        && condition.values.iter().all(|value| fixed(value))
    {
        Narrowing::Narrows
    } else {
        Narrowing::Unjudged
    }
}

/// Whether a statement's conditions on `key` (lower case) limit it with fixed values: true
/// when one does, false when every condition on the key is one the reader cannot judge, None
/// when no condition names the key.
pub(crate) fn limited_by(statement: &Statement, key: &str, keys: &ServiceKeys) -> Option<bool> {
    let mut named = statement
        .conditions
        .iter()
        .filter(|condition| condition.key.eq_ignore_ascii_case(key))
        .peekable();
    named.peek()?;
    Some(named.any(|condition| judge(condition, keys) == Narrowing::Narrows))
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
        let mut unjudged: Vec<&str> = judged
            .iter()
            .filter(|(narrowing, _)| *narrowing == Narrowing::Unjudged)
            .map(|(_, condition)| condition.key.as_str())
            .collect();
        unjudged.dedup();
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

/// Settles one Region from what each listed resource's policy shows. A failure stands next to
/// a gap; a statement the test cannot judge is insufficient evidence that names its condition
/// keys; a read that failed is a gap that names the call and the resource.
pub(crate) fn region_verdict(test: &PolicyTest, reads: Vec<(String, PolicyRead)>) -> RegionVerdict {
    let noun = test.noun.0;
    let mut public = Vec::new();
    let mut unjudged = Vec::new();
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
                gaps.push(Gap::call(&format!("{call} for {noun} {name}"), error));
                continue;
            }
            PolicyRead::Unreadable(call, what) => {
                gaps.push(Gap::unreadable(format!(
                    "{call} for {noun} {name} answered {what}, which this test cannot read."
                )));
                continue;
            }
            PolicyRead::Policy(document) => document,
        };
        let Some(read) = statements(&document) else {
            gaps.push(Gap::unreadable(format!(
                "{} returned a policy for {noun} {name} that cannot be read.",
                test.kind.policy_call()
            )));
            continue;
        };
        judged += 1;
        let found = (test.judge)(&read);
        if !found.public.is_empty() {
            public.push(format!("{noun} {name} ({})", found.public.join("; ")));
        }
        if !found.unjudged.is_empty() {
            unjudged.push(format!("{noun} {name} ({})", found.unjudged.join("; ")));
        }
    }
    let failure = (!public.is_empty()).then(|| format!("Open to everyone: {}.", public.join(", ")));
    let unproven = (!unjudged.is_empty()).then(|| format!("Not judged: {}.", unjudged.join(", ")));
    if failure.is_none() && unproven.is_none() && gaps.is_empty() {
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
        failure,
        unproven,
        read: true,
        gaps,
    }
}

/// Runs one per-resource policy test in every selected Region: lists the resources to the
/// last page, then reads each one's policy.
pub(crate) async fn resource_policies<S: Source>(
    source: &S,
    test: &PolicyTest,
    regions: &[String],
) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in regions {
        let listed = all_pages(|token| source.policy_resources(test.kind, region, token)).await;
        let verdict = match listed {
            Err(error) => RegionVerdict::Unread(error, test.kind.list_call().to_owned()),
            Ok(resources) => {
                let mut reads = Vec::new();
                for resource in resources {
                    let read = source.resource_policy(test.kind, region, &resource).await;
                    reads.push((resource, read));
                }
                region_verdict(test, reads)
            }
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(test.label, test.source, verdicts)
}

/// The last part of an identifier after `separator`, or the whole identifier when that part
/// is empty.
pub(crate) fn last_part(identifier: &str, separator: char) -> String {
    match identifier.rsplit(separator).next() {
        Some(part) if !part.is_empty() => part.to_owned(),
        _ => identifier.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::{GLOBAL_KEYS, ServiceKeys, exposure, narrow_range, statements};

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
        };
        let document = |condition: &str| {
            statements(&format!(
                r#"{{"Statement":[{{"Effect":"Allow","Principal":{{"AWS":"*"}},"Action":"*","Condition":{condition}}}]}}"#
            ))
            .unwrap()
        };
        let caller = document(r#"{"StringEquals":{"kms:CallerAccount":"111122223333"}}"#);
        assert_eq!(exposure(&caller, &KEYS).public, Vec::<String>::new());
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
        ] {
            assert_eq!(statements(document), None, "{document}");
        }
    }

    #[test]
    fn a_source_range_is_narrow_only_within_the_s3_limits() {
        assert_eq!(narrow_range("203.0.113.7"), Some(true));
        assert_eq!(narrow_range("10.0.0.0/8"), Some(true));
        assert_eq!(narrow_range("0.0.0.0/1"), Some(false));
        assert_eq!(narrow_range("2001:db8::/32"), Some(true));
        assert_eq!(narrow_range("2001::/16"), Some(false));
        assert_eq!(narrow_range("10.0.0.0/33"), None);
        assert_eq!(narrow_range("10.0.0/8"), None);
    }
}
