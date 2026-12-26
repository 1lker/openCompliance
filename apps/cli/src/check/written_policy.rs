//! Reads a policy written out in the code as `jsonencode({…})` or as a heredoc. The plan holds no
//! text of a policy that names something which exists only after the change, though its author
//! wrote down who it lets in. Nothing is evaluated here: a value that is not written out stays
//! unknown, and a policy with an unknown value where the test looks is not read at all.

use std::{
    collections::HashSet,
    fmt::{self, Formatter},
};

use open_compliance_posture::identity_policy::is_every_action;
use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value, json};

use super::{
    hcl::{arguments, closed, jump, parts},
    plan::steps,
};

/// Stands for text the code does not spell out but which cannot be a wildcard or end a quote: the
/// ARN of a resource.
const NAMED: &str = "\u{fffd}";
/// Stands for the ARN of a bucket: which one is not known, but it is none of IAM.
const BUCKET: &str = "arn:\u{fffd}:s3:::\u{fffd}";
/// Stands for text that could be anything.
const ANYTHING: &str = "\u{fffe}";
/// How deep lists and objects may lie inside each other. A policy needs seven.
const MAX_DEPTH: usize = 16;
/// The keys of a statement, and what the tests call them.
const KEYS: [(&str, &str); 8] = [
    ("Effect", "effect"),
    ("Principal", "principals"),
    ("NotPrincipal", "not_principals"),
    ("Condition", "condition"),
    ("Action", "actions"),
    ("NotAction", "not_actions"),
    ("Resource", "resources"),
    ("NotResource", "not_resources"),
];

/// The policy that `text` writes, as far as the test needs it: `needed` are the parts of a
/// statement it looks at. None when one of them is not written out.
pub fn policy(text: &str, needed: &[&str]) -> Option<String> {
    let policy = if text.starts_with("<<") {
        heredoc(text)?
    } else {
        let text = without_comments(text)?;
        let [argument] = arguments(text.trim(), "jsonencode")?[..] else {
            return None;
        };
        value(argument, 0)?
    };
    let statements = match policy.get("Statement")? {
        Value::Array(many) => many.iter().collect(),
        one => vec![one],
    };
    let all_but = statements.iter().any(|one| {
        one["Effect"] != "Deny"
            && ["NotAction", "NotResource"]
                .iter()
                .any(|key| !one[key].is_null())
    });
    let statements = statements
        .into_iter()
        .map(|one| statement(one.as_object()?, needed, all_but))
        .collect::<Option<Vec<_>>>()?;
    let mut read = json!({ "Statement": statements });
    // It decides whether the policy may use variables.
    if let Some(version) = policy.get("Version") {
        read["Version"] = version.clone();
    }
    Some(read.to_string())
}

/// A condition that no test can judge.
pub fn unknown_condition() -> Value {
    json!({ "Unknown": { "unknown": NAMED } })
}

/// Stands for a resource the code or the plan does not tell. It may be one of IAM.
pub fn unknown_resource() -> Value {
    NAMED.into()
}

/// Reads one statement. What a `Deny` takes away counts where another statement allows `all_but`
/// what it names.
fn statement(written: &Map<String, Value>, needed: &[&str], all_but: bool) -> Option<Value> {
    let takes_away = all_but && written.get("Effect").is_some_and(|effect| effect == "Deny");
    let mut read = Map::new();
    for (key, value) in written {
        if key == "Sid" {
            continue;
        }
        let (_, part) = KEYS.iter().find(|(name, _)| name == key)?;
        if !needed.contains(part) {
            continue;
        }
        let value = match *part {
            _ if !unknown(value) => value.clone(),
            // A text with something else around the unknown part is not `*`.
            "principals" | "not_principals" if no_wildcard(value) => value.clone(),
            // No test can judge this one, so it never narrows a statement.
            "condition" => unknown_condition(),
            // Which one it is decides nothing by itself unless every action is allowed.
            "resources" if !takes_away && !every_action(written.get("Action")) => {
                unknown_resource()
            }
            _ => return None,
        };
        read.insert(key.clone(), value);
    }
    Some(read.into())
}

fn unknown(value: &Value) -> bool {
    match value {
        Value::String(text) => text.contains(ANYTHING),
        Value::Array(many) => many.iter().any(unknown),
        Value::Object(map) => map
            .iter()
            .any(|(key, value)| key.contains(ANYTHING) || unknown(value)),
        _ => false,
    }
}

/// Whether every unknown text in a principal has more to it than the unknown part.
fn no_wildcard(value: &Value) -> bool {
    match value {
        Value::String(text) => {
            !text.contains(ANYTHING) || text.contains(|sign| !"*\u{fffe}".contains(sign))
        }
        Value::Array(many) => many.iter().all(no_wildcard),
        Value::Object(map) => map
            .iter()
            .all(|(key, value)| !key.contains(ANYTHING) && no_wildcard(value)),
        _ => true,
    }
}

/// Whether a statement may allow every action. One that names none, or an unknown one, may.
fn every_action(action: Option<&Value>) -> bool {
    match action {
        Some(Value::Array(many)) => many.iter().any(|one| every_action(Some(one))),
        Some(Value::String(text)) => text.contains(ANYTHING) || is_every_action(&&**text),
        _ => true,
    }
}

/// The value of an expression. What is not written out becomes [`ANYTHING`]. None when the
/// expression cannot be split.
fn value(text: &str, depth: usize) -> Option<Value> {
    if depth > MAX_DEPTH {
        return None;
    }
    let whole = |from: &str| closed(from, 0, 0) == Some(from.len());
    if let Some(inside) = text.strip_prefix('{').filter(|inside| whole(inside)) {
        return object(&inside[..inside.len() - 1], depth);
    }
    if let Some(inside) = text.strip_prefix('[').filter(|inside| whole(inside)) {
        return parts(&inside[..inside.len() - 1], |bytes, at| bytes[at] == b',')?
            .into_iter()
            .filter(|one| !one.is_empty())
            .map(|one| value(one, depth + 1))
            .collect::<Option<Vec<_>>>()
            .map(Value::from);
    }
    if text.starts_with('"') && jump(text, 0, 0)? == text.len() {
        return Some(quoted(&text[1..text.len() - 1])?.into());
    }
    Some(match text {
        "true" => true.into(),
        "false" => false.into(),
        _ => stand_in(text).unwrap_or(ANYTHING).into(),
    })
}

fn object(inside: &str, depth: usize) -> Option<Value> {
    let mut read = Map::new();
    for entry in parts(inside, |bytes, at| matches!(bytes[at], b',' | b'\n'))? {
        if entry.is_empty() {
            continue;
        }
        let end = if entry.starts_with('"') {
            jump(entry, 0, 0)?
        } else {
            entry.find(|sign: char| !sign.is_ascii_alphanumeric() && sign != '_')?
        };
        let key = quoted(entry[..end].trim_matches('"'))?;
        let rest = entry[end..].trim_start();
        // A key in brackets and `for` are not followed.
        let rest = rest.strip_prefix(['=', ':'])?.trim();
        if key.is_empty() || rest.is_empty() || rest.starts_with('=') {
            return None;
        }
        if read.insert(key, value(rest, depth + 1)?).is_some() {
            return None;
        }
    }
    Some(read.into())
}

/// The text between two quotes.
fn quoted(text: &str) -> Option<String> {
    if text.contains('\\') {
        return Some(ANYTHING.into());
    }
    fill(text, |inside| Some(stand_in(inside).unwrap_or(ANYTHING)))
}

/// The JSON of a heredoc. A value put into it could end the quotes around it, so it is read only
/// when each of them is a name that cannot.
fn heredoc(text: &str) -> Option<Value> {
    let (_, body) = text.split_once('\n')?;
    let (body, _) = body.rsplit_once('\n')?;
    let filled = fill(body, stand_in)?;
    has_single_keys(&filled)
        .then(|| serde_json::from_str(&filled).ok())
        .flatten()
}

/// Whether no object of a JSON text names a key twice. Readers differ in which one they keep.
pub fn has_single_keys(text: &str) -> bool {
    serde_json::from_str::<SingleKeys>(text).is_ok()
}

struct SingleKeys;

impl<'de> Deserialize<'de> for SingleKeys {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        from.deserialize_any(SingleKeys)
    }
}

impl<'de> Visitor<'de> for SingleKeys {
    type Value = Self;

    fn expecting(&self, formatter: &mut Formatter) -> fmt::Result {
        formatter.write_str("JSON that names each key once")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self, A::Error> {
        let mut keys = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !keys.insert(key) {
                return Err(A::Error::custom("a key stands twice"));
            }
            map.next_value::<Self>()?;
        }
        Ok(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut many: A) -> Result<Self, A::Error> {
        while many.next_element::<Self>()?.is_some() {}
        Ok(self)
    }

    fn visit_str<E>(self, _: &str) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_unit<E>(self) -> Result<Self, E> {
        Ok(self)
    }
}

/// Puts a sign in the place of each `${…}`. None for a template that chooses or repeats, `%{…}`.
fn fill(text: &str, sign: impl Fn(&str) -> Option<&'static str>) -> Option<String> {
    let mut filled = String::new();
    let mut rest = text;
    while let Some(at) = rest.find(['$', '%', '\u{fffd}', '\u{fffe}']) {
        filled.push_str(&rest[..at]);
        rest = &rest[at..];
        if let Some(inside) = rest.strip_prefix("${") {
            let end = closed(inside, 0, 0)?;
            filled.push_str(sign(inside[..end - 1].trim())?);
            rest = &inside[end..];
        } else if rest.starts_with("%{") || rest.starts_with(NAMED) || rest.starts_with(ANYTHING) {
            return None;
        } else if rest.starts_with("$${") || rest.starts_with("%%{") {
            // Written out as `${`, which is how a policy names its own variables.
            filled.push_str(&rest[1..3]);
            rest = &rest[3..];
        } else {
            filled.push_str(&rest[..1]);
            rest = &rest[1..];
        }
    }
    filled.push_str(rest);
    Some(filled)
}

/// What stands for an expression that is the ARN of a resource, the name of a bucket, or the account or
/// partition the plan runs in. The ARN of a stored object holds its free name.
fn stand_in(expression: &str) -> Option<&'static str> {
    let steps = steps(expression)?;
    let names: Vec<&str> = steps.iter().map(|step| &*step.name).collect();
    match names[..] {
        ["data", "aws_caller_identity", _, "account_id"]
        | ["data", "aws_partition", _, "partition"]
        | ["aws_s3_bucket", _, "id" | "bucket"] => Some(NAMED),
        ["aws_s3_bucket", _, "arn"] => Some(BUCKET),
        [kind, _, "arn" | "iam_arn"] if kind.starts_with("aws_") && !kind.contains("object") => {
            Some(NAMED)
        }
        _ => None,
    }
}

fn without_comments(text: &str) -> Option<String> {
    let mut kept = String::new();
    let mut at = 0;
    while at < text.len() {
        let end = jump(text, at, 0)?;
        let part = text.get(at..end)?;
        if end > at + 1 && part.starts_with(['#', '/']) {
            kept.push(' ');
        } else {
            kept.push_str(part);
        }
        at = end;
    }
    Some(kept)
}
