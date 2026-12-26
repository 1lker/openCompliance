//! Reads a policy written out in the code as `jsonencode({…})` or as a heredoc. The plan holds no
//! text of a policy that names something which exists only after the change, though its author
//! wrote down who it lets in. Nothing is evaluated here: a value that is not written out stays
//! unknown, and a policy with an unknown value where the test looks is not read at all.

use serde_json::{Map, Value, json};

use super::{
    hcl::{arguments, closed, jump, parts},
    plan::steps,
};

/// Stands for text the code does not spell out but which cannot be a wildcard or end a quote: the
/// ARN of a resource.
const NAMED: char = '\u{fffd}';
/// Stands for text that could be anything.
const ANYTHING: char = '\u{fffe}';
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
    let statements = statements
        .into_iter()
        .map(|one| statement(one.as_object()?, needed))
        .collect::<Option<Vec<_>>>()?;
    Some(json!({ "Statement": statements }).to_string())
}

fn statement(written: &Map<String, Value>, needed: &[&str]) -> Option<Value> {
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
            "condition" => json!({ "Unknown": { "unknown": NAMED } }),
            // Which resource it is matters only where every action is allowed.
            "resources" | "not_resources" if !every_action(written.get("Action")) => continue,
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
            !text.contains(ANYTHING) || text.contains(|sign| !matches!(sign, '*' | ANYTHING))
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
        Some(Value::String(text)) => text.contains(ANYTHING) || matches!(&**text, "*" | "*:*"),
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
        _ => String::from(if is_named(text) { NAMED } else { ANYTHING }).into(),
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
    fill(text, |inside| {
        Some(if is_named(inside) { NAMED } else { ANYTHING })
    })
}

/// The JSON of a heredoc. A value put into it could end the quotes around it, so it is read only
/// when each of them is a name that cannot.
fn heredoc(text: &str) -> Option<Value> {
    let (_, body) = text.split_once('\n')?;
    let (body, _) = body.rsplit_once('\n')?;
    let filled = fill(body, |inside| is_named(inside).then_some(NAMED))?;
    serde_json::from_str(&filled).ok()
}

/// Puts a sign in the place of each `${…}`. None for a template that chooses or repeats, `%{…}`.
fn fill(text: &str, sign: impl Fn(&str) -> Option<char>) -> Option<String> {
    let mut filled = String::new();
    let mut rest = text;
    while let Some(at) = rest.find(['$', '%', NAMED, ANYTHING]) {
        filled.push_str(&rest[..at]);
        rest = &rest[at..];
        if let Some(inside) = rest.strip_prefix("${") {
            let end = closed(inside, 0, 0)?;
            filled.push(sign(inside[..end - 1].trim())?);
            rest = &inside[end..];
        } else if rest.starts_with("%{") || rest.starts_with([NAMED, ANYTHING]) {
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

/// Whether an expression is the ARN of a resource, the name of a bucket, or the account or
/// partition the plan runs in. The ARN of a stored object holds its free name.
fn is_named(expression: &str) -> bool {
    let Some(steps) = steps(expression) else {
        return false;
    };
    let names: Vec<&str> = steps.iter().map(|step| &*step.name).collect();
    match names[..] {
        ["data", "aws_caller_identity", _, "account_id"]
        | ["data", "aws_partition", _, "partition"]
        | ["aws_s3_bucket", _, "id" | "bucket"] => true,
        [kind, _, "arn" | "iam_arn"] => kind.starts_with("aws_") && !kind.contains("object"),
        _ => false,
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
