//! The reader of identity policies: which statements grant full administrator access.

use serde_json::Value;

/// The values of `Action` and `Resource` that name every action and every resource.
const EVERY_ACTION: &[&str] = &["*", "*:*"];
const EVERY_RESOURCE: &[&str] = &["*"];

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
pub fn full_admin_statements(document: &str) -> Option<Vec<String>> {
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
