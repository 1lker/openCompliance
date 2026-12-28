//! A synthetic Anthropic Admin API for tests. No test calls Anthropic.

use axum::http::{HeaderMap, Uri};
use serde_json::{Value, json};

/// What Anthropic answers the Admin API key of `organization`, which has one member.
pub fn own_organization(organization: &str, uri: &Uri, _: &HeaderMap) -> Option<Value> {
    let page = |data: Value| json!({"data": data, "has_more": false});
    Some(match uri.path().strip_prefix("/v1/organizations/")? {
        "me" => json!({"id": organization, "type": "organization", "name": organization}),
        "users" => page(json!([
            {"id": "user_1", "email": "ana@northwind.example", "role": "admin"}
        ])),
        "invites" | "api_keys" => page(json!([])),
        _ => return None,
    })
}
