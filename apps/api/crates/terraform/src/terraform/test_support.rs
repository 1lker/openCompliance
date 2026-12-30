//! What a synthetic Terraform answers. No test calls a real one.

use axum::http::{HeaderMap, Uri};
use open_compliance_connectors::token_account::test_support::asks_host;
use serde_json::{Value, json};

use super::constants::HOSTED;

/// What HashiCorp's services answer a token of the organization `name`: an organization the token
/// can only read, without workspaces, projects or visible teams.
pub fn own_organization(name: &str, uri: &Uri, headers: &HeaderMap) -> Option<Value> {
    if !HOSTED.iter().any(|host| asks_host(headers, host)) {
        return None;
    }
    let below = uri
        .path()
        .strip_prefix("/api/v2/organizations/")?
        .strip_prefix(name)?;
    match below {
        "" => Some(json!({
            "data": {"id": name, "attributes": {"name": name, "permissions": {}}}
        })),
        "/workspaces" | "/projects" | "/teams" => Some(json!({
            "data": [],
            "meta": {"pagination": {"current-page": 1, "next-page": null, "total-count": 0}}
        })),
        _ => None,
    }
}
