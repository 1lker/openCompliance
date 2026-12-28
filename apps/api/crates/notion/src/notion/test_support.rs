//! A synthetic Notion for tests. No test calls Notion.

use axum::http::{HeaderMap, Uri};
use serde_json::{Value, json};

/// What Notion answers an integration token of the workspace with the ID `workspace`, which has one
/// member.
pub fn own_workspace(workspace: &str, uri: &Uri, _: &HeaderMap) -> Option<Value> {
    Some(match uri.path() {
        "/v1/users/me" => json!({
            "object": "user", "id": "bot-1", "type": "bot",
            "bot": {"workspace_id": workspace, "workspace_name": workspace}
        }),
        "/v1/users" => json!({
            "object": "list", "has_more": false, "next_cursor": null,
            "results": [{
                "object": "user", "id": "person-1", "type": "person", "name": "Ana",
                "person": {"email": "ana@northwind.example"}
            }]
        }),
        _ => return None,
    })
}
