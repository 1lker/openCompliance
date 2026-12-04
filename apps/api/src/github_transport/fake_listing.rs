//! The GraphQL pull request listing as a synthetic GitHub source serves it.

use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
pub(crate) struct ListingRequest {
    pub(crate) query: String,
    pub(crate) variables: Variables,
}

#[derive(Deserialize)]
pub(crate) struct Variables {
    pub(crate) owner: String,
    pub(crate) name: String,
    pub(crate) first: usize,
    after: Option<String>,
}

impl ListingRequest {
    /// The page asked for, counting from one. A synthetic cursor names the page it ends.
    pub(crate) fn page(&self) -> usize {
        self.variables.after.as_deref().map_or(1, |cursor| {
            cursor
                .parse::<usize>()
                .expect("synthetic cursor names a page")
                + 1
        })
    }
}

/// A listed pull request; a merge time makes it merged, otherwise it is closed at its last
/// update.
pub(crate) fn pull(
    id: u64,
    number: u64,
    repository: (u64, &str),
    updated_at: &str,
    merged_at: Option<&str>,
) -> Value {
    json!({
        "fullDatabaseId": id.to_string(),
        "number": number,
        "state": if merged_at.is_some() { "MERGED" } else { "CLOSED" },
        "baseRepository": {"databaseId": repository.0, "nameWithOwner": repository.1},
        "updatedAt": updated_at,
        "mergedAt": merged_at,
        "closedAt": merged_at.unwrap_or(updated_at),
    })
}

/// Page `page` of the listing, telling whether another page follows.
pub(crate) fn page(page: usize, nodes: Vec<Value>, more: bool) -> Value {
    let end_cursor = (!nodes.is_empty()).then(|| page.to_string());
    json!({"data": {"repository": {"pullRequests": {
        "pageInfo": {"hasNextPage": more, "endCursor": end_cursor},
        "nodes": nodes,
    }}}})
}
