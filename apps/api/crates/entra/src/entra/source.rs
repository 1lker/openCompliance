//! Reads Microsoft Graph v1.0 over REST JSON through the shared
//! [`open_compliance_connectors::microsoft_graph`] client.

pub(crate) use open_compliance_connectors::microsoft_graph::list_all_with_lease;
pub use open_compliance_connectors::microsoft_graph::{
    Fetch, GRAPH, Graph, Listing, SourceError, list_all,
};
#[cfg(test)]
pub(crate) use open_compliance_connectors::microsoft_graph::{
    PREFER_INCLUDE_UNKNOWN_ENUM_MEMBERS, classify_response,
};

/// Classifies a Microsoft Graph error response by HTTP status alone.
#[cfg(test)]
pub(crate) fn classify(status: reqwest::StatusCode) -> SourceError {
    classify_response(status, None)
}
