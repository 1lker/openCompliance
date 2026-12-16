//! Reads Microsoft Graph v1.0 over REST JSON through the shared
//! [`open_compliance_connectors::microsoft_graph`] client.

pub(crate) use open_compliance_connectors::microsoft_graph::list_all_with_lease;
pub use open_compliance_connectors::microsoft_graph::{
    Fetch, GRAPH, Graph, Listing, SourceError, list_all,
};
