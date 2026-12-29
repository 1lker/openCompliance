//! A synthetic Confluence Cloud for tests. No test calls Atlassian.

use axum::http::{HeaderMap, Uri};
use open_compliance_connectors::token_account::test_support::{asks_host, basic_user};
use serde_json::{Value, json};

use super::client::SPACES_PATH;

/// What Confluence answers a token of `site`, such as `north.atlassian.net`, when it is asked there
/// for the account `admin@north.example`: a site without spaces.
pub fn own_site(site: &str, uri: &Uri, headers: &HeaderMap) -> Option<Value> {
    let name = site.strip_suffix(".atlassian.net")?;
    let account = basic_user(headers)? == format!("admin@{name}.example");
    (account && asks_host(headers, site) && uri.path() == SPACES_PATH)
        .then(|| json!({"results": [], "_links": {}}))
}
