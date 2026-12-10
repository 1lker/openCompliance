//! Shared read-only Microsoft Graph v1.0 client used by the Azure, Microsoft Entra ID, and
//! Microsoft Intune connectors.
//!
//! Centralises OAuth 2.0 client-credentials token acquisition (client secret or PS256 RSA
//! certificate assertion), strict `https://graph.microsoft.com/v1.0/...` host isolation,
//! `Prefer: include-unknown-enum-members` headers for evolvable enumerations, HTTP 429
//! `Retry-After` / bounded exponential backoff within a run's lease deadline, Graph error
//! classification, and `@odata.nextLink` pagination.

pub mod auth;
mod client;
mod paging;

#[cfg(test)]
mod tests;

use std::{future::Future, time::Duration};

use axum::http::{HeaderMap, header};
use chrono::{DateTime, Utc};
use open_compliance_google_workspace::REQUEST_TIMEOUT;
use serde_json::Value;

pub use auth::{AuthError, CredentialSource, Credentials};
pub use client::{
    GRAPH, Graph, PREFER_INCLUDE_UNKNOWN_ENUM_MEMBERS, SourceError, UnknownForbidden,
    classify_response, classify_response_with, decode_response, parse_graph_v1_url,
};
pub use paging::{BoundedListing, Listing, list_all, list_all_until, list_all_with_lease};

/// One GET against Microsoft Graph v1.0. Tests replace it with recorded responses.
pub trait Fetch: Sync {
    fn get(&self, url: String) -> impl Future<Output = Result<Value, SourceError>> + Send;

    /// Extends the client's per-lease request deadline after a lease renewal. Recorded test
    /// fixtures have no wall-clock deadline and inherit this no-op default.
    fn renew_deadline(&self) {}
}

/// The HTTP client of every Microsoft Graph and Azure Resource Manager read, with the connectors'
/// per-request timeout and redirects disabled so bearer tokens never follow a redirect off-host.
pub fn http_client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
}

/// A GUID as Microsoft prints tenant, subscription, client, and directory object IDs.
pub fn valid_guid(value: &str) -> bool {
    let groups: Vec<&str> = value.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(group, length)| group.len() == length)
        && groups
            .iter()
            .all(|group| group.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Parses an HTTP `Retry-After` header value via the shared RFC 9110 parser
/// ([`crate::http::retry_after`]), saturating overflowing ASCII delay-seconds to [`Duration::MAX`]
/// so deadline checks reject huge delays immediately rather than falling back to short backoff.
///
/// References:
/// - RFC 9110 §10.2.3: <https://www.rfc-editor.org/rfc/rfc9110#section-10.2.3>
/// - Microsoft Graph throttling: <https://learn.microsoft.com/en-us/graph/throttling>
/// - Azure Resource Manager throttling:
///   <https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/request-limits-and-throttling>
pub fn retry_after_saturating(value: &str, now: DateTime<Utc>) -> Option<Duration> {
    if let Some(wait) = crate::http::retry_after(value, now) {
        return Some(wait);
    }
    let trimmed = value.trim();
    (!trimmed.is_empty() && trimmed.bytes().all(|byte| byte.is_ascii_digit()))
        .then_some(Duration::MAX)
}

/// Reads and parses the `Retry-After` header from `headers` using [`retry_after_saturating`],
/// returning `None` when absent, non-UTF-8, or unreadable.
pub fn retry_after_header_saturating(headers: &HeaderMap, now: DateTime<Utc>) -> Option<Duration> {
    let value = headers.get(header::RETRY_AFTER)?.to_str().ok()?;
    retry_after_saturating(value, now)
}
