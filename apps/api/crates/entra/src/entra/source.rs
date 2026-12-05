//! Reads Microsoft Graph v1.0 over REST JSON. Every request is a GET: the connector has no way to
//! send anything else.

use std::{collections::HashSet, future::Future};

use reqwest::StatusCode;
use serde_json::Value;

use crate::connector_contract::CoverageReason;

/// Microsoft Graph v1.0 in the public cloud.
pub const GRAPH: &str = "https://graph.microsoft.com/v1.0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceError {
    /// Graph answered 401 or 403. Microsoft documents 403 as a missing permission or a missing
    /// licence (<https://learn.microsoft.com/en-us/graph/errors>), so the two cannot be told
    /// apart from the answer alone.
    Refused,
    /// The object does not exist or is not visible to the app.
    NotFound,
    RateLimited,
    /// A listing repeated a next link, or gave one that is not a Microsoft Graph address, so
    /// later pages could not be read.
    PaginationGap,
    Unavailable,
    /// Microsoft Entra ID gave the app registration no token, so nothing was asked.
    NoToken,
}

impl SourceError {
    pub(crate) fn reason(self) -> CoverageReason {
        match self {
            Self::Refused | Self::NoToken => CoverageReason::MissingPermission,
            Self::RateLimited => CoverageReason::RateLimit,
            Self::PaginationGap => CoverageReason::PaginationGap,
            Self::NotFound | Self::Unavailable => CoverageReason::SourceUnavailable,
        }
    }
}

/// One GET against Microsoft Graph. Tests replace it with recorded responses.
pub trait Fetch: Sync {
    fn get(&self, url: String) -> impl Future<Output = Result<Value, SourceError>> + Send;
}

/// Classifies a Microsoft Graph error response.
pub(crate) fn classify(status: StatusCode) -> SourceError {
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => SourceError::Refused,
        StatusCode::NOT_FOUND => SourceError::NotFound,
        StatusCode::TOO_MANY_REQUESTS => SourceError::RateLimited,
        _ => SourceError::Unavailable,
    }
}

/// Microsoft Graph with a short-lived bearer token.
pub struct Graph {
    client: reqwest::Client,
    token: String,
}

impl Graph {
    pub fn new(client: reqwest::Client, token: String) -> Self {
        Self { client, token }
    }
}

impl Fetch for Graph {
    async fn get(&self, url: String) -> Result<Value, SourceError> {
        // A next link names its own host; only Microsoft Graph receives the token.
        if !url.starts_with(&format!("{GRAPH}/")) {
            return Err(SourceError::Unavailable);
        }
        let response = self
            .client
            .get(&url)
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|_| SourceError::Unavailable)?;
        let status = response.status();
        if !status.is_success() {
            return Err(classify(status));
        }
        match response.json::<Value>().await {
            Ok(body) if body.is_object() => Ok(body),
            _ => Err(SourceError::Unavailable),
        }
    }
}

/// What a listing returned and what it could not read.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Listing {
    pub items: Vec<Value>,
    pub gap: Option<SourceError>,
}

/// Reads a listing to its last page by following `@odata.nextLink`. A next link that repeats an
/// earlier page, is not text, or is not a Microsoft Graph address ends it with a pagination gap,
/// never as the last page. A page without a `value` array is an invalid answer, never an empty
/// page. The items of the pages read before a gap are kept.
pub async fn list_all(fetch: &impl Fetch, url: String) -> Listing {
    let mut listing = Listing::default();
    let mut seen = HashSet::new();
    let mut next = Some(url);
    while let Some(url) = next.take() {
        if !seen.insert(url.clone()) {
            listing.gap = Some(SourceError::PaginationGap);
            break;
        }
        match fetch.get(url).await {
            Ok(page) => {
                let Some(items) = page["value"].as_array() else {
                    listing.gap = Some(SourceError::Unavailable);
                    break;
                };
                listing.items.extend(items.iter().cloned());
                match page.get("@odata.nextLink") {
                    None | Some(Value::Null) => {}
                    Some(Value::String(link)) if link.starts_with(&format!("{GRAPH}/")) => {
                        next = Some(link.clone());
                    }
                    Some(_) => {
                        listing.gap = Some(SourceError::PaginationGap);
                        break;
                    }
                }
            }
            Err(error) => {
                listing.gap = Some(error);
                break;
            }
        }
    }
    listing
}
