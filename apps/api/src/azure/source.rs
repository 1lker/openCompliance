//! Reads Azure Resource Manager over REST JSON. Every request is a GET: the connector has
//! no way to send anything else.

use std::{collections::HashSet, future::Future};

use reqwest::StatusCode;
use serde_json::Value;

use crate::connector_contract::CoverageReason;

pub(crate) const RESOURCE_MANAGER: &str = "https://management.azure.com";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SourceError {
    /// The identity lacks a role or permission at this scope, or the token was refused.
    PermissionDenied,
    /// The subscription or resource does not exist or is not visible to the identity.
    NotFound,
    RateLimited,
    /// A listing repeated a next link, so later pages could not be read.
    PaginationGap,
    Unavailable,
}

impl SourceError {
    pub(crate) fn reason(self) -> CoverageReason {
        match self {
            Self::PermissionDenied => CoverageReason::MissingPermission,
            Self::RateLimited => CoverageReason::RateLimit,
            Self::PaginationGap => CoverageReason::PaginationGap,
            Self::NotFound | Self::Unavailable => CoverageReason::SourceUnavailable,
        }
    }

    /// Plain words for the evidence record.
    pub(crate) fn describe(self) -> &'static str {
        match self {
            Self::PermissionDenied => "the identity lacks a permission at this scope",
            Self::NotFound => "the subscription or resource was not found",
            Self::RateLimited => "Azure limited the requests",
            Self::PaginationGap => "a listing could not be read to its last page",
            Self::Unavailable => "Azure could not be reached",
        }
    }
}

/// One GET against Azure Resource Manager. Tests replace it with recorded responses.
pub(crate) trait Fetch: Sync {
    fn get(&self, url: String) -> impl Future<Output = Result<Value, SourceError>> + Send;
}

/// Classifies an Azure Resource Manager error response.
pub(crate) fn classify(status: StatusCode) -> SourceError {
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => SourceError::PermissionDenied,
        StatusCode::NOT_FOUND => SourceError::NotFound,
        StatusCode::TOO_MANY_REQUESTS => SourceError::RateLimited,
        _ => SourceError::Unavailable,
    }
}

/// Azure Resource Manager with a short-lived bearer token.
pub(crate) struct Arm {
    client: reqwest::Client,
    token: String,
}

impl Arm {
    pub(crate) fn new(client: reqwest::Client, token: String) -> Self {
        Self { client, token }
    }
}

impl Fetch for Arm {
    async fn get(&self, url: String) -> Result<Value, SourceError> {
        // A next link names its own host; only Resource Manager receives the token.
        if !url.starts_with(&format!("{RESOURCE_MANAGER}/")) {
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
pub(crate) struct Listing {
    pub(crate) items: Vec<Value>,
    pub(crate) gap: Option<SourceError>,
}

/// Reads a listing to its last page by following `nextLink`. A repeated link ends it with a
/// pagination gap.
pub(crate) async fn list_all(fetch: &impl Fetch, url: String) -> Listing {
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
                if let Some(items) = page["value"].as_array() {
                    listing.items.extend(items.iter().cloned());
                }
                next = page["nextLink"]
                    .as_str()
                    .filter(|link| !link.is_empty())
                    .map(str::to_owned);
            }
            Err(error) => {
                listing.gap = Some(error);
                break;
            }
        }
    }
    listing
}
