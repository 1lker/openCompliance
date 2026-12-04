//! Reads Google Cloud REST JSON APIs. Every request is a read: a GET, or one of the read
//! POST methods Google defines (`getIamPolicy`, `testIamPermissions`).

use std::{collections::HashSet, future::Future};

use reqwest::{StatusCode, Url};
use serde_json::Value;

use super::auth::Tokens;
use crate::connector_contract::CoverageReason;

pub(crate) const RESOURCE_MANAGER: &str = "https://cloudresourcemanager.googleapis.com/v3";
pub(crate) const IAM: &str = "https://iam.googleapis.com/v1";
pub(crate) const STORAGE: &str = "https://storage.googleapis.com/storage/v1";
pub(crate) const COMPUTE: &str = "https://compute.googleapis.com/compute/v1";
pub(crate) const SQL_ADMIN: &str = "https://sqladmin.googleapis.com/v1";

/// The read POST methods; any other POST is refused before it is sent.
const READ_METHODS: &[&str] = &[":getIamPolicy", ":testIamPermissions"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TokenScope {
    ReadOnly,
    Platform,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Request {
    Get {
        url: String,
        scope: TokenScope,
    },
    Read {
        url: String,
        body: Value,
        scope: TokenScope,
    },
}

impl Request {
    pub(crate) fn url(&self) -> &str {
        match self {
            Self::Get { url, .. } | Self::Read { url, .. } => url,
        }
    }

    /// Whether the request is one of the reads this connector may send.
    pub(crate) fn is_read(&self) -> bool {
        match self {
            Self::Get { .. } => true,
            Self::Read { .. } => {
                let url = self.url();
                let path = url.split('?').next().unwrap_or(url);
                READ_METHODS.iter().any(|method| path.ends_with(method))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SourceError {
    /// The service account lacks a permission, or the token was refused.
    PermissionDenied,
    /// The API is not enabled in the project.
    ApiDisabled,
    /// The project or resource does not exist or is not visible.
    NotFound,
    RateLimited,
    /// A listing repeated a page token, so later pages could not be read.
    PaginationGap,
    /// Google answered with a warning that the listing may be incomplete.
    PartialListing,
    Unavailable,
}

impl SourceError {
    pub(crate) fn reason(self) -> CoverageReason {
        match self {
            Self::PermissionDenied => CoverageReason::MissingPermission,
            Self::RateLimited => CoverageReason::RateLimit,
            Self::PaginationGap => CoverageReason::PaginationGap,
            Self::ApiDisabled | Self::NotFound | Self::PartialListing | Self::Unavailable => {
                CoverageReason::SourceUnavailable
            }
        }
    }

    /// Plain words for the evidence record.
    pub(crate) fn describe(self) -> &'static str {
        match self {
            Self::PermissionDenied => "the service account lacks a permission",
            Self::ApiDisabled => "the API is not enabled in the project",
            Self::NotFound => "the project or resource was not found",
            Self::RateLimited => "Google limited the requests",
            Self::PaginationGap => "a listing could not be read to its last page",
            Self::PartialListing => "Google reported that a listing may be incomplete",
            Self::Unavailable => "Google could not be reached",
        }
    }
}

/// One read against Google. Tests replace it with recorded responses.
pub(crate) trait Fetch: Sync {
    fn fetch(&self, request: Request) -> impl Future<Output = Result<Value, SourceError>> + Send;
}

/// Classifies a Google error response.
pub(crate) fn classify(status: StatusCode, body: &Value) -> SourceError {
    let disabled = || {
        let error = &body["error"];
        error["details"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|detail| detail["reason"] == "SERVICE_DISABLED")
            || error["errors"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|detail| detail["reason"] == "accessNotConfigured")
    };
    match status {
        StatusCode::FORBIDDEN if disabled() => SourceError::ApiDisabled,
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => SourceError::PermissionDenied,
        StatusCode::NOT_FOUND => SourceError::NotFound,
        StatusCode::TOO_MANY_REQUESTS => SourceError::RateLimited,
        _ => SourceError::Unavailable,
    }
}

pub(crate) struct Google {
    client: reqwest::Client,
    tokens: Tokens,
}

impl Google {
    pub(crate) fn new(client: reqwest::Client, tokens: Tokens) -> Self {
        Self { client, tokens }
    }
}

impl Fetch for Google {
    async fn fetch(&self, request: Request) -> Result<Value, SourceError> {
        if !request.is_read() {
            return Err(SourceError::PermissionDenied);
        }
        let token = |scope| match scope {
            TokenScope::ReadOnly => &self.tokens.read_only,
            TokenScope::Platform => &self.tokens.platform,
        };
        let builder = match &request {
            Request::Get { url, scope } => self.client.get(url).bearer_auth(token(*scope)),
            Request::Read { url, body, scope } => {
                self.client.post(url).bearer_auth(token(*scope)).json(body)
            }
        };
        let response = builder.send().await.map_err(|_| SourceError::Unavailable)?;
        let status = response.status();
        let body = response.json::<Value>().await.unwrap_or(Value::Null);
        if status.is_success() && body.is_object() {
            Ok(body)
        } else if status.is_success() {
            Err(SourceError::Unavailable)
        } else {
            Err(classify(status, &body))
        }
    }
}

/// What a read returned and what it could not read.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Listing {
    pub(crate) items: Vec<Value>,
    pub(crate) gaps: Vec<SourceError>,
}

impl Listing {
    pub(crate) fn failed(error: SourceError) -> Self {
        Self {
            items: Vec::new(),
            gaps: vec![error],
        }
    }
}

/// Warning codes with which Google marks a page of a listing as possibly incomplete: one or
/// more regions could not be reached, or more results exist than it returned (Cloud SQL
/// Admin `ApiWarning`).
const INCOMPLETE_LISTING_WARNINGS: &[&str] = &["REGION_UNREACHABLE", "MAX_RESULTS_EXCEEDS_LIMIT"];

fn marked_incomplete(page: &Value) -> bool {
    page["warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|warning| warning["code"].as_str())
        .any(|code| INCOMPLETE_LISTING_WARNINGS.contains(&code))
}

/// Reads a listing to its last page. A repeated page token ends it with a pagination gap,
/// and a page Google marks as possibly incomplete adds a gap.
pub(crate) async fn list_all(
    fetch: &impl Fetch,
    url: &str,
    items_key: &str,
    scope: TokenScope,
) -> Listing {
    let mut listing = Listing::default();
    let mut seen = HashSet::new();
    let mut token: Option<String> = None;
    loop {
        let Ok(mut page_url) = Url::parse(url) else {
            listing.gaps.push(SourceError::Unavailable);
            return listing;
        };
        if let Some(token) = &token {
            page_url.query_pairs_mut().append_pair("pageToken", token);
        }
        let page = match fetch
            .fetch(Request::Get {
                url: page_url.into(),
                scope,
            })
            .await
        {
            Ok(page) => page,
            Err(error) => {
                listing.gaps.push(error);
                return listing;
            }
        };
        if let Some(items) = page[items_key].as_array() {
            listing.items.extend(items.iter().cloned());
        }
        if marked_incomplete(&page) && !listing.gaps.contains(&SourceError::PartialListing) {
            listing.gaps.push(SourceError::PartialListing);
        }
        match page["nextPageToken"]
            .as_str()
            .filter(|next| !next.is_empty())
        {
            None => return listing,
            Some(next) if !seen.insert(next.to_owned()) => {
                listing.gaps.push(SourceError::PaginationGap);
                return listing;
            }
            Some(next) => token = Some(next.to_owned()),
        }
    }
}
