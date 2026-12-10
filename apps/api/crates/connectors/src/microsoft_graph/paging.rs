//! Microsoft Graph v1.0 `@odata.nextLink` pagination.
//!
//! Validates both the initial URL and every `@odata.nextLink` against
//! [`super::parse_graph_v1_url`], strips any `#fragment` before cycle detection so fragment-only
//! differences cannot bypass loop rejection, rejects off-host, relative, non-string, or repeated
//! links as [`SourceError::PaginationGap`], and keeps items read from earlier pages before any
//! gap.

use std::{collections::HashSet, convert::Infallible, future::Future};

use serde_json::Value;
use tokio::time::Instant;

use super::{Fetch, SourceError, parse_graph_v1_url};

/// What a listing returned and what it could not read.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Listing {
    pub items: Vec<Value>,
    pub gap: Option<SourceError>,
}

/// What a deadline-bounded listing returned and whether the deadline cut it short.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BoundedListing {
    pub items: Vec<Value>,
    pub gap: Option<SourceError>,
    pub deadline_exceeded: bool,
}

async fn list_all_core<E, F, Fut>(
    fetch: &impl Fetch,
    url: String,
    deadline: Option<Instant>,
    mut before_next_page: F,
) -> Result<BoundedListing, E>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<(), E>>,
{
    let Some(mut initial) = parse_graph_v1_url(&url) else {
        return Ok(BoundedListing {
            items: Vec::new(),
            gap: Some(SourceError::Unavailable),
            deadline_exceeded: false,
        });
    };
    initial.set_fragment(None);
    let mut listing = BoundedListing::default();
    let mut seen = HashSet::new();
    let mut next = Some(String::from(initial));
    let mut first_page = true;
    while let Some(url) = next.take() {
        if !seen.insert(url.clone()) {
            listing.gap = Some(SourceError::PaginationGap);
            break;
        }
        if !first_page {
            before_next_page().await?;
        }
        first_page = false;
        if let Some(deadline) = deadline
            && Instant::now() >= deadline
        {
            listing.deadline_exceeded = true;
            listing.gap = Some(SourceError::Unavailable);
            break;
        }
        let fetched = match deadline {
            Some(deadline) => match tokio::time::timeout_at(deadline, fetch.get(url)).await {
                Ok(result) => result,
                Err(_) => {
                    listing.deadline_exceeded = true;
                    listing.gap = Some(SourceError::Unavailable);
                    break;
                }
            },
            None => fetch.get(url).await,
        };
        match fetched {
            Ok(page) => {
                let Some(items) = page["value"].as_array() else {
                    listing.gap = Some(SourceError::Unavailable);
                    break;
                };
                listing.items.extend(items.iter().cloned());
                match page.get("@odata.nextLink") {
                    None | Some(Value::Null) => {}
                    Some(Value::String(link)) => match parse_graph_v1_url(link) {
                        Some(mut parsed) => {
                            parsed.set_fragment(None);
                            next = Some(String::from(parsed));
                        }
                        None => {
                            listing.gap = Some(SourceError::PaginationGap);
                            break;
                        }
                    },
                    Some(_) => {
                        listing.gap = Some(SourceError::PaginationGap);
                        break;
                    }
                }
            }
            Err(error)
                if deadline.is_some_and(|d| Instant::now() >= d)
                    && error != SourceError::RateLimited =>
            {
                listing.deadline_exceeded = true;
                listing.gap = Some(SourceError::Unavailable);
                break;
            }
            Err(error) => {
                listing.gap = Some(error);
                break;
            }
        }
    }
    Ok(listing)
}

/// Reads a listing to its last page by following `@odata.nextLink`, invoking `before_next_page`
/// before fetching each subsequent page so long-running listings can renew a run lease or stop
/// early when the run is closed or disconnected.
pub async fn list_all_with_lease<E, F, Fut>(
    fetch: &impl Fetch,
    url: String,
    before_next_page: F,
) -> Result<Listing, E>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<(), E>>,
{
    let bounded = list_all_core(fetch, url, None, before_next_page).await?;
    Ok(Listing {
        items: bounded.items,
        gap: bounded.gap,
    })
}

/// Reads a listing to its last page by following `@odata.nextLink`. A next link that repeats an
/// earlier page, is not text, or is not a Microsoft Graph address ends it with a pagination gap,
/// never as the last page. A page without a `value` array is an invalid answer, never an empty
/// page. The items of the pages read before a gap are kept.
pub async fn list_all(fetch: &impl Fetch, url: String) -> Listing {
    match list_all_with_lease(fetch, url, || async { Ok::<(), Infallible>(()) }).await {
        Ok(listing) => listing,
        Err(never) => match never {},
    }
}

/// Reads a paginated Microsoft Graph v1.0 listing until `@odata.nextLink` ends or `deadline` is
/// reached. Rejects off-host, non-string, or repeated `@odata.nextLink` values as
/// [`SourceError::PaginationGap`], and records `deadline_exceeded = true` when the lease deadline
/// stops the listing (while preserving [`SourceError::RateLimited`]).
pub async fn list_all_until(fetch: &impl Fetch, url: String, deadline: Instant) -> BoundedListing {
    match list_all_core(fetch, url, Some(deadline), || async {
        Ok::<(), Infallible>(())
    })
    .await
    {
        Ok(listing) => listing,
        Err(never) => match never {},
    }
}
