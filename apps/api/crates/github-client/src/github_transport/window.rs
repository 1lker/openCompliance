use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer};
use serde_json::json;

use crate::github_source::has_required_facts;

use super::{
    AppCredentials, CaptureError, GRAPHQL_PATH, GitHubTransport, InstallationToken,
    InstalledRepository, PAGE_SIZE, Repository, SourceError, TokenScope, WindowCaptures,
    WindowSource, decode, next_page, rate_limit_wait,
};

const MAX_WINDOW_CAPTURES: usize = 50;

/// Closed and merged pull requests of one repository, most recently updated first (see
/// [`ListingOrder`] for what that order guarantees), with only the fields a window needs.
/// Each page costs one point of the GraphQL rate limit, which is separate from the REST
/// limit.
/// https://docs.github.com/en/graphql/reference/repos#repository
/// https://docs.github.com/en/graphql/reference/pulls#pullrequestorder
/// https://docs.github.com/en/graphql/guides/using-pagination-in-the-graphql-api
/// https://docs.github.com/en/graphql/overview/rate-limits-and-query-limits-for-the-graphql-api
const LISTING_QUERY: &str = "query($owner: String!, $name: String!, $first: Int!, $after: String) {
  repository(owner: $owner, name: $name) {
    pullRequests(states: [CLOSED, MERGED], orderBy: {field: UPDATED_AT, direction: DESC}, first: $first, after: $after) {
      pageInfo { hasNextPage endCursor }
      nodes { fullDatabaseId number state updatedAt mergedAt closedAt baseRepository { databaseId nameWithOwner } }
    }
  }
}";

/// Whether `full_name` names the configured repository; GitHub compares names without case.
fn names(full_name: &str, repository: &Repository<'_>) -> bool {
    full_name.split_once('/').is_some_and(|(owner, name)| {
        owner.eq_ignore_ascii_case(repository.owner) && name.eq_ignore_ascii_case(repository.name)
    })
}

#[derive(Deserialize, PartialEq, Eq)]
struct RepositoryMetadata {
    id: NonZeroU64,
    full_name: String,
    #[serde(default)]
    archived: bool,
    #[serde(default)]
    visibility: Option<String>,
}

#[derive(Deserialize)]
struct InstallationRepositories {
    total_count: usize,
    repositories: Vec<RepositoryMetadata>,
}

#[derive(Deserialize)]
struct GraphQlResponse<T> {
    data: Option<T>,
    #[serde(default)]
    errors: Vec<GraphQlError>,
}

#[derive(Deserialize)]
struct GraphQlError {
    #[serde(rename = "type")]
    kind: Option<String>,
}

#[derive(Deserialize)]
struct ListingData {
    repository: Option<ListingRepository>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListingRepository {
    pull_requests: PullConnection,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PullConnection {
    page_info: PageInfo,
    nodes: Vec<ListedPull>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PageInfo {
    has_next_page: bool,
    end_cursor: Option<String>,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum PullState {
    Closed,
    Merged,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct PullBase {
    database_id: NonZeroU64,
    name_with_owner: String,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct ListedPull {
    /// GitHub's numeric pull request ID, the `id` of the REST API.
    #[serde(rename = "fullDatabaseId", deserialize_with = "big_int")]
    id: NonZeroU64,
    number: NonZeroU64,
    state: PullState,
    base_repository: PullBase,
    updated_at: DateTime<Utc>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    merged_at: Option<DateTime<Utc>>,
    closed_at: DateTime<Utc>,
}

/// GraphQL sends a `BigInt` as a string.
fn big_int<'de, D: Deserializer<'de>>(deserializer: D) -> Result<NonZeroU64, D::Error> {
    String::deserialize(deserializer)?
        .parse()
        .map_err(serde::de::Error::custom)
}

#[derive(PartialEq, Eq)]
struct ListedPage {
    pulls: Vec<ListedPull>,
    next: bool,
}

#[derive(Default, PartialEq, Eq)]
struct Listing {
    pages: Vec<ListedPage>,
    failure: Option<SourceError>,
}

/// The order rule a window's completeness rests on, checked row by row over one listing
/// pass.
///
/// GitHub does not document the time it sorts the listing by, and the listing does not
/// follow the `updatedAt` it reports: a pull request can be listed among those updated
/// around its merge or close while it reports a later update. Listings of busy public
/// repositories fit a sort time between a pull request's merge (or its close, without a
/// merge) and its reported update, which gives this weaker rule: no pull request merged or
/// closed after the reported update of a pull request listed before it. Under that rule,
/// every pull request listed after one updated before a window's start merged or closed
/// before that start, so the listing can stop there. The rule is an assumption about
/// GitHub. It was checked on 4 December 2026 against the 600 most recently updated closed
/// pull requests of each of four busy public repositories, one pass each, and no pair broke
/// it. Every row the collector reads is checked against it, but the rows after the stop are
/// not read, so for them the rule is assumed.
/// https://docs.github.com/en/graphql/reference/pulls#pullrequestorder
#[derive(Default)]
struct ListingOrder {
    /// The earliest update reported so far, with the number of its pull request.
    earliest_update: Option<(DateTime<Utc>, NonZeroU64)>,
}

/// Two listed pull requests, by number, where the later one merged or closed after the
/// update reported by the earlier one.
#[derive(Debug, PartialEq, Eq)]
struct OrderBreak {
    earlier: NonZeroU64,
    later: NonZeroU64,
}

impl ListingOrder {
    /// Admits the next row of the pass when it merged or closed no later than every update
    /// reported before it.
    fn admit(&mut self, pull: &ListedPull) -> Result<(), OrderBreak> {
        let ended = pull.merged_at.unwrap_or(pull.closed_at);
        match self.earliest_update {
            Some((updated, earlier)) if ended > updated => {
                return Err(OrderBreak {
                    earlier,
                    later: pull.number,
                });
            }
            Some((updated, _)) if updated <= pull.updated_at => {}
            _ => self.earliest_update = Some((pull.updated_at, pull.number)),
        }
        Ok(())
    }
}

fn require_read_only_pull_request_permissions(
    permissions: &BTreeMap<String, String>,
) -> Result<(), SourceError> {
    if permissions.len() != 2
        || ["metadata", "pull_requests"]
            .iter()
            .any(|permission| permissions.get(*permission).map(String::as_str) != Some("read"))
    {
        return Err(SourceError::ScopeDenied);
    }
    Ok(())
}

impl GitHubTransport {
    pub async fn prepare_window(
        &self,
        credentials: &AppCredentials,
        repository: &Repository<'_>,
    ) -> Result<WindowSource, SourceError> {
        let token = self
            .scoped_installation_token(credentials, repository)
            .await?;
        self.prepare_source(token.token, repository).await
    }

    pub async fn verify_repository(
        &self,
        credentials: &AppCredentials,
        repository: &Repository<'_>,
    ) -> Result<NonZeroU64, SourceError> {
        let scoped = self
            .scoped_installation_token(credentials, repository)
            .await?;
        require_read_only_pull_request_permissions(&scoped.permissions)?;
        self.repository_id(&scoped.token, repository).await
    }

    /// Verifies one selected repository by its immutable ID: the token reaches only that
    /// repository and grants exactly `metadata:read` and `pull_requests:read`.
    pub async fn verify_selected(
        &self,
        credentials: &AppCredentials,
        repository_id: NonZeroU64,
    ) -> Result<(), SourceError> {
        let scoped = self
            .installation_token(credentials, TokenScope::Ids(&[repository_id]), true)
            .await?;
        require_read_only_pull_request_permissions(&scoped.permissions)?;
        self.scoped_repository(&scoped.token, repository_id).await?;
        Ok(())
    }

    async fn scoped_installation_token(
        &self,
        credentials: &AppCredentials,
        repository: &Repository<'_>,
    ) -> Result<InstallationToken, SourceError> {
        if !repository.valid() {
            return Err(SourceError::Configuration);
        }
        self.installation_token(credentials, TokenScope::Name(repository.name), true)
            .await
    }

    /// Prepares a window of one selected repository by its immutable ID: the token reaches
    /// that repository only, and its current name is read from the installation.
    pub async fn prepare_selected(
        &self,
        credentials: &AppCredentials,
        repository_id: NonZeroU64,
    ) -> Result<WindowSource, SourceError> {
        let token = self
            .installation_token(credentials, TokenScope::Ids(&[repository_id]), true)
            .await?;
        let full_name = self.scoped_repository(&token.token, repository_id).await?;
        Ok(WindowSource {
            repository_id,
            repository_name: full_name,
            token: token.token,
        })
    }

    /// The current name of the one repository an ID-scoped token reaches.
    async fn scoped_repository(
        &self,
        token: &str,
        repository_id: NonZeroU64,
    ) -> Result<String, SourceError> {
        let endpoint = self.url(&["installation", "repositories"]);
        let response = self
            .send(self.client.get(endpoint.clone()).bearer_auth(token), true)
            .await?;
        let next = next_page(response.headers(), &endpoint, 1, &mut None)?;
        let scope: InstallationRepositories = decode(response).await?;
        let [metadata] = scope.repositories.as_slice() else {
            return Err(SourceError::ScopeDenied);
        };
        let valid = metadata
            .full_name
            .split_once('/')
            .is_some_and(|(owner, name)| Repository { owner, name }.valid());
        if next || scope.total_count != 1 || metadata.id != repository_id || !valid {
            return Err(SourceError::ScopeDenied);
        }
        Ok(metadata.full_name.clone())
    }

    /// Every repository the installation reaches, read to the last page with a token that
    /// holds metadata permission only.
    /// https://docs.github.com/en/rest/apps/installations#list-repositories-accessible-to-the-app-installation
    pub async fn list_installation(
        &self,
        credentials: &AppCredentials,
    ) -> Result<Vec<InstalledRepository>, SourceError> {
        let token = self
            .installation_token(credentials, TokenScope::Listing, true)
            .await?;
        let endpoint = self.url(&["installation", "repositories"]);
        let mut listed: Vec<InstalledRepository> = Vec::new();
        let mut last_page = None;
        let mut page = 0;
        loop {
            page += 1;
            let request = self
                .client
                .get(endpoint.clone())
                .bearer_auth(&token.token)
                .query(&[("per_page", PAGE_SIZE), ("page", page)]);
            let response = self.send(request, true).await?;
            let next = next_page(response.headers(), &endpoint, page, &mut last_page)?;
            let scope: InstallationRepositories = decode(response).await?;
            if scope.repositories.len() > PAGE_SIZE {
                return Err(SourceError::InvalidResponse);
            }
            for metadata in scope.repositories {
                let valid = metadata
                    .full_name
                    .split_once('/')
                    .is_some_and(|(owner, name)| Repository { owner, name }.valid());
                if !valid || listed.iter().any(|known| known.id == metadata.id) {
                    return Err(SourceError::InvalidResponse);
                }
                listed.push(InstalledRepository {
                    id: metadata.id,
                    full_name: metadata.full_name,
                    archived: metadata.archived,
                    visibility: metadata.visibility,
                });
            }
            if !next {
                return if scope.total_count == listed.len() {
                    Ok(listed)
                } else {
                    Err(SourceError::InvalidResponse)
                };
            }
        }
    }

    async fn prepare_source(
        &self,
        token: String,
        repository: &Repository<'_>,
    ) -> Result<WindowSource, SourceError> {
        let repository_id = self.repository_id(&token, repository).await?;
        Ok(WindowSource {
            repository_id,
            repository_name: format!("{}/{}", repository.owner, repository.name),
            token,
        })
    }

    pub(crate) async fn capture_window(
        &self,
        source: &WindowSource,
        repository: Repository<'_>,
        from: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<WindowCaptures, SourceError> {
        if !repository.valid()
            || !source
                .repository_name
                .eq_ignore_ascii_case(&format!("{}/{}", repository.owner, repository.name))
            || from >= until
        {
            return Err(SourceError::Configuration);
        }
        Ok(self
            .read_window(
                &source.token,
                &repository,
                source.repository_id,
                from,
                until,
            )
            .await)
    }

    /// Captures a window of the repository the source was prepared for, under the name GitHub
    /// reported for its ID. One prepared source reads every part of a split window.
    pub async fn capture_prepared_window(
        &self,
        source: &WindowSource,
        from: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<WindowCaptures, SourceError> {
        let full_name = source.repository_name.clone();
        let (owner, name) = full_name
            .split_once('/')
            .ok_or(SourceError::InvalidResponse)?;
        self.capture_window(source, Repository { owner, name }, from, until)
            .await
    }

    async fn read_window(
        &self,
        token: &str,
        repository: &Repository<'_>,
        repository_id: NonZeroU64,
        from: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> WindowCaptures {
        let listing = self
            .list_window(token, repository, repository_id, from)
            .await;
        let mut window = WindowCaptures {
            repository_id,
            captures: Vec::new(),
            failure: listing.failure,
            fits_before: None,
        };

        let candidates = listing
            .pages
            .iter()
            .flat_map(|page| &page.pulls)
            .filter_map(|pull| {
                pull.merged_at
                    .filter(|merged| from <= *merged && *merged < until)
                    .map(|merged| (pull, merged))
            })
            .collect::<Vec<_>>();
        if candidates.len() > MAX_WINDOW_CAPTURES {
            if window.failure.is_none() {
                // Merge times never change, so the window ending at the first merge past
                // the limit holds at most the limit, without listing it again.
                let mut merges = candidates
                    .iter()
                    .map(|(_, merged)| *merged)
                    .collect::<Vec<_>>();
                merges.sort_unstable();
                window.fits_before = merges.get(MAX_WINDOW_CAPTURES).copied();
                window.failure = Some(SourceError::WindowLimit);
            }
            return window;
        }

        for (pull, merged_at) in candidates {
            let capture = match self
                .read_snapshot(
                    token,
                    repository,
                    pull.number,
                    Some((pull.id, repository_id)),
                )
                .await
            {
                Ok(capture) if capture.snapshot.merged_at == Some(merged_at) => capture,
                Ok(_) => {
                    window.failure.get_or_insert(SourceError::InvalidResponse);
                    break;
                }
                Err(CaptureError::PullRequestNotFound) => {
                    window.failure.get_or_insert(SourceError::ScopeDenied);
                    break;
                }
                Err(CaptureError::Source(error)) => {
                    window.failure.get_or_insert(error);
                    break;
                }
            };
            let failure = capture
                .review_failure
                .or(capture.dismissal_failure)
                .or_else(|| {
                    (!capture.snapshot.reviews_complete
                        || !capture.snapshot.dismissal_history_complete
                        || !has_required_facts(&capture.snapshot))
                    .then_some(SourceError::InvalidResponse)
                });
            window.captures.push((pull.number, capture));
            if let Some(error) = failure {
                window.failure.get_or_insert(error);
                break;
            }
        }

        if window.failure.is_none() {
            let confirmation = self
                .list_window(token, repository, repository_id, from)
                .await;
            window.failure = confirmation
                .failure
                .or_else(|| (confirmation != listing).then_some(SourceError::InvalidResponse));
            if window.failure.is_none() {
                window.failure = match self.repository_id(token, repository).await {
                    Ok(current) if current == repository_id => None,
                    Ok(_) => Some(SourceError::InvalidResponse),
                    Err(error) => Some(error),
                };
            }
        }

        window
    }

    async fn repository_id(
        &self,
        token: &str,
        repository: &Repository<'_>,
    ) -> Result<NonZeroU64, SourceError> {
        let endpoint = self.url(&["installation", "repositories"]);
        let response = self
            .send(self.client.get(endpoint.clone()).bearer_auth(token), true)
            .await?;
        let next = next_page(response.headers(), &endpoint, 1, &mut None)?;
        let scope: InstallationRepositories = decode(response).await?;
        let [metadata] = scope.repositories.as_slice() else {
            return Err(SourceError::ScopeDenied);
        };
        if next || scope.total_count != 1 || !names(&metadata.full_name, repository) {
            return Err(SourceError::ScopeDenied);
        }
        Ok(metadata.id)
    }

    /// Lists closed and merged pull requests, most recently updated first, until a page
    /// ends with a pull request updated before `from` or GitHub reports no next page.
    ///
    /// GitHub's listing has no update-time filter, so every page back to `from` is read,
    /// however many pull requests were updated after the window. The GraphQL listing asks
    /// only for the fields a window needs, which keeps each page small. The caller's
    /// capture timeout and the rate-limit handling bound the run. Stopping there is
    /// complete only under the order rule of [`ListingOrder`], so a listing that breaks it
    /// is refused.
    async fn list_window(
        &self,
        token: &str,
        repository: &Repository<'_>,
        repository_id: NonZeroU64,
        from: DateTime<Utc>,
    ) -> Listing {
        let mut listing = Listing::default();
        let mut known_ids = BTreeSet::new();
        let mut known_numbers = BTreeSet::new();
        let mut order = ListingOrder::default();
        let mut cursor = None;

        loop {
            let (page, next_cursor) = match self.list_page(token, repository, cursor).await {
                Ok(page) => page,
                Err(error) => {
                    listing.failure = Some(error);
                    return listing;
                }
            };
            let valid = page.pulls.iter().all(|pull| {
                let ordered = order.admit(pull).inspect_err(|rows| {
                    tracing::warn!(
                        owner = repository.owner,
                        name = repository.name,
                        earlier = rows.earlier.get(),
                        later = rows.later.get(),
                        "GitHub listed a pull request merged or closed after the update of one listed before it"
                    );
                });
                ordered.is_ok()
                    && (pull.state == PullState::Merged) == pull.merged_at.is_some()
                    && pull.base_repository.database_id == repository_id
                    && names(&pull.base_repository.name_with_owner, repository)
                    && pull
                        .merged_at
                        .is_none_or(|merged| merged <= pull.updated_at)
                    && known_ids.insert(pull.id)
                    && known_numbers.insert(pull.number)
            });
            if !valid {
                listing.failure = Some(SourceError::InvalidResponse);
                return listing;
            }

            // Every row after one updated before `from` merged or closed before it. The
            // entire page has been checked against that rule, including rows after the cutoff.
            let done = !page.next || page.pulls.last().is_some_and(|pull| pull.updated_at < from);
            listing.pages.push(page);
            if done {
                return listing;
            }
            cursor = next_cursor;
        }
    }

    /// One page of the listing after `after`, with the cursor of its last row.
    async fn list_page(
        &self,
        token: &str,
        repository: &Repository<'_>,
        after: Option<String>,
    ) -> Result<(ListedPage, Option<String>), SourceError> {
        let first_page = after.is_none();
        let request = self
            .client
            .post(self.url(&[GRAPHQL_PATH]))
            .bearer_auth(token)
            .json(&json!({
                "query": LISTING_QUERY,
                "variables": {
                    "owner": repository.owner,
                    "name": repository.name,
                    "first": PAGE_SIZE,
                    "after": after,
                },
            }));
        let response = self.send(request, true).await?;
        let headers = response.headers().clone();
        let body: GraphQlResponse<ListingData> = decode(response).await?;
        if !body.errors.is_empty() {
            // GitHub answers a GraphQL rate limit with 200, an error and the wait in headers.
            let kinds = || body.errors.iter().filter_map(|error| error.kind.as_deref());
            if rate_limit_wait(&headers).is_some() || kinds().any(|kind| kind == "RATE_LIMITED") {
                self.note_rate_limit(&headers);
                return Err(SourceError::RateLimited);
            }
            if kinds().any(|kind| matches!(kind, "NOT_FOUND" | "FORBIDDEN")) {
                return Err(SourceError::ScopeDenied);
            }
            return Err(SourceError::InvalidResponse);
        }
        let connection = body
            .data
            .and_then(|data| data.repository)
            .ok_or(SourceError::InvalidResponse)?
            .pull_requests;
        let PageInfo {
            has_next_page: next,
            end_cursor,
        } = connection.page_info;
        let pulls = connection.nodes;
        if pulls.len() > PAGE_SIZE
            || (next && end_cursor.is_none())
            || (pulls.is_empty() && (!first_page || next))
        {
            return Err(SourceError::InvalidResponse);
        }
        Ok((ListedPage { pulls, next }, end_cursor))
    }
}
