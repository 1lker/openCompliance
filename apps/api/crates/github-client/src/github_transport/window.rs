use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
    time::Duration,
};

use chrono::{DateTime, Utc};
use reqwest::{Response, StatusCode, header};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};

use crate::{
    github_refusal::{
        ForbiddenReason, SettingAnswer, SettingsPageError, classify_forbidden_body,
    },
    github_source::has_required_facts,
};

use super::{
    API_VERSION, AppCredentials, CaptureError, GRAPHQL_PATH, GitHubTransport, InstallationToken,
    InstalledRepository, MAX_BODY, PAGE_SIZE, Repository, SourceError, TokenScope, WindowCaptures,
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
        source: WindowSource,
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
    /// reported for its ID.
    pub async fn capture_prepared_window(
        &self,
        source: WindowSource,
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

    /// One GET of a settings path, classifying documented 403 bodies (plan limits or disabled
    /// features) separately from real permission refusals (`SourceError::ScopeDenied`).
    /// 404 and bodiless successes are answers, not errors.
    pub async fn read_setting_classified(
        &self,
        token: &str,
        segments: &[&str],
        query: &[(&str, &str)],
    ) -> Result<SettingAnswer, SourceError> {
        let request = self
            .client
            .get(self.url(segments))
            .bearer_auth(token)
            .query(query)
            .header(header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", API_VERSION);
        let response = request.send().await.map_err(|_| SourceError::Unavailable)?;
        let rate_limited = response.headers().contains_key(header::RETRY_AFTER)
            || response
                .headers()
                .get("x-ratelimit-remaining")
                .is_some_and(|value| value == "0");
        match response.status() {
            StatusCode::OK => Ok(SettingAnswer::Body(decode(response).await?)),
            StatusCode::NOT_FOUND => Ok(SettingAnswer::NotFound),
            status if status.is_success() => Ok(SettingAnswer::Empty(status)),
            StatusCode::UNAUTHORIZED => Err(SourceError::Authentication),
            StatusCode::TOO_MANY_REQUESTS => {
                self.note_rate_limit(response.headers());
                Err(SourceError::RateLimited)
            }
            StatusCode::FORBIDDEN if rate_limited => {
                self.note_rate_limit(response.headers());
                Err(SourceError::RateLimited)
            }
            StatusCode::FORBIDDEN => match classify_forbidden(response).await? {
                Some(reason) => Ok(SettingAnswer::Forbidden(reason)),
                None => Err(SourceError::ScopeDenied),
            },
            _ => Err(SourceError::Unavailable),
        }
    }

    /// Every page of a settings listing (such as rules for a branch), classifying documented 403
    /// bodies separately from real permission refusals.
    pub async fn read_setting_pages_classified(
        &self,
        token: &str,
        segments: &[&str],
    ) -> Result<Vec<Value>, SettingsPageError> {
        self.read_setting_pages_where_classified(token, segments, &[])
            .await
    }

    /// Every page of a settings listing narrowed by `query`, classifying documented 403 bodies
    /// separately from real permission refusals.
    pub async fn read_setting_pages_where_classified(
        &self,
        token: &str,
        segments: &[&str],
        query: &[(&str, &str)],
    ) -> Result<Vec<Value>, SettingsPageError> {
        let endpoint = self.url(segments);
        let mut records = Vec::new();
        let mut last_page = None;
        let mut page = 0;
        loop {
            page += 1;
            let request = self
                .client
                .get(endpoint.clone())
                .bearer_auth(token)
                .query(query)
                .query(&[("per_page", PAGE_SIZE), ("page", page)])
                .header(header::ACCEPT, "application/vnd.github+json")
                .header("X-GitHub-Api-Version", API_VERSION);
            let retry = request.try_clone();
            let mut response = request
                .send()
                .await
                .map_err(|_| SettingsPageError::Source(SourceError::Unavailable))?;
            if let Some(retry) = retry
                && matches!(
                    response.status(),
                    StatusCode::TOO_MANY_REQUESTS | StatusCode::FORBIDDEN
                )
                && let Some(seconds) = response
                    .headers()
                    .get(header::RETRY_AFTER)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.parse::<u64>().ok())
                    .filter(|seconds| *seconds <= 2)
            {
                tokio::time::sleep(Duration::from_secs(seconds)).await;
                response = retry
                    .send()
                    .await
                    .map_err(|_| SettingsPageError::Source(SourceError::Unavailable))?;
            }
            let rate_limited = response.headers().contains_key(header::RETRY_AFTER)
                || response
                    .headers()
                    .get("x-ratelimit-remaining")
                    .is_some_and(|value| value == "0");
            let status = response.status();
            if status == StatusCode::TOO_MANY_REQUESTS
                || (status == StatusCode::FORBIDDEN && rate_limited)
            {
                self.note_rate_limit(response.headers());
                return Err(SettingsPageError::Source(SourceError::RateLimited));
            }
            match status {
                StatusCode::OK => {}
                status if status.is_success() => {
                    return Err(SettingsPageError::Source(SourceError::InvalidResponse));
                }
                StatusCode::UNAUTHORIZED => {
                    return Err(SettingsPageError::Source(SourceError::Authentication));
                }
                StatusCode::FORBIDDEN => {
                    return match classify_forbidden(response)
                        .await
                        .map_err(SettingsPageError::Source)?
                    {
                        Some(reason) => Err(SettingsPageError::Forbidden(reason)),
                        None => Err(SettingsPageError::Source(SourceError::ScopeDenied)),
                    };
                }
                StatusCode::NOT_FOUND => {
                    return Err(SettingsPageError::Source(SourceError::ScopeDenied));
                }
                _ => return Err(SettingsPageError::Source(SourceError::Unavailable)),
            }
            let next = next_page(response.headers(), &endpoint, page, &mut last_page);
            let batch: Vec<Value> = decode(response).await.map_err(SettingsPageError::Source)?;
            let oversized_page = batch.len() > PAGE_SIZE;
            records.extend(batch);
            if oversized_page || next.is_err() {
                return Err(SettingsPageError::Source(SourceError::InvalidResponse));
            }
            if next == Ok(false) {
                return Ok(records);
            }
        }
    }
}

async fn classify_forbidden(response: Response) -> Result<Option<ForbiddenReason>, SourceError> {
    use open_compliance_core::connector_response_limit::{BodyReadError, read_response_body};

    let bytes = read_response_body(response, None, Some(MAX_BODY))
        .await
        .map_err(|err| match err {
            BodyReadError::TooLarge => SourceError::ResponseTooLarge,
            BodyReadError::TimedOut | BodyReadError::Transport => SourceError::Unavailable,
        })?;
    Ok(classify_forbidden_body(&bytes))
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use axum::{
        Json, Router,
        extract::{Path, State},
        http::StatusCode,
        response::{IntoResponse, Response},
        routing::{get, post},
    };
    use chrono::TimeDelta;
    use serde_json::Value;
    use tokio::net::TcpListener;
    use url::Url;

    use super::*;
    use crate::{
        github_approval::{Outcome, evaluate},
        github_transport::fake_listing::{self, ListingRequest},
    };

    const FROM: &str = "2026-01-02T00:00:00Z";
    const UNTIL: &str = "2026-01-04T00:00:00Z";
    const WITHIN: &str = "2026-01-03T00:00:00Z";
    const HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const LATER: &str = "2026-01-05T00:00:00Z";
    /// Full pages of closed pull requests updated after the window, listed before it.
    const PAGES_UPDATED_LATER: usize = 25;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Mode {
        Stable,
        ListingDrift,
        EmptyContinuation,
        GitHubUpdateOrder,
        MergedAfterListedUpdate,
        EndedBeforeStartLastOnPage,
        BreakOnSecondPage,
        MissingMergeField,
        DetailChanged,
        MergeChanged,
        MissingDismissals,
        EmptyRepositoryChanged,
        TooManyCandidates,
        MergedStateContradicted,
        NextPageWithoutCursor,
        PartialError,
        PartialErrorOnConfirmation,
        PartialErrorOnLaterPage,
        NullNode,
        RateLimitedListing,
        StartBehindLaterPages,
        UnavailableBehindLaterPages,
        MissingHead,
        InvalidHead,
        MissingAuthor,
        MissingReviewId,
        MissingReviewer,
        MissingSubmission,
        MissingCommit,
        MissingDismissal,
        MissingDismissalId,
        MissingDismissalState,
        MissingDetailRepo,
        WrongDetailRepo,
        EmptyInstallation,
        WrongInstallationRepo,
        WideInstallation,
        ContradictoryInstallation,
    }

    #[derive(Clone)]
    struct Fixture {
        api: Url,
        mode: Mode,
        listing_passes: Arc<AtomicUsize>,
        listing_pages: Arc<AtomicUsize>,
        repository_reads: Arc<AtomicUsize>,
        detail_reads: Arc<AtomicUsize>,
    }

    fn pull(number: u64, merged_at: Option<&str>, updated_at: &str) -> Value {
        fake_listing::pull(
            100 + number,
            number,
            (900, "Example/app"),
            updated_at,
            merged_at,
        )
    }

    /// Rows in the order GitHub listed them for kubernetes/kubernetes: #144295, merged on
    /// 19 Nov, sits among pull requests updated that day but reports an update on 27 Nov.
    fn rows_listed_out_of_update_order() -> Vec<Value> {
        [
            (
                143400,
                "2026-11-20T10:48:17Z",
                Some("2026-11-20T10:48:17Z"),
                "2026-11-20T10:48:17Z",
            ),
            (
                143673,
                "2026-11-19T21:02:15Z",
                Some("2026-11-19T21:02:15Z"),
                "2026-11-19T21:02:15Z",
            ),
            (137477, "2026-11-19T20:18:05Z", None, "2026-11-19T20:18:03Z"),
            (
                144295,
                "2026-11-27T03:24:16Z",
                Some("2026-11-19T06:36:25Z"),
                "2026-11-19T06:36:25Z",
            ),
            (144347, "2026-11-19T16:36:41Z", None, "2026-11-19T16:36:39Z"),
            (143975, "2026-11-19T14:43:31Z", None, "2026-11-19T14:43:31Z"),
        ]
        .into_iter()
        .map(|(number, updated_at, merged_at, closed_at)| {
            let mut row = pull(number, merged_at, updated_at);
            row["closedAt"] = closed_at.into();
            row
        })
        .collect()
    }

    async fn metadata(State(fixture): State<Fixture>) -> Json<Value> {
        let read = fixture.repository_reads.fetch_add(1, Ordering::Relaxed);
        let id = if read > 0 && fixture.mode == Mode::EmptyRepositoryChanged {
            901
        } else {
            900
        };
        let repository = json!({"id": id, "full_name": "Example/app"});
        let body = match fixture.mode {
            Mode::EmptyInstallation => json!({"total_count": 0, "repositories": []}),
            Mode::WrongInstallationRepo => json!({"total_count": 1, "repositories": [
                {"id": 901, "full_name": "Unrelated/app"}
            ]}),
            Mode::WideInstallation => json!({"total_count": 2, "repositories": [
                repository, {"id": 901, "full_name": "Example/other"}
            ]}),
            Mode::ContradictoryInstallation => {
                json!({"total_count": 2, "repositories": [repository]})
            }
            _ => json!({"total_count": 1, "repositories": [repository]}),
        };
        Json(body)
    }

    /// The merge time `minutes` after the window's start.
    fn merged_after_start(minutes: i64) -> String {
        (FROM.parse::<DateTime<Utc>>().unwrap() + TimeDelta::minutes(minutes)).to_rfc3339()
    }

    async fn listing(
        State(fixture): State<Fixture>,
        Json(request): Json<ListingRequest>,
    ) -> Response {
        assert_eq!(request.query, LISTING_QUERY);
        assert_eq!(
            (&request.variables.owner[..], &request.variables.name[..]),
            ("example", "app")
        );
        assert_eq!(request.variables.first, PAGE_SIZE);
        let page = request.page();
        fixture.listing_pages.fetch_add(1, Ordering::Relaxed);
        if fixture.mode == Mode::TooManyCandidates {
            let rows = (1..=MAX_WINDOW_CAPTURES + 1)
                .map(|number| {
                    let merged = merged_after_start(number as i64);
                    pull(number as u64, Some(&merged), WITHIN)
                })
                .collect::<Vec<_>>();
            return Json(fake_listing::page(page, rows, false)).into_response();
        }
        if fixture.mode == Mode::RateLimitedListing {
            // GitHub answers a GraphQL rate limit with 200 and names the reset in headers.
            let reset = (Utc::now() + TimeDelta::seconds(30))
                .timestamp()
                .to_string();
            return (
                [
                    ("x-ratelimit-remaining", "0".to_owned()),
                    ("x-ratelimit-reset", reset),
                ],
                Json(json!({"errors": [{"type": "RATE_LIMITED"}]})),
            )
                .into_response();
        }
        if matches!(
            fixture.mode,
            Mode::StartBehindLaterPages | Mode::UnavailableBehindLaterPages
        ) {
            return later_pages(&fixture, page);
        }
        let rows = match page {
            1 => {
                let pass = fixture.listing_passes.fetch_add(1, Ordering::Relaxed);
                if fixture.mode == Mode::EmptyRepositoryChanged {
                    return Json(fake_listing::page(page, vec![], false)).into_response();
                }
                let mut rows = vec![
                    pull(1, Some(UNTIL), "2026-01-05T00:00:00Z"),
                    pull(8, None, "2026-01-04T12:00:00Z"),
                    pull(5, Some(WITHIN), "2026-01-04T11:00:00Z"),
                    pull(2, Some("2026-01-02T03:00:00+03:00"), "2026-01-02T00:00:00Z"),
                ];
                if fixture.mode == Mode::ListingDrift && pass > 0 {
                    rows.pop();
                }
                if fixture.mode == Mode::GitHubUpdateOrder {
                    // Merged within the window but reporting a later update, listed among
                    // the pull requests updated after its merge, as GitHub lists #144295.
                    rows[2] = pull(5, Some(WITHIN), LATER);
                    rows.splice(0..0, rows_listed_out_of_update_order());
                }
                if fixture.mode == Mode::EndedBeforeStartLastOnPage {
                    // The page ends with a pull request merged before the window that
                    // reports a later update, as GitHub lists #144295. The window's own
                    // merges follow on the next page.
                    rows.truncate(2);
                    rows.push(pull(9, Some("2026-01-01T00:00:00Z"), LATER));
                }
                if fixture.mode == Mode::MergedAfterListedUpdate {
                    // #5 merged after #2's reported update but is listed after it.
                    rows.swap(2, 3);
                }
                if fixture.mode == Mode::MissingMergeField {
                    rows[1].as_object_mut().unwrap().remove("mergedAt");
                }
                if fixture.mode == Mode::MergedStateContradicted {
                    rows[1]["state"] = "MERGED".into();
                }
                if fixture.mode == Mode::NullNode {
                    rows.push(Value::Null);
                }
                rows
            }
            2 if fixture.mode == Mode::BreakOnSecondPage => vec![
                // Closed after #2's reported update on the previous page.
                pull(4, None, "2026-01-03T00:00:00Z"),
                pull(6, Some("2026-01-01T00:00:00Z"), "2026-01-01T00:00:00Z"),
            ],
            2 if fixture.mode == Mode::EndedBeforeStartLastOnPage => vec![
                pull(5, Some(WITHIN), WITHIN),
                pull(2, Some("2026-01-02T03:00:00+03:00"), "2026-01-02T00:00:00Z"),
                pull(4, Some("2026-01-01T00:00:00Z"), "2026-01-01T00:00:00Z"),
            ],
            2 if fixture.mode == Mode::EmptyContinuation => {
                return Json(fake_listing::page(page, vec![], true)).into_response();
            }
            2 => vec![pull(
                4,
                Some("2026-01-01T00:00:00Z"),
                "2026-01-01T00:00:00Z",
            )],
            _ => panic!("collector requested a page past the verified lower bound"),
        };
        let mut body = fake_listing::page(page, rows, true);
        if fixture.mode == Mode::NextPageWithoutCursor {
            body["data"]["repository"]["pullRequests"]["pageInfo"]["endCursor"] = Value::Null;
        }
        // GraphQL can report an error next to the data it did manage to read.
        let error_next_to_data = match fixture.mode {
            Mode::PartialError => page == 1,
            Mode::PartialErrorOnConfirmation => {
                page == 1 && fixture.listing_passes.load(Ordering::Relaxed) > 1
            }
            Mode::PartialErrorOnLaterPage => page == 2,
            _ => false,
        };
        if error_next_to_data {
            body["errors"] = json!([{"type": "SERVICE_UNAVAILABLE", "message": "Partial outage"}]);
        }
        Json(body).into_response()
    }

    /// More than twenty full pages updated after the window, then the page holding its start.
    fn later_pages(fixture: &Fixture, page: usize) -> Response {
        if page == 1 {
            fixture.listing_passes.fetch_add(1, Ordering::Relaxed);
        }
        let rows = if page <= PAGES_UPDATED_LATER {
            (0..PAGE_SIZE)
                .map(|row| pull(((page - 1) * PAGE_SIZE + row + 1_000) as u64, None, LATER))
                .collect()
        } else if page == PAGES_UPDATED_LATER + 1 {
            if fixture.mode == Mode::UnavailableBehindLaterPages {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            vec![
                pull(5, Some(WITHIN), WITHIN),
                pull(4, Some("2026-01-01T00:00:00Z"), "2026-01-01T00:00:00Z"),
            ]
        } else {
            panic!("collector requested a page past the verified lower bound");
        };
        Json(fake_listing::page(page, rows, true)).into_response()
    }

    async fn detail(State(fixture): State<Fixture>, Path(number): Path<u64>) -> Json<Value> {
        fixture.detail_reads.fetch_add(1, Ordering::Relaxed);
        let merged_at = match number {
            2 => FROM,
            5 if fixture.mode == Mode::MergeChanged => "2026-01-03T00:00:01Z",
            5 => WITHIN,
            _ => panic!("collector captured a pull request outside the window"),
        };
        let mut body = json!({
            "id": if fixture.mode == Mode::DetailChanged { 999 } else { 100 + number },
            "number": number,
            "base": {"repo": {"id": 900, "full_name": "Example/app"}},
            "user": {"id": 1},
            "head": {"sha": HEAD},
            "merged": true,
            "merged_at": merged_at,
        });
        match fixture.mode {
            Mode::MissingHead => body["head"] = Value::Null,
            Mode::InvalidHead => body["head"]["sha"] = json!("nonsense"),
            Mode::MissingAuthor => body["user"] = Value::Null,
            Mode::MissingDetailRepo => body["base"]["repo"]["id"] = Value::Null,
            Mode::WrongDetailRepo => body["base"]["repo"]["id"] = json!(901),
            _ => {}
        }
        Json(body)
    }

    async fn reviews(State(fixture): State<Fixture>, Path(number): Path<u64>) -> Json<Vec<Value>> {
        let submitted_at = if number == 5 {
            WITHIN
        } else {
            "2026-01-01T23:00:00Z"
        };
        let mut review = json!({
            "id": 1,
            "user": {"id": 2},
            "state": "APPROVED",
            "commit_id": HEAD,
            "submitted_at": submitted_at,
        });
        match fixture.mode {
            Mode::MissingReviewId => review["id"] = Value::Null,
            Mode::MissingReviewer => review["user"] = Value::Null,
            Mode::MissingSubmission => review["submitted_at"] = Value::Null,
            Mode::MissingCommit => review["commit_id"] = Value::Null,
            Mode::MissingDismissal | Mode::MissingDismissalId | Mode::MissingDismissalState => {
                review["state"] = json!("DISMISSED");
            }
            _ => {}
        }
        Json(vec![review])
    }

    async fn events(State(fixture): State<Fixture>) -> Result<Json<Vec<Value>>, StatusCode> {
        match fixture.mode {
            Mode::MissingDismissals => Err(StatusCode::SERVICE_UNAVAILABLE),
            Mode::MissingDismissalId | Mode::MissingDismissalState => {
                let mut event = json!({
                    "id": 2,
                    "event": "review_dismissed",
                    "created_at": "2026-01-03T01:00:00Z",
                    "dismissed_review": {"review_id": 1, "state": "approved"},
                });
                if fixture.mode == Mode::MissingDismissalId {
                    event["id"] = Value::Null;
                } else {
                    event["dismissed_review"]["state"] = Value::Null;
                }
                Ok(Json(vec![event]))
            }
            _ => Ok(Json(vec![])),
        }
    }

    async fn start_fixture(mode: Mode) -> (GitHubTransport, Fixture, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fixture = Fixture {
            api: Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap(),
            mode,
            listing_passes: Arc::new(AtomicUsize::new(0)),
            listing_pages: Arc::new(AtomicUsize::new(0)),
            repository_reads: Arc::new(AtomicUsize::new(0)),
            detail_reads: Arc::new(AtomicUsize::new(0)),
        };
        let app = Router::new()
            .route("/installation/repositories", get(metadata))
            .route("/graphql", post(listing))
            .route("/repos/example/app/pulls/{number}", get(detail))
            .route("/repos/example/app/pulls/{number}/reviews", get(reviews))
            .route("/repos/example/app/issues/{number}/events", get(events))
            .with_state(fixture.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let transport = GitHubTransport::with_api(fixture.api.clone()).unwrap();
        (transport, fixture, server)
    }

    async fn capture(mode: Mode) -> (WindowCaptures, Fixture) {
        let (transport, fixture, server) = start_fixture(mode).await;
        let repository = Repository {
            owner: "example",
            name: "app",
        };
        let source = transport
            .prepare_source("synthetic-token".to_owned(), &repository)
            .await
            .unwrap();
        assert_eq!(source.repository_id.get(), 900);
        assert_eq!(fixture.repository_reads.load(Ordering::Relaxed), 1);
        assert_eq!(fixture.listing_pages.load(Ordering::Relaxed), 0);
        assert_eq!(fixture.detail_reads.load(Ordering::Relaxed), 0);
        let result = transport
            .capture_window(
                source,
                repository,
                FROM.parse().unwrap(),
                UNTIL.parse().unwrap(),
            )
            .await
            .unwrap();
        server.abort();
        (result, fixture)
    }

    #[tokio::test]
    async fn preparation_requires_exactly_the_configured_installation_repository() {
        for mode in [
            Mode::EmptyInstallation,
            Mode::WrongInstallationRepo,
            Mode::WideInstallation,
            Mode::ContradictoryInstallation,
        ] {
            let (transport, fixture, server) = start_fixture(mode).await;
            let repository = Repository {
                owner: "example",
                name: "app",
            };
            let prepared = transport
                .prepare_source("synthetic-token".to_owned(), &repository)
                .await;
            assert!(matches!(prepared, Err(SourceError::ScopeDenied)));
            assert_eq!(fixture.repository_reads.load(Ordering::Relaxed), 1);
            assert_eq!(fixture.listing_pages.load(Ordering::Relaxed), 0);
            server.abort();
        }

        let (transport, fixture, server) = start_fixture(Mode::Stable).await;
        let repository = Repository {
            owner: "example",
            name: "app",
        };
        let source = transport
            .prepare_source("synthetic-token".to_owned(), &repository)
            .await
            .unwrap();
        let other = Repository {
            owner: "unrelated",
            name: "app",
        };
        let result = transport
            .capture_window(source, other, FROM.parse().unwrap(), UNTIL.parse().unwrap())
            .await;
        assert!(matches!(result, Err(SourceError::Configuration)));
        assert_eq!(fixture.listing_pages.load(Ordering::Relaxed), 0);
        assert_eq!(fixture.detail_reads.load(Ordering::Relaxed), 0);
        server.abort();
    }

    #[tokio::test]
    async fn reading_a_window_leaves_the_time_rule_to_the_database_clock_of_the_caller() {
        let (transport, _, server) = start_fixture(Mode::Stable).await;
        let repository = Repository {
            owner: "example",
            name: "app",
        };
        let source = transport
            .prepare_source("synthetic-token".to_owned(), &repository)
            .await
            .unwrap();
        // Callers decide whether a window has ended with the database clock. A source
        // that compared it with the application clock would refuse this window.
        let until = Utc::now() + chrono::Duration::days(1);
        let result = transport
            .capture_window(source, repository, FROM.parse().unwrap(), until)
            .await;
        assert!(result.is_ok());
        server.abort();
    }

    #[tokio::test]
    async fn captures_the_half_open_window_and_confirms_coverage_separately_from_outcomes() {
        let (window, fixture) = capture(Mode::Stable).await;
        assert_eq!(window.repository_id.get(), 900);
        assert_eq!(window.failure, None);
        assert_eq!(
            window
                .captures
                .iter()
                .map(|(number, capture)| (number.get(), evaluate(&capture.snapshot).outcome))
                .collect::<Vec<_>>(),
            vec![(5, Outcome::InsufficientEvidence), (2, Outcome::Passed)],
        );
        assert!(
            window
                .captures
                .iter()
                .all(|(_, capture)| capture.repository_id == Some(window.repository_id))
        );
        assert_eq!(fixture.detail_reads.load(Ordering::Relaxed), 2);
        assert_eq!(fixture.listing_passes.load(Ordering::Relaxed), 2);
        assert_eq!(fixture.repository_reads.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn completes_a_window_github_lists_out_of_its_reported_update_order() {
        let (window, fixture) = capture(Mode::GitHubUpdateOrder).await;
        assert_eq!(window.failure, None);
        assert_eq!(
            window
                .captures
                .iter()
                .map(|(number, _)| number.get())
                .collect::<Vec<_>>(),
            vec![5, 2]
        );
        assert_eq!(fixture.listing_passes.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn a_listing_that_breaks_the_order_rule_names_both_pull_requests() {
        let mut order = ListingOrder::default();
        for row in rows_listed_out_of_update_order() {
            assert_eq!(order.admit(&serde_json::from_value(row).unwrap()), Ok(()));
        }
        // Merged one second after the earliest update listed so far, #143975's.
        let late = pull(7, Some("2026-11-19T14:43:32Z"), "2026-11-19T14:43:32Z");
        assert_eq!(
            order.admit(&serde_json::from_value(late).unwrap()),
            Err(OrderBreak {
                earlier: NonZeroU64::new(143975).unwrap(),
                later: NonZeroU64::new(7).unwrap(),
            })
        );
    }

    #[tokio::test]
    async fn the_listing_goes_on_past_a_last_row_merged_before_the_window_but_updated_since() {
        let (window, fixture) = capture(Mode::EndedBeforeStartLastOnPage).await;
        assert_eq!(window.failure, None);
        assert_eq!(
            window
                .captures
                .iter()
                .map(|(number, _)| number.get())
                .collect::<Vec<_>>(),
            vec![5, 2]
        );
        assert_eq!(fixture.listing_passes.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn a_row_ended_after_an_update_reported_on_an_earlier_page_refuses_the_listing() {
        let (window, fixture) = capture(Mode::BreakOnSecondPage).await;
        assert_eq!(window.failure, Some(SourceError::InvalidResponse));
        // The first page's merges are read before the refusal, as when a later page fails.
        assert_eq!(window.captures.len(), 2);
        assert_eq!(fixture.listing_passes.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn the_order_rule_holds_against_the_earliest_update_and_not_the_previous_row() {
        let mut order = ListingOrder::default();
        for row in rows_listed_out_of_update_order().into_iter().take(4) {
            assert_eq!(order.admit(&serde_json::from_value(row).unwrap()), Ok(()));
        }
        // The previous row, #144295, reports an update on 27 Nov; the earliest update so far
        // is #137477's. This row merged one second after it.
        let late = pull(7, Some("2026-11-19T20:18:06Z"), "2026-11-19T20:18:06Z");
        assert_eq!(
            order.admit(&serde_json::from_value(late).unwrap()),
            Err(OrderBreak {
                earlier: NonZeroU64::new(137477).unwrap(),
                later: NonZeroU64::new(7).unwrap(),
            })
        );
    }

    #[tokio::test]
    async fn drift_early_empty_pages_and_invalid_rows_prevent_complete_coverage() {
        for (mode, captures, confirmations) in [
            (Mode::ListingDrift, 2, 2),
            (Mode::EmptyContinuation, 2, 1),
            (Mode::MergedAfterListedUpdate, 0, 1),
            (Mode::MissingMergeField, 0, 1),
            (Mode::DetailChanged, 0, 1),
            (Mode::MissingDetailRepo, 0, 1),
            (Mode::WrongDetailRepo, 0, 1),
            (Mode::MergeChanged, 0, 1),
            (Mode::MergedStateContradicted, 0, 1),
            (Mode::NextPageWithoutCursor, 0, 1),
            (Mode::PartialError, 0, 1),
            (Mode::PartialErrorOnConfirmation, 2, 2),
            (Mode::PartialErrorOnLaterPage, 2, 1),
            (Mode::NullNode, 0, 1),
        ] {
            let (window, fixture) = capture(mode).await;
            assert_eq!(window.failure, Some(SourceError::InvalidResponse));
            assert_eq!(window.captures.len(), captures);
            assert_eq!(
                fixture.listing_passes.load(Ordering::Relaxed),
                confirmations
            );
        }
    }

    #[tokio::test]
    async fn missing_or_invalid_facts_block_a_checkpoint_even_with_complete_pages() {
        for mode in [
            Mode::MissingHead,
            Mode::InvalidHead,
            Mode::MissingAuthor,
            Mode::MissingReviewId,
            Mode::MissingReviewer,
            Mode::MissingSubmission,
            Mode::MissingCommit,
            Mode::MissingDismissal,
            Mode::MissingDismissalId,
            Mode::MissingDismissalState,
        ] {
            let (window, fixture) = capture(mode).await;
            assert_eq!(window.failure, Some(SourceError::InvalidResponse));
            assert_eq!(window.captures.len(), 1);
            assert_eq!(fixture.listing_passes.load(Ordering::Relaxed), 1);
        }
    }

    #[tokio::test]
    async fn distinguishes_candidate_overflow_from_a_window_start_behind_many_pages() {
        let (too_many, fixture) = capture(Mode::TooManyCandidates).await;
        assert_eq!(too_many.failure, Some(SourceError::WindowLimit));
        // The first merge past the limit, counted from the window's start.
        assert_eq!(
            too_many.fits_before,
            Some(
                merged_after_start(MAX_WINDOW_CAPTURES as i64 + 1)
                    .parse()
                    .unwrap()
            )
        );
        assert!(too_many.captures.is_empty());
        assert_eq!(fixture.detail_reads.load(Ordering::Relaxed), 0);
        assert_eq!(fixture.listing_pages.load(Ordering::Relaxed), 1);

        // More than 2000 pull requests updated after the window are listed before it.
        let (behind, fixture) = capture(Mode::StartBehindLaterPages).await;
        assert_eq!(behind.failure, None);
        assert_eq!(
            behind
                .captures
                .iter()
                .map(|(number, _)| number.get())
                .collect::<Vec<_>>(),
            vec![5]
        );
        assert_eq!(fixture.detail_reads.load(Ordering::Relaxed), 1);
        assert_eq!(fixture.listing_passes.load(Ordering::Relaxed), 2);
        assert_eq!(
            fixture.listing_pages.load(Ordering::Relaxed),
            2 * (PAGES_UPDATED_LATER + 1)
        );

        // A listing that stops before the window's start leaves it incomplete.
        let (unreached, fixture) = capture(Mode::UnavailableBehindLaterPages).await;
        assert_eq!(unreached.failure, Some(SourceError::Unavailable));
        assert_eq!(unreached.fits_before, None);
        assert!(unreached.captures.is_empty());
        assert_eq!(fixture.detail_reads.load(Ordering::Relaxed), 0);
        assert_eq!(fixture.listing_passes.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn a_rate_limited_listing_names_the_wait_and_records_nothing_complete() {
        let (transport, fixture, server) = start_fixture(Mode::RateLimitedListing).await;
        let repository = Repository {
            owner: "example",
            name: "app",
        };
        let source = transport
            .prepare_source("synthetic-token".to_owned(), &repository)
            .await
            .unwrap();
        let window = transport
            .capture_window(
                source,
                repository,
                FROM.parse().unwrap(),
                UNTIL.parse().unwrap(),
            )
            .await
            .unwrap();
        server.abort();
        assert_eq!(window.failure, Some(SourceError::RateLimited));
        assert!(window.captures.is_empty());
        assert!(transport.take_rate_limit_wait().is_some());
        assert_eq!(fixture.listing_pages.load(Ordering::Relaxed), 1);
        assert_eq!(fixture.detail_reads.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn missing_dismissals_and_replaced_empty_repositories_block_the_checkpoint() {
        let (incomplete, fixture) = capture(Mode::MissingDismissals).await;
        assert_eq!(incomplete.failure, Some(SourceError::Unavailable));
        assert_eq!(incomplete.captures.len(), 1);
        assert_eq!(
            evaluate(&incomplete.captures[0].1.snapshot).outcome,
            Outcome::InsufficientEvidence
        );
        assert_eq!(fixture.listing_passes.load(Ordering::Relaxed), 1);

        let (replaced, fixture) = capture(Mode::EmptyRepositoryChanged).await;
        assert_eq!(replaced.repository_id.get(), 900);
        assert!(replaced.captures.is_empty());
        assert_eq!(replaced.failure, Some(SourceError::InvalidResponse));
        assert_eq!(fixture.repository_reads.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn classified_settings_reads_tell_plan_limits_and_disabled_features_apart_from_missing_permissions()
     {
        let routes = Router::new()
            .route(
                "/repos/example/app/branches/main/protection",
                get(|| async {
                    (
                        StatusCode::FORBIDDEN,
                        Json(json!({
                            "message": "Upgrade to GitHub Pro or make this repository public to enable this feature.",
                            "documentation_url": "https://docs.github.com/rest/branches/branch-protection#get-branch-protection",
                            "status": "403"
                        })),
                    )
                }),
            )
            .route(
                "/repos/example/app/rules/branches/main",
                get(|| async {
                    (
                        StatusCode::FORBIDDEN,
                        Json(json!({
                            "message": "Upgrade to GitHub Pro or make this repository public to enable this feature.",
                            "documentation_url": "https://docs.github.com/rest/repos/rules#get-rules-for-a-branch",
                            "status": "403"
                        })),
                    )
                }),
            )
            .route(
                "/repos/example/app/code-scanning/default-setup",
                get(|| async {
                    (
                        StatusCode::FORBIDDEN,
                        Json(json!({
                            "message": "Code scanning is not enabled for this repository",
                            "documentation_url": "https://docs.github.com/rest/code-scanning/code-scanning#get-a-code-scanning-default-setup-configuration",
                            "status": "403"
                        })),
                    )
                }),
            )
            .route(
                "/repos/example/app/permission-denied",
                get(|| async {
                    (
                        StatusCode::FORBIDDEN,
                        Json(json!({
                            "message": "Resource not accessible by integration",
                            "documentation_url": "https://docs.github.com/rest/branches/branch-protection#get-branch-protection",
                            "status": "403"
                        })),
                    )
                }),
            )
            .route(
                "/repos/example/app/rate-limited",
                get(|| async {
                    let mut response = (
                        StatusCode::FORBIDDEN,
                        Json(json!({
                            "message": "Upgrade to GitHub Pro or make this repository public to enable this feature."
                        })),
                    )
                        .into_response();
                    response.headers_mut().insert(
                        axum::http::header::HeaderName::from_static("x-ratelimit-remaining"),
                        axum::http::header::HeaderValue::from_static("0"),
                    );
                    response
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
        let transport = GitHubTransport::with_api(api).unwrap();

        assert_eq!(
            transport
                .read_setting_classified(
                    "token",
                    &["repos", "example", "app", "branches", "main", "protection"],
                    &[],
                )
                .await,
            Ok(SettingAnswer::Forbidden(ForbiddenReason::PlanRequired))
        );
        assert_eq!(
            transport
                .read_setting_pages_classified(
                    "token",
                    &["repos", "example", "app", "rules", "branches", "main"],
                )
                .await,
            Err(SettingsPageError::Forbidden(ForbiddenReason::PlanRequired))
        );
        assert_eq!(
            transport
                .read_setting_classified(
                    "token",
                    &["repos", "example", "app", "code-scanning", "default-setup"],
                    &[],
                )
                .await,
            Ok(SettingAnswer::Forbidden(
                ForbiddenReason::CodeScanningDisabled
            ))
        );
        assert_eq!(
            transport
                .read_setting_classified(
                    "token",
                    &["repos", "example", "app", "permission-denied"],
                    &[],
                )
                .await,
            Err(SourceError::ScopeDenied)
        );
        assert_eq!(
            transport
                .read_setting_pages_classified(
                    "token",
                    &["repos", "example", "app", "permission-denied"],
                )
                .await,
            Err(SettingsPageError::Source(SourceError::ScopeDenied))
        );
        assert_eq!(
            transport
                .read_setting_classified(
                    "token",
                    &["repos", "example", "app", "rate-limited"],
                    &[],
                )
                .await,
            Err(SourceError::RateLimited)
        );

        server.abort();
    }
}
