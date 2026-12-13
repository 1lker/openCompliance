use std::{collections::BTreeMap, fmt, num::NonZeroU64, sync::Mutex, time::Duration};

use chrono::{DateTime, Utc};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use reqwest::{Client, Response, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use url::Url;

use crate::{
    github_approval::ApprovalSnapshot,
    github_source::{self, Collected, IssueEvent, PullRequest, PullRequestReview},
};

#[cfg(any(test, feature = "test-support"))]
pub mod fake_listing;
mod settings;
mod window;

pub use settings::{Installation, Paging, Unlisted, valid_github_app_html_url};

const API: &str = "https://api.github.com/";
const API_VERSION: &str = "2022-11-28";
/// GitHub's GraphQL endpoint, the same for every query, relative to the API root:
/// https://docs.github.com/en/graphql/guides/forming-calls-with-graphql#the-graphql-endpoint
const GRAPHQL_PATH: &str = "graphql";
/// Records per page: the most a REST page or a GraphQL connection returns (`first` is 1
/// to 100): https://docs.github.com/en/graphql/overview/rate-limits-and-query-limits-for-the-graphql-api
const PAGE_SIZE: usize = 100;
const MAX_BODY: usize = 8 * 1024 * 1024;
/// GitHub asks clients to wait at least one minute when a rate-limited response
/// names no wait: https://docs.github.com/en/rest/using-the-rest-api/best-practices-for-using-the-rest-api#handle-rate-limit-errors-appropriately
pub const RATE_LIMIT_FALLBACK_WAIT: Duration = Duration::from_secs(60);
/// GitHub reports merge times in whole seconds, so a shorter window cannot separate merges.
pub const SOURCE_TIME_RESOLUTION: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceError {
    Configuration,
    Authentication,
    ScopeDenied,
    RateLimited,
    Unavailable,
    InvalidResponse,
    ResponseTooLarge,
    PageLimit,
    WindowLimit,
}

impl fmt::Display for SourceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Configuration => "invalid GitHub App configuration",
            Self::Authentication => "GitHub App authentication failed",
            Self::ScopeDenied => "GitHub did not grant access to the configured repository",
            Self::RateLimited => "GitHub API rate limit reached",
            Self::Unavailable => "GitHub API is unavailable",
            Self::InvalidResponse => "GitHub returned an invalid source response",
            Self::ResponseTooLarge => {
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
            }
            Self::PageLimit => "GitHub source pagination exceeded the capture limit",
            Self::WindowLimit => "GitHub window contains more than 50 merged pull requests",
        })
    }
}

impl std::error::Error for SourceError {}

/// Failure reading a single pull request snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureError {
    PullRequestNotFound,
    Source(SourceError),
}

impl From<SourceError> for CaptureError {
    fn from(error: SourceError) -> Self {
        Self::Source(error)
    }
}

pub struct Repository<'a> {
    pub owner: &'a str,
    pub name: &'a str,
}

impl Repository<'_> {
    pub fn valid(&self) -> bool {
        let segment = |value: &str| {
            !value.is_empty()
                && !matches!(value, "." | "..")
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        };
        segment(self.owner) && segment(self.name)
    }
}

pub struct AppCredentials {
    app_id: NonZeroU64,
    installation_id: NonZeroU64,
    key: EncodingKey,
}

impl AppCredentials {
    pub fn new(
        app_id: NonZeroU64,
        installation_id: NonZeroU64,
        pem: &[u8],
    ) -> Result<Self, SourceError> {
        let key = EncodingKey::from_rsa_pem(pem).map_err(|_| SourceError::Configuration)?;
        Ok(Self {
            app_id,
            installation_id,
            key,
        })
    }

    pub fn app_id(&self) -> NonZeroU64 {
        self.app_id
    }

    pub fn installation_id(&self) -> NonZeroU64 {
        self.installation_id
    }

    fn assertion(&self) -> Result<String, SourceError> {
        #[derive(Serialize)]
        struct Claims {
            iss: String,
            iat: i64,
            exp: i64,
        }
        let now = Utc::now().timestamp();
        encode(
            &Header::new(Algorithm::RS256),
            &Claims {
                iss: self.app_id.to_string(),
                iat: now - 60,
                exp: now + 540,
            },
            &self.key,
        )
        .map_err(|_| SourceError::Authentication)
    }
}

pub struct Capture {
    pub repository_id: Option<NonZeroU64>,
    pub snapshot: ApprovalSnapshot,
    pub review_failure: Option<SourceError>,
    pub dismissal_failure: Option<SourceError>,
}

pub struct WindowSource {
    pub repository_id: NonZeroU64,
    repository_name: String,
    token: String,
}

impl WindowSource {
    /// The repository's current `owner/name`, as GitHub reported it for its ID.
    pub fn full_name(&self) -> &str {
        &self.repository_name
    }

    pub(crate) fn repository(&self) -> Option<Repository<'_>> {
        let (owner, name) = self.repository_name.split_once('/')?;
        let repository = Repository { owner, name };
        repository.valid().then_some(repository)
    }
}

/// Which repositories an installation token reaches.
pub(crate) enum TokenScope<'a> {
    /// One repository by its `name`: the bootstrap's configured repository before its ID is
    /// known.
    Name(&'a str),
    /// Repositories by their immutable IDs: always and only selected ones.
    Ids(&'a [NonZeroU64]),
    /// Every repository of the installation, with metadata permission only, to list them.
    Listing,
}

/// A repository the installation reaches, as GitHub lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledRepository {
    pub id: NonZeroU64,
    pub full_name: String,
    pub archived: bool,
}

pub struct WindowCaptures {
    pub repository_id: NonZeroU64,
    pub captures: Vec<(NonZeroU64, Capture)>,
    pub failure: Option<SourceError>,
    /// With [`SourceError::WindowLimit`]: the merge time of the first merged pull request
    /// past the limit, counted from the window's start. The window ending there fits.
    pub fits_before: Option<DateTime<Utc>>,
}

pub struct GitHubTransport {
    client: Client,
    api: Url,
    rate_limit_wait: Mutex<Option<Duration>>,
}

#[derive(Deserialize)]
struct InstallationToken {
    token: String,
    #[serde(default)]
    permissions: BTreeMap<String, String>,
}

impl GitHubTransport {
    pub fn new() -> Result<Self, SourceError> {
        Self::with_api(Url::parse(API).expect("GitHub API URL is valid"))
    }

    pub fn with_api(api: Url) -> Result<Self, SourceError> {
        // Ask for compressed responses; `decode` limits the decompressed body.
        let client = Client::builder()
            .gzip(true)
            .redirect(Policy::none())
            .timeout(Duration::from_secs(10))
            .user_agent("Open Compliance")
            .build()
            .map_err(|_| SourceError::Configuration)?;
        Ok(Self {
            client,
            api,
            rate_limit_wait: Mutex::new(None),
        })
    }

    /// The longest wait GitHub asked for since the last call, read from the
    /// `retry-after` or `x-ratelimit-reset` header of a rate-limited response.
    pub fn take_rate_limit_wait(&self) -> Option<Duration> {
        self.rate_limit_wait
            .lock()
            .ok()
            .and_then(|mut wait| wait.take())
    }

    fn note_rate_limit(&self, headers: &header::HeaderMap) {
        let Some(wait) = rate_limit_wait(headers) else {
            return;
        };
        if let Ok(mut noted) = self.rate_limit_wait.lock() {
            *noted = Some(noted.map_or(wait, |previous| previous.max(wait)));
        }
    }

    pub async fn capture(
        &self,
        credentials: &AppCredentials,
        repository: Repository<'_>,
        number: NonZeroU64,
    ) -> Result<Capture, CaptureError> {
        if !repository.valid() {
            return Err(SourceError::Configuration.into());
        }
        let token = self
            .installation_token(credentials, TokenScope::Name(repository.name), false)
            .await?;
        self.read_snapshot(&token.token, &repository, number, None)
            .await
    }

    /// Captures one pull request of a repository a window source was prepared for.
    pub async fn capture_from(
        &self,
        source: &WindowSource,
        number: NonZeroU64,
    ) -> Result<Capture, CaptureError> {
        let repository = source.repository().ok_or(SourceError::InvalidResponse)?;
        self.read_snapshot(&source.token, &repository, number, None)
            .await
    }

    async fn installation_token(
        &self,
        credentials: &AppCredentials,
        scope: TokenScope<'_>,
        needs_metadata: bool,
    ) -> Result<InstallationToken, SourceError> {
        #[derive(Serialize)]
        struct Restrictions<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            repositories: Option<[&'a str; 1]>,
            #[serde(skip_serializing_if = "Option::is_none")]
            repository_ids: Option<Vec<u64>>,
            permissions: Permissions,
        }
        #[derive(Serialize)]
        struct Permissions {
            #[serde(skip_serializing_if = "Option::is_none")]
            pull_requests: Option<&'static str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            metadata: Option<&'static str>,
        }
        let restrictions = match scope {
            TokenScope::Name(name) => Restrictions {
                repositories: Some([name]),
                repository_ids: None,
                permissions: Permissions {
                    pull_requests: Some("read"),
                    metadata: needs_metadata.then_some("read"),
                },
            },
            TokenScope::Ids(ids) if !ids.is_empty() => Restrictions {
                repositories: None,
                repository_ids: Some(ids.iter().map(|id| id.get()).collect()),
                permissions: Permissions {
                    pull_requests: Some("read"),
                    metadata: needs_metadata.then_some("read"),
                },
            },
            TokenScope::Ids(_) => return Err(SourceError::Configuration),
            // Listing what the installation reaches needs metadata only, and reads no
            // pull request.
            TokenScope::Listing => Restrictions {
                repositories: None,
                repository_ids: None,
                permissions: Permissions {
                    pull_requests: None,
                    metadata: Some("read"),
                },
            },
        };
        let installation = credentials.installation_id().to_string();
        let endpoint = self.url(&["app", "installations", &installation, "access_tokens"]);
        let request = self
            .client
            .post(endpoint)
            .bearer_auth(credentials.assertion()?)
            .json(&restrictions);
        let response = self.send(request, false).await?;
        let result: InstallationToken = decode(response).await?;
        if result.token.is_empty() {
            return Err(SourceError::InvalidResponse);
        }
        Ok(result)
    }

    async fn read_snapshot(
        &self,
        token: &str,
        repository: &Repository<'_>,
        number: NonZeroU64,
        expected_identity: Option<(NonZeroU64, NonZeroU64)>,
    ) -> Result<Capture, CaptureError> {
        #[derive(Deserialize)]
        struct PullDetail {
            id: Option<NonZeroU64>,
            #[serde(flatten)]
            pull: PullRequest,
        }

        let number_path = number.to_string();
        let pull_scope = [
            "repos",
            repository.owner,
            repository.name,
            "pulls",
            &number_path,
        ];
        let mut review_scope = pull_scope.to_vec();
        review_scope.push("reviews");
        let events = [
            "repos",
            repository.owner,
            repository.name,
            "issues",
            &number_path,
            "events",
        ];
        let response = self
            .respond(
                self.client.get(self.url(&pull_scope)).bearer_auth(token),
                true,
            )
            .await
            .map_err(|refused| match refused {
                (Some(StatusCode::NOT_FOUND), _) => CaptureError::PullRequestNotFound,
                (_, error) => CaptureError::Source(error),
            })?;
        let detail: PullDetail = decode(response).await?;
        let repository_id = detail.pull.repository_id();
        if expected_identity
            .is_some_and(|(pull, repo)| detail.id != Some(pull) || repository_id != Some(repo))
            || !detail
                .pull
                .matches_scope(number, repository.owner, repository.name)
        {
            return Err(CaptureError::Source(SourceError::InvalidResponse));
        }
        let ((reviews, review_failure), (events, dismissal_failure)) = tokio::join!(
            self.pages::<PullRequestReview>(token, &review_scope),
            self.pages::<IssueEvent>(token, &events),
        );
        Ok(Capture {
            repository_id,
            snapshot: github_source::normalize(detail.pull, reviews, events),
            review_failure,
            dismissal_failure,
        })
    }

    /// Reads every page of a REST listing, until GitHub names no next page. GitHub
    /// documents no page limit; the caller's timeout and the rate-limit handling bound it.
    /// https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api
    async fn pages<T: DeserializeOwned>(
        &self,
        token: &str,
        scope: &[&str],
    ) -> (Collected<T>, Option<SourceError>) {
        self.pages_where(token, scope, &[]).await
    }

    /// Every page of a REST listing narrowed by `query`, such as a filter GitHub applies to
    /// every page.
    async fn pages_where<T: DeserializeOwned>(
        &self,
        token: &str,
        scope: &[&str],
        query: &[(&str, &str)],
    ) -> (Collected<T>, Option<SourceError>) {
        let endpoint = self.url(scope);
        let mut records = Vec::new();
        let mut last_page = None;
        let mut page = 0;
        let failure = loop {
            page += 1;
            let request = self
                .client
                .get(endpoint.clone())
                .bearer_auth(token)
                .query(query)
                .query(&[("per_page", PAGE_SIZE), ("page", page)]);
            let response = match self.send(request, true).await {
                Ok(response) => response,
                Err(error) => break error,
            };
            let next = next_page(response.headers(), &endpoint, page, &mut last_page);
            let batch: Vec<T> = match decode(response).await {
                Ok(batch) => batch,
                Err(error) => break error,
            };
            let oversized_page = batch.len() > PAGE_SIZE;
            records.extend(batch);
            if oversized_page || next.is_err() {
                break SourceError::InvalidResponse;
            }
            if next == Ok(false) {
                return (
                    Collected {
                        records,
                        complete: true,
                    },
                    None,
                );
            }
        };
        (
            Collected {
                records,
                complete: false,
            },
            Some(failure),
        )
    }

    fn url(&self, segments: &[&str]) -> Url {
        let mut url = self.api.clone();
        url.path_segments_mut()
            .expect("GitHub API is a base URL")
            .pop_if_empty()
            .extend(segments);
        url
    }

    async fn send(
        &self,
        request: reqwest::RequestBuilder,
        retry_read: bool,
    ) -> Result<Response, SourceError> {
        self.respond(request, retry_read)
            .await
            .map_err(|(_, error)| error)
    }

    fn is_rate_limited(headers: &header::HeaderMap) -> bool {
        headers.contains_key(header::RETRY_AFTER)
            || headers
                .get("x-ratelimit-remaining")
                .is_some_and(|value| value == "0")
    }

    /// Sends a GitHub REST request with standard API headers and retries once on a short
    /// `Retry-After` (<= 2 s) when `retry_read` is true.
    async fn send_request(
        &self,
        request: reqwest::RequestBuilder,
        retry_read: bool,
    ) -> Result<Response, SourceError> {
        let request = request
            .header(header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", API_VERSION);
        let retry = retry_read.then(|| request.try_clone()).flatten();
        let mut response = request.send().await.map_err(|_| SourceError::Unavailable)?;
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
            response = retry.send().await.map_err(|_| SourceError::Unavailable)?;
        }
        Ok(response)
    }

    /// [`Self::send`], with the status GitHub refused the request with, when it answered one.
    async fn respond(
        &self,
        request: reqwest::RequestBuilder,
        retry_read: bool,
    ) -> Result<Response, (Option<StatusCode>, SourceError)> {
        let response = self
            .send_request(request, retry_read)
            .await
            .map_err(|error| (None, error))?;
        let rate_limited = Self::is_rate_limited(response.headers());
        let expected = if retry_read {
            StatusCode::OK
        } else {
            StatusCode::CREATED
        };
        if response.status() == StatusCode::TOO_MANY_REQUESTS
            || (response.status() == StatusCode::FORBIDDEN && rate_limited)
        {
            self.note_rate_limit(response.headers());
        }
        let status = response.status();
        let refused = |error: SourceError| -> Result<Response, (Option<StatusCode>, SourceError)> {
            Err((Some(status), error))
        };
        match status {
            status if status == expected => Ok(response),
            status if status.is_success() => refused(SourceError::InvalidResponse),
            StatusCode::UNAUTHORIZED => refused(SourceError::Authentication),
            StatusCode::TOO_MANY_REQUESTS => refused(SourceError::RateLimited),
            StatusCode::FORBIDDEN if rate_limited => refused(SourceError::RateLimited),
            StatusCode::FORBIDDEN | StatusCode::NOT_FOUND => refused(SourceError::ScopeDenied),
            // GitHub refuses a token request for a repository outside the installation with 422.
            StatusCode::UNPROCESSABLE_ENTITY if !retry_read => refused(SourceError::ScopeDenied),
            _ => refused(SourceError::Unavailable),
        }
    }
}

fn rate_limit_wait(headers: &header::HeaderMap) -> Option<Duration> {
    let number = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
    };
    if let Some(seconds) = number(header::RETRY_AFTER.as_str()) {
        return Some(Duration::from_secs(seconds));
    }
    let reset = number("x-ratelimit-reset")?;
    let now = u64::try_from(Utc::now().timestamp()).ok()?;
    (number("x-ratelimit-remaining") == Some(0))
        .then(|| Duration::from_secs(reset.saturating_sub(now)))
}

fn next_page(
    headers: &header::HeaderMap,
    endpoint: &Url,
    page: usize,
    last_page: &mut Option<usize>,
) -> Result<bool, SourceError> {
    let invalid = SourceError::InvalidResponse;
    let mut next = false;
    let mut last = None;
    for value in headers.get_all(header::LINK) {
        for link in value.to_str().map_err(|_| invalid)?.split(',') {
            let (target, relation) = link.trim().split_once('>').ok_or(invalid)?;
            let target = target.strip_prefix('<').ok_or(invalid)?;
            let relation = relation.trim().strip_prefix(';').ok_or(invalid)?.trim();
            match relation {
                "rel=\"prev\"" | "rel=\"first\"" => continue,
                "rel=\"next\"" if !next => next = true,
                "rel=\"last\"" if last.is_none() => {}
                _ => return Err(invalid),
            }
            let target = Url::parse(target).map_err(|_| invalid)?;
            if target.origin() != endpoint.origin()
                || !target.username().is_empty()
                || target.password().is_some()
                || target.fragment().is_some()
            {
                return Err(invalid);
            }
            let mut pages = target.query_pairs().filter(|(key, _)| key == "page");
            let number = pages
                .next()
                .and_then(|(_, value)| value.parse::<usize>().ok())
                .ok_or(invalid)?;
            if pages.next().is_some() || (relation == "rel=\"next\"" && number != page + 1) {
                return Err(invalid);
            }
            if relation == "rel=\"last\"" {
                last = Some(number);
            }
            // Use the next page number on the original scoped endpoint. GitHub may
            // return a numeric repository path in Link instead of the owner/name path.
        }
    }
    if let Some(last) = last {
        if last_page.is_some_and(|previous| previous != last) {
            return Err(invalid);
        }
        *last_page = Some(last);
    }
    if last_page.is_some_and(|last| last < page || (last > page) != next) {
        return Err(invalid);
    }
    Ok(next)
}

async fn decode<T: DeserializeOwned>(response: Response) -> Result<T, SourceError> {
    use open_compliance_core::connector_response_limit::{BodyReadError, read_response_body};

    let bytes = read_response_body(response, None, Some(MAX_BODY))
        .await
        .map_err(|err| match err {
            BodyReadError::TooLarge => SourceError::ResponseTooLarge,
            BodyReadError::TimedOut | BodyReadError::Transport => SourceError::Unavailable,
        })?;
    serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use axum::{
        Json, Router,
        extract::{Query, State},
        response::IntoResponse,
        routing::get,
    };
    use serde_json::{Value, json};
    use tokio::net::TcpListener;

    use super::*;
    use crate::github_approval::{Outcome, evaluate};

    #[test]
    fn pagination_accepts_only_an_unambiguous_next_page_on_the_source_origin() {
        let endpoint =
            Url::parse("https://api.github.com/repos/example/app/pulls/10/reviews").unwrap();
        let mut headers = header::HeaderMap::new();
        assert_eq!(next_page(&headers, &endpoint, 1, &mut None), Ok(false));
        for link in [
            "<https://elsewhere.example/?page=2>; rel=\"next\"",
            "<https://api.github.com/?page=1>; rel=\"next\"",
            "<https://api.github.com/?page=2&page=3>; rel=\"next\"",
            "<https://api.github.com/?page=2>; rel=\"next\", <https://api.github.com/?page=2>; rel=\"next\"",
            "<https://api.github.com/?page=2>; rel=\"last\"",
            "<https://api.github.com/?page=2>; rel=\"next\", <https://api.github.com/?page=1>; rel=\"last\"",
            "unknown relation",
        ] {
            headers.insert(header::LINK, header::HeaderValue::from_static(link));
            assert_eq!(
                next_page(&headers, &endpoint, 1, &mut None),
                Err(SourceError::InvalidResponse)
            );
        }
    }

    #[test]
    fn a_later_response_cannot_shorten_the_advertised_page_chain() {
        let endpoint =
            Url::parse("https://api.github.com/repos/example/app/pulls/10/reviews").unwrap();
        let mut headers = header::HeaderMap::new();
        let mut last_page = None;
        headers.insert(header::LINK, header::HeaderValue::from_static(
            "<https://api.github.com/?page=2>; rel=\"next\", <https://api.github.com/?page=3>; rel=\"last\"",
        ));
        assert_eq!(next_page(&headers, &endpoint, 1, &mut last_page), Ok(true));
        headers.clear();
        assert_eq!(
            next_page(&headers, &endpoint, 2, &mut last_page),
            Err(SourceError::InvalidResponse)
        );
        headers.insert(
            header::LINK,
            header::HeaderValue::from_static("<https://api.github.com/?page=2>; rel=\"last\""),
        );
        assert_eq!(
            next_page(&headers, &endpoint, 2, &mut last_page),
            Err(SourceError::InvalidResponse)
        );
        headers.insert(
            header::LINK,
            header::HeaderValue::from_static("<https://api.github.com/?page=3>; rel=\"next\""),
        );
        assert_eq!(next_page(&headers, &endpoint, 2, &mut last_page), Ok(true));
        headers.clear();
        assert_eq!(next_page(&headers, &endpoint, 3, &mut last_page), Ok(false));
    }

    #[tokio::test]
    async fn read_requires_every_page_of_both_sources() {
        #[derive(Deserialize)]
        struct Page {
            page: usize,
            per_page: usize,
        }

        #[derive(Clone)]
        struct Continuation {
            status: StatusCode,
            retry: bool,
            requests: Arc<AtomicUsize>,
        }

        let app = Router::new()
            .route(
                "/repos/example/app/pulls/10",
                get(|| async {
                    Json(json!({
                        "number": 10,
                        "base": {"repo": {"full_name": "example/app"}},
                        "head": {"sha": "abcdef0123abcdef0123abcdef0123abcdef0123"},
                        "user": {"id": 1},
                        "merged": true,
                        "merged_at": "2026-01-01T00:03:00Z"
                    }))
                }),
            )
            .route(
                "/repos/example/app/pulls/10/reviews",
                get(
                    |State(continuation): State<Continuation>, Query(page): Query<Page>, headers: header::HeaderMap| async move {
                        assert_eq!(page.per_page, 100);
                        match page.page {
                            1 => {
                                let host = headers[header::HOST].to_str().unwrap();
                                let link = format!("<http://{host}/repositories/42/pulls/10/reviews?page=2&per_page=100>; rel=\"next\"");
                                ([(header::LINK, link)], Json(vec![json!({
                                    "id": 1,
                                    "commit_id": "abcdef0123abcdef0123abcdef0123abcdef0123",
                                    "user": {"id": 2},
                                    "submitted_at": "2026-01-01T00:01:00Z",
                                    "state": "APPROVED"
                                })])).into_response()
                            }
                            2 => {
                                let request = continuation.requests.fetch_add(1, Ordering::Relaxed);
                                let mut response = (continuation.status, Json(Vec::<Value>::new())).into_response();
                                if continuation.retry {
                                    if request > 0 {
                                        *response.status_mut() = StatusCode::OK;
                                    } else {
                                        response.headers_mut().insert(header::RETRY_AFTER, header::HeaderValue::from_static("0"));
                                    }
                                }
                                response
                            }
                            _ => unreachable!("fixture should need exactly two pages"),
                        }
                    },
                ),
            )
            .route(
                "/repos/example/app/issues/10/events",
                get(|| async { Json(Vec::<Value>::new()) }),
            );

        for (status, retry, expected) in [
            (StatusCode::OK, false, None),
            (
                StatusCode::TOO_MANY_REQUESTS,
                false,
                Some(SourceError::RateLimited),
            ),
            (StatusCode::TOO_MANY_REQUESTS, true, None),
            (
                StatusCode::UNAUTHORIZED,
                false,
                Some(SourceError::Authentication),
            ),
            (StatusCode::FORBIDDEN, false, Some(SourceError::ScopeDenied)),
            (
                StatusCode::PARTIAL_CONTENT,
                false,
                Some(SourceError::InvalidResponse),
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
            let requests = Arc::new(AtomicUsize::new(0));
            let fixture = Continuation {
                status,
                retry,
                requests: Arc::clone(&requests),
            };
            let server =
                tokio::spawn(axum::serve(listener, app.clone().with_state(fixture)).into_future());
            let transport = GitHubTransport::with_api(base).unwrap();
            let response = transport
                .read_snapshot(
                    "synthetic-token",
                    &Repository {
                        owner: "example",
                        name: "app",
                    },
                    NonZeroU64::new(10).unwrap(),
                    None,
                )
                .await
                .unwrap();
            server.abort();
            assert_eq!(requests.load(Ordering::Relaxed), if retry { 2 } else { 1 });
            assert_eq!(response.repository_id, None);
            assert_eq!(response.dismissal_failure, None);
            assert_eq!(response.review_failure, expected);
            assert_eq!(
                evaluate(&response.snapshot).outcome,
                if expected.is_some() {
                    Outcome::InsufficientEvidence
                } else {
                    Outcome::Passed
                }
            );
        }
    }

    /// Pages of one review or dismissal-event listing: more than twenty, one record each.
    const LONG_LISTING_PAGES: usize = 25;

    #[derive(Deserialize)]
    struct PageNumber {
        page: usize,
    }

    async fn long_listing(
        Query(page): Query<PageNumber>,
        uri: axum::http::Uri,
        headers: header::HeaderMap,
    ) -> axum::response::Response {
        let record = if uri.path().ends_with("/reviews") {
            json!({
                "id": page.page,
                "commit_id": "abcdef0123abcdef0123abcdef0123abcdef0123",
                "user": {"id": 2},
                "submitted_at": "2026-01-01T00:01:00Z",
                "state": "APPROVED"
            })
        } else {
            json!({"id": page.page, "event": "labeled", "created_at": "2026-01-01T00:01:00Z"})
        };
        let mut response = Json(vec![record]).into_response();
        if page.page < LONG_LISTING_PAGES {
            let host = headers[header::HOST].to_str().unwrap();
            let link = format!(
                "<http://{host}{}?page={}>; rel=\"next\"",
                uri.path(),
                page.page + 1
            );
            response
                .headers_mut()
                .insert(header::LINK, link.parse().unwrap());
        }
        response
    }

    #[tokio::test]
    async fn reads_reviews_and_dismissal_events_past_twenty_pages_to_the_end() {
        let app = Router::new()
            .route(
                "/repos/example/app/pulls/10",
                get(|| async {
                    Json(json!({
                        "number": 10,
                        "base": {"repo": {"full_name": "example/app"}},
                        "head": {"sha": "abcdef0123abcdef0123abcdef0123abcdef0123"},
                        "user": {"id": 1},
                        "merged": true,
                        "merged_at": "2026-01-01T00:03:00Z"
                    }))
                }),
            )
            .route("/repos/example/app/pulls/10/reviews", get(long_listing))
            .route("/repos/example/app/issues/10/events", get(long_listing));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(axum::serve(listener, app).into_future());
        let capture = GitHubTransport::with_api(base)
            .unwrap()
            .read_snapshot(
                "synthetic-token",
                &Repository {
                    owner: "example",
                    name: "app",
                },
                NonZeroU64::new(10).unwrap(),
                None,
            )
            .await
            .unwrap();
        server.abort();
        assert_eq!(
            (capture.review_failure, capture.dismissal_failure),
            (None, None)
        );
        assert!(capture.snapshot.reviews_complete && capture.snapshot.dismissal_history_complete);
        assert_eq!(evaluate(&capture.snapshot).outcome, Outcome::Passed);
    }

    #[tokio::test]
    async fn refuses_invalid_scope_and_credentials_before_network_access() {
        let transport = GitHubTransport::new().unwrap();
        let id = NonZeroU64::new(1).unwrap();
        assert!(matches!(
            AppCredentials::new(id, id, b"not a PEM key"),
            Err(SourceError::Configuration)
        ));
        let fixture = AppCredentials {
            app_id: id,
            installation_id: id,
            key: EncodingKey::from_secret(b"synthetic").expect("non-empty test secret"),
        };
        assert!(matches!(
            transport
                .capture(
                    &fixture,
                    Repository {
                        owner: "bad/path",
                        name: "example"
                    },
                    id
                )
                .await,
            Err(CaptureError::Source(SourceError::Configuration))
        ));
        assert!(matches!(
            transport
                .capture(
                    &fixture,
                    Repository {
                        owner: "example",
                        name: "repo"
                    },
                    id
                )
                .await,
            Err(CaptureError::Source(SourceError::Authentication))
        ));
    }

    fn pem_block_der(pem: &str, label: &str) -> Vec<u8> {
        use base64::{Engine, engine::general_purpose::STANDARD};

        let begin = format!("-----BEGIN {label}-----");
        let end = format!("-----END {label}-----");
        let start = pem.find(&begin).expect("PEM begin marker");
        let stop = pem[start..].find(&end).expect("PEM end marker");
        let body: String = pem[start + begin.len()..start + stop]
            .lines()
            .flat_map(|line| line.trim().chars())
            .collect();
        STANDARD.decode(body).expect("valid base64 PEM body")
    }

    fn read_der_tlv(input: &[u8], expected_tag: u8) -> (&[u8], &[u8]) {
        assert_eq!(input[0], expected_tag, "unexpected DER tag");
        let first_len = input[1];
        let (len, header_len) = if first_len & 0x80 == 0 {
            (usize::from(first_len), 2)
        } else {
            let count = usize::from(first_len & 0x7f);
            assert!((1..=4).contains(&count), "unsupported DER length octets");
            let mut len = 0usize;
            for &byte in &input[2..2 + count] {
                len = (len << 8) | usize::from(byte);
            }
            (len, 2 + count)
        };
        let end = header_len + len;
        (&input[header_len..end], &input[end..])
    }

    fn pkcs8_der_to_pkcs1_pem(pkcs8: &[u8]) -> (Vec<u8>, Vec<u8>) {
        use base64::{Engine, engine::general_purpose::STANDARD};

        let (seq, trailing) = read_der_tlv(pkcs8, 0x30);
        assert!(trailing.is_empty(), "trailing bytes after PKCS#8 SEQUENCE");
        let (version, rest) = read_der_tlv(seq, 0x02);
        assert_eq!(version, &[0x00], "expected PKCS#8 v1");
        let (_algorithm, rest) = read_der_tlv(rest, 0x30);
        let (pkcs1, _attrs) = read_der_tlv(rest, 0x04);

        let b64 = STANDARD.encode(pkcs1);
        let mut pem = String::from("-----BEGIN RSA PRIVATE KEY-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END RSA PRIVATE KEY-----\n");
        (pkcs1.to_vec(), pem.into_bytes())
    }

    #[test]
    fn app_credentials_signs_and_verifies_rs256_assertion_and_rejects_invalid_exp() {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        use ring::{
            rsa::KeyPair,
            signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey},
        };

        let pkcs8_pem = open_compliance_core::test_support::rsa_private_key_pem();
        let pkcs8_der = pem_block_der(std::str::from_utf8(pkcs8_pem).unwrap(), "PRIVATE KEY");
        let ring_pair = KeyPair::from_pkcs8(&pkcs8_der).expect("valid PKCS#8 RSA key");
        let public_key_der = ring_pair.public().as_ref();

        let (pkcs1_der, pkcs1_pem) = pkcs8_der_to_pkcs1_pem(&pkcs8_der);
        let pkcs1_pair = KeyPair::from_der(&pkcs1_der).expect("valid PKCS#1 RSA key");
        assert_eq!(pkcs1_pair.public().as_ref(), public_key_der);

        let app_id = NonZeroU64::new(42).unwrap();
        let installation_id = NonZeroU64::new(7).unwrap();
        let verifier = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, public_key_der);
        let mut last_jwt = String::new();

        // Exercise the real AppCredentials::new key-loading path for both PKCS#8 (BEGIN PRIVATE
        // KEY) and PKCS#1 (BEGIN RSA PRIVATE KEY, the format GitHub App downloads issue).
        for (format_name, pem) in [("PKCS#8", pkcs8_pem), ("PKCS#1", pkcs1_pem.as_slice())] {
            let credentials = AppCredentials::new(app_id, installation_id, pem).unwrap();
            let jwt = credentials.assertion().unwrap();
            let (signing_input, sig_b64) = jwt.rsplit_once('.').unwrap();
            let (header_b64, payload_b64) = signing_input.split_once('.').unwrap();
            assert!(!payload_b64.contains('.'), "JWT must have 3 segments");

            let header: Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header_b64).unwrap()).unwrap();
            assert_eq!(header["alg"], "RS256", "{format_name} alg");
            let claims: Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload_b64).unwrap()).unwrap();
            assert_eq!(claims["iss"], "42", "{format_name} iss");
            assert!(
                claims["exp"].as_i64().unwrap() > claims["iat"].as_i64().unwrap(),
                "{format_name} exp > iat"
            );

            let sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64).unwrap();
            verifier
                .verify(signing_input.as_bytes(), &sig_bytes)
                .unwrap_or_else(|_| panic!("ring must verify {format_name} RS256 signature"));

            let mut tampered_sig = sig_bytes.clone();
            tampered_sig[0] ^= 0x01;
            assert!(
                verifier
                    .verify(signing_input.as_bytes(), &tampered_sig)
                    .is_err(),
                "ring must reject tampered {format_name} RS256 signature"
            );

            let mut tampered_input = signing_input.as_bytes().to_vec();
            tampered_input[0] ^= 0x01;
            assert!(
                verifier.verify(&tampered_input, &sig_bytes).is_err(),
                "ring must reject tampered {format_name} RS256 signing input"
            );
            last_jwt = jwt;
        }

        // CVE-2026-25537: a non-numeric `exp` claim must be rejected even when `exp` is omitted
        // from `required_spec_claims`.
        let encoding_key = EncodingKey::from_rsa_pem(pkcs8_pem).unwrap();
        let decoding_key = jsonwebtoken::DecodingKey::from_rsa_der(public_key_der);
        let mut relaxed = jsonwebtoken::Validation::new(Algorithm::RS256);
        relaxed.required_spec_claims.clear();
        relaxed.validate_exp = true;
        assert!(
            jsonwebtoken::decode::<Value>(&last_jwt, &decoding_key, &relaxed).is_ok(),
            "valid assertion must decode with relaxed validation before checking bad exp"
        );
        let bad_exp_jwt = encode(
            &Header::new(Algorithm::RS256),
            &json!({ "iss": "42", "exp": "not-a-timestamp" }),
            &encoding_key,
        )
        .unwrap();
        assert!(jsonwebtoken::decode::<Value>(&bad_exp_jwt, &decoding_key, &relaxed).is_err());

        // jsonwebtoken 12 rejects empty HMAC secrets.
        assert!(EncodingKey::from_secret(b"").is_err());
    }

    #[tokio::test]
    async fn deployment_limit_bounds_github_reads_and_keeps_other_reads_going() {
        let padding = "x".repeat(2048);
        let app = Router::new()
            .route(
                "/repos/example/app/pulls/10",
                get(|| async {
                    Json(json!({
                        "number": 10,
                        "base": {"repo": {"full_name": "example/app"}},
                        "head": {"sha": "abcdef0123abcdef0123abcdef0123abcdef0123"},
                        "user": {"id": 1},
                        "merged": true,
                        "merged_at": "2026-01-01T00:03:00Z"
                    }))
                }),
            )
            .route(
                "/repos/example/app/pulls/10/reviews",
                get(move || {
                    let padding = padding.clone();
                    async move {
                        Json(vec![json!({
                            "id": 1,
                            "commit_id": "abcdef0123abcdef0123abcdef0123abcdef0123",
                            "user": {"id": 2},
                            "submitted_at": "2026-01-01T00:01:00Z",
                            "state": "APPROVED",
                            "body": padding
                        })])
                    }
                }),
            )
            .route(
                "/repos/example/app/issues/10/events",
                get(|| async { Json(Vec::<Value>::new()) }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(axum::serve(listener, app).into_future());
        let transport = GitHubTransport::with_api(base).unwrap();
        let repo = Repository {
            owner: "example",
            name: "app",
        };

        // Unset keeps GitHub's built-in 8 MiB limit so the ~2 KiB reviews response passes.
        open_compliance_core::connector_response_limit::with_limit_for_tests(None, async {
            let response = transport
                .read_snapshot("synthetic-token", &repo, NonZeroU64::new(10).unwrap(), None)
                .await
                .unwrap();
            assert_eq!(response.review_failure, None);
            assert_eq!(response.dismissal_failure, None);
            assert_eq!(evaluate(&response.snapshot).outcome, Outcome::Passed);
        })
        .await;

        // Setting a 1 KiB deployment limit ends only the oversized reviews read as
        // ResponseTooLarge (insufficient_evidence) while pulls/10 and issues/10/events succeed.
        open_compliance_core::connector_response_limit::with_limit_for_tests(Some(1024), async {
            let response = transport
                .read_snapshot("synthetic-token", &repo, NonZeroU64::new(10).unwrap(), None)
                .await
                .unwrap();
            assert_eq!(response.review_failure, Some(SourceError::ResponseTooLarge));
            assert_eq!(response.dismissal_failure, None);
            assert!(SourceError::ResponseTooLarge.to_string().contains(
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
            ));
            assert_eq!(
                evaluate(&response.snapshot).outcome,
                Outcome::InsufficientEvidence
            );
        })
        .await;

        server.abort();
    }
}
