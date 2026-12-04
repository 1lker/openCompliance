use std::{collections::BTreeSet, num::NonZeroU64};

use chrono::{DateTime, Utc};
use serde::Deserialize;
use url::Url;

use crate::github_source::has_required_facts;

use super::{
    AppCredentials, GitHubTransport, InstallationToken, PAGE_SIZE, Repository, SourceError,
    WindowCaptures, WindowSource, decode, next_page,
};

const MAX_WINDOW_CAPTURES: usize = 50;

#[derive(Deserialize, PartialEq, Eq)]
struct RepositoryMetadata {
    id: NonZeroU64,
    full_name: String,
}

impl RepositoryMetadata {
    fn matches(&self, repository: &Repository<'_>) -> bool {
        self.full_name.split_once('/').is_some_and(|(owner, name)| {
            owner.eq_ignore_ascii_case(repository.owner)
                && name.eq_ignore_ascii_case(repository.name)
        })
    }
}

#[derive(Deserialize)]
struct InstallationRepositories {
    total_count: usize,
    repositories: Vec<RepositoryMetadata>,
}

#[derive(Deserialize, PartialEq, Eq)]
struct PullBase {
    repo: RepositoryMetadata,
}

#[derive(Deserialize, PartialEq, Eq)]
struct ListedPull {
    id: NonZeroU64,
    number: NonZeroU64,
    state: String,
    base: PullBase,
    updated_at: DateTime<Utc>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    merged_at: Option<DateTime<Utc>>,
}

#[derive(PartialEq, Eq)]
struct ListedPage {
    pulls: Vec<ListedPull>,
    next: bool,
    last_page: Option<usize>,
}

#[derive(Default, PartialEq, Eq)]
struct Listing {
    pages: Vec<ListedPage>,
    failure: Option<SourceError>,
}

impl GitHubTransport {
    pub(crate) async fn prepare_window(
        &self,
        credentials: &AppCredentials,
        repository: &Repository<'_>,
    ) -> Result<WindowSource, SourceError> {
        let token = self
            .scoped_installation_token(credentials, repository)
            .await?;
        self.prepare_source(token.token, repository).await
    }

    pub(crate) async fn verify_repository(
        &self,
        credentials: &AppCredentials,
        repository: &Repository<'_>,
    ) -> Result<NonZeroU64, SourceError> {
        let scoped = self
            .scoped_installation_token(credentials, repository)
            .await?;
        if scoped.permissions.len() != 2
            || ["metadata", "pull_requests"].iter().any(|permission| {
                scoped.permissions.get(*permission).map(String::as_str) != Some("read")
            })
        {
            return Err(SourceError::ScopeDenied);
        }
        self.repository_id(&scoped.token, repository).await
    }

    async fn scoped_installation_token(
        &self,
        credentials: &AppCredentials,
        repository: &Repository<'_>,
    ) -> Result<InstallationToken, SourceError> {
        if !repository.valid() {
            return Err(SourceError::Configuration);
        }
        self.installation_token(credentials, repository.name, true)
            .await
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
                Err(error) => {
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
        if next || scope.total_count != 1 || !metadata.matches(repository) {
            return Err(SourceError::ScopeDenied);
        }
        Ok(metadata.id)
    }

    /// Lists closed pull requests, most recently updated first, until a page ends before
    /// `from` or GitHub names no next page.
    ///
    /// GitHub's listing has no update-time filter and documents no page limit, so every
    /// page back to `from` is read, however many pull requests were updated after the
    /// window. The caller's capture timeout and the rate-limit handling bound the run.
    /// https://docs.github.com/en/rest/pulls/pulls#list-pull-requests
    /// https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api
    async fn list_window(
        &self,
        token: &str,
        repository: &Repository<'_>,
        repository_id: NonZeroU64,
        from: DateTime<Utc>,
    ) -> Listing {
        let endpoint = self.url(&["repos", repository.owner, repository.name, "pulls"]);
        let mut listing = Listing::default();
        let mut known_ids = BTreeSet::new();
        let mut known_numbers = BTreeSet::new();
        let mut previous_updated = None;
        let mut last_page = None;
        let mut number = 0;

        loop {
            number += 1;
            let page = match self
                .list_page(token, &endpoint, number, &mut last_page)
                .await
            {
                Ok(page) => page,
                Err(error) => {
                    listing.failure = Some(error);
                    return listing;
                }
            };
            let valid = page.pulls.iter().all(|pull| {
                let ordered = previous_updated.is_none_or(|previous| previous >= pull.updated_at);
                previous_updated = Some(pull.updated_at);
                ordered
                    && pull.state == "closed"
                    && pull.base.repo.id == repository_id
                    && pull.base.repo.matches(repository)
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

            // A pull request cannot merge after its last update. The entire page has been
            // checked for descending update times, including any rows after the cutoff.
            let done = !page.next || page.pulls.last().is_some_and(|pull| pull.updated_at < from);
            listing.pages.push(page);
            if done {
                return listing;
            }
        }
    }

    async fn list_page(
        &self,
        token: &str,
        endpoint: &Url,
        page: usize,
        last_page: &mut Option<usize>,
    ) -> Result<ListedPage, SourceError> {
        let request = self
            .client
            .get(endpoint.clone())
            .bearer_auth(token)
            .query(&[
                ("state", "closed"),
                ("sort", "updated"),
                ("direction", "desc"),
            ])
            .query(&[("per_page", PAGE_SIZE), ("page", page)]);
        let response = self.send(request, true).await?;
        let next = next_page(response.headers(), endpoint, page, last_page)?;
        let pulls: Vec<ListedPull> = decode(response).await?;
        if pulls.len() > PAGE_SIZE || (pulls.is_empty() && (page > 1 || next)) {
            return Err(SourceError::InvalidResponse);
        }
        Ok(ListedPage {
            pulls,
            next,
            last_page: *last_page,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use axum::{
        Json, Router,
        extract::{Path, Query, State},
        http::{StatusCode, header},
        response::{IntoResponse, Response},
        routing::get,
    };
    use serde_json::{Value, json};
    use tokio::net::TcpListener;

    use super::*;
    use crate::github_approval::{Outcome, evaluate};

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
        WrongOrder,
        MissingMergeField,
        DetailChanged,
        MergeChanged,
        MissingDismissals,
        EmptyRepositoryChanged,
        TooManyCandidates,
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

    #[derive(Deserialize)]
    struct PageQuery {
        state: String,
        sort: String,
        direction: String,
        page: usize,
        per_page: usize,
    }

    fn pull(number: u64, merged_at: Option<&str>, updated_at: &str) -> Value {
        json!({
            "id": 100 + number,
            "number": number,
            "state": "closed",
            "base": {"repo": {"id": 900, "full_name": "Example/app"}},
            "updated_at": updated_at,
            "merged_at": merged_at,
        })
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

    async fn listing(State(fixture): State<Fixture>, Query(query): Query<PageQuery>) -> Response {
        assert_eq!(
            (&query.state[..], &query.sort[..], &query.direction[..]),
            ("closed", "updated", "desc")
        );
        assert_eq!(query.per_page, PAGE_SIZE);
        fixture.listing_pages.fetch_add(1, Ordering::Relaxed);
        if fixture.mode == Mode::TooManyCandidates {
            let rows = (1..=MAX_WINDOW_CAPTURES + 1)
                .map(|number| pull(number as u64, Some(WITHIN), WITHIN))
                .collect::<Vec<_>>();
            return Json(rows).into_response();
        }
        if matches!(
            fixture.mode,
            Mode::StartBehindLaterPages | Mode::UnavailableBehindLaterPages
        ) {
            return later_pages(&fixture, query.page);
        }
        let (rows, next) = match query.page {
            1 => {
                let pass = fixture.listing_passes.fetch_add(1, Ordering::Relaxed);
                if fixture.mode == Mode::EmptyRepositoryChanged {
                    return Json(Vec::<Value>::new()).into_response();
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
                if fixture.mode == Mode::WrongOrder {
                    rows.swap(0, 1);
                }
                if fixture.mode == Mode::MissingMergeField {
                    rows[1].as_object_mut().unwrap().remove("merged_at");
                }
                (rows, 2)
            }
            2 if fixture.mode == Mode::EmptyContinuation => {
                return Json(Vec::<Value>::new()).into_response();
            }
            2 => (
                vec![pull(
                    4,
                    Some("2026-01-01T00:00:00Z"),
                    "2026-01-01T00:00:00Z",
                )],
                3,
            ),
            _ => panic!("collector requested a page past the verified lower bound"),
        };
        let target = fixture
            .api
            .join(&format!("repositories/900/pulls?page={next}"))
            .unwrap();
        (
            [(header::LINK, format!("<{target}>; rel=\"next\""))],
            Json(rows),
        )
            .into_response()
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
        let target = fixture
            .api
            .join(&format!("repositories/900/pulls?page={}", page + 1))
            .unwrap();
        (
            [(header::LINK, format!("<{target}>; rel=\"next\""))],
            Json(rows),
        )
            .into_response()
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
            .route("/repos/example/app/pulls", get(listing))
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
    async fn drift_early_empty_pages_and_invalid_rows_prevent_complete_coverage() {
        for (mode, captures, confirmations) in [
            (Mode::ListingDrift, 2, 2),
            (Mode::EmptyContinuation, 2, 1),
            (Mode::WrongOrder, 0, 1),
            (Mode::MissingMergeField, 0, 1),
            (Mode::DetailChanged, 0, 1),
            (Mode::MissingDetailRepo, 0, 1),
            (Mode::WrongDetailRepo, 0, 1),
            (Mode::MergeChanged, 0, 1),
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
        assert!(unreached.captures.is_empty());
        assert_eq!(fixture.detail_reads.load(Ordering::Relaxed), 0);
        assert_eq!(fixture.listing_passes.load(Ordering::Relaxed), 1);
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
}
