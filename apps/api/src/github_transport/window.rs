use std::{collections::BTreeSet, num::NonZeroU64};

use chrono::{DateTime, Utc};
use serde::Deserialize;
use url::Url;

use super::{
    AppCredentials, GitHubTransport, MAX_PAGES, PAGE_SIZE, Repository, SourceError, WindowCaptures,
    decode, next_page,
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
    pub(crate) async fn capture_window(
        &self,
        credentials: &AppCredentials,
        repository: Repository<'_>,
        from: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<WindowCaptures, SourceError> {
        if !repository.valid() || from >= until || until > Utc::now() {
            return Err(SourceError::Configuration);
        }

        let token = self
            .installation_token(credentials, repository.name, true)
            .await?;
        self.read_window(&token, &repository, from, until).await
    }

    async fn read_window(
        &self,
        token: &str,
        repository: &Repository<'_>,
        from: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<WindowCaptures, SourceError> {
        let repository_id = self.repository_id(token, repository).await?;
        let listing = self
            .list_window(token, repository, repository_id, from)
            .await;
        let mut window = WindowCaptures {
            repository_id,
            captures: Vec::new(),
            failure: listing.failure,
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
            window.failure.get_or_insert(SourceError::WindowLimit);
            return Ok(window);
        }

        for (pull, merged_at) in candidates {
            let capture = match self
                .read_snapshot(token, repository, pull.number, Some(pull.id))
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
                        || !capture.snapshot.dismissal_history_complete)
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

        Ok(window)
    }

    async fn repository_id(
        &self,
        token: &str,
        repository: &Repository<'_>,
    ) -> Result<NonZeroU64, SourceError> {
        let endpoint = self.url(&["repos", repository.owner, repository.name]);
        let metadata: RepositoryMetadata =
            decode(Self::send(self.client.get(endpoint).bearer_auth(token), true).await?).await?;
        if !metadata.matches(repository) {
            return Err(SourceError::InvalidResponse);
        }
        Ok(metadata.id)
    }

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

        for number in 1..=MAX_PAGES {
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

        listing.failure = Some(SourceError::PageLimit);
        listing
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
        let response = Self::send(request, true).await?;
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
        OlderStartPageLimit,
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
        Json(json!({"id": id, "full_name": "Example/app"}))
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
        if fixture.mode == Mode::OlderStartPageLimit {
            assert!(query.page <= MAX_PAGES);
            let target = fixture
                .api
                .join(&format!("repositories/900/pulls?page={}", query.page + 1))
                .unwrap();
            return (
                [(header::LINK, format!("<{target}>; rel=\"next\""))],
                Json(vec![pull(query.page as u64, Some(UNTIL), UNTIL)]),
            )
                .into_response();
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

    async fn detail(State(fixture): State<Fixture>, Path(number): Path<u64>) -> Json<Value> {
        fixture.detail_reads.fetch_add(1, Ordering::Relaxed);
        let merged_at = match number {
            2 => FROM,
            5 if fixture.mode == Mode::MergeChanged => "2026-01-03T00:00:01Z",
            5 => WITHIN,
            _ => panic!("collector captured a pull request outside the window"),
        };
        Json(json!({
            "id": if fixture.mode == Mode::DetailChanged { 999 } else { 100 + number },
            "number": number,
            "base": {"repo": {"id": 900, "full_name": "Example/app"}},
            "user": {"id": 1},
            "head": {"sha": HEAD},
            "merged": true,
            "merged_at": merged_at,
        }))
    }

    async fn reviews(Path(number): Path<u64>) -> Json<Vec<Value>> {
        let submitted_at = if number == 5 {
            WITHIN
        } else {
            "2026-01-01T23:00:00Z"
        };
        Json(vec![json!({
            "id": 1,
            "user": {"id": 2},
            "state": "APPROVED",
            "commit_id": HEAD,
            "submitted_at": submitted_at,
        })])
    }

    async fn events(State(fixture): State<Fixture>) -> Result<Json<Vec<Value>>, StatusCode> {
        if fixture.mode == Mode::MissingDismissals {
            Err(StatusCode::SERVICE_UNAVAILABLE)
        } else {
            Ok(Json(vec![]))
        }
    }

    async fn capture(mode: Mode) -> (WindowCaptures, Fixture) {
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
            .route("/repos/example/app", get(metadata))
            .route("/repos/example/app/pulls", get(listing))
            .route("/repos/example/app/pulls/{number}", get(detail))
            .route("/repos/example/app/pulls/{number}/reviews", get(reviews))
            .route("/repos/example/app/issues/{number}/events", get(events))
            .with_state(fixture.clone());
        let server = tokio::spawn(axum::serve(listener, app).into_future());
        let transport = GitHubTransport::with_api(fixture.api.clone()).unwrap();
        let result = transport
            .read_window(
                "synthetic-token",
                &Repository {
                    owner: "example",
                    name: "app",
                },
                FROM.parse().unwrap(),
                UNTIL.parse().unwrap(),
            )
            .await
            .unwrap();
        server.abort();
        (result, fixture)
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
    async fn distinguishes_candidate_overflow_from_an_unreachable_window_start() {
        let (too_many, fixture) = capture(Mode::TooManyCandidates).await;
        assert_eq!(too_many.failure, Some(SourceError::WindowLimit));
        assert!(too_many.captures.is_empty());
        assert_eq!(fixture.detail_reads.load(Ordering::Relaxed), 0);
        assert_eq!(fixture.listing_pages.load(Ordering::Relaxed), 1);

        let (too_old, fixture) = capture(Mode::OlderStartPageLimit).await;
        assert_eq!(too_old.failure, Some(SourceError::PageLimit));
        assert!(too_old.captures.is_empty());
        assert_eq!(fixture.detail_reads.load(Ordering::Relaxed), 0);
        assert_eq!(fixture.listing_pages.load(Ordering::Relaxed), MAX_PAGES);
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
