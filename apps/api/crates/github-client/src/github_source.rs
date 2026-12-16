use std::{collections::BTreeMap, num::NonZeroU64};

use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::github_approval::{
    ApprovalSnapshot, CommitSha, Dismissal, Review, ReviewDecision, ReviewState,
};

/// Records read for one pull request. Complete means the transport fetched and
/// decoded every page in the source stream.
pub(crate) struct Collected<T> {
    pub(crate) records: Vec<T>,
    pub(crate) complete: bool,
}

#[derive(Deserialize)]
pub(crate) struct PullRequest {
    number: Option<NonZeroU64>,
    base: Option<PullBase>,
    head: Option<PullHead>,
    user: Option<User>,
    merged: Option<bool>,
    merged_at: Option<DateTime<Utc>>,
}

impl PullRequest {
    pub(crate) fn repository_id(&self) -> Option<NonZeroU64> {
        self.base.as_ref()?.repo.as_ref()?.id
    }

    pub(crate) fn matches_scope(&self, number: NonZeroU64, owner: &str, repository: &str) -> bool {
        self.number == Some(number)
            && self
                .base
                .as_ref()
                .and_then(|base| base.repo.as_ref())
                .and_then(|repo| repo.full_name.as_deref())
                .and_then(|name| name.split_once('/'))
                .is_some_and(|(actual_owner, actual_repo)| {
                    actual_owner.eq_ignore_ascii_case(owner)
                        && actual_repo.eq_ignore_ascii_case(repository)
                })
    }
}

#[derive(Deserialize)]
struct PullBase {
    repo: Option<PullRepository>,
}

#[derive(Deserialize)]
struct PullRepository {
    id: Option<NonZeroU64>,
    full_name: Option<String>,
}

#[derive(Deserialize)]
struct PullHead {
    sha: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct PullRequestReview {
    id: Option<NonZeroU64>,
    user: Option<User>,
    submitted_at: Option<DateTime<Utc>>,
    commit_id: Option<String>,
    state: Option<SourceReviewState>,
}

#[derive(Deserialize)]
struct User {
    id: Option<NonZeroU64>,
    login: Option<String>,
}

/// GitHub's longest username, in bytes, without the suffix an app's account carries.
const MAX_LOGIN_BYTES: usize = 39;
const BOT_SUFFIX: &str = "[bot]";

/// A login as GitHub writes one: 1 to 39 letters, digits, `-` or `_` (managed users), then
/// optionally `[bot]`. Anything else is not recorded, so the capture never carries text a reader
/// could mistake for a sentence.
fn recorded_login(login: String) -> Option<String> {
    let name = login.strip_suffix(BOT_SUFFIX).unwrap_or(&login);
    let valid = (1..=MAX_LOGIN_BYTES).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    valid.then_some(login)
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum SourceReviewState {
    Approved,
    ChangesRequested,
    Commented,
    Dismissed,
    Pending,
    #[serde(other)]
    Unknown,
}

#[derive(Deserialize)]
pub(crate) struct IssueEvent {
    id: Option<NonZeroU64>,
    created_at: Option<DateTime<Utc>>,
    event: Option<IssueEventType>,
    dismissed_review: Option<DismissedReview>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum IssueEventType {
    ReviewDismissed,
    #[serde(other)]
    Other,
}

#[derive(Deserialize)]
struct DismissedReview {
    review_id: Option<DismissedReviewId>,
    state: Option<PriorReviewState>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum DismissedReviewId {
    Number(NonZeroU64),
    Decimal(String),
}

impl DismissedReviewId {
    fn number(self) -> Option<NonZeroU64> {
        match self {
            Self::Number(number) => Some(number),
            Self::Decimal(decimal) if decimal.bytes().all(|byte| byte.is_ascii_digit()) => {
                decimal.parse().ok()
            }
            Self::Decimal(_) => None,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum PriorReviewState {
    Approved,
    ChangesRequested,
    Commented,
    #[serde(other)]
    Unknown,
}

pub(crate) fn normalize(
    pull_request: PullRequest,
    review_pages: Collected<PullRequestReview>,
    issue_event_pages: Collected<IssueEvent>,
) -> ApprovalSnapshot {
    let mut reviews_complete = review_pages.complete;
    let mut review_ids = BTreeMap::new();
    let mut reviews = Vec::new();
    for source in review_pages.records {
        let (reviewer_id, reviewer_login) = source.user.map_or((None, None), |user| {
            (user.id, user.login.and_then(recorded_login))
        });
        let commit_sha = source
            .commit_id
            .and_then(|value| CommitSha::try_from(value).ok());
        if let Some(id) = source.id {
            let fact = (
                reviewer_id,
                source.submitted_at,
                source.state,
                commit_sha.clone(),
            );
            if let Some(previous) = review_ids.get(&id) {
                if previous == &fact {
                    continue;
                }
                reviews_complete = false;
            }
            review_ids.insert(id, fact);
        }
        if source.state == Some(SourceReviewState::Pending) {
            reviews_complete &= source.id.is_some() && source.submitted_at.is_none();
            continue;
        }
        let state = match source.state {
            Some(SourceReviewState::Approved) => Some(ReviewState::Approved),
            Some(SourceReviewState::ChangesRequested) => Some(ReviewState::ChangesRequested),
            Some(SourceReviewState::Commented) => Some(ReviewState::Commented),
            Some(SourceReviewState::Dismissed) => Some(ReviewState::Dismissed),
            _ => None,
        };
        reviews.push(Review {
            id: source.id,
            reviewer_id,
            reviewer_login,
            submitted_at: source.submitted_at,
            state,
            commit_sha,
        });
    }

    let mut dismissal_history_complete = issue_event_pages.complete;
    let mut dismissals = Vec::new();
    for event in issue_event_pages.records {
        match event.event {
            Some(IssueEventType::ReviewDismissed) => {
                let (review_id, prior_state) = event
                    .dismissed_review
                    .map(|review| {
                        let prior_state = match review.state {
                            Some(PriorReviewState::Approved) => Some(ReviewDecision::Approved),
                            Some(PriorReviewState::ChangesRequested) => {
                                Some(ReviewDecision::ChangesRequested)
                            }
                            Some(PriorReviewState::Commented) => Some(ReviewDecision::Commented),
                            _ => None,
                        };
                        (
                            review.review_id.and_then(DismissedReviewId::number),
                            prior_state,
                        )
                    })
                    .unwrap_or_default();
                dismissals.push(Dismissal {
                    event_id: event.id,
                    review_id,
                    dismissed_at: event.created_at,
                    prior_state,
                });
            }
            Some(IssueEventType::Other) if event.dismissed_review.is_none() => {}
            _ => dismissal_history_complete = false,
        }
    }

    ApprovalSnapshot {
        author_id: pull_request.user.and_then(|user| user.id),
        merged_at: pull_request
            .merged_at
            .filter(|_| pull_request.merged == Some(true)),
        head_sha: pull_request
            .head
            .and_then(|head| head.sha)
            .and_then(|value| CommitSha::try_from(value).ok()),
        reviews_complete,
        dismissal_history_complete,
        reviews: Some(reviews),
        dismissals: Some(dismissals),
    }
}

/// Check the facts needed to evaluate a merged pull request. Complete facts can
/// still produce an inconclusive outcome when timestamps leave the order unknown.
pub fn has_required_facts(snapshot: &ApprovalSnapshot) -> bool {
    let (Some(author), Some(merge), Some(_), Some(reviews), Some(dismissals)) = (
        snapshot.author_id,
        snapshot.merged_at,
        snapshot.head_sha.as_ref(),
        snapshot.reviews.as_ref(),
        snapshot.dismissals.as_ref(),
    ) else {
        return false;
    };

    let mut reviews_by_id = BTreeMap::new();
    for review in reviews {
        let (Some(id), Some(_), Some(_), Some(_)) = (
            review.id,
            review.reviewer_id,
            review.submitted_at,
            review.state,
        ) else {
            return false;
        };
        if reviews_by_id
            .insert(id, review)
            .is_some_and(|previous| previous != review)
        {
            return false;
        }
    }

    let mut dismissals_by_id = BTreeMap::new();
    let mut dismissals_by_review = BTreeMap::new();
    for dismissal in dismissals {
        let (Some(event_id), Some(review_id), Some(dismissed), Some(_)) = (
            dismissal.event_id,
            dismissal.review_id,
            dismissal.dismissed_at,
            dismissal.prior_state,
        ) else {
            return false;
        };
        let Some(review) = reviews_by_id.get(&review_id) else {
            return false;
        };
        if review.state != Some(ReviewState::Dismissed)
            || Some(dismissed) < review.submitted_at
            || dismissals_by_id
                .insert(event_id, dismissal)
                .is_some_and(|previous| previous != dismissal)
            || dismissals_by_review
                .insert(review_id, dismissal)
                .is_some_and(|previous| previous != dismissal)
        {
            return false;
        }
    }

    reviews_by_id.into_iter().all(|(id, review)| {
        let dismissal = dismissals_by_review.get(&id);
        if review.state == Some(ReviewState::Dismissed) && dismissal.is_none() {
            return false;
        }

        let approval = review.state == Some(ReviewState::Approved)
            || dismissal.is_some_and(|event| event.prior_state == Some(ReviewDecision::Approved));
        let could_apply = review.reviewer_id != Some(author)
            && review.submitted_at <= Some(merge)
            && dismissal.is_none_or(|event| event.dismissed_at >= Some(merge));
        !approval || !could_apply || review.commit_sha.is_some()
    })
}

#[cfg(test)]
mod tests {
    use axum::Json;
    use serde::de::DeserializeOwned;

    use super::*;
    use crate::github_approval::{Outcome, evaluate};

    const MERGED: &str = r#"{
        "user": {"id": 9007199254740993, "login": "sample-author"},
         "merged": true, "merged_at": "2026-12-01T12:00:00Z",
        "head": {"sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
    }"#;
    const APPROVED: &str = r#"[{
        "id": 101, "user": {"id": 9007199254740994, "login": "sample-reviewer"},
        "state": "APPROVED", "commit_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "submitted_at": "2026-12-01T11:00:00Z"
    }]"#;
    const DISMISSED: &str = r#"[{
        "id": 101, "user": {"id": 9007199254740994},
        "state": "DISMISSED", "commit_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "submitted_at": "2026-12-01T11:00:00Z"
    }]"#;

    fn decoded<T: DeserializeOwned>(json: &str) -> T {
        Json::from_bytes(json.as_bytes()).unwrap().0
    }

    fn collected<T: DeserializeOwned>(json: &str, complete: bool) -> Collected<T> {
        Collected {
            records: decoded(json),
            complete,
        }
    }

    fn fixture(reviews: &str, events: &str) -> ApprovalSnapshot {
        normalize(
            decoded(MERGED),
            collected(reviews, true),
            collected(events, true),
        )
    }

    #[test]
    fn maps_post_merge_dismissals_to_their_original_decisions() {
        let reviews = r#"[{
            "id":100,"user":{"id":9},"state":"APPROVED","commit_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","submitted_at":"2026-12-01T10:00:00Z"
        },{
            "id":101,"user":{"id":9},"state":"DISMISSED","commit_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","submitted_at":"2026-12-01T11:00:00Z"
        }]"#;
        for (state, original, expected) in [
            ("commented", ReviewDecision::Commented, Outcome::Passed),
            (
                "changes_requested",
                ReviewDecision::ChangesRequested,
                Outcome::Failed,
            ),
        ] {
            let events = format!(
                r#"[{{"id":202,"event":"review_dismissed","created_at":"2026-12-01T12:30:00Z",
                "dismissed_review":{{"state":"{state}","review_id":101}}}}]"#
            );
            let snapshot = fixture(reviews, &events);
            assert_eq!(
                snapshot.dismissals.as_ref().unwrap()[0].prior_state,
                Some(original)
            );
            assert_eq!(evaluate(&snapshot).outcome, expected);
        }
    }

    #[test]
    fn records_the_reviewers_login_beside_the_account_id_and_never_a_login_that_is_not_one() {
        let snapshot = fixture(APPROVED, "[]");
        let review = &snapshot.reviews.as_ref().unwrap()[0];
        assert_eq!(review.reviewer_login.as_deref(), Some("sample-reviewer"));
        assert_eq!(review.reviewer_id.unwrap().get(), 9_007_199_254_740_994);

        let longest = "a".repeat(MAX_LOGIN_BYTES);
        let longest_bot = format!("{longest}{BOT_SUFFIX}");
        let too_long = "a".repeat(MAX_LOGIN_BYTES + 1);
        let too_long_bot = format!("{too_long}{BOT_SUFFIX}");
        for (login, expected) in [
            ("dependabot[bot]", Some("dependabot[bot]")),
            ("octo_acme", Some("octo_acme")),
            ("a", Some("a")),
            (longest.as_str(), Some(longest.as_str())),
            (longest_bot.as_str(), Some(longest_bot.as_str())),
            ("two words", None),
            ("line\\nbreak", None),
            ("", None),
            ("[bot]", None),
            ("a]b[", None),
            ("[bot]x", None),
            ("a[bot][bot]", None),
            ("a[b]ot", None),
            (too_long.as_str(), None),
            (too_long_bot.as_str(), None),
        ] {
            let reviews = APPROVED.replace("sample-reviewer", login);
            let snapshot = fixture(&reviews, "[]");
            let review = &snapshot.reviews.as_ref().unwrap()[0];
            assert_eq!(review.reviewer_login.as_deref(), expected, "{login:?}");
            assert_eq!(evaluate(&snapshot).outcome, Outcome::Passed, "{login:?}");
        }
        let anonymous = APPROVED.replace(r#", "login": "sample-reviewer""#, "");
        let snapshot = fixture(&anonymous, "[]");
        assert_eq!(snapshot.reviews.as_ref().unwrap()[0].reviewer_login, None);
    }

    #[test]
    fn reconstructs_a_dismissed_approval_from_its_original_state_and_event_time() {
        for (review_id, time, expected) in [
            (r#""101""#, "11:30:00", Outcome::Failed),
            ("101", "12:30:00", Outcome::Passed),
        ] {
            let events = format!(
                r#"[{{"id":202,"event":"review_dismissed","created_at":"2026-12-01T{time}Z",
                "dismissed_review":{{"state":"approved","review_id":{review_id}}}}}]"#
            );
            let snapshot = fixture(DISMISSED, &events);
            let event = &snapshot.dismissals.as_ref().unwrap()[0];
            assert_eq!(event.event_id.unwrap().get(), 202);
            assert_eq!(event.review_id.unwrap().get(), 101);
            assert_eq!(event.prior_state, Some(ReviewDecision::Approved));
            assert_eq!(evaluate(&snapshot).outcome, expected);
        }
    }
}
