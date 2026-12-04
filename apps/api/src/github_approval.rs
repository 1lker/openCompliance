use std::{collections::BTreeMap, num::NonZeroU64};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

pub(crate) const RULE_VERSION: &str = "github.change-approval@1";

/// One merged pull request with submitted review and dismissal-event coverage.
/// Collectors mark coverage complete after exhausting the corresponding pages.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ApprovalSnapshot {
    pub(crate) author_id: Option<NonZeroU64>,
    pub(crate) merged_at: Option<DateTime<Utc>>,
    pub(crate) head_sha: Option<CommitSha>,
    #[serde(default)]
    pub(crate) reviews_complete: bool,
    #[serde(default)]
    pub(crate) dismissal_history_complete: bool,
    pub(crate) reviews: Option<Vec<Review>>,
    pub(crate) dismissals: Option<Vec<Dismissal>>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Review {
    pub(crate) id: Option<NonZeroU64>,
    pub(crate) reviewer_id: Option<NonZeroU64>,
    /// The reviewer's GitHub login when the capture was made, for readers. It is a label that can
    /// change: the rule compares `reviewer_id` only, and equality and order ignore the login. A
    /// capture made before it was stored has none, and its stored bytes stay as they were.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reviewer_login: Option<String>,
    pub(crate) submitted_at: Option<DateTime<Utc>>,
    pub(crate) state: Option<ReviewState>,
    pub(crate) commit_sha: Option<CommitSha>,
}

type ReviewFacts<'a> = (
    Option<NonZeroU64>,
    Option<NonZeroU64>,
    Option<DateTime<Utc>>,
    Option<ReviewState>,
    Option<&'a CommitSha>,
);

impl Review {
    fn facts(&self) -> ReviewFacts<'_> {
        (
            self.id,
            self.reviewer_id,
            self.submitted_at,
            self.state,
            self.commit_sha.as_ref(),
        )
    }
}

impl PartialEq for Review {
    fn eq(&self, other: &Self) -> bool {
        self.facts() == other.facts()
    }
}

impl Eq for Review {}

impl PartialOrd for Review {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Review {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.facts().cmp(&other.facts())
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(try_from = "String")]
pub(crate) struct CommitSha(String);

impl TryFrom<String> for CommitSha {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.len() != 40 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("GitHub commit SHA must have 40 hexadecimal digits");
        }
        Ok(Self(value.to_ascii_lowercase()))
    }
}

impl CommitSha {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReviewState {
    Approved,
    ChangesRequested,
    Commented,
    Dismissed,
}

impl ReviewState {
    fn submitted(self) -> Option<ReviewDecision> {
        match self {
            Self::Approved => Some(ReviewDecision::Approved),
            Self::ChangesRequested => Some(ReviewDecision::ChangesRequested),
            Self::Commented => Some(ReviewDecision::Commented),
            Self::Dismissed => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReviewDecision {
    Approved,
    ChangesRequested,
    Commented,
}

#[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Dismissal {
    pub(crate) event_id: Option<NonZeroU64>,
    pub(crate) review_id: Option<NonZeroU64>,
    pub(crate) dismissed_at: Option<DateTime<Utc>>,
    pub(crate) prior_state: Option<ReviewDecision>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Evaluation {
    pub(crate) rule_version: &'static str,
    pub(crate) outcome: Outcome,
}

pub(crate) fn evaluate(snapshot: &ApprovalSnapshot) -> Evaluation {
    Evaluation {
        rule_version: RULE_VERSION,
        outcome: evaluate_history(snapshot).unwrap_or(Outcome::InsufficientEvidence),
    }
}

fn evaluate_history(snapshot: &ApprovalSnapshot) -> Option<Outcome> {
    if !snapshot.reviews_complete || !snapshot.dismissal_history_complete {
        return None;
    }
    let author = snapshot.author_id?;
    let merge = snapshot.merged_at?;
    let head_sha = snapshot.head_sha.as_ref()?;
    let mut reviews = BTreeMap::new();
    for review in snapshot.reviews.as_ref()? {
        if reviews
            .insert(review.id?, review)
            .is_some_and(|previous| previous != review)
        {
            return None;
        }
    }

    let mut events = BTreeMap::new();
    let mut dismissals = BTreeMap::new();
    for dismissal in snapshot.dismissals.as_ref()? {
        let review_id = dismissal.review_id?;
        reviews.get(&review_id)?;
        if events
            .insert(dismissal.event_id?, dismissal)
            .is_some_and(|previous| previous != dismissal)
            || dismissals
                .insert(review_id, dismissal)
                .is_some_and(|previous| previous != dismissal)
        {
            return None;
        }
    }

    let mut decisions = BTreeMap::<_, BTreeMap<_, DecisionGroup>>::new();
    for (review_id, review) in reviews {
        let reviewer = review.reviewer_id?;
        let submitted = review.submitted_at?;
        let (decision, dismissed_at) = match (review.state?, dismissals.get(&review_id)) {
            (ReviewState::Dismissed, Some(dismissal)) => {
                let dismissed_at = dismissal.dismissed_at?;
                if dismissed_at < submitted {
                    return None;
                }
                (dismissal.prior_state?, Some(dismissed_at))
            }
            (state, None) => (state.submitted()?, None),
            _ => return None,
        };

        if reviewer == author
            || submitted > merge
            || dismissed_at.is_some_and(|dismissed| dismissed < merge)
        {
            continue;
        }

        let (approval, other_decision) = match decision {
            ReviewDecision::Approved => match review.commit_sha.as_ref() {
                Some(commit_sha) => (commit_sha == head_sha, commit_sha != head_sha),
                None if submitted < merge => return None,
                // At the merge timestamp, both order and applicability are unknown.
                None => (true, true),
            },
            ReviewDecision::ChangesRequested => (false, true),
            _ => continue,
        };

        let group = decisions
            .entry(reviewer)
            .or_default()
            .entry(submitted)
            .or_default();
        group.approval |= approval;
        group.other_decision |= other_decision;
        group.certain |= submitted < merge && dismissed_at != Some(merge);
    }

    let mut outcome = Outcome::Failed;
    for history in decisions.values() {
        let mut approval = false;
        let mut other_decision = false;
        let mut certain = false;
        for group in history.values().rev() {
            approval |= group.approval;
            other_decision |= group.other_decision;
            // An uncertain group can be skipped. A certain group rules out older decisions.
            if group.certain {
                certain = true;
                break;
            }
        }
        if approval && certain && !other_decision {
            return Some(Outcome::Passed);
        }
        if approval {
            outcome = Outcome::InsufficientEvidence;
        }
    }
    Some(outcome)
}

#[derive(Default)]
struct DecisionGroup {
    approval: bool,
    other_decision: bool,
    certain: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const OLDER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn sha(value: &str) -> Option<CommitSha> {
        Some(CommitSha::try_from(value.to_owned()).unwrap())
    }

    fn id(value: u64) -> Option<NonZeroU64> {
        NonZeroU64::new(value)
    }

    fn time(second: i64) -> Option<DateTime<Utc>> {
        DateTime::from_timestamp(1_764_000_000 + second, 0)
    }

    fn review(review_id: u64, reviewer_id: u64, submitted: i64) -> Review {
        Review {
            id: id(review_id),
            reviewer_id: id(reviewer_id),
            reviewer_login: None,
            submitted_at: time(submitted),
            state: Some(ReviewState::Approved),
            commit_sha: sha(HEAD),
        }
    }

    fn snapshot(reviews: Vec<Review>) -> ApprovalSnapshot {
        ApprovalSnapshot {
            author_id: id(1),
            merged_at: time(20),
            head_sha: sha(HEAD),
            reviews_complete: true,
            dismissal_history_complete: true,
            reviews: Some(reviews),
            dismissals: Some(vec![]),
        }
    }

    #[test]
    fn passes_an_independent_approval_strictly_before_merge() {
        assert_eq!(
            evaluate(&snapshot(vec![review(3, 2, 10)])),
            Evaluation {
                rule_version: "github.change-approval@1",
                outcome: Outcome::Passed,
            },
        );
    }

    fn dismissed_approval(dismissed: i64) -> ApprovalSnapshot {
        let mut approval = review(3, 2, 10);
        approval.state = Some(ReviewState::Dismissed);
        let mut record = snapshot(vec![approval]);
        record.dismissals = Some(vec![Dismissal {
            event_id: id(4),
            review_id: id(3),
            dismissed_at: time(dismissed),
            prior_state: Some(ReviewDecision::Approved),
        }]);
        record
    }

    #[test]
    fn evaluates_dismissal_relative_to_submission_and_merge() {
        for (dismissed, expected) in [
            (5, Outcome::InsufficientEvidence),
            (10, Outcome::Failed),
            (15, Outcome::Failed),
            (20, Outcome::InsufficientEvidence),
            (25, Outcome::Passed),
        ] {
            assert_eq!(evaluate(&dismissed_approval(dismissed)).outcome, expected);
        }
    }

    #[test]
    fn fails_with_complete_evidence_and_no_qualifying_approval() {
        let mut non_approval = review(4, 2, 10);
        non_approval.state = Some(ReviewState::Commented);
        for reviews in [
            vec![],
            vec![review(3, 1, 10)],
            vec![review(3, 2, 25)],
            vec![non_approval],
        ] {
            assert_eq!(evaluate(&snapshot(reviews)).outcome, Outcome::Failed);
        }
    }

    fn same_reviewer_state(id: u64, submitted: i64, state: ReviewState) -> Review {
        Review {
            state: Some(state),
            ..review(id, 2, submitted)
        }
    }

    #[test]
    fn latest_effective_decision_changes_only_for_the_same_reviewer() {
        let approval = || review(3, 2, 10);
        let comment = || same_reviewer_state(4, 11, ReviewState::Commented);
        let changes = || same_reviewer_state(5, 12, ReviewState::ChangesRequested);
        for (reviews, expected) in [
            (vec![approval(), comment()], Outcome::Passed),
            (vec![approval(), changes(), comment()], Outcome::Failed),
            (
                vec![approval(), changes(), review(6, 2, 15)],
                Outcome::Passed,
            ),
            (
                vec![approval(), changes(), review(6, 6, 15)],
                Outcome::Passed,
            ),
            (
                vec![
                    approval(),
                    same_reviewer_state(5, 25, ReviewState::ChangesRequested),
                ],
                Outcome::Passed,
            ),
        ] {
            assert_eq!(evaluate(&snapshot(reviews)).outcome, expected);
        }
    }

    #[test]
    fn approving_the_final_head_requires_a_matching_premerge_sha() {
        let mut outdated = review(4, 2, 12);
        outdated.commit_sha = sha(OLDER);
        assert_eq!(
            evaluate(&snapshot(vec![review(3, 2, 10), outdated])).outcome,
            Outcome::Failed
        );

        let mut outdated = review(3, 2, 10);
        outdated.commit_sha = sha(OLDER);
        let mut matching = review(4, 2, 12);
        matching.commit_sha = sha(&HEAD.to_ascii_uppercase());
        assert_eq!(
            evaluate(&snapshot(vec![outdated, matching])).outcome,
            Outcome::Passed
        );
    }

    #[test]
    fn missing_final_head_or_premerge_approval_sha_is_inconclusive() {
        let mut no_head = snapshot(vec![review(3, 2, 10)]);
        no_head.head_sha = None;
        assert_eq!(evaluate(&no_head).outcome, Outcome::InsufficientEvidence);

        let mut no_commit = snapshot(vec![review(3, 2, 10)]);
        no_commit.reviews.as_mut().unwrap()[0].commit_sha = None;
        assert_eq!(evaluate(&no_commit).outcome, Outcome::InsufficientEvidence);
    }

    #[test]
    fn a_final_head_approval_tied_with_merge_requires_earlier_proof() {
        for (reviews, expected) in [
            (vec![review(3, 2, 20)], Outcome::InsufficientEvidence),
            (vec![review(3, 2, 10), review(4, 2, 20)], Outcome::Passed),
            (vec![review(3, 2, 25)], Outcome::Failed),
            (vec![review(3, 2, 10), review(4, 2, 25)], Outcome::Passed),
        ] {
            assert_eq!(evaluate(&snapshot(reviews)).outcome, expected);
        }
    }

    #[test]
    fn an_outdated_approval_tied_with_merge_does_not_prove_precedence() {
        let mut outdated = review(4, 2, 20);
        outdated.commit_sha = sha(OLDER);
        assert_eq!(
            evaluate(&snapshot(vec![review(3, 2, 10), outdated])).outcome,
            Outcome::InsufficientEvidence
        );
    }

    #[test]
    fn a_reviewers_login_is_a_label_the_rule_never_compares() {
        let named = |login: &str, reviewer_id| Review {
            reviewer_login: Some(login.to_owned()),
            ..review(3, reviewer_id, 10)
        };
        assert_eq!(named("octocat", 2), named("hubot", 2));
        assert_eq!(
            named("octocat", 2).cmp(&named("hubot", 2)),
            std::cmp::Ordering::Equal
        );
        // The same review seen under two logins is one review, not a conflicting duplicate.
        assert_eq!(
            evaluate(&snapshot(vec![named("octocat", 2), named("hubot", 2)])).outcome,
            Outcome::Passed
        );
        // Who may approve follows the account ID: the author's own review does not count under
        // any login, and another account's does under any login.
        assert_eq!(
            evaluate(&snapshot(vec![named("someone-else", 1)])).outcome,
            Outcome::Failed
        );
        assert_eq!(
            evaluate(&snapshot(vec![named("sample-author", 2)])).outcome,
            Outcome::Passed
        );
    }

    #[test]
    fn a_review_without_a_login_serializes_as_it_did_before_logins_were_stored() {
        let stored = serde_json::json!({
            "id": 3, "reviewerId": 2, "submittedAt": "2025-11-24T16:00:10Z",
            "state": "approved", "commitSha": HEAD,
        });
        let review: Review = serde_json::from_value(stored.clone()).unwrap();
        assert_eq!(review.reviewer_login, None);
        assert_eq!(serde_json::to_value(&review).unwrap(), stored);

        let named = Review {
            reviewer_login: Some("octocat".to_owned()),
            ..review
        };
        assert_eq!(
            serde_json::to_value(&named).unwrap()["reviewerLogin"],
            "octocat"
        );
    }

    #[test]
    fn an_approval_tied_with_merge_and_missing_the_sha_is_inconclusive() {
        let tied = || Review {
            commit_sha: None,
            ..review(4, 2, 20)
        };
        assert_eq!(
            evaluate(&snapshot(vec![tied()])).outcome,
            Outcome::InsufficientEvidence
        );
        assert_eq!(
            evaluate(&snapshot(vec![review(3, 2, 10), tied()])).outcome,
            Outcome::InsufficientEvidence
        );
        assert_eq!(
            evaluate(&snapshot(vec![review(3, 6, 10), tied()])).outcome,
            Outcome::Passed
        );
    }

    #[test]
    fn a_dismissed_changes_request_affects_only_the_time_it_was_effective() {
        for (dismissed_at, expected) in [
            (15, Outcome::Passed),
            (20, Outcome::InsufficientEvidence),
            (25, Outcome::Failed),
        ] {
            let mut record = snapshot(vec![
                review(3, 2, 10),
                same_reviewer_state(4, 12, ReviewState::Dismissed),
            ]);
            record.dismissals = Some(vec![Dismissal {
                event_id: id(5),
                review_id: id(4),
                dismissed_at: time(dismissed_at),
                prior_state: Some(ReviewDecision::ChangesRequested),
            }]);
            assert_eq!(evaluate(&record).outcome, expected);
        }
    }

    #[test]
    fn an_unresolved_tie_cannot_establish_a_pass() {
        for submitted in [10, 20] {
            let mut record = snapshot(vec![
                review(3, 2, 10),
                same_reviewer_state(4, submitted, ReviewState::ChangesRequested),
            ]);
            assert_eq!(evaluate(&record).outcome, Outcome::InsufficientEvidence);
            record.reviews.as_mut().unwrap().reverse();
            assert_eq!(evaluate(&record).outcome, Outcome::InsufficientEvidence);
        }
    }

    #[test]
    fn a_dismissed_comment_remains_neutral() {
        let mut record = dismissed_approval(25);
        record.dismissals.as_mut().unwrap()[0].prior_state = Some(ReviewDecision::Commented);
        assert_eq!(evaluate(&record).outcome, Outcome::Failed);
    }

    #[test]
    fn another_clear_approval_resolves_an_ambiguous_dismissal() {
        let mut record = dismissed_approval(20);
        let reviews = record.reviews.as_mut().unwrap();
        reviews.push(review(5, 6, 15));
        reviews.push(review(5, 6, 15));
        assert_eq!(evaluate(&record).outcome, Outcome::Passed);
        record.reviews.as_mut().unwrap().reverse();
        assert_eq!(evaluate(&record).outcome, Outcome::Passed);
    }

    #[test]
    fn missing_coverage_or_required_review_fields_are_inconclusive() {
        let remove_fields: [fn(&mut ApprovalSnapshot); 10] = [
            |record| record.reviews_complete = false,
            |record| record.dismissal_history_complete = false,
            |record| record.author_id = None,
            |record| record.merged_at = None,
            |record| record.reviews = None,
            |record| record.dismissals = None,
            |record| record.reviews.as_mut().unwrap()[0].id = None,
            |record| record.reviews.as_mut().unwrap()[0].reviewer_id = None,
            |record| record.reviews.as_mut().unwrap()[0].submitted_at = None,
            |record| record.reviews.as_mut().unwrap()[0].state = None,
        ];
        for remove in remove_fields {
            let mut record = snapshot(vec![review(3, 2, 10)]);
            remove(&mut record);
            assert_eq!(evaluate(&record).outcome, Outcome::InsufficientEvidence);
        }
    }

    #[test]
    fn missing_dismissal_details_are_inconclusive() {
        let remove_fields: [fn(&mut ApprovalSnapshot); 5] = [
            |record| record.dismissals.as_mut().unwrap().clear(),
            |record| record.dismissals.as_mut().unwrap()[0].event_id = None,
            |record| record.dismissals.as_mut().unwrap()[0].review_id = None,
            |record| record.dismissals.as_mut().unwrap()[0].dismissed_at = None,
            |record| record.dismissals.as_mut().unwrap()[0].prior_state = None,
        ];
        for remove in remove_fields {
            let mut record = dismissed_approval(25);
            remove(&mut record);
            assert_eq!(evaluate(&record).outcome, Outcome::InsufficientEvidence);
        }
    }

    #[test]
    fn contradicting_a_review_identity_invalidates_an_otherwise_passing_snapshot() {
        let record = snapshot(vec![review(3, 2, 10), review(3, 1, 10), review(5, 2, 12)]);
        assert_eq!(evaluate(&record).outcome, Outcome::InsufficientEvidence);
    }

    #[test]
    fn contradicting_a_dismissal_identity_or_its_review_is_inconclusive() {
        let mutate: [fn(&mut ApprovalSnapshot); 3] = [
            |record| record.dismissals.as_mut().unwrap()[0].review_id = id(7),
            |record| record.reviews.as_mut().unwrap()[0].state = Some(ReviewState::Approved),
            |record| {
                record.dismissals.as_mut().unwrap().push(Dismissal {
                    event_id: id(4),
                    review_id: id(3),
                    dismissed_at: time(15),
                    prior_state: Some(ReviewDecision::Approved),
                })
            },
        ];
        for change in mutate {
            let mut record = dismissed_approval(25);
            change(&mut record);
            assert_eq!(evaluate(&record).outcome, Outcome::InsufficientEvidence);
        }
    }
}
