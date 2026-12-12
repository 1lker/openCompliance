use std::{collections::BTreeMap, num::NonZeroU64};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

pub const RULE_VERSION: &str = "github.change-approval@1";

/// One merged pull request with submitted review and dismissal-event coverage.
/// Collectors mark coverage complete after exhausting the corresponding pages.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalSnapshot {
    pub author_id: Option<NonZeroU64>,
    pub merged_at: Option<DateTime<Utc>>,
    pub head_sha: Option<CommitSha>,
    #[serde(default)]
    pub reviews_complete: bool,
    #[serde(default)]
    pub dismissal_history_complete: bool,
    pub reviews: Option<Vec<Review>>,
    pub dismissals: Option<Vec<Dismissal>>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Review {
    pub id: Option<NonZeroU64>,
    pub reviewer_id: Option<NonZeroU64>,
    /// The reviewer's GitHub login when the capture was made, for readers. It is a label that can
    /// change: the rule compares `reviewer_id` only, and equality and order ignore the login. A
    /// capture made before it was stored has none, and its stored bytes stay as they were.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewer_login: Option<String>,
    pub submitted_at: Option<DateTime<Utc>>,
    pub state: Option<ReviewState>,
    pub commit_sha: Option<CommitSha>,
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
pub struct CommitSha(String);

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
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewState {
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
pub enum ReviewDecision {
    Approved,
    ChangesRequested,
    Commented,
}

#[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Dismissal {
    pub event_id: Option<NonZeroU64>,
    pub review_id: Option<NonZeroU64>,
    pub dismissed_at: Option<DateTime<Utc>>,
    pub prior_state: Option<ReviewDecision>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Evaluation {
    pub rule_version: &'static str,
    pub outcome: Outcome,
}

pub fn evaluate(snapshot: &ApprovalSnapshot) -> Evaluation {
    Evaluation {
        rule_version: RULE_VERSION,
        outcome: evaluate_detailed(snapshot)
            .map(|detail| detail.outcome)
            .unwrap_or(Outcome::InsufficientEvidence),
    }
}

fn short_sha(sha: &CommitSha) -> &str {
    &sha.as_str()[..7]
}

fn reviewer_label(review: &Review) -> String {
    if let Some(login) = review.reviewer_login.as_deref().filter(|s| !s.is_empty()) {
        login.to_owned()
    } else if let Some(id) = review.reviewer_id {
        format!("reviewer #{id}")
    } else {
        "an independent reviewer".to_owned()
    }
}

/// Plain-English deciding reason for a GitHub change-approval capture, suitable for check
/// descriptions without changing the stored `Record` or `Evaluation` structure.
/// Derives both the passing approver and the deciding failure cause from the same per-reviewer
/// effective-decision evaluation used by [`evaluate`].
pub fn explain(snapshot: &ApprovalSnapshot, number: NonZeroU64) -> String {
    let detailed = evaluate_detailed(snapshot);
    let outcome = detailed
        .as_ref()
        .map(|detail| detail.outcome)
        .unwrap_or(Outcome::InsufficientEvidence);
    let head = snapshot.head_sha.as_ref().map(short_sha);
    match outcome {
        Outcome::Passed => {
            let approver = detailed
                .as_ref()
                .and_then(|detail| detail.passing_approver)
                .map(reviewer_label);
            match (head, approver) {
                (Some(sha), Some(who)) => format!(
                    "Pull request #{number} head commit {sha} was approved before merge by independent reviewer {who}."
                ),
                (Some(sha), None) => format!(
                    "Pull request #{number} head commit {sha} was approved before merge by an independent reviewer."
                ),
                _ => format!(
                    "Pull request #{number} was approved before merge by an independent reviewer."
                ),
            }
        }
        Outcome::InsufficientEvidence => {
            if !snapshot.reviews_complete && !snapshot.dismissal_history_complete {
                format!(
                    "Review history and dismissal history for pull request #{number} could not be read completely."
                )
            } else if !snapshot.reviews_complete {
                format!("Review history for pull request #{number} could not be read completely.")
            } else if !snapshot.dismissal_history_complete {
                format!(
                    "Review dismissal history for pull request #{number} could not be read completely, so approval validity before merge cannot be verified."
                )
            } else {
                format!(
                    "Approval evidence for pull request #{number} is incomplete or ambiguous, so independent pre-merge approval cannot be verified."
                )
            }
        }
        Outcome::Failed => {
            let reviews = snapshot.reviews.as_deref().unwrap_or(&[]);
            let head_label = head.unwrap_or("merged head");
            // 1. An independent reviewer's latest effective pre-merge decision requested changes.
            if let Some(review) = detailed
                .as_ref()
                .and_then(|detail| detail.changes_requested)
            {
                let who = reviewer_label(review);
                return format!(
                    "Pull request #{number} merged commit {head_label} while independent reviewer {who} had requested changes."
                );
            }
            // 2. An independent approval on the merged head commit was dismissed before merge.
            if detailed
                .as_ref()
                .is_some_and(|detail| detail.dismissed_head_approval)
            {
                return format!(
                    "Pull request #{number} had its independent approval dismissed before commit {head_label} was merged."
                );
            }
            // 3. An independent reviewer's latest effective pre-merge decision approved an earlier commit.
            if let Some(review) = detailed
                .as_ref()
                .and_then(|detail| detail.earlier_commit_approval)
                && let Some(commit_sha) = review.commit_sha.as_ref()
            {
                let who = reviewer_label(review);
                let approved_sha = short_sha(commit_sha);
                return format!(
                    "Pull request #{number} merged commit {head_label} without approval of that commit; independent reviewer {who} approved earlier commit {approved_sha}."
                );
            }
            // 4. An independent approval arrived only after merge.
            if reviews.iter().any(|review| {
                review.reviewer_id != snapshot.author_id
                    && review.state == Some(ReviewState::Approved)
                    && review.submitted_at > snapshot.merged_at
            }) {
                return format!(
                    "Pull request #{number} merged commit {head_label} before any independent approval was submitted."
                );
            }
            // 5. Only the pull request author approved.
            if reviews.iter().any(|review| {
                review.reviewer_id == snapshot.author_id
                    && review.state == Some(ReviewState::Approved)
            }) {
                return format!(
                    "Pull request #{number} had only author self-approval; an independent reviewer must approve commit {head_label} before merge."
                );
            }
            format!(
                "Pull request #{number} merged commit {head_label} with no independent approval before merge."
            )
        }
    }
}

struct DetailedEvaluation<'a> {
    outcome: Outcome,
    passing_approver: Option<&'a Review>,
    changes_requested: Option<&'a Review>,
    dismissed_head_approval: bool,
    earlier_commit_approval: Option<&'a Review>,
}

fn newer_review<'a>(current: Option<&'a Review>, candidate: &'a Review) -> Option<&'a Review> {
    match current {
        Some(existing)
            if (existing.submitted_at, existing.id) >= (candidate.submitted_at, candidate.id) =>
        {
            Some(existing)
        }
        _ => Some(candidate),
    }
}

fn evaluate_detailed(snapshot: &ApprovalSnapshot) -> Option<DetailedEvaluation<'_>> {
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

    let mut dismissed_head_approval = false;
    let mut decisions = BTreeMap::<_, BTreeMap<_, DecisionGroup<'_>>>::new();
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

        if reviewer == author || submitted > merge {
            continue;
        }
        if dismissed_at.is_some_and(|dismissed| dismissed < merge) {
            if decision == ReviewDecision::Approved && review.commit_sha.as_ref() == Some(head_sha)
            {
                dismissed_head_approval = true;
            }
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
        if approval && !other_decision {
            group.approved_head_review = newer_review(group.approved_head_review, review);
        }
        if decision == ReviewDecision::ChangesRequested {
            group.changes_requested_review = newer_review(group.changes_requested_review, review);
        }
        if decision == ReviewDecision::Approved
            && review
                .commit_sha
                .as_ref()
                .is_some_and(|commit_sha| commit_sha != head_sha)
        {
            group.earlier_commit_review = newer_review(group.earlier_commit_review, review);
        }
    }

    let mut outcome = Outcome::Failed;
    let mut changes_requested = None;
    let mut earlier_commit_approval = None;
    for history in decisions.values() {
        let mut approval = false;
        let mut other_decision = false;
        let mut certain = false;
        let mut reviewer_approver = None;
        let mut reviewer_changes_requested = None;
        let mut reviewer_earlier_approval = None;
        for group in history.values().rev() {
            approval |= group.approval;
            other_decision |= group.other_decision;
            if reviewer_approver.is_none() {
                reviewer_approver = group.approved_head_review;
            }
            if reviewer_changes_requested.is_none() {
                reviewer_changes_requested = group.changes_requested_review;
            }
            if reviewer_earlier_approval.is_none() {
                reviewer_earlier_approval = group.earlier_commit_review;
            }
            // An uncertain group can be skipped. A certain group rules out older decisions.
            if group.certain {
                certain = true;
                break;
            }
        }
        if approval && certain && !other_decision {
            return Some(DetailedEvaluation {
                outcome: Outcome::Passed,
                passing_approver: reviewer_approver,
                changes_requested: None,
                dismissed_head_approval,
                earlier_commit_approval: None,
            });
        }
        if approval {
            outcome = Outcome::InsufficientEvidence;
        }
        if let Some(review) = reviewer_changes_requested {
            changes_requested = newer_review(changes_requested, review);
        } else if let Some(review) = reviewer_earlier_approval {
            earlier_commit_approval = newer_review(earlier_commit_approval, review);
        }
    }
    Some(DetailedEvaluation {
        outcome,
        passing_approver: None,
        changes_requested,
        dismissed_head_approval,
        earlier_commit_approval,
    })
}

#[derive(Default)]
struct DecisionGroup<'a> {
    approval: bool,
    other_decision: bool,
    certain: bool,
    approved_head_review: Option<&'a Review>,
    changes_requested_review: Option<&'a Review>,
    earlier_commit_review: Option<&'a Review>,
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

    #[test]
    fn explain_states_deciding_reason_for_passed_failed_and_insufficient_snapshots() {
        let pr = |n: u64| NonZeroU64::new(n).unwrap();

        let mut passed = snapshot(vec![review(11, 2, 10)]);
        passed.reviews.as_mut().unwrap()[0].reviewer_login = Some("octocat".to_owned());
        let passed_text = explain(&passed, pr(101));
        assert!(passed_text.contains("aaaaaaa"), "{passed_text}");
        assert!(passed_text.contains("octocat"), "{passed_text}");

        let mut stale_commit = snapshot(vec![review(12, 2, 10)]);
        stale_commit.reviews.as_mut().unwrap()[0].reviewer_login = Some("octocat".to_owned());
        stale_commit.reviews.as_mut().unwrap()[0].commit_sha = sha(OLDER);
        let stale_text = explain(&stale_commit, pr(102));
        assert!(stale_text.contains("aaaaaaa"), "{stale_text}");
        assert!(stale_text.contains("bbbbbbb"), "{stale_text}");
        assert!(stale_text.contains("octocat"), "{stale_text}");

        let mut missing_dismissals = snapshot(vec![review(13, 2, 10)]);
        missing_dismissals.dismissal_history_complete = false;
        missing_dismissals.dismissals = None;
        let insufficient_text = explain(&missing_dismissals, pr(103));
        assert!(
            insufficient_text.contains("dismissal history"),
            "{insufficient_text}"
        );

        let self_only = snapshot(vec![review(14, 1, 10)]);
        let self_text = explain(&self_only, pr(104));
        assert!(self_text.contains("self-approval"), "{self_text}");
    }

    #[test]
    fn explain_uses_effective_per_reviewer_decisions_for_pass_changes_requested_and_dismissals() {
        let pr = |n: u64| NonZeroU64::new(n).unwrap();

        // 1. Passed: Reviewer A approves head at T=10; Reviewer B approves head at T=12 then
        //    requests changes at T=15. The passing approver must be Reviewer A, never Reviewer B.
        let mut rev_a = review(20, 2, 10);
        rev_a.reviewer_login = Some("reviewer-a".to_owned());
        let mut rev_b_approve = review(21, 3, 12);
        rev_b_approve.reviewer_login = Some("reviewer-b".to_owned());
        let mut rev_b_changes = review(22, 3, 15);
        rev_b_changes.reviewer_login = Some("reviewer-b".to_owned());
        rev_b_changes.state = Some(ReviewState::ChangesRequested);
        let passed = snapshot(vec![rev_a, rev_b_approve, rev_b_changes]);
        assert_eq!(evaluate(&passed).outcome, Outcome::Passed);
        let passed_text = explain(&passed, pr(201));
        assert!(passed_text.contains("reviewer-a"), "{passed_text}");
        assert!(!passed_text.contains("reviewer-b"), "{passed_text}");

        // 2. Failed: Reviewer A approves older commit at T=10 then requests changes on head at T=15.
        //    The effective decision is ChangesRequested, not the superseded earlier-commit approval.
        let mut older_app = review(30, 2, 10);
        older_app.reviewer_login = Some("reviewer-a".to_owned());
        older_app.commit_sha = sha(OLDER);
        let mut later_req = review(31, 2, 15);
        later_req.reviewer_login = Some("reviewer-a".to_owned());
        later_req.state = Some(ReviewState::ChangesRequested);
        let failed_changes = snapshot(vec![older_app, later_req]);
        assert_eq!(evaluate(&failed_changes).outcome, Outcome::Failed);
        let changes_text = explain(&failed_changes, pr(202));
        assert!(
            changes_text.contains("requested changes") && changes_text.contains("reviewer-a"),
            "{changes_text}"
        );

        // 3. Failed: Reviewer A approved older commit at T=10, then approved head at T=12 and that
        //    head approval was dismissed at T=15. Must report dismissed head approval.
        let mut older_app2 = review(40, 2, 10);
        older_app2.reviewer_login = Some("reviewer-a".to_owned());
        older_app2.commit_sha = sha(OLDER);
        let mut dismissed_head = review(41, 2, 12);
        dismissed_head.reviewer_login = Some("reviewer-a".to_owned());
        dismissed_head.state = Some(ReviewState::Dismissed);
        let mut failed_dismissed_head = snapshot(vec![older_app2, dismissed_head]);
        failed_dismissed_head.dismissals = Some(vec![Dismissal {
            event_id: id(1),
            review_id: id(41),
            dismissed_at: time(15),
            prior_state: Some(ReviewDecision::Approved),
        }]);
        assert_eq!(evaluate(&failed_dismissed_head).outcome, Outcome::Failed);
        let dismissed_head_text = explain(&failed_dismissed_head, pr(203));
        assert!(
            dismissed_head_text.contains("dismissed"),
            "{dismissed_head_text}"
        );

        // 4. Failed: A dismissed approval on an OLDER (non-head) commit must not be reported as a
        //    dismissed approval of the merged head commit.
        let mut dismissed_old = review(50, 2, 10);
        dismissed_old.reviewer_login = Some("reviewer-a".to_owned());
        dismissed_old.commit_sha = sha(OLDER);
        dismissed_old.state = Some(ReviewState::Dismissed);
        let mut failed_dismissed_old = snapshot(vec![dismissed_old]);
        failed_dismissed_old.dismissals = Some(vec![Dismissal {
            event_id: id(2),
            review_id: id(50),
            dismissed_at: time(15),
            prior_state: Some(ReviewDecision::Approved),
        }]);
        assert_eq!(evaluate(&failed_dismissed_old).outcome, Outcome::Failed);
        let dismissed_old_text = explain(&failed_dismissed_old, pr(204));
        assert!(
            !dismissed_old_text.contains("dismissed"),
            "dismissed non-head approval should not claim head approval was dismissed: {dismissed_old_text}"
        );
    }
}
