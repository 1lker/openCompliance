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
    fn contradicting_a_review_identity_invalidates_an_otherwise_passing_snapshot() {
        let record = snapshot(vec![review(3, 2, 10), review(3, 1, 10), review(5, 2, 12)]);
        assert_eq!(evaluate(&record).outcome, Outcome::InsufficientEvidence);
    }
}
