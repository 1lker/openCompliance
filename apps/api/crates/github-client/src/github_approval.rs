use std::{collections::BTreeMap, num::NonZeroU64};

use chrono::{DateTime, Days, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// The version that judges every capture made now: it also reads emergency changes.
pub const RULE_VERSION: &str = "github.change-approval@2";
/// The version that judged captures made before emergency changes were read. A stored capture
/// without [`ApprovalSnapshot::emergency`] is still judged by it.
pub const RULE_VERSION_V1: &str = "github.change-approval@1";
/// Every version stored evidence can carry.
pub const KNOWN_VERSIONS: [&str; 2] = [RULE_VERSION, RULE_VERSION_V1];

/// One merged pull request with submitted review and dismissal-event coverage.
/// Collectors mark coverage complete after exhausting the corresponding pages.
#[derive(Clone, Debug, Deserialize, Serialize)]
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
    /// The pull request's labels as GitHub reported them. Kept only while the operator names an
    /// emergency change label, because no other rule reads them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub labels: Option<Vec<String>>,
    /// What decides whether an unapproved merge was an emergency change approved afterwards.
    /// Absent in captures judged by [`RULE_VERSION_V1`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emergency: Option<EmergencyReview>,
}

/// The operator's emergency change settings as they stood for one capture, and the approval
/// recorded in Open Compliance after the merge.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EmergencyReview {
    /// The pull request label that marks an emergency change.
    pub label: Option<String>,
    /// Whole days after the merge in which the approval must be recorded.
    pub approval_days: Option<u16>,
    /// Whether the approval deadline had passed when the capture was judged.
    pub past_deadline: bool,
    pub approval: Option<RetrospectiveApproval>,
    /// How many times the pull request came back to what this capture holds after a capture that
    /// held something else, so the latest capture is always a record of its own.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub returned: u32,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde passes a reference
fn is_zero(value: &u32) -> bool {
    *value == 0
}

/// An approval given after an emergency merge, stamped with the server's time.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RetrospectiveApproval {
    /// The approver's GitHub account, read from GitHub when the approval was recorded.
    pub approver_id: NonZeroU64,
    pub approver_login: String,
    pub approved_at: DateTime<Utc>,
    pub reason: String,
    /// The workspace member who recorded it.
    pub recorded_by_member_id: String,
    /// The recorder's display name when the capture was judged, never their email address. Like the three fields' absence in
    /// older captures, it changes no result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_by_name: Option<String>,
    /// Whether the GitHub account linked to the recorder is the pull request's author.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recorded_by_author: bool,
    /// Where the approver gave the approval, as the recorder stated it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_url: Option<String>,
}

/// How evidence names the member who recorded an approval: the member ID stays when an erasure
/// removes the name from the profile.
fn recorder_label(name: Option<&str>, member_id: &str) -> String {
    match name {
        Some(name) => format!("{name} (member {member_id})"),
        None => format!("member {member_id}"),
    }
}

impl RetrospectiveApproval {
    /// Who gave the approval, who recorded it, and what that rests on.
    fn explain(&self) -> String {
        let recorder = recorder_label(
            self.recorded_by_name.as_deref(),
            &self.recorded_by_member_id,
        );
        let author = if self.recorded_by_author {
            ", whose linked GitHub account opened the pull request"
        } else {
            ""
        };
        let place = self
            .approval_url
            .as_deref()
            .map(|url| format!(" Approval given at {url}."))
            .unwrap_or_default();
        format!(
            "approval by {}, recorded by {recorder}{author}.{place}",
            self.approver_login
        )
    }
}

/// How the emergency change settings judge a merge no independent reviewer approved in time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmergencyState {
    /// The label is set and the pull request does not carry it, or neither setting is set.
    NotEmergency,
    LabelsUnread,
    /// Only the approval days are set, so nothing says which changes are emergencies.
    LabelUnset,
    /// The pull request carries the label, and no deadline can be told.
    DaysUnset,
    /// Inside its days, without an independent approval.
    Awaiting,
    Approved,
    PastDeadline,
}

impl EmergencyState {
    fn outcome(self) -> Outcome {
        match self {
            Self::Approved => Outcome::Passed,
            Self::NotEmergency | Self::PastDeadline => Outcome::Failed,
            Self::LabelsUnread | Self::LabelUnset | Self::DaysUnset | Self::Awaiting => {
                Outcome::InsufficientEvidence
            }
        }
    }

    /// Whether a later run can still judge the pull request differently, so it is read again.
    pub fn is_open(self) -> bool {
        matches!(self, Self::LabelsUnread | Self::DaysUnset | Self::Awaiting)
    }
}

impl EmergencyReview {
    /// The last moment an approval counts.
    pub fn deadline(&self, merged_at: DateTime<Utc>) -> Option<DateTime<Utc>> {
        merged_at.checked_add_days(Days::new(self.approval_days?.into()))
    }
}

/// The emergency state of a merge that failed for want of an approval. A merge over a reviewer's
/// requested changes is never an emergency change waiting for approval: it stays failed.
pub fn emergency_state(snapshot: &ApprovalSnapshot) -> Option<EmergencyState> {
    let detail = evaluate_detailed(snapshot)?;
    if detail.outcome != Outcome::Failed || detail.changes_requested.is_some() {
        return None;
    }
    let emergency = snapshot.emergency.as_ref()?;
    let Some(label) = emergency.label.as_deref() else {
        return Some(if emergency.approval_days.is_some() {
            EmergencyState::LabelUnset
        } else {
            EmergencyState::NotEmergency
        });
    };
    let Some(labels) = snapshot.labels.as_ref() else {
        return Some(EmergencyState::LabelsUnread);
    };
    if !labels
        .iter()
        .any(|carried| carried.trim().eq_ignore_ascii_case(label.trim()))
    {
        return Some(EmergencyState::NotEmergency);
    }
    let merged_at = snapshot.merged_at?;
    let Some(deadline) = emergency.deadline(merged_at) else {
        return Some(EmergencyState::DaysUnset);
    };
    let approved = emergency.approval.as_ref().is_some_and(|approval| {
        Some(approval.approver_id) != snapshot.author_id
            && approval.approved_at >= merged_at
            && approval.approved_at <= deadline
    });
    Some(if approved {
        EmergencyState::Approved
    } else if emergency.past_deadline {
        EmergencyState::PastDeadline
    } else {
        EmergencyState::Awaiting
    })
}

#[derive(Clone, Debug, Deserialize, Serialize)]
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

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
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
        rule_version: if snapshot.emergency.is_some() {
            RULE_VERSION
        } else {
            RULE_VERSION_V1
        },
        outcome: emergency_state(snapshot).map_or_else(
            || {
                evaluate_detailed(snapshot)
                    .map_or(Outcome::InsufficientEvidence, |detail| detail.outcome)
            },
            EmergencyState::outcome,
        ),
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

/// The deciding reason of a merge the emergency change settings judged. `None` when they did not:
/// the reviews alone then explain the result.
fn explain_emergency(snapshot: &ApprovalSnapshot, number: NonZeroU64) -> Option<String> {
    let emergency = snapshot.emergency.as_ref()?;
    let deadline = snapshot
        .merged_at
        .and_then(|merged_at| emergency.deadline(merged_at))
        .map(|at| at.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_default();
    Some(match emergency_state(snapshot)? {
        EmergencyState::NotEmergency => return None,
        EmergencyState::LabelsUnread => format!(
            "Pull request #{number} merged without independent approval, and its labels could not be read, so whether it was an emergency change is unknown."
        ),
        EmergencyState::LabelUnset => format!(
            "Pull request #{number} merged without independent approval, and no emergency change label is set to tell whether it was an emergency change."
        ),
        EmergencyState::DaysUnset => format!(
            "Pull request #{number} is an emergency change merged without independent approval, and the retrospective approval window is not set."
        ),
        EmergencyState::Awaiting => format!(
            "Pull request #{number} is an emergency change merged without independent approval. It awaits an independent approval recorded by {deadline}."
        ),
        EmergencyState::Approved => format!(
            "Pull request #{number} is an emergency change approved after the merge, before {deadline}: {}",
            emergency.approval.as_ref()?.explain()
        ),
        EmergencyState::PastDeadline => format!(
            "Pull request #{number} is an emergency change without an independent approval recorded by {deadline}."
        ),
    })
}

/// Plain-English deciding reason for a GitHub change-approval capture, suitable for check
/// descriptions without changing the stored `Record` or `Evaluation` structure.
/// Derives both the passing approver and the deciding failure cause from the same per-reviewer
/// effective-decision evaluation used by [`evaluate`].
pub fn explain(snapshot: &ApprovalSnapshot, number: NonZeroU64) -> String {
    if let Some(reason) = explain_emergency(snapshot, number) {
        return reason;
    }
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
