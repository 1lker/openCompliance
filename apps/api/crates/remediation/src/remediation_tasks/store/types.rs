use chrono::{Days, NaiveDate};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use open_compliance_core::workspace_periods::WorkspacePeriods;

pub use crate::checks::REMEDIATION_OWNERS;

/// Tasks per page; matches the GitHub remediation history page.
pub(super) const PAGE_SIZE: usize = 20;

pub(crate) enum Error {
    NotFound,
    /// The member's contribution reaches only their own tasks, and another member owns this one.
    NotAssigned,
    NotEligible,
    InvalidOwner,
    SeverityRequired,
    DueDateFixed,
    SeverityFixed,
    InvalidDueDate,
    DueReasonRequired,
    Conflict,
    /// Verification asked of a task whose fix is not recorded yet.
    NotFixed,
    /// A decision on a fix that does not say which one was read.
    FixVersionRequired,
    /// A decision on a fix that was replaced after it was read.
    FixChanged,
    /// The task has another owner than the one the request says it was read with.
    OwnerChanged,
    /// A fix recorded by a member who is not the task's assignee: only the assignee records one.
    NotAssignee,
    /// A new owner asked for a task whose fix is recorded: it waits for verification instead.
    FixRecorded,
    /// Verification asked of the member who recorded the fix while another member holds program
    /// management and verifies it.
    SelfVerification,
    /// Closing a connector task without proof while its connector is still connected.
    ConnectorConnected,
    InputStorage(sqlx::Error),
    Storage(sqlx::Error),
}

impl From<sqlx::Error> for Error {
    fn from(error: sqlx::Error) -> Self {
        Self::Storage(error)
    }
}

/// The record a task is opened from. Other modules open tasks for their own findings by adding
/// a kind here (and to the `remediation_tasks_source` constraint) and calling [`open`].
#[derive(Clone, Copy, Deserialize, PartialEq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum SourceKind {
    /// A failed GitHub scheduled check; assigned through the GitHub remediation routes.
    GithubScheduledCheck,
    /// A failed connector check; the task belongs to its rule and target.
    ConnectorCheck,
    /// A check an auditor recorded "exception noted" on.
    ReviewDisposition,
    /// A tester's external finding.
    ExternalFinding,
    /// A finding recorded in a vendor review.
    VendorFinding,
    /// A control review that found the control needs work.
    ControlReview,
    /// A nonconformity and corrective action (ISO/IEC 27001 clause 10.2).
    Nonconformity,
    /// An affected system of an accepted erasure, rectification, or restriction data subject request.
    DataSubjectRequest,
}

/// Prefix of `remediation_tasks.source_id` for PR-scoped `github.change-approval` tasks
/// (both newly opened and migrated from `github_scheduled_check` by migration 0217).
pub(crate) const RETROSPECTIVE_GITHUB_CHANGE_APPROVAL_PREFIX: &str =
    r#"["github", "github.change-approval", "#;

impl SourceKind {
    /// The kind a new task is stored with. A failed GitHub check used to have a kind of its own and is
    /// a connector check now: a client that still sends the old name means the same check.
    pub(crate) fn for_new_task(self) -> Self {
        match self {
            Self::GithubScheduledCheck => Self::ConnectorCheck,
            kind => kind,
        }
    }

    /// How a task of this source closes: automated sources by a later complete passing run,
    /// findings and noted exceptions by a recorded fix with evidence, vendor findings and data
    /// subject request system tasks by either a recorded fix with evidence or an operator's
    /// decision with a note, control reviews by an operator's decision with a note, and
    /// nonconformities by an independent effectiveness review.
    pub(super) fn closed_by(self) -> ClosedBy {
        match self {
            Self::GithubScheduledCheck | Self::ConnectorCheck => ClosedBy::Run,
            Self::ReviewDisposition | Self::ExternalFinding => ClosedBy::Evidence,
            Self::VendorFinding | Self::ControlReview | Self::DataSubjectRequest => {
                ClosedBy::Decision
            }
            Self::Nonconformity => ClosedBy::EffectivenessReview,
        }
    }

    /// True when this task is a PR-scoped `github.change-approval` failure: a PR merged without
    /// approval is a past event, so the task closes by a fix document plus independent
    /// verification, by a recorded decision with a note, or by a later complete passing capture
    /// of the same PR.
    pub(crate) fn is_retrospective_connector_check(self, source_id: &str) -> bool {
        self == Self::ConnectorCheck
            && source_id.starts_with(RETROSPECTIVE_GITHUB_CHANGE_APPROVAL_PREFIX)
    }

    /// Whether an assignee may upload and record a fix document for program management to verify
    /// or send back.
    pub(crate) const fn supports_fix_document(self) -> bool {
        matches!(
            self,
            Self::ReviewDisposition
                | Self::ExternalFinding
                | Self::VendorFinding
                | Self::DataSubjectRequest
        )
    }

    /// Whether this specific task supports recording and verifying a fix document.
    pub(crate) fn supports_fix_document_for(self, source_id: &str) -> bool {
        self.supports_fix_document() || self.is_retrospective_connector_check(source_id)
    }

    /// Whether a task of this source may be closed as not relevant: only sources that close by a
    /// decision and are not a check, so a failing check never stops failing by that closure. A
    /// control review is not one: its needs-work outcome clears by the work or a new review.
    pub(crate) const fn may_be_not_relevant(self) -> bool {
        matches!(self, Self::VendorFinding | Self::DataSubjectRequest)
    }

    /// Whether this specific task supports closing by a recorded operator decision with a note
    /// regardless of connector connection state.
    pub(crate) fn supports_decision_close_for(self, source_id: &str) -> bool {
        self.closed_by() == ClosedBy::Decision || self.is_retrospective_connector_check(source_id)
    }
}

/// How urgent a fix is, on the CVSS qualitative scale. The operator chooses it when opening a
/// task; it sets the default due date and is fixed with the task.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl Severity {
    pub(super) const ALL: [Self; 4] = [Self::Critical, Self::High, Self::Medium, Self::Low];

    /// Days after discovery a source of this severity is due in a workspace with `periods`.
    pub fn due_days(self, periods: &WorkspacePeriods) -> i32 {
        match self {
            Self::Critical => periods.critical_days,
            Self::High => periods.high_days,
            Self::Medium => periods.medium_days,
            Self::Low => periods.low_days,
        }
    }

    /// The default due date of a source discovered on `discovered`, or `None` on calendar overflow.
    pub fn default_due_on_date(
        self,
        discovered: NaiveDate,
        periods: &WorkspacePeriods,
    ) -> Option<NaiveDate> {
        discovered.checked_add_days(Days::new(self.due_days(periods).unsigned_abs().into()))
    }

    /// The default due date of a source discovered on `discovered`.
    pub(super) fn default_due_on(
        self,
        discovered: NaiveDate,
        periods: &WorkspacePeriods,
    ) -> Result<NaiveDate, Error> {
        self.default_due_on_date(discovered, periods)
            .ok_or(Error::InvalidDueDate)
    }
}

pub(crate) struct Opening {
    pub(crate) request_id: String,
    pub(crate) source_kind: SourceKind,
    /// The failed check, the check with the noted exception, or the finding.
    pub(crate) source_id: String,
    pub(crate) owner_member_id: String,
    pub(crate) severity: Option<Severity>,
    /// The chosen due date; the severity's default when absent.
    pub(crate) due_on: Option<NaiveDate>,
    /// Why the chosen due date differs from the default.
    pub(crate) due_reason: Option<String>,
    /// The open task's owner as the member read it, empty for none; `None` skips the comparison.
    pub(crate) expected_owner_member_id: Option<String>,
    /// Opened by the job that follows failing tests, for the test's owner: it never takes an
    /// open task over from the owner someone assigned.
    pub(crate) automatic: bool,
}

/// The default due date of each severity for one source, from the day it was discovered.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DueDateDefaults {
    /// UTC day the source was discovered: the failing run, the finding's first report, or the
    /// day the disposition was recorded.
    pub(super) discovered_on: NaiveDate,
    /// Today in UTC by the server clock; a task cannot start with a due date before it.
    pub(super) today: NaiveDate,
    /// One default per severity, most severe first.
    pub(super) defaults: Vec<SeverityDueDate>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SeverityDueDate {
    pub(super) severity: Severity,
    pub(super) due_on: NaiveDate,
}

#[derive(Clone, Copy)]
pub(crate) enum Filter<'a> {
    All,
    /// Tasks of a check's subject, of the check itself, or of a disposition on it.
    Check(&'a str),
    Source(SourceKind, &'a str),
}

/// Optional status filter on `GET /api/remediations`.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RemediationListStatus {
    /// Open or awaiting fix verification (`open` / `fixed`).
    Open,
    /// Verified or closed without proof (`verified` / `closed_without_proof`).
    Closed,
}

#[derive(Deserialize, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub(crate) enum RemediationTaskStatus {
    Open,
    /// The assignee recorded the fix with its document; a member with program management has not
    /// verified it yet, so the task is still open.
    Fixed,
    Verified,
    /// Closed by program management with a written reason while the task's connector was
    /// disconnected and could not produce proof.
    ClosedWithoutProof,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum FindingRemediationStatus {
    Open,
    Fixed,
    Verified,
}

#[derive(Clone, Copy, PartialEq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub(crate) enum ClosedBy {
    /// A later complete passing run of the same subject.
    Run,
    /// The assignee recorded the fix with an evidence document, and a member with program
    /// management verified it.
    Evidence,
    /// An operator recorded the decision to close with a note.
    Decision,
    /// Program management closed it as not relevant, with the note as its justification.
    NotRelevant,
    /// An independent reviewer recorded an effective review on the nonconformity.
    EffectivenessReview,
    /// Program management closed a disconnected connector's task with a written reason and no
    /// passing proof run.
    WithoutProof,
}
