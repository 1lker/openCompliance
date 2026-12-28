use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::ToSchema;

use super::{
    HistoryKind,
    types::{ClosedBy, FindingRemediationStatus, RemediationTaskStatus, Severity, SourceKind},
};
use crate::{
    checks::SelfReportedSource,
    evidence_documents::NamesDocuments,
    people::{NamesPeople, PersonRef},
};

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RemediationTask {
    pub(super) id: String,
    source_kind: SourceKind,
    /// The record the task was opened from: a check or a finding.
    source_id: String,
    /// The check to open for this task, when the source is a check.
    check_id: Option<String>,
    pub(super) title: String,
    target_name: Option<String>,
    /// The check's connector provider (`github` for GitHub checks); absent for self-reported
    /// checks, checks without a recorded provider, and findings.
    provider: Option<String>,
    /// Connector rule ID of a `connector_check` task (such as `github.change-approval`); absent
    /// for non-connector tasks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    rule_id: Option<String>,
    /// True when the task depends on a connector for proof and that connector is currently
    /// disconnected.
    connector_disconnected: bool,
    /// When the task's connector was disconnected; null while connected or for non-connector tasks.
    connector_disconnected_at: Option<DateTime<Utc>>,
    /// For a task closed without proof while its connector was disconnected, the disconnect
    /// timestamp recorded at closure (preserved even if the connector reconnects later).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    closed_connector_disconnected_at: Option<DateTime<Utc>>,
    /// For an open task whose test passed since with resources left out of it: when that began. No
    /// run proved the fix, so the task may be closed without proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    resources_left_out_at: Option<DateTime<Utc>>,
    /// For a task closed without proof because its test passed with resources left out of it, when
    /// that began.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    closed_resources_left_out_at: Option<DateTime<Utc>>,
    failed_at: DateTime<Utc>,
    /// Kept when the owner loses the operator role, cleared when the owner leaves the
    /// workspace; either way `unowned` says the task needs a new owner.
    #[sqlx(json)]
    pub(super) owner: Option<RemediationPerson>,
    pub(super) unowned: bool,
    /// Chosen when the task was opened; absent on GitHub scheduled-check tasks.
    severity: Option<Severity>,
    /// The due date the severity gave by default; absent on GitHub scheduled-check tasks.
    default_due_on: Option<NaiveDate>,
    /// Fixed when the task is first recorded; absent on GitHub tasks recorded before due dates.
    due_on: Option<NaiveDate>,
    /// Why the due date differs from the default, when it does.
    due_reason: Option<String>,
    overdue: bool,
    /// Verified once a later complete passing run of the subject exists (automated sources), once
    /// program management verified the fix its assignee recorded with evidence (findings and noted
    /// exceptions; `fixed` in between), or once program management closed it by decision.
    status: RemediationTaskStatus,
    closed_by: Option<ClosedBy>,
    /// The GitHub scheduled check run that proved the task fixed, when verified against a scheduled run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    proof_run_id: Option<String>,
    proof_check_id: Option<String>,
    proof_checked_at: Option<DateTime<Utc>>,
    #[sqlx(json)]
    fix_document: Option<FixDocument>,
    /// When the assignee recorded the fix with its document; absent until then.
    fixed_at: Option<DateTime<Utc>>,
    /// The member who recorded the fix.
    #[sqlx(json)]
    fixed_by: Option<RemediationPerson>,
    /// Whether the member who recorded the fix also verified it: allowed only while no other
    /// member held program management. A fix closed in one step before fixes were verified
    /// separately reads the same way.
    self_verified: bool,
    /// Opened for the failing test's owner by the job that follows failing tests, not by a
    /// person. Left out for a task a person opened.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schema(required = false)]
    opened_automatically: bool,
    /// Whether the member who recorded the fix may verify it, because no other member holds
    /// program management; false before a fix is recorded.
    fixer_may_verify: bool,
    /// The check the task names, read through the task: its result, what it requires and what it
    /// observed, so the assignee reads why the task exists without opening the check views.
    /// Absent for findings.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    check_detail: Option<TaskCheck>,
    /// What the external finding is about, read through the task by the member who owns it while the
    /// task is open; absent for everyone else, in lists and on other sources.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    #[sqlx(skip)]
    pub(super) finding_detail: Option<TaskFinding>,
    /// Why the task was closed, for a task closed by decision.
    closure_note: Option<String>,
    /// The vendor, review and finding a vendor finding's task was opened from.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    vendor: Option<VendorSource>,
    /// The data subject request and affected system a DSR task was opened from (strictly non-PII).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    #[sqlx(json(nullable))]
    data_subject_request: Option<DataSubjectRequestSource>,
    /// The control and review a control-review task was opened from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    #[sqlx(json(nullable))]
    control_review: Option<ControlReviewSource>,
    verified_at: Option<DateTime<Utc>>,
    /// The member who verified the fix or recorded the closure; absent when a run closed the task.
    #[sqlx(json)]
    verified_by: Option<RemediationPerson>,
    /// Assignments, owner changes and recorded closures, oldest first.
    #[sqlx(json)]
    history: Vec<RemediationHistoryEntry>,
}

impl NamesDocuments for RemediationTask {
    fn document_names(&mut self) -> Vec<&mut Option<String>> {
        let steps = self
            .history
            .iter_mut()
            .filter_map(|entry| entry.fix_document.as_mut());
        self.fix_document
            .iter_mut()
            .chain(steps)
            .map(|document| &mut document.title)
            .collect()
    }
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FixDocument {
    id: String,
    version: i32,
    /// Absent when the member may not open the document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    title: Option<String>,
    /// The name of the API token the fix document version was uploaded through; absent when a
    /// member uploaded it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    uploaded_through: Option<String>,
}

/// The result of the check a task names.
#[derive(Clone, Copy, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TaskCheckResult {
    Passed,
    Failed,
    InsufficientEvidence,
    NotApplicable,
}

/// The check a task names, as its assignee reads it on the task.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TaskCheck {
    result: TaskCheckResult,
    /// What the check requires.
    description: String,
    /// What the check observed, oldest first.
    observations: Vec<TaskObservation>,
    /// Present when a script reported the check for a custom rule through an API token: the
    /// result is self-reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    self_reported: Option<SelfReportedSource>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TaskObservation {
    label: String,
    detail: String,
    recorded_at: DateTime<Utc>,
}

/// The external finding a task names, as its assignee reads it on the task. It holds no report
/// file and no reference to one: those stay on the finding.
#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TaskFinding {
    #[serde(skip)]
    pub(super) id: String,
    scope: String,
    /// The summary of the newest report; absent before the first one.
    #[schema(required = true)]
    report_summary: Option<String>,
    /// The day of the assessment the newest report describes; absent before the first one.
    #[schema(required = true)]
    assessed_on: Option<NaiveDate>,
}

/// The vendor review finding a task was opened from.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VendorSource {
    vendor_id: String,
    vendor_name: String,
    review_id: String,
    reviewed_on: NaiveDate,
    finding_id: String,
    finding_title: String,
}

/// The data subject request and affected system a task was opened from (pseudonymous, non-PII).
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DataSubjectRequestSource {
    dsr_id: String,
    requester_ref: String,
    request_types: Vec<String>,
    scope_entry_id: String,
    system_name: String,
    system_kind: String,
}

/// The control and review a control-review task was opened from.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ControlReviewSource {
    control_id: String,
    control_revision: i32,
    review_id: String,
}

/// The task a vendor finding or DSR affected system opened, as the parent record shows it.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FindingRemediation {
    pub id: String,
    pub status: FindingRemediationStatus,
    /// The owner by display name; `active` (still a member of the workspace) is sent to
    /// operators only.
    #[schema(required = true)]
    pub owner: Option<PersonRef>,
    /// True when the owner is no longer a current operator, so the item needs a new owner.
    pub unowned: bool,
    /// Fixed when the item was opened; a new owner is recorded under the same severity.
    #[schema(required = true)]
    pub severity: Option<Severity>,
    #[schema(required = true)]
    pub due_on: Option<NaiveDate>,
    pub overdue: bool,
    #[schema(required = true)]
    pub closure_note: Option<String>,
}

impl NamesPeople for FindingRemediation {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.owner.iter_mut().collect()
    }
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RemediationHistoryEntry {
    kind: HistoryKind,
    actor: Option<RemediationPerson>,
    owner: Option<RemediationPerson>,
    recorded_at: DateTime<Utc>,
    /// On the opening assignment: the severity, its default due date, the chosen due date and
    /// the reason for a different date.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    severity: Option<Severity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_due_on: Option<NaiveDate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    due_on: Option<NaiveDate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    due_reason: Option<String>,
    /// On a recorded, returned or verified fix: the evidence document named on that step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fix_document: Option<FixDocument>,
    /// On a returned fix or a closure by decision: the reason or note recorded with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    note: Option<String>,
    /// On an assignment a member handover wrote: who held the task before and the reason given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    handover: Option<RemediationHandover>,
}

/// A member handover as a task's history shows it.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RemediationHandover {
    /// The reason the administrator gave when handing the task over.
    reason: String,
    /// The member who owned the task before the handover.
    from: RemediationPerson,
}

/// A member by name; `active` is false once they left the workspace.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RemediationPerson {
    pub(super) id: String,
    display_name: String,
    active: bool,
}

/// A connector remediation task closed without proof while its connector was disconnected or its
/// test passed with resources left out, shown alongside the failed check in auditor engagement views and handoffs.
#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RemediationClosureWithoutProof {
    pub task_id: String,
    pub failure_check_id: String,
    pub failed_at: DateTime<Utc>,
    pub opened_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub due_on: Option<NaiveDate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub connector_disconnected_at: Option<DateTime<Utc>>,
    /// When the test began to pass with resources left out of it, for a task closed because of that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub resources_left_out_at: Option<DateTime<Utc>>,
    pub closed_at: DateTime<Utc>,
    #[sqlx(json)]
    pub closed_by: PersonRef,
    pub reason: String,
}

impl NamesPeople for RemediationClosureWithoutProof {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.closed_by]
    }
}

impl RemediationClosureWithoutProof {
    /// Strips membership status for handoff packages (matching [`CheckException::for_handoff`]).
    pub fn for_handoff(mut self) -> Self {
        self.closed_by.active = None;
        self
    }
}
