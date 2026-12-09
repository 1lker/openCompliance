use std::num::NonZeroU64;

use chrono::{DateTime, Days, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, Postgres, Transaction};
use utoipa::ToSchema;

use super::constants::{
    REMEDIATION_DUE_DAYS_CRITICAL, REMEDIATION_DUE_DAYS_HIGH, REMEDIATION_DUE_DAYS_LOW,
    REMEDIATION_DUE_DAYS_MEDIUM,
};
use crate::{
    access::{self, Member},
    checks::{SelfReportedSource, self_reported_json},
    control_register::{LATEST_CONTROL_REVISION, TODAY_UTC, date_overdue, member_admitted},
    github_inventory,
    people::{NamesPeople, PersonRef, person_json},
    route_guard::{ASSIGNED_WORK, Admits, MANAGE_PROGRAM},
};

/// Members who may own a remediation task: those the fix route admits. A task whose owner no
/// longer may reads as unowned.
pub const REMEDIATION_OWNERS: Admits = ASSIGNED_WORK;

/// Tasks per page; matches the GitHub remediation history page.
const PAGE_SIZE: usize = 20;

pub(crate) enum Error {
    NotFound,
    /// The member's contribution reaches only their own tasks, and another member owns this one.
    NotAssigned,
    NotEligible,
    InvalidOwner,
    DueDateFixed,
    SeverityFixed,
    InvalidDueDate,
    DueReasonRequired,
    Conflict,
    /// Verification asked of a task whose fix is not recorded yet.
    NotFixed,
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

impl SourceKind {
    /// How a task of this source closes: automated sources by a later complete passing run,
    /// findings and noted exceptions by a recorded fix with evidence, vendor findings and data
    /// subject request system tasks by either a recorded fix with evidence or an operator's
    /// decision with a note, control reviews by an operator's decision with a note, and
    /// nonconformities by an independent effectiveness review.
    fn closed_by(self) -> ClosedBy {
        match self {
            Self::GithubScheduledCheck | Self::ConnectorCheck => ClosedBy::Run,
            Self::ReviewDisposition | Self::ExternalFinding => ClosedBy::Evidence,
            Self::VendorFinding | Self::ControlReview | Self::DataSubjectRequest => {
                ClosedBy::Decision
            }
            Self::Nonconformity => ClosedBy::EffectivenessReview,
        }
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
    const ALL: [Self; 4] = [Self::Critical, Self::High, Self::Medium, Self::Low];

    pub fn due_days(self) -> u64 {
        match self {
            Self::Critical => REMEDIATION_DUE_DAYS_CRITICAL,
            Self::High => REMEDIATION_DUE_DAYS_HIGH,
            Self::Medium => REMEDIATION_DUE_DAYS_MEDIUM,
            Self::Low => REMEDIATION_DUE_DAYS_LOW,
        }
    }

    /// The default due date of a source discovered on `discovered`, or `None` on calendar overflow.
    pub fn default_due_on_date(self, discovered: NaiveDate) -> Option<NaiveDate> {
        discovered.checked_add_days(Days::new(self.due_days()))
    }

    /// The default due date of a source discovered on `discovered`.
    fn default_due_on(self, discovered: NaiveDate) -> Result<NaiveDate, Error> {
        self.default_due_on_date(discovered)
            .ok_or(Error::InvalidDueDate)
    }
}

pub(crate) struct Opening {
    pub(crate) request_id: String,
    pub(crate) source_kind: SourceKind,
    /// The failed check, the check with the noted exception, or the finding.
    pub(crate) source_id: String,
    pub(crate) owner_member_id: String,
    pub(crate) severity: Severity,
    /// The chosen due date; the severity's default when absent.
    pub(crate) due_on: Option<NaiveDate>,
    /// Why the chosen due date differs from the default.
    pub(crate) due_reason: Option<String>,
}

/// The default due date of each severity for one source, from the day it was discovered.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DueDateDefaults {
    /// UTC day the source was discovered: the failing run, the finding's first report, or the
    /// day the disposition was recorded.
    discovered_on: NaiveDate,
    /// Today in UTC by the server clock; a task cannot start with a due date before it.
    today: NaiveDate,
    /// One default per severity, most severe first.
    defaults: Vec<SeverityDueDate>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SeverityDueDate {
    severity: Severity,
    due_on: NaiveDate,
}

pub(crate) enum Filter<'a> {
    All,
    /// Tasks of a check's subject, of the check itself, or of a disposition on it.
    Check(&'a str),
    Source(SourceKind, &'a str),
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
    /// An independent reviewer recorded an effective review on the nonconformity.
    EffectivenessReview,
    /// Program management closed a disconnected connector's task with a written reason and no
    /// passing proof run.
    WithoutProof,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RemediationTask {
    id: String,
    source_kind: SourceKind,
    /// The record the task was opened from: a check or a finding.
    source_id: String,
    /// The check to open for this task, when the source is a check.
    check_id: Option<String>,
    title: String,
    target_name: Option<String>,
    /// The check's connector provider (`github` for GitHub checks); absent for self-reported
    /// checks, checks without a recorded provider, and findings.
    provider: Option<String>,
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
    failed_at: DateTime<Utc>,
    /// Kept when the owner loses the operator role, cleared when the owner leaves the
    /// workspace; either way `unowned` says the task needs a new owner.
    #[sqlx(json)]
    owner: Option<RemediationPerson>,
    unowned: bool,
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
    /// Whether the member who recorded the fix may verify it, because no other member holds
    /// program management; false before a fix is recorded.
    fixer_may_verify: bool,
    /// The check the task names, read through the task: its result, what it requires and what it
    /// observed, so the assignee reads why the task exists without opening the check views.
    /// Absent for findings.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    check_detail: Option<TaskCheck>,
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
    verified_at: Option<DateTime<Utc>>,
    /// The member who verified the fix or recorded the closure; absent when a run closed the task.
    #[sqlx(json)]
    verified_by: Option<RemediationPerson>,
    /// Assignments, owner changes and recorded closures, oldest first.
    #[sqlx(json)]
    history: Vec<RemediationHistoryEntry>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FixDocument {
    id: String,
    version: i32,
    title: String,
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
#[serde(rename_all = "snake_case")]
pub(crate) enum HistoryKind {
    Assigned,
    /// The assignee recorded the fix with its document.
    Fixed,
    /// Program management sent the recorded fix back with a reason.
    Returned,
    Verified,
    /// Program management closed a disconnected connector's task without proof and with a reason.
    ClosedWithoutProof,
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
}

/// A member by name; `active` is false once they left the workspace.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RemediationPerson {
    id: String,
    display_name: String,
    active: bool,
}

/// SQL: the first check that proves the connector task `task` fixed, or null. A task already
/// closed without proof never gains a later proof run retroactively.
const FIXED_BY: &str =
    "CASE WHEN task.source_kind = 'connector_check' AND task.closure_note IS NULL AND task.proof_check_id IS NULL
    THEN connector_check_fixed_by(task.workspace_id, task.failure_check_id) END";

pub use crate::checks::{TASK_OPEN, follows_check};

/// SQL: whether a member of the workspace `$1` other than `member` holds program management, and
/// so verifies a fix `member` recorded.
pub fn another_verifier(member: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM workspace_members verifier
                 WHERE verifier.workspace_id=$1 AND verifier.member_id<>{member} AND {})",
        MANAGE_PROGRAM.member_sql("verifier")
    )
}

/// SQL: whether a fix recorded at `fixed_at` came on or before the due date `due_on`, by the UTC
/// calendar the overdue rule uses. Such a fix waits for verification without reading overdue.
pub fn fixed_on_time(fixed_at: &str, due_on: &str) -> String {
    format!("({fixed_at} IS NOT NULL AND ({fixed_at} AT TIME ZONE 'UTC')::date <= {due_on})")
}

/// SQL: serializes the tasks of one subject. `$1` is the workspace, `$2` the source kind and `$3`
/// the subject key.
pub const SUBJECT_LOCK: &str = "SELECT pg_advisory_xact_lock(hashtextextended(
         jsonb_build_array('remediation-subject'::text, $1::text, $2::text, $3::text)::text, 0
     ))";

/// The unique index that gives a vendor finding at most one task, ever.
pub const ONE_TASK_PER_VENDOR_FINDING: &str = "remediation_tasks_one_per_vendor_finding";

/// The unique index that gives a control review at most one task, ever.
pub const ONE_TASK_PER_CONTROL_REVIEW: &str = "remediation_tasks_one_per_control_review";

/// The unique index that gives a nonconformity at most one task, ever.
pub const ONE_TASK_PER_NONCONFORMITY: &str = "remediation_tasks_one_per_nonconformity";

/// SQL: the current title of the nonconformity `nonconformity`.
pub fn nonconformity_title(nonconformity: &str) -> String {
    format!(
        "(SELECT rev.title FROM nonconformity_revisions rev
          WHERE (rev.workspace_id, rev.nonconformity_id) = ({nonconformity}.workspace_id, {nonconformity}.id)
          ORDER BY rev.revision DESC LIMIT 1)"
    )
}

/// SQL: the current title of the control the review `review` belongs to.
pub fn reviewed_control_title(review: &str) -> String {
    format!(
        "(SELECT COALESCE(latest.definition->>'title', c.title) FROM program_controls c
          {LATEST_CONTROL_REVISION}
          WHERE (c.workspace_id, c.id) = ({review}.workspace_id, {review}.control_id))"
    )
}

/// SQL: the task a vendor finding `finding` opened, as [`FindingRemediation`] JSON, or SQL null
/// when it opened none. `$1` is the workspace.
pub fn finding_remediation_json(finding: &str) -> String {
    format!(
        "(SELECT jsonb_build_object(
             'id', task.id::text,
             'status', CASE WHEN task.verified_at IS NOT NULL THEN 'verified'
                            WHEN task.fixed_at IS NOT NULL THEN 'fixed'
                            ELSE 'open' END,
             'owner', {owner}, 'unowned', NOT {owned}, 'severity', task.severity,
             'dueOn', task.due_on,
             'overdue', COALESCE(task.verified_at IS NULL AND {overdue} AND NOT {on_time}, false),
             'closureNote', task.closure_note)
          FROM remediation_tasks task
          WHERE (task.workspace_id, task.id) = ({finding}.workspace_id, {finding}.remediation_task_id))",
        owner = person_json("task.workspace_id", "task.owner_member_id"),
        owned = member_admitted(REMEDIATION_OWNERS),
        overdue = date_overdue("task.due_on"),
        on_time = fixed_on_time("task.fixed_at", "task.due_on"),
    )
}

/// SQL: the fix document named on `alias` (`task` or `entry`), as [`FixDocument`] JSON, or SQL null.
fn fix_document_json(alias: &str) -> String {
    format!(
        "(SELECT jsonb_strip_nulls(jsonb_build_object(
              'id', document.id::text, 'version', {alias}.fix_document_version,
              'title', document.title,
              'uploadedThrough', (SELECT token.name FROM api_tokens token
                                  WHERE (token.workspace_id, token.id)
                                      = (version.workspace_id, version.api_token_id))
          ))
          FROM evidence_documents document
          JOIN evidence_document_versions version
            ON (version.workspace_id, version.document_id, version.version)
             = ({alias}.workspace_id, {alias}.fix_document_id, {alias}.fix_document_version)
          WHERE (document.workspace_id, document.id) = ({alias}.workspace_id, {alias}.fix_document_id))"
    )
}

/// Task columns for the workspace `$1`; the overdue and owner rules are the program's own.
fn task_select() -> String {
    format!(
        "SELECT task.id::text AS id, task.source_kind,
                COALESCE(task.failure_check_id, task.source_id) AS source_id, subject.id AS check_id,
                COALESCE(subject.title, finding.title, vendor_finding.title, {control_title}, {nc_title},
                         CASE WHEN dsr_source.dsr_id IS NOT NULL
                              THEN dsr_source.requester_ref || ' · ' || dsr_source.system_name END,
                         task.source_id) AS title,
                COALESCE(subject.repository, dsr_source.system_name) AS target_name,
                COALESCE(
                    record.provider,
                    CASE WHEN task.source_kind = 'github_scheduled_check'
                           OR EXISTS (
                               SELECT 1 FROM github_change_captures capture
                               WHERE (capture.workspace_id, capture.check_id)
                                   = (subject.workspace_id, subject.id)
                           )
                           OR EXISTS (
                               SELECT 1 FROM github_scheduled_check_run_checks run_check
                               WHERE (run_check.workspace_id, run_check.check_id)
                                   = (subject.workspace_id, subject.id)
                           )
                         THEN 'github' END
                ) AS provider,
                connector_state.disconnected_at IS NOT NULL AS connector_disconnected,
                connector_state.disconnected_at AS connector_disconnected_at,
                task.closed_connector_disconnected_at,
                COALESCE(first_failure.checked_at, subject.checked_at, finding.created_at,
                         vendor_review.reviewed_on::timestamp AT TIME ZONE 'UTC', control_review.reviewed_at,
                         nonconformity.discovered_on::timestamp AT TIME ZONE 'UTC',
                         dsr_source.accepted_at, task.opened_at) AS failed_at,
                COALESCE({owner}, 'null'::jsonb) AS owner, NOT {owned} AS unowned, task.severity, task.default_due_on,
                task.due_on, task.due_reason,
                COALESCE(closure.proof_id IS NULL AND task.verified_at IS NULL AND {overdue}
                         AND NOT {on_time}, false) AS overdue,
                CASE WHEN task.source_kind IN ('connector_check', 'github_scheduled_check') AND task.closure_note IS NOT NULL THEN 'closed_without_proof'
                     WHEN task.verified_at IS NOT NULL OR closure.proof_id IS NOT NULL THEN 'verified'
                     WHEN task.fixed_at IS NOT NULL THEN 'fixed' ELSE 'open' END AS status,
                CASE WHEN task.source_kind = 'nonconformity' AND task.verified_at IS NOT NULL THEN 'effectiveness_review'
                     WHEN task.source_kind IN ('connector_check', 'github_scheduled_check') AND task.closure_note IS NOT NULL THEN 'without_proof'
                     WHEN task.closure_note IS NOT NULL THEN 'decision'
                     WHEN task.fix_document_id IS NOT NULL AND task.verified_at IS NOT NULL THEN 'evidence'
                     WHEN task.verified_at IS NOT NULL OR closure.proof_id IS NOT NULL THEN 'run' END AS closed_by,
                proof.id AS proof_check_id, proof.checked_at AS proof_checked_at,
                COALESCE({task_fix_document}, 'null'::jsonb) AS fix_document,
                task.fixed_at, COALESCE({fixer}, 'null'::jsonb) AS fixed_by,
                COALESCE(task.verified_at IS NOT NULL AND task.verified_by = task.fixed_by, false) AS self_verified,
                COALESCE(task.fixed_by IS NOT NULL AND NOT {another_verifier}, false) AS fixer_may_verify,
                CASE WHEN subject.id IS NOT NULL THEN jsonb_build_object(
                    'result', subject.status, 'description', subject.description,
                    'observations', COALESCE((
                        SELECT jsonb_agg(jsonb_build_object(
                            'label', observation.label, 'detail', observation.detail,
                            'recordedAt', observation.recorded_at
                        ) ORDER BY observation.recorded_at, observation.id)
                        FROM observations observation
                        WHERE (observation.workspace_id, observation.check_id) = (subject.workspace_id, subject.id)
                    ), '[]'::jsonb),
                    'selfReported', {self_reported}
                ) END AS check_detail,
                task.closure_note,
                CASE WHEN vendor_finding.id IS NOT NULL THEN jsonb_build_object(
                    'vendorId', vendor_review.vendor_id::text,
                    'vendorName', (SELECT revision.name FROM vendor_revisions revision
                                   WHERE (revision.workspace_id, revision.vendor_id)
                                       = (vendor_review.workspace_id, vendor_review.vendor_id)
                                   ORDER BY revision.revision DESC LIMIT 1),
                    'reviewId', vendor_review.id::text, 'reviewedOn', vendor_review.reviewed_on,
                    'findingId', vendor_finding.id::text, 'findingTitle', vendor_finding.title
                ) END AS vendor,
                CASE WHEN dsr_source.dsr_id IS NOT NULL THEN jsonb_build_object(
                    'dsrId', dsr_source.dsr_id::text,
                    'requesterRef', dsr_source.requester_ref,
                    'requestTypes', to_jsonb(dsr_source.request_types),
                    'scopeEntryId', dsr_source.scope_entry_id::text,
                    'systemName', dsr_source.system_name,
                    'systemKind', dsr_source.system_kind
                ) END AS data_subject_request,
                COALESCE(task.verified_at, proof.checked_at) AS verified_at,
                COALESCE({verifier}, 'null'::jsonb) AS verified_by,
                COALESCE((
                    SELECT jsonb_agg(jsonb_build_object(
                        'kind', entry.kind, 'actor', {actor}, 'owner', {entry_owner}, 'recordedAt', entry.recorded_at
                    ) || jsonb_strip_nulls(jsonb_build_object(
                        'severity', entry.severity, 'defaultDueOn', entry.default_due_on, 'dueOn', entry.due_on,
                        'dueReason', entry.due_reason, 'fixDocument', {entry_fix_document}, 'note', entry.note
                    )) ORDER BY entry.recorded_at, entry.id)
                    FROM remediation_task_history entry
                    WHERE (entry.workspace_id, entry.task_id) = (task.workspace_id, task.id)
                ), '[]'::jsonb) AS history
         FROM remediation_tasks task
         CROSS JOIN LATERAL (SELECT {FIXED_BY} AS proof_id) closure
         LEFT JOIN checks subject
           ON (subject.workspace_id, subject.id) = (task.workspace_id, COALESCE(task.failure_check_id,
               CASE WHEN task.source_kind = 'review_disposition' THEN task.source_id END))
         LEFT JOIN checks first_failure
           ON (first_failure.workspace_id, first_failure.id) = (task.workspace_id, task.first_failure_check_id)
         LEFT JOIN connector_check_records record
           ON (record.workspace_id, record.check_id) = (subject.workspace_id, subject.id)
         CROSS JOIN LATERAL (
             SELECT connector_disconnected_at(
                 task.workspace_id,
                 CASE WHEN task.source_kind = 'connector_check'
                           AND record.target_id NOT LIKE 'prowler:%' THEN record.provider
                      WHEN task.source_kind = 'github_scheduled_check' THEN 'github' END
             ) AS disconnected_at
         ) connector_state
         LEFT JOIN external_findings finding
           ON task.source_kind = 'external_finding' AND (finding.workspace_id, finding.id) = (task.workspace_id, task.source_id)
         LEFT JOIN vendor_findings vendor_finding
           ON (vendor_finding.workspace_id, vendor_finding.remediation_task_id) = (task.workspace_id, task.id)
         LEFT JOIN vendor_reviews vendor_review
           ON (vendor_review.workspace_id, vendor_review.id) = (vendor_finding.workspace_id, vendor_finding.review_id)
         LEFT JOIN program_control_reviews control_review
           ON task.source_kind = 'control_review'
          AND (control_review.workspace_id, control_review.id::text) = (task.workspace_id, task.source_id)
         LEFT JOIN nonconformities nonconformity
           ON task.source_kind = 'nonconformity'
          AND (nonconformity.workspace_id, nonconformity.id::text) = (task.workspace_id, task.source_id)
         LEFT JOIN LATERAL (
             SELECT d.id AS dsr_id, d.requester_ref, d.request_types, d.accepted_at,
                    entry.id AS scope_entry_id, entry.name AS system_name, entry.kind::text AS system_kind
             FROM dsr_affected_systems s
             JOIN data_subject_requests d
               ON (d.workspace_id, d.id) = (s.workspace_id, s.dsr_id)
             JOIN program_scope_current_entries entry
               ON (entry.workspace_id, entry.id) = (s.workspace_id, s.scope_entry_id)
             WHERE task.source_kind = 'data_subject_request'
               AND (s.workspace_id, s.remediation_task_id) = (task.workspace_id, task.id)
             LIMIT 1
         ) dsr_source ON TRUE
         LEFT JOIN checks proof
           ON (proof.workspace_id, proof.id) = (task.workspace_id, COALESCE(task.proof_check_id, closure.proof_id))
         WHERE task.workspace_id = $1",
        owner = person_json("$1", "task.owner_member_id"),
        owned = member_admitted(REMEDIATION_OWNERS),
        verifier = person_json("$1", "task.verified_by"),
        fixer = person_json("$1", "task.fixed_by"),
        actor = person_json("$1", "entry.actor_member_id"),
        entry_owner = person_json("$1", "entry.owner_member_id"),
        task_fix_document = fix_document_json("task"),
        entry_fix_document = fix_document_json("entry"),
        overdue = date_overdue("task.due_on"),
        on_time = fixed_on_time("task.fixed_at", "task.due_on"),
        another_verifier = another_verifier("task.fixed_by"),
        control_title = reviewed_control_title("control_review"),
        nc_title = nonconformity_title("nonconformity"),
        self_reported = self_reported_json("subject.workspace_id", "subject.id"),
    )
}

/// A page of the workspace's tasks; with `owner`, only the tasks that member owns. GitHub
/// organization check tasks appear only while their check was read through `github_installation`,
/// matching the Tests catalog rule.
pub(crate) async fn list(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    owner: Option<&str>,
    before: Option<i64>,
    filter: Filter<'_>,
    github_installation: Option<NonZeroU64>,
) -> Result<(Vec<RemediationTask>, Option<String>), Error> {
    let (check, kind, source) = match filter {
        Filter::All => (None, None, None),
        Filter::Check(check) => (Some(check), None, None),
        Filter::Source(kind, source) => (None, Some(kind), Some(source)),
    };
    let organization_rules = github_inventory::organization_rule_ids();
    let mut tasks = sqlx::query_as::<_, RemediationTask>(&format!(
        "{} AND ($2::bigint IS NULL OR task.id < $2)
           AND ($4::text IS NULL OR {follows})
           AND ($5::text IS NULL OR (task.source_kind = $5 AND task.source_id =
                CASE WHEN $5 = 'connector_check' THEN connector_check_subject($1, $6) ELSE $6 END))
           AND ($7::text IS NULL OR task.owner_member_id = $7)
           AND {current_org}
         ORDER BY task.id DESC LIMIT $3",
        task_select(),
        follows = follows_check("$4"),
        current_org = github_inventory::current_organization_check(
            "task.workspace_id",
            "task.failure_check_id",
            "$8",
            "$9",
        ),
    ))
    .bind(workspace)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .bind(check)
    .bind(kind)
    .bind(source)
    .bind(owner)
    .bind(&organization_rules)
    .bind(github_installation.map(|installation| installation.to_string()))
    .fetch_all(&mut **tx)
    .await?;
    let next = if tasks.len() > PAGE_SIZE {
        tasks.truncate(PAGE_SIZE);
        tasks.last().map(|task| task.id.clone())
    } else {
        None
    };
    Ok((tasks, next))
}

/// A source that can take a task now: its subject key and the UTC day it was discovered.
struct Source {
    subject: String,
    discovered_on: NaiveDate,
    /// For a connector check, the first failing run of its rule and target since the last
    /// complete pass: where the problem was found, which may be before the run the task is
    /// opened from.
    first_failure: Option<String>,
}

/// SQL: whether the failed connector check `check_alias` (whose subject is `subject_sql`) in
/// workspace `$1` is already covered by a persisted closed task (`closed_without_proof` or a
/// persisted proof closure whose proving check may have been tombstoned) — matched directly by
/// `failure_check_id` (so minor app-vs-DB clock skew never reopens a settled check) or by subject
/// with `checked_at <= verified_at`.
fn settled_without_proof(check_alias: &str, subject_sql: &str, current_org_sql: &str) -> String {
    format!(
        "EXISTS (
             SELECT 1 FROM remediation_tasks closed
             WHERE closed.workspace_id = $1
               AND closed.source_kind IN ('connector_check', 'github_scheduled_check')
               AND (closed.closure_note IS NOT NULL OR closed.proof_check_id IS NOT NULL)
               AND closed.verified_at IS NOT NULL
               AND (
                   closed.failure_check_id = {check_alias}.id
                   OR (
                       closed.source_kind = 'connector_check'
                       AND closed.source_id = {subject_sql}
                       AND {check_alias}.checked_at <= closed.verified_at
                   )
               )
               AND {current_org_sql}
         )"
    )
}

/// The subject key of a source, the day it was discovered and whether it can take a task now: a
/// failed connector check that no later run has proved fixed and no closed-without-proof task has
/// already settled (discovered on the first failing run of its rule and target since the last
/// complete pass or closed-without-proof closure, whichever run the task is opened from), a
/// check whose newest disposition notes an exception (discovered when that disposition was
/// recorded), a finding whose newest report does not say it is resolved (discovered on the
/// assessment date of its first report, or the day it was recorded before any report), or a
/// vendor finding that opened no task yet or whose task is still open (discovered on the review
/// date; a closed task stays closed).
async fn source(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    kind: SourceKind,
    source: &str,
    github_installation: Option<NonZeroU64>,
) -> Result<Source, Error> {
    if kind == SourceKind::ConnectorCheck {
        let organization_rules = github_inventory::organization_rule_ids();
        let subject_sql =
            "jsonb_build_array(record.provider, record.rule_id, record.target_id)::text";
        let current_closed = github_inventory::current_organization_check(
            "closed.workspace_id",
            "closed.failure_check_id",
            "$3",
            "$4",
        );
        let check_settled = settled_without_proof("c", subject_sql, &current_closed);
        let earlier_settled = settled_without_proof("earlier", subject_sql, &current_closed);
        let sql = format!(
            "SELECT connector_check_subject($1, c.id),
                    (COALESCE(first.checked_at, c.checked_at) AT TIME ZONE 'UTC')::date, COALESCE(first.id, c.id),
                    c.status = 'failed' AND connector_check_fixed_by($1, c.id) IS NULL
                    AND NOT {check_settled}
                    AND {current_record}
             FROM checks c
             JOIN connector_check_records record ON (record.workspace_id, record.check_id) = (c.workspace_id, c.id)
             LEFT JOIN LATERAL (
                 SELECT earlier.id, earlier.checked_at
                 FROM connector_check_records earlier_record
                 JOIN checks earlier
                   ON (earlier.workspace_id, earlier.id) = (earlier_record.workspace_id, earlier_record.check_id)
                 WHERE (earlier_record.workspace_id, earlier_record.provider, earlier_record.rule_id,
                        earlier_record.target_id)
                     = (record.workspace_id, record.provider, record.rule_id, record.target_id)
                   AND {current_earlier}
                   AND earlier.tombstoned_at IS NULL
                   AND earlier.status = 'failed' AND earlier.checked_at <= c.checked_at
                   AND connector_check_fixed_by($1, earlier.id) IS NULL
                   AND NOT {earlier_settled}
                 ORDER BY earlier.checked_at, earlier.id
                 LIMIT 1
             ) first ON true
             WHERE c.workspace_id = $1 AND c.id = $2
               AND c.tombstoned_at IS NULL
             FOR SHARE OF c",
            current_record = github_inventory::current_organization_record("record", "$3", "$4"),
            current_earlier =
                github_inventory::current_organization_record("earlier_record", "$3", "$4"),
        );
        let (subject, discovered_on, first_failure, eligible) =
            sqlx::query_as::<_, (String, NaiveDate, Option<String>, bool)>(&sql)
                .bind(workspace)
                .bind(source)
                .bind(&organization_rules)
                .bind(github_installation.map(|installation| installation.to_string()))
                .fetch_optional(&mut **tx)
                .await?
                .ok_or(Error::NotFound)?;
        return if eligible {
            Ok(Source {
                subject,
                discovered_on,
                first_failure,
            })
        } else {
            Err(Error::NotEligible)
        };
    }
    let vendor_finding;
    let sql = match kind {
        SourceKind::GithubScheduledCheck
        | SourceKind::ConnectorCheck
        | SourceKind::Nonconformity
        | SourceKind::DataSubjectRequest => {
            return Err(Error::NotEligible);
        }
        SourceKind::ReviewDisposition => {
            "SELECT d.check_id, (d.recorded_at AT TIME ZONE 'UTC')::date, NULL::text,
                    d.disposition = 'exception_noted'
             FROM review_dispositions d
             JOIN checks c
               ON (c.workspace_id, c.id) = (d.workspace_id, d.check_id)
             WHERE d.workspace_id = $1 AND d.check_id = $2
               AND c.tombstoned_at IS NULL
             ORDER BY d.revision_number DESC LIMIT 1
             FOR SHARE OF c"
        }
        SourceKind::ExternalFinding => {
            "SELECT finding.id, COALESCE((
                 SELECT report.assessed_on FROM external_finding_reports report
                 WHERE (report.workspace_id, report.finding_id) = (finding.workspace_id, finding.id)
                   AND report.outcome = 'finding_confirmed'
                 ORDER BY report.revision_number LIMIT 1
             ), (finding.created_at AT TIME ZONE 'UTC')::date), NULL::text, COALESCE((
                 SELECT report.outcome <> 'resolved' FROM external_finding_reports report
                 WHERE (report.workspace_id, report.finding_id) = (finding.workspace_id, finding.id)
                 ORDER BY report.revision_number DESC LIMIT 1
             ), true)
             FROM external_findings finding
             WHERE finding.workspace_id = $1 AND finding.id = $2
             FOR SHARE OF finding"
        }
        SourceKind::VendorFinding => {
            let finding = source.parse::<i64>().map_err(|_| Error::NotFound)?;
            // Every write to a finding's task takes the finding row first and the task row after.
            // The lock is its own statement: the eligibility below is read after it, so it sees
            // what the previous holder of the lock committed, such as a close.
            sqlx::query(
                "SELECT 1 FROM vendor_findings WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
            )
            .bind(workspace)
            .bind(finding)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(Error::NotFound)?;
            vendor_finding = format!(
                "SELECT finding.id::text, review.reviewed_on, NULL::text,
                        finding.remediation_task_id IS NULL OR EXISTS (
                            SELECT 1 FROM remediation_tasks task
                            WHERE (task.workspace_id, task.id) = (finding.workspace_id, finding.remediation_task_id)
                              AND {TASK_OPEN})
                 FROM vendor_findings finding
                 JOIN vendor_reviews review ON (review.workspace_id, review.id) = (finding.workspace_id, finding.review_id)
                 WHERE finding.workspace_id = $1 AND finding.id = $2::bigint"
            );
            vendor_finding.as_str()
        }
        // A review that found the control needs work, discovered on the review day; it opens one
        // task, and a closed task stays closed.
        SourceKind::ControlReview => {
            source.parse::<i64>().map_err(|_| Error::NotFound)?;
            "SELECT review.id::text, (review.reviewed_at AT TIME ZONE 'UTC')::date, NULL::text,
                    review.outcome = 'needs_work' AND NOT EXISTS (
                        SELECT 1 FROM remediation_tasks task
                        WHERE (task.workspace_id, task.source_kind, task.source_id)
                            = (review.workspace_id, 'control_review', review.id::text)
                          AND task.verified_at IS NOT NULL)
             FROM program_control_reviews review
             WHERE review.workspace_id = $1 AND review.id = $2::bigint
             FOR SHARE OF review"
        }
    };
    let (subject, discovered_on, first_failure, eligible) =
        sqlx::query_as::<_, (String, NaiveDate, Option<String>, bool)>(sql)
            .bind(workspace)
            .bind(source)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(Error::NotFound)?;
    if eligible {
        Ok(Source {
            subject,
            discovered_on,
            first_failure,
        })
    } else {
        Err(Error::NotEligible)
    }
}

/// The default due date of every severity for a source that can take a task now.
pub(crate) async fn due_date_defaults(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    kind: SourceKind,
    id: &str,
    github_installation: Option<NonZeroU64>,
) -> Result<DueDateDefaults, Error> {
    let found = source(tx, workspace, kind, id, github_installation).await?;
    let today = sqlx::query_scalar::<_, NaiveDate>(&format!("SELECT {TODAY_UTC}"))
        .fetch_one(&mut **tx)
        .await?;
    let defaults = Severity::ALL
        .into_iter()
        .map(|severity| {
            Ok(SeverityDueDate {
                severity,
                due_on: severity.default_due_on(found.discovered_on)?,
            })
        })
        .collect::<Result<_, Error>>()?;
    Ok(DueDateDefaults {
        discovered_on: found.discovered_on,
        today,
        defaults,
    })
}

/// The severity and due dates recorded with the opening assignment of a task.
struct OpeningTerms<'a> {
    severity: Severity,
    default_due_on: NaiveDate,
    due_on: NaiveDate,
    due_reason: Option<&'a str>,
}

/// Opens the task of a source's subject, or returns the subject's open task. A later failure of
/// the same subject never opens a second task; a different owner reassigns it, and its severity
/// and due date stay fixed. Without a chosen date the task is due on the severity's default; a
/// different date needs a reason, and no task starts overdue.
pub(crate) async fn open(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    input: Opening,
    github_installation: Option<NonZeroU64>,
) -> Result<RemediationTask, Error> {
    let workspace = member.workspace_id.as_str();
    let actor = member.member_id.as_str();
    // Serialize reuse of a request ID before comparing its original payload.
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(
             jsonb_build_array('remediation-assignment'::text, $1::text, $2::text, $3::text)::text, 0
         ))",
    )
    .bind(workspace)
    .bind(actor)
    .bind(&input.request_id)
    .execute(&mut **tx)
    .await?;
    let prior = sqlx::query_as::<
        _,
        (
            i64,
            SourceKind,
            String,
            String,
            Option<Severity>,
            Option<NaiveDate>,
            Option<String>,
        ),
    >(
        "SELECT entry.task_id, task.source_kind, task.source_id, entry.owner_member_id, task.severity,
                task.due_on, task.due_reason
         FROM remediation_task_requests entry
         JOIN remediation_tasks task ON (task.workspace_id, task.id) = (entry.workspace_id, entry.task_id)
         WHERE entry.workspace_id = $1 AND entry.actor_member_id = $2 AND entry.request_id = $3",
    )
    .bind(workspace)
    .bind(actor)
    .bind(&input.request_id)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some((id, kind, source, owner, severity, due_on, due_reason)) = prior {
        let requested = sqlx::query_scalar::<_, Option<String>>(
            "SELECT CASE WHEN $2 = 'connector_check' THEN connector_check_subject($1, $3) ELSE $3 END",
        )
        .bind(workspace)
        .bind(input.source_kind)
        .bind(&input.source_id)
        .fetch_one(&mut **tx)
        .await?;
        return if kind == input.source_kind
            && requested.as_deref() == Some(source.as_str())
            && owner == input.owner_member_id
            && severity == Some(input.severity)
            && input.due_on.is_none_or(|due| due_on == Some(due))
            && input
                .due_reason
                .as_ref()
                .is_none_or(|reason| due_reason.as_ref() == Some(reason))
        {
            task(tx, workspace, id).await
        } else {
            Err(Error::Conflict)
        };
    }
    // Follow the canonical evidence-retention lock order (L2(S, CR) -> checks FOR SHARE)
    // documented in `open_compliance_audit::evidence_retention::engine` so task opening
    // serializes cleanly against retention runs and DSR erasure.
    if matches!(
        input.source_kind,
        SourceKind::ConnectorCheck | SourceKind::ReviewDisposition
    ) {
        sqlx::query(
            "SELECT pg_advisory_xact_lock_shared(
                 hashtextextended('evidence-retention-lifecycle:' || $1 || ':connector_receipts', 0)
             )",
        )
        .bind(workspace)
        .execute(&mut **tx)
        .await?;
    }
    let found = source(
        tx,
        workspace,
        input.source_kind,
        &input.source_id,
        github_installation,
    )
    .await?;
    if access::require_admitted_member(tx, workspace, &input.owner_member_id, &REMEDIATION_OWNERS)
        .await
        .is_err()
    {
        return Err(Error::InvalidOwner);
    }
    sqlx::query(SUBJECT_LOCK)
        .bind(workspace)
        .bind(input.source_kind)
        .bind(&found.subject)
        .execute(&mut **tx)
        .await?;
    let organization_rules = github_inventory::organization_rule_ids();
    let existing = sqlx::query_as::<
        _,
        (
            i64,
            Option<Severity>,
            Option<NaiveDate>,
            Option<String>,
            Option<String>,
            bool,
        ),
    >(&format!(
        "SELECT task.id, task.severity, task.due_on, task.due_reason, task.owner_member_id,
                task.fixed_at IS NOT NULL
         FROM remediation_tasks task
         WHERE task.workspace_id = $1 AND task.source_kind = $2 AND task.source_id = $3 AND {TASK_OPEN}
           AND {current_org}
         ORDER BY task.id DESC LIMIT 1 FOR UPDATE",
        current_org = github_inventory::current_organization_check(
            "task.workspace_id",
            "task.failure_check_id",
            "$4",
            "$5",
        ),
    ))
    .bind(workspace)
    .bind(input.source_kind)
    .bind(&found.subject)
    .bind(&organization_rules)
    .bind(github_installation.map(|installation| installation.to_string()))
    .fetch_optional(&mut **tx)
    .await?;
    let id = match existing {
        None => {
            // Re-evaluate connector-check eligibility and earliest failure after SUBJECT_LOCK and
            // the FOR UPDATE scan on open tasks: under Read Committed, if a concurrent
            // `store::close` just settled the open task without proof, this fresh statement
            // snapshot observes that closure and refuses reopening (PostgreSQL docs:
            // https://www.postgresql.org/docs/current/transaction-iso.html#XACT-READ-COMMITTED).
            let found = if input.source_kind == SourceKind::ConnectorCheck {
                source(
                    tx,
                    workspace,
                    input.source_kind,
                    &input.source_id,
                    github_installation,
                )
                .await?
            } else {
                found
            };
            let default_due_on = input.severity.default_due_on(found.discovered_on)?;
            let due_on = input.due_on.unwrap_or(default_due_on);
            if due_on != default_due_on && input.due_reason.is_none() {
                return Err(Error::DueReasonRequired);
            }
            // A connector task closes at the first complete pass after the run it was opened from,
            // and names the first failure its default due date counts from.
            let opened_from =
                (input.source_kind == SourceKind::ConnectorCheck).then_some(&input.source_id);
            let id = sqlx::query_scalar::<_, i64>(&format!(
                "INSERT INTO remediation_tasks
                     (workspace_id, source_kind, source_id, failure_check_id, owner_member_id, opened_by,
                      assigned_by, severity, default_due_on, due_on, due_reason, first_failure_check_id)
                 SELECT $1, $2, $3, $4, $5, $6, $6, $7, $8, $9, $10, $11 WHERE NOT {} RETURNING id",
                date_overdue("$9::date")
            ))
            .bind(workspace)
            .bind(input.source_kind)
            .bind(&found.subject)
            .bind(opened_from)
            .bind(&input.owner_member_id)
            .bind(actor)
            .bind(input.severity)
            .bind(default_due_on)
            .bind(due_on)
            .bind(input.due_reason.as_deref())
            .bind(found.first_failure.as_deref())
            .fetch_optional(&mut **tx)
            .await
            .map_err(|error| match &error {
                // A finding that already has its one item, closed, is not eligible for another.
                sqlx::Error::Database(database)
                    if matches!(
                        database.constraint(),
                        Some(ONE_TASK_PER_VENDOR_FINDING | ONE_TASK_PER_CONTROL_REVIEW)
                    ) =>
                {
                    Error::NotEligible
                }
                _ => Error::InputStorage(error),
            })?
            .ok_or(Error::InvalidDueDate)?;
            if input.source_kind == SourceKind::VendorFinding {
                sqlx::query(
                    "UPDATE vendor_findings SET remediation_task_id = $3
                     WHERE workspace_id = $1 AND id = $2::bigint AND remediation_task_id IS NULL",
                )
                .bind(workspace)
                .bind(&found.subject)
                .bind(id)
                .execute(&mut **tx)
                .await?;
            }
            let terms = OpeningTerms {
                severity: input.severity,
                default_due_on,
                due_on,
                due_reason: input.due_reason.as_deref(),
            };
            assigned(
                tx,
                workspace,
                id,
                actor,
                &input.owner_member_id,
                Some(terms),
            )
            .await?;
            id
        }
        Some((_, severity, _, _, _, _)) if severity != Some(input.severity) => {
            return Err(Error::SeverityFixed);
        }
        Some((_, _, due_on, due_reason, _, _))
            if input.due_on.is_some_and(|due| due_on != Some(due))
                || input
                    .due_reason
                    .as_ref()
                    .is_some_and(|reason| due_reason.as_ref() != Some(reason)) =>
        {
            return Err(Error::DueDateFixed);
        }
        Some((id, _, _, _, owner, fixed)) => {
            if owner.as_deref() != Some(input.owner_member_id.as_str()) {
                // The assignee's recorded fix waits for verification; a new owner would take
                // over the check it names with no work left to do.
                if fixed {
                    return Err(Error::FixRecorded);
                }
                sqlx::query(
                    "UPDATE remediation_tasks SET owner_member_id = $3, assigned_by = $4,
                         assigned_at = statement_timestamp()
                     WHERE workspace_id = $1 AND id = $2",
                )
                .bind(workspace)
                .bind(id)
                .bind(&input.owner_member_id)
                .bind(actor)
                .execute(&mut **tx)
                .await
                .map_err(Error::InputStorage)?;
                assigned(tx, workspace, id, actor, &input.owner_member_id, None).await?;
            }
            id
        }
    };
    sqlx::query(
        "INSERT INTO remediation_task_requests (workspace_id, task_id, actor_member_id, owner_member_id, request_id)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(workspace)
    .bind(id)
    .bind(actor)
    .bind(&input.owner_member_id)
    .bind(&input.request_id)
    .execute(&mut **tx)
    .await
    .map_err(Error::InputStorage)?;
    task(tx, workspace, id).await
}

async fn assigned(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    id: i64,
    actor: &str,
    owner: &str,
    opening: Option<OpeningTerms<'_>>,
) -> Result<(), Error> {
    sqlx::query(
        "INSERT INTO remediation_task_history
             (workspace_id, task_id, kind, actor_member_id, owner_member_id, severity, default_due_on, due_on,
              due_reason)
         VALUES ($1, $2, 'assigned', $3, $4, $5, $6, $7, $8)",
    )
    .bind(workspace)
    .bind(id)
    .bind(actor)
    .bind(owner)
    .bind(opening.as_ref().map(|terms| terms.severity))
    .bind(opening.as_ref().map(|terms| terms.default_due_on))
    .bind(opening.as_ref().map(|terms| terms.due_on))
    .bind(opening.as_ref().and_then(|terms| terms.due_reason))
    .execute(&mut **tx)
    .await
    .map_err(Error::InputStorage)?;
    Ok(())
}

/// The task `id` as `member` may read it: any task of the workspace with contribution across it,
/// otherwise only a task assigned to them.
pub(crate) async fn read(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    id: i64,
) -> Result<RemediationTask, Error> {
    let workspace = member.workspace_id.as_str();
    // A task whose assignee left has no owner: only a member who reads every task reads it.
    let owner = sqlx::query_scalar::<_, Option<String>>(
        "SELECT owner_member_id FROM remediation_tasks WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound)?;
    if member
        .contribution_scope()
        .is_some_and(|own| owner.as_deref() != Some(own))
    {
        return Err(Error::NotAssigned);
    }
    task(tx, workspace, id).await
}

/// Locks the vendor finding pointing at task `id` before the task row itself, matching the
/// finding-then-task order `open` takes them in. A no-op for non-vendor tasks.
async fn lock_vendor_finding(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    id: i64,
) -> Result<(), Error> {
    sqlx::query(
        "SELECT 1 FROM vendor_findings WHERE workspace_id = $1 AND remediation_task_id = $2 FOR UPDATE",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(())
}

/// Locks the parent data subject request pointing at task `id` before the task row itself,
/// matching the `data_subject_requests -> dsr_affected_systems / remediation_tasks` lock order
/// taken by DSR writers so concurrent task closure and DSR response/updates never deadlock.
/// A no-op for non-DSR tasks.
async fn lock_dsr_parent(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    id: i64,
) -> Result<(), Error> {
    sqlx::query(
        "SELECT 1
         FROM data_subject_requests d
         JOIN dsr_affected_systems s
           ON (s.workspace_id, s.dsr_id) = (d.workspace_id, d.id)
         WHERE s.workspace_id = $1 AND s.remediation_task_id = $2
         FOR UPDATE OF d",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(())
}

/// Updates the linked `dsr_affected_systems` row to `completed` and appends a non-PII
/// `system_task_closed` audit event when a DSR remediation task closes (by verified fix evidence
/// or by operator decision with a note).
async fn complete_dsr_system_on_task_close(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    actor_member_id: &str,
    task_id: i64,
    closed_by: &str,
    note: Option<&str>,
    overwrite_note: bool,
) -> Result<(), Error> {
    let updated = sqlx::query_as::<_, (i64, i64)>(&format!(
        "UPDATE dsr_affected_systems s
         SET execution_status = 'completed',
             completed_on = GREATEST(d.received_on, {TODAY_UTC}),
             note = CASE WHEN $4 THEN $3 ELSE COALESCE(s.note, $3) END
         FROM data_subject_requests d
         WHERE (d.workspace_id, d.id) = (s.workspace_id, s.dsr_id)
           AND s.workspace_id = $1
           AND s.remediation_task_id = $2
         RETURNING s.dsr_id, s.scope_entry_id"
    ))
    .bind(workspace)
    .bind(task_id)
    .bind(note)
    .bind(overwrite_note)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some((dsr_id, scope_entry_id)) = updated {
        sqlx::query(
            "UPDATE data_subject_requests
             SET updated_by_member_id = $3,
                 updated_at = statement_timestamp()
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace)
        .bind(dsr_id)
        .bind(actor_member_id)
        .execute(&mut **tx)
        .await?;
        sqlx::query(
            "INSERT INTO dsr_events (workspace_id, dsr_id, kind, actor_member_id, detail)
             VALUES (
                 $1,
                 $2,
                 'system_task_closed',
                 $3,
                 jsonb_build_object(
                     'taskId', $4::text,
                     'scopeEntryId', $5::text,
                     'closedBy', $6::text
                 )
             )",
        )
        .bind(workspace)
        .bind(dsr_id)
        .bind(actor_member_id)
        .bind(task_id.to_string())
        .bind(scope_entry_id.to_string())
        .bind(closed_by)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// Refuses a fix step on a task of the source `kind` by a member other than its assignee (`owner`,
/// none once the assignee left). Another member's task reads as not found to a member whose
/// contribution reaches only their own work. A source no fix closes is refused as such; on any
/// other, a member who reads every task is told only the assignee records the fix, and reassigns
/// the task to themselves first.
fn require_assignee(member: &Member, owner: Option<&str>, kind: SourceKind) -> Result<(), Error> {
    if member
        .contribution_scope()
        .is_some_and(|own| owner != Some(own))
    {
        Err(Error::NotAssigned)
    } else if !kind.supports_fix_document() {
        Err(Error::NotEligible)
    } else if owner != Some(member.member_id.as_str()) {
        Err(Error::NotAssignee)
    } else {
        Ok(())
    }
}

/// Who owns a fix document `member` uploads for task `id`: the member who assigned the task. The
/// task must be assigned to them, of a source that closes by a fix document, and still open
/// (unverified, so the assignee can record a first fix or replace one before verification).
pub(crate) async fn fix_document_owner(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    id: i64,
) -> Result<String, Error> {
    let (kind, owner, assigned_by, closed) =
        sqlx::query_as::<_, (SourceKind, Option<String>, String, bool)>(
            "SELECT source_kind, owner_member_id, assigned_by,
                    verified_at IS NOT NULL OR closure_note IS NOT NULL
             FROM remediation_tasks WHERE workspace_id = $1 AND id = $2 FOR SHARE",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::NotFound)?;
    require_assignee(member, owner.as_deref(), kind)?;
    if closed {
        return Err(Error::Conflict);
    }
    Ok(assigned_by)
}

/// Records or replaces the fix of a task whose source no run can verify, with its evidence
/// document. The task stays open until a member with program management verifies the fix
/// ([`verify`]); until then, its assignee may replace the recorded fix with another document
/// version, keeping every earlier fix in history. An automated source closes only by a later
/// complete passing run, never by a recorded fix. Only the task's assignee records or replaces it;
/// a member whose contribution reaches only their own work names a version they uploaded.
pub(crate) async fn fix(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    id: i64,
    document_id: i64,
    document_version: i32,
) -> Result<RemediationTask, Error> {
    let workspace = member.workspace_id.as_str();
    lock_vendor_finding(tx, workspace, id).await?;
    lock_dsr_parent(tx, workspace, id).await?;
    let (kind, recorded_id, recorded_version, verified, owner) =
        sqlx::query_as::<_, (SourceKind, Option<i64>, Option<i32>, bool, Option<String>)>(
            "SELECT source_kind, fix_document_id, fix_document_version, verified_at IS NOT NULL,
                    owner_member_id
             FROM remediation_tasks WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(workspace)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::NotFound)?;
    require_assignee(member, owner.as_deref(), kind)?;
    if let Some(recorded) = recorded_id.zip(recorded_version)
        && recorded == (document_id, document_version)
    {
        return task(tx, workspace, id).await;
    }
    if verified {
        return Err(Error::Conflict);
    }
    sqlx::query_scalar::<_, i32>(
        "SELECT version FROM evidence_document_versions
         WHERE workspace_id = $1 AND document_id = $2 AND version = $3
           AND ($4::text IS NULL OR uploaded_by_member_id = $4)
         FOR KEY SHARE",
    )
    .bind(workspace)
    .bind(document_id)
    .bind(document_version)
    .bind(member.contribution_scope())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound)?;
    sqlx::query(
        "UPDATE remediation_tasks SET fix_document_id = $3, fix_document_version = $4, fixed_by = $5,
             fixed_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(id)
    .bind(document_id)
    .bind(document_version)
    .bind(&member.member_id)
    .execute(&mut **tx)
    .await
    .map_err(Error::InputStorage)?;
    sqlx::query(
        "INSERT INTO remediation_task_history
             (workspace_id, task_id, kind, actor_member_id, fix_document_id, fix_document_version)
         VALUES ($1, $2, 'fixed', $3, $4, $5)",
    )
    .bind(workspace)
    .bind(id)
    .bind(&member.member_id)
    .bind(document_id)
    .bind(document_version)
    .execute(&mut **tx)
    .await
    .map_err(Error::InputStorage)?;
    task(tx, workspace, id).await
}

/// Sends a recorded fix back to the assignee with a reason so the task returns to open and the
/// assignee can record another fix. The returned fix document and reason stay in the task's
/// history. Refuses tasks that do not close by a fix document, have no recorded fix, or are
/// already verified.
pub(crate) async fn send_back(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    id: i64,
    reason: &str,
) -> Result<RemediationTask, Error> {
    let workspace = member.workspace_id.as_str();
    lock_vendor_finding(tx, workspace, id).await?;
    lock_dsr_parent(tx, workspace, id).await?;
    let (kind, document, version, verified) =
        sqlx::query_as::<_, (SourceKind, Option<i64>, Option<i32>, bool)>(
            "SELECT source_kind, fix_document_id, fix_document_version, verified_at IS NOT NULL
             FROM remediation_tasks WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(workspace)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::NotFound)?;
    if !kind.supports_fix_document() {
        return Err(Error::NotEligible);
    }
    if verified {
        return Err(Error::Conflict);
    }
    let (Some(document), Some(version)) = (document, version) else {
        return Err(Error::NotFixed);
    };
    sqlx::query(
        "UPDATE remediation_tasks
         SET fix_document_id = NULL, fix_document_version = NULL, fixed_by = NULL, fixed_at = NULL
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(id)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO remediation_task_history
             (workspace_id, task_id, kind, actor_member_id, fix_document_id, fix_document_version, note)
         VALUES ($1, $2, 'returned', $3, $4, $5, $6)",
    )
    .bind(workspace)
    .bind(id)
    .bind(&member.member_id)
    .bind(document)
    .bind(version)
    .bind(reason)
    .execute(&mut **tx)
    .await
    .map_err(Error::InputStorage)?;
    task(tx, workspace, id).await
}

/// Verifies the fix recorded on a task, which closes it: the separate step after its assignee
/// recorded the fix, by another member than the one who recorded it. The member who recorded it
/// verifies it only while no other member holds program management, and the task then reads as
/// self-verified. A task already verified is returned as it is; a task whose fix is not recorded
/// yet, or of a source that closes by a run or a decision, is refused.
pub(crate) async fn verify(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    id: i64,
) -> Result<RemediationTask, Error> {
    let workspace = member.workspace_id.as_str();
    lock_vendor_finding(tx, workspace, id).await?;
    lock_dsr_parent(tx, workspace, id).await?;
    let (kind, document, version, verified, fixer) =
        sqlx::query_as::<_, (SourceKind, Option<i64>, Option<i32>, bool, Option<String>)>(
            "SELECT source_kind, fix_document_id, fix_document_version, verified_at IS NOT NULL, fixed_by
             FROM remediation_tasks WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(workspace)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::NotFound)?;
    if !kind.supports_fix_document() {
        return Err(Error::NotEligible);
    }
    if verified {
        return if document.is_some() {
            task(tx, workspace, id).await
        } else {
            Err(Error::Conflict)
        };
    }
    let (Some(document), Some(version)) = (document, version) else {
        return Err(Error::NotFixed);
    };
    if fixer.as_deref() == Some(member.member_id.as_str())
        && sqlx::query_scalar::<_, bool>(&format!("SELECT {}", another_verifier("$2")))
            .bind(workspace)
            .bind(&member.member_id)
            .fetch_one(&mut **tx)
            .await?
    {
        return Err(Error::SelfVerification);
    }
    sqlx::query(
        "UPDATE remediation_tasks SET verified_by = $3, verified_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(id)
    .bind(&member.member_id)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO remediation_task_history
             (workspace_id, task_id, kind, actor_member_id, fix_document_id, fix_document_version)
         VALUES ($1, $2, 'verified', $3, $4, $5)",
    )
    .bind(workspace)
    .bind(id)
    .bind(&member.member_id)
    .bind(document)
    .bind(version)
    .execute(&mut **tx)
    .await?;
    if kind == SourceKind::DataSubjectRequest {
        let doc_note = sqlx::query_scalar::<_, String>(
            "SELECT title FROM evidence_documents WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace)
        .bind(document)
        .fetch_optional(&mut **tx)
        .await?
        .map(|title| format!("Verified fix document: {title}"));
        complete_dsr_system_on_task_close(
            tx,
            workspace,
            &member.member_id,
            id,
            "evidence",
            doc_note.as_deref(),
            false,
        )
        .await?;
    }
    task(tx, workspace, id).await
}

#[derive(FromRow)]
struct CloseTask {
    source_kind: SourceKind,
    closure_note: Option<String>,
    failure_check_id: Option<String>,
    verified_at: Option<DateTime<Utc>>,
    proof_check_id: Option<String>,
    fix_document_id: Option<i64>,
}

/// Closes a task whose source closes by decision, or a connector task whose connector is
/// disconnected (without proof), with the operator's written reason. A replay with the same note
/// returns the task; a different note, an already-proven connector task, a task whose connector is
/// still connected, or a task of any other source is refused.
pub(crate) async fn close(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    id: i64,
    note: &str,
) -> Result<RemediationTask, Error> {
    let workspace = member.workspace_id.as_str();
    lock_vendor_finding(tx, workspace, id).await?;
    lock_dsr_parent(tx, workspace, id).await?;
    let CloseTask {
        source_kind: kind,
        closure_note: recorded,
        failure_check_id,
        verified_at,
        proof_check_id,
        fix_document_id,
    } = sqlx::query_as::<_, CloseTask>(
        "SELECT source_kind, closure_note, failure_check_id, verified_at, proof_check_id,
                fix_document_id
         FROM remediation_tasks WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound)?;
    if let Some(recorded) = recorded {
        return if recorded == note {
            task(tx, workspace, id).await
        } else {
            Err(Error::Conflict)
        };
    }
    match kind.closed_by() {
        ClosedBy::Decision => {
            if fix_document_id.is_some() && verified_at.is_none() {
                return Err(Error::FixRecorded);
            }
            if verified_at.is_some() {
                return Err(Error::Conflict);
            }
            sqlx::query(
                "UPDATE remediation_tasks SET closure_note = $3, verified_by = $4, verified_at = statement_timestamp()
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace)
            .bind(id)
            .bind(note)
            .bind(&member.member_id)
            .execute(&mut **tx)
            .await
            .map_err(Error::InputStorage)?;
            sqlx::query(
                "INSERT INTO remediation_task_history (workspace_id, task_id, kind, actor_member_id, note)
                 VALUES ($1, $2, 'verified', $3, $4)",
            )
            .bind(workspace)
            .bind(id)
            .bind(&member.member_id)
            .bind(note)
            .execute(&mut **tx)
            .await
            .map_err(Error::InputStorage)?;
            if kind == SourceKind::DataSubjectRequest {
                complete_dsr_system_on_task_close(
                    tx,
                    workspace,
                    &member.member_id,
                    id,
                    "decision",
                    Some(note),
                    true,
                )
                .await?;
            }
            task(tx, workspace, id).await
        }
        ClosedBy::Run => {
            if verified_at.is_some() || proof_check_id.is_some() {
                return Err(Error::Conflict);
            }
            if kind == SourceKind::ConnectorCheck
                && let Some(check_id) = failure_check_id.as_deref()
            {
                let proven = sqlx::query_scalar::<_, Option<String>>(
                    "SELECT connector_check_fixed_by($1, $2)",
                )
                .bind(workspace)
                .bind(check_id)
                .fetch_one(&mut **tx)
                .await?;
                if proven.is_some() {
                    return Err(Error::Conflict);
                }
            }
            let provider = match kind {
                SourceKind::GithubScheduledCheck => Some("github".to_owned()),
                SourceKind::ConnectorCheck => match failure_check_id.as_deref() {
                    Some(check_id) => {
                        sqlx::query_scalar::<_, String>(
                            "SELECT provider FROM connector_check_records
                             WHERE workspace_id = $1 AND check_id = $2
                               AND target_id NOT LIKE 'prowler:%'",
                        )
                        .bind(workspace)
                        .bind(check_id)
                        .fetch_optional(&mut **tx)
                        .await?
                    }
                    None => None,
                },
                _ => None,
            };
            let Some(provider) = provider else {
                return Err(Error::ConnectorConnected);
            };
            let disconnected_at = if provider == "slack" {
                // Disconnecting Slack deletes its `slack_connections` row, so locking
                // `slack_connections` acquires no lock while disconnected. Serialize against
                // `slack_connector::store::{connect, disconnect}` on the `workspaces` row, which
                // always exists: `FOR SHARE` conflicts with the `FOR NO KEY UPDATE` lock taken on
                // Slack connect/disconnect, and under Read Committed the following
                // `connector_disconnected_at` query reads a fresh statement snapshot after any
                // concurrent reconnect commits (PostgreSQL Explicit Locking & Read Committed docs:
                // https://www.postgresql.org/docs/current/explicit-locking.html#LOCKING-ROWS
                // https://www.postgresql.org/docs/current/transaction-iso.html#XACT-READ-COMMITTED).
                sqlx::query("SELECT 1 FROM workspaces WHERE id = $1 FOR SHARE")
                    .bind(workspace)
                    .execute(&mut **tx)
                    .await?;
                sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
                    "SELECT connector_disconnected_at($1, 'slack')",
                )
                .bind(workspace)
                .fetch_one(&mut **tx)
                .await?
            } else {
                // Hold the connector inventory row FOR SHARE so a concurrent reconnect serializes
                // with closing a task without proof.
                sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
                    "SELECT disconnected_at FROM connector_inventory
                     WHERE workspace_id = $1 AND provider = $2 FOR SHARE",
                )
                .bind(workspace)
                .bind(&provider)
                .fetch_optional(&mut **tx)
                .await?
                .flatten()
            };
            let Some(disconnected_at) = disconnected_at else {
                return Err(Error::ConnectorConnected);
            };
            sqlx::query(
                "UPDATE remediation_tasks
                 SET closure_note = $3, closed_connector_disconnected_at = $4,
                     verified_by = $5, verified_at = statement_timestamp()
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace)
            .bind(id)
            .bind(note)
            .bind(disconnected_at)
            .bind(&member.member_id)
            .execute(&mut **tx)
            .await
            .map_err(Error::InputStorage)?;
            sqlx::query(
                "INSERT INTO remediation_task_history (workspace_id, task_id, kind, actor_member_id, note)
                 VALUES ($1, $2, 'closed_without_proof', $3, $4)",
            )
            .bind(workspace)
            .bind(id)
            .bind(&member.member_id)
            .bind(note)
            .execute(&mut **tx)
            .await
            .map_err(Error::InputStorage)?;
            access::event(
                tx,
                workspace,
                &member.member_id,
                "remediation_closed_without_proof",
                failure_check_id.as_deref(),
            )
            .await?;
            task(tx, workspace, id).await
        }
        _ => Err(Error::NotEligible),
    }
}

/// A connector remediation task closed without proof while its connector was disconnected,
/// shown alongside the failed check in auditor engagement views and handoffs.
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

/// Closed-without-proof connector remediation tasks following `check_id` in `workspace`, oldest
/// first.
pub async fn closures_without_proof(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    check_id: &str,
) -> Result<Vec<RemediationClosureWithoutProof>, sqlx::Error> {
    let sql = format!(
        "SELECT task.id::text AS task_id,
                task.failure_check_id,
                COALESCE(first_failure.checked_at, failure.checked_at, task.opened_at) AS failed_at,
                task.opened_at,
                task.due_on,
                task.closed_connector_disconnected_at AS connector_disconnected_at,
                task.verified_at AS closed_at,
                {closed_by} AS closed_by,
                task.closure_note AS reason
         FROM remediation_tasks task
         JOIN checks selected
           ON (selected.workspace_id, selected.id) = (task.workspace_id, $2)
         LEFT JOIN checks failure
           ON (failure.workspace_id, failure.id) = (task.workspace_id, task.failure_check_id)
         LEFT JOIN checks first_failure
           ON (first_failure.workspace_id, first_failure.id) = (task.workspace_id, task.first_failure_check_id)
         WHERE task.workspace_id = $1
           AND task.source_kind IN ('connector_check', 'github_scheduled_check')
           AND task.closure_note IS NOT NULL
           AND task.verified_at IS NOT NULL
           AND task.failure_check_id IS NOT NULL
           AND (
               task.failure_check_id = $2
               OR task.first_failure_check_id = $2
               OR (
                   task.source_kind = 'connector_check'
                   AND task.source_id = connector_check_subject($1, $2)
                   AND selected.status = 'failed'
                   AND (
                       selected.checked_at <= task.verified_at
                       OR (failure.checked_at IS NOT NULL AND selected.checked_at <= failure.checked_at)
                   )
                   AND (first_failure.checked_at IS NULL OR selected.checked_at >= first_failure.checked_at)
               )
           )
         ORDER BY task.verified_at, task.id",
        closed_by = person_json("$1", "task.verified_by"),
    );
    sqlx::query_as::<_, RemediationClosureWithoutProof>(&sql)
        .bind(workspace)
        .bind(check_id)
        .fetch_all(&mut **tx)
        .await
}

async fn task(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    id: i64,
) -> Result<RemediationTask, Error> {
    sqlx::query_as(&format!("{} AND task.id = $2", task_select()))
        .bind(workspace)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::NotFound)
}

/// Parameters for opening a remediation task backing a nonconformity.
pub struct NonconformityTaskInput<'a> {
    pub nonconformity_id: i64,
    pub owner_member_id: &'a str,
    pub severity: Severity,
    pub default_due_on: NaiveDate,
    pub due_on: NaiveDate,
    pub due_reason: Option<&'a str>,
}

/// Opens the backing remediation task for a nonconformity inside the caller's transaction.
pub async fn open_nonconformity(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    input: NonconformityTaskInput<'_>,
) -> Result<i64, sqlx::Error> {
    let workspace = member.workspace_id.as_str();
    let actor = member.member_id.as_str();
    let source_id = input.nonconformity_id.to_string();
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO remediation_tasks
             (workspace_id, source_kind, source_id, owner_member_id, opened_by, assigned_by,
              severity, default_due_on, due_on, due_reason)
         VALUES ($1, 'nonconformity', $2, $3, $4, $4, $5, $6, $7, $8)
         RETURNING id",
    )
    .bind(workspace)
    .bind(&source_id)
    .bind(input.owner_member_id)
    .bind(actor)
    .bind(input.severity)
    .bind(input.default_due_on)
    .bind(input.due_on)
    .bind(input.due_reason)
    .fetch_one(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO remediation_task_history
             (workspace_id, task_id, kind, actor_member_id, owner_member_id, severity,
              default_due_on, due_on, due_reason)
         VALUES ($1, $2, 'assigned', $3, $4, $5, $6, $7, $8)",
    )
    .bind(workspace)
    .bind(id)
    .bind(actor)
    .bind(input.owner_member_id)
    .bind(input.severity)
    .bind(input.default_due_on)
    .bind(input.due_on)
    .bind(input.due_reason)
    .execute(&mut **tx)
    .await?;
    Ok(id)
}

/// Syncs owner and due date changes from a nonconformity revision onto its backing remediation task.
pub async fn update_nonconformity_task(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    actor: &str,
    task_id: i64,
    owner_member_id: &str,
    due_on: NaiveDate,
    due_reason: Option<&str>,
) -> Result<(), sqlx::Error> {
    let previous_owner = sqlx::query_scalar::<_, Option<String>>(
        "SELECT owner_member_id FROM remediation_tasks
         WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(workspace)
    .bind(task_id)
    .fetch_optional(&mut **tx)
    .await?
    .flatten();
    let owner_changed = previous_owner.as_deref() != Some(owner_member_id);
    sqlx::query(
        "UPDATE remediation_tasks
         SET owner_member_id = $3,
             due_on = $4,
             due_reason = $5,
             assigned_by = CASE WHEN $6 THEN $7 ELSE assigned_by END,
             assigned_at = CASE WHEN $6 THEN statement_timestamp() ELSE assigned_at END
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(task_id)
    .bind(owner_member_id)
    .bind(due_on)
    .bind(due_reason)
    .bind(owner_changed)
    .bind(actor)
    .execute(&mut **tx)
    .await?;
    if owner_changed {
        sqlx::query(
            "INSERT INTO remediation_task_history
                 (workspace_id, task_id, kind, actor_member_id, owner_member_id, due_on, due_reason)
             VALUES ($1, $2, 'assigned', $3, $4, $5, $6)",
        )
        .bind(workspace)
        .bind(task_id)
        .bind(actor)
        .bind(owner_member_id)
        .bind(due_on)
        .bind(due_reason)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// Closes the backing remediation task when an independent effectiveness review confirms closure.
pub async fn close_nonconformity_task(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    reviewer_member_id: &str,
    task_id: i64,
    closure_note: &str,
) -> Result<(), sqlx::Error> {
    let updated = sqlx::query(
        "UPDATE remediation_tasks
         SET closure_note = $3, verified_by = $4, verified_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2 AND verified_at IS NULL",
    )
    .bind(workspace)
    .bind(task_id)
    .bind(closure_note)
    .bind(reviewer_member_id)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if updated > 0 {
        sqlx::query(
            "INSERT INTO remediation_task_history
                 (workspace_id, task_id, kind, actor_member_id, note)
             VALUES ($1, $2, 'verified', $3, $4)",
        )
        .bind(workspace)
        .bind(task_id)
        .bind(reviewer_member_id)
        .bind(closure_note)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// Outcome of reassigning an open DSR affected-system remediation task.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReassignDsrTaskResult {
    Updated,
    Unchanged,
    AlreadyClosed,
    FixRecorded,
    NotFound,
}

/// Opens a remediation task for one affected system of an accepted data subject request inside
/// the caller's transaction. Uses the DSR's GDPR statutory deadline as `due_on` with no invented
/// CVSS severity.
pub async fn open_dsr_system_task(
    connection: &mut PgConnection,
    workspace: &str,
    actor: &str,
    dsr_id: i64,
    scope_entry_id: i64,
    owner_member_id: &str,
    due_on: NaiveDate,
) -> Result<i64, sqlx::Error> {
    let source_id = format!("{dsr_id}:{scope_entry_id}");
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO remediation_tasks
             (workspace_id, source_kind, source_id, owner_member_id, opened_by, assigned_by, due_on)
         VALUES ($1, 'data_subject_request', $2, $3, $4, $4, $5)
         RETURNING id",
    )
    .bind(workspace)
    .bind(&source_id)
    .bind(owner_member_id)
    .bind(actor)
    .bind(due_on)
    .fetch_one(&mut *connection)
    .await?;
    sqlx::query(
        "INSERT INTO remediation_task_history
             (workspace_id, task_id, kind, actor_member_id, owner_member_id, due_on)
         VALUES ($1, $2, 'assigned', $3, $4, $5)",
    )
    .bind(workspace)
    .bind(id)
    .bind(actor)
    .bind(owner_member_id)
    .bind(due_on)
    .execute(&mut *connection)
    .await?;
    Ok(id)
}

/// Reassigns an open DSR affected-system remediation task whose fix has not yet been recorded.
pub async fn reassign_dsr_system_task(
    connection: &mut PgConnection,
    workspace: &str,
    actor: &str,
    task_id: i64,
    owner_member_id: &str,
) -> Result<ReassignDsrTaskResult, sqlx::Error> {
    let Some((current_owner, fixed, closed)) =
        sqlx::query_as::<_, (Option<String>, bool, bool)>(
            "SELECT owner_member_id, fixed_at IS NOT NULL, verified_at IS NOT NULL
             FROM remediation_tasks
             WHERE workspace_id = $1 AND id = $2 AND source_kind = 'data_subject_request'
             FOR UPDATE",
        )
        .bind(workspace)
        .bind(task_id)
        .fetch_optional(&mut *connection)
        .await?
    else {
        return Ok(ReassignDsrTaskResult::NotFound);
    };
    if closed {
        return Ok(ReassignDsrTaskResult::AlreadyClosed);
    }
    if current_owner.as_deref() == Some(owner_member_id) {
        return Ok(ReassignDsrTaskResult::Unchanged);
    }
    if fixed {
        return Ok(ReassignDsrTaskResult::FixRecorded);
    }
    sqlx::query(
        "UPDATE remediation_tasks
         SET owner_member_id = $3,
             assigned_by = $4,
             assigned_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(task_id)
    .bind(owner_member_id)
    .bind(actor)
    .execute(&mut *connection)
    .await?;
    sqlx::query(
        "INSERT INTO remediation_task_history
             (workspace_id, task_id, kind, actor_member_id, owner_member_id)
         VALUES ($1, $2, 'assigned', $3, $4)",
    )
    .bind(workspace)
    .bind(task_id)
    .bind(actor)
    .bind(owner_member_id)
    .execute(&mut *connection)
    .await?;
    Ok(ReassignDsrTaskResult::Updated)
}

/// Updates `due_on` on every still-open remediation task linked to a data subject request when
/// its statutory deadline changes (e.g. Art. 12(3) extension or resumed ID-verification pause).
pub async fn sync_dsr_task_due_dates(
    connection: &mut PgConnection,
    workspace: &str,
    dsr_id: i64,
    due_on: NaiveDate,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH locked AS MATERIALIZED (
             SELECT t.id
             FROM dsr_affected_systems s
             JOIN remediation_tasks t
               ON (t.workspace_id, t.id) = (s.workspace_id, s.remediation_task_id)
             WHERE s.workspace_id = $1
               AND s.dsr_id = $2
               AND t.source_kind = 'data_subject_request'
               AND t.verified_at IS NULL
             ORDER BY t.id ASC
             FOR UPDATE OF t
         )
         UPDATE remediation_tasks t
         SET due_on = $3
         FROM locked
         WHERE t.workspace_id = $1 AND t.id = locked.id",
    )
    .bind(workspace)
    .bind(dsr_id)
    .bind(due_on)
    .execute(&mut *connection)
    .await?;
    Ok(())
}
