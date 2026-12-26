use std::{collections::BTreeSet, io, num::NonZeroU64};

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::HeaderMap,
};
use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_core::email_page::RowIcon;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, Postgres, Transaction, types::Json as DbJson};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    check_review::exceptions::undecidable::undecidable_ids,
    config::{DueSoonWindow, invalid_setting, setting},
    connector_contract::Provider,
    connector_coverage::{GoogleWorkspaceConfig, routes::Configs},
    control_register::{PAGE_SIZE, policies::distribution, work_date_state},
    errors, github_inventory,
    people::{self, NamesPeople, PersonRef, person_json},
    route_guard::{self, ADMINISTER, Admits, MANAGE_PROGRAM, READ_TESTS},
    test_catalog_routes::{
        AwsConfig, AzureConfig, EntraConfig, GoogleCloudConfig, JumpcloudConfig, OktaConfig,
        PlatformConfigs, RipplingConfig,
    },
    test_title_search,
};
use sources::{
    SOURCES, check_results::UNPROVEN_CHECKS, exception_decisions, review_follow_ups, setup,
};

pub mod bulk;
pub mod sources;

const DUE_SOON_SETTING: &str = "OPEN_COMPLIANCE_DUE_SOON_DAYS";

/// The kinds of work a member can be asked to do. Each kind has one module under `sources`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WorkKind {
    ControlReview,
    EvidenceRequest,
    RemediationTask,
    ExceptionDecision,
    ExpiredException,
    PolicyAcknowledgement,
    Finding,
    Engagement,
    VendorReview,
    VendorCertificate,
    VendorAgreementRenewal,
    /// Public signals of a vendor that changed and that nobody has seen yet.
    VendorSignalChange,
    FailedCheck,
    InsufficientEvidence,
    PolicyApproval,
    ControlOwner,
    RiskOwner,
    ConnectorAttention,
    RiskAcceptanceDecision,
    RiskAcceptanceReview,
    RiskOwnerAcceptance,
    ManagementReview,
    InternalAudit,
    CorrectiveAction,
    ReviewFollowUp,
    SetupEvidence,
    SetupPolicy,
    SetupStep,
    ProcessingActivity,
    DataSubjectRequest,
    Vulnerability,
    ChangeRecord,
    SecurityIncident,
    /// The next report of a law to an authority about an incident.
    IncidentReport,
    IncidentFollowUp,
    PolicyAcknowledgementsOverdue,
    PolicyAcknowledgementRenewal,
    Training,
    /// A comment on a record mentions the member.
    Mention,
    /// A free-form task program management wrote.
    AdHocTask,
    /// A leaver whose access removal or offboarding task is past its deadline.
    OffboardingOverdue,
    /// A person who left and whose app membership is still open.
    LeaverMembership,
    /// Open steps of a new hire's checklist the member owns, or overdue ones nobody owns.
    NewHireStep,
    /// An access review with accounts to finish, or that waits for its sign-off.
    AccessReview,
    /// Something an auditor asked for, waiting for its owner, its sender or the auditor.
    AuditRequest,
    /// Evidence submitted for a request, waiting for its review.
    EvidenceReview,
    /// A change waiting for an approver.
    ChangeApproval,
    /// A proposed acceptance or false positive of a vulnerability, waiting for a second person.
    VulnerabilityDecision,
    /// An unfinished action of a risk's treatment plan.
    RiskTreatmentItem,
    /// The periodic review of an open risk.
    RiskReview,
    /// The periodic review of a policy in force.
    PolicyReview,
    /// An approved policy nobody published yet.
    PolicyPublication,
    /// A policy whose review asked for changes.
    PolicyChanges,
    /// A proposed exception to a policy, waiting for a second person.
    PolicyExceptionDecision,
    /// An approved exception to a policy near its last day.
    PolicyExceptionEnding,
    /// A document that waits for the member's signature.
    DocumentSignature,
    /// A DPIA, a transfer assessment or a DPIA screening that waits for the named approver.
    PrivacyApproval,
    /// The next review of an AI system.
    AiSystemReview,
    /// The next review of a legal or contractual obligation.
    ObligationReview,
    /// The next review of a process in the business impact analysis.
    ProcessReview,
    /// The next review of a data protection impact assessment.
    DpiaReview,
    /// The next review of a transfer assessment.
    TransferAssessmentReview,
    /// An open action a management review decided.
    ManagementReviewAction,
    /// The member states the settings of their own work computer.
    DeviceStatement,
}

impl WorkKind {
    const ALL: [Self; 64] = [
        Self::ControlReview,
        Self::EvidenceRequest,
        Self::RemediationTask,
        Self::ExceptionDecision,
        Self::ExpiredException,
        Self::PolicyAcknowledgement,
        Self::Finding,
        Self::Engagement,
        Self::VendorReview,
        Self::VendorCertificate,
        Self::VendorAgreementRenewal,
        Self::VendorSignalChange,
        Self::FailedCheck,
        Self::InsufficientEvidence,
        Self::PolicyApproval,
        Self::ControlOwner,
        Self::RiskOwner,
        Self::ConnectorAttention,
        Self::RiskAcceptanceDecision,
        Self::RiskAcceptanceReview,
        Self::RiskOwnerAcceptance,
        Self::ManagementReview,
        Self::InternalAudit,
        Self::CorrectiveAction,
        Self::ReviewFollowUp,
        Self::SetupEvidence,
        Self::SetupPolicy,
        Self::SetupStep,
        Self::ProcessingActivity,
        Self::DataSubjectRequest,
        Self::Vulnerability,
        Self::ChangeRecord,
        Self::SecurityIncident,
        Self::IncidentReport,
        Self::IncidentFollowUp,
        Self::PolicyAcknowledgementsOverdue,
        Self::PolicyAcknowledgementRenewal,
        Self::Training,
        Self::Mention,
        Self::AdHocTask,
        Self::OffboardingOverdue,
        Self::LeaverMembership,
        Self::NewHireStep,
        Self::AccessReview,
        Self::AuditRequest,
        Self::EvidenceReview,
        Self::ChangeApproval,
        Self::VulnerabilityDecision,
        Self::RiskTreatmentItem,
        Self::RiskReview,
        Self::PolicyReview,
        Self::PolicyPublication,
        Self::PolicyChanges,
        Self::PolicyExceptionDecision,
        Self::PolicyExceptionEnding,
        Self::DocumentSignature,
        Self::PrivacyApproval,
        Self::AiSystemReview,
        Self::ObligationReview,
        Self::ProcessReview,
        Self::DpiaReview,
        Self::TransferAssessmentReview,
        Self::ManagementReviewAction,
        Self::DeviceStatement,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ControlReview => "control_review",
            Self::EvidenceRequest => "evidence_request",
            Self::RemediationTask => "remediation_task",
            Self::ExceptionDecision => "exception_decision",
            Self::ExpiredException => "expired_exception",
            Self::PolicyAcknowledgement => "policy_acknowledgement",
            Self::Finding => "finding",
            Self::Engagement => "engagement",
            Self::VendorReview => "vendor_review",
            Self::VendorCertificate => "vendor_certificate",
            Self::VendorAgreementRenewal => "vendor_agreement_renewal",
            Self::VendorSignalChange => "vendor_signal_change",
            Self::FailedCheck => "failed_check",
            Self::InsufficientEvidence => "insufficient_evidence",
            Self::PolicyApproval => "policy_approval",
            Self::ControlOwner => "control_owner",
            Self::RiskOwner => "risk_owner",
            Self::ConnectorAttention => "connector_attention",
            Self::RiskAcceptanceDecision => "risk_acceptance_decision",
            Self::RiskAcceptanceReview => "risk_acceptance_review",
            Self::RiskOwnerAcceptance => "risk_owner_acceptance",
            Self::ManagementReview => "management_review",
            Self::InternalAudit => "internal_audit",
            Self::CorrectiveAction => "corrective_action",
            Self::ReviewFollowUp => "review_follow_up",
            Self::SetupEvidence => "setup_evidence",
            Self::SetupPolicy => "setup_policy",
            Self::SetupStep => "setup_step",
            Self::ProcessingActivity => "processing_activity",
            Self::DataSubjectRequest => "data_subject_request",
            Self::Vulnerability => "vulnerability",
            Self::ChangeRecord => "change_record",
            Self::SecurityIncident => "security_incident",
            Self::IncidentReport => "incident_report",
            Self::IncidentFollowUp => "incident_follow_up",
            Self::PolicyAcknowledgementsOverdue => "policy_acknowledgements_overdue",
            Self::PolicyAcknowledgementRenewal => "policy_acknowledgement_renewal",
            Self::Training => "training",
            Self::Mention => "mention",
            Self::AdHocTask => "ad_hoc_task",
            Self::OffboardingOverdue => "offboarding_overdue",
            Self::LeaverMembership => "leaver_membership",
            Self::NewHireStep => "new_hire_step",
            Self::AccessReview => "access_review",
            Self::AuditRequest => "audit_request",
            Self::EvidenceReview => "evidence_review",
            Self::ChangeApproval => "change_approval",
            Self::VulnerabilityDecision => "vulnerability_decision",
            Self::RiskTreatmentItem => "risk_treatment_item",
            Self::RiskReview => "risk_review",
            Self::PolicyReview => "policy_review",
            Self::PolicyPublication => "policy_publication",
            Self::PolicyChanges => "policy_changes",
            Self::PolicyExceptionDecision => "policy_exception_decision",
            Self::PolicyExceptionEnding => "policy_exception_ending",
            Self::DocumentSignature => "document_signature",
            Self::PrivacyApproval => "privacy_approval",
            Self::AiSystemReview => "ai_system_review",
            Self::ObligationReview => "obligation_review",
            Self::ProcessReview => "process_review",
            Self::DpiaReview => "dpia_review",
            Self::TransferAssessmentReview => "transfer_assessment_review",
            Self::ManagementReviewAction => "management_review_action",
            Self::DeviceStatement => "device_statement",
        }
    }

    pub(crate) fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == value)
    }
}

/// Which slice of open work the queue reads.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WorkScope {
    /// The signed-in member's own open work (available to every member).
    #[default]
    Mine,
    /// Open work across the workspace (program managers only).
    Everyone,
    /// Open work whose owner left or may no longer hold it (program managers only).
    NoOwner,
}

/// What the member does to complete one kind of work. The web renders it as the row's button.
#[derive(Clone, Copy, Deserialize, Serialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WorkAction {
    ReviewControl,
    UploadEvidence,
    OpenCheck,
    DecideException,
    AcknowledgePolicy,
    RecordReport,
    /// Record a retest of a finding that already has a report.
    RecordRetest,
    /// Open a remediation task for a confirmed finding that has none.
    AssignRemediation,
    ReviewAudit,
    RecordVendorReview,
    RenewVendorAgreement,
    /// Look at what changed in a vendor's public signals and mark it as seen.
    ReviewVendorSignals,
    ReviewPolicy,
    AssignOwner,
    OpenConnection,
    /// Verify the fix an assignee recorded on a remediation task, which closes it.
    VerifyFix,
    DecideRiskAcceptance,
    ReviewRiskAcceptance,
    AcceptResidualRisk,
    OpenManagementReview,
    OpenInternalAudit,
    OpenCorrectiveAction,
    Respond,
    CollectEvidence,
    PublishPolicy,
    CompleteSetup,
    OpenProcessingActivity,
    OpenDataSubjectRequest,
    OpenVulnerability,
    OpenChangeRecord,
    /// Record that an approved change was carried out.
    ImplementChange,
    OpenIncident,
    OpenIncidentFollowUp,
    SendReminders,
    StartRenewal,
    CompleteTraining,
    /// Complete a free-form task.
    CompleteTask,
    /// Open the leaver's offboarding record and confirm what was removed.
    OpenOffboarding,
    /// Deactivate the leaver on the Members page.
    CloseMembership,
    /// Open the new hire's checklist and confirm what is done.
    OpenNewHire,
    /// Decide the accounts of an access review and record what was removed or changed.
    ReviewAccess,
    /// Sign a finished access review off.
    SignOffAccessReview,
    /// Prepare the answer to an auditor's request.
    AnswerAuditRequest,
    /// Send a prepared answer to the audit team.
    SendAuditAnswer,
    /// Accept or return the organization's answer to an audit request.
    DecideAuditAnswer,
    ReviewEvidence,
    ApproveChange,
    DecideVulnerabilityAcceptance,
    ConfirmFalsePositive,
    OpenRiskTreatment,
    ReviewRisk,
    RecordPolicyReview,
    DecidePolicyException,
    RenewPolicyException,
    RevisePolicy,
    SignDocument,
    ReviewGovernanceRecord,
    ReviewPrivacyAssessment,
    ApprovePrivacyAssessment,
    CompleteManagementReviewAction,
    StateOwnComputer,
}

impl WorkAction {
    const fn as_str(self) -> &'static str {
        match self {
            Self::ReviewControl => "review_control",
            Self::UploadEvidence => "upload_evidence",
            Self::OpenCheck => "open_check",
            Self::DecideException => "decide_exception",
            Self::AcknowledgePolicy => "acknowledge_policy",
            Self::RecordReport => "record_report",
            Self::RecordRetest => "record_retest",
            Self::AssignRemediation => "assign_remediation",
            Self::ReviewAudit => "review_audit",
            Self::RecordVendorReview => "record_vendor_review",
            Self::RenewVendorAgreement => "renew_vendor_agreement",
            Self::ReviewVendorSignals => "review_vendor_signals",
            Self::ReviewPolicy => "review_policy",
            Self::AssignOwner => "assign_owner",
            Self::OpenConnection => "open_connection",
            Self::VerifyFix => "verify_fix",
            Self::DecideRiskAcceptance => "decide_risk_acceptance",
            Self::ReviewRiskAcceptance => "review_risk_acceptance",
            Self::AcceptResidualRisk => "accept_residual_risk",
            Self::OpenManagementReview => "open_management_review",
            Self::OpenInternalAudit => "open_internal_audit",
            Self::OpenCorrectiveAction => "open_corrective_action",
            Self::Respond => "respond",
            Self::CollectEvidence => "collect_evidence",
            Self::PublishPolicy => "publish_policy",
            Self::CompleteSetup => "complete_setup",
            Self::OpenProcessingActivity => "open_processing_activity",
            Self::OpenDataSubjectRequest => "open_data_subject_request",
            Self::OpenVulnerability => "open_vulnerability",
            Self::OpenChangeRecord => "open_change_record",
            Self::ImplementChange => "implement_change",
            Self::OpenIncident => "open_incident",
            Self::OpenIncidentFollowUp => "open_incident_follow_up",
            Self::SendReminders => "send_reminders",
            Self::StartRenewal => "start_renewal",
            Self::CompleteTraining => "complete_training",
            Self::CompleteTask => "complete_task",
            Self::OpenOffboarding => "open_offboarding",
            Self::CloseMembership => "close_membership",
            Self::OpenNewHire => "open_new_hire",
            Self::ReviewAccess => "review_access",
            Self::SignOffAccessReview => "sign_off_access_review",
            Self::AnswerAuditRequest => "answer_audit_request",
            Self::SendAuditAnswer => "send_audit_answer",
            Self::DecideAuditAnswer => "decide_audit_answer",
            Self::ReviewEvidence => "review_evidence",
            Self::ApproveChange => "approve_change",
            Self::DecideVulnerabilityAcceptance => "decide_vulnerability_acceptance",
            Self::ConfirmFalsePositive => "confirm_false_positive",
            Self::OpenRiskTreatment => "open_risk_treatment",
            Self::ReviewRisk => "review_risk",
            Self::RecordPolicyReview => "record_policy_review",
            Self::DecidePolicyException => "decide_policy_exception",
            Self::RenewPolicyException => "renew_policy_exception",
            Self::RevisePolicy => "revise_policy",
            Self::SignDocument => "sign_document",
            Self::ReviewGovernanceRecord => "review_governance_record",
            Self::ReviewPrivacyAssessment => "review_privacy_assessment",
            Self::ApprovePrivacyAssessment => "approve_privacy_assessment",
            Self::CompleteManagementReviewAction => "complete_management_review_action",
            Self::StateOwnComputer => "state_own_computer",
        }
    }
}

/// What one kind of work contributes to a member's queue. A new work type is one `Source`
/// in its own module under `sources`, listed once in `sources::SOURCES`.
pub struct Source {
    pub kind: WorkKind,
    /// The one action that completes this kind of work.
    pub(crate) action: WorkAction,
    /// Who can be asked to do this kind of work, by the permission matrix: the members its action
    /// admits. A member it does not admit never sees it.
    pub asks: Admits,
    /// Whether the member's items of this source in one group are one row with their count: the
    /// same task across many records, which the web opens as the register filtered to them.
    pub(crate) grouped: bool,
    /// SQL returning the member's open items. `$1` is the workspace ID and `$2` the member ID;
    /// `$9` holds the pending exception proposals the queue reads that can no longer be decided;
    /// `$10` holds GitHub organization rule IDs and `$11` the current GitHub installation ID;
    /// `$12` holds superseded review follow-up IDs; `$13..$15` and `$19` hold precomputed open
    /// setup step columns (`id`, `title`, `detail`, `parent_id`); `$16..$18` hold active shipped
    /// frameworks' required policy entries (`entry_id`, `policy_title`, `unconditional`).
    /// Columns, in any order: `id`, `parent_id`, `revision`, `check_id`, `evidence_revision_digest`,
    /// `title`, `detail`, `due_on`, `waiting_since`, `owner_member_id`, `owner_active`,
    /// `can_move_due_date`, plus an optional `state_override` text column for timestamp-clock
    /// sources (`change_record` and `security_incident`) whose UTC instant or workspace hour
    /// window overrides date-based state classification. `due_on` is a deadline; `waiting_since`
    /// is the instant the member was asked, for work that has no deadline. A source sets at most one
    /// of the two and returns `NULL::date` or `NULL::timestamptz` for the other. Items that are done or withdrawn are
    /// not returned.
    pub items: fn() -> String,
    /// Open items across the workspace for `scope=everyone`, or `None` when a source stays
    /// `mine`-only (for example external reviewer engagements).
    pub(crate) everyone_items: Option<fn() -> String>,
    /// Open items without an active eligible owner for `scope=no_owner`.
    pub(crate) no_owner_items: Option<fn() -> String>,
}

pub fn configure() -> io::Result<Option<DueSoonWindow>> {
    setting(DUE_SOON_SETTING)
        .map(|value| {
            value
                .parse::<u16>()
                .ok()
                .filter(|days| *days > 0)
                .map(DueSoonWindow)
                .ok_or_else(|| {
                    invalid_setting(
                        DUE_SOON_SETTING,
                        "must be a whole number of days greater than zero",
                    )
                })
        })
        .transpose()
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct WorkCheckAccount {
    provider: Provider,
    target_id: String,
    target_name: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct WorkItem {
    kind: WorkKind,
    /// The action that completes the work, for the row's button.
    primary_action: WorkAction,
    /// Record ID, unique within its kind.
    id: String,
    /// Control that holds an evidence request or whose review opened a remediation task; for a vendor finding's remediation task or agreement renewal, its vendor; for an incident closing follow-up, its parent incident; for an auditor's follow-up on an engagement, its engagement.
    #[schema(required = true)]
    parent_id: Option<String>,
    /// Control or processing activity revision the link opens.
    #[schema(required = true)]
    revision: Option<i32>,
    #[schema(required = true)]
    check_id: Option<String>,
    /// Recorded connector target for a check result visible to a Tests reader.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    check_account: Option<WorkCheckAccount>,
    #[schema(required = true)]
    evidence_revision_digest: Option<String>,
    /// Human name of the record the work belongs to.
    title: String,
    /// What is being asked, when the record carries it.
    #[schema(required = true)]
    detail: Option<String>,
    /// UTC date the work is due; null when the work has no deadline.
    #[schema(required = true)]
    due_on: Option<NaiveDate>,
    /// UTC date the member was asked, for work that waits on them without a deadline; null otherwise.
    #[schema(required = true)]
    waiting_since: Option<NaiveDate>,
    /// The instant behind `waiting_since`, so a reader sees the day it was in their own time zone; left out with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    waiting_since_at: Option<DateTime<Utc>>,
    /// Records this row stands for. Above one, the row is every item of its kind in its group, and
    /// the other fields describe the first of them in the group's order.
    count: i64,
    /// Set on a check result a script pushed for a custom rule through an API token; left out for a connector's check.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    self_reported: bool,
    /// True when a remediation task's connector is currently disconnected, so proof cannot arrive until it reconnects.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schema(required = false)]
    connector_disconnected: bool,
    /// When a remediation task's connector was disconnected; present when `connector_disconnected` is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    connector_disconnected_at: Option<DateTime<Utc>>,
    /// Person currently assigned or owning the record; omitted on workspace-level work with no single owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    owner: Option<PersonRef>,
    /// Whether `owner` still holds a role/preset allowed to hold this work; sent to program managers
    /// only, and omitted on items with no single owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    owner_active: Option<bool>,
    /// True when a program manager can reassign this row's owner in bulk.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schema(required = false)]
    can_assign_owner: bool,
    /// True when a program manager can move this row's due date in bulk.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schema(required = false)]
    can_move_due_date: bool,
}

impl WorkItem {
    /// Where this item stands in its group's order: the date that governs it, if any.
    fn sort_on(&self) -> Option<NaiveDate> {
        self.due_on.or(self.waiting_since)
    }
}

impl NamesPeople for WorkItem {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.owner.iter_mut().collect()
    }
}

fn kind_assigns_owner(kind: WorkKind, action: WorkAction) -> bool {
    match kind {
        WorkKind::ControlReview
        | WorkKind::ControlOwner
        | WorkKind::EvidenceRequest
        | WorkKind::CorrectiveAction
        | WorkKind::RiskOwner
        | WorkKind::VendorReview
        | WorkKind::VendorCertificate
        | WorkKind::VendorAgreementRenewal
        | WorkKind::VendorSignalChange => true,
        WorkKind::RemediationTask => !matches!(action, WorkAction::VerifyFix),
        _ => false,
    }
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct WorkGroup {
    /// Rows in the group at asOf; a row of a grouped kind counts once, however many records it stands for.
    total: i64,
    /// Records the group's rows stand for at asOf: a grouped row counts every record it stands for,
    /// so this equals `total` when no row is grouped.
    records: i64,
    /// One page of items in the group's order, at most 30.
    items: Vec<WorkItem>,
    /// Pass to `/api/my-work/{group}` for the next page; null on the last page.
    #[serde(default)]
    #[schema(required = true)]
    next_cursor: Option<String>,
}

impl WorkGroup {
    /// The query reads one item more than a page. When it is there, the page keeps its first
    /// items and the cursor names the last one kept.
    fn paged(mut self) -> Self {
        if self.items.len() > PAGE_SIZE {
            self.items.truncate(PAGE_SIZE);
            self.next_cursor = self.items.last().map(Cursor::of);
        }
        self
    }

    fn finalize(mut self, member: &Member) -> Self {
        finalize_items(&mut self.items, member);
        self
    }
}

/// What `member` may see of the items and do with them in bulk.
fn finalize_items(items: &mut [WorkItem], member: &Member) {
    let manages_program = MANAGE_PROGRAM.admits(member);
    for item in &mut *items {
        if !manages_program {
            item.owner_active = None;
        }
        if manages_program && item.count == 1 {
            item.can_assign_owner = kind_assigns_owner(item.kind, item.primary_action);
            item.can_move_due_date = item.can_move_due_date
                && matches!(
                    item.kind,
                    WorkKind::EvidenceRequest
                        | WorkKind::CorrectiveAction
                        | WorkKind::ControlReview
                );
        } else {
            item.can_assign_owner = false;
            item.can_move_due_date = false;
        }
    }
    people::as_seen_by(member.role, items);
}

/// How much of the waiting group one kind of work holds.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct WaitingKind {
    kind: WorkKind,
    /// Records of this kind in the group, counted like the group's `records`.
    records: i64,
}

/// How many items of each waiting kind the first read of the queue holds at least: the rows Home lists
/// under one tab.
const WAITING_KIND_ITEMS: usize = 5;

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WorkGroups {
    /// Dated work past its deadline in UTC (before today for date-based items, or past the UTC timestamp for sub-day clocks), oldest first.
    overdue: WorkGroup,
    /// Date-based work due today in UTC, whether or not the deployment sets a due-soon window, soonest first.
    due_today: WorkGroup,
    /// Dated work due after today within the configured due-soon window (deployment days window, or workspace breach warning hours for personal data breaches), soonest first. Empty when neither window applies.
    due_soon: WorkGroup,
    /// Other dated work, soonest first.
    upcoming: WorkGroup,
    /// Work waiting on the member that has no deadline, longest waiting first.
    waiting: WorkGroup,
    /// Work with no date.
    no_date: WorkGroup,
}

impl WorkGroups {
    fn paged(self) -> Self {
        Self {
            overdue: self.overdue.paged(),
            due_today: self.due_today.paged(),
            due_soon: self.due_soon.paged(),
            upcoming: self.upcoming.paged(),
            waiting: self.waiting.paged(),
            no_date: self.no_date.paged(),
        }
    }

    fn finalize(self, member: &Member) -> Self {
        Self {
            overdue: self.overdue.finalize(member),
            due_today: self.due_today.finalize(member),
            due_soon: self.due_soon.finalize(member),
            upcoming: self.upcoming.finalize(member),
            waiting: self.waiting.finalize(member),
            no_date: self.no_date.finalize(member),
        }
    }

    fn take(self, state: WorkState) -> WorkGroup {
        match state {
            WorkState::Overdue => self.overdue,
            WorkState::DueToday => self.due_today,
            WorkState::DueSoon => self.due_soon,
            WorkState::Upcoming => self.upcoming,
            WorkState::Waiting => self.waiting,
            WorkState::NoDate => self.no_date,
        }
    }
}

/// The groups of the queue, by the time state of their work.
#[derive(Clone, Copy, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WorkState {
    Overdue,
    DueToday,
    DueSoon,
    Upcoming,
    Waiting,
    NoDate,
}

impl WorkState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Overdue => "overdue",
            Self::DueToday => "due_today",
            Self::DueSoon => "due_soon",
            Self::Upcoming => "upcoming",
            Self::Waiting => "waiting",
            Self::NoDate => "no_date",
        }
    }
}

/// A position in one group's order, `(date, kind, id)`: the group continues after it. Work with
/// no date sorts after all dated work. Titles can be edited, so they are not part of the position.
struct Cursor {
    sort_on: Option<NaiveDate>,
    kind: WorkKind,
    id: String,
}

impl Cursor {
    const SEPARATOR: char = '|';
    const NO_DATE: &'static str = "-";

    fn of(item: &WorkItem) -> String {
        let date = item
            .sort_on()
            .map_or_else(|| Self::NO_DATE.to_owned(), |date| date.to_string());
        let sep = Self::SEPARATOR;
        format!("{date}{sep}{}{sep}{}", item.kind.as_str(), item.id)
    }

    fn parse(value: &str) -> Option<Self> {
        let mut parts = value.splitn(3, Self::SEPARATOR);
        let (date, kind, id) = (parts.next()?, parts.next()?, parts.next()?);
        let sort_on = if date == Self::NO_DATE {
            None
        } else {
            Some(
                date.parse::<NaiveDate>()
                    .ok()
                    .filter(|parsed| parsed.to_string() == date)?,
            )
        };
        (!id.is_empty() && !id.contains('\0')).then_some(())?;
        Some(Self {
            sort_on,
            kind: WorkKind::parse(kind)?,
            id: id.to_owned(),
        })
    }
}

#[derive(FromRow)]
struct Snapshot {
    as_of: DateTime<Utc>,
    groups: DbJson<WorkGroups>,
    waiting_kinds: DbJson<Vec<WaitingKind>>,
    waiting_more: DbJson<Vec<WorkItem>>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MyWork {
    access: Member,
    as_of: DateTime<Utc>,
    /// Queue scope returned: `mine`, `everyone`, or `no_owner`.
    #[schema(required = false)]
    scope: WorkScope,
    /// Days ahead of today that count as due soon; null when neither the workspace nor the
    /// server sets a window.
    #[schema(required = true)]
    due_soon_days: Option<u16>,
    /// The kinds of work available in this scope for this member, in source order.
    asked: Vec<WorkKind>,
    groups: WorkGroups,
    /// The kinds of work in the waiting group with their records, which add up to the group's `records`.
    waiting_kinds: Vec<WaitingKind>,
    /// The first five waiting items of each kind that the waiting group's first page does not hold, in
    /// the group's order, so a kind is never missing because another fills the page.
    waiting_more: Vec<WorkItem>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MyWorkPage {
    access: Member,
    as_of: DateTime<Utc>,
    /// Queue scope returned: `mine`, `everyone`, or `no_owner`.
    #[schema(required = false)]
    scope: WorkScope,
    group: WorkGroup,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QueueQuery {
    scope: Option<WorkScope>,
    kind: Option<String>,
    q: Option<String>,
    language: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PageQuery {
    cursor: Option<String>,
    scope: Option<WorkScope>,
    kind: Option<String>,
    q: Option<String>,
    language: Option<String>,
}

/// Parses a comma-separated list of `WorkKind` filters; absent or empty matches every kind.
fn parse_kinds(raw: Option<&str>) -> Result<Option<BTreeSet<WorkKind>>, AppError> {
    let Some(raw) = raw.filter(|raw| !raw.is_empty()) else {
        return Ok(None);
    };
    let mut kinds = BTreeSet::new();
    for part in raw.split(',') {
        let kind = WorkKind::parse(part).ok_or_else(errors::invalid)?;
        kinds.insert(kind);
    }
    Ok(Some(kinds))
}

fn require_scope(member: &Member, scope: WorkScope) -> Result<(), AppError> {
    if scope != WorkScope::Mine && !MANAGE_PROGRAM.admits(member) {
        return Err(route_guard::wrong_role_error());
    }
    Ok(())
}

/// The work of a member read per record, as reminders list it, or with the items of a grouped
/// source as one row per group, as My work and Home show it. Approved changes that wait to be
/// carried out are one row in both.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Rows {
    PerRecord,
    Grouped,
}

impl Source {
    /// Whether a list read as `rows` shows this source's items as one row per group.
    fn is_one_row(&self, rows: Rows) -> bool {
        self.grouped && (rows == Rows::Grouped || self.action == WorkAction::ImplementChange)
    }
}

const EMPTY_ITEMS: &str = "SELECT NULL::text AS kind,NULL::text AS action,NULL::text AS id,NULL::text AS parent_id,NULL::int AS revision,
    NULL::text AS check_id,NULL::text AS evidence_revision_digest,NULL::text AS title,NULL::text AS detail,
    NULL::date AS due_on,NULL::timestamptz AS waiting_since,NULL::text AS owner_member_id,
    NULL::boolean AS owner_active,NULL::boolean AS can_move_due_date,NULL::text AS state_override,
    NULL::jsonb AS check_account
    WHERE false AND $1::text IS NULL AND $2::text IS NULL AND $9::bigint[] IS NULL
      AND $10::text[] IS NULL AND $11::text IS NULL AND $12::bigint[] IS NULL
      AND $13::text[] IS NULL AND $14::text[] IS NULL AND $15::text[] IS NULL
      AND $16::text[] IS NULL AND $17::text[] IS NULL AND $18::boolean[] IS NULL
      AND $19::text[] IS NULL";

/// SQL: the UTC day of an item's `waiting_since`, which orders the queue and its pages.
const WAITING_SINCE_DAY: &str = "(waiting_since AT TIME ZONE 'UTC')::date";

fn item_json() -> String {
    format!(
        "jsonb_build_object('kind',kind,'primaryAction',action,'id',id,'parentId',parent_id,'revision',revision,
            'checkAccount',CASE WHEN NOT shown.self_reported THEN check_account END,
            'checkId',check_id,'evidenceRevisionDigest',evidence_revision_digest,'title',title,'detail',detail,
            'dueOn',due_on,'waitingSince',{WAITING_SINCE_DAY},'waitingSinceAt',waiting_since,'count',count,'selfReported',shown.self_reported,
            'connectorDisconnected',shown.disconnected_at IS NOT NULL,'connectorDisconnectedAt',shown.disconnected_at,
            'owner',{owner},'ownerActive',owner_active,'canMoveDueDate',COALESCE(can_move_due_date,false))",
        owner = person_json("$1", "ranked.owner_member_id"),
    )
}

/// SQL: what a listed row says of its connector: whether its check is one a script pushed for a custom
/// rule, and when the connector of its remediation task was disconnected, or NULL while connected. A
/// connector removed from Open Compliance (migration 0573) counts as disconnected since then. Read for
/// the rows of a page and not for every item the totals count.
fn shown_facts() -> String {
    format!(
        "SELECT ranked.kind IN ('{failed}','{insufficient}') AND EXISTS (
                    SELECT 1 FROM custom_rule_results custom
                    WHERE (custom.workspace_id,custom.check_id)=($1,ranked.check_id)
                      AND custom.api_token_id IS NOT NULL) AS self_reported,
                CASE WHEN ranked.kind='{task}' THEN (
                    SELECT COALESCE(connector_disconnected_at(task.workspace_id,
                    CASE WHEN task.source_kind='connector_check'
                              AND record.provider IS NOT NULL
                              AND record.target_id NOT LIKE 'prowler:%' THEN record.provider
                         WHEN task.source_kind='github_scheduled_check'
                           OR (task.source_kind='connector_check' AND task.failure_run_id IS NOT NULL)
                         THEN 'github' END),
                    CASE WHEN task.source_kind IN ('connector_check','github_scheduled_check')
                         THEN (SELECT removed.removed_at FROM removed_connector_check_records removed
                               WHERE (removed.workspace_id,removed.check_id)=(task.workspace_id,task.failure_check_id)
                               AND NOT removed.left_out) END)
                    FROM remediation_tasks task
                    LEFT JOIN connector_check_records record
                      ON (record.workspace_id,record.check_id)=(task.workspace_id,task.failure_check_id)
                    WHERE task.workspace_id=$1
                      AND task.id=CASE WHEN ranked.kind='{task}' THEN ranked.id::bigint END) END AS disconnected_at",
        failed = WorkKind::FailedCheck.as_str(),
        insufficient = WorkKind::InsufficientEvidence.as_str(),
        task = WorkKind::RemediationTask.as_str(),
    )
}

/// The sources active for `member` in `scope`, in source order, with the SQL builder for each.
fn sources_for<'a>(
    member: &'a Member,
    scope: WorkScope,
    kinds: Option<&'a BTreeSet<WorkKind>>,
) -> impl Iterator<Item = (&'static Source, fn() -> String)> + 'a {
    SOURCES.iter().filter_map(move |source| {
        if kinds.is_some_and(|allowed| !allowed.contains(&source.kind)) {
            return None;
        }
        match scope {
            WorkScope::Mine => source
                .asks
                .admits(member)
                .then_some((*source, source.items)),
            WorkScope::Everyone => {
                let sql = source.everyone_items?;
                if source.asks == ADMINISTER && !ADMINISTER.admits(member) {
                    return None;
                }
                Some((*source, sql))
            }
            WorkScope::NoOwner => source.no_owner_items.map(|sql| (*source, sql)),
        }
    })
}

/// SQL: whether a later run proved the fix of the remediation task aliased `task`. Every source of
/// [`queue_sql_for`] that lists or hides tasks reads it from the queue's `proven_tasks`, so the runs
/// after a task's failure are looked through once.
const PROVEN_TASK: &str = "(task.id IN (SELECT id FROM proven_tasks))";

/// SQL for the queue of one member in `WorkScope::Mine`: every source that asks them, grouped by
/// time state.
pub fn queue_sql(member: &Member, rows: Rows) -> String {
    queue_sql_for(member, WorkScope::Mine, rows, None)
}

/// SQL for the queue in `scope` (optionally restricted to `kinds`), grouped by time state. `$1` is
/// the workspace, `$2` the member, `$3` the number of items to read per group, `$4` the due soon
/// window in days. `$5` to `$8` continue one group (`$5`) after a position (`$6` date, `$7` kind,
/// `$8` ID); all four are NULL for the first page of every group. `$9` holds the exception
/// proposals that can no longer be decided, which are not work. Totals always count the whole
/// group: `total` counts a row of a grouped source once, `records` every record it stands for. The
/// first page of every group also counts the waiting work by kind and adds each kind's first items.
pub(crate) fn queue_sql_for(
    member: &Member,
    scope: WorkScope,
    rows: Rows,
    kinds: Option<&BTreeSet<WorkKind>>,
) -> String {
    let offered = || sources_for(member, scope, kinds);
    let grouped = offered()
        .filter(|(source, _)| source.is_one_row(rows))
        .map(|(source, _)| format!("'{}'", source.action.as_str()))
        .collect::<Vec<_>>()
        .join(",");
    let items = offered()
        .fold(EMPTY_ITEMS.to_owned(), |sql, (source, items_sql)| {
            format!(
                "{sql} UNION ALL SELECT '{kind}','{action}',item.id,item.parent_id,item.revision,item.check_id,
                    item.evidence_revision_digest,item.title,item.detail,item.due_on,item.waiting_since,
                    item.owner_member_id,item.owner_active,item.can_move_due_date,{state_override},{check_account}
                 FROM ({items}) item",
                kind = source.kind.as_str(),
                action = source.action.as_str(),
                items = items_sql(),
                check_account = if matches!(source.kind, WorkKind::FailedCheck | WorkKind::InsufficientEvidence)
                    && READ_TESTS.admits(member)
                {
                    "item.check_account"
                } else {
                    "NULL::jsonb"
                },
                state_override = if matches!(source.kind, WorkKind::ChangeRecord | WorkKind::ChangeApproval | WorkKind::SecurityIncident | WorkKind::IncidentReport) {
                    "item.state_override"
                } else {
                    "NULL::text"
                },
            )
        });
    // Date-based work due today leaves the window's group, so a day's work reads as due today.
    let dated_state = work_date_state("due_on", "$4::int");
    let item_json = item_json();
    let shown = shown_facts();
    let group = |state: WorkState| {
        let state = state.as_str();
        format!(
            "(SELECT jsonb_build_object(
                'total',(SELECT count(*) FROM collapsed WHERE state='{state}'),
                'records',(SELECT COALESCE(sum(count),0)::bigint FROM collapsed WHERE state='{state}'),
                'items',COALESCE((SELECT jsonb_agg({item_json} ORDER BY item_rank)
                                  FROM ranked CROSS JOIN LATERAL ({shown}) shown
                                  WHERE state='{state}' AND item_rank<=$3::bigint),'[]'::jsonb)
              ))"
        )
    };
    format!(
        "WITH proven_tasks AS MATERIALIZED (
             SELECT id FROM remediation_tasks
             WHERE workspace_id=$1 AND source_kind='connector_check' AND verified_at IS NULL
               AND connector_check_fixed_by($1,failure_check_id) IS NOT NULL
         ), unproven_checks AS MATERIALIZED (
             {UNPROVEN_CHECKS}
         ), items AS ({items}), classified AS (
             SELECT items.*,
                    COALESCE(due_on,{WAITING_SINCE_DAY},'infinity'::date) AS sort_on,
                    CASE WHEN state_override IS NOT NULL THEN state_override
                         WHEN due_on IS NULL AND waiting_since IS NULL THEN 'no_date'
                         WHEN due_on IS NULL THEN 'waiting'
                         ELSE {dated_state} END AS state
             FROM items
             WHERE $20::text IS NULL OR strpos(lower(title), lower($20)) > 0
                OR (kind='audit_request' AND strpos(lower(detail), lower($20)) > 0)
                OR (check_id IS NOT NULL AND title ^@ ANY($21::text[]))
         ), collapsed AS (
             SELECT classified.*,1::bigint AS count FROM classified
             WHERE action <> ALL (ARRAY[{grouped}]::text[])
             UNION ALL
             (SELECT DISTINCT ON (state,action) classified.*,count(*) OVER (PARTITION BY state,action) AS count
              FROM classified
              WHERE action = ANY (ARRAY[{grouped}]::text[])
              ORDER BY state,action,sort_on,id COLLATE \"C\")
         ), ranked AS (
             SELECT collapsed.*,
                    row_number() OVER (PARTITION BY state ORDER BY sort_on,kind COLLATE \"C\",id COLLATE \"C\") AS item_rank
             FROM collapsed
             WHERE $5::text IS NULL OR (state=$5::text AND ($7::text IS NULL OR
                   (sort_on,kind COLLATE \"C\",id COLLATE \"C\") >
                   (COALESCE($6::date,'infinity'::date),$7::text COLLATE \"C\",$8::text COLLATE \"C\")))
         )
         SELECT statement_timestamp() AS as_of, jsonb_build_object(
             'overdue',{overdue_group},'dueToday',{due_today_group},'dueSoon',{due_soon_group},
             'upcoming',{upcoming_group},
             'waiting',{waiting_group},'noDate',{no_date_group}
         ) AS groups,
         COALESCE((SELECT jsonb_agg(jsonb_build_object('kind',kind,'records',records) ORDER BY kind COLLATE \"C\")
                   FROM (SELECT kind,sum(count)::bigint AS records FROM collapsed
                         WHERE $5::text IS NULL AND state='{waiting}' GROUP BY kind) held),'[]'::jsonb) AS waiting_kinds,
         COALESCE((SELECT jsonb_agg({item_json} ORDER BY item_rank)
                   FROM (SELECT waiting.*,row_number() OVER (PARTITION BY kind ORDER BY item_rank) AS kind_rank
                         FROM ranked waiting WHERE $5::text IS NULL AND state='{waiting}') ranked
                   CROSS JOIN LATERAL ({shown}) shown
                   WHERE kind_rank<={WAITING_KIND_ITEMS} AND item_rank>=$3::bigint),'[]'::jsonb) AS waiting_more",
        waiting = WorkState::Waiting.as_str(),
        overdue_group = group(WorkState::Overdue),
        due_today_group = group(WorkState::DueToday),
        due_soon_group = group(WorkState::DueSoon),
        upcoming_group = group(WorkState::Upcoming),
        waiting_group = group(WorkState::Waiting),
        no_date_group = group(WorkState::NoDate),
    )
}

/// Precomputed filter and setup rows bound into [`queue_sql_for`] as `$9` and `$12..$19`.
#[derive(Default)]
struct QueueInputs {
    undecidable: Vec<i64>,
    superseded_follow_ups: Vec<i64>,
    setup: setup::Inputs,
}

/// Reads the queue in `scope`: the first page of every group, or with `page` the group it names
/// from the position it gives. `inputs` supplies the precomputed exclusions and setup items.
/// `github_installation` scopes GitHub organization checks to the workspace's current GitHub App
/// installation; `None` excludes all GitHub organization work.
#[allow(clippy::too_many_arguments)]
async fn read_queue(
    connection: &mut PgConnection,
    member: &Member,
    scope: WorkScope,
    kinds: Option<&BTreeSet<WorkKind>>,
    due_soon_days: Option<u16>,
    rows: Rows,
    page: Option<(WorkState, Option<&Cursor>)>,
    inputs: &QueueInputs,
    search: Option<&str>,
    language: Option<&str>,
    github_installation: Option<NonZeroU64>,
) -> Result<Snapshot, sqlx::Error> {
    let cursor = page.and_then(|(_, cursor)| cursor);
    let organization_rules = github_inventory::organization_rule_ids();
    let github_installation = github_installation.map(|id| id.to_string());
    sqlx::query_as::<_, Snapshot>(sqlx::AssertSqlSafe(
        &(queue_sql_for(member, scope, rows, kinds))[..],
    ))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind((PAGE_SIZE + 1) as i64)
    .bind(due_soon_days.map(i32::from))
    .bind(page.map(|(state, _)| state.as_str()))
    .bind(cursor.and_then(|cursor| cursor.sort_on))
    .bind(cursor.map(|cursor| cursor.kind.as_str()))
    .bind(cursor.map(|cursor| cursor.id.as_str()))
    .bind(&inputs.undecidable)
    .bind(&organization_rules)
    .bind(github_installation)
    .bind(&inputs.superseded_follow_ups)
    .bind(&inputs.setup.step_ids)
    .bind(&inputs.setup.step_titles)
    .bind(&inputs.setup.step_details)
    .bind(&inputs.setup.policy_entries)
    .bind(&inputs.setup.policy_titles)
    .bind(&inputs.setup.policy_unconditional)
    .bind(&inputs.setup.step_parent_ids)
    .bind(search.map(str::trim).filter(|q| !q.is_empty()))
    .bind(test_title_search::english_titles(search, language))
    .fetch_one(connection)
    .await
}

/// One overdue or due soon item of a member's reminder: the record's title and due date, or the
/// number of approved changes that wait to be carried out with the earliest of their dates. It
/// carries nothing else from the queue, so a reminder cannot leak what is being asked.
pub struct DueItem {
    pub title: String,
    pub due_on: NaiveDate,
    pub overdue: bool,
    /// Whether the title is a leaver's name.
    pub leaver: bool,
    /// Whether the title is a new hire's name.
    pub new_hire: bool,
    /// Whether nothing reads what the task is about any more, so it can be closed without proof.
    pub source_gone: bool,
    /// How many approved changes the item stands for, when it is more than the one its title names.
    pub approved_changes: Option<i64>,
    /// The picture an email shows before it.
    pub icon: RowIcon,
}

/// The picture for a kind of work in an email.
const fn row_icon(kind: WorkKind) -> RowIcon {
    use WorkKind as K;
    match kind {
        K::EvidenceRequest | K::EvidenceReview | K::SetupEvidence => RowIcon::Upload,
        K::PolicyAcknowledgement
        | K::PolicyApproval
        | K::PolicyAcknowledgementsOverdue
        | K::PolicyAcknowledgementRenewal
        | K::PolicyReview
        | K::PolicyPublication
        | K::PolicyChanges
        | K::PolicyExceptionDecision
        | K::PolicyExceptionEnding
        | K::SetupPolicy
        | K::DocumentSignature => RowIcon::Document,
        K::AccessReview | K::OffboardingOverdue | K::LeaverMembership | K::NewHireStep => {
            RowIcon::People
        }
        K::VendorReview
        | K::VendorCertificate
        | K::VendorAgreementRenewal
        | K::VendorSignalChange => RowIcon::Vendor,
        K::RiskOwner
        | K::RiskAcceptanceDecision
        | K::RiskAcceptanceReview
        | K::RiskOwnerAcceptance
        | K::RiskTreatmentItem
        | K::RiskReview => RowIcon::Risk,
        K::ControlReview | K::ControlOwner | K::FailedCheck | K::InsufficientEvidence => {
            RowIcon::Check
        }
        K::AuditRequest | K::Engagement | K::Finding | K::InternalAudit => RowIcon::Audit,
        K::ConnectorAttention => RowIcon::Connector,
        K::Mention => RowIcon::Mention,
        _ => RowIcon::Task,
    }
}

/// The first page of a member's overdue and due soon work, and how many items did not fit.
pub struct DueWork {
    pub items: Vec<DueItem>,
    pub(crate) more: i64,
}

impl DueWork {
    /// `due_soon_days` is the workspace's due-soon window. Work due today is read as due soon
    /// exactly when a window is set, as it was before it had a group of its own.
    pub fn from_groups(groups: WorkGroups, due_soon_days: Option<u16>) -> Self {
        let groups = groups.paged();
        let mut more = 0;
        let mut items = Vec::new();
        let mut listed = vec![(groups.overdue, true)];
        if due_soon_days.is_some() {
            listed.push((groups.due_today, false));
        }
        listed.push((groups.due_soon, false));
        for (group, overdue) in listed {
            more += group.total - group.items.len() as i64;
            items.extend(group.items.into_iter().filter_map(|item| {
                Some(DueItem {
                    icon: row_icon(item.kind),
                    approved_changes: (item.primary_action == WorkAction::ImplementChange
                        && item.count > 1)
                        .then_some(item.count),
                    title: item.title,
                    due_on: item.due_on?,
                    overdue,
                    leaver: matches!(
                        item.kind,
                        WorkKind::OffboardingOverdue | WorkKind::LeaverMembership
                    ),
                    new_hire: item.kind == WorkKind::NewHireStep,
                    source_gone: item.connector_disconnected,
                })
            }));
        }
        Self { items, more }
    }
}

/// The member's overdue and due soon work, by the same rule as My work. Exception decisions and
/// checks have no deadline, so a reminder never lists one and has no proposals to leave out.
/// `github_installation` scopes GitHub organization work to the workspace's current installation.
pub async fn due_work(
    connection: &mut PgConnection,
    member: &Member,
    due_soon_days: Option<u16>,
    github_installation: Option<NonZeroU64>,
) -> Result<DueWork, sqlx::Error> {
    let inputs = QueueInputs::default();
    let snapshot = read_queue(
        connection,
        member,
        WorkScope::Mine,
        None,
        due_soon_days,
        Rows::PerRecord,
        None,
        &inputs,
        None,
        None,
        github_installation,
    )
    .await?;
    Ok(DueWork::from_groups(snapshot.groups.0, due_soon_days))
}

/// The exception proposals the member's queue reads that an approver can no longer decide. A
/// member asked about failing checks looks at every pending proposal, because one an approver can
/// no longer decide stops following its check, which is then that member's work again; those
/// include the proposals the member is asked to decide. A member asked only to decide exceptions
/// looks only at their own proposals to decide.
async fn undecidable_exceptions(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    scope: WorkScope,
    kinds: Option<&BTreeSet<WorkKind>>,
    github_installation: Option<NonZeroU64>,
) -> Result<Vec<i64>, AppError> {
    let active = |predicate: fn(WorkKind) -> bool| {
        sources_for(member, scope, kinds).any(|(source, _)| predicate(source.kind))
    };
    let candidates =
        if active(|kind| matches!(kind, WorkKind::FailedCheck | WorkKind::InsufficientEvidence))
            || (scope == WorkScope::Everyone
                && active(|kind| matches!(kind, WorkKind::ExceptionDecision)))
        {
            None
        } else if active(|kind| matches!(kind, WorkKind::ExceptionDecision)) {
            Some(
                exception_decisions::candidate_ids(tx, member, github_installation)
                    .await
                    .map_err(errors::database_unavailable)?,
            )
        } else {
            return Ok(Vec::new());
        };
    if candidates.as_ref().is_some_and(Vec::is_empty) {
        return Ok(Vec::new());
    }
    undecidable_ids(state, tx, &member.workspace_id, candidates.as_deref()).await
}

#[allow(clippy::too_many_arguments)]
async fn prepare_inputs(
    state: &AppState,
    tx: &mut Transaction<'static, Postgres>,
    member: &Member,
    scope: WorkScope,
    kinds: Option<&BTreeSet<WorkKind>>,
    window: Option<DueSoonWindow>,
    github_installation: Option<NonZeroU64>,
    configs: Configs,
    only_group: Option<WorkState>,
) -> Result<QueueInputs, AppError> {
    crate::skip_query_compilation(tx).await?;
    crate::reuse_query_plans(tx).await?;
    let has_kind = |predicate: fn(WorkKind) -> bool| {
        sources_for(member, scope, kinds).any(|(source, _)| predicate(source.kind))
    };
    // A policy revision whose effective date has arrived reissues its open rounds before the
    // owner's queue reads which rounds are overdue or due for renewal.
    if has_kind(|kind| {
        matches!(
            kind,
            WorkKind::PolicyAcknowledgementsOverdue | WorkKind::PolicyAcknowledgementRenewal
        )
    }) {
        distribution::activate_due_material_revisions_in_tx(tx, Some(&member.workspace_id), None)
            .await?;
    }
    let undecidable =
        undecidable_exceptions(state, tx, member, scope, kinds, github_installation).await?;
    let superseded_follow_ups = if only_group
        .is_none_or(|state| matches!(state, WorkState::Waiting))
        && has_kind(|kind| matches!(kind, WorkKind::ReviewFollowUp))
    {
        review_follow_ups::superseded_ids(state, tx, member, github_installation).await?
    } else {
        Vec::new()
    };
    let setup = if only_group.is_none_or(|state| matches!(state, WorkState::NoDate))
        && has_kind(|kind| matches!(kind, WorkKind::SetupStep | WorkKind::SetupPolicy))
    {
        setup::load(state, tx, member, window, configs).await?
    } else {
        setup::Inputs::default()
    };
    Ok(QueueInputs {
        undecidable,
        superseded_follow_ups,
        setup,
    })
}

fn rows_for_scope(scope: WorkScope) -> Rows {
    match scope {
        WorkScope::Mine => Rows::Grouped,
        WorkScope::Everyone | WorkScope::NoOwner => Rows::PerRecord,
    }
}

#[utoipa::path(
    get, path = "/api/my-work", operation_id = "listMyWork",
    params(
        ("scope" = Option<WorkScope>, Query, description = "Queue scope: mine (default), everyone, or no_owner (program managers only)"),
        ("kind" = Option<String>, Query, description = "Comma-separated WorkKind values to include"),
        ("q" = Option<String>, Query, description = "Case-insensitive substring of the work title"),
        ("language" = Option<String>, Query, description = "Interface language code, for example tr. With it, q also matches a built-in test's title as that language shows it.")
    ),
    responses(
        (status = 200, description = "Open work grouped as overdue, due today, due soon, upcoming, waiting and no date, with unpaged totals and the first 30 items per group, and the waiting work counted by kind", body = MyWork),
        (status = 400, description = "Unknown query parameter, scope, or kind", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Team scopes require program management", body = ApiError),
        (status = 404, description = "My work is unavailable in this workspace", body = ApiError),
        (status = 500, description = "My work could not be read", body = ApiError)
    )
)]
#[allow(clippy::too_many_arguments)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    google_cloud: GoogleCloudConfig,
    azure: AzureConfig,
    aws: AwsConfig,
    okta: OktaConfig,
    google_workspace: GoogleWorkspaceConfig,
    entra: EntraConfig,
    rippling: RipplingConfig,
    jumpcloud: JumpcloudConfig,
    platforms: PlatformConfigs,
    query: Result<Query<QueueQuery>, QueryRejection>,
) -> Result<Json<MyWork>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let scope = query.scope.unwrap_or_default();
    require_scope(&member, scope)?;
    let kinds = parse_kinds(query.kind.as_deref())?;
    let window = window.map(|Extension(window)| window);
    let due_soon_days = window.map(DueSoonWindow::days);
    let github_installation = github_inventory::current_installation(&state, &member.workspace_id);
    let inputs = prepare_inputs(
        &state,
        &mut tx,
        &member,
        scope,
        kinds.as_ref(),
        window,
        github_installation,
        Configs {
            google_cloud,
            azure,
            aws,
            okta,
            google_workspace,
            entra,
            rippling,
            jumpcloud,
            platforms,
        },
        None,
    )
    .await?;
    let snapshot = read_queue(
        &mut tx,
        &member,
        scope,
        kinds.as_ref(),
        due_soon_days,
        rows_for_scope(scope),
        None,
        &inputs,
        query.q.as_deref(),
        query.language.as_deref(),
        github_installation,
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    // Two sources may contribute the same kind of work; each kind available in `scope` is named once.
    let mut asked: Vec<WorkKind> = Vec::new();
    for (source, _) in sources_for(&member, scope, None) {
        if !asked.contains(&source.kind) {
            asked.push(source.kind);
        }
    }
    let groups = snapshot.groups.0.paged().finalize(&member);
    let mut waiting_more = snapshot.waiting_more.0;
    finalize_items(&mut waiting_more, &member);
    Ok(Json(MyWork {
        access: member,
        as_of: snapshot.as_of,
        scope,
        due_soon_days,
        asked,
        groups,
        waiting_kinds: snapshot.waiting_kinds.0,
        waiting_more,
    }))
}

#[utoipa::path(
    get, path = "/api/my-work/{group}", operation_id = "listMyWorkGroup",
    params(
        ("group" = WorkState, Path, description = "The group to read"),
        ("cursor" = Option<String>, Query, description = "Use nextCursor from the preceding page"),
        ("scope" = Option<WorkScope>, Query, description = "Queue scope: mine (default), everyone, or no_owner (program managers only)"),
        ("kind" = Option<String>, Query, description = "Comma-separated WorkKind values to include"),
        ("q" = Option<String>, Query, description = "Case-insensitive substring of the work title"),
        ("language" = Option<String>, Query, description = "Interface language code, for example tr. With it, q also matches a built-in test's title as that language shows it.")
    ),
    responses(
        (status = 200, description = "Up to 30 open items in one group, continuing after the cursor", body = MyWorkPage),
        (status = 400, description = "Unknown group, scope, kind, or invalid page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Team scopes require program management", body = ApiError),
        (status = 404, description = "My work is unavailable in this workspace", body = ApiError),
        (status = 500, description = "My work could not be read", body = ApiError)
    )
)]
#[allow(clippy::too_many_arguments)]
pub async fn list_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    google_cloud: GoogleCloudConfig,
    azure: AzureConfig,
    aws: AwsConfig,
    okta: OktaConfig,
    google_workspace: GoogleWorkspaceConfig,
    entra: EntraConfig,
    rippling: RipplingConfig,
    jumpcloud: JumpcloudConfig,
    platforms: PlatformConfigs,
    group: Result<Path<WorkState>, PathRejection>,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> Result<Json<MyWorkPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Path(group) = group.map_err(|_| errors::invalid())?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let scope = query.scope.unwrap_or_default();
    require_scope(&member, scope)?;
    let kinds = parse_kinds(query.kind.as_deref())?;
    let cursor = query
        .cursor
        .as_deref()
        .map(|cursor| Cursor::parse(cursor).ok_or_else(errors::invalid))
        .transpose()?;
    let window = window.map(|Extension(window)| window);
    let due_soon_days = window.map(DueSoonWindow::days);
    let github_installation = github_inventory::current_installation(&state, &member.workspace_id);
    let inputs = prepare_inputs(
        &state,
        &mut tx,
        &member,
        scope,
        kinds.as_ref(),
        window,
        github_installation,
        Configs {
            google_cloud,
            azure,
            aws,
            okta,
            google_workspace,
            entra,
            rippling,
            jumpcloud,
            platforms,
        },
        Some(group),
    )
    .await?;
    let snapshot = read_queue(
        &mut tx,
        &member,
        scope,
        kinds.as_ref(),
        due_soon_days,
        rows_for_scope(scope),
        Some((group, cursor.as_ref())),
        &inputs,
        query.q.as_deref(),
        query.language.as_deref(),
        github_installation,
    )
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let page = snapshot.groups.0.take(group).paged().finalize(&member);
    Ok(Json(MyWorkPage {
        access: member,
        as_of: snapshot.as_of,
        scope,
        group: page,
    }))
}
