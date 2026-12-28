use chrono::{DateTime, NaiveDate, NaiveTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    assurance::{AssuranceChange, AssuranceType, FrameworkPackRef, Lifecycle, ScopeEntryRef},
    controls, document_versions, export_restrictions, github_window_sample, governance_records,
    manual_evidence,
    period::{EvidenceWindow, PeriodState},
    policies, policy_rosters, prowler, risks, team,
};
use crate::{
    AppError, ErrorCode,
    access::Member,
    check_review,
    checks::{CheckStatus, SelfReportedSource},
    control_register::{
        applicability_statements::StatementHeader, iso27001_soa::Iso27001SoaHeader,
        program_risks::snapshots::RiskAssessmentSnapshotHeader,
    },
    errors::{self, not_found},
    evidence_retention::{redactions::RedactionSummary, types::RestrictedExportClass},
    framework_packs::{
        applicability::{self, AuditedApplicability, NotApplicableRequirement},
        levels::{self, AuditedLevel},
        readiness::ReadinessFigure,
    },
    people::{NamesPeople, PersonRef},
    workspace_brand::HiddenArea,
};

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EngagementActor {
    pub(super) workspace_id: String,
    pub(super) member_id: String,
}

impl EngagementActor {
    pub(super) fn validate(&self, member: &Member) -> Result<(), AppError> {
        if self.workspace_id != member.workspace_id {
            return Err(not_found());
        }
        if self.member_id != member.member_id {
            return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
        }
        Ok(())
    }
}

#[derive(Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum AuditSelection {
    Check {
        #[serde(rename = "checkId")]
        check_id: String,
        #[serde(rename = "evidenceRevisionDigest")]
        evidence_revision_digest: String,
    },
    Report {
        #[serde(rename = "findingId")]
        finding_id: String,
        #[serde(rename = "reportId")]
        report_id: String,
    },
}

impl AuditSelection {
    pub(super) fn valid(&self) -> bool {
        let valid_key =
            |value: &str| !value.is_empty() && value.len() <= 256 && !value.contains('\0');
        match self {
            Self::Check {
                check_id,
                evidence_revision_digest,
            } => valid_key(check_id) && check_review::valid_revision(evidence_revision_digest),
            Self::Report {
                finding_id,
                report_id,
            } => valid_key(finding_id) && valid_key(report_id),
        }
    }
}

pub(super) fn is_false(value: &bool) -> bool {
    !*value
}

/// A selected check revision or external report with the title people know it by.
#[derive(Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum PinnedSelection {
    Check {
        #[serde(rename = "checkId")]
        check_id: String,
        #[serde(rename = "evidenceRevisionDigest")]
        evidence_revision_digest: String,
        /// The check's title in the pinned revision (or redacted payload when restricted).
        title: String,
        /// The check's status in the pinned revision (omitted when unavailable to the viewer).
        #[serde(skip_serializing_if = "Option::is_none")]
        status: Option<CheckStatus>,
        /// The check's repository in the pinned revision (omitted when unavailable to the viewer).
        #[serde(skip_serializing_if = "Option::is_none")]
        repository: Option<String>,
        /// When the pinned check revision was checked (omitted when unavailable to the viewer).
        #[serde(rename = "checkedAt", skip_serializing_if = "Option::is_none")]
        checked_at: Option<DateTime<Utc>>,
        /// Present when a script reported the check for a custom rule through an API token: the
        /// result is self-reported.
        #[serde(rename = "selfReported", skip_serializing_if = "Option::is_none")]
        self_reported: Option<Box<SelfReportedSource>>,
        /// Original immutable revision digest when `redacted` is true.
        #[serde(rename = "originalDigest", skip_serializing_if = "Option::is_none")]
        original_digest: Option<String>,
        /// True when this check resolves to an immutable redacted derivative.
        #[serde(default, skip_serializing_if = "is_false")]
        redacted: bool,
        /// Summary of the redacted derivative linked to the original revision digest.
        #[serde(skip_serializing_if = "Option::is_none")]
        redaction: Option<Box<RedactionSummary>>,
        /// True when restricted export requires a redacted derivative and none exists yet.
        #[serde(rename = "redactionMissing", default, skip_serializing_if = "is_false")]
        redaction_missing: bool,
        /// Set when retention or DSR erasure deleted the original receipt to a digest tombstone.
        #[serde(rename = "tombstonedAt", skip_serializing_if = "Option::is_none")]
        tombstoned_at: Option<DateTime<Utc>>,
        #[serde(
            rename = "withdrawnByMemberId",
            skip_serializing_if = "Option::is_none"
        )]
        withdrawn_by_member_id: Option<String>,
        #[serde(rename = "withdrawnByName", skip_serializing_if = "Option::is_none")]
        withdrawn_by_name: Option<String>,
        #[serde(rename = "withdrawnBy", skip_serializing_if = "Option::is_none")]
        withdrawn_by: Option<PersonRef>,
        #[serde(rename = "withdrawnAt", skip_serializing_if = "Option::is_none")]
        withdrawn_at: Option<DateTime<Utc>>,
        #[serde(rename = "withdrawnReason", skip_serializing_if = "Option::is_none")]
        withdrawn_reason: Option<String>,
    },
    Report {
        #[serde(rename = "findingId")]
        finding_id: String,
        #[serde(rename = "reportId")]
        report_id: String,
        /// The title of the finding the report belongs to.
        title: String,
        #[serde(rename = "revisionNumber")]
        revision_number: i32,
        #[serde(
            rename = "withdrawnByMemberId",
            skip_serializing_if = "Option::is_none"
        )]
        withdrawn_by_member_id: Option<String>,
        #[serde(rename = "withdrawnByName", skip_serializing_if = "Option::is_none")]
        withdrawn_by_name: Option<String>,
        #[serde(rename = "withdrawnBy", skip_serializing_if = "Option::is_none")]
        withdrawn_by: Option<PersonRef>,
        #[serde(rename = "withdrawnAt", skip_serializing_if = "Option::is_none")]
        withdrawn_at: Option<DateTime<Utc>>,
        #[serde(rename = "withdrawnReason", skip_serializing_if = "Option::is_none")]
        withdrawn_reason: Option<String>,
    },
}

impl NamesPeople for PinnedSelection {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        match self {
            Self::Check { withdrawn_by, .. } | Self::Report { withdrawn_by, .. } => {
                withdrawn_by.as_mut().into_iter().collect()
            }
        }
    }
}

impl PinnedSelection {
    pub(super) fn unavailable_for_review(&self) -> bool {
        match self {
            Self::Check {
                withdrawn_at,
                redaction_missing,
                tombstoned_at,
                redacted,
                ..
            } => {
                withdrawn_at.is_some()
                    || *redaction_missing
                    || (tombstoned_at.is_some() && !*redacted)
            }
            Self::Report { withdrawn_at, .. } => withdrawn_at.is_some(),
        }
    }

    pub(super) fn summary_key(&self) -> (&'static str, String) {
        match self {
            Self::Check {
                check_id,
                evidence_revision_digest,
                ..
            } => ("check", format!("{check_id}:{evidence_revision_digest}")),
            Self::Report {
                finding_id,
                report_id,
                ..
            } => ("report", format!("{finding_id}:{report_id}")),
        }
    }
}

#[derive(Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditEngagement {
    pub(super) id: String,
    pub(super) workspace_id: String,
    pub(super) title: String,
    pub(super) period_from: NaiveDate,
    pub(super) period_until: NaiveDate,
    /// Whether the period has not started, is in progress or has ended, judged on the server's UTC date. Independent of revocation.
    #[sqlx(try_from = "String")]
    pub(super) period_state: PeriodState,
    /// Where the engagement stands for the audit team, judged on the server's UTC date.
    #[sqlx(try_from = "String")]
    pub(super) state: team::EngagementState,
    /// First UTC date of audit team access. Engagements recorded before access windows have none.
    #[schema(required = true)]
    pub(super) access_starts_on: Option<NaiveDate>,
    /// Last UTC date of audit team access.
    #[schema(required = true)]
    pub(super) access_ends_on: Option<NaiveDate>,
    #[schema(required = true)]
    pub(super) released_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub(super) completed_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub(super) completed_by_member_id: Option<String>,
    /// Reviewers who currently have the engagement.
    pub(super) active_reviewers: i64,
    /// Reviewers the operator removed.
    pub(super) removed_reviewers: i64,
    /// Selected checks, external reports, pinned policies, policy rosters, ISO 27001 Statements of
    /// Applicability, and frozen risk assessment snapshots that take a reviewer disposition.
    pub(super) review_items: i64,
    /// Selected checks, external reports, pinned policies, policy rosters, ISO 27001 Statements of
    /// Applicability, and frozen risk assessment snapshots with no disposition yet.
    pub(super) items_to_review: i64,
    /// Follow-up threads on this engagement that have not been resolved yet. Left out of the
    /// handoff export, which keeps its format.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) open_follow_ups: Option<i64>,
    /// Open follow-up threads that already have at least one operator response and are waiting on
    /// reviewer verification. Left out of the handoff export, which keeps its format.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) answered_follow_ups: Option<i64>,
    /// Available selected items with a recorded disposition (`accepted + flagged`), matching
    /// `ReviewSummary`. Left out of the handoff export, which keeps its format.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) reviewed_items: Option<i64>,
    /// Available selected items whose latest disposition is `follow_up_requested` or `exception_noted`.
    /// Left out of the handoff export, which keeps its format.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) flagged_items: Option<i64>,
    /// Who invited the current member, when the current member is on the audit team.
    #[schema(required = true)]
    pub(super) invited_by_display_name: Option<String>,
    pub(super) created_by_member_id: String,
    #[schema(required = true)]
    pub(super) created_by_display_name: Option<String>,
    pub(super) created_at: DateTime<Utc>,
    pub(super) revoked_by_member_id: Option<String>,
    #[schema(required = true)]
    pub(super) revoked_by_display_name: Option<String>,
    pub(super) revoked_at: Option<DateTime<Utc>>,
    /// The creator by display name. People by name are left out of the handoff export, which
    /// keeps its format.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    pub(super) created_by: Option<PersonRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    pub(super) revoked_by: Option<PersonRef>,
    /// Who closed the engagement, by display name. Left out of the handoff export.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    pub(super) completed_by: Option<PersonRef>,
    /// Planned, fieldwork or closed; absent once revoked. Left out of the handoff export, which
    /// records the state at export.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(skip)]
    pub(super) lifecycle: Option<Lifecycle>,
    /// Absent for an engagement recorded before types, whose type is unspecified.
    #[serde(skip_serializing_if = "AssuranceType::is_unspecified")]
    #[sqlx(try_from = "String")]
    pub(super) assurance_type: AssuranceType,
    /// The date a point-in-time engagement is judged at. Its period is that one day.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) as_of_on: Option<NaiveDate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    pub(super) framework_pack: Option<FrameworkPackRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    pub(super) scope_entries: Option<Vec<ScopeEntryRef>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) auditor_firm: Option<String>,
    /// Changes to the type, framework pack, scope or auditor firm made after the engagement was
    /// released, oldest first, each with its reason. Read on the engagement, left out of the
    /// engagement list; the handoff export carries every one.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    pub(super) assurance_changes: Option<Vec<AssuranceChange>>,
    /// Evidence record types restricted to redacted derivatives only in this engagement.
    /// Omitted when empty to keep pre-restriction handoff exports byte-identical.
    #[serde(skip_serializing_if = "export_restrictions::RestrictedExportClassList::is_empty")]
    #[sqlx(try_from = "Vec<String>")]
    #[schema(value_type = Vec<RestrictedExportClass>)]
    pub(super) restricted_export_classes: export_restrictions::RestrictedExportClassList,
}

impl AuditEngagement {
    pub(crate) fn restricts_documents(&self) -> bool {
        self.restricted_export_classes
            .contains(RestrictedExportClass::DocumentVersions)
    }

    pub(crate) fn restricts_checks(&self) -> bool {
        self.restricted_export_classes
            .contains(RestrictedExportClass::CheckReceipts)
    }

    pub(crate) fn restricted_export_classes_vec(&self) -> Vec<RestrictedExportClass> {
        self.restricted_export_classes.to_vec()
    }

    /// The dates selected evidence must fall in.
    pub(super) fn window(&self) -> EvidenceWindow {
        match self.as_of_on {
            Some(_) => EvidenceWindow {
                from: None,
                until: self.period_until,
            },
            None => EvidenceWindow::period(self.period_from, self.period_until),
        }
    }

    pub(super) fn with_lifecycle(mut self) -> Self {
        self.lifecycle = Lifecycle::of(&self);
        self
    }
}

impl NamesPeople for AuditEngagement {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        [
            &mut self.created_by,
            &mut self.revoked_by,
            &mut self.completed_by,
        ]
        .into_iter()
        .flatten()
        .chain(
            self.assurance_changes
                .iter_mut()
                .flatten()
                .filter_map(AssuranceChange::person),
        )
        .collect()
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditEngagementPage {
    pub(super) access: Member,
    pub(super) engagements: Vec<AuditEngagement>,
    pub(super) next_after: Option<String>,
    /// How many engagements each list holds under the search, for the Open and Closed tabs. A
    /// status filter narrows only the list its status belongs to.
    pub(super) counts: EngagementListCounts,
}

/// Engagements in the Open list (every state but completed and access ended) and the Closed one.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EngagementListCounts {
    pub(super) open: i64,
    pub(super) closed: i64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditEngagementDetail {
    pub(super) access: Member,
    pub(super) engagement: AuditEngagement,
    /// The audit team. Reviewers see the current team; operators also see removed reviewers.
    pub(super) reviewers: Vec<team::EngagementReviewer>,
    pub(super) selections: Vec<PinnedSelection>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) manual_evidence_selections: Vec<manual_evidence::PinnedManualEvidence>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) prowler_evidence: Vec<prowler::SelectedProwlerEvidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) applicability_statement: Option<StatementHeader>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) github_window_sample: Option<github_window_sample::GitHubWindowSample>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) document_versions: Vec<document_versions::SelectedDocumentVersion>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) vendor_ids: Vec<String>,
    /// Policy revisions in force on the as-of date or during the period, including explicitly
    /// frozen policy versions.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) policies: Vec<policies::SelectedPolicy>,
    /// Dated policy acknowledgement rosters frozen at selection.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) policy_rosters: Vec<policy_rosters::SelectedPolicyRosterSummary>,
    /// Risks at the revision pinned when each was added, with their independent acceptance and
    /// owner residual-risk acceptance, by risk ID.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) risks: Vec<risks::SelectedRisk>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) governance_records: Vec<governance_records::GovernanceRevision>,
    /// Internal audits pinned at the revision current when each was added.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) internal_audits: Vec<governance_records::SelectedInternalAudit>,
    /// Management reviews pinned at the revision current when each was added.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) management_reviews: Vec<governance_records::SelectedManagementReview>,
    /// Nonconformities and corrective actions pinned at the revision current when each was added.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) nonconformities: Vec<governance_records::SelectedNonconformity>,
    /// Control register records pinned at their exact revision when added.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    pub(super) controls: Vec<controls::SelectedControl>,
    /// Selected approved ISO/IEC 27001:2022 Statement of Applicability version header.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(super) iso27001_soa: Option<Iso27001SoaHeader>,
    /// Whether the engagement shows the program responsibilities (holders and holder changes for
    /// its period) to the audit team. Read them at `/api/audit-engagements/{id}/responsibilities`.
    pub(super) responsibilities_shared: bool,
    /// Selected frozen Risk Assessment Snapshot headers, newest first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    pub(super) risk_snapshots: Vec<RiskAssessmentSnapshotHeader>,
    /// Framework readiness figure for the engagement's linked active pack (operators only,
    /// judged as of the period's last day once ended or today while open).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(super) framework_readiness: Option<EngagementFrameworkReadiness>,
    /// Requirements of the engagement's framework that the workspace decided do not apply, with who
    /// decided it, when and why: those in force now, at the end of the period or when the engagement
    /// was closed, whichever came first. The Statement of Applicability is a record of its own.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    pub(super) requirements_not_applicable: Vec<NotApplicableRequirement>,
    /// How many requirements of the framework the approved Statement of Applicability excludes then.
    #[serde(skip_serializing_if = "is_zero")]
    #[schema(required = false)]
    pub(super) requirements_excluded_in_statement: u32,
    /// The features the workspace has switched off in its menu now. Their records stay, and what was
    /// shared with the audit team stays with it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    pub(super) features_not_in_menu: Vec<HiddenArea>,
    /// The level of the engagement's framework the workspace works towards, on the day the
    /// readiness figure is judged on. The requirements outside it do not count.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(super) framework_level: Option<AuditedLevel>,
    /// Every event the engagement's feedback ledger lists across its pages: reviewer dispositions,
    /// follow-ups, responses, and resolutions.
    pub(super) feedback_count: i64,
    /// True when at least one reviewer disposition, follow-up, response, or resolution is recorded
    /// in this engagement's feedback ledger.
    #[serde(default, skip_serializing_if = "is_false")]
    #[schema(required = false)]
    pub(super) has_feedback: bool,
    pub(super) review_summary: ReviewSummary,
    /// Where each record stands with the reviewer. The ledger itself is read in pages.
    pub(super) record_feedback: super::feedback::RecordFeedback,
}

/// Framework readiness figure attached to an engagement detail for operators.
#[derive(Clone, Debug, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EngagementFrameworkReadiness {
    /// UTC day the readiness figure was judged on: today, or the last day of a period that is over,
    /// or the day the engagement was closed when that came first.
    pub judged_on: NaiveDate,
    /// Whether a test result or an evidence document that counted on that day has been deleted since:
    /// the figure can read too low without it, and too high where it was a failure.
    pub results_deleted: bool,
    /// Whether the framework was active on that day: before it was added there is no figure.
    pub was_active: bool,
    pub figure: ReadinessFigure,
}

/// Evidence kind bucket reported inside [`ReviewSummary::by_kind`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReviewEvidenceKind {
    Check,
    Report,
    Policy,
    PolicyRoster,
    DocumentVersion,
    EvidenceRequestUpload,
    Control,
    ManualEvidence,
    ProwlerEvidence,
    ApplicabilityStatement,
    Iso27001Soa,
    Risk,
    RiskSnapshot,
}

impl ReviewEvidenceKind {
    pub const ALL: [Self; 13] = [
        Self::Check,
        Self::Report,
        Self::Policy,
        Self::PolicyRoster,
        Self::DocumentVersion,
        Self::EvidenceRequestUpload,
        Self::Control,
        Self::ManualEvidence,
        Self::ProwlerEvidence,
        Self::ApplicabilityStatement,
        Self::Iso27001Soa,
        Self::Risk,
        Self::RiskSnapshot,
    ];

    pub(super) fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "check" => Some(Self::Check),
            "report" => Some(Self::Report),
            "policy" => Some(Self::Policy),
            "policy_roster" => Some(Self::PolicyRoster),
            "document_version" => Some(Self::DocumentVersion),
            "evidence_request_upload" => Some(Self::EvidenceRequestUpload),
            "control" => Some(Self::Control),
            "manual_evidence" => Some(Self::ManualEvidence),
            "prowler_evidence" => Some(Self::ProwlerEvidence),
            "applicability_statement" => Some(Self::ApplicabilityStatement),
            "iso27001_soa" => Some(Self::Iso27001Soa),
            "risk" => Some(Self::Risk),
            "risk_snapshot" => Some(Self::RiskSnapshot),
            _ => None,
        }
    }
}

/// Review-state breakdown for one evidence kind present in the engagement.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReviewKindSummary {
    pub kind: ReviewEvidenceKind,
    pub total: i64,
    pub accepted: i64,
    pub waiting_for_review: i64,
    pub flagged: i64,
    pub not_provided: i64,
}

/// Every pinned reviewable evidence item by the latest disposition the audit team recorded in the
/// feedback ledger (`accepted`, `flagged`, `waitingForReview`), plus items currently unavailable
/// to the reviewer (`notProvided`: withdrawn, tombstoned without redaction, or awaiting a required
/// redacted copy), and the same counts broken down by evidence kind.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReviewSummary {
    pub accepted: i64,
    pub flagged: i64,
    pub waiting_for_review: i64,
    pub not_provided: i64,
    pub by_kind: Vec<ReviewKindSummary>,
}

#[derive(sqlx::FromRow)]
pub(crate) struct SelectedCheckMeta {
    pub withdrawn_by_member_id: Option<String>,
    pub withdrawn_by_name: Option<String>,
    pub withdrawn_at: Option<DateTime<Utc>>,
    pub withdrawn_reason: Option<String>,
    pub redaction_id: Option<i64>,
}

#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct WithdrawnMeta {
    pub withdrawn_by_member_id: Option<String>,
    pub withdrawn_by_name: Option<String>,
    pub withdrawn_at: Option<DateTime<Utc>>,
    pub withdrawn_reason: Option<String>,
}

/// Whether an answer leaves the count out.
pub(super) fn is_zero(count: &u32) -> bool {
    *count == 0
}

impl AuditEngagement {
    /// The moment this engagement is judged before: its figure, the requirements that did not apply and
    /// the level. The end of its period once that is over, or when it was closed if that came first.
    /// `None` while it is open and its period runs.
    pub(super) fn decided_before(&self) -> Option<DateTime<Utc>> {
        let period_end = (self.period_state == PeriodState::Ended)
            .then(|| self.period_until.and_time(NaiveTime::MIN).and_utc());
        [period_end, self.completed_at.or(self.revoked_at)]
            .into_iter()
            .flatten()
            .min()
    }
}

/// The requirements of the engagement's framework that do not apply, as the audit team reads them.
pub(super) async fn requirements_not_applicable(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<AuditedApplicability, AppError> {
    let Some(pack) = &engagement.framework_pack else {
        return Ok(AuditedApplicability::default());
    };
    applicability::for_audit(
        connection,
        &engagement.workspace_id,
        pack.origin,
        &pack.framework,
        &pack.edition,
        engagement.decided_before(),
    )
    .await
}

/// The level of the engagement's framework the workspace works towards, as the audit team reads it.
pub(super) async fn framework_level(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Option<AuditedLevel>, AppError> {
    let Some(pack) = &engagement.framework_pack else {
        return Ok(None);
    };
    levels::for_audit(
        connection,
        &engagement.workspace_id,
        pack.origin,
        &pack.framework,
        &pack.edition,
        engagement.decided_before(),
    )
    .await
}
