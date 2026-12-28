use std::{
    collections::BTreeSet,
    fmt::Write as _,
    io::{self, Write},
    sync::Arc,
};

use axum::{
    Extension, Json,
    body::Body,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Postgres, Transaction};
use utoipa::ToSchema;

use super::{
    AuditEngagement, AuditSelection, AuditTarget, EngagementActor, MAX_ENGAGEMENT_RECORDS,
    applicability_statement,
    assurance::AssuranceChange,
    controls, document_versions, engagement_in_scope, event, feedback, github_window_sample,
    governance_records,
    handoff_records::{
        self, Carried, HandoffRecord, PackagedDocument, PackagedDocuments, SelectedRecords,
    },
    handoff_summary, iso27001_soa, manual_evidence,
    not_included::{self, NotIncluded},
    policies, policy_rosters, populations, prowler, receipt_error, requests, risk_snapshots, risks,
    selected_check_meta, selected_report, selected_report_withdrawal, selections, team,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    check_basis, check_review,
    check_review_store::{self as reviews, Receipt},
    config::DueSoonWindow,
    control_register::{
        applicability_statements::export::ApplicabilityStatementExport,
        iso27001_soa::Iso27001SoaExport,
        policies::{
            exceptions::audited::AuditedPolicyException,
            pictures::{self, Picture},
            roster::{RosterCounts, render_csv, render_json},
            second_text,
        },
        program_risks::snapshots::RiskAssessmentSnapshot,
    },
    errors::{self, conflict, invalid},
    evidence_documents,
    evidence_retention::{
        redactions::{self, RedactionSummary},
        types::RestrictedExportClass,
    },
    external_findings::Report,
    framework_packs::{
        applicability::{AuditedApplicability, NotApplicableRequirement},
        levels::AuditedLevel,
    },
    handoff_package::{
        format::SUMMARY_FILE,
        manifest::{EngagementHeader, Exporter},
        package::{self, Header, PackageArtifact, PackageDocument, PackageError, Selected, Signer},
        routes::{active_failure, not_configured},
        signing::{self, SigningError, SigningSecret},
    },
    people::profile_display_name_sql,
    validation::positive_id,
    workspace_brand::{self, HiddenArea},
};
use open_compliance_core::{csv_export::CsvSeparator, file_turns};

/// Bytes of attached check results, as the database writes them, one package or evidence archive
/// may load.
pub(crate) const MAX_RECEIPT_TEXT_BYTES: i64 = 12 * 1024 * 1024;
pub(crate) const MAX_DOWNLOAD_BYTES: usize = 8 * 1024 * 1024;
/// Most feedback events one package carries: 20 for each record an engagement can hold. Feedback
/// is never deleted, so a lower limit would leave a long review without a package for good.
const MAX_FEEDBACK_EVENTS: i64 = MAX_ENGAGEMENT_RECORDS as i64 * 20;
/// Bytes of the pictures of its policies one package or evidence archive may carry.
pub(crate) const MAX_PICTURE_BYTES: usize = pictures::FILE_PICTURES_BYTES_MAX;
/// Bytes of population rows (canonical JSON and CSV together) one package may carry.
const MAX_POPULATION_BYTES: usize = 32 * 1024 * 1024;
/// Bytes of the selected vendors, incidents, change records and vulnerabilities one package may
/// carry. They have their own budget, so a long history never crowds out the evidence.
const MAX_RECORD_BYTES: usize = 32 * 1024 * 1024;
/// Response header naming the manifest digest the export history records.
const PACKAGE_DIGEST_HEADER: header::HeaderName =
    header::HeaderName::from_static("x-package-digest");

fn is_false(value: &bool) -> bool {
    !*value
}

fn count_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

/// Counts of active records included in a handoff package, by section.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HandoffPreviewSections {
    pub checks: u32,
    pub reports: u32,
    pub document_versions: u32,
    pub controls: u32,
    pub manual_evidence: u32,
    pub prowler_evidence: u32,
    pub policies: u32,
    pub policy_rosters: u32,
    pub risks: u32,
    pub risk_snapshots: u32,
    pub iso27001_soa: u32,
    pub applicability_statement: u32,
    pub github_window_sample: u32,
    pub github_repositories: u32,
    pub governance_records: u32,
    pub internal_audits: u32,
    pub management_reviews: u32,
    pub nonconformities: u32,
    pub scope_entries: u32,
    pub feedback: u32,
    pub audit_team: u32,
    /// Requirements of the framework that do not apply to the workspace.
    pub requirements_not_applicable: u32,
    /// Populations released to the audit team.
    pub populations: u32,
    /// Rows the audit team sampled from those populations.
    pub population_samples: u32,
    /// Requests on the audit team's request list.
    pub requests: u32,
    pub vendors: u32,
    pub incidents: u32,
    pub changes: u32,
    pub vulnerabilities: u32,
}

/// Selected records left out of a successful export (payloads/bytes omitted while digest markers stay).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HandoffPreviewOmitted {
    /// Withdrawn checks, external reports, and document versions.
    pub withdrawn: u32,
    /// Checks and document versions removed under retention without a redacted copy.
    pub tombstoned: u32,
}

/// Selected records that block exporting until redacted copies are prepared (`POST /export` returns 409).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HandoffPreviewBlocking {
    /// Restricted checks and document versions awaiting a redacted copy.
    pub awaiting_redaction: u32,
}

/// Read-only preview of what `POST /api/audit-engagements/{id}/export` includes, omits, or blocks on.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HandoffPreview {
    pub access: Member,
    /// Record types restricted to redacted derivatives only in this engagement (always serialized,
    /// including `[]`, so loaded preview is strictly authoritative over any prior prop).
    pub restricted_export_classes: Vec<RestrictedExportClass>,
    pub sections: HandoffPreviewSections,
    /// Active checks and document versions included as redacted derivatives.
    pub redacted: u32,
    /// Records left out of a successful export.
    pub omitted: HandoffPreviewOmitted,
    /// Records that block the export.
    pub blocking: HandoffPreviewBlocking,
    /// Records selected for this engagement of kinds the package does not carry, by kind.
    pub not_included: Vec<NotIncluded>,
}

struct ActiveCheckPayload {
    receipt: Receipt,
    redaction_summary: Option<RedactionSummary>,
}

enum CheckOutcome {
    Active {
        redacted: bool,
        payload: Box<ActiveCheckPayload>,
    },
    Tombstoned,
    MissingRedaction,
}

struct CollectedHandoff {
    engagement: AuditEngagement,
    restricted_export_classes: Vec<RestrictedExportClass>,
    sections: HandoffPreviewSections,
    redacted: u32,
    omitted: HandoffPreviewOmitted,
    blocking: HandoffPreviewBlocking,
    manual_selections: Vec<manual_evidence::ManualEvidenceSelection>,
    prowler_evidence: Vec<prowler::SelectedProwlerEvidence>,
    statement_id: Option<i64>,
    github_window_sample: Option<github_window_sample::GitHubWindowSample>,
    selected_policies: Vec<policies::SelectedPolicy>,
    frozen_rosters: Vec<policy_rosters::FrozenPolicyRoster>,
    controls: Vec<controls::SelectedControl>,
    risks: Vec<risks::SelectedRisk>,
    governance_records: Vec<governance_records::GovernanceRevision>,
    internal_audits: Vec<governance_records::SelectedInternalAudit>,
    management_reviews: Vec<governance_records::SelectedManagementReview>,
    nonconformities: Vec<governance_records::SelectedNonconformity>,
    iso27001_soa: Option<Iso27001SoaExport>,
    requirements_not_applicable: Vec<NotApplicableRequirement>,
    requirements_excluded_in_statement: u32,
    features_not_in_menu: Vec<HiddenArea>,
    framework_level: Option<AuditedLevel>,
    risk_snapshots: Vec<RiskAssessmentSnapshot>,
    feedback: Vec<feedback::AuditFeedbackEvent>,
    checks: Vec<HandoffCheck>,
    reports: Vec<HandoffReport>,
    redactions: Vec<HandoffRedactionEntry>,
    missing_redactions: Vec<MissingRedaction>,
    documents: Vec<PackageDocument>,
    document_versions: Vec<HandoffDocumentVersion>,
    withheld_feedback_attachments: u32,
    github_repositories: Option<crate::github_repositories::Report>,
    audit_team: Vec<team::EngagementReviewer>,
    populations: Vec<populations::PopulationSummary>,
    requests: Vec<requests::HandoffAuditRequest>,
    records: SelectedRecords,
    not_included: Vec<NotIncluded>,
}

/// One immutable redacted derivative entry recorded in `handoff.json` and checked offline by
/// `verify-handoff`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HandoffRedactionEntry {
    /// `"document_version"` or `"check_receipt"`.
    pub target_kind: String,
    /// `"<document_id>:v<version>"` or `"<check_id>"`.
    pub record_id: String,
    pub original_digest: String,
    pub redacted_digest: String,
    pub redacted_fields: Vec<String>,
    /// Path inside the ZIP archive for redacted document versions (`documents/...`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    pub reason: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct MissingRedaction {
    target_kind: String,
    record_id: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct RedactionRequiredError {
    error: ErrorCode,
    missing: Vec<MissingRedaction>,
}

/// The fixed statement every handoff package carries, word for word the one the engagement screen
/// and the reviewer's disposition form show (`apps/web/src/audit-engagements/opinionNotice.ts`).
const OPINION_NOTICE: &str = "These records show evidence and the audit team's dispositions on it. The audit opinion or certification decision belongs to the independent auditor or certification body and is not recorded in Open Compliance.";

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Handoff {
    format_version: u8,
    /// What the package is and is not: evidence and reviewer dispositions, never the audit opinion
    /// or certification decision, which the independent auditor or certification body makes.
    opinion_notice: &'static str,
    engagement: AuditEngagement,
    /// Record types restricted to redacted derivatives only at export time.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    restricted_export_classes: Vec<RestrictedExportClass>,
    /// Ledger of redacted derivatives included in this package, linking each redacted digest to
    /// its original digest and named redacted fields.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    redactions: Vec<HandoffRedactionEntry>,
    /// The audit team as the exporter sees it: current reviewers, and for operators removed ones too.
    audit_team: Vec<team::EngagementReviewer>,
    checks: Vec<HandoffCheck>,
    reports: Vec<HandoffReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    manual_evidence: Vec<manual_evidence::SelectedManualEvidence>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    prowler_evidence: Vec<prowler::SelectedProwlerEvidence>,
    feedback: Vec<feedback::AuditFeedbackEvent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    applicability_statement: Option<ApplicabilityStatementExport>,
    /// Frozen links on the selected statement whose exact receipt this engagement also selects.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(max_items = 1000)]
    statement_receipt_links: Vec<applicability_statement::StatementReceiptLink>,
    #[serde(skip_serializing_if = "Option::is_none")]
    github_window_sample: Option<github_window_sample::GitHubWindowSample>,
    /// GitHub repository coverage when the handoff was exported: N of M selected repositories
    /// complete, each repository, and those not covered.
    #[serde(skip_serializing_if = "Option::is_none")]
    github_repositories: Option<crate::github_repositories::Report>,
    /// Selected document versions. Each one's exact bytes are a file of the package, listed in its manifest.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    document_versions: Vec<HandoffDocumentVersion>,
    /// Selected control register records at their pinned revisions, each with its canonical JSON
    /// file path inside the package.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    controls: Vec<HandoffControl>,
    /// Policy revisions in force on the as-of date or during the period, with their approved text
    /// and package document path.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    policies: Vec<HandoffPolicy>,
    /// Frozen dated policy acknowledgement rosters, each shipped as CSV and JSON inside the package.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    policy_rosters: Vec<HandoffPolicyRoster>,
    /// Selected risks at their pinned revisions with their independent acceptance (proposer, reason
    /// code, rationale, review date, and once decided the approver and whether they approved it
    /// without an independent approver) and the risk owner's residual-risk acceptance for that
    /// pinned revision (who accepted it and when). People are named without their membership
    /// status.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    risks: Vec<risks::SelectedRisk>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    governance_records: Vec<governance_records::GovernanceRevision>,
    /// Selected internal audits at their pinned revisions.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    internal_audits: Vec<governance_records::SelectedInternalAudit>,
    /// Selected management reviews at their pinned revisions.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    management_reviews: Vec<governance_records::SelectedManagementReview>,
    /// Selected nonconformities and corrective actions at their pinned revisions.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    nonconformities: Vec<governance_records::SelectedNonconformity>,
    /// Selected approved ISO/IEC 27001:2022 Statement of Applicability version, frozen without
    /// live draft fields. People are named without their membership status.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    iso27001_soa: Option<Iso27001SoaExport>,
    /// Requirements of the engagement's framework that the workspace decided do not apply, with who
    /// decided it, when and why. People are named without their membership status.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    requirements_not_applicable: Vec<NotApplicableRequirement>,
    /// How many requirements of the framework the approved Statement of Applicability excludes. The
    /// statement gives the reasons.
    #[serde(skip_serializing_if = "super::types::is_zero")]
    #[schema(required = false)]
    requirements_excluded_in_statement: u32,
    /// The features the workspace had switched off in its menu when the package was made. Their records
    /// stay, and the package holds the selected ones like any other.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    features_not_in_menu: Vec<HiddenArea>,
    /// The level of the engagement's framework the workspace works towards, with who chose it and
    /// when. The person is named without their membership status.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    framework_level: Option<AuditedLevel>,
    /// Selected frozen Risk Assessment Snapshots, newest first. People are named without their
    /// membership status.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    risk_snapshots: Vec<RiskAssessmentSnapshot>,
    /// Populations the operator released to the audit team, oldest first, each with its draws
    /// and the package paths of its rows as canonical JSON (whose SHA-256 is `digest`) and CSV.
    /// Unreleased populations are left out.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    populations: Vec<populations::HandoffPopulation>,
    /// The audit team's request list as the audit team sees it: each request with its sent
    /// answers and decisions, and the shared thread. Internal owners, dates and notes stay out.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    requests: Vec<requests::HandoffAuditRequest>,
    /// Selected vendors, incidents, change records and vulnerabilities as they stood when the
    /// package was exported, each with the package path of its JSON file.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    records: Vec<HandoffRecord>,
    /// Records selected for this engagement of kinds the package does not carry, by kind. The
    /// signed manifest names them too.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    not_included: Vec<NotIncluded>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct HandoffDocumentVersion {
    #[serde(flatten)]
    selection: document_versions::SelectedDocumentVersion,
    /// Path of the exact bytes inside the package. Absent once withdrawn or tombstoned.
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<String>,
    /// Redacted derivative digest when `redacted` is true.
    #[serde(skip_serializing_if = "Option::is_none")]
    redacted_digest: Option<String>,
    /// Named fields removed in this redacted derivative when `redacted` is true.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    redacted_fields: Vec<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(untagged)]
enum HandoffCheck {
    Active(Box<SelectedCheck>),
    Omitted(OmittedSelectedCheck),
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct HandoffPolicy {
    #[serde(flatten)]
    policy: policies::SelectedPolicy,
    /// Path of the approved policy Markdown document inside the package.
    file: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct HandoffControl {
    #[serde(flatten)]
    control: controls::SelectedControl,
    /// Path of the canonical control revision JSON record inside the package.
    file: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct HandoffPolicyRoster {
    id: String,
    policy_id: String,
    policy_title: String,
    revision: i32,
    #[schema(required = true)]
    round_number: Option<i32>,
    as_of_on: NaiveDate,
    revision_digest: String,
    roster_digest: String,
    counts: RosterCounts,
    selected_at: DateTime<Utc>,
    /// Path of the deterministic CSV acknowledgement roster inside the package.
    csv_file: String,
    /// Path of the deterministic JSON acknowledgement roster inside the package.
    json_file: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct SelectedCheck {
    check_id: String,
    #[serde(flatten)]
    receipt: Receipt,
    #[serde(default, skip_serializing_if = "is_false")]
    redacted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    original_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    redacted_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    redacted_fields: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    redaction: Option<RedactionSummary>,
    /// The exception recorded on this check revision: its proposer, reason and expiry, and once
    /// decided its approver, the role they decided as, and whether they approved it without an
    /// independent approver. People are named without their membership status.
    #[serde(skip_serializing_if = "Option::is_none")]
    exception: Option<check_review::exceptions::CheckException>,
    /// The approved exception that covered this failed connector run when it arrived, with its
    /// single-operator mark.
    #[serde(skip_serializing_if = "Option::is_none")]
    covered_by: Option<check_review::exceptions::coverage::CoveringException>,
    /// The members' decisions the check's result stands on, with their history: a confirmation of
    /// a people list kept by hand, and whether the check's test applies. Left out when nothing
    /// was decided.
    #[serde(skip_serializing_if = "Option::is_none")]
    basis: Option<check_basis::Basis>,
    /// Connector remediation tasks following this check that an operator closed without proof while
    /// the connector was disconnected or the test passed with resources left out, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    remediation_closures_without_proof:
        Vec<crate::remediation_tasks::RemediationClosureWithoutProof>,
}

/// Marker emitted in `handoff.json` when a selected check was withdrawn or deleted under retention
/// so its payload is omitted while its immutable digest and withdrawal/tombstone metadata remain.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct OmittedSelectedCheck {
    check_id: String,
    evidence_revision_digest: String,
    #[serde(default, skip_serializing_if = "is_false")]
    tombstoned: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    withdrawn: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    withdrawn_by_member_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    withdrawn_by_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    withdrawn_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    withdrawn_reason: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(untagged)]
enum HandoffReport {
    Active(Box<ActiveHandoffReport>),
    Withdrawn(WithdrawnHandoffReport),
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ActiveHandoffReport {
    /// The title of the finding the report belongs to. A withdrawn report has none here: the audit
    /// team no longer sees it.
    finding_title: String,
    #[serde(flatten)]
    report: Report,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct WithdrawnHandoffReport {
    finding_id: String,
    report_id: String,
    withdrawn: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    withdrawn_by_member_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    withdrawn_by_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    withdrawn_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    withdrawn_reason: Option<String>,
}

async fn collect_handoff(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    engagement: AuditEngagement,
    due_soon_days: i32,
) -> Result<CollectedHandoff, AppError> {
    let mut selected = selections(
        tx,
        &member.workspace_id,
        &engagement.id,
        Some(MAX_ENGAGEMENT_RECORDS as i64 + 1),
    )
    .await?;
    let manual_selections = manual_evidence::selections(tx, &engagement).await?;
    let prowler_evidence = prowler::selected(tx, &engagement).await?;
    let statement_id = applicability_statement::selection_id(tx, &engagement).await?;
    let github_window_sample = github_window_sample::read(tx, &engagement).await?;
    let document_selections = document_versions::selections(tx, &engagement, false, true).await?;
    let mut controls = controls::selected(tx, &engagement).await?;
    let mut selected_policies = policies::selected(tx, &engagement, true).await?;
    let frozen_rosters = policy_rosters::selected_for_export(tx, &engagement).await?;
    let mut risks = risks::selected(tx, &engagement).await?;
    let governance_records = governance_records::selected_for_engagement(
        tx,
        &engagement.workspace_id,
        &engagement.id,
        MAX_ENGAGEMENT_RECORDS,
    )
    .await?;
    let mut internal_audits = governance_records::selected_internal_audits(tx, &engagement).await?;
    let mut management_reviews =
        governance_records::selected_management_reviews(tx, &engagement).await?;
    let mut nonconformities = governance_records::selected_nonconformities(tx, &engagement).await?;

    crate::people::as_seen_by(crate::access::Role::Reviewer, &mut controls);
    crate::people::as_seen_by(crate::access::Role::Reviewer, &mut selected_policies);
    crate::people::as_seen_by(crate::access::Role::Reviewer, &mut risks);
    crate::people::as_seen_by(crate::access::Role::Reviewer, &mut internal_audits);
    crate::people::as_seen_by(crate::access::Role::Reviewer, &mut management_reviews);
    crate::people::as_seen_by(crate::access::Role::Reviewer, &mut nonconformities);

    let iso27001_soa = iso27001_soa::export_for_handoff(tx, &engagement).await?;
    let AuditedApplicability {
        requirements: mut requirements_not_applicable,
        excluded_in_statement: requirements_excluded_in_statement,
    } = super::types::requirements_not_applicable(tx, &engagement).await?;
    crate::people::as_seen_by(
        crate::access::Role::Reviewer,
        &mut requirements_not_applicable,
    );
    let features_not_in_menu =
        workspace_brand::hidden_area_names(tx, &engagement.workspace_id).await?;
    let mut framework_level = super::types::framework_level(tx, &engagement).await?;
    crate::people::as_seen_by(crate::access::Role::Reviewer, &mut framework_level);
    let risk_snapshots = risk_snapshots::selected_for_handoff(tx, &engagement).await?;
    let populations = populations::released(tx, &engagement).await?;
    let requests = requests::for_handoff(tx, &engagement, due_soon_days).await?;
    let records = handoff_records::selected(tx, &engagement).await?;
    let not_included = not_included::count(tx, &engagement).await?;
    let scope_entry_count = engagement.scope_entries.as_ref().map_or(0, Vec::len);
    if selected.len()
        + manual_selections.len()
        + prowler_evidence.len()
        + usize::from(statement_id.is_some())
        + usize::from(github_window_sample.is_some())
        + document_selections.len()
        + controls.len()
        + policies::count(&selected_policies)
        + frozen_rosters.len()
        + risks.len()
        + governance_records.len()
        + internal_audits.len()
        + management_reviews.len()
        + nonconformities.len()
        + usize::from(iso27001_soa.is_some())
        + risk_snapshots.len()
        + scope_entry_count
        > MAX_ENGAGEMENT_RECORDS
    {
        return Err(too_large());
    }
    selected.sort_unstable();
    // PostgreSQL adds whitespace to JSON text. Bound receipt loading here and
    // measure the compact download separately during serialization.
    let receipt_text_bytes = sqlx::query_scalar::<_, i64>(
        "SELECT COALESCE(sum(octet_length(receipt.evidence::text)), 0)
         FROM audit_engagement_checks selection
         JOIN review_evidence_receipts receipt
           USING (workspace_id, check_id, evidence_revision_digest)
         WHERE selection.workspace_id = $1
           AND selection.engagement_id = $2
           AND selection.withdrawn_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .fetch_one(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;
    if receipt_text_bytes > MAX_RECEIPT_TEXT_BYTES {
        return Err(too_large());
    }
    let mut feedback = feedback::handoff_history(
        tx,
        &member.workspace_id,
        &engagement.id,
        MAX_FEEDBACK_EVENTS + 1,
    )
    .await?;
    if feedback.len() > MAX_FEEDBACK_EVENTS as usize {
        return Err(too_large());
    }

    let mut sections = HandoffPreviewSections::default();
    let mut redacted = 0u32;
    let mut omitted = HandoffPreviewOmitted::default();
    let mut checks = Vec::new();
    let mut reports = Vec::new();
    let mut redactions = Vec::new();
    let mut missing_redactions = Vec::new();

    for selection in selected {
        match selection {
            AuditSelection::Check {
                check_id,
                evidence_revision_digest,
            } => {
                let meta = selected_check_meta(
                    tx,
                    member,
                    &engagement,
                    &check_id,
                    &evidence_revision_digest,
                )
                .await?;
                if meta.withdrawn_at.is_some() {
                    omitted.withdrawn += 1;

                    checks.push(HandoffCheck::Omitted(OmittedSelectedCheck {
                        check_id,
                        evidence_revision_digest,
                        tombstoned: false,
                        withdrawn: true,
                        withdrawn_by_member_id: meta.withdrawn_by_member_id,
                        withdrawn_by_name: meta.withdrawn_by_name,
                        withdrawn_at: meta.withdrawn_at,
                        withdrawn_reason: meta.withdrawn_reason,
                    }));

                    continue;
                }

                let restricted = engagement.restricts_checks() || meta.redaction_id.is_some();
                let outcome = if restricted {
                    if let Some(resolved) = redactions::resolve_check_redaction(
                        tx,
                        &member.workspace_id,
                        &check_id,
                        &evidence_revision_digest,
                        meta.redaction_id,
                    )
                    .await?
                    {
                        let payload = {
                            let mut evidence = resolved.payload;
                            evidence.sort_all_objects();
                            let receipt = Receipt {
                                evidence_revision_digest: resolved.summary.redacted_digest.clone(),
                                evidence,
                                capture_digest: None,
                            };
                            Box::new(ActiveCheckPayload {
                                receipt,
                                redaction_summary: Some(resolved.summary),
                            })
                        };
                        CheckOutcome::Active {
                            redacted: true,
                            payload,
                        }
                    } else {
                        match reviews::receipt(tx, member, &check_id, &evidence_revision_digest)
                            .await
                        {
                            Err(reviews::Error::Tombstoned) => CheckOutcome::Tombstoned,
                            Ok(_) => CheckOutcome::MissingRedaction,
                            Err(error) => return Err(receipt_error(error)),
                        }
                    }
                } else {
                    match reviews::receipt(tx, member, &check_id, &evidence_revision_digest).await {
                        Ok(mut receipt) => {
                            let payload = {
                                receipt.evidence.sort_all_objects();
                                Box::new(ActiveCheckPayload {
                                    receipt,
                                    redaction_summary: None,
                                })
                            };
                            CheckOutcome::Active {
                                redacted: false,
                                payload,
                            }
                        }
                        Err(reviews::Error::Tombstoned) => CheckOutcome::Tombstoned,
                        Err(error) => return Err(receipt_error(error)),
                    }
                };

                let (is_redacted, payload) = match outcome {
                    CheckOutcome::MissingRedaction => {
                        missing_redactions.push(MissingRedaction {
                            target_kind: "check_receipt".to_owned(),
                            record_id: check_id,
                        });
                        continue;
                    }
                    CheckOutcome::Tombstoned => {
                        omitted.tombstoned += 1;

                        checks.push(HandoffCheck::Omitted(OmittedSelectedCheck {
                            check_id,
                            evidence_revision_digest,
                            tombstoned: true,
                            withdrawn: false,
                            withdrawn_by_member_id: None,
                            withdrawn_by_name: None,
                            withdrawn_at: None,
                            withdrawn_reason: None,
                        }));

                        continue;
                    }
                    CheckOutcome::Active { redacted, payload } => (redacted, payload),
                };

                sections.checks += 1;
                if is_redacted {
                    redacted += 1;
                }
                let ActiveCheckPayload {
                    receipt,
                    redaction_summary,
                } = *payload;

                let exception = check_review::exceptions::on_revision(
                    tx,
                    &member.workspace_id,
                    &check_id,
                    &evidence_revision_digest,
                )
                .await
                .map_err(errors::database_unavailable)?
                .map(check_review::exceptions::CheckException::for_handoff)
                .map(|exception| {
                    if is_redacted {
                        exception.without_resource_names()
                    } else {
                        exception
                    }
                });
                let covered_by = check_review::exceptions::coverage::covering_selected(
                    tx,
                    &member.workspace_id,
                    &check_id,
                )
                .await
                .map_err(errors::database_unavailable)?
                .map(check_review::exceptions::coverage::CoveringException::for_handoff);
                let basis = check_basis::of_check(tx, member, &check_id)
                    .await?
                    .for_handoff()
                    .map(|basis| {
                        if is_redacted {
                            basis.without_resource_names()
                        } else {
                            basis
                        }
                    });
                let remediation_closures_without_proof =
                    crate::remediation_tasks::store::closures_without_proof(
                        tx,
                        &member.workspace_id,
                        &check_id,
                    )
                    .await
                    .map_err(errors::database_unavailable)?
                    .into_iter()
                    .map(crate::remediation_tasks::RemediationClosureWithoutProof::for_handoff)
                    .collect();

                let (original_digest, redacted_digest, redacted_fields) =
                    if let Some(ref summary) = redaction_summary {
                        redactions.push(HandoffRedactionEntry {
                            target_kind: "check_receipt".to_owned(),
                            record_id: check_id.clone(),
                            original_digest: summary.original_digest.clone(),
                            redacted_digest: summary.redacted_digest.clone(),
                            redacted_fields: summary.redacted_fields.clone(),
                            file: None,
                            reason: summary.reason.clone(),
                        });
                        (
                            Some(summary.original_digest.clone()),
                            Some(summary.redacted_digest.clone()),
                            summary.redacted_fields.clone(),
                        )
                    } else {
                        (None, None, Vec::new())
                    };

                checks.push(HandoffCheck::Active(Box::new(SelectedCheck {
                    check_id,
                    receipt,
                    redacted: is_redacted,
                    original_digest,
                    redacted_digest,
                    redacted_fields,
                    redaction: redaction_summary,
                    exception,
                    covered_by,
                    basis,
                    remediation_closures_without_proof,
                })));
            }
            AuditSelection::Report {
                finding_id,
                report_id,
            } => {
                let withdrawn =
                    selected_report_withdrawal(tx, member, &engagement, &finding_id, &report_id)
                        .await?;
                if withdrawn.withdrawn_at.is_some() {
                    omitted.withdrawn += 1;

                    reports.push(HandoffReport::Withdrawn(WithdrawnHandoffReport {
                        finding_id,
                        report_id,
                        withdrawn: true,
                        withdrawn_by_member_id: withdrawn.withdrawn_by_member_id,
                        withdrawn_by_name: withdrawn.withdrawn_by_name,
                        withdrawn_at: withdrawn.withdrawn_at,
                        withdrawn_reason: withdrawn.withdrawn_reason,
                    }));
                } else {
                    sections.reports += 1;

                    let mut report =
                        selected_report(tx, member, &engagement, &finding_id, &report_id).await?;
                    crate::people::as_seen_by(crate::access::Role::Reviewer, [&mut report]);
                    let finding_title = sqlx::query_scalar(
                        "SELECT title FROM external_findings WHERE workspace_id = $1 AND id = $2",
                    )
                    .bind(&member.workspace_id)
                    .bind(&finding_id)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(errors::database_unavailable)?;
                    reports.push(HandoffReport::Active(Box::new(ActiveHandoffReport {
                        finding_title,
                        report,
                    })));
                }
            }
        }
    }

    let mut documents = Vec::new();
    let mut paths = BTreeSet::new();
    let mut seen_doc_versions = BTreeSet::new();
    let mut seen_redactions = BTreeSet::new();
    let mut seen_missing_redactions = BTreeSet::new();
    let mut document_versions = Vec::with_capacity(document_selections.len());
    for selection in document_selections {
        let doc_id = selection.document_id()?;
        let version = selection.version();
        seen_doc_versions.insert((doc_id, version));
        if selection.withdrawn() {
            omitted.withdrawn += 1;

            document_versions.push(HandoffDocumentVersion {
                selection,
                file: None,
                redacted_digest: None,
                redacted_fields: Vec::new(),
            });

            continue;
        }
        if selection.tombstoned() && !selection.is_redacted() {
            omitted.tombstoned += 1;

            document_versions.push(HandoffDocumentVersion {
                selection,
                file: None,
                redacted_digest: None,
                redacted_fields: Vec::new(),
            });

            continue;
        }
        if selection.redaction_missing() {
            let record_id = format!("{doc_id}:v{version}");
            if seen_missing_redactions.insert(("document_version".to_owned(), record_id.clone())) {
                missing_redactions.push(MissingRedaction {
                    target_kind: "document_version".to_owned(),
                    record_id,
                });
            }
            continue;
        }

        sections.document_versions += 1;
        if selection.is_redacted() {
            redacted += 1;
        }

        let size = selection.size_bytes().ok_or_else(unavailable)?;
        let path = package::document_path(&doc_id.to_string(), version, selection.file_name());
        if paths.insert(path.clone()) {
            documents.push(PackageDocument {
                path: path.clone(),
                digest: selection.stored_digest().to_owned(),
                size: size as u64,
            });
        }
        let (redacted_digest, redacted_fields) = if let Some(summary) = selection.redaction() {
            let record_id = format!("{doc_id}:v{version}");
            if seen_redactions.insert((
                "document_version".to_owned(),
                record_id.clone(),
                summary.original_digest.clone(),
            )) {
                redactions.push(HandoffRedactionEntry {
                    target_kind: "document_version".to_owned(),
                    record_id,
                    original_digest: summary.original_digest.clone(),
                    redacted_digest: summary.redacted_digest.clone(),
                    redacted_fields: summary.redacted_fields.clone(),
                    file: Some(path.clone()),
                    reason: summary.reason.clone(),
                });
            }
            (
                Some(summary.redacted_digest.clone()),
                summary.redacted_fields.clone(),
            )
        } else {
            (None, Vec::new())
        };
        document_versions.push(HandoffDocumentVersion {
            selection,
            file: Some(path),
            redacted_digest,
            redacted_fields,
        });
    }

    let mut withheld_feedback_attachments = 0u32;
    for entry in &mut feedback {
        let Some(att) = entry.attachment.as_mut() else {
            continue;
        };
        let doc_id = positive_id(&att.document_id)?;
        let version = att.version;
        let policy = document_versions::pinned_policy(
            tx,
            &engagement.workspace_id,
            &engagement.id,
            doc_id,
            version,
        )
        .await?;
        let parent_withdrawn =
            feedback::parent_selection_withdrawn(tx, &engagement, &entry.selection)
                .await?
                .is_some();
        let withdrawn =
            parent_withdrawn || policy.as_ref().is_some_and(|p| p.withdrawn_at.is_some());
        let redaction_id = policy.and_then(|p| p.redaction_id);
        let resolved = document_versions::resolve_document_metadata(
            tx,
            &engagement,
            document_versions::RawDocumentMetadata {
                document_id: doc_id,
                version,
                title: att.title.clone(),
                file_name: att.file_name.clone(),
                content_type: att.content_type.clone(),
                size_bytes: att.size_bytes,
                digest: att.digest.clone().unwrap_or_default(),
                tombstoned_at: att.tombstoned_at,
            },
            redaction_id,
            withdrawn,
            false,
            true,
        )
        .await?;

        if withdrawn {
            att.title = resolved.title;
            att.file_name.clear();
            att.content_type = resolved.content_type;
            att.size_bytes = 0;
            att.digest = None;
            att.original_digest = None;
            att.redacted = false;
            att.redaction = None;
            att.redacted_digest = None;
            att.redacted_fields.clear();
            att.redaction_missing = false;
            att.withdrawn = true;
            att.withheld = true;
            att.withheld_reason = Some("withdrawn".to_owned());
            att.file = None;
            withheld_feedback_attachments += 1;
            if seen_doc_versions.insert((doc_id, version)) {
                omitted.withdrawn += 1;
            }
            continue;
        }
        if att.tombstoned_at.is_some() && !resolved.redacted {
            att.withheld = true;
            att.withheld_reason = Some("tombstoned".to_owned());
            att.file = None;
            withheld_feedback_attachments += 1;
            if seen_doc_versions.insert((doc_id, version)) {
                omitted.tombstoned += 1;
            }
            continue;
        }
        if resolved.redaction_missing {
            att.redaction_missing = true;
            att.file = None;
            let record_id = format!("{doc_id}:v{version}");
            if seen_missing_redactions.insert(("document_version".to_owned(), record_id.clone())) {
                missing_redactions.push(MissingRedaction {
                    target_kind: "document_version".to_owned(),
                    record_id,
                });
            }
            continue;
        }

        let newly_seen = seen_doc_versions.insert((doc_id, version));
        if resolved.redacted && newly_seen {
            redacted += 1;
        }
        att.title = resolved.title;
        att.file_name = resolved.file_name;
        att.content_type = resolved.content_type;
        att.size_bytes = resolved.size_bytes;
        att.digest = resolved.digest;
        att.original_digest = resolved.original_digest;
        att.redacted = resolved.redacted;
        att.redaction_missing = false;
        if resolved.redacted {
            att.tombstoned_at = None;
        }

        let size = u64::try_from(att.size_bytes).map_err(|_| unavailable())?;
        let path = package::document_path(&doc_id.to_string(), version, &att.file_name);
        if paths.insert(path.clone()) {
            documents.push(PackageDocument {
                path: path.clone(),
                digest: resolved.stored_digest,
                size,
            });
        }
        att.file = Some(path.clone());
        if let Some(summary) = resolved.redaction {
            let record_id = format!("{doc_id}:v{version}");
            att.redacted_digest = Some(summary.redacted_digest.clone());
            att.redacted_fields = summary.redacted_fields.clone();
            if seen_redactions.insert((
                "document_version".to_owned(),
                record_id.clone(),
                summary.original_digest.clone(),
            )) {
                redactions.push(HandoffRedactionEntry {
                    target_kind: "document_version".to_owned(),
                    record_id,
                    original_digest: summary.original_digest.clone(),
                    redacted_digest: summary.redacted_digest.clone(),
                    redacted_fields: summary.redacted_fields.clone(),
                    file: Some(path),
                    reason: summary.reason.clone(),
                });
            }
            att.redaction = Some(Box::new(summary));
        }
    }

    let github_repositories = match crate::github_routes::connection(state)
        .filter(|connection| connection.workspace() == member.workspace_id)
    {
        Some(connection) => Some(
            crate::github_repositories::report(
                tx,
                &member.workspace_id,
                connection.installation_id(),
            )
            .await
            .map_err(errors::database_unavailable)?
            .for_handoff(),
        ),
        None => None,
    };
    let audit_team = team::reviewers(tx, member, &engagement.id).await?;
    let restricted_export_classes = engagement.restricted_export_classes_vec();

    sections.controls = count_u32(controls.len());
    sections.manual_evidence = count_u32(manual_selections.len());
    sections.prowler_evidence = count_u32(prowler_evidence.len());
    sections.policies = count_u32(selected_policies.len());
    sections.policy_rosters = count_u32(frozen_rosters.len());
    sections.risks = count_u32(risks.len());
    sections.risk_snapshots = count_u32(risk_snapshots.len());
    sections.iso27001_soa = u32::from(iso27001_soa.is_some());
    sections.applicability_statement = u32::from(statement_id.is_some());
    sections.github_window_sample = u32::from(github_window_sample.is_some());
    sections.github_repositories = count_u32(
        github_repositories
            .as_ref()
            .map_or(0, crate::github_repositories::Report::repository_count),
    );
    sections.governance_records = count_u32(governance_records.len());
    sections.internal_audits = count_u32(internal_audits.len());
    sections.management_reviews = count_u32(management_reviews.len());
    sections.nonconformities = count_u32(nonconformities.len());
    sections.scope_entries = count_u32(scope_entry_count);
    sections.feedback = count_u32(feedback.len());
    sections.audit_team = count_u32(audit_team.len());
    sections.requirements_not_applicable = count_u32(requirements_not_applicable.len());
    sections.populations = count_u32(populations.len());
    sections.population_samples = u32::try_from(
        populations
            .iter()
            .map(populations::PopulationSummary::sample_count)
            .sum::<i64>(),
    )
    .unwrap_or(u32::MAX);
    sections.requests = count_u32(requests.len());
    sections.vendors = count_u32(records.vendors());
    sections.incidents = count_u32(records.incidents());
    sections.changes = count_u32(records.changes());
    sections.vulnerabilities = count_u32(records.vulnerabilities());

    let blocking = HandoffPreviewBlocking {
        awaiting_redaction: count_u32(missing_redactions.len()),
    };

    Ok(CollectedHandoff {
        engagement,
        restricted_export_classes,
        sections,
        redacted,
        omitted,
        blocking,
        manual_selections,
        prowler_evidence,
        statement_id,
        github_window_sample,
        selected_policies,
        frozen_rosters,
        controls,
        risks,
        governance_records,
        internal_audits,
        management_reviews,
        nonconformities,
        iso27001_soa,
        requirements_not_applicable,
        requirements_excluded_in_statement,
        features_not_in_menu,
        framework_level,
        risk_snapshots,
        feedback,
        checks,
        reports,
        redactions,
        missing_redactions,
        documents,
        document_versions,
        withheld_feedback_attachments,
        github_repositories,
        audit_team,
        populations,
        requests,
        records,
        not_included,
    })
}

/// The document versions whose bytes this package carries, with the name and digest they have in it.
fn packaged_documents(document_versions: &[HandoffDocumentVersion]) -> PackagedDocuments {
    document_versions
        .iter()
        .filter(|version| version.file.is_some())
        .map(|version| {
            let digest = version.redacted_digest.clone();
            let selection = &version.selection;
            (
                selection.document_key(),
                PackagedDocument {
                    file_name: selection.file_name().to_owned(),
                    digest: digest
                        .unwrap_or_else(|| format!("sha256:{}", selection.stored_digest())),
                },
            )
        })
        .collect()
}

/// The package's generated files and `handoff.json`, within every size limit of a package.
struct AssembledHandoff {
    handoff: Handoff,
    text: Vec<u8>,
    artifacts: Vec<PackageArtifact>,
    documents: Vec<PackageDocument>,
    header: EngagementHeader,
    selected_sections: Selected,
    state_at_export: &'static str,
}

/// Builds everything of a package but its signature and the uploaded files it streams, and
/// refuses one that is too large. The preview and the export both run it.
async fn assemble(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    collected: CollectedHandoff,
) -> Result<AssembledHandoff, AppError> {
    let CollectedHandoff {
        engagement,
        restricted_export_classes,
        manual_selections,
        prowler_evidence,
        statement_id,
        github_window_sample,
        selected_policies,
        frozen_rosters,
        controls,
        risks,
        governance_records,
        internal_audits,
        management_reviews,
        nonconformities,
        iso27001_soa,
        requirements_not_applicable,
        requirements_excluded_in_statement,
        features_not_in_menu,
        framework_level,
        risk_snapshots,
        feedback,
        checks,
        reports,
        redactions,
        documents,
        document_versions,
        withheld_feedback_attachments,
        github_repositories,
        audit_team,
        populations,
        requests,
        records,
        not_included,
        ..
    } = collected;

    let mut manual_evidence = Vec::with_capacity(manual_selections.len());
    for selection in manual_selections {
        let evidence = manual_evidence::selected(tx, &engagement, &selection)
            .await?
            .without_people();
        manual_evidence.push(manual_evidence::SelectedManualEvidence {
            control_id: selection.control_id,
            evidence,
        });
    }
    let applicability_statement = applicability_statement::snapshot(tx, member, statement_id)
        .await
        .map_err(|error| {
            if error.status() == StatusCode::UNPROCESSABLE_ENTITY {
                too_large()
            } else {
                error
            }
        })?;
    let statement_receipt_links = if statement_id.is_some() && !checks.is_empty() {
        applicability_statement::selected_receipt_links(tx, &engagement).await?
    } else {
        Vec::new()
    };
    let state_at_export = if engagement.completed_at.is_some() {
        "completed"
    } else if engagement.revoked_at.is_some() {
        "revoked"
    } else {
        "open"
    };
    let header = EngagementHeader {
        id: engagement.id.clone(),
        title: engagement.title.clone(),
        period_from: engagement.period_from,
        period_until: engagement.period_until,
        as_of_on: engagement.as_of_on,
        state_at_export: state_at_export.to_owned(),
    };
    let selected_sections = Selected {
        documents: !document_versions.is_empty(),
        statement_of_applicability: applicability_statement.is_some() || iso27001_soa.is_some(),
        redacted: !redactions.is_empty(),
        policy_rosters: !frozen_rosters.is_empty(),
        populations: !populations.is_empty(),
        requests: !requests.is_empty(),
        withheld_feedback_attachments,
        not_included_note: not_included::manifest_note(&not_included),
    };
    let mut artifacts =
        Vec::with_capacity(selected_policies.len() + frozen_rosters.len() * 2 + controls.len());
    let mut handoff_controls = Vec::with_capacity(controls.len());
    for control in controls {
        let file = package::control_path(&control.control_id, control.revision);
        let bytes = control.canonical_revision_bytes();
        artifacts.push(PackageArtifact {
            path: file.clone(),
            bytes,
        });
        handoff_controls.push(HandoffControl { control, file });
    }
    let mut handoff_policies = Vec::with_capacity(selected_policies.len());
    let mut picture_artifacts = Vec::new();
    let mut picture_bytes = MAX_PICTURE_BYTES;
    for policy in selected_policies {
        let files = policy_files(
            tx,
            &engagement.workspace_id,
            &policy,
            "during the audit",
            &mut picture_bytes,
        )
        .await?;
        if !files.pictures_left_out.is_empty() {
            return Err(errors::unprocessable(
                ErrorCode::AuditHandoffPicturesTooLarge,
            ));
        }
        let file = files.document.path.clone();
        artifacts.push(files.document);
        picture_artifacts.extend(files.pictures);
        handoff_policies.push(HandoffPolicy { policy, file });
    }
    let mut handoff_policy_rosters = Vec::with_capacity(frozen_rosters.len());
    for roster in frozen_rosters {
        let snapshot = roster.to_snapshot();
        let csv_file = package::policy_roster_path(
            &snapshot.policy_id,
            snapshot.revision,
            snapshot.as_of_on,
            snapshot.round_number,
            "csv",
        );
        let json_file = package::policy_roster_path(
            &snapshot.policy_id,
            snapshot.revision,
            snapshot.as_of_on,
            snapshot.round_number,
            "json",
        );
        let csv_bytes = render_csv(&snapshot, CsvSeparator::Comma)?;
        let json_bytes = render_json(&snapshot)?;
        artifacts.push(PackageArtifact {
            path: csv_file.clone(),
            bytes: csv_bytes,
        });
        artifacts.push(PackageArtifact {
            path: json_file.clone(),
            bytes: json_bytes,
        });
        handoff_policy_rosters.push(HandoffPolicyRoster {
            id: roster.id.to_string(),
            policy_id: snapshot.policy_id,
            policy_title: snapshot.policy_title,
            revision: snapshot.revision,
            round_number: snapshot.round_number,
            as_of_on: snapshot.as_of_on,
            revision_digest: snapshot.revision_digest,
            roster_digest: snapshot.roster_digest,
            counts: snapshot.counts,
            selected_at: roster.selected_at,
            csv_file,
            json_file,
        });
    }
    // Population rows have their own budget, apart from the 8 MiB of handoff.json and the other
    // generated files, so a large population never crowds out the evidence.
    let mut population_bytes = 0usize;
    let mut population_artifacts = Vec::new();
    let mut handoff_populations = Vec::with_capacity(populations.len());
    for packaged in
        populations::package(tx, &engagement, populations, package::population_path).await?
    {
        for (path, bytes) in packaged.files {
            population_bytes = population_bytes
                .checked_add(bytes.len())
                .filter(|total| *total <= MAX_POPULATION_BYTES)
                .ok_or_else(too_large)?;
            population_artifacts.push(PackageArtifact { path, bytes });
        }
        handoff_populations.push(packaged.population);
    }
    let packaged = packaged_documents(&document_versions);
    let risk_ids = risks.iter().map(risks::SelectedRisk::id).collect();
    let mut record_artifacts = Vec::new();
    let mut handoff_records = Vec::new();
    for written in handoff_records::files(
        tx,
        member,
        &engagement,
        &records,
        &Carried {
            documents: &packaged,
            risk_ids: &risk_ids,
        },
        MAX_RECORD_BYTES,
        too_large,
    )
    .await?
    {
        record_artifacts.push(PackageArtifact {
            path: written.record.file().to_owned(),
            bytes: written.bytes,
        });
        handoff_records.push(written.record);
    }
    let handoff = Handoff {
        format_version: 1,
        opinion_notice: OPINION_NOTICE,
        engagement: AuditEngagement {
            open_follow_ups: None,
            answered_follow_ups: None,
            reviewed_items: None,
            flagged_items: None,
            created_by: None,
            revoked_by: None,
            completed_by: None,
            lifecycle: None,
            assurance_changes: engagement.assurance_changes.map(|changes| {
                changes
                    .into_iter()
                    .map(AssuranceChange::for_handoff)
                    .collect()
            }),
            ..engagement
        },
        restricted_export_classes,
        redactions,
        audit_team,
        checks,
        reports,
        manual_evidence,
        prowler_evidence,
        feedback,
        applicability_statement,
        statement_receipt_links,
        github_window_sample,
        github_repositories,
        document_versions,
        controls: handoff_controls,
        policies: handoff_policies,
        policy_rosters: handoff_policy_rosters,
        risks,
        governance_records,
        internal_audits,
        management_reviews,
        nonconformities,
        iso27001_soa,
        requirements_not_applicable,
        requirements_excluded_in_statement,
        features_not_in_menu,
        framework_level,
        risk_snapshots,
        populations: handoff_populations,
        requests,
        records: handoff_records,
        not_included,
    };
    // Everything but the streamed evidence document bytes shares the 8 MiB download budget
    // (handoff.json plus all generated policy and roster artifacts).
    let artifacts_bytes = artifacts
        .iter()
        .try_fold(0usize, |total, artifact| {
            total.checked_add(artifact.bytes.len())
        })
        .ok_or_else(too_large)?;
    if artifacts_bytes > MAX_DOWNLOAD_BYTES {
        return Err(too_large());
    }
    artifacts.extend(picture_artifacts);
    artifacts.extend(population_artifacts);
    artifacts.extend(record_artifacts);
    let mut text = BoundedBytes::with_limit(MAX_DOWNLOAD_BYTES - artifacts_bytes);
    serde_json::to_writer(&mut text, &handoff).map_err(|error| {
        if error.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
            too_large()
        } else {
            unavailable()
        }
    })?;
    Ok(AssembledHandoff {
        handoff,
        text: text.bytes,
        artifacts,
        documents,
        header,
        selected_sections,
        state_at_export,
    })
}

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/export-preview", operation_id = "previewAuditHandoff",
    params(("id" = String, Path, description = "Audit engagement ID")),
    responses(
        (status = 200, description = "Read-only preview of what exporting the handoff package includes, omits, or blocks on", body = HandoffPreview),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Engagement unavailable in this scope", body = ApiError),
        (status = 422, description = "The package would be refused as too large: more than 300 selections, 12 MiB of uncompressed PostgreSQL receipt text, 8 MiB of serialized JSON besides the selected document contents, or 6,000 feedback events", body = ApiError),
        (status = 500, description = "Handoff preview or selected evidence unavailable", body = ApiError),
        (status = 503, description = "Other downloads are being put together (`server_busy`); try again shortly", body = ApiError)
    )
)]
pub async fn preview(
    State(state): State<AppState>,
    Path(id): Path<String>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
) -> Result<Json<HandoffPreview>, AppError> {
    // The preview builds the package's contents too, but it is a page: it never waits behind files.
    let _turn = file_turns::document(&state, &headers).await?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let collected = collect_handoff(
        &state,
        &mut tx,
        &member,
        engagement,
        requests::due_soon_days(window),
    )
    .await?;
    let preview = HandoffPreview {
        access: member,
        restricted_export_classes: collected.restricted_export_classes.clone(),
        sections: collected.sections.clone(),
        redacted: collected.redacted,
        omitted: collected.omitted.clone(),
        blocking: collected.blocking.clone(),
        not_included: collected.not_included.clone(),
    };
    // A package that waits for redacted copies cannot be measured yet; every other one is built
    // here, so the preview refuses exactly what the export would refuse as too large.
    if collected.missing_redactions.is_empty() {
        assemble(&mut tx, &preview.access, collected).await?;
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(preview))
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/export", operation_id = "exportAuditHandoff",
    params(("id" = String, Path, description = "Audit engagement ID")),
    request_body = EngagementActor,
    responses(
        (status = 200, description = "Signed handoff package: a ZIP archive holding manifest.json, detached Ed25519 and ML-DSA-65 signatures, handoff.json (the engagement, its audit team, the exact selected evidence, reports and complete feedback; schema Handoff) and the bytes of each selected document version. Verify it offline with verify-handoff.", content_type = "application/zip", body = Vec<u8>),
        (status = 400, description = "Invalid actor binding", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Engagement unavailable in this scope", body = ApiError),
        (status = 409, description = "Another download of the member is being prepared (download_in_progress), signing is not set up on this server (handoff_signing_not_configured), the signing key cannot be opened (handoff_signing_key_unreadable), or restricted export requires redacted derivatives that are not yet prepared (redacted_derivative_required)", body = ApiError),
        (status = 422, description = "Handoff exceeds 12 MiB of uncompressed PostgreSQL receipt text, 8 MiB of serialized JSON besides the selected document contents or 6,000 feedback events, or a selected document's file name is longer than a ZIP entry name can be", body = ApiError),
        (status = 500, description = "Handoff or selected evidence unavailable", body = ApiError),
        (status = 503, description = "Other downloads are being put together (`server_busy`); try again shortly", body = ApiError)
    )
)]
pub async fn export(
    State(state): State<AppState>,
    secret: Option<Extension<Arc<SigningSecret>>>,
    Path(id): Path<String>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<EngagementActor>, JsonRejection>,
) -> Result<Response, AppError> {
    // Shared with the task that writes the summary, which goes on when the client has left.
    let turn = Arc::new(file_turns::large_download(&state, &headers).await?);
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(binding) = payload.map_err(|_| invalid())?;
    binding.validate(&member)?;
    if secret.is_some() {
        signing::lock_before_first_key(&mut tx, &member.workspace_id)
            .await
            .map_err(errors::database_unavailable)?;
    }
    // Feedback writes and engagement revocation take an exclusive lock on
    // this row. Keep the shared lock through serialization and the audit event.
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let Some(Extension(secret)) = secret else {
        return Err(not_configured());
    };
    let mut collected = collect_handoff(
        &state,
        &mut tx,
        &member,
        engagement,
        requests::due_soon_days(window),
    )
    .await?;
    let missing = std::mem::take(&mut collected.missing_redactions);
    if !missing.is_empty() {
        return Err(AppError::with_payload(
            StatusCode::CONFLICT,
            ErrorCode::RedactedDerivativeRequired,
            RedactionRequiredError {
                error: ErrorCode::RedactedDerivativeRequired,
                missing,
            },
        ));
    }
    let AssembledHandoff {
        handoff,
        text,
        mut artifacts,
        documents,
        header,
        selected_sections,
        state_at_export,
    } = assemble(&mut tx, &member, collected).await?;
    let store = if documents.is_empty() {
        None
    } else {
        let store = evidence_documents::storage(&state)?.clone();
        let digests = documents
            .iter()
            .map(|document| document.digest.clone())
            .collect();
        store.verify_references(digests).await.map_err(|_| {
            tracing::error!("Selected evidence document bytes are missing");
            unavailable()
        })?;
        Some(store)
    };
    let mut recorded_downloads = BTreeSet::new();
    for version in &handoff.document_versions {
        if version.file.is_some() {
            let doc_id = version.selection.document_id()?;
            let ver = version.selection.version();
            if recorded_downloads.insert((doc_id, ver)) {
                evidence_documents::record_engagement_download(&mut tx, &member, &id, doc_id, ver)
                    .await?;
            }
        }
    }
    for entry in &handoff.feedback {
        if let Some(att) = entry.attachment.as_ref().filter(|att| att.file.is_some()) {
            let doc_id = positive_id(&att.document_id)?;
            if recorded_downloads.insert((doc_id, att.version)) {
                evidence_documents::record_engagement_download(
                    &mut tx,
                    &member,
                    &id,
                    doc_id,
                    att.version,
                )
                .await?;
            }
        }
    }
    let (exported_at, display_name) =
        sqlx::query_as::<_, (DateTime<Utc>, Option<String>)>(concat!(
            "SELECT statement_timestamp(),
                (SELECT ",
            profile_display_name_sql!(),
            " FROM workspace_member_profiles
                 WHERE workspace_id = $1 AND member_id = $2)"
        ))
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    let key = signing::active(&mut tx, &secret, &member.workspace_id)
        .await
        .map_err(active_failure)?;
    let summary = handoff_summary::write(
        &text,
        &handoff_summary::Facts {
            engagement: &header,
            exported_at,
            exported_by: &handoff_summary::person(display_name.as_deref(), &member.member_id),
            not_included: selected_sections.not_included_note.as_deref(),
        },
        Arc::clone(&turn),
    )
    .await?;
    // First after handoff.json, so it is among the first files a person sees.
    artifacts.insert(
        0,
        PackageArtifact {
            path: SUMMARY_FILE.to_owned(),
            bytes: summary,
        },
    );
    let signed = package::sign(
        Header {
            exported_at,
            exported_by: Exporter {
                member_id: member.member_id.clone(),
                display_name,
                role: serde_json::to_value(member.role)
                    .ok()
                    .and_then(|role| role.as_str().map(str::to_owned))
                    .unwrap_or_default(),
            },
            engagement: header,
        },
        &selected_sections,
        text,
        artifacts,
        documents,
        Signer {
            key: &key,
            secret: &secret,
            workspace: &member.workspace_id,
        },
    )
    .map_err(|error| match error {
        PackageError::TooLarge => too_large(),
        PackageError::Signing(SigningError::Unreadable) => {
            conflict(ErrorCode::HandoffSigningKeyUnreadable)
        }
        PackageError::Signing(SigningError::Unavailable) | PackageError::Unavailable => {
            unavailable()
        }
    })?;
    let export_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO audit_handoff_exports
         (workspace_id, engagement_id, exported_by_member_id, exported_at, package_digest,
          package_size, signing_key_id, engagement_state, ml_dsa_fingerprint)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&member.member_id)
    .bind(exported_at)
    .bind(&signed.digest)
    .bind(i64::try_from(signed.length).map_err(|_| too_large())?)
    .bind(key.id)
    .bind(state_at_export)
    .bind(crate::handoff_package::manifest::fingerprint(
        &key.ml_dsa_public_key,
    ))
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    signing::record_created_for_export(&mut tx, &member.workspace_id, &key, export_id)
        .await
        .map_err(errors::database_unavailable)?;
    event(
        &mut tx,
        &member,
        "audit_handoff_exported",
        AuditTarget::Engagement(&id),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let length = signed.length;
    let digest =
        HeaderValue::try_from(format!("sha256:{}", signed.digest)).map_err(|_| unavailable())?;
    Ok(open_compliance_core::attachment::response_with_headers(
        "application/zip",
        "open-compliance-audit-handoff.zip",
        Body::from_stream(signed.into_stream(store)),
        [
            (header::CONTENT_LENGTH, HeaderValue::from(length)),
            (PACKAGE_DIGEST_HEADER, digest),
        ],
    ))
}

/// One exception as nested list lines. What the engagement withholds reads "withheld".
fn render_policy_exception(out: &mut String, exception: &AuditedPolicyException) {
    let words = |text: &Option<String>| {
        text.as_deref()
            .map(|text| text.split_whitespace().collect::<Vec<_>>().join(" "))
            .unwrap_or_else(|| "withheld".to_owned())
    };
    let kind = if exception.exempts_person {
        "person"
    } else {
        "team, system or device"
    };
    let _ = writeln!(
        out,
        "  - Exception {}: {} ({kind})",
        exception.id,
        words(&exception.exempt)
    );
    let _ = writeln!(out, "    - Reason: {}", words(&exception.reason));
    let _ = writeln!(
        out,
        "    - Proposed by: {} at {}",
        exception.proposed_by.name_or_id(),
        exception.proposed_at.to_rfc3339()
    );
    let _ = writeln!(
        out,
        "    - Approved by: {} at {}{}",
        exception.approved_by.name_or_id(),
        exception.approved_at.to_rfc3339(),
        if exception.single_operator {
            ", without an independent approver"
        } else {
            ""
        }
    );
    let _ = writeln!(
        out,
        "    - Approval rationale: {}",
        words(&exception.approval_reason)
    );
    let _ = writeln!(out, "    - Last day: {}", exception.expires_on);
    let _ = writeln!(
        out,
        "    - In force until: {}{}",
        exception.in_force_until,
        if exception.ended_by_retirement() {
            ", when the policy was retired"
        } else {
            ""
        }
    );
    if let Some(end) = &exception.end {
        let _ = writeln!(
            out,
            "    - Ended early by: {} at {}",
            end.ended_by.name_or_id(),
            end.ended_at.to_rfc3339()
        );
    }
}

/// A policy as a package holds it.
pub(crate) struct PolicyFiles {
    pub(crate) document: PackageArtifact,
    /// The pictures the document shows, beside it.
    pub(crate) pictures: Vec<PackageArtifact>,
    /// The pictures that did not fit, as the document names them.
    pub(crate) pictures_left_out: Vec<String>,
}

/// The files of a policy whose text the caller may read. `exceptions_when` ends the line that counts the
/// exceptions in force. `picture_bytes` is what pictures may still take, and becomes less by each one that fits.
pub(crate) async fn policy_files(
    connection: &mut PgConnection,
    workspace: &str,
    policy: &policies::SelectedPolicy,
    exceptions_when: &str,
    picture_bytes: &mut usize,
) -> Result<PolicyFiles, AppError> {
    let second = policy
        .second_text
        .as_ref()
        .map(|text| text.content.as_str());
    let texts = policy.content.as_deref().into_iter().chain(second);
    let shown = pictures::load(connection, workspace, texts).await?;
    let name = |digest: &str, picture: &Picture| format!("{digest}.{}", picture.extension());
    let mut pictures = Vec::new();
    let mut pictures_left_out = Vec::new();
    for (digest, picture) in shown.iter() {
        let name = name(digest, picture);
        let Some(left) = picture_bytes.checked_sub(picture.bytes().len()) else {
            pictures_left_out.push(package::policy_picture_link(&name));
            continue;
        };
        *picture_bytes = left;
        pictures.push(PackageArtifact {
            path: package::policy_picture_path(&policy.policy_id, policy.revision, &name),
            bytes: picture.bytes().to_vec(),
        });
    }
    let text = shown.readdressed(
        &render_policy_markdown(policy, exceptions_when),
        |digest, picture| package::policy_picture_link(&name(digest, picture)),
    );
    Ok(PolicyFiles {
        document: PackageArtifact {
            path: package::policy_path(&policy.policy_id, policy.revision),
            bytes: text.into_bytes(),
        },
        pictures,
        pictures_left_out,
    })
}

fn render_policy_markdown(policy: &policies::SelectedPolicy, exceptions_when: &str) -> String {
    let (title, content) = second_text::whole(
        &policy.title,
        policy.content.as_deref().unwrap_or(""),
        policy.second_text.as_ref(),
    );
    let mut out = String::new();
    let _ = writeln!(out, "# {title}");
    let _ = writeln!(out);
    let _ = writeln!(out, "- Policy ID: {}", policy.policy_id);
    let _ = writeln!(out, "- Revision: {}", policy.revision);
    let _ = writeln!(out, "- Revision digest: {}", policy.revision_digest);
    let _ = writeln!(
        out,
        "- Effective from: {}",
        policy.effective_from.format("%Y-%m-%d")
    );
    if let Some(superseded_on) = policy.superseded_on {
        let _ = writeln!(out, "- Superseded on: {}", superseded_on.format("%Y-%m-%d"));
    } else {
        let _ = writeln!(out, "- Superseded on: current");
    }
    let reviewer = if policy.approval.reviewed_by.display_name.is_empty() {
        policy.approval.reviewed_by_member_id.as_str()
    } else {
        policy.approval.reviewed_by.display_name.as_str()
    };
    let _ = writeln!(
        out,
        "- Approved by: {reviewer} ({}) at {}",
        policy.approval.reviewed_by_member_id,
        policy.approval.reviewed_at.to_rfc3339()
    );
    if let Some(language) = &policy.outdated_language {
        let _ = writeln!(
            out,
            "- Note at approval: the {} text was marked as possibly out of date",
            second_text::language_name(language)
        );
    }
    let _ = writeln!(out, "- Approval rationale: {}", policy.approval.reason);
    let _ = writeln!(
        out,
        "- Single-operator approval: {}",
        if policy.approval.single_operator {
            "yes"
        } else {
            "no"
        }
    );
    if let Some(published_at) = policy.approval.published_at {
        let publisher = policy
            .approval
            .published_by
            .as_ref()
            .filter(|person| !person.display_name.is_empty())
            .map(|person| person.display_name.as_str())
            .or(policy.approval.published_by_member_id.as_deref())
            .unwrap_or("unknown");
        let publisher_id = policy
            .approval
            .published_by_member_id
            .as_deref()
            .unwrap_or("unknown");
        let _ = writeln!(
            out,
            "- Published by: {publisher} ({publisher_id}) at {}",
            published_at.to_rfc3339()
        );
    }
    if let Some(exceptions) = &policy.exceptions {
        let _ = writeln!(
            out,
            "- Exceptions in force {exceptions_when}: {}",
            exceptions.len()
        );
        for exception in exceptions {
            render_policy_exception(&mut out, exception);
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "---");
    let _ = writeln!(out);
    out.push_str(&content);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

pub(super) fn unavailable() -> AppError {
    AppError::internal(ErrorCode::AuditHandoffUnavailable)
}

struct BoundedBytes {
    bytes: Vec<u8>,
    limit: usize,
}

impl BoundedBytes {
    fn with_limit(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
        }
    }
}

impl Write for BoundedBytes {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit - self.bytes.len() {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn too_large() -> AppError {
    errors::unprocessable(ErrorCode::AuditHandoffTooLarge)
}

#[cfg(test)]
#[test]
fn handoff_writer_refuses_bytes_over_the_combined_limit() {
    let mut bytes = BoundedBytes {
        bytes: vec![0; MAX_DOWNLOAD_BYTES - 1],
        limit: MAX_DOWNLOAD_BYTES,
    };
    bytes.write_all(b"a").unwrap();
    assert_eq!(
        bytes.write_all(b"b").unwrap_err().kind(),
        io::ErrorKind::FileTooLarge
    );
    assert_eq!(bytes.bytes.len(), MAX_DOWNLOAD_BYTES);
}
