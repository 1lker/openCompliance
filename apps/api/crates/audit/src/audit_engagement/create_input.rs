use chrono::{Datelike, NaiveDate};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    AuditSelection, EngagementActor, MAX_ENGAGEMENT_RECORDS,
    assurance::{self, AssuranceType},
    carry_over, document_versions, export_restrictions, github_window_sample, governance_records,
    manual_evidence, period, policies, policy_rosters, prowler, team,
};
use crate::{
    AppError, errors::invalid, evidence_retention::types::RestrictedExportClass, limits, valid_id,
    validation::positive_id, vendors,
};

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateAuditEngagement {
    #[serde(flatten)]
    pub(super) actor: EngagementActor,
    pub(super) request_id: String,
    #[schema(max_length = 160)]
    pub(super) title: String,
    /// Optional lead reviewer, an existing reviewer member. More reviewers are invited from the engagement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) reviewer_member_id: Option<String>,
    /// First included UTC date of the operating period. Not for a point-in-time type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) period_from: Option<NaiveDate>,
    /// First excluded UTC date of the operating period. Not for a point-in-time type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) period_until: Option<NaiveDate>,
    /// First UTC date the audit team may sign in to the engagement.
    pub(super) access_starts_on: NaiveDate,
    /// Last UTC date the audit team may sign in to the engagement.
    pub(super) access_ends_on: NaiveDate,
    /// Selected check revisions and external reports.
    pub(super) selections: Vec<AuditSelection>,
    /// Manual metadata selections share the 300-item limit with selections.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) manual_evidence_selections: Vec<manual_evidence::ManualEvidenceSelection>,
    /// Retained Prowler results, selected by exact control revision and included in the shared 300-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) prowler_evidence_selections: Vec<prowler::ProwlerEvidenceSelection>,
    /// Optional saved statement, counted as one selection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) applicability_statement_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) github_window_sample: Option<github_window_sample::PinGitHubWindowSample>,
    /// Vendors the reviewer may read, included in the shared 300-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) vendor_ids: Vec<String>,
    /// Document versions pinned to controls, frozen with their digest and included in the shared 300-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) document_version_selections: Vec<document_versions::DocumentVersionSelection>,
    /// Document versions uploaded on evidence requests, frozen with their digest and included in the shared 300-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) evidence_request_upload_selections:
        Vec<document_versions::EvidenceRequestUploadSelection>,
    /// Control register records pinned at their current revision, included in the shared 300-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) control_ids: Vec<String>,
    /// Risk register records pinned at their current revision, included in the shared 300-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) risk_ids: Vec<String>,
    /// Omitted for an unspecified type, which keeps a period like engagements recorded before
    /// types. Kept for clients written before types existed.
    #[serde(default, skip_serializing_if = "AssuranceType::is_unspecified")]
    pub(super) assurance_type: AssuranceType,
    /// The as-of date of a point-in-time type, which takes no period.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) as_of_on: Option<NaiveDate>,
    /// A framework pack recorded in this workspace; it names the edition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) framework_pack: Option<assurance::FrameworkPackKey>,
    /// Program scope entries of this workspace, included in the shared 300-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) scope_entry_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) auditor_firm: Option<String>,
    /// Policies, each pinned to the published revisions in force on the as-of date or during the
    /// period, and included in the shared 300-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) policy_ids: Vec<String>,
    /// Published policy revisions frozen immediately at selection, included in the shared 300-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) policy_version_selections: Vec<policies::PolicyVersionSelection>,
    /// Dated policy acknowledgement rosters frozen immediately at selection, included in the shared 300-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) policy_roster_selections: Vec<policy_rosters::PolicyRosterSelection>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) governance_pins: Vec<governance_records::GovernancePin>,
    /// Internal audits pinned at their current revision, included in the shared 300-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) internal_audit_ids: Vec<String>,
    /// Management reviews pinned at their current revision, included in the shared 300-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) management_review_ids: Vec<String>,
    /// Nonconformities and corrective actions pinned at their current revision, included in the
    /// shared 300-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) nonconformity_ids: Vec<String>,
    /// Record types restricted to redacted derivatives only in this engagement (default empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) restricted_export_classes: Vec<RestrictedExportClass>,
    /// Optional approved ISO/IEC 27001:2022 Statement of Applicability version, counted as one
    /// selection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(super) iso27001_soa_version_id: Option<String>,
    /// Frozen Risk Assessment Snapshot IDs, included in the shared 300-item limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    pub(super) risk_snapshot_ids: Vec<String>,
    /// Existing reviewer members on the audit team next to the lead, who must be named with them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    pub(super) other_reviewer_member_ids: Vec<String>,
    /// Requests of an earlier engagement to ask again in this one, without their answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(super) carried_requests: Option<carry_over::CarriedRequests>,
}

/// Checks the request and returns the period to store: the operating period, or for a
/// point-in-time type the one day of its as-of date.
pub fn validate(input: &mut CreateAuditEngagement) -> Result<(NaiveDate, NaiveDate), AppError> {
    input.title = input.title.trim().to_owned();
    let window = period::window_of(input.period_from, input.period_until, input.as_of_on)
        .filter(|_| input.assurance_type.point_in_time() == input.as_of_on.is_some())
        .ok_or_else(invalid)?;
    let period_from = window.from.or(input.as_of_on).ok_or_else(invalid)?;
    let period_until = window.until;
    let total = input.selections.len()
        + input.policy_ids.len()
        + input.policy_version_selections.len()
        + input.policy_roster_selections.len()
        + input.manual_evidence_selections.len()
        + input.prowler_evidence_selections.len()
        + usize::from(input.applicability_statement_id.is_some())
        + usize::from(input.github_window_sample.is_some())
        + input.vendor_ids.len()
        + input.document_version_selections.len()
        + input.evidence_request_upload_selections.len()
        + input.control_ids.len()
        + input.risk_ids.len()
        + input.governance_pins.len()
        + input.internal_audit_ids.len()
        + input.management_review_ids.len()
        + input.nonconformity_ids.len()
        + usize::from(input.iso27001_soa_version_id.is_some())
        + input.risk_snapshot_ids.len();
    if input.title.is_empty()
        || input.title.chars().count() > limits::TITLE_MAX
        || input.title.chars().any(char::is_control)
        || !valid_id(&input.request_id)
        || input
            .reviewer_member_id
            .as_deref()
            .is_some_and(|reviewer| !valid_id(reviewer) || reviewer == input.actor.member_id)
        || period_from.year() < 1
        || period_until.year() > 9999
        || total == 0
        || total + input.scope_entry_ids.len() > MAX_ENGAGEMENT_RECORDS
    {
        return Err(invalid());
    }
    // Without a named lead the first one added would lead, and a lead can complete the engagement.
    if (input.reviewer_member_id.is_none() && !input.other_reviewer_member_ids.is_empty())
        || input.other_reviewer_member_ids.len() > MAX_ENGAGEMENT_RECORDS
        || input.other_reviewer_member_ids.iter().any(|reviewer| {
            !valid_id(reviewer)
                || *reviewer == input.actor.member_id
                || input.reviewer_member_id.as_ref() == Some(reviewer)
        })
    {
        return Err(invalid());
    }
    input.other_reviewer_member_ids.sort();
    if input
        .other_reviewer_member_ids
        .windows(2)
        .any(|pair| pair[0] == pair[1])
    {
        return Err(invalid());
    }
    if let Some(carried) = &mut input.carried_requests {
        carried.normalize()?;
    }
    team::require_ordered_window(input.access_starts_on, input.access_ends_on)?;
    if input.selections.iter().any(|selection| !selection.valid())
        || input
            .policy_version_selections
            .iter()
            .any(|selection| !selection.valid())
        || input
            .policy_roster_selections
            .iter()
            .any(|selection| !selection.valid())
        || input
            .prowler_evidence_selections
            .iter()
            .any(|selection| !selection.valid())
        || input
            .manual_evidence_selections
            .iter()
            .any(|selection| !selection.valid())
        || !vendors::selection::valid(&input.vendor_ids)
        || input
            .document_version_selections
            .iter()
            .any(|selection| !selection.valid())
        || input
            .evidence_request_upload_selections
            .iter()
            .any(|selection| !selection.valid())
    {
        return Err(invalid());
    }
    if let Some(window_sample) = &mut input.github_window_sample {
        window_sample.normalize()?;
    }
    input.selections.sort();
    input.policy_version_selections.sort();
    input.policy_roster_selections.sort();
    input.manual_evidence_selections.sort();
    input.prowler_evidence_selections.sort();
    input.vendor_ids.sort();
    input.document_version_selections.sort();
    input.evidence_request_upload_selections.sort();
    input.restricted_export_classes =
        export_restrictions::normalize(&input.restricted_export_classes);
    let mut policy_ids = input
        .policy_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    policy_ids.sort_unstable();
    input.policy_ids = policy_ids.iter().map(i64::to_string).collect();
    governance_records::normalize_ids(&mut input.control_ids)?;
    governance_records::normalize_ids(&mut input.risk_ids)?;
    governance_records::normalize_pins(&mut input.governance_pins)?;
    governance_records::normalize_ids(&mut input.internal_audit_ids)?;
    governance_records::normalize_ids(&mut input.management_review_ids)?;
    governance_records::normalize_ids(&mut input.nonconformity_ids)?;
    if let Some(soa_id) = input.iso27001_soa_version_id.as_deref() {
        input.iso27001_soa_version_id = Some(positive_id(soa_id)?.to_string());
    }
    governance_records::normalize_ids(&mut input.risk_snapshot_ids)?;
    if input.selections.windows(2).any(|pair| pair[0] == pair[1])
        || policy_ids.windows(2).any(|pair| pair[0] == pair[1])
        || input
            .policy_version_selections
            .windows(2)
            .any(|pair| pair[0] == pair[1])
        || input
            .policy_roster_selections
            .windows(2)
            .any(|pair| pair[0].key() == pair[1].key())
        || input.vendor_ids.windows(2).any(|pair| pair[0] == pair[1])
        || input
            .prowler_evidence_selections
            .windows(2)
            .any(|pair| pair[0] == pair[1])
        || input
            .manual_evidence_selections
            .windows(2)
            .any(|pair| pair[0] == pair[1])
        || input
            .document_version_selections
            .windows(2)
            .any(|pair| pair[0] == pair[1])
        || input
            .evidence_request_upload_selections
            .windows(2)
            .any(|pair| pair[0] == pair[1])
    {
        return Err(invalid());
    }
    Ok((period_from, period_until))
}
