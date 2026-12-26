//! Types, enums, DTOs and normalization helpers for the vulnerability register.

use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use super::{
    constants::{
        CVSS_VECTOR_MAX, DESCRIPTION_MAX, EXTERNAL_KEY_MAX, MAX_REFERENCES, MIN_DEADLINE_DAYS,
        REASON_MAX, REFERENCE_MAX, SCANNER_NAME_MAX, SEARCH_MAX, TITLE_MAX,
    },
    exploited::{ExploitedList, KnownExploited, LISTED_ON_SQL},
    likelihood::{ExploitLikelihood, LikelihoodList, PROBABILITY_SQL},
};
use crate::{
    AppError, ErrorCode,
    access::Member,
    errors::{invalid, invalid_code},
    evidence_documents::NamesDocuments,
    people::{NamesPeople, PersonRef},
    valid_id,
    validation::{optional_text, page_start, positive_id, text},
};

/// Where a vulnerability finding originated.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum VulnerabilitySource {
    ScannerImport,
    PenetrationTest,
    Manual,
}

impl VulnerabilitySource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ScannerImport => "scanner_import",
            Self::PenetrationTest => "penetration_test",
            Self::Manual => "manual",
        }
    }
}

/// Source values allowed on CSV import batches.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum VulnerabilityImportSource {
    ScannerImport,
    PenetrationTest,
}

impl VulnerabilityImportSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ScannerImport => "scanner_import",
            Self::PenetrationTest => "penetration_test",
        }
    }
}

/// Severity rating of a vulnerability.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum VulnerabilitySeverity {
    Critical,
    High,
    Medium,
    Low,
}

impl VulnerabilitySeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }

    pub fn parse_normalized(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "critical" => Some(Self::Critical),
            "high" => Some(Self::High),
            "medium" | "moderate" => Some(Self::Medium),
            "low" => Some(Self::Low),
            _ => None,
        }
    }
}

/// Severity scale used when rating a vulnerability.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SeverityScale {
    CvssV3,
    CvssV4,
    Qualitative,
}

impl SeverityScale {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CvssV3 => "cvss_v3",
            Self::CvssV4 => "cvss_v4",
            Self::Qualitative => "qualitative",
        }
    }

    pub fn parse_normalized(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cvss_v3" | "cvss3" | "cvss_v3.1" | "cvss 3.1" | "cvss v3" | "cvss v3.1" => {
                Some(Self::CvssV3)
            }
            "cvss_v4" | "cvss4" | "cvss_v4.0" | "cvss 4.0" | "cvss v4" | "cvss v4.0" => {
                Some(Self::CvssV4)
            }
            "qualitative" => Some(Self::Qualitative),
            _ => None,
        }
    }
}

/// Effective lifecycle status of a vulnerability.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum VulnerabilityStatus {
    Open,
    InProgress,
    Fixed,
    Accepted,
    FalsePositive,
}

impl VulnerabilityStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::InProgress => "in_progress",
            Self::Fixed => "fixed",
            Self::Accepted => "accepted",
            Self::FalsePositive => "false_positive",
        }
    }
}

/// Status values editable through `POST /api/vulnerabilities/{id}`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EditableVulnerabilityStatus {
    Open,
    InProgress,
}

impl EditableVulnerabilityStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::InProgress => "in_progress",
        }
    }
}

/// Server-computed timeliness state; `on_time`, `late`, and `open_past_due` stay strictly separate.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum VulnerabilityTimeliness {
    WithinDeadline,
    DueSoon,
    OpenPastDue,
    OnTime,
    Late,
    Accepted,
    FalsePositive,
}

impl VulnerabilityTimeliness {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WithinDeadline => "within_deadline",
            Self::DueSoon => "due_soon",
            Self::OpenPastDue => "open_past_due",
            Self::OnTime => "on_time",
            Self::Late => "late",
            Self::Accepted => "accepted",
            Self::FalsePositive => "false_positive",
        }
    }
}

/// Permanent closure timeliness recorded when a finding is marked fixed.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ClosedTimeliness {
    OnTime,
    Late,
}

/// Scope entry kind, matching `program_scope_kind`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum VulnerabilityScopeKind {
    System,
    Entity,
    Environment,
}

/// Resolved Program scope entry linked to a vulnerability.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VulnerabilityScopeRef {
    pub id: String,
    pub kind: VulnerabilityScopeKind,
    pub name: String,
}

/// Lifecycle state of an acceptance proposal.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AcceptanceState {
    Pending,
    Approved,
    Rejected,
    Expired,
    Lapsed,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AcceptanceDecisionKind {
    Approved,
    Rejected,
}

impl AcceptanceDecisionKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Rejected => "rejected",
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AcceptanceDecision {
    pub decision: AcceptanceDecisionKind,
    pub reason: String,
    pub decided_at: DateTime<Utc>,
    pub decided_by_member_id: String,
    pub decided_by: PersonRef,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VulnerabilityAcceptance {
    pub id: String,
    pub reason: String,
    pub expires_on: NaiveDate,
    pub proposed_at: DateTime<Utc>,
    pub proposed_by_member_id: String,
    pub proposed_by: PersonRef,
    pub state: AcceptanceState,
    #[schema(required = true)]
    pub decision: Option<AcceptanceDecision>,
}

impl NamesPeople for VulnerabilityAcceptance {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.proposed_by];
        if let Some(decision) = &mut self.decision {
            people.push(&mut decision.decided_by);
        }
        people
    }
}

/// Lifecycle state of a false-positive confirmation proposal.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FalsePositiveState {
    Pending,
    Confirmed,
    Rejected,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FalsePositiveDecisionKind {
    Confirmed,
    Rejected,
}

impl FalsePositiveDecisionKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Rejected => "rejected",
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FalsePositiveDecision {
    pub decision: FalsePositiveDecisionKind,
    pub reason: String,
    pub decided_at: DateTime<Utc>,
    pub decided_by_member_id: String,
    pub decided_by: PersonRef,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FalsePositiveProposal {
    pub id: String,
    pub reason: String,
    pub proposed_at: DateTime<Utc>,
    pub proposed_by_member_id: String,
    pub proposed_by: PersonRef,
    pub state: FalsePositiveState,
    #[schema(required = true)]
    pub decision: Option<FalsePositiveDecision>,
}

impl NamesPeople for FalsePositiveProposal {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.proposed_by];
        if let Some(decision) = &mut self.decision {
            people.push(&mut decision.decided_by);
        }
        people
    }
}

/// Vulnerability record returned by list, detail, and write routes.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Vulnerability {
    pub id: String,
    pub source: VulnerabilitySource,
    pub title: String,
    pub description: String,
    #[schema(required = true)]
    pub affected_scope_id: Option<String>,
    #[schema(required = true)]
    pub affected_scope: Option<VulnerabilityScopeRef>,
    pub severity: VulnerabilitySeverity,
    /// The severity the connected scanner states now, when it differs from the recorded one.
    #[schema(required = true)]
    pub source_severity: Option<VulnerabilitySeverity>,
    #[schema(required = true)]
    pub source_severity_at: Option<DateTime<Utc>>,
    /// Since when the connected scanner no longer lists the finding, without saying that it is fixed.
    #[schema(required = true)]
    pub source_unlisted_at: Option<DateTime<Utc>>,
    pub severity_scale: SeverityScale,
    #[schema(required = true)]
    pub cvss_score: Option<f64>,
    #[schema(required = true)]
    pub cvss_vector: Option<String>,
    pub found_at: NaiveDate,
    pub due_date: NaiveDate,
    pub policy_days_at_recording: i32,
    pub owner_member_id: String,
    pub owner: PersonRef,
    /// Whether the owner is still an active operator in this workspace. Sent to operators only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub owner_active: Option<bool>,
    pub status: VulnerabilityStatus,
    pub timeliness: VulnerabilityTimeliness,
    #[schema(required = true)]
    pub closed_timeliness: Option<ClosedTimeliness>,
    pub ever_closed_late: bool,
    #[schema(required = true)]
    pub closed_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub closed_by_member_id: Option<String>,
    #[schema(required = true)]
    pub closed_by: Option<PersonRef>,
    #[schema(required = true)]
    pub closure_evidence_note: Option<String>,
    #[schema(required = true)]
    pub closure_evidence_reference: Option<String>,
    #[schema(required = true)]
    pub closure_evidence_document_id: Option<String>,
    #[schema(required = true)]
    pub closure_evidence_document_title: Option<String>,
    #[schema(required = true)]
    pub closure_scan_batch_id: Option<String>,
    pub references: Vec<String>,
    /// The CVEs that the title, the external key and the references name.
    pub cve_ids: Vec<String>,
    /// Those of them that the CISA catalogue lists as exploited in attacks, the earliest first.
    pub known_exploited: Vec<KnownExploited>,
    /// The highest EPSS score of those CVEs; null when none has one, which is not a score of zero.
    #[schema(required = true)]
    pub exploit_likelihood: Option<ExploitLikelihood>,
    #[schema(required = true)]
    pub scanner_name: Option<String>,
    #[schema(required = true)]
    pub external_key: Option<String>,
    #[schema(required = true)]
    pub import_batch_id: Option<String>,
    #[schema(required = true)]
    pub acceptance: Option<VulnerabilityAcceptance>,
    pub acceptance_expired: bool,
    #[schema(required = true)]
    pub false_positive_proposal: Option<FalsePositiveProposal>,
    pub created_at: DateTime<Utc>,
    pub created_by_member_id: String,
    pub created_by: PersonRef,
    pub updated_at: DateTime<Utc>,
    pub updated_by_member_id: String,
    pub updated_by: PersonRef,
}

impl NamesPeople for Vulnerability {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.owner, &mut self.created_by, &mut self.updated_by];
        if let Some(closed_by) = &mut self.closed_by {
            people.push(closed_by);
        }
        if let Some(acceptance) = &mut self.acceptance {
            people.extend(acceptance.people());
        }
        if let Some(proposal) = &mut self.false_positive_proposal {
            people.extend(proposal.people());
        }
        people
    }
}

/// Summary counts for the visible vulnerability register (within any active period filter).
#[derive(Clone, Debug, Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VulnerabilitySummary {
    pub total: i64,
    pub open: i64,
    pub in_progress: i64,
    pub open_past_due: i64,
    pub fixed_on_time: i64,
    pub fixed_late: i64,
    pub accepted: i64,
    pub false_positive: i64,
    /// Open or in progress, and known to be exploited in attacks.
    pub open_exploited: i64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VulnerabilityPage {
    pub access: Member,
    pub vulnerabilities: Vec<Vulnerability>,
    #[schema(required = true)]
    pub next_before: Option<String>,
    /// Whether another page follows under the active search, filters and sort.
    pub has_more: bool,
    pub summary: VulnerabilitySummary,
    pub exploited_list: ExploitedList,
    pub likelihood_list: LikelihoodList,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VulnerabilityResponse {
    pub access: Member,
    pub vulnerability: Vulnerability,
}

/// One entry in a vulnerability's append-only audit trail.
#[derive(Clone, Debug, Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VulnerabilityHistoryEntry {
    pub id: String,
    pub kind: String,
    pub summary: String,
    pub actor_member_id: String,
    #[sqlx(json)]
    pub actor: PersonRef,
    pub recorded_at: DateTime<Utc>,
}

impl NamesPeople for VulnerabilityHistoryEntry {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.actor]
    }
}

/// An audit engagement for which this vulnerability has been selected.
#[derive(Clone, Debug, Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VulnerabilityReviewerSelection {
    pub engagement_id: String,
    pub engagement_title: String,
    pub selected_at: DateTime<Utc>,
    pub selected_by_member_id: String,
    #[sqlx(json)]
    pub selected_by: PersonRef,
}

impl NamesPeople for VulnerabilityReviewerSelection {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.selected_by]
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VulnerabilityDetail {
    pub access: Member,
    pub vulnerability: Vulnerability,
    pub acceptances: Vec<VulnerabilityAcceptance>,
    pub false_positive_proposals: Vec<FalsePositiveProposal>,
    /// Up to 30 history entries, newest first.
    pub history: Vec<VulnerabilityHistoryEntry>,
    /// Pass to `GET /api/vulnerabilities/{id}/history` for older entries; null when there are none.
    #[schema(required = true)]
    pub history_next_before: Option<String>,
    pub reviewer_selections: Vec<VulnerabilityReviewerSelection>,
    pub exploited_list: ExploitedList,
    pub likelihood_list: LikelihoodList,
}

/// Query parameters for `GET /api/vulnerabilities/{id}/history`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VulnerabilityHistoryQuery {
    pub before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VulnerabilityHistoryPage {
    pub access: Member,
    pub history: Vec<VulnerabilityHistoryEntry>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

/// Query parameters for `GET /api/vulnerabilities`.
#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct VulnerabilityListQuery {
    /// Use `nextBefore` from the preceding page (default newest order only; cannot be combined
    /// with page).
    pub before: Option<String>,
    /// Case-insensitive text search across title, description, external key, scanner and references.
    pub q: Option<String>,
    #[param(inline)]
    pub status: Option<VulnerabilityStatus>,
    #[param(inline)]
    pub severity: Option<VulnerabilitySeverity>,
    #[param(inline)]
    pub source: Option<VulnerabilitySource>,
    #[param(inline)]
    pub timeliness: Option<VulnerabilityTimeliness>,
    pub scope_id: Option<String>,
    pub owner_member_id: Option<String>,
    pub found_from: Option<NaiveDate>,
    pub found_to: Option<NaiveDate>,
    /// Whether the CISA catalogue lists a CVE of the vulnerability as exploited in attacks.
    /// A vulnerability without a CVE is in neither answer, and without a list none is.
    pub exploited: Option<bool>,
    /// Order of the page: newest (default), severity_desc, severity_asc, due_asc, due_desc, urgency,
    /// exploited_first or likelihood_first.
    #[param(inline)]
    pub sort: Option<VulnerabilitySort>,
    /// 1-based page number; cannot be combined with before.
    pub page: Option<String>,
}

/// Sort order of the vulnerability register page.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum VulnerabilitySort {
    /// Newest vulnerabilities first (by vulnerability ID descending).
    #[default]
    Newest,
    /// Critical first, then high, medium and low, then newest first.
    SeverityDesc,
    /// Low first, then medium, high and critical, then newest first.
    SeverityAsc,
    /// Earliest due date first, then newest first.
    DueAsc,
    /// Latest due date first, then newest first.
    DueDesc,
    /// Critical first, then high, medium and low, then the earliest due date first, then newest
    /// first.
    Urgency,
    /// Known to be exploited first, the latest listed first, then by urgency.
    ExploitedFirst,
    /// The highest EPSS score first, those without one last, then by urgency.
    LikelihoodFirst,
}

impl VulnerabilitySort {
    pub fn order_sql(self) -> String {
        let order = match self {
            Self::Newest => "v.id DESC",
            Self::SeverityDesc => {
                "CASE v.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END DESC, v.id DESC"
            }
            Self::SeverityAsc => {
                "CASE v.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END ASC, v.id DESC"
            }
            Self::DueAsc => "v.due_date ASC, v.id DESC",
            Self::DueDesc => "v.due_date DESC, v.id DESC",
            Self::Urgency => {
                "CASE v.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END DESC, v.due_date ASC, v.id DESC"
            }
            Self::ExploitedFirst => {
                return format!(
                    "{LISTED_ON_SQL} DESC NULLS LAST, {}",
                    Self::Urgency.order_sql()
                );
            }
            Self::LikelihoodFirst => {
                return format!(
                    "{PROBABILITY_SQL} DESC NULLS LAST, {}",
                    Self::Urgency.order_sql()
                );
            }
        };
        order.to_owned()
    }
}

/// Normalized filters extracted from `VulnerabilityListQuery`.
pub struct NormalizedListQuery {
    pub before: Option<i64>,
    pub sort: VulnerabilitySort,
    /// Rows to skip before the page (a `page` number other than the first).
    pub offset: i64,
    pub q: Option<String>,
    pub status: Option<VulnerabilityStatus>,
    pub severity: Option<VulnerabilitySeverity>,
    pub source: Option<VulnerabilitySource>,
    pub timeliness: Option<VulnerabilityTimeliness>,
    pub scope_id: Option<i64>,
    pub owner_member_id: Option<String>,
    pub found_from: Option<NaiveDate>,
    pub found_to: Option<NaiveDate>,
    pub exploited: Option<bool>,
}

impl VulnerabilityListQuery {
    pub fn normalize(self) -> Result<NormalizedListQuery, AppError> {
        let sort = self.sort.unwrap_or_default();
        let (before, offset) = page_start(self.before.as_deref(), self.page.as_deref())?;
        if before.is_some() && sort != VulnerabilitySort::Newest {
            return Err(invalid());
        }
        let scope_id = self.scope_id.as_deref().map(positive_id).transpose()?;
        let q = self
            .q
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|value| {
                if value.contains('\0') || value.chars().count() > SEARCH_MAX {
                    Err(invalid())
                } else {
                    Ok(value.to_owned())
                }
            })
            .transpose()?;
        if self
            .owner_member_id
            .as_deref()
            .is_some_and(|owner| !valid_id(owner))
        {
            return Err(invalid());
        }
        let found_from = self.found_from.map(valid_day).transpose()?;
        let found_to = self.found_to.map(valid_day).transpose()?;
        if let (Some(from), Some(to)) = (found_from, found_to)
            && from > to
        {
            return Err(invalid());
        }
        Ok(NormalizedListQuery {
            before,
            sort,
            offset,
            q,
            status: self.status,
            severity: self.severity,
            source: self.source,
            timeliness: self.timeliness,
            scope_id,
            owner_member_id: self.owner_member_id,
            found_from,
            found_to,
            exploited: self.exploited,
        })
    }
}

/// Request body for `POST /api/vulnerabilities`.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateVulnerability {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub source: VulnerabilitySource,
    /// Up to 160 characters after trimming.
    pub title: String,
    /// Up to 2,000 characters after trimming.
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub affected_scope_id: Option<String>,
    pub severity: VulnerabilitySeverity,
    #[serde(default)]
    pub severity_scale: Option<SeverityScale>,
    #[serde(default)]
    pub cvss_score: Option<f64>,
    #[serde(default)]
    pub cvss_vector: Option<String>,
    pub found_at: NaiveDate,
    pub owner_member_id: String,
    #[serde(default)]
    #[schema(max_items = 30)]
    pub references: Vec<String>,
    #[serde(default)]
    pub scanner_name: Option<String>,
    #[serde(default)]
    pub external_key: Option<String>,
}

/// Request body for `POST /api/vulnerabilities/{id}`.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateVulnerability {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub affected_scope_id: Option<String>,
    pub owner_member_id: String,
    pub severity_scale: SeverityScale,
    #[serde(default)]
    pub cvss_score: Option<f64>,
    #[serde(default)]
    pub cvss_vector: Option<String>,
    #[serde(default)]
    #[schema(max_items = 30)]
    pub references: Vec<String>,
    pub status: EditableVulnerabilityStatus,
    /// The vulnerability's `updatedAt` as it was read; a vulnerability that changed since is refused.
    #[schema(required = true, value_type = DateTime<Utc>)]
    #[serde(default)]
    pub expected_updated_at: Option<DateTime<Utc>>,
}

/// Request body for `POST /api/vulnerabilities/{id}/owner`.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangeVulnerabilityOwner {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    /// An active operator in the same workspace.
    pub owner_member_id: String,
}

/// Request body for `POST /api/vulnerabilities/{id}/fix`.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FixVulnerability {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    #[serde(default)]
    pub evidence_note: Option<String>,
    #[serde(default)]
    pub evidence_reference: Option<String>,
    #[serde(default)]
    pub evidence_document_id: Option<String>,
}

/// Request body for `POST /api/vulnerabilities/{id}/reopen`.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReopenVulnerability {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub reason: String,
}

/// Request body for `POST /api/vulnerabilities/{id}/acceptances`.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProposeVulnerabilityAcceptance {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub reason: String,
    /// UTC calendar date after today through which acceptance stays in force.
    pub expires_on: NaiveDate,
}

/// Request body for `POST /api/vulnerabilities/{id}/acceptances/{acceptanceId}/decision`.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DecideVulnerabilityAcceptance {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub decision: AcceptanceDecisionKind,
    pub reason: String,
    /// The vulnerability's `updatedAt` as the decider read it; a decision on a record that changed since is refused.
    #[schema(required = true, value_type = DateTime<Utc>)]
    #[serde(default)]
    pub expected_updated_at: Option<DateTime<Utc>>,
}

/// Request body for `POST /api/vulnerabilities/{id}/false-positive`.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProposeFalsePositive {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub reason: String,
}

/// Request body for `POST /api/vulnerabilities/{id}/false-positive/{proposalId}/decision`.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DecideFalsePositive {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub decision: FalsePositiveDecisionKind,
    pub reason: String,
    /// The vulnerability's `updatedAt` as the decider read it; a decision on a record that changed since is refused.
    #[schema(required = true, value_type = DateTime<Utc>)]
    #[serde(default)]
    pub expected_updated_at: Option<DateTime<Utc>>,
}

/// Request body for `POST /api/vulnerabilities/{id}/reviewer-selections`.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SelectVulnerabilityForEngagement {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub engagement_id: String,
}

/// Workspace vulnerability remediation policy settings.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VulnerabilityPolicy {
    pub critical_days: i32,
    pub high_days: i32,
    pub medium_days: i32,
    pub low_days: i32,
    pub default_severity_scale: SeverityScale,
    pub close_missing_on_complete_scan: bool,
    pub is_default: bool,
    pub default_source_citation: String,
    #[schema(required = true)]
    pub updated_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub updated_by_member_id: Option<String>,
    #[schema(required = true)]
    pub updated_by: Option<PersonRef>,
}

impl VulnerabilityPolicy {
    pub const fn days_for(&self, severity: VulnerabilitySeverity) -> i32 {
        match severity {
            VulnerabilitySeverity::Critical => self.critical_days,
            VulnerabilitySeverity::High => self.high_days,
            VulnerabilitySeverity::Medium => self.medium_days,
            VulnerabilitySeverity::Low => self.low_days,
        }
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VulnerabilityPolicyResponse {
    pub access: Member,
    pub policy: VulnerabilityPolicy,
}

/// Request body for `POST /api/vulnerabilities/policy`.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateVulnerabilityPolicy {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    #[schema(minimum = 1)]
    pub critical_days: i32,
    #[schema(minimum = 1)]
    pub high_days: i32,
    #[schema(minimum = 1)]
    pub medium_days: i32,
    #[schema(minimum = 1)]
    pub low_days: i32,
    pub default_severity_scale: SeverityScale,
    pub close_missing_on_complete_scan: bool,
}

/// Preview action for one CSV row.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImportRowAction {
    New,
    Updated,
    Unchanged,
    Error,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreviewVulnerabilityImport {
    pub workspace_id: String,
    pub member_id: String,
    pub source: VulnerabilityImportSource,
    pub scanner_name: String,
    #[serde(default)]
    pub scan_complete: bool,
    #[serde(default)]
    pub default_owner_member_id: Option<String>,
    pub csv: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApplyVulnerabilityImport {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub source: VulnerabilityImportSource,
    pub scanner_name: String,
    #[serde(default)]
    pub scan_complete: bool,
    #[serde(default)]
    pub default_owner_member_id: Option<String>,
    pub csv: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VulnerabilityImportPreviewSummary {
    pub total_rows: i64,
    pub valid_rows: i64,
    pub new_count: i64,
    pub updated_count: i64,
    pub unchanged_count: i64,
    pub error_count: i64,
    pub missing_from_scan_count: i64,
    pub will_close_count: i64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VulnerabilityImportPreviewRow {
    pub row_number: i64,
    #[schema(required = true)]
    pub external_key: Option<String>,
    #[schema(required = true)]
    pub title: Option<String>,
    #[schema(required = true)]
    pub severity: Option<VulnerabilitySeverity>,
    #[schema(required = true)]
    pub found_at: Option<NaiveDate>,
    #[schema(required = true)]
    pub computed_due_date: Option<NaiveDate>,
    pub action: ImportRowAction,
    #[schema(required = true)]
    pub existing_id: Option<String>,
    pub errors: Vec<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VulnerabilityImportMissingItem {
    pub id: String,
    pub external_key: String,
    pub title: String,
    pub severity: VulnerabilitySeverity,
    pub status: EditableVulnerabilityStatus,
    pub due_date: NaiveDate,
    pub will_close_as_fixed: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VulnerabilityImportPreview {
    pub access: Member,
    pub source: VulnerabilityImportSource,
    pub scanner_name: String,
    pub scan_complete: bool,
    pub close_missing_policy_enabled: bool,
    pub can_apply: bool,
    pub summary: VulnerabilityImportPreviewSummary,
    pub rows: Vec<VulnerabilityImportPreviewRow>,
    pub missing_from_scan: Vec<VulnerabilityImportMissingItem>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VulnerabilityImportApplySummary {
    pub created_count: i64,
    pub updated_count: i64,
    pub unchanged_count: i64,
    pub closed_as_fixed_count: i64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VulnerabilityImportResult {
    pub access: Member,
    pub batch_id: String,
    pub source: VulnerabilityImportSource,
    pub scanner_name: String,
    pub scan_complete: bool,
    pub close_missing_applied: bool,
    pub summary: VulnerabilityImportApplySummary,
    pub imported_at: DateTime<Utc>,
}

// --- Shared validation and normalization helpers ---

pub fn valid_day(day: NaiveDate) -> Result<NaiveDate, AppError> {
    if (1..=9999).contains(&day.year()) {
        Ok(day)
    } else {
        Err(invalid())
    }
}

pub fn normalize_title(raw: &str) -> Result<String, AppError> {
    text(raw, TITLE_MAX)
}

pub fn normalize_description(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.contains('\0') || trimmed.chars().count() > DESCRIPTION_MAX {
        return Err(invalid());
    }
    Ok(trimmed.to_owned())
}

pub fn normalize_optional_text(raw: Option<&str>, max: usize) -> Result<Option<String>, AppError> {
    optional_text(raw, max)
}

pub fn normalize_reason(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(invalid_code(ErrorCode::ReasonRequired));
    }
    if trimmed.contains('\0') || trimmed.chars().count() > REASON_MAX {
        return Err(invalid());
    }
    Ok(trimmed.to_owned())
}

pub fn normalize_cvss_score(score: Option<f64>) -> Result<Option<i16>, AppError> {
    match score {
        None => Ok(None),
        Some(value) if !value.is_finite() || !(0.0..=10.0).contains(&value) => {
            Err(invalid_code(ErrorCode::InvalidCvssScore))
        }
        Some(value) => {
            let tenths = (value * 10.0).round() as i16;
            if !(0..=100).contains(&tenths) {
                return Err(invalid_code(ErrorCode::InvalidCvssScore));
            }
            Ok(Some(tenths))
        }
    }
}

pub fn cvss_tenths_to_score(tenths: Option<i16>) -> Option<f64> {
    tenths.map(|value| f64::from(value) / 10.0)
}

pub fn normalize_cvss_vector(raw: Option<&str>) -> Result<Option<String>, AppError> {
    normalize_optional_text(raw, CVSS_VECTOR_MAX)
}

pub fn normalize_scanner_name(raw: Option<&str>) -> Result<Option<String>, AppError> {
    normalize_optional_text(raw, SCANNER_NAME_MAX)
}

pub fn normalize_external_key(raw: Option<&str>) -> Result<Option<String>, AppError> {
    normalize_optional_text(raw, EXTERNAL_KEY_MAX)
}

/// Normalizes references: trims each entry, drops empty items, rejects control/NUL or oversize
/// items, sorts and deduplicates so stored and compared lists always have one canonical form.
pub fn normalize_references(raw: &[String]) -> Result<Vec<String>, AppError> {
    let mut normalized = Vec::with_capacity(raw.len().min(MAX_REFERENCES));
    for item in raw {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains('\0')
            || trimmed.chars().any(char::is_control)
            || trimmed.chars().count() > REFERENCE_MAX
        {
            return Err(invalid());
        }
        normalized.push(trimmed.to_owned());
    }
    normalized.sort();
    normalized.dedup();
    if normalized.len() > MAX_REFERENCES {
        return Err(invalid());
    }
    Ok(normalized)
}

/// Computes an immutable due date from `found_at` and policy deadline days using checked arithmetic.
pub fn compute_due_date(found_at: NaiveDate, days: i32) -> Result<NaiveDate, AppError> {
    if days < MIN_DEADLINE_DAYS {
        return Err(invalid_code(ErrorCode::InvalidDueDate));
    }
    let days_u64 = u64::try_from(days).map_err(|_| invalid_code(ErrorCode::InvalidDueDate))?;
    let due = found_at
        .checked_add_days(chrono::Days::new(days_u64))
        .ok_or_else(|| invalid_code(ErrorCode::InvalidDueDate))?;
    if !(1..=9999).contains(&due.year()) {
        return Err(invalid_code(ErrorCode::InvalidDueDate));
    }
    Ok(due)
}

/// Formats a UTC calendar date as `16 Nov 2026` for human-readable history summaries.
pub fn format_human_date(day: NaiveDate) -> String {
    day.format("%-d %b %Y").to_string()
}

impl NamesDocuments for Vulnerability {
    const APPROVAL_OPENS: bool = true;

    fn document_names(&mut self) -> Vec<&mut Option<String>> {
        vec![&mut self.closure_evidence_document_title]
    }
}
