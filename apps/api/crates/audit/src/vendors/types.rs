use std::collections::BTreeMap;

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::ToSchema;

use super::{
    ReviewState,
    requests::{RiskScores, VendorContactInput},
    reviews, tiering,
};
use crate::{
    AppError, ErrorCode,
    access::Member,
    control_register::program_risks::{RiskLevel, RiskTreatmentStrategy},
    errors::{self, conflict},
    people::{NamesPeople, PersonRef},
};

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, sqlx::Type, ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "vendor_data_shared", rename_all = "snake_case")]
pub(crate) enum DataShared {
    None,
    Internal,
    Personal,
    SpecialCategory,
}

impl DataShared {
    pub(super) fn personal(self) -> bool {
        matches!(self, Self::Personal | Self::SpecialCategory)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "vendor_processing_role", rename_all = "snake_case")]
pub(crate) enum ProcessingRole {
    None,
    Processor,
    Subprocessor,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "vendor_status", rename_all = "snake_case")]
pub(crate) enum VendorStatus {
    Proposed,
    Approved,
    InUse,
    Ended,
}

impl VendorStatus {
    /// Approved or in use: the states with a review schedule and the data processing agreement
    /// rule.
    pub(super) fn scheduled(self) -> bool {
        matches!(self, Self::Approved | Self::InUse)
    }

    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Approved => "approved",
            Self::InUse => "in_use",
            Self::Ended => "ended",
        }
    }

    pub(super) fn parse(value: &str) -> Option<Self> {
        match value {
            "proposed" => Some(Self::Proposed),
            "approved" => Some(Self::Approved),
            "in_use" => Some(Self::InUse),
            "ended" => Some(Self::Ended),
            _ => None,
        }
    }
}

/// Ordered from least to most critical.
#[derive(
    Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, sqlx::Type, ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "vendor_tier", rename_all = "snake_case")]
pub enum Tier {
    Low,
    Medium,
    High,
}

impl Tier {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    pub(super) fn parse(value: &str) -> Option<Self> {
        match value {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "vendor_change", rename_all = "snake_case")]
pub(crate) enum VendorChange {
    Created,
    Edited,
    Tiered,
    Approved,
    InUse,
    Reviewed,
    Ended,
    Reopened,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "vendor_data_disposition", rename_all = "snake_case")]
pub(crate) enum DataDisposition {
    Returned,
    Deleted,
}

/// What a review can examine.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ExaminedKind {
    Report,
    Questionnaire,
    Certificate,
}

/// The state of the certificate from the latest review that recorded one.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CertificateState {
    NoCertificate,
    Valid,
    Expiring,
    Expired,
}

impl TryFrom<String> for CertificateState {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "no_certificate" => Ok(Self::NoCertificate),
            "valid" => Ok(Self::Valid),
            "expiring" => Ok(Self::Expiring),
            "expired" => Ok(Self::Expired),
            _ => Err("unknown certificate state"),
        }
    }
}

/// The stored columns of one vendor revision.
#[derive(Clone, FromRow)]
pub(super) struct Draft {
    pub(super) name: String,
    pub(super) service: String,
    pub(super) owner_member_id: String,
    /// Open, like the role and the country, while nobody has said it about a proposed vendor.
    pub(super) data_shared: Option<DataShared>,
    pub(super) processing_role: Option<ProcessingRole>,
    pub(super) country: Option<String>,
    pub(super) contract_reference: Option<String>,
    pub(super) contract_signed_on: Option<NaiveDate>,
    pub(super) dpa_reference: Option<String>,
    pub(super) dpa_signed_on: Option<NaiveDate>,
    pub(super) status: VendorStatus,
    pub(super) tier: Option<Tier>,
    #[sqlx(json(nullable))]
    pub(super) tier_answers: Option<BTreeMap<String, String>>,
    pub(super) tier_assessed_on: Option<NaiveDate>,
    pub(super) last_reviewed_on: Option<NaiveDate>,
    pub(super) next_review_on: Option<NaiveDate>,
    pub(super) approved_by_member_id: Option<String>,
    pub(super) approved_on: Option<NaiveDate>,
    pub(super) approval_conditions: Option<String>,
    pub(super) dpa_exemption_reason: Option<String>,
    pub(super) ended_on: Option<NaiveDate>,
    pub(super) data_disposition: Option<DataDisposition>,
    pub(super) disposition_confirmation: Option<String>,
    pub(super) legal_entity: Option<String>,
    pub(super) website: Option<String>,
    pub(super) trust_page_url: Option<String>,
    pub(super) security_page_url: Option<String>,
    pub(super) dpa_url: Option<String>,
    pub(super) subprocessors_url: Option<String>,
    pub(super) contact_ids: Vec<i64>,
    #[sqlx(skip)]
    pub(super) contacts: Option<Vec<VendorContactInput>>,
    pub(super) inherent_risk: Option<RiskLevel>,
    pub(super) residual_risk: Option<RiskLevel>,
    pub(super) inherent_likelihood: Option<i16>,
    pub(super) inherent_impact: Option<i16>,
    pub(super) residual_likelihood: Option<i16>,
    pub(super) residual_impact: Option<i16>,
    pub(super) risk_treatment: Option<RiskTreatmentStrategy>,
}

impl Draft {
    fn scores(likelihood: Option<i16>, impact: Option<i16>) -> Option<RiskScores> {
        Some(RiskScores {
            likelihood: likelihood?,
            impact: impact?,
        })
    }

    pub(super) fn set_inherent_scores(&mut self, scores: Option<RiskScores>) {
        self.inherent_likelihood = scores.map(|pair| pair.likelihood);
        self.inherent_impact = scores.map(|pair| pair.impact);
    }

    pub(super) fn set_residual_scores(&mut self, scores: Option<RiskScores>) {
        self.residual_likelihood = scores.map(|pair| pair.likelihood);
        self.residual_impact = scores.map(|pair| pair.impact);
    }

    /// Applies the documented tiering rule, the review schedule and the approval rule to the
    /// revision about to be saved over `before` (None when creating). A change of data shared
    /// that changes the tier is a new tier assessment on `today`.
    ///
    /// Review dates start at approval. Approval sets the next review to the tier's interval after
    /// the later of the approval date and the last review; a later review moves it the same way;
    /// a tier change after approval moves it to the interval after `today`; any other change
    /// keeps it. A proposed or ended vendor has no next review.
    pub(super) fn settle(
        mut self,
        before: Option<&Draft>,
        today: NaiveDate,
    ) -> Result<Self, AppError> {
        // Validate the resulting pair, including the level preserved by a partial edit.
        if let Some(residual) = self.residual_risk
            && self
                .inherent_risk
                .is_none_or(|inherent| (residual as u8) > (inherent as u8))
        {
            return Err(errors::invalid());
        }
        let inherent = Self::scores(self.inherent_likelihood, self.inherent_impact);
        if let Some(residual) = Self::scores(self.residual_likelihood, self.residual_impact)
            && inherent.is_none_or(|inherent| residual.product() > inherent.product())
        {
            return Err(errors::invalid());
        }
        if self.risk_treatment.is_some() && inherent.is_none() {
            return Err(errors::invalid());
        }
        let rule = tiering::rule()?;
        if let Some(answers) = &self.tier_answers {
            if let Some(tier) = self.data_shared.and_then(|data| rule.tier(data, answers)) {
                if self.tier != Some(tier) {
                    self.tier = Some(tier);
                    self.tier_assessed_on = Some(today);
                }
            } else {
                self.tier = None;
                self.tier_answers = None;
                self.tier_assessed_on = None;
            }
        }
        self.next_review_on = match (self.status.scheduled(), self.tier) {
            (true, Some(tier)) => match before.filter(|before| before.status.scheduled()) {
                Some(before) if before.tier != self.tier => rule.next_review(tier, today),
                Some(before) if before.last_reviewed_on == self.last_reviewed_on => {
                    before.next_review_on
                }
                _ => self
                    .approved_on
                    .max(self.last_reviewed_on)
                    .and_then(|from| rule.next_review(tier, from)),
            },
            _ => None,
        };
        if self.status.scheduled()
            && (self.data_shared.is_none()
                || self.processing_role.is_none()
                || self.country.is_none())
        {
            return Err(errors::invalid_code(ErrorCode::VendorDetailsRequired));
        }
        if self.status.scheduled()
            && self.data_shared.is_some_and(DataShared::personal)
            && self.dpa_reference.is_none()
            && self.dpa_url.is_none()
            && self.dpa_exemption_reason.is_none()
        {
            return Err(errors::invalid_code(ErrorCode::DpaReferenceRequired));
        }
        Ok(self)
    }

    pub(super) fn require_open(&self) -> Result<(), AppError> {
        if self.status == VendorStatus::Ended {
            return Err(conflict(ErrorCode::VendorEnded));
        }
        Ok(())
    }
}

pub(super) const DRAFT_COLUMNS: &str =
    "name,service,owner_member_id,data_shared,processing_role,country,
    contract_reference,contract_signed_on,dpa_reference,dpa_signed_on,status,tier,tier_answers,
    tier_assessed_on,last_reviewed_on,next_review_on,approved_by_member_id,approved_on,
    approval_conditions,dpa_exemption_reason,ended_on,data_disposition,disposition_confirmation,
    legal_entity,website,trust_page_url,security_page_url,dpa_url,subprocessors_url,
    contact_ids,inherent_risk,residual_risk,inherent_likelihood,inherent_impact,
    residual_likelihood,residual_impact,risk_treatment";

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct VendorContact {
    /// Target this people record for holds or erasure.
    record_id: String,
    #[schema(max_length = 160)]
    name: String,
    #[schema(required = true, max_length = 160)]
    role: Option<String>,
    #[schema(required = true, max_length = 254)]
    email: Option<String>,
    #[schema(required = true, max_length = 40)]
    phone: Option<String>,
    primary: bool,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct VendorRisk {
    /// The higher band of the inherent scores.
    #[schema(required = true)]
    pub(super) inherent: Option<RiskLevel>,
    /// The higher band of the residual scores.
    #[schema(required = true)]
    pub(super) residual: Option<RiskLevel>,
    /// Inherent likelihood and impact from 1 to 5; null until assessed.
    #[serde(default)]
    #[schema(required = false)]
    pub(super) inherent_scores: Option<RiskScores>,
    /// Residual likelihood and impact from 1 to 5; null until assessed.
    #[serde(default)]
    #[schema(required = false)]
    pub(super) residual_scores: Option<RiskScores>,
    /// The chosen treatment; null until chosen.
    #[serde(default)]
    #[schema(required = false)]
    pub(super) treatment: Option<RiskTreatmentStrategy>,
}

#[derive(Deserialize, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Vendor {
    pub(super) id: String,
    pub(super) revision: i32,
    /// What the latest revision changed.
    pub(super) change: VendorChange,
    pub(super) name: String,
    pub(super) service: String,
    pub(super) owner_member_id: String,
    /// The owner by display name.
    #[sqlx(json)]
    pub(super) owner: PersonRef,
    /// Null, like `processingRole` and `country`, until someone states it. A vendor needs all three before approval.
    #[schema(required = true)]
    pub(super) data_shared: Option<DataShared>,
    #[schema(required = true)]
    pub(super) processing_role: Option<ProcessingRole>,
    #[schema(required = true)]
    pub(super) country: Option<String>,
    #[schema(required = true)]
    pub(super) contract_reference: Option<String>,
    #[schema(required = true)]
    pub(super) contract_signed_on: Option<NaiveDate>,
    #[schema(required = true)]
    pub(super) dpa_reference: Option<String>,
    #[schema(required = true)]
    pub(super) dpa_signed_on: Option<NaiveDate>,
    pub(super) status: VendorStatus,
    #[schema(required = true)]
    pub(super) tier: Option<Tier>,
    /// Answers to the tier questions by question ID.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub(super) tier_answers: Option<BTreeMap<String, String>>,
    #[schema(required = true)]
    pub(super) tier_assessed_on: Option<NaiveDate>,
    #[schema(required = true)]
    pub(super) last_reviewed_on: Option<NaiveDate>,
    #[schema(required = true)]
    pub(super) next_review_on: Option<NaiveDate>,
    #[sqlx(try_from = "String")]
    pub(super) review_state: ReviewState,
    #[schema(required = true)]
    pub(super) approved_by_member_id: Option<String>,
    /// The approver by display name.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub(super) approved_by: Option<PersonRef>,
    #[schema(required = true)]
    pub(super) approved_on: Option<NaiveDate>,
    #[schema(required = true)]
    pub(super) approval_conditions: Option<String>,
    /// Why a vendor receiving personal data was approved without a data processing agreement.
    #[schema(required = true)]
    pub(super) dpa_exemption_reason: Option<String>,
    #[schema(required = true)]
    pub(super) ended_on: Option<NaiveDate>,
    #[schema(required = true)]
    pub(super) data_disposition: Option<DataDisposition>,
    #[schema(required = true)]
    pub(super) disposition_confirmation: Option<String>,
    /// Why an ended vendor was reopened, recorded on `reopened` revisions only.
    #[schema(required = false)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) reopen_reason: Option<String>,
    /// The legal entity the organisation contracts with.
    #[schema(required = true)]
    pub(super) legal_entity: Option<String>,
    #[schema(required = true)]
    pub(super) website: Option<String>,
    #[schema(required = true)]
    pub(super) trust_page_url: Option<String>,
    #[schema(required = true)]
    pub(super) security_page_url: Option<String>,
    /// Where the vendor publishes its data processing agreement.
    #[schema(required = true)]
    pub(super) dpa_url: Option<String>,
    #[schema(required = true)]
    pub(super) subprocessors_url: Option<String>,
    /// Internal operators only. Erased records disappear from every revision.
    #[sqlx(json)]
    #[schema(required = false, max_items = 50)]
    pub(super) contacts: Vec<VendorContact>,
    #[sqlx(json)]
    #[schema(required = false)]
    pub(super) risk: VendorRisk,
    /// The starter catalog vendor ID this record was created from, if any.
    #[schema(required = true)]
    pub(super) catalog_vendor_id: Option<String>,
    /// Certificate from the latest review that recorded one.
    #[schema(required = true)]
    pub(super) certificate_name: Option<String>,
    #[schema(required = true)]
    pub(super) certificate_expires_on: Option<NaiveDate>,
    #[sqlx(try_from = "String")]
    pub(super) certificate_state: CertificateState,
    /// True when the latest recorded certificate includes an attached document version.
    #[schema(required = false)]
    pub(super) certificate_documented: bool,
    pub(super) revised_by_member_id: String,
    /// The member who recorded this revision, by display name.
    #[sqlx(json)]
    pub(super) revised_by: PersonRef,
    pub(super) revised_at: DateTime<Utc>,
    pub(super) created_by_member_id: String,
    pub(super) created_at: DateTime<Utc>,
    /// How many of the vendor's public signals hold, while it lists a domain for them.
    #[schema(required = false)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    pub(super) public_signals: Option<super::public_signals::VendorSignalSummary>,
}

impl Vendor {
    pub(super) fn name(&self) -> &str {
        &self.name
    }

    /// Leaves out the vendor's contacts, which only the workspace's own managers read.
    pub(super) fn without_contacts(mut self) -> Self {
        self.contacts.clear();
        self
    }
}

impl NamesPeople for Vendor {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.owner, &mut self.revised_by];
        people.extend(self.approved_by.as_mut());
        people
    }
}

#[derive(Serialize, ToSchema)]
pub struct VendorResponse {
    pub(super) access: Member,
    pub(super) vendor: Vendor,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VendorPage {
    pub(super) access: Member,
    pub(super) tiering: tiering::Tiering,
    pub(super) vendors: Vec<Vendor>,
    /// Vendors matching the view, search and filters across all pages.
    pub(super) total: i64,
    #[schema(required = true)]
    pub(super) next_before: Option<String>,
    /// Whether another page follows under the active view, search, filters and sort.
    pub(super) has_more: bool,
    /// Every member who owns a vendor in this view, for the owner filter.
    pub(super) owners: Vec<PersonRef>,
}

impl NamesPeople for VendorPage {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.vendors
            .iter_mut()
            .flat_map(NamesPeople::people)
            .chain(self.owners.iter_mut())
            .collect()
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VendorDetail {
    pub(super) access: Member,
    pub(super) tiering: tiering::Tiering,
    pub(super) vendor: Vendor,
    /// Up to 30 reviews, newest first.
    pub(super) reviews: Vec<reviews::VendorReview>,
    /// Up to 30 revisions, newest first.
    pub(super) revisions: Vec<Vendor>,
    /// Pass to `GET /api/vendors/{id}/revisions` for older revisions; null when there are none.
    #[schema(required = true)]
    pub(super) revisions_next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VendorRevisionPage {
    pub(super) access: Member,
    pub(super) revisions: Vec<Vendor>,
    #[schema(required = true)]
    pub(super) next_before: Option<String>,
}

/// Sort order of the vendor register page.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum VendorSort {
    /// Newest vendors first (by vendor ID descending).
    #[default]
    Newest,
    /// Vendor name A to Z (case-insensitive), then newest first.
    NameAsc,
    /// Vendor name Z to A (case-insensitive), then newest first.
    NameDesc,
    /// Soonest next review first (vendors without a scheduled review last), then newest first.
    NextReviewAsc,
    /// Latest next review first (vendors without a scheduled review last), then newest first.
    NextReviewDesc,
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum VendorView {
    #[default]
    All,
    /// Vendors marked as subprocessors that are in use.
    Subprocessors,
}
