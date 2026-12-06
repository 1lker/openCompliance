//! Vendor register: the vendors the organisation depends on, their tier, approval, reviews and
//! offboarding. Every change is an immutable revision; reviewers read only vendors selected in
//! one of their audit engagements.

use std::collections::{BTreeMap, BTreeSet};

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection, Postgres, Transaction};
use utoipa::ToSchema;

use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member, Role},
    api_error,
    audit_engagement::team_open,
    config::DueSoonWindow,
    control_register::{
        ControlQuery, PAGE_SIZE, TEXT_MAX, TITLE_MAX, TODAY_UTC, invalid, not_found, positive_id,
        text,
    },
    people::{self, NamesPeople, PersonRef, person_json},
    valid_id,
};
use reviewer_reads::ReviewerRead;

pub mod attention;
pub mod catalog;
pub mod questions;
mod reviewer_reads;
pub mod reviews;
pub(crate) mod selection;
pub mod tiering;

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
    fn personal(self) -> bool {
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
    fn scheduled(self) -> bool {
        matches!(self, Self::Approved | Self::InUse)
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Approved => "approved",
            Self::InUse => "in_use",
            Self::Ended => "ended",
        }
    }

    fn parse(value: &str) -> Option<Self> {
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
    const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    fn parse(value: &str) -> Option<Self> {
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

/// The review time state, computed on the server against its UTC date and the due-soon setting.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReviewState {
    NotScheduled,
    Upcoming,
    DueSoon,
    Overdue,
}

impl TryFrom<String> for ReviewState {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "not_scheduled" => Ok(Self::NotScheduled),
            "upcoming" => Ok(Self::Upcoming),
            "due_soon" => Ok(Self::DueSoon),
            "overdue" => Ok(Self::Overdue),
            _ => Err("unknown review state"),
        }
    }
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
struct Draft {
    name: String,
    service: String,
    owner_member_id: String,
    data_shared: DataShared,
    processing_role: ProcessingRole,
    country: String,
    contract_reference: Option<String>,
    contract_signed_on: Option<NaiveDate>,
    dpa_reference: Option<String>,
    dpa_signed_on: Option<NaiveDate>,
    status: VendorStatus,
    tier: Option<Tier>,
    #[sqlx(json(nullable))]
    tier_answers: Option<BTreeMap<String, String>>,
    tier_assessed_on: Option<NaiveDate>,
    last_reviewed_on: Option<NaiveDate>,
    next_review_on: Option<NaiveDate>,
    approved_by_member_id: Option<String>,
    approved_on: Option<NaiveDate>,
    approval_conditions: Option<String>,
    dpa_exemption_reason: Option<String>,
    ended_on: Option<NaiveDate>,
    data_disposition: Option<DataDisposition>,
    disposition_confirmation: Option<String>,
    legal_entity: Option<String>,
    website: Option<String>,
    trust_page_url: Option<String>,
    security_page_url: Option<String>,
    dpa_url: Option<String>,
    subprocessors_url: Option<String>,
}

impl Draft {
    /// Applies the documented tiering rule, the review schedule and the approval rule to the
    /// revision about to be saved over `before` (None when creating). A change of data shared
    /// that changes the tier is a new tier assessment on `today`.
    ///
    /// Review dates start at approval. Approval sets the next review to the tier's interval after
    /// the later of the approval date and the last review; a later review moves it the same way;
    /// a tier change after approval moves it to the interval after `today`; any other change
    /// keeps it. A proposed or ended vendor has no next review.
    fn settle(mut self, before: Option<&Draft>, today: NaiveDate) -> Result<Self, ApiFailure> {
        let rule = tiering::rule()?;
        if let Some(answers) = &self.tier_answers
            && let Some(tier) = rule.tier(self.data_shared, answers)
            && self.tier != Some(tier)
        {
            self.tier = Some(tier);
            self.tier_assessed_on = Some(today);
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
            && self.data_shared.personal()
            && self.dpa_reference.is_none()
            && self.dpa_exemption_reason.is_none()
        {
            return Err(api_error(StatusCode::BAD_REQUEST, "dpa_reference_required"));
        }
        Ok(self)
    }

    fn require_open(&self) -> Result<(), ApiFailure> {
        if self.status == VendorStatus::Ended {
            return Err(api_error(StatusCode::CONFLICT, "vendor_ended"));
        }
        Ok(())
    }
}

const DRAFT_COLUMNS: &str = "name,service,owner_member_id,data_shared,processing_role,country,
    contract_reference,contract_signed_on,dpa_reference,dpa_signed_on,status,tier,tier_answers,
    tier_assessed_on,last_reviewed_on,next_review_on,approved_by_member_id,approved_on,
    approval_conditions,dpa_exemption_reason,ended_on,data_disposition,disposition_confirmation,
    legal_entity,website,trust_page_url,security_page_url,dpa_url,subprocessors_url";

/// SQL selecting a `Vendor` from revision rows aliased `v`; `due` is the placeholder of the
/// due-soon window in days (NULL when the deployment sets none).
fn vendor_fields(due: &str) -> String {
    format!(
        "v.vendor_id::text AS id,v.revision,v.change,v.name,v.service,v.owner_member_id,
         {owner} AS owner,v.data_shared,v.processing_role,v.country,v.contract_reference,
         v.contract_signed_on,v.dpa_reference,v.dpa_signed_on,v.status,v.tier,v.tier_answers,
         v.tier_assessed_on,v.last_reviewed_on,v.next_review_on,
         {review_state} AS review_state,
         v.approved_by_member_id,{approver} AS approved_by,v.approved_on,
         v.approval_conditions,v.dpa_exemption_reason,v.ended_on,v.data_disposition,
         v.disposition_confirmation,v.legal_entity,v.website,v.trust_page_url,
         v.security_page_url,v.dpa_url,v.subprocessors_url,created.catalog_vendor_id,
         certificate.certificate_name,certificate.certificate_expires_on,
         {certificate_state} AS certificate_state,
         v.revised_by_member_id,{reviser} AS revised_by,v.revised_at,
         created.created_by_member_id,created.created_at",
        owner = person_json("v.workspace_id", "v.owner_member_id"),
        approver = person_json("v.workspace_id", "v.approved_by_member_id"),
        reviser = person_json("v.workspace_id", "v.revised_by_member_id"),
        review_state = attention::review_state("v", due),
        certificate_state = attention::certificate_state("v", "certificate", due),
    )
}

/// SQL joins every `vendor_fields` query needs after `FROM <revisions> v`.
fn vendor_joins() -> String {
    format!(
        "JOIN vendors created ON (created.workspace_id,created.id)=(v.workspace_id,v.vendor_id) {}",
        attention::LATEST_CERTIFICATE
    )
}

#[derive(Deserialize, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Vendor {
    id: String,
    revision: i32,
    /// What the latest revision changed.
    change: VendorChange,
    name: String,
    service: String,
    owner_member_id: String,
    /// The owner by display name.
    #[sqlx(json)]
    owner: PersonRef,
    data_shared: DataShared,
    processing_role: ProcessingRole,
    country: String,
    #[schema(required = true)]
    contract_reference: Option<String>,
    #[schema(required = true)]
    contract_signed_on: Option<NaiveDate>,
    #[schema(required = true)]
    dpa_reference: Option<String>,
    #[schema(required = true)]
    dpa_signed_on: Option<NaiveDate>,
    status: VendorStatus,
    #[schema(required = true)]
    tier: Option<Tier>,
    /// Answers to the tier questions by question ID.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    tier_answers: Option<BTreeMap<String, String>>,
    #[schema(required = true)]
    tier_assessed_on: Option<NaiveDate>,
    #[schema(required = true)]
    last_reviewed_on: Option<NaiveDate>,
    #[schema(required = true)]
    next_review_on: Option<NaiveDate>,
    #[sqlx(try_from = "String")]
    review_state: ReviewState,
    #[schema(required = true)]
    approved_by_member_id: Option<String>,
    /// The approver by display name.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    approved_by: Option<PersonRef>,
    #[schema(required = true)]
    approved_on: Option<NaiveDate>,
    #[schema(required = true)]
    approval_conditions: Option<String>,
    /// Why a vendor receiving personal data was approved without a data processing agreement.
    #[schema(required = true)]
    dpa_exemption_reason: Option<String>,
    #[schema(required = true)]
    ended_on: Option<NaiveDate>,
    #[schema(required = true)]
    data_disposition: Option<DataDisposition>,
    #[schema(required = true)]
    disposition_confirmation: Option<String>,
    /// The legal entity the organisation contracts with.
    #[schema(required = true)]
    legal_entity: Option<String>,
    #[schema(required = true)]
    website: Option<String>,
    #[schema(required = true)]
    trust_page_url: Option<String>,
    #[schema(required = true)]
    security_page_url: Option<String>,
    /// Where the vendor publishes its data processing agreement.
    #[schema(required = true)]
    dpa_url: Option<String>,
    #[schema(required = true)]
    subprocessors_url: Option<String>,
    /// The starter catalog vendor ID this record was created from, if any.
    #[schema(required = true)]
    catalog_vendor_id: Option<String>,
    /// Certificate from the latest review that recorded one.
    #[schema(required = true)]
    certificate_name: Option<String>,
    #[schema(required = true)]
    certificate_expires_on: Option<NaiveDate>,
    #[sqlx(try_from = "String")]
    certificate_state: CertificateState,
    revised_by_member_id: String,
    /// The member who recorded this revision, by display name.
    #[sqlx(json)]
    revised_by: PersonRef,
    revised_at: DateTime<Utc>,
    created_by_member_id: String,
    created_at: DateTime<Utc>,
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
    access: Member,
    vendor: Vendor,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VendorPage {
    access: Member,
    tiering: tiering::Tiering,
    vendors: Vec<Vendor>,
    /// Vendors matching the view, search and filters across all pages.
    total: i64,
    #[schema(required = true)]
    next_before: Option<String>,
    /// Every member who owns a vendor in this view, for the owner filter.
    owners: Vec<PersonRef>,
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
    access: Member,
    tiering: tiering::Tiering,
    vendor: Vendor,
    /// Up to 30 reviews, newest first.
    reviews: Vec<reviews::VendorReview>,
    /// Up to 30 revisions, newest first.
    revisions: Vec<Vendor>,
    /// Pass to `GET /api/vendors/{id}/revisions` for older revisions; null when there are none.
    #[schema(required = true)]
    revisions_next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VendorRevisionPage {
    access: Member,
    revisions: Vec<Vendor>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum VendorView {
    #[default]
    All,
    /// Vendors marked as subprocessors that are in use.
    Subprocessors,
}

/// The tier filter value for vendors whose tier questions have not been answered yet.
const NO_TIER: &str = "none";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListQuery {
    before: Option<String>,
    search: Option<String>,
    #[serde(default)]
    view: VendorView,
    catalog_vendor_id: Option<String>,
    status: Option<String>,
    tier: Option<String>,
    owner: Option<String>,
}

/// Comma-separated values of a list filter; an absent or empty filter matches everything.
fn filter_values(raw: Option<&str>) -> Result<Option<Vec<&str>>, ApiFailure> {
    let Some(raw) = raw.filter(|raw| !raw.is_empty()) else {
        return Ok(None);
    };
    let values: BTreeSet<&str> = raw.split(',').collect();
    if values.contains("") {
        return Err(invalid());
    }
    Ok(Some(values.into_iter().collect()))
}

struct ListFilters {
    statuses: Option<Vec<&'static str>>,
    tiers: Option<Vec<&'static str>>,
    no_tier: bool,
    owners: Option<Vec<String>>,
}

impl ListFilters {
    fn parse(query: &ListQuery) -> Result<Self, ApiFailure> {
        let statuses = filter_values(query.status.as_deref())?
            .map(|values| {
                values
                    .into_iter()
                    .map(|value| VendorStatus::parse(value).map(VendorStatus::as_str))
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(invalid)
            })
            .transpose()?;
        let (mut tiers, mut no_tier) = (None, false);
        if let Some(values) = filter_values(query.tier.as_deref())? {
            let mut parsed = Vec::new();
            for value in values {
                if value == NO_TIER {
                    no_tier = true;
                } else if let Some(tier) = Tier::parse(value) {
                    parsed.push(tier.as_str());
                } else {
                    return Err(invalid());
                }
            }
            tiers = Some(parsed);
        }
        let owners = filter_values(query.owner.as_deref())?
            .map(|values| {
                values
                    .into_iter()
                    .map(|value| valid_id(value).then(|| value.to_owned()))
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(invalid)
            })
            .transpose()?;
        Ok(Self {
            statuses,
            tiers,
            no_tier,
            owners,
        })
    }
}

/// The fields an operator records on a vendor.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VendorFields {
    /// Up to 160 characters after trimming.
    name: String,
    /// The service provided, up to 2,000 characters after trimming.
    service: String,
    owner_member_id: String,
    data_shared: DataShared,
    processing_role: ProcessingRole,
    /// Country where the vendor processes data, up to 160 characters.
    country: String,
    #[serde(default)]
    contract_reference: Option<String>,
    #[serde(default)]
    contract_signed_on: Option<NaiveDate>,
    /// Data processing agreement reference.
    #[serde(default)]
    dpa_reference: Option<String>,
    #[serde(default)]
    dpa_signed_on: Option<NaiveDate>,
    /// The legal entity the organisation contracts with, up to 160 characters.
    #[serde(default)]
    legal_entity: Option<String>,
    /// Each link is an https URL with a host and no credentials, up to 2,000 characters.
    #[serde(default)]
    website: Option<String>,
    #[serde(default)]
    trust_page_url: Option<String>,
    #[serde(default)]
    security_page_url: Option<String>,
    /// Where the vendor publishes its data processing agreement.
    #[serde(default)]
    dpa_url: Option<String>,
    #[serde(default)]
    subprocessors_url: Option<String>,
}

impl VendorFields {
    fn normalize(&mut self) -> Result<(), ApiFailure> {
        self.name = text(&self.name, TITLE_MAX)?;
        self.service = text(&self.service, TEXT_MAX)?;
        self.country = text(&self.country, TITLE_MAX)?;
        self.contract_reference = optional_text(self.contract_reference.as_deref(), TITLE_MAX)?;
        self.dpa_reference = optional_text(self.dpa_reference.as_deref(), TITLE_MAX)?;
        self.legal_entity = optional_text(self.legal_entity.as_deref(), TITLE_MAX)?;
        for link in [
            &mut self.website,
            &mut self.trust_page_url,
            &mut self.security_page_url,
            &mut self.dpa_url,
            &mut self.subprocessors_url,
        ] {
            *link = optional_text(link.as_deref(), TEXT_MAX)?;
            if link
                .as_deref()
                .is_some_and(|url| !catalog::is_https_link(url))
            {
                return Err(invalid());
            }
        }
        if !valid_id(&self.owner_member_id)
            || self.contract_reference.is_some() != self.contract_signed_on.is_some()
            || self.dpa_reference.is_some() != self.dpa_signed_on.is_some()
            || !valid_date(self.contract_signed_on)
            || !valid_date(self.dpa_signed_on)
        {
            return Err(invalid());
        }
        Ok(())
    }

    fn apply(&self, draft: &mut Draft) {
        draft.name.clone_from(&self.name);
        draft.service.clone_from(&self.service);
        draft.owner_member_id.clone_from(&self.owner_member_id);
        draft.data_shared = self.data_shared;
        draft.processing_role = self.processing_role;
        draft.country.clone_from(&self.country);
        draft
            .contract_reference
            .clone_from(&self.contract_reference);
        draft.contract_signed_on = self.contract_signed_on;
        draft.dpa_reference.clone_from(&self.dpa_reference);
        draft.dpa_signed_on = self.dpa_signed_on;
        draft.legal_entity.clone_from(&self.legal_entity);
        draft.website.clone_from(&self.website);
        draft.trust_page_url.clone_from(&self.trust_page_url);
        draft.security_page_url.clone_from(&self.security_page_url);
        draft.dpa_url.clone_from(&self.dpa_url);
        draft.subprocessors_url.clone_from(&self.subprocessors_url);
    }
}

/// Binds a write to the signed-in member and names it for replay.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VendorWriteBinding {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
}

impl VendorWriteBinding {
    fn bind(&self, member: &Member) -> Result<(), ApiFailure> {
        if self.workspace_id != member.workspace_id {
            return Err(not_found());
        }
        if self.member_id != member.member_id {
            return Err(api_error(StatusCode::FORBIDDEN, "session_binding_mismatch"));
        }
        if !valid_id(&self.request_id) {
            return Err(invalid());
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateVendor {
    #[serde(flatten)]
    binding: VendorWriteBinding,
    #[serde(flatten)]
    fields: VendorFields,
    /// The starter catalog vendor ID this record was created from, if any.
    #[serde(default)]
    catalog_vendor_id: Option<String>,
}

/// Every vendor change names the revision it was made against.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VendorRevisionBinding {
    expected_revision: i32,
    #[serde(flatten)]
    binding: VendorWriteBinding,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EditVendor {
    #[serde(flatten)]
    revision: VendorRevisionBinding,
    #[serde(flatten)]
    fields: VendorFields,
    /// Why the vendor receives personal data without a data processing agreement, up to 2,000
    /// characters. Replaces the recorded reason. An approved or in-use vendor that shares personal
    /// data needs either this or a data processing agreement reference.
    #[serde(default)]
    dpa_exemption_reason: Option<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AnswerTierQuestions {
    #[serde(flatten)]
    revision: VendorRevisionBinding,
    /// One option ID for every tier question, by question ID.
    answers: BTreeMap<String, String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApproveVendor {
    #[serde(flatten)]
    revision: VendorRevisionBinding,
    approved_on: NaiveDate,
    /// Conditions of the approval, up to 2,000 characters.
    #[serde(default)]
    conditions: Option<String>,
    /// Required when the vendor receives personal data and has no data processing agreement reference.
    #[serde(default)]
    dpa_exemption_reason: Option<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StartVendorUse {
    #[serde(flatten)]
    revision: VendorRevisionBinding,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OffboardVendor {
    #[serde(flatten)]
    revision: VendorRevisionBinding,
    ended_on: NaiveDate,
    data_disposition: DataDisposition,
    /// How the return or deletion of data was confirmed, up to 2,000 characters.
    confirmation: String,
}

fn optional_text(value: Option<&str>, maximum: usize) -> Result<Option<String>, ApiFailure> {
    value
        .filter(|value| !value.trim().is_empty())
        .map(|value| text(value, maximum))
        .transpose()
}

fn optional_catalog_vendor_id(value: Option<&str>) -> Result<Option<String>, ApiFailure> {
    let Some(trimmed) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let normalized = trimmed.to_ascii_lowercase();
    if !catalog::valid_slug(&normalized) {
        return Err(invalid());
    }
    Ok(Some(normalized))
}

fn valid_date(date: Option<NaiveDate>) -> bool {
    date.is_none_or(|date| (1..=9999).contains(&date.year()))
}

fn request_digest(action: &str, request: &impl Serialize) -> Result<[u8; 32], ApiFailure> {
    let bytes = serde_json::to_vec(request).map_err(|_| invalid())?;
    let mut hasher = Sha256::new();
    hasher.update(action.as_bytes());
    hasher.update([0]);
    hasher.update(bytes);
    Ok(hasher.finalize().into())
}

fn due_soon_days(window: Option<Extension<DueSoonWindow>>) -> Option<i32> {
    window.map(|Extension(window)| i32::from(window.days()))
}

/// How the signed-in member may use the vendor register.
#[derive(Clone, Copy, PartialEq)]
enum Reader {
    Operator,
    /// Reads only vendors selected in one of their open audit engagements.
    Reviewer,
}

/// The signed-in member using the vendor register, as the route admitted them: operators read
/// and write; reviewers read the vendors their open audit engagements select. Any other role is
/// refused, even where a route admits it.
async fn vendor_member(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(Transaction<'static, Postgres>, Member, Reader), ApiFailure> {
    let (tx, member) = access::guard(state, headers).await?;
    let reader = if member.is_operator() {
        Reader::Operator
    } else if member.is_reviewer() {
        Reader::Reviewer
    } else {
        return Err(crate::route_guard::wrong_role());
    };
    Ok((tx, member, reader))
}

/// SQL predicate: the engagement of row `source` (its `workspace_id` and `engagement_id`) is open
/// to its audit team, as `team_open!` defines it, and the member at `reviewer` is still on that
/// team. Each engagement is judged on its own.
fn reviewed_by(source: &str, reviewer: &str) -> String {
    format!(
        "EXISTS (
            SELECT 1 FROM audit_engagements engagement
            JOIN audit_engagement_reviewers reviewer
              ON (reviewer.workspace_id,reviewer.engagement_id)=(engagement.workspace_id,engagement.id)
            WHERE (engagement.workspace_id,engagement.id)=({source}.workspace_id,{source}.engagement_id)
              AND {open} AND reviewer.member_id={reviewer} AND reviewer.removed_at IS NULL
        )",
        open = team_open!(engagement),
    )
}

/// SQL predicate: vendor `v` is selected in an open engagement the member at `reviewer` reviews.
fn selected_for(reviewer: &str) -> String {
    format!(
        "EXISTS (
            SELECT 1 FROM audit_engagement_vendors selected
            WHERE (selected.workspace_id,selected.vendor_id)=(v.workspace_id,v.vendor_id)
              AND {open}
        )",
        open = reviewed_by("selected", reviewer),
    )
}

/// The vendor in the member's workspace, readable by this reader. Another workspace's vendor, and
/// for a reviewer a vendor no open engagement of theirs selects, is reported exactly like a
/// missing one.
async fn readable_vendor(
    connection: &mut PgConnection,
    member: &Member,
    reader: Reader,
    id: i64,
) -> Result<(), ApiFailure> {
    let selected = sqlx::query_scalar::<_, bool>(&format!(
        "SELECT {} FROM vendor_current v WHERE (v.workspace_id,v.vendor_id)=($1,$2)",
        selected_for("$3")
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)?
    .ok_or_else(not_found)?;
    if reader == Reader::Reviewer && !selected {
        return Err(not_found());
    }
    Ok(())
}

#[utoipa::path(
    get, path = "/api/vendors", operation_id = "listVendors",
    params(
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page"),
        ("search" = Option<String>, Query, description = "Text the vendor name contains, ignoring case"),
        ("view" = Option<VendorView>, Query, description = "all, or subprocessors: vendors marked as subprocessors that are in use"),
        ("catalogVendorId" = Option<String>, Query, description = "Starter catalog vendor ID to match exactly"),
        ("status" = Option<String>, Query, description = "Comma-separated statuses: proposed, approved, in_use, ended"),
        ("tier" = Option<String>, Query, description = "Comma-separated tiers: low, medium, high, or none for untiered vendors"),
        ("owner" = Option<String>, Query, description = "Comma-separated owner member IDs")
    ),
    responses(
        (status = 200, description = "Up to 30 vendors, newest first; a reviewer sees only vendors selected in their open engagements", body = VendorPage),
        (status = 400, description = "Invalid page cursor, view, filter or catalog vendor ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "This role cannot read the vendor register", body = ApiError),
        (status = 404, description = "Vendor register unavailable in this workspace", body = ApiError),
        (status = 500, description = "Vendors could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    query: Result<Query<ListQuery>, QueryRejection>,
) -> Result<Json<VendorPage>, ApiFailure> {
    let (mut tx, member, reader) = vendor_member(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let search = query
        .search
        .as_deref()
        .map(str::trim)
        .filter(|search| !search.is_empty());
    let catalog_vendor_id = optional_catalog_vendor_id(query.catalog_vendor_id.as_deref())?;
    let filters = ListFilters::parse(&query)?;
    let reviewer = (reader == Reader::Reviewer).then_some(member.member_id.as_str());
    let filter = format!(
        "v.workspace_id=$1 AND ($2::text IS NULL OR strpos(lower(v.name),lower($2))>0)
         AND (NOT $3 OR (v.processing_role='subprocessor' AND v.status='in_use'))
         AND ($4::text IS NULL OR {})
         AND ($5::text IS NULL OR created.catalog_vendor_id=$5)
         AND ($6::text[] IS NULL OR v.status::text=ANY($6))
         AND (($7::text[] IS NULL AND NOT $8)
              OR v.tier::text=ANY(COALESCE($7::text[],'{{}}'))
              OR ($8 AND v.tier IS NULL))
         AND ($9::text[] IS NULL OR v.owner_member_id=ANY($9))",
        selected_for("$4")
    );
    let subprocessors = query.view == VendorView::Subprocessors;
    let total = sqlx::query_scalar::<_, i64>(&format!(
        "SELECT count(*) FROM vendor_current v
         JOIN vendors created ON (created.workspace_id,created.id)=(v.workspace_id,v.vendor_id)
         WHERE {filter}"
    ))
    .bind(&member.workspace_id)
    .bind(search)
    .bind(subprocessors)
    .bind(reviewer)
    .bind(catalog_vendor_id.as_deref())
    .bind(filters.statuses.as_deref())
    .bind(filters.tiers.as_deref())
    .bind(filters.no_tier)
    .bind(filters.owners.as_deref())
    .fetch_one(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    let mut vendors = sqlx::query_as::<_, Vendor>(&format!(
        "SELECT {} FROM vendor_current v {joins}
         WHERE {filter} AND ($10::bigint IS NULL OR v.vendor_id<$10)
         ORDER BY v.vendor_id DESC LIMIT $11",
        vendor_fields("$12"),
        joins = vendor_joins()
    ))
    .bind(&member.workspace_id)
    .bind(search)
    .bind(subprocessors)
    .bind(reviewer)
    .bind(catalog_vendor_id.as_deref())
    .bind(filters.statuses.as_deref())
    .bind(filters.tiers.as_deref())
    .bind(filters.no_tier)
    .bind(filters.owners.as_deref())
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .bind(due_soon_days(window))
    .fetch_all(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    let owners = sqlx::query_scalar::<_, sqlx::types::Json<PersonRef>>(&format!(
        "SELECT {owner} FROM (
            SELECT DISTINCT v.workspace_id,v.owner_member_id
            FROM vendor_current v
            WHERE v.workspace_id=$1
              AND (NOT $2 OR (v.processing_role='subprocessor' AND v.status='in_use'))
              AND ($3::text IS NULL OR {selected})
        ) held
        ORDER BY held.owner_member_id",
        owner = person_json("held.workspace_id", "held.owner_member_id"),
        selected = selected_for("$3"),
    ))
    .bind(&member.workspace_id)
    .bind(subprocessors)
    .bind(reviewer)
    .fetch_all(&mut *tx)
    .await
    .map_err(access::unavailable)?
    .into_iter()
    .map(|sqlx::types::Json(person)| person)
    .collect();
    let next_before = if vendors.len() > PAGE_SIZE {
        vendors.truncate(PAGE_SIZE);
        vendors.last().map(|vendor| vendor.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(access::unavailable)?;
    let mut page = VendorPage {
        access: member,
        tiering: tiering::rule()?.clone(),
        vendors,
        total,
        next_before,
        owners,
    };
    people::as_seen_by(page.access.role, [&mut page]);
    Ok(Json(page))
}

#[utoipa::path(
    get, path = "/api/vendors/{id}", operation_id = "getVendor",
    params(("id" = String, Path, description = "Vendor ID")),
    responses(
        (status = 200, description = "The vendor with its latest reviews and revisions; a reviewer's read is recorded in workspace activity for each open engagement that selects the vendor", body = VendorDetail),
        (status = 400, description = "Invalid vendor ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "This role cannot read the vendor register", body = ApiError),
        (status = 404, description = "Vendor not found in this workspace, or not selected in an open engagement of the reviewer", body = ApiError),
        (status = 500, description = "Vendor could not be read", body = ApiError)
    )
)]
pub async fn detail(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<VendorDetail>, ApiFailure> {
    let (mut tx, member, reader) = vendor_member(&state, &headers).await?;
    let id = positive_id(&id)?;
    readable_vendor(&mut tx, &member, reader, id).await?;
    reviewer_reads::record(&mut tx, &member, reader, id, ReviewerRead::Vendor).await?;
    let due = due_soon_days(window);
    let mut vendor = current(&mut tx, &member, id, due).await?;
    let (mut revisions, revisions_next_before) =
        revision_page(&mut tx, &member, id, None, due).await?;
    let mut reviews = reviews::latest(&mut tx, &member, id).await?;
    tx.commit().await.map_err(access::unavailable)?;
    people::as_seen_by(member.role, [&mut vendor]);
    people::as_seen_by(member.role, &mut revisions);
    people::as_seen_by(member.role, &mut reviews);
    Ok(Json(VendorDetail {
        access: member,
        tiering: tiering::rule()?.clone(),
        vendor,
        reviews,
        revisions,
        revisions_next_before,
    }))
}

/// Up to one page of the vendor's revisions older than `before`, newest first, and the cursor
/// of the next page.
async fn revision_page(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    before: Option<i32>,
    due: Option<i32>,
) -> Result<(Vec<Vendor>, Option<String>), ApiFailure> {
    let mut revisions = sqlx::query_as::<_, Vendor>(&format!(
        "SELECT {} FROM vendor_revisions v {joins}
         WHERE (v.workspace_id,v.vendor_id)=($1,$2) AND ($3::integer IS NULL OR v.revision<$3)
         ORDER BY v.revision DESC LIMIT $4",
        vendor_fields("$5"),
        joins = vendor_joins()
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .bind(due)
    .fetch_all(connection)
    .await
    .map_err(access::unavailable)?;
    let next_before = if revisions.len() > PAGE_SIZE {
        revisions.truncate(PAGE_SIZE);
        revisions.last().map(|vendor| vendor.revision.to_string())
    } else {
        None
    };
    Ok((revisions, next_before))
}

#[utoipa::path(
    get, path = "/api/vendors/{id}/revisions", operation_id = "listVendorRevisions",
    params(
        ("id" = String, Path, description = "Vendor ID"),
        ("before" = Option<String>, Query, description = "Use revisionsNextBefore from the vendor, or nextBefore from the preceding history page")
    ),
    responses(
        (status = 200, description = "Up to 30 vendor revisions, newest first; a reviewer's read is recorded in workspace activity for each open engagement that selects the vendor", body = VendorRevisionPage),
        (status = 400, description = "Invalid vendor ID or revision cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "This role cannot read the vendor register", body = ApiError),
        (status = 404, description = "Vendor not found in this workspace, or not selected in an open engagement of the reviewer", body = ApiError),
        (status = 500, description = "Vendor revisions could not be read", body = ApiError)
    )
)]
pub async fn revisions(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<VendorRevisionPage>, ApiFailure> {
    let (mut tx, member, reader) = vendor_member(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query
        .before
        .as_deref()
        .map(|value| i32::try_from(positive_id(value)?).map_err(|_| invalid()))
        .transpose()?;
    readable_vendor(&mut tx, &member, reader, id).await?;
    reviewer_reads::record(&mut tx, &member, reader, id, ReviewerRead::Revisions).await?;
    let (mut revisions, next_before) =
        revision_page(&mut tx, &member, id, before, due_soon_days(window)).await?;
    tx.commit().await.map_err(access::unavailable)?;
    people::as_seen_by(member.role, &mut revisions);
    Ok(Json(VendorRevisionPage {
        access: member,
        revisions,
        next_before,
    }))
}

async fn current(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    due: Option<i32>,
) -> Result<Vendor, ApiFailure> {
    at_revision(connection, member, id, None, due).await
}

async fn at_revision(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    revision: Option<i32>,
    due: Option<i32>,
) -> Result<Vendor, ApiFailure> {
    sqlx::query_as::<_, Vendor>(&format!(
        "SELECT {} FROM vendor_revisions v {joins}
         WHERE (v.workspace_id,v.vendor_id)=($1,$2) AND ($3::integer IS NULL OR v.revision=$3)
         ORDER BY v.revision DESC LIMIT 1",
        vendor_fields("$4"),
        joins = vendor_joins()
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(revision)
    .bind(due)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)?
    .ok_or_else(not_found)
}

#[utoipa::path(
    post, path = "/api/vendors", operation_id = "createVendor", request_body = CreateVendor,
    responses(
        (status = 200, description = "The original vendor for an identical request by this operator", body = VendorResponse),
        (status = 201, description = "Vendor proposed", body = VendorResponse),
        (status = 400, description = "Invalid vendor fields", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vendor register or owner unavailable in this workspace", body = ApiError),
        (status = 409, description = "Request ID already used for a different vendor", body = ApiError),
        (status = 500, description = "The vendor could not be stored", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<CreateVendor>, JsonRejection>,
) -> Result<(StatusCode, Json<VendorResponse>), ApiFailure> {
    let (mut tx, member, _) = vendor_member(&state, &headers).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    input.binding.bind(&member)?;
    input.fields.normalize()?;
    input.catalog_vendor_id = optional_catalog_vendor_id(input.catalog_vendor_id.as_deref())?;
    let digest = request_digest("create", &input)?;
    let created = sqlx::query_scalar::<_, i64>(
        "INSERT INTO vendors (workspace_id,created_by_member_id,request_id,catalog_vendor_id)
         VALUES ($1,$2,$3,$4)
         ON CONFLICT (workspace_id,created_by_member_id,request_id) DO NOTHING RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.binding.request_id)
    .bind(&input.catalog_vendor_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    let due = due_soon_days(window);
    let Some(id) = created else {
        let (id, saved) = sqlx::query_as::<_, (i64, Vec<u8>)>(
            "SELECT v.vendor_id,v.request_digest FROM vendors created
             JOIN vendor_revisions v ON (v.workspace_id,v.vendor_id,v.revision)=(created.workspace_id,created.id,1)
             WHERE created.workspace_id=$1 AND created.created_by_member_id=$2 AND created.request_id=$3",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(&input.binding.request_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(access::unavailable)?;
        if saved != digest {
            return Err(api_error(StatusCode::CONFLICT, "request_id_reused"));
        }
        let vendor = at_revision(&mut tx, &member, id, Some(1), due).await?;
        tx.commit().await.map_err(access::unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(VendorResponse {
                access: member,
                vendor,
            }),
        ));
    };
    access::require_workspace_role(
        &mut tx,
        &member.workspace_id,
        &input.fields.owner_member_id,
        Role::Operator,
    )
    .await?;
    let mut draft = Draft {
        name: String::new(),
        service: String::new(),
        owner_member_id: String::new(),
        data_shared: DataShared::None,
        processing_role: ProcessingRole::None,
        country: String::new(),
        contract_reference: None,
        contract_signed_on: None,
        dpa_reference: None,
        dpa_signed_on: None,
        status: VendorStatus::Proposed,
        tier: None,
        tier_answers: None,
        tier_assessed_on: None,
        last_reviewed_on: None,
        next_review_on: None,
        approved_by_member_id: None,
        approved_on: None,
        approval_conditions: None,
        dpa_exemption_reason: None,
        ended_on: None,
        data_disposition: None,
        disposition_confirmation: None,
        legal_entity: None,
        website: None,
        trust_page_url: None,
        security_page_url: None,
        dpa_url: None,
        subprocessors_url: None,
    };
    input.fields.apply(&mut draft);
    let draft = draft.settle(None, today(&mut tx).await?)?;
    insert_revision(
        &mut tx,
        &member,
        id,
        1,
        VendorChange::Created,
        &draft,
        &input.binding.request_id,
        &digest,
    )
    .await?;
    let vendor = at_revision(&mut tx, &member, id, Some(1), due).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(VendorResponse {
            access: member,
            vendor,
        }),
    ))
}

#[allow(clippy::too_many_arguments)]
async fn insert_revision(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    revision: i32,
    change: VendorChange,
    draft: &Draft,
    request_id: &str,
    digest: &[u8; 32],
) -> Result<(), ApiFailure> {
    sqlx::query(&format!(
        "INSERT INTO vendor_revisions (workspace_id,vendor_id,revision,change,{DRAFT_COLUMNS},
             revised_by_member_id,request_id,request_digest)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,
                 $23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,$34,$35,$36)"
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(revision)
    .bind(change)
    .bind(&draft.name)
    .bind(&draft.service)
    .bind(&draft.owner_member_id)
    .bind(draft.data_shared)
    .bind(draft.processing_role)
    .bind(&draft.country)
    .bind(&draft.contract_reference)
    .bind(draft.contract_signed_on)
    .bind(&draft.dpa_reference)
    .bind(draft.dpa_signed_on)
    .bind(draft.status)
    .bind(draft.tier)
    .bind(draft.tier_answers.as_ref().map(sqlx::types::Json))
    .bind(draft.tier_assessed_on)
    .bind(draft.last_reviewed_on)
    .bind(draft.next_review_on)
    .bind(&draft.approved_by_member_id)
    .bind(draft.approved_on)
    .bind(&draft.approval_conditions)
    .bind(&draft.dpa_exemption_reason)
    .bind(draft.ended_on)
    .bind(draft.data_disposition)
    .bind(&draft.disposition_confirmation)
    .bind(&draft.legal_entity)
    .bind(&draft.website)
    .bind(&draft.trust_page_url)
    .bind(&draft.security_page_url)
    .bind(&draft.dpa_url)
    .bind(&draft.subprocessors_url)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(digest.as_slice())
    .execute(connection)
    .await
    .map_err(access::unavailable)?;
    Ok(())
}

/// A revision write after authorization: either the replay of an identical earlier request, or
/// the locked current revision to change.
enum Revise {
    Replayed(i32),
    Current(Box<Draft>, i32),
}

/// Locks the vendor, replays an identical request, and refuses a stale expected revision.
async fn begin_revision(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    binding: &VendorRevisionBinding,
    digest: &[u8; 32],
) -> Result<Revise, ApiFailure> {
    binding.binding.bind(member)?;
    if binding.expected_revision < 1 {
        return Err(invalid());
    }
    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM vendors WHERE (workspace_id,id)=($1,$2) FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(access::unavailable)?
    .ok_or_else(not_found)?;
    let saved = sqlx::query_as::<_, (i32, Vec<u8>)>(
        "SELECT revision,request_digest FROM vendor_revisions
         WHERE (workspace_id,vendor_id,revised_by_member_id,request_id)=($1,$2,$3,$4)",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(&binding.binding.request_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(access::unavailable)?;
    if let Some((revision, saved)) = saved {
        if saved != digest || revision - 1 != binding.expected_revision {
            return Err(api_error(StatusCode::CONFLICT, "request_id_reused"));
        }
        return Ok(Revise::Replayed(revision));
    }
    let revision = sqlx::query_scalar::<_, i32>(
        "SELECT revision FROM vendor_current WHERE (workspace_id,vendor_id)=($1,$2)",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_one(&mut *connection)
    .await
    .map_err(access::unavailable)?;
    if revision != binding.expected_revision {
        return Err(api_error(StatusCode::CONFLICT, "revision_changed"));
    }
    let draft = sqlx::query_as::<_, Draft>(&format!(
        "SELECT {DRAFT_COLUMNS} FROM vendor_revisions WHERE (workspace_id,vendor_id,revision)=($1,$2,$3)"
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(revision)
    .fetch_one(&mut *connection)
    .await
    .map_err(access::unavailable)?;
    Ok(Revise::Current(Box::new(draft), revision))
}

/// One vendor change as requested: the revision it was made against and its replay digest.
struct Change<'a> {
    binding: &'a VendorRevisionBinding,
    digest: [u8; 32],
    kind: VendorChange,
}

/// Runs one vendor change for an authorized operator: replay, stale check, the change itself,
/// the rules, and the new revision, in one transaction.
async fn revise(
    (mut tx, member): (Transaction<'static, Postgres>, Member),
    window: Option<Extension<DueSoonWindow>>,
    id: &str,
    change: Change<'_>,
    apply: impl FnOnce(Draft, NaiveDate, &Member) -> Result<Draft, ApiFailure>,
) -> Result<(StatusCode, Json<VendorResponse>), ApiFailure> {
    let id = positive_id(id)?;
    let due = due_soon_days(window);
    let (status, revision) =
        match begin_revision(&mut tx, &member, id, change.binding, &change.digest).await? {
            Revise::Replayed(revision) => (StatusCode::OK, revision),
            Revise::Current(draft, current) => {
                let today = today(&mut tx).await?;
                let before = (*draft).clone();
                let next = apply(*draft, today, &member)?.settle(Some(&before), today)?;
                access::require_workspace_role(
                    &mut tx,
                    &member.workspace_id,
                    &next.owner_member_id,
                    Role::Operator,
                )
                .await?;
                let revision = current
                    .checked_add(1)
                    .ok_or_else(|| api_error(StatusCode::CONFLICT, "revision_limit_reached"))?;
                insert_revision(
                    &mut tx,
                    &member,
                    id,
                    revision,
                    change.kind,
                    &next,
                    &change.binding.binding.request_id,
                    &change.digest,
                )
                .await?;
                (StatusCode::CREATED, revision)
            }
        };
    let vendor = at_revision(&mut tx, &member, id, Some(revision), due).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok((
        status,
        Json(VendorResponse {
            access: member,
            vendor,
        }),
    ))
}

/// The operator allowed to change vendors, refused before the request body is examined.
async fn writer(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(Transaction<'static, Postgres>, Member), ApiFailure> {
    let (tx, member, _) = vendor_member(state, headers).await?;
    Ok((tx, member))
}

/// Today's date in UTC on the database clock.
pub(crate) async fn today(connection: &mut PgConnection) -> Result<NaiveDate, ApiFailure> {
    sqlx::query_scalar(&format!("SELECT {TODAY_UTC}"))
        .fetch_one(connection)
        .await
        .map_err(access::unavailable)
}

#[utoipa::path(
    post, path = "/api/vendors/{id}/revisions", operation_id = "editVendor",
    params(("id" = String, Path, description = "Vendor ID")), request_body = EditVendor,
    responses(
        (status = 200, description = "Original revision for the exact request", body = VendorResponse),
        (status = 201, description = "Vendor details revised", body = VendorResponse),
        (status = 400, description = "Invalid fields, or personal data shared by an approved or in-use vendor without a data processing agreement reference or recorded reason (dpa_reference_required)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vendor or owner unavailable in this workspace", body = ApiError),
        (status = 409, description = "Expected revision is stale, the vendor has ended, or the request ID belongs to a different change", body = ApiError),
        (status = 500, description = "The revision could not be stored", body = ApiError)
    )
)]
pub async fn edit(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<EditVendor>, JsonRejection>,
) -> Result<(StatusCode, Json<VendorResponse>), ApiFailure> {
    let writer = writer(&state, &headers).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    input.fields.normalize()?;
    input.dpa_exemption_reason = optional_text(input.dpa_exemption_reason.as_deref(), TEXT_MAX)?;
    let digest = request_digest("edit", &input)?;
    let fields = &input.fields;
    let reason = &input.dpa_exemption_reason;
    revise(
        writer,
        window,
        &id,
        Change {
            binding: &input.revision,
            digest,
            kind: VendorChange::Edited,
        },
        |mut draft, _, _| {
            draft.require_open()?;
            fields.apply(&mut draft);
            draft.dpa_exemption_reason.clone_from(reason);
            Ok(draft)
        },
    )
    .await
}

#[utoipa::path(
    post, path = "/api/vendors/{id}/tier", operation_id = "answerVendorTierQuestions",
    params(("id" = String, Path, description = "Vendor ID")), request_body = AnswerTierQuestions,
    responses(
        (status = 200, description = "Original revision for the exact request", body = VendorResponse),
        (status = 201, description = "Tier and next review date set by the documented rule", body = VendorResponse),
        (status = 400, description = "An answer is missing, unknown or extra", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vendor unavailable in this workspace", body = ApiError),
        (status = 409, description = "Expected revision is stale, the vendor has ended, or the request ID belongs to a different change", body = ApiError),
        (status = 500, description = "The revision could not be stored", body = ApiError)
    )
)]
pub async fn answer_tier(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AnswerTierQuestions>, JsonRejection>,
) -> Result<(StatusCode, Json<VendorResponse>), ApiFailure> {
    let writer = writer(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let digest = request_digest("tier", &input)?;
    let answers = &input.answers;
    revise(
        writer,
        window,
        &id,
        Change {
            binding: &input.revision,
            digest,
            kind: VendorChange::Tiered,
        },
        |mut draft, today, _| {
            draft.require_open()?;
            let tier = tiering::rule()?
                .tier(draft.data_shared, answers)
                .ok_or_else(invalid)?;
            draft.tier = Some(tier);
            draft.tier_answers = Some(answers.clone());
            draft.tier_assessed_on = Some(today);
            Ok(draft)
        },
    )
    .await
}

#[utoipa::path(
    post, path = "/api/vendors/{id}/approval", operation_id = "approveVendor",
    params(("id" = String, Path, description = "Vendor ID")), request_body = ApproveVendor,
    responses(
        (status = 200, description = "Original revision for the exact request", body = VendorResponse),
        (status = 201, description = "Approval recorded with the approver, date and conditions", body = VendorResponse),
        (status = 400, description = "Invalid fields, or personal data shared without a data processing agreement reference or recorded reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vendor unavailable in this workspace", body = ApiError),
        (status = 409, description = "Expected revision is stale, the vendor is not proposed, or the request ID belongs to a different change", body = ApiError),
        (status = 500, description = "The revision could not be stored", body = ApiError)
    )
)]
pub async fn approve(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ApproveVendor>, JsonRejection>,
) -> Result<(StatusCode, Json<VendorResponse>), ApiFailure> {
    let writer = writer(&state, &headers).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    input.conditions = optional_text(input.conditions.as_deref(), TEXT_MAX)?;
    input.dpa_exemption_reason = optional_text(input.dpa_exemption_reason.as_deref(), TEXT_MAX)?;
    if !valid_date(Some(input.approved_on)) {
        return Err(invalid());
    }
    let digest = request_digest("approve", &input)?;
    revise(
        writer,
        window,
        &id,
        Change {
            binding: &input.revision,
            digest,
            kind: VendorChange::Approved,
        },
        |mut draft, _, member| {
            if draft.status != VendorStatus::Proposed {
                return Err(api_error(StatusCode::CONFLICT, "vendor_not_proposed"));
            }
            draft.status = VendorStatus::Approved;
            draft.approved_by_member_id = Some(member.member_id.clone());
            draft.approved_on = Some(input.approved_on);
            draft.approval_conditions.clone_from(&input.conditions);
            draft
                .dpa_exemption_reason
                .clone_from(&input.dpa_exemption_reason);
            Ok(draft)
        },
    )
    .await
}

#[utoipa::path(
    post, path = "/api/vendors/{id}/use", operation_id = "startVendorUse",
    params(("id" = String, Path, description = "Vendor ID")), request_body = StartVendorUse,
    responses(
        (status = 200, description = "Original revision for the exact request", body = VendorResponse),
        (status = 201, description = "Vendor marked in use", body = VendorResponse),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vendor unavailable in this workspace", body = ApiError),
        (status = 409, description = "Expected revision is stale, the vendor is not approved, or the request ID belongs to a different change", body = ApiError),
        (status = 500, description = "The revision could not be stored", body = ApiError)
    )
)]
pub async fn start_use(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<StartVendorUse>, JsonRejection>,
) -> Result<(StatusCode, Json<VendorResponse>), ApiFailure> {
    let writer = writer(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let digest = request_digest("use", &input)?;
    revise(
        writer,
        window,
        &id,
        Change {
            binding: &input.revision,
            digest,
            kind: VendorChange::InUse,
        },
        |mut draft, _, _| {
            if draft.status != VendorStatus::Approved {
                return Err(api_error(StatusCode::CONFLICT, "approval_required"));
            }
            draft.status = VendorStatus::InUse;
            Ok(draft)
        },
    )
    .await
}

#[utoipa::path(
    post, path = "/api/vendors/{id}/offboarding", operation_id = "offboardVendor",
    params(("id" = String, Path, description = "Vendor ID")), request_body = OffboardVendor,
    responses(
        (status = 200, description = "Original revision for the exact request", body = VendorResponse),
        (status = 201, description = "Vendor ended with its data return or deletion confirmation; its history stays", body = VendorResponse),
        (status = 400, description = "Invalid fields", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vendor unavailable in this workspace", body = ApiError),
        (status = 409, description = "Expected revision is stale, the vendor has already ended, or the request ID belongs to a different change", body = ApiError),
        (status = 500, description = "The revision could not be stored", body = ApiError)
    )
)]
pub async fn offboard(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<OffboardVendor>, JsonRejection>,
) -> Result<(StatusCode, Json<VendorResponse>), ApiFailure> {
    let writer = writer(&state, &headers).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    input.confirmation = text(&input.confirmation, TEXT_MAX)?;
    if !valid_date(Some(input.ended_on)) {
        return Err(invalid());
    }
    let digest = request_digest("offboard", &input)?;
    revise(
        writer,
        window,
        &id,
        Change {
            binding: &input.revision,
            digest,
            kind: VendorChange::Ended,
        },
        |mut draft, _, _| {
            draft.require_open()?;
            draft.status = VendorStatus::Ended;
            draft.ended_on = Some(input.ended_on);
            draft.data_disposition = Some(input.data_disposition);
            draft
                .disposition_confirmation
                .clone_from(&Some(input.confirmation.clone()));
            Ok(draft)
        },
    )
    .await
}
