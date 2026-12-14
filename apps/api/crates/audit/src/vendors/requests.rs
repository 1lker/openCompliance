use std::collections::{BTreeMap, BTreeSet};

use axum::Extension;
use chrono::{Datelike, NaiveDate};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

use super::{
    DataDisposition, DataShared, Draft, ProcessingRole, Tier, VendorSort, VendorStatus, VendorView,
    catalog,
};
use crate::{
    AppError, ErrorCode,
    access::Member,
    config::DueSoonWindow,
    errors::{self, invalid, not_found},
    limits::{TEXT_MAX, TITLE_MAX},
    valid_id,
    validation::{optional_text, text},
};

/// The tier filter value for vendors whose tier questions have not been answered yet.
const NO_TIER: &str = "none";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListQuery {
    pub(super) before: Option<String>,
    pub(super) search: Option<String>,
    #[serde(default)]
    pub(super) view: VendorView,
    pub(super) catalog_vendor_id: Option<String>,
    pub(super) status: Option<String>,
    pub(super) tier: Option<String>,
    pub(super) owner: Option<String>,
    pub(super) sort: Option<VendorSort>,
    pub(super) page: Option<String>,
}

/// Comma-separated values of a list filter; an absent or empty filter matches everything.
fn filter_values(raw: Option<&str>) -> Result<Option<Vec<&str>>, AppError> {
    let Some(raw) = raw.filter(|raw| !raw.is_empty()) else {
        return Ok(None);
    };
    let values: BTreeSet<&str> = raw.split(',').collect();
    if values.contains("") {
        return Err(invalid());
    }
    Ok(Some(values.into_iter().collect()))
}

pub(super) struct ListFilters {
    pub(super) statuses: Option<Vec<&'static str>>,
    pub(super) tiers: Option<Vec<&'static str>>,
    pub(super) no_tier: bool,
    pub(super) owners: Option<Vec<String>>,
}

impl ListFilters {
    pub(super) fn parse(query: &ListQuery) -> Result<Self, AppError> {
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
    pub(super) name: String,
    /// The service provided, up to 2,000 characters after trimming.
    pub(super) service: String,
    pub(super) owner_member_id: String,
    pub(super) data_shared: DataShared,
    pub(super) processing_role: ProcessingRole,
    /// Country where the vendor processes data, up to 160 characters.
    pub(super) country: String,
    #[serde(default)]
    pub(super) contract_reference: Option<String>,
    #[serde(default)]
    pub(super) contract_signed_on: Option<NaiveDate>,
    /// Data processing agreement reference.
    #[serde(default)]
    pub(super) dpa_reference: Option<String>,
    #[serde(default)]
    pub(super) dpa_signed_on: Option<NaiveDate>,
    /// The legal entity the organisation contracts with, up to 160 characters.
    #[serde(default)]
    pub(super) legal_entity: Option<String>,
    /// Each link is an https URL with a host and no credentials, up to 2,000 characters.
    #[serde(default)]
    pub(super) website: Option<String>,
    #[serde(default)]
    pub(super) trust_page_url: Option<String>,
    #[serde(default)]
    pub(super) security_page_url: Option<String>,
    /// Where the vendor publishes its data processing agreement.
    #[serde(default)]
    pub(super) dpa_url: Option<String>,
    #[serde(default)]
    pub(super) subprocessors_url: Option<String>,
}

impl VendorFields {
    pub(super) fn normalize(&mut self) -> Result<(), AppError> {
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

    pub(super) fn apply(&self, draft: &mut Draft) {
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
    pub(super) workspace_id: String,
    pub(super) member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub(super) request_id: String,
}

impl VendorWriteBinding {
    pub(super) fn bind(&self, member: &Member) -> Result<(), AppError> {
        if self.workspace_id != member.workspace_id {
            return Err(not_found());
        }
        if self.member_id != member.member_id {
            return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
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
    pub(super) binding: VendorWriteBinding,
    #[serde(flatten)]
    pub(super) fields: VendorFields,
    /// The starter catalog vendor ID this record was created from, if any.
    #[serde(default)]
    pub(super) catalog_vendor_id: Option<String>,
}

/// Every vendor change names the revision it was made against.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VendorRevisionBinding {
    pub(super) expected_revision: i32,
    #[serde(flatten)]
    pub(super) binding: VendorWriteBinding,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EditVendor {
    #[serde(flatten)]
    pub(super) revision: VendorRevisionBinding,
    #[serde(flatten)]
    pub(super) fields: VendorFields,
    /// Why the vendor receives personal data without a data processing agreement, up to 2,000
    /// characters. Replaces the recorded reason. An approved or in-use vendor that shares personal
    /// data needs either this, a data processing agreement reference, or a link to one.
    #[serde(default)]
    pub(super) dpa_exemption_reason: Option<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AnswerTierQuestions {
    #[serde(flatten)]
    pub(super) revision: VendorRevisionBinding,
    /// One option ID for every tier question, by question ID.
    pub(super) answers: BTreeMap<String, String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApproveVendor {
    #[serde(flatten)]
    pub(super) revision: VendorRevisionBinding,
    pub(super) approved_on: NaiveDate,
    /// Conditions of the approval, up to 2,000 characters.
    #[serde(default)]
    pub(super) conditions: Option<String>,
    /// Required when the vendor receives personal data and has no data processing agreement reference or link.
    #[serde(default)]
    pub(super) dpa_exemption_reason: Option<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StartVendorUse {
    #[serde(flatten)]
    pub(super) revision: VendorRevisionBinding,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OffboardVendor {
    #[serde(flatten)]
    pub(super) revision: VendorRevisionBinding,
    pub(super) ended_on: NaiveDate,
    pub(super) data_disposition: DataDisposition,
    /// How the return or deletion of data was confirmed, up to 2,000 characters.
    pub(super) confirmation: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChangeVendorOwner {
    #[serde(flatten)]
    pub(super) revision: VendorRevisionBinding,
    pub(super) owner_member_id: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReopenVendor {
    #[serde(flatten)]
    pub(super) revision: VendorRevisionBinding,
    /// Why the ended vendor is being reopened, up to 2,000 characters.
    pub(super) reason: String,
}

pub(super) fn optional_catalog_vendor_id(value: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(trimmed) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let normalized = trimmed.to_ascii_lowercase();
    if !catalog::valid_slug(&normalized) {
        return Err(invalid());
    }
    Ok(Some(normalized))
}

pub(super) fn valid_date(date: Option<NaiveDate>) -> bool {
    date.is_none_or(|date| (1..=9999).contains(&date.year()))
}

pub(super) fn request_digest(action: &str, request: &impl Serialize) -> Result<[u8; 32], AppError> {
    let bytes = serde_json::to_vec(request).map_err(|_| invalid())?;
    let mut hasher = Sha256::new();
    hasher.update(action.as_bytes());
    hasher.update([0]);
    hasher.update(bytes);
    Ok(hasher.finalize().into())
}

pub(super) fn due_soon_days(window: Option<Extension<DueSoonWindow>>) -> Option<i32> {
    window.map(|Extension(window)| i32::from(window.days()))
}
