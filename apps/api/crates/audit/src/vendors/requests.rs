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
    control_register::program_risks::{RISK_SCORE_RANGE, RiskLevel, RiskTreatmentStrategy},
    errors::{self, invalid, not_found},
    limits::{TEXT_MAX, TITLE_MAX, VENDOR_CONTACTS_MAX, VENDOR_PHONE_MAX},
    valid_id,
    validation::{optional_text, single_line_text, text, valid_email},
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

/// Supply an email address, a phone number, or both.
#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct VendorContactInput {
    #[schema(max_length = 160)]
    name: String,
    #[schema(max_length = 160)]
    role: Option<String>,
    #[schema(max_length = 254)]
    email: Option<String>,
    #[schema(max_length = 40)]
    phone: Option<String>,
    #[serde(default)]
    primary: bool,
}

impl VendorContactInput {
    fn normalize(&mut self) -> Result<(), AppError> {
        self.name = single_line_text(&self.name, TITLE_MAX).ok_or_else(invalid)?;
        for field in [&mut self.role, &mut self.email, &mut self.phone] {
            if field.as_ref().is_some_and(|s| s.trim().is_empty()) {
                *field = None;
            }
        }
        if let Some(role) = &mut self.role {
            *role = single_line_text(role, TITLE_MAX).ok_or_else(invalid)?;
        }
        if let Some(email) = &mut self.email {
            *email = valid_email(email).ok_or_else(invalid)?;
        }
        if let Some(phone) = &mut self.phone {
            *phone = single_line_text(phone, VENDOR_PHONE_MAX).ok_or_else(invalid)?;
            let number = phone.strip_prefix('+').unwrap_or(phone);
            if !number
                .bytes()
                .all(|b| b.is_ascii_digit() || b" ()-.".contains(&b))
                || number.bytes().filter(u8::is_ascii_digit).count() < 3
            {
                return Err(invalid());
            }
        } else if self.email.is_none() {
            return Err(invalid());
        }
        Ok(())
    }
}

// Keep omitted values distinct from explicit clears in replay digests.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(d).map(Some)
}

/// A likelihood and an impact score from 1 to 5.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct RiskScores {
    #[schema(minimum = 1, maximum = 5)]
    pub(super) likelihood: i16,
    #[schema(minimum = 1, maximum = 5)]
    pub(super) impact: i16,
}

impl RiskScores {
    /// The higher band of the two scores.
    pub(super) fn band(self) -> RiskLevel {
        let (likelihood, impact) = (
            RiskLevel::of_score(self.likelihood),
            RiskLevel::of_score(self.impact),
        );
        if (likelihood as u8) > (impact as u8) {
            likelihood
        } else {
            impact
        }
    }

    pub(super) fn product(self) -> i16 {
        self.likelihood * self.impact
    }

    /// The pair a rating made before scores existed stands for.
    fn of_level(level: RiskLevel) -> Self {
        Self {
            likelihood: level.score(),
            impact: level.score(),
        }
    }

    fn valid(self) -> bool {
        RISK_SCORE_RANGE.contains(&self.likelihood) && RISK_SCORE_RANGE.contains(&self.impact)
    }
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct VendorRiskInput {
    /// Before controls. Omit to preserve or send null to clear. A level sent without
    /// `inherentScores` records the scores 1, 3 or 5 for both likelihood and impact.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<RiskLevel>)]
    inherent: Option<Option<RiskLevel>>,
    /// After controls. Requires an inherent level at least as high.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<RiskLevel>)]
    residual: Option<Option<RiskLevel>>,
    /// Inherent likelihood and impact. Sets `inherent` to the higher band of the two scores
    /// (1-2 low, 3 medium, 4-5 high). Omit to preserve or send null to clear.
    #[serde(
        default,
        rename = "inherentScores",
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<RiskScores>)]
    inherent_scores: Option<Option<RiskScores>>,
    /// Residual likelihood and impact, banded like `inherentScores`. Their product may not exceed
    /// the inherent product.
    #[serde(
        default,
        rename = "residualScores",
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<RiskScores>)]
    residual_scores: Option<Option<RiskScores>>,
    /// How the vendor risk is treated. Requires an inherent assessment. Omit to preserve or send
    /// null to clear.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<RiskTreatmentStrategy>)]
    treatment: Option<Option<RiskTreatmentStrategy>>,
}

impl VendorRiskInput {
    /// Refuses a score outside 1-5 and a level that disagrees with the scores sent with it.
    fn normalize(&self) -> Result<(), AppError> {
        for (level, scores) in [
            (self.inherent, self.inherent_scores),
            (self.residual, self.residual_scores),
        ] {
            if let Some(Some(scores)) = scores
                && (!scores.valid() || level.is_some_and(|level| level != Some(scores.band())))
            {
                return Err(invalid());
            }
            if matches!(
                (level, scores),
                (Some(Some(_)), Some(None)) | (Some(None), Some(Some(_)))
            ) {
                return Err(invalid());
            }
        }
        Ok(())
    }

    fn apply(&self, draft: &mut Draft) {
        if let Some(level) = self.inherent {
            draft.inherent_risk = level;
            draft.set_inherent_scores(level.map(RiskScores::of_level));
        }
        if let Some(scores) = self.inherent_scores {
            draft.inherent_risk = scores.map(RiskScores::band);
            draft.set_inherent_scores(scores);
        }
        if let Some(level) = self.residual {
            draft.residual_risk = level;
            draft.set_residual_scores(level.map(RiskScores::of_level));
        }
        if let Some(scores) = self.residual_scores {
            draft.residual_risk = scores.map(RiskScores::band);
            draft.set_residual_scores(scores);
        }
        if let Some(treatment) = self.treatment {
            draft.risk_treatment = treatment;
        }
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
    /// Replace all contacts, at most one primary. Omit to preserve, send [] to clear.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(max_items = 50)]
    contacts: Option<Vec<VendorContactInput>>,
    /// Operator assessment, independent of the computed tier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    risk: Option<VendorRiskInput>,
}

impl VendorFields {
    pub(super) fn normalize(&mut self) -> Result<(), AppError> {
        if let Some(risk) = &self.risk {
            risk.normalize()?;
        }
        if let Some(contacts) = &mut self.contacts {
            if contacts.len() > VENDOR_CONTACTS_MAX
                || contacts.iter().filter(|c| c.primary).count() > 1
            {
                return Err(invalid());
            }
            for contact in contacts {
                contact.normalize()?;
            }
        }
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

    pub(super) fn proposed(&self) -> Draft {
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
            contact_ids: Vec::new(),
            contacts: None,
            inherent_risk: None,
            residual_risk: None,
            inherent_likelihood: None,
            inherent_impact: None,
            residual_likelihood: None,
            residual_impact: None,
            risk_treatment: None,
        };
        self.apply(&mut draft);
        draft
    }

    pub(super) fn apply(&self, draft: &mut Draft) {
        draft.contacts.clone_from(&self.contacts);
        if let Some(risk) = &self.risk {
            risk.apply(draft);
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn edit(extra: Value) -> EditVendor {
        let mut body = json!({
            "workspaceId":"example", "memberId":"operator", "requestId":"edit", "expectedRevision":1,
            "name":"Example", "service":"Hosting", "country":"Canada", "ownerMemberId":"operator",
            "dataShared":"none", "processingRole":"none"
        });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        serde_json::from_value(body).unwrap()
    }

    #[test]
    fn contacts_and_levels_survive_unrelated_edits_and_can_be_cleared_independently() {
        let input = json!({
            "contacts":[
                {"name":" Alex ", "role":" Support ", "email":" alex@example.invalid ", "phone":" ", "primary":true},
                {"name":"Sam", "phone":" +1 (202) 555-0100 ", "role":" ", "email":""}
            ],
            "risk":{"inherent":"high","residual":"low"}
        });
        let mut fields = edit(input).fields;
        fields.normalize().unwrap();
        let original = fields.proposed();
        let mut next = original.clone();
        next.contact_ids = vec![1, 2];
        edit(json!({})).fields.apply(&mut next);
        assert_eq!(next.contact_ids, [1, 2]);
        assert!(next.contacts.is_none());
        assert_eq!(
            serde_json::to_value(&original.contacts).unwrap(),
            json!([
                {"name":"Alex","role":"Support","email":"alex@example.invalid","phone":null,"primary":true},
                {"name":"Sam","role":null,"email":null,"phone":"+1 (202) 555-0100","primary":false}
            ])
        );
        assert_eq!(next.inherent_risk, Some(RiskLevel::High));
        assert_eq!(next.residual_risk, Some(RiskLevel::Low));

        edit(json!({"contacts":[], "risk":{"residual":null}}))
            .fields
            .apply(&mut next);
        assert!(next.contacts.unwrap().is_empty());
        assert_eq!(next.inherent_risk, Some(RiskLevel::High));
        assert_eq!(next.residual_risk, None);
        assert_eq!(original.contacts.unwrap().len(), 2);
        assert_eq!(original.residual_risk, Some(RiskLevel::Low));
    }

    #[test]
    fn omitted_fields_leave_the_legacy_request_unchanged_but_clears_affect_replay() {
        let legacy = edit(json!({}));
        let body = serde_json::to_value(&legacy).unwrap();
        let digest = request_digest("edit", &legacy).unwrap();
        assert!(body.get("contacts").is_none() && body.get("risk").is_none());
        for clear in [
            json!({"contacts":[]}),
            json!({"risk":{"inherent":null}}),
            json!({"risk":{"residual":null}}),
        ] {
            assert_ne!(digest, request_digest("edit", &edit(clear)).unwrap());
        }
    }

    #[test]
    fn scores_set_their_band_and_a_band_alone_takes_its_scores() {
        let mut fields = edit(json!({"risk":{
            "inherentScores":{"likelihood":2,"impact":4},
            "residualScores":{"likelihood":1,"impact":3},
            "treatment":"mitigate"
        }}))
        .fields;
        fields.normalize().unwrap();
        let draft = fields.proposed();
        assert_eq!(draft.inherent_risk, Some(RiskLevel::High));
        assert_eq!(
            (draft.inherent_likelihood, draft.inherent_impact),
            (Some(2), Some(4))
        );
        assert_eq!(draft.residual_risk, Some(RiskLevel::Medium));
        assert_eq!(draft.risk_treatment, Some(RiskTreatmentStrategy::Mitigate));
        let today = NaiveDate::from_ymd_opt(2026, 12, 16).unwrap();
        assert!(draft.clone().settle(None, today).is_ok());

        let mut next = draft.clone();
        edit(json!({"risk":{"inherent":"medium"}}))
            .fields
            .apply(&mut next);
        assert_eq!(
            (next.inherent_likelihood, next.inherent_impact),
            (Some(3), Some(3))
        );
        assert_eq!(next.residual_likelihood, Some(1));
        edit(json!({"risk":{"residualScores":null}}))
            .fields
            .apply(&mut next);
        assert_eq!((next.residual_risk, next.residual_likelihood), (None, None));
        assert_eq!(next.risk_treatment, Some(RiskTreatmentStrategy::Mitigate));
    }

    #[test]
    fn refuses_scores_off_the_scale_or_against_their_band() {
        for risk in [
            json!({"inherentScores":{"likelihood":0,"impact":3}}),
            json!({"inherentScores":{"likelihood":3,"impact":6}}),
            json!({"inherent":"low","inherentScores":{"likelihood":3,"impact":3}}),
            json!({"inherent":null,"inherentScores":{"likelihood":3,"impact":3}}),
            json!({"residual":"high","residualScores":null}),
        ] {
            let mut fields = edit(json!({ "risk": risk })).fields;
            assert!(fields.normalize().is_err(), "{risk}");
        }
        assert!(serde_json::from_value::<RiskScores>(json!({"likelihood":3})).is_err());
    }

    #[test]
    fn residual_product_and_treatment_need_an_inherent_assessment_above_them() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 16).unwrap();
        for risk in [
            // Residual low band, but 2 x 2 exceeds the inherent 3 x 1.
            json!({"inherentScores":{"likelihood":3,"impact":1},"residualScores":{"likelihood":2,"impact":2}}),
            json!({"treatment":"accept"}),
        ] {
            let mut fields = edit(json!({ "risk": risk })).fields;
            fields.normalize().unwrap();
            assert!(fields.proposed().settle(None, today).is_err(), "{risk}");
        }
    }

    #[test]
    fn create_defaults_to_unassessed_and_rejects_numeric_risk() {
        let mut body = json!({
            "workspaceId":"example", "memberId":"operator", "requestId":"create",
            "name":"Example", "service":"Hosting", "country":"Canada", "ownerMemberId":"operator",
            "dataShared":"none", "processingRole":"none"
        });
        let draft = serde_json::from_value::<CreateVendor>(body.clone())
            .unwrap()
            .fields
            .proposed();
        assert!(draft.contacts.is_none());
        assert_eq!(draft.inherent_risk, None);
        assert_eq!(draft.residual_risk, None);
        body["risk"] = json!({"inherent":50});
        assert!(serde_json::from_value::<CreateVendor>(body).is_err());
    }

    #[test]
    fn refuses_invalid_contacts() {
        let primary = json!({"name":"Alex","email":"alex@example.invalid","primary":true});
        for extra in [
            json!({"contacts":[{"name":" ", "phone":"123"}]}),
            json!({"contacts":[{"name":"Alex"}]}),
            json!({"contacts":[{"name":"Alex","email":"bad address"}]}),
            json!({"contacts":[{"name":"Alex","phone":"call me"}]}),
            json!({"contacts":[{"name":"Alex","phone":"123","role":"a\nb"}]}),
            json!({"contacts":[primary, {"name":"Sam","phone":"123","primary":true}]}),
            json!({"contacts":vec![json!({"name":"Sam","phone":"123"});51]}),
            json!({"contacts":[{"name":"Alex","email":" ","phone":""}]}),
        ] {
            assert!(edit(extra).fields.normalize().is_err());
        }
    }
}
