//! What a vendor carries for the register: its ICT contracts and who it is as a provider. Both are
//! sections of the vendor, as are its `subcontractors`. A fact nobody knows yet stays empty and is named as missing.

use std::collections::{BTreeMap, BTreeSet};

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::super::{
    sections::{self, ReplaceVendorSection, Saved, Section, VendorSection},
    today,
    transfers::DESTINATIONS,
    valid_date,
};
use super::{
    functions::{self, DiscontinuationImpact, FUNCTIONS_MAX},
    group::{self, UNITS_MAX},
    subcontractors,
};
use crate::{
    ApiError, AppError, AppState, access::Member, errors::invalid, limits::TITLE_MAX,
    validation::single_line_text,
};

/// The European Union. `DESTINATIONS` leaves it out, and the rest of the Economic Area.
const EU: &str = "AT BE BG CY CZ DE DK EE ES FI FR GR HR HU IE IT LT LU LV MT NL PL PT RO SE SI SK";
const EEA_BESIDE_EU: &str = "IS LI NO";
/// The longest notice a contract can state here: ten years in days.
const NOTICE_DAYS_MAX: i32 = 3_650;
/// The largest amount, in whole units of its currency, that a browser still counts exactly.
const MONEY_MAX: i64 = 9_000_000_000_000_000;
/// Contracts that one with a provider of the same group can rely on.
const LINKED_CONTRACTS_MAX: usize = 200;
/// Characters of a legal entity identifier (ISO 17442).
const LEI_LENGTH: usize = 20;

/// Every country the register can name, by its ISO 3166-1 alpha-2 code.
pub(super) fn countries() -> Vec<&'static str> {
    let mut codes: Vec<_> = DESTINATIONS
        .split_ascii_whitespace()
        .chain(EU.split_ascii_whitespace())
        .chain(EEA_BESIDE_EU.split_ascii_whitespace())
        .collect();
    codes.sort_unstable();
    codes
}

/// Whether an amount has a currency and fits.
pub(super) fn valid_money(currency: Option<&str>, amount: Option<i64>) -> bool {
    currency
        .is_none_or(|code| code.len() == 3 && code.bytes().all(|byte| byte.is_ascii_uppercase()))
        && amount.is_none_or(|amount| currency.is_some() && (0..=MONEY_MAX).contains(&amount))
}

pub(super) fn valid_country(code: &str) -> bool {
    [DESTINATIONS, EU, EEA_BESIDE_EU]
        .iter()
        .any(|list| lists(list, code))
}

fn lists(list: &str, code: &str) -> bool {
    list.split_ascii_whitespace().any(|known| known == code)
}

/// Unlike `skip_serializing`, this leaves the field in the API's description.
fn is_never_kept(_: &Option<String>) -> bool {
    true
}

pub(super) fn is_in_union(code: &str) -> bool {
    lists(EU, code)
}

/// Whether `code` has the form and the check digits of a legal entity identifier (ISO 17442).
pub(super) fn valid_lei(code: &str) -> bool {
    code.len() == LEI_LENGTH
        && code
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase())
        && code.chars().fold(0, |rest, character| {
            let value = character.to_digit(36).unwrap_or(0);
            (rest * if value > 9 { 100 } else { 10 } + value) % 97
        }) == 1
}

/// The kinds of arrangement of template B_02.01, column 0020.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IctArrangement {
    Standalone,
    Overarching,
    Subsequent,
}

/// The types of ICT services of Annex III.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, ToSchema)]
pub enum IctServiceType {
    S01,
    S02,
    S03,
    S04,
    S05,
    S06,
    S07,
    S08,
    S09,
    S10,
    S11,
    S12,
    S13,
    S14,
    S15,
    S16,
    S17,
    S18,
    S19,
}

/// Why a contract ended (template B_02.02, column 0090).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IctContractEnd {
    NotRenewed,
    ProviderBreach,
    Impediments,
    DataWeaknesses,
    AuthorityRequest,
    Other,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IctDataSensitivity {
    Low,
    Medium,
    High,
}

/// How much the function relies on the service (template B_02.02, column 0180).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IctReliance {
    NotSignificant,
    Low,
    Material,
    Full,
}

/// How hard another provider could take over (template B_07.01, column 0050).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IctSubstitutability {
    NotSubstitutable,
    HighlyComplex,
    MediumComplexity,
    Easy,
}

/// Why another provider could hardly or not take over (template B_07.01, column 0060).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IctSubstitutionBarrier {
    NoAlternatives,
    Migration,
    Both,
}

/// How hard it is to bring the service back in house (template B_07.01, column 0090).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IctReintegration {
    Easy,
    Difficult,
    HighlyComplex,
}

/// Whether other providers were identified (template B_07.01, column 0110).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IctAlternatives {
    Yes,
    No,
    NotAssessed,
}

/// The codes that identify a provider (template B_05.01, column 0020).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProviderCodeType {
    Lei,
    Euid,
    Crn,
    Vat,
    Pnr,
    Nin,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProviderPerson {
    Legal,
    Individual,
}

/// One contract with the vendor for ICT services.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VendorIctContract {
    /// The organisation's own reference, the same over time.
    pub(super) reference: String,
    pub(super) arrangement: IctArrangement,
    /// The reference of the contract this one belongs to, for a subsequent arrangement.
    pub(super) overarching_reference: Option<String>,
    #[schema(max_items = 19)]
    pub(super) services: Vec<IctServiceType>,
    pub(super) starts_on: Option<NaiveDate>,
    /// True when the contract states no end.
    pub(super) is_open_ended: bool,
    pub(super) ends_on: Option<NaiveDate>,
    pub(super) end_reason: Option<IctContractEnd>,
    /// ISO 4217 code.
    pub(super) currency: Option<String>,
    /// Cost of the past year, or its estimate, in whole units of the currency.
    pub(super) annual_cost: Option<i64>,
    /// The numbers of the functions its services support.
    #[serde(default)]
    #[schema(max_items = 200, required = true)]
    pub(super) functions: Vec<i32>,
    /// Whether the service supports a critical or important function; null while nobody said, and
    /// where the contract names its functions, which then answer it.
    pub(super) supports_critical: Option<bool>,
    /// Days of notice the organisation has to give.
    pub(super) notice_days: Option<i32>,
    /// Days of notice the provider has to give.
    pub(super) provider_notice_days: Option<i32>,
    /// ISO 3166-1 alpha-2 code, as every country here.
    pub(super) governing_law: Option<String>,
    #[schema(max_items = 249)]
    pub(super) service_countries: Vec<String>,
    pub(super) stores_data: Option<bool>,
    #[schema(max_items = 249)]
    pub(super) storage_countries: Vec<String>,
    /// Null while nobody said; countries of processing answer it too.
    pub(super) processes_data: Option<bool>,
    #[schema(max_items = 249)]
    pub(super) processing_countries: Vec<String>,
    pub(super) sensitivity: Option<IctDataSensitivity>,
    pub(super) reliance: Option<IctReliance>,
    pub(super) substitutability: Option<IctSubstitutability>,
    /// Only where the provider is not or hardly substitutable.
    pub(super) substitution_barrier: Option<IctSubstitutionBarrier>,
    /// Whether the organisation or somebody for it ever audited the provider.
    pub(super) is_audited: Option<bool>,
    pub(super) last_audit_on: Option<NaiveDate>,
    pub(super) has_exit_plan: Option<bool>,
    pub(super) reintegration: Option<IctReintegration>,
    /// The impact of discontinuing the service.
    pub(super) impact: Option<DiscontinuationImpact>,
    pub(super) alternatives: Option<IctAlternatives>,
    /// Who could take over, where alternatives were identified.
    pub(super) alternative_provider: Option<String>,
    /// Whether a critical or important function depends on subcontractors of the provider; null
    /// while nobody said. Those recorded for the contract answer it too.
    pub(super) has_subcontractors: Option<bool>,
    /// The company of the group that signed it, zero for the entity that keeps the register. Null
    /// while nobody said; a register without other companies does not ask.
    pub(super) signed_by: Option<i32>,
    /// The companies and branches that use its services, zero for the entity that keeps the
    /// register. Empty while nobody said; a register without any other does not ask.
    #[serde(default)]
    #[schema(max_items = 201, required = true)]
    pub(super) users: Vec<i32>,
    /// References of the contracts with others that a provider of the same group relies on.
    #[serde(default)]
    #[schema(max_items = 200, required = true)]
    pub(super) linked_contracts: Vec<String>,
    /// The reference it had until this save, so that its subcontractors follow. It is not kept.
    #[serde(default, skip_serializing_if = "is_never_kept")]
    #[schema(write_only)]
    pub(super) renamed_from: Option<String>,
}

/// Who the vendor is as an ICT provider. Its registered name is the vendor's legal entity.
#[derive(Clone, Debug, Default, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VendorIctProvider {
    pub(super) person: Option<ProviderPerson>,
    pub(super) code_type: Option<ProviderCodeType>,
    /// Never a passport or national number: revisions are kept, so nobody could erase it.
    pub(super) code: Option<String>,
    /// The registered name in Latin letters, where it is written in others.
    pub(super) latin_name: Option<String>,
    /// Where the head office is.
    pub(super) country: Option<String>,
    /// Whether another company is its ultimate parent; null while nobody said.
    pub(super) has_parent: Option<bool>,
    /// An LEI or a EUID, as the parent is a company.
    pub(super) parent_code_type: Option<ProviderCodeType>,
    pub(super) parent_code: Option<String>,
    /// The parent has a row of its own in the register, so it needs a name and a country, unless
    /// another record holds them.
    pub(super) parent_name: Option<String>,
    pub(super) parent_latin_name: Option<String>,
    pub(super) parent_country: Option<String>,
}

impl ProviderCodeType {
    /// Whether it identifies a company; the other codes are for individuals.
    pub(super) fn is_for_companies(self) -> bool {
        matches!(self, Self::Lei | Self::Euid)
    }

    /// Whether the code is a person's passport or national number, which is not kept.
    pub(super) fn is_personal(self) -> bool {
        matches!(self, Self::Pnr | Self::Nin)
    }
}

impl VendorIctProvider {
    pub(super) fn check(&mut self) -> Result<(), AppError> {
        code(self.code_type, &mut self.code)?;
        code(self.parent_code_type, &mut self.parent_code)?;
        for name in [
            &mut self.latin_name,
            &mut self.parent_name,
            &mut self.parent_latin_name,
        ] {
            optional_line(name)?;
        }
        let names_parent = self.parent_code.is_some()
            || self.parent_name.is_some()
            || self.parent_latin_name.is_some()
            || self.parent_country.is_some();
        if [&self.country, &self.parent_country]
            .into_iter()
            .flatten()
            .any(|code| !valid_country(code))
            || (self.has_parent != Some(true) && names_parent)
            || self
                .parent_code_type
                .is_some_and(|kind| !kind.is_for_companies())
        {
            return Err(invalid());
        }
        Ok(())
    }
}

pub(super) fn optional_line(value: &mut Option<String>) -> Result<(), AppError> {
    *value = match value.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(line) => Some(single_line_text(line, TITLE_MAX).ok_or_else(invalid)?),
    };
    Ok(())
}

fn code(kind: Option<ProviderCodeType>, value: &mut Option<String>) -> Result<(), AppError> {
    optional_line(value)?;
    let Some(value) = value else { return Ok(()) };
    if kind.is_none_or(ProviderCodeType::is_personal) {
        return Err(invalid());
    }
    if kind == Some(ProviderCodeType::Lei) {
        value.make_ascii_uppercase();
        if !valid_lei(value) {
            return Err(invalid());
        }
    }
    Ok(())
}

fn country_list(codes: &mut Vec<String>) -> Result<(), AppError> {
    codes.sort_unstable();
    codes.dedup();
    if codes.iter().all(|code| valid_country(code)) {
        Ok(())
    } else {
        Err(invalid())
    }
}

impl VendorIctContract {
    /// Whether the provider processes data. A contract saved before the question has countries only.
    pub(super) fn processes(&self) -> Option<bool> {
        self.processes_data
            .or_else(|| (!self.processing_countries.is_empty()).then_some(true))
    }

    /// Whether the official table asks why the provider is hard to substitute.
    pub(super) fn is_hard_to_substitute(&self) -> bool {
        matches!(
            self.substitutability,
            Some(IctSubstitutability::NotSubstitutable | IctSubstitutability::HighlyComplex)
        )
    }

    fn check(&mut self, today: NaiveDate) -> Result<(), AppError> {
        self.reference = single_line_text(&self.reference, TITLE_MAX).ok_or_else(invalid)?;
        optional_line(&mut self.overarching_reference)?;
        optional_line(&mut self.alternative_provider)?;
        self.services.sort_unstable();
        self.services.dedup();
        self.functions.sort_unstable();
        self.functions.dedup();
        if !self.functions.is_empty() {
            self.supports_critical = None;
        }
        self.users.sort_unstable();
        self.users.dedup();
        for reference in &mut self.linked_contracts {
            *reference = single_line_text(reference, TITLE_MAX).ok_or_else(invalid)?;
        }
        self.linked_contracts.sort_unstable();
        self.linked_contracts.dedup();
        for list in [
            &mut self.service_countries,
            &mut self.storage_countries,
            &mut self.processing_countries,
        ] {
            country_list(list)?;
        }
        let days =
            |days: Option<i32>| days.is_none_or(|days| (0..=NOTICE_DAYS_MAX).contains(&days));
        let is_valid = (self.arrangement == IctArrangement::Subsequent
            || self.overarching_reference.is_none())
            && self.overarching_reference.as_ref() != Some(&self.reference)
            && valid_date(self.starts_on)
            && valid_date(self.ends_on)
            && !(self.is_open_ended && self.ends_on.is_some())
            && self
                .starts_on
                .zip(self.ends_on)
                .is_none_or(|(start, end)| start <= end)
            && (self.end_reason.is_none() || self.ends_on.is_some())
            && valid_money(self.currency.as_deref(), self.annual_cost)
            && self.users.len() <= UNITS_MAX + 1
            && self.linked_contracts.len() <= LINKED_CONTRACTS_MAX
            && !self.linked_contracts.contains(&self.reference)
            && days(self.notice_days)
            && days(self.provider_notice_days)
            && self.governing_law.as_deref().is_none_or(valid_country)
            && (self.stores_data == Some(true) || self.storage_countries.is_empty())
            && (self.processes_data != Some(false) || self.processing_countries.is_empty())
            && self.functions.len() <= FUNCTIONS_MAX
            && (self.is_hard_to_substitute() || self.substitution_barrier.is_none())
            && (self.is_audited == Some(true) || self.last_audit_on.is_none())
            && valid_date(self.last_audit_on)
            && self.last_audit_on.is_none_or(|date| date <= today)
            && (self.alternatives == Some(IctAlternatives::Yes)
                || self.alternative_provider.is_none());
        if is_valid { Ok(()) } else { Err(invalid()) }
    }
}

impl Section for VendorIctContract {
    const NAME: &'static str = "ict_contracts";
    async fn validate(
        db: &mut PgConnection,
        member: &Member,
        items: &mut [Self],
        current: &[Self],
    ) -> Result<(), AppError> {
        let now = today(db).await?;
        for item in &mut *items {
            item.check(now)?;
        }
        let named: BTreeSet<_> = items
            .iter()
            .flat_map(|item| item.functions.iter().copied())
            .collect();
        if !named.is_empty() {
            functions::require(db, &member.workspace_id, &named).await?;
        }
        let signers = items.iter().filter_map(|item| item.signed_by).collect();
        let users = items.iter().flat_map(|item| item.users.iter().copied());
        group::require(db, &member.workspace_id, &signers, &users.collect()).await?;
        let references: BTreeSet<_> = items.iter().map(|item| &item.reference).collect();
        let is_renamed = |old: &String| {
            !references.contains(old) && current.iter().any(|item| item.reference == *old)
        };
        if references.len() == items.len()
            && items
                .iter()
                .filter_map(|item| item.renamed_from.as_ref())
                .all(is_renamed)
        {
            Ok(())
        } else {
            Err(invalid())
        }
    }

    async fn after_save(db: &mut PgConnection, saved: &Saved<'_, Self>) -> Result<(), AppError> {
        let renamed: BTreeMap<_, _> = saved
            .items
            .iter()
            .filter_map(|item| Some((item.renamed_from.as_deref()?, item.reference.as_str())))
            .collect();
        subcontractors::follow_contracts(db, saved, &renamed).await
    }
}

impl Section for VendorIctProvider {
    const NAME: &'static str = "ict_provider";
    async fn validate(
        _: &mut PgConnection,
        _: &Member,
        items: &mut [Self],
        _: &[Self],
    ) -> Result<(), AppError> {
        // A vendor is one provider, or none.
        if items.len() > 1 {
            return Err(invalid());
        }
        for item in items {
            item.check()?;
        }
        Ok(())
    }
}

#[utoipa::path(
    get, path = "/api/vendors/{id}/ict-contracts", operation_id = "listVendorIctContracts",
    params(("id" = String, Path, description = "Vendor ID")),
    responses(
        (status = 200, description = "Contracts for ICT services, as the DORA register of information asks for them.", body = inline(VendorSection<VendorIctContract>)),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Record unavailable in this workspace", body = ApiError),
        (status = 500, description = "Database unavailable", body = ApiError)
    )
)]
pub async fn contracts(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<VendorSection<VendorIctContract>>, AppError> {
    sections::read(state, headers, id).await
}

#[utoipa::path(
    put, path = "/api/vendors/{id}/ict-contracts", operation_id = "replaceVendorIctContracts",
    params(("id" = String, Path, description = "Vendor ID")),
    request_body = inline(ReplaceVendorSection<VendorIctContract>),
    responses(
        (status = 200, description = "Section saved or replayed", body = inline(VendorSection<VendorIctContract>)),
        (status = 400, description = "Invalid input, or two contracts with one reference", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Record unavailable in this workspace", body = ApiError),
        (status = 409, description = "Stale section, reused request or ended vendor", body = ApiError),
        (status = 500, description = "Database unavailable", body = ApiError)
    )
)]
pub async fn replace_contracts(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Result<Json<ReplaceVendorSection<VendorIctContract>>, JsonRejection>,
) -> Result<Json<VendorSection<VendorIctContract>>, AppError> {
    sections::replace(state, headers, id, payload).await
}

#[utoipa::path(
    get, path = "/api/vendors/{id}/ict-provider", operation_id = "listVendorIctProvider",
    params(("id" = String, Path, description = "Vendor ID")),
    responses(
        (status = 200, description = "Who the vendor is as an ICT provider: one item, or none.", body = inline(VendorSection<VendorIctProvider>)),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Record unavailable in this workspace", body = ApiError),
        (status = 500, description = "Database unavailable", body = ApiError)
    )
)]
pub async fn provider(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<VendorSection<VendorIctProvider>>, AppError> {
    sections::read(state, headers, id).await
}

#[utoipa::path(
    put, path = "/api/vendors/{id}/ict-provider", operation_id = "replaceVendorIctProvider",
    params(("id" = String, Path, description = "Vendor ID")),
    request_body = inline(ReplaceVendorSection<VendorIctProvider>),
    responses(
        (status = 200, description = "Section saved or replayed", body = inline(VendorSection<VendorIctProvider>)),
        (status = 400, description = "Invalid input, a wrong LEI, a passport or national number, or more than one item", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Record unavailable in this workspace", body = ApiError),
        (status = 409, description = "Stale section, reused request or ended vendor", body = ApiError),
        (status = 500, description = "Database unavailable", body = ApiError)
    )
)]
pub async fn replace_provider(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Result<Json<ReplaceVendorSection<VendorIctProvider>>, JsonRejection>,
) -> Result<Json<VendorSection<VendorIctProvider>>, AppError> {
    sections::replace(state, headers, id, payload).await
}
