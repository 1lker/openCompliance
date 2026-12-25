//! What the filled templates still lack. A fact counts as missing only where the official
//! instructions make its column mandatory for what is already recorded.

use chrono::NaiveDate;
use serde::Serialize;
use utoipa::ToSchema;

use super::{
    entity::DoraEntity,
    facts::{
        IctArrangement, ProviderCodeType, ProviderPerson, VendorIctContract, VendorIctProvider,
    },
};

/// A fact the register misses.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DoraGap {
    EntityName,
    EntityLei,
    EntityCountry,
    EntityKind,
    LegalName,
    LatinName,
    ProviderPerson,
    ProviderCode,
    /// Its code is no LEI, and a company outside the Union has to have one.
    ProviderLei,
    /// A passport or national number, which the register does not keep.
    ProviderPersonalNumber,
    ProviderCountry,
    ProviderParent,
    /// Another vendor's contract has the same reference.
    UniqueReference,
    OverarchingContract,
    Services,
    StartDate,
    EndDate,
    EndReason,
    AnnualCost,
    Criticality,
    NoticePeriod,
    ProviderNoticePeriod,
    GoverningLaw,
    ServiceCountries,
    DataStorage,
    StorageCountries,
    DataSensitivity,
    Reliance,
}

impl DoraGap {
    /// The official column the fact belongs in, and its words in the export.
    pub(super) fn column(self) -> (&'static str, &'static str) {
        match self {
            Self::EntityName => ("B_01.01.0020", "Name of the financial entity"),
            Self::EntityLei => ("B_01.01.0010", "LEI of the financial entity"),
            Self::EntityCountry => ("B_01.01.0030", "Country of the financial entity"),
            Self::EntityKind => ("B_01.01.0040", "Type of financial entity"),
            Self::LegalName => ("B_05.01.0050", "Legal entity of the vendor"),
            Self::LatinName => ("B_05.01.0060", "Name in Latin letters"),
            Self::ProviderPerson => ("B_05.01.0070", "Company or individual"),
            Self::ProviderCode => (
                "B_05.01.0010",
                "Identification code (LEI or EUID for a company)",
            ),
            Self::ProviderLei => (
                "B_05.01.0010",
                "LEI: a company outside the Union has no other code here",
            ),
            Self::ProviderPersonalNumber => (
                "B_05.01.0010",
                "Passport or national number, which the application does not keep",
            ),
            Self::ProviderCountry => ("B_05.01.0080", "Country of the head office"),
            Self::ProviderParent => ("B_05.01.0110", "Ultimate parent"),
            Self::UniqueReference => ("B_02.01.0010", "Reference that no other contract has"),
            Self::OverarchingContract => ("B_02.01.0030", "Overarching contract in the register"),
            Self::Services => ("B_02.02.0060", "Type of ICT services"),
            Self::StartDate => ("B_02.02.0070", "Start date"),
            Self::EndDate => ("B_02.02.0080", "End date, or that there is none"),
            Self::EndReason => ("B_02.02.0090", "Reason of the ending"),
            Self::AnnualCost => ("B_02.01.0050", "Annual cost and its currency"),
            Self::Criticality => (
                "B_02.02",
                "Whether it supports a critical or important function",
            ),
            Self::NoticePeriod => ("B_02.02.0100", "Notice period of the financial entity"),
            Self::ProviderNoticePeriod => ("B_02.02.0110", "Notice period of the provider"),
            Self::GoverningLaw => ("B_02.02.0120", "Country of the governing law"),
            Self::ServiceCountries => ("B_02.02.0130", "Country of provision"),
            Self::DataStorage => ("B_02.02.0140", "Whether the provider stores data"),
            Self::StorageCountries => ("B_02.02.0150", "Location of the data at rest"),
            Self::DataSensitivity => ("B_02.02.0170", "Sensitiveness of the data"),
            Self::Reliance => ("B_02.02.0180", "Level of reliance"),
        }
    }
}

fn missing(facts: &[(bool, DoraGap)]) -> Vec<DoraGap> {
    facts
        .iter()
        .filter_map(|(is_missing, gap)| is_missing.then_some(*gap))
        .collect()
}

pub(super) fn of_entity(entity: &DoraEntity) -> Vec<DoraGap> {
    missing(&[
        (entity.name.is_none(), DoraGap::EntityName),
        (entity.lei.is_none(), DoraGap::EntityLei),
        (entity.country.is_none(), DoraGap::EntityCountry),
        (entity.kind.is_none(), DoraGap::EntityKind),
    ])
}

/// Whether every letter of `name` is Latin.
pub(super) fn is_latin(name: &str) -> bool {
    name.chars()
        .filter(|letter| letter.is_alphabetic())
        .all(|letter| matches!(u32::from(letter), 0..=0x24F | 0x1E00..=0x1EFF))
}

pub(super) fn of_provider(
    legal_name: Option<&str>,
    provider: Option<&VendorIctProvider>,
) -> Vec<DoraGap> {
    let unknown = VendorIctProvider::default();
    let provider = provider.unwrap_or(&unknown);
    let is_company = provider.person == Some(ProviderPerson::Legal);
    let is_personal = !is_company
        && provider
            .code_type
            .is_some_and(ProviderCodeType::is_personal);
    let lacks_code = !is_personal
        && (provider.code.is_none()
            || (is_company
                && !provider
                    .code_type
                    .is_some_and(ProviderCodeType::is_for_companies)));
    let lacks_parent = match provider.has_parent {
        None => true,
        Some(true) => provider.parent_code.is_none(),
        Some(false) => false,
    };
    missing(&[
        (legal_name.is_none(), DoraGap::LegalName),
        (
            legal_name.is_some_and(|name| !is_latin(name)) && provider.latin_name.is_none(),
            DoraGap::LatinName,
        ),
        (provider.person.is_none(), DoraGap::ProviderPerson),
        (lacks_code, DoraGap::ProviderCode),
        (
            !lacks_code
                && provider.needs_lei()
                && provider.code_type != Some(ProviderCodeType::Lei),
            DoraGap::ProviderLei,
        ),
        (is_personal, DoraGap::ProviderPersonalNumber),
        (provider.country.is_none(), DoraGap::ProviderCountry),
        (lacks_parent, DoraGap::ProviderParent),
    ])
}

/// What the other contracts say about one.
pub(super) struct Links {
    /// Another contract has the same reference.
    pub(super) is_shared: bool,
    /// The contract it belongs to is in the register as an overarching one.
    pub(super) has_overarching: bool,
    /// Its cost stands on the other level of the overarching arrangement.
    pub(super) is_priced_elsewhere: bool,
}

/// Whether the cost of a contract that states none stands on the other level of its overarching
/// arrangement: on the contracts that belong to it, or on the one it belongs to. The instructions
/// for column 0050 of B_02.01 allow either, and count no amount twice.
pub(super) fn is_priced_elsewhere<'a>(
    contract: &VendorIctContract,
    mut others: impl Iterator<Item = &'a VendorIctContract>,
) -> bool {
    match contract.arrangement {
        IctArrangement::Standalone => false,
        // Where one of them states no cost either, that one is named as missing it.
        IctArrangement::Overarching => {
            others.any(|other| other.overarching_reference.as_ref() == Some(&contract.reference))
        }
        IctArrangement::Subsequent => others.any(|other| {
            other.arrangement == IctArrangement::Overarching
                && Some(&other.reference) == contract.overarching_reference.as_ref()
                && other.annual_cost.is_some()
        }),
    }
}

pub(super) fn of_contract(
    contract: &VendorIctContract,
    today: NaiveDate,
    links: &Links,
) -> Vec<DoraGap> {
    let is_critical = contract.supports_critical == Some(true);
    let stores = contract.stores_data == Some(true);
    missing(&[
        (links.is_shared, DoraGap::UniqueReference),
        (
            contract.arrangement == IctArrangement::Subsequent && !links.has_overarching,
            DoraGap::OverarchingContract,
        ),
        (contract.services.is_empty(), DoraGap::Services),
        (contract.starts_on.is_none(), DoraGap::StartDate),
        (
            !contract.is_open_ended && contract.ends_on.is_none(),
            DoraGap::EndDate,
        ),
        (
            contract.ends_on.is_some_and(|end| end < today) && contract.end_reason.is_none(),
            DoraGap::EndReason,
        ),
        (
            contract.annual_cost.is_none() && !links.is_priced_elsewhere,
            DoraGap::AnnualCost,
        ),
        (contract.supports_critical.is_none(), DoraGap::Criticality),
        (
            is_critical && contract.notice_days.is_none(),
            DoraGap::NoticePeriod,
        ),
        (
            is_critical && contract.provider_notice_days.is_none(),
            DoraGap::ProviderNoticePeriod,
        ),
        (
            is_critical && contract.governing_law.is_none(),
            DoraGap::GoverningLaw,
        ),
        (
            is_critical && contract.service_countries.is_empty(),
            DoraGap::ServiceCountries,
        ),
        (
            is_critical && contract.stores_data.is_none(),
            DoraGap::DataStorage,
        ),
        (
            stores && contract.storage_countries.is_empty(),
            DoraGap::StorageCountries,
        ),
        (
            is_critical && stores && contract.sensitivity.is_none(),
            DoraGap::DataSensitivity,
        ),
        (
            is_critical && contract.reliance.is_none(),
            DoraGap::Reliance,
        ),
    ])
}
