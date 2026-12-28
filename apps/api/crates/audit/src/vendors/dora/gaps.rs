//! What the filled templates still lack. A fact counts as missing only where the official
//! instructions make its column mandatory for what is already recorded.

use chrono::NaiveDate;
use serde::Serialize;
use utoipa::ToSchema;

use super::{
    companies::{Companies, Company, Cost, Parent},
    entity::DoraEntity,
    facts::{IctArrangement, ProviderCodeType, ProviderPerson, VendorIctContract},
    functions::{DoraFunction, FunctionCriticality},
    group::{DoraGroupUnit, GroupCompanyKind, GroupPlace},
    subcontractors::VendorIctSubcontractor,
};

/// A fact the register misses.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DoraGap {
    EntityName,
    EntityLei,
    EntityCountry,
    EntityKind,
    /// Whether it is the ultimate parent, or which company is its direct one.
    DirectParent,
    /// Another company of the group is recorded as the ultimate parent too.
    UltimateParent,
    TotalAssets,
    GroupLei,
    GroupCountry,
    GroupKind,
    BranchCode,
    BranchOffice,
    BranchCountry,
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
    ParentName,
    ParentLatinName,
    ParentCountry,
    /// Its code is no LEI, and a parent outside the Union has to have one.
    ParentLei,
    /// Two records of the company, or of its parent, say something else.
    ProviderConflict,
    /// Its contracts are in several currencies, and its row takes one.
    ProviderCurrency,
    /// Another vendor's contract has the same reference.
    UniqueReference,
    OverarchingContract,
    Services,
    StartDate,
    EndDate,
    EndReason,
    AnnualCost,
    /// The functions the services support.
    Functions,
    NoticePeriod,
    ProviderNoticePeriod,
    GoverningLaw,
    ServiceCountries,
    DataStorage,
    StorageCountries,
    DataProcessing,
    ProcessingCountries,
    DataSensitivity,
    Reliance,
    Substitutability,
    SubstitutionBarrier,
    LastAudit,
    ExitPlan,
    Reintegration,
    ServiceImpact,
    Alternatives,
    /// The subcontractors a critical function depends on, or that there are none.
    Subcontractors,
    /// The contract a subcontractor works under.
    SubcontractorContract,
    /// The services it supports, among those of its contract.
    SubcontractorServices,
    /// The one it serves has no part in the same contract and service.
    SubcontractorRecipient,
    /// The company of the group that signed the contract.
    ContractSigner,
    /// The companies and branches that use its services.
    ContractUsers,
    /// A company uses it and none of its functions stands there, or the reverse.
    UserFunctions,
    /// A contract it relies on is not in the register.
    LinkedContract,
    FunctionCompany,
    FunctionActivity,
    FunctionCriticality,
    FunctionAssessed,
    RecoveryTime,
    RecoveryPoint,
    FunctionImpact,
}

impl DoraGap {
    /// The official column the fact belongs in, and its words in the export.
    pub(super) fn column(self) -> (&'static str, &'static str) {
        match self {
            Self::EntityName => ("B_01.01.0020", "Name of the financial entity"),
            Self::EntityLei => ("B_01.01.0010", "LEI of the financial entity"),
            Self::EntityCountry => ("B_01.01.0030", "Country of the financial entity"),
            Self::EntityKind => ("B_01.01.0040", "Type of financial entity"),
            Self::DirectParent => (
                "B_01.02.0060",
                "Direct parent in the group, or that it is the ultimate parent",
            ),
            Self::UltimateParent => (
                "B_01.02.0050",
                "Which one company is the ultimate parent: several are recorded as it",
            ),
            Self::TotalAssets => ("B_01.02.0110", "Total assets"),
            Self::GroupLei => ("B_01.02.0010", "LEI of the company"),
            Self::GroupCountry => ("B_01.02.0030", "Country of the company"),
            Self::GroupKind => ("B_01.02.0040", "Type of company"),
            Self::BranchCode => ("B_01.03.0010", "Identification code of the branch"),
            Self::BranchOffice => ("B_01.03.0020", "Head office of the branch"),
            Self::BranchCountry => ("B_01.03.0040", "Country of the branch"),
            Self::ContractSigner => ("B_03.01.0020", "Company that signed the contract"),
            Self::ContractUsers => (
                "B_04.01.0020",
                "Companies and branches that use the services",
            ),
            Self::UserFunctions => (
                "B_02.02.0050",
                "A function of each company that uses the services, and of no other",
            ),
            Self::LinkedContract => ("B_02.03.0020", "Linked contract that is in the register"),
            Self::FunctionCompany => ("B_06.01.0040", "Company that performs the function"),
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
            Self::ParentName => (
                "B_05.01.0050",
                "Name of the ultimate parent, for its own row",
            ),
            Self::ParentLatinName => (
                "B_05.01.0060",
                "Name of the ultimate parent in Latin letters, for its own row",
            ),
            Self::ParentCountry => (
                "B_05.01.0080",
                "Country of the ultimate parent, for its own row",
            ),
            Self::ParentLei => (
                "B_05.01.0110",
                "LEI of the ultimate parent: a company outside the Union has no other code here",
            ),
            Self::ProviderConflict => (
                "B_05.01.0010",
                "Facts on which all records of the company or its ultimate parent agree",
            ),
            Self::ProviderCurrency => (
                "B_05.01.0100",
                "Total cost in one currency: its contracts are in several, so add it here",
            ),
            Self::UniqueReference => ("B_02.01.0010", "Reference that no other contract has"),
            Self::OverarchingContract => ("B_02.01.0030", "Overarching contract in the register"),
            Self::Services => ("B_02.02.0060", "Type of ICT services"),
            Self::StartDate => ("B_02.02.0070", "Start date"),
            Self::EndDate => ("B_02.02.0080", "End date, or that there is none"),
            Self::EndReason => ("B_02.02.0090", "Reason of the ending"),
            Self::AnnualCost => ("B_02.01.0050", "Annual cost and its currency"),
            Self::Functions => ("B_02.02.0050", "Function the services support"),
            Self::NoticePeriod => ("B_02.02.0100", "Notice period of the financial entity"),
            Self::ProviderNoticePeriod => ("B_02.02.0110", "Notice period of the provider"),
            Self::GoverningLaw => ("B_02.02.0120", "Country of the governing law"),
            Self::ServiceCountries => ("B_02.02.0130", "Country of provision"),
            Self::DataStorage => ("B_02.02.0140", "Whether the provider stores data"),
            Self::StorageCountries => ("B_02.02.0150", "Location of the data at rest"),
            Self::DataProcessing => ("B_02.02.0160", "Whether the provider processes data"),
            Self::ProcessingCountries => (
                "B_02.02.0160",
                "Location of management of the data (processing)",
            ),
            Self::DataSensitivity => ("B_02.02.0170", "Sensitiveness of the data"),
            Self::Reliance => ("B_02.02.0180", "Level of reliance"),
            Self::Substitutability => ("B_07.01.0050", "Substitutability of the provider"),
            Self::SubstitutionBarrier => ("B_07.01.0060", "Why it is hard to substitute"),
            Self::LastAudit => (
                "B_07.01.0070",
                "Date of the last audit, or that there was none",
            ),
            Self::ExitPlan => ("B_07.01.0080", "Whether an exit plan exists"),
            Self::Reintegration => ("B_07.01.0090", "Possibility of reintegration"),
            Self::ServiceImpact => ("B_07.01.0100", "Impact of discontinuing the services"),
            Self::Alternatives => ("B_07.01.0110", "Whether alternatives were identified"),
            Self::Subcontractors => (
                "B_05.02.0030",
                "Subcontractors a critical function depends on, or that there are none",
            ),
            Self::SubcontractorContract => (
                "B_05.02.0010",
                "Contract the subcontractor works under, as the register has it",
            ),
            Self::SubcontractorServices => (
                "B_05.02.0020",
                "Type of ICT services it supports, among those of its contract",
            ),
            Self::SubcontractorRecipient => (
                "B_05.02.0060",
                "Whom it serves in each of its contracts and types of services",
            ),
            Self::FunctionActivity => ("B_06.01.0020", "Licensed activity, or support function"),
            Self::FunctionCriticality => ("B_06.01.0050", "Whether it is critical or important"),
            Self::FunctionAssessed => ("B_06.01.0070", "Date of the last assessment"),
            Self::RecoveryTime => ("B_06.01.0080", "Recovery time objective"),
            Self::RecoveryPoint => ("B_06.01.0090", "Recovery point objective"),
            Self::FunctionImpact => ("B_06.01.0100", "Impact of discontinuing the function"),
        }
    }
}

fn missing(facts: &[(bool, DoraGap)]) -> Vec<DoraGap> {
    facts
        .iter()
        .filter_map(|(is_missing, gap)| is_missing.then_some(*gap))
        .collect()
}

/// What the entity that keeps the register lacks. `is_group` says that the register has other
/// companies, `has_rivals` that several companies are recorded as the ultimate parent.
pub(super) fn of_entity(entity: &DoraEntity, is_group: bool, has_rivals: bool) -> Vec<DoraGap> {
    missing(&[
        (entity.name.is_none(), DoraGap::EntityName),
        (entity.lei.is_none(), DoraGap::EntityLei),
        (entity.country.is_none(), DoraGap::EntityCountry),
        (entity.kind.is_none(), DoraGap::EntityKind),
        (
            is_group && lacks_parent(entity.place),
            DoraGap::DirectParent,
        ),
        (
            has_rivals && entity.place.is_ultimate_parent,
            DoraGap::UltimateParent,
        ),
        (entity.total_assets.is_none(), DoraGap::TotalAssets),
    ])
}

fn lacks_parent(place: GroupPlace) -> bool {
    !place.is_ultimate_parent && place.parent.is_none()
}

/// What another company of the group, or a branch, lacks.
pub(super) fn of_unit(unit: &DoraGroupUnit, has_rivals: bool) -> Vec<DoraGap> {
    if unit.is_branch {
        return missing(&[
            (unit.code.is_none(), DoraGap::BranchCode),
            (unit.place.parent.is_none(), DoraGap::BranchOffice),
            (unit.country.is_none(), DoraGap::BranchCountry),
        ]);
    }
    missing(&[
        (unit.code.is_none(), DoraGap::GroupLei),
        (unit.country.is_none(), DoraGap::GroupCountry),
        (unit.kind.is_none(), DoraGap::GroupKind),
        (lacks_parent(unit.place), DoraGap::DirectParent),
        (
            has_rivals && unit.place.is_ultimate_parent,
            DoraGap::UltimateParent,
        ),
        (
            // Only a financial entity has to state them.
            matches!(unit.kind, Some(GroupCompanyKind::Financial(_)))
                && unit.total_assets.is_none(),
            DoraGap::TotalAssets,
        ),
    ])
}

/// Whether every letter of `name` is Latin.
pub(super) fn is_latin(name: &str) -> bool {
    name.chars()
        .filter(|letter| letter.is_alphabetic())
        .all(|letter| matches!(u32::from(letter), 0..=0x24F | 0x1E00..=0x1EFF))
}

/// What the row of a company lacks, and that of its ultimate parent.
pub(super) fn of_company(company: &Company, companies: &Companies) -> Vec<DoraGap> {
    let kind = company.code_type.known();
    let is_company = company.person.known() == Some(ProviderPerson::Legal);
    let is_personal = !is_company && kind.is_some_and(ProviderCodeType::is_personal);
    let lacks_code = !is_personal
        && (company.code.is_none()
            || (is_company && !kind.is_none_or(ProviderCodeType::is_for_companies)));
    let lacks_latin = |company: &Company| {
        company.latin_name.is_unknown() && company.name.known().is_some_and(|name| !is_latin(name))
    };
    let lacks_lei = |company: &Company| {
        company.needs_lei()
            && company
                .code_type
                .known()
                .is_some_and(|kind| kind != ProviderCodeType::Lei)
    };
    let parent = match company.parent.known() {
        Some(Parent::Other(code, _)) => companies.by_code(code),
        _ => None,
    };
    let of_parent = |lacks: &dyn Fn(&Company) -> bool| parent.is_some_and(lacks);
    missing(&[
        (company.name.is_unknown(), DoraGap::LegalName),
        (lacks_latin(company), DoraGap::LatinName),
        (company.person.is_unknown(), DoraGap::ProviderPerson),
        (lacks_code, DoraGap::ProviderCode),
        (!lacks_code && lacks_lei(company), DoraGap::ProviderLei),
        (is_personal, DoraGap::ProviderPersonalNumber),
        (company.country.is_unknown(), DoraGap::ProviderCountry),
        (company.parent.is_unknown(), DoraGap::ProviderParent),
        (
            of_parent(&|parent| parent.name.is_unknown()),
            DoraGap::ParentName,
        ),
        (of_parent(&lacks_latin), DoraGap::ParentLatinName),
        (
            of_parent(&|parent| parent.country.is_unknown()),
            DoraGap::ParentCountry,
        ),
        (of_parent(&lacks_lei), DoraGap::ParentLei),
        (
            company.has_conflict() || of_parent(&|parent| parent.has_conflict()),
            DoraGap::ProviderConflict,
        ),
    ])
}

/// What a direct provider lacks: its company's facts, and one currency for its row.
pub(super) fn of_provider(company: &Company, companies: &Companies) -> Vec<DoraGap> {
    let mut gaps = of_company(company, companies);
    if matches!(company.cost(), Cost::SeveralCurrencies) {
        gaps.push(DoraGap::ProviderCurrency);
    }
    gaps
}

/// What a subcontractor lacks in the supply chains of `contracts`, those of the vendor. `is_linked`
/// says that it serves somebody in each of them.
pub(super) fn of_chain(
    subcontractor: &VendorIctSubcontractor,
    contracts: &[VendorIctContract],
    is_linked: bool,
) -> Vec<DoraGap> {
    let own: Vec<_> = contracts
        .iter()
        .filter(|contract| subcontractor.contracts.contains(&contract.reference))
        .collect();
    let is_nowhere = !subcontractor.serves_vendor && subcontractor.recipients.is_empty();
    missing(&[
        (
            // One of them may have been removed since.
            own.is_empty() || own.len() < subcontractor.contracts.len(),
            DoraGap::SubcontractorContract,
        ),
        (
            subcontractor.services.is_empty()
                || own.iter().any(|contract| {
                    !contract.services.is_empty() && subcontractor.shared(contract).is_empty()
                }),
            DoraGap::SubcontractorServices,
        ),
        (is_nowhere || !is_linked, DoraGap::SubcontractorRecipient),
    ])
}

pub(super) fn of_function(function: &DoraFunction, is_group: bool) -> Vec<DoraGap> {
    let is_assessed = matches!(
        function.criticality,
        Some(FunctionCriticality::Yes | FunctionCriticality::No)
    );
    missing(&[
        (
            is_group && function.company.is_none(),
            DoraGap::FunctionCompany,
        ),
        (
            !function.is_support && function.activity.is_none(),
            DoraGap::FunctionActivity,
        ),
        (function.criticality.is_none(), DoraGap::FunctionCriticality),
        (
            is_assessed && function.assessed_on.is_none(),
            DoraGap::FunctionAssessed,
        ),
        (
            function.recovery_time_hours.is_none(),
            DoraGap::RecoveryTime,
        ),
        (
            function.recovery_point_hours.is_none(),
            DoraGap::RecoveryPoint,
        ),
        (function.impact.is_none(), DoraGap::FunctionImpact),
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
    /// The vendor has a subcontractor recorded for it.
    pub(super) has_subcontractor: bool,
    /// The provider is a company of the same group.
    pub(super) is_intra_group: bool,
    pub(super) lacks_signer: bool,
    pub(super) lacks_users: bool,
    /// Its functions are not those of the companies that use it.
    pub(super) has_foreign_functions: bool,
    /// One it relies on is not in the register.
    pub(super) has_lost_link: bool,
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

/// `is_critical` says whether it supports a critical or important function, where that is known.
pub(super) fn of_contract(
    contract: &VendorIctContract,
    today: NaiveDate,
    is_critical: Option<bool>,
    links: &Links,
) -> Vec<DoraGap> {
    // Nobody knows then which of the facts below it needs.
    let is_undecided = is_critical.is_none() && !contract.functions.is_empty();
    let is_critical = is_critical == Some(true);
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
        (links.lacks_signer, DoraGap::ContractSigner),
        (links.lacks_users, DoraGap::ContractUsers),
        (links.has_lost_link, DoraGap::LinkedContract),
        (contract.functions.is_empty(), DoraGap::Functions),
        (
            links.has_foreign_functions && !contract.functions.is_empty(),
            DoraGap::UserFunctions,
        ),
        (is_undecided, DoraGap::FunctionCriticality),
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
            is_critical && contract.processes().is_none(),
            DoraGap::DataProcessing,
        ),
        (
            is_critical
                && contract.processes() == Some(true)
                && contract.processing_countries.is_empty(),
            DoraGap::ProcessingCountries,
        ),
        (
            is_critical && stores && contract.sensitivity.is_none(),
            DoraGap::DataSensitivity,
        ),
        (
            is_critical && contract.reliance.is_none(),
            DoraGap::Reliance,
        ),
        (
            is_critical && contract.substitutability.is_none(),
            DoraGap::Substitutability,
        ),
        (
            is_critical
                && contract.is_hard_to_substitute()
                && contract.substitution_barrier.is_none(),
            DoraGap::SubstitutionBarrier,
        ),
        (
            is_critical && contract.is_audited != Some(false) && contract.last_audit_on.is_none(),
            DoraGap::LastAudit,
        ),
        (
            is_critical && contract.has_exit_plan.is_none(),
            DoraGap::ExitPlan,
        ),
        (
            is_critical && contract.reintegration.is_none(),
            DoraGap::Reintegration,
        ),
        (
            is_critical && contract.impact.is_none(),
            DoraGap::ServiceImpact,
        ),
        (
            is_critical && contract.alternatives.is_none(),
            DoraGap::Alternatives,
        ),
        (
            // Of a provider in the group the first one outside it is asked for in any case.
            (is_critical || links.is_intra_group)
                && contract.has_subcontractors != Some(false)
                && !links.has_subcontractor,
            DoraGap::Subcontractors,
        ),
    ])
}
