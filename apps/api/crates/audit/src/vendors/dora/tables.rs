//! The templates of Annex I to Implementing Regulation (EU) 2024/2956 with the column codes the
//! corrigendum of 19 September 2025 left, and the rows this workspace can fill.

use std::{collections::BTreeSet, iter};

use super::{
    entity::FinancialEntityKind,
    facts::{
        IctAlternatives, IctArrangement, IctContractEnd, IctDataSensitivity, IctReintegration,
        IctReliance, IctServiceType, IctSubstitutability, IctSubstitutionBarrier, ProviderCodeType,
        ProviderPerson, VendorIctContract, VendorIctProvider,
    },
    functions::{DiscontinuationImpact, FunctionCriticality},
    gaps::{is_latin, is_priced_elsewhere},
    register::{Provider, Register},
};

/// What the instructions ask for where a contract states no end, and where there was no assessment
/// or audit.
const NO_DATE: &str = "9999-12-31";
/// The rank of a direct provider in a supply chain.
const DIRECT_RANK: usize = 1;

/// A table's rows, each made when it is asked for: a contract's lists multiply into very many.
type Rows<'a> = Box<dyn Iterator<Item = Vec<String>> + 'a>;
/// Reads a table's rows from the register.
type Fill = fn(&Register) -> Rows<'_>;

pub(super) struct Template {
    pub(super) code: &'static str,
    pub(super) name: &'static str,
    /// The last part of each column's code, and its name.
    pub(super) columns: &'static [(&'static str, &'static str)],
    pub(super) fill: Option<Fill>,
}

const REFERENCE: (&str, &str) = ("0010", "Contractual arrangement reference number");

pub(super) const TEMPLATES: [Template; 15] = [
    Template {
        code: "B_01.01",
        name: "Entity maintaining the register of information",
        columns: &[
            (
                "0010",
                "LEI of the financial entity maintaining the register of information",
            ),
            ("0020", "Name of the financial entity"),
            ("0030", "Country of the financial entity"),
            ("0040", "Type of financial entity"),
            ("0050", "Competent authority"),
            ("0060", "Date of the reporting"),
        ],
        fill: Some(entity),
    },
    Template {
        code: "B_01.02",
        name: "List of entities within the scope of consolidation",
        columns: &[
            ("0010", "LEI of the financial entity"),
            ("0020", "Name of the financial entity"),
            ("0030", "Country of the financial entity"),
            ("0040", "Type of financial entity"),
            (
                "0050",
                "Hierarchy of the financial entity within the group (where applicable)",
            ),
            (
                "0060",
                "LEI of the direct parent undertaking of the financial entity",
            ),
            ("0070", "Date of last update"),
            ("0080", "Date of integration in the register of information"),
            ("0090", "Date of deletion in the register of information"),
            ("0100", "Currency"),
            ("0110", "Value of total assets of the financial entity"),
        ],
        fill: None,
    },
    Template {
        code: "B_01.03",
        name: "List of branches",
        columns: &[
            ("0010", "Identification code of the branch"),
            (
                "0020",
                "LEI of the financial entity head office of the branch",
            ),
            ("0030", "Name of the branch"),
            ("0040", "Country of the branch"),
        ],
        fill: None,
    },
    Template {
        code: "B_02.01",
        name: "Contractual arrangements - general information",
        columns: &[
            REFERENCE,
            ("0020", "Type of contractual arrangement"),
            (
                "0030",
                "Overarching contractual arrangement reference number",
            ),
            ("0040", "Currency of the amount reported in B_02.01.0050"),
            (
                "0050",
                "Annual expense or estimated cost of the contractual arrangement for the past year",
            ),
        ],
        fill: Some(contracts),
    },
    Template {
        code: "B_02.02",
        name: "Contractual arrangements - specific information",
        columns: &[
            REFERENCE,
            (
                "0020",
                "LEI of the financial entity making use of the ICT service(s)",
            ),
            (
                "0030",
                "Identification code of the ICT third-party service provider",
            ),
            (
                "0040",
                "Type of code to identify the ICT third-party service provider",
            ),
            ("0050", "Function identifier"),
            ("0060", "Type of ICT services"),
            ("0070", "Start date of the contractual arrangement"),
            ("0080", "End date of the contractual arrangement"),
            (
                "0090",
                "Reason of the termination or ending of the contractual arrangement",
            ),
            (
                "0100",
                "Notice period for the financial entity making use of the ICT service(s)",
            ),
            (
                "0110",
                "Notice period for the ICT third-party service provider",
            ),
            (
                "0120",
                "Country of the governing law of the contractual arrangement",
            ),
            ("0130", "Country of provision of the ICT services"),
            ("0140", "Storage of data"),
            ("0150", "Location of the data at rest (storage)"),
            ("0160", "Location of management of the data (processing)"),
            (
                "0170",
                "Sensitiveness of the data stored by the ICT third-party service provider",
            ),
            (
                "0180",
                "Level of reliance on the ICT service supporting the critical or important function",
            ),
        ],
        fill: Some(contract_details),
    },
    Template {
        code: "B_02.03",
        name: "List of intra-group contractual arrangements",
        columns: &[
            REFERENCE,
            (
                "0020",
                "Contractual arrangement linked to the contractual arrangement referred in B_02.03.0010",
            ),
        ],
        fill: None,
    },
    Template {
        code: "B_03.01",
        name: "Entities signing the contractual arrangements for receiving ICT services",
        columns: &[
            REFERENCE,
            (
                "0020",
                "LEI of the entity signing the contractual arrangement",
            ),
        ],
        fill: Some(signing_entities),
    },
    Template {
        code: "B_03.02",
        name: "ICT third-party service providers signing the contractual arrangements",
        columns: &[
            REFERENCE,
            (
                "0020",
                "Identification code of ICT third-party service provider",
            ),
            (
                "0030",
                "Type of code to identify the ICT third-party service provider",
            ),
        ],
        fill: Some(signing_providers),
    },
    Template {
        code: "B_03.03",
        name: "Entities signing the contractual arrangements for providing ICT services to other entities within the scope of consolidation",
        columns: &[
            REFERENCE,
            ("0020", "LEI of the financial entity providing ICT services"),
        ],
        fill: None,
    },
    Template {
        code: "B_04.01",
        name: "Entities making use of the ICT services",
        columns: &[
            REFERENCE,
            (
                "0020",
                "LEI of the financial entity making use of the ICT service(s)",
            ),
            (
                "0030",
                "Nature of the financial entity making use of the ICT service(s)",
            ),
            ("0040", "Identification code of the branch"),
        ],
        fill: Some(users),
    },
    Template {
        code: "B_05.01",
        name: "ICT third-party service providers",
        columns: &[
            (
                "0010",
                "Identification code of ICT third-party service provider",
            ),
            (
                "0020",
                "Type of code to identify the ICT third-party service provider",
            ),
            (
                "0030",
                "Additional identification code of ICT third-party service provider",
            ),
            (
                "0040",
                "Type of additional identification code to identify the ICT third-party service provider",
            ),
            ("0050", "Legal name of the ICT third-party service provider"),
            (
                "0060",
                "Name of the ICT third-party service provider in Latin alphabet",
            ),
            (
                "0070",
                "Type of person of the ICT third-party service provider",
            ),
            (
                "0080",
                "Country of the ICT third-party service provider's headquarters",
            ),
            ("0090", "Currency of the amount reported in B_05.01.0100"),
            (
                "0100",
                "Total annual expense or estimated cost of the ICT third-party service provider",
            ),
            (
                "0110",
                "Identification code of the ICT third-party service provider's ultimate parent undertaking",
            ),
            (
                "0120",
                "Type of code to identify the ICT third-party service provider's ultimate parent undertaking",
            ),
        ],
        fill: Some(providers),
    },
    Template {
        code: "B_05.02",
        name: "ICT service supply chains",
        columns: &[
            REFERENCE,
            ("0020", "Type of ICT services"),
            (
                "0030",
                "Identification code of the ICT third-party service provider",
            ),
            (
                "0040",
                "Type of code to identify the ICT third-party service provider",
            ),
            ("0050", "Rank"),
            (
                "0060",
                "Identification code of the recipient of sub-contracted ICT services",
            ),
            (
                "0070",
                "Type of code to identify the recipient of sub-contracted ICT services",
            ),
        ],
        fill: Some(supply_chain),
    },
    Template {
        code: "B_06.01",
        name: "Functions identification",
        columns: &[
            ("0010", "Function Identifier"),
            ("0020", "Licenced activity"),
            ("0030", "Function name"),
            ("0040", "LEI of the financial entity"),
            ("0050", "Criticality or importance assessment"),
            ("0060", "Reasons for criticality or importance"),
            (
                "0070",
                "Date of the last assessment of criticality or importance",
            ),
            ("0080", "Recovery time objective of the function"),
            ("0090", "Recovery point objective of the function"),
            ("0100", "Impact of discontinuing the function"),
        ],
        fill: Some(functions),
    },
    Template {
        code: "B_07.01",
        name: "Assessments of the ICT services",
        columns: &[
            REFERENCE,
            (
                "0020",
                "Identification code of the ICT third-party service provider",
            ),
            (
                "0030",
                "Type of code to identify the ICT third-party service provider",
            ),
            ("0040", "Type of ICT services"),
            (
                "0050",
                "Substitutability of the ICT third-party service provider",
            ),
            (
                "0060",
                "Reason where the ICT third-party service provider is considered not substitutable or difficult to be substitutable",
            ),
            (
                "0070",
                "Date of the last audit on the ICT third-party service provider",
            ),
            ("0080", "Existence of an exit plan"),
            (
                "0090",
                "Possibility of reintegration of the contracted ICT service",
            ),
            ("0100", "Impact of discontinuing the ICT services"),
            (
                "0110",
                "Are there alternative ICT third-party service providers identified?",
            ),
            ("0120", "Identification of alternative ICT TPP"),
        ],
        fill: Some(assessments),
    },
    Template {
        code: "B_99.01",
        name: "Definitions from entities making use of the ICT services",
        columns: &[
            ("C0010", "Column Code"),
            ("C0020", "Column Name"),
            ("C0030", "Option"),
            ("C0040", "Description/Internal definition of the option"),
        ],
        fill: None,
    },
];

fn text(value: Option<&String>) -> String {
    value.cloned().unwrap_or_default()
}

fn number(value: Option<impl ToString>) -> String {
    value.map(|value| value.to_string()).unwrap_or_default()
}

fn option<T>(value: Option<T>, name: fn(T) -> &'static str) -> String {
    value.map(name).unwrap_or_default().to_owned()
}

fn entity_kind(kind: FinancialEntityKind) -> &'static str {
    use FinancialEntityKind as Kind;
    match kind {
        Kind::CreditInstitution => "credit institutions",
        Kind::PaymentInstitution => {
            "payment institutions, including payment institutions exempted pursuant to Directive (EU) 2015/2366"
        }
        Kind::AccountInformationServiceProvider => "account information service providers",
        Kind::ElectronicMoneyInstitution => {
            "electronic money institutions, including electronic money institutions exempted pursuant to Directive 2009/110/EC"
        }
        Kind::InvestmentFirm => "investment firms",
        Kind::CryptoAssetServiceProvider => {
            "crypto-asset service providers authorised under Regulation (EU) 2023/1114"
        }
        Kind::AssetReferencedTokenIssuer => {
            "issuers of asset-referenced tokens authorised under Regulation (EU) 2023/1114"
        }
        Kind::CentralSecuritiesDepository => "central securities depositories",
        Kind::CentralCounterparty => "central counterparties",
        Kind::TradingVenue => "trading venues",
        Kind::TradeRepository => "trade repositories",
        Kind::AlternativeInvestmentFundManager => "managers of alternative investment funds",
        Kind::ManagementCompany => "management companies",
        Kind::DataReportingServiceProvider => "data reporting service providers",
        Kind::InsuranceUndertaking => "insurance and reinsurance undertakings",
        Kind::InsuranceIntermediary => {
            "insurance intermediaries, reinsurance intermediaries and ancillary insurance intermediaries"
        }
        Kind::OccupationalRetirementInstitution => {
            "institutions for occupational retirement provision"
        }
        Kind::CreditRatingAgency => "credit rating agencies",
        Kind::CriticalBenchmarkAdministrator => "administrators of critical benchmarks",
        Kind::CrowdfundingServiceProvider => "crowdfunding service providers",
        Kind::SecuritisationRepository => "securitisation repositories",
        Kind::Other => "other financial entity",
    }
}

fn arrangement(kind: IctArrangement) -> &'static str {
    match kind {
        IctArrangement::Standalone => "standalone arrangement",
        IctArrangement::Overarching => "overarching / master contractual arrangement",
        IctArrangement::Subsequent => "subsequent or associated arrangement",
    }
}

fn code_type(kind: ProviderCodeType) -> &'static str {
    match kind {
        ProviderCodeType::Lei => "LEI",
        ProviderCodeType::Euid => "EUID",
        ProviderCodeType::Crn => "CRN",
        ProviderCodeType::Vat => "VAT",
        ProviderCodeType::Pnr => "PNR",
        ProviderCodeType::Nin => "NIN",
    }
}

fn person(kind: ProviderPerson) -> &'static str {
    match kind {
        ProviderPerson::Legal => "Legal person, excluding individuals acting in business capacity",
        ProviderPerson::Individual => "Individual acting in a business capacity",
    }
}

/// Three reasons share the words "Termination for cause", so the ground stands behind them.
fn end_reason(reason: IctContractEnd) -> &'static str {
    match reason {
        IctContractEnd::NotRenewed => "Termination not for cause",
        IctContractEnd::ProviderBreach => "Termination for cause: provider in breach",
        IctContractEnd::Impediments => "Termination for cause: impediments of the provider",
        IctContractEnd::DataWeaknesses => "Termination for cause: weaknesses in securing data",
        IctContractEnd::AuthorityRequest => {
            "Termination following a request by a competent authority"
        }
        IctContractEnd::Other => "Other",
    }
}

fn sensitivity(level: IctDataSensitivity) -> &'static str {
    match level {
        IctDataSensitivity::Low => "Low",
        IctDataSensitivity::Medium => "Medium",
        IctDataSensitivity::High => "High",
    }
}

fn reliance(level: IctReliance) -> &'static str {
    match level {
        IctReliance::NotSignificant => "Not significant",
        IctReliance::Low => "Low reliance",
        IctReliance::Material => "Material reliance",
        IctReliance::Full => "Full reliance",
    }
}

fn function_id(number: i32) -> String {
    format!("F{number}")
}

fn yes_no(answer: bool) -> &'static str {
    if answer { "Yes" } else { "No" }
}

fn criticality(answer: FunctionCriticality) -> &'static str {
    match answer {
        FunctionCriticality::Yes => "Yes",
        FunctionCriticality::No => "No",
        FunctionCriticality::NotAssessed => "Assessment not performed",
    }
}

fn impact(level: DiscontinuationImpact) -> &'static str {
    match level {
        DiscontinuationImpact::Low => "Low",
        DiscontinuationImpact::Medium => "Medium",
        DiscontinuationImpact::High => "High",
        DiscontinuationImpact::NotAssessed => "Assessment not performed",
    }
}

fn substitutability(level: IctSubstitutability) -> &'static str {
    match level {
        IctSubstitutability::NotSubstitutable => "Not substitutable",
        IctSubstitutability::HighlyComplex => "Highly complex substitutability",
        IctSubstitutability::MediumComplexity => "Medium complexity in terms of substitutability",
        IctSubstitutability::Easy => "Easily substitutable",
    }
}

/// The reasons of the closed list, in short: the regulation words them longer.
fn barrier(reason: IctSubstitutionBarrier) -> &'static str {
    match reason {
        IctSubstitutionBarrier::NoAlternatives => "Lack of real alternatives",
        IctSubstitutionBarrier::Migration => {
            "Difficulties in migrating or reintegrating data and workloads"
        }
        IctSubstitutionBarrier::Both => {
            "Lack of real alternatives, and difficulties in migrating or reintegrating"
        }
    }
}

fn reintegration(level: IctReintegration) -> &'static str {
    match level {
        IctReintegration::Easy => "Easy",
        IctReintegration::Difficult => "Difficult",
        IctReintegration::HighlyComplex => "Highly complex",
    }
}

fn alternatives(answer: IctAlternatives) -> &'static str {
    match answer {
        IctAlternatives::Yes => "Yes",
        IctAlternatives::No => "No",
        IctAlternatives::NotAssessed => "Assessment not performed",
    }
}

/// The identifier of the service in Annex III, which the instructions want without its name.
fn service(kind: IctServiceType) -> &'static str {
    use IctServiceType as Service;
    match kind {
        Service::S01 => "S01",
        Service::S02 => "S02",
        Service::S03 => "S03",
        Service::S04 => "S04",
        Service::S05 => "S05",
        Service::S06 => "S06",
        Service::S07 => "S07",
        Service::S08 => "S08",
        Service::S09 => "S09",
        Service::S10 => "S10",
        Service::S11 => "S11",
        Service::S12 => "S12",
        Service::S13 => "S13",
        Service::S14 => "S14",
        Service::S15 => "S15",
        Service::S16 => "S16",
        Service::S17 => "S17",
        Service::S18 => "S18",
        Service::S19 => "S19",
    }
}

/// A contract's types of service, or one empty value so that the contract keeps its row.
fn services(contract: &VendorIctContract) -> Vec<String> {
    if contract.services.is_empty() {
        vec![String::new()]
    } else {
        contract
            .services
            .iter()
            .map(|kind| service(*kind).to_owned())
            .collect()
    }
}

impl VendorIctProvider {
    /// The identification code and its type.
    fn code_cells(&self) -> [String; 2] {
        // A type without its code says nothing, except that a personal number is left out.
        if self.code.is_none() && !self.code_type.is_some_and(ProviderCodeType::is_personal) {
            return Default::default();
        }
        [text(self.code.as_ref()), option(self.code_type, code_type)]
    }

    /// The parent's code and its type: its own where it has no parent.
    fn parent_cells(&self) -> [String; 2] {
        match self.has_parent {
            None => Default::default(),
            Some(false) => self.code_cells(),
            Some(true) => [
                text(self.parent_code.as_ref()),
                option(self.parent_code_type, code_type),
            ],
        }
    }

    /// Its row in B_05.01, with the currency and the cost of its contracts.
    fn row(&self, legal_name: String, [currency, cost]: [String; 2]) -> Vec<String> {
        let [code, kind] = self.code_cells();
        let [parent, parent_kind] = self.parent_cells();
        let latin_name = if is_latin(&legal_name) {
            legal_name.clone()
        } else {
            text(self.latin_name.as_ref())
        };
        vec![
            code,
            kind,
            String::new(),
            String::new(),
            legal_name,
            latin_name,
            option(self.person, person),
            text(self.country.as_ref()),
            currency,
            cost,
            parent,
            parent_kind,
        ]
    }
}

impl Provider {
    /// The provider's identification code and its type.
    fn code(&self) -> [String; 2] {
        self.facts
            .as_ref()
            .map(VendorIctProvider::code_cells)
            .unwrap_or_default()
    }

    /// The yearly cost of all its contracts in one currency. It stays empty while one states no cost,
    /// unless that cost stands on the other level of an overarching arrangement with the provider.
    fn cost(&self) -> [String; 2] {
        let mut total = 0_i64;
        let mut currency = None;
        for contract in &self.contracts {
            let (Some(cost), Some(code)) = (contract.annual_cost, &contract.currency) else {
                if is_priced_elsewhere(contract, self.contracts.iter()) {
                    continue;
                }
                return Default::default();
            };
            if *currency.get_or_insert(code) != code {
                return Default::default();
            }
            total = total.saturating_add(cost);
        }
        // Every cost can stand on contracts of another provider.
        [text(currency), number(currency.map(|_| total))]
    }
}

fn each(register: &Register) -> impl Iterator<Item = (&Provider, &VendorIctContract)> {
    register.providers().flat_map(|vendor| {
        vendor
            .contracts
            .iter()
            .map(move |contract| (vendor, contract))
    })
}

fn entity(register: &Register) -> Rows<'_> {
    let entity = &register.entity;
    Box::new(iter::once(vec![
        text(entity.lei.as_ref()),
        text(entity.name.as_ref()),
        text(entity.country.as_ref()),
        option(entity.kind, entity_kind),
        text(entity.authority.as_ref()),
        // Only a report has a date.
        String::new(),
    ]))
}

fn contracts(register: &Register) -> Rows<'_> {
    Box::new(each(register).map(move |(_, contract)| {
        vec![
            contract.reference.clone(),
            arrangement(contract.arrangement).to_owned(),
            text(contract.overarching_reference.as_ref()),
            text(contract.currency.as_ref()),
            number(contract.annual_cost),
        ]
    }))
}

/// One row for each function and type of service. More countries than one take further rows, as the instructions
/// say: a shorter list repeats its last country there, so every row holds true for the contract.
fn contract_details(register: &Register) -> Rows<'_> {
    let lei = text(register.entity.lei.as_ref());
    Box::new(each(register).flat_map(move |(vendor, contract)| {
        let [code, kind] = vendor.code();
        let lei = lei.clone();
        let lists = [
            &contract.service_countries,
            &contract.storage_countries,
            &contract.processing_countries,
        ];
        let depth = lists
            .iter()
            .map(|list| list.len())
            .max()
            .unwrap_or(0)
            .max(1);
        let functions = if contract.functions.is_empty() {
            vec![String::new()]
        } else {
            contract
                .functions
                .iter()
                .copied()
                .map(function_id)
                .collect()
        };
        let services = services(contract);
        (0..functions.len() * services.len() * depth).map(move |row| {
            let [provision, storage, processing] =
                lists.map(|list| text(list.get(row % depth).or(list.last())));
            let pair = row / depth;
            vec![
                contract.reference.clone(),
                lei.clone(),
                code.clone(),
                kind.clone(),
                functions[pair / services.len()].clone(),
                services[pair % services.len()].clone(),
                number(contract.starts_on),
                if contract.is_open_ended {
                    NO_DATE.to_owned()
                } else {
                    number(contract.ends_on)
                },
                option(contract.end_reason, end_reason),
                number(contract.notice_days),
                number(contract.provider_notice_days),
                text(contract.governing_law.as_ref()),
                provision,
                option(contract.stores_data, yes_no),
                storage,
                processing,
                option(contract.sensitivity, sensitivity),
                option(contract.reliance, reliance),
            ]
        })
    }))
}

fn signing_entities(register: &Register) -> Rows<'_> {
    let lei = text(register.entity.lei.as_ref());
    Box::new(each(register).map(move |(_, contract)| vec![contract.reference.clone(), lei.clone()]))
}

fn signing_providers(register: &Register) -> Rows<'_> {
    Box::new(each(register).map(move |(vendor, contract)| {
        let [code, kind] = vendor.code();
        vec![contract.reference.clone(), code, kind]
    }))
}

fn users(register: &Register) -> Rows<'_> {
    let lei = text(register.entity.lei.as_ref());
    Box::new(each(register).map(move |(_, contract)| {
        vec![
            contract.reference.clone(),
            lei.clone(),
            "The financial entity making use of the ICT service(s) is not a branch".to_owned(),
            String::new(),
        ]
    }))
}

/// The direct providers, then the subcontractors behind their contracts. A company with a code takes
/// one row, however many vendors have it.
fn providers(register: &Register) -> Rows<'_> {
    let direct = register.providers().map(|vendor| {
        let unknown = VendorIctProvider::default();
        let facts = vendor.facts.as_ref().unwrap_or(&unknown);
        facts.row(text(vendor.legal_name.as_ref()), vendor.cost())
    });
    let mut known: BTreeSet<_> = register.providers().map(Provider::code).collect();
    let subcontractors = register
        .providers()
        .flat_map(|vendor| {
            vendor.subcontractors.iter().filter(|subcontractor| {
                vendor
                    .contracts
                    .iter()
                    .any(|contract| subcontractor.contracts.contains(&contract.reference))
            })
        })
        .filter(move |subcontractor| {
            subcontractor.provider.code.is_none()
                || known.insert(subcontractor.provider.code_cells())
        })
        .map(|subcontractor| {
            subcontractor
                .provider
                .row(subcontractor.name.clone(), Default::default())
        });
    Box::new(direct.chain(subcontractors))
}

/// For each contract and type of service the direct provider, then its subcontractors by rank.
fn supply_chain(register: &Register) -> Rows<'_> {
    Box::new(each(register).flat_map(|(vendor, contract)| {
        let row =
            |kind: Option<IctServiceType>, code: [String; 2], rank: usize, to: [String; 2]| {
                let ([code, code_kind], [recipient, recipient_kind]) = (code, to);
                vec![
                    contract.reference.clone(),
                    option(kind, service),
                    code,
                    code_kind,
                    rank.to_string(),
                    recipient,
                    recipient_kind,
                ]
            };
        let mut chain: Vec<_> = vendor
            .subcontractors
            .iter()
            .filter(|subcontractor| subcontractor.contracts.contains(&contract.reference))
            .map(|subcontractor| {
                let recipient = subcontractor.recipient_in(&vendor.subcontractors);
                let code = recipient.map_or_else(|| vendor.code(), |to| to.provider.code_cells());
                let rank = DIRECT_RANK + subcontractor.depth(&vendor.subcontractors);
                (rank, subcontractor, code)
            })
            .collect();
        chain.sort_by_key(|(rank, ..)| *rank);
        let mut kinds: Vec<_> = contract.services.iter().copied().map(Some).collect();
        if kinds.is_empty() {
            // The contract keeps its rows while nobody named its services.
            kinds.push(None);
        }
        let mut rows = Vec::new();
        for kind in kinds {
            rows.push(row(kind, vendor.code(), DIRECT_RANK, Default::default()));
            for (rank, subcontractor, recipient) in &chain {
                if kind.is_none_or(|kind| subcontractor.services.contains(&kind)) {
                    let code = subcontractor.provider.code_cells();
                    rows.push(row(kind, code, *rank, recipient.clone()));
                }
            }
        }
        // One that names none of the contract's services keeps a row without a service.
        for (rank, subcontractor, recipient) in &chain {
            if !contract.services.is_empty() && subcontractor.shared(contract).is_empty() {
                let code = subcontractor.provider.code_cells();
                rows.push(row(None, code, *rank, recipient.clone()));
            }
        }
        rows
    }))
}

fn functions(register: &Register) -> Rows<'_> {
    let lei = text(register.entity.lei.as_ref());
    Box::new(register.functions.items.iter().map(move |function| {
        vec![
            function.number.map(function_id).unwrap_or_default(),
            if function.is_support {
                "support functions".to_owned()
            } else {
                text(function.activity.as_ref())
            },
            function.name.clone(),
            lei.clone(),
            option(function.criticality, criticality),
            text(function.reasons.as_ref()),
            if function.criticality == Some(FunctionCriticality::NotAssessed) {
                NO_DATE.to_owned()
            } else {
                number(function.assessed_on)
            },
            number(function.recovery_time_hours),
            number(function.recovery_point_hours),
            option(function.impact, impact),
        ]
    }))
}

/// Only contracts that support a critical or important function have a place in this table. A
/// contract is assessed as a whole, so each of its types of service repeats the assessment.
fn assessments(register: &Register) -> Rows<'_> {
    Box::new(
        each(register)
            .filter(|(_, contract)| register.is_critical(contract) == Some(true))
            .flat_map(|(vendor, contract)| {
                let [code, kind] = vendor.code();
                services(contract).into_iter().map(move |service| {
                    vec![
                        contract.reference.clone(),
                        code.clone(),
                        kind.clone(),
                        service,
                        option(contract.substitutability, substitutability),
                        option(contract.substitution_barrier, barrier),
                        if contract.is_audited == Some(false) {
                            NO_DATE.to_owned()
                        } else {
                            number(contract.last_audit_on)
                        },
                        option(contract.has_exit_plan, yes_no),
                        option(contract.reintegration, reintegration),
                        option(contract.impact, impact),
                        option(contract.alternatives, alternatives),
                        text(contract.alternative_provider.as_ref()),
                    ]
                })
            }),
    )
}
