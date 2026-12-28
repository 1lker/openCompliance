//! The companies of template B_05.01. One can be recorded for several vendors, as a subcontractor and
//! as the ultimate parent of others, and still has one row: its code is the key of the table. What
//! its records say differently is never guessed; it stays empty and is named as missing.

use std::collections::BTreeMap;

use super::{
    facts::{ProviderCodeType, ProviderPerson, VendorIctContract, VendorIctProvider, is_in_union},
    gaps::is_priced_elsewhere,
    register::{Provider, Register},
    subcontractors::VendorIctSubcontractor,
};

/// What the records of a company say about it.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(super) enum Fact<T> {
    #[default]
    Unknown,
    Known(T),
    /// Two records differ.
    Conflict,
}

impl<T: Copy + PartialEq> Fact<T> {
    fn add(&mut self, value: Option<T>) {
        let Some(value) = value else { return };
        *self = match *self {
            Self::Unknown => Self::Known(value),
            Self::Known(known) if known == value => return,
            _ => Self::Conflict,
        };
    }

    pub(super) fn known(self) -> Option<T> {
        match self {
            Self::Known(value) => Some(value),
            Self::Unknown | Self::Conflict => None,
        }
    }

    pub(super) fn is_unknown(self) -> bool {
        self == Self::Unknown
    }
}

/// The ultimate parent of a company.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Parent<'a> {
    Itself,
    Other(&'a str, Option<ProviderCodeType>),
}

/// The yearly cost of a direct provider's contracts.
pub(super) enum Cost<'a> {
    /// No contract, or one that states no cost.
    Unknown,
    Total(&'a str, i64),
    SeveralCurrencies,
}

#[derive(Clone, Default)]
pub(super) struct Company<'a> {
    pub(super) code: Option<&'a str>,
    pub(super) code_type: Fact<ProviderCodeType>,
    pub(super) name: Fact<&'a str>,
    pub(super) latin_name: Fact<&'a str>,
    pub(super) person: Fact<ProviderPerson>,
    pub(super) country: Fact<&'a str>,
    pub(super) parent: Fact<Parent<'a>>,
    /// The contracts with it as a direct provider.
    contracts: Vec<&'a VendorIctContract>,
}

impl<'a> Company<'a> {
    /// What one record says.
    fn of(name: Option<&'a str>, facts: Option<&'a VendorIctProvider>) -> Self {
        let mut company = Self::default();
        company.add(name, facts);
        company
    }

    fn add(&mut self, name: Option<&'a str>, facts: Option<&'a VendorIctProvider>) {
        self.name.add(name);
        let Some(facts) = facts else { return };
        self.code = facts.code.as_deref();
        // A type without its code says nothing, except that a personal number is left out.
        self.code_type.add(
            facts
                .code_type
                .filter(|kind| facts.code.is_some() || kind.is_personal()),
        );
        self.latin_name.add(facts.latin_name.as_deref());
        self.person.add(facts.person);
        self.country.add(facts.country.as_deref());
        self.parent.add(match facts.has_parent {
            None => None,
            Some(false) => Some(Parent::Itself),
            Some(true) => facts.parent_code.as_deref().map(|code| {
                if facts.code.as_deref() == Some(code) {
                    Parent::Itself
                } else {
                    Parent::Other(code, facts.parent_code_type)
                }
            }),
        });
    }

    /// What a company with another ultimate parent says about that parent.
    fn add_parent(&mut self, code: &'a str, facts: &'a VendorIctProvider) {
        self.code = Some(code);
        self.code_type.add(facts.parent_code_type);
        self.name.add(facts.parent_name.as_deref());
        self.latin_name.add(facts.parent_latin_name.as_deref());
        self.person.add(Some(ProviderPerson::Legal));
        self.country.add(facts.parent_country.as_deref());
        self.parent.add(Some(Parent::Itself));
    }

    pub(super) fn has_conflict(&self) -> bool {
        self.code_type == Fact::Conflict
            || self.name == Fact::Conflict
            || self.latin_name == Fact::Conflict
            || self.person == Fact::Conflict
            || self.country == Fact::Conflict
            || self.parent == Fact::Conflict
    }

    /// Whether it is a company established outside the Union, which only an LEI identifies.
    pub(super) fn needs_lei(&self) -> bool {
        self.person == Fact::Known(ProviderPerson::Legal)
            && self
                .country
                .known()
                .is_some_and(|country| !is_in_union(country))
    }

    /// The cost of all its contracts. It is unknown while one states none, unless that cost stands on
    /// the other level of an overarching arrangement with the company.
    pub(super) fn cost(&self) -> Cost<'a> {
        let mut total = None;
        for contract in &self.contracts {
            let (Some(cost), Some(code)) = (contract.annual_cost, contract.currency.as_deref())
            else {
                if is_priced_elsewhere(contract, self.contracts.iter().copied()) {
                    continue;
                }
                return Cost::Unknown;
            };
            let (currency, sum) = total.unwrap_or((code, 0_i64));
            if currency != code {
                return Cost::SeveralCurrencies;
            }
            total = Some((currency, sum.saturating_add(cost)));
        }
        // Every cost can stand on contracts of another provider.
        total.map_or(Cost::Unknown, |(currency, sum)| Cost::Total(currency, sum))
    }
}

/// Every company the register names, with what all its records say together.
#[derive(Default)]
pub(super) struct Companies<'a> {
    list: Vec<Company<'a>>,
    by_code: BTreeMap<&'a str, usize>,
}

impl<'a> Companies<'a> {
    /// The direct providers, the subcontractors behind their contracts, and the parents of both.
    pub(super) fn of(register: &'a Register) -> Self {
        let mut companies = Self::default();
        for vendor in register.providers() {
            let company = companies.record(vendor.legal_name.as_deref(), vendor.facts.as_ref());
            company.contracts.extend(&vendor.contracts);
        }
        let subcontractors = || register.providers().flat_map(Provider::chained);
        for subcontractor in subcontractors() {
            companies.record(Some(&subcontractor.name), Some(&subcontractor.provider));
        }
        let facts = register
            .providers()
            .filter_map(|vendor| vendor.facts.as_ref())
            .chain(subcontractors().map(|subcontractor| &subcontractor.provider));
        for facts in facts {
            if facts.has_parent == Some(true)
                && let Some(code) = facts.parent_code.as_deref()
                && facts.code.as_deref() != Some(code)
            {
                companies.entry(Some(code)).add_parent(code, facts);
            }
        }
        companies
    }

    /// The company with this code, or a new one: without a code nobody knows whether two are the same.
    fn entry(&mut self, code: Option<&'a str>) -> &mut Company<'a> {
        let next = self.list.len();
        let at = code.map_or(next, |code| *self.by_code.entry(code).or_insert(next));
        if at == next {
            self.list.push(Company::default());
        }
        &mut self.list[at]
    }

    fn record(
        &mut self,
        name: Option<&'a str>,
        facts: Option<&'a VendorIctProvider>,
    ) -> &mut Company<'a> {
        let company = self.entry(facts.and_then(|facts| facts.code.as_deref()));
        company.add(name, facts);
        company
    }

    pub(super) fn by_code(&self, code: &str) -> Option<&Company<'a>> {
        self.by_code.get(code).map(|at| &self.list[*at])
    }

    /// The company of a vendor, with what its other records say.
    pub(super) fn of_vendor(&self, vendor: &'a Provider) -> Company<'a> {
        let code = vendor
            .facts
            .as_ref()
            .and_then(|facts| facts.code.as_deref());
        code.and_then(|code| self.by_code(code)).map_or_else(
            || {
                let mut company = Company::of(vendor.legal_name.as_deref(), vendor.facts.as_ref());
                company.contracts.extend(&vendor.contracts);
                company
            },
            Company::clone,
        )
    }

    /// The company of a subcontractor, with what its other records say.
    pub(super) fn of_subcontractor(
        &self,
        subcontractor: &'a VendorIctSubcontractor,
    ) -> Company<'a> {
        let code = subcontractor.provider.code.as_deref();
        code.and_then(|code| self.by_code(code)).map_or_else(
            || Company::of(Some(&subcontractor.name), Some(&subcontractor.provider)),
            Company::clone,
        )
    }

    pub(super) fn into_list(self) -> Vec<Company<'a>> {
        self.list
    }
}
