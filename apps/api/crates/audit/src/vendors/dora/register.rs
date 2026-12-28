//! The register on the screen: every contract for ICT services and what it still lacks.

use std::collections::{BTreeMap, BTreeSet};

use axum::{Json, extract::State, http::HeaderMap};
use chrono::NaiveDate;
use serde::Serialize;
use sqlx::{PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    super::{VendorStatus, sections::Section, today},
    companies::Companies,
    entity::{self, DoraEntity},
    facts::{IctArrangement, VendorIctContract, VendorIctProvider, countries},
    functions::{self, DoraFunction, FunctionCriticality, Functions},
    gaps::{self, DoraGap, Links},
    group::{self, DoraGroupUnit, Group, GroupCompanyKind, MAINTAINER},
    subcontractors::{self, VendorIctSubcontractor},
};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    errors,
};

/// A vendor with what the register holds about it.
pub(super) struct Provider {
    pub(super) id: i64,
    pub(super) name: String,
    pub(super) status: VendorStatus,
    pub(super) catalog_vendor_id: Option<String>,
    pub(super) legal_name: Option<String>,
    pub(super) facts: Option<VendorIctProvider>,
    pub(super) contracts: Vec<VendorIctContract>,
    pub(super) subcontractors: Vec<VendorIctSubcontractor>,
}

pub(super) struct Register {
    pub(super) entity_revision: i32,
    pub(super) entity: DoraEntity,
    /// When the entity was first recorded and when it was last changed.
    pub(super) entity_dates: Option<(NaiveDate, NaiveDate)>,
    pub(super) group: Group,
    pub(super) functions: Functions,
    /// Every vendor of the workspace, by name.
    vendors: Vec<Provider>,
    today: NaiveDate,
    /// The references more than one contract has.
    shared: BTreeSet<String>,
    references: BTreeSet<String>,
    overarching: BTreeSet<String>,
}

/// Who uses a contract's services: a company, or a branch of it.
pub(super) struct User<'a> {
    /// The company's number; none while nobody said who uses them.
    company: Option<i32>,
    pub(super) lei: Option<&'a String>,
    pub(super) branch: Option<&'a DoraGroupUnit>,
}

type VendorRow = (
    i64,
    String,
    VendorStatus,
    Option<String>,
    Option<String>,
    Option<DbJson<Vec<VendorIctContract>>>,
    Option<DbJson<Vec<VendorIctProvider>>>,
    Option<DbJson<Vec<VendorIctSubcontractor>>>,
);

impl Register {
    pub(super) async fn load(db: &mut PgConnection, workspace_id: &str) -> Result<Self, AppError> {
        let (entity_revision, entity) = entity::latest(db, workspace_id).await?;
        let entity_dates = entity::dates(db, workspace_id).await?;
        let group = group::latest(db, workspace_id).await?;
        let functions = functions::latest(db, workspace_id).await?;
        let vendors: Vec<_> = sqlx::query_as::<_, VendorRow>(
            "SELECT v.vendor_id, v.name, v.status, created.catalog_vendor_id, v.legal_entity,
                    contracts.items, provider.items, subcontractors.items
             FROM vendor_current v
             JOIN vendors created
               ON (created.workspace_id, created.id) = (v.workspace_id, v.vendor_id)
             LEFT JOIN LATERAL (
                 SELECT s.items FROM vendor_section_revisions s
                 WHERE s.workspace_id=v.workspace_id AND s.vendor_id=v.vendor_id AND s.section=$2
                 ORDER BY s.revision DESC LIMIT 1
             ) contracts ON true
             LEFT JOIN LATERAL (
                 SELECT s.items FROM vendor_section_revisions s
                 WHERE s.workspace_id=v.workspace_id AND s.vendor_id=v.vendor_id AND s.section=$3
                 ORDER BY s.revision DESC LIMIT 1
             ) provider ON true
             LEFT JOIN LATERAL (
                 SELECT s.items FROM vendor_section_revisions s
                 WHERE s.workspace_id=v.workspace_id AND s.vendor_id=v.vendor_id AND s.section=$4
                 ORDER BY s.revision DESC LIMIT 1
             ) subcontractors ON true
             WHERE v.workspace_id=$1
             ORDER BY lower(v.name), v.vendor_id",
        )
        .bind(workspace_id)
        .bind(VendorIctContract::NAME)
        .bind(VendorIctProvider::NAME)
        .bind(VendorIctSubcontractor::NAME)
        .fetch_all(&mut *db)
        .await
        .map_err(errors::database_unavailable)?
        .into_iter()
        .map(
            |(
                id,
                name,
                status,
                catalog_vendor_id,
                legal_name,
                contracts,
                facts,
                subcontractors,
            )| Provider {
                id,
                name,
                status,
                catalog_vendor_id,
                legal_name,
                facts: facts.and_then(|DbJson(items)| items.into_iter().next()),
                contracts: contracts.map(|DbJson(items)| items).unwrap_or_default(),
                subcontractors: subcontractors
                    .map(|DbJson(items)| items)
                    .unwrap_or_default(),
            },
        )
        .collect();
        let mut uses = BTreeMap::<&str, usize>::new();
        let mut overarching = BTreeSet::new();
        for contract in vendors.iter().flat_map(|vendor| &vendor.contracts) {
            *uses.entry(&contract.reference).or_default() += 1;
            if contract.arrangement == IctArrangement::Overarching {
                overarching.insert(contract.reference.clone());
            }
        }
        let references = uses.keys().map(|&reference| reference.to_owned()).collect();
        let shared = uses
            .into_iter()
            .filter(|(_, count)| *count > 1)
            .map(|(reference, _)| reference.to_owned())
            .collect();
        Ok(Self {
            entity_revision,
            entity,
            entity_dates,
            group,
            functions,
            vendors,
            today: today(db).await?,
            shared,
            references,
            overarching,
        })
    }

    /// The vendors the register is about: those with a contract for ICT services.
    pub(super) fn providers(&self) -> impl Iterator<Item = &Provider> {
        self.vendors
            .iter()
            .filter(|vendor| !vendor.contracts.is_empty())
    }

    pub(super) fn entity_gaps(&self) -> Vec<DoraGap> {
        gaps::of_entity(
            &self.entity,
            self.group.has_companies(),
            self.has_rival_parents(),
        )
    }

    pub(super) fn unit_gaps(&self, unit: &DoraGroupUnit) -> Vec<DoraGap> {
        gaps::of_unit(unit, self.has_rival_parents())
    }

    /// Whether several companies are recorded as the ultimate parent. A group without other
    /// companies has nobody beside the entity.
    fn has_rival_parents(&self) -> bool {
        self.group
            .companies()
            .map(|unit| unit.place)
            .chain([self.entity.place])
            .filter(|place| place.is_ultimate_parent)
            .count()
            > 1
    }

    pub(super) fn function_gaps(&self, function: &DoraFunction) -> Vec<DoraGap> {
        gaps::of_function(function, self.group.has_companies())
    }

    /// The LEI of a company by its number.
    pub(super) fn lei(&self, company: i32) -> Option<&String> {
        if company == MAINTAINER {
            self.entity.lei.as_ref()
        } else {
            self.group.unit(company).and_then(|unit| unit.code.as_ref())
        }
    }

    /// The company of a record that names one. A register without other companies has only the
    /// entity itself.
    pub(super) fn company(&self, named: Option<i32>) -> Option<i32> {
        named.or_else(|| (!self.group.has_companies()).then_some(MAINTAINER))
    }

    /// Who uses the contract's services. One user without an LEI while nobody said who it is.
    pub(super) fn users(&self, contract: &VendorIctContract) -> Vec<User<'_>> {
        if contract.users.is_empty() {
            let company = self.group.items.is_empty().then_some(MAINTAINER);
            return vec![User {
                company,
                lei: company.and_then(|company| self.lei(company)),
                branch: None,
            }];
        }
        contract
            .users
            .iter()
            .map(|number| {
                let branch = self.group.unit(*number).filter(|unit| unit.is_branch);
                let company = branch.map_or(Some(*number), |branch| branch.place.parent);
                User {
                    company,
                    lei: company.and_then(|company| self.lei(company)),
                    branch,
                }
            })
            .collect()
    }

    /// Each company that uses the contract with its own functions there. A branch belongs to its
    /// head office.
    pub(super) fn user_functions(
        &self,
        contract: &VendorIctContract,
    ) -> Vec<(Option<&String>, Vec<i32>)> {
        let mut seen = BTreeSet::new();
        self.users(contract)
            .into_iter()
            .filter(|user| seen.insert(user.company))
            .map(|user| {
                let own = self
                    .functions
                    .items
                    .iter()
                    .filter(|function| {
                        user.company.is_none() || self.company(function.company) == user.company
                    })
                    .filter_map(|function| function.number)
                    .filter(|number| contract.functions.contains(number))
                    .collect();
                (user.lei, own)
            })
            .collect()
    }

    /// Whether the vendor is a company of the same group, found by its LEI, and if so whether it is a
    /// financial entity.
    pub(super) fn group_company(&self, vendor: &Provider) -> Option<bool> {
        if !self.group.has_companies() {
            return None;
        }
        let code = vendor.facts.as_ref()?.code.as_ref()?;
        if self.entity.lei.as_ref() == Some(code) {
            return Some(true);
        }
        self.group
            .companies()
            .find(|unit| unit.code.as_ref() == Some(code))
            .map(|unit| matches!(unit.kind, Some(GroupCompanyKind::Financial(_))))
    }

    /// Whether the contract supports a critical or important function: what its functions say, or
    /// the answer on the contract while it names none. Nothing while that is not known.
    pub(super) fn is_critical(&self, contract: &VendorIctContract) -> Option<bool> {
        if contract.functions.is_empty() {
            return contract.supports_critical;
        }
        let answers: Vec<_> = self
            .functions
            .items
            .iter()
            .filter(|function| {
                function
                    .number
                    .is_some_and(|number| contract.functions.contains(&number))
            })
            .map(|function| function.criticality)
            .collect();
        if answers.contains(&Some(FunctionCriticality::Yes)) {
            Some(true)
        } else if answers
            .iter()
            .all(|answer| *answer == Some(FunctionCriticality::No))
        {
            Some(false)
        } else {
            None
        }
    }

    /// What the vendor's contract lacks.
    pub(super) fn contract_gaps(
        &self,
        vendor: &Provider,
        contract: &VendorIctContract,
    ) -> Vec<DoraGap> {
        let user_functions = self.user_functions(contract);
        let paired: BTreeSet<_> = user_functions.iter().flat_map(|(_, own)| own).collect();
        gaps::of_contract(
            contract,
            self.today,
            self.is_critical(contract),
            &Links {
                is_shared: self.shared.contains(&contract.reference),
                has_overarching: contract
                    .overarching_reference
                    .as_ref()
                    .is_some_and(|reference| self.overarching.contains(reference)),
                is_priced_elsewhere: gaps::is_priced_elsewhere(
                    contract,
                    self.vendors.iter().flat_map(|vendor| &vendor.contracts),
                ),
                has_subcontractor: vendor
                    .subcontractors
                    .iter()
                    .any(|subcontractor| subcontractor.contracts.contains(&contract.reference)),
                is_intra_group: self.group_company(vendor).is_some(),
                lacks_signer: self.company(contract.signed_by).is_none(),
                lacks_users: contract.users.is_empty() && !self.group.items.is_empty(),
                has_foreign_functions: user_functions.iter().any(|(_, own)| own.is_empty())
                    || paired.len() < contract.functions.len(),
                has_lost_link: contract
                    .linked_contracts
                    .iter()
                    .any(|reference| !self.references.contains(reference)),
            },
        )
    }
}

impl Provider {
    /// The subcontractors that work under one of its contracts.
    pub(super) fn chained(&self) -> impl Iterator<Item = &VendorIctSubcontractor> {
        self.subcontractors.iter().filter(|subcontractor| {
            self.contracts
                .iter()
                .any(|contract| subcontractor.contracts.contains(&contract.reference))
        })
    }

    pub(super) fn gaps(&self, companies: &Companies) -> Vec<DoraGap> {
        gaps::of_provider(&companies.of_vendor(self), companies)
    }

    /// Each subcontractor with what it lacks.
    pub(super) fn subcontractor_gaps(
        &self,
        companies: &Companies,
    ) -> Vec<(&VendorIctSubcontractor, Vec<DoraGap>)> {
        let unlinked = subcontractors::unlinked(&self.subcontractors, &self.contracts);
        self.subcontractors
            .iter()
            .map(|subcontractor| {
                let company = companies.of_subcontractor(subcontractor);
                let mut gaps = gaps::of_company(&company, companies);
                gaps.extend(gaps::of_chain(
                    subcontractor,
                    &self.contracts,
                    !unlinked.contains(subcontractor.name.as_str()),
                ));
                (subcontractor, gaps)
            })
            .collect()
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct DoraRegisterContract {
    reference: String,
    /// What its functions say, or the answer on the contract; null while that is not known.
    #[schema(required = true)]
    supports_critical: Option<bool>,
    missing: Vec<DoraGap>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct DoraRegisterSubcontractor {
    name: String,
    missing: Vec<DoraGap>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct DoraRegisterFunction {
    function: DoraFunction,
    missing: Vec<DoraGap>,
    /// How many contracts name it. A function that a contract names cannot be removed.
    contracts: usize,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct DoraRegisterUnit {
    unit: DoraGroupUnit,
    missing: Vec<DoraGap>,
    /// Another record names it, so it cannot be removed.
    is_in_use: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct DoraRegisterVendor {
    id: String,
    name: String,
    status: VendorStatus,
    #[schema(required = true)]
    catalog_vendor_id: Option<String>,
    /// Its LEI is that of a company of the group.
    is_intra_group: bool,
    /// What is missing about the provider itself; empty for a vendor without a contract.
    missing: Vec<DoraGap>,
    contracts: Vec<DoraRegisterContract>,
    /// Its subcontractors; empty for a vendor without a contract.
    subcontractors: Vec<DoraRegisterSubcontractor>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DoraRegister {
    access: Member,
    entity: DoraEntity,
    /// Pass it as expectedRevision when the entity is replaced; zero while nothing is recorded.
    entity_revision: i32,
    entity_missing: Vec<DoraGap>,
    /// The other companies of its group, and the branches of all of them.
    group: Vec<DoraRegisterUnit>,
    /// Pass it as expectedRevision when the group is replaced; zero while none was recorded.
    group_revision: i32,
    functions: Vec<DoraRegisterFunction>,
    /// Pass it as expectedRevision when the functions are replaced; zero while none was recorded.
    function_revision: i32,
    /// Vendors with a contract for ICT services, by name.
    vendors: Vec<DoraRegisterVendor>,
    /// Approved vendors and vendors in use without such a contract, by name. Some may provide no
    /// ICT service at all.
    without_contract: Vec<DoraRegisterVendor>,
    /// References of the overarching contracts, for a subsequent one to name.
    overarching_references: BTreeSet<String>,
    /// ISO 3166-1 alpha-2 codes a country field takes.
    countries: Vec<&'static str>,
}

#[utoipa::path(
    get, path = "/api/vendors/dora-register", operation_id = "getDoraRegister",
    responses(
        (status = 200, description = "The register of information of DORA Article 28(3) as far as the workspace holds it, and the facts it lacks. It says nothing about whether an authority would accept it.", body = DoraRegister),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 500, description = "Database unavailable", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<DoraRegister>, AppError> {
    let (mut tx, access) = access::guard(&state, &headers).await?;
    let register = Register::load(&mut tx, &access.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let companies = Companies::of(&register);
    let vendor = |vendor: &Provider| DoraRegisterVendor {
        id: vendor.id.to_string(),
        name: vendor.name.clone(),
        status: vendor.status,
        catalog_vendor_id: vendor.catalog_vendor_id.clone(),
        is_intra_group: register.group_company(vendor).is_some(),
        missing: if vendor.contracts.is_empty() {
            Vec::new()
        } else {
            vendor.gaps(&companies)
        },
        contracts: vendor
            .contracts
            .iter()
            .map(|contract| DoraRegisterContract {
                reference: contract.reference.clone(),
                supports_critical: register.is_critical(contract),
                missing: register.contract_gaps(vendor, contract),
            })
            .collect(),
        subcontractors: if vendor.contracts.is_empty() {
            Vec::new()
        } else {
            vendor
                .subcontractor_gaps(&companies)
                .into_iter()
                .map(|(subcontractor, missing)| DoraRegisterSubcontractor {
                    name: subcontractor.name.clone(),
                    missing,
                })
                .collect()
        },
    };
    let functions = register
        .functions
        .items
        .iter()
        .map(|function| DoraRegisterFunction {
            missing: register.function_gaps(function),
            contracts: register
                .providers()
                .flat_map(|vendor| &vendor.contracts)
                .filter(|contract| {
                    function
                        .number
                        .is_some_and(|number| contract.functions.contains(&number))
                })
                .count(),
            function: function.clone(),
        })
        .collect();
    let named: BTreeSet<_> = register
        .vendors
        .iter()
        .flat_map(|vendor| &vendor.contracts)
        .flat_map(|contract| contract.users.iter().copied().chain(contract.signed_by))
        .chain(
            register
                .functions
                .items
                .iter()
                .filter_map(|item| item.company),
        )
        .chain(
            register
                .group
                .items
                .iter()
                .filter_map(|unit| unit.place.parent),
        )
        .chain(register.entity.place.parent)
        .collect();
    let group = register
        .group
        .items
        .iter()
        .map(|unit| DoraRegisterUnit {
            missing: register.unit_gaps(unit),
            is_in_use: unit.number.is_some_and(|number| named.contains(&number)),
            unit: unit.clone(),
        })
        .collect();
    Ok(Json(DoraRegister {
        group,
        group_revision: register.group.revision,
        functions,
        function_revision: register.functions.revision,
        entity_missing: register.entity_gaps(),
        vendors: register.providers().map(vendor).collect(),
        without_contract: register
            .vendors
            .iter()
            .filter(|vendor| {
                vendor.contracts.is_empty()
                    && matches!(vendor.status, VendorStatus::Approved | VendorStatus::InUse)
            })
            .map(vendor)
            .collect(),
        overarching_references: register.overarching,
        countries: countries(),
        entity_revision: register.entity_revision,
        entity: register.entity,
        access,
    }))
}
