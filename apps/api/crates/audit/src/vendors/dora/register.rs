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
    pub(super) functions: Functions,
    /// Every vendor of the workspace, by name.
    vendors: Vec<Provider>,
    today: NaiveDate,
    /// The references more than one contract has.
    shared: BTreeSet<String>,
    overarching: BTreeSet<String>,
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
        let shared = uses
            .into_iter()
            .filter(|(_, count)| *count > 1)
            .map(|(reference, _)| reference.to_owned())
            .collect();
        Ok(Self {
            entity_revision,
            entity,
            functions,
            vendors,
            today: today(db).await?,
            shared,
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
        gaps::of_entity(&self.entity)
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
struct DoraRegisterVendor {
    id: String,
    name: String,
    status: VendorStatus,
    #[schema(required = true)]
    catalog_vendor_id: Option<String>,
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
            missing: gaps::of_function(function),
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
    Ok(Json(DoraRegister {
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
