//! The subcontractors behind a vendor's ICT services (template B_05.02): those whose disruption
//! would harm a service that supports a critical or important function. They are a section of the
//! vendor, and each serves the vendor itself or another of its subcontractors.

use std::collections::BTreeSet;

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    super::sections::{self, ReplaceVendorSection, Section, VendorSection},
    facts::{IctServiceType, VendorIctContract, VendorIctProvider, optional_line},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::Member,
    errors::{conflict, invalid},
    limits::TITLE_MAX,
    validation::single_line_text,
};

/// The most contracts one can work under: as many as a vendor can have.
const CONTRACTS_MAX: usize = 100;

/// One subcontractor of the vendor.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VendorIctSubcontractor {
    /// Its registered name, which no other subcontractor of the vendor has.
    pub(super) name: String,
    pub(super) provider: VendorIctProvider,
    /// References of the vendor's contracts it works under.
    #[schema(max_items = 100)]
    pub(super) contracts: Vec<String>,
    #[schema(max_items = 19)]
    pub(super) services: Vec<IctServiceType>,
    /// The name of the subcontractor it serves; null for the vendor itself.
    pub(super) recipient: Option<String>,
}

impl VendorIctSubcontractor {
    /// The services it supports among those of the contract.
    pub(super) fn shared(&self, contract: &VendorIctContract) -> Vec<IctServiceType> {
        contract
            .services
            .iter()
            .copied()
            .filter(|service| {
                self.contracts.contains(&contract.reference) && self.services.contains(service)
            })
            .collect()
    }

    /// The subcontractor it serves; nothing where that is the vendor.
    pub(super) fn recipient_in<'a>(&self, all: &'a [Self]) -> Option<&'a Self> {
        let name = self.recipient.as_ref()?;
        all.iter().find(|other| other.name == *name)
    }

    /// How many steps it stands below the vendor. A chain that never ends counts past `all`.
    pub(super) fn depth(&self, all: &[Self]) -> usize {
        let mut depth = 1;
        let mut at = self;
        while let Some(recipient) = at.recipient_in(all) {
            depth += 1;
            if depth > all.len() {
                break;
            }
            at = recipient;
        }
        depth
    }

    fn check(&mut self) -> Result<(), AppError> {
        self.name = single_line_text(&self.name, TITLE_MAX).ok_or_else(invalid)?;
        self.provider.check()?;
        optional_line(&mut self.recipient)?;
        self.services.sort_unstable();
        self.services.dedup();
        for reference in &mut self.contracts {
            *reference = single_line_text(reference, TITLE_MAX).ok_or_else(invalid)?;
        }
        self.contracts.sort_unstable();
        self.contracts.dedup();
        if self.contracts.len() > CONTRACTS_MAX {
            return Err(invalid());
        }
        Ok(())
    }
}

impl Section for VendorIctSubcontractor {
    const NAME: &'static str = "ict_subcontractors";
    async fn validate(
        _: &mut PgConnection,
        _: &Member,
        items: &mut [Self],
        _: &[Self],
    ) -> Result<(), AppError> {
        for item in &mut *items {
            item.check()?;
        }
        let names: BTreeSet<_> = items.iter().map(|item| &item.name).collect();
        if names.len() < items.len() {
            return Err(invalid());
        }
        if items
            .iter()
            .filter_map(|item| item.recipient.as_ref())
            .any(|name| !names.contains(name))
        {
            return Err(conflict(ErrorCode::DoraSubcontractorInUse));
        }
        // A chain has to end at the vendor.
        if items.iter().any(|item| is_circular(item, items)) {
            return Err(invalid());
        }
        Ok(())
    }
}

/// Whether following the recipients from `item` never reaches the vendor.
fn is_circular(item: &VendorIctSubcontractor, all: &[VendorIctSubcontractor]) -> bool {
    let mut at = item;
    for _ in 0..all.len() {
        match at.recipient_in(all) {
            Some(recipient) => at = recipient,
            None => return false,
        }
    }
    true
}

#[utoipa::path(
    get, path = "/api/vendors/{id}/ict-subcontractors", operation_id = "listVendorIctSubcontractors",
    params(("id" = String, Path, description = "Vendor ID")),
    responses(
        (status = 200, description = "The vendor's subcontractors, as the DORA register of information asks for them.", body = inline(VendorSection<VendorIctSubcontractor>)),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Record unavailable in this workspace", body = ApiError),
        (status = 500, description = "Database unavailable", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<VendorSection<VendorIctSubcontractor>>, AppError> {
    sections::read(state, headers, id).await
}

#[utoipa::path(
    put, path = "/api/vendors/{id}/ict-subcontractors", operation_id = "replaceVendorIctSubcontractors",
    params(("id" = String, Path, description = "Vendor ID")),
    request_body = inline(ReplaceVendorSection<VendorIctSubcontractor>),
    responses(
        (status = 200, description = "Section saved or replayed", body = inline(VendorSection<VendorIctSubcontractor>)),
        (status = 400, description = "Invalid input, a wrong LEI, a passport or national number, two subcontractors with one name, or a chain that never reaches the vendor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Record unavailable in this workspace", body = ApiError),
        (status = 409, description = "Stale section, reused request, ended vendor, or a recipient that is not in the list (`dora_subcontractor_in_use`)", body = ApiError),
        (status = 500, description = "Database unavailable", body = ApiError)
    )
)]
pub async fn replace(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Result<Json<ReplaceVendorSection<VendorIctSubcontractor>>, JsonRejection>,
) -> Result<Json<VendorSection<VendorIctSubcontractor>>, AppError> {
    sections::replace(state, headers, id, payload).await
}
