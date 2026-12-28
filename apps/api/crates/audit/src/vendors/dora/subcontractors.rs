//! The subcontractors behind a vendor's ICT services (template B_05.02): those whose disruption
//! would harm a service that supports a critical or important function. They are a section of the
//! vendor, and each serves the vendor itself or another of its subcontractors.

use std::collections::{BTreeMap, BTreeSet};

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    super::sections::{self, ReplaceVendorSection, Saved, Section, VendorSection},
    facts::{IctServiceType, VendorIctContract, VendorIctProvider},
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
    /// Whether it serves the vendor itself.
    pub(super) serves_vendor: bool,
    /// The names of the subcontractors it serves.
    #[schema(max_items = 99)]
    pub(super) recipients: Vec<String>,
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

    fn check(&mut self) -> Result<(), AppError> {
        self.name = single_line_text(&self.name, TITLE_MAX).ok_or_else(invalid)?;
        self.provider.check()?;
        self.services.sort_unstable();
        self.services.dedup();
        for reference in &mut self.contracts {
            *reference = single_line_text(reference, TITLE_MAX).ok_or_else(invalid)?;
        }
        for name in &mut self.recipients {
            *name = single_line_text(name, TITLE_MAX).ok_or_else(invalid)?;
        }
        for list in [&mut self.contracts, &mut self.recipients] {
            list.sort_unstable();
            list.dedup();
        }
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
            .flat_map(|item| &item.recipients)
            .any(|name| !names.contains(name))
        {
            return Err(conflict(ErrorCode::DoraSubcontractorInUse));
        }
        if is_circular(items) {
            return Err(invalid());
        }
        Ok(())
    }
}

/// Whether one serves itself, through others or not.
fn is_circular(items: &[VendorIctSubcontractor]) -> bool {
    let mut settled = BTreeSet::new();
    let mut left: Vec<_> = items.iter().collect();
    while !left.is_empty() {
        let before = left.len();
        left.retain(|item| {
            let is_settled = item
                .recipients
                .iter()
                .all(|name| settled.contains(name.as_str()));
            if is_settled {
                settled.insert(item.name.as_str());
            }
            !is_settled
        });
        if left.len() == before {
            return true;
        }
    }
    false
}

/// Who a subcontractor serves in one contract and type of service.
#[derive(Clone, Copy)]
pub(super) enum Recipient<'a> {
    Vendor,
    Subcontractor(&'a VendorIctSubcontractor),
    /// Nobody it names has a part in the same contract and service.
    Unknown,
}

/// One link of a supply chain.
pub(super) struct Link<'a> {
    pub(super) subcontractor: &'a VendorIctSubcontractor,
    pub(super) recipient: Recipient<'a>,
    /// How many steps it stands below the vendor; none where nobody knows.
    pub(super) depth: Option<usize>,
}

type Members<'a> = BTreeMap<&'a str, &'a VendorIctSubcontractor>;

/// The subcontractors that have a part in one contract and type of service. Without a `service`, the
/// contract names none yet and all of its subcontractors count.
fn members<'a>(
    all: &'a [VendorIctSubcontractor],
    reference: &String,
    service: Option<IctServiceType>,
) -> Members<'a> {
    all.iter()
        .filter(|item| {
            item.contracts.contains(reference)
                && service.is_none_or(|service| item.services.contains(&service))
        })
        .map(|item| (item.name.as_str(), item))
        .collect()
}

/// Those of the members that serve the vendor, through others or not.
fn linked<'a>(members: &Members<'a>) -> BTreeSet<&'a str> {
    let mut linked = BTreeSet::new();
    let mut left: Vec<_> = members.values().collect();
    loop {
        let before = left.len();
        left.retain(|item| {
            let is_linked = item.serves_vendor
                || item
                    .recipients
                    .iter()
                    .any(|name| linked.contains(name.as_str()));
            if is_linked {
                linked.insert(item.name.as_str());
            }
            !is_linked
        });
        if left.len() == before {
            return linked;
        }
    }
}

/// The chain behind one contract and type of service, nearest to the vendor first. `all` holds no
/// circle.
pub(super) fn chain<'a>(
    all: &'a [VendorIctSubcontractor],
    reference: &String,
    service: Option<IctServiceType>,
) -> Vec<Link<'a>> {
    let members = members(all, reference, service);
    let mut links = Vec::new();
    // Those that serve the vendor, then those that serve them, and so on: one can stand at several depths.
    let mut level: BTreeSet<&str> = members
        .values()
        .filter(|item| item.serves_vendor)
        .map(|item| item.name.as_str())
        .collect();
    links.extend(level.iter().map(|name| Link {
        subcontractor: members[name],
        recipient: Recipient::Vendor,
        depth: Some(1),
    }));
    let mut depth = 1;
    while !level.is_empty() {
        depth += 1;
        let mut next = BTreeSet::new();
        for item in members.values() {
            for recipient in &item.recipients {
                if level.contains(recipient.as_str()) {
                    next.insert(item.name.as_str());
                    links.push(Link {
                        subcontractor: item,
                        recipient: Recipient::Subcontractor(members[recipient.as_str()]),
                        depth: Some(depth),
                    });
                }
            }
        }
        level = next;
    }
    let linked = linked(&members);
    links.extend(
        members
            .iter()
            .filter(|(name, _)| !linked.contains(*name))
            .map(|(_, item)| Link {
                subcontractor: item,
                recipient: Recipient::Unknown,
                depth: None,
            }),
    );
    links
}

/// The names of the subcontractors whose place in one of the contracts and services is unknown, or
/// that name a recipient with which they share none, so that no row can hold it.
pub(super) fn unlinked<'a>(
    all: &'a [VendorIctSubcontractor],
    contracts: &[VendorIctContract],
) -> BTreeSet<&'a str> {
    let by_name: BTreeMap<_, _> = all.iter().map(|item| (item.name.as_str(), item)).collect();
    let is_met = |item: &VendorIctSubcontractor, recipient: &VendorIctSubcontractor| {
        contracts.iter().any(|contract| {
            item.contracts.contains(&contract.reference)
                && recipient.contracts.contains(&contract.reference)
                && (contract.services.is_empty()
                    || item
                        .shared(contract)
                        .iter()
                        .any(|service| recipient.services.contains(service)))
        })
    };
    let without_recipient = all
        .iter()
        .filter(|item| {
            item.recipients.iter().any(|name| {
                by_name
                    .get(name.as_str())
                    .is_none_or(|to| !is_met(item, to))
            })
        })
        .map(|item| item.name.as_str());
    contracts
        .iter()
        .flat_map(|contract| {
            let services: Vec<_> = if contract.services.is_empty() {
                vec![None]
            } else {
                contract.services.iter().copied().map(Some).collect()
            };
            services.into_iter().flat_map(|service| {
                let members = members(all, &contract.reference, service);
                let linked = linked(&members);
                members
                    .into_keys()
                    .filter(move |name| !linked.contains(name))
            })
        })
        .chain(without_recipient)
        .collect()
}

/// Saves the vendor's subcontractors with the new references of `renamed` contracts.
pub(super) async fn follow_contracts(
    db: &mut PgConnection,
    contracts: &Saved<'_, VendorIctContract>,
    renamed: &BTreeMap<&str, &str>,
) -> Result<(), AppError> {
    if renamed.is_empty() {
        return Ok(());
    }
    let (revision, mut items) =
        sections::newest::<VendorIctSubcontractor>(&mut *db, contracts.member, contracts.vendor)
            .await?;
    let mut is_changed = false;
    for reference in items.iter_mut().flat_map(|item| &mut item.contracts) {
        if let Some(new) = renamed.get(reference.as_str()) {
            (*new).clone_into(reference);
            is_changed = true;
        }
    }
    if !is_changed {
        return Ok(());
    }
    let revision = revision
        .checked_add(1)
        .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
    sections::add_revision(
        db,
        revision,
        &Saved {
            member: contracts.member,
            vendor: contracts.vendor,
            request_id: contracts.request_id,
            digest: contracts.digest,
            items: &items,
        },
    )
    .await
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
        (status = 400, description = "Invalid input, a wrong LEI, a passport or national number, two subcontractors with one name, or a chain that comes back to itself", body = ApiError),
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
