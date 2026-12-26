//! The recorded vendors offered to a leaver's list, so nobody types a system the workspace already
//! knows. A vendor is only offered: a member chooses which of them the person had an account at,
//! and each chosen one becomes a system tracked by hand on that leaver's list alone.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    DepartureRow, MAX_ACTIVE_SYSTEMS, OffboardingActor, OffboardingRecord,
    OffboardingRecordResponse, bound_to_session, departure, is_person, lock_departure, record_of,
    sync_overdue,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connector_contract::Provider,
    errors,
    evidence_documents::names_as_seen_by,
    validation,
};

/// Where the workspace stands with a vendor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum OffboardingVendorStatus {
    Proposed,
    Approved,
    InUse,
    /// The workspace stopped using it on or after the person's last day.
    Ended,
}

/// A recorded vendor that is not on the leaver's list.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OffboardingVendor {
    pub id: String,
    pub name: String,
    pub status: OffboardingVendorStatus,
    #[serde(skip)]
    catalog_vendor_id: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OffboardingVendorsResponse {
    pub access: Member,
    /// Those in use first, then by name.
    pub vendors: Vec<OffboardingVendor>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AddOffboardingVendors {
    pub workspace_id: String,
    pub member_id: String,
    /// The vendors the person had an account at, up to 100.
    pub vendor_ids: Vec<String>,
}

/// The connected system a catalogue vendor is, where the two have different names.
fn connected_as(catalog_vendor_id: &str) -> Option<Provider> {
    match catalog_vendor_id {
        "1password" => Some(Provider::Onepassword),
        "amazon-web-services" => Some(Provider::Aws),
        "microsoft-entra-id" => Some(Provider::Entra),
        other => Provider::parse(&other.replace('-', "_")),
    }
}

impl OffboardingVendor {
    /// Whether an item of the list already stands for this vendor. Only the same vendor, the same
    /// name or the same connected system counts, also a system left out because its access was found
    /// closed: a vendor that merely looks alike is still offered.
    fn is_listed(&self, record: &OffboardingRecord) -> bool {
        let name = self.name.to_lowercase();
        let provider = self.catalog_vendor_id.as_deref().and_then(connected_as);
        provider.is_some_and(|provider| record.closed_before.contains(&provider))
            || record.items.iter().any(|item| {
                item.vendor_id.as_deref() == Some(self.id.as_str())
                    || (provider.is_some() && item.provider == provider)
                    || ((item.provider.is_some() || item.system_id.is_some())
                        && item.name.to_lowercase() == name)
            })
    }
}

/// The vendors to offer for a leaver: those the workspace had on the person's last day or has
/// recorded since, without the ones the list already names.
async fn unlisted(
    connection: &mut PgConnection,
    workspace: &str,
    record: &OffboardingRecord,
) -> Result<Vec<OffboardingVendor>, AppError> {
    let mut vendors = sqlx::query_as::<_, OffboardingVendor>(
        "SELECT vendor.vendor_id::text AS id, vendor.name, vendor.status::text AS status,
                created.catalog_vendor_id
         FROM vendor_current vendor
         JOIN vendors created
           ON (created.workspace_id, created.id) = (vendor.workspace_id, vendor.vendor_id)
         WHERE vendor.workspace_id = $1
           AND (vendor.status <> 'ended' OR vendor.ended_on >= $2)
         ORDER BY vendor.status <> 'in_use', lower(vendor.name), vendor.vendor_id",
    )
    .bind(workspace)
    .bind(record.left_on)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    vendors.retain(|vendor| !vendor.is_listed(record));
    Ok(vendors)
}

#[utoipa::path(
    get,
    path = "/api/program/offboarding/{id}/vendors",
    operation_id = "listOffboardingVendors",
    params(("id" = String, Path, description = "Departure ID")),
    responses(
        (status = 200, description = "The recorded vendors that are not on the leaver's list yet, neither themselves nor as a connected system or one tracked by hand. Vendors that ended before the person's last day are left out", body = OffboardingVendorsResponse),
        (status = 400, description = "Invalid ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Leaver unavailable in this scope", body = ApiError),
        (status = 500, description = "Vendors could not be read", body = ApiError)
    )
)]
pub async fn offered(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<OffboardingVendorsResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let row = departure(&mut tx, &member.workspace_id, id)
        .await?
        .ok_or_else(errors::not_found)?;
    let record = record_of(&mut tx, &member.workspace_id, row).await?;
    let vendors = unlisted(&mut tx, &member.workspace_id, &record).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(OffboardingVendorsResponse {
        access: member,
        vendors,
    }))
}

/// The leaver's record after a change to the vendors on their list.
async fn changed(
    connection: &mut PgConnection,
    member: &Member,
    departure: DepartureRow,
) -> Result<OffboardingRecord, AppError> {
    let mut record = record_of(&mut *connection, &member.workspace_id, departure).await?;
    names_as_seen_by(member, [&mut record]);
    sync_overdue(
        connection,
        &member.workspace_id,
        std::slice::from_ref(&record),
    )
    .await?;
    Ok(record)
}

#[utoipa::path(
    post,
    path = "/api/program/offboarding/{id}/vendors",
    operation_id = "addOffboardingVendors",
    params(("id" = String, Path, description = "Departure ID")),
    request_body = AddOffboardingVendors,
    responses(
        (status = 201, description = "The vendors are on this leaver's list, each a system whose removal a member confirms; one already on it stays as it is. The leaver's record as it stands now", body = OffboardingRecordResponse),
        (status = 400, description = "No vendor or an invalid ID, or more than 100 vendors on the list (offboarding_system_limit)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Leaver or vendor unavailable in this scope, or a vendor that ended before the person's last day", body = ApiError),
        (status = 500, description = "Vendors could not be added", body = ApiError)
    )
)]
pub async fn add(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AddOffboardingVendors>, JsonRejection>,
) -> Result<(StatusCode, Json<OffboardingRecordResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let mut chosen = input
        .vendor_ids
        .iter()
        .map(|id| validation::positive_id(id))
        .collect::<Result<Vec<i64>, _>>()?;
    chosen.sort_unstable();
    chosen.dedup();
    if chosen.is_empty() {
        return Err(errors::invalid());
    }
    let row = lock_departure(&mut tx, &member.workspace_id, id).await?;
    let known: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM vendor_current
         WHERE workspace_id = $1 AND vendor_id = ANY($2)
           AND (status <> 'ended' OR ended_on >= $3)",
    )
    .bind(&member.workspace_id)
    .bind(&chosen)
    .bind(row.left_on)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if known != chosen.len() as i64 {
        return Err(errors::not_found());
    }
    // The list may have come to name one of them since it was offered, under another entry.
    let listed = record_of(&mut tx, &member.workspace_id, row.clone()).await?;
    let missing: Vec<i64> = unlisted(&mut tx, &member.workspace_id, &listed)
        .await?
        .iter()
        .filter_map(|vendor| vendor.id.parse().ok())
        .filter(|vendor| chosen.contains(vendor))
        .collect();
    sqlx::query(
        "INSERT INTO offboarding_systems
             (workspace_id, name, kind, created_by_member_id, departure_id, vendor_id)
         SELECT workspace_id, name, 'system', $3, $4, vendor_id
         FROM vendor_current
         WHERE workspace_id = $1 AND vendor_id = ANY($2)
         ORDER BY vendor_id
         ON CONFLICT DO NOTHING",
    )
    .bind(&member.workspace_id)
    .bind(&missing)
    .bind(&member.member_id)
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let listed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM offboarding_systems
         WHERE workspace_id = $1 AND departure_id = $2 AND archived_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if listed > MAX_ACTIVE_SYSTEMS {
        return Err(errors::invalid_code(ErrorCode::OffboardingSystemLimit));
    }
    let record = changed(&mut tx, &member, row).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(OffboardingRecordResponse {
            access: member,
            record,
        }),
    ))
}

#[utoipa::path(
    post,
    path = "/api/program/offboarding/{id}/vendors/{vendor_id}/remove",
    operation_id = "removeOffboardingVendor",
    params(
        ("id" = String, Path, description = "Departure ID"),
        ("vendor_id" = String, Path, description = "Vendor ID")
    ),
    request_body = OffboardingActor,
    responses(
        (status = 200, description = "The vendor is off this leaver's list, kept with who took it off and when; the leaver's record as it stands now", body = OffboardingRecordResponse),
        (status = 400, description = "Invalid ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required, or the leaver changing their own list (offboarding_self_confirmation)", body = ApiError),
        (status = 404, description = "Leaver unavailable in this scope, or the vendor is not on their list", body = ApiError),
        (status = 409, description = "The removal has a standing confirmation, which is withdrawn first (offboarding_already_confirmed)", body = ApiError),
        (status = 500, description = "Vendor could not be taken off", body = ApiError)
    )
)]
pub async fn remove(
    State(state): State<AppState>,
    Path((id, vendor)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<OffboardingActor>, JsonRejection>,
) -> Result<Json<OffboardingRecordResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let vendor = validation::positive_id(&vendor)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let row = lock_departure(&mut tx, &member.workspace_id, id).await?;
    if is_person(
        &mut tx,
        &member,
        row.member_id.as_deref(),
        row.email.as_deref(),
    )
    .await?
    {
        return Err(errors::forbidden(ErrorCode::OffboardingSelfConfirmation));
    }
    let is_confirmed: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM offboarding_confirmations confirmation
             WHERE (confirmation.workspace_id, confirmation.system_id)
                   = (listed.workspace_id, listed.id)
               AND confirmation.withdrawn_at IS NULL)
         FROM offboarding_systems listed
         WHERE listed.workspace_id = $1 AND listed.departure_id = $2 AND listed.vendor_id = $3
           AND listed.archived_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(vendor)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    if is_confirmed {
        return Err(errors::conflict(ErrorCode::OffboardingAlreadyConfirmed));
    }
    sqlx::query(
        "UPDATE offboarding_systems
         SET archived_at = statement_timestamp(), archived_by_member_id = $4
         WHERE workspace_id = $1 AND departure_id = $2 AND vendor_id = $3
           AND archived_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(vendor)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let record = changed(&mut tx, &member, row).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(OffboardingRecordResponse {
        access: member,
        record,
    }))
}
