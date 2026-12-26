//! A PUT replaces one section. Revision zero is the empty section on an existing vendor.
//! These internal records do not change approval fields or expand reviewer access.
use std::collections::BTreeSet;

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sqlx::{PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    DataShared, VendorRevisionBinding, VendorStatus, request_digest,
    reviews::{DocumentVersionRef, lock_versions_ordered},
    today, valid_date,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, conflict, invalid, not_found},
    limits::{TEXT_MAX, TITLE_MAX},
    validation::{positive_id, single_line_text, text},
};

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VendorService {
    name: String,
    description: String,
    data_shared: DataShared,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VendorSubprocessor {
    name: String,
    purpose: String,
    country: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum VendorAgreementKind {
    Dpa,
    Msa,
    Nda,
    Other,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VendorAgreement {
    kind: VendorAgreementKind,
    title: String,
    /// A pinned version in this workspace's evidence library.
    file: Option<DocumentVersionRef>,
    signed_on: Option<NaiveDate>,
    renewal_on: Option<NaiveDate>,
}

#[derive(Deserialize, Serialize, ToSchema, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
enum VendorStakeholderRole {
    BusinessOwner,
    TechnicalOwner,
    SecurityContact,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VendorStakeholder {
    role: VendorStakeholderRole,
    member_id: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReplaceVendorSection<T> {
    #[serde(flatten)]
    revision: VendorRevisionBinding,
    /// The complete replacement list. Send an empty list to clear the section.
    #[schema(max_items = 100)]
    items: Vec<T>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VendorSection<T> {
    access: Member,
    vendor_id: String,
    /// Pass this section's revision as expectedRevision on the next PUT.
    revision: i32,
    items: Vec<T>,
}

fn label(value: &str) -> Result<String, AppError> {
    single_line_text(value, TITLE_MAX).ok_or_else(invalid)
}

pub(super) trait Section:
    'static + Send + Sync + Unpin + Serialize + DeserializeOwned + Sized
{
    const NAME: &'static str;
    /// Checks the new `items`; `current` are those they replace.
    async fn validate(
        db: &mut PgConnection,
        member: &Member,
        items: &mut [Self],
        current: &[Self],
    ) -> Result<(), AppError>;
    /// What else changes with the saved items, in the same transaction.
    async fn after_save(_: &mut PgConnection, _: &Saved<'_, Self>) -> Result<(), AppError> {
        Ok(())
    }
}

/// A section that was just saved.
pub(super) struct Saved<'a, T> {
    pub(super) member: &'a Member,
    pub(super) vendor: i64,
    pub(super) request_id: &'a str,
    pub(super) digest: &'a [u8],
    pub(super) items: &'a [T],
}

/// The newest items of a section. The caller holds the vendor's row.
pub(super) async fn newest<T: Section>(
    db: &mut PgConnection,
    member: &Member,
    vendor: i64,
) -> Result<(i32, Vec<T>), AppError> {
    snapshot(db, member, vendor, None).await
}

/// Adds a revision to a section of the vendor. The caller holds the vendor's row.
pub(super) async fn add_revision<T: Section>(
    db: &mut PgConnection,
    revision: i32,
    saved: &Saved<'_, T>,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO vendor_section_revisions
        (workspace_id,vendor_id,section,revision,revised_by_member_id,request_id,request_digest,items)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(&saved.member.workspace_id)
    .bind(saved.vendor)
    .bind(T::NAME)
    .bind(revision)
    .bind(&saved.member.member_id)
    .bind(saved.request_id)
    .bind(saved.digest)
    .bind((T::NAME != VendorAgreement::NAME).then_some(DbJson(saved.items)))
    .execute(db)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

impl Section for VendorService {
    const NAME: &'static str = "services";
    async fn validate(
        _: &mut PgConnection,
        _: &Member,
        items: &mut [Self],
        _: &[Self],
    ) -> Result<(), AppError> {
        for item in items {
            item.name = label(&item.name)?;
            item.description = text(&item.description, TEXT_MAX)?;
        }
        Ok(())
    }
}

impl Section for VendorSubprocessor {
    const NAME: &'static str = "subprocessors";
    async fn validate(
        _: &mut PgConnection,
        _: &Member,
        items: &mut [Self],
        _: &[Self],
    ) -> Result<(), AppError> {
        for item in items {
            item.name = label(&item.name)?;
            item.purpose = text(&item.purpose, TEXT_MAX)?;
            item.country = label(&item.country)?;
        }
        Ok(())
    }
}

impl Section for VendorStakeholder {
    const NAME: &'static str = "stakeholders";
    async fn validate(
        db: &mut PgConnection,
        member: &Member,
        items: &mut [Self],
        _: &[Self],
    ) -> Result<(), AppError> {
        let mut roles = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for item in items {
            if !roles.insert(&item.role) || !crate::valid_id(&item.member_id) {
                return Err(invalid());
            }
            ids.insert(&item.member_id);
        }
        for id in ids {
            sqlx::query(
                "SELECT 1 FROM workspace_members WHERE workspace_id=$1 AND member_id=$2 FOR SHARE",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .fetch_optional(&mut *db)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(not_found)?;
        }
        Ok(())
    }
}

impl Section for VendorAgreement {
    const NAME: &'static str = "agreements";
    async fn validate(
        db: &mut PgConnection,
        member: &Member,
        items: &mut [Self],
        current: &[Self],
    ) -> Result<(), AppError> {
        let now = today(db).await?;
        let mut files = Vec::new();
        for item in items {
            item.title = label(&item.title)?;
            if !valid_date(item.signed_on)
                || !valid_date(item.renewal_on)
                || item.signed_on.is_some_and(|date| {
                    date > now || item.renewal_on.is_some_and(|renewal| renewal < date)
                })
            {
                return Err(invalid());
            }
            files.push(item.file.as_ref());
        }
        let linked = current
            .iter()
            .filter_map(|item| item.file.as_ref())
            .map(|file| file.ids().map(|(document, _)| document))
            .collect::<Result<Vec<_>, _>>()?;
        lock_versions_ordered(db, member, &files, &linked).await?;
        Ok(())
    }
}

pub(super) async fn read<T: Section>(
    state: AppState,
    headers: HeaderMap,
    id: String,
) -> Result<Json<VendorSection<T>>, AppError> {
    let (mut tx, access) = access::guard(&state, &headers).await?;
    let vendor = positive_id(&id)?;
    let (revision, items) = snapshot::<T>(&mut tx, &access, vendor, None).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(VendorSection {
        access,
        vendor_id: vendor.to_string(),
        revision,
        items,
    }))
}

// A retry returns the original snapshot even after later changes to the section,
// the member roster or the evidence library.
async fn snapshot<T: Section>(
    db: &mut PgConnection,
    access: &Member,
    vendor: i64,
    wanted: Option<i32>,
) -> Result<(i32, Vec<T>), AppError> {
    let (revision, DbJson(items)) = sqlx::query_as::<_, (i32, DbJson<Vec<T>>)>(
        "SELECT coalesce(s.revision,0),coalesce(s.items,(
             SELECT jsonb_agg(jsonb_build_object('kind',a.kind,'title',a.title,
                 'signedOn',a.signed_on,'renewalOn',a.renewal_on,
                 'file',CASE WHEN a.document_id IS NOT NULL THEN
                    jsonb_build_object('documentId',a.document_id::text,'version',a.document_version) END)
                 ORDER BY a.id)
             FROM vendor_agreements a
             WHERE (a.workspace_id,a.vendor_id,a.section,a.revision)
                 =(s.workspace_id,s.vendor_id,s.section,s.revision)
         ),'[]'::jsonb)
         FROM vendors v LEFT JOIN LATERAL (
             SELECT * FROM vendor_section_revisions
             WHERE workspace_id=v.workspace_id AND vendor_id=v.id AND section=$3
             AND ($4::int IS NULL OR revision=$4) ORDER BY revision DESC LIMIT 1
         ) s ON true WHERE v.workspace_id=$1 AND v.id=$2",
    )
    .bind(&access.workspace_id)
    .bind(vendor)
    .bind(T::NAME)
    .bind(wanted)
    .fetch_optional(db)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    Ok((revision, items))
}

pub(super) async fn replace<T: Section>(
    state: AppState,
    headers: HeaderMap,
    id: String,
    payload: Result<Json<ReplaceVendorSection<T>>, JsonRejection>,
) -> Result<Json<VendorSection<T>>, AppError> {
    let (mut tx, access) = access::guard(&state, &headers).await?;
    let vendor = positive_id(&id)?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    let binding = &input.revision.binding;
    binding.bind(&access)?;
    if input.items.len() > 100 || input.revision.expected_revision < 0 {
        return Err(invalid());
    }
    let digest = request_digest(T::NAME, &input)?;
    sqlx::query("SELECT 1 FROM vendors WHERE workspace_id=$1 AND id=$2 FOR UPDATE")
        .bind(&access.workspace_id)
        .bind(vendor)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    let (status, current, saved) = sqlx::query_as::<_, (VendorStatus, i32, Option<Vec<u8>>)>(
        "SELECT v.status, coalesce((SELECT max(revision) FROM vendor_section_revisions
           WHERE workspace_id=$1 AND vendor_id=$2 AND section=$3),0),
           (SELECT request_digest FROM vendor_section_revisions
           WHERE workspace_id=$1 AND vendor_id=$2 AND section=$3 AND revised_by_member_id=$4 AND request_id=$5)
         FROM vendor_current v WHERE v.workspace_id=$1 AND v.vendor_id=$2",
    )
    .bind(&access.workspace_id)
    .bind(vendor)
    .bind(T::NAME)
    .bind(&access.member_id)
    .bind(&binding.request_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if saved.as_ref().is_some_and(|prior| prior != &digest) {
        return Err(conflict(ErrorCode::RequestIdReused));
    }
    let revision = input
        .revision
        .expected_revision
        .checked_add(1)
        .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
    if saved.is_some() {
        (_, input.items) = snapshot(&mut tx, &access, vendor, Some(revision)).await?;
    } else {
        if status == VendorStatus::Ended {
            return Err(conflict(ErrorCode::VendorEnded));
        }
        if current != input.revision.expected_revision {
            return Err(conflict(ErrorCode::RevisionChanged));
        }
        let (_, replaced) = snapshot::<T>(&mut tx, &access, vendor, Some(current)).await?;
        T::validate(&mut tx, &access, &mut input.items, &replaced).await?;
        let saved = Saved {
            member: &access,
            vendor,
            request_id: &binding.request_id,
            digest: &digest,
            items: &input.items,
        };
        add_revision(&mut tx, revision, &saved).await?;
        T::after_save(&mut tx, &saved).await?;
        if T::NAME == VendorAgreement::NAME {
            sqlx::query(
                "INSERT INTO vendor_agreements
                (workspace_id,vendor_id,revision,kind,title,document_id,document_version,signed_on,renewal_on)
                SELECT $1,$2,$3,item->>'kind',item->>'title',(item#>>'{file,documentId}')::bigint,
                    (item#>>'{file,version}')::int,(item->>'signedOn')::date,(item->>'renewalOn')::date
                FROM jsonb_array_elements($4) WITH ORDINALITY AS rows(item,pos) ORDER BY pos",
            )
            .bind(&access.workspace_id)
            .bind(vendor)
            .bind(revision)
            .bind(DbJson(&input.items))
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
        }
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(VendorSection {
        access,
        vendor_id: vendor.to_string(),
        revision,
        items: input.items,
    }))
}

#[utoipa::path(
    get, path = "/api/vendors/{id}/services", operation_id = "listVendorServices",
    params(("id" = String, Path, description = "Vendor ID")),
    responses(
        (status = 200, description = "Services provided and data shared per service.", body = inline(VendorSection<VendorService>)),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Record unavailable in this workspace", body = ApiError),
        (status = 500, description = "Database unavailable", body = ApiError)
    )
)]
pub async fn services(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<VendorSection<VendorService>>, AppError> {
    read(state, headers, id).await
}

#[utoipa::path(
    put, path = "/api/vendors/{id}/services", operation_id = "replaceVendorServices",
    params(("id" = String, Path, description = "Vendor ID")),
    request_body = inline(ReplaceVendorSection<VendorService>),
    responses(
        (status = 200, description = "Section saved or replayed", body = inline(VendorSection<VendorService>)),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Record unavailable in this workspace", body = ApiError),
        (status = 409, description = "Stale section, reused request, ended vendor or unavailable evidence", body = ApiError),
        (status = 500, description = "Database unavailable", body = ApiError)
    )
)]
pub async fn replace_services(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Result<Json<ReplaceVendorSection<VendorService>>, JsonRejection>,
) -> Result<Json<VendorSection<VendorService>>, AppError> {
    replace(state, headers, id, payload).await
}

#[utoipa::path(
    get, path = "/api/vendors/{id}/subprocessors", operation_id = "listVendorSubprocessors",
    params(("id" = String, Path, description = "Vendor ID")),
    responses(
        (status = 200, description = "Subprocessors, purposes and countries.", body = inline(VendorSection<VendorSubprocessor>)),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Record unavailable in this workspace", body = ApiError),
        (status = 500, description = "Database unavailable", body = ApiError)
    )
)]
pub async fn subprocessors(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<VendorSection<VendorSubprocessor>>, AppError> {
    read(state, headers, id).await
}

#[utoipa::path(
    put, path = "/api/vendors/{id}/subprocessors", operation_id = "replaceVendorSubprocessors",
    params(("id" = String, Path, description = "Vendor ID")),
    request_body = inline(ReplaceVendorSection<VendorSubprocessor>),
    responses(
        (status = 200, description = "Section saved or replayed", body = inline(VendorSection<VendorSubprocessor>)),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Record unavailable in this workspace", body = ApiError),
        (status = 409, description = "Stale section, reused request, ended vendor or unavailable evidence", body = ApiError),
        (status = 500, description = "Database unavailable", body = ApiError)
    )
)]
pub async fn replace_subprocessors(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Result<Json<ReplaceVendorSection<VendorSubprocessor>>, JsonRejection>,
) -> Result<Json<VendorSection<VendorSubprocessor>>, AppError> {
    replace(state, headers, id, payload).await
}

#[utoipa::path(
    get, path = "/api/vendors/{id}/agreements", operation_id = "listVendorAgreements",
    params(("id" = String, Path, description = "Vendor ID")),
    responses(
        (status = 200, description = "Agreement files, signature and renewal dates.", body = inline(VendorSection<VendorAgreement>)),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Record unavailable in this workspace", body = ApiError),
        (status = 500, description = "Database unavailable", body = ApiError)
    )
)]
pub async fn agreements(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<VendorSection<VendorAgreement>>, AppError> {
    read(state, headers, id).await
}

#[utoipa::path(
    put, path = "/api/vendors/{id}/agreements", operation_id = "replaceVendorAgreements",
    params(("id" = String, Path, description = "Vendor ID")),
    request_body = inline(ReplaceVendorSection<VendorAgreement>),
    responses(
        (status = 200, description = "Section saved or replayed", body = inline(VendorSection<VendorAgreement>)),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Record unavailable in this workspace", body = ApiError),
        (status = 409, description = "Stale section, reused request, ended vendor or unavailable evidence", body = ApiError),
        (status = 500, description = "Database unavailable", body = ApiError)
    )
)]
pub async fn replace_agreements(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Result<Json<ReplaceVendorSection<VendorAgreement>>, JsonRejection>,
) -> Result<Json<VendorSection<VendorAgreement>>, AppError> {
    replace(state, headers, id, payload).await
}

#[utoipa::path(
    get, path = "/api/vendors/{id}/stakeholders", operation_id = "listVendorStakeholders",
    params(("id" = String, Path, description = "Vendor ID")),
    responses(
        (status = 200, description = "Business, technical and security responsibilities by member ID.", body = inline(VendorSection<VendorStakeholder>)),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Record unavailable in this workspace", body = ApiError),
        (status = 500, description = "Database unavailable", body = ApiError)
    )
)]
pub async fn stakeholders(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<VendorSection<VendorStakeholder>>, AppError> {
    read(state, headers, id).await
}

#[utoipa::path(
    put, path = "/api/vendors/{id}/stakeholders", operation_id = "replaceVendorStakeholders",
    params(("id" = String, Path, description = "Vendor ID")),
    request_body = inline(ReplaceVendorSection<VendorStakeholder>),
    responses(
        (status = 200, description = "Section saved or replayed", body = inline(VendorSection<VendorStakeholder>)),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Record unavailable in this workspace", body = ApiError),
        (status = 409, description = "Stale section, reused request, ended vendor or unavailable evidence", body = ApiError),
        (status = 500, description = "Database unavailable", body = ApiError)
    )
)]
pub async fn replace_stakeholders(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Result<Json<ReplaceVendorSection<VendorStakeholder>>, JsonRejection>,
) -> Result<Json<VendorSection<VendorStakeholder>>, AppError> {
    replace(state, headers, id, payload).await
}
