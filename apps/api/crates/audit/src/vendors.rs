//! Vendor register: the vendors the organisation depends on, their tier, approval, reviews and
//! offboarding. Every change is an immutable revision; reviewers read only vendors selected in
//! one of their audit engagements.

use axum::{
    Extension, Json,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState,
    access::Member,
    config::DueSoonWindow,
    control_register::{ControlQuery, PAGE_SIZE},
    errors::{self, invalid},
    evidence_documents::names_as_seen_by,
    people::{self, PersonRef, person_json},
    validation::{page_start, positive_id},
};
use queries::{
    Reader, at_revision, current, readable_vendor, reviewed_by, revision_page, vendor_fields,
    vendor_joins, vendor_member, writer,
};
use requests::{
    ListFilters, due_soon_days, optional_catalog_vendor_id, request_digest, valid_date,
};
use reviewer_reads::ReviewerRead;
pub use store::tell_owner;
use store::{Change, Revise, begin_revision, catalog_vendor_taken, insert_revision, revise};
use types::{DRAFT_COLUMNS, Draft};

pub mod attention;
pub mod bulk;
pub mod catalog;
pub mod dora;
pub mod export;
pub mod import;
mod mutations;
pub mod public_signals;
mod queries;
pub mod questionnaire_draft;
pub mod questions;
mod requests;
mod reviewer_reads;
pub mod reviews;
pub mod sections;
pub(crate) mod selection;
pub mod signal_changes;
pub mod signal_schedule;
mod store;
pub mod suggestions;
pub mod tiering;
pub mod transfers;
mod types;

pub use mutations::*;
pub use queries::selected_for;
pub use requests::{
    AnswerTierQuestions, ApproveVendor, ChangeVendorOwner, CreateVendor, EditVendor, ListQuery,
    OffboardVendor, ReopenVendor, StartVendorUse,
};
pub use types::{
    Tier, VendorDetail, VendorPage, VendorResponse, VendorRevisionPage, VendorSort, VendorView,
};

pub(crate) use queries::today;
pub(crate) use requests::VendorRevisionBinding;
pub(crate) use types::{
    DataDisposition, DataShared, ExaminedKind, ProcessingRole, Vendor, VendorChange, VendorStatus,
};

/// The review time state, computed on the server against its UTC date and the due-soon setting.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReviewState {
    NotScheduled,
    Upcoming,
    DueSoon,
    Overdue,
}

impl TryFrom<String> for ReviewState {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "not_scheduled" => Ok(Self::NotScheduled),
            "upcoming" => Ok(Self::Upcoming),
            "due_soon" => Ok(Self::DueSoon),
            "overdue" => Ok(Self::Overdue),
            _ => Err("unknown review state"),
        }
    }
}

impl VendorSort {
    fn order_sql(self) -> String {
        match self {
            Self::Newest => "v.vendor_id DESC".to_owned(),
            Self::NameAsc => "lower(v.name) ASC, v.name ASC, v.vendor_id DESC".to_owned(),
            Self::NameDesc => "lower(v.name) DESC, v.name DESC, v.vendor_id DESC".to_owned(),
            Self::NextReviewAsc => format!(
                "{} ASC NULLS LAST, v.vendor_id DESC",
                attention::review_due_on("v")
            ),
            Self::NextReviewDesc => format!(
                "{} DESC NULLS LAST, v.vendor_id DESC",
                attention::review_due_on("v")
            ),
        }
    }
}

#[utoipa::path(
    get, path = "/api/vendors", operation_id = "listVendors",
    params(
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page (default newest order only; cannot be combined with page)"),
        ("search" = Option<String>, Query, description = "Text the vendor name contains, ignoring case"),
        ("view" = Option<VendorView>, Query, description = "all, or subprocessors: vendors marked as subprocessors that are in use"),
        ("catalogVendorId" = Option<String>, Query, description = "Starter catalog vendor ID to match exactly"),
        ("status" = Option<String>, Query, description = "Comma-separated statuses: proposed, approved, in_use, ended"),
        ("tier" = Option<String>, Query, description = "Comma-separated tiers: low, medium, high, or none for untiered vendors"),
        ("owner" = Option<String>, Query, description = "Comma-separated owner member IDs"),
        ("sort" = inline(Option<VendorSort>), Query, description = "Order of the page: newest (default), name_asc, name_desc, next_review_asc or next_review_desc"),
        ("page" = Option<String>, Query, description = "1-based page number; cannot be combined with before")
    ),
    responses(
        (status = 200, description = "Up to 30 vendors, ordered by sort (newest first by default); a reviewer sees only vendors selected in their open engagements", body = VendorPage),
        (status = 400, description = "Invalid page cursor, view, filter, catalog vendor ID, sort or page", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "This role cannot read the vendor register", body = ApiError),
        (status = 404, description = "Vendor register unavailable in this workspace", body = ApiError),
        (status = 500, description = "Vendors could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    query: Result<Query<ListQuery>, QueryRejection>,
) -> Result<Json<VendorPage>, AppError> {
    let (mut tx, member, reader) = vendor_member(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let due = due_soon_days(window);
    let page = read_page(&mut tx, member, reader, &query, due, PAGE_SIZE).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(page))
}

/// The list under `query`, `page_size` vendors at a time, as `reader` may see it.
async fn read_page(
    tx: &mut PgConnection,
    member: Member,
    reader: Reader,
    query: &ListQuery,
    due: Option<i32>,
    page_size: usize,
) -> Result<VendorPage, AppError> {
    let sort = query.sort.unwrap_or_default();
    let (before, offset) = page_start(query.before.as_deref(), query.page.as_deref())?;
    if before.is_some() && sort != VendorSort::Newest {
        return Err(invalid());
    }
    let search = query
        .search
        .as_deref()
        .map(str::trim)
        .filter(|search| !search.is_empty());
    let catalog_vendor_id = optional_catalog_vendor_id(query.catalog_vendor_id.as_deref())?;
    let filters = ListFilters::parse(query)?;
    let reviewer = (reader == Reader::Reviewer).then_some(member.member_id.as_str());
    let filter = format!(
        "v.workspace_id=$1 AND ($2::text IS NULL OR strpos(lower(v.name),lower($2))>0)
         AND (NOT $3 OR (v.processing_role='subprocessor' AND v.status='in_use'))
         AND ($4::text IS NULL OR {})
         AND ($5::text IS NULL OR created.catalog_vendor_id=$5)
         AND ($6::text[] IS NULL OR v.status::text=ANY($6))
         AND (($7::text[] IS NULL AND NOT $8)
              OR v.tier::text=ANY(COALESCE($7::text[],'{{}}'))
              OR ($8 AND v.tier IS NULL))
         AND ($9::text[] IS NULL OR v.owner_member_id=ANY($9))",
        selected_for("$4")
    );
    let subprocessors = query.view == VendorView::Subprocessors;
    let total = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM vendor_current v
         JOIN vendors created ON (created.workspace_id,created.id)=(v.workspace_id,v.vendor_id)
         WHERE {filter}"
    )))
    .bind(&member.workspace_id)
    .bind(search)
    .bind(subprocessors)
    .bind(reviewer)
    .bind(catalog_vendor_id.as_deref())
    .bind(filters.statuses.as_deref())
    .bind(filters.tiers.as_deref())
    .bind(filters.no_tier)
    .bind(filters.owners.as_deref())
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let mut vendors = sqlx::query_as::<_, Vendor>(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM vendor_current v {joins}
         WHERE {filter} AND ($10::bigint IS NULL OR v.vendor_id<$10)
         ORDER BY {order} LIMIT $11 OFFSET $13",
        vendor_fields("$12", &member),
        joins = vendor_joins(),
        order = sort.order_sql(),
    )))
    .bind(&member.workspace_id)
    .bind(search)
    .bind(subprocessors)
    .bind(reviewer)
    .bind(catalog_vendor_id.as_deref())
    .bind(filters.statuses.as_deref())
    .bind(filters.tiers.as_deref())
    .bind(filters.no_tier)
    .bind(filters.owners.as_deref())
    .bind(before)
    .bind((page_size + 1) as i64)
    .bind(due)
    .bind(offset)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let owners =
        sqlx::query_scalar::<_, sqlx::types::Json<PersonRef>>(sqlx::AssertSqlSafe(format!(
            "SELECT {owner} FROM (
            SELECT DISTINCT v.workspace_id,v.owner_member_id
            FROM vendor_current v
            WHERE v.workspace_id=$1
              AND (NOT $2 OR (v.processing_role='subprocessor' AND v.status='in_use'))
              AND ($3::text IS NULL OR {selected})
        ) held
        ORDER BY held.owner_member_id",
            owner = person_json("held.workspace_id", "held.owner_member_id"),
            selected = selected_for("$3"),
        )))
        .bind(&member.workspace_id)
        .bind(subprocessors)
        .bind(reviewer)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .into_iter()
        .map(|sqlx::types::Json(person)| person)
        .collect();
    let has_more = vendors.len() > page_size;
    if has_more {
        vendors.truncate(page_size);
    }
    let next_before = (has_more && sort == VendorSort::Newest)
        .then(|| vendors.last().map(|vendor| vendor.id.clone()))
        .flatten();
    let mut page = VendorPage {
        access: member,
        tiering: tiering::rule()?.clone(),
        vendors,
        total,
        next_before,
        has_more,
        owners,
    };
    people::as_seen_by(page.access.role, [&mut page]);
    Ok(page)
}

#[utoipa::path(
    get, path = "/api/vendors/{id}", operation_id = "getVendor",
    params(("id" = String, Path, description = "Vendor ID")),
    responses(
        (status = 200, description = "The vendor with its latest reviews and revisions; a reviewer's read is recorded in workspace activity for each open engagement that selects the vendor", body = VendorDetail),
        (status = 400, description = "Invalid vendor ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "This role cannot read the vendor register", body = ApiError),
        (status = 404, description = "Vendor not found in this workspace, or not selected in an open engagement of the reviewer", body = ApiError),
        (status = 500, description = "Vendor could not be read", body = ApiError)
    )
)]
pub async fn detail(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<VendorDetail>, AppError> {
    let (mut tx, member, reader) = vendor_member(&state, &headers).await?;
    let id = positive_id(&id)?;
    readable_vendor(&mut tx, &member, reader, id).await?;
    reviewer_reads::record(&mut tx, &member, reader, id, ReviewerRead::Vendor).await?;
    let due = due_soon_days(window);
    let mut vendor = current(&mut tx, &member, id, due).await?;
    let (mut revisions, revisions_next_before) =
        revision_page(&mut tx, &member, id, None, due).await?;
    let mut reviews = reviews::latest(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut vendor]);
    people::as_seen_by(member.role, &mut revisions);
    people::as_seen_by(member.role, &mut reviews);
    names_as_seen_by(&member, &mut reviews);
    Ok(Json(VendorDetail {
        access: member,
        tiering: tiering::rule()?.clone(),
        vendor,
        reviews,
        revisions,
        revisions_next_before,
    }))
}

#[utoipa::path(
    get, path = "/api/vendors/{id}/revisions", operation_id = "listVendorRevisions",
    params(
        ("id" = String, Path, description = "Vendor ID"),
        ("before" = Option<String>, Query, description = "Use revisionsNextBefore from the vendor, or nextBefore from the preceding history page")
    ),
    responses(
        (status = 200, description = "Up to 30 vendor revisions, newest first; a reviewer's read is recorded in workspace activity for each open engagement that selects the vendor", body = VendorRevisionPage),
        (status = 400, description = "Invalid vendor ID or revision cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "This role cannot read the vendor register", body = ApiError),
        (status = 404, description = "Vendor not found in this workspace, or not selected in an open engagement of the reviewer", body = ApiError),
        (status = 500, description = "Vendor revisions could not be read", body = ApiError)
    )
)]
pub async fn revisions(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<VendorRevisionPage>, AppError> {
    let (mut tx, member, reader) = vendor_member(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query
        .before
        .as_deref()
        .map(|value| i32::try_from(positive_id(value)?).map_err(|_| invalid()))
        .transpose()?;
    readable_vendor(&mut tx, &member, reader, id).await?;
    reviewer_reads::record(&mut tx, &member, reader, id, ReviewerRead::Revisions).await?;
    let (mut revisions, next_before) =
        revision_page(&mut tx, &member, id, before, due_soon_days(window)).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut revisions);
    Ok(Json(VendorRevisionPage {
        access: member,
        revisions,
        next_before,
    }))
}

/// Records a reviewer's read of a page of vendor `vendor_id`'s comments, once for every open
/// engagement they review that selects it, as their read of the vendor itself is recorded. The
/// caller has already found the vendor readable; a read by any other member records nothing.
pub async fn record_reviewer_comments_read(
    connection: &mut PgConnection,
    member: &Member,
    vendor_id: i64,
) -> Result<(), AppError> {
    let reader = if member.is_reviewer() {
        Reader::Reviewer
    } else {
        Reader::Operator
    };
    reviewer_reads::record(
        connection,
        member,
        reader,
        vendor_id,
        ReviewerRead::Comments,
    )
    .await
}
