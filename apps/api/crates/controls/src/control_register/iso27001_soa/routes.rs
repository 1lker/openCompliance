//! HTTP handlers for the ISO/IEC 27001:2022 Annex A versioned Statement of Applicability.

use std::collections::{BTreeSet, HashSet};

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::types::Json as DbJson;
use utoipa::ToSchema;

use super::{
    Iso27001SoaDetail, Iso27001SoaHeader, Iso27001SoaPage, Iso27001SoaStatus, SoaLinkedControl,
    defaults,
    store::{
        self, HEADER_COUNTS_JOIN, HEADER_SELECT, NewSoaEntry, compute_content_digest,
        enrich_draft_entries, find_by_create_request, has_active_draft, insert_entries,
        lock_version, lock_workspace, next_version_number, read_entries_raw, read_header,
        record_event, resolve_controls,
    },
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    config::DueSoonWindow,
    control_register::{
        ControlQuery, PAGE_SIZE,
        applicability_statements::{ImplementationStatus, RATIONALE_MAX},
        evidence_items::records::{MatchScope, match_templates},
    },
    errors::{self, conflict, forbidden, invalid, invalid_code, not_found},
    limits, valid_id,
    validation::{optional_text, positive_id, text},
};

pub(super) const DEFAULT_SOA_TITLE: &str = "ISO/IEC 27001:2022 Statement of Applicability";

fn validate_actor(member: &Member, workspace_id: &str, member_id: &str) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    Ok(())
}

fn normalize_title(raw: Option<&str>) -> Result<String, AppError> {
    match raw {
        Some(value) => text(value, limits::TITLE_MAX),
        None => Ok(DEFAULT_SOA_TITLE.to_owned()),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateSoaDigest<'a> {
    action: &'static str,
    title: &'a str,
    copy_from_version_id: Option<i64>,
}

fn create_request_digest(
    action: &'static str,
    title: &str,
    copy_from_version_id: Option<i64>,
) -> Result<Vec<u8>, AppError> {
    let bytes = serde_json::to_vec(&CreateSoaDigest {
        action,
        title,
        copy_from_version_id,
    })
    .map_err(|_| AppError::internal(ErrorCode::ApplicabilityStatementUnavailable))?;
    Ok(Sha256::digest(&bytes).to_vec())
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateIso27001SoaDraft {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    /// Optional title (1..=160 chars after trimming; defaults to standard ISO 27001:2022 SoA title).
    title: Option<String>,
    /// Optional earlier version ID in the same workspace to clone all 93 entries from.
    copy_from_version_id: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SeedIso27001SoaFromAdopted {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    /// Optional title (1..=160 chars after trimming).
    title: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Iso27001SoaEntryPatch {
    annex_a_code: String,
    applicable: bool,
    /// Optional rationale/justification (up to 1,000 chars after trimming; whitespace normalized to null).
    justification: Option<String>,
    implementation_status: Option<ImplementationStatus>,
    /// When present, replaces the row's linked controls with these workspace control IDs (up to 30).
    #[schema(max_items = 30)]
    linked_control_ids: Option<Vec<String>>,
    /// When true (or whenever `applicable` is false), clears any attached suggested exclusion.
    #[serde(default)]
    clear_suggested_exclusion: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateIso27001SoaDraft {
    workspace_id: String,
    member_id: String,
    #[schema(minimum = 1)]
    expected_revision: i32,
    title: Option<String>,
    #[serde(default)]
    #[schema(max_items = 93)]
    entries: Vec<Iso27001SoaEntryPatch>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApproveIso27001Soa {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    #[schema(minimum = 1)]
    expected_revision: i32,
    approval_note: Option<String>,
    /// Required when the approver created or edited the draft; rejected when the approver is independent.
    #[serde(default)]
    single_operator: bool,
}

#[utoipa::path(
    get,
    path = "/api/iso-27001/soa-versions",
    operation_id = "listIso27001SoaVersions",
    params(("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")),
    responses(
        (status = 200, description = "Up to 30 ISO/IEC 27001:2022 SoA version headers, newest first", body = Iso27001SoaPage),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 500, description = "SoA versions could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<Iso27001SoaPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let mut versions = sqlx::query_as::<_, Iso27001SoaHeader>(sqlx::AssertSqlSafe(format!(
        "SELECT {HEADER_SELECT}
         FROM iso27001_soa_versions v
         {HEADER_COUNTS_JOIN}
         WHERE v.workspace_id = $1 AND ($2::bigint IS NULL OR v.id < $2)
         ORDER BY v.id DESC
         LIMIT $3"
    )))
    .bind(&member.workspace_id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let next_before = if versions.len() > PAGE_SIZE {
        versions.truncate(PAGE_SIZE);
        versions.last().map(|version| version.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(Iso27001SoaPage {
        access: member,
        versions,
        next_before,
    }))
}

#[utoipa::path(
    post,
    path = "/api/iso-27001/soa-versions",
    operation_id = "createIso27001SoaDraft",
    request_body = CreateIso27001SoaDraft,
    responses(
        (status = 200, description = "Original draft for an identical retry", body = Iso27001SoaDetail),
        (status = 201, description = "New 93-control ISO 27001 SoA draft created", body = Iso27001SoaDetail),
        (status = 400, description = "Invalid title, version ID or request ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role or session binding refused", body = ApiError),
        (status = 404, description = "Workspace or source version unavailable in this scope", body = ApiError),
        (status = 409, description = "A draft already exists or request ID was reused", body = ApiError),
        (status = 500, description = "SoA draft could not be created", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    payload: Result<Json<CreateIso27001SoaDraft>, JsonRejection>,
) -> Result<(StatusCode, Json<Iso27001SoaDetail>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let due_soon_days = window.map(|Extension(w)| w.days());
    let Json(input) = payload.map_err(|_| invalid())?;
    validate_actor(&member, &input.workspace_id, &input.member_id)?;
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    let title = normalize_title(input.title.as_deref())?;
    let copy_from = input
        .copy_from_version_id
        .as_deref()
        .map(positive_id)
        .transpose()?;
    let request_digest = create_request_digest("create", &title, copy_from)?;

    lock_workspace(&mut tx, &member.workspace_id).await?;

    if let Some(existing) = find_by_create_request(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        &input.request_id,
    )
    .await?
    {
        if existing.request_digest.as_slice() != request_digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let version = read_header(&mut tx, &member.workspace_id, existing.id).await?;
        let mut entries = read_entries_raw(&mut tx, &member.workspace_id, existing.id).await?;
        if version.status == Iso27001SoaStatus::Draft {
            enrich_draft_entries(&mut tx, &member.workspace_id, &mut entries, due_soon_days)
                .await?;
        }
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(Iso27001SoaDetail {
                access: member,
                version,
                entries,
            }),
        ));
    }

    if has_active_draft(&mut tx, &member.workspace_id).await? {
        return Err(conflict(ErrorCode::Iso27001SoaDraftAlreadyExists));
    }

    let entries: Vec<NewSoaEntry> = if let Some(source_id) = copy_from {
        read_header(&mut tx, &member.workspace_id, source_id).await?;
        let source_entries = read_entries_raw(&mut tx, &member.workspace_id, source_id).await?;
        source_entries
            .into_iter()
            .map(|entry| NewSoaEntry {
                annex_a_code: entry.annex_a_code,
                annex_a_title: entry.annex_a_title,
                position: entry.position,
                applicable: entry.applicable,
                justification: entry.justification,
                implementation_status: entry.implementation_status,
                linked_controls: entry.linked_controls,
                suggested_exclusion: entry.suggested_exclusion,
            })
            .collect()
    } else {
        store::build_blank_entries(&mut tx, &member.workspace_id).await?
    };

    let version_number = next_version_number(&mut tx, &member.workspace_id).await?;
    let created: Option<i64> = sqlx::query_scalar(
        "INSERT INTO iso27001_soa_versions
            (workspace_id, version_number, status, title, edition, revision,
             created_by_member_id, updated_by_member_id, seeded_from_adopted,
             copied_from_version_id, request_id, request_digest)
         VALUES ($1, $2, 'draft', $3, '2022', 1, $4, $4, false, $5, $6, $7)
         ON CONFLICT (workspace_id, created_by_member_id, request_id) DO NOTHING
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(version_number)
    .bind(&title)
    .bind(&member.member_id)
    .bind(copy_from)
    .bind(&input.request_id)
    .bind(&request_digest)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    let (status, id) = if let Some(id) = created {
        insert_entries(&mut tx, &member.workspace_id, id, &entries).await?;
        record_event(&mut tx, &member, "iso27001_soa_draft_created", id).await?;
        (StatusCode::CREATED, id)
    } else {
        let existing = find_by_create_request(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            &input.request_id,
        )
        .await?
        .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
        if existing.request_digest.as_slice() != request_digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        (StatusCode::OK, existing.id)
    };

    let version = read_header(&mut tx, &member.workspace_id, id).await?;
    let mut read_back = read_entries_raw(&mut tx, &member.workspace_id, id).await?;
    if version.status == Iso27001SoaStatus::Draft {
        enrich_draft_entries(&mut tx, &member.workspace_id, &mut read_back, due_soon_days).await?;
    }
    tx.commit().await.map_err(errors::database_unavailable)?;

    Ok((
        status,
        Json(Iso27001SoaDetail {
            access: member,
            version,
            entries: read_back,
        }),
    ))
}

#[utoipa::path(
    post,
    path = "/api/iso-27001/soa-versions/seed-from-adopted",
    operation_id = "seedIso27001SoaFromAdopted",
    request_body = SeedIso27001SoaFromAdopted,
    responses(
        (status = 200, description = "Original seeded draft for an identical retry", body = Iso27001SoaDetail),
        (status = 201, description = "Draft seeded across all 93 Annex A controls from adopted ISO controls", body = Iso27001SoaDetail),
        (status = 400, description = "Invalid title or request ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role or session binding refused", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 409, description = "No ISO controls adopted, draft already exists, or request ID reused", body = ApiError),
        (status = 500, description = "Seeded draft could not be created", body = ApiError)
    )
)]
pub async fn seed_from_adopted(
    State(state): State<AppState>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    payload: Result<Json<SeedIso27001SoaFromAdopted>, JsonRejection>,
) -> Result<(StatusCode, Json<Iso27001SoaDetail>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let due_soon_days = window.map(|Extension(w)| w.days());
    let Json(input) = payload.map_err(|_| invalid())?;
    validate_actor(&member, &input.workspace_id, &input.member_id)?;
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    let title = normalize_title(input.title.as_deref())?;
    let request_digest = create_request_digest("seed", &title, None)?;

    lock_workspace(&mut tx, &member.workspace_id).await?;

    if let Some(existing) = find_by_create_request(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        &input.request_id,
    )
    .await?
    {
        if existing.request_digest.as_slice() != request_digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let version = read_header(&mut tx, &member.workspace_id, existing.id).await?;
        let mut entries = read_entries_raw(&mut tx, &member.workspace_id, existing.id).await?;
        if version.status == Iso27001SoaStatus::Draft {
            enrich_draft_entries(&mut tx, &member.workspace_id, &mut entries, due_soon_days)
                .await?;
        }
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(Iso27001SoaDetail {
                access: member,
                version,
                entries,
            }),
        ));
    }

    if has_active_draft(&mut tx, &member.workspace_id).await? {
        return Err(conflict(ErrorCode::Iso27001SoaDraftAlreadyExists));
    }

    let entries = store::build_seeded_entries(&mut tx, &member.workspace_id).await?;
    let version_number = next_version_number(&mut tx, &member.workspace_id).await?;
    let created: Option<i64> = sqlx::query_scalar(
        "INSERT INTO iso27001_soa_versions
            (workspace_id, version_number, status, title, edition, revision,
             created_by_member_id, updated_by_member_id, seeded_from_adopted, request_id,
             request_digest)
         VALUES ($1, $2, 'draft', $3, '2022', 1, $4, $4, true, $5, $6)
         ON CONFLICT (workspace_id, created_by_member_id, request_id) DO NOTHING
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(version_number)
    .bind(&title)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(&request_digest)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    let (status, id) = if let Some(id) = created {
        insert_entries(&mut tx, &member.workspace_id, id, &entries).await?;
        record_event(&mut tx, &member, "iso27001_soa_draft_created", id).await?;
        (StatusCode::CREATED, id)
    } else {
        let existing = find_by_create_request(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            &input.request_id,
        )
        .await?
        .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
        if existing.request_digest.as_slice() != request_digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        (StatusCode::OK, existing.id)
    };

    let version = read_header(&mut tx, &member.workspace_id, id).await?;
    let mut read_back = read_entries_raw(&mut tx, &member.workspace_id, id).await?;
    if version.status == Iso27001SoaStatus::Draft {
        enrich_draft_entries(&mut tx, &member.workspace_id, &mut read_back, due_soon_days).await?;
    }
    tx.commit().await.map_err(errors::database_unavailable)?;

    Ok((
        status,
        Json(Iso27001SoaDetail {
            access: member,
            version,
            entries: read_back,
        }),
    ))
}

#[utoipa::path(
    get,
    path = "/api/iso-27001/soa-versions/{id}",
    operation_id = "getIso27001SoaVersion",
    params(("id" = String, Path, description = "SoA version ID")),
    responses(
        (status = 200, description = "ISO/IEC 27001:2022 SoA version header and all 93 Annex A entries", body = Iso27001SoaDetail),
        (status = 400, description = "Invalid SoA version ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "SoA version unavailable in this scope", body = ApiError),
        (status = 500, description = "SoA version could not be read", body = ApiError)
    )
)]
pub async fn detail(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
) -> Result<Json<Iso27001SoaDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let due_soon_days = window.map(|Extension(w)| w.days());
    let id = positive_id(&id)?;
    let version = read_header(&mut tx, &member.workspace_id, id).await?;
    let mut entries = read_entries_raw(&mut tx, &member.workspace_id, id).await?;
    if version.status == Iso27001SoaStatus::Draft {
        enrich_draft_entries(&mut tx, &member.workspace_id, &mut entries, due_soon_days).await?;
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(Iso27001SoaDetail {
        access: member,
        version,
        entries,
    }))
}

struct NormalizedPatch {
    annex_a_code: String,
    applicable: bool,
    justification: Option<String>,
    implementation_status: Option<ImplementationStatus>,
    linked_control_ids: Option<Vec<i64>>,
    clear_suggested_exclusion: bool,
}

#[utoipa::path(
    put,
    path = "/api/iso-27001/soa-versions/{id}",
    operation_id = "updateIso27001SoaDraft",
    params(("id" = String, Path, description = "Draft SoA version ID")),
    request_body = UpdateIso27001SoaDraft,
    responses(
        (status = 200, description = "Updated draft SoA version with bumped revision", body = Iso27001SoaDetail),
        (status = 400, description = "Invalid Annex A code, rationale, title or revision", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role or session binding refused", body = ApiError),
        (status = 404, description = "SoA version or linked control unavailable in this scope", body = ApiError),
        (status = 409, description = "Version is already approved or revision changed", body = ApiError),
        (status = 500, description = "SoA draft could not be updated", body = ApiError)
    )
)]
pub async fn update(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    payload: Result<Json<UpdateIso27001SoaDraft>, JsonRejection>,
) -> Result<Json<Iso27001SoaDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let due_soon_days = window.map(|Extension(w)| w.days());
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate_actor(&member, &input.workspace_id, &input.member_id)?;
    if input.expected_revision < 1
        || input.entries.len() > defaults::annex_a_controls().len()
        || (input.title.is_none() && input.entries.is_empty())
    {
        return Err(invalid());
    }
    let title = input
        .title
        .as_deref()
        .map(|value| text(value, limits::TITLE_MAX))
        .transpose()?;

    let mut seen_codes: HashSet<String> = HashSet::with_capacity(input.entries.len());
    let mut all_control_ids: BTreeSet<i64> = BTreeSet::new();
    let mut patches: Vec<NormalizedPatch> = Vec::with_capacity(input.entries.len());
    for patch in input.entries {
        let code = patch.annex_a_code.trim().to_owned();
        if !defaults::is_valid_annex_a_code(&code) || !seen_codes.insert(code.clone()) {
            return Err(invalid());
        }
        let justification = optional_text(patch.justification.as_deref(), RATIONALE_MAX)?;
        let linked_control_ids = match patch.linked_control_ids {
            Some(ids) => {
                if ids.len() > PAGE_SIZE {
                    return Err(invalid());
                }
                let mut parsed: Vec<i64> = ids
                    .iter()
                    .map(|raw| positive_id(raw))
                    .collect::<Result<Vec<_>, _>>()?;
                parsed.sort_unstable();
                parsed.dedup();
                all_control_ids.extend(parsed.iter().copied());
                Some(parsed)
            }
            None => None,
        };
        patches.push(NormalizedPatch {
            annex_a_code: code,
            applicable: patch.applicable,
            justification,
            implementation_status: patch.implementation_status,
            linked_control_ids,
            clear_suggested_exclusion: patch.clear_suggested_exclusion || !patch.applicable,
        });
    }

    let current = lock_version(&mut tx, &member.workspace_id, id).await?;
    if current.status != Iso27001SoaStatus::Draft {
        return Err(conflict(ErrorCode::Iso27001SoaNotDraft));
    }
    if current.revision != input.expected_revision {
        return Err(conflict(ErrorCode::RevisionChanged));
    }

    let control_ids_vec: Vec<i64> = all_control_ids.into_iter().collect();
    let resolved_controls =
        resolve_controls(&mut tx, &member.workspace_id, &control_ids_vec).await?;

    for patch in patches {
        if let Some(ids) = patch.linked_control_ids {
            let links: Vec<SoaLinkedControl> = ids
                .into_iter()
                .filter_map(|cid| resolved_controls.get(&cid).cloned())
                .collect();
            sqlx::query(
                "UPDATE iso27001_soa_entries
                 SET applicable = $4,
                     justification = $5,
                     implementation_status = $6,
                     linked_controls = $7,
                     suggested_exclusion = CASE WHEN $8 THEN NULL ELSE suggested_exclusion END
                 WHERE workspace_id = $1 AND soa_version_id = $2 AND annex_a_code = $3",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .bind(&patch.annex_a_code)
            .bind(patch.applicable)
            .bind(&patch.justification)
            .bind(patch.implementation_status)
            .bind(DbJson(&links))
            .bind(patch.clear_suggested_exclusion)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
        } else {
            sqlx::query(
                "UPDATE iso27001_soa_entries
                 SET applicable = $4,
                     justification = $5,
                     implementation_status = $6,
                     suggested_exclusion = CASE WHEN $7 THEN NULL ELSE suggested_exclusion END
                 WHERE workspace_id = $1 AND soa_version_id = $2 AND annex_a_code = $3",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .bind(&patch.annex_a_code)
            .bind(patch.applicable)
            .bind(&patch.justification)
            .bind(patch.implementation_status)
            .bind(patch.clear_suggested_exclusion)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
        }
    }

    let next_revision = current
        .revision
        .checked_add(1)
        .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;

    sqlx::query(
        "UPDATE iso27001_soa_versions
         SET title = COALESCE($3, title),
             revision = $4,
             updated_by_member_id = $5,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(title.as_deref())
    .bind(next_revision)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    store::record_draft_editor(&mut tx, &member, id).await?;
    record_event(&mut tx, &member, "iso27001_soa_draft_updated", id).await?;

    let version = read_header(&mut tx, &member.workspace_id, id).await?;
    let mut entries = read_entries_raw(&mut tx, &member.workspace_id, id).await?;
    enrich_draft_entries(&mut tx, &member.workspace_id, &mut entries, due_soon_days).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    Ok(Json(Iso27001SoaDetail {
        access: member,
        version,
        entries,
    }))
}

#[utoipa::path(
    post,
    path = "/api/iso-27001/soa-versions/{id}/approve",
    operation_id = "approveIso27001SoaVersion",
    params(("id" = String, Path, description = "Draft SoA version ID")),
    request_body = ApproveIso27001Soa,
    responses(
        (status = 200, description = "Draft approved and frozen as an immutable dated SoA version", body = Iso27001SoaDetail),
        (status = 400, description = "Incomplete SoA, no decided Annex A control, excluded control missing justification, or invalid singleOperator flag", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role, session binding or independent approver required", body = ApiError),
        (status = 404, description = "SoA version unavailable in this scope", body = ApiError),
        (status = 409, description = "Version is not a draft, revision changed, or request ID reused", body = ApiError),
        (status = 500, description = "SoA version could not be approved", body = ApiError)
    )
)]
pub async fn approve(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ApproveIso27001Soa>, JsonRejection>,
) -> Result<Json<Iso27001SoaDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate_actor(&member, &input.workspace_id, &input.member_id)?;
    if !valid_id(&input.request_id) || input.expected_revision < 1 {
        return Err(invalid());
    }
    let approval_note = optional_text(input.approval_note.as_deref(), limits::TEXT_MAX)?;

    let current = lock_version(&mut tx, &member.workspace_id, id).await?;

    // Check idempotent retry on this version first.
    if current.approved_by_member_id.as_deref() == Some(member.member_id.as_str())
        && current.approved_request_id.as_deref() == Some(input.request_id.as_str())
    {
        if current.revision.checked_sub(1) != Some(input.expected_revision)
            || current.approval_note != approval_note
            || current.single_operator != input.single_operator
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let version = read_header(&mut tx, &member.workspace_id, id).await?;
        let entries = read_entries_raw(&mut tx, &member.workspace_id, id).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(Iso27001SoaDetail {
            access: member,
            version,
            entries,
        }));
    }

    // Refuse requestId reused across another version's approval.
    let reused_elsewhere: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM iso27001_soa_versions
             WHERE workspace_id = $1 AND approved_by_member_id = $2
               AND approved_request_id = $3 AND id <> $4
         )",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if reused_elsewhere {
        return Err(conflict(ErrorCode::RequestIdReused));
    }

    if current.status != Iso27001SoaStatus::Draft {
        return Err(conflict(ErrorCode::Iso27001SoaNotDraft));
    }
    if current.revision != input.expected_revision {
        return Err(conflict(ErrorCode::RevisionChanged));
    }

    let mut entries = read_entries_raw(&mut tx, &member.workspace_id, id).await?;
    let expected_codes: HashSet<&str> = defaults::annex_a_controls()
        .iter()
        .map(|spec| spec.code.as_str())
        .collect();
    if entries.len() != expected_codes.len()
        || !entries
            .iter()
            .all(|entry| expected_codes.contains(entry.annex_a_code.as_str()))
    {
        return Err(invalid_code(ErrorCode::Iso27001SoaIncomplete));
    }
    if !entries
        .iter()
        .any(|entry| !entry.applicable || entry.implementation_status.is_some())
    {
        return Err(invalid_code(ErrorCode::Iso27001SoaNoDecisions));
    }

    let missing_justification: Vec<String> = entries
        .iter()
        .filter(|entry| {
            !entry.applicable
                && entry
                    .justification
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
        })
        .map(|entry| entry.annex_a_code.clone())
        .collect();
    if !missing_justification.is_empty() {
        return Err(AppError::with_payload(
            StatusCode::BAD_REQUEST,
            ErrorCode::Iso27001SoaJustificationRequired,
            serde_json::json!({
                "error": ErrorCode::Iso27001SoaJustificationRequired,
                "annexACodes": missing_justification,
            }),
        ));
    }

    let own = store::wrote_draft(&mut tx, &member, &current).await?;
    if own && !input.single_operator {
        return Err(forbidden(ErrorCode::IndependentApproverRequired));
    }
    if !own && input.single_operator {
        return Err(invalid());
    }

    // Freeze linked controls at current control revisions without live readiness fields.
    let mut linked_ids: BTreeSet<i64> = BTreeSet::new();
    for entry in &entries {
        for link in &entry.linked_controls {
            if let Ok(cid) = link.control_id.parse::<i64>() {
                linked_ids.insert(cid);
            }
        }
    }
    let linked_ids_vec: Vec<i64> = linked_ids.into_iter().collect();
    let fresh_controls = resolve_controls(&mut tx, &member.workspace_id, &linked_ids_vec).await?;

    for entry in &mut entries {
        let mut frozen: Vec<SoaLinkedControl> = Vec::with_capacity(entry.linked_controls.len());
        for link in &entry.linked_controls {
            if let Ok(cid) = link.control_id.parse::<i64>()
                && let Some(fresh) = fresh_controls.get(&cid)
            {
                frozen.push(fresh.frozen());
                continue;
            }
            frozen.push(link.frozen());
        }
        entry.linked_controls = frozen;
        entry.suggested_exclusion = None;
        sqlx::query(
            "UPDATE iso27001_soa_entries
             SET linked_controls = $4, suggested_exclusion = NULL
             WHERE workspace_id = $1 AND soa_version_id = $2 AND annex_a_code = $3",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(&entry.annex_a_code)
        .bind(DbJson(&entry.linked_controls))
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
    }

    let digest = compute_content_digest(
        &current.edition,
        current.version_number,
        &current.title,
        &entries,
    )?;

    let next_revision = current
        .revision
        .checked_add(1)
        .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;

    sqlx::query(
        "UPDATE iso27001_soa_versions
         SET status = 'approved',
             revision = $3,
             approved_by_member_id = $4,
             approved_at = statement_timestamp(),
             approved_request_id = $5,
             single_operator = $6,
             approval_note = $7,
             content_digest = $8
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(next_revision)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(input.single_operator)
    .bind(&approval_note)
    .bind(&digest)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    record_event(&mut tx, &member, "iso27001_soa_approved", id).await?;
    match_templates(&mut tx, &member, MatchScope::Statement).await?;

    let version = read_header(&mut tx, &member.workspace_id, id).await?;
    let frozen_entries = read_entries_raw(&mut tx, &member.workspace_id, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    Ok(Json(Iso27001SoaDetail {
        access: member,
        version,
        entries: frozen_entries,
    }))
}
