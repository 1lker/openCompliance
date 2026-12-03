//! Newer library versions never change an adopted control by themselves: the operator reads the
//! difference and applies the parts they want as a new revision.

use axum::{
    Json,
    extract::{
        Path, State,
        rejection::{JsonRejection, PathRejection},
    },
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    active_packs,
    library::{self, Library, LibraryEntry},
    map_requirements, require_owner,
};
use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    api_error,
    control_register::{
        ControlActivity, ControlDefinition, LATEST_CONTROL_REVISION, ORIGINAL_DEFINITION, invalid,
        not_found, operator, positive_id, record_activity,
        revisions::{insert_revision, require_control},
    },
    framework_packs::{Origin, WriteBinding},
};

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum UpdateField {
    Title,
    Objective,
    Scope,
}

impl UpdateField {
    const ALL: [Self; 3] = [Self::Title, Self::Objective, Self::Scope];

    fn of_entry(self, entry: &LibraryEntry) -> &str {
        match self {
            Self::Title => &entry.title,
            Self::Objective => &entry.objective,
            Self::Scope => &entry.scope,
        }
    }

    fn of_control(self, definition: &mut ControlDefinition) -> &mut String {
        match self {
            Self::Title => &mut definition.title,
            Self::Objective => &mut definition.objective,
            Self::Scope => &mut definition.scope,
        }
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FieldChange {
    field: UpdateField,
    /// The library text the control was adopted or last updated from.
    adopted: String,
    /// The text in the newer library version.
    library: String,
    /// The control's current text.
    current: String,
    /// True when the operator changed this field after adoption.
    edited: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AddedRequirement {
    framework: String,
    edition: String,
    identifier: String,
    /// Only requirements of active packs are mapped when the update is applied.
    pack_active: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LibraryUpdate {
    access: Member,
    control_id: String,
    entry_id: String,
    /// Library version the control was adopted from or last updated to.
    adopted_version: i32,
    library_version: i32,
    current_revision: i32,
    /// True when the newer library no longer has this entry; the control stays as it is.
    entry_withdrawn: bool,
    changes: Vec<FieldChange>,
    added_requirements: Vec<AddedRequirement>,
}

struct Baseline {
    version: i32,
    entry: LibraryEntry,
}

/// The library version and entry text the control was adopted from or last updated to.
async fn baseline(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
) -> Result<Baseline, ApiFailure> {
    let row = sqlx::query_as::<_, (i32, DbJson<LibraryEntry>)>(
        "(SELECT u.library_version, u.library_entry FROM starter_control_updates u
          WHERE u.workspace_id = $1 AND u.control_id = $2 ORDER BY u.id DESC LIMIT 1)
         UNION ALL
         (SELECT a.library_version, e.library_entry
          FROM control_adoption_entries e
          JOIN control_adoptions a ON (a.workspace_id, a.id) = (e.workspace_id, e.adoption_id)
          WHERE e.workspace_id = $1 AND e.control_id = $2 AND e.library_entry IS NOT NULL)
         LIMIT 1",
    )
    .bind(&member.workspace_id)
    .bind(control_id)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)?;
    let (version, DbJson(entry)) = row.ok_or_else(not_found)?;
    Ok(Baseline { version, entry })
}

/// The control's current definition and revision number.
async fn current(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
) -> Result<(ControlDefinition, i32), ApiFailure> {
    let (DbJson(definition), revision) =
        sqlx::query_as::<_, (DbJson<ControlDefinition>, i32)>(&format!(
            "SELECT COALESCE(latest.definition, {ORIGINAL_DEFINITION}), COALESCE(latest.revision, 1)
             FROM program_controls c
             {LATEST_CONTROL_REVISION}
             WHERE c.workspace_id = $1 AND c.id = $2"
        ))
        .bind(&member.workspace_id)
        .bind(control_id)
        .fetch_optional(connection)
        .await
        .map_err(access::unavailable)?
        .ok_or_else(not_found)?;
    Ok((definition, revision))
}

/// Compares an adopted control with `library`. Reads only.
pub(crate) async fn difference(
    connection: &mut PgConnection,
    member: Member,
    control_id: i64,
    library: &Library,
) -> Result<LibraryUpdate, ApiFailure> {
    require_control(connection, &member, control_id, false).await?;
    let baseline = baseline(connection, &member, control_id).await?;
    let (mut definition, current_revision) = current(connection, &member, control_id).await?;
    let newer = library
        .entry(&baseline.entry.id)
        .filter(|_| library.version > baseline.version);
    let mut changes = Vec::new();
    let mut added_requirements = Vec::new();
    if let Some(entry) = newer {
        for field in UpdateField::ALL {
            let adopted = field.of_entry(&baseline.entry);
            let updated = field.of_entry(entry);
            if adopted != updated {
                let current = field.of_control(&mut definition).clone();
                changes.push(FieldChange {
                    field,
                    adopted: adopted.to_owned(),
                    library: updated.to_owned(),
                    edited: current != adopted,
                    current,
                });
            }
        }
        let active = active_packs(connection, &member).await?;
        for mapping in &entry.mappings {
            let before = baseline.entry.codes(&mapping.framework, &mapping.edition);
            let pack_active = active.iter().any(|pack| {
                pack.origin == Origin::Shipped
                    && pack.framework == mapping.framework
                    && pack.edition == mapping.edition
            });
            for code in &mapping.requirements {
                if !before.contains(code) {
                    added_requirements.push(AddedRequirement {
                        framework: mapping.framework.clone(),
                        edition: mapping.edition.clone(),
                        identifier: code.clone(),
                        pack_active,
                    });
                }
            }
        }
    }
    Ok(LibraryUpdate {
        access: member,
        control_id: control_id.to_string(),
        entry_id: baseline.entry.id.clone(),
        adopted_version: baseline.version,
        library_version: library.version,
        current_revision,
        entry_withdrawn: library.version > baseline.version
            && library.entry(&baseline.entry.id).is_none(),
        changes,
        added_requirements,
    })
}

#[utoipa::path(
    get, path = "/api/starter-controls/controls/{id}/library-update",
    operation_id = "readStarterControlLibraryUpdate",
    params(("id" = String, Path, description = "Control ID")),
    responses(
        (status = 200, description = "What a newer library version would change in this adopted control; empty when the control follows the current version", body = LibraryUpdate),
        (status = 400, description = "Invalid control ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Control unavailable in this scope or not adopted from the library", body = ApiError),
        (status = 500, description = "The difference could not be read", body = ApiError)
    )
)]
pub(crate) async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<LibraryUpdate>, ApiFailure> {
    let (mut tx, member) = operator(&state, &headers, false).await?;
    let Path(id) = path.map_err(|_| not_found())?;
    let id = positive_id(&id)?;
    let update = difference(&mut tx, member, id, library::shipped()).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(update))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ApplyLibraryUpdate {
    #[serde(flatten)]
    binding: WriteBinding,
    expected_revision: i32,
    /// The library version the operator read the difference from.
    library_version: i32,
    /// Changed fields to take from the library; every other field keeps the control's text.
    fields: Vec<UpdateField>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AppliedLibraryUpdate {
    access: Member,
    control_id: String,
    revision: i32,
    library_version: i32,
}

/// Applies `library` to an adopted control as a new revision. The caller's transaction must be
/// an operator write.
pub(crate) async fn apply(
    connection: &mut PgConnection,
    member: Member,
    control_id: i64,
    library: &Library,
    input: ApplyLibraryUpdate,
) -> Result<(StatusCode, AppliedLibraryUpdate), ApiFailure> {
    input.binding.authorize(&member)?;
    let request_id = &input.binding.request_id;
    if input.expected_revision < 1 {
        return Err(invalid());
    }
    require_control(connection, &member, control_id, true).await?;
    let replay = sqlx::query_as::<_, (i64, i32, i32)>(
        "SELECT control_id, library_version, control_revision FROM starter_control_updates
         WHERE workspace_id = $1 AND recorded_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(access::unavailable)?;
    if let Some((recorded_control, version, revision)) = replay {
        if (recorded_control, version, revision - 1)
            != (control_id, input.library_version, input.expected_revision)
        {
            return Err(api_error(StatusCode::CONFLICT, "request_id_reused"));
        }
        return Ok((
            StatusCode::OK,
            AppliedLibraryUpdate {
                access: member,
                control_id: control_id.to_string(),
                revision,
                library_version: version,
            },
        ));
    }
    if input.library_version != library.version {
        return Err(api_error(StatusCode::CONFLICT, "library_changed"));
    }
    let update = difference(
        connection,
        Member {
            workspace_id: member.workspace_id.clone(),
            member_id: member.member_id.clone(),
            role: member.role,
        },
        control_id,
        library,
    )
    .await?;
    let entry = library
        .entry(&update.entry_id)
        .filter(|_| library.version > update.adopted_version)
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "no_library_update"))?;
    if update.current_revision != input.expected_revision {
        return Err(api_error(StatusCode::CONFLICT, "revision_changed"));
    }
    if input
        .fields
        .iter()
        .any(|field| !update.changes.iter().any(|change| change.field == *field))
    {
        return Err(invalid());
    }
    let (mut definition, _) = current(connection, &member, control_id).await?;
    for field in &input.fields {
        *field.of_control(&mut definition) = field.of_entry(entry).to_owned();
    }
    definition.normalize()?;
    require_owner(connection, &member, &definition.owner_member_id).await?;
    let revision = update
        .current_revision
        .checked_add(1)
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "revision_limit_reached"))?;
    insert_revision(
        connection,
        &member,
        control_id,
        revision,
        &definition,
        request_id,
    )
    .await?;
    record_activity(
        connection,
        &member,
        control_id,
        revision,
        ControlActivity::Revised,
    )
    .await?;
    let active = active_packs(connection, &member).await?;
    let prefix = format!("library-update:{control_id}:{revision}");
    for pack in active.iter().filter(|pack| pack.origin == Origin::Shipped) {
        let codes: Vec<String> = update
            .added_requirements
            .iter()
            .filter(|added| added.framework == pack.framework && added.edition == pack.edition)
            .map(|added| added.identifier.clone())
            .collect();
        map_requirements(
            connection, &member, control_id, revision, pack, &codes, &prefix,
        )
        .await?;
    }
    sqlx::query(
        "INSERT INTO starter_control_updates
            (workspace_id, control_id, library_version, library_entry, control_revision, recorded_by_member_id, request_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&member.workspace_id)
    .bind(control_id)
    .bind(library.version)
    .bind(DbJson(entry))
    .bind(revision)
    .bind(&member.member_id)
    .bind(request_id)
    .execute(connection)
    .await
    .map_err(access::unavailable)?;
    Ok((
        StatusCode::CREATED,
        AppliedLibraryUpdate {
            access: member,
            control_id: control_id.to_string(),
            revision,
            library_version: library.version,
        },
    ))
}

#[utoipa::path(
    post, path = "/api/starter-controls/controls/{id}/library-update",
    operation_id = "applyStarterControlLibraryUpdate",
    params(("id" = String, Path, description = "Control ID")),
    request_body = ApplyLibraryUpdate,
    responses(
        (status = 200, description = "The update already applied for this request ID", body = AppliedLibraryUpdate),
        (status = 201, description = "Chosen library changes recorded as a new control revision; other fields keep the operator's text", body = AppliedLibraryUpdate),
        (status = 400, description = "Invalid input or a field the library did not change", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Control unavailable in this scope or not adopted from the library", body = ApiError),
        (status = 409, description = "Library or revision changed, nothing to apply, or request ID reused", body = ApiError),
        (status = 500, description = "The update could not be recorded", body = ApiError)
    )
)]
pub(crate) async fn apply_update(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<ApplyLibraryUpdate>, JsonRejection>,
) -> Result<(StatusCode, Json<AppliedLibraryUpdate>), ApiFailure> {
    let (mut tx, member) = operator(&state, &headers, true).await?;
    let Path(id) = path.map_err(|_| not_found())?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let (status, applied) = apply(&mut tx, member, id, library::shipped(), input).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok((status, Json(applied)))
}
