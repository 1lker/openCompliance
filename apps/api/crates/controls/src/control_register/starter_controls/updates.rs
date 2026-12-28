//! Newer library versions and frameworks activated after adoption never change an adopted
//! control's text or mappings by themselves: the operator reads the difference and applies the
//! parts they want as a new revision. The connector tests that check the control are not part of
//! its definition and follow the running library (`evidence_schedule::control_test_rules`).

use std::collections::{HashMap, HashSet};

use axum::{
    Json,
    extract::{
        Path, State,
        rejection::{JsonRejection, PathRejection},
    },
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    ActivePack, active_packs,
    library::{self, Library, LibraryEntry},
    lock_workspace, map_and_cite_requirements, request_digest, require_owner,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::Member,
    control_register::{
        ControlActivity, ControlDefinition, LATEST_CONTROL_REVISION, ORIGINAL_DEFINITION, invalid,
        not_found, positive_id, record_activity,
        retirement::require_not_retired,
        revisions::{current_head, insert_revision, require_control},
    },
    errors,
    framework_packs::{Origin, WriteBinding, applicability::LeftOutOfShipped},
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, ToSchema)]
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

/// A requirement of a shipped framework pack edition, by code.
#[derive(
    Clone, Debug, Deserialize, Eq, FromRow, Hash, Ord, PartialEq, PartialOrd, Serialize, ToSchema,
)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RequirementRef {
    framework: String,
    edition: String,
    identifier: String,
}

impl RequirementRef {
    pub(crate) fn names(&self, framework: &str, edition: &str, identifier: &str) -> bool {
        self.framework == framework && self.edition == edition && self.identifier == identifier
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AddedRequirement {
    framework: String,
    edition: String,
    identifier: String,
    /// Only requirements of active packs can be mapped when the update is applied.
    pack_active: bool,
}

impl AddedRequirement {
    fn reference(&self) -> RequirementRef {
        RequirementRef {
            framework: self.framework.clone(),
            edition: self.edition.clone(),
            identifier: self.identifier.clone(),
        }
    }
}

/// An adopted control the library maps to requirements of active frameworks that the control
/// is not mapped to yet, with no text change to review.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MappingUpdate {
    control_id: String,
    entry_id: String,
    /// The control's current title.
    title: String,
    current_revision: i32,
    requirements: Vec<RequirementRef>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LibraryUpdate {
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

#[derive(FromRow)]
struct AdoptedRow {
    control_id: i64,
    /// Library version the control was adopted from or last updated to.
    version: i32,
    /// The entry text at that version.
    entry: DbJson<LibraryEntry>,
    revision: i32,
    title: String,
}

/// Controls adopted from the library with their baseline, current revision and title; one
/// control when `control_id` is given.
async fn adopted(
    connection: &mut PgConnection,
    member: &Member,
    control_id: Option<i64>,
) -> Result<Vec<AdoptedRow>, AppError> {
    sqlx::query_as::<_, AdoptedRow>(sqlx::AssertSqlSafe(format!(
        "SELECT e.control_id, COALESCE(u.library_version, a.library_version) AS version,
                COALESCE(u.library_entry, e.library_entry) AS entry,
                COALESCE(latest.revision, 1) AS revision,
                COALESCE(latest.definition->>'title', c.title) AS title
         FROM control_adoption_entries e
         JOIN control_adoptions a ON (a.workspace_id, a.id) = (e.workspace_id, e.adoption_id)
         JOIN program_controls c ON (c.workspace_id, c.id) = (e.workspace_id, e.control_id)
         {LATEST_CONTROL_REVISION}
         LEFT JOIN LATERAL (
             SELECT library_version, library_entry FROM starter_control_updates u
             WHERE (u.workspace_id, u.control_id) = (e.workspace_id, e.control_id)
             ORDER BY u.id DESC LIMIT 1
         ) u ON TRUE
         WHERE e.workspace_id = $1 AND e.library_entry IS NOT NULL
           AND ($2::bigint IS NULL OR e.control_id = $2)
           AND (c.retired_at IS NULL OR $2::bigint IS NOT NULL)
         ORDER BY e.control_id"
    )))
    .bind(&member.workspace_id)
    .bind(control_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Requirements of shipped packs each control is mapped to, at any revision.
async fn mapped(
    connection: &mut PgConnection,
    member: &Member,
    controls: &[i64],
) -> Result<HashMap<i64, HashSet<RequirementRef>>, AppError> {
    let rows = sqlx::query_as::<_, (i64, String, String, String)>(
        "SELECT m.control_id, p.framework, p.edition, r.identifier
         FROM framework_requirement_mappings m
         JOIN framework_pack_requirements r ON (r.workspace_id, r.id) = (m.workspace_id, m.requirement_id)
         JOIN framework_packs p ON (p.workspace_id, p.id) = (r.workspace_id, r.pack_id)
         WHERE m.workspace_id = $1 AND m.control_id = ANY($2)
           AND m.unmapped_at IS NULL AND p.origin = 'shipped'",
    )
    .bind(&member.workspace_id)
    .bind(controls)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut by_control: HashMap<i64, HashSet<RequirementRef>> = HashMap::new();
    for (control, framework, edition, identifier) in rows {
        by_control
            .entry(control)
            .or_default()
            .insert(RequirementRef {
                framework,
                edition,
                identifier,
            });
    }
    Ok(by_control)
}

/// Requirement mappings the operator declined in earlier updates of each control, or dismissed as suggestions.
pub(crate) async fn declined(
    connection: &mut PgConnection,
    member: &Member,
    controls: &[i64],
) -> Result<HashMap<i64, HashSet<RequirementRef>>, AppError> {
    let rows = sqlx::query_as::<_, (i64, DbJson<Vec<RequirementRef>>)>(
        "SELECT control_id, declined_requirements FROM starter_control_updates
         WHERE workspace_id = $1 AND control_id = ANY($2)",
    )
    .bind(&member.workspace_id)
    .bind(controls)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut by_control: HashMap<i64, HashSet<RequirementRef>> = HashMap::new();
    for (control, DbJson(requirements)) in rows {
        by_control.entry(control).or_default().extend(requirements);
    }
    let dismissed = sqlx::query_as::<_, (i64, String, String, String)>(
        "SELECT d.control_id, p.framework, p.edition, r.identifier
         FROM control_suggestion_decisions d
         JOIN framework_pack_requirements r ON (r.workspace_id, r.id) = (d.workspace_id, d.requirement_id)
         JOIN framework_packs p ON (p.workspace_id, p.id) = (r.workspace_id, r.pack_id)
         WHERE d.workspace_id = $1 AND d.control_id = ANY($2)
           AND NOT d.accepted AND p.origin = 'shipped'",
    )
    .bind(&member.workspace_id)
    .bind(controls)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    for (control, framework, edition, identifier) in dismissed {
        by_control
            .entry(control)
            .or_default()
            .insert(RequirementRef {
                framework,
                edition,
                identifier,
            });
    }
    Ok(by_control)
}

/// The library entry an update would move the control to: the newer version's entry, or the
/// baseline itself while the library has not moved on. `None` when the entry was withdrawn.
fn target<'a>(library: &'a Library, row: &'a AdoptedRow) -> Option<&'a LibraryEntry> {
    let DbJson(baseline) = &row.entry;
    match library.version.cmp(&row.version) {
        std::cmp::Ordering::Greater => library.entry(&baseline.id),
        std::cmp::Ordering::Equal => Some(baseline),
        std::cmp::Ordering::Less => None,
    }
}

/// Mappings an update offers: requirements of active packs in `target` that the control is not
/// mapped to, that apply and that the operator has not declined, and, from a newer version, requirements it adds
/// in packs that are not active, for information.
fn added_requirements(
    baseline: &LibraryEntry,
    target: &LibraryEntry,
    newer: bool,
    active: &[ActivePack],
    mapped: Option<&HashSet<RequirementRef>>,
    declined: Option<&HashSet<RequirementRef>>,
    left_out: &LeftOutOfShipped,
) -> Vec<AddedRequirement> {
    let mut added = Vec::new();
    for mapping in &target.mappings {
        let pack_active = active.iter().any(|pack| {
            pack.origin == Origin::Shipped
                && pack.framework == mapping.framework
                && pack.edition == mapping.edition
        });
        let before = baseline.codes(&mapping.framework, &mapping.edition);
        for code in &mapping.requirements {
            if left_out.contains(&mapping.framework, &mapping.edition, code) {
                continue;
            }
            let requirement = AddedRequirement {
                framework: mapping.framework.clone(),
                edition: mapping.edition.clone(),
                identifier: code.clone(),
                pack_active,
            };
            let reference = requirement.reference();
            let offered = if pack_active {
                !mapped.is_some_and(|set| set.contains(&reference))
                    && !declined.is_some_and(|set| set.contains(&reference))
            } else {
                newer && !before.contains(code)
            };
            if offered {
                added.push(requirement);
            }
        }
    }
    added
}

/// Adopted controls that can take mappings to active frameworks without a text change, for the
/// starter flow to offer after a framework is activated.
pub(super) async fn mapping_updates(
    connection: &mut PgConnection,
    member: &Member,
    library: &Library,
    active: &[ActivePack],
) -> Result<Vec<MappingUpdate>, AppError> {
    let rows = adopted(connection, member, None).await?;
    let ids: Vec<i64> = rows.iter().map(|row| row.control_id).collect();
    let mapped = mapped(connection, member, &ids).await?;
    let declined = declined(connection, member, &ids).await?;
    let left_out = LeftOutOfShipped::read(connection, &member.workspace_id).await?;
    let mut updates = Vec::new();
    for row in &rows {
        let DbJson(baseline) = &row.entry;
        let Some(entry) = target(library, row) else {
            continue;
        };
        if UpdateField::ALL
            .iter()
            .any(|field| field.of_entry(baseline) != field.of_entry(entry))
        {
            continue;
        }
        let requirements: Vec<RequirementRef> = added_requirements(
            baseline,
            entry,
            library.version > row.version,
            active,
            mapped.get(&row.control_id),
            declined.get(&row.control_id),
            &left_out,
        )
        .iter()
        .filter(|added| added.pack_active)
        .map(AddedRequirement::reference)
        .collect();
        if !requirements.is_empty() {
            updates.push(MappingUpdate {
                control_id: row.control_id.to_string(),
                entry_id: baseline.id.clone(),
                title: row.title.clone(),
                current_revision: row.revision,
                requirements,
            });
        }
    }
    Ok(updates)
}

/// The control's current definition and revision number.
async fn current(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
) -> Result<(ControlDefinition, i32), AppError> {
    let (DbJson(definition), revision) =
        sqlx::query_as::<_, (DbJson<ControlDefinition>, i32)>(sqlx::AssertSqlSafe(format!(
            "SELECT COALESCE(latest.definition, {ORIGINAL_DEFINITION}), COALESCE(latest.revision, 1)
             FROM program_controls c
             {LATEST_CONTROL_REVISION}
             WHERE c.workspace_id = $1 AND c.id = $2"
        )))
        .bind(&member.workspace_id)
        .bind(control_id)
        .fetch_optional(connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    Ok((definition, revision))
}

/// Compares an adopted control with `library` and the active frameworks. Reads only.
pub async fn difference(
    connection: &mut PgConnection,
    member: Member,
    control_id: i64,
    library: &Library,
) -> Result<LibraryUpdate, AppError> {
    require_control(connection, &member, control_id, false).await?;
    let row = adopted(connection, &member, Some(control_id))
        .await?
        .into_iter()
        .next()
        .ok_or_else(not_found)?;
    let (mut definition, current_revision) = current(connection, &member, control_id).await?;
    let DbJson(baseline) = &row.entry;
    let newer = library.version > row.version;
    let mut changes = Vec::new();
    let mut added = Vec::new();
    if let Some(entry) = target(library, &row) {
        if newer {
            for field in UpdateField::ALL {
                let adopted = field.of_entry(baseline);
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
        }
        let active = active_packs(connection, &member).await?;
        let ids = [control_id];
        let mapped = mapped(connection, &member, &ids).await?;
        let declined = declined(connection, &member, &ids).await?;
        let left_out = LeftOutOfShipped::read(connection, &member.workspace_id).await?;
        added = added_requirements(
            baseline,
            entry,
            newer,
            &active,
            mapped.get(&control_id),
            declined.get(&control_id),
            &left_out,
        );
    }
    Ok(LibraryUpdate {
        access: member,
        control_id: control_id.to_string(),
        entry_id: baseline.id.clone(),
        adopted_version: row.version,
        library_version: library.version,
        current_revision,
        entry_withdrawn: newer && library.entry(&baseline.id).is_none(),
        changes,
        added_requirements: added,
    })
}

#[utoipa::path(
    get, path = "/api/starter-controls/controls/{id}/library-update",
    operation_id = "readStarterControlLibraryUpdate",
    params(("id" = String, Path, description = "Control ID")),
    responses(
        (status = 200, description = "What a newer library version or a framework activated after adoption would add to this adopted control; empty when there is nothing to apply", body = LibraryUpdate),
        (status = 400, description = "Invalid control ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Control unavailable in this scope or not adopted from the library", body = ApiError),
        (status = 500, description = "The difference could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<LibraryUpdate>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Path(id) = path.map_err(|_| not_found())?;
    let id = positive_id(&id)?;
    let update = difference(&mut tx, member, id, library::shipped()?).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(update))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApplyLibraryUpdate {
    #[serde(flatten)]
    binding: WriteBinding,
    expected_revision: i32,
    /// The library version the operator read the difference from.
    library_version: i32,
    /// Changed fields to take from the library; every other field keeps the control's text.
    fields: Vec<UpdateField>,
    /// Offered requirements of active frameworks to map. The other offered requirements are
    /// recorded as declined and not offered again.
    requirements: Vec<RequirementRef>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AppliedLibraryUpdate {
    access: Member,
    control_id: String,
    revision: i32,
    library_version: i32,
}

/// Applies `library` to an adopted control as a new revision. The caller's transaction must be
/// an operator write.
pub async fn apply(
    connection: &mut PgConnection,
    member: Member,
    control_id: i64,
    library: &Library,
    mut input: ApplyLibraryUpdate,
) -> Result<(StatusCode, AppliedLibraryUpdate), AppError> {
    input.binding.authorize(&member)?;
    let request_id = std::mem::take(&mut input.binding.request_id);
    input.fields.sort();
    input.requirements.sort();
    if input.expected_revision < 1
        || (input.fields.is_empty() && input.requirements.is_empty())
        || input.fields.windows(2).any(|pair| pair[0] == pair[1])
        || input.requirements.windows(2).any(|pair| pair[0] == pair[1])
    {
        return Err(invalid());
    }
    let digest = request_digest(&(
        control_id,
        input.library_version,
        input.expected_revision,
        &input.fields,
        &input.requirements,
    ));
    // Before the control, as a move to another edition does: the packs read below stay the ones in use.
    lock_workspace(connection, &member).await?;
    require_control(connection, &member, control_id, true).await?;
    let replay = sqlx::query_as::<_, (String, i32, i32)>(
        "SELECT request_digest, library_version, control_revision FROM starter_control_updates
         WHERE workspace_id = $1 AND recorded_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&request_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some((recorded, version, revision)) = replay {
        if recorded != digest {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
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
    require_not_retired(connection, &member, control_id).await?;
    if input.library_version != library.version {
        return Err(errors::conflict(ErrorCode::LibraryChanged));
    }
    let update = difference(connection, member.clone(), control_id, library).await?;
    let offered: Vec<RequirementRef> = update
        .added_requirements
        .iter()
        .filter(|added| added.pack_active)
        .map(AddedRequirement::reference)
        .collect();
    let entry = library
        .entry(&update.entry_id)
        .filter(|_| library.version >= update.adopted_version)
        .filter(|_| !update.changes.is_empty() || !offered.is_empty())
        .ok_or_else(|| errors::conflict(ErrorCode::NoLibraryUpdate))?;
    if update.current_revision != input.expected_revision {
        return Err(errors::conflict(ErrorCode::RevisionChanged));
    }
    if input
        .fields
        .iter()
        .any(|field| !update.changes.iter().any(|change| change.field == *field))
        || input
            .requirements
            .iter()
            .any(|requirement| !offered.contains(requirement))
    {
        return Err(invalid());
    }
    let mut head = current_head(connection, &member, control_id).await?;
    for field in &input.fields {
        *field.of_control(&mut head.definition) = field.of_entry(entry).to_owned();
    }
    head.definition.normalize()?;
    require_owner(connection, &member, &head.definition.owner_member_id).await?;
    let revision = update
        .current_revision
        .checked_add(1)
        .ok_or_else(|| errors::conflict(ErrorCode::RevisionLimitReached))?;
    insert_revision(
        connection,
        &member,
        control_id,
        revision,
        &head.definition,
        head.review_interval_months,
        &request_id,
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
        let codes: Vec<String> = input
            .requirements
            .iter()
            .filter(|chosen| chosen.framework == pack.framework && chosen.edition == pack.edition)
            .map(|chosen| chosen.identifier.clone())
            .collect();
        map_and_cite_requirements(
            connection, &member, control_id, revision, pack, &codes, &prefix,
        )
        .await?;
    }
    let declined: Vec<&RequirementRef> = offered
        .iter()
        .filter(|requirement| !input.requirements.contains(requirement))
        .collect();
    sqlx::query(
        "INSERT INTO starter_control_updates
            (workspace_id, control_id, library_version, library_entry, control_revision,
             declined_requirements, request_digest, recorded_by_member_id, request_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(&member.workspace_id)
    .bind(control_id)
    .bind(library.version)
    .bind(DbJson(entry))
    .bind(revision)
    .bind(DbJson(declined))
    .bind(&digest)
    .bind(&member.member_id)
    .bind(&request_id)
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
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
        (status = 201, description = "Chosen library changes and mappings recorded as a new control revision; other fields keep the operator's text", body = AppliedLibraryUpdate),
        (status = 400, description = "Invalid input, an empty selection, or a field or requirement the update does not offer", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Control unavailable in this scope or not adopted from the library", body = ApiError),
        (status = 409, description = "Library or revision changed, nothing to apply, or request ID reused", body = ApiError),
        (status = 500, description = "The update could not be recorded", body = ApiError)
    )
)]
pub async fn apply_update(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<ApplyLibraryUpdate>, JsonRejection>,
) -> Result<(StatusCode, Json<AppliedLibraryUpdate>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Path(id) = path.map_err(|_| not_found())?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let (status, applied) = apply(&mut tx, member, id, library::shipped()?, input).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((status, Json(applied)))
}
