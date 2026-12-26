//! Previewing the starter library against the active packs and adopting a selection of it.

use std::collections::{BTreeSet, HashMap, HashSet};

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::library::AdoptionEvidence;
use super::{
    ActivePack, PackRef, active_packs, create_control, definition, library, lock_workspace,
    map_and_cite_requirements, request_digest, require_owner, today,
    updates::{MappingUpdate, RequirementRef, mapping_updates},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::Member,
    control_register::{
        evidence_items, evidence_schedule::EvidenceSchedule, invalid, not_found, responsibilities,
    },
    errors,
    framework_packs::{Origin, WriteBinding, catalogue},
};

#[derive(Clone, Copy, Debug, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EntryStatus {
    /// Not adopted yet; offered when it maps to a chosen framework.
    Available,
    /// A control was created from this entry.
    Adopted,
    /// The team chose not to adopt this entry; the requirements it maps to stay uncovered.
    NotAdopted,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OfferedEntry {
    #[serde(flatten)]
    entry: library::LibraryEntry,
    /// The program responsibility the entry carries; its holder owns a control adopted from it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    responsibility: Option<responsibilities::ResponsibilityKey>,
    /// How a control adopted from this entry is evidenced.
    evidence: EvidenceSchedule,
    status: EntryStatus,
    /// The control created from this entry.
    #[schema(required = true)]
    control_id: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LibraryPack {
    framework: String,
    edition: String,
    name: String,
    /// Active in this workspace; only active packs can be chosen for adoption.
    active: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StarterLibrary {
    access: Member,
    version: i32,
    name: String,
    note: String,
    /// Shipped packs the library maps to.
    packs: Vec<LibraryPack>,
    entries: Vec<OfferedEntry>,
    /// Adopted controls the library maps to requirements of frameworks activated after
    /// adoption; each is applied as a new revision through the library update.
    mapping_updates: Vec<MappingUpdate>,
    /// Requirements of active shipped frameworks that need no starter control: a control the team
    /// wrote itself is mapped to them, directly or through a section above them, so another one
    /// could double it, or they do not apply.
    own_coverage: Vec<RequirementRef>,
}

#[derive(FromRow)]
struct EntryDecision {
    library_entry_id: String,
    control_id: Option<String>,
}

/// The requirements of active shipped packs that controls not adopted from the library are mapped to,
/// those inside a section such a control is still mapped to included, and the requirements that do
/// not apply.
async fn own_coverage(
    connection: &mut PgConnection,
    member: &Member,
    active: &[ActivePack],
) -> Result<Vec<RequirementRef>, AppError> {
    let packs: Vec<i64> = active
        .iter()
        .filter(|pack| pack.origin == Origin::Shipped)
        .map(|pack| pack.id)
        .collect();
    sqlx::query_as(
        "WITH RECURSIVE covered AS (
             SELECT r.workspace_id, r.pack_id, r.identifier
             FROM framework_requirement_mappings m
             JOIN framework_pack_requirements r
               ON (r.workspace_id, r.id) = (m.workspace_id, m.requirement_id)
             JOIN program_controls c ON (c.workspace_id, c.id) = (m.workspace_id, m.control_id)
             WHERE m.workspace_id = $1 AND r.pack_id = ANY($2)
               AND m.unmapped_at IS NULL AND c.retired_at IS NULL
               AND NOT EXISTS (
                   SELECT 1 FROM control_adoption_entries e
                   WHERE (e.workspace_id, e.control_id) = (c.workspace_id, c.id)
                     AND e.library_entry_id IS NOT NULL)
             UNION
             SELECT r.workspace_id, r.pack_id, r.identifier
             FROM requirements_not_applicable($1, NULL) excluded
             JOIN framework_pack_requirements r
               ON (r.workspace_id, r.id) = ($1, excluded.requirement_id)
             WHERE r.pack_id = ANY($2)
             UNION
             SELECT r.workspace_id, r.pack_id, r.identifier
             FROM covered
             JOIN framework_pack_requirements r
               ON (r.workspace_id, r.pack_id, r.parent_identifier)
                = (covered.workspace_id, covered.pack_id, covered.identifier)
         )
         SELECT p.framework, p.edition, covered.identifier
         FROM covered
         JOIN framework_packs p ON (p.workspace_id, p.id) = (covered.workspace_id, covered.pack_id)
         ORDER BY p.framework, p.edition, covered.identifier",
    )
    .bind(&member.workspace_id)
    .bind(&packs)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// The latest decision per library entry: adopted wins over any earlier "not adopted".
async fn decisions(
    connection: &mut PgConnection,
    member: &Member,
) -> Result<HashMap<String, Option<String>>, AppError> {
    let rows = sqlx::query_as::<_, EntryDecision>(
        "SELECT DISTINCT ON (library_entry_id) library_entry_id, control_id::text AS control_id
         FROM control_adoption_entries
         WHERE workspace_id = $1 AND library_entry_id IS NOT NULL
         ORDER BY library_entry_id, control_id IS NULL, id DESC",
    )
    .bind(&member.workspace_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(rows
        .into_iter()
        .map(|row| (row.library_entry_id, row.control_id))
        .collect())
}

#[utoipa::path(
    get, path = "/api/starter-controls", operation_id = "listStarterControls",
    responses(
        (status = 200, description = "The starter control library with each entry's adoption state in this workspace", body = StarterLibrary),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Starter controls unavailable in this scope", body = ApiError),
        (status = 500, description = "The library could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<StarterLibrary>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let library = library::shipped()?;
    let active = active_packs(&mut tx, &member).await?;
    let decisions = decisions(&mut tx, &member).await?;
    let mapping_updates = mapping_updates(&mut tx, &member, library, &active).await?;
    let own_coverage = own_coverage(&mut tx, &member, &active).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let referenced: BTreeSet<(&str, &str)> = library
        .entries
        .iter()
        .flat_map(|entry| &entry.mappings)
        .map(|mapping| (mapping.framework.as_str(), mapping.edition.as_str()))
        .collect();
    let packs = catalogue::all()
        .iter()
        .filter(|pack| {
            referenced.contains(&(pack.file.framework.as_str(), pack.file.edition.as_str()))
        })
        .map(|pack| LibraryPack {
            framework: pack.file.framework.clone(),
            edition: pack.file.edition.clone(),
            name: pack.file.name.clone(),
            active: active.iter().any(|active| {
                active.origin == Origin::Shipped
                    && active.framework == pack.file.framework
                    && active.edition == pack.file.edition
            }),
        })
        .collect();
    let entries = library
        .entries
        .iter()
        .map(|entry| {
            let (status, control_id) = match decisions.get(&entry.id) {
                Some(Some(control)) => (EntryStatus::Adopted, Some(control.clone())),
                Some(None) => (EntryStatus::NotAdopted, None),
                None => (EntryStatus::Available, None),
            };
            OfferedEntry {
                responsibility: responsibilities::of_entry(&entry.id),
                evidence: entry.evidence(),
                entry: entry.clone(),
                status,
                control_id,
            }
        })
        .collect();
    Ok(Json(StarterLibrary {
        access: member,
        version: library.version,
        name: library.name.clone(),
        note: library.note.clone(),
        packs,
        entries,
        mapping_updates,
        own_coverage,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AdoptStarterControls {
    #[serde(flatten)]
    binding: WriteBinding,
    /// The library version the operator previewed.
    library_version: i32,
    /// Active shipped packs to adopt for; created controls are mapped to these packs only.
    packs: Vec<PackRef>,
    /// Entries to create controls from.
    entry_ids: Vec<String>,
    /// The entries the operator was shown. When present, it holds every entry in `entryIds`, each entry in it is
    /// offered for the packs, and only these entries are decided: the ones not in `entryIds` are recorded as not
    /// adopted. When absent, every entry offered for the packs is decided.
    shown_entry_ids: Option<Vec<String>>,
    owner_member_id: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AdoptedControl {
    /// The library entry the control came from; absent for imported controls.
    #[schema(required = true)]
    entry_id: Option<String>,
    control_id: String,
    title: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NotAdoptedEntry {
    entry_id: String,
    title: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Adoption {
    id: String,
    /// Library version the controls came from; absent for imports.
    #[schema(required = true)]
    library_version: Option<i32>,
    owner_member_id: String,
    recorded_by_member_id: String,
    recorded_at: DateTime<Utc>,
    created: Vec<AdoptedControl>,
    not_adopted: Vec<NotAdoptedEntry>,
}

#[derive(Serialize, ToSchema)]
pub struct AdoptionResponse {
    pub(super) access: Member,
    pub(super) adoption: Adoption,
}

#[derive(FromRow)]
struct AdoptionRow {
    id: i64,
    library_version: Option<i32>,
    owner_member_id: String,
    recorded_by_member_id: String,
    recorded_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct AdoptionEntryRow {
    library_entry_id: Option<String>,
    control_id: Option<String>,
    title: String,
}

/// The recorded adoption or import for a member's request ID, if any.
pub(super) async fn by_request(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
) -> Result<Option<(i64, String)>, AppError> {
    sqlx::query_as::<_, (i64, String)>(
        "SELECT id, request_digest FROM control_adoptions
         WHERE workspace_id = $1 AND recorded_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Reads a recorded adoption back, entries in the order they were offered.
pub(super) async fn read(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<Adoption, AppError> {
    let row = sqlx::query_as::<_, AdoptionRow>(
        "SELECT id, library_version, owner_member_id, recorded_by_member_id, recorded_at
         FROM control_adoptions WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let entries = sqlx::query_as::<_, AdoptionEntryRow>(
        "SELECT e.library_entry_id, e.control_id::text AS control_id,
                COALESCE(c.title, e.library_entry->>'title') AS title
         FROM control_adoption_entries e
         LEFT JOIN program_controls c ON (c.workspace_id, c.id) = (e.workspace_id, e.control_id)
         WHERE e.workspace_id = $1 AND e.adoption_id = $2
         ORDER BY e.position",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut created = Vec::new();
    let mut not_adopted = Vec::new();
    for entry in entries {
        match (entry.control_id, entry.library_entry_id) {
            (Some(control_id), entry_id) => created.push(AdoptedControl {
                entry_id,
                control_id,
                title: entry.title,
            }),
            (None, Some(entry_id)) => not_adopted.push(NotAdoptedEntry {
                entry_id,
                title: entry.title,
            }),
            (None, None) => {}
        }
    }
    Ok(Adoption {
        id: row.id.to_string(),
        library_version: row.library_version,
        owner_member_id: row.owner_member_id,
        recorded_by_member_id: row.recorded_by_member_id,
        recorded_at: row.recorded_at,
        created,
        not_adopted,
    })
}

#[utoipa::path(
    post, path = "/api/starter-controls/adoptions", operation_id = "adoptStarterControls",
    request_body = AdoptStarterControls,
    responses(
        (status = 200, description = "The adoption already recorded for this request ID; nothing new was created", body = AdoptionResponse),
        (status = 201, description = "Controls created at revision 1 with their requirement mappings and the shipped evidence items of their entries; deselected entries recorded as not adopted", body = AdoptionResponse),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Starter controls, a pack or the owner unavailable in this scope", body = ApiError),
        (status = 409, description = "Library changed since the preview, pack inactive, entry already adopted or not offered, or request ID reused", body = ApiError),
        (status = 500, description = "The adoption could not be recorded", body = ApiError)
    )
)]
pub async fn adopt(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<AdoptStarterControls>, JsonRejection>,
) -> Result<(StatusCode, Json<AdoptionResponse>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    input.binding.authorize(&member)?;
    let request_id = std::mem::take(&mut input.binding.request_id);
    input.packs.sort();
    input.entry_ids.sort();
    if let Some(shown) = input.shown_entry_ids.as_mut() {
        shown.sort();
    }
    let distinct = |ids: &[String]| ids.windows(2).all(|pair| pair[0] != pair[1]);
    if input.packs.is_empty()
        || input.entry_ids.is_empty()
        || input.packs.windows(2).any(|pair| pair[0] == pair[1])
        || !distinct(&input.entry_ids)
        || input.shown_entry_ids.as_deref().is_some_and(|shown| {
            !distinct(shown) || !input.entry_ids.iter().all(|id| shown.contains(id))
        })
    {
        return Err(invalid());
    }
    // A request without the shown list keeps the digest it always had, so a recorded request still replays.
    let digest = match &input.shown_entry_ids {
        None => request_digest(&(
            input.library_version,
            &input.packs,
            &input.entry_ids,
            &input.owner_member_id,
        )),
        Some(shown) => request_digest(&(
            input.library_version,
            &input.packs,
            &input.entry_ids,
            &input.owner_member_id,
            shown,
        )),
    };
    lock_workspace(&mut tx, &member).await?;
    if let Some((id, recorded)) = by_request(&mut tx, &member, &request_id).await? {
        if recorded != digest {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        let adoption = read(&mut tx, &member, id).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(AdoptionResponse {
                access: member,
                adoption,
            }),
        ));
    }

    let library = library::shipped()?;
    if input.library_version != library.version {
        return Err(errors::conflict(ErrorCode::LibraryChanged));
    }
    let active = active_packs(&mut tx, &member).await?;
    let mut chosen: Vec<&ActivePack> = Vec::new();
    for pack in &input.packs {
        match active.iter().find(|active| {
            active.origin == Origin::Shipped
                && active.framework == pack.framework
                && active.edition == pack.edition
        }) {
            Some(active) => chosen.push(active),
            None if catalogue::find(&pack.framework, &pack.edition).is_some() => {
                return Err(errors::conflict(ErrorCode::PackInactive));
            }
            None => return Err(not_found()),
        }
    }
    require_owner(&mut tx, &member, &input.owner_member_id).await?;
    let decided = decisions(&mut tx, &member).await?;
    let offered: Vec<&library::LibraryEntry> = library
        .entries
        .iter()
        .filter(|entry| !matches!(decided.get(&entry.id), Some(Some(_))))
        .filter(|entry| {
            chosen
                .iter()
                .any(|pack| !entry.codes(&pack.framework, &pack.edition).is_empty())
        })
        .collect();
    let selected: HashSet<&str> = input.entry_ids.iter().map(String::as_str).collect();
    if selected
        .iter()
        .any(|id| !offered.iter().any(|entry| entry.id == *id))
    {
        return Err(errors::conflict(ErrorCode::EntryUnavailable));
    }
    // Only the entries the operator was shown are decided; without the list that is every offered entry.
    let decided_here: Vec<&library::LibraryEntry> = match &input.shown_entry_ids {
        None => offered,
        Some(shown) => {
            if shown
                .iter()
                .any(|id| !offered.iter().any(|entry| entry.id == *id))
            {
                return Err(invalid());
            }
            offered
                .into_iter()
                .filter(|entry| shown.contains(&entry.id))
                .collect()
        }
    };

    let adoption_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO control_adoptions
            (workspace_id, source, library_version, owner_member_id, request_digest, recorded_by_member_id, request_id)
         VALUES ($1, 'starter_library', $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(library.version)
    .bind(&input.owner_member_id)
    .bind(&digest)
    .bind(&member.member_id)
    .bind(&request_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let today = today(&mut tx).await?;
    // A control whose entry carries a responsibility with a holder who may own controls goes to
    // that holder; every other control goes to the owner the adoption names.
    let holders = responsibilities::holders(&mut tx, &member.workspace_id).await?;
    for (position, entry) in decided_here.iter().enumerate() {
        let control_id = if selected.contains(entry.id.as_str()) {
            let owner = responsibilities::default_control_owner(
                &mut tx,
                &member.workspace_id,
                &holders,
                &entry.id,
                &input.owner_member_id,
            )
            .await?;
            let definition = definition(
                &entry.title,
                &entry.objective,
                &entry.scope,
                owner,
                today,
                entry.review_interval,
                entry.evidence(),
            )?;
            let prefix = format!("adoption:{adoption_id}:{position}");
            let control_id = create_control(
                &mut tx,
                &member,
                &definition,
                &prefix,
                entry.review_interval,
            )
            .await?;
            evidence_items::attach_shipped(&mut tx, &member, control_id, &entry.id, &prefix)
                .await?;
            for pack in &chosen {
                let codes = entry.codes(&pack.framework, &pack.edition);
                map_and_cite_requirements(&mut tx, &member, control_id, 1, pack, codes, &prefix)
                    .await?;
            }
            Some(control_id)
        } else {
            None
        };
        sqlx::query(
            "INSERT INTO control_adoption_entries
                (workspace_id, adoption_id, position, library_entry_id, library_entry, control_id)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&member.workspace_id)
        .bind(adoption_id)
        .bind(position as i32)
        .bind(&entry.id)
        .bind(DbJson(*entry))
        .bind(control_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
    }
    let adoption = read(&mut tx, &member, adoption_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(AdoptionResponse {
            access: member,
            adoption,
        }),
    ))
}

/// Starter entries the workspace chose not to adopt, by the requirement code they map to in
/// one pack edition, so the gap view can say why a requirement has no control.
pub(crate) async fn not_adopted(
    connection: &mut PgConnection,
    member: &Member,
    framework: &str,
    edition: &str,
) -> Result<HashMap<String, Vec<NotAdoptedEntry>>, AppError> {
    let entries = sqlx::query_scalar::<_, DbJson<library::LibraryEntry>>(
        "SELECT DISTINCT ON (e.library_entry_id) e.library_entry
         FROM control_adoption_entries e
         WHERE e.workspace_id = $1 AND e.control_id IS NULL AND e.library_entry_id IS NOT NULL
           AND NOT EXISTS (
               SELECT 1 FROM control_adoption_entries adopted
               WHERE (adopted.workspace_id, adopted.library_entry_id) = (e.workspace_id, e.library_entry_id)
                 AND adopted.control_id IS NOT NULL
           )
         ORDER BY e.library_entry_id, e.id DESC",
    )
    .bind(&member.workspace_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut by_code: HashMap<String, Vec<NotAdoptedEntry>> = HashMap::new();
    for DbJson(entry) in entries {
        for code in entry.codes(framework, edition) {
            by_code
                .entry(code.clone())
                .or_default()
                .push(NotAdoptedEntry {
                    entry_id: entry.id.clone(),
                    title: entry.title.clone(),
                });
        }
    }
    Ok(by_code)
}
