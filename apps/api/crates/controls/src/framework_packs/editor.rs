//! One shared draft per custom framework. Only publishing creates catalogue records.
use axum::{
    Json,
    extract::{
        Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::HeaderMap,
};
use open_compliance_core::canonical_json::sha256_hex;
use serde::{Deserialize, Serialize};
use sqlx::types::Json as DbJson;
use std::collections::BTreeSet;
use utoipa::ToSchema;

use super::{
    Origin, PackPath, REQUIREMENT_IS_SECTION, WriteBinding, applicability,
    format::{self, PackFile, RequirementDetails, RequirementEntry},
    levels, packs, recorded_pack,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::Member,
    errors::{conflict, database_input, database_unavailable, invalid, not_found},
    validation::positive_id,
};

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct EditorItem {
    identifier: String,
    title: String,
    parent: Option<String>,
    description: Option<String>,
    section: bool,
    #[serde(default)]
    details: RequirementDetails,
    control_ids: Vec<String>,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct EditorDocument {
    framework: String,
    name: String,
    edition: String,
    source_note: String,
    licence_note: String,
    items: Vec<EditorItem>,
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct EditorChoice {
    framework: String,
    name: String,
    draft: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EditorView {
    access: Member,
    choices: Vec<EditorChoice>,
    revision: i32,
    base_edition: Option<String>,
    document: Option<EditorDocument>,
}

#[derive(Deserialize)]
pub struct EditorQuery {
    framework: Option<String>,
}

#[utoipa::path(
    get, path = "/api/framework-packs/editor", operation_id = "readFrameworkEditor",
    params(("framework" = Option<String>, Query, description = "Custom framework to resume or revise")),
    responses(
        (status = 200, description = "Framework choices or current working copy", body = EditorView),
        (status = 400, description = "Invalid editor data", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role or session binding refused", body = ApiError),
        (status = 404, description = "Framework or control not found", body = ApiError),
        (status = 500, description = "Database unavailable", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<EditorQuery>, QueryRejection>,
) -> Result<Json<EditorView>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let mut view = EditorView {
        access: member,
        choices: vec![],
        revision: 0,
        base_edition: None,
        document: None,
    };
    let ws = &view.access.workspace_id;
    if let Some(key) = query.framework {
        let saved = sqlx::query_as::<_, (i32, Option<DbJson<EditorDocument>>)>(
            "SELECT revision, draft FROM framework_pack_editors
             WHERE workspace_id = $1 AND framework = $2",
        )
        .bind(ws)
        .bind(&key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(database_unavailable)?;
        if let Some((revision, draft)) = saved {
            view.revision = revision;
            view.document = draft.map(|d| d.0);
        }
        let source = sqlx::query_as::<_, (i64, String, String, String, String)>(
            "SELECT id, edition, name, source_note, licence_note FROM framework_packs
             WHERE workspace_id = $1 AND origin = 'custom' AND framework = $2 ORDER BY id DESC LIMIT 1",
        )
        .bind(ws)
        .bind(&key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(database_unavailable)?;
        if let Some((id, edition, name, source_note, licence_note)) = source {
            view.base_edition = Some(edition);
            if view.document.is_none() {
                let items = sqlx::query_scalar::<_, DbJson<EditorItem>>(sqlx::AssertSqlSafe(format!(
                    "SELECT jsonb_build_object('identifier', r.identifier, 'title', r.title, 'parent', r.parent_identifier,
                     'description', r.description, 'section', {REQUIREMENT_IS_SECTION}, 'details', COALESCE(r.details, '{{}}'::jsonb),
                     'controlIds', ARRAY(SELECT m.control_id::text FROM framework_requirement_mappings m
                     JOIN program_controls c ON (c.workspace_id, c.id) = (m.workspace_id, m.control_id)
                     WHERE (m.workspace_id, m.requirement_id) = (r.workspace_id, r.id)
                         AND m.unmapped_at IS NULL AND c.retired_at IS NULL ORDER BY m.id))
                     FROM framework_pack_requirements r WHERE r.workspace_id = $1 AND r.pack_id = $2 ORDER BY r.position",
                )))
                .bind(ws)
                .bind(id)
                .fetch_all(&mut *tx)
                .await
                .map_err(database_unavailable)?;
                view.document = Some(EditorDocument {
                    framework: key,
                    name,
                    edition: String::new(),
                    source_note,
                    licence_note,
                    items: items.into_iter().map(|item| item.0).collect(),
                });
            }
        }
        if view.document.is_none() {
            return Err(not_found());
        }
    } else {
        view.choices = sqlx::query_as(
            "SELECT DISTINCT ON (framework) framework, name, draft FROM (
             SELECT framework, draft->>'name' AS name, true AS draft, 0 AS id
             FROM framework_pack_editors WHERE workspace_id = $1 AND draft IS NOT NULL
             UNION ALL SELECT framework, name, false, id FROM framework_packs WHERE workspace_id = $1 AND origin = 'custom'
             ) choices ORDER BY framework, draft DESC, id DESC",
        )
        .bind(ws)
        .fetch_all(&mut *tx)
        .await
        .map_err(database_unavailable)?;
    }
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(view))
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EditorWrite {
    #[serde(flatten)]
    binding: WriteBinding,
    revision: i32,
    base_edition: Option<String>,
    publish: bool,
    /// Discard the saved draft at this revision. Mutually exclusive with publish.
    #[serde(default)]
    discard: bool,
    document: EditorDocument,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EditorSaved {
    access: Member,
    revision: i32,
    /// Whether the level chosen for the edition before ended with this one, which has no requirement of
    /// it: every requirement counts again.
    level_ended: bool,
}

#[utoipa::path(
    post, path = "/api/framework-packs/editor", operation_id = "saveFrameworkEditor",
    request_body = EditorWrite,
    responses(
        (status = 200, description = "Draft saved, discarded or new edition activated", body = EditorSaved),
        (status = 400, description = "Invalid editor data", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role or session binding refused", body = ApiError),
        (status = 404, description = "Framework or control not found", body = ApiError),
        (status = 409, description = "Stale revision, ID taken, request ID reused, duplicate edition or retired control", body = ApiError),
        (status = 500, description = "Database unavailable", body = ApiError)
    )
)]
pub async fn write(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<EditorWrite>, JsonRejection>,
) -> Result<Json<EditorSaved>, AppError> {
    let (mut tx, member) = crate::access::guard_locking_workspace(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.binding.authorize(&member)?;
    let doc = &input.document;
    let ws = &member.workspace_id;
    // The workspace lock also serializes imports and platform migration planning.
    let request = &input.binding.request_id;
    let digest = sha256_hex(&serde_json::to_vec(&input).map_err(|_| invalid())?);
    if let Some((previous, revision)) = sqlx::query_as::<_, (String, i32)>(
        "SELECT digest, revision FROM framework_editor_requests
         WHERE workspace_id = $1 AND member_id = $2 AND request_id = $3",
    )
    .bind(ws)
    .bind(&member.member_id)
    .bind(request)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?
    {
        if previous != digest {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(database_unavailable)?;
        return Ok(Json(EditorSaved {
            access: member,
            revision,
            level_ended: false,
        }));
    }
    if input.discard && input.publish
        || !format::slug(&doc.framework, format::IDENTIFIER_MAX)
        || format::text(&doc.name, format::TITLE_MAX).is_none()
    {
        return Err(invalid());
    }
    let existing = sqlx::query_as::<_, (i32, bool)>(
        "SELECT revision, draft IS NOT NULL FROM framework_pack_editors
         WHERE workspace_id = $1 AND framework = $2 FOR UPDATE",
    )
    .bind(ws)
    .bind(&doc.framework)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    if input.discard && !existing.is_some_and(|(_, draft)| draft) {
        return Err(not_found());
    }
    let (current, has_draft) = existing.unwrap_or_default();
    let creating = input.revision == 0 && input.base_edition.is_none();
    if creating && has_draft {
        return Err(conflict(ErrorCode::FrameworkIdTaken));
    }
    // Keep advancing after discard, even when a new draft reuses the same slug.
    if !creating && (current != input.revision || (input.base_edition.is_none() && !has_draft)) {
        return Err(conflict(ErrorCode::StaleRevision));
    }
    let revision = current.checked_add(1).ok_or_else(invalid)?;
    // Lock editions before controls, in the same order as the mapping routes.
    let editions = sqlx::query_scalar::<_, String>(
        "SELECT edition FROM framework_packs
         WHERE workspace_id = $1 AND origin = 'custom' AND framework = $2 AND NOT superseded
         ORDER BY id DESC FOR UPDATE",
    )
    .bind(ws)
    .bind(&doc.framework)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    if creating && !editions.is_empty() {
        return Err(conflict(ErrorCode::FrameworkIdTaken));
    }
    if editions.first() != input.base_edition.as_ref() {
        return Err(conflict(ErrorCode::StaleRevision));
    }
    if !input.discard && !doc.within_limits() {
        return Err(invalid());
    }
    let mut controls = BTreeSet::new();
    let mut identifiers = vec![];
    let mut ids = vec![];
    for item in doc.items.iter().filter(|_| !input.discard) {
        let mut unique = BTreeSet::new();
        for value in &item.control_ids {
            let id = positive_id(value)?;
            if item.section || !unique.insert(id) {
                return Err(invalid());
            }
            controls.insert(id);
            identifiers.push(item.identifier.as_str());
            ids.push(id);
        }
    }
    if !controls.is_empty() {
        let rows = sqlx::query_as::<_, (i64, bool)>(
            "SELECT id, retired_at IS NOT NULL FROM program_controls
             WHERE workspace_id = $1 AND id = ANY($2) ORDER BY id FOR UPDATE",
        )
        .bind(ws)
        .bind(controls.iter().copied().collect::<Vec<_>>())
        .fetch_all(&mut *tx)
        .await
        .map_err(database_unavailable)?;
        if rows.len() != controls.len() {
            return Err(not_found());
        }
        if rows.iter().any(|(_, retired)| *retired) {
            return Err(conflict(ErrorCode::ControlRetired));
        }
    }
    let mut level_ended = false;
    if input.publish {
        let pack = doc.validated()?;
        let path = PackPath {
            origin: Origin::Custom,
            framework: doc.framework.clone(),
            edition: doc.edition.clone(),
        };
        // Separate internal pack/activation keys from user-supplied import keys.
        let request = &format!("editor:{digest}");
        if !packs::insert_pack(&mut tx, &member, &path, &pack, request).await? {
            return Err(conflict(ErrorCode::PackEditionExists));
        }
        let row = recorded_pack(&mut tx, &member, &path, true)
            .await?
            .ok_or_else(not_found)?;
        packs::record_activation(&mut tx, &member, row.id, true, request).await?;
        sqlx::query(
            "UPDATE framework_packs SET superseded = true
             WHERE workspace_id = $1 AND origin = 'custom' AND framework = $2 AND id < $3 AND NOT superseded",
        )
        .bind(ws)
        .bind(&doc.framework)
        .bind(row.id)
        .execute(&mut *tx)
        .await
        .map_err(database_unavailable)?;
        sqlx::query(
            "WITH mapped AS (
             INSERT INTO framework_requirement_mappings
                 (workspace_id, requirement_id, control_id, control_revision, mapped_by_member_id, request_id)
             SELECT $1, r.id, pair.control_id,
                 COALESCE((SELECT max(revision) FROM program_control_revisions
                           WHERE workspace_id = $1 AND control_id = pair.control_id), 1),
             $3, 'editor:'||r.id||':'||pair.control_id
             FROM unnest($4::text[], $5::bigint[]) AS pair(identifier, control_id)
             JOIN framework_pack_requirements r ON r.workspace_id = $1 AND r.pack_id = $2 AND r.identifier = pair.identifier
             RETURNING control_id, control_revision)
             INSERT INTO access_events(workspace_id, member_id, kind, control_id, control_revision)
             SELECT $1, $3, 'framework_requirement_mapped', control_id, control_revision FROM mapped",
        )
        .bind(ws)
        .bind(row.id)
        .bind(&member.member_id)
        .bind(identifiers)
        .bind(ids)
        .execute(&mut *tx)
        .await
        .map_err(database_input)?;
        let earlier: Option<i64> = sqlx::query_scalar(
            "SELECT max(id) FROM framework_packs
             WHERE workspace_id = $1 AND origin = 'custom' AND framework = $2 AND id < $3",
        )
        .bind(ws)
        .bind(&doc.framework)
        .bind(row.id)
        .fetch_one(&mut *tx)
        .await
        .map_err(database_unavailable)?;
        if let Some(earlier) = earlier {
            applicability::carry_over(&mut tx, ws, earlier, row.id, None).await?;
            level_ended = levels::carry_over(&mut tx, ws, earlier, row.id).await?;
        }
    }
    sqlx::query(
        "INSERT INTO framework_pack_editors (workspace_id, framework, revision, draft, edited_by_member_id)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (workspace_id, framework) DO UPDATE SET revision = excluded.revision,
         draft = excluded.draft, edited_by_member_id = excluded.edited_by_member_id, edited_at = statement_timestamp()",
    )
    .bind(ws).bind(&doc.framework).bind(revision)
    .bind((!input.publish && !input.discard).then_some(DbJson(doc)))
    .bind(&member.member_id).execute(&mut *tx).await.map_err(database_input)?;
    sqlx::query(
        "INSERT INTO framework_editor_requests (workspace_id, member_id, request_id, digest, revision)
         VALUES ($1, $2, $3, $4, $5)",
    ).bind(ws).bind(&member.member_id).bind(request).bind(digest).bind(revision)
    .execute(&mut *tx).await.map_err(database_input)?;
    let kind = if input.publish {
        "framework_edition_published"
    } else if input.discard {
        "framework_draft_discarded"
    } else {
        "framework_draft_saved"
    };
    sqlx::query("INSERT INTO access_events (workspace_id, member_id, kind) VALUES ($1, $2, $3)")
        .bind(ws)
        .bind(&member.member_id)
        .bind(kind)
        .execute(&mut *tx)
        .await
        .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(EditorSaved {
        access: member,
        revision,
        level_ended,
    }))
}

impl EditorDocument {
    // A draft may be incomplete, but every field must fit the published format.
    fn within_limits(&self) -> bool {
        let fits = |value: &str, limit| value.chars().count() <= limit;
        let note = |value: &str| fits(value, crate::limits::TEXT_MAX);
        fits(&self.name, format::TITLE_MAX)
            && fits(&self.edition, format::EDITION_MAX)
            && note(&self.source_note)
            && note(&self.licence_note)
            && self.items.iter().all(|item| {
                let mut details = item.details.clone();
                fits(&item.identifier, format::IDENTIFIER_MAX)
                    && item
                        .parent
                        .as_deref()
                        .is_none_or(|id| fits(id, format::IDENTIFIER_MAX))
                    && fits(&item.title, format::TITLE_MAX)
                    && item.description.as_deref().is_none_or(note)
                    && details.texts().into_iter().all(|(_, value)| {
                        value.as_deref().is_none_or(|s| fits(s, format::TITLE_MAX))
                    })
                    && details.lists().into_iter().all(|(_, values)| {
                        values.iter().flatten().all(|s| fits(s, format::TITLE_MAX))
                    })
            })
    }

    fn validated(&self) -> Result<format::ValidPack, AppError> {
        if !format::slug(&self.edition, format::EDITION_MAX)
            || !self.items.iter().any(|item| !item.section)
        {
            return Err(invalid());
        }
        format::validate(
            PackFile {
                format_version: format::LATEST_FORMAT_VERSION,
                framework: self.framework.clone(),
                edition: self.edition.clone(),
                name: self.name.clone(),
                source_note: self.source_note.clone(),
                licence_note: self.licence_note.clone(),
                legacy_framework: None,
                source_edition: None,
                required_policies: None,
                requirements: self
                    .items
                    .iter()
                    .map(|item| RequirementEntry {
                        identifier: item.identifier.clone(),
                        title: item.title.clone(),
                        parent: item.parent.clone(),
                        description: item.description.clone(),
                        section: Some(item.section),
                        details: item.details.clone(),
                    })
                    .collect(),
            },
            None,
        )
        .map_err(|_| invalid())
    }
}
