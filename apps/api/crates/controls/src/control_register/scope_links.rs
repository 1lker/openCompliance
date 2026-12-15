use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::ToSchema;

use super::{
    ControlActivity, ControlQuery, PAGE_SIZE,
    program_scope::{ScopeEntry, lock_active_entry},
    record_activity,
    retirement::{require_active_control, require_not_retired},
    revisions::{current_revision, require_control},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, conflict, forbidden, invalid, not_found},
    people::{PersonRef, person_sql},
    validation::positive_id,
};

const FIELDS: &str = concat!(
    "link.id::text AS link_id, link.control_revision, link.linked_at, link.linked_by_member_id, ",
    person_sql!("link.workspace_id", "link.linked_by_member_id"),
    " AS linked_by,
        entry.id::text AS id, entry.kind, entry.name, entry.description, entry.created_at, entry.created_by_member_id"
);
const JOIN: &str = "JOIN program_scope_current_entries entry
     ON (entry.workspace_id,entry.id)=(link.workspace_id,link.scope_entry_id)";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AttachScopeEntry {
    workspace_id: String,
    member_id: String,
    expected_revision: i32,
    scope_entry_id: String,
}

impl AttachScopeEntry {
    fn validate(&self, member: &Member) -> Result<i64, AppError> {
        if self.workspace_id != member.workspace_id {
            return Err(not_found());
        }
        if self.member_id != member.member_id {
            return Err(forbidden(ErrorCode::SessionBindingMismatch));
        }
        if self.expected_revision < 1 {
            return Err(invalid());
        }
        positive_id(&self.scope_entry_id)
    }
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ScopeAssignment {
    #[sqlx(rename = "link_id")]
    id: String,
    control_revision: i32,
    #[sqlx(flatten)]
    scope_entry: ScopeEntry,
    linked_at: DateTime<Utc>,
    linked_by_member_id: String,
    #[sqlx(json)]
    linked_by: PersonRef,
}

#[derive(Serialize, ToSchema)]
pub struct ScopeAssignmentResponse {
    access: Member,
    link: ScopeAssignment,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ScopeAssignmentPage {
    access: Member,
    links: Vec<ScopeAssignment>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[utoipa::path(
    get, path = "/api/controls/{id}/scope-links", operation_id = "listControlScopeLinks",
    params(
        ("id" = String, Path, description = "Control ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")
    ),
    responses(
        (status = 200, description = "Up to 30 scope assignments across control revisions, newest first", body = ScopeAssignmentPage),
        (status = 400, description = "Invalid control ID or page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 500, description = "Scope assignments could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<ScopeAssignmentPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    require_control(&mut tx, &member, id, false).await?;
    let mut links = sqlx::query_as::<_, ScopeAssignment>(sqlx::AssertSqlSafe(format!(
        "SELECT {FIELDS} FROM control_scope_links link {JOIN}
         WHERE link.workspace_id=$1 AND link.control_id=$2 AND ($3::bigint IS NULL OR link.id < $3)
         ORDER BY link.id DESC LIMIT $4"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = if links.len() > PAGE_SIZE {
        links.truncate(PAGE_SIZE);
        links.last().map(|link| link.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ScopeAssignmentPage {
        access: member,
        links,
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/controls/{id}/scope-links", operation_id = "attachControlScopeEntry",
    params(("id" = String, Path, description = "Control ID")), request_body = AttachScopeEntry,
    responses(
        (status = 200, description = "The entry is already assigned to the requested revision", body = ScopeAssignmentResponse),
        (status = 201, description = "Scope entry assigned to the current control revision", body = ScopeAssignmentResponse),
        (status = 400, description = "Invalid control or scope entry identifiers", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Control or scope entry unavailable in this scope", body = ApiError),
        (status = 409, description = "The current control revision changed", body = ApiError),
        (status = 500, description = "The scope assignment could not be stored", body = ApiError)
    )
)]
pub async fn attach(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AttachScopeEntry>, JsonRejection>,
) -> Result<(StatusCode, Json<ScopeAssignmentResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let entry_id = input.validate(&member)?;
    require_control(&mut tx, &member, id, true).await?;
    require_not_retired(&mut tx, &member, id).await?;
    lock_active_entry(&mut tx, &member, entry_id).await?;
    let existing = sqlx::query_as::<_, ScopeAssignment>(sqlx::AssertSqlSafe(format!(
        "SELECT {FIELDS} FROM control_scope_links link {JOIN}
         WHERE link.workspace_id=$1 AND link.control_id=$2 AND link.control_revision=$3 AND link.scope_entry_id=$4"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(input.expected_revision)
    .bind(entry_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let (status, link) = if let Some(link) = existing {
        (StatusCode::OK, link)
    } else {
        if current_revision(&mut tx, &member, id).await? != input.expected_revision {
            return Err(conflict(ErrorCode::RevisionChanged));
        }
        let link = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "WITH added AS (
                INSERT INTO control_scope_links (workspace_id,control_id,control_revision,scope_entry_id,linked_by_member_id)
                VALUES ($1,$2,$3,$4,$5) RETURNING *
             ) SELECT {FIELDS} FROM added link {JOIN}"
        )))
        .bind(&member.workspace_id)
        .bind(id)
        .bind(input.expected_revision)
        .bind(entry_id)
        .bind(&member.member_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        (StatusCode::CREATED, link)
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(ScopeAssignmentResponse {
            access: member,
            link,
        }),
    ))
}

#[utoipa::path(
    delete, path = "/api/controls/{id}/scope-links/{link_id}",
    operation_id = "removeControlScopeLink",
    params(
        ("id" = String, Path, description = "Control ID"),
        ("link_id" = String, Path, description = "Scope link ID")
    ),
    responses(
        (status = 200, description = "Scope assignment removed from the control", body = ScopeAssignmentResponse),
        (status = 400, description = "Invalid control or scope link ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "Control or scope assignment unavailable in this scope", body = ApiError),
        (status = 409, description = "Control is retired", body = ApiError),
        (status = 500, description = "The scope assignment could not be removed", body = ApiError)
    )
)]
pub async fn remove(
    State(state): State<AppState>,
    Path((id, link_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<ScopeAssignmentResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let link_id = positive_id(&link_id)?;
    require_active_control(&mut tx, &member, id).await?;
    let link = sqlx::query_as::<_, ScopeAssignment>(sqlx::AssertSqlSafe(format!(
        "WITH removed AS (
            DELETE FROM control_scope_links
            WHERE workspace_id = $1 AND control_id = $2 AND id = $3
            RETURNING *
         ) SELECT {FIELDS} FROM removed link {JOIN}"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(link_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let revision = current_revision(&mut tx, &member, id).await?;
    record_activity(
        &mut tx,
        &member,
        id,
        revision,
        ControlActivity::ScopeUnlinked,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ScopeAssignmentResponse {
        access: member,
        link,
    }))
}
