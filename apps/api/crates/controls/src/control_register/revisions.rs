use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    CONTROL_OWNERS, Control, ControlActivity, ControlDefinition, ControlQuery, ControlResponse,
    CreateControl, ORIGINAL_DEFINITION, PAGE_SIZE, control_fields, finish_write, invalid,
    not_found, positive_id, record_activity,
};
use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    api_error,
};

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReviseControl {
    #[serde(flatten)]
    input: CreateControl,
    expected_revision: i32,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RevisionPage {
    access: Member,
    revisions: Vec<Control>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[utoipa::path(
    get, path = "/api/controls/{id}/revisions", operation_id = "listControlRevisions",
    params(
        ("id" = String, Path, description = "Control ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding history page")
    ),
    responses(
        (status = 200, description = "Up to 30 immutable control revisions, newest first", body = RevisionPage),
        (status = 400, description = "Invalid control ID or revision cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 500, description = "Control revisions could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<RevisionPage>, ApiFailure> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query
        .before
        .as_deref()
        .map(|value| i32::try_from(positive_id(value)?).map_err(|_| invalid()))
        .transpose()?;
    require_control(&mut tx, &member, id, false).await?;
    let control_fields = control_fields();
    let mut revisions = sqlx::query_as::<_, Control>(&format!(
        "{control_fields}
         FROM program_controls c
         CROSS JOIN LATERAL (
             (SELECT r.definition, r.revision, r.revised_by_member_id, r.revised_at
              FROM program_control_revisions r
              WHERE (r.workspace_id,r.control_id) = (c.workspace_id,c.id)
                AND ($3::integer IS NULL OR r.revision < $3)
              ORDER BY r.revision DESC LIMIT $4)
             UNION ALL
             SELECT {ORIGINAL_DEFINITION}, 1, c.created_by_member_id, c.created_at
             WHERE $3::integer IS NULL OR $3 > 1
             ORDER BY revision DESC LIMIT $4
         ) snapshot
         WHERE c.workspace_id=$1 AND c.id=$2
         ORDER BY snapshot.revision DESC",
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    let next_before = if revisions.len() > PAGE_SIZE {
        revisions.truncate(PAGE_SIZE);
        revisions
            .last()
            .map(|revision| revision.revision.to_string())
    } else {
        None
    };
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(RevisionPage {
        access: member,
        revisions,
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/controls/{id}/revisions", operation_id = "appendControlRevision",
    params(("id" = String, Path, description = "Control ID")),
    request_body = ReviseControl,
    responses(
        (status = 200, description = "Original saved revision for the exact request", body = ControlResponse),
        (status = 201, description = "New control revision recorded", body = ControlResponse),
        (status = 400, description = "Invalid revision or control definition", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Control or the requested operator owner unavailable in this scope", body = ApiError),
        (status = 409, description = "Expected revision is stale or request ID belongs to a different revision request", body = ApiError),
        (status = 500, description = "Control revision could not be recorded", body = ApiError)
    )
)]
pub async fn append(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ReviseControl>, JsonRejection>,
) -> Result<(StatusCode, Json<ControlResponse>), ApiFailure> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(mut request) = payload.map_err(|_| invalid())?;
    request.input.validate(&member)?;
    if request.expected_revision < 1 {
        return Err(invalid());
    }
    require_control(&mut tx, &member, id, true).await?;
    require_own_control(&mut tx, &member, id).await?;

    // Read revisions after acquiring the row lock so a waiting writer sees the committed head.
    let input = &request.input;
    if let Some(saved) = by_revision_request(&mut tx, &member, id, &input.request_id).await? {
        if saved.revision - 1 != request.expected_revision
            || review_recorded(&mut tx, &member, id, saved.revision).await?
        {
            return Err(api_error(StatusCode::CONFLICT, "request_id_reused"));
        }
        return finish_write(tx, member, saved, &input.definition, StatusCode::OK).await;
    }

    let current = current_revision(&mut tx, &member, id).await?;
    if current != request.expected_revision {
        return Err(api_error(StatusCode::CONFLICT, "revision_changed"));
    }
    let revision = current
        .checked_add(1)
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "revision_limit_reached"))?;
    access::require_admitted_member(
        &mut tx,
        &member.workspace_id,
        &input.definition.owner_member_id,
        &CONTROL_OWNERS,
    )
    .await?;
    insert_revision(
        &mut tx,
        &member,
        id,
        revision,
        &input.definition,
        &input.request_id,
    )
    .await?;
    let control = by_revision_request(&mut tx, &member, id, &input.request_id)
        .await?
        .ok_or_else(|| access::unavailable(sqlx::Error::RowNotFound))?;
    record_activity(&mut tx, &member, id, revision, ControlActivity::Revised).await?;
    finish_write(tx, member, control, &input.definition, StatusCode::CREATED).await
}

/// Appends a revision of a control whose row the caller has locked.
pub(super) async fn insert_revision(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    revision: i32,
    definition: &ControlDefinition,
    request_id: &str,
) -> Result<(), ApiFailure> {
    definition
        .evidence
        .require_assignee(&mut *connection, &member.workspace_id)
        .await?;
    insert_revision_row(connection, member, id, revision, definition, request_id).await
}

/// Appends a revision of a control whose row the caller has locked, without checking the people
/// it names: for a caller that keeps them as recorded.
pub(super) async fn insert_revision_row(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    revision: i32,
    definition: &ControlDefinition,
    request_id: &str,
) -> Result<(), ApiFailure> {
    sqlx::query(
        "INSERT INTO program_control_revisions
             (workspace_id,control_id,revision,definition,revised_by_member_id,request_id)
         VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(revision)
    .bind(DbJson(definition))
    .bind(&member.member_id)
    .bind(request_id)
    .execute(connection)
    .await
    .map_err(access::unavailable)?;
    Ok(())
}

/// Whether the member already recorded a revision of control `id` under `request_id`.
pub(super) async fn request_recorded(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    request_id: &str,
) -> Result<bool, ApiFailure> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM program_control_revisions
                        WHERE workspace_id=$1 AND control_id=$2 AND revised_by_member_id=$3
                          AND request_id=$4)",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_one(connection)
    .await
    .map_err(access::unavailable)
}

/// Whether a review recorded revision `revision` of control `id`: such a revision is no edit to
/// replay.
async fn review_recorded(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    revision: i32,
) -> Result<bool, ApiFailure> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM program_control_reviews
                        WHERE workspace_id=$1 AND control_id=$2 AND result_revision=$3)",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(revision)
    .fetch_one(connection)
    .await
    .map_err(access::unavailable)
}

pub(crate) async fn current_revision(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<i32, ApiFailure> {
    sqlx::query_scalar(
        "SELECT COALESCE(max(revision), 1) FROM program_control_revisions
         WHERE workspace_id=$1 AND control_id=$2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_one(connection)
    .await
    .map_err(access::unavailable)
}

pub(crate) async fn require_control(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    lock: bool,
) -> Result<(), ApiFailure> {
    let lock = if lock { "FOR UPDATE" } else { "" };
    sqlx::query_scalar::<_, bool>(&format!(
        "SELECT true FROM program_controls WHERE workspace_id=$1 AND id=$2 {lock}"
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)?
    .ok_or_else(not_found)?;
    Ok(())
}

/// Refuses with `route_guard::WRONG_ROLE` a member whose contribution reaches only the controls
/// they own, on a control whose current revision names another owner. They read every control;
/// they change and add evidence only to their own. Call after `require_control` locked the row.
pub(crate) async fn require_own_control(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<(), ApiFailure> {
    let Some(own) = member.contribution_scope() else {
        return Ok(());
    };
    let owner = sqlx::query_scalar::<_, Option<String>>(&format!(
        "SELECT current.definition->>'ownerMemberId' FROM ({}) current WHERE current.id=$2",
        super::current_control_definitions()
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)?
    .flatten();
    if owner.as_deref() == Some(own) {
        Ok(())
    } else {
        Err(crate::route_guard::wrong_role())
    }
}

async fn by_revision_request(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    request_id: &str,
) -> Result<Option<Control>, ApiFailure> {
    let control_fields = control_fields();
    sqlx::query_as(&format!(
        "{control_fields}
         FROM program_controls c
         JOIN program_control_revisions snapshot
           ON (snapshot.workspace_id,snapshot.control_id) = (c.workspace_id,c.id)
         WHERE c.workspace_id=$1 AND c.id=$2 AND snapshot.revised_by_member_id=$3
           AND snapshot.request_id=$4"
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)
}
