//! Clause 6.2 Information Security Objectives for the ISO 27001 ISMS workspace.

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{ControlQuery, PAGE_SIZE, date_overdue};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, Role},
    errors::{self, conflict, forbidden, invalid, not_found},
    limits,
    people::{NamesPeople, PersonRef, person_sql},
    valid_id,
    validation::{positive_id, text},
};

/// The columns of [`IsmsObjective`], without `overdue`, which [`objective_fields`] adds.
const FIELDS: &str = concat!(
    "o.id::text AS id, o.title, o.description, o.measurement_method, o.target_on,
     o.owner_member_id, ",
    person_sql!("o.workspace_id", "o.owner_member_id"),
    " AS owner,
     EXISTS (
         SELECT 1 FROM workspace_members m
         WHERE m.workspace_id = o.workspace_id
           AND m.member_id = o.owner_member_id
           AND m.role = 'operator'
     ) AS owner_active,
     o.status,
     COALESCE((SELECT array_agg(cid::text ORDER BY cid) FROM unnest(o.linked_control_ids) cid), ARRAY[]::text[]) AS linked_control_ids,
     o.revision, o.created_at, o.created_by_member_id, ",
    person_sql!("o.workspace_id", "o.created_by_member_id"),
    " AS created_by,
     o.updated_at, o.updated_by_member_id, ",
    person_sql!("o.workspace_id", "o.updated_by_member_id"),
    " AS updated_by"
);

/// Every column of [`IsmsObjective`]. Only an active objective can be overdue.
fn objective_fields() -> String {
    format!(
        "{FIELDS}, (o.status = 'active' AND {overdue}) AS overdue",
        overdue = date_overdue("o.target_on"),
    )
}

#[derive(
    Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize, sqlx::Type, ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "isms_objective_status", rename_all = "snake_case")]
pub enum IsmsObjectiveStatus {
    #[default]
    Active,
    Met,
    Retired,
}

#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IsmsObjective {
    pub id: String,
    pub title: String,
    pub description: String,
    pub measurement_method: String,
    pub target_on: NaiveDate,
    /// Active, with a target date before today in UTC.
    pub overdue: bool,
    pub owner_member_id: String,
    #[sqlx(json)]
    pub owner: PersonRef,
    pub owner_active: bool,
    pub status: IsmsObjectiveStatus,
    pub linked_control_ids: Vec<String>,
    pub revision: i32,
    pub created_at: DateTime<Utc>,
    pub created_by_member_id: String,
    #[sqlx(json)]
    pub created_by: PersonRef,
    pub updated_at: DateTime<Utc>,
    pub updated_by_member_id: String,
    #[sqlx(json)]
    pub updated_by: PersonRef,
}

impl NamesPeople for IsmsObjective {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.owner, &mut self.created_by, &mut self.updated_by]
    }
}

#[derive(Clone, Copy, Debug, Default, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IsmsObjectivesSummary {
    pub total: i64,
    pub active: i64,
    pub met: i64,
    pub retired: i64,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateIsmsObjective {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    title: String,
    description: String,
    measurement_method: String,
    target_on: NaiveDate,
    owner_member_id: String,
    #[serde(default)]
    status: IsmsObjectiveStatus,
    #[serde(default)]
    #[schema(max_items = 30)]
    linked_control_ids: Vec<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateIsmsObjective {
    workspace_id: String,
    member_id: String,
    #[schema(minimum = 1)]
    expected_revision: i32,
    title: String,
    description: String,
    measurement_method: String,
    target_on: NaiveDate,
    owner_member_id: String,
    status: IsmsObjectiveStatus,
    /// When present, replaces linked controls (up to 30); when absent, keeps existing links.
    #[schema(max_items = 30)]
    linked_control_ids: Option<Vec<String>>,
}

#[derive(Serialize, ToSchema)]
pub struct IsmsObjectiveResponse {
    access: Member,
    objective: IsmsObjective,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IsmsObjectivePage {
    access: Member,
    objectives: Vec<IsmsObjective>,
    #[schema(required = true)]
    next_before: Option<String>,
}

fn validate_actor(member: &Member, workspace_id: &str, member_id: &str) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    Ok(())
}

fn normalize_control_ids(raw: &[String]) -> Result<Vec<i64>, AppError> {
    if raw.len() > PAGE_SIZE {
        return Err(invalid());
    }
    let mut ids: Vec<i64> = raw
        .iter()
        .map(|value| positive_id(value))
        .collect::<Result<Vec<_>, _>>()?;
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

async fn require_controls_in_workspace(
    connection: &mut PgConnection,
    workspace_id: &str,
    ids: &[i64],
) -> Result<(), AppError> {
    if ids.is_empty() {
        return Ok(());
    }
    let found: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM program_controls
         WHERE workspace_id = $1 AND id = ANY($2)
         ORDER BY id
         FOR KEY SHARE",
    )
    .bind(workspace_id)
    .bind(ids)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if found != ids {
        return Err(not_found());
    }
    Ok(())
}

async fn record_event(
    connection: &mut PgConnection,
    member: &Member,
    objective_id: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_item_id)
         VALUES ($1, $2, 'isms_objective_recorded', $3)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(objective_id.to_string())
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

async fn read_one(
    connection: &mut PgConnection,
    workspace_id: &str,
    id: i64,
) -> Result<IsmsObjective, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {fields} FROM isms_objectives o WHERE o.workspace_id = $1 AND o.id = $2",
        fields = objective_fields(),
    )))
    .bind(workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

#[derive(FromRow)]
struct RequestObjectiveRow {
    #[sqlx(flatten)]
    objective: IsmsObjective,
    request_digest: Vec<u8>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateObjectiveDigest<'a> {
    title: &'a str,
    description: &'a str,
    measurement_method: &'a str,
    target_on: NaiveDate,
    owner_member_id: &'a str,
    status: IsmsObjectiveStatus,
    linked_control_ids: &'a [i64],
}

fn create_request_digest(input: &CreateObjectiveDigest<'_>) -> Result<Vec<u8>, AppError> {
    let bytes =
        serde_json::to_vec(input).map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    Ok(Sha256::digest(&bytes).to_vec())
}

async fn by_request(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
) -> Result<Option<RequestObjectiveRow>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {fields}, o.request_digest FROM isms_objectives o
         WHERE o.workspace_id = $1 AND o.created_by_member_id = $2 AND o.request_id = $3",
        fields = objective_fields(),
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Counts Clause 6.2 objectives by status for the unified ISO 27001 ISMS workspace view.
pub async fn count_summary(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<IsmsObjectivesSummary, AppError> {
    sqlx::query_as(
        "SELECT
             count(*)::bigint AS total,
             count(*) FILTER (WHERE status = 'active')::bigint AS active,
             count(*) FILTER (WHERE status = 'met')::bigint AS met,
             count(*) FILTER (WHERE status = 'retired')::bigint AS retired
         FROM isms_objectives
         WHERE workspace_id = $1",
    )
    .bind(workspace_id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[utoipa::path(
    get,
    path = "/api/iso-27001/objectives",
    operation_id = "listIsmsObjectives",
    params(("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")),
    responses(
        (status = 200, description = "Up to 30 Clause 6.2 ISMS objectives, newest first", body = IsmsObjectivePage),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 500, description = "ISMS objectives could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<IsmsObjectivePage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let mut objectives = sqlx::query_as::<_, IsmsObjective>(sqlx::AssertSqlSafe(format!(
        "SELECT {fields} FROM isms_objectives o
         WHERE o.workspace_id = $1 AND ($2::bigint IS NULL OR o.id < $2)
         ORDER BY o.id DESC
         LIMIT $3",
        fields = objective_fields(),
    )))
    .bind(&member.workspace_id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let next_before = if objectives.len() > PAGE_SIZE {
        objectives.truncate(PAGE_SIZE);
        objectives.last().map(|objective| objective.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(IsmsObjectivePage {
        access: member,
        objectives,
        next_before,
    }))
}

#[utoipa::path(
    post,
    path = "/api/iso-27001/objectives",
    operation_id = "createIsmsObjective",
    request_body = CreateIsmsObjective,
    responses(
        (status = 200, description = "Original objective for an identical retry", body = IsmsObjectiveResponse),
        (status = 201, description = "Clause 6.2 ISMS objective recorded", body = IsmsObjectiveResponse),
        (status = 400, description = "Invalid fields or identifiers", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role or session binding refused", body = ApiError),
        (status = 404, description = "Workspace, owner or linked control unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID reused with different contents", body = ApiError),
        (status = 500, description = "ISMS objective could not be recorded", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateIsmsObjective>, JsonRejection>,
) -> Result<(StatusCode, Json<IsmsObjectiveResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate_actor(&member, &input.workspace_id, &input.member_id)?;
    if !valid_id(&input.request_id)
        || !valid_id(&input.owner_member_id)
        || !(1..=9999).contains(&input.target_on.year())
    {
        return Err(invalid());
    }
    let title = text(&input.title, limits::TITLE_MAX)?;
    let description = text(&input.description, limits::TEXT_MAX)?;
    let measurement_method = text(&input.measurement_method, limits::TEXT_MAX)?;
    let control_ids = normalize_control_ids(&input.linked_control_ids)?;
    let request_digest = create_request_digest(&CreateObjectiveDigest {
        title: &title,
        description: &description,
        measurement_method: &measurement_method,
        target_on: input.target_on,
        owner_member_id: &input.owner_member_id,
        status: input.status,
        linked_control_ids: &control_ids,
    })?;

    if let Some(existing) = by_request(&mut tx, &member, &input.request_id).await? {
        if existing.request_digest.as_slice() != request_digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(IsmsObjectiveResponse {
                access: member,
                objective: existing.objective,
            }),
        ));
    }

    access::require_workspace_role(
        &mut tx,
        &member.workspace_id,
        &input.owner_member_id,
        Role::Operator,
    )
    .await?;
    require_controls_in_workspace(&mut tx, &member.workspace_id, &control_ids).await?;

    let created = sqlx::query_scalar::<_, i64>(
        "INSERT INTO isms_objectives
            (workspace_id, title, description, measurement_method, target_on,
             owner_member_id, status, linked_control_ids, created_by_member_id,
             updated_by_member_id, request_id, request_digest)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9, $10, $11)
         ON CONFLICT (workspace_id, created_by_member_id, request_id) DO NOTHING
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&title)
    .bind(&description)
    .bind(&measurement_method)
    .bind(input.target_on)
    .bind(&input.owner_member_id)
    .bind(input.status)
    .bind(&control_ids)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(&request_digest)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    let (status, objective) = if let Some(id) = created {
        record_event(&mut tx, &member, id).await?;
        let objective = read_one(&mut tx, &member.workspace_id, id).await?;
        (StatusCode::CREATED, objective)
    } else {
        let existing = by_request(&mut tx, &member, &input.request_id)
            .await?
            .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
        if existing.request_digest.as_slice() != request_digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        (StatusCode::OK, existing.objective)
    };

    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(IsmsObjectiveResponse {
            access: member,
            objective,
        }),
    ))
}

#[utoipa::path(
    put,
    path = "/api/iso-27001/objectives/{id}",
    operation_id = "updateIsmsObjective",
    params(("id" = String, Path, description = "ISMS objective ID")),
    request_body = UpdateIsmsObjective,
    responses(
        (status = 200, description = "ISMS objective updated with bumped revision", body = IsmsObjectiveResponse),
        (status = 400, description = "Invalid fields or revision", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role or session binding refused", body = ApiError),
        (status = 404, description = "Objective, owner or linked control unavailable in this scope", body = ApiError),
        (status = 409, description = "Expected revision changed", body = ApiError),
        (status = 500, description = "ISMS objective could not be updated", body = ApiError)
    )
)]
pub async fn update(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdateIsmsObjective>, JsonRejection>,
) -> Result<Json<IsmsObjectiveResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate_actor(&member, &input.workspace_id, &input.member_id)?;
    if input.expected_revision < 1
        || !valid_id(&input.owner_member_id)
        || !(1..=9999).contains(&input.target_on.year())
    {
        return Err(invalid());
    }
    let title = text(&input.title, limits::TITLE_MAX)?;
    let description = text(&input.description, limits::TEXT_MAX)?;
    let measurement_method = text(&input.measurement_method, limits::TEXT_MAX)?;
    let control_ids = input
        .linked_control_ids
        .as_deref()
        .map(normalize_control_ids)
        .transpose()?;

    let current_revision: i32 = sqlx::query_scalar(
        "SELECT revision FROM isms_objectives
         WHERE workspace_id = $1 AND id = $2
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    if current_revision != input.expected_revision {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    let next_revision = current_revision
        .checked_add(1)
        .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;

    access::require_workspace_role(
        &mut tx,
        &member.workspace_id,
        &input.owner_member_id,
        Role::Operator,
    )
    .await?;
    if let Some(ids) = &control_ids {
        require_controls_in_workspace(&mut tx, &member.workspace_id, ids).await?;
    }

    sqlx::query(
        "UPDATE isms_objectives
         SET title = $3,
             description = $4,
             measurement_method = $5,
             target_on = $6,
             owner_member_id = $7,
             status = $8,
             linked_control_ids = COALESCE($9, linked_control_ids),
             revision = $10,
             updated_by_member_id = $11,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&title)
    .bind(&description)
    .bind(&measurement_method)
    .bind(input.target_on)
    .bind(&input.owner_member_id)
    .bind(input.status)
    .bind(control_ids.as_deref())
    .bind(next_revision)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    record_event(&mut tx, &member, id).await?;
    let objective = read_one(&mut tx, &member.workspace_id, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    Ok(Json(IsmsObjectiveResponse {
        access: member,
        objective,
    }))
}
