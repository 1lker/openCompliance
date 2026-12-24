//! Treatment plan items per risk: action title, owner, UTC due date, status and optional control.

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

use super::{
    closure,
    revisions::{require_readable_risk, require_risk},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, Role},
    control_register::{LATEST_CONTROL_REVISION, PAGE_SIZE},
    errors::{self, conflict, forbidden, invalid, not_found},
    limits,
    notices::{self, Change},
    people::{NamesPeople, PersonRef, person_sql},
    valid_id,
    validation::{optional_text, positive_id, text},
};

const FIELDS: &str = concat!(
    "item.id::text AS id, item.risk_id::text AS risk_id, item.title, item.description,
     item.owner_member_id, ",
    person_sql!("item.workspace_id", "item.owner_member_id"),
    " AS owner,
     EXISTS (
         SELECT 1 FROM workspace_members m
         WHERE m.workspace_id = item.workspace_id
           AND m.member_id = item.owner_member_id
           AND m.role = 'operator'
     ) AS owner_active,
     item.due_on, item.status,
     (item.cancelled_at IS NULL AND item.status <> 'completed' AND item.due_on < (statement_timestamp() AT TIME ZONE 'UTC')::date) AS overdue,
     item.control_id::text AS control_id,
     CASE WHEN c.id IS NULL THEN NULL ELSE COALESCE(latest.definition->>'title', c.title) END AS control_title,
     item.revision, item.created_at, item.created_by_member_id, ",
    person_sql!("item.workspace_id", "item.created_by_member_id"),
    " AS created_by,
     item.updated_at, item.updated_by_member_id, ",
    person_sql!("item.workspace_id", "item.updated_by_member_id"),
    " AS updated_by,
     item.completed_at,
     item.cancelled_at, item.cancelled_by_member_id, ",
    person_sql!("item.workspace_id", "item.cancelled_by_member_id"),
    " AS cancelled_by"
);

#[derive(
    Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize, sqlx::Type, ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "risk_treatment_item_status", rename_all = "snake_case")]
pub enum RiskTreatmentItemStatus {
    #[default]
    Open,
    InProgress,
    Completed,
}

#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RiskTreatmentItem {
    pub id: String,
    pub risk_id: String,
    pub title: String,
    #[schema(required = true)]
    pub description: Option<String>,
    pub owner_member_id: String,
    #[sqlx(json)]
    pub owner: PersonRef,
    pub owner_active: bool,
    pub due_on: NaiveDate,
    pub status: RiskTreatmentItemStatus,
    pub overdue: bool,
    #[schema(required = true)]
    pub control_id: Option<String>,
    #[schema(required = true)]
    pub control_title: Option<String>,
    pub revision: i32,
    pub created_at: DateTime<Utc>,
    pub created_by_member_id: String,
    #[sqlx(json)]
    pub created_by: PersonRef,
    pub updated_at: DateTime<Utc>,
    pub updated_by_member_id: String,
    #[sqlx(json)]
    pub updated_by: PersonRef,
    #[schema(required = true)]
    pub completed_at: Option<DateTime<Utc>>,
    /// Set once the item is cancelled; cancelled items stay in history and are excluded from open counts.
    #[schema(required = true)]
    pub cancelled_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub cancelled_by_member_id: Option<String>,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub cancelled_by: Option<PersonRef>,
}

impl NamesPeople for RiskTreatmentItem {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.owner, &mut self.created_by, &mut self.updated_by];
        if let Some(cancelled_by) = &mut self.cancelled_by {
            people.push(cancelled_by);
        }
        people
    }
}

#[derive(Deserialize)]
pub struct TreatmentItemQuery {
    after: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateRiskTreatmentItem {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    title: String,
    description: Option<String>,
    owner_member_id: String,
    due_on: NaiveDate,
    #[serde(default)]
    status: RiskTreatmentItemStatus,
    control_id: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateRiskTreatmentItem {
    workspace_id: String,
    member_id: String,
    #[schema(minimum = 1)]
    expected_revision: i32,
    title: String,
    description: Option<String>,
    owner_member_id: String,
    due_on: NaiveDate,
    status: RiskTreatmentItemStatus,
    control_id: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CancelRiskTreatmentItem {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    #[schema(minimum = 1)]
    expected_revision: i32,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompleteRiskTreatmentItem {
    workspace_id: String,
    member_id: String,
    #[schema(minimum = 1)]
    expected_revision: i32,
}

#[derive(Serialize, ToSchema)]
pub struct RiskTreatmentItemResponse {
    access: Member,
    item: RiskTreatmentItem,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RiskTreatmentItemPage {
    access: Member,
    items: Vec<RiskTreatmentItem>,
    #[schema(required = true)]
    next_after: Option<String>,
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

fn parse_after_cursor(raw: Option<&str>) -> Result<Option<(NaiveDate, i64)>, AppError> {
    let Some(value) = raw else {
        return Ok(None);
    };
    let (date_part, id_part) = value.split_once(':').ok_or_else(invalid)?;
    let due_on = NaiveDate::parse_from_str(date_part, "%Y-%m-%d").map_err(|_| invalid())?;
    let id = positive_id(id_part)?;
    Ok(Some((due_on, id)))
}

async fn require_control_if_present(
    connection: &mut PgConnection,
    workspace_id: &str,
    control_id: Option<i64>,
) -> Result<(), AppError> {
    let Some(cid) = control_id else {
        return Ok(());
    };
    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM program_controls
         WHERE workspace_id = $1 AND id = $2
         FOR KEY SHARE",
    )
    .bind(workspace_id)
    .bind(cid)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    Ok(())
}

async fn record_event(
    connection: &mut PgConnection,
    member: &Member,
    kind: &str,
    item_id: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_item_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(item_id.to_string())
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// Tells the owner that the item is theirs. They may not be able to open the risk, and find the item
/// in My work.
async fn tell_owner(
    connection: &mut PgConnection,
    member: &Member,
    item_id: i64,
    title: &str,
    owner: &str,
) -> Result<(), AppError> {
    notices::assigned(
        connection,
        Change {
            workspace: &member.workspace_id,
            actor: Some(&member.member_id),
            kind: "risk_treatment_item",
            id: &item_id.to_string(),
            title,
            link: "/my-work",
        },
        owner,
    )
    .await
    .map_err(errors::database_unavailable)
}

async fn read_one(
    connection: &mut PgConnection,
    workspace_id: &str,
    risk_id: i64,
    item_id: i64,
) -> Result<RiskTreatmentItem, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {FIELDS}
         FROM program_risk_treatment_items item
         LEFT JOIN program_controls c
           ON (c.workspace_id, c.id) = (item.workspace_id, item.control_id)
         {LATEST_CONTROL_REVISION}
         WHERE item.workspace_id = $1 AND item.risk_id = $2 AND item.id = $3"
    )))
    .bind(workspace_id)
    .bind(risk_id)
    .bind(item_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

#[derive(FromRow)]
struct RequestTreatmentItemRow {
    #[sqlx(flatten)]
    item: RiskTreatmentItem,
    request_digest: Vec<u8>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateTreatmentItemDigest<'a> {
    risk_id: i64,
    title: &'a str,
    description: Option<&'a str>,
    owner_member_id: &'a str,
    due_on: NaiveDate,
    status: RiskTreatmentItemStatus,
    control_id: Option<i64>,
}

fn create_request_digest(input: &CreateTreatmentItemDigest<'_>) -> Result<Vec<u8>, AppError> {
    let bytes =
        serde_json::to_vec(input).map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    Ok(Sha256::digest(&bytes).to_vec())
}

async fn by_request(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
) -> Result<Option<RequestTreatmentItemRow>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {FIELDS}, item.request_digest
         FROM program_risk_treatment_items item
         LEFT JOIN program_controls c
           ON (c.workspace_id, c.id) = (item.workspace_id, item.control_id)
         {LATEST_CONTROL_REVISION}
         WHERE item.workspace_id = $1
           AND item.created_by_member_id = $2
           AND item.request_id = $3"
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[utoipa::path(
    get,
    path = "/api/program/risks/{id}/treatment-items",
    operation_id = "listRiskTreatmentItems",
    params(
        ("id" = String, Path, description = "Risk ID"),
        ("after" = Option<String>, Query, description = "Use nextAfter from the preceding page")
    ),
    responses(
        (status = 200, description = "Up to 30 treatment plan items for the risk, ordered by due date ascending", body = RiskTreatmentItemPage),
        (status = 400, description = "Invalid risk ID or page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "Risk unavailable in this scope", body = ApiError),
        (status = 500, description = "Treatment plan items could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<TreatmentItemQuery>, QueryRejection>,
) -> Result<Json<RiskTreatmentItemPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let risk_id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let cursor = parse_after_cursor(query.after.as_deref())?;
    require_readable_risk(&mut tx, &member, risk_id).await?;

    let (after_due_on, after_id) = match cursor {
        Some((due_on, item_id)) => (Some(due_on), Some(item_id)),
        None => (None, None),
    };

    let mut items = sqlx::query_as::<_, RiskTreatmentItem>(sqlx::AssertSqlSafe(format!(
        "SELECT {FIELDS}
         FROM program_risk_treatment_items item
         LEFT JOIN program_controls c
           ON (c.workspace_id, c.id) = (item.workspace_id, item.control_id)
         {LATEST_CONTROL_REVISION}
         WHERE item.workspace_id = $1 AND item.risk_id = $2
           AND ($3::date IS NULL OR (item.due_on, item.id) > ($3::date, $4::bigint))
         ORDER BY item.due_on ASC, item.id ASC
         LIMIT $5"
    )))
    .bind(&member.workspace_id)
    .bind(risk_id)
    .bind(after_due_on)
    .bind(after_id)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let next_after = if items.len() > PAGE_SIZE {
        items.truncate(PAGE_SIZE);
        items
            .last()
            .map(|item| format!("{}:{}", item.due_on, item.id))
    } else {
        None
    };

    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RiskTreatmentItemPage {
        access: member,
        items,
        next_after,
    }))
}

#[utoipa::path(
    post,
    path = "/api/program/risks/{id}/treatment-items",
    operation_id = "createRiskTreatmentItem",
    params(("id" = String, Path, description = "Risk ID")),
    request_body = CreateRiskTreatmentItem,
    responses(
        (status = 200, description = "Original treatment plan item for an identical retry", body = RiskTreatmentItemResponse),
        (status = 201, description = "Treatment plan item recorded", body = RiskTreatmentItemResponse),
        (status = 400, description = "Invalid fields or identifiers", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role or session binding refused", body = ApiError),
        (status = 404, description = "Risk, owner or linked control unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID reused with different contents", body = ApiError),
        (status = 500, description = "Treatment plan item could not be recorded", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CreateRiskTreatmentItem>, JsonRejection>,
) -> Result<(StatusCode, Json<RiskTreatmentItemResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let risk_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate_actor(&member, &input.workspace_id, &input.member_id)?;
    if !valid_id(&input.request_id)
        || !valid_id(&input.owner_member_id)
        || !(1..=9999).contains(&input.due_on.year())
    {
        return Err(invalid());
    }
    let title = text(&input.title, limits::TITLE_MAX)?;
    let description = optional_text(input.description.as_deref(), limits::TEXT_MAX)?;
    let control_id = input.control_id.as_deref().map(positive_id).transpose()?;
    let request_digest = create_request_digest(&CreateTreatmentItemDigest {
        risk_id,
        title: &title,
        description: description.as_deref(),
        owner_member_id: &input.owner_member_id,
        due_on: input.due_on,
        status: input.status,
        control_id,
    })?;

    require_risk(&mut tx, &member, risk_id, false).await?;

    if let Some(existing) = by_request(&mut tx, &member, &input.request_id).await? {
        if existing.request_digest.as_slice() != request_digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(RiskTreatmentItemResponse {
                access: member,
                item: existing.item,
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
    require_control_if_present(&mut tx, &member.workspace_id, control_id).await?;
    require_risk(&mut tx, &member, risk_id, true).await?;
    if let Some(existing) = by_request(&mut tx, &member, &input.request_id).await? {
        if existing.request_digest.as_slice() != request_digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(RiskTreatmentItemResponse {
                access: member,
                item: existing.item,
            }),
        ));
    }
    closure::require_open_risk(&mut tx, &member, risk_id).await?;

    let created = sqlx::query_scalar::<_, i64>(
        "INSERT INTO program_risk_treatment_items
            (workspace_id, risk_id, title, description, owner_member_id, due_on, status,
             control_id, created_by_member_id, updated_by_member_id, completed_at, request_id,
             request_digest)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9,
                 CASE WHEN $7 = 'completed'::risk_treatment_item_status
                      THEN statement_timestamp() ELSE NULL END,
                 $10, $11)
         ON CONFLICT (workspace_id, created_by_member_id, request_id) DO NOTHING
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(risk_id)
    .bind(&title)
    .bind(&description)
    .bind(&input.owner_member_id)
    .bind(input.due_on)
    .bind(input.status)
    .bind(control_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(&request_digest)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    let (status, item) = if let Some(item_id) = created {
        record_event(&mut tx, &member, "risk_treatment_item_created", item_id).await?;
        if input.status != RiskTreatmentItemStatus::Completed {
            tell_owner(&mut tx, &member, item_id, &title, &input.owner_member_id).await?;
        }
        let item = read_one(&mut tx, &member.workspace_id, risk_id, item_id).await?;
        (StatusCode::CREATED, item)
    } else {
        let existing = by_request(&mut tx, &member, &input.request_id)
            .await?
            .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
        if existing.request_digest.as_slice() != request_digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        (StatusCode::OK, existing.item)
    };

    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(RiskTreatmentItemResponse {
            access: member,
            item,
        }),
    ))
}

#[utoipa::path(
    put,
    path = "/api/program/risks/{id}/treatment-items/{item_id}",
    operation_id = "updateRiskTreatmentItem",
    params(
        ("id" = String, Path, description = "Risk ID"),
        ("item_id" = String, Path, description = "Treatment plan item ID")
    ),
    request_body = UpdateRiskTreatmentItem,
    responses(
        (status = 200, description = "Treatment plan item updated with bumped revision", body = RiskTreatmentItemResponse),
        (status = 400, description = "Invalid fields, identifiers or revision", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role or session binding refused", body = ApiError),
        (status = 404, description = "Risk, item, owner or linked control unavailable in this scope", body = ApiError),
        (status = 409, description = "Expected revision changed", body = ApiError),
        (status = 500, description = "Treatment plan item could not be updated", body = ApiError)
    )
)]
pub async fn update(
    State(state): State<AppState>,
    Path((id, item_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<UpdateRiskTreatmentItem>, JsonRejection>,
) -> Result<Json<RiskTreatmentItemResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let risk_id = positive_id(&id)?;
    let item_id = positive_id(&item_id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate_actor(&member, &input.workspace_id, &input.member_id)?;
    if input.expected_revision < 1
        || !valid_id(&input.owner_member_id)
        || !(1..=9999).contains(&input.due_on.year())
    {
        return Err(invalid());
    }
    let title = text(&input.title, limits::TITLE_MAX)?;
    let description = optional_text(input.description.as_deref(), limits::TEXT_MAX)?;
    let control_id = input.control_id.as_deref().map(positive_id).transpose()?;

    require_risk(&mut tx, &member, risk_id, false).await?;

    access::require_workspace_role(
        &mut tx,
        &member.workspace_id,
        &input.owner_member_id,
        Role::Operator,
    )
    .await?;
    require_control_if_present(&mut tx, &member.workspace_id, control_id).await?;
    require_risk(&mut tx, &member, risk_id, true).await?;
    closure::require_open_risk(&mut tx, &member, risk_id).await?;

    let (current_revision, cancelled_at, current_owner) =
        sqlx::query_as::<_, (i32, Option<DateTime<Utc>>, String)>(
            "SELECT revision, cancelled_at, owner_member_id FROM program_risk_treatment_items
             WHERE workspace_id = $1 AND risk_id = $2 AND id = $3
             FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(risk_id)
        .bind(item_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;

    if cancelled_at.is_some() {
        return Err(conflict(ErrorCode::ItemAlreadyCancelled));
    }
    if current_revision != input.expected_revision {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    let next_revision = current_revision
        .checked_add(1)
        .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;

    sqlx::query(
        "UPDATE program_risk_treatment_items
         SET title = $4,
             description = $5,
             owner_member_id = $6,
             due_on = $7,
             status = $8,
             control_id = $9,
             completed_at = CASE
                 WHEN $8 = 'completed'::risk_treatment_item_status
                     THEN COALESCE(completed_at, statement_timestamp())
                 ELSE NULL
             END,
             revision = $10,
             updated_by_member_id = $11,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND risk_id = $2 AND id = $3",
    )
    .bind(&member.workspace_id)
    .bind(risk_id)
    .bind(item_id)
    .bind(&title)
    .bind(&description)
    .bind(&input.owner_member_id)
    .bind(input.due_on)
    .bind(input.status)
    .bind(control_id)
    .bind(next_revision)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    record_event(&mut tx, &member, "risk_treatment_item_updated", item_id).await?;
    if current_owner != input.owner_member_id && input.status != RiskTreatmentItemStatus::Completed
    {
        tell_owner(&mut tx, &member, item_id, &title, &input.owner_member_id).await?;
    }
    let item = read_one(&mut tx, &member.workspace_id, risk_id, item_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    Ok(Json(RiskTreatmentItemResponse {
        access: member,
        item,
    }))
}

#[utoipa::path(
    get,
    path = "/api/program/risks/{id}/treatment-items/{item_id}",
    operation_id = "readRiskTreatmentItem",
    params(
        ("id" = String, Path, description = "Risk ID"),
        ("item_id" = String, Path, description = "Treatment plan item ID")
    ),
    responses(
        (status = 200, description = "The treatment plan item, for its owner or a member who manages the program", body = RiskTreatmentItemResponse),
        (status = 400, description = "Invalid identifiers", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "Item unavailable in this scope", body = ApiError),
        (status = 500, description = "Treatment plan item could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path((id, item_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<RiskTreatmentItemResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let risk_id = positive_id(&id)?;
    let item_id = positive_id(&item_id)?;
    let item = read_one(&mut tx, &member.workspace_id, risk_id, item_id).await?;
    if member
        .program_work_scope()
        .is_some_and(|own| own != item.owner_member_id)
    {
        return Err(not_found());
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RiskTreatmentItemResponse {
        access: member,
        item,
    }))
}

#[utoipa::path(
    post,
    path = "/api/program/risks/{id}/treatment-items/{item_id}/complete",
    operation_id = "completeRiskTreatmentItem",
    params(
        ("id" = String, Path, description = "Risk ID"),
        ("item_id" = String, Path, description = "Treatment plan item ID")
    ),
    request_body = CompleteRiskTreatmentItem,
    responses(
        (status = 200, description = "Treatment plan item completed by its owner or a member who manages the program, or already completed", body = RiskTreatmentItemResponse),
        (status = 400, description = "Invalid identifiers or revision", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role or session binding refused", body = ApiError),
        (status = 404, description = "Risk or item unavailable in this scope", body = ApiError),
        (status = 409, description = "item_already_cancelled, revision_changed or risk_closed", body = ApiError),
        (status = 500, description = "Treatment plan item could not be completed", body = ApiError)
    )
)]
pub async fn complete(
    State(state): State<AppState>,
    Path((id, item_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<CompleteRiskTreatmentItem>, JsonRejection>,
) -> Result<Json<RiskTreatmentItemResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let risk_id = positive_id(&id)?;
    let item_id = positive_id(&item_id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate_actor(&member, &input.workspace_id, &input.member_id)?;
    if input.expected_revision < 1 {
        return Err(invalid());
    }

    require_risk(&mut tx, &member, risk_id, true).await?;
    let (status, current_revision, cancelled) =
        sqlx::query_as::<_, (RiskTreatmentItemStatus, i32, bool)>(
            "SELECT status, revision, cancelled_at IS NOT NULL FROM program_risk_treatment_items
             WHERE workspace_id = $1 AND risk_id = $2 AND id = $3
               AND ($4::text IS NULL OR owner_member_id = $4)
             FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(risk_id)
        .bind(item_id)
        .bind(member.program_work_scope())
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    if cancelled {
        return Err(conflict(ErrorCode::ItemAlreadyCancelled));
    }
    if status != RiskTreatmentItemStatus::Completed {
        closure::require_open_risk(&mut tx, &member, risk_id).await?;
        if current_revision != input.expected_revision {
            return Err(conflict(ErrorCode::RevisionChanged));
        }
        let next_revision = current_revision
            .checked_add(1)
            .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
        sqlx::query(
            "UPDATE program_risk_treatment_items
             SET status = 'completed',
                 completed_at = statement_timestamp(),
                 revision = $4,
                 updated_by_member_id = $5,
                 updated_at = statement_timestamp()
             WHERE workspace_id = $1 AND risk_id = $2 AND id = $3",
        )
        .bind(&member.workspace_id)
        .bind(risk_id)
        .bind(item_id)
        .bind(next_revision)
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        record_event(&mut tx, &member, "risk_treatment_item_updated", item_id).await?;
    }

    let item = read_one(&mut tx, &member.workspace_id, risk_id, item_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RiskTreatmentItemResponse {
        access: member,
        item,
    }))
}

#[utoipa::path(
    post,
    path = "/api/program/risks/{id}/treatment-items/{item_id}/cancel",
    operation_id = "cancelRiskTreatmentItem",
    params(
        ("id" = String, Path, description = "Risk ID"),
        ("item_id" = String, Path, description = "Treatment plan item ID")
    ),
    request_body = CancelRiskTreatmentItem,
    responses(
        (status = 200, description = "Treatment plan item cancelled and retained in history", body = RiskTreatmentItemResponse),
        (status = 400, description = "Invalid risk, item or request identifier", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role or session binding refused", body = ApiError),
        (status = 404, description = "Risk or treatment plan item unavailable in this scope", body = ApiError),
        (status = 409, description = "item_already_cancelled, revision_changed, risk_closed or request_id_reused", body = ApiError),
        (status = 500, description = "Treatment plan item could not be cancelled", body = ApiError)
    )
)]
pub async fn cancel(
    State(state): State<AppState>,
    Path((id, item_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<CancelRiskTreatmentItem>, JsonRejection>,
) -> Result<Json<RiskTreatmentItemResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let risk_id = positive_id(&id)?;
    let item_id = positive_id(&item_id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate_actor(&member, &input.workspace_id, &input.member_id)?;
    if !valid_id(&input.request_id) || input.expected_revision < 1 {
        return Err(invalid());
    }

    require_risk(&mut tx, &member, risk_id, true).await?;
    let (current_revision, cancelled_by, cancel_request) =
        sqlx::query_as::<_, (i32, Option<String>, Option<String>)>(
            "SELECT revision, cancelled_by_member_id, cancel_request_id
             FROM program_risk_treatment_items
             WHERE workspace_id = $1 AND risk_id = $2 AND id = $3
             FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(risk_id)
        .bind(item_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;

    match (cancelled_by, cancel_request) {
        (Some(by), Some(request)) => {
            if by != member.member_id || request != input.request_id {
                return Err(conflict(ErrorCode::ItemAlreadyCancelled));
            }
            if current_revision.checked_sub(1) != Some(input.expected_revision) {
                return Err(conflict(ErrorCode::RequestIdReused));
            }
        }
        _ => {
            closure::require_open_risk(&mut tx, &member, risk_id).await?;
            let reused = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM program_risk_treatment_items
                 WHERE workspace_id = $1 AND cancelled_by_member_id = $2 AND cancel_request_id = $3)",
            )
            .bind(&member.workspace_id)
            .bind(&member.member_id)
            .bind(&input.request_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
            if reused {
                return Err(conflict(ErrorCode::RequestIdReused));
            }
            if current_revision != input.expected_revision {
                return Err(conflict(ErrorCode::RevisionChanged));
            }
            let next_revision = current_revision
                .checked_add(1)
                .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
            sqlx::query(
                "UPDATE program_risk_treatment_items
                 SET cancelled_at = statement_timestamp(),
                     cancelled_by_member_id = $4,
                     cancel_request_id = $5,
                     revision = $6,
                     updated_by_member_id = $4,
                     updated_at = statement_timestamp()
                 WHERE workspace_id = $1 AND risk_id = $2 AND id = $3",
            )
            .bind(&member.workspace_id)
            .bind(risk_id)
            .bind(item_id)
            .bind(&member.member_id)
            .bind(&input.request_id)
            .bind(next_revision)
            .execute(&mut *tx)
            .await
            .map_err(|error| {
                if error
                    .as_database_error()
                    .is_some_and(|db| db.is_unique_violation())
                {
                    conflict(ErrorCode::RequestIdReused)
                } else {
                    errors::database_input(error)
                }
            })?;
            sqlx::query(
                "INSERT INTO access_events (workspace_id, member_id, kind, risk_id, audit_item_id)
                 VALUES ($1, $2, 'risk_treatment_item_cancelled', $3, $4)",
            )
            .bind(&member.workspace_id)
            .bind(&member.member_id)
            .bind(risk_id)
            .bind(item_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
        }
    }

    let item = read_one(&mut tx, &member.workspace_id, risk_id, item_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RiskTreatmentItemResponse {
        access: member,
        item,
    }))
}
