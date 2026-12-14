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
    closure,
    revisions::{current_revision, require_readable_risk, require_risk},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::Member,
    control_register::{ControlQuery, PAGE_SIZE, invalid, not_found, positive_id},
    errors,
    people::{PersonRef, person_sql},
    valid_id,
};

const FIELDS: &str = concat!(
    "link.id::text AS id, link.risk_revision, link.control_id::text AS control_id,
    link.control_revision, link.linked_at, link.linked_by_member_id, ",
    person_sql!("link.workspace_id", "link.linked_by_member_id"),
    " AS linked_by,
    link.unlinked_at, link.unlinked_by_member_id, ",
    person_sql!("link.workspace_id", "link.unlinked_by_member_id"),
    " AS unlinked_by,
    CASE WHEN link.control_revision=1 THEN control.title ELSE revision.definition->>'title' END AS control_title"
);
const CONTROL_JOIN: &str = "JOIN program_controls control ON (control.workspace_id,control.id)=(link.workspace_id,link.control_id)
    LEFT JOIN program_control_revisions revision
      ON (revision.workspace_id,revision.control_id,revision.revision)=(link.workspace_id,link.control_id,link.control_revision)";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LinkTreatmentControl {
    workspace_id: String,
    member_id: String,
    expected_risk_revision: i32,
    control_id: String,
    /// Exact current or historical control revision to link.
    control_revision: i32,
}

impl LinkTreatmentControl {
    fn validate(&self, member: &Member) -> Result<i64, AppError> {
        if self.workspace_id != member.workspace_id {
            return Err(not_found());
        }
        if self.member_id != member.member_id {
            return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
        }
        if self.expected_risk_revision < 1 || self.control_revision < 1 {
            return Err(invalid());
        }
        positive_id(&self.control_id)
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnlinkTreatmentControl {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct TreatmentControlLink {
    id: String,
    risk_revision: i32,
    control_id: String,
    control_revision: i32,
    control_title: String,
    linked_at: DateTime<Utc>,
    linked_by_member_id: String,
    #[sqlx(json)]
    linked_by: PersonRef,
    /// Set once the link is ended; the link is kept as history.
    #[schema(required = true)]
    unlinked_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    unlinked_by_member_id: Option<String>,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    unlinked_by: Option<PersonRef>,
}

#[derive(Serialize, ToSchema)]
pub struct TreatmentControlResponse {
    access: Member,
    link: TreatmentControlLink,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TreatmentControlPage {
    access: Member,
    links: Vec<TreatmentControlLink>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[utoipa::path(
    get, path = "/api/program/risks/{id}/treatment-controls", operation_id = "listRiskTreatmentControls",
    params(
        ("id" = String, Path, description = "Risk ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")
    ),
    responses(
        (status = 200, description = "Up to 30 treatment controls across risk revisions, current and ended, newest links first", body = TreatmentControlPage),
        (status = 400, description = "Invalid risk ID or page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "Risk unavailable in this scope", body = ApiError),
        (status = 500, description = "Treatment controls could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<TreatmentControlPage>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    require_readable_risk(&mut tx, &member, id).await?;
    let mut links = sqlx::query_as::<_, TreatmentControlLink>(sqlx::AssertSqlSafe(format!(
        "SELECT {FIELDS} FROM risk_treatment_controls link {CONTROL_JOIN}
         WHERE link.workspace_id=$1 AND link.risk_id=$2 AND ($3::bigint IS NULL OR link.id < $3)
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
    Ok(Json(TreatmentControlPage {
        access: member,
        links,
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/program/risks/{id}/treatment-controls", operation_id = "attachRiskTreatmentControl",
    params(("id" = String, Path, description = "Risk ID")), request_body = LinkTreatmentControl,
    responses(
        (status = 200, description = "The exact treatment-control link already exists", body = TreatmentControlResponse),
        (status = 201, description = "Control revision linked to the current risk revision", body = TreatmentControlResponse),
        (status = 400, description = "Invalid risk, control or revision identifiers", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Risk or control revision unavailable in this scope", body = ApiError),
        (status = 409, description = "The current risk revision changed, the risk is closed, or the control is retired", body = ApiError),
        (status = 500, description = "The treatment control could not be linked", body = ApiError)
    )
)]
pub async fn attach(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<LinkTreatmentControl>, JsonRejection>,
) -> Result<(StatusCode, Json<TreatmentControlResponse>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let control_id = input.validate(&member)?;
    require_risk(&mut tx, &member, id, false).await?;
    // Take the control's foreign-key lock before holding the risk row.
    let retired = sqlx::query_scalar::<_, bool>(
        "SELECT control.retired_at IS NOT NULL FROM program_controls control
         WHERE control.workspace_id=$1 AND control.id=$2 AND ($3::integer=1 OR EXISTS (
             SELECT 1 FROM program_control_revisions revision
             WHERE (revision.workspace_id,revision.control_id,revision.revision)=(control.workspace_id,control.id,$3)
         )) FOR KEY SHARE",
    )
    .bind(&member.workspace_id)
    .bind(control_id)
    .bind(input.control_revision)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    if retired {
        return Err(errors::conflict(ErrorCode::ControlRetired));
    }
    require_risk(&mut tx, &member, id, true).await?;
    let existing = sqlx::query_as::<_, TreatmentControlLink>(sqlx::AssertSqlSafe(format!(
        "SELECT {FIELDS} FROM risk_treatment_controls link {CONTROL_JOIN}
         WHERE link.workspace_id=$1 AND link.risk_id=$2 AND link.risk_revision=$3
           AND link.control_id=$4 AND link.control_revision=$5
           AND link.unlinked_at IS NULL"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(input.expected_risk_revision)
    .bind(control_id)
    .bind(input.control_revision)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let (status, link) = if let Some(link) = existing {
        (StatusCode::OK, link)
    } else {
        closure::require_open_risk(&mut tx, &member, id).await?;
        if current_revision(&mut tx, &member, id).await? != input.expected_risk_revision {
            return Err(errors::conflict(ErrorCode::RevisionChanged));
        }
        let link = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "WITH added AS (
                INSERT INTO risk_treatment_controls (workspace_id,risk_id,risk_revision,control_id,control_revision,linked_by_member_id)
                VALUES ($1,$2,$3,$4,$5,$6) RETURNING *
             ) SELECT {FIELDS} FROM added link {CONTROL_JOIN}"
        )))
        .bind(&member.workspace_id)
        .bind(id)
        .bind(input.expected_risk_revision)
        .bind(control_id)
        .bind(input.control_revision)
        .bind(&member.member_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        (StatusCode::CREATED, link)
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(TreatmentControlResponse {
            access: member,
            link,
        }),
    ))
}

#[utoipa::path(
    post, path = "/api/program/risks/{id}/treatment-controls/{link_id}/unlink",
    operation_id = "unlinkRiskTreatmentControl",
    params(
        ("id" = String, Path, description = "Risk ID"),
        ("link_id" = String, Path, description = "Treatment control link ID")
    ),
    request_body = UnlinkTreatmentControl,
    responses(
        (status = 200, description = "The treatment-control link is ended and kept as history", body = TreatmentControlResponse),
        (status = 400, description = "Invalid risk, link or request identifier", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Risk or treatment-control link unavailable in this scope", body = ApiError),
        (status = 409, description = "Link already ended, or request ID reused", body = ApiError),
        (status = 500, description = "The treatment control could not be unlinked", body = ApiError)
    )
)]
pub async fn unlink(
    State(state): State<AppState>,
    Path((id, link_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<UnlinkTreatmentControl>, JsonRejection>,
) -> Result<Json<TreatmentControlResponse>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let link_id = positive_id(&link_id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    if input.workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if input.member_id != member.member_id {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    require_risk(&mut tx, &member, id, true).await?;
    let (ended_by, ended_request) = sqlx::query_as::<_, (Option<String>, Option<String>)>(
        "SELECT unlinked_by_member_id, unlink_request_id FROM risk_treatment_controls
         WHERE workspace_id = $1 AND risk_id = $2 AND id = $3 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(link_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    match (ended_by, ended_request) {
        (Some(by), Some(request)) => {
            if by != member.member_id || request != input.request_id {
                return Err(errors::conflict(ErrorCode::LinkAlreadyEnded));
            }
        }
        _ => {
            closure::require_open_risk(&mut tx, &member, id).await?;
            let reused = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM risk_treatment_controls
                 WHERE workspace_id = $1 AND unlinked_by_member_id = $2 AND unlink_request_id = $3)",
            )
            .bind(&member.workspace_id)
            .bind(&member.member_id)
            .bind(&input.request_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
            if reused {
                return Err(errors::conflict(ErrorCode::RequestIdReused));
            }
            sqlx::query(
                "UPDATE risk_treatment_controls
                 SET unlinked_at = statement_timestamp(), unlinked_by_member_id = $4, unlink_request_id = $5
                 WHERE workspace_id = $1 AND risk_id = $2 AND id = $3",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .bind(link_id)
            .bind(&member.member_id)
            .bind(&input.request_id)
            .execute(&mut *tx)
            .await
            .map_err(|error| {
                if error
                    .as_database_error()
                    .is_some_and(|db| db.is_unique_violation())
                {
                    errors::conflict(ErrorCode::RequestIdReused)
                } else {
                    errors::database_input(error)
                }
            })?;
        }
    }
    let link = sqlx::query_as::<_, TreatmentControlLink>(sqlx::AssertSqlSafe(format!(
        "SELECT {FIELDS} FROM risk_treatment_controls link {CONTROL_JOIN}
         WHERE link.workspace_id = $1 AND link.risk_id = $2 AND link.id = $3"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(link_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(TreatmentControlResponse {
        access: member,
        link,
    }))
}
