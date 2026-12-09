//! Workspace Risk Assessment Method record (ISO/IEC 27001:2022 Clause 6.1.2 a).

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, conflict, forbidden, invalid, not_found},
    limits,
    people::{NamesPeople, PersonRef, person_sql},
    validation::text,
};

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RiskScaleCriteria {
    pub low: String,
    pub medium: String,
    pub high: String,
}

impl RiskScaleCriteria {
    fn normalize(&mut self) -> Result<(), AppError> {
        self.low = text(&self.low, limits::TEXT_MAX)?;
        self.medium = text(&self.medium, limits::TEXT_MAX)?;
        self.high = text(&self.high, limits::TEXT_MAX)?;
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RiskAssessmentMethod {
    pub revision: i32,
    pub title: String,
    pub likelihood_criteria: RiskScaleCriteria,
    pub impact_criteria: RiskScaleCriteria,
    pub rating_matrix_note: String,
    pub acceptance_criteria: String,
    pub review_cadence_note: String,
    pub updated_at: DateTime<Utc>,
    pub updated_by_member_id: String,
    pub updated_by: PersonRef,
}

impl NamesPeople for RiskAssessmentMethod {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.updated_by]
    }
}

#[derive(FromRow)]
struct MethodRow {
    revision: i32,
    title: String,
    likelihood_low: String,
    likelihood_medium: String,
    likelihood_high: String,
    impact_low: String,
    impact_medium: String,
    impact_high: String,
    rating_matrix_note: String,
    acceptance_criteria: String,
    review_cadence_note: String,
    updated_at: DateTime<Utc>,
    updated_by_member_id: String,
    updated_by: DbJson<PersonRef>,
}

impl From<MethodRow> for RiskAssessmentMethod {
    fn from(row: MethodRow) -> Self {
        Self {
            revision: row.revision,
            title: row.title,
            likelihood_criteria: RiskScaleCriteria {
                low: row.likelihood_low,
                medium: row.likelihood_medium,
                high: row.likelihood_high,
            },
            impact_criteria: RiskScaleCriteria {
                low: row.impact_low,
                medium: row.impact_medium,
                high: row.impact_high,
            },
            rating_matrix_note: row.rating_matrix_note,
            acceptance_criteria: row.acceptance_criteria,
            review_cadence_note: row.review_cadence_note,
            updated_at: row.updated_at,
            updated_by_member_id: row.updated_by_member_id,
            updated_by: row.updated_by.0,
        }
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RiskAssessmentMethodResponse {
    access: Member,
    #[schema(required = true)]
    method: Option<RiskAssessmentMethod>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpsertRiskAssessmentMethod {
    workspace_id: String,
    member_id: String,
    /// `0` or omitted when documenting the method for the first time; current `revision` (>= 1) on updates.
    #[serde(default)]
    expected_revision: Option<i32>,
    title: String,
    likelihood_criteria: RiskScaleCriteria,
    impact_criteria: RiskScaleCriteria,
    rating_matrix_note: String,
    acceptance_criteria: String,
    review_cadence_note: String,
}

/// Reads the workspace's documented risk assessment method, if recorded.
pub async fn read_method(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<Option<RiskAssessmentMethod>, AppError> {
    let row: Option<MethodRow> = sqlx::query_as(concat!(
        "SELECT m.revision, m.title, m.likelihood_low, m.likelihood_medium, m.likelihood_high,
                m.impact_low, m.impact_medium, m.impact_high, m.rating_matrix_note,
                m.acceptance_criteria, m.review_cadence_note, m.updated_at,
                m.updated_by_member_id, ",
        person_sql!("m.workspace_id", "m.updated_by_member_id"),
        " AS updated_by
         FROM risk_assessment_methods m
         WHERE m.workspace_id = $1"
    ))
    .bind(workspace_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(row.map(RiskAssessmentMethod::from))
}

#[utoipa::path(
    get,
    path = "/api/program/risks/method",
    operation_id = "getRiskAssessmentMethod",
    responses(
        (status = 200, description = "Documented workspace risk assessment method, or null when not yet saved", body = RiskAssessmentMethodResponse),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 500, description = "Risk assessment method could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<RiskAssessmentMethodResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let method = read_method(&mut tx, &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RiskAssessmentMethodResponse {
        access: member,
        method,
    }))
}

#[utoipa::path(
    put,
    path = "/api/program/risks/method",
    operation_id = "upsertRiskAssessmentMethod",
    request_body = UpsertRiskAssessmentMethod,
    responses(
        (status = 200, description = "Risk assessment method recorded with current revision", body = RiskAssessmentMethodResponse),
        (status = 400, description = "Invalid method criteria or expected revision", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role or session binding refused", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 409, description = "Expected revision changed", body = ApiError),
        (status = 500, description = "Risk assessment method could not be recorded", body = ApiError)
    )
)]
pub async fn upsert(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<UpsertRiskAssessmentMethod>, JsonRejection>,
) -> Result<Json<RiskAssessmentMethodResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    if input.workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if input.member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    if input.expected_revision.is_some_and(|revision| revision < 0) {
        return Err(invalid());
    }
    let title = text(&input.title, limits::TITLE_MAX)?;
    input.likelihood_criteria.normalize()?;
    input.impact_criteria.normalize()?;
    let rating_matrix_note = text(&input.rating_matrix_note, limits::TEXT_MAX)?;
    let acceptance_criteria = text(&input.acceptance_criteria, limits::TEXT_MAX)?;
    let review_cadence_note = text(&input.review_cadence_note, limits::TEXT_MAX)?;

    // Serialize risk method updates within one workspace without blocking FK `FOR KEY SHARE` locks
    // on `workspaces` acquired by retention rule/run writes under `L2`/`L3`.
    sqlx::query("SELECT id FROM workspaces WHERE id = $1 FOR NO KEY UPDATE")
        .bind(&member.workspace_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;

    let existing: Option<i32> = sqlx::query_scalar(
        "SELECT revision FROM risk_assessment_methods WHERE workspace_id = $1 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    match existing {
        Some(current) => {
            if input.expected_revision != Some(current) {
                return Err(conflict(ErrorCode::RevisionChanged));
            }
            let next_revision = current
                .checked_add(1)
                .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
            sqlx::query(
                "UPDATE risk_assessment_methods
                 SET revision = $2,
                     title = $3,
                     likelihood_low = $4,
                     likelihood_medium = $5,
                     likelihood_high = $6,
                     impact_low = $7,
                     impact_medium = $8,
                     impact_high = $9,
                     rating_matrix_note = $10,
                     acceptance_criteria = $11,
                     review_cadence_note = $12,
                     updated_by_member_id = $13,
                     updated_at = statement_timestamp()
                 WHERE workspace_id = $1",
            )
            .bind(&member.workspace_id)
            .bind(next_revision)
            .bind(&title)
            .bind(&input.likelihood_criteria.low)
            .bind(&input.likelihood_criteria.medium)
            .bind(&input.likelihood_criteria.high)
            .bind(&input.impact_criteria.low)
            .bind(&input.impact_criteria.medium)
            .bind(&input.impact_criteria.high)
            .bind(&rating_matrix_note)
            .bind(&acceptance_criteria)
            .bind(&review_cadence_note)
            .bind(&member.member_id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
        }
        None => {
            if input.expected_revision.unwrap_or(0) != 0 {
                return Err(conflict(ErrorCode::RevisionChanged));
            }
            sqlx::query(
                "INSERT INTO risk_assessment_methods
                    (workspace_id, revision, title, likelihood_low, likelihood_medium,
                     likelihood_high, impact_low, impact_medium, impact_high,
                     rating_matrix_note, acceptance_criteria, review_cadence_note,
                     updated_by_member_id)
                 VALUES ($1, 1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
            )
            .bind(&member.workspace_id)
            .bind(&title)
            .bind(&input.likelihood_criteria.low)
            .bind(&input.likelihood_criteria.medium)
            .bind(&input.likelihood_criteria.high)
            .bind(&input.impact_criteria.low)
            .bind(&input.impact_criteria.medium)
            .bind(&input.impact_criteria.high)
            .bind(&rating_matrix_note)
            .bind(&acceptance_criteria)
            .bind(&review_cadence_note)
            .bind(&member.member_id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
        }
    }

    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind)
         VALUES ($1, $2, 'risk_method_updated')",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let method = read_method(&mut tx, &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RiskAssessmentMethodResponse {
        access: member,
        method,
    }))
}
