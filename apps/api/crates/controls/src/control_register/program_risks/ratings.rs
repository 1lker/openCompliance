//! Historical ratings deliberately exclude live acceptance, treatment and ownership data.
use axum::{
    Json,
    extract::{Query, State, rejection::QueryRejection},
    http::HeaderMap,
};
use chrono::{NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::ToSchema;

use super::{PAGE_SIZE, SUGGESTED_SQL, invalid, positive_id};
use crate::{ApiError, AppError, AppState, access, access::Member, errors};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RatingsQuery {
    as_of: NaiveDate,
    before: Option<String>,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct HistoricalRating {
    id: String,
    title: String,
    revision: i32,
    closed: bool,
    #[schema(required = true)]
    likelihood_score: Option<i16>,
    #[schema(required = true)]
    impact_score: Option<i16>,
    #[schema(required = true)]
    residual_likelihood_score: Option<i16>,
    #[schema(required = true)]
    residual_impact_score: Option<i16>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RatingsPage {
    access: Member,
    as_of: NaiveDate,
    ratings: Vec<HistoricalRating>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[utoipa::path(
    get, path = "/api/program/risks/ratings", operation_id = "listHistoricalRiskRatings",
    params(
        ("asOf" = NaiveDate, Query, description = "Include revisions through this UTC day"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")
    ),
    responses(
        (status = 200, description = "Risk ratings as of the requested day", body = RatingsPage),
        (status = 400, description = "Invalid date or cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 500, description = "Ratings unavailable", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<RatingsQuery>, QueryRejection>,
) -> Result<Json<RatingsPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    if query.as_of > Utc::now().date_naive() {
        return Err(invalid());
    }
    let cutoff = query.as_of.succ_opt().ok_or_else(invalid)?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let mut ratings = sqlx::query_as::<_, HistoricalRating>(sqlx::AssertSqlSafe(format!(
        "SELECT risk.id::text AS id, snapshot.title, snapshot.revision,
                CASE WHEN NOT suggested.held THEN snapshot.likelihood_score END AS likelihood_score,
                CASE WHEN NOT suggested.held THEN snapshot.impact_score END AS impact_score,
                CASE WHEN NOT suggested.held THEN snapshot.residual_likelihood_score END AS residual_likelihood_score,
                CASE WHEN NOT suggested.held THEN snapshot.residual_impact_score END AS residual_impact_score,
                COALESCE((
                    SELECT kind = 'closed' FROM program_risk_lifecycle_events
                    WHERE workspace_id=risk.workspace_id AND risk_id=risk.id
                      AND recorded_at < ($2::date::timestamp AT TIME ZONE 'UTC')
                    ORDER BY id DESC LIMIT 1
                ), false) AS closed
         FROM program_risks risk
         JOIN LATERAL (
             SELECT * FROM program_risk_snapshots
             WHERE workspace_id=risk.workspace_id AND risk_id=risk.id
               AND revised_at < ($2::date::timestamp AT TIME ZONE 'UTC')
             ORDER BY revision DESC LIMIT 1
         ) snapshot ON true
         CROSS JOIN LATERAL (SELECT {SUGGESTED_SQL} AS held) suggested
         WHERE risk.workspace_id=$1 AND ($3::bigint IS NULL OR risk.id < $3)
         ORDER BY risk.id DESC LIMIT $4"
    )))
    .bind(&member.workspace_id)
    .bind(cutoff)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = if ratings.len() > PAGE_SIZE {
        ratings.truncate(PAGE_SIZE);
        ratings.last().map(|row| row.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RatingsPage {
        access: member,
        as_of: query.as_of,
        ratings,
        next_before,
    }))
}
