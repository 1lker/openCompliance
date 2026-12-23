//! A control's own tests one by one: the connector and custom tests that check it, each with
//! today's result, behind the counts of the control's health.

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::FromRow;
use utoipa::ToSchema;

use super::{health::own_tests_not_pinned, revisions::require_control};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    checks::CheckStatus,
    errors,
    validation::positive_id,
};

/// One of the control's own tests with its current result: the worst across the newest run on
/// each of its targets, as the Tests page reads it.
#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ControlTest {
    /// The test's rule without its version, as the Tests page addresses it.
    rule_id: String,
    /// The connector the test reads.
    provider: String,
    title: String,
    result: CheckStatus,
    checked_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
pub struct ControlTests {
    access: Member,
    /// Failed tests first, then those with insufficient evidence, then the passing ones. The
    /// control's health counts exactly these beside the checks linked to its current revision.
    tests: Vec<ControlTest>,
}

#[utoipa::path(
    get, path = "/api/controls/{id}/tests", operation_id = "listControlTests",
    params(("id" = String, Path, description = "Control ID")),
    responses(
        (status = 200, description = "The control's own tests with today's result. A test with no result to count, and one already linked to the current revision as a check, is left out", body = ControlTests),
        (status = 400, description = "Invalid control ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 500, description = "Tests could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ControlTests>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    require_control(&mut tx, &member, id, false).await?;
    let revision = "COALESCE((SELECT max(r.revision) FROM program_control_revisions r
                              WHERE (r.workspace_id, r.control_id) = ($1, $2)), 1)";
    let tests = sqlx::query_as::<_, ControlTest>(sqlx::AssertSqlSafe(format!(
        "SELECT own.rule_id, own.provider, own.title, own.result::check_status AS result, own.checked_at
         FROM ({}) own
         ORDER BY CASE own.result WHEN 'failed' THEN 0 WHEN 'insufficient_evidence' THEN 1 ELSE 2 END,
                  own.provider, own.rule_id",
        own_tests_not_pinned("$1", "$2", revision)
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ControlTests {
        access: member,
        tests,
    }))
}
