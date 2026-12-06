//! Reads of the coverage that [`crate::connector_contract::exception_coverage`] records.
use axum::{
    Json,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    super::{ReviewErrorBody, ReviewFailure, authorize, database_error, invalid, not_found},
    EXCEPTION_STATE, ExceptionState,
};
use crate::{
    AppState,
    access::{Member, Role},
    checks,
    control_register::{PAGE_SIZE, positive_id, program_risks::acceptances::RiskAcceptanceReason},
    people::{self, NamesPeople, PersonRef, person_json},
};

/// The approved exception that covered a failed run when the run arrived.
#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CoveringException {
    /// Exception ID.
    exception_id: String,
    /// The check the exception was decided on.
    check_id: String,
    #[sqlx(json)]
    owner: PersonRef,
    /// Structured reason code matching risk acceptance; null for proposals recorded before reason
    /// codes were added.
    #[schema(required = true)]
    reason_code: Option<RiskAcceptanceReason>,
    reason: String,
    expires_at: DateTime<Utc>,
    /// The exception's state now; coverage recorded earlier stays recorded.
    state: ExceptionState,
    /// When this run arrived and was recorded as covered.
    recorded_at: DateTime<Utc>,
    /// The role the approver held when approving it: `operator` for an internal approver,
    /// `reviewer` for an approval an external reviewer recorded before exceptions were approved
    /// internally.
    decided_as: Role,
    /// The proposer or an owner approved it without an independent approver.
    single_operator: bool,
}

impl CoveringException {
    /// The exception as an audit handoff carries it: its owner without whether they still belong
    /// to the workspace, which only operators see.
    pub fn for_handoff(mut self) -> Self {
        self.owner.active = None;
        self
    }
}

impl NamesPeople for CoveringException {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.owner]
    }
}

/// SQL: the covering exception of the run `$2` in workspace `$1`, for a reviewer `$3` who may
/// open the check it was decided on, or anyone when `$3` is NULL.
fn covering_sql() -> String {
    format!(
        "SELECT p.id::text AS exception_id, p.check_id, {owner} AS owner, p.reason_code, p.reason, p.expires_at,
                {EXCEPTION_STATE} AS state, coverage.recorded_at, d.decided_as, d.single_operator
         FROM check_exception_coverage coverage
         JOIN check_exception_proposals p
           ON (p.workspace_id, p.check_id, p.id) = (coverage.workspace_id, coverage.check_id, coverage.exception_id)
         JOIN check_exception_decisions d
           ON (d.workspace_id, d.check_id, d.exception_id) = (p.workspace_id, p.check_id, p.id)
         WHERE coverage.workspace_id = $1 AND coverage.covered_check_id = $2
           AND ($3::text IS NULL OR EXISTS (
               SELECT 1 FROM review_grants grant_row
               WHERE (grant_row.workspace_id, grant_row.member_id, grant_row.check_id) = ($1, $3, p.check_id)
           ) OR {named})",
        owner = person_json("$1", "p.owner_member_id"),
        named = checks::open_task_names("$3", "p.check_id"),
    )
}

/// The exception that covered the selected run `check_id` of workspace `workspace`, as an audit
/// engagement that selects the run shows it to its whole audit team.
pub async fn covering_selected(
    connection: &mut PgConnection,
    workspace: &str,
    check_id: &str,
) -> Result<Option<CoveringException>, sqlx::Error> {
    sqlx::query_as(&covering_sql())
        .bind(workspace)
        .bind(check_id)
        .bind(None::<&str>)
        .fetch_optional(connection)
        .await
}

/// One failed run an exception covered.
#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CoveredRun {
    check_id: String,
    checked_at: DateTime<Utc>,
    rule_version: String,
    /// Evidence revision of the run when it arrived.
    evidence_revision_digest: String,
    recorded_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CoveredRunPage {
    exception_id: String,
    /// Newest run first.
    runs: Vec<CoveredRun>,
    /// Pass as `before` for the next page; absent on the last page.
    next_before: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CoveredRunQuery {
    before: Option<String>,
}

/// SQL: whether the reviewer or assignee `$n` (null for an operator) may see the exception `p`: it
/// was recorded on a check they review or one their open task names, or an exception of a check
/// they review renews it. `$1` is the workspace.
pub(crate) fn reviewer_sees(reviewer: &str) -> String {
    format!(
        "({reviewer}::text IS NULL
          OR {named}
          OR EXISTS (
              SELECT 1 FROM review_grants grant_row
              WHERE (grant_row.workspace_id, grant_row.member_id, grant_row.check_id) = (p.workspace_id, {reviewer}, p.check_id)
          )
          OR EXISTS (
              SELECT 1 FROM check_exception_proposals renewal
              JOIN review_grants grant_row
                ON (grant_row.workspace_id, grant_row.member_id, grant_row.check_id)
                 = (renewal.workspace_id, {reviewer}, renewal.check_id)
              WHERE (renewal.workspace_id, renewal.renews_check_id, renewal.renews_exception_id)
                  = (p.workspace_id, p.check_id, p.id)
          ))",
        named = checks::open_task_names(reviewer, "p.check_id"),
    )
}

/// The exception that covered the run `check_id`, for an operator or a reviewer who may open the
/// check the exception was decided on.
pub(crate) async fn covering(
    connection: &mut PgConnection,
    member: &Member,
    check_id: &str,
) -> Result<Option<CoveringException>, ReviewFailure> {
    let reviewer = if member.is_operator() {
        None
    } else {
        match member.reviewer_scope().or(member.task_scope()) {
            Some(reader) => Some(reader),
            None => return Ok(None),
        }
    };
    sqlx::query_as(&covering_sql())
        .bind(&member.workspace_id)
        .bind(check_id)
        .bind(reviewer)
        .fetch_optional(connection)
        .await
        .map(|mut covering| {
            people::as_seen_by(member.role, &mut covering);
            covering
        })
        .map_err(database_error)
}

#[utoipa::path(
    get, path = "/api/checks/{id}/exceptions/{exception_id}/covered-runs", operation_id = "listExceptionCoveredRuns",
    params(("id" = String, Path, description = "Check the exception was decided on"),
           ("exception_id" = String, Path, description = "Exception ID"),
           ("before" = Option<String>, Query, description = "Return runs older than this covered check ID")),
    responses(
        (status = 200, description = "Later failed runs the exception covered, newest first", body = CoveredRunPage),
        (status = 400, description = "Invalid exception ID or cursor", body = ReviewErrorBody),
        (status = 401, description = "Sign-in required", body = ReviewErrorBody),
        (status = 404, description = "Check or exception unavailable in scope", body = ReviewErrorBody),
        (status = 500, description = "Covered runs unavailable", body = ReviewErrorBody)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path((id, exception_id)): Path<(String, String)>,
    headers: HeaderMap,
    query: Result<Query<CoveredRunQuery>, QueryRejection>,
) -> Result<Json<CoveredRunPage>, ReviewFailure> {
    let (mut tx, member) = authorize(&state, &headers, &id, false).await?;
    let Query(query) = query.map_err(|_| invalid("invalid_request"))?;
    let exception = positive_id(&exception_id).map_err(|_| invalid("invalid_request"))?;
    sqlx::query_scalar::<_, i64>(
        "SELECT id FROM check_exception_proposals WHERE workspace_id = $1 AND check_id = $2 AND id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(exception)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_error)?
    .ok_or_else(not_found)?;
    // The cursor is a run of this exception's previous page; anything else is a bad request.
    let before = match query.before {
        None => None,
        Some(before) => Some(
            sqlx::query_as::<_, (DateTime<Utc>, String)>(
                "SELECT run.checked_at, run.id FROM check_exception_coverage coverage
                 JOIN checks run ON (run.workspace_id, run.id) = (coverage.workspace_id, coverage.covered_check_id)
                 WHERE (coverage.workspace_id, coverage.check_id, coverage.exception_id, coverage.covered_check_id)
                     = ($1, $2, $3, $4)",
            )
            .bind(&member.workspace_id)
            .bind(&id)
            .bind(exception)
            .bind(&before)
            .fetch_optional(&mut *tx)
            .await
            .map_err(database_error)?
            .ok_or_else(|| invalid("invalid_request"))?,
        ),
    };
    let mut runs = sqlx::query_as::<_, CoveredRun>(
        "SELECT run.id AS check_id, run.checked_at, coverage.rule_version,
                coverage.covered_evidence_revision_digest AS evidence_revision_digest, coverage.recorded_at
         FROM check_exception_coverage coverage
         JOIN checks run ON (run.workspace_id, run.id) = (coverage.workspace_id, coverage.covered_check_id)
         WHERE coverage.workspace_id = $1 AND coverage.check_id = $2 AND coverage.exception_id = $3
           AND ($4::timestamptz IS NULL OR (run.checked_at, run.id) < ($4, $5))
         ORDER BY run.checked_at DESC, run.id DESC LIMIT $6",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(exception)
    .bind(before.as_ref().map(|(checked_at, _)| *checked_at))
    .bind(before.as_ref().map(|(_, check)| check.as_str()))
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_error)?;
    tx.commit().await.map_err(database_error)?;
    let next_before = if runs.len() > PAGE_SIZE {
        runs.truncate(PAGE_SIZE);
        runs.last().map(|run| run.check_id.clone())
    } else {
        None
    };
    Ok(Json(CoveredRunPage {
        exception_id,
        runs,
        next_before,
    }))
}
