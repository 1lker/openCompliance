//! Later failing runs an approved exception covers. A connector run that fails while an exception
//! of the same rule, rule version and target is in force is recorded as covered when it arrives;
//! `connector_check_covering_exception` holds the conditions, and reads never derive coverage
//! again. Recording a run and approving an exception of the same subject are serialized, so the
//! rows end the same whichever of the two commits first.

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
    check_review_store as reviews, checks,
    control_register::{PAGE_SIZE, positive_id},
    people::{self, NamesPeople, PersonRef, person_json},
};

/// The approved exception that covered a failed run when the run arrived.
#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CoveringException {
    /// Exception ID.
    exception_id: String,
    /// The check the exception was decided on.
    check_id: String,
    #[sqlx(json)]
    owner: PersonRef,
    reason: String,
    expires_at: DateTime<Utc>,
    /// The exception's state now; coverage recorded earlier stays recorded.
    state: ExceptionState,
    /// When this run arrived and was recorded as covered.
    recorded_at: DateTime<Utc>,
}

impl NamesPeople for CoveringException {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.owner]
    }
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
pub(crate) struct CoveredRunPage {
    exception_id: String,
    /// Newest run first.
    runs: Vec<CoveredRun>,
    /// Pass as `before` for the next page; absent on the last page.
    next_before: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CoveredRunQuery {
    before: Option<String>,
}

/// Takes the coverage lock of the subject of `check_id` (provider, rule and target) until the
/// transaction ends; a GitHub capture has no subject and takes none. Recording a run and
/// approving an exception take it before reading what the other writes, so whichever commits
/// first, the second sees it.
pub(crate) async fn lock_subject(
    connection: &mut PgConnection,
    workspace: &str,
    check_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(
             jsonb_build_array('exception-coverage'::text, $1::text, found.subject)::text, 0
         ))
         FROM (SELECT check_exception_subject($1, $2) AS subject) found
         WHERE found.subject IS NOT NULL",
    )
    .bind(workspace)
    .bind(check_id)
    .execute(connection)
    .await?;
    Ok(())
}

/// Records the run `check_id` as covered when an approved exception covers it. Called in the
/// transaction that records the run. A complete pass that arrives after later failing runs ends
/// their coverage, as it would have had it arrived first.
pub(crate) async fn record_run(
    connection: &mut PgConnection,
    workspace: &str,
    check_id: &str,
) -> Result<(), sqlx::Error> {
    lock_subject(connection, workspace, check_id).await?;
    let changed = sqlx::query_scalar::<_, String>(
        "DELETE FROM check_exception_coverage coverage
         USING connector_check_records this_record, checks this_run, connector_check_records later_record,
               checks later
         WHERE (this_record.workspace_id, this_record.check_id) = ($1, $2) AND this_record.provider <> 'github'
           AND (this_run.workspace_id, this_run.id) = (this_record.workspace_id, this_record.check_id)
           AND (later_record.workspace_id, later_record.provider, later_record.rule_id, later_record.target_id)
             = (this_record.workspace_id, this_record.provider, this_record.rule_id, this_record.target_id)
           AND (later.workspace_id, later.id) = (later_record.workspace_id, later_record.check_id)
           AND later.checked_at > this_run.checked_at
           AND (coverage.workspace_id, coverage.covered_check_id) = (later.workspace_id, later.id)
           AND connector_check_covering_exception($1, later.id) IS DISTINCT FROM coverage.exception_id
         RETURNING coverage.covered_check_id",
    )
    .bind(workspace)
    .bind(check_id)
    .fetch_all(&mut *connection)
    .await?;
    for run in changed.iter().map(String::as_str).chain([check_id]) {
        write(connection, workspace, run).await?;
    }
    Ok(())
}

/// Records the failed runs of the subject of `excepted` that arrived after it and that an approved
/// exception covers but no coverage row names yet: runs recorded while an approval was being
/// written. Called in the transaction that approves an exception of `excepted`.
pub(crate) async fn record_after_approval(
    connection: &mut PgConnection,
    workspace: &str,
    excepted: &str,
) -> Result<(), sqlx::Error> {
    lock_subject(connection, workspace, excepted).await?;
    let runs = sqlx::query_scalar::<_, String>(
        "SELECT later.id
         FROM connector_check_records excepted_record
         JOIN checks excepted
           ON (excepted.workspace_id, excepted.id) = (excepted_record.workspace_id, excepted_record.check_id)
         JOIN connector_check_records later_record
           ON (later_record.workspace_id, later_record.provider, later_record.rule_id, later_record.target_id)
            = (excepted_record.workspace_id, excepted_record.provider, excepted_record.rule_id,
               excepted_record.target_id)
         JOIN checks later ON (later.workspace_id, later.id) = (later_record.workspace_id, later_record.check_id)
         WHERE (excepted_record.workspace_id, excepted_record.check_id) = ($1, $2)
           AND excepted_record.provider <> 'github'
           AND later.checked_at > excepted.checked_at AND later.status = 'failed'
           AND NOT EXISTS (
               SELECT 1 FROM check_exception_coverage coverage
               WHERE (coverage.workspace_id, coverage.covered_check_id) = (later.workspace_id, later.id)
           )
           AND connector_check_covering_exception($1, later.id) IS NOT NULL
         ORDER BY later.checked_at, later.id",
    )
    .bind(workspace)
    .bind(excepted)
    .fetch_all(&mut *connection)
    .await?;
    for run in &runs {
        write(connection, workspace, run).await?;
    }
    Ok(())
}

/// Writes the coverage row of the run `check_id` when an approved exception covers it.
async fn write(
    connection: &mut PgConnection,
    workspace: &str,
    check_id: &str,
) -> Result<(), sqlx::Error> {
    let covering = sqlx::query_as::<_, (String, i64, String)>(
        "SELECT proposal.check_id, proposal.id, record.rule_version
         FROM check_exception_proposals proposal
         JOIN connector_check_records record ON (record.workspace_id, record.check_id) = ($1, $2)
         WHERE proposal.workspace_id = $1 AND proposal.id = connector_check_covering_exception($1, $2)",
    )
    .bind(workspace)
    .bind(check_id)
    .fetch_optional(&mut *connection)
    .await?;
    let Some((excepted, exception, rule_version)) = covering else {
        return Ok(());
    };
    let check = checks::read_for_operators(connection, workspace, check_id)
        .await?
        .pop()
        .ok_or(sqlx::Error::RowNotFound)?;
    let unencodable = || sqlx::Error::Protocol("could not encode the covered run".into());
    let evidence = serde_json::to_value(check).map_err(|_| unencodable())?;
    let digest = reviews::revision_digest(workspace, &evidence, None).map_err(|_| unencodable())?;
    sqlx::query(
        "INSERT INTO check_exception_coverage
             (workspace_id, check_id, exception_id, covered_check_id, rule_version, covered_evidence_revision_digest)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(workspace)
    .bind(&excepted)
    .bind(exception)
    .bind(check_id)
    .bind(&rule_version)
    .bind(&digest)
    .execute(connection)
    .await?;
    Ok(())
}

/// SQL: whether the reviewer `$n` (null for an operator) may see the exception `p`: it was
/// recorded on a check they review, or an exception of such a check renews it.
pub(crate) fn reviewer_sees(reviewer: &str) -> String {
    format!(
        "({reviewer}::text IS NULL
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
          ))"
    )
}

/// The exception that covered the run `check_id`, for an operator or a reviewer who may open the
/// check the exception was decided on.
pub(crate) async fn covering(
    connection: &mut PgConnection,
    member: &Member,
    check_id: &str,
) -> Result<Option<CoveringException>, ReviewFailure> {
    let reviewer = match member.role {
        Role::Operator => None,
        Role::Reviewer => Some(member.member_id.as_str()),
        Role::Tester | Role::Participant => return Ok(None),
    };
    sqlx::query_as(&format!(
        "SELECT p.id::text AS exception_id, p.check_id, {owner} AS owner, p.reason, p.expires_at,
                {EXCEPTION_STATE} AS state, coverage.recorded_at
         FROM check_exception_coverage coverage
         JOIN check_exception_proposals p
           ON (p.workspace_id, p.check_id, p.id) = (coverage.workspace_id, coverage.check_id, coverage.exception_id)
         LEFT JOIN check_exception_decisions d
           ON (d.workspace_id, d.check_id, d.exception_id) = (p.workspace_id, p.check_id, p.id)
         WHERE coverage.workspace_id = $1 AND coverage.covered_check_id = $2
           AND ($3::text IS NULL OR EXISTS (
               SELECT 1 FROM review_grants grant_row
               WHERE (grant_row.workspace_id, grant_row.member_id, grant_row.check_id) = ($1, $3, p.check_id)
           ))",
        owner = person_json("$1", "p.owner_member_id"),
    ))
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
pub(crate) async fn list(
    State(state): State<AppState>,
    Path((id, exception_id)): Path<(String, String)>,
    headers: HeaderMap,
    query: Result<Query<CoveredRunQuery>, QueryRejection>,
) -> Result<Json<CoveredRunPage>, ReviewFailure> {
    let (mut tx, member) = authorize(&state, &headers, &id, false).await?;
    if !matches!(member.role, Role::Operator | Role::Reviewer) {
        return Err(not_found());
    }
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
