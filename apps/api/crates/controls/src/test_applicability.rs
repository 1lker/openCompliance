//! Whether a test applies to the workspace. A member who approves can decide, with a reason, that
//! a test which gives no answer does not apply, for example because the plan of the service does
//! not include what it reads. The test keeps running and its results are kept, but none of them
//! counts, raises an alert or asks for work (`test_rule_needed` in the database), and it is never
//! counted as passed.
//!
//! The decision can be taken back, and ends by itself at the first run that passes or fails: from
//! then on the test has an answer, so a failure is never out of sight. Every decision is kept.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use open_compliance_connectors::connector_contract::CoverageReason;
use open_compliance_core::people::{NamesPeople, PersonRef, person_sql};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode, access, errors, limits::TEXT_MAX, test_catalog,
    validation,
};

/// One decision about whether a test applies.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestApplicabilityDecision)]
pub struct Decision {
    pub id: i64,
    /// False when the test was marked as not applicable, true when that was taken back.
    pub applies: bool,
    #[schema(required = true)]
    pub reason: Option<String>,
    pub decided_by: PersonRef,
    pub decided_at: DateTime<Utc>,
    /// When a run passed or failed, which ended a decision that the test does not apply.
    #[schema(required = true)]
    pub answered_at: Option<DateTime<Utc>>,
}

impl NamesPeople for Decision {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.decided_by]
    }
}

/// What was decided about a test, newest first.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestApplicability)]
pub struct Applicability {
    /// Whether the newest decision says the test does not apply and no run has answered since.
    pub not_applicable: bool,
    pub decisions: Vec<Decision>,
}

#[derive(FromRow)]
struct DecisionRow {
    id: i64,
    applies: bool,
    reason: Option<String>,
    decided_by: DbJson<PersonRef>,
    decided_at: DateTime<Utc>,
    answered_at: Option<DateTime<Utc>>,
}

/// Every decision about `rule`.
pub async fn of_rule(
    connection: &mut PgConnection,
    workspace: &str,
    rule: &str,
) -> Result<Applicability, sqlx::Error> {
    let rows: Vec<DecisionRow> = sqlx::query_as(concat!(
        "SELECT decision.id, decision.applies, decision.reason, decision.decided_at,
                CASE WHEN NOT decision.applies AND answered.at < COALESCE(later.at, 'infinity')
                     THEN answered.at END AS answered_at, ",
        person_sql!("$1", "decision.decided_by_member_id"),
        " AS decided_by
         FROM test_applicability_decisions decision
         CROSS JOIN LATERAL (
             SELECT CASE WHEN NOT decision.applies
                 THEN test_rule_answered_since($1, $2, decision.decided_at) END AS at
         ) answered
         LEFT JOIN LATERAL (
             SELECT min(next.decided_at) AS at FROM test_applicability_decisions next
             WHERE next.workspace_id = $1 AND next.rule_id = $2 AND next.id > decision.id
         ) later ON true
         WHERE decision.workspace_id = $1 AND decision.rule_id = $2
         ORDER BY decision.id DESC"
    ))
    .bind(workspace)
    .bind(rule)
    .fetch_all(connection)
    .await?;
    let decisions: Vec<Decision> = rows
        .into_iter()
        .map(|row| Decision {
            id: row.id,
            applies: row.applies,
            reason: row.reason,
            decided_by: row.decided_by.0,
            decided_at: row.decided_at,
            answered_at: row.answered_at,
        })
        .collect();
    Ok(Applicability {
        not_applicable: decisions
            .first()
            .is_some_and(|newest| !newest.applies && newest.answered_at.is_none()),
        decisions,
    })
}

/// Gaps no setting or permission closes, so a member can decide that the test does not apply. The
/// screen offers the decision for the same ones (`UNANSWERABLE_GAPS` in `applicability.ts`).
const UNANSWERABLE_GAPS: [CoverageReason; 3] = [
    CoverageReason::OutOfLicence,
    CoverageReason::NotInUse,
    CoverageReason::NotStated,
];

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DecideTestApplicability)]
pub struct Decide {
    applies: bool,
    /// Why the test does not apply. Needed unless `applies` is true.
    #[schema(min_length = 1, max_length = 2000)]
    reason: Option<String>,
}

#[utoipa::path(
    put,
    path = "/api/test-catalog/{ruleId}/applicability",
    operation_id = "decideTestApplicability",
    params(("ruleId" = String, Path, description = "Rule identifier, such as github.change-approval")),
    request_body = Decide,
    responses(
        (status = 200, description = "Saved; a test that does not apply stops counting at once, and never counts as passed", body = Applicability),
        (status = 400, description = "The reason is missing or too long", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Approval capability, origin or session binding refused", body = ApiError),
        (status = 404, description = "No such test", body = ApiError),
        (status = 409, description = "The latest result of the test passed or failed (`test_gave_answer`), so it applies; accept a failure with an exception instead. Or none of its latest results names a gap that nothing the workspace can set or grant closes (`test_can_answer`)", body = ApiError),
        (status = 500, description = "The decision could not be saved", body = ApiError)
    )
)]
pub async fn decide(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<String>, axum::extract::rejection::PathRejection>,
    payload: Result<Json<Decide>, JsonRejection>,
) -> Result<Json<Applicability>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Path(rule_id) = path.map_err(|_| errors::not_found())?;
    let rule = test_catalog::find(test_catalog::SHIPPED, &rule_id)
        .ok_or_else(errors::not_found)?
        .rule
        .id;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let reason = validation::optional_text(input.reason.as_deref(), TEXT_MAX)?;
    if !input.applies && reason.is_none() {
        return Err(errors::invalid());
    }
    let workspace = member.workspace_id.clone();
    // Two members deciding at once run one after the other.
    access::lock_workspace(&mut tx, &workspace)
        .await
        .map_err(errors::database_unavailable)?;
    let known = of_rule(&mut tx, &workspace, rule)
        .await
        .map_err(errors::database_unavailable)?;
    if input.applies == !known.not_applicable {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(known));
    }
    if !input.applies {
        let answered: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM live_connector_heads head
                 JOIN checks c ON (c.workspace_id, c.id) = (head.workspace_id, head.check_id)
                 WHERE head.workspace_id = $1 AND head.rule_id = $2
                   AND c.tombstoned_at IS NULL AND c.status IN ('passed', 'failed'))",
        )
        .bind(&workspace)
        .bind(rule)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if answered {
            return Err(errors::conflict(ErrorCode::TestGaveAnswer));
        }
        let unanswerable: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM live_connector_heads head
                 JOIN checks c ON (c.workspace_id, c.id) = (head.workspace_id, head.check_id)
                 JOIN connector_check_records record
                   ON (record.workspace_id, record.check_id) = (head.workspace_id, head.check_id)
                 WHERE head.workspace_id = $1 AND head.rule_id = $2
                   AND c.tombstoned_at IS NULL AND record.coverage_reasons && $3)",
        )
        .bind(&workspace)
        .bind(rule)
        .bind(UNANSWERABLE_GAPS.map(CoverageReason::as_str).as_slice())
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if !unanswerable {
            return Err(errors::conflict(ErrorCode::TestCanAnswer));
        }
    }
    sqlx::query(
        "INSERT INTO test_applicability_decisions
             (workspace_id, rule_id, applies, reason, decided_by_member_id)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&workspace)
    .bind(rule)
    .bind(input.applies)
    .bind(&reason)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    access::event(
        &mut tx,
        &workspace,
        &member.member_id,
        if input.applies {
            "test_applicable_again"
        } else {
            "test_not_applicable"
        },
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let saved = of_rule(&mut tx, &workspace, rule)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(saved))
}
