//! Risk closure and reopen lifecycle: closing a risk records who closed it, when, and why,
//! stops further edits/acceptances/treatment changes, and preserves every revision and history
//! entry; reopening restores the risk to active management with a recorded reason.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use open_compliance_core::invalid_field::{InField, refused_body};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection, Postgres, Transaction};
use utoipa::ToSchema;

use super::{
    FIELDS, ProgramRisk, ProgramRiskResponse, SCOPE_JOIN, revisions::current_revision,
    settle_exceptions,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, conflict, forbidden, invalid, invalid_code, not_found},
    limits,
    people::{NamesPeople, PersonRef, person_sql},
    valid_id,
    validation::{positive_id, text},
};

/// SQL expression returning the risk's current closure as JSON (`null` when open).
macro_rules! closure_sql {
    ($as_of_filter:expr) => {
        concat!(
            "CASE WHEN risk.closed_at IS NULL",
            $as_of_filter,
            " THEN 'null'::jsonb ELSE jsonb_build_object(
                'closedAt', risk.closed_at,
                'closedByMemberId', risk.closed_by_member_id,
                'closedBy', ",
            crate::people::person_sql!("risk.workspace_id", "risk.closed_by_member_id"),
            ", 'reason', risk.closed_reason
            ) END"
        )
    };
}

pub(super) use closure_sql;

/// Current closure recorded on a closed risk.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RiskClosure {
    pub closed_at: DateTime<Utc>,
    pub closed_by_member_id: String,
    pub closed_by: PersonRef,
    pub reason: String,
}

impl NamesPeople for RiskClosure {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.closed_by]
    }
}

/// Lifecycle transition recorded in a risk's immutable history.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RiskLifecycleEventKind {
    Closed,
    Reopened,
}

impl RiskLifecycleEventKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Reopened => "reopened",
        }
    }

    fn parse(raw: &str) -> Result<Self, AppError> {
        match raw {
            "closed" => Ok(Self::Closed),
            "reopened" => Ok(Self::Reopened),
            _ => Err(AppError::internal(ErrorCode::AccessUnavailable)),
        }
    }
}

/// One recorded closure or reopen event in a risk's history.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RiskLifecycleEvent {
    pub id: String,
    pub risk_revision: i32,
    pub kind: RiskLifecycleEventKind,
    pub reason: String,
    pub recorded_at: DateTime<Utc>,
    pub recorded_by_member_id: String,
    pub recorded_by: PersonRef,
}

impl NamesPeople for RiskLifecycleEvent {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.recorded_by]
    }
}

#[derive(FromRow)]
struct LifecycleEventRow {
    id: String,
    risk_revision: i32,
    kind: String,
    reason: String,
    recorded_at: DateTime<Utc>,
    recorded_by_member_id: String,
    #[sqlx(json)]
    recorded_by: PersonRef,
}

impl TryFrom<LifecycleEventRow> for RiskLifecycleEvent {
    type Error = AppError;

    fn try_from(row: LifecycleEventRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            risk_revision: row.risk_revision,
            kind: RiskLifecycleEventKind::parse(&row.kind)?,
            reason: row.reason,
            recorded_at: row.recorded_at,
            recorded_by_member_id: row.recorded_by_member_id,
            recorded_by: row.recorded_by,
        })
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CloseProgramRisk {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    #[schema(minimum = 1)]
    pub expected_revision: i32,
    /// Why the risk is being closed, up to 2,000 characters after trimming.
    pub reason: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReopenProgramRisk {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    #[schema(minimum = 1)]
    pub expected_revision: i32,
    /// Why the risk is being reopened, up to 2,000 characters after trimming.
    pub reason: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TransitionDigest<'a> {
    risk_id: i64,
    expected_revision: i32,
    kind: &'a str,
    reason: &'a str,
}

fn transition_digest(
    risk_id: i64,
    expected_revision: i32,
    kind: RiskLifecycleEventKind,
    reason: &str,
) -> Result<Vec<u8>, AppError> {
    let bytes = serde_json::to_vec(&TransitionDigest {
        risk_id,
        expected_revision,
        kind: kind.as_str(),
        reason,
    })
    .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    Ok(Sha256::digest(&bytes).to_vec())
}

fn validate_transition(
    member: &Member,
    workspace_id: &str,
    member_id: &str,
    request_id: &str,
    expected_revision: i32,
    raw_reason: &str,
) -> Result<String, AppError> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    if !valid_id(request_id) || expected_revision < 1 {
        return Err(invalid());
    }
    if raw_reason.trim().is_empty() {
        return Err(invalid_code(ErrorCode::ReasonRequired));
    }
    text(raw_reason, limits::TEXT_MAX).in_field("reason")
}

pub(super) async fn read_current_risk(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    id: i64,
) -> Result<ProgramRisk, AppError> {
    let mut risk = sqlx::query_as::<_, ProgramRisk>(sqlx::AssertSqlSafe(format!(
        "SELECT {FIELDS} FROM program_risks risk
         JOIN LATERAL (
             SELECT * FROM program_risk_snapshots
             WHERE (workspace_id, risk_id) = (risk.workspace_id, risk.id)
             ORDER BY revision DESC LIMIT 1
         ) snapshot ON TRUE
         {SCOPE_JOIN}
         WHERE risk.workspace_id = $1 AND risk.id = $2"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    settle_exceptions(
        state,
        tx,
        &member.workspace_id,
        std::slice::from_mut(&mut risk),
    )
    .await?;
    Ok(risk)
}

struct TransitionInput {
    raw_id: String,
    workspace_id: String,
    member_id: String,
    request_id: String,
    expected_revision: i32,
    raw_reason: String,
    kind: RiskLifecycleEventKind,
}

async fn apply_transition(
    state: &AppState,
    headers: HeaderMap,
    input: TransitionInput,
) -> Result<Json<ProgramRiskResponse>, AppError> {
    let TransitionInput {
        raw_id,
        workspace_id,
        member_id,
        request_id,
        expected_revision,
        raw_reason,
        kind,
    } = input;
    let (mut tx, member) = access::guard(state, &headers).await?;
    let id = positive_id(&raw_id)?;
    let reason = validate_transition(
        &member,
        &workspace_id,
        &member_id,
        &request_id,
        expected_revision,
        &raw_reason,
    )?;
    let digest = transition_digest(id, expected_revision, kind, &reason)?;

    let is_closed = sqlx::query_scalar::<_, bool>(
        "SELECT closed_at IS NOT NULL FROM program_risks
         WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let replay = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT request_digest FROM program_risk_lifecycle_events
         WHERE workspace_id = $1 AND recorded_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    if let Some(saved_digest) = replay {
        if saved_digest.as_slice() != digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let risk = read_current_risk(state, &mut tx, &member, id).await?;
        open_compliance_core::route_guard::record_writes::finish(&mut tx, &risk.id, risk.revision)
            .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(ProgramRiskResponse {
            access: member,
            risk,
        }));
    }

    match (kind, is_closed) {
        (RiskLifecycleEventKind::Closed, true) => {
            return Err(conflict(ErrorCode::RiskAlreadyClosed));
        }
        (RiskLifecycleEventKind::Reopened, false) => {
            return Err(conflict(ErrorCode::RiskNotClosed));
        }
        _ => {}
    }

    let current = current_revision(&mut tx, &member, id).await?;
    if current != expected_revision {
        return Err(conflict(ErrorCode::RevisionChanged));
    }

    match kind {
        RiskLifecycleEventKind::Closed => {
            sqlx::query(
                "UPDATE program_risks
                 SET closed_at = statement_timestamp(),
                     closed_by_member_id = $3,
                     closed_reason = $4
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .bind(&member.member_id)
            .bind(&reason)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
        }
        RiskLifecycleEventKind::Reopened => {
            sqlx::query(
                "UPDATE program_risks
                 SET closed_at = NULL,
                     closed_by_member_id = NULL,
                     closed_reason = NULL
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
        }
    }

    let lifecycle_event_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_risk_lifecycle_events
             (workspace_id, risk_id, risk_revision, kind, reason, recorded_by_member_id, request_id, request_digest)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(current)
    .bind(kind.as_str())
    .bind(&reason)
    .bind(&member.member_id)
    .bind(&request_id)
    .bind(&digest)
    .fetch_one(&mut *tx)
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

    let activity_kind = match kind {
        RiskLifecycleEventKind::Closed => "risk_closed",
        RiskLifecycleEventKind::Reopened => "risk_reopened",
    };
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, risk_id, risk_lifecycle_event_id)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(activity_kind)
    .bind(id)
    .bind(lifecycle_event_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let risk = read_current_risk(state, &mut tx, &member, id).await?;
    open_compliance_core::route_guard::record_writes::finish(&mut tx, &risk.id, risk.revision)
        .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ProgramRiskResponse {
        access: member,
        risk,
    }))
}

#[utoipa::path(
    post, path = "/api/program/risks/{id}/close", operation_id = "closeProgramRisk",
    params(("id" = String, Path, description = "Risk ID")),
    request_body = CloseProgramRisk,
    responses(
        (status = 200, description = "Risk closed with reason; history is preserved and further edits are refused until reopened", body = ProgramRiskResponse),
        (status = 400, description = "Invalid fields or empty closure reason (reason_required)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role or session binding refused", body = ApiError),
        (status = 404, description = "Risk unavailable in this scope", body = ApiError),
        (status = 409, description = "risk_already_closed, revision_changed or request_id_reused", body = ApiError),
        (status = 500, description = "The risk could not be closed", body = ApiError)
    )
)]
pub async fn close(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CloseProgramRisk>, JsonRejection>,
) -> Result<Json<ProgramRiskResponse>, AppError> {
    let Json(input) = payload.map_err(refused_body)?;
    apply_transition(
        &state,
        headers,
        TransitionInput {
            raw_id: id,
            workspace_id: input.workspace_id,
            member_id: input.member_id,
            request_id: input.request_id,
            expected_revision: input.expected_revision,
            raw_reason: input.reason,
            kind: RiskLifecycleEventKind::Closed,
        },
    )
    .await
}

#[utoipa::path(
    post, path = "/api/program/risks/{id}/reopen", operation_id = "reopenProgramRisk",
    params(("id" = String, Path, description = "Risk ID")),
    request_body = ReopenProgramRisk,
    responses(
        (status = 200, description = "Closed risk reopened with reason", body = ProgramRiskResponse),
        (status = 400, description = "Invalid fields or empty reopen reason (reason_required)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role or session binding refused", body = ApiError),
        (status = 404, description = "Risk unavailable in this scope", body = ApiError),
        (status = 409, description = "risk_not_closed, revision_changed or request_id_reused", body = ApiError),
        (status = 500, description = "The risk could not be reopened", body = ApiError)
    )
)]
pub async fn reopen(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ReopenProgramRisk>, JsonRejection>,
) -> Result<Json<ProgramRiskResponse>, AppError> {
    let Json(input) = payload.map_err(refused_body)?;
    apply_transition(
        &state,
        headers,
        TransitionInput {
            raw_id: id,
            workspace_id: input.workspace_id,
            member_id: input.member_id,
            request_id: input.request_id,
            expected_revision: input.expected_revision,
            raw_reason: input.reason,
            kind: RiskLifecycleEventKind::Reopened,
        },
    )
    .await
}

/// Returns whether the locked or readable risk is currently closed.
pub(super) async fn is_risk_closed(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<bool, AppError> {
    sqlx::query_scalar::<_, bool>(
        "SELECT closed_at IS NOT NULL FROM program_risks
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

/// Refuses a mutation with `409 risk_closed` when the risk is currently closed.
pub(super) async fn require_open_risk(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<(), AppError> {
    if is_risk_closed(connection, member, id).await? {
        return Err(conflict(ErrorCode::RiskClosed));
    }
    Ok(())
}

/// Lifecycle events (close / reopen) recorded on the revisions in the requested history window,
/// newest first.
pub(super) async fn list_lifecycle_events(
    connection: &mut PgConnection,
    workspace_id: &str,
    risk_id: i64,
    min_revision: Option<i32>,
    before_revision: Option<i32>,
) -> Result<Vec<RiskLifecycleEvent>, AppError> {
    let rows = sqlx::query_as::<_, LifecycleEventRow>(concat!(
        "SELECT e.id::text AS id, e.risk_revision, e.kind, e.reason,
                e.recorded_at, e.recorded_by_member_id, ",
        person_sql!("e.workspace_id", "e.recorded_by_member_id"),
        " AS recorded_by
         FROM program_risk_lifecycle_events e
         WHERE e.workspace_id = $1 AND e.risk_id = $2
           AND ($3::integer IS NULL OR e.risk_revision >= $3)
           AND ($4::integer IS NULL OR e.risk_revision < $4)
         ORDER BY e.id DESC"
    ))
    .bind(workspace_id)
    .bind(risk_id)
    .bind(min_revision)
    .bind(before_revision)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    rows.into_iter().map(RiskLifecycleEvent::try_from).collect()
}
