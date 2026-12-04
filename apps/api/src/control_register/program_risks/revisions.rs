use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    CreateProgramRisk, FIELDS, ProgramRisk, ProgramRiskResponse, RiskLevel, RiskTreatment,
    SCOPE_JOIN, require_active_scope, settle_exceptions,
};
use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    api_error,
    control_register::{ControlQuery, PAGE_SIZE, invalid, not_found, positive_id},
};

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ReviseProgramRisk {
    expected_revision: i32,
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    /// Up to 160 characters after trimming.
    title: String,
    /// Up to 2,000 characters after trimming.
    risk_statement: String,
    owner_member_id: String,
    /// Up to 30 program scope entry IDs.
    #[serde(default)]
    #[schema(max_items = 30)]
    scope_entry_ids: Vec<String>,
    likelihood: Option<RiskLevel>,
    impact: Option<RiskLevel>,
    treatment: Option<RiskTreatment>,
}

impl From<ReviseProgramRisk> for CreateProgramRisk {
    fn from(revision: ReviseProgramRisk) -> Self {
        Self {
            workspace_id: revision.workspace_id,
            member_id: revision.member_id,
            request_id: revision.request_id,
            title: revision.title,
            risk_statement: revision.risk_statement,
            owner_member_id: revision.owner_member_id,
            scope_entry_ids: revision.scope_entry_ids,
            likelihood: revision.likelihood,
            impact: revision.impact,
            treatment: revision.treatment,
        }
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProgramRiskRevisionPage {
    access: Member,
    revisions: Vec<ProgramRisk>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[utoipa::path(
    get, path = "/api/program/risks/{id}/revisions", operation_id = "listProgramRiskRevisions",
    params(
        ("id" = String, Path, description = "Risk ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding history page")
    ),
    responses(
        (status = 200, description = "Up to 30 immutable risk revisions, newest first", body = ProgramRiskRevisionPage),
        (status = 400, description = "Invalid risk ID or revision cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Risk unavailable in this scope", body = ApiError),
        (status = 500, description = "Risk revisions could not be read", body = ApiError)
    )
)]
pub(crate) async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<ProgramRiskRevisionPage>, ApiFailure> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query
        .before
        .as_deref()
        .map(|value| i32::try_from(positive_id(value)?).map_err(|_| invalid()))
        .transpose()?;
    require_risk(&mut tx, &member, id, false).await?;
    let mut revisions = sqlx::query_as::<_, ProgramRisk>(&format!(
        "SELECT {FIELDS} FROM program_risks risk
         JOIN LATERAL (
             SELECT * FROM program_risk_snapshots
             WHERE (workspace_id,risk_id)=(risk.workspace_id,risk.id)
               AND ($3::integer IS NULL OR revision < $3)
             ORDER BY revision DESC LIMIT $4
         ) snapshot ON TRUE
         {SCOPE_JOIN}
         WHERE risk.workspace_id=$1 AND risk.id=$2
         ORDER BY snapshot.revision DESC",
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    let next_before = if revisions.len() > PAGE_SIZE {
        revisions.truncate(PAGE_SIZE);
        revisions.last().map(|risk| risk.revision.to_string())
    } else {
        None
    };
    settle_exceptions(&state, &mut tx, &member.workspace_id, &mut revisions).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(ProgramRiskRevisionPage {
        access: member,
        revisions,
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/program/risks/{id}/revisions", operation_id = "appendProgramRiskRevision",
    params(("id" = String, Path, description = "Risk ID")), request_body = ReviseProgramRisk,
    responses(
        (status = 200, description = "Original saved revision for the exact request", body = ProgramRiskResponse),
        (status = 201, description = "New risk reassessment recorded", body = ProgramRiskResponse),
        (status = 400, description = "Invalid revision, risk fields or identifiers", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Risk, scope entry or owner unavailable in this scope", body = ApiError),
        (status = 409, description = "Expected revision is stale or request ID belongs to a different reassessment", body = ApiError),
        (status = 500, description = "Risk revision could not be recorded", body = ApiError)
    )
)]
pub(crate) async fn append(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ReviseProgramRisk>, JsonRejection>,
) -> Result<(StatusCode, Json<ProgramRiskResponse>), ApiFailure> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(request) = payload.map_err(|_| invalid())?;
    let expected_revision = request.expected_revision;
    let mut input = CreateProgramRisk::from(request);
    let scope_ids = input.normalize(&member)?;
    if expected_revision < 1 {
        return Err(invalid());
    }
    require_risk(&mut tx, &member, id, false).await?;
    let (saved, eligibility) = match by_request(&mut tx, &member, id, &input.request_id).await? {
        Some(saved) => (Some(saved), Ok(())),
        None => {
            // Revoking the original owner also updates the risk through its foreign key.
            let eligibility =
                match require_active_scope(&mut tx, &member, &input.owner_member_id, &scope_ids)
                    .await
                {
                    Err(error) if error.0 != StatusCode::NOT_FOUND => return Err(error),
                    result => result,
                };
            require_risk(&mut tx, &member, id, true).await?;
            let saved = by_request(&mut tx, &member, id, &input.request_id).await?;
            (saved, eligibility)
        }
    };
    let (status, mut risk) = if let Some(saved) = saved {
        if saved.revision - 1 != expected_revision || !saved.matches(&input, &scope_ids) {
            return Err(api_error(StatusCode::CONFLICT, "request_id_reused"));
        }
        (StatusCode::OK, saved)
    } else {
        let current = current_revision(&mut tx, &member, id).await?;
        if current != expected_revision {
            return Err(api_error(StatusCode::CONFLICT, "revision_changed"));
        }
        let revision = current
            .checked_add(1)
            .ok_or_else(|| api_error(StatusCode::CONFLICT, "revision_limit_reached"))?;
        eligibility?;
        sqlx::query(
            "INSERT INTO program_risk_revisions (workspace_id,risk_id,revision,title,risk_statement,
                 owner_member_id,active_owner_member_id,likelihood,impact,treatment_strategy,treatment_rationale,
                 revised_by_member_id,request_id)
             VALUES ($1,$2,$3,$4,$5,$6,$6,$7,$8,$9,$10,$11,$12)",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(revision)
        .bind(&input.title)
        .bind(&input.risk_statement)
        .bind(&input.owner_member_id)
        .bind(input.likelihood)
        .bind(input.impact)
        .bind(input.treatment.as_ref().map(|plan| plan.strategy))
        .bind(input.treatment.as_ref().map(|plan| plan.rationale.as_str()))
        .bind(&member.member_id)
        .bind(&input.request_id)
        .execute(&mut *tx)
        .await
        .map_err(access::unavailable)?;
        sqlx::query(
            "INSERT INTO program_risk_revision_scope_entries (workspace_id,risk_id,revision,scope_entry_id)
             SELECT $1,$2,$3,entry_id FROM unnest($4::bigint[]) entry_id",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(revision)
        .bind(&scope_ids)
        .execute(&mut *tx)
        .await
        .map_err(access::unavailable)?;
        let saved = by_request(&mut tx, &member, id, &input.request_id)
            .await?
            .ok_or_else(|| access::unavailable(sqlx::Error::RowNotFound))?;
        (StatusCode::CREATED, saved)
    };
    settle_exceptions(
        &state,
        &mut tx,
        &member.workspace_id,
        std::slice::from_mut(&mut risk),
    )
    .await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok((
        status,
        Json(ProgramRiskResponse {
            access: member,
            risk,
        }),
    ))
}

pub(super) async fn current_revision(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<i32, ApiFailure> {
    sqlx::query_scalar(
        "SELECT COALESCE(max(revision),1) FROM program_risk_revisions WHERE workspace_id=$1 AND risk_id=$2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_one(connection)
    .await
    .map_err(access::unavailable)
}

pub(super) async fn require_risk(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    lock: bool,
) -> Result<(), ApiFailure> {
    let lock = if lock { "FOR UPDATE" } else { "" };
    sqlx::query_scalar::<_, bool>(&format!(
        "SELECT true FROM program_risks WHERE workspace_id=$1 AND id=$2 {lock}"
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)?
    .ok_or_else(not_found)?;
    Ok(())
}

async fn by_request(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    request_id: &str,
) -> Result<Option<ProgramRisk>, ApiFailure> {
    sqlx::query_as(&format!(
        "SELECT {FIELDS} FROM program_risks risk
         JOIN program_risk_revisions snapshot ON (snapshot.workspace_id,snapshot.risk_id)=(risk.workspace_id,risk.id)
         {SCOPE_JOIN} WHERE risk.workspace_id=$1 AND risk.id=$2
          AND snapshot.revised_by_member_id=$3 AND snapshot.request_id=$4"
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)
}
