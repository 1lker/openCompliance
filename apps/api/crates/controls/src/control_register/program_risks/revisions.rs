use std::collections::{BTreeSet, HashMap};

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    CreateProgramRisk, FIELDS, ProgramRisk, ProgramRiskResponse, RiskLevel, RiskTreatment,
    RiskTreatmentStrategy, SCOPE_JOIN, require_active_scope, settle_exceptions,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, RiskReadScope, Role},
    control_register::{ControlQuery, PAGE_SIZE, invalid, not_found, positive_id},
    errors, valid_id,
};

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviseProgramRisk {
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
    #[serde(default)]
    residual_likelihood: Option<RiskLevel>,
    #[serde(default)]
    residual_impact: Option<RiskLevel>,
    treatment: Option<RiskTreatment>,
    #[serde(default)]
    #[schema(max_items = 93)]
    annex_a_codes: Vec<String>,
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
            residual_likelihood: revision.residual_likelihood,
            residual_impact: revision.residual_impact,
            treatment: revision.treatment,
            annex_a_codes: revision.annex_a_codes,
        }
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProgramRiskRevisionPage {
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
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<ProgramRiskRevisionPage>, AppError> {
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
    .map_err(errors::database_unavailable)?;
    let next_before = if revisions.len() > PAGE_SIZE {
        revisions.truncate(PAGE_SIZE);
        revisions.last().map(|risk| risk.revision.to_string())
    } else {
        None
    };
    settle_exceptions(&state, &mut tx, &member.workspace_id, &mut revisions).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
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
pub async fn append(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ReviseProgramRisk>, JsonRejection>,
) -> Result<(StatusCode, Json<ProgramRiskResponse>), AppError> {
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
                    Err(error) if !error.is_not_found() => return Err(error),
                    result => result,
                };
            require_risk(&mut tx, &member, id, true).await?;
            let saved = by_request(&mut tx, &member, id, &input.request_id).await?;
            (saved, eligibility)
        }
    };
    let (status, mut risk) = if let Some(saved) = saved {
        if saved.revision - 1 != expected_revision || !saved.matches(&input, &scope_ids) {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        (StatusCode::OK, saved)
    } else {
        let current = current_revision(&mut tx, &member, id).await?;
        if current != expected_revision {
            return Err(errors::conflict(ErrorCode::RevisionChanged));
        }
        let revision = current
            .checked_add(1)
            .ok_or_else(|| errors::conflict(ErrorCode::RevisionLimitReached))?;
        eligibility?;
        sqlx::query(
            "INSERT INTO program_risk_revisions (workspace_id,risk_id,revision,title,risk_statement,
                 owner_member_id,active_owner_member_id,likelihood,impact,residual_likelihood,residual_impact,
                 treatment_strategy,treatment_rationale,annex_a_codes,revised_by_member_id,request_id)
             VALUES ($1,$2,$3,$4,$5,$6,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(revision)
        .bind(&input.title)
        .bind(&input.risk_statement)
        .bind(&input.owner_member_id)
        .bind(input.likelihood)
        .bind(input.impact)
        .bind(input.residual_likelihood)
        .bind(input.residual_impact)
        .bind(input.treatment.as_ref().map(|plan| plan.strategy))
        .bind(input.treatment.as_ref().map(|plan| plan.rationale.as_str()))
        .bind(&input.annex_a_codes)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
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
        .map_err(errors::database_input)?;
        let saved = by_request(&mut tx, &member, id, &input.request_id)
            .await?
            .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
        (StatusCode::CREATED, saved)
    };
    settle_exceptions(
        &state,
        &mut tx,
        &member.workspace_id,
        std::slice::from_mut(&mut risk),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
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
) -> Result<i32, AppError> {
    sqlx::query_scalar(
        "SELECT COALESCE(max(revision),1) FROM program_risk_revisions WHERE workspace_id=$1 AND risk_id=$2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

pub(super) async fn require_risk(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    lock: bool,
) -> Result<(), AppError> {
    let lock = if lock { "FOR UPDATE" } else { "" };
    sqlx::query_scalar::<_, bool>(&format!(
        "SELECT true FROM program_risks WHERE workspace_id=$1 AND id=$2 {lock}"
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    Ok(())
}

pub(super) async fn require_readable_risk(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<(), AppError> {
    let (owner_scope, include_acceptances) = match member.risk_read_scope()? {
        RiskReadScope::Workspace => (None, false),
        RiskReadScope::OwnedOrAcceptance(owner) => (Some(owner), true),
        RiskReadScope::Owned(owner) => (Some(owner), false),
    };
    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM program_risks risk
         JOIN LATERAL (
             SELECT owner_member_id FROM program_risk_snapshots
             WHERE (workspace_id, risk_id) = (risk.workspace_id, risk.id)
             ORDER BY revision DESC LIMIT 1
         ) snapshot ON TRUE
         WHERE risk.workspace_id = $1 AND risk.id = $2
           AND (
               $3::text IS NULL
               OR snapshot.owner_member_id = $3
               OR ($4 AND EXISTS (
                   SELECT 1 FROM program_risk_acceptances acceptance
                   WHERE (acceptance.workspace_id, acceptance.risk_id)
                       = (risk.workspace_id, risk.id)
               ))
           )",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(owner_scope)
    .bind(include_acceptances)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    Ok(())
}

async fn by_request(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    request_id: &str,
) -> Result<Option<ProgramRisk>, AppError> {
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
    .map_err(errors::database_unavailable)
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BulkReassignRiskOwner {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    /// 1 to 30 distinct risk IDs.
    #[schema(min_items = 1, max_items = 30)]
    risk_ids: Vec<String>,
    /// An active operator in the same workspace.
    owner_member_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReassignedRisk {
    id: String,
    revision: i32,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RiskOwnerSkipReason {
    Unchanged,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SkippedRiskOwner {
    id: String,
    reason: RiskOwnerSkipReason,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BulkRiskOwnerOutcome {
    access: Member,
    updated: Vec<ReassignedRisk>,
    skipped: Vec<SkippedRiskOwner>,
}

#[derive(FromRow)]
struct CurrentRiskSnapshot {
    revision: i32,
    title: String,
    risk_statement: String,
    owner_member_id: String,
    likelihood: Option<RiskLevel>,
    impact: Option<RiskLevel>,
    residual_likelihood: Option<RiskLevel>,
    residual_impact: Option<RiskLevel>,
    treatment_strategy: Option<RiskTreatmentStrategy>,
    treatment_rationale: Option<String>,
    annex_a_codes: Vec<String>,
}

fn batch_risk_ids(raw: &[String]) -> Result<Vec<i64>, AppError> {
    if raw.is_empty() || raw.len() > PAGE_SIZE {
        return Err(invalid());
    }
    let ids = raw
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, AppError>>()?;
    if ids.iter().copied().collect::<BTreeSet<_>>().len() != ids.len() {
        return Err(invalid());
    }
    Ok(ids)
}

async fn current_snapshot(
    connection: &mut PgConnection,
    member: &Member,
    risk_id: i64,
) -> Result<CurrentRiskSnapshot, AppError> {
    sqlx::query_as(
        "SELECT revision, title, risk_statement, owner_member_id, likelihood, impact,
                residual_likelihood, residual_impact, treatment_strategy, treatment_rationale,
                annex_a_codes
         FROM program_risk_snapshots
         WHERE workspace_id = $1 AND risk_id = $2
         ORDER BY revision DESC
         LIMIT 1",
    )
    .bind(&member.workspace_id)
    .bind(risk_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

#[utoipa::path(
    post, path = "/api/program/risks/reassign-owner", operation_id = "reassignRiskOwners",
    request_body = BulkReassignRiskOwner,
    responses(
        (status = 200, description = "Original answer for an exact retry", body = BulkRiskOwnerOutcome),
        (status = 201, description = "Each risk with a different owner moved to the new owner as a new revision; risks already owned by that member are listed as skipped", body = BulkRiskOwnerOutcome),
        (status = 400, description = "Invalid owner, request ID or risk list", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "A risk or the requested owner is unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID reused or a risk reached the revision limit", body = ApiError),
        (status = 500, description = "The reassignment could not be recorded", body = ApiError)
    )
)]
pub async fn bulk_reassign_owner(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<BulkReassignRiskOwner>, JsonRejection>,
) -> Result<(StatusCode, Json<BulkRiskOwnerOutcome>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    if input.workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if input.member_id != member.member_id {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    if !valid_id(&input.request_id) || !valid_id(&input.owner_member_id) {
        return Err(invalid());
    }
    let risk_ids = batch_risk_ids(&input.risk_ids)?;
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(
             jsonb_build_array('risk-owner-batch'::text, $1::text, $2::text, $3::text)::text, 0))",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let prefix = format!("{}:risk:", input.request_id);
    let recorded: Vec<(i64, i32, String)> = sqlx::query_as(
        "SELECT risk_id, revision, owner_member_id
         FROM program_risk_revisions
         WHERE workspace_id = $1 AND revised_by_member_id = $2
           AND left(request_id, length($3)) = $3
         ORDER BY risk_id",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&prefix)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let sorted_ids: BTreeSet<i64> = risk_ids.iter().copied().collect();
    if !recorded.is_empty() {
        let mut by_risk: HashMap<i64, i32> = HashMap::with_capacity(recorded.len());
        for (rid, rev, owner) in recorded {
            if !sorted_ids.contains(&rid) || owner != input.owner_member_id {
                return Err(errors::conflict(ErrorCode::RequestIdReused));
            }
            by_risk.insert(rid, rev);
        }
        let mut updated = Vec::new();
        let mut skipped = Vec::new();
        for &risk_id in &risk_ids {
            if let Some(&revision) = by_risk.get(&risk_id) {
                updated.push(ReassignedRisk {
                    id: risk_id.to_string(),
                    revision,
                });
            } else {
                let head = current_snapshot(&mut tx, &member, risk_id).await?;
                if head.owner_member_id != input.owner_member_id {
                    return Err(errors::conflict(ErrorCode::RequestIdReused));
                }
                skipped.push(SkippedRiskOwner {
                    id: risk_id.to_string(),
                    reason: RiskOwnerSkipReason::Unchanged,
                });
            }
        }
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(BulkRiskOwnerOutcome {
                access: member,
                updated,
                skipped,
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
    for &risk_id in &sorted_ids {
        require_risk(&mut tx, &member, risk_id, true).await?;
    }

    let mut updated = Vec::new();
    let mut skipped = Vec::new();
    for risk_id in risk_ids {
        let head = current_snapshot(&mut tx, &member, risk_id).await?;
        if head.owner_member_id == input.owner_member_id {
            skipped.push(SkippedRiskOwner {
                id: risk_id.to_string(),
                reason: RiskOwnerSkipReason::Unchanged,
            });
            continue;
        }
        let next_rev = head
            .revision
            .checked_add(1)
            .ok_or_else(|| errors::conflict(ErrorCode::RevisionLimitReached))?;
        let per_risk_req_id = format!("{}:risk:{risk_id}", input.request_id);
        sqlx::query(
            "INSERT INTO program_risk_revisions (workspace_id,risk_id,revision,title,risk_statement,
                 owner_member_id,active_owner_member_id,likelihood,impact,residual_likelihood,residual_impact,
                 treatment_strategy,treatment_rationale,annex_a_codes,revised_by_member_id,request_id)
             VALUES ($1,$2,$3,$4,$5,$6,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)",
        )
        .bind(&member.workspace_id)
        .bind(risk_id)
        .bind(next_rev)
        .bind(&head.title)
        .bind(&head.risk_statement)
        .bind(&input.owner_member_id)
        .bind(head.likelihood)
        .bind(head.impact)
        .bind(head.residual_likelihood)
        .bind(head.residual_impact)
        .bind(head.treatment_strategy)
        .bind(head.treatment_rationale.as_deref())
        .bind(&head.annex_a_codes)
        .bind(&member.member_id)
        .bind(&per_risk_req_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        sqlx::query(
            "INSERT INTO program_risk_revision_scope_entries (workspace_id,risk_id,revision,scope_entry_id)
             SELECT workspace_id, risk_id, $4, scope_entry_id FROM (
                 SELECT workspace_id, risk_id, scope_entry_id FROM program_risk_scope_entries
                 WHERE workspace_id = $1 AND risk_id = $2 AND $3 = 1
                 UNION ALL
                 SELECT workspace_id, risk_id, scope_entry_id FROM program_risk_revision_scope_entries
                 WHERE workspace_id = $1 AND risk_id = $2 AND revision = $3
             ) existing",
        )
        .bind(&member.workspace_id)
        .bind(risk_id)
        .bind(head.revision)
        .bind(next_rev)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        updated.push(ReassignedRisk {
            id: risk_id.to_string(),
            revision: next_rev,
        });
    }

    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(BulkRiskOwnerOutcome {
            access: member,
            updated,
            skipped,
        }),
    ))
}
