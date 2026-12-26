use std::collections::BTreeSet;

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::NaiveDate;
use open_compliance_core::invalid_field::refused_body;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    CreateProgramRisk, FIELDS, ProgramRisk, ProgramRiskResponse, RiskLevel, RiskTreatment,
    RiskTreatmentStrategy, SCOPE_JOIN, asset_links, closure, require_active_scope, reviews,
    settle_exceptions,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, RiskReadScope, Role},
    control_register::{
        ControlQuery, PAGE_SIZE,
        handover::{self, HandedOver},
        invalid, not_found, positive_id,
        reviews::stated,
        revisions::{
            OwnerBatchResult, batch_ids, owner_batch_digest, record_owner_batch, replay_owner_batch,
        },
    },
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
    #[schema(max_length = 160)]
    title: String,
    /// Up to 2,000 characters after trimming.
    #[schema(max_length = 2000)]
    risk_statement: String,
    /// Omit to preserve the previous scenarios, send [] to remove them.
    #[schema(max_items = 10)]
    scenarios: Option<Vec<super::RiskScenario>>,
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
    /// Inherent likelihood from 1 to 5; see `CreateProgramRisk.likelihoodScore`.
    #[serde(default)]
    #[schema(minimum = 1, maximum = 5)]
    likelihood_score: Option<i16>,
    /// Inherent impact from 1 to 5.
    #[serde(default)]
    #[schema(minimum = 1, maximum = 5)]
    impact_score: Option<i16>,
    /// Residual likelihood from 1 to 5.
    #[serde(default)]
    #[schema(minimum = 1, maximum = 5)]
    residual_likelihood_score: Option<i16>,
    /// Residual impact from 1 to 5.
    #[serde(default)]
    #[schema(minimum = 1, maximum = 5)]
    residual_impact_score: Option<i16>,
    treatment: Option<RiskTreatment>,
    #[serde(default)]
    #[schema(max_items = 93)]
    annex_a_codes: Vec<String>,
    /// UTC date after today on which the risk is reviewed next, or null for no planned review. A
    /// reassessment that sends the key counts as a review; leaving it out keeps the date.
    #[serde(default, deserialize_with = "stated")]
    #[schema(value_type = Option<NaiveDate>)]
    next_review_on: Option<Option<NaiveDate>>,
    /// The risk's `review.nextReviewOn` as it was read, null for none. A review recorded since can move the date without
    /// a new revision; a reassessment that would then replace it is refused with `revision_changed`.
    #[serde(default, deserialize_with = "stated")]
    #[schema(value_type = Option<NaiveDate>)]
    expected_next_review_on: Option<Option<NaiveDate>>,
}

impl From<ReviseProgramRisk> for CreateProgramRisk {
    fn from(revision: ReviseProgramRisk) -> Self {
        Self {
            workspace_id: revision.workspace_id,
            member_id: revision.member_id,
            request_id: revision.request_id,
            title: revision.title,
            risk_statement: revision.risk_statement,
            scenarios: revision.scenarios.unwrap_or_default(),
            owner_member_id: revision.owner_member_id,
            scope_entry_ids: revision.scope_entry_ids,
            likelihood: revision.likelihood,
            impact: revision.impact,
            residual_likelihood: revision.residual_likelihood,
            residual_impact: revision.residual_impact,
            likelihood_score: revision.likelihood_score,
            impact_score: revision.impact_score,
            residual_likelihood_score: revision.residual_likelihood_score,
            residual_impact_score: revision.residual_impact_score,
            treatment: revision.treatment,
            annex_a_codes: revision.annex_a_codes,
            next_review_on: revision.next_review_on,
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
    /// Close and reopen lifecycle transitions recorded on the revisions in this page, newest first.
    lifecycle_events: Vec<closure::RiskLifecycleEvent>,
    /// Why the risk was handed to its new owner, for each revision in this page a member handover
    /// wrote, newest first.
    handovers: Vec<RiskRevisionHandover>,
    /// Reviews and changes of the review date recorded on the revisions in this page, newest first.
    reviews: Vec<reviews::RiskReviewRecord>,
    /// Assets linked and unlinked between the oldest revision in this page and the page before it, newest first.
    asset_links: Vec<asset_links::RiskAssetLinkEvent>,
}

/// The reason a member handover gave for the owner change a risk revision records.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RiskRevisionHandover {
    /// The revision the handover wrote.
    revision: i32,
    /// The reason the administrator gave when handing the risk over.
    reason: String,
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
    let mut revisions = sqlx::query_as::<_, ProgramRisk>(sqlx::AssertSqlSafe(format!(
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
    )))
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
    let min_revision = if next_before.is_some() {
        revisions.last().map(|risk| risk.revision)
    } else {
        None
    };
    let lifecycle_events =
        closure::list_lifecycle_events(&mut tx, &member.workspace_id, id, min_revision, before)
            .await?;
    let reviews = reviews::list(&mut tx, &member.workspace_id, id, min_revision, before).await?;
    let asset_links =
        asset_links::list(&mut tx, &member.workspace_id, id, min_revision, before).await?;
    let numbers: Vec<i32> = revisions.iter().map(|risk| risk.revision).collect();
    let handovers = handover::revision_notes(
        &mut tx,
        &member.workspace_id,
        HandedOver::Risk,
        id,
        &numbers,
    )
    .await?
    .into_iter()
    .rev()
    .map(|(revision, note)| RiskRevisionHandover {
        revision,
        reason: note.reason,
    })
    .collect();
    settle_exceptions(&state, &mut tx, &member.workspace_id, &mut revisions).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ProgramRiskRevisionPage {
        access: member,
        revisions,
        next_before,
        lifecycle_events,
        handovers,
        reviews,
        asset_links,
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
        (status = 409, description = "Expected revision or review date is stale, or request ID belongs to a different reassessment", body = ApiError),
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
    let Json(request) = payload.map_err(refused_body)?;
    let expected_revision = request.expected_revision;
    let expected_next_review_on = request.expected_next_review_on;
    let preserve_scenarios = request.scenarios.is_none();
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
    if preserve_scenarios {
        let previous = sqlx::query_scalar::<_, sqlx::types::Json<Vec<super::RiskScenario>>>(
            "SELECT scenarios FROM program_risk_snapshots
             WHERE workspace_id=$1 AND risk_id=$2 AND revision=$3",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(expected_revision)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if let Some(previous) = previous {
            input.scenarios = previous.0;
        }
    }
    let (status, mut risk) = if let Some(saved) = saved {
        let reviewed = reviews::by_request(&mut tx, &member, id, &input.request_id)
            .await?
            .map(|entry| entry.next_review_on);
        if saved.revision - 1 != expected_revision
            || !saved.matches(&input, &scope_ids)
            || reviewed != input.next_review_on
        {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        (StatusCode::OK, saved)
    } else {
        closure::require_open_risk(&mut tx, &member, id).await?;
        let current = current_revision(&mut tx, &member, id).await?;
        if current != expected_revision {
            return Err(errors::conflict(ErrorCode::RevisionChanged));
        }
        if let (Some(read), Some(_)) = (expected_next_review_on, input.next_review_on)
            && read != reviews::scheduled(&mut tx, &member, id).await?
        {
            return Err(errors::conflict(ErrorCode::RevisionChanged));
        }
        let revision = current
            .checked_add(1)
            .ok_or_else(|| errors::conflict(ErrorCode::RevisionLimitReached))?;
        eligibility?;
        let fields = RiskRevisionFields {
            title: &input.title,
            risk_statement: &input.risk_statement,
            scenarios: &input.scenarios,
            owner_member_id: &input.owner_member_id,
            likelihood: input.likelihood,
            impact: input.impact,
            residual_likelihood: input.residual_likelihood,
            residual_impact: input.residual_impact,
            scores: [
                input.likelihood_score,
                input.impact_score,
                input.residual_likelihood_score,
                input.residual_impact_score,
            ],
            treatment_strategy: input.treatment.as_ref().map(|plan| plan.strategy),
            treatment_rationale: input.treatment.as_ref().map(|plan| plan.rationale.as_str()),
            annex_a_codes: &input.annex_a_codes,
        };
        insert_revision(
            &mut tx,
            &member,
            (id, revision),
            &fields,
            &scope_ids,
            &input.request_id,
        )
        .await?;
        if let Some(next_review_on) = input.next_review_on {
            reviews::require_future(&mut tx, next_review_on).await?;
            let entry = reviews::Entry {
                risk_revision: revision,
                kind: reviews::RiskReviewKind::Reviewed,
                note: None,
                next_review_on,
            };
            reviews::insert(&mut tx, &member, id, &input.request_id, &entry).await?;
        }
        // A risk adopted from the starter library stops being a draft at its first reassessment.
        sqlx::query(
            "UPDATE starter_risk_adoption_entries SET reassessed_revision = $3
             WHERE workspace_id = $1 AND risk_id = $2 AND reassessed_revision IS NULL",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(revision)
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
    open_compliance_core::route_guard::record_writes::finish(&mut tx, &risk.id, risk.revision)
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

/// The assessed fields of one risk revision.
struct RiskRevisionFields<'a> {
    title: &'a str,
    risk_statement: &'a str,
    scenarios: &'a [super::RiskScenario],
    owner_member_id: &'a str,
    likelihood: Option<RiskLevel>,
    impact: Option<RiskLevel>,
    residual_likelihood: Option<RiskLevel>,
    residual_impact: Option<RiskLevel>,
    /// Likelihood, impact, residual likelihood and residual impact scores, in that order.
    scores: [Option<i16>; 4],
    treatment_strategy: Option<RiskTreatmentStrategy>,
    treatment_rationale: Option<&'a str>,
    annex_a_codes: &'a [String],
}

/// Records a revision of a risk the caller has locked, with its scope entries, and the Activity
/// entry naming the risk.
async fn insert_revision(
    connection: &mut PgConnection,
    member: &Member,
    (risk_id, revision): (i64, i32),
    fields: &RiskRevisionFields<'_>,
    scope_ids: &[i64],
    request_id: &str,
) -> Result<(), AppError> {
    let previous_owner: Option<String> = sqlx::query_scalar(
        "SELECT owner_member_id FROM program_risk_snapshots
         WHERE workspace_id = $1 AND risk_id = $2 ORDER BY revision DESC LIMIT 1",
    )
    .bind(&member.workspace_id)
    .bind(risk_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    sqlx::query(
        "INSERT INTO program_risk_revisions (workspace_id,risk_id,revision,title,risk_statement,
             owner_member_id,active_owner_member_id,likelihood,impact,residual_likelihood,residual_impact,
             treatment_strategy,treatment_rationale,annex_a_codes,revised_by_member_id,request_id,
             likelihood_score,impact_score,residual_likelihood_score,residual_impact_score,scenarios)
         VALUES ($1,$2,$3,$4,$5,$6,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)",
    )
    .bind(&member.workspace_id)
    .bind(risk_id)
    .bind(revision)
    .bind(fields.title)
    .bind(fields.risk_statement)
    .bind(fields.owner_member_id)
    .bind(fields.likelihood)
    .bind(fields.impact)
    .bind(fields.residual_likelihood)
    .bind(fields.residual_impact)
    .bind(fields.treatment_strategy)
    .bind(fields.treatment_rationale)
    .bind(fields.annex_a_codes)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(fields.scores[0])
    .bind(fields.scores[1])
    .bind(fields.scores[2])
    .bind(fields.scores[3])
    .bind(sqlx::types::Json(fields.scenarios))
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    sqlx::query(
        "INSERT INTO program_risk_revision_scope_entries (workspace_id,risk_id,revision,scope_entry_id)
         SELECT $1,$2,$3,entry_id FROM unnest($4::bigint[]) entry_id",
    )
    .bind(&member.workspace_id)
    .bind(risk_id)
    .bind(revision)
    .bind(scope_ids)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    sqlx::query(
        "INSERT INTO access_events (workspace_id,member_id,kind,risk_id) VALUES ($1,$2,'risk_revised',$3)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(risk_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if previous_owner.as_deref() != Some(fields.owner_member_id) {
        super::tell_owner(
            connection,
            member,
            risk_id,
            fields.title,
            fields.owner_member_id,
        )
        .await?;
    }
    Ok(())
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
    sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(format!(
        "SELECT true FROM program_risks WHERE workspace_id=$1 AND id=$2 {lock}"
    )))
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
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {FIELDS} FROM program_risks risk
         JOIN program_risk_revisions snapshot ON (snapshot.workspace_id,snapshot.risk_id)=(risk.workspace_id,risk.id)
         {SCOPE_JOIN} WHERE risk.workspace_id=$1 AND risk.id=$2
          AND snapshot.revised_by_member_id=$3 AND snapshot.request_id=$4"
    )))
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
    Closed,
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
    #[sqlx(json)]
    scenarios: Vec<super::RiskScenario>,
    revision: i32,
    title: String,
    risk_statement: String,
    owner_member_id: String,
    likelihood: Option<RiskLevel>,
    impact: Option<RiskLevel>,
    residual_likelihood: Option<RiskLevel>,
    residual_impact: Option<RiskLevel>,
    likelihood_score: Option<i16>,
    impact_score: Option<i16>,
    residual_likelihood_score: Option<i16>,
    residual_impact_score: Option<i16>,
    treatment_strategy: Option<RiskTreatmentStrategy>,
    treatment_rationale: Option<String>,
    annex_a_codes: Vec<String>,
}

async fn current_snapshot(
    connection: &mut PgConnection,
    member: &Member,
    risk_id: i64,
) -> Result<CurrentRiskSnapshot, AppError> {
    sqlx::query_as(
        "SELECT revision, title, risk_statement, scenarios, owner_member_id, likelihood, impact,
                residual_likelihood, residual_impact, likelihood_score, impact_score,
                residual_likelihood_score, residual_impact_score, treatment_strategy,
                treatment_rationale, annex_a_codes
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

type RiskOwnerBatch = OwnerBatchResult<ReassignedRisk, SkippedRiskOwner>;

fn risk_owner_outcome(access: Member, result: RiskOwnerBatch) -> Json<BulkRiskOwnerOutcome> {
    Json(BulkRiskOwnerOutcome {
        access,
        updated: result.updated,
        skipped: result.skipped,
    })
}

#[utoipa::path(
    post, path = "/api/program/risks/reassign-owner", operation_id = "reassignRiskOwners",
    request_body = BulkReassignRiskOwner,
    responses(
        (status = 200, description = "Original answer for an exact retry", body = BulkRiskOwnerOutcome),
        (status = 201, description = "Each risk with a different owner moved to the new owner as a new revision recorded in Activity; risks already owned by that member are listed as skipped", body = BulkRiskOwnerOutcome),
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
    let risk_ids = batch_ids(&input.risk_ids)?;
    let digest = owner_batch_digest(&input.owner_member_id, &risk_ids)?;
    if let Some(result) =
        replay_owner_batch(&mut tx, &member, "risk", &input.request_id, &digest).await?
    {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, risk_owner_outcome(member, result)));
    }
    access::require_workspace_role(
        &mut tx,
        &member.workspace_id,
        &input.owner_member_id,
        Role::Operator,
    )
    .await?;
    let sorted_ids: BTreeSet<i64> = risk_ids.iter().copied().collect();
    for &risk_id in &sorted_ids {
        require_risk(&mut tx, &member, risk_id, true).await?;
    }
    let mut result = RiskOwnerBatch::default();
    for risk_id in risk_ids {
        if closure::is_risk_closed(&mut tx, &member, risk_id).await? {
            result.skipped.push(SkippedRiskOwner {
                id: risk_id.to_string(),
                reason: RiskOwnerSkipReason::Closed,
            });
            continue;
        }
        let head = current_snapshot(&mut tx, &member, risk_id).await?;
        if head.owner_member_id == input.owner_member_id {
            result.skipped.push(SkippedRiskOwner {
                id: risk_id.to_string(),
                reason: RiskOwnerSkipReason::Unchanged,
            });
            continue;
        }
        let next_rev = head
            .revision
            .checked_add(1)
            .ok_or_else(|| errors::conflict(ErrorCode::RevisionLimitReached))?;
        let scope_ids: Vec<i64> = sqlx::query_scalar(
            "SELECT scope_entry_id FROM program_risk_scope_entries
             WHERE workspace_id = $1 AND risk_id = $2 AND $3 = 1
             UNION ALL
             SELECT scope_entry_id FROM program_risk_revision_scope_entries
             WHERE workspace_id = $1 AND risk_id = $2 AND revision = $3",
        )
        .bind(&member.workspace_id)
        .bind(risk_id)
        .bind(head.revision)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        let fields = RiskRevisionFields {
            title: &head.title,
            risk_statement: &head.risk_statement,
            scenarios: &head.scenarios,
            owner_member_id: &input.owner_member_id,
            likelihood: head.likelihood,
            impact: head.impact,
            residual_likelihood: head.residual_likelihood,
            residual_impact: head.residual_impact,
            scores: [
                head.likelihood_score,
                head.impact_score,
                head.residual_likelihood_score,
                head.residual_impact_score,
            ],
            treatment_strategy: head.treatment_strategy,
            treatment_rationale: head.treatment_rationale.as_deref(),
            annex_a_codes: &head.annex_a_codes,
        };
        insert_revision(
            &mut tx,
            &member,
            (risk_id, next_rev),
            &fields,
            &scope_ids,
            &format!("{}:risk:{risk_id}", input.request_id),
        )
        .await?;
        result.updated.push(ReassignedRisk {
            id: risk_id.to_string(),
            revision: next_rev,
        });
    }
    record_owner_batch(
        &mut tx,
        &member,
        "risk",
        &input.request_id,
        &digest,
        &result,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, risk_owner_outcome(member, result)))
}
