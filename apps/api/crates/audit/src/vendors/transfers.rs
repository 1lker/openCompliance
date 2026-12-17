//! Append-only transfer decisions, bound to the exact vendor revision assessed.
use axum::{
    Json,
    extract::{Path, Query, State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{VendorRevisionBinding, VendorStatus, request_digest, writer};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    errors::{self, conflict, invalid, not_found},
    limits::TEXT_MAX,
    people::{self, NamesPeople, PersonRef, person_json},
    validation::{positive_id, text},
};

// ISO 3166-1 alpha-2 destinations outside the EEA. The same choices drive the form and validation.
pub(crate) const DESTINATIONS: &str = "AD AE AF AG AI AL AM AO AQ AR AS AU AW AZ BA BB BD BF BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX DJ DM DO DZ EC EG EH ER ET FJ FK FM FO GA GB GD GE GG GH GI GL GM GN GQ GS GT GU GW GY HK HM HN HT ID IL IM IN IO IQ IR JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LK LR LS LY MA MC MD ME MG MH MK ML MM MN MO MP MR MS MU MV MW MX MY MZ NA NC NE NF NG NI NP NR NU NZ OM PA PE PF PG PH PK PM PN PR PS PW PY QA RS RU RW SA SB SC SD SG SH SJ SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE ZA ZM ZW";

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecordTransferAssessment {
    #[serde(flatten)]
    revision: VendorRevisionBinding,
    destination: String,
    description: String,
    mechanism: String,
    risks: String,
    safeguards: String,
    residual_risk: String,
    decision: TransferDecision,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum TransferDecision {
    Proceed,
    Suspend,
}

#[derive(Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
struct TransferAssessment {
    id: String,
    vendor_revision: i32,
    destination: String,
    description: String,
    mechanism: String,
    risks: String,
    safeguards: String,
    residual_risk: String,
    decision: String,
    #[sqlx(json)]
    recorded_by: PersonRef,
    recorded_at: DateTime<Utc>,
}

impl NamesPeople for TransferAssessment {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.recorded_by]
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TransferAssessments {
    records: Vec<TransferAssessment>,
    destinations: Vec<&'static str>,
    next_before: Option<String>,
}

#[derive(Deserialize)]
pub struct Cursor {
    before: Option<String>,
}

#[utoipa::path(
    get, path = "/api/vendors/{id}/transfer-assessments", operation_id = "listTransferAssessments",
    params(("id" = String, Path), ("before" = Option<String>, Query)),
    responses(
        (status = 200, description = "Transfer decisions, newest first", body = TransferAssessments),
        (status = 400, description = "Invalid cursor or ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied", body = ApiError),
        (status = 404, description = "Vendor unavailable", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(cursor): Query<Cursor>,
) -> Result<Json<TransferAssessments>, AppError> {
    let (mut tx, member) = writer(&state, &headers).await?;
    let id = positive_id(&id)?;
    let before = cursor.before.as_deref().map(positive_id).transpose()?;
    sqlx::query_scalar::<_, bool>("SELECT true FROM vendors WHERE workspace_id=$1 AND id=$2")
        .bind(&member.workspace_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    let mut records = sqlx::query_as::<_, TransferAssessment>(sqlx::AssertSqlSafe(format!(
        "SELECT t.id::text, vendor_revision, destination, description, mechanism, risks,
                safeguards, residual_risk, decision, {} AS recorded_by, recorded_at
         FROM vendor_transfer_assessments t WHERE decision IS NOT NULL AND workspace_id=$1 AND vendor_id=$2
           AND ($3::bigint IS NULL OR t.id < $3) ORDER BY t.id DESC LIMIT 11",
        person_json("t.workspace_id", "t.recorded_by_member_id")
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(before)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let next_before = (records.len() > 10).then(|| records[9].id.clone());
    records.truncate(10);
    people::as_seen_by(member.role, &mut records);
    Ok(Json(TransferAssessments {
        records,
        destinations: DESTINATIONS.split_ascii_whitespace().collect(),
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/vendors/{id}/transfer-assessments", operation_id = "recordTransferAssessment",
    params(("id" = String, Path)), request_body = RecordTransferAssessment,
    responses(
        (status = 200, description = "ID of the recorded or replayed decision", body = String),
        (status = 400, description = "Invalid transfer assessment", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied", body = ApiError),
        (status = 404, description = "Vendor unavailable", body = ApiError),
        (status = 409, description = "Vendor changed or request ID reused", body = ApiError)
    )
)]
pub async fn record(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Result<Json<RecordTransferAssessment>, JsonRejection>,
) -> Result<Json<String>, AppError> {
    let (mut tx, member) = writer(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    let binding = &input.revision.binding;
    binding.bind(&member)?;
    if !DESTINATIONS
        .split_ascii_whitespace()
        .any(|d| d == input.destination)
    {
        return Err(invalid());
    }
    input.description = text(&input.description, TEXT_MAX)?;
    input.mechanism = text(&input.mechanism, TEXT_MAX)?;
    input.risks = text(&input.risks, TEXT_MAX)?;
    input.safeguards = text(&input.safeguards, TEXT_MAX)?;
    input.residual_risk = text(&input.residual_risk, TEXT_MAX)?;
    let digest = request_digest("transfer", &input)?;
    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM vendors WHERE (workspace_id,id)=($1,$2) FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let saved = sqlx::query_as::<_, (i64, Vec<u8>)>(
        "SELECT id,request_digest FROM vendor_transfer_assessments
         WHERE (workspace_id,vendor_id,recorded_by_member_id,request_id)=($1,$2,$3,$4)",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(&binding.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let assessment = if let Some((existing, saved)) = saved {
        if saved != digest {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        existing
    } else {
        let (revision, status) = sqlx::query_as::<_, (i32, VendorStatus)>(
            "SELECT revision,status FROM vendor_current WHERE (workspace_id,vendor_id)=($1,$2)",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if revision != input.revision.expected_revision || status == VendorStatus::Ended {
            return Err(conflict(ErrorCode::RevisionChanged));
        }
        sqlx::query_scalar::<_, i64>(
            "INSERT INTO vendor_transfer_assessments
             (workspace_id,vendor_id,vendor_revision,destination,description,mechanism,risks,
              safeguards,residual_risk,decision,recorded_by_member_id,request_id,request_digest)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING id",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(revision)
        .bind(input.destination)
        .bind(input.description)
        .bind(input.mechanism)
        .bind(input.risks)
        .bind(input.safeguards)
        .bind(input.residual_risk)
        .bind(match input.decision {
            TransferDecision::Proceed => "proceed",
            TransferDecision::Suspend => "suspend",
        })
        .bind(&member.member_id)
        .bind(&binding.request_id)
        .bind(digest.as_slice())
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_input)?
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(assessment.to_string()))
}
