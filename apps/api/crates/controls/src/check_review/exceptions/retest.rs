use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    CheckException, EXCEPTION_SELECT, ExceptionResponse, current_eligible, respond, validate,
};
use crate::{
    AppError, AppState, ErrorCode,
    access::{self, Member},
    check_review::{
        CheckLock, ReviewErrorBody, authorize_member, database_error, database_write_error,
        evidence_revision, require_check, store_error, unavailable,
    },
    check_review_store as reviews,
    errors::{conflict, invalid, not_found},
    github_approval::Outcome,
    github_remediation_store::{self as remediations, Error as RemediationError},
    github_store,
    validation::positive_id,
};

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LinkVerifiedRetest {
    workspace_id: String,
    member_id: String,
    request_id: String,
    evidence_revision_digest: String,
    remediation_id: String,
}

#[utoipa::path(
    post, path = "/api/checks/{id}/exceptions/{exception_id}/retest", operation_id = "linkCheckExceptionRetest",
    params(("id" = String, Path, description = "Workspace check ID"), ("exception_id" = String, Path, description = "Exception ID")),
    request_body = LinkVerifiedRetest,
    responses(
        (status = 200, description = "Original retest link for an exact request", body = ExceptionResponse),
        (status = 201, description = "Recorded remediation proof and its exact passing receipt linked to the failed exception receipt", body = ExceptionResponse),
        (status = 400, description = "Invalid retest binding", body = ReviewErrorBody),
        (status = 401, description = "Sign-in required", body = ReviewErrorBody),
        (status = 403, description = "Origin, actor or operator role refused", body = ReviewErrorBody),
        (status = 404, description = "Check, exception or matching remediation unavailable in scope", body = ReviewErrorBody),
        (status = 409, description = "Unverified task, incompatible proof or conflicting retest request", body = ReviewErrorBody),
        (status = 500, description = "Retest or pinned evidence unavailable", body = ReviewErrorBody)
    )
)]
pub async fn link(
    State(state): State<AppState>,
    Path((id, exception_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<LinkVerifiedRetest>, JsonRejection>,
) -> Result<(StatusCode, Json<ExceptionResponse>), AppError> {
    let (mut tx, member) = authorize_member(&state, &headers).await?;
    require_check(&mut tx, &member, &id, CheckLock::None).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
        &input.evidence_revision_digest,
    )?;
    let number = positive_id(&exception_id)?;
    let remediation_id = positive_id(&input.remediation_id)?;
    let digest = &input.evidence_revision_digest;
    let (status, saved) = if let Some(saved) =
        replay(&mut tx, &member, &id, number, remediation_id, &input).await?
    {
        (StatusCode::OK, saved)
    } else {
        let target = exception(&mut tx, &member, &id, number).await?;
        if target.evidence_revision_digest != *digest {
            return Err(conflict(ErrorCode::RevisionChanged));
        }
        // Follow the canonical evidence-retention lock order
        // (L2(S, CR) -> CR.0 checks FOR UPDATE -> CR.2 remediation_tasks FOR SHARE) documented in
        // `open_compliance_audit::evidence_retention::engine`.
        let peeked =
            remediations::peek_verified_retest(&mut tx, &member.workspace_id, remediation_id, &id)
                .await
                .map_err(|error| match error {
                    RemediationError::NotFound => not_found(),
                    _ => unavailable(),
                })?
                .ok_or_else(|| conflict(ErrorCode::RemediationNotVerified))?;
        sqlx::query(
            "SELECT pg_advisory_xact_lock_shared(
                 hashtextextended('evidence-retention-lifecycle:' || $1 || ':connector_receipts', 0)
             )",
        )
        .bind(&member.workspace_id)
        .execute(&mut *tx)
        .await
        .map_err(database_error)?;
        let locked: Vec<String> = sqlx::query_scalar(
            "SELECT id FROM checks WHERE workspace_id=$1 AND id=ANY($2) ORDER BY id COLLATE \"C\" ASC FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind([id.as_str(), peeked.check_id.as_str()].as_slice())
        .fetch_all(&mut *tx)
        .await
        .map_err(database_error)?;
        if locked.len() != 2 {
            return Err(not_found());
        }
        let proof =
            remediations::lock_verified_retest(&mut tx, &member.workspace_id, remediation_id, &id)
                .await
                .map_err(|error| match error {
                    RemediationError::NotFound => not_found(),
                    _ => unavailable(),
                })?
                .ok_or_else(|| conflict(ErrorCode::RemediationNotVerified))?;
        if proof.run_id != peeked.run_id || proof.check_id != peeked.check_id {
            return Err(conflict(ErrorCode::InvalidRetestProof));
        }
        if let Some(saved) = replay(&mut tx, &member, &id, number, remediation_id, &input).await? {
            (StatusCode::OK, saved)
        } else {
            let target = exception(&mut tx, &member, &id, number).await?;
            if target.verified_retest.is_some() {
                return Err(conflict(ErrorCode::RetestAlreadyLinked));
            }
            let failure = reviews::receipt(&mut tx, &member, &id, digest)
                .await
                .map_err(store_error)?;
            let repository = failure.evidence["repository"]
                .as_str()
                .ok_or_else(unavailable)?;
            let capture = github_store::review_capture(
                &mut tx,
                state.evidence_store.as_ref(),
                &member.workspace_id,
                &id,
                repository,
            )
            .await
            .map_err(|_| unavailable())?;
            let passing = evidence_revision(&state, &mut tx, &member, &proof.check_id).await?;
            if let Some(capture) = capture {
                if failure.evidence["status"] != "failed"
                    || capture.synthetic_example
                    || capture.change_approval_outcome != Some(Outcome::Failed)
                    || failure.capture_digest.as_deref() != Some(capture.digest.as_str())
                {
                    return Err(conflict(ErrorCode::InvalidRetestProof));
                }
                if passing.evidence["status"] != "passed"
                    || !passing.capture.as_ref().is_some_and(|proof_capture| {
                        !proof_capture.synthetic_example
                            && proof_capture.change_approval_outcome == Some(Outcome::Passed)
                    })
                {
                    return Err(conflict(ErrorCode::InvalidRetestProof));
                }
            } else {
                let failure_provider = failure
                    .evidence
                    .get("source")
                    .and_then(|source| source.get("provider"))
                    .and_then(serde_json::Value::as_str);
                let passing_source = passing.evidence.get("source");
                let passing_provider = passing_source
                    .and_then(|source| source.get("provider"))
                    .and_then(serde_json::Value::as_str);
                let passing_complete = passing_source
                    .and_then(|source| source.get("coverage"))
                    .and_then(serde_json::Value::as_str)
                    == Some("complete");
                if failure.evidence["status"] != "failed"
                    || passing.evidence["status"] != "passed"
                    || failure_provider.is_none()
                    || passing_provider != failure_provider
                    || !passing_complete
                {
                    return Err(conflict(ErrorCode::InvalidRetestProof));
                }
            }
            reviews::save_receipt(
                &mut tx,
                &member,
                &proof.check_id,
                &passing.digest,
                &passing.evidence,
                passing.capture_digest(),
            )
            .await
            .map_err(store_error)?;
            sqlx::query(
                "INSERT INTO check_exception_retests (workspace_id,check_id,exception_id,evidence_revision_digest,
                 remediation_id,proof_run_id,proof_check_id,proof_evidence_revision_digest,linked_by_member_id,request_id)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
            ).bind(&member.workspace_id).bind(&id).bind(number).bind(digest).bind(remediation_id)
                .bind(proof.run_id).bind(&proof.check_id).bind(&passing.digest).bind(&member.member_id).bind(&input.request_id)
                .execute(&mut *tx).await.map_err(database_write_error)?;
            access::event(
                &mut tx,
                &member.workspace_id,
                &member.member_id,
                "check_exception_retest_linked",
                Some(&id),
            )
            .await
            .map_err(database_error)?;
            (
                StatusCode::CREATED,
                exception(&mut tx, &member, &id, number).await?,
            )
        }
    };
    let eligible = current_eligible(&state, &mut tx, &member.workspace_id, &id, digest).await;
    let out = respond(
        tx,
        member,
        id,
        input.evidence_revision_digest,
        eligible,
        Some(saved),
    )
    .await?;
    Ok((status, Json(out)))
}

async fn exception(
    connection: &mut PgConnection,
    member: &Member,
    id: &str,
    number: i64,
) -> Result<CheckException, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{EXCEPTION_SELECT} AND p.id=$3"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(number)
    .fetch_optional(connection)
    .await
    .map_err(database_error)?
    .ok_or_else(not_found)
}

async fn replay(
    connection: &mut PgConnection,
    member: &Member,
    id: &str,
    number: i64,
    remediation_id: i64,
    input: &LinkVerifiedRetest,
) -> Result<Option<CheckException>, AppError> {
    let previous: Option<(i64, i64, String)> = sqlx::query_as(
        "SELECT exception_id,remediation_id,evidence_revision_digest FROM check_exception_retests
         WHERE workspace_id=$1 AND check_id=$2 AND linked_by_member_id=$3 AND request_id=$4",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(database_error)?;
    let Some((saved_id, saved_remediation, saved_digest)) = previous else {
        return Ok(None);
    };
    if saved_id != number
        || saved_remediation != remediation_id
        || saved_digest != input.evidence_revision_digest
    {
        return Err(conflict(ErrorCode::RequestIdReused));
    }
    exception(connection, member, id, number).await.map(Some)
}
