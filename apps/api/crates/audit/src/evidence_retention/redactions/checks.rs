use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::Response,
};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::FromRow;

use super::{
    masking::{normalize_redacted_fields, redact_check_payload},
    store::{load_redaction_by_request, redacted_attachment},
    types::{
        CheckRedactionListResponse, CreateCheckRedactionRequest, REDACTION_COLUMNS,
        RedactionListQuery, RedactionRecord, RedactionResponse, RedactionRow,
    },
};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access, check_review, check_review_store as reviews,
    errors::{conflict, database_input, database_unavailable, invalid, not_found},
    evidence_retention::{
        activity::{
            EVENT_EVIDENCE_REDACTED, LifecycleEvent, TARGET_CHECK_RECEIPT, record_lifecycle_event,
        },
        types::{
            EvidenceRetentionClass, PAGE_SIZE, bind_actor, canonical_request_digest,
            canonical_sha256_prefixed,
        },
    },
    limits::TEXT_MAX,
    people::{self, person_sql},
    valid_id,
    validation::{positive_id, text},
};

#[utoipa::path(
    get,
    path = "/api/checks/{id}/revisions/{digest}/redactions",
    operation_id = "listCheckRevisionRedactions",
    params(
        ("id" = String, Path, description = "Check ID"),
        ("digest" = String, Path, description = "Original evidence revision digest (sha256:...)"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")
    ),
    responses(
        (status = 200, description = "Up to 30 active immutable redacted derivatives for this check revision, newest first", body = CheckRedactionListResponse),
        (status = 400, description = "Invalid digest or page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role cannot list check redactions", body = ApiError),
        (status = 404, description = "Check revision not found in this workspace", body = ApiError),
        (status = 500, description = "Redactions could not be read", body = ApiError)
    )
)]
pub async fn list_check_redactions(
    State(state): State<AppState>,
    Path((id, digest)): Path<(String, String)>,
    headers: HeaderMap,
    query: Result<Query<RedactionListQuery>, QueryRejection>,
) -> Result<Json<CheckRedactionListResponse>, AppError> {
    if !check_review::valid_revision(&digest) || id.is_empty() || id.contains('\0') {
        return Err(invalid());
    }
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;

    let receipt_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM review_evidence_receipts
             WHERE workspace_id = $1 AND check_id = $2 AND evidence_revision_digest = $3
         )",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&digest)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;

    if !receipt_exists {
        let revision = check_review::evidence_revision(&state, &mut tx, &member, &id).await?;
        if revision.digest != digest {
            return Err(not_found());
        }
    }

    let mut rows: Vec<RedactionRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {REDACTION_COLUMNS}
         FROM evidence_redactions r
         WHERE r.workspace_id = $1
           AND r.target_kind = 'check_receipt'
           AND r.check_id = $2
           AND r.evidence_revision_digest = $3
           AND r.tombstoned_at IS NULL
           AND ($4::bigint IS NULL OR r.id < $4)
         ORDER BY r.id DESC
         LIMIT $5"
    )))
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&digest)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;

    let next_before = if rows.len() > PAGE_SIZE {
        rows.truncate(PAGE_SIZE);
        rows.last().map(|row| row.id.clone())
    } else {
        None
    };

    let mut redactions: Vec<RedactionRecord> = rows.into_iter().map(Into::into).collect();
    people::as_seen_by(member.role, &mut redactions);
    Ok(Json(CheckRedactionListResponse {
        access: member,
        original_digest: digest,
        redactions,
        next_before,
    }))
}

#[utoipa::path(
    post,
    path = "/api/checks/{id}/revisions/{digest}/redactions",
    operation_id = "createCheckRevisionRedaction",
    params(
        ("id" = String, Path, description = "Check ID"),
        ("digest" = String, Path, description = "Original evidence revision digest (sha256:...)")
    ),
    request_body = CreateCheckRedactionRequest,
    responses(
        (status = 201, description = "Immutable redacted check receipt stored without altering the original receipt", body = RedactionResponse),
        (status = 200, description = "Idempotent replay for the same requestId", body = RedactionResponse),
        (status = 400, description = "Invalid request fields or digest", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management capability or session binding required", body = ApiError),
        (status = 404, description = "Check revision not found in this workspace", body = ApiError),
        (status = 409, description = "Original receipt is tombstoned, requested fields produced no change, or requestId conflicts", body = ApiError),
        (status = 500, description = "Redacted derivative could not be stored", body = ApiError)
    )
)]
pub async fn create_check_redaction(
    State(state): State<AppState>,
    Path((id, digest)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<CreateCheckRedactionRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<RedactionResponse>), AppError> {
    if !check_review::valid_revision(&digest) || id.is_empty() || id.contains('\0') {
        return Err(invalid());
    }
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    let redacted_fields = normalize_redacted_fields(&input.redacted_fields)?;
    let reason = text(&input.reason, TEXT_MAX)?;
    let request_digest = canonical_request_digest(
        "check_receipt_redaction",
        &json!({
            "checkId": &id,
            "digest": &digest,
            "redactedFields": &redacted_fields,
            "reason": &reason,
        }),
    );

    if let Some(existing) = load_redaction_by_request(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        &input.request_id,
    )
    .await?
    {
        if existing.request_digest.as_slice() != request_digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(database_unavailable)?;
        let mut record: RedactionRecord = existing.into();
        people::as_seen_by(member.role, [&mut record]);
        return Ok((
            StatusCode::OK,
            Json(RedactionResponse {
                access: member,
                redaction: record,
            }),
        ));
    }

    // Follow the canonical evidence-retention lock order (L2(S, CR) -> checks FOR SHARE)
    // documented in `evidence_retention::engine` before reading or saving the receipt so
    // retention runs and DSR erasure cannot tombstone the check while a redaction is created.
    super::super::engine::lock_lifecycle_shared(
        &mut tx,
        &member.workspace_id,
        EvidenceRetentionClass::ConnectorReceipts,
    )
    .await
    .map_err(database_unavailable)?;

    let check_tombstoned: Option<Option<DateTime<Utc>>> = sqlx::query_scalar(
        "SELECT tombstoned_at
         FROM checks
         WHERE workspace_id = $1 AND id = $2
         FOR SHARE",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let Some(tombstoned_at) = check_tombstoned else {
        return Err(not_found());
    };
    if tombstoned_at.is_some() {
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }

    let evidence = match reviews::receipt(&mut tx, &member, &id, &digest).await {
        Ok(receipt) => receipt.evidence,
        Err(reviews::Error::Tombstoned) => return Err(conflict(ErrorCode::EvidenceTombstoned)),
        Err(reviews::Error::NotFound) => {
            let revision = check_review::evidence_revision(&state, &mut tx, &member, &id).await?;
            if revision.digest != digest {
                return Err(not_found());
            }
            reviews::save_receipt(
                &mut tx,
                &member,
                &id,
                &digest,
                &revision.evidence,
                revision.capture_digest(),
            )
            .await
            .map_err(|error| match error {
                reviews::Error::Tombstoned => conflict(ErrorCode::EvidenceTombstoned),
                reviews::Error::NotFound => not_found(),
                _ => AppError::internal(ErrorCode::EvidenceUnavailable),
            })?;
            revision.evidence
        }
        Err(_) => return Err(AppError::internal(ErrorCode::EvidenceUnavailable)),
    };

    let (redacted_payload, changed) = redact_check_payload(&evidence, &redacted_fields);
    let redacted_digest = canonical_sha256_prefixed(&redacted_payload);
    if !changed || redacted_digest == digest {
        return Err(conflict(ErrorCode::RedactionUnchanged));
    }

    crate::audit_engagement::phases::evidence_changed(
        &mut tx,
        &member.workspace_id,
        Some(&id),
        None,
    )
    .await?;
    let inserted: Option<RedactionRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO evidence_redactions (
             workspace_id, target_kind, check_id, evidence_revision_digest,
             original_digest, redacted_digest, redacted_payload,
             redacted_fields, reason, created_by_member_id, request_id, request_digest
         )
         VALUES ($1, 'check_receipt', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (workspace_id, created_by_member_id, request_id) DO NOTHING
         RETURNING id::text AS id, target_kind, document_id::text AS document_id,
                   document_version, check_id, evidence_revision_digest,
                   original_digest, redacted_digest, redacted_file_name,
                   redacted_content_type, redacted_size_bytes, redacted_fields, reason,
                   {person} AS created_by, created_at",
        person = person_sql!(
            "evidence_redactions.workspace_id",
            "evidence_redactions.created_by_member_id"
        ),
    )))
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&digest)
    .bind(&digest)
    .bind(&redacted_digest)
    .bind(sqlx::types::Json(&redacted_payload))
    .bind(&redacted_fields)
    .bind(&reason)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(request_digest.as_slice())
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_input)?;

    let Some(inserted) = inserted else {
        let existing = load_redaction_by_request(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            &input.request_id,
        )
        .await?
        .ok_or_else(|| conflict(ErrorCode::RequestIdReused))?;
        if existing.request_digest.as_slice() != request_digest.as_slice() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(database_unavailable)?;
        let mut record: RedactionRecord = existing.into();
        people::as_seen_by(member.role, [&mut record]);
        return Ok((
            StatusCode::OK,
            Json(RedactionResponse {
                access: member,
                redaction: record,
            }),
        ));
    };

    crate::audit_engagement::phases::evidence_changed(
        &mut tx,
        &member.workspace_id,
        Some(&id),
        None,
    )
    .await?;
    let mut redaction: RedactionRecord = inserted.into();
    record_lifecycle_event(
        &mut tx,
        LifecycleEvent {
            workspace_id: &member.workspace_id,
            actor_member_id: &member.member_id,
            kind: EVENT_EVIDENCE_REDACTED,
            evidence_class: Some(EvidenceRetentionClass::ConnectorReceipts),
            target_kind: Some(TARGET_CHECK_RECEIPT),
            target_ref: Some(&id),
            reason: Some(&reason),
            audit_engagement_id: None,
            metadata: json!({
                "redactionId": redaction.id,
                "checkId": id,
                "originalDigest": redaction.original_digest,
                "redactedDigest": redaction.redacted_digest,
                "redactedFields": redaction.redacted_fields,
            }),
        },
    )
    .await
    .map_err(database_unavailable)?;

    tx.commit().await.map_err(database_unavailable)?;
    people::as_seen_by(member.role, [&mut redaction]);
    Ok((
        StatusCode::CREATED,
        Json(RedactionResponse {
            access: member,
            redaction,
        }),
    ))
}

#[derive(FromRow)]
struct DownloadCheckRedactionRow {
    original_digest: String,
    redacted_digest: String,
    #[sqlx(json)]
    redacted_payload: Value,
    tombstoned_at: Option<DateTime<Utc>>,
}

fn check_redaction_filename(check_id: &str, redaction_id: i64) -> String {
    let safe: String = check_id
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '-'
            }
        })
        .take(48)
        .collect();
    let stem = safe.trim_matches('-');
    if stem.is_empty() {
        format!("check-redacted-{redaction_id}.json")
    } else {
        format!("{stem}-redacted-{redaction_id}.json")
    }
}

#[utoipa::path(
    get,
    path = "/api/checks/{id}/revisions/{digest}/redactions/{redaction_id}/download",
    operation_id = "downloadCheckRevisionRedaction",
    params(
        ("id" = String, Path, description = "Check ID"),
        ("digest" = String, Path, description = "Original evidence revision digest (sha256:...)"),
        ("redaction_id" = String, Path, description = "Redacted copy ID")
    ),
    responses(
        (status = 200, description = "Redacted check receipt JSON with redaction provenance headers", content_type = "application/json", body = serde_json::Value),
        (status = 400, description = "Invalid check ID, digest, or redaction ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role cannot read check redactions", body = ApiError),
        (status = 404, description = "Redacted copy not found in this workspace", body = ApiError),
        (status = 409, description = "Redacted copy was tombstoned under retention or DSR erasure", body = ApiError),
        (status = 500, description = "Redacted copy could not be read", body = ApiError)
    )
)]
pub async fn download_check_redaction(
    State(state): State<AppState>,
    Path((id, digest, redaction_id)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if !check_review::valid_revision(&digest) || id.is_empty() || id.contains('\0') {
        return Err(invalid());
    }
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let redaction_id = positive_id(&redaction_id)?;

    let row: DownloadCheckRedactionRow = sqlx::query_as(
        "SELECT original_digest, redacted_digest, redacted_payload, tombstoned_at
         FROM evidence_redactions
         WHERE workspace_id = $1
           AND id = $2
           AND target_kind = 'check_receipt'
           AND check_id = $3
           AND evidence_revision_digest = $4",
    )
    .bind(&member.workspace_id)
    .bind(redaction_id)
    .bind(&id)
    .bind(&digest)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)?;

    if row.tombstoned_at.is_some() {
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }

    let mut payload = row.redacted_payload;
    payload.sort_all_objects();
    let bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|_| AppError::internal(ErrorCode::EvidenceUnavailable))?;
    tx.commit().await.map_err(database_unavailable)?;

    let file_name = check_redaction_filename(&id, redaction_id);
    Ok(redacted_attachment(
        "application/json",
        &file_name,
        bytes,
        &row.original_digest,
        &row.redacted_digest,
    ))
}
