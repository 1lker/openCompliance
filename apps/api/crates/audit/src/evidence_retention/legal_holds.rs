//! Capability-gated legal holds overriding evidence retention rules until explicitly released
//! with a reason (`Capability::LegalHold`).

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde_json::json;
use sqlx::{FromRow, PgConnection};

use super::{
    activity::{
        EVENT_LEGAL_HOLD_PLACED, EVENT_LEGAL_HOLD_RELEASED, LifecycleEvent, TARGET_LEGAL_HOLD,
        record_lifecycle_event,
    },
    engine::{lock_lifecycle_shared, lock_rule_shared},
    holders::lookup_record_for_share,
    types::{
        EvidenceRetentionClass, LegalHold, LegalHoldPage, LegalHoldQuery, LegalHoldResponse,
        LegalHoldStatusFilter, MAX_RECORD_ID_LEN, PAGE_SIZE, PlaceLegalHoldRequest,
        ReleaseLegalHoldRequest, bind_actor,
    },
};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    errors::{conflict, database_input, database_unavailable, invalid, not_found},
    limits::{TEXT_MAX, TITLE_MAX},
    people::{PersonRef, person_sql},
    valid_id,
    validation::{positive_id, single_line_text, text},
};

#[derive(FromRow)]
struct LegalHoldRow {
    id: String,
    evidence_class: EvidenceRetentionClass,
    record_id: Option<String>,
    title: String,
    reason: String,
    #[sqlx(json)]
    placed_by: PersonRef,
    placed_at: DateTime<Utc>,
    #[sqlx(json(nullable))]
    released_by: Option<PersonRef>,
    released_at: Option<DateTime<Utc>>,
    release_reason: Option<String>,
}

impl From<LegalHoldRow> for LegalHold {
    fn from(row: LegalHoldRow) -> Self {
        Self {
            id: row.id,
            evidence_class: row.evidence_class,
            record_id: row.record_id,
            title: row.title,
            reason: row.reason,
            placed_by: row.placed_by,
            placed_at: row.placed_at,
            released_by: row.released_by,
            released_at: row.released_at,
            release_reason: row.release_reason,
        }
    }
}

#[utoipa::path(
    get,
    path = "/api/retention/legal-holds",
    operation_id = "listLegalHolds",
    params(
        ("status" = Option<LegalHoldStatusFilter>, Query, description = "Filter holds by status (default active)"),
        ("evidenceClass" = Option<EvidenceRetentionClass>, Query, description = "Optional filter by evidence class"),
        ("before" = Option<String>, Query, description = "Copy nextBefore from the preceding page")
    ),
    responses(
        (status = 200, description = "Up to 30 legal holds, newest first", body = LegalHoldPage),
        (status = 400, description = "Invalid filter or cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role cannot read legal holds", body = ApiError),
        (status = 500, description = "Legal holds could not be read", body = ApiError)
    )
)]
pub async fn list_holds(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<LegalHoldQuery>, QueryRejection>,
) -> Result<Json<LegalHoldPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let status = query.status.unwrap_or_default();
    let before = query.before.as_deref().map(positive_id).transpose()?;

    let status_clause = match status {
        LegalHoldStatusFilter::Active => "AND h.released_at IS NULL",
        LegalHoldStatusFilter::Released => "AND h.released_at IS NOT NULL",
        LegalHoldStatusFilter::All => "",
    };

    let sql = format!(
        "SELECT h.id::text AS id, h.evidence_class, h.record_id, h.title, h.reason,
                {placed_by} AS placed_by, h.placed_at,
                {released_by} AS released_by, h.released_at, h.release_reason
         FROM evidence_legal_holds h
         WHERE h.workspace_id = $1
           AND ($2::evidence_retention_class IS NULL OR h.evidence_class = $2)
           AND ($3::bigint IS NULL OR h.id < $3)
           {status_clause}
         ORDER BY h.id DESC
         LIMIT $4",
        placed_by = person_sql!("h.workspace_id", "h.placed_by_member_id"),
        released_by = person_sql!("h.workspace_id", "h.released_by_member_id"),
    );

    let mut rows: Vec<LegalHoldRow> = sqlx::query_as(&sql)
        .bind(&member.workspace_id)
        .bind(query.evidence_class)
        .bind(before)
        .bind((PAGE_SIZE + 1) as i64)
        .fetch_all(&mut *tx)
        .await
        .map_err(database_unavailable)?;

    let next_before = if rows.len() > PAGE_SIZE {
        rows.truncate(PAGE_SIZE);
        rows.last().map(|row| row.id.clone())
    } else {
        None
    };

    tx.commit().await.map_err(database_unavailable)?;
    let can_manage_legal_holds = member.has_legal_hold();

    Ok(Json(LegalHoldPage {
        access: member,
        can_manage_legal_holds,
        holds: rows.into_iter().map(Into::into).collect(),
        next_before,
    }))
}

async fn find_hold_by_request_id(
    connection: &mut PgConnection,
    workspace_id: &str,
    placed_by_member_id: &str,
    request_id: &str,
) -> Result<Option<LegalHoldRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT h.id::text AS id, h.evidence_class, h.record_id, h.title, h.reason, ",
        person_sql!("h.workspace_id", "h.placed_by_member_id"),
        " AS placed_by, h.placed_at, ",
        person_sql!("h.workspace_id", "h.released_by_member_id"),
        " AS released_by, h.released_at, h.release_reason
         FROM evidence_legal_holds h
         WHERE h.workspace_id = $1 AND h.placed_by_member_id = $2 AND h.request_id = $3"
    ))
    .bind(workspace_id)
    .bind(placed_by_member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
}

fn hold_matches_request(
    existing: &LegalHoldRow,
    evidence_class: EvidenceRetentionClass,
    record_id: &Option<String>,
    title: &str,
    reason: &str,
) -> bool {
    existing.evidence_class == evidence_class
        && existing.record_id == *record_id
        && existing.title == title
        && existing.reason == reason
}

#[utoipa::path(
    post,
    path = "/api/retention/legal-holds",
    operation_id = "placeLegalHold",
    request_body = PlaceLegalHoldRequest,
    responses(
        (status = 201, description = "Legal hold placed, overriding retention until released", body = LegalHoldResponse),
        (status = 200, description = "Idempotent replay for the same requestId", body = LegalHoldResponse),
        (status = 400, description = "Invalid legal hold fields", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Legal hold capability required", body = ApiError),
        (status = 404, description = "Workspace or targeted record not found", body = ApiError),
        (status = 409, description = "Request ID was already used for a different legal hold or targeted record is already tombstoned", body = ApiError),
        (status = 500, description = "Legal hold could not be placed", body = ApiError)
    )
)]
pub async fn place_hold(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<PlaceLegalHoldRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<LegalHoldResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    let title = single_line_text(&input.title, TITLE_MAX).ok_or_else(invalid)?;
    let reason = text(&input.reason, TEXT_MAX)?;
    let record_id = match input.record_id.as_deref() {
        None => None,
        Some(raw) => {
            let trimmed = single_line_text(raw, MAX_RECORD_ID_LEN).ok_or_else(invalid)?;
            Some(trimmed)
        }
    };

    if let Some(existing) = find_hold_by_request_id(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        &input.request_id,
    )
    .await
    .map_err(database_unavailable)?
    {
        if hold_matches_request(&existing, input.evidence_class, &record_id, &title, &reason) {
            tx.commit().await.map_err(database_unavailable)?;
            return Ok((
                StatusCode::OK,
                Json(LegalHoldResponse {
                    access: member,
                    hold: existing.into(),
                }),
            ));
        }
        return Err(conflict(ErrorCode::RequestIdReused));
    }

    lock_lifecycle_shared(&mut tx, &member.workspace_id, input.evidence_class)
        .await
        .map_err(database_unavailable)?;

    if let Some(ref target_record_id) = record_id {
        // Acquire L3(S, ActivityLog) before L4(S, ActivityLog) so place_hold(activity_log)
        // obeys the same lock order as rules::update_rule(activity_log) and never deadlocks.
        if input.evidence_class == EvidenceRetentionClass::ActivityLog {
            lock_rule_shared(
                &mut tx,
                &member.workspace_id,
                &[EvidenceRetentionClass::ActivityLog],
            )
            .await
            .map_err(database_unavailable)?;
        }
        let Some(meta) = lookup_record_for_share(
            &mut tx,
            &member.workspace_id,
            input.evidence_class,
            target_record_id,
        )
        .await
        .map_err(database_unavailable)?
        else {
            return Err(not_found());
        };
        if meta.tombstoned_at.is_some() {
            return Err(conflict(ErrorCode::EvidenceTombstoned));
        }
    }

    let inserted: Option<LegalHoldRow> = sqlx::query_as(concat!(
        "INSERT INTO evidence_legal_holds (
             workspace_id, evidence_class, record_id, title, reason,
             placed_by_member_id, request_id
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (workspace_id, placed_by_member_id, request_id) DO NOTHING
         RETURNING id::text AS id, evidence_class, record_id, title, reason, ",
        person_sql!(
            "evidence_legal_holds.workspace_id",
            "evidence_legal_holds.placed_by_member_id"
        ),
        " AS placed_by, placed_at, ",
        person_sql!(
            "evidence_legal_holds.workspace_id",
            "evidence_legal_holds.released_by_member_id"
        ),
        " AS released_by, released_at, release_reason"
    ))
    .bind(&member.workspace_id)
    .bind(input.evidence_class)
    .bind(&record_id)
    .bind(&title)
    .bind(&reason)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_input)?;

    let Some(inserted) = inserted else {
        let existing = find_hold_by_request_id(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            &input.request_id,
        )
        .await
        .map_err(database_unavailable)?
        .ok_or_else(|| conflict(ErrorCode::RequestIdReused))?;
        if hold_matches_request(&existing, input.evidence_class, &record_id, &title, &reason) {
            tx.commit().await.map_err(database_unavailable)?;
            return Ok((
                StatusCode::OK,
                Json(LegalHoldResponse {
                    access: member,
                    hold: existing.into(),
                }),
            ));
        }
        return Err(conflict(ErrorCode::RequestIdReused));
    };

    let hold: LegalHold = inserted.into();

    record_lifecycle_event(
        &mut tx,
        LifecycleEvent {
            workspace_id: &member.workspace_id,
            actor_member_id: &member.member_id,
            kind: EVENT_LEGAL_HOLD_PLACED,
            evidence_class: Some(hold.evidence_class),
            target_kind: Some(TARGET_LEGAL_HOLD),
            target_ref: Some(&hold.id),
            reason: Some(&hold.reason),
            audit_engagement_id: None,
            metadata: json!({
                "holdId": hold.id,
                "title": hold.title,
                "recordId": hold.record_id,
                "scope": if hold.record_id.is_some() { "record" } else { "class" },
            }),
        },
    )
    .await
    .map_err(database_unavailable)?;

    tx.commit().await.map_err(database_unavailable)?;

    Ok((
        StatusCode::CREATED,
        Json(LegalHoldResponse {
            access: member,
            hold,
        }),
    ))
}

#[utoipa::path(
    post,
    path = "/api/retention/legal-holds/{id}/release",
    operation_id = "releaseLegalHold",
    params(
        ("id" = String, Path, description = "Legal hold ID")
    ),
    request_body = ReleaseLegalHoldRequest,
    responses(
        (status = 200, description = "Legal hold released with recorded reason", body = LegalHoldResponse),
        (status = 400, description = "Invalid legal hold ID or release reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Legal hold capability required", body = ApiError),
        (status = 404, description = "Legal hold not found in this workspace", body = ApiError),
        (status = 409, description = "Legal hold was already released", body = ApiError),
        (status = 500, description = "Legal hold could not be released", body = ApiError)
    )
)]
pub async fn release_hold(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ReleaseLegalHoldRequest>, JsonRejection>,
) -> Result<Json<LegalHoldResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let hold_id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    let reason = text(&input.reason, TEXT_MAX)?;

    let existing: Option<(Option<DateTime<Utc>>,)> = sqlx::query_as(
        "SELECT released_at FROM evidence_legal_holds
         WHERE workspace_id = $1 AND id = $2
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(hold_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;

    let Some((released_at,)) = existing else {
        return Err(not_found());
    };
    if released_at.is_some() {
        return Err(conflict(ErrorCode::LegalHoldAlreadyReleased));
    }

    let updated: LegalHoldRow = sqlx::query_as(concat!(
        "UPDATE evidence_legal_holds
         SET released_by_member_id = $3,
             released_at = statement_timestamp(),
             release_reason = $4
         WHERE workspace_id = $1 AND id = $2
         RETURNING id::text AS id, evidence_class, record_id, title, reason, ",
        person_sql!(
            "evidence_legal_holds.workspace_id",
            "evidence_legal_holds.placed_by_member_id"
        ),
        " AS placed_by, placed_at, ",
        person_sql!(
            "evidence_legal_holds.workspace_id",
            "evidence_legal_holds.released_by_member_id"
        ),
        " AS released_by, released_at, release_reason"
    ))
    .bind(&member.workspace_id)
    .bind(hold_id)
    .bind(&member.member_id)
    .bind(&reason)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;

    let hold: LegalHold = updated.into();

    record_lifecycle_event(
        &mut tx,
        LifecycleEvent {
            workspace_id: &member.workspace_id,
            actor_member_id: &member.member_id,
            kind: EVENT_LEGAL_HOLD_RELEASED,
            evidence_class: Some(hold.evidence_class),
            target_kind: Some(TARGET_LEGAL_HOLD),
            target_ref: Some(&hold.id),
            reason: Some(&reason),
            audit_engagement_id: None,
            metadata: json!({
                "holdId": hold.id,
                "title": hold.title,
                "recordId": hold.record_id,
                "scope": if hold.record_id.is_some() { "record" } else { "class" },
            }),
        },
    )
    .await
    .map_err(database_unavailable)?;

    tx.commit().await.map_err(database_unavailable)?;

    Ok(Json(LegalHoldResponse {
        access: member,
        hold,
    }))
}
