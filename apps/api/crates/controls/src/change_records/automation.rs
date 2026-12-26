use axum::{
    Json,
    body::Bytes,
    extract::State,
    extract::rejection::BytesRejection,
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use open_compliance_core::invalid_field::{
    InField, InvalidFieldError, invalid_field, missing_field, read_fields, refused_bytes,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

use open_compliance_core::api_tokens;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    custom_rules::IDEMPOTENCY_KEY_HEADER,
    errors::{conflict, database_input, database_unavailable, invalid, invalid_code, not_found},
    limits::TEXT_MAX,
    valid_id,
};

use super::{
    model::{
        ChangeCategory, ChangeHistoryAction, ChangeOutcome, ChangeRecord, ChangeState, ChangeType,
        TICKET_REF_MAX, emergency_due_at, has_happened, optional_bounded_text, valid_timestamp,
        validate_change_fields,
    },
    store::{
        append_history, fetch_change, read_emergency_window_hours, record_api_token_activity,
        require_system_in_workspace,
    },
    tell,
};

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordAutomationChange {
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub system_scope_entry_id: Option<String>,
    pub category: ChangeCategory,
    pub change_type: ChangeType,
    #[serde(default)]
    pub planned_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub actual_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub risk_impact_note: Option<String>,
    #[serde(default)]
    pub testing_note: Option<String>,
    #[serde(default)]
    pub rollback_plan: Option<String>,
    #[serde(default)]
    pub linked_ticket_ref: Option<String>,
    #[serde(default)]
    pub external_ref: Option<String>,
    #[serde(default)]
    pub checklist: Option<Vec<bool>>,
    /// When true (and no outcome is supplied), submits the change immediately.
    #[serde(default)]
    pub submit: bool,
    /// When supplied, records the change as already implemented with this outcome. A normal
    /// change reported without prior approval lands in implemented_without_approval.
    #[serde(default)]
    pub outcome: Option<ChangeOutcome>,
    #[serde(default)]
    pub implementation_notes: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecordedAutomationChange {
    pub change: ChangeRecord,
}

fn idempotency_key(headers: &HeaderMap) -> Result<String, AppError> {
    let mut keys = headers.get_all(IDEMPOTENCY_KEY_HEADER).iter();
    keys.next()
        .filter(|_| keys.next().is_none())
        .and_then(|value| value.to_str().ok())
        .filter(|key| valid_id(key))
        .map(str::to_owned)
        .ok_or_else(|| invalid_code(ErrorCode::IdempotencyKeyRequired))
}

#[utoipa::path(
    post, path = "/api/v1/changes", operation_id = "recordAutomationChange",
    params(
        ("Idempotency-Key" = String, Header, description = "Lowercase letters, digits, hyphens and underscores, at most 64. Repeating the key with the same request returns the recorded change and creates nothing")
    ),
    request_body = RecordAutomationChange,
    responses(
        (status = 201, description = "Non-code change recorded through the API token and logged in Activity", body = RecordedAutomationChange),
        (status = 200, description = "Idempotent replay of a previously recorded change", body = RecordedAutomationChange),
        (status = 400, description = "Missing, repeated or invalid Idempotency-Key, or an invalid change, whose field `field` and `problem` name", body = InvalidFieldError),
        (status = 404, description = "Token routes are unavailable in public demo mode", body = ApiError),
        (status = 409, description = "idempotency_key_reused: key was sent before with a different payload", body = ApiError),
        (status = 413, description = "The body is too large", body = ApiError),
        (status = 422, description = "unknown_system", body = ApiError),
        (status = 500, description = "Change could not be recorded", body = ApiError)
    )
)]
pub async fn record(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<(StatusCode, Json<RecordedAutomationChange>), AppError> {
    let (mut tx, token) = api_tokens::guard(&state, &headers).await?;
    let key = idempotency_key(&headers)?;
    let body = body.map_err(refused_bytes)?;

    let mut request_value: Value = serde_json::from_slice(&body).map_err(|_| invalid())?;
    request_value.sort_all_objects();
    let canonical = serde_json::to_vec(&request_value).map_err(|_| invalid())?;
    let request_digest = Sha256::new()
        .chain_update(b"v1-change\0")
        .chain_update(&canonical)
        .finalize()
        .to_vec();

    let input: RecordAutomationChange = read_fields(&request_value)?;
    let fields = validate_change_fields(
        &input.title,
        &input.description,
        input.system_scope_entry_id.as_deref(),
        input.category,
        input.change_type,
        input.planned_at,
        input.risk_impact_note.as_deref(),
        input.testing_note.as_deref(),
        input.rollback_plan.as_deref(),
        input.linked_ticket_ref.as_deref(),
        input.checklist,
    )?;
    let external_ref = optional_bounded_text(input.external_ref.as_deref(), TICKET_REF_MAX)
        .in_field("externalRef")?;
    let actual_at = input
        .actual_at
        .map(valid_timestamp)
        .transpose()
        .in_field("actualAt")?;
    let implementation_notes =
        optional_bounded_text(input.implementation_notes.as_deref(), TEXT_MAX)
            .in_field("implementationNotes")?;
    if input.outcome.is_none() && (actual_at.is_some() || implementation_notes.is_some()) {
        return Err(missing_field("outcome"));
    }

    // Check existing submission for idempotent replay before mutating anything.
    if let Some((saved_digest, existing_id)) = sqlx::query_as::<_, (Vec<u8>, i64)>(
        "SELECT request_digest, change_id FROM change_record_api_submissions
         WHERE workspace_id = $1 AND api_token_id = $2 AND idempotency_key = $3",
    )
    .bind(&token.workspace_id)
    .bind(token.principal_id())
    .bind(&key)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?
    {
        if saved_digest != request_digest {
            return Err(conflict(ErrorCode::IdempotencyKeyReused));
        }
        let change = fetch_change(&mut tx, &token.workspace_id, existing_id, None)
            .await?
            .ok_or_else(not_found)?;
        tx.commit().await.map_err(database_unavailable)?;
        return Ok((StatusCode::OK, Json(RecordedAutomationChange { change })));
    }

    require_system_in_workspace(&mut tx, &token.workspace_id, fields.system_scope_entry_id).await?;

    let now: DateTime<Utc> = sqlx::query_scalar("SELECT statement_timestamp()")
        .fetch_one(&mut *tx)
        .await
        .map_err(database_unavailable)?;
    if actual_at.is_some_and(|at| !has_happened(at, now)) {
        return Err(invalid_field("actualAt"));
    }

    let (state, without_approval, emergency_window, emergency_due, recorded_actual_at) =
        if input.outcome.is_some() {
            let eff_actual = actual_at.unwrap_or(now);
            match fields.change_type {
                ChangeType::Normal => (
                    ChangeState::ImplementedWithoutApproval,
                    true,
                    None,
                    None,
                    Some(eff_actual),
                ),
                ChangeType::Standard => (
                    ChangeState::Implemented,
                    false,
                    None,
                    None,
                    Some(eff_actual),
                ),
                ChangeType::Emergency => {
                    let (window, due) =
                        match read_emergency_window_hours(&mut tx, &token.workspace_id).await? {
                            Some(hours) => {
                                let due = emergency_due_at(eff_actual, hours)?;
                                (Some(hours), Some(due))
                            }
                            None => (None, None),
                        };
                    (
                        ChangeState::Implemented,
                        false,
                        window,
                        due,
                        Some(eff_actual),
                    )
                }
            }
        } else if input.submit {
            let next = if fields.change_type == ChangeType::Standard {
                ChangeState::Approved
            } else {
                ChangeState::AwaitingApproval
            };
            (next, false, None, None, None)
        } else {
            (ChangeState::Draft, false, None, None, None)
        };

    let implemented_at = input.outcome.map(|_| now);
    let implemented_by = input.outcome.map(|_| token.actor_id.as_str());
    let submitted_at = (input.outcome.is_none() && input.submit).then_some(now);
    let submitted_by = (input.outcome.is_none() && input.submit).then_some(token.actor_id.as_str());

    let change_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO change_records (
             workspace_id, title, description, system_scope_entry_id, category, change_type,
             state, implemented_without_approval, requester_member_id, planned_at, actual_at,
             risk_impact_note, testing_note, rollback_plan, linked_ticket_ref, checklist_steps,
             source, source_name, imported_at, api_token_id, external_ref,
             submitted_at, submitted_by_member_id,
             implemented_at, implemented_by_member_id, outcome, implementation_notes,
             emergency_approval_window_hours, emergency_approval_due_at
         )
         VALUES (
             $1, $2, $3, $4, $5, $6,
             $7, $8, $9, $10, $11,
             $12, $13, $14, $15, $16,
             'automation_api', $17, $18, $19, $20,
             $21, $22,
             $23, $24, $25, $26,
             $27, $28
         )
         RETURNING id",
    )
    .bind(&token.workspace_id)
    .bind(&fields.title)
    .bind(&fields.description)
    .bind(fields.system_scope_entry_id)
    .bind(fields.category)
    .bind(fields.change_type)
    .bind(state)
    .bind(without_approval)
    .bind(&token.actor_id)
    .bind(fields.planned_at)
    .bind(recorded_actual_at)
    .bind(&fields.risk_impact_note)
    .bind(&fields.testing_note)
    .bind(&fields.rollback_plan)
    .bind(&fields.linked_ticket_ref)
    .bind(&fields.checklist)
    .bind(&token.name)
    .bind(now)
    .bind(token.principal_id())
    .bind(&external_ref)
    .bind(submitted_at)
    .bind(submitted_by)
    .bind(implemented_at)
    .bind(implemented_by)
    .bind(input.outcome)
    .bind(&implementation_notes)
    .bind(emergency_window)
    .bind(emergency_due)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_input)?;

    let recorded_key = sqlx::query_scalar::<_, i64>(
        "INSERT INTO change_record_api_submissions
             (workspace_id, api_token_id, idempotency_key, request_digest, change_id)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (workspace_id, api_token_id, idempotency_key) DO NOTHING
         RETURNING change_id",
    )
    .bind(&token.workspace_id)
    .bind(token.principal_id())
    .bind(&key)
    .bind(&request_digest)
    .bind(change_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_input)?;

    let (status, final_id) = match recorded_key {
        Some(id) => {
            append_history(
                &mut tx,
                &token.workspace_id,
                id,
                ChangeHistoryAction::ApiRecorded,
                &token.actor_id,
                None,
                state,
                Some(&format!("Recorded through API token {}", token.name)),
                None,
                None,
            )
            .await?;
            record_api_token_activity(
                &mut tx,
                &token.workspace_id,
                &token.actor_id,
                token.principal_id(),
            )
            .await?;
            tell::approvers(
                &mut tx,
                &token.workspace_id,
                &token.actor_id,
                id,
                "recorded",
            )
            .await?;
            (StatusCode::CREATED, id)
        }
        None => {
            // A concurrent request with the same Idempotency-Key committed first; drop our extra
            // change record and return the winning one if the digest matches.
            sqlx::query("DELETE FROM change_records WHERE workspace_id = $1 AND id = $2")
                .bind(&token.workspace_id)
                .bind(change_id)
                .execute(&mut *tx)
                .await
                .map_err(database_unavailable)?;
            let (saved_digest, existing_id) = sqlx::query_as::<_, (Vec<u8>, i64)>(
                "SELECT request_digest, change_id FROM change_record_api_submissions
                 WHERE workspace_id = $1 AND api_token_id = $2 AND idempotency_key = $3",
            )
            .bind(&token.workspace_id)
            .bind(token.principal_id())
            .bind(&key)
            .fetch_one(&mut *tx)
            .await
            .map_err(database_unavailable)?;
            if saved_digest != request_digest {
                return Err(conflict(ErrorCode::IdempotencyKeyReused));
            }
            (StatusCode::OK, existing_id)
        }
    };

    let change = fetch_change(&mut tx, &token.workspace_id, final_id, None)
        .await?
        .ok_or_else(not_found)?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok((status, Json(RecordedAutomationChange { change })))
}
