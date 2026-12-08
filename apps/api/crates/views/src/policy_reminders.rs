//! Manual policy acknowledgement reminders dispatched through the IAN-83 notification pipeline
//! (`POST /api/program/policies/{id}/distribution/rounds/{round_id}/remind`).

use std::{collections::HashSet, sync::Arc};

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::policies::distribution,
    errors,
    notifications::{
        self,
        message::Message,
        worker::{self, BeforeSetup, QueueOutcome},
    },
    validation,
};

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RemindPolicyRoundRequest {
    pub workspace_id: String,
    pub member_id: String,
    pub request_id: String,
    /// Optional subset of recipient row IDs in this round to remind. When omitted or empty,
    /// reminds every currently pending or overdue recipient in the round.
    #[serde(default)]
    pub recipient_ids: Option<Vec<String>>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RemindPolicyRoundResponse {
    pub access: Member,
    pub reminded_count: i64,
    pub already_reminded_today_count: i64,
    pub suppressed_count: i64,
    pub skipped_closed_count: i64,
}

fn bind_actor(
    member: &Member,
    workspace: &str,
    actor: &str,
    request_id: &str,
) -> Result<(), AppError> {
    if member.workspace_id != workspace {
        return Err(errors::not_found());
    }
    if member.member_id != actor {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    if !validation::valid_id(request_id) {
        return Err(errors::invalid());
    }
    Ok(())
}

fn parse_recipient_ids(raw: Option<&[String]>) -> Result<Option<Vec<i64>>, AppError> {
    let Some(values) = raw else {
        return Ok(None);
    };
    if values.is_empty() {
        return Ok(None);
    }
    let mut seen = HashSet::with_capacity(values.len());
    let mut parsed = Vec::with_capacity(values.len());
    for value in values {
        let id = validation::positive_id(value)?;
        if seen.insert(id) {
            parsed.push(id);
        }
    }
    Ok(Some(parsed))
}

#[utoipa::path(
    post,
    path = "/api/program/policies/{id}/distribution/rounds/{round_id}/remind",
    operation_id = "remindPolicyDistributionRound",
    params(
        ("id" = String, Path, description = "Policy ID"),
        ("round_id" = String, Path, description = "Open distribution round ID")
    ),
    request_body = RemindPolicyRoundRequest,
    responses(
        (status = 200, description = "Reminder dispatch summary for eligible open recipients in the round", body = RemindPolicyRoundResponse),
        (status = 400, description = "Invalid policy ID, round ID, or request payload", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role, or actor binding refused", body = ApiError),
        (status = 404, description = "Policy, round, or recipient unavailable in this scope", body = ApiError),
        (status = 409, description = "Round is closed or policy is retired", body = ApiError),
        (status = 500, description = "Reminders could not be queued", body = ApiError)
    )
)]
pub async fn remind_round(
    State(state): State<AppState>,
    Path((id, round_id)): Path<(String, String)>,
    headers: HeaderMap,
    config: Option<Extension<Arc<notifications::config::Config>>>,
    payload: Result<Json<RemindPolicyRoundRequest>, JsonRejection>,
) -> Result<Json<RemindPolicyRoundResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let policy_id = validation::positive_id(&id)?;
    let round_id = validation::positive_id(&round_id)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let filter_ids = parse_recipient_ids(input.recipient_ids.as_deref())?;

    let retired: Option<bool> = sqlx::query_scalar(
        "SELECT retired_at IS NOT NULL FROM program_policies
         WHERE workspace_id = $1 AND id = $2 FOR SHARE",
    )
    .bind(&member.workspace_id)
    .bind(policy_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    match retired {
        None => return Err(errors::not_found()),
        Some(true) => return Err(errors::conflict(ErrorCode::PolicyRetired)),
        Some(false) => {}
    }

    let round = distribution::load_remindable_round_in_tx(
        &mut tx,
        &member.workspace_id,
        policy_id,
        round_id,
        filter_ids.as_deref(),
    )
    .await?;

    let config = config.map(|Extension(config)| config);
    let mut reminded_count = 0_i64;
    let mut already_reminded_today_count = 0_i64;
    let mut suppressed_count = 0_i64;
    let mut skipped_closed_count = 0_i64;

    for recipient in &round.recipients {
        if !recipient.open {
            skipped_closed_count += 1;
            continue;
        }
        if recipient
            .last_reminded_at
            .is_some_and(|at| at.date_naive() == round.today_utc)
        {
            already_reminded_today_count += 1;
            continue;
        }

        match (config.as_deref(), recipient.member_id.as_deref()) {
            (Some(config), Some(recipient_member_id)) => {
                let message = Message::PolicyAcknowledgementReminder {
                    policy_id: round.policy_id,
                    policy_title: round.policy_title.clone(),
                    revision: round.revision,
                    due_on: recipient.due_on,
                    overdue: recipient.overdue,
                    assignment_id: recipient.assignment_id,
                };
                let key = format!(
                    "policy-ack-reminder:{}:{}:{}",
                    round.round_id, recipient.id, round.today_utc
                );
                let outcome = worker::queue_for(
                    &mut tx,
                    config,
                    &member.workspace_id,
                    recipient_member_id,
                    &key,
                    &message,
                    BeforeSetup::default(),
                )
                .await
                .map_err(errors::database_unavailable)?;

                match outcome {
                    QueueOutcome::Deduped => {
                        already_reminded_today_count += 1;
                    }
                    QueueOutcome::Queued => {
                        reminded_count += 1;
                        distribution::record_recipient_reminded_in_tx(
                            &mut tx,
                            &member.workspace_id,
                            round.round_id,
                            recipient.id,
                            &member.member_id,
                            "Reminder queued",
                        )
                        .await?;
                    }
                    QueueOutcome::Suppressed => {
                        suppressed_count += 1;
                        distribution::record_recipient_reminded_in_tx(
                            &mut tx,
                            &member.workspace_id,
                            round.round_id,
                            recipient.id,
                            &member.member_id,
                            "Reminder suppressed: no deliverable notification channel for recipient",
                        )
                        .await?;
                    }
                }
            }
            (_, None) => {
                // Never insert an email notification_deliveries row with recipient_member_id NULL
                // (enforced by 0068_notification_deliveries.sql).
                suppressed_count += 1;
                distribution::record_recipient_reminded_in_tx(
                    &mut tx,
                    &member.workspace_id,
                    round.round_id,
                    recipient.id,
                    &member.member_id,
                    "Reminder suppressed: recipient has no workspace member account",
                )
                .await?;
            }
            (None, Some(_)) => {
                suppressed_count += 1;
                distribution::record_recipient_reminded_in_tx(
                    &mut tx,
                    &member.workspace_id,
                    round.round_id,
                    recipient.id,
                    &member.member_id,
                    "Reminder suppressed: notification channels are not configured",
                )
                .await?;
            }
        }
    }

    if reminded_count > 0 || suppressed_count > 0 {
        distribution::record_round_reminded_access_event_in_tx(
            &mut tx,
            &member,
            round.policy_id,
            round.revision,
        )
        .await?;
    }

    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RemindPolicyRoundResponse {
        access: member,
        reminded_count,
        already_reminded_today_count,
        suppressed_count,
        skipped_closed_count,
    }))
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use super::*;
    use crate::access::Role;

    #[test]
    fn bind_actor_rejects_cross_workspace_actor_mismatch_and_bad_request_id() {
        let member = Member::new("ws-1", "priya", Role::Operator, &[]);
        bind_actor(&member, "ws-1", "priya", "req-1").unwrap();

        let wrong_ws = bind_actor(&member, "ws-2", "priya", "req-1").unwrap_err();
        assert_eq!(wrong_ws.status(), StatusCode::NOT_FOUND);

        let wrong_actor = bind_actor(&member, "ws-1", "other", "req-1").unwrap_err();
        assert_eq!(wrong_actor.status(), StatusCode::FORBIDDEN);
        assert_eq!(wrong_actor.code(), ErrorCode::SessionBindingMismatch);

        let bad_req = bind_actor(&member, "ws-1", "priya", "BAD REQ").unwrap_err();
        assert_eq!(bad_req.status(), StatusCode::BAD_REQUEST);
        assert_eq!(bad_req.code(), ErrorCode::InvalidRequest);
    }

    #[test]
    fn parse_recipient_ids_deduplicates_and_treats_empty_as_none() {
        assert_eq!(parse_recipient_ids(None).unwrap(), None);
        assert_eq!(parse_recipient_ids(Some(&[])).unwrap(), None);
        let ids = vec!["10".to_owned(), "2".to_owned(), "10".to_owned()];
        assert_eq!(parse_recipient_ids(Some(&ids)).unwrap(), Some(vec![10, 2]));

        let bad = vec!["01".to_owned()];
        let err = parse_recipient_ids(Some(&bad)).unwrap_err();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);
    }
}
