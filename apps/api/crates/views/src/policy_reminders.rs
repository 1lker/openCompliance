//! Manual policy acknowledgement reminders dispatched through the IAN-83 notification pipeline
//! (`POST /api/program/policies/{id}/distribution/rounds/{round_id}/remind`).

use std::{collections::HashSet, sync::Arc};

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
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

/// Maximum number of explicit recipient IDs accepted in a single reminder request.
const MAX_RECIPIENT_IDS: usize = 500;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReminderCounts {
    reminded: i64,
    already_reminded_today: i64,
    suppressed: i64,
    skipped_closed: i64,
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
    if values.len() > MAX_RECIPIENT_IDS {
        return Err(errors::invalid());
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

fn reminder_targets_digest(recipient_ids: Option<&[i64]>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"oc-policy-remind-targets-v1\0");
    match recipient_ids {
        None => hasher.update(b"all"),
        Some(ids) => {
            let mut sorted = ids.to_vec();
            sorted.sort_unstable();
            hasher.update(b"ids:");
            for (index, id) in sorted.iter().enumerate() {
                if index > 0 {
                    hasher.update(b",");
                }
                hasher.update(id.to_string().as_bytes());
            }
        }
    }
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn format_reminder_marker(
    request_id: &str,
    targets_digest: &str,
    counts: ReminderCounts,
) -> String {
    format!(
        "request_id={request_id}|targets={targets_digest}|counts={},{},{},{}",
        counts.reminded, counts.already_reminded_today, counts.suppressed, counts.skipped_closed
    )
}

fn parse_reminder_marker(detail: &str) -> Option<(&str, ReminderCounts)> {
    let mut parts = detail.split('|');
    let _req = parts.next()?.strip_prefix("request_id=")?;
    let targets = parts.next()?.strip_prefix("targets=")?;
    let counts_raw = parts.next()?.strip_prefix("counts=")?;
    if parts.next().is_some() {
        return None;
    }
    let mut nums = counts_raw.split(',');
    let reminded = nums.next()?.parse().ok()?;
    let already_reminded_today = nums.next()?.parse().ok()?;
    let suppressed = nums.next()?.parse().ok()?;
    let skipped_closed = nums.next()?.parse().ok()?;
    if nums.next().is_some() {
        return None;
    }
    Some((
        targets,
        ReminderCounts {
            reminded,
            already_reminded_today,
            suppressed,
            skipped_closed,
        },
    ))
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
        (status = 409, description = "Round is closed, policy is retired, revision is not in force, or requestId was reused", body = ApiError),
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
    let targets_digest = reminder_targets_digest(filter_ids.as_deref());
    let request_tag = format!("request_id={}", input.request_id);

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

    // Lock the round row for update before checking idempotency so concurrent reminder requests
    // on the same round serialize cleanly without double-counting or racing on requestId replay.
    let round_exists: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM policy_distribution_rounds
         WHERE workspace_id = $1 AND policy_id = $2 AND id = $3
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(policy_id)
    .bind(round_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if round_exists.is_none() {
        return Err(errors::not_found());
    }

    let previous_marker: Option<String> = sqlx::query_scalar(
        "SELECT detail
         FROM policy_distribution_events
         WHERE workspace_id = $1
           AND round_id = $2
           AND recipient_id IS NULL
           AND kind = 'recipient_reminded'
           AND actor_member_id = $3
           AND split_part(detail, '|', 1) = $4
         ORDER BY id ASC
         LIMIT 1",
    )
    .bind(&member.workspace_id)
    .bind(round_id)
    .bind(&member.member_id)
    .bind(&request_tag)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    if let Some(detail) = previous_marker {
        let Some((saved_targets, counts)) = parse_reminder_marker(&detail) else {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        };
        if saved_targets != targets_digest {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(RemindPolicyRoundResponse {
            access: member,
            reminded_count: counts.reminded,
            already_reminded_today_count: counts.already_reminded_today,
            suppressed_count: counts.suppressed,
            skipped_closed_count: counts.skipped_closed,
        }));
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
                // If only SMTP is configured and the member is inactive or has no contact email,
                // suppress without occupying the day's dedupe key so same-day retry works after
                // updating their contact address.
                if config.webhook.is_none() && config.smtp.is_some() {
                    let has_email: Option<bool> = sqlx::query_scalar(
                        "SELECT p.contact_email IS NOT NULL
                         FROM workspace_members m
                         LEFT JOIN workspace_member_profiles p USING (workspace_id, member_id)
                         WHERE m.workspace_id = $1 AND m.member_id = $2
                           AND p.deactivated_at IS NULL",
                    )
                    .bind(&member.workspace_id)
                    .bind(recipient_member_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(errors::database_unavailable)?;
                    if has_email != Some(true) {
                        suppressed_count += 1;
                        continue;
                    }
                }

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
                    }
                }
            }
            (_, None) | (None, Some(_)) => {
                // Never insert an email notification_deliveries row with recipient_member_id NULL
                // (enforced by 0068_notification_deliveries.sql), and do not increment
                // reminder_count or last_reminded_at on suppressed reminders so same-day retry
                // remains possible once channels or member accounts are configured.
                suppressed_count += 1;
            }
        }
    }

    let counts = ReminderCounts {
        reminded: reminded_count,
        already_reminded_today: already_reminded_today_count,
        suppressed: suppressed_count,
        skipped_closed: skipped_closed_count,
    };
    let marker = format_reminder_marker(&input.request_id, &targets_digest, counts);
    sqlx::query(
        "INSERT INTO policy_distribution_events
             (workspace_id, round_id, recipient_id, kind, detail, actor_member_id)
         VALUES ($1, $2, NULL, 'recipient_reminded', $3, $4)",
    )
    .bind(&member.workspace_id)
    .bind(round.round_id)
    .bind(&marker)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    if reminded_count > 0 {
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
    fn parse_recipient_ids_deduplicates_caps_batch_and_treats_empty_as_none() {
        assert_eq!(parse_recipient_ids(None).unwrap(), None);
        assert_eq!(parse_recipient_ids(Some(&[])).unwrap(), None);
        let ids = vec!["10".to_owned(), "2".to_owned(), "10".to_owned()];
        assert_eq!(parse_recipient_ids(Some(&ids)).unwrap(), Some(vec![10, 2]));

        let bad = vec!["01".to_owned()];
        let err = parse_recipient_ids(Some(&bad)).unwrap_err();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);

        let too_many: Vec<String> = (1..=(MAX_RECIPIENT_IDS + 1))
            .map(|n| n.to_string())
            .collect();
        let cap_err = parse_recipient_ids(Some(&too_many)).unwrap_err();
        assert_eq!(cap_err.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn reminder_marker_round_trips_and_hashes_targets_canonically() {
        let all = reminder_targets_digest(None);
        let a = reminder_targets_digest(Some(&[10, 2]));
        let b = reminder_targets_digest(Some(&[2, 10]));
        let c = reminder_targets_digest(Some(&[2]));
        assert_eq!(a, b);
        assert_ne!(a, all);
        assert_ne!(a, c);
        assert_eq!(a.len(), 64);

        let counts = ReminderCounts {
            reminded: 3,
            already_reminded_today: 1,
            suppressed: 2,
            skipped_closed: 4,
        };
        let marker = format_reminder_marker("rem_1", &a, counts);
        assert!(marker.len() <= 2000);
        let (parsed_targets, parsed_counts) = parse_reminder_marker(&marker).unwrap();
        assert_eq!(parsed_targets, a);
        assert_eq!(parsed_counts, counts);
        assert!(parse_reminder_marker("Reminder queued").is_none());
    }
}
