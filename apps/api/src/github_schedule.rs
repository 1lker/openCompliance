use std::time::Duration;

use axum::{
    Json,
    extract::{
        Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Acquire, Postgres, Transaction};
use utoipa::ToSchema;

use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    api_error,
    evidence_store::EvidenceStore,
    github_approval::Outcome,
    github_routes::{self, Connection},
    github_schedule_store::{self as schedules, Completion, Job, Scope},
    github_transport::WindowCaptures,
    github_window_store::{self as windows, WindowStoreError},
};

const PREPARE_TIMEOUT: Duration = Duration::from_secs(30);
const CAPTURE_TIMEOUT: Duration = Duration::from_secs(90);
const POLL_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Deserialize)]
pub(crate) struct HistoryQuery {
    before: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScheduleRequest {
    workspace_id: String,
    interval_hours: i32,
    enabled: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScheduleSettings {
    enabled: bool,
    interval_hours: i32,
    next_run_at: Option<DateTime<Utc>>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScheduleRun {
    id: String,
    due_at: DateTime<Utc>,
    observed_at: DateTime<Utc>,
    window_from: DateTime<Utc>,
    window_until: DateTime<Utc>,
    rule_version: String,
    result: Outcome,
    complete: bool,
    reason: Option<String>,
    check_ids: Vec<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScheduleResponse {
    workspace_id: String,
    member_id: String,
    configured: bool,
    schedule: Option<ScheduleSettings>,
    runs: Vec<ScheduleRun>,
    next_before: Option<String>,
}

#[utoipa::path(
    get,
    path = "/api/connectors/github/schedule",
    params(("before" = Option<String>, Query, description = "Return runs before this workspace run ID")),
    responses(
        (status = 200, description = "Workspace schedule and run history", body = ScheduleResponse),
        (status = 400, description = "Invalid history cursor", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 404, description = "Unavailable in public demo mode", body = ApiError),
        (status = 500, description = "Schedule history could not be read", body = ApiError)
    )
)]
pub(crate) async fn history(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<HistoryQuery>, QueryRejection>,
) -> Result<Json<ScheduleResponse>, ApiFailure> {
    let member = github_routes::operator(&state, &headers).await?;
    let invalid = || api_error(StatusCode::BAD_REQUEST, "invalid_schedule_cursor");
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query
        .before
        .map(|value| {
            value
                .parse::<i64>()
                .ok()
                .filter(|id| *id > 0 && value.bytes().all(|byte| byte.is_ascii_digit()))
                .ok_or_else(invalid)
        })
        .transpose()?;

    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    github_routes::require_same_operator(&mut tx, &state.access, &headers, &member).await?;
    let response = read_response(&state, &mut tx, member, before).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/api/connectors/github/schedule",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "Updated workspace schedule and run history", body = ScheduleResponse),
        (status = 400, description = "Invalid schedule configuration", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Scope, role, or request origin was refused", body = ApiError),
        (status = 404, description = "Connection unavailable for enabling", body = ApiError),
        (status = 429, description = "GitHub rate limited scope verification", body = ApiError),
        (status = 500, description = "Schedule could not be updated", body = ApiError),
        (status = 502, description = "GitHub scope verification failed", body = ApiError)
    )
)]
pub(crate) async fn configure(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<ScheduleResponse>, ApiFailure> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let Json(payload) =
        payload.map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_request"))?;
    if !(1..=168).contains(&payload.interval_hours) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_schedule_interval",
        ));
    }
    let member = github_routes::operator(&state, &headers).await?;
    if member.workspace_id != payload.workspace_id {
        return Err(github_routes::denied());
    }

    // The configured connection is available only under the OIDC policy.
    // Resolve its scope before opening the transaction that changes the schedule.
    let scope = if payload.enabled {
        let connection = github_routes::connection_for(&state, &member, &payload.workspace_id)?;
        let prepared = tokio::time::timeout(PREPARE_TIMEOUT, connection.prepare_window())
            .await
            .map_err(|_| api_error(StatusCode::BAD_GATEWAY, "source_timeout"))?
            .map_err(github_routes::source_error)?;
        Some(Scope {
            installation_id: connection.installation_id(),
            repository_id: prepared.repository_id,
        })
    } else {
        None
    };

    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    github_routes::require_same_operator(&mut tx, &state.access, &headers, &member).await?;
    schedules::configure(
        &mut tx,
        &member.workspace_id,
        scope,
        payload.interval_hours,
        payload.enabled,
    )
    .await
    .map_err(access::unavailable)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "github_schedule_configured",
        None,
    )
    .await
    .map_err(access::unavailable)?;
    let response = read_response(&state, &mut tx, member, None).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(response))
}

async fn read_response(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    member: Member,
    before: Option<i64>,
) -> Result<ScheduleResponse, ApiFailure> {
    let history = schedules::read(tx, &member.workspace_id, before)
        .await
        .map_err(access::unavailable)?;
    let configured = state
        .github
        .as_ref()
        .is_some_and(|connection| connection.workspace() == member.workspace_id);
    Ok(ScheduleResponse {
        workspace_id: member.workspace_id,
        member_id: member.member_id,
        configured,
        schedule: history.schedule.map(|schedule| ScheduleSettings {
            enabled: schedule.enabled,
            interval_hours: schedule.interval_hours,
            next_run_at: schedule.next_run_at,
        }),
        runs: history
            .runs
            .into_iter()
            .map(|run| ScheduleRun {
                id: run.id,
                due_at: run.due_at,
                observed_at: run.observed_at,
                window_from: run.window_from,
                window_until: run.window_until,
                rule_version: run.rule_version,
                result: run.result,
                complete: run.complete,
                reason: run.reason,
                check_ids: run.check_ids,
            })
            .collect(),
        next_before: history.next_before,
    })
}

pub(crate) async fn run(state: AppState) {
    if state.github.is_none() {
        return;
    }

    let mut tick = tokio::time::interval(POLL_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if run_once(&state).await.is_err() {
            tracing::warn!("Could not complete a scheduled GitHub check");
        }
    }
}

pub(crate) async fn run_once(state: &AppState) -> Result<bool, sqlx::Error> {
    let Some(connection) = state.github.as_deref() else {
        return Ok(false);
    };
    let Some(job) = schedules::claim(
        &state.pool,
        connection.workspace(),
        connection.installation_id(),
    )
    .await?
    else {
        return Ok(false);
    };

    let from = windows::checkpoint(
        &state.pool,
        &job.workspace,
        job.scope.installation_id,
        job.scope.repository_id,
    )
    .await?
    .unwrap_or(job.from);
    let (from, captured) = if from >= job.due_at {
        (job.from, Err("checkpoint_ahead"))
    } else {
        (from, collect(connection, &job, from).await)
    };

    let mut tx = state.pool.begin().await?;
    if !schedules::lock_claim(&mut tx, &job).await? {
        return Ok(false);
    }
    let completion = match captured {
        Ok(captured) => {
            record_window(
                &mut tx,
                state.evidence_store.as_ref(),
                connection,
                &job,
                from,
                captured,
            )
            .await?
        }
        Err(reason) => incomplete(from, reason),
    };
    schedules::finish(&mut tx, &job, completion).await?;
    tx.commit().await?;
    Ok(true)
}

async fn collect(
    connection: &Connection,
    job: &Job,
    from: DateTime<Utc>,
) -> Result<WindowCaptures, &'static str> {
    let prepared = tokio::time::timeout(PREPARE_TIMEOUT, connection.prepare_window())
        .await
        .map_err(|_| "source_timeout")?
        .map_err(|error| github_routes::source_status(error).1)?;
    if connection.installation_id() != job.scope.installation_id
        || prepared.repository_id != job.scope.repository_id
    {
        return Err("source_scope_changed");
    }
    tokio::time::timeout(
        CAPTURE_TIMEOUT,
        connection.capture_window(prepared, from, job.due_at),
    )
    .await
    .map_err(|_| "source_timeout")?
    .map_err(|error| github_routes::source_status(error).1)
}

fn incomplete(window_from: DateTime<Utc>, reason: &'static str) -> Completion {
    Completion {
        window_from,
        outcome: Outcome::InsufficientEvidence,
        complete: false,
        reason: Some(reason),
        check_ids: Vec::new(),
    }
}

async fn record_window(
    tx: &mut Transaction<'_, Postgres>,
    evidence_store: Option<&EvidenceStore>,
    connection: &Connection,
    job: &Job,
    from: DateTime<Utc>,
    captured: WindowCaptures,
) -> Result<Completion, sqlx::Error> {
    let mut write = tx.begin().await?;
    let recorded = match windows::record(
        &mut write,
        evidence_store,
        &job.workspace,
        job.scope.installation_id,
        &connection.repository(),
        from..job.due_at,
        captured,
    )
    .await
    {
        Ok(result) => result,
        Err(WindowStoreError::NonContiguous(_)) => {
            write.rollback().await?;
            return Ok(incomplete(from, "checkpoint_changed"));
        }
        Err(WindowStoreError::Storage) => {
            write.rollback().await?;
            return Ok(incomplete(from, "evidence_unavailable"));
        }
    };

    let Some(results) = available_results(
        &mut write,
        evidence_store,
        &job.workspace,
        &recorded.check_ids,
    )
    .await?
    else {
        write.rollback().await?;
        return Ok(incomplete(from, "evidence_unavailable"));
    };
    write.commit().await?;
    let reason = if recorded.complete && recorded.check_ids.is_empty() {
        Some("no_changes")
    } else {
        recorded
            .failure
            .map(|error| github_routes::source_status(error).1)
    };
    Ok(Completion {
        window_from: from,
        outcome: aggregate(recorded.complete, &results),
        complete: recorded.complete,
        reason,
        check_ids: recorded.check_ids,
    })
}

async fn available_results(
    tx: &mut Transaction<'_, Postgres>,
    evidence_store: Option<&EvidenceStore>,
    workspace: &str,
    check_ids: &[String],
) -> Result<Option<Vec<Outcome>>, sqlx::Error> {
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT checks.status::text, capture.artifact_digest
         FROM checks JOIN github_change_captures capture
           ON capture.workspace_id = checks.workspace_id AND capture.check_id = checks.id
         WHERE checks.workspace_id = $1 AND checks.id = ANY($2)",
    )
    .bind(workspace)
    .bind(check_ids)
    .fetch_all(&mut **tx)
    .await?;
    if rows.len() != check_ids.len() {
        return Ok(None);
    }

    let mut artifacts = Vec::new();
    let mut results = Vec::with_capacity(rows.len());
    for (status, artifact) in rows {
        results.push(match status.as_str() {
            "passed" => Outcome::Passed,
            "failed" => Outcome::Failed,
            "insufficient_evidence" => Outcome::InsufficientEvidence,
            _ => return Ok(None),
        });
        artifacts.extend(artifact);
    }
    if !artifacts.is_empty() {
        let Some(store) = evidence_store else {
            return Ok(None);
        };
        for digest in artifacts {
            if store.read(&digest).await.is_err() {
                return Ok(None);
            }
        }
    }
    Ok(Some(results))
}

fn aggregate(complete: bool, outcomes: &[Outcome]) -> Outcome {
    if outcomes.contains(&Outcome::Failed) {
        Outcome::Failed
    } else if complete
        && !outcomes.is_empty()
        && outcomes.iter().all(|outcome| *outcome == Outcome::Passed)
    {
        Outcome::Passed
    } else {
        Outcome::InsufficientEvidence
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheduled_pass_requires_complete_coverage_and_evidence() {
        assert_eq!(aggregate(true, &[]), Outcome::InsufficientEvidence);
        assert_eq!(
            aggregate(false, &[Outcome::Passed]),
            Outcome::InsufficientEvidence
        );
        assert_eq!(aggregate(true, &[Outcome::Passed]), Outcome::Passed);
        assert_eq!(
            aggregate(true, &[Outcome::Passed, Outcome::InsufficientEvidence]),
            Outcome::InsufficientEvidence,
        );
        assert_eq!(
            aggregate(false, &[Outcome::Passed, Outcome::Failed]),
            Outcome::Failed
        );
    }
}
