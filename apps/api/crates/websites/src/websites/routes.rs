//! Administrator routes of the Websites screen. Private mode only; every other role gets 403.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{
        Path, State,
        rejection::{JsonRejection, PathRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use utoipa::ToSchema;

use super::{
    catalog,
    reader::{WebsiteReader, host_name},
    rules::ALL,
    run::execute,
    store::{self, Added, Trigger},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connector_contract::schedule::INTERVAL_HOURS,
    errors,
};

const WEBSITE_ADDED: &str = "website_added";
const WEBSITE_REMOVED: &str = "website_removed";
const SCHEDULE_CHANGED: &str = "website_schedule_changed";

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WebsiteObservation {
    label: String,
    detail: String,
    source: String,
    observed_at: DateTime<Utc>,
}

/// One rule's latest result for one website.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WebsiteResult {
    rule_id: &'static str,
    title: &'static str,
    statement: &'static str,
    how_to_fix: &'static str,
    /// passed, failed, insufficient_evidence or not_applicable.
    outcome: String,
    /// complete, partial or unknown: whether every lookup the result needed was answered.
    coverage: String,
    description: String,
    checked_at: DateTime<Utc>,
    observations: Vec<WebsiteObservation>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Website {
    name: String,
    last_checked_at: Option<DateTime<Utc>>,
    added_at: DateTime<Utc>,
    results: Vec<WebsiteResult>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WebsiteSchedule {
    interval_hours: i32,
    next_run_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WebsiteRun {
    finished_at: DateTime<Utc>,
    /// False when a lookup of the run failed or timed out.
    complete: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Websites {
    access: Member,
    websites: Vec<Website>,
    /// Null until the operator saves a schedule and again once they turn it off; nothing runs on its own then.
    schedule: Option<WebsiteSchedule>,
    /// True while a run, scheduled or started with Run now, is reading the websites.
    running: bool,
    last_run: Option<WebsiteRun>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AddWebsite {
    /// The host name, such as www.example.com.
    name: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetWebsiteSchedule {
    interval_hours: i32,
}

/// The reader the server layers onto every request. A handler takes it after the guard has
/// admitted the caller.
fn installed(
    reader: Option<Extension<Arc<dyn WebsiteReader>>>,
) -> Result<Arc<dyn WebsiteReader>, AppError> {
    reader
        .map(|Extension(reader)| reader)
        .ok_or_else(|| AppError::internal(ErrorCode::WebsiteReaderUnavailable))
}

async fn read(tx: &mut Transaction<'_, Postgres>, member: Member) -> Result<Websites, AppError> {
    let workspace = member.workspace_id.clone();
    let listed = store::websites(tx, &workspace)
        .await
        .map_err(errors::database_unavailable)?;
    let mut results = store::latest_results(tx, &workspace)
        .await
        .map_err(errors::database_unavailable)?;
    let state = store::schedule(tx, &workspace)
        .await
        .map_err(errors::database_unavailable)?;
    let last_run = store::last_run(tx, &workspace)
        .await
        .map_err(errors::database_unavailable)?;
    let listed = listed
        .into_iter()
        .map(|stored| {
            let mut mine: Vec<(usize, WebsiteResult)> = results
                .iter_mut()
                .filter(|result| result.website == stored.name)
                .filter_map(|result| {
                    let rule = catalog::rule_of(&result.rule_id)?;
                    let entry = catalog::entry(rule);
                    let order = ALL.iter().position(|candidate| *candidate == rule)?;
                    Some((
                        order,
                        WebsiteResult {
                            rule_id: entry.rule.id,
                            title: entry.rule.title,
                            statement: entry.rule.statement,
                            how_to_fix: entry.how_to_fix,
                            outcome: result.status.clone(),
                            coverage: result.coverage.clone(),
                            description: result.description.clone(),
                            checked_at: result.checked_at,
                            observations: std::mem::take(&mut result.observations)
                                .into_iter()
                                .map(|observation| WebsiteObservation {
                                    label: observation.label,
                                    detail: observation.detail,
                                    source: observation.source,
                                    observed_at: observation.observed_at,
                                })
                                .collect(),
                        },
                    ))
                })
                .collect();
            mine.sort_by_key(|(order, _)| *order);
            Website {
                name: stored.name,
                last_checked_at: stored.last_checked_at,
                added_at: stored.added_at,
                results: mine.into_iter().map(|(_, result)| result).collect(),
            }
        })
        .collect();
    Ok(Websites {
        access: member,
        websites: listed,
        schedule: state.schedule.map(|schedule| WebsiteSchedule {
            interval_hours: schedule.interval_hours,
            next_run_at: schedule.next_due_at,
        }),
        running: state.running,
        last_run: last_run.map(|run| WebsiteRun {
            finished_at: run.finished_at,
            complete: run.complete,
        }),
    })
}

async fn record_event(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    kind: &str,
) -> Result<(), AppError> {
    access::event(tx, &member.workspace_id, &member.member_id, kind, None)
        .await
        .map_err(errors::database_unavailable)
}

#[utoipa::path(
    get,
    path = "/api/websites",
    operation_id = "listWebsites",
    responses(
        (status = 200, description = "The listed websites with each rule's latest result, the schedule and the last run", body = Websites),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 500, description = "The websites could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Websites>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let view = read(&mut tx, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(view))
}

#[utoipa::path(
    post,
    path = "/api/websites",
    operation_id = "addWebsite",
    request_body = AddWebsite,
    responses(
        (status = 200, description = "The website is listed; Run now reads it", body = Websites),
        (status = 400, description = "The name is not a public host name", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access is required, or the request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 409, description = "The website is already listed, or the workspace lists the most it may", body = ApiError),
        (status = 500, description = "The website could not be saved", body = ApiError)
    )
)]
pub async fn add_website(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<AddWebsite>, JsonRejection>,
) -> Result<Json<Websites>, AppError> {
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    let name =
        host_name(&payload.name).ok_or_else(|| errors::invalid_code(ErrorCode::InvalidHostName))?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    match store::add(&mut tx, &member.workspace_id, &member.member_id, &name)
        .await
        .map_err(errors::database_input)?
    {
        Added::Listed => {}
        Added::AlreadyListed => return Err(errors::conflict(ErrorCode::WebsiteAlreadyListed)),
        Added::LimitReached => return Err(errors::conflict(ErrorCode::WebsiteLimitReached)),
    }
    record_event(&mut tx, &member, WEBSITE_ADDED).await?;
    let view = read(&mut tx, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(view))
}

#[utoipa::path(
    delete,
    path = "/api/websites/{name}",
    operation_id = "removeWebsite",
    params(("name" = String, Path, description = "The listed host name")),
    responses(
        (status = 200, description = "The website is no longer listed; its recorded results stay in the checks", body = Websites),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access is required, or the request origin was refused", body = ApiError),
        (status = 404, description = "The website is not listed, or unavailable in the public demo", body = ApiError),
        (status = 500, description = "The website could not be removed", body = ApiError)
    )
)]
pub async fn remove_website(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<Websites>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Path(name) = path.map_err(|_| errors::not_found())?;
    if !store::remove(&mut tx, &member.workspace_id, &name)
        .await
        .map_err(errors::database_input)?
    {
        return Err(errors::not_found());
    }
    record_event(&mut tx, &member, WEBSITE_REMOVED).await?;
    let view = read(&mut tx, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(view))
}

#[utoipa::path(
    put,
    path = "/api/websites/schedule",
    operation_id = "setWebsiteSchedule",
    request_body = SetWebsiteSchedule,
    responses(
        (status = 200, description = "The schedule is saved and its first run is due one interval after the last run, or after now when there was none", body = Websites),
        (status = 400, description = "The interval is outside 1 to 168 hours", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access is required, or the request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 500, description = "The schedule could not be saved", body = ApiError)
    )
)]
pub async fn set_schedule(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<SetWebsiteSchedule>, JsonRejection>,
) -> Result<Json<Websites>, AppError> {
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    let (mut tx, member) = access::guard(&state, &headers).await?;
    store::save_schedule(&mut tx, &member.workspace_id, payload.interval_hours)
        .await
        .map_err(errors::database_input)?;
    record_event(&mut tx, &member, SCHEDULE_CHANGED).await?;
    let view = read(&mut tx, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(view))
}

#[utoipa::path(
    delete,
    path = "/api/websites/schedule",
    operation_id = "clearWebsiteSchedule",
    responses(
        (status = 200, description = "The schedule is off, or was never on; the listed websites and their results stay and Run now still reads them", body = Websites),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access is required, or the request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 500, description = "The schedule could not be turned off", body = ApiError)
    )
)]
pub async fn clear_schedule(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Websites>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    if store::clear_schedule(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
    {
        record_event(&mut tx, &member, SCHEDULE_CHANGED).await?;
    }
    let view = read(&mut tx, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(view))
}

#[utoipa::path(
    post,
    path = "/api/websites/run",
    operation_id = "runWebsites",
    responses(
        (status = 202, description = "A run of every listed website has started; the state shows it running", body = Websites),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access is required, or the request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 409, description = "No website is listed, or a run is already in progress", body = ApiError),
        (status = 500, description = "The run could not be started", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    reader: Option<Extension<Arc<dyn WebsiteReader>>>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Websites>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let reader = installed(reader)?;
    let listed = store::websites(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    if listed.is_empty() {
        return Err(errors::conflict(ErrorCode::NoWebsiteListed));
    }
    let Some(claim) = store::claim_now(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
    else {
        return Err(errors::conflict(ErrorCode::RunInProgress));
    };
    let view = read(&mut tx, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let pool = state.pool.clone();
    tokio::spawn(async move {
        if execute(&pool, reader.as_ref(), &claim, Trigger::Manual)
            .await
            .is_err()
        {
            tracing::warn!("Could not complete a website run");
        }
    });
    Ok((StatusCode::ACCEPTED, Json(view)))
}
