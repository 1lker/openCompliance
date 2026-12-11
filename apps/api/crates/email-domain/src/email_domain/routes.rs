//! Operator routes of the email domains screen. Private mode only; every other role gets 403.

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
    records::{domain_valid, selector_valid},
    resolver::DnsResolver,
    rules::{ALL, Domain},
    run::{deadline, execute},
    store::{self, Trigger},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connector_contract::schedule::INTERVAL_HOURS,
    errors,
};

const DOMAIN_ADDED: &str = "email_domain_added";
const DOMAIN_UPDATED: &str = "email_domain_updated";
const DOMAIN_REMOVED: &str = "email_domain_removed";
const SCHEDULE_CHANGED: &str = "email_domain_schedule_changed";

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EmailDomainObservation {
    label: String,
    detail: String,
    source: String,
    observed_at: DateTime<Utc>,
}

/// One rule's latest result for one domain.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EmailDomainResult {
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
    observations: Vec<EmailDomainObservation>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EmailDomain {
    name: String,
    sends_mail: bool,
    selectors: Vec<String>,
    /// validated, not_signed or not_determinable; null before the first run.
    dnssec: Option<String>,
    last_checked_at: Option<DateTime<Utc>>,
    added_at: DateTime<Utc>,
    results: Vec<EmailDomainResult>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EmailDomainSchedule {
    interval_hours: i32,
    next_run_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EmailDomainRun {
    finished_at: DateTime<Utc>,
    /// False when a lookup of the run failed or timed out.
    complete: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EmailDomains {
    access: Member,
    /// The resolver the records are read through.
    resolver: String,
    domains: Vec<EmailDomain>,
    /// Null until the operator saves a schedule and again once they turn it off; nothing runs on its own then.
    schedule: Option<EmailDomainSchedule>,
    /// True while a run, scheduled or started with Run now, is reading the domains.
    running: bool,
    last_run: Option<EmailDomainRun>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AddEmailDomain {
    /// The domain, such as example.com.
    name: String,
    /// False for a parked domain that never sends mail.
    sends_mail: bool,
    /// DKIM selectors the domain signs with; none for a parked domain.
    selectors: Vec<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateEmailDomain {
    /// False for a parked domain that never sends mail.
    sends_mail: bool,
    /// DKIM selectors the domain signs with; none for a parked domain.
    selectors: Vec<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetEmailDomainSchedule {
    interval_hours: i32,
}

/// The resolver the server layers onto every request. A handler takes it after the guard has
/// admitted the caller.
fn installed(
    resolver: Option<Extension<Arc<dyn DnsResolver>>>,
) -> Result<Arc<dyn DnsResolver>, AppError> {
    resolver
        .map(|Extension(resolver)| resolver)
        .ok_or_else(|| AppError::internal(ErrorCode::ResolverUnavailable))
}

async fn read(
    tx: &mut Transaction<'_, Postgres>,
    member: Member,
    resolver: &dyn DnsResolver,
) -> Result<EmailDomains, AppError> {
    let workspace = member.workspace_id.clone();
    let domains = store::domains(tx, &workspace)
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
    let domains = domains
        .into_iter()
        .map(|stored| {
            let found = results
                .iter_mut()
                .filter(|result| result.domain == stored.domain.name);
            let mut mine: Vec<(usize, EmailDomainResult)> = found
                .filter_map(|result| {
                    let rule = catalog::rule_of(&result.rule_id)?;
                    if !rule.applies(&stored.domain) {
                        return None;
                    }
                    let entry = catalog::entry(rule);
                    let order = ALL.iter().position(|candidate| *candidate == rule)?;
                    Some((
                        order,
                        EmailDomainResult {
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
                                .map(|observation| EmailDomainObservation {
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
            EmailDomain {
                name: stored.domain.name,
                sends_mail: stored.domain.sends_mail,
                selectors: stored.domain.selectors,
                dnssec: stored.dnssec.map(|status| status.as_str().to_owned()),
                last_checked_at: stored.last_checked_at,
                added_at: stored.added_at,
                results: mine.into_iter().map(|(_, result)| result).collect(),
            }
        })
        .collect();
    Ok(EmailDomains {
        access: member,
        resolver: resolver.describe().to_owned(),
        domains,
        schedule: state.schedule.map(|schedule| EmailDomainSchedule {
            interval_hours: schedule.interval_hours,
            next_run_at: schedule.next_due_at,
        }),
        running: state.running,
        last_run: last_run.map(|run| EmailDomainRun {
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
    path = "/api/email-domains",
    operation_id = "listEmailDomains",
    responses(
        (status = 200, description = "The listed email domains with each rule's latest result, the schedule and the last run", body = EmailDomains),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 500, description = "The domains could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    resolver: Option<Extension<Arc<dyn DnsResolver>>>,
    headers: HeaderMap,
) -> Result<Json<EmailDomains>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let resolver = installed(resolver)?;
    let view = read(&mut tx, member, resolver.as_ref()).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(view))
}

#[utoipa::path(
    post,
    path = "/api/email-domains",
    operation_id = "addEmailDomain",
    request_body = AddEmailDomain,
    responses(
        (status = 200, description = "The domain is listed; Run now reads it", body = EmailDomains),
        (status = 400, description = "The domain or a selector is not a valid DNS name", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access is required, or the request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 409, description = "The domain is already listed", body = ApiError),
        (status = 500, description = "The domain could not be saved", body = ApiError)
    )
)]
pub async fn add_domain(
    State(state): State<AppState>,
    resolver: Option<Extension<Arc<dyn DnsResolver>>>,
    headers: HeaderMap,
    payload: Result<Json<AddEmailDomain>, JsonRejection>,
) -> Result<Json<EmailDomains>, AppError> {
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    let domain =
        validated(payload).ok_or_else(|| errors::invalid_code(ErrorCode::InvalidDomain))?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let resolver = installed(resolver)?;
    if !store::add(&mut tx, &member.workspace_id, &member.member_id, &domain)
        .await
        .map_err(errors::database_input)?
    {
        return Err(errors::conflict(ErrorCode::DomainAlreadyListed));
    }
    record_event(&mut tx, &member, DOMAIN_ADDED).await?;
    let view = read(&mut tx, member, resolver.as_ref()).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(view))
}

/// Selectors lowercased, trimmed, deduplicated and checked against `name`; None when any
/// selector is not valid DNS or a parked domain carries selectors.
fn validated_selectors(
    name: &str,
    sends_mail: bool,
    raw_selectors: &[String],
) -> Option<Vec<String>> {
    let mut selectors: Vec<String> = Vec::new();
    for selector in raw_selectors {
        let selector = selector.trim().to_ascii_lowercase();
        if selector.is_empty() {
            continue;
        }
        if !selector_valid(&selector, name) {
            return None;
        }
        if !selectors.contains(&selector) {
            selectors.push(selector);
        }
    }
    if !sends_mail && !selectors.is_empty() {
        return None;
    }
    Some(selectors)
}

/// The domain a request names, lowercased and checked; None when any name is not valid DNS.
fn validated(payload: AddEmailDomain) -> Option<Domain> {
    let name = payload
        .name
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if !domain_valid(&name) {
        return None;
    }
    let selectors = validated_selectors(&name, payload.sends_mail, &payload.selectors)?;
    Some(Domain {
        name,
        sends_mail: payload.sends_mail,
        selectors,
    })
}

#[utoipa::path(
    put,
    path = "/api/email-domains/{name}",
    operation_id = "updateEmailDomain",
    params(("name" = String, Path, description = "The listed domain")),
    request_body = UpdateEmailDomain,
    responses(
        (status = 200, description = "The domain settings are updated; the next run reads them", body = EmailDomains),
        (status = 400, description = "A selector is not a valid DNS name, or a parked domain lists selectors", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access is required, or the request origin was refused", body = ApiError),
        (status = 404, description = "The domain is not listed, or unavailable in the public demo", body = ApiError),
        (status = 500, description = "The domain could not be updated", body = ApiError)
    )
)]
pub async fn update_domain(
    State(state): State<AppState>,
    resolver: Option<Extension<Arc<dyn DnsResolver>>>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<UpdateEmailDomain>, JsonRejection>,
) -> Result<Json<EmailDomains>, AppError> {
    let Path(name) = path.map_err(|_| errors::not_found())?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    let selectors = validated_selectors(&name, payload.sends_mail, &payload.selectors)
        .ok_or_else(|| errors::invalid_code(ErrorCode::InvalidDomain))?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let resolver = installed(resolver)?;
    match store::update(
        &mut tx,
        &member.workspace_id,
        &name,
        payload.sends_mail,
        &selectors,
    )
    .await
    .map_err(errors::database_input)?
    {
        store::UpdateOutcome::NotFound => return Err(errors::not_found()),
        store::UpdateOutcome::Unchanged => {}
        store::UpdateOutcome::Updated => {
            record_event(&mut tx, &member, DOMAIN_UPDATED).await?;
        }
    }
    let view = read(&mut tx, member, resolver.as_ref()).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(view))
}

#[utoipa::path(
    delete,
    path = "/api/email-domains/{name}",
    operation_id = "removeEmailDomain",
    params(("name" = String, Path, description = "The listed domain")),
    responses(
        (status = 200, description = "The domain is no longer listed; its recorded results stay in the checks", body = EmailDomains),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access is required, or the request origin was refused", body = ApiError),
        (status = 404, description = "The domain is not listed, or unavailable in the public demo", body = ApiError),
        (status = 500, description = "The domain could not be removed", body = ApiError)
    )
)]
pub async fn remove_domain(
    State(state): State<AppState>,
    resolver: Option<Extension<Arc<dyn DnsResolver>>>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<EmailDomains>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let resolver = installed(resolver)?;
    let Path(name) = path.map_err(|_| errors::not_found())?;
    if !store::remove(&mut tx, &member.workspace_id, &name)
        .await
        .map_err(errors::database_input)?
    {
        return Err(errors::not_found());
    }
    record_event(&mut tx, &member, DOMAIN_REMOVED).await?;
    let view = read(&mut tx, member, resolver.as_ref()).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(view))
}

#[utoipa::path(
    put,
    path = "/api/email-domains/schedule",
    operation_id = "setEmailDomainSchedule",
    request_body = SetEmailDomainSchedule,
    responses(
        (status = 200, description = "The schedule is saved and its first run is due one interval after the last run, or after now when there was none", body = EmailDomains),
        (status = 400, description = "The interval is outside 1 to 168 hours", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access is required, or the request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 500, description = "The schedule could not be saved", body = ApiError)
    )
)]
pub async fn set_schedule(
    State(state): State<AppState>,
    resolver: Option<Extension<Arc<dyn DnsResolver>>>,
    headers: HeaderMap,
    payload: Result<Json<SetEmailDomainSchedule>, JsonRejection>,
) -> Result<Json<EmailDomains>, AppError> {
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let resolver = installed(resolver)?;
    store::save_schedule(&mut tx, &member.workspace_id, payload.interval_hours)
        .await
        .map_err(errors::database_input)?;
    record_event(&mut tx, &member, SCHEDULE_CHANGED).await?;
    let view = read(&mut tx, member, resolver.as_ref()).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(view))
}

#[utoipa::path(
    delete,
    path = "/api/email-domains/schedule",
    operation_id = "clearEmailDomainSchedule",
    responses(
        (status = 200, description = "The schedule is off, or was never on; the listed domains and their results stay and Run now still reads them", body = EmailDomains),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access is required, or the request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 500, description = "The schedule could not be turned off", body = ApiError)
    )
)]
pub async fn clear_schedule(
    State(state): State<AppState>,
    resolver: Option<Extension<Arc<dyn DnsResolver>>>,
    headers: HeaderMap,
) -> Result<Json<EmailDomains>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let resolver = installed(resolver)?;
    if store::clear_schedule(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
    {
        record_event(&mut tx, &member, SCHEDULE_CHANGED).await?;
    }
    let view = read(&mut tx, member, resolver.as_ref()).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(view))
}

#[utoipa::path(
    post,
    path = "/api/email-domains/run",
    operation_id = "runEmailDomains",
    responses(
        (status = 202, description = "A run of every listed domain has started; the state shows it running", body = EmailDomains),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access is required, or the request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 409, description = "No domain is listed, or a run is already in progress", body = ApiError),
        (status = 500, description = "The run could not be started", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    resolver: Option<Extension<Arc<dyn DnsResolver>>>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<EmailDomains>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let resolver = installed(resolver)?;
    let listed = store::domains(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    if listed.is_empty() {
        return Err(errors::conflict(ErrorCode::NoDomainListed));
    }
    let deadline = deadline();
    let Some(claim) = store::claim_now(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
    else {
        return Err(errors::conflict(ErrorCode::RunInProgress));
    };
    let view = read(&mut tx, member, resolver.as_ref()).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let pool = state.pool.clone();
    let runner = Arc::clone(&resolver);
    tokio::spawn(async move {
        if execute(&pool, runner.as_ref(), &claim, deadline, Trigger::Manual)
            .await
            .is_err()
        {
            tracing::warn!("Could not complete an email domain run");
        }
    });
    Ok((StatusCode::ACCEPTED, Json(view)))
}
