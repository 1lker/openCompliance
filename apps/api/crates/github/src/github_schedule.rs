use std::num::NonZeroU64;
use std::{ops::Range, time::Duration};

use axum::{
    Json,
    extract::{
        Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Acquire, Postgres, Transaction};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    collection_catch_up::{
        CatchUp, CatchUpSettings, CoverageLag, Resume, RunBudget, SourceLimits, Step,
        WindowCollector, catch_up,
    },
    connection_wait,
    connector_contract::schedule::{INTERVAL_HOURS, LEASE_SECONDS, POLL_INTERVAL},
    errors,
    evidence_store::EvidenceStore,
    github_approval::Outcome,
    github_emergency, github_inventory, github_repositories,
    github_routes::{self, Connection},
    github_schedule_store::{
        self as schedules, Completion, Job, ScheduleRun, ScheduleSettings, Scope,
    },
    github_store, github_tests,
    github_transport::{
        CaptureError, RATE_LIMIT_FALLBACK_WAIT, Repository, SOURCE_TIME_RESOLUTION, SourceError,
        WindowCaptures,
    },
    github_window_store::{self as windows, WindowStoreError},
    oidc_store, validation,
};

pub(crate) const PREPARE_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const CAPTURE_TIMEOUT: Duration = Duration::from_secs(90);
/// An explicit schedule choice, including turning collection off.
pub(crate) const SCHEDULE_CONFIGURED: &str = "github_schedule_configured";
/// Why a job recorded no window for a repository marked out of scope while it ran.
const NOT_SELECTED: &str = "connector_repository_not_selected";

#[derive(Deserialize)]
pub struct HistoryQuery {
    before: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleRequest {
    workspace_id: String,
    member_id: String,
    interval_hours: i32,
    enabled: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleResponse {
    workspace_id: String,
    member_id: String,
    configured: bool,
    requires_scope_refresh: bool,
    /// Whether a scheduled or manual run is collecting pull requests now.
    running: bool,
    schedule: Option<ScheduleSettings>,
    /// How far complete collection trails now, as its least current selected repository
    /// trails; null without an enabled schedule.
    #[schema(required = true)]
    coverage: Option<CoverageLag>,
    /// N of M selected repositories complete, and how many repositories are not covered;
    /// null without a connection in this workspace.
    #[schema(required = true)]
    repositories: Option<github_repositories::RollUp>,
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
pub async fn history(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<HistoryQuery>, QueryRejection>,
) -> Result<Json<ScheduleResponse>, AppError> {
    let member = access::current_member(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid_code(ErrorCode::InvalidScheduleCursor))?;
    let before = query
        .before
        .as_deref()
        .map(parse_history_cursor)
        .transpose()?;

    let mut tx = connection_wait::begin(&state.pool)
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    let response = read_response(&state, &mut tx, member, before).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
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
        (status = 409, description = "No repository is selected, and the bootstrap repository no longer stands in because repositories were decided", body = ApiError),
        (status = 429, description = "GitHub rate limited scope verification", body = ApiError),
        (status = 500, description = "Schedule could not be updated", body = ApiError),
        (status = 502, description = "GitHub scope verification failed", body = ApiError)
    )
)]
pub async fn configure(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<ScheduleResponse>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    let member = access::current_member(&state, &headers).await?;
    if member.workspace_id != payload.workspace_id || member.member_id != payload.member_id {
        return Err(github_routes::denied());
    }

    // The configured connection is this workspace's only.
    // Resolve its scope before opening the transaction that changes the schedule.
    let scope = if payload.enabled {
        let connection =
            github_routes::connection_for(&state, &member, &payload.workspace_id).await?;
        let (selected, nothing_decided) = {
            let mut database = state
                .pool
                .acquire()
                .await
                .map_err(errors::database_unavailable)?;
            let installation = connection.installation_id();
            (
                github_repositories::selected(&mut database, &member.workspace_id, installation)
                    .await
                    .map_err(errors::database_unavailable)?,
                github_repositories::nothing_decided(
                    &mut database,
                    &member.workspace_id,
                    installation,
                )
                .await
                .map_err(errors::database_unavailable)?,
            )
        };
        // Selected repositories are collected by ID; while nothing is decided, the bootstrap
        // repository is resolved to its ID so the job can select it at upgrade.
        let repository_id = match selected.first() {
            Some(repository) => repository.id,
            None if !nothing_decided => {
                return Err(errors::conflict(ErrorCode::ConnectorRepositoryNotSelected));
            }
            None => {
                tokio::time::timeout(PREPARE_TIMEOUT, connection.prepare_window())
                    .await
                    .map_err(|_| AppError::bad_gateway(ErrorCode::SourceTimeout))?
                    .map_err(github_routes::source_error)?
                    .repository_id
            }
        };
        Some(Scope {
            installation_id: connection.installation_id(),
            repository_id,
        })
    } else {
        None
    };

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    schedules::configure(
        &mut tx,
        &member.workspace_id,
        scope,
        payload.interval_hours,
        payload.enabled,
    )
    .await
    .map_err(errors::database_input)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        SCHEDULE_CONFIGURED,
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let response = read_response(&state, &mut tx, member, None).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

async fn read_response(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    member: Member,
    before: Option<i64>,
) -> Result<ScheduleResponse, AppError> {
    let history = schedules::read(tx, &member.workspace_id, before)
        .await
        .map_err(errors::database_unavailable)?;
    let installation = github_routes::connection(state)
        .filter(|connection| connection.workspace() == member.workspace_id)
        .map(|connection| connection.installation_id());
    let configured = installation.is_some();
    let repositories = match installation {
        Some(installation) => Some(
            github_repositories::report(tx, &member.workspace_id, installation)
                .await
                .map_err(errors::database_unavailable)?
                .roll_up,
        ),
        None => None,
    };
    let requires_scope_refresh = history
        .installation_id
        .zip(installation)
        .is_some_and(|(stored, current)| stored != current);
    let mut schedule = history.schedule;
    if let Some(schedule) = schedule.as_mut()
        && (!configured || requires_scope_refresh)
    {
        schedule.next_run_at = None;
    }
    Ok(ScheduleResponse {
        workspace_id: member.workspace_id,
        member_id: member.member_id,
        configured,
        requires_scope_refresh,
        running: history.running,
        schedule,
        coverage: history.coverage,
        repositories,
        runs: history.runs,
        next_before: history.next_before,
    })
}

/// The catch-up limits of scheduled GitHub collection, read and checked at startup.
pub fn settings() -> std::io::Result<CatchUpSettings> {
    CatchUpSettings::load(&source_limits())
}

fn source_limits() -> SourceLimits {
    SourceLimits {
        time_resolution: SOURCE_TIME_RESOLUTION,
        fallback_wait: RATE_LIMIT_FALLBACK_WAIT,
        run_budget: Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs())),
        attempt_bound: PREPARE_TIMEOUT + CAPTURE_TIMEOUT,
    }
}

pub async fn run(state: AppState, settings: CatchUpSettings) {
    if github_routes::connection(&state).is_none() {
        return;
    }

    let mut tick = tokio::time::interval(POLL_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if run_once(&state, &settings).await.is_err() {
            tracing::warn!("Could not complete a scheduled GitHub check");
        }
    }
}

pub async fn run_once(state: &AppState, settings: &CatchUpSettings) -> Result<bool, sqlx::Error> {
    let Some(connection) = github_routes::connection(state) else {
        return Ok(false);
    };
    // A server that signs people in with single sign-on runs under its current sign-in policy;
    // one without it has no policy to hold.
    let generation = state.access.oidc.as_ref().map(|policy| policy.generation);
    let mut claim_tx = state.pool.begin().await?;
    if !policy_current(&mut claim_tx, generation).await? {
        return Ok(false);
    }
    if open_compliance_core::installation_identity::is_paused_held(&mut claim_tx).await? {
        return Ok(false);
    }
    // Checked under the claim: a disconnect or scope change waits for it, then stops later runs.
    if github_inventory::gate(&mut claim_tx, connection).await? != github_inventory::Gate::Collect {
        return Ok(false);
    }
    let job = schedules::claim(
        &mut claim_tx,
        connection.workspace(),
        connection.installation_id(),
    )
    .await?;
    let Some(job) = job else {
        return Ok(false);
    };
    // A deployment upgraded from one configured repository keeps collecting it.
    github_repositories::upgrade_from_schedule(
        &mut claim_tx,
        &job.workspace,
        job.installation_id,
        connection.bootstrap_name().as_deref(),
    )
    .await?;
    let repositories =
        github_repositories::selected(&mut claim_tx, &job.workspace, job.installation_id).await?;
    claim_tx.commit().await?;
    collect_job(
        state,
        connection,
        &job,
        &repositories,
        settings,
        SettingsTests::Run,
    )
    .await
}

/// Whether a job also runs the settings tests, after the pull requests.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SettingsTests {
    Run,
    /// Run again runs them itself, and answers with their results while the job collects.
    Skip,
}

/// Collects the pull requests of a job that Run again claimed, after its request has answered.
pub(crate) async fn collect_claimed(
    state: &AppState,
    job: &Job,
    repositories: &[github_repositories::SelectedRepository],
) {
    let Some(connection) = github_routes::connection(state) else {
        return;
    };
    let collected = match settings() {
        Ok(settings) => collect_job(
            state,
            connection,
            job,
            repositories,
            &settings,
            SettingsTests::Skip,
        )
        .await
        .is_ok(),
        Err(_) => false,
    };
    if !collected {
        tracing::warn!("Could not complete a manual GitHub collection");
    }
}

/// Collects every selected repository of a claimed job. False when the claim was lost.
async fn collect_job(
    state: &AppState,
    connection: &Connection,
    job: &Job,
    repositories: &[github_repositories::SelectedRepository],
    settings: &CatchUpSettings,
    settings_tests: SettingsTests,
) -> Result<bool, sqlx::Error> {
    let generation = state.access.oidc.as_ref().map(|policy| policy.generation);
    // The key is read once per claimed run, from the reference the inventory holds now. The
    // run records that reference, so only a complete run that used it retires the previous one.
    let key = {
        let mut database = state.pool.acquire().await?;
        github_inventory::active_key(&mut database, connection).await?
    };
    let readable = key.credentials.is_ok();
    let used = key.reference.clone();
    connection.use_key(key);

    // Every selected repository in turn, each with its own lease, budget, checkpoint and run
    // record: one repository's failure never stops or fails another.
    let mut resume = Resume::Interval;
    let mut finished = Vec::with_capacity(repositories.len());
    for repository in repositories {
        let mut tx = state.pool.begin().await?;
        if !policy_current(&mut tx, generation).await?
            || !schedules::renew_lease(&mut tx, job).await?
        {
            return Ok(false);
        }
        let done = schedules::recorded(&mut tx, job, repository.id).await?;
        tx.commit().await?;
        if done {
            continue;
        }
        let Some(run) = collect_repository(
            state,
            connection,
            job,
            repository,
            (readable, generation),
            settings,
        )
        .await?
        else {
            return Ok(false);
        };
        let mut tx = state.pool.begin().await?;
        // Hold the current policy lock through the run write.
        if !policy_current(&mut tx, generation).await?
            || !schedules::lock_claim(&mut tx, job).await?
        {
            return Ok(false);
        }
        schedules::record_run(
            &mut tx,
            job,
            repository.id,
            run.completion,
            settings.incomplete_runs_alert,
        )
        .await?;
        tx.commit().await?;
        resume = later(resume, run.resume);
        // A repository marked out of scope during the job says nothing about GitHub's health.
        if run.reason != Some(NOT_SELECTED) {
            finished.push((run.complete, run.reason));
        }
    }

    if settings_tests == SettingsTests::Run
        && !run_settings_tests(state, connection, job, repositories, generation).await?
    {
        return Ok(false);
    }

    let mut tx = state.pool.begin().await?;
    if !policy_current(&mut tx, generation).await? {
        return Ok(false);
    }
    // The inventory row before the claim, the order a new claim takes them in (`gate`, then
    // `claim`): a finishing job whose lease ran out waits for that claim, then finds its own
    // claim gone, instead of deadlocking with it.
    if !finished.is_empty() {
        github_inventory::lock_for_finish(&mut tx, &job.workspace).await?;
    }
    if !schedules::lock_claim(&mut tx, job).await? {
        return Ok(false);
    }
    if !finished.is_empty() {
        github_inventory::finish_job(&mut tx, &job.workspace, &finished, used.as_deref()).await?;
    }
    schedules::advance(&mut tx, job, resume).await?;
    tx.commit().await?;
    Ok(true)
}

/// Runs and records a job's settings tests. False when the claim was lost.
async fn run_settings_tests(
    state: &AppState,
    connection: &Connection,
    job: &Job,
    repositories: &[github_repositories::SelectedRepository],
    generation: Option<i64>,
) -> Result<bool, sqlx::Error> {
    // The settings tests run once per job for every selected repository; a source that
    // cannot be read is recorded as insufficient evidence and never stops the schedule. Their
    // write holds the current policy lock and the job's claim, as every other write of the run.
    let (settings, roster) = {
        let mut database = state.pool.begin().await?;
        // The last repository may have used up its lease, and an expired one waits an hour.
        if !schedules::renew_lease(&mut database, job).await? {
            return Ok(false);
        }
        let settings =
            github_tests::run::RunSettings::resolve(&mut database, &job.workspace).await?;
        let roster =
            crate::hr_roster::latest_for_checks(&mut database, &job.workspace, Utc::now()).await?;
        database.commit().await?;
        (settings, roster)
    };
    let (results, feed) =
        github_tests::run::collect_latest(connection, repositories, &settings, &roster).await;
    // The inventory follows the schedule too, so a custom test judges what GitHub lists now. A
    // listing that fails is noted there, and never stops the schedule.
    let listed = tokio::time::timeout(PREPARE_TIMEOUT, connection.list_installation())
        .await
        .ok()
        .and_then(Result::ok);
    let mut tx = state.pool.begin().await?;
    if !policy_current(&mut tx, generation).await? || !schedules::lock_claim(&mut tx, job).await? {
        return Ok(false);
    }
    let batch_key = job.alert_batch_key();
    if github_tests::run::record_with_batch_key(
        &mut tx,
        &job.workspace,
        connection.installation_id(),
        &results,
        Some(&batch_key),
    )
    .await
    .is_err()
    {
        tracing::warn!("Could not record the GitHub settings tests");
    } else {
        github_repositories::reconcile_assets(
            &mut tx,
            &job.workspace,
            connection.installation_id(),
            listed.as_deref(),
        )
        .await?;
        github_tests::dependabot_feed::store(&mut tx, &job.workspace, None, &feed).await?;
    }
    tx.commit().await?;
    Ok(true)
}

/// Whether the sign-in policy the run started under is still current, held `FOR SHARE` until the
/// transaction ends. A server without single sign-on has no policy, so nothing can change it.
async fn policy_current(
    connection: &mut sqlx::PgConnection,
    generation: Option<i64>,
) -> Result<bool, sqlx::Error> {
    match generation {
        Some(generation) => oidc_store::require_current_policy(connection, generation).await,
        None => Ok(true),
    }
}

/// The later of two resumes: the schedule never resumes before any wait a repository asked
/// for has passed.
fn later(current: Resume, next: Resume) -> Resume {
    match (current, next) {
        (Resume::After(left), Resume::After(right)) => Resume::After(left.max(right)),
        (Resume::After(wait), Resume::Interval) | (Resume::Interval, Resume::After(wait)) => {
            Resume::After(wait)
        }
        (Resume::Interval, Resume::Interval) => Resume::Interval,
    }
}

/// One repository's run of a job, ready to record.
struct RepositoryRun {
    completion: Completion,
    complete: bool,
    reason: Option<&'static str>,
    resume: Resume,
}

/// Collects one selected repository from its own checkpoint up to the job's due time.
/// Returns `None` when the claim was lost.
async fn collect_repository(
    state: &AppState,
    connection: &Connection,
    job: &Job,
    repository: &github_repositories::SelectedRepository,
    (readable, generation): (bool, Option<i64>),
    settings: &CatchUpSettings,
) -> Result<Option<RepositoryRun>, sqlx::Error> {
    let limits = source_limits();
    let budget = RunBudget {
        started: tokio::time::Instant::now(),
        total: limits.run_budget,
        attempt: limits.attempt_bound,
    };
    let scope = Scope {
        installation_id: job.installation_id,
        repository_id: repository.id,
    };
    let from = windows::checkpoint(
        &state.pool,
        &job.workspace,
        scope.installation_id,
        scope.repository_id,
    )
    .await?
    .unwrap_or(job.from);
    let mut collector = ScheduledWindows {
        state,
        connection,
        job,
        scope,
        generation,
        check_ids: Vec::new(),
        results: Vec::new(),
    };
    // Listed before the windows, so a pull request they collect is not read twice.
    let open_emergencies = if readable {
        let mut database = state.pool.acquire().await?;
        github_emergency::open_changes(&mut database, &job.workspace, scope.repository_id).await?
    } else {
        Vec::new()
    };
    let (from, mut progress) = if !readable {
        (
            job.from,
            incomplete_progress(job.from, "source_authentication_failed"),
        )
    } else if from >= job.due_at {
        (job.from, incomplete_progress(job.from, "checkpoint_ahead"))
    } else {
        let Some(progress) = catch_up(&mut collector, from, job.due_at, settings, &budget).await?
        else {
            return Ok(None);
        };
        (from, progress)
    };
    // Reading on after GitHub asked to wait would only prolong the wait.
    if !open_emergencies.is_empty() && progress.resume == Resume::Interval {
        let Some((missed, resume)) = collector
            .rejudge(&open_emergencies, settings.backoff_min)
            .await?
        else {
            return Ok(None);
        };
        progress.resume = later(progress.resume, resume);
        // A change that could not be read again still waits, so the run is not complete.
        if let Some(reason) = missed
            && progress.complete
        {
            progress.complete = false;
            progress.reason = Some(reason);
        }
    }
    let ScheduledWindows {
        check_ids, results, ..
    } = collector;
    let reason = if progress.complete {
        check_ids.is_empty().then_some("no_changes")
    } else {
        progress.reason
    };
    Ok(Some(RepositoryRun {
        completion: Completion {
            window_from: from,
            outcome: aggregate(progress.complete, &results),
            complete: progress.complete,
            reason,
            check_ids,
        },
        complete: progress.complete,
        reason,
        resume: progress.resume,
    }))
}

fn incomplete_progress(reached: DateTime<Utc>, reason: &'static str) -> CatchUp {
    CatchUp {
        reached,
        complete: false,
        reason: Some(reason),
        resume: Resume::Interval,
    }
}

/// Collects and records each window of one repository of a claimed job under its claim and
/// the current sign-in policy, keeping the checks and results for the run record.
pub struct ScheduledWindows<'a> {
    pub state: &'a AppState,
    pub connection: &'a Connection,
    pub job: &'a Job,
    pub scope: Scope,
    /// The sign-in policy the run holds; `None` on a server without single sign-on.
    pub generation: Option<i64>,
    pub check_ids: Vec<String>,
    pub results: Vec<Outcome>,
}

impl ScheduledWindows<'_> {
    /// Reads the repository's open emergency changes again and records their results. Returns why
    /// one could not be read and when to resume, or `None` when the claim was lost.
    async fn rejudge(
        &mut self,
        numbers: &[NonZeroU64],
        backoff: Duration,
    ) -> Result<Option<(Option<&'static str>, Resume)>, sqlx::Error> {
        let mut tx = self.state.pool.begin().await?;
        // Collecting the windows may have used up the lease.
        if !schedules::renew_lease(&mut tx, self.job).await? {
            return Ok(None);
        }
        tx.commit().await?;
        self.connection.take_rate_limit_wait();
        let mut captures = Vec::with_capacity(numbers.len());
        let mut tried = Vec::with_capacity(numbers.len());
        let mut unread = None;
        let read = tokio::time::timeout(CAPTURE_TIMEOUT, async {
            let source = self
                .connection
                .prepare_selected(self.scope.repository_id)
                .await?;
            for number in numbers {
                tried.push(*number);
                match self
                    .connection
                    .transport()
                    .capture_from(&source, *number)
                    .await
                {
                    Ok(capture) => {
                        captures.push((*number, source.full_name().to_owned(), capture));
                    }
                    // What is wrong with one pull request says nothing about the others.
                    Err(CaptureError::PullRequestNotFound) => {
                        unread = Some(SourceError::InvalidResponse);
                    }
                    Err(CaptureError::Source(
                        error @ (SourceError::InvalidResponse
                        | SourceError::ResponseTooLarge
                        | SourceError::PageLimit),
                    )) => unread = Some(error),
                    Err(error) => return Err(error),
                }
            }
            Ok::<_, CaptureError>(())
        })
        .await;
        let mut missed = match read {
            Ok(Ok(())) => unread.map(|error| github_routes::source_status(error).1),
            Ok(Err(CaptureError::PullRequestNotFound)) => {
                Some(github_routes::source_status(SourceError::InvalidResponse).1)
            }
            Ok(Err(CaptureError::Source(error))) => Some(github_routes::source_status(error).1),
            Err(_) => Some("source_timeout"),
        };
        let rate_limited = github_routes::source_status(SourceError::RateLimited).1;

        let mut tx = self.state.pool.begin().await?;
        if !policy_current(&mut tx, self.generation).await?
            || !schedules::lock_claim(&mut tx, self.job).await?
        {
            return Ok(None);
        }
        if !github_repositories::still_selected(
            &mut tx,
            &self.job.workspace,
            self.scope.installation_id,
            self.scope.repository_id,
        )
        .await?
        {
            return Ok(Some((Some(NOT_SELECTED), Resume::Interval)));
        }
        let batch_key = self.job.alert_batch_key();
        let mut limited = missed == Some(rate_limited);
        let mut recorded = Vec::with_capacity(captures.len());
        for (number, full_name, capture) in captures {
            let Some((owner, name)) = full_name
                .split_once('/')
                .filter(|_| capture.repository_id == Some(self.scope.repository_id))
            else {
                missed = Some(github_routes::source_status(SourceError::InvalidResponse).1);
                continue;
            };
            if let Some(error) = capture.review_failure.or(capture.dismissal_failure) {
                missed = Some(github_routes::source_status(error).1);
                limited |= error == SourceError::RateLimited;
            }
            let stored = github_store::store_judged(
                &mut tx,
                self.state.evidence_store.as_ref(),
                &self.job.workspace,
                &Repository { owner, name },
                number,
                capture,
                Some(&batch_key),
            )
            .await;
            match stored {
                Ok(stored) => recorded.push((stored.check_id, stored.outcome)),
                // The failed write was undone alone; the other changes are still recorded.
                Err(
                    github_store::StoreError::Artifact
                    | github_store::StoreError::ConflictingRecord,
                ) => {
                    missed = Some("evidence_unavailable");
                }
                Err(_) => {
                    tx.rollback().await?;
                    return Ok(Some((Some("evidence_unavailable"), Resume::Interval)));
                }
            }
        }
        // After the checks, in the order a capture by hand locks the same rows.
        github_emergency::tried(
            &mut tx,
            &self.job.workspace,
            self.scope.repository_id,
            &tried,
        )
        .await?;
        tx.commit().await?;
        for (check_id, outcome) in recorded {
            self.check_ids.push(check_id);
            self.results.push(outcome);
        }
        let resume = if limited {
            Resume::After(self.connection.take_rate_limit_wait().unwrap_or(backoff))
        } else {
            Resume::Interval
        };
        Ok(Some((missed, resume)))
    }
}

impl WindowCollector for ScheduledWindows<'_> {
    async fn collect(
        &mut self,
        from: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<Step, sqlx::Error> {
        let rate_limited = github_routes::source_status(SourceError::RateLimited).1;
        self.connection.take_rate_limit_wait();
        let (captured, full_name) = match collect(self.connection, self.scope, from, until).await {
            Ok(captured) => captured,
            Err(reason) if reason == rate_limited => {
                return Ok(Step::RateLimited {
                    wait: self.connection.take_rate_limit_wait(),
                    reason,
                });
            }
            Err(reason) => return Ok(Step::Incomplete(reason)),
        };
        if captured.failure == Some(SourceError::WindowLimit) && captured.captures.is_empty() {
            return Ok(Step::TooLarge {
                reason: github_routes::source_status(SourceError::WindowLimit).1,
                fits_before: captured.fits_before,
            });
        }
        let limited = captured.failure == Some(SourceError::RateLimited);

        let mut tx = self.state.pool.begin().await?;
        if !policy_current(&mut tx, self.generation).await?
            || !schedules::lock_claim(&mut tx, self.job).await?
        {
            return Ok(Step::ClaimLost);
        }
        let recorded = record_window(
            &mut tx,
            self.state.evidence_store.as_ref(),
            &full_name,
            self.job,
            self.scope,
            from..until,
            captured,
        )
        .await?;
        tx.commit().await?;
        self.check_ids.extend(recorded.check_ids);
        self.results.extend(recorded.results);
        if limited && !recorded.complete {
            return Ok(Step::RateLimited {
                wait: self.connection.take_rate_limit_wait(),
                reason: rate_limited,
            });
        }
        Ok(Step::Recorded {
            complete: recorded.complete,
            reason: recorded.reason,
        })
    }
}

/// Collects one window of a selected repository with a token that reaches only that
/// repository's ID, returning its captures and the name GitHub reports for it now.
async fn collect(
    connection: &Connection,
    scope: Scope,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
) -> Result<(WindowCaptures, String), &'static str> {
    let prepared = tokio::time::timeout(
        PREPARE_TIMEOUT,
        connection.prepare_selected(scope.repository_id),
    )
    .await
    .map_err(|_| "source_timeout")?
    .map_err(|error| github_routes::source_status(error).1)?;
    if connection.installation_id() != scope.installation_id
        || prepared.repository_id != scope.repository_id
    {
        return Err("source_scope_changed");
    }
    let full_name = prepared.full_name().to_owned();
    tokio::time::timeout(
        CAPTURE_TIMEOUT,
        connection.capture_window(&prepared, from, until),
    )
    .await
    .map_err(|_| "source_timeout")?
    .map_err(|error| github_routes::source_status(error).1)
    .map(|captured| (captured, full_name))
}

/// One recorded window: whether it completed, why not, and its checks and results.
struct RecordedWindow {
    complete: bool,
    reason: Option<&'static str>,
    check_ids: Vec<String>,
    results: Vec<Outcome>,
}

impl RecordedWindow {
    fn incomplete(reason: &'static str) -> Self {
        Self {
            complete: false,
            reason: Some(reason),
            check_ids: Vec::new(),
            results: Vec::new(),
        }
    }
}

async fn record_window(
    tx: &mut Transaction<'_, Postgres>,
    evidence_store: Option<&EvidenceStore>,
    full_name: &str,
    job: &Job,
    scope: Scope,
    window: Range<DateTime<Utc>>,
    captured: WindowCaptures,
) -> Result<RecordedWindow, sqlx::Error> {
    let Some((owner, name)) = full_name.split_once('/') else {
        return Ok(RecordedWindow::incomplete("source_coverage_incomplete"));
    };
    // A repository marked out of scope while the job ran is not recorded; its row stays held
    // until this window is, so a decision made meanwhile applies to the next window.
    if !github_repositories::still_selected(
        tx,
        &job.workspace,
        scope.installation_id,
        scope.repository_id,
    )
    .await?
    {
        return Ok(RecordedWindow::incomplete(NOT_SELECTED));
    }
    let mut write = tx.begin().await?;
    let batch_key = job.alert_batch_key();
    let recorded = match windows::record_with_batch_key(
        &mut write,
        evidence_store,
        &job.workspace,
        scope.installation_id,
        &Repository { owner, name },
        window,
        captured,
        Some(&batch_key),
    )
    .await
    {
        Ok(result) => result,
        Err(WindowStoreError::NonContiguous(_)) => {
            write.rollback().await?;
            return Ok(RecordedWindow::incomplete("checkpoint_changed"));
        }
        Err(WindowStoreError::Storage) => {
            write.rollback().await?;
            return Ok(RecordedWindow::incomplete("evidence_unavailable"));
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
        return Ok(RecordedWindow::incomplete("evidence_unavailable"));
    };
    write.commit().await?;
    Ok(RecordedWindow {
        complete: recorded.complete,
        reason: recorded
            .failure
            .map(|error| github_routes::source_status(error).1),
        check_ids: recorded.check_ids,
        results,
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

fn parse_history_cursor(value: &str) -> Result<i64, AppError> {
    validation::parse_positive_id(value)
        .ok_or_else(|| errors::invalid_code(ErrorCode::InvalidScheduleCursor))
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
