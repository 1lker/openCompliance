use std::{
    collections::HashMap,
    future::Future,
    sync::{Arc, LazyLock, Mutex, PoisonError},
};

use axum::{Json, extract::State, http::HeaderMap};
use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::OnceCell;
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    deployment_check::live::{self, Probe, ProbeId, Report, Status},
    errors,
};

#[cfg(test)]
mod tests;

/// Runs in progress, one per key. A request that arrives while a run for its key is in progress
/// waits for that run and shares its result instead of starting another.
struct InFlight<T> {
    runs: Mutex<HashMap<String, Arc<OnceCell<Arc<T>>>>>,
}

impl<T> InFlight<T> {
    fn new() -> Self {
        Self {
            runs: Mutex::new(HashMap::new()),
        }
    }

    async fn run<F: Future<Output = T>>(&self, key: &str, start: impl FnOnce() -> F) -> Arc<T> {
        let run = self
            .runs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(key.to_owned())
            .or_default()
            .clone();
        let result = run
            .get_or_init(|| async { Arc::new(start().await) })
            .await
            .clone();
        let mut runs = self.runs.lock().unwrap_or_else(PoisonError::into_inner);
        if runs
            .get(key)
            .is_some_and(|current| Arc::ptr_eq(current, &run))
        {
            runs.remove(key);
        }
        result
    }
}

static WORKSPACE_RUNS: LazyLock<InFlight<Report>> = LazyLock::new(InFlight::new);

/// What the operator should do next to reach a first check result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum NextStep {
    FixFailedProbes,
    OpenGithubConnection,
    EnableConnector,
    OpenEvidence,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SetupCheck {
    access: Member,
    checked_at: DateTime<Utc>,
    /// False when any probe failed. Warnings and skipped probes do not fail the check.
    ready: bool,
    probes: Vec<Probe>,
    next_step: NextStep,
}

fn next_step(report: &Report, has_checks: bool) -> NextStep {
    if !report.ready {
        NextStep::FixFailedProbes
    } else if has_checks {
        NextStep::OpenEvidence
    } else if report
        .probes
        .iter()
        .any(|probe| probe.id == ProbeId::GithubApp && probe.status == Status::Ok)
    {
        NextStep::OpenGithubConnection
    } else {
        NextStep::EnableConnector
    }
}

#[utoipa::path(
    get,
    path = "/api/workspace/setup-check",
    operation_id = "getSetupCheck",
    responses(
        (status = 200, description = "Live results for sign-in, this workspace's connectors, the HTTPS endpoint, evidence storage and the database clock", body = SetupCheck),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 404, description = "The setup check is only available to operators of a private workspace", body = ApiError),
        (status = 500, description = "The session could not be read", body = ApiError)
    )
)]
pub(crate) async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<SetupCheck>, AppError> {
    let target = live::Target::from_environment(&state.access);
    check(&state, &headers, &target).await.map(Json)
}

async fn check(
    state: &AppState,
    headers: &HeaderMap,
    target: &live::Target,
) -> Result<SetupCheck, AppError> {
    let member = access::current_member(state, headers).await?;
    let report = WORKSPACE_RUNS
        .run(&member.workspace_id, || {
            live::run(
                target,
                Some(&state.pool),
                live::Scope::Workspace(&member.workspace_id),
            )
        })
        .await;

    // The probes run without a database lock. Recheck the same operator before disclosing them.
    let current = access::current_member(state, headers).await?;
    if current.workspace_id != member.workspace_id || current.member_id != member.member_id {
        return Err(errors::not_found());
    }
    let has_checks = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM checks WHERE workspace_id = $1)",
    )
    .bind(&member.workspace_id)
    .fetch_one(&state.pool)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(SetupCheck {
        access: member,
        checked_at: Utc::now(),
        ready: report.ready,
        next_step: next_step(&report, has_checks),
        // On a shared installation the organizations' administrators cannot reach the database server.
        probes: report
            .probes
            .iter()
            .filter(|probe| !(state.access.multi_workspace && probe.id == ProbeId::DatabaseRole))
            .cloned()
            .collect(),
    })
}
