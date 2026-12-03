use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::Serialize;
use utoipa::ToSchema;

use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    api_error,
    deployment_check::live::{self, Probe, ProbeId, Report, Status},
};

#[cfg(test)]
mod tests;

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
) -> Result<Json<SetupCheck>, ApiFailure> {
    let member = operator(&state, &headers).await?;
    let target = live::Target::from_environment(&state.access);
    let report = live::run(
        &target,
        Some(&state.pool),
        live::Scope::Workspace(&member.workspace_id),
    )
    .await;

    // The probes run without a database lock. Recheck the same operator before disclosing them.
    let current = operator(&state, &headers).await?;
    if current.workspace_id != member.workspace_id || current.member_id != member.member_id {
        return Err(api_error(StatusCode::NOT_FOUND, "not_found"));
    }
    let has_checks = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM checks WHERE workspace_id = $1)",
    )
    .bind(&member.workspace_id)
    .fetch_one(&state.pool)
    .await
    .map_err(access::unavailable)?;
    Ok(Json(SetupCheck {
        access: member,
        checked_at: Utc::now(),
        ready: report.ready,
        next_step: next_step(&report, has_checks),
        probes: report.probes,
    }))
}

async fn operator(state: &AppState, headers: &HeaderMap) -> Result<Member, ApiFailure> {
    let (tx, member) = access::workspace_operator(state, headers).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(member)
}
