use std::num::NonZeroU64;

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, Postgres, Transaction};
use utoipa::ToSchema;

use super::{
    AccessMode, AuditEngagement, AuditTarget, EngagementActor, MAX_SELECTIONS, actor, conflict,
    engagement_in_scope, event, invalid, not_found, selected_check,
};
use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    check_review,
    control_register::{ControlQuery, positive_id},
    github_approval::Outcome,
};

mod population;

const MAX_POPULATION: usize = 50;
const PAGE_SIZE: usize = 30;
const WINDOW_FIELDS: &str = "id::text AS collection_run_id,installation_id::text AS installation_id,
    repository_id::text AS repository_id,window_from,window_until,recorded_at,captured AS population_count";

#[derive(Default, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum SourceCoverage {
    #[default]
    Complete,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct GitHubCollectionWindow {
    collection_run_id: String,
    installation_id: String,
    repository_id: String,
    window_from: DateTime<Utc>,
    window_until: DateTime<Utc>,
    recorded_at: DateTime<Utc>,
    population_count: i64,
    #[sqlx(skip)]
    source_coverage: SourceCoverage,
}

#[derive(FromRow)]
struct RecordedWindow {
    #[sqlx(flatten)]
    window: GitHubCollectionWindow,
    complete: bool,
    check_ids: Vec<String>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord, FromRow, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GitHubWindowSampleCheck {
    check_id: String,
    evidence_revision_digest: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PinGitHubWindowSample {
    collection_run_id: String,
    #[schema(max_items = 50)]
    samples: Vec<GitHubWindowSampleCheck>,
}

impl PinGitHubWindowSample {
    pub(super) fn normalize(&mut self) -> Result<(), ApiFailure> {
        positive_id(&self.collection_run_id)?;
        if self.samples.len() > MAX_POPULATION
            || self.samples.iter().any(|sample| {
                sample.check_id.is_empty()
                    || sample.check_id.len() > 256
                    || sample.check_id.contains('\0')
                    || !check_review::valid_revision(&sample.evidence_revision_digest)
            })
        {
            return Err(invalid());
        }
        self.samples.sort_unstable();
        if self
            .samples
            .windows(2)
            .any(|pair| pair[0].check_id == pair[1].check_id)
        {
            return Err(invalid());
        }
        Ok(())
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct AttachGitHubWindowSample {
    workspace_id: String,
    member_id: String,
    collection_run_id: String,
    #[schema(max_items = 50)]
    samples: Vec<GitHubWindowSampleCheck>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct GitHubWindowSample {
    window: GitHubCollectionWindow,
    samples: Vec<GitHubWindowSampleCheck>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GitHubWindowSampleResponse {
    access: Member,
    github_window_sample: GitHubWindowSample,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GitHubCollectionWindowPage {
    access: Member,
    windows: Vec<GitHubCollectionWindow>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct GitHubWindowCandidate {
    check_id: String,
    pull_request: String,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct GitHubCollectionWindowDetail {
    access: Member,
    window: GitHubCollectionWindow,
    candidates: Vec<GitHubWindowCandidate>,
}

#[utoipa::path(
    get, path = "/api/audit-engagements/github-windows", operation_id = "listAuditableGitHubWindows",
    params(("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")),
    responses(
        (status = 200, description = "Completed stored GitHub collection windows, newest first", body = GitHubCollectionWindowPage),
        (status = 400, description = "Invalid cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Operator-scoped windows are unavailable", body = ApiError),
        (status = 500, description = "Windows could not be read", body = ApiError)
    )
)]
pub(crate) async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<GitHubCollectionWindowPage>, ApiFailure> {
    let (mut tx, member) = access::workspace_operator(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let mut windows=sqlx::query_as::<_,GitHubCollectionWindow>(&format!(
        "SELECT {WINDOW_FIELDS} FROM github_collection_runs
         WHERE workspace_id=$1 AND failure IS NULL AND captured <= $2 AND ($3::bigint IS NULL OR id < $3)
         ORDER BY id DESC LIMIT $4",
    )).bind(&member.workspace_id).bind(MAX_POPULATION as i64).bind(before).bind((PAGE_SIZE+1) as i64)
      .fetch_all(&mut *tx).await.map_err(access::unavailable)?;
    let next_before = if windows.len() > PAGE_SIZE {
        windows.truncate(PAGE_SIZE);
        windows
            .last()
            .map(|window| window.collection_run_id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(GitHubCollectionWindowPage {
        access: member,
        windows,
        next_before,
    }))
}

#[utoipa::path(
    get, path = "/api/audit-engagements/github-windows/{runId}", operation_id = "getAuditableGitHubWindow",
    params(("runId" = String, Path, description = "Stored GitHub collection run ID")),
    responses(
        (status = 200, description = "Completed window and its validated operator-only capture choices", body = GitHubCollectionWindowDetail),
        (status = 400, description = "Invalid run ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Window unavailable in this scope", body = ApiError),
        (status = 409, description = "Incomplete window or invalid population", body = ApiError),
        (status = 500, description = "Window could not be read", body = ApiError)
    )
)]
pub(crate) async fn detail(
    State(state): State<AppState>,
    Path(run_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<GitHubCollectionWindowDetail>, ApiFailure> {
    let (mut tx, member) = access::workspace_operator(&state, &headers).await?;
    let run = window(&mut tx, &member, positive_id(&run_id)?).await?;
    let population = validated_population(&state, &mut tx, &member, &run).await?;
    let candidates = population
        .into_iter()
        .map(|capture| GitHubWindowCandidate {
            check_id: capture.check_id,
            pull_request: capture.pull_request.to_string(),
        })
        .collect();
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(GitHubCollectionWindowDetail {
        access: member,
        window: run.window,
        candidates,
    }))
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/github-window-sample", operation_id = "pinAuditGitHubWindowSample",
    params(("id" = String, Path, description = "Audit engagement ID")), request_body = AttachGitHubWindowSample,
    responses(
        (status = 200, description = "Original window and sample for an exact retry", body = GitHubWindowSampleResponse),
        (status = 201, description = "Window and previously selected exact check revisions pinned", body = GitHubWindowSampleResponse),
        (status = 400, description = "Invalid window or sample binding", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Engagement or window unavailable in this scope", body = ApiError),
        (status = 409, description = "Window or sample unavailable, a different sample is pinned, or the engagement is completed", body = ApiError),
        (status = 500, description = "Window sample could not be recorded", body = ApiError)
    )
)]
pub(crate) async fn attach(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AttachGitHubWindowSample>, JsonRejection>,
) -> Result<(StatusCode, Json<GitHubWindowSampleResponse>), ApiFailure> {
    let (mut tx, member) = actor(&state, &headers, AccessMode::Manage).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    EngagementActor {
        workspace_id: input.workspace_id,
        member_id: input.member_id,
    }
    .validate(&member)?;
    let mut selection = PinGitHubWindowSample {
        collection_run_id: input.collection_run_id,
        samples: input.samples,
    };
    selection.normalize()?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    let (status, github_window_sample) = if let Some(saved) = read(&mut tx, &engagement).await? {
        if saved.window.collection_run_id != selection.collection_run_id
            || saved.samples != selection.samples
        {
            return Err(conflict("github_window_sample_already_pinned"));
        }
        (StatusCode::OK, saved)
    } else {
        if engagement.revoked_at.is_some() {
            return Err(conflict("engagement_revoked"));
        }
        super::team::require_not_completed(&engagement)?;
        let saved = pin(&state, &mut tx, &member, &engagement, selection).await?;
        (StatusCode::CREATED, saved)
    };
    tx.commit().await.map_err(access::unavailable)?;
    Ok((
        status,
        Json(GitHubWindowSampleResponse {
            access: member,
            github_window_sample,
        }),
    ))
}

pub(super) async fn pin(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    engagement: &AuditEngagement,
    input: PinGitHubWindowSample,
) -> Result<GitHubWindowSample, ApiFailure> {
    let existing_selections:i64=sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM audit_engagement_checks WHERE workspace_id=$1 AND engagement_id=$2)
              + (SELECT count(*) FROM audit_engagement_reports WHERE workspace_id=$1 AND engagement_id=$2)
              + (SELECT count(*) FROM audit_engagement_prowler_evidence WHERE workspace_id=$1 AND engagement_id=$2)
              + (SELECT count(*) FROM audit_engagement_manual_evidence WHERE workspace_id=$1 AND engagement_id=$2)
              + (SELECT count(*) FROM audit_engagement_applicability_statements WHERE workspace_id=$1 AND engagement_id=$2)",
    ).bind(&member.workspace_id).bind(&engagement.id).fetch_one(&mut **tx).await.map_err(access::unavailable)?;
    if existing_selections >= MAX_SELECTIONS as i64 {
        return Err(conflict("audit_selection_limit"));
    }
    let run_id = positive_id(&input.collection_run_id)?;
    let run = window(tx, member, run_id).await?;
    let range = &run.window;
    let period = engagement.window();
    if period
        .from
        .is_some_and(|from| range.window_from < from.and_time(NaiveTime::MIN).and_utc())
        || range.window_until > period.until.and_time(NaiveTime::MIN).and_utc()
    {
        return Err(conflict("github_window_outside_engagement_period"));
    }
    let population = validated_population(state, tx, member, &run).await?;
    if input.samples.is_empty() != population.is_empty() {
        return Err(invalid_sample());
    }
    for sample in &input.samples {
        let selected = population
            .iter()
            .find(|capture| capture.check_id == sample.check_id)
            .ok_or_else(invalid_sample)?;
        let receipt = selected_check(
            tx,
            member,
            engagement,
            &sample.check_id,
            &sample.evidence_revision_digest,
        )
        .await
        .map_err(|error| {
            if error.0 == StatusCode::NOT_FOUND {
                invalid_sample()
            } else {
                error
            }
        })?;
        if receipt.capture_digest.as_deref() != Some(selected.capture_digest.as_str())
            || receipt
                .evidence
                .get("status")
                .and_then(serde_json::Value::as_str)
                != Some(outcome(selected.outcome))
        {
            return Err(invalid_sample());
        }
    }
    sqlx::query(
        "INSERT INTO audit_engagement_github_windows (workspace_id,engagement_id,collection_run_id,installation_id,
             repository_id,window_from,window_until,recorded_at,population_count)
         VALUES ($1,$2,$3,$4::text::numeric,$5::text::numeric,$6,$7,$8,$9)",
    ).bind(&member.workspace_id).bind(&engagement.id).bind(run_id).bind(&range.installation_id).bind(&range.repository_id)
      .bind(range.window_from).bind(range.window_until).bind(range.recorded_at).bind(range.population_count)
      .execute(&mut **tx).await.map_err(access::unavailable)?;
    let ids: Vec<_> = population.iter().map(|row| row.check_id.as_str()).collect();
    let pulls: Vec<_> = population
        .iter()
        .map(|row| row.pull_request.to_string())
        .collect();
    let digests: Vec<_> = population
        .iter()
        .map(|row| row.capture_digest.as_str())
        .collect();
    sqlx::query(
        "INSERT INTO audit_engagement_github_population (workspace_id,engagement_id,check_id,pull_request,capture_digest)
         SELECT $1,$2,check_id,pr::numeric,digest FROM unnest($3::text[],$4::text[],$5::text[]) AS member(check_id,pr,digest)",
    ).bind(&member.workspace_id).bind(&engagement.id).bind(ids).bind(pulls).bind(digests)
      .execute(&mut **tx).await.map_err(access::unavailable)?;
    let checks: Vec<_> = input
        .samples
        .iter()
        .map(|sample| sample.check_id.as_str())
        .collect();
    let receipts: Vec<_> = input
        .samples
        .iter()
        .map(|sample| sample.evidence_revision_digest.as_str())
        .collect();
    sqlx::query(
        "INSERT INTO audit_engagement_github_samples (workspace_id,engagement_id,check_id,evidence_revision_digest)
         SELECT $1,$2,check_id,digest FROM unnest($3::text[],$4::text[]) AS sample(check_id,digest)",
    ).bind(&member.workspace_id).bind(&engagement.id).bind(checks).bind(receipts)
      .execute(&mut **tx).await.map_err(access::unavailable)?;
    event(
        tx,
        member,
        "audit_github_window_sample_pinned",
        AuditTarget::Engagement(&engagement.id),
    )
    .await?;
    Ok(GitHubWindowSample {
        window: run.window,
        samples: input.samples,
    })
}

pub(super) async fn read(
    tx: &mut Transaction<'_, Postgres>,
    engagement: &AuditEngagement,
) -> Result<Option<GitHubWindowSample>, ApiFailure> {
    let window:Option<GitHubCollectionWindow>=sqlx::query_as(
        "SELECT collection_run_id::text,installation_id::text,repository_id::text,window_from,window_until,recorded_at,population_count
         FROM audit_engagement_github_windows WHERE workspace_id=$1 AND engagement_id=$2",
    ).bind(&engagement.workspace_id).bind(&engagement.id).fetch_optional(&mut **tx).await.map_err(access::unavailable)?;
    let Some(window) = window else {
        return Ok(None);
    };
    let retained_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_engagement_github_population WHERE workspace_id=$1 AND engagement_id=$2",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_one(&mut **tx)
    .await
    .map_err(access::unavailable)?;
    if retained_count != window.population_count {
        return Err(invalid_population());
    }
    let samples: Vec<GitHubWindowSampleCheck> = sqlx::query_as(
        "SELECT check_id,evidence_revision_digest FROM audit_engagement_github_samples
         WHERE workspace_id=$1 AND engagement_id=$2 ORDER BY check_id",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_all(&mut **tx)
    .await
    .map_err(access::unavailable)?;
    if samples.is_empty() != (retained_count == 0) {
        return Err(invalid_sample());
    }
    Ok(Some(GitHubWindowSample { window, samples }))
}

async fn window(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    id: i64,
) -> Result<RecordedWindow, ApiFailure> {
    let window: RecordedWindow = sqlx::query_as(&format!(
        "SELECT {WINDOW_FIELDS},failure IS NULL AS complete,
                CASE WHEN captured <= $3 THEN check_ids ELSE ARRAY[]::text[] END AS check_ids
         FROM github_collection_runs WHERE workspace_id=$1 AND id=$2",
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(MAX_POPULATION as i64)
    .fetch_optional(&mut **tx)
    .await
    .map_err(access::unavailable)?
    .ok_or_else(not_found)?;
    if !window.complete {
        return Err(conflict("github_window_incomplete"));
    }
    Ok(window)
}

async fn validated_population(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    run: &RecordedWindow,
) -> Result<Vec<population::PopulationCapture>, ApiFailure> {
    let window = &run.window;
    let repository_id = window
        .repository_id
        .parse::<NonZeroU64>()
        .map_err(|_| invalid_population())?;
    population::validate(
        tx,
        state.evidence_store.as_ref(),
        &member.workspace_id,
        repository_id,
        window.window_from..window.window_until,
        &run.check_ids,
        window.population_count,
    )
    .await
}

fn outcome(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Passed => "passed",
        Outcome::Failed => "failed",
        Outcome::InsufficientEvidence => "insufficient_evidence",
    }
}

fn invalid_population() -> ApiFailure {
    conflict("invalid_github_population")
}
fn invalid_sample() -> ApiFailure {
    conflict("invalid_github_window_sample")
}
