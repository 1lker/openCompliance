//! Workspace overview, check summaries, check detail, and check/bundle export HTTP handlers.

use axum::{
    Json,
    extract::{
        DefaultBodyLimit, Path as RoutePath, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::HeaderMap,
    response::Response,
};
use chrono::{DateTime, Utc};
use open_compliance_audit::evidence_retention::{
    EvidenceRetentionClass, RetentionBlocker, evaluate_blockers,
};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, DEMO_WORKSPACE, Role},
    audit_engagement,
    checks::{
        self, Check, CheckCursor, CheckSummaries, CheckSummaryFilters, CollectionPauseNotice,
        Overview,
        export::{ExportRequest, finish_export, scoped_export},
    },
    connector_contract::Provider,
    errors, github_store, limits, portable_bundle,
    route_guard::{
        self, ApiRoutes, OWN_CONTROLS, READ_CHECKS_OR_APPROVE, READ_RETENTION,
        Requirement::{Members, MembersOrPublicDemo},
    },
    test_catalog,
};

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/overview",
            route_guard::get(
                MembersOrPublicDemo(OWN_CONTROLS.or(&[Role::Reviewer, Role::Tester])),
                workspace_overview,
            ),
        )
        .route(
            "/check-summaries",
            route_guard::get(
                MembersOrPublicDemo(READ_CHECKS_OR_APPROVE.or(&[Role::Reviewer, Role::Tester])),
                list_check_summaries,
            ),
        )
        .route(
            "/checks/{id}",
            route_guard::get(
                MembersOrPublicDemo(READ_CHECKS_OR_APPROVE.or(&[Role::Reviewer, Role::Tester])),
                check_detail,
            ),
        )
        .route(
            "/checks/{id}/export",
            route_guard::post(
                Members(OWN_CONTROLS.or(&[Role::Reviewer, Role::Tester])),
                export_check,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/checks/{id}/bundle",
            route_guard::post(
                Members(OWN_CONTROLS.or(&[Role::Reviewer, Role::Tester])),
                export_bundle,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OverviewQuery {
    source_counts: Option<bool>,
}

#[utoipa::path(
    get,
    path = "/api/overview",
    operation_id = "getWorkspaceOverview",
    params(
        ("sourceCounts" = Option<bool>, Query, description = "false leaves out repositoryCount and tenantCount, which read every recorded check. Defaults to true."),
    ),
    responses(
        (status = 200, description = "Totals for the authorized current checks (the latest run of each rule on each target, without a pass that is over 8 days old or whose source is disconnected, and every self-reported check), up to five recent check summaries, and the nearest open audit engagement milestone", body = Overview),
        (status = 400, description = "sourceCounts is malformed", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 500, description = "Overview could not be read", body = ApiError)
    )
)]
pub async fn workspace_overview(
    State(state): State<AppState>,
    query: Result<Query<OverviewQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Overview>, AppError> {
    let (mut tx, member) = begin_checks_read(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let mut overview = checks::overview(
        &mut tx,
        member.as_ref(),
        query.source_counts.unwrap_or(true),
    )
    .await
    .map_err(errors::database_unavailable)?;
    overview.next_audit_milestone = match member.as_ref() {
        Some(member) => audit_engagement::next_milestone(&mut tx, member)
            .await
            .map_err(errors::database_unavailable)?,
        None => None,
    };
    overview.collection_pause = match member.as_ref() {
        Some(member) if member.is_operator() && member.workspace_id != DEMO_WORKSPACE => {
            let identity = open_compliance_core::installation_identity::read(&mut tx)
                .await
                .map_err(errors::database_unavailable)?;
            identity.collection_paused.then_some(CollectionPauseNotice {
                mode: identity.mode,
                restored_from_backup_at: identity.restored_from_backup_at,
            })
        }
        _ => None,
    };
    finish_checks_read(tx, member.as_ref(), None).await?;
    overview.access = member;
    Ok(Json(overview))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CheckSummaryQuery {
    finding_ids: Option<String>,
    limit: Option<u16>,
    group_by_result: Option<bool>,
    after_result: Option<checks::CheckStatus>,
    after_checked_at: Option<DateTime<Utc>>,
    after_id: Option<String>,
    search: Option<String>,
    language: Option<String>,
    result: Option<String>,
    provider: Option<String>,
    repository: Option<String>,
    current: Option<bool>,
    newer_results: Option<bool>,
}

#[utoipa::path(
    get, path = "/api/check-summaries", operation_id = "listCheckSummaries",
    params(
        ("findingIds" = Option<String>, Query, description = "Comma-separated check IDs for one connector table. Restricts the list to those IDs and includes findings only for operators with check access."),
        ("limit" = Option<u16>, Query, description = "Page size from 1 to 100. Defaults to 25."),
        ("search" = Option<String>, Query, description = "Text the check title, repository, target name, rule ID or identifier contains, ignoring case and surrounding whitespace"),
        ("language" = Option<String>, Query, description = "Interface language code, for example tr. With it, search also matches a built-in test's title as that language shows it."),
        ("result" = Option<String>, Query, description = "Comma-separated check results to keep: passed, failed, insufficient_evidence, not_applicable. Absent keeps every result."),
        ("provider" = Option<String>, Query, description = "Comma-separated connector providers to keep (for example github, aws, google_workspace). Absent keeps every connector and self-reported check."),
        ("repository" = Option<String>, Query, description = "Repository or target name to keep, ignoring case and surrounding whitespace."),
        ("current" = Option<bool>, Query, description = "true keeps only current checks, which the overview totals count: the latest run of each rule on each target, without a pass that is over 8 days old or whose source is disconnected, and every self-reported check. Absent or false keeps earlier runs too."),
        ("newerResults" = Option<bool>, Query, description = "true names on each check the newest later result of the same rule on the same target or subject, for a member who reads every check of the workspace. Defaults to false."),
        ("groupByResult" = Option<bool>, Query, description = "Group by failed, insufficient_evidence, passed, then not_applicable and include filtered resultCounts. Defaults to false."),
        ("afterResult" = Option<checks::CheckStatus>, Query, description = "Copy status from nextCursor with afterCheckedAt and afterId. Required only for grouped cursors, otherwise omit."),
        ("afterCheckedAt" = Option<DateTime<Utc>>, Query, description = "Copy checkedAt verbatim from nextCursor. Requires afterId."),
        ("afterId" = Option<String>, Query, description = "Copy id from nextCursor. Requires afterCheckedAt.")
    ),
    responses(
        (status = 200, description = "Authorized check summaries ordered by checkedAt descending and ID ascending within each optional result group. Only the first page of an unfiltered list is recorded as an Evidence viewed activity event", body = CheckSummaries),
        (status = 400, description = "Invalid page size, result, provider, repository or exclusive cursor", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 500, description = "Check summaries could not be read", body = ApiError)
    )
)]
pub async fn list_check_summaries(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<CheckSummaryQuery>, QueryRejection>,
) -> Result<Json<CheckSummaries>, AppError> {
    let (mut tx, member) = begin_checks_read(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let finding_ids = query
        .finding_ids
        .as_deref()
        .map(|ids| ids.split(',').map(str::to_owned).collect::<Vec<_>>());
    if finding_ids.as_ref().is_some_and(|ids| {
        ids.len() > usize::from(checks::MAX_PAGE_SIZE)
            || ids.iter().any(|id| id.is_empty() || id.contains('\0'))
    }) {
        return Err(errors::invalid());
    }
    let limit = query.limit.unwrap_or(if finding_ids.is_some() {
        checks::MAX_PAGE_SIZE
    } else {
        checks::DEFAULT_PAGE_SIZE
    });
    if !(1..=checks::MAX_PAGE_SIZE).contains(&limit) {
        return Err(errors::invalid());
    }
    let search = query
        .search
        .as_deref()
        .map(str::trim)
        .filter(|search| !search.is_empty());
    if search.is_some_and(|search| search.contains('\0')) {
        return Err(errors::invalid());
    }
    let results = query
        .result
        .as_deref()
        .map(|list| {
            list.split(',')
                .map(|result| {
                    serde_json::from_value::<checks::CheckStatus>(serde_json::Value::from(result))
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()
        .map_err(|_| errors::invalid())?;
    let providers = query
        .provider
        .as_deref()
        .map(|list| {
            list.split(',')
                .map(|provider| Provider::parse(provider).ok_or(()))
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()
        .map_err(|()| errors::invalid())?;
    let repository = query
        .repository
        .as_deref()
        .map(str::trim)
        .filter(|repository| !repository.is_empty());
    if repository.is_some_and(|repository| repository.contains('\0')) {
        return Err(errors::invalid());
    }
    let group_by_result = query.group_by_result.unwrap_or(false);
    let cursor = match (query.after_checked_at, query.after_id, query.after_result) {
        (None, None, None) => None,
        (Some(checked_at), Some(id), status)
            if status.is_some() == group_by_result
                && !id.is_empty()
                && checked_at.timestamp_subsec_nanos().is_multiple_of(1_000)
                && !id.contains('\0') =>
        {
            Some(CheckCursor {
                checked_at,
                id,
                status,
            })
        }
        _ => return Err(errors::invalid()),
    };
    // Later pages, searches and filters are reads inside one visit; only opening the list leaves an event.
    let opens_list = cursor.is_none()
        && search.is_none()
        && results.is_none()
        && providers.is_none()
        && repository.is_none();
    let mut summaries = checks::summaries(
        &mut tx,
        member.as_ref(),
        limit,
        cursor,
        CheckSummaryFilters {
            finding_ids: finding_ids.as_deref(),
            group_by_result,
            search,
            language: query.language.as_deref(),
            results: results.as_deref(),
            providers: providers.as_deref(),
            repository,
            current: query.current.unwrap_or(false),
            newer_results: query.newer_results.unwrap_or(false),
        },
    )
    .await
    .map_err(errors::database_unavailable)?;
    if opens_list {
        finish_checks_read(tx, member.as_ref(), None).await?;
    } else {
        tx.commit().await.map_err(errors::database_unavailable)?;
    }
    summaries.access = member;
    Ok(Json(summaries))
}

#[utoipa::path(
    get, path = "/api/checks/{id}", operation_id = "getCheckDetail",
    params(("id" = String, Path, description = "Check identifier within the session workspace")),
    responses(
        (status = 200, description = "Authorized check with its recorded observations", body = CheckDetail),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Check access was withdrawn (`audit_record_withdrawn`) or restricted to redacted derivatives only (`unredacted_export_restricted`) for this reviewer", body = ApiError),
        (status = 404, description = "Check is unavailable in this scope", body = ApiError),
        (status = 500, description = "Check could not be read", body = ApiError)
    )
)]
pub async fn check_detail(
    State(state): State<AppState>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
) -> Result<Json<CheckDetail>, AppError> {
    let (mut tx, member) = begin_checks_read(&state, &headers).await?;
    if id.contains('\0') {
        return Err(errors::not_found());
    }
    if let Some(ref member) = member {
        tx = checks::reviewer_guard::enforce_reviewer_check_access(tx, member, &id).await?;
    }
    let check = checks::read(&mut tx, member.as_ref(), &id)
        .await
        .map_err(errors::database_unavailable)?
        .pop()
        .ok_or_else(errors::not_found)?;
    let retention_due_at = checks::read_retention_due_at(&mut tx, member.as_ref(), &id)
        .await
        .map_err(errors::database_unavailable)?;
    let out_of_scope = checks::read_out_of_scope(&mut tx, member.as_ref(), &id)
        .await
        .map_err(errors::database_unavailable)?;
    let blockers = match member.as_ref() {
        Some(member) if READ_RETENTION.admits(member) => Some(
            evaluate_blockers(
                &mut tx,
                &member.workspace_id,
                EvidenceRetentionClass::ConnectorReceipts,
                &id,
            )
            .await
            .map_err(errors::database_unavailable)?,
        ),
        _ => None,
    };
    // External reviewers judge a failure and do not repair it.
    let repairs = member
        .as_ref()
        .is_none_or(|member| READ_CHECKS_OR_APPROVE.admits(member));
    let how_to_fix = if check.is_failed() && out_of_scope.is_none() && repairs {
        checks::read_rule_version(&mut tx, member.as_ref(), &id)
            .await
            .map_err(errors::database_unavailable)?
            .and_then(|version| test_catalog::rule_of(&version))
            .map(|entry| entry.how_to_fix)
    } else {
        None
    };
    finish_checks_read(tx, member.as_ref(), Some(&id)).await?;
    Ok(Json(CheckDetail {
        check,
        access: member,
        retention_due_at,
        out_of_scope,
        how_to_fix,
        blockers,
    }))
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CheckDetail {
    pub check: Check,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access: Option<access::Member>,
    /// Scheduled deletion date under the `connector_receipts` retention rule, when configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retention_due_at: Option<DateTime<Utc>>,
    /// Since when the check's repository is out of scope by a member's decision, or its subscription,
    /// project, email domain or account is no longer read. Its result then counts nowhere.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out_of_scope: Option<checks::OutOfScope>,
    /// The test's instructions for a failure, as on the test's page. Present on a failed check that a
    /// shipped test judged, for members of the workspace and not for external reviewers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub how_to_fix: Option<&'static str>,
    /// Active holders blocking deletion of this check's receipts; present only for members who
    /// may read record retention status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blockers: Option<Vec<RetentionBlocker>>,
}

async fn begin_checks_read(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(Transaction<'static, Postgres>, Option<access::Member>), AppError> {
    if state.access.public_demo {
        let tx = state
            .pool
            .begin()
            .await
            .map_err(errors::database_unavailable)?;
        return Ok((tx, None));
    }
    let (tx, member) = access::guard(state, headers).await?;
    Ok((tx, Some(member)))
}

async fn finish_checks_read(
    mut tx: Transaction<'_, Postgres>,
    member: Option<&access::Member>,
    check_id: Option<&str>,
) -> Result<(), AppError> {
    if let Some(member) = member {
        access::event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "evidence_read",
            check_id,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    tx.commit().await.map_err(errors::database_unavailable)
}

#[utoipa::path(
    post,
    path = "/api/checks/{id}/export",
    params(("id" = String, Path, description = "Check identifier within the session workspace")),
    request_body = ExportRequest,
    responses(
        (status = 200, description = "Authorized check with its recorded observations", body = Check),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "Check is unavailable in the session scope", body = ApiError),
        (status = 500, description = "Export could not be prepared", body = ApiError)
    )
)]
pub async fn export_check(
    State(state): State<AppState>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
    payload: Result<Json<ExportRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    let (tx, member, check) = scoped_export(&state, &id, &headers, payload).await?;
    let bytes =
        serde_json::to_vec(&check).map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))?;
    finish_export(tx, &member, &id).await?;
    Ok(open_compliance_core::attachment::response(
        "application/json",
        "evidence.json",
        bytes,
    ))
}

#[utoipa::path(
    post,
    path = "/api/checks/{id}/bundle",
    params(("id" = String, Path, description = "Check identifier within the session workspace")),
    request_body = ExportRequest,
    responses(
        (status = 200, description = "Portable verification archive", body = Vec<u8>, content_type = "application/x-tar"),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "A portable bundle is unavailable in the session scope", body = ApiError),
        (status = 500, description = "Bundle could not be prepared", body = ApiError)
    )
)]
pub async fn export_bundle(
    State(state): State<AppState>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
    payload: Result<Json<ExportRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    let (mut tx, member, check) = scoped_export(&state, &id, &headers, payload).await?;
    #[derive(sqlx::FromRow)]
    struct BundleInput {
        #[sqlx(flatten)]
        capture: github_store::CaptureLocation,
        window_from: Option<chrono::DateTime<chrono::Utc>>,
        window_until: Option<chrono::DateTime<chrono::Utc>>,
        window_complete: Option<bool>,
    }
    let input: BundleInput = sqlx::query_as(
        "SELECT capture.record, capture.artifact_digest,
                linked.window_from, linked.window_until, linked.window_complete
         FROM github_change_captures capture
         LEFT JOIN LATERAL (
             SELECT window_from, window_until, failure IS NULL AS window_complete
             FROM github_collection_runs
             WHERE workspace_id = capture.workspace_id AND capture.check_id = ANY(check_ids)
             ORDER BY id DESC LIMIT 1
         ) linked ON TRUE
         WHERE capture.workspace_id = $1 AND capture.check_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    let window = match (input.window_from, input.window_until, input.window_complete) {
        (Some(from), Some(until), Some(complete)) => Some(portable_bundle::CollectionWindow {
            from,
            until,
            complete,
        }),
        _ => None,
    };
    let failure = || AppError::internal(ErrorCode::BundleUnavailable);
    let capture = input
        .capture
        .read(state.evidence_store.as_ref())
        .await
        .map_err(|_| failure())?;
    let archive = portable_bundle::build(&check, &member.workspace_id, &capture, window)
        .map_err(|_| failure())?;
    finish_export(tx, &member, &id).await?;
    Ok(open_compliance_core::attachment::response(
        "application/x-tar",
        "evidence-bundle.tar",
        archive,
    ))
}
