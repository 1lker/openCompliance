use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use sqlx::{Postgres, Transaction};

use super::{
    SHIPPED,
    view::{self, Catalog, DetailError, RuleDetail, Sources, Viewer},
};
use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member, Role},
    api_error,
    connector_contract::{Provider, health},
    connector_inventory::{self, CollectionState, github},
    control_register::not_found,
    page_cursor::{AfterQuery, after_cursor},
};

/// Operators read the whole catalog; reviewers read the entries behind their
/// engagement selections. Testers and participants are refused with 403.
async fn reader(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(Transaction<'static, Postgres>, Member), ApiFailure> {
    let (tx, member) = access::signed_in_member(state, headers).await?;
    if !matches!(member.role, Role::Operator | Role::Reviewer) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "operator_or_reviewer_required",
        ));
    }
    Ok((tx, member))
}

fn viewer(member: &Member) -> Viewer<'_> {
    Viewer {
        workspace: &member.workspace_id,
        reviewer: (member.role == Role::Reviewer).then_some(member.member_id.as_str()),
    }
}

/// Configured sources: the deployment's GitHub connection for this workspace and a
/// Google Workspace connection with recorded health, each only while the connector
/// inventory lets it collect. A disconnected source, or GitHub with its configured
/// repository left out of the selection, reads as disabled.
async fn sources(
    state: &AppState,
    tx: &mut Transaction<'static, Postgres>,
    workspace: &str,
) -> Result<Sources, ApiFailure> {
    let mut configured = Vec::new();
    if let Some(connection) = state
        .github
        .as_deref()
        .filter(|connection| connection.workspace() == workspace)
        && github::collecting(tx, connection)
            .await
            .map_err(access::unavailable)?
    {
        configured.push(Provider::Github);
    }
    let google = health::current(tx, workspace, Provider::GoogleWorkspace)
        .await
        .map_err(access::unavailable)?
        != health::HealthState::NotConfigured;
    if connector_inventory::collection_state(tx, workspace, Provider::GoogleWorkspace, google)
        .await
        .map_err(access::unavailable)?
        == CollectionState::Connected
    {
        configured.push(Provider::GoogleWorkspace);
    }
    let github_interval_hours = sqlx::query_scalar::<_, i32>(
        "SELECT interval_hours FROM github_check_schedules WHERE workspace_id = $1 AND enabled",
    )
    .bind(workspace)
    .fetch_optional(&mut **tx)
    .await
    .map_err(access::unavailable)?;
    Ok(Sources {
        configured,
        github_interval_hours,
    })
}

#[utoipa::path(
    get,
    path = "/api/test-catalog",
    operation_id = "listTestCatalog",
    responses(
        (status = 200, description = "Shipped rules with their versions, permissions, cadence, mapped requirements and per-scope state, plus stored results of unknown rules", body = Catalog),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator or reviewer access is required", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 500, description = "The catalog could not be read", body = ApiError)
    )
)]
pub(crate) async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Catalog>, ApiFailure> {
    let (mut tx, member) = reader(&state, &headers).await?;
    let sources = sources(&state, &mut tx, &member.workspace_id).await?;
    let mut catalog = view::catalog(&mut tx, viewer(&member), &sources, SHIPPED)
        .await
        .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    catalog.access = Some(member);
    Ok(Json(catalog))
}

#[utoipa::path(
    get,
    path = "/api/test-catalog/{ruleId}",
    operation_id = "readTestCatalogRule",
    params(
        ("ruleId" = String, Path, description = "Rule identifier, such as github.change-approval"),
        ("after" = Option<String>, Query, description = "The nextAfter value of the previous page of runs")
    ),
    responses(
        (status = 200, description = "The rule's entry, its runs newest first and the controls that pin it", body = RuleDetail),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator or reviewer access is required", body = ApiError),
        (status = 404, description = "Unknown rule, or no selected record of it for this reviewer", body = ApiError),
        (status = 500, description = "The rule could not be read", body = ApiError)
    )
)]
pub(crate) async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<AfterQuery>, QueryRejection>,
) -> Result<Json<RuleDetail>, ApiFailure> {
    let (mut tx, member) = reader(&state, &headers).await?;
    let Path(rule_id) = path.map_err(|_| not_found())?;
    let after = after_cursor(query)?;
    let sources = sources(&state, &mut tx, &member.workspace_id).await?;
    let mut detail = view::rule(
        &mut tx,
        viewer(&member),
        &sources,
        SHIPPED,
        &rule_id,
        after.as_deref(),
    )
    .await
    .map_err(|error| match error {
        DetailError::NotFound => not_found(),
        DetailError::InvalidCursor => access::invalid(),
        DetailError::Database(error) => access::unavailable(error),
    })?;
    tx.commit().await.map_err(access::unavailable)?;
    detail.access = Some(member);
    Ok(Json(detail))
}
