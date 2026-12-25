//! Which tests a workspace follows: every test, or only the tests its active frameworks need (the
//! default), and a connector that differs from the workspace. A test that is not followed still
//! records its runs as evidence, but no result of it counts as current, raises an alert, opens a
//! task or asks for work (`test_rule_needed` in the database). Administrators choose; every
//! change is recorded in Activity.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{ApiError, AppError, AppState, access, connector_contract::Provider, errors};

/// The OpenAPI tag the published contract groups these routes under.
const OPENAPI_TAG: &str = "test_selection::routes";

/// The kind of the Activity event a change records.
pub const CHANGED: &str = "test_selection_changed";

/// Which tests are followed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TestSelectionMode)]
pub enum Mode {
    /// Only the tests an active framework needs, and every test that supports no framework.
    Needed,
    /// Every test.
    Every,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Needed => "needed",
            Self::Every => "every",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "needed" => Some(Self::Needed),
            "every" => Some(Self::Every),
            _ => None,
        }
    }
}

/// One connector that has recorded test results or a choice of its own.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ConnectorTestSelection)]
pub struct ConnectorSelection {
    provider: Provider,
    /// The connector's own choice; absent when it follows the workspace's.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    mode: Option<Mode>,
}

/// The workspace's choice and each connector's.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestSelection)]
pub struct Selection {
    mode: Mode,
    /// How many shipped frameworks are active. With none, every test is followed whatever the
    /// choice, so a workspace that has not chosen its frameworks misses nothing.
    active_frameworks: i64,
    /// Connectors with recorded test results or a choice of their own, by provider.
    connectors: Vec<ConnectorSelection>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TestSelectionChange)]
pub struct Change {
    mode: Mode,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ConnectorTestSelectionChange)]
pub struct ConnectorChange {
    /// The connector's own choice; null to follow the workspace's.
    mode: Option<Mode>,
}

async fn read(connection: &mut PgConnection, workspace: &str) -> Result<Selection, sqlx::Error> {
    let mode: Option<String> =
        sqlx::query_scalar("SELECT mode FROM workspace_test_selections WHERE workspace_id = $1")
            .bind(workspace)
            .fetch_optional(&mut *connection)
            .await?;
    let active_frameworks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM framework_packs p
         WHERE p.workspace_id = $1 AND p.origin = 'shipped' AND NOT p.superseded
           AND COALESCE((SELECT a.active FROM framework_pack_activations a
                         WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
                         ORDER BY a.id DESC LIMIT 1), false)",
    )
    .bind(workspace)
    .fetch_one(&mut *connection)
    .await?;
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT provider, max(mode) FROM (
             SELECT DISTINCT provider, NULL::text AS mode
             FROM live_connector_heads WHERE workspace_id = $1
             UNION ALL
             SELECT provider, mode FROM connector_test_selections WHERE workspace_id = $1
         ) known
         GROUP BY provider ORDER BY provider",
    )
    .bind(workspace)
    .fetch_all(&mut *connection)
    .await?;
    Ok(Selection {
        mode: mode
            .as_deref()
            .and_then(Mode::parse)
            .unwrap_or(Mode::Needed),
        active_frameworks,
        connectors: rows
            .into_iter()
            .filter_map(|(provider, mode)| {
                Some(ConnectorSelection {
                    provider: Provider::parse(&provider)?,
                    mode: mode.as_deref().and_then(Mode::parse),
                })
            })
            .collect(),
    })
}

#[utoipa::path(
    get,
    path = "/api/test-selection",
    operation_id = "readTestSelection",
    tag = OPENAPI_TAG,
    responses(
        (status = 200, description = "Which tests the workspace follows, and each connector that differs", body = Selection),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Administrator access is required", body = ApiError)
    )
)]
pub async fn show(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Selection>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let selection = read(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(selection))
}

#[utoipa::path(
    put,
    path = "/api/test-selection",
    operation_id = "changeTestSelection",
    tag = OPENAPI_TAG,
    request_body = Change,
    responses(
        (status = 200, description = "Saved; results of tests no longer followed stop counting at once", body = Selection),
        (status = 400, description = "The request is malformed", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Administrator access or request origin was refused", body = ApiError)
    )
)]
pub async fn change(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<Change>, JsonRejection>,
) -> Result<Json<Selection>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(change) = payload.map_err(|_| errors::invalid())?;
    let changed = sqlx::query(
        "INSERT INTO workspace_test_selections (workspace_id, mode, changed_by_member_id)
         VALUES ($1, $2, $3)
         ON CONFLICT (workspace_id) DO UPDATE
         SET mode = excluded.mode, changed_by_member_id = excluded.changed_by_member_id,
             changed_at = statement_timestamp()
         WHERE workspace_test_selections.mode IS DISTINCT FROM excluded.mode",
    )
    .bind(&member.workspace_id)
    .bind(change.mode.as_str())
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .rows_affected()
        > 0;
    if changed {
        access::event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            CHANGED,
            None,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    let selection = read(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(selection))
}

#[utoipa::path(
    put,
    path = "/api/test-selection/connectors/{provider}",
    operation_id = "changeConnectorTestSelection",
    tag = OPENAPI_TAG,
    params(("provider" = String, Path, description = "A connector, such as google_workspace")),
    request_body = ConnectorChange,
    responses(
        (status = 200, description = "Saved; results of tests no longer followed stop counting at once", body = Selection),
        (status = 400, description = "The request is malformed", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Administrator access or request origin was refused", body = ApiError),
        (status = 404, description = "No such connector", body = ApiError)
    )
)]
pub async fn change_connector(
    State(state): State<AppState>,
    Path(provider_name): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ConnectorChange>, JsonRejection>,
) -> Result<Json<Selection>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let provider = Provider::parse(&provider_name).ok_or_else(errors::not_found)?;
    let Json(change) = payload.map_err(|_| errors::invalid())?;
    let changed = match change.mode {
        Some(mode) => sqlx::query(
            "INSERT INTO connector_test_selections (workspace_id, provider, mode, changed_by_member_id)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (workspace_id, provider) DO UPDATE
             SET mode = excluded.mode, changed_by_member_id = excluded.changed_by_member_id,
                 changed_at = statement_timestamp()
             WHERE connector_test_selections.mode IS DISTINCT FROM excluded.mode",
        )
        .bind(&member.workspace_id)
        .bind(provider.as_str())
        .bind(mode.as_str())
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await,
        None => sqlx::query(
            "DELETE FROM connector_test_selections WHERE (workspace_id, provider) = ($1, $2)",
        )
        .bind(&member.workspace_id)
        .bind(provider.as_str())
        .execute(&mut *tx)
        .await,
    }
    .map_err(errors::database_unavailable)?
    .rows_affected()
        > 0;
    if changed {
        access::event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            CHANGED,
            None,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    let selection = read(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(selection))
}
