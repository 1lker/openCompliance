//! Operator HTTP routes for the Render connector: read state, connect with a scoped read-only
//! workspace API key (plus optional Organization Audit log API key), verify, run tests,
//! configure schedule, and disconnect.

use open_compliance_connectors::saved_settings::{self, Candidate, Change, CredentialUpdate};
use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Postgres, Transaction};
use utoipa::ToSchema;

use super::{
    Config, EVENT_CONNECTED, EVENT_SCHEDULE_CONFIGURED, ORG_AUDIT_TOKEN_FILE_ENV, ORG_ID_ENV,
    TOKEN_FILE_ENV, Trigger,
    client::ApiKey,
    deadline, disconnect_inner, disconnected_or_turned_off, observe_stored, persist_run,
    rules::{Parameters, Plan, SCOPE_PURPOSES, SourceError, coverage_reason},
    store::{self, NewConnection, Run},
    valid_org_id,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connector_contract::{
        CoverageReason, Provider,
        health::{self, HealthChange, HealthState},
        schedule::{INTERVAL_HOURS, release_unrecorded},
    },
    connector_inventory::{self, CollectionState},
    errors, hr_roster,
    people::PersonRef,
};

type RenderExt = Option<Extension<Arc<Config>>>;

/// Returns the Render configuration that checks new keys for `workspace`'s connection. Where
/// workspaces save their own keys it does not ask for a saved one: this one is about to be.
fn checking_for(ext: &RenderExt, workspace: &str) -> Option<Arc<Config>> {
    ext.as_ref()
        .map(|Extension(config)| config.clone())
        .filter(|config| config.workspace().is_none_or(|id| id == workspace))
}

/// Returns the Render configuration when `workspace` has the connector set up on this server,
/// hiding that another workspace does.
pub async fn configured_for(
    ext: &RenderExt,
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Arc<Config>>, sqlx::Error> {
    let Some(Extension(config)) = ext else {
        return Ok(None);
    };
    let set_up = config.set_up_for(connection, workspace).await?;
    Ok(set_up.then(|| config.clone()))
}

/// Verify the proposed credentials against the existing target. Drop the pool lease
/// before calling the provider and leave all writes to the guarded settings transaction.
/// The organization ID may come with the keys: it has to be the connected one, because the audit
/// log key is sealed for it. A connection without one takes both together, and both are cleared
/// together.
pub async fn prepare_replacement(
    pool: &sqlx::PgPool,
    workspace: &str,
    ext: &Option<Extension<Arc<Config>>>,
    candidate: &Candidate<'_>,
) -> Result<Option<CredentialUpdate>, AppError> {
    let stored = {
        let mut conn = pool.acquire().await.map_err(errors::database_unavailable)?;
        store::connection(&mut conn, workspace, false)
            .await
            .map_err(errors::database_unavailable)?
    };
    let Some(stored) = stored else {
        return Ok(None);
    };
    let config = checking_for(ext, workspace)
        .ok_or_else(|| errors::conflict(ErrorCode::ConnectorUnavailable))?;
    let refused = || errors::conflict(ErrorCode::SecretReferenceUnverified);
    let clears = |key: &str| {
        candidate
            .0
            .iter()
            .any(|(name, change)| name == key && matches!(change, Change::Clear))
    };
    let clears_audit = clears(ORG_ID_ENV) && clears(ORG_AUDIT_TOKEN_FILE_ENV);
    if candidate.0.iter().any(|(key, change)| match key.as_str() {
        TOKEN_FILE_ENV => matches!(change, Change::Clear),
        ORG_ID_ENV | ORG_AUDIT_TOKEN_FILE_ENV => matches!(change, Change::Clear) && !clears_audit,
        _ => true,
    }) {
        return Err(errors::invalid());
    }
    let org = match (stored.org_id.as_deref(), candidate.get(ORG_ID_ENV)) {
        _ if clears_audit => None,
        (Some(connected), Some(org)) if org != connected => return Err(refused()),
        (Some(connected), _) => Some(connected),
        (None, Some(org)) if super::valid_org_id(org) => Some(org),
        (None, Some(_)) => return Err(errors::invalid()),
        (None, None) => None,
    };
    // The two keys authorize independent endpoints. Keep an omitted key sealed,
    // even when the provider would no longer accept it.
    let until = deadline();
    let sealed = if let Some(value) = candidate.get(TOKEN_FILE_ENV) {
        let token = ApiKey::parse(value).ok_or_else(refused)?;
        let owners = config.render().owners(&token, until).await;
        if owners.error.is_some() {
            return Err(refused());
        }
        if !owners
            .items
            .iter()
            .any(|owner| owner.id == stored.target_id)
        {
            let owner = config
                .render()
                .owner(&token, &stored.target_id, until)
                .await
                .map_err(|_| refused())?;
            if !matches!(owner, Some(owner) if owner.id == stored.target_id) {
                return Err(refused());
            }
        }
        config
            .seal()
            .seal_workspace_token(workspace, &stored.target_id, &token)
            .ok_or_else(refused)?
    } else {
        stored.sealed_token
    };
    let sealed_audit = if let Some(value) = candidate.get(ORG_AUDIT_TOKEN_FILE_ENV) {
        let org = org.ok_or_else(errors::invalid)?;
        let audit_key = ApiKey::parse(value).ok_or_else(refused)?;
        config
            .render()
            .probe_org_audit_logs(&audit_key, org, until)
            .await
            .map_err(|_| refused())?;
        Some(
            config
                .seal()
                .seal_org_audit_token(workspace, org, &audit_key)
                .ok_or_else(refused)?,
        )
    } else if clears_audit {
        None
    } else {
        stored.sealed_org_audit_token
    };
    if org.is_some() != sealed_audit.is_some() {
        return Err(errors::invalid());
    }
    Ok(Some(sqlx::query("UPDATE render_connections SET sealed_token = $3, sealed_org_audit_token = $4, org_id = $5,
        claim_fence = nextval('render_connection_fence') WHERE workspace_id = $1 AND claim_fence = $2")
        .bind(workspace.to_owned()).bind(stored.claim_fence).bind(sealed).bind(sealed_audit)
        .bind(org.map(str::to_owned))))
}

fn upstream_failure(error: SourceError) -> AppError {
    match error {
        SourceError::Authentication => errors::conflict(ErrorCode::RenderTokenRefused),
        SourceError::PermissionDenied => errors::conflict(ErrorCode::RenderScopeMissing),
        SourceError::PlanNotIncluded => errors::conflict(ErrorCode::RenderPlanNotIncluded),
        SourceError::RateLimited => AppError::too_many_requests(ErrorCode::RenderRateLimited),
        SourceError::PaginationGap
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => AppError::bad_gateway(ErrorCode::RenderUnavailable),
    }
}

/// Active connection details shown to workspace operators (never contains secrets).
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = RenderConnectionDetails)]
pub struct ConnectionDetails {
    pub target_id: String,
    pub target_name: String,
    pub plan: Plan,
    #[schema(required = true)]
    pub org_id: Option<String>,
    pub has_org_audit_token: bool,
    pub parameters: Parameters,
    pub connected_at: DateTime<Utc>,
    pub connected_by: PersonRef,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = RenderSchedule)]
pub struct Schedule {
    pub enabled: bool,
    pub interval_hours: i32,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = RenderScope)]
pub struct Scope {
    pub scope: &'static str,
    pub purpose: &'static str,
    #[schema(required = true)]
    pub granted: Option<bool>,
}

/// Render connector state as returned by operator endpoints.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = RenderConnection)]
pub struct Connection {
    pub access: Member,
    pub configured: bool,
    pub has_token_file: bool,
    #[schema(required = true)]
    pub secret_reference: Option<String>,
    pub health: HealthState,
    pub disconnected: bool,
    #[schema(required = true)]
    pub connection: Option<ConnectionDetails>,
    #[schema(required = true)]
    pub schedule: Option<Schedule>,
    #[schema(required = true)]
    pub next_run_at: Option<DateTime<Utc>>,
    pub running: bool,
    pub scopes: Vec<Scope>,
    #[schema(required = true)]
    pub latest_run: Option<Run>,
}

/// Request body for `POST /api/connectors/render/connect`.
///
/// Credentials are never accepted in HTTP request bodies; workspace and optional organization
/// audit API keys are read strictly from server-configured secret files
/// (`OPEN_COMPLIANCE_RENDER_TOKEN_FILE` and `OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE`) or, when
/// the server hosts several workspaces, from the keys this workspace saved.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderConnectRequest)]
pub struct ConnectRequest {
    /// Optional Render owner ID to select if a key sees more than one workspace.
    #[serde(default)]
    pub owner_id: Option<String>,
    /// Optional Scale/Enterprise Render organization ID (requires
    /// `OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE` on the server or an audit log key this
    /// workspace saved).
    #[serde(default)]
    pub org_id: Option<String>,
    /// Optional operator-declared workspace plan (`hobby`, `pro`, `scale`, `enterprise`, `unknown`).
    #[serde(default)]
    pub plan: Option<Plan>,
    /// Optional rule evaluation parameters (all org-specific values start unset).
    #[serde(default)]
    pub parameters: Option<Parameters>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = RenderScheduleRequest)]
pub struct ScheduleRequest {
    pub interval_hours: i32,
    pub enabled: bool,
}

fn unread_scopes() -> Vec<Scope> {
    SCOPE_PURPOSES
        .iter()
        .map(|(scope, purpose)| Scope {
            scope,
            purpose,
            granted: None,
        })
        .collect()
}

async fn read_view(
    tx: &mut Transaction<'_, Postgres>,
    config: Option<&Config>,
    member: Member,
) -> Result<Connection, sqlx::Error> {
    let Some(config) = config else {
        return Ok(Connection {
            access: member,
            configured: false,
            has_token_file: false,
            secret_reference: None,
            health: HealthState::NotConfigured,
            disconnected: false,
            connection: None,
            schedule: None,
            next_run_at: None,
            running: false,
            scopes: unread_scopes(),
            latest_run: None,
        });
    };
    let workspace = member.workspace_id.clone();
    let stored = store::connection(tx, &workspace, false).await?;
    let sched = store::schedule_row(tx, &workspace).await?;
    let latest_run = store::latest_run(tx, &workspace).await?;
    let health = health::current(tx, &workspace, Provider::Render).await?;
    let disconnected =
        connector_inventory::collection_state(tx, &workspace, Provider::Render, true).await?
            == CollectionState::Disconnected;
    let running = sched.as_ref().is_some_and(|row| row.running);
    let next_due = sched
        .as_ref()
        .and_then(|row| row.next_due_at.filter(|_| row.enabled));
    let schedule = sched.and_then(|row| {
        row.interval_hours.map(|interval_hours| Schedule {
            enabled: row.enabled,
            interval_hours,
        })
    });
    let mut scopes = unread_scopes();
    if let Some(run) = &latest_run
        && run.failure.is_none()
    {
        let statuses = run.receipt.inputs.scope_status();
        for scope in &mut scopes {
            scope.granted = statuses
                .iter()
                .find(|(name, _)| *name == scope.scope)
                .and_then(|(_, granted)| *granted);
        }
    }
    let connection = stored.map(|row| ConnectionDetails {
        plan: row.parsed_plan(),
        target_id: row.target_id,
        target_name: row.target_name,
        has_org_audit_token: row.sealed_org_audit_token.is_some(),
        org_id: row.org_id,
        parameters: row.config_json.0,
        connected_at: row.connected_at,
        connected_by: row.connected_by.0,
    });
    Ok(Connection {
        access: member,
        configured: true,
        has_token_file: true,
        secret_reference: config.token_file(),
        health,
        disconnected,
        connection,
        schedule,
        next_run_at: next_due.filter(|_| !disconnected),
        running,
        scopes,
        latest_run,
    })
}

async fn operator_without_tx(
    state: &AppState,
    render: &RenderExt,
    headers: &HeaderMap,
) -> Result<(Member, Arc<Config>), AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(headers)?;
    let member = access::current_member(state, headers).await?;
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(errors::database_unavailable)?;
    let config = configured_for(render, &mut conn, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    Ok((member, config))
}

async fn write_tx(
    state: &AppState,
    headers: &HeaderMap,
    member: &Member,
) -> Result<Transaction<'static, Postgres>, AppError> {
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, state, headers, member).await?;
    Ok(tx)
}

#[utoipa::path(
    get,
    path = "/api/connectors/render",
    operation_id = "readRenderConnection",
    responses(
        (status = 200, description = "Render connector state, scopes, schedule, and latest run", body = Connection),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access required", body = ApiError),
        (status = 404, description = "Unavailable in public demo mode", body = ApiError),
        (status = 500, description = "Could not read Render connection", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    render: RenderExt,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    state.access.require_private_mode()?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&render, &mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    let view = read_view(&mut tx, config.as_deref(), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(view))
}

#[utoipa::path(
    post,
    path = "/api/connectors/render/connect",
    operation_id = "connectRender",
    request_body = ConnectRequest,
    responses(
        (status = 200, description = "Render workspace verified, sealed, and connected", body = Connection),
        (status = 400, description = "Invalid parameters or org ID, or an API key that cannot be read", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or request origin refused", body = ApiError),
        (status = 404, description = "Render connector is not enabled for this workspace", body = ApiError),
        (status = 409, description = "Render refused the API key or required scope, or the workspace's saved settings changed (connector_scope_changed) or the connector was disconnected (connector_disconnected) while Render was being read", body = ApiError),
        (status = 429, description = "Render API rate limit exceeded", body = ApiError),
        (status = 500, description = "Could not save Render connection", body = ApiError),
        (status = 502, description = "Render API was unavailable", body = ApiError)
    )
)]
pub async fn connect(
    State(state): State<AppState>,
    render: RenderExt,
    headers: HeaderMap,
    payload: Result<Json<ConnectRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    let (member, config) = operator_without_tx(&state, &render, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;

    let parameters = payload.parameters.unwrap_or_default().normalized();
    if let Err(code) = parameters.validate() {
        return Err(errors::invalid_code(code));
    }

    let wanted_owner = match payload
        .owner_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
    {
        Some(id) => {
            if !valid_org_id(id) {
                return Err(errors::invalid());
            }
            Some(id)
        }
        None => None,
    };

    // `before` is read ahead of the keys: a disconnect from here on deletes them, so they must not
    // be stored again.
    let (before, saved_before, credentials) = {
        let mut conn = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        let before =
            connector_inventory::changed_at(&mut conn, &member.workspace_id, Provider::Render)
                .await
                .map_err(errors::database_unavailable)?;
        let saved = saved_settings::saved_at(&mut *conn, Provider::Render, TOKEN_FILE_ENV)
            .await
            .map_err(errors::database_unavailable)?;
        let credentials = config
            .read_credentials(&mut conn, &member.workspace_id)
            .await
            .map_err(errors::database_unavailable)?;
        (before, saved, credentials)
    };
    let token = credentials
        .token
        .as_ref()
        .ok_or_else(|| errors::invalid_code(ErrorCode::RenderTokenFileUnreadable))?;

    let wanted_org = match payload.org_id.as_deref().map(str::trim) {
        Some(id) if !valid_org_id(id) => return Err(errors::invalid()),
        wanted => wanted,
    };
    let org_audit = match &credentials.org_audit {
        Some(saved) => {
            let org_tok = saved.token.as_ref().ok_or_else(|| {
                errors::invalid_code(ErrorCode::RenderOrgAuditTokenFileUnreadable)
            })?;
            Some((wanted_org.unwrap_or(&saved.org_id), org_tok))
        }
        None if wanted_org.is_some() => {
            return Err(errors::invalid_code(ErrorCode::RenderOrgAuditPairRequired));
        }
        None => None,
    };

    let call_deadline = deadline();
    let owners = config.render().owners(token, call_deadline).await;
    let owners_error = owners.error;
    let owner = match wanted_owner {
        Some(wanted) => {
            if owners_error != Some(SourceError::Authentication)
                && let Some(owner) = owners.items.into_iter().find(|owner| owner.id == wanted)
            {
                owner
            } else if let Some(error) = owners_error {
                return Err(upstream_failure(error));
            } else {
                match config.render().owner(token, wanted, call_deadline).await {
                    Ok(Some(owner)) if owner.id == wanted => owner,
                    Ok(None) => {
                        return Err(errors::conflict(ErrorCode::RenderOwnerNotFound));
                    }
                    Ok(Some(_)) => return Err(upstream_failure(SourceError::InvalidResponse)),
                    Err(error) => return Err(upstream_failure(error)),
                }
            }
        }
        None => {
            if let Some(error) = owners_error {
                return Err(upstream_failure(error));
            }
            owners
                .items
                .into_iter()
                .next()
                .ok_or_else(|| errors::conflict(ErrorCode::RenderOwnerNotFound))?
        }
    };

    if let Some((oid, org_tok)) = org_audit {
        match config
            .render()
            .probe_org_audit_logs(org_tok, oid, call_deadline)
            .await
        {
            Ok(()) | Err(SourceError::PlanNotIncluded) => {}
            Err(SourceError::Authentication) => {
                return Err(errors::conflict(ErrorCode::RenderOrgAuditTokenRefused));
            }
            Err(other) => return Err(upstream_failure(other)),
        }
    }

    let sealed_token = config
        .seal()
        .seal_workspace_token(&member.workspace_id, &owner.id, token)
        .ok_or_else(|| AppError::internal(ErrorCode::RenderSealUnavailable))?;
    let sealed_org_token = match org_audit {
        Some((oid, org_tok)) => Some(
            config
                .seal()
                .seal_org_audit_token(&member.workspace_id, oid, org_tok)
                .ok_or_else(|| AppError::internal(ErrorCode::RenderSealUnavailable))?,
        ),
        None => None,
    };

    let plan = payload.plan.unwrap_or(Plan::Unknown);

    let mut tx = write_tx(&state, &headers, &member).await?;
    if !config
        .still_connects_with(&mut tx, &member.workspace_id, &credentials)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::conflict(ErrorCode::ConnectorScopeChanged));
    }
    connector_inventory::store::lock_if_unchanged(
        &mut tx,
        &member.workspace_id,
        Provider::Render,
        std::slice::from_ref(&owner.id),
        &member.member_id,
        before,
    )
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(|| errors::conflict(ErrorCode::ConnectorDisconnected))?;
    // The keys can be deleted while nothing is connected, which leaves the inventory as it was.
    if saved_settings::saved_at(&mut *tx, Provider::Render, TOKEN_FILE_ENV)
        .await
        .map_err(errors::database_unavailable)?
        != saved_before
    {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }
    connector_inventory::store::set_resources(
        &mut tx,
        &member.workspace_id,
        Provider::Render,
        std::slice::from_ref(&owner.id),
        &member.member_id,
    )
    .await
    .map_err(errors::database_unavailable)?;
    connector_inventory::store::set_connected(
        &mut tx,
        &member.workspace_id,
        Provider::Render,
        true,
        &member.member_id,
    )
    .await
    .map_err(errors::database_unavailable)?;
    store::upsert_connection(
        &mut tx,
        &member,
        NewConnection {
            target_id: &owner.id,
            target_name: &owner.name,
            plan,
            sealed_token: &sealed_token,
            org_id: org_audit.map(|(oid, _)| oid),
            sealed_org_audit_token: sealed_org_token.as_deref(),
            parameters: &parameters,
        },
    )
    .await
    .map_err(errors::database_input)?;
    health::record_change(
        &mut tx,
        &member.workspace_id,
        Provider::Render,
        HealthChange {
            state: HealthState::Configured,
            reason: None,
        },
    )
    .await
    .map_err(errors::database_unavailable)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        EVENT_CONNECTED,
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let view = read_view(&mut tx, Some(&config), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(view))
}

async fn record_verify_failure(
    state: &AppState,
    headers: &HeaderMap,
    member: &Member,
    claim_fence: i64,
    change: HealthChange,
) -> Result<(), AppError> {
    let mut tx = write_tx(state, headers, member).await?;
    if connector_inventory::disconnected_held(&mut tx, &member.workspace_id, Provider::Render)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }
    if store::still_connected(&mut tx, &member.workspace_id, claim_fence)
        .await
        .map_err(errors::database_unavailable)?
    {
        health::record_change(&mut tx, &member.workspace_id, Provider::Render, change)
            .await
            .map_err(errors::database_unavailable)?;
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(())
}

fn verify_failure_health(error: SourceError) -> HealthChange {
    match error {
        SourceError::Authentication => HealthChange {
            state: HealthState::Revoked,
            reason: None,
        },
        other => HealthChange {
            state: HealthState::Degraded,
            reason: Some(coverage_reason(other)),
        },
    }
}

#[utoipa::path(
    post,
    path = "/api/connectors/render/verify",
    operation_id = "verifyRenderConnection",
    responses(
        (status = 200, description = "Render connection verified against GET /v1/owners", body = Connection),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or request origin refused", body = ApiError),
        (status = 404, description = "No Render connection for this workspace", body = ApiError),
        (status = 409, description = "Render refused the stored API key or required scope, or the connector was disconnected", body = ApiError),
        (status = 429, description = "Render API rate limit exceeded", body = ApiError),
        (status = 500, description = "Could not verify Render connection", body = ApiError),
        (status = 502, description = "Render API was unavailable", body = ApiError)
    )
)]
pub async fn verify(
    State(state): State<AppState>,
    render: RenderExt,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (member, config) = operator_without_tx(&state, &render, &headers).await?;
    let stored = {
        let mut conn = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        connector_inventory::require_connected(&mut conn, &member.workspace_id, Provider::Render)
            .await?;
        store::connection(&mut conn, &member.workspace_id, false)
            .await
            .map_err(errors::database_unavailable)?
    }
    .ok_or_else(errors::not_found)?;
    let Some(token) = config.seal().open_workspace_token(
        &member.workspace_id,
        &stored.target_id,
        &stored.sealed_token,
    ) else {
        record_verify_failure(
            &state,
            &headers,
            &member,
            stored.claim_fence,
            HealthChange {
                state: HealthState::Revoked,
                reason: None,
            },
        )
        .await?;
        return Err(errors::conflict(ErrorCode::RenderTokenRefused));
    };

    let call_deadline = deadline();
    let owners = config.render().owners(&token, call_deadline).await;
    let owners_error = owners.error;
    let owner = if owners_error != Some(SourceError::Authentication)
        && let Some(owner) = owners
            .items
            .into_iter()
            .find(|owner| owner.id == stored.target_id)
    {
        owner
    } else if let Some(error) = owners_error {
        record_verify_failure(
            &state,
            &headers,
            &member,
            stored.claim_fence,
            verify_failure_health(error),
        )
        .await?;
        return Err(upstream_failure(error));
    } else {
        match config
            .render()
            .owner(&token, &stored.target_id, call_deadline)
            .await
        {
            Ok(Some(owner)) if owner.id == stored.target_id => owner,
            Ok(None) => {
                record_verify_failure(
                    &state,
                    &headers,
                    &member,
                    stored.claim_fence,
                    HealthChange {
                        state: HealthState::Degraded,
                        reason: Some(CoverageReason::MissingPermission),
                    },
                )
                .await?;
                return Err(errors::conflict(ErrorCode::RenderOwnerNotFound));
            }
            Ok(Some(_)) => {
                record_verify_failure(
                    &state,
                    &headers,
                    &member,
                    stored.claim_fence,
                    HealthChange {
                        state: HealthState::Degraded,
                        reason: Some(CoverageReason::SourceUnavailable),
                    },
                )
                .await?;
                return Err(upstream_failure(SourceError::InvalidResponse));
            }
            Err(error) => {
                record_verify_failure(
                    &state,
                    &headers,
                    &member,
                    stored.claim_fence,
                    verify_failure_health(error),
                )
                .await?;
                return Err(upstream_failure(error));
            }
        }
    };

    if let (Some(oid), Some(sealed_org)) = (
        stored.org_id.as_deref(),
        stored.sealed_org_audit_token.as_deref(),
    ) {
        let Some(org_tok) =
            config
                .seal()
                .open_org_audit_token(&member.workspace_id, oid, sealed_org)
        else {
            record_verify_failure(
                &state,
                &headers,
                &member,
                stored.claim_fence,
                HealthChange {
                    state: HealthState::Revoked,
                    reason: None,
                },
            )
            .await?;
            return Err(errors::conflict(ErrorCode::RenderOrgAuditTokenRefused));
        };
        match config
            .render()
            .probe_org_audit_logs(&org_tok, oid, call_deadline)
            .await
        {
            Ok(()) | Err(SourceError::PlanNotIncluded) => {}
            Err(SourceError::Authentication) => {
                record_verify_failure(
                    &state,
                    &headers,
                    &member,
                    stored.claim_fence,
                    HealthChange {
                        state: HealthState::Revoked,
                        reason: None,
                    },
                )
                .await?;
                return Err(errors::conflict(ErrorCode::RenderOrgAuditTokenRefused));
            }
            Err(other) => {
                record_verify_failure(
                    &state,
                    &headers,
                    &member,
                    stored.claim_fence,
                    HealthChange {
                        state: HealthState::Degraded,
                        reason: Some(coverage_reason(other)),
                    },
                )
                .await?;
                return Err(upstream_failure(other));
            }
        }
    }

    let mut tx = write_tx(&state, &headers, &member).await?;
    if connector_inventory::disconnected_held(&mut tx, &member.workspace_id, Provider::Render)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }
    if !store::still_connected(&mut tx, &member.workspace_id, stored.claim_fence)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::conflict(ErrorCode::RenderConnectionChanged));
    }
    store::refresh_target_name(&mut tx, &member.workspace_id, &owner.id, &owner.name)
        .await
        .map_err(errors::database_unavailable)?;
    health::record_change(
        &mut tx,
        &member.workspace_id,
        Provider::Render,
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    )
    .await
    .map_err(errors::database_unavailable)?;
    let view = read_view(&mut tx, Some(&config), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(view))
}

#[utoipa::path(
    post,
    path = "/api/connectors/render/runs",
    operation_id = "runRenderTests",
    responses(
        (status = 200, description = "Completed one Render collection run and recorded all 29 checks", body = Connection),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or request origin refused", body = ApiError),
        (status = 404, description = "No Render connection for this workspace", body = ApiError),
        (status = 409, description = "A run is already in progress, connector is disconnected, or connection changed during collection", body = ApiError),
        (status = 500, description = "Run could not be recorded", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    render: RenderExt,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (member, config) = operator_without_tx(&state, &render, &headers).await?;
    let run_deadline = deadline();

    let (stored, roster, claim) = {
        let mut claim_tx = write_tx(&state, &headers, &member).await?;
        connector_inventory::require_connected(
            &mut claim_tx,
            &member.workspace_id,
            Provider::Render,
        )
        .await?;
        let stored = store::connection(&mut claim_tx, &member.workspace_id, false)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(errors::not_found)?;
        let roster = hr_roster::latest_for_checks(&mut claim_tx, &member.workspace_id, Utc::now())
            .await
            .map_err(errors::database_unavailable)?;
        let claim = store::claim_now(&mut claim_tx, &member.workspace_id)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(|| errors::conflict(ErrorCode::RenderRunInProgress))?;
        claim_tx
            .commit()
            .await
            .map_err(errors::database_unavailable)?;
        (stored, roster, claim)
    };

    // Perform all upstream Render HTTP calls with NO database transaction open.
    let collected =
        observe_stored(&config, &member.workspace_id, &stored, roster, run_deadline).await;

    let write_outcome: Result<Connection, AppError> = async {
        let mut tx = write_tx(&state, &headers, &member).await?;
        if disconnected_or_turned_off(&mut tx, &config, &member.workspace_id)
            .await
            .map_err(errors::database_unavailable)?
        {
            return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
        }
        if !store::still_connected(&mut tx, &member.workspace_id, stored.claim_fence)
            .await
            .map_err(errors::database_unavailable)?
        {
            return Err(errors::conflict(ErrorCode::RenderConnectionChanged));
        }
        if !store::lock_claim(&mut tx, &claim)
            .await
            .map_err(errors::database_unavailable)?
        {
            return Err(errors::conflict(ErrorCode::RenderRunSuperseded));
        }
        persist_run(
            &mut tx,
            &member.workspace_id,
            Trigger::Manual,
            Some(&member.member_id),
            &collected,
        )
        .await
        .map_err(|_| {
            tracing::error!(
                code = ErrorCode::RenderRunUnavailable.as_str(),
                "Database operation failed"
            );
            AppError::internal(ErrorCode::RenderRunUnavailable)
        })?;
        store::release(&mut tx, &claim)
            .await
            .map_err(errors::database_unavailable)?;
        let view = read_view(&mut tx, Some(&config), member)
            .await
            .map_err(errors::database_unavailable)?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        Ok(view)
    }
    .await;

    if write_outcome.is_err() {
        release_unrecorded(&state.pool, Provider::Render, &claim.workspace, claim.fence).await;
    }

    write_outcome.map(Json)
}

#[utoipa::path(
    post,
    path = "/api/connectors/render/schedule",
    operation_id = "scheduleRenderTests",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "Render schedule saved", body = Connection),
        (status = 400, description = "Invalid schedule interval", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or request origin refused", body = ApiError),
        (status = 404, description = "No Render connection for this workspace", body = ApiError),
        (status = 409, description = "Connector is disconnected in the inventory", body = ApiError),
        (status = 500, description = "Schedule could not be saved", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    render: RenderExt,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&render, &mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    if payload.enabled {
        connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::Render)
            .await?;
        if store::connection(&mut tx, &member.workspace_id, false)
            .await
            .map_err(errors::database_unavailable)?
            .is_none()
        {
            return Err(errors::not_found());
        }
    }
    store::configure_schedule(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        payload.interval_hours,
        payload.enabled,
    )
    .await
    .map_err(errors::database_input)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        EVENT_SCHEDULE_CONFIGURED,
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let view = read_view(&mut tx, Some(&config), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(view))
}

#[utoipa::path(
    post,
    path = "/api/connectors/render/disconnect",
    operation_id = "disconnectRender",
    responses(
        (status = 200, description = "Render connection and the settings saved in the app deleted, and marked disconnected", body = Connection),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or request origin refused", body = ApiError),
        (status = 404, description = "Render connector is not enabled for this workspace", body = ApiError),
        (status = 500, description = "Could not disconnect Render", body = ApiError)
    )
)]
pub async fn disconnect(
    State(state): State<AppState>,
    render: RenderExt,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&render, &mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    // Whoever connects locks the saved settings before the inventory.
    saved_settings::lock_own(&mut *tx, &member.workspace_id, Provider::Render)
        .await
        .map_err(errors::database_unavailable)?;
    if !disconnect_inner(&mut tx, &member.workspace_id, &member.member_id)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::not_found());
    }
    let forgotten = saved_settings::forget(
        &mut tx,
        Provider::Render,
        &member.workspace_id,
        &member.member_id,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let config = (!forgotten.unconfigured).then_some(config);
    let view = read_view(&mut tx, config.as_deref(), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    forgotten.reload();
    Ok(Json(view))
}
