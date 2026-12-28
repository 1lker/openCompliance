//! Operator HTTP routes for the MongoDB Atlas connector: read status, connect with an OAuth 2.0
//! Service Account (`ORG_READ_ONLY`), verify credentials, run all 25 checks now, configure the
//! schedule, and disconnect.

use open_compliance_connectors::saved_settings::{self, Candidate, CredentialUpdate};
use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    CLIENT_ID, CLIENT_SECRET_FILE, CONNECTED, Config, ORG_ID, RunError, SCHEDULE_CONFIGURED,
    Trigger,
    client::ClientSecret,
    deadline, disconnected_or_turned_off, observe,
    rules::{Parameters, SCOPE_PURPOSES, SourceError},
    store::{self, NewConnection, Run},
    store_run, valid_atlas_id, valid_client_id,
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

type MongodbAtlasExt = Option<Extension<Arc<Config>>>;

/// Returns the MongoDB Atlas configuration that checks a new secret for `workspace`'s connection.
/// Where workspaces save their own secrets it does not ask for a saved one: this one is about to be.
fn checking_for(ext: &MongodbAtlasExt, workspace: &str) -> Option<Arc<Config>> {
    ext.as_ref()
        .map(|Extension(config)| config.clone())
        .filter(|config| config.workspace().is_none_or(|id| id == workspace))
}

/// Returns the MongoDB Atlas configuration when `workspace` has the connector set up on this
/// server, hiding that another workspace does.
pub async fn configured_for(
    ext: &MongodbAtlasExt,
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
/// Where workspaces save their own settings the organization ID may come with the secret: it has
/// to be the connected one.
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
    let allowed: &[&str] = match config.workspace() {
        Some(_) => &[CLIENT_SECRET_FILE, CLIENT_ID],
        None => &[CLIENT_SECRET_FILE, CLIENT_ID, ORG_ID],
    };
    if !candidate.only(allowed) {
        return Err(errors::invalid());
    }
    let client_id = candidate.get(CLIENT_ID).unwrap_or(&stored.client_id);
    if !valid_client_id(client_id) {
        return Err(errors::invalid());
    }
    if candidate
        .get(ORG_ID)
        .is_some_and(|org| org != stored.target_id)
    {
        return Err(refused());
    }
    let secret = candidate
        .get(CLIENT_SECRET_FILE)
        .and_then(ClientSecret::parse)
        .ok_or_else(refused)?;
    let until = deadline();
    let token = config
        .atlas()
        .exchange_token(client_id, &secret, until)
        .await
        .map_err(|_| refused())?;
    let identity = config
        .atlas()
        .verify_org(&token, &stored.target_id, until)
        .await
        .map_err(|_| refused())?;
    if identity.id != stored.target_id {
        return Err(refused());
    }
    let sealed = config
        .seal()
        .seal(workspace, &identity.id, &secret)
        .ok_or_else(refused)?;
    Ok(Some(sqlx::query("UPDATE mongodb_atlas_connections SET sealed_client_secret = $3, client_id = $4,
        claim_fence = nextval('mongodb_atlas_connection_fence') WHERE workspace_id = $1 AND claim_fence = $2")
        .bind(workspace.to_owned()).bind(stored.claim_fence).bind(sealed).bind(client_id.to_owned())))
}

fn invalid_atlas_request() -> AppError {
    errors::invalid_code(ErrorCode::InvalidMongodbAtlasRequest)
}

fn map_upstream_error(error: SourceError) -> AppError {
    match error {
        SourceError::Authentication => errors::conflict(ErrorCode::MongodbAtlasCredentialsRefused),
        SourceError::PermissionDenied => errors::conflict(ErrorCode::MongodbAtlasPermissionDenied),
        SourceError::PlanNotIncluded => errors::conflict(ErrorCode::MongodbAtlasPlanNotIncluded),
        SourceError::RateLimited => AppError::bad_gateway(ErrorCode::MongodbAtlasRateLimited),
        SourceError::PaginationGap
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => {
            AppError::bad_gateway(ErrorCode::MongodbAtlasUnavailable)
        }
    }
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasPermissionPurpose)]
pub struct PermissionPurpose {
    pub role_name: &'static str,
    pub purpose: &'static str,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasSchedule)]
pub struct Schedule {
    pub enabled: bool,
    pub interval_hours: i32,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasConnectionDetails)]
pub struct ConnectionDetails {
    pub org_id: String,
    pub org_name: String,
    pub client_id: String,
    pub secret_reference: String,
    pub parameters: Parameters,
    pub connected_at: DateTime<Utc>,
    pub connected_by: PersonRef,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MongodbAtlasConnection)]
pub struct Connection {
    pub access: Member,
    pub configured: bool,
    #[schema(required = true)]
    pub default_org_id: Option<String>,
    pub has_secret_file: bool,
    /// The path of the secret file on the server; empty when this workspace saved the secret.
    pub secret_reference: String,
    pub health: HealthState,
    pub disconnected: bool,
    #[schema(required = true)]
    pub connection: Option<ConnectionDetails>,
    #[schema(required = true)]
    pub schedule: Option<Schedule>,
    #[schema(required = true)]
    pub next_run_at: Option<DateTime<Utc>>,
    pub running: bool,
    pub permissions: Vec<PermissionPurpose>,
    #[schema(required = true)]
    pub latest_run: Option<Run>,
}

/// Request body for `POST /api/connectors/mongodb-atlas/connect`.
/// Credentials are read exclusively from `OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE` on
/// the server or, when it hosts several workspaces, from the secret this workspace saved, and
/// never accepted in HTTP request bodies.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = MongodbAtlasConnectRequest)]
pub struct ConnectRequest {
    /// MongoDB Atlas Organization ID; falls back to `OPEN_COMPLIANCE_MONGODB_ATLAS_ORG_ID` or the
    /// one this workspace saved.
    #[serde(default)]
    pub org_id: Option<String>,
    /// OAuth 2.0 Service Account Client ID; falls back to `OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_ID`
    /// or the one this workspace saved.
    #[serde(default)]
    pub client_id: Option<String>,
    /// Optional organization-specific rule parameters.
    #[serde(default)]
    pub parameters: Option<Parameters>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = MongodbAtlasScheduleRequest)]
pub struct ScheduleRequest {
    pub interval_hours: i32,
    pub enabled: bool,
}

fn permission_purposes() -> Vec<PermissionPurpose> {
    SCOPE_PURPOSES
        .iter()
        .map(|&(role_name, purpose)| PermissionPurpose { role_name, purpose })
        .collect()
}

async fn read_connection(
    connection: &mut PgConnection,
    config: Option<&Config>,
    member: Member,
) -> Result<Connection, sqlx::Error> {
    let Some(config) = config else {
        return Ok(Connection {
            access: member,
            configured: false,
            default_org_id: None,
            has_secret_file: false,
            secret_reference: String::new(),
            health: HealthState::NotConfigured,
            disconnected: false,
            connection: None,
            schedule: None,
            next_run_at: None,
            running: false,
            permissions: permission_purposes(),
            latest_run: None,
        });
    };

    let workspace = member.workspace_id.clone();
    let stored = store::connection(connection, &workspace, false).await?;
    let health = health::current(connection, &workspace, Provider::MongodbAtlas).await?;
    let schedule_row = store::read_schedule(connection, &workspace).await?;
    let running = schedule_row.as_ref().is_some_and(|row| row.running);
    let next_due = schedule_row
        .as_ref()
        .and_then(|row| row.next_due_at.filter(|_| row.enabled));
    let schedule = schedule_row.and_then(|row| {
        row.interval_hours.map(|interval_hours| Schedule {
            enabled: row.enabled,
            interval_hours,
        })
    });
    let disconnected =
        connector_inventory::collection_state(connection, &workspace, Provider::MongodbAtlas, true)
            .await?
            == CollectionState::Disconnected;
    let latest_run = store::latest_run(connection, &workspace).await?;
    let default_org_id = config.default_org_id(connection, &workspace).await?;
    let secret_reference = config.secret_file().unwrap_or_default();

    let details = stored.map(|row| ConnectionDetails {
        org_id: row.target_id,
        org_name: row.target_name,
        client_id: row.client_id,
        secret_reference: secret_reference.clone(),
        parameters: row.config_json.0,
        connected_at: row.connected_at,
        connected_by: row.connected_by.0,
    });

    Ok(Connection {
        access: member,
        configured: true,
        default_org_id,
        has_secret_file: true,
        secret_reference,
        health,
        disconnected,
        connection: details,
        schedule,
        next_run_at: next_due.filter(|_| !disconnected),
        running,
        permissions: permission_purposes(),
        latest_run,
    })
}

/// Admitted operator for a handler that makes upstream Atlas HTTP calls before opening a write
/// transaction. No DB transaction is held across network calls.
async fn operator_for_network(
    state: &AppState,
    ext: &MongodbAtlasExt,
    headers: &HeaderMap,
) -> Result<(Member, Arc<Config>), AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(headers)?;
    let member = access::current_member(state, headers).await?;
    let mut connection = state
        .pool
        .acquire()
        .await
        .map_err(errors::database_unavailable)?;
    let config = configured_for(ext, &mut connection, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    Ok((member, config))
}

#[utoipa::path(
    get,
    path = "/api/connectors/mongodb-atlas",
    operation_id = "readMongodbAtlasConnection",
    responses(
        (status = 200, description = "The workspace's MongoDB Atlas connection, permissions, schedule, health, and latest run with receipt", body = Connection),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access required", body = ApiError),
        (status = 404, description = "Unavailable in public demo", body = ApiError),
        (status = 500, description = "Connection could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    ext: MongodbAtlasExt,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    state.access.require_private_mode()?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&ext, &mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    let view = read_connection(&mut tx, config.as_deref(), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(view))
}

#[utoipa::path(
    post,
    path = "/api/connectors/mongodb-atlas/connect",
    operation_id = "connectMongodbAtlas",
    request_body = ConnectRequest,
    responses(
        (status = 200, description = "OAuth 2.0 Service Account verified and sealed; MongoDB Atlas connection stored", body = Connection),
        (status = 400, description = "Invalid organization ID, client credentials, or rule parameters", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or request origin refused", body = ApiError),
        (status = 404, description = "No MongoDB Atlas connector configured for this workspace", body = ApiError),
        (status = 409, description = "MongoDB Atlas refused the Service Account credentials or permissions, or the workspace's saved settings changed (connector_scope_changed) or the connector was disconnected (connector_disconnected) while Atlas was being read", body = ApiError),
        (status = 500, description = "Connection could not be saved", body = ApiError),
        (status = 502, description = "MongoDB Atlas was unavailable or rate-limited", body = ApiError)
    )
)]
pub async fn connect(
    State(state): State<AppState>,
    ext: MongodbAtlasExt,
    headers: HeaderMap,
    payload: Result<Json<ConnectRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    let (member, config) = operator_for_network(&state, &ext, &headers).await?;
    let Json(payload) = payload.map_err(|_| invalid_atlas_request())?;

    // `before` is read ahead of the secret: a disconnect from here on deletes it, so it must not be
    // stored again.
    let (before, saved_before, credentials) = {
        let mut connection = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        let before = connector_inventory::changed_at(
            &mut connection,
            &member.workspace_id,
            Provider::MongodbAtlas,
        )
        .await
        .map_err(errors::database_unavailable)?;
        let saved =
            saved_settings::saved_at(&mut *connection, Provider::MongodbAtlas, CLIENT_SECRET_FILE)
                .await
                .map_err(errors::database_unavailable)?;
        let credentials = config
            .read_credentials(&mut connection, &member.workspace_id)
            .await
            .map_err(errors::database_unavailable)?;
        (before, saved, credentials)
    };
    let org_id = payload
        .org_id
        .as_deref()
        .or(credentials.org_id.as_deref())
        .map(str::trim)
        .filter(|id| valid_atlas_id(id))
        .ok_or_else(invalid_atlas_request)?
        .to_owned();
    let client_id = payload
        .client_id
        .as_deref()
        .or(credentials.client_id.as_deref())
        .map(str::trim)
        .filter(|id| valid_client_id(id))
        .ok_or_else(invalid_atlas_request)?
        .to_owned();
    let secret = credentials
        .secret
        .as_ref()
        .ok_or_else(invalid_atlas_request)?;
    let parameters = payload.parameters.unwrap_or_default().normalized();
    parameters.validate().map_err(errors::invalid_code)?;

    // Upstream OAuth 2.0 token exchange + org read with NO DB transaction open.
    let run_deadline = deadline();
    let token = config
        .atlas()
        .exchange_token(&client_id, secret, run_deadline)
        .await
        .map_err(map_upstream_error)?;
    let identity = config
        .atlas()
        .verify_org(&token, &org_id, run_deadline)
        .await
        .map_err(map_upstream_error)?;

    let sealed = config
        .seal()
        .seal(&member.workspace_id, &identity.id, secret)
        .ok_or_else(|| AppError::internal(ErrorCode::MongodbAtlasSealUnavailable))?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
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
        Provider::MongodbAtlas,
        std::slice::from_ref(&identity.id),
        &member.member_id,
        before,
    )
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(|| errors::conflict(ErrorCode::ConnectorDisconnected))?;
    // A secret can be deleted while nothing is connected, which leaves the inventory as it was.
    if saved_settings::saved_at(&mut *tx, Provider::MongodbAtlas, CLIENT_SECRET_FILE)
        .await
        .map_err(errors::database_unavailable)?
        != saved_before
    {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }
    connector_inventory::store::set_resources(
        &mut tx,
        &member.workspace_id,
        Provider::MongodbAtlas,
        std::slice::from_ref(&identity.id),
        &member.member_id,
    )
    .await
    .map_err(errors::database_unavailable)?;
    connector_inventory::store::set_connected(
        &mut tx,
        &member.workspace_id,
        Provider::MongodbAtlas,
        true,
        &member.member_id,
    )
    .await
    .map_err(errors::database_unavailable)?;

    store::connect(
        &mut tx,
        &member,
        NewConnection {
            target_id: &identity.id,
            target_name: &identity.name,
            client_id: &client_id,
            sealed_client_secret: &sealed,
            parameters: &parameters,
        },
    )
    .await
    .map_err(errors::database_input)?;

    health::record_change(
        &mut tx,
        &member.workspace_id,
        Provider::MongodbAtlas,
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    )
    .await
    .map_err(errors::database_unavailable)?;

    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        CONNECTED,
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;

    let view = read_connection(&mut tx, Some(&config), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(view))
}

#[utoipa::path(
    post,
    path = "/api/connectors/mongodb-atlas/verify",
    operation_id = "verifyMongodbAtlasConnection",
    responses(
        (status = 200, description = "MongoDB Atlas OAuth 2.0 Service Account verified against the organization", body = Connection),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or request origin refused", body = ApiError),
        (status = 404, description = "No MongoDB Atlas connection in this workspace", body = ApiError),
        (status = 409, description = "Connector is disconnected, or MongoDB Atlas refused the stored credentials or permissions", body = ApiError),
        (status = 500, description = "Verification state could not be saved", body = ApiError),
        (status = 502, description = "MongoDB Atlas was unavailable or rate-limited", body = ApiError)
    )
)]
pub async fn verify(
    State(state): State<AppState>,
    ext: MongodbAtlasExt,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (member, config) = operator_for_network(&state, &ext, &headers).await?;
    let stored = {
        let mut connection = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        connector_inventory::require_connected(
            &mut connection,
            &member.workspace_id,
            Provider::MongodbAtlas,
        )
        .await?;
        store::connection(&mut connection, &member.workspace_id, false)
            .await
            .map_err(errors::database_unavailable)?
    }
    .ok_or_else(errors::not_found)?;

    let Some(secret) = config.seal().open(
        &member.workspace_id,
        &stored.target_id,
        &stored.sealed_client_secret,
    ) else {
        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(errors::database_unavailable)?;
        access::require_same_member(&mut tx, &state, &headers, &member).await?;
        if connector_inventory::disconnected_held(
            &mut tx,
            &member.workspace_id,
            Provider::MongodbAtlas,
        )
        .await
        .map_err(errors::database_unavailable)?
        {
            return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
        }
        if store::still_connected(&mut tx, &member.workspace_id, stored.claim_fence)
            .await
            .map_err(errors::database_unavailable)?
        {
            health::record_change(
                &mut tx,
                &member.workspace_id,
                Provider::MongodbAtlas,
                HealthChange {
                    state: HealthState::Revoked,
                    reason: None,
                },
            )
            .await
            .map_err(errors::database_unavailable)?;
        }
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Err(errors::conflict(ErrorCode::MongodbAtlasCredentialsRefused));
    };

    // Upstream verification with NO DB transaction open.
    let run_deadline = deadline();
    let verification = match config
        .atlas()
        .exchange_token(&stored.client_id, &secret, run_deadline)
        .await
    {
        Ok(token) => {
            config
                .atlas()
                .verify_org(&token, &stored.target_id, run_deadline)
                .await
        }
        Err(error) => Err(error),
    };

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    if connector_inventory::disconnected_held(&mut tx, &member.workspace_id, Provider::MongodbAtlas)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
    }
    let unchanged = store::still_connected(&mut tx, &member.workspace_id, stored.claim_fence)
        .await
        .map_err(errors::database_unavailable)?;

    match verification {
        Ok(identity) => {
            if unchanged {
                store::refresh_target_name(
                    &mut tx,
                    &member.workspace_id,
                    &identity.id,
                    &identity.name,
                )
                .await
                .map_err(errors::database_unavailable)?;
                health::record_change(
                    &mut tx,
                    &member.workspace_id,
                    Provider::MongodbAtlas,
                    HealthChange {
                        state: HealthState::Verified,
                        reason: None,
                    },
                )
                .await
                .map_err(errors::database_unavailable)?;
            }
            let view = read_connection(&mut tx, Some(&config), member)
                .await
                .map_err(errors::database_unavailable)?;
            tx.commit().await.map_err(errors::database_unavailable)?;
            Ok(Json(view))
        }
        Err(error) => {
            if unchanged {
                let change = match error {
                    SourceError::Authentication => HealthChange {
                        state: HealthState::Revoked,
                        reason: None,
                    },
                    SourceError::PermissionDenied => HealthChange {
                        state: HealthState::Degraded,
                        reason: Some(CoverageReason::MissingPermission),
                    },
                    other => HealthChange {
                        state: HealthState::Degraded,
                        reason: Some(super::rules::coverage_reason(other)),
                    },
                };
                health::record_change(
                    &mut tx,
                    &member.workspace_id,
                    Provider::MongodbAtlas,
                    change,
                )
                .await
                .map_err(errors::database_unavailable)?;
            }
            tx.commit().await.map_err(errors::database_unavailable)?;
            Err(map_upstream_error(error))
        }
    }
}

#[utoipa::path(
    post,
    path = "/api/connectors/mongodb-atlas/runs",
    operation_id = "runMongodbAtlasTests",
    responses(
        (status = 200, description = "MongoDB Atlas collection completed and all 25 check results were recorded", body = Connection),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or request origin refused", body = ApiError),
        (status = 404, description = "No MongoDB Atlas connection in this workspace", body = ApiError),
        (status = 409, description = "Connector is disconnected, a run is already in progress, or the connection changed during the run", body = ApiError),
        (status = 500, description = "The run could not be recorded", body = ApiError)
    )
)]
pub async fn run_now(
    State(state): State<AppState>,
    ext: MongodbAtlasExt,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    let (member, config) = operator_for_network(&state, &ext, &headers).await?;

    // Short transaction: verify connected, read connection + HR roster, acquire run lease.
    let (stored, claim, roster) = {
        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(errors::database_unavailable)?;
        access::require_same_member(&mut tx, &state, &headers, &member).await?;
        connector_inventory::require_connected(
            &mut tx,
            &member.workspace_id,
            Provider::MongodbAtlas,
        )
        .await?;
        let stored = store::connection(&mut tx, &member.workspace_id, false)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(errors::not_found)?;
        let claim = store::claim_now(&mut tx, &member.workspace_id)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(|| errors::conflict(ErrorCode::MongodbAtlasRunInProgress))?;
        let roster = hr_roster::latest_for_checks(&mut tx, &member.workspace_id, Utc::now())
            .await
            .map_err(errors::database_unavailable)?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        (stored, claim, roster)
    };

    // Upstream MongoDB Atlas collection with NO DB transaction held.
    let run_deadline = deadline();
    let collected = observe(&config, &member.workspace_id, &stored, roster, run_deadline).await;

    let saved = async {
        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(errors::database_unavailable)?;
        access::require_same_member(&mut tx, &state, &headers, &member).await?;
        if disconnected_or_turned_off(&mut tx, &config, &member.workspace_id)
            .await
            .map_err(errors::database_unavailable)?
        {
            return Err(errors::conflict(ErrorCode::ConnectorDisconnected));
        }
        // Lock `mongodb_atlas_connections` before `mongodb_atlas_check_schedules` so every write
        // transaction follows the canonical order:
        // `connector_inventory` -> `mongodb_atlas_connections` -> `mongodb_atlas_check_schedules`.
        if !store::still_connected(&mut tx, &member.workspace_id, stored.claim_fence)
            .await
            .map_err(errors::database_unavailable)?
        {
            return Err(errors::conflict(ErrorCode::MongodbAtlasNotConnected));
        }
        if !store::lock_claim(&mut tx, &claim)
            .await
            .map_err(errors::database_unavailable)?
        {
            return Err(errors::conflict(ErrorCode::MongodbAtlasRunSuperseded));
        }
        store_run(
            &mut tx,
            &member.workspace_id,
            stored.claim_fence,
            Trigger::Manual,
            Some(&member.member_id),
            &collected,
        )
        .await
        .map_err(|error| match error {
            RunError::Disconnected => errors::conflict(ErrorCode::ConnectorDisconnected),
            RunError::NotConnected => errors::conflict(ErrorCode::MongodbAtlasNotConnected),
            RunError::Superseded => errors::conflict(ErrorCode::MongodbAtlasRunSuperseded),
            RunError::Store => {
                tracing::error!(
                    code = ErrorCode::MongodbAtlasRunUnavailable.as_str(),
                    "Database operation failed"
                );
                AppError::internal(ErrorCode::MongodbAtlasRunUnavailable)
            }
        })?;
        store::release(&mut tx, &claim)
            .await
            .map_err(errors::database_unavailable)?;
        let view = read_connection(&mut tx, Some(&config), member)
            .await
            .map_err(errors::database_unavailable)?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        Ok(Json(view))
    }
    .await;

    if saved.is_err() {
        release_unrecorded(
            &state.pool,
            Provider::MongodbAtlas,
            &claim.workspace,
            claim.fence,
        )
        .await;
    }
    saved
}

#[utoipa::path(
    post,
    path = "/api/connectors/mongodb-atlas/schedule",
    operation_id = "scheduleMongodbAtlasTests",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "MongoDB Atlas collection schedule updated", body = Connection),
        (status = 400, description = "Invalid schedule interval", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or request origin refused", body = ApiError),
        (status = 404, description = "No MongoDB Atlas connector configured or connected for this workspace", body = ApiError),
        (status = 409, description = "Connector is disconnected in the inventory", body = ApiError),
        (status = 500, description = "Schedule could not be saved", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    ext: MongodbAtlasExt,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Connection>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&ext, &mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    let Json(payload) = payload.map_err(|_| invalid_atlas_request())?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    if payload.enabled {
        connector_inventory::require_connected(
            &mut tx,
            &member.workspace_id,
            Provider::MongodbAtlas,
        )
        .await?;
        store::connection(&mut tx, &member.workspace_id, false)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(errors::not_found)?;
    }
    store::save_schedule(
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
        SCHEDULE_CONFIGURED,
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let view = read_connection(&mut tx, Some(&config), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(view))
}

#[utoipa::path(
    post,
    path = "/api/connectors/mongodb-atlas/disconnect",
    operation_id = "disconnectMongodbAtlas",
    responses(
        (status = 200, description = "MongoDB Atlas connection and the settings saved in the app deleted, and inventory marked disconnected", body = Connection),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator access or request origin refused", body = ApiError),
        (status = 404, description = "No MongoDB Atlas connection in this workspace", body = ApiError),
        (status = 500, description = "Connection could not be removed", body = ApiError)
    )
)]
pub async fn disconnect(
    State(state): State<AppState>,
    ext: MongodbAtlasExt,
    headers: HeaderMap,
) -> Result<Json<Connection>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured_for(&ext, &mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    // Whoever connects locks the saved settings before the inventory.
    saved_settings::lock_own(&mut *tx, &member.workspace_id, Provider::MongodbAtlas)
        .await
        .map_err(errors::database_unavailable)?;
    if let Some(existing) =
        connector_inventory::store::read(&mut tx, &member.workspace_id, Provider::MongodbAtlas)
            .await
            .map_err(errors::database_unavailable)?
    {
        connector_inventory::store::lock(
            &mut tx,
            &member.workspace_id,
            Provider::MongodbAtlas,
            &existing.resources,
            &member.member_id,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    store::connection(&mut tx, &member.workspace_id, true)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;

    super::disconnect_from_inventory(&mut tx, &member.workspace_id, &member.member_id)
        .await
        .map_err(errors::database_unavailable)?;
    let forgotten = saved_settings::forget(
        &mut tx,
        Provider::MongodbAtlas,
        &member.workspace_id,
        &member.member_id,
    )
    .await
    .map_err(errors::database_unavailable)?;

    let config = (!forgotten.unconfigured).then_some(config);
    let view = read_connection(&mut tx, config.as_deref(), member)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    forgotten.reload();
    Ok(Json(view))
}
