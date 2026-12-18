//! Administrator routes that connect a connector from the app: read its connection form, save
//! its settings (secrets are sealed with the server encryption secret and never sent back), and
//! turn it off or on. A save or a switch reloads the server's connectors.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use open_compliance_connectors::saved_settings::{self, Change, SaveError, Source};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connector_contract::{Provider, schedule},
    errors,
};

/// The OpenAPI tag the published contract groups these routes under.
const OPENAPI_TAG: &str = "connector_settings::routes";

/// Where a setting's value comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ConnectorSettingSource)]
pub enum SettingSource {
    /// The server's environment sets it; the app cannot change it.
    Environment,
    /// An administrator saved it in the app.
    App,
    /// Nothing sets it.
    Unset,
}

/// One field of a connector's connection form.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ConnectorSettingField)]
pub struct SettingField {
    /// The server setting it fills.
    key: &'static str,
    label: &'static str,
    /// One line under the field; empty when there is nothing to add.
    hint: &'static str,
    /// A token, key or password: never sent back, only whether it is set.
    secret: bool,
    optional: bool,
    /// One of the form's alternatives: one of them is needed, so none is optional by itself.
    alternative: bool,
    source: SettingSource,
    /// The current value of a non-secret setting.
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<String>,
}

/// A connector's connection form and state.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ConnectorSettings)]
pub struct Settings {
    access: Member,
    provider: Provider,
    fields: Vec<SettingField>,
    /// An administrator turned the connector off.
    turned_off: bool,
    /// Why the server refused the connector's settings at its last start, when it did. Names the
    /// setting and what is wrong, never its value.
    #[serde(skip_serializing_if = "Option::is_none")]
    refusal: Option<String>,
    /// The server can seal secrets (it has an encryption secret).
    can_save_secrets: bool,
    /// Saved secrets of this connector that the server could not open at its last start.
    unreadable: Vec<String>,
    /// When the server last loaded its connectors. A save answers before the server loads them
    /// again; once this changes, `refusal` says whether it took the saved settings.
    #[schema(required = true)]
    loaded_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// One field of a save: a new value, or `null` to forget the saved one.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ConnectorSettingChange)]
pub struct SettingChange {
    key: String,
    value: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ConnectorSettingsSave)]
pub struct SaveRequest {
    #[schema(max_items = 16)]
    changes: Vec<SettingChange>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ConnectorSwitch)]
pub struct SwitchRequest {
    on: bool,
}

fn connection(provider_name: &str) -> Result<&'static saved_settings::Connection, AppError> {
    saved_settings::registry::provider_named(provider_name)
        .and_then(saved_settings::connection)
        .ok_or_else(errors::not_found)
}

/// The app never changes settings on the example or public demo servers.
fn require_changeable(state: &AppState) -> Result<(), AppError> {
    if state.access.approval_example || state.access.read_only {
        return Err(errors::conflict(ErrorCode::ConnectorUnavailable));
    }
    Ok(())
}

fn encryption_secret() -> Option<open_compliance_core::server_secret::EncryptionSecret> {
    open_compliance_core::server_secret::configure()
        .ok()
        .flatten()
}

async fn view(
    tx: &mut sqlx::PgConnection,
    member: Member,
    connection: &'static saved_settings::Connection,
) -> Result<Settings, AppError> {
    let fields = saved_settings::current(&mut *tx, connection)
        .await
        .map_err(errors::database_unavailable)?
        .into_iter()
        .map(|current| SettingField {
            key: current.field.key,
            label: current.field.label,
            hint: current.field.hint,
            secret: current.field.secret,
            optional: current.field.optional,
            alternative: current.field.alternative,
            source: match current.source {
                Source::Environment => SettingSource::Environment,
                Source::App => SettingSource::App,
                Source::Unset => SettingSource::Unset,
            },
            value: current.value,
        })
        .collect();
    let turned_off = saved_settings::turned_off(&mut *tx, connection.provider)
        .await
        .map_err(errors::database_unavailable)?;
    let unreadable = saved_settings::unreadable()
        .into_iter()
        .filter(|key| connection.keys().any(|own| own == key))
        .collect();
    Ok(Settings {
        access: member,
        provider: connection.provider,
        fields,
        turned_off,
        refusal: saved_settings::refusal(connection),
        can_save_secrets: encryption_secret().is_some(),
        unreadable,
        loaded_at: saved_settings::loaded_at(),
    })
}

#[utoipa::path(
    get,
    path = "/api/connectors/{provider}/settings",
    operation_id = "readConnectorSettings",
    tag = OPENAPI_TAG,
    params(("provider" = String, Path, description = "A connector the app can connect, such as datadog")),
    responses(
        (status = 200, description = "The connector's connection form, where each value comes from, and whether it is turned off; secrets are never returned", body = Settings),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Administrator access is required", body = ApiError),
        (status = 404, description = "No such connector, or unavailable in public demo mode", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(provider_name): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Settings>, AppError> {
    state.access.require_single_workspace()?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let connection = connection(&provider_name)?;
    let settings = view(&mut tx, member, connection).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(settings))
}

#[utoipa::path(
    put,
    path = "/api/connectors/{provider}/settings",
    operation_id = "saveConnectorSettings",
    tag = OPENAPI_TAG,
    params(("provider" = String, Path, description = "A connector the app can connect, such as datadog")),
    request_body = SaveRequest,
    responses(
        (status = 200, description = "Saved; the server loads its connectors again, and a connector that reads on a schedule reads right after (one nobody scheduled yet gets a schedule every 24 hours; a schedule turned off stays off)", body = Settings),
        (status = 400, description = "A value is empty, too long or not one line, or the request is malformed", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Administrator access or request origin was refused", body = ApiError),
        (status = 404, description = "No such connector, a setting outside its form, or unavailable in public demo mode", body = ApiError),
        (status = 409, description = "The server's environment sets this setting, the server has no encryption secret for a secret, or this server cannot change connectors", body = ApiError)
    )
)]
pub async fn save(
    State(state): State<AppState>,
    Path(provider_name): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<SaveRequest>, JsonRejection>,
) -> Result<Json<Settings>, AppError> {
    state.access.require_single_workspace()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let connection = connection(&provider_name)?;
    require_changeable(&state)?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    if payload.changes.is_empty() || payload.changes.len() > 16 {
        return Err(errors::invalid());
    }
    let changes: Vec<(String, Change)> = payload
        .changes
        .into_iter()
        .map(|change| {
            let value = change.value.map_or(Change::Clear, Change::Set);
            (change.key, value)
        })
        .collect();
    if connection.provider == Provider::Posthog && !crate::posthog::valid_changes(&changes) {
        return Err(errors::invalid());
    }
    let sets_a_value = changes
        .iter()
        .any(|(_, change)| matches!(change, Change::Set(_)));
    let secret = encryption_secret();
    let rows = saved_settings::validate(connection, &changes, secret.as_ref()).map_err(
        |error| match error {
            SaveError::UnknownSetting(_) => errors::not_found(),
            SaveError::SetByEnvironment(_) => {
                errors::conflict(ErrorCode::ConnectorSettingSetByEnvironment)
            }
            SaveError::InvalidValue(_) => errors::invalid(),
            SaveError::NoEncryptionSecret => errors::conflict(ErrorCode::EncryptionNotConfigured),
        },
    )?;
    saved_settings::save(
        &mut tx,
        connection,
        &member.workspace_id,
        &member.member_id,
        rows,
    )
    .await
    .map_err(errors::database_input)?;
    // The connector reads as soon as the server has loaded it again with these settings.
    if sets_a_value {
        schedule::read_after_save(
            &mut tx,
            connection.provider,
            &member.workspace_id,
            &member.member_id,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "connector_settings_saved",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let settings = view(&mut tx, member, connection).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    saved_settings::request_reload();
    Ok(Json(settings))
}

#[utoipa::path(
    put,
    path = "/api/connectors/{provider}/switch",
    operation_id = "switchConnector",
    tag = OPENAPI_TAG,
    params(("provider" = String, Path, description = "A connector the app can connect, such as datadog")),
    request_body = SwitchRequest,
    responses(
        (status = 200, description = "Turned on or off; the server loads its connectors again when this changed anything", body = Settings),
        (status = 400, description = "The request is malformed", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Administrator access or request origin was refused", body = ApiError),
        (status = 404, description = "No such connector, or unavailable in public demo mode", body = ApiError),
        (status = 409, description = "This server cannot change connectors", body = ApiError)
    )
)]
pub async fn switch(
    State(state): State<AppState>,
    Path(provider_name): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<SwitchRequest>, JsonRejection>,
) -> Result<Json<Settings>, AppError> {
    state.access.require_single_workspace()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let connection = connection(&provider_name)?;
    require_changeable(&state)?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    let changed =
        saved_settings::switch(&mut tx, connection.provider, payload.on, &member.member_id)
            .await
            .map_err(errors::database_input)?;
    if changed {
        let kind = if payload.on {
            "connector_turned_on"
        } else {
            "connector_turned_off"
        };
        access::event(&mut tx, &member.workspace_id, &member.member_id, kind, None)
            .await
            .map_err(errors::database_unavailable)?;
    }
    let settings = view(&mut tx, member, connection).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    if changed {
        saved_settings::request_reload();
    }
    Ok(Json(settings))
}
