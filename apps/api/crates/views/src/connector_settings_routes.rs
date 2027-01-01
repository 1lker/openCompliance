//! Administrator routes that connect a connector from the app: read its connection form, save
//! its settings (secrets are sealed with the server encryption secret and never sent back), and
//! turn it off or on. A save or a switch reloads the server's connectors.
//!
//! In `multi` mode each workspace has settings of its own, for the connectors in
//! [`saved_settings::WORKSPACE_PROVIDERS`] only. The server reads those each time it uses them, so
//! a change there reloads nothing and never touches another workspace's connector.

use std::{sync::Arc, time::Duration};

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use open_compliance_connectors::{
    saved_settings::{self, Candidate, Change, CredentialUpdate, SaveError, Scope, Source},
    vendor_apps,
};
use open_compliance_core::server_secret::EncryptionSecret;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    anthropic, auth0, aws_connector, azure_devops, bamboohr, bitbucket, clerk, cloudflare,
    confluence,
    connector_contract::{Provider, schedule},
    connector_inventory, datadog, deel, device_roster, digitalocean_connector, doppler, errors,
    gitlab, hetzner, hibob, jumpcloud_connector, kandji, knowbe4, mongodb_atlas_connector, netlify,
    notion, onepassword, openai, personio, posthog, render_connector, rippling, sentry, snowflake,
    sophos_central, supabase, tailscale, terraform,
    test_catalog_routes::{GitlabConfig, JumpcloudConfig, PlatformConfigs},
    token_account::valid_setup,
    vercel,
};

/// Longest the check of a new secret with its provider may take before the save is refused; the
/// form's own wait is a little longer.
const VERIFICATION_TIMEOUT: Duration = Duration::from_secs(30);

/// Whose settings these routes read and change: the installation's, or in `multi` mode those of
/// the administrator's own workspace.
fn scope<'a>(state: &AppState, workspace: &'a str) -> Scope<'a> {
    if state.access.multi_workspace {
        Scope::Workspace(workspace)
    } else {
        Scope::Installation
    }
}

/// In `multi` mode a connector without settings by workspace has no form.
fn require_form(state: &AppState, provider_name: &str) -> Result<(), AppError> {
    let by_workspace = saved_settings::WORKSPACE_PROVIDERS
        .iter()
        .any(|provider| provider.as_str() == provider_name);
    if by_workspace {
        return Ok(());
    }
    state.access.require_single_workspace()
}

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
    /// Changing it sends the saved secrets to another address, so they are entered again with it.
    moves_secrets: bool,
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
    /// setting and what is wrong, never its value. Absent on a server that hosts several
    /// workspaces, which takes no connector settings at its start.
    #[serde(skip_serializing_if = "Option::is_none")]
    refusal: Option<String>,
    /// The server can seal secrets (it has an encryption secret).
    can_save_secrets: bool,
    /// The server's environment connects it by itself, so it goes on after the values saved in the
    /// app are removed.
    server_connects: bool,
    /// The current connection has a verified account identifier.
    verified_account: bool,
    /// Saved secrets of this connector that the server could not open: at its last start, or now
    /// for a workspace's own.
    unreadable: Vec<String>,
    /// When the server last loaded its connectors. A save answers before the server loads them
    /// again; once this changes, `refusal` says whether it took the saved settings. A server that
    /// hosts several workspaces reads a workspace's settings each time it uses them, so there this
    /// is the time of the answer.
    #[schema(required = true)]
    loaded_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// One field of a save: a new value, or `null` to forget the saved one.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ConnectorSettingChange)]
pub struct SettingChange {
    key: String,
    value: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ConnectorSettingsSave)]
pub struct SaveRequest {
    #[schema(max_items = 16)]
    changes: Vec<SettingChange>,
    /// Require an existing connection. Never fall back to initial setup after a disconnect.
    #[serde(default)]
    replace: bool,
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

/// Loads the server's connectors again after a change to the installation's settings. A workspace's
/// own settings are read when they are used, and a reload would interrupt every other workspace.
fn reload(state: &AppState) {
    if !state.access.multi_workspace {
        saved_settings::request_reload();
    }
}

type Encryption = Option<Extension<Arc<EncryptionSecret>>>;

fn encryption_secret(layered: Encryption) -> Option<Arc<EncryptionSecret>> {
    open_compliance_core::server_secret::configure()
        .ok()
        .flatten()
        .map(Arc::new)
        .or_else(|| layered.map(|Extension(secret)| secret))
}

async fn view(
    state: &AppState,
    tx: &mut sqlx::PgConnection,
    member: Member,
    connection: &'static saved_settings::Connection,
    secret: Option<&EncryptionSecret>,
) -> Result<Settings, AppError> {
    let scope = scope(state, &member.workspace_id);
    let fields = saved_settings::current(&mut *tx, scope, connection)
        .await
        .map_err(errors::database_unavailable)?;
    // A sealed connection ends with its removal: a member has to connect it again.
    let server_connects = scope == Scope::Installation
        && !seals_connection(connection.provider)
        && saved_settings::connects_without_saved(connection, &fields);
    let fields = fields
        .into_iter()
        .map(|current| SettingField {
            key: current.field.key,
            label: current.field.label,
            hint: current.field.hint,
            secret: current.field.secret,
            optional: current.field.optional,
            alternative: current.field.alternative,
            moves_secrets: saved_settings::moves_secrets(current.field.key),
            source: match current.source {
                Source::Environment => SettingSource::Environment,
                Source::App => SettingSource::App,
                Source::Unset => SettingSource::Unset,
            },
            value: current.value,
        })
        .collect();
    let turned_off = saved_settings::turned_off(&mut *tx, scope, connection.provider)
        .await
        .map_err(errors::database_unavailable)?;
    let (refusal, unreadable, loaded_at) = match scope {
        Scope::Installation => (
            saved_settings::refusal(connection),
            saved_settings::unreadable()
                .into_iter()
                .filter(|key| connection.keys().any(|own| own == key))
                .collect(),
            saved_settings::loaded_at(),
        ),
        Scope::Workspace(workspace) => (
            None,
            saved_settings::unreadable_own(&mut *tx, workspace, connection, secret)
                .await
                .map_err(errors::database_unavailable)?,
            Some(chrono::Utc::now()),
        ),
    };
    let verified_account = open_compliance_connectors::account_identity::verified(
        tx,
        &member.workspace_id,
        connection.provider,
        false,
    )
    .await
    .map_err(errors::database_unavailable)?
    .is_some();
    Ok(Settings {
        server_connects,
        verified_account,
        access: member,
        provider: connection.provider,
        fields,
        turned_off,
        refusal,
        can_save_secrets: secret.is_some(),
        unreadable,
        loaded_at,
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
    encryption: Encryption,
    Path(provider_name): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Settings>, AppError> {
    require_form(&state, &provider_name)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let connection = connection(&provider_name)?;
    let secret = encryption_secret(encryption);
    let settings = view(&state, &mut tx, member, connection, secret.as_deref()).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(settings))
}

/// Whether `provider` keeps its own sealed copy of the credential in its connection row.
pub(crate) fn seals_connection(provider: Provider) -> bool {
    matches!(
        provider,
        Provider::Digitalocean
            | Provider::Render
            | Provider::MongodbAtlas
            | Provider::Jumpcloud
            | Provider::Bitbucket
            | Provider::AzureDevops
            | Provider::Gitlab
    )
}

/// Clearing the settings alone would leave a second, usable credential in the
/// connection row. Use the same cleanup as Disconnect in the settings transaction.
/// Only a complete removal may do this, never an optional field edit.
async fn remove_sealed(
    tx: &mut sqlx::PgConnection,
    member: &Member,
    scope: Scope<'_>,
    connection: &'static saved_settings::Connection,
    changes: &[(String, Change)],
    gitlab: &GitlabConfig,
) -> Result<(), AppError> {
    let provider = connection.provider;
    let workspace = &member.workspace_id;
    let actor = &member.member_id;
    let inventory = sqlx::query_scalar::<_, bool>(
        "SELECT disconnected_at IS NULL FROM connector_inventory
         WHERE workspace_id=$1 AND provider=$2 FOR UPDATE",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let connected = inventory.unwrap_or(false);
    match provider {
        Provider::Digitalocean => {
            digitalocean_connector::disconnect_from_inventory(tx, workspace, actor).await
        }
        Provider::Render => render_connector::disconnect_from_inventory(tx, workspace, actor).await,
        Provider::MongodbAtlas => {
            mongodb_atlas_connector::disconnect_from_inventory(tx, workspace, actor).await
        }
        Provider::Jumpcloud => {
            jumpcloud_connector::routes::finish_disconnect(tx, workspace, actor, connected)
                .await
                .map(|_| ())
        }
        Provider::Bitbucket => {
            bitbucket::routes::finish_disconnect(tx, workspace, actor, connected)
                .await
                .map(|_| ())
        }
        Provider::AzureDevops => {
            azure_devops::routes::finish_disconnect(tx, workspace, actor, connected)
                .await
                .map(|_| ())
        }
        Provider::Gitlab => {
            gitlab::routes::finish_disconnect(tx, workspace, actor, connected, gitlab)
                .await
                .map(|_| ())
        }
        _ => return Err(errors::invalid()),
    }
    .map_err(errors::database_unavailable)?;
    let fields = saved_settings::current(&mut *tx, scope, connection)
        .await
        .map_err(errors::database_unavailable)?;
    if !saved_settings::forgets_all_saved(&fields, changes) {
        return Err(errors::conflict(ErrorCode::ConnectorScopeChanged));
    }
    // The secret is gone. A future setup must be able to establish a fresh connection.
    connector_inventory::store::set_connected(tx, workspace, provider, true, actor)
        .await
        .map_err(errors::database_unavailable)
}

/// The table that keeps the access a member granted on the provider's own page, when `provider` has
/// one. Disconnect revokes it at the provider, which needs the saved client.
fn granted_access(provider: Provider) -> Option<&'static str> {
    match provider {
        Provider::Slack => Some("slack_connections"),
        Provider::GoogleWorkspace => Some("google_workspace_grants"),
        _ => None,
    }
}

/// Refuses to forget the client of a connection that still holds access granted by a member: it has
/// to be disconnected first, while the server can still revoke that access. A connector the server
/// could not load can revoke nothing, so there the stored access is deleted with the settings.
async fn end_granted_access(
    tx: &mut sqlx::PgConnection,
    member: &Member,
    connection: &'static saved_settings::Connection,
) -> Result<(), AppError> {
    let Some(table) = granted_access(connection.provider) else {
        return Ok(());
    };
    access::lock_workspace(&mut *tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    let is_loaded = saved_settings::refusal(connection).is_none()
        && !saved_settings::unreadable()
            .iter()
            .any(|key| connection.keys().any(|own| own == key));
    if is_loaded {
        let is_stored: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT EXISTS (SELECT 1 FROM {table} WHERE workspace_id = $1)"
        )))
        .bind(&member.workspace_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        return if is_stored {
            Err(errors::conflict(ErrorCode::ConnectorScopeChanged))
        } else {
            Ok(())
        };
    }
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DELETE FROM {table} WHERE workspace_id = $1"
    )))
    .bind(&member.workspace_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    // The app names were read with that access, so they go with it.
    vendor_apps::forget(tx, &member.workspace_id, connection.provider)
        .await
        .map_err(errors::database_unavailable)
}

mod live_credentials;
mod proposed;

/// Whether a workspace can connect with its own settings once the changes are saved over them.
type ValidSetup = fn(&[saved_settings::Current], &[(String, Change)]) -> bool;

/// First setup has no active row. A replacement must verify against that row and
/// prepare a fenced update before the settings writer takes any locks.
async fn prepare_replacement(
    pool: &sqlx::PgPool,
    workspace: &str,
    provider: Provider,
    changes: &[(String, Change)],
    platforms: &PlatformConfigs,
    jumpcloud: &JumpcloudConfig,
) -> Result<Option<CredentialUpdate>, AppError> {
    let candidate = Candidate(changes);
    let table = match provider {
        Provider::AzureDevops => {
            return Box::pin(azure_devops::routes::prepare_replacement(
                pool,
                workspace,
                &platforms.azure_devops,
                &candidate,
            ))
            .await;
        }
        Provider::Bitbucket => {
            return Box::pin(bitbucket::routes::prepare_replacement(
                pool,
                workspace,
                &platforms.bitbucket,
                &candidate,
            ))
            .await;
        }
        Provider::Gitlab => {
            return Box::pin(gitlab::routes::prepare_replacement(
                pool,
                workspace,
                &platforms.gitlab,
                &candidate,
            ))
            .await;
        }
        Provider::Jumpcloud => {
            return Box::pin(jumpcloud_connector::routes::prepare_replacement(
                pool, workspace, jumpcloud, &candidate,
            ))
            .await;
        }
        Provider::MongodbAtlas => {
            return Box::pin(mongodb_atlas_connector::routes::prepare_replacement(
                pool,
                workspace,
                &platforms.mongodb_atlas,
                &candidate,
            ))
            .await;
        }
        Provider::Render => {
            return Box::pin(render_connector::routes::prepare_replacement(
                pool,
                workspace,
                &platforms.render,
                &candidate,
            ))
            .await;
        }
        Provider::Digitalocean => "digitalocean",
        _ => return Ok(None),
    };
    let query =
        format!("SELECT target_id, claim_fence FROM {table}_connections WHERE workspace_id = $1");
    let Some((target, fence)) = sqlx::query_as::<_, (String, i64)>(sqlx::AssertSqlSafe(query))
        .bind(workspace)
        .fetch_optional(pool)
        .await
        .map_err(errors::database_unavailable)?
    else {
        return Ok(None);
    };
    // Both forms have exactly one field. Never validate one value and save another.
    let [(_, Change::Set(value))] = changes else {
        return Err(errors::invalid());
    };
    let unavailable = || errors::conflict(ErrorCode::ConnectorUnavailable);
    let sealed = match provider {
        Provider::Digitalocean => {
            let config =
                digitalocean_connector::routes::checking_for(&platforms.digitalocean, workspace)
                    .ok_or_else(unavailable)?;
            digitalocean_connector::routes::replacement(&config, workspace, &target, value).await
        }
        _ => return Err(unavailable()),
    }
    .ok_or_else(|| errors::conflict(ErrorCode::SecretReferenceUnverified))?;
    let update = format!(
        "UPDATE {table}_connections SET sealed_token = $3,
                claim_fence = nextval('{table}_connection_fence')
         WHERE workspace_id = $1 AND claim_fence = $2"
    );
    Ok(Some(
        sqlx::query(sqlx::AssertSqlSafe(update))
            .bind(workspace.to_owned())
            .bind(fence)
            .bind(sealed),
    ))
}

#[utoipa::path(
    put,
    path = "/api/connectors/{provider}/settings",
    operation_id = "saveConnectorSettings",
    tag = OPENAPI_TAG,
    params(("provider" = String, Path, description = "A connector the app can connect, such as datadog")),
    request_body = SaveRequest,
    responses(
        (status = 200, description = "Saved. The server reloads its connectors, unless it hosts several workspaces. An edit of a connected connector keeps its schedule. Either makes a read due at once unless scheduling is off.", body = Settings),
        (status = 400, description = "A value is empty, too long or not one line, the server would refuse the settings, the server address changed without its secret, or the request is malformed", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Administrator access or request origin was refused", body = ApiError),
        (status = 404, description = "No such connector, a setting outside its form, or unavailable in public demo mode", body = ApiError),
        (status = 409, description = "The setting is managed by the environment, encryption or changes are unavailable, the connection changed, or the replacement could not be verified for this account", body = ApiError)
    )
)]
pub async fn save(
    State(state): State<AppState>,
    platforms: PlatformConfigs,
    jumpcloud: JumpcloudConfig,
    encryption: Encryption,
    Path(provider_name): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<SaveRequest>, JsonRejection>,
) -> Result<Json<Settings>, AppError> {
    require_form(&state, &provider_name)?;
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let scope = scope(&state, &member.workspace_id);
    let connection = connection(&provider_name)?;
    require_changeable(&state)?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    if payload.changes.is_empty() || payload.changes.len() > 16 {
        return Err(errors::invalid());
    }
    let mut changes: Vec<(String, Change)> = payload
        .changes
        .into_iter()
        .map(|change| {
            let value = change.value.map_or(Change::Clear, Change::Set);
            (change.key, value)
        })
        .collect();
    // Each check reads one change per key, and the rows are written in order, so a repeated key
    // could pass a check with one value and save another.
    let mut keys = std::collections::HashSet::new();
    if !changes.iter().all(|(key, _)| keys.insert(key.as_str())) {
        return Err(errors::invalid());
    }
    // An edit is checked whole, with the reason, once the fields it leaves alone are known.
    if !payload.replace
        && connection.provider == Provider::Confluence
        && !confluence::valid_changes(&changes)
    {
        return Err(errors::invalid());
    }
    if !payload.replace && connection.provider == Provider::Hibob && !hibob::valid_changes(&changes)
    {
        return Err(errors::invalid());
    }
    if !payload.replace
        && connection.provider == Provider::Posthog
        && !posthog::valid_changes(&changes)
    {
        return Err(errors::invalid());
    }
    if connection.provider == Provider::Okta {
        crate::okta_connector::use_org_address(&mut changes);
    }
    // Saved, a text that is no key would only fail at the first run, a screen and a day later.
    if connection.provider == Provider::Okta && !crate::okta_connector::valid_private_key(&changes)
    {
        return Err(errors::invalid_code(ErrorCode::ConnectorPrivateKeyUnusable));
    }
    // No start of the server refuses a workspace's own settings, so the save has to.
    if matches!(scope, Scope::Workspace(_))
        && !match connection.provider {
            Provider::Jumpcloud => jumpcloud_connector::valid_region(&Candidate(&changes)),
            Provider::MongodbAtlas => mongodb_atlas_connector::valid_ids(&Candidate(&changes)),
            _ => true,
        }
    {
        return Err(errors::invalid());
    }
    let sets_a_value = changes
        .iter()
        .any(|(_, change)| matches!(change, Change::Set(_)));
    let secret = encryption_secret(encryption);
    let rows = saved_settings::validate(scope, connection, &changes, secret.as_deref()).map_err(
        |error| match error {
            SaveError::UnknownSetting(_) => errors::not_found(),
            SaveError::SetByEnvironment(_) => {
                errors::conflict(ErrorCode::ConnectorSettingSetByEnvironment)
            }
            SaveError::InvalidValue(_) => errors::invalid(),
            SaveError::NoEncryptionSecret => errors::conflict(ErrorCode::EncryptionNotConfigured),
        },
    )?;
    let removing = !payload.replace && !sets_a_value && seals_connection(connection.provider);
    let replacement = if removing {
        None
    } else {
        prepare_replacement(
            &state.pool,
            &member.workspace_id,
            connection.provider,
            &changes,
            &platforms,
            &jumpcloud,
        )
        .await?
    };
    // A provider that never answers would hold the form open for as long as a whole run may take.
    let live = tokio::time::timeout(
        VERIFICATION_TIMEOUT,
        live_credentials::verify(
            &state,
            scope,
            &member.workspace_id,
            connection,
            &mut changes,
            &platforms,
        ),
    )
    .await
    .map_err(|_| errors::conflict(ErrorCode::SecretReferenceUnverified))??;
    if payload.replace && replacement.is_none() && live.is_none() {
        return Err(errors::conflict(ErrorCode::ConnectorScopeChanged));
    }

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    if device_roster::is_provider(connection.provider) {
        // Before any other lock of the connector, as its runs do.
        device_roster::lock(&mut tx, &member.workspace_id, connection.provider)
            .await
            .map_err(errors::database_unavailable)?;
    }
    if let Scope::Workspace(workspace) = scope {
        saved_settings::lock_own(&mut *tx, workspace, connection.provider)
            .await
            .map_err(errors::database_unavailable)?;
        // An account connected since the check above was read with the settings this would change.
        if replacement.is_none()
            && live.is_none()
            && !removing
            && saved_settings::connected(&mut *tx, workspace, connection.provider)
                .await
                .map_err(errors::database_unavailable)?
        {
            return Err(errors::conflict(ErrorCode::ConnectorScopeChanged));
        }
        // No start of the server refuses these settings either, so the save has to.
        let valid_setup = match connection.provider {
            Provider::Anthropic => Some(valid_setup::<anthropic::Config> as ValidSetup),
            Provider::Auth0 => Some(valid_setup::<auth0::Config> as ValidSetup),
            Provider::Bamboohr => Some(valid_setup::<bamboohr::Config> as ValidSetup),
            Provider::Clerk => Some(valid_setup::<clerk::Config> as ValidSetup),
            Provider::Cloudflare => Some(valid_setup::<cloudflare::Config> as ValidSetup),
            Provider::Confluence => Some(valid_setup::<confluence::Config> as ValidSetup),
            Provider::Doppler => Some(valid_setup::<doppler::Config> as ValidSetup),
            Provider::Kandji => Some(valid_setup::<kandji::Config> as ValidSetup),
            Provider::Datadog => Some(valid_setup::<datadog::Config> as ValidSetup),
            Provider::Knowbe4 => Some(valid_setup::<knowbe4::Config> as ValidSetup),
            Provider::Netlify => Some(valid_setup::<netlify::Config> as ValidSetup),
            Provider::Notion => Some(valid_setup::<notion::Config> as ValidSetup),
            Provider::Onepassword => Some(valid_setup::<onepassword::Config> as ValidSetup),
            Provider::Openai => Some(valid_setup::<openai::Config> as ValidSetup),
            Provider::Personio => Some(valid_setup::<personio::Config> as ValidSetup),
            Provider::Deel => Some(valid_setup::<deel::Config> as ValidSetup),
            Provider::Rippling => Some(valid_setup::<rippling::Config> as ValidSetup),
            Provider::Hetzner => Some(hetzner::valid_setup as ValidSetup),
            Provider::Hibob => Some(valid_setup::<hibob::Config> as ValidSetup),
            Provider::Posthog => Some(valid_setup::<posthog::Config> as ValidSetup),
            Provider::Sentry => Some(valid_setup::<sentry::Config> as ValidSetup),
            Provider::Snowflake => Some(valid_setup::<snowflake::Config> as ValidSetup),
            Provider::SophosCentral => Some(valid_setup::<sophos_central::Config> as ValidSetup),
            Provider::Supabase => Some(valid_setup::<supabase::Config> as ValidSetup),
            Provider::Tailscale => Some(valid_setup::<tailscale::Config> as ValidSetup),
            Provider::Terraform => Some(terraform::valid_setup as ValidSetup),
            Provider::Vercel => Some(valid_setup::<vercel::Config> as ValidSetup),
            Provider::Zendesk => Some(crate::zendesk::valid_own_setup as ValidSetup),
            Provider::Render if !removing => Some(render_connector::valid_setup as ValidSetup),
            _ => None,
        };
        if let Some(valid_setup) = valid_setup {
            let fields = saved_settings::current(&mut *tx, scope, connection)
                .await
                .map_err(errors::database_unavailable)?;
            if !valid_setup(&fields, &changes) {
                return Err(errors::invalid());
            }
        }
    }
    if saved_settings::has_address(connection) {
        // Two saves take turns, so neither misses the other's address or secret.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('connector_settings:' || $1))")
            .bind(connection.provider.as_str())
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
        let fields = saved_settings::current(&mut *tx, scope, connection)
            .await
            .map_err(errors::database_unavailable)?;
        if saved_settings::sends_environment_secret_elsewhere(&fields, &changes) {
            return Err(errors::conflict(
                ErrorCode::ConnectorSettingSetByEnvironment,
            ));
        }
        if saved_settings::sends_kept_secret_elsewhere(&fields, &changes) {
            return Err(errors::invalid_code(ErrorCode::ConnectorSecretRequired));
        }
    }
    if connection.provider == Provider::Zendesk && scope == Scope::Installation {
        // Serialize even two first saves with no rows to lock.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('connector_settings:zendesk'))")
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
        if live.is_none() {
            let fields = saved_settings::current(&mut *tx, scope, connection)
                .await
                .map_err(errors::database_unavailable)?;
            if !crate::zendesk::valid_setup(&fields, &changes) {
                return Err(errors::invalid());
            }
        }
    }
    let before = saved_settings::setup(&mut *tx, scope, connection)
        .await
        .map_err(errors::database_unavailable)?;
    let saved = saved_settings::current(&mut *tx, scope, connection)
        .await
        .map_err(errors::database_unavailable)?;
    let removed = saved_settings::forgets_all_saved(&saved, &changes);
    if payload.replace && removed {
        return Err(errors::conflict(ErrorCode::ConnectorScopeChanged));
    }
    if removing {
        remove_sealed(
            &mut tx,
            &member,
            scope,
            connection,
            &changes,
            &platforms.gitlab,
        )
        .await?;
    }
    if removed {
        end_granted_access(&mut tx, &member, connection).await?;
    }
    if let Some(fence) = &live {
        fence
            .check(&mut tx, scope, &member.workspace_id, connection.provider)
            .await?;
    }
    let initial = replacement.is_none() && live.is_none();
    if let Some(update) = replacement {
        if connection.provider == Provider::Gitlab {
            // Project decisions lock this row before changing the selection. Wait for
            // any pending decision before taking the update's statement snapshot.
            sqlx::query("SELECT 1 FROM gitlab_connections WHERE workspace_id = $1 FOR UPDATE")
                .bind(&member.workspace_id)
                .execute(&mut *tx)
                .await
                .map_err(errors::database_unavailable)?;
        }
        let result = update
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
        if result.rows_affected() != 1 {
            return Err(errors::conflict(ErrorCode::ConnectorScopeChanged));
        }
    }
    // Disconnect deleted the settings, so new ones start a new connection. JumpCloud's `connect`
    // is the one that does not end the disconnect itself.
    if connection.provider == Provider::Jumpcloud && initial && sets_a_value && !before.configured {
        connector_inventory::store::set_connected(
            &mut tx,
            &member.workspace_id,
            connection.provider,
            true,
            &member.member_id,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    saved_settings::save(
        &mut tx,
        scope,
        connection,
        &member.workspace_id,
        &member.member_id,
        rows,
    )
    .await
    .map_err(errors::database_input)?;
    if removed {
        // The form does not show a value the environment hides, so its changes leave that one.
        saved_settings::delete_saved(&mut tx, scope, connection)
            .await
            .map_err(errors::database_unavailable)?;
    }
    let left = removed || live.as_ref().is_some_and(|fence| fence.unknown_account);
    let taken_away = saved_settings::record_removal(
        &mut tx,
        scope,
        connection,
        &member.workspace_id,
        &member.member_id,
        &before,
        left,
    )
    .await
    .map_err(errors::database_unavailable)?;
    // A key rotated for the server's own file would otherwise stay in force over the one just entered.
    if connection.provider == Provider::Github
        && changes
            .iter()
            .any(|(key, _)| key == "OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE")
    {
        crate::github_inventory::use_settings_key(&mut tx, &member.workspace_id)
            .await
            .map_err(errors::database_unavailable)?;
    }
    if taken_away && connection.provider == Provider::Aws {
        aws_connector::accounts::stop_reading_all(&mut tx, &member.workspace_id, &member.member_id)
            .await
            .map_err(errors::database_unavailable)?;
    }
    if let Some(fence) = &live {
        fence
            .confirm_identity(&mut tx, &member.workspace_id, connection.provider)
            .await?;
    }
    // A connected connector reads again with its new credentials or account at once: until then its
    // page still shows the refusal the change was made to end.
    let edited = !initial && !removed;
    // The connector reads as soon as it is connected and the server has loaded it again with these
    // settings, where it loads them.
    if (sets_a_value && initial) || edited {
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
    let settings = view(&state, &mut tx, member, connection, secret.as_deref()).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    reload(&state);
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
        (status = 200, description = "Turned on or off; the server loads its connectors again when this changed anything, unless it hosts several workspaces", body = Settings),
        (status = 400, description = "The request is malformed", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Administrator access or request origin was refused", body = ApiError),
        (status = 404, description = "No such connector, or unavailable in public demo mode", body = ApiError),
        (status = 409, description = "This server cannot change connectors", body = ApiError)
    )
)]
pub async fn switch(
    State(state): State<AppState>,
    encryption: Encryption,
    Path(provider_name): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<SwitchRequest>, JsonRejection>,
) -> Result<Json<Settings>, AppError> {
    require_form(&state, &provider_name)?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let connection = connection(&provider_name)?;
    require_changeable(&state)?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    let changed = saved_settings::switch(
        &mut tx,
        scope(&state, &member.workspace_id),
        connection.provider,
        payload.on,
        &member.member_id,
    )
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
    let secret = encryption_secret(encryption);
    let settings = view(&state, &mut tx, member, connection, secret.as_deref()).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    if changed {
        reload(&state);
    }
    Ok(Json(settings))
}
