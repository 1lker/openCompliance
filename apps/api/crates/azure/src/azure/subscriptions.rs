//! Finding the subscriptions the connected identity can already read and adding the ones an
//! administrator picks. Nothing is added on its own.

use std::{
    collections::{BTreeSet, HashSet},
    sync::Arc,
};

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use open_compliance_connectors::saved_settings::{
    self, Change, Current, MAX_VALUE_CHARS, Scope, Source,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use super::{
    Config, SETTING_PREFIX,
    auth::{self, AuthError},
    collect::{ENABLED, SUBSCRIPTIONS_API},
    list, routes, schedule,
    source::{Arm, Fetch, RESOURCE_MANAGER, SourceError, list_all},
    valid_guid,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connector_contract::{Provider, schedule::read_after_save},
    connector_inventory, errors,
};

/// The length of a subscription ID, a GUID.
const SUBSCRIPTION_ID_CHARS: usize = 36;
/// The most subscriptions the setting holds: its longest value, one comma after each ID.
const SUBSCRIPTIONS_MAX: usize = (MAX_VALUE_CHARS + 1) / (SUBSCRIPTION_ID_CHARS + 1);
/// The activity event a change of the settings records.
const SETTINGS_SAVED: &str = "connector_settings_saved";

/// One subscription the identity can read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureFoundSubscription)]
pub struct FoundSubscription {
    pub subscription_id: String,
    pub name: String,
    /// Whether the tests read the subscription already.
    pub connected: bool,
    /// False for a subscription that is disabled or past due: the tests refuse it.
    pub enabled: bool,
}

/// The subscriptions of the connection's tenant the identity can read.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureFoundSubscriptions)]
pub struct FoundSubscriptions {
    access: Member,
    subscriptions: Vec<FoundSubscription>,
    /// How many more subscriptions the setting has room for.
    places_left: usize,
    /// False when the server's environment names the subscriptions, so the app cannot add one.
    can_add: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = AzureSubscriptionsRequest)]
pub struct AddRequest {
    subscription_ids: Vec<String>,
}

/// What became of one picked subscription.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AzureSubscriptionOutcome)]
pub enum Outcome {
    Added,
    AlreadyConnected,
    /// Azure does not show the subscription to the identity in this tenant, or it is not enabled.
    NotReadable,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureSubscriptionResult)]
pub struct SubscriptionResult {
    subscription_id: String,
    outcome: Outcome,
}

/// What became of each picked subscription. The server loads the connector again after a save, so
/// the connection lists the added ones a moment later.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AzureSubscriptionsAdded)]
pub struct Added {
    access: Member,
    results: Vec<SubscriptionResult>,
}

/// Every subscription of `tenant` the identity can read, by name. A listing cut short is an error,
/// never a shorter list.
pub async fn found(
    fetch: &impl Fetch,
    tenant: &str,
    connected: &[String],
) -> Result<Vec<FoundSubscription>, SourceError> {
    let listing = list_all(
        fetch,
        format!("{RESOURCE_MANAGER}/subscriptions?api-version={SUBSCRIPTIONS_API}"),
    )
    .await;
    if let Some(gap) = listing.gap {
        return Err(gap);
    }
    let mut seen = HashSet::new();
    let mut subscriptions: Vec<FoundSubscription> = listing
        .items
        .iter()
        // A guest or a partner identity can also see subscriptions of other tenants, which the
        // tests refuse.
        .filter(|item| {
            item["tenantId"]
                .as_str()
                .is_some_and(|id| id.eq_ignore_ascii_case(tenant))
        })
        .filter_map(|item| {
            let id = item["subscriptionId"].as_str()?.to_ascii_lowercase();
            (valid_guid(&id) && seen.insert(id.clone())).then(|| FoundSubscription {
                name: name(item).unwrap_or(&id).to_owned(),
                connected: connected.contains(&id),
                enabled: item["state"].as_str() == Some(ENABLED),
                subscription_id: id,
            })
        })
        .collect();
    subscriptions
        .sort_by_cached_key(|item| (item.name.to_lowercase(), item.subscription_id.clone()));
    Ok(subscriptions)
}

fn name(item: &Value) -> Option<&str> {
    item["displayName"]
        .as_str()
        .map(str::trim)
        .filter(|name| !name.is_empty())
}

async fn read(config: &Config, connected: &[String]) -> Result<Vec<FoundSubscription>, AppError> {
    let client =
        schedule::client().map_err(|_| AppError::internal(ErrorCode::ConnectorUnavailable))?;
    let token = auth::token(&client, &config.tenant_id, &config.credentials)
        .await
        .map_err(|error| match error {
            AuthError::Unreadable => errors::conflict(ErrorCode::CredentialUnreadable),
            AuthError::Refused => errors::conflict(ErrorCode::CredentialRefused),
            AuthError::Unavailable | AuthError::ResponseTooLarge => {
                AppError::bad_gateway(ErrorCode::SourceUnavailable)
            }
        })?;
    found(&Arm::new(client, token), &config.tenant_id, connected)
        .await
        .map_err(|error| {
            AppError::bad_gateway(match error {
                SourceError::RateLimited => ErrorCode::SourceRateLimited,
                _ => ErrorCode::SourceUnavailable,
            })
        })
}

/// The saved settings of Azure. On a server that hosts several workspaces only its environment
/// names them.
async fn current(connection: &mut sqlx::PgConnection) -> Result<Vec<Current>, AppError> {
    saved_settings::current(connection, Scope::Installation, form()?)
        .await
        .map_err(errors::database_unavailable)
}

fn form() -> Result<&'static saved_settings::Connection, AppError> {
    saved_settings::connection(Provider::Azure).ok_or_else(errors::not_found)
}

fn field<'a>(fields: &'a [Current], setting: &str) -> Option<&'a Current> {
    fields
        .iter()
        .find(|current| current.field.key.strip_prefix(SETTING_PREFIX) == Some(setting))
}

/// The subscriptions an administrator saved in the app, or `None` where the app cannot change them.
fn saved_in_app(state: &AppState, fields: &[Current]) -> Option<BTreeSet<String>> {
    let changeable =
        !state.access.multi_workspace && !state.access.approval_example && !state.access.read_only;
    field(fields, "SUBSCRIPTIONS")
        .filter(|current| changeable && current.source == Source::App)
        .and_then(|current| current.value.as_deref())
        .map(|value| {
            list(value)
                .into_iter()
                .map(|id| id.to_ascii_lowercase())
                .collect()
        })
}

#[utoipa::path(
    post,
    path = "/api/connectors/azure/subscriptions/find",
    operation_id = "findAzureSubscriptions",
    responses(
        (status = 200, description = "The subscriptions the identity can read; nothing is added", body = FoundSubscriptions),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Cross-origin request refused", body = ApiError),
        (status = 404, description = "The connector is not configured for this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected, or Azure refused its credential (credential_refused, credential_unreadable)", body = ApiError),
        (status = 502, description = "Azure did not answer with the whole list", body = ApiError)
    )
)]
pub async fn find(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
) -> Result<Json<FoundSubscriptions>, AppError> {
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let config =
        routes::configured_for(config, &member.workspace_id).ok_or_else(errors::not_found)?;
    let saved = {
        let mut connection = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        connector_inventory::require_connected(
            &mut connection,
            &member.workspace_id,
            Provider::Azure,
        )
        .await?;
        saved_in_app(&state, &current(&mut connection).await?)
    };
    // What was saved a moment ago counts as connected before the server has loaded it.
    let connected: Vec<String> = config
        .subscriptions
        .iter()
        .cloned()
        .chain(saved.iter().flatten().cloned())
        .collect();
    Ok(Json(FoundSubscriptions {
        subscriptions: read(&config, &connected).await?,
        places_left: saved
            .as_ref()
            .map_or(0, |saved| SUBSCRIPTIONS_MAX.saturating_sub(saved.len())),
        can_add: saved.is_some(),
        access: member,
    }))
}

#[utoipa::path(
    post,
    path = "/api/connectors/azure/subscriptions",
    operation_id = "addAzureSubscriptions",
    request_body = AddRequest,
    responses(
        (status = 200, description = "What became of each subscription; the server loads the connector again and reads the added ones with the others", body = Added),
        (status = 400, description = "Invalid request, or more subscriptions than the setting holds", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Cross-origin request refused", body = ApiError),
        (status = 404, description = "The connector is not configured for this workspace", body = ApiError),
        (status = 409, description = "The server's environment names the subscriptions (connector_setting_set_by_environment), the connection changed meanwhile (connector_scope_changed), the connector is disconnected, or Azure refused its credential", body = ApiError),
        (status = 502, description = "Azure did not answer with the whole list", body = ApiError)
    )
)]
pub async fn add(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
    payload: Result<Json<AddRequest>, JsonRejection>,
) -> Result<Json<Added>, AppError> {
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let config =
        routes::configured_for(config, &member.workspace_id).ok_or_else(errors::not_found)?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    let picked: BTreeSet<String> = payload
        .subscription_ids
        .iter()
        .map(|id| id.to_ascii_lowercase())
        .collect();
    if picked.is_empty()
        || picked.len() > SUBSCRIPTIONS_MAX
        || !picked.iter().all(|id| valid_guid(id))
    {
        return Err(errors::invalid());
    }
    let set_by_environment = || errors::conflict(ErrorCode::ConnectorSettingSetByEnvironment);
    {
        let mut connection = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        connector_inventory::require_connected(
            &mut connection,
            &member.workspace_id,
            Provider::Azure,
        )
        .await?;
        saved_in_app(&state, &current(&mut connection).await?).ok_or_else(set_by_environment)?;
    }
    // Only a subscription Azure shows this identity is added, whatever the request names.
    let readable: HashSet<String> = read(&config, &[])
        .await?
        .into_iter()
        .filter(|subscription| subscription.enabled)
        .map(|subscription| subscription.subscription_id)
        .collect();

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    connector_inventory::require_connected(&mut tx, &member.workspace_id, Provider::Azure).await?;
    // Two saves take turns, so neither drops what the other added.
    sqlx::query(
        "SELECT 1 FROM connector_settings
         WHERE provider = $1 AND workspace_id IS NULL ORDER BY setting FOR UPDATE",
    )
    .bind(Provider::Azure.as_str())
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let fields = current(&mut tx).await?;
    let mut saved = saved_in_app(&state, &fields).ok_or_else(set_by_environment)?;
    // The list above was read in the tenant the server had loaded.
    let same_tenant = field(&fields, "TENANT_ID")
        .and_then(|current| current.value.as_deref())
        .is_some_and(|tenant| tenant.trim().eq_ignore_ascii_case(&config.tenant_id));
    if !same_tenant {
        return Err(errors::conflict(ErrorCode::ConnectorScopeChanged));
    }
    let results: Vec<SubscriptionResult> = picked
        .into_iter()
        .map(|id| SubscriptionResult {
            outcome: if saved.contains(&id) {
                Outcome::AlreadyConnected
            } else if readable.contains(&id) {
                saved.insert(id.clone());
                Outcome::Added
            } else {
                Outcome::NotReadable
            },
            subscription_id: id,
        })
        .collect();
    if saved.len() > SUBSCRIPTIONS_MAX {
        return Err(errors::invalid());
    }
    let changed = results
        .iter()
        .any(|result| result.outcome == Outcome::Added);
    if changed {
        save(&mut tx, &member, saved).await?;
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    if changed {
        saved_settings::request_reload();
    }
    Ok(Json(Added {
        access: member,
        results,
    }))
}

async fn save(
    tx: &mut sqlx::PgConnection,
    member: &Member,
    subscriptions: BTreeSet<String>,
) -> Result<(), AppError> {
    let value = subscriptions.into_iter().collect::<Vec<_>>().join(",");
    let rows = saved_settings::validate(
        Scope::Installation,
        form()?,
        &[(format!("{SETTING_PREFIX}SUBSCRIPTIONS"), Change::Set(value))],
        None,
    )
    .map_err(|_| errors::invalid())?;
    saved_settings::save(
        tx,
        Scope::Installation,
        form()?,
        &member.workspace_id,
        &member.member_id,
        rows,
    )
    .await
    .map_err(errors::database_input)?;
    read_after_save(tx, Provider::Azure, &member.workspace_id, &member.member_id)
        .await
        .map_err(errors::database_unavailable)?;
    access::event(
        tx,
        &member.workspace_id,
        &member.member_id,
        SETTINGS_SAVED,
        None,
    )
    .await
    .map_err(errors::database_unavailable)
}
