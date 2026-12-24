//! Vendors the organisation seems to use already and the register does not name: the services
//! connected here, the services its domains let send mail, and the apps its identity provider
//! lists. A suggestion is worked out at every read and never becomes a vendor by itself; only what
//! someone decided about it is stored.

use std::collections::{BTreeMap, HashMap, HashSet};

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use open_compliance_connectors::{
    connector_contract::Provider,
    vendor_names::{name_key, named_vendor},
};
use open_compliance_email_domain::email_domain;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{catalog, public_signals::bind_session};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    errors::{self, invalid, not_found},
};

mod matching;

const CATALOG_KEY: &str = "catalog:";
const APP_KEY: &str = "app:";

/// How the organisation is seen to use a vendor.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum VendorSuggestionReason {
    /// The vendor's service is connected to this workspace.
    Connected,
    /// The identity provider lists an app of the vendor.
    SignInApp,
    /// A domain of the organisation lets the vendor send its mail.
    SendsMail,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VendorSuggestionSource {
    pub(crate) reason: VendorSuggestionReason,
    /// The connector this was seen through.
    pub(crate) provider: Provider,
    /// The organisation's domain that sends the mail; null for the other reasons.
    #[schema(required = true)]
    pub(crate) domain: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VendorSuggestion {
    /// Names the suggestion when it is dismissed, restored or added.
    pub(crate) key: String,
    pub(crate) name: String,
    /// The starter catalog vendor it stands for; null for an app the catalog does not know.
    #[schema(required = true)]
    pub(crate) catalog_vendor_id: Option<String>,
    /// Empty for a dismissed suggestion that no source names any more.
    pub(crate) sources: Vec<VendorSuggestionSource>,
}

/// Whether a connected identity provider's app list could be read.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum VendorAppListState {
    Read,
    /// The optional permission is not granted.
    NotGranted,
    /// The last read failed; apps read before are still used.
    Failed,
    /// The provider has not been read since app lists were added.
    NotReadYet,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VendorAppList {
    pub(crate) provider: Provider,
    pub(crate) state: VendorAppListState,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VendorSuggestions {
    access: Member,
    /// Waiting for a decision, by name.
    suggestions: Vec<VendorSuggestion>,
    /// Dismissed ones, by name. They are not suggested again unless someone restores them.
    dismissed: Vec<VendorSuggestion>,
    /// Each connected identity provider that can list the organisation's apps.
    app_lists: Vec<VendorAppList>,
    /// Domains that send mail and whose SPF record was never read, by name.
    unread_domains: Vec<String>,
}

/// Dismisses a suggestion, or restores a dismissed one.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DecideVendorSuggestion {
    workspace_id: String,
    member_id: String,
    key: String,
}

/// The identity providers whose app list can be read.
const APP_LISTS: [Provider; 3] = [Provider::Okta, Provider::Entra, Provider::GoogleWorkspace];

/// Every connector of the workspace that read its service and has not been disconnected since.
/// One that only failed lately is still connected; one that never read says nothing yet.
async fn connected(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<Provider>, AppError> {
    let providers = sqlx::query_scalar::<_, String>(
        "SELECT latest.provider FROM (
             SELECT DISTINCT ON (provider) provider, state FROM connector_health_events
             WHERE workspace_id = $1 ORDER BY provider, id DESC
         ) latest
         LEFT JOIN connector_inventory inventory
           ON inventory.workspace_id = $1 AND inventory.provider = latest.provider
         WHERE latest.state IN ('verified', 'degraded') AND inventory.disconnected_at IS NULL
         ORDER BY latest.provider",
    )
    .bind(workspace)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(providers
        .iter()
        .filter_map(|provider| Provider::parse(provider))
        .collect())
}

/// What the sources name, by suggestion key.
struct Seen {
    vendors: BTreeMap<String, VendorSuggestion>,
    unread_domains: Vec<String>,
}

impl Seen {
    fn add(&mut self, key: String, name: &str, id: Option<&str>, source: VendorSuggestionSource) {
        let sources = &mut self
            .vendors
            .entry(key.clone())
            .or_insert_with(|| VendorSuggestion {
                key,
                name: name.to_owned(),
                catalog_vendor_id: id.map(str::to_owned),
                sources: Vec::new(),
            })
            .sources;
        if !sources.contains(&source) {
            sources.push(source);
            sources.sort();
        }
    }

    fn add_catalog(
        &mut self,
        names: &HashMap<&str, &str>,
        id: &str,
        source: VendorSuggestionSource,
    ) {
        // An entry a self-hoster took out of the catalog file is not suggested.
        if let Some(name) = names.get(id) {
            self.add(format!("{CATALOG_KEY}{id}"), name, Some(id), source);
        }
    }
}

async fn seen(
    connection: &mut PgConnection,
    workspace: &str,
    connected: &[Provider],
) -> Result<Seen, AppError> {
    let names: HashMap<&str, &str> = catalog::shipped()?
        .vendors
        .iter()
        .map(|vendor| (vendor.id.as_str(), vendor.name.as_str()))
        .collect();
    let mut seen = Seen {
        vendors: BTreeMap::new(),
        unread_domains: Vec::new(),
    };
    for provider in connected {
        if let Some(id) = matching::connected_vendor(*provider) {
            let source = VendorSuggestionSource {
                reason: VendorSuggestionReason::Connected,
                provider: *provider,
                domain: None,
            };
            seen.add_catalog(&names, id, source);
        }
    }
    for (domain, senders) in email_domain::spf_targets(&mut *connection, workspace)
        .await
        .map_err(errors::database_unavailable)?
    {
        let Some(senders) = senders else {
            seen.unread_domains.push(domain);
            continue;
        };
        for id in senders
            .iter()
            .filter_map(|sender| matching::mail_vendor(sender))
        {
            let source = VendorSuggestionSource {
                reason: VendorSuggestionReason::SendsMail,
                provider: Provider::EmailDomain,
                domain: Some(domain.clone()),
            };
            seen.add_catalog(&names, id, source);
        }
    }
    let apps = sqlx::query_as::<_, (String, String, String)>(
        "SELECT provider, app_key, name FROM vendor_app_sightings
         WHERE workspace_id = $1 ORDER BY provider, app_key",
    )
    .bind(workspace)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    for (provider, app_key, name) in apps {
        let Some(provider) = Provider::parse(&provider).filter(|known| connected.contains(known))
        else {
            continue;
        };
        let source = VendorSuggestionSource {
            reason: VendorSuggestionReason::SignInApp,
            provider,
            domain: None,
        };
        if let Some(id) = named_vendor(&name) {
            seen.add_catalog(&names, id, source);
        } else {
            seen.add(format!("{APP_KEY}{app_key}"), &name, None, source);
        }
    }
    Ok(seen)
}

/// The keys of the suggestions the register already answers, by catalog link or by name. Vendors
/// that ended count too: the register already says what became of them.
async fn registered(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<HashSet<String>, AppError> {
    let vendors = sqlx::query_as::<_, (String, Option<String>)>(
        "SELECT current.name, created.catalog_vendor_id FROM vendor_current current
         JOIN vendors created
           ON (created.workspace_id, created.id) = (current.workspace_id, current.vendor_id)
         WHERE current.workspace_id = $1",
    )
    .bind(workspace)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut keys = HashSet::new();
    for (name, catalog_id) in vendors {
        keys.insert(format!("{APP_KEY}{}", name_key(&name)));
        if let Some(id) = named_vendor(&name) {
            keys.insert(format!("{CATALOG_KEY}{id}"));
        }
        if let Some(id) = catalog_id {
            keys.insert(format!("{CATALOG_KEY}{id}"));
        }
    }
    Ok(keys)
}

async fn app_lists(
    connection: &mut PgConnection,
    workspace: &str,
    connected: &[Provider],
) -> Result<Vec<VendorAppList>, AppError> {
    let stored: HashMap<String, String> = sqlx::query_as::<_, (String, String)>(
        "SELECT provider, state FROM vendor_app_sources WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .collect();
    Ok(APP_LISTS
        .into_iter()
        .filter(|provider| connected.contains(provider))
        .map(|provider| VendorAppList {
            provider,
            state: match stored.get(provider.as_str()).map(String::as_str) {
                Some("read") => VendorAppListState::Read,
                Some("not_granted") => VendorAppListState::NotGranted,
                Some(_) => VendorAppListState::Failed,
                None => VendorAppListState::NotReadYet,
            },
        })
        .collect())
}

async fn respond(
    connection: &mut PgConnection,
    member: Member,
) -> Result<VendorSuggestions, AppError> {
    let workspace = member.workspace_id.as_str();
    let connected = connected(connection, workspace).await?;
    let Seen {
        vendors: mut seen,
        unread_domains,
    } = seen(connection, workspace, &connected).await?;
    let registered = registered(connection, workspace).await?;
    seen.retain(|key, _| !registered.contains(key));
    let decisions = sqlx::query_as::<_, (String, String, bool)>(
        "SELECT suggestion_key, name, decision = 'dismissed' FROM vendor_suggestion_decisions
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut dismissed = Vec::new();
    for (key, name, is_dismissed) in decisions {
        let known = seen.remove(&key);
        if is_dismissed && !registered.contains(&key) {
            dismissed.push(known.unwrap_or_else(|| VendorSuggestion {
                catalog_vendor_id: key.strip_prefix(CATALOG_KEY).map(str::to_owned),
                key,
                name,
                sources: Vec::new(),
            }));
        }
    }
    let app_lists = app_lists(connection, workspace, &connected).await?;
    let mut suggestions: Vec<_> = seen.into_values().collect();
    for list in [&mut suggestions, &mut dismissed] {
        list.sort_by_cached_key(|suggestion| {
            (suggestion.name.to_lowercase(), suggestion.key.clone())
        });
    }
    Ok(VendorSuggestions {
        access: member,
        suggestions,
        dismissed,
        app_lists,
        unread_domains,
    })
}

#[utoipa::path(
    get,
    path = "/api/vendors/suggestions",
    operation_id = "listVendorSuggestions",
    responses(
        (status = 200, description = "Vendors the organisation seems to use that the register does not name, with where each was seen and never with who uses it", body = VendorSuggestions),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "This role cannot read vendor suggestions", body = ApiError),
        (status = 500, description = "Vendor suggestions could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<VendorSuggestions>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let response = respond(&mut tx, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/api/vendors/suggestions/dismiss",
    operation_id = "dismissVendorSuggestion",
    request_body = DecideVendorSuggestion,
    responses(
        (status = 200, description = "The suggestion is dismissed and is not made again; one dismissed before stays as it was", body = VendorSuggestions),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "No such suggestion in this workspace", body = ApiError),
        (status = 500, description = "The decision could not be stored", body = ApiError)
    )
)]
pub async fn dismiss(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<DecideVendorSuggestion>, JsonRejection>,
) -> Result<Json<VendorSuggestions>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(&member, &input.workspace_id, &input.member_id)?;
    let before = respond(&mut tx, member).await?;
    let is_dismissed = before.dismissed.iter().any(|known| known.key == input.key);
    if !is_dismissed {
        let suggestion = before
            .suggestions
            .iter()
            .find(|suggestion| suggestion.key == input.key)
            .ok_or_else(not_found)?;
        decide(
            &mut tx,
            &before.access,
            &suggestion.key,
            &suggestion.name,
            "dismissed",
        )
        .await?;
    }
    let response = respond(&mut tx, before.access).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post,
    path = "/api/vendors/suggestions/restore",
    operation_id = "restoreVendorSuggestion",
    request_body = DecideVendorSuggestion,
    responses(
        (status = 200, description = "The suggestion is no longer dismissed; it is made again while a source names it", body = VendorSuggestions),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 500, description = "The decision could not be removed", body = ApiError)
    )
)]
pub async fn restore(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<DecideVendorSuggestion>, JsonRejection>,
) -> Result<Json<VendorSuggestions>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(&member, &input.workspace_id, &input.member_id)?;
    sqlx::query(
        "DELETE FROM vendor_suggestion_decisions
         WHERE workspace_id = $1 AND suggestion_key = $2 AND decision = 'dismissed'",
    )
    .bind(&member.workspace_id)
    .bind(&input.key)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let response = respond(&mut tx, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

async fn decide(
    connection: &mut PgConnection,
    member: &Member,
    key: &str,
    name: &str,
    decision: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO vendor_suggestion_decisions
             (workspace_id, suggestion_key, name, decision, decided_by_member_id)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (workspace_id, suggestion_key)
         DO UPDATE SET decision = excluded.decision, name = excluded.name,
                       decided_by_member_id = excluded.decided_by_member_id,
                       decided_at = statement_timestamp()",
    )
    .bind(&member.workspace_id)
    .bind(key)
    .bind(name)
    .bind(decision)
    .bind(&member.member_id)
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

/// Settles the suggestion a new vendor was added from, so a vendor saved under another name is not
/// suggested again. A key that names no open suggestion settles nothing.
pub(super) async fn settle_added(
    connection: &mut PgConnection,
    member: &Member,
    key: &str,
) -> Result<(), AppError> {
    let workspace = member.workspace_id.as_str();
    let connected = connected(connection, workspace).await?;
    let Some(suggestion) = seen(connection, workspace, &connected)
        .await?
        .vendors
        .remove(key)
    else {
        return Ok(());
    };
    decide(connection, member, key, &suggestion.name, "added").await
}
