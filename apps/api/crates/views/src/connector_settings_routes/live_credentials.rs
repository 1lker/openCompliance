//! Verify against the running connector, never an endpoint supplied in the save.
//! The settings and inventory versions must still match after the provider replies.
//! These connectors keep no connection of their own: they run on the installation's settings or,
//! in `multi` mode, on those the workspace saved for itself.

use super::proposed;
use crate::hetzner::EditRefusal;
use crate::{
    AppError, AppState, ErrorCode,
    access::AccessPolicy,
    connector_contract::Provider,
    connector_inventory as inventory, errors,
    github_inventory::{self, EditCheck},
    github_routes,
    test_catalog_routes::PlatformConfigs,
    token_account::{TokenAccount, configured_for},
};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use open_compliance_connectors::saved_settings::{
    self, Change, Connection, Current, Proposed, Scope, Source,
};
use open_compliance_connectors::{account_identity, saved_settings::Candidate};

type Versions = Vec<(String, DateTime<Utc>)>;
pub(super) struct Fence {
    inventory: Option<DateTime<Utc>>,
    settings: Versions,
    identity: Option<(i64, String)>,
    /// Whether nothing tells that the account is still the one read before: its new secret was
    /// saved while the account it opened was not verified.
    pub(super) unknown_account: bool,
}

fn changed() -> AppError {
    errors::conflict(ErrorCode::ConnectorScopeChanged)
}

async fn versions(
    conn: &mut sqlx::PgConnection,
    scope: Scope<'_>,
    provider: Provider,
) -> Result<Versions, AppError> {
    sqlx::query_as("SELECT setting, updated_at FROM connector_settings WHERE workspace_id IS NOT DISTINCT FROM $1 AND provider=$2 ORDER BY setting FOR UPDATE")
        .bind(scope.workspace_id()).bind(provider.as_str()).fetch_all(conn).await.map_err(errors::database_unavailable)
}

impl Fence {
    // A save requests a fresh background check. Keep the identity just verified
    // with the proposed credential on that new revision in the same transaction.
    pub(super) async fn confirm_identity(
        &self,
        conn: &mut sqlx::PgConnection,
        workspace: &str,
        provider: Provider,
    ) -> Result<(), AppError> {
        if let Some((_, account)) = &self.identity {
            let result=sqlx::query("UPDATE connector_account_identities SET account_id=$3, verified_at=statement_timestamp()
                WHERE workspace_id=$1 AND provider=$2 AND pending AND NOT conflicted AND account_id IS NULL")
                .bind(workspace).bind(provider.as_str()).bind(account).execute(conn).await.map_err(errors::database_unavailable)?;
            if result.rows_affected() != 1 {
                return Err(changed());
            }
        }
        Ok(())
    }

    pub(super) async fn check(
        &self,
        conn: &mut sqlx::PgConnection,
        scope: Scope<'_>,
        workspace: &str,
        provider: Provider,
    ) -> Result<(), AppError> {
        inventory::lock_provider(conn, workspace, provider)
            .await
            .map_err(errors::database_unavailable)?;
        if !inventory::connected_since(conn, workspace, provider, self.inventory)
            .await
            .map_err(errors::database_unavailable)?
            || versions(conn, scope, provider).await? != self.settings
            || (self.identity.is_some()
                && account_identity::verified(conn, workspace, provider, true)
                    .await
                    .map_err(errors::database_unavailable)?
                    != self.identity)
            || saved_settings::turned_off(&mut *conn, scope, provider)
                .await
                .map_err(errors::database_unavailable)?
        {
            return Err(changed());
        }
        Ok(())
    }
}

/// The public identifier that is replaced together with the secret it belongs to.
fn paired_identifier(provider: Provider) -> Option<&'static str> {
    match provider {
        Provider::Aws => Some("OPEN_COMPLIANCE_AWS_ACCESS_KEY_ID"),
        Provider::Oci => Some("OPEN_COMPLIANCE_OCI_FINGERPRINT"),
        Provider::SophosCentral => Some("OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_ID"),
        _ => None,
    }
}

/// Whether `changes` only replace secrets the app already holds, so that the account must stay the
/// same and can be asked before anything is saved.
fn replaces_saved_secrets(
    connection: &Connection,
    fields: &[Current],
    changes: &[(String, Change)],
) -> bool {
    let secret = |key: &str| {
        !saved_settings::PUBLIC_CERTIFICATES.contains(&key)
            && fields.iter().any(|current| {
                current.field.key == key && current.field.secret && current.source == Source::App
            })
    };
    changes.iter().any(|(key, _)| secret(key))
        && changes.iter().all(|(key, change)| {
            matches!(change, Change::Set(_))
                && (secret(key) || paired_identifier(connection.provider) == Some(key.as_str()))
        })
}

/// Whether a change leaves its field as it is: the form may send a value nobody edited.
fn same_value(fields: &[Current], (key, change): &(String, Change)) -> bool {
    fields.iter().any(|current| {
        current.field.key == key
            && match change {
                Change::Set(value) => {
                    !current.field.secret && current.value.as_deref() == Some(value.trim())
                }
                Change::Clear => current.source == Source::Unset,
            }
    })
}

/// Why the server would refuse the settings, in the words it shows for settings it refused.
#[derive(serde::Serialize)]
struct Refused {
    error: ErrorCode,
    reason: String,
}

/// Any other edit of a connected connector: its account or address, an identifier, what it covers,
/// an optional field that is cleared, or another way to sign in. The settings must be ones the
/// server takes; the run that follows the save says whether the account opens with them. A kept
/// secret stays with its address: the save checks that under its own lock.
fn check_edit(
    workspace: &str,
    connection: &'static Connection,
    policy: &AccessPolicy,
    fields: &[Current],
    changes: &[(String, Change)],
) -> Result<(), AppError> {
    let proposed = Proposed::new(connection, workspace, fields, changes)
        .map_err(|_| errors::conflict(ErrorCode::ConnectorUnavailable))?;
    match proposed::refusal(connection.provider, policy, &proposed) {
        None => Ok(()),
        Some(reason) => Err(refused(reason)),
    }
}

fn refused(reason: String) -> AppError {
    AppError::with_payload(
        StatusCode::BAD_REQUEST,
        ErrorCode::ConnectorSettingsRefused,
        Refused {
            error: ErrorCode::ConnectorSettingsRefused,
            reason,
        },
    )
}

/// An edit of a connected GitHub. Its records are kept by installation, so the server also refuses
/// an installation number it used with another GitHub.
async fn check_github_edit(
    state: &AppState,
    workspace: &str,
    connection: &'static Connection,
    fields: &[Current],
    changes: &[(String, Change)],
    new_key: bool,
) -> Result<(), AppError> {
    let proposed = Proposed::new(connection, workspace, fields, changes)
        .map_err(|_| errors::conflict(ErrorCode::ConnectorUnavailable))?;
    let edited = github_routes::configure_with(&state.access, true, &|key| proposed.read(key));
    let checked = github_inventory::check_edit(&state.pool, edited, new_key)
        .await
        .map_err(errors::database_unavailable)?;
    match checked {
        EditCheck::Accepted => Ok(()),
        EditCheck::Refused(reason) => Err(refused(reason.to_string())),
        EditCheck::KeyUnverified => Err(errors::conflict(ErrorCode::SecretReferenceUnverified)),
    }
}

pub(super) async fn verify(
    state: &AppState,
    scope: Scope<'_>,
    workspace: &str,
    connection: &'static Connection,
    changes: &mut Vec<(String, Change)>,
    configs: &PlatformConfigs,
) -> Result<Option<Fence>, AppError> {
    let pool = &state.pool;
    let policy = &state.access;
    let provider = connection.provider;
    // First setup and repair of a connector that failed to load stay on the setup path.
    let configured = match provider {
        Provider::Cloudflare => configs.cloudflare.is_some(),
        Provider::Vercel => configs.vercel.is_some(),
        Provider::Supabase => configs.supabase.is_some(),
        Provider::Netlify => configs.netlify.is_some(),
        Provider::Sentry => configs.sentry.is_some(),
        Provider::Auth0 => configs.auth0.is_some(),
        Provider::Confluence => configs.confluence.is_some(),
        Provider::Zendesk => configs.zendesk.is_some(),
        Provider::Anthropic => configs.anthropic.is_some(),
        Provider::Openai => configs.openai.is_some(),
        Provider::Onepassword => configs.onepassword.is_some(),
        Provider::Kandji => configs.kandji.is_some(),
        Provider::Personio => configs.personio.is_some(),
        Provider::Hibob => configs.hibob.is_some(),
        Provider::Tailscale => configs.tailscale.is_some(),
        Provider::Sentinelone => configs.sentinelone.is_some(),
        Provider::Fleet => configs.fleet.is_some(),
        Provider::JamfPro => configs.jamf_pro.is_some(),
        Provider::CrowdstrikeFalcon => configs.crowdstrike_falcon.is_some(),
        Provider::SophosCentral => configs.sophos_central.is_some(),
        Provider::Snowflake => configs.snowflake.is_some(),
        Provider::Jira => configs.jira.is_some(),
        Provider::Linear => configs.linear.is_some(),
        Provider::Bamboohr => configs.bamboohr.is_some(),
        Provider::Okta => configs.okta.is_some(),
        Provider::Azure => configs.azure.is_some(),
        Provider::Entra => configs.entra.is_some(),
        Provider::GoogleCloud => configs.google_cloud.is_some(),
        Provider::Intune => configs.intune.is_some(),
        Provider::MicrosoftDefenderEndpoint => configs.microsoft_defender_endpoint.is_some(),
        Provider::Clerk => configs.clerk.is_some(),
        Provider::Doppler => configs.doppler.is_some(),
        Provider::Hetzner => configs.hetzner.is_some(),
        Provider::Terraform => configs.terraform.is_some(),
        Provider::Posthog => configs.posthog.is_some(),
        Provider::Aws => configs.aws.is_some(),
        Provider::Oci => configs.oci.is_some(),
        Provider::Datadog => configs.datadog.is_some(),
        Provider::TenableVm => configs.tenable_vm.is_some(),
        Provider::QualysVmdr => configs.qualys_vmdr.is_some(),
        Provider::Notion => configs.notion.is_some(),
        Provider::Deel => configs.deel.is_some(),
        Provider::Rippling => configs.rippling.is_some(),
        Provider::Knowbe4 => configs.knowbe4.is_some(),
        Provider::Pagerduty => configs.pagerduty.is_some(),
        Provider::Snyk => configs.snyk.is_some(),
        Provider::Kubernetes => configs.kubernetes.is_some(),
        Provider::Github => github_routes::connection(state)
            .is_some_and(|connection| connection.workspace() == workspace),
        _ => false,
    };
    if !configured {
        return Ok(None);
    }
    // A server that hosts several workspaces always has the connector. A workspace has it while its
    // own settings are in use.
    if let Scope::Workspace(own) = scope
        && !saved_settings::connected(pool, own, provider)
            .await
            .map_err(errors::database_unavailable)?
    {
        return Ok(None);
    }
    let needs_identity = account_identity::tracked(provider)
        && !(provider == Provider::Snyk
            && configs.snyk.as_ref().is_some_and(|c| c.org_id().is_some()));
    let (settings, inventory) = {
        let mut conn = pool.acquire().await.map_err(errors::database_unavailable)?;
        let settings = versions(&mut conn, scope, provider).await?;
        if !settings
            .iter()
            .any(|(name, _)| connection.field(name).is_some())
        {
            return Ok(None);
        }
        let inventory::ConnectedFence::Connected(inventory) =
            inventory::connected_fence(&mut conn, workspace, provider)
                .await
                .map_err(errors::database_unavailable)?
        else {
            return Err(changed());
        };
        (settings, inventory)
    };
    // Read after the versions above, so a save in between fails the fence.
    let fields = saved_settings::current(pool, scope, connection)
        .await
        .map_err(errors::database_unavailable)?;
    changes.retain(|change| !same_value(&fields, change));
    let changes = changes.as_slice();
    let mut fence = Fence {
        inventory,
        settings,
        identity: None,
        unknown_account: false,
    };
    // Removing all app-managed fields is distinct from an edit. Keep the same fence for
    // removal so a concurrent save cannot be silently erased.
    if saved_settings::forgets_all_saved(&fields, changes) {
        return Ok(Some(fence));
    }
    // A Hetzner connection has one token per project, so one save may rename, add, remove and
    // re-key projects. The tokens only ever reach Hetzner's own host.
    if provider == Provider::Hetzner {
        let config = {
            let mut conn = pool.acquire().await.map_err(errors::database_unavailable)?;
            configured_for(&configs.hetzner, &mut conn, workspace)
                .await
                .map_err(errors::database_unavailable)?
                .ok_or_else(changed)?
        };
        return match Box::pin(config.accepts_edit(&fields, changes)).await {
            // Hetzner never says which project a token opens, so results read with other tokens
            // count no more. Another name for a project changes nothing that was read.
            Ok(()) => {
                fence.unknown_account = changes
                    .iter()
                    .any(|(key, _)| connection.field(key).is_some_and(|field| field.secret));
                Ok(Some(fence))
            }
            Err(EditRefusal::Incomplete) => Err(errors::invalid()),
            Err(EditRefusal::TokenRefused) => {
                Err(errors::conflict(ErrorCode::SecretReferenceUnverified))
            }
        };
    }
    let replacing = replaces_saved_secrets(connection, &fields, changes);
    if provider == Provider::Github {
        check_github_edit(state, workspace, connection, &fields, changes, replacing).await?;
        return Ok(Some(fence));
    }
    if needs_identity
        && changes
            .iter()
            .any(|(key, _)| connection.field(key).is_some_and(|field| field.secret))
    {
        // A pair is verified whole: one half opens no account by itself.
        let secret = |key: &str| connection.field(key).is_some_and(|field| field.secret);
        let whole = replacing
            && fields
                .iter()
                .filter(|field| field.field.secret && field.source == Source::App)
                .count()
                == changes.iter().filter(|(key, _)| secret(key)).count();
        if whole {
            let mut conn = pool.acquire().await.map_err(errors::database_unavailable)?;
            fence.identity = account_identity::verified(&mut conn, workspace, provider, false)
                .await
                .map_err(errors::database_unavailable)?;
        }
        fence.unknown_account = fence.identity.is_none();
    }
    if !replacing || (needs_identity && fence.identity.is_none()) {
        check_edit(workspace, connection, policy, &fields, changes)?;
        return Ok(Some(fence));
    }
    // The account of a connector without a connection of its own.
    macro_rules! read_account {
        ($name:ident) => {{
            let mut conn = pool.acquire().await.map_err(errors::database_unavailable)?;
            configured_for(&configs.$name, &mut conn, workspace)
                .await
                .map_err(errors::database_unavailable)?
                .ok_or_else(changed)?
        }};
    }
    if let Some((_, account)) = &fence.identity {
        let proposed = Candidate(changes);
        macro_rules! same_account {
            ($name:ident) => {{
                let config = &configs.$name.as_ref().ok_or_else(changed)?.0;
                config.workspace() == workspace
                    && Box::pin(config.accepts_replacement(&proposed, account)).await
            }};
        }
        let accepted = match provider {
            Provider::Datadog => {
                let config = read_account!(datadog);
                Box::pin(config.accepts_replacement(&proposed, account)).await
            }
            Provider::TenableVm => same_account!(tenable_vm),
            Provider::QualysVmdr => same_account!(qualys_vmdr),
            Provider::Notion => {
                let config = read_account!(notion);
                Box::pin(config.accepts_replacement(&proposed, account)).await
            }
            Provider::Deel => {
                let config = read_account!(deel);
                Box::pin(config.accepts_replacement(&proposed, account)).await
            }
            Provider::Rippling => {
                let config = read_account!(rippling);
                Box::pin(config.accepts_replacement(&proposed, account)).await
            }
            Provider::Knowbe4 => {
                let config = read_account!(knowbe4);
                Box::pin(config.accepts_replacement(&proposed, account)).await
            }
            Provider::SophosCentral => {
                let config = read_account!(sophos_central);
                Box::pin(config.accepts_replacement(&proposed, account)).await
            }
            Provider::Pagerduty => same_account!(pagerduty),
            Provider::Snyk => same_account!(snyk),
            _ => false,
        };
        if !accepted {
            return Err(errors::conflict(ErrorCode::SecretReferenceUnverified));
        }
        return Ok(Some(fence));
    }
    if let Some(id_key) = paired_identifier(provider) {
        let proposed = Candidate(changes);
        // The identifier may already have changed in another save whose reload has not
        // finished. Resolve an omitted one from the fenced settings.
        let saved_id = fields
            .iter()
            .find(|field| field.field.key == id_key)
            .and_then(|field| field.value.as_deref());
        let id = proposed.get(id_key).or(saved_id).ok_or_else(changed)?;
        let valid = match provider {
            Provider::Aws => {
                let config = &configs.aws.as_ref().ok_or_else(changed)?.0;
                config.workspace() == workspace
                    && Box::pin(config.accepts_replacement(&proposed, id)).await
            }
            Provider::Oci => {
                let config = &configs.oci.as_ref().ok_or_else(changed)?.0;
                config.workspace() == workspace
                    && Box::pin(config.accepts_replacement(&proposed, id)).await
            }
            _ => false,
        };
        if !valid {
            return Err(errors::conflict(ErrorCode::SecretReferenceUnverified));
        }
        return Ok(Some(fence));
    }
    // Each replaced secret has to open the account the connector reads now.
    for (key, change) in changes {
        let Change::Set(value) = change else {
            return Err(errors::invalid());
        };
        macro_rules! verify {
            ($name:ident) => {{
                let Some(config) = crate::$name::routes::configured_for(&configs.$name, workspace)
                else {
                    return Err(changed());
                };
                Box::pin(config.accepts_replacement(value.trim())).await
            }};
        }
        // The same for a connector without a connection of its own.
        macro_rules! read_account {
            ($name:ident) => {{
                let mut conn = pool.acquire().await.map_err(errors::database_unavailable)?;
                configured_for(&configs.$name, &mut conn, workspace)
                    .await
                    .map_err(errors::database_unavailable)?
                    .ok_or_else(changed)?
            }};
        }
        macro_rules! verify_account {
            ($name:ident) => {{
                let config = read_account!($name);
                Box::pin(config.accepts_replacement(value.trim())).await
            }};
        }
        macro_rules! verify_file {
            ($config:expr) => {{
                let config = $config.ok_or_else(changed)?;
                Box::pin(open_compliance_connectors::saved_settings::verify_file(
                    key,
                    value.trim(),
                    config.verify_credential(),
                ))
                .await
            }};
        }
        let accepted = match provider {
            Provider::Clerk => verify_account!(clerk),
            Provider::Doppler => {
                let config = read_account!(doppler);
                Box::pin(config.accepts_replacement(key, value.trim())).await
            }
            Provider::Azure => verify_file!(crate::azure::routes::configured_for(
                configs.azure.clone(),
                workspace
            )),
            Provider::Entra => verify_file!(crate::entra::routes::configured_for(
                configs.entra.clone(),
                workspace
            )),
            Provider::GoogleCloud => {
                let config = crate::google_cloud::routes::configured_for(
                    configs.google_cloud.clone(),
                    workspace,
                )
                .ok_or_else(changed)?;
                let left_out = {
                    let mut conn = pool.acquire().await.map_err(errors::database_unavailable)?;
                    crate::google_cloud::exclusions::standing(&mut conn, &config)
                        .await
                        .map_err(errors::database_unavailable)?
                };
                Box::pin(open_compliance_connectors::saved_settings::verify_file(
                    key,
                    value.trim(),
                    config.verify_credential(&left_out),
                ))
                .await
            }
            Provider::Intune => verify_file!(crate::intune::routes::configured_for(
                &configs.intune,
                workspace
            )),
            Provider::MicrosoftDefenderEndpoint => {
                verify_file!(crate::microsoft_defender_endpoint::routes::configured_for(
                    &configs.microsoft_defender_endpoint,
                    workspace
                ))
            }

            Provider::Posthog => verify_account!(posthog),
            Provider::Terraform => verify_account!(terraform),
            Provider::Snyk => {
                let config = crate::snyk::routes::configured_for(&configs.snyk, workspace)
                    .ok_or_else(changed)?;
                Box::pin(
                    config.accepts_replacement(
                        &Candidate(changes),
                        config.org_id().ok_or_else(changed)?,
                    ),
                )
                .await
            }
            Provider::Kubernetes => verify!(kubernetes),
            Provider::Cloudflare => verify_account!(cloudflare),
            Provider::Vercel => verify_account!(vercel),
            Provider::Supabase => verify_account!(supabase),
            Provider::Netlify => verify_account!(netlify),
            Provider::Sentry => verify_account!(sentry),
            Provider::Auth0 => verify_account!(auth0),
            Provider::Confluence => verify_account!(confluence),
            Provider::Zendesk => {
                let config = read_account!(zendesk);
                if key != config.token_setting() {
                    return Err(errors::invalid());
                }
                Box::pin(config.accepts_replacement(value.trim())).await
            }
            Provider::Anthropic => verify_account!(anthropic),
            Provider::Openai => verify_account!(openai),
            Provider::Onepassword => verify_account!(onepassword),
            Provider::Kandji => verify_account!(kandji),
            Provider::Personio => verify_account!(personio),
            Provider::Hibob => verify_account!(hibob),
            Provider::Tailscale => verify_account!(tailscale),
            Provider::Sentinelone => verify!(sentinelone),
            Provider::Fleet => verify!(fleet),
            Provider::JamfPro => verify!(jamf_pro),
            Provider::CrowdstrikeFalcon => verify!(crowdstrike_falcon),
            Provider::Snowflake => verify_account!(snowflake),
            Provider::Jira => verify!(jira),
            Provider::Linear => verify!(linear),
            Provider::Bamboohr => verify_account!(bamboohr),
            Provider::Okta => {
                let config =
                    crate::okta_connector::routes::configured_for(&configs.okta, workspace)
                        .ok_or_else(changed)?;
                Box::pin(config.accepts_replacement(value.trim())).await
            }
            _ => return Err(changed()),
        };
        if !accepted {
            return Err(errors::conflict(ErrorCode::SecretReferenceUnverified));
        }
    }
    Ok(Some(fence))
}
