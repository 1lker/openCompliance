//! Operator-only inventory routes. Every other role gets 403; a provider that is not
//! enabled for the session workspace reads exactly like a missing one.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use open_compliance_connectors::{hr_roster, training_roster};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    auth0, aws_connector, azure, azure_devops, bamboohr, bitbucket, cloudflare,
    connector_contract::{Provider, health},
    connector_inventory::{
        self, Bootstrap, Connector, SecretReference, describe, lock_provider,
        secret_reference::{self, ReferenceError},
        store,
    },
    crowdstrike_falcon, datadog, deel, device_roster, digitalocean_connector, entra, errors, fleet,
    github_inventory::{self as github, ResourceCheck},
    github_routes::{self, ActiveKey, Connection},
    gitlab, google_cloud, google_routes, hibob, intune, jamf_pro, jira, jumpcloud_connector,
    kandji, knowbe4, linear, microsoft_defender_endpoint, mongodb_atlas_connector, netlify,
    okta_connector, onepassword, pagerduty_connector, personio, qualys_vmdr, render_connector,
    rippling, sentinelone, snowflake, snyk, sophos_central, supabase, tailscale, tenable_vm,
    test_catalog_routes::{AzureDevopsConfig, BitbucketConfig, GitlabConfig, PlatformConfigs},
    vercel,
};
use crate::{
    anthropic, clerk, confluence, doppler, hetzner, kubernetes, notion, oci, openai, posthog,
    sentry, terraform, zendesk,
};

/// The OpenAPI tag the published contract groups these routes under.
const OPENAPI_TAG: &str = "connector_inventory::routes";

/// How the inventory names the Azure CLI login, which has no secret file.
const AZURE_CLI_LOGIN: &str = "Azure CLI login";
/// The settings that name a Google Cloud credential with no key file: Application Default
/// Credentials impersonating this service account, or the host's metadata identity.
const GCP_SERVICE_ACCOUNT: &str = "OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT";
const GCP_HOST_IDENTITY: &str = "OPEN_COMPLIANCE_GCP_USE_HOST_IDENTITY";

const SCOPE_CHANGED: &str = "connector_scope_changed";
const SECRET_ROTATED: &str = "connector_secret_rotated";
const DISCONNECTED: &str = "connector_disconnected";
const RECONNECTED: &str = "connector_reconnected";

#[derive(Serialize, ToSchema)]
#[schema(as = ConnectorInventory)]
pub struct Inventory {
    access: Member,
    connectors: Vec<Connector>,
    /// Connectors whose saved settings the server refused at its last start or reload, so they
    /// are off. Empty on a server that hosts several workspaces.
    refused: Vec<Refused>,
}

/// A connector the server turned off because it refused its settings.
#[derive(Serialize, ToSchema)]
#[schema(as = ConnectorRefusal)]
pub struct Refused {
    provider: Provider,
    /// Which setting is wrong and how, never its value; a setting is named by its form label.
    reason: String,
}

/// Every connector whose settings the server refused at its last start or reload. Only a server
/// with one workspace says so: its administrators are the ones who connect connectors.
fn refused(state: &AppState) -> Vec<Refused> {
    if state.access.multi_workspace {
        return Vec::new();
    }
    open_compliance_connectors::saved_settings::registry::CONNECTIONS
        .iter()
        .filter_map(|connection| {
            open_compliance_connectors::saved_settings::refusal(connection).map(|reason| Refused {
                provider: connection.provider,
                // The list names a setting as its connection form does.
                reason: connection.fields.iter().fold(reason, |reason, field| {
                    reason.replace(field.key, &format!("\"{}\"", field.label))
                }),
            })
        })
        .collect()
}

/// The setting a server installed by `deploy/cloud/host/install.sh` sets to `true`
/// (`deploy/cloud/host/compose.host.yaml`): its connectors are turned on with `OC_CONNECTORS`
/// and `sudo opencompliance update` rather than with Compose files.
const HOST_INSTALL: &str = "OPEN_COMPLIANCE_HOST_INSTALL";

/// What a connector's turn-on steps need to know about this server.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ConnectorServerSetup)]
pub struct ServerSetup {
    access: Member,
    /// The origin the server builds its redirect addresses from, such as `https://compliance.example.com`.
    origin: String,
    /// Whether the one-step cloud install set this server up (`OC_CONNECTORS` and
    /// `sudo opencompliance update`); otherwise it runs from hand-written Compose files.
    host_install: bool,
}

#[derive(Serialize, ToSchema)]
#[schema(as = ConnectorValidation)]
pub struct Validation {
    access: Member,
    connector: Connector,
    /// Each selected resource the dry read reached or not. Empty while none is selected: the
    /// dry read then reads the installation, and the connector's health says what it found.
    resources: Vec<ResourceCheck>,
}

#[derive(Serialize, ToSchema)]
#[schema(as = ConnectorChange)]
pub struct Change {
    access: Member,
    connector: Connector,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ConnectorScopeRequest)]
pub struct ScopeRequest {
    /// GitHub repositories as `owner/name`.
    resources: Vec<String>,
    /// The repositories as they were read. If someone changed the selection since, nothing is saved and the answer is
    /// `revision_changed`.
    #[serde(default)]
    expected_resources: Option<Vec<String>>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ConnectorSecretReferenceRequest)]
pub struct SecretReferenceRequest {
    /// A file name inside the connector secret directory, or an absolute path inside it.
    reference: String,
}

type GoogleConfig = Option<Extension<Arc<google_routes::Config>>>;
type AzureConfig = Option<Extension<Arc<azure::Config>>>;
type AwsConfig = Option<Extension<Arc<aws_connector::Config>>>;
type EntraConfig = Option<Extension<Arc<entra::Config>>>;
type OktaConfig = Option<Extension<Arc<okta_connector::Config>>>;
type RipplingConfig = Option<Extension<Arc<rippling::Config>>>;
type JumpcloudConfig = Option<Extension<Arc<jumpcloud_connector::Config>>>;

fn unsupported() -> AppError {
    errors::conflict(ErrorCode::UnsupportedForProvider)
}

fn disconnected() -> AppError {
    errors::conflict(ErrorCode::ConnectorDisconnected)
}

/// The names of the GitHub repositories selected by ID, the selection once there is one.
async fn github_selection(
    database: &mut PgConnection,
    state: &AppState,
    workspace: &str,
) -> Result<Vec<String>, AppError> {
    let Some(connection) = github_connection(state, workspace) else {
        return Ok(Vec::new());
    };
    Ok(
        crate::github_repositories::selected(database, workspace, connection.installation_id())
            .await
            .map_err(errors::database_unavailable)?
            .into_iter()
            .map(|repository| repository.full_name)
            .collect(),
    )
}

/// The stored target ID of a workspace-connected platform connector, or `None` before `/connect`
/// or after disconnect.
async fn connected_target(
    database: &mut PgConnection,
    provider: Provider,
    workspace: &str,
) -> Result<Option<String>, AppError> {
    let sql = match provider {
        Provider::Render => "SELECT target_id FROM render_connections WHERE workspace_id = $1",
        Provider::Digitalocean => {
            "SELECT target_id FROM digitalocean_connections WHERE workspace_id = $1"
        }
        Provider::MongodbAtlas => {
            "SELECT target_id FROM mongodb_atlas_connections WHERE workspace_id = $1"
        }
        _ => return Ok(None),
    };
    sqlx::query_scalar(sql)
        .bind(workspace)
        .fetch_optional(database)
        .await
        .map_err(errors::database_unavailable)
}

#[allow(clippy::too_many_arguments)]
async fn bootstraps(
    database: &mut PgConnection,
    state: &AppState,
    google: &GoogleConfig,
    azure: &AzureConfig,
    aws: &AwsConfig,
    entra: &EntraConfig,
    okta: &OktaConfig,
    rippling: &RipplingConfig,
    jumpcloud: &JumpcloudConfig,
    platforms: &PlatformConfigs,
    workspace: &str,
    github_selected: Vec<String>,
    unconnected: bool,
) -> Result<Vec<Bootstrap>, AppError> {
    let mut items = Vec::new();
    if let Some(connection) = github_connection(state, workspace) {
        items.push(github::bootstrap(connection, github_selected));
    }
    if let Some(Extension(config)) = google.as_ref()
        && config.workspace() == workspace
    {
        let resources = vec![config.customer().to_owned()];
        items.push(Bootstrap {
            provider: Provider::GoogleWorkspace,
            resources,
            selected_by_id: false,
            secret: SecretReference::file(config.secret_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = azure::routes::configured_for(azure.clone(), workspace) {
        items.push(Bootstrap {
            provider: Provider::Azure,
            resources: config.subscriptions.clone(),
            selected_by_id: false,
            secret: match &config.credentials {
                azure::Credentials::ClientSecret { file, .. }
                | azure::Credentials::ClientCertificate { file, .. } => {
                    SecretReference::file(file.display().to_string())
                }
                azure::Credentials::AzureCli => SecretReference::setting(AZURE_CLI_LOGIN),
            },
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(Extension(config)) = aws.as_ref()
        && config.workspace() == workspace
    {
        let mut resources: Vec<String> = aws_connector::accounts::connected(database, config)
            .await
            .map_err(errors::database_unavailable)?
            .into_iter()
            .map(|account| account.account_id)
            .collect();
        resources.extend(config.regions().unwrap_or_default().iter().cloned());
        items.push(Bootstrap {
            provider: Provider::Aws,
            resources,
            selected_by_id: false,
            secret: SecretReference::setting(config.credential_source()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(Extension(config)) = platforms.google_cloud.as_ref()
        && config.workspace == workspace
    {
        items.push(Bootstrap {
            provider: Provider::GoogleCloud,
            resources: match &config.scope {
                google_cloud::Scope::Projects(projects) => projects.clone(),
                google_cloud::Scope::Organization(organization) => vec![organization.clone()],
            },
            selected_by_id: false,
            secret: match &config.credentials {
                google_cloud::auth::Credentials::KeyFile(file) => {
                    SecretReference::file(file.display().to_string())
                }
                google_cloud::auth::Credentials::Impersonate { .. } => {
                    SecretReference::setting(GCP_SERVICE_ACCOUNT)
                }
                google_cloud::auth::Credentials::HostImpersonate { .. }
                | google_cloud::auth::Credentials::HostIdentity => {
                    SecretReference::setting(GCP_HOST_IDENTITY)
                }
            },
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = entra::routes::configured_for(entra.clone(), workspace) {
        items.push(Bootstrap {
            provider: Provider::Entra,
            resources: vec![config.tenant_id.clone()],
            selected_by_id: false,
            secret: match &config.credentials {
                entra::Credentials::ClientSecret { file, .. }
                | entra::Credentials::ClientCertificate { file, .. } => {
                    SecretReference::file(file.display().to_string())
                }
            },
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = okta_connector::routes::configured_for(okta, workspace) {
        items.push(Bootstrap {
            provider: Provider::Okta,
            resources: vec![config.org().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.key_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    // The token reads one Rippling company, which no setting names: the resource is the target
    // its checks name.
    if let Some(config) = rippling::routes::configured_for(rippling, workspace) {
        items.push(Bootstrap {
            provider: Provider::Rippling,
            resources: vec![rippling::rules::TARGET.to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.token_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) =
        jumpcloud_connector::routes::configured_for(jumpcloud, database, workspace)
            .await
            .map_err(errors::database_unavailable)?
    {
        // The key is saved on the server; JumpCloud is connected once its screen verified the key
        // and chose the organisation, which stores the connection. Until then that screen asks
        // for its Connect step, and the inventory says the same.
        let has_connection: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM jumpcloud_connections WHERE workspace_id = $1)",
        )
        .bind(workspace)
        .fetch_one(&mut *database)
        .await
        .map_err(errors::database_unavailable)?;
        items.push(Bootstrap {
            provider: Provider::Jumpcloud,
            resources: vec!["jumpcloud".to_owned()],
            selected_by_id: false,
            secret: config.secret_reference(),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection,
        });
    }
    if let Some(config) = supabase::routes::configured_for(&platforms.supabase, workspace) {
        items.push(Bootstrap {
            provider: Provider::Supabase,
            resources: vec![config.target().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.token_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = vercel::routes::configured_for(&platforms.vercel, workspace) {
        items.push(Bootstrap {
            provider: Provider::Vercel,
            resources: vec![config.target().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.token_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) =
        cloudflare::routes::configured_for(&platforms.cloudflare, database, workspace)
            .await
            .map_err(errors::database_unavailable)?
    {
        items.push(Bootstrap {
            provider: Provider::Cloudflare,
            resources: vec![config.target().to_owned()],
            selected_by_id: false,
            secret: config.secret_reference(),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = netlify::routes::configured_for(&platforms.netlify, workspace) {
        items.push(Bootstrap {
            provider: Provider::Netlify,
            resources: vec![config.target().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.token_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) =
        render_connector::routes::configured_for(&platforms.render, database, workspace)
            .await
            .map_err(errors::database_unavailable)?
    {
        let target = connected_target(database, Provider::Render, workspace).await?;
        items.push(Bootstrap {
            provider: Provider::Render,
            has_connection: target.is_some(),
            selected_by_id: target.is_some(),
            resources: target.into_iter().collect(),
            secret: config.secret_reference(),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
        });
    }
    if let Some(config) =
        digitalocean_connector::routes::configured_for(&platforms.digitalocean, database, workspace)
            .await
            .map_err(errors::database_unavailable)?
    {
        let target = connected_target(database, Provider::Digitalocean, workspace).await?;
        items.push(Bootstrap {
            provider: Provider::Digitalocean,
            has_connection: target.is_some(),
            selected_by_id: target.is_some(),
            resources: target.into_iter().collect(),
            secret: config.secret_reference(),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
        });
    }
    if let Some(config) = mongodb_atlas_connector::routes::configured_for(
        &platforms.mongodb_atlas,
        database,
        workspace,
    )
    .await
    .map_err(errors::database_unavailable)?
    {
        let target = connected_target(database, Provider::MongodbAtlas, workspace).await?;
        items.push(Bootstrap {
            provider: Provider::MongodbAtlas,
            has_connection: target.is_some(),
            selected_by_id: target.is_some(),
            resources: target.into_iter().collect(),
            secret: config.secret_reference(),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
        });
    }
    if let Some(config) = intune::routes::configured_for(&platforms.intune, workspace) {
        items.push(Bootstrap {
            provider: Provider::Intune,
            resources: vec![config.tenant_id().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.credential_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = jamf_pro::routes::configured_for(&platforms.jamf_pro, workspace) {
        items.push(Bootstrap {
            provider: Provider::JamfPro,
            resources: vec![config.server_host().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.secret_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = kandji::routes::configured_for(&platforms.kandji, workspace) {
        items.push(Bootstrap {
            provider: Provider::Kandji,
            resources: vec![config.api_host().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.token_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = fleet::routes::configured_for(&platforms.fleet, workspace) {
        items.push(Bootstrap {
            provider: Provider::Fleet,
            resources: vec![config.api_host().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.token_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = personio::routes::configured_for(&platforms.personio, workspace) {
        items.push(Bootstrap {
            provider: Provider::Personio,
            resources: vec![config.scope_id().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.secret_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = hibob::routes::configured_for(&platforms.hibob, workspace) {
        items.push(Bootstrap {
            provider: Provider::Hibob,
            resources: vec![config.scope_id().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.secret_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = auth0::routes::configured_for(&platforms.auth0, workspace) {
        items.push(Bootstrap {
            provider: Provider::Auth0,
            resources: vec![config.scope_id().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.secret_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = tailscale::routes::configured_for(&platforms.tailscale, workspace) {
        items.push(Bootstrap {
            provider: Provider::Tailscale,
            resources: vec![config.scope_id().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.secret_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = sentinelone::routes::configured_for(&platforms.sentinelone, workspace) {
        items.push(Bootstrap {
            provider: Provider::Sentinelone,
            resources: vec![config.scope_id().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.secret_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = oci::routes::configured_for(&platforms.oci, workspace) {
        items.push(Bootstrap {
            provider: Provider::Oci,
            resources: vec![config.target().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.token_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = anthropic::routes::configured_for(&platforms.anthropic, workspace) {
        items.push(Bootstrap {
            provider: Provider::Anthropic,
            resources: vec![config.target().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.token_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = openai::routes::configured_for(&platforms.openai, workspace) {
        items.push(Bootstrap {
            provider: Provider::Openai,
            resources: vec![config.target().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.token_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = clerk::routes::configured_for(&platforms.clerk, workspace) {
        items.push(Bootstrap {
            provider: Provider::Clerk,
            resources: vec![config.target().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.token_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = doppler::routes::configured_for(&platforms.doppler, workspace) {
        items.push(Bootstrap {
            provider: Provider::Doppler,
            resources: vec![config.target().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.token_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = hetzner::routes::configured_for(&platforms.hetzner, workspace) {
        items.push(Bootstrap {
            provider: Provider::Hetzner,
            resources: vec![config.target().to_owned()],
            selected_by_id: false,
            // The first project's token stands for the connection, which always has one.
            secret: SecretReference::file(config.token_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = terraform::routes::configured_for(&platforms.terraform, workspace) {
        items.push(Bootstrap {
            provider: Provider::Terraform,
            resources: vec![config.target().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.token_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = kubernetes::routes::configured_for(&platforms.kubernetes, workspace) {
        items.push(Bootstrap {
            provider: Provider::Kubernetes,
            resources: vec![config.target().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.token_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = sentry::routes::configured_for(&platforms.sentry, workspace) {
        items.push(Bootstrap {
            provider: Provider::Sentry,
            resources: vec![config.target().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.token_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = posthog::routes::configured_for(&platforms.posthog, workspace) {
        items.push(Bootstrap {
            provider: Provider::Posthog,
            resources: vec![config.target().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.token_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = notion::routes::configured_for(&platforms.notion, workspace) {
        items.push(Bootstrap {
            provider: Provider::Notion,
            resources: vec![config.target().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.token_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = confluence::routes::configured_for(&platforms.confluence, workspace) {
        items.push(Bootstrap {
            provider: Provider::Confluence,
            resources: vec![config.target().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.token_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = zendesk::routes::configured_for(&platforms.zendesk, workspace) {
        items.push(Bootstrap {
            provider: Provider::Zendesk,
            resources: vec![config.target().to_owned()],
            selected_by_id: false,
            secret: SecretReference::file(config.token_file()),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    items.extend(
        db_connector_bootstraps(
            database,
            workspace,
            &platforms.azure_devops,
            &platforms.bitbucket,
            &platforms.gitlab,
            unconnected,
        )
        .await?,
    );
    if let Some(config) =
        crowdstrike_falcon::routes::configured_for(&platforms.crowdstrike_falcon, workspace)
    {
        items.push(Bootstrap {
            provider: Provider::CrowdstrikeFalcon,
            resources: vec![config.base_url().to_owned()],
            selected_by_id: false,
            secret: config.secret_reference(),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = microsoft_defender_endpoint::routes::configured_for(
        &platforms.microsoft_defender_endpoint,
        workspace,
    ) {
        items.push(Bootstrap {
            provider: Provider::MicrosoftDefenderEndpoint,
            resources: vec![config.tenant_id().to_owned()],
            selected_by_id: false,
            secret: config.secret_reference(),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = datadog::routes::configured_for(&platforms.datadog, workspace) {
        items.push(Bootstrap {
            provider: Provider::Datadog,
            resources: vec![config.site().to_owned()],
            selected_by_id: false,
            secret: config.secret_reference(),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = knowbe4::routes::configured_for(&platforms.knowbe4, workspace) {
        items.push(Bootstrap {
            provider: Provider::Knowbe4,
            resources: vec![config.base_url().to_owned()],
            selected_by_id: false,
            secret: config.secret_reference(),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = onepassword::routes::configured_for(&platforms.onepassword, workspace) {
        items.push(Bootstrap {
            provider: Provider::Onepassword,
            resources: vec![config.account_id().to_owned()],
            selected_by_id: false,
            secret: config.secret_reference(),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) =
        pagerduty_connector::routes::configured_for(&platforms.pagerduty, workspace)
    {
        items.push(Bootstrap {
            provider: Provider::Pagerduty,
            resources: vec![config.target_id()],
            selected_by_id: false,
            secret: config.secret_reference(),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = bamboohr::routes::configured_for(&platforms.bamboohr, workspace) {
        items.push(Bootstrap {
            provider: Provider::Bamboohr,
            resources: vec![config.subdomain().to_owned()],
            selected_by_id: false,
            secret: config.secret_reference(),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    // The token reads one Deel organization, which no setting names: the resource is the target
    // its check names.
    if let Some(config) = deel::routes::configured_for(&platforms.deel, workspace) {
        items.push(Bootstrap {
            provider: Provider::Deel,
            resources: vec![deel::rules::TARGET_ID.to_owned()],
            selected_by_id: false,
            secret: config.secret_reference(),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    // Keep any unconfigured HR provider that `hr_roster::latest` still treats as active (via an
    // eligible `hr_rosters` row or an active `connector_inventory` row) visible and disconnectable
    // on /connectors so operators can disconnect it after removing its server settings.
    let active_hr_rosters: Vec<String> = sqlx::query_scalar(
        "SELECT r.provider
         FROM hr_rosters r
         LEFT JOIN connector_inventory ci
           ON ci.workspace_id = r.workspace_id
          AND ci.provider = r.provider
         WHERE r.workspace_id = $1
           AND r.provider IN ('rippling', 'bamboohr', 'deel', 'personio', 'hibob')
           AND ci.disconnected_at IS NULL
           AND r.connection_generation = COALESCE(ci.connection_generation, 0)
         UNION
         SELECT ci.provider
         FROM connector_inventory ci
         WHERE ci.workspace_id = $1
           AND ci.provider IN ('rippling', 'bamboohr', 'deel', 'personio', 'hibob')
           AND ci.disconnected_at IS NULL
         ORDER BY provider",
    )
    .bind(workspace)
    .fetch_all(&mut *database)
    .await
    .map_err(errors::database_unavailable)?;
    for raw_provider in active_hr_rosters {
        let Some(provider) = Provider::parse(&raw_provider) else {
            continue;
        };
        if items.iter().any(|item| item.provider == provider) {
            continue;
        }
        let (resources, secret) = match provider {
            Provider::Rippling => (
                vec![rippling::rules::TARGET.to_owned()],
                SecretReference::setting("OPEN_COMPLIANCE_RIPPLING_WORKSPACE"),
            ),
            Provider::Bamboohr => {
                let subdomain: Option<String> = sqlx::query_scalar(
                    "SELECT subdomain
                     FROM bamboohr_runs
                     WHERE workspace_id = $1
                     ORDER BY started_at DESC, id DESC
                     LIMIT 1",
                )
                .bind(workspace)
                .fetch_optional(&mut *database)
                .await
                .map_err(errors::database_unavailable)?;
                (
                    vec![subdomain.unwrap_or_else(|| Provider::Bamboohr.as_str().to_owned())],
                    SecretReference::setting("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE"),
                )
            }
            Provider::Deel => (
                vec![deel::rules::TARGET_ID.to_owned()],
                SecretReference::setting("OPEN_COMPLIANCE_DEEL_WORKSPACE"),
            ),
            Provider::Personio => {
                let scope: Option<String> = sqlx::query_scalar(
                    "SELECT scope_id
                     FROM personio_runs
                     WHERE workspace_id = $1
                     ORDER BY started_at DESC, id DESC
                     LIMIT 1",
                )
                .bind(workspace)
                .fetch_optional(&mut *database)
                .await
                .map_err(errors::database_unavailable)?;
                (
                    vec![scope.unwrap_or_else(|| Provider::Personio.as_str().to_owned())],
                    SecretReference::setting("OPEN_COMPLIANCE_PERSONIO_WORKSPACE"),
                )
            }
            Provider::Hibob => {
                let scope: Option<String> = sqlx::query_scalar(
                    "SELECT scope_id
                     FROM hibob_runs
                     WHERE workspace_id = $1
                     ORDER BY started_at DESC, id DESC
                     LIMIT 1",
                )
                .bind(workspace)
                .fetch_optional(&mut *database)
                .await
                .map_err(errors::database_unavailable)?;
                (
                    vec![scope.unwrap_or_else(|| Provider::Hibob.as_str().to_owned())],
                    SecretReference::setting("OPEN_COMPLIANCE_HIBOB_WORKSPACE"),
                )
            }
            _ => continue,
        };
        items.push(Bootstrap {
            provider,
            resources,
            selected_by_id: false,
            secret,
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = jira::routes::configured_for(&platforms.jira, workspace) {
        items.push(Bootstrap {
            provider: Provider::Jira,
            resources: vec![config.cloud_id().to_owned()],
            selected_by_id: false,
            secret: config.secret_reference(),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = linear::routes::configured_for(&platforms.linear, workspace) {
        items.push(Bootstrap {
            provider: Provider::Linear,
            resources: vec![config.organization().to_owned()],
            selected_by_id: false,
            secret: config.secret_reference(),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = snyk::routes::configured_for(&platforms.snyk, workspace) {
        items.push(Bootstrap {
            provider: Provider::Snyk,
            resources: vec![config.scope_id()],
            selected_by_id: false,
            secret: SecretReference::setting("OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE"),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) =
        sophos_central::routes::configured_for(&platforms.sophos_central, workspace)
    {
        items.push(Bootstrap {
            provider: Provider::SophosCentral,
            resources: vec![sophos_central::TARGET_ID.to_owned()],
            selected_by_id: false,
            secret: config.secret_reference(),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = snowflake::routes::configured_for(&platforms.snowflake, workspace) {
        items.push(Bootstrap {
            provider: Provider::Snowflake,
            resources: vec![config.account().to_owned()],
            selected_by_id: false,
            secret: SecretReference::setting("OPEN_COMPLIANCE_SNOWFLAKE_PRIVATE_KEY_FILE"),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = tenable_vm::routes::configured_for(&platforms.tenable_vm, workspace) {
        items.push(Bootstrap {
            provider: Provider::TenableVm,
            resources: vec![config.scope_id()],
            selected_by_id: false,
            secret: SecretReference::setting("OPEN_COMPLIANCE_TENABLE_VM_SECRET_KEY_FILE"),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    if let Some(config) = qualys_vmdr::routes::configured_for(&platforms.qualys_vmdr, workspace) {
        items.push(Bootstrap {
            provider: Provider::QualysVmdr,
            resources: vec![config.scope_id()],
            selected_by_id: false,
            secret: SecretReference::setting("OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE"),
            runtime_changes: false,
            collected: None,
            rotatable: false,
            secret_problem: None,
            has_connection: true,
        });
    }
    Ok(items)
}

fn is_hr_configured(
    provider: Provider,
    workspace: &str,
    rippling: &RipplingConfig,
    platforms: &PlatformConfigs,
) -> bool {
    match provider {
        Provider::Rippling => rippling::routes::configured_for(rippling, workspace).is_some(),
        Provider::Bamboohr => {
            bamboohr::routes::configured_for(&platforms.bamboohr, workspace).is_some()
        }
        Provider::Deel => deel::routes::configured_for(&platforms.deel, workspace).is_some(),
        Provider::Personio => {
            personio::routes::configured_for(&platforms.personio, workspace).is_some()
        }
        Provider::Hibob => hibob::routes::configured_for(&platforms.hibob, workspace).is_some(),
        _ => false,
    }
}

fn github_connection<'a>(state: &'a AppState, workspace: &str) -> Option<&'a Connection> {
    github_routes::connection(state).filter(|connection| connection.workspace() == workspace)
}

/// Setting name shown in the inventory when Azure DevOps uses secretless managed identity.
const AZURE_DEVOPS_MANAGED_IDENTITY_SETTING: &str = "OPEN_COMPLIANCE_AZURE_DEVOPS_MANAGED_IDENTITY";

/// Workspace-stored code-host connections that appear in the connector inventory once a
/// connection row exists for `workspace` (including while disconnected, so the inventory stays in
/// step with both per-provider and inventory disconnects without showing never-connected
/// providers as connected). With `unconnected`, a code host whose settings are saved and that its
/// own screen has not connected yet is listed too, as not connected, so the Connectors list shows
/// the step that screen still asks for; the inventory's own actions keep answering as before.
async fn db_connector_bootstraps(
    database: &mut PgConnection,
    workspace: &str,
    azure_devops: &AzureDevopsConfig,
    bitbucket: &BitbucketConfig,
    gitlab: &GitlabConfig,
    unconnected: bool,
) -> Result<Vec<Bootstrap>, AppError> {
    let mut items = Vec::new();
    if let Some(config) = azure_devops::routes::configured_for(azure_devops, workspace) {
        let secret = match config.secret_file() {
            Some(path) => SecretReference::file(path.display().to_string()),
            None => SecretReference::setting(AZURE_DEVOPS_MANAGED_IDENTITY_SETTING),
        };
        let row = sqlx::query_as::<_, (String, bool)>(
            "SELECT organization, disconnected_at IS NOT NULL FROM azure_devops_connections
             WHERE workspace_id = $1",
        )
        .bind(workspace)
        .fetch_optional(&mut *database)
        .await
        .map_err(errors::database_unavailable)?;
        if let Some((org, disconnected)) = row {
            let mut resources = vec![org];
            if !disconnected {
                let repos: Vec<String> = sqlx::query_scalar(
                    "SELECT project_name || '/' || name FROM azure_devops_repositories
                     WHERE workspace_id = $1 AND decision = 'selected'
                     ORDER BY project_name, name",
                )
                .bind(workspace)
                .fetch_all(&mut *database)
                .await
                .map_err(errors::database_unavailable)?;
                resources.extend(repos);
            }
            items.push(code_host(
                Provider::AzureDevops,
                resources,
                secret,
                !disconnected,
            ));
        } else if unconnected {
            items.push(code_host(Provider::AzureDevops, Vec::new(), secret, false));
        }
    }
    if let Some(config) = bitbucket::routes::configured_for(bitbucket, workspace) {
        let secret = SecretReference::file(config.token_file().display().to_string());
        let row = sqlx::query_as::<_, (String, bool)>(
            "SELECT bb_workspace, disconnected_at IS NOT NULL FROM bitbucket_connections
             WHERE workspace_id = $1",
        )
        .bind(workspace)
        .fetch_optional(&mut *database)
        .await
        .map_err(errors::database_unavailable)?;
        if let Some((bb_workspace, disconnected)) = row {
            let mut resources = vec![bb_workspace];
            if !disconnected {
                let repos: Vec<String> = sqlx::query_scalar(
                    "SELECT full_name FROM bitbucket_repositories
                     WHERE workspace_id = $1 AND decision = 'selected'
                     ORDER BY full_name",
                )
                .bind(workspace)
                .fetch_all(&mut *database)
                .await
                .map_err(errors::database_unavailable)?;
                resources.extend(repos);
            }
            items.push(code_host(
                Provider::Bitbucket,
                resources,
                secret,
                !disconnected,
            ));
        } else if unconnected {
            items.push(code_host(Provider::Bitbucket, Vec::new(), secret, false));
        }
    }
    if let Some(config) = gitlab::routes::configured_for(gitlab, workspace) {
        let secret = SecretReference::file(config.token_file().display().to_string());
        let row = sqlx::query_as::<_, (String, bool)>(
            "SELECT base_url, disconnected_at IS NOT NULL FROM gitlab_connections
             WHERE workspace_id = $1",
        )
        .bind(workspace)
        .fetch_optional(&mut *database)
        .await
        .map_err(errors::database_unavailable)?;
        if let Some((base_url, disconnected)) = row {
            let mut resources = vec![base_url];
            if !disconnected {
                let projects: Vec<String> = sqlx::query_scalar(
                    "SELECT path_with_namespace FROM gitlab_projects
                     WHERE workspace_id = $1 AND decision = 'selected'
                     ORDER BY path_with_namespace",
                )
                .bind(workspace)
                .fetch_all(&mut *database)
                .await
                .map_err(errors::database_unavailable)?;
                resources.extend(projects);
            }
            items.push(code_host(
                Provider::Gitlab,
                resources,
                secret,
                !disconnected,
            ));
        } else if unconnected {
            items.push(code_host(Provider::Gitlab, Vec::new(), secret, false));
        }
    }
    Ok(items)
}

/// A code host's inventory entry: its selection is the repositories its own screen selected.
fn code_host(
    provider: Provider,
    resources: Vec<String>,
    secret: SecretReference,
    has_connection: bool,
) -> Bootstrap {
    Bootstrap {
        provider,
        resources,
        selected_by_id: true,
        secret,
        runtime_changes: false,
        collected: None,
        rotatable: false,
        secret_problem: None,
        has_connection,
    }
}

/// Count the same connections as the inventory without loading run history or credentials.
/// Multi mode rejects server-bound settings at startup, so its request and worker both
/// have an empty set of deployment extensions. Workspace sources are read from the database.
pub(crate) async fn connected_count(state: &AppState, workspace: &str) -> Result<i64, AppError> {
    use connector_inventory::CollectionState;
    use health::HealthState;

    let mut db = state
        .pool
        .acquire()
        .await
        .map_err(errors::database_unavailable)?;
    let selected = github_selection(&mut db, state, workspace).await?;
    let inventory = bootstraps(
        &mut db,
        state,
        &None,
        &None,
        &None,
        &None,
        &None,
        &None,
        &None,
        &PlatformConfigs::default(),
        workspace,
        selected,
        true,
    )
    .await?;
    let mut count = 0;
    for item in inventory {
        let collection = connector_inventory::collection_state(
            &mut db,
            workspace,
            item.provider,
            item.has_connection,
        )
        .await
        .map_err(errors::database_unavailable)?;
        count += i64::from(collection == CollectionState::Connected);
    }

    // As on the Connectors screen, use each non-inventory provider's own read.
    for provider in crate::connector_coverage::providers(crate::test_catalog::SHIPPED) {
        if connector_inventory::example::in_inventory(provider) {
            continue;
        }
        let connected = match provider {
            Provider::EmailDomain => {
                open_compliance_email_domain::email_domain::has_domains(&mut db, workspace).await
            }
            Provider::PeopleJoins => {
                open_compliance_hr::people_joins::store::health_state(&mut db, workspace)
                    .await
                    .map(|state| state != HealthState::NotConfigured)
            }
            _ => health::current(&mut db, workspace, provider)
                .await
                .map(|state| state != HealthState::NotConfigured),
        }
        .map_err(errors::database_unavailable)?;
        count += i64::from(connected);
    }
    Ok(count)
}

fn provider(value: &str) -> Result<Provider, AppError> {
    match value {
        "github" => Ok(Provider::Github),
        "google_workspace" => Ok(Provider::GoogleWorkspace),
        "azure" => Ok(Provider::Azure),
        "aws" => Ok(Provider::Aws),
        "google_cloud" => Ok(Provider::GoogleCloud),
        "entra" => Ok(Provider::Entra),
        "okta" => Ok(Provider::Okta),
        "rippling" => Ok(Provider::Rippling),
        "jumpcloud" => Ok(Provider::Jumpcloud),
        "supabase" => Ok(Provider::Supabase),
        "vercel" => Ok(Provider::Vercel),
        "cloudflare" => Ok(Provider::Cloudflare),
        "netlify" => Ok(Provider::Netlify),
        "render" => Ok(Provider::Render),
        "digitalocean" => Ok(Provider::Digitalocean),
        "mongodb_atlas" => Ok(Provider::MongodbAtlas),
        "intune" => Ok(Provider::Intune),
        "jamf_pro" => Ok(Provider::JamfPro),
        "kandji" => Ok(Provider::Kandji),
        "fleet" => Ok(Provider::Fleet),
        "personio" => Ok(Provider::Personio),
        "hibob" => Ok(Provider::Hibob),
        "auth0" => Ok(Provider::Auth0),
        "tailscale" => Ok(Provider::Tailscale),
        "sentinelone" => Ok(Provider::Sentinelone),
        "oci" => Ok(Provider::Oci),
        "anthropic" => Ok(Provider::Anthropic),
        "openai" => Ok(Provider::Openai),
        "clerk" => Ok(Provider::Clerk),
        "doppler" => Ok(Provider::Doppler),
        "hetzner" => Ok(Provider::Hetzner),
        "terraform" => Ok(Provider::Terraform),
        "kubernetes" => Ok(Provider::Kubernetes),
        "sentry" => Ok(Provider::Sentry),
        "posthog" => Ok(Provider::Posthog),
        "notion" => Ok(Provider::Notion),
        "confluence" => Ok(Provider::Confluence),
        "zendesk" => Ok(Provider::Zendesk),
        "azure_devops" => Ok(Provider::AzureDevops),
        "bitbucket" => Ok(Provider::Bitbucket),
        "gitlab" => Ok(Provider::Gitlab),
        "crowdstrike_falcon" => Ok(Provider::CrowdstrikeFalcon),
        "microsoft_defender_endpoint" => Ok(Provider::MicrosoftDefenderEndpoint),
        "datadog" => Ok(Provider::Datadog),
        "knowbe4" => Ok(Provider::Knowbe4),
        "onepassword" => Ok(Provider::Onepassword),
        "pagerduty" => Ok(Provider::Pagerduty),
        "bamboohr" => Ok(Provider::Bamboohr),
        "deel" => Ok(Provider::Deel),
        "jira" => Ok(Provider::Jira),
        "linear" => Ok(Provider::Linear),
        "snyk" => Ok(Provider::Snyk),
        "sophos_central" => Ok(Provider::SophosCentral),
        "snowflake" => Ok(Provider::Snowflake),
        "tenable_vm" => Ok(Provider::TenableVm),
        "qualys_vmdr" => Ok(Provider::QualysVmdr),
        _ => Err(errors::not_found()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn bootstrap_for(
    database: &mut PgConnection,
    state: &AppState,
    google: &GoogleConfig,
    azure: &AzureConfig,
    aws: &AwsConfig,
    entra: &EntraConfig,
    okta: &OktaConfig,
    rippling: &RipplingConfig,
    jumpcloud: &JumpcloudConfig,
    platforms: &PlatformConfigs,
    workspace: &str,
    provider: Provider,
) -> Result<Bootstrap, AppError> {
    let selected = github_selection(database, state, workspace).await?;
    bootstraps(
        database, state, google, azure, aws, entra, okta, rippling, jumpcloud, platforms,
        workspace, selected, false,
    )
    .await?
    .into_iter()
    .find(|item| item.provider == provider)
    .ok_or_else(errors::not_found)
}

/// The GitHub connection of a provider that accepts runtime changes.
fn changeable<'a>(
    state: &'a AppState,
    bootstrap: &Bootstrap,
    workspace: &str,
) -> Result<&'a Connection, AppError> {
    if !bootstrap.runtime_changes || bootstrap.provider != Provider::Github {
        return Err(unsupported());
    }
    github_connection(state, workspace).ok_or_else(errors::not_found)
}

/// A second guard after an upstream call: the same operator must still be signed in.
async fn same_operator(
    state: &AppState,
    headers: &HeaderMap,
    expected: &Member,
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, AppError> {
    let (tx, member) = access::guard_locking_workspace(state, headers).await?;
    if member.workspace_id != expected.workspace_id || member.member_id != expected.member_id {
        return Err(errors::forbidden(ErrorCode::OperatorRequired));
    }
    Ok(tx)
}

async fn event(connection: &mut PgConnection, member: &Member, kind: &str) -> Result<(), AppError> {
    access::event(
        connection,
        &member.workspace_id,
        &member.member_id,
        kind,
        None,
    )
    .await
    .map_err(errors::database_unavailable)
}

#[utoipa::path(
    get,
    path = "/api/connectors/inventory",
    operation_id = "listConnectorInventory",
    tag = OPENAPI_TAG,
    responses(
        (status = 200, description = "Enabled connectors with their selected resources, secret references, health and run times", body = Inventory),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 404, description = "Unavailable in public demo mode", body = ApiError)
    )
)]
#[allow(clippy::too_many_arguments)]
pub async fn list(
    State(state): State<AppState>,
    google: GoogleConfig,
    azure: AzureConfig,
    aws: AwsConfig,
    entra: EntraConfig,
    okta: OktaConfig,
    rippling: RipplingConfig,
    jumpcloud: JumpcloudConfig,
    platforms: PlatformConfigs,
    headers: HeaderMap,
) -> Result<Json<Inventory>, AppError> {
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    let mut connectors = Vec::new();
    let selected = github_selection(&mut tx, &state, &member.workspace_id).await?;
    for bootstrap in bootstraps(
        &mut tx,
        &state,
        &google,
        &azure,
        &aws,
        &entra,
        &okta,
        &rippling,
        &jumpcloud,
        &platforms,
        &member.workspace_id,
        selected,
        true,
    )
    .await?
    {
        let mut connector = describe(&mut tx, &member.workspace_id, &bootstrap)
            .await
            .map_err(errors::database_unavailable)?;
        // The Azure schedule runs one interval after the latest start while it is on and
        // the connector is connected.
        if bootstrap.provider == Provider::Azure
            && connector.disconnected.is_none()
            && let Some(config) = azure::routes::configured_for(azure.clone(), &member.workspace_id)
        {
            connector.next_run_at = azure::schedule::next_run_at(&mut tx, &config)
                .await
                .map_err(errors::database_unavailable)?;
        }
        entra_next_run(
            &mut tx,
            &mut connector,
            bootstrap.provider,
            &entra,
            &member.workspace_id,
        )
        .await?;
        connectors.push(connector);
    }
    // The approval example holds no credentials: every provider the server leaves unconfigured
    // reads as connected to its synthetic account, with what the example's seed recorded.
    if state.access.approval_example {
        let runs = connector_inventory::example::recorded_runs(
            &mut tx,
            &member.workspace_id,
            &connector_inventory::example::PROVIDERS,
        )
        .await
        .map_err(errors::database_unavailable)?;
        for provider in connector_inventory::example::PROVIDERS {
            if connector_inventory::example::in_inventory(provider)
                && !connectors.iter().any(|known| known.provider() == provider)
            {
                connectors.push(
                    connector_inventory::example::connector(
                        &mut tx,
                        &member.workspace_id,
                        provider,
                        &runs,
                    )
                    .await
                    .map_err(errors::database_unavailable)?,
                );
            }
        }
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(Inventory {
        access: member,
        connectors,
        refused: refused(&state),
    }))
}

#[utoipa::path(
    get,
    path = "/api/connectors/server-setup",
    operation_id = "readConnectorServerSetup",
    tag = OPENAPI_TAG,
    responses(
        (status = 200, description = "The origin redirect addresses are built from, and whether the one-step cloud install set this server up", body = ServerSetup),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 404, description = "Unavailable in public demo mode", body = ApiError)
    )
)]
pub async fn server_setup(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ServerSetup>, AppError> {
    let (tx, member) = access::guard(&state, &headers).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ServerSetup {
        access: member,
        origin: state.access.origin().trim_end_matches('/').to_owned(),
        host_install: open_compliance_core::config::setting(HOST_INSTALL).as_deref()
            == Some("true"),
    }))
}

fn unreadable(error: ReferenceError) -> AppError {
    match error {
        ReferenceError::Refused => errors::invalid_code(ErrorCode::SecretReferenceRefused),
        ReferenceError::Unreadable => errors::unprocessable(ErrorCode::SecretReferenceUnreadable),
    }
}

#[utoipa::path(
    put,
    path = "/api/connectors/inventory/{provider}/scope",
    operation_id = "changeConnectorScope",
    tag = OPENAPI_TAG,
    params(("provider" = String, Path, description = "github, google_workspace, azure, aws, google_cloud, entra, okta, rippling, jumpcloud, supabase, vercel, cloudflare, netlify, render, digitalocean, mongodb_atlas, intune, jamf_pro, kandji, azure_devops, bitbucket, gitlab, crowdstrike_falcon, microsoft_defender_endpoint, datadog, knowbe4, onepassword, pagerduty, bamboohr, deel, jira, linear, snyk, sophos_central, snowflake, tenable_vm, qualys_vmdr, fleet, sentinelone, tailscale, auth0, personio, hibob, anthropic, oci, openai, clerk, doppler, hetzner, terraform, kubernetes, sentry, posthog, notion, confluence or zendesk")),
    request_body = ScopeRequest,
    responses(
        (status = 200, description = "The connector with its new resource selection", body = Change),
        (status = 400, description = "Invalid or empty selection", body = ApiError),
        (status = 401, description = "A current session is required", body = ApiError),
        (status = 403, description = "Operator access or request origin was refused", body = ApiError),
        (status = 404, description = "No such connector in this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected, its scope is set by the deployment, or the scope changed since expectedResources (revision_changed)", body = ApiError)
    )
)]
#[allow(clippy::too_many_arguments)]
pub async fn change_scope(
    State(state): State<AppState>,
    google: GoogleConfig,
    azure: AzureConfig,
    aws: AwsConfig,
    entra: EntraConfig,
    okta: OktaConfig,
    rippling: RipplingConfig,
    jumpcloud: JumpcloudConfig,
    platforms: PlatformConfigs,
    Path(provider_name): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ScopeRequest>, JsonRejection>,
) -> Result<Json<Change>, AppError> {
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    let bootstrap = bootstrap_for(
        &mut tx,
        &state,
        &google,
        &azure,
        &aws,
        &entra,
        &okta,
        &rippling,
        &jumpcloud,
        &platforms,
        &member.workspace_id,
        provider(&provider_name)?,
    )
    .await?;
    changeable(&state, &bootstrap, &member.workspace_id)?;
    // Repositories selected by ID are changed by their decisions, not here.
    if bootstrap.selected_by_id {
        return Err(errors::conflict(
            ErrorCode::ConnectorScopeSetByRepositorySelection,
        ));
    }
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    let mut resources: Vec<String> = Vec::with_capacity(payload.resources.len());
    for resource in payload.resources {
        github::parse_repository(&resource).ok_or_else(errors::invalid)?;
        if !resources
            .iter()
            .any(|known| known.eq_ignore_ascii_case(&resource))
        {
            resources.push(resource);
        }
    }
    if resources.is_empty() {
        return Err(errors::invalid());
    }
    let row = store::lock(
        &mut tx,
        &member.workspace_id,
        bootstrap.provider,
        &bootstrap.resources,
        &member.member_id,
    )
    .await
    .map_err(errors::database_unavailable)?;
    if row.disconnected_at.is_some() {
        return Err(disconnected());
    }
    let (current, _) = bootstrap.effective(Some(&row));
    if payload
        .expected_resources
        .is_some_and(|read| read != current && resources != current)
    {
        return Err(errors::conflict(ErrorCode::RevisionChanged));
    }
    store::set_resources(
        &mut tx,
        &member.workspace_id,
        bootstrap.provider,
        &resources,
        &member.member_id,
    )
    .await
    .map_err(errors::database_input)?;
    event(&mut tx, &member, SCOPE_CHANGED).await?;
    let connector = describe(&mut tx, &member.workspace_id, &bootstrap)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(Change {
        access: member,
        connector,
    }))
}

#[utoipa::path(
    put,
    path = "/api/connectors/inventory/{provider}/secret-reference",
    operation_id = "rotateConnectorSecretReference",
    tag = OPENAPI_TAG,
    params(("provider" = String, Path, description = "github, google_workspace, azure, aws, google_cloud, entra, okta, rippling, jumpcloud, supabase, vercel, cloudflare, netlify, render, digitalocean, mongodb_atlas, intune, jamf_pro, kandji, azure_devops, bitbucket, gitlab, crowdstrike_falcon, microsoft_defender_endpoint, datadog, knowbe4, onepassword, pagerduty, bamboohr, deel, jira, linear, snyk, sophos_central, snowflake, tenable_vm, qualys_vmdr, fleet, sentinelone, tailscale, auth0, personio, hibob, anthropic, oci, openai, clerk, doppler, hetzner, terraform, kubernetes, sentry, posthog, notion, confluence or zendesk")),
    request_body = SecretReferenceRequest,
    responses(
        (status = 200, description = "The new reference passed a dry read and serves the next run; the replaced one is kept until then", body = Validation),
        (status = 400, description = "The reference leaves the secret directory or is not a regular file", body = ApiError),
        (status = 401, description = "A current session is required", body = ApiError),
        (status = 403, description = "Operator access or request origin was refused", body = ApiError),
        (status = 404, description = "No such connector in this workspace", body = ApiError),
        (status = 409, description = "The connector is disconnected, its selection changed during the dry read, no secret directory is configured, or the provider does not rotate here", body = ApiError),
        (status = 422, description = "The reference cannot be read or its credential could not be verified, against the installation when no repository is selected and otherwise against every selected repository", body = ApiError)
    )
)]
#[allow(clippy::too_many_arguments)]
pub async fn rotate_secret_reference(
    State(state): State<AppState>,
    google: GoogleConfig,
    azure: AzureConfig,
    aws: AwsConfig,
    entra: EntraConfig,
    okta: OktaConfig,
    rippling: RipplingConfig,
    jumpcloud: JumpcloudConfig,
    platforms: PlatformConfigs,
    Path(provider_name): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<SecretReferenceRequest>, JsonRejection>,
) -> Result<Json<Validation>, AppError> {
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    let bootstrap = bootstrap_for(
        &mut tx,
        &state,
        &google,
        &azure,
        &aws,
        &entra,
        &okta,
        &rippling,
        &jumpcloud,
        &platforms,
        &member.workspace_id,
        provider(&provider_name)?,
    )
    .await?;
    let connection = changeable(&state, &bootstrap, &member.workspace_id)?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    let directory = connection
        .secret_directory()
        .ok_or_else(|| errors::conflict(ErrorCode::SecretDirectoryNotConfigured))?;
    let row = store::read(&mut tx, &member.workspace_id, bootstrap.provider)
        .await
        .map_err(errors::database_unavailable)?;
    if row
        .as_ref()
        .is_some_and(|row| row.disconnected_at.is_some())
    {
        return Err(disconnected());
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    let (resources, _) = bootstrap.effective(row.as_ref());

    let key = secret_reference::read(directory, &payload.reference)
        .await
        .map_err(unreadable)?;
    let credentials = connection
        .credentials_with_key(&key)
        .map_err(|_| unreadable(ReferenceError::Unreadable))?;
    drop(key);
    let read = github::validate(connection, &credentials, &resources).await;
    if !read.verified() {
        return Err(errors::unprocessable(ErrorCode::SecretReferenceUnverified));
    }

    let mut tx = same_operator(&state, &headers, &member).await?;
    let row = store::lock(
        &mut tx,
        &member.workspace_id,
        bootstrap.provider,
        &bootstrap.resources,
        &member.member_id,
    )
    .await
    .map_err(errors::database_unavailable)?;
    if row.disconnected_at.is_some() {
        return Err(disconnected());
    }
    // The key was validated against the selection read before; a change since then was not.
    let (locked, current) = bootstrap.effective(Some(&row));
    if locked != resources {
        return Err(errors::conflict(ErrorCode::ConnectorScopeChanged));
    }
    let previous = current.reference().to_owned();
    store::rotate(
        &mut tx,
        &member.workspace_id,
        bootstrap.provider,
        &payload.reference,
        &previous,
        &member.member_id,
    )
    .await
    .map_err(errors::database_input)?;
    event(&mut tx, &member, SECRET_ROTATED).await?;
    health::record(
        &mut tx,
        &member.workspace_id,
        bootstrap.provider,
        read.health,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let connector = describe(&mut tx, &member.workspace_id, &bootstrap)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    connection.use_key(ActiveKey {
        credentials: Ok(Arc::new(credentials)),
        reference: Some(payload.reference),
    });
    Ok(Json(Validation {
        access: member,
        connector,
        resources: read.checks,
    }))
}

#[allow(clippy::too_many_arguments)]
async fn set_connected(
    state: AppState,
    google: GoogleConfig,
    azure: AzureConfig,
    aws: AwsConfig,
    entra: EntraConfig,
    okta: OktaConfig,
    rippling: RipplingConfig,
    jumpcloud: JumpcloudConfig,
    platforms: PlatformConfigs,
    provider_name: String,
    headers: HeaderMap,
    connected: bool,
) -> Result<Json<Change>, AppError> {
    let provider = provider(&provider_name)?;
    // Disconnecting Google Workspace also ends its stored access, as the Google Workspace screen
    // does: collection stops first, then Google is asked to revoke the token, then it is deleted.
    let ending = if !connected && provider == Provider::GoogleWorkspace {
        let (mut tx, first) = access::guard_locking_workspace(&state, &headers).await?;
        let bootstrap = bootstrap_for(
            &mut tx,
            &state,
            &google,
            &azure,
            &aws,
            &entra,
            &okta,
            &rippling,
            &jumpcloud,
            &platforms,
            &first.workspace_id,
            provider,
        )
        .await?;
        let started = google_routes::screen::begin_ending(
            &mut tx,
            &first.workspace_id,
            &bootstrap.resources,
            &first.member_id,
        )
        .await
        .map_err(errors::database_unavailable)?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        let config = google.as_ref().map(|Extension(config)| config.as_ref());
        let ending = google_routes::screen::revoke(config, &first.workspace_id, started).await;
        Some((first, ending))
    } else {
        None
    };
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    if let Some((first, _)) = &ending
        && (first.workspace_id != member.workspace_id || first.member_id != member.member_id)
    {
        return Err(errors::not_found());
    }
    let unconfigured_hr =
        matches!(
            provider,
            Provider::Rippling
                | Provider::Bamboohr
                | Provider::Deel
                | Provider::Personio
                | Provider::Hibob
        ) && !is_hr_configured(provider, &member.workspace_id, &rippling, &platforms);
    if connected && unconfigured_hr {
        return Err(errors::not_found());
    }
    let mut bootstrap = bootstrap_for(
        &mut tx,
        &state,
        &google,
        &azure,
        &aws,
        &entra,
        &okta,
        &rippling,
        &jumpcloud,
        &platforms,
        &member.workspace_id,
        provider,
    )
    .await?;
    // Azure DevOps, Bitbucket Cloud and GitLab wipe their stored credentials on disconnect, so
    // reconnecting through inventory alone would leave the connection table disconnected and
    // credential-less. Operators must reconnect on the provider screen.
    if connected
        && matches!(
            bootstrap.provider,
            Provider::AzureDevops | Provider::Bitbucket | Provider::Gitlab
        )
    {
        return Err(unsupported());
    }
    if !connected
        && matches!(
            provider,
            Provider::Render | Provider::Digitalocean | Provider::MongodbAtlas
        )
    {
        match provider {
            Provider::Render => {
                render_connector::disconnect_from_inventory(
                    &mut tx,
                    &member.workspace_id,
                    &member.member_id,
                )
                .await
                .map_err(errors::database_unavailable)?;
            }
            Provider::Digitalocean => {
                digitalocean_connector::disconnect_from_inventory(
                    &mut tx,
                    &member.workspace_id,
                    &member.member_id,
                )
                .await
                .map_err(errors::database_unavailable)?;
            }
            Provider::MongodbAtlas => {
                mongodb_atlas_connector::disconnect_from_inventory(
                    &mut tx,
                    &member.workspace_id,
                    &member.member_id,
                )
                .await
                .map_err(errors::database_unavailable)?;
            }
            _ => unreachable!(),
        }
        bootstrap.has_connection = false;
        bootstrap.selected_by_id = false;
        bootstrap.resources.clear();
    } else if connected
        && matches!(
            provider,
            Provider::Render | Provider::Digitalocean | Provider::MongodbAtlas
        )
    {
        if let Some(existing) = store::read(&mut tx, &member.workspace_id, bootstrap.provider)
            .await
            .map_err(errors::database_unavailable)?
        {
            let lock_resources = if bootstrap.resources.is_empty() {
                existing.resources.clone()
            } else {
                bootstrap.resources.clone()
            };
            let row = store::lock(
                &mut tx,
                &member.workspace_id,
                bootstrap.provider,
                &lock_resources,
                &member.member_id,
            )
            .await
            .map_err(errors::database_unavailable)?;
            if row.disconnected_at.is_some() {
                store::set_connected(
                    &mut tx,
                    &member.workspace_id,
                    bootstrap.provider,
                    true,
                    &member.member_id,
                )
                .await
                .map_err(errors::database_unavailable)?;
                event(&mut tx, &member, RECONNECTED).await?;
            }
        }
    } else {
        if !connected {
            if device_roster::is_provider(bootstrap.provider) {
                device_roster::lock(&mut tx, &member.workspace_id, bootstrap.provider)
                    .await
                    .map_err(errors::database_unavailable)?;
            }
            if hr_roster::is_provider(bootstrap.provider) {
                hr_roster::lock(&mut tx, &member.workspace_id, bootstrap.provider)
                    .await
                    .map_err(errors::database_unavailable)?;
            }
            if training_roster::is_provider(bootstrap.provider) {
                training_roster::lock(&mut tx, &member.workspace_id, bootstrap.provider)
                    .await
                    .map_err(errors::database_unavailable)?;
            }
        }
        if !connected
            && matches!(
                bootstrap.provider,
                Provider::GoogleCloud
                    | Provider::Snyk
                    | Provider::SophosCentral
                    | Provider::Snowflake
                    | Provider::TenableVm
                    | Provider::QualysVmdr
                    | Provider::Sentinelone
                    | Provider::Tailscale
                    | Provider::Auth0
                    | Provider::Oci
                    | Provider::Anthropic
                    | Provider::Openai
                    | Provider::Clerk
                    | Provider::Doppler
                    | Provider::Hetzner
                    | Provider::Terraform
                    | Provider::Kubernetes
                    | Provider::Sentry
                    | Provider::Posthog
                    | Provider::Notion
                    | Provider::Confluence
                    | Provider::Zendesk
            )
        {
            lock_provider(&mut tx, &member.workspace_id, bootstrap.provider)
                .await
                .map_err(errors::database_unavailable)?;
        }
        let row = store::lock(
            &mut tx,
            &member.workspace_id,
            bootstrap.provider,
            &bootstrap.resources,
            &member.member_id,
        )
        .await
        .map_err(errors::database_unavailable)?;
        if let Some((_, ending)) = &ending {
            google_routes::screen::forget(&mut tx, &member.workspace_id, &member.member_id, ending)
                .await
                .map_err(errors::database_unavailable)?;
        } else if !connected && bootstrap.provider == Provider::Jumpcloud {
            jumpcloud_connector::routes::finish_disconnect(
                &mut tx,
                &member.workspace_id,
                &member.member_id,
                row.disconnected_at.is_none(),
            )
            .await
            .map_err(errors::database_unavailable)?;
        } else if !connected && bootstrap.provider == Provider::AzureDevops {
            azure_devops::routes::finish_disconnect(
                &mut tx,
                &member.workspace_id,
                &member.member_id,
                row.disconnected_at.is_none(),
            )
            .await
            .map_err(errors::database_unavailable)?;
            bootstrap.has_connection = false;
        } else if !connected && bootstrap.provider == Provider::Bitbucket {
            bitbucket::routes::finish_disconnect(
                &mut tx,
                &member.workspace_id,
                &member.member_id,
                row.disconnected_at.is_none(),
            )
            .await
            .map_err(errors::database_unavailable)?;
            bootstrap.has_connection = false;
        } else if !connected && bootstrap.provider == Provider::Gitlab {
            gitlab::routes::finish_disconnect(
                &mut tx,
                &member.workspace_id,
                &member.member_id,
                row.disconnected_at.is_none(),
                &platforms.gitlab,
            )
            .await
            .map_err(errors::database_unavailable)?;
            bootstrap.has_connection = false;
        } else {
            if row.disconnected_at.is_none() != connected {
                store::set_connected(
                    &mut tx,
                    &member.workspace_id,
                    bootstrap.provider,
                    connected,
                    &member.member_id,
                )
                .await
                .map_err(errors::database_unavailable)?;
                event(
                    &mut tx,
                    &member,
                    if connected { RECONNECTED } else { DISCONNECTED },
                )
                .await?;
            }
            if !connected && device_roster::is_provider(bootstrap.provider) {
                device_roster::remove(&mut tx, &member.workspace_id, bootstrap.provider)
                    .await
                    .map_err(errors::database_unavailable)?;
            }
        }
    }
    let mut connector = describe(&mut tx, &member.workspace_id, &bootstrap)
        .await
        .map_err(errors::database_unavailable)?;
    if !connected && unconfigured_hr {
        connector.mark_unconfigured();
    }
    entra_next_run(
        &mut tx,
        &mut connector,
        bootstrap.provider,
        &entra,
        &member.workspace_id,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(Change {
        access: member,
        connector,
    }))
}

/// The Microsoft Entra ID schedule runs one interval after the latest start while it is on and
/// the connector is connected.
async fn entra_next_run(
    connection: &mut PgConnection,
    connector: &mut Connector,
    provider: Provider,
    entra: &EntraConfig,
    workspace: &str,
) -> Result<(), AppError> {
    if provider == Provider::Entra
        && connector.disconnected.is_none()
        && let Some(config) = entra::routes::configured_for(entra.clone(), workspace)
    {
        connector.next_run_at = entra::schedule::next_run_at(connection, &config)
            .await
            .map_err(errors::database_unavailable)?;
    }
    Ok(())
}

#[utoipa::path(
    post,
    path = "/api/connectors/inventory/{provider}/disconnect",
    operation_id = "disconnectConnector",
    tag = OPENAPI_TAG,
    params(("provider" = String, Path, description = "github, google_workspace, azure, aws, google_cloud, entra, okta, rippling, jumpcloud, supabase, vercel, cloudflare, netlify, render, digitalocean, mongodb_atlas, intune, jamf_pro, kandji, azure_devops, bitbucket, gitlab, crowdstrike_falcon, microsoft_defender_endpoint, datadog, knowbe4, onepassword, pagerduty, bamboohr, deel, jira, linear, snyk, sophos_central, snowflake, tenable_vm, qualys_vmdr, fleet, sentinelone, tailscale, auth0, personio, hibob, anthropic, oci, openai, clerk, doppler, hetzner, terraform, kubernetes, sentry, posthog, notion, confluence or zendesk")),
    responses(
        (status = 200, description = "Collection stopped; for Google Workspace the stored token is also revoked at Google where Google answers and deleted, and for JumpCloud, Render, DigitalOcean, MongoDB Atlas, Azure DevOps, Bitbucket Cloud and GitLab any stored sealed credential is deleted and the schedule is disabled. Every earlier run, check and receipt stays readable and exportable", body = Change),
        (status = 401, description = "A current session is required", body = ApiError),
        (status = 403, description = "Operator access or request origin was refused", body = ApiError),
        (status = 404, description = "No such connector in this workspace", body = ApiError)
    )
)]
#[allow(clippy::too_many_arguments)]
pub async fn disconnect(
    State(state): State<AppState>,
    google: GoogleConfig,
    azure: AzureConfig,
    aws: AwsConfig,
    entra: EntraConfig,
    okta: OktaConfig,
    rippling: RipplingConfig,
    jumpcloud: JumpcloudConfig,
    platforms: PlatformConfigs,
    Path(provider_name): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Change>, AppError> {
    set_connected(
        state,
        google,
        azure,
        aws,
        entra,
        okta,
        rippling,
        jumpcloud,
        platforms,
        provider_name,
        headers,
        false,
    )
    .await
}

#[utoipa::path(
    post,
    path = "/api/connectors/inventory/{provider}/reconnect",
    operation_id = "reconnectConnector",
    tag = OPENAPI_TAG,
    params(("provider" = String, Path, description = "github, google_workspace, azure, aws, google_cloud, entra, okta, rippling, jumpcloud, supabase, vercel, cloudflare, netlify, render, digitalocean, mongodb_atlas, intune, jamf_pro, kandji, azure_devops, bitbucket, gitlab, crowdstrike_falcon, microsoft_defender_endpoint, datadog, knowbe4, onepassword, pagerduty, bamboohr, deel, jira, linear, snyk, sophos_central, snowflake, tenable_vm, qualys_vmdr, fleet, sentinelone, tailscale, auth0, personio, hibob, anthropic, oci, openai, clerk, doppler, hetzner, terraform, kubernetes, sentry, posthog, notion, confluence or zendesk")),
    responses(
        (status = 200, description = "Collection may start again with the recorded selection and secret reference", body = Change),
        (status = 401, description = "A current session is required", body = ApiError),
        (status = 403, description = "Operator access or request origin was refused", body = ApiError),
        (status = 404, description = "No such connector in this workspace", body = ApiError),
        (status = 409, description = "Azure DevOps, Bitbucket Cloud and GitLab wipe stored credentials on disconnect and must be reconnected on their own provider screen", body = ApiError)
    )
)]
#[allow(clippy::too_many_arguments)]
pub async fn reconnect(
    State(state): State<AppState>,
    google: GoogleConfig,
    azure: AzureConfig,
    aws: AwsConfig,
    entra: EntraConfig,
    okta: OktaConfig,
    rippling: RipplingConfig,
    jumpcloud: JumpcloudConfig,
    platforms: PlatformConfigs,
    Path(provider_name): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Change>, AppError> {
    set_connected(
        state,
        google,
        azure,
        aws,
        entra,
        okta,
        rippling,
        jumpcloud,
        platforms,
        provider_name,
        headers,
        true,
    )
    .await
}
