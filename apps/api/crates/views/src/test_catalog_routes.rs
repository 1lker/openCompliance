use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{
        FromRequestParts, Path, Query, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::{HeaderMap, request::Parts},
};
use sqlx::{Postgres, Transaction};

use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    auth0, aws_connector, azure, azure_devops, bamboohr, bitbucket, cloudflare,
    connector_contract::{
        Provider,
        health::{self, HealthState},
    },
    connector_inventory::{self, CollectionState},
    control_register::starter_controls::library,
    crowdstrike_falcon, datadog, deel, digitalocean_connector, errors, fleet,
    github_inventory as github, gitlab, google_cloud, hibob, intune, jamf_pro, jira,
    jumpcloud_connector, kandji, knowbe4, linear, microsoft_defender_endpoint,
    mongodb_atlas_connector, netlify, okta_connector, onepassword,
    page_cursor::{AfterQuery, after_cursor},
    pagerduty_connector, people, personio, qualys_vmdr, render_connector, rippling, sentinelone,
    snowflake, snyk, sophos_central, supabase, tailscale, tenable_vm,
    test_catalog::{SHIPPED, direct},
    test_catalog_view::{
        self as view, Catalog, CatalogOutcomes, DetailError, RuleDetail, Sources, Viewer,
    },
    test_owners, vercel,
};
use crate::{
    anthropic, clerk, confluence, doppler, hetzner, kubernetes, notion, oci, openai, posthog,
    sentry, terraform, zendesk,
};

/// The OpenAPI tag the published contract groups these routes under.
const OPENAPI_TAG: &str = "test_catalog::routes";

fn viewer(member: &Member) -> Viewer<'_> {
    Viewer {
        workspace: &member.workspace_id,
        reviewer: member.reviewer_scope(),
    }
}

pub(crate) type GoogleCloudConfig = Option<Extension<Arc<google_cloud::Config>>>;
pub(crate) type AzureConfig = Option<Extension<Arc<azure::Config>>>;
pub(crate) type AwsConfig = Option<Extension<Arc<aws_connector::Config>>>;
pub(crate) type EntraConfig = Option<Extension<Arc<crate::entra::Config>>>;
pub(crate) type OktaConfig = Option<Extension<Arc<okta_connector::Config>>>;
pub(crate) type RipplingConfig = Option<Extension<Arc<rippling::Config>>>;
pub(crate) type JumpcloudConfig = Option<Extension<Arc<jumpcloud_connector::Config>>>;
pub(crate) type SupabaseConfig = Option<Extension<Arc<supabase::Config>>>;
pub(crate) type VercelConfig = Option<Extension<Arc<vercel::Config>>>;
pub(crate) type CloudflareConfig = Option<Extension<Arc<cloudflare::Connector>>>;
pub(crate) type NetlifyConfig = Option<Extension<Arc<netlify::Config>>>;
pub(crate) type RenderConfig = Option<Extension<Arc<render_connector::Config>>>;
pub(crate) type DigitaloceanConfig = Option<Extension<Arc<digitalocean_connector::Config>>>;
pub(crate) type MongodbAtlasConfig = Option<Extension<Arc<mongodb_atlas_connector::Config>>>;
pub(crate) type IntuneConfig = Option<Extension<Arc<intune::Config>>>;
pub(crate) type JamfProConfig = Option<Extension<Arc<jamf_pro::Config>>>;
pub(crate) type KandjiConfig = Option<Extension<Arc<kandji::Config>>>;
pub(crate) type FleetConfig = Option<Extension<Arc<fleet::Config>>>;
pub(crate) type PersonioConfig = Option<Extension<Arc<personio::Config>>>;
pub(crate) type HibobConfig = Option<Extension<Arc<hibob::Config>>>;
pub(crate) type Auth0Config = Option<Extension<Arc<auth0::Config>>>;
pub(crate) type TailscaleConfig = Option<Extension<Arc<tailscale::Config>>>;
pub(crate) type SentineloneConfig = Option<Extension<Arc<sentinelone::Config>>>;
pub(crate) type OciConfig = Option<Extension<Arc<oci::Config>>>;
pub(crate) type AnthropicConfig = Option<Extension<Arc<anthropic::Config>>>;
pub(crate) type OpenaiConfig = Option<Extension<Arc<openai::Config>>>;
pub(crate) type ClerkConfig = Option<Extension<Arc<clerk::Config>>>;
pub(crate) type DopplerConfig = Option<Extension<Arc<doppler::Config>>>;
pub(crate) type HetznerConfig = Option<Extension<Arc<hetzner::Config>>>;
pub(crate) type TerraformConfig = Option<Extension<Arc<terraform::Config>>>;
pub(crate) type KubernetesConfig = Option<Extension<Arc<kubernetes::Config>>>;
pub(crate) type SentryConfig = Option<Extension<Arc<sentry::Config>>>;
pub(crate) type PosthogConfig = Option<Extension<Arc<posthog::Config>>>;
pub(crate) type NotionConfig = Option<Extension<Arc<notion::Config>>>;
pub(crate) type ConfluenceConfig = Option<Extension<Arc<confluence::Config>>>;
pub(crate) type ZendeskConfig = Option<Extension<Arc<zendesk::Config>>>;
pub(crate) type AzureDevopsConfig = Option<Extension<Arc<azure_devops::Config>>>;
pub(crate) type BitbucketConfig = Option<Extension<Arc<bitbucket::Config>>>;
pub(crate) type GitlabConfig = Option<Extension<Arc<gitlab::Config>>>;
pub(crate) type CrowdstrikeFalconConfig = Option<Extension<Arc<crowdstrike_falcon::Config>>>;
pub(crate) type MicrosoftDefenderEndpointConfig =
    Option<Extension<Arc<microsoft_defender_endpoint::Config>>>;
pub(crate) type DatadogConfig = Option<Extension<Arc<datadog::Config>>>;
pub(crate) type Knowbe4Config = Option<Extension<Arc<knowbe4::Config>>>;
pub(crate) type OnepasswordConfig = Option<Extension<Arc<onepassword::Config>>>;
pub(crate) type PagerdutyConfig = Option<Extension<Arc<pagerduty_connector::Config>>>;
pub(crate) type BamboohrConfig = Option<Extension<Arc<bamboohr::Config>>>;
pub(crate) type DeelConfig = Option<Extension<Arc<deel::Config>>>;
pub(crate) type JiraConfig = Option<Extension<Arc<jira::Config>>>;
pub(crate) type LinearConfig = Option<Extension<Arc<linear::Config>>>;
pub(crate) type SnykConfig = Option<Extension<Arc<snyk::Config>>>;
pub(crate) type SophosCentralConfig = Option<Extension<Arc<sophos_central::Config>>>;
pub(crate) type SnowflakeConfig = Option<Extension<Arc<snowflake::Config>>>;
pub(crate) type TenableVmConfig = Option<Extension<Arc<tenable_vm::Config>>>;
pub(crate) type QualysVmdrConfig = Option<Extension<Arc<qualys_vmdr::Config>>>;

/// Deployment configurations of the platform, device, and code-host connectors bundled into one
/// extractor so handlers stay within Axum's extractor limit.
#[derive(Clone, Default)]
pub struct PlatformConfigs {
    pub aws: AwsConfig,
    pub azure: AzureConfig,
    pub entra: EntraConfig,
    pub okta: OktaConfig,
    google_workspace: Option<Arc<crate::google_routes::Config>>,
    pub google_cloud: GoogleCloudConfig,
    pub supabase: SupabaseConfig,
    pub vercel: VercelConfig,
    pub cloudflare: CloudflareConfig,
    pub netlify: NetlifyConfig,
    pub render: RenderConfig,
    pub digitalocean: DigitaloceanConfig,
    pub mongodb_atlas: MongodbAtlasConfig,
    pub intune: IntuneConfig,
    pub jamf_pro: JamfProConfig,
    pub kandji: KandjiConfig,
    pub fleet: FleetConfig,
    pub personio: PersonioConfig,
    pub hibob: HibobConfig,
    pub auth0: Auth0Config,
    pub tailscale: TailscaleConfig,
    pub sentinelone: SentineloneConfig,
    pub oci: OciConfig,
    pub anthropic: AnthropicConfig,
    pub openai: OpenaiConfig,
    pub clerk: ClerkConfig,
    pub doppler: DopplerConfig,
    pub hetzner: HetznerConfig,
    pub terraform: TerraformConfig,
    pub kubernetes: KubernetesConfig,
    pub sentry: SentryConfig,
    pub posthog: PosthogConfig,
    pub notion: NotionConfig,
    pub confluence: ConfluenceConfig,
    pub zendesk: ZendeskConfig,
    pub azure_devops: AzureDevopsConfig,
    pub bitbucket: BitbucketConfig,
    pub gitlab: GitlabConfig,
    pub crowdstrike_falcon: CrowdstrikeFalconConfig,
    pub microsoft_defender_endpoint: MicrosoftDefenderEndpointConfig,
    pub datadog: DatadogConfig,
    pub knowbe4: Knowbe4Config,
    pub onepassword: OnepasswordConfig,
    pub pagerduty: PagerdutyConfig,
    pub bamboohr: BamboohrConfig,
    pub deel: DeelConfig,
    pub jira: JiraConfig,
    pub linear: LinearConfig,
    pub rippling: RipplingConfig,
    pub snyk: SnykConfig,
    pub sophos_central: SophosCentralConfig,
    pub snowflake: SnowflakeConfig,
    pub tenable_vm: TenableVmConfig,
    pub qualys_vmdr: QualysVmdrConfig,
}

impl<S: Send + Sync> FromRequestParts<S> for PlatformConfigs {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self {
            okta: parts
                .extensions
                .get::<Arc<crate::okta_connector::Config>>()
                .cloned()
                .map(Extension),
            azure: parts
                .extensions
                .get::<Arc<crate::azure::Config>>()
                .cloned()
                .map(Extension),
            entra: parts
                .extensions
                .get::<Arc<crate::entra::Config>>()
                .cloned()
                .map(Extension),
            aws: parts
                .extensions
                .get::<Arc<aws_connector::Config>>()
                .cloned()
                .map(Extension),
            google_workspace: parts
                .extensions
                .get::<Arc<crate::google_routes::Config>>()
                .cloned(),
            google_cloud: parts
                .extensions
                .get::<Arc<google_cloud::Config>>()
                .cloned()
                .map(Extension),
            supabase: parts
                .extensions
                .get::<Arc<supabase::Config>>()
                .cloned()
                .map(Extension),
            vercel: parts
                .extensions
                .get::<Arc<vercel::Config>>()
                .cloned()
                .map(Extension),
            cloudflare: parts
                .extensions
                .get::<Arc<cloudflare::Connector>>()
                .cloned()
                .map(Extension),
            netlify: parts
                .extensions
                .get::<Arc<netlify::Config>>()
                .cloned()
                .map(Extension),
            render: parts
                .extensions
                .get::<Arc<render_connector::Config>>()
                .cloned()
                .map(Extension),
            digitalocean: parts
                .extensions
                .get::<Arc<digitalocean_connector::Config>>()
                .cloned()
                .map(Extension),
            mongodb_atlas: parts
                .extensions
                .get::<Arc<mongodb_atlas_connector::Config>>()
                .cloned()
                .map(Extension),
            intune: parts
                .extensions
                .get::<Arc<intune::Config>>()
                .cloned()
                .map(Extension),
            jamf_pro: parts
                .extensions
                .get::<Arc<jamf_pro::Config>>()
                .cloned()
                .map(Extension),
            kandji: parts
                .extensions
                .get::<Arc<kandji::Config>>()
                .cloned()
                .map(Extension),
            fleet: parts
                .extensions
                .get::<Arc<fleet::Config>>()
                .cloned()
                .map(Extension),
            personio: parts
                .extensions
                .get::<Arc<personio::Config>>()
                .cloned()
                .map(Extension),
            hibob: parts
                .extensions
                .get::<Arc<hibob::Config>>()
                .cloned()
                .map(Extension),
            auth0: parts
                .extensions
                .get::<Arc<auth0::Config>>()
                .cloned()
                .map(Extension),
            tailscale: parts
                .extensions
                .get::<Arc<tailscale::Config>>()
                .cloned()
                .map(Extension),
            sentinelone: parts
                .extensions
                .get::<Arc<sentinelone::Config>>()
                .cloned()
                .map(Extension),
            oci: parts
                .extensions
                .get::<Arc<oci::Config>>()
                .cloned()
                .map(Extension),
            anthropic: parts
                .extensions
                .get::<Arc<anthropic::Config>>()
                .cloned()
                .map(Extension),
            openai: parts
                .extensions
                .get::<Arc<openai::Config>>()
                .cloned()
                .map(Extension),
            clerk: parts
                .extensions
                .get::<Arc<clerk::Config>>()
                .cloned()
                .map(Extension),
            doppler: parts
                .extensions
                .get::<Arc<doppler::Config>>()
                .cloned()
                .map(Extension),
            hetzner: parts
                .extensions
                .get::<Arc<hetzner::Config>>()
                .cloned()
                .map(Extension),
            terraform: parts
                .extensions
                .get::<Arc<terraform::Config>>()
                .cloned()
                .map(Extension),
            kubernetes: parts
                .extensions
                .get::<Arc<kubernetes::Config>>()
                .cloned()
                .map(Extension),
            sentry: parts
                .extensions
                .get::<Arc<sentry::Config>>()
                .cloned()
                .map(Extension),
            posthog: parts
                .extensions
                .get::<Arc<posthog::Config>>()
                .cloned()
                .map(Extension),
            notion: parts
                .extensions
                .get::<Arc<notion::Config>>()
                .cloned()
                .map(Extension),
            confluence: parts
                .extensions
                .get::<Arc<confluence::Config>>()
                .cloned()
                .map(Extension),
            zendesk: parts
                .extensions
                .get::<Arc<zendesk::Config>>()
                .cloned()
                .map(Extension),
            azure_devops: parts
                .extensions
                .get::<Arc<azure_devops::Config>>()
                .cloned()
                .map(Extension),
            bitbucket: parts
                .extensions
                .get::<Arc<bitbucket::Config>>()
                .cloned()
                .map(Extension),
            gitlab: parts
                .extensions
                .get::<Arc<gitlab::Config>>()
                .cloned()
                .map(Extension),
            crowdstrike_falcon: parts
                .extensions
                .get::<Arc<crowdstrike_falcon::Config>>()
                .cloned()
                .map(Extension),
            microsoft_defender_endpoint: parts
                .extensions
                .get::<Arc<microsoft_defender_endpoint::Config>>()
                .cloned()
                .map(Extension),
            datadog: parts
                .extensions
                .get::<Arc<datadog::Config>>()
                .cloned()
                .map(Extension),
            knowbe4: parts
                .extensions
                .get::<Arc<knowbe4::Config>>()
                .cloned()
                .map(Extension),
            onepassword: parts
                .extensions
                .get::<Arc<onepassword::Config>>()
                .cloned()
                .map(Extension),
            pagerduty: parts
                .extensions
                .get::<Arc<pagerduty_connector::Config>>()
                .cloned()
                .map(Extension),
            bamboohr: parts
                .extensions
                .get::<Arc<bamboohr::Config>>()
                .cloned()
                .map(Extension),
            deel: parts
                .extensions
                .get::<Arc<deel::Config>>()
                .cloned()
                .map(Extension),
            jira: parts
                .extensions
                .get::<Arc<jira::Config>>()
                .cloned()
                .map(Extension),
            linear: parts
                .extensions
                .get::<Arc<linear::Config>>()
                .cloned()
                .map(Extension),
            rippling: parts
                .extensions
                .get::<Arc<rippling::Config>>()
                .cloned()
                .map(Extension),
            snyk: parts
                .extensions
                .get::<Arc<snyk::Config>>()
                .cloned()
                .map(Extension),
            sophos_central: parts
                .extensions
                .get::<Arc<sophos_central::Config>>()
                .cloned()
                .map(Extension),
            snowflake: parts
                .extensions
                .get::<Arc<snowflake::Config>>()
                .cloned()
                .map(Extension),
            tenable_vm: parts
                .extensions
                .get::<Arc<tenable_vm::Config>>()
                .cloned()
                .map(Extension),
            qualys_vmdr: parts
                .extensions
                .get::<Arc<qualys_vmdr::Config>>()
                .cloned()
                .map(Extension),
        })
    }
}

async fn inventory_connector_health_and_schedule(
    tx: &mut Transaction<'static, Postgres>,
    workspace: &str,
    provider: Provider,
    configured: bool,
    schedule_table: &str,
) -> Result<(HealthState, Option<i32>), AppError> {
    let state = if configured {
        match connector_inventory::collection_state(tx, workspace, provider, true)
            .await
            .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => match health::current(tx, workspace, provider)
                .await
                .map_err(errors::database_unavailable)?
            {
                HealthState::NotConfigured => HealthState::Configured,
                recorded => recorded,
            },
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        }
    } else {
        HealthState::NotConfigured
    };
    let interval = if state != HealthState::NotConfigured {
        sqlx::query_scalar::<_, i32>(sqlx::AssertSqlSafe(format!(
            "SELECT interval_hours FROM {schedule_table} WHERE workspace_id = $1 AND enabled"
        )))
        .bind(workspace)
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        None
    };
    Ok((state, interval))
}

/// Each source's connection health for the workspace, as the connector inventory gates it. A
/// source the deployment does not configure, one an operator disconnected, or GitHub with its
/// configured repository left out of the selection reads as not configured: its rules are
/// disabled and no view calls it connected. A source that collects reads its recorded health;
/// GitHub, Google Cloud, Azure, AWS, Microsoft Entra ID and Okta, configured by the deployment,
/// read as configured until a run or validation records one.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn sources(
    state: &AppState,
    google_cloud: &GoogleCloudConfig,
    azure: AzureConfig,
    aws: &AwsConfig,
    entra: EntraConfig,
    okta: &OktaConfig,
    rippling: &RipplingConfig,
    jumpcloud: &JumpcloudConfig,
    platforms: &PlatformConfigs,
    tx: &mut Transaction<'static, Postgres>,
    workspace: &str,
) -> Result<Sources, AppError> {
    let github_connection = crate::github_routes::connection(state)
        .filter(|connection| connection.workspace() == workspace);
    let github_installation = github_connection.map(|connection| connection.installation_id());
    let github = match github_connection {
        Some(connection)
            if github::collecting(tx, connection)
                .await
                .map_err(errors::database_unavailable)? =>
        {
            match health::current(tx, workspace, Provider::Github)
                .await
                .map_err(errors::database_unavailable)?
            {
                HealthState::NotConfigured => HealthState::Configured,
                recorded => recorded,
            }
        }
        _ => HealthState::NotConfigured,
    };
    let recorded = health::current(tx, workspace, Provider::GoogleWorkspace)
        .await
        .map_err(errors::database_unavailable)?;
    let google = match connector_inventory::collection_state(
        tx,
        workspace,
        Provider::GoogleWorkspace,
        recorded != HealthState::NotConfigured,
    )
    .await
    .map_err(errors::database_unavailable)?
    {
        CollectionState::Connected => recorded,
        CollectionState::NotConfigured | CollectionState::Disconnected => {
            HealthState::NotConfigured
        }
    };
    let google_workspace_interval_hours = if google != HealthState::NotConfigured
        && platforms
            .google_workspace
            .as_ref()
            .is_some_and(|config| config.workspace() == workspace && config.unattended_available())
    {
        sqlx::query_scalar::<_, i32>(
            "SELECT interval_hours FROM google_workspace_schedules
             JOIN google_workspace_grants USING (workspace_id)
             WHERE workspace_id = $1 AND enabled",
        )
        .bind(workspace)
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        None
    };
    let slack = health::current(tx, workspace, Provider::Slack)
        .await
        .map_err(errors::database_unavailable)?;
    let github_interval_hours = sqlx::query_scalar::<_, i32>(
        "SELECT interval_hours FROM github_check_schedules WHERE workspace_id = $1 AND enabled",
    )
    .bind(workspace)
    .fetch_optional(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;
    let (cloud, google_cloud_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::GoogleCloud,
        google_cloud
            .as_ref()
            .is_some_and(|Extension(config)| config.workspace == workspace),
        "google_cloud_schedules",
    )
    .await?;
    let email_domain = health::current(tx, workspace, Provider::EmailDomain)
        .await
        .map_err(errors::database_unavailable)?;
    let email_domain_interval_hours = sqlx::query_scalar::<_, i32>(
        "SELECT interval_hours FROM email_domain_schedules
         WHERE workspace_id = $1 AND interval_hours IS NOT NULL",
    )
    .bind(workspace)
    .fetch_optional(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;
    let azure = azure::routes::configured_for(azure, workspace);
    let azure_health = match azure {
        Some(_) => {
            match connector_inventory::collection_state(tx, workspace, Provider::Azure, true)
                .await
                .map_err(errors::database_unavailable)?
            {
                CollectionState::Connected => {
                    match health::current(tx, workspace, Provider::Azure)
                        .await
                        .map_err(errors::database_unavailable)?
                    {
                        HealthState::NotConfigured => HealthState::Configured,
                        recorded => recorded,
                    }
                }
                CollectionState::NotConfigured | CollectionState::Disconnected => {
                    HealthState::NotConfigured
                }
            }
        }
        None => HealthState::NotConfigured,
    };
    let azure_interval_hours = if azure.is_some() && azure_health != HealthState::NotConfigured {
        sqlx::query_scalar::<_, i32>(
            "SELECT interval_hours FROM azure_check_schedules WHERE workspace_id = $1 AND enabled",
        )
        .bind(workspace)
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        None
    };
    // AWS reads as configured where the deployment configures an account for this workspace and
    // an operator has not disconnected it, until a run or verification records health.
    let aws_configured = aws
        .as_ref()
        .is_some_and(|Extension(config)| config.workspace() == workspace);
    let aws_config = aws;
    let aws =
        match connector_inventory::collection_state(tx, workspace, Provider::Aws, aws_configured)
            .await
            .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => match health::current(tx, workspace, Provider::Aws)
                .await
                .map_err(errors::database_unavailable)?
            {
                HealthState::NotConfigured => HealthState::Configured,
                recorded => recorded,
            },
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        };
    let aws_accounts = match aws_config.as_ref() {
        Some(Extension(config)) if aws != HealthState::NotConfigured => {
            aws_connector::accounts::connected(tx, config)
                .await
                .map_err(errors::database_unavailable)?
        }
        _ => Vec::new(),
    };
    let aws_interval_hours = if aws != HealthState::NotConfigured {
        sqlx::query_scalar::<_, i32>(
            "SELECT interval_hours FROM aws_check_schedules WHERE workspace_id = $1 AND enabled",
        )
        .bind(workspace)
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        None
    };
    // Microsoft Entra ID is configured by the deployment for one workspace; before its first
    // run it reads as configured.
    let entra_configured = crate::entra::routes::configured_for(entra, workspace).is_some();
    let entra = if entra_configured {
        match connector_inventory::collection_state(tx, workspace, Provider::Entra, true)
            .await
            .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => match health::current(tx, workspace, Provider::Entra)
                .await
                .map_err(errors::database_unavailable)?
            {
                HealthState::NotConfigured => HealthState::Configured,
                recorded => recorded,
            },
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        }
    } else {
        HealthState::NotConfigured
    };
    let entra_interval_hours = if entra != HealthState::NotConfigured {
        sqlx::query_scalar::<_, i32>(
            "SELECT interval_hours FROM entra_check_schedules WHERE workspace_id = $1 AND enabled",
        )
        .bind(workspace)
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        None
    };
    // Okta is configured by the deployment for one workspace; before its first run it reads as
    // configured.
    let okta_configured = okta_connector::routes::configured_for(okta, workspace).is_some();
    let okta = if okta_configured {
        match connector_inventory::collection_state(tx, workspace, Provider::Okta, true)
            .await
            .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => match health::current(tx, workspace, Provider::Okta)
                .await
                .map_err(errors::database_unavailable)?
            {
                HealthState::NotConfigured => HealthState::Configured,
                recorded => recorded,
            },
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        }
    } else {
        HealthState::NotConfigured
    };
    let okta_interval_hours = if okta != HealthState::NotConfigured {
        sqlx::query_scalar::<_, i32>(
            "SELECT interval_hours FROM okta_check_schedules WHERE workspace_id = $1 AND enabled",
        )
        .bind(workspace)
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        None
    };
    // Rippling is configured by the deployment for one workspace; before its first run it reads
    // as configured.
    let rippling = if rippling::routes::configured_for(rippling, workspace).is_some() {
        match connector_inventory::collection_state(tx, workspace, Provider::Rippling, true)
            .await
            .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => match health::current(tx, workspace, Provider::Rippling)
                .await
                .map_err(errors::database_unavailable)?
            {
                HealthState::NotConfigured => HealthState::Configured,
                recorded => recorded,
            },
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        }
    } else {
        HealthState::NotConfigured
    };
    let rippling_interval_hours = if rippling != HealthState::NotConfigured {
        sqlx::query_scalar::<_, i32>(
            "SELECT interval_hours FROM rippling_check_schedules
             WHERE workspace_id = $1 AND enabled",
        )
        .bind(workspace)
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        None
    };
    let jumpcloud_configured =
        jumpcloud_connector::routes::configured_for(jumpcloud, tx, workspace)
            .await
            .map_err(errors::database_unavailable)?
            .is_some();
    let jumpcloud_connected = jumpcloud_configured
        && connector_inventory::collection_state(tx, workspace, Provider::Jumpcloud, true)
            .await
            .map_err(errors::database_unavailable)?
            == CollectionState::Connected
        && jumpcloud_connector::store::connected_org(tx, workspace)
            .await
            .map_err(errors::database_unavailable)?
            .is_some();
    let jumpcloud = if jumpcloud_connected {
        match health::current(tx, workspace, Provider::Jumpcloud)
            .await
            .map_err(errors::database_unavailable)?
        {
            HealthState::NotConfigured => HealthState::Configured,
            recorded => recorded,
        }
    } else {
        HealthState::NotConfigured
    };
    let jumpcloud_interval_hours = if jumpcloud != HealthState::NotConfigured {
        jumpcloud_connector::store::scheduled_interval_hours(tx, workspace)
            .await
            .map_err(errors::database_unavailable)?
    } else {
        None
    };
    let (supabase, supabase_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Supabase,
        supabase::routes::configured_for(&platforms.supabase, workspace).is_some(),
        "supabase_check_schedules",
    )
    .await?;
    let (vercel, vercel_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Vercel,
        vercel::routes::configured_for(&platforms.vercel, workspace).is_some(),
        "vercel_check_schedules",
    )
    .await?;
    let cloudflare_configured =
        cloudflare::routes::configured_for(&platforms.cloudflare, tx, workspace)
            .await
            .map_err(errors::database_unavailable)?
            .is_some();
    let (cloudflare, cloudflare_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Cloudflare,
        cloudflare_configured,
        "cloudflare_check_schedules",
    )
    .await?;
    let (netlify, netlify_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Netlify,
        netlify::routes::configured_for(&platforms.netlify, workspace).is_some(),
        "netlify_check_schedules",
    )
    .await?;
    // Render: set up for this workspace, by the deployment or by its own saved key, and connected
    // with a sealed token.
    let render_configured =
        render_connector::routes::configured_for(&platforms.render, tx, workspace)
            .await
            .map_err(errors::database_unavailable)?
            .is_some();
    let render_connected: bool = if render_configured {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM render_connections WHERE workspace_id = $1)",
        )
        .bind(workspace)
        .fetch_one(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        false
    };
    let (render, render_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Render,
        render_connected,
        "render_check_schedules",
    )
    .await?;
    // DigitalOcean: set up for this workspace, by the deployment or by its own saved token, and
    // connected with a sealed token.
    let digitalocean_configured =
        digitalocean_connector::routes::configured_for(&platforms.digitalocean, tx, workspace)
            .await
            .map_err(errors::database_unavailable)?
            .is_some();
    let digitalocean_connected: bool = if digitalocean_configured {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM digitalocean_connections WHERE workspace_id = $1)",
        )
        .bind(workspace)
        .fetch_one(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        false
    };
    let (digitalocean, digitalocean_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Digitalocean,
        digitalocean_connected,
        "digitalocean_check_schedules",
    )
    .await?;
    // MongoDB Atlas: set up for this workspace, by the deployment or by its own saved secret, and
    // connected with a sealed client secret.
    let mongodb_atlas_configured =
        mongodb_atlas_connector::routes::configured_for(&platforms.mongodb_atlas, tx, workspace)
            .await
            .map_err(errors::database_unavailable)?
            .is_some();
    let mongodb_atlas_connected: bool = if mongodb_atlas_configured {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM mongodb_atlas_connections WHERE workspace_id = $1)",
        )
        .bind(workspace)
        .fetch_one(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        false
    };
    let (mongodb_atlas, mongodb_atlas_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::MongodbAtlas,
        mongodb_atlas_connected,
        "mongodb_atlas_check_schedules",
    )
    .await?;
    let (intune, intune_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Intune,
        intune::routes::configured_for(&platforms.intune, workspace).is_some(),
        "intune_check_schedules",
    )
    .await?;
    let (jamf_pro, jamf_pro_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::JamfPro,
        jamf_pro::routes::configured_for(&platforms.jamf_pro, workspace).is_some(),
        "jamf_pro_check_schedules",
    )
    .await?;
    let (kandji, kandji_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Kandji,
        kandji::routes::configured_for(&platforms.kandji, workspace).is_some(),
        "kandji_check_schedules",
    )
    .await?;
    let (fleet, fleet_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Fleet,
        fleet::routes::configured_for(&platforms.fleet, workspace).is_some(),
        "fleet_check_schedules",
    )
    .await?;
    let (personio, personio_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Personio,
        personio::routes::configured_for(&platforms.personio, workspace).is_some(),
        "personio_check_schedules",
    )
    .await?;
    let (hibob, hibob_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Hibob,
        hibob::routes::configured_for(&platforms.hibob, workspace).is_some(),
        "hibob_check_schedules",
    )
    .await?;
    let (auth0, auth0_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Auth0,
        auth0::routes::configured_for(&platforms.auth0, workspace).is_some(),
        "auth0_check_schedules",
    )
    .await?;
    let (tailscale, tailscale_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Tailscale,
        tailscale::routes::configured_for(&platforms.tailscale, workspace).is_some(),
        "tailscale_check_schedules",
    )
    .await?;
    let (sentinelone, sentinelone_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Sentinelone,
        sentinelone::routes::configured_for(&platforms.sentinelone, workspace).is_some(),
        "sentinelone_check_schedules",
    )
    .await?;
    let (oci, oci_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Oci,
        oci::routes::configured_for(&platforms.oci, workspace).is_some(),
        "oci_check_schedules",
    )
    .await?;
    let (anthropic, anthropic_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Anthropic,
        anthropic::routes::configured_for(&platforms.anthropic, workspace).is_some(),
        "anthropic_check_schedules",
    )
    .await?;
    let (openai, openai_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Openai,
        openai::routes::configured_for(&platforms.openai, workspace).is_some(),
        "openai_check_schedules",
    )
    .await?;
    let (clerk, clerk_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Clerk,
        clerk::routes::configured_for(&platforms.clerk, workspace).is_some(),
        "clerk_check_schedules",
    )
    .await?;
    let (doppler, doppler_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Doppler,
        doppler::routes::configured_for(&platforms.doppler, workspace).is_some(),
        "doppler_check_schedules",
    )
    .await?;
    let (hetzner, hetzner_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Hetzner,
        hetzner::routes::configured_for(&platforms.hetzner, workspace).is_some(),
        "hetzner_check_schedules",
    )
    .await?;
    let (terraform, terraform_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Terraform,
        terraform::routes::configured_for(&platforms.terraform, workspace).is_some(),
        "terraform_check_schedules",
    )
    .await?;
    let (kubernetes, kubernetes_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Kubernetes,
        kubernetes::routes::configured_for(&platforms.kubernetes, workspace).is_some(),
        "kubernetes_check_schedules",
    )
    .await?;
    let (sentry, sentry_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Sentry,
        sentry::routes::configured_for(&platforms.sentry, workspace).is_some(),
        "sentry_check_schedules",
    )
    .await?;
    let (posthog, posthog_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Posthog,
        posthog::routes::configured_for(&platforms.posthog, workspace).is_some(),
        "posthog_check_schedules",
    )
    .await?;
    let (notion, notion_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Notion,
        notion::routes::configured_for(&platforms.notion, workspace).is_some(),
        "notion_check_schedules",
    )
    .await?;
    let (confluence, confluence_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Confluence,
        confluence::routes::configured_for(&platforms.confluence, workspace).is_some(),
        "confluence_check_schedules",
    )
    .await?;
    let (zendesk, zendesk_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Zendesk,
        zendesk::routes::configured_for(&platforms.zendesk, workspace).is_some(),
        "zendesk_check_schedules",
    )
    .await?;
    let azure_devops_row =
        if azure_devops::routes::configured_for(&platforms.azure_devops, workspace).is_some() {
            sqlx::query_as::<_, (Option<i32>, bool)>(
                "SELECT interval_hours, schedule_enabled FROM azure_devops_connections
                 WHERE workspace_id = $1 AND disconnected_at IS NULL",
            )
            .bind(workspace)
            .fetch_optional(&mut **tx)
            .await
            .map_err(errors::database_unavailable)?
        } else {
            None
        };
    let (azure_devops, azure_devops_interval_hours) = match azure_devops_row {
        Some((interval, enabled)) => {
            match connector_inventory::collection_state(tx, workspace, Provider::AzureDevops, true)
                .await
                .map_err(errors::database_unavailable)?
            {
                CollectionState::Connected => {
                    let health = match health::current(tx, workspace, Provider::AzureDevops)
                        .await
                        .map_err(errors::database_unavailable)?
                    {
                        HealthState::NotConfigured => HealthState::Configured,
                        recorded => recorded,
                    };
                    (health, enabled.then_some(interval).flatten())
                }
                CollectionState::NotConfigured | CollectionState::Disconnected => {
                    (HealthState::NotConfigured, None)
                }
            }
        }
        None => (HealthState::NotConfigured, None),
    };
    let bitbucket_row =
        if bitbucket::routes::configured_for(&platforms.bitbucket, workspace).is_some() {
            sqlx::query_as::<_, (Option<i32>, bool)>(
                "SELECT interval_hours, schedule_enabled FROM bitbucket_connections
                 WHERE workspace_id = $1 AND disconnected_at IS NULL",
            )
            .bind(workspace)
            .fetch_optional(&mut **tx)
            .await
            .map_err(errors::database_unavailable)?
        } else {
            None
        };
    let (bitbucket, bitbucket_interval_hours) = match bitbucket_row {
        Some((interval, enabled)) => {
            match connector_inventory::collection_state(tx, workspace, Provider::Bitbucket, true)
                .await
                .map_err(errors::database_unavailable)?
            {
                CollectionState::Connected => {
                    let health = match health::current(tx, workspace, Provider::Bitbucket)
                        .await
                        .map_err(errors::database_unavailable)?
                    {
                        HealthState::NotConfigured => HealthState::Configured,
                        recorded => recorded,
                    };
                    (health, enabled.then_some(interval).flatten())
                }
                CollectionState::NotConfigured | CollectionState::Disconnected => {
                    (HealthState::NotConfigured, None)
                }
            }
        }
        None => (HealthState::NotConfigured, None),
    };
    let gitlab_row = if gitlab::routes::configured_for(&platforms.gitlab, workspace).is_some() {
        sqlx::query_as::<_, (Option<i32>, bool)>(
            "SELECT interval_hours, schedule_enabled FROM gitlab_connections
             WHERE workspace_id = $1 AND disconnected_at IS NULL",
        )
        .bind(workspace)
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        None
    };
    let (gitlab, gitlab_interval_hours) = match gitlab_row {
        Some((interval, enabled)) => {
            match connector_inventory::collection_state(tx, workspace, Provider::Gitlab, true)
                .await
                .map_err(errors::database_unavailable)?
            {
                CollectionState::Connected => {
                    let health = match health::current(tx, workspace, Provider::Gitlab)
                        .await
                        .map_err(errors::database_unavailable)?
                    {
                        HealthState::NotConfigured => HealthState::Configured,
                        recorded => recorded,
                    };
                    (health, enabled.then_some(interval).flatten())
                }
                CollectionState::NotConfigured | CollectionState::Disconnected => {
                    (HealthState::NotConfigured, None)
                }
            }
        }
        None => (HealthState::NotConfigured, None),
    };
    // CrowdStrike Falcon is configured by the deployment for one workspace; before its first run
    // it reads as configured.
    let falcon_configured =
        crowdstrike_falcon::routes::configured_for(&platforms.crowdstrike_falcon, workspace)
            .is_some();
    let crowdstrike_falcon = if falcon_configured {
        match connector_inventory::collection_state(
            tx,
            workspace,
            Provider::CrowdstrikeFalcon,
            true,
        )
        .await
        .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => {
                match health::current(tx, workspace, Provider::CrowdstrikeFalcon)
                    .await
                    .map_err(errors::database_unavailable)?
                {
                    HealthState::NotConfigured => HealthState::Configured,
                    recorded => recorded,
                }
            }
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        }
    } else {
        HealthState::NotConfigured
    };
    let crowdstrike_falcon_interval_hours = if crowdstrike_falcon != HealthState::NotConfigured {
        crowdstrike_falcon::interval_hours(tx, workspace)
            .await
            .map_err(errors::database_unavailable)?
    } else {
        None
    };
    // Microsoft Defender for Endpoint is configured by the deployment for one workspace; before
    // its first run it reads as configured.
    let defender_configured = microsoft_defender_endpoint::routes::configured_for(
        &platforms.microsoft_defender_endpoint,
        workspace,
    )
    .is_some();
    let microsoft_defender_endpoint = if defender_configured {
        match connector_inventory::collection_state(
            tx,
            workspace,
            Provider::MicrosoftDefenderEndpoint,
            true,
        )
        .await
        .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => {
                match health::current(tx, workspace, Provider::MicrosoftDefenderEndpoint)
                    .await
                    .map_err(errors::database_unavailable)?
                {
                    HealthState::NotConfigured => HealthState::Configured,
                    recorded => recorded,
                }
            }
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        }
    } else {
        HealthState::NotConfigured
    };
    let microsoft_defender_endpoint_interval_hours =
        if microsoft_defender_endpoint != HealthState::NotConfigured {
            microsoft_defender_endpoint::interval_hours(tx, workspace)
                .await
                .map_err(errors::database_unavailable)?
        } else {
            None
        };
    // Datadog is configured by the deployment for one workspace; before its first run it reads as
    // configured.
    let datadog_configured =
        datadog::routes::configured_for(&platforms.datadog, workspace).is_some();
    let datadog = if datadog_configured {
        match connector_inventory::collection_state(tx, workspace, Provider::Datadog, true)
            .await
            .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => match health::current(tx, workspace, Provider::Datadog)
                .await
                .map_err(errors::database_unavailable)?
            {
                HealthState::NotConfigured => HealthState::Configured,
                recorded => recorded,
            },
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        }
    } else {
        HealthState::NotConfigured
    };
    let datadog_interval_hours = if datadog != HealthState::NotConfigured {
        datadog::interval_hours(tx, workspace)
            .await
            .map_err(errors::database_unavailable)?
    } else {
        None
    };
    // KnowBe4 is configured by the deployment for one workspace; before its first run it reads as
    // configured.
    let knowbe4_configured =
        knowbe4::routes::configured_for(&platforms.knowbe4, workspace).is_some();
    let knowbe4 = if knowbe4_configured {
        match connector_inventory::collection_state(tx, workspace, Provider::Knowbe4, true)
            .await
            .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => match health::current(tx, workspace, Provider::Knowbe4)
                .await
                .map_err(errors::database_unavailable)?
            {
                HealthState::NotConfigured => HealthState::Configured,
                recorded => recorded,
            },
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        }
    } else {
        HealthState::NotConfigured
    };
    let knowbe4_interval_hours = if knowbe4 != HealthState::NotConfigured {
        knowbe4::interval_hours(tx, workspace)
            .await
            .map_err(errors::database_unavailable)?
    } else {
        None
    };
    // 1Password is configured by the deployment for one workspace; before its first run it reads
    // as configured.
    let onepassword_configured =
        onepassword::routes::configured_for(&platforms.onepassword, workspace).is_some();
    let onepassword = if onepassword_configured {
        match connector_inventory::collection_state(tx, workspace, Provider::Onepassword, true)
            .await
            .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => {
                match health::current(tx, workspace, Provider::Onepassword)
                    .await
                    .map_err(errors::database_unavailable)?
                {
                    HealthState::NotConfigured => HealthState::Configured,
                    recorded => recorded,
                }
            }
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        }
    } else {
        HealthState::NotConfigured
    };
    let onepassword_interval_hours = if onepassword != HealthState::NotConfigured {
        onepassword::interval_hours(tx, workspace)
            .await
            .map_err(errors::database_unavailable)?
    } else {
        None
    };
    // PagerDuty is configured by the deployment for one workspace; before its first run it reads
    // as configured.
    let pagerduty_configured =
        pagerduty_connector::routes::configured_for(&platforms.pagerduty, workspace).is_some();
    let pagerduty = if pagerduty_configured {
        match connector_inventory::collection_state(tx, workspace, Provider::Pagerduty, true)
            .await
            .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => match health::current(tx, workspace, Provider::Pagerduty)
                .await
                .map_err(errors::database_unavailable)?
            {
                HealthState::NotConfigured => HealthState::Configured,
                recorded => recorded,
            },
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        }
    } else {
        HealthState::NotConfigured
    };
    let pagerduty_interval_hours = if pagerduty != HealthState::NotConfigured {
        pagerduty_connector::interval_hours(tx, workspace)
            .await
            .map_err(errors::database_unavailable)?
    } else {
        None
    };
    let (bamboohr, bamboohr_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Bamboohr,
        bamboohr::routes::configured_for(&platforms.bamboohr, workspace).is_some(),
        "bamboohr_check_schedules",
    )
    .await?;
    let (deel, deel_interval_hours) = inventory_connector_health_and_schedule(
        tx,
        workspace,
        Provider::Deel,
        deel::routes::configured_for(&platforms.deel, workspace).is_some(),
        "deel_check_schedules",
    )
    .await?;
    // Jira Cloud is configured by the deployment for one workspace; before its first run it reads
    // as configured.
    let jira_configured = jira::routes::configured_for(&platforms.jira, workspace).is_some();
    let jira = if jira_configured {
        match connector_inventory::collection_state(tx, workspace, Provider::Jira, true)
            .await
            .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => match health::current(tx, workspace, Provider::Jira)
                .await
                .map_err(errors::database_unavailable)?
            {
                HealthState::NotConfigured => HealthState::Configured,
                recorded => recorded,
            },
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        }
    } else {
        HealthState::NotConfigured
    };
    let jira_interval_hours = if jira != HealthState::NotConfigured {
        jira::interval_hours(tx, workspace)
            .await
            .map_err(errors::database_unavailable)?
    } else {
        None
    };
    // Linear is configured by the deployment for one workspace; before its first run it reads as
    // configured.
    let linear_configured = linear::routes::configured_for(&platforms.linear, workspace).is_some();
    let linear = if linear_configured {
        match connector_inventory::collection_state(tx, workspace, Provider::Linear, true)
            .await
            .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => match health::current(tx, workspace, Provider::Linear)
                .await
                .map_err(errors::database_unavailable)?
            {
                HealthState::NotConfigured => HealthState::Configured,
                recorded => recorded,
            },
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        }
    } else {
        HealthState::NotConfigured
    };
    let linear_interval_hours = if linear != HealthState::NotConfigured {
        linear::interval_hours(tx, workspace)
            .await
            .map_err(errors::database_unavailable)?
    } else {
        None
    };
    // Snyk is configured by the deployment for one workspace; before its first run it reads as
    // configured.
    let snyk_configured = snyk::routes::configured_for(&platforms.snyk, workspace).is_some();
    let snyk = if snyk_configured {
        match connector_inventory::collection_state(tx, workspace, Provider::Snyk, true)
            .await
            .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => match health::current(tx, workspace, Provider::Snyk)
                .await
                .map_err(errors::database_unavailable)?
            {
                HealthState::NotConfigured => HealthState::Configured,
                recorded => recorded,
            },
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        }
    } else {
        HealthState::NotConfigured
    };
    let snyk_interval_hours = if snyk != HealthState::NotConfigured {
        snyk::interval_hours(tx, workspace)
            .await
            .map_err(errors::database_unavailable)?
    } else {
        None
    };
    let (sophos_central, sophos_central_interval_hours) =
        if sophos_central::routes::configured_for(&platforms.sophos_central, workspace).is_some() {
            let state = match connector_inventory::collection_state(
                tx,
                workspace,
                Provider::SophosCentral,
                true,
            )
            .await
            .map_err(errors::database_unavailable)?
            {
                CollectionState::Connected => {
                    match health::current(tx, workspace, Provider::SophosCentral)
                        .await
                        .map_err(errors::database_unavailable)?
                    {
                        HealthState::NotConfigured => HealthState::Configured,
                        recorded => recorded,
                    }
                }
                CollectionState::NotConfigured | CollectionState::Disconnected => {
                    HealthState::NotConfigured
                }
            };
            let interval = if state != HealthState::NotConfigured {
                sophos_central::interval_hours(tx, workspace)
                    .await
                    .map_err(errors::database_unavailable)?
            } else {
                None
            };
            (state, interval)
        } else {
            (HealthState::NotConfigured, None)
        };
    let snowflake_configured =
        crate::snowflake::routes::configured_for(&platforms.snowflake, workspace).is_some();
    let snowflake = if snowflake_configured {
        match connector_inventory::collection_state(tx, workspace, Provider::Snowflake, true)
            .await
            .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => match health::current(tx, workspace, Provider::Snowflake)
                .await
                .map_err(errors::database_unavailable)?
            {
                HealthState::NotConfigured => HealthState::Configured,
                recorded => recorded,
            },
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        }
    } else {
        HealthState::NotConfigured
    };
    let snowflake_interval_hours = if snowflake != HealthState::NotConfigured {
        crate::snowflake::interval_hours(tx, workspace)
            .await
            .map_err(errors::database_unavailable)?
    } else {
        None
    };
    let people_joins = open_compliance_hr::people_joins::store::health_state(tx, workspace)
        .await
        .map_err(errors::database_unavailable)?;
    // Tenable VM is configured by the deployment for one workspace; before its first run it reads
    // as configured.
    let tenable_vm_configured =
        tenable_vm::routes::configured_for(&platforms.tenable_vm, workspace).is_some();
    let tenable_vm = if tenable_vm_configured {
        match connector_inventory::collection_state(tx, workspace, Provider::TenableVm, true)
            .await
            .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => match health::current(tx, workspace, Provider::TenableVm)
                .await
                .map_err(errors::database_unavailable)?
            {
                HealthState::NotConfigured => HealthState::Configured,
                recorded => recorded,
            },
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        }
    } else {
        HealthState::NotConfigured
    };
    let tenable_vm_interval_hours = if tenable_vm != HealthState::NotConfigured {
        tenable_vm::interval_hours(tx, workspace)
            .await
            .map_err(errors::database_unavailable)?
    } else {
        None
    };
    // Qualys VMDR is configured by the deployment for one workspace; before its first run it reads
    // as configured.
    let qualys_vmdr_configured =
        qualys_vmdr::routes::configured_for(&platforms.qualys_vmdr, workspace).is_some();
    let qualys_vmdr = if qualys_vmdr_configured {
        match connector_inventory::collection_state(tx, workspace, Provider::QualysVmdr, true)
            .await
            .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => {
                match health::current(tx, workspace, Provider::QualysVmdr)
                    .await
                    .map_err(errors::database_unavailable)?
                {
                    HealthState::NotConfigured => HealthState::Configured,
                    recorded => recorded,
                }
            }
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        }
    } else {
        HealthState::NotConfigured
    };
    let qualys_vmdr_interval_hours = if qualys_vmdr != HealthState::NotConfigured {
        qualys_vmdr::interval_hours(tx, workspace)
            .await
            .map_err(errors::database_unavailable)?
    } else {
        None
    };
    let mut sources = Sources {
        health: vec![
            (Provider::Github, github),
            (Provider::GoogleWorkspace, google),
            (Provider::GoogleCloud, cloud),
            (Provider::Slack, slack),
            (Provider::EmailDomain, email_domain),
            (Provider::Azure, azure_health),
            (Provider::Aws, aws),
            (Provider::Entra, entra),
            (Provider::Okta, okta),
            (Provider::Rippling, rippling),
            (Provider::Jumpcloud, jumpcloud),
            (Provider::Supabase, supabase),
            (Provider::Vercel, vercel),
            (Provider::Cloudflare, cloudflare),
            (Provider::Netlify, netlify),
            (Provider::Render, render),
            (Provider::Digitalocean, digitalocean),
            (Provider::MongodbAtlas, mongodb_atlas),
            (Provider::Intune, intune),
            (Provider::JamfPro, jamf_pro),
            (Provider::Kandji, kandji),
            (Provider::AzureDevops, azure_devops),
            (Provider::Bitbucket, bitbucket),
            (Provider::Gitlab, gitlab),
            (Provider::CrowdstrikeFalcon, crowdstrike_falcon),
            (
                Provider::MicrosoftDefenderEndpoint,
                microsoft_defender_endpoint,
            ),
            (Provider::Datadog, datadog),
            (Provider::Knowbe4, knowbe4),
            (Provider::Onepassword, onepassword),
            (Provider::Pagerduty, pagerduty),
            (Provider::Bamboohr, bamboohr),
            (Provider::Deel, deel),
            (Provider::Jira, jira),
            (Provider::Linear, linear),
            (Provider::Snyk, snyk),
            (Provider::SophosCentral, sophos_central),
            (Provider::Snowflake, snowflake),
            (Provider::PeopleJoins, people_joins),
            (Provider::TenableVm, tenable_vm),
            (Provider::QualysVmdr, qualys_vmdr),
            (Provider::Fleet, fleet),
            (Provider::Personio, personio),
            (Provider::Hibob, hibob),
            (Provider::Auth0, auth0),
            (Provider::Tailscale, tailscale),
            (Provider::Sentinelone, sentinelone),
            (Provider::Oci, oci),
            (Provider::Anthropic, anthropic),
            (Provider::Openai, openai),
            (Provider::Clerk, clerk),
            (Provider::Doppler, doppler),
            (Provider::Hetzner, hetzner),
            (Provider::Terraform, terraform),
            (Provider::Kubernetes, kubernetes),
            (Provider::Sentry, sentry),
            (Provider::Posthog, posthog),
            (Provider::Notion, notion),
            (Provider::Confluence, confluence),
            (Provider::Zendesk, zendesk),
        ],
        github_installation,
        github_interval_hours,
        google_workspace_interval_hours,
        google_cloud_interval_hours,
        email_domain_interval_hours,
        azure_interval_hours,
        aws_accounts,
        aws_interval_hours,
        entra_interval_hours,
        okta_interval_hours,
        rippling_interval_hours,
        jumpcloud_interval_hours,
        supabase_interval_hours,
        vercel_interval_hours,
        cloudflare_interval_hours,
        netlify_interval_hours,
        render_interval_hours,
        digitalocean_interval_hours,
        mongodb_atlas_interval_hours,
        intune_interval_hours,
        jamf_pro_interval_hours,
        kandji_interval_hours,
        azure_devops_interval_hours,
        bitbucket_interval_hours,
        gitlab_interval_hours,
        crowdstrike_falcon_interval_hours,
        microsoft_defender_endpoint_interval_hours,
        datadog_interval_hours,
        knowbe4_interval_hours,
        onepassword_interval_hours,
        pagerduty_interval_hours,
        bamboohr_interval_hours,
        deel_interval_hours,
        jira_interval_hours,
        linear_interval_hours,
        snyk_interval_hours,
        sophos_central_interval_hours,
        snowflake_interval_hours,
        tenable_vm_interval_hours,
        qualys_vmdr_interval_hours,
        fleet_interval_hours,
        personio_interval_hours,
        hibob_interval_hours,
        auth0_interval_hours,
        tailscale_interval_hours,
        sentinelone_interval_hours,
        oci_interval_hours,
        anthropic_interval_hours,
        openai_interval_hours,
        clerk_interval_hours,
        doppler_interval_hours,
        hetzner_interval_hours,
        terraform_interval_hours,
        kubernetes_interval_hours,
        sentry_interval_hours,
        posthog_interval_hours,
        notion_interval_hours,
        confluence_interval_hours,
        zendesk_interval_hours,
    };
    if state.access.approval_example {
        let mut recorded = Vec::new();
        for provider in connector_inventory::example::PROVIDERS {
            recorded.push((
                provider,
                health::current(tx, workspace, provider)
                    .await
                    .map_err(errors::database_unavailable)?,
            ));
        }
        sources.fill_example(&recorded);
    }
    Ok(sources)
}

#[utoipa::path(
    get,
    path = "/api/test-catalog",
    operation_id = "listTestCatalog",
    tag = OPENAPI_TAG,
    responses(
        (status = 200, description = "Shipped rules with the version each runs, permissions, cadence, the requirements each maps to directly and per-scope state, plus stored results of unknown rules. The workspace's custom rules page through /api/test-catalog/custom-rules", body = Catalog),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator or reviewer access is required", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 500, description = "The catalog could not be read", body = ApiError)
    )
)]
#[allow(clippy::too_many_arguments)]
pub async fn list(
    State(state): State<AppState>,
    google_cloud: GoogleCloudConfig,
    azure: AzureConfig,
    aws: AwsConfig,
    entra: EntraConfig,
    okta: OktaConfig,
    rippling: RipplingConfig,
    jumpcloud: JumpcloudConfig,
    platforms: PlatformConfigs,
    headers: HeaderMap,
) -> Result<Json<Catalog>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    crate::skip_query_compilation(&mut tx).await?;
    let direct = direct::shipped()?;
    let sources = sources(
        &state,
        &google_cloud,
        azure,
        &aws,
        entra,
        &okta,
        &rippling,
        &jumpcloud,
        &platforms,
        &mut tx,
        &member.workspace_id,
    )
    .await?;
    let mut catalog = view::catalog(&mut tx, viewer(&member), &sources, SHIPPED, direct)
        .await
        .map_err(errors::database_unavailable)?;
    if !member.is_reviewer() {
        let mut owners = test_owners::owners(&mut tx, &member.workspace_id, SHIPPED)
            .await
            .map_err(errors::database_unavailable)?;
        for entry in &mut catalog.entries {
            entry.owner = owners.remove(entry.rule_id);
        }
        people::as_seen_by(
            member.role,
            catalog
                .entries
                .iter_mut()
                .filter_map(|entry| entry.owner.as_mut()),
        );
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    catalog.access = Some(member);
    Ok(Json(catalog))
}

#[utoipa::path(
    get,
    path = "/api/test-catalog/outcomes",
    operation_id = "listTestOutcomes",
    tag = OPENAPI_TAG,
    responses(
        (status = 200, description = "The entries of /api/test-catalog with only what counts them by result: whether each runs and is followed, and the different latest results it has", body = CatalogOutcomes),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator or reviewer access is required", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 500, description = "The catalog could not be read", body = ApiError)
    )
)]
#[allow(clippy::too_many_arguments)]
pub async fn outcomes(
    State(state): State<AppState>,
    google_cloud: GoogleCloudConfig,
    azure: AzureConfig,
    aws: AwsConfig,
    entra: EntraConfig,
    okta: OktaConfig,
    rippling: RipplingConfig,
    jumpcloud: JumpcloudConfig,
    platforms: PlatformConfigs,
    headers: HeaderMap,
) -> Result<Json<CatalogOutcomes>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    crate::skip_query_compilation(&mut tx).await?;
    let direct = direct::shipped()?;
    let sources = sources(
        &state,
        &google_cloud,
        azure,
        &aws,
        entra,
        &okta,
        &rippling,
        &jumpcloud,
        &platforms,
        &mut tx,
        &member.workspace_id,
    )
    .await?;
    let catalog = view::catalog(&mut tx, viewer(&member), &sources, SHIPPED, direct)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(CatalogOutcomes::of(catalog, member)))
}

#[utoipa::path(
    get,
    path = "/api/test-catalog/{ruleId}",
    operation_id = "readTestCatalogRule",
    tag = OPENAPI_TAG,
    params(
        ("ruleId" = String, Path, description = "Rule identifier, such as github.change-approval"),
        ("after" = Option<String>, Query, description = "The nextAfter value of the previous page of runs")
    ),
    responses(
        (status = 200, description = "The rule's entry, its runs newest first, the controls that pin it and name it, the starter controls that name it, and its settings; a reviewer gets no settings and reads the values recorded on each result", body = RuleDetail),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator or reviewer access is required", body = ApiError),
        (status = 404, description = "Unknown rule, or no selected record of it for this reviewer", body = ApiError),
        (status = 500, description = "The rule could not be read", body = ApiError)
    )
)]
#[allow(clippy::too_many_arguments)]
pub async fn read(
    State(state): State<AppState>,
    google_cloud: GoogleCloudConfig,
    azure: AzureConfig,
    aws: AwsConfig,
    entra: EntraConfig,
    okta: OktaConfig,
    rippling: RipplingConfig,
    jumpcloud: JumpcloudConfig,
    platforms: PlatformConfigs,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<AfterQuery>, QueryRejection>,
) -> Result<Json<RuleDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Path(rule_id) = path.map_err(|_| errors::not_found())?;
    let after = after_cursor(query)?;
    let library = library::shipped()?;
    let direct = direct::shipped()?;
    let sources = sources(
        &state,
        &google_cloud,
        azure,
        &aws,
        entra,
        &okta,
        &rippling,
        &jumpcloud,
        &platforms,
        &mut tx,
        &member.workspace_id,
    )
    .await?;
    let mut detail = view::rule(
        &mut tx,
        viewer(&member),
        &sources,
        SHIPPED,
        library,
        direct,
        &rule_id,
        after.as_deref(),
    )
    .await
    .map_err(|error| match error {
        DetailError::NotFound => errors::not_found(),
        DetailError::InvalidCursor => errors::invalid(),
        DetailError::Database(error) => errors::database_unavailable(error),
    })?;
    // A reviewer reads the values recorded on each result shared with them, never the
    // workspace's live settings.
    if !member.is_reviewer() {
        detail.settings =
            crate::test_settings_routes::read(&mut tx, &member.workspace_id, &rule_id, member.role)
                .await
                .map_err(errors::database_unavailable)?;
        let rule = std::slice::from_ref(
            crate::test_catalog::find(SHIPPED, &rule_id).ok_or_else(errors::not_found)?,
        );
        detail.entry.owner = test_owners::owners(&mut tx, &member.workspace_id, rule)
            .await
            .map_err(errors::database_unavailable)?
            .remove(rule[0].rule.id);
        people::as_seen_by(member.role, detail.entry.owner.iter_mut());
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    detail.access = Some(member);
    Ok(Json(detail))
}
