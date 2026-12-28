//! Opt-in probes that prove sign-in, each enabled connector and the HTTPS endpoint work.
//!
//! Every probe is one function in its own file and returns a [`Probe`]. Reasons and hints are
//! static strings, so a probe cannot echo a secret, a token or a provider response.

use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

use chrono::{DateTime, Utc};
use open_compliance_connectors::secret_file;
use open_compliance_core::malware_scan::{self, Scanner};
use open_compliance_views::backup_watch;
use serde::Serialize;
use sqlx::PgPool;
use utoipa::ToSchema;

use crate::{
    access::AccessPolicy,
    aws_connector,
    config::setting,
    control_register::prowler,
    github_routes::Connection,
    google_routes,
    oidc_routes::{self, ProviderSettings},
};

pub(crate) mod anthropic;
pub(crate) mod auth0;
mod aws;
pub(crate) mod azure;
pub(crate) mod azure_devops;
mod backup;
pub(crate) mod bamboohr;
pub(crate) mod bitbucket;
pub(crate) mod clerk;
pub(crate) mod cloudflare;
pub(crate) mod confluence;
pub(crate) mod crowdstrike_falcon;
mod database;
pub(crate) mod datadog;
pub(crate) mod deel;
pub(crate) mod digitalocean;
pub(crate) mod doppler;
pub(crate) mod entra;
mod evidence;
pub(crate) mod fleet;
pub(crate) mod github;
pub(crate) mod gitlab;
pub(crate) mod google;
pub(crate) mod google_cloud;
pub(crate) mod hetzner;
pub(crate) mod hibob;
pub(crate) mod intune;
pub(crate) mod jamf_pro;
pub(crate) mod jira;
pub(crate) mod jumpcloud;
pub(crate) mod kandji;
pub(crate) mod knowbe4;
pub(crate) mod kubernetes;
pub(crate) mod linear;
mod malware_scanner;
pub(crate) mod microsoft_defender_endpoint;
pub(crate) mod mongodb_atlas;
pub(crate) mod netlify;
pub(crate) mod notion;
pub(crate) mod oci;
mod oidc;
pub(crate) mod okta;
pub(crate) mod onepassword;
pub(crate) mod openai;
pub(crate) mod pagerduty;
pub(crate) mod personio;
pub(crate) mod posthog;
pub(crate) mod qualys_vmdr;
pub(crate) mod render;
pub(crate) mod rippling;
pub(crate) mod sentinelone;
pub(crate) mod sentry;
pub(crate) mod snowflake;
pub(crate) mod snyk;
pub(crate) mod sophos_central;
pub(crate) mod supabase;
pub(crate) mod tailscale;
pub(crate) mod tenable_vm;
pub(crate) mod terraform;
mod tls;
pub(crate) mod vercel;
pub(crate) mod zendesk;

#[cfg(test)]
mod tests;

const TLS_WARNING_DAYS: &str = "OPEN_COMPLIANCE_PREFLIGHT_TLS_WARNING_DAYS";
const CLOCK_SKEW_SECONDS: &str = "OPEN_COMPLIANCE_PREFLIGHT_CLOCK_SKEW_SECONDS";
const MIN_FREE_MEBIBYTES: &str = "OPEN_COMPLIANCE_PREFLIGHT_MIN_FREE_MEBIBYTES";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Status {
    Ok,
    Warning,
    Failed,
    Skipped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ProbeId {
    OidcDiscovery,
    OidcAcr,
    GithubApp,
    GithubWorkspace,
    GoogleClient,
    GoogleWorkspace,
    GoogleCloud,
    AwsAccount,
    ProwlerWorkspace,
    AzureConnection,
    AzureWorkspace,
    EntraConnection,
    EntraWorkspace,
    OktaConnection,
    OktaWorkspace,
    RipplingConnection,
    RipplingWorkspace,
    JumpcloudConnection,
    JumpcloudWorkspace,
    SupabaseConnection,
    SupabaseWorkspace,
    VercelConnection,
    VercelWorkspace,
    CloudflareConnection,
    CloudflareWorkspace,
    NetlifyConnection,
    NetlifyWorkspace,
    RenderConnection,
    RenderWorkspace,
    DigitaloceanConnection,
    DigitaloceanWorkspace,
    MongodbAtlasConnection,
    MongodbAtlasWorkspace,
    IntuneConnection,
    IntuneWorkspace,
    JamfProConnection,
    JamfProWorkspace,
    KandjiConnection,
    KandjiWorkspace,
    FleetConnection,
    FleetWorkspace,
    PersonioConnection,
    PersonioWorkspace,
    HibobConnection,
    HibobWorkspace,
    Auth0Connection,
    Auth0Workspace,
    TailscaleConnection,
    TailscaleWorkspace,
    SentineloneConnection,
    SentineloneWorkspace,
    OciConnection,
    OciWorkspace,
    AnthropicConnection,
    AnthropicWorkspace,
    OpenaiConnection,
    ClerkConnection,
    DopplerConnection,
    HetznerConnection,
    TerraformConnection,
    ClerkWorkspace,
    DopplerWorkspace,
    HetznerWorkspace,
    TerraformWorkspace,
    KubernetesConnection,
    SentryConnection,
    PosthogConnection,
    OpenaiWorkspace,
    KubernetesWorkspace,
    SentryWorkspace,
    PosthogWorkspace,
    NotionConnection,
    NotionWorkspace,
    ConfluenceConnection,
    ConfluenceWorkspace,
    ZendeskConnection,
    ZendeskWorkspace,
    AzureDevopsConnection,
    AzureDevopsWorkspace,
    BitbucketConnection,
    BitbucketWorkspace,
    GitlabConnection,
    GitlabWorkspace,
    CrowdstrikeFalconConnection,
    CrowdstrikeFalconWorkspace,
    MicrosoftDefenderEndpointConnection,
    MicrosoftDefenderEndpointWorkspace,
    DatadogConnection,
    DatadogWorkspace,
    Knowbe4Connection,
    Knowbe4Workspace,
    OnepasswordConnection,
    OnepasswordWorkspace,
    PagerdutyConnection,
    PagerdutyWorkspace,
    BamboohrConnection,
    BamboohrWorkspace,
    DeelConnection,
    DeelWorkspace,
    JiraConnection,
    JiraWorkspace,
    LinearConnection,
    LinearWorkspace,
    SnykConnection,
    SnykWorkspace,
    SophosCentralConnection,
    SophosCentralWorkspace,
    SnowflakeConnection,
    SnowflakeWorkspace,
    TenableVmConnection,
    TenableVmWorkspace,
    QualysVmdrConnection,
    QualysVmdrWorkspace,
    TlsCertificate,
    EvidenceDirectory,
    MalwareScanner,
    NightlyBackup,
    ClockSkew,
    DatabaseRole,
    ActiveOperator,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Probe {
    pub(crate) id: ProbeId,
    pub(crate) status: Status,
    /// Stable machine-readable reason for the status.
    pub(crate) code: &'static str,
    /// The next step to fix or understand the result.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) hint: Option<&'static str>,
    /// When the served certificate stops being valid.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) expires_at: Option<DateTime<Utc>>,
    /// When the newest finished nightly backup was started.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) last_backup_at: Option<DateTime<Utc>>,
    /// When the malware scanner's signatures were made.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) signatures_made_at: Option<DateTime<Utc>>,
    // Only the installation report exposes the TLS negotiation, not the setup API.
    #[serde(skip)]
    key_exchange: Option<rustls::NamedGroup>,
    /// Database clock minus this host's clock.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) clock_skew_seconds: Option<i64>,
    /// Free space on the volume holding the evidence directory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) free_mebibytes: Option<u64>,
}

impl Probe {
    fn new(id: ProbeId, status: Status, code: &'static str, hint: Option<&'static str>) -> Self {
        Self {
            id,
            status,
            code,
            hint,
            expires_at: None,
            last_backup_at: None,
            signatures_made_at: None,
            key_exchange: None,
            clock_skew_seconds: None,
            free_mebibytes: None,
        }
    }

    pub(crate) fn ok(id: ProbeId, code: &'static str) -> Self {
        Self::new(id, Status::Ok, code, None)
    }

    pub(crate) fn warning(id: ProbeId, code: &'static str, hint: &'static str) -> Self {
        Self::new(id, Status::Warning, code, Some(hint))
    }

    pub(crate) fn failed(id: ProbeId, code: &'static str, hint: &'static str) -> Self {
        Self::new(id, Status::Failed, code, Some(hint))
    }

    pub(crate) fn skipped(id: ProbeId, code: &'static str, hint: &'static str) -> Self {
        Self::new(id, Status::Skipped, code, Some(hint))
    }

    fn with_hint(mut self, hint: &'static str) -> Self {
        self.hint = Some(hint);
        self
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Report {
    /// False when any probe failed. Warnings and skipped probes do not fail the report.
    pub(crate) ready: bool,
    pub(crate) probes: Vec<Probe>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tls_key_exchange: Option<tls::KeyExchange>,
}

impl Report {
    pub(crate) fn new(probes: Vec<Probe>) -> Self {
        let tls_key_exchange = probes
            .iter()
            .find_map(|probe| probe.key_exchange)
            .map(tls::KeyExchange::from);
        Self {
            tls_key_exchange,
            ready: probes.iter().all(|probe| probe.status != Status::Failed),
            probes,
        }
    }
}

/// A product-owner threshold read from the environment. Without a value the probe reports the
/// measured value for information and never fails on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Threshold {
    Unset,
    Value(u64),
    Invalid,
}

impl Threshold {
    fn from_environment(key: &str) -> Self {
        match setting(key) {
            None => Self::Unset,
            Some(value) => value.parse().map_or(Self::Invalid, Self::Value),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Thresholds {
    pub(crate) tls_warning_days: Threshold,
    pub(crate) clock_skew_seconds: Threshold,
    pub(crate) min_free_mebibytes: Threshold,
}

impl Thresholds {
    pub(crate) fn from_environment() -> Self {
        Self {
            tls_warning_days: Threshold::from_environment(TLS_WARNING_DAYS),
            clock_skew_seconds: Threshold::from_environment(CLOCK_SKEW_SECONDS),
            min_free_mebibytes: Threshold::from_environment(MIN_FREE_MEBIBYTES),
        }
    }
}

/// A connector or sign-in setting as the offline check sees it.
pub(crate) enum Setup<T> {
    Disabled,
    Ready(T),
    Invalid,
}

impl<T> From<io::Result<Option<T>>> for Setup<T> {
    fn from(result: io::Result<Option<T>>) -> Self {
        match result {
            Ok(None) => Self::Disabled,
            Ok(Some(value)) => Self::Ready(value),
            Err(_) => Self::Invalid,
        }
    }
}

/// A connector setting parsed with the exact reason it was refused, so Setup check names the
/// missing or invalid setting without echoing any value.
pub(crate) enum ConnectorSetup<T, E> {
    Disabled,
    Ready(T),
    Invalid {
        /// The configured workspace when one was valid, so a workspace-scoped report hides
        /// another workspace's misconfigured connector just like a healthy one.
        workspace: Option<String>,
        issue: E,
    },
}

fn configured_workspace(key: &str, read: impl Fn(&str) -> Option<String>) -> Option<String> {
    read(key).filter(|id| crate::valid_id(id) && id != crate::access::DEMO_WORKSPACE)
}

/// Which workspaces a report may describe.
#[derive(Clone, Copy)]
pub(crate) enum Scope<'a> {
    /// The whole installation, for the operator at the command line.
    Installation,
    /// One workspace. A connector bound to another workspace reads as not enabled.
    Workspace(&'a str),
}

impl Scope<'_> {
    fn includes(&self, workspace: &str) -> bool {
        match self {
            Self::Installation => true,
            Self::Workspace(own) => *own == workspace,
        }
    }

    fn workspace(&self) -> Option<&str> {
        match self {
            Self::Installation => None,
            Self::Workspace(own) => Some(own),
        }
    }
}

pub(crate) struct Target {
    pub(crate) origin: String,
    pub(crate) public_demo: bool,
    pub(crate) oidc: Setup<ProviderSettings>,
    pub(crate) github: ConnectorSetup<Connection, github::Issue>,
    pub(crate) google: ConnectorSetup<Arc<google_routes::Config>, google::Issue>,
    pub(crate) google_cloud: ConnectorSetup<Arc<crate::google_cloud::Config>, google_cloud::Issue>,
    pub(crate) aws: Result<Option<Arc<aws_connector::Config>>, aws_connector::ConfigError>,
    pub(crate) prowler_workspace: Setup<String>,
    pub(crate) azure: ConnectorSetup<Arc<crate::azure::Config>, azure::Issue>,
    pub(crate) entra: ConnectorSetup<Arc<crate::entra::Config>, entra::Issue>,
    pub(crate) okta: ConnectorSetup<Arc<crate::okta_connector::Config>, okta::Issue>,
    pub(crate) rippling: ConnectorSetup<Arc<crate::rippling::Config>, rippling::Issue>,
    pub(crate) jumpcloud: ConnectorSetup<Arc<crate::jumpcloud_connector::Config>, jumpcloud::Issue>,
    pub(crate) supabase: ConnectorSetup<Arc<crate::supabase::Config>, supabase::Issue>,
    pub(crate) vercel: ConnectorSetup<Arc<crate::vercel::Config>, vercel::Issue>,
    pub(crate) cloudflare: ConnectorSetup<Arc<crate::cloudflare::Config>, cloudflare::Issue>,
    pub(crate) netlify: ConnectorSetup<Arc<crate::netlify::Config>, netlify::Issue>,
    pub(crate) render: ConnectorSetup<Arc<crate::render_connector::Config>, render::Issue>,
    pub(crate) digitalocean:
        ConnectorSetup<Arc<crate::digitalocean_connector::Config>, digitalocean::Issue>,
    pub(crate) mongodb_atlas:
        ConnectorSetup<Arc<crate::mongodb_atlas_connector::Config>, mongodb_atlas::Issue>,
    pub(crate) intune: ConnectorSetup<Arc<crate::intune::Config>, intune::Issue>,
    pub(crate) jamf_pro: ConnectorSetup<Arc<crate::jamf_pro::Config>, jamf_pro::Issue>,
    pub(crate) kandji: ConnectorSetup<Arc<crate::kandji::Config>, kandji::Issue>,
    pub(crate) fleet: ConnectorSetup<Arc<crate::fleet::Config>, fleet::Issue>,
    pub(crate) personio: ConnectorSetup<Arc<crate::personio::Config>, personio::Issue>,
    pub(crate) hibob: ConnectorSetup<Arc<crate::hibob::Config>, hibob::Issue>,
    pub(crate) auth0: ConnectorSetup<Arc<crate::auth0::Config>, auth0::Issue>,
    pub(crate) tailscale: ConnectorSetup<Arc<crate::tailscale::Config>, tailscale::Issue>,
    pub(crate) sentinelone: ConnectorSetup<Arc<crate::sentinelone::Config>, sentinelone::Issue>,
    pub(crate) oci: ConnectorSetup<Arc<crate::oci::Config>, oci::Issue>,
    pub(crate) anthropic: ConnectorSetup<Arc<crate::anthropic::Config>, anthropic::Issue>,
    pub(crate) openai: ConnectorSetup<Arc<crate::openai::Config>, openai::Issue>,
    pub(crate) clerk: ConnectorSetup<Arc<crate::clerk::Config>, clerk::Issue>,
    pub(crate) doppler: ConnectorSetup<Arc<crate::doppler::Config>, doppler::Issue>,
    pub(crate) hetzner: ConnectorSetup<Arc<crate::hetzner::Config>, hetzner::Issue>,
    pub(crate) terraform: ConnectorSetup<Arc<crate::terraform::Config>, terraform::Issue>,
    pub(crate) kubernetes: ConnectorSetup<Arc<crate::kubernetes::Config>, kubernetes::Issue>,
    pub(crate) sentry: ConnectorSetup<Arc<crate::sentry::Config>, sentry::Issue>,
    pub(crate) posthog: ConnectorSetup<Arc<crate::posthog::Config>, posthog::Issue>,
    pub(crate) notion: ConnectorSetup<Arc<crate::notion::Config>, notion::Issue>,
    pub(crate) confluence: ConnectorSetup<Arc<crate::confluence::Config>, confluence::Issue>,
    pub(crate) zendesk: ConnectorSetup<Arc<crate::zendesk::Config>, zendesk::Issue>,
    pub(crate) azure_devops: ConnectorSetup<Arc<crate::azure_devops::Config>, azure_devops::Issue>,
    pub(crate) bitbucket: ConnectorSetup<Arc<crate::bitbucket::Config>, bitbucket::Issue>,
    pub(crate) gitlab: ConnectorSetup<Arc<crate::gitlab::Config>, gitlab::Issue>,
    pub(crate) crowdstrike_falcon:
        ConnectorSetup<Arc<crate::crowdstrike_falcon::Config>, crowdstrike_falcon::Issue>,
    pub(crate) microsoft_defender_endpoint: ConnectorSetup<
        Arc<crate::microsoft_defender_endpoint::Config>,
        microsoft_defender_endpoint::Issue,
    >,
    pub(crate) datadog: ConnectorSetup<Arc<crate::datadog::Config>, datadog::Issue>,
    pub(crate) knowbe4: ConnectorSetup<Arc<crate::knowbe4::Config>, knowbe4::Issue>,
    pub(crate) onepassword: ConnectorSetup<Arc<crate::onepassword::Config>, onepassword::Issue>,
    pub(crate) pagerduty: ConnectorSetup<Arc<crate::pagerduty_connector::Config>, pagerduty::Issue>,
    pub(crate) bamboohr: ConnectorSetup<Arc<crate::bamboohr::Config>, bamboohr::Issue>,
    pub(crate) deel: ConnectorSetup<Arc<crate::deel::Config>, deel::Issue>,
    pub(crate) jira: ConnectorSetup<Arc<crate::jira::Config>, jira::Issue>,
    pub(crate) linear: ConnectorSetup<Arc<crate::linear::Config>, linear::Issue>,
    pub(crate) snyk: ConnectorSetup<Arc<crate::snyk::Config>, snyk::Issue>,
    pub(crate) sophos_central:
        ConnectorSetup<Arc<crate::sophos_central::Config>, sophos_central::Issue>,
    pub(crate) snowflake: ConnectorSetup<Arc<crate::snowflake::Config>, snowflake::Issue>,
    pub(crate) tenable_vm: ConnectorSetup<Arc<crate::tenable_vm::Config>, tenable_vm::Issue>,
    pub(crate) qualys_vmdr: ConnectorSetup<Arc<crate::qualys_vmdr::Config>, qualys_vmdr::Issue>,
    pub(crate) evidence_directory: Option<PathBuf>,
    /// Where the nightly backup says how it goes, when it is turned on. Not on a server many organizations
    /// share: their administrators cannot reach the backup.
    pub(crate) backup_status: Option<PathBuf>,
    /// The operator's malware scanner, or why its setting cannot be used.
    pub(crate) malware_scanner: io::Result<Option<Scanner>>,
    pub(crate) thresholds: Thresholds,
}

/// The same rule as the server (`cli::schedulers`): connectors start without shared sign-in, so
/// the check loads each one as the server does.
pub(super) const SHARED_OIDC: bool = true;

impl Target {
    /// Reads the same settings the server reads at startup.
    pub(crate) fn from_environment(policy: &AccessPolicy) -> Self {
        let oidc = oidc_routes::live_provider_settings(policy);
        Self {
            origin: policy.origin().to_owned(),
            public_demo: policy.public_demo,
            oidc: oidc.into(),
            github: github::load(policy),
            google: google::load(policy),
            google_cloud: google_cloud::load(policy),
            aws: aws_connector::Config::load(policy.public_demo),
            prowler_workspace: prowler::configure()
                .map(|scope| scope.map(|scope| scope.workspace().to_owned()))
                .into(),
            azure: azure::load(policy),
            entra: entra::load(policy),
            okta: okta::load(policy),
            rippling: rippling::load(policy),
            jumpcloud: jumpcloud::load(policy),
            supabase: supabase::load(policy),
            vercel: vercel::load(policy),
            cloudflare: cloudflare::load(policy),
            netlify: netlify::load(policy),
            render: render::load(policy),
            digitalocean: digitalocean::load(policy),
            mongodb_atlas: mongodb_atlas::load(policy),
            intune: intune::load(policy),
            jamf_pro: jamf_pro::load(policy),
            kandji: kandji::load(policy),
            fleet: fleet::load(policy),
            personio: personio::load(policy),
            hibob: hibob::load(policy),
            auth0: auth0::load(policy),
            tailscale: tailscale::load(policy),
            sentinelone: sentinelone::load(policy),
            oci: oci::load(policy),
            anthropic: anthropic::load(policy),
            openai: openai::load(policy),
            clerk: clerk::load(policy),
            doppler: doppler::load(policy),
            hetzner: hetzner::load(policy),
            terraform: terraform::load(policy),
            kubernetes: kubernetes::load(policy),
            sentry: sentry::load(policy),
            posthog: posthog::load(policy),
            notion: notion::load(policy),
            confluence: confluence::load(policy),
            zendesk: zendesk::load(policy),
            azure_devops: azure_devops::load(policy),
            bitbucket: bitbucket::load(policy),
            gitlab: gitlab::load(policy),
            crowdstrike_falcon: crowdstrike_falcon::load(policy),
            microsoft_defender_endpoint: microsoft_defender_endpoint::load(policy),
            datadog: datadog::load(policy),
            knowbe4: knowbe4::load(policy),
            onepassword: onepassword::load(policy),
            pagerduty: pagerduty::load(policy),
            bamboohr: bamboohr::load(policy),
            deel: deel::load(policy),
            jira: jira::load(policy),
            linear: linear::load(policy),
            snyk: snyk::load(policy),
            sophos_central: sophos_central::load(policy),
            snowflake: snowflake::load(policy),
            tenable_vm: tenable_vm::load(policy),
            qualys_vmdr: qualys_vmdr::load(policy),
            evidence_directory: setting("OPEN_COMPLIANCE_EVIDENCE_DIRECTORY").map(PathBuf::from),
            backup_status: backup_watch::configured().filter(|_| !policy.multi_workspace),
            malware_scanner: malware_scan::configure(),
            thresholds: Thresholds::from_environment(),
        }
    }
}

const COLLECTION_PAUSED_HINT: &str = "Collection is paused until an administrator confirms this restored installation as production.";

pub(super) fn paused_probe(id: ProbeId) -> Probe {
    Probe::skipped(
        id,
        crate::installation_identity::COLLECTION_PAUSED_ERROR,
        COLLECTION_PAUSED_HINT,
    )
}

pub(super) fn has_setting_prefix(message: &str, key: &str) -> bool {
    message
        .strip_prefix(key)
        .is_some_and(|rest| rest.starts_with(' '))
}

pub(super) async fn text_file_parses<T>(
    path: &Path,
    parse: impl FnOnce(&str) -> Option<T>,
) -> bool {
    tokio::fs::read_to_string(path)
        .await
        .ok()
        .and_then(|value| parse(&value))
        .is_some()
}

pub(super) async fn secret_file_parses<T>(
    path: &Path,
    parse: impl FnOnce(&str) -> Option<T>,
) -> bool {
    secret_file::read(path)
        .await
        .ok()
        .and_then(|secret| parse(secret.as_str()))
        .is_some()
}

async fn core_and_cloud_probes(
    target: &Target,
    pool: Option<&PgPool>,
    scope: Scope<'_>,
    paused: bool,
) -> Vec<Probe> {
    let (oidc, tls, github, google, cloud, azure, aws) = tokio::join!(
        Box::pin(oidc::probes(&target.oidc)),
        Box::pin(tls::certificate(
            &target.origin,
            target.thresholds.tls_warning_days,
        )),
        Box::pin(github::probes(&target.github, pool, scope, paused)),
        Box::pin(google::probes(&target.google, scope, paused)),
        Box::pin(google_cloud::probes(&target.google_cloud, scope, paused)),
        Box::pin(azure::probes(&target.azure, scope, paused)),
        Box::pin(aws::probes(&target.aws, scope, paused)),
    );
    let mut probes = Vec::new();
    probes.extend(oidc);
    probes.push(tls);
    probes.extend(github);
    probes.extend(google);
    probes.extend(cloud);
    probes.extend(azure);
    probes.extend(aws);
    probes
}

async fn identity_and_platform_probes(
    target: &Target,
    scope: Scope<'_>,
    paused: bool,
) -> Vec<Probe> {
    // Entra, Okta, Rippling, JumpCloud, Supabase, Vercel, Cloudflare and Netlify live probes only
    // validate local credential files on disk and never call an external provider, so they keep
    // full scoping and file-readability checks even while collection is paused or no database pool
    // is configured.
    let (
        entra,
        okta,
        rippling,
        jumpcloud,
        supabase,
        vercel,
        cloudflare,
        netlify,
        render,
        digitalocean,
        mongodb_atlas,
    ) = tokio::join!(
        entra::probes(&target.entra, scope),
        okta::probes(&target.okta, scope),
        rippling::probes(&target.rippling, scope),
        jumpcloud::probes(&target.jumpcloud, scope),
        supabase::probes(&target.supabase, scope),
        vercel::probes(&target.vercel, scope),
        cloudflare::probes(&target.cloudflare, scope),
        netlify::probes(&target.netlify, scope),
        Box::pin(render::probes(&target.render, scope, paused)),
        Box::pin(digitalocean::probes(&target.digitalocean, scope, paused)),
        Box::pin(mongodb_atlas::probes(&target.mongodb_atlas, scope, paused)),
    );
    let mut probes = Vec::new();
    probes.extend(entra);
    probes.extend(okta);
    probes.extend(rippling);
    probes.extend(jumpcloud);
    probes.extend(supabase);
    probes.extend(vercel);
    probes.extend(cloudflare);
    probes.extend(netlify);
    probes.extend(render);
    probes.extend(digitalocean);
    probes.extend(mongodb_atlas);
    probes
}

async fn device_and_scm_probes(target: &Target, scope: Scope<'_>) -> Vec<Probe> {
    let (
        intune,
        jamf_pro,
        kandji,
        fleet,
        personio,
        hibob,
        auth0,
        tailscale,
        sentinelone,
        oci,
        anthropic,
        openai,
        clerk,
        doppler,
        hetzner,
        terraform,
        kubernetes,
        sentry,
        posthog,
        notion,
        confluence,
        zendesk,
        azure_devops,
        bitbucket,
        gitlab,
        crowdstrike_falcon,
        microsoft_defender_endpoint,
        datadog,
        knowbe4,
    ) = tokio::join!(
        intune::probes(&target.intune, scope),
        jamf_pro::probes(&target.jamf_pro, scope),
        kandji::probes(&target.kandji, scope),
        fleet::probes(&target.fleet, scope),
        personio::probes(&target.personio, scope),
        hibob::probes(&target.hibob, scope),
        auth0::probes(&target.auth0, scope),
        tailscale::probes(&target.tailscale, scope),
        sentinelone::probes(&target.sentinelone, scope),
        oci::probes(&target.oci, scope),
        anthropic::probes(&target.anthropic, scope),
        openai::probes(&target.openai, scope),
        clerk::probes(&target.clerk, scope),
        doppler::probes(&target.doppler, scope),
        hetzner::probes(&target.hetzner, scope),
        terraform::probes(&target.terraform, scope),
        kubernetes::probes(&target.kubernetes, scope),
        sentry::probes(&target.sentry, scope),
        posthog::probes(&target.posthog, scope),
        notion::probes(&target.notion, scope),
        confluence::probes(&target.confluence, scope),
        zendesk::probes(&target.zendesk, scope),
        azure_devops::probes(&target.azure_devops, scope),
        bitbucket::probes(&target.bitbucket, scope),
        gitlab::probes(&target.gitlab, scope),
        crowdstrike_falcon::probes(&target.crowdstrike_falcon, scope),
        microsoft_defender_endpoint::probes(&target.microsoft_defender_endpoint, scope),
        datadog::probes(&target.datadog, scope),
        knowbe4::probes(&target.knowbe4, scope),
    );
    let mut probes = Vec::new();
    probes.extend(intune);
    probes.extend(jamf_pro);
    probes.extend(kandji);
    probes.extend(fleet);
    probes.extend(personio);
    probes.extend(hibob);
    probes.extend(auth0);
    probes.extend(tailscale);
    probes.extend(sentinelone);
    probes.extend(oci);
    probes.extend(anthropic);
    probes.extend(openai);
    probes.extend(clerk);
    probes.extend(doppler);
    probes.extend(hetzner);
    probes.extend(terraform);
    probes.extend(kubernetes);
    probes.extend(sentry);
    probes.extend(posthog);
    probes.extend(notion);
    probes.extend(confluence);
    probes.extend(zendesk);
    probes.extend(azure_devops);
    probes.extend(bitbucket);
    probes.extend(gitlab);
    probes.extend(crowdstrike_falcon);
    probes.extend(microsoft_defender_endpoint);
    probes.extend(datadog);
    probes.extend(knowbe4);
    probes
}

async fn saas_and_vulnerability_probes(target: &Target, scope: Scope<'_>) -> Vec<Probe> {
    let (
        onepassword,
        pagerduty,
        bamboohr,
        deel,
        jira,
        linear,
        snyk,
        sophos_central,
        snowflake,
        tenable_vm,
        qualys_vmdr,
    ) = tokio::join!(
        onepassword::probes(&target.onepassword, scope),
        pagerduty::probes(&target.pagerduty, scope),
        bamboohr::probes(&target.bamboohr, scope),
        deel::probes(&target.deel, scope),
        jira::probes(&target.jira, scope),
        linear::probes(&target.linear, scope),
        snyk::probes(&target.snyk, scope),
        sophos_central::probes(&target.sophos_central, scope),
        snowflake::probes(&target.snowflake, scope),
        tenable_vm::probes(&target.tenable_vm, scope),
        qualys_vmdr::probes(&target.qualys_vmdr, scope),
    );
    let mut probes = Vec::new();
    probes.extend(onepassword);
    probes.extend(pagerduty);
    probes.extend(bamboohr);
    probes.extend(deel);
    probes.extend(jira);
    probes.extend(linear);
    probes.extend(snyk);
    probes.extend(sophos_central);
    probes.extend(snowflake);
    probes.extend(tenable_vm);
    probes.extend(qualys_vmdr);
    probes
}

async fn host_and_database_probes(
    target: &Target,
    pool: Option<&PgPool>,
    scope: Scope<'_>,
    issuer: Option<&str>,
) -> Vec<Probe> {
    let (workspaces, evidence, scanner, backup, clock, role, operator) = tokio::join!(
        database::connector_workspaces(pool, target, scope),
        evidence::directory(
            target.evidence_directory.as_deref(),
            target.thresholds.min_free_mebibytes,
        ),
        malware_scanner::answers(&target.malware_scanner),
        backup::nightly(target.backup_status.as_deref()),
        database::clock_skew(pool, target.thresholds.clock_skew_seconds),
        database::role(pool),
        database::active_operator(pool, scope.workspace(), issuer, target.public_demo),
    );
    let mut probes = workspaces;
    probes.push(evidence);
    probes.extend(scanner);
    probes.extend(backup);
    probes.push(clock);
    probes.extend(role);
    probes.push(operator);
    probes
}

/// Runs every probe once, concurrently, and returns them in a fixed order.
///
/// Sub-groups are heap-boxed so debug builds keep each async coroutine frame well under the
/// default 2 MiB thread stack limit.
pub(crate) async fn run(target: &Target, pool: Option<&PgPool>, scope: Scope<'_>) -> Report {
    let issuer = match &target.oidc {
        Setup::Ready(settings) => Some(settings.issuer()),
        _ => None,
    };
    // Fail closed whenever active `production` identity cannot be confirmed (missing pool, DB
    // error, pre-0157 database, staged pending restore, or unassisted clone fingerprint drift).
    let paused = match pool {
        Some(pool) => crate::installation_identity::is_paused_for_check(pool, &target.origin)
            .await
            .unwrap_or(true),
        None => true,
    };
    let (core, identity, devices, saas, host) = tokio::join!(
        Box::pin(core_and_cloud_probes(target, pool, scope, paused)),
        Box::pin(identity_and_platform_probes(target, scope, paused)),
        Box::pin(device_and_scm_probes(target, scope)),
        Box::pin(saas_and_vulnerability_probes(target, scope)),
        Box::pin(host_and_database_probes(target, pool, scope, issuer)),
    );
    let mut probes =
        Vec::with_capacity(core.len() + identity.len() + devices.len() + saas.len() + host.len());
    probes.extend(core);
    probes.extend(identity);
    probes.extend(devices);
    probes.extend(saas);
    probes.extend(host);
    Report::new(probes)
}

const FIX_CONFIGURATION: &str =
    "Fix the configuration problem reported by the offline check, then run this check again.";
