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
use serde::Serialize;
use sqlx::PgPool;
use utoipa::ToSchema;

use crate::{
    access::AccessPolicy,
    aws_connector,
    config::setting,
    control_register::prowler,
    github_routes::{self, Connection},
    google_routes,
    oidc_routes::{self, ProviderSettings},
};

mod aws;
mod azure;
pub(crate) mod azure_devops;
pub(crate) mod bamboohr;
pub(crate) mod bitbucket;
pub(crate) mod cloudflare;
pub(crate) mod crowdstrike_falcon;
mod database;
pub(crate) mod datadog;
pub(crate) mod deel;
pub(crate) mod digitalocean;
pub(crate) mod entra;
mod evidence;
mod github;
pub(crate) mod gitlab;
mod google;
mod google_cloud;
pub(crate) mod heroku;
pub(crate) mod intune;
pub(crate) mod jamf_pro;
pub(crate) mod jira;
pub(crate) mod jumpcloud;
pub(crate) mod kandji;
pub(crate) mod knowbe4;
pub(crate) mod linear;
pub(crate) mod microsoft_defender_endpoint;
pub(crate) mod mongodb_atlas;
pub(crate) mod netlify;
mod oidc;
pub(crate) mod okta;
pub(crate) mod onepassword;
pub(crate) mod pagerduty;
pub(crate) mod render;
pub(crate) mod rippling;
pub(crate) mod snyk;
pub(crate) mod supabase;
mod tls;
pub(crate) mod vercel;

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
    HerokuConnection,
    HerokuWorkspace,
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
    TlsCertificate,
    EvidenceDirectory,
    ClockSkew,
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
}

impl Report {
    pub(crate) fn new(probes: Vec<Probe>) -> Self {
        Self {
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
    pub(crate) github: Setup<Connection>,
    pub(crate) google: Setup<Arc<google_routes::Config>>,
    pub(crate) google_cloud: Setup<Arc<crate::google_cloud::Config>>,
    pub(crate) aws: Result<Option<Arc<aws_connector::Config>>, aws_connector::ConfigError>,
    pub(crate) prowler_workspace: Setup<String>,
    pub(crate) azure: Setup<Arc<crate::azure::Config>>,
    pub(crate) entra: ConnectorSetup<Arc<crate::entra::Config>, entra::Issue>,
    pub(crate) okta: ConnectorSetup<Arc<crate::okta_connector::Config>, okta::Issue>,
    pub(crate) rippling: ConnectorSetup<Arc<crate::rippling::Config>, rippling::Issue>,
    pub(crate) jumpcloud: ConnectorSetup<Arc<crate::jumpcloud_connector::Config>, jumpcloud::Issue>,
    pub(crate) supabase: ConnectorSetup<Arc<crate::supabase::Config>, supabase::Issue>,
    pub(crate) vercel: ConnectorSetup<Arc<crate::vercel::Config>, vercel::Issue>,
    pub(crate) cloudflare: ConnectorSetup<Arc<crate::cloudflare::Config>, cloudflare::Issue>,
    pub(crate) netlify: ConnectorSetup<Arc<crate::netlify::Config>, netlify::Issue>,
    pub(crate) heroku: ConnectorSetup<Arc<crate::heroku_connector::Config>, heroku::Issue>,
    pub(crate) render: ConnectorSetup<Arc<crate::render_connector::Config>, render::Issue>,
    pub(crate) digitalocean:
        ConnectorSetup<Arc<crate::digitalocean_connector::Config>, digitalocean::Issue>,
    pub(crate) mongodb_atlas:
        ConnectorSetup<Arc<crate::mongodb_atlas_connector::Config>, mongodb_atlas::Issue>,
    pub(crate) intune: ConnectorSetup<Arc<crate::intune::Config>, intune::Issue>,
    pub(crate) jamf_pro: ConnectorSetup<Arc<crate::jamf_pro::Config>, jamf_pro::Issue>,
    pub(crate) kandji: ConnectorSetup<Arc<crate::kandji::Config>, kandji::Issue>,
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
    pub(crate) evidence_directory: Option<PathBuf>,
    pub(crate) thresholds: Thresholds,
}

impl Target {
    /// Reads the same settings the server reads at startup.
    pub(crate) fn from_environment(policy: &AccessPolicy) -> Self {
        let oidc = oidc_routes::live_provider_settings(policy);
        let shared_oidc = matches!(oidc, Ok(Some(_)));
        Self {
            origin: policy.origin().to_owned(),
            public_demo: policy.public_demo,
            oidc: oidc.into(),
            github: github_routes::configure(policy, shared_oidc).into(),
            google: google_routes::Config::load(policy, shared_oidc).into(),
            google_cloud: crate::google_cloud::Config::load(policy, shared_oidc).into(),
            aws: aws_connector::Config::load(policy.public_demo, shared_oidc),
            prowler_workspace: prowler::configure()
                .map(|scope| scope.map(|scope| scope.workspace().to_owned()))
                .into(),
            azure: crate::azure::Config::load(policy, shared_oidc).into(),
            entra: entra::load(policy, shared_oidc),
            okta: okta::load(policy, shared_oidc),
            rippling: rippling::load(policy, shared_oidc),
            jumpcloud: jumpcloud::load(policy, shared_oidc),
            supabase: supabase::load(policy, shared_oidc),
            vercel: vercel::load(policy, shared_oidc),
            cloudflare: cloudflare::load(policy, shared_oidc),
            netlify: netlify::load(policy, shared_oidc),
            heroku: heroku::load(policy, shared_oidc),
            render: render::load(policy, shared_oidc),
            digitalocean: digitalocean::load(policy, shared_oidc),
            mongodb_atlas: mongodb_atlas::load(policy, shared_oidc),
            intune: intune::load(policy, shared_oidc),
            jamf_pro: jamf_pro::load(policy, shared_oidc),
            kandji: kandji::load(policy, shared_oidc),
            azure_devops: azure_devops::load(policy, shared_oidc),
            bitbucket: bitbucket::load(policy, shared_oidc),
            gitlab: gitlab::load(policy, shared_oidc),
            crowdstrike_falcon: crowdstrike_falcon::load(policy, shared_oidc),
            microsoft_defender_endpoint: microsoft_defender_endpoint::load(policy, shared_oidc),
            datadog: datadog::load(policy, shared_oidc),
            knowbe4: knowbe4::load(policy, shared_oidc),
            onepassword: onepassword::load(policy, shared_oidc),
            pagerduty: pagerduty::load(policy, shared_oidc),
            bamboohr: bamboohr::load(policy, shared_oidc),
            deel: deel::load(policy, shared_oidc),
            jira: jira::load(policy, shared_oidc),
            linear: linear::load(policy, shared_oidc),
            snyk: snyk::load(policy, shared_oidc),
            evidence_directory: setting("OPEN_COMPLIANCE_EVIDENCE_DIRECTORY").map(PathBuf::from),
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

/// Runs every probe once, concurrently, and returns them in a fixed order.
pub(crate) async fn run(target: &Target, pool: Option<&PgPool>, scope: Scope<'_>) -> Report {
    let issuer = match &target.oidc {
        Setup::Ready(settings) => Some(settings.issuer()),
        _ => None,
    };
    let shared_oidc = matches!(target.oidc, Setup::Ready(_));
    // Fail closed whenever active `production` identity cannot be confirmed (missing pool, DB
    // error, pre-0157 database, staged pending restore, or unassisted clone fingerprint drift).
    let paused = match pool {
        Some(pool) => crate::installation_identity::is_paused_for_check(pool, &target.origin)
            .await
            .unwrap_or(true),
        None => true,
    };
    let (
        oidc,
        github,
        google,
        cloud,
        azure,
        aws,
        entra,
        okta,
        mut rippling,
        jumpcloud,
        supabase,
        vercel,
        cloudflare,
        netlify,
        heroku,
        render,
        digitalocean,
        mongodb_atlas,
        intune,
        jamf_pro,
        kandji,
        azure_devops,
        bitbucket,
        gitlab,
        crowdstrike_falcon,
        microsoft_defender_endpoint,
        datadog,
        knowbe4,
        onepassword,
        pagerduty,
        mut bamboohr,
        mut deel,
        jira,
        linear,
        snyk,
        tls,
        evidence,
        clock,
        operator,
        workspaces,
    ) = tokio::join!(
        oidc::probes(&target.oidc),
        github::probes(&target.github, pool, scope, paused),
        google::probes(&target.google, scope, paused),
        google_cloud::probes(
            &target.google_cloud,
            scope,
            target.public_demo,
            shared_oidc,
            paused,
        ),
        azure::probes(&target.azure, scope, paused),
        aws::probes(&target.aws, scope, paused),
        // Entra, Okta, Rippling, JumpCloud, Supabase, Vercel, Cloudflare and Netlify live probes
        // only validate local credential files on disk and never call an external provider, so
        // they keep full scoping and file-readability checks even while collection is paused or no
        // database pool is configured.
        entra::probes(&target.entra, scope),
        okta::probes(&target.okta, scope),
        rippling::probes(&target.rippling, scope),
        jumpcloud::probes(&target.jumpcloud, scope),
        supabase::probes(&target.supabase, scope),
        vercel::probes(&target.vercel, scope),
        cloudflare::probes(&target.cloudflare, scope),
        netlify::probes(&target.netlify, scope),
        heroku::probes(&target.heroku, scope, paused),
        render::probes(&target.render, scope, paused),
        digitalocean::probes(&target.digitalocean, scope, paused),
        mongodb_atlas::probes(&target.mongodb_atlas, scope, paused),
        intune::probes(&target.intune, scope),
        jamf_pro::probes(&target.jamf_pro, scope),
        kandji::probes(&target.kandji, scope),
        azure_devops::probes(&target.azure_devops, scope),
        bitbucket::probes(&target.bitbucket, scope),
        gitlab::probes(&target.gitlab, scope),
        crowdstrike_falcon::probes(&target.crowdstrike_falcon, scope),
        microsoft_defender_endpoint::probes(&target.microsoft_defender_endpoint, scope),
        datadog::probes(&target.datadog, scope),
        knowbe4::probes(&target.knowbe4, scope),
        onepassword::probes(&target.onepassword, scope),
        pagerduty::probes(&target.pagerduty, scope),
        bamboohr::probes(&target.bamboohr, scope),
        deel::probes(&target.deel, scope),
        jira::probes(&target.jira, scope),
        linear::probes(&target.linear, scope),
        snyk::probes(&target.snyk, scope),
        tls::certificate(&target.origin, target.thresholds.tls_warning_days),
        evidence::directory(
            target.evidence_directory.as_deref(),
            target.thresholds.min_free_mebibytes
        ),
        database::clock_skew(pool, target.thresholds.clock_skew_seconds),
        database::active_operator(pool, scope.workspace(), issuer, target.public_demo),
        database::connector_workspaces(pool, target, scope),
    );
    apply_hr_workspace_conflicts(
        &target.rippling,
        &target.bamboohr,
        &target.deel,
        scope,
        &mut rippling,
        &mut bamboohr,
        &mut deel,
    );
    let mut probes = Vec::new();
    probes.extend(oidc);
    probes.push(tls);
    probes.extend(github);
    probes.extend(google);
    probes.extend(cloud);
    probes.extend(azure);
    probes.extend(aws);
    probes.extend(entra);
    probes.extend(okta);
    probes.extend(rippling);
    probes.extend(jumpcloud);
    probes.extend(supabase);
    probes.extend(vercel);
    probes.extend(cloudflare);
    probes.extend(netlify);
    probes.extend(heroku);
    probes.extend(render);
    probes.extend(digitalocean);
    probes.extend(mongodb_atlas);
    probes.extend(intune);
    probes.extend(jamf_pro);
    probes.extend(kandji);
    probes.extend(azure_devops);
    probes.extend(bitbucket);
    probes.extend(gitlab);
    probes.extend(crowdstrike_falcon);
    probes.extend(microsoft_defender_endpoint);
    probes.extend(datadog);
    probes.extend(knowbe4);
    probes.extend(onepassword);
    probes.extend(pagerduty);
    probes.extend(bamboohr);
    probes.extend(deel);
    probes.extend(jira);
    probes.extend(linear);
    probes.extend(snyk);
    probes.extend(workspaces);
    probes.push(evidence);
    probes.push(clock);
    probes.push(operator);
    Report::new(probes)
}

const FIX_CONFIGURATION: &str =
    "Fix the configuration problem reported by the offline check, then run this check again.";

const MULTIPLE_HR_RIPPLING_BAMBOOHR_HINT: &str = "Rippling (OPEN_COMPLIANCE_RIPPLING_*) and BambooHR (OPEN_COMPLIANCE_BAMBOOHR_*) are both configured for this workspace. Only one HR connector may be configured per workspace; remove the unused settings and restart.";
const MULTIPLE_HR_RIPPLING_DEEL_HINT: &str = "Rippling (OPEN_COMPLIANCE_RIPPLING_*) and Deel (OPEN_COMPLIANCE_DEEL_*) are both configured for this workspace. Only one HR connector may be configured per workspace; remove the unused settings and restart.";
const MULTIPLE_HR_BAMBOOHR_DEEL_HINT: &str = "BambooHR (OPEN_COMPLIANCE_BAMBOOHR_*) and Deel (OPEN_COMPLIANCE_DEEL_*) are both configured for this workspace. Only one HR connector may be configured per workspace; remove the unused settings and restart.";
const MULTIPLE_HR_ALL_HINT: &str = "Rippling (OPEN_COMPLIANCE_RIPPLING_*), BambooHR (OPEN_COMPLIANCE_BAMBOOHR_*), and Deel (OPEN_COMPLIANCE_DEEL_*) are all configured for this workspace. Only one HR connector may be configured per workspace; remove the unused settings and restart.";

fn multiple_hr_hint(providers: &[crate::connector_contract::Provider]) -> &'static str {
    use crate::connector_contract::Provider;
    match providers {
        [Provider::Rippling, Provider::Bamboohr] => MULTIPLE_HR_RIPPLING_BAMBOOHR_HINT,
        [Provider::Rippling, Provider::Deel] => MULTIPLE_HR_RIPPLING_DEEL_HINT,
        [Provider::Bamboohr, Provider::Deel] => MULTIPLE_HR_BAMBOOHR_DEEL_HINT,
        _ => MULTIPLE_HR_ALL_HINT,
    }
}

pub(crate) fn apply_hr_workspace_conflicts(
    rippling_setup: &ConnectorSetup<Arc<crate::rippling::Config>, rippling::Issue>,
    bamboohr_setup: &ConnectorSetup<Arc<crate::bamboohr::Config>, bamboohr::Issue>,
    deel_setup: &ConnectorSetup<Arc<crate::deel::Config>, deel::Issue>,
    scope: Scope<'_>,
    rippling_probes: &mut Vec<Probe>,
    bamboohr_probes: &mut Vec<Probe>,
    deel_probes: &mut Vec<Probe>,
) {
    let rippling_ws = match rippling_setup {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let bamboohr_ws = match bamboohr_setup {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let deel_ws = match deel_setup {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let conflicts = open_compliance_hr::hr_workspace_conflicts(rippling_ws, bamboohr_ws, deel_ws);
    if conflicts.is_empty() {
        return;
    }
    let conflict_hint = |workspace: Option<&str>| -> Option<&'static str> {
        let workspace = workspace?;
        if !scope.includes(workspace) {
            return None;
        }
        conflicts
            .iter()
            .find(|(ws, _)| *ws == workspace)
            .map(|(_, providers)| multiple_hr_hint(providers))
    };
    if let Some(hint) = conflict_hint(rippling_ws) {
        *rippling_probes = vec![Probe::failed(
            ProbeId::RipplingConnection,
            "multiple_hr_sources",
            hint,
        )];
    }
    if let Some(hint) = conflict_hint(bamboohr_ws) {
        *bamboohr_probes = vec![Probe::failed(
            ProbeId::BamboohrConnection,
            "multiple_hr_sources",
            hint,
        )];
    }
    if let Some(hint) = conflict_hint(deel_ws) {
        *deel_probes = vec![Probe::failed(
            ProbeId::DeelConnection,
            "multiple_hr_sources",
            hint,
        )];
    }
}
