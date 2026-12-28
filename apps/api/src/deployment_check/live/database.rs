use chrono::{DateTime, TimeDelta, Utc};
use open_compliance_connectors::token_account::TokenAccount;
use sqlx::PgPool;

use crate::access::DEMO_WORKSPACE;

use super::super::database::{BroadRole, broad_role};
use super::{ConnectorSetup, Probe, ProbeId, Scope, Setup, Target, Threshold};

const MILLISECONDS_PER_SECOND: i64 = 1000;

const DATABASE_UNAVAILABLE: &str =
    "The database could not be read. Fix the database connection first.";

/// Measures the database clock against this host's clock.
pub(super) async fn clock_skew(pool: Option<&PgPool>, maximum_seconds: Threshold) -> Probe {
    match measure_skew(pool).await {
        Some(skew) => assess_skew(skew, maximum_seconds),
        None => Probe::skipped(
            ProbeId::ClockSkew,
            "database_unavailable",
            DATABASE_UNAVAILABLE,
        ),
    }
}

async fn measure_skew(pool: Option<&PgPool>) -> Option<TimeDelta> {
    let pool = pool?;
    let before = Utc::now();
    let database: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await
        .ok()?;
    let after = Utc::now();
    Some(database - (before + (after - before) / 2))
}

pub(super) fn assess_skew(skew: TimeDelta, maximum_seconds: Threshold) -> Probe {
    let mut probe = match maximum_seconds {
        Threshold::Invalid => Probe::failed(
            ProbeId::ClockSkew,
            "invalid_setting",
            "Set OPEN_COMPLIANCE_PREFLIGHT_CLOCK_SKEW_SECONDS to a whole number of seconds.",
        ),
        Threshold::Value(maximum)
            if i64::try_from(maximum)
                .ok()
                .and_then(|seconds| seconds.checked_mul(MILLISECONDS_PER_SECOND))
                .is_some_and(|limit| skew.num_milliseconds().abs() > limit) =>
        {
            Probe::failed(
                ProbeId::ClockSkew,
                "clock_skew_exceeded",
                "The database clock differs from this host's clock by more than the configured limit. Synchronise both with a time server.",
            )
        }
        Threshold::Value(_) => Probe::ok(ProbeId::ClockSkew, "clock_in_sync"),
        Threshold::Unset => {
            let mut probe = Probe::ok(ProbeId::ClockSkew, "clock_in_sync");
            probe.hint = Some(
                "No limit is set, so the measured difference is shown for information. Set OPEN_COMPLIANCE_PREFLIGHT_CLOCK_SKEW_SECONDS to fail when it grows.",
            );
            probe
        }
    };
    probe.clock_skew_seconds = Some(skew.num_seconds());
    probe
}

const BUNDLED_SUPERUSER: &str = "The app signs in to the bundled PostgreSQL as its superuser, which new installs no longer do. After a backup, stop the app, run scripts/restrict-database-role.sh on the server and start the app again. Data and password stay the same. The self-hosting guide has the steps and the way back.";
const BROAD_ROLE: &str = "The app's database role is a superuser or may create other roles, which the app does not need. Let the app sign in with a role that owns its database and has no further rights, except creating databases for the copy before an update.";

/// Warns when the app's database role has more rights than it needs. An ordinary role has no probe,
/// and neither has a database that cannot be read: the clock probe says so.
pub(super) async fn role(pool: Option<&PgPool>) -> Option<Probe> {
    let (code, hint) = match broad_role(pool?).await.ok()?? {
        BroadRole::BundledSuperuser => ("database_role_bundled_superuser", BUNDLED_SUPERUSER),
        BroadRole::Superuser | BroadRole::MayCreateRoles => ("database_role_broad", BROAD_ROLE),
    };
    Some(Probe::warning(ProbeId::DatabaseRole, code, hint))
}

/// Checks that someone can sign in as an operator: at least one operator exists and, under
/// OIDC, at least one of them has a linked identity at the configured issuer.
pub(super) async fn active_operator(
    pool: Option<&PgPool>,
    workspace: Option<&str>,
    issuer: Option<&str>,
    public_demo: bool,
) -> Probe {
    if public_demo {
        return Probe::skipped(
            ProbeId::ActiveOperator,
            "public_demo",
            "The public demo has no sign-in, so there are no operators to check.",
        );
    }
    let Some(pool) = pool else {
        return Probe::skipped(
            ProbeId::ActiveOperator,
            "database_unavailable",
            DATABASE_UNAVAILABLE,
        );
    };
    let counts: Result<(i64, i64), sqlx::Error> = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE EXISTS (
             SELECT 1 FROM oidc_identities identity
             WHERE identity.workspace_id = member.workspace_id
               AND identity.member_id = member.member_id
               AND identity.issuer = $3))
         FROM workspace_members member
         WHERE member.role = 'operator' AND member.workspace_id <> $1
           AND ($2::text IS NULL OR member.workspace_id = $2)",
    )
    .bind(DEMO_WORKSPACE)
    .bind(workspace)
    .bind(issuer)
    .fetch_one(pool)
    .await;
    match (counts, issuer) {
        (Err(_), _) => Probe::skipped(
            ProbeId::ActiveOperator,
            "database_unavailable",
            DATABASE_UNAVAILABLE,
        ),
        (Ok((0, _)), _) => Probe::failed(
            ProbeId::ActiveOperator,
            "no_active_operator",
            "No workspace operator was found. Issue access with: open-compliance-api issue-access <workspace> <member> operator",
        ),
        (Ok((_, 0)), Some(_)) => Probe::failed(
            ProbeId::ActiveOperator,
            "operator_not_linked",
            "No operator is linked to an identity at the configured issuer. Link one with: open-compliance-api link-oidc-identity <workspace> <member> <subject> operator",
        ),
        (Ok(_), _) => Probe::ok(ProbeId::ActiveOperator, "operator_present"),
    }
}

/// Checks that the workspace each enabled connector writes to exists.
pub(super) async fn connector_workspaces(
    pool: Option<&PgPool>,
    target: &Target,
    scope: Scope<'_>,
) -> Vec<Probe> {
    let github = match &target.github {
        ConnectorSetup::Ready(connection) => Some(connection.workspace()),
        _ => None,
    };
    let google = match &target.google {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let prowler = match &target.prowler_workspace {
        Setup::Ready(workspace) => Some(workspace.as_str()),
        _ => None,
    };
    let azure = match &target.azure {
        ConnectorSetup::Ready(config) => Some(config.workspace.as_str()),
        _ => None,
    };
    let entra = match &target.entra {
        ConnectorSetup::Ready(config) => Some(config.workspace.as_str()),
        _ => None,
    };
    let okta = match &target.okta {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let rippling = match &target.rippling {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let jumpcloud = match &target.jumpcloud {
        ConnectorSetup::Ready(config) => config.workspace(),
        _ => None,
    };
    let supabase = match &target.supabase {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let vercel = match &target.vercel {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let cloudflare = match &target.cloudflare {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let netlify = match &target.netlify {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let render = match &target.render {
        ConnectorSetup::Ready(config) => config.workspace(),
        _ => None,
    };
    let digitalocean = match &target.digitalocean {
        ConnectorSetup::Ready(config) => config.workspace(),
        _ => None,
    };
    let mongodb_atlas = match &target.mongodb_atlas {
        ConnectorSetup::Ready(config) => config.workspace(),
        _ => None,
    };
    let intune = match &target.intune {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let jamf_pro = match &target.jamf_pro {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let kandji = match &target.kandji {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let fleet = match &target.fleet {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let personio = match &target.personio {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let hibob = match &target.hibob {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let auth0 = match &target.auth0 {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let tailscale = match &target.tailscale {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let sentinelone = match &target.sentinelone {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let oci = match &target.oci {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let anthropic = match &target.anthropic {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let openai = match &target.openai {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let clerk = match &target.clerk {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let doppler = match &target.doppler {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let hetzner = match &target.hetzner {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let terraform = match &target.terraform {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let kubernetes = match &target.kubernetes {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let sentry = match &target.sentry {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let posthog = match &target.posthog {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let notion = match &target.notion {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let confluence = match &target.confluence {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let zendesk = match &target.zendesk {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let azure_devops = match &target.azure_devops {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let bitbucket = match &target.bitbucket {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let gitlab = match &target.gitlab {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let crowdstrike_falcon = match &target.crowdstrike_falcon {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let microsoft_defender_endpoint = match &target.microsoft_defender_endpoint {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let datadog = match &target.datadog {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let knowbe4 = match &target.knowbe4 {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let onepassword = match &target.onepassword {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let pagerduty = match &target.pagerduty {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let bamboohr = match &target.bamboohr {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let deel = match &target.deel {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let jira = match &target.jira {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let linear = match &target.linear {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let snyk = match &target.snyk {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let sophos_central = match &target.sophos_central {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let snowflake = match &target.snowflake {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let tenable_vm = match &target.tenable_vm {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let qualys_vmdr = match &target.qualys_vmdr {
        ConnectorSetup::Ready(config) => Some(config.workspace()),
        _ => None,
    };
    let mut probes = Vec::new();
    for (id, workspace) in [
        (ProbeId::GithubWorkspace, github),
        (ProbeId::GoogleWorkspace, google),
        (ProbeId::ProwlerWorkspace, prowler),
        (ProbeId::AzureWorkspace, azure),
        (ProbeId::EntraWorkspace, entra),
        (ProbeId::OktaWorkspace, okta),
        (ProbeId::RipplingWorkspace, rippling),
        (ProbeId::JumpcloudWorkspace, jumpcloud),
        (ProbeId::SupabaseWorkspace, supabase),
        (ProbeId::VercelWorkspace, vercel),
        (ProbeId::CloudflareWorkspace, cloudflare),
        (ProbeId::NetlifyWorkspace, netlify),
        (ProbeId::RenderWorkspace, render),
        (ProbeId::DigitaloceanWorkspace, digitalocean),
        (ProbeId::MongodbAtlasWorkspace, mongodb_atlas),
        (ProbeId::IntuneWorkspace, intune),
        (ProbeId::JamfProWorkspace, jamf_pro),
        (ProbeId::KandjiWorkspace, kandji),
        (ProbeId::FleetWorkspace, fleet),
        (ProbeId::PersonioWorkspace, personio),
        (ProbeId::HibobWorkspace, hibob),
        (ProbeId::Auth0Workspace, auth0),
        (ProbeId::TailscaleWorkspace, tailscale),
        (ProbeId::SentineloneWorkspace, sentinelone),
        (ProbeId::OciWorkspace, oci),
        (ProbeId::AnthropicWorkspace, anthropic),
        (ProbeId::OpenaiWorkspace, openai),
        (ProbeId::ClerkWorkspace, clerk),
        (ProbeId::DopplerWorkspace, doppler),
        (ProbeId::HetznerWorkspace, hetzner),
        (ProbeId::TerraformWorkspace, terraform),
        (ProbeId::KubernetesWorkspace, kubernetes),
        (ProbeId::SentryWorkspace, sentry),
        (ProbeId::PosthogWorkspace, posthog),
        (ProbeId::NotionWorkspace, notion),
        (ProbeId::ConfluenceWorkspace, confluence),
        (ProbeId::ZendeskWorkspace, zendesk),
        (ProbeId::AzureDevopsWorkspace, azure_devops),
        (ProbeId::BitbucketWorkspace, bitbucket),
        (ProbeId::GitlabWorkspace, gitlab),
        (ProbeId::CrowdstrikeFalconWorkspace, crowdstrike_falcon),
        (
            ProbeId::MicrosoftDefenderEndpointWorkspace,
            microsoft_defender_endpoint,
        ),
        (ProbeId::DatadogWorkspace, datadog),
        (ProbeId::Knowbe4Workspace, knowbe4),
        (ProbeId::OnepasswordWorkspace, onepassword),
        (ProbeId::PagerdutyWorkspace, pagerduty),
        (ProbeId::BamboohrWorkspace, bamboohr),
        (ProbeId::DeelWorkspace, deel),
        (ProbeId::JiraWorkspace, jira),
        (ProbeId::LinearWorkspace, linear),
        (ProbeId::SnykWorkspace, snyk),
        (ProbeId::SophosCentralWorkspace, sophos_central),
        (ProbeId::SnowflakeWorkspace, snowflake),
        (ProbeId::TenableVmWorkspace, tenable_vm),
        (ProbeId::QualysVmdrWorkspace, qualys_vmdr),
    ] {
        if let Some(workspace) = workspace.filter(|workspace| scope.includes(workspace)) {
            probes.push(workspace_resolves(pool, id, workspace).await);
        }
    }
    probes
}

pub(super) async fn workspace_resolves(
    pool: Option<&PgPool>,
    id: ProbeId,
    workspace: &str,
) -> Probe {
    let Some(pool) = pool else {
        return Probe::skipped(id, "database_unavailable", DATABASE_UNAVAILABLE);
    };
    match sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM workspaces WHERE id = $1)")
        .bind(workspace)
        .fetch_one(pool)
        .await
    {
        Ok(true) => Probe::ok(id, "workspace_exists"),
        Ok(false) => Probe::failed(
            id,
            "workspace_missing",
            "The workspace configured for this connector does not exist, so its evidence would have nowhere to go. Correct the workspace setting, or create the workspace by issuing operator access to it.",
        ),
        Err(_) => Probe::skipped(id, "database_unavailable", DATABASE_UNAVAILABLE),
    }
}
