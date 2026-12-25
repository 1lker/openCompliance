use serde::Serialize;

use crate::{
    configured_evidence_store, github_routes,
    oidc_routes::{self, AuthenticationMode},
    runtime_access_configuration,
};

mod config;
mod connectors;
pub(crate) mod container_health;
mod database;
pub(crate) mod live;
pub(crate) mod recovery;
pub(crate) mod rotation;
mod sealed;
pub(crate) mod sealing;
#[cfg(test)]
mod tests;

use config::{Access, Authentication, OptionalConfiguration};
use connectors::{AsyncConnectorChecks, inspect_async_connectors};
use database::{
    BroadRole, DATABASE_CHECK_TIMEOUT, Database, check_pool, connect, inspect_database,
    inspect_ledger, inspect_role, ledger_error,
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Report {
    deployment_mode: &'static str,
    workspace_signup: &'static str,
    deployment_valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    blocked_setting: Option<&'static str>,
    access: Access,
    authentication: Authentication,
    github: OptionalConfiguration,
    prowler: OptionalConfiguration,
    due_soon_window: OptionalConfiguration,
    /// `OPEN_COMPLIANCE_DATABASE_MAX_CONNECTIONS`.
    database_connections: OptionalConfiguration,
    notifications: OptionalConfiguration,
    google_workspace: OptionalConfiguration,
    google_cloud: OptionalConfiguration,
    slack: OptionalConfiguration,
    evidence_store: OptionalConfiguration,
    database: Database,
    /// Only when the app's role has more rights than it needs. It does not change whether the deployment is ready.
    #[serde(skip_serializing_if = "Option::is_none")]
    database_role: Option<BroadRole>,
    azure: OptionalConfiguration,
    entra: OptionalConfiguration,
    okta: OptionalConfiguration,
    rippling: OptionalConfiguration,
    jumpcloud: OptionalConfiguration,
    supabase: OptionalConfiguration,
    vercel: OptionalConfiguration,
    cloudflare: OptionalConfiguration,
    netlify: OptionalConfiguration,
    render: OptionalConfiguration,
    digitalocean: OptionalConfiguration,
    mongodb_atlas: OptionalConfiguration,
    intune: OptionalConfiguration,
    jamf_pro: OptionalConfiguration,
    kandji: OptionalConfiguration,
    fleet: OptionalConfiguration,
    personio: OptionalConfiguration,
    hibob: OptionalConfiguration,
    auth0: OptionalConfiguration,
    tailscale: OptionalConfiguration,
    sentinelone: OptionalConfiguration,
    oci: OptionalConfiguration,
    anthropic: OptionalConfiguration,
    openai: OptionalConfiguration,
    clerk: OptionalConfiguration,
    doppler: OptionalConfiguration,
    hetzner: OptionalConfiguration,
    terraform: OptionalConfiguration,
    kubernetes: OptionalConfiguration,
    sentry: OptionalConfiguration,
    posthog: OptionalConfiguration,
    notion: OptionalConfiguration,
    confluence: OptionalConfiguration,
    zendesk: OptionalConfiguration,
    encryption_secret: OptionalConfiguration,
    azure_devops: OptionalConfiguration,
    bitbucket: OptionalConfiguration,
    gitlab: OptionalConfiguration,
    crowdstrike_falcon: OptionalConfiguration,
    microsoft_defender_endpoint: OptionalConfiguration,
    datadog: OptionalConfiguration,
    knowbe4: OptionalConfiguration,
    onepassword: OptionalConfiguration,
    pagerduty: OptionalConfiguration,
    bamboohr: OptionalConfiguration,
    deel: OptionalConfiguration,
    jira: OptionalConfiguration,
    linear: OptionalConfiguration,
    snyk: OptionalConfiguration,
    sophos_central: OptionalConfiguration,
    snowflake: OptionalConfiguration,
    tenable_vm: OptionalConfiguration,
    qualys_vmdr: OptionalConfiguration,
    /// The release this binary belongs to; it does not change whether the deployment is ready.
    version: &'static str,
}

impl Report {
    pub(crate) fn ready(&self) -> bool {
        self.deployment_valid
            && matches!(self.access, Access::Valid)
            && matches!(
                self.authentication,
                Authentication::Preview | Authentication::OidcConfigured
            )
            && self.github.valid()
            && self.prowler.valid()
            && self.due_soon_window.valid()
            && self.database_connections.valid()
            && self.notifications.valid()
            && self.google_workspace.valid()
            && self.google_cloud.valid()
            && self.slack.valid()
            && self.azure.valid()
            && self.entra.valid()
            && self.okta.valid()
            && self.rippling.valid()
            && self.jumpcloud.valid()
            && self.supabase.valid()
            && self.vercel.valid()
            && self.cloudflare.valid()
            && self.netlify.valid()
            && self.render.valid()
            && self.digitalocean.valid()
            && self.mongodb_atlas.valid()
            && self.intune.valid()
            && self.jamf_pro.valid()
            && self.kandji.valid()
            && self.fleet.valid()
            && self.personio.valid()
            && self.hibob.valid()
            && self.auth0.valid()
            && self.tailscale.valid()
            && self.sentinelone.valid()
            && self.oci.valid()
            && self.anthropic.valid()
            && self.openai.valid()
            && self.clerk.valid()
            && self.doppler.valid()
            && self.hetzner.valid()
            && self.terraform.valid()
            && self.kubernetes.valid()
            && self.sentry.valid()
            && self.posthog.valid()
            && self.notion.valid()
            && self.confluence.valid()
            && self.zendesk.valid()
            && self.encryption_secret.valid()
            && self.azure_devops.valid()
            && self.bitbucket.valid()
            && self.gitlab.valid()
            && self.crowdstrike_falcon.valid()
            && self.microsoft_defender_endpoint.valid()
            && self.datadog.valid()
            && self.knowbe4.valid()
            && self.onepassword.valid()
            && self.pagerduty.valid()
            && self.bamboohr.valid()
            && self.deel.valid()
            && self.jira.valid()
            && self.linear.valid()
            && self.snyk.valid()
            && self.sophos_central.valid()
            && self.snowflake.valid()
            && self.tenable_vm.valid()
            && self.qualys_vmdr.valid()
            && self.evidence_store.valid()
            && matches!(self.database, Database::Current)
    }
}

/// The offline report followed by the live probes. The offline fields keep their order and
/// values, so the output starts with exactly what `inspect` prints.
#[derive(Serialize)]
pub(crate) struct LiveOutput {
    #[serde(flatten)]
    offline: Report,
    /// Absent when the access configuration is invalid and no target could be probed.
    #[serde(skip_serializing_if = "Option::is_none")]
    live: Option<live::Report>,
}

impl LiveOutput {
    pub(crate) fn ready(&self) -> bool {
        self.offline.ready() && self.live.as_ref().is_some_and(|live| live.ready)
    }
}

pub(crate) async fn inspect_live() -> LiveOutput {
    let offline = inspect().await;
    let live = match runtime_access_configuration() {
        Ok(runtime) => {
            let target = live::Target::from_environment(&runtime.policy);
            let pool = check_pool();
            Some(live::run(&target, pool.as_ref(), live::Scope::Installation).await)
        }
        Err(_) => None,
    };
    LiveOutput { offline, live }
}

pub(crate) async fn inspect() -> Report {
    let (access, mut authentication, github, google_workspace, google_cloud, check_preview_policy) =
        match runtime_access_configuration() {
            Ok(runtime) if runtime.seed_example => (
                Access::Valid,
                Authentication::ApprovalExample,
                OptionalConfiguration::Disabled,
                OptionalConfiguration::Disabled,
                OptionalConfiguration::Disabled,
                true,
            ),
            Ok(runtime) => match oidc_routes::check_configuration(&runtime.policy) {
                Ok(mode) => {
                    let oidc = live::SHARED_OIDC;
                    let implicit_preview =
                        matches!(mode, AuthenticationMode::Preview { explicit: false })
                            && !runtime.policy.public_demo;
                    (
                        Access::Valid,
                        if matches!(mode, AuthenticationMode::Oidc) {
                            Authentication::OidcConfigured
                        } else {
                            Authentication::Preview
                        },
                        OptionalConfiguration::github(github_routes::configure(
                            &runtime.policy,
                            oidc,
                        ))
                        .await,
                        OptionalConfiguration::from_result(crate::google_routes::Config::load(
                            &runtime.policy,
                            oidc,
                        )),
                        OptionalConfiguration::from_result(crate::google_cloud::Config::load(
                            &runtime.policy,
                            oidc,
                        )),
                        implicit_preview,
                    )
                }
                Err(_) => (
                    Access::Valid,
                    Authentication::Invalid,
                    OptionalConfiguration::NotChecked,
                    OptionalConfiguration::NotChecked,
                    OptionalConfiguration::NotChecked,
                    false,
                ),
            },
            Err(_) => (
                Access::Invalid,
                Authentication::NotChecked,
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
                false,
            ),
        };
    let azure = match runtime_access_configuration() {
        Ok(runtime) if runtime.seed_example => OptionalConfiguration::Disabled,
        Ok(runtime) => match oidc_routes::check_configuration(&runtime.policy) {
            Ok(_) => OptionalConfiguration::from_result(crate::azure::Config::load(
                &runtime.policy,
                live::SHARED_OIDC,
            )),
            Err(_) => OptionalConfiguration::NotChecked,
        },
        Err(_) => OptionalConfiguration::NotChecked,
    };
    let prowler = OptionalConfiguration::from_result(crate::control_register::prowler::configure());
    let due_soon_window = OptionalConfiguration::from_result(crate::my_work::configure());
    let database_connections =
        OptionalConfiguration::from_result(crate::runtime_config::check_database_connections());
    // Only the notification settings: the origin and the due-soon window are reported above.
    let notifications = OptionalConfiguration::from_result(
        crate::notifications::config::configure_with(&crate::config::setting, "", None),
    );
    let slack = match runtime_access_configuration() {
        Ok(runtime) if runtime.seed_example => OptionalConfiguration::Disabled,
        Ok(runtime) => match oidc_routes::check_configuration(&runtime.policy) {
            Ok(_) => OptionalConfiguration::from_result(crate::slack_connector::Config::load(
                &runtime.policy,
                live::SHARED_OIDC,
            )),
            Err(_) => OptionalConfiguration::NotChecked,
        },
        Err(_) => OptionalConfiguration::NotChecked,
    };
    let AsyncConnectorChecks {
        entra,
        okta,
        rippling,
        jumpcloud,
        supabase,
        vercel,
        cloudflare,
        netlify,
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
        crowdstrike_falcon,
        microsoft_defender_endpoint,
        datadog,
        knowbe4,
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
    } = inspect_async_connectors().await;
    let (render, digitalocean, mongodb_atlas) = match runtime_access_configuration() {
        Ok(runtime) if runtime.seed_example => (
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
        ),
        Ok(runtime) => match oidc_routes::check_configuration(&runtime.policy) {
            Ok(_) => {
                let oidc = live::SHARED_OIDC;
                (
                    OptionalConfiguration::from_result(crate::render_connector::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::from_result(
                        crate::digitalocean_connector::Config::load(&runtime.policy, oidc),
                    ),
                    OptionalConfiguration::from_result(
                        crate::mongodb_atlas_connector::Config::load(&runtime.policy, oidc),
                    ),
                )
            }
            Err(_) => (
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
            ),
        },
        Err(_) => (
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
        ),
    };
    let encryption_secret =
        OptionalConfiguration::from_result(open_compliance_core::server_secret::configure());
    let (azure_devops, bitbucket, gitlab) = match runtime_access_configuration() {
        Ok(runtime) if runtime.seed_example => (
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
        ),
        Ok(runtime) => match oidc_routes::check_configuration(&runtime.policy) {
            Ok(_) => {
                let oidc = live::SHARED_OIDC;
                (
                    OptionalConfiguration::from_result(crate::azure_devops::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::from_result(crate::bitbucket::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::from_result(crate::gitlab::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                )
            }
            Err(_) => (
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
            ),
        },
        Err(_) => (
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
        ),
    };
    let evidence_store = OptionalConfiguration::from_result(configured_evidence_store());
    let deployment = crate::deployment::Settings::read();
    let (database, preview_blocked, saved_setting) = tokio::time::timeout(
        DATABASE_CHECK_TIMEOUT,
        inspect_database(check_preview_policy, deployment.mode == "multi"),
    )
    .await
    .unwrap_or((Database::Unavailable, false, None));
    let database_role = tokio::time::timeout(DATABASE_CHECK_TIMEOUT, inspect_role())
        .await
        .ok()
        .flatten();
    let blocked_setting = if deployment.mode == "multi" {
        crate::deployment::bound_connector_setting().or(saved_setting)
    } else {
        None
    };
    if preview_blocked {
        authentication = Authentication::Invalid;
    }
    Report {
        deployment_mode: deployment.mode,
        workspace_signup: deployment.signup,
        deployment_valid: blocked_setting.is_none() && deployment.validate().is_ok(),
        blocked_setting,
        access,
        authentication,
        github,
        prowler,
        due_soon_window,
        database_connections,
        notifications,
        google_workspace,
        google_cloud,
        slack,
        evidence_store,
        database,
        database_role,
        azure,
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
        encryption_secret,
        azure_devops,
        bitbucket,
        gitlab,
        crowdstrike_falcon,
        microsoft_defender_endpoint,
        datadog,
        knowbe4,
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
        version: open_compliance_core::release::release(),
    }
}
