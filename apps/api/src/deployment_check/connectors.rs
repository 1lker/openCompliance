use open_compliance_connectors::token_account::TokenAccount;

use super::OptionalConfiguration;
use crate::{oidc_routes, runtime_access_configuration};

/// The file the settings of a connector name for its token.
fn token_file<A: TokenAccount>(account: &A) -> String {
    account
        .token_file()
        .map(|path| path.display().to_string())
        .unwrap_or_default()
}

pub(super) struct AsyncConnectorChecks {
    pub(super) entra: OptionalConfiguration,
    pub(super) okta: OptionalConfiguration,
    pub(super) rippling: OptionalConfiguration,
    pub(super) jumpcloud: OptionalConfiguration,
    pub(super) supabase: OptionalConfiguration,
    pub(super) vercel: OptionalConfiguration,
    pub(super) cloudflare: OptionalConfiguration,
    pub(super) netlify: OptionalConfiguration,
    pub(super) intune: OptionalConfiguration,
    pub(super) jamf_pro: OptionalConfiguration,
    pub(super) kandji: OptionalConfiguration,
    pub(super) fleet: OptionalConfiguration,
    pub(super) personio: OptionalConfiguration,
    pub(super) hibob: OptionalConfiguration,
    pub(super) auth0: OptionalConfiguration,
    pub(super) tailscale: OptionalConfiguration,
    pub(super) sentinelone: OptionalConfiguration,
    pub(super) oci: OptionalConfiguration,
    pub(super) anthropic: OptionalConfiguration,
    pub(super) openai: OptionalConfiguration,
    pub(super) clerk: OptionalConfiguration,
    pub(super) doppler: OptionalConfiguration,
    pub(super) hetzner: OptionalConfiguration,
    pub(super) terraform: OptionalConfiguration,
    pub(super) kubernetes: OptionalConfiguration,
    pub(super) sentry: OptionalConfiguration,
    pub(super) posthog: OptionalConfiguration,
    pub(super) notion: OptionalConfiguration,
    pub(super) confluence: OptionalConfiguration,
    pub(super) zendesk: OptionalConfiguration,
    pub(super) crowdstrike_falcon: OptionalConfiguration,
    pub(super) microsoft_defender_endpoint: OptionalConfiguration,
    pub(super) datadog: OptionalConfiguration,
    pub(super) knowbe4: OptionalConfiguration,
    pub(super) onepassword: OptionalConfiguration,
    pub(super) pagerduty: OptionalConfiguration,
    pub(super) bamboohr: OptionalConfiguration,
    pub(super) deel: OptionalConfiguration,
    pub(super) jira: OptionalConfiguration,
    pub(super) linear: OptionalConfiguration,
    pub(super) snyk: OptionalConfiguration,
    pub(super) sophos_central: OptionalConfiguration,
    pub(super) snowflake: OptionalConfiguration,
    pub(super) tenable_vm: OptionalConfiguration,
    pub(super) qualys_vmdr: OptionalConfiguration,
}

impl AsyncConnectorChecks {
    fn all(state: OptionalConfiguration) -> Self {
        Self {
            entra: state,
            okta: state,
            rippling: state,
            jumpcloud: state,
            supabase: state,
            vercel: state,
            cloudflare: state,
            netlify: state,
            intune: state,
            jamf_pro: state,
            kandji: state,
            fleet: state,
            personio: state,
            hibob: state,
            auth0: state,
            tailscale: state,
            sentinelone: state,
            oci: state,
            anthropic: state,
            openai: state,
            clerk: state,
            doppler: state,
            hetzner: state,
            terraform: state,
            kubernetes: state,
            sentry: state,
            posthog: state,
            notion: state,
            confluence: state,
            zendesk: state,
            crowdstrike_falcon: state,
            microsoft_defender_endpoint: state,
            datadog: state,
            knowbe4: state,
            onepassword: state,
            pagerduty: state,
            bamboohr: state,
            deel: state,
            jira: state,
            linear: state,
            snyk: state,
            sophos_central: state,
            snowflake: state,
            tenable_vm: state,
            qualys_vmdr: state,
        }
    }
}

pub(super) async fn inspect_async_connectors() -> AsyncConnectorChecks {
    match runtime_access_configuration() {
        Ok(runtime) if runtime.seed_example => {
            AsyncConnectorChecks::all(OptionalConfiguration::Disabled)
        }
        Ok(runtime) => match oidc_routes::check_configuration(&runtime.policy) {
            Ok(_) => {
                let oidc = super::live::SHARED_OIDC;
                let (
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
                ) = tokio::join!(
                    OptionalConfiguration::entra(crate::entra::Config::load(&runtime.policy, oidc)),
                    OptionalConfiguration::okta(crate::okta_connector::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::rippling(crate::rippling::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::jumpcloud(crate::jumpcloud_connector::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::token_connector(
                        crate::supabase::Config::load(&runtime.policy, oidc),
                        token_file,
                        |raw| crate::supabase::client::Token::new(raw).is_some(),
                    ),
                    OptionalConfiguration::token_connector(
                        crate::vercel::Config::load(&runtime.policy, oidc),
                        token_file,
                        |raw| crate::vercel::client::Token::new(raw).is_some(),
                    ),
                    OptionalConfiguration::token_connector(
                        crate::cloudflare::Config::load(&runtime.policy, oidc),
                        token_file,
                        |raw| crate::cloudflare::client::Token::new(raw).is_some(),
                    ),
                    OptionalConfiguration::token_connector(
                        crate::netlify::Config::load(&runtime.policy, oidc),
                        token_file,
                        |raw| crate::netlify::client::Token::new(raw).is_some(),
                    ),
                    OptionalConfiguration::intune(crate::intune::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::jamf_pro(crate::jamf_pro::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::kandji(crate::kandji::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::fleet(
                        crate::fleet::Config::load(&runtime.policy, oidc,)
                    ),
                    OptionalConfiguration::personio(crate::personio::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::hibob(
                        crate::hibob::Config::load(&runtime.policy, oidc,)
                    ),
                    OptionalConfiguration::auth0(
                        crate::auth0::Config::load(&runtime.policy, oidc,)
                    ),
                    OptionalConfiguration::tailscale(crate::tailscale::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::sentinelone(crate::sentinelone::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::oci(crate::oci::Config::load(&runtime.policy, oidc,)),
                    OptionalConfiguration::anthropic(crate::anthropic::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::openai(crate::openai::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::clerk(crate::clerk::Config::load(&runtime.policy, oidc)),
                    OptionalConfiguration::doppler(crate::doppler::Config::load(
                        &runtime.policy,
                        oidc
                    )),
                    OptionalConfiguration::hetzner(crate::hetzner::Config::load(
                        &runtime.policy,
                        oidc
                    )),
                    OptionalConfiguration::terraform(crate::terraform::Config::load(
                        &runtime.policy,
                        oidc
                    )),
                    OptionalConfiguration::kubernetes(crate::kubernetes::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::sentry(crate::sentry::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::posthog(crate::posthog::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::notion(crate::notion::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::confluence(crate::confluence::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::zendesk(crate::zendesk::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::crowdstrike_falcon(
                        crate::crowdstrike_falcon::Config::load(&runtime.policy, oidc),
                    ),
                    OptionalConfiguration::microsoft_defender_endpoint(
                        crate::microsoft_defender_endpoint::Config::load(&runtime.policy, oidc),
                    ),
                    OptionalConfiguration::datadog(crate::datadog::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::knowbe4(crate::knowbe4::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::onepassword(crate::onepassword::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::pagerduty(crate::pagerduty_connector::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::bamboohr(crate::bamboohr::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::deel(crate::deel::Config::load(&runtime.policy, oidc)),
                    OptionalConfiguration::jira(crate::jira::Config::load(&runtime.policy, oidc)),
                    OptionalConfiguration::linear(crate::linear::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::snyk(crate::snyk::Config::load(&runtime.policy, oidc)),
                    OptionalConfiguration::sophos_central(crate::sophos_central::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::snowflake(crate::snowflake::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::tenable_vm(crate::tenable_vm::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::qualys_vmdr(crate::qualys_vmdr::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                );
                AsyncConnectorChecks {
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
                }
            }
            Err(_) => AsyncConnectorChecks::all(OptionalConfiguration::NotChecked),
        },
        Err(_) => AsyncConnectorChecks::all(OptionalConfiguration::NotChecked),
    }
}
