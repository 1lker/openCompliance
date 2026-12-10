use super::OptionalConfiguration;
use crate::{
    oidc_routes::{self, AuthenticationMode},
    runtime_access_configuration,
};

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
        }
    }
}

pub(super) async fn inspect_async_connectors() -> AsyncConnectorChecks {
    match runtime_access_configuration() {
        Ok(runtime) if runtime.seed_example => {
            AsyncConnectorChecks::all(OptionalConfiguration::Disabled)
        }
        Ok(runtime) => match oidc_routes::check_configuration(&runtime.policy) {
            Ok(mode) => {
                let oidc = matches!(mode, AuthenticationMode::Oidc);
                let rippling_cfg = crate::rippling::Config::load(&runtime.policy, oidc);
                let bamboohr_cfg = crate::bamboohr::Config::load(&runtime.policy, oidc);
                let deel_cfg = crate::deel::Config::load(&runtime.policy, oidc);
                let conflicting_hr: Vec<crate::connector_contract::Provider> =
                    open_compliance_hr::hr_workspace_conflicts(
                        rippling_cfg
                            .as_ref()
                            .ok()
                            .and_then(|cfg| cfg.as_deref().map(crate::rippling::Config::workspace)),
                        bamboohr_cfg
                            .as_ref()
                            .ok()
                            .and_then(|cfg| cfg.as_deref().map(crate::bamboohr::Config::workspace)),
                        deel_cfg
                            .as_ref()
                            .ok()
                            .and_then(|cfg| cfg.as_deref().map(crate::deel::Config::workspace)),
                    )
                    .into_iter()
                    .flat_map(|(_, providers)| providers)
                    .collect();
                let (
                    entra,
                    okta,
                    mut rippling,
                    jumpcloud,
                    supabase,
                    vercel,
                    cloudflare,
                    netlify,
                    intune,
                    jamf_pro,
                    kandji,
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
                ) = tokio::join!(
                    OptionalConfiguration::entra(crate::entra::Config::load(&runtime.policy, oidc)),
                    OptionalConfiguration::okta(crate::okta_connector::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::rippling(rippling_cfg),
                    OptionalConfiguration::jumpcloud(crate::jumpcloud_connector::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::token_connector(
                        crate::supabase::Config::load(&runtime.policy, oidc),
                        |config| config.token_file(),
                        |raw| crate::supabase::client::Token::new(raw).is_some(),
                    ),
                    OptionalConfiguration::token_connector(
                        crate::vercel::Config::load(&runtime.policy, oidc),
                        |config| config.token_file(),
                        |raw| crate::vercel::client::Token::new(raw).is_some(),
                    ),
                    OptionalConfiguration::token_connector(
                        crate::cloudflare::Config::load(&runtime.policy, oidc),
                        |config| config.token_file(),
                        |raw| crate::cloudflare::client::Token::new(raw).is_some(),
                    ),
                    OptionalConfiguration::token_connector(
                        crate::netlify::Config::load(&runtime.policy, oidc),
                        |config| config.token_file(),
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
                    OptionalConfiguration::bamboohr(bamboohr_cfg),
                    OptionalConfiguration::deel(deel_cfg),
                    OptionalConfiguration::jira(crate::jira::Config::load(&runtime.policy, oidc)),
                    OptionalConfiguration::linear(crate::linear::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
                    OptionalConfiguration::snyk(crate::snyk::Config::load(&runtime.policy, oidc)),
                );
                if conflicting_hr.contains(&crate::connector_contract::Provider::Rippling) {
                    rippling = OptionalConfiguration::Invalid;
                }
                if conflicting_hr.contains(&crate::connector_contract::Provider::Bamboohr) {
                    bamboohr = OptionalConfiguration::Invalid;
                }
                if conflicting_hr.contains(&crate::connector_contract::Provider::Deel) {
                    deel = OptionalConfiguration::Invalid;
                }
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
                }
            }
            Err(_) => AsyncConnectorChecks::all(OptionalConfiguration::NotChecked),
        },
        Err(_) => AsyncConnectorChecks::all(OptionalConfiguration::NotChecked),
    }
}
