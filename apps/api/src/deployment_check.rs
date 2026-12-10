use std::{io, path::Path, sync::Arc, time::Duration};

use serde::Serialize;
use sqlx::{ConnectOptions, Connection, PgConnection, PgPool, postgres::PgPoolOptions};

use crate::{
    configured_evidence_store, database_options, github_inventory, github_routes, oidc_routes,
    oidc_routes::AuthenticationMode, oidc_store, runtime_access_configuration,
};

pub(crate) mod container_health;
pub(crate) mod live;
pub(crate) mod recovery;

const DATABASE_CHECK_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Access {
    Valid,
    Invalid,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Authentication {
    Preview,
    OidcConfigured,
    ApprovalExample,
    Invalid,
    NotChecked,
}

#[derive(Clone, Copy, Serialize)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
#[serde(rename_all = "snake_case")]
enum OptionalConfiguration {
    Disabled,
    Configured,
    Invalid,
    NotChecked,
}

impl OptionalConfiguration {
    fn from_result<T>(result: std::io::Result<Option<T>>) -> Self {
        match result {
            Ok(None) => Self::Disabled,
            Ok(Some(_)) => Self::Configured,
            Err(_) => Self::Invalid,
        }
    }

    fn valid(self) -> bool {
        matches!(self, Self::Disabled | Self::Configured)
    }

    /// The server starts with a GitHub key it cannot read, so `configure` accepts one. The
    /// check holds the connection to the key it would sign with: the inventory's active
    /// reference after a rotation, else the environment key. One that is missing or holds no
    /// RSA private key is invalid.
    async fn github(result: io::Result<Option<github_routes::Connection>>) -> Self {
        let Ok(Some(connection)) = result else {
            return Self::from_result(result);
        };
        let pool = check_pool();
        let key = tokio::time::timeout(
            DATABASE_CHECK_TIMEOUT,
            github_inventory::key_in_force(&connection, pool.as_ref()),
        )
        .await
        .unwrap_or_else(|_| connection.bootstrap_key());
        if key.credentials.is_ok() {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    async fn entra(result: io::Result<Option<Arc<crate::entra::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::entra::credential_check(&config).await.is_ok() {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    async fn okta(result: io::Result<Option<Arc<crate::okta_connector::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::okta::private_key_readable(Path::new(&config.key_file())).await {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    async fn rippling(result: io::Result<Option<Arc<crate::rippling::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::rippling::token_readable(Path::new(&config.token_file())).await {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    async fn jumpcloud(
        result: io::Result<Option<Arc<crate::jumpcloud_connector::Config>>>,
    ) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::jumpcloud::api_key_readable(Path::new(&config.api_key_file())).await {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    async fn token_connector<T>(
        result: io::Result<Option<Arc<T>>>,
        token_file: impl FnOnce(&T) -> String,
        parse_token: impl FnOnce(&str) -> bool,
    ) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        let readable = tokio::fs::read_to_string(Path::new(&token_file(&config)))
            .await
            .ok()
            .is_some_and(|raw| parse_token(&raw));
        if readable {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    async fn intune(result: io::Result<Option<Arc<crate::intune::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::intune::credential_check(&config).await.is_ok() {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    async fn jamf_pro(result: io::Result<Option<Arc<crate::jamf_pro::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::jamf_pro::secret_readable(Path::new(&config.secret_file())).await {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    async fn kandji(result: io::Result<Option<Arc<crate::kandji::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::kandji::token_readable(Path::new(&config.token_file())).await {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    async fn crowdstrike_falcon(
        result: io::Result<Option<Arc<crate::crowdstrike_falcon::Config>>>,
    ) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::crowdstrike_falcon::secret_readable(Path::new(&config.client_secret_file())).await
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    async fn microsoft_defender_endpoint(
        result: io::Result<Option<Arc<crate::microsoft_defender_endpoint::Config>>>,
    ) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::microsoft_defender_endpoint::credential_check(&config)
            .await
            .is_ok()
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    async fn datadog(result: io::Result<Option<Arc<crate::datadog::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::datadog::keys_check(&config).await == live::datadog::KeyCheck::Ok {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    async fn knowbe4(result: io::Result<Option<Arc<crate::knowbe4::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::knowbe4::api_key_readable(Path::new(&config.api_key_file())).await {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    async fn onepassword(result: io::Result<Option<Arc<crate::onepassword::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::onepassword::secret_readable(Path::new(&config.client_secret_file())).await {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    async fn pagerduty(
        result: io::Result<Option<Arc<crate::pagerduty_connector::Config>>>,
    ) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::pagerduty::secret_readable(config.credentials().file_path()).await {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    async fn bamboohr(result: io::Result<Option<Arc<crate::bamboohr::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::bamboohr::credential_check(&config).await.is_some() {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    async fn deel(result: io::Result<Option<Arc<crate::deel::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::deel::token_readable(Path::new(&config.token_file())).await {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    async fn jira(result: io::Result<Option<Arc<crate::jira::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::jira::token_readable(config.token_file()).await {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    async fn linear(result: io::Result<Option<Arc<crate::linear::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::linear::credentials_readable(config.credentials()).await {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    async fn snyk(result: io::Result<Option<Arc<crate::snyk::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::snyk::token_readable(Path::new(&config.token_file())).await {
            Self::Configured
        } else {
            Self::Invalid
        }
    }
}

/// A lazy single-connection pool for the checks that read the database, when one is configured.
fn check_pool() -> Option<PgPool> {
    database_options().ok().map(|options| {
        PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(DATABASE_CHECK_TIMEOUT)
            .connect_lazy_with(options.disable_statement_logging())
    })
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Database {
    Unavailable,
    Empty,
    Pending,
    Incompatible,
    Current,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Report {
    access: Access,
    authentication: Authentication,
    github: OptionalConfiguration,
    prowler: OptionalConfiguration,
    due_soon_window: OptionalConfiguration,
    notifications: OptionalConfiguration,
    google_workspace: OptionalConfiguration,
    google_cloud: OptionalConfiguration,
    slack: OptionalConfiguration,
    evidence_store: OptionalConfiguration,
    database: Database,
    azure: OptionalConfiguration,
    entra: OptionalConfiguration,
    okta: OptionalConfiguration,
    rippling: OptionalConfiguration,
    jumpcloud: OptionalConfiguration,
    supabase: OptionalConfiguration,
    vercel: OptionalConfiguration,
    cloudflare: OptionalConfiguration,
    netlify: OptionalConfiguration,
    heroku: OptionalConfiguration,
    render: OptionalConfiguration,
    digitalocean: OptionalConfiguration,
    mongodb_atlas: OptionalConfiguration,
    intune: OptionalConfiguration,
    jamf_pro: OptionalConfiguration,
    kandji: OptionalConfiguration,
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
}

impl Report {
    pub(crate) fn ready(&self) -> bool {
        matches!(self.access, Access::Valid)
            && matches!(
                self.authentication,
                Authentication::Preview | Authentication::OidcConfigured
            )
            && self.github.valid()
            && self.prowler.valid()
            && self.due_soon_window.valid()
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
            && self.heroku.valid()
            && self.render.valid()
            && self.digitalocean.valid()
            && self.mongodb_atlas.valid()
            && self.intune.valid()
            && self.jamf_pro.valid()
            && self.kandji.valid()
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
                    let oidc = matches!(mode, AuthenticationMode::Oidc);
                    let implicit_preview =
                        matches!(mode, AuthenticationMode::Preview { explicit: false })
                            && !runtime.policy.public_demo;
                    (
                        Access::Valid,
                        if oidc {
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
    // Azure refuses to configure without shared OIDC sign-in and in public demo mode.
    let azure = match runtime_access_configuration() {
        Ok(runtime) if runtime.seed_example => OptionalConfiguration::Disabled,
        Ok(runtime) => match oidc_routes::check_configuration(&runtime.policy) {
            Ok(mode) => OptionalConfiguration::from_result(crate::azure::Config::load(
                &runtime.policy,
                matches!(mode, AuthenticationMode::Oidc),
            )),
            Err(_) => OptionalConfiguration::NotChecked,
        },
        Err(_) => OptionalConfiguration::NotChecked,
    };
    let prowler = OptionalConfiguration::from_result(crate::control_register::prowler::configure());
    let due_soon_window = OptionalConfiguration::from_result(crate::my_work::configure());
    // Only the notification settings: the origin and the due-soon window are reported above.
    let notifications = OptionalConfiguration::from_result(
        crate::notifications::config::configure_with(&crate::config::setting, "", None),
    );
    let slack = match runtime_access_configuration() {
        Ok(runtime) if runtime.seed_example => OptionalConfiguration::Disabled,
        Ok(runtime) => match oidc_routes::check_configuration(&runtime.policy) {
            Ok(mode) => OptionalConfiguration::from_result(crate::slack_connector::Config::load(
                &runtime.policy,
                matches!(mode, AuthenticationMode::Oidc),
            )),
            Err(_) => OptionalConfiguration::NotChecked,
        },
        Err(_) => OptionalConfiguration::NotChecked,
    };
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
    ) = match runtime_access_configuration() {
        Ok(runtime) if runtime.seed_example => (
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
        ),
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
                (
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
                )
            }
            Err(_) => (
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
                OptionalConfiguration::NotChecked,
            ),
        },
        Err(_) => (
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
            OptionalConfiguration::NotChecked,
        ),
    };
    let (heroku, render, digitalocean, mongodb_atlas) = match runtime_access_configuration() {
        Ok(runtime) if runtime.seed_example => (
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
            OptionalConfiguration::Disabled,
        ),
        Ok(runtime) => match oidc_routes::check_configuration(&runtime.policy) {
            Ok(mode) => {
                let oidc = matches!(mode, AuthenticationMode::Oidc);
                (
                    OptionalConfiguration::from_result(crate::heroku_connector::Config::load(
                        &runtime.policy,
                        oidc,
                    )),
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
                OptionalConfiguration::NotChecked,
            ),
        },
        Err(_) => (
            OptionalConfiguration::NotChecked,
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
            Ok(mode) => {
                let oidc = matches!(mode, AuthenticationMode::Oidc);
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
    let (database, preview_blocked) = tokio::time::timeout(
        DATABASE_CHECK_TIMEOUT,
        inspect_database(check_preview_policy),
    )
    .await
    .unwrap_or((Database::Unavailable, false));
    if preview_blocked {
        authentication = Authentication::Invalid;
    }
    Report {
        access,
        authentication,
        github,
        prowler,
        due_soon_window,
        notifications,
        google_workspace,
        google_cloud,
        slack,
        evidence_store,
        database,
        azure,
        entra,
        okta,
        rippling,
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
    }
}

async fn inspect_database(check_preview_policy: bool) -> (Database, bool) {
    let unavailable = (Database::Unavailable, false);
    let Some(mut connection) = connect().await else {
        return unavailable;
    };
    let Ok(mut tx) = connection
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
    else {
        return unavailable;
    };
    let inspected = async {
        let state = inspect_ledger(&mut tx).await?;
        let preview_blocked = check_preview_policy
            && matches!(state, Database::Current)
            && !oidc_store::read_implicit_preview_allowed(&mut tx).await?;
        Ok((state, preview_blocked))
    }
    .await;
    if tx.rollback().await.is_err() {
        return unavailable;
    }
    inspected.unwrap_or_else(|error| (ledger_error(error), false))
}

async fn connect() -> Option<PgConnection> {
    let options = database_options().ok()?.disable_statement_logging();
    PgConnection::connect_with(&options).await.ok()
}

async fn inspect_ledger(connection: &mut PgConnection) -> Result<Database, sqlx::Error> {
    // SQLx uses the connection's search path for both the ledger and app tables.
    let (table, checks, observations, workspaces): (Option<bool>, bool, bool, bool) = sqlx::query_as(
        "SELECT
             (SELECT relkind IN ('r','p') FROM pg_catalog.pg_class WHERE oid=pg_catalog.to_regclass('_sqlx_migrations')),
             pg_catalog.to_regclass('checks') IS NOT NULL, pg_catalog.to_regclass('observations') IS NOT NULL,
             pg_catalog.to_regclass('workspaces') IS NOT NULL",
    )
    .fetch_one(&mut *connection)
    .await?;
    let empty = if checks || observations || workspaces {
        Database::Incompatible
    } else {
        Database::Empty
    };
    match table {
        None => return Ok(empty),
        Some(false) => return Ok(Database::Incompatible),
        Some(true) => {}
    }

    let expected: Vec<_> = open_compliance_migrations::MIGRATOR
        .iter()
        .filter(|migration| !migration.migration_type.is_down_migration())
        .collect();
    let applied: Vec<(i64, bool, Vec<u8>)> = sqlx::query_as(
        "SELECT version, success, checksum FROM _sqlx_migrations ORDER BY version LIMIT $1",
    )
    .bind((expected.len() + 1) as i64)
    .fetch_all(connection)
    .await?;
    if applied.is_empty() {
        return Ok(empty);
    }
    if !checks
        || !observations
        || applied
            .last()
            .is_some_and(|(version, _, _)| *version >= 4 && !workspaces)
        || applied.len() > expected.len()
        || applied
            .iter()
            .zip(&expected)
            .any(|((version, success, checksum), migration)| {
                !success
                    || *version != migration.version
                    || checksum.as_slice() != migration.checksum.as_ref()
            })
    {
        return Ok(Database::Incompatible);
    }
    Ok(if applied.len() == expected.len() {
        Database::Current
    } else {
        Database::Pending
    })
}

fn ledger_error(error: sqlx::Error) -> Database {
    match error {
        sqlx::Error::ColumnDecode { .. }
        | sqlx::Error::ColumnNotFound(_)
        | sqlx::Error::Decode(_) => Database::Incompatible,
        sqlx::Error::Database(error)
            if error
                .code()
                .is_some_and(|code| code.starts_with("42") && code != "42501") =>
        {
            Database::Incompatible
        }
        _ => Database::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use rcgen::{CertificateParams, KeyPair};

    use super::*;

    fn base_report() -> Report {
        Report {
            access: Access::Valid,
            authentication: Authentication::OidcConfigured,
            github: OptionalConfiguration::Disabled,
            prowler: OptionalConfiguration::Disabled,
            due_soon_window: OptionalConfiguration::Disabled,
            notifications: OptionalConfiguration::Disabled,
            google_workspace: OptionalConfiguration::Disabled,
            google_cloud: OptionalConfiguration::Disabled,
            slack: OptionalConfiguration::Disabled,
            evidence_store: OptionalConfiguration::Disabled,
            database: Database::Current,
            azure: OptionalConfiguration::Disabled,
            entra: OptionalConfiguration::Disabled,
            okta: OptionalConfiguration::Disabled,
            rippling: OptionalConfiguration::Disabled,
            jumpcloud: OptionalConfiguration::Disabled,
            supabase: OptionalConfiguration::Disabled,
            vercel: OptionalConfiguration::Disabled,
            cloudflare: OptionalConfiguration::Disabled,
            netlify: OptionalConfiguration::Disabled,
            heroku: OptionalConfiguration::Disabled,
            render: OptionalConfiguration::Disabled,
            digitalocean: OptionalConfiguration::Disabled,
            mongodb_atlas: OptionalConfiguration::Disabled,
            intune: OptionalConfiguration::Disabled,
            jamf_pro: OptionalConfiguration::Disabled,
            kandji: OptionalConfiguration::Disabled,
            encryption_secret: OptionalConfiguration::Disabled,
            azure_devops: OptionalConfiguration::Disabled,
            bitbucket: OptionalConfiguration::Disabled,
            gitlab: OptionalConfiguration::Disabled,
            crowdstrike_falcon: OptionalConfiguration::Disabled,
            microsoft_defender_endpoint: OptionalConfiguration::Disabled,
            datadog: OptionalConfiguration::Disabled,
            knowbe4: OptionalConfiguration::Disabled,
            onepassword: OptionalConfiguration::Disabled,
            pagerduty: OptionalConfiguration::Disabled,
            bamboohr: OptionalConfiguration::Disabled,
            deel: OptionalConfiguration::Disabled,
            jira: OptionalConfiguration::Disabled,
            linear: OptionalConfiguration::Disabled,
            snyk: OptionalConfiguration::Disabled,
        }
    }

    fn lookup<'a>(values: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |key| {
            values.iter().find_map(|(name, value)| {
                (*name == key && !value.is_empty()).then(|| (*value).to_owned())
            })
        }
    }

    fn rsa_certificate_pem() -> String {
        crate::test_support::rsa_certificate_pem().to_owned()
    }

    fn ec_certificate_pem() -> String {
        let key = KeyPair::generate().unwrap();
        let key_pem = key.serialize_pem();
        let cert_pem = CertificateParams::new(Vec::new())
            .unwrap()
            .self_signed(&key)
            .unwrap()
            .pem();
        format!("{key_pem}{cert_pem}")
    }

    #[test]
    fn an_invalid_google_cloud_configuration_shows_in_the_offline_report() {
        let report = |google_cloud| Report {
            google_cloud,
            ..base_report()
        };
        assert!(report(OptionalConfiguration::Configured).ready());
        let invalid = report(OptionalConfiguration::from_result(Err::<Option<()>, _>(
            io::Error::other("set OPEN_COMPLIANCE_GCP_WORKSPACE"),
        )));
        assert!(!invalid.ready());
        assert_eq!(
            serde_json::to_value(&invalid).unwrap()["googleCloud"],
            "invalid"
        );
    }

    #[test]
    fn invalid_platform_connector_configurations_show_in_the_offline_report() {
        let base = || Report {
            supabase: OptionalConfiguration::Configured,
            vercel: OptionalConfiguration::Configured,
            cloudflare: OptionalConfiguration::Configured,
            netlify: OptionalConfiguration::Configured,
            ..base_report()
        };
        assert!(base().ready());

        for (field, report) in [
            ("supabase", {
                let mut r = base();
                r.supabase = OptionalConfiguration::Invalid;
                r
            }),
            ("vercel", {
                let mut r = base();
                r.vercel = OptionalConfiguration::Invalid;
                r
            }),
            ("cloudflare", {
                let mut r = base();
                r.cloudflare = OptionalConfiguration::Invalid;
                r
            }),
            ("netlify", {
                let mut r = base();
                r.netlify = OptionalConfiguration::Invalid;
                r
            }),
        ] {
            assert!(!report.ready(), "{field}");
            assert_eq!(serde_json::to_value(&report).unwrap()[field], "invalid");
        }
    }

    #[test]
    fn an_invalid_platform_connector_makes_the_offline_report_not_ready() {
        let base = Report {
            heroku: OptionalConfiguration::Configured,
            render: OptionalConfiguration::Configured,
            digitalocean: OptionalConfiguration::Configured,
            mongodb_atlas: OptionalConfiguration::Configured,
            ..base_report()
        };
        assert!(base.ready());
        for (label, key, mutate) in [
            (
                "heroku",
                "heroku",
                (|r: &mut Report| r.heroku = OptionalConfiguration::Invalid) as fn(&mut Report),
            ),
            ("render", "render", |r| {
                r.render = OptionalConfiguration::Invalid
            }),
            ("digitalocean", "digitalocean", |r| {
                r.digitalocean = OptionalConfiguration::Invalid
            }),
            ("mongodb_atlas", "mongodbAtlas", |r| {
                r.mongodb_atlas = OptionalConfiguration::Invalid
            }),
        ] {
            let mut report = Report {
                heroku: OptionalConfiguration::Configured,
                render: OptionalConfiguration::Configured,
                digitalocean: OptionalConfiguration::Configured,
                mongodb_atlas: OptionalConfiguration::Configured,
                ..base_report()
            };
            mutate(&mut report);
            assert!(
                !report.ready(),
                "{label} invalid must make report not ready"
            );
            assert_eq!(serde_json::to_value(&report).unwrap()[key], "invalid");
        }
    }

    #[tokio::test]
    async fn token_connector_reports_disabled_invalid_and_configured_for_all_platform_parsers() {
        use std::{fs, os::unix::fs::PermissionsExt};

        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing-token");
        let subdir = dir.path().join("token-dir");
        fs::create_dir(&subdir).unwrap();
        let unreadable = dir.path().join("unreadable-token");
        fs::write(&unreadable, "sentinel-unreadable-token\n").unwrap();
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
        let readable_anyway = fs::read_to_string(&unreadable).is_ok();
        let empty = dir.path().join("empty-token");
        fs::write(&empty, "").unwrap();
        let whitespace = dir.path().join("whitespace-token");
        fs::write(&whitespace, "  \t\r\n").unwrap();
        let non_utf8 = dir.path().join("non-utf8-token");
        fs::write(&non_utf8, [0xffu8, 0xfe, 0x00]).unwrap();
        let control = dir.path().join("control-token");
        fs::write(&control, "bad\x07token\n").unwrap();
        let multiline = dir.path().join("multiline-token");
        fs::write(&multiline, "line-one\nline-two\n").unwrap();
        let valid_lf = dir.path().join("valid-lf-token");
        fs::write(&valid_lf, "valid-token-value\n").unwrap();
        let valid_crlf = dir.path().join("valid-crlf-token");
        fs::write(&valid_crlf, "  valid-token-value\r\n").unwrap();

        type TokenParser = fn(&str) -> bool;
        let parsers: [(&str, TokenParser); 4] = [
            ("supabase", |raw| {
                crate::supabase::client::Token::new(raw).is_some()
            }),
            ("vercel", |raw| {
                crate::vercel::client::Token::new(raw).is_some()
            }),
            ("cloudflare", |raw| {
                crate::cloudflare::client::Token::new(raw).is_some()
            }),
            ("netlify", |raw| {
                crate::netlify::client::Token::new(raw).is_some()
            }),
        ];

        for (provider, parse) in parsers {
            assert_eq!(
                OptionalConfiguration::token_connector(
                    Ok::<Option<Arc<String>>, io::Error>(None),
                    String::clone,
                    parse,
                )
                .await,
                OptionalConfiguration::Disabled,
                "{provider}: disabled"
            );
            assert_eq!(
                OptionalConfiguration::token_connector(
                    Err::<Option<Arc<String>>, io::Error>(io::Error::other("partial config")),
                    String::clone,
                    parse,
                )
                .await,
                OptionalConfiguration::Invalid,
                "{provider}: config error"
            );

            for (case, path, expected) in [
                ("missing", &missing, OptionalConfiguration::Invalid),
                ("directory", &subdir, OptionalConfiguration::Invalid),
                ("empty", &empty, OptionalConfiguration::Invalid),
                ("whitespace", &whitespace, OptionalConfiguration::Invalid),
                ("non_utf8", &non_utf8, OptionalConfiguration::Invalid),
                ("control", &control, OptionalConfiguration::Invalid),
                ("multiline", &multiline, OptionalConfiguration::Invalid),
                ("valid_lf", &valid_lf, OptionalConfiguration::Configured),
                ("valid_crlf", &valid_crlf, OptionalConfiguration::Configured),
            ] {
                let target = Arc::new(path.to_str().unwrap().to_owned());
                let state =
                    OptionalConfiguration::token_connector(Ok(Some(target)), String::clone, parse)
                        .await;
                assert_eq!(state, expected, "{provider}: {case}");
            }

            if !readable_anyway {
                let target = Arc::new(unreadable.to_str().unwrap().to_owned());
                let state =
                    OptionalConfiguration::token_connector(Ok(Some(target)), String::clone, parse)
                        .await;
                assert_eq!(
                    state,
                    OptionalConfiguration::Invalid,
                    "{provider}: unreadable 0o000"
                );
            }
        }

        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[tokio::test]
    async fn intune_and_jamf_pro_offline_checks_validate_settings_and_credential_files() {
        let policy =
            crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
        let tenant = "11111111-1111-1111-1111-111111111111";
        let client = "22222222-2222-2222-2222-222222222222";
        let directory = tempfile::tempdir().unwrap();
        let intune_secret = directory.path().join("intune-secret");
        let intune_cert = directory.path().join("intune-cert.pem");
        let jamf_secret = directory.path().join("jamf-secret");

        // Report::ready gates on both intune and jamfPro fields.
        let mut ready = base_report();
        ready.intune = OptionalConfiguration::Configured;
        ready.jamf_pro = OptionalConfiguration::Configured;
        assert!(ready.ready());
        let ready_json = serde_json::to_value(&ready).unwrap();
        assert_eq!(ready_json["intune"], "configured");
        assert_eq!(ready_json["jamfPro"], "configured");

        let mut invalid_intune = base_report();
        invalid_intune.intune = OptionalConfiguration::Invalid;
        assert!(!invalid_intune.ready());
        assert_eq!(
            serde_json::to_value(&invalid_intune).unwrap()["intune"],
            "invalid"
        );

        let mut invalid_jamf = base_report();
        invalid_jamf.jamf_pro = OptionalConfiguration::Invalid;
        assert!(!invalid_jamf.ready());
        assert_eq!(
            serde_json::to_value(&invalid_jamf).unwrap()["jamfPro"],
            "invalid"
        );

        // Intune: disabled, invalid settings, missing/empty/unreadable secret, non-RSA/valid cert.
        assert_eq!(
            OptionalConfiguration::intune(crate::intune::Config::from_settings(
                &policy,
                true,
                lookup(&[]),
            ))
            .await,
            OptionalConfiguration::Disabled
        );
        assert_eq!(
            OptionalConfiguration::intune(crate::intune::Config::from_settings(
                &policy,
                true,
                lookup(&[
                    ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_INTUNE_TENANT_ID", "not-a-guid"),
                ]),
            ))
            .await,
            OptionalConfiguration::Invalid
        );
        let intune_secret_entries = [
            ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_INTUNE_TENANT_ID", tenant),
            ("OPEN_COMPLIANCE_INTUNE_CLIENT_ID", client),
            (
                "OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE",
                intune_secret.to_str().unwrap(),
            ),
        ];
        let load_intune = |entries: &[(&str, &str)]| {
            crate::intune::Config::from_settings(&policy, true, lookup(entries))
        };
        assert_eq!(
            OptionalConfiguration::intune(load_intune(&intune_secret_entries)).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&intune_secret, "  \n").unwrap();
        assert_eq!(
            OptionalConfiguration::intune(load_intune(&intune_secret_entries)).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&intune_secret, "intune-offline-secret\n").unwrap();
        std::fs::set_permissions(&intune_secret, std::fs::Permissions::from_mode(0o000)).unwrap();
        let readable_anyway = std::fs::read_to_string(&intune_secret).is_ok();
        let unreadable_status =
            OptionalConfiguration::intune(load_intune(&intune_secret_entries)).await;
        std::fs::set_permissions(&intune_secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        if !readable_anyway {
            assert_eq!(unreadable_status, OptionalConfiguration::Invalid);
        }
        assert_eq!(
            OptionalConfiguration::intune(load_intune(&intune_secret_entries)).await,
            OptionalConfiguration::Configured
        );

        let intune_cert_entries = [
            ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_INTUNE_TENANT_ID", tenant),
            ("OPEN_COMPLIANCE_INTUNE_CLIENT_ID", client),
            (
                "OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE",
                intune_cert.to_str().unwrap(),
            ),
        ];
        assert_eq!(
            OptionalConfiguration::intune(load_intune(&intune_cert_entries)).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&intune_cert, "not a pem").unwrap();
        assert_eq!(
            OptionalConfiguration::intune(load_intune(&intune_cert_entries)).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&intune_cert, ec_certificate_pem()).unwrap();
        assert_eq!(
            OptionalConfiguration::intune(load_intune(&intune_cert_entries)).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&intune_cert, rsa_certificate_pem()).unwrap();
        assert_eq!(
            OptionalConfiguration::intune(load_intune(&intune_cert_entries)).await,
            OptionalConfiguration::Configured
        );

        // Jamf Pro: disabled, invalid settings, missing/empty/control-char/unreadable/valid secret.
        assert_eq!(
            OptionalConfiguration::jamf_pro(crate::jamf_pro::Config::from_settings(
                &policy,
                true,
                lookup(&[]),
            ))
            .await,
            OptionalConfiguration::Disabled
        );
        assert_eq!(
            OptionalConfiguration::jamf_pro(crate::jamf_pro::Config::from_settings(
                &policy,
                true,
                lookup(&[
                    ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind"),
                    (
                        "OPEN_COMPLIANCE_JAMF_PRO_URL",
                        "http://northwind.jamfcloud.com",
                    ),
                ]),
            ))
            .await,
            OptionalConfiguration::Invalid
        );
        let jamf_entries = [
            ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_JAMF_PRO_URL",
                "https://northwind.jamfcloud.com",
            ),
            ("OPEN_COMPLIANCE_JAMF_PRO_CLIENT_ID", "jamf-client"),
            (
                "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE",
                jamf_secret.to_str().unwrap(),
            ),
        ];
        let load_jamf =
            || crate::jamf_pro::Config::from_settings(&policy, true, lookup(&jamf_entries));
        assert_eq!(
            OptionalConfiguration::jamf_pro(load_jamf()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&jamf_secret, "  \n").unwrap();
        assert_eq!(
            OptionalConfiguration::jamf_pro(load_jamf()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&jamf_secret, "bad\nsecret").unwrap();
        assert_eq!(
            OptionalConfiguration::jamf_pro(load_jamf()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&jamf_secret, "jamf-offline-secret\n").unwrap();
        std::fs::set_permissions(&jamf_secret, std::fs::Permissions::from_mode(0o000)).unwrap();
        let readable_anyway = std::fs::read_to_string(&jamf_secret).is_ok();
        let unreadable_status = OptionalConfiguration::jamf_pro(load_jamf()).await;
        std::fs::set_permissions(&jamf_secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        if !readable_anyway {
            assert_eq!(unreadable_status, OptionalConfiguration::Invalid);
        }
        assert_eq!(
            OptionalConfiguration::jamf_pro(load_jamf()).await,
            OptionalConfiguration::Configured
        );
    }

    #[tokio::test]
    async fn crowdstrike_falcon_and_defender_offline_checks_validate_settings_and_credential_files()
    {
        let policy =
            crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
        let tenant = "11111111-1111-1111-1111-111111111111";
        let client = "22222222-2222-2222-2222-222222222222";
        let directory = tempfile::tempdir().unwrap();
        let falcon_secret = directory.path().join("falcon-secret");
        let defender_secret = directory.path().join("defender-secret");
        let defender_cert = directory.path().join("defender-cert.pem");

        let mut ready = base_report();
        ready.crowdstrike_falcon = OptionalConfiguration::Configured;
        ready.microsoft_defender_endpoint = OptionalConfiguration::Configured;
        assert!(ready.ready());
        let ready_json = serde_json::to_value(&ready).unwrap();
        assert_eq!(ready_json["crowdstrikeFalcon"], "configured");
        assert_eq!(ready_json["microsoftDefenderEndpoint"], "configured");

        let mut invalid_falcon = base_report();
        invalid_falcon.crowdstrike_falcon = OptionalConfiguration::Invalid;
        assert!(!invalid_falcon.ready());
        assert_eq!(
            serde_json::to_value(&invalid_falcon).unwrap()["crowdstrikeFalcon"],
            "invalid"
        );

        let mut invalid_defender = base_report();
        invalid_defender.microsoft_defender_endpoint = OptionalConfiguration::Invalid;
        assert!(!invalid_defender.ready());
        assert_eq!(
            serde_json::to_value(&invalid_defender).unwrap()["microsoftDefenderEndpoint"],
            "invalid"
        );

        // CrowdStrike Falcon: disabled, invalid settings, missing/empty/control-char/valid secret.
        assert_eq!(
            OptionalConfiguration::crowdstrike_falcon(
                crate::crowdstrike_falcon::Config::from_settings(&policy, true, lookup(&[]))
            )
            .await,
            OptionalConfiguration::Disabled
        );
        assert_eq!(
            OptionalConfiguration::crowdstrike_falcon(
                crate::crowdstrike_falcon::Config::from_settings(
                    &policy,
                    true,
                    lookup(&[
                        ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind"),
                        (
                            "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
                            "https://evil.example",
                        ),
                    ]),
                )
            )
            .await,
            OptionalConfiguration::Invalid
        );
        let falcon_entries = [
            ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
                "https://api.crowdstrike.com",
            ),
            ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID", "falcon-id"),
            (
                "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE",
                falcon_secret.to_str().unwrap(),
            ),
        ];
        let load_falcon = || {
            crate::crowdstrike_falcon::Config::from_settings(&policy, true, lookup(&falcon_entries))
        };
        assert_eq!(
            OptionalConfiguration::crowdstrike_falcon(load_falcon()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&falcon_secret, "  \n").unwrap();
        assert_eq!(
            OptionalConfiguration::crowdstrike_falcon(load_falcon()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&falcon_secret, "bad\nsecret").unwrap();
        assert_eq!(
            OptionalConfiguration::crowdstrike_falcon(load_falcon()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&falcon_secret, "falcon-offline-secret\n").unwrap();
        assert_eq!(
            OptionalConfiguration::crowdstrike_falcon(load_falcon()).await,
            OptionalConfiguration::Configured
        );

        // Microsoft Defender for Endpoint: disabled, invalid, missing/empty/valid secret,
        // missing/invalid/EC/valid RSA certificate.
        assert_eq!(
            OptionalConfiguration::microsoft_defender_endpoint(
                crate::microsoft_defender_endpoint::Config::from_settings(
                    &policy,
                    true,
                    lookup(&[]),
                )
            )
            .await,
            OptionalConfiguration::Disabled
        );
        let load_defender = |entries: &[(&str, &str)]| {
            crate::microsoft_defender_endpoint::Config::from_settings(
                &policy,
                true,
                lookup(entries),
            )
        };
        let defender_secret_entries = [
            (
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
                "northwind",
            ),
            (
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
                tenant,
            ),
            (
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID",
                client,
            ),
            (
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE",
                defender_secret.to_str().unwrap(),
            ),
        ];
        assert_eq!(
            OptionalConfiguration::microsoft_defender_endpoint(load_defender(
                &defender_secret_entries
            ))
            .await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&defender_secret, "defender-offline-secret\n").unwrap();
        assert_eq!(
            OptionalConfiguration::microsoft_defender_endpoint(load_defender(
                &defender_secret_entries
            ))
            .await,
            OptionalConfiguration::Configured
        );

        let defender_cert_entries = [
            (
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
                "northwind",
            ),
            (
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
                tenant,
            ),
            (
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID",
                client,
            ),
            (
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE",
                defender_cert.to_str().unwrap(),
            ),
        ];
        std::fs::write(&defender_cert, ec_certificate_pem()).unwrap();
        assert_eq!(
            OptionalConfiguration::microsoft_defender_endpoint(load_defender(
                &defender_cert_entries
            ))
            .await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&defender_cert, rsa_certificate_pem()).unwrap();
        assert_eq!(
            OptionalConfiguration::microsoft_defender_endpoint(load_defender(
                &defender_cert_entries
            ))
            .await,
            OptionalConfiguration::Configured
        );

        // Datadog: disabled, invalid site, missing/unreadable/valid API and Application key files.
        assert_eq!(
            OptionalConfiguration::datadog(crate::datadog::Config::from_settings(
                &policy,
                true,
                lookup(&[]),
            ))
            .await,
            OptionalConfiguration::Disabled
        );
        let datadog_api_key = directory.path().join("datadog-api-key");
        let datadog_app_key = directory.path().join("datadog-app-key");
        let datadog_entries = [
            ("OPEN_COMPLIANCE_DATADOG_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_DATADOG_SITE", "datadoghq.eu"),
            (
                "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE",
                datadog_api_key.to_str().unwrap(),
            ),
            (
                "OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE",
                datadog_app_key.to_str().unwrap(),
            ),
        ];
        let load_datadog =
            || crate::datadog::Config::from_settings(&policy, true, lookup(&datadog_entries));
        assert_eq!(
            OptionalConfiguration::datadog(load_datadog()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&datadog_api_key, "datadog-offline-api-key\n").unwrap();
        assert_eq!(
            OptionalConfiguration::datadog(load_datadog()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&datadog_app_key, "datadog-offline-app-key\n").unwrap();
        assert_eq!(
            OptionalConfiguration::datadog(load_datadog()).await,
            OptionalConfiguration::Configured
        );

        // 1Password: disabled, invalid settings, missing/empty/control-char/valid secret.
        let mut ready_op = base_report();
        ready_op.onepassword = OptionalConfiguration::Configured;
        assert!(ready_op.ready());
        assert_eq!(
            serde_json::to_value(&ready_op).unwrap()["onepassword"],
            "configured"
        );
        let mut invalid_op = base_report();
        invalid_op.onepassword = OptionalConfiguration::Invalid;
        assert!(!invalid_op.ready());
        assert_eq!(
            serde_json::to_value(&invalid_op).unwrap()["onepassword"],
            "invalid"
        );
        assert_eq!(
            OptionalConfiguration::onepassword(crate::onepassword::Config::from_settings(
                &policy,
                true,
                lookup(&[]),
            ))
            .await,
            OptionalConfiguration::Disabled
        );
        let op_secret = directory.path().join("onepassword-secret");
        let op_entries = [
            ("OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL",
                "https://api.1password.com",
            ),
            (
                "OPEN_COMPLIANCE_ONEPASSWORD_ACCOUNT_ID",
                "WX52YXL2MVEPBK43P3R4XMWKXI",
            ),
            ("OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_ID", "op-client-id"),
            (
                "OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE",
                op_secret.to_str().unwrap(),
            ),
        ];
        let load_op =
            || crate::onepassword::Config::from_settings(&policy, true, lookup(&op_entries));
        assert_eq!(
            OptionalConfiguration::onepassword(load_op()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&op_secret, "  \n").unwrap();
        assert_eq!(
            OptionalConfiguration::onepassword(load_op()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&op_secret, "bad\nsecret").unwrap();
        assert_eq!(
            OptionalConfiguration::onepassword(load_op()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&op_secret, "onepassword-offline-secret\n").unwrap();
        assert_eq!(
            OptionalConfiguration::onepassword(load_op()).await,
            OptionalConfiguration::Configured
        );
    }

    #[tokio::test]
    async fn knowbe4_offline_check_validates_settings_and_api_key_file() {
        let policy =
            crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let key_file = directory.path().join("knowbe4-api-key");

        let mut ready = base_report();
        ready.knowbe4 = OptionalConfiguration::Configured;
        assert!(ready.ready());
        assert_eq!(
            serde_json::to_value(&ready).unwrap()["knowbe4"],
            "configured"
        );

        let mut invalid = base_report();
        invalid.knowbe4 = OptionalConfiguration::Invalid;
        assert!(!invalid.ready());
        assert_eq!(
            serde_json::to_value(&invalid).unwrap()["knowbe4"],
            "invalid"
        );

        assert_eq!(
            OptionalConfiguration::knowbe4(crate::knowbe4::Config::from_settings(
                &policy,
                true,
                lookup(&[]),
            ))
            .await,
            OptionalConfiguration::Disabled
        );
        assert_eq!(
            OptionalConfiguration::knowbe4(crate::knowbe4::Config::from_settings(
                &policy,
                true,
                lookup(&[
                    ("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_KNOWBE4_BASE_URL", "https://evil.example"),
                ]),
            ))
            .await,
            OptionalConfiguration::Invalid
        );

        let entries = [
            ("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_KNOWBE4_BASE_URL",
                "https://eu.api.knowbe4.com",
            ),
            (
                "OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE",
                key_file.to_str().unwrap(),
            ),
        ];
        let load_knowbe4 =
            || crate::knowbe4::Config::from_settings(&policy, true, lookup(&entries));
        assert_eq!(
            OptionalConfiguration::knowbe4(load_knowbe4()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&key_file, "  \n").unwrap();
        assert_eq!(
            OptionalConfiguration::knowbe4(load_knowbe4()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&key_file, "bad\nkey").unwrap();
        assert_eq!(
            OptionalConfiguration::knowbe4(load_knowbe4()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&key_file, "knowbe4-offline-reporting-key\n").unwrap();
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o000)).unwrap();
        let readable_anyway = std::fs::read_to_string(&key_file).is_ok();
        let unreadable_status = OptionalConfiguration::knowbe4(load_knowbe4()).await;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        if !readable_anyway {
            assert_eq!(unreadable_status, OptionalConfiguration::Invalid);
        }
        assert_eq!(
            OptionalConfiguration::knowbe4(load_knowbe4()).await,
            OptionalConfiguration::Configured
        );
    }

    #[tokio::test]
    async fn pagerduty_offline_checks_validate_settings_and_credential_files() {
        let mut ready = base_report();
        ready.pagerduty = OptionalConfiguration::Configured;
        assert!(ready.ready());
        let mut invalid = base_report();
        invalid.pagerduty = OptionalConfiguration::Invalid;
        assert!(!invalid.ready());

        let policy =
            crate::access::AccessPolicy::new("https://compliance.northwind.example", false, false)
                .unwrap();
        assert_eq!(
            OptionalConfiguration::pagerduty(crate::pagerduty_connector::Config::from_settings(
                &policy,
                true,
                lookup(&[]),
            ))
            .await,
            OptionalConfiguration::Disabled
        );

        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("pagerduty-api-key");
        let entries = [
            ("OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE",
                key_path.to_str().unwrap(),
            ),
        ];
        let load_pd =
            || crate::pagerduty_connector::Config::from_settings(&policy, true, lookup(&entries));
        assert_eq!(
            OptionalConfiguration::pagerduty(load_pd()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&key_path, "pagerduty-offline-api-key\n").unwrap();
        assert_eq!(
            OptionalConfiguration::pagerduty(load_pd()).await,
            OptionalConfiguration::Configured
        );
    }

    #[tokio::test]
    async fn bamboohr_offline_check_validates_settings_and_both_credential_modes() {
        let mut ready = base_report();
        ready.bamboohr = OptionalConfiguration::Configured;
        assert!(ready.ready());
        let mut invalid = base_report();
        invalid.bamboohr = OptionalConfiguration::Invalid;
        assert!(!invalid.ready());

        let policy =
            crate::access::AccessPolicy::new("https://compliance.example", false, false).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let key_file = directory.path().join("bamboohr-api-key");
        let token_file = directory.path().join("bamboohr-access-token");

        assert_eq!(
            OptionalConfiguration::bamboohr(crate::bamboohr::Config::from_settings(
                &policy,
                true,
                lookup(&[]),
            ))
            .await,
            OptionalConfiguration::Disabled
        );

        // Dual credential files configured -> Invalid.
        assert_eq!(
            OptionalConfiguration::bamboohr(crate::bamboohr::Config::from_settings(
                &policy,
                true,
                lookup(&[
                    ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "northwind"),
                    (
                        "OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE",
                        key_file.to_str().unwrap(),
                    ),
                    (
                        "OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE",
                        token_file.to_str().unwrap(),
                    ),
                ]),
            ))
            .await,
            OptionalConfiguration::Invalid
        );

        // API key mode: missing file -> Invalid; invalid colon -> Invalid; valid key -> Configured.
        let key_entries = [
            ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "northwind"),
            (
                "OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE",
                key_file.to_str().unwrap(),
            ),
        ];
        let load_key =
            || crate::bamboohr::Config::from_settings(&policy, true, lookup(&key_entries));
        assert_eq!(
            OptionalConfiguration::bamboohr(load_key()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&key_file, "bad:key\n").unwrap();
        assert_eq!(
            OptionalConfiguration::bamboohr(load_key()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&key_file, "valid-bamboohr-key\n").unwrap();
        assert_eq!(
            OptionalConfiguration::bamboohr(load_key()).await,
            OptionalConfiguration::Configured
        );

        // Access token mode: missing file -> Invalid; valid token -> Configured.
        let token_entries = [
            ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "northwind"),
            (
                "OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE",
                token_file.to_str().unwrap(),
            ),
        ];
        let load_token =
            || crate::bamboohr::Config::from_settings(&policy, true, lookup(&token_entries));
        assert_eq!(
            OptionalConfiguration::bamboohr(load_token()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&token_file, "valid-oauth-token\n").unwrap();
        assert_eq!(
            OptionalConfiguration::bamboohr(load_token()).await,
            OptionalConfiguration::Configured
        );
    }

    #[tokio::test]
    async fn deel_offline_check_validates_settings_and_token_file() {
        let mut ready = base_report();
        ready.deel = OptionalConfiguration::Configured;
        assert!(ready.ready());
        let mut invalid = base_report();
        invalid.deel = OptionalConfiguration::Invalid;
        assert!(!invalid.ready());

        let policy =
            crate::access::AccessPolicy::new("https://compliance.example", false, false).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let token_file = directory.path().join("deel-token");

        assert_eq!(
            OptionalConfiguration::deel(crate::deel::Config::from_settings(
                &policy,
                true,
                lookup(&[]),
            ))
            .await,
            OptionalConfiguration::Disabled
        );

        let entries = [
            ("OPEN_COMPLIANCE_DEEL_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_DEEL_TOKEN_FILE",
                token_file.to_str().unwrap(),
            ),
        ];
        let load = || crate::deel::Config::from_settings(&policy, true, lookup(&entries));
        assert_eq!(
            OptionalConfiguration::deel(load()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&token_file, "   \n").unwrap();
        assert_eq!(
            OptionalConfiguration::deel(load()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&token_file, "valid-deel-org-token\n").unwrap();
        assert_eq!(
            OptionalConfiguration::deel(load()).await,
            OptionalConfiguration::Configured
        );
    }

    #[tokio::test]
    async fn jira_and_linear_offline_checks_validate_settings_and_token_files() {
        let policy =
            crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
        let cloud_id = crate::jira::test_support::CLOUD_ID;
        let directory = tempfile::tempdir().unwrap();
        let jira_token = directory.path().join("jira-token");
        let linear_token = directory.path().join("linear-token");

        let mut ready = base_report();
        ready.jira = OptionalConfiguration::Configured;
        ready.linear = OptionalConfiguration::Configured;
        assert!(ready.ready());
        let ready_json = serde_json::to_value(&ready).unwrap();
        assert_eq!(ready_json["jira"], "configured");
        assert_eq!(ready_json["linear"], "configured");

        let mut invalid_jira = base_report();
        invalid_jira.jira = OptionalConfiguration::Invalid;
        assert!(!invalid_jira.ready());
        assert_eq!(
            serde_json::to_value(&invalid_jira).unwrap()["jira"],
            "invalid"
        );

        let mut invalid_linear = base_report();
        invalid_linear.linear = OptionalConfiguration::Invalid;
        assert!(!invalid_linear.ready());
        assert_eq!(
            serde_json::to_value(&invalid_linear).unwrap()["linear"],
            "invalid"
        );

        // Jira Cloud: disabled, invalid settings, missing/blank/control-char/valid OAuth Bearer
        // and Scoped API Token files.
        assert_eq!(
            OptionalConfiguration::jira(crate::jira::Config::from_settings(
                &policy,
                true,
                lookup(&[]),
            ))
            .await,
            OptionalConfiguration::Disabled
        );
        assert_eq!(
            OptionalConfiguration::jira(crate::jira::Config::from_settings(
                &policy,
                true,
                lookup(&[
                    ("OPEN_COMPLIANCE_JIRA_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_JIRA_CLOUD_ID", "not-a-uuid"),
                    (
                        "OPEN_COMPLIANCE_JIRA_TOKEN_FILE",
                        jira_token.to_str().unwrap(),
                    ),
                ]),
            ))
            .await,
            OptionalConfiguration::Invalid
        );
        let jira_oauth_entries = [
            ("OPEN_COMPLIANCE_JIRA_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_JIRA_CLOUD_ID", cloud_id),
            (
                "OPEN_COMPLIANCE_JIRA_TOKEN_FILE",
                jira_token.to_str().unwrap(),
            ),
        ];
        let load_jira = |entries: &[(&str, &str)]| {
            crate::jira::Config::from_settings(&policy, true, lookup(entries))
        };
        assert_eq!(
            OptionalConfiguration::jira(load_jira(&jira_oauth_entries)).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&jira_token, "   \n").unwrap();
        assert_eq!(
            OptionalConfiguration::jira(load_jira(&jira_oauth_entries)).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&jira_token, "bad\ntoken").unwrap();
        assert_eq!(
            OptionalConfiguration::jira(load_jira(&jira_oauth_entries)).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&jira_token, "jira-offline-oauth-token\n").unwrap();
        assert_eq!(
            OptionalConfiguration::jira(load_jira(&jira_oauth_entries)).await,
            OptionalConfiguration::Configured
        );

        let jira_scoped_entries = [
            ("OPEN_COMPLIANCE_JIRA_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_JIRA_CLOUD_ID", cloud_id),
            (
                "OPEN_COMPLIANCE_JIRA_TOKEN_FILE",
                jira_token.to_str().unwrap(),
            ),
            (
                "OPEN_COMPLIANCE_JIRA_ACCOUNT_EMAIL",
                "compliance-bot@northwind.example",
            ),
        ];
        assert_eq!(
            OptionalConfiguration::jira(load_jira(&jira_scoped_entries)).await,
            OptionalConfiguration::Configured
        );

        // Linear: disabled, invalid settings, missing/blank/control-char/lin_api_/valid OAuth
        // bearer token file.
        assert_eq!(
            OptionalConfiguration::linear(crate::linear::Config::from_settings(
                &policy,
                true,
                lookup(&[]),
            ))
            .await,
            OptionalConfiguration::Disabled
        );
        assert_eq!(
            OptionalConfiguration::linear(crate::linear::Config::from_settings(
                &policy,
                true,
                lookup(&[
                    ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", "-bad-slug"),
                    (
                        "OPEN_COMPLIANCE_LINEAR_TOKEN_FILE",
                        linear_token.to_str().unwrap(),
                    ),
                ]),
            ))
            .await,
            OptionalConfiguration::Invalid
        );
        let linear_entries = [
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", "northwind"),
            (
                "OPEN_COMPLIANCE_LINEAR_TOKEN_FILE",
                linear_token.to_str().unwrap(),
            ),
        ];
        let load_linear =
            || crate::linear::Config::from_settings(&policy, true, lookup(&linear_entries));
        assert_eq!(
            OptionalConfiguration::linear(load_linear()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&linear_token, "  \n").unwrap();
        assert_eq!(
            OptionalConfiguration::linear(load_linear()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&linear_token, "bad\ntoken").unwrap();
        assert_eq!(
            OptionalConfiguration::linear(load_linear()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&linear_token, "lin_api_rejected_personal_key\n").unwrap();
        assert_eq!(
            OptionalConfiguration::linear(load_linear()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&linear_token, "linear-offline-oauth-token\n").unwrap();
        assert_eq!(
            OptionalConfiguration::linear(load_linear()).await,
            OptionalConfiguration::Configured
        );

        // Linear OAuth client_credentials mode: mutually exclusive with token file, invalid while
        // client secret file is missing/blank/control-char, configured when readable.
        let linear_secret = directory.path().join("linear-client-secret");
        assert_eq!(
            OptionalConfiguration::linear(crate::linear::Config::from_settings(
                &policy,
                true,
                lookup(&[
                    ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", "northwind"),
                    (
                        "OPEN_COMPLIANCE_LINEAR_TOKEN_FILE",
                        linear_token.to_str().unwrap(),
                    ),
                    ("OPEN_COMPLIANCE_LINEAR_CLIENT_ID", "linear-client-id"),
                    (
                        "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE",
                        linear_secret.to_str().unwrap(),
                    ),
                ]),
            ))
            .await,
            OptionalConfiguration::Invalid
        );
        let linear_oauth_entries = [
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_CLIENT_ID", "linear-client-id"),
            (
                "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE",
                linear_secret.to_str().unwrap(),
            ),
        ];
        let load_linear_oauth =
            || crate::linear::Config::from_settings(&policy, true, lookup(&linear_oauth_entries));
        assert_eq!(
            OptionalConfiguration::linear(load_linear_oauth()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&linear_secret, "  \n").unwrap();
        assert_eq!(
            OptionalConfiguration::linear(load_linear_oauth()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&linear_secret, "bad\nsecret").unwrap();
        assert_eq!(
            OptionalConfiguration::linear(load_linear_oauth()).await,
            OptionalConfiguration::Invalid
        );
        std::fs::write(&linear_secret, "linear-oauth-client-secret-valid\n").unwrap();
        assert_eq!(
            OptionalConfiguration::linear(load_linear_oauth()).await,
            OptionalConfiguration::Configured
        );
    }

    #[tokio::test]
    async fn snyk_offline_check_validates_settings_region_org_id_and_token_file() {
        let directory = tempfile::tempdir().unwrap();
        let token_file = directory.path().join("snyk-token");
        let policy =
            crate::access::AccessPolicy::new("https://compliance.example.com", false, false)
                .unwrap();

        let mut ready = base_report();
        ready.snyk = OptionalConfiguration::Configured;
        assert!(ready.ready());
        assert_eq!(serde_json::to_value(&ready).unwrap()["snyk"], "configured");

        let mut invalid = base_report();
        invalid.snyk = OptionalConfiguration::Invalid;
        assert!(!invalid.ready());
        assert_eq!(serde_json::to_value(&invalid).unwrap()["snyk"], "invalid");

        // Disabled when all settings unset.
        assert_eq!(
            OptionalConfiguration::snyk(crate::snyk::Config::from_settings(
                &policy,
                true,
                lookup(&[]),
            ))
            .await,
            OptionalConfiguration::Disabled
        );

        // Invalid region, demo workspace, and invalid org UUID all refuse.
        for bad in [
            vec![
                ("OPEN_COMPLIANCE_SNYK_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_SNYK_REGION", "SNYK-XX-99"),
                (
                    "OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE",
                    token_file.to_str().unwrap(),
                ),
            ],
            vec![
                ("OPEN_COMPLIANCE_SNYK_WORKSPACE", "demo"),
                ("OPEN_COMPLIANCE_SNYK_REGION", "SNYK-US-01"),
                (
                    "OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE",
                    token_file.to_str().unwrap(),
                ),
            ],
            vec![
                ("OPEN_COMPLIANCE_SNYK_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_SNYK_REGION", "SNYK-EU-01"),
                (
                    "OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE",
                    token_file.to_str().unwrap(),
                ),
                ("OPEN_COMPLIANCE_SNYK_ORG_ID", "not-a-uuid"),
            ],
        ] {
            assert_eq!(
                OptionalConfiguration::snyk(crate::snyk::Config::from_settings(
                    &policy,
                    true,
                    lookup(&bad),
                ))
                .await,
                OptionalConfiguration::Invalid
            );
        }

        let entries = [
            ("OPEN_COMPLIANCE_SNYK_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_SNYK_REGION", "snyk-eu-01"),
            (
                "OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE",
                token_file.to_str().unwrap(),
            ),
            (
                "OPEN_COMPLIANCE_SNYK_ORG_ID",
                "11111111-2222-4333-8444-555555555501",
            ),
        ];
        let load = || crate::snyk::Config::from_settings(&policy, true, lookup(&entries));
        // Missing token file -> Invalid.
        assert_eq!(
            OptionalConfiguration::snyk(load()).await,
            OptionalConfiguration::Invalid
        );
        // Blank token file -> Invalid.
        std::fs::write(&token_file, "  \n").unwrap();
        assert_eq!(
            OptionalConfiguration::snyk(load()).await,
            OptionalConfiguration::Invalid
        );
        // Whitespace inside token -> Invalid.
        std::fs::write(&token_file, "bad token\n").unwrap();
        assert_eq!(
            OptionalConfiguration::snyk(load()).await,
            OptionalConfiguration::Invalid
        );
        // Valid token file -> Configured.
        std::fs::write(&token_file, "snyk-offline-service-account-token\n").unwrap();
        assert_eq!(
            OptionalConfiguration::snyk(load()).await,
            OptionalConfiguration::Configured
        );
    }
}
