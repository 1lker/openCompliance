use std::{io, path::Path, sync::Arc};

use open_compliance_connectors::token_account::TokenAccount;
use serde::Serialize;

use super::{DATABASE_CHECK_TIMEOUT, check_pool, live};
use crate::{github_inventory, github_routes};

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Access {
    Valid,
    Invalid,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Authentication {
    Preview,
    OidcConfigured,
    ApprovalExample,
    Invalid,
    NotChecked,
}

#[derive(Clone, Copy, Serialize)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
#[serde(rename_all = "snake_case")]
pub(super) enum OptionalConfiguration {
    Disabled,
    Configured,
    Invalid,
    NotChecked,
}

impl OptionalConfiguration {
    pub(super) fn from_result<T>(result: std::io::Result<Option<T>>) -> Self {
        match result {
            Ok(None) => Self::Disabled,
            Ok(Some(_)) => Self::Configured,
            Err(_) => Self::Invalid,
        }
    }

    pub(super) fn valid(self) -> bool {
        matches!(self, Self::Disabled | Self::Configured)
    }

    /// The server starts with a GitHub key it cannot read, so `configure` accepts one. The
    /// check holds the connection to the key it would sign with: the inventory's active
    /// reference after a rotation, else the environment key. One that is missing or holds no
    /// RSA private key is invalid.
    pub(super) async fn github(result: io::Result<Option<github_routes::Connection>>) -> Self {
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

    pub(super) async fn entra(result: io::Result<Option<Arc<crate::entra::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::entra::credential_check(&config).await.is_ok() {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn okta(
        result: io::Result<Option<Arc<crate::okta_connector::Config>>>,
    ) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::okta::private_key_readable(Path::new(&config.key_file())).await {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn rippling(result: io::Result<Option<Arc<crate::rippling::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if let Some(path) = config.token_file()
            && live::rippling::token_readable(path).await
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn jumpcloud(
        result: io::Result<Option<Arc<crate::jumpcloud_connector::Config>>>,
    ) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::jumpcloud::api_key_readable(&config).await {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn token_connector<T>(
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

    pub(super) async fn intune(result: io::Result<Option<Arc<crate::intune::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::intune::credential_check(&config).await.is_ok() {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn jamf_pro(result: io::Result<Option<Arc<crate::jamf_pro::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::jamf_pro::secret_readable(Path::new(&config.secret_file())).await {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn kandji(result: io::Result<Option<Arc<crate::kandji::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if let Some(path) = config.token_file()
            && live::kandji::token_readable(path).await
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn fleet(result: io::Result<Option<Arc<crate::fleet::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::fleet::token_readable(Path::new(&config.token_file())).await {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn personio(result: io::Result<Option<Arc<crate::personio::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if let Some(path) = config.token_file()
            && live::personio::secret_readable(path).await
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }
    pub(super) async fn hibob(result: io::Result<Option<Arc<crate::hibob::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if let Some(path) = config.token_file()
            && live::hibob::secret_readable(path).await
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn auth0(result: io::Result<Option<Arc<crate::auth0::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if let Some(path) = config.token_file()
            && live::auth0::secret_readable(path).await
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn tailscale(
        result: io::Result<Option<Arc<crate::tailscale::Config>>>,
    ) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if let Some(path) = config.token_file()
            && live::tailscale::secret_readable(path).await
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn sentinelone(
        result: io::Result<Option<Arc<crate::sentinelone::Config>>>,
    ) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::sentinelone::secret_readable(Path::new(&config.secret_file())).await {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn oci(result: io::Result<Option<Arc<crate::oci::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::oci::token_readable(Path::new(&config.token_file())).await {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn anthropic(
        result: io::Result<Option<Arc<crate::anthropic::Config>>>,
    ) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if let Some(path) = config.token_file()
            && live::anthropic::token_readable(path).await
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn openai(result: io::Result<Option<Arc<crate::openai::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if let Some(path) = config.token_file()
            && live::openai::token_readable(path).await
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn clerk(result: io::Result<Option<Arc<crate::clerk::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if let Some(path) = config.token_file()
            && live::clerk::token_readable(path).await
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn doppler(result: io::Result<Option<Arc<crate::doppler::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if let Some(path) = config.token_file()
            && live::doppler::token_readable(path).await
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }
    pub(super) async fn hetzner(result: io::Result<Option<Arc<crate::hetzner::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::hetzner::tokens_readable(&config).await {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn terraform(
        result: io::Result<Option<Arc<crate::terraform::Config>>>,
    ) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::terraform::certificate_readable(config.certificate_file()).await
            && let Some(path) = config.token_file()
            && live::terraform::token_readable(path).await
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn kubernetes(
        result: io::Result<Option<Arc<crate::kubernetes::Config>>>,
    ) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if crate::kubernetes::client::ca(config.ca_file())
            .await
            .is_some()
            && live::kubernetes::token_readable(Path::new(&config.token_file())).await
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn sentry(result: io::Result<Option<Arc<crate::sentry::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if let Some(path) = config.token_file()
            && live::sentry::token_readable(path).await
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn posthog(result: io::Result<Option<Arc<crate::posthog::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if let Some(path) = config.token_file()
            && live::posthog::token_readable(path).await
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn notion(result: io::Result<Option<Arc<crate::notion::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if let Some(path) = config.token_file()
            && live::notion::token_readable(path).await
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn confluence(
        result: io::Result<Option<Arc<crate::confluence::Config>>>,
    ) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if let Some(path) = config.token_file()
            && live::confluence::token_readable(path).await
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn zendesk(result: io::Result<Option<Arc<crate::zendesk::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if let Some(path) = config.token_file()
            && live::zendesk::token_readable(path).await
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn crowdstrike_falcon(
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

    pub(super) async fn microsoft_defender_endpoint(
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

    pub(super) async fn datadog(result: io::Result<Option<Arc<crate::datadog::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::datadog::keys_check(&config).await == live::datadog::KeyCheck::Ok {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn knowbe4(result: io::Result<Option<Arc<crate::knowbe4::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if let Some(path) = config.token_file()
            && live::knowbe4::api_key_readable(path).await
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn onepassword(
        result: io::Result<Option<Arc<crate::onepassword::Config>>>,
    ) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if let Some(path) = config.token_file()
            && live::onepassword::secret_readable(path).await
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn pagerduty(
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

    pub(super) async fn bamboohr(result: io::Result<Option<Arc<crate::bamboohr::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::bamboohr::credential_check(&config).await.is_some() {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn deel(result: io::Result<Option<Arc<crate::deel::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if let Some(path) = config.token_file()
            && live::deel::token_readable(path).await
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn jira(result: io::Result<Option<Arc<crate::jira::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::jira::token_readable(config.token_file()).await {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn linear(result: io::Result<Option<Arc<crate::linear::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::linear::credentials_readable(config.credentials()).await {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn snyk(result: io::Result<Option<Arc<crate::snyk::Config>>>) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::snyk::token_readable(Path::new(&config.token_file())).await {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn sophos_central(
        result: io::Result<Option<Arc<crate::sophos_central::Config>>>,
    ) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if let Some(path) = config.token_file()
            && live::sophos_central::secret_readable(path).await
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn snowflake(
        result: io::Result<Option<Arc<crate::snowflake::Config>>>,
    ) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if let Some(path) = config.token_file()
            && live::snowflake::key_readable(path).await
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn tenable_vm(
        result: io::Result<Option<Arc<crate::tenable_vm::Config>>>,
    ) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::tenable_vm::keys_check(&config).await == live::tenable_vm::KeyCheck::Ok {
            Self::Configured
        } else {
            Self::Invalid
        }
    }

    pub(super) async fn qualys_vmdr(
        result: io::Result<Option<Arc<crate::qualys_vmdr::Config>>>,
    ) -> Self {
        let Ok(Some(config)) = result else {
            return Self::from_result(result);
        };
        if live::qualys_vmdr::credentials_check(&config).await
            == live::qualys_vmdr::CredentialCheck::Ok
        {
            Self::Configured
        } else {
            Self::Invalid
        }
    }
}
