use crate::{
    oidc_provider::{AcrAdvertisement, Config, Error, Provider},
    oidc_routes::ProviderSettings,
};

use super::{FIX_CONFIGURATION, Probe, ProbeId, Setup};

const PREVIEW_SIGN_IN: &str = "Shared workspaces can use built-in sign-in. No OpenID Connect provider is configured for discovery.";
const PREVIEW_SIGN_IN_ACR: &str =
    "There is no OpenID Connect provider to check for assurance levels.";

pub(super) async fn probes(setup: &Setup<ProviderSettings>) -> Vec<Probe> {
    match setup {
        Setup::Disabled => vec![
            Probe::skipped(ProbeId::OidcDiscovery, "preview_sign_in", PREVIEW_SIGN_IN),
            Probe::skipped(ProbeId::OidcAcr, "preview_sign_in", PREVIEW_SIGN_IN_ACR),
        ],
        Setup::Invalid => vec![
            Probe::skipped(
                ProbeId::OidcDiscovery,
                "invalid_configuration",
                FIX_CONFIGURATION,
            ),
            Probe::skipped(ProbeId::OidcAcr, "invalid_configuration", FIX_CONFIGURATION),
        ],
        Setup::Ready(settings) => {
            let (discovery, provider) = discovery(settings.config()).await;
            let acr = match &provider {
                Some(provider) => acr(provider),
                None => Probe::skipped(
                    ProbeId::OidcAcr,
                    "issuer_discovery_failed",
                    "The required assurance level can only be checked after issuer discovery works.",
                ),
            };
            vec![discovery, acr]
        }
    }
}

/// Fetches the issuer's discovery document and key set through the sign-in code path.
pub(super) async fn discovery(config: Config<'_>) -> (Probe, Option<Provider>) {
    match Provider::discover(config).await {
        Ok(provider) => (
            Probe::ok(ProbeId::OidcDiscovery, "issuer_discovered"),
            Some(provider),
        ),
        Err(Error::InvalidConfig) => (
            Probe::failed(
                ProbeId::OidcDiscovery,
                "invalid_configuration",
                FIX_CONFIGURATION,
            ),
            None,
        ),
        Err(_) => (
            Probe::failed(
                ProbeId::OidcDiscovery,
                "issuer_discovery_failed",
                "Issuer discovery failed. Check OPEN_COMPLIANCE_OIDC_ISSUER: the provider must answer at its /.well-known/openid-configuration address over HTTPS from this host, name itself with the same issuer URL, and serve its key set and token endpoint on allowed addresses.",
            ),
            None,
        ),
    }
}

/// Compares the assurance level sign-in requires with the levels the provider advertises.
pub(super) fn acr(provider: &Provider) -> Probe {
    match provider.acr_advertisement() {
        AcrAdvertisement::Listed => Probe::ok(ProbeId::OidcAcr, "acr_advertised"),
        AcrAdvertisement::NotRequired => Probe::skipped(
            ProbeId::OidcAcr,
            "acr_not_required",
            "Sign-in does not require an assurance level.",
        ),
        AcrAdvertisement::NotListed => Probe::failed(
            ProbeId::OidcAcr,
            "acr_not_advertised",
            "The provider does not list the required assurance level, so OpenID Connect sign-in may fail. Set OPEN_COMPLIANCE_OIDC_REQUIRED_ACR to a value the provider issues, or enable that level at the provider.",
        ),
        AcrAdvertisement::Unpublished => Probe::warning(
            ProbeId::OidcAcr,
            "acr_unpublished",
            "The provider does not publish the assurance levels it supports, so the required level could not be confirmed. Confirm it with a test sign-in.",
        ),
    }
}
