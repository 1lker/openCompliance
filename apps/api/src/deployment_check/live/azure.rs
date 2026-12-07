//! Setup check of the Azure connector: the credential source in use gets a token, and each
//! configured subscription is readable, in the configured tenant and grants every permission
//! the shipped tests read with.

use std::sync::Arc;

use crate::azure::{
    Config,
    auth::{self, AuthError, CredentialSource},
    routes::{self, SubscriptionAccess},
    schedule,
    source::{Arm, Fetch},
};

use super::{FIX_CONFIGURATION, Probe, ProbeId, Scope, Setup, paused_probe};

pub(super) async fn probes(
    setup: &Setup<Arc<Config>>,
    scope: Scope<'_>,
    paused: bool,
) -> Vec<Probe> {
    match setup {
        Setup::Ready(config) if scope.includes(&config.workspace) => {
            if paused {
                return vec![paused_probe(ProbeId::AzureConnection)];
            }
            vec![connection(config).await]
        }
        Setup::Invalid => vec![Probe::skipped(
            ProbeId::AzureConnection,
            "invalid_configuration",
            FIX_CONFIGURATION,
        )],
        // A connector bound to another workspace reads exactly like no connector.
        Setup::Disabled | Setup::Ready(_) => vec![Probe::skipped(
            ProbeId::AzureConnection,
            "not_enabled",
            "The Azure connector is not enabled.",
        )],
    }
}

async fn connection(config: &Config) -> Probe {
    let Ok(client) = schedule::client() else {
        return Probe::failed(
            ProbeId::AzureConnection,
            "client_unavailable",
            "The server could not start an HTTP client for Azure. Restart the service and run this check again.",
        );
    };
    match auth::token(&client, &config.tenant_id, &config.credentials).await {
        Ok(token) => subscriptions(&Arm::new(client, token), config).await,
        Err(error) => credential(config.credentials.source(), error),
    }
}

/// Names the credential source in use and what went wrong with it.
pub(super) fn credential(source: CredentialSource, error: AuthError) -> Probe {
    let id = ProbeId::AzureConnection;
    match (source, error) {
        (_, AuthError::Unavailable) => Probe::failed(
            id,
            "token_endpoint_unreachable",
            "Microsoft Entra ID could not be reached. Check outbound HTTPS access to login.microsoftonline.com and management.azure.com from this host.",
        ),
        (CredentialSource::ClientSecret, AuthError::Unreadable) => Probe::failed(
            id,
            "client_secret_unreadable",
            "The client secret file cannot be read. Check OPEN_COMPLIANCE_AZURE_CLIENT_SECRET_FILE names a readable, non-empty file on the server.",
        ),
        (CredentialSource::ClientSecret, AuthError::Refused) => Probe::failed(
            id,
            "client_secret_refused",
            "Microsoft Entra ID refused the client secret. Check OPEN_COMPLIANCE_AZURE_TENANT_ID and OPEN_COMPLIANCE_AZURE_CLIENT_ID, and that the secret has not expired.",
        ),
        (CredentialSource::ClientCertificate, AuthError::Unreadable) => Probe::failed(
            id,
            "client_certificate_unreadable",
            "The certificate file cannot be read or holds no RSA private key and certificate. Check OPEN_COMPLIANCE_AZURE_CLIENT_CERTIFICATE_FILE names a PEM file with both.",
        ),
        (CredentialSource::ClientCertificate, AuthError::Refused) => Probe::failed(
            id,
            "client_certificate_refused",
            "Microsoft Entra ID refused the certificate. Check OPEN_COMPLIANCE_AZURE_TENANT_ID and OPEN_COMPLIANCE_AZURE_CLIENT_ID, and that the certificate is uploaded to the app registration and has not expired.",
        ),
        (CredentialSource::AzureCli, AuthError::Unreadable) => Probe::failed(
            id,
            "azure_cli_missing",
            "No Azure CLI was found on the server. Install it and run az login, or set OPEN_COMPLIANCE_AZURE_CLIENT_ID with a client secret or certificate file.",
        ),
        (CredentialSource::AzureCli, AuthError::Refused) => Probe::failed(
            id,
            "azure_cli_signed_out",
            "The Azure CLI on the server has no login for the configured tenant. Run az login --tenant with OPEN_COMPLIANCE_AZURE_TENANT_ID.",
        ),
    }
}

async fn subscriptions(fetch: &impl Fetch, config: &Config) -> Probe {
    let id = ProbeId::AzureConnection;
    let checks = routes::verify_with(fetch, config).await;
    let access = |wanted: SubscriptionAccess| checks.iter().any(|check| check.access() == wanted);
    if access(SubscriptionAccess::OtherTenant) {
        return Probe::failed(
            id,
            "subscription_in_other_tenant",
            "A configured subscription belongs to another tenant and is refused. Check OPEN_COMPLIANCE_AZURE_TENANT_ID and OPEN_COMPLIANCE_AZURE_SUBSCRIPTIONS; Verify connection names it.",
        );
    }
    if access(SubscriptionAccess::Unreadable) {
        return Probe::failed(
            id,
            "subscription_unreadable",
            "A configured subscription cannot be read by this identity. Assign Reader on it with deploy/azure/setup-read-only.sh; Verify connection names it.",
        );
    }
    if access(SubscriptionAccess::NotEnabled) {
        return Probe::warning(
            id,
            "subscription_not_enabled",
            "A configured subscription is not Enabled, so its tests record insufficient evidence. Verify connection names it.",
        );
    }
    if checks.iter().any(|check| !check.complete()) {
        return Probe::failed(
            id,
            "permission_missing",
            "The identity lacks a permission the tests read with on a configured subscription. Assign Reader on it with deploy/azure/setup-read-only.sh; Verify connection names each missing permission.",
        );
    }
    verified(config.credentials.source())
}

/// A passing check names the credential source in use.
pub(super) fn verified(source: CredentialSource) -> Probe {
    let id = ProbeId::AzureConnection;
    match source {
        CredentialSource::ClientSecret => Probe::ok(id, "client_secret_verified").with_hint(
            "Signs in with the client secret file in OPEN_COMPLIANCE_AZURE_CLIENT_SECRET_FILE.",
        ),
        CredentialSource::ClientCertificate => Probe::ok(id, "client_certificate_verified")
            .with_hint(
                "Signs in with the certificate file in OPEN_COMPLIANCE_AZURE_CLIENT_CERTIFICATE_FILE.",
            ),
        CredentialSource::AzureCli => Probe::ok(id, "azure_cli_verified").with_hint(
            "Signs in with the Azure CLI login on this host. For a deployed server, set OPEN_COMPLIANCE_AZURE_CLIENT_ID with a client secret or certificate file.",
        ),
    }
}
