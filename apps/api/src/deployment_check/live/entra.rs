//! Setup check of the Microsoft Entra ID connector: every required setting is present and valid,
//! and the configured client secret or RSA certificate PEM file is readable on the server.

use std::sync::Arc;

use crate::{
    access::AccessPolicy,
    entra::{
        Config, Credentials,
        auth::{self, AuthError, CredentialSource},
    },
};

use super::{ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace};

/// Why the deployment's Microsoft Entra ID settings were refused before reading the credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    SignInRequired,
    Workspace,
    TenantId,
    RetiredAccountsOnly,
    ClientId,
    BothCredentialFiles,
    CredentialFileMissing,
    ClientSecretFile,
    ClientCertificateFile,
    Invalid,
}

pub(crate) fn load(policy: &AccessPolicy, shared_oidc: bool) -> ConnectorSetup<Arc<Config>, Issue> {
    load_with(policy, shared_oidc, crate::config::setting)
}

pub(crate) fn load_with(
    policy: &AccessPolicy,
    shared_oidc: bool,
    read: impl Fn(&str) -> Option<String>,
) -> ConnectorSetup<Arc<Config>, Issue> {
    let result = Config::from_settings(policy, shared_oidc, |key| {
        read(&format!("OPEN_COMPLIANCE_ENTRA_{key}"))
    });
    match result {
        Ok(None) => {
            if read(crate::entra::LEGACY_ACCOUNTS_SETTING).is_some_and(|raw| !raw.is_empty()) {
                ConnectorSetup::Invalid {
                    workspace: None,
                    issue: Issue::RetiredAccountsOnly,
                }
            } else {
                ConnectorSetup::Disabled
            }
        }
        Ok(Some(config)) => ConnectorSetup::Ready(config),
        Err(error) => ConnectorSetup::Invalid {
            workspace: configured_workspace("OPEN_COMPLIANCE_ENTRA_WORKSPACE", &read),
            issue: classify(policy, shared_oidc, &error.to_string()),
        },
    }
}

fn classify(policy: &AccessPolicy, shared_oidc: bool, message: &str) -> Issue {
    if policy.public_demo {
        return Issue::PublicDemo;
    }
    if !shared_oidc {
        return Issue::SignInRequired;
    }
    if message.starts_with("OPEN_COMPLIANCE_ENTRA_WORKSPACE ") {
        Issue::Workspace
    } else if message.starts_with("OPEN_COMPLIANCE_ENTRA_TENANT_ID ") {
        Issue::TenantId
    } else if message.starts_with("OPEN_COMPLIANCE_ENTRA_CLIENT_ID ") {
        Issue::ClientId
    } else if message.contains("are both set") {
        Issue::BothCredentialFiles
    } else if message.contains("or OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE") {
        Issue::CredentialFileMissing
    } else if message.starts_with("OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE ") {
        Issue::ClientSecretFile
    } else if message.starts_with("OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE ") {
        Issue::ClientCertificateFile
    } else {
        Issue::Invalid
    }
}

pub(super) async fn probes(
    setup: &ConnectorSetup<Arc<Config>, Issue>,
    scope: Scope<'_>,
) -> Vec<Probe> {
    match setup {
        ConnectorSetup::Ready(config) if scope.includes(&config.workspace) => {
            vec![check(config).await]
        }
        ConnectorSetup::Invalid {
            issue: Issue::RetiredAccountsOnly,
            ..
        } => match scope {
            Scope::Installation => vec![refusal(Issue::RetiredAccountsOnly)],
            Scope::Workspace(_) => vec![Probe::skipped(
                ProbeId::EntraConnection,
                "not_enabled",
                "The Microsoft Entra ID connector is not enabled.",
            )],
        },
        ConnectorSetup::Invalid { workspace, issue }
            if workspace
                .as_deref()
                .is_none_or(|workspace| scope.includes(workspace)) =>
        {
            vec![refusal(*issue)]
        }
        // A connector bound to another workspace reads exactly like no connector.
        ConnectorSetup::Disabled | ConnectorSetup::Ready(_) | ConnectorSetup::Invalid { .. } => {
            vec![Probe::skipped(
                ProbeId::EntraConnection,
                "not_enabled",
                "The Microsoft Entra ID connector is not enabled.",
            )]
        }
    }
}

/// Checks that the configured secret or RSA certificate PEM file is present, readable and valid,
/// without printing or logging its contents.
pub(crate) async fn credential_check(config: &Config) -> Result<CredentialSource, AuthError> {
    check_credentials(&config.tenant_id, &config.credentials).await
}

/// Checks a Microsoft Entra app-registration secret or RSA certificate PEM file (PS256 per
/// <https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials>) without
/// printing or logging its contents.
pub(super) async fn check_credentials(
    tenant_id: &str,
    credentials: &Credentials,
) -> Result<CredentialSource, AuthError> {
    match credentials {
        Credentials::ClientSecret { file, .. } => {
            let secret = tokio::fs::read_to_string(file)
                .await
                .map_err(|_| AuthError::Unreadable)?;
            if secret.trim().is_empty() {
                return Err(AuthError::Unreadable);
            }
            Ok(CredentialSource::ClientSecret)
        }
        Credentials::ClientCertificate { client_id, file } => {
            let pem = tokio::fs::read_to_string(file)
                .await
                .map_err(|_| AuthError::Unreadable)?;
            let pem = pem.trim();
            if pem.is_empty() {
                return Err(AuthError::Unreadable);
            }
            let audience = auth::token_endpoint(tenant_id);
            let _assertion = auth::client_assertion(pem, client_id, &audience)?;
            Ok(CredentialSource::ClientCertificate)
        }
    }
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::EntraConnection;
    match credential_check(config).await {
        Ok(source) if config.legacy_accounts_set() => Probe::warning(
            id,
            "retired_accounts_setting",
            match source {
                CredentialSource::ClientSecret => {
                    "Reads the client secret from OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE. OPEN_COMPLIANCE_ENTRA_ACCOUNTS is no longer read and can be removed."
                }
                CredentialSource::ClientCertificate => {
                    "Reads the client certificate from OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE. OPEN_COMPLIANCE_ENTRA_ACCOUNTS is no longer read and can be removed."
                }
            },
        ),
        Ok(CredentialSource::ClientSecret) => Probe::ok(id, "client_secret_configured")
            .with_hint("Reads the client secret from OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE."),
        Ok(CredentialSource::ClientCertificate) => Probe::ok(id, "client_certificate_configured")
            .with_hint(
                "Reads the client certificate from OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE.",
            ),
        Err(AuthError::NotRsaKey) => Probe::failed(
            id,
            "client_certificate_not_rsa",
            "The certificate file's private key is not an RSA key. Check OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE holds an RSA private key and certificate.",
        ),
        Err(_) => match CredentialSource::from(config.credentials.source()) {
            CredentialSource::ClientSecret => Probe::failed(
                id,
                "client_secret_unreadable",
                "The Microsoft Entra ID client secret file cannot be read or is empty. Check OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE names a readable, non-empty file on the server.",
            ),
            CredentialSource::ClientCertificate => Probe::failed(
                id,
                "client_certificate_unreadable",
                "The Microsoft Entra ID certificate file cannot be read or holds no RSA private key and certificate. Check OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE names a readable PEM file with both.",
            ),
        },
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::EntraConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Microsoft Entra ID. Remove the OPEN_COMPLIANCE_ENTRA_* settings or turn the public demo off.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the Microsoft Entra ID connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_ENTRA_WORKSPACE to the workspace that owns the Microsoft Entra ID connector.",
        ),
        Issue::TenantId => Probe::failed(
            id,
            "tenant_id_missing",
            "Set OPEN_COMPLIANCE_ENTRA_TENANT_ID to the Microsoft Entra ID directory (tenant) GUID.",
        ),
        Issue::RetiredAccountsOnly => Probe::warning(
            id,
            "retired_accounts_setting",
            "OPEN_COMPLIANCE_ENTRA_ACCOUNTS is no longer read and can be removed.",
        ),
        Issue::ClientId => Probe::failed(
            id,
            "client_id_missing",
            "Set OPEN_COMPLIANCE_ENTRA_CLIENT_ID to the app registration's application (client) GUID.",
        ),
        Issue::BothCredentialFiles => Probe::failed(
            id,
            "multiple_credential_files",
            "Both OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE and OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE are set. Set only one.",
        ),
        Issue::CredentialFileMissing => Probe::failed(
            id,
            "credential_file_missing",
            "Set OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE or OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE to the app's credential file on the server.",
        ),
        Issue::ClientSecretFile => Probe::failed(
            id,
            "client_secret_file_missing",
            "Set OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE to a readable file path on the server.",
        ),
        Issue::ClientCertificateFile => Probe::failed(
            id,
            "client_certificate_file_missing",
            "Set OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE to a readable PEM file path on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
