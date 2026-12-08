//! Setup check of the Microsoft Defender for Endpoint connector: every required setting is present
//! and valid, and the configured client secret or RSA certificate PEM file is readable on the
//! server.

use std::sync::Arc;

use url::Url;

use crate::{
    access::AccessPolicy,
    microsoft_defender_endpoint::{
        Config, SETTINGS,
        auth::{self, AuthError, CredentialSource, Credentials},
    },
};

use super::{ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace};

const WORKSPACE: &str = SETTINGS[0];
const TENANT_ID: &str = SETTINGS[1];
const CLIENT_ID: &str = SETTINGS[2];
const CLIENT_SECRET_FILE: &str = SETTINGS[3];
const CLIENT_CERTIFICATE_FILE: &str = SETTINGS[4];

/// Why the deployment's Microsoft Defender for Endpoint settings were refused before reading the
/// credential file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    SignInRequired,
    Workspace,
    TenantId,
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
    match Config::from_settings(policy, shared_oidc, &read) {
        Ok(None) => ConnectorSetup::Disabled,
        Ok(Some(config)) => ConnectorSetup::Ready(config),
        Err(error) => ConnectorSetup::Invalid {
            workspace: configured_workspace(WORKSPACE, &read),
            issue: classify(policy, shared_oidc, &error.to_string()),
        },
    }
}

fn has_setting_prefix(message: &str, key: &str) -> bool {
    message
        .strip_prefix(key)
        .is_some_and(|rest| rest.starts_with(' '))
}

fn classify(policy: &AccessPolicy, shared_oidc: bool, message: &str) -> Issue {
    if policy.public_demo {
        return Issue::PublicDemo;
    }
    if !shared_oidc {
        return Issue::SignInRequired;
    }
    if has_setting_prefix(message, WORKSPACE) {
        Issue::Workspace
    } else if has_setting_prefix(message, TENANT_ID) {
        Issue::TenantId
    } else if has_setting_prefix(message, CLIENT_ID) {
        Issue::ClientId
    } else if message.contains("are both set") {
        Issue::BothCredentialFiles
    } else if message.contains(" or ") && message.contains(CLIENT_CERTIFICATE_FILE) {
        Issue::CredentialFileMissing
    } else if has_setting_prefix(message, CLIENT_SECRET_FILE) {
        Issue::ClientSecretFile
    } else if has_setting_prefix(message, CLIENT_CERTIFICATE_FILE) {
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
        ConnectorSetup::Ready(config) if scope.includes(config.workspace()) => {
            vec![check(config).await]
        }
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
                ProbeId::MicrosoftDefenderEndpointConnection,
                "not_enabled",
                "The Microsoft Defender for Endpoint connector is not enabled.",
            )]
        }
    }
}

/// Checks that the configured secret or RSA certificate PEM file is present, readable and valid,
/// without printing or logging its contents.
pub(crate) async fn credential_check(config: &Config) -> Result<CredentialSource, AuthError> {
    match config.credentials() {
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
            let login_origin = Url::parse(auth::LOGIN_ORIGIN).map_err(|_| AuthError::Unreadable)?;
            let audience = auth::token_endpoint(&login_origin, config.tenant_id());
            let _assertion = auth::client_assertion(pem, client_id, audience.as_str())?;
            Ok(CredentialSource::ClientCertificate)
        }
    }
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::MicrosoftDefenderEndpointConnection;
    match credential_check(config).await {
        Ok(CredentialSource::ClientSecret) => Probe::ok(id, "client_secret_configured").with_hint(
            "Reads the client secret from OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE.",
        ),
        Ok(CredentialSource::ClientCertificate) => {
            Probe::ok(id, "client_certificate_configured").with_hint(
                "Reads the client certificate from OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE.",
            )
        }
        Err(AuthError::NotRsaKey) => Probe::failed(
            id,
            "client_certificate_not_rsa",
            "The certificate file's private key is not an RSA key. Check OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE holds an RSA private key and certificate.",
        ),
        Err(_) => match config.credential_source() {
            CredentialSource::ClientSecret => Probe::failed(
                id,
                "client_secret_unreadable",
                "The Microsoft Defender for Endpoint client secret file cannot be read or is empty. Check OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE names a readable, non-empty file on the server.",
            ),
            CredentialSource::ClientCertificate => Probe::failed(
                id,
                "client_certificate_unreadable",
                "The Microsoft Defender for Endpoint certificate file cannot be read or holds no RSA private key and certificate. Check OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE names a readable PEM file with both.",
            ),
        },
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::MicrosoftDefenderEndpointConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Microsoft Defender for Endpoint. Remove the OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_* settings or turn the public demo off.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the Microsoft Defender for Endpoint connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE to the workspace that owns the Microsoft Defender for Endpoint connector.",
        ),
        Issue::TenantId => Probe::failed(
            id,
            "tenant_id_missing",
            "Set OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID to the Microsoft Entra ID directory (tenant) GUID.",
        ),
        Issue::ClientId => Probe::failed(
            id,
            "client_id_missing",
            "Set OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID to the app registration's application (client) GUID.",
        ),
        Issue::BothCredentialFiles => Probe::failed(
            id,
            "multiple_credential_files",
            "Both OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE and OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE are set. Set only one.",
        ),
        Issue::CredentialFileMissing => Probe::failed(
            id,
            "credential_file_missing",
            "Set OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE or OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE to the app's credential file on the server.",
        ),
        Issue::ClientSecretFile => Probe::failed(
            id,
            "client_secret_file_missing",
            "Set OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE to a readable file path on the server.",
        ),
        Issue::ClientCertificateFile => Probe::failed(
            id,
            "client_certificate_file_missing",
            "Set OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE to a readable PEM file path on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
