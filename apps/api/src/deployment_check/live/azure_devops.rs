//! Setup check of the Azure DevOps Services connector: deployment settings are valid and the
//! configured credential file (or managed identity setting) is ready to use without printing
//! secrets.

use std::{io, sync::Arc};

use open_compliance_connectors::secret_file;
use open_compliance_core::server_secret::{self, EncryptionSecret};

use crate::{
    access::AccessPolicy,
    azure_devops::{
        Config,
        auth::{self, AuthKind, SecretMaterial},
    },
};

use super::{ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace};

/// Why the deployment's Azure DevOps Services settings were refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    ApprovalExample,
    SignInRequired,
    Workspace,
    CredentialSource,
    SecretFile,
    ClientId,
    EncryptionSecret,
    Invalid,
}

pub(crate) fn load(policy: &AccessPolicy, shared_oidc: bool) -> ConnectorSetup<Arc<Config>, Issue> {
    load_with(
        policy,
        shared_oidc,
        crate::config::setting,
        server_secret::configure,
    )
}

pub(crate) fn load_with(
    policy: &AccessPolicy,
    shared_oidc: bool,
    read: impl Fn(&str) -> Option<String>,
    secret: impl FnOnce() -> io::Result<Option<EncryptionSecret>>,
) -> ConnectorSetup<Arc<Config>, Issue> {
    match Config::load_with(policy, shared_oidc, &read, secret) {
        Ok(None) => ConnectorSetup::Disabled,
        Ok(Some(config)) => ConnectorSetup::Ready(config),
        Err(error) => ConnectorSetup::Invalid {
            workspace: configured_workspace("OPEN_COMPLIANCE_AZURE_DEVOPS_WORKSPACE", &read),
            issue: classify(policy, shared_oidc, &error.to_string()),
        },
    }
}

fn classify(policy: &AccessPolicy, shared_oidc: bool, message: &str) -> Issue {
    if policy.public_demo {
        return Issue::PublicDemo;
    }
    if policy.approval_example {
        return Issue::ApprovalExample;
    }
    if !shared_oidc {
        return Issue::SignInRequired;
    }
    if message.contains("OPEN_COMPLIANCE_AZURE_DEVOPS_WORKSPACE") {
        Issue::Workspace
    } else if message.contains("OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE") {
        Issue::EncryptionSecret
    } else if message.contains("OPEN_COMPLIANCE_AZURE_DEVOPS_CLIENT_ID") {
        Issue::ClientId
    } else if message.contains("_FILE") {
        Issue::SecretFile
    } else if message.contains("OPEN_COMPLIANCE_AZURE_DEVOPS_MANAGED_IDENTITY")
        || message.contains("exactly one")
    {
        Issue::CredentialSource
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
                ProbeId::AzureDevopsConnection,
                "not_enabled",
                "The Azure DevOps Services connector is not enabled.",
            )]
        }
    }
}

/// Checks that the configured credential file is a readable regular file holding valid material
/// (or that secretless managed identity is selected), without printing or logging its contents.
pub(crate) async fn credential_readable(config: &Config) -> bool {
    let Some(path) = config.secret_file() else {
        return config.auth_kind() == AuthKind::EntraManagedIdentity;
    };
    let Ok(buffer) = secret_file::read(path).await else {
        return false;
    };
    let Some(material) = SecretMaterial::parse(buffer.as_str()) else {
        return false;
    };
    if config.auth_kind() == AuthKind::EntraClientCertificate {
        let valid_pem = auth::validate_certificate_pem(buffer.as_str()).is_ok();
        drop(material);
        return valid_pem;
    }
    drop(material);
    true
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::AzureDevopsConnection;
    if !credential_readable(config).await {
        return Probe::failed(
            id,
            "credential_unreadable",
            "The Azure DevOps Services credential file cannot be read or is not a valid regular file. Check the configured OPEN_COMPLIANCE_AZURE_DEVOPS_*_FILE setting.",
        );
    }
    match config.auth_kind() {
        AuthKind::EntraManagedIdentity => Probe::ok(id, "managed_identity_configured").with_hint(
            "Signs in with Azure managed identity configured by OPEN_COMPLIANCE_AZURE_DEVOPS_MANAGED_IDENTITY.",
        ),
        AuthKind::EntraClientSecret => Probe::ok(id, "client_secret_configured").with_hint(
            "Reads the Microsoft Entra client secret from OPEN_COMPLIANCE_AZURE_DEVOPS_CLIENT_SECRET_FILE.",
        ),
        AuthKind::EntraClientCertificate => Probe::ok(id, "client_certificate_configured")
            .with_hint(
                "Reads the Microsoft Entra client certificate from OPEN_COMPLIANCE_AZURE_DEVOPS_CLIENT_CERTIFICATE_FILE.",
            ),
        AuthKind::Pat => Probe::ok(id, "pat_configured")
            .with_hint("Reads the Azure DevOps personal access token from OPEN_COMPLIANCE_AZURE_DEVOPS_PAT_FILE."),
        AuthKind::DelegatedToken => Probe::ok(id, "delegated_token_configured").with_hint(
            "Reads the delegated Entra bearer token from OPEN_COMPLIANCE_AZURE_DEVOPS_DELEGATED_TOKEN_FILE.",
        ),
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::AzureDevopsConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot hold Azure DevOps Services credentials. Remove the OPEN_COMPLIANCE_AZURE_DEVOPS_* settings or turn the public demo off.",
        ),
        Issue::ApprovalExample => Probe::failed(
            id,
            "approval_example",
            "The approval example cannot hold Azure DevOps Services credentials. Remove the OPEN_COMPLIANCE_AZURE_DEVOPS_* settings.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the Azure DevOps Services connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_AZURE_DEVOPS_WORKSPACE to the private workspace that owns the Azure DevOps Services connector.",
        ),
        Issue::CredentialSource => Probe::failed(
            id,
            "credential_source_invalid",
            "Set exactly one Azure DevOps Services credential source: OPEN_COMPLIANCE_AZURE_DEVOPS_MANAGED_IDENTITY or one OPEN_COMPLIANCE_AZURE_DEVOPS_*_FILE setting.",
        ),
        Issue::SecretFile => Probe::failed(
            id,
            "credential_unreadable",
            "Check that the configured OPEN_COMPLIANCE_AZURE_DEVOPS_*_FILE setting names a readable, non-empty regular file on the server.",
        ),
        Issue::ClientId => Probe::failed(
            id,
            "client_id_invalid",
            "OPEN_COMPLIANCE_AZURE_DEVOPS_CLIENT_ID must be a GUID and may only be set when OPEN_COMPLIANCE_AZURE_DEVOPS_MANAGED_IDENTITY is enabled.",
        ),
        Issue::EncryptionSecret => Probe::failed(
            id,
            "encryption_secret_missing",
            "Set OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE to a readable file holding at least 32 bytes to seal file-based Azure DevOps credentials.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
