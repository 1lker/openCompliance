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
    Accounts,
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
        Ok(None) => ConnectorSetup::Disabled,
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
    } else if message.starts_with("OPEN_COMPLIANCE_ENTRA_ACCOUNTS ") {
        Issue::Accounts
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
        Err(_) => match config.credentials.source() {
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
        Issue::Accounts => Probe::failed(
            id,
            "accounts_missing",
            "Set OPEN_COMPLIANCE_ENTRA_ACCOUNTS to the comma-separated object IDs of the accounts to check.",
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

/// Converts a Microsoft Graph `IdentityRiskEvent.Read.All` consent verification probe into a
/// `Probe` (matching W17-I's Azure Graph consent reporting codes), reporting missing consent or
/// Entra ID P2 as a warning/diagnostic without failing local Entra credential verification or
/// blocking collection of unrelated Entra ID rules.
#[cfg(test)]
pub(crate) async fn risk_detections_consent_probe(fetch: &impl crate::entra::source::Fetch) -> Probe {
    use crate::entra::routes::{self, GraphConsent};

    let id = ProbeId::EntraConnection;
    let check = routes::verify_risk_detections_consent_with(fetch).await;
    match check.consent {
        GraphConsent::Granted => Probe::ok(id, "risk_detections_consent_verified").with_hint(
            "Confirmed Microsoft Graph IdentityRiskEvent.Read.All admin consent and Entra ID Protection risk detections access.",
        ),
        GraphConsent::Missing => Probe::warning(
            id,
            "graph_consent_missing",
            "Microsoft Graph application permission IdentityRiskEvent.Read.All lacks tenant admin consent or the tenant lacks Microsoft Entra ID P2, so microsoft-entra-id-risk-detections-triaged records insufficient evidence while other Entra ID tests continue to run.",
        ),
        GraphConsent::CredentialExpired => Probe::failed(
            id,
            "graph_credential_rejected",
            "Microsoft Graph rejected the bearer token while checking IdentityRiskEvent.Read.All consent. Check that the Entra client secret or RSA certificate has not expired.",
        ),
        GraphConsent::RateLimited => Probe::failed(
            id,
            "graph_rate_limited",
            "Microsoft Graph throttled the check for IdentityRiskEvent.Read.All consent; retry shortly.",
        ),
        GraphConsent::Unavailable => Probe::failed(
            id,
            "graph_unreachable",
            "Microsoft Graph could not be reached to confirm IdentityRiskEvent.Read.All consent. Check outbound HTTPS access to graph.microsoft.com and run this check again.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use serde_json::{Value, json};

    use crate::{
        deployment_check::live::{ProbeId, Status},
        entra::{
            collect, constants::IDENTITY_RISK_EVENT_READ, routes, source::{Fetch, SourceError},
        },
    };

    use super::risk_detections_consent_probe;

    struct FakeGraph {
        responses: HashMap<String, Result<Value, SourceError>>,
        calls: AtomicUsize,
    }

    impl FakeGraph {
        fn with_probe(response: Result<Value, SourceError>) -> Self {
            Self {
                responses: HashMap::from([(collect::risk_detections_probe_url(), response)]),
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl Fetch for FakeGraph {
        async fn get(&self, url: String) -> Result<Value, SourceError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.responses
                .get(&url)
                .cloned()
                .unwrap_or(Err(SourceError::NotFound))
        }
    }

    #[tokio::test]
    async fn risk_detections_consent_probe_reports_granted_missing_and_error_states() {
        let granted = FakeGraph::with_probe(Ok(json!({ "value": [] })));
        let probe = risk_detections_consent_probe(&granted).await;
        assert_eq!(probe.id, ProbeId::EntraConnection);
        assert_eq!(probe.status, Status::Ok);
        assert_eq!(probe.code, "risk_detections_consent_verified");
        assert_eq!(granted.calls.load(Ordering::SeqCst), 1);

        let missing = FakeGraph::with_probe(Err(SourceError::Refused));
        let check = routes::verify_risk_detections_consent_with(&missing).await;
        assert!(!check.complete());
        assert_eq!(
            check.missing_permissions,
            vec![IDENTITY_RISK_EVENT_READ.to_owned()]
        );
        let probe = risk_detections_consent_probe(&missing).await;
        assert_eq!(probe.status, Status::Warning);
        assert_eq!(probe.code, "graph_consent_missing");
        let hint = probe.hint.expect("graph_consent_missing hint");
        assert!(hint.contains(IDENTITY_RISK_EVENT_READ), "{hint}");
        assert!(hint.contains("Microsoft Entra ID P2"), "{hint}");

        for (response, expected_code) in [
            (Err(SourceError::Unauthorized), "graph_credential_rejected"),
            (Err(SourceError::RateLimited), "graph_rate_limited"),
            (Err(SourceError::Unavailable), "graph_unreachable"),
            (Ok(json!({ "unexpected": true })), "graph_unreachable"),
        ] {
            let fetch = FakeGraph::with_probe(response);
            let probe = risk_detections_consent_probe(&fetch).await;
            assert_eq!(probe.status, Status::Failed, "{expected_code}");
            assert_eq!(probe.code, expected_code);
            let hint = probe.hint.expect("failure hint");
            assert!(hint.contains(IDENTITY_RISK_EVENT_READ), "{hint}");
        }
    }
}
