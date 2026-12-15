//! Setup check of the Azure connector: the credential source in use gets a token, each
//! configured subscription is readable and in the configured tenant, every ARM permission the
//! shipped tests read with is granted, and Microsoft Graph `User.Read.All` admin consent is
//! present.

use std::sync::Arc;

use crate::{
    access::AccessPolicy,
    azure::{
        Config,
        auth::{self, AuthError, CredentialSource},
        routes::{self, GraphConsent, SubscriptionAccess},
        rules, schedule,
        source::{Arm, Fetch},
    },
};

use super::{
    ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace,
    has_setting_prefix, paused_probe,
};

const SETTING_PREFIX: &str = "OPEN_COMPLIANCE_AZURE_";

/// Why the deployment's Azure settings were refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    SignInRequired,
    Workspace,
    Tenant,
    Subscriptions,
    CredentialSource,
    TestSetting,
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
    match Config::from_settings(policy, shared_oidc, |key| {
        read(&format!("{SETTING_PREFIX}{key}"))
    }) {
        Ok(None) => ConnectorSetup::Disabled,
        Ok(Some(config)) => ConnectorSetup::Ready(config),
        Err(error) => ConnectorSetup::Invalid {
            workspace: configured_workspace("OPEN_COMPLIANCE_AZURE_WORKSPACE", &read),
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
    let names = |key: &str| has_setting_prefix(message, &format!("{SETTING_PREFIX}{key}"));
    if names("WORKSPACE") {
        Issue::Workspace
    } else if names("TENANT_ID") {
        Issue::Tenant
    } else if names("SUBSCRIPTIONS") {
        Issue::Subscriptions
    } else if [
        "CLIENT_ID",
        "CLIENT_SECRET_FILE",
        "CLIENT_CERTIFICATE_FILE",
        "USE_AZURE_CLI",
    ]
    .into_iter()
    .any(names)
    {
        Issue::CredentialSource
    } else if message.starts_with(SETTING_PREFIX) {
        Issue::TestSetting
    } else {
        Issue::Invalid
    }
}

pub(super) async fn probes(
    setup: &ConnectorSetup<Arc<Config>, Issue>,
    scope: Scope<'_>,
    paused: bool,
) -> Vec<Probe> {
    match setup {
        ConnectorSetup::Ready(config) if scope.includes(&config.workspace) => {
            if paused {
                return vec![paused_probe(ProbeId::AzureConnection)];
            }
            vec![connection(config).await]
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
                ProbeId::AzureConnection,
                "not_enabled",
                "The Azure connector is not enabled.",
            )]
        }
    }
}

/// Names the refused setting and what it must hold, never its value.
pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::AzureConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot hold Azure credentials. Remove the OPEN_COMPLIANCE_AZURE_* settings or turn the public demo off.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the Azure connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_invalid",
            "Set OPEN_COMPLIANCE_AZURE_WORKSPACE to the private workspace that owns the Azure connector.",
        ),
        Issue::Tenant => Probe::failed(
            id,
            "tenant_invalid",
            "Set OPEN_COMPLIANCE_AZURE_TENANT_ID to the tenant ID, a GUID.",
        ),
        Issue::Subscriptions => Probe::failed(
            id,
            "subscriptions_invalid",
            "Set OPEN_COMPLIANCE_AZURE_SUBSCRIPTIONS to one or more subscription IDs, GUIDs separated by commas.",
        ),
        Issue::CredentialSource => Probe::failed(
            id,
            "credential_source_invalid",
            "Set exactly one Azure credential source: OPEN_COMPLIANCE_AZURE_CLIENT_ID with OPEN_COMPLIANCE_AZURE_CLIENT_SECRET_FILE or OPEN_COMPLIANCE_AZURE_CLIENT_CERTIFICATE_FILE, or OPEN_COMPLIANCE_AZURE_USE_AZURE_CLI=true.",
        ),
        Issue::TestSetting => Probe::failed(
            id,
            "test_setting_invalid",
            "One of the OPEN_COMPLIANCE_AZURE_* test settings holds a value the test cannot use. The offline check and the startup log name it.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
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
        Ok(token) => {
            let graph_token =
                auth::graph_token(&client, &config.tenant_id, &config.credentials).await;
            subscriptions(&Arm::with_graph(client, token, graph_token), config).await
        }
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
        (_, AuthError::ResponseTooLarge) => Probe::failed(
            id,
            "response_too_large",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON,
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
            "No Azure CLI was found on the server. Install it and run az login, or unset OPEN_COMPLIANCE_AZURE_USE_AZURE_CLI and set OPEN_COMPLIANCE_AZURE_CLIENT_ID with a client secret or certificate file.",
        ),
        (CredentialSource::AzureCli, AuthError::Refused) => Probe::failed(
            id,
            "azure_cli_signed_out",
            "The Azure CLI on the server has no login for the configured tenant. Run az login --tenant with OPEN_COMPLIANCE_AZURE_TENANT_ID.",
        ),
    }
}

pub(super) async fn subscriptions(fetch: &impl Fetch, config: &Config) -> Probe {
    let id = ProbeId::AzureConnection;
    let report = routes::verify_checks_with(fetch, config).await;
    let access = |wanted: SubscriptionAccess| {
        report
            .subscriptions
            .iter()
            .any(|check| check.access() == wanted)
    };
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
    let arm_missing = report.subscriptions.iter().any(|check| {
        check
            .missing_permissions()
            .iter()
            .any(|permission| permission != rules::GRAPH_USER_READ_ALL)
    });
    let arm_unread = report
        .subscriptions
        .iter()
        .any(|c| c.access() == SubscriptionAccess::Readable && !c.permissions_read());
    if report.graph_consent == Some(GraphConsent::Missing) {
        if arm_missing || arm_unread {
            return Probe::failed(
                id,
                "permission_missing",
                "The identity lacks a subscription Reader permission and Microsoft Graph application permission User.Read.All admin consent. Run deploy/azure/setup-read-only.sh to assign Reader and grant admin consent for User.Read.All; Verify connection names each missing permission.",
            );
        }
        return Probe::failed(
            id,
            "graph_consent_missing",
            "Microsoft Graph application permission User.Read.All lacks tenant admin consent, so the guest Owner and disabled-account tests cannot run. Have a tenant administrator run deploy/azure/setup-read-only.sh or grant admin consent for User.Read.All in the Microsoft Entra admin center.",
        );
    }
    if arm_missing {
        return Probe::failed(
            id,
            "permission_missing",
            "The identity lacks a permission the tests read with on a configured subscription. Assign Reader on it with deploy/azure/setup-read-only.sh; Verify connection names each missing permission.",
        );
    }
    match report.graph_consent {
        Some(GraphConsent::CredentialExpired) => {
            return Probe::failed(
                id,
                "graph_credential_rejected",
                "Microsoft Graph rejected the bearer token while checking User.Read.All consent. Check the configured Azure credentials and that the secret, certificate or Azure CLI login has not expired.",
            );
        }
        Some(GraphConsent::RateLimited) => {
            return Probe::failed(
                id,
                "graph_rate_limited",
                "Microsoft Graph throttled the check for User.Read.All consent; retry shortly.",
            );
        }
        Some(GraphConsent::Unavailable) => {
            return Probe::failed(
                id,
                "graph_unreachable",
                "Microsoft Graph could not be reached to confirm User.Read.All consent. Check outbound HTTPS access to graph.microsoft.com from this host and run this check again.",
            );
        }
        Some(GraphConsent::Granted | GraphConsent::Missing) | None => {}
    }
    if report
        .subscriptions
        .iter()
        .any(|check| check.access() == SubscriptionAccess::Readable && !check.complete())
    {
        return Probe::failed(
            id,
            "permission_missing",
            "The identity lacks a permission the tests read with on a configured subscription. Assign Reader on it with deploy/azure/setup-read-only.sh; Verify connection names each missing permission.",
        );
    }
    if access(SubscriptionAccess::NotEnabled) {
        return Probe::warning(
            id,
            "subscription_not_enabled",
            "A configured subscription is not Enabled, so its tests record insufficient evidence. Verify connection names it.",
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
            "Signs in with the Azure CLI login on this host (OPEN_COMPLIANCE_AZURE_USE_AZURE_CLI=true). For a deployed server, unset OPEN_COMPLIANCE_AZURE_USE_AZURE_CLI and set OPEN_COMPLIANCE_AZURE_CLIENT_ID with a client secret or certificate file.",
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
        azure::{
            Config, Credentials, Parameters, collect, rules,
            source::{Fetch, RESOURCE_MANAGER, SourceError},
        },
        deployment_check::live::{ProbeId, Status},
    };

    use super::subscriptions;

    const TENANT: &str = "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356";
    const SUB_A: &str = "6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11";
    const SUB_B: &str = "a3d5f7b9-2c4e-4a68-8d0f-1b3c5e7a9d21";

    struct FakeFetch {
        arm: HashMap<String, Result<Value, SourceError>>,
        graph: HashMap<String, Result<Value, SourceError>>,
        graph_calls: AtomicUsize,
    }

    impl FakeFetch {
        fn new() -> Self {
            Self {
                arm: HashMap::new(),
                graph: HashMap::new(),
                graph_calls: AtomicUsize::new(0),
            }
        }

        fn set_subscription(&mut self, id: &str, state: &str) {
            let url = format!(
                "{RESOURCE_MANAGER}/subscriptions/{id}?api-version={}",
                collect::SUBSCRIPTIONS_API
            );
            self.arm.insert(
                url,
                Ok(json!({
                    "subscriptionId": id,
                    "displayName": format!("Sub {id}"),
                    "tenantId": TENANT,
                    "state": state,
                })),
            );
        }

        fn set_arm_reader(&mut self, id: &str) {
            self.arm.insert(
                collect::permissions_url(id),
                Ok(json!({ "value": [{ "actions": ["*/read"], "notActions": [] }] })),
            );
        }

        fn set_arm_permissions(&mut self, id: &str, response: Result<Value, SourceError>) {
            self.arm.insert(collect::permissions_url(id), response);
        }

        fn set_graph_probe(&mut self, response: Result<Value, SourceError>) {
            self.graph
                .insert(collect::graph_users_probe_url(), response);
        }

        fn graph_call_count(&self) -> usize {
            self.graph_calls.load(Ordering::SeqCst)
        }
    }

    impl Fetch for FakeFetch {
        async fn get(&self, url: String) -> Result<Value, SourceError> {
            self.arm
                .get(&url)
                .cloned()
                .unwrap_or(Err(SourceError::NotFound))
        }

        async fn get_graph(&self, url: String) -> Result<Value, SourceError> {
            self.graph_calls.fetch_add(1, Ordering::SeqCst);
            self.graph
                .get(&url)
                .cloned()
                .unwrap_or(Err(SourceError::NotFound))
        }
    }

    fn config(subs: &[&str]) -> Config {
        Config {
            workspace: "northwind".into(),
            tenant_id: TENANT.into(),
            subscriptions: subs.iter().map(|id| (*id).to_owned()).collect(),
            credentials: Credentials::AzureCli,
            parameters: Parameters::default(),
        }
    }

    #[tokio::test]
    async fn subscriptions_passes_when_arm_reader_and_graph_consent_are_present() {
        let mut fetch = FakeFetch::new();
        fetch.set_subscription(SUB_A, "Enabled");
        fetch.set_arm_reader(SUB_A);
        fetch.set_graph_probe(Ok(json!({ "value": [] })));

        let probe = subscriptions(&fetch, &config(&[SUB_A])).await;
        assert_eq!(probe.id, ProbeId::AzureConnection);
        assert_eq!(probe.status, Status::Ok);
        assert_eq!(probe.code, "azure_cli_verified");
        assert_eq!(fetch.graph_call_count(), 1);
    }

    #[tokio::test]
    async fn subscriptions_fails_with_graph_consent_missing_when_user_read_all_is_refused() {
        let mut fetch = FakeFetch::new();
        fetch.set_subscription(SUB_A, "Enabled");
        fetch.set_arm_reader(SUB_A);
        fetch.set_graph_probe(Err(SourceError::PermissionDenied));

        let probe = subscriptions(&fetch, &config(&[SUB_A])).await;
        assert_eq!(probe.status, Status::Failed);
        assert_eq!(probe.code, "graph_consent_missing");
        assert!(
            probe
                .hint
                .is_some_and(|hint| hint.contains(rules::GRAPH_USER_READ_ALL)),
            "hint must name {}; got {:?}",
            rules::GRAPH_USER_READ_ALL,
            probe.hint
        );
        assert_eq!(fetch.graph_call_count(), 1);
    }

    #[tokio::test]
    async fn subscriptions_fails_naming_user_read_all_when_arm_and_graph_are_both_missing() {
        let mut fetch = FakeFetch::new();
        fetch.set_subscription(SUB_A, "Enabled");
        fetch.set_arm_permissions(
            SUB_A,
            Ok(json!({
                "value": [{ "actions": ["*/read"], "notActions": ["Microsoft.KeyVault/vaults/read"] }]
            })),
        );
        fetch.set_graph_probe(Err(SourceError::PermissionDenied));

        let probe = subscriptions(&fetch, &config(&[SUB_A])).await;
        assert_eq!(probe.status, Status::Failed);
        assert_eq!(probe.code, "permission_missing");
        assert!(
            probe
                .hint
                .is_some_and(|hint| hint.contains(rules::GRAPH_USER_READ_ALL)),
            "hint must name {}; got {:?}",
            rules::GRAPH_USER_READ_ALL,
            probe.hint
        );
    }

    #[tokio::test]
    async fn subscriptions_fails_when_not_enabled_is_paired_with_missing_graph_consent() {
        let mut fetch = FakeFetch::new();
        fetch.set_subscription(SUB_A, "Disabled");
        fetch.set_subscription(SUB_B, "Enabled");
        fetch.set_arm_reader(SUB_B);
        fetch.set_graph_probe(Err(SourceError::PermissionDenied));

        let probe = subscriptions(&fetch, &config(&[SUB_A, SUB_B])).await;
        assert_eq!(probe.status, Status::Failed);
        assert_eq!(probe.code, "graph_consent_missing");
        assert!(
            probe
                .hint
                .is_some_and(|hint| hint.contains(rules::GRAPH_USER_READ_ALL)),
            "hint must name {}; got {:?}",
            rules::GRAPH_USER_READ_ALL,
            probe.hint
        );
        assert_eq!(fetch.graph_call_count(), 1);

        // NotEnabled paired with a missing ARM permission also fails rather than warning.
        fetch.set_arm_permissions(
            SUB_B,
            Ok(json!({
                "value": [{ "actions": ["*/read"], "notActions": ["Microsoft.KeyVault/vaults/read"] }]
            })),
        );
        fetch.set_graph_probe(Ok(json!({ "value": [] })));
        let probe = subscriptions(&fetch, &config(&[SUB_A, SUB_B])).await;
        assert_eq!(probe.status, Status::Failed);
        assert_eq!(probe.code, "permission_missing");
    }

    #[tokio::test]
    async fn subscriptions_warns_when_only_not_enabled_subscriptions_exist_without_probing_graph() {
        let mut fetch = FakeFetch::new();
        fetch.set_subscription(SUB_A, "Disabled");
        fetch.set_graph_probe(Err(SourceError::PermissionDenied));

        let probe = subscriptions(&fetch, &config(&[SUB_A])).await;
        assert_eq!(probe.status, Status::Warning);
        assert_eq!(probe.code, "subscription_not_enabled");
        assert_eq!(fetch.graph_call_count(), 0);
    }

    #[tokio::test]
    async fn subscriptions_distinguishes_graph_credential_rate_limit_and_unreachable_errors() {
        for (response, expected_code) in [
            (
                Err(SourceError::CredentialExpired),
                "graph_credential_rejected",
            ),
            (Err(SourceError::RateLimited), "graph_rate_limited"),
            (Err(SourceError::Unavailable), "graph_unreachable"),
            (Ok(json!({ "unexpected": true })), "graph_unreachable"),
        ] {
            let mut fetch = FakeFetch::new();
            fetch.set_subscription(SUB_A, "Enabled");
            fetch.set_arm_reader(SUB_A);
            fetch.set_graph_probe(response);

            let probe = subscriptions(&fetch, &config(&[SUB_A])).await;
            assert_eq!(probe.status, Status::Failed, "code {expected_code}");
            assert_eq!(probe.code, expected_code);
            assert!(
                probe
                    .hint
                    .is_some_and(|hint| hint.contains(rules::GRAPH_USER_READ_ALL)),
                "hint for {expected_code} must name {}; got {:?}",
                rules::GRAPH_USER_READ_ALL,
                probe.hint
            );
        }
    }

    #[tokio::test]
    async fn subscriptions_probes_graph_once_across_multiple_readable_subscriptions() {
        let mut fetch = FakeFetch::new();
        fetch.set_subscription(SUB_A, "Enabled");
        fetch.set_arm_reader(SUB_A);
        fetch.set_subscription(SUB_B, "Enabled");
        fetch.set_arm_reader(SUB_B);
        fetch.set_graph_probe(Ok(json!({ "value": [] })));

        let probe = subscriptions(&fetch, &config(&[SUB_A, SUB_B])).await;
        assert_eq!(probe.status, Status::Ok);
        assert_eq!(fetch.graph_call_count(), 1);
    }

    #[tokio::test]
    async fn subscriptions_fails_when_arm_permissions_are_unreadable_even_with_graph_consent() {
        let mut fetch = FakeFetch::new();
        fetch.set_subscription(SUB_A, "Enabled");
        fetch.set_arm_permissions(SUB_A, Err(SourceError::Unavailable));
        fetch.set_graph_probe(Ok(json!({ "value": [] })));

        let probe = subscriptions(&fetch, &config(&[SUB_A])).await;
        assert_eq!(probe.status, Status::Failed);
        assert_eq!(probe.code, "permission_missing");
    }

    #[tokio::test]
    async fn subscriptions_fails_permission_missing_when_arm_unread_and_graph_missing() {
        for arm_error in [SourceError::Unavailable, SourceError::PermissionDenied] {
            let mut fetch = FakeFetch::new();
            fetch.set_subscription(SUB_A, "Enabled");
            fetch.set_arm_permissions(SUB_A, Err(arm_error));
            fetch.set_graph_probe(Err(SourceError::PermissionDenied));

            let probe = subscriptions(&fetch, &config(&[SUB_A])).await;
            assert_eq!(probe.status, Status::Failed);
            assert_eq!(probe.code, "permission_missing");
            let hint = probe.hint.expect("permission_missing hint");
            assert!(hint.contains("Reader"), "hint: {hint}");
            assert!(
                hint.contains(rules::GRAPH_USER_READ_ALL),
                "hint must name {}; got {hint:?}",
                rules::GRAPH_USER_READ_ALL
            );
        }
    }
}
