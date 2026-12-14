use std::sync::Arc;

use crate::{
    access::AccessPolicy,
    google_cloud::{
        Config,
        auth::{self, AuthError, Credentials},
        schedule,
    },
};

use super::{
    ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace, paused_probe,
};

const SETTING_PREFIX: &str = "OPEN_COMPLIANCE_GCP_";

/// Why the deployment's Google Cloud settings were refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    SignInRequired,
    Workspace,
    Scope,
    Credential,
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
            workspace: configured_workspace("OPEN_COMPLIANCE_GCP_WORKSPACE", &read),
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
    let names = |key: &str| message.contains(&format!("{SETTING_PREFIX}{key}"));
    if names("WORKSPACE") {
        Issue::Workspace
    } else if names("PROJECTS") || names("ORGANIZATION_ID") {
        Issue::Scope
    } else if names("SERVICE_ACCOUNT") || names("CREDENTIALS_FILE") || names("USE_HOST_IDENTITY") {
        Issue::Credential
    } else if message.contains(SETTING_PREFIX) {
        Issue::TestSetting
    } else {
        Issue::Invalid
    }
}

/// Whether the connector's credential mints a token, or why the connector is not set up.
pub(super) async fn probes(
    setup: &ConnectorSetup<Arc<Config>, Issue>,
    scope: Scope<'_>,
    paused: bool,
) -> Vec<Probe> {
    match setup {
        ConnectorSetup::Ready(config) if scope.includes(&config.workspace) => {
            if paused {
                return vec![paused_probe(ProbeId::GoogleCloud)];
            }
            let outcome = match schedule::client() {
                Ok(client) => auth::tokens(&client, &config.credentials).await.map(|_| ()),
                Err(_) => Err(AuthError::Unavailable),
            };
            vec![outcome_probe_for(&config.credentials, outcome)]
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
                ProbeId::GoogleCloud,
                "not_enabled",
                "The Google Cloud connector is not enabled.",
            )]
        }
    }
}

/// Names the refused setting and what it must hold, never its value.
pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::GoogleCloud;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "Google Cloud is off in public demo mode. Remove the OPEN_COMPLIANCE_GCP_* settings or turn the public demo off.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Google Cloud holds provider credentials, so it needs shared OIDC sign-in. Configure shared sign-in, then restart and run this check again.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_invalid",
            "Set OPEN_COMPLIANCE_GCP_WORKSPACE to the private workspace that owns the Google Cloud connector.",
        ),
        Issue::Scope => Probe::failed(
            id,
            "scope_invalid",
            "Set exactly one of OPEN_COMPLIANCE_GCP_PROJECTS, a list of project IDs, and OPEN_COMPLIANCE_GCP_ORGANIZATION_ID, the numeric organization ID.",
        ),
        Issue::Credential => Probe::failed(
            id,
            "credential_source_invalid",
            "Set a Google Cloud credential: OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT, OPEN_COMPLIANCE_GCP_CREDENTIALS_FILE, or OPEN_COMPLIANCE_GCP_USE_HOST_IDENTITY=true. The credentials file cannot be combined with the other two.",
        ),
        Issue::TestSetting => Probe::failed(
            id,
            "test_setting_invalid",
            "One of the OPEN_COMPLIANCE_GCP_* test settings holds a value the test cannot use. The offline check and the startup log name it.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}

#[cfg(test)]
pub(super) fn outcome_probe(outcome: Result<(), AuthError>) -> Probe {
    outcome_probe_for(
        &Credentials::Impersonate {
            service_account: String::new(),
        },
        outcome,
    )
}

pub(super) fn outcome_probe_for(
    credentials: &Credentials,
    outcome: Result<(), AuthError>,
) -> Probe {
    match outcome {
        Ok(()) => Probe::ok(ProbeId::GoogleCloud, "credential_accepted"),
        Err(AuthError::Unreadable) => Probe::failed(
            ProbeId::GoogleCloud,
            "credential_unreadable",
            if credentials.uses_host_identity() {
                "The host metadata server did not return a Google credential. Verify the host has an attached service account, or configure an Application Default Credentials file or OPEN_COMPLIANCE_GCP_CREDENTIALS_FILE instead."
            } else {
                "No Google credential could be read. Sign in with gcloud auth application-default login on this host, point OPEN_COMPLIANCE_GCP_CREDENTIALS_FILE at a readable key file, or set OPEN_COMPLIANCE_GCP_USE_HOST_IDENTITY=true to use the host metadata server."
            },
        ),
        Err(AuthError::Refused) => Probe::failed(
            ProbeId::GoogleCloud,
            "credential_refused",
            if credentials.uses_host_identity() {
                "Google refused the host identity credential or impersonation. Verify the host's attached service account is active and grant it roles/iam.serviceAccountTokenCreator on OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT."
            } else {
                "Google refused the credential. If the application default login expired or was revoked, sign in again with gcloud auth application-default login on this host. Otherwise give the signed-in identity the Service Account Token Creator role on the connector's service account, or replace the key file."
            },
        ),
        Err(AuthError::Unavailable) => Probe::failed(
            ProbeId::GoogleCloud,
            "google_unreachable",
            "Google's token endpoints could not be reached. Check outbound HTTPS access to oauth2.googleapis.com and iamcredentials.googleapis.com from this host.",
        ),
        Err(AuthError::ResponseTooLarge) => Probe::failed(
            ProbeId::GoogleCloud,
            "response_too_large",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deployment_check::live::Status;

    #[tokio::test]
    async fn setup_check_names_why_google_cloud_is_refused() {
        let policy = |public_demo| {
            crate::access::AccessPolicy::new("http://127.0.0.1:3000", public_demo, public_demo)
                .unwrap()
        };
        let named = |key: &str, value: &str| (format!("{SETTING_PREFIX}{key}"), value.to_owned());
        let refused = |public_demo, shared_oidc, settings: &[(&str, &str)]| {
            let settings: Vec<_> = settings
                .iter()
                .map(|(key, value)| named(key, value))
                .collect();
            let setup = load_with(&policy(public_demo), shared_oidc, |key| {
                settings
                    .iter()
                    .find_map(|(name, value)| (name == key).then(|| value.clone()))
            });
            async move {
                let mut codes = Vec::new();
                for paused in [false, true] {
                    let [probe] = probes(&setup, Scope::Installation, paused)
                        .await
                        .try_into()
                        .unwrap();
                    codes.push((probe.status, probe.code));
                }
                codes
            }
        };
        let base = [
            ("WORKSPACE", "northwind"),
            ("PROJECTS", "northwind-ops"),
            (
                "SERVICE_ACCOUNT",
                "oc-reader@northwind-ops.iam.gserviceaccount.com",
            ),
        ];
        let with = |key: &'static str, value: &'static str| {
            let mut settings: Vec<(&'static str, &'static str)> = base
                .iter()
                .copied()
                .filter(|(name, _)| *name != key)
                .collect();
            settings.push((key, value));
            settings
        };
        for (settings, public_demo, shared_oidc, code) in [
            (base.to_vec(), true, true, "public_demo"),
            (base.to_vec(), false, false, "shared_sign_in_required"),
            (with("WORKSPACE", "demo"), false, true, "workspace_invalid"),
            (
                with("PROJECTS", "Not A Project"),
                false,
                true,
                "scope_invalid",
            ),
            (
                with("SERVICE_ACCOUNT", "not-an-email"),
                false,
                true,
                "credential_source_invalid",
            ),
            (
                with("MAX_KEY_AGE_DAYS", "never"),
                false,
                true,
                "test_setting_invalid",
            ),
        ] {
            assert_eq!(
                refused(public_demo, shared_oidc, &settings).await,
                [(Status::Failed, code); 2],
                "{code}"
            );
        }
        let disabled = refused(false, true, &[]).await;
        assert_eq!(disabled, [(Status::Skipped, "not_enabled"); 2]);
        assert_eq!(
            outcome_probe(Err(AuthError::Refused)).code,
            "credential_refused"
        );
        assert_eq!(outcome_probe(Ok(())).status, Status::Ok);
    }

    #[test]
    fn outcome_probe_for_branches_hints_for_host_identity_on_unreadable_and_refused() {
        let sa = "oc-reader@northwind-ops.iam.gserviceaccount.com";
        let host_modes = [
            Credentials::HostIdentity,
            Credentials::HostImpersonate {
                service_account: sa.to_owned(),
            },
        ];
        let non_host_modes = [
            Credentials::Impersonate {
                service_account: sa.to_owned(),
            },
            Credentials::KeyFile("/run/secrets/gcp.json".into()),
        ];

        for creds in &host_modes {
            let unreadable = outcome_probe_for(creds, Err(AuthError::Unreadable));
            assert_eq!(unreadable.status, Status::Failed);
            assert_eq!(unreadable.code, "credential_unreadable");
            let unreadable_hint = unreadable.hint.expect("host unreadable hint");
            assert!(
                unreadable_hint.contains("metadata"),
                "expected metadata guidance, got: {unreadable_hint}"
            );
            assert!(
                !unreadable_hint.contains("OPEN_COMPLIANCE_GCP_USE_HOST_IDENTITY=true"),
                "host identity mode should not ask to enable USE_HOST_IDENTITY: {unreadable_hint}"
            );

            let refused = outcome_probe_for(creds, Err(AuthError::Refused));
            assert_eq!(refused.status, Status::Failed);
            assert_eq!(refused.code, "credential_refused");
            let refused_hint = refused.hint.expect("host refused hint");
            assert!(
                refused_hint.contains("roles/iam.serviceAccountTokenCreator"),
                "expected Token Creator role guidance, got: {refused_hint}"
            );
            assert!(
                !refused_hint.contains("gcloud auth application-default login"),
                "host identity mode should not direct to ADC login: {refused_hint}"
            );
        }

        for creds in &non_host_modes {
            let unreadable = outcome_probe_for(creds, Err(AuthError::Unreadable));
            assert_eq!(unreadable.status, Status::Failed);
            assert_eq!(unreadable.code, "credential_unreadable");
            let unreadable_hint = unreadable.hint.expect("non-host unreadable hint");
            assert!(
                unreadable_hint.contains("gcloud auth application-default login")
                    && unreadable_hint.contains("OPEN_COMPLIANCE_GCP_USE_HOST_IDENTITY=true"),
                "expected ADC and opt-in host guidance, got: {unreadable_hint}"
            );

            let refused = outcome_probe_for(creds, Err(AuthError::Refused));
            assert_eq!(refused.status, Status::Failed);
            assert_eq!(refused.code, "credential_refused");
            let refused_hint = refused.hint.expect("non-host refused hint");
            assert!(
                refused_hint.contains("gcloud auth application-default login"),
                "expected ADC login guidance, got: {refused_hint}"
            );
        }
    }
}
