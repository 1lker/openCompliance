use std::sync::Arc;

use crate::google_cloud::{
    Config,
    auth::{self, AuthError, Credentials},
    schedule,
};

use super::{FIX_CONFIGURATION, Probe, ProbeId, Scope, Setup, paused_probe};

const SHARED_SIGN_IN: &str = "Google Cloud holds provider credentials, so it needs shared OIDC sign-in. Configure shared sign-in, then restart and run this check again.";
const PUBLIC_DEMO: &str = "Google Cloud is off in public demo mode. Remove the OPEN_COMPLIANCE_GCP_* settings or turn the public demo off.";

/// Whether the connector's credential mints a token, or why the connector is not set up.
pub(super) async fn probes(
    setup: &Setup<Arc<Config>>,
    scope: Scope<'_>,
    public_demo: bool,
    shared_oidc: bool,
    paused: bool,
) -> Vec<Probe> {
    match setup {
        Setup::Ready(config) if scope.includes(&config.workspace) => {
            if paused {
                return vec![paused_probe(ProbeId::GoogleCloud)];
            }
            let outcome = match schedule::client() {
                Ok(client) => auth::tokens(&client, &config.credentials).await.map(|_| ()),
                Err(_) => Err(AuthError::Unavailable),
            };
            vec![outcome_probe_for(&config.credentials, outcome)]
        }
        Setup::Invalid if public_demo => vec![Probe::failed(
            ProbeId::GoogleCloud,
            "public_demo",
            PUBLIC_DEMO,
        )],
        Setup::Invalid if !shared_oidc => vec![Probe::failed(
            ProbeId::GoogleCloud,
            "shared_sign_in_required",
            SHARED_SIGN_IN,
        )],
        Setup::Invalid => vec![Probe::failed(
            ProbeId::GoogleCloud,
            "invalid_configuration",
            FIX_CONFIGURATION,
        )],
        // A connector bound to another workspace reads exactly like no connector.
        Setup::Disabled | Setup::Ready(_) => vec![Probe::skipped(
            ProbeId::GoogleCloud,
            "not_enabled",
            "The Google Cloud connector is not enabled.",
        )],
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
        for paused in [false, true] {
            let refused = |public_demo, shared_oidc| async move {
                let probes = probes(
                    &Setup::Invalid,
                    Scope::Installation,
                    public_demo,
                    shared_oidc,
                    paused,
                )
                .await;
                (probes[0].status, probes[0].code)
            };
            assert_eq!(refused(true, true).await, (Status::Failed, "public_demo"));
            assert_eq!(
                refused(false, false).await,
                (Status::Failed, "shared_sign_in_required")
            );
            assert_eq!(
                refused(false, true).await,
                (Status::Failed, "invalid_configuration")
            );
            let disabled = probes(&Setup::Disabled, Scope::Installation, false, true, paused).await;
            assert_eq!(disabled[0].status, Status::Skipped);
            assert_eq!(disabled[0].code, "not_enabled");
        }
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
