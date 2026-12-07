use std::sync::Arc;

use oauth2::ClientSecret;
use open_compliance_google_workspace::oauth::{ClientStatus, OAuth};

use crate::google_routes::Config;

use super::{FIX_CONFIGURATION, Probe, ProbeId, Scope, Setup, paused_probe};

pub(super) async fn probes(
    setup: &Setup<Arc<Config>>,
    scope: Scope<'_>,
    paused: bool,
) -> Vec<Probe> {
    match setup {
        Setup::Ready(config) if scope.includes(config.workspace()) => {
            if paused {
                return vec![paused_probe(ProbeId::GoogleClient)];
            }
            let (oauth, secret) = config.client();
            vec![client(oauth, secret).await]
        }
        Setup::Invalid => vec![Probe::skipped(
            ProbeId::GoogleClient,
            "invalid_configuration",
            FIX_CONFIGURATION,
        )],
        // A connector bound to another workspace reads exactly like no connector.
        Setup::Disabled | Setup::Ready(_) => vec![Probe::skipped(
            ProbeId::GoogleClient,
            "not_enabled",
            "The Google Workspace connector is not enabled.",
        )],
    }
}

/// Asks Google's token endpoint whether it recognises the configured OAuth client.
pub(super) async fn client(oauth: &OAuth, secret: &ClientSecret) -> Probe {
    outcome(oauth.check_client(secret).await)
}

pub(super) fn outcome(status: ClientStatus) -> Probe {
    match status {
        ClientStatus::Accepted => Probe::ok(ProbeId::GoogleClient, "client_accepted"),
        ClientStatus::Rejected => Probe::failed(
            ProbeId::GoogleClient,
            "client_rejected",
            "Google does not recognise the OAuth client. Check OPEN_COMPLIANCE_GOOGLE_CLIENT_ID and the secret file match the same Google Cloud web client.",
        ),
        ClientStatus::Unexpected => Probe::failed(
            ProbeId::GoogleClient,
            "unexpected_response",
            "Google answered the client check in a way this check does not recognise. Confirm the client is a web application client and run the check again.",
        ),
        ClientStatus::Unreachable => Probe::failed(
            ProbeId::GoogleClient,
            "google_unreachable",
            "Google's token endpoint could not be reached. Check outbound HTTPS access to oauth2.googleapis.com from this host.",
        ),
    }
}
