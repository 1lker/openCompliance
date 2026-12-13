use std::sync::Arc;

use oauth2::ClientSecret;
use open_compliance_google_workspace::oauth::{ClientStatus, OAuth};

use crate::{
    access::AccessPolicy,
    google_routes::{Config, ConfigError},
};

use super::{
    ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace, paused_probe,
};

/// Why the deployment's Google Workspace settings were refused: the named refusal, or `None`
/// for a failure that is not a setting, such as an unreadable encryption secret.
pub(crate) type Issue = Option<ConfigError>;

pub(crate) fn load(policy: &AccessPolicy, shared_oidc: bool) -> ConnectorSetup<Arc<Config>, Issue> {
    load_with(policy, shared_oidc, &crate::config::setting)
}

pub(crate) fn load_with(
    policy: &AccessPolicy,
    shared_oidc: bool,
    read: crate::config::Lookup<'_>,
) -> ConnectorSetup<Arc<Config>, Issue> {
    match Config::from_settings(policy, shared_oidc, read) {
        Ok(None) => ConnectorSetup::Disabled,
        Ok(Some(config)) => ConnectorSetup::Ready(config),
        Err(error) => ConnectorSetup::Invalid {
            workspace: configured_workspace("OPEN_COMPLIANCE_GOOGLE_WORKSPACE", read),
            issue: ConfigError::of(&error),
        },
    }
}

pub(super) async fn probes(
    setup: &ConnectorSetup<Arc<Config>, Issue>,
    scope: Scope<'_>,
    paused: bool,
) -> Vec<Probe> {
    match setup {
        ConnectorSetup::Ready(config) if scope.includes(config.workspace()) => {
            if paused {
                return vec![paused_probe(ProbeId::GoogleClient)];
            }
            let (oauth, secret) = config.client();
            vec![client(oauth, secret).await]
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
                ProbeId::GoogleClient,
                "not_enabled",
                "The Google Workspace connector is not enabled.",
            )]
        }
    }
}

/// Names the refused setting and what it must hold, never its value.
pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::GoogleClient;
    let setting = match issue {
        Some(ConfigError::PublicDemo) => {
            return Probe::failed(
                id,
                "public_demo",
                "The public demo cannot read Google Workspace. Remove the OPEN_COMPLIANCE_GOOGLE_* settings or turn the public demo off.",
            );
        }
        Some(ConfigError::SignInRequired) => {
            return Probe::failed(
                id,
                "shared_sign_in_required",
                "Configure shared OIDC sign-in before enabling the Google Workspace connector.",
            );
        }
        Some(ConfigError::Setting { setting, .. }) => setting,
        None => return Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    };
    let (code, hint) = match setting {
        "OPEN_COMPLIANCE_GOOGLE_WORKSPACE" => (
            "workspace_invalid",
            "Set OPEN_COMPLIANCE_GOOGLE_WORKSPACE to the private workspace that owns the Google Workspace connector.",
        ),
        "OPEN_COMPLIANCE_GOOGLE_CUSTOMER" => (
            "customer_invalid",
            "Set OPEN_COMPLIANCE_GOOGLE_CUSTOMER to the customer ID shown in the Google Admin console, not my_customer.",
        ),
        "OPEN_COMPLIANCE_GOOGLE_CLIENT_ID" => (
            "client_id_invalid",
            "Set OPEN_COMPLIANCE_GOOGLE_CLIENT_ID to the OAuth web client ID.",
        ),
        "OPEN_COMPLIANCE_GOOGLE_CLIENT_SECRET_FILE" => (
            "client_secret_unreadable",
            "Set OPEN_COMPLIANCE_GOOGLE_CLIENT_SECRET_FILE to a readable, non-empty file on the server holding only the OAuth client secret.",
        ),
        "OPEN_COMPLIANCE_GOOGLE_USER_IDS" => (
            "user_ids_invalid",
            "OPEN_COMPLIANCE_GOOGLE_USER_IDS must list distinct Google user IDs separated by commas. Remove it to manage the roster on the Google Workspace screen.",
        ),
        "OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_CREDENTIALS_FILE"
        | "OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_DELEGATED_ADMIN" => (
            "alert_center_invalid",
            "Set both OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_CREDENTIALS_FILE and OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_DELEGATED_ADMIN, the administrator's email address, or neither.",
        ),
        "APP_ORIGIN" => (
            "redirect_origin_invalid",
            "Set APP_ORIGIN to the HTTPS origin people open, so Google can return to the Google Workspace OAuth callback.",
        ),
        _ => ("invalid_configuration", FIX_CONFIGURATION),
    };
    Probe::failed(id, code, hint)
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
