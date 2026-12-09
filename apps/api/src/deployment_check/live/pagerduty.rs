//! Setup check of the PagerDuty connector: every required setting is present and valid,
//! mutually exclusive authentication modes are enforced, and the configured API key or OAuth
//! client secret file is readable and non-empty on the server.

use std::{path::Path, sync::Arc};

use crate::{
    access::AccessPolicy,
    pagerduty_connector::{
        Config, SETTINGS,
        auth::{AuthMode, read_secret_file},
    },
};

use super::{ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace};

const WORKSPACE: &str = SETTINGS[0];
const REGION: &str = SETTINGS[1];
const SUBDOMAIN: &str = SETTINGS[2];
const API_KEY_FILE: &str = SETTINGS[3];
const CLIENT_ID: &str = SETTINGS[4];
const CLIENT_SECRET_FILE: &str = SETTINGS[5];

/// Why the deployment's PagerDuty settings were refused before reading the credential file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    SignInRequired,
    Workspace,
    Region,
    Subdomain,
    BothAuthModes,
    CredentialsMissing,
    ApiKeyFile,
    ClientId,
    ClientSecretFile,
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
    } else if has_setting_prefix(message, REGION) {
        Issue::Region
    } else if has_setting_prefix(message, SUBDOMAIN) {
        Issue::Subdomain
    } else if message.contains("are both set") {
        Issue::BothAuthModes
    } else if message.starts_with("set ") && message.contains(API_KEY_FILE) {
        Issue::CredentialsMissing
    } else if has_setting_prefix(message, API_KEY_FILE) {
        Issue::ApiKeyFile
    } else if has_setting_prefix(message, CLIENT_ID) {
        Issue::ClientId
    } else if has_setting_prefix(message, CLIENT_SECRET_FILE) {
        Issue::ClientSecretFile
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
                ProbeId::PagerdutyConnection,
                "not_enabled",
                "The PagerDuty connector is not enabled.",
            )]
        }
    }
}

/// Checks that the configured API key or OAuth client secret file is readable and holds a usable
/// secret, without printing or logging its contents.
pub(crate) async fn secret_readable(path: &Path) -> bool {
    read_secret_file(path).await.is_some()
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::PagerdutyConnection;
    let readable = secret_readable(config.credentials().file_path()).await;
    match (config.auth_mode(), readable) {
        (AuthMode::ApiKey, true) => Probe::ok(id, "api_key_configured").with_hint(
            "Reads the PagerDuty API key from OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE.",
        ),
        (AuthMode::OauthApp, true) => Probe::ok(id, "oauth_configured").with_hint(
            "Reads the PagerDuty OAuth client secret from OPEN_COMPLIANCE_PAGERDUTY_CLIENT_SECRET_FILE.",
        ),
        (AuthMode::ApiKey, false) => Probe::failed(
            id,
            "api_key_unreadable",
            "The PagerDuty API key file cannot be read or holds no usable key. Check OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE names a readable, non-empty file on the server.",
        ),
        (AuthMode::OauthApp, false) => Probe::failed(
            id,
            "client_secret_unreadable",
            "The PagerDuty OAuth client secret file cannot be read or holds no usable secret. Check OPEN_COMPLIANCE_PAGERDUTY_CLIENT_SECRET_FILE names a readable, non-empty file on the server.",
        ),
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::PagerdutyConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read PagerDuty. Remove the OPEN_COMPLIANCE_PAGERDUTY_* settings or turn the public demo off.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the PagerDuty connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE to the workspace that owns the PagerDuty connector.",
        ),
        Issue::Region => Probe::failed(
            id,
            "region_invalid",
            "Set OPEN_COMPLIANCE_PAGERDUTY_REGION to \"us\" or \"eu\" (or omit it to default to \"us\").",
        ),
        Issue::Subdomain => Probe::failed(
            id,
            "subdomain_invalid",
            "Set OPEN_COMPLIANCE_PAGERDUTY_SUBDOMAIN to your PagerDuty account subdomain (required for Scoped OAuth).",
        ),
        Issue::BothAuthModes => Probe::failed(
            id,
            "multiple_auth_modes",
            "Both OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE and Scoped OAuth settings are set. Configure only one authentication mode.",
        ),
        Issue::CredentialsMissing => Probe::failed(
            id,
            "credentials_missing",
            "Set OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE or both OPEN_COMPLIANCE_PAGERDUTY_CLIENT_ID and OPEN_COMPLIANCE_PAGERDUTY_CLIENT_SECRET_FILE.",
        ),
        Issue::ApiKeyFile => Probe::failed(
            id,
            "api_key_file_missing",
            "Set OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE to a readable PagerDuty Read-only API key file on the server.",
        ),
        Issue::ClientId => Probe::failed(
            id,
            "client_id_missing",
            "Set OPEN_COMPLIANCE_PAGERDUTY_CLIENT_ID to the PagerDuty Scoped OAuth app client ID.",
        ),
        Issue::ClientSecretFile => Probe::failed(
            id,
            "client_secret_file_missing",
            "Set OPEN_COMPLIANCE_PAGERDUTY_CLIENT_SECRET_FILE to a readable PagerDuty OAuth client secret file on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
