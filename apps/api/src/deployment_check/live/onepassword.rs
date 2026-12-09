//! Setup check of the 1Password connector: every required setting is present and valid, and the
//! configured OAuth client secret file is readable and holds a usable secret.

use std::{path::Path, sync::Arc};

use crate::{
    access::AccessPolicy,
    onepassword::{Config, SETTINGS, client::ClientSecret},
};

use super::{ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace};

const WORKSPACE: &str = SETTINGS[0];
const BASE_URL: &str = SETTINGS[1];
const ACCOUNT_ID: &str = SETTINGS[2];
const CLIENT_ID: &str = SETTINGS[3];
const CLIENT_SECRET_FILE: &str = SETTINGS[4];

/// Why the deployment's 1Password settings were refused before reading the client secret file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    SignInRequired,
    Workspace,
    BaseUrl,
    AccountId,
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
    } else if has_setting_prefix(message, BASE_URL) {
        Issue::BaseUrl
    } else if has_setting_prefix(message, ACCOUNT_ID) {
        Issue::AccountId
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
                ProbeId::OnepasswordConnection,
                "not_enabled",
                "The 1Password connector is not enabled.",
            )]
        }
    }
}

/// Checks that the OAuth client secret file is readable and holds a usable secret, without
/// printing or logging its contents.
pub(crate) async fn secret_readable(path: &Path) -> bool {
    tokio::fs::read_to_string(path)
        .await
        .ok()
        .and_then(|value| ClientSecret::new(&value))
        .is_some()
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::OnepasswordConnection;
    if secret_readable(Path::new(&config.client_secret_file())).await {
        Probe::ok(id, "configured").with_hint(
            "Reads the client secret from OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE.",
        )
    } else {
        Probe::failed(
            id,
            "client_secret_unreadable",
            "The 1Password client secret file cannot be read or holds no usable secret. Check OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE names a readable, non-empty file on the server.",
        )
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::OnepasswordConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read 1Password. Remove the OPEN_COMPLIANCE_ONEPASSWORD_* settings or turn the public demo off.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the 1Password connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE to the workspace that owns the 1Password connector.",
        ),
        Issue::BaseUrl => Probe::failed(
            id,
            "base_url_missing",
            "Set OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL to one of the official 1Password regional HTTPS origins with no path.",
        ),
        Issue::AccountId => Probe::failed(
            id,
            "account_id_missing",
            "Set OPEN_COMPLIANCE_ONEPASSWORD_ACCOUNT_ID to the 26-character uppercase alphanumeric 1Password Account ID.",
        ),
        Issue::ClientId => Probe::failed(
            id,
            "client_id_missing",
            "Set OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_ID to the 1Password OAuth client ID.",
        ),
        Issue::ClientSecretFile => Probe::failed(
            id,
            "client_secret_file_missing",
            "Set OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE to the OAuth client secret file on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
