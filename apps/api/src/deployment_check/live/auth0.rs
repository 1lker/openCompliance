//! Setup check of the Auth0 connector: every required setting is present and valid, and the
//! configured client secret file is a readable regular file (within 64 KiB) holding a usable
//! secret.

use std::{path::Path, sync::Arc};

use crate::{
    access::AccessPolicy,
    auth0::{Config, SETTINGS, client::ClientSecret},
};

use super::{
    ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace,
    has_setting_prefix, secret_file_parses,
};

const WORKSPACE: &str = SETTINGS[0];
const DOMAIN: &str = SETTINGS[1];
const CLIENT_ID: &str = SETTINGS[2];
const CLIENT_SECRET_FILE: &str = SETTINGS[3];

/// Why the deployment's Auth0 settings were refused before reading the client secret file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    SignInRequired,
    Workspace,
    Domain,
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

fn classify(policy: &AccessPolicy, shared_oidc: bool, message: &str) -> Issue {
    if policy.public_demo {
        return Issue::PublicDemo;
    }
    if !shared_oidc {
        return Issue::SignInRequired;
    }
    if has_setting_prefix(message, WORKSPACE) {
        Issue::Workspace
    } else if has_setting_prefix(message, DOMAIN) {
        Issue::Domain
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
                ProbeId::Auth0Connection,
                "not_enabled",
                "The Auth0 connector is not enabled.",
            )]
        }
    }
}

/// Checks that the client secret file is a readable regular file (<= 64 KiB) holding a usable
/// secret, without printing or logging its contents.
pub(crate) async fn secret_readable(path: &Path) -> bool {
    secret_file_parses(path, ClientSecret::new).await
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::Auth0Connection;
    if secret_readable(Path::new(&config.secret_file())).await {
        Probe::ok(id, "configured")
            .with_hint("Reads the client secret from OPEN_COMPLIANCE_AUTH0_CLIENT_SECRET_FILE.")
    } else {
        Probe::failed(
            id,
            "client_secret_unreadable",
            "The Auth0 client secret file cannot be read, is not a regular file, exceeds 64 KiB, or holds no usable secret. Check OPEN_COMPLIANCE_AUTH0_CLIENT_SECRET_FILE names a readable, non-empty regular file on the server.",
        )
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::Auth0Connection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Auth0. Remove the OPEN_COMPLIANCE_AUTH0_* settings or turn the public demo off.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the Auth0 connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_AUTH0_WORKSPACE to the workspace that owns the Auth0 connector.",
        ),
        Issue::Domain => Probe::failed(
            id,
            "domain_missing",
            "Set OPEN_COMPLIANCE_AUTH0_DOMAIN to the Auth0 tenant domain, such as example.eu.auth0.com, with no https:// and no path.",
        ),
        Issue::ClientId => Probe::failed(
            id,
            "client_id_missing",
            "Set OPEN_COMPLIANCE_AUTH0_CLIENT_ID to the client ID of the Auth0 machine-to-machine application.",
        ),
        Issue::ClientSecretFile => Probe::failed(
            id,
            "client_secret_file_missing",
            "Set OPEN_COMPLIANCE_AUTH0_CLIENT_SECRET_FILE to the application's client secret file on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
