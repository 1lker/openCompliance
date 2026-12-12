//! Setup check of the Sophos Central connector: every required setting is present and valid,
//! and the configured API client secret file is a readable regular file holding a usable secret.

use std::{path::Path, sync::Arc};

use crate::{
    access::AccessPolicy,
    sophos_central::{Config, SETTINGS, client::ClientSecret},
};

use super::{
    ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace,
    has_setting_prefix, secret_file_parses,
};

const WORKSPACE: &str = SETTINGS[0];
const CLIENT_ID: &str = SETTINGS[1];
const CLIENT_SECRET_FILE: &str = SETTINGS[2];

/// Why the deployment's Sophos Central settings were refused before reading the client secret
/// file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    SignInRequired,
    Workspace,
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
                ProbeId::SophosCentralConnection,
                "not_enabled",
                "The Sophos Central connector is not enabled.",
            )]
        }
    }
}

/// Checks that the API client secret file is a readable regular file holding a usable secret,
/// without printing or logging its contents.
pub(crate) async fn secret_readable(path: &Path) -> bool {
    secret_file_parses(path, ClientSecret::new).await
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::SophosCentralConnection;
    if secret_readable(Path::new(&config.client_secret_file())).await {
        Probe::ok(id, "configured").with_hint(
            "Reads the client secret from OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_SECRET_FILE.",
        )
    } else {
        Probe::failed(
            id,
            "client_secret_unreadable",
            "The Sophos Central client secret file cannot be read, is not a regular file, exceeds 64 KiB, or holds no usable secret. Check OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_SECRET_FILE names a readable, non-empty regular file on the server.",
        )
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::SophosCentralConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Sophos Central. Remove the OPEN_COMPLIANCE_SOPHOS_CENTRAL_* settings or turn the public demo off.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the Sophos Central connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_SOPHOS_CENTRAL_WORKSPACE to the workspace that owns the Sophos Central connector.",
        ),
        Issue::ClientId => Probe::failed(
            id,
            "client_id_missing",
            "Set OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_ID to the Sophos Central API client ID.",
        ),
        Issue::ClientSecretFile => Probe::failed(
            id,
            "client_secret_file_missing",
            "Set OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_SECRET_FILE to the API client secret file on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
