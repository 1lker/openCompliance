//! Setup check of the OCI connector: every required setting is present and valid, and the
//! configured signing key file is a readable regular file (within 64 KiB) holding a usable key.

use std::{path::Path, sync::Arc};

use crate::{
    access::AccessPolicy,
    oci::{Config, SETTINGS, client::signing_key},
};

use super::{
    ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace,
    has_setting_prefix, secret_file_parses,
};

const WORKSPACE: &str = SETTINGS[0];
const AUTH_TOKEN_FILE: &str = SETTINGS[5];
/// Why the deployment's OCI settings were refused before reading the signing key file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    Workspace,
    TokenFile,
    Invalid,
}

pub(crate) fn load(policy: &AccessPolicy) -> ConnectorSetup<Arc<Config>, Issue> {
    load_with(policy, crate::config::setting)
}

pub(crate) fn load_with(
    policy: &AccessPolicy,
    read: impl Fn(&str) -> Option<String>,
) -> ConnectorSetup<Arc<Config>, Issue> {
    match Config::from_settings(policy, super::SHARED_OIDC, &read) {
        Ok(None) => ConnectorSetup::Disabled,
        Ok(Some(config)) => ConnectorSetup::Ready(config),
        Err(error) => ConnectorSetup::Invalid {
            workspace: configured_workspace(WORKSPACE, &read),
            issue: classify(policy, &error.to_string()),
        },
    }
}

fn classify(policy: &AccessPolicy, message: &str) -> Issue {
    if policy.public_demo {
        return Issue::PublicDemo;
    }
    if has_setting_prefix(message, WORKSPACE) {
        Issue::Workspace
    } else if has_setting_prefix(message, AUTH_TOKEN_FILE) {
        Issue::TokenFile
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
                ProbeId::OciConnection,
                "not_enabled",
                "The OCI connector is not enabled.",
            )]
        }
    }
}

/// Checks that the signing key file is a readable regular file (<= 64 KiB) holding a usable key,
/// without printing or logging its contents.
pub(crate) async fn token_readable(path: &Path) -> bool {
    secret_file_parses(path, signing_key).await
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::OciConnection;
    if token_readable(Path::new(&config.token_file())).await {
        Probe::ok(id, "configured")
            .with_hint("Reads the signing key from OPEN_COMPLIANCE_OCI_PRIVATE_KEY_FILE.")
    } else {
        Probe::failed(
            id,
            "token_unreadable",
            "The OCI signing key file cannot be read, is not a regular file, exceeds 64 KiB, or holds no usable key. Check OPEN_COMPLIANCE_OCI_PRIVATE_KEY_FILE names a readable, non-empty regular file on the server.",
        )
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::OciConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read OCI. Remove the OPEN_COMPLIANCE_OCI_* settings or turn the public demo off.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_OCI_WORKSPACE to the workspace that owns the OCI connector.",
        ),
        Issue::TokenFile => Probe::failed(
            id,
            "auth_token_file_missing",
            "Set OPEN_COMPLIANCE_OCI_PRIVATE_KEY_FILE to the signing key file on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
