//! Setup check of the Deel connector: every required setting is present and valid, and the
//! configured Organization API token file is readable and holds a usable bearer token.

use std::{path::Path, sync::Arc};

use crate::{
    access::AccessPolicy,
    deel::{Config, SETTINGS, client::Token},
};

use super::{ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace};

const WORKSPACE: &str = SETTINGS[0];
const TOKEN_FILE: &str = SETTINGS[1];

/// Why the deployment's Deel settings were refused before reading the token file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    SignInRequired,
    Workspace,
    TokenFile,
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
    } else if has_setting_prefix(message, TOKEN_FILE) {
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
                ProbeId::DeelConnection,
                "not_enabled",
                "The Deel connector is not enabled.",
            )]
        }
    }
}

/// Checks that the Organization API token file is readable and holds a usable bearer token,
/// without printing or logging its contents.
pub(crate) async fn token_readable(path: &Path) -> bool {
    Token::read_from_file(path).await.is_some()
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::DeelConnection;
    if token_readable(Path::new(&config.token_file())).await {
        Probe::ok(id, "configured")
            .with_hint("Reads the Organization API token from OPEN_COMPLIANCE_DEEL_TOKEN_FILE.")
    } else {
        Probe::failed(
            id,
            "token_unreadable",
            "The Deel API token file cannot be read or holds no usable token. Check OPEN_COMPLIANCE_DEEL_TOKEN_FILE names a readable, non-empty file on the server.",
        )
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::DeelConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Deel. Remove the OPEN_COMPLIANCE_DEEL_* settings or turn the public demo off.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the Deel connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_DEEL_WORKSPACE to the workspace that owns the Deel connector.",
        ),
        Issue::TokenFile => Probe::failed(
            id,
            "token_file_missing",
            "Set OPEN_COMPLIANCE_DEEL_TOKEN_FILE to the Organization API token file on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
