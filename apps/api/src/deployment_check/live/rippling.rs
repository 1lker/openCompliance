//! Setup check of the Rippling connector: every required setting is present and valid, and the
//! configured API token file is readable and holds a usable token.

use std::{path::Path, sync::Arc};

use crate::{
    access::AccessPolicy,
    rippling::{Config, client::Token},
};

use super::{ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace};

/// Why the deployment's Rippling settings were refused before reading the token file.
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
            workspace: configured_workspace("OPEN_COMPLIANCE_RIPPLING_WORKSPACE", &read),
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
    if message.starts_with("OPEN_COMPLIANCE_RIPPLING_WORKSPACE ") {
        Issue::Workspace
    } else if message.starts_with("OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE ") {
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
                ProbeId::RipplingConnection,
                "not_enabled",
                "The Rippling connector is not enabled.",
            )]
        }
    }
}

/// Checks that the API token file is readable and holds a usable bearer token, without printing
/// or logging its contents.
pub(crate) async fn token_readable(path: &Path) -> bool {
    tokio::fs::read_to_string(path)
        .await
        .ok()
        .and_then(|value| Token::new(&value))
        .is_some()
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::RipplingConnection;
    if token_readable(Path::new(&config.token_file())).await {
        Probe::ok(id, "configured")
            .with_hint("Reads the API token from OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE.")
    } else {
        Probe::failed(
            id,
            "token_unreadable",
            "The Rippling API token file cannot be read or holds no usable token. Check OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE names a readable, non-empty file on the server.",
        )
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::RipplingConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Rippling. Remove the OPEN_COMPLIANCE_RIPPLING_* settings or turn the public demo off.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the Rippling connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_RIPPLING_WORKSPACE to the workspace that owns the Rippling connector.",
        ),
        Issue::TokenFile => Probe::failed(
            id,
            "token_file_missing",
            "Set OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE to the API token file on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
