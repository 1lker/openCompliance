//! Setup check of the Hetzner connector: every required setting is present and valid, and each
//! project's token file is a readable regular file (within 64 KiB) holding a usable token.

use std::sync::Arc;

use open_compliance_connectors::token_account::TokenAccount;

use crate::{
    access::AccessPolicy,
    hetzner::{Config, SETTINGS, client::AuthToken},
};

use super::{
    ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace,
    has_setting_prefix, secret_file_parses,
};

const WORKSPACE: &str = SETTINGS[0];
/// What the settings that name a project start with; every other one but the workspace names a
/// token file.
const PROJECT: &str = SETTINGS[1];

/// Why the deployment's Hetzner settings were refused before reading a token file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    Workspace,
    Project,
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
        return Issue::Workspace;
    }
    match SETTINGS
        .iter()
        .find(|setting| has_setting_prefix(message, setting))
    {
        Some(setting) if setting.starts_with(PROJECT) => Issue::Project,
        Some(_) => Issue::TokenFile,
        None => Issue::Invalid,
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
                ProbeId::HetznerConnection,
                "not_enabled",
                "The Hetzner connector is not enabled.",
            )]
        }
    }
}

/// Whether every project's token file is a readable regular file (<= 64 KiB) holding a token,
/// without printing or logging its contents.
pub(crate) async fn tokens_readable(config: &Config) -> bool {
    for path in config.token_files() {
        if !secret_file_parses(path, AuthToken::parse).await {
            return false;
        }
    }
    true
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::HetznerConnection;
    if tokens_readable(config).await {
        Probe::ok(id, "configured").with_hint(
            "Reads each project's API token from its OPEN_COMPLIANCE_HETZNER_TOKEN setting.",
        )
    } else {
        Probe::failed(
            id,
            "token_unreadable",
            "A Hetzner API token file cannot be read, is not a regular file, exceeds 64 KiB, or holds no token. Check that OPEN_COMPLIANCE_HETZNER_TOKEN_FILE and the TOKEN_2 to TOKEN_5 settings you use each name a readable, non-empty regular file on the server.",
        )
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::HetznerConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Hetzner. Remove the OPEN_COMPLIANCE_HETZNER_* settings or turn the public demo off.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_HETZNER_WORKSPACE to the workspace that owns the Hetzner connector.",
        ),
        Issue::Project => Probe::failed(
            id,
            "project_missing",
            "Give every Hetzner Cloud project a name in the OPEN_COMPLIANCE_HETZNER_PROJECT setting next to its token file.",
        ),
        Issue::TokenFile => Probe::failed(
            id,
            "auth_token_file_missing",
            "Set the OPEN_COMPLIANCE_HETZNER_TOKEN file setting of every named project to its API token file on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
