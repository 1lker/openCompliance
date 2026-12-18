//! Setup check of the Confluence connector: every required setting is present and valid, and the
//! configured API token file is a readable regular file (within 64 KiB) holding a usable token.

use std::{path::Path, sync::Arc};

use crate::{
    access::AccessPolicy,
    confluence::{Config, SETTINGS, client::Credential},
};

use super::{
    ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace,
    has_setting_prefix, secret_file_parses,
};

const WORKSPACE: &str = SETTINGS[0];
const SITE: &str = SETTINGS[1];
const EMAIL: &str = SETTINGS[2];
const API_TOKEN_FILE: &str = SETTINGS[3];

/// Why the deployment's Confluence settings were refused before reading the API token file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    SignInRequired,
    Workspace,
    Site,
    Email,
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

fn classify(policy: &AccessPolicy, shared_oidc: bool, message: &str) -> Issue {
    if policy.public_demo {
        return Issue::PublicDemo;
    }
    if !shared_oidc {
        return Issue::SignInRequired;
    }
    if has_setting_prefix(message, WORKSPACE) {
        Issue::Workspace
    } else if has_setting_prefix(message, SITE) {
        Issue::Site
    } else if has_setting_prefix(message, EMAIL) {
        Issue::Email
    } else if has_setting_prefix(message, API_TOKEN_FILE) {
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
                ProbeId::ConfluenceConnection,
                "not_enabled",
                "The Confluence connector is not enabled.",
            )]
        }
    }
}

/// Checks that the API token file is a readable regular file (<= 64 KiB) holding a usable token,
/// without printing or logging its contents.
pub(crate) async fn token_readable(path: &Path) -> bool {
    secret_file_parses(path, |token| Credential::new("check@example.com", token)).await
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::ConfluenceConnection;
    if token_readable(Path::new(&config.token_file())).await {
        Probe::ok(id, "configured")
            .with_hint("Reads the API token from OPEN_COMPLIANCE_CONFLUENCE_API_TOKEN_FILE.")
    } else {
        Probe::failed(
            id,
            "token_unreadable",
            "The Confluence API token file cannot be read, is not a regular file, exceeds 64 KiB, or holds no usable token. Check OPEN_COMPLIANCE_CONFLUENCE_API_TOKEN_FILE names a readable, non-empty regular file on the server.",
        )
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::ConfluenceConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Confluence. Remove the OPEN_COMPLIANCE_CONFLUENCE_* settings or turn the public demo off.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the Confluence connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_CONFLUENCE_WORKSPACE to the workspace that owns the Confluence connector.",
        ),
        Issue::Site => Probe::failed(
            id,
            "site_missing",
            "Set OPEN_COMPLIANCE_CONFLUENCE_SITE to the Confluence Cloud site, the first part of its atlassian.net address.",
        ),
        Issue::Email => Probe::failed(
            id,
            "email_missing",
            "Set OPEN_COMPLIANCE_CONFLUENCE_EMAIL to the email address of the Atlassian account the API token belongs to.",
        ),
        Issue::TokenFile => Probe::failed(
            id,
            "api_token_file_missing",
            "Set OPEN_COMPLIANCE_CONFLUENCE_API_TOKEN_FILE to the API token file on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
