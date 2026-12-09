//! Setup check of the Kandji (Iru) connector: every required setting is present and valid, and
//! the configured API token file is a readable regular file (within 64 KiB) holding a usable
//! Bearer token.

use std::{path::Path, sync::Arc};

use open_compliance_connectors::secret_file;

use crate::{
    access::AccessPolicy,
    kandji::{Config, SETTINGS, client::ApiToken},
};

use super::{ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace};

const WORKSPACE: &str = SETTINGS[0];
const API_URL: &str = SETTINGS[1];
const API_TOKEN_FILE: &str = SETTINGS[2];

/// Why the deployment's Kandji (Iru) settings were refused before reading the API token file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    SignInRequired,
    Workspace,
    ApiUrl,
    ApiTokenFile,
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
    } else if has_setting_prefix(message, API_URL) {
        Issue::ApiUrl
    } else if has_setting_prefix(message, API_TOKEN_FILE) {
        Issue::ApiTokenFile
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
                ProbeId::KandjiConnection,
                "not_enabled",
                "The Kandji (Iru) connector is not enabled.",
            )]
        }
    }
}

/// Checks that the API token file is a readable regular file (<= 64 KiB) holding a usable Bearer
/// token, without printing or logging its contents.
pub(crate) async fn token_readable(path: &Path) -> bool {
    secret_file::read(path)
        .await
        .ok()
        .and_then(|secret| ApiToken::new(secret.as_str()))
        .is_some()
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::KandjiConnection;
    if token_readable(Path::new(&config.token_file())).await {
        Probe::ok(id, "configured")
            .with_hint("Reads the Bearer API token from OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE.")
    } else {
        Probe::failed(
            id,
            "api_token_unreadable",
            "The Kandji (Iru) API token file cannot be read, is not a regular file, exceeds 64 KiB, or holds no usable token. Check OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE names a readable, non-empty regular file on the server.",
        )
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::KandjiConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Kandji (Iru). Remove the OPEN_COMPLIANCE_KANDJI_* settings or turn the public demo off.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the Kandji (Iru) connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_KANDJI_WORKSPACE to the workspace that owns the Kandji (Iru) connector.",
        ),
        Issue::ApiUrl => Probe::failed(
            id,
            "api_url_missing",
            "Set OPEN_COMPLIANCE_KANDJI_URL to an official Kandji (Iru) tenant API origin (https://{subdomain}.api.{,eu.}{kandji.io,iru.com}) with no path or port.",
        ),
        Issue::ApiTokenFile => Probe::failed(
            id,
            "api_token_file_missing",
            "Set OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE to the API token file on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
