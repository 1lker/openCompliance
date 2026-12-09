//! Setup check of the KnowBe4 connector: every required setting is present and valid, and the
//! configured Reporting API key file is readable and holds a usable key.

use std::{path::Path, sync::Arc};

use crate::{
    access::AccessPolicy,
    knowbe4::{Config, SETTINGS, client::ApiKey},
};

use super::{ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace};

const WORKSPACE: &str = SETTINGS[0];
const BASE_URL: &str = SETTINGS[1];
const API_KEY_FILE: &str = SETTINGS[2];

/// Why the deployment's KnowBe4 settings were refused before reading the Reporting API key file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    SignInRequired,
    Workspace,
    BaseUrl,
    ApiKeyFile,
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
    } else if has_setting_prefix(message, API_KEY_FILE) {
        Issue::ApiKeyFile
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
                ProbeId::Knowbe4Connection,
                "not_enabled",
                "The KnowBe4 connector is not enabled.",
            )]
        }
    }
}

/// Checks that the Reporting API key file is readable and holds a usable key, without printing or
/// logging its contents.
pub(crate) async fn api_key_readable(path: &Path) -> bool {
    tokio::fs::read_to_string(path)
        .await
        .ok()
        .and_then(|value| ApiKey::new(&value))
        .is_some()
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::Knowbe4Connection;
    if api_key_readable(Path::new(&config.api_key_file())).await {
        Probe::ok(id, "configured").with_hint(
            "Reads the Reporting API key from OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE.",
        )
    } else {
        Probe::failed(
            id,
            "api_key_unreadable",
            "The KnowBe4 Reporting API key file cannot be read or holds no usable key. Check OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE names a readable, non-empty file on the server.",
        )
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::Knowbe4Connection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read KnowBe4. Remove the OPEN_COMPLIANCE_KNOWBE4_* settings or turn the public demo off.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the KnowBe4 connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_KNOWBE4_WORKSPACE to the workspace that owns the KnowBe4 connector.",
        ),
        Issue::BaseUrl => Probe::failed(
            id,
            "base_url_missing",
            "Set OPEN_COMPLIANCE_KNOWBE4_BASE_URL to one of the official KnowBe4 HTTPS regional API origins with no path.",
        ),
        Issue::ApiKeyFile => Probe::failed(
            id,
            "api_key_file_missing",
            "Set OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE to the Reporting API key file on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
