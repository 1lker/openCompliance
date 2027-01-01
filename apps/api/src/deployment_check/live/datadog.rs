//! Setup check of the Datadog connector: every required setting is present and valid, and both
//! configured key files (`OPEN_COMPLIANCE_DATADOG_API_KEY_FILE` and
//! `OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE`) are readable regular files holding usable keys.

use std::{path::Path, sync::Arc};

use open_compliance_connectors::token_account::TokenAccount;

use crate::{
    access::AccessPolicy,
    connector_inventory::secret_reference,
    datadog::{
        Config, SETTINGS,
        client::{ApiKey, AppKey},
    },
};

use super::{
    ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace,
    has_setting_prefix,
};

const WORKSPACE: &str = SETTINGS[0];
const SITE: &str = SETTINGS[1];
const API_KEY_FILE: &str = SETTINGS[2];
const APP_KEY_FILE: &str = SETTINGS[3];

/// Why the deployment's Datadog settings were refused before reading the key files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    Workspace,
    Site,
    ApiKeyFile,
    AppKeyFile,
    Invalid,
}

/// Result of checking both Datadog key files on disk via `secret_reference::read_path`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyCheck {
    Ok,
    ApiKeyUnreadable,
    AppKeyUnreadable,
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
    } else if has_setting_prefix(message, SITE) {
        Issue::Site
    } else if has_setting_prefix(message, API_KEY_FILE) {
        Issue::ApiKeyFile
    } else if has_setting_prefix(message, APP_KEY_FILE) {
        Issue::AppKeyFile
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
                ProbeId::DatadogConnection,
                "not_enabled",
                "The Datadog connector is not enabled.",
            )]
        }
    }
}

/// Whether the file at `path` is a readable regular file that `parse` takes the key of.
async fn usable<T>(path: Option<&Path>, parse: impl FnOnce(&str) -> Option<T>) -> bool {
    let Some(path) = path else {
        return false;
    };
    let read = secret_reference::read_path(path).await;
    read.is_ok_and(|value| parse(&value).is_some())
}

/// Checks that both the Datadog API key file and Application key file are readable regular files
/// holding usable keys, without printing or logging their contents.
pub(crate) async fn keys_check(config: &Config) -> KeyCheck {
    let api_ok = usable(config.paired_file(), ApiKey::new).await;
    if !api_ok {
        return KeyCheck::ApiKeyUnreadable;
    }
    let app_ok = usable(config.token_file(), AppKey::new).await;
    if !app_ok {
        return KeyCheck::AppKeyUnreadable;
    }
    KeyCheck::Ok
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::DatadogConnection;
    match keys_check(config).await {
        KeyCheck::Ok => Probe::ok(id, "configured").with_hint(
            "Reads the API key and Application key from OPEN_COMPLIANCE_DATADOG_API_KEY_FILE and OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE.",
        ),
        KeyCheck::ApiKeyUnreadable => Probe::failed(
            id,
            "api_key_unreadable",
            "The Datadog API key file cannot be read or holds no usable key. Check OPEN_COMPLIANCE_DATADOG_API_KEY_FILE names a readable, non-empty regular file on the server.",
        ),
        KeyCheck::AppKeyUnreadable => Probe::failed(
            id,
            "app_key_unreadable",
            "The Datadog Application key file cannot be read or holds no usable key. Check OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE names a readable, non-empty regular file on the server.",
        ),
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::DatadogConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Datadog. Remove the OPEN_COMPLIANCE_DATADOG_* settings or turn the public demo off.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_DATADOG_WORKSPACE to the workspace that owns the Datadog connector.",
        ),
        Issue::Site => Probe::failed(
            id,
            "site_missing",
            "Set OPEN_COMPLIANCE_DATADOG_SITE to one of the nine official Datadog site parameters (for example datadoghq.com or datadoghq.eu).",
        ),
        Issue::ApiKeyFile => Probe::failed(
            id,
            "api_key_file_missing",
            "Set OPEN_COMPLIANCE_DATADOG_API_KEY_FILE to the Datadog API key file on the server.",
        ),
        Issue::AppKeyFile => Probe::failed(
            id,
            "app_key_file_missing",
            "Set OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE to the Datadog Application key file on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
