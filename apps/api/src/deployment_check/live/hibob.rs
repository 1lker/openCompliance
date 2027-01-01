//! Setup check of the HiBob connector: every required setting is present and valid, and the
//! configured token file is a readable regular file (within 64 KiB) holding a usable
//! token.

use std::{path::Path, sync::Arc};

use open_compliance_connectors::token_account::TokenAccount;

use crate::{
    access::AccessPolicy,
    hibob::{Config, SETTINGS, client::ServiceToken},
};

use super::{
    ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace,
    has_setting_prefix, secret_file_parses,
};

const WORKSPACE: &str = SETTINGS[0];
const SERVICE_USER_ID: &str = SETTINGS[1];
const TOKEN_FILE: &str = SETTINGS[2];

/// Why the deployment's HiBob settings were refused before reading the token file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    Workspace,
    ServiceUserId,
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
    } else if has_setting_prefix(message, SERVICE_USER_ID) {
        Issue::ServiceUserId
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
                ProbeId::HibobConnection,
                "not_enabled",
                "The HiBob connector is not enabled.",
            )]
        }
    }
}

/// Checks that the token file is a readable regular file (<= 64 KiB) holding a usable
/// secret, without printing or logging its contents.
pub(crate) async fn secret_readable(path: &Path) -> bool {
    secret_file_parses(path, ServiceToken::new).await
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::HibobConnection;
    if let Some(path) = config.token_file()
        && secret_readable(path).await
    {
        Probe::ok(id, "configured")
            .with_hint("Reads the token from OPEN_COMPLIANCE_HIBOB_TOKEN_FILE.")
    } else {
        Probe::failed(
            id,
            "token_unreadable",
            "The HiBob token file cannot be read, is not a regular file, exceeds 64 KiB, or holds no usable token. Check OPEN_COMPLIANCE_HIBOB_TOKEN_FILE names a readable, non-empty regular file on the server.",
        )
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::HibobConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read HiBob. Remove the OPEN_COMPLIANCE_HIBOB_* settings or turn the public demo off.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_HIBOB_WORKSPACE to the workspace that owns the HiBob connector.",
        ),
        Issue::ServiceUserId => Probe::failed(
            id,
            "service_user_id_missing",
            "Set OPEN_COMPLIANCE_HIBOB_SERVICE_USER_ID to the ID of the HiBob service user.",
        ),
        Issue::TokenFile => Probe::failed(
            id,
            "token_file_missing",
            "Set OPEN_COMPLIANCE_HIBOB_TOKEN_FILE to the service user token file on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
