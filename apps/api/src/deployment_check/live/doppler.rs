//! Setup check of the Doppler connector: every required setting is present and valid, and the
//! configured Audit token file is a readable regular file (within 64 KiB) holding a usable token.

use std::{path::Path, sync::Arc};

use open_compliance_connectors::token_account::TokenAccount;

use crate::{
    access::AccessPolicy,
    doppler::{Config, SETTINGS, client::AuthToken},
};

use super::{
    ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace,
    has_setting_prefix, secret_file_parses,
};

const WORKSPACE: &str = SETTINGS[0];
const WORKPLACE: &str = SETTINGS[1];
const AUTH_TOKEN_FILE: &str = SETTINGS[2];

/// Why the deployment's Doppler settings were refused before reading the Audit token file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    Workspace,
    Workplace,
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
    } else if has_setting_prefix(message, WORKPLACE) {
        Issue::Workplace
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
                ProbeId::DopplerConnection,
                "not_enabled",
                "The Doppler connector is not enabled.",
            )]
        }
    }
}

/// Checks that the Audit token file is a readable regular file (<= 64 KiB) holding an Audit token,
/// without printing or logging its contents.
pub(crate) async fn token_readable(path: &Path) -> bool {
    secret_file_parses(path, AuthToken::audit).await
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::DopplerConnection;
    if let Some(path) = config.token_file()
        && token_readable(path).await
    {
        Probe::ok(id, "configured")
            .with_hint("Reads the Audit token from OPEN_COMPLIANCE_DOPPLER_AUDIT_TOKEN_FILE.")
    } else {
        Probe::failed(
            id,
            "token_unreadable",
            "The Doppler Audit token file cannot be read, is not a regular file, exceeds 64 KiB, or holds no token starting with dp.audit. Check OPEN_COMPLIANCE_DOPPLER_AUDIT_TOKEN_FILE names a readable, non-empty regular file on the server.",
        )
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::DopplerConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Doppler. Remove the OPEN_COMPLIANCE_DOPPLER_* settings or turn the public demo off.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_DOPPLER_WORKSPACE to the workspace that owns the Doppler connector.",
        ),
        Issue::Workplace => Probe::failed(
            id,
            "workplace_missing",
            "Set OPEN_COMPLIANCE_DOPPLER_WORKPLACE_ID to the Doppler workplace ID.",
        ),
        Issue::TokenFile => Probe::failed(
            id,
            "auth_token_file_missing",
            "Set OPEN_COMPLIANCE_DOPPLER_AUDIT_TOKEN_FILE to the Audit token file on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
