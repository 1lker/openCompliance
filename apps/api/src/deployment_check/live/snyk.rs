//! Setup check of the Snyk connector: every required setting is present and valid (including
//! one of the four official Snyk regional deployments and an optional canonical organization
//! UUID), and the configured Service Account API token file is a readable regular file (within
//! 64 KiB) holding a usable token.

use std::{path::Path, sync::Arc};

use open_compliance_connectors::secret_file;

use crate::{
    access::AccessPolicy,
    snyk::{Config, SETTINGS, client::ApiToken},
};

use super::{ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace};

const WORKSPACE: &str = SETTINGS[0];
const REGION: &str = SETTINGS[1];
const API_TOKEN_FILE: &str = SETTINGS[2];
const ORG_ID: &str = SETTINGS[3];

/// Why the deployment's Snyk settings were refused before reading the API token file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    ApprovalExample,
    SignInRequired,
    Workspace,
    Region,
    ApiTokenFile,
    OrgId,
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
    if policy.approval_example {
        return Issue::ApprovalExample;
    }
    if !shared_oidc {
        return Issue::SignInRequired;
    }
    if has_setting_prefix(message, WORKSPACE) {
        Issue::Workspace
    } else if has_setting_prefix(message, REGION) {
        Issue::Region
    } else if has_setting_prefix(message, API_TOKEN_FILE) {
        Issue::ApiTokenFile
    } else if has_setting_prefix(message, ORG_ID) {
        Issue::OrgId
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
                ProbeId::SnykConnection,
                "not_enabled",
                "The Snyk connector is not enabled.",
            )]
        }
    }
}

/// Checks that the API token file is a readable regular file (<= 64 KiB) holding a usable Snyk
/// Service Account API token, without printing or logging its contents.
pub(crate) async fn token_readable(path: &Path) -> bool {
    secret_file::read(path)
        .await
        .ok()
        .and_then(|secret| ApiToken::new(secret.as_str()))
        .is_some()
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::SnykConnection;
    if token_readable(Path::new(&config.token_file())).await {
        Probe::ok(id, "configured").with_hint(
            "Reads the Snyk Enterprise Service Account API token from OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE.",
        )
    } else {
        Probe::failed(
            id,
            "api_token_unreadable",
            "The Snyk API token file cannot be read, is not a regular file, exceeds 64 KiB, or holds no usable token. Check OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE names a readable, non-empty regular file on the server.",
        )
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::SnykConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Snyk. Remove the OPEN_COMPLIANCE_SNYK_* settings or turn the public demo off.",
        ),
        Issue::ApprovalExample => Probe::failed(
            id,
            "approval_example",
            "The approval example cannot hold Snyk credentials. Remove the OPEN_COMPLIANCE_SNYK_* settings.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the Snyk connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_SNYK_WORKSPACE to the workspace that owns the Snyk connector.",
        ),
        Issue::Region => Probe::failed(
            id,
            "region_invalid",
            "Set OPEN_COMPLIANCE_SNYK_REGION to one of SNYK-US-01, SNYK-US-02, SNYK-EU-01, or SNYK-AU-01.",
        ),
        Issue::ApiTokenFile => Probe::failed(
            id,
            "api_token_file_missing",
            "Set OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE to the Snyk API token file on the server.",
        ),
        Issue::OrgId => Probe::failed(
            id,
            "org_id_invalid",
            "Set OPEN_COMPLIANCE_SNYK_ORG_ID to a valid Snyk organization UUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx) or leave it unset to discover all accessible organizations.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
