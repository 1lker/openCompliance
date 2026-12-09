//! Setup check of the BambooHR connector: every required setting is present and valid, strictly
//! one credential file mode (`OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE` or
//! `OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE`) is configured, and the configured file is
//! readable and holds a valid credential.

use std::sync::Arc;

use crate::{
    access::AccessPolicy,
    bamboohr::{
        Config, CredentialSource, SETTINGS,
        client::AuthHeader,
    },
};

use super::{ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace};

const WORKSPACE: &str = SETTINGS[0];
const SUBDOMAIN: &str = SETTINGS[1];
const API_KEY_FILE: &str = SETTINGS[2];
const ACCESS_TOKEN_FILE: &str = SETTINGS[3];

/// Why the deployment's BambooHR settings were refused before reading the credential file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    SignInRequired,
    Workspace,
    Subdomain,
    BothCredentialFiles,
    CredentialFileMissing,
    ApiKeyFile,
    AccessTokenFile,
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
    } else if has_setting_prefix(message, SUBDOMAIN) {
        Issue::Subdomain
    } else if message.contains("are both set") {
        Issue::BothCredentialFiles
    } else if message.contains(" or ") && message.contains(ACCESS_TOKEN_FILE) {
        Issue::CredentialFileMissing
    } else if has_setting_prefix(message, API_KEY_FILE) {
        Issue::ApiKeyFile
    } else if has_setting_prefix(message, ACCESS_TOKEN_FILE) {
        Issue::AccessTokenFile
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
                ProbeId::BamboohrConnection,
                "not_enabled",
                "The BambooHR connector is not enabled.",
            )]
        }
    }
}

/// Checks that the configured API key or OAuth access token file is readable and holds a valid
/// credential, without printing or logging its contents.
pub(crate) async fn credential_check(config: &Config) -> Option<CredentialSource> {
    AuthHeader::read_from_credentials(config.credentials())
        .await
        .map(|_| config.credential_source())
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::BamboohrConnection;
    match credential_check(config).await {
        Some(CredentialSource::ApiKey) => Probe::ok(id, "api_key_configured")
            .with_hint("Reads the BambooHR API key from OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE."),
        Some(CredentialSource::AccessToken) => Probe::ok(id, "access_token_configured").with_hint(
            "Reads the BambooHR OAuth access token from OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE.",
        ),
        None => match config.credential_source() {
            CredentialSource::ApiKey => Probe::failed(
                id,
                "api_key_unreadable",
                "The BambooHR API key file cannot be read or holds no usable API key. Check OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE names a readable file holding an API key with no colons, spaces, or control characters.",
            ),
            CredentialSource::AccessToken => Probe::failed(
                id,
                "access_token_unreadable",
                "The BambooHR OAuth access token file cannot be read or holds no usable token. Check OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE names a readable, non-empty file on the server.",
            ),
        },
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::BamboohrConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read BambooHR. Remove the OPEN_COMPLIANCE_BAMBOOHR_* settings or turn the public demo off.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the BambooHR connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE to the workspace that owns the BambooHR connector.",
        ),
        Issue::Subdomain => Probe::failed(
            id,
            "subdomain_invalid",
            "Set OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN to the BambooHR company subdomain (letters, digits, and hyphens only).",
        ),
        Issue::BothCredentialFiles => Probe::failed(
            id,
            "multiple_credential_files",
            "Both OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE and OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE are set. Set only one.",
        ),
        Issue::CredentialFileMissing => Probe::failed(
            id,
            "credential_file_missing",
            "Set OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE or OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE to the BambooHR credential file on the server.",
        ),
        Issue::ApiKeyFile => Probe::failed(
            id,
            "api_key_file_missing",
            "Set OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE to a readable file path on the server.",
        ),
        Issue::AccessTokenFile => Probe::failed(
            id,
            "access_token_file_missing",
            "Set OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE to a readable file path on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
