//! Setup check of the Qualys VMDR connector: every required setting is present and valid
//! (including one of the 13 official Qualys regional platform pods), and both configured
//! credential files (`OPEN_COMPLIANCE_QUALYS_VMDR_USERNAME_FILE` and
//! `OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE`) are readable regular files (within 64 KiB)
//! holding usable Reader API credentials.

use std::{path::Path, sync::Arc};

use open_compliance_connectors::secret_file;

use crate::{
    access::AccessPolicy,
    qualys_vmdr::{Config, SETTINGS, client::BasicCredentials},
};

use super::{
    ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace,
    has_setting_prefix,
};

const WORKSPACE: &str = SETTINGS[0];
const PLATFORM: &str = SETTINGS[1];
const USERNAME_FILE: &str = SETTINGS[2];
const PASSWORD_FILE: &str = SETTINGS[3];

/// Why the deployment's Qualys VMDR settings were refused before reading the credential files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    ApprovalExample,
    SignInRequired,
    Workspace,
    Platform,
    UsernameFile,
    PasswordFile,
    Invalid,
}

/// Result of checking both Qualys VMDR credential files on disk via `secret_file::read`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CredentialCheck {
    Ok,
    UsernameUnreadable,
    PasswordUnreadable,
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
    if policy.approval_example {
        return Issue::ApprovalExample;
    }
    if !shared_oidc {
        return Issue::SignInRequired;
    }
    if has_setting_prefix(message, WORKSPACE) {
        Issue::Workspace
    } else if has_setting_prefix(message, PLATFORM) {
        Issue::Platform
    } else if has_setting_prefix(message, USERNAME_FILE) {
        Issue::UsernameFile
    } else if has_setting_prefix(message, PASSWORD_FILE) {
        Issue::PasswordFile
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
                ProbeId::QualysVmdrConnection,
                "not_enabled",
                "The Qualys VMDR connector is not enabled.",
            )]
        }
    }
}

/// Checks that both the Qualys VMDR username file and password file are readable regular files
/// (<= 64 KiB) holding usable Basic Auth credentials, without printing or logging their contents
/// or file paths.
pub(crate) async fn credentials_check(config: &Config) -> CredentialCheck {
    let Ok(username) = secret_file::read(Path::new(&config.username_file())).await else {
        return CredentialCheck::UsernameUnreadable;
    };
    if BasicCredentials::new(username.as_str(), "probe").is_none() {
        return CredentialCheck::UsernameUnreadable;
    }
    let Ok(password) = secret_file::read(Path::new(&config.password_file())).await else {
        return CredentialCheck::PasswordUnreadable;
    };
    if BasicCredentials::new(username.as_str(), password.as_str()).is_none() {
        return CredentialCheck::PasswordUnreadable;
    }
    CredentialCheck::Ok
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::QualysVmdrConnection;
    match credentials_check(config).await {
        CredentialCheck::Ok => Probe::ok(id, "configured").with_hint(
            "Reads the Qualys VMDR Reader API username and password from OPEN_COMPLIANCE_QUALYS_VMDR_USERNAME_FILE and OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE.",
        ),
        CredentialCheck::UsernameUnreadable => Probe::failed(
            id,
            "username_unreadable",
            "The Qualys VMDR username file cannot be read, is not a regular file, exceeds 64 KiB, or holds no usable username. Check OPEN_COMPLIANCE_QUALYS_VMDR_USERNAME_FILE names a readable, non-empty regular file on the server.",
        ),
        CredentialCheck::PasswordUnreadable => Probe::failed(
            id,
            "password_unreadable",
            "The Qualys VMDR password file cannot be read, is not a regular file, exceeds 64 KiB, or holds no usable password. Check OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE names a readable, non-empty regular file on the server.",
        ),
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::QualysVmdrConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Qualys VMDR. Remove the OPEN_COMPLIANCE_QUALYS_VMDR_* settings or turn the public demo off.",
        ),
        Issue::ApprovalExample => Probe::failed(
            id,
            "approval_example",
            "The approval example cannot hold Qualys VMDR credentials. Remove the OPEN_COMPLIANCE_QUALYS_VMDR_* settings.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the Qualys VMDR connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_QUALYS_VMDR_WORKSPACE to the workspace that owns the Qualys VMDR connector.",
        ),
        Issue::Platform => Probe::failed(
            id,
            "platform_invalid",
            "Set OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM to one of US1, US2, US3, US4, EU1, EU2, EU3, IN1, CA1, AE1, UK1, AU1, or KSA1.",
        ),
        Issue::UsernameFile => Probe::failed(
            id,
            "username_file_missing",
            "Set OPEN_COMPLIANCE_QUALYS_VMDR_USERNAME_FILE to the Qualys VMDR API username file on the server.",
        ),
        Issue::PasswordFile => Probe::failed(
            id,
            "password_file_missing",
            "Set OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE to the Qualys VMDR API password file on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
