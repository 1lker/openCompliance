//! Setup check of the Tenable Vulnerability Management connector: every required setting is
//! present and valid (including one of the two official cloud origins, `cloud` or `fedcloud`),
//! and both configured API key files (`OPEN_COMPLIANCE_TENABLE_VM_ACCESS_KEY_FILE` and
//! `OPEN_COMPLIANCE_TENABLE_VM_SECRET_KEY_FILE`) are readable regular files (within 64 KiB)
//! holding usable keys.

use std::{path::Path, sync::Arc};

use open_compliance_connectors::secret_file;

use crate::{
    access::AccessPolicy,
    tenable_vm::{Config, SETTINGS, client::ApiKeys},
};

use super::{
    ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace,
    has_setting_prefix,
};

const WORKSPACE: &str = SETTINGS[0];
const ACCESS_KEY_FILE: &str = SETTINGS[1];
const SECRET_KEY_FILE: &str = SETTINGS[2];
const DEPLOYMENT: &str = SETTINGS[3];

/// Why the deployment's Tenable VM settings were refused before reading the API key files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    ApprovalExample,
    SignInRequired,
    Workspace,
    AccessKeyFile,
    SecretKeyFile,
    Deployment,
    Invalid,
}

/// Result of checking both Tenable VM API key files on disk via `secret_file::read`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyCheck {
    Ok,
    AccessKeyUnreadable,
    SecretKeyUnreadable,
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
    } else if has_setting_prefix(message, ACCESS_KEY_FILE) {
        Issue::AccessKeyFile
    } else if has_setting_prefix(message, SECRET_KEY_FILE) {
        Issue::SecretKeyFile
    } else if has_setting_prefix(message, DEPLOYMENT) {
        Issue::Deployment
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
                ProbeId::TenableVmConnection,
                "not_enabled",
                "The Tenable VM connector is not enabled.",
            )]
        }
    }
}

/// Checks that both the Tenable VM access key file and secret key file are readable regular files
/// (<= 64 KiB) holding usable keys, without printing or logging their contents or file paths.
pub(crate) async fn keys_check(config: &Config) -> KeyCheck {
    let Ok(access) = secret_file::read(Path::new(&config.access_key_file())).await else {
        return KeyCheck::AccessKeyUnreadable;
    };
    if ApiKeys::parse_part(access.as_str()).is_none() {
        return KeyCheck::AccessKeyUnreadable;
    }
    let Ok(secret) = secret_file::read(Path::new(&config.secret_key_file())).await else {
        return KeyCheck::SecretKeyUnreadable;
    };
    if ApiKeys::new(access.as_str(), secret.as_str()).is_none() {
        return KeyCheck::SecretKeyUnreadable;
    }
    KeyCheck::Ok
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::TenableVmConnection;
    match keys_check(config).await {
        KeyCheck::Ok => Probe::ok(id, "configured").with_hint(
            "Reads the Tenable VM access key and secret key from OPEN_COMPLIANCE_TENABLE_VM_ACCESS_KEY_FILE and OPEN_COMPLIANCE_TENABLE_VM_SECRET_KEY_FILE.",
        ),
        KeyCheck::AccessKeyUnreadable => Probe::failed(
            id,
            "access_key_unreadable",
            "The Tenable VM access key file cannot be read, is not a regular file, exceeds 64 KiB, or holds no usable key. Check OPEN_COMPLIANCE_TENABLE_VM_ACCESS_KEY_FILE names a readable, non-empty regular file on the server.",
        ),
        KeyCheck::SecretKeyUnreadable => Probe::failed(
            id,
            "secret_key_unreadable",
            "The Tenable VM secret key file cannot be read, is not a regular file, exceeds 64 KiB, or holds no usable key. Check OPEN_COMPLIANCE_TENABLE_VM_SECRET_KEY_FILE names a readable, non-empty regular file on the server.",
        ),
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::TenableVmConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Tenable VM. Remove the OPEN_COMPLIANCE_TENABLE_VM_* settings or turn the public demo off.",
        ),
        Issue::ApprovalExample => Probe::failed(
            id,
            "approval_example",
            "The approval example cannot hold Tenable VM credentials. Remove the OPEN_COMPLIANCE_TENABLE_VM_* settings.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the Tenable VM connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_TENABLE_VM_WORKSPACE to the workspace that owns the Tenable VM connector.",
        ),
        Issue::AccessKeyFile => Probe::failed(
            id,
            "access_key_file_missing",
            "Set OPEN_COMPLIANCE_TENABLE_VM_ACCESS_KEY_FILE to the Tenable VM access key file on the server.",
        ),
        Issue::SecretKeyFile => Probe::failed(
            id,
            "secret_key_file_missing",
            "Set OPEN_COMPLIANCE_TENABLE_VM_SECRET_KEY_FILE to the Tenable VM secret key file on the server.",
        ),
        Issue::Deployment => Probe::failed(
            id,
            "deployment_invalid",
            "Set OPEN_COMPLIANCE_TENABLE_VM_DEPLOYMENT to cloud or fedcloud (or leave it unset for cloud).",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
