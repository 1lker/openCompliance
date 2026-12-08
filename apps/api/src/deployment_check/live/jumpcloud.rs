//! Setup check of the JumpCloud connector: every required setting is present and valid, and the
//! configured API key file is readable and holds a usable API key.

use std::{io, path::Path, sync::Arc};

use open_compliance_core::server_secret::{self, EncryptionSecret};

use crate::{
    access::AccessPolicy,
    jumpcloud_connector::{Config, client::ApiKey},
};

use super::{ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace};

/// Why the deployment's JumpCloud settings were refused before reading the API key file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    SignInRequired,
    Workspace,
    ApiKeyFile,
    Region,
    EncryptionSecret,
    Invalid,
}

pub(crate) fn load(policy: &AccessPolicy, shared_oidc: bool) -> ConnectorSetup<Arc<Config>, Issue> {
    load_with(
        policy,
        shared_oidc,
        crate::config::setting,
        server_secret::configure,
    )
}

pub(crate) fn load_with(
    policy: &AccessPolicy,
    shared_oidc: bool,
    read: impl Fn(&str) -> Option<String>,
    secret: impl FnOnce() -> io::Result<Option<EncryptionSecret>>,
) -> ConnectorSetup<Arc<Config>, Issue> {
    match Config::load_with(policy, shared_oidc, &read, secret) {
        Ok(None) => ConnectorSetup::Disabled,
        Ok(Some(config)) => ConnectorSetup::Ready(config),
        Err(error) => ConnectorSetup::Invalid {
            workspace: configured_workspace("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", &read),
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
    if message.contains("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE ") {
        Issue::Workspace
    } else if message.contains("OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE ") {
        Issue::ApiKeyFile
    } else if message.contains("OPEN_COMPLIANCE_JUMPCLOUD_REGION ") {
        Issue::Region
    } else if message.contains("OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE") {
        Issue::EncryptionSecret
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
                ProbeId::JumpcloudConnection,
                "not_enabled",
                "The JumpCloud connector is not enabled.",
            )]
        }
    }
}

/// Checks that the API key file is readable and holds a usable JumpCloud API key, without
/// printing or logging its contents.
pub(crate) async fn api_key_readable(path: &Path) -> bool {
    tokio::fs::read_to_string(path)
        .await
        .ok()
        .and_then(|value| ApiKey::parse(&value))
        .is_some()
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::JumpcloudConnection;
    if api_key_readable(Path::new(&config.api_key_file())).await {
        Probe::ok(id, "configured")
            .with_hint("Reads the API key from OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE.")
    } else {
        Probe::failed(
            id,
            "api_key_unreadable",
            "The JumpCloud API key file cannot be read or holds no usable API key. Check OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE names a readable, non-empty file on the server.",
        )
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::JumpcloudConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read JumpCloud. Remove the OPEN_COMPLIANCE_JUMPCLOUD_* settings or turn the public demo off.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the JumpCloud connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE to the workspace that owns the JumpCloud connector.",
        ),
        Issue::ApiKeyFile => Probe::failed(
            id,
            "api_key_file_missing",
            "Set OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE to the API key file on the server.",
        ),
        Issue::Region => Probe::failed(
            id,
            "invalid_region",
            "Set OPEN_COMPLIANCE_JUMPCLOUD_REGION to us, eu, or in, or leave it unset.",
        ),
        Issue::EncryptionSecret => Probe::failed(
            id,
            "encryption_secret_missing",
            "Set OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE to a readable secret file holding at least 32 bytes.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
