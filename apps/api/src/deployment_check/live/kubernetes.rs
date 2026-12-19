//! Setup check of the Kubernetes connector: every required setting is present and valid, and the
//! configured auth token file is a readable regular file (within 64 KiB) holding a usable token.

use std::{path::Path, sync::Arc};

use crate::{
    access::AccessPolicy,
    kubernetes::{Config, SETTINGS, client::AuthToken},
};

use super::{
    ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace,
    has_setting_prefix, secret_file_parses,
};

const WORKSPACE: &str = SETTINGS[0];
const API_URL: &str = SETTINGS[1];
const CA_FILE: &str = SETTINGS[2];
const AUTH_TOKEN_FILE: &str = SETTINGS[3];

/// Why the deployment's Kubernetes settings were refused before reading the auth token file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    Workspace,
    ApiUrl,
    CaFile,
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
    } else if has_setting_prefix(message, API_URL) {
        Issue::ApiUrl
    } else if has_setting_prefix(message, CA_FILE) {
        Issue::CaFile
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
                ProbeId::KubernetesConnection,
                "not_enabled",
                "The Kubernetes connector is not enabled.",
            )]
        }
    }
}

/// Checks that the auth token file is a readable regular file (<= 64 KiB) holding a usable token,
/// without printing or logging its contents.
pub(crate) async fn token_readable(path: &Path) -> bool {
    secret_file_parses(path, AuthToken::new).await
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::KubernetesConnection;
    if crate::kubernetes::client::ca(config.ca_file())
        .await
        .is_none()
    {
        return refusal(Issue::CaFile);
    }
    if token_readable(Path::new(&config.token_file())).await {
        Probe::ok(id, "configured")
            .with_hint("Reads the auth token from OPEN_COMPLIANCE_KUBERNETES_AUTH_TOKEN_FILE.")
    } else {
        Probe::failed(
            id,
            "token_unreadable",
            "The Kubernetes auth token file cannot be read, is not a regular file, exceeds 64 KiB, or holds no usable token. Check OPEN_COMPLIANCE_KUBERNETES_AUTH_TOKEN_FILE names a readable, non-empty regular file on the server.",
        )
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::KubernetesConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Kubernetes. Remove the OPEN_COMPLIANCE_KUBERNETES_* settings or turn the public demo off.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_KUBERNETES_WORKSPACE to the workspace that owns the Kubernetes connector.",
        ),
        Issue::ApiUrl => Probe::failed(
            id,
            "api_url_invalid",
            "Set OPEN_COMPLIANCE_KUBERNETES_URL to the https:// address of the API server with a DNS name and no path.",
        ),
        Issue::CaFile => Probe::failed(
            id,
            "ca_file_missing",
            "Set OPEN_COMPLIANCE_KUBERNETES_CA_FILE to the PEM certificate file for the API server.",
        ),
        Issue::TokenFile => Probe::failed(
            id,
            "auth_token_file_missing",
            "Set OPEN_COMPLIANCE_KUBERNETES_AUTH_TOKEN_FILE to the auth token file on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
