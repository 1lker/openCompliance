//! Setup check of the Okta connector: every required setting is present and valid, and the
//! configured private key file holds a readable RSA or P-256 PEM private key.

use std::{path::Path, sync::Arc};

use crate::{access::AccessPolicy, okta_connector::Config};

use super::{
    ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace,
    has_setting_prefix, text_file_parses,
};

/// Why the deployment's Okta settings were refused before reading the private key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    SignInRequired,
    Workspace,
    OrgUrl,
    ClientId,
    PrivateKeyFile,
    KeyId,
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
            workspace: configured_workspace("OPEN_COMPLIANCE_OKTA_WORKSPACE", &read),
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
    if has_setting_prefix(message, "OPEN_COMPLIANCE_OKTA_WORKSPACE") {
        Issue::Workspace
    } else if has_setting_prefix(message, "OPEN_COMPLIANCE_OKTA_ORG_URL") {
        Issue::OrgUrl
    } else if has_setting_prefix(message, "OPEN_COMPLIANCE_OKTA_CLIENT_ID") {
        Issue::ClientId
    } else if has_setting_prefix(message, "OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE") {
        Issue::PrivateKeyFile
    } else if has_setting_prefix(message, "OPEN_COMPLIANCE_OKTA_KEY_ID") {
        Issue::KeyId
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
                ProbeId::OktaConnection,
                "not_enabled",
                "The Okta connector is not enabled.",
            )]
        }
    }
}

/// Checks that the private key file is readable and holds an RSA or P-256 PEM private key,
/// matching what the Okta client signs client assertions with, without printing or logging it.
pub(crate) async fn private_key_readable(path: &Path) -> bool {
    text_file_parses(path, |pem| {
        let bytes = pem.trim().as_bytes();
        let valid = jsonwebtoken::EncodingKey::from_rsa_pem(bytes).is_ok()
            || jsonwebtoken::EncodingKey::from_ec_pem(bytes).is_ok();
        valid.then_some(())
    })
    .await
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::OktaConnection;
    if private_key_readable(Path::new(&config.key_file())).await {
        Probe::ok(id, "configured")
            .with_hint("Reads the private key from OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE.")
    } else {
        Probe::failed(
            id,
            "private_key_unreadable",
            "The Okta private key file cannot be read or holds no valid RSA or P-256 PEM private key. Check OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE names a readable PEM key file on the server.",
        )
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::OktaConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Okta. Remove the OPEN_COMPLIANCE_OKTA_* settings or turn the public demo off.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the Okta connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_OKTA_WORKSPACE to the workspace that owns the Okta connector.",
        ),
        Issue::OrgUrl => Probe::failed(
            id,
            "org_url_missing",
            "Set OPEN_COMPLIANCE_OKTA_ORG_URL to the Okta org's https:// address with no path.",
        ),
        Issue::ClientId => Probe::failed(
            id,
            "client_id_missing",
            "Set OPEN_COMPLIANCE_OKTA_CLIENT_ID to the API service app's client ID.",
        ),
        Issue::PrivateKeyFile => Probe::failed(
            id,
            "private_key_file_missing",
            "Set OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE to the private key PEM file on the server.",
        ),
        Issue::KeyId => Probe::failed(
            id,
            "invalid_key_id",
            "Set OPEN_COMPLIANCE_OKTA_KEY_ID to the key ID Okta shows for the key, or leave it unset.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
