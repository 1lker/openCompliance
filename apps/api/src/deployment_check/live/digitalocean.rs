//! Setup check of the DigitalOcean connector: required settings, encryption secret, regular
//! readable PAT file, and live identity verification (`GET /v2/account`).

use std::{io, sync::Arc};

use crate::{
    access::AccessPolicy,
    connector_contract::LiveProbeOutcome,
    digitalocean_connector::Config,
    server_secret::{self, EncryptionSecret},
};

use super::{
    ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace, paused_probe,
};

/// Why the deployment's DigitalOcean settings were refused before live verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    SignInRequired,
    Workspace,
    TokenFileMissing,
    TokenFileUnreadable,
    EncryptionSecret,
    Invalid,
}

pub(crate) fn load(policy: &AccessPolicy, shared_oidc: bool) -> ConnectorSetup<Arc<Config>, Issue> {
    load_with(
        policy,
        shared_oidc,
        &crate::config::setting,
        server_secret::configure,
    )
}

pub(crate) fn load_with(
    policy: &AccessPolicy,
    shared_oidc: bool,
    read: crate::config::Lookup<'_>,
    secret: impl FnOnce() -> io::Result<Option<EncryptionSecret>>,
) -> ConnectorSetup<Arc<Config>, Issue> {
    match Config::load_with(policy, shared_oidc, read, secret) {
        Ok(None) => ConnectorSetup::Disabled,
        Ok(Some(config)) => ConnectorSetup::Ready(config),
        Err(error) => ConnectorSetup::Invalid {
            workspace: configured_workspace("OPEN_COMPLIANCE_DIGITALOCEAN_WORKSPACE", read),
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
    if message.contains("OPEN_COMPLIANCE_DIGITALOCEAN_WORKSPACE") {
        Issue::Workspace
    } else if message.contains("OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE") {
        if message.contains("could not be read")
            || message.contains("regular file")
            || message.contains("valid credential")
        {
            Issue::TokenFileUnreadable
        } else {
            Issue::TokenFileMissing
        }
    } else if message.contains("OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE") {
        Issue::EncryptionSecret
    } else {
        Issue::Invalid
    }
}

pub(super) async fn probes(
    setup: &ConnectorSetup<Arc<Config>, Issue>,
    scope: Scope<'_>,
    paused: bool,
) -> Vec<Probe> {
    match setup {
        ConnectorSetup::Ready(config) if scope.includes(config.workspace()) => {
            if paused {
                return vec![paused_probe(ProbeId::DigitaloceanConnection)];
            }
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
                ProbeId::DigitaloceanConnection,
                "not_enabled",
                "The DigitalOcean connector is not enabled.",
            )]
        }
    }
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::DigitaloceanConnection;
    match config.probe_live().await {
        LiveProbeOutcome::Verified => Probe::ok(id, "verified")
            .with_hint("Reads the custom-scoped PAT from OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE."),
        LiveProbeOutcome::Configured => Probe::ok(id, "configured")
            .with_hint("Reads the custom-scoped PAT from OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE."),
        LiveProbeOutcome::CredentialUnreadable => Probe::failed(
            id,
            "token_unreadable",
            "The DigitalOcean PAT file cannot be read, is not a small regular file, or holds no usable token. Check OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE.",
        ),
        LiveProbeOutcome::CredentialRefused => Probe::failed(
            id,
            "credential_refused",
            "DigitalOcean refused the PAT from OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE. Confirm the token is active and holds account:read.",
        ),
        LiveProbeOutcome::Unreachable => Probe::failed(
            id,
            "digitalocean_unreachable",
            "DigitalOcean API could not be reached. Check outbound HTTPS access to api.digitalocean.com from this host and run this check again.",
        ),
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::DigitaloceanConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read DigitalOcean. Remove the OPEN_COMPLIANCE_DIGITALOCEAN_* settings or turn the public demo off.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the DigitalOcean connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_DIGITALOCEAN_WORKSPACE to the private workspace that owns the DigitalOcean connector.",
        ),
        Issue::TokenFileMissing => Probe::failed(
            id,
            "token_file_missing",
            "Set OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE to the read-only PAT file on the server.",
        ),
        Issue::TokenFileUnreadable => Probe::failed(
            id,
            "token_unreadable",
            "The DigitalOcean PAT file cannot be read, is not a small regular file, or holds no usable token. Check OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE.",
        ),
        Issue::EncryptionSecret => Probe::failed(
            id,
            "encryption_secret_missing",
            "Set OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE to a readable secret file of at least 32 bytes to seal DigitalOcean tokens at rest.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
