//! Setup check of the Render connector: required settings, encryption secret, regular readable
//! workspace API key file (and optional paired org audit key), and live identity verification.

use std::{io, sync::Arc};

use crate::{
    access::AccessPolicy,
    connector_contract::LiveProbeOutcome,
    render_connector::Config,
    server_secret::{self, EncryptionSecret},
};

use super::{
    ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace, paused_probe,
};

/// Why the deployment's Render settings were refused before live verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    SignInRequired,
    Workspace,
    TokenFileMissing,
    TokenFileUnreadable,
    OrgId,
    OrgAuditTokenFileMissing,
    OrgAuditTokenFileUnreadable,
    UnpairedOrgAudit,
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
            workspace: configured_workspace("OPEN_COMPLIANCE_RENDER_WORKSPACE", read),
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
    if message.contains("OPEN_COMPLIANCE_RENDER_WORKSPACE") {
        Issue::Workspace
    } else if message.contains("must be set together") {
        Issue::UnpairedOrgAudit
    } else if message.contains("OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE") {
        if message.contains("could not be read")
            || message.contains("regular file")
            || message.contains("valid credential")
        {
            Issue::OrgAuditTokenFileUnreadable
        } else {
            Issue::OrgAuditTokenFileMissing
        }
    } else if message.contains("OPEN_COMPLIANCE_RENDER_ORG_ID") {
        Issue::OrgId
    } else if message.contains("OPEN_COMPLIANCE_RENDER_TOKEN_FILE") {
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
                return vec![paused_probe(ProbeId::RenderConnection)];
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
                ProbeId::RenderConnection,
                "not_enabled",
                "The Render connector is not enabled.",
            )]
        }
    }
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::RenderConnection;
    match config.probe_live().await {
        LiveProbeOutcome::Verified => Probe::ok(id, "verified")
            .with_hint("Reads the scoped API key from OPEN_COMPLIANCE_RENDER_TOKEN_FILE."),
        LiveProbeOutcome::Configured => Probe::ok(id, "configured")
            .with_hint("Reads the scoped API key from OPEN_COMPLIANCE_RENDER_TOKEN_FILE."),
        LiveProbeOutcome::CredentialUnreadable => Probe::failed(
            id,
            "token_unreadable",
            "The Render API key file cannot be read, is not a small regular file, or holds no usable key. Check OPEN_COMPLIANCE_RENDER_TOKEN_FILE and any configured OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE.",
        ),
        LiveProbeOutcome::CredentialRefused => Probe::failed(
            id,
            "credential_refused",
            "Render refused the API key from OPEN_COMPLIANCE_RENDER_TOKEN_FILE (or OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE). Confirm the key is active with the required read-only scopes.",
        ),
        LiveProbeOutcome::Unreachable => Probe::failed(
            id,
            "render_unreachable",
            "Render API could not be reached. Check outbound HTTPS access to api.render.com from this host and run this check again.",
        ),
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::RenderConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Render. Remove the OPEN_COMPLIANCE_RENDER_* settings or turn the public demo off.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the Render connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_RENDER_WORKSPACE to the private workspace that owns the Render connector.",
        ),
        Issue::TokenFileMissing => Probe::failed(
            id,
            "token_file_missing",
            "Set OPEN_COMPLIANCE_RENDER_TOKEN_FILE to the workspace API key file on the server.",
        ),
        Issue::TokenFileUnreadable => Probe::failed(
            id,
            "token_unreadable",
            "The Render API key file cannot be read, is not a small regular file, or holds no usable key. Check OPEN_COMPLIANCE_RENDER_TOKEN_FILE.",
        ),
        Issue::OrgId => Probe::failed(
            id,
            "invalid_org_id",
            "Set OPEN_COMPLIANCE_RENDER_ORG_ID to a valid Render organization ID, or unset both org audit settings.",
        ),
        Issue::OrgAuditTokenFileMissing => Probe::failed(
            id,
            "org_audit_token_file_missing",
            "Set OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE to the organization audit API key file on the server.",
        ),
        Issue::OrgAuditTokenFileUnreadable => Probe::failed(
            id,
            "org_audit_token_unreadable",
            "The Render organization audit key file cannot be read, is not a small regular file, or holds no usable key. Check OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE.",
        ),
        Issue::UnpairedOrgAudit => Probe::failed(
            id,
            "org_audit_unpaired",
            "Set OPEN_COMPLIANCE_RENDER_ORG_ID and OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE together, or leave both unset.",
        ),
        Issue::EncryptionSecret => Probe::failed(
            id,
            "encryption_secret_missing",
            "Set OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE to a readable secret file of at least 32 bytes to seal Render API keys at rest.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
