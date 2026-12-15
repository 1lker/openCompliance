//! Setup check of the MongoDB Atlas connector: required settings, encryption secret, regular
//! readable OAuth 2.0 Service Account client secret file, and live token/organization verification.

use std::{io, sync::Arc};

use crate::{
    access::AccessPolicy,
    connector_contract::LiveProbeOutcome,
    mongodb_atlas_connector::Config,
    server_secret::{self, EncryptionSecret},
};

use super::{
    ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace, paused_probe,
};

/// Why the deployment's MongoDB Atlas settings were refused before live verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    SignInRequired,
    Workspace,
    OrgId,
    ClientId,
    ClientSecretFileMissing,
    ClientSecretFileUnreadable,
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
            workspace: configured_workspace("OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE", read),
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
    if message.contains("OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE") {
        Issue::Workspace
    } else if message.contains("OPEN_COMPLIANCE_MONGODB_ATLAS_ORG_ID") {
        Issue::OrgId
    } else if message.contains("OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_ID") {
        Issue::ClientId
    } else if message.contains("OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE") {
        if message.contains("could not be read")
            || message.contains("regular file")
            || message.contains("valid credential")
        {
            Issue::ClientSecretFileUnreadable
        } else {
            Issue::ClientSecretFileMissing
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
                return vec![paused_probe(ProbeId::MongodbAtlasConnection)];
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
                ProbeId::MongodbAtlasConnection,
                "not_enabled",
                "The MongoDB Atlas connector is not enabled.",
            )]
        }
    }
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::MongodbAtlasConnection;
    match config.probe_live().await {
        LiveProbeOutcome::Verified => Probe::ok(id, "verified").with_hint(
            "Reads the Service Account client secret from OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE.",
        ),
        LiveProbeOutcome::Configured => Probe::ok(id, "configured").with_hint(
            "Reads the Service Account client secret from OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE.",
        ),
        LiveProbeOutcome::CredentialUnreadable => Probe::failed(
            id,
            "client_secret_unreadable",
            "The MongoDB Atlas client secret file cannot be read, is not a small regular file, or holds no usable secret. Check OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE.",
        ),
        LiveProbeOutcome::CredentialRefused => Probe::failed(
            id,
            "credential_refused",
            "MongoDB Atlas refused the Service Account credentials. Check OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_ID, OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE, OPEN_COMPLIANCE_MONGODB_ATLAS_ORG_ID, and the API IP access list.",
        ),
        LiveProbeOutcome::Unreachable => Probe::failed(
            id,
            "mongodb_atlas_unreachable",
            "MongoDB Atlas API could not be reached. Check outbound HTTPS access to cloud.mongodb.com from this host and run this check again.",
        ),
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::MongodbAtlasConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read MongoDB Atlas. Remove the OPEN_COMPLIANCE_MONGODB_ATLAS_* settings or turn the public demo off.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the MongoDB Atlas connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE to the private workspace that owns the MongoDB Atlas connector.",
        ),
        Issue::OrgId => Probe::failed(
            id,
            "invalid_org_id",
            "Set OPEN_COMPLIANCE_MONGODB_ATLAS_ORG_ID to a valid Atlas organization ID, or leave it unset.",
        ),
        Issue::ClientId => Probe::failed(
            id,
            "invalid_client_id",
            "Set OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_ID to a valid Service Account client ID (must not contain ':'), or leave it unset.",
        ),
        Issue::ClientSecretFileMissing => Probe::failed(
            id,
            "client_secret_file_missing",
            "Set OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE to the Service Account client secret file on the server.",
        ),
        Issue::ClientSecretFileUnreadable => Probe::failed(
            id,
            "client_secret_unreadable",
            "The MongoDB Atlas client secret file cannot be read, is not a small regular file, or holds no usable secret. Check OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE.",
        ),
        Issue::EncryptionSecret => Probe::failed(
            id,
            "encryption_secret_missing",
            "Set OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE to a readable secret file of at least 32 bytes to seal MongoDB Atlas secrets at rest.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
