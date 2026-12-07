//! Setup check of the Bitbucket Cloud connector: deployment settings are valid, the encryption
//! secret is configured, and the scoped API token file is a readable regular file.

use std::{io, path::Path, sync::Arc};

use open_compliance_connectors::secret_file;
use open_compliance_core::server_secret::{self, EncryptionSecret};

use crate::{
    access::AccessPolicy,
    bitbucket::{Config, client::ApiToken},
};

use super::{ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace};

/// Why the deployment's Bitbucket Cloud settings were refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    ApprovalExample,
    SignInRequired,
    Workspace,
    TokenFile,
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
            workspace: configured_workspace("OPEN_COMPLIANCE_BITBUCKET_WORKSPACE", &read),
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
    if message.contains("OPEN_COMPLIANCE_BITBUCKET_WORKSPACE") {
        Issue::Workspace
    } else if message.contains("OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE") {
        Issue::EncryptionSecret
    } else if message.contains("OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE") {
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
                ProbeId::BitbucketConnection,
                "not_enabled",
                "The Bitbucket Cloud connector is not enabled.",
            )]
        }
    }
}

/// Checks that the scoped API token file is a readable regular file holding a valid Bitbucket
/// token, without printing or logging its contents.
pub(crate) async fn token_readable(path: &Path) -> bool {
    let Ok(buffer) = secret_file::read(path).await else {
        return false;
    };
    ApiToken::parse(buffer.as_str()).is_some()
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::BitbucketConnection;
    if token_readable(config.token_file()).await {
        Probe::ok(id, "configured").with_hint(
            "Reads the Bitbucket Cloud scoped API token from OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE.",
        )
    } else {
        Probe::failed(
            id,
            "token_unreadable",
            "The Bitbucket Cloud API token file cannot be read or holds no usable token. Check OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE names a readable, non-empty regular file on the server.",
        )
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::BitbucketConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot hold Bitbucket Cloud credentials. Remove the OPEN_COMPLIANCE_BITBUCKET_* settings or turn the public demo off.",
        ),
        Issue::ApprovalExample => Probe::failed(
            id,
            "approval_example",
            "The approval example cannot hold Bitbucket Cloud credentials. Remove the OPEN_COMPLIANCE_BITBUCKET_* settings.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the Bitbucket Cloud connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_BITBUCKET_WORKSPACE to the private workspace that owns the Bitbucket Cloud connector.",
        ),
        Issue::TokenFile => Probe::failed(
            id,
            "token_unreadable",
            "Set OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE to a readable, non-empty regular file holding the Bitbucket Cloud scoped API token.",
        ),
        Issue::EncryptionSecret => Probe::failed(
            id,
            "encryption_secret_missing",
            "Set OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE to a readable file holding at least 32 bytes to seal the Bitbucket Cloud token.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
