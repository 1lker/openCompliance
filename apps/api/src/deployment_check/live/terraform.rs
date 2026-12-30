//! Setup check of the Terraform connector: every required setting is present and valid, and the
//! configured token file is a readable regular file (within 64 KiB) holding a usable token, as is
//! the certificate file when one is set.

use std::{path::Path, sync::Arc};

use open_compliance_connectors::token_account::TokenAccount;

use crate::{
    access::AccessPolicy,
    terraform::{
        Config, SETTINGS,
        client::{AuthToken, certificates},
    },
};

use super::{
    ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace,
    has_setting_prefix, secret_file_parses,
};

const WORKSPACE: &str = SETTINGS[0];
const API_URL: &str = SETTINGS[1];
const ORGANIZATION: &str = SETTINGS[2];
const AUTH_TOKEN_FILE: &str = SETTINGS[3];

/// Why the deployment's Terraform settings were refused before reading the token file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    Workspace,
    ApiUrl,
    Organization,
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
    } else if has_setting_prefix(message, ORGANIZATION) {
        Issue::Organization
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
                ProbeId::TerraformConnection,
                "not_enabled",
                "The Terraform connector is not enabled.",
            )]
        }
    }
}

/// Checks that the token file is a readable regular file (<= 64 KiB) holding a usable token,
/// without printing or logging its contents.
pub(crate) async fn token_readable(path: &Path) -> bool {
    secret_file_parses(path, AuthToken::new).await
}

/// Checks that the certificate file holds a certificate; true when none is set.
pub(crate) async fn certificate_readable(path: Option<&Path>) -> bool {
    match path {
        Some(path) => secret_file_parses(path, certificates).await,
        None => true,
    }
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::TerraformConnection;
    if !certificate_readable(config.certificate_file()).await {
        Probe::failed(
            id,
            "certificate_unreadable",
            "The Terraform certificate file cannot be read, is not a regular file, exceeds 64 KiB, or holds no PEM certificate. Check OPEN_COMPLIANCE_TERRAFORM_CA_FILE.",
        )
    } else if let Some(path) = config.token_file()
        && token_readable(path).await
    {
        Probe::ok(id, "configured")
            .with_hint("Reads the team token from OPEN_COMPLIANCE_TERRAFORM_TOKEN_FILE.")
    } else {
        Probe::failed(
            id,
            "token_unreadable",
            "The Terraform token file cannot be read, is not a regular file, exceeds 64 KiB, or holds no usable token. Check OPEN_COMPLIANCE_TERRAFORM_TOKEN_FILE names a readable, non-empty regular file on the server.",
        )
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::TerraformConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Terraform. Remove the OPEN_COMPLIANCE_TERRAFORM_* settings or turn the public demo off.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_TERRAFORM_WORKSPACE to the workspace that owns the Terraform connector.",
        ),
        Issue::ApiUrl => Probe::failed(
            id,
            "api_url_invalid",
            "Set OPEN_COMPLIANCE_TERRAFORM_URL to the https:// address of Terraform, with a DNS name and no path, or leave it empty for app.terraform.io.",
        ),
        Issue::Organization => Probe::failed(
            id,
            "organization_missing",
            "Set OPEN_COMPLIANCE_TERRAFORM_ORGANIZATION to the organization name, as in the address of its Terraform pages.",
        ),
        Issue::TokenFile => Probe::failed(
            id,
            "auth_token_file_missing",
            "Set OPEN_COMPLIANCE_TERRAFORM_TOKEN_FILE to the team token file on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
