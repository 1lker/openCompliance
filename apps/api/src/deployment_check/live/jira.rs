//! Setup check of the Jira Cloud + Jira Service Management connector: every required setting is
//! present and valid, and the configured API token file is a readable regular file holding a
//! usable token.

use std::{path::Path, sync::Arc};

use open_compliance_connectors::secret_file;

use crate::{
    access::AccessPolicy,
    jira::{Config, SETTINGS, client::ApiToken},
};

use super::{ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace};

const WORKSPACE: &str = SETTINGS[0];
const CLOUD_ID: &str = SETTINGS[1];
const TOKEN_FILE: &str = SETTINGS[2];
const ACCOUNT_EMAIL: &str = SETTINGS[3];
const SITE_URL: &str = SETTINGS[4];

/// Why the deployment's Jira Cloud settings were refused before reading the token file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    ApprovalExample,
    SignInRequired,
    Workspace,
    CloudId,
    TokenFile,
    AccountEmail,
    SiteUrl,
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
            workspace: configured_workspace(WORKSPACE, &read),
            issue: classify(policy, shared_oidc, &error.to_string()),
        },
    }
}

fn has_setting_prefix(message: &str, key: &str) -> bool {
    message
        .strip_prefix(key)
        .is_some_and(|rest| rest.starts_with(' '))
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
    } else if has_setting_prefix(message, CLOUD_ID) {
        Issue::CloudId
    } else if has_setting_prefix(message, TOKEN_FILE) {
        Issue::TokenFile
    } else if has_setting_prefix(message, ACCOUNT_EMAIL) {
        Issue::AccountEmail
    } else if has_setting_prefix(message, SITE_URL) {
        Issue::SiteUrl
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
                ProbeId::JiraConnection,
                "not_enabled",
                "The Jira Cloud connector is not enabled.",
            )]
        }
    }
}

/// Checks that the API token file is a readable regular file holding a valid Jira API token,
/// without printing or logging its contents.
pub(crate) async fn token_readable(path: &Path) -> bool {
    let Ok(buffer) = secret_file::read(path).await else {
        return false;
    };
    ApiToken::parse(buffer.as_str()).is_some()
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::JiraConnection;
    if token_readable(config.token_file()).await {
        Probe::ok(id, "configured")
            .with_hint("Reads the Jira Cloud API token from OPEN_COMPLIANCE_JIRA_TOKEN_FILE.")
    } else {
        Probe::failed(
            id,
            "token_unreadable",
            "The Jira Cloud API token file cannot be read or holds no usable token. Check OPEN_COMPLIANCE_JIRA_TOKEN_FILE names a readable, non-empty regular file on the server.",
        )
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::JiraConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Jira Cloud. Remove the OPEN_COMPLIANCE_JIRA_* settings or turn the public demo off.",
        ),
        Issue::ApprovalExample => Probe::failed(
            id,
            "approval_example",
            "The approval example cannot hold Jira Cloud credentials. Remove the OPEN_COMPLIANCE_JIRA_* settings.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the Jira Cloud connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_JIRA_WORKSPACE to the workspace that owns the Jira Cloud connector.",
        ),
        Issue::CloudId => Probe::failed(
            id,
            "cloud_id_missing",
            "Set OPEN_COMPLIANCE_JIRA_CLOUD_ID to the Atlassian Cloud ID UUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx).",
        ),
        Issue::TokenFile => Probe::failed(
            id,
            "token_file_missing",
            "Set OPEN_COMPLIANCE_JIRA_TOKEN_FILE to the API token file on the server.",
        ),
        Issue::AccountEmail => Probe::failed(
            id,
            "account_email_invalid",
            "Set OPEN_COMPLIANCE_JIRA_ACCOUNT_EMAIL to a valid Atlassian account email address or leave it unset for OAuth Bearer authentication.",
        ),
        Issue::SiteUrl => Probe::failed(
            id,
            "site_url_invalid",
            "Set OPEN_COMPLIANCE_JIRA_SITE_URL to an https://<subdomain>.atlassian.net URL with no path, query, or fragment.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
