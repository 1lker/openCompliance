//! Setup check of the Snowflake connector: verifies required settings and that the configured
//! RSA private key PEM file is a readable regular file (<= 64 KiB) holding a valid RSA key.

use std::{path::Path, sync::Arc};

use crate::{
    access::AccessPolicy,
    snowflake::{Config, SETTINGS, client::key_pem_valid},
};

use super::{
    ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace,
    has_setting_prefix, secret_file_parses,
};

const WORKSPACE: &str = SETTINGS[0];
const ACCOUNT: &str = SETTINGS[1];
const USER: &str = SETTINGS[2];
const ROLE: &str = SETTINGS[3];
const WAREHOUSE: &str = SETTINGS[4];
const PRIVATE_KEY_FILE: &str = SETTINGS[5];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    ApprovalExample,
    SignInRequired,
    Workspace,
    Account,
    User,
    Role,
    Warehouse,
    PrivateKeyFile,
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
    } else if has_setting_prefix(message, ACCOUNT) {
        Issue::Account
    } else if has_setting_prefix(message, USER) {
        Issue::User
    } else if has_setting_prefix(message, ROLE) {
        Issue::Role
    } else if has_setting_prefix(message, WAREHOUSE) {
        Issue::Warehouse
    } else if has_setting_prefix(message, PRIVATE_KEY_FILE) {
        Issue::PrivateKeyFile
    } else {
        Issue::Invalid
    }
}

pub(crate) async fn probes(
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
        ConnectorSetup::Disabled | ConnectorSetup::Ready(_) | ConnectorSetup::Invalid { .. } => {
            vec![Probe::skipped(
                ProbeId::SnowflakeConnection,
                "not_enabled",
                "The Snowflake connector is not enabled.",
            )]
        }
    }
}

pub(crate) async fn key_readable(path: &Path) -> bool {
    secret_file_parses(path, |raw| key_pem_valid(raw).then_some(())).await
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::SnowflakeConnection;
    if key_readable(Path::new(&config.private_key_file())).await {
        Probe::ok(id, "configured").with_hint(
            "Reads the Snowflake RSA private key PEM from OPEN_COMPLIANCE_SNOWFLAKE_PRIVATE_KEY_FILE.",
        )
    } else {
        Probe::failed(
            id,
            "private_key_unreadable",
            "The Snowflake RSA private key file cannot be read, is not a regular file, exceeds 64 KiB, or does not hold a valid PKCS#8 or PKCS#1 RSA private key. Check OPEN_COMPLIANCE_SNOWFLAKE_PRIVATE_KEY_FILE.",
        )
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::SnowflakeConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Snowflake. Remove the OPEN_COMPLIANCE_SNOWFLAKE_* settings or turn the public demo off.",
        ),
        Issue::ApprovalExample => Probe::failed(
            id,
            "approval_example",
            "The approval example cannot hold Snowflake credentials. Remove the OPEN_COMPLIANCE_SNOWFLAKE_* settings.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the Snowflake connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_SNOWFLAKE_WORKSPACE to the workspace that owns the Snowflake connector.",
        ),
        Issue::Account => Probe::failed(
            id,
            "account_invalid",
            "Set OPEN_COMPLIANCE_SNOWFLAKE_ACCOUNT to a valid Snowflake account identifier.",
        ),
        Issue::User => Probe::failed(
            id,
            "user_invalid",
            "Set OPEN_COMPLIANCE_SNOWFLAKE_USER to the Snowflake service user name.",
        ),
        Issue::Role => Probe::failed(
            id,
            "role_invalid",
            "Set OPEN_COMPLIANCE_SNOWFLAKE_ROLE to a valid Snowflake role identifier or omit it for OPEN_COMPLIANCE_READER.",
        ),
        Issue::Warehouse => Probe::failed(
            id,
            "warehouse_invalid",
            "Set OPEN_COMPLIANCE_SNOWFLAKE_WAREHOUSE to the Snowflake warehouse used for ACCOUNT_USAGE queries.",
        ),
        Issue::PrivateKeyFile => Probe::failed(
            id,
            "private_key_file_missing",
            "Set OPEN_COMPLIANCE_SNOWFLAKE_PRIVATE_KEY_FILE to the Snowflake RSA private key PEM file on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
