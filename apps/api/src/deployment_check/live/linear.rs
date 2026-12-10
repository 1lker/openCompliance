//! Setup check of the Linear connector: every required setting is present and valid, mutually
//! exclusive authentication modes are enforced, and the configured OAuth token file (rejecting
//! `lin_api_` Personal API Keys) or OAuth client secret file is a readable regular file on the
//! server.

use std::{path::Path, sync::Arc};

use open_compliance_connectors::secret_file;

use crate::{
    access::AccessPolicy,
    linear::{
        Config, Credentials, SETTINGS,
        auth::read_client_secret_file,
        client::{ApiToken, TokenParseError},
    },
};

use super::{ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace};

const WORKSPACE: &str = SETTINGS[0];
const ORGANIZATION: &str = SETTINGS[1];
const TOKEN_FILE: &str = SETTINGS[2];
const CLIENT_ID: &str = SETTINGS[3];
const CLIENT_SECRET_FILE: &str = SETTINGS[4];

/// Why the deployment's Linear settings were refused before reading the credential file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    ApprovalExample,
    SignInRequired,
    Workspace,
    Organization,
    BothAuthModes,
    CredentialsMissing,
    TokenFile,
    ClientId,
    ClientSecretFile,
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
    } else if has_setting_prefix(message, ORGANIZATION) {
        Issue::Organization
    } else if message.contains("are both set") {
        Issue::BothAuthModes
    } else if message.starts_with("set ") && message.contains(TOKEN_FILE) {
        Issue::CredentialsMissing
    } else if has_setting_prefix(message, TOKEN_FILE) {
        Issue::TokenFile
    } else if has_setting_prefix(message, CLIENT_ID) {
        Issue::ClientId
    } else if has_setting_prefix(message, CLIENT_SECRET_FILE) {
        Issue::ClientSecretFile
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
                ProbeId::LinearConnection,
                "not_enabled",
                "The Linear connector is not enabled.",
            )]
        }
    }
}

/// Checks that the OAuth token file is a readable regular file holding a valid read-only Linear
/// OAuth token (rejecting `lin_api_` Personal API Keys), without printing or logging its contents.
pub(crate) async fn token_status(path: &Path) -> Result<(), TokenParseError> {
    let Ok(buffer) = secret_file::read(path).await else {
        return Err(TokenParseError::Invalid);
    };
    ApiToken::parse_checked(buffer.as_str()).map(|_| ())
}

/// Checks that the OAuth client secret file is a readable regular file holding a usable secret,
/// without printing or logging its contents.
pub(crate) async fn client_secret_readable(path: &Path) -> bool {
    read_client_secret_file(path).await.is_some()
}

/// Checks whether the configured Linear credential file (bearer token or OAuth client secret) is
/// readable and valid on the server.
pub(crate) async fn credentials_readable(credentials: &Credentials) -> bool {
    match credentials {
        Credentials::TokenFile { file } => token_status(file).await.is_ok(),
        Credentials::OauthApp {
            client_secret_file, ..
        } => client_secret_readable(client_secret_file).await,
    }
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::LinearConnection;
    match config.credentials() {
        Credentials::TokenFile { file } => match token_status(file).await {
            Ok(()) => Probe::ok(id, "configured").with_hint(
                "Reads the Linear read-only OAuth token from OPEN_COMPLIANCE_LINEAR_TOKEN_FILE.",
            ),
            Err(TokenParseError::PersonalApiKey) => Probe::failed(
                id,
                "personal_api_key_rejected",
                "Linear Personal API Keys (lin_api_...) are not accepted: they use a different Authorization header format (without Bearer) and their scopes cannot be checked from the key string. Write a read-only Linear OAuth 2.0 read-scope Bearer token to OPEN_COMPLIANCE_LINEAR_TOKEN_FILE.",
            ),
            Err(TokenParseError::Invalid) => Probe::failed(
                id,
                "token_unreadable",
                "The Linear OAuth token file cannot be read or holds no usable read-only token. Check OPEN_COMPLIANCE_LINEAR_TOKEN_FILE names a readable, non-empty regular file on the server.",
            ),
        },
        Credentials::OauthApp {
            client_secret_file, ..
        } => {
            if client_secret_readable(client_secret_file).await {
                Probe::ok(id, "oauth_configured").with_hint(
                    "Obtains read-only Linear OAuth 2.0 app tokens using OPEN_COMPLIANCE_LINEAR_CLIENT_ID and OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE.",
                )
            } else {
                Probe::failed(
                    id,
                    "client_secret_unreadable",
                    "The Linear OAuth client secret file cannot be read or holds no usable secret. Check OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE names a readable, non-empty regular file on the server.",
                )
            }
        }
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::LinearConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Linear. Remove the OPEN_COMPLIANCE_LINEAR_* settings or turn the public demo off.",
        ),
        Issue::ApprovalExample => Probe::failed(
            id,
            "approval_example",
            "The approval example cannot hold Linear credentials. Remove the OPEN_COMPLIANCE_LINEAR_* settings.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the Linear connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_LINEAR_WORKSPACE to the workspace that owns the Linear connector.",
        ),
        Issue::Organization => Probe::failed(
            id,
            "organization_missing",
            "Set OPEN_COMPLIANCE_LINEAR_ORGANIZATION to the Linear organization urlKey slug (lowercase ASCII letters, digits, and hyphens).",
        ),
        Issue::BothAuthModes => Probe::failed(
            id,
            "multiple_auth_modes",
            "Both OPEN_COMPLIANCE_LINEAR_TOKEN_FILE and OAuth client_credentials settings are set. Configure only one authentication mode.",
        ),
        Issue::CredentialsMissing => Probe::failed(
            id,
            "credentials_missing",
            "Set OPEN_COMPLIANCE_LINEAR_TOKEN_FILE or both OPEN_COMPLIANCE_LINEAR_CLIENT_ID and OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE.",
        ),
        Issue::TokenFile => Probe::failed(
            id,
            "token_file_missing",
            "Set OPEN_COMPLIANCE_LINEAR_TOKEN_FILE to the read-only Linear OAuth token file on the server.",
        ),
        Issue::ClientId => Probe::failed(
            id,
            "client_id_missing",
            "Set OPEN_COMPLIANCE_LINEAR_CLIENT_ID to the Linear OAuth 2.0 app client ID.",
        ),
        Issue::ClientSecretFile => Probe::failed(
            id,
            "client_secret_file_missing",
            "Set OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE to a readable Linear OAuth 2.0 client secret file on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}
