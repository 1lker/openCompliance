use sqlx::PgPool;

use crate::{
    access::AccessPolicy,
    connector_inventory::SecretProblem,
    github_inventory::{ServerConflict, key_in_force, server_conflict},
    github_routes::{self, Connection},
    github_transport::{AppCredentials, GitHubTransport, Repository, SourceError},
};

use super::{
    ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace,
    has_setting_prefix, paused_probe,
};

const NOT_ENABLED: &str = "The GitHub connector is not enabled.";

/// Why the deployment's GitHub settings were refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    Workspace,
    Repository,
    AppId,
    InstallationId,
    PrivateKeySource,
    Address,
    Authority,
    SecretDirectory,
    Invalid,
}

pub(crate) fn load(policy: &AccessPolicy) -> ConnectorSetup<Connection, Issue> {
    load_with(policy, &crate::config::setting)
}

pub(crate) fn load_with(
    policy: &AccessPolicy,
    read: crate::config::Lookup<'_>,
) -> ConnectorSetup<Connection, Issue> {
    match github_routes::configure_with(policy, super::SHARED_OIDC, read) {
        Ok(None) => ConnectorSetup::Disabled,
        Ok(Some(connection)) => ConnectorSetup::Ready(connection),
        Err(error) => ConnectorSetup::Invalid {
            workspace: configured_workspace("OPEN_COMPLIANCE_GITHUB_WORKSPACE", read),
            issue: classify(policy, &error.to_string()),
        },
    }
}

fn classify(policy: &AccessPolicy, message: &str) -> Issue {
    if policy.public_demo {
        return Issue::PublicDemo;
    }
    let names = |key: &str| has_setting_prefix(message, key);
    if names("OPEN_COMPLIANCE_GITHUB_WORKSPACE") {
        Issue::Workspace
    } else if names("OPEN_COMPLIANCE_GITHUB_REPOSITORY") {
        Issue::Repository
    } else if names("OPEN_COMPLIANCE_GITHUB_APP_ID") {
        Issue::AppId
    } else if names("OPEN_COMPLIANCE_GITHUB_INSTALLATION_ID") {
        Issue::InstallationId
    } else if names("OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE") {
        Issue::PrivateKeySource
    } else if names(github_routes::ADDRESS_SETTING) {
        Issue::Address
    } else if names(github_routes::AUTHORITY_SETTING) {
        Issue::Authority
    } else if names("OPEN_COMPLIANCE_CONNECTOR_SECRET_DIRECTORY") {
        Issue::SecretDirectory
    } else {
        Issue::Invalid
    }
}

pub(super) async fn probes(
    setup: &ConnectorSetup<Connection, Issue>,
    pool: Option<&PgPool>,
    scope: Scope<'_>,
    paused: bool,
) -> Vec<Probe> {
    match setup {
        ConnectorSetup::Ready(connection) if scope.includes(connection.workspace()) => {
            if paused {
                return vec![paused_probe(ProbeId::GithubApp)];
            }
            if let Some(conflict) = recorded_conflict(pool, connection).await {
                return vec![match conflict {
                    ServerConflict::Installation => Probe::failed(
                        ProbeId::GithubApp,
                        "installation_on_another_server",
                        "OPEN_COMPLIANCE_GITHUB_INSTALLATION_ID was used with another GitHub than OPEN_COMPLIANCE_GITHUB_URL names. Enter the installation ID the App has on this GitHub.",
                    ),
                    ServerConflict::SecondEnterprise => Probe::failed(
                        ProbeId::GithubApp,
                        "second_github_enterprise",
                        "The workspace already holds results of another GitHub Enterprise than OPEN_COMPLIANCE_GITHUB_URL names. It can use only that one and github.com.",
                    ),
                }];
            }
            let (transport, repository) = connection.verification_parts();
            let probe = match key_in_force(connection, pool).await.credentials {
                Ok(credentials) => app(transport, &credentials, repository.as_ref()).await,
                Err(problem) => unreadable_key(problem),
            };
            vec![probe]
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
                ProbeId::GithubApp,
                "not_enabled",
                NOT_ENABLED,
            )]
        }
    }
}

/// Why the server would refuse this connection at its next start. `None` when the database cannot be
/// read, which its own check reports.
async fn recorded_conflict(
    pool: Option<&PgPool>,
    connection: &Connection,
) -> Option<ServerConflict> {
    let mut database = pool?.acquire().await.ok()?;
    server_conflict(&mut database, connection)
        .await
        .ok()
        .flatten()
}

/// Names the refused setting and what it must hold, never its value.
pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::GithubApp;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot hold GitHub App credentials. Remove the OPEN_COMPLIANCE_GITHUB_* settings or turn the public demo off.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_invalid",
            "Set OPEN_COMPLIANCE_GITHUB_WORKSPACE to the private workspace that owns the GitHub connection.",
        ),
        Issue::Repository => Probe::failed(
            id,
            "repository_invalid",
            "OPEN_COMPLIANCE_GITHUB_REPOSITORY must be a repository as owner/name, or be removed.",
        ),
        Issue::AppId => Probe::failed(
            id,
            "app_id_invalid",
            "Set OPEN_COMPLIANCE_GITHUB_APP_ID to the GitHub App's numeric ID.",
        ),
        Issue::InstallationId => Probe::failed(
            id,
            "installation_id_invalid",
            "Set OPEN_COMPLIANCE_GITHUB_INSTALLATION_ID to the numeric ID of the App's installation.",
        ),
        Issue::Address => Probe::failed(
            id,
            "address_invalid",
            "OPEN_COMPLIANCE_GITHUB_URL must be the https address of your GitHub, such as https://github.example.com, without a path, or be removed for github.com.",
        ),
        Issue::Authority => Probe::failed(
            id,
            "certificate_authority_invalid",
            "OPEN_COMPLIANCE_GITHUB_CA_FILE must name a PEM file with the certificate of the authority that signed your GitHub's own, or be removed.",
        ),
        Issue::PrivateKeySource => Probe::failed(
            id,
            "private_key_source_invalid",
            "Set exactly one of OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE and OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY.",
        ),
        Issue::SecretDirectory => Probe::failed(
            id,
            "secret_directory_invalid",
            "Set OPEN_COMPLIANCE_CONNECTOR_SECRET_DIRECTORY to the absolute path of an existing directory, or remove it.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}

fn unreadable_key(problem: SecretProblem) -> Probe {
    match problem {
        SecretProblem::InvalidKey => Probe::failed(
            ProbeId::GithubApp,
            "invalid_private_key",
            "The active private key file holds no valid RSA private key. Rotate to the key file GitHub generated for this App on the Connectors page.",
        ),
        SecretProblem::Unreadable | SecretProblem::Refused => Probe::failed(
            ProbeId::GithubApp,
            "private_key_unreadable",
            "The active private key file cannot be read. Restore it, or rotate to a readable key file inside the connector secret directory on the Connectors page.",
        ),
    }
}

/// Mints a repository-scoped installation token and reads the repository, the same way the
/// connector's verify route does. Without a bootstrap repository it lists the repositories
/// the installation reaches, as repository verification does.
pub(super) async fn app(
    transport: &GitHubTransport,
    credentials: &AppCredentials,
    repository: Option<&Repository<'_>>,
) -> Probe {
    let outcome = match repository {
        Some(repository) => transport
            .verify_repository(credentials, repository)
            .await
            .map(|_| ()),
        None => transport.list_installation(credentials).await.map(|_| ()),
    };
    match outcome {
        Ok(()) => Probe::ok(ProbeId::GithubApp, "repository_visible"),
        Err(SourceError::Authentication) => Probe::failed(
            ProbeId::GithubApp,
            "invalid_app_credentials",
            "GitHub rejected the App's signed request. Check OPEN_COMPLIANCE_GITHUB_APP_ID and that the private key is the one generated for this App.",
        ),
        Err(SourceError::ScopeDenied) => Probe::failed(
            ProbeId::GithubApp,
            "repository_scope_denied",
            "The App installation cannot read the configured repository with exactly read-only pull request and metadata access. Install the App on that repository, check OPEN_COMPLIANCE_GITHUB_INSTALLATION_ID and grant only those two read permissions.",
        ),
        Err(SourceError::RateLimited) => Probe::failed(
            ProbeId::GithubApp,
            "rate_limited",
            "GitHub rate limited the check. Wait a few minutes and run it again.",
        ),
        Err(SourceError::Configuration) => Probe::failed(
            ProbeId::GithubApp,
            "invalid_configuration",
            FIX_CONFIGURATION,
        ),
        Err(_) => Probe::failed(
            ProbeId::GithubApp,
            "github_unreachable",
            "GitHub did not answer as expected. Check outbound HTTPS access from this host to api.github.com, or to the address in OPEN_COMPLIANCE_GITHUB_URL when it is set, and GitHub's status page.",
        ),
    }
}
