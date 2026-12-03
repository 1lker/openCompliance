use sqlx::PgPool;

use crate::{
    connector_inventory::{self, SecretProblem},
    github_routes::{ActiveKey, Connection},
    github_transport::{AppCredentials, GitHubTransport, Repository, SourceError},
};

use super::{FIX_CONFIGURATION, Probe, ProbeId, Scope, Setup};

const NOT_ENABLED: &str = "The GitHub connector is not enabled.";

/// The key the server signs with: the inventory's active reference when a rotation stored
/// one, else the environment bootstrap. Without a database only the bootstrap is known.
async fn key(connection: &Connection, pool: Option<&PgPool>) -> ActiveKey {
    let Some(pool) = pool else {
        return connection.bootstrap_key();
    };
    let Ok(mut database) = pool.acquire().await else {
        return connection.bootstrap_key();
    };
    connector_inventory::github::active_key(&mut database, connection)
        .await
        .unwrap_or_else(|_| connection.bootstrap_key())
}

pub(super) async fn probes(
    setup: &Setup<Connection>,
    pool: Option<&PgPool>,
    scope: Scope<'_>,
) -> Vec<Probe> {
    match setup {
        Setup::Ready(connection) if scope.includes(connection.workspace()) => {
            let (transport, repository) = connection.verification_parts();
            let probe = match key(connection, pool).await.credentials {
                Ok(credentials) => app(transport, &credentials, &repository).await,
                Err(problem) => unreadable_key(problem),
            };
            vec![probe]
        }
        Setup::Invalid => vec![Probe::skipped(
            ProbeId::GithubApp,
            "invalid_configuration",
            FIX_CONFIGURATION,
        )],
        // A connector bound to another workspace reads exactly like no connector.
        Setup::Disabled | Setup::Ready(_) => vec![Probe::skipped(
            ProbeId::GithubApp,
            "not_enabled",
            NOT_ENABLED,
        )],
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
/// connector's verify route does.
pub(super) async fn app(
    transport: &GitHubTransport,
    credentials: &AppCredentials,
    repository: &Repository<'_>,
) -> Probe {
    match transport.verify_repository(credentials, repository).await {
        Ok(_) => Probe::ok(ProbeId::GithubApp, "repository_visible"),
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
            "GitHub did not answer as expected. Check outbound HTTPS access to api.github.com from this host and GitHub's status page.",
        ),
    }
}
