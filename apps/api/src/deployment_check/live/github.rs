use sqlx::PgPool;

use crate::{
    connector_inventory::SecretProblem,
    github_inventory::key_in_force,
    github_routes::Connection,
    github_transport::{AppCredentials, GitHubTransport, Repository, SourceError},
};

use super::{FIX_CONFIGURATION, Probe, ProbeId, Scope, Setup, paused_probe};

const NOT_ENABLED: &str = "The GitHub connector is not enabled.";

pub(super) async fn probes(
    setup: &Setup<Connection>,
    pool: Option<&PgPool>,
    scope: Scope<'_>,
    paused: bool,
) -> Vec<Probe> {
    match setup {
        Setup::Ready(connection) if scope.includes(connection.workspace()) => {
            if paused {
                return vec![paused_probe(ProbeId::GithubApp)];
            }
            let (transport, repository) = connection.verification_parts();
            let probe = match key_in_force(connection, pool).await.credentials {
                Ok(credentials) => app(transport, &credentials, repository.as_ref()).await,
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
            "GitHub did not answer as expected. Check outbound HTTPS access to api.github.com from this host and GitHub's status page.",
        ),
    }
}
