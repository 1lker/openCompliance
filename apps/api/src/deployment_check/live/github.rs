use crate::{
    github_routes::Connection,
    github_transport::{AppCredentials, GitHubTransport, Repository, SourceError},
};

use super::{FIX_CONFIGURATION, Probe, ProbeId, Scope, Setup};

const NOT_ENABLED: &str = "The GitHub connector is not enabled.";
const OTHER_WORKSPACE: &str = "The GitHub connector belongs to another workspace.";

pub(super) async fn probes(setup: &Setup<Connection>, scope: Scope<'_>) -> Vec<Probe> {
    match setup {
        Setup::Disabled => vec![Probe::skipped(
            ProbeId::GithubApp,
            "not_enabled",
            NOT_ENABLED,
        )],
        Setup::Invalid => vec![Probe::skipped(
            ProbeId::GithubApp,
            "invalid_configuration",
            FIX_CONFIGURATION,
        )],
        Setup::Ready(connection) if !scope.includes(connection.workspace()) => {
            vec![Probe::skipped(
                ProbeId::GithubApp,
                "other_workspace",
                OTHER_WORKSPACE,
            )]
        }
        Setup::Ready(connection) => {
            let (transport, credentials, repository) = connection.verification_parts();
            vec![app(transport, credentials, &repository).await]
        }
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
