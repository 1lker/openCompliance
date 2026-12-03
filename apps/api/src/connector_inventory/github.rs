//! GitHub in the inventory: repositories as resources, the App private key as the secret.

use serde::Serialize;
use sqlx::{PgConnection, PgPool};
use utoipa::ToSchema;

use super::{Bootstrap, SecretReference, secret_reference, store};
use crate::{
    connector_contract::{
        CoverageReason, Provider,
        health::{self, HealthChange, HealthState},
    },
    github_routes::{Connection, KeySource},
    github_schedule::PREPARE_TIMEOUT,
    github_transport::{AppCredentials, Repository, SourceError},
};

/// The permissions a repository-scoped installation token needs for every GitHub rule.
pub(crate) const REQUIRED_PERMISSIONS: [&str; 2] = ["metadata:read", "pull_requests:read"];

pub(crate) fn bootstrap(connection: &Connection) -> Bootstrap {
    let repository = connection.repository();
    Bootstrap {
        provider: Provider::Github,
        resources: vec![format!("{}/{}", repository.owner, repository.name)],
        secret: match connection.key_source() {
            KeySource::Setting(name) => SecretReference::setting(name),
            KeySource::File(path) => SecretReference::file(path.clone()),
        },
        runtime_changes: true,
    }
}

/// Splits `owner/name` and accepts only a valid repository name.
pub(crate) fn parse_repository(resource: &str) -> Option<Repository<'_>> {
    let (owner, name) = resource.split_once('/')?;
    let repository = Repository { owner, name };
    repository.valid().then_some(repository)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ConnectorResourceProblem)]
pub(crate) enum ResourceProblem {
    MissingPermission,
    CredentialInvalid,
    RateLimited,
    Unreachable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ConnectorResourceCheck)]
pub(crate) struct ResourceCheck {
    resource: String,
    reachable: bool,
    #[schema(required = true)]
    problem: Option<ResourceProblem>,
    /// Read permissions the credential must grant when a permission is missing.
    missing_permissions: Vec<&'static str>,
}

impl ResourceCheck {
    pub(crate) fn reachable(&self) -> bool {
        self.reachable
    }
}

fn problem(error: SourceError) -> ResourceProblem {
    match error {
        SourceError::ScopeDenied => ResourceProblem::MissingPermission,
        SourceError::Authentication | SourceError::Configuration => {
            ResourceProblem::CredentialInvalid
        }
        SourceError::RateLimited => ResourceProblem::RateLimited,
        _ => ResourceProblem::Unreachable,
    }
}

/// A dry read: mints a repository-scoped token and reads each selected repository.
pub(crate) async fn validate(
    connection: &Connection,
    credentials: &AppCredentials,
    resources: &[String],
) -> Vec<ResourceCheck> {
    let mut checks = Vec::with_capacity(resources.len());
    for resource in resources {
        let outcome = match parse_repository(resource) {
            Some(repository) => tokio::time::timeout(
                PREPARE_TIMEOUT,
                connection
                    .transport()
                    .verify_repository(credentials, &repository),
            )
            .await
            .unwrap_or(Err(SourceError::Unavailable)),
            None => Err(SourceError::Configuration),
        };
        let problem = outcome.err().map(problem);
        checks.push(ResourceCheck {
            resource: resource.clone(),
            reachable: problem.is_none(),
            problem,
            missing_permissions: if problem == Some(ResourceProblem::MissingPermission) {
                REQUIRED_PERMISSIONS.to_vec()
            } else {
                Vec::new()
            },
        });
    }
    checks
}

/// Health from a dry read: all reachable is healthy, a partial or rate-limited read is
/// degraded, and nothing reachable is failing.
pub(crate) fn validation_health(checks: &[ResourceCheck]) -> HealthChange {
    let reachable = checks.iter().filter(|check| check.reachable).count();
    let limited = checks
        .iter()
        .any(|check| check.problem == Some(ResourceProblem::RateLimited));
    let missing = checks
        .iter()
        .any(|check| check.problem == Some(ResourceProblem::MissingPermission));
    if reachable == checks.len() {
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        }
    } else if limited {
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::RateLimit),
        }
    } else if reachable > 0 {
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::MissingPermission),
        }
    } else {
        HealthChange {
            state: HealthState::Revoked,
            reason: missing
                .then_some(CoverageReason::MissingPermission)
                .or(Some(CoverageReason::SourceUnavailable)),
        }
    }
}

/// Health from a finished scheduled run: complete is healthy, a partial or limited run is
/// degraded, and a refused or unreachable source is failing.
pub(crate) fn run_health(complete: bool, reason: Option<&str>) -> HealthChange {
    let (state, reason) = match (complete, reason) {
        (true, _) => (HealthState::Verified, None),
        (false, Some("source_rate_limited")) => {
            (HealthState::Degraded, Some(CoverageReason::RateLimit))
        }
        (false, Some("source_authentication_failed")) => (HealthState::Revoked, None),
        (false, Some("source_scope_unavailable" | "source_scope_changed")) => (
            HealthState::Revoked,
            Some(CoverageReason::MissingPermission),
        ),
        (false, Some("source_unavailable" | "source_timeout")) => (
            HealthState::Revoked,
            Some(CoverageReason::SourceUnavailable),
        ),
        (
            false,
            Some("source_page_limit" | "source_window_limit" | "source_coverage_incomplete"),
        ) => (HealthState::Degraded, Some(CoverageReason::PaginationGap)),
        (false, _) => (HealthState::Degraded, None),
    };
    HealthChange { state, reason }
}

/// Reads the inventory before a scheduled run. A disconnected connector, or one whose
/// selection no longer names the configured repository, starts no run. A rotated
/// reference is read now, so the run uses it without a restart.
pub(crate) async fn prepare_run(
    pool: &PgPool,
    connection: &Connection,
) -> Result<bool, sqlx::Error> {
    let mut database = pool.acquire().await?;
    let workspace = connection.workspace();
    let Some(row) = store::read(&mut database, workspace, Provider::Github).await? else {
        return Ok(true);
    };
    let bootstrap = bootstrap(connection);
    if row.disconnected_at.is_some() || !row.resources.contains(&bootstrap.resources[0]) {
        return Ok(false);
    }
    let Some(reference) = row.secret_reference.as_deref() else {
        return Ok(true);
    };
    let credentials = connection
        .secret_directory()
        .ok_or(secret_reference::ReferenceError::Refused)
        .and_then(|directory| secret_reference::read(directory, reference))
        .ok()
        .and_then(|key| connection.credentials().with_key(&key).ok());
    match credentials {
        Some(credentials) => {
            connection.use_credentials(credentials);
            Ok(true)
        }
        None => {
            health::record(
                &mut database,
                workspace,
                Provider::Github,
                HealthChange {
                    state: HealthState::Revoked,
                    reason: None,
                },
            )
            .await?;
            Ok(false)
        }
    }
}

/// Records the health of a finished run inside its transaction and, after a complete run,
/// retires the reference the last rotation replaced.
pub(crate) async fn finish_run(
    transaction: &mut PgConnection,
    workspace: &str,
    complete: bool,
    reason: Option<&str>,
) -> Result<(), sqlx::Error> {
    health::record(
        transaction,
        workspace,
        Provider::Github,
        run_health(complete, reason),
    )
    .await?;
    if complete {
        store::retire_previous_reference(transaction, workspace, Provider::Github).await?;
    }
    Ok(())
}
