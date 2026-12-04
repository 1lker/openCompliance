//! GitHub in the inventory: repositories as resources, the App private key as the secret.

use serde::Serialize;
use sqlx::{PgConnection, PgPool};
use utoipa::ToSchema;

use std::sync::Arc;

use super::{
    Bootstrap, SecretProblem, SecretReference,
    secret_reference::{self, ReferenceError},
    selects, store,
};
use crate::{
    connector_contract::{
        CoverageReason, Provider,
        health::{self, HealthChange, HealthState},
    },
    github_routes::{ActiveKey, Connection, KeySource},
    github_schedule::PREPARE_TIMEOUT,
    github_transport::{AppCredentials, Repository, SourceError},
};

/// The permissions a repository-scoped installation token needs for every GitHub rule.
pub(crate) const REQUIRED_PERMISSIONS: [&str; 2] = ["metadata:read", "pull_requests:read"];

/// GitHub's bootstrap. Once repositories are selected by ID, `selected` names them and is the
/// selection; before that the deployment's bootstrap repository is.
pub(crate) fn bootstrap(connection: &Connection, selected: Vec<String>) -> Bootstrap {
    let configured = connection.bootstrap_name();
    let by_id = !selected.is_empty();
    Bootstrap {
        provider: Provider::Github,
        resources: if by_id {
            selected
        } else {
            configured.clone().into_iter().collect()
        },
        selected_by_id: by_id,
        secret: match connection.key_source() {
            KeySource::Setting(name) => SecretReference::setting(name),
            KeySource::File(path) => SecretReference::file(path.clone()),
        },
        runtime_changes: true,
        collected: configured.filter(|_| !by_id),
        rotatable: connection.secret_directory().is_some(),
        secret_problem: connection.active().credentials.err(),
    }
}

/// Whether GitHub may start collecting for the connection's workspace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Gate {
    Collect,
    Disconnected,
    /// The selection leaves out the repository the deployment collects.
    NotSelected,
}

/// Checks the inventory before work starts: connected, and the configured repository
/// selected. The row is held `FOR SHARE` until the caller's transaction ends, so a
/// disconnect or scope change waits for the work it would have stopped to be recorded.
pub(crate) async fn gate(
    database: &mut PgConnection,
    connection: &Connection,
) -> Result<Gate, sqlx::Error> {
    read_gate(database, connection, "FOR SHARE").await
}

/// Whether GitHub collects now, for readers that start no work and so hold no lock.
pub(crate) async fn collecting(
    database: &mut PgConnection,
    connection: &Connection,
) -> Result<bool, sqlx::Error> {
    Ok(read_gate(database, connection, "").await? == Gate::Collect)
}

async fn read_gate(
    database: &mut PgConnection,
    connection: &Connection,
    locking: &str,
) -> Result<Gate, sqlx::Error> {
    let row = sqlx::query_as::<_, (bool, Vec<String>)>(&format!(
        "SELECT disconnected_at IS NOT NULL, resources FROM connector_inventory
         WHERE workspace_id = $1 AND provider = $2 {locking}"
    ))
    .bind(connection.workspace())
    .bind(Provider::Github.as_str())
    .fetch_optional(database)
    .await?;
    let configured = connection.bootstrap_name();
    Ok(match row {
        None => Gate::Collect,
        Some((true, _)) => Gate::Disconnected,
        Some((false, resources))
            if configured
                .as_deref()
                .is_some_and(|configured| !selects(&resources, configured)) =>
        {
            Gate::NotSelected
        }
        Some(_) => Gate::Collect,
    })
}

/// Reads the key a reference names, or the environment bootstrap without one.
pub(crate) async fn read_key(connection: &Connection, reference: Option<&str>) -> ActiveKey {
    let Some(reference) = reference else {
        return connection.bootstrap_key();
    };
    let credentials = match connection.secret_directory() {
        None => Err(SecretProblem::Unreadable),
        Some(directory) => match secret_reference::read(directory, reference).await {
            Ok(key) => connection
                .credentials_with_key(&key)
                .map(Arc::new)
                .map_err(|_| SecretProblem::InvalidKey),
            Err(ReferenceError::Refused) => Err(SecretProblem::Refused),
            Err(ReferenceError::Unreadable) => Err(SecretProblem::Unreadable),
        },
    };
    ActiveKey {
        credentials,
        reference: Some(reference.to_owned()),
    }
}

/// The key in force: the inventory's active reference when a rotation stored one, else the
/// environment bootstrap. Startup, each scheduled run and the setup checks read it here.
pub(crate) async fn active_key(
    database: &mut PgConnection,
    connection: &Connection,
) -> Result<ActiveKey, sqlx::Error> {
    let reference = store::read(database, connection.workspace(), Provider::Github)
        .await?
        .and_then(|row| row.secret_reference);
    Ok(read_key(connection, reference.as_deref()).await)
}

/// The key a process would sign with now, for the setup checks that run outside the server:
/// the inventory's active reference, else the environment bootstrap. Without a database, or
/// when it cannot be read, only the bootstrap is known.
pub(crate) async fn key_in_force(connection: &Connection, pool: Option<&PgPool>) -> ActiveKey {
    let Some(pool) = pool else {
        return connection.bootstrap_key();
    };
    let Ok(mut database) = pool.acquire().await else {
        return connection.bootstrap_key();
    };
    active_key(&mut database, connection)
        .await
        .unwrap_or_else(|_| connection.bootstrap_key())
}

/// Reads the active key again when the one in memory could not be read, so a key file that
/// was restored reaches validation and manual collection without a restart. A readable key
/// is left alone, and never replaced by a key another request stored in the meantime.
pub(crate) async fn reload_unreadable_key(
    database: &mut PgConnection,
    connection: &Connection,
) -> Result<(), sqlx::Error> {
    if connection.key_unreadable() {
        connection.restore_key(active_key(database, connection).await?);
    }
    Ok(())
}

/// Loads the active key at startup. A key that cannot be read never stops the server: health
/// becomes failing, recorded once, and every source call fails until the key is readable.
pub(crate) async fn load_at_startup(
    pool: &PgPool,
    connection: &Connection,
) -> Result<(), sqlx::Error> {
    let mut database = pool.acquire().await?;
    let key = active_key(&mut database, connection).await?;
    let failing = key.credentials.is_err();
    connection.use_key(key);
    if failing {
        health::record_change(
            &mut database,
            connection.workspace(),
            Provider::Github,
            HealthChange {
                state: HealthState::Revoked,
                reason: None,
            },
        )
        .await?;
    }
    Ok(())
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

/// Records the health of a finished run inside its transaction. A complete run that read its
/// key from the current reference retires the reference the last rotation replaced; `used`
/// is None for a run that used the environment bootstrap.
pub(crate) async fn finish_run(
    transaction: &mut PgConnection,
    workspace: &str,
    complete: bool,
    reason: Option<&str>,
    used: Option<&str>,
) -> Result<(), sqlx::Error> {
    health::record(
        transaction,
        workspace,
        Provider::Github,
        run_health(complete, reason),
    )
    .await?;
    if complete && let Some(used) = used {
        store::retire_previous_reference(transaction, workspace, Provider::Github, used).await?;
    }
    Ok(())
}

/// Records the health of a finished job over several repositories inside its transaction:
/// healthy when every repository completed, degraded when only some did, otherwise as the
/// first incomplete repository left it. A job in which any repository completed with the
/// current reference proves that reference, and retires the one the last rotation replaced.
pub(crate) async fn finish_job(
    transaction: &mut PgConnection,
    workspace: &str,
    finished: &[(bool, Option<&str>)],
    used: Option<&str>,
) -> Result<(), sqlx::Error> {
    let complete = finished.iter().filter(|(complete, _)| *complete).count();
    let first_incomplete = finished
        .iter()
        .find(|(complete, _)| !complete)
        .and_then(|(_, reason)| *reason);
    let change = if complete == finished.len() {
        run_health(true, None)
    } else {
        let failing = run_health(false, first_incomplete);
        if complete > 0 && failing.state == HealthState::Revoked {
            HealthChange {
                state: HealthState::Degraded,
                reason: failing.reason,
            }
        } else {
            failing
        }
    };
    health::record(transaction, workspace, Provider::Github, change).await?;
    if complete > 0
        && let Some(used) = used
    {
        store::retire_previous_reference(transaction, workspace, Provider::Github, used).await?;
    }
    Ok(())
}
