//! GitHub in the inventory: repositories as resources, the App private key as the secret.

use serde::Serialize;
use sqlx::{PgConnection, PgPool};
use utoipa::ToSchema;

use std::{num::NonZeroU64, sync::Arc};

use crate::{
    AppState,
    connector_contract::{
        CoverageReason, Provider,
        health::{self, HealthChange, HealthState},
    },
    connector_inventory::{
        Bootstrap, SecretProblem, SecretReference,
        secret_reference::{self, ReferenceError},
        selects, store,
    },
    github_routes::{self, ActiveKey, Connection, KeySource},
    github_schedule::PREPARE_TIMEOUT,
    github_tests::rules::ORGANIZATION_RULES,
    github_transport::{AppCredentials, Repository, SourceError},
};

/// The GitHub App installation serving `workspace`, if the deployment configures one for it.
pub fn current_installation(state: &AppState, workspace: &str) -> Option<NonZeroU64> {
    github_routes::connection(state)
        .filter(|connection| connection.workspace() == workspace)
        .map(|connection| connection.installation_id())
}

/// Rule IDs of organization-wide GitHub checks, whose results count only while read through the
/// workspace's current GitHub App installation.
pub fn organization_rule_ids() -> Vec<&'static str> {
    ORGANIZATION_RULES.iter().map(|rule| rule.id).collect()
}

/// SQL: whether connector check record `alias` is either not a GitHub organization rule or was
/// read through the current GitHub App installation (`installation_param`, nullable numeric text),
/// matching the Tests catalog rule. Safe when `alias` comes from a `LEFT JOIN`.
pub fn current_organization_record(
    alias: &str,
    rules_param: &str,
    installation_param: &str,
) -> String {
    format!(
        "({alias}.provider IS DISTINCT FROM 'github'
          OR NOT ({alias}.rule_id = ANY({rules_param}::text[]))
          OR EXISTS (SELECT 1 FROM github_organization_reads link
                     WHERE (link.workspace_id, link.check_id) = ({alias}.workspace_id, {alias}.check_id)
                       AND link.installation_id = {installation_param}::text::numeric))"
    )
}

/// SQL: whether `check_id` in `workspace` is not a GitHub organization result from another
/// installation or from before results recorded their installation, matching the Tests catalog
/// rule. A null `check_id` or a check without a connector record passes.
pub fn current_organization_check(
    workspace: &str,
    check_id: &str,
    rules_param: &str,
    installation_param: &str,
) -> String {
    format!(
        "NOT EXISTS (
             SELECT 1 FROM connector_check_records org_record
             WHERE (org_record.workspace_id, org_record.check_id) = ({workspace}, {check_id})
               AND org_record.provider = 'github'
               AND org_record.rule_id = ANY({rules_param}::text[])
               AND NOT EXISTS (
                   SELECT 1 FROM github_organization_reads link
                   WHERE (link.workspace_id, link.check_id)
                         = (org_record.workspace_id, org_record.check_id)
                     AND link.installation_id = {installation_param}::text::numeric
               )
         )"
    )
}

/// The permissions a repository-scoped installation token needs for every GitHub rule.
pub(crate) const REQUIRED_PERMISSIONS: [&str; 2] = ["metadata:read", "pull_requests:read"];

/// GitHub's bootstrap. Once repositories are selected by ID, `selected` names them and is the
/// selection; before that the deployment's bootstrap repository is.
pub fn bootstrap(connection: &Connection, selected: Vec<String>) -> Bootstrap {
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
pub enum Gate {
    Collect,
    Disconnected,
    /// Before any repository is selected by ID, the selection leaves out the deployment's
    /// bootstrap repository.
    NotSelected,
}

/// Checks the inventory before work starts: connected and, until repositories are selected by
/// ID, the bootstrap repository selected. The row is held `FOR SHARE` until the caller's transaction ends, so a
/// disconnect or scope change waits for the work it would have stopped to be recorded.
pub async fn gate(
    database: &mut PgConnection,
    connection: &Connection,
) -> Result<Gate, sqlx::Error> {
    read_gate(database, connection, "FOR SHARE").await
}

/// Whether GitHub collects now, for readers that start no work and so hold no lock.
pub async fn collecting(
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
    // Once a repository is selected by ID, the selection is the repositories table and the
    // inventory row only says whether GitHub is connected.
    let row = sqlx::query_as::<_, (bool, Vec<String>, bool)>(&format!(
        "SELECT inventory.disconnected_at IS NOT NULL, inventory.resources,
                EXISTS (SELECT 1 FROM github_repositories repo
                        WHERE repo.workspace_id = inventory.workspace_id
                          AND repo.installation_id = $3::text::numeric
                          AND repo.decision = 'selected')
         FROM connector_inventory inventory
         WHERE inventory.workspace_id = $1 AND inventory.provider = $2 {locking}"
    ))
    .bind(connection.workspace())
    .bind(Provider::Github.as_str())
    .bind(connection.installation_id().to_string())
    .fetch_optional(database)
    .await?;
    let configured = connection.bootstrap_name();
    Ok(match row {
        None => Gate::Collect,
        Some((true, _, _)) => Gate::Disconnected,
        Some((false, resources, false))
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
pub async fn read_key(connection: &Connection, reference: Option<&str>) -> ActiveKey {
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
pub async fn active_key(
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
pub async fn key_in_force(connection: &Connection, pool: Option<&PgPool>) -> ActiveKey {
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
pub async fn reload_unreadable_key(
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
pub async fn load_at_startup(pool: &PgPool, connection: &Connection) -> Result<(), sqlx::Error> {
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
pub fn parse_repository(resource: &str) -> Option<Repository<'_>> {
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
pub struct ResourceCheck {
    resource: String,
    reachable: bool,
    #[schema(required = true)]
    problem: Option<ResourceProblem>,
    /// Read permissions the credential must grant when a permission is missing.
    missing_permissions: Vec<&'static str>,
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

/// What a dry read found: each selected repository it read, and the health it records.
pub struct DryRead {
    pub checks: Vec<ResourceCheck>,
    pub health: HealthChange,
}

impl DryRead {
    /// Whether GitHub answered every read the dry read made.
    pub fn verified(&self) -> bool {
        self.health.state == HealthState::Verified
    }
}

/// A dry read: mints a repository-scoped token and reads each selected repository. Before any
/// repository is selected it lists the installation's repositories instead, so the health it
/// records always rests on an answer from GitHub: a refused key or a removed installation is
/// recorded as such, never as verified.
pub async fn validate(
    connection: &Connection,
    credentials: &AppCredentials,
    resources: &[String],
) -> DryRead {
    if resources.is_empty() {
        let listed = tokio::time::timeout(
            PREPARE_TIMEOUT,
            connection.transport().list_installation(credentials),
        )
        .await
        .unwrap_or(Err(SourceError::Unavailable));
        return DryRead {
            checks: Vec::new(),
            health: failure_health(listed.err().map(problem).into_iter().collect(), false),
        };
    }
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
    let reached = checks.iter().any(|check| check.reachable);
    let health = failure_health(
        checks.iter().filter_map(|check| check.problem).collect(),
        reached,
    );
    DryRead { checks, health }
}

/// Health from the problems of a dry read, given whether any read succeeded: no problem is
/// verified, a rate limit or a partial read is degraded, and nothing read is failing. The
/// reason is the category of the problem that matters most, as a run records it: a refused
/// credential records none.
fn failure_health(problems: Vec<ResourceProblem>, reached: bool) -> HealthChange {
    let worst = [
        ResourceProblem::RateLimited,
        ResourceProblem::MissingPermission,
        ResourceProblem::Unreachable,
        ResourceProblem::CredentialInvalid,
    ]
    .into_iter()
    .find(|kind| problems.contains(kind));
    let Some(worst) = worst else {
        return HealthChange {
            state: HealthState::Verified,
            reason: None,
        };
    };
    let reason = match worst {
        ResourceProblem::RateLimited => Some(CoverageReason::RateLimit),
        ResourceProblem::MissingPermission => Some(CoverageReason::MissingPermission),
        ResourceProblem::Unreachable => Some(CoverageReason::SourceUnavailable),
        ResourceProblem::CredentialInvalid => None,
    };
    HealthChange {
        state: if reached || worst == ResourceProblem::RateLimited {
            HealthState::Degraded
        } else {
            HealthState::Revoked
        },
        reason,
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

/// Records the health of a finished job over several repositories inside its transaction:
/// healthy when every repository completed, degraded when only some did, otherwise as the
/// first incomplete repository left it. A job in which any repository completed with the
/// current reference proves that reference, and retires the one the last rotation replaced.
pub async fn finish_job(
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
