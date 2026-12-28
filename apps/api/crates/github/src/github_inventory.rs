//! GitHub in the inventory: repositories as resources, the App private key as the secret.

use serde::Serialize;
use sqlx::{Connection as _, PgConnection, PgPool};
use utoipa::ToSchema;

use std::{io, num::NonZeroU64, sync::Arc};

use crate::{
    AppState,
    config::invalid_setting,
    connector_contract::{
        CoverageReason, Provider,
        health::{self, HealthChange, HealthState},
    },
    connector_inventory::{
        Bootstrap, SecretProblem, SecretReference, lock_provider,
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
        has_connection: true,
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

/// Locks the workspace's GitHub inventory row for a write until the transaction ends, before a
/// finishing job locks its claim. A claim holds the same row `FOR SHARE` ([`gate`]) and then
/// updates the schedule row, so the inventory row comes first on both paths and a finishing job
/// waits for a concurrent claim instead of deadlocking with it.
pub async fn lock_for_finish(
    transaction: &mut PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "SELECT 1 FROM connector_inventory
         WHERE workspace_id = $1 AND provider = $2
         FOR NO KEY UPDATE",
    )
    .bind(workspace)
    .bind(Provider::Github.as_str())
    .execute(transaction)
    .await?;
    Ok(())
}

/// Whether GitHub collects now, for readers that start no work and so hold no lock.
pub async fn collecting(
    database: &mut PgConnection,
    connection: &Connection,
) -> Result<bool, sqlx::Error> {
    Ok(read_gate(database, connection, "").await? == Gate::Collect)
}

/// Whether GitHub is disconnected in the inventory, without locking the row.
pub async fn disconnected(
    database: &mut PgConnection,
    connection: &Connection,
) -> Result<bool, sqlx::Error> {
    Ok(read_gate(database, connection, "").await? == Gate::Disconnected)
}

async fn read_gate(
    database: &mut PgConnection,
    connection: &Connection,
    locking: &str,
) -> Result<Gate, sqlx::Error> {
    // Once a repository is selected by ID, the selection is the repositories table and the
    // inventory row only says whether GitHub is connected.
    let row = sqlx::query_as::<_, (bool, Vec<String>, bool)>(sqlx::AssertSqlSafe(format!(
        "SELECT inventory.disconnected_at IS NOT NULL, inventory.resources,
                EXISTS (SELECT 1 FROM github_repositories repo
                        WHERE repo.workspace_id = inventory.workspace_id
                          AND repo.installation_id = $3::text::numeric
                          AND repo.decision = 'selected')
         FROM connector_inventory inventory
         WHERE inventory.workspace_id = $1 AND inventory.provider = $2 {locking}"
    )))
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
    // A key rotated for another GitHub never signs for this one, as in [`use_server`].
    match previous_server(&mut database, connection.workspace()).await {
        Ok(host) if host == connection.transport().server().host() => {
            active_key(&mut database, connection)
                .await
                .unwrap_or_else(|_| connection.bootstrap_key())
        }
        _ => connection.bootstrap_key(),
    }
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

async fn schedule_existing(
    database: &mut PgConnection,
    connection: &Connection,
) -> Result<(), sqlx::Error> {
    let mut tx = database.begin().await?;
    if gate(&mut tx, connection).await? == Gate::Collect {
        crate::github_schedule_store::schedule_selected(
            &mut tx,
            connection.workspace(),
            connection.installation_id(),
        )
        .await?;
    }
    tx.commit().await
}

pub(crate) const GITHUB_COM: &str = "github.com";

/// Why a connection cannot be used with the records its workspace already holds: GitHub numbers
/// everything anew on each server, so records of two of them would be read as one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerConflict {
    /// The installation number was used with another GitHub.
    Installation,
    /// The workspace has records of another GitHub Enterprise.
    SecondEnterprise,
}

/// What stands against using `connection` in its workspace. Moving between github.com and one GitHub
/// Enterprise is fine, as github.com's numbers are far from those a company's own server gives.
pub async fn server_conflict(
    database: &mut PgConnection,
    connection: &Connection,
) -> Result<Option<ServerConflict>, sqlx::Error> {
    let (installation, second_enterprise): (bool, bool) = sqlx::query_as(
        "WITH recorded AS (
             SELECT used.installation_id, COALESCE(server.host, $4) AS host
             FROM (SELECT installation_id FROM github_repositories
                   WHERE workspace_id = $1 AND decision IS NOT NULL
                   UNION SELECT installation_id FROM github_collection_runs WHERE workspace_id = $1
                   UNION SELECT installation_id FROM github_scheduled_check_runs WHERE workspace_id = $1
                   UNION SELECT installation_id FROM github_organization_reads WHERE workspace_id = $1
                  ) used
             LEFT JOIN github_installation_servers server
               ON (server.workspace_id, server.installation_id) = ($1, used.installation_id))
         SELECT EXISTS (SELECT 1 FROM recorded
                        WHERE installation_id = $2::text::numeric AND host <> $3),
                $3 <> $4 AND EXISTS (SELECT 1 FROM recorded WHERE host NOT IN ($3, $4))",
    )
    .bind(connection.workspace())
    .bind(connection.installation_id().to_string())
    .bind(connection.transport().server().host())
    .bind(GITHUB_COM)
    .fetch_one(database)
    .await?;
    Ok(if second_enterprise {
        Some(ServerConflict::SecondEnterprise)
    } else if installation {
        Some(ServerConflict::Installation)
    } else {
        None
    })
}

/// The GitHub the workspace's connection was used with last.
async fn previous_server(
    database: &mut PgConnection,
    workspace: &str,
) -> Result<String, sqlx::Error> {
    Ok(sqlx::query_scalar(
        "SELECT host FROM github_installation_servers WHERE workspace_id = $1
         ORDER BY connected_at DESC, installation_id LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(database)
    .await?
    .unwrap_or_else(|| GITHUB_COM.to_owned()))
}

/// Removes the repositories the connection's installation listed on another GitHub than now, as
/// after a first, wrong address. [`server_conflict`] has made sure that none of them was decided.
async fn forget_listed_elsewhere(
    database: &mut PgConnection,
    connection: &Connection,
) -> Result<(), sqlx::Error> {
    for table in ["github_repository_names", "github_repositories"] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {table} WHERE workspace_id = $1 AND installation_id = $2::text::numeric
             AND $3 <> COALESCE((SELECT host FROM github_installation_servers
                                 WHERE workspace_id = $1 AND installation_id = $2::text::numeric), $4)"
        )))
        .bind(connection.workspace())
        .bind(connection.installation_id().to_string())
        .bind(connection.transport().server().host())
        .bind(GITHUB_COM)
        .execute(&mut *database)
        .await?;
    }
    Ok(())
}

impl ServerConflict {
    /// What the server says of the refused address.
    fn refusal(self) -> io::Error {
        invalid_setting(
            github_routes::ADDRESS_SETTING,
            match self {
                Self::Installation => {
                    "is another GitHub than the one this installation ID was used with; enter the installation ID the App has on this GitHub"
                }
                Self::SecondEnterprise => {
                    "is a second GitHub Enterprise; this workspace already holds results of another one and can use only that one and github.com"
                }
            },
        )
    }
}

/// Records which GitHub the connection's installation is on, or refuses it, recording nothing, when
/// a [`ServerConflict`] stands against it. Repositories the installation only listed on another
/// GitHub, with no decision and no result, are forgotten. Results of another GitHub count no more from
/// here on, before anybody lists the repositories of this one. A key rotated in the inventory was given for
/// the GitHub used before, so a move to another one goes back to the key in the connection's own
/// settings.
pub async fn use_server(
    pool: &PgPool,
    connection: &Connection,
) -> Result<io::Result<()>, sqlx::Error> {
    let workspace = connection.workspace();
    let host = connection.transport().server().host();
    let mut tx = pool.begin().await?;
    lock_provider(&mut tx, workspace, Provider::Github).await?;
    if let Some(conflict) = server_conflict(&mut tx, connection).await? {
        return Ok(Err(conflict.refusal()));
    }
    forget_listed_elsewhere(&mut tx, connection).await?;
    let previous = previous_server(&mut tx, workspace).await?;
    sqlx::query(
        "INSERT INTO github_installation_servers (workspace_id, installation_id, host)
         VALUES ($1, $2::text::numeric, $3)
         ON CONFLICT (workspace_id, installation_id) DO UPDATE
         SET host = EXCLUDED.host, connected_at = EXCLUDED.connected_at",
    )
    .bind(workspace)
    .bind(connection.installation_id().to_string())
    .bind(host)
    .execute(&mut *tx)
    .await?;
    crate::github_repositories::note_former_account(
        &mut tx,
        workspace,
        connection.installation_id(),
        &[],
    )
    .await?;
    if previous != host {
        use_settings_key(&mut tx, workspace).await?;
    }
    tx.commit().await?;
    Ok(Ok(()))
}

/// Puts the key of the connection's own settings back in force, in place of one rotated in the
/// inventory.
pub async fn use_settings_key(
    database: &mut PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE connector_inventory
         SET secret_reference = NULL, previous_secret_reference = NULL
         WHERE workspace_id = $1 AND provider = $2 AND secret_reference IS NOT NULL",
    )
    .bind(workspace)
    .bind(Provider::Github.as_str())
    .execute(database)
    .await?;
    Ok(())
}

/// Whether an edited connection may be saved.
pub enum EditCheck {
    Accepted,
    /// The server would refuse the settings, for this reason.
    Refused(io::Error),
    /// GitHub does not accept the new private key for this App and installation.
    KeyUnverified,
}

/// Checks an edit of a connected GitHub before it is saved. `edited` is what
/// [`github_routes::configure_with`] makes of the settings with the edit in them. `new_key` says that
/// it replaces the private key and nothing else, so the key has to open the App's installation now.
pub async fn check_edit(
    pool: &PgPool,
    edited: io::Result<Option<Connection>>,
    new_key: bool,
) -> Result<EditCheck, sqlx::Error> {
    let connection = match edited {
        Ok(Some(connection)) => connection,
        // Without an installation the App is still being set up, which is no longer this connection.
        Ok(None) => {
            return Ok(EditCheck::Refused(invalid_setting(
                "OPEN_COMPLIANCE_GITHUB_INSTALLATION_ID",
                "must be the numeric ID of the App's installation",
            )));
        }
        Err(refused) => return Ok(EditCheck::Refused(refused)),
    };
    let mut database = pool.acquire().await?;
    if let Some(conflict) = server_conflict(&mut database, &connection).await? {
        return Ok(EditCheck::Refused(conflict.refusal()));
    }
    drop(database);
    let Ok(credentials) = connection.active().credentials else {
        return Ok(EditCheck::Refused(invalid_setting(
            "OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE",
            "does not hold a private key GitHub gave for the App",
        )));
    };
    if new_key && !validate(&connection, &credentials, &[]).await.verified() {
        return Ok(EditCheck::KeyUnverified);
    }
    Ok(EditCheck::Accepted)
}

/// Load the active key before attempting the optional schedule backfill. An unreadable key
/// records failing health and source calls fail until the key is readable.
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
    if let Err(error) = schedule_existing(&mut database, connection).await {
        tracing::warn!(%error, "Could not set the default GitHub schedule at startup");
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

/// Health recorded when a GitHub connection action reaches GitHub with no problem.
pub(crate) fn verified_health() -> HealthChange {
    HealthChange {
        state: HealthState::Verified,
        reason: None,
    }
}

/// Health recorded when a GitHub connection action times out waiting for GitHub.
pub(crate) fn timeout_health() -> HealthChange {
    HealthChange {
        state: HealthState::Revoked,
        reason: Some(CoverageReason::SourceUnavailable),
    }
}

/// Health from one GitHub upstream error when nothing was read, using the same four states and
/// reason categories as Validate on Connectors and scheduled runs.
pub(crate) fn source_health(error: SourceError) -> HealthChange {
    match error {
        SourceError::RateLimited => HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::RateLimit),
        },
        SourceError::ScopeDenied => HealthChange {
            state: HealthState::Revoked,
            reason: Some(CoverageReason::MissingPermission),
        },
        SourceError::Authentication | SourceError::Configuration => HealthChange {
            state: HealthState::Revoked,
            reason: None,
        },
        SourceError::PageLimit | SourceError::WindowLimit | SourceError::InvalidResponse => {
            HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::PaginationGap),
            }
        }
        SourceError::ResponseTooLarge => HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::SourceUnavailable),
        },
        SourceError::Unavailable => HealthChange {
            state: HealthState::Revoked,
            reason: Some(CoverageReason::SourceUnavailable),
        },
    }
}

/// Priority rank of a GitHub upstream error when combining multiple reads into one health state.
fn error_rank(error: SourceError) -> u8 {
    match error {
        SourceError::RateLimited => 0,
        SourceError::ScopeDenied => 1,
        SourceError::PageLimit | SourceError::WindowLimit | SourceError::InvalidResponse => 2,
        SourceError::Unavailable | SourceError::ResponseTooLarge => 3,
        SourceError::Authentication | SourceError::Configuration => 4,
    }
}

/// The most severe error among non-empty GitHub probe errors.
pub(crate) fn worst_source_error(errors: &[SourceError]) -> SourceError {
    errors
        .iter()
        .copied()
        .min_by_key(|error| error_rank(*error))
        .unwrap_or(SourceError::Unavailable)
}

/// Health from a multi-read GitHub probe (such as verifying every selected repository), given
/// whether any read succeeded.
pub(crate) fn probe_health(errors: &[SourceError], reached: bool) -> HealthChange {
    let Some(worst) = errors
        .iter()
        .copied()
        .min_by_key(|error| error_rank(*error))
    else {
        return verified_health();
    };
    let change = source_health(worst);
    if reached && change.state == HealthState::Revoked {
        HealthChange {
            state: HealthState::Degraded,
            reason: change.reason,
        }
    } else {
        change
    }
}

/// Health from a single GitHub action whose primary read succeeded and whose follow-up reads
/// (such as pull request reviews or dismissal events) produced `errors`.
pub(crate) fn partial_source_health(errors: &[SourceError]) -> HealthChange {
    probe_health(errors, true)
}

/// Health from one interactive `Run tests` execution over selected repositories and (for an
/// organization installation) the organization. When reading the installation itself failed,
/// `installation_error` preserves the exact upstream failure (so refused credentials record no
/// reason category instead of a missing permission). `reasons` contains only actual connection,
/// authentication, permission, rate-limit, pagination, or transport failures from the run, and
/// `reached` reports whether any GitHub read succeeded or received a documented per-repository
/// answer.
pub(crate) fn settings_run_health(
    installation_error: Option<SourceError>,
    reasons: &[CoverageReason],
    reached: bool,
) -> HealthChange {
    if let Some(error) = installation_error {
        return source_health(error);
    }
    let worst = [
        CoverageReason::RateLimit,
        CoverageReason::MissingPermission,
        CoverageReason::PaginationGap,
        CoverageReason::CredentialRefused,
        CoverageReason::SourceUnavailable,
    ]
    .into_iter()
    .find(|reason| reasons.contains(reason));
    let Some(worst) = worst else {
        return verified_health();
    };
    let state = match worst {
        CoverageReason::RateLimit | CoverageReason::PaginationGap => HealthState::Degraded,
        CoverageReason::MissingPermission
        | CoverageReason::CredentialRefused
        | CoverageReason::SourceUnavailable
        | CoverageReason::OutOfLicence
        | CoverageReason::UnconfirmedRoster
        | CoverageReason::SettingNotSet
        | CoverageReason::OverlappingSettings
        | CoverageReason::NoPeopleRoster
        | CoverageReason::NotStated
        | CoverageReason::NotInUse
        | CoverageReason::TooEarly
        | CoverageReason::Contradictory
        | CoverageReason::EverythingLeftOut => {
            if reached {
                HealthState::Degraded
            } else {
                HealthState::Revoked
            }
        }
    };
    HealthChange {
        state,
        reason: Some(worst),
    }
}

/// Records one GitHub connection health event inside the caller's write transaction.
pub async fn record_health(
    database: &mut PgConnection,
    workspace: &str,
    change: HealthChange,
) -> Result<(), sqlx::Error> {
    health::record(database, workspace, Provider::Github, change).await
}

/// Records connection health for an interactive `Run tests` execution inside the caller's write
/// transaction.
pub(crate) async fn record_settings_run_health(
    database: &mut PgConnection,
    workspace: &str,
    installation_error: Option<SourceError>,
    reasons: &[CoverageReason],
    reached: bool,
) -> Result<(), sqlx::Error> {
    let change = settings_run_health(installation_error, reasons, reached);
    record_health(database, workspace, change).await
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
    // Update `connector_inventory` before `health::record` so lock order stays
    // `connector_inventory` -> `connector-health`, matching secret rotation.
    if complete > 0
        && let Some(used) = used
    {
        store::retire_previous_reference(transaction, workspace, Provider::Github, used).await?;
    }
    health::record(transaction, workspace, Provider::Github, change).await?;
    Ok(())
}
