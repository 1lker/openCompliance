//! Slack connection, install state and run records.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, types::Json};
use utoipa::ToSchema;

use super::client::Identity;
use crate::{
    connector_contract::{
        Outcome,
        schedule::{LEASE_SECONDS, UNRECORDED_RETRY_HOURS},
    },
    people::{PersonRef, person_sql},
};

/// A stored connection. The sealed token never leaves the server.
#[derive(FromRow)]
pub(crate) struct Stored {
    /// The team ID the installation accepts: the workspace's, or the Enterprise organization's.
    pub(crate) team_id: String,
    /// The workspace `auth.test` names, which the tests read.
    pub(crate) read_team_id: String,
    /// The Enterprise organization `auth.test` names, if the workspace belongs to one.
    pub(crate) enterprise_id: Option<String>,
    pub(crate) team_name: String,
    pub(crate) plan: String,
    pub(crate) sealed_token: Vec<u8>,
    pub(crate) granted_scopes: Vec<String>,
    pub(crate) interval_hours: i32,
    pub(crate) max_owners_and_admins: Option<i32>,
    pub(crate) enterprise_install: bool,
    pub(crate) sso_enforces_mfa: bool,
    pub(crate) sso_not_used: bool,
    pub(crate) next_due_at: DateTime<Utc>,
    pub(crate) connected_at: DateTime<Utc>,
    pub(crate) connected_by: Json<PersonRef>,
    /// Changes with every connect; a run records only under the connection it read.
    pub(crate) claim_fence: i64,
}

impl std::fmt::Debug for Stored {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Stored")
            .field("team_id", &self.team_id)
            .finish_non_exhaustive()
    }
}

pub(crate) async fn connection(
    connection: &mut PgConnection,
    workspace: &str,
    lock: bool,
) -> Result<Option<Stored>, sqlx::Error> {
    let query = format!(
        "SELECT team_id, read_team_id, enterprise_id, team_name, plan, sealed_token,
                granted_scopes, interval_hours, max_owners_and_admins, enterprise_install,
                sso_enforces_mfa, sso_not_used, next_due_at, connected_at, claim_fence,
                {} AS connected_by
         FROM slack_connections c WHERE workspace_id = $1 {}",
        person_sql!("c.workspace_id", "c.connected_by_member_id"),
        if lock { "FOR UPDATE" } else { "" }
    );
    sqlx::query_as::<_, Stored>(sqlx::AssertSqlSafe(&query[..]))
        .bind(workspace)
        .fetch_optional(connection)
        .await
}

/// The schedule, limit and install path an operator chose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Choice {
    pub(crate) interval_hours: i32,
    pub(crate) max_owners_and_admins: Option<i32>,
    /// An org-level install into a Slack Enterprise organization, with `admin.users:read`.
    pub(crate) enterprise_install: bool,
    /// The operator confirmed that the identity provider behind Slack SSO enforces MFA.
    pub(crate) sso_enforces_mfa: bool,
    /// The operator confirmed that nobody signs in to this workspace through SSO, so a member
    /// with two-factor authentication off has no second factor.
    pub(crate) sso_not_used: bool,
}

pub(crate) async fn save_install_state(
    connection: &mut PgConnection,
    session: &[u8],
    member: &crate::access::Member,
    state_digest: &[u8],
    choice: Choice,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO slack_install_states
             (session_digest, workspace_id, member_id, state_digest, interval_hours,
              max_owners_and_admins, enterprise_install, sso_enforces_mfa, sso_not_used,
              expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9,
                 statement_timestamp() + interval '10 minutes')
         ON CONFLICT (session_digest) DO UPDATE SET
             workspace_id = EXCLUDED.workspace_id, member_id = EXCLUDED.member_id,
             state_digest = EXCLUDED.state_digest, interval_hours = EXCLUDED.interval_hours,
             max_owners_and_admins = EXCLUDED.max_owners_and_admins,
             enterprise_install = EXCLUDED.enterprise_install,
             sso_enforces_mfa = EXCLUDED.sso_enforces_mfa,
             sso_not_used = EXCLUDED.sso_not_used,
             expires_at = EXCLUDED.expires_at",
    )
    .bind(session)
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(state_digest)
    .bind(choice.interval_hours)
    .bind(choice.max_owners_and_admins)
    .bind(choice.enterprise_install)
    .bind(choice.sso_enforces_mfa)
    .bind(choice.sso_not_used)
    .execute(connection)
    .await?;
    Ok(())
}

/// Consumes the install state of this session and member once; `None` when it is missing,
/// expired or for another state.
pub(crate) async fn take_install_state(
    connection: &mut PgConnection,
    session: &[u8],
    member: &crate::access::Member,
    state_digest: &[u8],
) -> Result<Option<Choice>, sqlx::Error> {
    let row = sqlx::query_as::<_, (i32, Option<i32>, bool, bool, bool, bool)>(
        "DELETE FROM slack_install_states
         WHERE session_digest = $1 AND workspace_id = $2 AND member_id = $3
         RETURNING interval_hours, max_owners_and_admins, enterprise_install, sso_enforces_mfa,
                   sso_not_used, state_digest = $4 AND expires_at > statement_timestamp()",
    )
    .bind(session)
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(state_digest)
    .fetch_optional(connection)
    .await?;
    Ok(row.and_then(
        |(
            interval_hours,
            max_owners_and_admins,
            enterprise_install,
            sso_enforces_mfa,
            sso_not_used,
            valid,
        )| {
            valid.then_some(Choice {
                interval_hours,
                max_owners_and_admins,
                enterprise_install,
                sso_enforces_mfa,
                sso_not_used,
            })
        },
    ))
}

/// What a connect stores.
pub(crate) struct NewConnection<'a> {
    pub(crate) team_id: &'a str,
    pub(crate) identity: &'a Identity,
    pub(crate) plan: &'a str,
    pub(crate) sealed_token: &'a [u8],
    pub(crate) choice: Choice,
}

/// The connection a connect replaced: its team and sealed token.
pub(crate) struct Replaced {
    pub(crate) team_id: String,
    pub(crate) sealed_token: Vec<u8>,
}

/// Stores the connection and returns the one it replaced; the first scheduled run is due at
/// once. A run that holds the lease keeps it, and records nothing, because the new claim fence
/// no longer matches the connection it read.
pub(crate) async fn connect(
    connection: &mut PgConnection,
    member: &crate::access::Member,
    new: NewConnection<'_>,
) -> Result<Option<Replaced>, sqlx::Error> {
    // Serialize Slack connect against closing disconnected Slack remediation tasks without proof
    // (`FOR SHARE` on `workspaces` conflicts with `FOR NO KEY UPDATE` taken by `lock_workspace`;
    // PostgreSQL Explicit Locking:
    // https://www.postgresql.org/docs/current/explicit-locking.html#LOCKING-ROWS).
    crate::access::lock_workspace(&mut *connection, &member.workspace_id).await?;
    let replaced = sqlx::query_as::<_, (String, Vec<u8>)>(
        "SELECT team_id, sealed_token FROM slack_connections WHERE workspace_id = $1 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .fetch_optional(&mut *connection)
    .await?
    .map(|(team_id, sealed_token)| Replaced {
        team_id,
        sealed_token,
    });
    // As for every other connector (`connector_inventory::store::set_connected`): what was read
    // before the disconnect counts no more. Neither does what was read from another team.
    sqlx::query(
        "INSERT INTO connector_settings_removals
             (workspace_id, provider, removed_at, removed_by_member_id, restored_at)
         SELECT $1, 'slack', stopped_at, $2, statement_timestamp()
         FROM (SELECT COALESCE(connector_disconnected_at($1, 'slack'),
                               CASE WHEN $3 THEN statement_timestamp() END) AS stopped_at) stopped
         WHERE stopped_at IS NOT NULL
         ON CONFLICT (workspace_id, provider, removed_at) DO NOTHING",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(
        replaced
            .as_ref()
            .is_some_and(|replaced| replaced.team_id != new.team_id),
    )
    .execute(&mut *connection)
    .await?;
    sqlx::query(
        "INSERT INTO slack_connections
             (workspace_id, team_id, read_team_id, enterprise_id, team_name, plan, sealed_token,
              granted_scopes, interval_hours, max_owners_and_admins, enterprise_install,
              sso_enforces_mfa, sso_not_used, next_due_at, connected_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13,
                 statement_timestamp(), $14)
         ON CONFLICT (workspace_id) DO UPDATE SET
             team_id = EXCLUDED.team_id, read_team_id = EXCLUDED.read_team_id,
             enterprise_id = EXCLUDED.enterprise_id, team_name = EXCLUDED.team_name,
             plan = EXCLUDED.plan, sealed_token = EXCLUDED.sealed_token,
             granted_scopes = EXCLUDED.granted_scopes, interval_hours = EXCLUDED.interval_hours,
             max_owners_and_admins = EXCLUDED.max_owners_and_admins,
             enterprise_install = EXCLUDED.enterprise_install,
             sso_enforces_mfa = EXCLUDED.sso_enforces_mfa,
             sso_not_used = EXCLUDED.sso_not_used,
             next_due_at = EXCLUDED.next_due_at,
             claim_fence = nextval('slack_connection_fence'),
             connected_by_member_id = EXCLUDED.connected_by_member_id,
             connected_at = statement_timestamp()",
    )
    .bind(&member.workspace_id)
    .bind(new.team_id)
    .bind(&new.identity.team_id)
    .bind(new.identity.enterprise_id.as_deref())
    .bind(&new.identity.team_name)
    .bind(new.plan)
    .bind(new.sealed_token)
    .bind(&new.identity.granted_scopes)
    .bind(new.choice.interval_hours)
    .bind(new.choice.max_owners_and_admins)
    .bind(new.choice.enterprise_install)
    .bind(new.choice.sso_enforces_mfa)
    .bind(new.choice.sso_not_used)
    .bind(&member.member_id)
    .execute(connection)
    .await?;
    Ok(replaced)
}

/// Locks the connection and says whether it is still the one with this claim fence.
pub(crate) async fn still_connected(
    connection: &mut PgConnection,
    workspace: &str,
    claim_fence: i64,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, i64>(
        "SELECT claim_fence FROM slack_connections WHERE workspace_id = $1 FOR UPDATE",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?
        == Some(claim_fence))
}

/// Changes the schedule, the limit and the SSO confirmation. The install path stays as installed:
/// changing it needs a new install.
pub(crate) async fn update_choice(
    connection: &mut PgConnection,
    workspace: &str,
    choice: Choice,
) -> Result<bool, sqlx::Error> {
    let updated = sqlx::query(
        "UPDATE slack_connections SET interval_hours = $2, max_owners_and_admins = $3,
             sso_enforces_mfa = $4, sso_not_used = $5,
             next_due_at = LEAST(next_due_at, statement_timestamp() + make_interval(hours => $2))
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .bind(choice.interval_hours)
    .bind(choice.max_owners_and_admins)
    .bind(choice.sso_enforces_mfa)
    .bind(choice.sso_not_used)
    .execute(connection)
    .await?;
    Ok(updated.rows_affected() == 1)
}

pub(crate) async fn refresh_identity(
    connection: &mut PgConnection,
    workspace: &str,
    identity: &Identity,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE slack_connections SET team_name = $2, plan = $3, granted_scopes = $4,
             read_team_id = $5, enterprise_id = $6
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .bind(&identity.team_name)
    .bind(super::rules::Plan::of(identity).as_str())
    .bind(&identity.granted_scopes)
    .bind(&identity.team_id)
    .bind(identity.enterprise_id.as_deref())
    .execute(connection)
    .await?;
    Ok(())
}

pub(crate) async fn disconnect(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    // Serialize Slack disconnect on the `workspaces` row (which persists after deleting
    // `slack_connections`), matching `connect` and `remediation_tasks::store::close`
    // (https://www.postgresql.org/docs/current/explicit-locking.html#LOCKING-ROWS).
    crate::access::lock_workspace(&mut *connection, workspace).await?;
    sqlx::query("DELETE FROM slack_connections WHERE workspace_id = $1")
        .bind(workspace)
        .execute(connection)
        .await?;
    Ok(())
}

/// Claims the workspace's run when it is due and no other server holds it, and moves the next
/// run one interval on, so a run that cannot finish never stops the schedule. Returns the lease
/// taken.
pub async fn claim_due(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    claim_run(connection, workspace, true).await
}

pub(crate) async fn claim_run(
    connection: &mut PgConnection,
    workspace: &str,
    only_due: bool,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE slack_connections
         SET lease_until = statement_timestamp() + make_interval(secs => $2),
             next_due_at = CASE WHEN next_due_at <= statement_timestamp()
                 THEN statement_timestamp() + make_interval(hours => interval_hours)
                 ELSE next_due_at END
         WHERE workspace_id = $1 AND (NOT $3 OR next_due_at <= statement_timestamp())
           AND (lease_until IS NULL OR lease_until <= statement_timestamp())
         RETURNING lease_until",
    )
    .bind(workspace)
    .bind(f64::from(LEASE_SECONDS))
    .bind(only_due)
    .fetch_optional(connection)
    .await
}

/// Ends the lease of a run that could not be recorded, and no later one, and makes the next read due
/// within [`UNRECORDED_RETRY_HOURS`]: the claim had moved it a whole interval ahead.
pub(crate) async fn release_unrecorded(
    connection: &mut PgConnection,
    workspace: &str,
    lease: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE slack_connections SET lease_until = NULL,
             next_due_at = LEAST(next_due_at, statement_timestamp() + make_interval(hours => $3))
         WHERE workspace_id = $1 AND lease_until = $2",
    )
    .bind(workspace)
    .bind(lease)
    .bind(UNRECORDED_RETRY_HOURS)
    .execute(connection)
    .await?;
    Ok(())
}

/// Ends the lease this claim took, and no later one.
pub async fn release(
    connection: &mut PgConnection,
    workspace: &str,
    lease: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE slack_connections SET lease_until = NULL
         WHERE workspace_id = $1 AND lease_until = $2",
    )
    .bind(workspace)
    .bind(lease)
    .execute(connection)
    .await?;
    Ok(())
}

/// One test's result in a run.
#[derive(Clone, Debug, serde::Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SlackTestResult)]
pub struct TestResult {
    pub rule_id: String,
    pub(crate) check_id: String,
    #[schema(value_type = String)]
    pub outcome: Outcome,
    pub(crate) description: String,
}

/// A recorded run as the screen shows it.
#[derive(Debug, Serialize, FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SlackRun)]
pub struct Run {
    pub(crate) trigger: String,
    pub(crate) finished_at: DateTime<Utc>,
    pub complete: bool,
    #[schema(value_type = Vec<TestResult>)]
    pub checks: Json<Vec<TestResult>>,
}

pub(crate) struct NewRun<'a> {
    pub(crate) team_id: &'a str,
    pub(crate) requested_by: Option<&'a str>,
    pub(crate) started_at: DateTime<Utc>,
    pub(crate) finished_at: DateTime<Utc>,
    pub(crate) complete: bool,
    pub(crate) checks: &'a [TestResult],
}

pub(crate) async fn record_run(
    connection: &mut PgConnection,
    workspace: &str,
    run: NewRun<'_>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO slack_runs
             (workspace_id, team_id, trigger, requested_by_member_id, started_at, finished_at,
              complete, checks)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(workspace)
    .bind(run.team_id)
    .bind(if run.requested_by.is_some() {
        "manual"
    } else {
        "scheduled"
    })
    .bind(run.requested_by)
    .bind(run.started_at)
    .bind(run.finished_at)
    .bind(run.complete)
    .bind(Json(run.checks))
    .execute(connection)
    .await?;
    Ok(())
}

pub(crate) async fn latest_run(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Run>, sqlx::Error> {
    sqlx::query_as::<_, Run>(
        "SELECT trigger, finished_at, complete, checks FROM slack_runs
         WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
}
