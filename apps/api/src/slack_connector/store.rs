//! Slack connection, install state and run records.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, types::Json};
use utoipa::ToSchema;

use crate::{
    connector_contract::Outcome,
    github_schedule_store::LEASE_SECONDS,
    people::{PersonRef, person_sql},
};

/// A stored connection. The sealed token never leaves the server.
#[derive(FromRow)]
pub(crate) struct Stored {
    pub(crate) team_id: String,
    pub(crate) team_name: String,
    pub(crate) plan: String,
    pub(crate) sealed_token: Vec<u8>,
    pub(crate) granted_scopes: Vec<String>,
    pub(crate) interval_hours: i32,
    pub(crate) max_owners_and_admins: Option<i32>,
    pub(crate) enterprise_install: bool,
    pub(crate) sso_enforces_mfa: bool,
    pub(crate) next_due_at: DateTime<Utc>,
    pub(crate) connected_at: DateTime<Utc>,
    pub(crate) connected_by: Json<PersonRef>,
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
        "SELECT team_id, team_name, plan, sealed_token, granted_scopes, interval_hours,
                max_owners_and_admins, enterprise_install, sso_enforces_mfa, next_due_at,
                connected_at,
                {} AS connected_by
         FROM slack_connections c WHERE workspace_id = $1 {}",
        person_sql!("c.workspace_id", "c.connected_by_member_id"),
        if lock { "FOR UPDATE" } else { "" }
    );
    sqlx::query_as::<_, Stored>(&query)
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
              max_owners_and_admins, enterprise_install, sso_enforces_mfa, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, statement_timestamp() + interval '10 minutes')
         ON CONFLICT (session_digest) DO UPDATE SET
             workspace_id = EXCLUDED.workspace_id, member_id = EXCLUDED.member_id,
             state_digest = EXCLUDED.state_digest, interval_hours = EXCLUDED.interval_hours,
             max_owners_and_admins = EXCLUDED.max_owners_and_admins,
             enterprise_install = EXCLUDED.enterprise_install,
             sso_enforces_mfa = EXCLUDED.sso_enforces_mfa,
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
    let row = sqlx::query_as::<_, (i32, Option<i32>, bool, bool, bool)>(
        "DELETE FROM slack_install_states
         WHERE session_digest = $1 AND workspace_id = $2 AND member_id = $3
         RETURNING interval_hours, max_owners_and_admins, enterprise_install, sso_enforces_mfa,
                   state_digest = $4 AND expires_at > statement_timestamp()",
    )
    .bind(session)
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(state_digest)
    .fetch_optional(connection)
    .await?;
    Ok(row.and_then(
        |(interval_hours, max_owners_and_admins, enterprise_install, sso_enforces_mfa, valid)| {
            valid.then_some(Choice {
                interval_hours,
                max_owners_and_admins,
                enterprise_install,
                sso_enforces_mfa,
            })
        },
    ))
}

/// What a connect stores.
pub(crate) struct NewConnection<'a> {
    pub(crate) team_id: &'a str,
    pub(crate) team_name: &'a str,
    pub(crate) plan: &'a str,
    pub(crate) sealed_token: &'a [u8],
    pub(crate) granted_scopes: &'a [String],
    pub(crate) choice: Choice,
}

/// Stores the connection; the first scheduled run is due at once.
pub(crate) async fn connect(
    connection: &mut PgConnection,
    member: &crate::access::Member,
    new: NewConnection<'_>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO slack_connections
             (workspace_id, team_id, team_name, plan, sealed_token, granted_scopes, interval_hours,
              max_owners_and_admins, enterprise_install, sso_enforces_mfa, next_due_at,
              connected_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, statement_timestamp(), $11)
         ON CONFLICT (workspace_id) DO UPDATE SET
             team_id = EXCLUDED.team_id, team_name = EXCLUDED.team_name, plan = EXCLUDED.plan,
             sealed_token = EXCLUDED.sealed_token, granted_scopes = EXCLUDED.granted_scopes,
             interval_hours = EXCLUDED.interval_hours,
             max_owners_and_admins = EXCLUDED.max_owners_and_admins,
             enterprise_install = EXCLUDED.enterprise_install,
             sso_enforces_mfa = EXCLUDED.sso_enforces_mfa,
             next_due_at = EXCLUDED.next_due_at, lease_until = NULL,
             connected_by_member_id = EXCLUDED.connected_by_member_id,
             connected_at = statement_timestamp()",
    )
    .bind(&member.workspace_id)
    .bind(new.team_id)
    .bind(new.team_name)
    .bind(new.plan)
    .bind(new.sealed_token)
    .bind(new.granted_scopes)
    .bind(new.choice.interval_hours)
    .bind(new.choice.max_owners_and_admins)
    .bind(new.choice.enterprise_install)
    .bind(new.choice.sso_enforces_mfa)
    .bind(&member.member_id)
    .execute(connection)
    .await?;
    Ok(())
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
             sso_enforces_mfa = $4,
             next_due_at = LEAST(next_due_at, statement_timestamp() + make_interval(hours => $2))
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .bind(choice.interval_hours)
    .bind(choice.max_owners_and_admins)
    .bind(choice.sso_enforces_mfa)
    .execute(connection)
    .await?;
    Ok(updated.rows_affected() == 1)
}

pub(crate) async fn refresh_identity(
    connection: &mut PgConnection,
    workspace: &str,
    team_name: &str,
    plan: &str,
    granted_scopes: &[String],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE slack_connections SET team_name = $2, plan = $3, granted_scopes = $4
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .bind(team_name)
    .bind(plan)
    .bind(granted_scopes)
    .execute(connection)
    .await?;
    Ok(())
}

pub(crate) async fn disconnect(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM slack_connections WHERE workspace_id = $1")
        .bind(workspace)
        .execute(connection)
        .await?;
    Ok(())
}

/// Claims the workspace's run when it is due and no other server holds it, and moves the next
/// run one interval on, so a run that cannot finish never stops the schedule.
pub(crate) async fn claim_due(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<bool, sqlx::Error> {
    let claimed = sqlx::query(
        "UPDATE slack_connections
         SET lease_until = statement_timestamp() + make_interval(secs => $2),
             next_due_at = statement_timestamp() + make_interval(hours => interval_hours)
         WHERE workspace_id = $1 AND next_due_at <= statement_timestamp()
           AND (lease_until IS NULL OR lease_until <= statement_timestamp())",
    )
    .bind(workspace)
    .bind(f64::from(LEASE_SECONDS))
    .execute(connection)
    .await?;
    Ok(claimed.rows_affected() == 1)
}

pub(crate) async fn release(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE slack_connections SET lease_until = NULL WHERE workspace_id = $1")
        .bind(workspace)
        .execute(connection)
        .await?;
    Ok(())
}

/// One test's result in a run.
#[derive(Clone, Debug, serde::Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SlackTestResult)]
pub(crate) struct TestResult {
    pub(crate) rule_id: String,
    pub(crate) check_id: String,
    #[schema(value_type = String)]
    pub(crate) outcome: Outcome,
    pub(crate) description: String,
}

/// A recorded run as the screen shows it.
#[derive(Debug, Serialize, FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SlackRun)]
pub(crate) struct Run {
    pub(crate) trigger: String,
    pub(crate) finished_at: DateTime<Utc>,
    pub(crate) complete: bool,
    #[schema(value_type = Vec<TestResult>)]
    pub(crate) checks: Json<Vec<TestResult>>,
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
