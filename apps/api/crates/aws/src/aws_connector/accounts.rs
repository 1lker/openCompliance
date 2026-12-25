//! The AWS accounts one workspace reads: the connection's own account, from the AWS settings, and
//! any added beside it. An added account has only its own read-only role: the connection's source
//! identity assumes it, so adding one stores no credential.

use std::{collections::HashMap, fmt};

use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgConnection, PgPool};

use super::{Config, Role};
use crate::{access, asset_inventory, connector_contract::Provider};

/// The most accounts a workspace adds beside the connection's own. One run reads every account at
/// the same time within one lease, so the number stays small.
pub(crate) const ADDED_ACCOUNTS_MAX: usize = 20;
/// The longest name an added account keeps (`aws_accounts.name`).
pub(crate) const NAME_MAX: usize = 80;

/// How evidence names an account: its ID, and the name an administrator gave an added one.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Label<'a> {
    pub(crate) id: &'a str,
    pub(crate) name: Option<&'a str>,
}

impl<'a> From<&'a str> for Label<'a> {
    fn from(id: &'a str) -> Self {
        Self { id, name: None }
    }
}

impl<'a> From<&'a String> for Label<'a> {
    fn from(id: &'a String) -> Self {
        Self::from(id.as_str())
    }
}

impl fmt::Display for Label<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name {
            None => write!(formatter, "AWS account {}", self.id),
            Some(name) => write!(formatter, "{name} (AWS account {})", self.id),
        }
    }
}

/// An account connected beside the connection's own.
#[derive(FromRow)]
pub(crate) struct Added {
    pub(crate) account_id: String,
    pub(crate) name: String,
    role_arn: String,
    pub(crate) external_id: String,
    regions: Option<Vec<String>>,
    pub(crate) added_at: DateTime<Utc>,
}

impl Config {
    /// The settings that read `added`: this connection's source identity and password standard with
    /// the account's own role and Regions.
    pub(crate) fn for_added(&self, added: &Added) -> Self {
        self.for_role(
            &added.account_id,
            Some(&added.name),
            &added.role_arn,
            &added.external_id,
            added.regions.clone(),
        )
    }

    pub(crate) fn for_role(
        &self,
        account_id: &str,
        name: Option<&str>,
        role_arn: &str,
        external_id: &str,
        regions: Option<Vec<String>>,
    ) -> Self {
        Self {
            account_id: account_id.to_owned(),
            account_name: name.map(str::to_owned),
            role: Some(Role {
                arn: role_arn.to_owned(),
                external_id: external_id.to_owned(),
            }),
            regions,
            sign_in_region: self
                .regions
                .as_ref()
                .and_then(|regions| regions.first().cloned())
                .or_else(|| self.sign_in_region.clone()),
            ..self.clone()
        }
    }

    pub(crate) fn label(&self) -> Label<'_> {
        Label {
            id: &self.account_id,
            name: self.account_name.as_deref(),
        }
    }
}

/// How evidence names an account: `Name (AWS account 111122223333)`, or without a name
/// `AWS account 111122223333`.
pub fn target_name(account_id: &str, name: Option<&str>) -> String {
    Label {
        id: account_id,
        name,
    }
    .to_string()
}

/// How evidence names each account ever added to the workspace, by ID.
pub async fn target_names(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<HashMap<String, String>, sqlx::Error> {
    let accounts: Vec<(String, String)> =
        sqlx::query_as("SELECT account_id, name FROM aws_accounts WHERE workspace_id = $1")
            .bind(workspace)
            .fetch_all(connection)
            .await?;
    Ok(accounts
        .into_iter()
        .map(|(account_id, name)| {
            let target_name = target_name(&account_id, Some(&name));
            (account_id, target_name)
        })
        .collect())
}

/// The accounts connected beside the connection's own, in the order they were added. A row for
/// the connection's own account, left from before the AWS settings named it, does not count.
pub(crate) async fn added(
    connection: &mut PgConnection,
    config: &Config,
) -> Result<Vec<Added>, sqlx::Error> {
    sqlx::query_as(
        "SELECT account_id, name, role_arn, external_id, regions, added_at FROM aws_accounts
         WHERE workspace_id = $1 AND account_id <> $2 AND removed_at IS NULL
         ORDER BY added_at, account_id",
    )
    .bind(&config.workspace)
    .bind(&config.account_id)
    .fetch_all(connection)
    .await
}

/// Stops reading one account added beside the connection's own, on every screen: its last results
/// stop counting, its resources read as not seen, and an open task on it can be closed without
/// proof. What it recorded stays. False when no such account is connected.
pub(crate) async fn stop_reading(
    connection: &mut PgConnection,
    workspace: &str,
    member_id: &str,
    account_id: &str,
) -> Result<bool, sqlx::Error> {
    let removed = sqlx::query(
        "UPDATE aws_accounts SET removed_at = statement_timestamp(), removed_by_member_id = $3,
             external_id = NULL
         WHERE workspace_id = $1 AND account_id = $2 AND removed_at IS NULL",
    )
    .bind(workspace)
    .bind(account_id)
    .bind(member_id)
    .execute(&mut *connection)
    .await?
    .rows_affected()
        > 0;
    if !removed {
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO removed_connector_check_records (workspace_id, check_id, provider, removed_at)
         SELECT DISTINCT task.workspace_id, task.failure_check_id, 'aws', statement_timestamp()
         FROM remediation_tasks task
         JOIN connector_check_records record
           ON (record.workspace_id, record.check_id) = (task.workspace_id, task.failure_check_id)
         WHERE task.workspace_id = $1 AND task.source_kind = 'connector_check'
           AND record.provider = 'aws' AND record.target_id = $2
         ON CONFLICT (workspace_id, check_id) DO UPDATE
         SET removed_at = EXCLUDED.removed_at, left_out = false
         WHERE removed_connector_check_records.left_out",
    )
    .bind(workspace)
    .bind(account_id)
    .execute(&mut *connection)
    .await?;
    sqlx::query(
        "DELETE FROM live_connector_heads
         WHERE workspace_id = $1 AND provider = 'aws' AND target_id = $2",
    )
    .bind(workspace)
    .bind(account_id)
    .execute(&mut *connection)
    .await?;
    asset_inventory::stop_reading_account(connection, workspace, Provider::Aws, account_id).await?;
    access::event(
        connection,
        workspace,
        member_id,
        "aws_account_removed",
        None,
    )
    .await?;
    Ok(true)
}

/// Stops reading every added account, because AWS itself was removed from the workspace. Without
/// this they would be read again, unasked, the day someone sets AWS up once more.
pub async fn stop_reading_all(
    connection: &mut PgConnection,
    workspace: &str,
    member_id: &str,
) -> Result<(), sqlx::Error> {
    // The schedule row first, as a run does while it stores.
    sqlx::query("SELECT 1 FROM aws_check_schedules WHERE workspace_id = $1 FOR UPDATE")
        .bind(workspace)
        .execute(&mut *connection)
        .await?;
    let connected: Vec<String> = sqlx::query_scalar(
        "SELECT account_id FROM aws_accounts
         WHERE workspace_id = $1 AND removed_at IS NULL ORDER BY account_id",
    )
    .bind(workspace)
    .fetch_all(&mut *connection)
    .await?;
    for account_id in connected {
        stop_reading(connection, workspace, member_id, &account_id).await?;
    }
    Ok(())
}

/// Ends the removal of an account the workspace reads again: a task on one of its results needs
/// proof to close once more.
pub(crate) async fn forget_removal(
    connection: &mut PgConnection,
    workspace: &str,
    account_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM removed_connector_check_records marker
         USING connector_check_records record
         WHERE marker.workspace_id = $1 AND marker.provider = 'aws' AND marker.record IS NULL
           AND (record.workspace_id, record.check_id) = (marker.workspace_id, marker.check_id)
           AND record.target_id = $2",
    )
    .bind(workspace)
    .bind(account_id)
    .execute(connection)
    .await?;
    Ok(())
}

/// An account a workspace reads, as other screens list it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Connected {
    pub account_id: String,
    /// How evidence names the account.
    pub target_name: String,
    /// Null for the connection's own account.
    pub added_at: Option<DateTime<Utc>>,
}

/// Every account the workspace reads, the connection's own first.
pub async fn connected(
    connection: &mut PgConnection,
    config: &Config,
) -> Result<Vec<Connected>, sqlx::Error> {
    let mut accounts = vec![Connected {
        account_id: config.account_id.clone(),
        target_name: config.label().to_string(),
        added_at: None,
    }];
    accounts.extend(
        added(connection, config)
            .await?
            .into_iter()
            .map(|account| Connected {
                target_name: config.for_added(&account).label().to_string(),
                account_id: account.account_id,
                added_at: Some(account.added_at),
            }),
    );
    Ok(accounts)
}

/// The settings of every account the workspace reads with when it was added, the connection's own
/// first.
pub(crate) async fn configs(
    connection: &mut PgConnection,
    config: &Config,
) -> Result<Vec<(Config, Option<DateTime<Utc>>)>, sqlx::Error> {
    let mut configs = vec![(config.clone(), None)];
    configs.extend(
        added(connection, config)
            .await?
            .iter()
            .map(|account| (config.for_added(account), Some(account.added_at))),
    );
    Ok(configs)
}

/// [`configs`] on a connection of its own.
pub(crate) async fn configs_from(
    pool: &PgPool,
    config: &Config,
) -> Result<Vec<Config>, sqlx::Error> {
    let mut connection = pool.acquire().await?;
    Ok(configs(&mut connection, config)
        .await?
        .into_iter()
        .map(|(config, _)| config)
        .collect())
}
