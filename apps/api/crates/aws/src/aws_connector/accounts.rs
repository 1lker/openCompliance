//! The AWS accounts one workspace reads: the connection's own account, from the AWS settings, and
//! any added beside it. An added account has only its own read-only role: the connection's source
//! identity assumes it, so adding one stores no credential.

use std::{collections::HashMap, fmt};

use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgConnection, PgPool};

use super::{Config, Role};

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
    external_id: String,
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
