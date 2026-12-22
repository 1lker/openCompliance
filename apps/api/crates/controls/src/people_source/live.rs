//! Reads the chosen directory. No credential and no provider response leaves this module.

use std::sync::Arc;

use axum::{extract::FromRequestParts, http::request::Parts};
use chrono::{Duration, NaiveDate, Utc};
use sqlx::PgConnection;

use super::store::{AccountState, DirectoryAccount, ReadFailure};
use crate::{
    AppState, access::WORKSPACE, connector_contract::Provider, entra, google_routes, okta_connector,
};
use open_compliance_connectors::connector_inventory::{ConnectedFence, connected_fence};

/// The identity providers this server is set up to read.
#[derive(Clone, Default)]
pub struct Directories {
    pub google: Option<Arc<google_routes::Config>>,
    pub okta: Option<Arc<okta_connector::Config>>,
    pub entra: Option<Arc<entra::Config>>,
}

impl FromRequestParts<AppState> for Directories {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self {
            google: parts.extensions.get().cloned(),
            okta: parts.extensions.get().cloned(),
            entra: parts.extensions.get().cloned(),
        })
    }
}

impl Directories {
    fn google(&self, workspace: &str) -> Option<&google_routes::Config> {
        self.google
            .as_deref()
            .filter(|config| config.workspace() == workspace)
    }

    fn okta(&self, workspace: &str) -> Option<&okta_connector::Config> {
        self.okta
            .as_deref()
            .filter(|config| config.workspace() == workspace)
    }

    fn entra(&self, workspace: &str) -> Option<&entra::Config> {
        self.entra
            .as_deref()
            .filter(|config| config.workspace == workspace)
    }

    fn configured(&self, workspace: &str, provider: Provider) -> bool {
        match provider {
            Provider::GoogleWorkspace => self.google(workspace).is_some(),
            Provider::Okta => self.okta(workspace).is_some(),
            Provider::Entra => self.entra(workspace).is_some(),
            _ => false,
        }
    }

    /// Whether `provider` reads as connected in the approval example, which holds no credentials
    /// and shows synthetic accounts.
    fn example(&self, state: &AppState, workspace: &str, provider: Provider) -> bool {
        state.access.approval_example
            && workspace == WORKSPACE
            && !self.configured(workspace, provider)
    }

    /// Whether `provider` is connected to `workspace`, so it can be read.
    pub(super) async fn connected(
        &self,
        connection: &mut PgConnection,
        state: &AppState,
        workspace: &str,
        provider: Provider,
    ) -> Result<bool, sqlx::Error> {
        if connected_fence(&mut *connection, workspace, provider).await?
            == ConnectedFence::Disconnected
        {
            return Ok(false);
        }
        if self.example(state, workspace, provider) {
            return Ok(true);
        }
        if provider == Provider::GoogleWorkspace && self.google(workspace).is_some() {
            return sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM google_workspace_grants WHERE workspace_id = $1)",
            )
            .bind(workspace)
            .fetch_one(connection)
            .await;
        }
        Ok(self.configured(workspace, provider))
    }

    /// Every account of the workspace's directory at `provider`.
    pub(super) async fn read(
        &self,
        state: &AppState,
        workspace: &str,
        provider: Provider,
    ) -> Result<Vec<DirectoryAccount>, ReadFailure> {
        if self.example(state, workspace, provider) {
            return Ok(example_accounts(provider, Utc::now().date_naive()));
        }
        let missing = ReadFailure::NotConnected;
        match provider {
            Provider::GoogleWorkspace => {
                let config = self.google(workspace).ok_or(missing)?;
                google_routes::directory_people(config, &state.pool).await
            }
            Provider::Okta => {
                okta_connector::directory_people(self.okta(workspace).ok_or(missing)?).await
            }
            Provider::Entra => {
                let config = self.entra(workspace).ok_or(missing)?;
                let client = entra::schedule::client().map_err(|_| ReadFailure::Unavailable)?;
                entra::directory_people(&client, config).await
            }
            _ => Err(missing),
        }
    }
}

/// The approval example's directory: synthetic people, two accounts nobody has confirmed as
/// leavers, two addresses that are no person and a guest.
fn example_accounts(provider: Provider, today: NaiveDate) -> Vec<DirectoryAccount> {
    use AccountState::{Active, Suspended};
    // ID, name, department, title, state, how many days ago the account took that state.
    const ACCOUNTS: [(&str, &str, &str, &str, AccountState, i64); 10] = [
        (
            "alex",
            "Alex Example",
            "Security",
            "Security lead",
            Active,
            0,
        ),
        ("sam", "Sam Example", "Engineering", "Engineer", Active, 0),
        ("ren", "Ren Example", "Engineering", "Engineer", Active, 0),
        (
            "noa.bright",
            "Noa Bright",
            "Finance",
            "Accountant",
            Active,
            0,
        ),
        (
            "ola.reed",
            "Ola Reed",
            "Sales",
            "Account manager",
            Active,
            0,
        ),
        (
            "kim.vale",
            "Kim Vale",
            "Support",
            "Support engineer",
            Suspended,
            12,
        ),
        (
            "lou.marsh",
            "Lou Marsh",
            "Marketing",
            "Designer",
            Suspended,
            41,
        ),
        ("support", "Support", "", "", Active, 0),
        ("svc-backup", "Backup service", "", "", Active, 0),
        ("jo.guest", "Jo Partner", "", "", Active, 0),
    ];
    let suspended = match provider {
        Provider::Okta => "DEPROVISIONED",
        Provider::Entra => "DISABLED",
        _ => "SUSPENDED",
    };
    let filled = |value: &str| (!value.is_empty()).then(|| value.to_owned());
    ACCOUNTS
        .into_iter()
        .map(
            |(id, name, department, title, state, days)| DirectoryAccount {
                id: format!("example-{id}"),
                email: Some(format!("{id}@example.com")),
                display_name: Some(name.to_owned()),
                department: filled(department),
                title: filled(title),
                state,
                source_status: if state == Suspended {
                    suspended
                } else {
                    "ACTIVE"
                }
                .to_owned(),
                guest: id == "jo.guest",
                start_date: None,
                created_on: None,
                state_since: (state == Suspended).then(|| today - Duration::days(days)),
            },
        )
        .collect()
}
