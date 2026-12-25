//! What the synthetic providers of these connectors share: accounts that each open to their own
//! tokens only.

use std::{
    collections::{BTreeSet, HashMap},
    sync::{Arc, Mutex},
};

use axum::http::{HeaderMap, header};
use tokio::sync::Notify;

use super::{Connector, EncryptionSecret, PgPool, TokenAccount, Url};

/// The accounts a synthetic provider has besides its usual one.
#[derive(Clone, Default)]
pub struct OwnAccounts(Arc<Mutex<Inner>>);

#[derive(Default)]
struct Inner {
    /// Each account by a token that opens it.
    accounts: HashMap<String, String>,
    used: BTreeSet<String>,
    held: HashMap<String, (Arc<Notify>, Arc<Notify>)>,
}

impl OwnAccounts {
    /// Adds `token`, which opens `account` and no other.
    pub fn add(&self, token: &str, account: &str) {
        let mut inner = self.0.lock().unwrap();
        inner.accounts.insert(token.to_owned(), account.to_owned());
    }

    /// The tokens used since the last call.
    pub fn take_used(&self) -> BTreeSet<String> {
        std::mem::take(&mut self.0.lock().unwrap().used)
    }

    /// Holds the next request to `account`. Returns `(entered, release)`: `entered` is notified
    /// once the request is there, and it is answered after `release.notify_one()`.
    pub fn hold(&self, account: &str) -> (Arc<Notify>, Arc<Notify>) {
        let gate = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let mut inner = self.0.lock().unwrap();
        inner.held.insert(account.to_owned(), gate.clone());
        gate
    }

    /// The account the bearer token of a request opens; none for the provider's usual token.
    pub async fn opened_by(&self, headers: &HeaderMap) -> Option<String> {
        let token = headers
            .get(header::AUTHORIZATION)?
            .to_str()
            .ok()?
            .strip_prefix("Bearer ")?;
        let (account, gate) = {
            let mut inner = self.0.lock().unwrap();
            let account = inner.accounts.get(token)?.clone();
            inner.used.insert(token.to_owned());
            let gate = inner.held.remove(&account);
            (account, gate)
        };
        if let Some((entered, release)) = gate {
            entered.notify_one();
            release.notified().await;
        }
        Some(account)
    }
}

impl<A: TokenAccount> Connector<A> {
    /// [`Self::for_each_workspace`] reading the provider from `origin`.
    pub fn fixture_for_each_workspace(
        origin: Url,
        secret: &EncryptionSecret,
        pool: PgPool,
    ) -> Arc<Self> {
        Self::each_workspace(secret, pool, A::client(origin).unwrap())
    }
}

/// Runs the schedule that is due, as the server's scheduler does. Returns whether it may have left
/// another one due.
pub async fn run_due_once<A: TokenAccount>(
    pool: &PgPool,
    connector: &Connector<A>,
) -> Result<bool, sqlx::Error> {
    super::run_due(pool, connector).await
}
