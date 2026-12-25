//! What the synthetic providers of these connectors share: accounts that each open to their own
//! tokens only.

use std::{
    collections::{BTreeSet, HashMap},
    sync::{Arc, Mutex},
};

use axum::{
    Json,
    extract::State,
    handler::Handler,
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use open_compliance_core::access;
use serde_json::Value;
use tokio::{net::TcpListener, sync::Notify};

use super::{Connector, EncryptionSecret, PgPool, TokenAccount, Url};

/// The accounts a synthetic provider has besides its usual one.
#[derive(Clone)]
pub struct OwnAccounts {
    /// What the provider starts its account IDs and its tokens with.
    account: &'static str,
    token: &'static str,
    inner: Arc<Mutex<Inner>>,
}

impl Default for OwnAccounts {
    fn default() -> Self {
        Self::named("account-", "")
    }
}

#[derive(Default)]
struct Inner {
    /// Each account by a token that opens it.
    accounts: HashMap<String, String>,
    used: BTreeSet<String>,
    held: HashMap<String, (Arc<Notify>, Arc<Notify>)>,
}

impl OwnAccounts {
    /// None yet, for a provider that starts its account IDs with `account` and its tokens with
    /// `token`.
    pub fn named(account: &'static str, token: &'static str) -> Self {
        Self {
            account,
            token,
            inner: Arc::default(),
        }
    }

    /// The ID of the account that a test calls `name`.
    pub fn id(&self, name: &str) -> String {
        format!("{}{name}", self.account)
    }

    /// A new token that opens the account a test calls `name` and no other.
    pub fn open(&self, name: &str) -> String {
        let token = format!("{}{}", self.token, access::random_token().unwrap());
        self.add(&token, &self.id(name));
        token
    }

    /// Adds `token`, which opens `account` and no other.
    pub fn add(&self, token: &str, account: &str) {
        let mut inner = self.inner.lock().unwrap();
        inner.accounts.insert(token.to_owned(), account.to_owned());
    }

    /// The tokens used since the last call.
    pub fn take_used(&self) -> BTreeSet<String> {
        std::mem::take(&mut self.inner.lock().unwrap().used)
    }

    /// Holds the next request to `account`. Returns `(entered, release)`: `entered` is notified
    /// once the request is there, and it is answered after `release.notify_one()`.
    pub fn hold(&self, account: &str) -> (Arc<Notify>, Arc<Notify>) {
        let gate = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let mut inner = self.inner.lock().unwrap();
        inner.held.insert(account.to_owned(), gate.clone());
        gate
    }

    /// The account the token of a request opens; none for the provider's usual token.
    pub async fn opened_by(&self, headers: &HeaderMap) -> Option<String> {
        let token = match headers.get(header::AUTHORIZATION) {
            Some(value) => value.to_str().ok()?.strip_prefix("Bearer ")?,
            None => headers.get("x-api-key")?.to_str().ok()?,
        };
        let (account, gate) = {
            let mut inner = self.inner.lock().unwrap();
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

/// What a synthetic provider answers a request that opens one account; none for a path it does not
/// serve that account.
pub type Answer = fn(account: &str, uri: &Uri, headers: &HeaderMap) -> Option<Value>;

/// Starts a synthetic provider that has `accounts` only and refuses every other token. Returns its
/// origin.
pub async fn serve(accounts: OwnAccounts, answer: Answer) -> Url {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let app = reply.with_state((accounts, answer));
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .await
            .unwrap();
    });
    origin
}

async fn reply(
    State((accounts, answer)): State<(OwnAccounts, Answer)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if method != Method::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let Some(account) = accounts.opened_by(&headers).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match answer(&account, &uri, &headers) {
        Some(body) => Json(body).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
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
