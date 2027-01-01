//! What the synthetic providers of these connectors share: accounts that each open to their own
//! tokens only.

use std::{
    collections::{BTreeSet, HashMap},
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
};

use axum::{
    Json,
    body::Bytes,
    extract::State,
    handler::Handler,
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use open_compliance_core::{access, test_support::generate_rsa_private_key_pem};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::Notify};
use url::form_urlencoded;

use super::{Connector, EncryptionSecret, PgPool, TokenAccount, Url};

/// The accounts a synthetic provider has besides its usual one.
#[derive(Clone)]
pub struct OwnAccounts {
    /// What the provider starts its account IDs with, and what it ends them with.
    account: (&'static str, &'static str),
    /// How long its account IDs are, for one that writes them in capital letters and digits.
    length: Option<usize>,
    /// Whether its account IDs are UUIDs.
    uuid: bool,
    /// What the provider starts its tokens with.
    token: &'static str,
    keys: Option<SigningKeys>,
    inner: Arc<Mutex<Inner>>,
}

/// How a provider tells private keys apart that it never sees: a token is a key, and a request holds
/// only what the key signed.
#[derive(Clone, Copy)]
pub struct SigningKeys {
    /// The name of a private key.
    pub name: fn(key: &str) -> Option<String>,
    /// The name of the key that signed a request.
    pub signer: fn(signed: &str) -> Option<String>,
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
    /// Each private key by its name.
    keys: HashMap<String, String>,
    used: BTreeSet<String>,
    held: HashMap<String, (Arc<Notify>, Arc<Notify>)>,
}

impl OwnAccounts {
    /// None yet, for a provider that starts its account IDs with `account` and its tokens with
    /// `token`.
    pub fn named(account: &'static str, token: &'static str) -> Self {
        Self {
            account: (account, ""),
            length: None,
            uuid: false,
            token,
            keys: None,
            inner: Arc::default(),
        }
    }

    /// None yet, for a provider that serves each account at a host name of its own that ends with
    /// `domain`.
    pub fn under(domain: &'static str, token: &'static str) -> Self {
        Self {
            account: ("", domain),
            length: None,
            uuid: false,
            token,
            keys: None,
            inner: Arc::default(),
        }
    }

    /// None yet, for a provider whose account IDs are `length` capital letters and digits.
    pub fn of_length(length: usize, token: &'static str) -> Self {
        Self {
            length: Some(length),
            ..Self::named("", token)
        }
    }

    /// None yet, for a provider whose account IDs are UUIDs.
    pub fn uuids(token: &'static str) -> Self {
        Self {
            uuid: true,
            ..Self::named("", token)
        }
    }

    /// The same accounts, each opened by the private keys that `keys` names.
    pub fn signing(self, keys: SigningKeys) -> Self {
        Self {
            keys: Some(keys),
            ..self
        }
    }

    /// The ID of the account that a test calls `name`.
    pub fn id(&self, name: &str) -> String {
        if let Some(length) = self.length {
            return format!("{:0<length$}", name.to_ascii_uppercase());
        }
        if self.uuid {
            let hex: String = name.bytes().map(|byte| format!("{byte:02x}")).collect();
            return format!("{hex}-0000-4000-8000-000000000000", hex = &hex[..8]);
        }
        let (start, end) = self.account;
        format!("{start}{name}{end}")
    }

    /// A new token that opens the account a test calls `name` and no other.
    pub fn open(&self, name: &str) -> String {
        let token = match self.keys {
            Some(_) => String::from_utf8(generate_rsa_private_key_pem()).unwrap(),
            None => format!("{}{}", self.token, access::random_token().unwrap()),
        };
        self.add(&token, &self.id(name));
        token
    }

    /// Adds `token`, which opens `account` and no other.
    pub fn add(&self, token: &str, account: &str) {
        let mut inner = self.inner.lock().unwrap();
        inner.accounts.insert(token.to_owned(), account.to_owned());
        if let Some(keys) = self.keys {
            let name = (keys.name)(token).unwrap();
            inner.keys.insert(name, token.to_owned());
        }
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

    /// The access token for a client ID and secret that belong together, from the header or from
    /// `form`. It is the secret itself, so [`Self::take_used`] shows the secret a run was made with.
    fn access_token(&self, headers: &HeaderMap, form: &[u8]) -> Option<String> {
        let sent: HashMap<_, _> = form_urlencoded::parse(form).into_owned().collect();
        let field = |key: &str| sent.get(key).cloned();
        let (client, secret) = match basic(headers) {
            Some(pair) => pair,
            None => (field("client_id")?, field("client_secret")?),
        };
        let own = self.id(client.strip_prefix(CLIENT)?);
        let opens = self.inner.lock().unwrap().accounts.get(&secret) == Some(&own);
        (opens && field("grant_type")? == "client_credentials").then_some(secret)
    }

    /// The account the token of a request opens; none for the provider's usual token.
    pub async fn opened_by(&self, headers: &HeaderMap) -> Option<String> {
        let token = match (basic(headers), headers.get(header::AUTHORIZATION)) {
            // BambooHR takes its key as the user name, with a fixed password.
            (Some((key, password)), _) if password == "x" => key,
            (Some((_, token)), _) => token,
            (None, Some(value)) => value.to_str().ok()?.strip_prefix("Bearer ")?.to_owned(),
            (None, None) if headers.contains_key("dd-api-key") => pair_of_datadog(headers)?,
            (None, None) => headers.get("x-api-key")?.to_str().ok()?.to_owned(),
        };
        let (account, gate) = {
            let mut inner = self.inner.lock().unwrap();
            let token = match self.keys {
                Some(keys) => inner.keys.get(&(keys.signer)(&token)?)?.clone(),
                None => token,
            };
            let account = inner.accounts.get(&token)?.clone();
            inner.used.insert(token);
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

/// The client ID that goes with the secrets of the account a test calls `name`, at a provider that
/// gives an access token for both.
pub fn client_id(name: &str) -> String {
    format!("{CLIENT}{name}")
}

const CLIENT: &str = "client-";

/// The second secret that goes with `token`, at a provider that takes a pair.
pub fn paired_with(token: &str) -> String {
    format!("{PAIRED}{token}")
}

const PAIRED: &str = "paired-";

/// The application key of a request to Datadog, if its API key belongs to the same pair. Datadog
/// checks an API key by itself too, without the other.
fn pair_of_datadog(headers: &HeaderMap) -> Option<String> {
    let key = |name| headers.get(name)?.to_str().ok();
    let token = key("dd-api-key")?.strip_prefix(PAIRED)?;
    key("dd-application-key")
        .is_none_or(|application| application == token)
        .then(|| token.to_owned())
}

fn basic(headers: &HeaderMap) -> Option<(String, String)> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let pair = STANDARD.decode(value.strip_prefix("Basic ")?).ok()?;
    let pair = String::from_utf8(pair).ok()?;
    let (user, token) = pair.split_once(':')?;
    Some((user.to_owned(), token.to_owned()))
}

/// The user a request names together with its token.
pub fn basic_user(headers: &HeaderMap) -> Option<String> {
    basic(headers).map(|(user, _)| user)
}

/// Whether a request was sent to `host`, at whatever port.
pub fn asks_host(headers: &HeaderMap, host: &str) -> bool {
    let asked = headers
        .get(header::HOST)
        .and_then(|asked| asked.to_str().ok());
    asked.and_then(|asked| asked.split(':').next()) == Some(host)
}

/// Finds every host name on this machine, so that one synthetic provider can stand for the host
/// names of all its accounts.
pub struct LocalNames;

impl Resolve for LocalNames {
    fn resolve(&self, _: Name) -> Resolving {
        // The client puts the port of the URL in place of this one.
        let here = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let found: Addrs = Box::new(std::iter::once(here));
        Box::pin(std::future::ready(Ok(found)))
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
    body: Bytes,
) -> Response {
    let post = method == Method::POST;
    let grants = [
        "/oauth/token",
        "/oauth/tokens",
        "/oauth2/token",
        "/auth/token",
    ];
    if post && grants.iter().any(|path| uri.path().ends_with(path)) {
        return match accounts.access_token(&headers, &body) {
            Some(token) => {
                let asked = form_urlencoded::parse(&body).find(|(key, _)| key == "scope");
                let scope = asked.map(|(_, scope)| scope);
                let grant = json!({"access_token": token, "token_type": "bearer", "scope": scope});
                Json(grant).into_response()
            }
            None => StatusCode::UNAUTHORIZED.into_response(),
        };
    }
    // A search reads, though its question is in the body.
    if method != Method::GET && !(post && uri.path().ends_with("/search")) {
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
