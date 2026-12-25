//! Bounded GET requests to the fixed Hetzner Cloud origin. Never follow redirects or response
//! links.
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    time::Duration,
};

use chrono::{DateTime, Utc};
use open_compliance_connectors::{http::retry_after_header, secret_file};
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use tokio::time::Instant;
use url::Url;

use super::{
    constants::{
        CERTIFICATES_PATH, FIREWALLS_PATH, LOAD_BALANCERS_PATH, MAX_PAGES, NAME_MAX, PER_PAGE,
        SERVERS_PATH, SORT, TOKEN_MAX,
    },
    rules::SourceError,
};

/// A Hetzner Cloud API token held in memory only for one run; never prints and is wiped on drop.
pub struct AuthToken(String);

impl fmt::Debug for AuthToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AuthToken(..)")
    }
}

impl Drop for AuthToken {
    fn drop(&mut self) {
        secret_file::wipe_string(&mut self.0);
    }
}

impl AuthToken {
    /// One line of printable characters. Hetzner documents no format, so nothing else is asked.
    pub fn parse(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        (!trimmed.is_empty()
            && trimmed.len() <= TOKEN_MAX
            && trimmed.bytes().all(|byte| byte.is_ascii_graphic()))
        .then(|| Self(format!("Bearer {trimmed}")))
    }

    fn secret(&self) -> &str {
        self.0.trim_start_matches("Bearer ")
    }

    pub(super) fn same(&self, other: &Self) -> bool {
        self.0 == other.0
    }

    fn header_value(&self) -> Result<header::HeaderValue, SourceError> {
        let mut value =
            header::HeaderValue::from_str(&self.0).map_err(|_| SourceError::Authentication)?;
        value.set_sensitive(true);
        Ok(value)
    }
}

pub struct Hetzner {
    client: Client,
    origin: Url,
    backoff_unit: Duration,
}

impl fmt::Debug for Hetzner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Hetzner")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

fn plain_text(value: &str) -> bool {
    !value.is_empty() && value.len() <= NAME_MAX && !value.contains(char::is_control)
}

/// Tells a field that is `null` from one Hetzner left out: `None` is the missing one.
fn stated<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<Option<T>>, D::Error> {
    Option::deserialize(deserializer).map(Some)
}

impl Hetzner {
    pub(super) fn new(origin: Url) -> Result<Self, SourceError> {
        let client = Client::builder()
            .https_only(origin.scheme() == "https")
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent(open_compliance_core::http_defaults::USER_AGENT)
            .build()
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            client,
            origin,
            backoff_unit: BACKOFF_UNIT,
        })
    }

    async fn fetch_page(
        &self,
        url: Url,
        token: &AuthToken,
        deadline: Instant,
    ) -> Result<Vec<u8>, SourceError> {
        use open_compliance_core::connector_response_limit::{BodyReadError, read_response_body};
        let mut rate_limited = false;
        let mut retries = 0u32;
        let ran_out = |rate_limited: bool| {
            if rate_limited {
                SourceError::RateLimited
            } else {
                SourceError::Unavailable
            }
        };
        loop {
            if Instant::now() >= deadline {
                return Err(ran_out(rate_limited));
            }
            let request = self
                .client
                .get(url.clone())
                .header(header::ACCEPT, "application/json")
                .header(header::AUTHORIZATION, token.header_value()?);
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(SourceError::Unavailable),
                Err(_) => return Err(ran_out(rate_limited)),
            };
            match response.status() {
                StatusCode::OK => {
                    return match read_response_body(response, Some(deadline), None).await {
                        Ok(bytes) => Ok(bytes),
                        Err(BodyReadError::TooLarge) => Err(SourceError::ResponseTooLarge),
                        Err(BodyReadError::TimedOut) => Err(ran_out(rate_limited)),
                        Err(BodyReadError::Transport) => Err(SourceError::Unavailable),
                    };
                }
                StatusCode::UNAUTHORIZED => return Err(SourceError::Authentication),
                StatusCode::FORBIDDEN => return Err(SourceError::PermissionDenied),
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(SourceError::RateLimited);
                    }
                    // `RateLimit-Reset` says when the whole hourly quota is back, but a single
                    // request is allowed again after a second, so the ordinary backoff is enough.
                    let wait = retry_after_header(response.headers(), Utc::now())
                        .filter(|wait| !wait.is_zero())
                        .unwrap_or_else(|| self.backoff_unit.saturating_mul(2u32.pow(retries)));
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Err(SourceError::RateLimited);
                    }
                    tokio::time::sleep(wait).await;
                    retries += 1;
                }
                _ => return Err(SourceError::Unavailable),
            }
        }
    }

    async fn read_page(
        &self,
        path: &str,
        page: u32,
        per_page: usize,
        token: &AuthToken,
        deadline: Instant,
    ) -> Result<Page, SourceError> {
        let mut url = self.origin.clone();
        url.set_path(path);
        url.query_pairs_mut()
            .append_pair("page", &page.to_string())
            .append_pair("per_page", &per_page.to_string())
            .append_pair("sort", SORT);
        let bytes = self.fetch_page(url, token, deadline).await?;
        let body = std::str::from_utf8(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        if body.contains(token.secret()) {
            return Err(SourceError::InvalidResponse);
        }
        serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)
    }

    /// Whether Hetzner accepts the token, with the smallest read there is.
    pub(super) async fn accepts(&self, token: &AuthToken, deadline: Instant) -> bool {
        self.read_page(SERVERS_PATH, 1, 1, token, deadline)
            .await
            .is_ok_and(|page| page.records.contains_key("servers"))
    }

    /// Reads one listing to its end. What was read before an error stays, with the error.
    async fn list<R: DeserializeOwned, T: Resource>(
        &self,
        path: &str,
        key: &str,
        token: &AuthToken,
        deadline: Instant,
        convert: impl Fn(R) -> Option<T>,
    ) -> Listing<T> {
        let mut items: Vec<T> = Vec::new();
        let mut seen = BTreeSet::new();
        let mut counted = None;
        let mut gap = false;
        let mut read = async || {
            for number in 1..=MAX_PAGES {
                let mut page = self
                    .read_page(path, number, PER_PAGE, token, deadline)
                    .await?;
                let Paging {
                    page: answered,
                    next_page,
                    total_entries,
                } = page.meta.pagination;
                let records = page
                    .records
                    .remove(key)
                    .ok_or(SourceError::InvalidResponse)?;
                let records: Vec<R> =
                    serde_json::from_value(records).map_err(|_| SourceError::InvalidResponse)?;
                if answered != number {
                    return Err(SourceError::PaginationGap);
                }
                for record in records {
                    let item = convert(record)
                        .filter(|item| plain_text(item.name()))
                        .ok_or(SourceError::InvalidResponse)?;
                    if !seen.insert(item.id()) {
                        return Err(SourceError::PaginationGap);
                    }
                    items.push(item);
                }
                // Hetzner counts the whole listing on every page. Another count than on the first page
                // means something was created or deleted between two pages, and a deletion moves the
                // records after it: one of them may be on neither page.
                // Without a count, nothing shows it. The pages after it are still read, so a failure
                // on them shows.
                gap |= *counted.get_or_insert(total_entries) != total_entries
                    || (next_page.is_some() && total_entries.is_none());
                match next_page {
                    Some(next) if next == number + 1 => {}
                    Some(_) => return Err(SourceError::PaginationGap),
                    // Another number of records than Hetzner counts: a record may be missing.
                    None if total_entries.is_some_and(|total| total != items.len()) => {
                        return Err(SourceError::PaginationGap);
                    }
                    None if gap => return Err(SourceError::PaginationGap),
                    None => return Ok(()),
                }
            }
            Err(SourceError::PaginationGap)
        };
        let error = read().await.err();
        Listing { items, error }
    }

    /// Reads everything the tests need from the project the token belongs to.
    pub(super) async fn project(
        &self,
        name: &str,
        token: &AuthToken,
        deadline: Instant,
    ) -> Project {
        let servers = self
            .list(
                SERVERS_PATH,
                "servers",
                token,
                deadline,
                RawServer::resource,
            )
            .await;
        // A refused token is refused for every listing: ask once.
        if servers.error == Some(SourceError::Authentication) {
            return Project::unread(name, SourceError::Authentication);
        }
        Project {
            name: name.to_owned(),
            servers,
            firewalls: self
                .list(
                    FIREWALLS_PATH,
                    "firewalls",
                    token,
                    deadline,
                    RawFirewall::resource,
                )
                .await,
            load_balancers: self
                .list(
                    LOAD_BALANCERS_PATH,
                    "load_balancers",
                    token,
                    deadline,
                    RawLoadBalancer::resource,
                )
                .await,
            certificates: self
                .list(
                    CERTIFICATES_PATH,
                    "certificates",
                    token,
                    deadline,
                    |certificate: Certificate| Some(certificate),
                )
                .await,
        }
    }
}

/// One page of a listing: its records stand under the listing's own name.
#[derive(Deserialize)]
struct Page {
    meta: Meta,
    #[serde(flatten)]
    records: BTreeMap<String, serde_json::Value>,
}

#[derive(Deserialize)]
struct Meta {
    pagination: Paging,
}

#[derive(Deserialize)]
struct Paging {
    page: u32,
    next_page: Option<u32>,
    total_entries: Option<usize>,
}

/// A record with the ID and name Hetzner gives it. IDs are unique across projects.
pub(super) trait Resource {
    fn id(&self) -> u64;
    fn name(&self) -> &str;
}

macro_rules! resource {
    ($($type:ident),*) => {$(
        impl Resource for $type {
            fn id(&self) -> u64 {
                self.id
            }
            fn name(&self) -> &str {
                &self.name
            }
        }
    )*};
}
resource!(Server, Firewall, LoadBalancer, Certificate);

/// One listing of one project: what was read, and why the read stopped early.
#[derive(Serialize, Deserialize)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
}

impl<T> Listing<T> {
    fn unread(error: SourceError) -> Self {
        Self {
            items: Vec::new(),
            error: Some(error),
        }
    }
}

/// What one run read of one Hetzner Cloud project.
#[derive(Serialize, Deserialize)]
pub struct Project {
    /// The name the administrator gave the project; the API does not name it.
    pub name: String,
    pub servers: Listing<Server>,
    pub firewalls: Listing<Firewall>,
    pub load_balancers: Listing<LoadBalancer>,
    pub certificates: Listing<Certificate>,
}

impl Project {
    pub(super) fn unread(name: &str, error: SourceError) -> Self {
        Self {
            name: name.to_owned(),
            servers: Listing::unread(error),
            firewalls: Listing::unread(error),
            load_balancers: Listing::unread(error),
            certificates: Listing::unread(error),
        }
    }

    /// The IDs of everything read, by kind: another project never holds the same one.
    pub(super) fn ids(&self) -> impl Iterator<Item = (&'static str, u64)> {
        fn of<T: Resource>(
            kind: &'static str,
            listing: &Listing<T>,
        ) -> impl Iterator<Item = (&'static str, u64)> {
            listing.items.iter().map(move |item| (kind, item.id()))
        }
        of("server", &self.servers)
            .chain(of("firewall", &self.firewalls))
            .chain(of("load-balancer", &self.load_balancers))
            .chain(of("certificate", &self.certificates))
    }

    /// Why the project was not read whole: the first error of its listings.
    pub fn error(&self) -> Option<SourceError> {
        self.servers
            .error
            .or(self.firewalls.error)
            .or(self.load_balancers.error)
            .or(self.certificates.error)
    }
}

#[derive(Deserialize)]
struct RawServer {
    id: u64,
    name: String,
    public_net: RawPublicNet,
    #[serde(default, deserialize_with = "stated")]
    backup_window: Option<Option<String>>,
    labels: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct RawPublicNet {
    #[serde(default, deserialize_with = "stated")]
    ipv4: Option<Option<serde::de::IgnoredAny>>,
    #[serde(default, deserialize_with = "stated")]
    ipv6: Option<Option<serde::de::IgnoredAny>>,
    floating_ips: Vec<serde::de::IgnoredAny>,
    #[serde(default)]
    firewalls: Option<Vec<AppliedFirewall>>,
}

impl RawServer {
    fn resource(self) -> Option<Server> {
        let net = self.public_net;
        Some(Server {
            id: self.id,
            name: self.name,
            addresses: PublicAddresses {
                ipv4: net.ipv4?.is_some(),
                ipv6: net.ipv6?.is_some(),
                floating: !net.floating_ips.is_empty(),
            },
            firewalls: net.firewalls,
            backups: self.backup_window.map(|window| window.is_some()),
            labels: self
                .labels
                .into_iter()
                .map(|(key, value)| {
                    if value.is_empty() {
                        key
                    } else {
                        format!("{key}={value}")
                    }
                })
                .collect(),
        })
    }
}

/// Which kinds of public address a server has. The addresses themselves are not kept.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicAddresses {
    pub ipv4: bool,
    pub ipv6: bool,
    /// A Floating IP. The server names only its ID, so its address family is not known.
    pub floating: bool,
}

impl PublicAddresses {
    pub(super) fn any(self) -> bool {
        self.ipv4 || self.ipv6 || self.floating
    }
}

/// One server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Server {
    pub id: u64,
    pub name: String,
    pub addresses: PublicAddresses,
    /// `None` when Hetzner did not state the server's firewalls.
    pub firewalls: Option<Vec<AppliedFirewall>>,
    /// `None` when Hetzner did not state the backup window.
    pub backups: Option<bool>,
    /// Its labels as `key` or `key=value`; a run keeps only those a test setting names.
    pub labels: Vec<String>,
}

/// A firewall on a server's public interface.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedFirewall {
    pub id: u64,
    /// `applied`, or `pending` while Hetzner still works on it.
    pub status: String,
}

#[derive(Deserialize)]
struct RawFirewall {
    id: u64,
    name: String,
    rules: Vec<RawRule>,
}

#[derive(Deserialize)]
struct RawRule {
    direction: String,
    protocol: String,
    #[serde(default)]
    port: Option<String>,
    source_ips: Vec<String>,
}

impl RawFirewall {
    fn resource(self) -> Option<Firewall> {
        Some(Firewall {
            id: self.id,
            name: self.name,
            inbound: self
                .rules
                .into_iter()
                .filter(|rule| rule.direction == "in")
                .map(|rule| InboundRule {
                    protocol: rule.protocol,
                    port: rule.port,
                    sources: rule.source_ips,
                })
                .collect(),
        })
    }
}

/// One firewall with its inbound rules. Whatever no rule allows is dropped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Firewall {
    pub id: u64,
    pub name: String,
    pub inbound: Vec<InboundRule>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundRule {
    pub protocol: String,
    /// One port (`22`) or a range (`1024-5000`).
    pub port: Option<String>,
    pub sources: Vec<String>,
}

#[derive(Deserialize)]
struct RawLoadBalancer {
    id: u64,
    name: String,
    public_net: RawInterface,
    services: Vec<Service>,
}

#[derive(Deserialize)]
struct RawInterface {
    enabled: bool,
}

impl RawLoadBalancer {
    fn resource(self) -> Option<LoadBalancer> {
        Some(LoadBalancer {
            id: self.id,
            name: self.name,
            public: self.public_net.enabled,
            services: self.services,
        })
    }
}

/// One load balancer and what it listens on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadBalancer {
    pub id: u64,
    pub name: String,
    pub public: bool,
    pub services: Vec<Service>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Service {
    /// `http`, `https` or `tcp`.
    pub protocol: String,
    pub listen_port: u16,
}

/// One TLS certificate. The certificate itself is not kept.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Certificate {
    pub id: u64,
    pub name: String,
    pub not_valid_after: Option<DateTime<Utc>>,
    /// Only for a certificate Hetzner issues and renews itself.
    #[serde(default)]
    pub status: Option<CertificateStatus>,
    pub used_by: Vec<UsedBy>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateStatus {
    /// `pending`, `completed` or `failed`.
    #[serde(default)]
    pub issuance: Option<String>,
    /// `scheduled`, `pending`, `failed` or `unavailable`.
    #[serde(default)]
    pub renewal: Option<String>,
}

/// What uses a certificate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsedBy {
    pub id: u64,
    #[serde(rename = "type")]
    pub kind: String,
}
