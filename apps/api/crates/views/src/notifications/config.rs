use std::{
    io,
    sync::{Arc, PoisonError, RwLock},
    time::Duration,
};

use url::Url;

use crate::{
    config::{DueSoonWindow, Lookup, invalid, secret_file, setting},
    my_work,
};

const SMTP_HOST: &str = "OPEN_COMPLIANCE_SMTP_HOST";
const SMTP_PORT: &str = "OPEN_COMPLIANCE_SMTP_PORT";
const SMTP_SECURITY: &str = "OPEN_COMPLIANCE_SMTP_SECURITY";
const SMTP_FROM: &str = "OPEN_COMPLIANCE_SMTP_FROM";
const SMTP_USERNAME: &str = "OPEN_COMPLIANCE_SMTP_USERNAME";
const SMTP_PASSWORD_FILE: &str = "OPEN_COMPLIANCE_SMTP_PASSWORD_FILE";
const WEBHOOK_URL: &str = "OPEN_COMPLIANCE_WEBHOOK_URL";
const WEBHOOK_SECRET_FILE: &str = "OPEN_COMPLIANCE_WEBHOOK_SECRET_FILE";
const DIGEST_HOUR: &str = "OPEN_COMPLIANCE_NOTIFY_DIGEST_HOUR_UTC";
const MAX_ATTEMPTS: &str = "OPEN_COMPLIANCE_NOTIFY_MAX_ATTEMPTS";
const RETRY_SECONDS: &str = "OPEN_COMPLIANCE_NOTIFY_RETRY_SECONDS";

/// UTC hour from which the day's digest is prepared, when unset.
pub const DEFAULT_DIGEST_HOUR_UTC: u8 = 7;
/// ISO weekday (1 = Monday .. 7 = Sunday) for weekly digests, when unset.
pub const DEFAULT_WEEKLY_DIGEST_DAY: u8 = 1;
/// Attempts per message before it is recorded as failed, when unset.
pub const DEFAULT_MAX_ATTEMPTS: u16 = 3;
/// Seconds before the first retry, when unset. Each later retry waits that long times the attempt.
pub const DEFAULT_RETRY_SECONDS: u32 = 300;
/// Webhook secrets shorter than this are refused: RFC 2104 advises an HMAC key no shorter than
/// the hash output, which is 32 bytes for SHA-256.
const MIN_SECRET_BYTES: usize = 32;

/// How the server reaches the SMTP relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmtpSecurity {
    /// TLS from the first byte.
    Tls,
    /// Plain connection upgraded with STARTTLS; refused when the server does not offer it.
    StartTls,
    /// No encryption. Only without credentials, for a relay on a private network.
    None,
}

#[derive(Clone)]
pub struct Smtp {
    pub host: String,
    pub port: u16,
    pub security: SmtpSecurity,
    pub from: String,
    pub credentials: Option<(String, String)>,
    /// An administrator saved it in the app: every send resolves the host again, refuses a
    /// private address and dials only the addresses it checked. The environment's relay may be
    /// on a private network and is dialled as named.
    pub from_app: bool,
}

/// The relay an administrator saved in the app, which `smtp` reads when the environment sets no
/// SMTP setting at all. The server installs it before it serves, and again before each reload.
static SAVED_SMTP: RwLock<Option<Smtp>> = RwLock::new(None);

/// Replaces the relay saved in the app (`None` when there is none or its password does not open).
pub fn install_saved_smtp(smtp: Option<Smtp>) {
    *SAVED_SMTP.write().unwrap_or_else(PoisonError::into_inner) = smtp;
}

/// The SMTP settings this module reads from the environment; any one of them set means the
/// environment owns email sending and the app's saved relay is not used.
pub const SMTP_SETTINGS: [&str; 6] = [
    SMTP_HOST,
    SMTP_PORT,
    SMTP_SECURITY,
    SMTP_FROM,
    SMTP_USERNAME,
    SMTP_PASSWORD_FILE,
];

pub struct Webhook {
    pub url: Url,
    pub secret: Vec<u8>,
}

/// Server-side notification settings. With no channel configured nothing is sent and nothing
/// is recorded.
pub struct Config {
    pub smtp: Option<Smtp>,
    pub webhook: Option<Webhook>,
    pub public_origin: String,
    pub due_soon_days: Option<u16>,
    pub digest_hour_utc: u8,
    pub max_attempts: u16,
    pub retry_after: Duration,
}

impl Config {
    pub fn has_channel(&self) -> bool {
        self.smtp.is_some() || self.webhook.is_some()
    }

    pub(crate) fn default_for_origin(public_origin: &str) -> Self {
        Self {
            smtp: None,
            webhook: None,
            public_origin: public_origin.trim_end_matches('/').to_owned(),
            due_soon_days: None,
            digest_hour_utc: DEFAULT_DIGEST_HOUR_UTC,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            retry_after: Duration::from_secs(u64::from(DEFAULT_RETRY_SECONDS)),
        }
    }
}

fn number<T: std::str::FromStr + PartialOrd + Copy>(
    lookup: Lookup<'_>,
    key: &str,
    default: T,
    accept: impl Fn(T) -> bool,
) -> io::Result<T> {
    lookup(key).map_or(Ok(default), |value| {
        value
            .parse::<T>()
            .ok()
            .filter(|parsed| accept(*parsed))
            .ok_or_else(|| invalid(key))
    })
}

fn smtp(lookup: Lookup<'_>) -> io::Result<Option<Smtp>> {
    let host = lookup(SMTP_HOST);
    let port = lookup(SMTP_PORT);
    let security = lookup(SMTP_SECURITY);
    let from = lookup(SMTP_FROM);
    let username = lookup(SMTP_USERNAME);
    let password = lookup(SMTP_PASSWORD_FILE);
    if [&host, &port, &security, &from, &username, &password]
        .into_iter()
        .all(Option::is_none)
    {
        return Ok(SAVED_SMTP
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone());
    }
    let host = host
        .filter(|host| !host.contains(['/', '@', ' ']))
        .ok_or_else(|| invalid(SMTP_HOST))?;
    let port = port
        .and_then(|port| port.parse::<u16>().ok())
        .filter(|port| *port > 0)
        .ok_or_else(|| invalid(SMTP_PORT))?;
    let security = match security.as_deref() {
        Some("tls") => SmtpSecurity::Tls,
        Some("starttls") => SmtpSecurity::StartTls,
        Some("none") => SmtpSecurity::None,
        _ => return Err(invalid(SMTP_SECURITY)),
    };
    let from = from
        .filter(|from| from.parse::<lettre::message::Mailbox>().is_ok())
        .ok_or_else(|| invalid(SMTP_FROM))?;
    let credentials = match (username, password) {
        (None, None) => None,
        (Some(username), Some(_)) => Some((username, secret_file(lookup, SMTP_PASSWORD_FILE)?)),
        (None, Some(_)) => return Err(invalid(SMTP_USERNAME)),
        (Some(_), None) => return Err(invalid(SMTP_PASSWORD_FILE)),
    };
    if security == SmtpSecurity::None && credentials.is_some() {
        return Err(invalid(SMTP_SECURITY));
    }
    Ok(Some(Smtp {
        host,
        port,
        security,
        from,
        credentials,
        from_app: false,
    }))
}

fn loopback(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        Some(url::Host::Domain(name)) => name == "localhost",
        None => false,
    }
}

fn webhook(lookup: Lookup<'_>) -> io::Result<Option<Webhook>> {
    let url = lookup(WEBHOOK_URL);
    let secret = lookup(WEBHOOK_SECRET_FILE);
    if url.is_none() && secret.is_none() {
        return Ok(None);
    }
    let url = url
        .and_then(|url| Url::parse(&url).ok())
        .filter(|url| {
            url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none()
                && (url.scheme() == "https" || (url.scheme() == "http" && loopback(url)))
        })
        .ok_or_else(|| invalid(WEBHOOK_URL))?;
    let secret = secret_file(lookup, WEBHOOK_SECRET_FILE)?.into_bytes();
    if secret.len() < MIN_SECRET_BYTES {
        return Err(invalid(WEBHOOK_SECRET_FILE));
    }
    Ok(Some(Webhook { url, secret }))
}

/// Reads the notification settings. `None` when neither SMTP nor a webhook is configured; an
/// invalid value stops the server at startup and fails `check-deployment`.
pub fn configure(public_origin: &str) -> io::Result<Option<Arc<Config>>> {
    let due_soon_days = my_work::configure()?.map(DueSoonWindow::days);
    configure_with(&setting, public_origin, due_soon_days)
}

/// Reads the server notification settings, always returning a runtime `Config` (with `smtp` and
/// `webhook` set to `None` when server environment channels are absent) so the delivery worker
/// always spawns for workspace-configured destinations. Invalid settings still fail startup.
pub fn configure_runtime(public_origin: &str) -> io::Result<Arc<Config>> {
    let due_soon_days = my_work::configure()?.map(DueSoonWindow::days);
    configure_runtime_with(&setting, public_origin, due_soon_days).map(Arc::new)
}

pub fn configure_runtime_with(
    lookup: Lookup<'_>,
    public_origin: &str,
    due_soon_days: Option<u16>,
) -> io::Result<Config> {
    Ok(Config {
        smtp: smtp(lookup)?,
        webhook: webhook(lookup)?,
        public_origin: public_origin.trim_end_matches('/').to_owned(),
        due_soon_days,
        digest_hour_utc: number(lookup, DIGEST_HOUR, DEFAULT_DIGEST_HOUR_UTC, |hour| {
            hour < 24
        })?,
        max_attempts: number(lookup, MAX_ATTEMPTS, DEFAULT_MAX_ATTEMPTS, |attempts| {
            attempts > 0
        })?,
        retry_after: Duration::from_secs(u64::from(number(
            lookup,
            RETRY_SECONDS,
            DEFAULT_RETRY_SECONDS,
            |seconds| seconds > 0,
        )?)),
    })
}

pub fn configure_with(
    lookup: Lookup<'_>,
    public_origin: &str,
    due_soon_days: Option<u16>,
) -> io::Result<Option<Arc<Config>>> {
    let config = configure_runtime_with(lookup, public_origin, due_soon_days)?;
    Ok(config.has_channel().then(|| Arc::new(config)))
}

/// Every setting this module reads, for the documentation check.
#[cfg(any(test, feature = "test-support"))]
pub const SETTINGS: [&str; 11] = [
    SMTP_HOST,
    SMTP_PORT,
    SMTP_SECURITY,
    SMTP_FROM,
    SMTP_USERNAME,
    SMTP_PASSWORD_FILE,
    WEBHOOK_URL,
    WEBHOOK_SECRET_FILE,
    DIGEST_HOUR,
    MAX_ATTEMPTS,
    RETRY_SECONDS,
];
