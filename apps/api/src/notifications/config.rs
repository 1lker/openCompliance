use std::{fs, io, sync::Arc, time::Duration};

use url::Url;

use crate::{my_work, oidc_routes::setting};

/// Reads one setting; empty values count as unset.
type Lookup<'a> = &'a dyn Fn(&str) -> Option<String>;

const SMTP_HOST: &str = "OPEN_COMPLIANCE_SMTP_HOST";
const SMTP_PORT: &str = "OPEN_COMPLIANCE_SMTP_PORT";
const SMTP_SECURITY: &str = "OPEN_COMPLIANCE_SMTP_SECURITY";
const SMTP_FROM: &str = "OPEN_COMPLIANCE_SMTP_FROM";
const SMTP_USERNAME: &str = "OPEN_COMPLIANCE_SMTP_USERNAME";
const SMTP_PASSWORD_FILE: &str = "OPEN_COMPLIANCE_SMTP_PASSWORD_FILE";
const WEBHOOK_URL: &str = "OPEN_COMPLIANCE_WEBHOOK_URL";
const WEBHOOK_SECRET_FILE: &str = "OPEN_COMPLIANCE_WEBHOOK_SECRET_FILE";
const INCOMPLETE_RUNS: &str = "OPEN_COMPLIANCE_NOTIFY_INCOMPLETE_RUNS";
const DIGEST_HOUR: &str = "OPEN_COMPLIANCE_NOTIFY_DIGEST_HOUR_UTC";
const MAX_ATTEMPTS: &str = "OPEN_COMPLIANCE_NOTIFY_MAX_ATTEMPTS";
const RETRY_SECONDS: &str = "OPEN_COMPLIANCE_NOTIFY_RETRY_SECONDS";

/// Consecutive incomplete scheduled collections that notify operators, when unset.
pub(crate) const DEFAULT_INCOMPLETE_RUNS: u16 = 2;
/// UTC hour from which the day's digest is prepared, when unset.
pub(crate) const DEFAULT_DIGEST_HOUR_UTC: u8 = 7;
/// Attempts per message before it is recorded as failed, when unset.
pub(crate) const DEFAULT_MAX_ATTEMPTS: u16 = 3;
/// Seconds before the first retry, when unset. Each later retry waits that long times the attempt.
pub(crate) const DEFAULT_RETRY_SECONDS: u32 = 300;
/// Webhook secrets shorter than this are refused: HMAC-SHA256 keys need 32 bytes of entropy.
const MIN_SECRET_BYTES: usize = 32;

/// How the server reaches the SMTP relay.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SmtpSecurity {
    /// TLS from the first byte.
    Tls,
    /// Plain connection upgraded with STARTTLS; refused when the server does not offer it.
    StartTls,
    /// No encryption. Only without credentials, for a relay on a private network.
    None,
}

pub(crate) struct Smtp {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) security: SmtpSecurity,
    pub(crate) from: String,
    pub(crate) credentials: Option<(String, String)>,
}

pub(crate) struct Webhook {
    pub(crate) url: Url,
    pub(crate) secret: Vec<u8>,
}

/// Server-side notification settings. With no channel configured nothing is sent and nothing
/// is recorded.
pub(crate) struct Config {
    pub(crate) smtp: Option<Smtp>,
    pub(crate) webhook: Option<Webhook>,
    pub(crate) public_origin: String,
    pub(crate) due_soon_days: Option<u16>,
    pub(crate) incomplete_runs: u16,
    pub(crate) digest_hour_utc: u8,
    pub(crate) max_attempts: u16,
    pub(crate) retry_after: Duration,
}

impl Config {
    pub(crate) fn has_channel(&self) -> bool {
        self.smtp.is_some() || self.webhook.is_some()
    }
}

fn invalid(key: &str) -> io::Error {
    io::Error::other(format!("{key} is invalid"))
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

fn secret_file(lookup: Lookup<'_>, key: &str) -> io::Result<String> {
    let path = lookup(key).ok_or_else(|| invalid(key))?;
    let value = fs::read_to_string(path).map_err(|_| invalid(key))?;
    let value = value.trim_end_matches(['\r', '\n']).to_owned();
    (!value.is_empty())
        .then_some(value)
        .ok_or_else(|| invalid(key))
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
        return Ok(None);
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
pub(crate) fn configure(public_origin: &str) -> io::Result<Option<Arc<Config>>> {
    let due_soon_days = my_work::configure()?.map(my_work::DueSoonWindow::days);
    configure_with(&setting, public_origin, due_soon_days)
}

pub(crate) fn configure_with(
    lookup: Lookup<'_>,
    public_origin: &str,
    due_soon_days: Option<u16>,
) -> io::Result<Option<Arc<Config>>> {
    let config = Config {
        smtp: smtp(lookup)?,
        webhook: webhook(lookup)?,
        public_origin: public_origin.trim_end_matches('/').to_owned(),
        due_soon_days,
        incomplete_runs: number(lookup, INCOMPLETE_RUNS, DEFAULT_INCOMPLETE_RUNS, |runs| {
            runs > 0
        })?,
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
    };
    Ok(config.has_channel().then(|| Arc::new(config)))
}

/// Every setting this module reads, for the documentation check.
#[cfg(test)]
pub(crate) const SETTINGS: [&str; 12] = [
    SMTP_HOST,
    SMTP_PORT,
    SMTP_SECURITY,
    SMTP_FROM,
    SMTP_USERNAME,
    SMTP_PASSWORD_FILE,
    WEBHOOK_URL,
    WEBHOOK_SECRET_FILE,
    INCOMPLETE_RUNS,
    DIGEST_HOUR,
    MAX_ATTEMPTS,
    RETRY_SECONDS,
];
