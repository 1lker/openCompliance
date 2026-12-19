//! Read-only calls to the Tailscale API for one tailnet: an OAuth client credentials exchange
//! (`POST /api/v2/oauth/token`) for a short-lived access token, then
//! `GET /api/v2/tailnet/{tailnet}/devices`.
//!
//! Redirects are disabled (`Policy::none()`) so neither the client secret nor the access token
//! leaks cross-origin. The token exchange is the only request that is not a `GET`; it changes
//! nothing in the tailnet. Never requests keys, the policy file, or any other endpoint.

use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::{DateTime, Datelike, Utc};
use open_compliance_connectors::{http::retry_after_header, secret_file};
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, RequestBuilder, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Deserializer};
use tokio::time::Instant;
use url::Url;

use super::rules::{Device, SourceError};

/// The one origin this connector talks to.
pub(crate) const API_ORIGIN: &str = "https://api.tailscale.com";

/// OAuth client credentials exchange (`POST`).
pub(crate) const TOKEN_PATH: &str = "/api/v2/oauth/token";

/// Tailscale OAuth client secret held in memory only for one run; never prints and is wiped on
/// drop.
pub struct ClientSecret(String);

impl fmt::Debug for ClientSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ClientSecret(..)")
    }
}

impl Drop for ClientSecret {
    fn drop(&mut self) {
        secret_file::wipe_string(&mut self.0);
    }
}

impl ClientSecret {
    /// Trims surrounding whitespace; returns `None` when empty or containing whitespace,
    /// control characters, or non-ASCII bytes.
    pub fn new(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_graphic()) {
            return None;
        }
        Some(Self(trimmed.to_owned()))
    }
}

/// Short-lived bearer access token of one run; never prints and is wiped on drop.
struct AccessToken(String);

impl Drop for AccessToken {
    fn drop(&mut self) {
        secret_file::wipe_string(&mut self.0);
    }
}

impl AccessToken {
    fn new(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_graphic()) {
            return None;
        }
        let mut formatted = format!("Bearer {trimmed}");
        if header::HeaderValue::from_str(&formatted).is_err() {
            secret_file::wipe_string(&mut formatted);
            return None;
        }
        Some(Self(formatted))
    }

    fn header_value(&self) -> Result<header::HeaderValue, SourceError> {
        let mut value =
            header::HeaderValue::from_str(&self.0).map_err(|_| SourceError::Authentication)?;
        value.set_sensitive(true);
        Ok(value)
    }
}

/// The device listing as far as it was read.
#[derive(Debug)]
pub struct Listing {
    pub devices: Vec<Device>,
    pub error: Option<SourceError>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Deserialize)]
struct DevicesResponse {
    devices: Vec<RawDevice>,
}

/// An optional RFC 3339 timestamp. Absent, `null`, blank, and unreadable values are `None`, so
/// one odd timestamp never discards the listing. So is the zero time (`0001-01-01T00:00:00Z`)
/// Tailscale sends where there is no time to report.
fn deserialize_optional_timestamp<'de, D>(
    deserializer: D,
) -> Result<Option<DateTime<Utc>>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    Ok(raw.and_then(|text| {
        DateTime::parse_from_rfc3339(text.trim())
            .ok()
            .map(|when| when.with_timezone(&Utc))
            .filter(|when| when.year() > 1970)
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawDevice {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    node_id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    os: Option<String>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
    #[serde(default)]
    authorized: Option<bool>,
    #[serde(default)]
    is_external: Option<bool>,
    #[serde(default)]
    key_expiry_disabled: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_optional_timestamp")]
    expires: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "deserialize_optional_timestamp")]
    last_seen: Option<DateTime<Utc>>,
}

fn trimmed(value: Option<String>) -> Option<String> {
    value
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

impl RawDevice {
    /// `None` when the device carries neither `nodeId` nor `id`.
    fn into_device(self) -> Option<Device> {
        let id = trimmed(self.node_id).or_else(|| trimmed(self.id))?;
        Some(Device {
            id,
            name: trimmed(self.name),
            hostname: trimmed(self.hostname),
            os: trimmed(self.os),
            user: trimmed(self.user),
            tags: self
                .tags
                .unwrap_or_default()
                .into_iter()
                .filter_map(|tag| trimmed(Some(tag)))
                .collect(),
            authorized: self.authorized,
            external: self.is_external,
            key_expiry_disabled: self.key_expiry_disabled,
            expires: self.expires,
            last_seen: self.last_seen,
        })
    }
}

/// A tailnet name as Tailscale shows it under Settings > General (an organization name such as
/// `example.com`, or a tailnet ID): a short word of letters, digits and `. - _ @ +`.
pub(crate) fn valid_tailnet(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value != "."
        && value != ".."
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'@' | b'+')
        })
}

/// An OAuth client ID: a short word of letters and digits.
pub(crate) fn valid_client_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Read-only HTTP client for one tailnet.
pub struct Tailscale {
    client: Client,
    origin: Url,
    tailnet: String,
    client_id: String,
    backoff_unit: Duration,
}

impl fmt::Debug for Tailscale {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Tailscale")
            .field("tailnet", &self.tailnet)
            .finish_non_exhaustive()
    }
}

impl Tailscale {
    pub fn new(tailnet: String, client_id: String) -> Result<Self, SourceError> {
        let origin = Url::parse(API_ORIGIN).map_err(|_| SourceError::Unavailable)?;
        let client = Client::builder()
            .https_only(true)
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent(open_compliance_core::http_defaults::USER_AGENT)
            .build()
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            client,
            origin,
            tailnet,
            client_id,
            backoff_unit: BACKOFF_UNIT,
        })
    }

    fn token_url(&self) -> Url {
        let mut url = self.origin.clone();
        url.set_path(TOKEN_PATH);
        url
    }

    fn devices_url(&self) -> Result<Url, SourceError> {
        let mut url = self.origin.clone();
        url.path_segments_mut()
            .map_err(|()| SourceError::Unavailable)?
            .extend(["api", "v2", "tailnet", self.tailnet.as_str(), "devices"]);
        Ok(url)
    }

    /// Sends one request with bounded HTTP 429 retry honoring `Retry-After`, clamped to
    /// `deadline`. Redirects are never followed. `refused` names the statuses that mean the
    /// credential itself was refused on this endpoint.
    async fn send(
        &self,
        build: impl Fn() -> Result<RequestBuilder, SourceError>,
        refused: &[StatusCode],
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
            let request = build()?.header(header::ACCEPT, "application/json");
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(SourceError::Unavailable),
                Err(_) => return Err(ran_out(rate_limited)),
            };
            let status = response.status();
            if status == StatusCode::OK {
                return match read_response_body(response, Some(deadline), None).await {
                    Ok(bytes) => Ok(bytes),
                    Err(BodyReadError::TooLarge) => Err(SourceError::ResponseTooLarge),
                    Err(BodyReadError::TimedOut) => Err(ran_out(rate_limited)),
                    Err(BodyReadError::Transport) => Err(SourceError::Unavailable),
                };
            }
            if refused.contains(&status) {
                return Err(SourceError::Authentication);
            }
            match status {
                StatusCode::FORBIDDEN => return Err(SourceError::PermissionDenied),
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(SourceError::RateLimited);
                    }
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

    /// Exchanges the OAuth client ID and secret for an access token. Tailscale answers a wrong
    /// ID or secret with HTTP 400 or 401.
    async fn token(
        &self,
        secret: &ClientSecret,
        deadline: Instant,
    ) -> Result<AccessToken, SourceError> {
        let bytes = self
            .send(
                || {
                    Ok(self.client.post(self.token_url()).form(&[
                        ("grant_type", "client_credentials"),
                        ("client_id", self.client_id.as_str()),
                        ("client_secret", secret.0.as_str()),
                    ]))
                },
                &[StatusCode::BAD_REQUEST, StatusCode::UNAUTHORIZED],
                deadline,
            )
            .await?;
        let mut parsed: TokenResponse =
            serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        let token = AccessToken::new(&parsed.access_token);
        secret_file::wipe_string(&mut parsed.access_token);
        token.ok_or(SourceError::InvalidResponse)
    }

    /// Reads `GET /api/v2/tailnet/{tailnet}/devices`, which answers with every device in one
    /// response. A device without an ID makes the listing invalid.
    pub async fn list_devices(&self, secret: &ClientSecret, deadline: Instant) -> Listing {
        let failed = |error: SourceError| Listing {
            devices: Vec::new(),
            error: Some(error),
        };
        let token = match self.token(secret, deadline).await {
            Ok(token) => token,
            Err(error) => return failed(error),
        };
        let url = match self.devices_url() {
            Ok(url) => url,
            Err(error) => return failed(error),
        };
        let bytes = match self
            .send(
                || {
                    Ok(self
                        .client
                        .get(url.clone())
                        .header(header::AUTHORIZATION, token.header_value()?))
                },
                &[StatusCode::UNAUTHORIZED],
                deadline,
            )
            .await
        {
            Ok(bytes) => bytes,
            Err(error) => return failed(error),
        };
        let Ok(parsed) = serde_json::from_slice::<DevicesResponse>(&bytes) else {
            return failed(SourceError::InvalidResponse);
        };
        let mut devices = Vec::with_capacity(parsed.devices.len());
        let mut seen = BTreeSet::new();
        for raw in parsed.devices {
            let Some(device) = raw.into_device() else {
                return failed(SourceError::InvalidResponse);
            };
            if seen.insert(device.id.clone()) {
                devices.push(device);
            }
        }
        Listing {
            devices,
            error: None,
        }
    }
}
