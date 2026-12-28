//! Read-only calls to the Auth0 Management API of one tenant: a client credentials exchange
//! (`POST /oauth/token`) for a short-lived access token, then `GET /api/v2/guardian/policies`
//! and `GET /api/v2/guardian/factors`.
//!
//! Redirects are disabled (`build_server_client`) so neither the client secret nor the access token
//! leaks cross-origin. The token exchange is the only request that is not a `GET`; it changes
//! nothing in the tenant. Never reads users, enrollments, signing keys, or any other endpoint.

use std::{fmt, time::Duration};

use chrono::Utc;
use open_compliance_connectors::{
    http::retry_after_header,
    http_support::{build_accounts_client, build_server_client},
    secret_file,
};
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, RequestBuilder, StatusCode, header};
use serde::Deserialize;
use tokio::time::Instant;
use url::Url;

use super::rules::{Factor, SourceError};

/// Client credentials exchange (`POST`).
pub(crate) const TOKEN_PATH: &str = "/oauth/token";
pub(crate) const POLICIES_PATH: &str = "/api/v2/guardian/policies";
pub(crate) const FACTORS_PATH: &str = "/api/v2/guardian/factors";

/// More policy values or factors than Auth0 has is an invalid response, not evidence.
const MAX_ITEMS: usize = 64;
const MAX_NAME_BYTES: usize = 64;

/// Auth0 application client secret held in memory only for one run; never prints and is wiped on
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

/// What one run read from the tenant: each read holds its value or its error.
#[derive(Debug)]
pub struct Reading {
    pub policies: Result<Vec<String>, SourceError>,
    pub factors: Result<Vec<Factor>, SourceError>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Deserialize)]
struct RawFactor {
    name: String,
    #[serde(default)]
    enabled: bool,
}

fn valid_name(name: &str) -> bool {
    let name = name.trim();
    !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// An application client ID: a short word of letters and digits.
pub(crate) fn valid_client_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Read-only HTTP client for one Auth0 tenant.
#[derive(Clone)]
pub struct Auth0 {
    client: Client,
    origin: Url,
    backoff_unit: Duration,
}

impl fmt::Debug for Auth0 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Auth0")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

impl Auth0 {
    /// The client for the tenant at `origin`, which may be a custom domain.
    pub fn new(origin: Url) -> Result<Self, SourceError> {
        Self::with(build_server_client(&origin, REQUEST_TIMEOUT), origin)
    }

    /// A client for the tenants under the domain at `origin`, Auth0's own. [`Self::at`] picks one.
    pub(super) fn for_tenants(origin: Url) -> Result<Self, SourceError> {
        Self::with(build_accounts_client(&origin, REQUEST_TIMEOUT), origin)
    }

    fn with(client: reqwest::Result<Client>, origin: Url) -> Result<Self, SourceError> {
        Ok(Self {
            client: client.map_err(|_| SourceError::Unavailable)?,
            origin,
            backoff_unit: BACKOFF_UNIT,
        })
    }

    /// The same client for the tenant at `host`, which `tenant_origin` made.
    pub(super) fn at(mut self, host: &str) -> Self {
        // It is a host name, so this never fails.
        let _ = self.origin.set_host(Some(host));
        self
    }

    fn url(&self, path: &str) -> Url {
        let mut url = self.origin.clone();
        url.set_path(path);
        url.set_query(None);
        url.set_fragment(None);
        url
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

    /// Exchanges the application's client ID and secret for a Management API access token.
    /// The audience is the tenant's own Management API.
    async fn token(
        &self,
        client_id: &str,
        secret: &ClientSecret,
        deadline: Instant,
    ) -> Result<AccessToken, SourceError> {
        let audience = self.url("/api/v2/");
        let bytes = self
            .send(
                || {
                    Ok(self.client.post(self.url(TOKEN_PATH)).form(&[
                        ("grant_type", "client_credentials"),
                        ("client_id", client_id),
                        ("client_secret", secret.0.as_str()),
                        ("audience", audience.as_str()),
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

    async fn get(
        &self,
        path: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Vec<u8>, SourceError> {
        self.send(
            || {
                Ok(self
                    .client
                    .get(self.url(path))
                    .header(header::AUTHORIZATION, token.header_value()?))
            },
            &[StatusCode::UNAUTHORIZED],
            deadline,
        )
        .await
    }

    async fn policies(
        &self,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Vec<String>, SourceError> {
        let bytes = self.get(POLICIES_PATH, token, deadline).await?;
        let policies: Vec<String> =
            serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        if policies.len() > MAX_ITEMS || !policies.iter().all(|policy| valid_name(policy)) {
            return Err(SourceError::InvalidResponse);
        }
        Ok(policies
            .into_iter()
            .map(|policy| policy.trim().to_owned())
            .collect())
    }

    async fn factors(
        &self,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Vec<Factor>, SourceError> {
        let bytes = self.get(FACTORS_PATH, token, deadline).await?;
        let factors: Vec<RawFactor> =
            serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        if factors.len() > MAX_ITEMS || !factors.iter().all(|factor| valid_name(&factor.name)) {
            return Err(SourceError::InvalidResponse);
        }
        Ok(factors
            .into_iter()
            .map(|factor| Factor {
                name: factor.name.trim().to_ascii_lowercase(),
                enabled: factor.enabled,
            })
            .collect())
    }

    /// Reads the tenant's MFA policy and factors as the application `client_id`. A failed token
    /// exchange is the error of both reads; otherwise each read succeeds or fails on its own.
    pub async fn read_mfa(
        &self,
        client_id: &str,
        secret: &ClientSecret,
        deadline: Instant,
    ) -> Reading {
        let token = match self.token(client_id, secret, deadline).await {
            Ok(token) => token,
            Err(error) => {
                return Reading {
                    policies: Err(error),
                    factors: Err(error),
                };
            }
        };
        Reading {
            policies: self.policies(&token, deadline).await,
            factors: self.factors(&token, deadline).await,
        }
    }
}
